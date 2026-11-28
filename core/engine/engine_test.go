package engine

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func newEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func gen(t *testing.T, e *Engine, name, pass, algo string) KeyInfo {
	t.Helper()
	k, err := e.Generate(GenerateRequest{Name: name, Email: strings.ToLower(name) + "@example.com", Passphrase: pass, Algorithm: algo})
	if err != nil {
		t.Fatalf("generate %s: %v", algo, err)
	}
	return k
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestGenerateDescribe(t *testing.T) {
	e := newEngine(t)
	for _, algo := range []string{"curve25519", "v6-ed25519", "rsa3072"} {
		k := gen(t, e, "Alice", "pw", algo)
		if !k.HasSecret || !k.Protected || !k.CanSign || !k.CanEncrypt {
			t.Errorf("%s: flags %+v", algo, k)
		}
		if len(k.UserIDs) != 1 || k.UserIDs[0].Email != "alice@example.com" || !k.UserIDs[0].Primary {
			t.Errorf("%s: uids %+v", algo, k.UserIDs)
		}
		if len(k.Subkeys) < 2 {
			t.Errorf("%s: subkeys %+v", algo, k.Subkeys)
		}
		t.Logf("%s: v%d %s fpr=%s subkeys=%s/%s", algo, k.Version, k.Algorithm, k.Fingerprint, k.Subkeys[0].Algorithm, k.Subkeys[1].Algorithm)
	}
	// Reopen: keys persist.
	e2, err := Open(strings.TrimSuffix(e.dir, "/keys"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(e2.List()); n != 3 {
		t.Fatalf("reopened store has %d keys", n)
	}
}

func TestEncryptDecryptSigned(t *testing.T) {
	e := newEngine(t)
	alice := gen(t, e, "Alice", "a-pass", "")
	bob := gen(t, e, "Bob", "", "")
	plain := bytes.Repeat([]byte("hello world\n"), 10000)

	for _, armored := range []bool{false, true} {
		var ct bytes.Buffer
		err := e.Encrypt(bytes.NewReader(plain), &ct, EncryptOptions{
			Recipients: []string{bob.Fingerprint}, Signer: alice.Fingerprint, SignerPassphrase: "a-pass", Armor: armored,
		})
		if err != nil {
			t.Fatal(err)
		}
		ins, _ := e.Inspect(bytes.NewReader(ct.Bytes()))
		if ins.Kind != "encrypted" || ins.Armored != armored || len(ins.Recipients) != 1 || ins.Recipients[0].Fingerprint != bob.Fingerprint || !ins.Recipients[0].HasSecret {
			t.Fatalf("inspect: %+v", ins)
		}
		// Bob's key has no passphrase: decrypts with no options.
		var pt bytes.Buffer
		res, err := e.Decrypt(bytes.NewReader(ct.Bytes()), &pt, DecryptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pt.Bytes(), plain) {
			t.Fatal("plaintext mismatch")
		}
		if res.Signature.Status != "valid" || res.Signature.Fingerprint != alice.Fingerprint {
			t.Fatalf("signature %+v", res.Signature)
		}
	}

	// Encrypted to Alice only: needs her passphrase.
	var ct bytes.Buffer
	if err := e.Encrypt(bytes.NewReader(plain), &ct, EncryptOptions{Recipients: []string{alice.Fingerprint}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Decrypt(bytes.NewReader(ct.Bytes()), &bytes.Buffer{}, DecryptOptions{Key: alice.Fingerprint, Passphrase: "wrong"}); code(err) != "bad_passphrase" {
		t.Fatalf("wrong passphrase: %v", err)
	}
	var pt bytes.Buffer
	res, err := e.Decrypt(bytes.NewReader(ct.Bytes()), &pt, DecryptOptions{Key: alice.Fingerprint, Passphrase: "a-pass"})
	if err != nil || !bytes.Equal(pt.Bytes(), plain) {
		t.Fatalf("decrypt: %v", err)
	}
	if res.Signature.Status != "not_signed" {
		t.Fatalf("unsigned: %+v", res.Signature)
	}
	// Tampering is detected.
	bad := append([]byte(nil), ct.Bytes()...)
	bad[len(bad)-10] ^= 1
	if _, err := e.Decrypt(bytes.NewReader(bad), &bytes.Buffer{}, DecryptOptions{Key: alice.Fingerprint, Passphrase: "a-pass"}); err == nil {
		t.Fatal("tampered message decrypted")
	} else {
		t.Logf("tampered: %v (%s)", err, code(err))
	}
}

func TestPasswordEncryption(t *testing.T) {
	e := newEngine(t)
	var ct bytes.Buffer
	if err := e.Encrypt(strings.NewReader("secret"), &ct, EncryptOptions{Password: "pw", Armor: true}); err != nil {
		t.Fatal(err)
	}
	ins, _ := e.Inspect(bytes.NewReader(ct.Bytes()))
	if ins.Kind != "encrypted" || !ins.Symmetric {
		t.Fatalf("inspect %+v", ins)
	}
	var pt bytes.Buffer
	if _, err := e.Decrypt(bytes.NewReader(ct.Bytes()), &pt, DecryptOptions{Password: "pw"}); err != nil || pt.String() != "secret" {
		t.Fatalf("decrypt: %v %q", err, pt.String())
	}
	if _, err := e.Decrypt(bytes.NewReader(ct.Bytes()), &bytes.Buffer{}, DecryptOptions{Password: "nope"}); err == nil {
		t.Fatal("wrong password accepted")
	} else {
		t.Logf("wrong password: %v (%s)", err, code(err))
	}
}

func TestSignVerify(t *testing.T) {
	e := newEngine(t)
	alice := gen(t, e, "Alice", "pw", "")
	data := []byte("some document\nwith lines\n")

	var sig bytes.Buffer
	if err := e.Sign(bytes.NewReader(data), &sig, SignOptions{Signer: alice.Fingerprint, Passphrase: "pw", Armor: true}); err != nil {
		t.Fatal(err)
	}
	if ins, _ := e.Inspect(bytes.NewReader(sig.Bytes())); ins.Kind != "signature" {
		t.Fatalf("inspect detached: %+v", ins)
	}
	r, err := e.VerifyDetached(bytes.NewReader(data), bytes.NewReader(sig.Bytes()))
	if err != nil || r.Status != "valid" || r.Fingerprint != alice.Fingerprint {
		t.Fatalf("verify: %v %+v", err, r)
	}
	r, err = e.VerifyDetached(strings.NewReader("other"), bytes.NewReader(sig.Bytes()))
	if err != nil || r.Status != "bad" {
		t.Fatalf("verify modified: %v %+v", err, r)
	}

	for _, mode := range []string{"inline", "cleartext"} {
		var signed bytes.Buffer
		if err := e.Sign(bytes.NewReader(data), &signed, SignOptions{Signer: alice.Fingerprint, Passphrase: "pw", Mode: mode, Armor: true}); err != nil {
			t.Fatal(mode, err)
		}
		ins, _ := e.Inspect(bytes.NewReader(signed.Bytes()))
		t.Logf("%s inspect: %+v", mode, ins)
		var content bytes.Buffer
		r, err := e.VerifyInline(bytes.NewReader(signed.Bytes()), &content)
		if err != nil || r.Status != "valid" {
			t.Fatalf("%s verify: %v %+v", mode, err, r)
		}
		if !bytes.Equal(bytes.TrimRight(content.Bytes(), "\n"), bytes.TrimRight(data, "\n")) {
			t.Fatalf("%s content %q", mode, content.String())
		}
	}

	// Unknown signer: another store doesn't know Alice.
	e2 := newEngine(t)
	r, err = e2.VerifyDetached(bytes.NewReader(data), bytes.NewReader(sig.Bytes()))
	if err != nil || r.Status != "unknown_key" || r.SignerKeyID == "" {
		t.Fatalf("unknown signer: %v %+v", err, r)
	}
}

func TestImportExportDelete(t *testing.T) {
	e := newEngine(t)
	alice := gen(t, e, "Alice", "pw", "")
	pub, err := e.Export(alice.Fingerprint, false, true)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := e.Export(alice.Fingerprint, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if ins, _ := e.Inspect(bytes.NewReader(pub)); ins.Kind != "public_key" {
		t.Fatalf("inspect pub %+v", ins)
	}

	e2 := newEngine(t)
	res, err := e2.Import(pub)
	if err != nil || len(res) != 1 || res[0].Status != "new" || res[0].Key.HasSecret {
		t.Fatalf("import pub: %v %+v", err, res)
	}
	res, err = e2.Import(pub)
	if err != nil || res[0].Status != "unchanged" {
		t.Fatalf("reimport: %v %+v", err, res)
	}
	// Two blocks in one text: the secret key upgrades the public one.
	res, err = e2.Import(append(append(append([]byte(nil), pub...), '\n'), sec...))
	if err != nil || len(res) != 2 || res[1].Status != "secret_added" {
		t.Fatalf("import both: %v %+v", err, res)
	}
	if err := e2.CheckPassphrase(alice.Fingerprint, "pw"); err != nil {
		t.Fatal(err)
	}
	if err := e2.ChangePassphrase(alice.Fingerprint, "pw", "new"); err != nil {
		t.Fatal(err)
	}
	if err := e2.CheckPassphrase(alice.Fingerprint, "pw"); code(err) != "bad_passphrase" {
		t.Fatalf("old passphrase still works: %v", err)
	}
	if err := e2.CheckPassphrase(alice.Fingerprint, "new"); err != nil {
		t.Fatal(err)
	}
	if err := e2.Delete(alice.Fingerprint, true); err != nil {
		t.Fatal(err)
	}
	if k, _ := e2.Get(alice.Fingerprint); k.HasSecret {
		t.Fatal("secret not removed")
	}
	if err := e2.Delete(alice.Fingerprint, false); err != nil {
		t.Fatal(err)
	}
	if len(e2.List()) != 0 {
		t.Fatal("key not deleted")
	}
	if _, err := e2.Import([]byte("garbage")); code(err) != "no_keys" {
		t.Fatalf("garbage import: %v", err)
	}
}
