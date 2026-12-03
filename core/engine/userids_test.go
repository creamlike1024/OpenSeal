package engine

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func uidByEmail(k KeyInfo, email string) *UserID {
	for i := range k.UserIDs {
		if k.UserIDs[i].Email == email {
			return &k.UserIDs[i]
		}
	}
	return nil
}

func TestUserIDs(t *testing.T) {
	for _, algo := range []string{"curve25519", "v6-ed25519"} {
		t.Run(algo, func(t *testing.T) {
			e := newEngine(t)
			k := gen(t, e, "Uma", "pw", algo)
			at := time.Now().Add(200 * 24 * time.Hour).Unix()
			if _, err := e.SetExpiry(k.Fingerprint, "pw", nil, at); err != nil {
				t.Fatal(err)
			}
			if _, err := e.AddUserID(k.Fingerprint, "wrong", nil, "Uma", "uma@work.example"); code(err) != "bad_passphrase" {
				t.Fatalf("wrong passphrase: %v", err)
			}
			got, err := e.AddUserID(k.Fingerprint, "pw", nil, "Uma", "uma@work.example")
			if err != nil {
				t.Fatal(err)
			}
			if len(got.UserIDs) != 2 || !got.UserIDs[0].Primary || got.UserIDs[0].Email != "uma@example.com" || got.Expires != at || !got.Protected {
				t.Fatalf("after add: %+v", got)
			}
			if _, err := e.AddUserID(k.Fingerprint, "pw", nil, "Uma", "uma@work.example"); code(err) != "uid_exists" {
				t.Fatalf("duplicate: %v", err)
			}
			work := uidByEmail(got, "uma@work.example").Raw
			if got, err = e.SetPrimaryUserID(k.Fingerprint, "pw", nil, work); err != nil || got.UserIDs[0].Email != "uma@work.example" || got.Expires != at {
				t.Fatalf("set primary: %v %+v", err, got)
			}
			home := uidByEmail(got, "uma@example.com").Raw
			if got, err = e.RevokeUserID(k.Fingerprint, "pw", nil, home, ""); err != nil || !uidByEmail(got, "uma@example.com").Revoked {
				t.Fatalf("revoke uid: %v %+v", err, got)
			}
			if _, err := e.RevokeUserID(k.Fingerprint, "pw", nil, work, ""); code(err) != "last_uid" {
				t.Fatalf("last uid: %v", err)
			}
			// Persisted and still usable.
			e2, _ := Open(strings.TrimSuffix(e.dir, "/keys"))
			r, _ := e2.Get(k.Fingerprint)
			if len(r.UserIDs) != 2 || !uidByEmail(r, "uma@example.com").Revoked || !r.UserIDs[0].Primary || r.UserIDs[0].Email != "uma@work.example" {
				t.Fatalf("reopened: %+v", r.UserIDs)
			}
			var ct, pt bytes.Buffer
			if err := e2.Encrypt(strings.NewReader("y"), &ct, EncryptOptions{Recipients: []string{k.Fingerprint}}); err != nil {
				t.Fatal(err)
			}
			if _, err := e2.Decrypt(&ct, &pt, DecryptOptions{Key: k.Fingerprint, Passphrase: "pw"}); err != nil || pt.String() != "y" {
				t.Fatalf("decrypt: %v", err)
			}
		})
	}
}

func TestRevocation(t *testing.T) {
	owner := newEngine(t)
	k := gen(t, owner, "Rex", "pw", "")
	pub, _ := owner.Export(k.Fingerprint, false, true)
	cert, err := owner.RevocationCertificate(k.Fingerprint, "pw", nil, ReasonCompromised, "lost laptop")
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := owner.Get(k.Fingerprint); r.Revoked {
		t.Fatal("making a certificate revoked the key")
	}

	// A contact applies the certificate to the public key.
	contact := newEngine(t)
	contact.Import(pub)
	if ins, _ := contact.Inspect(bytes.NewReader(cert)); ins.Kind == "" {
		t.Fatal("inspect")
	}
	res, err := contact.Import(cert)
	if err != nil || len(res) != 1 || res[0].Status != "revoked" || !res[0].Key.Revoked {
		t.Fatalf("import certificate: %v %+v", err, res)
	}
	if res, _ = contact.Import(cert); res[0].Status != "unchanged" {
		t.Fatalf("again: %+v", res)
	}
	if err := contact.Encrypt(strings.NewReader("z"), &bytes.Buffer{}, EncryptOptions{Recipients: []string{k.Fingerprint}}); err == nil {
		t.Fatal("encrypted to a revoked key")
	}
	// A certificate of an unknown key is refused.
	if _, err := newEngine(t).Import(cert); err == nil {
		t.Fatal("certificate without its key imported")
	}

	// GnuPG reads the certificate too.
	g := newGPG(t)
	g.run(pub, "--import")
	f := filepath.Join(g.home, "rev.asc")
	os.WriteFile(f, cert, 0o600)
	// GnuPG exits 2 here only for want of a trust database in this home.
	exec.Command("gpg", "--homedir", g.home, "--batch", "--import", f).Run()
	if out := string(g.run(nil, "--with-colons", "--list-keys", k.Fingerprint)); !strings.HasPrefix(strings.SplitN(out, "\n", 2)[0], "pub:r:") &&
		!strings.Contains(out, "\npub:r:") {
		t.Fatalf("gpg did not revoke:\n%s", out)
	}

	// The owner revokes the key directly; the update merges into copies.
	got, err := owner.RevokeKey(k.Fingerprint, "pw", nil, ReasonRetired, "")
	if err != nil || !got.Revoked || !got.HasSecret || !got.Protected {
		t.Fatalf("revoke key: %v %+v", err, got)
	}
	upd, _ := owner.Export(k.Fingerprint, false, true)
	other := newEngine(t)
	other.Import(pub)
	if res, err := other.Import(upd); err != nil || res[0].Status != "updated" || !res[0].Key.Revoked {
		t.Fatalf("revoked update: %v %+v", err, res)
	}
}

func TestUserIDOnCard(t *testing.T) {
	e, info, sim := moveToCard(t, "curve25519")
	c, ck := cardKeys(t, sim, info, context.Background())
	ck.Keys[info.Fingerprint] = ck.Keys[info.Subkeys[0].Fingerprint]
	if err := c.VerifyPIN(context.Background(), 0x81, "123456"); err != nil {
		t.Fatal(err)
	}
	got, err := e.AddUserID(info.Fingerprint, "", ck, "Carol", "carol@second.example")
	if err != nil || len(got.UserIDs) != 2 || got.HasSecret || !got.OnCard {
		t.Fatalf("%v %+v", err, got)
	}
}

// A revocation certificate with text before it, as gpg writes one, is
// recognised as a key and applied by Import.
func TestInspectRevocationAfterText(t *testing.T) {
	e := newEngine(t)
	k := gen(t, e, "Alice", "pw", "curve25519")
	cert, err := e.RevocationCertificate(k.Fingerprint, "pw", nil, ReasonRetired, "")
	if err != nil {
		t.Fatal(err)
	}
	data := append([]byte("This is a revocation certificate for the OpenPGP key:\n\nuid Alice\n\n"), cert...)
	ins, err := e.Inspect(bytes.NewReader(data))
	if err != nil || ins.Kind != "public_key" {
		t.Fatalf("inspect: %+v %v", ins, err)
	}
	if ins, _ := e.Inspect(strings.NewReader("hello\nworld\n")); ins.Kind != "unknown" {
		t.Fatalf("plain text: %+v", ins)
	}
	res, err := e.Import(data)
	if err != nil || len(res) != 1 || res[0].Status != "revoked" {
		t.Fatalf("import: %+v %v", res, err)
	}
}
