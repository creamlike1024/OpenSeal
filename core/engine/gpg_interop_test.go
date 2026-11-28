package engine

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gpgEnv runs GnuPG with a throwaway home; the test is skipped without gpg.
type gpgEnv struct {
	t    *testing.T
	home string
}

func newGPG(t *testing.T) *gpgEnv {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}
	// Socket paths must be short: keep the home under /tmp.
	home, err := os.MkdirTemp("/tmp", "osgpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	return &gpgEnv{t: t, home: home}
}

func (g *gpgEnv) run(stdin []byte, args ...string) []byte {
	g.t.Helper()
	cmd := exec.Command("gpg", append([]string{"--homedir", g.home, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "", "--trust-model", "always"}, args...)...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		g.t.Fatalf("gpg %v: %v\n%s", args, err, errb.String())
	}
	return out.Bytes()
}

func TestGnuPGInterop(t *testing.T) {
	for _, algo := range []string{"ed25519", "rsa3072"} {
		t.Run(algo, func(t *testing.T) {
			g := newGPG(t)
			g.run(nil, "--quick-generate-key", "Gee <gee@example.com>", algo, "sign", "never")
			fpr := ""
			for _, l := range strings.Split(string(g.run(nil, "--with-colons", "--list-keys", "gee@example.com")), "\n") {
				if f := strings.Split(l, ":"); f[0] == "fpr" && fpr == "" {
					fpr = f[9]
				}
			}
			g.run(nil, "--quick-add-key", fpr, map[string]string{"ed25519": "cv25519", "rsa3072": "rsa3072"}[algo], "encr", "never")
			gpgPub := g.run(nil, "--armor", "--export", "gee@example.com")
			gpgSec := g.run(nil, "--armor", "--export-secret-keys", "gee@example.com")

			e := newEngine(t)
			me := gen(t, e, "Me", "pw", map[string]string{"ed25519": "curve25519", "rsa3072": "rsa3072"}[algo])
			res, err := e.Import(gpgPub)
			if err != nil {
				t.Fatal(err)
			}
			gee := res[0].Key
			t.Logf("gpg key: %s %s", gee.Algorithm, gee.Fingerprint)
			myPub, _ := e.Export(me.Fingerprint, false, true)
			g.run(myPub, "--import")

			data := []byte("interop payload\n")

			// OpenSeal → gpg: encrypted and signed.
			var ct bytes.Buffer
			if err := e.Encrypt(bytes.NewReader(data), &ct, EncryptOptions{Recipients: []string{gee.Fingerprint}, Signer: me.Fingerprint, SignerPassphrase: "pw", Armor: true}); err != nil {
				t.Fatal(err)
			}
			statusFile := filepath.Join(g.home, "status")
			pt := g.run(ct.Bytes(), "--status-file", statusFile, "--decrypt")
			st, _ := os.ReadFile(statusFile)
			if !bytes.Equal(pt, data) || !strings.Contains(string(st), "GOODSIG") {
				t.Fatalf("gpg decrypt: %q\n%s", pt, st)
			}

			// OpenSeal detached signature → gpg verify.
			var sig bytes.Buffer
			if err := e.Sign(bytes.NewReader(data), &sig, SignOptions{Signer: me.Fingerprint, Passphrase: "pw", Armor: true}); err != nil {
				t.Fatal(err)
			}
			dataFile := filepath.Join(g.home, "data")
			sigFile := filepath.Join(g.home, "data.asc")
			os.WriteFile(dataFile, data, 0o600)
			os.WriteFile(sigFile, sig.Bytes(), 0o600)
			g.run(nil, "--verify", sigFile, dataFile)

			// gpg → OpenSeal: encrypted to me, signed by gee. Needs gee's secret.
			gct := g.run(data, "--armor", "--encrypt", "--sign", "-r", "me@example.com", "-u", "gee@example.com")
			if ins, _ := e.Inspect(bytes.NewReader(gct)); ins.Kind != "encrypted" || len(ins.Recipients) == 0 || ins.Recipients[0].Fingerprint != me.Fingerprint {
				t.Fatalf("inspect gpg message: %+v", ins)
			}
			var out bytes.Buffer
			dres, err := e.Decrypt(bytes.NewReader(gct), &out, DecryptOptions{Key: me.Fingerprint, Passphrase: "pw"})
			if err != nil || !bytes.Equal(out.Bytes(), data) {
				t.Fatalf("decrypt gpg message: %v", err)
			}
			if dres.Signature.Status != "valid" || dres.Signature.Fingerprint != gee.Fingerprint {
				t.Fatalf("gpg signature: %+v", dres.Signature)
			}

			// gpg detached, clearsign and inline signatures → OpenSeal.
			gsig := g.run(data, "--armor", "--detach-sign", "-u", "gee@example.com")
			if r, err := e.VerifyDetached(bytes.NewReader(data), bytes.NewReader(gsig)); err != nil || r.Status != "valid" {
				t.Fatalf("gpg detached: %v %+v", err, r)
			}
			for _, mode := range []string{"--clearsign", "--sign"} {
				signed := g.run(data, mode, "-u", "gee@example.com")
				var c bytes.Buffer
				r, err := e.VerifyInline(bytes.NewReader(signed), &c)
				if err != nil || r.Status != "valid" || !bytes.Equal(bytes.TrimRight(c.Bytes(), "\n"), bytes.TrimRight(data, "\n")) {
					t.Fatalf("gpg %s: %v %+v %q", mode, err, r, c.String())
				}
			}

			// gpg secret key import, usable for signing.
			res, err = e.Import(gpgSec)
			if err != nil || res[0].Status != "secret_added" {
				t.Fatalf("import gpg secret: %v %+v", err, res)
			}
			var s2 bytes.Buffer
			if err := e.Sign(bytes.NewReader(data), &s2, SignOptions{Signer: gee.Fingerprint, Armor: true}); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(sigFile, s2.Bytes(), 0o600)
			g.run(nil, "--verify", sigFile, dataFile)
		})
	}
}
