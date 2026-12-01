package engine

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSetExpiry(t *testing.T) {
	for _, algo := range []string{"curve25519", "v6-ed25519"} {
		t.Run(algo, func(t *testing.T) {
			e := newEngine(t)
			k := gen(t, e, "Exp", "pw", algo)
			if k.Expires != 0 {
				t.Fatalf("new key expires %d", k.Expires)
			}
			if _, err := e.SetExpiry(k.Fingerprint, "wrong", nil, 0); code(err) != "bad_passphrase" {
				t.Fatalf("wrong passphrase: %v", err)
			}
			if _, err := e.SetExpiry(k.Fingerprint, "pw", nil, time.Now().Unix()-10); code(err) != "invalid_input" {
				t.Fatalf("past expiry: %v", err)
			}
			at := time.Now().Add(365 * 24 * time.Hour).Unix()
			got, err := e.SetExpiry(k.Fingerprint, "pw", nil, at)
			if err != nil {
				t.Fatal(err)
			}
			if got.Expires != at || !got.Protected {
				t.Fatalf("after: expires %d (want %d), protected %v", got.Expires, at, got.Protected)
			}
			for _, s := range got.Subkeys[1:] {
				if s.Expires != at {
					t.Fatalf("subkey expires %d", s.Expires)
				}
			}
			// Persisted, still usable, and the passphrase still guards it.
			e2, _ := Open(strings.TrimSuffix(e.dir, "/keys"))
			if r, _ := e2.Get(k.Fingerprint); r.Expires != at {
				t.Fatalf("reopened: %d", r.Expires)
			}
			var ct, pt bytes.Buffer
			if err := e2.Encrypt(strings.NewReader("x"), &ct, EncryptOptions{Recipients: []string{k.Fingerprint}}); err != nil {
				t.Fatal(err)
			}
			if _, err := e2.Decrypt(&ct, &pt, DecryptOptions{Key: k.Fingerprint, Passphrase: "pw"}); err != nil || pt.String() != "x" {
				t.Fatalf("decrypt: %v", err)
			}
			// And back to never.
			if got, err := e2.SetExpiry(k.Fingerprint, "pw", nil, 0); err != nil || got.Expires != 0 {
				t.Fatalf("never: %v %d", err, got.Expires)
			}
		})
	}
}

// A key whose primary secret is on a card is re-signed by the card.
func TestSetExpiryOnCard(t *testing.T) {
	e, info, sim := moveToCard(t, "curve25519")
	c, ck := cardKeys(t, sim, info, context.Background())
	// The primary key is the signing slot in moveToCard.
	ck.Keys[info.Fingerprint] = ck.Keys[info.Subkeys[0].Fingerprint]
	if err := c.VerifyPIN(context.Background(), 0x81, "123456"); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(48 * time.Hour).Unix()
	got, err := e.SetExpiry(info.Fingerprint, "", ck, at)
	if err != nil {
		t.Fatal(err)
	}
	if got.Expires != at || got.HasSecret || !got.OnCard {
		t.Fatalf("after: %+v", got)
	}
	if sim.Signs < 2 {
		t.Fatalf("card signatures: %d", sim.Signs)
	}
}

func TestSetExpiryGnuPG(t *testing.T) {
	e := newEngine(t)
	k := gen(t, e, "Gexp", "", "curve25519")
	at := time.Now().Add(400 * 24 * time.Hour).Unix()
	if _, err := e.SetExpiry(k.Fingerprint, "", nil, at); err != nil {
		t.Fatal(err)
	}
	pub, _ := e.Export(k.Fingerprint, false, true)
	g := newGPG(t)
	g.run(pub, "--import")
	out := string(g.run(nil, "--with-colons", "--check-signatures", k.Fingerprint))
	want := strconv.FormatInt(at, 10)
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, ":")
		if (f[0] == "pub" || f[0] == "sub") && f[6] != want {
			t.Fatalf("gpg expiry %q, want %s:\n%s", f[6], want, out)
		}
		if f[0] == "sig" && f[1] == "-" {
			t.Fatalf("bad signature:\n%s", out)
		}
	}
}
