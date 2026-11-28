package engine

import (
	stdecdh "crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"
)

// A certificate built for a card must satisfy GnuPG.
func TestCardCertGnuPG(t *testing.T) {
	_, edSign, _ := ed25519.GenerateKey(rand.Reader)
	_, edAuth, _ := ed25519.GenerateKey(rand.Reader)
	x, _ := stdecdh.X25519().GenerateKey(rand.Reader)
	rsaSign, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDec, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, req := range map[string]CardCertRequest{
		"curve25519": {Name: "Card Holder", Email: "holder@example.com", Created: time.Now(), Sign: edSign, DecryptPub: x.PublicKey().Bytes(), AuthPub: edAuth.Public()},
		"rsa":        {Name: "RSA Holder", Email: "rsa@example.com", Created: time.Now(), ExpiresIn: 86400 * 365, Sign: rsaSign, DecryptPub: &rsaDec.PublicKey},
	} {
		t.Run(name, func(t *testing.T) {
			cert, err := BuildCardCert(req)
			if err != nil {
				t.Fatal(err)
			}
			g := newGPG(t)
			g.run(cert.Public, "--import")
			out := string(g.run(nil, "--with-colons", "--check-signatures", req.Email))
			if strings.Contains(out, "sig:-:") || strings.Count(out, "sig:!:") < 2 {
				t.Fatalf("gpg signatures:\n%s", out)
			}
			t.Logf("%s: %d good self-signatures", name, strings.Count(out, "sig:!:"))
		})
	}
}
