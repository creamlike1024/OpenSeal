package cardsim

// Simulates a smart card: the secret scalars live only inside opaque types
// that expose crypto.Signer and ecdh.Decapsulator, as a card driver would.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"io"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	pgp "github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

type cardSigner struct {
	priv  ed25519.PrivateKey
	calls int
}

func (c *cardSigner) Public() crypto.PublicKey { return c.priv.Public() }
func (c *cardSigner) Sign(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	c.calls++
	return ed25519.Sign(c.priv, msg), nil // PSO:COMPUTE DIGITAL SIGNATURE
}

type cardDecrypter struct {
	priv  *ecdh.PrivateKey
	calls int
}

func (c *cardDecrypter) Decaps(ephemeral []byte) ([]byte, error) {
	c.calls++
	return c.priv.GetCurve().Decaps(ephemeral, c.priv.D) // PSO:DECIPHER
}

func TestCardKeys(t *testing.T) {
	h := pgp.PGPWithProfile(profile.Default())
	key, err := h.KeyGeneration().AddUserId("Card", "card@example.com").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := key.ToPublic()
	ent := key.GetEntity()

	// Swap the in-memory secrets for card stand-ins.
	sig := &cardSigner{priv: ed25519.NewKeyFromSeed(ent.PrivateKey.PrivateKey.(*eddsa.PrivateKey).D)}
	ent.PrivateKey.PrivateKey = sig
	sub := ent.Subkeys[0].PrivateKey
	dec := &cardDecrypter{priv: sub.PrivateKey.(*ecdh.PrivateKey)}
	sub.PrivateKey = dec

	pubRing, _ := pgp.NewKeyRing(pub)
	data := []byte("signed and decrypted by the card")

	// Sign with the card, verify with the public key.
	sh, err := h.Sign().SigningKey(key).Detached().New()
	if err != nil {
		t.Fatal(err)
	}
	s, err := sh.Sign(data, pgp.Armor)
	if err != nil {
		t.Fatal("sign:", err)
	}
	vh, _ := h.Verify().VerificationKeys(pubRing).New()
	if vr, err := vh.VerifyDetached(data, s, pgp.Armor); err != nil || vr.SignatureError() != nil {
		t.Fatalf("verify: %v %v", err, vr.SignatureError())
	}

	// Encrypt to the public key, decrypt with the card.
	eh, _ := h.Encryption().Recipients(pubRing).New()
	ct, err := eh.Encrypt(data)
	if err != nil {
		t.Fatal(err)
	}
	ctb, _ := ct.Armor()
	dh, err := h.Decryption().DecryptionKey(key).New()
	if err != nil {
		t.Fatal("decryption handle:", err)
	}
	res, err := dh.Decrypt([]byte(ctb), pgp.Armor)
	if err != nil {
		t.Fatal("decrypt:", err)
	}
	if !bytes.Equal(res.Bytes(), data) {
		t.Fatal("plaintext mismatch")
	}
	if sig.calls != 1 || dec.calls != 1 {
		t.Fatalf("card calls: sign %d decaps %d", sig.calls, dec.calls)
	}
}
