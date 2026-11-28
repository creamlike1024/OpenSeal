package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"

	"github.com/creamlike1024/openseal/core/card"
	"github.com/creamlike1024/openseal/core/card/cardtest"
)

// moveToCard generates a key, puts its secrets on a simulated card and
// leaves only the public key in a fresh store, as after keytocard.
func moveToCard(t *testing.T, algo string) (*Engine, KeyInfo, *cardtest.Card) {
	t.Helper()
	src := newEngine(t)
	info := gen(t, src, "Carol", "", algo)
	k, _ := src.get(info.Fingerprint)
	ent := k.GetEntity()
	sim := &cardtest.Card{PIN: "123456", MaxChunk: 50}
	switch p := ent.PrivateKey.PrivateKey.(type) {
	case *eddsa.PrivateKey:
		sim.Sign = ed25519.NewKeyFromSeed(p.D)
	case *rsa.PrivateKey:
		sim.Sign = p
	default:
		t.Fatalf("primary %T", p)
	}
	sim.Decrypt = ent.Subkeys[0].PrivateKey.PrivateKey
	pub, _ := src.Export(info.Fingerprint, false, false)

	e := newEngine(t)
	if _, err := e.Import(pub); err != nil {
		t.Fatal(err)
	}
	on, err := e.RegisterCard(CardBinding{Serial: "SIM1", Manufacturer: "Test",
		Fingerprints: []string{info.Subkeys[0].Fingerprint, info.Subkeys[1].Fingerprint}})
	if err != nil || len(on) != 1 || on[0].Fingerprint != info.Fingerprint {
		t.Fatalf("register: %v %+v", err, on)
	}
	got, _ := e.Get(info.Fingerprint)
	if got.HasSecret || !got.OnCard || got.CardSerial != "SIM1" || !got.Subkeys[1].OnCard {
		t.Fatalf("card key info: %+v", got)
	}
	return e, got, sim
}

func cardKeys(t *testing.T, sim *cardtest.Card, info KeyInfo, ctx context.Context) (*card.Card, *CardKeys) {
	t.Helper()
	c, err := card.Open(ctx, sim)
	if err != nil {
		t.Fatal(err)
	}
	ck := &CardKeys{Serial: "SIM1", Keys: map[string]any{}}
	switch k := sim.Sign.(type) {
	case ed25519.PrivateKey:
		ck.Keys[info.Subkeys[0].Fingerprint] = &card.Signer{Card: c, Ctx: ctx, Pub: k.Public()}
	case *rsa.PrivateKey:
		ck.Keys[info.Subkeys[0].Fingerprint] = &card.Signer{Card: c, Ctx: ctx, Pub: &k.PublicKey}
	}
	switch k := sim.Decrypt.(type) {
	case *ecdh.PrivateKey:
		ck.Keys[info.Subkeys[1].Fingerprint] = &card.Decapsulator{Card: c, Ctx: ctx}
	case *rsa.PrivateKey:
		ck.Keys[info.Subkeys[1].Fingerprint] = &card.RSADecrypter{Card: c, Ctx: ctx, Pub: &k.PublicKey}
	}
	return c, ck
}

func TestCardOperations(t *testing.T) {
	for _, algo := range []string{"curve25519", "rsa3072"} {
		t.Run(algo, func(t *testing.T) {
			ctx := context.Background()
			e, info, sim := moveToCard(t, algo)
			c, ck := cardKeys(t, sim, info, ctx)
			data := []byte("signed on the card\n")

			// No PIN yet: the card refuses.
			err := e.Sign(bytes.NewReader(data), &bytes.Buffer{}, SignOptions{Signer: info.Fingerprint, Card: ck})
			if !errors.Is(err, card.ErrSecurityStatus) {
				t.Fatalf("sign without PIN: %v", err)
			}
			if err := c.VerifyPIN(ctx, 0x81, "000000"); !errors.Is(err, card.ErrWrongPIN) {
				t.Fatalf("wrong PIN: %v", err)
			}
			if n, _ := c.PINRetries(ctx, 0x81); n != 2 {
				t.Fatalf("retries %d", n)
			}
			if err := c.VerifyPIN(ctx, 0x81, "123456"); err != nil {
				t.Fatal(err)
			}
			var sig bytes.Buffer
			if err := e.Sign(bytes.NewReader(data), &sig, SignOptions{Signer: info.Fingerprint, Card: ck, Armor: true}); err != nil {
				t.Fatal("sign:", err)
			}
			if r, err := e.VerifyDetached(bytes.NewReader(data), &sig); err != nil || r.Status != "valid" {
				t.Fatalf("verify: %v %+v", err, r)
			}

			var ct bytes.Buffer
			if err := e.Encrypt(bytes.NewReader(data), &ct, EncryptOptions{Recipients: []string{info.Fingerprint}}); err != nil {
				t.Fatal(err)
			}
			ins, _ := e.Inspect(bytes.NewReader(ct.Bytes()))
			if len(ins.Recipients) != 1 || !ins.Recipients[0].OnCard || ins.Recipients[0].CardSerial != "SIM1" {
				t.Fatalf("recipient: %+v", ins.Recipients)
			}
			if err := c.VerifyPIN(ctx, 0x82, "123456"); err != nil {
				t.Fatal(err)
			}
			var pt bytes.Buffer
			if _, err := e.Decrypt(bytes.NewReader(ct.Bytes()), &pt, DecryptOptions{Key: info.Fingerprint, Card: ck}); err != nil {
				t.Fatal("decrypt:", err)
			}
			if !bytes.Equal(pt.Bytes(), data) {
				t.Fatalf("plaintext %q", pt.String())
			}
			if sim.Signs != 1 || sim.Decrypts != 1 {
				t.Fatalf("card ops: %d signs, %d decrypts", sim.Signs, sim.Decrypts)
			}
			t.Logf("%s: %d APDUs", algo, sim.Commands)

			// Without the card, the key is still not usable locally.
			if err := e.Sign(bytes.NewReader(data), &bytes.Buffer{}, SignOptions{Signer: info.Fingerprint}); code(err) != "no_secret" {
				t.Fatalf("sign without card: %v", err)
			}
			// A card holding other keys.
			if _, err := e.cardKey(info.Fingerprint, &CardKeys{Keys: map[string]any{strings.Repeat("A", 40): nil}}); err != ErrNotOnCard {
				t.Fatalf("wrong card: %v", err)
			}
		})
	}
}
