package card

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	insChangeRef  = 0x24
	insResetRetry = 0x2C
	insPutData    = 0xDA
	insPutDataOdd = 0xDB
	insTerminate  = 0xE6
	insActivate   = 0x44
)

// PIN references.
const (
	PW1Sign  = 0x81 // user PIN, for signing
	PW1Other = 0x82 // user PIN, for decryption and authentication
	PW3      = 0x83 // admin PIN
)

// Minimum PIN lengths of the specification.
const (
	MinUserPIN  = 6
	MinAdminPIN = 8
)

// ErrKDF is returned for PIN operations on a card with the KDF-DO set,
// whose PINs must be hashed first; not supported yet.
var ErrKDF = errors.New("card: PIN KDF is enabled on this card; not supported")

func (c *Card) checkKDF(ctx context.Context) error {
	kdf, err := c.getData(ctx, 0x00F9)
	if err != nil {
		return nil // no KDF-DO: plain PINs
	}
	objs, err := parseTLV(kdf)
	if err != nil {
		return nil
	}
	if alg, ok := find(objs, 0x81); ok && len(alg) == 1 && alg[0] != 0x00 {
		return ErrKDF
	}
	return nil
}

// VerifyAdmin presents PW3.
func (c *Card) VerifyAdmin(ctx context.Context, pin string) error {
	return c.VerifyPIN(ctx, PW3, pin)
}

// ChangePIN changes PW1 (ref PW1Sign) or PW3 (ref PW3).
func (c *Card) ChangePIN(ctx context.Context, ref byte, old, new string) error {
	if err := c.checkKDF(ctx); err != nil {
		return err
	}
	if ref == PW1Sign && len(new) < MinUserPIN || ref == PW3 && len(new) < MinAdminPIN {
		return fmt.Errorf("card: new PIN too short")
	}
	_, err := c.command(ctx, insChangeRef, 0x00, ref, []byte(old+new))
	return err
}

// UnblockPIN sets a new PW1: with the reset code, or, when resetCode is
// empty, after the admin PIN was verified.
func (c *Card) UnblockPIN(ctx context.Context, resetCode, newPIN string) error {
	if err := c.checkKDF(ctx); err != nil {
		return err
	}
	if len(newPIN) < MinUserPIN {
		return fmt.Errorf("card: new PIN too short")
	}
	if resetCode != "" {
		_, err := c.command(ctx, insResetRetry, 0x00, 0x81, []byte(resetCode+newPIN))
		return err
	}
	_, err := c.command(ctx, insResetRetry, 0x02, 0x81, []byte(newPIN))
	return err
}

// FactoryReset erases the OpenPGP application: keys, PINs (back to
// 123456 and 12345678) and data. The admin PIN must have been verified.
func (c *Card) FactoryReset(ctx context.Context) error {
	if _, err := c.command(ctx, insTerminate, 0x00, 0x00, nil); err != nil {
		return err
	}
	// Some cards answer ACTIVATE only after a reselect.
	if _, err := c.command(ctx, insActivate, 0x00, 0x00, nil); err != nil {
		return err
	}
	_, err := c.command(ctx, insSelect, 0x04, 0x00, openPGPAID)
	return err
}

func (c *Card) putData(ctx context.Context, tag uint16, value []byte) error {
	_, err := c.command(ctx, insPutData, byte(tag>>8), byte(tag), value)
	return err
}

// SetCardholder sets the name, given as "Given Names" and "Surname".
func (c *Card) SetCardholder(ctx context.Context, given, surname string) error {
	name := strings.ReplaceAll(surname, " ", "<") + "<<" + strings.ReplaceAll(given, " ", "<")
	if surname == "" {
		name = strings.ReplaceAll(given, " ", "<")
	}
	return c.putData(ctx, 0x005B, []byte(name))
}

// Algorithm attributes.
var (
	oidEd25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
	oidCv25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
)

// AttrsEd25519, AttrsCv25519 and AttrsRSA build algorithm attributes.
func AttrsEd25519() []byte { return append([]byte{algEdDSA}, oidEd25519...) }
func AttrsCv25519() []byte { return append([]byte{algECDH}, oidCv25519...) }
func AttrsRSA(bits, exponentBits int) []byte {
	return []byte{algRSA, byte(bits >> 8), byte(bits), byte(exponentBits >> 8), byte(exponentBits), 0x00}
}

// SetAttributes sets a slot's algorithm. The admin PIN must have been verified.
func (c *Card) SetAttributes(ctx context.Context, s Slot, attrs []byte) error {
	return c.putData(ctx, uint16(0xC0+byte(s)), attrs)
}

// SetRSAAttributes sets RSA attributes, trying the exponent lengths cards
// use (17 bits on YubiKey, 32 in GnuPG's default); returns the one taken.
func (c *Card) SetRSAAttributes(ctx context.Context, s Slot, bits int, current []byte) (int, error) {
	if len(current) >= 6 && current[0] == algRSA && int(current[1])<<8|int(current[2]) == bits && current[5] == 0x00 {
		return int(current[3])<<8 | int(current[4]), nil
	}
	var err error
	for _, eb := range []int{17, 32} {
		if err = c.SetAttributes(ctx, s, AttrsRSA(bits, eb)); err == nil {
			return eb, nil
		}
	}
	return 0, err
}

// Generate makes a new key pair on the card in a slot whose attributes
// are already set, and returns the public key. The admin PIN must have
// been verified. RSA keys may take minutes.
func (c *Card) Generate(ctx context.Context, s Slot, attrs []byte) (crypto.PublicKey, error) {
	if _, err := c.command(ctx, insGenAsym, 0x80, 0x00, []byte{s.crt(), 0x00}); err != nil {
		return nil, err
	}
	return c.ReadPublicKey(ctx, s, attrs)
}

// SetKeyMeta writes a slot's fingerprint and creation time, which the
// card reports and OpenPGP software matches keys by. The admin PIN must
// have been verified.
func (c *Card) SetKeyMeta(ctx context.Context, s Slot, fingerprint []byte, created time.Time) error {
	if len(fingerprint) != 20 {
		return fmt.Errorf("card: fingerprint of %d bytes (only v4 keys fit a card)", len(fingerprint))
	}
	if err := c.putData(ctx, uint16(0xC6+byte(s)), fingerprint); err != nil {
		return err
	}
	ts := make([]byte, 4)
	binary.BigEndian.PutUint32(ts, uint32(created.Unix()))
	return c.putData(ctx, uint16(0xCD+byte(s)), ts)
}

// ImportSecret is a private key to put on a card.
type ImportSecret struct {
	// Ed25519 seed (32 bytes), Cv25519 scalar (32 bytes, big-endian as
	// OpenPGP stores it), or an RSA key.
	Ed25519 []byte
	Cv25519 []byte
	RSA     *rsa.PrivateKey
}

// Import writes a private key into a slot, setting its attributes, and
// checks that the card derives the expected public key. The admin PIN
// must have been verified.
func (c *Card) Import(ctx context.Context, s Slot, k ImportSecret, info *Info) error {
	var current []byte
	if ks := info.Key(s); ks != nil {
		current = ks.attrs
	}
	switch {
	case k.Ed25519 != nil:
		if err := c.SetAttributes(ctx, s, AttrsEd25519()); err != nil {
			return err
		}
		if err := c.importECC(ctx, s, k.Ed25519); err != nil {
			return err
		}
		want := ed25519.NewKeyFromSeed(k.Ed25519).Public().(ed25519.PublicKey)
		return c.checkPublic(ctx, s, AttrsEd25519(), func(p crypto.PublicKey) bool {
			got, ok := p.(ed25519.PublicKey)
			return ok && got.Equal(want)
		})
	case k.Cv25519 != nil:
		if err := c.SetAttributes(ctx, s, AttrsCv25519()); err != nil {
			return err
		}
		want, err := x25519Public(k.Cv25519)
		if err != nil {
			return err
		}
		match := func(p crypto.PublicKey) bool { b, ok := p.([]byte); return ok && bytes.Equal(b, want) }
		// Cards differ on the scalar's byte order: try OpenPGP's
		// big-endian first, then native little-endian.
		for _, scalar := range [][]byte{k.Cv25519, reversed(k.Cv25519)} {
			if err := c.importECC(ctx, s, scalar); err != nil {
				return err
			}
			if err := c.checkPublic(ctx, s, AttrsCv25519(), match); err == nil {
				return nil
			} else if !errors.Is(err, errPublicMismatch) {
				return err
			}
		}
		return errPublicMismatch
	case k.RSA != nil:
		bits := k.RSA.N.BitLen()
		eb, err := c.SetRSAAttributes(ctx, s, bits, current)
		if err != nil {
			return err
		}
		if err := c.importRSA(ctx, s, k.RSA, bits, eb); err != nil {
			return err
		}
		return c.checkPublic(ctx, s, AttrsRSA(bits, eb), func(p crypto.PublicKey) bool {
			got, ok := p.(*rsa.PublicKey)
			return ok && got.N.Cmp(k.RSA.N) == 0
		})
	}
	return errors.New("card: nothing to import")
}

var errPublicMismatch = errors.New("card: the card's public key does not match the imported key")

func (c *Card) checkPublic(ctx context.Context, s Slot, attrs []byte, ok func(crypto.PublicKey) bool) error {
	pub, err := c.ReadPublicKey(ctx, s, attrs)
	if err != nil {
		return nil // cards that can't show an imported key's public part: trust the import
	}
	if !ok(pub) {
		return errPublicMismatch
	}
	return nil
}

// Extended header list (OpenPGP card 3.4, 4.4.3.12).
func extendedHeader(s Slot, template, data []byte) []byte {
	return encodeTLV(0x4D, bytes.Join([][]byte{{s.crt(), 0x00}, encodeTLV(0x7F48, template), encodeTLV(0x5F48, data)}, nil))
}

func (c *Card) importECC(ctx context.Context, s Slot, scalar []byte) error {
	tmpl := append([]byte{0x92}, encodeLen(len(scalar))...)
	_, err := c.command(ctx, insPutDataOdd, 0x3F, 0xFF, extendedHeader(s, tmpl, scalar))
	return err
}

func (c *Card) importRSA(ctx context.Context, s Slot, k *rsa.PrivateKey, bits, exponentBits int) error {
	if len(k.Primes) != 2 {
		return errors.New("card: RSA keys with more than two primes do not fit a card")
	}
	pad := func(x *big.Int, n int) []byte { return x.FillBytes(make([]byte, n)) }
	e := pad(big.NewInt(int64(k.E)), (exponentBits+7)/8)
	p, q := pad(k.Primes[0], bits/16), pad(k.Primes[1], bits/16)
	var tmpl []byte
	for i, part := range [][]byte{e, p, q} {
		tmpl = append(tmpl, byte(0x91+i))
		tmpl = append(tmpl, encodeLen(len(part))...)
	}
	_, err := c.command(ctx, insPutDataOdd, 0x3F, 0xFF, extendedHeader(s, tmpl, bytes.Join([][]byte{e, p, q}, nil)))
	return err
}

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// x25519Public derives the public point of an OpenPGP Cv25519 secret
// (big-endian, the reverse of X25519's native order).
func x25519Public(secret []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(reversed(secret))
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// bogusPIN is what blocking presents: GnuPG's factory-reset uses the same.
const bogusPIN = "@@@@@@@@"

// blockPIN presents a wrong password until the card blocks it. It returns
// nil when blocked (or, by chance, verified).
func (c *Card) blockPIN(ctx context.Context, ref byte) error {
	for i := 0; i < 16; i++ {
		_, err := c.command(ctx, insVerify, 0x00, ref, []byte(bogusPIN))
		switch {
		case err == nil, errors.Is(err, ErrPINBlocked):
			return nil
		case errors.Is(err, ErrWrongPIN):
			continue
		default:
			return err
		}
	}
	return errors.New("card: the PIN did not block")
}

// FactoryResetBlocked erases the OpenPGP application without the admin
// PIN: it blocks PW3, as the specification allows TERMINATE DF then, and
// for cards that also want PW1 blocked, blocks PW1 and tries again.
// Everything on the OpenPGP application is lost.
func (c *Card) FactoryResetBlocked(ctx context.Context) error {
	if err := c.blockPIN(ctx, PW3); err != nil {
		return err
	}
	err := c.FactoryReset(ctx)
	if err == nil || !errors.Is(err, ErrSecurityStatus) && !errors.Is(err, ErrConditions) {
		return err
	}
	if err := c.blockPIN(ctx, PW1Sign); err != nil {
		return err
	}
	return c.FactoryReset(ctx)
}
