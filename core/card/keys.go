package card

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
)

const (
	algRSA   = 0x01
	algECDH  = 0x12
	algECDSA = 0x13
	algEdDSA = 0x16
)

var curveNames = map[string]string{
	"2a8648ce3d030107":     "NIST P-256",
	"2b81040022":           "NIST P-384",
	"2b81040023":           "NIST P-521",
	"2b8104000a":           "secp256k1",
	"2b2403030208010107":   "brainpoolP256r1",
	"2b240303020801010b":   "brainpoolP384r1",
	"2b240303020801010d":   "brainpoolP512r1",
	"2b06010401da470f01":   "Ed25519",
	"2b060104019755010501": "Cv25519",
	"2b656f":               "X448",
	"2b6571":               "Ed448",
}

// attrOID returns the curve OID of EC algorithm attributes, without the
// trailing import-format byte some cards add.
func attrOID(a []byte) []byte {
	oid := a[1:]
	if n := len(oid); n > 0 && oid[n-1] == 0xFF {
		oid = oid[:n-1]
	}
	return oid
}

func algorithmName(a []byte) string {
	if len(a) == 0 {
		return ""
	}
	switch a[0] {
	case algRSA:
		if len(a) >= 3 {
			return fmt.Sprintf("RSA %d", int(a[1])<<8|int(a[2]))
		}
		return "RSA"
	case algECDH, algECDSA, algEdDSA:
		oid := hex.EncodeToString(attrOID(a))
		if n, ok := curveNames[oid]; ok {
			return n
		}
		return "EC " + oid
	}
	return fmt.Sprintf("algorithm %d", a[0])
}

// ReadPublicKey reads a slot's public key as a Go key: *rsa.PublicKey,
// *ecdsa.PublicKey, ed25519.PublicKey, or the raw point ([]byte) for
// ECDH on Cv25519 and X448.
func (c *Card) ReadPublicKey(ctx context.Context, s Slot, attrs []byte) (crypto.PublicKey, error) {
	objs, err := c.PublicKey(ctx, s)
	if err != nil {
		return nil, err
	}
	if len(attrs) == 0 {
		return nil, errors.New("card: unknown key algorithm")
	}
	if attrs[0] == algRSA {
		n, e := objs[0x81], objs[0x82]
		if len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("card: bad RSA public key")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	}
	pt := objs[0x86]
	switch curveNames[hex.EncodeToString(attrOID(attrs))] {
	case "Ed25519":
		if len(pt) == 33 && pt[0] == 0x40 {
			pt = pt[1:]
		}
		if len(pt) != ed25519.PublicKeySize {
			return nil, errors.New("card: bad Ed25519 public key")
		}
		return ed25519.PublicKey(pt), nil
	case "Cv25519", "X448":
		if len(pt) > 0 && pt[0] == 0x40 && (len(pt) == 33 || len(pt) == 57) {
			pt = pt[1:]
		}
		return pt, nil
	case "NIST P-256", "NIST P-384", "NIST P-521":
		curve := map[string]elliptic.Curve{"NIST P-256": elliptic.P256(), "NIST P-384": elliptic.P384(), "NIST P-521": elliptic.P521()}[curveNames[hex.EncodeToString(attrOID(attrs))]]
		x, y := elliptic.Unmarshal(curve, pt) //nolint:staticcheck // the card gives an uncompressed point
		if x == nil {
			return nil, errors.New("card: bad EC public key")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	}
	return pt, nil
}

// Signer signs with the card's signature key. PW1 must have been
// verified in mode 0x81 first (and again for each signature when the
// card says PINForEach).
type Signer struct {
	Card *Card
	Ctx  context.Context
	Pub  crypto.PublicKey
	// PIN, when set, is verified before each signature, for cards whose
	// PIN is good for one signature only.
	PIN string
}

func (s *Signer) Public() crypto.PublicKey { return s.Pub }

// Sign follows the crypto.Signer conventions: ECDSA signatures are ASN.1,
// RSA ones PKCS #1 v1.5, Ed25519 signs digest as the message.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.PIN != "" {
		if err := s.Card.VerifyPIN(s.Ctx, PW1Sign, s.PIN); err != nil {
			return nil, err
		}
	}
	switch pub := s.Pub.(type) {
	case ed25519.PublicKey:
		sig, err := s.Card.signRaw(s.Ctx, digest)
		if err != nil {
			return nil, err
		}
		if len(sig) != ed25519.SignatureSize {
			return nil, fmt.Errorf("card: Ed25519 signature of %d bytes", len(sig))
		}
		return sig, nil
	case *ecdsa.PublicKey:
		sig, err := s.Card.signRaw(s.Ctx, digest)
		if err != nil {
			return nil, err
		}
		size := (pub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return nil, fmt.Errorf("card: ECDSA signature of %d bytes", len(sig))
		}
		return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])})
	case *rsa.PublicKey:
		prefix, ok := digestInfoPrefix[opts.HashFunc()]
		if !ok {
			return nil, fmt.Errorf("card: unsupported hash %v for RSA", opts.HashFunc())
		}
		return s.Card.signRaw(s.Ctx, append(append([]byte{}, prefix...), digest...))
	}
	return nil, errors.New("card: unsupported signing key")
}

// DigestInfo DER prefixes (RFC 8017 §9.2, note 1).
var digestInfoPrefix = map[crypto.Hash][]byte{
	crypto.SHA1:   {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14},
	crypto.SHA224: {0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c},
	crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
	crypto.SHA384: {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30},
	crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
}

// RSADecrypter decrypts with the card's RSA decryption key; PW1 must have
// been verified in mode 0x82.
type RSADecrypter struct {
	Card *Card
	Ctx  context.Context
	Pub  *rsa.PublicKey
}

func (d *RSADecrypter) Public() crypto.PublicKey { return d.Pub }

// Decrypt returns the PKCS #1 v1.5 unpadded message, as rsa.PrivateKey does.
func (d *RSADecrypter) Decrypt(_ io.Reader, ct []byte, _ crypto.DecrypterOpts) ([]byte, error) {
	return d.Card.decipherRaw(d.Ctx, append([]byte{0x00}, ct...)) // 00: padding indicator
}

// Decapsulator runs ECDH on the card's decryption key, for
// go-crypto's ecdh.Decapsulator; PW1 must have been verified in mode 0x82.
type Decapsulator struct {
	Card *Card
	Ctx  context.Context
}

// Decaps sends the ephemeral point (native format) and returns the shared secret.
func (d *Decapsulator) Decaps(ephemeral []byte) ([]byte, error) {
	in := encodeTLV(0xA6, encodeTLV(0x7F49, encodeTLV(0x86, ephemeral)))
	return d.Card.decipherRaw(d.Ctx, in)
}

// SlotPublicKey reads the public key of a slot described in info.
func (c *Card) SlotPublicKey(ctx context.Context, info *Info, s Slot) (crypto.PublicKey, error) {
	ks := info.Key(s)
	if ks == nil || !ks.Present {
		return nil, ErrNotFound
	}
	return c.ReadPublicKey(ctx, s, ks.attrs)
}

// Keys builds the card's secret operations for the sign and decrypt
// slots, by key fingerprint, for engine.CardKeys. ctx bounds every
// operation made through them.
func (c *Card) Keys(ctx context.Context, info *Info) (map[string]any, error) {
	out := map[string]any{}
	for _, s := range []Slot{SlotSign, SlotDecrypt} {
		ks := info.Key(s)
		if ks == nil || !ks.Present || ks.Fingerprint == "" {
			continue
		}
		pub, err := c.SlotPublicKey(ctx, info, s)
		if err != nil {
			return nil, fmt.Errorf("card: %s key: %w", s, err)
		}
		switch {
		case s == SlotSign:
			out[ks.Fingerprint] = &Signer{Card: c, Ctx: ctx, Pub: pub}
		case ks.attrs[0] == algRSA:
			out[ks.Fingerprint] = &RSADecrypter{Card: c, Ctx: ctx, Pub: pub.(*rsa.PublicKey)}
		default:
			out[ks.Fingerprint] = &Decapsulator{Card: c, Ctx: ctx}
		}
	}
	return out, nil
}
