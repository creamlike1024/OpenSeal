package engine

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/creamlike1024/openseal/core/card"
)

var (
	ErrCardUnsupportedKey = &Error{Code: "card_unsupported_key", Msg: "this key's algorithm cannot be put on a smart card"}
)

var (
	oidEd25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
	oidCv25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
)

// eccPublicPacket builds a v4 EdDSA (22) or ECDH (18) public key packet for
// a Curve25519 point and parses it: go-crypto's curve types are internal.
func eccPublicPacket(subkey bool, created time.Time, algo byte, oid, point []byte) (*packet.PublicKey, error) {
	body := []byte{4, 0, 0, 0, 0, algo, byte(len(oid))}
	binary.BigEndian.PutUint32(body[1:5], uint32(created.Unix()))
	body = append(body, oid...)
	body = append(body, 0x01, 0x07, 0x40) // MPI of 263 bits: 0x40 prefix and the point
	body = append(body, point...)
	if algo == 18 {
		body = append(body, 0x03, 0x01, 0x08, 0x07) // KDF: SHA-256, AES-128
	}
	tag := byte(6)
	if subkey {
		tag = 14
	}
	raw := append([]byte{0xC0 | tag, byte(len(body))}, body...)
	p, err := packet.Read(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	pk, ok := p.(*packet.PublicKey)
	if !ok {
		return nil, errors.New("engine: not a public key packet")
	}
	return pk, nil
}

// publicPacket turns a card's public key into an OpenPGP public key packet.
func publicPacket(subkey, decrypt bool, created time.Time, pub crypto.PublicKey) (*packet.PublicKey, error) {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		return eccPublicPacket(subkey, created, 22, oidEd25519, p)
	case []byte:
		if decrypt && len(p) == 32 {
			return eccPublicPacket(subkey, created, 18, oidCv25519, p)
		}
	case *rsa.PublicKey:
		pk := packet.NewRSAPublicKey(created, p)
		pk.IsSubkey = subkey
		return pk, nil
	}
	return nil, ErrCardUnsupportedKey
}

// CardCertRequest describes a key whose three parts live on a card.
type CardCertRequest struct {
	Name, Email string
	Created     time.Time
	ExpiresIn   int64            // seconds; 0: never
	Sign        crypto.Signer    // the card's signature key: becomes the primary key
	DecryptPub  crypto.PublicKey // the card's decryption key
	AuthPub     crypto.PublicKey // the card's authentication key, or nil
}

// CardCert is a certificate built for a card, with each slot's fingerprint.
type CardCert struct {
	Public       []byte // binary transferable public key
	Fingerprints [3][]byte
}

// BuildCardCert makes a v4 certificate: primary (certify, sign) from the
// card's signature key, an encryption subkey and an authentication
// subkey, every self-signature made by the card.
func BuildCardCert(r CardCertRequest) (*CardCert, error) {
	created := r.Created.Truncate(time.Second)
	primaryPub, err := publicPacket(false, false, created, r.Sign.Public())
	if err != nil {
		return nil, err
	}
	priv := &packet.PrivateKey{PublicKey: *primaryPub, PrivateKey: r.Sign}
	cfg := &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return created }}

	newSig := func(t packet.SignatureType) *packet.Signature {
		return &packet.Signature{
			Version: 4, SigType: t, PubKeyAlgo: primaryPub.PubKeyAlgo, Hash: crypto.SHA256,
			CreationTime: created, IssuerKeyId: &primaryPub.KeyId, IssuerKeyVersion: 4,
			IssuerFingerprint: primaryPub.Fingerprint,
		}
	}
	var lifetime *uint32
	if r.ExpiresIn > 0 {
		l := uint32(r.ExpiresIn)
		lifetime = &l
	}

	var out bytes.Buffer
	if err := primaryPub.Serialize(&out); err != nil {
		return nil, err
	}
	uid := packet.NewUserId(strings.TrimSpace(r.Name), "", strings.TrimSpace(r.Email))
	if uid == nil {
		return nil, wrap(ErrInvalidInput, errors.New("bad name or email"))
	}
	if err := uid.Serialize(&out); err != nil {
		return nil, err
	}
	self := newSig(packet.SigTypePositiveCert)
	primaryID := true
	self.IsPrimaryId = &primaryID
	self.FlagsValid, self.FlagCertify, self.FlagSign = true, true, true
	self.KeyLifetimeSecs = lifetime
	self.SEIPDv1 = true
	self.PreferredSymmetric = []uint8{uint8(packet.CipherAES256), uint8(packet.CipherAES128)}
	self.PreferredHash = []uint8{10, 8} // SHA-512, SHA-256
	self.PreferredCompression = []uint8{uint8(packet.CompressionNone), uint8(packet.CompressionZLIB)}
	if err := self.SignUserId(uid.Id, primaryPub, priv, cfg); err != nil {
		return nil, fmt.Errorf("signing the user ID: %w", err)
	}
	if err := self.Serialize(&out); err != nil {
		return nil, err
	}

	cert := &CardCert{}
	cert.Fingerprints[0] = primaryPub.Fingerprint
	subs := []struct {
		slot int
		pub  crypto.PublicKey
	}{{1, r.DecryptPub}, {2, r.AuthPub}}
	for _, s := range subs {
		if s.pub == nil {
			continue
		}
		sub, err := publicPacket(true, s.slot == 1, created, s.pub)
		if err != nil {
			return nil, err
		}
		if err := sub.Serialize(&out); err != nil {
			return nil, err
		}
		bind := newSig(packet.SigTypeSubkeyBinding)
		bind.FlagsValid = true
		if s.slot == 1 {
			bind.FlagEncryptCommunications, bind.FlagEncryptStorage = true, true
		} else {
			bind.FlagAuthenticate = true
		}
		bind.KeyLifetimeSecs = lifetime
		if err := bind.SignKey(sub, priv, cfg); err != nil {
			return nil, fmt.Errorf("signing a subkey binding: %w", err)
		}
		if err := bind.Serialize(&out); err != nil {
			return nil, err
		}
		cert.Fingerprints[s.slot] = sub.Fingerprint
	}
	cert.Public = out.Bytes()
	return cert, nil
}

// CardImport is one key part to write into a card slot.
type CardImport struct {
	Slot        card.Slot
	Fingerprint []byte
	Created     time.Time
	Secret      card.ImportSecret
}

// CardImports unlocks a stored key and returns its parts for the card's
// slots: the signing key, the encryption subkey and an authentication
// subkey, as GnuPG's keytocard places them.
func (e *Engine) CardImports(fpr, passphrase string) ([]CardImport, error) {
	k, err := e.unlock(fpr, passphrase)
	if err != nil {
		return nil, err
	}
	if k.GetVersion() != 4 {
		k.ClearPrivateParams()
		return nil, &Error{Code: "card_unsupported_key", Msg: "only OpenPGP v4 keys fit on a smart card"}
	}
	ent := k.GetEntity()
	now := time.Now()
	var out []CardImport
	add := func(slot card.Slot, priv *packet.PrivateKey) error {
		if priv == nil || priv.Dummy() || priv.PrivateKey == nil {
			return ErrNoSecret
		}
		ci := CardImport{Slot: slot, Fingerprint: priv.PublicKey.Fingerprint, Created: priv.PublicKey.CreationTime}
		switch p := priv.PrivateKey.(type) {
		case *eddsa.PrivateKey:
			if len(p.D) != ed25519.SeedSize || slot == card.SlotDecrypt {
				return ErrCardUnsupportedKey
			}
			ci.Secret.Ed25519 = append([]byte(nil), p.D...)
		case *ecdh.PrivateKey:
			if len(p.D) != 32 || slot != card.SlotDecrypt {
				return ErrCardUnsupportedKey
			}
			if c, err := priv.PublicKey.Curve(); err != nil || c != packet.Curve25519 {
				return ErrCardUnsupportedKey
			}
			ci.Secret.Cv25519 = reverse(p.D) // native little-endian → OpenPGP big-endian
		case *rsa.PrivateKey:
			ci.Secret.RSA = p
		default:
			return ErrCardUnsupportedKey
		}
		out = append(out, ci)
		return nil
	}
	if sk, ok := ent.SigningKey(now, nil); ok {
		if err := add(card.SlotSign, sk.PrivateKey); err != nil {
			return nil, err
		}
	}
	if ek, ok := ent.EncryptionKey(now, nil); ok {
		if err := add(card.SlotDecrypt, ek.PrivateKey); err != nil {
			return nil, err
		}
	}
	for i := range ent.Subkeys {
		s := &ent.Subkeys[i]
		if sig, err := s.LatestValidBindingSignature(now, nil); err == nil && sig.FlagsValid && sig.FlagAuthenticate {
			if err := add(card.SlotAuth, s.PrivateKey); err != nil {
				return nil, err
			}
			break
		}
	}
	if len(out) == 0 {
		return nil, ErrNoSecret
	}
	return out, nil
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}
