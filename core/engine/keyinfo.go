package engine

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// UserID is one user ID of a key.
type UserID struct {
	Raw     string `json:"raw"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Comment string `json:"comment,omitempty"`
	Primary bool   `json:"primary"`
	Revoked bool   `json:"revoked"`
}

// SubkeyInfo describes the primary key or one subkey.
type SubkeyInfo struct {
	Fingerprint string `json:"fingerprint"`
	KeyID       string `json:"keyId"`
	Algorithm   string `json:"algorithm"`
	Created     int64  `json:"created"`
	Expires     int64  `json:"expires"` // 0: never
	CanSign     bool   `json:"canSign"`
	CanEncrypt  bool   `json:"canEncrypt"`
	CanAuth     bool   `json:"canAuth"`
	CanCertify  bool   `json:"canCertify"`
	Revoked     bool   `json:"revoked"`
	Expired     bool   `json:"expired"`
	HasSecret   bool   `json:"hasSecret"`
	OnCard      bool   `json:"onCard"` // secret part is a stub (e.g. moved to a smart card)
	CardSerial  string `json:"cardSerial,omitempty"`
}

// KeyInfo describes a key (certificate) in the store.
type KeyInfo struct {
	Fingerprint string       `json:"fingerprint"`
	KeyID       string       `json:"keyId"`
	Version     int          `json:"version"`
	Algorithm   string       `json:"algorithm"`
	Created     int64        `json:"created"`
	Expires     int64        `json:"expires"`
	Revoked     bool         `json:"revoked"`
	Expired     bool         `json:"expired"`
	HasSecret   bool         `json:"hasSecret"`
	Protected   bool         `json:"protected"` // secret key is passphrase-protected
	OnCard      bool         `json:"onCard"`    // some secret part lives on a smart card
	CardSerial  string       `json:"cardSerial,omitempty"`
	CanSign     bool         `json:"canSign"`
	CanEncrypt  bool         `json:"canEncrypt"`
	UserIDs     []UserID     `json:"userIds"`
	Subkeys     []SubkeyInfo `json:"subkeys"` // first entry is the primary key
}

func fingerprintHex(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }

func algoName(pk *packet.PublicKey) string {
	bits := func() string {
		if n, err := pk.BitLength(); err == nil {
			return fmt.Sprintf(" %d", n)
		}
		return ""
	}
	curve := func(def string) string {
		c, err := pk.Curve()
		if err != nil {
			return def
		}
		switch c {
		case packet.Curve25519:
			if pk.PubKeyAlgo == packet.PubKeyAlgoECDH {
				return "Cv25519"
			}
			return "Ed25519"
		case packet.Curve448:
			if pk.PubKeyAlgo == packet.PubKeyAlgoECDH {
				return "Cv448"
			}
			return "Ed448"
		}
		return string(c)
	}
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		return "RSA" + bits()
	case packet.PubKeyAlgoDSA:
		return "DSA" + bits()
	case packet.PubKeyAlgoElGamal:
		return "ElGamal" + bits()
	case packet.PubKeyAlgoECDSA:
		return "ECDSA " + curve("")
	case packet.PubKeyAlgoECDH:
		return "ECDH " + curve("")
	case packet.PubKeyAlgoEdDSA:
		return curve("EdDSA")
	case packet.PubKeyAlgoX25519:
		return "X25519"
	case packet.PubKeyAlgoX448:
		return "X448"
	case packet.PubKeyAlgoEd25519:
		return "Ed25519"
	case packet.PubKeyAlgoEd448:
		return "Ed448"
	case packet.PubKeyAlgoMlkem768X25519:
		return "ML-KEM-768+X25519"
	case packet.PubKeyAlgoMlkem1024X448:
		return "ML-KEM-1024+X448"
	case packet.PubKeyAlgoMldsa65Ed25519:
		return "ML-DSA-65+Ed25519"
	case packet.PubKeyAlgoMldsa87Ed448:
		return "ML-DSA-87+Ed448"
	}
	return fmt.Sprintf("Algo %d", pk.PubKeyAlgo)
}

func lifetimeEnd(created time.Time, sig *packet.Signature) int64 {
	if sig == nil || sig.KeyLifetimeSecs == nil || *sig.KeyLifetimeSecs == 0 {
		return 0
	}
	return created.Unix() + int64(*sig.KeyLifetimeSecs)
}

func applyFlags(s *SubkeyInfo, sig *packet.Signature, pk *packet.PublicKey) {
	if sig != nil && sig.FlagsValid {
		s.CanSign = sig.FlagSign
		s.CanEncrypt = sig.FlagEncryptCommunications || sig.FlagEncryptStorage
		s.CanAuth = sig.FlagAuthenticate
		s.CanCertify = sig.FlagCertify
		return
	}
	// No flags: infer from the algorithm.
	s.CanSign = pk.CanSign()
	s.CanEncrypt = !pk.CanSign() || pk.PubKeyAlgo == packet.PubKeyAlgoRSA
}

func isStub(priv *packet.PrivateKey) bool { return priv != nil && priv.Dummy() }

// Describe builds the KeyInfo of a key.
func Describe(k *crypto.Key) KeyInfo {
	e := k.GetEntity()
	now := time.Now()
	pk := e.PrimaryKey
	info := KeyInfo{
		Fingerprint: fingerprintHex(pk.Fingerprint),
		KeyID:       strings.ToUpper(pk.KeyIdString()),
		Version:     pk.Version,
		Algorithm:   algoName(pk),
		Created:     pk.CreationTime.Unix(),
		Revoked:     e.Revoked(now),
		Expired:     k.IsExpired(now.Unix()),
		HasSecret:   k.IsPrivate(),
		CanSign:     k.CanVerify(now.Unix()),
		CanEncrypt:  k.CanEncrypt(now.Unix()),
	}
	if info.HasSecret {
		if locked, err := k.IsLocked(); err == nil {
			info.Protected = locked
		}
	}
	selfSig, _ := e.PrimarySelfSignature(now, nil)
	info.Expires = lifetimeEnd(pk.CreationTime, selfSig)

	primary := SubkeyInfo{
		Fingerprint: info.Fingerprint,
		KeyID:       info.KeyID,
		Algorithm:   info.Algorithm,
		Created:     info.Created,
		Expires:     info.Expires,
		Revoked:     info.Revoked,
		Expired:     info.Expired,
		HasSecret:   e.PrivateKey != nil && !isStub(e.PrivateKey),
		OnCard:      isStub(e.PrivateKey),
	}
	applyFlags(&primary, selfSig, pk)
	info.Subkeys = append(info.Subkeys, primary)

	for i := range e.Subkeys {
		sk := &e.Subkeys[i]
		sig, _ := sk.LatestValidBindingSignature(now, nil)
		s := SubkeyInfo{
			Fingerprint: fingerprintHex(sk.PublicKey.Fingerprint),
			KeyID:       strings.ToUpper(sk.PublicKey.KeyIdString()),
			Algorithm:   algoName(sk.PublicKey),
			Created:     sk.PublicKey.CreationTime.Unix(),
			Expires:     lifetimeEnd(sk.PublicKey.CreationTime, sig),
			HasSecret:   sk.PrivateKey != nil && !isStub(sk.PrivateKey),
			OnCard:      isStub(sk.PrivateKey),
		}
		if sig == nil {
			s.Revoked = sk.Revoked(nil, now) || len(sk.Revocations) > 0
		} else {
			s.Revoked = sk.Revoked(sig, now)
			s.Expired = sk.Expired(sig, now)
		}
		applyFlags(&s, sig, sk.PublicKey)
		info.Subkeys = append(info.Subkeys, s)
	}

	_, prim := e.PrimaryIdentity(now, nil)
	for name, id := range e.Identities {
		u := UserID{Raw: name, Primary: prim != nil && prim.Name == name}
		if id.UserId != nil {
			u.Name, u.Email, u.Comment = id.UserId.Name, id.UserId.Email, id.UserId.Comment
		}
		if cert, err := id.LatestValidSelfCertification(now, nil); err == nil {
			u.Revoked = id.Revoked(cert, now, nil)
		}
		info.UserIDs = append(info.UserIDs, u)
	}
	sort.Slice(info.UserIDs, func(i, j int) bool {
		a, b := info.UserIDs[i], info.UserIDs[j]
		if a.Primary != b.Primary {
			return a.Primary
		}
		return a.Raw < b.Raw
	})
	return info
}

// PrimaryUserID returns the display user ID of a key info.
func (k KeyInfo) PrimaryUserID() string {
	if len(k.UserIDs) == 0 {
		return ""
	}
	return k.UserIDs[0].Raw
}
