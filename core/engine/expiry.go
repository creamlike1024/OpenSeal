package engine

import (
	"errors"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// SetExpiry gives a key and its subkeys a new expiry: expiresAt as Unix
// seconds, 0 for never. It makes new self-signatures with the secret key,
// unlocked with passphrase or on card, and adds them to the stored key,
// which stays protected as it was.
func (e *Engine) SetExpiry(fpr, passphrase string, card *CardKeys, expiresAt int64) (KeyInfo, error) {
	k, err := e.secretKey(fpr, passphrase, card)
	if err != nil {
		return KeyInfo{}, err
	}
	defer k.ClearPrivateParams()
	ent := k.GetEntity()
	if ent.PrivateKey == nil || ent.PrivateKey.PrivateKey == nil {
		return KeyInfo{}, ErrNoSecret
	}
	created := ent.PrimaryKey.CreationTime
	var lifetime *uint32
	if expiresAt != 0 {
		secs := expiresAt - created.Unix()
		if expiresAt <= time.Now().Unix() || secs <= 0 || secs > 1<<32-1 {
			return KeyInfo{}, wrap(ErrInvalidInput, errors.New("bad expiry"))
		}
		l := uint32(secs)
		lifetime = &l
	}

	now := time.Now()
	cfg := &packet.Config{}
	// A new signature is not older than the one it replaces; of two made
	// within the same second, the one added last is taken.
	after := func(old time.Time) time.Time {
		t := now.Truncate(time.Second)
		if t.Before(old) {
			t = old
		}
		return t
	}
	renew := func(old *packet.Signature) *packet.Signature {
		s := *old
		s.CreationTime = after(old.CreationTime)
		s.KeyLifetimeSecs = lifetime
		s.SigLifetimeSecs = nil
		if old.EmbeddedSignature != nil {
			emb := *old.EmbeddedSignature
			s.EmbeddedSignature = &emb
		}
		return &s
	}

	type uidSig struct {
		name string
		sig  *packet.Signature
	}
	var uids []uidSig
	for name, id := range ent.Identities {
		old, err := id.LatestValidSelfCertification(now, cfg)
		if err != nil || id.Revoked(old, now, cfg) {
			continue
		}
		s := renew(old)
		if err := s.SignUserId(id.UserId.Id, ent.PrimaryKey, ent.PrivateKey, cfg); err != nil {
			return KeyInfo{}, err
		}
		uids = append(uids, uidSig{name, s})
	}
	var direct *packet.Signature
	if ent.PrimaryKey.Version == 6 {
		old, err := ent.LatestValidDirectSignature(now, cfg)
		if err != nil {
			return KeyInfo{}, err
		}
		direct = renew(old)
		if err := direct.SignDirectKeyBinding(ent.PrimaryKey, ent.PrivateKey, cfg); err != nil {
			return KeyInfo{}, err
		}
	}
	if len(uids) == 0 && direct == nil {
		return KeyInfo{}, wrap(ErrInvalidInput, errors.New("no valid user ID to re-sign"))
	}
	subs := map[string]*packet.Signature{}
	for i := range ent.Subkeys {
		sk := &ent.Subkeys[i]
		old, err := sk.LatestValidBindingSignature(now, cfg)
		if err != nil || sk.Revoked(old, now) {
			continue
		}
		s := renew(old)
		if err := s.SignKey(sk.PublicKey, ent.PrivateKey, cfg); err != nil {
			return KeyInfo{}, err
		}
		subs[fingerprintHex(sk.PublicKey.Fingerprint)] = s
	}

	// Add the signatures to the stored key.
	e.mu.Lock()
	defer e.mu.Unlock()
	stored, err := e.get(fpr)
	if err != nil {
		return KeyInfo{}, err
	}
	se := stored.GetEntity()
	for _, u := range uids {
		if id, ok := se.Identities[u.name]; ok {
			id.SelfCertifications = append(id.SelfCertifications, packet.NewVerifiableSig(u.sig))
		}
	}
	if direct != nil {
		se.DirectSignatures = append(se.DirectSignatures, packet.NewVerifiableSig(direct))
	}
	for i := range se.Subkeys {
		sk := &se.Subkeys[i]
		if s, ok := subs[fingerprintHex(sk.PublicKey.Fingerprint)]; ok {
			sk.Bindings = append(sk.Bindings, packet.NewVerifiableSig(s))
		}
	}
	if err := e.save(stored); err != nil {
		return KeyInfo{}, err
	}
	// Reload from disk: what was saved is what the next start sees.
	b, err := stored.Serialize()
	if err == nil {
		if nk, err := crypto.NewKey(b); err == nil {
			e.keys[fingerprintHex(se.PrimaryKey.Fingerprint)] = nk
			stored = nk
		}
	}
	return e.describe(stored), nil
}
