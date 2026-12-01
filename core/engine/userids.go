package engine

import (
	"bytes"
	stdcrypto "crypto"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

var (
	ErrUserIDExists   = &Error{Code: "uid_exists", Msg: "the key already has this user ID"}
	ErrUserIDNotFound = &Error{Code: "uid_not_found", Msg: "no such user ID"}
	ErrLastUserID     = &Error{Code: "last_uid", Msg: "the last valid user ID cannot be revoked"}
	ErrNotRevocation  = &Error{Code: "not_revocation", Msg: "not a revocation certificate of a stored key"}
)

// Revocation reasons (RFC 9580, 5.2.3.31).
const (
	ReasonNone        = 0
	ReasonSuperseded  = 1
	ReasonCompromised = 2
	ReasonRetired     = 3
	ReasonUIDInvalid  = 32
)

// certifier returns a key ready to certify (its primary secret unlocked
// or on a card), its entity, and the primary user ID's self-signature,
// whose key properties new self-signatures copy.
func (e *Engine) certifier(fpr, passphrase string, card *CardKeys) (*crypto.Key, *openpgp.Entity, *packet.Signature, error) {
	k, err := e.secretKey(fpr, passphrase, card)
	if err != nil {
		return nil, nil, nil, err
	}
	ent := k.GetEntity()
	if ent.PrivateKey == nil || ent.PrivateKey.PrivateKey == nil {
		k.ClearPrivateParams()
		return nil, nil, nil, ErrNoSecret
	}
	self, _ := ent.PrimaryIdentity(time.Now(), nil)
	if self == nil {
		k.ClearPrivateParams()
		return nil, nil, nil, wrap(ErrInvalidInput, errors.New("the key has no valid user ID"))
	}
	return k, ent, self, nil
}

// newSelfSig is a copy of a self-signature, made now, for another user ID.
func newSelfSig(template *packet.Signature, primary bool) *packet.Signature {
	s := *template
	now := time.Now().Truncate(time.Second)
	if now.Before(template.CreationTime) {
		now = template.CreationTime
	}
	s.CreationTime = now
	s.SigType = packet.SigTypePositiveCert
	s.IsPrimaryId = &primary
	s.SigLifetimeSecs = nil
	s.EmbeddedSignature = nil
	s.Notations = nil
	return &s
}

// commit adds what an updated copy of a key has to the stored key,
// through the merge of an import: the stored secret parts stay as they are.
func (e *Engine) commit(updated *crypto.Key) (KeyInfo, error) {
	var b bytes.Buffer
	if err := updated.GetEntity().Serialize(&b); err != nil {
		return KeyInfo{}, err
	}
	fpr := fingerprintHex(updated.GetEntity().PrimaryKey.Fingerprint)
	if _, err := e.importKeys(b.Bytes(), true, map[string]bool{fpr: true}); err != nil {
		return KeyInfo{}, err
	}
	return e.Get(fpr)
}

// AddUserID adds a user ID to a key, certified by its primary key with
// the properties (preferences, expiry) of the primary user ID.
func (e *Engine) AddUserID(fpr, passphrase string, card *CardKeys, name, email string) (KeyInfo, error) {
	name, email = strings.TrimSpace(name), strings.TrimSpace(email)
	if name == "" && email == "" {
		return KeyInfo{}, wrap(ErrInvalidInput, errors.New("name or email required"))
	}
	uid := packet.NewUserId(name, "", email)
	if uid == nil {
		return KeyInfo{}, wrap(ErrInvalidInput, errors.New("bad name or email"))
	}
	k, ent, self, err := e.certifier(fpr, passphrase, card)
	if err != nil {
		return KeyInfo{}, err
	}
	defer k.ClearPrivateParams()
	if _, ok := ent.Identities[uid.Id]; ok {
		return KeyInfo{}, ErrUserIDExists
	}
	sig := newSelfSig(self, false)
	if err := sig.SignUserId(uid.Id, ent.PrimaryKey, ent.PrivateKey, nil); err != nil {
		return KeyInfo{}, err
	}
	ent.Identities[uid.Id] = &openpgp.Identity{
		Primary: ent, Name: uid.Id, UserId: uid,
		SelfCertifications: []*packet.VerifiableSignature{packet.NewVerifiableSig(sig)},
	}
	return e.commit(k)
}

// SetPrimaryUserID makes a user ID the primary one: every valid user ID
// is certified again, that one marked primary.
func (e *Engine) SetPrimaryUserID(fpr, passphrase string, card *CardKeys, raw string) (KeyInfo, error) {
	k, ent, self, err := e.certifier(fpr, passphrase, card)
	if err != nil {
		return KeyInfo{}, err
	}
	defer k.ClearPrivateParams()
	target, ok := ent.Identities[raw]
	now := time.Now()
	if !ok {
		return KeyInfo{}, ErrUserIDNotFound
	}
	if cert, err := target.LatestValidSelfCertification(now, nil); err != nil || target.Revoked(cert, now, nil) {
		return KeyInfo{}, ErrUserIDNotFound
	}
	for name, id := range ent.Identities {
		cert, err := id.LatestValidSelfCertification(now, nil)
		if err != nil || id.Revoked(cert, now, nil) {
			continue
		}
		sig := newSelfSig(self, name == raw)
		if err := sig.SignUserId(id.UserId.Id, ent.PrimaryKey, ent.PrivateKey, nil); err != nil {
			return KeyInfo{}, err
		}
		id.SelfCertifications = append(id.SelfCertifications, packet.NewVerifiableSig(sig))
	}
	return e.commit(k)
}

// RevokeUserID revokes a user ID (reason 32, "no longer valid", unless given).
func (e *Engine) RevokeUserID(fpr, passphrase string, card *CardKeys, raw, text string) (KeyInfo, error) {
	k, ent, _, err := e.certifier(fpr, passphrase, card)
	if err != nil {
		return KeyInfo{}, err
	}
	defer k.ClearPrivateParams()
	id, ok := ent.Identities[raw]
	if !ok {
		return KeyInfo{}, ErrUserIDNotFound
	}
	now := time.Now()
	valid := 0
	for _, other := range ent.Identities {
		if cert, err := other.LatestValidSelfCertification(now, nil); err == nil && !other.Revoked(cert, now, nil) {
			valid++
		}
	}
	if valid <= 1 {
		return KeyInfo{}, ErrLastUserID
	}
	reason := packet.ReasonForRevocation(ReasonUIDInvalid)
	sig := &packet.Signature{
		Version: ent.PrimaryKey.Version, SigType: packet.SigTypeCertificationRevocation,
		PubKeyAlgo: ent.PrimaryKey.PubKeyAlgo, Hash: hashFor(ent),
		CreationTime: now.Truncate(time.Second), IssuerKeyId: &ent.PrimaryKey.KeyId,
		IssuerKeyVersion: uint8(ent.PrimaryKey.Version), IssuerFingerprint: ent.PrimaryKey.Fingerprint,
		RevocationReason: &reason, RevocationReasonText: text,
	}
	if err := sig.SignUserId(id.UserId.Id, ent.PrimaryKey, ent.PrivateKey, nil); err != nil {
		return KeyInfo{}, err
	}
	id.Revocations = append(id.Revocations, packet.NewVerifiableSig(sig))
	return e.commit(k)
}

// hashFor is the hash of a key's self-signatures, for new signatures of it.
func hashFor(ent *openpgp.Entity) stdcrypto.Hash {
	if self, _ := ent.PrimarySelfSignature(time.Now(), nil); self != nil {
		return self.Hash
	}
	return stdcrypto.SHA256
}

// keyRevocation makes a revocation signature of a key.
func keyRevocation(ent *openpgp.Entity, reason int, text string) (*packet.Signature, error) {
	r := packet.ReasonForRevocation(reason)
	sig := &packet.Signature{
		Version: ent.PrimaryKey.Version, SigType: packet.SigTypeKeyRevocation,
		PubKeyAlgo: ent.PrimaryKey.PubKeyAlgo, Hash: hashFor(ent),
		CreationTime: time.Now().Truncate(time.Second), IssuerKeyId: &ent.PrimaryKey.KeyId,
		IssuerKeyVersion: uint8(ent.PrimaryKey.Version), IssuerFingerprint: ent.PrimaryKey.Fingerprint,
		RevocationReason: &r, RevocationReasonText: text,
	}
	if err := sig.RevokeKey(ent.PrimaryKey, ent.PrivateKey, nil); err != nil {
		return nil, err
	}
	return sig, nil
}

// RevokeKey revokes a whole key: from now on nobody should encrypt to it,
// and its signatures made later are invalid.
func (e *Engine) RevokeKey(fpr, passphrase string, card *CardKeys, reason int, text string) (KeyInfo, error) {
	k, ent, _, err := e.certifier(fpr, passphrase, card)
	if err != nil {
		return KeyInfo{}, err
	}
	defer k.ClearPrivateParams()
	sig, err := keyRevocation(ent, reason, text)
	if err != nil {
		return KeyInfo{}, err
	}
	ent.Revocations = append(ent.Revocations, packet.NewVerifiableSig(sig))
	return e.commit(k)
}

// RevocationCertificate makes a revocation of a key without applying it,
// armored: to keep, and import to revoke the key once the secret key is
// lost or compromised.
func (e *Engine) RevocationCertificate(fpr, passphrase string, card *CardKeys, reason int, text string) ([]byte, error) {
	k, ent, _, err := e.certifier(fpr, passphrase, card)
	if err != nil {
		return nil, err
	}
	defer k.ClearPrivateParams()
	sig, err := keyRevocation(ent, reason, text)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w, err := armor.Encode(&out, "PGP PUBLIC KEY BLOCK", map[string]string{
		"Comment": "Revocation certificate of " + fingerprintHex(ent.PrimaryKey.Fingerprint),
	})
	if err != nil {
		return nil, err
	}
	if err := sig.Serialize(w); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// importRevocations applies the key revocation signatures of data (a
// revocation certificate) to stored keys. It reports nothing found with
// ErrNotRevocation.
func (e *Engine) importRevocations(data []byte) ([]ImportResult, error) {
	var r io.Reader = bytes.NewReader(data)
	if bytes.Contains(data, []byte("-----BEGIN PGP")) {
		blk, err := armor.Decode(bytes.NewReader(data[bytes.Index(data, []byte("-----BEGIN PGP")):]))
		if err != nil {
			return nil, ErrNotRevocation
		}
		r = blk.Body
	}
	var res []ImportResult
	pr := packet.NewReader(r)
	for {
		p, err := pr.Next()
		if err != nil {
			break
		}
		sig, ok := p.(*packet.Signature)
		if !ok || sig.SigType != packet.SigTypeKeyRevocation {
			return nil, ErrNotRevocation
		}
		e.mu.Lock()
		k := e.issuerKey(sig)
		if k == nil {
			e.mu.Unlock()
			continue
		}
		ent := k.GetEntity()
		if err := ent.PrimaryKey.VerifyRevocationSignature(sig); err != nil {
			e.mu.Unlock()
			continue
		}
		cp, err := k.Copy()
		if err != nil {
			e.mu.Unlock()
			return res, err
		}
		status := "unchanged"
		if addSigs(&cp.GetEntity().Revocations, []*packet.VerifiableSignature{packet.NewVerifiableSig(sig)}) {
			status = "revoked"
			b, err := cp.Serialize()
			if err == nil {
				cp, err = crypto.NewKey(b)
			}
			if err == nil {
				err = e.save(cp)
			}
			if err != nil {
				e.mu.Unlock()
				return res, err
			}
			e.keys[fingerprintHex(ent.PrimaryKey.Fingerprint)] = cp
			k = cp
		}
		e.mu.Unlock()
		res = append(res, ImportResult{Key: e.describe(k), Status: status})
	}
	if len(res) == 0 {
		return nil, ErrNotRevocation
	}
	return res, nil
}

// issuerKey finds the stored key that issued a signature.
func (e *Engine) issuerKey(sig *packet.Signature) *crypto.Key {
	if len(sig.IssuerFingerprint) > 0 {
		if k, ok := e.keys[fingerprintHex(sig.IssuerFingerprint)]; ok {
			return k
		}
	}
	if sig.IssuerKeyId != nil {
		for _, k := range e.keys {
			if k.GetEntity().PrimaryKey.KeyId == *sig.IssuerKeyId {
				return k
			}
		}
	}
	return nil
}
