package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgpErrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/ProtonMail/gopenpgp/v3/constants"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

// Errors with a stable code the UI can translate.
var (
	ErrKeyNotFound   = &Error{Code: "key_not_found", Msg: "key not found"}
	ErrBadPassphrase = &Error{Code: "bad_passphrase", Msg: "wrong passphrase"}
	ErrNoSecret      = &Error{Code: "no_secret", Msg: "key has no usable secret part"}
	ErrNoKeysFound   = &Error{Code: "no_keys", Msg: "no OpenPGP keys found in data"}
	ErrInvalidInput  = &Error{Code: "invalid_input", Msg: "invalid input"}
)

// Error is an error with a machine-readable code.
type Error struct {
	Code string
	Msg  string
	// Retries is the PIN tries left, for wrong_pin; -1 when unknown.
	Retries *int
}

func (e *Error) Error() string { return e.Msg }

func wrap(base *Error, detail error) *Error {
	return &Error{Code: base.Code, Msg: base.Msg + ": " + detail.Error()}
}

// Engine holds the key store and performs OpenPGP operations.
type Engine struct {
	mu   sync.RWMutex
	dir  string
	keys map[string]*crypto.Key // by uppercase fingerprint
	pgp  *crypto.PGPHandle

	placeholderOnce sync.Once
	placeholder     *crypto.Key

	cards cardState
}

// Open loads (or creates) a key store in dir.
func Open(dir string) (*Engine, error) {
	kd := filepath.Join(dir, "keys")
	if err := os.MkdirAll(kd, 0o700); err != nil {
		return nil, err
	}
	e := &Engine{dir: kd, keys: map[string]*crypto.Key{}, pgp: crypto.PGPWithProfile(profile.Default())}
	e.cards.load(cardsPath(kd))
	ents, err := os.ReadDir(kd)
	if err != nil {
		return nil, err
	}
	for _, ent := range ents {
		if !strings.HasSuffix(ent.Name(), ".pgp") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(kd, ent.Name()))
		if err != nil {
			continue
		}
		k, err := crypto.NewKey(b)
		if err != nil {
			continue
		}
		e.keys[fingerprintHex(k.GetEntity().PrimaryKey.Fingerprint)] = k
	}
	return e, nil
}

func (e *Engine) save(k *crypto.Key) error {
	b, err := k.Serialize()
	if err != nil {
		return err
	}
	fpr := fingerprintHex(k.GetEntity().PrimaryKey.Fingerprint)
	tmp := filepath.Join(e.dir, fpr+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(e.dir, fpr+".pgp"))
}

// List returns all keys: own (secret) keys first, then by user ID.
func (e *Engine) List() []KeyInfo {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]KeyInfo, 0, len(e.keys))
	for _, k := range e.keys {
		out = append(out, e.describe(k))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HasSecret != out[j].HasSecret {
			return out[i].HasSecret
		}
		a, b := strings.ToLower(out[i].PrimaryUserID()), strings.ToLower(out[j].PrimaryUserID())
		if a != b {
			return a < b
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out
}

func normFpr(s string) string {
	return strings.ToUpper(strings.ReplaceAll(s, " ", ""))
}

func (e *Engine) get(fpr string) (*crypto.Key, error) {
	k, ok := e.keys[normFpr(fpr)]
	if !ok {
		return nil, ErrKeyNotFound
	}
	return k, nil
}

// Get returns one key's info.
func (e *Engine) Get(fpr string) (KeyInfo, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	k, err := e.get(fpr)
	if err != nil {
		return KeyInfo{}, err
	}
	return e.describe(k), nil
}

// findByKeyID returns the key holding a primary key or subkey of that 64-bit ID.
func (e *Engine) findByKeyID(id uint64) *crypto.Key {
	for _, k := range e.keys {
		ent := k.GetEntity()
		if ent.PrimaryKey.KeyId == id {
			return k
		}
		for _, s := range ent.Subkeys {
			if s.PublicKey.KeyId == id {
				return k
			}
		}
	}
	return nil
}

// GenerateRequest describes a new key.
type GenerateRequest struct {
	Name       string `json:"name"`
	Email      string `json:"email"`
	Passphrase string `json:"passphrase"`
	// Algorithm: "curve25519" (default; v4, compatible with GnuPG 2.2+),
	// "rsa4096", "rsa3072", "v6-ed25519" (RFC 9580; not supported by GnuPG).
	Algorithm string `json:"algorithm"`
	// ExpiresIn is the key lifetime in seconds; 0 means never.
	ExpiresIn int64 `json:"expiresIn"`
}

// Generate creates, protects and stores a new key.
func (e *Engine) Generate(r GenerateRequest) (KeyInfo, error) {
	if strings.TrimSpace(r.Name) == "" && strings.TrimSpace(r.Email) == "" {
		return KeyInfo{}, wrap(ErrInvalidInput, errors.New("name or email required"))
	}
	var prof *profile.Custom
	level := constants.StandardSecurity
	switch r.Algorithm {
	case "", "curve25519":
		prof = profile.Default()
	case "rsa3072":
		prof = profile.RFC4880()
	case "rsa4096":
		prof = profile.RFC4880()
		level = constants.HighSecurity
	case "v6-ed25519":
		prof = profile.RFC9580()
	default:
		return KeyInfo{}, wrap(ErrInvalidInput, fmt.Errorf("unknown algorithm %q", r.Algorithm))
	}
	if r.ExpiresIn < 0 || r.ExpiresIn > 1<<31-1 {
		return KeyInfo{}, wrap(ErrInvalidInput, errors.New("bad expiry"))
	}
	pgp := crypto.PGPWithProfile(prof)
	kg := pgp.KeyGeneration().AddUserId(strings.TrimSpace(r.Name), strings.TrimSpace(r.Email))
	if r.ExpiresIn > 0 {
		kg = kg.Lifetime(int32(r.ExpiresIn))
	}
	k, err := kg.New().GenerateKeyWithSecurity(level)
	if err != nil {
		return KeyInfo{}, err
	}
	if r.Passphrase != "" {
		locked, err := pgp.LockKey(k, []byte(r.Passphrase))
		k.ClearPrivateParams()
		if err != nil {
			return KeyInfo{}, err
		}
		k = locked
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.save(k); err != nil {
		return KeyInfo{}, err
	}
	e.keys[fingerprintHex(k.GetEntity().PrimaryKey.Fingerprint)] = k
	return e.describe(k), nil
}

// ImportResult reports one imported key.
type ImportResult struct {
	Key    KeyInfo `json:"key"`
	Status string  `json:"status"` // new, updated, secret_added, unchanged
}

// parseKeys reads every key in armored (possibly several blocks) or binary data.
func parseKeys(data []byte) ([]*openpgp.Entity, error) {
	var ents []*openpgp.Entity
	if bytes.Contains(data, []byte("-----BEGIN PGP")) {
		rest := data
		for {
			i := bytes.Index(rest, []byte("-----BEGIN PGP"))
			if i < 0 {
				break
			}
			rest = rest[i:]
			blk, err := armor.Decode(bytes.NewReader(rest))
			if err != nil {
				return nil, err
			}
			body, err := io.ReadAll(blk.Body)
			if err != nil {
				return nil, err
			}
			if strings.Contains(blk.Type, "KEY BLOCK") {
				el, err := openpgp.ReadKeyRing(bytes.NewReader(body))
				if err != nil {
					return nil, err
				}
				ents = append(ents, el...)
			}
			end := bytes.Index(rest, []byte("-----END PGP"))
			if end < 0 {
				break
			}
			rest = rest[end+len("-----END PGP"):]
		}
	} else {
		el, err := openpgp.ReadKeyRing(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		ents = el
	}
	if len(ents) == 0 {
		return nil, ErrNoKeysFound
	}
	return ents, nil
}

// Import adds every key found in data to the store. A key already stored
// is merged with the one imported: new user IDs, subkeys, signatures and
// secret parts are added, nothing is lost.
func (e *Engine) Import(data []byte) ([]ImportResult, error) {
	res, err := e.importKeys(data, true, nil)
	if err != nil {
		// A revocation certificate holds no key, only its signature.
		if rev, rerr := e.importRevocations(data); rerr == nil {
			return rev, nil
		}
	}
	return res, err
}

// ImportOnly imports the keys of data with those primary fingerprints.
func (e *Engine) ImportOnly(data []byte, fingerprints []string) ([]ImportResult, error) {
	only := map[string]bool{}
	for _, f := range fingerprints {
		only[normFpr(f)] = true
	}
	return e.importKeys(data, true, only)
}

// Preview reports what Import would do with data, without storing anything.
func (e *Engine) Preview(data []byte) ([]ImportResult, error) { return e.importKeys(data, false, nil) }

func (e *Engine) importKeys(data []byte, save bool, only map[string]bool) ([]ImportResult, error) {
	ents, err := parseKeys(data)
	if err != nil {
		if _, ok := err.(*Error); ok {
			return nil, err
		}
		return nil, wrap(ErrNoKeysFound, err)
	}
	if save {
		e.mu.Lock()
		defer e.mu.Unlock()
	} else {
		e.mu.RLock()
		defer e.mu.RUnlock()
	}
	var res []ImportResult
	for _, ent := range ents {
		// Reject keys that do not verify (e.g. broken self-signatures).
		// Revoked and expired keys are kept: they tell what not to use.
		if _, err := ent.VerifyPrimaryKey(time.Now(), nil); err != nil &&
			!errors.Is(err, pgpErrors.ErrKeyRevoked) && !errors.Is(err, pgpErrors.ErrKeyExpired) {
			continue
		}
		fpr := fingerprintHex(ent.PrimaryKey.Fingerprint)
		if only != nil && !only[fpr] {
			continue
		}
		k, err := crypto.NewKeyFromEntity(ent)
		if err != nil {
			continue
		}
		status := "new"
		if old, ok := e.keys[fpr]; ok {
			var merged *crypto.Key
			if merged, status, err = merge(old, k); err != nil {
				continue
			}
			if status == "unchanged" {
				res = append(res, ImportResult{Key: e.describe(old), Status: status})
				continue
			}
			k = merged
		}
		if save {
			if err := e.save(k); err != nil {
				return res, err
			}
			e.keys[fpr] = k
		}
		res = append(res, ImportResult{Key: e.describe(k), Status: status})
	}
	if len(res) == 0 {
		return nil, ErrNoKeysFound
	}
	return res, nil
}

// merge combines a stored key with an imported copy of it: secret_added
// when the import brings the secret key, updated when it brings anything
// else new, unchanged otherwise.
func merge(old, imported *crypto.Key) (*crypto.Key, string, error) {
	base, other, status := old, imported, "updated"
	if imported.IsPrivate() && !old.IsPrivate() {
		base, other, status = imported, old, "secret_added"
	}
	cp, err := base.Copy()
	if err != nil {
		return nil, "", err
	}
	changed := mergeEntity(cp.GetEntity(), other.GetEntity())
	if !changed && status == "updated" {
		return old, "unchanged", nil
	}
	// Serialize and read back: signatures are verified afresh.
	b, err := cp.Serialize()
	if err != nil {
		return nil, "", err
	}
	nk, err := crypto.NewKey(b)
	if err != nil {
		return nil, "", err
	}
	return nk, status, nil
}

// Export returns a key: the public part, or the (still protected) secret key.
func (e *Engine) Export(fpr string, secret, armored bool) ([]byte, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	k, err := e.get(fpr)
	if err != nil {
		return nil, err
	}
	if secret {
		if !k.IsPrivate() {
			return nil, ErrNoSecret
		}
		if armored {
			s, err := k.Armor()
			return []byte(s), err
		}
		return k.Serialize()
	}
	if armored {
		s, err := k.GetArmoredPublicKey()
		return []byte(s), err
	}
	return k.GetPublicKey()
}

// Delete removes a key, or only its secret part.
func (e *Engine) Delete(fpr string, secretOnly bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	k, err := e.get(fpr)
	if err != nil {
		return err
	}
	f := fingerprintHex(k.GetEntity().PrimaryKey.Fingerprint)
	if secretOnly {
		pub, err := publicOf(k)
		if err != nil {
			return err
		}
		if err := e.save(pub); err != nil {
			return err
		}
		e.keys[f] = pub
		return nil
	}
	if err := os.Remove(filepath.Join(e.dir, f+".pgp")); err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(e.keys, f)
	return nil
}

// unlock returns an unlocked copy of a secret key; the caller clears it.
func (e *Engine) unlock(fpr, passphrase string) (*crypto.Key, error) {
	e.mu.RLock()
	k, err := e.get(fpr)
	e.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	if !k.IsPrivate() {
		return nil, ErrNoSecret
	}
	locked, err := k.IsLocked()
	if err != nil {
		// IsLocked fails for stubs (secret on a card).
		return nil, wrap(ErrNoSecret, err)
	}
	if !locked {
		return k.Copy()
	}
	u, err := k.Unlock([]byte(passphrase))
	if err != nil {
		return nil, ErrBadPassphrase
	}
	return u, nil
}

// CheckPassphrase reports whether a passphrase unlocks a key.
func (e *Engine) CheckPassphrase(fpr, passphrase string) error {
	k, err := e.unlock(fpr, passphrase)
	if err != nil {
		return err
	}
	k.ClearPrivateParams()
	return nil
}

// ChangePassphrase re-protects a secret key; an empty new passphrase removes protection.
func (e *Engine) ChangePassphrase(fpr, oldPass, newPass string) error {
	k, err := e.unlock(fpr, oldPass)
	if err != nil {
		return err
	}
	defer k.ClearPrivateParams()
	nk := k
	if newPass != "" {
		pgp := e.pgp
		if k.GetVersion() == 6 {
			pgp = crypto.PGPWithProfile(profile.RFC9580())
		}
		if nk, err = pgp.LockKey(k, []byte(newPass)); err != nil {
			return err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.save(nk); err != nil {
		return err
	}
	e.keys[fingerprintHex(nk.GetEntity().PrimaryKey.Fingerprint)] = nk
	return nil
}

// publicRing returns every key in the store, for verification.
func (e *Engine) publicRing() *crypto.KeyRing {
	e.mu.RLock()
	defer e.mu.RUnlock()
	kr, _ := crypto.NewKeyRing(nil)
	for _, k := range e.keys {
		if pub, err := publicOf(k); err == nil {
			_ = kr.AddKey(pub)
		}
	}
	return kr
}

// publicOf returns the public part of a key (the key itself if it is public).
func publicOf(k *crypto.Key) (*crypto.Key, error) {
	if !k.IsPrivate() {
		return k, nil
	}
	return k.ToPublic()
}

// ParseEntities reads every key in armored or binary data.
func ParseEntities(data []byte) ([]*openpgp.Entity, error) { return parseKeys(data) }
