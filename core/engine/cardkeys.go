package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// Errors of card-backed operations.
var (
	ErrNotOnCard = &Error{Code: "not_on_card", Msg: "this card does not hold the key's secret part"}
)

// CardBinding remembers a card the user has used: which key fingerprints
// its slots hold. It lets the app show keys as living on a card while the
// card is unplugged.
type CardBinding struct {
	Serial       string   `json:"serial"`
	Manufacturer string   `json:"manufacturer"`
	Fingerprints []string `json:"fingerprints"` // uppercase hex, any slot
	Seen         int64    `json:"seen"`
}

// CardKeys are a connected card's secret operations, for one operation:
// by key fingerprint (uppercase hex), a crypto.Signer, a crypto.Decrypter
// (RSA) or an ecdh.Decapsulator.
type CardKeys struct {
	Serial string
	Keys   map[string]any
}

type cardState struct {
	mu   sync.RWMutex
	path string
	all  map[string]CardBinding // by serial
	fprs map[string]string      // fingerprint -> serial
}

func (c *cardState) load(path string) {
	c.path = path
	c.all = map[string]CardBinding{}
	if b, err := os.ReadFile(path); err == nil {
		var list []CardBinding
		if json.Unmarshal(b, &list) == nil {
			for _, x := range list {
				c.all[x.Serial] = x
			}
		}
	}
	c.index()
}

func (c *cardState) index() {
	c.fprs = map[string]string{}
	for _, b := range c.all {
		for _, f := range b.Fingerprints {
			c.fprs[f] = b.Serial
		}
	}
}

func (c *cardState) save() error {
	list := make([]CardBinding, 0, len(c.all))
	for _, b := range c.all {
		list = append(list, b)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Serial < list[j].Serial })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// serialOf returns the card holding a fingerprint, or "".
func (c *cardState) serialOf(fpr string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.fprs[fpr]
}

func cardsPath(keysDir string) string { return filepath.Join(filepath.Dir(keysDir), "cards.json") }

// RegisterCard records a card's key fingerprints and returns the stored
// keys it holds secrets for.
func (e *Engine) RegisterCard(b CardBinding) ([]KeyInfo, error) {
	var fprs []string
	for _, f := range b.Fingerprints {
		if f = normFpr(f); f != "" && strings.Trim(f, "0") != "" {
			fprs = append(fprs, f)
		}
	}
	b.Fingerprints = fprs
	b.Seen = time.Now().Unix()
	e.cards.mu.Lock()
	e.cards.all[b.Serial] = b
	e.cards.index()
	err := e.cards.save()
	e.cards.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return e.KeysOnCard(b.Serial), nil
}

// KeysOnCard lists the stored keys with a subkey on that card.
func (e *Engine) KeysOnCard(serial string) []KeyInfo {
	var out []KeyInfo
	for _, k := range e.List() {
		if k.CardSerial == serial {
			out = append(out, k)
		}
	}
	return out
}

// describe is Describe plus what the engine knows about cards.
func (e *Engine) describe(k *crypto.Key) KeyInfo {
	info := Describe(k)
	for i := range info.Subkeys {
		s := &info.Subkeys[i]
		if serial := e.cards.serialOf(s.Fingerprint); serial != "" && !s.HasSecret {
			s.OnCard = true
			s.CardSerial = serial
			info.CardSerial = serial
		}
		if s.OnCard {
			info.OnCard = true
		}
	}
	return info
}

// cardKey returns a copy of a stored key whose secret operations go to
// the card: the subkeys (or primary) the card holds get the card's
// implementations; the rest stays public. The primary gets an empty
// secret packet so that gopenpgp treats the key as private.
func (e *Engine) cardKey(fpr string, ck *CardKeys) (*crypto.Key, error) {
	e.mu.RLock()
	k, err := e.get(fpr)
	e.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	pub, err := publicOf(k)
	if err != nil {
		return nil, err
	}
	cp, err := pub.Copy()
	if err != nil {
		return nil, err
	}
	ent := cp.GetEntity()
	bound := 0
	ent.PrivateKey = &packet.PrivateKey{PublicKey: *ent.PrimaryKey}
	if impl, ok := ck.Keys[fingerprintHex(ent.PrimaryKey.Fingerprint)]; ok {
		ent.PrivateKey.PrivateKey = impl
		bound++
	}
	for i := range ent.Subkeys {
		sk := &ent.Subkeys[i]
		if impl, ok := ck.Keys[fingerprintHex(sk.PublicKey.Fingerprint)]; ok {
			sk.PrivateKey = &packet.PrivateKey{PublicKey: *sk.PublicKey, PrivateKey: impl}
			bound++
		}
	}
	if bound == 0 {
		return nil, ErrNotOnCard
	}
	return cp, nil
}

// ForgetCard drops what the engine remembers about a card, after a reset.
func (e *Engine) ForgetCard(serial string) error {
	e.cards.mu.Lock()
	defer e.cards.mu.Unlock()
	delete(e.cards.all, serial)
	e.cards.index()
	return e.cards.save()
}
