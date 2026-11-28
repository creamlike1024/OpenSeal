// Package cardtest simulates an OpenPGP card for tests: SELECT, GET DATA,
// VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER, PUT DATA (and key
// import), GENERATE ASYMMETRIC KEY PAIR, PSO:COMPUTE DIGITAL SIGNATURE,
// PSO:DECIPHER, TERMINATE DF and ACTIVATE FILE, with software keys,
// command chaining and 61xx responses.
package cardtest

import (
	"bytes"
	"context"
	"crypto"
	stdecdh "crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
)

// Card is a simulated card. Slot keys are ed25519.PrivateKey,
// *rsa.PrivateKey, a go-crypto *ecdh.PrivateKey or a crypto/ecdh X25519
// key (decryption only).
type Card struct {
	PIN       string
	Admin     string // admin PIN; 12345678 when empty
	ResetCode string

	Sign    crypto.Signer
	Decrypt any
	Auth    any
	// ForEach makes a PIN verification good for one signature only.
	ForEach bool
	// Cv25519Native has key import take X25519 scalars little-endian;
	// otherwise big-endian, as OpenPGP stores them.
	Cv25519Native bool
	// RSABits is the size generated RSA keys get regardless of the
	// attributes, to keep tests fast (0: as the attributes say).
	RSABits int

	Retries, AdminRetries, ResetRetries int

	verified   map[byte]bool
	selected   bool
	chain      []byte
	pending    []byte
	Signs      int
	Decrypts   int
	Commands   int
	MaxChunk   int // response chunk size before 61xx; 256 when 0
	Unplugged  bool
	Terminated bool

	// Fingerprints and creation times of the sign, decrypt and auth slots.
	Fingerprints [3][]byte
	Times        [3]uint32
	Attrs        [3][]byte // set attributes; derived from the keys when nil
	Serial       uint32
	Cardholder   string // "Surname<<Given"
	// NeedPW1Blocked makes TERMINATE DF without the admin PIN also need
	// PW1 blocked, as some older cards do.
	NeedPW1Blocked bool
	inited         bool
}

// ErrUnplugged is returned by Transmit once Unplugged is set.
var ErrUnplugged = errors.New("cardtest: card removed")

func sw(data []byte, w uint16) []byte { return append(append([]byte{}, data...), byte(w>>8), byte(w)) }

func (c *Card) init() {
	if c.inited {
		return
	}
	c.inited = true
	c.verified = map[byte]bool{}
	if c.Retries == 0 {
		c.Retries = 3
	}
	if c.AdminRetries == 0 {
		c.AdminRetries = 3
	}
	if c.Admin == "" {
		c.Admin = "12345678"
	}
	if c.ResetCode != "" && c.ResetRetries == 0 {
		c.ResetRetries = 3
	}
}

func (c *Card) slotKey(slot int) any {
	switch slot {
	case 0:
		if c.Sign == nil {
			return nil
		}
		return c.Sign
	case 1:
		return c.Decrypt
	}
	return c.Auth
}

func (c *Card) setSlotKey(slot int, k any) {
	switch slot {
	case 0:
		c.Sign, _ = k.(crypto.Signer)
	case 1:
		c.Decrypt = k
	case 2:
		c.Auth = k
	}
}

// Transmit implements card.Transport.
func (c *Card) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.Unplugged {
		return nil, ErrUnplugged
	}
	c.Commands++
	c.init()
	if len(apdu) < 4 {
		return sw(nil, 0x6700), nil
	}
	cla, ins, p1, p2 := apdu[0], apdu[1], apdu[2], apdu[3]
	var data []byte
	if len(apdu) > 5 {
		n := int(apdu[4])
		if len(apdu) < 5+n {
			return sw(nil, 0x6700), nil
		}
		data = apdu[5 : 5+n]
	}
	if ins == 0xC0 {
		return c.respond(nil), nil
	}
	if cla&0x10 != 0 {
		c.chain = append(c.chain, data...)
		return sw(nil, 0x9000), nil
	}
	data = append(c.chain, data...)
	c.chain = nil
	if c.Terminated && ins != 0x44 && ins != 0xA4 {
		return sw(nil, 0x6285), nil
	}
	switch ins {
	case 0xA4:
		c.selected = true
		c.verified = map[byte]bool{}
		return sw(nil, 0x9000), nil
	case 0xCA:
		if out, ok := c.getData(uint16(p1)<<8 | uint16(p2)); ok {
			return c.respond(out), nil
		}
		return sw(nil, 0x6A88), nil
	case 0x47:
		if len(data) < 1 {
			return sw(nil, 0x6700), nil
		}
		slot, ok := map[byte]int{0xB6: 0, 0xB8: 1, 0xA4: 2}[data[0]]
		if !ok {
			return sw(nil, 0x6A80), nil
		}
		switch p1 {
		case 0x80:
			if !c.verified[0x83] {
				return sw(nil, 0x6982), nil
			}
			if err := c.generate(slot); err != nil {
				return sw(nil, 0x6A80), nil
			}
		case 0x81:
		default:
			return sw(nil, 0x6B00), nil
		}
		if out, ok := c.publicKey(slot); ok {
			return c.respond(out), nil
		}
		return sw(nil, 0x6A88), nil
	case 0x20:
		return c.verify(p2, data), nil
	case 0x24:
		return c.changeRef(p2, data), nil
	case 0x2C:
		return c.resetRetry(p1, data), nil
	case 0xDA:
		if !c.verified[0x83] {
			return sw(nil, 0x6982), nil
		}
		return c.putData(uint16(p1)<<8|uint16(p2), data), nil
	case 0xDB:
		if !c.verified[0x83] {
			return sw(nil, 0x6982), nil
		}
		if p1 != 0x3F || p2 != 0xFF {
			return sw(nil, 0x6B00), nil
		}
		if err := c.importKey(data); err != nil {
			return sw(nil, 0x6A80), nil
		}
		return sw(nil, 0x9000), nil
	case 0xE6:
		if !c.verified[0x83] && (c.AdminRetries > 0 || c.NeedPW1Blocked && c.Retries > 0) {
			return sw(nil, 0x6982), nil
		}
		c.Terminated = true
		return sw(nil, 0x9000), nil
	case 0x44:
		if c.Terminated {
			*c = Card{Serial: c.Serial, MaxChunk: c.MaxChunk, Cv25519Native: c.Cv25519Native, RSABits: c.RSABits,
				PIN: "123456", Commands: c.Commands, NeedPW1Blocked: c.NeedPW1Blocked, selected: true}
			c.init()
		}
		return sw(nil, 0x9000), nil
	case 0x2A:
		if !c.selected {
			return sw(nil, 0x6985), nil
		}
		switch {
		case p1 == 0x9E && p2 == 0x9A:
			if !c.verified[0x81] {
				return sw(nil, 0x6982), nil
			}
			if c.ForEach {
				c.verified[0x81] = false
			}
			out, err := c.sign(data)
			if err != nil {
				return sw(nil, 0x6A80), nil
			}
			c.Signs++
			return c.respond(out), nil
		case p1 == 0x80 && p2 == 0x86:
			if !c.verified[0x82] {
				return sw(nil, 0x6982), nil
			}
			out, err := c.decipher(data)
			if err != nil {
				return sw(nil, 0x6A80), nil
			}
			c.Decrypts++
			return c.respond(out), nil
		}
		return sw(nil, 0x6B00), nil
	}
	return sw(nil, 0x6D00), nil
}

func (c *Card) verify(ref byte, pin []byte) []byte {
	pw, retries := c.PIN, &c.Retries
	if ref == 0x83 {
		pw, retries = c.Admin, &c.AdminRetries
	}
	if len(pin) == 0 {
		if c.verified[ref] {
			return sw(nil, 0x9000)
		}
		return sw(nil, 0x63C0|uint16(*retries))
	}
	if *retries == 0 {
		return sw(nil, 0x6983)
	}
	if string(pin) != pw {
		*retries--
		return sw(nil, 0x63C0|uint16(*retries))
	}
	*retries = 3
	c.verified[ref] = true
	return sw(nil, 0x9000)
}

func (c *Card) changeRef(ref byte, data []byte) []byte {
	pw, retries := &c.PIN, &c.Retries
	if ref == 0x83 {
		pw, retries = &c.Admin, &c.AdminRetries
	} else if ref != 0x81 {
		return sw(nil, 0x6B00)
	}
	if *retries == 0 {
		return sw(nil, 0x6983)
	}
	if !bytes.HasPrefix(data, []byte(*pw)) {
		*retries--
		return sw(nil, 0x63C0|uint16(*retries))
	}
	newPW := string(data[len(*pw):])
	if ref == 0x81 && len(newPW) < 6 || ref == 0x83 && len(newPW) < 8 {
		return sw(nil, 0x6A80)
	}
	*pw, *retries = newPW, 3
	return sw(nil, 0x9000)
}

func (c *Card) resetRetry(p1 byte, data []byte) []byte {
	switch p1 {
	case 0x00:
		if c.ResetCode == "" || c.ResetRetries == 0 {
			return sw(nil, 0x6983)
		}
		if !bytes.HasPrefix(data, []byte(c.ResetCode)) {
			c.ResetRetries--
			return sw(nil, 0x63C0|uint16(c.ResetRetries))
		}
		data = data[len(c.ResetCode):]
	case 0x02:
		if !c.verified[0x83] {
			return sw(nil, 0x6982)
		}
	default:
		return sw(nil, 0x6B00)
	}
	if len(data) < 6 {
		return sw(nil, 0x6A80)
	}
	c.PIN, c.Retries = string(data), 3
	return sw(nil, 0x9000)
}

func (c *Card) putData(tag uint16, v []byte) []byte {
	switch {
	case tag >= 0xC1 && tag <= 0xC3:
		if len(v) == 0 || v[0] != 0x01 && v[0] != 0x12 && v[0] != 0x16 {
			return sw(nil, 0x6A80)
		}
		c.Attrs[tag-0xC1] = append([]byte(nil), v...)
	case tag >= 0xC7 && tag <= 0xC9:
		if len(v) != 20 {
			return sw(nil, 0x6700)
		}
		c.Fingerprints[tag-0xC7] = append([]byte(nil), v...)
	case tag >= 0xCE && tag <= 0xD0:
		if len(v) != 4 {
			return sw(nil, 0x6700)
		}
		c.Times[tag-0xCE] = binary.BigEndian.Uint32(v)
	case tag == 0x5B:
		c.Cardholder = string(v)
	case tag == 0xD3:
		c.ResetCode, c.ResetRetries = string(v), 3
	default:
		return sw(nil, 0x6A88)
	}
	return sw(nil, 0x9000)
}

func (c *Card) generate(slot int) error {
	a := c.attrs(slot)
	switch a[0] {
	case 0x16:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		c.setSlotKey(slot, k)
	case 0x12:
		k, err := stdecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		c.setSlotKey(slot, k)
	case 0x01:
		bits := int(a[1])<<8 | int(a[2])
		if c.RSABits != 0 {
			bits = c.RSABits
		}
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return err
		}
		c.setSlotKey(slot, k)
	}
	c.Fingerprints[slot] = nil
	return nil
}

// importKey takes the extended header list 4D { CRT, 7F48 template, 5F48 data }.
func (c *Card) importKey(b []byte) error {
	v, ok := value(b, []byte{0x4D})
	if !ok || len(v) < 2 {
		return errors.New("no 4D")
	}
	slot, ok := map[byte]int{0xB6: 0, 0xB8: 1, 0xA4: 2}[v[0]]
	if !ok {
		return errors.New("bad CRT")
	}
	v = v[2:]
	tmpl, ok := value(v, []byte{0x7F, 0x48})
	if !ok {
		return errors.New("no 7F48")
	}
	v = v[3+len(tmpl):]
	if len(tmpl) > 0x7F {
		v = v[1:]
	}
	data, ok := value(v, []byte{0x5F, 0x48})
	if !ok {
		return errors.New("no 5F48")
	}
	// The template lists tag-length pairs; the data is their concatenation.
	parts := map[byte][]byte{}
	for len(tmpl) >= 2 {
		tag, n, i := tmpl[0], int(tmpl[1]), 2
		switch tmpl[1] {
		case 0x81:
			n, i = int(tmpl[2]), 3
		case 0x82:
			n, i = int(tmpl[2])<<8|int(tmpl[3]), 4
		}
		if n > len(data) {
			return errors.New("short data")
		}
		parts[tag], data = data[:n], data[n:]
		tmpl = tmpl[i:]
	}
	a := c.attrs(slot)
	switch a[0] {
	case 0x16:
		if len(parts[0x92]) != 32 {
			return errors.New("bad Ed25519 seed")
		}
		c.setSlotKey(slot, ed25519.NewKeyFromSeed(parts[0x92]))
	case 0x12:
		s := parts[0x92]
		if len(s) != 32 {
			return errors.New("bad X25519 scalar")
		}
		if !c.Cv25519Native {
			s = reverse(s)
		}
		k, err := stdecdh.X25519().NewPrivateKey(s)
		if err != nil {
			return err
		}
		c.setSlotKey(slot, k)
	case 0x01:
		e, p, q := new(big.Int).SetBytes(parts[0x91]), new(big.Int).SetBytes(parts[0x92]), new(big.Int).SetBytes(parts[0x93])
		bits := int(a[1])<<8 | int(a[2])
		if len(parts[0x92]) != bits/16 || len(parts[0x93]) != bits/16 {
			return errors.New("bad prime length")
		}
		k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: int(e.Int64())}, Primes: []*big.Int{p, q}}
		one := big.NewInt(1)
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		k.D = new(big.Int).ModInverse(e, phi)
		if k.D == nil {
			return errors.New("bad RSA key")
		}
		k.Precompute()
		if err := k.Validate(); err != nil {
			return err
		}
		c.setSlotKey(slot, k)
	}
	return nil
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// respond returns data, in chunks with 61xx when long.
func (c *Card) respond(data []byte) []byte {
	if data != nil {
		c.pending = data
	}
	max := c.MaxChunk
	if max == 0 {
		max = 256
	}
	if len(c.pending) <= max {
		out := c.pending
		c.pending = nil
		return sw(out, 0x9000)
	}
	out := c.pending[:max]
	c.pending = c.pending[max:]
	rest := len(c.pending)
	if rest > 255 {
		rest = 0
	}
	return sw(out, 0x6100|uint16(rest))
}

func (c *Card) sign(in []byte) ([]byte, error) {
	switch k := c.Sign.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(k, in), nil
	case *rsa.PrivateKey:
		// The input is a DigestInfo; hash 0 signs it as is.
		return rsa.SignPKCS1v15(nil, k, 0, in)
	}
	return nil, fmt.Errorf("cardtest: no signing key")
}

func (c *Card) decipher(in []byte) ([]byte, error) {
	switch k := c.Decrypt.(type) {
	case *rsa.PrivateKey:
		if len(in) < 2 || in[0] != 0x00 {
			return nil, errors.New("cardtest: bad padding indicator")
		}
		return rsa.DecryptPKCS1v15(nil, k, in[1:])
	case *ecdh.PrivateKey, *stdecdh.PrivateKey:
		// A6 { 7F49 { 86 point } }
		v, ok := value(in, []byte{0xA6})
		if ok {
			v, ok = value(v, []byte{0x7F, 0x49})
		}
		if ok {
			v, ok = value(v, []byte{0x86})
		}
		if !ok {
			return nil, errors.New("cardtest: bad cipher DO")
		}
		if k, ok := k.(*ecdh.PrivateKey); ok {
			return k.GetCurve().Decaps(v, k.D)
		}
		peer, err := stdecdh.X25519().NewPublicKey(v)
		if err != nil {
			return nil, err
		}
		return k.(*stdecdh.PrivateKey).ECDH(peer)
	}
	return nil, fmt.Errorf("cardtest: no decryption key")
}

// value returns the value of a TLV that starts b with the given tag.
func value(b, tag []byte) ([]byte, bool) {
	if len(b) < len(tag)+1 || string(b[:len(tag)]) != string(tag) {
		return nil, false
	}
	b = b[len(tag):]
	n, i := int(b[0]), 1
	switch b[0] {
	case 0x81:
		if len(b) < 2 {
			return nil, false
		}
		n, i = int(b[1]), 2
	case 0x82:
		if len(b) < 3 {
			return nil, false
		}
		n, i = int(b[1])<<8|int(b[2]), 3
	}
	if len(b) < i+n {
		return nil, false
	}
	return b[i : i+n], true
}

// tlv encodes one object with a one- or two-byte tag.
func tlv(tag uint16, parts ...[]byte) []byte {
	v := bytes.Join(parts, nil)
	var out []byte
	if tag > 0xFF {
		out = append(out, byte(tag>>8))
	}
	out = append(out, byte(tag))
	switch n := len(v); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, v...)
}

var (
	oidEd25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
	oidCv25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
)

func (c *Card) attrs(slot int) []byte {
	if c.Attrs[slot] != nil {
		return c.Attrs[slot]
	}
	switch k := c.slotKey(slot).(type) {
	case ed25519.PrivateKey:
		return append([]byte{0x16}, oidEd25519...)
	case *rsa.PrivateKey:
		return []byte{0x01, byte(k.N.BitLen() >> 8), byte(k.N.BitLen()), 0x00, 0x20, 0x00}
	case *ecdh.PrivateKey, *stdecdh.PrivateKey:
		return append([]byte{0x12}, oidCv25519...)
	}
	if slot == 1 {
		return []byte{0x01, 0x08, 0x00, 0x00, 0x20, 0x00} // RSA 2048, as a new card
	}
	return []byte{0x01, 0x08, 0x00, 0x00, 0x20, 0x00}
}

func (c *Card) pwStatus() []byte {
	forEach := byte(0x01)
	if c.ForEach {
		forEach = 0x00
	}
	return []byte{forEach, 0x7F, 0x7F, 0x7F, byte(c.Retries), byte(c.ResetRetries), byte(c.AdminRetries)}
}

func (c *Card) getData(tag uint16) ([]byte, bool) {
	switch tag {
	case 0x006E:
		aid := []byte{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(aid[10:], c.Serial)
		var fprs, times []byte
		for i, f := range c.Fingerprints {
			if len(f) != 20 {
				f = make([]byte, 20)
			}
			fprs = append(fprs, f...)
			times = binary.BigEndian.AppendUint32(times, c.Times[i])
		}
		return tlv(0x6E, tlv(0x4F, aid), tlv(0x73,
			tlv(0xC0, make([]byte, 10)),
			tlv(0xC1, c.attrs(0)), tlv(0xC2, c.attrs(1)), tlv(0xC3, c.attrs(2)),
			tlv(0xC4, c.pwStatus()), tlv(0xC5, fprs), tlv(0xCD, times),
		)), true
	case 0x00C4:
		return c.pwStatus(), true
	case 0x0065:
		return tlv(0x65, tlv(0x5B, []byte(c.Cardholder))), true
	case 0x5F50:
		return []byte{}, true
	case 0x007A:
		return tlv(0x7A, tlv(0x93, []byte{0, byte(c.Signs >> 8), byte(c.Signs)})), true
	}
	return nil, false
}

func (c *Card) publicKey(slot int) ([]byte, bool) {
	switch k := c.slotKey(slot).(type) {
	case ed25519.PrivateKey:
		return tlv(0x7F49, tlv(0x86, k.Public().(ed25519.PublicKey))), true
	case *rsa.PrivateKey:
		return tlv(0x7F49, tlv(0x81, k.N.Bytes()), tlv(0x82, big.NewInt(int64(k.E)).Bytes())), true
	case *ecdh.PrivateKey:
		return tlv(0x7F49, tlv(0x86, k.Point)), true
	case *stdecdh.PrivateKey:
		return tlv(0x7F49, tlv(0x86, k.PublicKey().Bytes())), true
	}
	return nil, false
}
