// Package cardtest simulates an OpenPGP card for tests: SELECT, VERIFY,
// PSO:COMPUTE DIGITAL SIGNATURE and PSO:DECIPHER with software keys,
// command chaining and 61xx responses.
package cardtest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
)

// Card is a simulated card. Sign is an ed25519.PrivateKey or
// *rsa.PrivateKey; Decrypt an *rsa.PrivateKey or a go-crypto *ecdh.PrivateKey.
type Card struct {
	PIN     string
	Sign    crypto.Signer
	Decrypt any
	// ForEach makes a PIN verification good for one signature only.
	ForEach bool

	Retries   int
	verified  map[byte]bool
	selected  bool
	chain     []byte
	pending   []byte
	Signs     int
	Decrypts  int
	Commands  int
	MaxChunk  int // response chunk size before 61xx; 256 when 0
	Unplugged bool

	// Fingerprints of the sign, decrypt and auth slots (20 bytes each, or nil).
	Fingerprints [3][]byte
	Serial       uint32
	Cardholder   string // "Surname<<Given"
}

// ErrUnplugged is returned by Transmit once Unplugged is set.
var ErrUnplugged = errors.New("cardtest: card removed")

func sw(data []byte, w uint16) []byte { return append(append([]byte{}, data...), byte(w>>8), byte(w)) }

// Transmit implements card.Transport.
func (c *Card) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.Unplugged {
		return nil, ErrUnplugged
	}
	c.Commands++
	if c.verified == nil {
		c.verified = map[byte]bool{}
		if c.Retries == 0 {
			c.Retries = 3
		}
	}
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
	switch ins {
	case 0xA4:
		c.selected = true
		return sw(nil, 0x9000), nil
	case 0xCA:
		if out, ok := c.getData(uint16(p1)<<8 | uint16(p2)); ok {
			return c.respond(out), nil
		}
		return sw(nil, 0x6A88), nil
	case 0x47:
		if p1 != 0x81 || len(data) < 1 {
			return sw(nil, 0x6B00), nil
		}
		slot := map[byte]int{0xB6: 0, 0xB8: 1, 0xA4: 2}[data[0]]
		if out, ok := c.publicKey(slot, data[0]); ok {
			return c.respond(out), nil
		}
		return sw(nil, 0x6A88), nil
	case 0x20:
		if len(data) == 0 {
			if c.verified[p2] {
				return sw(nil, 0x9000), nil
			}
			return sw(nil, 0x63C0|uint16(c.Retries)), nil
		}
		if c.Retries == 0 {
			return sw(nil, 0x6983), nil
		}
		if string(data) != c.PIN {
			c.Retries--
			return sw(nil, 0x63C0|uint16(c.Retries)), nil
		}
		c.Retries = 3
		c.verified[p2] = true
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
	case *ecdh.PrivateKey:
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
		return k.GetCurve().Decaps(v, k.D)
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

func rsaAttrs(k *rsa.PrivateKey) []byte {
	return []byte{0x01, byte(k.N.BitLen() >> 8), byte(k.N.BitLen()), 0x00, 0x20, 0x00}
}

func (c *Card) attrs(slot int) []byte {
	var k any
	switch slot {
	case 0:
		k = c.Sign
	case 1:
		k = c.Decrypt
	}
	switch k := k.(type) {
	case ed25519.PrivateKey:
		return append([]byte{0x16}, oidEd25519...)
	case *rsa.PrivateKey:
		return rsaAttrs(k)
	case *ecdh.PrivateKey:
		return append([]byte{0x12}, oidCv25519...)
	}
	return append([]byte{0x16}, oidEd25519...)
}

func (c *Card) pwStatus() []byte {
	return []byte{0x01, 0x7F, 0x7F, 0x7F, byte(c.Retries), 0x00, 0x03}
}

func (c *Card) getData(tag uint16) ([]byte, bool) {
	switch tag {
	case 0x006E:
		aid := []byte{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(aid[10:], c.Serial)
		var fprs []byte
		for _, f := range c.Fingerprints {
			if len(f) != 20 {
				f = make([]byte, 20)
			}
			fprs = append(fprs, f...)
		}
		return tlv(0x6E, tlv(0x4F, aid), tlv(0x73,
			tlv(0xC0, make([]byte, 10)),
			tlv(0xC1, c.attrs(0)), tlv(0xC2, c.attrs(1)), tlv(0xC3, c.attrs(2)),
			tlv(0xC4, c.pwStatus()), tlv(0xC5, fprs), tlv(0xCD, make([]byte, 12)),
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

func (c *Card) publicKey(slot int, crt byte) ([]byte, bool) {
	var k any
	switch slot {
	case 0:
		k = c.Sign
	case 1:
		k = c.Decrypt
	}
	switch k := k.(type) {
	case ed25519.PrivateKey:
		return tlv(0x7F49, tlv(0x86, k.Public().(ed25519.PublicKey))), true
	case *rsa.PrivateKey:
		return tlv(0x7F49, tlv(0x81, k.N.Bytes()), tlv(0x82, big.NewInt(int64(k.E)).Bytes())), true
	case *ecdh.PrivateKey:
		return tlv(0x7F49, tlv(0x86, k.Point)), true
	}
	return nil, false
}
