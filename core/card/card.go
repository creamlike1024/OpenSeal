package card

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var openPGPAID = []byte{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01}

// Slot is one of the card's three key slots.
type Slot byte

const (
	SlotSign    Slot = 1
	SlotDecrypt Slot = 2
	SlotAuth    Slot = 3
)

func (s Slot) String() string {
	return [...]string{"", "sign", "decrypt", "auth"}[s]
}

// crt is the control reference template of a slot, for reading its public key.
func (s Slot) crt() byte { return [...]byte{0, 0xB6, 0xB8, 0xA4}[s] }

// Card is an OpenPGP application selected on a card.
type Card struct {
	t Transport
}

// Open selects the OpenPGP application.
func Open(ctx context.Context, t Transport) (*Card, error) {
	c := &Card{t: t}
	if _, err := c.command(ctx, insSelect, 0x04, 0x00, openPGPAID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNoOpenPGPApplet
		}
		return nil, err
	}
	return c, nil
}

func (c *Card) getData(ctx context.Context, tag uint16) ([]byte, error) {
	return c.command(ctx, insGetData, byte(tag>>8), byte(tag), nil)
}

// KeySlot describes one key slot.
type KeySlot struct {
	Slot        string `json:"slot"`
	Present     bool   `json:"present"`
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Created     int64  `json:"created,omitempty"`
	// Origin: generated (on the card), imported, or empty if unknown.
	Origin string `json:"origin,omitempty"`
	// Touch: off, on, fixed, cached, cached_fixed, or empty if the card has no touch policy.
	Touch string `json:"touch,omitempty"`

	attrs []byte
}

// Info is what the card tells about itself, readable without a PIN.
type Info struct {
	AID          string    `json:"aid"`
	Version      string    `json:"version"`
	Manufacturer string    `json:"manufacturer"`
	ManufID      uint16    `json:"manufacturerId"`
	Serial       string    `json:"serial"`
	Cardholder   string    `json:"cardholder,omitempty"`
	URL          string    `json:"url,omitempty"`
	SigCounter   int       `json:"signatureCounter"`
	PINRetries   int       `json:"pinRetries"`
	ResetRetries int       `json:"resetRetries"`
	AdminRetries int       `json:"adminRetries"`
	PINMaxLen    int       `json:"pinMaxLen"`
	PINForEach   bool      `json:"pinForEachSignature"` // PW1 valid for one PSO:CDS only
	Keys         []KeySlot `json:"keys"`
}

// Key returns the slot info, or nil.
func (in *Info) Key(s Slot) *KeySlot {
	for i := range in.Keys {
		if in.Keys[i].Slot == s.String() {
			return &in.Keys[i]
		}
	}
	return nil
}

// ReadInfo reads the application related data, cardholder data and counters.
func (c *Card) ReadInfo(ctx context.Context) (*Info, error) {
	raw, err := c.getData(ctx, 0x006E)
	if err != nil {
		return nil, err
	}
	ar, err := parseTLV(raw)
	if err != nil {
		return nil, err
	}
	in := &Info{}
	aid, ok := find(ar, 0x4F)
	if !ok || len(aid) < 14 || !bytes.Equal(aid[:6], openPGPAID) {
		return nil, fmt.Errorf("card: bad AID %X", aid)
	}
	in.AID = strings.ToUpper(hex.EncodeToString(aid))
	in.Version = fmt.Sprintf("%d.%d", aid[6], aid[7])
	in.ManufID = binary.BigEndian.Uint16(aid[8:10])
	in.Manufacturer = manufacturerName(in.ManufID)
	in.Serial = strings.ToUpper(hex.EncodeToString(aid[10:14]))

	if ps, ok := find(ar, 0xC4); ok && len(ps) >= 7 {
		in.PINForEach = ps[0] == 0x00
		in.PINMaxLen = int(ps[1] & 0x7F)
		in.PINRetries, in.ResetRetries, in.AdminRetries = int(ps[4]), int(ps[5]), int(ps[6])
	}
	fprs, _ := find(ar, 0xC5)
	times, _ := find(ar, 0xCD)
	keyInfo, _ := find(ar, 0xDE)
	for i, s := range []Slot{SlotSign, SlotDecrypt, SlotAuth} {
		k := KeySlot{Slot: s.String()}
		if a, ok := find(ar, uint32(0xC1+i)); ok {
			k.attrs = a
			k.Algorithm = algorithmName(a)
		}
		if len(fprs) >= 20*(i+1) {
			f := fprs[20*i : 20*(i+1)]
			if !allZero(f) {
				k.Present = true
				k.Fingerprint = strings.ToUpper(hex.EncodeToString(f))
			}
		}
		if len(times) >= 4*(i+1) {
			if t := binary.BigEndian.Uint32(times[4*i:]); t != 0 {
				k.Created = int64(t)
			}
		}
		for j := 0; j+1 < len(keyInfo); j += 2 {
			if keyInfo[j] == byte(s) {
				switch keyInfo[j+1] {
				case 1:
					k.Origin = "generated"
				case 2:
					k.Origin = "imported"
				}
				if keyInfo[j+1] != 0 {
					k.Present = true
				}
			}
		}
		// User interaction flags (touch), D6–D8: in 6E on 3.4 cards, else a GET DATA.
		uif, ok := find(ar, uint32(0xD6+i))
		if !ok {
			uif, _ = c.getData(ctx, uint16(0xD6+i))
		}
		if len(uif) > 0 {
			k.Touch = [...]string{"off", "on", "fixed", "cached", "cached_fixed"}[min(int(uif[0]), 4)]
		}
		in.Keys = append(in.Keys, k)
	}

	if ch, err := c.getData(ctx, 0x0065); err == nil {
		if objs, err := parseTLV(ch); err == nil {
			if n, ok := find(objs, 0x5B); ok {
				in.Cardholder = cardholderName(string(n))
			}
		}
	}
	if u, err := c.getData(ctx, 0x5F50); err == nil {
		in.URL = string(u)
	}
	if sst, err := c.getData(ctx, 0x007A); err == nil {
		if objs, err := parseTLV(sst); err == nil {
			if n, ok := find(objs, 0x93); ok && len(n) == 3 {
				in.SigCounter = int(n[0])<<16 | int(n[1])<<8 | int(n[2])
			}
		}
	}
	return in, nil
}

// PINRetries asks the card how many tries are left for a password
// reference (PW1Sign, PW1Other or PW3) without spending one. It returns
// -1 when the password is already verified.
func (c *Card) PINRetries(ctx context.Context, ref byte) (int, error) {
	_, err := c.command(ctx, insVerify, 0x00, ref, nil)
	if err == nil {
		return -1, nil
	}
	var se *StatusError
	if errors.As(err, &se) && se.Retries() >= 0 {
		return se.Retries(), nil
	}
	// Some cards (YubiKey) refuse the empty VERIFY: read the PW status bytes.
	ps, perr := c.getData(ctx, 0x00C4)
	if perr != nil || len(ps) < 7 {
		return 0, err
	}
	if ref == PW3 {
		return int(ps[6]), nil
	}
	return int(ps[4]), nil
}

// ResetCodeRetries returns the tries left for the reset code (0: none set).
func (c *Card) ResetCodeRetries(ctx context.Context) (int, error) {
	ps, err := c.getData(ctx, 0x00C4)
	if err != nil || len(ps) < 7 {
		return 0, err
	}
	return int(ps[5]), nil
}

// VerifyPIN presents PW1: mode 0x81 allows signing, 0x82 decryption and
// authentication.
func (c *Card) VerifyPIN(ctx context.Context, mode byte, pin string) error {
	if pin == "" {
		return ErrWrongPIN
	}
	if err := c.checkKDF(ctx); err != nil {
		return err
	}
	_, err := c.command(ctx, insVerify, 0x00, mode, []byte(pin))
	return err
}

// PublicKey reads the public key of a slot: the 7F49 template, with
// 81 (modulus) and 82 (exponent) for RSA, or 86 (point) for EC.
func (c *Card) PublicKey(ctx context.Context, s Slot) (map[uint32][]byte, error) {
	resp, err := c.command(ctx, insGenAsym, 0x81, 0x00, []byte{s.crt(), 0x00})
	if err != nil {
		return nil, err
	}
	objs, err := parseTLV(resp)
	if err != nil {
		return nil, err
	}
	out := map[uint32][]byte{}
	for _, tag := range []uint32{0x81, 0x82, 0x86} {
		if v, ok := find(objs, tag); ok {
			out[tag] = v
		}
	}
	if len(out) == 0 {
		return nil, errors.New("card: no public key in response")
	}
	return out, nil
}

// signRaw runs PSO:COMPUTE DIGITAL SIGNATURE on prepared input.
func (c *Card) signRaw(ctx context.Context, input []byte) ([]byte, error) {
	return c.command(ctx, insPSO, 0x9E, 0x9A, input)
}

// decipherRaw runs PSO:DECIPHER on prepared input.
func (c *Card) decipherRaw(ctx context.Context, input []byte) ([]byte, error) {
	return c.command(ctx, insPSO, 0x80, 0x86, input)
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// cardholderName turns "Surname<<Given<Names" into "Given Names Surname".
func cardholderName(s string) string {
	parts := strings.SplitN(s, "<<", 2)
	for i := range parts {
		parts[i] = strings.TrimSpace(strings.ReplaceAll(parts[i], "<", " "))
	}
	if len(parts) == 2 && parts[1] != "" {
		return parts[1] + " " + parts[0]
	}
	return parts[0]
}

// CreatedTime is a convenience for slot creation times.
func (k KeySlot) CreatedTime() time.Time { return time.Unix(k.Created, 0) }

func manufacturerName(id uint16) string {
	switch id {
	case 0x0001:
		return "PPC Card Systems"
	case 0x0002:
		return "Prism"
	case 0x0003:
		return "OpenFortress"
	case 0x0004:
		return "Wewid"
	case 0x0005:
		return "ZeitControl"
	case 0x0006:
		return "Yubico"
	case 0x0007:
		return "OpenKMS"
	case 0x0008:
		return "LogoEmail"
	case 0x0009:
		return "Fidesmo"
	case 0x000A:
		return "VivoKey"
	case 0x000B:
		return "Feitian"
	case 0x000F:
		return "Nitrokey"
	case 0x002A:
		return "Magrathea"
	case 0x0042:
		return "GnuPG e.V."
	case 0xF1D0:
		return "CanoKeys"
	case 0xF517:
		return "FSIJ (Gnuk)"
	}
	if id >= 0xFF00 {
		return "Test card"
	}
	return fmt.Sprintf("Unknown (%04X)", id)
}
