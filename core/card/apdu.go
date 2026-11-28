// Package card speaks the OpenPGP smart card application (v2.0–3.4) over
// any APDU transport: go-ccid on Android and Linux, NFC, or PC/SC on a
// desktop for development.
package card

import (
	"context"
	"errors"
	"fmt"
)

// Transport sends one command APDU and returns the response APDU, data
// followed by the two status bytes. It does not handle 61xx or chaining;
// the Card does.
type Transport interface {
	Transmit(ctx context.Context, apdu []byte) ([]byte, error)
}

// StatusError is a status word other than 9000.
type StatusError struct {
	SW  uint16
	Ins byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("card: %s (SW %04X, INS %02X)", swText(e.SW), e.SW, e.Ins)
}

// Errors the caller tells apart; StatusError matches them with errors.Is.
var (
	ErrWrongPIN        = errors.New("card: wrong PIN")
	ErrPINBlocked      = errors.New("card: PIN blocked")
	ErrSecurityStatus  = errors.New("card: security status not satisfied")
	ErrNotFound        = errors.New("card: not found")
	ErrConditions      = errors.New("card: conditions of use not satisfied")
	ErrNotSupported    = errors.New("card: not supported")
	ErrNoOpenPGPApplet = errors.New("card: no OpenPGP application")
)

func (e *StatusError) Is(target error) bool {
	switch target {
	case ErrWrongPIN:
		return e.SW&0xFFF0 == 0x63C0 || e.SW == 0x6982 && e.Ins == insVerify
	case ErrPINBlocked:
		return e.SW == 0x6983
	case ErrSecurityStatus:
		return e.SW == 0x6982
	case ErrNotFound:
		return e.SW == 0x6A82 || e.SW == 0x6A88
	case ErrConditions:
		return e.SW == 0x6985
	case ErrNotSupported:
		return e.SW == 0x6D00 || e.SW == 0x6E00 || e.SW == 0x6A81
	}
	return false
}

// Retries returns the remaining tries a wrong-PIN status reports, or -1.
func (e *StatusError) Retries() int {
	if e.SW&0xFFF0 == 0x63C0 {
		return int(e.SW & 0x0F)
	}
	return -1
}

func swText(sw uint16) string {
	switch {
	case sw&0xFFF0 == 0x63C0:
		return fmt.Sprintf("wrong PIN, %d tries left", sw&0x0F)
	}
	switch sw {
	case 0x6581:
		return "memory failure"
	case 0x6700:
		return "wrong length"
	case 0x6982:
		return "security status not satisfied"
	case 0x6983:
		return "PIN blocked"
	case 0x6985:
		return "conditions of use not satisfied"
	case 0x6A80:
		return "incorrect data"
	case 0x6A82:
		return "file or application not found"
	case 0x6A88:
		return "data object not found"
	case 0x6B00:
		return "wrong parameters"
	case 0x6D00:
		return "instruction not supported"
	case 0x6E00:
		return "class not supported"
	case 0x6F00:
		return "unknown error"
	}
	return "error"
}

const (
	insSelect      = 0xA4
	insGetData     = 0xCA
	insVerify      = 0x20
	insPSO         = 0x2A
	insGenAsym     = 0x47
	insGetResponse = 0xC0
)

// maxGetResponse bounds a response assembled from 61xx.
const maxResponse = 64 << 10

// command sends one command, chaining data longer than 255 bytes
// (ISO 7816-4 command chaining) and collecting 61xx responses.
func (c *Card) command(ctx context.Context, ins, p1, p2 byte, data []byte) ([]byte, error) {
	for len(data) > 255 {
		if _, err := c.exchange(ctx, 0x10, ins, p1, p2, data[:255]); err != nil {
			return nil, err
		}
		data = data[255:]
	}
	return c.exchange(ctx, 0x00, ins, p1, p2, data)
}

func (c *Card) exchange(ctx context.Context, cla, ins, p1, p2 byte, data []byte) ([]byte, error) {
	apdu := []byte{cla, ins, p1, p2}
	if len(data) > 0 {
		apdu = append(apdu, byte(len(data)))
		apdu = append(apdu, data...)
	}
	if ins != insVerify { // VERIFY returns no data: case 1 or 3, no Le
		apdu = append(apdu, 0x00) // Le: up to 256
	}
	resp, err := c.t.Transmit(ctx, apdu)
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		if len(resp) < 2 {
			return nil, fmt.Errorf("card: short response (%d bytes)", len(resp))
		}
		body, sw1, sw2 := resp[:len(resp)-2], resp[len(resp)-2], resp[len(resp)-1]
		out = append(out, body...)
		switch {
		case sw1 == 0x90 && sw2 == 0x00:
			return out, nil
		case sw1 == 0x61:
			if len(out) > maxResponse {
				return nil, errors.New("card: response too long")
			}
			resp, err = c.t.Transmit(ctx, []byte{0x00, insGetResponse, 0x00, 0x00, sw2})
		case sw1 == 0x6C && cla&0x10 == 0:
			apdu[len(apdu)-1] = sw2
			resp, err = c.t.Transmit(ctx, apdu)
		default:
			return nil, &StatusError{SW: uint16(sw1)<<8 | uint16(sw2), Ins: ins}
		}
		if err != nil {
			return nil, err
		}
	}
}
