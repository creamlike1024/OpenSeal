package seal

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creamlike1024/openseal/core/card"
	"github.com/creamlike1024/openseal/core/engine"
)

// cardReq names a card for one call: the file descriptor of an open USB
// device (Android's UsbDeviceConnection), and the PIN when the call needs one.
type cardReq struct {
	Fd *int `json:"fd"`
	// Channel is a registered APDUChannel (NFC) instead of a USB device.
	Channel *int64 `json:"channel"`
	PIN     string `json:"pin"`
	// Serial, when set, is the card the key lives on: another card is
	// refused before its PIN is tried.
	Serial string `json:"serial"`
}

// openTransport reaches the card behind a USB file descriptor; set per
// platform (usb_linux.go), and by tests.
var openTransport func(ctx context.Context, fd int) (card.Transport, func(), error)

// cardMu serializes card sessions: one card conversation at a time.
var cardMu sync.Mutex

// cardTimeout bounds one card operation, touch confirmation included.
const cardTimeout = 2 * time.Minute

var (
	errNoCardFd    = &engine.Error{Code: "invalid_input", Msg: "missing card"}
	errNoTransport = &engine.Error{Code: "card_unsupported", Msg: "smart cards are not supported on this platform"}
)

type session struct {
	card  *card.Card
	info  *card.Info
	keys  *engine.CardKeys
	close func()
}

// openSession connects to the card, reads it, remembers which keys it
// holds and, for mode 0x81 (sign) or 0x82 (decrypt), presents the PIN.
func openSession(ctx context.Context, e *engine.Engine, r *cardReq, mode byte) (*session, error) {
	if r == nil || r.Fd == nil && r.Channel == nil {
		return nil, errNoCardFd
	}
	var t card.Transport
	var closeT func()
	var err error
	if r.Channel != nil {
		ch := channelByID(*r.Channel)
		if ch == nil {
			return nil, &engine.Error{Code: "card_removed", Msg: "the card connection is gone"}
		}
		t, closeT = channelTransport{ch}, func() {}
	} else {
		if openTransport == nil {
			return nil, errNoTransport
		}
		if t, closeT, err = openTransport(ctx, *r.Fd); err != nil {
			return nil, err
		}
	}
	s := &session{close: closeT}
	fail := func(err error) (*session, error) {
		closeT()
		return nil, err
	}
	if s.card, err = card.Open(ctx, t); err != nil {
		return fail(err)
	}
	if s.info, err = s.card.ReadInfo(ctx); err != nil {
		return fail(err)
	}
	if r.Serial != "" && mode != 0 && !strings.EqualFold(r.Serial, s.info.Serial) {
		return fail(&engine.Error{Code: "wrong_card", Msg: fmt.Sprintf("this is card %s, the key is on card %s", s.info.Serial, r.Serial)})
	}
	var fprs []string
	for _, k := range s.info.Keys {
		fprs = append(fprs, k.Fingerprint)
	}
	if _, err := e.RegisterCard(engine.CardBinding{Serial: s.info.Serial, Manufacturer: s.info.Manufacturer, Fingerprints: fprs}); err != nil {
		return fail(err)
	}
	impls, err := s.card.Keys(ctx, s.info)
	if err != nil {
		return fail(err)
	}
	s.keys = &engine.CardKeys{Serial: s.info.Serial, Keys: impls}
	if mode != 0 {
		if err := s.card.VerifyPIN(ctx, mode, r.PIN); err != nil {
			if errors.Is(err, card.ErrWrongPIN) {
				n, rerr := s.card.PINRetries(ctx, mode)
				if rerr != nil {
					n = -1
				}
				return fail(&engine.Error{Code: "wrong_pin", Msg: "wrong PIN", Retries: &n})
			}
			return fail(err)
		}
	}
	return s, nil
}

// withCard runs fn in a card session when r names a card, or plainly otherwise.
func withCard(e *engine.Engine, r *cardReq, mode byte, fn func(*engine.CardKeys) (any, error)) (any, error) {
	if r == nil {
		return fn(nil)
	}
	cardMu.Lock()
	defer cardMu.Unlock()
	ctx, cancel := cardContext(cardTimeout)
	defer cancel()
	s, err := openSession(ctx, e, r, mode)
	if err != nil {
		return nil, cardError(err)
	}
	defer s.close()
	res, err := fn(s.keys)
	return res, cardError(err)
}

type cardReadResult struct {
	Card *card.Info       `json:"card"`
	Keys []engine.KeyInfo `json:"keys"` // stored keys the card holds secrets for
}

func readCard(e *engine.Engine, r *cardReq) (any, error) {
	cardMu.Lock()
	defer cardMu.Unlock()
	ctx, cancel := cardContext(cardTimeout)
	defer cancel()
	s, err := openSession(ctx, e, r, 0)
	if err != nil {
		return nil, cardError(err)
	}
	defer s.close()
	return cardReadResult{Card: s.info, Keys: e.KeysOnCard(s.info.Serial)}, nil
}

// transportErr classifies errors of the platform transport; usb_linux.go sets it.
var transportErr = func(error) *engine.Error { return nil }

// cardError gives card failures the codes the UI handles.
func cardError(err error) error {
	if err == nil {
		return nil
	}
	var ee *engine.Error
	if errors.As(err, &ee) {
		return err
	}
	if te := transportErr(err); te != nil {
		return te
	}
	switch {
	case errors.Is(err, context.Canceled):
		return &engine.Error{Code: "cancelled", Msg: "cancelled"}
	case errors.Is(err, context.DeadlineExceeded):
		return &engine.Error{Code: "card_timeout", Msg: "the card did not answer in time (touch the key if it blinks)"}
	case errors.Is(err, card.ErrPINBlocked):
		return &engine.Error{Code: "pin_blocked", Msg: "PIN blocked: unblock it with the reset code or admin PIN"}
	case errors.Is(err, card.ErrWrongPIN):
		return &engine.Error{Code: "wrong_pin", Msg: "wrong PIN"}
	case errors.Is(err, card.ErrSecurityStatus):
		return &engine.Error{Code: "pin_required", Msg: "the card needs the PIN"}
	case errors.Is(err, card.ErrKDF):
		return &engine.Error{Code: "kdf_unsupported", Msg: "this card hashes PINs (KDF); not supported yet"}
	case errors.Is(err, card.ErrNoOpenPGPApplet):
		return &engine.Error{Code: "no_openpgp", Msg: "this card has no OpenPGP application"}
	}
	var se *card.StatusError
	if errors.As(err, &se) {
		return &engine.Error{Code: "card_error", Msg: se.Error()}
	}
	return &engine.Error{Code: "card_error", Msg: fmt.Sprintf("card: %v", err)}
}

var (
	cancelMu   sync.Mutex
	cancelCard context.CancelFunc
)

// cardContext bounds a card session and makes it the one CancelCard stops.
func cardContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	cancelMu.Lock()
	cancelCard = cancel
	cancelMu.Unlock()
	return ctx, func() {
		cancelMu.Lock()
		cancelCard = nil
		cancelMu.Unlock()
		cancel()
	}
}

// CancelCard stops the card operation under way, if any: the call
// returns the error "cancelled" and the reader is sent an ABORT.
func CancelCard() {
	cancelMu.Lock()
	defer cancelMu.Unlock()
	if cancelCard != nil {
		cancelCard()
	}
}

// tracing has USB card sessions log every CCID message, secrets redacted,
// in the ccid-probe text form after "ccidtrace "; for debug builds.
var tracing atomic.Bool

// SetTrace turns the CCID trace on or off.
func SetTrace(on bool) { tracing.Store(on) }
