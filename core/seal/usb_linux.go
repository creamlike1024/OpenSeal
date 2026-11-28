package seal

import (
	"context"
	"errors"
	"log"
	"time"

	ccid "github.com/creamlike1024/go-ccid"
	"github.com/creamlike1024/go-ccid/usbfs"

	"github.com/creamlike1024/openseal/core/card"
	"github.com/creamlike1024/openseal/core/engine"
)

func init() {
	openTransport = openUSB
	transportErr = usbError
}

// openUSB connects to the card in the first CCID interface of a usbfs
// file descriptor, which stays the caller's.
// busyWait bounds the wait for a card still busy with a command given up
// on: a YubiKey ignores ABORT while it waits for a touch, and gives up by
// itself after 15 seconds.
const busyWait = 20 * time.Second

func openUSB(ctx context.Context, fd int) (card.Transport, func(), error) {
	deadline := time.Now().Add(busyWait)
	for {
		t, closeT, err := connectUSB(ctx, fd)
		if !errors.Is(err, ccid.ErrSlotBusy) || time.Now().After(deadline) {
			return t, closeT, err
		}
		log.Printf("ccid: slot busy on power on; waiting for the card")
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// connectUSB connects to the card in the first CCID interface of a usbfs
// file descriptor, which stays the caller's.
func connectUSB(ctx context.Context, fd int) (card.Transport, func(), error) {
	dev, err := usbfs.FromFD(fd, nil)
	if err != nil {
		return nil, nil, err
	}
	ifs := dev.Interfaces()
	if len(ifs) == 0 {
		dev.Close()
		return nil, nil, &engine.Error{Code: "no_ccid", Msg: "this USB device is not a smart card reader"}
	}
	ep, err := dev.Claim(ifs[0])
	if err != nil {
		dev.Close()
		return nil, nil, err
	}
	opts := &ccid.Options{Log: log.Printf}
	if tracing.Load() {
		d, _ := ifs[0].Descriptor.MarshalBinary()
		log.Printf("ccidtrace descriptor %x", d)
		log.Printf("ccidtrace # %04x:%04x %v level", dev.VendorID(), dev.ProductID(), ifs[0].Descriptor.ExchangeLevel())
		opts.Trace = func(dir ccid.Direction, m []byte) {
			arrow, note := ">", ""
			if dir&^ccid.Redacted == ccid.FromReader {
				arrow = "<"
			}
			if dir&ccid.Redacted != 0 {
				note = " redacted"
			}
			log.Printf("ccidtrace %s %x%s", arrow, m, note)
		}
	}
	r, err := ccid.Open(ep, ifs[0].Descriptor, opts)
	if err != nil {
		dev.Close()
		return nil, nil, err
	}
	c, err := r.Connect(ctx, 0, nil)
	if err != nil {
		r.Close()
		dev.Close()
		return nil, nil, err
	}
	return c, func() {
		dctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := c.Disconnect(dctx); err != nil {
			// Busy with a command given up on: the next session waits for it.
			log.Printf("ccid: power off: %v", err)
		}
		r.Close()
		dev.Close()
	}, nil
}

func usbError(err error) *engine.Error {
	switch {
	case errors.Is(err, usbfs.ErrDisconnected), errors.Is(err, ccid.ErrNoCard):
		return &engine.Error{Code: "card_removed", Msg: "the card was removed"}
	case errors.Is(err, usbfs.ErrBusy), errors.Is(err, ccid.ErrSlotBusy):
		return &engine.Error{Code: "card_busy", Msg: "the card is in use by another app"}
	case errors.Is(err, ccid.ErrCardMute), errors.Is(err, usbfs.ErrTimeout):
		return &engine.Error{Code: "card_timeout", Msg: "the card did not answer"}
	}
	return nil
}
