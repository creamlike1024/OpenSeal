package seal

import (
	"context"
	"errors"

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
func openUSB(ctx context.Context, fd int) (card.Transport, func(), error) {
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
	r, err := ccid.Open(ep, ifs[0].Descriptor, nil)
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
		dctx, cancel := context.WithTimeout(context.Background(), 3e9)
		defer cancel()
		c.Disconnect(dctx)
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
