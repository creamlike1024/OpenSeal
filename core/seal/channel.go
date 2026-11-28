package seal

import (
	"context"
	"sync"

	"github.com/creamlike1024/openseal/core/engine"
)

// APDUChannel is a card connection the platform provides, such as an NFC
// IsoDep tag on Android. Transmit sends one command APDU and returns the
// response APDU with its status words. It may block; the platform bounds
// it with its own timeout.
type APDUChannel interface {
	Transmit(apdu []byte) ([]byte, error)
}

var (
	chMu     sync.Mutex
	channels = map[int64]APDUChannel{}
	chNext   int64
)

// RegisterChannel makes a channel usable in requests as {"card":{"channel":id}}.
func RegisterChannel(ch APDUChannel) int64 {
	chMu.Lock()
	defer chMu.Unlock()
	chNext++
	channels[chNext] = ch
	return chNext
}

// ReleaseChannel forgets a channel; the platform closes the connection.
func ReleaseChannel(id int64) {
	chMu.Lock()
	defer chMu.Unlock()
	delete(channels, id)
}

func channelByID(id int64) APDUChannel {
	chMu.Lock()
	defer chMu.Unlock()
	return channels[id]
}

// channelTransport adapts an APDUChannel to card.Transport. A context
// cannot stop a platform call under way; it is checked between commands.
type channelTransport struct{ ch APDUChannel }

func (c channelTransport) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, err := c.ch.Transmit(apdu)
	if err != nil {
		return nil, &engine.Error{Code: "nfc_lost", Msg: "the card left the NFC field: " + err.Error()}
	}
	return r, nil
}
