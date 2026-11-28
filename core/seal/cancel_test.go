package seal

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/creamlike1024/openseal/core/card"
	"github.com/creamlike1024/openseal/core/card/cardtest"
)

// touchCard waits for a touch that never comes on PSO, as a YubiKey with
// a touch policy, until the context ends.
type touchCard struct{ *cardtest.Card }

func (c touchCard) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	if len(apdu) > 1 && apdu[1] == 0x2A {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return c.Card.Transmit(ctx, apdu)
}

func TestCardCancel(t *testing.T) {
	sim := &cardtest.Card{PIN: "123456", Serial: 0x66660000}
	useSim(t, sim)
	var res cardKeyResult
	json.Unmarshal(call(t, "card.generate", map[string]any{"card": usb, "admin": "12345678", "pin": "123456", "name": "Touch"}), &res)
	// From now on, the card waits for a touch on every PSO.
	openTransport = func(context.Context, int) (card.Transport, func(), error) { return touchCard{sim}, func() {}, nil }

	done := make(chan env, 1)
	go func() {
		b, _ := json.Marshal(map[string]any{"input": map[string]any{"text": "x"}, "signer": res.Key.Fingerprint, "card": pinned("123456")})
		var e env
		json.Unmarshal(Call("sign", b), &e)
		done <- e
	}()
	start := time.Now()
	for {
		select {
		case e := <-done:
			if e.OK || e.Error.Code != "cancelled" {
				t.Fatalf("sign: %+v %+v", e, e.Error)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("cancelled after %v", d)
			}
			// The next call works.
			call(t, "card.read", map[string]any{"card": usb})
			return
		case <-time.After(20 * time.Millisecond):
			Call("card.cancel", nil)
		}
	}
}
