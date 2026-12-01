package seal

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/creamlike1024/openseal/core/card"
	"github.com/creamlike1024/openseal/core/card/cardtest"
)

func useSim(t *testing.T, sim *cardtest.Card) {
	t.Helper()
	old := openTransport
	openTransport = func(context.Context, int) (card.Transport, func(), error) { return sim, func() {}, nil }
	t.Cleanup(func() { openTransport = old })
}

func fail(t *testing.T, method string, req any) env {
	t.Helper()
	b, _ := json.Marshal(req)
	var e env
	json.Unmarshal(Call(method, b), &e)
	if e.OK {
		t.Fatalf("%s: unexpectedly ok", method)
	}
	return e
}

type cardKeyResult struct {
	Card struct {
		Serial       string
		PINRetries   int
		AdminRetries int
		Keys         []struct {
			Slot, Algorithm, Fingerprint string
			Present                      bool
		}
	}
	Key struct {
		Fingerprint string
		HasSecret   bool
		OnCard      bool
		CardSerial  string
		Subkeys     []struct{ Fingerprint string }
	}
}

var usb = map[string]any{"fd": 3}

func pinned(pin string) map[string]any { return map[string]any{"fd": 3, "pin": pin} }

// roundTrip signs and decrypts with a card key through the facade.
func roundTrip(t *testing.T, fpr, pin string, sim *cardtest.Card) {
	t.Helper()
	signs, decs := sim.Signs, sim.Decrypts
	var signed struct{ Text string }
	json.Unmarshal(call(t, "sign", map[string]any{"input": map[string]any{"text": "card mgmt"}, "signer": fpr, "mode": "cleartext", "card": pinned(pin)}), &signed)
	var ver struct {
		Result struct{ Status, Fingerprint string }
	}
	json.Unmarshal(call(t, "verify", map[string]any{"input": map[string]any{"text": signed.Text}}), &ver)
	if ver.Result.Status != "valid" || ver.Result.Fingerprint != fpr {
		t.Fatalf("verify: %+v", ver)
	}
	var enc struct{ Text string }
	json.Unmarshal(call(t, "encrypt", map[string]any{"input": map[string]any{"text": "to the card"}, "recipients": []string{fpr}, "armor": true}), &enc)
	var dec struct{ Text string }
	json.Unmarshal(call(t, "decrypt", map[string]any{"input": map[string]any{"text": enc.Text}, "key": fpr, "card": pinned(pin)}), &dec)
	if dec.Text != "to the card" {
		t.Fatalf("decrypt %q", dec.Text)
	}
	if sim.Signs != signs+1 || sim.Decrypts != decs+1 {
		t.Fatal("operations did not use the card")
	}
}

func TestCardPINs(t *testing.T) {
	sim := &cardtest.Card{PIN: "123456", Serial: 0x11111111, MaxChunk: 100}
	useSim(t, sim)

	e := fail(t, "card.changePin", map[string]any{"card": usb, "which": "user", "old": "000000", "new": "654321"})
	if e.Error.Code != "wrong_pin" || *e.Error.Retries != 2 {
		t.Fatalf("wrong old PIN: %+v", e.Error)
	}
	if e := fail(t, "card.changePin", map[string]any{"card": usb, "which": "user", "old": "123456", "new": "123"}); e.Error.Code != "pin_too_short" {
		t.Fatalf("short: %+v", e.Error)
	}
	call(t, "card.changePin", map[string]any{"card": usb, "which": "user", "old": "123456", "new": "654321"})
	call(t, "card.changePin", map[string]any{"card": usb, "which": "admin", "old": "12345678", "new": "87654321"})
	if sim.PIN != "654321" || sim.Admin != "87654321" {
		t.Fatalf("PINs %q %q", sim.PIN, sim.Admin)
	}

	// Block the PIN, then unblock it with the admin PIN.
	for i := 0; i < 3; i++ {
		fail(t, "card.changePin", map[string]any{"card": usb, "which": "user", "old": "000000", "new": "111111"})
	}
	var rr cardKeyResult
	json.Unmarshal(call(t, "card.read", map[string]any{"card": usb}), &rr)
	if rr.Card.PINRetries != 0 {
		t.Fatalf("retries %d", rr.Card.PINRetries)
	}
	if e := fail(t, "card.unblockPin", map[string]any{"card": usb, "admin": "12345678", "new": "222222"}); e.Error.Code != "wrong_admin_pin" || *e.Error.Retries != 2 {
		t.Fatalf("wrong admin: %+v", e.Error)
	}
	json.Unmarshal(call(t, "card.unblockPin", map[string]any{"card": usb, "admin": "87654321", "new": "222222"}), &rr)
	if rr.Card.PINRetries != 3 || rr.Card.AdminRetries != 3 || sim.PIN != "222222" {
		t.Fatalf("after unblock: %+v pin %q", rr.Card, sim.PIN)
	}
}

func TestCardGenerate(t *testing.T) {
	for _, algo := range []string{"curve25519", "rsa2048"} {
		t.Run(algo, func(t *testing.T) {
			sim := &cardtest.Card{PIN: "123456", Serial: 0x22220000, MaxChunk: 120, ForEach: true}
			useSim(t, sim)
			req := map[string]any{"card": usb, "admin": "12345678", "pin": "123456", "name": "Gen " + algo, "email": "gen@example.com", "algorithm": algo}

			// A wrong user PIN stops before anything changes.
			bad := map[string]any{}
			for k, v := range req {
				bad[k] = v
			}
			bad["pin"] = "999999"
			if e := fail(t, "card.generate", bad); e.Error.Code != "wrong_pin" || sim.Fingerprints[0] != nil {
				t.Fatalf("bad PIN: %+v", e.Error)
			}

			var res cardKeyResult
			json.Unmarshal(call(t, "card.generate", req), &res)
			k := res.Key
			if k.HasSecret || !k.OnCard || k.CardSerial != "22220000" || len(k.Subkeys) != 3 {
				t.Fatalf("key: %+v", k)
			}
			for i, s := range res.Card.Keys {
				if !s.Present || s.Fingerprint != k.Subkeys[i].Fingerprint {
					t.Fatalf("slot %d: %+v vs %s", i, s, k.Subkeys[i].Fingerprint)
				}
			}
			t.Logf("%s: %s / %s / %s", algo, res.Card.Keys[0].Algorithm, res.Card.Keys[1].Algorithm, res.Card.Keys[2].Algorithm)
			roundTrip(t, k.Fingerprint, "123456", sim)

			if e := fail(t, "card.generate", req); e.Error.Code != "card_has_keys" {
				t.Fatalf("second generate: %+v", e.Error)
			}
		})
	}
}

func TestCardMoveKey(t *testing.T) {
	cases := []struct {
		name, algo string
		native     bool
	}{{"cv25519-be", "curve25519", false}, {"cv25519-le", "curve25519", true}, {"rsa3072", "rsa3072", false}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sim := &cardtest.Card{PIN: "123456", Serial: 0x33330000, Cv25519Native: tc.native}
			useSim(t, sim)
			var k struct{ Fingerprint string }
			json.Unmarshal(call(t, "keys.generate", map[string]any{"name": "Mover", "email": "m@example.com", "passphrase": "pp", "algorithm": tc.algo}), &k)

			move := map[string]any{"card": usb, "admin": "12345678", "fingerprint": k.Fingerprint, "passphrase": "wrong", "deleteLocal": true}
			if e := fail(t, "card.moveKey", move); e.Error.Code != "bad_passphrase" || sim.Commands != 0 {
				t.Fatalf("bad passphrase: %+v (card commands %d)", e.Error, sim.Commands)
			}
			move["passphrase"] = "pp"
			var res cardKeyResult
			json.Unmarshal(call(t, "card.moveKey", move), &res)
			if res.Key.HasSecret || !res.Key.OnCard {
				t.Fatalf("moved key: %+v", res.Key)
			}
			roundTrip(t, k.Fingerprint, "123456", sim)
		})
	}
}

func TestCardReset(t *testing.T) {
	sim := &cardtest.Card{PIN: "123456", Serial: 0x44440000}
	useSim(t, sim)
	var res cardKeyResult
	json.Unmarshal(call(t, "card.generate", map[string]any{"card": usb, "admin": "12345678", "pin": "123456", "name": "Reset Me"}), &res)
	fpr := res.Key.Fingerprint

	if e := fail(t, "card.reset", map[string]any{"card": usb, "admin": "00000000"}); e.Error.Code != "wrong_admin_pin" {
		t.Fatalf("wrong admin: %+v", e.Error)
	}
	json.Unmarshal(call(t, "card.reset", map[string]any{"card": usb, "admin": "12345678"}), &res)
	for _, s := range res.Card.Keys {
		if s.Present {
			t.Fatalf("slot after reset: %+v", s)
		}
	}
	var k struct{ OnCard bool }
	json.Unmarshal(call(t, "keys.get", map[string]any{"fingerprint": fpr}), &k)
	if k.OnCard {
		t.Fatal("key still bound to the reset card")
	}
	if sim.PIN != "123456" {
		t.Fatalf("PIN after reset %q", sim.PIN)
	}
}

func TestCardResetForgotAdmin(t *testing.T) {
	for _, needPW1 := range []bool{false, true} {
		sim := &cardtest.Card{PIN: "123456", Admin: "forgotten-admin", Serial: 0x55550000, NeedPW1Blocked: needPW1}
		useSim(t, sim)
		var res cardKeyResult
		json.Unmarshal(call(t, "card.generate", map[string]any{"card": usb, "admin": "forgotten-admin", "pin": "123456", "name": "Lost Admin"}), &res)
		json.Unmarshal(call(t, "card.reset", map[string]any{"card": usb, "forgot": true}), &res)
		for _, s := range res.Card.Keys {
			if s.Present {
				t.Fatalf("slot after reset: %+v", s)
			}
		}
		if sim.PIN != "123456" || sim.Admin != "12345678" || res.Card.AdminRetries != 3 || res.Card.PINRetries != 3 {
			t.Fatalf("after reset (needPW1 %v): %+v pins %q %q", needPW1, res.Card, sim.PIN, sim.Admin)
		}
	}
}

func TestSetExpiryFacade(t *testing.T) {
	var k struct{ Fingerprint string }
	json.Unmarshal(call(t, "keys.generate", map[string]any{"name": "Exp", "passphrase": "pp"}), &k)
	at := time.Now().Add(720 * time.Hour).Unix()
	var got struct{ Expires int64 }
	json.Unmarshal(call(t, "keys.setExpiry", map[string]any{"fingerprint": k.Fingerprint, "passphrase": "pp", "expiresAt": at}), &got)
	if got.Expires != at {
		t.Fatalf("expires %d", got.Expires)
	}

	// On a card: the card signs, after the PIN.
	sim := &cardtest.Card{PIN: "123456", Serial: 0x77770000}
	useSim(t, sim)
	var res cardKeyResult
	json.Unmarshal(call(t, "card.generate", map[string]any{"card": usb, "admin": "12345678", "pin": "123456", "name": "Card Exp"}), &res)
	if e := fail(t, "keys.setExpiry", map[string]any{"fingerprint": res.Key.Fingerprint, "expiresAt": at, "card": pinned("000000")}); e.Error.Code != "wrong_pin" {
		t.Fatalf("wrong PIN: %+v", e.Error)
	}
	signs := sim.Signs
	json.Unmarshal(call(t, "keys.setExpiry", map[string]any{"fingerprint": res.Key.Fingerprint, "expiresAt": at, "card": pinned("123456")}), &got)
	if got.Expires != at || sim.Signs <= signs {
		t.Fatalf("card expiry %d, signs %d -> %d", got.Expires, signs, sim.Signs)
	}
}

func TestUserIDFacade(t *testing.T) {
	var k struct{ Fingerprint string }
	json.Unmarshal(call(t, "keys.generate", map[string]any{"name": "Fac", "email": "fac@example.com", "passphrase": "pp"}), &k)
	var got struct {
		UserIDs []struct {
			Raw, Email string
			Revoked    bool
		} `json:"userIds"`
		Revoked bool
	}
	json.Unmarshal(call(t, "keys.addUserId", map[string]any{"fingerprint": k.Fingerprint, "passphrase": "pp", "email": "fac@two.example"}), &got)
	if len(got.UserIDs) != 2 {
		t.Fatalf("%+v", got)
	}
	var cert struct{ Text string }
	json.Unmarshal(call(t, "keys.revocationCert", map[string]any{"fingerprint": k.Fingerprint, "passphrase": "pp", "reason": 1}), &cert)
	if !strings.Contains(cert.Text, "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("cert %q", cert.Text)
	}
	json.Unmarshal(call(t, "keys.revoke", map[string]any{"fingerprint": k.Fingerprint, "passphrase": "pp", "reason": 3}), &got)
	if !got.Revoked {
		t.Fatal("not revoked")
	}
}
