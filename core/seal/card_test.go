package seal

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/eddsa"

	"github.com/creamlike1024/openseal/core/card"
	"github.com/creamlike1024/openseal/core/card/cardtest"
	"github.com/creamlike1024/openseal/core/engine"
)

func TestCardFacade(t *testing.T) {
	// A key made elsewhere; its secrets go on the simulated card, its
	// public key into the app.
	src, err := engine.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := src.Generate(engine.GenerateRequest{Name: "Dana", Email: "dana@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := src.Export(info.Fingerprint, true, false)
	ents, err := engine.ParseEntities(sec)
	if err != nil {
		t.Fatal(err)
	}
	ent := ents[0]
	fpr := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	sim := &cardtest.Card{
		PIN:          "246810",
		Serial:       0x00C0FFEE,
		Cardholder:   "Doe<<Dana",
		MaxChunk:     64,
		Sign:         ed25519.NewKeyFromSeed(ent.PrivateKey.PrivateKey.(*eddsa.PrivateKey).D),
		Decrypt:      ent.Subkeys[0].PrivateKey.PrivateKey,
		Fingerprints: [3][]byte{fpr(info.Subkeys[0].Fingerprint), fpr(info.Subkeys[1].Fingerprint), nil},
	}
	old := openTransport
	openTransport = func(context.Context, int) (card.Transport, func(), error) { return sim, func() {}, nil }
	defer func() { openTransport = old }()

	pub, _ := src.Export(info.Fingerprint, false, true)
	call(t, "keys.import", map[string]any{"input": map[string]any{"text": string(pub)}})

	var read struct {
		Card struct {
			Serial, Cardholder, Manufacturer string
			PINRetries                       int
			Keys                             []struct{ Slot, Algorithm, Fingerprint string }
		}
		Keys []struct {
			Fingerprint string
			OnCard      bool
			CardSerial  string
		}
	}
	json.Unmarshal(call(t, "card.read", map[string]any{"card": map[string]any{"fd": 3}}), &read)
	if read.Card.Serial != "00C0FFEE" || read.Card.Cardholder != "Dana Doe" || read.Card.PINRetries != 3 ||
		read.Card.Keys[0].Algorithm != "Ed25519" || read.Card.Keys[1].Algorithm != "Cv25519" {
		t.Fatalf("card: %+v", read.Card)
	}
	if len(read.Keys) != 1 || read.Keys[0].Fingerprint != info.Fingerprint || !read.Keys[0].OnCard || read.Keys[0].CardSerial != "00C0FFEE" {
		t.Fatalf("keys on card: %+v", read.Keys)
	}

	// Another card: refused before its PIN is tried.
	var w env
	b0, _ := json.Marshal(map[string]any{"input": map[string]any{"text": "x"}, "signer": info.Fingerprint, "card": map[string]any{"fd": 3, "pin": "000000", "serial": "DEADBEEF"}})
	json.Unmarshal(Call("sign", b0), &w)
	if w.OK || w.Error.Code != "wrong_card" || sim.Retries != 3 {
		t.Fatalf("wrong card: %+v %+v retries %d", w, w.Error, sim.Retries)
	}

	// Wrong PIN: the error carries the tries left.
	var e env
	b, _ := json.Marshal(map[string]any{"input": map[string]any{"text": "x"}, "signer": info.Fingerprint, "card": map[string]any{"fd": 3, "pin": "000000"}})
	json.Unmarshal(Call("sign", b), &e)
	if e.OK || e.Error.Code != "wrong_pin" || e.Error.Retries == nil || *e.Error.Retries != 2 {
		t.Fatalf("wrong PIN: %+v %+v", e, e.Error)
	}

	var signed struct{ Text string }
	json.Unmarshal(call(t, "sign", map[string]any{"input": map[string]any{"text": "hello card"}, "signer": info.Fingerprint, "mode": "cleartext", "card": map[string]any{"fd": 3, "pin": "246810"}}), &signed)
	var ver struct {
		Result struct{ Status, Fingerprint string }
	}
	json.Unmarshal(call(t, "verify", map[string]any{"input": map[string]any{"text": signed.Text}}), &ver)
	if ver.Result.Status != "valid" || ver.Result.Fingerprint != info.Fingerprint {
		t.Fatalf("verify: %+v", ver)
	}

	var enc struct{ Text string }
	json.Unmarshal(call(t, "encrypt", map[string]any{"input": map[string]any{"text": "for the card"}, "recipients": []string{info.Fingerprint}, "armor": true}), &enc)
	var ins struct{ Recipients []struct{ OnCard bool } }
	json.Unmarshal(call(t, "inspect", map[string]any{"input": map[string]any{"text": enc.Text}}), &ins)
	if len(ins.Recipients) != 1 || !ins.Recipients[0].OnCard {
		t.Fatalf("inspect: %+v", ins)
	}
	var dec struct{ Text string }
	json.Unmarshal(call(t, "decrypt", map[string]any{"input": map[string]any{"text": enc.Text}, "key": info.Fingerprint, "card": map[string]any{"fd": 3, "pin": "246810"}}), &dec)
	if dec.Text != "for the card" {
		t.Fatalf("decrypt: %q", dec.Text)
	}
	if sim.Signs != 1 || sim.Decrypts != 1 {
		t.Fatalf("card ops %d/%d", sim.Signs, sim.Decrypts)
	}
}
