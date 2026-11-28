package seal

import (
	"encoding/json"
	"os"
	"testing"
)

// TestMain opens one store for the package: Init is once per process.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sealtest")
	if err != nil {
		panic(err)
	}
	if err := Init(dir); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type env struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Retries *int   `json:"retries"`
	} `json:"error"`
}

func call(t *testing.T, method string, req any) json.RawMessage {
	t.Helper()
	b, _ := json.Marshal(req)
	var e env
	if err := json.Unmarshal(Call(method, b), &e); err != nil {
		t.Fatal(err)
	}
	if !e.OK {
		t.Fatalf("%s: %s %s", method, e.Error.Code, e.Error.Message)
	}
	return e.Result
}

func TestFacade(t *testing.T) {
	var k struct{ Fingerprint string }
	json.Unmarshal(call(t, "keys.generate", map[string]any{"name": "A", "email": "a@x", "passphrase": "pw"}), &k)

	// Text in, text out.
	var enc struct{ Text string }
	json.Unmarshal(call(t, "encrypt", map[string]any{"input": map[string]any{"text": "hi"}, "recipients": []string{k.Fingerprint}, "armor": true}), &enc)

	// File descriptor in and out.
	dir := t.TempDir()
	os.WriteFile(dir+"/ct", []byte(enc.Text), 0o600)
	in, _ := os.Open(dir + "/ct")
	out, _ := os.Create(dir + "/pt")
	call(t, "decrypt", map[string]any{"input": map[string]any{"fd": int(in.Fd())}, "outputFd": int(out.Fd()), "key": k.Fingerprint, "passphrase": "pw"})
	if b, _ := os.ReadFile(dir + "/pt"); string(b) != "hi" {
		t.Fatalf("got %q", b)
	}

	var e env
	json.Unmarshal(Call("keys.checkPassphrase", []byte(`{"fingerprint":"`+k.Fingerprint+`","passphrase":"x"}`)), &e)
	if e.OK || e.Error.Code != "bad_passphrase" {
		t.Fatalf("%+v", e)
	}
}
