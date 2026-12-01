// Package seal is the platform-neutral entry point of the OpenSeal core,
// bound to Android with gomobile and usable through any other FFI.
//
// Every call takes a method name and a JSON request and returns a JSON
// envelope: {"ok":true,"result":...} or {"ok":false,"error":{"code","message"}}.
// Files are passed as file descriptors, which the core takes ownership of
// and closes.
package seal

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/creamlike1024/openseal/core/engine"
)

// Version of the core API.
const Version = "0.1.0"

var (
	mu  sync.Mutex
	eng *engine.Engine
)

// Init opens the key store in dataDir. It must be called before Call.
func Init(dataDir string) error {
	mu.Lock()
	defer mu.Unlock()
	if eng != nil {
		return nil
	}
	e, err := engine.Open(dataDir)
	if err != nil {
		return err
	}
	eng = e
	return nil
}

type envelope struct {
	OK     bool        `json:"ok"`
	Result any         `json:"result,omitempty"`
	Error  *errPayload `json:"error,omitempty"`
}

type errPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Retries *int   `json:"retries,omitempty"`
}

// Call runs one method. It never returns an error itself: failures are in
// the envelope.
func Call(method string, req []byte) []byte {
	res, err := dispatch(method, req)
	var env envelope
	if err != nil {
		code := "internal"
		var retries *int
		var ee *engine.Error
		if errors.As(err, &ee) {
			code, retries = ee.Code, ee.Retries
		}
		env.Error = &errPayload{Code: code, Message: err.Error(), Retries: retries}
	} else {
		env.OK = true
		env.Result = res
	}
	b, merr := json.Marshal(env)
	if merr != nil {
		b, _ = json.Marshal(envelope{Error: &errPayload{Code: "internal", Message: merr.Error()}})
	}
	return b
}

// io describes where data comes from or goes to.
type source struct {
	Fd   *int    `json:"fd"`
	Text *string `json:"text"`
	// B64 carries binary data, base64-encoded.
	B64 *string `json:"b64"`
}

func (s *source) open() (io.ReadCloser, error) {
	switch {
	case s == nil:
		return nil, &engine.Error{Code: "invalid_input", Msg: "missing input"}
	case s.Fd != nil:
		return os.NewFile(uintptr(*s.Fd), "in"), nil
	case s.Text != nil:
		return io.NopCloser(strings.NewReader(*s.Text)), nil
	case s.B64 != nil:
		b, err := base64.StdEncoding.DecodeString(*s.B64)
		if err != nil {
			return nil, &engine.Error{Code: "invalid_input", Msg: "bad base64"}
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	}
	return nil, &engine.Error{Code: "invalid_input", Msg: "missing input"}
}

func (s *source) close() {
	if s != nil && s.Fd != nil {
		// Only reached when open was never called.
		os.NewFile(uintptr(*s.Fd), "in").Close()
	}
}

// sink is a file descriptor or, when absent, an in-memory buffer returned as text.
type sink struct {
	f   *os.File
	buf bytes.Buffer
}

func openSink(fd *int) *sink {
	s := &sink{}
	if fd != nil {
		s.f = os.NewFile(uintptr(*fd), "out")
	}
	return s
}

func (s *sink) Write(p []byte) (int, error) {
	if s.f != nil {
		return s.f.Write(p)
	}
	return s.buf.Write(p)
}

func (s *sink) close() error {
	if s.f != nil {
		return s.f.Close()
	}
	return nil
}

func (s *sink) text() *string {
	if s.f != nil {
		return nil
	}
	t := s.buf.String()
	return &t
}

func decode(req []byte, v any) error {
	if len(req) == 0 {
		return nil
	}
	if err := json.Unmarshal(req, v); err != nil {
		return &engine.Error{Code: "invalid_input", Msg: "bad request: " + err.Error()}
	}
	return nil
}

type fprReq struct {
	Fingerprint string `json:"fingerprint"`
	Secret      bool   `json:"secret"`
	SecretOnly  bool   `json:"secretOnly"`
	Passphrase  string `json:"passphrase"`
	Old         string `json:"old"`
	New         string `json:"new"`
}

type ioReq struct {
	Input  *source `json:"input"`
	Output *int    `json:"outputFd"`
	// For verify: the detached signature; Input is then the signed data.
	Signature *source `json:"signature"`
	// Discard drops the output instead of returning it as text.
	Discard bool `json:"discard"`
	// Card holds the secret key when set (with its PIN).
	Card *cardReq `json:"card"`
}

type textResult struct {
	Text *string `json:"text,omitempty"`
}

func withIO(r ioReq, fn func(in io.Reader, out io.Writer) (any, error)) (any, error) {
	in, err := r.Input.open()
	if err != nil {
		r.Signature.close()
		if r.Output != nil {
			os.NewFile(uintptr(*r.Output), "out").Close()
		}
		return nil, err
	}
	defer in.Close()
	out := openSink(r.Output)
	var w io.Writer = out
	if r.Discard && r.Output == nil {
		w = io.Discard
	}
	res, err := fn(in, w)
	if cerr := out.close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return struct {
		Result any     `json:"result"`
		Text   *string `json:"text,omitempty"`
	}{res, textUnlessDiscarded(out, r.Discard)}, nil
}

func dispatch(method string, req []byte) (any, error) {
	mu.Lock()
	e := eng
	mu.Unlock()
	switch method {
	case "version":
		return Version, nil
	case "card.cancel":
		CancelCard()
		return nil, nil
	}
	if e == nil {
		return nil, errors.New("seal: Init not called")
	}
	switch method {
	case "keys.list":
		return e.List(), nil
	case "keys.get":
		var r fprReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return e.Get(r.Fingerprint)
	case "keys.generate":
		var r engine.GenerateRequest
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return e.Generate(r)
	case "keys.import":
		var r struct {
			Input *source `json:"input"`
			// Only, when set, imports just the keys of these fingerprints.
			Only []string `json:"only"`
		}
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		in, err := r.Input.open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(in, 16<<20))
		in.Close()
		if err != nil {
			return nil, err
		}
		if r.Only != nil {
			return e.ImportOnly(data, r.Only)
		}
		return e.Import(data)
	case "keys.preview":
		var r struct {
			Input *source `json:"input"`
		}
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		in, err := r.Input.open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(in, 16<<20))
		in.Close()
		if err != nil {
			return nil, err
		}
		return e.Preview(data)
	case "keys.export":
		var r fprReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		b, err := e.Export(r.Fingerprint, r.Secret, true)
		if err != nil {
			return nil, err
		}
		t := string(b)
		return textResult{Text: &t}, nil
	case "keys.delete":
		var r fprReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return nil, e.Delete(r.Fingerprint, r.SecretOnly)
	case "keys.checkPassphrase":
		var r fprReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return nil, e.CheckPassphrase(r.Fingerprint, r.Passphrase)
	case "keys.changePassphrase":
		var r fprReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return nil, e.ChangePassphrase(r.Fingerprint, r.Old, r.New)
	case "keys.addUserId", "keys.setPrimaryUserId", "keys.revokeUserId", "keys.revoke", "keys.revocationCert":
		var r struct {
			Fingerprint string   `json:"fingerprint"`
			Passphrase  string   `json:"passphrase"`
			Card        *cardReq `json:"card"`
			Name        string   `json:"name"`
			Email       string   `json:"email"`
			UserID      string   `json:"userId"`
			Reason      int      `json:"reason"`
			Text        string   `json:"text"`
		}
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return withCard(e, r.Card, 0x81, func(ck *engine.CardKeys) (any, error) {
			switch method {
			case "keys.addUserId":
				return e.AddUserID(r.Fingerprint, r.Passphrase, ck, r.Name, r.Email)
			case "keys.setPrimaryUserId":
				return e.SetPrimaryUserID(r.Fingerprint, r.Passphrase, ck, r.UserID)
			case "keys.revokeUserId":
				return e.RevokeUserID(r.Fingerprint, r.Passphrase, ck, r.UserID, r.Text)
			case "keys.revoke":
				return e.RevokeKey(r.Fingerprint, r.Passphrase, ck, r.Reason, r.Text)
			}
			b, err := e.RevocationCertificate(r.Fingerprint, r.Passphrase, ck, r.Reason, r.Text)
			if err != nil {
				return nil, err
			}
			t := string(b)
			return textResult{Text: &t}, nil
		})
	case "keys.setExpiry":
		var r struct {
			Fingerprint string   `json:"fingerprint"`
			Passphrase  string   `json:"passphrase"`
			ExpiresAt   int64    `json:"expiresAt"`
			Card        *cardReq `json:"card"`
		}
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return withCard(e, r.Card, 0x81, func(ck *engine.CardKeys) (any, error) {
			return e.SetExpiry(r.Fingerprint, r.Passphrase, ck, r.ExpiresAt)
		})
	case "card.read":
		var r struct {
			Card *cardReq `json:"card"`
		}
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return readCard(e, r.Card)
	case "card.changePin":
		var r pinChangeReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return changePIN(e, r)
	case "card.unblockPin":
		var r unblockReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return unblockPIN(e, r)
	case "card.reset":
		var r resetReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return resetCard(e, r)
	case "card.generate":
		var r cardGenReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return generateOnCard(e, r)
	case "card.moveKey":
		var r moveReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return moveToCard(e, r)
	case "inspect":
		var r ioReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		in, err := r.Input.open()
		if err != nil {
			return nil, err
		}
		defer in.Close()
		return e.Inspect(in)
	case "encrypt":
		var r struct {
			ioReq
			engine.EncryptOptions
		}
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return withIO(r.ioReq, func(in io.Reader, out io.Writer) (any, error) {
			return withCard(e, r.ioReq.Card, 0x81, func(ck *engine.CardKeys) (any, error) {
				r.EncryptOptions.SignerCard = ck
				return nil, e.Encrypt(in, out, r.EncryptOptions)
			})
		})
	case "decrypt":
		var r struct {
			ioReq
			engine.DecryptOptions
		}
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return withIO(r.ioReq, func(in io.Reader, out io.Writer) (any, error) {
			return withCard(e, r.ioReq.Card, 0x82, func(ck *engine.CardKeys) (any, error) {
				r.DecryptOptions.Card = ck
				return e.Decrypt(in, out, r.DecryptOptions)
			})
		})
	case "sign":
		var r struct {
			ioReq
			engine.SignOptions
		}
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		return withIO(r.ioReq, func(in io.Reader, out io.Writer) (any, error) {
			return withCard(e, r.ioReq.Card, 0x81, func(ck *engine.CardKeys) (any, error) {
				r.SignOptions.Card = ck
				return nil, e.Sign(in, out, r.SignOptions)
			})
		})
	case "verify":
		// Detached: signature + input (the data). Inline/cleartext: input only;
		// the signed content goes to outputFd, or is returned as text.
		var r ioReq
		if err := decode(req, &r); err != nil {
			return nil, err
		}
		if r.Signature != nil {
			sig, err := r.Signature.open()
			if err != nil {
				return nil, err
			}
			defer sig.Close()
			data, err := r.Input.open()
			if err != nil {
				return nil, err
			}
			defer data.Close()
			return e.VerifyDetached(data, sig)
		}
		return withIO(r, func(in io.Reader, out io.Writer) (any, error) {
			return e.VerifyInline(in, out)
		})
	}
	return nil, &engine.Error{Code: "unknown_method", Msg: fmt.Sprintf("unknown method %q", method)}
}

func textUnlessDiscarded(s *sink, discard bool) *string {
	if discard {
		return nil
	}
	return s.text()
}
