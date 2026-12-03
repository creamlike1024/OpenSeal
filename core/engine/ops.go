package engine

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/constants"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

var (
	ErrNoRecipients = &Error{Code: "no_recipients", Msg: "no recipients or password"}
	ErrNoDecryptKey = &Error{Code: "no_decrypt_key", Msg: "no key or password can decrypt this message"}
	ErrCorrupt      = &Error{Code: "corrupt", Msg: "message is damaged or was modified"}
	ErrTooLarge     = &Error{Code: "too_large", Msg: "input too large for this mode"}
)

// maxInMemory bounds inputs that must be held in memory (cleartext signatures).
const maxInMemory = 32 << 20

// Recipient is one public-key recipient of an encrypted message.
type Recipient struct {
	KeyID       string `json:"keyId"` // "0000000000000000" for a hidden recipient
	Fingerprint string `json:"fingerprint,omitempty"`
	UserID      string `json:"userId,omitempty"`
	HasSecret   bool   `json:"hasSecret"`
	Protected   bool   `json:"protected"`
	OnCard      bool   `json:"onCard"` // this subkey's secret is on a card
	CardSerial  string `json:"cardSerial,omitempty"`
}

// Inspection says what kind of OpenPGP data an input is.
type Inspection struct {
	// Kind: encrypted, signed (inline), cleartext, signature (detached),
	// public_key, secret_key, literal, unknown.
	Kind       string      `json:"kind"`
	Armored    bool        `json:"armored"`
	Recipients []Recipient `json:"recipients,omitempty"`
	Symmetric  bool        `json:"symmetric"`
}

// Inspect reads the start of an input and classifies it.
func (e *Engine) Inspect(in io.Reader) (Inspection, error) {
	br := bufio.NewReaderSize(in, 64<<10)
	head, _ := br.Peek(4096)
	trimmed := bytes.TrimLeft(head, " \t\r\n\xef\xbb\xbf")
	var res Inspection
	var pr io.Reader = br
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN PGP ")) {
		// gpg writes an explanation before the block of a revocation
		// certificate: a key block after text is a key, as Import reads it.
		for _, b := range []struct{ header, kind string }{
			{"\n-----BEGIN PGP PUBLIC KEY BLOCK-----", "public_key"},
			{"\n-----BEGIN PGP PRIVATE KEY BLOCK-----", "secret_key"},
		} {
			if bytes.Contains(head, []byte(b.header)) {
				return Inspection{Armored: true, Kind: b.kind}, nil
			}
		}
	}
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN PGP ")) {
		res.Armored = true
		line := trimmed[len("-----BEGIN PGP "):]
		if i := bytes.IndexByte(line, '-'); i >= 0 {
			line = line[:i]
		}
		switch string(line) {
		case "SIGNED MESSAGE":
			res.Kind = "cleartext"
			return res, nil
		case "SIGNATURE":
			res.Kind = "signature"
			return res, nil
		case "PUBLIC KEY BLOCK":
			res.Kind = "public_key"
			return res, nil
		case "PRIVATE KEY BLOCK":
			res.Kind = "secret_key"
			return res, nil
		case "MESSAGE":
		default:
			res.Kind = "unknown"
			return res, nil
		}
		blk, err := armor.Decode(br)
		if err != nil {
			res.Kind = "unknown"
			return res, nil
		}
		pr = blk.Body
	} else if len(head) == 0 || head[0]&0x80 == 0 {
		res.Kind = "unknown"
		return res, nil
	}

	e.mu.RLock()
	defer e.mu.RUnlock()
	res.Kind = "unknown"
	for i := 0; i < 1000; i++ {
		p, err := packet.Read(pr)
		if err != nil {
			return res, nil
		}
		switch p := p.(type) {
		case *packet.EncryptedKey:
			res.Kind = "encrypted"
			res.Recipients = append(res.Recipients, e.recipient(p))
		case *packet.SymmetricKeyEncrypted:
			res.Kind = "encrypted"
			res.Symmetric = true
		case *packet.SymmetricallyEncrypted, *packet.AEADEncrypted:
			res.Kind = "encrypted"
			return res, nil
		case *packet.Compressed:
			if res.Kind == "unknown" {
				pr = p.Body
				continue
			}
			return res, nil
		case *packet.OnePassSignature:
			res.Kind = "signed"
			return res, nil
		case *packet.Signature:
			// A signature first: detached, unless data follows (old-style inline).
			res.Kind = "signature"
			if n, err := packet.Read(pr); err == nil {
				switch n.(type) {
				case *packet.LiteralData, *packet.Compressed:
					res.Kind = "signed"
				}
			}
			return res, nil
		case *packet.LiteralData:
			res.Kind = "literal"
			return res, nil
		case *packet.PublicKey:
			res.Kind = "public_key"
			return res, nil
		case *packet.PrivateKey:
			res.Kind = "secret_key"
			return res, nil
		default:
			// Marker and others: keep reading.
		}
	}
	return res, nil
}

func (e *Engine) recipient(p *packet.EncryptedKey) Recipient {
	r := Recipient{KeyID: strings.ToUpper(keyIDHex(p.KeyId))}
	var k *crypto.Key
	if p.KeyId != 0 {
		k = e.findByKeyID(p.KeyId)
	} else if len(p.KeyFingerprint) > 0 {
		k = e.findByFingerprint(p.KeyFingerprint)
	}
	if k != nil {
		info := e.describe(k)
		r.Fingerprint = info.Fingerprint
		r.UserID = info.PrimaryUserID()
		r.HasSecret = info.HasSecret
		r.Protected = info.Protected
		for _, s := range info.Subkeys {
			if s.KeyID == r.KeyID || (len(p.KeyFingerprint) > 0 && s.Fingerprint == fingerprintHex(p.KeyFingerprint)) {
				r.OnCard, r.CardSerial = s.OnCard, s.CardSerial
				if s.OnCard && !s.HasSecret {
					r.HasSecret = false
				}
			}
		}
	}
	return r
}

func (e *Engine) findByFingerprint(fp []byte) *crypto.Key {
	for _, k := range e.keys {
		ent := k.GetEntity()
		if bytes.Equal(ent.PrimaryKey.Fingerprint, fp) {
			return k
		}
		for _, s := range ent.Subkeys {
			if bytes.Equal(s.PublicKey.Fingerprint, fp) {
				return k
			}
		}
	}
	return nil
}

func keyIDHex(id uint64) string {
	const digits = "0123456789abcdef"
	b := make([]byte, 16)
	for i := 15; i >= 0; i-- {
		b[i] = digits[id&0xF]
		id >>= 4
	}
	return string(b)
}

func encoding(armored bool) int8 {
	if armored {
		return crypto.Armor
	}
	return crypto.Bytes
}

// EncryptOptions configure Encrypt.
type EncryptOptions struct {
	Recipients       []string `json:"recipients"` // fingerprints
	Password         string   `json:"password"`
	Signer           string   `json:"signer"` // fingerprint; empty: don't sign
	SignerPassphrase string   `json:"signerPassphrase"`
	Armor            bool     `json:"armor"`
	// SignerCard, when set, signs with the card instead of a local secret.
	SignerCard *CardKeys `json:"-"`
}

// Encrypt encrypts in to out.
func (e *Engine) Encrypt(in io.Reader, out io.Writer, o EncryptOptions) error {
	if len(o.Recipients) == 0 && o.Password == "" {
		return ErrNoRecipients
	}
	b := e.pgp.Encryption()
	if len(o.Recipients) > 0 {
		kr, err := crypto.NewKeyRing(nil)
		if err != nil {
			return err
		}
		e.mu.RLock()
		for _, f := range o.Recipients {
			k, err := e.get(f)
			if err != nil {
				e.mu.RUnlock()
				return err
			}
			pub, err := publicOf(k)
			if err != nil {
				e.mu.RUnlock()
				return err
			}
			if err := kr.AddKey(pub); err != nil {
				e.mu.RUnlock()
				return err
			}
		}
		e.mu.RUnlock()
		b = b.Recipients(kr)
	}
	if o.Password != "" {
		b = b.Password([]byte(o.Password))
	}
	if o.Signer != "" {
		sk, err := e.secretKey(o.Signer, o.SignerPassphrase, o.SignerCard)
		if err != nil {
			return err
		}
		defer sk.ClearPrivateParams()
		b = b.SigningKey(sk)
	}
	h, err := b.New()
	if err != nil {
		return err
	}
	defer h.ClearPrivateParams()
	w, err := h.EncryptingWriter(out, encoding(o.Armor))
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

// SigResult is the outcome of verifying a signature.
type SigResult struct {
	// Status: valid, bad, unknown_key, not_signed.
	Status      string `json:"status"`
	SignerKeyID string `json:"signerKeyId,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"` // primary fingerprint of the signer, if known
	UserID      string `json:"userId,omitempty"`
	Created     int64  `json:"created,omitempty"`
	Message     string `json:"message,omitempty"`
}

func (e *Engine) sigResult(vr *crypto.VerifyResult) *SigResult {
	if vr == nil {
		return &SigResult{Status: "not_signed"}
	}
	r := &SigResult{Status: "valid", Created: vr.SignatureCreationTime()}
	if id := vr.SignedByKeyId(); id != 0 {
		r.SignerKeyID = strings.ToUpper(keyIDHex(id))
	}
	if serr := vr.SignatureErrorExplicit(); serr != nil {
		switch serr.Status {
		case constants.SIGNATURE_NOT_SIGNED:
			return &SigResult{Status: "not_signed"}
		case constants.SIGNATURE_NO_VERIFIER:
			r.Status = "unknown_key"
		default:
			r.Status = "bad"
		}
		if serr.Cause != nil {
			r.Message = serr.Cause.Error()
		} else {
			r.Message = serr.Message
		}
	}
	var k *crypto.Key
	if fp := vr.SignedByFingerprint(); len(fp) > 0 {
		e.mu.RLock()
		k = e.findByFingerprint(fp)
		e.mu.RUnlock()
	}
	if k == nil && vr.SignedByKeyId() != 0 {
		e.mu.RLock()
		k = e.findByKeyID(vr.SignedByKeyId())
		e.mu.RUnlock()
	}
	if k != nil {
		info := e.describe(k)
		r.Fingerprint = info.Fingerprint
		r.UserID = info.PrimaryUserID()
	}
	return r
}

// DecryptOptions configure Decrypt.
type DecryptOptions struct {
	Key        string `json:"key"` // fingerprint of the key to use; empty: every unprotected secret key
	Passphrase string `json:"passphrase"`
	Password   string `json:"password"` // for symmetrically encrypted messages
	// Card, when set, decrypts with the card holding Key's decryption subkey.
	Card *CardKeys `json:"-"`
}

// DecryptResult reports a decryption.
type DecryptResult struct {
	Filename  string     `json:"filename"`
	Signature *SigResult `json:"signature"`
}

// Decrypt decrypts in to out and verifies an embedded signature.
func (e *Engine) Decrypt(in io.Reader, out io.Writer, o DecryptOptions) (*DecryptResult, error) {
	b := e.pgp.Decryption()
	var keys []*crypto.Key
	defer func() {
		for _, k := range keys {
			k.ClearPrivateParams()
		}
	}()
	if o.Key != "" {
		k, err := e.secretKey(o.Key, o.Passphrase, o.Card)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	} else if o.Password == "" {
		e.mu.RLock()
		var fprs []string
		for f, k := range e.keys {
			if k.IsPrivate() {
				if locked, err := k.IsLocked(); err == nil && !locked {
					fprs = append(fprs, f)
				}
			}
		}
		e.mu.RUnlock()
		for _, f := range fprs {
			if k, err := e.unlock(f, ""); err == nil {
				keys = append(keys, k)
			}
		}
	}
	if len(keys) > 0 {
		kr, err := crypto.NewKeyRing(nil)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if err := kr.AddKey(k); err != nil {
				return nil, err
			}
		}
		b = b.DecryptionKeys(kr)
	}
	if o.Password != "" {
		b = b.Password([]byte(o.Password))
	}
	if len(keys) == 0 && o.Password == "" {
		return nil, ErrNoDecryptKey
	}
	b = b.VerificationKeys(e.verificationRing())
	h, err := b.New()
	if err != nil {
		return nil, err
	}
	defer h.ClearPrivateParams()
	r, err := h.DecryptingReader(in, crypto.Auto)
	if err != nil {
		return nil, classifyDecryptErr(err)
	}
	if _, err := io.Copy(out, r); err != nil {
		return nil, classifyDecryptErr(err)
	}
	vr, err := r.VerifySignature()
	if err != nil {
		return nil, classifyDecryptErr(err)
	}
	res := &DecryptResult{Signature: e.sigResult(vr)}
	if md := r.GetMetadata(); md != nil {
		res.Filename = md.Filename()
	}
	return res, nil
}

func classifyDecryptErr(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "no valid decryption key"), strings.Contains(s, "incorrect key"),
		strings.Contains(s, "key not found"), strings.Contains(s, "no decryption key"),
		strings.Contains(s, "password"), strings.Contains(s, "passphrase"):
		return wrap(ErrNoDecryptKey, err)
	case strings.Contains(s, "MDC"), strings.Contains(s, "integrity"), strings.Contains(s, "authentication"),
		strings.Contains(s, "unexpected EOF"), strings.Contains(s, "structural"),
		strings.Contains(s, "parsing error"), strings.Contains(s, "session key failed"):
		return wrap(ErrCorrupt, err)
	}
	return err
}

// SignOptions configure Sign.
type SignOptions struct {
	Signer     string `json:"signer"`
	Passphrase string `json:"passphrase"`
	// Mode: detached (default), inline, cleartext.
	Mode  string `json:"mode"`
	Armor bool   `json:"armor"`
	// Card, when set, signs with the card instead of a local secret.
	Card *CardKeys `json:"-"`
}

// Sign signs in and writes the signature (or signed message) to out.
func (e *Engine) Sign(in io.Reader, out io.Writer, o SignOptions) error {
	sk, err := e.secretKey(o.Signer, o.Passphrase, o.Card)
	if err != nil {
		return err
	}
	defer sk.ClearPrivateParams()
	b := e.pgp.Sign().SigningKey(sk)
	switch o.Mode {
	case "", "detached":
		b = b.Detached()
	case "inline":
	case "cleartext":
		b = b.Utf8()
	default:
		return wrap(ErrInvalidInput, errors.New("unknown sign mode"))
	}
	h, err := b.New()
	if err != nil {
		return err
	}
	defer h.ClearPrivateParams()
	if o.Mode == "cleartext" {
		data, err := io.ReadAll(io.LimitReader(in, maxInMemory+1))
		if err != nil {
			return err
		}
		if len(data) > maxInMemory {
			return ErrTooLarge
		}
		sig, err := h.SignCleartext(data)
		if err != nil {
			return err
		}
		_, err = out.Write(sig)
		return err
	}
	w, err := h.SigningWriter(out, encoding(o.Armor))
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

func (e *Engine) verifier() (crypto.PGPVerify, error) {
	return e.pgp.Verify().VerificationKeys(e.verificationRing()).New()
}

// VerifyDetached verifies a detached signature over data.
func (e *Engine) VerifyDetached(data, sig io.Reader) (*SigResult, error) {
	h, err := e.verifier()
	if err != nil {
		return nil, err
	}
	r, err := h.VerifyingReader(data, sig, crypto.Auto)
	if err != nil {
		return nil, wrap(ErrInvalidInput, err)
	}
	vr, err := r.DiscardAllAndVerifySignature()
	if err != nil {
		return nil, err
	}
	return e.sigResult(vr), nil
}

// VerifyInline verifies an inline-signed or cleartext-signed message,
// writing the signed content to out when out is not nil.
func (e *Engine) VerifyInline(in io.Reader, out io.Writer) (*SigResult, error) {
	if out == nil {
		out = io.Discard
	}
	h, err := e.verifier()
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(in, 64<<10)
	head, _ := br.Peek(512)
	if bytes.HasPrefix(bytes.TrimLeft(head, " \t\r\n\xef\xbb\xbf"), []byte("-----BEGIN PGP SIGNED MESSAGE")) {
		data, err := io.ReadAll(io.LimitReader(br, maxInMemory+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxInMemory {
			return nil, ErrTooLarge
		}
		res, err := h.VerifyCleartext(data)
		if err != nil {
			return nil, wrap(ErrInvalidInput, err)
		}
		if _, err := out.Write(res.Cleartext()); err != nil {
			return nil, err
		}
		return e.sigResult(&res.VerifyResult), nil
	}
	r, err := h.VerifyingReader(nil, br, crypto.Auto)
	if err != nil {
		return nil, wrap(ErrInvalidInput, err)
	}
	if _, err := io.Copy(out, r); err != nil {
		return nil, err
	}
	vr, err := r.VerifySignature()
	if err != nil {
		return nil, err
	}
	return e.sigResult(vr), nil
}

// verificationRing returns the store's public keys. gopenpgp needs at least
// one key to verify against; with an empty store a throwaway key stands in,
// so that unknown signers are still reported by key ID.
func (e *Engine) verificationRing() *crypto.KeyRing {
	ring := e.publicRing()
	if ring.CountEntities() > 0 {
		return ring
	}
	e.placeholderOnce.Do(func() {
		k, err := e.pgp.KeyGeneration().AddUserId("placeholder", "").New().GenerateKey()
		if err == nil {
			e.placeholder, _ = k.ToPublic()
		}
	})
	if e.placeholder != nil {
		_ = ring.AddKey(e.placeholder)
	}
	return ring
}

// secretKey returns a key ready for secret operations: unlocked locally,
// or bound to a card. The caller clears it.
func (e *Engine) secretKey(fpr, passphrase string, card *CardKeys) (*crypto.Key, error) {
	if card != nil {
		return e.cardKey(fpr, card)
	}
	return e.unlock(fpr, passphrase)
}
