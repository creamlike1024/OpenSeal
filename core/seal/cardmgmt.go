package seal

import (
	"context"
	"errors"
	"time"

	"github.com/creamlike1024/openseal/core/card"
	"github.com/creamlike1024/openseal/core/engine"
)

// genTimeout bounds key generation on a card: RSA 4096 takes minutes.
const genTimeout = 10 * time.Minute

// manage runs fn in a card session without a PIN; fn verifies what it needs.
func manage(e *engine.Engine, r *cardReq, timeout time.Duration, fn func(ctx context.Context, s *session) (any, error)) (any, error) {
	cardMu.Lock()
	defer cardMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	s, err := openSession(ctx, e, r, 0)
	if err != nil {
		return nil, cardError(err)
	}
	defer s.close()
	res, err := fn(ctx, s)
	return res, cardError(err)
}

// verify presents a password, turning a wrong one into an error with the
// tries left: wrong_pin for PW1, wrong_admin_pin for PW3.
func verify(ctx context.Context, c *card.Card, ref byte, pin string) error {
	err := c.VerifyPIN(ctx, ref, pin)
	return wrongPIN(ctx, c, ref, err)
}

func wrongPIN(ctx context.Context, c *card.Card, ref byte, err error) error {
	if err == nil || !errors.Is(err, card.ErrWrongPIN) {
		return err
	}
	n := -1
	var se *card.StatusError
	if errors.As(err, &se) && se.Retries() >= 0 {
		n = se.Retries()
	} else if m, rerr := c.PINRetries(ctx, ref); rerr == nil {
		n = m
	}
	if ref == card.PW3 {
		return &engine.Error{Code: "wrong_admin_pin", Msg: "wrong admin PIN", Retries: &n}
	}
	return &engine.Error{Code: "wrong_pin", Msg: "wrong PIN", Retries: &n}
}

var errCardHasKeys = &engine.Error{Code: "card_has_keys", Msg: "the card already holds keys; confirm to replace them"}

func hasKeys(info *card.Info, slots ...card.Slot) bool {
	for _, s := range slots {
		if k := info.Key(s); k != nil && k.Present {
			return true
		}
	}
	return false
}

// reread reads the card again and records its keys.
func reread(ctx context.Context, e *engine.Engine, s *session) (*cardReadResult, error) {
	info, err := s.card.ReadInfo(ctx)
	if err != nil {
		return nil, err
	}
	var fprs []string
	for _, k := range info.Keys {
		fprs = append(fprs, k.Fingerprint)
	}
	if _, err := e.RegisterCard(engine.CardBinding{Serial: info.Serial, Manufacturer: info.Manufacturer, Fingerprints: fprs}); err != nil {
		return nil, err
	}
	return &cardReadResult{Card: info, Keys: e.KeysOnCard(info.Serial)}, nil
}

type pinChangeReq struct {
	Card *cardReq `json:"card"`
	// Which: "user" (PIN) or "admin".
	Which string `json:"which"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

func changePIN(e *engine.Engine, r pinChangeReq) (any, error) {
	ref := byte(card.PW1Sign)
	min := card.MinUserPIN
	if r.Which == "admin" {
		ref, min = card.PW3, card.MinAdminPIN
	}
	if len(r.New) < min {
		return nil, &engine.Error{Code: "pin_too_short", Msg: "the new PIN is too short"}
	}
	return manage(e, r.Card, cardTimeout, func(ctx context.Context, s *session) (any, error) {
		if err := s.card.ChangePIN(ctx, ref, r.Old, r.New); err != nil {
			return nil, wrongPIN(ctx, s.card, ref, err)
		}
		return reread(ctx, e, s)
	})
}

type unblockReq struct {
	Card      *cardReq `json:"card"`
	Admin     string   `json:"admin"`     // admin PIN, or
	ResetCode string   `json:"resetCode"` // the reset code
	New       string   `json:"new"`
}

func unblockPIN(e *engine.Engine, r unblockReq) (any, error) {
	if len(r.New) < card.MinUserPIN {
		return nil, &engine.Error{Code: "pin_too_short", Msg: "the new PIN is too short"}
	}
	return manage(e, r.Card, cardTimeout, func(ctx context.Context, s *session) (any, error) {
		if r.ResetCode != "" {
			if err := s.card.UnblockPIN(ctx, r.ResetCode, r.New); err != nil {
				if errors.Is(err, card.ErrWrongPIN) {
					n := -1
					var se *card.StatusError
					if errors.As(err, &se) {
						n = se.Retries()
					}
					return nil, &engine.Error{Code: "wrong_reset_code", Msg: "wrong reset code", Retries: &n}
				}
				return nil, err
			}
		} else {
			if err := verify(ctx, s.card, card.PW3, r.Admin); err != nil {
				return nil, err
			}
			if err := s.card.UnblockPIN(ctx, "", r.New); err != nil {
				return nil, err
			}
		}
		return reread(ctx, e, s)
	})
}

type resetReq struct {
	Card  *cardReq `json:"card"`
	Admin string   `json:"admin"`
	// Forgot resets without the admin PIN by blocking it first.
	Forgot bool `json:"forgot"`
}

func resetCard(e *engine.Engine, r resetReq) (any, error) {
	return manage(e, r.Card, cardTimeout, func(ctx context.Context, s *session) (any, error) {
		if r.Forgot {
			if err := s.card.FactoryResetBlocked(ctx); err != nil {
				return nil, err
			}
		} else {
			if err := verify(ctx, s.card, card.PW3, r.Admin); err != nil {
				return nil, err
			}
			if err := s.card.FactoryReset(ctx); err != nil {
				return nil, err
			}
		}
		if err := e.ForgetCard(s.info.Serial); err != nil {
			return nil, err
		}
		return reread(ctx, e, s)
	})
}

type cardGenReq struct {
	Card  *cardReq `json:"card"`
	Admin string   `json:"admin"`
	PIN   string   `json:"pin"`
	Name  string   `json:"name"`
	Email string   `json:"email"`
	// Algorithm: curve25519 (default), rsa2048, rsa3072, rsa4096.
	Algorithm string `json:"algorithm"`
	ExpiresIn int64  `json:"expiresIn"`
	Overwrite bool   `json:"overwrite"`
}

type cardGenResult struct {
	cardReadResult
	Key engine.KeyInfo `json:"key"`
}

func generateOnCard(e *engine.Engine, r cardGenReq) (any, error) {
	if r.Name == "" && r.Email == "" {
		return nil, &engine.Error{Code: "invalid_input", Msg: "name or email required"}
	}
	rsaBits := map[string]int{"rsa2048": 2048, "rsa3072": 3072, "rsa4096": 4096}[r.Algorithm]
	if rsaBits == 0 && r.Algorithm != "" && r.Algorithm != "curve25519" {
		return nil, &engine.Error{Code: "invalid_input", Msg: "unknown algorithm"}
	}
	return manage(e, r.Card, genTimeout, func(ctx context.Context, s *session) (any, error) {
		slots := []card.Slot{card.SlotSign, card.SlotDecrypt, card.SlotAuth}
		if hasKeys(s.info, slots...) && !r.Overwrite {
			return nil, errCardHasKeys
		}
		if err := verify(ctx, s.card, card.PW3, r.Admin); err != nil {
			return nil, err
		}
		// Check the user PIN before anything changes on the card.
		if err := verify(ctx, s.card, card.PW1Sign, r.PIN); err != nil {
			return nil, err
		}
		attrs := map[card.Slot][]byte{}
		for _, sl := range slots {
			var a []byte
			if rsaBits != 0 {
				var cur []byte
				eb, err := s.card.SetRSAAttributes(ctx, sl, rsaBits, cur)
				if err != nil {
					return nil, err
				}
				a = card.AttrsRSA(rsaBits, eb)
			} else {
				a = card.AttrsEd25519()
				if sl == card.SlotDecrypt {
					a = card.AttrsCv25519()
				}
				if err := s.card.SetAttributes(ctx, sl, a); err != nil {
					return nil, err
				}
			}
			attrs[sl] = a
		}
		pubs := map[card.Slot]any{}
		for _, sl := range slots {
			pub, err := s.card.Generate(ctx, sl, attrs[sl])
			if err != nil {
				return nil, err
			}
			pubs[sl] = pub
		}
		created := time.Now().Truncate(time.Second)
		signer := &card.Signer{Card: s.card, Ctx: ctx, Pub: pubs[card.SlotSign], PIN: r.PIN}
		cert, err := engine.BuildCardCert(engine.CardCertRequest{
			Name: r.Name, Email: r.Email, Created: created, ExpiresIn: r.ExpiresIn,
			Sign: signer, DecryptPub: pubs[card.SlotDecrypt], AuthPub: pubs[card.SlotAuth],
		})
		if err != nil {
			return nil, err
		}
		for i, sl := range slots {
			if err := s.card.SetKeyMeta(ctx, sl, cert.Fingerprints[i], created); err != nil {
				return nil, err
			}
		}
		res, err := e.Import(cert.Public)
		if err != nil {
			return nil, err
		}
		rr, err := reread(ctx, e, s)
		if err != nil {
			return nil, err
		}
		key, err := e.Get(res[0].Key.Fingerprint)
		if err != nil {
			return nil, err
		}
		return cardGenResult{cardReadResult: *rr, Key: key}, nil
	})
}

type moveReq struct {
	Card        *cardReq `json:"card"`
	Admin       string   `json:"admin"`
	Fingerprint string   `json:"fingerprint"`
	Passphrase  string   `json:"passphrase"`
	DeleteLocal bool     `json:"deleteLocal"`
	Overwrite   bool     `json:"overwrite"`
}

func moveToCard(e *engine.Engine, r moveReq) (any, error) {
	// Unlock first: a wrong passphrase must not cost an admin PIN try.
	imports, err := e.CardImports(r.Fingerprint, r.Passphrase)
	if err != nil {
		return nil, err
	}
	return manage(e, r.Card, cardTimeout, func(ctx context.Context, s *session) (any, error) {
		var slots []card.Slot
		for _, im := range imports {
			slots = append(slots, im.Slot)
		}
		if hasKeys(s.info, slots...) && !r.Overwrite {
			return nil, errCardHasKeys
		}
		if err := verify(ctx, s.card, card.PW3, r.Admin); err != nil {
			return nil, err
		}
		for _, im := range imports {
			if err := s.card.Import(ctx, im.Slot, im.Secret, s.info); err != nil {
				return nil, err
			}
			if err := s.card.SetKeyMeta(ctx, im.Slot, im.Fingerprint, im.Created); err != nil {
				return nil, err
			}
		}
		rr, err := reread(ctx, e, s)
		if err != nil {
			return nil, err
		}
		if r.DeleteLocal {
			if err := e.Delete(r.Fingerprint, true); err != nil {
				return nil, err
			}
		}
		key, err := e.Get(r.Fingerprint)
		if err != nil {
			return nil, err
		}
		return cardGenResult{cardReadResult: *rr, Key: key}, nil
	})
}
