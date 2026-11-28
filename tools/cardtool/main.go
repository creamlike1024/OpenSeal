// Command cardtool exercises core/card against a real card through PC/SC,
// for development on a desktop. Read-only unless a subcommand says so.
//
//	cardtool info                        card, PIN counters and key slots (no PIN)
//	cardtool sign -pub KEY.asc FILE       detached signature FILE.asc (asks the PIN)
//	cardtool decrypt -pub KEY.asc FILE    decrypt FILE to stdout (asks the PIN)
//
// The PIN is asked in a macOS dialog, so it never goes through a terminal.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"bytes"
	"flag"
	"os/exec"

	"github.com/creamlike1024/openseal/core/card"
	"github.com/creamlike1024/openseal/core/engine"
	"github.com/ebfe/scard"
)

type pcsc struct{ c *scard.Card }

func (p pcsc) Transmit(_ context.Context, apdu []byte) ([]byte, error) {
	if os.Getenv("TRACE") != "" {
		fmt.Fprintf(os.Stderr, "> %X\n", redact(apdu))
	}
	r, err := p.c.Transmit(apdu)
	if os.Getenv("TRACE") != "" && err == nil {
		fmt.Fprintf(os.Stderr, "< %X\n", r)
	}
	return r, err
}

// redact hides VERIFY data (the PIN).
func redact(apdu []byte) []byte {
	if len(apdu) > 5 && apdu[1] == 0x20 {
		out := append([]byte{}, apdu[:5]...)
		return append(out, []byte(strings.Repeat("*", int(apdu[4])))...)
	}
	return apdu
}

func connect() (*scard.Context, *scard.Card, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, nil, err
	}
	readers, err := ctx.ListReaders()
	if err != nil || len(readers) == 0 {
		ctx.Release()
		return nil, nil, fmt.Errorf("no reader: %v", err)
	}
	for _, r := range readers {
		fmt.Fprintln(os.Stderr, "reader:", r)
	}
	c, err := ctx.Connect(readers[0], scard.ShareExclusive, scard.ProtocolAny)
	if err != nil {
		ctx.Release()
		return nil, nil, err
	}
	return ctx, c, nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: cardtool info")
		os.Exit(2)
	}
	sc, c, err := connect()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer sc.Release()
	defer c.Disconnect(scard.LeaveCard)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := run(ctx, os.Args[1], os.Args[2:], pcsc{c}); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cmd string, args []string, t card.Transport) error {
	k, err := card.Open(ctx, t)
	if err != nil {
		return err
	}
	switch cmd {
	case "info":
		in, err := k.ReadInfo(ctx)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(in, "", "  ")
		fmt.Println(string(out))
		for _, s := range []card.Slot{card.SlotSign, card.SlotDecrypt, card.SlotAuth} {
			ks := in.Key(s)
			if ks == nil || !ks.Present {
				continue
			}
			pub, err := k.SlotPublicKey(ctx, in, s)
			if err != nil && !errors.Is(err, card.ErrNotFound) {
				fmt.Printf("%s public key: %v\n", s, err)
			} else if err == nil {
				fmt.Printf("%s public key: %T\n", s, pub)
			}
		}
		return nil
	case "sign", "decrypt":
		return secretOp(ctx, k, cmd, args)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func secretOp(ctx context.Context, k *card.Card, cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	pubPath := fs.String("pub", "", "public key of the card's keys")
	fs.Parse(args)
	if *pubPath == "" || fs.NArg() != 1 {
		return errors.New("need -pub KEY.asc and one FILE")
	}
	dir, err := os.MkdirTemp("", "cardtool")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	e, err := engine.Open(dir)
	if err != nil {
		return err
	}
	pub, err := os.ReadFile(*pubPath)
	if err != nil {
		return err
	}
	if _, err := e.Import(pub); err != nil {
		return err
	}
	in, err := k.ReadInfo(ctx)
	if err != nil {
		return err
	}
	var fprs []string
	for _, s := range in.Keys {
		fprs = append(fprs, s.Fingerprint)
	}
	keys, err := e.RegisterCard(engine.CardBinding{Serial: in.Serial, Manufacturer: in.Manufacturer, Fingerprints: fprs})
	if err != nil {
		return err
	}
	if len(keys) != 1 {
		return fmt.Errorf("%d stored keys match the card", len(keys))
	}
	key := keys[0]
	fmt.Fprintf(os.Stderr, "key: %s %s\n", key.Fingerprint, key.PrimaryUserID())
	impls, err := k.Keys(ctx, in)
	if err != nil {
		return err
	}
	ck := &engine.CardKeys{Serial: in.Serial, Keys: impls}

	mode := byte(0x81)
	purpose := "签名"
	if cmd == "decrypt" {
		mode, purpose = 0x82, "解密"
	}
	left, err := k.PINRetries(ctx, mode)
	if err != nil {
		return err
	}
	if left >= 0 {
		if left <= 1 {
			return fmt.Errorf("only %d PIN tries left; refusing to risk blocking the card", left)
		}
		pin, err := askPIN(fmt.Sprintf("OpenSeal cardtool：%s需要 YubiKey %s 的 PIN（剩余 %d 次）", purpose, in.Serial, left))
		if err != nil {
			return err
		}
		if err := k.VerifyPIN(ctx, mode, pin); err != nil {
			return err
		}
	}

	file := fs.Arg(0)
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	switch cmd {
	case "sign":
		var sig bytes.Buffer
		if err := e.Sign(bytes.NewReader(data), &sig, engine.SignOptions{Signer: key.Fingerprint, Card: ck, Armor: true}); err != nil {
			return err
		}
		if err := os.WriteFile(file+".asc", sig.Bytes(), 0o644); err != nil {
			return err
		}
		r, err := e.VerifyDetached(bytes.NewReader(data), &sig)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s.asc; OpenSeal verifies it: %s\n", file, r.Status)
	case "decrypt":
		res, err := e.Decrypt(bytes.NewReader(data), os.Stdout, engine.DecryptOptions{Key: key.Fingerprint, Card: ck})
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "decrypted; signature: %s\n", res.Signature.Status)
	}
	return nil
}

// askPIN shows a macOS dialog with a hidden answer.
func askPIN(prompt string) (string, error) {
	script := `set r to display dialog (system attribute "PROMPT") with title "OpenSeal" default answer "" with hidden answer buttons {"取消", "确定"} default button "确定" cancel button "取消" giving up after 180
if gave up of r then error "timed out" number -128
return text returned of r`
	cmd := exec.Command("osascript", "-e", script)
	cmd.Env = append(os.Environ(), "PROMPT="+prompt)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("PIN entry: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimRight(string(out), "\n"), nil
}
