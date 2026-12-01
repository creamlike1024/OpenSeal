package engine

import (
	"testing"
	"time"
)

func TestImportMerges(t *testing.T) {
	g := newGPG(t)
	g.run(nil, "--quick-generate-key", "Mia <mia@example.com>", "ed25519", "sign", "never")
	v1 := g.run(nil, "--armor", "--export", "mia@example.com")
	g.run(nil, "--quick-add-uid", "mia@example.com", "Mia Work <mia@work.example>")
	v2 := g.run(nil, "--armor", "--export", "mia@example.com")
	// As a keyserver that publishes only one address would give it.
	partial := g.run(nil, "--armor", "--export-filter", "keep-uid=mbox = mia@example.com", "--export", "mia@example.com")

	e := newEngine(t)
	res, err := e.Import(v1)
	if err != nil || res[0].Status != "new" || len(res[0].Key.UserIDs) != 1 {
		t.Fatalf("v1: %v %+v", err, res)
	}
	fpr := res[0].Key.Fingerprint
	if p, _ := e.Preview(v2); p[0].Status != "updated" || len(p[0].Key.UserIDs) != 2 {
		t.Fatalf("preview v2: %+v", p)
	}
	if k, _ := e.Get(fpr); len(k.UserIDs) != 1 {
		t.Fatal("preview stored the key")
	}
	if res, _ = e.Import(v2); res[0].Status != "updated" || len(res[0].Key.UserIDs) != 2 {
		t.Fatalf("v2: %+v", res)
	}
	for _, data := range [][]byte{v1, partial, v2} {
		if res, _ = e.Import(data); res[0].Status != "unchanged" {
			t.Fatalf("older copy: %+v", res[0])
		}
	}
	if k, _ := e.Get(fpr); len(k.UserIDs) != 2 {
		t.Fatalf("user IDs lost: %+v", k.UserIDs)
	}
}

func TestImportMergeKeepsSecret(t *testing.T) {
	// The owner extends the key on another device; the update reaches a
	// device holding the secret key, then a contact's.
	owner := newEngine(t)
	k := gen(t, owner, "Noa", "pw", "")
	sec, _ := owner.Export(k.Fingerprint, true, true)
	other := newEngine(t)
	if _, err := other.Import(sec); err != nil {
		t.Fatal(err)
	}
	contact := newEngine(t)
	pub, _ := owner.Export(k.Fingerprint, false, true)
	contact.Import(pub)

	at := time.Now().Add(90 * 24 * time.Hour).Unix()
	if _, err := owner.SetExpiry(k.Fingerprint, "pw", nil, at); err != nil {
		t.Fatal(err)
	}
	upd, _ := owner.Export(k.Fingerprint, false, true)
	for name, e := range map[string]*Engine{"secret holder": other, "contact": contact} {
		res, err := e.Import(upd)
		if err != nil || res[0].Status != "updated" || res[0].Key.Expires != at {
			t.Fatalf("%s: %v %+v", name, err, res)
		}
	}
	if got, _ := other.Get(k.Fingerprint); !got.HasSecret || !got.Protected {
		t.Fatalf("secret lost: %+v", got)
	}
	if err := other.CheckPassphrase(k.Fingerprint, "pw"); err != nil {
		t.Fatal(err)
	}
	// The secret key added to the contact's public copy keeps the update.
	res, err := contact.Import(sec)
	if err != nil || res[0].Status != "secret_added" || res[0].Key.Expires != at {
		t.Fatalf("secret onto updated public: %v %+v", err, res)
	}
}

func TestImportOnly(t *testing.T) {
	src := newEngine(t)
	a := gen(t, src, "A", "", "")
	b := gen(t, src, "B", "", "")
	pa, _ := src.Export(a.Fingerprint, false, true)
	pb, _ := src.Export(b.Fingerprint, false, true)
	e := newEngine(t)
	res, err := e.ImportOnly(append(append(pa, '\n'), pb...), []string{b.Fingerprint})
	if err != nil || len(res) != 1 || res[0].Key.Fingerprint != b.Fingerprint || len(e.List()) != 1 {
		t.Fatalf("%v %+v", err, res)
	}
}
