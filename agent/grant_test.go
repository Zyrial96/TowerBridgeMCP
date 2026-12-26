package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func WriteTestGrant(r *os.Root, g Grant) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	authority = hex.EncodeToString(pub)
	boundTarget = g.Target
	body, err := json.Marshal(g)
	if err != nil {
		return err
	}
	data, err := json.Marshal(Envelope{body, ed25519.Sign(priv, body)})
	if err != nil {
		return err
	}
	return r.WriteFile(".permit-"+g.ID, data, 0600)
}
func TestVerifyGrant(t *testing.T) {
	r, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	g := Grant{Role: "chatgpt", Shell: "bash", Target: "tower", ID: strings.Repeat("a", 32), Expires: time.Now().Unix() + 60, Seconds: 10}
	q := Request{ID: g.ID, Hash: g.Target, Previous: g.Shell}
	if e := WriteTestGrant(r, g); e != nil {
		t.Fatal(e)
	}
	boundTarget = "mac"
	if _, ok := grant(r, q); ok {
		t.Fatal("device")
	}
	boundTarget = "tower"
	if _, ok := grant(r, q); !ok {
		t.Fatal("valid")
	}
	if _, ok := grant(r, q); ok {
		t.Fatal("replay")
	}
	raw, _ := json.Marshal(g)
	r.WriteFile(".permit-"+g.ID, raw, 0600)
	if _, ok := grant(r, q); ok {
		t.Fatal("unsigned")
	}
}
