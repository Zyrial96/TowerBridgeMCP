package main

import (
	"os"
	"strings"
	"testing"
)

func TestLargePage(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	for _, p := range []string{".permit-xx", ".DISABLED", ".partial-x", ".backup-a", "a/.ssh/config", ".undo-a", "a/.env", "a/.git/x", "a/../b"} {
		if valid(p) {
			t.Fatal(p)
		}
	}
	s := strings.Repeat("1234567890\r\n", 800000) + "-----BEGIN PRIVATE KEY-----\nnever\n-----END PRIVATE KEY-----\nEnde"
	if e = r.WriteFile(".probe.txt", []byte(s), 0600); e != nil {
		t.Fatal(e)
	}
	a := run(r, Request{Op: "lines", Path: ".probe.txt", Offset: -3, Length: 3})
	if a["content"] != "[MASKED]\n[MASKED]\nEnde" || a["truncated"] != false {
		t.Fatal(a)
	}
	if len(run(r, Request{Op: "list"})["names"].([]string)) != 0 || len(run(r, Request{Op: "list", Hidden: true})["names"].([]string)) != 1 {
		t.Fatal("hidden filter")
	}
	if e = r.Mkdir("A", 0700); e != nil {
		t.Fatal(e)
	}
	if e = r.Mkdir("A/B", 0700); e != nil {
		t.Fatal(e)
	}
	if !verifiedDirectory(r, "A/B") || verifiedDirectory(r, "A/../B") {
		t.Fatal("directory")
	}
}
