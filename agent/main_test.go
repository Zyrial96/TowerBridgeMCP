package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestLimits(t *testing.T) {
	for _, s := range []string{"../a", "/path", "a/../b", "c:stream", "CON.txt", "abc.", "x\\..", "a/.ssh", "a//b", "x\n"} {
		if valid(s) {
			t.Fatal(s)
		}
	}
	d := t.TempDir()
	r, e := os.OpenRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	r.Symlink("/etc/passwd", "outside")
	if run(r, Request{Path: "outside", Op: "get"})["error"] == nil {
		t.Fatal("symlink")
	}
}
func TestTransfer(t *testing.T) {
	r, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	q := Request{Op: "put", Path: "Ü test", ID: strings.Repeat("a", 32), Data: []byte{0, 255}}
	if run(r, q)["offset"] != int64(2) {
		t.Fatal("put")
	}
	if run(r, q)["error"] == nil {
		t.Fatal("duplicate")
	}
	q.Op = "finish"
	q.Offset = 2
	if run(r, q)["error"] != "checksum" {
		t.Fatal("hash")
	}
	q.Hash = fmt.Sprintf("%x", sha256.Sum256(q.Data))
	if run(r, q)["sha256"] != q.Hash {
		t.Fatal("finish")
	}
	q.Op = "trash"
	if run(r, q)["ok"] != true {
		t.Fatal("trash")
	}
	q.Op = "restore"
	if run(r, q)["ok"] != true {
		t.Fatal("restore")
	}
}
