package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
)

func replacementPair(t *testing.T) (*os.Root, Request) {
	t.Helper()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	q := Request{Op: "finish", Path: "Alt Ü.txt", ID: strings.Repeat("c", 32), Offset: 3,
		Previous: fmt.Sprintf("%x", sha256.Sum256([]byte("old"))), Hash: fmt.Sprintf("%x", sha256.Sum256([]byte("new")))}
	for path, body := range map[string]string{q.Path: "old", ".partial-" + q.ID: "new"} {
		if err = r.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return r, q
}

func verifyFile(t *testing.T, r *os.Root, path, want string) {
	t.Helper()
	content, err := r.ReadFile(path)
	if err != nil || string(content) != want {
		t.Fatal("wrong file after replacement")
	}
}

func TestReplaceMetadataRoundtrip(t *testing.T) {
	r, q := replacementPair(t)
	if row := run(r, q); row["sha256"] != q.Hash {
		t.Fatalf("finish: %v", row["error"])
	}
	verifyFile(t, r, q.Path, "new")
	verifyFile(t, r, ".backup-"+q.ID, "old")
	q.Op = "restore"
	q.Previous, q.Hash = q.Hash, q.Previous
	if row := run(r, q); row["sha256"] != q.Hash {
		t.Fatalf("restore: %v", row["error"])
	}
	verifyFile(t, r, q.Path, "old")
	verifyFile(t, r, ".undo-"+q.ID, "new")
}
