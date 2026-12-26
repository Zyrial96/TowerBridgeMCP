package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestReplaceRefusesExtendedACL(t *testing.T) {
	r, q := replacementPair(t)
	if err := exec.Command("/bin/chmod", "+a", "everyone deny write", filepath.Join(r.Name(), q.Path)).Run(); err != nil {
		t.Fatal(err)
	}
	if row := run(r, q); row["error"] != "metadata_unsupported" {
		t.Fatalf("ACL: %v", row["error"])
	}
	verifyFile(t, r, q.Path, "old")
}
