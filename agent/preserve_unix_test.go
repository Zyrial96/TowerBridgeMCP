//go:build darwin || linux

package main

import (
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReplaceExtendedAttribute(t *testing.T) {
	r, q := replacementPair(t)
	name := "user.memo"
	if runtime.GOOS == "darwin" {
		name = "com.example.memo"
	}
	f, err := r.OpenFile(q.Path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = unix.Fsetxattr(int(f.Fd()), name, []byte("retained"), 0); err != nil {
		t.Skip("no xattr support")
	}
	if row := run(r, q); row["sha256"] != q.Hash {
		t.Fatalf("replace: %v", row["error"])
	}
	for _, path := range []string{q.Path, ".backup-" + q.ID} {
		fd, err := r.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		attrs := fileAttrs(int(fd.Fd()))
		fd.Close()
		if attrs[name] != "retained" {
			t.Fatal("lost file attribute")
		}
	}
}

func TestReplaceRejectModeChange(t *testing.T) {
	r, q := replacementPair(t)
	if err := r.Chmod(q.Path, 0400); err != nil {
		t.Fatal(err)
	}
	if row := run(r, q); row["error"] != "metadata_unsupported" {
		t.Fatalf("mode: %v", row["error"])
	}
	verifyFile(t, r, q.Path, "old")
	if _, err := r.Lstat(".backup-" + q.ID); !os.IsNotExist(err) {
		t.Fatal("unexpected backup")
	}
}
