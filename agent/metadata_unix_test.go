//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"runtime"
	"testing"
)

func TestMetadataAttributePrivacy(t *testing.T) {
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f, err := r.OpenFile("sample", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	name := "user.hidden-name"
	if runtime.GOOS == "darwin" {
		name = "com.example.hidden-name"
	}
	if err = unix.Fsetxattr(int(f.Fd()), name, []byte("hidden-value"), 0); err != nil {
		t.Skip("file system lacks extended attributes")
	}
	row := run(r, Request{Op: "stat", Path: "sample"})
	count, ok := row["xattr_count"].(int)
	if !ok || count < 1 {
		t.Fatal("missing xattr count")
	}
	data, err := json.Marshal(row)
	if err != nil || bytes.Contains(data, []byte("hidden-")) {
		t.Fatal("attribute disclosure")
	}
}
