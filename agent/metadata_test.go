package main

import (
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMetadata(t *testing.T) {
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Mkdir("dir", 0700); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteFile("dir/file", []byte("synthetic-content"), 0600); err != nil {
		t.Fatal(err)
	}
	for path, kind := range map[string]string{"dir": "directory", "dir/file": "file"} {
		row := run(r, Request{Op: "stat", Path: path})
		if row["type"] != kind || row["mode"] == nil || row["owner"] == nil || row["group"] == nil {
			t.Fatalf("invalid stat for %s: %v", kind, row["error"])
		}
		if kind == "file" && (row["size"] != int64(17) || row["sha256"] == nil) {
			t.Fatal("file size or hash")
		}
		if kind == "directory" && row["sha256"] != nil {
			t.Fatal("directory digest")
		}
		for _, key := range []string{"atime", "mtime", "ctime", "birthtime"} {
			if key == "birthtime" && runtime.GOOS == "linux" && row[key] == nil {
				continue
			}
			ts, ok := row[key].(time.Time)
			if !ok || ts.IsZero() || ts.Location() != time.UTC {
				t.Fatalf("invalid %s", key)
			}
		}
		encoded, err := json.Marshal(row)
		if err != nil || strings.Contains(string(encoded), "synthetic-content") || strings.Contains(string(encoded), "S-1-") {
			t.Fatal("metadata disclosure")
		}
		if runtime.GOOS == "windows" {
			acl, ok := row["acl"].(Result)
			if !ok || acl["status"] != "present" || acl["entries"] == nil || acl["protected"] == nil {
				t.Fatal("DACL summary")
			}
		} else if row["owner"] != uint32(os.Geteuid()) {
			t.Fatal("owner")
		}
	}
}
