package main

import (
	"encoding/binary"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReplaceRefusesDifferentAccessACL(t *testing.T) {
	r, q := replacementPair(t)
	f, err := r.OpenFile(q.Path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Linux posix_acl_xattr version 2. Owner rw, named group, group, mask
	// and everyone else denied. Mode remains 0600 throughout.
	const noID = ^uint32(0)
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range [][3]uint32{{1, 6, noID}, {4, 0, noID}, {8, 0, uint32(os.Getegid())}, {16, 0, noID}, {32, 0, noID}} {
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[0]))
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[1]))
		acl = binary.LittleEndian.AppendUint32(acl, entry[2])
	}
	if err = unix.Fsetxattr(int(f.Fd()), "system.posix_acl_access", acl, 0); err == unix.ENOTSUP {
		t.Skip("filesystem lacks POSIX ACL support")
	} else if err != nil {
		t.Fatal(err)
	}
	if row := run(r, q); row["error"] != "metadata_unsupported" {
		t.Fatalf("expected ACL refusal: %v", row["error"])
	}
	verifyFile(t, r, q.Path, "old")
	if attrs := fileAttrs(int(f.Fd())); attrs["system.posix_acl_access"] != string(acl) {
		t.Fatal("ACL changed")
	}
}
