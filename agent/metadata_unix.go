//go:build linux || darwin

package main

import (
	"bytes"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func platformMetadata(f *os.File, st os.FileInfo, m Result) {
	stat := st.Sys().(*syscall.Stat_t)
	m["owner"], m["group"] = stat.Uid, stat.Gid
	fd := int(f.Fd())
	unixMetadata(fd, stat, m)
	// Report counts only. Attribute names and values can reveal private data.
	m["xattr_count"] = nil
	if n, err := unix.Flistxattr(fd, nil); err == nil && n >= 0 && n <= 65536 {
		if n == 0 {
			m["xattr_count"] = 0
			return
		}
		names := make([]byte, n)
		if count, err := unix.Flistxattr(fd, names); err == nil && count >= 0 && count <= n {
			names = names[:count]
			m["xattr_count"] = bytes.Count(names, []byte{0})
			if statHasACL(names) {
				m["posix_acl"] = true
			}
		}
	}
}

func statHasACL(names []byte) bool {
	for _, name := range bytes.Split(names, []byte{0}) {
		if string(name) == "system.posix_acl_access" || string(name) == "system.posix_acl_default" {
			return true
		}
	}
	return false
}
