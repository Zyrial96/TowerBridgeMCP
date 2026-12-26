//go:build darwin || linux

package main

import (
	"maps"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Stay below the request timeout even on filesystems supporting large forks.
// Never log attribute values or names.
func fileAttrs(fd int) map[string]string {
	const maxBytes = 256 << 10
	n, err := unix.Flistxattr(fd, nil)
	check(err == nil && n >= 0 && n <= 65536, "metadata_unsupported")
	attrs := map[string]string{}
	if n == 0 {
		return attrs
	}
	names := make([]byte, n)
	count, err := unix.Flistxattr(fd, names)
	check(err == nil && count == n && names[n-1] == 0, "metadata_unsupported")
	remaining := maxBytes
	for _, name := range strings.Split(string(names[:n-1]), "\x00") {
		check(len(attrs) < 128 && name != "" && name != "security.capability", "metadata_unsupported")
		size, err := unix.Fgetxattr(fd, name, nil)
		check(err == nil && size >= 0 && size <= remaining, "metadata_unsupported")
		data := make([]byte, size)
		read, err := unix.Fgetxattr(fd, name, data)
		check(err == nil && read == size, "metadata_unsupported")
		attrs[name] = string(data)
		remaining -= size
	}
	return attrs
}

// Reject permission changes and security metadata we cannot reproduce. Only
// a fresh partial file may receive attributes, never an existing backup.
func prepareReplace(r *os.Root, src, dst string) (os.FileInfo, os.FileInfo) {
	old := safe(r, dst, os.O_RDONLY)
	defer old.Close()
	next := safe(r, src, os.O_RDONLY)
	defer next.Close()
	a, err := old.Stat()
	check(err == nil, "stat")
	b, err := next.Stat()
	check(err == nil, "stat")
	check(a.Mode() == 0600 && b.Mode() == a.Mode() && a.Sys().(*syscall.Stat_t).Gid == b.Sys().(*syscall.Stat_t).Gid, "metadata_unsupported")
	check(fileSecurityOK(old, a) && fileSecurityOK(next, b), "metadata_unsupported")
	want, have := fileAttrs(int(old.Fd())), fileAttrs(int(next.Fd()))
	for name, v := range want {
		if current, exists := have[name]; exists {
			check(current == v, "metadata_unsupported")
			continue
		}
		check(strings.HasPrefix(src, ".partial-") && portableAttr(name), "metadata_unsupported")
		check(unix.Fsetxattr(int(next.Fd()), name, []byte(v), 0) == nil, "metadata_unsupported")
	}
	check(maps.Equal(want, fileAttrs(int(next.Fd()))) && maps.Equal(want, fileAttrs(int(old.Fd()))), "metadata_unsupported")
	check(next.Sync() == nil, "metadata_unsupported")
	return a, b
}
