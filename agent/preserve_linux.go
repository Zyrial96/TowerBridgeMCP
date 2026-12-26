package main

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func portableAttr(name string) bool { return strings.HasPrefix(name, "user.") }

func fileSecurityOK(f *os.File, _ os.FileInfo) bool {
	var stat unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &stat); err != nil {
		return false
	}
	const unsupported = unix.STATX_ATTR_APPEND | unix.STATX_ATTR_IMMUTABLE | unix.STATX_ATTR_VERITY | unix.STATX_ATTR_NODUMP
	return stat.Attributes&unsupported == 0
}
