package main

import (
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func portableAttr(name string) bool {
	return !strings.HasPrefix(name, "com.apple.") || strings.HasPrefix(name, "com.apple.metadata:")
}

// APFS ACLs are separate from extended attributes. Ask for the ACL only by
// descriptor. The empty result consists of a length and a zero-size attrreference.
// On unsupported kernels, unexpected layouts or any extended ACL, fail closed.
func fileSecurityOK(f *os.File, st os.FileInfo) bool {
	if st.Sys().(*syscall.Stat_t).Flags != 0 {
		return false
	}
	attrs := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	var result struct {
		Length uint32
		Offset int32
		Size   uint32
	}
	_, _, errno := syscall.Syscall6(unix.SYS_FGETATTRLIST, f.Fd(), uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&result)), unsafe.Sizeof(result), 0, 0)
	return errno == 0 && result.Length == uint32(unsafe.Sizeof(result)) && result.Size == 0
}
