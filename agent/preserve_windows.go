package main

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// Keep the exact owner/group/DACL descriptor strictly inside this process.
// Categories in the public stat response are insufficient for comparison.
func descriptor(r *os.Root, path string) (*windows.SECURITY_DESCRIPTOR, error) {
	f, err := r.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !plain(info) || !checked(f) {
		return nil, os.ErrInvalid
	}
	return windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
}

func samePrincipals(a, b *windows.SECURITY_DESCRIPTOR) bool {
	owner, _, e1 := a.Owner()
	nextOwner, _, e2 := b.Owner()
	group, _, e3 := a.Group()
	nextGroup, _, e4 := b.Group()
	return e1 == nil && e2 == nil && e3 == nil && e4 == nil && owner != nil && nextOwner != nil && group != nil && nextGroup != nil &&
		owner.Equals(nextOwner) && group.Equals(nextGroup)
}

// ReplaceFileW can mark a previously inherited DACL as automatically inherited.
// Retain the protected flag and compare every ACE (including order and flags).
func equivalentDescriptor(before, after string) bool {
	if before == "" || after == "" {
		return false
	}
	if before == after {
		return true
	}
	return strings.Contains(before, "D:(") && strings.Replace(before, "D:(", "D:AI(", 1) == after
}
