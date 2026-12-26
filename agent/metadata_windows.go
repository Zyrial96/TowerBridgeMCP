package main

import (
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getACLInformation = windows.NewLazySystemDLL("advapi32.dll").NewProc("GetAclInformation")

// Classify principals locally. Never resolve a SID using domain services or
// disclose account names, SIDs, ACE contents or the security descriptor.
func principalClass(sid *windows.SID) string {
	token := windows.GetCurrentProcessToken()
	if user, err := token.GetTokenUser(); err == nil && sid.Equals(user.User.Sid) {
		return "current_user"
	}
	switch {
	case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
		return "administrators"
	case sid.IsWellKnown(windows.WinBuiltinUsersSid):
		return "users"
	case sid.IsWellKnown(windows.WinLocalSystemSid):
		return "system"
	}
	if g, err := token.GetTokenPrimaryGroup(); err == nil && sid.Equals(g.PrimaryGroup) {
		return "primary_group"
	}
	return "other"
}

func platformMetadata(f *os.File, st os.FileInfo, m Result) {
	data := st.Sys().(*syscall.Win32FileAttributeData)
	m["atime"] = time.Unix(0, data.LastAccessTime.Nanoseconds()).UTC()
	m["birthtime"] = time.Unix(0, data.CreationTime.Nanoseconds()).UTC()
	m["attributes"] = data.FileAttributes
	h := windows.Handle(f.Fd())
	var basic struct {
		Creation, Access, Write, Change windows.Filetime
		Attributes, Padding             uint32
	}
	if windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&basic)), uint32(unsafe.Sizeof(basic))) == nil {
		m["ctime"] = time.Unix(0, basic.Change.Nanoseconds()).UTC()
	}
	acl := Result{"status": "unavailable"}
	m["acl"] = acl
	desc, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return
	}
	if owner, _, err := desc.Owner(); err == nil && owner != nil {
		m["owner"] = principalClass(owner)
	}
	if group, _, err := desc.Group(); err == nil && group != nil {
		m["group"] = principalClass(group)
	}
	if control, _, err := desc.Control(); err == nil {
		acl["protected"] = control&windows.SE_DACL_PROTECTED != 0
	}
	dacl, _, err := desc.DACL()
	if err == windows.ERROR_OBJECT_NOT_FOUND {
		acl["status"] = "absent"
		return
	}
	if err != nil {
		return
	}
	if dacl == nil {
		acl["status"] = "null"
		return
	}
	acl["status"] = "present"
	const aclSizeInformation = 2
	var sizes struct{ Count, Used, Free uint32 }
	ok, _, _ := getACLInformation.Call(uintptr(unsafe.Pointer(dacl)), uintptr(unsafe.Pointer(&sizes)), unsafe.Sizeof(sizes), aclSizeInformation)
	if ok != 0 {
		acl["entries"] = sizes.Count
	}
}
