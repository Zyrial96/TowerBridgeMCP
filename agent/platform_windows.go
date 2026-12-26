package main

import (
	"github.com/UserExistsError/conpty"
	"io"

	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func plain(s os.FileInfo) bool {
	return s.Sys().(*syscall.Win32FileAttributeData).FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}
func single(s os.FileInfo) bool { return plain(s) }
func checked(f *os.File) bool {
	var i syscall.ByHandleFileInformation
	return syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &i) == nil && i.NumberOfLinks == 1
}
func private(s os.FileInfo) bool { return plain(s) }
func replace(r *os.Root, src, dst, bak string) bool {
	_, err := r.Lstat(bak)
	check(os.IsNotExist(err), "backup_exists")
	before, err := descriptor(r, dst)
	check(err == nil && before.IsValid(), "metadata_unsupported")
	original := before.String()
	next, err := descriptor(r, src)
	check(err == nil && next.IsValid() && original != "" && samePrincipals(before, next), "metadata_unsupported")
	a, e := syscall.UTF16PtrFromString(r.Name() + "\\" + dst)
	if e != nil {
		return false
	}
	b, e := syscall.UTF16PtrFromString(r.Name() + "\\" + src)
	if e != nil {
		return false
	}
	c, e := syscall.UTF16PtrFromString(r.Name() + "\\" + bak)
	if e != nil {
		return false
	}
	// Do not use REPLACEFILE_IGNORE_MERGE_ERRORS or REPLACEFILE_IGNORE_ACL_ERRORS.
	n, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW").Call(uintptr(unsafe.Pointer(a)), uintptr(unsafe.Pointer(b)), uintptr(unsafe.Pointer(c)), 0, 0, 0)
	if n == 0 {
		return false
	}
	after, err := descriptor(r, dst)
	return err == nil && after.IsValid() && equivalentDescriptor(original, after.String())
}
func launch(shell string) (io.ReadWriteCloser, func(), int, error) {
	wd, e := os.Getwd()
	if e != nil {
		return nil, nil, 0, e
	}
	var command string
	switch shell {
	case "powershell":
		command = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NoExit -Command "Remove-Module PSReadLine -ErrorAction SilentlyContinue"`
	case "cmd":
		command = `C:\Windows\System32\cmd.exe /d /q`
	default:
		return nil, nil, 0, os.ErrInvalid
	}
	c, e := conpty.Start(command, conpty.ConPtyWorkDir(wd), conpty.ConPtyEnv([]string{`SystemRoot=C:\Windows`, `Path=C:\Windows\System32;C:\Windows`, "TEMP=" + wd, "TMP=" + wd, "USERPROFILE=" + wd}))
	if e != nil {
		return nil, nil, 0, e
	}
	return c, func() { c.Close() }, c.Pid(), nil
}
