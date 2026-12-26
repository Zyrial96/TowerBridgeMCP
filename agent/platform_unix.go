//go:build !windows

package main

import (
	"github.com/creack/pty"
	"io"
	"os/exec"

	"os"
	"syscall"
)

func single(s os.FileInfo) bool { return s.Sys().(*syscall.Stat_t).Nlink == 1 }
func plain(s os.FileInfo) bool  { return s.Mode()&os.ModeSymlink == 0 }
func checked(f *os.File) bool   { return true }
func private(s os.FileInfo) bool {
	return s.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid()) && s.Mode().Perm()&0077 == 0
}
func replace(r *os.Root, src, dst, bak string) bool {
	old, next := prepareReplace(r, src, dst)
	now, err := r.Lstat(dst)
	check(err == nil && os.SameFile(now, old) && single(now), "conflict")
	tmp, err := r.Lstat(src)
	check(err == nil && os.SameFile(tmp, next) && single(tmp), "conflict")
	if r.Link(dst, bak) != nil {
		return false
	}
	if r.Rename(src, dst) != nil {
		r.Remove(bak)
		return false
	}
	return true
}
func launch(shell string) (io.ReadWriteCloser, func(), int, error) {
	var cmd *exec.Cmd
	switch shell {
	case "bash":
		cmd = exec.Command("/bin/bash", "--noprofile", "--norc", "-i")
	case "zsh":
		cmd = exec.Command("/bin/zsh", "-f", "-i")
	default:
		return nil, nil, 0, os.ErrInvalid
	}
	syscall.Umask(0077)
	wd, e := os.Getwd()
	if e != nil {
		return nil, nil, 0, e
	}
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + wd, "LANG=en_US.UTF-8", "TERM=dumb", "HISTFILE=/dev/null", "PS1=TB> ", "LC_CTYPE=UTF-8"}
	f, e := pty.Start(cmd)
	if e != nil {
		return nil, nil, 0, e
	}
	stop := func() { f.Close(); cmd.Process.Kill(); cmd.Wait() }
	return f, stop, cmd.Process.Pid, nil
}
