//go:build darwin || linux

package main

import (
	"os/exec"
	"syscall"
)

// A new session prevents sharing a foreground process group with sshd or
// neighboring requests. Do not reap the leader before the final group signal.
func launchProcessTree(cmd *exec.Cmd) (func(bool) error, func(), func(), error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	pid := cmd.Process.Pid
	signal := func(force bool) error {
		sig := syscall.SIGTERM
		if force {
			sig = syscall.SIGKILL
		}
		err := syscall.Kill(-pid, sig)
		if err == syscall.ESRCH {
			return nil
		}
		return err
	}
	return signal, func() { observeLeader(pid) }, func() { signal(true) }, nil
}

// This SSH command serves only one request. Files created by approved
// programs should also satisfy the private file adapter's mode checks.
func processPrivateDefaults() { syscall.Umask(0077) }
