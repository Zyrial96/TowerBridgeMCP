package main

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Start suspended so a child cannot race past job assignment. Resume only the
// primary thread of the freshly created process. All setup errors fail closed.
func resumeProcess(pid uint32) error {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ThreadEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}
		thread, e := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION, false, entry.ThreadID)
		if e != nil {
			return e
		}
		defer windows.CloseHandle(thread)
		owner, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIdOfThread").Call(uintptr(thread))
		if uint32(owner) != pid {
			return windows.ERROR_INVALID_HANDLE
		}
		n, e := windows.ResumeThread(thread)
		if e != nil {
			return e
		}
		if n != 1 {
			return windows.ERROR_INVALID_STATE
		}
		return nil
	}
	return err
}

func launchProcessTree(cmd *exec.Cmd) (func(bool) error, func(), func(), error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err != nil {
		windows.CloseHandle(job)
		return nil, nil, nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_SUSPENDED}
	if err = cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, nil, nil, err
	}
	pid := uint32(cmd.Process.Pid)
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err == nil {
		err = windows.AssignProcessToJobObject(job, h)
	}
	if err == nil {
		err = resumeProcess(pid)
	}
	if err != nil {
		cmd.Process.Kill()
		windows.CloseHandle(job)
		if h != 0 {
			windows.CloseHandle(h)
		}
		cmd.Wait()
		return nil, nil, nil, err
	}
	signal := func(force bool) error {
		if force {
			return windows.TerminateJobObject(job, 1)
		}
		// CTRL_BREAK needs a shared console. A failed graceful stop must not escalate.
		return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, pid)
	}
	observe := func() { windows.WaitForSingleObject(h, windows.INFINITE) }
	cleanup := func() { windows.CloseHandle(job); windows.CloseHandle(h) }
	return signal, observe, cleanup, nil
}

// NTFS files inherit the preconfigured directory ACL.
func processPrivateDefaults() {}
