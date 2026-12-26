package main

import (
	"context"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func processSnapshot(ctx context.Context) ([]processEntry, bool, error) {
	// One bounded native snapshot. Do not copy ImageName or inspect remote memory.
	const capacity = 16 << 20
	buf := make([]byte, capacity)
	var used uint32
	err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), capacity, &used)
	if err != nil {
		return nil, false, err
	}
	if used > capacity {
		return nil, false, os.ErrInvalid
	}
	rows := make([]processEntry, 0, 256)
	const header = uint32(unsafe.Sizeof(windows.SYSTEM_PROCESS_INFORMATION{}))
	for pos := uint32(0); ; {
		if len(rows) >= inventoryMax || ctx.Err() != nil {
			return rows, true, nil
		}
		if used-pos < header {
			return nil, false, os.ErrInvalid
		}
		info := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&buf[pos]))
		if info.UniqueProcessID != 0 && info.CreateTime > 0 {
			started := time.Unix(info.CreateTime/10000000-11644473600, (info.CreateTime%10000000)*100).UTC()
			status := "active"
			if info.NumberOfThreads == 0 {
				status = "exiting"
			}
			rows = append(rows, processEntry{PID: uint32(info.UniqueProcessID), PPID: uint32(info.InheritedFromUniqueProcessID),
				StartedAt: started, CPUSeconds: float64(info.KernelTime+info.UserTime) / 1e7,
				RSS: uint64(info.WorkingSetSize), Status: status})
		}
		step := info.NextEntryOffset
		if step == 0 {
			break
		}
		if step < header || step > used-pos || step%8 != 0 {
			return nil, false, os.ErrInvalid
		}
		pos += step
	}
	return rows, false, nil
}

func processOwner(row *processEntry) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, row.PID)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)
	var start, exit, kernel, user windows.Filetime
	// A PID may have been reused since the snapshot. Match creation time first.
	if windows.GetProcessTimes(handle, &start, &exit, &kernel, &user) != nil || start.Nanoseconds() != row.StartedAt.UnixNano() {
		return ""
	}
	var token windows.Token
	if windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token) != nil {
		return ""
	}
	defer token.Close()
	owner, err := token.GetTokenUser()
	if err != nil {
		return ""
	}
	return owner.User.Sid.String()
}
