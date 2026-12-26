package main

import (
	"golang.org/x/sys/unix"
	"syscall"
	"time"
)

func unixMetadata(fd int, st *syscall.Stat_t, m Result) {
	m["atime"] = time.Unix(st.Atim.Unix()).UTC()
	m["ctime"] = time.Unix(st.Ctim.Unix()).UTC()
	var x unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME|unix.STATX_BASIC_STATS, &x) == nil {
		if x.Mask&unix.STATX_BTIME != 0 {
			m["birthtime"] = time.Unix(x.Btime.Sec, int64(x.Btime.Nsec)).UTC()
		}
		m["attributes"] = x.Attributes
		m["attributes_mask"] = x.Attributes_mask
	}
}
