package main

import (
	"syscall"
	"time"
)

func unixMetadata(_ int, st *syscall.Stat_t, m Result) {
	m["atime"] = time.Unix(st.Atimespec.Unix()).UTC()
	m["ctime"] = time.Unix(st.Ctimespec.Unix()).UTC()
	if st.Birthtimespec.Sec > 0 {
		m["birthtime"] = time.Unix(st.Birthtimespec.Unix()).UTC()
	}
	m["attributes"] = st.Flags
}
