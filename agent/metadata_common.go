package main

import "os"

// Capture timestamps before reading bytes to compute the checksum.
func metadata(f *os.File, st os.FileInfo, kind string) Result {
	m := Result{"type": kind, "mtime": st.ModTime().UTC(), "mode": st.Mode().String(),
		"atime": nil, "ctime": nil, "birthtime": nil, "owner": nil, "group": nil}
	platformMetadata(f, st, m)
	return m
}
