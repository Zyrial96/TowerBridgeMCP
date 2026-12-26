package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// Process UTF-8 at the source. Never start a page in the middle of a secret.
// Hold at most one page plus one input line, even with a tail request.
func linePage(root *os.Root, path string, q Request) Result {
	check(q.Length >= 1 && q.Length <= 1000 && q.Offset >= -1000 && q.Offset <= maxSize, "page")
	f := safe(root, path, os.O_RDONLY)
	defer f.Close()
	before, e := f.Stat()
	check(e == nil, "stat")
	hash := sha256.New()
	rd := bufio.NewReaderSize(io.TeeReader(io.LimitReader(f, maxSize+1), hash), 262144)
	start := q.Offset
	if start < 0 {
		var total int64
		for {
			b, err := rd.ReadSlice('\n')
			if len(b) > 0 {
				total++
			}
			if err == io.EOF {
				break
			}
			check(err == nil, "line_limit")
		}
		start = max(0, total+start)
		_, e = f.Seek(0, 0)
		check(e == nil, "seek")
		hash.Reset()
		rd.Reset(io.TeeReader(io.LimitReader(f, maxSize+1), hash))
	}
	var count, shown int64
	var page strings.Builder
	inKey := false
	full := false
	for {
		b, err := rd.ReadSlice('\n')
		check(err == nil || err == io.EOF, "line_limit")
		if len(b) > 0 {
			if count == 0 {
				b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
			}
			if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 || bytes.Contains(bytes.TrimSuffix(b, []byte("\r\n")), []byte("\r")) {
				return Result{"error": "legacy_codec"}
			}
			if bytes.Contains(b, []byte("-----BEGIN ")) && bytes.Contains(b, []byte("PRIVATE KEY-----")) {
				inKey = true
			}
			if count >= start && shown < int64(q.Length) && !full {
				s := string(b)
				if inKey {
					s = "[MASKED]\n"
				}
				if page.Len()+len(s) > 65536 {
					check(shown > 0, "line_limit")
					full = true
				} else {
					page.WriteString(s)
					shown++
				}
			}
			if bytes.Contains(b, []byte("-----END ")) && bytes.Contains(b, []byte("PRIVATE KEY-----")) {
				inKey = false
			}
			count++
		}
		if err == io.EOF {
			break
		}
	}
	after, e := f.Stat()
	check(e == nil && after.Size() == before.Size() && after.ModTime() == before.ModTime(), "conflict")
	out := Result{"content": page.String(), "lines": count, "sha256": hex.EncodeToString(hash.Sum(nil)), "truncated": start+shown < count, "next_offset": nil}
	if start+shown < count {
		out["next_offset"] = start + shown
	}
	return out
}
