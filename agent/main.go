// Fixed SSH command. Never interprets SSH_ORIGINAL_COMMAND or client command lines.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

type Request struct {
	Op, Path, ID, Hash, Previous string
	Data                         []byte
	Offset                       int64
	Length                       int
	Hidden                       bool
}
type Result map[string]any

const chunk = 65536
const maxSize = 256 << 20

var identifier = regexp.MustCompile("^[a-f0-9]{32}$")
var reserved = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])([.]|$)`)

// Sensitive and operational names are never exposed, including case aliases on NTFS.
var privateName = regexp.MustCompile(`(?i)^(?:\.\.|\.(?:permit|disabled|backup|undo|partial|tb|env|config|ssh|aws|gnupg|git|netrc|npmrc|kube|docker|bashrc|bash_profile|profile|zshrc|zshenv|zprofile|pypirc|venv|vscode|idea|ds_store|direnv|envrc|user.ini|htaccess|pythonrc|npm|claude|codex)(?:$|[-._]))`)

func valid(p string) bool {
	if len(p) > 1024 || !utf8.ValidString(p) || strings.ContainsAny(p, `\:*?"<>|`) {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || privateName.MatchString(part) || strings.Contains(part, "~") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part || reserved.MatchString(part) || len(part) > 255 {
			return false
		}
		for _, c := range part {
			if c < 32 || c == 127 {
				return false
			}
		}
	}
	return true
}
func check(ok bool, code string) {
	if !ok {
		panic(code)
	}
}
func digest(f *os.File) string {
	_, err := f.Seek(0, 0)
	check(err == nil, "seek")
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxSize+1))
	check(err == nil && n <= maxSize, "size")
	return hex.EncodeToString(h.Sum(nil))
}
func safe(r *os.Root, p string, flags int) *os.File {
	info, err := r.Lstat(p)
	check((os.IsNotExist(err) && flags&os.O_CREATE != 0) || (err == nil && info.Mode().IsRegular() && single(info)), "unsafe_or_missing")
	f, err := r.OpenFile(p, flags, 0600)
	check(err == nil, "open_failed")
	s, err := f.Stat()
	if err != nil || !s.Mode().IsRegular() || !single(s) || !checked(f) || !private(s) || s.Size() > maxSize {
		f.Close()
		panic("unsafe")
	}
	return f
}
func run(r *os.Root, q Request) (out Result) {
	defer func() {
		if e := recover(); e != nil {
			msg, ok := e.(string)
			if !ok {
				msg = "failed"
			}
			out = Result{"error": msg}
		}
	}()
	if q.Op == "identity" {
		host, err := os.Hostname()
		check(err == nil, "hostname")
		u, err := user.Current()
		if err != nil {
			u = &user.User{Username: fmt.Sprint(os.Geteuid()), Uid: fmt.Sprint(os.Geteuid())}
		}
		if u.Uid == "63510" {
			u.Username = "uid-63510"
		}
		return Result{"host": host, "os": runtime.GOOS, "user": u.Username, "uid": u.Uid, "cwd": r.Name(), "version": "0.11.0", "shell": "local_grant_required"}
	}
	if q.Op == "list" && q.Path == "" {
		q.Path = "."
	} else {
		check(valid(q.Path), "path")
	}
	p := filepath.FromSlash(q.Path)
	// Every parent must be an ordinary directory, including on NTFS.
	dir := filepath.Dir(p)
	for dir != "." {
		s, e := r.Lstat(dir)
		check(e == nil && s.IsDir() && plain(s) && private(s), "parent")
		dir = filepath.Dir(dir)
	}
	switch q.Op {
	case "mkdir":
		check(r.Mkdir(p, 0700) == nil, "exists_or_denied")
	case "list":
		s, e := r.Lstat(p)
		check(e == nil && s.IsDir() && plain(s) && private(s), "directory")
		f, e := r.Open(p)
		check(e == nil, "directory")
		defer f.Close()
		rows, e := f.ReadDir(4097)
		check(e == nil || e == io.EOF, "read")
		check(len(rows) <= 4096, "limit")
		names := []string{}
		directories := []string{}
		for _, row := range rows {
			if (q.Hidden || !strings.HasPrefix(row.Name(), ".")) && valid(row.Name()) && row.Type()&os.ModeSymlink == 0 {
				names = append(names, row.Name())
				if row.IsDir() {
					directories = append(directories, row.Name())
				}
			}
		}
		return Result{"names": names, "directories": directories}
	case "lines":
		return linePage(r, p, q)
	case "stat", "get":
		if q.Op == "stat" {
			st, e := r.Lstat(p)
			if e == nil && st.IsDir() && plain(st) && private(st) {
				dir, err := r.Open(p)
				check(err == nil, "directory")
				defer dir.Close()
				info, err := dir.Stat()
				check(err == nil && info.IsDir() && plain(info) && private(info) && os.SameFile(info, st), "directory")
				return metadata(dir, info, "directory")
			}
		}
		f := safe(r, p, os.O_RDONLY)
		defer f.Close()
		st, err := f.Stat()
		check(err == nil, "stat")
		if q.Op == "stat" {
			row := metadata(f, st, "file")
			row["size"] = st.Size()
			row["sha256"] = digest(f)
			return row
		}
		check(q.Offset >= 0 && q.Offset <= st.Size(), "offset")
		nbytes := chunk
		if q.Length > 0 {
			check(q.Length <= 1<<20, "size")
			nbytes = q.Length
		}
		b := make([]byte, nbytes)
		n, err := f.ReadAt(b, q.Offset)
		check(err == nil || err == io.EOF, "read")
		return Result{"data": b[:n], "size": st.Size()}
	case "put", "finish", "abort", "progress":
		check(identifier.MatchString(q.ID), "id")
		tmp := ".partial-" + q.ID
		if q.Op == "abort" {
			check(r.Remove(tmp) == nil, "missing")
			break
		}
		if q.Op == "progress" {
			s, e := r.Lstat(tmp)
			if os.IsNotExist(e) {
				return Result{"offset": 0}
			}
			check(e == nil && s.Mode().IsRegular(), "missing")
			return Result{"offset": s.Size()}
		}
		flags := os.O_RDWR | os.O_APPEND
		if q.Op == "put" && q.Offset == 0 {
			flags |= os.O_CREATE | os.O_EXCL
		}
		f := safe(r, tmp, flags)
		defer f.Close()
		s, err := f.Stat()
		check(err == nil && s.Size() == q.Offset, "offset")
		if q.Op == "put" {
			check(len(q.Data) <= 1<<20 && q.Offset+int64(len(q.Data)) <= maxSize, "size")
			n, e := f.Write(q.Data)
			check(e == nil && n == len(q.Data) && f.Sync() == nil, "write")
			return Result{"offset": q.Offset + int64(n)}
		}
		check(digest(f) == q.Hash, "checksum")
		check(f.Close() == nil, "close")
		if q.Previous != "" {
			old := safe(r, p, os.O_RDONLY)
			defer old.Close()
			check(digest(old) == q.Previous, "conflict")
			old.Close()
			backup := ".backup-" + q.ID
			_, e := r.Lstat(backup)
			check(os.IsNotExist(e), "backup_exists")
			check(replace(r, tmp, p, backup), "outcome_unknown")
			return Result{"sha256": q.Hash, "size": q.Offset, "backup_sha256": q.Previous}
		}
		check(r.Link(tmp, p) == nil, "exists_or_link_unsupported")
		check(r.Remove(tmp) == nil, "outcome_unknown")
		return Result{"sha256": q.Hash, "size": q.Offset}
	case "trash":
		check(identifier.MatchString(q.ID), "id")
		f := safe(r, p, os.O_RDONLY)
		defer f.Close()
		check(digest(f) == q.Hash, "conflict")
		f.Close()
		dest := ".backup-" + q.ID
		check(r.Link(p, dest) == nil, "backup")
		check(r.Remove(p) == nil, "outcome_unknown")
	case "restore":
		check(identifier.MatchString(q.ID), "id")
		src := ".backup-" + q.ID
		f := safe(r, src, os.O_RDONLY)
		defer f.Close()
		check(digest(f) == q.Hash, "conflict")
		f.Close()
		if q.Previous != "" {
			current := safe(r, p, os.O_RDONLY)
			defer current.Close()
			check(digest(current) == q.Previous, "conflict")
			current.Close()
			check(replace(r, src, p, ".undo-"+q.ID), "outcome_unknown")
			return Result{"sha256": q.Hash}
		}
		check(r.Link(src, p) == nil, "exists")
		check(r.Remove(src) == nil, "outcome_unknown")
	default:
		panic("unsupported")
	}
	return Result{"ok": true}
}
func main() {
	watch := time.AfterFunc(25*time.Second, func() { os.Exit(75) })
	if len(os.Args) != 2 || (!filepath.IsAbs(os.Args[1]) && os.Args[1] != "data") || os.Geteuid() == 0 {
		os.Exit(77)
	}
	if os.Chdir(os.Args[1]) != nil {
		os.Exit(72)
	}
	wd, e := os.Getwd()
	if e != nil {
		os.Exit(72)
	}
	r, e := os.OpenRoot(".")
	if e != nil {
		os.Exit(72)
	}
	defer r.Close()
	st, err := r.Stat(".")
	if err != nil || !private(st) {
		os.Exit(77)
	}
	var q Request
	d := json.NewDecoder(io.LimitReader(os.Stdin, 2<<20))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil {
		fmt.Println(`{"error":"invalid"}`)
		return
	}
	if _, e := r.Lstat(".disabled"); !os.IsNotExist(e) {
		fmt.Println(`{"error":"disabled"}`)
		return
	}
	if q.Op == "disconnect" {
		if q.Previous != "disconnect" || q.Path != "" {
			fmt.Println(`{"error":"denied"}`)
			return
		}
		if _, ok := grant(r, q); !ok {
			fmt.Println(`{"error":"approval_required"}`)
			return
		}
		if e := r.WriteFile(".disabled", []byte("disabled"), 0600); e != nil {
			fmt.Println(`{"error":"outcome_unknown"}`)
			return
		}
		fmt.Println(`{"status":"disconnected"}`)
		return
	}
	if q.Op == "processes" {
		json.NewEncoder(os.Stdout).Encode(inventory(q))
		return
	}
	if q.Op == "process" && q.Previous == "process" {
		watch.Stop()
		process(r, q, d)
		return
	}
	if q.Op == "session" && (q.Previous == "bash" || q.Previous == "zsh" || q.Previous == "powershell" || q.Previous == "cmd") {
		watch.Stop()
		session(r, q, d)
		return
	}
	result := run(r, q)
	if q.Op == "identity" {
		result["cwd"] = wd
	}
	json.NewEncoder(os.Stdout).Encode(result)
}
