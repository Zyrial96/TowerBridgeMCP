package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

var authority, boundTarget string

type Envelope struct{ Body, Signature []byte }
type Grant struct {
	Role, Target, Shell, ID, Directory string
	Expires                            int64
	Inputs                             []string
	Seconds                            int
}
type Packet struct{ Op, Input string }
type Ring struct {
	mu  sync.Mutex
	buf []byte
	cut bool
}

func (b *Ring) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > 32768 {
		b.cut = true
		b.buf = b.buf[len(b.buf)-32768:]
	}
	return len(p), nil
}
func (b *Ring) read() Result {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Result{"data": base64.StdEncoding.EncodeToString(b.buf), "truncated": b.cut}
}
func verifiedDirectory(r *os.Root, path string) bool {
	if !valid(path) {
		return false
	}
	current := ""
	for _, part := range strings.Split(path, "/") {
		if current != "" {
			current += "/"
		}
		current += part
		s, e := r.Lstat(current)
		if e != nil || !s.IsDir() || !plain(s) || !private(s) {
			return false
		}
	}
	return true
}
func grant(r *os.Root, q Request) (Grant, bool) {
	var g Grant
	if !identifier.MatchString(q.ID) {
		return g, false
	}
	name := ".permit-" + q.ID
	st, e := r.Lstat(name)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 32768 || !private(st) || !single(st) {
		return g, false
	}
	raw, e := r.ReadFile(name)
	var signed Envelope
	public, err := hex.DecodeString(authority)
	if err != nil || len(public) != ed25519.PublicKeySize || boundTarget != q.Hash || e != nil || json.Unmarshal(raw, &signed) != nil || !ed25519.Verify(public, signed.Body, signed.Signature) {
		return g, false
	}
	if json.Unmarshal(signed.Body, &g) != nil || g.Role != "chatgpt" || g.Target != q.Hash || g.Shell != q.Previous || g.ID != q.ID || g.Directory != q.Path || g.Seconds < 1 || g.Seconds > 600 || len(g.Inputs) > 64 {
		return g, false
	}
	now := time.Now().Unix()
	if g.Expires < now+int64(g.Seconds) || g.Expires > now+900 {
		return g, false
	}
	if g.Directory != "" {
		if !valid(g.Directory) {
			return g, false
		}
		if !verifiedDirectory(r, g.Directory) {
			return g, false
		}
	}
	if r.Remove(name) != nil {
		return g, false
	}
	return g, true
}
func session(r *os.Root, q Request, d *json.Decoder) {
	enc := json.NewEncoder(os.Stdout)
	g, ok := grant(r, q)
	if !ok {
		enc.Encode(Result{"error": "approval_required"})
		return
	}
	if g.Directory != "" && os.Chdir(g.Directory) != nil {
		enc.Encode(Result{"error": "directory"})
		return
	}
	tty, stop, pid, err := launch(g.Shell)
	if err != nil {
		enc.Encode(Result{"error": "pty_unavailable"})
		return
	}
	var once sync.Once
	closeSession := func() { once.Do(stop) }
	defer closeSession()
	time.AfterFunc(time.Duration(g.Seconds)*time.Second, func() { closeSession(); os.Exit(0) })
	var b Ring
	go io.Copy(&b, tty)
	if enc.Encode(Result{"pid": pid, "merged": true, "seconds": g.Seconds}) != nil {
		return
	}
	index := 0
	for {
		var p Packet
		if d.Decode(&p) != nil {
			return
		}
		switch p.Op {
		case "send":
			if index >= len(g.Inputs) || fmt.Sprintf("%x", sha256.Sum256([]byte(p.Input))) != g.Inputs[index] {
				enc.Encode(Result{"error": "input_not_approved"})
				continue
			}
			index++
			text := p.Input
			if runtime.GOOS == "windows" {
				text = strings.ReplaceAll(text, "\n", "\r")
			}
			if _, err := io.WriteString(tty, text); err != nil {
				return
			}
			time.Sleep(150 * time.Millisecond)
		case "read":
		case "stop":
			closeSession()
			enc.Encode(Result{"status": "closed"})
			return
		default:
			return
		}
		if enc.Encode(b.read()) != nil {
			return
		}
	}
}
