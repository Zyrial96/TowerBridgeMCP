package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Process permits authorize one exact argument vector. No command-string parser
// and no environment from sshd (including any agent sockets) are inherited.
type processSpec struct {
	Argv []string          `json:"argv"`
	Env  map[string]string `json:"env"`
}

func processDigest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func processCommand(r *os.Root, q Request) (*exec.Cmd, bool) {
	if q.Previous != "process" || !verifiedDirectory(r, q.Path) || len(q.Data) > 32768 || !utf8.Valid(q.Data) {
		return nil, false
	}
	var cfg processSpec
	dec := json.NewDecoder(bytes.NewReader(q.Data))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(&struct{}{}) != io.EOF || len(cfg.Argv) == 0 || len(cfg.Argv) > 128 {
		return nil, false
	}
	for _, a := range cfg.Argv {
		if strings.ContainsRune(a, 0) {
			return nil, false
		}
	}
	exe := cfg.Argv[0]
	if !filepath.IsAbs(exe) || filepath.Clean(exe) != exe || strings.HasPrefix(exe, `\\`) || strings.HasPrefix(exe, "//") {
		return nil, false
	}
	if runtime.GOOS == "windows" && (!strings.EqualFold(filepath.Ext(exe), ".exe") || strings.Contains(exe[2:], ":")) {
		return nil, false
	}
	st, e := r.Lstat(q.Path)
	if e != nil || !st.IsDir() || !plain(st) || !private(st) {
		return nil, false
	}
	wd, e := filepath.Abs(filepath.Join(r.Name(), q.Path))
	if e != nil {
		return nil, false
	}
	// Tower enters the restricted data root before dropping privileges.
	// Resolve the child from that directory without crossing its root-only parent.
	if r.Name() == "." && runtime.GOOS != "windows" {
		wd = q.Path
	}
	actual, e := os.Lstat(wd)
	if e != nil || !os.SameFile(st, actual) {
		return nil, false
	}
	cmd := exec.Command(exe, cfg.Argv[1:]...)
	cmd.Dir = wd
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + wd}
	if runtime.GOOS == "windows" {
		sys := os.Getenv("SystemRoot")
		if !filepath.IsAbs(sys) {
			return nil, false
		}
		cmd.Env = []string{"SystemRoot=" + sys, "PATH=" + filepath.Join(sys, "System32"), "USERPROFILE=" + wd}
	}
	for k, v := range cfg.Env {
		switch k {
		case "LANG", "LC_ALL", "LC_CTYPE", "TZ", "CI", "NO_COLOR", "PYTHONUNBUFFERED", "PYTHONUTF8":
		default:
			return nil, false
		}
		if len(v) > 128 || strings.ContainsAny(v, "\r\n\x00") {
			return nil, false
		}
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.WaitDelay = time.Second
	return cmd, true
}

type processRun struct {
	stdout, stderr Ring
	mu             sync.Mutex
	signal         func(bool) error
	done           chan struct{}
	code           int
}

func startProcess(cmd *exec.Cmd) (*processRun, error) {
	p := &processRun{done: make(chan struct{})}
	cmd.Stdout = &p.stdout
	cmd.Stderr = &p.stderr
	signal, observe, cleanup, err := launchProcessTree(cmd)
	if err != nil {
		return nil, err
	}
	p.signal = signal
	go func() {
		// Retain the process identity until all group operations have completed.
		observe()
		p.mu.Lock()
		p.signal = nil
		cleanup()
		p.mu.Unlock()
		cmd.Wait()
		p.code = cmd.ProcessState.ExitCode()
		close(p.done)
	}()
	return p, nil
}

func (p *processRun) stop(force bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.signal == nil {
		return nil
	}
	return p.signal(force)
}

func (p *processRun) snapshot() Result {
	result := Result{"status": "running", "exit_code": nil}
	select {
	case <-p.done:
		result["status"] = "exited"
		result["exit_code"] = p.code
	default:
	}
	out, err := p.stdout.read(), p.stderr.read()
	result["stdout"], result["stderr"] = out["data"], err["data"]
	result["truncated"] = out["truncated"].(bool) || err["truncated"].(bool)
	return result
}

func process(r *os.Root, q Request, d *json.Decoder) {
	processPrivateDefaults()
	serveProcess(r, q, d, json.NewEncoder(os.Stdout))
}

func serveProcess(r *os.Root, q Request, d *json.Decoder, enc *json.Encoder) {
	cmd, ok := processCommand(r, q)
	if !ok {
		enc.Encode(Result{"error": "invalid_process"})
		return
	}
	g, ok := grant(r, q)
	if !ok || len(g.Inputs) < 1 || len(g.Inputs) > 2 || g.Inputs[0] != processDigest(q.Data) {
		enc.Encode(Result{"error": "approval_required"})
		return
	}
	force := len(g.Inputs) == 2 && g.Inputs[1] == processDigest([]byte("force"))
	p, err := startProcess(cmd)
	if err != nil {
		enc.Encode(Result{"error": "start_failed"})
		return
	}
	ttl := time.Duration(g.Seconds) * time.Second
	// The permitted lifetime is an upper bound, including on transport failure.
	expired := make(chan struct{})
	timer := time.AfterFunc(ttl, func() { p.stop(true); close(expired) })
	defer func() {
		// EOF grants no additional control. Request a graceful stop and only
		// apply the mandatory job lifetime cap if graceful shutdown fails.
		p.stop(false)
		select {
		case <-p.done:
			timer.Stop()
		case <-expired:
			select {
			case <-p.done:
			case <-time.After(2 * time.Second):
			}
		}
	}()
	if enc.Encode(Result{"pid": cmd.Process.Pid, "seconds": g.Seconds}) != nil {
		return
	}
	packets := make(chan string)
	cancel := make(chan struct{})
	defer close(cancel)
	go func() {
		defer close(packets)
		for {
			var v struct{ Op string }
			if d.Decode(&v) != nil {
				return
			}
			select {
			case packets <- v.Op:
			case <-cancel:
				return
			}
		}
	}()
	for {
		select {
		case <-expired:
			return
		case op, ok := <-packets:
			if !ok {
				return
			}
			switch op {
			case "stop", "force":
				if op == "force" && !force {
					if enc.Encode(Result{"error": "force_not_approved"}) != nil {
						return
					}
					continue
				}
				if p.stop(op == "force") != nil {
					if enc.Encode(Result{"error": "signal_failed"}) != nil {
						return
					}
					continue
				}
				select {
				case <-p.done:
				case <-time.After(250 * time.Millisecond):
				}
			case "read":
			default:
				if enc.Encode(Result{"error": "invalid_operation"}) != nil {
					return
				}
				continue
			}
			status := p.snapshot()
			if enc.Encode(status) != nil || status["status"] == "exited" {
				return
			}
		}
	}
}
