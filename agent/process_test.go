package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Re-exec only this test in an isolated child to prove argv, env, cwd, exit,
// and independent stdout/stderr without depending on an installed shell.
func TestProcessFixture(t *testing.T) {
	if os.Getenv("CI") != "towerbridge-process-fixture" {
		return
	}
	cwd, _ := os.Getwd()
	if os.Getenv("TB_TEST_SECRET") != "" || filepath.Base(cwd) != "Test ü" || os.Args[len(os.Args)-1] != "a b *" {
		os.Exit(3)
	}
	fmt.Fprint(os.Stdout, "Ausgabe")
	fmt.Fprint(os.Stderr, "Fehler")
	os.Exit(7)
}

func processRequest(t *testing.T) (*os.Root, Request) {
	t.Helper()
	r, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r.Close() })
	if e = r.Mkdir("Test ü", 0700); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(processSpec{Argv: []string{exe, "-test.run=^TestProcessFixture$", "--", "a b *"}, Env: map[string]string{"CI": "towerbridge-process-fixture"}})
	return r, Request{Op: "process", Path: "Test ü", Hash: "mac", Previous: "process", ID: strings.Repeat("a", 32), Data: data}
}

func processPermit(t *testing.T, r *os.Root, q Request, allow bool) {
	t.Helper()
	inputs := []string{processDigest(q.Data)}
	if allow {
		inputs = append(inputs, processDigest([]byte("force")))
	}
	g := Grant{Target: q.Hash, Role: "chatgpt", Shell: "process", ID: q.ID, Directory: q.Path, Seconds: 5, Expires: time.Now().Unix() + 60, Inputs: inputs}
	if err := WriteTestGrant(r, g); err != nil {
		t.Fatal(err)
	}
}

func TestProcessExit(t *testing.T) {
	t.Setenv("TB_TEST_SECRET", "synthetic")
	r, q := processRequest(t)
	cmd, ok := processCommand(r, q)
	if !ok {
		t.Fatal("command")
	}
	p, e := startProcess(cmd)
	if e != nil {
		t.Fatal(e)
	}
	defer p.stop(true)
	select {
	case <-p.done:
	case <-time.After(4 * time.Second):
		t.Fatal("timeout")
	}
	result := p.snapshot()
	if result["exit_code"] != 7 || result["stdout"] != base64.StdEncoding.EncodeToString([]byte("Ausgabe")) || result["stderr"] != base64.StdEncoding.EncodeToString([]byte("Fehler")) {
		t.Fatalf("unexpected result %+v", result)
	}
}

func TestProcessScope(t *testing.T) {
	r, q := processRequest(t)
	for _, input := range []string{`{"argv":["echo"]}`, `{"argv":["/bin/echo"],"env":{"PATH":"/tmp"}}`, `{"argv":["/bin/echo"],"other":"bad"}`, `{"argv":[]}`, `{"argv":["/bin/echo"]}{}`} {
		bad := q
		bad.Data = []byte(input)
		if _, ok := processCommand(r, bad); ok {
			t.Fatal(input)
		}
	}
	for _, path := range []string{"", "..", "nested/sub", "."} {
		bad := q
		bad.Path = path
		if _, ok := processCommand(r, bad); ok {
			t.Fatal(path)
		}
	}
	processPermit(t, r, q, false)
	bad := q
	bad.Data = append([]byte(" "), q.Data...)
	for _, req := range []Request{bad, q} {
		var out bytes.Buffer
		serveProcess(r, req, json.NewDecoder(strings.NewReader("")), json.NewEncoder(&out))
		if !strings.Contains(out.String(), "approval_required") {
			t.Fatal("mismatched or reused grant")
		}
	}
}

func TestProcessProtocol(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fixture")
	}
	for _, force := range []bool{false, true} {
		r, q := processRequest(t)
		q.Data = []byte(`{"argv":["/bin/sleep","30"]}`)
		processPermit(t, r, q, force)
		packets := `{"op":"force"}{"op":"stop"}`
		var out bytes.Buffer
		serveProcess(r, q, json.NewDecoder(strings.NewReader(packets)), json.NewEncoder(&out))
		d := json.NewDecoder(&out)
		var start, denied, exit Result
		if d.Decode(&start) != nil || start["pid"] == nil {
			t.Fatalf("missing pid %v", start)
		}
		if !force && (d.Decode(&denied) != nil || denied["error"] != "force_not_approved") {
			t.Fatal("force unexpectedly allowed")
		}
		if d.Decode(&exit) != nil || exit["status"] != "exited" {
			t.Fatalf("stop %s", out.String())
		}
	}
}

func TestProcessProtocolEOF(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fixture")
	}
	r, q := processRequest(t)
	q.Data = []byte(`{"argv":["/bin/sleep","30"]}`)
	processPermit(t, r, q, false)
	start := time.Now()
	serveProcess(r, q, json.NewDecoder(strings.NewReader("")), json.NewEncoder(io.Discard))
	if time.Since(start) > time.Second {
		t.Fatal("EOF cleanup timeout")
	}
}

func TestProcessTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fixture")
	}
	r, q := processRequest(t)
	// The descendant would create a file after its parent exits unless the
	// process group is reaped. Both commands are restricted to our own fixture.
	q.Data = []byte(`{"argv":["/bin/sh","-c","(sleep 0.3; echo unexpected > escaped) & echo child-started; exit 0"]}`)
	cmd, ok := processCommand(r, q)
	if !ok {
		t.Fatal("command")
	}
	p, e := startProcess(cmd)
	if e != nil {
		t.Fatal(e)
	}
	defer p.stop(true)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Fatal("tree timeout")
	}
	if p.snapshot()["exit_code"] != 0 {
		t.Fatal("parent exit")
	}
	time.Sleep(400 * time.Millisecond)
	if _, e = r.Lstat("Test ü/escaped"); !os.IsNotExist(e) {
		t.Fatal("descendant escaped")
	}
}

func TestProcessLifetime(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fixture")
	}
	r, q := processRequest(t)
	q.Data = []byte(`{"argv":["/bin/sleep","30"]}`)
	if e := WriteTestGrant(r, Grant{Role: "chatgpt", Target: q.Hash, Shell: q.Previous, Directory: q.Path, ID: q.ID, Inputs: []string{processDigest(q.Data)}, Seconds: 1, Expires: time.Now().Unix() + 60}); e != nil {
		t.Fatal(e)
	}
	in, w := io.Pipe()
	defer w.Close()
	var out bytes.Buffer
	start := time.Now()
	serveProcess(r, q, json.NewDecoder(in), json.NewEncoder(&out))
	elapsed := time.Since(start)
	if !strings.Contains(out.String(), `"pid"`) || elapsed < 900*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("bad lifetime %s %s", elapsed, out.String())
	}
}

func TestProcessOutputLimit(t *testing.T) {
	var p processRun
	p.stdout.Write(bytes.Repeat([]byte("X"), 70000))
	p.stderr.Write([]byte("Y"))
	res := p.snapshot()
	if res["status"] != "running" || res["truncated"] != true || res["exit_code"] != nil || res["stderr"] != "WQ==" {
		t.Fatal("streams")
	}
	data, e := base64.StdEncoding.DecodeString(res["stdout"].(string))
	if e != nil || len(data) != 32768 {
		t.Fatal("size")
	}
}
