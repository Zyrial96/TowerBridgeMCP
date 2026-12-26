//go:build darwin || linux

package main

import (
	"bufio"
	"context"
	"io"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// No account lookups or inherited environment. Never request command fields.
func processSnapshot(ctx context.Context) ([]processEntry, bool, error) {
	path := "/usr/bin/ps"
	if runtime.GOOS == "darwin" {
		path = "/bin/ps"
	}
	cmd := exec.CommandContext(ctx, path, "-A", "-o", "pid=,ppid=,uid=,lstart=,time=,rss=,stat=")
	cmd.Env = []string{"LC_ALL=C", "TZ=UTC0", "COLUMNS=256"}
	cmd.Dir = "/"
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, err
	}
	if err = cmd.Start(); err != nil {
		return nil, false, err
	}
	scanner := bufio.NewScanner(io.LimitReader(out, 4<<20))
	scanner.Buffer(make([]byte, 1024), 1024)
	rows := make([]processEntry, 0, 256)
	partial := false
	for scanner.Scan() {
		if len(rows) >= inventoryMax || ctx.Err() != nil {
			out.Close()
			cmd.Wait()
			return rows, true, nil
		}
		p, ok := parseProcess(scanner.Text())
		if !ok {
			partial = true
			continue
		}
		rows = append(rows, p)
	}
	out.Close()
	err = cmd.Wait()
	if scanner.Err() != nil {
		return nil, false, scanner.Err()
	}
	return rows, partial, err
}

func processOwner(*processEntry) string { return "" }

func parseProcess(line string) (processEntry, bool) {
	f := strings.Fields(line)
	if len(f) != 11 {
		return processEntry{}, false
	}
	pid, e1 := strconv.ParseUint(f[0], 10, 32)
	ppid, e2 := strconv.ParseUint(f[1], 10, 32)
	// Darwin can render a reserved uid_t as a signed 32-bit number.
	uid, e3 := strconv.ParseInt(f[2], 10, 64)
	started, e4 := time.Parse("Mon Jan 2 15:04:05 2006", strings.Join(f[3:8], " "))
	cpu, ok := processCPU(f[8])
	rss, e5 := strconv.ParseUint(f[9], 10, 54)
	if e1 != nil || e2 != nil || e3 != nil || uid < -(1<<31) || uid > 1<<32-1 || e4 != nil || e5 != nil || !ok || !strings.ContainsRune("RSDTtXZWIUAPJ", rune(f[10][0])) {
		return processEntry{}, false
	}
	return processEntry{PID: uint32(pid), PPID: uint32(ppid), User: "uid:" + strconv.FormatUint(uint64(uint32(uid)), 10), StartedAt: started, CPUSeconds: cpu, RSS: rss * 1024, Status: f[10][:1]}, true
}

func processCPU(value string) (float64, bool) {
	// macOS emits minutes:seconds.centiseconds. Linux emits [days-]hh:mm:ss.
	var seconds uint64
	if days, clock, ok := strings.Cut(value, "-"); ok {
		n, err := strconv.ParseUint(days, 10, 24)
		if err != nil {
			return 0, false
		}
		seconds = n * 86400
		value = clock
	}
	parts := strings.Split(value, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, false
	}
	if len(parts) == 3 {
		h, err := strconv.ParseUint(parts[0], 10, 32)
		if err != nil {
			return 0, false
		}
		seconds += h * 3600
		parts = parts[1:]
	}
	m, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return 0, false
	}
	last, decimals, hasDecimal := strings.Cut(parts[1], ".")
	s, err := strconv.ParseUint(last, 10, 8)
	if err != nil || s >= 60 {
		return 0, false
	}
	total := float64(seconds + m*60 + s)
	if hasDecimal {
		fraction, err := strconv.ParseUint(decimals, 10, 8)
		if err != nil || len(decimals) != 2 {
			return 0, false
		}
		total += float64(fraction) / 100
	}
	return total, true
}
