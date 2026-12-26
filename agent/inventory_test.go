package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestInventoryPages(t *testing.T) {
	now := time.Unix(10000, 0).UTC()
	rows := make([]processEntry, inventoryRows+1)
	for i := range rows {
		rows[i] = processEntry{PID: uint32(len(rows) - i), CPUSeconds: 3, StartedAt: now.Add(-15 * time.Second)}
	}
	first, next := processPage(rows, 0, now)
	if len(first) != inventoryRows || next == nil || *next != inventoryRows || first[0].PID != 1 || *first[0].CPULifetime != 20 {
		t.Fatal("first page")
	}
	second, next := processPage(rows, *next, now)
	if len(second) != 1 || next != nil || second[0].PID != inventoryRows+1 {
		t.Fatal("last page")
	}
	last, next := processPage(rows, len(rows), now)
	if len(last) != 0 || next != nil {
		t.Fatal("end")
	}
	for _, offset := range []int64{-1, inventoryMax, 1 << 50} {
		if inventory(Request{Offset: offset})["error"] != "offset" {
			t.Fatal(offset)
		}
	}
}

func TestInventoryCurrent(t *testing.T) {
	t.Setenv("UNRELATED_TEST_DATA", "sentinel-environment-data")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	rows, _, err := processSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range rows {
		if p.PID != uint32(os.Getpid()) {
			continue
		}
		if p.User == "" {
			p.User = processOwner(&p)
		}
		if p.PPID != uint32(os.Getppid()) || p.User == "" || p.Status == "" || p.StartedAt.IsZero() || p.RSS == 0 || p.Elapsed < 0 || p.CPUSeconds < 0 {
			t.Fatal("incomplete self metadata")
		}
		found = true
	}
	if !found {
		t.Fatal("test process absent")
	}
	result := inventory(Request{})
	if result["error"] != nil {
		t.Fatal(result["error"])
	}
	page := result["items"].([]processEntry)
	if len(page) == 0 || len(page) > inventoryRows {
		t.Fatal("bounded rows")
	}
	body, err := json.Marshal(result)
	if err != nil || len(body) > 32768 || strings.Contains(string(body), "sentinel-environment-data") || strings.Contains(string(body), os.Args[0]) {
		t.Fatal("invalid inventory output")
	}
}

func TestInventoryInvalidDuration(t *testing.T) {
	now := time.Now()
	rows, _ := processPage([]processEntry{{StartedAt: now.Add(time.Hour)}}, 0, now)
	if rows[0].Elapsed != 0 || rows[0].CPULifetime != nil {
		t.Fatal("clock skew")
	}
}

func TestInventoryCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if inventoryPage(ctx, 0)["error"] != "timeout" {
		t.Fatal("cancellation")
	}
}
