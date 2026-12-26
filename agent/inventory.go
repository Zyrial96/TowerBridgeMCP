package main

import (
	"context"
	"math"
	"sort"
	"time"
)

const inventoryRows = 40
const inventoryMax = 16384

// Only numerical identifiers and OS state are exported. Executable names,
// paths, arguments, windows, environment variables and thread names are omitted.
type processEntry struct {
	PID         uint32    `json:"pid"`
	PPID        uint32    `json:"ppid"`
	StartedAt   time.Time `json:"started_at"`
	User        string    `json:"user"`
	CPUSeconds  float64   `json:"cpu_seconds"`
	CPULifetime *float64  `json:"cpu_pct_lifetime"`
	RSS         uint64    `json:"rss_bytes"`
	Elapsed     int64     `json:"elapsed_seconds"`
	Status      string    `json:"status"`
}

func inventory(q Request) Result {
	if q.Offset < 0 || q.Offset >= inventoryMax {
		return Result{"error": "offset"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	// Native process-table calls may not accept a cancellation signal. The
	// agent serves one request, so returning ends even a blocked native query.
	done := make(chan Result, 1)
	go func() { done <- inventoryPage(ctx, int(q.Offset)) }()
	select {
	case <-ctx.Done():
		return Result{"error": "timeout"}
	case result := <-done:
		return result
	}
}

func inventoryPage(ctx context.Context, offset int) Result {
	if ctx.Err() != nil {
		return Result{"error": "timeout"}
	}
	rows, partial, err := processSnapshot(ctx)
	if ctx.Err() != nil {
		return Result{"error": "timeout"}
	}
	if err != nil || len(rows) == 0 {
		return Result{"error": "inventory_unavailable"}
	}
	sample := time.Now().UTC()
	page, next := processPage(rows, offset, sample)
	for i := range page {
		if ctx.Err() != nil {
			return Result{"error": "timeout"}
		}
		if page[i].User == "" {
			page[i].User = processOwner(&page[i])
		}
		if page[i].User == "" {
			page[i].User = "unknown"
			partial = true
		}
	}
	return Result{"items": page, "next_offset": next, "sampled_at": sample, "partial": partial, "truncated": next != nil || len(rows) == inventoryMax && partial}
}

// Pages are independent snapshots. Never use a listed PID as authorization
// to terminate a process or to infer that a child is owned by a given user.
func processPage(rows []processEntry, offset int, now time.Time) ([]processEntry, *int) {
	sort.Slice(rows, func(i, j int) bool { return rows[i].PID < rows[j].PID })
	if offset >= len(rows) {
		return []processEntry{}, nil
	}
	end := min(offset+inventoryRows, len(rows))
	page := rows[offset:end]
	for i := range page {
		row := &page[i]
		row.Elapsed = max(now.Unix()-row.StartedAt.Unix(), int64(0))
		if row.Elapsed > 0 {
			percent := math.Round(row.CPUSeconds*10000/float64(row.Elapsed)) / 100
			row.CPULifetime = &percent
		}
	}
	if end < len(rows) {
		return page, &end
	}
	return page, nil
}
