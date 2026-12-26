//go:build darwin || linux

package main

import "testing"

func TestInventoryPS(t *testing.T) {
	for input, want := range map[string]float64{"67:02.87": 4022.87, "01:02:03": 3723, "2-00:00:04": 172804} {
		value, ok := processCPU(input)
		if !ok || value != want {
			t.Fatal(input, value)
		}
	}
	for _, input := range []string{"NaN", "1:NaN", "1:99", "-1:00", "1:02.333", "12:00:00:01", "infinity"} {
		if _, ok := processCPU(input); ok {
			t.Fatal(input)
		}
	}
	line := " 702 1  501 Sat Jan  3 12:00:00 2026 01:00.23 2345 Ss+"
	item, ok := parseProcess(line)
	if !ok || item.RSS != 2345*1024 || item.User != "uid:501" || item.PID != 702 || item.Status != "S" || item.StartedAt.UTC().Hour() != 12 {
		t.Fatal("valid row")
	}
	for _, bad := range []string{"", line + " private", "12 3 999 Wed Jan  1 10:00:00 2025 0:00.00 -1 S", "12 3 not-a-uid Wed Jan  1 10:00:00 2025 0:00.00 99 R"} {
		if _, ok := parseProcess(bad); ok {
			t.Fatal("unexpected row")
		}
	}
}

func TestInventoryReservedUser(t *testing.T) {
	row, ok := parseProcess("4200 1 -2 Sat Jan 3 12:00:00 2026 01:00.23 2345 S")
	if !ok || row.User != "uid:4294967294" {
		t.Fatal("reserved UID")
	}
}
