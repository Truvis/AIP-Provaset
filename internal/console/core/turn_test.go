package core

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// turnsOf returns the names of the machines in the order of the queue.
func turnsOf(scanID string, machines []Machine) []string {
	targets := make([]ScanTarget, len(machines))
	setTurns(scanID, machines, nil, targets)
	out := make([]string, len(machines))
	for i, t := range targets {
		out[t.Turn] = machines[i].Name
	}
	return out
}

// TestTurns: never tried first, then the longest ago by day, then by chance
// that can be repeated.
func TestTurns(t *testing.T) {
	at := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	var machines []Machine
	add := func(name string, last time.Time) {
		machines = append(machines, Machine{ID: "id-of-" + name, Name: name, LastScanAt: last})
	}
	add("today-1", at)
	add("today-2", at.Add(-59*time.Minute)) // the same day, so the hour says nothing
	add("yesterday", at.Add(-2*time.Hour))
	add("never", time.Time{})
	add("in summer", at.AddDate(0, -5, 0))
	first := turnsOf("scan-1", machines)
	if !slices.Equal(first[:3], []string{"never", "in summer", "yesterday"}) {
		t.Errorf("the order is %v", first)
	}
	if again := turnsOf("scan-1", machines); !slices.Equal(again, first) {
		t.Errorf("the same scan has two orders: %v and %v", first, again)
	}
	// Both of one day come first in some scans.
	seen := map[string]bool{}
	for i := range 40 {
		seen[turnsOf(fmt.Sprint("scan-", i), machines)[3]] = true
	}
	if !seen["today-1"] || !seen["today-2"] {
		t.Errorf("of one day only %v ever comes first", seen)
	}
}

// TestNeighboursAreNotTogether: web-01 to web-04 are often four machines on
// one host. They are not the first four of a scan because of their names.
func TestNeighboursAreNotTogether(t *testing.T) {
	var machines []Machine
	for i := range 20 {
		name := fmt.Sprintf("web-%02d", i+1)
		machines = append(machines, Machine{ID: "id-of-" + name, Name: name})
	}
	const scans = 50
	together, pairs := 0, 0
	for i := range scans {
		four := turnsOf(fmt.Sprint("scan-", i), machines)[:4]
		slices.Sort(four)
		var first, last int
		fmt.Sscanf(four[0], "web-%d", &first)
		fmt.Sscanf(four[3], "web-%d", &last)
		if last-first == 3 {
			together++
		}
		if four[0] == "web-01" && four[1] == "web-02" {
			pairs++
		}
	}
	if together*20 >= scans {
		t.Errorf("in %d of %d scans the first four are neighbours by name", together, scans)
	}
	if pairs == scans {
		t.Error("the order is that of the names")
	}
}
