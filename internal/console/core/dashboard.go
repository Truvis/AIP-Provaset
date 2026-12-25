package core

import (
	"context"
	"time"

	"provaset/internal/model"
)

// DailyStat is the number of findings at the end of a day with one verdict
// and one priority.
type DailyStat struct {
	Day      Day           `json:"day"`
	Verdict  model.Verdict `json:"verdict"`
	Priority model.Level   `json:"priority"`
	Open     int           `json:"open"`
	Accepted int           `json:"accepted"`
	KEV      int           `json:"kev"`
}

// MachineIssue is a machine without a current answer, and why.
type MachineIssue struct {
	Machine MachineRef `json:"machine"`
	Reason  string     `json:"reason"`
	// LastGoodScanAt is zero when there never was one.
	LastGoodScanAt time.Time `json:"last_good_scan_at,omitzero"`
}

// Overview answers the three questions of the dashboard, in this order: what
// is exposed and needs work, which machines were not checked and why, how old
// the content is.
type Overview struct {
	// Counts are the open and accepted findings.
	Counts []FindingCount `json:"counts"`
	// Top are the most urgent open detections.
	Top      []DetectionGroup `json:"top"`
	Machines MachineHealth    `json:"machines"`
	Issues   []MachineIssue   `json:"issues"`
	Content  ContentStatus    `json:"content"`
	Trend    []DailyStat      `json:"trend"`
	Running  []Scan           `json:"running"`
	// Clean is true only when every enabled machine has a good last scan, the
	// content is not stale and nothing is open. A page may show a green state
	// only then.
	Clean bool `json:"clean"`
}

// Dashboard computes the overview. It needs viewer. internal/console/core
// implements it.
//
//console:service
type Dashboard interface {
	Overview(ctx context.Context, p Principal) (Overview, error)
}

// StatReader reads the trend.
type StatReader interface {
	// DailyStats returns the days from and to, both included, oldest first.
	DailyStats(ctx context.Context, from, to Day) ([]DailyStat, error)
}

// StatWriter writes the trend.
type StatWriter interface {
	// RecordDailyStats counts the findings as they are now and stores them
	// for the day, replacing what the day had. The engine calls it after each
	// scan.
	RecordDailyStats(ctx context.Context, day Day) error
}
