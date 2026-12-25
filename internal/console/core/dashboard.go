package core

import (
	"context"
	"time"
)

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
	// Counts are the open findings and those under an exception.
	Counts []FindingCount `json:"counts"`
	// ExposedMachines is on how many machines something is exposed, not
	// counting what is exposed by version alone.
	ExposedMachines int `json:"exposed_machines"`
	// Fixes are the most urgent updates, Overdue the number of findings whose
	// target date has passed.
	Fixes    []FixGroup     `json:"fixes"`
	Overdue  int            `json:"overdue"`
	Machines MachineHealth  `json:"machines"`
	Issues   []MachineIssue `json:"issues"`
	Access   AccessOverview `json:"access"`
	Content  ContentStatus  `json:"content"`
	Running  []Scan         `json:"running"`
	// Filters are the saved filters that the user put on the dashboard, with
	// their numbers.
	Filters []FilterCount `json:"filters"`
	// Clean is true only when every enabled machine has a good last scan, the
	// content is not stale and nothing is open. A page may show a green state
	// only then.
	Clean bool `json:"clean"`
}

// FreshDays is how old a good scan can be for a machine to count as checked in
// a trend, unless the caller says otherwise. A weekly schedule with one day
// of delay is inside.
const FreshDays = 8

// Dashboard computes the overview and the trends. It needs viewer.
// internal/console/core implements it.
//
//console:service
type Dashboard interface {
	Overview(ctx context.Context, p Principal) (Overview, error)
	// Trend is a line of findings together with the machines that were
	// checked, from finding_spans (decision C8). At most 400 days.
	Trend(ctx context.Context, p Principal, f SpanFilter, from, to Day) ([]TrendPoint, error)
	// Search finds a machine, a detection or a package by a part of its name,
	// for the box in the header.
	Search(ctx context.Context, p Principal, text string) (SearchResult, error)
}

// MaxTrendDays is the longest trend.
const MaxTrendDays = 400

// SearchResult is what the search box finds, the best matches first, at most
// MaxSearchHits of each kind.
type SearchResult struct {
	Machines   []MachineRef   `json:"machines"`
	Detections []DetectionHit `json:"detections"`
	Packages   []PackageHit   `json:"packages"`
	// More is true when a kind had more matches than fit.
	More bool `json:"more"`
}

// MaxSearchHits is the most matches of one kind.
const MaxSearchHits = 10

// DetectionHit is a detection that has or had a finding.
type DetectionHit struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Open  int    `json:"open"`
}

// PackageHit is a package with open findings.
type PackageHit struct {
	Name string `json:"name"`
	Open int    `json:"open"`
}

// SearchReader is the query behind Search.
type SearchReader interface {
	Search(ctx context.Context, text string) (SearchResult, error)
}
