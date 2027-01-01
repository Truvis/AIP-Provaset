package core

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// MachineIssue is a machine without a current answer, and why.
type MachineIssue struct {
	Machine MachineRef `json:"machine"`
	// Reason is the error text of the last scan. It comes from outside, and a
	// page shows it small and below the words for Trouble.
	Reason  string  `json:"reason"`
	Trouble Trouble `json:"trouble"`
	// Port is where the connection was tried, 0 for one that is not SSH.
	Port int `json:"port,omitempty"`
	// Step is where "Add a machine" goes on, for one that is not set up.
	Step  SetupStep `json:"step"`
	Owner string    `json:"owner,omitempty"`
	OS    string    `json:"os,omitempty"`
	// Since is when the trouble began, or when the machine was added.
	Since time.Time `json:"since,omitzero"`
	// LastGoodScanAt is zero when there never was one.
	LastGoodScanAt time.Time `json:"last_good_scan_at,omitzero"`
}

// Overview answers the three questions of the dashboard, in this order: what
// is exposed and needs work, which machines were not checked and why, how old
// the content is.
type Overview struct {
	// Counts are the open findings and those under an exception.
	Counts []FindingCount `json:"counts"`
	// ExposedMachines is the number of machines with an open exposed finding,
	// without those that are exposed by version alone.
	ExposedMachines int `json:"exposed_machines"`
	// Fixes are the most urgent updates, Overdue the number of findings whose
	// target date has passed. Updates is how many updates there are in all,
	// UpdatesByVersion how many of them close findings by version, and
	// VersionsWithUpdate how many such findings they close. The others have no
	// update.
	Fixes              []FixGroup    `json:"fixes"`
	Updates            int           `json:"updates"`
	UpdatesByVersion   int           `json:"updates_by_version"`
	VersionsWithUpdate int           `json:"versions_with_update"`
	Overdue            int           `json:"overdue"`
	Machines           MachineHealth `json:"machines"`
	// Issues are the enabled machines without a current answer when there are
	// at most MaxIssues of them, else it is empty. IssueGroups has all of them
	// by cause.
	Issues      []MachineIssue `json:"issues"`
	IssueGroups []IssueGroup   `json:"issue_groups"`
	// ReadLess are the first machines by name that were read less well than
	// before, at most MaxIssues. Machines.ReadLess is their number.
	ReadLess []MachineRef   `json:"read_less"`
	Access   AccessOverview `json:"access"`
	Content  ContentStatus  `json:"content"`
	Running  []Scan         `json:"running"`
	// Filters are the standard filters and the saved ones that the user put
	// on the dashboard, with their numbers.
	Filters []FilterCount `json:"filters"`
	// Clean is true only when every enabled machine has a good last scan, the
	// content is not stale and nothing is open. A page may show a green state
	// only then.
	Clean bool `json:"clean"`
}

// FreshDays is how old a good scan can be for a machine to count as checked,
// on every page, in every report and in a trend. A weekly schedule with one
// day of delay is inside.
const FreshDays = 8

// Outdated reports whether a good scan is too old to say anything about now. One whose
// time is still to come was made while the clock of the server ran ahead, or the clock is
// slow now. Nobody knows then how old it is.
func Outdated(lastGood, now time.Time) bool {
	return !lastGood.IsZero() && (now.Sub(lastGood) > FreshDays*24*time.Hour || InFuture(lastGood, now))
}

// Dashboard computes the overview and the trends. It needs viewer.
// internal/console/core implements it.
//
//console:service
type Dashboard interface {
	Overview(ctx context.Context, p Principal) (Overview, error)
	// State is the line at the top of every page.
	State(ctx context.Context, p Principal) (DataState, error)
	// Estate has one mark for every enabled machine, by name.
	Estate(ctx context.Context, p Principal) ([]MachineMark, error)
	// Movement explains the difference of the exposed findings between the
	// ends of two days, at most MaxTrendDays apart.
	Movement(ctx context.Context, p Principal, from, to Day) (Movement, error)
	// Trend is a line of findings together with the machines that were
	// checked, from finding_spans (decision C8). At most 400 days.
	Trend(ctx context.Context, p Principal, f SpanFilter, from, to Day) ([]TrendPoint, error)
	// Search finds a machine, a detection or a package by a part of its name,
	// for the box in the header.
	Search(ctx context.Context, p Principal, text string) (SearchResult, error)
	// About is the page about the console itself: its version, the disk under
	// its database and the last backup. It needs operator.
	About(ctx context.Context, p Principal) (ConsoleAbout, error)
}

// ConsoleAbout says how the console itself is doing. It names no path.
type ConsoleAbout struct {
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at,omitzero"`
	// Database is the size of the database with its journal, in bytes.
	Database int64 `json:"database_bytes"`
	// DiskKnown is false when the system does not say how full the disk is. Free
	// is what the console can still use.
	DiskKnown bool  `json:"disk_known"`
	DiskFree  int64 `json:"disk_free_bytes"`
	DiskSize  int64 `json:"disk_size_bytes"`
	// Low is true when less is free than a second copy of the database needs,
	// or less than a gigabyte: a backup or an upgrade can fail then.
	Low bool `json:"disk_low"`
	// BackupAt is the last backup that "provaset console backup" has made, zero
	// without any. A copy that somebody made in another way is not known here.
	BackupAt   time.Time `json:"backup_at,omitzero"`
	BackupSize int64     `json:"backup_bytes,omitempty"`
	// Data says how large each kind of data was when the console last looked, which it
	// does every few hours. Nil before the first time.
	Data *DataSizes `json:"data,omitempty"`
}

// DataKind is a part of the database for people.
type DataKind string

const (
	DataFindings DataKind = "findings" // with their history, exceptions, tasks and comments
	DataMachines DataKind = "machines" // with their packages and keys
	DataScans    DataKind = "scans"    // the results, machine by machine
	DataLogs     DataKind = "logs"
	DataFacts    DataKind = "facts" // what was read from machines
	DataReports  DataKind = "reports"
	DataAudit    DataKind = "audit"
	DataRest     DataKind = "rest" // users, settings, versions of the content
)

// DataKinds returns every kind.
func DataKinds() []DataKind {
	return []DataKind{DataFindings, DataMachines, DataScans, DataLogs, DataFacts, DataReports, DataAudit, DataRest}
}

// DataSizes are the bytes of the kinds at one moment. They have no room that is free
// inside of the database, so their sum is less than its file.
type DataSizes struct {
	At    time.Time          `json:"at"`
	Bytes map[DataKind]int64 `json:"bytes"`
}

const sizesKey = "console.data_sizes"

// MeasureData looks how large each kind of data is and remembers it. It reads the whole
// database once, so no page does it.
func MeasureData(ctx context.Context, store Store, now time.Time) error {
	out := DataSizes{At: now}
	if err := store.View(ctx, func(r Reader) (err error) { out.Bytes, err = r.DataBytes(ctx); return err }); err != nil {
		return err
	}
	value, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return store.Update(ctx, func(tx Tx) error {
		return tx.SetSetting(ctx, Setting{Key: sizesKey, Value: value, UpdatedAt: now, UpdatedBy: System("retention").Actor()})
	})
}

// dataSizes is what MeasureData found last, nil before the first time.
func dataSizes(ctx context.Context, r SettingReader) (*DataSizes, error) {
	s, err := r.Setting(ctx, sizesKey)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out DataSizes
	return &out, json.Unmarshal(s.Value, &out)
}

// MinDiskFree is how much should always be free.
const MinDiskFree = 1 << 30

// MaxTrendDays is the longest trend.
const MaxTrendDays = 400

// SearchResult is what the search box finds, the best matches first, at most
// MaxSearchHits of each kind.
type SearchResult struct {
	Machines   []MachineRef   `json:"machines"`
	Detections []DetectionHit `json:"detections"`
	Packages   []PackageHit   `json:"packages"`
	// Programs are installed packages, Ports what listens when the text is the number of a
	// port: "443", "port 443", "443/tcp".
	Programs []ProgramHit `json:"programs"`
	Ports    []PortHit    `json:"ports"`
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

// ProgramHit is a package that some machines have, as their last good scans read it.
type ProgramHit struct {
	Name     string `json:"name"`
	Machines int    `json:"machines"`
	// First is one of them.
	First MachineRef `json:"first"`
}

// PortHit is a port on which a program listens on some machines.
type PortHit struct {
	Port     int        `json:"port"`
	Proto    string     `json:"proto"`
	Program  string     `json:"program,omitempty"`
	Machines int        `json:"machines"`
	First    MachineRef `json:"first"`
}

// PortOf reads the number of a port that somebody looks for.
func PortOf(text string) (port int, proto string) {
	text = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.ToLower(text), "port ")))
	number, proto, _ := strings.Cut(strings.ReplaceAll(text, " ", "/"), "/")
	n, err := strconv.Atoi(number)
	if err != nil || n < 1 || n > 65535 || proto != "" && proto != "tcp" && proto != "udp" {
		return 0, ""
	}
	return n, proto
}

// SearchReader is the query behind Search.
type SearchReader interface {
	Search(ctx context.Context, text string) (SearchResult, error)
}
