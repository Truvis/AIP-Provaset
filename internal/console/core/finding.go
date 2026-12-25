package core

import (
	"context"
	"io"
	"time"

	"provaset/internal/model"
)

// FindingState is the state of a finding (CONSOLE.md section 8).
type FindingState string

const (
	// FindingOpen needs work.
	FindingOpen FindingState = "open"
	// FindingAccepted is an open finding whose risk somebody accepted for a
	// time. It is never stored: a finding is accepted while its AcceptedUntil
	// is in the future, so it comes back at the right moment even when the
	// console was down.
	FindingAccepted FindingState = "accepted"
	// FindingResolved: a scan evaluated the detection and it no longer applies.
	FindingResolved FindingState = "resolved"
	// FindingRetired: the detection left the content. This is not a fix.
	FindingRetired FindingState = "retired"
)

// FindingStates returns every state in the order a page lists them.
func FindingStates() []FindingState {
	return []FindingState{FindingOpen, FindingAccepted, FindingResolved, FindingRetired}
}

// Resolution says why a finding was resolved.
type Resolution string

const (
	// ResolvedFixedVersion: the installed version is at or above the fixed one.
	ResolvedFixedVersion Resolution = "fixed_version"
	// ResolvedPackageGone: the package is no longer installed.
	ResolvedPackageGone Resolution = "package_gone"
	// ResolvedBelowIntroduced: the installed version is older than the flaw.
	ResolvedBelowIntroduced Resolution = "below_introduced"
	// ResolvedNotAffected: the vendor says this platform is not affected.
	ResolvedNotAffected Resolution = "vendor_not_affected"
	// ResolvedBanner: the server announces a version outside the affected
	// range. That is weaker than a look at the installed package.
	ResolvedBanner Resolution = "banner_changed"
	// ResolvedOther: not affected, and the result does not say why.
	ResolvedOther Resolution = "not_affected"
)

// Finding is the current answer of one detection on one machine. The pair is
// unique.
type Finding struct {
	ID          string     `json:"id"`
	Machine     MachineRef `json:"machine"`
	DetectionID string     `json:"detection_id"`
	Title       string     `json:"title"`
	// State is open, resolved or retired as stored. Status has "accepted" too.
	State FindingState `json:"-"`
	// Status is what pages, API and reports show: State, or "accepted" while
	// an accepted risk is in force. The store fills it for the moment of the
	// query.
	Status FindingState `json:"state"`
	// Verdict, Basis and the fields below are those of the last scan that
	// listed the detection. They stay when the finding is resolved.
	Verdict          model.Verdict `json:"verdict"`
	Basis            model.Basis   `json:"basis"`
	Severity         model.Level   `json:"severity"`
	Priority         model.Level   `json:"priority"`
	Tier             model.Tier    `json:"tier"`
	Reviewed         bool          `json:"reviewed"`
	KEV              bool          `json:"kev"`
	Package          string        `json:"package,omitempty"`
	InstalledVersion string        `json:"installed_version,omitempty"`
	FixedVersion     string        `json:"fixed_version,omitempty"`
	FirstSeenAt      time.Time     `json:"first_seen_at"`
	LastSeenAt       time.Time     `json:"last_seen_at"`
	// LastScanID is the last scan that evaluated the detection here.
	LastScanID string `json:"last_scan_id,omitempty"`
	// NotChecked is set when the last scan of the machine could not evaluate
	// the detection, with the reason. The finding is then older than the scan.
	NotChecked       bool   `json:"not_checked"`
	NotCheckedReason string `json:"not_checked_reason,omitempty"`
	// ResolvedAt and Resolution are set in state resolved. RetiredAt in state
	// retired.
	ResolvedAt time.Time  `json:"resolved_at,omitzero"`
	Resolution Resolution `json:"resolution,omitempty"`
	RetiredAt  time.Time  `json:"retired_at,omitzero"`
	// Reopened counts how often it came back.
	Reopened int `json:"reopened"`
	// AcceptedUntil is the end of an accepted risk. It can be in the past.
	AcceptedUntil time.Time `json:"accepted_until,omitzero"`
}

// Accepted reports whether an accepted risk is in force at now.
func (f Finding) Accepted(now time.Time) bool {
	return f.State == FindingOpen && f.AcceptedUntil.After(now)
}

// StatusAt is the state to show at now.
func (f Finding) StatusAt(now time.Time) FindingState {
	if f.Accepted(now) {
		return FindingAccepted
	}
	return f.State
}

// Urgency orders open findings: known exploited ones first unless the machine
// was found not to be exposed, then by verdict, then by priority. A higher
// number is more urgent. The store keeps the value in a column, so a list can
// be sorted without computing it.
func Urgency(v model.Verdict, priority model.Level, kev bool) int {
	verdicts := model.Verdicts()
	n := 0
	for i, x := range verdicts {
		if x == v {
			n = (len(verdicts) - i) * 10
		}
	}
	if n == 0 || !v.Listed() {
		return 0
	}
	n += max(priority.Rank(), 0)
	if kev && v != model.VerdictAffectedNotExposed {
		n += 100
	}
	return n
}

// EventKind is a kind of change in the history of a finding.
type EventKind string

const (
	EventOpened   EventKind = "opened"
	EventChanged  EventKind = "changed"
	EventResolved EventKind = "resolved"
	EventReopened EventKind = "reopened"
	EventRetired  EventKind = "retired"
	EventAccepted EventKind = "accepted"
	// EventAcceptanceEnded: an accepted risk is no longer in force. Reason
	// has an EndReason.
	EventAcceptanceEnded EventKind = "acceptance_ended"
)

// FindingSnapshot is what the history keeps of a finding before and after a
// change.
type FindingSnapshot struct {
	State            FindingState  `json:"state"`
	Verdict          model.Verdict `json:"verdict"`
	Priority         model.Level   `json:"priority"`
	KEV              bool          `json:"kev"`
	InstalledVersion string        `json:"installed_version,omitempty"`
	FixedVersion     string        `json:"fixed_version,omitempty"`
}

// Snapshot returns the parts of the finding that the history follows.
func (f Finding) Snapshot() FindingSnapshot {
	return FindingSnapshot{
		State: f.State, Verdict: f.Verdict, Priority: f.Priority, KEV: f.KEV,
		InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion,
	}
}

// FindingEvent is one change. Events are only ever added.
type FindingEvent struct {
	FindingID string    `json:"finding_id"`
	At        time.Time `json:"at"`
	Kind      EventKind `json:"kind"`
	// ScanID is the scan that caused the change. Empty when a person did.
	ScanID string `json:"scan_id,omitempty"`
	By     Actor  `json:"by,omitzero"`
	// Before is nil for the first event of a finding.
	Before *FindingSnapshot `json:"before,omitempty"`
	After  FindingSnapshot  `json:"after"`
	// Reason is a Resolution, an EndReason or the reason of an accepted risk.
	Reason string `json:"reason,omitempty"`
}

// FindingChangeRow is an event with the finding it belongs to, for the
// report of changes.
type FindingChangeRow struct {
	Event   FindingEvent `json:"event"`
	Finding Finding      `json:"finding"`
}

// FindingFilter selects findings. A zero field selects everything. Values of
// one field are alternatives, fields are combined.
type FindingFilter struct {
	// States holds open, accepted, resolved or retired. "open" does not
	// include accepted findings.
	States     []FindingState
	Verdicts   []model.Verdict
	Priorities []model.Level
	// Machines are ids. Tags select the machines that have one of them.
	Machines    []string
	Tags        []string
	DetectionID string
	KEV         *bool
	Reviewed    *bool
	NotChecked  *bool
	// Query matches a part of the detection id, the title, the package or the
	// machine name.
	Query string
	// SeenSince and OpenedSince select by last seen and first seen.
	SeenSince   time.Time
	OpenedSince time.Time
}

// FindingSort is the order of a finding list.
type FindingSort string

const (
	SortFindingUrgency   FindingSort = "urgency"
	SortFindingPriority  FindingSort = "priority"
	SortFindingFirstSeen FindingSort = "first_seen"
	SortFindingLastSeen  FindingSort = "last_seen"
	SortFindingDetection FindingSort = "detection"
	SortFindingMachine   FindingSort = "machine"
)

// FindingSorts returns every order.
func FindingSorts() []FindingSort {
	return []FindingSort{SortFindingUrgency, SortFindingPriority, SortFindingFirstSeen, SortFindingLastSeen, SortFindingDetection, SortFindingMachine}
}

// DetectionGroup is one detection with the findings a filter leaves of it.
type DetectionGroup struct {
	DetectionID string      `json:"detection_id"`
	Title       string      `json:"title"`
	KEV         bool        `json:"kev"`
	Priority    model.Level `json:"priority"`
	Machines    int         `json:"machines"`
	// Verdicts counts the findings by verdict.
	Verdicts   map[model.Verdict]int `json:"verdicts"`
	LastSeenAt time.Time             `json:"last_seen_at"`
}

// MachineGroup is one machine with the findings a filter leaves of it.
type MachineGroup struct {
	Machine  MachineRef            `json:"machine"`
	KEV      int                   `json:"kev"`
	Findings int                   `json:"findings"`
	Verdicts map[model.Verdict]int `json:"verdicts"`
	Priority model.Level           `json:"priority"`
}

// FindingCount is the number of findings with the same key values.
type FindingCount struct {
	Status   FindingState  `json:"state"`
	Verdict  model.Verdict `json:"verdict"`
	Priority model.Level   `json:"priority"`
	KEV      bool          `json:"kev"`
	Reviewed bool          `json:"reviewed"`
	N        int           `json:"n"`
}

// FindingDetail is everything the signature page shows.
type FindingDetail struct {
	Finding Finding `json:"finding"`
	// Result is the finding as the scanner reported it: matched row,
	// evidence, missing facts, notes and references.
	Result *model.Finding `json:"result"`
	// Detection is the active version of the detection, nil when it left the
	// content. The chain of checks takes its conditions and quotes from it.
	Detection *model.Detection `json:"-"`
	// Exception is the accepted risk in force, if any.
	Exception *Exception `json:"exception,omitempty"`
}

// ExportFormat is a format of the finding export.
type ExportFormat string

const (
	ExportCSV  ExportFormat = "csv"
	ExportJSON ExportFormat = "json"
)

// Findings reads the tracked findings. All methods need viewer.
// internal/console/core implements it.
//
//console:service
type Findings interface {
	List(ctx context.Context, p Principal, f FindingFilter, sort FindingSort, order Order, page Page) (List[Finding], error)
	ByDetection(ctx context.Context, p Principal, f FindingFilter, page Page) (List[DetectionGroup], error)
	ByMachine(ctx context.Context, p Principal, f FindingFilter, page Page) (List[MachineGroup], error)
	// Count returns the number of matches in groups that add up to the total.
	Count(ctx context.Context, p Principal, f FindingFilter) ([]FindingCount, error)
	Get(ctx context.Context, p Principal, id string) (FindingDetail, error)
	History(ctx context.Context, p Principal, id string, page Page) (List[FindingEvent], error)
	// Export writes every match, not one page, and is recorded in the audit
	// log. CSV cells that a spreadsheet would run as a formula are made inert.
	Export(ctx context.Context, p Principal, f FindingFilter, format ExportFormat, w io.Writer) error
}

// FindingReader reads findings.
type FindingReader interface {
	Finding(ctx context.Context, id string) (Finding, error)
	// FindingResult is the scanner's result behind the finding.
	FindingResult(ctx context.Context, id string) (*model.Finding, error)
	Findings(ctx context.Context, f FindingFilter, sort FindingSort, order Order, page Page) (List[Finding], error)
	FindingsByDetection(ctx context.Context, f FindingFilter, page Page) (List[DetectionGroup], error)
	FindingsByMachine(ctx context.Context, f FindingFilter, page Page) (List[MachineGroup], error)
	CountFindings(ctx context.Context, f FindingFilter) ([]FindingCount, error)
	// FindingsOfMachine returns every finding of a machine in any state, by
	// detection id. It is the input of ApplyScan.
	FindingsOfMachine(ctx context.Context, machineID string) (map[string]Finding, error)
	// FindingEvents lists the history of one finding, newest first.
	FindingEvents(ctx context.Context, findingID string, page Page) (List[FindingEvent], error)
	// FindingChanges lists events from (inclusive) to (exclusive), oldest
	// first. No kinds means all.
	FindingChanges(ctx context.Context, from, to time.Time, kinds []EventKind, page Page) (List[FindingChangeRow], error)
}

// FindingWriter changes findings.
type FindingWriter interface {
	// SaveFindings stores the changes that ApplyScan returned: rows, results
	// and events. It does not end exceptions: see EndException.
	SaveFindings(ctx context.Context, changes []FindingChange) error
	AddFindingEvent(ctx context.Context, e FindingEvent) error
}
