package core

import (
	"slices"
	"time"

	"provaset/internal/model"
)

// DataState is the line about the state of the data that every page shows,
// and the numbers beside entries of the navigation that wait for a person.
// Every page asks for it, so it has to be cheap.
type DataState struct {
	// Machines is the number of enabled machines, NotChecked how many of them
	// have no good last scan.
	Machines   int `json:"machines"`
	NotChecked int `json:"not_checked"`
	// Paused are the others: nobody scans them, and their findings are of their last scan.
	// "All machines were checked" needs NotChecked 0 and Paused 0.
	Paused int `json:"paused"`
	// NotCompared is how many have a good last scan that could compare nothing. Nobody knows
	// what is open there either.
	NotCompared int `json:"not_compared"`
	// ReadLess counts machines that were read less well than before.
	ReadLess int `json:"read_less"`
	// LastScanAt is the end of the last scan. First is true when it is the
	// only one so far.
	LastScanAt time.Time `json:"last_scan_at,omitzero"`
	First      bool      `json:"first"`
	// ContentVersion is 0 until content was pulled once. ContentAt is when it
	// was signed.
	ContentVersion int64     `json:"content_version"`
	ContentAt      time.Time `json:"content_at,omitzero"`
	ContentStale   bool      `json:"content_stale"`
	// ContentLoading is true while the stored content is read after a start: there is content,
	// and nobody has to get it. ContentBadFiles is ContentStatus.BadFiles. ContentFailed is true
	// when the last update did not work, ContentRefused when content came and was refused.
	ContentLoading  bool `json:"content_loading"`
	ContentBadFiles int  `json:"content_bad_files"`
	ContentFailed   bool `json:"content_failed"`
	ContentRefused  bool `json:"content_refused"`
	// Review is true when the review workspace is switched on, ReviewsWaiting
	// the number of files that wait. It is 0 for a user who is no reviewer.
	Review         bool `json:"review"`
	ReviewsWaiting int  `json:"reviews_waiting"`
	// Clock is set when the clock of the server does not fit what is stored.
	Clock ClockDoubt `json:"clock,omitzero"`
}

// MachineMark is one machine in a picture of all machines.
type MachineMark struct {
	Machine MachineRef `json:"machine"`
	Owner   string     `json:"owner,omitempty"`
	Tags    []string   `json:"tags,omitempty"`
	// Checked is true when the last scan was good. The findings of a machine
	// that is not checked are those of LastGoodScanAt.
	Checked        bool      `json:"checked"`
	LastGoodScanAt time.Time `json:"last_good_scan_at,omitzero"`
	// Packages has the worst open finding of each package, the worst package
	// first. Findings by version are only counted, in ByVersion.
	Packages  []PackageMark `json:"packages,omitempty"`
	ByVersion int           `json:"by_version"`
	// Uncovered is true when the version data does not cover all of the
	// machine, when its release gets no fixes for everybody any more, when a web
	// server shows no version, or when containers run there, or may run, into
	// which no scan looks. An empty list of findings then says little. Versions
	// says which of the first three it is.
	Uncovered bool         `json:"uncovered,omitempty"`
	Versions  VersionState `json:"version_state,omitempty"`
}

// PackageMark is the worst open finding of one package. One of which something
// is unknown is worse than one that is not exposed.
type PackageMark struct {
	Package string        `json:"package"`
	Verdict model.Verdict `json:"verdict"`
}

// MarkKind is what decides the mark of a machine: its worst open finding.
type MarkKind string

const (
	MachineExposed    MarkKind = "exposed"
	MachineByVersion  MarkKind = "by_version" // exposed by version alone
	MachineOther      MarkKind = "other"
	MachineUncovered  MarkKind = "uncovered" // checked in part, and nothing is open in it
	MachineNothing    MarkKind = "nothing"   // checked, and nothing is open
	MachineNotChecked MarkKind = "not_checked"
)

// MarkKinds returns every kind, the most urgent first.
func MarkKinds() []MarkKind {
	return []MarkKind{MachineExposed, MachineByVersion, MachineOther, MachineUncovered, MachineNothing, MachineNotChecked}
}

// Kind is the mark of the machine.
func (m MachineMark) Kind() MarkKind {
	switch {
	case !m.Checked:
		return MachineNotChecked
	case m.HasExposed():
		return MachineExposed
	case m.ByVersion > 0:
		return MachineByVersion
	case len(m.Packages) > 0:
		return MachineOther
	case m.Uncovered:
		return MachineUncovered
	}
	return MachineNothing
}

// HasExposed reports whether an exposed finding is open, also one of an older
// scan.
func (m MachineMark) HasExposed() bool {
	return slices.ContainsFunc(m.Packages, func(p PackageMark) bool { return p.Verdict == model.VerdictExposed })
}

// MovementKind is a reason why the number of exposed findings changed.
type MovementKind string

const (
	// MoveNew: a flaw that is new on a machine.
	MoveNew MovementKind = "new"
	// MoveContent: a new or changed detection found it.
	MoveContent MovementKind = "content"
	// MoveProven: it was open before, by its version or undecided, and is proven now. A
	// new detection can be the cause.
	MoveProven MovementKind = "proven"
	// MoveBack: it was closed and came back.
	MoveBack MovementKind = "back"
	// MoveFixed: the flaw is gone from the machine.
	MoveFixed MovementKind = "fixed"
	// MoveAccepted: an exception covers it now. MoveUncovered: an exception
	// ended.
	MoveAccepted  MovementKind = "accepted"
	MoveUncovered MovementKind = "uncovered"
	// MoveOther: the verdict changed, the detection was retired or the
	// machine was removed. None of it is a fix.
	MoveOther MovementKind = "other"
)

// MovementKinds returns every kind in the order a page lists them.
func MovementKinds() []MovementKind {
	return []MovementKind{MoveNew, MoveContent, MoveProven, MoveBack, MoveUncovered, MoveFixed, MoveAccepted, MoveOther}
}

// MovementLine is one reason with its share. N has a sign.
type MovementLine struct {
	Kind MovementKind `json:"kind"`
	N    int          `json:"n"`
	// Packages and Machines say what it was about: the packages by name and
	// the first three machines. MachineCount is how many machines there were.
	Packages     []string     `json:"packages,omitempty"`
	Machines     []MachineRef `json:"machines,omitempty"`
	MachineCount int          `json:"machine_count"`
	// Until is the end of the exception when the line is about one.
	Until time.Time `json:"until,omitzero"`
	// ContentVersion is set for MoveContent, and for MoveProven by a new detection.
	ContentVersion int64 `json:"content_version,omitempty"`
}

// Movement explains why the number of exposed findings changed between the
// ends of two days. Start plus the numbers of the lines is End. A line with
// the number 0 stays out, except MoveContent, because "nothing by a new
// detection" is an answer.
type Movement struct {
	From  Day            `json:"from"`
	To    Day            `json:"to"`
	Start int            `json:"start"`
	End   int            `json:"end"`
	Lines []MovementLine `json:"lines"`
}

// ExposedMove is an event that took a finding into the number of exposed ones,
// or out of it.
type ExposedMove struct {
	FindingID string
	Event     FindingEvent
	// In is true when the finding counts since then.
	In      bool
	Machine MachineRef
	Package string
	// AcceptedUntil is the end of the exception that covers the finding now.
	AcceptedUntil time.Time
}

// kind names the reason.
func (m ExposedMove) kind() MovementKind {
	switch e := m.Event; {
	case e.Kind == EventReopened:
		return MoveBack
	case e.Kind == EventAcceptanceEnded:
		return MoveUncovered
	case e.Kind == EventAccepted:
		return MoveAccepted
	case e.Kind == EventResolved && (Resolution(e.Reason) == ResolvedFixedVersion || Resolution(e.Reason) == ResolvedBelowIntroduced):
		return MoveFixed
	case m.In && e.Kind == EventChanged:
		return MoveProven
	case m.In && e.Cause == CauseContent:
		return MoveContent
	case m.In && e.Kind == EventOpened && e.Cause == CauseMachine:
		return MoveNew
	}
	return MoveOther
}

// NewMovement explains the difference between two numbers. moves are all that
// happened in between, the oldest first. A finding that went in and out again
// moves nothing, and of one that did more the last event counts.
func NewMovement(from, to Day, start, end int, moves []ExposedMove) Movement {
	out := Movement{From: from, To: to, Start: start, End: end, Lines: []MovementLine{}}
	first, last := map[string]bool{}, map[string]ExposedMove{}
	var order []string
	for _, m := range moves {
		if _, seen := last[m.FindingID]; !seen {
			first[m.FindingID] = m.In
			order = append(order, m.FindingID)
		}
		last[m.FindingID] = m
	}
	lines, machines := map[MovementKind]*MovementLine{}, map[MovementKind]map[string]bool{}
	line := func(k MovementKind) *MovementLine {
		if lines[k] == nil {
			lines[k], machines[k] = &MovementLine{Kind: k}, map[string]bool{}
		}
		return lines[k]
	}
	line(MoveContent) // "nothing by a new detection" is an answer
	sum := start
	for _, id := range order {
		m := last[id]
		if m.In != first[id] {
			continue
		}
		k, n := m.kind(), 1
		if !m.In {
			n = -1
		}
		l := line(k)
		l.N += n
		sum += n
		if m.Package != "" && !slices.Contains(l.Packages, m.Package) {
			l.Packages = append(l.Packages, m.Package)
		}
		if !machines[k][m.Machine.ID] {
			machines[k][m.Machine.ID] = true
			if l.MachineCount++; len(l.Machines) < 3 {
				l.Machines = append(l.Machines, m.Machine)
			}
		}
		if k == MoveAccepted && (l.Until.IsZero() || m.AcceptedUntil.Before(l.Until)) {
			l.Until = m.AcceptedUntil
		}
		if k == MoveContent || k == MoveProven && m.Event.Cause == CauseContent {
			l.ContentVersion = max(l.ContentVersion, m.Event.ContentVersion)
		}
	}
	// The lines always add up. What is left would be a fault, and it is shown.
	if d := end - sum; d != 0 {
		line(MoveOther).N += d
	}
	for _, k := range MovementKinds() {
		if l := lines[k]; l != nil && (l.N != 0 || k == MoveContent) {
			slices.Sort(l.Packages)
			out.Lines = append(out.Lines, *l)
		}
	}
	return out
}
