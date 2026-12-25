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
	// Review is true when the review workspace is switched on, ReviewsWaiting
	// the number of files that wait. It is 0 for a user who is no reviewer.
	Review         bool `json:"review"`
	ReviewsWaiting int  `json:"reviews_waiting"`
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
}

// PackageMark is the worst open finding of one package.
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
	MachineNothing    MarkKind = "nothing" // checked, and nothing is open
	MachineNotChecked MarkKind = "not_checked"
)

// MarkKinds returns every kind, the most urgent first.
func MarkKinds() []MarkKind {
	return []MarkKind{MachineExposed, MachineByVersion, MachineOther, MachineNothing, MachineNotChecked}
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
	return []MovementKind{MoveNew, MoveContent, MoveBack, MoveUncovered, MoveFixed, MoveAccepted, MoveOther}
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
	// ContentVersion is set for MoveContent.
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
