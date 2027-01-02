package core

import (
	"context"
	"io"
	"slices"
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
	// FindingFalseAlarm is an open finding that somebody called a false alarm.
	// Like "accepted" it is never stored, and it is counted on its own.
	FindingFalseAlarm FindingState = "false_alarm"
	// FindingResolved: a scan evaluated the detection and it no longer applies.
	FindingResolved FindingState = "resolved"
	// FindingRetired: the detection left the content. This is not a fix.
	FindingRetired FindingState = "retired"
	// FindingRemoved: the machine was deleted. Such a finding is in no list and
	// in no count. Reports of a past period still find it through its spans.
	FindingRemoved FindingState = "removed"
)

// FindingStates returns every state that a user sees, in the order a page
// lists them.
func FindingStates() []FindingState {
	return []FindingState{FindingOpen, FindingAccepted, FindingFalseAlarm, FindingResolved, FindingRetired}
}

// Origin says what a finding rests on.
type Origin string

const (
	// OriginDetection: a detection that somebody wrote for this flaw. It looks
	// at settings, or its author found that no setting matters.
	OriginDetection Origin = "detection"
	// OriginFeed: a row of version data. Nobody looked at settings.
	OriginFeed Origin = "feed"
)

// ExposedByVersion is what pages, lists, filters, numbers, reports and notices
// show for a finding of OriginFeed with the verdict exposed (decision U1). It
// is no verdict of the engine: Finding.Verdict never has it.
const ExposedByVersion model.Verdict = "exposed_by_version"

// ShownVerdict is a verdict as it is shown and counted.
func ShownVerdict(v model.Verdict, o Origin) model.Verdict {
	if v == model.VerdictExposed && o == OriginFeed {
		return ExposedByVersion
	}
	return v
}

// byUrgency is ShownVerdicts for Urgency, which is asked for every finding of
// a list.
var byUrgency = ShownVerdicts()

// ShownVerdicts are the verdicts that an open finding can show, the most
// urgent first.
func ShownVerdicts() []model.Verdict {
	var out []model.Verdict
	for _, v := range model.Verdicts() {
		if v.Listed() {
			out = append(out, v)
		}
		if v == model.VerdictExposed {
			out = append(out, ExposedByVersion)
		}
	}
	return out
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
	// ResolvedRelease: the machine runs a release that gets security fixes.
	// It ends the finding about a release without support.
	ResolvedRelease Resolution = "supported_release"
	// ResolvedRuledOut: nobody has changed the machine. The content says now that it does not have
	// the flaw, or the version could be read for the first time. That is no repair.
	ResolvedRuledOut Resolution = "ruled_out"
	// ResolvedOther: not affected, and the result does not say why.
	ResolvedOther Resolution = "not_affected"
)

// RuledOut reports whether a finding ended and nobody has repaired anything.
func (r Resolution) RuledOut() bool { return r == ResolvedRuledOut || r == ResolvedNotAffected }

// Resolutions returns every reason, the usual ones first.
func Resolutions() []Resolution {
	return []Resolution{ResolvedFixedVersion, ResolvedPackageGone, ResolvedBelowIntroduced, ResolvedNotAffected, ResolvedBanner, ResolvedRuledOut, ResolvedOther}
}

// Finding is the current answer of one detection on one machine. The pair is
// unique.
type Finding struct {
	ID          string     `json:"id"`
	Machine     MachineRef `json:"machine"`
	DetectionID string     `json:"detection_id"`
	Title       string     `json:"title"`
	// OS, Kind and UncheckedSince say about the machine what a list shows next
	// to its name. UncheckedSince is the last good scan when the last scan of
	// the machine failed, and zero otherwise.
	OS             string     `json:"os,omitempty"`
	Kind           AccessKind `json:"kind,omitempty"`
	UncheckedSince time.Time  `json:"unchecked_since,omitzero"`
	// State is open, resolved, retired or removed as stored. Status has
	// "accepted" and "false_alarm" too.
	State FindingState `json:"-"`
	// Status is what pages, API and reports show: State, or "accepted" or
	// "false_alarm" while an exception is in force. The store fills it for the moment of the
	// query.
	Status FindingState `json:"state"`
	// Verdict, Basis and the fields below are those of the last scan that
	// listed the detection. They stay when the finding is resolved.
	Verdict  model.Verdict `json:"verdict"`
	Basis    model.Basis   `json:"basis"`
	Severity model.Level   `json:"severity"`
	Priority model.Level   `json:"priority"`
	Tier     model.Tier    `json:"tier"`
	Reviewed bool          `json:"reviewed"`
	// KEV is true when at least one source says that attackers use the flaw. The
	// name is from the time when the list of CISA was the only source. Attacks
	// names who says so, and a page never writes "KEV" for a threat report.
	// OnList is true when CISA lists it.
	KEV     bool        `json:"used_in_attacks"`
	OnList  bool        `json:"kev"`
	Attacks AttackState `json:"attacks"`
	// Origin says whether a detection of its own or a row of version data made
	// the finding. ApprovedBy is who approved the batch of rows, for
	// OriginFeed. That is not a review.
	Origin     Origin `json:"origin"`
	ApprovedBy string `json:"approved_by,omitempty"`
	// Unread is true when nothing but a detection that no person has read has made it. Its
	// title, its severity and its version of the repair are the words of that detection.
	Unread bool `json:"unread,omitempty"`
	// UnreadRating is true when its severity is that of such a detection. Somebody else can have
	// found the flaw, without a rating.
	UnreadRating bool `json:"unread_rating,omitempty"`
	// Package is the installed binary package or the product. Fix has the
	// package of the version row, which is the source package for most
	// distributions, and says what ends the finding.
	Package          string `json:"package,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	Fix              Fix    `json:"fix"`
	// InUse says whether the machine uses what the flaw is in, as the last scan that looked
	// saw it. Nil means that no scan has told yet, and that counts like not known.
	InUse *model.Use `json:"in_use,omitempty"`
	// Applies says whether the flaw applies on the machine, as the last scan that looked found
	// it: the answer, one short reason, and the conditions by their ids in the contents of the
	// machine. Nil means that no scan has told yet, and that is "not checked".
	Applies *model.Applies `json:"applies,omitempty"`
	// MissingFacts are the facts that keep the verdict open.
	MissingFacts []string `json:"missing_facts,omitempty"`
	// DetectionSHA256 is the digest of the detection that LastScanID
	// evaluated, or of the rows for OriginFeed. "" when the scan could not
	// say.
	DetectionSHA256 string `json:"detection_sha256,omitempty"`

	FirstSeenAt time.Time `json:"first_seen_at"`
	// OpenedAt is the start of the current episode, the last one when the
	// finding is closed. An episode is the time from when a finding appears
	// until it is resolved or retired. Ages and target dates count from here.
	OpenedAt   time.Time `json:"opened_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	// LastScanID is the last scan that evaluated the detection here while the
	// finding was open. For a closed one it is the scan that closed it.
	LastScanID string `json:"last_scan_id,omitempty"`
	// NotChecked is set when the last scan of the machine could not evaluate
	// the detection, with the reason. The finding is then older than the scan.
	NotChecked       bool   `json:"not_checked"`
	NotCheckedReason string `json:"not_checked_reason,omitempty"`
	// ClosedAt is set in the states resolved and retired, Resolution in state
	// resolved.
	ClosedAt   time.Time  `json:"closed_at,omitzero"`
	Resolution Resolution `json:"resolution,omitempty"`
	// ClosedVersion is the version that the scan read which resolved it. ""
	// when the scan read none, for example because the package is gone.
	ClosedVersion string `json:"closed_version,omitempty"`
	// Reopened counts how often it came back.
	Reopened int `json:"reopened"`

	// AcceptedUntil is the end of the exception that covers the finding. It
	// can be in the past until the end is recorded. The other fields say
	// which exception it is and since when.
	AcceptedUntil time.Time     `json:"accepted_until,omitzero"`
	AcceptedSince time.Time     `json:"accepted_since,omitzero"`
	ExceptionID   string        `json:"exception_id,omitempty"`
	ExceptionKind ExceptionKind `json:"exception_kind,omitempty"`

	// Work is what people add. No scan reads it, and it never closes a
	// finding.
	Work Work `json:"work"`
	// Owner is Work.Owner, or that of the machine when nobody set one.
	Owner string `json:"owner,omitempty"`
	// DueRule is the name of the target that set DueAt, or DueByPerson.
	// DueDays are the days that target gives.
	DueAt   time.Time `json:"due_at,omitzero"`
	DueRule string    `json:"due_rule,omitempty"`
	DueDays int       `json:"due_days,omitempty"`

	// Kept is for the store alone, see KeptFinding.
	Kept KeptFinding `json:"-"`
}

// KeptFinding is how the store has a finding. FindingsOfMachine fills it and
// SaveFindings reads it, so that thousands of findings about which a scan says
// nothing new cost nothing.
type KeptFinding struct {
	Seq, Shape int64
	// Follows is true when the row does not name the last scan itself but
	// says "the last good scan of the machine".
	Follows bool
}

// Episode is the number of the current episode, from 1.
func (f Finding) Episode() int { return f.Reopened + 1 }

// Overdue reports whether the target date has passed. An accepted finding has
// no target while the exception is in force.
func (f Finding) Overdue(now time.Time) bool {
	return f.State == FindingOpen && !f.Accepted(now) && !f.DueAt.IsZero() && !f.DueAt.After(now)
}

// Accepted reports whether an exception is in force at now.
func (f Finding) Accepted(now time.Time) bool {
	return f.State == FindingOpen && f.AcceptedUntil.After(now)
}

// StatusAt is the state to show at now.
func (f Finding) StatusAt(now time.Time) FindingState {
	switch {
	case !f.Accepted(now):
		return f.State
	case f.ExceptionKind == ExceptionFalseAlarm:
		return FindingFalseAlarm
	}
	return FindingAccepted
}

// Shown is the verdict to show and to count.
func (f Finding) Shown() model.Verdict { return ShownVerdict(f.Verdict, f.Origin) }

// Urgency orders open findings: known exploited ones first unless the machine
// was found not to be exposed, then by shown verdict, then those whose detection a person
// has read (read), then by priority. So nobody can put findings that no person has looked at
// before the others of the same weight, however many there are. A higher number is more urgent. The store keeps the value in a column, so a list can
// be sorted without computing it.
func Urgency(v model.Verdict, priority model.Level, kev, read bool) int {
	i := slices.Index(byUrgency, v)
	if i < 0 {
		return 0
	}
	n := (len(byUrgency) - i) * 10
	n += max(priority.Rank(), 0)
	if v == model.VerdictExposed && !read {
		n -= 5 // between this verdict and the next one
	}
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
	// EventAcceptanceExtended: the exception got a later end.
	EventAcceptanceExtended EventKind = "acceptance_extended"
	// EventAcceptanceEnded: the exception no longer covers the finding.
	// Reason has an EndReason.
	EventAcceptanceEnded EventKind = "acceptance_ended"
	// EventWork: a person changed owner, target date, note, ticket link or
	// work state.
	EventWork EventKind = "work"
	// EventNotFixed: somebody reported the finding as fixed, and a later scan
	// still found it. The work state goes back to "in progress".
	EventNotFixed EventKind = "not_fixed"
	// EventMachineRemoved: the machine was deleted. Not a fix.
	EventMachineRemoved EventKind = "machine_removed"
)

// EventKinds returns every kind.
func EventKinds() []EventKind {
	return []EventKind{EventOpened, EventChanged, EventResolved, EventReopened, EventRetired, EventAccepted, EventAcceptanceExtended,
		EventAcceptanceEnded, EventWork, EventNotFixed, EventMachineRemoved}
}

// Cause says why something changed, so that a new flaw, a new check and a
// lost login do not look alike.
type Cause string

const (
	// CauseMachine: the version or a setting of the machine is different.
	CauseMachine Cause = "machine"
	// CauseContent: the detection is new, changed or gone.
	CauseContent Cause = "content"
	// CauseAccess: a fact can no longer be read, or can be read again.
	CauseAccess Cause = "access"
	// CausePerson: somebody decided it, also when the end of an exception
	// that a person set was reached.
	CausePerson Cause = "person"
	// CauseMode: one scan was strict and the other was not. Priorities are
	// lowered only without strict mode.
	CauseMode Cause = "mode"
)

// Causes returns every cause. The store keeps the position in this list, so a
// new one goes to the end.
func Causes() []Cause {
	return []Cause{CauseMachine, CauseContent, CauseAccess, CausePerson, CauseMode}
}

// ReasonFirstScan is the Reason of an EventOpened that comes from the first
// good scan of a machine. The flaw is not new, the machine is.
const ReasonFirstScan = "first_scan"

// FindingSnapshot is what the history keeps of a finding before and after a
// change. The spans of a finding follow from its snapshots alone.
type FindingSnapshot struct {
	State   FindingState `json:"state"`
	Episode int          `json:"episode"`
	// Accepted is true under any exception, FalseAlarm when it is one of that
	// kind.
	Accepted         bool          `json:"accepted,omitempty"`
	FalseAlarm       bool          `json:"false_alarm,omitempty"`
	Origin           Origin        `json:"origin,omitempty"`
	Verdict          model.Verdict `json:"verdict"`
	Priority         model.Level   `json:"priority"`
	KEV              bool          `json:"kev"`
	InstalledVersion string        `json:"installed_version,omitempty"`
	FixedVersion     string        `json:"fixed_version,omitempty"`
}

// Snapshot returns the parts of the finding that the history follows, as they
// are at the given moment.
func (f Finding) Snapshot(at time.Time) FindingSnapshot {
	if f.Origin == "" {
		f.Origin = OriginDetection
	}
	return FindingSnapshot{
		State: f.State, Episode: f.Episode(), Accepted: f.Accepted(at), FalseAlarm: f.Accepted(at) && f.ExceptionKind == ExceptionFalseAlarm, Origin: f.Origin, Verdict: f.Verdict, Priority: f.Priority, KEV: f.KEV,
		InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion,
	}
}

// FindingEvent is one change. Events are only ever added.
type FindingEvent struct {
	FindingID string    `json:"finding_id"`
	At        time.Time `json:"at"`
	Kind      EventKind `json:"kind"`
	Cause     Cause     `json:"cause"`
	// ScanID is the scan that caused the change, ContentVersion the content it
	// used. Empty when a person did.
	ScanID         string `json:"scan_id,omitempty"`
	ContentVersion int64  `json:"content_version,omitempty"`
	By             Actor  `json:"by,omitzero"`
	// ScanOf says who or what started the scan. Only Findings.History has it.
	ScanOf *ScanOrigin `json:"scan_of,omitempty"`
	// Before is nil for the first event of a finding.
	Before *FindingSnapshot `json:"before,omitempty"`
	After  FindingSnapshot  `json:"after"`
	// WorkBefore and WorkAfter are set for EventWork and EventNotFixed.
	WorkBefore *Work `json:"work_before,omitempty"`
	WorkAfter  *Work `json:"work_after,omitempty"`
	// Reason is a Resolution, an EndReason, ReasonFirstScan or the reason of
	// an exception.
	Reason string `json:"reason,omitempty"`
}

// Exposed reports whether the finding counted as exposed: open, under no
// exception, and not exposed by version alone.
func (s FindingSnapshot) Exposed() bool {
	return s.State == FindingOpen && !s.Accepted && s.Origin != OriginFeed && s.Verdict == model.VerdictExposed
}

// ExposedMove says what an event did to the number of exposed findings: 1, -1,
// or 0 for nothing.
func (e FindingEvent) ExposedMove() int {
	was := e.Before != nil && e.Before.Exposed()
	switch is := e.After.Exposed(); {
	case is && !was:
		return 1
	case was && !is:
		return -1
	}
	return 0
}

// FindingChangeRow is an event with the finding it belongs to, for the
// report of changes.
type FindingChangeRow struct {
	Event   FindingEvent `json:"event"`
	Finding Finding      `json:"finding"`
}

// FindingFilter selects findings. A zero field selects everything. Values of
// one field are alternatives, fields are combined. EncodeFindingFilter and
// ParseFindingFilter turn it into the query of a URL and back.
type FindingFilter struct {
	// States holds open, accepted, false_alarm, resolved or retired. "open"
	// does not include findings under an exception.
	States []FindingState
	// Verdicts are shown verdicts: "exposed" leaves out what is exposed by
	// version.
	Verdicts   []model.Verdict
	Priorities []model.Level
	// Machines are ids. Tags select the machines that have one of them.
	Machines    []string
	Tags        []string
	DetectionID string
	KEV         *bool
	Reviewed    *bool
	NotChecked  *bool
	// Origin selects findings of a detection or of version data.
	Origin Origin
	// Internet selects by what people said about the machine. Checked selects
	// findings whose detection the last scan of the machine evaluated, or
	// those that it did not, also because it failed.
	Internet Reach
	Checked  *bool
	// Owners are compared with the owner that counts, which can be that of
	// the machine. NoOwner selects findings without one, next to Owners.
	Owners  []string
	NoOwner bool
	Work    []WorkState
	// DueBefore selects findings with a target date before it. Overdue
	// selects those whose date has passed.
	DueBefore time.Time
	Overdue   bool
	// DueWithin selects findings whose target date is less than so many days
	// away or has passed, NoDue those without a date.
	DueWithin int
	NoDue     bool
	// FixKey is the key of one group of /fixes, FixKinds a kind of group.
	FixKey   string
	FixKinds []FixKind
	// Platforms select by the release that the update is for, as Fix.Platform
	// writes it: "debian 12".
	Platforms []string
	// Use selects findings by what the machine does with the thing that the flaw is in.
	Use []model.UseState
	// Answers selects them by whether the flaw applies on the machine.
	Answers []model.Answer
	// Exceptions selects findings by the kind of exception that covers them.
	Exceptions []ExceptionKind
	// Query matches a part of the detection id, the title, the package or the
	// machine name.
	Query string
	// SeenSince, OpenedSince and ClosedSince select by last seen, start of
	// the episode and end of the episode.
	SeenSince   time.Time
	OpenedSince time.Time
	ClosedSince time.Time
	// ClosedBefore is the end of a period of closed findings.
	ClosedBefore time.Time
	// OpenedWithin and ClosedWithin do the same in days before now, so that a
	// saved filter still means what it says next month. OpenedBefore selects
	// findings that are open for more than so many days.
	OpenedWithin int
	OpenedBefore int
	ClosedWithin int
	// Resolutions selects closed findings by the reason. DueMet selects closed
	// ones that had a target date and were closed before it, or after it.
	Resolutions []Resolution
	DueMet      *bool
	// Units are business units: the part of a tag behind "unit:". WithTags are
	// tags, combined with Tags. Systems are names of the systems of machines and
	// Products source packages on every system. "" in one of these means "none".
	Units       []string
	WithTags    []string
	Systems     []string
	Products    []string
	Importances []Importance
	// Due selects by the time that is left, see DueSpan.
	Due []DueSpan
	// OpenedIn and ClosedIn are scans that opened the present episode, or closed
	// the finding.
	OpenedIn []string
	ClosedIn []string
	// TaskID selects the findings of a task.
	TaskID string
	// Attacks selects by the answer to "do attackers use the flaw?", Ransomware
	// by whether ransomware is known to use it, and OwnReport by whether the
	// organisation has a link to a report of its own for the flaw or the product.
	Attacks    []Attack
	Ransomware *bool
	OwnReport  *bool
	// InTask selects findings that an open task takes care of on their machine, or
	// those of which nobody does.
	InTask *bool
	// The next three select findings by what the list of the updates says about their
	// update as a whole. UpdateAttacks is the most urgent answer for the findings that
	// the rest of the filter leaves of it, so that the list never shows another one
	// than the filter asked for. UpdateTask is whether it has an open task on any
	// machine, UpdateRestart what has to start again.
	UpdateAttacks []Attack
	UpdateTask    *bool
	UpdateRestart []RestartKind
	// Fixes and Detections are lists of FixKey and DetectionID. They have no
	// parameter in an address.
	Fixes      []string
	Detections []string
	// WithoutVersion leaves out what a report only counts: findings that are
	// exposed by version alone, not known to be used by attackers and under no
	// exception. VersionSums has them. It is for reports and has no parameter in
	// an address.
	WithoutVersion bool
}

// ChangeFilter selects events: From is inclusive, To exclusive, and no kinds
// means all. WithoutVersion is the one of FindingFilter, by what the finding
// is now.
type ChangeFilter struct {
	From, To       time.Time
	Kinds          []EventKind
	WithoutVersion bool
}

// VersionSum is a number of open findings of one machine that are alike:
// exposed by version alone, not known to be used by attackers, under no
// exception.
type VersionSum struct {
	Owner            string // the one that counts
	Priority         model.Level
	Fix              Fix
	InstalledVersion string // one of them
	DueAt            time.Time
	DueDays          int
	OpenedAt         time.Time // of the oldest. All of them opened on the same day
	ApprovedBy       string
	Answer           Answer // whether they apply
	N                int
}

// FindingSort is the order of a finding list.
type FindingSort string

const (
	SortFindingUrgency   FindingSort = "urgency"
	SortFindingPriority  FindingSort = "priority"
	SortFindingDue       FindingSort = "due" // findings without a date come last
	SortFindingFirstSeen FindingSort = "first_seen"
	SortFindingLastSeen  FindingSort = "last_seen"
	SortFindingClosed    FindingSort = "closed"
	SortFindingDetection FindingSort = "detection"
	SortFindingMachine   FindingSort = "machine"
)

// FindingSorts returns every order.
func FindingSorts() []FindingSort {
	return []FindingSort{SortFindingUrgency, SortFindingPriority, SortFindingDue, SortFindingFirstSeen, SortFindingLastSeen,
		SortFindingClosed, SortFindingDetection, SortFindingMachine}
}

// FindingGroup is what findings are grouped by.
type FindingGroup string

const (
	GroupDetection FindingGroup = "detection"
	GroupMachine   FindingGroup = "machine"
)

// DetectionGroup is one detection with the findings a filter leaves of it.
type DetectionGroup struct {
	DetectionID string      `json:"detection_id"`
	Title       string      `json:"title"`
	KEV         bool        `json:"kev"`
	Priority    model.Level `json:"priority"`
	Machines    int         `json:"machines"`
	// Reviewed is false when no person has read the detection.
	Reviewed bool `json:"reviewed"`
	// Verdicts counts the findings by shown verdict, without those under an
	// exception. Accepted and FalseAlarms count these.
	Verdicts    map[model.Verdict]int `json:"verdicts"`
	Accepted    int                   `json:"accepted"`
	FalseAlarms int                   `json:"false_alarms"`
	// Worst is the most urgent finding of the group. It is set only when the
	// filter names one update (FindingFilter.FixKey), for the page of it: the
	// fixed version of the flaw is there.
	Worst *Finding `json:"worst,omitempty"`
}

// MachineGroup is one machine with the findings a filter leaves of it.
type MachineGroup struct {
	Machine MachineRef `json:"machine"`
	// OS and UncheckedSince are as in Finding. CheckedAt is the last good
	// scan.
	OS             string    `json:"os,omitempty"`
	CheckedAt      time.Time `json:"checked_at,omitzero"`
	UncheckedSince time.Time `json:"unchecked_since,omitzero"`
	KEV            int       `json:"kev"`
	Findings       int       `json:"findings"`
	// Verdicts, Accepted and FalseAlarms are as in DetectionGroup.
	Verdicts    map[model.Verdict]int `json:"verdicts"`
	Accepted    int                   `json:"accepted"`
	FalseAlarms int                   `json:"false_alarms"`
	Priority    model.Level           `json:"priority"`
	// Worst is as in DetectionGroup, with the installed version and the owner.
	// DueAt is the earliest target date of the group, set together with it.
	Worst *Finding  `json:"worst,omitempty"`
	DueAt time.Time `json:"due_at,omitzero"`
}

// FindingCount is the number of findings with the same key values. Verdict is
// the shown one.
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
	// Conditions are what the flaw takes, in the order of Finding.Applies, with what the last
	// good scan read. All of them have to be there. Where several stand together, one is enough.
	Conditions [][]model.ConditionRead `json:"conditions,omitempty"`
	// Tried are the real tests that answer for the flaw on this machine, as the last good scan
	// made them (docs/REAL_TESTS.md).
	Tried []model.Tried `json:"tried,omitempty"`
	// Detection is the active version of the detection, nil when it left the
	// content. The chain of checks takes its conditions and quotes from it.
	Detection *model.Detection `json:"-"`
	// Automatic is true when that detection is one that a program has made and that no
	// person has read. Its words, links and settings are then shown with
	// AutomaticDetection directly above them, and its links are no links.
	Automatic bool `json:"automatic_detection,omitempty"`
	// Chain is how the verdict was reached: version, condition, mitigation,
	// each with what was read, what could not be read and what the vendor
	// says. Text in it comes from the machine and from content.
	Chain Chain `json:"chain"`
	// Exception is the one in force, if any.
	Exception *Exception `json:"exception,omitempty"`
	// Installed are the installed binary packages that are built from the
	// package of the version row, for the command that updates them. Empty
	// when it is not known.
	Installed []string `json:"installed,omitempty"`
	// LastScan says who or what started the scan Finding.LastScanID, nil when
	// it is not known.
	LastScan *ScanOrigin `json:"last_scan,omitempty"`
	// Running is set while a scan of the machine waits or runs.
	Running *RunningCheck `json:"running,omitempty"`
}

// RunningCheck is a scan of one machine that has not ended.
type RunningCheck struct {
	ScanID string `json:"scan_id"`
	// Step is the number of the step in ScanSteps, 0 while the machine waits.
	Step      int       `json:"step"`
	StartedAt time.Time `json:"started_at,omitzero"`
}

// FindingTotal is a number of findings that can be too large to count while
// a page loads.
type FindingTotal struct {
	N int `json:"n"`
	// More is true when there are more than N.
	More bool `json:"more"`
}

// Neighbours are the findings before and after one in a filtered list. "" at
// an end of the list.
type Neighbours struct {
	Previous string `json:"previous,omitempty"`
	Next     string `json:"next,omitempty"`
	// Position is the place in the list from 1, and Total its length. Position
	// is 0 when the finding is not in the list, or when the list is longer
	// than MaxTotal.
	Position int          `json:"position,omitempty"`
	Total    FindingTotal `json:"total,omitzero"`
}

// ExportFormat is a format of the finding export.
type ExportFormat string

const (
	ExportCSV  ExportFormat = "csv"
	ExportXLSX ExportFormat = "xlsx"
	ExportJSON ExportFormat = "json"
)

// ExportOptions say how an export is written.
type ExportOptions struct {
	Format ExportFormat
	// Columns are the names of the columns, in their order. Empty means all:
	// see ExportColumns.
	Columns []string
	// Begin is called once with the number of rows, before the first byte is
	// written. A handler can still set headers there, for example a file name
	// with the number in it: a CSV file has no place that could state it.
	Begin func(rows int)
}

// Findings shows the tracked findings and takes what people add to them.
// Reading needs viewer, Change and CheckAgain need operator.
// internal/console/core implements it.
//
//console:service
type Findings interface {
	List(ctx context.Context, p Principal, f FindingFilter, sort FindingSort, order Order, page Page) (List[Finding], error)
	ByDetection(ctx context.Context, p Principal, f FindingFilter, page Page) (List[DetectionGroup], error)
	ByMachine(ctx context.Context, p Principal, f FindingFilter, page Page) (List[MachineGroup], error)
	// First returns the most urgent findings for each of some machines or
	// detections, for example those of one page of ByMachine. It takes at most
	// MaxPageSize ids and one question to the store for all of them.
	First(ctx context.Context, p Principal, f FindingFilter, by FindingGroup, ids []string, each int) (map[string][]Finding, error)
	// Fixes groups the findings by the update that ends them: known exploited
	// ones first, then by the number exposed. A filter without states means
	// open. Fix is one group.
	Fixes(ctx context.Context, p Principal, f FindingFilter, page Page) (List[FixGroup], error)
	Fix(ctx context.Context, p Principal, key string) (FixGroup, error)
	// WithoutUpdate is what stands below the updates: the findings of the
	// filter that no update ends, and the settings that end an exposure.
	WithoutUpdate(ctx context.Context, p Principal, f FindingFilter) (WithoutUpdate, error)
	// Gone lists the findings that left the open list since then without a fix:
	// the machine was deleted, the package is gone, the detection was retired.
	// The newest come first, at most MaxGone.
	Gone(ctx context.Context, p Principal, since time.Time) (Gone, error)
	// Count returns the number of matches in groups that add up to the total.
	// Total is one number, and stops counting at MaxTotal.
	Count(ctx context.Context, p Principal, f FindingFilter) ([]FindingCount, error)
	Total(ctx context.Context, p Principal, f FindingFilter) (FindingTotal, error)
	Get(ctx context.Context, p Principal, id string) (FindingDetail, error)
	// Neighbours finds the previous and the next finding of the list that a
	// detail page was opened from.
	Neighbours(ctx context.Context, p Principal, id string, f FindingFilter, sort FindingSort, order Order) (Neighbours, error)
	History(ctx context.Context, p Principal, id string, page Page) (List[FindingEvent], error)
	// Owners lists the owners of findings and machines, for the filter and for
	// one report per owner.
	Owners(ctx context.Context, p Principal) ([]string, error)
	// UpdateSystems lists the systems for which an update ends an open finding,
	// for the filter. Only the ecosystem, the distribution and the release of
	// each Fix are set.
	UpdateSystems(ctx context.Context, p Principal) ([]Fix, error)
	// Preview says what a selection covers, before something is done to it.
	// Selected lists its findings, the most urgent first.
	Preview(ctx context.Context, p Principal, sel FindingSelection) (SelectionPreview, error)
	Selected(ctx context.Context, p Principal, sel FindingSelection, page Page) (List[Finding], error)
	// Change sets owner, target date, note, ticket link or work state on
	// every finding of the selection and returns their number.
	Change(ctx context.Context, p Principal, sel FindingSelection, change WorkChange) (int, error)
	// CheckAgain starts a scan of the machines of the selection, with the
	// full content. The window of a schedule does not hold it back.
	CheckAgain(ctx context.Context, p Principal, sel FindingSelection) (Scan, error)
	// Export streams every match, one finding per line, and is recorded in
	// the audit log. It returns the number of rows. CSV cells that a
	// spreadsheet would run as a formula are made inert.
	Export(ctx context.Context, p Principal, f FindingFilter, opts ExportOptions, w io.Writer) (int, error)
}

// MaxTotal is where FindingTotal stops counting.
const MaxTotal = 10_000

// FindingReader reads findings. No query returns findings of a deleted
// machine, except FindingChanges.
type FindingReader interface {
	Finding(ctx context.Context, id string) (Finding, error)
	// FindingResult is the scanner's result behind the finding.
	FindingResult(ctx context.Context, id string) (*model.Finding, error)
	Findings(ctx context.Context, f FindingFilter, sort FindingSort, order Order, page Page) (List[Finding], error)
	FindingsByDetection(ctx context.Context, f FindingFilter, page Page) (List[DetectionGroup], error)
	FindingsByMachine(ctx context.Context, f FindingFilter, page Page) (List[MachineGroup], error)
	FindingsByFix(ctx context.Context, f FindingFilter, page Page) (List[FixGroup], error)
	// CountFixes counts the groups that FindingsByFix has in all.
	CountFixes(ctx context.Context, f FindingFilter) (FixCounts, error)
	// FindingsWithoutUpdate returns the groups of WithoutUpdate and the number
	// of all their findings. It has at most limit groups.
	FindingsWithoutUpdate(ctx context.Context, f FindingFilter, limit int) ([]UnfixedPart, int, error)
	// FirstFindings returns the most urgent findings of a filter for each of
	// some machines or detections, at most each of them.
	FirstFindings(ctx context.Context, f FindingFilter, by FindingGroup, ids []string, each int) (map[string][]Finding, error)
	CountFindings(ctx context.Context, f FindingFilter) ([]FindingCount, error)
	// TotalFindings counts matches up to limit.
	TotalFindings(ctx context.Context, f FindingFilter, limit int) (FindingTotal, error)
	FindingNeighbours(ctx context.Context, id string, f FindingFilter, sort FindingSort, order Order) (Neighbours, error)
	// SelectionMachines returns the enabled machines of a selection by name,
	// PreviewSelection the numbers of it.
	SelectionMachines(ctx context.Context, sel FindingSelection) ([]MachineRef, error)
	PreviewSelection(ctx context.Context, sel FindingSelection) (SelectionPreview, error)
	// FindingsOfSelection lists the findings of a selection, the most urgent
	// first.
	FindingsOfSelection(ctx context.Context, sel FindingSelection, page Page) (List[Finding], error)
	// SelectedFindings returns the ids of the open findings of a selection. A
	// large change is done in parts with them.
	SelectedFindings(ctx context.Context, sel FindingSelection) ([]string, error)
	// OpenByDetection counts the open findings of detections, those under an
	// exception included. A detection without one is not in the map.
	OpenByDetection(ctx context.Context, detectionIDs []string) (map[string]int, error)
	Owners(ctx context.Context) ([]string, error)
	UpdateSystems(ctx context.Context) ([]Fix, error)
	// FindingsOfMachine returns every finding of a machine in any state, by
	// detection id. It is the input of ApplyScan.
	FindingsOfMachine(ctx context.Context, machineID string) (map[string]Finding, error)
	// EarlierFindings names every finding of a machine, closed ones too, with
	// what a scan needs to say what became of it.
	EarlierFindings(ctx context.Context, machineID string) ([]EarlierFinding, error)
	// FindingsOn returns the findings of some detections on a machine.
	FindingsOn(ctx context.Context, machineID string, detectionIDs []string) (map[string]Finding, error)
	// FindingEvents lists the history of one finding, newest first.
	FindingEvents(ctx context.Context, findingID string, page Page) (List[FindingEvent], error)
	// FindingChanges lists events, the oldest first.
	FindingChanges(ctx context.Context, f ChangeFilter, page Page) (List[FindingChangeRow], error)
	// VersionSums adds up the findings of a machine that WithoutVersion leaves
	// out, and FixedVersions names the versions that end open findings by the
	// key of the fix.
	VersionSums(ctx context.Context, machineID string) ([]VersionSum, error)
	FixedVersions(ctx context.Context) (map[string][]string, error)
}

// EarlierFinding is a finding as the scanner has to know it.
type EarlierFinding struct {
	DetectionID string
	Origin      Origin
	Fix         Fix
	// Added is true when only a detection of the part that may only add has made it, and TookOver
	// when such a one holds it now and something else made it (scan.Earlier). Feed is true when the
	// version data has made it, also when such a detection holds it now: then only the version
	// data ends it. Closed is true when it is not open.
	Added, TookOver, Feed, Closed bool
}

// FindingWriter changes findings. Every event it writes also writes the
// spans that follow from it, in the same transaction.
type FindingWriter interface {
	// SaveFindings stores the changes that ApplyScan returned: rows, results,
	// events and spans. A finding that leaves its exception ends that one when
	// it covers nothing else, and a finding that opens is covered by an
	// exception that fits it. by is the actor of these ends and starts.
	SaveFindings(ctx context.Context, changes []FindingChange, by Actor) error
	// SweepResults deletes parts of scanner results that no finding uses any
	// more and returns their number.
	SweepResults(ctx context.Context) (int, error)
	// ChangeWork applies a change to every finding of the selection that is
	// open and returns their number.
	ChangeWork(ctx context.Context, sel FindingSelection, change WorkChange, by Actor, at time.Time) (int, error)
}
