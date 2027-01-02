// Package frozen holds the document of a report: the data that was collected
// once, from which every format is made. It is stored as JSON and is also the
// JSON format that people download, so a field that was released keeps its
// name and its meaning, and new fields are only added.
//
// The document has numbers, names and dates. It has no words of the layout:
// the page builder makes sentences from it. It never has a credential, a note
// that people wrote on a finding, the account name of an SSH address, or the
// login name of a user.
package frozen

import (
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/metrics"
	"provaset/internal/model"
)

// Format names the shape of the document.
const Format = "provaset-report/1"

// Document is a report.
type Document struct {
	Format  string          `json:"format"`
	Program string          `json:"program"`
	ID      string          `json:"id"`
	Type    core.ReportType `json:"type"`
	Title   string          `json:"title"`
	Intro   string          `json:"intro,omitempty"`
	// CoverNote is the text below the title.
	CoverNote string `json:"cover_note,omitempty"`
	// Handling says how the report may be passed on.
	Handling string `json:"handling,omitempty"`
	// Owner is set for a report about the findings of one owner.
	Owner string `json:"owner,omitempty"`
	// NoOwner is set for the one about what nobody owns.
	NoOwner bool `json:"no_owner,omitempty"`
	// Sections are the sections in their order, without the first and the
	// last one, which are always there. Columns are the chosen columns of the
	// list, none for all.
	Sections []string `json:"sections"`
	Columns  []string `json:"columns,omitempty"`
	// Items are the parts of a custom report. Sections is then empty.
	Items    []core.ReportItem `json:"items,omitempty"`
	Zone     string            `json:"zone"`
	PageSize core.PageSize     `json:"page_size"`
	Brand    Brand             `json:"brand"`
	Made     Made              `json:"made"`
	// AsOf is the moment the data was read.
	AsOf time.Time `json:"as_of"`
	// Clock is set when the clock of the server did not fit what was stored.
	Clock  core.ClockDoubt `json:"clock,omitzero"`
	Period *Period         `json:"period,omitempty"`
	Scope  Scope           `json:"scope"`

	Content  Content        `json:"content"`
	Machines MachineNumbers `json:"machines"`
	Findings FindingNumbers `json:"findings"`
	// Strict is true when a scan behind the report ran in strict mode.
	Strict bool `json:"strict"`
	// ScanDelay is the median number of days between two good scans of a
	// machine: a fix is only seen by the next one. 0 when it is not known.
	ScanDelay float64 `json:"scan_delay_days"`
	// FirstScanAt is the oldest day that Provaset knows about these machines.
	FirstScanAt time.Time `json:"first_known_at,omitzero"`

	Trend      []Day        `json:"trend,omitempty"`
	Flow       *Flow        `json:"flow,omitempty"`
	Groups     *Groups      `json:"groups,omitempty"`
	Asks       []Ask        `json:"asks,omitempty"`
	NotChecked []NotChecked `json:"not_checked,omitempty"`
	Updates    []Update     `json:"updates,omitempty"`
	Settings   []Setting    `json:"settings,omitempty"`
	Changes    []Change     `json:"changes,omitempty"`
	Compare    *Comparison  `json:"comparison,omitempty"`
	Closed     *Closed      `json:"closed,omitempty"`
	Targets    *Targets     `json:"targets,omitempty"`
	Accepted   *Accepted    `json:"accepted,omitempty"`
	Coverage   *Coverage    `json:"coverage,omitempty"`
	Evidence   *Evidence    `json:"evidence,omitempty"`
	Brief      *Brief       `json:"brief,omitempty"`
	// Work is what the types of core.ReportKinds have, and nothing else of the lists above.
	Work *Work `json:"work,omitempty"`

	// MachineList has the machines of the scope, by id. The lists name a
	// machine by its position here.
	MachineList []Machine `json:"machine_list"`
	// FindingList has the open findings of the report, the most urgent first,
	// for the types that list them.
	FindingList []Finding `json:"finding_list,omitempty"`
	// Chains are the checks behind the most urgent findings, by finding id.
	Chains map[string]Chain `json:"chains,omitempty"`
	// Scans are the scans that the rows of a custom report name, when it puts
	// rows together by them.
	Scans map[string]ScanRef `json:"scans,omitempty"`
}

// Brief is a threat brief: one flaw on the machines of the scope.
type Brief struct {
	ID       string         `json:"id"`
	Title    string         `json:"title"`
	Package  string         `json:"package,omitempty"`
	Severity model.Severity `json:"severity"`
	// Known is false when neither the content nor a list of attacks names it.
	Known bool `json:"known"`
	// Have, Unknown and Clear add up to the enabled machines of the scope.
	// NotRead are those of Unknown that no scan could read.
	Have    int                   `json:"have"`
	Unknown int                   `json:"unknown"`
	Clear   int                   `json:"clear"`
	NotRead int                   `json:"not_read"`
	Late    int                   `json:"late"`
	States  map[core.CVEState]int `json:"states"`
	// Machines has every one of them, those that have it first.
	Machines   []BriefMachine       `json:"machines"`
	WhyUnknown []BriefReason        `json:"why_unknown,omitempty"`
	Fixed      []core.FlawStatement `json:"fixed"`
	Attacks    core.AttackRecord    `json:"attacks"`
	// Links are reports of the organisation whose label allows it. LinksLeftOut
	// have a stricter label than LinksUpTo, or none. The report does not name them.
	Links        []BriefLink   `json:"links"`
	LinksLeftOut int           `json:"links_left_out"`
	LinksUpTo    core.Handling `json:"links_up_to"`
	From         string        `json:"links_from,omitempty"`
}

// BriefMachine is the answer about the flaw on one machine.
type BriefMachine struct {
	Machine   int             `json:"machine"` // position in Document.MachineList
	Platform  string          `json:"platform,omitempty"`
	Mark      model.WhyMark   `json:"has_it"`
	Answer    model.WhyAnswer `json:"answer"`
	State     core.CVEState   `json:"state,omitempty"`
	Reason    string          `json:"reason"`
	Package   string          `json:"package,omitempty"`
	Installed string          `json:"installed_version,omitempty"`
	Fixed     string          `json:"fixed_version,omitempty"`
	Finding   string          `json:"finding_id,omitempty"`
	DueAt     time.Time       `json:"due_at,omitzero"`
	Late      bool            `json:"late,omitempty"`
	Work      core.WorkState  `json:"work_state,omitempty"`
	// Applies is the answer to "does it apply here", Why its reason. Trouble, Paused and
	// ReadAt say how old the answer is. A brief of before has none of them.
	Applies core.Answer  `json:"applies,omitempty"`
	Why     string       `json:"why,omitempty"`
	Trouble core.Trouble `json:"trouble,omitempty"`
	Paused  bool         `json:"paused,omitempty"`
	ReadAt  time.Time    `json:"read_at,omitzero"`
}

// BriefReason is why nothing is known about some machines.
type BriefReason struct {
	Reason   string `json:"reason"`
	Machines int    `json:"machines"`
}

// BriefLink is a link to a report of the organisation.
type BriefLink struct {
	Title    string        `json:"title"`
	URL      string        `json:"url"`
	Kind     core.LinkKind `json:"kind"`
	Day      time.Time     `json:"day,omitzero"`
	Owner    string        `json:"owner,omitempty"`
	Handling core.Handling `json:"handling,omitempty"`
}

// Brand is the sender of the report as it was when the report was made.
type Brand struct {
	Name        string `json:"name"`
	PreparedFor string `json:"prepared_for,omitempty"`
	PreparedBy  string `json:"prepared_by,omitempty"`
	Contact     string `json:"contact,omitempty"`
	Footer      string `json:"footer,omitempty"`
	Accent      string `json:"accent,omitempty"`
	HideProduct bool   `json:"hide_product,omitempty"`
	LogoType    string `json:"logo_type,omitempty"`
	Logo        []byte `json:"logo,omitempty"`
}

// Made says how the report came to be.
type Made struct {
	Trigger core.ScanTrigger `json:"trigger"`
	Plan    string           `json:"plan,omitempty"`
	By      string           `json:"by,omitempty"` // display name
}

// Period is the time the report covers. To is exclusive. State numbers "at the
// start" are those just before From.
type Period struct {
	Kind     core.PeriodKind `json:"kind"`
	From     time.Time       `json:"from"`
	To       time.Time       `json:"to"`
	FromScan string          `json:"from_scan,omitempty"`
	ToScan   string          `json:"to_scan,omitempty"`
}

// Scope says in the words of the definition what was selected.
type Scope struct {
	Machines   []string        `json:"machines,omitempty"` // names
	Tags       []string        `json:"tags,omitempty"`
	Owners     []string        `json:"owners,omitempty"`
	Verdicts   []model.Verdict `json:"verdicts,omitempty"`
	Priorities []model.Level   `json:"priorities,omitempty"`
	KEVOnly    bool            `json:"kev_only,omitempty"`
	// Picked is set when somebody chose the content one by one.
	Picked *Picked `json:"picked,omitempty"`
}

// Picked says what somebody chose one by one: numbers, and names where there
// are few.
type Picked struct {
	Findings   int      `json:"findings,omitempty"`
	Machines   int      `json:"machines,omitempty"`
	Detections []string `json:"detections,omitempty"`
	Updates    []string `json:"updates,omitempty"` // package and system
	// Gone counts findings and machines that were picked and do not exist any
	// more, or are outside of the scope.
	Gone int `json:"gone,omitempty"`
	// Closed counts findings that were picked and are not open any more.
	Closed int `json:"closed,omitempty"`
}

// ScanRef is a scan that rows are put together by.
type ScanRef struct {
	At      time.Time `json:"at"`
	Content int64     `json:"content_version"`
}

// Content is the detection content that the console used then.
type Content struct {
	Known       bool      `json:"known"`
	Version     int64     `json:"version"`
	GeneratedAt time.Time `json:"generated_at,omitzero"`
	Stale       bool      `json:"stale"`
	Loaded      int       `json:"detections_loaded"`
	Skipped     int       `json:"detections_skipped"`
	// ScanVersions are the content versions of the last good scans, the
	// newest first. More than one means that some machines wait for a scan
	// with the present content.
	ScanVersions []int64 `json:"scan_versions,omitempty"`
	// AttacksMissing says why the lists about attacks give no answer, "" when they do and
	// in a report from before. A number of flaws that attackers use is not a zero then.
	AttacksMissing string `json:"attacks_missing,omitempty"`
	// Feeds is how many lists of version data there are, and ApprovedBy who approved one of
	// them. Both are for the reports of core.ReportKinds.
	Feeds      int      `json:"version_lists,omitempty"`
	ApprovedBy []string `json:"version_lists_approved_by,omitempty"`
}

// CheckedDays is how old a good scan can be for a machine to count as checked.
const CheckedDays = core.FreshDays

// MachineState says whether the report can speak about a machine.
type MachineState string

const (
	// Checked: the last scan worked and is at most CheckedDays old.
	Checked MachineState = "checked"
	// Failed: the last scan failed, an earlier one worked.
	Failed MachineState = "failed"
	// Late: the last scan worked and is older than that.
	Late MachineState = "late"
	// Never: no scan of the machine ever worked.
	Never MachineState = "never"
	// Off: somebody switched the machine off.
	Off MachineState = "off"
)

// MachineNumbers add up: InScope = Checked + Failed + Late + Never + Off.
type MachineNumbers struct {
	InScope int `json:"in_scope"`
	Checked int `json:"checked"`
	Failed  int `json:"failed"`
	Late    int `json:"late"`
	Never   int `json:"never"`
	Off     int `json:"off"`
	// Reduced counts checked machines of which some facts could not be read.
	// The version of a web server is one of them.
	Reduced int `json:"reduced"`
	// VersionGaps counts checked machines of which the version data leaves
	// something open. NoVersionData are those of them without any, Unsupported
	// those whose release gets no security fixes any more, Unread those whose
	// packages or release could not be read, and Undecided web addresses whose
	// server did not show every detection a version.
	VersionGaps int `json:"with_version_gaps"`
	Unread      int `json:"unread_packages"`
	Undecided   int `json:"undecided_web"`
	// Restart counts checked machines with Machine.Restart.
	Restart       int `json:"waiting_for_restart"`
	NoVersionData int `json:"without_version_data"`
	Unsupported   int `json:"unsupported"`
	// NotPicked are machines of the scope that nobody picked. They are in no
	// other number.
	NotPicked int `json:"not_picked,omitempty"`
	// Containers counts checked machines with Machine.Containers.
	Containers int `json:"with_containers"`
}

// Enabled is the number of machines that should be checked.
func (n MachineNumbers) Enabled() int { return n.InScope - n.Off }

// NotChecked is the number of enabled machines that the report cannot speak
// about.
func (n MachineNumbers) NotChecked() int { return n.Failed + n.Late + n.Never }

// FindingNumbers count findings of the scope. The verdicts are shown verdicts.
type FindingNumbers struct {
	// Open are the open findings in the report. Accepted and FalseAlarms are
	// those under an exception, on their own.
	Open        int `json:"open"`
	Accepted    int `json:"accepted"`
	FalseAlarms int `json:"false_alarms"`
	// LeftOut are open findings of the scope that a filter of the report
	// leaves out, LeftOutExposed those of them that are exposed.
	LeftOut        int `json:"left_out"`
	LeftOutExposed int `json:"left_out_exposed"`
	// NotPicked are open findings of the scope that are not among those that
	// somebody chose one by one. They are not in LeftOut.
	NotPicked        int `json:"not_picked,omitempty"`
	NotPickedExposed int `json:"not_picked_exposed,omitempty"`
	// The numbers below are about Open. Applies says for how many of them the last scan found
	// that they apply on their machine, as the pages do. All are 0 in a report from before.
	Applies    core.AnswerCounts `json:"applies,omitzero"`
	ByVerdict  []VerdictNumbers  `json:"by_verdict"`
	Exposed    int               `json:"exposed"`
	ByVersion  int               `json:"exposed_by_version"`
	KEV        int               `json:"known_exploited"`
	ExposedKEV int               `json:"exposed_known_exploited"`
	ExposedOn  int               `json:"exposed_on_machines"`
	OpenOn     int               `json:"open_on_machines"`
	// Ended are those of Exposed that are no flaw: a release, a program or a device gets no
	// security fixes any more. 0 in a report from before.
	Ended int `json:"exposed_without_support,omitempty"`
	// ExposedUnread are those of Exposed that only a check says which no person has read.
	ExposedUnread int `json:"exposed_not_reviewed,omitempty"`
	// UsedFlaws are the flaws of KEV, each counted once. UsedOn are the machines
	// that have one of them: UsedProven where it is exposed, the others by their
	// version. On UsedMaybe more machines nobody can tell. All are 0 in a report
	// that was made before these numbers were kept.
	UsedFlaws  int `json:"used_flaws,omitempty"`
	UsedOn     int `json:"used_on_machines,omitempty"`
	UsedProven int `json:"used_exposed_on_machines,omitempty"`
	UsedMaybe  int `json:"used_unknown_on_machines,omitempty"`
	// UsedLost are those of UsedOn that were not checked.
	UsedLost    int `json:"used_on_machines_not_checked,omitempty"`
	Overdue     int `json:"overdue"`
	OverdueExp  int `json:"overdue_exposed"`
	OldChecks   int `json:"on_machines_not_checked"`
	NotReviewed int `json:"not_reviewed"`
	FromFeed    int `json:"from_version_data"`
	// Summed are open findings that are exposed by version alone and that are
	// too many to list. Every number about the present has them. No list of
	// findings, and nothing about the past, has them.
	Summed       int      `json:"only_counted,omitempty"`
	BatchReviews []string `json:"batch_reviews,omitempty"`
}

// VerdictNumbers are the open findings of one verdict by priority, in the
// order of model.Levels.
type VerdictNumbers struct {
	Verdict model.Verdict `json:"verdict"`
	Total   int           `json:"total"`
	Levels  []int         `json:"by_priority"`
}

// Machine is a machine of the scope.
type Machine struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Kind       core.AccessKind  `json:"access_kind"`
	Address    string           `json:"address"` // without the account
	Tags       []string         `json:"tags"`
	Owner      string           `json:"owner,omitempty"`
	Importance core.Importance  `json:"importance"`
	OS         string           `json:"os,omitempty"`
	State      MachineState     `json:"state"`
	Reason     string           `json:"reason,omitempty"` // why it was not checked, in words
	LastScan   time.Time        `json:"last_scan_at,omitzero"`
	LastGood   time.Time        `json:"last_good_scan_at,omitzero"`
	Access     core.AccessLevel `json:"access,omitempty"`
	Unknown    []string         `json:"facts_not_read,omitempty"`
	Lost       []string         `json:"facts_lost,omitempty"`
	Since      time.Time        `json:"access_since,omitzero"`
	AddedAt    time.Time        `json:"added_at"`
	RemovedAt  time.Time        `json:"removed_at,omitzero"`
	Open       int              `json:"open_findings"`
	Checks     *Checks          `json:"checks,omitempty"`
	// VersionState says how far the version data covers the machine, after the
	// last good scan, and VersionGap in words what it leaves open. A machine
	// with a gap can have flaws that no list here names.
	VersionState core.VersionState `json:"version_state,omitempty"`
	EndOfSupport string            `json:"end_of_support,omitempty"`
	VersionGap   string            `json:"version_gap,omitempty"`
	// Restart says what ran since before its update at the last good scan. A
	// finding can be closed there and the old code still runs.
	Restart string `json:"waits_for_restart,omitempty"`
	// Containers says how many containers ran there at the last good scan, or
	// that nobody knows. Their software was not checked.
	Containers string `json:"containers,omitempty"`
}

// Checks are the detections of the last good scan of a machine.
type Checks struct {
	Evaluated int `json:"evaluated"`
	Failed    int `json:"failed"`
	NotRun    int `json:"not_run"`
}

// Finding is an open finding.
type Finding struct {
	ID        string            `json:"id"`
	Machine   int               `json:"machine"` // position in Document.MachineList
	Owner     string            `json:"owner,omitempty"`
	Detection string            `json:"detection_id"`
	Title     string            `json:"title"`
	Verdict   model.Verdict     `json:"verdict"` // as it is shown
	Basis     model.Basis       `json:"basis"`
	Severity  model.Level       `json:"severity"`
	Priority  model.Level       `json:"priority"`
	KEV       bool              `json:"kev"`
	State     core.FindingState `json:"state"`
	Origin    core.Origin       `json:"origin"`
	Approved  string            `json:"approved_by,omitempty"`
	Reviewed  bool              `json:"reviewed"`
	Tier      model.Tier        `json:"tier"`
	Package   string            `json:"package,omitempty"`
	Installed string            `json:"installed_version,omitempty"`
	Fixed     string            `json:"fixed_version,omitempty"`
	Fix       core.Fix          `json:"fix"`
	FirstSeen time.Time         `json:"first_seen_at"`
	OpenedAt  time.Time         `json:"opened_at"`
	LastSeen  time.Time         `json:"last_seen_at"`
	DueAt     time.Time         `json:"due_at,omitzero"`
	DueRule   string            `json:"due_rule,omitempty"`
	Until     time.Time         `json:"accepted_until,omitzero"`
	Reopened  int               `json:"reopened"`
	Work      core.WorkState    `json:"work_state,omitempty"`
	LastScan  string            `json:"last_scan_id,omitempty"`
	// NotRun says why the last scan of the machine did not check it.
	NotRun string `json:"not_checked_reason,omitempty"`
}

// Overdue is the number of days of the calendar that the target date has passed, and
// false when it has not, or when there is none.
func (f Finding) Overdue(d *Document) (int, bool) {
	if f.State != core.FindingOpen || f.DueAt.IsZero() || f.DueAt.After(d.AsOf) {
		return 0, false
	}
	return d.DaysBetween(f.DueAt, d.AsOf), true
}

// zones keeps the zones that were read: a list asks for one in every line.
var zones sync.Map

// Location is the zone of the report.
func (d *Document) Location() *time.Location {
	if z, ok := zones.Load(d.Zone); ok {
		return z.(*time.Location)
	}
	z, err := time.LoadLocation(d.Zone)
	if err != nil {
		z = time.UTC
	}
	zones.Store(d.Zone, z)
	return z
}

// DaysBetween counts the days of the calendar between two times, as DaysLeft does: a date
// has the same distance on a page, in a document and in a list.
func (d *Document) DaysBetween(from, to time.Time) int { return DaysLeft(from, to, d.Location()) }

// Days is the number of whole days between two moments.
func Days(from, to time.Time) int {
	if to.Before(from) {
		return 0
	}
	return int(to.Sub(from) / (24 * time.Hour))
}

// DaysLeft is the number of days of the calendar from one date to another, as every page
// of the console counts them: from Thursday evening to Friday morning it is one.
func DaysLeft(from, to time.Time, loc *time.Location) int {
	day := func(t time.Time) time.Time {
		y, m, d := t.In(loc).Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	}
	return max(int(day(to).Sub(day(from))/(24*time.Hour)), 0)
}

// The chain of checks behind a verdict is a rule of core, and the page of a
// finding shows the same one.
type (
	Chain = core.Chain
	Link  = core.ChainLink
	Read  = core.ChainRead
)

// Kinds and outcomes of a link.
const (
	LinkVersion    = core.LinkVersion
	LinkCondition  = core.LinkCondition
	LinkMitigation = core.LinkMitigation

	OutcomeHolds   = core.ChainHolds
	OutcomeNone    = core.ChainNone
	OutcomeOpen    = core.ChainOpen
	OutcomeStops   = core.ChainStops
	OutcomeUnknown = core.ChainUnknown
)

// Day is one day of a trend.
type Day struct {
	Day     core.Day `json:"day"`
	Open    int      `json:"open"`
	Exposed int      `json:"exposed"`
	// Machines is how many enabled machines there were, NotChecked how many of
	// them had no good last scan at the end of the day.
	Machines   int `json:"machines"`
	NotChecked int `json:"not_checked"`
	// Content is the version of the first scan with new content on that day.
	Content int64 `json:"new_content_version,omitempty"`
}

// Pair is a number of findings, and how many of them are exposed.
type Pair struct {
	All     int `json:"all"`
	Exposed int `json:"exposed"`
}

// Steps of a flow.
const (
	StepNew         = "new_on_machine"
	StepFirstScan   = "first_scan"
	StepContent     = "new_by_content"
	StepReadable    = "new_by_access"
	StepReopened    = "reopened"
	StepAcceptEnded = "exception_ended"
	StepVerdict     = "changed"
	StepClosed      = "resolved"       // a scan read a version without the flaw
	StepGone        = "resolved_other" // closed without that proof
	StepAccepted    = "accepted"
	StepFalseAlarm  = "false_alarm"
	StepRetired     = "retired"
	StepRemoved     = "machine_removed"
)

// Flow leads from the open findings at the start of the period to those at
// its end: Start plus every step is End.
type Flow struct {
	Start Pair   `json:"start"`
	Steps []Step `json:"steps"`
	End   Pair   `json:"end"`
}

// Step is what one kind of change did to the numbers.
type Step struct {
	Kind string `json:"kind"`
	Pair
	// Findings is how many changes of the kind there were. It can be more than
	// the difference in All: a finding that is closed while its risk is
	// accepted was not among the open ones.
	Findings int `json:"findings"`
}

// Get returns the step of a kind.
func (f *Flow) Get(kind string) Step {
	if f != nil {
		for _, s := range f.Steps {
			if s.Kind == kind {
				return s
			}
		}
	}
	return Step{Kind: kind}
}

// Groups are the numbers by owner, or by tag when nobody has an owner.
type Groups struct {
	By   string  `json:"by"` // "owner" or "tag"
	Rows []Group `json:"rows"`
}

// Group is one owner or tag. Its machines are in one of four numbers.
type Group struct {
	Name     string `json:"name"` // "" for machines without one
	Machines int    `json:"machines"`
	Exposed  int    `json:"machines_exposed"`
	// ByVersion are those with an old version and no exposed finding, and Open
	// all others with an open finding. A report from before this number was kept
	// has them all in Open.
	ByVersion  int `json:"machines_exposed_by_version,omitempty"`
	Open       int `json:"machines_with_other_findings"`
	Nothing    int `json:"machines_nothing_open"`
	NotChecked int `json:"machines_not_checked"`
	Off        int `json:"machines_off,omitempty"`
	// ExposedFindings and Late count findings.
	ExposedFindings int `json:"findings_exposed"`
	Late            int `json:"findings_late"`
}

// AskKind is a rule by which a report asks for a decision.
type AskKind string

const (
	// AskOwner is about exposed machines that have no owner.
	AskOwner AskKind = "owner"
	// AskDate is about the owner with the most machines that are exposed through a
	// flaw that attackers use, and then with the most findings that are late.
	AskDate AskKind = "date"
	// AskAccess is about the owner with the most machines that were not checked.
	AskAccess AskKind = "access"
)

// Ask is a decision that the report asks for.
type Ask struct {
	Kind  AskKind `json:"kind"`
	Owner string  `json:"owner,omitempty"`
	// Machines are those that the rule is about, Of all machines of the owner.
	Machines int `json:"machines"`
	Of       int `json:"of_machines,omitempty"`
	// Late are exposed findings past their due date.
	Late int `json:"late,omitempty"`
	// Since is when the oldest of the findings was first seen.
	Since time.Time `json:"since,omitzero"`
	// Why is the state that most of the machines are in, for AskAccess. An access that
	// works needs no repair, only a scan. It is empty in a report from before.
	Why MachineState `json:"why,omitempty"`
}

// NotChecked are the machines that were not checked for one reason.
type NotChecked struct {
	Reason   string    `json:"reason"`
	Machines []int     `json:"machines"`
	Oldest   time.Time `json:"oldest_good_scan_at,omitzero"`
}

// Update is what ends some findings: a package version, a setting, or
// nothing that is known.
type Update struct {
	Fix      core.Fix `json:"fix"`
	Version  string   `json:"fixed_version,omitempty"`
	Versions []string `json:"versions,omitempty"` // when they cannot be compared
	Pair
	ByVersion int             `json:"exposed_by_version"`
	KEV       bool            `json:"kev"`
	Unread    bool            `json:"unread,omitempty"` // only detections that no person has read name it
	Priority  model.Level     `json:"priority"`
	DueAt     time.Time       `json:"due_at,omitzero"`
	Owners    []string        `json:"owners"` // "" for none, the one with most findings first
	Machines  []UpdateMachine `json:"machines"`
}

// Setting ends the exposure of some findings and leaves the flaw where it is.
type Setting struct {
	Detection string `json:"detection_id"`
	Title     string `json:"title"`
	Text      string `json:"text"` // the words of the detection
	// Automatic is true when no person has read it. Text then says so, and not what it names.
	Automatic bool `json:"automatic,omitempty"`
	Machines  int  `json:"machines"`
	// Update is true when there is a fixed version as well.
	Update bool `json:"update_exists"`
}

// UpdateMachine is one machine that needs an update.
type UpdateMachine struct {
	Machine   int    `json:"machine"`
	Installed string `json:"installed_version,omitempty"`
	Pair
	ByVersion  int         `json:"exposed_by_version"`
	KEV        bool        `json:"kev"`
	Priority   model.Level `json:"priority"`
	Owner      string      `json:"owner,omitempty"`
	DueAt      time.Time   `json:"due_at,omitzero"`
	Detections []string    `json:"detection_ids"`
}

// Change is one line of the report of changes.
type Change struct {
	Kind      string    `json:"kind"` // a step of the flow, or "not_comparable"
	At        time.Time `json:"at,omitzero"`
	Finding   string    `json:"finding_id"`
	Machine   int       `json:"machine"`
	Owner     string    `json:"owner,omitempty"`
	Detection string    `json:"detection_id"`
	Title     string    `json:"title"`
	Package   string    `json:"package,omitempty"`
	KEV       bool      `json:"kev"`
	// Before is the state before the change, After the one after it.
	Before *State     `json:"before,omitempty"`
	After  State      `json:"after"`
	Cause  core.Cause `json:"cause,omitempty"`
	Reason string     `json:"reason,omitempty"`
	By     string     `json:"by,omitempty"` // display name
	Until  time.Time  `json:"until,omitzero"`
	// ClosedBefore is when a finding that came back had been closed.
	ClosedBefore time.Time `json:"closed_before,omitzero"`
	FirstSeen    time.Time `json:"first_seen_at,omitzero"`
	Scan         string    `json:"scan_id,omitempty"`
	Fixed        string    `json:"fixed_version,omitempty"`
}

// ChangeNotComparable marks a finding on a machine that was not checked at
// the end of the period.
const ChangeNotComparable = "not_comparable"

// State is what the history knows about a finding at a moment.
type State struct {
	Verdict   model.Verdict `json:"verdict"`
	Priority  model.Level   `json:"priority"`
	Installed string        `json:"installed_version,omitempty"`
}

// Comparison says what differs between the two ends of the period apart from
// the findings.
type Comparison struct {
	ContentBefore  int64 `json:"content_before,omitempty"`
	ContentAfter   int64 `json:"content_after,omitempty"`
	StrictBefore   bool  `json:"strict_before"`
	StrictAfter    bool  `json:"strict_after"`
	CheckedBefore  int   `json:"checked_before"`
	CheckedAfter   int   `json:"checked_after"`
	LostSince      []int `json:"checked_then_not_now,omitempty"`
	NotThen        []int `json:"not_checked_then,omitempty"`
	Added          []int `json:"added,omitempty"`
	Removed        []int `json:"removed,omitempty"`
	ReadLess       []int `json:"read_less,omitempty"`
	Unchanged      int   `json:"unchanged"`
	ByNewDetection int   `json:"found_by_new_detection"`
}

// Same reports whether nothing differs.
func (c Comparison) Same() bool {
	return c.ContentBefore == c.ContentAfter && c.StrictBefore == c.StrictAfter && len(c.LostSince)+len(c.NotThen)+len(c.Added)+len(c.Removed)+len(c.ReadLess) == 0
}

// Closed are the findings that were closed in the period.
type Closed struct {
	// Rows are episodes that ended, the last one first: fixed ones and others.
	Rows  []ClosedRow   `json:"rows"`
	Curve metrics.Curve `json:"survival"`
	Times []CloseTimes  `json:"times"`
}

// CloseTimes are the days open of the closed findings of one priority. They
// leave out what is still open, and a report never shows them alone.
type CloseTimes struct {
	Name   string  `json:"name"` // "kev", a priority, or "all"
	Closed int     `json:"closed"`
	Open   int     `json:"still_open"`
	Median float64 `json:"median_days"`
	P90    float64 `json:"p90_days"`
}

// ClosedRow is one episode that ended.
type ClosedRow struct {
	Finding   string        `json:"finding_id"`
	Machine   int           `json:"machine"`
	Owner     string        `json:"owner,omitempty"`
	Detection string        `json:"detection_id"`
	Title     string        `json:"title"`
	Package   string        `json:"package,omitempty"`
	Source    string        `json:"source_package,omitempty"`
	Verdict   model.Verdict `json:"verdict"`
	Priority  model.Level   `json:"priority"`
	KEV       bool          `json:"kev"`
	Before    string        `json:"installed_before,omitempty"`
	After     string        `json:"installed_after,omitempty"`
	Fixed     string        `json:"fixed_version,omitempty"`
	FirstSeen time.Time     `json:"first_seen_at"`
	OpenedAt  time.Time     `json:"opened_at"`
	ClosedAt  time.Time     `json:"closed_at"`
	Days      int           `json:"days_open"`
	DueAt     time.Time     `json:"due_at,omitzero"`
	End       core.SpanEnd  `json:"end_reason"`
	Scan      string        `json:"closing_scan_id,omitempty"`
	// Accepted is true when a risk was accepted or a false alarm called while
	// it was closed. Again is when it came back later.
	Accepted bool      `json:"under_exception,omitempty"`
	Again    time.Time `json:"open_again_at,omitzero"`
}

// Met says whether the target date was met. known is false without a date.
func (r ClosedRow) Met() (met, known bool) {
	return !r.ClosedAt.After(r.DueAt), !r.DueAt.IsZero()
}

// Targets are the numbers about target dates.
type Targets struct {
	// Policies are those that were in force in the period, the newest first.
	Policies []Policy `json:"policies"`
	// Matrix has one row per priority, known exploited ones apart, and one
	// cell per importance of a machine: high, normal, low.
	Matrix []TargetRow `json:"matrix"`
	Met    int         `json:"met"`
	Cases  int         `json:"cases"`
	// NoFix counts dates of findings that left without a fix. They are in no
	// other number.
	NoFix int `json:"left_without_fix"`
	// NoDate counts open findings without a target date.
	NoDate int   `json:"open_without_date"`
	Ages   []Age `json:"ages"`
	// LateUnconfirmed counts late findings on machines that were not checked.
	LateUnconfirmed int `json:"late_not_confirmed"`
	// ClosedRows are findings whose date lay in the period and that were
	// closed, for the list.
	ClosedRows []ClosedRow `json:"closed,omitempty"`
}

// Policy is one version of the rules.
type Policy struct {
	Version int64             `json:"version"`
	Off     bool              `json:"off"`
	Rules   []core.TargetRule `json:"rules"`
	From    time.Time         `json:"valid_from"`
	SetBy   string            `json:"set_by,omitempty"`
}

// TargetRow is one line of the matrix.
type TargetRow struct {
	Name  string       `json:"name"` // "kev" or a priority
	Days  []int        `json:"days"` // the targets that these findings had
	Cells []TargetCell `json:"cells"`
}

// TargetCell counts the target dates that lay in the period.
type TargetCell struct {
	Importance core.Importance `json:"importance"`
	Cases      int             `json:"cases"`
	Met        int             `json:"met"`
	OpenLate   int             `json:"open_and_late"`
	Median     float64         `json:"median_days"` // of those that were closed
	Closed     int             `json:"closed"`
}

// Age is a band of days since a finding was first seen.
type Age struct {
	From int `json:"from_days"`
	To   int `json:"to_days,omitempty"` // 0: no upper bound
	Pair
}

// Accepted is what the report of accepted risks shows.
type Accepted struct {
	Exceptions []Exception `json:"exceptions"`
	Renewed    []Renewed   `json:"renewed,omitempty"`
}

// Exception is an accepted risk or a false alarm.
type Exception struct {
	ID        string              `json:"id"`
	Kind      core.ExceptionKind  `json:"kind"`
	Scope     core.ExceptionScope `json:"scope"`
	Machine   string              `json:"machine,omitempty"`
	Tag       string              `json:"tag,omitempty"`
	Detection string              `json:"detection_id"`
	Title     string              `json:"title,omitempty"`
	Package   string              `json:"package,omitempty"`
	Reason    string              `json:"reason"`
	By        string              `json:"created_by"`
	At        time.Time           `json:"created_at"`
	Until     time.Time           `json:"until"`
	Covers    int                 `json:"findings_covered"`
	Worst     model.Verdict       `json:"worst_verdict,omitempty"`
	KEV       bool                `json:"kev"`
	Extended  int                 `json:"extended"`
	Earlier   int                 `json:"accepted_before"`
	EndedAt   time.Time           `json:"ended_at,omitzero"`
	EndedBy   string              `json:"ended_by,omitempty"`
	End       core.EndReason      `json:"end_reason,omitempty"`
}

// InForce reports whether the exception counts at a moment.
func (x Exception) InForce(at time.Time) bool { return x.EndedAt.IsZero() && x.Until.After(at) }

// Renewed is a risk that was accepted more than once.
type Renewed struct {
	Machine   string    `json:"machine,omitempty"`
	Tag       string    `json:"tag,omitempty"`
	Detection string    `json:"detection_id"`
	Title     string    `json:"title,omitempty"`
	Times     int       `json:"times"`
	Since     time.Time `json:"since"`
	Until     time.Time `json:"until"`
	Days      int       `json:"days_accepted"`
}

// Coverage is what the report about coverage shows besides the machines.
type Coverage struct {
	// Bands are the weeks or months of the calendar, Marks one text per
	// machine of MachineList with one letter per band.
	ByMonth bool        `json:"by_month"`
	Bands   []time.Time `json:"bands"`
	Marks   []string    `json:"marks"`
	// Platforms are releases with findings of the verdict version_unknown.
	Platforms []Platform `json:"platforms,omitempty"`
	// VersionGaps are systems of checked machines that the version data does
	// not cover, or not any more.
	VersionGaps []VersionGap  `json:"version_gaps,omitempty"`
	Content     ContentDetail `json:"content"`
	Strangers   []Stranger    `json:"not_in_inventory,omitempty"`
	Searches    []Search      `json:"searches,omitempty"`
}

// Letters of Coverage.Marks.
const (
	MarkGood   = 'g' // at least one good scan
	MarkFailed = 'f' // every scan failed
	MarkNoScan = 'n' // no scan was tried
	MarkAbsent = '-' // the machine was not in the list, or switched off
)

// Platform is a release without version rows.
type Platform struct {
	OS       string `json:"os"`
	Machines int    `json:"machines"`
	Findings int    `json:"version_unknown"`
}

// VersionGap is what the version data leaves open on the machines of one
// system.
type VersionGap struct {
	OS       string `json:"os"`
	Machines int    `json:"machines"`
	Text     string `json:"text"`
}

// ContentDetail counts the detections of the content.
type ContentDetail struct {
	Reviewed    int `json:"reviewed"`
	NotReviewed int `json:"not_reviewed"`
	LabTested   int `json:"lab_tested"`
	FromOutside int `json:"check_web_addresses"`
}

// Stranger is an address that a discovery saw and that is no known machine.
type Stranger struct {
	Address string    `json:"address"`
	Name    string    `json:"name,omitempty"`
	Ports   []int     `json:"open_ports"`
	SeenAt  time.Time `json:"seen_at"`
}

// Search is a discovery whose result was used.
type Search struct {
	Network string    `json:"network"`
	At      time.Time `json:"at"`
	Found   int       `json:"found"`
}

// Evidence describes the files of an evidence pack.
type Evidence struct {
	Files []File `json:"files"`
	// The numbers of findings.csv: OpenAtEnd + Accepted + FalseAlarms + Closed
	// + LeftWithoutFix = Findings.
	Findings       int    `json:"findings"`
	OpenAtEnd      int    `json:"open_at_end"`
	Accepted       int    `json:"accepted"`
	FalseAlarms    int    `json:"false_alarms"`
	Closed         int    `json:"closed"`
	LeftWithoutFix int    `json:"left_without_fix"`
	Scans          int    `json:"scans"`
	ScansWithError int    `json:"scans_with_errors"`
	Weeks          []Week `json:"weeks"`
	RemovedInTime  []int  `json:"machines_removed,omitempty"`
}

// File is one file of the pack.
type File struct {
	Name   string `json:"name"`
	What   string `json:"what"`
	Rows   int    `json:"rows"` // -1 for a file without rows
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Week counts the scans that began in a week.
type Week struct {
	Monday time.Time `json:"monday"`
	Good   int       `json:"completed"`
	Errors int       `json:"with_failed_machines"`
}
