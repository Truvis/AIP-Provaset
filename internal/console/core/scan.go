package core

import (
	"context"
	"fmt"
	"io"
	"time"

	"provaset/internal/model"
	"provaset/internal/policy"
)

// ScanTrigger says what started a scan.
type ScanTrigger string

const (
	TriggerManual   ScanTrigger = "manual"
	TriggerSchedule ScanTrigger = "schedule"
	TriggerAPI      ScanTrigger = "api"
)

// ScanState is the state of a scan (CONSOLE.md section 7).
type ScanState string

const (
	ScanQueued    ScanState = "queued"
	ScanRunning   ScanState = "running"
	ScanCompleted ScanState = "completed"
	// ScanCompletedWithErrors: at least one machine failed and at least one
	// did not.
	ScanCompletedWithErrors ScanState = "completed_with_errors"
	ScanFailed              ScanState = "failed"
	ScanCancelled           ScanState = "cancelled"
	// ScanInterrupted: the process ended during the scan. Set at the next
	// start, never resumed silently.
	ScanInterrupted ScanState = "interrupted"
)

// ScanStates returns every state in the order a scan can pass them.
func ScanStates() []ScanState {
	return []ScanState{ScanQueued, ScanRunning, ScanCompleted, ScanCompletedWithErrors, ScanFailed, ScanCancelled, ScanInterrupted}
}

// Ended reports whether the state is final.
func (s ScanState) Ended() bool { return s != ScanQueued && s != ScanRunning }

// TargetState is the state of one machine in a scan.
type TargetState string

const (
	TargetQueued      TargetState = "queued"
	TargetRunning     TargetState = "running"
	TargetCompleted   TargetState = "completed"
	TargetFailed      TargetState = "failed"
	TargetCancelled   TargetState = "cancelled"
	TargetInterrupted TargetState = "interrupted"
	// TargetSkipped: the window of the schedule was over before the machine
	// was started. Nothing about it is known, as after a cancel.
	TargetSkipped TargetState = "skipped"
)

// ScanKind says what a run does.
type ScanKind string

const (
	// KindScan evaluates the whole content.
	KindScan ScanKind = "scan"
	// KindAccess only checks what can be read. It makes no finding.
	KindAccess ScanKind = "access"
)

// Ended reports whether the state is final.
func (s TargetState) Ended() bool { return s != TargetQueued && s != TargetRunning }

// Scan is one run over one or more machines.
type Scan struct {
	ID          string      `json:"id"`
	Kind        ScanKind    `json:"kind"`
	Trigger     ScanTrigger `json:"trigger"`
	RequestedBy Actor       `json:"requested_by"`
	// Scope is what somebody asked for. It names the scan in a list.
	Scope ScanScope `json:"scope"`
	// ScheduleID is set when a schedule started the scan and still exists.
	ScheduleID string    `json:"schedule_id,omitempty"`
	State      ScanState `json:"state"`
	// Strict is the mode the scan ran in, also when stale content forced it.
	Strict bool `json:"strict"`
	// Care is how much it asks of a machine, "" for normal.
	Care CareProfile `json:"care,omitempty"`
	// The content the scan used. Zero until it has started.
	ContentVersion int64  `json:"content_version"`
	ContentKeyID   string `json:"content_key_id,omitempty"`
	ContentStale   bool   `json:"content_stale"`
	// Counts are those of the scan report. Exposed includes what is exposed by
	// version alone, and ByVersion says how many of them that are.
	Counts    model.Counts `json:"counts"`
	ByVersion int          `json:"exposed_by_version"`
	// NewExposed and NewKEV add up what the machines have in ScanTarget.New.
	NewExposed int `json:"new_exposed"`
	NewKEV     int `json:"new_known_exploited"`
	// Opened counts the findings that the scan opened or opened again, with
	// whatever verdict, Closed those that it closed.
	Opened int `json:"opened"`
	Closed int `json:"closed"`
	// Things is the same in things to fix, each counted once. It is nil for a scan of an
	// older version, which nobody has counted.
	Things         *ScanCount `json:"things,omitempty"`
	Machines       int        `json:"machines"`
	MachinesFailed int        `json:"machines_failed"`
	// MachinesCompared is how many were read and could be compared with the content. Without
	// one nobody knows anything new, so no number of Things is a good one.
	MachinesCompared int `json:"machines_compared"`
	// StartBefore is the latest time to start another machine. Zero means no
	// limit. MachinesSkipped is how many were left over then, and how many were stopped,
	// deleted or paused before their turn in a scan that went on with the others.
	StartBefore     time.Time `json:"start_before,omitzero"`
	MachinesSkipped int       `json:"machines_skipped"`
	// Error says why the whole scan failed, for example without content.
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	// EndedBy is who cancelled the scan.
	EndedBy Actor `json:"ended_by,omitzero"`
	// LogLevel is what somebody has chosen for the log of this scan, "" for the usual
	// level.
	LogLevel LogLevel `json:"log_level,omitempty"`
	// HasReport is false before the end and after the report was removed.
	HasReport bool `json:"has_report"`
}

// ScanCount is how many things to fix a scan has found on machines that had nothing of them,
// how many it has closed because a machine is different, and how many because only what is
// known is different: the numbers of ScanNews.
type ScanCount struct {
	New      int `json:"new"`
	Fixed    int `json:"fixed"`
	RuledOut int `json:"ruled_out"`
}

// ScanOrigin says who or what started a scan.
type ScanOrigin struct {
	Trigger ScanTrigger `json:"trigger"`
	By      Actor       `json:"by"`
	// Schedule is the name of the schedule, when it still exists.
	Schedule string `json:"schedule,omitempty"`
}

// ScanTarget is one machine in a scan.
type ScanTarget struct {
	ScanID string `json:"scan_id"`
	// Position is the place in the scan, from 0: that of the page and of the
	// report. Turn is the place in the queue, from 0.
	Position int `json:"position"`
	Turn     int `json:"-"`
	// Machine keeps the name when the machine is deleted. Its ID is then "".
	Machine MachineRef  `json:"machine"`
	Target  string      `json:"target"`
	State   TargetState `json:"state"`
	// Phase is what is being done while it runs. The engine knows it, the
	// store does not keep it. Scans fills it in.
	Phase     ScanPhase `json:"phase,omitempty"`
	Error     string    `json:"error,omitempty"`
	ErrorKind ErrorKind `json:"error_kind,omitempty"`
	// Access is full, reduced or none once the machine has ended. Facts are
	// the groups that were read, Unknown the names of facts that could not be
	// read, and Lost those that could be read at the last good scan. Each list
	// has at most MaxFactNames names, UnknownFacts is the full number.
	Access       AccessLevel `json:"access,omitempty"`
	Facts        []string    `json:"facts,omitempty"`
	UnknownFacts int         `json:"unknown_facts"`
	Unknown      []string    `json:"unknown,omitempty"`
	Lost         []string    `json:"lost,omitempty"`
	// Evaluated, Failed and WithoutProbe add up to the detections loaded.
	Evaluated    int `json:"detections_evaluated"`
	Failed       int `json:"detections_failed"`
	WithoutProbe int `json:"detections_without_probe"`
	// EvaluatedSet names the stored DetectionSet of the machine: see
	// ScanWriter.SaveDetectionSet.
	EvaluatedSet string `json:"-"`
	// Counts and ByVersion are as in Scan.
	Counts    model.Counts `json:"counts"`
	ByVersion int          `json:"exposed_by_version"`
	New       NewFindings  `json:"new"`
	// Opened and Closed are as in Scan, OS as in Machine.
	Opened int    `json:"opened"`
	Closed int    `json:"closed"`
	OS     string `json:"os,omitempty"`
	// Before is how the machine could be read when an access check of many
	// machines was asked for. It is nil in a scan.
	Before *AccessBefore `json:"before,omitempty"`
	// Used counts the exposed findings that attackers use, after a scan that checked
	// the machine. Was counts what was exposed on a machine that this scan could not
	// check, as the last good scan had left it. Both are nil when they were not
	// measured, which is so for every scan of an older version.
	Used *ExposedCounts `json:"used_in_attacks,omitempty"`
	Was  *ExposedCounts `json:"exposed_before,omitempty"`
	// Things is what the machine had to fix when the scan was done with it. It is nil when
	// the scan did not read it, and for every scan of an older version.
	Things *TargetThings `json:"things,omitempty"`
	// Owner is the one that the machine has now. Only Scans.Machines fills it.
	Owner string `json:"owner,omitempty"`
	// VersionState says how far the version data covered the machine.
	VersionState VersionState `json:"version_state,omitempty"`
	// Containers are those that the scan noticed on the machine and did not look
	// into, as in Machine.
	Containers *model.Containers `json:"containers,omitempty"`
	// Alert is the notice that the change of the access is worth, "" when the
	// machine is read as before.
	Alert      NoticeKind `json:"-"`
	StartedAt  time.Time  `json:"started_at,omitzero"`
	FinishedAt time.Time  `json:"finished_at,omitzero"`
}

// ScanTimes is how long the machines of a scan took.
type ScanTimes struct {
	// Machines have ended, good or bad. Median and Longest are in milliseconds,
	// 0 while none has.
	Machines int   `json:"machines"`
	Median   int64 `json:"median_ms"`
	Longest  int64 `json:"longest_ms"`
	// Slowest are the machines that took longest, at most MaxSlowest.
	Slowest []SlowMachine `json:"slowest"`
}

// SlowMachine is a machine with the time that it took.
type SlowMachine struct {
	Machine   MachineRef  `json:"machine"`
	Took      int64       `json:"took_ms"`
	State     TargetState `json:"state"`
	ErrorKind ErrorKind   `json:"error_kind,omitempty"`
}

// MaxSlowest is how many machines ScanTimes names.
const MaxSlowest = 5

// NewFindings is what a scan found on a machine that was not there or not
// exposed before, without what an exception covers. It is kept until the
// whole scan has ended: people get one notice for a scan and not one for each
// machine. A stop of the console in between loses none.
type NewFindings struct {
	// Exposed counts exposed findings. One that is exposed by version alone
	// counts only when it is known to be exploited (decision U1). KEV counts
	// findings that are known to be exploited and not ruled out. A finding can
	// be in both.
	Exposed int `json:"exposed"`
	KEV     int `json:"known_exploited"`
	// ExposedIn and KEVIn name their detections, at most MaxNewDetections.
	ExposedIn []string `json:"exposed_in,omitempty"`
	KEVIn     []string `json:"known_exploited_in,omitempty"`
}

// MaxNewDetections bounds the names in NewFindings.
const MaxNewDetections = 10

// ScanPhase is the step of one machine in a scan.
type ScanPhase int

const (
	PhaseNone ScanPhase = iota
	// PhaseConnect opens the connection, checks the host key and logs in.
	PhaseConnect
	// PhaseRead collects the facts.
	PhaseRead
	// PhaseCheck evaluates the content.
	PhaseCheck
	// PhaseStore applies the result to the findings.
	PhaseStore
)

// Mark is one machine of a scan as one letter, for a strip of hundreds.
type Mark byte

const (
	MarkExposed    Mark = 'x' // something is exposed
	MarkByVersion  Mark = 'v' // exposed by version, and nothing else is
	MarkOther      Mark = 'u' // other findings, or packages that nothing could be compared with
	MarkNone       Mark = 'k' // everything was looked at, and nothing was found
	MarkNotChecked Mark = 'n' // failed, cancelled, interrupted or left over
	MarkRunning    Mark = 'r'
	MarkWaiting    Mark = 'w'
)

func (m Mark) String() string { return string(rune(m)) }

// MarshalText writes the letter, UnmarshalText reads it.
func (m Mark) MarshalText() ([]byte, error) { return []byte{byte(m)}, nil }

func (m *Mark) UnmarshalText(text []byte) error {
	if len(text) != 1 {
		return fmt.Errorf("%q is no mark", text)
	}
	*m = Mark(text[0])
	return nil
}

// Mark is the letter of the machine. The worst finding decides. A machine that
// was not read never has the letter of one without findings.
func (t ScanTarget) Mark() Mark {
	switch t.State {
	case TargetQueued:
		return MarkWaiting
	case TargetRunning:
		return MarkRunning
	case TargetCompleted:
	default:
		return MarkNotChecked
	}
	switch c := t.Counts; {
	case c.Exposed > t.ByVersion:
		return MarkExposed
	case t.ByVersion > 0:
		return MarkByVersion
	case c.Potential+c.AffectedExposureUnknown+c.AffectedNotExposed+c.VersionUnknown > 0 || t.VersionState.Open() || t.Containers.Open():
		return MarkOther
	}
	return MarkNone
}

// ScanProgress is what the polling endpoint answers (decision U6). app.js reads
// the names of its JSON.
type ScanProgress struct {
	ID    string    `json:"id"`
	State ScanState `json:"state"`
	// Done counts the machines that have ended, Failed those among them that
	// were not checked, for whatever reason.
	Done       int            `json:"done"`
	Total      int            `json:"total"`
	Failed     int            `json:"failed"`
	FinishedAt time.Time      `json:"finished_at,omitzero"`
	Counts     ProgressCounts `json:"counts"`
	// Marks has one letter for each machine, in the order of the scan.
	Marks string `json:"marks"`
	// Targets are the machines that are running now.
	Targets []TargetProgress `json:"targets"`
}

// ProgressCounts counts the machines by their mark. MarkNotChecked is
// ScanProgress.Failed.
type ProgressCounts struct {
	Exposed   int `json:"exposed"`
	ByVersion int `json:"byversion"`
	Other     int `json:"other"`
	None      int `json:"none"`
	Running   int `json:"running"`
	Waiting   int `json:"waiting"`
}

// TargetProgress is a machine that is being scanned.
type TargetProgress struct {
	ID    string      `json:"id"`
	Name  string      `json:"name"`
	State TargetState `json:"state"`
	// Step is the ScanPhase as a number from 1 to 4, Phase the words for it.
	Step  ScanPhase `json:"step"`
	Phase string    `json:"phase"`
	// Since is how many seconds ago the machine was started.
	Since int `json:"since"`
}

// NewProgress makes the answer for a scan from its marks and the targets that
// run.
func NewProgress(s Scan, marks string, running []ScanTarget, now time.Time) ScanProgress {
	p := ScanProgress{ID: s.ID, State: s.State, Total: len(marks), FinishedAt: s.FinishedAt, Marks: marks, Targets: []TargetProgress{}}
	for i := range len(marks) {
		switch Mark(marks[i]) {
		case MarkExposed:
			p.Counts.Exposed++
		case MarkByVersion:
			p.Counts.ByVersion++
		case MarkOther:
			p.Counts.Other++
		case MarkNone:
			p.Counts.None++
		case MarkRunning:
			p.Counts.Running++
		case MarkWaiting:
			p.Counts.Waiting++
		default:
			p.Failed++
		}
	}
	p.Done = p.Total - p.Counts.Running - p.Counts.Waiting
	for _, t := range running {
		phase := max(t.Phase, PhaseConnect)
		p.Targets = append(p.Targets, TargetProgress{ID: t.Machine.ID, Name: t.Machine.Name, State: t.State, Step: phase, Phase: ScanPhaseLabel(phase),
			Since: max(0, int(now.Sub(t.StartedAt)/time.Second))})
	}
	return p
}

// NewScan is a request for a scan. Machines are named by id, by tag or both,
// or all of them are meant.
type NewScan struct {
	Kind       ScanKind // "" means KindScan
	All        bool
	MachineIDs []string
	// NotCheckedBy is the id of a scan. It means the machines that this scan
	// left without an answer: failed, cancelled, interrupted or left over.
	NotCheckedBy string
	Tags         []string
	Strict       bool
	Care         CareProfile // "" means CareNormal
	// LogLevel is "" for the usual level, or LogEverything.
	LogLevel LogLevel
	Trigger  ScanTrigger
	// ScheduleID and StartBefore are set by the scheduler only.
	ScheduleID  string
	StartBefore time.Time
	// Once is for a form that can be sent twice. What the same person has started in the last
	// seconds and what has not ended is not started again: Start returns that scan.
	Once bool
}

// ScanChanges is what a scan changed in the findings.
type ScanChanges struct {
	// Counts has every kind that happened, whatever kinds were asked for.
	Counts map[EventKind]int      `json:"counts"`
	List   List[FindingChangeRow] `json:"list"`
}

// ScanFilter selects scans. A zero field selects everything.
type ScanFilter struct {
	Kind       ScanKind
	State      ScanState
	Trigger    ScanTrigger
	MachineID  string
	ScheduleID string
	// States selects scans in one of several states, Since those that were
	// asked for at that time or later, and Query those with a machine whose
	// name or address has the text in it.
	States []ScanState
	Since  time.Time
	Query  string
	// NotAll adds the scans that have ended and did not read every machine, whatever their
	// state. Without States it means them alone.
	NotAll bool
}

// Scans starts and shows scans. Reading needs viewer, Start, Cancel, StopAll and
// GoOn need operator. internal/console/core implements it: it writes the queue
// into the store and wakes the Engine.
//
//console:service
type Scans interface {
	List(ctx context.Context, p Principal, f ScanFilter, page Page) (List[Scan], error)
	Get(ctx context.Context, p Principal, id string) (Scan, error)
	// Count is the number of scans that List would return in all. Neighbours
	// are the newer and the older scan in that list, and the place in it.
	Count(ctx context.Context, p Principal, f ScanFilter) (int, error)
	Neighbours(ctx context.Context, p Principal, id string, f ScanFilter) (Neighbours, error)
	// OfMachine lists the scans of a machine, the newest first, with what each
	// one read and changed there. Access checks are not in it.
	OfMachine(ctx context.Context, p Principal, machineID string, page Page) (List[MachineScan], error)
	// Export writes the scans that match, one on each line, and returns their
	// number. There is no limit.
	Export(ctx context.Context, p Principal, f ScanFilter, opts ExportOptions, w io.Writer) (int, error)
	// Targets lists the machines of a scan in scan order. No states means all.
	Targets(ctx context.Context, p Principal, id string, states []TargetState, page Page) (List[ScanTarget], error)
	// Machines lists those that a filter selects, each with the owner that it has now,
	// and CountMachines is the length of that list.
	Machines(ctx context.Context, p Principal, id string, f TargetFilter, page Page) (List[ScanTarget], error)
	CountMachines(ctx context.Context, p Principal, id string, f TargetFilter) (int, error)
	// OfDetection says what the last scan of each machine did with a detection: where
	// its answer changed, where it failed, and how long it took.
	OfDetection(ctx context.Context, p Principal, detectionID string) (DetectionRuns, error)
	// FailedDetections says on how many machines each detection stopped with an error
	// at the last scan.
	FailedDetections(ctx context.Context, p Principal) (map[string]int, error)
	Progress(ctx context.Context, p Principal, id string) (ScanProgress, error)
	// Times says how long the machines of a scan took.
	Times(ctx context.Context, p Principal, id string) (ScanTimes, error)
	// Changes says what the scan changed: the numbers of findings by the kind
	// of the change, and the changes themselves, the oldest first. No kinds
	// means all.
	Changes(ctx context.Context, p Principal, id string, kinds []EventKind, page Page) (ScanChanges, error)
	// Report writes the report of internal/scan as JSON. That of a large scan
	// has more than 100 MB, so it is never in memory as a whole. An error
	// before the first byte is one for people. It names files and settings of the machines,
	// so it needs operator, as the paths of a log do.
	Report(ctx context.Context, p Principal, id string, w io.Writer) error
	// Start is a conflict while everything is stopped.
	Start(ctx context.Context, p Principal, in NewScan) (Scan, error)
	Cancel(ctx context.Context, p Principal, id string) error
	// CancelMachine ends the scan of one machine, by its place. The others go on. What was
	// read on it so far is dropped, and nothing on it changes.
	CancelMachine(ctx context.Context, p Principal, id string, position int) error
	// Left is how many machines a scan with NewScan.NotCheckedBy would have now: those that
	// a scan has left without an answer and that are still there and not paused.
	Left(ctx context.Context, p Principal, id string) (int, error)
	// Stopped returns the stop that holds, nil without one. Every page asks, so
	// it does not read the database.
	Stopped(ctx context.Context, p Principal) (*Stop, error)
	// StopAll ends every contact with machines, whatever started it, and holds
	// until GoOn, also over a restart. When the stop could not be stored it
	// holds all the same, and Unstored is set. A second StopAll then tries again
	// to store it, and is a conflict otherwise.
	StopAll(ctx context.Context, p Principal, reason string) (Stop, error)
	// GoOn lifts the stop and returns it. Nothing starts by that.
	GoOn(ctx context.Context, p Principal) (Stop, error)
	// TestRules says where real tests run. SetTestRules puts other rules in the place of
	// all of them. It needs operator, and for some changes admin and a fresh proof: see
	// MayChangeTestRules.
	TestRules(ctx context.Context, p Principal) (TestRules, error)
	SetTestRules(ctx context.Context, p Principal, rules []policy.Rule) (TestRules, error)
}

// ScanReader reads scans.
type ScanReader interface {
	Scan(ctx context.Context, id string) (Scan, error)
	ScanOrigin(ctx context.Context, id string) (ScanOrigin, error)
	// Scans lists the newest first.
	Scans(ctx context.Context, f ScanFilter, page Page) (List[Scan], error)
	// CountScans is the length of that list, ScanNeighbours are the scans beside
	// one in it.
	CountScans(ctx context.Context, f ScanFilter) (int, error)
	ScanNeighbours(ctx context.Context, id string, f ScanFilter) (Neighbours, error)
	// TargetsOfMachine returns what some scans say about one machine, and
	// ChangesOfMachine what they changed on its findings, the oldest first.
	TargetsOfMachine(ctx context.Context, machineID string, scanIDs []string) ([]ScanTarget, error)
	ChangesOfMachine(ctx context.Context, machineID string, scanIDs []string) ([]FindingChangeRow, error)
	// ScanTargets lists the machines of a scan in scan order. No states means
	// all.
	ScanTargets(ctx context.Context, scanID string, states []TargetState, page Page) (List[ScanTarget], error)
	ScanTimes(ctx context.Context, scanID string) (ScanTimes, error)
	// CountScanTargets counts the machines of a scan by state.
	CountScanTargets(ctx context.Context, scanID string) (map[TargetState]int, error)
	// ScanMarks returns ScanTarget.Mark of every machine, in scan order.
	ScanMarks(ctx context.Context, scanID string) (string, error)
	// ScanChanges lists the events that a scan caused.
	ScanChanges(ctx context.Context, scanID string, kinds []EventKind, page Page) (ScanChanges, error)
	// ScansToClose returns the scans of which no machine waits or runs and
	// that CloseScan was not called for, the oldest first. The end of a scan is
	// work of its own, because it can come in many ways: the last machine is
	// done, somebody cancels, the window is over, a machine is deleted, or the
	// console was stopped.
	ScansToClose(ctx context.Context, limit int) ([]Scan, error)
	// CutOff returns the machines whose last scan began and was never stored,
	// with the time at which it began: the scan was cancelled or stopped, or the
	// console ended.
	CutOff(ctx context.Context) (map[string]time.Time, error)
	// ScanReport returns the stored report as it was saved, with gzip.
	ScanReport(ctx context.Context, scanID string) ([]byte, error)
	// LastGoodScan is what the next scan of a machine compares with. It is nil
	// before the first good one.
	LastGoodScan(ctx context.Context, machineID string) (*GoodScan, error)
	// DetectionSet returns a set by the name in ScanTarget.EvaluatedSet.
	DetectionSet(ctx context.Context, name string) (DetectionSet, error)
	// ScanThings are the things that a scan has changed: see GroupScanThings.
	ScanThings(ctx context.Context, scanID string) ([]ScanThingGroup, error)
}

// ScanWriter changes scans. The queue is the set of targets in state queued.
type ScanWriter interface {
	InsertScan(ctx context.Context, s Scan, targets []ScanTarget) error
	// UpdateScan stores State, Strict, the content fields, the numbers of
	// findings, MachinesFailed, Error, StartedAt, FinishedAt and EndedBy.
	UpdateScan(ctx context.Context, s Scan) error
	// ClaimScanTarget moves the next queued target whose machine is not in a
	// running scan to running and returns it. ok is false when there is none.
	// A scan that a person started goes before one of a schedule, then the
	// older one is first, and inside of a scan the Turn decides. A scan whose StartBefore has passed gets nothing
	// more. The database itself refuses a second running target of a machine.
	ClaimScanTarget(ctx context.Context, at time.Time) (t ScanTarget, ok bool, err error)
	// CloseScan records that everything that follows the end of a scan was
	// done, in the transaction that did it.
	CloseScan(ctx context.Context, scanID string) error
	// UpdateScanTarget stores everything but the machine, the target and the
	// turn.
	UpdateScanTarget(ctx context.Context, t ScanTarget) error
	// CancelQueuedTargets ends the targets of a scan that have not started.
	CancelQueuedTargets(ctx context.Context, scanID string, at time.Time) (int, error)
	// SkipLateTargets ends the waiting targets of scans whose StartBefore has
	// passed, and returns the scans with the number of targets.
	SkipLateTargets(ctx context.Context, now time.Time) (map[string]int, error)
	// SaveDetectionSet stores a set and returns its name, the SHA-256 of its
	// contents. Machines with the same platform and content have the same set,
	// so it is stored once.
	SaveDetectionSet(ctx context.Context, set DetectionSet) (string, error)
	// InterruptScans marks every scan and target that is queued or running as
	// interrupted. A target that still ran in a cancelled scan is cancelled.
	// The engine calls it once, at start.
	InterruptScans(ctx context.Context, at time.Time) (int, error)
	// SaveScanThings keeps what a scan has changed on one machine.
	SaveScanThings(ctx context.Context, scanID, machineID string, list []ScanThing) error
	// SaveScanReport stores the report JSON, which the caller has compressed
	// with gzip.
	SaveScanReport(ctx context.Context, scanID string, packed []byte) error
	// DeleteScanReports removes reports of scans that ended before t, and
	// detection sets that only scans before t use. The scans stay.
	DeleteScanReports(ctx context.Context, before time.Time) (int, error)
}
