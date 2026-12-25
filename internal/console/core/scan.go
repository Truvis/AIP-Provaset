package core

import (
	"context"
	"time"

	"provaset/internal/model"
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
	// ScheduleID is set when a schedule started the scan and still exists.
	ScheduleID string    `json:"schedule_id,omitempty"`
	State      ScanState `json:"state"`
	// Strict is the mode the scan ran in, also when stale content forced it.
	Strict bool `json:"strict"`
	// The content the scan used. Zero until it has started.
	ContentVersion int64        `json:"content_version"`
	ContentKeyID   string       `json:"content_key_id,omitempty"`
	ContentStale   bool         `json:"content_stale"`
	Counts         model.Counts `json:"counts"`
	Machines       int          `json:"machines"`
	MachinesFailed int          `json:"machines_failed"`
	// StartBefore is the latest time to start another machine. Zero means no
	// limit. MachinesSkipped is how many were left over then.
	StartBefore     time.Time `json:"start_before,omitzero"`
	MachinesSkipped int       `json:"machines_skipped"`
	// Error says why the whole scan failed, for example without content.
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	// HasReport is false before the end and after the report was removed.
	HasReport bool `json:"has_report"`
}

// ScanTarget is one machine in a scan.
type ScanTarget struct {
	ScanID string `json:"scan_id"`
	// Position is the place in the scan, from 0.
	Position int `json:"position"`
	// Machine keeps the name when the machine is deleted. Its ID is then "".
	Machine MachineRef  `json:"machine"`
	Target  string      `json:"target"`
	State   TargetState `json:"state"`
	// Phase says in a few words what is being done while it runs.
	Phase string `json:"phase,omitempty"`
	// Step is the number of the current step, from 1: see ScanSteps. 0 when
	// the machine has not started.
	Step      int       `json:"step,omitempty"`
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
	EvaluatedSet string       `json:"-"`
	Counts       model.Counts `json:"counts"`
	StartedAt    time.Time    `json:"started_at,omitzero"`
	FinishedAt   time.Time    `json:"finished_at,omitzero"`
}

// ScanProgress is what the polling endpoint answers.
type ScanProgress struct {
	ID         string    `json:"id"`
	State      ScanState `json:"state"`
	Done       int       `json:"done"`
	Total      int       `json:"total"`
	Failed     int       `json:"failed"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	// Targets has the machines that are running now and the ones that ended
	// last, at most MaxPageSize of them.
	Targets []ScanTarget `json:"targets"`
	// Marks has one letter per machine in scan order (decision U6): see
	// ProgressMark. Counts counts them by the names in ProgressCounts.
	Marks  string         `json:"marks"`
	Counts map[string]int `json:"counts"`
}

// ScanSteps are the steps of one machine in a scan.
func ScanSteps() []string {
	return []string{"Connecting", "Reading packages and settings", "Checking against the content", "Storing the result"}
}

// ProgressMark is the letter of one machine in ScanProgress.Marks.
type ProgressMark byte

const (
	ProgressExposed   ProgressMark = 'x'
	ProgressByVersion ProgressMark = 'v'
	ProgressOther     ProgressMark = 'u' // other open findings
	ProgressNothing   ProgressMark = 'k'
	ProgressFailed    ProgressMark = 'n' // not checked
	ProgressRunning   ProgressMark = 'r'
	ProgressWaiting   ProgressMark = 'w'
)

// ProgressCounts names the letters in ScanProgress.Counts.
func ProgressCounts() map[ProgressMark]string {
	return map[ProgressMark]string{ProgressExposed: "exposed", ProgressByVersion: "byversion", ProgressOther: "other", ProgressNothing: "none",
		ProgressFailed: "failed", ProgressRunning: "running", ProgressWaiting: "waiting"}
}

// NewScan is a request for a scan. Machines are named by id, by tag or both.
type NewScan struct {
	Kind       ScanKind // "" means KindScan
	MachineIDs []string
	Tags       []string
	Strict     bool
	Trigger    ScanTrigger
	// ScheduleID and StartBefore are set by the scheduler only.
	ScheduleID  string
	StartBefore time.Time
}

// ScanFilter selects scans. A zero field selects everything.
type ScanFilter struct {
	Kind       ScanKind
	State      ScanState
	Trigger    ScanTrigger
	MachineID  string
	ScheduleID string
}

// Scans starts and shows scans. Reading needs viewer, Start and Cancel need
// operator. internal/console/core implements it: it writes the queue into the
// store and wakes the Engine.
//
//console:service
type Scans interface {
	List(ctx context.Context, p Principal, f ScanFilter, page Page) (List[Scan], error)
	Get(ctx context.Context, p Principal, id string) (Scan, error)
	// Targets lists the machines of a scan in scan order. No states means all.
	Targets(ctx context.Context, p Principal, id string, states []TargetState, page Page) (List[ScanTarget], error)
	Progress(ctx context.Context, p Principal, id string) (ScanProgress, error)
	// Report returns the exact report of internal/scan as JSON.
	Report(ctx context.Context, p Principal, id string) ([]byte, error)
	Start(ctx context.Context, p Principal, in NewScan) (Scan, error)
	Cancel(ctx context.Context, p Principal, id string) error
}

// ScanReader reads scans.
type ScanReader interface {
	Scan(ctx context.Context, id string) (Scan, error)
	// Scans lists the newest first.
	Scans(ctx context.Context, f ScanFilter, page Page) (List[Scan], error)
	// ScanTargets lists the machines of a scan in scan order. No states means
	// all.
	ScanTargets(ctx context.Context, scanID string, states []TargetState, page Page) (List[ScanTarget], error)
	// CountScanTargets counts the machines of a scan by state.
	CountScanTargets(ctx context.Context, scanID string) (map[TargetState]int, error)
	// ScanReport returns the stored report, uncompressed.
	ScanReport(ctx context.Context, scanID string) ([]byte, error)
	// LastGoodScan is what the next scan of a machine compares with. It is nil
	// before the first good one.
	LastGoodScan(ctx context.Context, machineID string) (*GoodScan, error)
	// DetectionSet returns a set by the name in ScanTarget.EvaluatedSet.
	DetectionSet(ctx context.Context, name string) (DetectionSet, error)
}

// ScanWriter changes scans. The queue is the set of targets in state queued.
type ScanWriter interface {
	InsertScan(ctx context.Context, s Scan, targets []ScanTarget) error
	// UpdateScan stores State, Strict, the content fields, Counts,
	// MachinesFailed, Error, StartedAt and FinishedAt.
	UpdateScan(ctx context.Context, s Scan) error
	// ClaimScanTarget moves the next queued target whose machine is not in a
	// running scan to running and returns it. ok is false when there is none.
	// A scan that a person started goes before one of a schedule, then the
	// older one is first. A scan whose StartBefore has passed gets nothing
	// more. The database itself refuses a second running target of a machine.
	ClaimScanTarget(ctx context.Context, at time.Time) (t ScanTarget, ok bool, err error)
	// UpdateScanTarget stores everything but the machine and the target.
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
	// interrupted. The engine calls it once, at start.
	InterruptScans(ctx context.Context, at time.Time) (int, error)
	// SaveScanReport compresses and stores the report JSON.
	SaveScanReport(ctx context.Context, scanID string, report []byte) error
	// DeleteScanReports removes reports of scans that ended before t, and
	// detection sets that only scans before t use. The scans stay.
	DeleteScanReports(ctx context.Context, before time.Time) (int, error)
}
