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
)

// Ended reports whether the state is final.
func (s TargetState) Ended() bool { return s != TargetQueued && s != TargetRunning }

// Scan is one run over one or more machines.
type Scan struct {
	ID          string      `json:"id"`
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
	Phase        string       `json:"phase,omitempty"`
	Error        string       `json:"error,omitempty"`
	UnknownFacts int          `json:"unknown_facts"`
	Evaluated    int          `json:"detections_evaluated"`
	NotEvaluated int          `json:"detections_not_evaluated"`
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
}

// NewScan is a request for a scan. Machines are named by id, by tag or both.
type NewScan struct {
	MachineIDs []string
	Tags       []string
	Strict     bool
	Trigger    ScanTrigger
	// ScheduleID is set by the scheduler only.
	ScheduleID string
}

// ScanFilter selects scans. A zero field selects everything.
type ScanFilter struct {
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
}

// ScanWriter changes scans. The queue is the set of targets in state queued.
type ScanWriter interface {
	InsertScan(ctx context.Context, s Scan, targets []ScanTarget) error
	// UpdateScan stores State, Strict, the content fields, Counts,
	// MachinesFailed, Error, StartedAt and FinishedAt.
	UpdateScan(ctx context.Context, s Scan) error
	// ClaimScanTarget moves the oldest queued target whose machine is not in
	// a running scan to running and returns it. ok is false when there is
	// none. The database itself refuses a second running target of a machine.
	ClaimScanTarget(ctx context.Context, at time.Time) (t ScanTarget, ok bool, err error)
	// UpdateScanTarget stores everything but the machine and the target.
	UpdateScanTarget(ctx context.Context, t ScanTarget) error
	// CancelQueuedTargets ends the targets of a scan that have not started.
	CancelQueuedTargets(ctx context.Context, scanID string, at time.Time) (int, error)
	// InterruptScans marks every scan and target that is queued or running as
	// interrupted. The engine calls it once, at start.
	InterruptScans(ctx context.Context, at time.Time) (int, error)
	// SaveScanReport compresses and stores the report JSON.
	SaveScanReport(ctx context.Context, scanID string, report []byte) error
	// DeleteScanReports removes reports of scans that ended before t. The
	// scans stay.
	DeleteScanReports(ctx context.Context, before time.Time) (int, error)
}
