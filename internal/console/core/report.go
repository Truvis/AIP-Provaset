package core

import (
	"context"
	"io"
	"time"

	"provaset/internal/model"
)

// ReportType is a kind of report (CONSOLE.md section 13).
type ReportType string

const (
	ReportExecutive   ReportType = "executive"
	ReportTechnical   ReportType = "technical"
	ReportRemediation ReportType = "remediation"
	ReportChanges     ReportType = "changes"
	ReportMachine     ReportType = "machine"
	ReportAccepted    ReportType = "accepted"
	ReportCoverage    ReportType = "coverage"
)

// ReportTypes returns every type in the order a page lists them.
func ReportTypes() []ReportType {
	return []ReportType{ReportExecutive, ReportTechnical, ReportRemediation, ReportChanges, ReportMachine, ReportAccepted, ReportCoverage}
}

// ReportFormat is a file format of a report.
type ReportFormat string

const (
	FormatHTML ReportFormat = "html"
	FormatPDF  ReportFormat = "pdf"
	FormatCSV  ReportFormat = "csv"
	FormatJSON ReportFormat = "json"
)

// ReportFormats returns every format.
func ReportFormats() []ReportFormat {
	return []ReportFormat{FormatHTML, FormatPDF, FormatCSV, FormatJSON}
}

// ReportDefinition says what a report contains. It is stored as JSON, so a
// field that is added later must have a zero value that means "as before".
type ReportDefinition struct {
	Type   ReportType   `json:"type"`
	Format ReportFormat `json:"format"`
	Title  string       `json:"title"`
	// Scope. Empty lists mean everything.
	MachineIDs []string        `json:"machine_ids,omitempty"`
	Tags       []string        `json:"tags,omitempty"`
	Verdicts   []model.Verdict `json:"verdicts,omitempty"`
	Priorities []model.Level   `json:"priorities,omitempty"`
	KEVOnly    bool            `json:"kev_only,omitempty"`
	// From and To bound the time for the type "changes". Days is used instead
	// when both are zero: the days before the moment the report is made.
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	Days int       `json:"days,omitempty"`
	// FromScan and ToScan compare two scans instead of two dates.
	FromScan string `json:"from_scan,omitempty"`
	ToScan   string `json:"to_scan,omitempty"`
}

// ReportState is the state of a report.
type ReportState string

const (
	ReportQueued  ReportState = "queued"
	ReportRunning ReportState = "running"
	ReportReady   ReportState = "ready"
	ReportFailed  ReportState = "failed"
)

// Report is one report, finished or not. A finished report never changes.
type Report struct {
	ID         string           `json:"id"`
	Definition ReportDefinition `json:"definition"`
	// PlanID is the saved definition it was made from, when it still exists.
	PlanID      string      `json:"plan_id,omitempty"`
	RequestedBy Actor       `json:"requested_by"`
	State       ReportState `json:"state"`
	Error       string      `json:"error,omitempty"`
	// Size and SHA256 describe the uncompressed file.
	Size           int64     `json:"size"`
	SHA256         string    `json:"sha256,omitempty"`
	ContentVersion int64     `json:"content_version"`
	CreatedAt      time.Time `json:"created_at"`
	FinishedAt     time.Time `json:"finished_at,omitzero"`
	// ExpiresAt is when the file is removed.
	ExpiresAt time.Time `json:"expires_at"`
}

// ReportPlan is a saved definition. With a cadence it runs on a schedule.
type ReportPlan struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Definition ReportDefinition `json:"definition"`
	// Cadence is nil for a definition that is only run by hand.
	Cadence *Cadence `json:"cadence,omitempty"`
	// Destinations are ids of mail destinations that get the finished file.
	Destinations []string  `json:"destinations"`
	Enabled      bool      `json:"enabled"`
	NextRunAt    time.Time `json:"next_run_at,omitzero"`
	LastRunAt    time.Time `json:"last_run_at,omitzero"`
	CreatedBy    Actor     `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
}

// Reports makes, lists and hands out reports. Reading and downloading need
// viewer, everything else operator. internal/console/report implements it.
//
//console:service
type Reports interface {
	List(ctx context.Context, p Principal, page Page) (List[Report], error)
	Get(ctx context.Context, p Principal, id string) (Report, error)
	// Create queues a report. A worker makes it.
	Create(ctx context.Context, p Principal, def ReportDefinition) (Report, error)
	// Download writes the finished file.
	Download(ctx context.Context, p Principal, id string, w io.Writer) error
	Delete(ctx context.Context, p Principal, id string) error

	Plans(ctx context.Context, p Principal, page Page) (List[ReportPlan], error)
	Plan(ctx context.Context, p Principal, id string) (ReportPlan, error)
	// SavePlan makes a plan when in.ID is empty and changes it otherwise.
	SavePlan(ctx context.Context, p Principal, in ReportPlan) (ReportPlan, error)
	RunPlan(ctx context.Context, p Principal, id string) (Report, error)
	DeletePlan(ctx context.Context, p Principal, id string) error
}

// ReportReader reads reports.
type ReportReader interface {
	Report(ctx context.Context, id string) (Report, error)
	// Reports lists the newest first.
	Reports(ctx context.Context, page Page) (List[Report], error)
	// ReportFile returns the finished file, uncompressed.
	ReportFile(ctx context.Context, id string) ([]byte, error)
	ReportPlan(ctx context.Context, id string) (ReportPlan, error)
	ReportPlans(ctx context.Context, page Page) (List[ReportPlan], error)
	DueReportPlans(ctx context.Context, now time.Time) ([]ReportPlan, error)
}

// ReportWriter changes reports.
type ReportWriter interface {
	InsertReport(ctx context.Context, r Report) error
	// ClaimReport moves the oldest queued report to running and returns it.
	ClaimReport(ctx context.Context) (r Report, ok bool, err error)
	// FinishReport compresses and stores the file, sets Size and SHA256 and
	// moves the report to ready.
	FinishReport(ctx context.Context, id string, file []byte, contentVersion int64, at time.Time) error
	FailReport(ctx context.Context, id, reason string, at time.Time) error
	// RequeueReports puts reports that were running when the process ended
	// back into the queue.
	RequeueReports(ctx context.Context) (int, error)
	DeleteReport(ctx context.Context, id string) error
	// DeleteExpiredReports removes reports whose ExpiresAt has passed.
	DeleteExpiredReports(ctx context.Context, now time.Time) (int, error)
	// SaveReportPlan inserts or replaces a plan by id.
	SaveReportPlan(ctx context.Context, p ReportPlan) error
	SetReportPlanRun(ctx context.Context, id string, ranAt, next time.Time) error
	DeleteReportPlan(ctx context.Context, id string) error
}
