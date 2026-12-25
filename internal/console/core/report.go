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
	ReportTechnical   ReportType = "technical" // with one machine as scope it is the machine report
	ReportRemediation ReportType = "remediation"
	ReportChanges     ReportType = "changes"
	ReportClosed      ReportType = "closed"
	ReportTargets     ReportType = "targets"
	ReportAccepted    ReportType = "accepted"
	ReportCoverage    ReportType = "coverage"
	ReportEvidence    ReportType = "evidence"
)

// ReportTypes returns every type in the order a page lists them.
func ReportTypes() []ReportType {
	return []ReportType{ReportExecutive, ReportTechnical, ReportRemediation, ReportChanges, ReportClosed, ReportTargets, ReportAccepted, ReportCoverage, ReportEvidence}
}

// ReportFormat is a file format of a report.
type ReportFormat string

const (
	FormatHTML ReportFormat = "html"
	FormatPDF  ReportFormat = "pdf"
	// FormatDOCX is a document for Word that people can go on writing in,
	// FormatPPTX a few slides, FormatMarkdown plain text for a mail or a ticket.
	FormatDOCX     ReportFormat = "docx"
	FormatPPTX     ReportFormat = "pptx"
	FormatMarkdown ReportFormat = "md"
	FormatCSV      ReportFormat = "csv"
	FormatXLSX     ReportFormat = "xlsx"
	// FormatJSON is the frozen data itself.
	FormatJSON ReportFormat = "json"
	// FormatZIP is the evidence pack.
	FormatZIP ReportFormat = "zip"
)

// ContentType is the type of a file for HTTP and mail.
func (f ReportFormat) ContentType() string {
	switch f {
	case FormatHTML:
		return "text/html; charset=utf-8"
	case FormatPDF:
		return "application/pdf"
	case FormatDOCX:
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	case FormatPPTX:
		return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
	case FormatMarkdown:
		return "text/markdown; charset=utf-8"
	case FormatCSV:
		return "text/csv; charset=utf-8"
	case FormatXLSX:
		return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	case FormatJSON:
		return "application/json"
	case FormatZIP:
		return "application/zip"
	}
	return "application/octet-stream"
}

// AllReportFormats returns every format that some report can have.
func AllReportFormats() []ReportFormat {
	return []ReportFormat{FormatHTML, FormatPDF, FormatDOCX, FormatPPTX, FormatCSV, FormatXLSX, FormatMarkdown, FormatJSON, FormatZIP}
}

// ReportFormats returns the formats that a type can have, the best for
// reading first (docs/research/reporting.md section 4.4).
func ReportFormats(t ReportType) []ReportFormat {
	switch t {
	case ReportExecutive:
		return []ReportFormat{FormatPDF, FormatHTML, FormatDOCX, FormatPPTX, FormatMarkdown, FormatJSON}
	case ReportChanges, ReportTargets:
		return []ReportFormat{FormatPDF, FormatHTML, FormatDOCX, FormatPPTX, FormatXLSX, FormatCSV, FormatMarkdown, FormatJSON}
	case ReportEvidence:
		return []ReportFormat{FormatZIP, FormatDOCX, FormatMarkdown}
	}
	return []ReportFormat{FormatPDF, FormatHTML, FormatDOCX, FormatXLSX, FormatCSV, FormatMarkdown, FormatJSON}
}

// PeriodKind says which time a report covers. The period is fixed when the
// report is made and stored with it.
type PeriodKind string

const (
	PeriodNone            PeriodKind = "" // the state now
	PeriodDays            PeriodKind = "last_days"
	PeriodPreviousMonth   PeriodKind = "previous_month"
	PeriodPreviousQuarter PeriodKind = "previous_quarter"
	// PeriodSinceLastRun starts where the last run of the plan ended, so that
	// no day is lost or counted twice. The first run covers Days.
	PeriodSinceLastRun PeriodKind = "since_last_run"
	PeriodDates        PeriodKind = "dates"
	// PeriodScans compares two scans.
	PeriodScans PeriodKind = "scans"
)

// ReportPeriod is a period as it was asked for.
type ReportPeriod struct {
	Kind PeriodKind `json:"kind,omitempty"`
	Days int        `json:"days,omitempty"`
	// From (inclusive) and To (exclusive) are for PeriodDates.
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	// FromScan and ToScan are for PeriodScans.
	FromScan string `json:"from_scan,omitempty"`
	ToScan   string `json:"to_scan,omitempty"`
}

// PageSize is the paper of a PDF.
type PageSize string

const (
	PageA4     PageSize = "a4"
	PageLetter PageSize = "letter"
)

// ReportDefinition says what a report contains. It is stored as JSON, so a
// field that is added later must have a zero value that means "as before".
type ReportDefinition struct {
	Type    ReportType     `json:"type"`
	Formats []ReportFormat `json:"formats"`
	Title   string         `json:"title"`
	// Intro is plain text below the first section. Handling is the line on
	// every page that says how the report may be passed on.
	Intro    string `json:"intro,omitempty"`
	Handling string `json:"handling,omitempty"`
	// Sections are the names of the sections in their order. Empty means the
	// ones of the type. The first and the last section of every report are
	// always there and are not in the list. Columns are those of the tables.
	Sections []string `json:"sections,omitempty"`
	Columns  []string `json:"columns,omitempty"`
	// Scope selects machines, the other lists select findings. Empty means
	// everything.
	Scope      Scope           `json:"scope,omitzero"`
	Verdicts   []model.Verdict `json:"verdicts,omitempty"`
	Priorities []model.Level   `json:"priorities,omitempty"`
	KEVOnly    bool            `json:"kev_only,omitempty"`
	Period     ReportPeriod    `json:"period,omitzero"`
	// Zone is the IANA time zone of the dates. "" means UTC.
	Zone     string   `json:"zone,omitempty"`
	PageSize PageSize `json:"page_size,omitempty"`
	// PerOwner makes one report for each owner in the scope.
	PerOwner bool `json:"per_owner,omitempty"`
	// TemplateID is the template it was filled from, BrandID the brand.
	TemplateID string `json:"template_id,omitempty"`
	BrandID    string `json:"brand_id,omitempty"`
	// CoverNote is plain text below the title. LogoID is a picture that stands
	// in place of the logo of the brand.
	CoverNote string `json:"cover_note,omitempty"`
	LogoID    string `json:"logo_id,omitempty"`
	// Items are the parts of a custom report, Picks what was chosen for it one
	// by one. The other types have neither.
	Items []ReportItem `json:"items,omitempty"`
	Picks ReportPicks  `json:"picks,omitzero"`
}

// Limits of a report.
const (
	MaxReportTitle = 200
	MaxReportIntro = 2000
	// MaxReportRows is the most table rows in PDF and HTML. The report says
	// how many there are and in which file.
	MaxReportRows = 5000
	// MaxAttachment is the largest attachment of a mail.
	MaxAttachment = 10 << 20
)

// ReportState is the state of a report.
type ReportState string

const (
	ReportQueued  ReportState = "queued"
	ReportRunning ReportState = "running"
	ReportReady   ReportState = "ready"
	ReportFailed  ReportState = "failed"
)

// Report is one report, finished or not. It is a frozen answer: its data is
// collected once and stored as one JSON document, and every file is made from
// that document. A finished report never changes. Another format can be added
// to it later, from the same data.
type Report struct {
	ID         string           `json:"id"`
	Definition ReportDefinition `json:"definition"`
	// Owner is set for one report of a run with PerOwner.
	Owner string `json:"owner,omitempty"`
	// PlanID is the plan it was made by, when it still exists.
	PlanID      string      `json:"plan_id,omitempty"`
	RequestedBy Actor       `json:"requested_by"`
	Trigger     ScanTrigger `json:"trigger"`
	State       ReportState `json:"state"`
	Error       string      `json:"error,omitempty"`
	// From and To are the period that it covers. Zero for the state now.
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	// AsOf is the moment its data was read.
	AsOf time.Time `json:"as_of,omitzero"`
	// DataSize and DataSHA256 describe the uncompressed document.
	DataSize       int64        `json:"data_size"`
	DataSHA256     string       `json:"data_sha256,omitempty"`
	Files          []ReportFile `json:"files"`
	ContentVersion int64        `json:"content_version"`
	CreatedAt      time.Time    `json:"created_at"`
	FinishedAt     time.Time    `json:"finished_at,omitzero"`
	// ExpiresAt is when the report is removed. Keep holds it for longer, until
	// somebody takes that back.
	ExpiresAt time.Time `json:"expires_at"`
	Keep      bool      `json:"keep"`
}

// ReportFile is one rendered file of a report.
type ReportFile struct {
	Format ReportFormat `json:"format"`
	// Name is the file name for a download.
	Name string `json:"name"`
	// Rows is the number of table rows in the file, TotalRows how many the
	// data has.
	Rows      int    `json:"rows"`
	TotalRows int    `json:"total_rows"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	// Renderer names the program version that made it.
	Renderer string    `json:"renderer"`
	MadeAt   time.Time `json:"made_at"`
}

// ReportData is what FinishReport stores.
type ReportData struct {
	// Document is the frozen data as JSON.
	Document       []byte
	ContentVersion int64
	From, To, AsOf time.Time
	Files          []RenderedFile
}

// RenderedFile is a file with its contents. The store fills Size and SHA256.
type RenderedFile struct {
	ReportFile
	Contents []byte
}

// ReportTemplate is a definition with a name.
type ReportTemplate struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Definition ReportDefinition `json:"definition"`
	CreatedBy  Actor            `json:"created_by"`
	CreatedAt  time.Time        `json:"created_at"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

// Brand is how a report looks. It cannot take the first and the last section
// away.
type Brand struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// PreparedFor, PreparedBy, Contact and Footer are lines of text.
	PreparedFor string `json:"prepared_for,omitempty"`
	PreparedBy  string `json:"prepared_by,omitempty"`
	Contact     string `json:"contact,omitempty"`
	Footer      string `json:"footer,omitempty"`
	// Accent is a colour, "#1a5fb4", with enough contrast to white.
	Accent string `json:"accent,omitempty"`
	// HideProduct leaves the product name out of the header.
	HideProduct bool `json:"hide_product,omitempty"`
	// Tag proposes the brand for reports about machines with the tag.
	Tag string `json:"tag,omitempty"`
	// LogoType is "image/png", "image/jpeg" or "" without a logo.
	LogoType  string    `json:"logo_type,omitempty"`
	CreatedBy Actor     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// BrandInput is the form of a brand. Logo is nil to keep the stored one, and
// empty to remove it.
type BrandInput struct {
	Brand Brand
	Logo  []byte
}

// ReportPlan makes reports again and again. Without a cadence and a schedule
// it runs only by hand.
type ReportPlan struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Definition is used as it is, or the one of the template TemplateID as it
	// is at the time of the run, when that is set.
	Definition ReportDefinition `json:"definition,omitzero"`
	TemplateID string           `json:"template_id,omitempty"`
	Cadence    *Cadence         `json:"cadence,omitempty"`
	// AfterScheduleID runs the plan when a scan of that schedule has ended,
	// and not at a time.
	AfterScheduleID string `json:"after_schedule_id,omitempty"`
	// Destinations are the mail destinations that get the link. Attach sends
	// the files too, where an admin has allowed it.
	Destinations []string `json:"destinations"`
	Attach       bool     `json:"attach"`
	// OnlyChanges sends nothing when nothing has changed since the last run.
	OnlyChanges bool      `json:"only_changes"`
	Enabled     bool      `json:"enabled"`
	NextRunAt   time.Time `json:"next_run_at,omitzero"`
	LastRunAt   time.Time `json:"last_run_at,omitzero"`
	CreatedBy   Actor     `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// ReportSettings are what an admin decides about reports.
type ReportSettings struct {
	// AttachmentDomains are the mail domains that can get a report as an
	// attachment. Empty means none.
	AttachmentDomains []string `json:"attachment_domains"`
}

// SettingReports is the key of ReportSettings in the settings.
const SettingReports = "report.settings"

// Reports makes, lists and hands out reports. Reading and downloading need
// viewer, SaveSettings needs admin, everything else operator.
// internal/console/report implements it.
//
//console:service
type Reports interface {
	List(ctx context.Context, p Principal, page Page) (List[Report], error)
	Get(ctx context.Context, p Principal, id string) (Report, error)
	// Create queues a report, or one per owner. A worker makes them.
	Create(ctx context.Context, p Principal, def ReportDefinition) ([]Report, error)
	// Download writes a finished file and returns what it is. A format that
	// the report does not have yet is made from its data.
	Download(ctx context.Context, p Principal, id string, format ReportFormat, w io.Writer) (ReportFile, error)
	// Keep holds a report beyond its time, or lets it go.
	Keep(ctx context.Context, p Principal, id string, keep bool) error
	Delete(ctx context.Context, p Principal, id string) error

	Templates(ctx context.Context, p Principal, page Page) (List[ReportTemplate], error)
	Template(ctx context.Context, p Principal, id string) (ReportTemplate, error)
	// SaveTemplate, SaveBrand and SavePlan make one when the ID is empty and
	// change it otherwise.
	SaveTemplate(ctx context.Context, p Principal, in ReportTemplate) (ReportTemplate, error)
	DeleteTemplate(ctx context.Context, p Principal, id string) error
	// CopyTemplate makes another one with the same definition. Without a name
	// it finds a free one.
	CopyTemplate(ctx context.Context, p Principal, id, name string) (ReportTemplate, error)
	// Preview says how large a report will be, without making or storing it.
	PreviewSize(ctx context.Context, p Principal, def ReportDefinition) (ReportSize, error)

	// Basket is what the user has collected in the lists. AddToBasket returns
	// how many entries are new. RemoveFromBasket without entries empties it.
	Basket(ctx context.Context, p Principal) (ReportBasket, error)
	AddToBasket(ctx context.Context, p Principal, in BasketInput) (int, error)
	RemoveFromBasket(ctx context.Context, p Principal, kind BasketKind, refs []string) (int, error)
	// SaveLogo stores a picture for one report. It is drawn again, like that of
	// a brand.
	SaveLogo(ctx context.Context, p Principal, data []byte) (ReportLogo, error)
	Logo(ctx context.Context, p Principal, id string) (data []byte, contentType string, err error)

	Brands(ctx context.Context, p Principal, page Page) (List[Brand], error)
	Brand(ctx context.Context, p Principal, id string) (Brand, error)
	BrandLogo(ctx context.Context, p Principal, id string) (data []byte, contentType string, err error)
	SaveBrand(ctx context.Context, p Principal, in BrandInput) (Brand, error)
	DeleteBrand(ctx context.Context, p Principal, id string) error

	Plans(ctx context.Context, p Principal, page Page) (List[ReportPlan], error)
	Plan(ctx context.Context, p Principal, id string) (ReportPlan, error)
	SavePlan(ctx context.Context, p Principal, in ReportPlan) (ReportPlan, error)
	RunPlan(ctx context.Context, p Principal, id string) ([]Report, error)
	DeletePlan(ctx context.Context, p Principal, id string) error

	// Destinations names what a plan can send to. Operators plan reports and
	// only admins see addresses, so this has none. It needs operator.
	Destinations(ctx context.Context, p Principal) ([]DestinationRef, error)
	Settings(ctx context.Context, p Principal) (ReportSettings, error)
	SaveSettings(ctx context.Context, p Principal, in ReportSettings) error
}

// ReportReader reads reports.
type ReportReader interface {
	Report(ctx context.Context, id string) (Report, error)
	// Reports lists the newest first.
	Reports(ctx context.Context, page Page) (List[Report], error)
	// ReportDocument returns the frozen data, ReportFile one file, both
	// uncompressed. The store compares the digest before it returns them.
	ReportDocument(ctx context.Context, id string) ([]byte, error)
	ReportFile(ctx context.Context, id string, format ReportFormat) (ReportFile, []byte, error)
	ReportTemplate(ctx context.Context, id string) (ReportTemplate, error)
	ReportTemplates(ctx context.Context, page Page) (List[ReportTemplate], error)
	Brand(ctx context.Context, id string) (Brand, error)
	Brands(ctx context.Context, page Page) (List[Brand], error)
	// BrandLogo is not found for a brand without one.
	BrandLogo(ctx context.Context, id string) (data []byte, contentType string, err error)
	ReportPlan(ctx context.Context, id string) (ReportPlan, error)
	ReportPlans(ctx context.Context, page Page) (List[ReportPlan], error)
	DueReportPlans(ctx context.Context, now time.Time) ([]ReportPlan, error)
	// PlansAfterSchedule returns the enabled plans that wait for a schedule.
	PlansAfterSchedule(ctx context.Context, scheduleID string) ([]ReportPlan, error)
	// BasketItems returns the basket of a user, the oldest entry first, without
	// labels.
	BasketItems(ctx context.Context, userID string) ([]BasketItem, error)
	ReportLogo(ctx context.Context, id string) (data []byte, l ReportLogo, err error)
}

// ReportWriter changes reports.
type ReportWriter interface {
	InsertReport(ctx context.Context, r Report) error
	// ClaimReport moves the oldest queued report to running and returns it.
	ClaimReport(ctx context.Context) (r Report, ok bool, err error)
	// FinishReport compresses and stores the data and the files with their
	// digests, and moves the report to ready.
	FinishReport(ctx context.Context, id string, data ReportData, at time.Time) error
	// AddReportFile adds a format to a finished report. One that is there
	// already is a conflict.
	AddReportFile(ctx context.Context, id string, f RenderedFile) error
	FailReport(ctx context.Context, id, reason string, at time.Time) error
	// RequeueReports puts reports that were running when the process ended
	// back into the queue.
	RequeueReports(ctx context.Context) (int, error)
	KeepReport(ctx context.Context, id string, keep bool) error
	DeleteReport(ctx context.Context, id string) error
	// DeleteExpiredReports removes reports whose ExpiresAt has passed, except
	// those with Keep.
	DeleteExpiredReports(ctx context.Context, now time.Time) (int, error)

	// SaveReportTemplate, SaveBrand and SaveReportPlan insert or replace by
	// id. A taken name is a conflict. logo is nil to keep the stored one, and
	// empty to remove it.
	SaveReportTemplate(ctx context.Context, t ReportTemplate) error
	// DeleteReportTemplate is a conflict while a plan uses the template.
	DeleteReportTemplate(ctx context.Context, id string) error
	SaveBrand(ctx context.Context, b Brand, logo []byte) error
	DeleteBrand(ctx context.Context, id string) error
	SaveReportPlan(ctx context.Context, p ReportPlan) error
	SetReportPlanRun(ctx context.Context, id string, ranAt, next time.Time) error
	DeleteReportPlan(ctx context.Context, id string) error

	// AddBasketItems adds entries that are not there yet and returns their
	// number. DeleteBasketItems removes some of a kind, or all entries when the
	// kind is "".
	AddBasketItems(ctx context.Context, userID string, kind BasketKind, refs []string, at time.Time) (int, error)
	DeleteBasketItems(ctx context.Context, userID string, kind BasketKind, refs []string) (int, error)
	InsertReportLogo(ctx context.Context, l ReportLogo, data []byte) error
	// PurgeReportExtras removes entries of baskets that are older than one
	// moment, and logos older than another that no report, template or plan
	// names.
	PurgeReportExtras(ctx context.Context, baskets, logos time.Time) (int, error)
}
