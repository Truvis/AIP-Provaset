package core

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/model"
)

// Names of the two sections that open and close every report. No definition,
// template or brand can take them away, so they are in no list of sections.
const (
	SectionAbout  = "about"
	SectionLimits = "limits"
)

// ReportSection is one section of the catalogue. Name is the stable name in a
// definition, Title the heading in the report.
type ReportSection struct {
	Name  string `json:"name"`
	Title string `json:"title"`
}

var reportSections = map[ReportType][]ReportSection{
	ReportExecutive: {
		{"answer", "The answer"}, {"decide", "What we ask you to decide"}, {"first_actions", "Do this first"}, {"trend", "Is it getting better?"}, {"period_flow", "In the period"},
		{"targets_short", "In time"}, {"by_group", "By owner"}, {"not_checked_short", "Not checked"},
	},
	ReportTechnical: {
		{"summary_table", "Findings by verdict"}, {"machines", "Machines"}, {"findings", "Findings"}, {"definitions", "What the words mean"}, {"not_evaluated", "Checks that did not run"},
	},
	ReportRemediation: {
		{"plan_summary", "The plan in short"}, {"updates", "Updates"}, {"config_changes", "Changes of a setting"}, {"no_fix", "No update to install"}, {"check_again", "How to prove it"},
	},
	ReportChanges: {
		{"answer", "The answer"}, {"comparability", "Can the two days be compared?"}, {"ledger", "From then to now"}, {"new_on_machine", "New on a machine"},
		{"new_by_content", "Found by a new detection"}, {"reopened", "Came back"}, {"resolved", "Closed"}, {"worse_better", "Verdict changed"},
		{"accepted_changes", "Accepted risks and false alarms"}, {"retired", "Detection retired"}, {"not_comparable", "Cannot be compared"}, {"unchanged", "Unchanged"},
	},
	ReportClosed: {
		{"answer", "The answer"}, {"closed_summary", "How long it took"}, {"closed_list", "Closed findings"}, {"closed_not_fixed", "Closed without a fix"}, {"reopened_later", "Came back later"},
	},
	ReportTargets: {
		{"answer", "The answer"}, {"policy", "The rule"}, {"matrix", "In time"}, {"overdue", "Late"}, {"due_soon", "Due in the next 14 days"}, {"aging", "How old open findings are"}, {"paused", "Paused"},
	},
	ReportAccepted: {
		{"answer", "The answer"}, {"in_force", "In force"}, {"timeline", "Over time"}, {"ending_soon", "Ends soon"}, {"ended", "Ended in the period"}, {"renewed", "Accepted more than once"},
	},
	ReportCoverage: {
		{"answer", "The answer"}, {"machines_summary", "Machines"}, {"scan_calendar", "Week by week"}, {"access", "Access of each machine"}, {"access_worse", "Read less well than before"},
		{"platforms", "Releases without version data"}, {"content", "Detection content"}, {"not_in_inventory", "In the network, not in the list"},
	},
	ReportBrief: {
		{"answer", "The answer"}, {"cve_machines", "Which machines"}, {"attacks", "What is known about attacks"}, {"cve_actions", "What to do"}, {"traces", "Where to look for traces"}, {"own_reports", "Our own reports"},
	},
	ReportEvidence: {
		{"files", "What is in the pack"}, {"sums", "Does it add up?"}, {"scans", "Scans"}, {"machines_summary", "Machines"}, {"closed_list", "Closed findings"},
	},
}

// ReportSections returns the sections that a type can have, in their usual
// order, without the first and the last one of every report.
func ReportSections(t ReportType) []ReportSection { return slices.Clone(sectionsOfType(t)) }

func sectionsOfType(t ReportType) []ReportSection {
	if t.Counted() {
		return reportContents[t]
	}
	return reportSections[t]
}

// ReportTypeLabel is the name of a type for people.
func ReportTypeLabel(t ReportType) string {
	switch t {
	case ReportManagement:
		return "Management summary"
	case ReportWork:
		return "Work list"
	case ReportMachine:
		return "One machine"
	case ReportProof:
		return "Proof of fixes"
	case ReportLists:
		return "All data"
	case ReportThing:
		return "One vulnerability"
	case ReportFlaw:
		return "One CVE"
	case ReportExecutive:
		return "Management report"
	case ReportTechnical:
		return "Technical detail"
	case ReportRemediation:
		return "Remediation plan"
	case ReportChanges:
		return "Changes"
	case ReportClosed:
		return "Closed findings"
	case ReportTargets:
		return "Targets"
	case ReportAccepted:
		return "Accepted risks"
	case ReportCoverage:
		return "Coverage"
	case ReportEvidence:
		return "Evidence pack"
	case ReportCustom:
		return "Own report"
	case ReportBrief:
		return "Threat brief"
	}
	return "Unknown type"
}

// The columns of the list of a type, as they are in its CSV and XLSX file.
// New ones go to the end. A definition can choose some of them.
var (
	findingColumns = []string{
		"report_id", "as_of", "machine_id", "machine", "address", "access_kind", "tags", "owner", "importance", "detection_id", "title", "package", "installed_version", "fixed_version",
		"verdict", "basis", "severity", "priority", "kev", "state", "first_seen_at", "opened_at", "last_seen_at", "days_open", "due_at", "overdue_days", "not_checked",
		"not_checked_reason", "resolved_at", "resolution", "reopened", "accepted_until", "tier", "reviewed", "content_version", "last_scan_id", "finding_id", "origin",
		"approved_by", "source_package", "platform", "work_state",
	}
	reportColumns = map[ReportType][]string{
		ReportTechnical: findingColumns,
		ReportRemediation: {
			"report_id", "as_of", "task", "kind", "platform", "source_package", "fixed_version", "machine_id", "machine", "address", "installed_version", "findings_closed", "exposed", "exposed_by_version", "kev", "priority", "owner",
			"due_at", "overdue_days", "machine_checked", "last_good_scan_at", "detection_ids", "reviewed",
		},
		ReportChanges: {
			"report_id", "as_of", "change", "at", "machine_id", "machine", "address", "owner", "detection_id", "title", "package", "verdict_before", "verdict_after", "priority_before", "priority_after",
			"installed_before", "installed_after", "fixed_version", "kev", "cause", "reason", "by", "until", "first_seen_at", "machine_checked", "scan_id", "finding_id",
		},
		ReportClosed: {
			"report_id", "as_of", "machine_id", "machine", "address", "owner", "importance", "detection_id", "title", "package", "installed_before", "installed_after", "fixed_version", "verdict", "priority", "kev",
			"first_seen_at", "opened_at", "closed_at", "days_open", "due_at", "target_met", "end_reason", "fixed", "closing_scan_id", "open_again", "finding_id",
		},
		ReportTargets: {
			"report_id", "as_of", "machine_id", "machine", "address", "owner", "importance", "detection_id", "title", "package", "verdict", "priority", "kev", "opened_at", "days_open", "due_at", "due_rule", "result",
			"overdue_days", "closed_at", "confirmed_by_last_scan", "last_good_scan_at", "finding_id",
		},
		ReportAccepted: {
			"report_id", "as_of", "exception_id", "kind", "scope", "machine", "tag", "detection_id", "title", "package", "reason", "created_by", "created_at", "until", "days_left", "in_force", "findings_covered",
			"worst_verdict", "kev", "extended", "accepted_before", "ended_at", "ended_by", "end_reason",
		},
		ReportBrief: {
			"report_id", "as_of", "cve", "machine_id", "machine", "address", "owner", "importance", "platform", "answer", "has_it", "state", "reason", "package", "installed_version", "fixed_version", "due_at", "late", "work_state",
			"last_good_scan_at", "finding_id",
		},
		ReportCoverage: {
			"report_id", "as_of", "machine_id", "machine", "address", "access_kind", "platform", "tags", "owner", "importance", "state", "last_scan_at", "last_good_scan_at", "reason", "access_level", "facts_not_read",
			"facts_lost", "access_since", "detections_evaluated", "detections_failed", "detections_not_run", "weeks_checked", "weeks_in_list", "added_at", "open_findings",
			"version_data", "end_of_support", "version_gap", "waits_for_restart", "containers",
		},
	}
)

// ReportColumns returns the names of the columns that the list of a type can
// have. Types without a list have none.
func ReportColumns(t ReportType) []string { return slices.Clone(reportColumns[t]) }

// DefaultPeriod is the period of a type when a definition names none. Types
// about the state now have none.
func DefaultPeriod(t ReportType) ReportPeriod {
	switch t {
	case ReportExecutive, ReportCustom:
		return ReportPeriod{Kind: PeriodDays, Days: 30}
	case ReportProof:
		return ReportPeriod{Kind: PeriodDays, Days: 30}
	case ReportChanges:
		return ReportPeriod{Kind: PeriodDays, Days: 7}
	case ReportClosed, ReportTargets, ReportAccepted, ReportCoverage, ReportEvidence:
		return ReportPeriod{Kind: PeriodDays, Days: 91}
	}
	return ReportPeriod{}
}

// Further limits of a definition.
const (
	// MaxReportDays is the longest period of a report, the same as the
	// longest trend: a year and a month, so that a yearly report fits.
	MaxReportDays = MaxTrendDays
	// MaxReportScope is the most machines, tags or owners a scope names.
	MaxReportScope = 1000
	maxHandling    = 200
)

// Check reports every problem of the definition. now is for periods that lie
// in the future.
func (d ReportDefinition) Check(now time.Time) error {
	var p Problems
	if !slices.Contains(AllReportTypes(), d.Type) {
		return Invalidf("type", "There is no such kind of report.")
	}
	if d.Type.Counted() {
		d.checkKind(&p)
	} else if len(d.Severities)+len(d.Answers)+len(d.Kinds) > 0 || d.LateOnly || d.Person != "" || d.Vulnerability != "" {
		p.Addf("severities", "This kind of report counts findings and is filtered by verdict and priority.")
	}
	switch {
	case d.Type == ReportBrief && !IsCVE(d.CVE):
		p.Addf("cve", "A threat brief is about one flaw. Write its number like CVE-2023-46604.")
	case d.Type == ReportBrief && (len(d.Verdicts)+len(d.Priorities) > 0 || d.KEVOnly || d.WithAccepted):
		p.Addf("verdicts", "A threat brief says of every machine whether it has the flaw. It has no filter for findings.")
	case d.Type != ReportBrief && !d.Type.Counted() && d.CVE != "":
		p.Addf("cve", "Only a threat brief is about one flaw.")
	}
	allowed := ReportFormatsOf(d)
	if len(d.Formats) == 0 {
		p.Addf("formats", "Choose at least one file format.")
	}
	for i, f := range d.Formats {
		if !slices.Contains(allowed, f) || slices.Contains(d.Formats[:i], f) {
			p.Addf("formats", "The formats of this kind of report are %s, each once.", formatList(allowed))
		}
	}
	oneLine(&p, "title", d.Title, MaxReportTitle, true)
	oneLine(&p, "handling", d.Handling, maxHandling, false)
	if utf8.RuneCountInString(d.Intro) > MaxReportIntro {
		p.Addf("intro", "The introduction has at most %d characters.", MaxReportIntro)
	}
	if utf8.RuneCountInString(d.CoverNote) > MaxReportCover {
		p.Addf("cover_note", "The note below the title has at most %d characters.", MaxReportCover)
	}
	if d.LogoID != "" && !ValidID(d.LogoID) {
		p.Addf("logo_id", "There is no such logo.")
	}
	if d.Type == ReportCustom {
		d.checkCustom(&p)
	} else if len(d.Items) > 0 || d.Picks.Any() {
		p.Addf("items", "Only a custom report has parts and picks. This kind has sections.")
	}
	seen := map[string]bool{}
	for _, name := range d.Sections {
		if d.Type == ReportCustom {
			break // said above
		}
		if seen[name] || !slices.ContainsFunc(sectionsOfType(d.Type), func(s ReportSection) bool { return s.Name == name }) {
			p.Addf("sections", "%q is no section of this kind of report, or it is there twice.", Visible(name, 40))
		}
		seen[name] = true
	}
	for i, name := range d.Columns {
		if d.Type == ReportCustom || d.Type.Counted() {
			break
		}
		if !slices.Contains(reportColumns[d.Type], name) || slices.Contains(d.Columns[:i], name) {
			p.Addf("columns", "%q is no column of this kind of report, or it is there twice.", Visible(name, 40))
		}
	}
	if len(d.Scope.Machines) > MaxReportScope || len(d.Scope.Tags) > MaxReportScope || len(d.Scope.Owners) > MaxReportScope {
		p.Addf("scope", "Name at most %d machines, tags or owners. A tag can stand for any number of machines.", MaxReportScope)
	}
	for _, v := range d.Verdicts {
		if !slices.Contains(ShownVerdicts(), v) {
			p.Addf("verdicts", "There is no finding with the verdict %q.", Visible(string(v), 40))
		}
	}
	for _, l := range d.Priorities {
		if !l.Valid() {
			p.Addf("priorities", "There is no priority %q.", Visible(string(l), 40))
		}
	}
	p.Add(d.Period.check(d.Type, now))
	if d.Zone != "" {
		if _, err := time.LoadLocation(d.Zone); err != nil || d.Zone == "Local" {
			p.Addf("zone", "There is no time zone %q.", Visible(d.Zone, 60))
		}
	}
	if d.PageSize != "" && d.PageSize != PageA4 && d.PageSize != PageLetter {
		p.Addf("page_size", "The paper is a4 or letter.")
	}
	return p.Err()
}

func (r ReportPeriod) check(t ReportType, now time.Time) error {
	none := DefaultPeriod(t).Kind == PeriodNone
	switch r.Kind {
	case PeriodNone:
		return nil
	case PeriodDays, PeriodSinceLastRun:
		if r.Days < 1 && !(r.Kind == PeriodSinceLastRun && r.Days == 0) || r.Days > MaxReportDays {
			return Invalidf("days", "The period has from 1 to %d days.", MaxReportDays)
		}
	case PeriodPreviousMonth, PeriodPreviousQuarter:
	case PeriodDates:
		switch {
		case r.From.IsZero() || r.To.IsZero() || !r.To.After(r.From):
			return Invalidf("from", "The first day must be before the last one.")
		case r.To.Sub(r.From) > (MaxReportDays+1)*24*time.Hour:
			return Invalidf("from", "The period has at most %d days.", MaxReportDays)
		case !r.From.Before(now):
			return Invalidf("from", "The period begins in the future.")
		}
	case PeriodScans:
		if t != ReportChanges && t != ReportCustom {
			return Invalidf("period", "Two scans can be compared in the report Changes and in a custom one.")
		}
		if !ValidID(r.FromScan) || !ValidID(r.ToScan) || r.FromScan == r.ToScan {
			return Invalidf("from_scan", "Choose two different scans.")
		}
	default:
		return Invalidf("period", "There is no period %q.", Visible(string(r.Kind), 40))
	}
	if none {
		return Invalidf("period", "This kind of report shows the state now and has no period.")
	}
	return nil
}

func formatList(fs []ReportFormat) string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = string(f)
	}
	return strings.Join(out, ", ")
}

// oneLine checks a text of one line that people typed.
func oneLine(p *Problems, field, s string, most int, needed bool) {
	switch {
	case needed && strings.TrimSpace(s) == "":
		p.Addf(field, "Write something here.")
	case utf8.RuneCountInString(s) > most || Visible(s, 0) != s:
		p.Addf(field, "This is one line of at most %d visible characters.", most)
	}
}

var accentForm = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// MinAccentContrast is the lowest contrast of an accent colour to white. It is
// what WCAG 2.2 asks for text (level AA), because headings carry the colour.
const MinAccentContrast = 4.5

// Check reports every problem of the brand. The logo is checked where it is
// read.
func (b Brand) Check() error {
	var p Problems
	oneLine(&p, "name", b.Name, 100, true)
	oneLine(&p, "prepared_for", b.PreparedFor, 200, false)
	oneLine(&p, "prepared_by", b.PreparedBy, 200, false)
	oneLine(&p, "contact", b.Contact, 200, false)
	oneLine(&p, "footer", b.Footer, 200, false)
	oneLine(&p, "tag", b.Tag, MaxTagLength, false)
	if b.Accent != "" {
		c, err := ContrastToWhite(b.Accent)
		switch {
		case err != nil:
			p.Add(err)
		case c < MinAccentContrast:
			p.Addf("accent", "This colour is too light to read on white paper. Its contrast is %.1f to 1, and %.1f is needed.", math.Floor(c*10)/10, MinAccentContrast)
		}
	}
	return p.Err()
}

// ContrastToWhite is the contrast of a colour like "#1a5fb4" to white after
// WCAG 2.2, from 1 to 21.
func ContrastToWhite(colour string) (float64, error) {
	if !accentForm.MatchString(colour) {
		return 0, Invalidf("accent", "Write the colour as # and six digits, for example #1a5fb4.")
	}
	n, _ := strconv.ParseUint(colour[1:], 16, 32)
	linear := func(shift uint) float64 {
		v := float64(n>>shift&255) / 255
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 1.05 / (0.2126*linear(16) + 0.7152*linear(8) + 0.0722*linear(0) + 0.05), nil
}

var domainForm = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// Check reports every problem of the settings.
func (s ReportSettings) Check() error {
	var p Problems
	if !slices.Contains([]string{"", StampInternal, StampConfidential, StampNone}, s.Mark) {
		p.Addf("mark", "The mark is %s, %s or %s.", StampInternal, StampConfidential, StampNone)
	}
	if !slices.Contains([]int{0, 365, 730, KeepForEver}, s.KeepDays) {
		p.Addf("keep_days", "Reports stay for 365 or 730 days, or for ever.")
	}
	if s.PageSize != "" && s.PageSize != PageA4 && s.PageSize != PageLetter {
		p.Addf("page_size", "The paper is A4 or Letter.")
	}
	if len(s.AttachmentDomains) > 100 {
		p.Addf("attachment_domains", "Name at most 100 domains.")
	}
	for _, d := range s.AttachmentDomains {
		if len(d) > 253 || !domainForm.MatchString(d) {
			p.Addf("attachment_domains", "%q is no mail domain. Write it like example.com, in small letters and without a wildcard.", Visible(d, 60))
		}
	}
	return p.Err()
}

// Check reports every problem of the plan that can be seen without the store.
func (r ReportPlan) Check(now time.Time) error {
	var p Problems
	oneLine(&p, "name", r.Name, 100, true)
	if r.TemplateID == "" {
		p.Add(r.Definition.Check(now))
	}
	if r.Cadence != nil {
		if p.Add(r.Cadence.Check()); r.Cadence.Kind == CadenceOnce {
			p.Addf("cadence", "A report that is sent once has no plan.")
		}
		if r.AfterScheduleID != "" {
			p.Addf("after_schedule_id", "A plan runs at a time or after a scan schedule, not both.")
		}
	}
	if len(r.Destinations) > 20 {
		p.Addf("destinations", "Send it to at most 20 destinations.")
	}
	if r.Attach && len(r.Destinations) == 0 {
		p.Addf("attach", "Choose a mail destination that gets the files.")
	}
	return p.Err()
}

// ExposedVerdicts are the verdicts that count as exposed in a report: exposed
// alone, without what is exposed by version (decision U1).
func ExposedVerdicts() []model.Verdict { return []model.Verdict{model.VerdictExposed} }

// CheckReportName checks the name of a template.
func CheckReportName(name string) error {
	var p Problems
	oneLine(&p, "name", name, 100, true)
	return p.Err()
}

// AllowsAttachment reports whether an address may get a report as a file. The
// domain has to be in the list itself: a subdomain is another domain.
func (s ReportSettings) AllowsAttachment(address string) bool {
	i := strings.LastIndexByte(address, '@')
	return i > 0 && slices.Contains(s.AttachmentDomains, strings.ToLower(address[i+1:]))
}
