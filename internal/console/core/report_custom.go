package core

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// ReportCustom is a report that somebody puts together: sections of every type
// in any order, each with its own choice, and own text between them. It is not
// one of the nine types of ReportTypes, which have a fixed meaning.
const ReportCustom ReportType = "custom"

// ReportBrief is the threat brief: one flaw on all machines, on one or two pages.
// It needs a flaw, so it begins on the page of a CVE and is not one of
// ReportTypes, which a form can offer by themselves.
const ReportBrief ReportType = "brief"

// AllReportTypes are all of them: those of ReportKinds and the two that begin elsewhere, and
// the nine of before with the custom one and the threat brief.
func AllReportTypes() []ReportType {
	return slices.Concat(ReportKinds(), []ReportType{ReportThing, ReportFlaw}, ReportTypes(), []ReportType{ReportCustom, ReportBrief})
}

// ReportText is the name of a part that is a text of the person who makes the
// report.
const ReportText = "text"

// ReportItem is one part of a custom report: a section of a type, or a text.
// The zero values of the choices mean what the type does by itself.
type ReportItem struct {
	// Section is CustomPart.Key, for example "technical.findings", or "text".
	Section string `json:"section"`
	// Heading replaces the heading of the section. Text is for a text, and for a
	// part with CustomPart.Text, where it stands in place of what the rules say.
	Heading string `json:"heading,omitempty"`
	Text    string `json:"text,omitempty"`
	// Columns, Sort and Group are for parts with a list. Sort is a column, ""
	// for the order of the type, which is the most urgent first. Group is one of
	// CustomPart.Groups. A report has the scan that saw a finding last for ByScan,
	// because its frozen data does not name the one that opened it.
	Columns    []string `json:"columns,omitempty"`
	Sort       string   `json:"sort,omitempty"`
	Descending bool     `json:"descending,omitempty"`
	Group      GroupBy  `json:"group,omitempty"`
	// Rows is the most rows, 0 for as many as a report can show. CSV and XLSX
	// have every row whatever is chosen here.
	Rows   int          `json:"rows,omitempty"`
	Detail ReportDetail `json:"detail,omitempty"`
	// NoCharts writes what a chart shows as words and numbers.
	NoCharts bool `json:"no_charts,omitempty"`
}

// ReportDetail is how much a list says about each row.
type ReportDetail string

const (
	// DetailNormal is a table.
	DetailNormal ReportDetail = ""
	// DetailSummary has the numbers of each group and no row.
	DetailSummary ReportDetail = "summary"
	// DetailFull has everything that is known about each row. For a finding
	// that is the chain of checks with its evidence.
	DetailFull ReportDetail = "full"
)

// ReportDetails returns the levels of detail.
func ReportDetails() []ReportDetail {
	return []ReportDetail{DetailNormal, DetailSummary, DetailFull}
}

// ReportPicks are findings, machines, CVEs and updates that somebody chose one
// by one. When there are any, the report is about them, within its scope and
// its filters, and says how much of the scope it leaves out.
//
// A machine stands for its findings. A CVE and an update are looked for on
// every machine of the scope, so all of these stay in the report, also those
// that were not checked: nobody knows whether they have it.
type ReportPicks struct {
	Findings []string `json:"findings,omitempty"` // ids
	Machines []string `json:"machines,omitempty"` // ids
	// Detections are CVEs, or the ids of detections without one.
	Detections []string `json:"detections,omitempty"`
	Updates    []string `json:"updates,omitempty"` // keys of /fixes
}

// Len is the number of picks.
func (p ReportPicks) Len() int {
	return len(p.Findings) + len(p.Machines) + len(p.Detections) + len(p.Updates)
}

// Any reports whether something was picked.
func (p ReportPicks) Any() bool { return p.Len() > 0 }

// CustomPart is a section that a custom report can have, with what can be chosen
// for it.
type CustomPart struct {
	Key   string     `json:"key"` // "technical.findings"
	Type  ReportType `json:"type"`
	Name  string     `json:"name"` // of the section in its type
	Title string     `json:"title"`
	// About says in one sentence what it shows.
	About string `json:"about"`
	// Columns are those of its list, none for a part without one. Usual are the
	// columns that a page shows when none are chosen.
	Columns []string       `json:"columns"`
	Usual   []string       `json:"usual_columns"`
	Groups  []GroupBy      `json:"groups"`
	Details []ReportDetail `json:"details"`
	// Charts is true for a part with a drawing that can be switched off.
	Charts bool `json:"charts"`
	// Period is true when the part is about a time and not only about now.
	Period bool `json:"period"`
	// Findings is true when the filters and the picks change its numbers.
	Findings bool `json:"findings"`
	// Text is true when somebody can write their own text in its place.
	Text bool `json:"text"`
}

// List reports whether the part has a list with rows.
func (p CustomPart) List() bool { return len(p.Columns) > 0 }

// Limits of a custom report.
const (
	MaxReportItems   = 40
	MaxReportHeading = 120
	MaxReportText    = 4000
	MaxReportCover   = 1000
	// MaxReportPicks is the most picks of one kind.
	MaxReportPicks = 1000
	// MaxPageColumns is the most columns of a table on a page. CSV and XLSX
	// have every column that was chosen.
	MaxPageColumns = 10
	// MaxFullRows is the most rows with full detail in one part, when no
	// number is chosen.
	MaxFullRows = 500
)

// reportParts has what the sections of the types can do. A section that is not
// here belongs to its type alone: the evidence pack describes its own files.
var reportParts = map[string]CustomPart{
	"executive.answer":            {About: "One sentence about what is exposed, with four numbers", Period: true, Findings: true},
	"executive.decide":            {About: "Up to three requests by fixed rules: who has no owner, who is late, who was not checked. Or your own text", Findings: true, Text: true},
	"executive.first_actions":     {About: "The five updates that end the most urgent findings", Findings: true},
	"executive.trend":             {About: "Exposed findings for each day of the period, with the machines that were not checked", Charts: true, Period: true, Findings: true},
	"executive.period_flow":       {About: "What was added and what went away in the period, as a sum", Period: true, Findings: true},
	"executive.targets_short":     {About: "How many due dates of the period were met", Charts: true, Period: true, Findings: true},
	"executive.by_group":          {About: "The machines of each owner, by their worst finding", Charts: true, Findings: true},
	"executive.not_checked_short": {About: "Machines that no scan reached lately, and why", Columns: machineListColumns, Usual: []string{"machine", "platform", "owner", "reason", "last_good_scan_at"}},

	"technical.summary_table": {About: "Open findings by verdict and priority", Findings: true},
	"technical.machines":      {About: "Every machine of the scope with the number of its findings", Columns: machineListColumns, Usual: []string{"machine", "platform", "owner", "open_findings", "state", "last_good_scan_at"}, Findings: true},
	"technical.findings":      {About: "The open findings. With full detail each one has its chain of checks and the evidence", Columns: findingColumns, Usual: []string{"machine", "title", "detection_id", "verdict", "installed_version", "fixed_version", "priority", "due_at"}, Findings: true},
	"technical.definitions":   {About: "What the words of a report mean"},
	"technical.not_evaluated": {About: "Machines on which some detections could not run"},

	"remediation.plan_summary":   {About: "How many updates close how many findings, and the ten best", Charts: true, Findings: true},
	"remediation.updates":        {About: "Every update with the machines that need it", Columns: reportColumns[ReportRemediation], Usual: []string{"machine", "source_package", "fixed_version", "installed_version", "findings_closed", "exposed", "owner", "due_at"}, Findings: true},
	"remediation.config_changes": {About: "Settings that end an exposure without an update", Findings: true},
	"remediation.no_fix":         {About: "Findings that no update ends", Columns: reportColumns[ReportRemediation], Usual: []string{"machine", "source_package", "kind", "detection_ids", "exposed", "owner"}, Findings: true},
	"remediation.check_again":    {About: "How to prove that an update helped"},

	"changes.answer":           {About: "One sentence about what changed in the period", Period: true, Findings: true},
	"changes.comparability":    {About: "What else differs between the two days", Period: true, Findings: true},
	"changes.ledger":           {About: "The sum from the first day to the last one, by cause", Charts: true, Period: true, Findings: true},
	"changes.new_on_machine":   {About: "Findings that are new on their machine"},
	"changes.new_by_content":   {About: "Findings that only a new detection made visible"},
	"changes.reopened":         {About: "Findings that had been closed and came back"},
	"changes.resolved":         {About: "Findings that a scan no longer found"},
	"changes.worse_better":     {About: "Findings with another verdict or priority than before"},
	"changes.accepted_changes": {About: "Risks that were accepted and false alarms, and those that ended"},
	"changes.retired":          {About: "Findings whose detection left the content. They are not fixed"},
	"changes.not_comparable":   {About: "Findings on machines that were not checked at the end"},
	"changes.unchanged":        {About: "How many findings stayed as they were", Period: true, Findings: true},

	"closed.answer":           {About: "One sentence about what was closed in the period", Period: true, Findings: true},
	"closed.closed_summary":   {About: "How long it took, with the findings that are still open counted in", Charts: true, Period: true, Findings: true},
	"closed.closed_list":      {About: "Findings that a scan proved to be fixed"},
	"closed.closed_not_fixed": {About: "Findings that left the list without a fix"},
	"closed.reopened_later":   {About: "Closed findings that are open again"},

	"targets.answer":   {About: "One sentence about what is late", Period: true, Findings: true},
	"targets.policy":   {About: "The rule for due dates, and since when it holds", Period: true},
	"targets.matrix":   {About: "Due dates of the period that were met, by priority and importance", Charts: true, Period: true, Findings: true},
	"targets.overdue":  {About: "Open findings past their due date"},
	"targets.due_soon": {About: "Open findings that are due in the next 14 days"},
	"targets.aging":    {About: "How long the open findings have been open", Charts: true, Period: true, Findings: true},
	"targets.paused":   {About: "Findings whose clock stands still, because their risk is accepted", Period: true, Findings: true},

	"accepted.answer":      {About: "One sentence about accepted risks and false alarms", Period: true},
	"accepted.in_force":    {About: "Exceptions that count now, with reason and end"},
	"accepted.timeline":    {About: "Exceptions of the period on a line of time", Charts: true, Period: true},
	"accepted.ending_soon": {About: "Exceptions that end soon"},
	"accepted.ended":       {About: "Exceptions that ended in the period"},
	"accepted.renewed":     {About: "Risks that were accepted more than once", Period: true},

	"coverage.answer":           {About: "One sentence about which machines were checked", Period: true},
	"coverage.machines_summary": {About: "Machines by how well they could be read", Charts: true, Period: true},
	"coverage.scan_calendar":    {About: "Which week which machine was checked", Period: true},
	"coverage.access":           {About: "The access of each machine, and what could not be read", Columns: reportColumns[ReportCoverage], Usual: []string{"machine", "platform", "owner", "state", "access_level", "facts_not_read", "last_good_scan_at", "reason"}, Period: true},
	"coverage.access_worse":     {About: "Machines that are read less well than before", Period: true},
	"coverage.platforms":        {About: "Systems that the version data does not cover", Period: true},
	"coverage.content":          {About: "The detection content: how much of it was reviewed and tested", Period: true},
	"coverage.not_in_inventory": {About: "Addresses that a search found and that are no known machine", Period: true},

	"evidence.scans": {About: "Scans of these machines for each week", Charts: true, Period: true},
}

// machineListColumns are the columns of a list of machines.
var machineListColumns = []string{
	"machine_id", "machine", "address", "access_kind", "platform", "tags", "owner", "importance", "state", "last_scan_at", "last_good_scan_at", "reason", "access_level", "facts_not_read", "facts_lost", "access_since",
	"detections_evaluated", "detections_failed", "detections_not_run", "added_at", "open_findings", "version_data", "end_of_support", "version_gap", "waits_for_restart", "containers",
}

func init() {
	fill := func(keys []string, columns, usual []string) {
		for _, k := range keys {
			p := reportParts[k]
			p.Columns, p.Usual, p.Period, p.Findings = columns, usual, true, !strings.HasPrefix(k, "accepted.")
			reportParts[k] = p
		}
	}
	fill([]string{"changes.new_on_machine", "changes.new_by_content", "changes.reopened", "changes.resolved", "changes.worse_better", "changes.accepted_changes", "changes.retired", "changes.not_comparable"},
		reportColumns[ReportChanges], []string{"machine", "title", "detection_id", "verdict_before", "verdict_after", "priority_after", "at", "cause"})
	fill([]string{"closed.closed_list", "closed.closed_not_fixed", "closed.reopened_later"}, reportColumns[ReportClosed], []string{"machine", "title", "detection_id", "installed_before", "installed_after", "closed_at", "days_open", "end_reason"})
	fill([]string{"targets.overdue", "targets.due_soon"}, reportColumns[ReportTargets], []string{"machine", "title", "detection_id", "verdict", "priority", "due_at", "overdue_days", "owner"})
	fill([]string{"accepted.in_force", "accepted.ending_soon", "accepted.ended"}, reportColumns[ReportAccepted], []string{"title", "detection_id", "kind", "scope", "machine", "reason", "created_by", "until"})
	for key, p := range reportParts {
		p.Key = key
		kind, name, _ := strings.Cut(key, ".")
		p.Type, p.Name = ReportType(kind), name
		i := slices.IndexFunc(reportSections[p.Type], func(s ReportSection) bool { return s.Name == name })
		p.Title = reportSections[p.Type][i].Title // a part without a section would end the program at its start, in the first test
		// Two columns of every list are about the report and stand on its first
		// page.
		p.Columns = slices.DeleteFunc(slices.Clone(p.Columns), func(c string) bool { return c == "report_id" || c == "as_of" })
		has := func(names ...string) bool {
			return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(p.Columns, n) })
		}
		p.Groups, p.Details = []GroupBy{}, []ReportDetail{DetailNormal}
		if p.List() {
			p.Details = ReportDetails()
			for _, g := range []struct {
				by      GroupBy
				columns []string
			}{{ByMachine, []string{"detection_id", "detection_ids"}}, {ByOwner, []string{"owner"}}, {ByProduct, []string{"source_package", "package"}}, {ByAttacks, []string{"kev"}}, {ByScan, []string{"last_scan_id", "scan_id", "closing_scan_id"}}} {
				if has(g.columns...) {
					p.Groups = append(p.Groups, g.by)
				}
			}
		} else {
			p.Columns, p.Usual = []string{}, []string{}
		}
		reportParts[key] = p
	}
}

// CustomParts returns every part that a custom report can have, by type in the
// order of the types.
func CustomParts() []CustomPart {
	var out []CustomPart
	for _, t := range ReportTypes() {
		for _, s := range reportSections[t] {
			if p, ok := reportParts[string(t)+"."+s.Name]; ok {
				out = append(out, p)
			}
		}
	}
	return out
}

// CustomPartOf returns a part by its key.
func CustomPartOf(key string) (CustomPart, bool) {
	p, ok := reportParts[key]
	return p, ok
}

// ReportColumnLabel is the head of a column for people.
func ReportColumnLabel(name string) string {
	if s, ok := map[string]string{
		"kev": "Known exploited", "detection_id": "CVE", "detection_ids": "CVEs", "machine_id": "Machine id", "source_package": "Source package", "platform": "System", "at": "On", "by": "By", "due_at": "Due", "tier": "Test level",
		"priority_before": "Priority then", "priority_after": "Priority", "verdict_before": "Then", "verdict_after": "Now", "installed_before": "Installed before", "installed_after": "Installed now", "installed_version": "Installed", "fixed_version": "Fixed in",
		"opened_at": "Open since", "first_seen_at": "First seen", "last_seen_at": "Last seen", "last_scan_at": "Last scan", "last_good_scan_at": "Last good scan", "findings_closed": "Closes", "not_checked_reason": "Why not checked",
		"created_by": "Decided by", "created_at": "Decided on", "importance": "Importance", "kind": "Kind", "worst_verdict": "Worst verdict", "accepted_before": "Accepted before", "extended": "Times extended", "state": "State",
		"exposed_by_version": "Exposed by version", "machine_checked": "Machine checked", "overdue_days": "Days late", "confirmed_by_last_scan": "Seen by the last scan", "end_reason": "Why closed", "access_kind": "Access by", "access_level": "Access",
		"version_data": "Version data", "end_of_support": "End of support", "version_gap": "What the version data leaves open", "waits_for_restart": "Runs since before an update", "containers": "Containers, not checked", "weeks_in_list": "Weeks in the list", "approved_by": "Batch review by", "days_open": "Days open", "access_since": "Access since",
	}[name]; ok {
		return s
	}
	for _, end := range []string{"_at"} {
		name = strings.TrimSuffix(name, end)
	}
	name = strings.ReplaceAll(name, "_", " ")
	return strings.ToUpper(name[:1]) + name[1:]
}

// ReportFormatsOf returns the formats that the report of a definition can have.
// For the nine types they follow from the type. A custom report has XLSX when it
// has a list, and CSV when it has exactly one, because a CSV file holds one
// table.
func ReportFormatsOf(d ReportDefinition) []ReportFormat {
	if d.Type != ReportCustom {
		return ReportFormats(d.Type)
	}
	lists := 0
	for _, x := range d.Items {
		if p, ok := reportParts[x.Section]; ok && p.List() {
			lists++
		}
	}
	out := []ReportFormat{FormatPDF, FormatHTML, FormatDOCX, FormatPPTX}
	if lists > 0 {
		out = append(out, FormatXLSX)
	}
	if lists == 1 {
		out = append(out, FormatCSV)
	}
	return append(out, FormatMarkdown, FormatJSON)
}

// NeedsPeriod reports whether a custom report has a part about a time.
func (d ReportDefinition) NeedsPeriod() bool {
	return slices.ContainsFunc(d.Items, func(x ReportItem) bool { return reportParts[x.Section].Period })
}

// AsCustom turns the definition of one of the nine types into that of a custom
// report with the same sections, so that somebody can go on from it. A section
// that belongs to its type alone is left out.
func (d ReportDefinition) AsCustom() ReportDefinition {
	if d.Type == ReportCustom {
		return d
	}
	names := d.Sections
	if len(names) == 0 {
		for _, s := range reportSections[d.Type] {
			names = append(names, s.Name)
		}
	}
	out := d
	out.Type, out.Sections, out.Columns, out.Items = ReportCustom, nil, nil, nil
	for _, name := range names {
		part, ok := reportParts[string(d.Type)+"."+name]
		if !ok {
			continue
		}
		x := ReportItem{Section: part.Key}
		for _, c := range d.Columns {
			if slices.Contains(part.Columns, c) {
				x.Columns = append(x.Columns, c)
			}
		}
		out.Items = append(out.Items, x)
	}
	allowed := ReportFormatsOf(out)
	out.Formats = slices.DeleteFunc(slices.Clone(d.Formats), func(f ReportFormat) bool { return !slices.Contains(allowed, f) })
	if len(out.Formats) == 0 {
		out.Formats = []ReportFormat{FormatPDF}
	}
	return out
}

// checkCustom reports every problem of the parts of a custom report. The fields
// are named by the place of the part: "items.2.columns".
func (d ReportDefinition) checkCustom(p *Problems) {
	if len(d.Sections) > 0 || len(d.Columns) > 0 {
		p.Addf("sections", "A custom report has its sections and columns in its parts.")
	}
	if len(d.Items) > MaxReportItems {
		p.Addf("items", "A report has at most %d parts.", MaxReportItems)
	}
	data := false
	for i, x := range d.Items[:min(len(d.Items), MaxReportItems)] {
		field := func(name string) string { return fmt.Sprintf("items.%d.%s", i, name) }
		oneLine(p, field("heading"), x.Heading, MaxReportHeading, false)
		if x.Section == ReportText {
			switch {
			case strings.TrimSpace(x.Text) == "" && strings.TrimSpace(x.Heading) == "":
				p.Addf(field("text"), "Write something here, or take this part away.")
			case utf8.RuneCountInString(x.Text) > MaxReportText:
				p.Addf(field("text"), "A text has at most %d characters.", MaxReportText)
			}
			if len(x.Columns) > 0 || x.Sort != "" || x.Group != "" || x.Rows != 0 || x.Detail != "" || x.Descending {
				p.Addf(field("section"), "A text has no columns, rows or groups.")
			}
			continue
		}
		part, ok := reportParts[x.Section]
		if !ok {
			p.Addf(field("section"), "There is no section %q for a custom report.", Visible(x.Section, 60))
			continue
		}
		data = true
		switch {
		case x.Text != "" && !part.Text:
			p.Addf(field("text"), "%s has no text of its own.", part.Title)
		case utf8.RuneCountInString(x.Text) > MaxReportText:
			p.Addf(field("text"), "A text has at most %d characters.", MaxReportText)
		}
		for k, c := range x.Columns {
			if !slices.Contains(part.Columns, c) || slices.Contains(x.Columns[:k], c) {
				p.Addf(field("columns"), "%q is no column of %s, or it is there twice.", Visible(c, 40), part.Title)
			}
		}
		if x.Sort != "" && !slices.Contains(part.Columns, x.Sort) {
			p.Addf(field("sort"), "%s cannot be sorted by %q.", part.Title, Visible(x.Sort, 40))
		}
		if x.Descending && x.Sort == "" {
			p.Addf(field("sort"), "Choose the column to sort by.")
		}
		if x.Group != "" && !slices.Contains(part.Groups, x.Group) {
			p.Addf(field("group"), "%s cannot be grouped by %q.", part.Title, Visible(string(x.Group), 40))
		}
		if !slices.Contains(part.Details, x.Detail) {
			p.Addf(field("detail"), "%s has no level of detail %q.", part.Title, Visible(string(x.Detail), 40))
		}
		if x.Rows < 0 || x.Rows > MaxReportRows || x.Rows > 0 && !part.List() {
			p.Addf(field("rows"), "Choose from 1 to %d rows, for a section with a list.", MaxReportRows)
		}
	}
	if !data {
		p.Addf("items", "Choose at least one section with data. A text alone is no report.")
	}
	d.Picks.check(p)
}

func (x ReportPicks) check(p *Problems) {
	for _, k := range []struct {
		field string
		list  []string
		ok    func(string) bool
	}{{"picks.findings", x.Findings, ValidID}, {"picks.machines", x.Machines, ValidID}, {"picks.detections", x.Detections, ValidDetectionPick}, {"picks.updates", x.Updates, func(s string) bool { _, err := ParseFixKey(s); return err == nil }}} {
		if len(k.list) > MaxReportPicks {
			p.Addf(k.field, "Pick at most %d of one kind. A tag or a filter can stand for any number.", MaxReportPicks)
			continue
		}
		seen := map[string]bool{}
		for _, id := range k.list {
			if !k.ok(id) || seen[id] {
				p.Addf(k.field, "%q cannot be picked, or it is there twice.", Visible(id, 60))
				break
			}
			seen[id] = true
		}
	}
}

// ValidDetectionPick reports whether a text can be the id of a detection.
func ValidDetectionPick(s string) bool {
	return s != "" && len(s) <= 100 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.:", r))
	})
}

// ReportStarter is a custom report to begin with, made for a kind of reader.
type ReportStarter struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	// For says who reads it and what they get.
	For        string           `json:"for"`
	Definition ReportDefinition `json:"definition"`
}

// ReportStarters returns the starting points for three kinds of readers. They
// are definitions like any other, to be changed.
func ReportStarters() []ReportStarter {
	return []ReportStarter{
		{Name: "executive", Label: "For management", For: "People who decide: what is exposed, whether it gets better, who has to act. No list of findings",
			Definition: ReportDefinition{Type: ReportCustom, Title: "Security of our machines", Period: ReportPeriod{Kind: PeriodDays, Days: 30}, Formats: []ReportFormat{FormatPDF, FormatPPTX, FormatDOCX}, Items: []ReportItem{
				{Section: "executive.answer"}, {Section: "executive.decide"}, {Section: "executive.trend"}, {Section: "executive.by_group"}, {Section: "executive.first_actions"}, {Section: "executive.targets_short"}, {Section: "accepted.ending_soon", Rows: 10},
				{Section: "executive.not_checked_short", Detail: DetailSummary, Group: ByOwner},
			}}},
		{Name: "engineer", Label: "For security engineers", For: "People who judge findings: every exposed finding with its chain of checks and the evidence, what changed, and what the scans could not see",
			Definition: ReportDefinition{Type: ReportCustom, Title: "Findings in detail", Period: ReportPeriod{Kind: PeriodDays, Days: 7}, Formats: []ReportFormat{FormatHTML, FormatDOCX, FormatXLSX}, Items: []ReportItem{
				{Section: "technical.summary_table"}, {Section: "technical.findings", Detail: DetailFull, Group: ByMachine, Rows: 100}, {Section: "technical.findings", Heading: "All open findings by product", Group: ByProduct, Rows: 1000},
				{Section: "changes.ledger"}, {Section: "changes.new_on_machine", Rows: 200}, {Section: "changes.worse_better", Rows: 200}, {Section: "coverage.access_worse"}, {Section: "technical.not_evaluated"}, {Section: "coverage.platforms"}, {Section: "technical.definitions"},
			}}},
		{Name: "it_team", Label: "For IT teams", For: "People who install updates: what to install where, by owner, what is late and what is due next",
			Definition: ReportDefinition{Type: ReportCustom, Title: "What to do on our machines", Period: ReportPeriod{Kind: PeriodDays, Days: 30}, Formats: []ReportFormat{FormatPDF, FormatDOCX, FormatXLSX}, Items: []ReportItem{
				{Section: "remediation.plan_summary"}, {Section: "remediation.updates", Group: ByOwner, Columns: []string{"machine", "source_package", "installed_version", "fixed_version", "findings_closed", "kev", "due_at"}}, {Section: "targets.overdue", Group: ByOwner, Rows: 500},
				{Section: "targets.due_soon", Rows: 200}, {Section: "remediation.config_changes"}, {Section: "remediation.no_fix", Rows: 200}, {Section: "executive.not_checked_short"}, {Section: "remediation.check_again"},
			}}},
	}
}

// ReportSize says how large a report will be, before it is made.
type ReportSize struct {
	// Exact is true when the numbers of rows come from the data as it is now.
	// Without it they are a count from the index of the store, and the parts
	// about the past are not known.
	Exact bool `json:"exact"`
	// Pages is about how many pages a PDF has, 0 when it is not known. Rows are
	// the rows of lists that the pages show, TotalRows how many there are.
	Pages     int `json:"pages"`
	Rows      int `json:"rows"`
	TotalRows int `json:"total_rows"`
	// Reports is how many reports a run makes: one, or one for each owner. The
	// other numbers are then for all owners together.
	Reports int `json:"reports"`
	// The machines of the report, those of them that were checked, and the open
	// findings: in the report, left out by the filters, and not picked.
	Machines        int `json:"machines"`
	MachinesChecked int `json:"machines_checked"`
	Findings        int `json:"findings"`
	LeftOut         int `json:"left_out"`
	NotPicked       int `json:"not_picked"`
	// Sections are the parts in their order, with the first and the last one.
	Sections []ReportSizeSection `json:"sections"`
	// Formats are those that the report can have.
	Formats []ReportFormat `json:"formats"`
	// Remarks say what somebody should know before the report is made.
	Remarks []string  `json:"remarks"`
	AsOf    time.Time `json:"as_of"`
}

// ReportSizeSection is one part of the preview.
type ReportSizeSection struct {
	Key   string `json:"key"`
	Title string `json:"title"`
	Rows  int    `json:"rows"`
	Total int    `json:"total"`
	// Known is false when nobody knows before the report is made.
	Known bool `json:"known"`
}

// BasketKind says what an entry of a basket is.
type BasketKind string

const (
	BasketFinding   BasketKind = "finding"
	BasketMachine   BasketKind = "machine"
	BasketDetection BasketKind = "detection" // a CVE, or another detection
	BasketUpdate    BasketKind = "update"
)

// BasketKinds returns the kinds in the order of a page.
func BasketKinds() []BasketKind {
	return []BasketKind{BasketFinding, BasketMachine, BasketDetection, BasketUpdate}
}

// BasketItem is an entry of the report basket of a user.
type BasketItem struct {
	Kind BasketKind `json:"kind"`
	// Ref is the id of the finding, the machine or the detection, or the key of
	// the update.
	Ref string `json:"ref"`
	// Label and Detail name it for people. Gone is true when it does not exist
	// any more.
	Label   string    `json:"label"`
	Detail  string    `json:"detail,omitempty"`
	Gone    bool      `json:"gone,omitempty"`
	AddedAt time.Time `json:"added_at"`
}

// ReportBasket is what a user has collected for a report while working in the
// lists. It belongs to one user. A report takes a copy of it, so that emptying
// the basket changes no report and no template.
type ReportBasket struct {
	Items []BasketItem `json:"items"`
	Picks ReportPicks  `json:"picks"`
}

// BasketInput adds entries: single ones by Refs, or every finding or machine
// that a filter matches.
type BasketInput struct {
	Kind     BasketKind
	Refs     []string
	Findings *FindingFilter
	Machines *MachineFilter
}

// BasketKeep is how long an entry of a basket is kept that nobody used.
const BasketKeep = 90 * 24 * time.Hour

// Check reports what is wrong with the input.
func (in BasketInput) Check() error {
	var p Problems
	if !slices.Contains(BasketKinds(), in.Kind) {
		p.Addf("kind", "Pick findings, machines, CVEs or updates.")
		return p.Err()
	}
	filter := in.Findings != nil || in.Machines != nil
	switch {
	case in.Findings != nil && in.Kind != BasketFinding || in.Machines != nil && in.Kind != BasketMachine:
		p.Addf("filter", "A filter picks findings or machines.")
	case filter && len(in.Refs) > 0:
		p.Addf("ids", "Select single rows or everything that matches, not both.")
	case !filter && len(in.Refs) == 0:
		p.Addf("ids", "Nothing is selected.")
	}
	picks := picksOf(in.Kind, in.Refs)
	picks.check(&p)
	for i, f := range p.list {
		if strings.HasPrefix(f.Field, "picks.") {
			p.list[i].Field = "ids"
		}
	}
	return p.Err()
}

func picksOf(kind BasketKind, refs []string) (p ReportPicks) {
	switch kind {
	case BasketFinding:
		p.Findings = refs
	case BasketMachine:
		p.Machines = refs
	case BasketDetection:
		p.Detections = refs
	case BasketUpdate:
		p.Updates = refs
	}
	return p
}

// PicksOf turns the entries of a basket into picks.
func PicksOf(items []BasketItem) ReportPicks {
	var p ReportPicks
	for _, x := range items {
		one := picksOf(x.Kind, []string{x.Ref})
		p.Findings, p.Machines = append(p.Findings, one.Findings...), append(p.Machines, one.Machines...)
		p.Detections, p.Updates = append(p.Detections, one.Detections...), append(p.Updates, one.Updates...)
	}
	return p
}

// ReportLogo is a picture for one report, apart from the logo of a brand.
type ReportLogo struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"` // "image/png" or "image/jpeg"
	Size      int       `json:"size"`
	CreatedBy Actor     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// LogoKeep is how long a logo is kept that no report, template or plan uses.
const LogoKeep = 7 * 24 * time.Hour
