package core

import (
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// The reports of design A: five types on the page /reports, and two that begin somewhere
// else. They count things to fix, as every page does: one row is one thing that a person
// ends with one piece of work (Vulnerability). The nine types of before count findings. They
// stay for who asks for them through the API and for the files of reports that were made with
// them, and Modern turns the ones that have a successor into it.
const (
	// ReportManagement is for people who decide: how it stands, whether it gets better,
	// and what somebody has to say yes or no to.
	ReportManagement ReportType = "management"
	// ReportWork is for people who repair: what to do, by person, with the commands.
	ReportWork ReportType = "work"
	// ReportMachine is everything about one machine.
	ReportMachine ReportType = "machine"
	// ReportProof has what was repaired, each with the scan that read the repaired version.
	ReportProof ReportType = "proof"
	// ReportLists are the lists, for a spreadsheet.
	ReportLists ReportType = "data"

	// ReportThing is about one vulnerability and begins on its page, ReportFlaw about one CVE
	// and begins on the page of that.
	ReportThing ReportType = "vulnerability"
	ReportFlaw  ReportType = "cve"
)

// ReportKinds returns the five types in the order of the page.
func ReportKinds() []ReportType {
	return []ReportType{ReportManagement, ReportWork, ReportMachine, ReportProof, ReportLists}
}

// Counted reports whether a type counts things to fix. The others count findings.
func (t ReportType) Counted() bool {
	return slices.Contains(ReportKinds(), t) || t == ReportThing || t == ReportFlaw
}

// Names of the contents of these types. One name means the same in every type.
const (
	PartTotals   = "totals"
	PartTrend    = "trend"
	PartDecide   = "decide"
	PartFirst    = "first"
	PartApplies  = "applies"
	PartMissed   = "missed"
	PartRisk     = "risk"
	PartWho      = "who"
	PartDates    = "dates"
	PartAccepted = "accepted"
	PartTasks    = "tasks"
	PartSteps    = "steps"
	PartWaiting  = "waiting"
	PartOpen     = "open"
	PartSoftware = "software"
	PartServices = "services"
	PartFixed    = "fixed"
	PartBack     = "back"
	PartCVEs     = "cves"
	PartMachines = "machines"
	PartAttacks  = "attacks"
	PartLinks    = "links"
	PartScans    = "scans"
	PartChecks   = "checks"
)

// reportContents has the contents of each type in their order. The ones that are not there by
// themselves are in reportExtra.
var reportContents = map[ReportType][]ReportSection{
	ReportManagement: {
		{PartTotals, "Severity totals"}, {PartTrend, "Trend, 12 weeks"}, {PartDecide, "Needs a decision"}, {PartFirst, "Fix these first"}, {PartApplies, "Does it apply here"},
		{PartMissed, "Machines not scanned"}, {PartRisk, "Machines most at risk"}, {PartWho, "Who does what"}, {PartDates, "Due dates kept"}, {PartAccepted, "Accepted risks"},
		{PartWaiting, "Waiting for the maker"},
	},
	ReportWork: {{PartTasks, "Tasks for each person"}, {PartSteps, "Steps and commands"}, {PartMissed, "Machines not scanned"}, {PartWaiting, "Waiting for the maker"}},
	ReportMachine: {
		{PartTotals, "Severity totals"}, {PartApplies, "Does it apply here"}, {PartOpen, "Vulnerabilities"}, {PartSoftware, "Software in use"}, {PartServices, "Services and ports"}, {PartFixed, "Fixed in 90 days"},
		{PartWaiting, "Waiting for the maker"},
	},
	ReportProof: {{PartFixed, "Fixes with date and check"}, {PartBack, "Open again"}, {PartDates, "Due dates kept"}, {PartTrend, "Trend, 12 weeks"}, {PartMissed, "Machines not scanned"}, {PartOpen, "What is still open"}},
	ReportLists: {
		{PartOpen, "Vulnerabilities"}, {PartCVEs, "CVEs"}, {PartMachines, "Machines"}, {PartFixed, "Fixed in 90 days"}, {PartAccepted, "Accepted risks"}, {PartWaiting, "Waiting for the maker"},
		{PartScans, "Scans"}, {PartChecks, "Checks"},
	},
	ReportThing: {{PartSteps, "The fix"}, {PartApplies, "Does it apply here"}, {PartCVEs, "CVEs"}},
	ReportFlaw:  {{PartSteps, "What to do"}, {PartMachines, "Machines"}, {PartAttacks, "Attacks"}, {PartLinks, "Threat reports"}},
}

var reportExtra = map[ReportType][]string{
	ReportManagement: {PartWho, PartDates, PartAccepted, PartWaiting},
	ReportWork:       {PartWaiting},
	ReportMachine:    {PartFixed, PartWaiting},
	ReportProof:      {PartTrend, PartOpen},
	ReportLists:      {PartFixed, PartAccepted, PartScans, PartChecks},
}

// ReportUsual are the contents that a type has when nobody chooses.
func ReportUsual(t ReportType) []string {
	out := []string{}
	for _, s := range ReportSections(t) {
		if !slices.Contains(reportExtra[t], s.Name) {
			out = append(out, s.Name)
		}
	}
	return out
}

// kindFormats are the files of these types, the best one first.
func kindFormats(t ReportType) []ReportFormat {
	if t == ReportLists {
		return []ReportFormat{FormatXLSX, FormatCSV, FormatPDF, FormatDOCX, FormatText, FormatHTML, FormatPPTX, FormatMarkdown, FormatJSON}
	}
	return []ReportFormat{FormatPDF, FormatDOCX, FormatXLSX, FormatCSV, FormatText, FormatPPTX, FormatHTML, FormatMarkdown, FormatJSON}
}

// Words of ReportDefinition.Person beside an id of a user or a team.
const personNobody = VulnNobody

// checkKind reports the problems of a definition that only these types have.
func (d ReportDefinition) checkKind(p *Problems) {
	switch {
	case d.Type == ReportMachine && (len(d.Scope.Machines) != 1 || len(d.Scope.Tags)+len(d.Scope.Owners) > 0 || d.PerOwner):
		p.Addf("scope", "Choose the machine that the report is about.")
	case d.Type == ReportThing:
		if _, err := ParseFixKey(d.Vulnerability); err != nil {
			p.Addf("vulnerability", "Choose the vulnerability that the report is about.")
		}
	case d.Type == ReportFlaw && !IsCVE(d.CVE):
		p.Addf("cve", "Write the number like CVE-2023-46604.")
	}
	if d.Type != ReportThing && d.Vulnerability != "" {
		p.Addf("vulnerability", "Only the report about one vulnerability names one.")
	}
	if d.Type != ReportFlaw && d.CVE != "" {
		p.Addf("cve", "Only the report about one CVE names one.")
	}
	if d.Person != "" && (d.Type != ReportWork && d.Type != ReportLists || d.Person != personNobody && !ValidID(d.Person)) {
		p.Addf("person", "Choose a person or a team, for a work list.")
	}
	if len(d.Verdicts)+len(d.Priorities) > 0 || d.WithAccepted {
		p.Addf("severities", "This kind of report is filtered by severity and by the answer to \u201cDoes it apply here\u201d.")
	}
	if len(d.Columns) > 0 {
		p.Addf("columns", "The lists of this kind of report have fixed columns.")
	}
	for _, l := range d.Severities {
		if !l.Valid() {
			p.Addf("severities", "There is no severity %q.", Visible(string(l), 40))
		}
	}
	for _, a := range d.Answers {
		if !slices.Contains(Answers(), a) {
			p.Addf("answers", "There is no answer %q.", Visible(string(a), 40))
		}
	}
	if (len(d.Severities)+len(d.Answers) > 0 || d.KEVOnly) && (d.Type == ReportThing || d.Type == ReportFlaw) {
		p.Addf("severities", "This report is about one thing and has no filter.")
	}
	for _, k := range d.Kinds {
		if k != VulnUpdate && k != VulnSetting && k != VulnWaits {
			p.Addf("kinds", "There is no kind %q.", Visible(string(k), 40))
		}
	}
	if (len(d.Kinds) > 0 || d.LateOnly) && (d.Type == ReportThing || d.Type == ReportFlaw || d.Type == ReportProof) {
		p.Addf("kinds", "This report has no filter about what is late or has to be done.")
	}
}

// modernParts says where the sections of an older type stand today. A section that is not
// here has no place of its own any more: what it said stands in the head or at the end.
var modernParts = map[ReportType]struct {
	to    ReportType
	parts map[string][]string
}{
	ReportExecutive: {ReportManagement, map[string][]string{"answer": {PartTotals}, "decide": {PartDecide}, "first_actions": {PartFirst, PartApplies}, "trend": {PartTrend}, "period_flow": {PartTrend}, "targets_short": {PartDates},
		"by_group": {PartWho, PartRisk}, "not_checked_short": {PartMissed}}},
	ReportTechnical: {ReportLists, map[string][]string{"summary_table": {PartOpen}, "machines": {PartMachines}, "findings": {PartOpen, PartCVEs}, "not_evaluated": {PartMachines}}},
	ReportRemediation: {ReportWork, map[string][]string{"plan_summary": {PartTasks}, "updates": {PartTasks, PartSteps}, "config_changes": {PartTasks, PartSteps}, "no_fix": {PartWaiting},
		"check_again": {PartSteps}}},
	ReportClosed: {ReportProof, map[string][]string{"answer": {PartFixed}, "closed_summary": {PartDates}, "closed_list": {PartFixed}, "closed_not_fixed": {PartFixed}, "reopened_later": {PartBack}}},
	ReportBrief:  {ReportFlaw, map[string][]string{"answer": {PartMachines}, "cve_machines": {PartMachines}, "attacks": {PartAttacks}, "cve_actions": {PartSteps}, "traces": {PartAttacks}, "own_reports": {PartLinks}}},
}

// Modern is the same report in the type that came after its own, with the contents that say
// what its sections said. A type without a successor stays as it is, and so does a report
// with a file that hands rows of findings to a program: JSON. Nobody loses a template or a
// planned report because of the new types.
func (d ReportDefinition) Modern() ReportDefinition {
	x, ok := modernParts[d.Type]
	if !ok || slices.Contains(d.Formats, FormatJSON) {
		return d
	}
	out := d
	out.Type, out.Columns, out.Verdicts, out.Priorities, out.WithAccepted, out.UpdateOrder = x.to, nil, nil, nil, false, ""
	if d.Type == ReportTechnical && len(d.Scope.Machines) == 1 && len(d.Scope.Tags)+len(d.Scope.Owners) == 0 {
		out.Type, x.parts = ReportMachine, map[string][]string{"summary_table": {PartTotals, PartApplies}, "machines": {PartSoftware, PartServices}, "findings": {PartOpen}}
	}
	if out.Type != ReportProof {
		out.Period = ReportPeriod{}
	}
	if len(d.Sections) > 0 {
		var want []string
		for _, name := range d.Sections {
			want = append(want, x.parts[name]...)
		}
		out.Sections = nil
		for _, s := range reportContents[out.Type] { // in the order of the type
			if slices.Contains(want, s.Name) {
				out.Sections = append(out.Sections, s.Name)
			}
		}
	}
	out.Severities = slices.Clone(d.Priorities)
	// The verdict of a finding is the answer of today, as far as somebody chose one.
	for _, v := range d.Verdicts {
		var answers []Answer
		switch v {
		case model.VerdictExposed:
			answers = []Answer{AnswerYes}
		case model.VerdictAffectedNotExposed:
			answers = []Answer{AnswerOnlyIf, AnswerProtected, AnswerNotInUse}
		default:
			answers = []Answer{AnswerNotChecked}
		}
		for _, a := range answers {
			if !slices.Contains(out.Answers, a) {
				out.Answers = append(out.Answers, a)
			}
		}
	}
	allowed := ReportFormatsOf(out)
	out.Formats = slices.DeleteFunc(slices.Clone(d.Formats), func(f ReportFormat) bool { return !slices.Contains(allowed, f) })
	if len(out.Formats) == 0 {
		out.Formats = allowed[:1]
	}
	if label := ReportTypeLabel(d.Type); strings.TrimSpace(d.Title) == "" || d.Title == label {
		out.Title = ReportTypeLabel(out.Type)
	}
	return out
}

// ReportQuarters is how many quarters "Due dates kept" has, the one that runs now with them.
const ReportQuarters = 4

// QuarterSpan is one quarter: its name, its first moment and that of the next one.
type QuarterSpan struct {
	Name      string
	From, End time.Time
}

// LastQuarters are the quarters up to now, the last one first.
func LastQuarters(now time.Time, n int) []QuarterSpan {
	out := make([]QuarterSpan, 0, n)
	for at := now; len(out) < n; {
		name := QuarterName(at)
		from, end, _ := QuarterDays(name)
		out = append(out, QuarterSpan{name, from, end})
		at = from.Add(-time.Hour)
	}
	return out
}

// ReportPreview is a report as it would come out now, in one kind of file. Nothing of it is
// stored.
type ReportPreview struct {
	// Pages is how many pages the file has. About is true when it is a guess: another program
	// sets the pages of a Word document, and a preview of a long report reads a part of it.
	Pages int  `json:"pages"`
	About bool `json:"about,omitempty"`
	// Sheets are the first pages, for a file with pages. Tables are the first rows of the
	// sheets of a workbook, or of the files with commas, and Text the first lines of a text.
	Sheets []Sheet      `json:"sheets,omitempty"`
	Tables []SheetTable `json:"tables,omitempty"`
	Text   string       `json:"text,omitempty"`
	// Says is the answer that the report opens with.
	Says string `json:"says"`
	// Owner and Of are set for one report for each owner: this is the one of Owner, and Of is how
	// many there are.
	Owner string `json:"owner,omitempty"`
	Of    int    `json:"of,omitempty"`
	// Logo is the picture of the brand, for the places in Sheet.Images.
	Logo     []byte `json:"logo,omitempty"`
	LogoType string `json:"logo_type,omitempty"`
}

// Sheet is a page as a drawing. Everything is in points, with 0,0 at the upper left.
type Sheet struct {
	Width  float64      `json:"width"`
	Height float64      `json:"height"`
	Images []SheetImage `json:"images,omitempty"`
	Areas  []SheetArea  `json:"areas,omitempty"`
	Texts  []SheetText  `json:"texts,omitempty"`
}

// SheetImage is the place of the logo.
type SheetImage struct{ X, Y, W, H float64 }

// SheetArea is a shape: filled, or drawn as a line. Path is that of an SVG.
type SheetArea struct {
	Path   string
	Fill   string // a colour, or "none"
	Stroke string
	Wide   float64
	Dash   string
}

// SheetText is a piece of one line. Font is "regular", "medium", "semibold", "mono" or
// "mono-semibold", and W the width that it takes on the page.
type SheetText struct {
	X, Y, W, Size float64
	Font, Fill    string
	Text          string
	// Middle is set by a page that puts X in the middle of a short text, so that another width
	// of a letter in the browser moves nothing.
	Middle bool `json:"-"`
}

// SheetTable is a sheet of a workbook. Total is the number of its rows without the head.
type SheetTable struct {
	Name    string     `json:"name"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	// Numbers are the places of the columns with numbers.
	Numbers []int `json:"numbers,omitempty"`
	Total   int   `json:"total"`
	// More is true when the preview has not counted all rows.
	More bool `json:"more,omitempty"`
}
