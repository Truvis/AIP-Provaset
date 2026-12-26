package web

import (
	"strings"
	"time"

	"provaset/internal/console/core"
)

// The words of the pages about reports. The names of types and sections come
// from core, because the reports print them too.

// reportAnswers says what each type answers.
var reportAnswers = map[core.ReportType]string{
	core.ReportExecutive:   "One or two pages. What is exposed, what to do first, is it getting better.",
	core.ReportTechnical:   "Every finding with the steps that led to its verdict. With one machine it is the report of that machine.",
	core.ReportRemediation: "One line per update, with the machines under it.",
	core.ReportChanges:     "What is new, closed, back or could not be compared between two days.",
	core.ReportClosed:      "What was closed, the version before and after, and how long it took.",
	core.ReportTargets:     "Which due dates were met and which were missed.",
	core.ReportAccepted:    "Which risks were accepted, by whom, why and until when.",
	core.ReportCoverage:    "Which machines were checked, how well, and which were not.",
	core.ReportEvidence:    "A ZIP with all lists of a period, for an auditor.",
	core.ReportCustom:      "Parts that somebody put together, with text of their own.",
	core.ReportBrief:       "One or two pages about one CVE with your machines, frozen on the day.",
}

// formOf is the page on which a report of a type begins that the form for new
// reports does not know: the builder for a custom one, and the page of the flaw
// for a threat brief. It is "" for all others.
func formOf(d core.ReportDefinition, what, id string) string {
	switch d.Type {
	case core.ReportCustom:
		return builderPath(what, id)
	case core.ReportBrief:
		return "/cve/" + d.CVE
	}
	return ""
}

// reportTitles are proposed as the title of a report.
var reportTitles = map[core.ReportType]string{
	core.ReportExecutive:   "Vulnerability summary for management",
	core.ReportTechnical:   "Findings of all machines, in detail",
	core.ReportRemediation: "What to install, and where",
	core.ReportChanges:     "What has changed",
	core.ReportClosed:      "Findings that were closed",
	core.ReportTargets:     "Due dates, met and missed",
	core.ReportAccepted:    "Accepted risks and false alarms",
	core.ReportCoverage:    "Which machines were checked, and how well",
	core.ReportEvidence:    "Evidence of the period",
}

const (
	aboutTitle   = "About this report"
	aboutSub     = "Time, scope, machines, findings left out, content. Always the first section"
	limitsTitle  = "What this report cannot tell"
	limitsSub    = "The limits of a scan. Always the last section, also with your own brand"
	handlingText = "Confidential: contains open weaknesses"
)

// sectionTexts says what is in a section. A section can be in several types,
// and then says the same in all of them.
var sectionTexts = map[string]string{
	"answer": "One sentence and four numbers", "decide": "Up to three requests by fixed rules: an owner, a date, the access", "first_actions": "Five updates at most, the most urgent first", "trend": "Exposed findings per day, and below it the machines not checked",
	"period_flow": "What was opened, closed and accepted, and the due dates met", "targets_short": "The share that was closed in time, and what is late now", "by_group": "Machines, exposed, late, not checked",
	"not_checked_short": "Machines without a good scan, and why",
	"summary_table":     "How many findings have which verdict and priority", "machines": "Each machine with its system, its last good scan and what could not be read", "findings": "Every finding with its values, its reason and its source",
	"definitions": "Verdicts, priority and states in one sentence each", "not_evaluated": "Checks that failed or were left out, with the reason",
	"plan_summary": "How many updates close how many findings", "updates": "One block per update, with its machines", "config_changes": "What ends the exposure without an update", "no_fix": "The vendor has none, or the version is not known",
	"check_again": "What to do after the update", "comparability": "What differs between the two sides: content, access, machines", "ledger": "Every reason why the number moved. The lines add up",
	"new_on_machine": "The check ran before and did not fit. Now it does", "new_by_content": "The flaw was there before, and no check knew it", "reopened": "Findings that were closed and are open again", "resolved": "With the reason and the versions before and after",
	"worse_better": "Another verdict or another priority than before", "accepted_changes": "What was accepted, what ended", "retired": "The check is no longer in the content. That is no fix", "not_comparable": "Machines that one of the two sides did not check", "unchanged": "One number",
	"closed_summary": "Days open, with the open ones counted in", "closed_list": "Machine, versions, dates and the scan that closed it", "closed_not_fixed": "A package, a machine or a check that is gone", "reopened_later": "Closed in the period and open again",
	"policy": "The days for each priority, and since when they count", "matrix": "In time and late, by priority and importance", "overdue": "What is late, the longest first", "due_soon": "What comes next", "aging": "Open findings by the days since they were first seen", "paused": "Accepted risks. Their clock stands still",
	"in_force": "Reason, person and end of each exception", "timeline": "When each exception began and ends", "ending_soon": "What somebody has to decide again", "ended": "With the reason why it ended", "renewed": "Risks that are accepted again and again",
	"cve_machines": "How many have it, how many do not, and for how many nobody knows", "attacks": "Who says what, on which day", "cve_actions": "The first fixed version of each system", "traces": "Hints with their source, and who has read it", "own_reports": "Links that the label of the report allows",
	"machines_summary": "How many were checked, and why others were not", "scan_calendar": "One row for each machine, one mark for each week", "access": "How each machine was reached and what could not be read", "access_worse": "Values that the account could read before",
	"platforms": "Systems whose versions no source describes", "content": "Version, age and number of the checks", "not_in_inventory": "Addresses that a search has found and nobody has added",
	"files": "Name, rows and SHA-256 of each file", "sums": "The numbers of the lists against each other", "scans": "Every scan of the period",
}

// updatesSection is the section that each type has its columns in.
var listSection = map[core.ReportType]string{
	core.ReportTechnical: "findings", core.ReportRemediation: "updates", core.ReportChanges: "ledger", core.ReportClosed: "closed_list", core.ReportTargets: "overdue", core.ReportAccepted: "in_force", core.ReportCoverage: "access",
	core.ReportBrief: "cve_machines",
}

// columnText is the name of a column of a list for people.
func columnText(name string) string {
	if t := map[string]string{"kev": "Used in attacks", "as_of": "State of", "report_id": "Report", "machine_id": "Id of the machine", "detection_id": "CVE id", "detection_ids": "CVE ids", "due_at": "Due", "first_seen_at": "First seen", "last_seen_at": "Last seen",
		"opened_at": "Open since", "closed_at": "Closed", "resolved_at": "Closed", "days_open": "Days open", "overdue_days": "Days late", "installed_version": "Installed now", "fixed_version": "Fixed in", "findings_closed": "Closes", "task": "Update",
		"exposed_by_version": "Exposed by version", "work_state": "Work", "accepted_until": "Accepted until", "access_kind": "Way of access", "facts_not_read": "Not read", "facts_lost": "No longer read"}[name]; t != "" {
		return t
	}
	return sentence(strings.TrimSuffix(strings.ReplaceAll(name, "_", " "), " at"))
}

// formatText says what a file of a format is good for, in the form and on the
// page of a report.
func formatText(f core.ReportFormat) (name, choose, use string) {
	switch f {
	case core.FormatHTML:
		return "HTML", "One file that opens in every browser. The one to use with a screen reader", "Reading, printing, screen readers"
	case core.FormatPDF:
		return "PDF", "To print and to hand over", "Handing over"
	case core.FormatDOCX:
		return "Word", "To go on writing. Real headings, nothing is locked", "Going on writing in it"
	case core.FormatPPTX:
		return "PowerPoint", "Slides with charts that can be changed", "Showing it to others"
	case core.FormatMarkdown:
		return "Markdown", "For a mail or a ticket", "A mail or a ticket"
	case core.FormatCSV:
		return "CSV", "All rows, for other programs", "Other programs, one line each"
	case core.FormatXLSX:
		return "XLSX", "All rows, for a spreadsheet", "A spreadsheet, the same lines"
	case core.FormatJSON:
		return "JSON", "The frozen data itself", "The frozen data itself"
	}
	return "ZIP", "All lists of the period in one file", "All lists of the period"
}

// formatOrder is the order in which a page names formats.
var formatOrder = []core.ReportFormat{core.FormatPDF, core.FormatDOCX, core.FormatPPTX, core.FormatXLSX, core.FormatHTML, core.FormatCSV, core.FormatMarkdown, core.FormatJSON, core.FormatZIP}

// sorted puts formats into the order of the pages.
func sortedFormats(list []core.ReportFormat) []core.ReportFormat {
	var out []core.ReportFormat
	for _, f := range formatOrder {
		for _, x := range list {
			if x == f {
				out = append(out, f)
			}
		}
	}
	return out
}

func formatNames(list []core.ReportFormat) string {
	var out []string
	for _, f := range sortedFormats(list) {
		name, _, _ := formatText(f)
		out = append(out, name)
	}
	return strings.Join(out, ", ")
}

// fileSize writes a size: 58 KB, 1.4 MB.
func fileSize(n int64) string {
	switch {
	case n < 1<<10:
		return num(n) + " bytes"
	case n < 1<<20:
		return num((n+512)>>10) + " KB"
	}
	unit, shift := " MB", 20
	if n >= 1<<30 {
		unit, shift = " GB", 30
	}
	tenths := (n*10 + 1<<(shift-1)) >> shift
	return num(tenths/10) + "." + num(tenths%10) + unit
}

// reportCovers says which machines a definition is about.
func reportCovers(d core.ReportDefinition, owner string, machines int) string {
	if n := d.Picks.Len(); n > 0 {
		d.Picks = core.ReportPicks{}
		return reportCovers(d, owner, machines) + ", and of these only what was picked (" + num(n) + ")"
	}
	some := ""
	if machines > 0 {
		some = ", " + count(machines, "machine", "machines")
	}
	s := d.Scope
	switch {
	case d.PerOwner && owner != "":
		return "Machines of " + core.Visible(owner, 60) + some
	case d.PerOwner:
		return "One report for each owner"
	case len(s.Machines) == 1:
		return "1 machine"
	case len(s.Machines) > 1:
		return count(len(s.Machines), "machine", "machines")
	case len(s.Tags) == 1:
		return "Tag " + core.Visible(s.Tags[0], 60) + some
	case len(s.Tags) > 1:
		return "Tags " + core.Visible(strings.Join(s.Tags, ", "), 120) + some
	case len(s.Owners) == 1 && s.Owners[0] == "":
		return "Machines without an owner" + some
	case len(s.Owners) > 0:
		return "Machines of " + core.Visible(strings.Join(s.Owners, ", "), 120) + some
	}
	return "All machines"
}

// reportPeriod says what time a report covers: the two days of a finished one,
// or the state of one moment.
func reportPeriod(now time.Time, r core.Report) string {
	if !r.From.IsZero() && !r.To.IsZero() {
		return span(now, r.From, lastDay(r.To))
	}
	at := r.AsOf
	if at.IsZero() {
		at = r.CreatedAt
	}
	if days(now, at) == 0 {
		return "State of today"
	}
	return "State of " + day(now, at)
}

// lastDay is the last day of a period whose end is not part of it.
func lastDay(to time.Time) time.Time { return to.Add(-time.Nanosecond) }

// longPeriod is the same for a sentence with the year.
func longPeriod(r core.Report) string {
	if r.From.IsZero() || r.To.IsZero() {
		at := r.AsOf
		if at.IsZero() {
			at = r.CreatedAt
		}
		return "State of " + longDay(at) + ", " + at.UTC().Format("15:04") + " UTC"
	}
	from, to := r.From.UTC(), lastDay(r.To).UTC()
	if from.Year() == to.Year() {
		return from.Format("2 January") + " to " + longDay(to)
	}
	return longDay(from) + " to " + longDay(to)
}

// periodText says what time a definition asks for.
func periodText(p core.ReportPeriod) string {
	switch p.Kind {
	case core.PeriodDays:
		return "Last " + count(p.Days, "day", "days")
	case core.PeriodPreviousMonth:
		return "The month before"
	case core.PeriodPreviousQuarter:
		return "The quarter before"
	case core.PeriodSinceLastRun:
		return "Since the last run"
	case core.PeriodDates:
		return isoDate(p.From) + " to " + isoDate(lastDay(p.To))
	case core.PeriodScans:
		return "Between two scans"
	}
	return "The state of the moment"
}

// cadenceText says when something is repeated: "Every Monday, 07:30 Berlin".
func cadenceText(c core.Cadence) string {
	at := ", " + timeText(core.TimeOfDay{Hour: c.Hour, Minute: c.Minute}) + " " + cityOf(c.Zone)
	switch c.Kind {
	case core.CadenceHours:
		return "Every " + count(c.Hours, "hour", "hours")
	case core.CadenceDaily:
		return "Every day" + at
	case core.CadenceWeekly:
		var names []string
		for _, d := range c.Weekdays {
			names = append(names, d.String())
		}
		return "Every " + andMore(names, 7) + at
	case core.CadenceMonthly:
		return "Every month, " + dayText(c.Day) + at
	case core.CadenceMonthlyWeekday:
		which := map[int]string{1: "first", 2: "second", 3: "third", 4: "fourth", core.LastDay: "last"}[c.Week]
		if len(c.Weekdays) == 0 {
			return "Every month" + at
		}
		return "The " + which + " " + c.Weekdays[0].String() + " of the month" + at
	case core.CadenceQuarterly:
		return "Every quarter, " + dayText(c.Day) + at
	}
	return "At a time"
}

func dayText(d int) string {
	if d == core.LastDay {
		return "last day"
	}
	return "day " + itoa(d)
}

// cityOf is the last part of a time zone, which is what people call it.
func cityOf(zone string) string {
	if i := strings.LastIndexByte(zone, '/'); i >= 0 {
		zone = zone[i+1:]
	}
	return core.Visible(strings.ReplaceAll(zone, "_", " "), 60)
}
