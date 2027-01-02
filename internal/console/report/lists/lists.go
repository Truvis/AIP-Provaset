// Package lists writes the lists of a report as CSV and as an Excel workbook.
// They have every row of the document: only HTML and PDF are cut.
package lists

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/metrics"
)

// List is a table with named columns.
type List struct {
	Name    string // of the sheet
	Columns []string
	Len     int
	// Row returns the cells of a row in the order of Columns.
	Row func(i int) []any

	values func(i int) map[string]any // every value of a row, by name
}

// Main is the list of the report's type. ok is false for a type without one.
func Main(d *frozen.Document) (List, bool) {
	var l List
	switch d.Type {
	case core.ReportTechnical:
		l = pick(d, "Findings", len(d.FindingList), findingRow)
	case core.ReportRemediation:
		type at struct{ update, machine int }
		var rows []at
		for i, u := range d.Updates {
			for k := range u.Machines {
				rows = append(rows, at{i, k})
			}
		}
		l = pick(d, "Updates", len(rows), func(d *frozen.Document, i int) map[string]any {
			return updateRow(d, rows[i].update, rows[i].machine)
		})
	case core.ReportChanges:
		l = pick(d, "Changes", len(d.Changes), changeRow)
	case core.ReportClosed:
		l = pick(d, "Closed findings", len(d.Closed.Rows), func(d *frozen.Document, i int) map[string]any { return closedRow(d, d.Closed.Rows[i]) })
	case core.ReportTargets:
		var dated []frozen.Finding
		for _, f := range d.FindingList {
			if !f.DueAt.IsZero() && f.State == core.FindingOpen {
				dated = append(dated, f)
			}
		}
		closed := d.Targets.ClosedRows
		l = pick(d, "Due dates", len(dated)+len(closed), func(d *frozen.Document, i int) map[string]any {
			if i < len(dated) {
				return datedRow(d, dated[i])
			}
			return datedClosedRow(d, closed[i-len(dated)])
		})
	case core.ReportAccepted:
		l = pick(d, "Exceptions", len(d.Accepted.Exceptions), exceptionRow)
	case core.ReportCoverage:
		l = pick(d, "Machines", d.Machines.InScope, coverageRow)
	case core.ReportBrief:
		l = pick(d, "Machines", len(d.Brief.Machines), briefRow)
	case core.ReportCustom:
		for i := range d.Items {
			if l, ok := customList(d, i, "List"); ok {
				return l, true
			}
		}
		return l, false
	default:
		return l, false
	}
	return l, true
}

// Unlisted returns what the rows of a document have and no column shows. A test holds
// it to nothing: a value without a column would be missing in the file without a word.
func Unlisted(d *frozen.Document) (names []string) {
	seen := *d
	seen.Columns = nil
	l, ok := Main(&seen)
	for i := 0; ok && i < l.Len; i++ {
		for name := range l.values(i) {
			if !slices.Contains(l.Columns, name) && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}

// pick makes a list from rows by name. The definition can choose columns.
func pick(d *frozen.Document, name string, n int, row func(*frozen.Document, int) map[string]any) List {
	columns := d.Columns
	if len(columns) == 0 {
		columns = core.ReportColumns(d.Type)
	}
	number, at := d.ID, d.AsOf
	values := func(i int) map[string]any {
		m := row(d, i)
		m["report_id"], m["as_of"] = number, at
		return m
	}
	return List{Name: name, Columns: columns, Len: n, values: values, Row: func(i int) []any {
		m := values(i)
		out := make([]any, len(columns))
		for k, c := range columns {
			v, ok := m[c]
			if !ok {
				panic("the list " + name + " has no column " + c) // a test goes through all of them
			}
			out[k] = v
		}
		return out
	}}
}

// CSV writes the main list and returns the number of rows.
func CSV(w io.Writer, d *frozen.Document) (int, error) {
	l, ok := Main(d)
	if !ok {
		return 0, core.Invalidf("format", "This kind of report has no list.")
	}
	b := bufio.NewWriterSize(w, 64<<10)
	t, err := core.NewCSV(b, l.Columns)
	if err != nil {
		return 0, err
	}
	if err := write(t, l); err != nil {
		return 0, err
	}
	return l.Len, b.Flush()
}

func write(t core.TableWriter, l List) error {
	for i := range l.Len {
		if err := t.Row(l.Row(i)...); err != nil {
			return err
		}
	}
	return t.Close()
}

// XLSX writes a workbook: what the report is about, its list, and the numbers
// that belong to it.
//
// A custom report has one sheet for each part with a list. titles are the names
// of its parts.
func XLSX(w io.Writer, d *frozen.Document, about [][2]string, titles []string) (int, error) {
	l, ok := Main(d)
	if !ok {
		return 0, core.Invalidf("format", "This kind of report has no list.")
	}
	b := core.NewWorkbook(w)
	facts := List{Name: "About this report", Columns: []string{"what", "value"}, Len: len(about), Row: func(i int) []any { return []any{about[i][0], about[i][1]} }}
	sheets := append([]List{facts, l}, more(d)...)
	rows := l.Len
	if d.Type == core.ReportCustom {
		sheets, rows = append([]List{facts}, customLists(d, titles)...), 0
		for _, x := range sheets[1:] {
			rows += x.Len
		}
	}
	for _, x := range sheets {
		t, err := b.Sheet(x.Name, x.Columns)
		if err != nil {
			return 0, err
		}
		if err := write(t, x); err != nil {
			return 0, err
		}
	}
	return rows, b.Close()
}

// more are the further sheets of a workbook.
func more(d *frozen.Document) []List {
	switch d.Type {
	case core.ReportTechnical:
		return []List{{Name: "Machines", Columns: machineColumns, Len: d.Machines.InScope, Row: func(i int) []any { return machineCells(d.MachineList[i]) }}}
	case core.ReportChanges:
		f := d.Flow
		return []List{{Name: "From then to now", Columns: []string{"step", "findings", "exposed"}, Len: len(f.Steps) + 2, Row: func(i int) []any {
			switch i {
			case 0:
				return []any{"open_at_start", f.Start.All, f.Start.Exposed}
			case len(f.Steps) + 1:
				return []any{"open_at_end", f.End.All, f.End.Exposed}
			}
			s := f.Steps[i-1]
			return []any{s.Kind, s.All, s.Exposed}
		}}}
	case core.ReportClosed:
		c := d.Closed
		return []List{{Name: "Days open", Columns: []string{"priority", "closed", "still_open", "median_days", "p90_days"}, Len: len(c.Times), Row: func(i int) []any {
			t := c.Times[i]
			return []any{t.Name, t.Closed, t.Open, decimal(t.Median, t.Closed), decimal(t.P90, t.Closed)}
		}}}
	case core.ReportCoverage:
		c := d.Coverage
		return []List{{Name: "Not in the list", Columns: []string{"address", "name", "open_ports", "seen_at"}, Len: len(c.Strangers), Row: func(i int) []any {
			s := c.Strangers[i]
			return []any{s.Address, s.Name, strings.Trim(strings.ReplaceAll(fmt.Sprint(s.Ports), " ", ", "), "[]"), s.SeenAt}
		}}}
	case core.ReportBrief:
		b := d.Brief
		return []List{
			{Name: "Fixed versions", Columns: []string{"system", "package", "status", "fixed_version", "subscription", "machines", "machines_that_need_it", "source"}, Len: len(b.Fixed), Row: func(i int) []any {
				f := b.Fixed[i]
				return []any{f.Platform(), f.Package, string(f.Status), f.Fixed, f.Subscription, f.Machines, f.Need, f.Source.URL}
			}},
			{Name: "Who says what", Columns: []string{"publisher", "kind", "says", "published", "listed", "as_of", "source", "read_on", "read_by_a_person"}, Len: len(b.Attacks.Statements), Row: func(i int) []any {
				s := b.Attacks.Statements[i]
				return []any{s.Publisher, string(s.Hand), first(s.Words, s.Title), s.Published, s.Listed, s.AsOf, s.URL, s.ReadOn, s.ReviewedBy}
			}},
		}
	case core.ReportAccepted:
		r := d.Accepted.Renewed
		return []List{{Name: "Accepted more than once", Columns: []string{"machine", "tag", "detection_id", "title", "decisions", "since", "days_accepted"}, Len: len(r), Row: func(i int) []any {
			x := r[i]
			return []any{x.Machine, x.Tag, x.Detection, x.Title, x.Times, x.Since, x.Days}
		}}}
	}
	return nil
}

// decimal writes a number that can have a fraction as text, because the writer
// of a sheet knows whole numbers only. Under metrics.MinCases cases there is no
// number, as in the other formats.
func decimal(v float64, cases int) any {
	if cases < metrics.MinCases {
		return nil
	}
	if v == float64(int(v)) {
		return int(v)
	}
	return fmt.Sprintf("%.1f", v)
}

func machineOf(d *frozen.Document, i int) frozen.Machine { return d.MachineList[i] }

// PlatformOf is the release of a fix: "debian 12".
func PlatformOf(f core.Fix) string { return strings.TrimSpace(f.Distro + " " + f.Release) }

func overdue(d *frozen.Document, f frozen.Finding) any {
	if n, late := f.Overdue(d); late {
		return n
	}
	return nil
}

func findingRow(d *frozen.Document, i int) map[string]any {
	f := d.FindingList[i]
	m := machineOf(d, f.Machine)
	version := int(d.Content.Version)
	return map[string]any{
		"machine_id": m.ID, "machine": m.Name, "address": m.Address, "access_kind": string(m.Kind), "tags": strings.Join(m.Tags, ", "), "owner": f.Owner, "importance": string(m.Importance),
		"detection_id": f.Detection, "title": f.Title, "package": f.Package, "installed_version": f.Installed, "fixed_version": f.Fixed, "verdict": string(f.Verdict), "basis": string(f.Basis),
		"severity": string(f.Severity), "priority": string(f.Priority), "kev": f.KEV, "state": string(f.State), "first_seen_at": f.FirstSeen, "opened_at": f.OpenedAt, "last_seen_at": f.LastSeen,
		"days_open": frozen.Days(f.OpenedAt, d.AsOf), "due_at": f.DueAt, "overdue_days": overdue(d, f), "not_checked": f.NotRun != "" || m.State != frozen.Checked, "not_checked_reason": first(f.NotRun, m.Reason),
		"resolved_at": nil, "resolution": "", "reopened": f.Reopened, "accepted_until": f.Until, "tier": string(f.Tier), "reviewed": f.Reviewed, "content_version": version, "last_scan_id": f.LastScan,
		"finding_id": f.ID, "origin": string(f.Origin), "approved_by": f.Approved, "source_package": f.Fix.Package, "platform": PlatformOf(f.Fix), "work_state": string(f.Work),
	}
}

func briefRow(d *frozen.Document, i int) map[string]any {
	x := d.Brief.Machines[i]
	m := machineOf(d, x.Machine)
	return map[string]any{
		"cve": d.Brief.ID, "machine_id": m.ID, "machine": m.Name, "address": m.Address, "owner": m.Owner, "importance": string(m.Importance), "platform": x.Platform, "answer": string(x.Answer), "has_it": string(x.Mark), "state": string(x.State),
		"reason": x.Reason, "package": x.Package, "installed_version": x.Installed, "fixed_version": x.Fixed, "due_at": x.DueAt, "late": x.Late, "work_state": string(x.Work), "last_good_scan_at": m.LastGood, "finding_id": x.Finding,
	}
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func updateRow(d *frozen.Document, i, k int) map[string]any {
	u := d.Updates[i]
	x := u.Machines[k]
	m := machineOf(d, x.Machine)
	version := u.Version
	if version == "" {
		version = strings.Join(u.Versions, ", ")
	}
	var late any
	if !x.DueAt.IsZero() && !x.DueAt.After(d.AsOf) {
		late = d.DaysBetween(x.DueAt, d.AsOf)
	}
	return map[string]any{
		"task": i + 1, "kind": string(u.Fix.Kind), "platform": PlatformOf(u.Fix), "source_package": u.Fix.Package, "fixed_version": version, "machine_id": m.ID, "machine": m.Name, "address": m.Address,
		"installed_version": x.Installed, "findings_closed": x.All, "exposed": x.Exposed, "exposed_by_version": x.ByVersion, "kev": x.KEV, "priority": string(x.Priority), "owner": x.Owner, "due_at": x.DueAt,
		"overdue_days": late, "machine_checked": m.State == frozen.Checked, "last_good_scan_at": m.LastGood, "detection_ids": strings.Join(x.Detections, ", "), "reviewed": !u.Unread,
	}
}

func changeRow(d *frozen.Document, i int) map[string]any {
	c := d.Changes[i]
	m := machineOf(d, c.Machine)
	before := frozen.State{}
	if c.Before != nil {
		before = *c.Before
	}
	return map[string]any{
		"change": c.Kind, "at": c.At, "machine_id": m.ID, "machine": m.Name, "address": m.Address, "owner": c.Owner, "detection_id": c.Detection, "title": c.Title, "package": c.Package,
		"verdict_before": string(before.Verdict), "verdict_after": string(c.After.Verdict), "priority_before": string(before.Priority), "priority_after": string(c.After.Priority),
		"installed_before": before.Installed, "installed_after": c.After.Installed, "fixed_version": c.Fixed, "kev": c.KEV, "cause": string(c.Cause), "reason": c.Reason, "by": c.By, "until": c.Until,
		"first_seen_at": c.FirstSeen, "machine_checked": m.State == frozen.Checked, "scan_id": c.Scan, "finding_id": c.Finding,
	}
}

// Fixed reports whether a closed row is one that a scan proved.
func Fixed(r frozen.ClosedRow) bool {
	return r.End == core.SpanEnd(core.ResolvedFixedVersion) || r.End == core.SpanEnd(core.ResolvedBelowIntroduced)
}

func closedRow(d *frozen.Document, r frozen.ClosedRow) map[string]any {
	m := machineOf(d, r.Machine)
	var met any
	if ok, known := r.Met(); known && Fixed(r) {
		met = ok
	}
	return map[string]any{
		"machine_id": m.ID, "machine": m.Name, "address": m.Address, "owner": r.Owner, "importance": string(m.Importance), "detection_id": r.Detection, "title": r.Title, "package": r.Package,
		"installed_before": r.Before, "installed_after": r.After, "fixed_version": r.Fixed, "verdict": string(r.Verdict), "priority": string(r.Priority), "kev": r.KEV, "first_seen_at": r.FirstSeen, "opened_at": r.OpenedAt,
		"closed_at": r.ClosedAt, "days_open": r.Days, "due_at": r.DueAt, "target_met": met, "end_reason": string(r.End), "fixed": Fixed(r), "closing_scan_id": r.Scan, "open_again": !r.Again.IsZero(), "finding_id": r.Finding,
	}
}

func datedRow(d *frozen.Document, f frozen.Finding) map[string]any {
	m := machineOf(d, f.Machine)
	result := "open"
	if _, late := f.Overdue(d); late {
		result = "late"
	}
	return map[string]any{
		"machine_id": m.ID, "machine": m.Name, "address": m.Address, "owner": f.Owner, "importance": string(m.Importance), "detection_id": f.Detection, "title": f.Title, "package": f.Package, "verdict": string(f.Verdict),
		"priority": string(f.Priority), "kev": f.KEV, "opened_at": f.OpenedAt, "days_open": frozen.Days(f.OpenedAt, d.AsOf), "due_at": f.DueAt, "due_rule": f.DueRule, "result": result, "overdue_days": overdue(d, f),
		"closed_at": nil, "confirmed_by_last_scan": m.State == frozen.Checked && f.NotRun == "", "last_good_scan_at": m.LastGood, "finding_id": f.ID,
	}
}

func datedClosedRow(d *frozen.Document, r frozen.ClosedRow) map[string]any {
	m := machineOf(d, r.Machine)
	result, late := "closed_in_time", any(nil)
	if ok, _ := r.Met(); !ok {
		result, late = "closed_late", max(d.DaysBetween(r.DueAt, r.ClosedAt), 1)
	}
	if !Fixed(r) {
		result, late = "left_without_fix", nil
	}
	return map[string]any{
		"machine_id": m.ID, "machine": m.Name, "address": m.Address, "owner": r.Owner, "importance": string(m.Importance), "detection_id": r.Detection, "title": r.Title, "package": r.Package, "verdict": string(r.Verdict),
		"priority": string(r.Priority), "kev": r.KEV, "opened_at": r.OpenedAt, "days_open": r.Days, "due_at": r.DueAt, "due_rule": "", "result": result, "overdue_days": late,
		"closed_at": r.ClosedAt, "confirmed_by_last_scan": Fixed(r), "last_good_scan_at": m.LastGood, "finding_id": r.Finding,
	}
}

func exceptionRow(d *frozen.Document, i int) map[string]any {
	x := d.Accepted.Exceptions[i]
	left := any(nil)
	if x.InForce(d.AsOf) {
		left = d.DaysBetween(d.AsOf, x.Until)
	}
	return map[string]any{
		"exception_id": x.ID, "kind": string(x.Kind), "scope": string(x.Scope), "machine": x.Machine, "tag": x.Tag, "detection_id": x.Detection, "title": x.Title, "package": x.Package, "reason": x.Reason, "created_by": x.By,
		"created_at": x.At, "until": x.Until, "days_left": left, "in_force": x.InForce(d.AsOf), "findings_covered": x.Covers, "worst_verdict": string(x.Worst), "kev": x.KEV, "extended": x.Extended, "accepted_before": x.Earlier,
		"ended_at": x.EndedAt, "ended_by": x.EndedBy, "end_reason": string(x.End),
	}
}

func coverageRow(d *frozen.Document, i int) map[string]any {
	m := d.MachineList[i]
	good, there := 0, 0
	if c := d.Coverage; c != nil && i < len(c.Marks) {
		good = strings.Count(c.Marks[i], string(frozen.MarkGood))
		there = len(c.Marks[i]) - strings.Count(c.Marks[i], string(frozen.MarkAbsent))
	}
	out := map[string]any{"weeks_checked": good, "weeks_in_list": there}
	cells := machineCells(m)
	for k, name := range machineColumns {
		out[name] = cells[k]
	}
	return out
}

var machineColumns = []string{"machine_id", "machine", "address", "access_kind", "platform", "tags", "owner", "importance", "state", "last_scan_at", "last_good_scan_at", "reason", "access_level", "facts_not_read", "facts_lost",
	"access_since", "detections_evaluated", "detections_failed", "detections_not_run", "added_at", "open_findings", "version_data", "end_of_support", "version_gap", "waits_for_restart", "containers"}

func machineCells(m frozen.Machine) []any {
	var ran, failed, not any
	if m.Checks != nil {
		ran, failed, not = m.Checks.Evaluated, m.Checks.Failed, m.Checks.NotRun
	}
	return []any{m.ID, m.Name, m.Address, string(m.Kind), m.OS, strings.Join(m.Tags, ", "), m.Owner, string(m.Importance), string(m.State), m.LastScan, m.LastGood, m.Reason, string(m.Access), strings.Join(m.Unknown, ", "),
		strings.Join(m.Lost, ", "), m.Since, ran, failed, not, m.AddedAt, m.Open, string(m.VersionState), m.EndOfSupport, m.VersionGap, m.Restart, m.Containers}
}

// Readme says what the files of an evidence pack are and what they cannot
// prove.
func Readme(d *frozen.Document, files []frozen.File) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\r\n", args...) }
	line("%s", core.Visible(d.Title, core.MaxReportTitle))
	line("Evidence pack, report %s", d.ID)
	line("State of %s UTC", d.AsOf.UTC().Format("2006-01-02 15:04"))
	line("Period from %s to before %s (UTC)", d.Period.From.UTC().Format("2006-01-02 15:04"), d.Period.To.UTC().Format("2006-01-02 15:04"))
	line("Made with %s", d.Program)
	line("")
	line("FILES")
	for _, f := range files {
		line("  %-22s %s", f.Name, f.What)
	}
	line("")
	line("HOW TO READ THEM")
	line("  The CSV files are UTF-8 with commas and a header row. Times are RFC 3339 in UTC.")
	line("  A text that a spreadsheet would run as a formula has an apostrophe in front of it.")
	line("  A finding that was closed and came back has one row in findings.csv for each time it was open.")
	line("  Row counts are also printed in report.pdf.")
	line("")
	line("WHAT THE PACK SHOWS")
	line("  On the dates in scans.csv, %s connected to the machines in scan_targets.csv and checked", brand.Name)
	line("  them with the detections of the content version named there.")
	line("  A finding was open from one scan to another, and a later scan no longer found it, for the")
	line("  reason given.")
	line("")
	line("WHAT IT CANNOT SHOW")
	line("  That the list of machines is complete.")
	line("  That a machine without findings has no flaw. A flaw without a detection is not found.")
	line("  The day an update was installed. Only the scan that saw it is known.")
	line("  That the reason of an exception was good, or that the person was entitled to decide.")
	line("  manifest.json has the SHA-256 of each file. A file with the same value is the file that the")
	line("  console made and stored. The value does not prove that nobody with access to the database")
	line("  changed the data before.")
	line("  This pack is not a certificate, not an attestation and not a statement of compliance with")
	line("  any standard.")
	return b.String()
}
