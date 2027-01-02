package page

import (
	"fmt"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/lists"
	"provaset/internal/model"
)

// The lists of the reports of design A, for Excel and for files with commas. They have every
// row that the document has, with heads that a person can read. Nothing in them is a formula:
// the writers of core see to that.

// Sheet is a list of a report. Main is set for one that a file with commas has: the others
// are short and belong to a workbook.
type Sheet struct {
	lists.List
	Main bool
}

// yes is a cell of a column with one word.
func yes(x bool) string {
	if x {
		return "Yes"
	}
	return ""
}

// WorkSheets are the lists of a document in the order of its contents.
func WorkSheets(d *frozen.Document) ([]Sheet, error) {
	loc, err := time.LoadLocation(d.Zone)
	if err != nil {
		return nil, err
	}
	b := &builder{doc: d, kind: d.Type, loc: loc, left: core.MaxReportRows}
	w := d.Work
	attacked := func(x bool) string {
		if d.Content.AttacksMissing != "" && !x {
			return "Not known" // and no empty cell, which would look like a no
		}
		return yes(x)
	}
	var out []Sheet
	add := func(main bool, name string, columns []string, n int, row func(i int) []any) {
		out = append(out, Sheet{lists.List{Name: name, Columns: columns, Len: n, Row: row}, main})
	}
	names := func(r core.VulnRow) string {
		var l []string
		for _, m := range r.On {
			l = append(l, m.Name)
		}
		if len(l) == 0 {
			for _, m := range r.Names {
				l = append(l, m.Name)
			}
		}
		return strings.Join(l, ", ")
	}
	late := func(r core.VulnRow) any {
		if r.Late(d.AsOf) {
			return d.DaysBetween(r.DueAt, d.AsOf)
		}
		return nil
	}
	apply := func(r core.VulnRow) any {
		if r.Kind == core.VulnSetting {
			return nil
		}
		return r.Applied()
	}
	cves := func(r core.VulnRow) any {
		if r.Kind == core.VulnSetting {
			return nil
		}
		return r.CVEs.Total()
	}
	steps := func(r core.VulnRow) string {
		var l []string
		for i, s := range r.Steps {
			t := num(i+1) + ". " + s.Text
			if s.Command != "" {
				t += ": " + s.Command
			}
			l = append(l, t)
		}
		return strings.Join(l, "  ")
	}
	counts := func(c core.SeverityCounts) []any {
		return []any{c.Critical, c.High, c.Medium, c.Low, c.Info, c.NotRated}
	}
	rated := []string{"Critical", "High", "Medium", "Low", "Info", "Not rated"}
	// open is the list of what somebody can fix. The one of a work list begins with the person.
	open := func(name string, person, withSteps bool) {
		columns := []string{"Severity", "What to fix", "What to do", "Machines", "On", "CVEs", "That apply", "Does it apply", "Why", "Not reviewed", "Used in attacks", "Status", "Due", "Days late", "First seen"}
		if person {
			columns = append([]string{"Assigned to"}, columns...)
		} else {
			columns = append(columns, "Assigned to")
		}
		if withSteps {
			columns = append(columns, "Steps")
		}
		add(true, name, columns, len(w.Rows), func(i int) []any {
			r := w.Rows[i]
			who := b.who(r.Care.Assignee)
			row := []any{rating(r.Severity), r.Title, r.Do, r.Machines, names(r), cves(r), apply(r), r.Answer.Word(), r.Why, yes(r.UnreadRating || r.Unread), attacked(r.Attacked), r.Status.Label(), r.DueAt, late(r), r.FirstSeenAt}
			if person {
				row = append([]any{who}, row...)
			} else {
				row = append(row, who)
			}
			if withSteps {
				row = append(row, steps(r))
			}
			return row
		})
	}
	unread := func() {
		var blind []frozen.WorkMachine
		for _, x := range w.Machines {
			if x.State != frozen.WorkScanned {
				blind = append(blind, x)
			}
		}
		if len(blind) == 0 {
			return
		}
		add(false, "Not scanned", []string{"Machine", "System", "Owner", "Why", "Scanned last"}, len(blind), func(i int) []any {
			m := d.MachineList[blind[i].Machine]
			return []any{m.Name, m.OS, m.Owner, stateWord(blind[i]), m.LastGood}
		})
	}
	for _, part := range d.Sections {
		switch part {
		case core.PartTotals:
			n := w.Numbers
			s := n.Severities
			rows := [][]any{{"Critical", s.Critical}, {"High", s.High}, {"Medium", s.Medium}, {"Low", s.Low}, {"Info", s.Info}, {"Not rated", s.NotRated}, {"To fix, all", n.ToFix}, {"Used in attacks", n.Attacked}, {"Late", n.Late},
				{"Waiting for the maker", n.Waiting}, {"Accepted", n.Accepted}, {"Machines", len(w.Machines)}, {"Machines scanned", w.Scanned + w.NotCompared}, {"Machines not scanned", w.NotScanned}, {"Machines paused", w.Paused}}
			if d.Content.AttacksMissing != "" {
				rows[7][1] = nil
			}
			if noTotals(w) {
				for i := range rows[:10] { // all down to what waits for the maker
					rows[i][1] = nil
				}
			}
			add(false, "Totals", []string{"What", "Number"}, len(rows), func(i int) []any { return rows[i] })
		case core.PartTrend:
			if len(w.Weeks) > 1 {
				add(false, "Trend", append([]string{"Day"}, rated...), len(w.Weeks), func(i int) []any {
					return append([]any{string(w.Weeks[i].Day)}, counts(w.Weeks[i].Severities)...)
				})
			}
		case core.PartDecide, core.PartAttacks, core.PartLinks:
			for _, s := range b.part(part) {
				if t, ok := first[*Table](s.Blocks); ok && len(t.Rows) > 0 {
					out = append(out, Sheet{List: plainList(titleOfPart(d.Type, part), t)})
				}
			}
		case core.PartFirst:
			open("Fix these first", false, false)
			out[len(out)-1].Main = false
		case core.PartOpen:
			open("Vulnerabilities", false, false)
		case core.PartTasks:
			open("Tasks", true, hasPart(d, core.PartSteps))
		case core.PartSteps:
			if d.Type == core.ReportThing && w.Thing != nil {
				l := w.Thing.Row.Steps
				add(false, "The fix", []string{"Step", "What to do", "Command"}, len(l), func(i int) []any { return []any{i + 1, l[i].Text, l[i].Command} })
			} else if d.Type == core.ReportFlaw {
				f := d.Brief.Fixed
				add(false, "Fixed versions", []string{"System", "Package", "Fixed in", "Machines", "Machines that need it", "Source"}, len(f), func(i int) []any {
					return []any{platform(core.Fix{Distro: f[i].Distro, Release: f[i].Release.Release}), f[i].Package, f[i].Fixed, f[i].Machines, f[i].Need, f[i].Source.URL}
				})
			}
		case core.PartApplies:
			if d.Type == core.ReportThing {
				b.hostSheet(add)
				continue
			}
			if w.Total > 0 {
				all := core.Answers()
				add(false, "Does it apply", []string{"Answer", "Vulnerabilities"}, len(all), func(i int) []any { return []any{all[i].Word(), w.ByAnswer.Get(all[i])} })
			}
		case core.PartMissed:
			unread()
		case core.PartRisk:
			if s := b.partRisk(); len(s.Blocks) > 0 {
				t, _ := first[*Table](s.Blocks)
				out = append(out, Sheet{List: plainList("Most at risk", t)})
			}
		case core.PartWho:
			add(false, "Who does what", append([]string{"Person or team", "To fix", "In progress", "Late"}, rated...), len(w.People), func(i int) []any {
				p := w.People[i]
				name := b.who(p.Assignee)
				if p.Assignee.Nobody() {
					name = "Nobody"
				}
				return append([]any{name, p.Things, p.InProgress, p.Late}, counts(p.Severities)...)
			})
		case core.PartDates:
			if !w.NoDates {
				add(false, "Due dates kept", []string{"Quarter", "Kept", "Closed late", "Still open"}, len(w.Quarters), func(i int) []any {
					q := w.Quarters[i]
					return []any{q.Name, q.Met, q.Missed, q.Passed}
				})
			}
		case core.PartAccepted:
			add(true, "Accepted risks", []string{"Severity", "What", "Decision", "Why", "By", "Until", "Days left", "Machines", "On", "CVEs", "A part is open"}, len(w.Decided), func(i int) []any {
				x := w.Decided[i]
				var left any
				if !x.Until.IsZero() {
					left = max(b.daysLeft(x.Until), 0)
				}
				return []any{rating(x.Severity), x.Title, x.Status.Label(), x.Reason, x.By, x.Until, left, x.Machines, names(x.VulnRow), cves(x.VulnRow), yes(x.Open)}
			})
		case core.PartWaiting:
			add(true, "Waiting for the maker", []string{"Severity", "Package", "CVEs", "That apply", "Does it apply", "Why", "Not reviewed", "Used in attacks", "Machines", "On", "Since"}, len(w.Waits), func(i int) []any {
				r := w.Waits[i]
				return []any{rating(r.Severity), r.Title, r.CVEs.Total(), r.Applied(), r.Answer.Word(), r.Why, yes(r.UnreadRating || r.Unread), attacked(r.Attacked), r.Machines, names(r), r.FirstSeenAt}
			})
		case core.PartScans:
			add(true, "Scans", []string{"Started", "Ended", "State", "Started by", "Machines", "Machines not scanned", "New CVEs on machines", "Closed CVEs on machines", "Content"}, len(w.Scans), func(i int) []any {
				x := w.Scans[i]
				var content any
				if x.Content > 0 {
					content = int(x.Content)
				}
				return []any{x.Start, x.End, core.ScanStateLabel(x.State), x.By, x.Machines, x.NotScanned, x.Opened, x.Closed, content}
			})
		case core.PartChecks:
			add(true, "Checks", []string{"Check", "What it looks for", "Severity", "Used in attacks", "Software", "Systems", "Reads", "Machines that have it", "Reviewed by"}, len(w.Checks), func(i int) []any {
				x := w.Checks[i]
				return []any{x.ID, x.Title, rating(x.Severity), attacked(x.Attacked), strings.Join(x.Software, ", "), strings.Join(x.Systems, ", "), readsWord(x), x.Machines, strings.Join(x.Approved, ", ")}
			})
		case core.PartSoftware:
			if x := w.Software; x != nil && x.Known {
				add(true, "Software", []string{"Package", "Version", "Source", "In use"}, len(x.Packages), func(i int) []any {
					p := x.Packages[i]
					return []any{p.Name, p.Version, p.Source, p.Use}
				})
			}
		case core.PartServices:
			if x := w.Software; x != nil && x.Known && (x.PortsRead || len(x.Ports) > 0) {
				add(true, "Services and ports", []string{"Port", "Protocol", "Program", "Package", "Version", "Addresses", "Who can reach it", "Condition"}, len(x.Ports), func(i int) []any {
					p := x.Ports[i]
					program, version := p.Program, p.Version
					switch {
					case p.Likely:
						program = "Likely " + program
					case p.NoProgram:
						program = "No program of this machine"
					}
					if p.OldFile && version != "" {
						version = "Older than " + version
					}
					return []any{p.Port, p.Proto, program, p.Package, version, strings.Join(p.Addresses, ", "), p.Reach, p.Unless}
				})
			}
		case core.PartFixed:
			type at struct{ thing, machine int }
			var rows []at
			for i, x := range w.Fixed {
				for k := range x.On {
					rows = append(rows, at{i, k})
				}
			}
			add(true, "Fixes", []string{"Severity", "What was fixed", "System", "Machine", "Version that the scan read", "How", "CVEs", "Fixed", "Machines still open", "Accepted or a false alarm on"}, len(rows), func(i int) []any {
				x := w.Fixed[rows[i].thing]
				on := x.On[rows[i].machine]
				return []any{rating(x.Severity), x.Title, x.System, on.Machine.Name, on.Version, core.ResolutionLabel(on.Resolution), on.CVEs, on.At, x.Left, x.Decided}
			})
		case core.PartBack:
			if len(w.Back) > 0 {
				add(false, "Open again", []string{"What came back", "Machine", "CVEs", "Came back", "Now"}, len(w.Back), func(i int) []any {
					x := w.Back[i]
					now := "Fixed again"
					if x.Open {
						now = "Open"
					}
					return []any{x.Title, x.Machine, x.CVEs, x.At, now}
				})
			}
		case core.PartCVEs:
			add(true, "CVEs", []string{"CVE", "What it is", "Severity", "Vulnerability", "Does it apply", "Why", "Used in attacks", "Machines", "Fixed in", "Waits for the maker"}, len(w.CVEs), func(i int) []any {
				x := w.CVEs[i]
				return []any{x.ID, x.Title, rating(x.Severity), x.Thing, x.Answer.Word(), x.Why, attacked(x.Attacked), x.Machines, x.FixedVersion, yes(x.Waits)}
			})
		case core.PartMachines:
			if d.Type == core.ReportFlaw {
				b.flawSheet(add)
				continue
			}
			add(true, "Machines", append([]string{"Machine", "System", "Address", "Owner", "Tags", "State", "Scanned last", "To fix", "Used in attacks", "Waiting for the maker"}, append(rated, "Containers")...), len(w.Machines), func(i int) []any {
				x := w.Machines[i]
				m := d.MachineList[x.Machine]
				row := []any{m.Name, m.OS, m.Address, m.Owner, strings.Join(m.Tags, ", "), stateWord(x), m.LastGood}
				if noNumbers(x, m) {
					return append(row, nil, nil, nil, nil, nil, nil, nil, nil, nil, m.Containers)
				}
				return append(append(append(row, x.Severities.Total(), x.Attacked, x.Waiting), counts(x.Severities)...), m.Containers)
			})
		}
	}
	return out, nil
}

func hasPart(d *frozen.Document, name string) bool {
	for _, s := range d.Sections {
		if s == name {
			return true
		}
	}
	return false
}

func stateWord(x frozen.WorkMachine) string {
	switch x.State {
	case frozen.WorkScanned:
		return "Scanned"
	case frozen.WorkPaused:
		return "Paused"
	case frozen.WorkNotCompared:
		return "Scanned, and nothing could be compared"
	}
	return "Not scanned: " + lowerFirst(troubleWords(x.Trouble))
}

func (b *builder) hostSheet(add func(bool, string, []string, int, func(int) []any)) {
	w := b.doc.Work
	if w.Thing == nil {
		return
	}
	type at struct{ host, condition int }
	var rows []at
	for i, h := range w.Thing.Hosts {
		if len(h.Applies.Conditions) == 0 {
			rows = append(rows, at{i, -1})
		}
		for k := range h.Applies.Conditions {
			rows = append(rows, at{i, k})
		}
	}
	add(true, "Does it apply", []string{"Machine", "System", "Owner", "Installed", "CVE", "Does it apply", "What it takes", "State", "What was read", "Read"}, len(rows), func(i int) []any {
		h := w.Thing.Hosts[rows[i].host]
		row := []any{h.Machine.Name, h.OS, h.Owner, h.Installed, h.Flaw, h.Applies.Answer.Word()}
		if rows[i].condition < 0 {
			return append(row, "", "", "", h.ReadAt)
		}
		c := h.Applies.Conditions[rows[i].condition]
		state := map[core.ConditionState]string{core.ConditionThere: "There", core.ConditionNotThere: "Not there", core.ConditionNotRead: "Not read", core.ConditionPerson: "A person decides"}[c.State]
		return append(row, c.Needs, state, c.Read, h.ReadAt)
	})
}

func (b *builder) flawSheet(add func(bool, string, []string, int, func(int) []any)) {
	x := b.doc.Brief
	add(true, "Machines", []string{"Machine", "System", "Address", "Owner", "Has it", "Does it apply", "Why", "Package", "Installed", "Fixed in", "Due", "Late", "State", "Read last"}, len(x.Machines), func(i int) []any {
		m := x.Machines[i]
		on := b.doc.MachineList[m.Machine]
		has, answer, why := "Not known", "", m.Reason
		switch m.Mark {
		case model.MarkHas:
			has, answer = "Yes", m.Applies.Word()
			if m.Why != "" {
				why = m.Why
			}
		case model.MarkHasNot:
			has = "No"
		}
		state := "Scanned"
		for _, y := range b.doc.Work.Machines {
			if y.Machine == m.Machine {
				state = stateWord(y)
			}
		}
		return []any{on.Name, on.OS, on.Address, on.Owner, has, answer, why, m.Package, m.Installed, m.Fixed, m.DueAt, yes(m.Late), state, m.ReadAt}
	})
}

// plainList is a small table of a page as a list: its text, and numbers where all are.
func plainList(name string, t *Table) lists.List {
	columns := make([]string, len(t.Cols))
	for i, c := range t.Cols {
		if columns[i] = c.Head; columns[i] == "" {
			columns[i] = "Column " + num(i+1)
			if i == 0 && len(t.Cols) == 2 {
				columns[i] = "No."
			} else if len(t.Cols) == 2 {
				columns[i] = "What"
			}
		}
	}
	return lists.List{Name: name, Columns: columns, Len: len(t.Rows), Row: func(i int) []any {
		out := make([]any, len(columns))
		for k, c := range t.Rows[i].Cells {
			s := CellText(c, ". ")
			if n, err := wholeNumber(s); err == nil {
				out[k] = n
			} else {
				out[k] = s
			}
		}
		for k := len(t.Rows[i].Cells); k < len(out); k++ {
			out[k] = nil
		}
		return out
	}}
}

func wholeNumber(s string) (n int, err error) {
	_, err = fmt.Sscanf(strings.ReplaceAll(s, ",", ""), "%d", &n)
	if err == nil && num(n) != s {
		err = fmt.Errorf("%q is no whole number", s)
	}
	return n, err
}

// CellText is the text of a cell without its looks.
func CellText(c Cell, between string) string {
	var out []string
	if c.Badge.Text != "" {
		out = append(out, c.Badge.Text)
	}
	for _, l := range c.Lines {
		if s := strings.TrimSpace(PlainText(l.Spans)); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, between)
}

// AboutWork is the sheet that says what the lists are about.
func AboutWork(p *Page) lists.List {
	rows := [][2]string{{"Report", p.Title}, {"Kind", p.Subtitle}, {"Day", p.State}, {"Answer", p.Says}, {"", PlainText(p.More)}}
	for _, s := range p.Cover {
		rows = append(rows, [2]string{"Note of the sender", s})
	}
	rows = append(rows, [2]string{"Source", PlainText(p.Source)}, [2]string{"", p.Foot()})
	return lists.List{Name: "About this report", Columns: []string{"What", "Value"}, Len: len(rows), Row: func(i int) []any { return []any{rows[i][0], rows[i][1]} }}
}
