package page

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
)

func (b *builder) coverageAnswer() []Block {
	m := b.doc.Machines
	switch {
	case m.InScope == 0:
		return answer("No machine is in the scope of this report.", "So nothing was checked, and nothing is known.")
	case m.Enabled() == 0:
		return answer("Every machine of the scope is switched off.", "None of them was checked.")
	}
	one := num(m.Checked) + " of " + count(m.Enabled(), "machine") + " " + is(m.Checked, "was", "were") + " checked."
	if m.Checked == m.Enabled() {
		one = "All " + count(m.Enabled(), "machine") + " were checked."
		if m.Enabled() == 1 {
			one = "The machine was checked."
		}
	}
	reduced := ""
	if m.Reduced > 0 {
		reduced = "On " + num(m.Reduced) + " of them some facts could not be read, so exposure stays unknown there."
	}
	rest := ""
	if n := m.NotChecked(); n > 0 {
		rest = num(n) + " " + is(n, "was", "were") + " not checked. " + is(n, "Its", "Their") + " findings stay open and may be out of date."
	}
	off := ""
	if m.Off > 0 {
		off = num(m.Off) + " more " + is(m.Off, "is", "are") + " switched off and not counted."
	}
	return answer(one, reduced, b.versionTail(), rest, off)
}

func (b *builder) machinesSummary() Section {
	m := b.doc.Machines
	s := Section{Note: "Where the program could look, and where not."}
	if b.kind == core.ReportEvidence {
		s.Note = "State of " + b.longDay(b.doc.AsOf) + "."
		if e := b.doc.Evidence; e != nil && len(e.RemovedInTime) > 0 {
			var names []string
			for _, i := range e.RemovedInTime[:min(len(e.RemovedInTime), 3)] {
				names = append(names, shortName(b.doc.MachineList[i].Name))
			}
			if n := len(e.RemovedInTime) - len(names); n > 0 {
				names = append(names, num(n)+" more")
			}
			s.Note += " Deleted in the period: " + list(names) + ". " + is(len(e.RemovedInTime), "It is", "They are") + " in machines.csv with the date."
		}
	}
	if m.InScope == 0 {
		s.Blocks = []Block{say("There is no machine in the scope of this report.")}
		return s
	}
	rows := []struct {
		fill Fill
		name string
		n    int
	}{
		{FillDone, "Checked, everything could be read", m.Checked - m.Reduced}, {FillOther, "Checked, some facts could not be read", m.Reduced},
		{FillAttend, "Checked earlier. The last scan failed, or is more than " + strconv.Itoa(frozen.CheckedDays) + " days old", m.Failed + m.Late}, {FillHollow, "Never checked", m.Never},
	}
	bar := Bar{Now: -1}
	t := &Table{Narrow: true, Cols: []Col{{Head: "Mark", Silent: true, Fit: true}, {Head: "Machines", Silent: true, Share: 1}, {Head: "Number", Silent: true, Right: true, Fit: true}}}
	at := 0.0
	for _, r := range rows {
		if r.n > 0 {
			w := float64(r.n) / float64(max(m.Enabled(), 1))
			bar.Parts = append(bar.Parts, Part{at, at + w, r.fill})
			at += w
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{{Square: r.fill}, words(r.name), number(r.n)}})
	}
	t.Rows = append(t.Rows, Row{Kind: Sum, Cells: []Cell{{}, words("All machines that are switched on"), words(num(m.Enabled()))}})
	if m.Off > 0 {
		t.Rows = append(t.Rows, Row{Cells: []Cell{{}, cell(quiet("Switched off, not counted")), number(m.Off)}})
	}
	s.Blocks = []Block{t}
	if m.Enabled() > 0 {
		s.Blocks = []Block{bar, t}
	}
	return s
}

// byTrouble orders the machines: the ones with a problem come first.
func (b *builder) byTrouble() []int {
	rank := func(m frozen.Machine) int {
		switch {
		case m.State == frozen.Off:
			return 3
		case m.State != frozen.Checked:
			return 0
		case m.Access == core.AccessReduced || m.VersionGap != "" || m.Containers != "":
			return 1
		}
		return 2
	}
	list := b.current()
	out := make([]int, len(list))
	for i := range list {
		out[i] = i
	}
	slices.SortStableFunc(out, func(x, y int) int {
		return cmp.Or(cmp.Compare(rank(list[x]), rank(list[y])), strings.Compare(strings.ToLower(list[x].Name), strings.ToLower(list[y].Name)))
	})
	return out
}

func (b *builder) calendar() Section {
	c := b.doc.Coverage
	order := b.byTrouble()
	if len(order) == 0 {
		return Section{Blocks: []Block{say("There is no machine in the scope of this report.")}}
	}
	s := Section{Wide: true, Note: "One mark is one week. Above it stands its Monday. A thin line: the machine was not in the list, or was switched off."}
	last, unit := "Weeks checked", "week"
	if c.ByMonth {
		s.Name, last, unit = "Month by month", "Months checked", "month"
		s.Note = "One mark is one month. A thin line: the machine was not in the list, or was switched off."
	}
	t := &Table{Tight: true, Cols: []Col{{Head: "Machine", Share: 1}}}
	for _, x := range c.Bands {
		l := b.local(x)
		head := l.Format("2\nJan")
		if c.ByMonth {
			head = l.Format("Jan\n06")
		}
		t.Cols = append(t.Cols, Col{Head: head})
	}
	t.Cols = append(t.Cols, Col{Head: last, Right: true, Fit: true})
	n := b.take(len(order))
	for _, i := range order[:n] {
		r := Row{Cells: []Cell{cell(b.machine(i)...)}}
		good, there := 0, 0
		for _, mark := range c.Marks[i] {
			sq := Cell{}
			switch mark {
			case frozen.MarkGood:
				sq.Square, sq.Says = FillDone, "checked"
				good++
				there++
			case frozen.MarkFailed:
				sq.Square, sq.Says = FillAttend, "failed"
				there++
			case frozen.MarkNoScan:
				sq.Square, sq.Says = FillHollow, "no scan"
				there++
			default:
				sq.Square, sq.Says = FillLine, "not in the list"
			}
			r.Cells = append(r.Cells, sq)
		}
		r.Cells = append(r.Cells, words(num(good)+" of "+num(there)))
		t.Rows = append(t.Rows, r)
	}
	s.Blocks = []Block{Key{Items: []KeyItem{{FillDone, "Checked at least once in the " + unit}, {FillAttend, "Every scan failed"}, {FillHollow, "No scan was started"}}}, t}
	s.Blocks = append(s.Blocks, b.cut(n, len(order))...)
	return s
}

func (b *builder) access() Section {
	order := b.byTrouble()
	if len(order) == 0 {
		return Section{Blocks: []Block{say("There is no machine in the scope of this report.")}}
	}
	s := Section{Wide: true, Note: "The machines with a problem come first."}
	n := b.take(len(order))
	t := &Table{Cols: []Col{{Head: "Machine", Share: .8}, {Head: "Way in", Fit: true}, {Head: "Read", Fit: true}, {Head: "Checks run", Right: true, Fit: true}, {Head: "Last good scan", Fit: true}, {Head: "Remark", Share: 1}}}
	for _, i := range order[:n] {
		m := b.doc.MachineList[i]
		way := map[core.AccessKind]string{core.AccessSSH: "SSH", core.AccessWeb: "Web", core.AccessRootfs: "Files"}[m.Kind]
		level, remark := words("Full"), Cell{}
		switch {
		case m.State == frozen.Off:
			level, remark = cell(quiet("Off")), words(m.Reason)
		case m.State != frozen.Checked:
			level, remark = cell(attend("None")), words(m.Reason)
		case m.Access == core.AccessReduced:
			level = words("Partial")
			if len(m.Lost) > 0 {
				remark = cell(plain("Not read since "+b.day(m.Since)+": "), mono(facts(m.Lost, 3)))
			} else {
				remark = cell(plain("Not read: "), mono(facts(m.Unknown, 3)))
			}
			if m.VersionGap != "" {
				remark.Lines = append(remark.Lines, words(m.VersionGap).Lines...)
			}
		case m.VersionGap != "":
			if remark = words(m.VersionGap); m.Kind == core.AccessWeb {
				level = words("Partial")
			}
		}
		if m.State == frozen.Checked && m.Containers != "" {
			remark.Lines = append(remark.Lines, words(m.Containers).Lines...)
		}
		runs := cell(quiet("0"))
		if c := m.Checks; c != nil && m.State == frozen.Checked {
			runs = words(num(c.Evaluated) + " of " + num(c.Evaluated+c.Failed+c.NotRun))
		}
		last := cell(attend("Never"))
		if !m.LastGood.IsZero() {
			last = cell(Span{Text: b.day(m.LastGood), Style: Whole})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machineOS(i)...), words(way), level, runs, last, remark}})
	}
	s.Blocks = append(b.cut(n, len(order)), t)
	return s
}

func (b *builder) accessWorse() Section {
	t := &Table{Cols: []Col{{Head: "Machine", Share: .7}, {Head: "No longer read", Share: 1}, {Head: "Since", Fit: true}}}
	all := 0
	for i, m := range b.current() {
		if len(m.Lost) == 0 || m.State != frozen.Checked {
			continue
		}
		if all++; all <= 50 {
			t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machine(i)...), cell(mono(facts(m.Lost, 4))), cell(Span{Text: b.day(m.Since), Style: Whole})}})
		}
	}
	if all == 0 {
		return Section{Empty: true, Blocks: []Block{say("None. No checked machine is read less well than at the scan before.")}}
	}
	s := Section{Note: "The login works, and less can be read. Findings go quiet there without a fix.", Blocks: []Block{t}}
	if all > 50 {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + num(all-50) + " more, in " + b.file() + "."))})
	}
	return s
}

func (b *builder) platforms() Section {
	list, gaps := b.doc.Coverage.Platforms, b.doc.Coverage.VersionGaps
	if len(list) == 0 && len(gaps) == 0 {
		return Section{Empty: true, Blocks: []Block{say("None. The version data covers the release of every checked machine.")}}
	}
	name := func(os string) Cell {
		if os == "" {
			return cell(quiet("System not known"))
		}
		return words(shortOS(os))
	}
	s := Section{}
	if len(gaps) > 0 {
		t := &Table{Cols: []Col{{Head: "System", Share: .6}, {Head: "Machines", Right: true, Fit: true}, {Head: "What the version data leaves open", Share: 1}}}
		n := min(len(gaps), 30)
		for _, g := range gaps[:n] {
			t.Rows = append(t.Rows, Row{Cells: []Cell{name(g.OS), number(g.Machines), words(g.Text)}})
		}
		s.Note, s.Blocks = "These machines were checked, and flaws can be missing there. An empty list of findings says little.", append(s.Blocks, t)
		if len(gaps) > n {
			s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + num(len(gaps)-n) + " more, in " + b.file() + "."))})
		}
	}
	if len(list) == 0 {
		return s
	}
	t := &Table{Cols: []Col{{Head: "Release", Share: 1}, {Head: "Machines", Right: true, Fit: true}, {Head: "Findings, version unknown", Right: true, Fit: true}}}
	for i, p := range list {
		if i == 30 {
			break
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{name(p.OS), number(p.Machines), number(p.Findings)}})
	}
	if note := "The detections name no fixed version for these. The verdict is then Version unknown."; s.Note == "" {
		s.Note = note
	} else {
		s.Blocks = append(s.Blocks, say(note))
	}
	s.Blocks = append(s.Blocks, t)
	if n := len(list) - len(t.Rows); n > 0 {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + count(n, "more release") + ", in " + b.file() + "."))})
	}
	return s
}

func (b *builder) content() Section {
	c, x := b.doc.Content, b.doc.Coverage.Content
	if !c.Known {
		return Section{Blocks: []Block{say("No detection content was loaded when this report was made, so no scan could check anything.")}}
	}
	s := Section{Note: fmt.Sprintf("Version %d", c.Version)}
	if !c.GeneratedAt.IsZero() {
		s.Note += " of " + b.longDay(c.GeneratedAt)
	}
	s.Note += "."
	if c.Stale {
		s.Note += " It is out of date."
	}
	t := &Table{Cols: []Col{{Head: "Content", Share: 1}, {Head: "Number", Right: true, Fit: true}}}
	add := func(name string, n int) { t.Rows = append(t.Rows, Row{Cells: []Cell{words(name), number(n)}}) }
	add("Detections loaded", c.Loaded)
	add("Skipped, because this version of "+brand.Name+" cannot read them", c.Skipped)
	if x.Reviewed+x.NotReviewed > 0 {
		add("Read by a person", x.Reviewed)
		add("Not read by a person", x.NotReviewed)
		add("Tested in a lab on vulnerable, fixed and switched-off machines", x.LabTested)
		add("Can check a web address from outside", x.FromOutside)
	}
	s.Blocks = []Block{t}
	if len(c.ScanVersions) > 1 {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(attend("Not every machine was scanned with this content. "), quiet("The last good scans used "+count(len(c.ScanVersions), "version")+", down to "+num64(c.ScanVersions[len(c.ScanVersions)-1])+"."))})
	}
	return s
}

func (b *builder) strangers() Section {
	c := b.doc.Coverage
	if len(c.Searches) == 0 {
		return Section{Blocks: []Block{say("No network was searched in the period, so machines that nobody added are not known here.")}}
	}
	var nets []string
	var at time.Time
	for _, s := range c.Searches[:min(len(c.Searches), 4)] {
		nets = append(nets, s.Network)
	}
	for _, s := range c.Searches {
		if s.At.After(at) {
			at = s.At
		}
	}
	if n := len(c.Searches) - len(nets); n > 0 {
		nets = append(nets, num(n)+" more")
	}
	note := "Seen by the search of " + list(nets) + ", the last one on " + b.longDay(at) + "."
	if len(c.Strangers) == 0 {
		return Section{Note: note, Blocks: []Block{say("None. Every address that answered is in the list.")}}
	}
	s := Section{Note: note}
	n := b.take(len(c.Strangers))
	t := &Table{Cols: []Col{{Head: "Address", Share: .7}, {Head: "Name", Share: 1}, {Head: "Open ports", Share: .7}, {Head: "Seen", Fit: true}}}
	for _, x := range c.Strangers[:n] {
		name := cell(quiet("No name"))
		if x.Name != "" {
			name = cell(mono(vis(x.Name, 200)))
		}
		ports := make([]string, len(x.Ports))
		for i, p := range x.Ports {
			ports[i] = strconv.Itoa(p)
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(mono(x.Address)), name, words(strings.Join(ports, ", ")), cell(Span{Text: b.day(x.SeenAt), Style: Whole})}})
	}
	s.Blocks = append([]Block{t}, b.cut(n, len(c.Strangers))...)
	return s
}

// ---------- evidence pack ----------

func size(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%d B", n)
	case n < 1_000_000:
		return fmt.Sprintf("%.0f KB", float64(n)/1000)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/1_000_000)
}

func (b *builder) files() Section {
	e := b.doc.Evidence
	t := &Table{Cols: []Col{{Head: "File", Share: .5}, {Head: "What it holds", Share: 1}, {Head: "Rows", Right: true, Fit: true}, {Head: "Size", Right: true, Fit: true}, {Head: "SHA-256, first 16 digits", Fit: true}}}
	for _, f := range e.Files {
		rows, bytes, sum := Cell{}, Cell{}, Cell{}
		if f.Rows >= 0 {
			rows = words(num(f.Rows))
		}
		if f.Size > 0 {
			bytes, sum = words(size(f.Size)), cell(Span{Text: f.SHA256[:min(len(f.SHA256), 16)], Style: Mono | Whole})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(mono(f.Name)), words(f.What), rows, bytes, sum}})
	}
	return Section{Wide: true, Note: "One ZIP file. The numbers here are the numbers of rows in the files.", Blocks: []Block{t,
		Para{Look: Small, Spans: text(quiet("The full SHA-256 of each file is in manifest.json. A file with the same value is the file that the console made and stored. The value does not prove that nobody with access to the database changed it before."))}}}
}

func (b *builder) sums() Section {
	e := b.doc.Evidence
	t := &Table{Narrow: true, Cols: []Col{{Head: "Findings", Silent: true, Share: 1}, {Head: "Number", Silent: true, Right: true, Fit: true}}}
	add := func(name string, n int) { t.Rows = append(t.Rows, Row{Cells: []Cell{words(name), number(n)}}) }
	add("Open on "+b.local(b.lastDay()).Format("2 January"), e.OpenAtEnd)
	add("Risk accepted", e.Accepted)
	add("Called a false alarm", e.FalseAlarms)
	add("Closed in the period, a fixed version was read", e.Closed)
	add("Left the list without a fix", e.LeftWithoutFix)
	t.Rows = append(t.Rows, Row{Kind: Sum, Cells: []Cell{words("Rows in findings.csv"), words(num(e.Findings))}})
	return Section{Note: "Every finding is in one line of this sum. One that was closed and came back has two rows.", Blocks: []Block{t}}
}

func (b *builder) scans() Section {
	e := b.doc.Evidence
	s := Section{Note: count(e.Scans, "scan") + ", " + num(e.ScansWithError) + " of them with a machine that failed."}
	if e.Scans == 0 {
		s.Note = ""
		s.Blocks = []Block{say("No scan ran in the period.")}
		return s
	}
	most := 0
	for _, w := range e.Weeks {
		most = max(most, w.Good+w.Errors)
	}
	top, ticks := ceiling(most)
	n := float64(len(e.Weeks))
	p := Plot{Caption: "Scans per week", Sub: "by the Monday the week begins with", Y: scale(ticks, top), Limit: -1}
	c := &Chart{}
	every := (len(e.Weeks) + 12) / 13
	for i, w := range e.Weeks {
		x := (float64(i) + .5) / n
		half := min(.19/n*2, .02)
		good, all := float64(w.Good)/float64(top), float64(w.Good+w.Errors)/float64(top)
		if w.Good > 0 {
			p.Columns = append(p.Columns, Column{Left: x - half, Right: x + half, To: good, Fill: FillDone})
		}
		if w.Errors > 0 {
			p.Columns = append(p.Columns, Column{Left: x - half, Right: x + half, From: good, To: all, Fill: FillAttend})
		}
		if i%every == 0 {
			c.X = append(c.X, Tick{x, b.local(w.Monday).Format("2\nJan")})
		}
	}
	c.Plots = []Plot{p}
	c.Label = fmt.Sprintf("Scans per week. %s in %s, %s of them with a machine that failed.", num(e.Scans), count(len(e.Weeks), "week"), num(e.ScansWithError))
	s.Blocks = []Block{Key{Items: []KeyItem{{FillDone, "Completed"}, {FillAttend, "Completed, at least one machine failed"}}}, c}
	return s
}
