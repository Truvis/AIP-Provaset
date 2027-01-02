package page

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/lists"
	"provaset/internal/model"
)

// This file builds the parts of a custom report. A part without a choice looks
// as it does in its own type. A part whose columns, order, groups or level of
// detail were chosen is made from the rows that the CSV and XLSX files have, so
// that a page and a file cannot differ.

// Titles are the headings of the parts of a custom report, in their order.
func Titles(d *frozen.Document) []string {
	out := make([]string, len(d.Items))
	for i, x := range d.Items {
		out[i] = titleOf(x)
	}
	return out
}

func titleOf(x core.ReportItem) string {
	if h := strings.TrimSpace(x.Heading); h != "" {
		return vis(h, core.MaxReportHeading)
	}
	if part, ok := core.CustomPartOf(x.Section); ok {
		if part.Name == "answer" { // six types have one, and a report can have several
			return "The answer: " + lowerFirst(core.ReportTypeLabel(part.Type))
		}
		return part.Title
	}
	return "Note"
}

// ofThem says how many of some findings are exposed.
func ofThem(exposed int) string {
	if exposed == 0 {
		return ", none of them exposed"
	}
	return ", " + num(exposed) + " of them exposed"
}

// picked says what was chosen one by one, "" when nothing was.
func (b *builder) picked() string {
	p := b.doc.Scope.Picked
	if p == nil {
		return ""
	}
	var parts []string
	if p.Findings > 0 {
		parts = append(parts, count(p.Findings, "finding"))
	}
	if p.Machines > 0 {
		parts = append(parts, count(p.Machines, "machine"))
	}
	some := func(list []string, what string) {
		for _, x := range list[:min(len(list), 5)] {
			parts = append(parts, what+vis(x, 80))
		}
		if n := len(list) - 5; n > 0 {
			parts = append(parts, num(n)+" more")
		}
	}
	some(p.Detections, "")
	some(p.Updates, "the update of ")
	out := ". Picked one by one: " + list(parts)
	if p.Closed > 0 {
		out += ". " + count(p.Closed, "picked finding") + " " + is(p.Closed, "is", "are") + " closed by now"
	}
	if p.Gone > 0 {
		out += ". " + num(p.Gone) + " " + is(p.Gone, "of them does", "of them do") + " not exist any more, or " + is(p.Gone, "is", "are") + " outside of the scope"
	}
	return out
}

// item builds one part of a custom report.
func (b *builder) item(x core.ReportItem) []Section {
	if x.Section == core.ReportText {
		s := Section{Key: core.ReportText, Name: titleOf(x), Note: ownText}
		for _, p := range paragraphs(x.Text) {
			s.Blocks = append(s.Blocks, say(p))
		}
		if len(s.Blocks) == 0 {
			s.Blocks = []Block{say("The parts that follow belong together.")}
		}
		return []Section{s}
	}
	part, ok := core.CustomPartOf(x.Section)
	if !ok {
		return nil
	}
	kind := b.kind
	b.kind, b.chainless, b.noSheet = part.Type, true, !part.List()
	defer func() { b.kind, b.chainless, b.noSheet = kind, false, false }()
	b.own.rows, b.own.total = 0, 0
	b.ownWords = x.Text
	defer func() { b.ownWords = "" }()
	left := b.left
	most := x.Rows
	if x.Detail == core.DetailFull && (most == 0 || most > core.MaxFullRows) {
		most = core.MaxFullRows
	}
	if part.List() && most > 0 {
		b.left = min(b.left, most)
	}
	rows, list := lists.Of(b.doc, part.Key)
	var out []Section
	if chosen := len(x.Columns) > 0 || x.Sort != "" || x.Group != "" || x.Detail != ""; chosen && list && rows.Len > 0 {
		out = []Section{b.listed(part, x, rows)}
	} else {
		out = b.section(part.Name)
		if part.Key == "technical.findings" && len(out) > 0 && rows.Len > 0 {
			out[0].Brief = b.brief(part, rows, rows.Order(x), b.own.rows)
		}
	}
	b.left = left - b.own.rows
	if len(out) == 0 {
		return nil
	}
	s := &out[0]
	s.Name, s.Rows, s.Total, s.File = titleOf(x), b.own.rows, b.own.total, b.file()
	if x.NoCharts {
		for i := range out {
			out[i].Blocks = withoutCharts(out[i].Blocks)
		}
	}
	if line := b.choice(part, x); line != nil {
		if part.List() && !s.Empty {
			s.Blocks = append([]Block{line}, s.Blocks...)
		} else {
			s.Blocks = append(slices.Clone(s.Blocks), line)
		}
		s.Empty = false // it has more than one sentence
	}
	return out
}

// choice says what the choices of the report leave out of a part. It is nil
// when nothing is left out and nothing was chosen.
func (b *builder) choice(part core.CustomPart, x core.ReportItem) Block {
	var spans []Span
	add := func(s ...Span) {
		if len(spans) > 0 {
			spans = append(spans, plain(" "))
		}
		spans = append(spans, s...)
	}
	if shown, all := b.own.rows, b.own.total; shown < all {
		why := ", as many as the lists of one report can show"
		switch {
		case x.Rows > 0 && shown == x.Rows:
			why = ", as chosen for this report"
		case x.Detail == core.DetailFull:
			why = ", as many as full detail can show"
		}
		add(attend("Showing "+num(shown)+" of "+num(all)+" rows"+why+"."), quiet(" All of them are in "+b.file()+"."))
	}
	if x.Sort != "" && x.Detail != core.DetailSummary {
		add(quiet("Sorted by " + lowerFirst(core.ReportColumnLabel(x.Sort)) + is(btoi(x.Descending), ", the highest or latest first.", ", the lowest or earliest first.")))
	}
	if n := len(x.Columns) - core.MaxPageColumns; n > 0 && x.Detail == core.DetailNormal {
		add(quiet(num(core.MaxPageColumns) + " of " + num(len(x.Columns)) + " chosen columns have room on a page. The others are in " + b.file() + "."))
	}
	f := b.doc.Findings
	var out []string
	if part.Findings && f.LeftOut > 0 {
		out = append(out, count(f.LeftOut, "open finding")+" that the filters leave out"+ofThem(f.LeftOutExposed))
	}
	if part.Findings && f.NotPicked > 0 {
		out = append(out, count(f.NotPicked, "open finding")+" that "+is(f.NotPicked, "was", "were")+" not picked"+ofThem(f.NotPickedExposed))
	}
	if n := b.doc.Machines.NotPicked; n > 0 && !part.Findings {
		out = append(out, count(n, "machine")+" of the scope that "+is(n, "was", "were")+" not picked")
	}
	if len(out) > 0 {
		add(attend("Not counted here: " + strings.Join(out, "; ") + "."))
	}
	if part.Type == core.ReportAccepted && b.doc.Scope.Picked != nil {
		add(quiet("Only exceptions about what was picked are here."))
	}
	if len(spans) == 0 {
		return nil
	}
	return Para{Look: Small, Spans: spans}
}

// withoutCharts writes in words what the drawings of a part show. The squares
// of a calendar stay: they are its data.
func withoutCharts(list []Block) []Block {
	var out []Block
	for i, x := range list {
		switch v := x.(type) {
		case *Chart:
			out = append(out, Para{Spans: text(plain(v.Label))})
		case Bar:
		case Key:
			if i+1 < len(list) {
				switch t := list[i+1].(type) {
				case *Table:
					if t.Tight {
						out = append(out, v)
					}
				}
			}
			if i > 0 {
				if _, ok := list[i-1].(Bar); ok { // its words have the numbers
					var parts []string
					for _, k := range v.Items {
						parts = append(parts, k.Text)
					}
					out = append(out, say(strings.Join(parts, ", ")+"."))
				}
			}
		case Columns:
			out = append(out, Columns{Left: withoutCharts(v.Left), Right: withoutCharts(v.Right)})
		case *Table:
			out = append(out, v.withoutBars())
		default:
			out = append(out, x)
		}
	}
	return out
}

func (t *Table) withoutBars() *Table {
	keep := make([]bool, len(t.Cols))
	some := false
	for i := range t.Cols {
		keep[i] = true
		for _, r := range t.Rows {
			if i < len(r.Cells) && r.Cells[i].Bar != nil {
				keep[i], some = false, true
			}
		}
	}
	if !some {
		return t
	}
	out := *t
	out.Cols, out.Rows, out.Data = nil, nil, nil
	for i, c := range t.Cols {
		if keep[i] {
			out.Cols = append(out.Cols, c)
		}
	}
	for _, r := range t.Rows {
		n := Row{Kind: r.Kind}
		for i, c := range r.Cells {
			if i < len(keep) && keep[i] {
				n.Cells = append(n.Cells, c)
			}
		}
		out.Rows = append(out.Rows, n)
	}
	return &out
}

// tally are the numbers of a group of rows.
type tally struct {
	rows, findings, exposed, kev, late int
	// excepted are findings with an accepted risk and false alarms. No other
	// number of a report counts them as exposed.
	excepted int
}

func (t *tally) sum(x tally) {
	t.rows, t.findings, t.exposed, t.kev, t.late, t.excepted = t.rows+x.rows, t.findings+x.findings, t.exposed+x.exposed, t.kev+x.kev, t.late+x.late, t.excepted+x.excepted
}

// excepted reports whether a row is a finding under an exception.
func excepted(m map[string]any) bool {
	s, _ := m["state"].(string)
	return s == string(core.FindingAccepted) || s == string(core.FindingFalseAlarm)
}

func (t *tally) add(m map[string]any) {
	t.rows++
	if excepted(m) {
		t.excepted++
		return
	}
	switch n, ok := m["findings_closed"].(int); {
	case ok: // a machine that needs an update
		t.findings += n
		x, _ := m["exposed"].(int)
		t.exposed += x
	default:
		if n, ok := m["open_findings"].(int); ok {
			t.findings += n
		} else if n, ok := m["findings_covered"].(int); ok {
			t.findings += n
		}
		for _, c := range []string{"verdict", "verdict_after"} {
			if v, _ := m[c].(string); v == string(model.VerdictExposed) {
				t.exposed++
			}
		}
	}
	if m["kev"] == true {
		t.kev++
	}
	if n, ok := m["overdue_days"].(int); ok && n >= 0 && m["closed_at"] == nil {
		t.late++
	}
}

// group is one value that rows are put together by.
type group struct {
	key   string
	name  []Span
	total tally
	rows  []int // places among the rows that are shown
}

// groupsOf puts rows into groups: in the order in which they come.
func (b *builder) groupsOf(by core.GroupBy, rows lists.Rows, order []int, shown int) []*group {
	var out []*group
	at := map[string]*group{}
	for i, place := range order {
		m := rows.Row(place)
		key, name := b.groupOf(by, m)
		g := at[key]
		if g == nil {
			g = &group{key: key, name: name}
			at[key] = g
			out = append(out, g)
		}
		g.total.add(m)
		if i < shown {
			g.rows = append(g.rows, place)
		}
	}
	return out
}

func str(m map[string]any, names ...string) string {
	for _, n := range names {
		if s, ok := m[n].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func (b *builder) groupOf(by core.GroupBy, m map[string]any) (key string, name []Span) {
	switch by {
	case core.ByMachine:
		id, called := str(m, "machine_id", "machine", "tag"), str(m, "machine")
		switch {
		case called != "":
			return id, host(called)
		case str(m, "tag") != "":
			return "tag " + id, text(strong("Tag " + vis(str(m, "tag"), 60)))
		}
		return "", text(strong("All machines"))
	case core.ByOwner:
		o := str(m, "owner")
		if o == "" {
			return "", text(strong("No owner"))
		}
		return strings.ToLower(o), text(strong(vis(o, 100)))
	case core.ByProduct:
		p := str(m, "source_package", "package")
		if p == "" {
			return "", text(strong("Package not known"))
		}
		return strings.ToLower(p), text(strong(vis(p, 100)))
	case core.ByAttacks:
		if m["kev"] == true {
			return "kev", text(Span{Text: "Known exploited", Mark: MarkFlag, Style: Strong})
		}
		return "", text(strong("Not known to be exploited"))
	case core.ByScan:
		id := str(m, "last_scan_id", "scan_id", "closing_scan_id")
		if id == "" {
			return "", text(strong("No scan"))
		}
		s, ok := b.doc.Scans[id]
		if !ok || s.At.IsZero() {
			return id, text(strong("A scan that is no longer kept"))
		}
		return id, text(strong("Scan of "+b.local(s.At).Format("2 January 2006, 15:04")), quiet(", content "+num64(s.Content)))
	}
	return "", nil
}

// words for the rows of a type.
func rowWord(part core.CustomPart) string {
	switch part.Type {
	case core.ReportRemediation:
		if part.Name == "updates" {
			return "installation" // of one update on one machine
		}
		return "case"
	case core.ReportCoverage, core.ReportExecutive:
		return "machine"
	case core.ReportAccepted:
		return "exception"
	}
	if part.Name == "machines" {
		return "machine"
	}
	return "finding"
}

func groupWord(g core.GroupBy) string {
	return map[core.GroupBy]string{core.ByMachine: "Machine", core.ByOwner: "Owner", core.ByProduct: "Product", core.ByAttacks: "Attacks", core.ByScan: "Scan"}[g]
}

// numbers says what a group holds: "12 findings, 3 exposed".
func (g *group) numbers(part core.CustomPart) string {
	word := rowWord(part)
	out := count(g.total.rows, word)
	if word != "finding" && g.total.findings > 0 {
		out += ", " + count(g.total.findings, "finding")
	}
	if g.total.exposed > 0 {
		out += ", " + num(g.total.exposed) + " exposed"
	}
	if g.total.excepted > 0 {
		out += ", " + num(g.total.excepted) + " accepted or a false alarm"
	}
	if n := len(g.rows); n < g.total.rows {
		out += ". " + num(n) + " shown"
	}
	return out
}

// listed builds a list as somebody chose it.
func (b *builder) listed(part core.CustomPart, x core.ReportItem, rows lists.Rows) Section {
	s := Section{Key: part.Name, Wide: true}
	order := rows.Order(x)
	if x.Detail == core.DetailSummary {
		return b.summed(s, part, x, rows, order)
	}
	shown := b.take(len(order))
	groups := []*group{{rows: order[:shown]}}
	if x.Group != "" {
		groups = b.groupsOf(x.Group, rows, order, shown)
		s.Note = "By " + lowerFirst(groupWord(x.Group)) + ": " + count(len(groups), "group") + "."
		seen := 0
		for _, g := range groups {
			if len(g.rows) > 0 {
				seen++
			}
		}
		if seen < len(groups) {
			s.Note += " The rows that are shown belong to " + num(seen) + " of them."
		}
	}
	if x.Detail == core.DetailFull {
		s.Brief = b.brief(part, rows, order, shown)
		for _, g := range groups {
			if len(g.rows) == 0 {
				continue
			}
			if x.Group != "" {
				head := MachineHead{Name: g.name, Text: text(plain(g.numbers(part)))}
				if x.Group == core.ByMachine && part.Key == "technical.findings" {
					i := b.doc.FindingList[g.rows[0]].Machine
					head.Text = append(b.aboutMachine(i), plain(". "+g.numbers(part)))
				}
				s.Blocks = append(s.Blocks, head)
			}
			for _, i := range g.rows {
				s.Blocks = append(s.Blocks, b.everything(part, x, i, rows.Row(i))...)
			}
		}
		return s
	}
	if t := b.table(part, x, rows, groups); len(t.Rows) > 0 {
		s.Blocks = append(s.Blocks, t)
	}
	return s
}

// brief are the first rows with the usual columns.
func (b *builder) brief(part core.CustomPart, rows lists.Rows, order []int, shown int) *Table {
	return b.table(part, core.ReportItem{Section: part.Key}, rows, []*group{{rows: order[:min(len(order), shown, 10)]}})
}

// table has the rows of some groups.
func (b *builder) table(part core.CustomPart, x core.ReportItem, rows lists.Rows, groups []*group) *Table {
	t, cells, names := b.columns(part, x)
	for _, g := range groups {
		if len(g.rows) == 0 {
			continue
		}
		if x.Group != "" {
			t.Rows = append(t.Rows, Row{Kind: Group, Cells: []Cell{cell(append(slices.Clone(g.name), quiet("  "+g.numbers(part)))...)}})
		}
		for _, i := range g.rows {
			m := rows.Row(i)
			r := Row{Cells: make([]Cell, len(cells))}
			for k, f := range cells {
				r.Cells[k] = f(m)
			}
			if doubts := b.doubts(m, names); len(doubts) > 0 {
				at := max(slices.IndexFunc(t.Cols, func(c Col) bool { return c.Head == "Finding" }), 0)
				r.Cells[at] = r.Cells[at].and(doubts...)
			}
			t.Rows = append(t.Rows, r)
		}
	}
	return t
}

// summed has the numbers of each group and no row.
func (b *builder) summed(s Section, part core.CustomPart, x core.ReportItem, rows lists.Rows, order []int) Section {
	by := x.Group
	if by == "" {
		by = part.Groups[0]
		if slices.Contains(part.Groups, core.ByProduct) && part.Type == core.ReportRemediation {
			by = core.ByProduct
		}
	}
	groups := b.groupsOf(by, rows, order, 0)
	// Groups are no rows of the list. They have a limit of their own.
	n := min(len(groups), 200)
	if x.Rows > 0 {
		n = min(n, x.Rows)
	}
	word := rowWord(part)
	var all tally
	for _, g := range groups {
		all.sum(g.total)
	}
	// What a bar counts: the findings of a machine or an update, or the rows
	// themselves. One drawing never mixes the two.
	unit, size := upperFirst(plural(word)), func(t tally) int { return t.rows }
	if word != "finding" && word != "exception" && part.Name != "not_checked_short" && all.findings > 0 {
		unit, size = "Findings", func(t tally) int { return t.findings }
		if word == "machine" {
			unit = "Open findings"
		}
	}
	first := "Those with the most exposed findings come first."
	if all.exposed == 0 {
		first = "The largest come first."
	}
	slices.SortStableFunc(groups, func(p, q *group) int {
		n := cmp.Compare(size(q.total), size(p.total))
		if all.exposed == 0 {
			return cmp.Or(n, cmp.Compare(q.total.rows, p.total.rows))
		}
		return cmp.Or(cmp.Compare(q.total.exposed, p.total.exposed), cmp.Compare(q.total.kev, p.total.kev), n)
	})
	s.Note = "The numbers of " + count(len(order), word) + " in " + count(len(groups), "group") + ". " + first
	if word == "installation" {
		s.Note += " An installation is one update on one machine."
	}
	type column struct {
		head string
		of   func(t tally) int
	}
	cols := []column{{upperFirst(plural(word)), func(t tally) int { return t.rows }}}
	if word != "finding" && all.findings > 0 {
		head := "Findings"
		if word == "machine" {
			head = "Open findings"
		}
		cols = append(cols, column{head, func(t tally) int { return t.findings }})
	}
	if all.exposed > 0 || word == "finding" {
		cols = append(cols, column{"Exposed", func(t tally) int { return t.exposed }})
	}
	if word == "finding" {
		cols = append(cols, column{"Known exploited", func(t tally) int { return t.kev }})
	}
	if all.late > 0 {
		cols = append(cols, column{"Late", func(t tally) int { return t.late }})
	}
	if all.excepted > 0 {
		cols = append(cols, column{"Accepted or false alarm", func(t tally) int { return t.excepted }})
	}
	most := 1
	for _, g := range groups[:n] {
		most = max(most, size(g.total))
	}
	t := &Table{Cols: []Col{{Head: groupWord(by), Share: .5}, {Head: unit + ", drawn", Share: 1}}}
	for _, c := range cols {
		t.Cols = append(t.Cols, Col{Head: c.head, Right: true, Fit: true})
	}
	t.Data = &Data{Unit: unit, Series: []Series{{Name: "Exposed", Fill: FillExposed}, {Name: "Others", Fill: FillOther}}}
	if all.exposed == 0 {
		// Nothing here says that they are not exposed.
		t.Data.Series = []Series{{Name: unit, Fill: FillOther}}
	}
	for i, g := range groups[:n] {
		p := frozen.Pair{All: size(g.total), Exposed: g.total.exposed}
		r := Row{Cells: []Cell{{Lines: []Line{{Spans: g.name}}}, {Bar: exposedBar(p, most)}}}
		for _, c := range cols {
			r.Cells = append(r.Cells, number(c.of(g.total)))
		}
		t.Rows = append(t.Rows, r)
		switch {
		case i >= 12:
		case all.exposed == 0:
			t.Data.add(PlainText(g.name), p.All)
		default:
			t.Data.add(PlainText(g.name), p.Exposed, p.All-p.Exposed)
		}
	}
	if len(groups) > 12 {
		t.Data = nil // a chart of a slide has no room for them
	}
	sum := Row{Kind: Sum, Cells: []Cell{words("All " + num(len(groups))), {}}}
	for _, c := range cols {
		sum.Cells = append(sum.Cells, words(num(c.of(all))))
	}
	t.Rows = append(t.Rows, sum)
	s.Blocks = []Block{t}
	if all.exposed > 0 {
		s.Blocks = []Block{Key{Items: []KeyItem{{FillExposed, "Exposed"}, {FillOther, "Others"}}}, t}
	}
	if n < len(groups) {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(attend("Showing " + num(n) + " of " + num(len(groups)) + " groups. The last line has all of them."))})
	}
	return s
}

// columns makes the head of a table and one function for each of its cells. An
// id behind a title, and a fixed version behind an installed one, share a
// column.
//
// It also returns the names of the columns that a page has room for.
func (b *builder) columns(part core.CustomPart, x core.ReportItem) (*Table, []func(m map[string]any) Cell, []string) {
	names := x.Columns
	if len(names) == 0 {
		// The heading of a group says already what is the same for its rows.
		same := map[core.GroupBy][]string{core.ByMachine: {"machine"}, core.ByOwner: {"owner"}, core.ByProduct: {"source_package", "package"}, core.ByAttacks: {"kev"}}[x.Group]
		names = slices.DeleteFunc(slices.Clone(part.Usual), func(c string) bool { return slices.Contains(same, c) })
	}
	names = names[:min(len(names), core.MaxPageColumns)]
	t := &Table{}
	var out []func(m map[string]any) Cell
	for i := 0; i < len(names); i++ {
		c := names[i]
		next := ""
		if i+1 < len(names) {
			next = names[i+1]
		}
		switch {
		case c == "title" && next == "detection_id":
			i++
			t.Cols = append(t.Cols, Col{Head: "Finding", Share: 1.4})
			out = append(out, func(m map[string]any) Cell {
				x := cell(titled(str(m, "title"), str(m, "detection_id"))...)
				if m["kev"] == true && !slices.Contains(names, "kev") {
					x.Lines[0].Spans = append(x.Lines[0].Spans, plain(" "), Span{Text: "Known exploited", Mark: MarkFlag})
				}
				return x
			})
		case c == "installed_version" && next == "fixed_version" || c == "installed_before" && next == "installed_after":
			i++
			head := "Installed, fixed in"
			if c == "installed_before" {
				head = "Before, now"
			}
			t.Cols = append(t.Cols, Col{Head: head, Share: .6})
			out = append(out, func(m map[string]any) Cell {
				old, fixed := versions(str(m, c), str(m, next))
				both := cell(old...)
				if len(fixed) > 0 {
					both.Lines = append(both.Lines, Line{Spans: fixed})
				}
				return both
			})
		default:
			col := Col{Head: core.ReportColumnLabel(c)}
			switch {
			case numbers[c]:
				col.Right, col.Fit = true, true
			case strings.HasSuffix(c, "_at") || c == "at" || c == "until" || c == "accepted_until" || strings.HasPrefix(c, "priority") || c == "severity" || c == "kev" || c == "importance" || c == "tier" || c == "access_since":
				col.Fit = true
			case c == "machine" || c == "title" || c == "reason" || c == "address" || strings.HasPrefix(c, "facts") || c == "detection_ids" || c == "not_checked_reason" || c == "version_gap" || c == "waits_for_restart" || c == "containers":
				col.Share = 1
			default:
				col.Share = .55
			}
			t.Cols = append(t.Cols, col)
			out = append(out, func(m map[string]any) Cell { return b.value(part, c, m[c], m) })
		}
	}
	return t, out, names
}

// doubts is what a reader has to know about a row, whatever columns somebody
// chose: that the finding is under an exception, or that no scan has seen the
// machine lately. It is empty when a column says it.
func (b *builder) doubts(m map[string]any, names []string) []Span {
	has := func(list ...string) bool {
		return slices.ContainsFunc(list, func(c string) bool { return slices.Contains(names, c) })
	}
	var out []Span
	if excepted(m) && !has("state") {
		s, _ := m["state"].(string)
		out = append(out, attend(core.StatusLabel(core.FindingState(s))))
		if until, _ := m["accepted_until"].(time.Time); !until.IsZero() && !has("accepted_until") {
			out = append(out, attend(" until "+b.day(until)))
		}
		out = append(out, attend(". "))
	}
	old := m["not_checked"] == true || m["confirmed_by_last_scan"] == false && m["closed_at"] == nil || m["machine_checked"] == false && m["findings_closed"] != nil
	if old && !has("not_checked", "not_checked_reason", "confirmed_by_last_scan", "machine_checked", "last_good_scan_at", "last_seen_at") {
		since, _ := m["last_good_scan_at"].(time.Time)
		if since.IsZero() {
			since, _ = m["last_seen_at"].(time.Time)
		}
		if since.IsZero() || !since.Before(b.doc.AsOf.Add(-24*time.Hour)) {
			out = append(out, attend("Not checked by the last scan"))
		} else {
			out = append(out, attend("Not checked since "+b.day(since)))
		}
	}
	return out
}

// numbers are the columns that hold numbers.
var numbers = map[string]bool{
	"days_open": true, "overdue_days": true, "reopened": true, "content_version": true, "task": true, "findings_closed": true, "exposed": true, "exposed_by_version": true, "days_left": true, "findings_covered": true, "extended": true,
	"accepted_before": true, "detections_evaluated": true, "detections_failed": true, "detections_not_run": true, "weeks_checked": true, "weeks_in_list": true, "open_findings": true,
}

var code = regexp.MustCompile(`^[a-z]+(_[a-z0-9]+)*$`)

// value writes a value of a list for people.
func (b *builder) value(part core.CustomPart, column string, v any, m map[string]any) Cell {
	switch x := v.(type) {
	case nil:
		return Cell{}
	case int:
		if column == "overdue_days" {
			return cell(attend(num(x)))
		}
		return number(x)
	case bool:
		if column == "kev" {
			if x {
				return cell(Span{Text: "Known", Mark: MarkFlag})
			}
			return cell(quiet("No"))
		}
		return words(map[bool]string{true: "Yes", false: "No"}[x])
	case time.Time:
		if x.IsZero() {
			return Cell{}
		}
		if column == "due_at" && m["closed_at"] == nil {
			return cell(b.due(x, false)...)
		}
		return cell(Span{Text: b.day(x), Style: Whole})
	case string:
		return b.say(part, column, x)
	}
	return words(vis(fmt.Sprint(v), 200))
}

func (b *builder) say(part core.CustomPart, column, s string) Cell {
	if s == "" {
		switch column {
		case "owner":
			return cell(owner(""))
		case "fixed_version":
			return cell(quiet("No fixed version"))
		}
		return Cell{}
	}
	switch column {
	case "machine":
		return cell(host(s)...)
	case "owner":
		return cell(owner(s))
	case "verdict", "verdict_before", "verdict_after", "worst_verdict":
		return cell(verdict(model.Verdict(s)))
	case "severity", "priority", "priority_before", "priority_after":
		return words(level(model.Level(s)))
	case "detection_id":
		return cell(Span{Text: vis(s, 60), Style: Mono | Whole})
	case "detection_ids":
		ids := strings.Split(s, ", ")
		out := make([]Span, 0, 8)
		for i, id := range ids[:min(len(ids), 3)] {
			if i > 0 {
				out = append(out, plain(", "))
			}
			out = append(out, Span{Text: vis(id, 60), Style: Mono | Whole})
		}
		if n := len(ids) - 3; n > 0 {
			out = append(out, quiet(" and "+num(n)+" more"))
		}
		return cell(out...)
	case "installed_version", "fixed_version", "installed_before", "installed_after":
		return cell(Span{Text: vis(s, 120), Style: Mono | Quiet | Loose})
	case "address", "facts_not_read", "facts_lost", "machine_id", "finding_id", "last_scan_id", "scan_id", "closing_scan_id", "exception_id":
		return cell(mono(vis(s, 300)))
	case "platform":
		if part.Type != core.ReportRemediation {
			return words(shortOS(s))
		}
		return words(upperFirst(vis(s, 100)))
	case "state":
		if part.Name == "findings" {
			return words(core.StatusLabel(core.FindingState(s)))
		}
		return map[string]Cell{string(frozen.Checked): words("Checked"), string(frozen.Failed): cell(attend("Last scan failed")), string(frozen.Late): cell(attend("Not scanned lately")), string(frozen.Never): cell(attend("Never checked")),
			string(frozen.Off): cell(attend("Switched off"))}[s]
	case "change":
		return words(stepName(s))
	case "cause":
		return words(core.CauseLabel(core.Cause(s)))
	case "end_reason":
		if part.Type == core.ReportAccepted {
			return words(core.EndReasonLabel(core.EndReason(s)))
		}
		return words(core.SpanEndLabel(core.SpanEnd(s)))
	case "reason":
		if part.Type == core.ReportChanges && code.MatchString(s) {
			return words(core.ResolutionLabel(core.Resolution(s)))
		}
	case "kind":
		if part.Type == core.ReportAccepted {
			return words(core.ExceptionKindLabel(core.ExceptionKind(s)))
		}
		return words(core.FixKindLabel(core.FixKind(s)))
	case "origin":
		return words(map[string]string{string(core.OriginDetection): "Detection", string(core.OriginFeed): "Version data"}[s])
	case "work_state":
		return words(core.WorkLabel(core.WorkState(s)))
	case "access_level":
		return words(core.AccessLabel(core.AccessLevel(s)))
	case "version_data":
		return words(core.VersionStateLabel(core.VersionState(s)))
	case "access_kind":
		return words(map[string]string{string(core.AccessSSH): "SSH", string(core.AccessWeb): "Web", string(core.AccessRootfs): "Files"}[s])
	case "basis", "scope", "result", "importance":
		return words(upperFirst(strings.ReplaceAll(vis(s, 60), "_", " ")))
	}
	return words(vis(s, core.MaxReason))
}

// quietAnswers are the columns whose zero or "No" is the usual case. A "No"
// everywhere else is news: that no scan has seen it, that it was not fixed.
var quietAnswers = map[string]bool{
	"not_checked": true, "open_again": true, "reopened": true, "extended": true, "accepted_before": true, "detections_failed": true, "detections_not_run": true, "exposed_by_version": true, "overdue_days": true,
}

// everything has all that is known about one row: for a finding the chain of
// checks with the evidence, and the rest as facts.
func (b *builder) everything(part core.CustomPart, x core.ReportItem, i int, m map[string]any) []Block {
	skip := map[string]bool{"title": true, "detection_id": true}
	var out []Block
	if part.Key == "technical.findings" {
		f := b.doc.FindingList[i]
		c, ok := b.doc.Chains[f.ID]
		if ok {
			out = append(out, b.finding(f, c))
			for _, name := range []string{"severity", "priority", "opened_at", "due_at", "installed_version", "fixed_version", "verdict", "package", "kev", "reviewed", "state", "accepted_until", "not_checked_reason"} {
				skip[name] = true
			}
		} else {
			head := Finding{Title: vis(f.Title, 300), Meta: [][]Span{{{Text: vis(f.Detection, 60), Style: Mono | Whole}}, {verdict(f.Verdict)}}}
			why := "It comes from version data: the installed version has the flaw, and nobody looked at settings."
			if f.Origin != core.OriginFeed {
				why = "The report has the chain of checks of the most urgent findings only. The page of this finding has it."
			}
			head.Meta = append(head.Meta, text(plain(why)))
			out = append(out, head)
			skip["verdict"] = true
		}
	} else {
		title := str(m, "title", "source_package", "machine", "detection_id")
		if part.Type == core.ReportRemediation || part.Type == core.ReportCoverage || part.Type == core.ReportExecutive || part.Name == "machines" {
			title = str(m, "machine")
			skip["machine"] = true
		}
		head := Finding{Title: vis(title, 300)}
		if id := str(m, "detection_id"); id != "" && id != title {
			head.Meta = append(head.Meta, text(Span{Text: vis(id, 60), Style: Mono | Whole}))
		}
		out = append(out, head)
	}
	if x.Group == core.ByMachine {
		skip["machine"] = true
	}
	f := Facts{}
	columns := x.Columns
	if len(columns) == 0 {
		// Everything, with the ids at the end. What is the same for the whole
		// report or for the machine of the heading is not said for each row.
		skip["content_version"] = true
		if x.Group == core.ByMachine {
			for _, c := range []string{"machine_id", "address", "access_kind", "tags", "importance"} {
				skip[c] = true
			}
		}
		id := func(c string) bool { return strings.HasSuffix(c, "_id") }
		columns = slices.DeleteFunc(slices.Clone(part.Columns), id)
		columns = append(columns, slices.DeleteFunc(slices.Clone(part.Columns), func(c string) bool { return !id(c) })...)
		for _, c := range columns {
			if quietAnswers[c] && (m[c] == 0 || m[c] == false) {
				skip[c] = true // it says that nothing is to be said
			}
		}
	}
	for _, c := range columns {
		if skip[c] {
			continue
		}
		v := b.value(part, c, m[c], m)
		if len(v.Lines) == 0 || PlainText(v.Lines[0].Spans) == "" {
			continue // nothing is known, or it does not apply
		}
		f.Items = append(f.Items, Fact{core.ReportColumnLabel(c), v.Lines[0].Spans})
	}
	if len(f.Items) > 0 {
		out = append(out, f)
	}
	return out
}
