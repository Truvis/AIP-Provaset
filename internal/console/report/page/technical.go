package page

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

func (b *builder) dayTime(d core.Day) time.Time {
	t, _ := time.ParseInLocation(time.DateOnly, string(d), b.loc)
	return t
}

func (b *builder) summaryTable() Section {
	f := b.doc.Findings
	s := Section{Note: "A verdict says what was read on the machine. The priority follows from it and from the severity."}
	if f.Open == 0 {
		s.Blocks = []Block{say(b.nothingOpen())}
		return s
	}
	levels := model.Levels()
	totals := make([]int, len(levels))
	for _, v := range f.ByVerdict {
		for i, n := range v.Levels {
			totals[i] += n
		}
	}
	// The strongest priority comes first. "Unknown" has a column only when
	// there is such a finding.
	var show []int
	for i := range levels {
		if usual := levels[i].Rank() >= model.LevelLow.Rank(); usual || totals[i] > 0 {
			show = append(show, i)
		}
	}
	slices.SortStableFunc(show, func(x, y int) int { return levels[y].Rank() - levels[x].Rank() })
	t := &Table{Cols: []Col{{Head: "Verdict", Share: 1}}}
	for _, i := range show {
		t.Cols = append(t.Cols, Col{Head: level(levels[i]), Right: true, Fit: true})
	}
	t.Cols = append(t.Cols, Col{Head: "All", Right: true, Fit: true})
	for _, v := range f.ByVerdict {
		if v.Total == 0 && v.Verdict == core.ExposedByVersion {
			continue // without version data there is no such verdict
		}
		r := Row{Cells: []Cell{cell(verdict(v.Verdict))}}
		for _, i := range show {
			r.Cells = append(r.Cells, number(v.Levels[i]))
		}
		t.Rows = append(t.Rows, Row{Cells: append(r.Cells, cell(strong(num(v.Total))))})
	}
	sum := Row{Kind: Sum, Cells: []Cell{words("All open")}}
	for _, i := range show {
		sum.Cells = append(sum.Cells, words(num(totals[i])))
	}
	sum.Cells = append(sum.Cells, words(num(f.Open)))
	t.Rows = append(t.Rows, sum)
	s.Blocks = []Block{t}
	if tail := b.versionTail(); tail != "" {
		s.Blocks = []Block{Para{Look: Lead, Spans: text(plain(tail))}, t}
	}
	return s
}

// nothingOpen never says more than what was checked.
func (b *builder) nothingOpen() string {
	m := b.doc.Machines
	filter := ""
	if b.filtered() || b.doc.Findings.LeftOut > 0 {
		filter = " The filters of this report leave " + count(b.doc.Findings.LeftOut, "open finding") + " out."
	}
	switch {
	case m.InScope == 0:
		return "There is no machine in the scope of this report, so nothing can be said about any."
	case m.Checked == 0:
		return "No open findings are known, and no machine was checked. That says nothing about these machines." + filter
	case m.NotChecked()+m.Off > 0:
		return "No open findings on the " + count(m.Checked, "machine") + " that " + is(m.Checked, "was", "were") + " checked. The others were not checked." + b.versionTailAfter() + filter
	}
	return "No open findings in what was checked." + b.versionTailAfter() + filter
}

// machineTable lists the machines when the report does not list findings.
func (b *builder) machineTable() Section {
	list := b.current()
	s := Section{Wide: true}
	if len(list) == 0 {
		s.Blocks, s.Wide = []Block{say("There is no machine in the scope of this report.")}, false
		return s
	}
	t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Address", Share: .7}, {Head: "Owner", Share: .4}, {Head: "Open findings", Right: true, Fit: true}, {Head: "Checked", Share: .8}}}
	n := b.take(len(list))
	for i, m := range list[:n] {
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machineOS(i)...), cell(mono(vis(m.Address, 200))), cell(owner(m.Owner)), number(m.Open), cell(b.machineCheck(m))}})
	}
	s.Blocks = append([]Block{t}, b.cut(n, len(list))...)
	return s
}

// current are the machines that exist now. Deleted ones stand behind them in
// the list.
func (b *builder) current() []frozen.Machine {
	return b.doc.MachineList[:b.doc.Machines.InScope]
}

func (b *builder) findings() []Section {
	d := b.doc
	all := d.FindingList
	n := b.take(len(all))
	s := Section{Key: "findings", Name: "Machines with findings", Wide: true}
	if len(all) == 0 {
		s.Name, s.Wide = "Findings", false
		s.Blocks = []Block{say(b.nothingOpen())}
	}
	by := map[int][]frozen.Finding{}
	var order []int
	chains := 0
	for _, f := range all[:n] {
		if by[f.Machine] == nil {
			order = append(order, f.Machine)
		}
		by[f.Machine] = append(by[f.Machine], f)
		if _, ok := d.Chains[f.ID]; ok && !b.chainless {
			chains++
		}
	}
	if len(all) > 0 {
		s.Note = count(len(order), "machine") + ", the most urgent first."
		switch {
		case chains == n:
			s.Note += " Under each finding stands how the verdict was reached."
		case chains > 0:
			s.Note += " Under the " + num(chains) + " most urgent " + is(chains, "finding", "findings") + " with a detection of " + is(chains, "its", "their") + " own stands how the verdict was reached."
		}
		s.Blocks = append(s.Blocks, b.cut(n, len(all))...)
	}
	for _, i := range order {
		m := d.MachineList[i]
		head := MachineHead{Name: b.machine(i), Text: b.aboutMachine(i)}
		s.Blocks = append(s.Blocks, head)
		if len(m.Lost) > 0 {
			s.Blocks = append(s.Blocks, Note{Items: []Line{{Spans: text(strong("Read less well than before. "), plain("Not read since "+b.day(m.Since)+": "), mono(facts(m.Lost, 6)))}}})
		}
		var open []Line
		for _, say := range []string{m.VersionGap, m.Containers} {
			if say != "" {
				open = append(open, Line{Spans: text(plain(vis(say, 600)))})
			}
		}
		if len(open) > 0 {
			s.Blocks = append(s.Blocks, Note{Items: open})
		}
		var rest []frozen.Finding
		for _, f := range by[i] {
			if c, ok := d.Chains[f.ID]; ok && !b.chainless {
				s.Blocks = append(s.Blocks, b.finding(f, c))
			} else {
				rest = append(rest, f)
			}
		}
		if len(rest) > 0 {
			s.Blocks = append(s.Blocks, b.findingTable(rest))
		}
	}
	out := []Section{s}
	if slices.Contains(d.Sections, "machines") && len(all) > 0 {
		if none, ok := b.withoutFindings(); ok {
			out = append(out, none)
		}
	}
	return out
}

// aboutMachine says in one line what a machine is and when it was checked.
func (b *builder) aboutMachine(i int) []Span {
	m := b.doc.MachineList[i]
	about := []string{}
	if m.OS != "" {
		about = append(about, shortOS(m.OS))
	}
	about = append(about, vis(m.Address, 200))
	own := "No owner"
	if m.Owner != "" {
		own = vis(m.Owner, 100)
	}
	return text(plain(strings.Join(about, ", ")+". "+own+". "), b.machineCheck(m))
}

func facts(names []string, most int) string {
	shown := make([]string, 0, most)
	for _, n := range names[:min(len(names), most)] {
		shown = append(shown, vis(strings.TrimPrefix(n, "kv."), 120))
	}
	out := strings.Join(shown, ", ")
	if n := len(names) - len(shown); n > 0 {
		out += " and " + num(n) + " more"
	}
	return out
}

func (b *builder) findingTable(list []frozen.Finding) *Table {
	t := &Table{Cols: []Col{{Head: "Finding", Share: 1}, {Head: "Verdict", Share: .5}, {Head: "Installed, fixed in", Share: .4}, {Head: "Priority", Fit: true}, {Head: "Open since", Fit: true}, {Head: "Due", Fit: true}}}
	for _, f := range list {
		old, fixed := versions(f.Installed, f.Fixed)
		both := cell(old...)
		both.Lines = append(both.Lines, Line{Spans: fixed})
		if f.Fixed == "" {
			both = cell(quiet("No fixed version"))
			if f.Installed != "" {
				both.Lines = append([]Line{{Spans: text(version(f.Installed))}}, both.Lines...)
			}
		}
		v := cell(verdict(f.Verdict))
		if f.State != core.FindingOpen {
			v = v.and(quiet(core.StatusLabel(f.State) + " until " + b.day(f.Until)))
		}
		name := cell(titled(f.Title, f.Detection)...)
		if f.KEV {
			name.Lines[0].Spans = append(name.Lines[0].Spans, plain(" "), Span{Text: "Known exploited", Mark: MarkFlag})
		}
		if f.NotRun != "" {
			name = name.and(attend("Not checked in the last scan: " + lowerFirst(vis(f.NotRun, 200))))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{name, v, both, words(level(f.Priority)), cell(Span{Text: b.day(f.OpenedAt), Style: Whole}), cell(b.due(f.DueAt, false)...)}})
	}
	return t
}

func (b *builder) finding(f frozen.Finding, c frozen.Chain) Finding {
	out := Finding{Title: vis(f.Title, 300)}
	add := func(spans ...Span) { out.Meta = append(out.Meta, spans) }
	add(Span{Text: vis(f.Detection, 60), Style: Mono | Whole})
	if f.KEV {
		add(Span{Text: "Known exploited", Mark: MarkFlag})
	}
	add(plain("Severity "), strong(severity(f, c)))
	add(plain("Priority "), strong(level(f.Priority)))
	since := "Open since " + b.day(f.OpenedAt)
	if f.Reopened == 0 {
		since = "First seen " + b.day(f.FirstSeen)
	}
	add(plain(since + ", " + count(frozen.Days(f.OpenedAt, b.doc.AsOf), "day") + " ago"))
	switch {
	case f.State != core.FindingOpen:
		add(attend(core.StatusLabel(f.State) + " until " + b.day(f.Until)))
	case f.DueAt.IsZero():
		add(plain("No due date"))
	default:
		add(append(text(plain("Due ")), b.due(f.DueAt, true)...)...)
	}
	switch {
	case len(c.Reviewer) > 0:
		names := make([]string, 0, 2)
		for _, n := range c.Reviewer[:min(len(c.Reviewer), 2)] {
			names = append(names, vis(n, 60))
		}
		add(plain("Reviewed by " + list(names)))
	case f.Reviewed:
		add(plain("Reviewed by a person"))
	case c.Automatic:
		add(attend(core.AutomaticDetection))
	default:
		add(plain("Detection not reviewed by a person"))
	}
	if f.NotRun != "" {
		add(attend("Not checked in the last scan: " + lowerFirst(vis(f.NotRun, 200))))
	}
	out.Links = b.links(f, c)
	return out
}

func severity(f frozen.Finding, c frozen.Chain) string {
	s := level(f.Severity)
	if c.CVSS > 0 {
		s += fmt.Sprintf(", %.1f", c.CVSS)
	}
	return s
}

// links writes a chain. An exposed finding has one unbroken red line. Where a
// value is missing, or where something stops the attack, the line changes.
func (b *builder) links(f frozen.Finding, c frozen.Chain) []Link {
	live := f.Verdict == model.VerdictExposed
	wire := WireInk
	if live {
		wire = WireLive
	}
	var out []Link
	for _, l := range c.Links {
		x := Link{Wire: wire}
		check := func(a, z string) { x.Check = text(strong(a+" "), plain(z)) }
		if c.Automatic {
			l = readable(l)
		}
		described := sentence(l.Text, 300)
		if described == "" {
			described = "The words of the detection are no longer in the content."
		}
		switch l.Kind {
		case frozen.LinkVersion:
			b.versionLink(&x, f, c, l, check)
		case frozen.LinkCondition:
			x.Name = "Condition"
			switch l.Outcome {
			case frozen.OutcomeNone:
				x.Node = NodeHolds
				check("None needed.", "The version decides alone.")
				x.Reads, x.Rests = one(quiet("Nothing else had to be read.")), one(plain("The detection names no setting that would prevent it."))
			case frozen.OutcomeHolds:
				check("Met.", cmp.Or(vis(l.Short, 200), described))
			case frozen.OutcomeStops:
				check("Not met.", cmp.Or(vis(l.Short, 200), described+" That is not so here."))
			case frozen.OutcomeUnknown:
				if c.Automatic && len(l.Missing) == 0 { // everything was read
					check("Not known.", described+" What was read looks shut, and that does not count, because no person has read this check.")
					break
				}
				check("Not known.", described+" A value that decides about it could not be read.")
			}
		case frozen.LinkMitigation:
			x.Name = "Mitigation"
			x.Node = NodeOpen
			switch l.Outcome {
			case frozen.OutcomeNone:
				check("None known.", "Only the update helps.")
				x.Reads, x.Rests = one(quiet("Nothing to read.")), one(plain("The detection names no setting that prevents it."))
				if wire == WireAfterGap {
					x.Node = NodeBlank
				}
			case frozen.OutcomeOpen:
				if l.Text != "" {
					described = "This would prevent it: " + described
				}
				check("Not in place.", cmp.Or(vis(l.Short, 200), described))
			case frozen.OutcomeStops:
				check("In place.", cmp.Or(vis(l.Short, 200), described))
			case frozen.OutcomeUnknown:
				check("Not known.", "A value could not be read. An unknown mitigation does not lower a verdict.")
			}
		}
		if l.Kind != frozen.LinkVersion && l.Outcome != frozen.OutcomeNone {
			for i, r := range l.Reads {
				if i == 6 {
					x.Reads = append(x.Reads, Line{Small: true, Spans: text(quiet("And " + count(len(l.Reads)-i, "more value")))})
					break
				}
				x.Reads = append(x.Reads, read(r))
			}
			for _, p := range l.Missing[:min(len(l.Missing), 6)] {
				x.Reads = append(x.Reads, Line{Spans: text(mono(factName(p)+" = "), attend("not read"))})
			}
			if len(x.Reads) == 0 {
				x.Reads = one(quiet("Nothing was read for it."))
			}
			x.Rests = quoted(l, c.Automatic)
		}
		switch {
		case l.Outcome == frozen.OutcomeUnknown && !live:
			x.Wire, x.Node, wire = WireGap, NodeGap, WireAfterGap
		case l.Outcome == frozen.OutcomeStops:
			x.Wire, x.Node, wire = WireStop, NodeStop, WireAfterStop
		}
		out = append(out, x)
	}
	end := Link{Wire: wire, Node: NodeVerdict, Name: "Verdict", Verdict: core.VerdictLabel(f.Verdict), VerdictMark: verdictMark(f.Verdict)}
	then := map[model.Verdict]string{
		model.VerdictExposed:                 "Every link holds.",
		model.VerdictAffectedExposureUnknown: "One link could not be read. Unknown is never treated as good.",
		model.VerdictAffectedNotExposed:      "The flaw is there and cannot be reached today. The update is still needed.",
		model.VerdictVersionUnknown:          "The package is installed. Whether it has the flaw is not known.",
		model.VerdictPotential:               "A banner is no proof. Access over SSH gives a firm answer.",
	}[f.Verdict]
	if c.Automatic && f.Verdict == model.VerdictAffectedExposureUnknown && !slices.ContainsFunc(c.Links, func(l frozen.Link) bool { return len(l.Missing) > 0 }) {
		then = "What was read looks shut. Only a check that a person has read may say so."
	}
	end.Then = append(end.Then, Line{Spans: text(plain(then))})
	weight := text(quiet("Severity "), strong(severity(f, c)), quiet(". Priority "), strong(level(f.Priority)), quiet("."))
	if f.Verdict == model.VerdictAffectedNotExposed {
		why := " The same as the severity. Nobody decided that it may be lower for this detection."
		if f.Priority.Rank() < f.Severity.Rank() {
			why = " One step below the severity, because the machine is not exposed."
		}
		weight = append(weight, quiet(why))
	}
	end.Then = append(end.Then, Line{Spans: weight})
	return append(out, end)
}

// unreadable stands for words of a check that no person has read, when they are no plain sentence.
const unreadable = "Its words have a command, an address or a claim in them, and stand on the page of the check."

// readable is a link of such a check with its sentences alone (model.PlainWords).
func readable(l frozen.Link) frozen.Link {
	plain := func(s string) string {
		if s != "" && model.PlainWords(s) == "" {
			return unreadable
		}
		return s
	}
	l.Text, l.Short, l.Quotes = plain(l.Text), plain(l.Short), slices.Clone(l.Quotes)
	for i := range l.Quotes {
		l.Quotes[i].Quote = plain(l.Quotes[i].Quote)
	}
	return l
}

// namesFixed says who names the first fixed version. What an automatic check gives as its source
// it has filled in itself: only the check says it.
func namesFixed(f frozen.Finding, c frozen.Chain, behind string) []Line {
	if !c.Automatic {
		return one(plain(feedName(c.Source)+" names "), version(f.Fixed), plain(" as the first fixed version of "+vis(f.Fix.Package, 80)+behind))
	}
	out := one(plain("The check names "), version(f.Fixed), plain(" as the first fixed version of "+vis(f.Fix.Package, 80)+", and gives "+inside(feedName(c.Source))+" as its source."))
	return append(out, denied(c)...)
}

// inside is the name of a feed in the middle of a sentence.
func inside(name string) string {
	if rest, ok := strings.CutPrefix(name, "The "); ok {
		return "the " + rest
	}
	return name
}

// denied is the word of the maker beside that of an automatic check.
func denied(c frozen.Chain) []Line {
	if c.Denied == "" {
		return nil
	}
	return one(attend(vis(c.Denied, 300) + ". Only this check says otherwise."))
}

func one(spans ...Span) []Line { return []Line{{Spans: spans}} }

func factName(path string) string { return vis(strings.TrimPrefix(path, "kv."), 200) }

func read(r frozen.Read) Line {
	value := Span{Text: vis(r.Value, 200), Style: Mono | Strong | Loose}
	if value.Text == "" {
		value = strong("empty")
	}
	return Line{Spans: text(Span{Text: factName(r.Path) + " = ", Style: Mono | Quiet | Loose}, value)}
}

// quoted is the sentence of the vendor that a link rests on, with its source. That of a
// detection which no person has read is only text.
func quoted(l frozen.Link, automatic bool) []Line {
	var out []Line
	for _, q := range l.Quotes[:min(len(l.Quotes), 1)] {
		out = append(out, Line{Spans: text(plain("\u201c" + vis(q.Quote, 500) + "\u201d"))})
		if automatic {
			out = append(out, Line{Small: true, Spans: text(attend(core.AutomaticDetection+" "), Span{Text: vis(q.URL, 200), Style: Quiet | Loose})})
			continue
		}
		out = append(out, source(q.URL))
	}
	if l.Worded {
		out = append(out, Line{Small: true, Spans: text(quiet("The author of the detection worded this, not the vendor."))})
	}
	if len(out) == 0 {
		out = one(plain("The detection names no source for it."))
	}
	return out
}

func source(url string) Line {
	link, ok := core.SafeLink(url)
	if !ok {
		return Line{Small: true, Spans: text(Span{Text: vis(url, 200), Style: Quiet | Loose})}
	}
	host, _, _ := strings.Cut(strings.TrimPrefix(link, "https://"), "/")
	return Line{Small: true, Spans: text(Span{Text: host, Link: link, Style: Loose})}
}

// feedName is the feed of a version row in words.
func feedName(name string) string {
	for _, x := range [][2]string{{"debian", "The Debian security tracker"}, {"ubuntu", "The Ubuntu security data"}, {"redhat", "Red Hat security data"}, {"rhel", "Red Hat security data"}, {"alpine", "The Alpine security database"},
		{"rocky", "Rocky Linux security data"}, {"alma", "AlmaLinux security data"}, {"amazon", "Amazon Linux security data"}, {"suse", "SUSE security data"}, {"oracle", "Oracle Linux security data"}} {
		if strings.Contains(strings.ToLower(name), x[0]) {
			return x[1]
		}
	}
	if name == "" {
		return "The version data"
	}
	return vis(name, 80)
}

func (b *builder) versionLink(x *Link, f frozen.Finding, c frozen.Chain, l frozen.Link, check func(a, z string)) {
	x.Name = "Version"
	pkg := vis(f.Package, 100)
	switch {
	case f.Verdict == model.VerdictVersionUnknown:
		words := core.WordsOfUnknown(f.Fix)
		check(words.State, words.Text)
		for _, r := range l.Reads[:min(len(l.Reads), 6)] {
			x.Reads = append(x.Reads, read(r))
		}
		if len(x.Reads) == 0 {
			x.Reads = one(plain("Installed "), version(f.Installed))
		}
		system := "this system"
		if c.Platform != "" {
			system = shortOS(c.Platform)
		}
		why := "The detection has no version data for " + system + ", so nobody can say from it whether the installed version has the fix."
		if l.Text != "" {
			why = vis(l.Text, 500)
		}
		x.Rests = one(plain(why))
	case f.Verdict == model.VerdictPotential:
		check("Older than the fix, by banner.", "The server names this version itself.")
		old, fixed := versions(f.Installed, f.Fixed)
		x.Reads = []Line{{Spans: append(text(quiet("Announced ")), old...)}}
		if f.Fixed != "" {
			x.Reads = append(x.Reads, Line{Spans: append(text(quiet("Fixed in ")), fixed...)})
		}
		x.Rests = one(plain("Distributions fix old versions without changing the number in the banner. A banner raises a question and never answers it."))
	case f.Fixed == "":
		check("No fixed version.", "The installed package has the flaw, and the vendor has no fix for this release.")
		x.Reads = []Line{{Spans: text(quiet("Installed "), version(f.Installed))}, {Small: true, Spans: text(quiet("Package " + pkg))}}
		x.Rests = one(plain(feedName(c.Source) + " names no fixed version of " + vis(f.Fix.Package, 80) + " for " + platform(f.Fix) + "."))
		if c.Automatic {
			check("No fixed version.", "The check calls the installed package affected, and names no repair.")
			x.Rests = append(one(plain("The check names no fixed version of "+vis(f.Fix.Package, 80)+", and gives "+inside(feedName(c.Source))+" as its source.")), denied(c)...)
		}
	case f.Fix.Kind == core.FixSubscription:
		paid := core.WordsOfPaid(f.Fix)
		check(paid.State, paid.Where)
		old, fixed := versions(f.Installed, f.Fixed)
		x.Reads = []Line{{Spans: append(text(quiet("Installed ")), old...)}, {Spans: append(text(quiet("Fixed for subscribers in ")), fixed...)}, {Small: true, Spans: text(quiet("Package " + pkg))}}
		x.Rests = namesFixed(f, c, ", for subscribers. "+paid.Number)
	default:
		check("Older than the fix.", "The installed package has the flaw.")
		if c.Automatic {
			check("Older than the fix that the check names.", "Only the check says that the installed package has the flaw.")
		}
		old, fixed := versions(f.Installed, f.Fixed)
		x.Reads = []Line{{Spans: append(text(quiet("Installed ")), old...)}, {Spans: append(text(quiet("Fixed in ")), fixed...)}, {Small: true, Spans: text(quiet("Package " + pkg))}}
		where := ""
		if p := platform(f.Fix); p != "" {
			where = " for " + p
		}
		x.Rests = namesFixed(f, c, where+".")
	}
	if c.Link != "" {
		x.Rests = append(x.Rests, source(c.Link))
	}
}

func (b *builder) withoutFindings() (Section, bool) {
	s := Section{Key: "none", Name: "Machines without findings", Wide: true}
	with := map[int]bool{}
	for _, f := range b.doc.FindingList {
		with[f.Machine] = true
	}
	var list []int
	for i := range b.current() {
		if !with[i] {
			list = append(list, i)
		}
	}
	if len(list) == 0 {
		return s, false
	}
	n := b.take(len(list))
	t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Owner", Share: .4}, {Head: "Result", Share: 1.4}}}
	for _, i := range list[:n] {
		m := b.doc.MachineList[i]
		result := cell(b.machineCheck(m))
		if m.State == frozen.Checked {
			result = cell(plain("Nothing open in what was checked. "), quiet(b.machineCheck(m).Text))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machineOS(i)...), cell(owner(m.Owner)), result}})
	}
	s.Blocks = append([]Block{t}, b.cut(n, len(list))...)
	return s, true
}

func (b *builder) definitions() Section {
	f := Facts{One: true}
	add := func(name, what string) { f.Items = append(f.Items, Fact{name, text(plain(what))}) }
	add("Exposed", "The flaw is there, the affected part is in use, and nothing that was read prevents the attack")
	if b.doc.Findings.ByVersion > 0 {
		add("Exposed by version", "The installed version has the flaw. Nobody looked at settings, so the affected part may not be in use")
	}
	add("Exposure unknown", "The flaw is there. A value that decides about exposure could not be read")
	add("Not exposed", "The flaw is there. A setting that was read prevents the attack")
	add("Version unknown", "The package is there. The vendor data does not cover the release")
	add("Potential", "Only the banner of a web server was seen. It raises a question and does not answer it")
	add("Severity", "The weight that the vendor gives the flaw")
	add("Priority", "The severity, or one step less when the machine is not exposed and a person decided that for the detection")
	add("Known exploited", "Attackers are known to use the flaw somewhere. That says nothing about this machine")
	return Section{Blocks: []Block{f}}
}

func (b *builder) notEvaluated() Section {
	d := b.doc
	s := Section{}
	t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Ran", Right: true, Fit: true}, {Head: "Failed", Right: true, Fit: true}, {Head: "Cannot run here", Right: true, Fit: true}}}
	all := 0
	for i, m := range b.current() {
		if m.State == frozen.Checked && m.Checks != nil && m.Checks.Failed+m.Checks.NotRun > 0 {
			all++
			if len(t.Rows) < 20 {
				t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machineOS(i)...), number(m.Checks.Evaluated), number(m.Checks.Failed), number(m.Checks.NotRun)}})
			}
		}
	}
	if d.Machines.Checked == 0 {
		s.Blocks = []Block{say("No machine was checked, so no detection ran.")}
		return s
	}
	if all == 0 {
		s.Blocks = []Block{say("None. Every detection of the content ran on every machine that was checked.")}
	} else {
		s.Note = "A web address can be asked for its banner only. Most detections need a look at the machine."
		s.Blocks = []Block{t}
		if all > len(t.Rows) {
			s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + count(all-len(t.Rows), "more machine") + ". The report Coverage lists all."))})
		}
	}
	if d.Content.Skipped > 0 {
		s.Blocks = append(s.Blocks, say(count(d.Content.Skipped, "detection")+" of the content "+is(d.Content.Skipped, "was", "were")+" skipped on every machine, because this version cannot read "+is(d.Content.Skipped, "it", "them")+"."))
	}
	return s
}
