package page

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
)

// install says what to do about an update.
func install(u frozen.Update) []Span {
	out := text(plain("Install " + vis(u.Fix.Package, 80) + " "))
	switch {
	case u.Version != "":
		return append(out, version(u.Version))
	case len(u.Versions) > 0:
		shown := u.Versions[:min(len(u.Versions), 3)]
		for i, v := range shown {
			if i > 0 {
				out = append(out, plain(" and "))
			}
			out = append(out, version(v))
		}
		if n := len(u.Versions) - len(shown); n > 0 {
			out = append(out, plain(" and "+count(n, "other version")))
		}
	}
	return out
}

func (b *builder) firstActions() Section {
	d := b.doc
	s := Section{Wide: true}
	if len(d.Updates) == 0 {
		s.Wide = false
		s.Blocks = []Block{say("There is no update to install for what this report found.")}
		return s
	}
	machines := map[int]bool{}
	closes := 0
	t := &Table{Cols: []Col{{Head: "What to do", Share: 1}, {Head: "System", Fit: true}, {Head: "Exploited", Fit: true}, {Head: "Machines", Right: true, Fit: true}, {Head: "Exposed", Right: true, Fit: true},
		{Head: "Closes", Right: true, Fit: true}, {Head: "Owner", Share: .35}, {Head: "Earliest due", Fit: true}}}
	for _, u := range d.Updates[:min(len(d.Updates), 5)] {
		kev := Cell{}
		if u.KEV {
			kev = cell(Span{Text: "Known", Mark: MarkFlag})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(install(u)...), words(platform(u.Fix)), kev, number(len(u.Machines)), number(u.Exposed), number(u.All), cell(owners(u.Owners)), cell(b.due(u.DueAt, false)...)}})
		closes += u.All
		for _, m := range u.Machines {
			machines[m.Machine] = true
		}
	}
	n := len(t.Rows)
	s.Note = fmt.Sprintf("%s %s on %s. %s %s of %s.", fewWords(n), is(n, "update", "updates"), count(len(machines), "machine"), is(n, "It closes", "They close"), num(closes), count(d.Findings.Open, "open finding"))
	s.Blocks = []Block{t}
	return s
}

// ceiling is a round number for the top of a scale that is at least n, with the
// number of steps that divide it evenly.
func ceiling(n int) (top int, ticks []int) {
	if n <= 0 {
		return 4, []int{0, 2, 4}
	}
	for unit := 1; ; unit *= 10 {
		for _, f := range []int{2, 4, 6, 8, 10} {
			if f*unit >= n && f*unit%2 == 0 {
				return f * unit, []int{0, f * unit / 2, f * unit}
			}
		}
	}
}

func scale(ticks []int, top int) []Tick {
	out := make([]Tick, len(ticks))
	for i, t := range ticks {
		out[i] = Tick{float64(t) / float64(top), num(t)}
	}
	return out
}

func (b *builder) trend() Section {
	days := b.doc.Trend
	exposedOnly := len(b.doc.Scope.Verdicts) == 0 || slices.Contains(b.doc.Scope.Verdicts, "exposed")
	value := func(d frozen.Day) int {
		if exposedOnly {
			return d.Exposed
		}
		return d.Open
	}
	what, word := "Open exposed findings per day", "exposed"
	s := Section{Note: "The line counts findings that are exposed on their machine."}
	if !exposedOnly {
		what, word = "Open findings per day", "open"
		s.Note = "The line counts the open findings that the filters of this report let through."
	}
	// A day on which no machine had been checked has no number, and a line at 0
	// would say that somebody looked.
	first := slices.IndexFunc(days, func(d frozen.Day) bool { return d.Machines > d.NotChecked })
	added := slices.IndexFunc(days, func(d frozen.Day) bool { return d.Machines > 0 })
	if first < 0 && added >= 0 {
		s.Note = ""
		s.Blocks = []Block{say("None of these machines was checked in the period, so nobody knows. There is no line to show.")}
		return s
	}
	if first < 0 || len(days)-first < 2 {
		s.Blocks = []Block{say("There is no history yet that a line could show. It begins with the second day after the first scan.")}
		return s
	}
	days = days[first:]
	n := len(days)
	x := func(i int) float64 { return (float64(i) + .5) / float64(n) }
	most, low, lost := 0, math.MaxInt, 0
	for _, d := range days {
		most, low, lost = max(most, value(d)), min(low, value(d)), max(lost, d.NotChecked)
	}
	top, ticks := ceiling(most)
	line := Curve{Fill: FillExposed}
	if !exposedOnly {
		line.Fill = FillInk
	}
	for i, d := range days {
		line.Points = append(line.Points, [2]float64{x(i), float64(value(d)) / float64(top)})
	}
	end := days[n-1]
	at := float64(value(end)) / float64(top)
	upper := Plot{Caption: what, Y: scale(ticks, top), Lines: []Curve{line}, Dots: []Dot{{X: x(n - 1), Y: at, Fill: line.Fill}}, Limit: -1, Ends: []End{{at, num(value(end)), word}}}
	for i, d := range days {
		if d.Content > 0 && len(upper.Events) < 3 && (len(upper.Events) == 0 || x(i)-upper.Events[len(upper.Events)-1].At > .3) {
			upper.Events = append(upper.Events, Event{x(i), "Content " + num64(d.Content), highNear(line.Points, x(i))})
		}
	}
	if len(upper.Events) > 0 {
		s.Note += " New content can find more without a change on any machine."
	}
	lostTop, lostTicks := ceiling(lost)
	lower := Plot{Caption: "Machines not checked that day", Sub: "when this rises, the line above can fall for the wrong reason", Low: true, Y: scale([]int{0, lostTicks[2]}, lostTop), Limit: -1,
		Ends: []End{{float64(end.NotChecked) / float64(lostTop), num(end.NotChecked), "of " + num(end.Machines)}}}
	for i, d := range days {
		if d.NotChecked > 0 {
			lower.Columns = append(lower.Columns, Column{Left: x(i) - .36/float64(n), Right: x(i) + .36/float64(n), To: float64(d.NotChecked) / float64(lostTop), Fill: FillAttend})
		}
	}
	upper.Data = &Data{Series: []Series{{Name: what, Fill: line.Fill}}}
	lower.Data = &Data{Series: []Series{{Name: "Machines not checked", Fill: FillAttend}}}
	for _, d := range days {
		upper.Data.add(b.day(b.dayTime(d.Day)), value(d))
		lower.Data.add(b.day(b.dayTime(d.Day)), d.NotChecked)
	}
	c := &Chart{Plots: []Plot{upper, lower}}
	c.Label = fmt.Sprintf("%s. %s on the first day, %s on the last, between %s and %s. Machines not checked: %s of %s on the last day.", what, num(value(days[0])), num(value(end)), num(low), num(most), num(end.NotChecked), num(end.Machines))
	marks := []int{0, (n - 1) / 3, 2 * (n - 1) / 3, n - 1}
	if n < 8 {
		marks = []int{0, n - 1}
	}
	for _, i := range marks {
		c.X = append(c.X, Tick{x(i), b.day(b.dayTime(days[i].Day))})
	}
	s.Blocks = []Block{c}
	if first > 0 {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("The line begins on " + b.longDay(b.dayTime(days[0].Day)) + ", when the first of these machines was " + is(btoi(added == first), "added", "checked") + "."))})
	}
	return s
}

// stepName says in words what a step of the flow is.
func stepName(kind string) string {
	switch kind {
	case frozen.StepNew:
		return "New on a machine"
	case frozen.StepFirstScan:
		return "On machines scanned for the first time"
	case frozen.StepContent:
		return "Found by a new detection"
	case frozen.StepReadable:
		return "Seen because more could be read"
	case frozen.StepReopened:
		return "Came back"
	case frozen.StepAcceptEnded:
		return "Exception ended"
	case frozen.StepVerdict:
		return "Verdict or priority changed"
	case frozen.StepClosed:
		return "Closed, a scan read the fixed version"
	case frozen.StepGone:
		return "Closed for another reason"
	case frozen.StepAccepted:
		return "Risk accepted"
	case frozen.StepFalseAlarm:
		return "Called a false alarm"
	case frozen.StepRetired:
		return "Detection retired, not a fix"
	case frozen.StepRemoved:
		return "Machine deleted, not a fix"
	}
	return "Cannot be compared"
}

// noSum stands where a sum would be of zeros that nobody counted.
const noSum = "No machine was checked, so there is nothing to add up."

func (b *builder) nothingToAdd() bool {
	f := b.doc.Flow
	return b.nobodyLooked() && f.Start.All+f.End.All == 0
}

func (b *builder) flowTable() []Block {
	f := b.doc.Flow
	if f == nil {
		return []Block{say("There is no history of the period.")}
	}
	if b.nothingToAdd() {
		return []Block{say(noSum)}
	}
	exposedOnly := len(b.doc.Scope.Verdicts) == 0 || slices.Contains(b.doc.Scope.Verdicts, "exposed")
	pick := func(p frozen.Pair) int {
		if exposedOnly {
			return p.Exposed
		}
		return p.All
	}
	word := "Exposed on "
	if !exposedOnly {
		word = "Open on "
	}
	t := &Table{Narrow: true, Cols: []Col{{Head: "What happened", Share: 1, Silent: true}, {Head: "Findings", Right: true, Fit: true, Silent: true}}}
	sum := func(name string, n int) {
		t.Rows = append(t.Rows, Row{Kind: Sum, Cells: []Cell{words(name), words(num(n))}})
	}
	// Both are the numbers at the end of a day, as on the start pages.
	sum(word+b.local(b.doc.Period.From.AddDate(0, 0, -1)).Format("2 January"), pick(f.Start))
	for _, s := range f.Steps {
		if n := pick(s.Pair); n != 0 || slices.Contains([]string{frozen.StepNew, frozen.StepContent, frozen.StepReopened, frozen.StepClosed}, s.Kind) {
			c := cell(plain(signed(n)))
			if n == 0 {
				c = cell(quiet("0"))
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{words(stepName(s.Kind)), c}})
		}
	}
	sum(word+b.local(b.lastDay()).Format("2 January"), pick(f.End))
	return []Block{t}
}

func (b *builder) periodFlow() Section {
	return Section{Note: "Every line of the sum has its cause.", Blocks: b.flowTable()}
}

// share draws one whole in two parts, met and not met.
func share(met, all int, yes, no string) []Block {
	bar := Bar{Now: -1}
	at := float64(met) / float64(max(all, 1))
	if met > 0 {
		bar.Parts = append(bar.Parts, Part{0, at, FillDone})
	}
	if met < all {
		bar.Parts = append(bar.Parts, Part{at, 1, FillAttend})
	}
	return []Block{bar, Key{Items: []KeyItem{{FillDone, num(met) + " " + yes}, {FillAttend, num(all-met) + " " + no}}}}
}

func (b *builder) inTime() []Block {
	t := b.doc.Targets
	if t == nil {
		return nil
	}
	if t.Cases == 0 {
		why := "No due date lay in the period."
		if len(t.Policies) == 0 {
			why = "No due dates are set. An admin can set them under Settings, Due dates."
		}
		return []Block{say(why)}
	}
	out := []Block{say(num(t.Met) + " of the " + count(t.Cases, "due date") + " that lay in the period " + is(t.Met, "was", "were") + " met.")}
	out = append(out, share(t.Met, t.Cases, "closed in time", "late or still open")...)
	if rule := b.ruleSentence(); rule != "" {
		out = append(out, Para{Look: Small, Spans: text(quiet(rule))})
	}
	return out
}

func (b *builder) ruleSentence() string {
	t := b.doc.Targets
	if len(t.Policies) == 0 {
		return ""
	}
	p := t.Policies[0]
	if p.Off {
		return "The due dates were switched off on " + b.longDay(p.From) + "."
	}
	var parts []string
	for i, r := range p.Rules {
		if i == 5 {
			parts = append(parts, count(len(p.Rules)-i, "more rule"))
			break
		}
		if i == 0 {
			parts = append(parts, count(r.Days, "day")+" for "+lowerFirst(vis(r.Name, 60)))
			continue
		}
		parts = append(parts, num(r.Days)+" for "+lowerFirst(vis(r.Name, 60)))
	}
	return "The rule: " + list(parts) + ". Set on " + b.longDay(p.From) + ". The clock starts when a scan first sees the finding."
}

func (b *builder) targetsShort() Section { return Section{Blocks: b.inTime()} }

func (b *builder) flowAndTargets() Section {
	return Section{Key: "period_flow", Name: "In the period", Note: "Every line of the sum has its cause.", Blocks: []Block{Columns{
		Left:  append([]Block{Heading{"What changed"}}, b.flowTable()...),
		Right: append([]Block{Heading{"In time"}}, b.inTime()...),
	}}}
}

// mostGroups keeps the summary at two pages.
const mostGroups = 8

func (b *builder) byGroup() Section {
	g := b.doc.Groups
	s := Section{Note: "By name. An owner with more machines has more findings."}
	if g != nil && g.By == "tag" {
		s.Name = "By tag"
		s.Note = "By name. A machine with two tags is in both lines."
	}
	if g == nil || len(g.Rows) == 0 || len(g.Rows) == 1 && g.Rows[0].Name == "" {
		s.Blocks = []Block{say("No machine has an owner or a tag, so there is nothing to compare.")}
		if g == nil || len(g.Rows) == 0 {
			s.Blocks = []Block{say("There is no machine to group.")}
		}
		return s
	}
	rows, rest := g.Rows, []frozen.Group(nil)
	if len(rows) > mostGroups {
		// The ones that need work stay, in their order.
		keep := slices.Clone(rows)
		slices.SortStableFunc(keep, func(a, b frozen.Group) int {
			return (b.ExposedFindings + b.Late + b.NotChecked) - (a.ExposedFindings + a.Late + a.NotChecked)
		})
		names := map[string]bool{}
		for _, r := range keep[:mostGroups-1] {
			names[r.Name] = true
		}
		var shown []frozen.Group
		for _, r := range rows {
			if names[r.Name] {
				shown = append(shown, r)
			} else {
				rest = append(rest, r)
			}
		}
		rows = shown
	}
	most := 1
	off := false
	for _, r := range append(slices.Clone(rows), rest...) {
		most, off = max(most, r.Machines), off || r.Off > 0
	}
	head := "Owner"
	if g.By == "tag" {
		head = "Tag"
	}
	t := &Table{Cols: []Col{{Head: head, Share: .36}, {Head: "Machines", Share: 1}, {Head: "All", Right: true, Fit: true}, {Head: "Exposed", Right: true, Fit: true}, {Head: "Late findings", Right: true, Fit: true}, {Head: "Not checked", Right: true, Fit: true}}}
	t.Data = &Data{Unit: "Machines", Series: []Series{{Name: "Exposed", Fill: FillExposed}, {Name: "Old version, not proven", Fill: FillVersion}, {Name: "Other open findings", Fill: FillOther}, {Name: "Nothing open in what was checked", Fill: FillNothing}, {Name: "Not checked", Fill: FillAttend}, {Name: "Switched off", Fill: FillHollow}}}
	line := func(name Cell, r frozen.Group, whole int) {
		at := 0.0
		bar := &Bar{Now: -1}
		for _, p := range []struct {
			n    int
			fill Fill
		}{{r.Exposed, FillExposed}, {r.ByVersion, FillVersion}, {r.Open, FillOther}, {r.Nothing, FillNothing}, {r.NotChecked, FillAttend}, {r.Off, FillHollow}} {
			if p.n > 0 {
				w := float64(p.n) / float64(whole)
				bar.Parts = append(bar.Parts, Part{at, at + w, p.fill})
				at += w
			}
		}
		t.Data.add(PlainText(name.Lines[0].Spans), r.Exposed, r.ByVersion, r.Open, r.Nothing, r.NotChecked, r.Off)
		t.Rows = append(t.Rows, Row{Cells: []Cell{name, {Bar: bar}, number(r.Machines), number(r.Exposed), number(r.Late), number(r.NotChecked)}})
	}
	for _, r := range rows {
		name := cell(plain(vis(r.Name, 100)))
		if r.Name == "" {
			name = cell(quiet("No " + strings.ToLower(head)))
		}
		line(name, r, most)
	}
	if len(rest) > 0 {
		var all frozen.Group
		for _, r := range rest {
			all.Machines, all.Exposed, all.ByVersion, all.Open, all.Nothing, all.NotChecked, all.Off, all.Late = all.Machines+r.Machines, all.Exposed+r.Exposed, all.ByVersion+r.ByVersion, all.Open+r.Open, all.Nothing+r.Nothing, all.NotChecked+r.NotChecked, all.Off+r.Off, all.Late+r.Late
		}
		line(cell(quiet(count(len(rest), "other"))), all, max(most, all.Machines))
		s.Note += " Those that need the most work have a line, the others are together."
	}
	key := Key{Items: []KeyItem{{FillExposed, "Exposed"}, {FillVersion, "Old version, not proven"}, {FillOther, "Other open findings"}, {FillNothing, "Nothing open in what was checked"}, {FillAttend, "Not checked"}}}
	if off {
		key.Items = append(key.Items, KeyItem{FillHollow, "Switched off"})
	}
	if g.By == "owner" {
		// The answer counts every machine with an exposed finding, and the lines
		// add up to less.
		in := 0
		for _, r := range g.Rows {
			in += r.Exposed
		}
		if n := b.doc.Findings.ExposedOn - in; n > 0 {
			s.Note += " " + count(n, "machine") + " with an exposed finding of an earlier scan " + is(n, "is", "are") + " under Not checked."
		}
	}
	s.Blocks = []Block{key, t}
	return s
}

func (b *builder) notChecked() Section {
	d := b.doc
	n := d.Machines.NotChecked()
	s := Section{Note: "They keep their findings. Nothing was closed."}
	if n == 0 {
		s.Note = ""
		s.Blocks = []Block{say(b.allChecked())}
		return s
	}
	if n <= 10 {
		t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Why", Share: 1.4}, {Head: "Last good scan", Right: true, Fit: true}}}
		for _, r := range d.NotChecked {
			for _, i := range r.Machines {
				last := cell(plain("Never"))
				if at := d.MachineList[i].LastGood; !at.IsZero() {
					last = cell(Span{Text: b.day(at), Style: Whole})
				}
				t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machineOS(i)...), words(r.Reason), last}})
			}
		}
		s.Blocks = []Block{t}
		return s
	}
	s.Note += " All names are in the report Coverage."
	t := &Table{Cols: []Col{{Head: "Why", Share: 1.2}, {Head: "Machines", Right: true, Fit: true}, {Head: "For example", Share: 1}, {Head: "Oldest good scan", Right: true, Fit: true}}}
	shown := 2
	if len(d.NotChecked) > 3 { // each row on one line, or the summary needs a third page
		shown = 1
	}
	for i, r := range d.NotChecked {
		if i == 5 {
			break
		}
		var names []Span
		for k, m := range r.Machines[:min(len(r.Machines), shown)] {
			if k > 0 {
				names = append(names, plain(", "))
			}
			names = append(names, Span{Text: shortName(d.MachineList[m].Name), Style: Strong | Loose})
		}
		if more := len(r.Machines) - shown; more > 0 {
			names = append(names, plain(" and "+num(more)+" more"))
		}
		last := "Never"
		if !r.Oldest.IsZero() {
			last = b.day(r.Oldest)
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{words(r.Reason), number(len(r.Machines)), cell(names...), cell(Span{Text: last, Style: Whole})}})
	}
	s.Blocks = []Block{t}
	if rest := d.NotChecked[len(t.Rows):]; len(rest) > 0 {
		more := 0
		for _, r := range rest {
			more += len(r.Machines)
		}
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + count(more, "machine") + " for " + count(len(rest), "other reason") + "."))})
	}
	return s
}

func shortName(name string) string {
	head, _, _ := strings.Cut(vis(name, 100), ".")
	if digits(head) {
		return vis(name, 100)
	}
	return head
}

// allChecked is what a list of missing machines says when there are none.
func (b *builder) allChecked() string {
	m := b.doc.Machines
	switch {
	case m.InScope == 0:
		return "There is no machine in the scope of this report."
	case m.Enabled() == 0:
		return "Every machine of the scope is switched off, so none was checked."
	case m.Enabled() == 1:
		return "The machine was checked. Its last scan worked."
	}
	return "All " + num(m.Enabled()) + " machines were checked. The last scan of each one worked."
}

// machineCheck says when a machine was checked.
func (b *builder) machineCheck(m frozen.Machine) Span {
	switch {
	case m.State == frozen.Checked:
		return plain("Checked " + b.local(m.LastGood).Format("2 Jan, 15:04"))
	case m.LastGood.IsZero() && m.State != frozen.Off:
		return attend("Never checked. " + m.Reason)
	case m.State == frozen.Off:
		return attend("Switched off. " + is(btoi(m.LastGood.IsZero()), "Never checked", "Last checked "+b.day(m.LastGood)))
	}
	return attend("Not checked since " + b.day(m.LastGood) + ". " + m.Reason)
}

func btoi(x bool) int {
	if x {
		return 1
	}
	return 0
}

var _ = core.SectionAbout

// highNear says whether a curve runs through the upper part of a plot around a
// place, where the name of an event would stand on it.
func highNear(points [][2]float64, at float64) bool {
	for _, p := range points {
		if p[0] > at-.25 && p[0] < at+.25 && p[1] > .7 {
			return true
		}
	}
	return false
}
