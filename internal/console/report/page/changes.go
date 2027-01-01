package page

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/lists"
	"provaset/internal/console/report/metrics"
	"provaset/internal/model"
)

func (b *builder) changesAnswer() []Block {
	d := b.doc
	f := d.Flow
	if d.Machines.InScope == 0 && f.Start.All+f.End.All == 0 {
		return answer("No machine is in the scope of this report.", "So nothing can be compared.")
	}
	if b.nobodyLooked() && f.Start.All+f.End.All == 0 {
		return answer("No machine was checked, so nothing can be compared.", "Nobody knows what is exposed on "+count(d.Machines.Enabled(), "machine")+", now or at the start.")
	}
	diff := f.End.Exposed - f.Start.Exposed
	now := count(f.End.Exposed, "finding") + " " + is(f.End.Exposed, "is", "are") + " exposed"
	if b.ended() {
		now = count(f.End.Exposed, "finding") + " " + is(f.End.Exposed, "was", "were") + " exposed at the end"
	}
	then := "at the start"
	switch {
	case diff > 0:
		now += ", " + num(diff) + " more than " + then + "."
	case diff < 0:
		now += ", " + num(-diff) + " fewer than " + then + "."
	default:
		now += ", as many as " + then + "."
	}
	n := func(kinds ...string) (sum int) {
		for _, k := range kinds {
			sum += f.Get(k).Findings
		}
		return sum
	}
	var parts []string
	add := func(k int, one, many string) {
		if k > 0 {
			parts = append(parts, num(k)+" "+is(k, one, many))
		}
	}
	add(n(frozen.StepNew, frozen.StepFirstScan, frozen.StepReadable), "is new on its machine", "are new on their machine")
	add(n(frozen.StepContent), "was found by a new detection", "were found by a new detection")
	add(n(frozen.StepReopened), "came back", "came back")
	add(n(frozen.StepClosed, frozen.StepGone), "was closed", "were closed")
	add(n(frozen.StepVerdict), "has another verdict or priority", "have another verdict or priority")
	if x := f.Get(frozen.StepVerdict).Exposed; x > 0 && len(parts) > 0 {
		parts[len(parts)-1] += ", which made " + num(x) + " more exposed"
	}
	add(n(frozen.StepAcceptEnded), "is no longer accepted", "are no longer accepted")
	add(n(frozen.StepRetired, frozen.StepRemoved), "left the list without a fix", "left the list without a fix")
	add(n(frozen.StepAccepted, frozen.StepFalseAlarm), "was accepted or called a false alarm", "were accepted or called a false alarm")
	lead := "Nothing changed."
	if len(parts) > 0 {
		lead = "Counting every verdict, " + list(parts) + "."
	}
	return answer(now, lead, b.summedTail(), b.notCheckedTail())
}

// ended reports whether the period lies in the past.
func (b *builder) ended() bool { return b.doc.AsOf.Sub(b.doc.Period.To) > 24*time.Hour }

func (b *builder) comparability() Section {
	c := b.doc.Compare
	s := Section{}
	if c.Same() {
		s.Note = "Yes."
		s.Blocks = []Block{say(fmt.Sprintf("The same %s were checked at both ends, with the same content and in the same mode.", count(c.CheckedAfter, "machine")))}
		if c.CheckedAfter == 0 {
			s.Note = "No."
			s.Blocks = []Block{Note{Items: one(strong("No machine was checked at either end."), plain(" So nothing below says that something was fixed."))}}
		}
		return s
	}
	var items []Line
	add := func(bold, rest string) {
		items = append(items, Line{Spans: text(strong(bold), plain(rest))})
	}
	who := func(list []int, one, many string) string {
		if len(list) == 1 {
			return shortName(b.doc.MachineList[list[0]].Name) + " " + one
		}
		return num(len(list)) + " machines " + many
	}
	if x := c.LostSince; len(x) > 0 {
		add(who(x, "was checked at the start and not at the end.", "were checked at the start and not at the end."), " What "+is(len(x), "it", "they")+" had is listed under Cannot be compared and counts as open.")
	}
	if x := c.NotThen; len(x) > 0 {
		add(who(x, "was checked at the end and not at the start.", "were checked at the end and not at the start."), " What is new there can be older than the period.")
	}
	if x := c.ReadLess; len(x) > 0 {
		add(who(x, "is read less well than before.", "are read less well than before."), " A verdict can change for that reason alone.")
	}
	if x := c.Added; len(x) > 0 {
		add(who(x, "was added in the period.", "were added in the period."), " "+is(len(x), "Its", "Their")+" findings have a line of their own.")
	}
	if x := c.Removed; len(x) > 0 {
		add(who(x, "was deleted or switched off in the period.", "were deleted or switched off in the period."), " That closed nothing.")
	}
	if c.ContentBefore != c.ContentAfter {
		bold, rest := fmt.Sprintf("Content %d became content %d.", c.ContentBefore, c.ContentAfter), ""
		switch {
		case c.ContentBefore == 0:
			bold = fmt.Sprintf("There was no good scan at the start. The end has content %d.", c.ContentAfter)
		case c.ContentAfter == 0:
			bold = "There was no good scan up to the end."
		case c.ByNewDetection > 0:
			rest = " " + count(c.ByNewDetection, "finding") + " below " + is(c.ByNewDetection, "comes", "come") + " from a new detection and not from a change on a machine."
		default:
			rest = " No finding below was opened by a new detection."
		}
		if n := b.byNewContent(); n > 0 {
			rest += " " + count(n, "finding") + " " + is(n, "has", "have") + " another verdict or priority because of it."
		}
		add(bold, rest)
	}
	if c.StrictBefore != c.StrictAfter {
		add("Only one side was scanned in strict mode.", " Priorities can differ for that reason alone.")
	}
	s.Note = "Mostly. " + fewWords(len(items)) + " " + is(len(items), "thing differs", "things differ") + " between the two sides."
	if c.CheckedBefore == 0 || c.CheckedAfter == 0 {
		s.Note = "Hardly: at one end no machine was checked."
	}
	s.Blocks = []Block{Note{Items: items}}
	return s
}

func (b *builder) ledger() Section {
	f := b.doc.Flow
	if b.nothingToAdd() {
		return Section{Blocks: []Block{say(noSum)}}
	}
	most := 1
	for _, s := range f.Steps {
		most = max(most, abs(s.All), abs(s.Exposed))
	}
	t := &Table{Cols: []Col{{Head: "What happened", Share: 1}, {Head: "Drawn", Silent: true, Share: .7}, {Head: "All", Right: true, Fit: true}, {Head: "Exposed", Right: true, Fit: true}}}
	sum := func(at time.Time, p frozen.Pair) {
		t.Rows = append(t.Rows, Row{Kind: Sum, Cells: []Cell{words("Open on " + b.local(at).Format("2 January")), {}, words(num(p.All)), words(num(p.Exposed))}})
	}
	sum(b.doc.Period.From.AddDate(0, 0, -1), f.Start) // at the end of the day before
	change := func(n int) Cell {
		if n == 0 {
			return cell(quiet("0"))
		}
		return words(signed(n))
	}
	for _, s := range f.Steps {
		bar := &Bar{Grid: []float64{.5}, Now: .5}
		part := func(n int, fill Fill) {
			if n == 0 {
				return
			}
			x := .5 + .5*float64(n)/float64(most)
			bar.Parts = append(bar.Parts, Part{min(x, .5), max(x, .5), fill})
		}
		part(s.All, FillOther)
		part(s.Exposed, FillExposed)
		t.Rows = append(t.Rows, Row{Cells: []Cell{words(stepName(s.Kind)), {Bar: bar}, change(s.All), change(s.Exposed)}})
	}
	sum(b.lastDay(), f.End)
	note := "Every step has its own list below. The two sums and the steps between them add up."
	if b.doc.Type == core.ReportCustom {
		note = "The two sums and the steps between them add up."
	}
	return Section{Note: note, Blocks: []Block{Key{Items: []KeyItem{{FillExposed, "Exposed"}, {FillOther, "Other verdicts"}}}, t}}
}

// byNewContent counts the findings that were open and got another answer from new content.
func (b *builder) byNewContent() (n int) {
	for _, c := range b.doc.Changes {
		n += btoi(c.Kind == frozen.StepVerdict && c.Cause == core.CauseContent)
	}
	return n
}

func abs(n int) int { return max(n, -n) }

func (b *builder) changeList(name string) Section {
	var list []frozen.Change
	for _, c := range b.doc.Changes {
		if slices.Contains(lists.ChangeKinds[name], c.Kind) {
			list = append(list, c)
		}
	}
	none := map[string]string{
		"new_on_machine": "None.", "new_by_content": "None. No finding was opened by a detection that was new in the period.", "reopened": "None.", "resolved": "None.", "worse_better": "None.",
		"accepted_changes": "None.", "retired": "None. No finding left the list without a fix.", "not_comparable": "None. No finding is open on a machine that was not checked at the end of the period.",
	}[name]
	if len(list) == 0 {
		return Section{Empty: true, Blocks: []Block{say(none)}}
	}
	s := Section{Wide: true, Note: map[string]string{
		"new_on_machine":   "The detection was there before and did not apply. Now it does.",
		"new_by_content":   "The machine did not change. The content holds a detection that it did not have before.",
		"resolved":         "A later scan no longer found them.",
		"worse_better":     "The finding stayed open, and the answer is another one.",
		"accepted_changes": "The finding keeps its verdict and is counted apart.",
		"retired":          "They left the list, and nothing says that the flaw is gone.",
		"not_comparable":   "These machines were not checked at the end. None of their findings counts as closed.",
	}[name]}
	n := b.take(len(list))
	who := func(c frozen.Change) Cell { return cell(b.machineOS(c.Machine)...) }
	what := func(c frozen.Change) Cell {
		x := cell(titled(c.Title, c.Detection)...)
		if c.KEV {
			x.Lines[0].Spans = append(x.Lines[0].Spans, plain(" "), Span{Text: "Known exploited", Mark: MarkFlag})
		}
		return x
	}
	on := func(t time.Time) Cell { return cell(Span{Text: b.day(t), Style: Whole}) }
	t := &Table{Cols: []Col{{Head: "Machine", Share: .6}, {Head: "Finding", Share: 1}}}
	col := func(head string, fit bool, share float64) {
		t.Cols = append(t.Cols, Col{Head: head, Fit: fit, Share: share})
	}
	row := func(cells ...Cell) { t.Rows = append(t.Rows, Row{Cells: cells}) }
	switch name {
	case "new_on_machine", "new_by_content":
		col("Verdict", false, .5)
		col("Since", true, 0)
		for _, c := range list[:n] {
			x := what(c)
			switch c.Kind {
			case frozen.StepFirstScan:
				x = x.and(quiet("Seen by the first scan of the machine. The flaw can be older."))
			case frozen.StepReadable:
				x = x.and(quiet("The scan could read more than before. The flaw can be older."))
			}
			row(who(c), x, cell(verdict(c.After.Verdict)), on(c.At))
		}
	case "reopened":
		col("Verdict", false, .5)
		col("Closed before", true, 0)
		col("Back since", true, 0)
		for _, c := range list[:n] {
			x := what(c)
			if v := c.After.Installed; v != "" {
				x = x.and(quiet("Installed is "), version(v))
			}
			row(who(c), x, cell(verdict(c.After.Verdict)), on(c.ClosedBefore), on(c.At))
		}
	case "resolved":
		col("Installed before", false, .4)
		col("Installed now", false, .4)
		col("Closed", true, 0)
		for _, c := range list[:n] {
			before := ""
			if c.Before != nil {
				before = c.Before.Installed
			}
			old, now := versions(before, c.After.Installed)
			x := what(c)
			if c.Kind == frozen.StepGone {
				x, now = x.and(quiet(core.ResolutionLabel(core.Resolution(c.Reason)))), nil
			}
			row(who(c), x, cell(old...), cell(now...), on(c.At))
		}
	case "worse_better":
		col("Then", false, .5)
		col("Now", false, .5)
		for _, c := range list[:n] {
			x := what(c).and(quiet(core.CauseLabel(c.Cause) + ", " + b.day(c.At)))
			then, now := cell(verdict(c.Before.Verdict)), cell(verdict(c.After.Verdict))
			if c.Before.Priority != c.After.Priority {
				then, now = then.and(quiet("Priority "+lowerFirst(level(c.Before.Priority)))), now.and(quiet("Priority "+lowerFirst(level(c.After.Priority))))
			}
			row(who(c), x, then, now)
		}
	case "accepted_changes":
		col("What", false, .45)
		col("By", false, .3)
		col("On", true, 0)
		col("Until", true, 0)
		for _, c := range list[:n] {
			label := map[string]string{frozen.StepAccepted: "Risk accepted", frozen.StepFalseAlarm: "Called a false alarm", frozen.StepAcceptEnded: "Exception ended"}[c.Kind]
			x := what(c)
			if c.Reason != "" {
				x = x.and(quiet(vis(c.Reason, 300)))
			}
			row(who(c), x, words(label), words(vis(c.By, 60)), on(c.At), on(c.Until))
		}
	case "retired":
		col("Verdict then", false, .5)
		col("Why", false, .6)
		col("On", true, 0)
		for _, c := range list[:n] {
			why := "The detection left the content"
			if c.Kind == frozen.StepRemoved {
				why = "The machine was deleted"
			}
			v := c.After.Verdict
			if c.Before != nil {
				v = c.Before.Verdict
			}
			row(who(c), what(c), cell(verdict(v)), words(why), on(c.At))
		}
	case "not_comparable":
		col("Verdict", false, .5)
		col("Last checked", true, 0)
		for _, c := range list[:n] {
			last := cell(attend("Never"))
			if at := b.doc.MachineList[c.Machine].LastGood; !at.IsZero() {
				last = cell(Span{Text: b.day(at), Style: Attend | Whole})
			}
			row(who(c), what(c), cell(verdict(c.After.Verdict)), last)
		}
	}
	s.Blocks = append(b.cut(n, len(list)), t)
	return s
}

func (b *builder) unchanged() Section {
	n := b.doc.Compare.Unchanged
	if n == 0 {
		return Section{Blocks: []Block{say("No finding is open as before.")}}
	}
	return Section{Blocks: []Block{say(count(n, "finding") + " " + is(n, "is", "are") + " open as before. " + is(n, "It is", "They are") + " a number here and no list. The report Technical detail shows every open finding.")}}
}

// ---------- closed findings ----------

func fixed(r frozen.ClosedRow) bool {
	return r.End == core.SpanEnd(core.ResolvedFixedVersion) || r.End == core.SpanEnd(core.ResolvedBelowIntroduced)
}

func (b *builder) closedRows(withFix bool) (out []frozen.ClosedRow) {
	for _, r := range b.doc.Closed.Rows {
		if fixed(r) == withFix {
			out = append(out, r)
		}
	}
	return out
}

func (b *builder) closedAnswer() []Block {
	rows := b.closedRows(true)
	exposed := 0
	for _, r := range rows {
		if r.Verdict == model.VerdictExposed {
			exposed++
		}
	}
	one := count(len(rows), "finding") + " " + is(len(rows), "was", "were") + " closed"
	switch {
	case len(rows) == 0:
		unseen := ""
		if b.nobodyLooked() {
			unseen = "No machine was checked, so nobody knows whether one was fixed."
		}
		return answer("No finding was closed with a fix in the period.", unseen, b.halfSentence(), b.summedTail())
	case exposed == len(rows):
		one += ", " + is(exposed, "and it had been exposed.", "and all of them had been exposed.")
	case exposed > 0:
		one += ", " + num(exposed) + " of them had been exposed."
	default:
		one += ", and none of them had been exposed."
	}
	lead := "For each one a later scan read a version that has the fix."
	if len(rows) == 1 {
		lead = "A later scan read a version that has the fix."
	}
	again := 0
	for _, r := range rows {
		again += btoi(!r.Again.IsZero())
	}
	back := ""
	if again > 0 {
		back = fewWords(again) + " of them " + is(again, "is", "are") + " open again."
	}
	return answer(one, lead, back, b.halfSentence(), b.summedTail())
}

func (b *builder) halfSentence() string {
	c := b.doc.Closed.Curve
	if !c.Enough {
		return ""
	}
	if half, ok := c.Half(); ok {
		return "Half of all findings are closed after " + decimal(half) + " days, when the ones that are still open are counted in."
	}
	return "Less than half of all findings are closed so far, when the ones that are still open are counted in."
}

func (b *builder) closedSummary() Section {
	c := b.doc.Closed
	s := Section{Note: "All " + count(c.Curve.Cases, "finding") + " that " + is(c.Curve.Cases, "was", "were") + " open in the period."}
	if c.Curve.Cases == 0 {
		s.Note = ""
		s.Blocks = []Block{say("No finding was open in the period.")}
		return s
	}
	if !b.doc.FirstScanAt.IsZero() {
		s.Note += " The first of these machines was added on " + b.longDay(b.doc.FirstScanAt) + "."
	}
	if c.Curve.Enough && len(c.Curve.Steps) > 0 {
		s.Blocks = append(s.Blocks, survivalChart(c.Curve.ClosedAfter, c.Curve.Steps[len(c.Curve.Steps)-1].Days, c.Curve.Until, b.curveSteps(), func() (float64, bool) { return c.Curve.Half() }))
	} else {
		s.Blocks = append(s.Blocks, Para{Look: Normal, Spans: text(plain("There are too few cases to say how long it takes until half of the findings are closed. The numbers below are counts and no estimate."))})
	}
	t := &Table{Cols: []Col{{Head: "Priority", Share: 1}, {Head: "Closed", Right: true, Fit: true}, {Head: "Still open", Right: true, Fit: true}, {Head: "Median days", Right: true, Fit: true}, {Head: "90th percentile", Right: true, Fit: true}}}
	for _, x := range c.Times {
		days := func(v float64) Cell {
			switch {
			case x.Closed == 0:
				return Cell{}
			case x.Closed < metrics.MinCases:
				return cell(quiet("Too few"))
			}
			return words(decimal(v))
		}
		r := Row{Cells: []Cell{words(urgency(x.Name)), words(num(x.Closed)), words(num(x.Open)), days(x.Median), days(x.P90)}}
		if x.Name == "all" {
			r.Kind = Sum
		}
		t.Rows = append(t.Rows, r)
	}
	remark := fmt.Sprintf("The last two columns count closed findings only and look better than the truth. They need %d of them.", metrics.MinCases)
	if c.Curve.Enough {
		remark += " The curve above does not have that fault."
	}
	if d := b.doc.ScanDelay; d > 0 {
		remark += " A fix is seen by the next scan, so each number of days can be up to " + count(int(math.Ceil(d)), "day") + " too long."
	}
	s.Blocks = append(s.Blocks, t, Para{Look: Small, Spans: text(quiet(remark))})
	return s
}

func (b *builder) curveSteps() [][2]float64 {
	var out [][2]float64
	for _, x := range b.doc.Closed.Curve.Steps {
		out = append(out, [2]float64{x.Days, 1 - x.Open})
	}
	return out
}

// survivalChart draws the share that is closed after a number of days.
func survivalChart(after func(float64) float64, lastStep, until float64, steps [][2]float64, half func() (float64, bool)) *Chart {
	width := 100.0
	marks := []int{30, 60, 90}
	if lastStep > 110 {
		width, marks = 200, []int{60, 120, 180}
	}
	if lastStep > 220 {
		width, marks = 400, []int{90, 180, 365}
	}
	end := min(until, width)
	line := Curve{Fill: FillInk, Points: [][2]float64{{0, 0}}}
	at := 0.0
	for _, s := range steps {
		if s[0] > width {
			break
		}
		line.Points = append(line.Points, [2]float64{s[0] / width, at}, [2]float64{s[0] / width, s[1]})
		at = s[1]
	}
	line.Points = append(line.Points, [2]float64{end / width, at})
	p := Plot{Caption: "Share closed after so many days, in percent", Sub: "open findings counted in", Lines: []Curve{line}, Limit: .5}
	for _, y := range []int{0, 25, 50, 75, 100} {
		p.Y = append(p.Y, Tick{float64(y) / 100, num(y)})
	}
	x := []Tick{{0, "0"}}
	var said []string
	for i, m := range marks {
		label := num(m)
		if i == len(marks)-1 {
			label += " days"
		}
		x = append(x, Tick{float64(m) / width, label})
		if float64(m) <= end {
			v := after(float64(m))
			p.Dots = append(p.Dots, Dot{X: float64(m) / width, Y: v, Fill: FillInk, Text: fmt.Sprintf("%.0f%%", math.Floor(100*v)), Below: v > .8 || v > .3 && v < .5})
			said = append(said, fmt.Sprintf("%.0f percent after %d days", math.Floor(100*v), m))
		}
	}
	name := End{Y: .5, Strong: "Half", Text: "not reached yet"}
	if h, ok := half(); ok {
		name.Text = "after " + decimal(h) + " days"
	}
	p.Ends = []End{name}
	label := "Share of all findings closed after a number of days, open findings counted in"
	if len(said) > 0 {
		label += ": " + strings.Join(said, ", ")
	}
	return &Chart{Label: label + ". Half: " + name.Text + ".", Plots: []Plot{p}, X: x}
}

func (b *builder) closedList() Section {
	rows := b.closedRows(true)
	if len(rows) == 0 {
		return Section{Blocks: []Block{say("No finding was closed with a fix in the period.")}}
	}
	s := Section{Wide: true, Note: "The newest first. The scan that closed each one is in " + b.file() + "."}
	n := b.take(len(rows))
	t := &Table{Cols: []Col{{Head: "Machine", Share: .8}, {Head: "Finding", Share: 1}, {Head: "Before, now", Fit: true}, {Head: "First seen", Fit: true}, {Head: "Closed", Fit: true}, {Head: "Days", Right: true, Fit: true}, {Head: "Due", Fit: true}}}
	for _, r := range rows[:n] {
		old, now := versions(r.Before, r.After)
		due := cell(quiet("None"))
		if met, known := r.Met(); known {
			due = words("In time")
			if !met {
				due = cell(Span{Text: count(max(b.doc.DaysBetween(r.DueAt, r.ClosedAt), 1), "day") + " late", Style: Attend | Whole})
			}
		}
		pkg := r.Source
		if pkg == "" {
			pkg = r.Package
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machine(r.Machine)...), cell(flaw(pkg, r.Detection)...), {Lines: []Line{{Spans: old}, {Spans: now}}}, cell(Span{Text: b.day(r.FirstSeen), Style: Whole}), cell(Span{Text: b.day(r.ClosedAt), Style: Whole}), words(num(r.Days)), due}})
	}
	s.Blocks = append(b.cut(n, len(rows)), t)
	return s
}

func (b *builder) closedNotFixed() Section {
	rows := b.closedRows(false)
	if len(rows) == 0 {
		if len(b.closedRows(true)) == 0 {
			return Section{Empty: true, Blocks: []Block{say("None. No finding left the list in the period.")}}
		}
		return Section{Empty: true, Blocks: []Block{say("None. Every finding that left the list did so because a scan read a fixed version.")}}
	}
	n := b.take(len(rows))
	s := Section{Wide: true, Note: "They left the list, and no scan read a fixed version. They do not count as fixed."}
	t := &Table{Cols: []Col{{Head: "Machine", Share: .7}, {Head: "Finding", Share: .8}, {Head: "Reason", Share: 1}, {Head: "On", Fit: true}}}
	for _, r := range rows[:n] {
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machine(r.Machine)...), cell(flaw(r.Source, r.Detection)...), words(core.SpanEndLabel(r.End)), cell(Span{Text: b.day(r.ClosedAt), Style: Whole})}})
	}
	s.Blocks = append(b.cut(n, len(rows)), t)
	return s
}

func (b *builder) reopenedLater() Section {
	var rows []frozen.ClosedRow
	for _, r := range b.doc.Closed.Rows {
		if !r.Again.IsZero() {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return Section{Empty: true, Blocks: []Block{say("None. What was closed in the period stayed closed until now.")}}
	}
	s := Section{Note: "An older package was installed again, or a machine was built from an old image."}
	t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Finding", Share: 1}, {Head: "Closed", Fit: true}, {Head: "Open again", Fit: true}}}
	for i, r := range rows {
		if i == 50 {
			break
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machine(r.Machine)...), cell(flaw(r.Source, r.Detection)...), cell(Span{Text: b.day(r.ClosedAt), Style: Whole}), cell(Span{Text: b.day(r.Again), Style: Whole})}})
	}
	s.Blocks = []Block{t}
	if n := len(rows) - len(t.Rows); n > 0 {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + num(n) + " more, in " + b.file() + "."))})
	}
	return s
}
