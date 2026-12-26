package page

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/metrics"
	"provaset/internal/model"
)

func (b *builder) targetsAnswer() []Block {
	t, f := b.doc.Targets, b.doc.Findings
	if len(t.Policies) == 0 && t.Cases == 0 && f.Overdue == 0 {
		return answer("No due dates are set.", "So nothing can be late or in time. An admin can set them under Settings, Due dates.")
	}
	one := count(f.OverdueExp, "exposed finding") + " " + is(f.OverdueExp, "is past its due date.", "are past their due date.")
	other := ""
	if n := f.Overdue - f.OverdueExp; n > 0 {
		other = num(n) + " more with another verdict " + is(n, "is", "are") + " late too."
	}
	if f.OverdueExp == 0 {
		one = "No exposed finding is past its due date."
	}
	met := "No due date lay in the period."
	if t.Cases > 0 {
		met = num(t.Met) + " of the " + count(t.Cases, "due date") + " in the period " + is(t.Met, "was", "were") + " met."
	}
	unsure := ""
	if t.LateUnconfirmed > 0 {
		unsure = num(t.LateUnconfirmed) + " of the late ones " + is(t.LateUnconfirmed, "is on a machine", "are on machines") + " that " + is(t.LateUnconfirmed, "was", "were") + " not checked, so " + is(t.LateUnconfirmed, "it", "they") + " may be fixed already."
	}
	return answer(one, other, met, b.summedTail(), unsure)
}

func (b *builder) policy() Section {
	t := b.doc.Targets
	if len(t.Policies) == 0 {
		return Section{Blocks: []Block{say("No rule is set. Only dates that a person gave to single findings count.")}}
	}
	s := Section{Note: "It was the same during the whole period."}
	if len(t.Policies) > 1 {
		s.Note = "The newest rule. It changed " + is(len(t.Policies)-1, "once", num(len(t.Policies)-1)+" times") + " in the period. A change counts from its day on."
	} else if t.Policies[0].From.After(b.doc.Period.From) {
		s.Note = "It is in force since " + b.day(t.Policies[0].From) + ". Before that day there was none."
	}
	p := t.Policies[0]
	if p.Off {
		s.Blocks = []Block{say("The due dates were switched off on " + b.longDay(p.From) + ".")}
		return s
	}
	table := &Table{Narrow: true, Cols: []Col{{Head: "Finding", Share: 1}, {Head: "Days", Right: true, Fit: true}}}
	for _, r := range p.Rules {
		table.Rows = append(table.Rows, Row{Cells: []Cell{words(vis(r.Name, 60)), words(num(r.Days))}})
	}
	by := ""
	if p.SetBy != "" {
		by = " by " + vis(p.SetBy, 60)
	}
	s.Blocks = []Block{table, Para{Look: Small, Spans: text(quiet("Set" + by + " on " + b.longDay(p.From) + ". The shortest rule that fits a finding counts. The clock starts when a scan first sees the finding, and again when it comes back. An accepted finding has no due date while the acceptance lasts."))}}
	return s
}

func (b *builder) matrix() Section {
	t := b.doc.Targets
	s := Section{Note: "Due dates that lay in the period."}
	if len(t.Matrix) == 0 {
		s.Note = ""
		s.Blocks = []Block{say("No due date lay in the period.")}
		return s
	}
	table := &Table{Cols: []Col{{Head: "Priority", Share: .8}, {Head: "Rule", Right: true, Fit: true}, {Head: "Important machines", Share: 1}, {Head: "Normal", Share: 1}, {Head: "Less important", Share: 1}}}
	for _, r := range t.Matrix {
		rule := ""
		switch n := len(r.Days); {
		case n == 1:
			rule = count(r.Days[0], "day")
		case n > 1:
			rule = num(r.Days[0]) + " to " + count(r.Days[n-1], "day")
		}
		row := Row{Cells: []Cell{words(urgency(r.Name)), words(rule)}}
		for _, c := range r.Cells {
			x := cell(quiet("No case"))
			if c.Cases > 0 {
				x = cell(strong(num(c.Met)+" of "+num(c.Cases)), plain(" in time"))
				if c.Closed >= metrics.MinCases {
					x = x.and(quiet("median " + decimal(c.Median) + " days"))
				}
				if c.OpenLate > 0 {
					x = x.and(attend(num(c.OpenLate) + " open and late"))
				}
			}
			row.Cells = append(row.Cells, x)
		}
		table.Rows = append(table.Rows, row)
	}
	s.Blocks = append(share(t.Met, t.Cases, "closed in time", "late or still open"), table)
	remark := fmt.Sprintf("The median counts closed findings only. It is shown from %d on.", metrics.MinCases)
	if t.NoFix > 0 {
		remark = count(t.NoFix, "finding") + " with a date in the period left the list without a fix. " + is(t.NoFix, "It is", "They are") + " in no number here. " + remark
	}
	s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet(remark))})
	return s
}

// dated are the open findings with a date between two moments, by date.
func (b *builder) dated(from, to time.Time) (out []frozen.Finding) {
	for _, f := range b.doc.FindingList {
		if f.State == core.FindingOpen && !f.DueAt.IsZero() && f.DueAt.After(from) && !f.DueAt.After(to) {
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, z frozen.Finding) int {
		return cmp.Or(a.DueAt.Compare(z.DueAt), cmp.Compare(b.doc.MachineList[a.Machine].Name, b.doc.MachineList[z.Machine].Name))
	})
	return out
}

func (b *builder) overdue() Section {
	list := b.dated(time.Time{}, b.doc.AsOf)
	if len(list) == 0 {
		return Section{Empty: true, Blocks: []Block{say("No open finding is past its due date.")}}
	}
	s := Section{Wide: true, Note: "The longest first."}
	n := b.take(len(list))
	t := &Table{Cols: []Col{{Head: "Machine", Share: .8}, {Head: "Finding", Share: 1}, {Head: "Verdict", Share: .6}, {Head: "Owner", Share: .4}, {Head: "Due", Fit: true}, {Head: "Days late", Right: true, Fit: true}, {Head: "Last seen", Fit: true}}}
	for _, f := range list[:n] {
		m := b.doc.MachineList[f.Machine]
		sure := words("Last scan")
		switch {
		case m.LastGood.IsZero():
			sure = cell(attend("Never checked"))
		case m.State != frozen.Checked:
			sure = cell(attend(b.day(m.LastGood)))
		case f.NotRun != "":
			sure = cell(attend("An older scan"))
		}
		days, _ := f.Overdue(b.doc.AsOf)
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machine(f.Machine)...), cell(flaw(f.Fix.Package, f.Detection)...), cell(verdict(f.Verdict)), cell(owner(f.Owner)), cell(Span{Text: b.day(f.DueAt), Style: Whole}), cell(attend(num(days))), sure}})
	}
	s.Blocks = append(b.cut(n, len(list)), t)
	return s
}

func (b *builder) dueSoon() Section {
	list := b.dated(b.doc.AsOf, b.doc.AsOf.AddDate(0, 0, 14))
	if len(list) == 0 {
		return Section{Empty: true, Blocks: []Block{say("No finding is due in the next 14 days.")}}
	}
	n := b.take(len(list))
	t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Finding", Share: 1}, {Head: "Verdict", Share: .6}, {Head: "Owner", Share: .4}, {Head: "Due", Fit: true}, {Head: "In days", Right: true, Fit: true}}}
	for _, f := range list[:n] {
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machine(f.Machine)...), cell(flaw(f.Fix.Package, f.Detection)...), cell(verdict(f.Verdict)), cell(owner(f.Owner)), cell(Span{Text: b.day(f.DueAt), Style: Whole}), words(num(frozen.Days(b.doc.AsOf, f.DueAt)))}})
	}
	return Section{Wide: true, Blocks: append(b.cut(n, len(list)), t)}
}

func (b *builder) aging() Section {
	ages := b.doc.Targets.Ages
	if b.doc.Findings.Open == 0 {
		return Section{Blocks: []Block{say(b.nothingOpen())}}
	}
	most := 1
	for _, a := range ages {
		most = max(most, a.All)
	}
	t := &Table{Cols: []Col{{Head: "Open for", Share: .3}, {Head: "Open findings", Share: 1}, {Head: "All", Right: true, Fit: true}, {Head: "Exposed", Right: true, Fit: true}}}
	t.Data = &Data{Unit: "Open findings", Series: []Series{{Name: "Exposed", Fill: FillExposed}, {Name: "Other verdicts", Fill: FillOther}}}
	for i, a := range ages {
		name := num(a.From) + " to " + num(a.To)
		switch {
		case a.To == 0:
			name = "Over " + num(a.From-1)
		case i == 0:
			name += " days"
		}
		t.Data.add(name, a.Exposed, a.All-a.Exposed)
		t.Rows = append(t.Rows, Row{Cells: []Cell{words(name), {Bar: exposedBar(a.Pair, most)}, number(a.All), number(a.Exposed)}})
	}
	return Section{Note: "Counted from the day a scan first saw the finding, or saw it again after it had been closed.", Blocks: []Block{Key{Items: []KeyItem{{FillExposed, "Exposed"}, {FillOther, "Other verdicts"}}}, t}}
}

func (b *builder) paused() Section {
	var list []frozen.Finding
	for _, f := range b.doc.FindingList {
		if f.State == core.FindingAccepted || f.State == core.FindingFalseAlarm {
			list = append(list, f)
		}
	}
	if len(list) == 0 {
		return Section{Empty: true, Blocks: []Block{say("None. No finding has an accepted risk or is called a false alarm.")}}
	}
	s := Section{Note: "Under an exception the clock stands still. They count neither as late nor as in time."}
	t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Finding", Share: 1}, {Head: "Why", Share: .6}, {Head: "Until", Fit: true}}}
	n := b.take(len(list))
	for _, f := range list[:n] {
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machine(f.Machine)...), cell(flaw(f.Fix.Package, f.Detection)...), words(core.StatusLabel(f.State)), cell(Span{Text: b.day(f.Until), Style: Whole})}})
	}
	s.Blocks = append(b.cut(n, len(list)), t)
	return s
}

// ---------- accepted risks ----------

func (b *builder) exceptions(inForce bool) (out []frozen.Exception) {
	for _, x := range b.doc.Accepted.Exceptions {
		if x.InForce(b.doc.AsOf) == inForce {
			out = append(out, x)
		}
	}
	return out
}

func (b *builder) acceptedAnswer() []Block {
	list, ended := b.exceptions(true), b.exceptions(false)
	gone := ""
	if n := len(ended); n > 0 {
		gone = count(n, "exception") + " ended in the period."
	}
	if len(list) == 0 {
		return answer("No exception is in force.", "Every open finding is on the open list.", gone)
	}
	covers, risks, alarms, exposed, kev := 0, 0, 0, 0, 0
	for _, x := range list {
		covers += x.Covers
		if x.Kind == core.ExceptionFalseAlarm {
			alarms++
			continue
		}
		risks++
		if x.Worst == model.VerdictExposed {
			exposed++
			if x.KEV {
				kev++
			}
		}
	}
	kinds := ""
	switch {
	case alarms == 0:
		kinds = is(risks, "It accepts a risk.", "All of them accept a risk.")
	case risks == 0:
		kinds = is(alarms, "It says that a finding is a false alarm.", "All of them say that a finding is a false alarm.")
	default:
		kinds = num(risks) + " " + is(risks, "accepts", "accept") + " a risk and " + num(alarms) + " " + is(alarms, "says", "say") + " that a finding is a false alarm."
	}
	bad := ""
	if exposed > 0 {
		bad = count(exposed, "accepted risk") + " " + is(exposed, "is about a finding that is exposed", "are about findings that are exposed")
		if kev > 0 {
			bad += ", and attackers are known to use " + is(exposed, "the flaw", num(kev)+" of the flaws")
		}
		bad += "."
	}
	return answer(count(len(list), "exception")+" "+is(len(list), "is", "are")+" in force. "+is(len(list), "It covers", "They cover")+" "+count(covers, "finding")+".", kinds, bad, gone)
}

// about says what an exception is for.
func aboutException(x frozen.Exception) Cell {
	var c Cell
	switch x.Scope {
	case core.ScopeTag:
		c = cell(strong("Tag " + vis(x.Tag, 60)))
	case core.ScopeAll:
		c = cell(strong("All machines"))
	default:
		c = cell(host(x.Machine)...)
		if x.Machine == "" {
			c = cell(quiet("Deleted machine"))
		}
	}
	return c.and(flaw(x.Package, x.Detection)...)
}

func (b *builder) why(x frozen.Exception) Cell {
	kind := core.ExceptionKindLabel(x.Kind) + ", by " + vis(x.By, 60) + " on " + b.day(x.At)
	if x.Extended > 0 {
		kind += ", extended " + is(x.Extended, "once", num(x.Extended)+" times")
	}
	if x.Earlier > 0 {
		kind += ", accepted " + is(x.Earlier, "once", num(x.Earlier)+" times") + " before"
	}
	return words(vis(x.Reason, core.MaxReason)).and(quiet(kind))
}

func (b *builder) inForce() Section {
	list := b.exceptions(true)
	if len(list) == 0 {
		return Section{Blocks: []Block{say("No exception is in force.")}}
	}
	s := Section{Wide: true, Note: "The next to end comes first."}
	n := b.take(len(list))
	t := &Table{Cols: []Col{{Head: "For", Share: .55}, {Head: "Reason", Share: 1}, {Head: "Covers", Right: true, Fit: true}, {Head: "Verdict", Share: .42}, {Head: "Until", Fit: true}, {Head: "Days left", Right: true, Fit: true}}}
	for _, x := range list[:n] {
		v := cell(quiet("Nothing open"))
		if x.Worst != "" {
			v = cell(verdict(x.Worst))
			if x.KEV {
				v = v.and(Span{Text: "Known exploited", Mark: MarkFlag})
			}
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{aboutException(x), b.why(x), number(x.Covers), v, cell(Span{Text: b.day(x.Until), Style: Whole}), words(num(frozen.Days(b.doc.AsOf, x.Until)))}})
	}
	s.Blocks = append(b.cut(n, len(list)), t)
	return s
}

func (b *builder) timeline() Section {
	list := append(b.exceptions(true), b.exceptions(false)...)
	if len(list) == 0 {
		return Section{Blocks: []Block{say("There was no exception in the period.")}}
	}
	from := b.doc.Period.From
	to := b.doc.AsOf.Add(b.doc.AsOf.Sub(from) / 2)
	at := func(t time.Time) float64 {
		return min(max(float64(t.Sub(from))/float64(to.Sub(from)), 0), 1)
	}
	var grid []float64
	var axis []Tick
	y, m, _ := b.local(from).Date()
	step := 1
	if to.Sub(from) > 300*24*time.Hour {
		step = 3
	}
	for i := 1; i < 40; i += step {
		first := time.Date(y, m+time.Month(i), 1, 0, 0, 0, 0, b.loc)
		if !first.Before(to) {
			break
		}
		grid = append(grid, at(first))
		if x := at(first); x < .94 {
			axis = append(axis, Tick{x, first.Format("Jan")})
		}
	}
	now := at(b.doc.AsOf)
	const most = 40
	t := &Table{Cols: []Col{{Head: "For", Share: .55}, {Head: "Time", Silent: true, Share: 1, Axis: axis}, {Head: "In force", Fit: true}}}
	for i, x := range list {
		if i == most {
			break
		}
		end, fill := b.doc.AsOf, FillInk
		if !x.EndedAt.IsZero() {
			end, fill = x.EndedAt, FillOther
		}
		bar := &Bar{Grid: grid, Now: now}
		if at(end) > at(x.At) {
			bar.Parts = append(bar.Parts, Part{at(x.At), at(end), fill})
		}
		if at(x.Until) > at(end) {
			bar.Parts = append(bar.Parts, Part{at(end), at(x.Until), FillHollow})
		}
		name := aboutException(x).Lines[0].Spans
		if x.Package != "" {
			name = append(name, quiet(" "+vis(x.Package, 60)))
		}
		when := b.day(x.At) + " until " + b.day(x.Until)
		if !x.EndedAt.IsZero() {
			when = b.day(x.At) + " to " + b.day(x.EndedAt)
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(name...), {Bar: bar}, cell(Span{Text: when, Style: Whole})}})
	}
	s := Section{Note: "One line is one exception."}
	s.Blocks = []Block{Key{Items: []KeyItem{{FillInk, "In force now"}, {FillOther, "Ended"}, {FillHollow, "Allowed, not used"}}, Extra: "The darker line is " + b.local(b.doc.AsOf).Format("2 January")}, t}
	if n := len(list) - most; n > 0 {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + num(n) + " more, in " + b.file() + "."))})
	}
	return s
}

func (b *builder) endingSoon() Section {
	var list []frozen.Exception
	for _, x := range b.exceptions(true) {
		if x.Until.Before(b.doc.AsOf.AddDate(0, 0, 30)) {
			list = append(list, x)
		}
	}
	if len(list) == 0 {
		return Section{Empty: true, Blocks: []Block{say("No exception ends in the next 30 days.")}}
	}
	s := Section{Note: "In the next 30 days. Somebody has to decide again, or the findings are back on the open list."}
	t := &Table{Cols: []Col{{Head: "For", Share: 1}, {Head: "Ends", Fit: true}, {Head: "Then", Share: 1.2}}}
	for i, x := range list {
		if i == 30 {
			s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + num(len(list)-i) + " more."))})
			break
		}
		then := count(x.Covers, "finding") + " " + is(x.Covers, "comes", "come") + " back to the open list"
		if x.Covers == 0 {
			then = "Nothing. It covers no finding now, so it can run out"
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{aboutException(x), cell(Span{Text: b.day(x.Until), Style: Whole}), words(then)}})
	}
	s.Blocks = append([]Block{t}, s.Blocks...)
	return s
}

func (b *builder) endedExceptions() Section {
	list := b.exceptions(false)
	if len(list) == 0 {
		return Section{Empty: true, Blocks: []Block{say("No exception ended in the period.")}}
	}
	s := Section{Wide: true, Note: "After the end a finding is open again, unless it was closed."}
	n := b.take(len(list))
	t := &Table{Cols: []Col{{Head: "For", Share: .55}, {Head: "Reason", Share: 1}, {Head: "Ended", Fit: true}, {Head: "Why it ended", Share: .5}}}
	for _, x := range list[:n] {
		why := core.EndReasonLabel(x.End)
		if x.End == core.EndRevoked && x.EndedBy != "" {
			why = "Ended by " + vis(x.EndedBy, 60)
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{aboutException(x), b.why(x), cell(Span{Text: b.day(x.EndedAt), Style: Whole}), words(why)}})
	}
	s.Blocks = append(b.cut(n, len(list)), t)
	return s
}

func (b *builder) renewed() Section {
	list := b.doc.Accepted.Renewed
	if len(list) == 0 {
		return Section{Empty: true, Blocks: []Block{say("None. A risk that is accepted again and again would be listed here with the days in all.")}}
	}
	s := Section{Note: "A risk that is accepted again and again is no exception any more."}
	t := &Table{Cols: []Col{{Head: "For", Share: 1}, {Head: "Decisions", Right: true, Fit: true}, {Head: "Since", Fit: true}, {Head: "Days in all", Right: true, Fit: true}}}
	for i, r := range list {
		if i == 30 {
			s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + num(len(list)-i) + " more."))})
			break
		}
		x := frozen.Exception{Scope: core.ScopeAll, Machine: r.Machine, Tag: r.Tag, Detection: r.Detection}
		if r.Machine != "" {
			x.Scope = core.ScopeFinding
		} else if r.Tag != "" {
			x.Scope = core.ScopeTag
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{aboutException(x), words(num(r.Times)), cell(Span{Text: b.day(r.Since), Style: Whole}), words(num(r.Days))}})
	}
	s.Blocks = append([]Block{t}, s.Blocks...)
	return s
}
