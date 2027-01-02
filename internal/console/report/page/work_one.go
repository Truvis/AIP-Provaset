package page

import (
	"cmp"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// The two reports that begin on a page: one vulnerability, and one CVE on all machines.

// partFix is what to do, step by step.
func (b *builder) partFix() Section {
	w := b.doc.Work
	if w.Thing == nil {
		return Section{}
	}
	r := w.Thing.Row
	if len(r.Steps) == 0 {
		return Section{Blocks: []Block{say(vis(r.Do, 300) + ".")}}
	}
	t := &Table{Name: "The fix", Cols: []Col{{Silent: true, Fit: true}, {Silent: true, Share: 1}}}
	for i, s := range r.Steps {
		c := cell(plain(vis(s.Text, 300)))
		if s.Command != "" {
			c.Lines = append(c.Lines, Line{Spans: text(Span{Text: vis(s.Command, 2000), Style: Mono}), Small: true, Code: true})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(strong(num(i + 1))), c}})
	}
	out := []Block{t}
	if s := w.Thing.Setting; s != nil && r.Kind == core.VulnUpdate && s.Setting != "" {
		where := "Until the update is in, this helps"
		if s.File != "" {
			where += " in " + vis(s.File, 120)
		}
		c := cell(strong(where))
		c.Lines = append(c.Lines, Line{Spans: text(Span{Text: vis(s.Setting, 300), Style: Mono}), Small: true, Code: true})
		if s.SideEffect != "" {
			c = c.and(quiet(vis(s.SideEffect, 300)))
		}
		out = append(out, &Table{Name: "Until then", Cols: []Col{{Silent: true, Share: 1}}, Rows: []Row{{Cells: []Cell{c}}}})
	}
	if r.Waiting > 0 {
		out = append(out, say(count(r.Waiting, "CVE")+" "+is(r.Waiting, "waits", "wait")+" for the next update from "+core.MakerOf(r.Fix)+"."))
	}
	if r.Beyond > 0 {
		out = append(out, say(count(r.Beyond, "CVE")+" "+is(r.Beyond, "is", "are")+" repaired only in a later version that an automatic check names, not reviewed."))
	}
	return Section{Blocks: out}
}

// partHosts says for each machine whether it applies, and what was read there.
func (b *builder) partHosts() Section {
	w := b.doc.Work
	if w.Thing == nil {
		return Section{}
	}
	all := max(w.Thing.Row.Machines, len(w.Thing.Hosts))
	shown := min(len(w.Thing.Hosts), b.left)
	b.count(shown, all)
	t := &Table{Name: "What was read on each machine", Cols: []Col{{Head: "What it takes", Share: 1}, {Head: "What was read", Share: 1}}}
	for _, h := range w.Thing.Hosts[:shown] {
		about := []string{}
		for _, s := range []string{shortOS(h.OS), vis(h.Installed, 100)} {
			if s != "" {
				about = append(about, s)
			}
		}
		switch {
		case h.Paused:
			about = append(about, "paused, read "+b.moment(h.ReadAt))
		case h.Trouble != core.TroubleNone && h.Trouble != core.TroubleRepaired:
			about = append(about, lowerFirst(troubleWords(h.Trouble))+", read "+b.moment(h.ReadAt))
		default:
			about = append(about, "read "+b.moment(h.ReadAt))
		}
		t.Rows = append(t.Rows, Row{Kind: Group, Cells: []Cell{cell(strong(vis(h.Machine.Name, 120)+": "), answerSpan(h.Applies.Answer), quiet("   "+strings.Join(about, ", ")))}})
		keep, command := "", ""
		for _, c := range h.Applies.Conditions {
			mark, read := MarkYes, vis(c.Read, 300)
			switch {
			case c.State == core.ConditionNotRead:
				mark, read = MarkNotChecked, cmp.Or(read, "Could not be read")
			case c.State == core.ConditionPerson:
				mark, read = MarkOnlyIf, cmp.Or(read, "The machine cannot show it")
			case c.State == core.ConditionNotThere && !c.Proven:
				mark, read = MarkOnlyIf, cmp.Or(read, "No")
			case c.State == core.ConditionNotThere:
				mark, read = answerMarks[c.Word], cmp.Or(read, "No")
			}
			value := Span{Text: cmp.Or(read, "Yes")}
			if c.Code && c.Read != "" {
				value.Style = Mono | Loose
			}
			if c.State == core.ConditionNotThere {
				keep = cmp.Or(keep, c.Keep)
			}
			command = cmp.Or(command, c.Command)
			t.Rows = append(t.Rows, Row{Cells: []Cell{cell(Span{Text: vis(c.Needs, 200), Mark: mark}), cell(value)}})
		}
		var also Cell
		if keep != "" {
			also = cell(plain("Keep "), Span{Text: vis(keep, 200), Style: Mono}, plain(" until the update is in."))
		}
		if command != "" {
			also.Lines = append(also.Lines, Line{Spans: text(strong("Let the scanner read it"))}, Line{Spans: text(Span{Text: vis(command, 500), Style: Mono}), Small: true, Code: true})
		}
		if len(also.Lines) > 0 {
			t.Rows = append(t.Rows, Row{Cells: []Cell{also, {}}})
		}
	}
	return Section{Blocks: append([]Block{t}, b.more(shown, all)...)}
}

func (b *builder) partFlawMachines() Section {
	x := b.doc.Brief
	t := &Table{Name: "Machines", Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Does it apply", Fit: true}, {Head: "Why", Share: 1.2}, {Head: "Due", Right: true, Fit: true}}}
	all := len(x.Machines)
	shown := b.take(all)
	rows := x.Machines[:shown]
	group := func(title string, n int, keep func(frozen.BriefMachine) bool) {
		if n == 0 {
			return
		}
		t.Rows = append(t.Rows, Row{Kind: Group, Cells: []Cell{cell(strong(title), quiet("   "+num(n)))}})
		for _, m := range rows {
			if !keep(m) {
				continue
			}
			on := b.doc.MachineList[m.Machine]
			name := cell(host(on.Name)...)
			if os := shortOS(on.OS); os != "" {
				name = name.and(quiet(os))
			}
			answer, why := Cell{}, cell(quiet(vis(m.Reason, 300)))
			switch {
			case m.Mark == model.MarkHas:
				answer = cell(answerSpan(m.Applies))
				if m.Why != "" {
					why = words(vis(m.Why, 200))
				} else if m.Installed != "" {
					why = cell(Span{Text: vis(m.Installed, 100), Style: Mono | Loose}, plain(" has the flaw"))
				}
				if m.Fixed != "" {
					why = why.and(quiet("Fixed in " + vis(m.Fixed, 100)))
				}
			case m.Mark != model.MarkHasNot:
				answer = cell(answerSpan(core.AnswerNotChecked))
			case m.Installed != "" && m.Fixed != "":
				why = cell(Span{Text: vis(m.Installed, 100), Style: Mono | Loose}, plain(" has the fix"))
			}
			switch {
			case m.Paused:
				why = why.and(attend("Paused, read " + b.moment(m.ReadAt)))
			case m.Mark == model.MarkHas && m.Trouble != core.TroubleNone && m.Trouble != core.TroubleRepaired:
				why = why.and(attend("Read " + b.moment(m.ReadAt)))
			}
			due := Cell{}
			if m.Mark == model.MarkHas {
				due = b.dueCell(core.VulnRow{Vulnerability: core.Vulnerability{DueAt: m.DueAt, Status: core.VulnOpen}})
				if m.State == core.CVEAccepted || m.State == core.CVEFalseAlarm { // it has no date
					due = cell(quiet(map[core.CVEState]string{core.CVEAccepted: "Accepted", core.CVEFalseAlarm: "False alarm"}[m.State]))
				}
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{name, answer, why, due}})
		}
	}
	group("Has it", x.Have, func(m frozen.BriefMachine) bool { return m.Mark == model.MarkHas })
	group("Not known", x.Unknown, func(m frozen.BriefMachine) bool { return m.Mark != model.MarkHas && m.Mark != model.MarkHasNot })
	group("Does not have it", x.Clear, func(m frozen.BriefMachine) bool { return m.Mark == model.MarkHasNot })
	return Section{Blocks: append([]Block{t}, b.more(shown, all)...)}
}

func (b *builder) partFlawSteps() Section {
	x := b.doc.Brief
	t := &Table{Name: "What to do", Cols: []Col{{Silent: true, Fit: true}, {Silent: true, Share: 1}}}
	step := func(c Cell) {
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(strong(num(len(t.Rows) + 1))), c}})
	}
	if x.Attacks.TracesFirst && x.Have > 0 {
		step(cell(plain("Save the logs and look for traces before the update")).and(quiet("An update can remove what an attacker has left")))
	}
	none := []string{}
	for _, f := range x.Fixed {
		system := platform(core.Fix{Distro: f.Distro, Release: f.Release.Release})
		switch {
		case f.Need == 0:
		case f.Fixed != "":
			c := cell(plain("Update "+vis(f.Package, 100)+" to "), Span{Text: vis(f.Fixed, 100), Style: Mono | Loose})
			c = c.and(quiet(system + ", " + count(f.Need, "machine")))
			if f.Subscription != "" {
				c = c.and(attend("Only with " + vis(f.Subscription, 60)))
			}
			step(c)
		default:
			none = append(none, system)
		}
	}
	if len(none) > 0 {
		slices.Sort(none)
		step(cell(plain("Wait for the update of " + list(slices.Compact(none)))))
	}
	if x.Have > 0 {
		step(cell(plain("Scan again to check")))
	}
	if x.Unknown > 0 {
		step(cell(plain("Find out about " + count(x.Unknown, "machine") + " of which nobody knows")))
	}
	if len(t.Rows) == 0 {
		return Section{Blocks: []Block{say("Nothing to do.")}}
	}
	return Section{Blocks: []Block{t}}
}
