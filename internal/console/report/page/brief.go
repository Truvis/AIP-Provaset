package page

import (
	"cmp"
	"slices"
	"strings"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// The threat brief: one flaw on all machines of the scope, on one or two pages.

func (b *builder) flawName() string {
	x := b.doc.Brief
	if x.Package == "" {
		return "this flaw"
	}
	return "a flaw in " + vis(x.Package, 60)
}

func (b *builder) briefAnswer() []Block {
	x := b.doc.Brief
	one := ""
	switch x.Attacks.Answer {
	case core.AttackUsed:
		one = "Attackers use " + b.flawName() + "."
		if x.Attacks.Ransomware == model.RansomwareKnown {
			one = "Attackers use " + b.flawName() + ", also for ransomware."
		}
	case core.AttackCodePublic:
		one = "Exploit code is public for " + b.flawName() + "."
	case core.AttackNoReport:
		one = "No report of attacks was found for " + b.flawName() + "."
	default:
		one = "Whether attackers use " + b.flawName() + " is not known."
	}
	all := x.Have + x.Unknown + x.Clear
	switch {
	case all == 0:
		return answer(one, "No machine is in the scope of this report, so nothing can be said about any.", x.Attacks.Sentence)
	case x.Have > 0:
		one += " " + num(x.Have) + " of " + count(all, "machine") + " " + is(x.Have, "has", "have") + " it."
	case x.Unknown == all:
		one += " Nobody knows whether one of the " + count(all, "machine") + " has it."
		if all == 1 {
			one = strings.Replace(one, "one of the 1 machine", "the machine", 1)
		}
	case x.Unknown > 0:
		one += " It was found on no machine, and for " + num(x.Unknown) + " of " + num(all) + " nobody can say."
	default:
		one += " It was found on none of the " + count(all, "machine") + "."
		if all == 1 {
			one = strings.Replace(one, "none of the 1 machine", "the only machine of the scope", 1)
			one = strings.Replace(one, "It was found on the only", "It was not found on the only", 1)
		}
	}
	rest := ""
	if x.Have > 0 {
		rest = num(x.Clear) + " " + is(x.Clear, "does", "do") + " not have it"
		if x.Unknown > 0 {
			rest += ", and for " + num(x.Unknown) + " nobody can say"
		}
		rest += "."
	}
	return answer(one, x.Attacks.Sentence, x.Attacks.Need, rest)
}

// stateWords says a state in a table.
func stateWords(s core.CVEState) Span {
	switch s {
	case core.CVEExposed:
		return Span{Text: "Exposed", Mark: MarkExposed, Style: Strong | Whole}
	case core.CVEByVersion:
		return Span{Text: "By version", Mark: MarkByVersion, Style: Whole}
	case core.CVEUndecided:
		return Span{Text: "Exposure not known", Mark: MarkUnknown, Style: Whole}
	case core.CVENotExposed:
		return Span{Text: "Not exposed", Mark: MarkStopped, Style: Whole}
	case core.CVEAccepted:
		return Span{Text: "Risk accepted", Mark: MarkStopped, Style: Whole}
	case core.CVEFalseAlarm:
		return Span{Text: "False alarm", Mark: MarkStopped, Style: Whole}
	}
	return quiet("Not said")
}

func (b *builder) briefMachines() Section {
	x := b.doc.Brief
	s := Section{Wide: true}
	all := x.Have + x.Unknown + x.Clear
	if all == 0 {
		s.Wide = false
		s.Blocks = []Block{say("There is no machine in the scope of this report.")}
		return s
	}
	bar, at := Bar{Now: -1}, 0.0
	for _, p := range []struct {
		n    int
		fill Fill
	}{{x.Have, FillExposed}, {x.Unknown, FillAttend}, {x.Clear, FillHollow}} {
		if p.n > 0 {
			w := float64(p.n) / float64(all)
			bar.Parts = append(bar.Parts, Part{at, at + w, p.fill})
			at += w
		}
	}
	s.Blocks = []Block{
		Figures{{num(x.Have), is(x.Have, "machine has it", "machines have it")}, {num(x.Unknown), "not known"}, {num(x.Clear), is(x.Clear, "does not have it", "do not have it")}, {num(x.Late), "past the due date"}},
		Key{Items: []KeyItem{{FillExposed, "has it"}, {FillAttend, "not known"}, {FillHollow, "does not have it"}}}, bar,
	}
	have := x.Machines[:x.Have]
	if len(have) == 0 {
		text := "No scan has found it."
		if x.Unknown > 0 {
			text += " That is no answer for the " + count(x.Unknown, "machine") + " below."
		}
		s.Blocks = append(s.Blocks, say(text))
	} else {
		t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "State", Fit: true}, {Head: "Installed", Share: .5}, {Head: "Fixed in", Share: .5}, {Head: "Owner", Share: .4}, {Head: "Due", Fit: true}}}
		shown := b.take(len(have))
		for _, m := range have[:shown] {
			from, to := versions(m.Installed, m.Fixed)
			if m.Fixed == "" {
				to = text(quiet("No update yet"))
			}
			name := cell(b.machineOS(m.Machine)...)
			if on := b.doc.MachineList[m.Machine]; on.State == frozen.Off {
				name = name.and(quiet("The machine is paused. It was read last on " + b.day(on.LastGood)))
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{name, cell(stateWords(m.State)), cell(from...), cell(to...), cell(owner(b.doc.MachineList[m.Machine].Owner)), cell(b.due(m.DueAt, false)...)}})
		}
		s.Blocks = append(append(s.Blocks, t), b.cut(shown, len(have))...)
	}
	if len(x.WhyUnknown) > 0 {
		t := &Table{Narrow: true, Cols: []Col{{Head: "Not known, and why", Share: 1}, {Head: "Machines", Right: true, Fit: true}}}
		for _, r := range x.WhyUnknown[:min(len(x.WhyUnknown), 8)] {
			t.Rows = append(t.Rows, Row{Cells: []Cell{words(vis(r.Reason, 300)), number(r.Machines)}})
		}
		s.Blocks = append(s.Blocks, t)
		if n := len(x.WhyUnknown) - 8; n > 0 {
			s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(attend("And "+count(n, "more reason")+". "), plain("Every machine is in "+b.file()+"."))})
		}
	}
	return s
}

func (b *builder) briefAttacks() Section {
	x := b.doc.Brief
	r := &x.Attacks
	s := Section{Note: "What others saw elsewhere. It does not say that these machines were attacked."}
	if len(r.Timeline) > 0 {
		t := &Table{Narrow: true, Cols: []Col{{Head: "Day", Fit: true}, {Head: "What happened", Share: 1}}}
		for _, d := range r.Timeline {
			title, detail := core.AttackDayWords(d)
			c := cell(strong(title))
			if detail != "" {
				c = c.and(quiet(detail))
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{cell(Span{Text: core.DayInWords(d.Day), Style: Whole}), c}})
		}
		s.Blocks = append(s.Blocks, t)
	}
	statement := func(x model.AttackStatement) Row {
		what := "\u201c" + vis(x.Words, 300) + "\u201d"
		if x.Words == "" {
			what = vis(x.Title, 300)
		}
		day := x.Published
		for _, d := range []string{x.Listed, x.AsOf} {
			if day == "" {
				day = d
			}
		}
		says := cell(plain(what)).and(quiet(core.AttackHandWords(x.Hand)))
		if x.By != model.MadeByFeed {
			says = says.and(quiet(core.AttackReviewWords(x.AttackReview)))
		}
		return Row{Cells: []Cell{b.source(x.Publisher, x.URL), says, cell(Span{Text: core.DayInWords(day), Style: Whole})}}
	}
	if len(r.Statements) > 0 {
		t := &Table{Cols: []Col{{Head: "Source", Share: .4}, {Head: "What it says", Share: 1}, {Head: "Day", Fit: true}}}
		for _, x := range r.Statements {
			t.Rows = append(t.Rows, statement(x))
		}
		s.Blocks = append(s.Blocks, t)
	} else {
		s.Blocks = append(s.Blocks, say(r.Sentence))
	}
	for _, c := range r.Code {
		where := "in the CVE record"
		if c.Where != "" {
			where = "on " + vis(c.Where, 100)
		}
		word := "Exploit code is public"
		if c.Level == model.CodeConcept {
			word = "A proof of concept is public"
		}
		s.Blocks = append(s.Blocks, say(word+", "+where+". "+vis(c.Publisher, 100)+" says so."))
	}
	for _, x := range r.Looked {
		s.Blocks = append(s.Blocks, say(vis(x.Publisher, 100)+" looked and saw no sign of attacks, as of "+core.DayInWords(x.Published)+"."))
	}
	var read []string
	for _, f := range r.Read {
		if f.Feed != model.FeedATTACK && f.Feed != model.FeedMapping {
			old := ""
			if f.Old {
				old = ", too old to say that there is nothing"
			}
			read = append(read, vis(f.Publisher, 60)+" on "+core.DayInWords(f.ReadOn)+old)
		}
	}
	if len(read) > 0 {
		slices.Sort(read)
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(plain("Sources and the day on which they were read: " + strings.Join(slices.Compact(read), "; ") + "."))})
	}
	return s
}

// source is a publisher with the address of its page.
func (b *builder) source(name, url string) Cell {
	c := cell(strong(vis(name, 100)))
	if link, ok := core.SafeLink(url); ok {
		host, _, _ := strings.Cut(strings.TrimPrefix(link, "https://"), "/")
		c = c.and(Span{Text: vis(host, 100), Link: link, Style: Loose})
	}
	return c
}

func (b *builder) briefActions() Section {
	x := b.doc.Brief
	s := Section{}
	n := 0
	step := func(spans ...Span) {
		n++
		s.Blocks = append(s.Blocks, Para{Spans: append(text(strong(num(n)+". ")), spans...)})
	}
	if x.Attacks.TracesFirst {
		step(attend("Save the logs and look for traces before the update. "), plain("CISA asks for it with this flaw: an update can remove what an attacker has left."))
	}
	need, none := []core.FlawStatement{}, []string{}
	for _, f := range x.Fixed {
		switch {
		case f.Need == 0:
		case f.Fixed != "":
			need = append(need, f)
		default:
			none = append(none, platform(core.Fix{Distro: f.Distro, Release: f.Release.Release}))
		}
	}
	if len(need) > 0 {
		step(plain("Install the update on the machines that have the flaw, first where people or the internet can reach them."))
		t := &Table{Narrow: true, Cols: []Col{{Head: "System", Fit: true}, {Head: "Package", Share: 1}, {Head: "First fixed version", Share: 1}, {Head: "Machines", Right: true, Fit: true}}}
		for _, f := range need {
			v := cell(version(f.Fixed))
			if f.Subscription != "" {
				v = v.and(attend("Only with " + vis(f.Subscription, 60)))
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{words(platform(core.Fix{Distro: f.Distro, Release: f.Release.Release})), words(vis(f.Package, 100)), v, number(f.Need)}})
		}
		s.Blocks = append(s.Blocks, t)
	}
	if len(none) > 0 {
		slices.Sort(none)
		step(plain("There is no fixed version yet for " + list(slices.Compact(none)) + ". The page of the finding says whether a setting helps."))
	}
	if x.Have > 0 {
		step(plain("A program uses the new code after it starts again. Plan the restart with the update."))
		step(plain("Check again. Only a scan closes a finding."))
	}
	if x.Unknown > 0 {
		step(plain("Find out about the " + count(x.Unknown, "machine") + " that nobody can say anything about. Until then " + is(x.Unknown, "it counts", "they count") + " as open."))
	}
	if n == 0 {
		s.Blocks = []Block{say("Nothing to do for the machines of this report. New machines and new data can change that.")}
	}
	return s
}

func (b *builder) briefTraces() Section {
	x := b.doc.Brief
	r := &x.Attacks
	s := Section{Note: "Whether a machine keeps such logs was not read."}
	t := &Table{Cols: []Col{{Head: "Where", Share: .7}, {Head: "What to look for", Share: 1}, {Head: "Source", Share: .5}}}
	hint := func(name string, texts []string, who model.AttackReview, publisher, url string) {
		c := Cell{}
		for _, t := range texts {
			c.Lines = append(c.Lines, Line{Spans: text(plain(t))})
		}
		if len(texts) == 0 {
			c = cell(quiet("Not said"))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(strong(name)), c, b.source(publisher, url).and(quiet(core.AttackReviewWords(who)))}})
	}
	for _, h := range r.Hints {
		places := make([]string, len(h.LookIn))
		for i, p := range h.LookIn {
			places[i] = vis(p, 150)
		}
		hint(list(places), []string{vis(h.Text, 300)}, h.AttackReview, h.Publisher, h.URL)
	}
	for _, x := range r.Techniques {
		if !x.Fits("Linux") {
			continue
		}
		var texts []string
		if x.Why != "" {
			texts = append(texts, vis(x.Why, 300)+".")
		}
		for _, l := range x.Logs {
			if len(l.Platforms) > 0 && !slices.Contains(l.Platforms, "Linux") || l.Text == "" {
				continue
			}
			var logs []string
			for _, y := range l.Sources {
				logs = append(logs, vis(strings.TrimSpace(y.Name+" "+y.Channel), 80))
			}
			texts = append(texts, vis(l.Text, 500)+" Logs: "+list(slices.Compact(logs))+".")
			break // the first one is enough for two pages
		}
		hint(vis(strings.TrimSpace(core.AttackRoleWords(x.Role)+": "+x.ID+" "+x.Name), 200), texts, x.AttackReview, "MITRE ATT&CK", x.URL)
	}
	s.Blocks = []Block{t}
	if len(t.Rows) == 0 {
		s.Empty, s.Note = true, ""
		s.Blocks = []Block{say("No hint with a source is known for this flaw yet.")}
	}
	return s
}

func (b *builder) briefLinks() Section {
	x := b.doc.Brief
	s := Section{Note: "Links that " + cmp.Or(vis(x.From, 60), "your team") + " has added."}
	left := ""
	if x.LinksLeftOut > 0 {
		left = count(x.LinksLeftOut, "link") + " " + is(x.LinksLeftOut, "is", "are") + " left out: " + is(x.LinksLeftOut, "its", "their") + " label is stricter than " + string(x.LinksUpTo) + ", or there is none."
	}
	if len(x.Links) == 0 {
		s.Empty, s.Note = true, ""
		s.Blocks = []Block{say("No link can stand in this report." + pre(left))}
		if left == "" {
			s.Blocks = []Block{say("Nobody has added a link for this flaw.")}
		}
		return s
	}
	t := &Table{Cols: []Col{{Head: "Title", Share: 1}, {Head: "Kind", Fit: true}, {Head: "Handling", Fit: true}, {Head: "Day", Fit: true}}}
	for _, l := range x.Links {
		title := cell(strong(vis(l.Title, core.MaxLinkTitle)))
		if link, ok := core.SafeLink(l.URL); ok {
			title = cell(Span{Text: vis(l.Title, core.MaxLinkTitle), Link: link, Style: Strong})
		}
		if l.Owner != "" {
			title = title.and(quiet(vis(l.Owner, 100)))
		}
		day := ""
		if !l.Day.IsZero() {
			day = l.Day.UTC().Format("2 Jan 2006")
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{title, words(upperFirst(string(l.Kind))), cell(Span{Text: string(l.Handling), Style: Whole}), cell(Span{Text: day, Style: Whole})}})
	}
	s.Blocks = []Block{t}
	if left != "" {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(attend(left))})
	}
	return s
}

func pre(s string) string {
	if s == "" {
		return ""
	}
	return " " + s
}

func (b *builder) briefLimits(p func(...Span) Block) Section {
	c := b.doc.Content
	from := "It rests on the last scan of each machine. "
	if c.Known {
		from = "It rests on the last scan of each machine and on content version " + num64(c.Version) + ". "
	}
	inside := strong("The software inside of containers is not in it.")
	if n := b.doc.Machines.Containers; n > 0 {
		inside.Text = "Containers run, or may run, on " + count(n, "checked machine") + ", and the software inside of them is not in it."
	}
	return Section{Key: core.SectionLimits, Name: "What this report cannot tell", Blocks: []Block{
		p(strong("That no source names an attack does not mean that there was none."), plain(" What is known comes from the sources named above, on the days named above. A source that sees an attack tomorrow is not in here.")),
		p(plain(from), strong("A machine that was not checked is not a machine without the flaw."), plain(" Whether one of the machines was attacked is not in this report: "+brand.Name+" reads versions and settings, and no logs.")),
		p(inside, plain(" A scan of a machine looks at the machine. A container that was added as a machine of its own is checked there.")),
		p(plain("This report is frozen. It shows the state of " + b.longDay(b.doc.AsOf) + " and does not change. It is not a certificate, not an attestation and not a statement of compliance with any standard.")),
	}}
}
