package page

import (
	"fmt"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
)

// Front is the first page as the design draws it: a head in the colour of the
// brand with the answer as its title, then four facts about the data, then the
// sections.
type Front struct {
	// Kick stands above the answer: what this is. Says is the answer, or the
	// title of the report when nobody asked for one.
	Kick, Says string
	More       []Span
	Dots       *Dots
	// Short are the four facts, Left what else the first section says about the
	// report. They stand in place of that section.
	Short []Short
	Left  []Fact
	// Sections are those of the page without what stands above them.
	Sections []Section
}

// Also is what else is known about the report, in one small paragraph.
func (f Front) Also() (out []Span) {
	for i, x := range f.Left {
		if i > 0 {
			out = append(out, plain(".  "))
		}
		out = append(out, strong(x.Name+": "))
		for _, s := range x.Text {
			s.Style |= Quiet
			out = append(out, s)
		}
	}
	return out
}

// Dots are machines, one dot for each. The parts follow each other.
type Dots struct{ Parts []DotPart }

// DotPart are the machines of one kind.
type DotPart struct {
	Fill Fill
	N    int
	Text string
}

// Limits of the dots. More of them would fill the page.
const (
	mostDots = 640
	// DotRow is how many stand side by side.
	DotRow = 64
)

// Short is one of the four facts about the data. Of are the facts of the first
// section that it says in fewer words.
type Short struct {
	Name, Value string
	Text        []Span
	Of          []string
}

// answers are the sections whose sentence stands in the head.
var answers = []string{"answer", "plan_summary"}

// Front puts the first page together.
func (p *Page) Front() Front {
	f := Front{Kick: strings.TrimSuffix(p.Subtitle, "."), Says: p.Title, Dots: p.Dots, Short: p.Short}
	answer, more := p.Says, p.More
	done := p.Own || answer != ""
	for _, s := range p.Sections {
		if facts, ok := first[Facts](s.Blocks); ok && s.Key == core.SectionAbout && len(f.Short) > 0 {
			for _, x := range facts.Items {
				if !slices.ContainsFunc(f.Short, func(y Short) bool { return slices.Contains(y.Of, x.Name) }) {
					f.Left = append(f.Left, x)
				}
			}
			continue
		}
		if s.Key == "intro" || done {
			f.Sections = append(f.Sections, s)
			continue
		}
		done = true // only the first section with results
		if a, ok := first[Answer](s.Blocks); ok && slices.Contains(answers, s.Key) {
			answer, s.Blocks = a.Text, s.Blocks[1:]
			if l, ok := first[Para](s.Blocks); ok && l.Look == Lead {
				more, s.Blocks = l.Spans, s.Blocks[1:]
			}
			if _, ok := first[Figures](s.Blocks); ok {
				s.Name = "In numbers"
			}
			if len(s.Blocks) == 0 {
				continue
			}
		}
		f.Sections = append(f.Sections, s)
	}
	if answer != "" {
		f.Kick, f.Says, f.More = strings.TrimSuffix(p.Title+". "+f.Kick, ". "), answer, more
	}
	return f
}

// Compact puts the line of the management report beside the sum of the period,
// where a page is short: on paper the report has two of them.
func Compact(list []Section) []Section {
	i := slices.IndexFunc(list, func(s Section) bool { return s.Key == "trend" })
	if i < 0 || i+1 >= len(list) || list[i+1].Key != "period_flow" {
		return list
	}
	line, sum := list[i], list[i+1]
	_, chart := first[*Chart](line.Blocks)
	halves, ok := first[Columns](sum.Blocks)
	if !chart || !ok || len(sum.Blocks) > 1 || len(halves.Left) == 0 {
		return list
	}
	head, _ := halves.Left[0].(Heading)
	right := append([]Block{Heading{sum.Name + ". " + head.Text}}, halves.Left[1:]...)
	remark := Para{Look: Small, Spans: text(quiet(sum.Note))}
	inTime := halves.Right
	if p, ok := inTime[len(inTime)-1].(Para); ok && p.Look == Small { // the rule goes where there is room
		inTime = inTime[:len(inTime)-1]
		remark.Spans = append(append(remark.Spans, quiet(" ")), p.Spans...)
	}
	right = append(right, remark)
	line.Blocks = []Block{Columns{Left: append(slices.Clone(line.Blocks), inTime...), Right: right}}
	out := append(slices.Clone(list[:i]), line)
	out = append(out, list[i+2:]...)
	if last := &out[len(out)-1]; last.Key == core.SectionLimits && len(last.Blocks) == 4 {
		b := last.Blocks // the first and the last are as long as the two between them
		last.Blocks = []Block{Columns{Left: []Block{b[0], b[3]}, Right: []Block{b[1], b[2]}}}
	}
	return out
}

func first[T Block](list []Block) (x T, ok bool) {
	if len(list) > 0 {
		x, ok = list[0].(T)
	}
	return x, ok
}

// Label is the label of the traffic light protocol that the handling of a report
// begins with, in the colour that the protocol gives it, and "" without one. It
// stands on black.
func (p *Page) Label() (label, colour string) {
	word, _, _ := strings.Cut(p.Handling, " ")
	switch core.Handling(strings.ToUpper(strings.TrimRight(word, ".,:;"))) {
	case core.TLPAmberStrict, core.TLPAmber:
		colour = "#ffc000"
	case core.TLPGreen:
		colour = "#33ff00"
	case core.TLPClear:
		colour = "#ffffff"
	default:
		return "", ""
	}
	return strings.ToUpper(strings.TrimRight(word, ".,:;")), colour
}

// short makes the four facts: what the report covers, the time that it shows,
// how much was checked, and with which content.
func (b *builder) short() []Short {
	d, m, c := b.doc, b.doc.Machines, b.doc.Content
	scope, rest, _ := strings.Cut(b.scope(), ". ")
	covers := Short{Name: "Covers", Value: scope, Text: text(plain(count(m.InScope, "machine"))), Of: []string{"Scope"}}
	if name, more, ok := strings.Cut(scope, ", all verdicts"); ok {
		covers.Value = name
		if more != ", all priorities" {
			covers.Text = append(covers.Text, plain(", all verdicts"+more))
		}
	}
	if rest != "" {
		covers.Text = append(covers.Text, plain(". "+rest))
	}
	day, clock := b.longDay(d.AsOf), b.clock(d.AsOf)
	shows := Short{Name: "Shows", Value: day, Text: text(plain(strings.TrimPrefix(clock, day+", "))), Of: []string{"State of", "Period", "Clock"}}
	if d.Period != nil {
		shows.Value = b.span()
		if b.longDay(b.lastDay()) == day {
			clock = "the last day, " + strings.TrimPrefix(clock, day+", ")
		}
		shows.Text = text(plain(count(b.periodDays(), "day") + ". State of " + clock))
	}
	if says := b.clockDoubt(); says != "" {
		shows.Text = append(shows.Text, plain(". "), attend(says))
	}
	checked := Short{Name: "Checked", Value: num(m.Checked) + " of " + num(m.InScope), Of: []string{"Machines"}}
	if _, says, ok := strings.Cut(b.machineSentence(), " checked"); ok {
		says = strings.TrimPrefix(strings.TrimPrefix(says, ", "), ". ")
		look := plain
		if m.NotChecked() > 0 {
			look = attend
		}
		if says == "" {
			says = "Each one, by a scan of the last days"
			if m.InScope == 1 {
				says = "By a scan of the last days"
			}
		}
		checked.Text = text(look(upperFirst(says)))
	} else {
		checked.Value, checked.Text = "None", text(attend("No machine matches the scope"))
	}
	content := Short{Name: "Content", Value: "None", Text: b.contentSentence(), Of: []string{"Detections"}}
	if c.Known {
		content.Value = num64(c.Version)
		if !c.GeneratedAt.IsZero() {
			content.Value += ", " + b.age(c.GeneratedAt)
		}
		content.Text = nil
		if c.Stale {
			content.Text = append(content.Text, attend("Out of date. "))
		}
		skipped := "none skipped"
		if c.Skipped > 0 {
			skipped = num(c.Skipped) + " skipped"
		}
		content.Text = append(content.Text, plain(count(c.Loaded, "detection")+" loaded, "+skipped))
	}
	return []Short{covers, shows, checked, content}
}

// head is the answer of a type that has no section for one.
func (b *builder) head() (says string, more []Span) {
	d := b.doc
	switch d.Type {
	case core.ReportTechnical:
		kind := b.kind
		b.kind = core.ReportExecutive
		blocks := b.answer().Blocks
		b.kind = kind
		a, _ := first[Answer](blocks)
		if l, ok := first[Para](blocks[1:]); ok {
			more = l.Spans
		}
		return a.Text, more
	case core.ReportEvidence:
		if e := d.Evidence; e != nil {
			says = "The pack holds " + count(e.Findings, "finding") + " and " + count(d.Machines.InScope, "machine") + " of the period."
			return says, text(plain("The pack shows what the console recorded. Whether that is enough for an audit is the decision of the auditor."))
		}
	}
	return "", nil
}

// dots are the machines in the head of the management report.
func (b *builder) dots() *Dots {
	m, f := b.doc.Machines, b.doc.Findings
	if b.doc.Type != core.ReportExecutive || f.UsedFlaws == 0 || m.InScope > mostDots {
		return nil
	}
	out := &Dots{}
	add := func(fill Fill, n int, what string) {
		if n > 0 {
			out.Parts = append(out.Parts, DotPart{fill, n, what})
		}
	}
	// Each machine is in one part. One that has such a flaw and was not checked is among the
	// first two, and one that is switched off was not checked either.
	lost := max(min(m.InScope-m.Checked-f.UsedLost, m.InScope-f.UsedOn), 0)
	add(FillExposed, f.UsedProven, "open to attack")
	add(FillVersion, f.UsedOn-f.UsedProven, "old version")
	add(FillOther, m.InScope-f.UsedOn-lost, "others")
	add(FillAttend, lost, "not checked")
	return out
}

// Says describes the dots in words.
func (d *Dots) Says() string {
	var parts []string
	for _, p := range d.Parts {
		parts = append(parts, num(p.N)+" "+p.Text)
	}
	return "Machines: " + strings.Join(parts, ", ")
}

// ---------- what somebody should decide ----------

// decide asks for decisions by the rules, or with the words of a person.
func (b *builder) decide(own string) Section {
	if list := paragraphs(own); len(list) > 0 {
		a := Asks{Foot: "Written by the sender of this report. No scan says this."}
		for _, x := range list {
			a.Items = append(a.Items, AskItem{Why: x})
		}
		return Section{Blocks: []Block{a}}
	}
	if b.nobodyLooked() {
		return Section{Blocks: []Block{say("No machine was checked, so nobody knows what there is to decide. The first step is to let the scans in.")}}
	}
	a := Asks{Foot: "Chosen by fixed rules from the numbers of this report. Nobody has changed the text."}
	for _, x := range b.doc.Asks {
		a.Items = append(a.Items, b.ask(x))
	}
	if len(a.Items) == 0 {
		return Section{Blocks: []Block{say("By the fixed rules there is nothing to decide: no exposed machine is without an owner, no exposed finding is past its due date, and no machine of an owner was left out.")}}
	}
	return Section{Blocks: []Block{a}}
}

func (b *builder) ask(x frozen.Ask) AskItem {
	who := vis(x.Owner, 60)
	switch x.Kind {
	case frozen.AskOwner:
		since := ""
		if !x.Since.IsZero() {
			since = " since " + b.local(x.Since).Format("January 2006")
		}
		return AskItem{"Name an owner", "for " + count(x.Machines, "machine") + " that nobody is responsible for. " + is(x.Machines, "It is", "They are") + " open to attack" + since + "."}
	case frozen.AskDate:
		var parts []string
		if x.Machines > 0 {
			parts = append(parts, fewWords(x.Machines)+" "+is(x.Machines, "machine is", "machines are")+" open through a flaw that attackers use")
		}
		if x.Late > 0 {
			parts = append(parts, count(x.Late, "exposed finding")+" "+is(x.Late, "is", "are")+" past the due date")
		}
		return AskItem{"Ask " + who + " for a date.", upperFirst(strings.Join(parts, ", and ")) + "."}
	}
	which := fmt.Sprintf("%s of their %s %s", num(x.Machines), count(x.Of, "machine"), is(x.Machines, "was", "were"))
	if x.Of == 1 {
		which = "Their only machine was"
	}
	switch x.Why {
	case frozen.Late:
		return AskItem{"Ask " + who + " to start the scans again.", which + " not checked for more than " + count(core.FreshDays, "day") + ", so nobody can say what is open there."}
	case frozen.Never:
		return AskItem{"Ask " + who + " for the first scan.", which + " never checked, so nobody can say what is open there."}
	}
	return AskItem{"Give " + who + " the time to repair the access.", which + " not checked, so nobody can say what is open there."}
}
