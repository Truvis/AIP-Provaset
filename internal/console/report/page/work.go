package page

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// The reports of design A: one row for each thing to fix, in the words of the pages. Every
// builder here reads frozen.Work and nothing else, and says one thing in one place. No
// sentence explains what a number does not mean.

// plainPage puts the whole report together.
func (b *builder) plainPage() *Page {
	d := b.doc
	p := &Page{Plain: true, Title: vis(d.Title, core.MaxReportTitle), Cover: paragraphs(d.CoverNote), Handling: vis(d.Handling, 200), Number: Number(d.ID), Footer: vis(d.Brand.Footer, 200), Brand: b.brand(),
		Date: b.longDay(d.AsOf), State: b.clock(d.AsOf), Subtitle: core.ReportTypeLabel(d.Type)}
	if d.Owner != "" {
		p.Title += ", " + vis(d.Owner, 100)
	} else if d.NoOwner {
		p.Title += ", " + core.NoOwnerLabel
	}
	says, more := b.headline()
	p.Says, p.More = says, more
	if intro := strings.TrimSpace(d.Intro); intro != "" {
		sec := Section{Key: "intro", Name: "From the sender"}
		for _, x := range paragraphs(intro) {
			sec.Blocks = append(sec.Blocks, say(x))
		}
		p.Sections = append(p.Sections, sec)
	}
	if !b.nothingRead() || d.Type == core.ReportLists {
		for _, name := range d.Sections {
			b.own.rows, b.own.total = 0, 0
			for _, s := range b.part(name) {
				if len(s.Blocks) == 0 {
					continue
				}
				if s.Key = name; s.Name == "" {
					s.Name = titleOfPart(d.Type, name)
				}
				s.Rows, s.Total = b.own.rows, b.own.total
				p.Sections = append(p.Sections, s)
			}
		}
	} else if s := b.partMissed(); len(s.Blocks) > 0 {
		s.Key, s.Name = core.PartMissed, titleOfPart(core.ReportManagement, core.PartMissed)
		p.Sections = append(p.Sections, s)
	}
	p.Source = b.source2()
	p.Short = []Short{{Name: "Machines", Value: num(d.Work.Scanned) + " of " + num(len(d.MachineList)) + " scanned"}, {Name: "State of", Value: b.longDay(d.AsOf), Text: text(plain(strings.TrimPrefix(p.State, p.Date+", ")))}}
	if c := d.Content; c.Known {
		p.Short = append(p.Short, Short{Name: "Content", Value: num64(c.Version), Text: text(plain("of " + b.longDay(c.GeneratedAt)))})
	}
	if d.Made.By != "" {
		p.Short = append(p.Short, Short{Name: "Made by", Value: vis(d.Made.By, 100)})
	}
	for _, s := range p.Sections {
		p.Outline = append(p.Outline, Outlined{s.Key, s.Name, s.Rows, s.Total})
	}
	p.Rows, p.TotalRows = b.rows, b.total
	return p
}

func titleOfPart(t core.ReportType, name string) string {
	for _, s := range core.ReportSections(t) {
		if s.Name == name {
			return s.Title
		}
	}
	return ""
}

// nothingRead reports whether no machine of the report was ever read: then there are no
// numbers, and a zero would look like good news.
func (b *builder) nothingRead() bool {
	w := b.doc.Work
	return w.Scanned == 0 && !slices.ContainsFunc(b.doc.MachineList, func(m frozen.Machine) bool { return !m.LastGood.IsZero() })
}

// noNumbers reports whether the numbers of a machine are no answer: it was never read, or the last
// scan did not read it and nothing is known to be open. A zero would look like good news. The
// page of the machines shows no number either.
func noNumbers(x frozen.WorkMachine, m frozen.Machine) bool {
	return m.LastGood.IsZero() || x.State != frozen.WorkScanned && x.Severities.Total()+x.Waiting == 0
}

// part builds one of the contents.
func (b *builder) part(name string) []Section {
	one := func(s Section) []Section { return []Section{s} }
	switch name {
	case core.PartTotals:
		return one(b.partTotals())
	case core.PartTrend:
		return one(b.partTrend())
	case core.PartDecide:
		return one(b.partDecide())
	case core.PartFirst:
		return one(b.partFirst())
	case core.PartApplies:
		if b.doc.Type == core.ReportThing {
			return one(b.partHosts())
		}
		return one(b.partApplies())
	case core.PartMissed:
		return one(b.partMissed())
	case core.PartRisk:
		return one(b.partRisk())
	case core.PartWho:
		return one(b.partWho())
	case core.PartDates:
		return one(b.partDates())
	case core.PartAccepted:
		return one(b.partAccepted())
	case core.PartTasks:
		return one(b.partTasks())
	case core.PartSteps:
		switch b.doc.Type {
		case core.ReportThing:
			return one(b.partFix())
		case core.ReportFlaw:
			return one(b.partFlawSteps())
		}
		return nil // they stand below each task
	case core.PartWaiting:
		return one(b.partWaiting())
	case core.PartOpen:
		return one(b.partOpen())
	case core.PartSoftware:
		return one(b.partSoftware())
	case core.PartServices:
		return one(b.partServices())
	case core.PartFixed:
		return one(b.partFixed())
	case core.PartBack:
		return one(b.partBack())
	case core.PartCVEs:
		return one(b.partCVEs())
	case core.PartMachines:
		if b.doc.Type == core.ReportFlaw {
			return one(b.partFlawMachines())
		}
		return one(b.partMachines())
	case core.PartAttacks:
		s := b.briefAttacks()
		s.Note = ""
		if t := b.briefTraces(); !t.Empty {
			s.Blocks = append(s.Blocks, Heading{"Where to look for traces"})
			s.Blocks = append(s.Blocks, t.Blocks...)
		}
		return one(s)
	case core.PartScans:
		return one(b.partScans())
	case core.PartChecks:
		return one(b.partChecks())
	case core.PartLinks:
		s := b.briefLinks()
		s.Note = ""
		if s.Empty && b.doc.Brief.LinksLeftOut == 0 {
			return nil
		}
		return one(s)
	}
	return nil
}

// ---------- the head ----------

// vulns writes "1 vulnerability" and "2 vulnerabilities".
func vulns(n int) string { return count(n, "vulnerability") }

// headline is the answer of the report with what stands behind it.
func (b *builder) headline() (string, []Span) {
	d, w := b.doc, b.doc.Work
	all := len(d.MachineList)
	var more []string
	add := func(s string) {
		if s != "" {
			more = append(more, s)
		}
	}
	done := func(says string) (string, []Span) { return says, text(plain(strings.Join(more, " "))) }
	if all == 0 {
		return "No machine belongs to this report", nil
	}
	if b.nothingRead() {
		says := "No machine was scanned"
		if all == 1 {
			says = vis(d.MachineList[0].Name, 100) + " was not scanned"
		}
		add("Nobody knows what is open.")
		return done(says)
	}
	n := w.Numbers
	switch d.Type {
	case core.ReportWork:
		return b.workHead()
	case core.ReportMachine:
		return b.machineHead()
	case core.ReportProof:
		return b.proofHead()
	case core.ReportThing:
		return b.thingHead()
	case core.ReportFlaw:
		return b.flawHead()
	case core.ReportLists:
		says := vulns(n.ToFix) + " to fix on " + count(all, "machine")
		if n.ToFix == 0 {
			says = b.nothingToFix()
		}
		add(b.filterWords())
		add(b.personWords())
		add(b.waitingToo())
		add(b.scannedWords())
		return done(says)
	}
	// What can be fixed and what waits are both open. So the number of those to fix is never
	// called the number of the open ones, and "none is critical" counts both. What nobody has rated
	// can be critical, so it is said in the place of it.
	says := vulns(n.ToFix) + " to fix"
	switch c := n.Severities.Critical; {
	case n.ToFix == 0:
		says = b.nothingToFix()
	case len(w.Severities) > 0:
	case c > 0:
		says = num(c) + " critical " + is(c, "vulnerability", "vulnerabilities") + " to fix"
		if x := n.Severities.NotRated; x > 0 {
			says += ", " + num(x) + " " + is(x, "is", "are") + " not rated"
		}
	case n.Severities.NotRated > 0:
		says += is(n.ToFix, ", and it is not rated", ", "+num(n.Severities.NotRated)+" "+is(n.Severities.NotRated, "is", "are")+" not rated")
	case n.WaitingBy.Critical+n.WaitingBy.NotRated == 0:
		says += is(n.ToFix, ", and it is not critical", ", none is critical")
	}
	add(b.filterWords())
	if n.ToFix > 0 {
		if missing := b.attacksMissing(); missing != "" && n.Attacked > 0 {
			add(num(n.Attacked) + " of " + num(n.ToFix) + " " + is(n.Attacked, "is", "are") + " used in attacks, and there can be more: " + core.AttacksMissingText(d.Content.AttacksMissing) + ".")
		} else if missing != "" {
			add(missing)
		} else if n.ToFix == 1 {
			add(is(n.Attacked, "It is used in attacks.", "It is not known to be used in attacks."))
		} else {
			add(num(n.Attacked) + " of " + num(n.ToFix) + " " + is(n.Attacked, "is", "are") + " used in attacks.")
		}
		if n.Late > 0 {
			add(num(n.Late) + " " + is(n.Late, "is", "are") + " late.")
		}
	}
	add(b.trendWords())
	add(b.waitingToo())
	add(b.scannedWords())
	if w := d.Work.Containers; w > 0 && n.ToFix == 0 { // "nothing" is no answer for what runs in them
		add("Containers on " + count(w, "machine") + " were not scanned.")
	}
	return done(says)
}

// waitingWords is "8 packages wait for an update from Debian." Without one maker for all of them
// it says no more than that no update is known, as the pages do.
func (b *builder) waitingWords(n int) string {
	from := b.doc.Work.WaitsFor
	if from == "" {
		return is(n, "1 package has no known update.", num(n)+" packages have no known update.")
	}
	return is(n, "1 package waits for an update", num(n)+" packages wait for an update") + " from " + from + "."
}

// waitingToo is what the head of every report says about what waits for its maker. It is open
// too, and whoever reads a head alone has to learn of a critical one.
func (b *builder) waitingToo() string {
	w := b.doc.Work
	n := w.Numbers.Waiting
	if n == 0 {
		return ""
	}
	critical, attacked := w.Numbers.WaitingBy.Critical, w.WaitsAttacked
	if b.doc.Content.AttacksMissing != "" {
		attacked = 0 // nobody knows
	}
	var parts []string
	if n == 1 {
		if critical > 0 {
			parts = append(parts, "critical")
		}
		if attacked > 0 {
			parts = append(parts, "used in attacks")
		}
		if len(parts) == 0 {
			return b.waitingWords(n)
		}
		return b.waitingWords(n) + " It is " + list(parts) + "."
	}
	if critical > 0 {
		parts = append(parts, num(critical)+" of them critical")
	}
	if attacked > 0 {
		parts = append(parts, num(attacked)+is(btoi(critical > 0), "", " of them")+" used in attacks")
	}
	if len(parts) == 0 {
		return b.waitingWords(n)
	}
	return strings.TrimSuffix(b.waitingWords(n), ".") + ", " + list(parts) + "."
}

// attacksMissing says that nobody knows what attackers use, "" when somebody does.
func (b *builder) attacksMissing() string {
	if missing := core.AttacksMissingText(b.doc.Content.AttacksMissing); missing != "" {
		return "Whether attackers use one of them is not known: " + missing + "."
	}
	return ""
}

// nothingToFix is good news only when every machine was read and compared, and when nothing
// waits for its maker.
func (b *builder) nothingToFix() string {
	w, all := b.doc.Work, len(b.doc.MachineList)
	yet := ""
	if w.Numbers.Waiting > 0 {
		yet = " yet"
	}
	switch {
	case w.Scanned == 0 && w.NotCompared > 0:
		return "Nothing could be compared"
	case w.Scanned == 0 && w.Paused == all:
		return is(all, "The machine is paused", "All machines are paused")
	case w.Scanned == 0:
		return is(all, "The machine was not scanned", "No machine was scanned")
	case w.Filtered() && yet != "":
		return "Nothing of this can be fixed yet"
	case w.Filtered():
		return "Nothing of this is open"
	case w.Scanned < all:
		return "Nothing to fix" + yet + " on " + num(w.Scanned) + " of " + count(all, "machine")
	}
	return "Nothing to fix" + yet
}

// scannedWords says how many machines the numbers are about. Whoever reads a number has to
// see it.
func (b *builder) scannedWords() string {
	w, all := b.doc.Work, len(b.doc.MachineList)
	if all == 1 {
		switch b.doc.Work.Machines[0].State {
		case frozen.WorkScanned:
			return "The machine was scanned."
		case frozen.WorkNotCompared:
			return "The machine was scanned, and nothing could be compared."
		case frozen.WorkPaused:
			return "The machine is paused."
		}
		return "The machine was not scanned."
	}
	out := "All " + num(all) + " machines were scanned."
	if w.Scanned+w.NotCompared < all {
		out = num(w.Scanned+w.NotCompared) + " of " + num(all) + " machines were scanned."
		if w.Paused > 0 {
			out = strings.TrimSuffix(out, ".") + ", " + num(w.Paused) + " " + is(w.Paused, "is", "are") + " paused."
		}
	}
	if w.NotCompared > 0 {
		out += " " + num(w.NotCompared) + " could not be compared."
	}
	return out
}

// trendWords says whether it gets better.
func (b *builder) trendWords() string {
	w := b.doc.Work.Weeks
	if len(w) < 2 {
		return ""
	}
	then, now := w[0].Severities.Total(), w[len(w)-1].Severities.Total()
	if then+now == 0 {
		return ""
	}
	when := count(len(w)-1, "week") + " ago"
	switch {
	case then == now:
		return upperFirst(when) + " there were as many."
	case now < then:
		return "It gets better: " + when + " there " + is(then, "was", "were") + " " + num(then) + "."
	}
	return "It gets worse: " + when + " there " + is(then, "was", "were") + " " + num(then) + "."
}

// filterWords names what the report is limited to.
func (b *builder) filterWords() string {
	w := b.doc.Work
	var parts []string
	for _, l := range w.Severities {
		parts = append(parts, strings.ToLower(rating(l)))
	}
	out := ""
	if len(parts) > 0 {
		out = "Only " + list(parts)
	}
	if w.Attacked {
		out = strings.TrimPrefix(out+", used in attacks", ", ")
	}
	if w.Late {
		out = strings.TrimPrefix(out+", late", ", ")
	}
	parts = nil
	for _, k := range w.Kinds {
		parts = append(parts, lowerFirst(k.ToDo()))
	}
	if len(parts) > 0 {
		out = strings.TrimPrefix(out+", "+list(parts), ", ")
	}
	parts = nil
	for _, a := range w.Answers {
		parts = append(parts, "\u201c"+a.Word()+"\u201d")
	}
	if len(parts) > 0 {
		out = strings.TrimPrefix(out+", applies: "+list(parts), ", ")
	}
	if out == "" {
		return ""
	}
	return upperFirst(out) + "."
}

func (b *builder) personWords() string {
	switch who := b.doc.Work.Person; who {
	case "":
		return ""
	case "Nobody":
		return "Only what nobody has."
	default:
		return "Only what " + vis(who, 80) + " has."
	}
}

func (b *builder) workHead() (string, []Span) {
	w := b.doc.Work
	n := w.Numbers
	people, teams, free, soon := 0, 0, 0, 0
	for _, x := range w.People {
		switch {
		case x.Assignee.Nobody():
			free = x.Things
		case x.Assignee.Team != nil:
			teams++
		default:
			people++
		}
	}
	end := b.doc.AsOf.AddDate(0, 0, 7)
	for _, r := range w.Rows {
		if r.DueAt.After(b.doc.AsOf) && !r.DueAt.After(end) {
			soon++
		}
	}
	says := count(n.ToFix, "task")
	switch {
	case n.ToFix == 0:
		says = b.nothingToFix()
	case w.Person == "Nobody":
		says += is(n.ToFix, " that nobody has", " that nobody has")
	case w.Person != "":
		says += " for " + vis(w.Person, 80)
	case people+teams == 0:
		says += ", and nobody has " + is(n.ToFix, "it", "them")
	default:
		var who []string
		if people > 0 {
			who = append(who, is(people, "1 person", num(people)+" people"))
		}
		if teams > 0 {
			who = append(who, count(teams, "team"))
		}
		says += " for " + list(who)
	}
	var more []string
	if f := b.filterWords(); f != "" {
		more = append(more, f)
	}
	if n.ToFix > 0 {
		late := "Nothing is late"
		switch {
		case n.Late > 0:
			late = num(n.Late) + " " + is(n.Late, "is", "are") + " late"
		case w.NoDates:
			late = "No due dates are set"
		}
		if soon > 0 && !w.Short {
			late += ", " + num(soon) + is(n.Late, " more", " more") + " due until " + b.local(end).Format("2 January")
			if n.Late == 0 {
				late = strings.Replace(late, " more due", " due", 1)
			}
		}
		more = append(more, late+".")
		if free > 0 && people+teams > 0 && w.Person == "" {
			more = append(more, "Nobody has "+num(free)+" yet.")
		}
	}
	if x := b.waitingToo(); x != "" {
		more = append(more, x)
	}
	return says, text(plain(strings.Join(append(more, b.scannedWords()), " ")))
}

func (b *builder) machineHead() (string, []Span) {
	w, m := b.doc.Work, b.doc.MachineList[0]
	x := w.Machines[0]
	var about []string
	for _, s := range []string{shortOS(m.OS), vis(m.Address, 100), vis(m.Owner, 80)} {
		if s != "" {
			about = append(about, s)
		}
	}
	more := strings.Join(about, ", ")
	if more != "" {
		more += ". "
	}
	switch x.State {
	case frozen.WorkScanned, frozen.WorkNotCompared:
		more += "Scanned " + b.moment(m.LastGood) + ". "
		if x.State == frozen.WorkNotCompared {
			more += "Nothing could be compared. "
		}
	case frozen.WorkPaused:
		more += "Paused, scanned last " + b.moment(m.LastGood) + ". "
	default:
		more += troubleWords(x.Trouble) + ". Scanned last " + b.moment(m.LastGood) + ". "
	}
	n := w.Numbers
	switch {
	case n.ToFix > 0:
		more += num(n.ToFix) + " to fix"
	case n.Waiting > 0:
		more += "Nothing to fix yet"
	case x.State == frozen.WorkScanned && w.Filtered():
		more += "Nothing of this is open"
	case x.State == frozen.WorkScanned:
		more += "Nothing to fix"
	default:
		more += "Nothing is known to be open"
	}
	more += "."
	for _, x := range []string{b.waitingToo(), b.filterWords()} {
		if x != "" {
			more += " " + x
		}
	}
	return vis(m.Name, 200), text(plain(more))
}

// beforeScans reports whether the time of a proof was over before the first scan.
func (b *builder) beforeScans() bool {
	p, first := b.doc.Period, b.doc.Work.FirstScan
	return p != nil && first != "" && !first.Time().Before(p.To)
}

// proofHead counts what is fixed everywhere apart from what is fixed on a part of its machines.
// The first number is the one of the status "Fixed" on the page.
func (b *builder) proofHead() (string, []Span) {
	w := b.doc.Work
	span := b.span()
	if b.beforeScans() {
		return "Nobody scanned in this time", text(plain(upperFirst(span) + ". The first scan was on " + b.longDay(w.FirstScan.Time()) + "."))
	}
	whole, part, open, unread := 0, 0, 0, false
	for _, x := range w.Fixed {
		if x.Everywhere() {
			whole++
		} else {
			part++
		}
		open += btoi(x.Left > 0)
		for _, on := range x.On {
			unread = unread || on.Version == ""
		}
	}
	on := " on a part of " + is(part, "its", "their") + " machines"
	says := vulns(whole) + " " + is(whole, "was", "were") + " fixed"
	more := []string{upperFirst(span) + "."}
	switch {
	case whole+part == 0:
		says = "Nothing was fixed in this time"
	case whole == 0:
		says = vulns(part) + " " + is(part, "was", "were") + " fixed" + on
	case part > 0:
		says += " everywhere, " + num(part) + on
	}
	if whole+part > 0 {
		how := is(whole+part, "A scan read the repaired version.", "A scan read each repaired version.")
		if unread { // a package that is gone has none
			how = is(whole+part, "A scan checked it.", "A scan checked each of them.")
		}
		more = append(more, how)
	}
	if p := b.doc.Period; p != nil && w.FirstScan != "" && w.FirstScan.Time().After(p.From) {
		more = append(more, "The first scan was on "+b.longDay(w.FirstScan.Time())+".")
	}
	back := 0
	for _, x := range w.Back {
		if x.Open {
			back++
		}
	}
	if back > 0 {
		more = append(more, num(back)+" "+is(back, "is", "are")+" open again.")
	}
	if t := w.Numbers.ToFix; t > 0 {
		these := ""
		switch {
		case open > 0 && open == part:
			these = ", " + is(open, "this one", "these "+num(open)) + " among them"
		case open > 0:
			these = ", " + num(open) + " of these among them"
		}
		more = append(more, num(t)+" "+is(t, "is", "are")+" still to fix"+these+".")
	}
	if x := b.waitingToo(); x != "" {
		more = append(more, x)
	}
	return says, text(plain(strings.Join(append(more, b.scannedWords()), " ")))
}

func (b *builder) thingHead() (string, []Span) {
	w := b.doc.Work
	if w.Thing == nil {
		return "This vulnerability is fixed", text(plain("No machine of this report has it any more. " + b.scannedWords()))
	}
	r := w.Thing.Row
	more := []Span{plain(rating(r.Severity) + ". ")}
	if r.NotReviewed() {
		more = append(more, Span{Text: "Not reviewed. ", Style: Strong})
	}
	if r.Attacked {
		more = append(more, Span{Text: "Used in attacks. ", Style: Strong})
	}
	t := "On " + b.places(r, 3) + ". " + cveWords(r)
	if late := b.dueWords(r); late != "" {
		t += " " + late
	}
	return vis(r.Title, 200), append(more, plain(t))
}

// cveWords says how many CVEs there are, and how many of them apply.
func cveWords(r core.VulnRow) string {
	n := r.CVEs.Total()
	if n == 0 {
		return ""
	}
	out := count(n, "CVE")
	if a := r.Applied(); a > 0 && a < n {
		out += ", " + num(a) + " " + is(a, "applies", "apply") + " here"
	}
	return out + "."
}

func (b *builder) dueWords(r core.VulnRow) string {
	switch {
	case r.DueAt.IsZero():
		return ""
	case r.Late(b.doc.AsOf):
		n := b.doc.DaysBetween(r.DueAt, b.doc.AsOf)
		if n == 0 {
			return "Due today."
		}
		return upperFirst(count(n, "day")) + " late."
	}
	return "Due " + b.day(r.DueAt) + "."
}

func (b *builder) flawHead() (string, []Span) {
	x := b.doc.Brief
	all := x.Have + x.Unknown + x.Clear
	says := x.ID + ": "
	switch {
	case x.Have > 0:
		says += is(x.Have, "1 machine has it", num(x.Have)+" machines have it")
	case x.Unknown > 0:
		says += "no machine is known to have it"
	case all == 1:
		says += "the machine does not have it"
	default:
		says += "none of " + num(all) + " machines has it"
	}
	if x.Unknown > 0 {
		says += ", " + num(x.Unknown) + " not known"
	}
	more := []Span{}
	if t := vis(x.Title, 300); t != "" && t != x.ID {
		more = append(more, plain(strings.TrimSuffix(t, ".")+". "))
	}
	if l := x.Severity.Label; l.Rank() > 0 {
		more = append(more, plain(rating(l)+". "))
	}
	switch {
	case x.Attacks.Answer == core.AttackUsed:
		more = append(more, Span{Text: "Used in attacks. ", Style: Strong})
	case x.Attacks.Missing != "":
		more = append(more, plain("Whether attackers use it is not known. "))
	}
	return says, append(more, plain(b.scannedWords()))
}

// ---------- pieces of a row ----------

func rating(l model.Level) string {
	if l.Rank() <= 0 {
		return "Not rated"
	}
	return upperFirst(string(l))
}

var severityFills = map[model.Level]Fill{model.LevelCritical: FillCritical, model.LevelHigh: FillHigh, model.LevelMedium: FillMedium, model.LevelLow: FillLow, model.LevelInfo: FillInfo}

func badge(l model.Level) Cell {
	f := severityFills[l]
	if f == "" {
		f = FillNotRated
	}
	return Cell{Badge: Badge{rating(l), f}}
}

var answerMarks = map[core.Answer]Mark{core.AnswerYes: MarkYes, core.AnswerNotChecked: MarkNotChecked, core.AnswerOnlyIf: MarkOnlyIf, core.AnswerProtected: MarkProtected, core.AnswerNotInUse: MarkNotInUse}

func answerSpan(a core.Answer) Span {
	s := Span{Text: a.Word(), Mark: answerMarks[a], Style: Whole}
	if a == core.AnswerYes {
		s.Style |= Strong
	}
	return s
}

// answerCell is the answer with its reason below it.
func answerCell(a core.Answer, why string) Cell {
	c := cell(answerSpan(a))
	if why = vis(why, 120); why != "" {
		c = c.and(quiet(why))
	}
	return c
}

// troubleWords says why a machine was not scanned, as the dashboard does.
func troubleWords(t core.Trouble) string {
	return cmp.Or(map[core.Trouble]string{core.TroubleKeyChanged: "Its host key has changed", core.TroubleKeyWaits: "Its host key waits for a yes", core.TroubleNotSetUp: "Not set up yet", core.TroubleNeverScanned: "Waits for its first scan",
		core.TroubleOutdated: "No scan for days", core.TroubleRepaired: "Waits for the next scan", core.TroubleLogin: "Login refused", core.TroubleNoAnswer: "No answer", core.TroubleRefused: "The port is closed", core.TroubleTimeout: "Not finished in time",
		core.TroublePlatform: "This system cannot be read", core.TroubleNoFacts: "Logged in and learned nothing"}[t], "Another problem")
}

// moment is a time after a verb: "today, 14:06", "24 December, 05:00".
func (b *builder) moment(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	l, now := b.local(t), b.local(b.doc.AsOf)
	switch {
	case l.Format(time.DateOnly) == now.Format(time.DateOnly):
		return "today, " + l.Format("15:04")
	case l.Year() != now.Year():
		return l.Format("2 January 2006, 15:04")
	}
	return l.Format("2 January, 15:04")
}

// places names the machines of a row, at most so many, and how many more there are.
func (b *builder) places(r core.VulnRow, most int) string {
	// Those that the page of the vulnerability names, as far as they are enough: a preview has no
	// others, and the file says the same.
	var names []string
	for _, m := range r.Names {
		names = append(names, m.Name)
	}
	if len(names) < min(r.Machines, most+1) && len(r.On) > len(names) {
		names = names[:0]
		for _, m := range r.On {
			names = append(names, m.Name)
		}
	}
	return namesOf(names, max(r.Machines, len(names)), most)
}

// namesOf is "web-01, web-02 and 3 more machines".
func namesOf(names []string, all, most int) string {
	var shown []string
	for _, n := range names[:min(len(names), most)] {
		shown = append(shown, vis(n, 100))
	}
	switch n := all - len(shown); {
	case len(shown) == 0:
		return count(all, "machine")
	case n == 0:
		return list(shown)
	case n == 1 && len(names) > len(shown):
		return list(append(shown, vis(names[len(shown)], 100)))
	default:
		return strings.Join(shown, ", ") + " and " + num(n) + " more"
	}
}

// dueCell is the date of a row at the right.
func (b *builder) dueCell(r core.VulnRow) Cell {
	switch {
	case r.DueAt.IsZero():
		return cell(quiet("No date"))
	case r.Late(b.doc.AsOf):
		if n := b.doc.DaysBetween(r.DueAt, b.doc.AsOf); n > 0 {
			return cell(Span{Text: count(n, "day") + " late", Style: Attend | Strong | Whole})
		}
		return cell(Span{Text: "Today", Style: Strong | Whole})
	}
	return cell(Span{Text: b.day(r.DueAt), Style: Whole})
}

// what is the title of a row with what to do below it.
func (b *builder) what(r core.VulnRow, where bool) Cell {
	c := cell(strong(vis(r.Title, 200)))
	if do := vis(r.Do, 200); where {
		c = c.and(append(text(quiet(do+" on ")), b.placeSpans(r, 3)...)...)
	} else {
		c = c.and(quiet(do))
	}
	var also []Span
	if r.Attacked {
		also = append(also, Span{Text: "Used in attacks", Mark: MarkAttacked, Style: Strong})
	}
	if r.NotReviewed() {
		if len(also) > 0 {
			also = append(also, quiet(", "))
		}
		also = append(also, Span{Text: "Not reviewed", Style: Strong})
	}
	var not []string
	if r.NotChecked > 0 && (len(r.On) > 1 || r.Machines > 1) {
		not = append(not, num(r.NotChecked)+" not scanned")
	}
	if r.Paused > 0 {
		not = append(not, is(btoi(r.Paused == r.Machines), "paused", num(r.Paused)+" paused"))
	}
	if r.Waiting > 0 {
		not = append(not, count(r.Waiting, "CVE")+" "+is(r.Waiting, "waits", "wait")+" for the maker")
	}
	if len(not) > 0 {
		if len(also) > 0 {
			also = append(also, quiet(", "))
		}
		also = append(also, quiet(upperOnce(strings.Join(not, ", "), len(also) == 0)))
	}
	if len(also) > 0 {
		c = c.and(also...)
	}
	return c
}

// placeSpans is places with names that stay on one line, unless they are long.
func (b *builder) placeSpans(r core.VulnRow, most int) (out []Span) {
	return keepNames(b.places(r, most))
}

// keepNames holds every name of a list together. One that is too long for that may be broken
// behind a dot.
func keepNames(s string) (out []Span) {
	for i, w := range strings.Split(s, " ") {
		if i > 0 {
			out = append(out, quiet(" "))
		}
		style := Quiet | Whole
		if len([]rune(w)) > 30 {
			style = Quiet | Loose
		}
		out = append(out, Span{Text: w, Style: style})
	}
	return out
}

// personCell is a name that stays on one line when it is short.
func personCell(name string) Cell {
	s := Span{Text: vis(name, 60)}
	if len([]rune(s.Text)) < 16 {
		s.Style = Whole
	}
	return cell(s)
}

func ownerCell(name string) Cell {
	if name == "" {
		return cell(Span{Text: "No owner", Style: Quiet | Whole})
	}
	return personCell(name)
}

func upperOnce(s string, yes bool) string {
	if yes {
		return upperFirst(s)
	}
	return s
}

// more says how many rows a list leaves out, and which file has them.
func (b *builder) more(shown, all int) []Block {
	if shown >= all {
		return nil
	}
	return []Block{Para{Look: Small, Spans: text(attend(num(shown)+" of "+num(all)+" are shown. "), plain("The Excel file has all of them."))}}
}

// ---------- the contents ----------

// noTotals reports the same about all machines of the report together.
func noTotals(w *frozen.Work) bool {
	return w.Scanned == 0 && w.Numbers.Severities.Total()+w.Numbers.Waiting == 0
}

func (b *builder) partTotals() Section {
	if noTotals(b.doc.Work) {
		return Section{} // the head says it
	}
	if n := b.doc.Work.Numbers; n.ToFix == 0 && n.Waiting > 0 { // five zeros below a critical one that waits look like good news
		return Section{Name: "Waiting for the maker", Blocks: []Block{levelsOf(n.WaitingBy)}}
	}
	return Section{Name: " ", Blocks: []Block{levelsOf(b.doc.Work.Numbers.Severities)}}
}

func levelsOf(c core.SeverityCounts) Levels {
	var f Levels
	for _, l := range []model.Level{model.LevelCritical, model.LevelHigh, model.LevelMedium, model.LevelLow, model.LevelInfo} {
		f = append(f, Level{c.Get(l), rating(l), severityFills[l]})
	}
	if c.NotRated > 0 {
		f = append(f, Level{c.NotRated, "Not rated", FillNotRated})
	}
	return f
}

func (b *builder) partTrend() Section {
	weeks := b.doc.Work.Weeks
	if len(weeks) < 2 || !slices.ContainsFunc(weeks, func(w core.VulnWeek) bool { return w.Severities.Total() > 0 }) {
		return Section{}
	}
	levels := []model.Level{model.LevelCritical, model.LevelHigh, model.LevelMedium, model.LevelLow, model.LevelInfo, model.LevelUnknown}
	n, most := len(weeks), 10
	for _, w := range weeks {
		most = max(most, w.Severities.Total())
	}
	top := float64(most) * 1.16 // room for the number above the highest column
	plot := Plot{Limit: -1, Data: &Data{Unit: "Vulnerabilities", Stacked: true}}
	c := &Chart{}
	for _, l := range levels {
		if l == model.LevelUnknown && !slices.ContainsFunc(weeks, func(w core.VulnWeek) bool { return w.Severities.NotRated > 0 }) {
			continue
		}
		fill := cmp.Or(severityFills[l], FillNotRated)
		s := Series{Name: rating(l), Fill: fill}
		for _, w := range weeks {
			s.Values = append(s.Values, w.Severities.Get(l))
		}
		plot.Data.Series = append(plot.Data.Series, s)
	}
	for i, w := range weeks {
		from, at := 0.0, (float64(i)+.5)/float64(n)
		for _, s := range plot.Data.Series {
			if v := s.Values[i]; v > 0 {
				to := from + float64(v)/top
				plot.Columns = append(plot.Columns, Column{Left: at - .34/float64(n), Right: at + .34/float64(n), From: from, To: to, Fill: s.Fill})
				if i == n-1 && to-from > .085 {
					plot.Ends = append(plot.Ends, End{Y: (from + to) / 2, Strong: num(v), Text: s.Name})
				}
				from = to
			}
		}
		date := b.day(w.Day.Time())
		plot.Data.Names = append(plot.Data.Names, date)
		if i == 0 || i == n-1 {
			plot.Dots = append(plot.Dots, Dot{X: at, Y: from, Text: num(w.Severities.Total())})
		}
		if i == 0 || i == n-1 || i%4 == 0 && i < n-2 {
			c.X = append(c.X, Tick{at, date})
		}
	}
	plot.Y = []Tick{{0, ""}}
	c.Plots = []Plot{plot}
	first, last := weeks[0].Severities.Total(), weeks[n-1].Severities.Total()
	c.Label = fmt.Sprintf("Vulnerabilities to fix by severity, each week: %s on %s, %s on %s.", num(first), b.day(weeks[0].Day.Time()), num(last), b.day(weeks[n-1].Day.Time()))
	return Section{Name: "Vulnerabilities to fix, " + count(n, "week"), Blocks: []Block{c}}
}

// partDecide asks for what only a person can say. Every line follows a fixed rule.
func (b *builder) partDecide() Section {
	w := b.doc.Work
	t := &Table{Name: "What needs a decision", Cols: []Col{{Silent: true, Fit: true}, {Silent: true, Share: 1}}}
	ask := func(do, why string) {
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(strong(num(len(t.Rows) + 1))), cell(strong(do)).and(quiet(why))}})
	}
	for _, x := range w.Asked[:min(len(w.Asked), 3)] {
		why := vis(x.By, 80) + " asks"
		if !x.Until.IsZero() {
			why += " until " + b.longDay(x.Until)
		}
		if x.Text != "" {
			why += ": " + vis(x.Text, 200)
		}
		ask("Accept the risk of "+vis(x.About, 100)+", or say no", why)
	}
	if n := len(w.Asked) - 3; n > 0 {
		ask("Answer "+count(n, "more question"), "They ask whether a risk can be accepted")
	}
	if n := w.Numbers.Late; n > 0 {
		why := ""
		if w.LatestTitle != "" {
			why = "Late the longest: " + vis(w.LatestTitle, 120)
			if days := b.doc.DaysBetween(w.LatestDue, b.doc.AsOf); days > 0 {
				why += ", " + count(days, "day")
			}
		}
		ask("Give "+is(n, "1 late vulnerability", num(n)+" late vulnerabilities")+" time, or accept the risk", why)
	}
	if n := w.Free; n > 0 {
		ask("Name who fixes "+is(n, "1 critical or high vulnerability", num(n)+" critical or high vulnerabilities"), "Nobody has "+is(n, "it", "them"))
	}
	risks, alarms := b.ending()
	if risks+alarms > 0 {
		what := count(risks, "accepted risk")
		if alarms > 0 {
			what = strings.TrimPrefix(is(btoi(risks == 0), "", what+" and ")+count(alarms, "false alarm"), " and ")
		}
		ask("Extend or fix: "+what+" "+is(risks+alarms, "ends", "end")+" within 30 days", "The first one ends on "+b.longDay(b.firstEnd()))
	}
	if n := w.Ended; n > 0 {
		ask("Move "+is(n, "what gets no security fixes any more", num(n)+" things that get no security fixes any more"), "No update will come for "+is(n, "it", "them"))
	}
	// A login, a network or a host key that failed has to be repaired. Of the others nobody
	// knows that anything is broken.
	broken, never, old, repaired := 0, 0, 0, 0
	for _, m := range w.Machines {
		if m.State != frozen.WorkNotScanned {
			continue
		}
		switch m.Trouble {
		case core.TroubleNeverScanned:
			never++
		case core.TroubleOutdated:
			old++
		case core.TroubleRepaired:
			repaired++
		default:
			broken++
		}
	}
	if broken > 0 {
		ask("Let somebody repair the access to "+count(broken, "machine"), "Nobody knows what is open there")
	}
	if n := never + old + repaired; n > 0 {
		why := ""
		switch n {
		case never:
			why = "Nobody has looked there yet"
		case old:
			why = "Nobody has looked there for days"
		case repaired:
			why = "Nobody has looked there since the repair"
		default:
			var parts []string
			for _, x := range []struct {
				n    int
				what string
			}{{never, "never scanned"}, {old, "not scanned for days"}, {repaired, "not scanned since the repair"}} {
				if x.n > 0 {
					parts = append(parts, num(x.n)+" "+x.what)
				}
			}
			why = upperFirst(list(parts))
		}
		ask("Start a scan of "+count(n, "machine"), why)
	}
	if len(t.Rows) == 0 {
		return Section{Blocks: []Block{say("Nothing waits for a decision.")}}
	}
	return Section{Blocks: []Block{t}}
}

// ending counts the decisions that end within 30 days, all of them.
func (b *builder) ending() (risks, alarms int) {
	soon := b.doc.AsOf.AddDate(0, 0, 30)
	for _, x := range b.doc.Work.Decided {
		if x.Until.IsZero() || !x.Until.Before(soon) {
			continue
		}
		if x.Status == core.VulnFalseAlarm {
			alarms++
		} else {
			risks++
		}
	}
	return risks, alarms
}

func (b *builder) firstEnd() time.Time {
	for _, x := range b.doc.Work.Decided { // the first one to end is first
		if !x.Until.IsZero() {
			return x.Until
		}
	}
	return time.Time{}
}

var (
	silentSev  = Col{Head: "Severity", Silent: true, Fit: true}
	silentWhat = Col{Head: "What to fix", Silent: true, Share: 1}
)

func (b *builder) partFirst() Section {
	w := b.doc.Work
	if len(w.Rows) == 0 {
		return Section{Blocks: []Block{say(b.nothingToFix() + ".")}}
	}
	rows := w.Rows[:min(len(w.Rows), 5)]
	t := &Table{Name: "Fix these first", Cols: []Col{silentSev, silentWhat, {Head: "Does it apply", Silent: true, Fit: true}, {Head: "Due", Silent: true, Right: true, Fit: true}}}
	for _, r := range rows {
		t.Rows = append(t.Rows, Row{Cells: []Cell{badge(r.Severity), b.what(r, true), answerCell(r.Answer, ""), b.dueCell(r)}})
	}
	return Section{Blocks: []Block{t}}
}

func (b *builder) partApplies() Section {
	w := b.doc.Work
	if w.Total == 0 {
		return Section{}
	}
	t := &Table{Name: "Does it apply here", Cols: []Col{{Head: "Answer", Silent: true, Fit: true}, {Head: "Why", Silent: true, Share: 1}, {Head: "Vulnerabilities", Silent: true, Right: true, Fit: true}}}
	for _, a := range core.Answers() {
		n := w.ByAnswer.Get(a)
		if n == 0 {
			continue
		}
		why := map[core.Answer]string{core.AnswerYes: "Everything that the flaw takes is there", core.AnswerNotChecked: "Something could not be read, or only the version is known", core.AnswerOnlyIf: "Something has to happen first",
			core.AnswerProtected: "A setting stands in the way", core.AnswerNotInUse: "Nothing uses it"}[a]
		if u := w.ByAnswerUnread.Get(a); u == n {
			why += ". Not reviewed"
		} else if u > 0 {
			why += ". " + num(u) + " not reviewed"
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(answerSpan(a)), cell(quiet(why)), cell(strong(num(n)))}})
	}
	return Section{Blocks: []Block{t}}
}

// mostNamed is how many machines a list of those that were not scanned names one by one. A
// longer one is put together by the reason, with the number of each.
const mostNamed = 15

func (b *builder) partMissed() Section {
	d, w := b.doc, b.doc.Work
	type blind struct {
		m   frozen.Machine
		why string
	}
	var rows []blind
	for _, x := range w.Machines {
		switch x.State {
		case frozen.WorkNotScanned:
			rows = append(rows, blind{d.MachineList[x.Machine], troubleWords(x.Trouble)})
		case frozen.WorkNotCompared:
			rows = append(rows, blind{d.MachineList[x.Machine], "Scanned, and nothing could be compared"})
		}
	}
	for _, x := range w.Machines { // somebody wanted these
		if x.State == frozen.WorkPaused {
			rows = append(rows, blind{d.MachineList[x.Machine], "Paused"})
		}
	}
	var out Section
	if w.Containers > 0 {
		out.Blocks = append(out.Blocks, Para{Look: Small, Spans: text(attend("Containers on " + count(w.Containers, "machine") + " were not scanned."))})
	}
	if len(rows) == 0 {
		if len(out.Blocks) > 0 {
			out.Name = "Not scanned"
		}
		return out
	}
	b.count(len(rows), len(rows))
	t := &Table{Name: "Machines not scanned"}
	if len(rows) <= mostNamed {
		t.Cols = []Col{{Head: "Machine", Share: 1}, {Head: "System", Share: .7}, {Head: "Why", Share: 1}, {Head: "Read last", Right: true, Fit: true}}
		for _, x := range rows {
			last := cell(quiet("Never"))
			if !x.m.LastGood.IsZero() {
				last = cell(Span{Text: b.day(x.m.LastGood), Style: Whole})
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{cell(host(x.m.Name)...), cell(quiet(shortOS(x.m.OS))), words(x.why), last}})
		}
	} else {
		t.Cols = []Col{{Head: "Why", Share: 1}, {Head: "Machines", Share: 1.5}, {Head: "Number", Right: true, Fit: true}}
		var order []string
		names := map[string][]string{}
		for _, x := range rows {
			if names[x.why] == nil {
				order = append(order, x.why)
			}
			names[x.why] = append(names[x.why], x.m.Name)
		}
		slices.SortStableFunc(order, func(a, b string) int { return len(names[b]) - len(names[a]) })
		for _, why := range order {
			l := names[why]
			t.Rows = append(t.Rows, Row{Cells: []Cell{cell(strong(why)), cell(keepNames(namesOf(l, len(l), 4))...), cell(strong(num(len(l))))}})
		}
	}
	out.Blocks = append([]Block{t}, out.Blocks...)
	return out
}

// numbersOf are the five places of a machine as cells. What is there stands out.
func numberCells(c core.SeverityCounts) (out []Cell) {
	for _, l := range []model.Level{model.LevelCritical, model.LevelHigh, model.LevelMedium, model.LevelLow, model.LevelInfo} {
		n := c.Get(l)
		if l == model.LevelInfo {
			n += c.NotRated
		}
		s := Span{Text: num(n)}
		if n == 0 {
			s.Style = Quiet
		} else if l.Rank() >= model.LevelHigh.Rank() {
			s.Style = Strong
		}
		out = append(out, cell(s))
	}
	return out
}

func numberCols(c core.SeverityCounts) []Col {
	last := "Info"
	if c.NotRated > 0 {
		last = "Info, not rated"
	}
	var out []Col
	for _, name := range []string{"Critical", "High", "Medium", "Low", last} {
		out = append(out, Col{Head: name, Right: true, Fit: true})
	}
	return out
}

func (b *builder) partRisk() Section {
	d, w := b.doc, b.doc.Work
	var on []frozen.WorkMachine
	var all core.SeverityCounts
	for _, x := range w.Machines {
		if x.Severities.Total() > 0 && x.State != frozen.WorkPaused {
			on = append(on, x)
			all.NotRated += x.Severities.NotRated
		}
	}
	if len(on) < 2 {
		return Section{}
	}
	slices.SortStableFunc(on, func(a, c frozen.WorkMachine) int {
		x, y := a.Severities, c.Severities
		return cmp.Or(y.Critical-x.Critical, y.High-x.High, c.Attacked-a.Attacked, y.Medium-x.Medium, y.Low-x.Low, y.NotRated-x.NotRated, y.Info-x.Info)
	})
	t := &Table{Name: "Machines most at risk", Cols: append([]Col{{Head: "Machine", Share: 1}, {Head: "Owner", Share: .6}}, numberCols(all)...)}
	for _, x := range on[:min(len(on), 8)] {
		m := d.MachineList[x.Machine]
		name := cell(host(m.Name)...)
		if x.State != frozen.WorkScanned {
			name = name.and(attend("Read last " + b.day(m.LastGood)))
		}
		t.Rows = append(t.Rows, Row{Cells: append([]Cell{name, ownerCell(m.Owner)}, numberCells(x.Severities)...)})
	}
	return Section{Blocks: []Block{t}}
}

// who names somebody who has a thing.
func (b *builder) who(a core.Assignee) string {
	if b.names == nil {
		var all []core.Assignee
		for _, p := range b.doc.Work.People {
			all = append(all, p.Assignee)
		}
		b.names = core.AssigneeNames(all)
	}
	return vis(cmp.Or(b.names[a.Key()], a.Label()), 120)
}

func (b *builder) partWho() Section {
	w := b.doc.Work
	if w.Total == 0 {
		return Section{}
	}
	t := &Table{Name: "Who does what", Cols: []Col{{Head: "Person or team", Share: 1}, {Head: "To fix", Right: true, Fit: true}, {Head: "Critical", Right: true, Fit: true}, {Head: "In progress", Right: true, Fit: true}, {Head: "Late", Right: true, Fit: true}}}
	shown := w.People[:min(len(w.People), 20)]
	for _, x := range shown {
		name := cell(strong(b.who(x.Assignee)))
		if x.Assignee.Nobody() {
			name = cell(quiet("Nobody yet"))
		}
		late := number(x.Late)
		if x.Late > 0 {
			late = cell(attend(num(x.Late)))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{name, number(x.Things), number(x.Severities.Critical), number(x.InProgress), late}})
	}
	return Section{Blocks: append([]Block{t}, b.more(len(shown), len(w.People))...)}
}

// quarterWords names a quarter by its months, and the one that runs by its beginning.
func (b *builder) quarterWords(q frozen.WorkQuarter) string {
	from, last := q.From.UTC(), q.To.UTC().AddDate(0, 0, -1)
	if q.To.After(b.doc.AsOf) {
		return "Since " + from.Format("2 January 2006")
	}
	return from.Format("January") + " to " + last.Format("January 2006")
}

func (b *builder) partDates() Section {
	w := b.doc.Work
	if w.NoDates {
		return Section{Blocks: []Block{say("No due dates are set.")}}
	}
	if !slices.ContainsFunc(w.Quarters, func(q frozen.WorkQuarter) bool { return q.Dates() > 0 }) {
		return Section{Blocks: []Block{say("No due date has come yet.")}}
	}
	t := &Table{Name: "Due dates kept, by quarter", Cols: []Col{{Head: "Quarter", Fit: true}, {Head: "Kept", Silent: true, Share: 1}, {Head: "Kept", Right: true, Fit: true}, {Head: "Closed late", Right: true, Fit: true}, {Head: "Still open", Right: true, Fit: true}, {Head: "Share", Right: true, Fit: true}}}
	for i, q := range w.Quarters {
		n := q.Dates()
		if i > 0 && !slices.ContainsFunc(w.Quarters[i:], func(q frozen.WorkQuarter) bool { return q.Dates() > 0 }) {
			break // nobody had set a date yet
		}
		name := cell(Span{Text: b.quarterWords(q), Style: Strong | Whole})
		if n == 0 {
			t.Rows = append(t.Rows, Row{Cells: []Cell{name, cell(quiet("No due date")), number(0), number(0), number(0), {}}})
			continue
		}
		at := float64(q.Met) / float64(n)
		bar := &Bar{Now: -1}
		if q.Met > 0 {
			bar.Parts = append(bar.Parts, Part{0, at, FillDone})
		}
		if q.Met < n {
			bar.Parts = append(bar.Parts, Part{at, 1, FillAttend})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{name, {Bar: bar}, number(q.Met), number(q.Missed), number(q.Passed), cell(strong(num(100*q.Met/n) + "%"))}})
	}
	return Section{Blocks: []Block{t}}
}

func (b *builder) partAccepted() Section {
	w := b.doc.Work
	if len(w.Decided) == 0 {
		return Section{Blocks: []Block{say("No risk is accepted.")}}
	}
	t := &Table{Name: "Accepted risks", Cols: []Col{{Head: "Severity", Silent: true, Fit: true}, {Head: "What", Share: 1}, {Head: "Why", Share: 1}, {Head: "Until", Right: true, Fit: true}}}
	shown := b.take(len(w.Decided))
	for _, x := range w.Decided[:shown] {
		what := cell(strong(vis(x.Title, 200)))
		state := x.Status.Label()
		if x.Open {
			state += ", in part"
		}
		what = what.and(append(text(quiet(state+" on ")), b.placeSpans(x.VulnRow, 3)...)...)
		until := cell(quiet("No end"))
		if !x.Until.IsZero() {
			until = cell(Span{Text: b.day(x.Until), Style: Whole})
			if n := b.daysLeft(x.Until); n <= 30 {
				until = until.and(attend(is(btoi(n == 0), "Today", "In "+count(n, "day"))))
			}
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{badge(x.Severity), what, cell(plain(vis(x.Reason, 400))).and(quiet(vis(x.By, 80))), until}})
	}
	out := []Block{}
	if risks, alarms := b.ending(); risks+alarms > 0 {
		out = append(out, say(b.endingWords(risks, alarms)))
	}
	return Section{Blocks: append(append(out, t), b.more(shown, len(w.Decided))...)}
}

func (b *builder) endingWords(risks, alarms int) string {
	var parts []string
	if risks > 0 {
		parts = append(parts, count(risks, "accepted risk"))
	}
	if alarms > 0 {
		parts = append(parts, count(alarms, "false alarm"))
	}
	return upperFirst(list(parts)) + " " + is(risks+alarms, "ends", "end") + " within 30 days."
}

// stepLines are the steps of a row, each with its command.
func stepLines(c Cell, steps []core.VulnDo) Cell {
	for i, s := range steps {
		c.Lines = append(c.Lines, Line{Spans: text(plain(num(i+1) + ". " + vis(s.Text, 300))), Small: true})
		if s.Command != "" {
			c.Lines = append(c.Lines, Line{Spans: text(Span{Text: vis(s.Command, 2000), Style: Mono}), Small: true, Code: true})
		}
	}
	return c
}

// partTasks are the things to fix by who has them, in the order of the list.
func (b *builder) partTasks() Section {
	w := b.doc.Work
	if len(w.Rows) == 0 {
		return Section{}
	}
	steps := slices.Contains(b.doc.Sections, core.PartSteps)
	t := &Table{Name: "Tasks", Cols: []Col{silentSev, silentWhat, {Head: "Does it apply", Silent: true, Fit: true}, {Head: "Due", Silent: true, Right: true, Fit: true}}}
	by := map[string][]core.VulnRow{}
	for _, r := range w.Rows {
		key := r.Care.Assignee.Key()
		by[key] = append(by[key], r)
	}
	shown := 0
	for _, p := range w.People {
		rows := by[p.Assignee.Key()]
		if len(rows) == 0 || b.left == 0 {
			continue
		}
		rows = rows[:min(len(rows), b.left)]
		b.left -= len(rows)
		shown += len(rows)
		note := count(p.Things, "task")
		if p.Late > 0 {
			note += ", " + num(p.Late) + " late"
		}
		t.Rows = append(t.Rows, Row{Kind: Group, Cells: []Cell{cell(strong(cmp.Or(b.who(p.Assignee), "Nobody yet")), quiet("   "+note))}})
		for _, r := range rows {
			what := b.what(r, true)
			if n := r.Care.InTask; n > 0 && n < r.Machines {
				what = what.and(quiet("For " + num(n) + " of " + count(r.Machines, "machine")))
			}
			if steps {
				what = stepLines(what, r.Steps)
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{badge(r.Severity), what, answerCell(r.Answer, r.Why), b.dueCell(r)}})
		}
	}
	b.rows, b.total = b.rows+shown, b.total+w.Total
	b.own.rows, b.own.total = shown, w.Total
	return Section{Name: " ", Blocks: append([]Block{t}, b.more(shown, w.Total)...)}
}

func (b *builder) partOpen() Section {
	w := b.doc.Work
	if w.Total == 0 {
		return Section{Blocks: []Block{say(b.nothingToFix() + ".")}}
	}
	one := len(b.doc.MachineList) == 1
	t := &Table{Name: "Vulnerabilities", Cols: []Col{{Head: "Severity", Silent: true, Fit: true}, {Head: "What to fix", Share: 1}, {Head: "Does it apply", Share: .55}, {Head: "Assigned to", Share: .35}, {Head: "Due", Right: true, Fit: true}}}
	shown := min(len(w.Rows), b.left)
	b.count(shown, w.Total)
	for _, r := range w.Rows[:shown] {
		who := cell(quiet("Nobody"))
		if name := b.who(r.Care.Assignee); name != "" {
			who = personCell(name)
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{badge(r.Severity), b.what(r, !one).withCVEs(r), answerCell(r.Answer, r.Why), who, b.dueCell(r)}})
	}
	return Section{Blocks: append([]Block{t}, b.more(shown, w.Total)...)}
}

// withCVEs says behind what to do how many CVEs it ends.
func (c Cell) withCVEs(r core.VulnRow) Cell {
	if r.Kind == core.VulnSetting || r.Fix.Kind == core.FixRelease || r.CVEs.Total() == 0 || len(c.Lines) < 2 {
		return c
	}
	line := c.Lines[1]
	line.Spans = append(slices.Clone(line.Spans), quiet(", "+strings.TrimSuffix(strings.Replace(cveWords(r), " here", "", 1), ".")))
	c.Lines = slices.Clone(c.Lines)
	c.Lines[1] = line
	return c
}

func (b *builder) partWaiting() Section {
	w := b.doc.Work
	if w.WaitsTotal == 0 {
		return Section{Blocks: []Block{say("Nothing waits for its maker.")}}
	}
	s := Section{Name: strings.TrimSuffix(b.waitingWords(w.WaitsTotal), ".")}
	t := &Table{Name: "Waiting for the maker", Cols: []Col{{Head: "Severity", Silent: true, Fit: true}, {Head: "Package", Share: 1}, {Head: "Does it apply", Share: .6}, {Head: "CVEs", Right: true, Fit: true}, {Head: "Since", Right: true, Fit: true}}}
	shown := min(len(w.Waits), b.left)
	b.count(shown, w.WaitsTotal)
	one := len(b.doc.MachineList) == 1
	for _, r := range w.Waits[:shown] {
		name := cell(strong(vis(r.Title, 200)))
		if !one {
			name = name.and(append(text(quiet("On ")), b.placeSpans(r, 3)...)...)
		}
		if r.Attacked {
			name = name.and(Span{Text: "Used in attacks", Mark: MarkAttacked, Style: Strong})
		}
		if r.NotReviewed() {
			name = name.and(Span{Text: "Not reviewed", Style: Strong})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{badge(r.Severity), name, answerCell(r.Answer, r.Why), number(r.CVEs.Total()), cell(Span{Text: b.day(r.FirstSeenAt), Style: Whole})}})
	}
	s.Blocks = append([]Block{t}, b.more(shown, w.WaitsTotal)...)
	return s
}

func (b *builder) partSoftware() Section {
	x := b.doc.Work.Software
	if x == nil {
		return Section{}
	}
	if !x.Known {
		return Section{Blocks: []Block{say("What is installed and what runs was not read.")}}
	}
	rest := b.holes(x)
	if n := len(x.Packages); n > 0 {
		rest = append(rest, Para{Look: Small, Spans: text(quiet(count(n, "package") + " " + is(n, "is", "are") + " installed. The Excel file has all of them."))})
	}
	if len(x.Programs) == 0 {
		return Section{Blocks: append([]Block{say("No program was seen.")}, rest...)}
	}
	t := &Table{Name: "Software in use", Cols: []Col{{Head: "Program", Share: .8}, {Head: "Package", Share: .8}, {Head: "Version", Share: 1}, {Head: "Service", Share: .8}}}
	for _, p := range x.Programs {
		name, pkg := cell(strong(vis(p.Name, 100))), cell(quiet("Not known"))
		switch {
		case p.Gone:
			name = name.and(attend("Its file is gone"))
		case p.Old:
			name = name.and(attend("The old version still runs"))
		}
		version := cell(Span{Text: vis(p.Version, 100), Style: Mono | Loose})
		switch {
		case p.Package != "" && p.ByName:
			pkg = cell(quiet("Likely "), plain(vis(p.Package, 100)))
		case p.Package != "":
			pkg = words(vis(p.Package, 100))
		case p.NoPackage:
			pkg = cell(quiet("None"))
		}
		switch {
		case p.Version == "":
			version = cell(quiet("Not known"))
		case p.OldFile && !p.Gone:
			version = cell(quiet("Older than "), Span{Text: vis(p.Version, 100), Style: Mono | Loose})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{name, pkg, version, cell(quiet(vis(p.Service, 80)))}})
	}
	return Section{Blocks: append([]Block{t}, rest...)}
}

// holes says what a list of programs or ports can be missing.
func (b *builder) holes(x *frozen.WorkSoftware) []Block {
	if len(x.Holes) == 0 {
		return nil
	}
	says := "This list has holes."
	for _, h := range x.Holes {
		says += " " + upperFirst(vis(strings.TrimSuffix(h, "."), 300)) + "."
	}
	return []Block{Para{Look: Small, Spans: text(attend(says))}}
}

// partServices has the ports of the page of the machine, with its words.
func (b *builder) partServices() Section {
	x := b.doc.Work.Software
	if x == nil {
		return Section{}
	}
	if !x.Known || !x.PortsRead && len(x.Ports) == 0 {
		return Section{Blocks: []Block{say("Which ports are open was not read.")}}
	}
	if len(x.Ports) == 0 {
		return Section{Blocks: append([]Block{say("No port is open.")}, b.holes(x)...)}
	}
	t := &Table{Name: "Services and ports", Cols: []Col{{Head: "Port", Fit: true}, {Head: "Program", Share: 1}, {Head: "Package", Share: 1}, {Head: "Who can reach it", Share: 1}}}
	for _, p := range x.Ports {
		reach := words(vis(p.Reach, 100))
		if p.Who == core.PortSelf || p.Who == core.PortUnknown {
			reach = cell(quiet(vis(p.Reach, 100)))
		}
		if p.Unless != "" {
			reach = reach.and(quiet(vis(p.Unless, 60)))
		}
		name := cell(quiet("Not known"))
		switch {
		case p.Program != "" && p.Likely:
			name = cell(quiet("Likely "), plain(vis(p.Program, 100)))
		case p.Program != "":
			name = words(vis(p.Program, 100))
		case p.NoProgram:
			name = cell(quiet("No program of this machine"))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(Span{Text: fmt.Sprint(p.Port), Style: Strong}, quiet(" "+vis(p.Proto, 10))), name, cell(quiet(vis(p.Package, 100))), reach}})
	}
	return Section{Blocks: append([]Block{t}, b.holes(x)...)}
}

func (b *builder) partFixed() Section {
	w := b.doc.Work
	if len(w.Fixed) == 0 {
		if b.doc.Type == core.ReportProof {
			return Section{} // the head says it
		}
		return Section{Blocks: []Block{say("Nothing was fixed.")}}
	}
	t := &Table{Name: "Fixes", Cols: []Col{{Head: "Severity", Silent: true, Fit: true}, {Head: "What was fixed", Share: 1}, {Head: "Read by the scan", Share: 1.1}, {Head: "Fixed", Right: true, Fit: true}}}
	shown := b.take(len(w.Fixed))
	for _, x := range w.Fixed[:shown] {
		what := cell(strong(vis(x.Title, 200)))
		if x.Kind != core.VulnSetting && x.CVEs > 0 {
			what = what.and(quiet(strings.TrimPrefix(x.System+", "+count(x.CVEs, "CVE"), ", ")))
		}
		if x.Left > 0 {
			what = what.and(attend("Still open on " + count(x.Left, "machine")))
		}
		if x.Decided > 0 {
			what = what.and(quiet("Accepted or a false alarm on " + count(x.Decided, "machine")))
		}
		var read Cell
		for _, on := range x.On[:min(len(x.On), 5)] {
			read.Lines = append(read.Lines, Line{Spans: doneSpans(on)})
		}
		if n := len(x.On) - 5; n > 0 {
			read = read.and(quiet("and " + count(n, "more machine")))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{badge(x.Severity), what, read, cell(Span{Text: b.day(x.At), Style: Strong | Whole})}})
	}
	return Section{Blocks: append([]Block{t}, b.more(shown, len(w.Fixed))...)}
}

// doneSpans says what the scan read that closed it.
func doneSpans(d core.VulnDone) []Span {
	name := vis(d.Machine.Name, 100)
	switch {
	case d.Version != "":
		return text(plain(name+" has "), Span{Text: vis(d.Version, 80), Style: Mono | Loose})
	case d.Resolution == core.ResolvedPackageGone:
		return text(plain("No longer installed on " + name))
	}
	return text(plain(core.ResolutionLabel(d.Resolution) + " on " + name))
}

func (b *builder) partBack() Section {
	if b.beforeScans() {
		return Section{}
	}
	w := b.doc.Work
	if len(w.Back) == 0 {
		return Section{Blocks: []Block{say("Nothing came back.")}}
	}
	t := &Table{Name: "Open again", Cols: []Col{{Head: "What came back", Share: 1}, {Head: "Machine", Share: 1}, {Head: "Now", Fit: true}, {Head: "Came back", Right: true, Fit: true}}}
	shown := b.take(len(w.Back))
	for _, x := range w.Back[:shown] {
		now := cell(quiet("Fixed again"))
		if x.Open {
			now = cell(Span{Text: "Open", Style: Attend | Strong})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(strong(vis(x.Title, 200))), cell(host(x.Machine)...), now, cell(Span{Text: b.day(x.At), Style: Whole})}})
	}
	return Section{Blocks: append([]Block{t}, b.more(shown, len(w.Back))...)}
}

// mostFlaws is how many CVEs a list has on pages. A kernel alone has more than a thousand.
const mostFlaws = 300

func (b *builder) partCVEs() Section {
	w := b.doc.Work
	if len(w.CVEs) == 0 {
		return Section{}
	}
	one := b.doc.Type == core.ReportThing
	// The same CVE in the same package of several systems is one row: these are different
	// machines, so their numbers add up.
	type key struct{ id, pkg string }
	at := map[key]int{}
	ids := map[string]bool{}
	var rows []frozen.WorkCVE
	for _, x := range w.CVEs {
		ids[x.ID] = true
		k := key{x.ID, x.Thing}
		i, known := at[k]
		if !known {
			at[k] = len(rows)
			rows = append(rows, x)
			continue
		}
		y := &rows[i]
		y.Machines += x.Machines
		y.Attacked = y.Attacked || x.Attacked
		if x.Answer.Place() < y.Answer.Place() {
			y.Answer, y.Why = x.Answer, x.Why
		}
		if x.Severity.Rank() > y.Severity.Rank() {
			y.Severity = x.Severity
		}
	}
	t := &Table{Name: "CVEs", Cols: []Col{{Head: "CVE", Fit: true}, {Head: "What it is", Share: 1}, {Head: "Severity", Fit: true}, {Head: "Does it apply", Share: .5}, {Head: "Machines", Right: true, Fit: true}}}
	shown := min(len(rows), b.left, mostFlaws)
	b.count(shown, len(rows))
	for _, x := range rows[:shown] {
		title := vis(strings.TrimSpace(strings.TrimPrefix(x.Title, x.ID)), 160)
		if title == "" {
			title = "No description"
		}
		what := cell(plain(title))
		if !one {
			what = what.and(quiet(vis(x.Thing, 120)))
		}
		if x.Attacked {
			what = what.and(Span{Text: "Used in attacks", Mark: MarkAttacked, Style: Strong})
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(Span{Text: vis(x.ID, 60), Style: Mono | Whole}), what, badge(x.Severity), answerCell(x.Answer, x.Why), number(x.Machines)}})
	}
	s := Section{Name: count(len(ids), "CVE"), Blocks: append([]Block{t}, b.more(shown, len(rows))...)}
	if w.Short { // a preview has not read all of them
		s.Name = ""
	}
	return s
}

func (b *builder) partMachines() Section {
	d, w := b.doc, b.doc.Work
	var all core.SeverityCounts
	for _, x := range w.Machines {
		all.NotRated += x.Severities.NotRated
	}
	t := &Table{Name: "Machines", Cols: append(append([]Col{{Head: "Machine", Share: 1}, {Head: "Owner", Share: .5}}, numberCols(all)...), Col{Head: "Scanned", Right: true, Fit: true})}
	shown := min(len(w.Machines), b.left)
	if w.Cut > 0 {
		shown = min(shown, w.Cut)
	}
	b.count(shown, len(w.Machines))
	for _, x := range w.Machines[:shown] {
		m := d.MachineList[x.Machine]
		name := cell(host(m.Name)...)
		if os := shortOS(m.OS); os != "" {
			name = name.and(quiet(os))
		}
		row := []Cell{name, cell(owner(m.Owner))}
		if noNumbers(x, m) {
			for range 5 {
				row = append(row, cell(quiet("?")))
			}
		} else {
			row = append(row, numberCells(x.Severities)...)
		}
		t.Rows = append(t.Rows, Row{Cells: append(row, b.scanCell(x, m))})
	}
	if w.Cut > 0 {
		return Section{Blocks: []Block{t}}
	}
	return Section{Blocks: append([]Block{t}, b.more(shown, len(w.Machines))...)}
}

func (b *builder) partScans() Section {
	list := b.doc.Work.Scans
	if len(list) == 0 {
		return Section{Blocks: []Block{say("No scan yet.")}}
	}
	t := &Table{Name: "Scans", Cols: []Col{{Head: "Started", Fit: true}, {Head: "State", Share: 1}, {Head: "By", Share: .6}, {Head: "Machines", Right: true, Fit: true}, {Head: "Not scanned", Right: true, Fit: true}}}
	shown := b.take(len(list))
	for _, x := range list[:shown] {
		start := cell(quiet("Not yet"))
		if !x.Start.IsZero() {
			start = cell(Span{Text: b.moment(x.Start), Style: Whole})
		}
		missed := number(x.NotScanned)
		if x.NotScanned > 0 {
			missed = cell(attend(num(x.NotScanned)))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{start, words(core.ScanStateLabel(x.State)), cell(quiet(vis(x.By, 80))), number(x.Machines), missed}})
	}
	return Section{Blocks: append([]Block{t}, b.more(shown, len(list))...)}
}

func (b *builder) partChecks() Section {
	list := b.doc.Work.Checks
	if len(list) == 0 {
		return Section{Blocks: []Block{say("There is no check.")}}
	}
	t := &Table{Name: "Checks", Cols: []Col{{Head: "Check", Fit: true}, {Head: "What it looks for", Share: 1}, {Head: "Severity", Fit: true}, {Head: "Reads", Share: .5}, {Head: "Reviewed by", Share: .5}}}
	shown := b.take(len(list))
	for _, x := range list[:shown] {
		by := cell(quiet("Nobody yet"))
		if len(x.Approved) > 0 {
			by = words(vis(strings.Join(x.Approved, ", "), 100))
		}
		what := cell(plain(vis(strings.TrimSpace(strings.TrimPrefix(x.Title, x.ID)), 160)))
		if len(x.Software) > 0 {
			what = what.and(quiet(vis(strings.Join(x.Software[:min(len(x.Software), 4)], ", "), 120)))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{cell(Span{Text: vis(x.ID, 60), Style: Mono | Whole}), what, badge(x.Severity), cell(quiet(readsWord(x))), by}})
	}
	return Section{Blocks: append([]Block{t}, b.more(shown, len(list))...)}
}

// readsWord says what a check reads on a machine.
func readsWord(x frozen.WorkCheck) string {
	if x.Settings {
		return "Version and settings"
	}
	return "Version"
}

// scanCell says when a machine was read, or why it was not.
func (b *builder) scanCell(x frozen.WorkMachine, m frozen.Machine) Cell {
	last := Span{Text: b.day(m.LastGood), Style: Whole}
	if m.LastGood.IsZero() {
		last = Span{Text: "Never", Style: Whole}
	}
	switch x.State {
	case frozen.WorkScanned:
		return cell(last)
	case frozen.WorkPaused:
		return cell(attend("Paused")).and(last)
	case frozen.WorkNotCompared:
		return cell(last).and(attend("Not compared"))
	}
	return cell(attend("Not scanned")).and(last)
}

// source2 is the last paragraph: what the report rests on, what it does not have, and who
// made it.
func (b *builder) source2() []Span {
	d, w := b.doc, b.doc.Work
	var out []Span
	add := func(s ...Span) {
		if len(out) > 0 {
			out = append(out, plain(" "))
		}
		out = append(out, s...)
	}
	if says := b.clockDoubt(); says != "" {
		add(attend(says + "."))
	}
	if !slices.Contains(d.Sections, core.PartMissed) || b.doc.Type == core.ReportMachine {
		var missed, paused []string
		for _, x := range w.Machines {
			switch x.State {
			case frozen.WorkNotScanned, frozen.WorkNotCompared:
				missed = append(missed, d.MachineList[x.Machine].Name)
			case frozen.WorkPaused:
				paused = append(paused, d.MachineList[x.Machine].Name)
			}
		}
		if len(d.MachineList) > 1 {
			if len(missed) > 0 {
				add(attend("Not scanned or not compared: " + namesOf(missed, len(missed), 8) + "."))
			}
			if len(paused) > 0 {
				add(attend("Paused: " + namesOf(paused, len(paused), 8) + "."))
			}
		}
		if w.Containers > 0 {
			add(attend("Containers on " + count(w.Containers, "machine") + " were not scanned."))
		}
	}
	first := "No scan has read a machine of this report."
	if !w.LastScanAt.IsZero() {
		first = "Read by the scans until " + b.clock(w.LastScanAt)
		if c := d.Content; c.Known {
			first += ", with content " + num64(c.Version)
			if !c.GeneratedAt.IsZero() {
				first += " of " + b.longDay(c.GeneratedAt)
			}
		}
		first += "."
	}
	add(plain(first))
	switch c := d.Content; {
	case !c.Known:
		add(attend("There is no detection content."))
	default:
		if c.Stale {
			add(attend("The content is old: what became known since then is not in this report."))
		}
		if c.Feeds > 0 && len(c.ApprovedBy) == 0 {
			add(plain("No person has looked at its version data yet."))
		}
	}
	made := "Report " + Number(d.ID)
	switch {
	case d.Made.Plan != "":
		made += ", sent regularly by \u201c" + vis(d.Made.Plan, 100) + "\u201d"
	case d.Made.By != "":
		made += ", made by " + vis(d.Made.By, 80)
	}
	if !d.Brand.HideProduct && d.Brand.Name != "" {
		made += " with " + brand.Name
	}
	add(plain(made + "."))
	return out
}

// Foot is the last line of every page: how the report may be passed on, and the line of the
// brand or its name.
func (p *Page) Foot() string {
	out := []string{}
	for _, s := range []string{p.Handling, cmp.Or(p.Footer, p.Brand.Name)} {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return strings.Join(out, ". ")
}

// Classic is the same report with the blocks that every writer knows, for Markdown and for
// slides: a severity is a word, and a command is a line like another one.
func (p *Page) Classic() *Page {
	out := *p
	out.Sections = make([]Section, 0, len(p.Sections)+1)
	for _, s := range p.Sections {
		if s.Name = strings.TrimSpace(s.Name); s.Name == "" {
			s.Name = "In numbers"
			if s.Key == core.PartTasks {
				s.Name = "Tasks"
			}
		}
		blocks := make([]Block, len(s.Blocks))
		for i, b := range s.Blocks {
			switch x := b.(type) {
			case Levels:
				var f Figures
				for _, l := range x {
					f = append(f, Figure{num(l.N), l.Name})
				}
				blocks[i] = f
			case *Table:
				blocks[i] = x.classic()
			default:
				blocks[i] = b
			}
		}
		s.Blocks = blocks
		out.Sections = append(out.Sections, s)
	}
	out.Sections = append(out.Sections, Section{Key: core.SectionLimits, Name: "Where it comes from", Blocks: []Block{Para{Look: Limit, Spans: p.Source}}})
	if out.Title == out.Subtitle {
		out.Subtitle = ""
	}
	return &out
}

func (t *Table) classic() *Table {
	out := *t
	out.Cols = slices.Clone(t.Cols)
	out.Rows = make([]Row, len(t.Rows))
	for i := range out.Cols { // no reader of these files is told what a table lists
		out.Cols[i].Silent = out.Cols[i].Silent && out.Cols[i].Head == ""
	}
	for i, r := range t.Rows {
		cells := make([]Cell, len(r.Cells))
		for k, c := range r.Cells {
			if c.Badge.Text != "" {
				c = cell(strong(c.Badge.Text))
			}
			lines := slices.Clone(c.Lines)
			for j := range lines {
				lines[j].Code = false
			}
			c.Lines = lines
			cells[k] = c
		}
		r.Cells = cells
		out.Rows[i] = r
	}
	return &out
}
