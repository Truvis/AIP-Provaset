package page

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// builder makes one page.
type builder struct {
	doc *frozen.Document
	// kind is the type whose sections are being built. In a custom report it
	// changes with the part.
	kind core.ReportType
	// chainless is set for a list that does not show how a verdict was reached.
	chainless bool
	loc       *time.Location
	// left is how many rows may still be shown.
	left        int
	rows, total int
	// own are the rows of the section that is being built.
	own struct{ rows, total int }
	// names are those of who has something, by core.Assignee.Key. See who.
	names map[string]string
	// noSheet is set for a part of a custom report that has no sheet in its
	// workbook. The JSON file has everything.
	noSheet bool
	// ownWords is what a person wrote in place of the text of a part.
	ownWords string
}

// Build makes the page of a document. most is the largest number of rows of
// the lists that it shows, core.MaxReportRows outside of tests.
func Build(doc *frozen.Document, most int) (*Page, error) {
	loc, err := time.LoadLocation(doc.Zone)
	if err != nil {
		return nil, err
	}
	b := &builder{doc: doc, kind: doc.Type, loc: loc, left: most}
	if doc.Work != nil {
		return b.plainPage(), nil
	}
	p := &Page{Cover: paragraphs(doc.CoverNote), Title: vis(doc.Title, core.MaxReportTitle), Handling: vis(doc.Handling, 200), Number: Number(doc.ID), Footer: vis(doc.Brand.Footer, 200)}
	p.Brand = b.brand()
	p.State = "State of " + doc.AsOf.UTC().Format("2 January 2006, 15:04") + " UTC"
	if p.Brand.Name != "" {
		p.State = p.Brand.Name + ". " + p.State
	}
	if label := core.ReportTypeLabel(doc.Type); label != p.Title {
		p.Subtitle = label + ". "
	}
	switch {
	case doc.Owner != "":
		p.Subtitle += "Findings of " + vis(doc.Owner, 100) + ". "
	case doc.NoOwner:
		p.Subtitle += "Findings that nobody owns. "
	}
	if doc.Period != nil {
		p.Subtitle += b.span()
	} else {
		p.Subtitle += "State of " + b.longDay(doc.AsOf)
	}
	p.Sections = append(p.Sections, b.about())
	if intro := strings.TrimSpace(doc.Intro); intro != "" {
		p.Sections = append(p.Sections, b.intro(intro))
	}
	for i, x := range doc.Items {
		list := b.item(doc.Items[i])
		if part, ok := core.CustomPartOf(x.Section); ok {
			b.unseen(part.Type, part.Name, list)
		}
		p.Sections = append(p.Sections, list...)
	}
	for i := 0; i < len(doc.Sections); i++ {
		name := doc.Sections[i]
		// Two halves of one section stand side by side when they follow each
		// other.
		if name == "period_flow" && i+1 < len(doc.Sections) && doc.Sections[i+1] == "targets_short" {
			p.Sections = append(p.Sections, b.flowAndTargets())
			i++
			continue
		}
		if name == "machines" && i+1 < len(doc.Sections) && doc.Sections[i+1] == "findings" {
			continue // the findings bring their machines
		}
		list := b.counted(name)
		b.unseen(doc.Type, name, list)
		p.Sections = append(p.Sections, list...)
	}
	last := b.limits()
	for _, s := range append(slices.Clone(p.Sections), last) {
		p.Outline = append(p.Outline, Outlined{s.Key, s.Name, s.Rows, s.Total})
	}
	p.Sections = append(together(p.Sections), last)
	p.Rows, p.TotalRows = b.rows, b.total
	p.Own = doc.Type == core.ReportCustom
	p.Says, p.More = b.head()
	p.Short, p.Dots = b.short(), b.dots()
	return p, nil
}

// nobodyLooked reports whether the report is about machines of which none was
// checked.
func (b *builder) nobodyLooked() bool {
	m := b.doc.Machines
	return m.InScope > 0 && m.Checked == 0
}

// restOnScans are the sections about findings, which are empty for a machine
// that nobody checked as they are for one without a flaw.
var restOnScans = map[core.ReportType][]string{
	core.ReportExecutive:   {"decide", "first_actions"},
	core.ReportRemediation: {"updates", "config_changes", "no_fix"},
	core.ReportChanges:     {"new_on_machine", "new_by_content", "reopened", "resolved", "worse_better", "accepted_changes", "retired", "not_comparable", "unchanged"},
	core.ReportClosed:      {"closed_summary", "closed_list", "closed_not_fixed", "reopened_later"},
	core.ReportTargets:     {"overdue", "due_soon", "aging"},
	core.ReportCoverage:    {"access_worse", "platforms"},
}

// unseen says behind "None." that machines were not checked. Without it a list
// that nobody could fill looks like good news.
func (b *builder) unseen(kind core.ReportType, name string, list []Section) {
	n := b.doc.Machines.NotChecked()
	if len(list) == 0 || n == 0 || !slices.Contains(restOnScans[kind], name) || kind == core.ReportCoverage && !b.nobodyLooked() {
		return
	}
	s := &list[0]
	i := slices.IndexFunc(s.Blocks, func(x Block) bool { p, ok := x.(Para); return !ok || p.Look != Small })
	if i < 0 {
		return
	}
	p, ok := s.Blocks[i].(Para)
	if !ok || slices.ContainsFunc(s.Blocks, func(x Block) bool {
		p, ok := x.(Para)
		return !ok || p.Look != Small && strings.Contains(strings.ToLower(PlainText(p.Spans)), "no machine was checked")
	}) {
		return
	}
	s.Doubt = count(n, "machine") + " " + is(n, "was", "were") + " not checked."
	if b.nobodyLooked() {
		s.Doubt = "No machine was checked, so nobody knows."
	}
	s.Blocks = slices.Clone(s.Blocks)
	s.Blocks[i] = Para{Look: p.Look, Spans: append(slices.Clone(p.Spans), attend(" "+s.Doubt))}
}

// together puts sections that have nothing to show into one, when several
// follow each other. Their names stay: nothing is left out in silence.
func together(list []Section) []Section {
	var out []Section
	for i := 0; i < len(list); i++ {
		n := i
		for n < len(list) && list[n].Empty {
			n++
		}
		if n-i < 2 {
			out = append(out, list[i])
			continue
		}
		s := Section{Key: list[i].Key, Name: "Nothing to list", Note: "The report looked for these and found none.", Empty: true}
		for _, x := range list[i:n] {
			spans := x.Blocks[0].(Para).Spans
			if x.Doubt != "" { // once for all of them is enough
				if s.Doubt == "" {
					s.Doubt = x.Doubt
					s.Note += " " + x.Doubt
				}
				spans = spans[:len(spans)-1]
			}
			s.Blocks = append(s.Blocks, Para{Spans: append(text(strong(x.Lead())), spans...)})
		}
		out = append(out, s)
		i = n - 1
	}
	return out
}

// Number is the short name of a report that stands on every page and in the
// names of its files.
func Number(id string) string {
	return "R-" + strings.ToUpper(id[:min(len(id), 8)])
}

func (b *builder) brand() Brand {
	x := b.doc.Brand
	out := Brand{Name: vis(x.Name, 100), Logo: x.Logo, LogoType: x.LogoType, Accent: x.Accent}
	if out.Name == "" && !x.HideProduct {
		out.Name = brand.Name
	}
	if x.PreparedBy != "" {
		out.By = append(out.By, "Prepared by "+vis(x.PreparedBy, 200))
	}
	if x.Contact != "" {
		out.By = append(out.By, vis(x.Contact, 200))
	}
	if x.Name != "" && !x.HideProduct {
		out.By = append(out.By, "Made with "+brand.Name)
	}
	return out
}

// counted builds a section and notes how many rows of its list it shows.
func (b *builder) counted(name string) []Section {
	b.own.rows, b.own.total = 0, 0
	out := b.section(name)
	if len(out) > 0 {
		out[0].Rows, out[0].Total, out[0].File = b.own.rows, b.own.total, b.file()
	}
	return out
}

// section builds a section of the catalogue.
func (b *builder) section(name string) []Section {
	one := func(s Section) []Section {
		s.Key = name
		if s.Name == "" {
			for _, x := range core.ReportSections(b.kind) {
				if x.Name == name {
					s.Name = x.Title
				}
			}
		}
		return []Section{s}
	}
	switch name {
	case "answer":
		return one(b.answer())
	case "decide":
		return one(b.decide(b.ownWords))
	case "first_actions":
		return one(b.firstActions())
	case "trend":
		return one(b.trend())
	case "period_flow":
		return one(b.periodFlow())
	case "targets_short":
		return one(b.targetsShort())
	case "by_group":
		return one(b.byGroup())
	case "not_checked_short":
		return one(b.notChecked())
	case "summary_table":
		return one(b.summaryTable())
	case "machines":
		return one(b.machineTable())
	case "findings":
		return b.findings()
	case "definitions":
		return one(b.definitions())
	case "not_evaluated":
		return one(b.notEvaluated())
	case "plan_summary":
		return one(b.planSummary())
	case "updates":
		return one(b.updateList())
	case "config_changes":
		return one(b.settings())
	case "no_fix":
		return one(b.noFix())
	case "check_again":
		return one(b.checkAgain())
	case "comparability":
		return one(b.comparability())
	case "ledger":
		return one(b.ledger())
	case "new_on_machine", "new_by_content", "reopened", "resolved", "worse_better", "accepted_changes", "retired", "not_comparable":
		return one(b.changeList(name))
	case "unchanged":
		return one(b.unchanged())
	case "closed_summary":
		return one(b.closedSummary())
	case "closed_list":
		return one(b.closedList())
	case "closed_not_fixed":
		return one(b.closedNotFixed())
	case "reopened_later":
		return one(b.reopenedLater())
	case "policy":
		return one(b.policy())
	case "matrix":
		return one(b.matrix())
	case "overdue":
		return one(b.overdue())
	case "due_soon":
		return one(b.dueSoon())
	case "aging":
		return one(b.aging())
	case "paused":
		return one(b.paused())
	case "in_force":
		return one(b.inForce())
	case "timeline":
		return one(b.timeline())
	case "ending_soon":
		return one(b.endingSoon())
	case "ended":
		return one(b.endedExceptions())
	case "renewed":
		return one(b.renewed())
	case "machines_summary":
		return one(b.machinesSummary())
	case "scan_calendar":
		return one(b.calendar())
	case "access":
		return one(b.access())
	case "access_worse":
		return one(b.accessWorse())
	case "platforms":
		return one(b.platforms())
	case "content":
		return one(b.content())
	case "not_in_inventory":
		return one(b.strangers())
	case "cve_machines":
		return one(b.briefMachines())
	case "attacks":
		return one(b.briefAttacks())
	case "cve_actions":
		return one(b.briefActions())
	case "traces":
		return one(b.briefTraces())
	case "own_reports":
		return one(b.briefLinks())
	case "files":
		return one(b.files())
	case "sums":
		return one(b.sums())
	case "scans":
		return one(b.scans())
	}
	return nil
}

// ListFile is the name of the file that has the whole list of a type.
func ListFile(t core.ReportType) string {
	switch t {
	case core.ReportTechnical, core.ReportEvidence:
		return "findings.csv"
	case core.ReportRemediation:
		return "updates.csv"
	case core.ReportExecutive:
		return ""
	case core.ReportCustom:
		return "the workbook of this report (XLSX)"
	case core.ReportBrief:
		return "machines.csv"
	}
	return string(t) + ".csv"
}

// file names where the whole list is.
func (b *builder) file() string {
	if b.noSheet {
		return "the JSON file of this report"
	}
	return ListFile(b.doc.Type)
}

// take asks for rows of a list and returns how many can be shown.
func (b *builder) take(n int) int {
	shown := min(n, b.left)
	b.count(shown, n)
	return shown
}

// count notes that a list shows some of its rows.
func (b *builder) count(shown, all int) {
	b.left -= shown
	b.rows += shown
	b.total += all
	b.own.rows += shown
	b.own.total += all
}

// cut says that a list is not complete. It is nil for a whole one.
func (b *builder) cut(shown, all int) []Block {
	if shown >= all || b.doc.Type == core.ReportCustom { // a custom report says it with every other choice
		return nil
	}
	return []Block{Para{Look: Small, Spans: text(attend("Showing "+num(shown)+" of "+num(all)+". "), plain("The full list is in "+b.file()+"."))}}
}

func say(s string) Block { return Para{Spans: text(plain(s))} }

// ---------- the first section ----------

func (b *builder) about() Section {
	d := b.doc
	f := Facts{}
	add := func(name string, spans ...Span) { f.Items = append(f.Items, Fact{name, spans}) }
	if x := vis(d.Brand.PreparedFor, 200); x != "" {
		add("Prepared for", plain(x))
	}
	add("State of", plain(b.clock(d.AsOf)))
	if says := b.clockDoubt(); says != "" {
		add("Clock", attend(says))
	}
	if d.Period != nil {
		add("Period", plain(b.span()+", "+count(b.periodDays(), "day")))
	}
	add("Scope", plain(b.scope()))
	add("Machines", plain(b.machineSentence()))
	add("Findings", plain(b.findingSentence()))
	add("Detections", b.contentSentence()...)
	if missing := core.AttacksMissingText(d.Content.AttacksMissing); missing != "" {
		add("Attacks", attend(upperFirst(missing)+", so this report cannot say which flaws attackers use"))
	}
	add("Not reviewed", plain(b.reviewSentence()))
	if d.Strict {
		add("Mode", plain("Strict: every finding has the severity of the vendor, and none was lowered"))
	}
	how := "By hand"
	switch {
	case d.Made.Plan != "":
		how = "By the plan " + vis(d.Made.Plan, 100)
	case d.Made.Trigger == core.TriggerSchedule:
		how = "By a plan"
	case d.Made.Trigger == core.TriggerAPI:
		how = "Through the API"
	}
	add("Made", plain(how+". Report "+Number(d.ID)))
	if len(paragraphs(d.CoverNote)) > 0 {
		// The note stands where the results begin and could say anything.
		add("Below the title", plain("A note of the sender. No scan says this"))
	}
	return Section{Key: core.SectionAbout, Name: "About this report", Blocks: []Block{f}}
}

// clockDoubt says that the clock of the server did not fit what was stored, so that the
// ages and the dates of the report can be wrong.
func (b *builder) clockDoubt() string {
	switch c := b.doc.Clock; {
	case c.Now.IsZero():
		return ""
	case c.Jump:
		return "The clock of the server went on by " + count(int(c.Now.Sub(c.Other)/(24*time.Hour)), "day") + " while nothing ran there, or it is wrong"
	default:
		return "The clock of the server was wrong: something there is from " + b.longDay(c.Other)
	}
}

// ownText is the remark on every text that somebody wrote for the report.
const ownText = "A text of the sender. No scan says this."

func (b *builder) intro(s string) Section {
	sec := Section{Key: "intro", Name: "Introduction", Note: ownText}
	for _, p := range paragraphs(s) {
		sec.Blocks = append(sec.Blocks, say(p))
	}
	return sec
}

// paragraphs cuts a text that somebody typed at its line breaks.
func paragraphs(s string) (out []string) {
	for _, p := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, vis(p, 0))
		}
	}
	return out
}

// scope says what was selected in the words of the form.
func (b *builder) scope() string {
	s := b.doc.Scope
	var parts []string
	names := func(what string, list []string) {
		if len(list) == 0 {
			return
		}
		shown := make([]string, 0, 6)
		for _, x := range list[:min(len(list), 5)] {
			shown = append(shown, vis(x, 60))
		}
		if n := len(list) - len(shown); n > 0 {
			shown = append(shown, num(n)+" more")
		}
		if len(list) > 1 {
			what = plural(what)
		}
		parts = append(parts, what+" "+list2(shown))
	}
	names("machine", s.Machines)
	names("tag", s.Tags)
	names("owner", s.Owners)
	out := "All machines"
	if len(parts) > 0 {
		out = strings.Join(parts, " or ")
		out = upperFirst(out)
	}
	switch {
	case b.doc.Owner != "":
		out += ", findings of " + vis(b.doc.Owner, 100)
	case b.doc.NoOwner:
		out += ", findings that nobody owns"
	}
	if len(s.Verdicts) == 0 {
		out += ", all verdicts"
	} else {
		var v []string
		for _, x := range s.Verdicts {
			v = append(v, strings.ToLower(core.VerdictLabel(x)))
		}
		out += ". Verdict " + strings.Join(v, " or ")
	}
	if len(s.Priorities) == 0 {
		out += ", all priorities"
	} else {
		var v []string
		for _, x := range s.Priorities {
			v = append(v, strings.ToLower(level(x)))
		}
		out += ". Priority " + strings.Join(v, " or ")
	}
	if s.KEVOnly {
		out += ". Known exploited only"
	}
	if x := b.doc.Brief; x != nil {
		out += ". " + vis(x.ID, 40) + " only"
	}
	return out + b.picked()
}

func list2(names []string) string { return list(names) }

func (b *builder) filtered() bool {
	s := b.doc.Scope
	return len(s.Verdicts)+len(s.Priorities) > 0 || s.KEVOnly
}

// onlyWhat says that an answer is not about everything, "" when it is.
func (b *builder) onlyWhat() string {
	picked := b.doc.Scope.Picked != nil
	switch {
	case picked && b.filtered():
		return "This counts only what was picked and what the filters of the report let through."
	case picked:
		return "This counts only what was picked for the report."
	case b.filtered():
		return "This counts only what the filters of the report let through."
	}
	return ""
}

func (b *builder) machineSentence() string {
	n := b.doc.Machines
	if n.InScope == 0 {
		return "None. No machine matches the scope"
	}
	parts := []string{num(n.Checked) + " checked"}
	if x := n.Failed + n.Late; x > 0 {
		parts = append(parts, num(x)+" checked earlier and not now")
	}
	if n.Never > 0 {
		parts = append(parts, num(n.Never)+" never checked")
	}
	if n.Off > 0 {
		parts = append(parts, num(n.Off)+" switched off")
	}
	out := num(n.InScope) + " selected. " + strings.Join(parts, ", ")
	if n.NotPicked > 0 {
		out += ". " + num(n.NotPicked) + " more " + is(n.NotPicked, "is", "are") + " in the scope and " + is(n.NotPicked, "was", "were") + " not picked"
	}
	if n.NotChecked() == 0 {
		return out
	}
	switch b.doc.Type {
	case core.ReportExecutive:
		if slices.Contains(b.doc.Sections, "not_checked_short") {
			out += ". See Not checked"
		}
	case core.ReportTechnical:
		out += ". Each one says so under its name"
	case core.ReportCoverage:
		out += ". See Access of each machine"
	case core.ReportEvidence:
		out += ". See machines.csv"
	default:
		out += ". The report Coverage lists them"
	}
	return out
}

func (b *builder) findingSentence() string {
	n := b.doc.Findings
	if b.doc.Type == core.ReportEvidence && b.doc.Evidence != nil {
		e := b.doc.Evidence
		return count(e.Findings, "finding") + " open at any time in the period, " + num(e.Closed) + " of them closed with a fix"
	}
	parts := []string{num(n.Open) + " open"}
	if n.Accepted > 0 {
		parts = append(parts, num(n.Accepted)+" with an accepted risk")
	}
	if n.FalseAlarms > 0 {
		parts = append(parts, num(n.FalseAlarms)+" called a false alarm")
	}
	out := strings.Join(parts, ", ")
	switch {
	case n.LeftOut > 0:
		out += ". " + num(n.LeftOut) + " open " + is(n.LeftOut, "one is", "ones are") + " left out by the filters" + ofThem(n.LeftOutExposed)
	case b.filtered():
		out += ". The filters leave none out"
	default:
		out += ". None left out by a filter"
	}
	if n.NotPicked > 0 {
		out += ". " + num(n.NotPicked) + " more " + is(n.NotPicked, "is", "are") + " open in the scope and " + is(n.NotPicked, "was", "were") + " not picked" + ofThem(n.NotPickedExposed)
	}
	if n.Summed > 0 {
		out += ". " + num(n.Summed) + " of them are exposed by version alone: they are counted and not listed one by one"
	}
	return out
}

// summedTail says that the past of the findings that are only counted is not
// in the report, "" when it has all findings.
func (b *builder) summedTail() string {
	n := b.doc.Findings.Summed
	if n == 0 {
		return ""
	}
	return "This is without " + count(n, "finding") + " that " + is(n, "is", "are") + " exposed by version alone: there are too many findings to follow each one."
}

func (b *builder) contentSentence() []Span {
	c := b.doc.Content
	if !c.Known {
		return text(attend("No detection content was loaded when this report was made"))
	}
	out := "Content " + num64(c.Version)
	if !c.GeneratedAt.IsZero() {
		out += " of " + b.longDay(c.GeneratedAt) + ", " + b.age(c.GeneratedAt)
	}
	spans := text(plain(out))
	if c.Stale {
		spans = append(spans, attend(", out of date"))
	}
	skipped := "none skipped"
	if c.Skipped > 0 {
		skipped = num(c.Skipped) + " skipped"
	}
	return append(spans, plain(". "+count(c.Loaded, "detection")+" loaded, "+skipped))
}

func num64(n int64) string { return fmt.Sprint(n) }

func (b *builder) age(t time.Time) string {
	h := int(b.doc.AsOf.Sub(t) / time.Hour)
	switch {
	case h < 1:
		return "less than an hour old"
	case h < 48:
		return count(h, "hour") + " old"
	}
	return count(h/24, "day") + " old"
}

func (b *builder) reviewSentence() string {
	n := b.doc.Findings
	own := n.Open - n.FromFeed
	var out string
	switch {
	case n.Open == 0:
		return "No open finding rests on a detection that nobody reviewed"
	case own == 0:
	case n.NotReviewed == 0:
		out = "Every one of the " + count(own, "finding") + " from a detection of its own rests on a reviewed one"
		if own == 1 {
			out = "The finding from a detection of its own rests on a reviewed one"
		}
	default:
		out = num(n.NotReviewed) + " of " + count(own, "finding") + " " + is(n.NotReviewed, "rests", "rest") + " on detections that no person reviewed"
	}
	if n.FromFeed > 0 {
		if out != "" {
			out += ". "
		}
		out += num(n.FromFeed) + " " + is(n.FromFeed, "rests", "rest") + " on version data alone"
		if len(n.BatchReviews) > 0 {
			var names []string
			for _, x := range n.BatchReviews[:min(len(n.BatchReviews), 3)] {
				names = append(names, vis(x, 60))
			}
			out += ", batch review by " + list(names)
		}
	}
	return out
}

// ---------- the last section ----------

func (b *builder) limits() Section {
	c := b.doc.Content
	first := "It covers the machines named above, at the times named above. "
	if c.Known {
		first = "It covers the machines named above, at the times named above, with the detections of content version " + num64(c.Version) + ". That content holds " + count(c.Loaded, "detection") + ". "
	}
	own := " A container that was added as a machine of its own is checked there."
	if b.kind == core.ReportExecutive { // it has two pages, and the first one says the number of detections and on how many machines containers run
		first, own = "It covers the machines named above, at the times named above. ", ""
	}
	p := func(spans ...Span) Block { return Para{Look: Limit, Spans: spans} }
	if b.doc.Brief != nil {
		return b.briefLimits(p)
	}
	return Section{Key: core.SectionLimits, Name: "What this report cannot tell", Blocks: []Block{
		p(plain(first), strong("A flaw without a detection is not found"), plain(", and this report does not say so for each flaw. "), strong("The software inside of containers is not in it."), plain(own)),
		p(strong("A machine that was not checked is not a machine without findings."), plain(fmt.Sprintf(" A machine counts as checked when its last scan worked and is at most %d days old.", frozen.CheckedDays))),
		p(plain("\u201cFirst seen\u201d is when " + brand.Name + " first saw a finding, not when the flaw appeared. \u201cClosed\u201d is when a later scan no longer found it, not when the update was installed.")),
		p(plain("This report is not a certificate, not an attestation and not a statement of compliance with any standard.")),
	}}
}

// ---------- the answer ----------

func (b *builder) answer() Section {
	var s Section
	switch b.kind {
	case core.ReportExecutive:
		s.Blocks = b.executiveAnswer()
	case core.ReportChanges:
		s.Blocks = b.changesAnswer()
	case core.ReportClosed:
		s.Blocks = b.closedAnswer()
	case core.ReportTargets:
		s.Blocks = b.targetsAnswer()
	case core.ReportAccepted:
		s.Blocks = b.acceptedAnswer()
	case core.ReportCoverage:
		s.Blocks = b.coverageAnswer()
	case core.ReportBrief:
		s.Blocks = b.briefAnswer()
	}
	return s
}

func answer(one string, lead ...string) []Block {
	out := []Block{Answer{one}}
	if l := strings.TrimSpace(strings.Join(slices.DeleteFunc(lead, func(s string) bool { return s == "" }), " ")); l != "" {
		out = append(out, Para{Look: Lead, Spans: text(plain(l))})
	}
	return out
}

// notCheckedTail is the sentence that no answer may leave out.
func (b *builder) notCheckedTail() string {
	n := b.doc.Machines.NotChecked()
	if n == 0 {
		return b.versionTail()
	}
	return strings.TrimSpace(count(n, "machine") + " " + is(n, "was", "were") + " not checked, so the real number may be higher. " + b.versionTail())
}

// versionTail says that flaws can be missing because the version data does not
// cover a checked machine or because containers run there, and that an update is
// no end while the old program runs. "" when there is nothing of it.
func (b *builder) versionTail() string {
	m := b.doc.Machines
	rest := ""
	if m.Restart > 0 {
		rest = "On " + count(m.Restart, "machine") + " a program runs since before its update or removal, so the old code is still there."
	}
	if web := core.UndecidedText(m.Undecided); web != "" {
		rest = strings.TrimSpace(web + " " + rest)
	}
	if m.Containers > 0 {
		rest = strings.TrimSpace("Containers run, or may run, on " + count(m.Containers, "checked machine") + ". The scans did not look into them. " + rest)
	}
	gaps := m.VersionGaps - m.Undecided
	if gaps == 0 {
		return rest
	}
	var why []string
	if m.NoVersionData > 0 {
		if gaps == 1 {
			return strings.TrimSpace("There is no version data for the system of 1 checked machine. Flaws can be missing there. " + rest)
		}
		why = append(why, "for "+num(m.NoVersionData)+" there is none")
	}
	if m.Unread > 0 {
		why = append(why, "the packages of "+num(m.Unread)+" could not be read")
	}
	if m.Unsupported > 0 {
		why = append(why, num(m.Unsupported)+" "+is(m.Unsupported, "gets", "get")+" no security fixes for everybody any more")
	}
	out := "The version data does not cover " + count(gaps, "checked machine") + " in full"
	if len(why) > 0 {
		out += ": " + strings.Join(why, ", ")
	}
	return strings.TrimSpace(out + ". Flaws can be missing there. " + rest)
}

func (b *builder) versionTailAfter() string {
	if t := b.versionTail(); t != "" {
		return " " + t
	}
	return ""
}

// appliesWords are the five answers of the pages, for all open findings of a report. It is "" in
// a report that was made before they were kept.
func appliesWords(a core.AnswerCounts) string {
	if a.Total() == 0 {
		return ""
	}
	var out []string
	for _, x := range core.Answers() {
		if n := a.Get(x); n > 0 {
			out = append(out, lowerFirst(x.Word())+" "+num(n))
		}
	}
	return "Do they apply here? " + strings.ToUpper(out[0][:1]) + out[0][1:] + strings.Join(append([]string{""}, out[1:]...), ", ") + "."
}

// unknown stands in place of a number that nobody has.
const unknown = "Unknown"

// executiveAnswer makes one sentence from fixed rules. The order matters:
// what makes every other number doubtful comes first, and a good answer needs
// that every machine was checked.
func (b *builder) executiveAnswer() []Block {
	m, f := b.doc.Machines, b.doc.Findings
	exposedOn := "on " + num(f.ExposedOn) + " of " + count(m.InScope, "machine")
	exposed := count(f.Exposed, "finding") + " " + is(f.Exposed, "is", "are") + " exposed " + exposedOn
	if f.ExposedUnread > 0 {
		exposed += ", " + num(f.ExposedUnread) + " of them not reviewed"
	}
	exposed += "."
	// What attackers use comes first, when the report knows how many flaws and
	// machines that is.
	used := ""
	if b.doc.Type == core.ReportExecutive && f.UsedOn > 0 {
		used = "Attackers use " + lowerFirst(fewWords(f.UsedFlaws)) + " of our open flaws. We have " + is(f.UsedFlaws, "it", "them") + " on " + num(f.UsedOn) + " of " + count(m.InScope, "machine") + "."
	}
	// What gets no fixes any more has the verdict of a flaw, and is none.
	ended := ""
	switch n := f.Ended; {
	case n == 0:
	case f.Exposed == 1:
		ended = "It is no flaw: a system, a program or a device there gets no security fixes any more."
	case n == f.Exposed:
		ended = "None of them is a flaw: a system, a program or a device there gets no security fixes any more."
	default:
		ended = fewWords(n) + " of them " + is(n, "is no flaw: it says", "are no flaws: they say") + " that a system, a program or a device gets no security fixes any more."
	}
	// Without the lists about attacks, or with old ones, silence is no answer.
	gap := ""
	if missing := core.AttacksMissingText(b.doc.Content.AttacksMissing); missing != "" && f.Open > 0 {
		if gap = "Whether attackers use one of them is not known: " + missing + "."; f.KEV > 0 {
			gap = "Attackers can use more of them: " + missing + "."
		}
	}
	kev := ""
	switch {
	case f.Exposed == 0:
	case f.ExposedKEV == 0 && b.doc.Content.AttacksMissing != "":
		kev = "Whether attackers use " + is(f.Exposed, "it", "one of them") + " is not known: " + core.AttacksMissingText(b.doc.Content.AttacksMissing) + "."
	case f.ExposedKEV == 0:
		kev = "None of them is known to be used by attackers."
		if f.Exposed == 1 {
			kev = "It is not known to be used by attackers."
		}
	case f.Exposed == 1:
		kev = "Attackers are known to use it."
	default:
		kev = "Attackers are known to use " + num(f.ExposedKEV) + " of them."
	}
	version := ""
	if f.ByVersion > 0 {
		version = num(f.ByVersion) + " " + is(f.ByVersion, "finding is", "findings are") + " known from the installed version, and no single check has proven " + is(f.ByVersion, "it", "them") + "."
		if f.Exposed > 0 { // more than those of the sentence before
			version = strings.Replace(version, " finding", " more finding", 1)
		}
	}
	if n := f.KEV - f.ExposedKEV; n > 0 {
		// An answer that names the exploited ones among the exposed must not
		// hide that there are others.
		version = strings.TrimSpace(version + " Of the open findings that are not known to be exposed, " + num(n) + " " + is(n, "has a flaw", "have a flaw") + " that attackers use.")
	}
	says := appliesWords(f.Applies)
	version = strings.TrimSpace(says + " " + version)
	filter := b.onlyWhat()
	remark := ""
	var out []Block
	switch {
	case m.InScope == 0:
		return answer("No machine is in the scope of this report.", "So it says nothing about any machine. Choose other machines, tags or owners.")
	case m.Checked == 0:
		earlier := "Nothing is known about them."
		if f.Open > 0 {
			earlier = count(f.Open, "finding") + " of earlier scans " + is(f.Open, "is", "are") + " still open, " + num(f.Exposed) + " of them exposed."
			if says != "" {
				earlier = count(f.Open, "finding") + " of earlier scans " + is(f.Open, "is", "are") + " still open. " + says
			}
		}
		out = answer("No machine was checked.", "This report cannot say what is exposed now.", earlier)
	case b.doc.Content.Stale || !b.doc.Content.Known:
		out = answer("The detections are out of date, so this answer is not complete.", "By what they know, "+lowerFirst(exposed), ended, kev, version, b.notCheckedTail(), filter)
	case used != "":
		out = answer(used, b.usedLead(), gap, b.notCheckedTail(), filter)
		remark = version // the numbers below say the rest
	case f.Exposed > 0:
		if f.ExposedKEV == 0 {
			gap = "" // the sentence about the exposed ones says it
		}
		out = answer(exposed, ended, kev, version, gap, b.notCheckedTail(), filter)
	case f.Open > 0:
		unknown := b.verdictTotal(model.VerdictAffectedExposureUnknown) + b.verdictTotal(model.VerdictVersionUnknown)
		u := ""
		if unknown > 0 {
			u = "For " + num(unknown) + " it is not known whether they are, because a value or the vendor data is missing."
		}
		head := count(f.Open, "finding") + " " + is(f.Open, "is", "are") + " open, and none is known to be exposed."
		if a := f.Applies; a.Yes > 0 {
			head = count(f.Open, "finding") + " " + is(f.Open, "is", "are") + " open, and " + num(a.Yes) + " of them " + is(a.Yes, "applies", "apply") + " here."
		} else if a.Total() > 0 {
			head = count(f.Open, "finding") + " " + is(f.Open, "is", "are") + " open, and none is known to apply here."
		}
		out = answer(head, version, gap, u, b.notCheckedTail(), filter)
	case m.NotChecked() > 0:
		out = answer("No open findings on the "+count(m.Checked, "machine")+" that "+is(m.Checked, "was", "were")+" checked.", "Nothing is known about "+is(m.NotChecked(), "1 other machine", num(m.NotChecked())+" others")+", because no scan of "+is(m.NotChecked(), "it", "them")+" worked lately.", b.versionTail(), filter)
	case m.Undecided == m.Checked:
		out = answer("Nothing could be decided.", b.versionTail(), filter)
	default:
		out = answer("No open findings in what was checked.", b.checkedWith(), b.versionTail(), filter)
	}
	late := "exposed and past the due date"
	lateN := num(f.OverdueExp)
	noDates := false
	if t := b.doc.Targets; t != nil && len(t.Policies) == 0 && f.OverdueExp == 0 && t.Cases == 0 {
		noDates, late, lateN = true, "no due dates are set", "None"
	}
	if m.Checked == 0 && f.Open == 0 {
		// A zero would say that somebody looked.
		if !noDates {
			lateN = unknown
		}
		return append(out, Figures{{unknown, "exposed findings"}, {unknown, "known exploited findings"}, {lateN, late}, {num(m.NotChecked()), "of " + count(m.Enabled(), "machine") + " not checked"}})
	}
	kevN := num(f.ExposedKEV)
	if f.ExposedKEV == 0 && b.doc.Content.AttacksMissing != "" {
		kevN = unknown
	}
	out = append(out, Figures{
		{num(f.Exposed), "exposed " + is(f.Exposed, "finding", "findings") + " on " + count(f.ExposedOn, "machine")},
		{kevN, "of them known exploited"},
		{lateN, late},
		{num(m.NotChecked()), "of " + count(m.Enabled(), "machine") + " not checked"},
	})
	if remark != "" {
		out = append(out, Para{Look: Small, Spans: text(plain(remark))})
	}
	return out
}

// usedLead says how much is known about the machines with a flaw that attackers
// use.
func (b *builder) usedLead() string {
	f := b.doc.Findings
	out := fewWords(f.UsedProven) + " of these machines " + is(f.UsedProven, "is", "are") + " proven open to attack"
	if f.UsedProven == 0 {
		out = "None of these machines is proven open to attack"
	}
	if n := f.UsedOn - f.UsedProven; n > 0 {
		out += ", " + num(n) + " " + is(n, "runs", "run") + " an old version"
	}
	out += "."
	if f.UsedMaybe > 0 {
		out += " On " + num(f.UsedMaybe) + " more nobody can tell yet."
	}
	return out + " This says what attackers use elsewhere. It does not say that we were attacked."
}

// checkedWith says how many detections looked at the checked machines. It counts
// those that gave an answer there and not those that are loaded: most of the
// loaded ones have nothing to ask a web address.
func (b *builder) checkedWith() string {
	m := b.doc.Machines
	low, high := -1, 0
	for _, x := range b.current() {
		if x.State == frozen.Checked && x.Checks != nil {
			if low < 0 || x.Checks.Evaluated < low {
				low = x.Checks.Evaluated
			}
			high = max(high, x.Checks.Evaluated)
		}
	}
	say := "All " + count(m.Enabled(), "machine") + " were checked"
	if m.Enabled() == 1 {
		say = "The machine was checked"
	}
	switch {
	case low < 0:
		return say + "."
	case low == high:
		return say + " with " + count(high, "detection") + "."
	}
	return say + ", each with " + num(low) + " to " + count(high, "detection") + "."
}

func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func lowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

func (b *builder) verdictTotal(v model.Verdict) int {
	for _, x := range b.doc.Findings.ByVerdict {
		if x.Verdict == v {
			return x.Total
		}
	}
	return 0
}

// Summary returns the first section as names and values, for the sheet of a
// workbook that says what the lists are about.
func Summary(p *Page) [][2]string {
	out := [][2]string{{"Report", p.Title}, {"Kind", p.Subtitle}}
	if p.Brand.Name != "" {
		out = append(out, [2]string{"From", p.Brand.Name})
	}
	for _, s := range p.Sections {
		for _, b := range s.Blocks {
			if f, ok := b.(Facts); ok && s.Key == core.SectionAbout {
				for _, x := range f.Items {
					out = append(out, [2]string{x.Name, PlainText(x.Text)})
				}
			}
			if x, ok := b.(Para); ok && s.Key == core.SectionLimits {
				out = append(out, [2]string{s.Name, PlainText(x.Spans)})
			}
		}
	}
	return append(out, [2]string{"Handling", p.Handling})
}

// PlainText is the text of spans without their looks.
func PlainText(spans []Span) string {
	var b strings.Builder
	for _, s := range spans {
		b.WriteString(s.Text)
	}
	return b.String()
}
