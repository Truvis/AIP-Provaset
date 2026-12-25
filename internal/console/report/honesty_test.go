package report

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/page"
	"provaset/internal/model"
)

// tableOf returns the first table of a section.
func tableOf(t *testing.T, s page.Section) *page.Table {
	t.Helper()
	for _, b := range s.Blocks {
		if x, ok := b.(*page.Table); ok {
			return x
		}
	}
	t.Fatalf("%s has no table", s.Name)
	return nil
}

func cellText(c page.Cell) string {
	var out []string
	for _, l := range c.Lines {
		out = append(out, page.PlainText(l.Spans))
	}
	return strings.Join(out, "\n")
}

// column returns the cells of a column by its head, of one kind of row.
func column(t *testing.T, x *page.Table, head string, kind page.RowKind) (out []string) {
	t.Helper()
	i := slices.IndexFunc(x.Cols, func(c page.Col) bool { return c.Head == head })
	if i < 0 {
		return nil
	}
	for _, r := range x.Rows {
		if r.Kind == kind {
			out = append(out, cellText(r.Cells[i]))
		}
	}
	return out
}

// The numbers of the groups add up to the numbers that the report begins with.
// A finding under an exception is in none of them as exposed.
func TestGroupsAddUpToTheHeadline(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	doc := b.document(t, b.make(t, custom(core.ReportItem{Section: "technical.findings"}, core.ReportItem{Section: "remediation.updates"}, core.ReportItem{Section: "technical.machines"}, core.ReportItem{Section: "executive.by_group"})))
	f := doc.Findings
	under := 0
	for _, x := range doc.FindingList {
		if x.State != core.FindingOpen && x.Verdict == model.VerdictExposed {
			under++
		}
	}
	if under == 0 || f.Accepted == 0 {
		t.Fatal("the sample has no accepted finding that is exposed")
	}
	want := func(what string, got []string, n int) {
		t.Helper()
		if len(got) != 1 || got[0] != comma(n) {
			t.Errorf("%s: %q, want %d", what, got, n)
		}
	}
	part, _ := core.CustomPartOf("technical.findings")
	for _, by := range part.Groups {
		x := tableOf(t, buildItem(t, doc, core.ReportItem{Section: part.Key, Group: by, Detail: core.DetailSummary}).Sections[1])
		want("findings by "+string(by), column(t, x, "Findings", page.Sum), len(doc.FindingList))
		want("exposed by "+string(by), column(t, x, "Exposed", page.Sum), f.Exposed)
		want("known exploited by "+string(by), column(t, x, "Known exploited", page.Sum), f.KEV)
		want("late by "+string(by), column(t, x, "Late", page.Sum), f.Overdue)
		want("under an exception by "+string(by), column(t, x, "Accepted or false alarm", page.Sum), f.Accepted+f.FalseAlarms)
	}
	// One drawing counts one thing, and says which.
	for _, c := range []struct {
		section, unit string
		by            core.ReportGrouping
		sum           int
	}{
		{"technical.machines", "Open findings", core.ByOwner, f.Open},
		{"technical.findings", "Findings", core.ByExploitation, len(doc.FindingList)},
		{"remediation.updates", "Findings", core.ByExploitation, closedBy(doc)},
	} {
		s := buildItem(t, doc, core.ReportItem{Section: c.section, Group: c.by, Detail: core.DetailSummary}).Sections[1]
		d := tableOf(t, s).Data
		if d == nil || d.Unit != c.unit {
			t.Errorf("%s: the drawing counts %+v, want %q", c.section, d, c.unit)
			continue
		}
		n := 0
		for _, x := range d.Series {
			for _, v := range x.Values {
				n += v
			}
		}
		if n != c.sum {
			t.Errorf("%s: the bars add up to %d, want %d", c.section, n, c.sum)
		}
		if head := tableOf(t, s).Cols[1].Head; head != c.unit+", drawn" {
			t.Errorf("%s: the head of the bars is %q", c.section, head)
		}
	}
	// The machines that nobody checked are what that part is about.
	if d := tableOf(t, buildItem(t, doc, core.ReportItem{Section: "executive.not_checked_short", Detail: core.DetailSummary}).Sections[1]).Data; d.Unit != "Machines" {
		t.Errorf("the drawing of the machines that were not checked counts %q", d.Unit)
	}
	// A list of machines does not know how many findings are exposed, so its
	// drawing does not call them "Others" beside something exposed.
	if d := tableOf(t, buildItem(t, doc, core.ReportItem{Section: "technical.machines", Detail: core.DetailSummary}).Sections[1]).Data; len(d.Series) != 1 || d.Series[0].Name != "Open findings" {
		t.Errorf("the drawing of the machines: %+v", d.Series)
	}
	// An update on many machines is not many updates.
	note := buildItem(t, doc, core.ReportItem{Section: "remediation.updates", Detail: core.DetailSummary}).Sections[1].Note
	if strings.Contains(note, " updates in ") || !strings.Contains(note, "installations in") {
		t.Errorf("the summary of updates: %q", note)
	}
	// The lines of the owners and the sentence of the answer count differently,
	// and the difference is said.
	in := 0
	for _, g := range doc.Groups.Rows {
		in += g.Exposed
	}
	note = buildItem(t, doc, core.ReportItem{Section: "executive.by_group"}).Sections[1].Note
	if n := f.ExposedOn - in; (n > 0) != strings.Contains(note, "of an earlier scan") {
		t.Errorf("%d exposed machines have no line, and the remark is %q", n, note)
	}
}

func closedBy(d *frozen.Document) (n int) {
	for _, u := range d.Updates {
		if u.Fix.Kind == core.FixUpdate {
			n += u.All
		}
	}
	return n
}

func comma(n int) string {
	s := fmt.Sprint(n)
	if len(s) > 3 {
		return s[:len(s)-3] + "," + s[len(s)-3:]
	}
	return s
}

// Whatever columns somebody chooses, a row says that its finding is under an
// exception, or that nobody has seen the machine lately.
func TestDoubtsStandInEveryTable(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	doc := b.document(t, b.make(t, custom(core.ReportItem{Section: "technical.findings"}, core.ReportItem{Section: "targets.overdue"}, core.ReportItem{Section: "remediation.updates"})))
	unseen := 0
	for _, f := range doc.FindingList {
		if f.NotRun != "" || doc.MachineList[f.Machine].State != frozen.Checked {
			unseen++
		}
	}
	if unseen == 0 {
		t.Fatal("the sample has no machine that was not checked")
	}
	words := func(x core.ReportItem) string {
		return strings.Join(texts(buildItem(t, doc, x)), "\n")
	}
	for _, columns := range [][]string{{"title", "detection_id", "verdict"}, {"machine", "verdict"}, {"priority"}} {
		s := words(core.ReportItem{Section: "technical.findings", Columns: columns})
		if n := strings.Count(s, "Risk accepted until"); n != doc.Findings.Accepted {
			t.Errorf("%v: %d rows say that the risk was accepted, want %d", columns, n, doc.Findings.Accepted)
		}
		if n := strings.Count(s, "False alarm until"); n != doc.Findings.FalseAlarms {
			t.Errorf("%v: %d rows say that it is a false alarm, want %d", columns, n, doc.Findings.FalseAlarms)
		}
		if n := strings.Count(s, "Not checked since"); n != unseen {
			t.Errorf("%v: %d rows say that nobody has looked, want %d", columns, n, unseen)
		}
	}
	// It is not said twice.
	if s := words(core.ReportItem{Section: "technical.findings", Columns: []string{"machine", "state", "not_checked"}}); strings.Contains(s, "until") || strings.Contains(s, "Not checked since") {
		t.Error("a table with a column for it says it a second time")
	}
	for _, key := range []string{"targets.overdue", "remediation.updates"} {
		if s := words(core.ReportItem{Section: key, Columns: []string{"machine", "due_at"}}); !strings.Contains(s, "Not checked since") {
			t.Errorf("%s does not say which machines were not checked", key)
		}
	}
	// Full detail says "No" where that is news.
	if s := words(core.ReportItem{Section: "targets.overdue", Detail: core.DetailFull}); !strings.Contains(s, "Seen by the last scan") {
		t.Error("full detail hides that no scan has seen a finding lately")
	}
}

// neverChecked has machines that no scan has reached.
func neverChecked(t *testing.T) *bench {
	b := newBench(t, estate{})
	b.do(t, func(tx core.Tx) error {
		for i := range 6 {
			m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("never-%d", i), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://x@10.1.1.%d:22", i), Enabled: true, HostKey: core.HostKeyWaiting, Owner: "Web", Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: hale, CreatedAt: sampleNow.Add(-60 * day)}
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
		}
		return nil
	})
	return b
}

// A machine that nobody checked is no machine without findings: there is no
// zero and no line at the ground.
func TestNobodyLooked(t *testing.T) {
	b := neverChecked(t)
	for _, def := range []core.ReportDefinition{{Type: core.ReportExecutive, Formats: jsonOnly}, core.ReportStarters()[0].Definition} {
		def.Formats = jsonOnly
		p, err := page.Build(b.document(t, b.make(t, def)), core.MaxReportRows)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range p.Sections {
			for _, x := range s.Blocks {
				switch v := x.(type) {
				case page.Figures:
					if v[0].Number != "Unknown" || v[1].Number != "Unknown" || v[3].Number != "6" {
						t.Errorf("%s: the numbers are %+v", def.Type, v)
					}
				case *page.Chart:
					t.Errorf("%s: %s has a chart: %s", def.Type, s.Name, v.Label)
				}
			}
		}
		if s := strings.Join(texts(p), "\n"); !strings.Contains(s, "None of these machines was checked in the period") || !strings.Contains(s, "No machine was checked.") {
			t.Errorf("%s does not say that nobody looked", def.Type)
		}
	}
}

// The answer names the exploited flaws that are not known to be exposed, says
// why it does not count everything, and own words have a remark.
func TestTheAnswerHidesNothing(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	def := custom(core.ReportItem{Section: "executive.answer"}, core.ReportItem{Section: "technical.findings"})
	doc := b.document(t, b.make(t, def))
	say := func(doc *frozen.Document) string {
		p, err := page.Build(doc, core.MaxReportRows)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(texts(p), "\n")
	}
	other := doc.Findings.KEV - doc.Findings.ExposedKEV
	if other == 0 {
		t.Fatal("the sample has no such finding")
	}
	if s := say(doc); !strings.Contains(s, fmt.Sprintf("not known to be exposed, %d ", other)) {
		t.Errorf("the answer hides %d findings that attackers use", other)
	}
	def.Picks.Findings = []string{doc.FindingList[0].ID}
	if s := say(b.document(t, b.make(t, def))); !strings.Contains(s, "only what was picked for the report.") || strings.Contains(s, "filters of the report let through") {
		t.Error("a report about picks speaks of filters")
	}
	def.Verdicts = []model.Verdict{doc.FindingList[0].Verdict}
	if s := say(b.document(t, b.make(t, def))); !strings.Contains(s, "what was picked and what the filters") {
		t.Error("a report about picks and filters names only one of them")
	}
	def = core.ReportDefinition{Type: core.ReportExecutive, Formats: jsonOnly, Intro: "No machine has a flaw.", CoverNote: "All is well."}
	s := say(b.document(t, b.make(t, def)))
	if !strings.Contains(s, "A text of the sender. No scan says this.") || !strings.Contains(s, "A note of the sender. No scan says this") {
		t.Error("the introduction and the note below the title look like results")
	}
}

// A remark about the rest of a list names a file that has it. The workbook of a
// custom report has the lists and nothing else.
func TestTheRestIsWhereTheReportSays(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	for _, doc := range wholeDocuments(t, b) {
		for _, x := range doc.Items {
			part, _ := core.CustomPartOf(x.Section)
			d := *doc
			d.Items = []core.ReportItem{{Section: part.Key}}
			p, err := page.Build(&d, 1) // one row, so that every list is cut
			if err != nil {
				t.Fatal(err)
			}
			s := strings.Join(texts(p), "\n")
			if !part.List() && strings.Contains(s, "workbook") {
				t.Errorf("%s sends people to a workbook that does not have it", part.Key)
			}
			if x := p.Sections[1]; x.Total > x.Rows && !strings.Contains(s, " are in "+x.File) {
				t.Errorf("%s: %d of %d rows, and nothing says where the others are", part.Key, x.Rows, x.Total)
			}
		}
	}
}

// The head of a page has one line. A long name of the sender is cut there, and
// the date of the data never is.
func TestLongSenderInTheHeadOfAPage(t *testing.T) {
	name := strings.Repeat("Donaudampfschiff ", 6)
	p := &page.Page{Brand: page.Brand{Name: name}, State: name + ". State of 25 December 2026, 07:00 UTC"}
	for _, most := range []int{200, 80, 60, 45, 38, 10} {
		s := p.ShortState(func(s string) bool { return len(s) <= most })
		if !strings.HasSuffix(s, "State of 25 December 2026, 07:00 UTC") || len(s) > most && most >= 38 || most < 140 && most > 50 && !strings.HasPrefix(s, "Donau") {
			t.Errorf("%d letters: %q", most, s)
		}
	}
	if s := p.ShortState(func(string) bool { return true }); s != p.State {
		t.Errorf("a name that fits is cut: %q", s)
	}
	if s := (&page.Page{State: "x"}).ShortState(func(string) bool { return false }); s != "x" {
		t.Errorf("without a sender: %q", s)
	}
}

// "None." is good news only when somebody looked. Every section about findings
// says that nobody did, and with some machines missing, how many.
func TestNoneIsNoGoodNewsWithoutAScan(t *testing.T) {
	never := neverChecked(t)
	for _, doc := range wholeDocuments(t, never) {
		for _, x := range doc.Items {
			part, _ := core.CustomPartOf(x.Section)
			if part.Type == core.ReportAccepted || slices.Contains([]string{"technical.definitions", "technical.machines", "remediation.check_again", "targets.policy", "targets.matrix", "targets.answer", "targets.paused", "executive.targets_short", "coverage.content", "coverage.not_in_inventory", "executive.by_group", "executive.not_checked_short", "coverage.machines_summary", "coverage.scan_calendar", "coverage.access", "coverage.answer", "evidence.scans", "changes.comparability"}, x.Section) {
				continue // they are about something else, or name the machines
			}
			p := buildItem(t, doc, core.ReportItem{Section: x.Section})
			var words []string
			for _, bl := range p.Sections[1].Blocks {
				switch v := bl.(type) {
				case page.Para:
					words = append(words, page.PlainText(v.Spans))
				case page.Answer:
					words = append(words, v.Text)
				}
			}
			s := strings.ToLower(strings.Join(words, " "))
			if !strings.Contains(s, "no machine was checked") && !strings.Contains(s, "none of these machines was checked") {
				t.Errorf("%s of machines that nobody checked: %q", x.Section, s)
			}
			if strings.Contains(s, "as many as") || strings.Contains(s, "for every open finding") {
				t.Errorf("%s finds good news where nobody looked: %q", x.Section, s)
			}
		}
	}
	// Several of them say it once.
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	def := custom(core.ReportItem{Section: "targets.overdue"}, core.ReportItem{Section: "targets.due_soon"}, core.ReportItem{Section: "changes.reopened"})
	def.Scope.Tags, def.KEVOnly, def.Priorities = nil, true, []model.Level{model.LevelLow}
	def.Verdicts = []model.Verdict{model.VerdictPotential}
	p, err := page.Build(b.document(t, b.make(t, def)), 10)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(texts(p), "\n")
	if n := strings.Count(s, "6 machines were not checked."); n < 1 || n > 3 {
		t.Errorf("%d sentences say that 6 machines were not checked: %s", n, s)
	}
}
