package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/page"
	"provaset/internal/model"
)

// Sentences and pictures of reports that were not true, as two attackers have found them.

func allText(t *testing.T, p *page.Page) string {
	t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The report asked for the time to repair the access of 89 machines that nobody had
// started a scan for.
func TestTheReportAsksForWhatIsMissing(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	decide := core.ReportItem{Section: "executive.decide"}
	doc := b.document(t, b.make(t, custom(decide)))
	for _, x := range doc.Asks {
		if x.Kind != frozen.AskAccess {
			continue
		}
		n := map[frozen.MachineState]int{}
		for _, m := range doc.MachineList {
			if m.Owner == x.Owner && m.State != frozen.Checked && m.State != frozen.Off {
				if m.State == frozen.Never && m.Reason != noScanYet {
					m.State = frozen.Failed
				}
				n[m.State]++
			}
		}
		for state, k := range n {
			if k > n[x.Why] {
				t.Errorf("the report names %q for %d machines, and %d are %q", x.Why, n[x.Why], k, state)
			}
		}
		if n[x.Why] == 0 {
			t.Errorf("no machine of %s is %q", x.Owner, x.Why)
		}
	}
	few := *doc
	few.Asks = nil
	want := map[frozen.MachineState]string{frozen.Late: "Ask Office to start the scans again.", frozen.Never: "Ask Office for the first scan.", frozen.Failed: "Give Office the time to repair the access."}
	for why := range want {
		few.Asks = []frozen.Ask{{Kind: frozen.AskAccess, Owner: "Office", Machines: 89, Of: 89, Why: why}}
		if x := buildItem(t, &few, decide).Sections[1].Blocks[0].(page.Asks).Items[0]; x.Do != want[why] || why != frozen.Failed && strings.Contains(x.Do+x.Why, "access") {
			t.Errorf("%s: %+v", why, x)
		}
	}
}

// 35 machines were twice in the picture of the first page, and 35 others were missing.
func TestThePictureHasEachMachineOnce(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	doc := b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportExecutive}))
	if doc.Findings.UsedFlaws == 0 {
		t.Fatal("the estate has no flaw that attackers use")
	}
	full := b.document(t, b.make(t, custom(core.ReportItem{Section: "technical.findings"}, core.ReportItem{Section: "technical.machines"})))
	used := map[int]bool{}
	for _, f := range full.FindingList {
		if f.KEV && f.State == core.FindingOpen && (f.Verdict == model.VerdictExposed || f.Verdict == core.ExposedByVersion) {
			used[f.Machine] = true
		}
	}
	lost := 0
	for i, m := range full.MachineList[:full.Machines.InScope] {
		if m.State != frozen.Checked && !used[i] {
			lost++
		}
	}
	p, err := page.Build(doc, core.MaxReportRows)
	if err != nil {
		t.Fatal(err)
	}
	got := map[page.Fill]int{}
	for _, x := range p.Dots.Parts {
		got[x.Fill] = x.N
	}
	if got[page.FillAttend] != lost || got[page.FillExposed]+got[page.FillVersion] != len(used) {
		t.Errorf("%+v, and %d machines without such a flaw were not checked, %d have one", p.Dots.Parts, lost, len(used))
	}
}

// "77 findings are exposed, 11 more than at the start. Nothing changed."
func TestAnotherVerdictIsAChange(t *testing.T) {
	b := newBench(t, estate{machines: 20, days: 40})
	answer, sum := core.ReportItem{Section: "changes.answer"}, core.ReportItem{Section: "changes.ledger"}
	doc := *b.document(t, b.make(t, custom(answer, sum, core.ReportItem{Section: "changes.comparability"})))
	doc.Flow = &frozen.Flow{Start: frozen.Pair{All: 100, Exposed: 66}, Steps: []frozen.Step{{Kind: frozen.StepVerdict, Pair: frozen.Pair{Exposed: 11}, Findings: 11}}, End: frozen.Pair{All: 100, Exposed: 77}}
	if got := allText(t, buildItem(t, &doc, answer)); strings.Contains(got, "Nothing changed") || !strings.Contains(got, "11 have another verdict or priority, which made 11 more exposed.") {
		t.Errorf("%s", got)
	}
	doc.Flow.Steps, doc.Flow.End = nil, doc.Flow.Start
	if got := allText(t, buildItem(t, &doc, answer)); !strings.Contains(got, "Nothing changed.") {
		t.Errorf("%s", got)
	}
	// The first line of the sum is the end of the day before, as on the start pages.
	day := doc.Period.From.In(mustZone(t, doc.Zone)).AddDate(0, 0, -1).Format("2 January")
	if got := allText(t, buildItem(t, &doc, sum)); !strings.Contains(got, "Open on "+day) {
		t.Errorf("no line for %s: %s", day, got)
	}
}

func mustZone(t *testing.T, name string) *time.Location {
	t.Helper()
	z, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

// "16 were closed", and nobody said that three of them are open again.
func TestClosedAndOpenAgain(t *testing.T) {
	b := newBench(t, estate{machines: 20, days: 40})
	answer := core.ReportItem{Section: "closed.answer"}
	doc := *b.document(t, b.make(t, custom(answer)))
	row := frozen.ClosedRow{Verdict: model.VerdictExposed, End: core.SpanEnd(core.ResolvedFixedVersion), ClosedAt: doc.AsOf}
	again := row
	again.Again = doc.AsOf
	closed := *doc.Closed
	closed.Rows = []frozen.ClosedRow{row, again, again}
	doc.Closed = &closed
	if got := allText(t, buildItem(t, &doc, answer)); !strings.Contains(got, "3 findings were closed") || !strings.Contains(got, "Two of them are open again.") {
		t.Errorf("%s", got)
	}
}

// "3 findings are open. 3 more findings are exposed by version alone", and there are 3.
func TestMoreThanNothing(t *testing.T) {
	b := newBench(t, estate{machines: 20, days: 40})
	answer := core.ReportItem{Section: "executive.answer"}
	doc := *b.document(t, b.make(t, custom(answer)))
	doc.Findings = frozen.FindingNumbers{ByVerdict: doc.Findings.ByVerdict, Open: 3, ByVersion: 3}
	if got := allText(t, buildItem(t, &doc, answer)); strings.Contains(got, "more finding") || !strings.Contains(got, "3 findings are exposed by version alone") {
		t.Errorf("%s", got)
	}
}

// A report of a console without the lists about attacks said that no flaw is known to be
// used.
func TestAReportWithoutTheListsAboutAttacks(t *testing.T) {
	b := newBench(t, estate{machines: 20, days: 40})
	answer := core.ReportItem{Section: "executive.answer"}
	doc := *b.document(t, b.make(t, custom(answer)))
	doc.Findings.UsedFlaws, doc.Findings.UsedOn, doc.Findings.KEV, doc.Findings.ExposedKEV, doc.Content.Stale = 0, 0, 0, 0, false
	for missing, want := range map[string]string{"": "known to be used by attackers.", model.AttackNoData: "is not known: the content has no lists about attacks."} {
		doc.Content.AttacksMissing = missing
		if got := allText(t, buildItem(t, &doc, answer)); !strings.Contains(got, want) || strings.Contains(got, `"Unknown"`) != (missing != "") {
			t.Errorf("%q: %s", missing, got)
		}
	}
}

// One function for the days that are left: the page said 16 and the report 15.
func TestDaysLeft(t *testing.T) {
	now := time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)
	for at, want := range map[time.Time]int{now.Add(-time.Hour): 0, now.Add(time.Hour): 0, time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC): 1, time.Date(2027, 1, 11, 9, 0, 0, 0, time.UTC): 16} {
		if got := frozen.DaysLeft(now, at, time.UTC); got != want {
			t.Errorf("%v: %d days, want %d", at, got, want)
		}
	}
}
