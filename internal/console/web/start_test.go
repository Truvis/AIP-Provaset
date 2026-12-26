package web

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// startPages are the start pages with every filter and every board.
func startPages() []string {
	out := []string{"/", "/?by=tag", "/?view=programme&board=unit", "/?view=management&tag=web", "/?view=work&owner=Data", "/?view=work&tag=build", "/?view=security&owner=nobody-has-this-name", "/?view=audit&tag=web", "/?view=audit&period=2026-Q3", "/?view=audit&period=2026-Q4&owner=Data"}
	for _, v := range core.StartViews() {
		out = append(out, "/?view="+string(v))
	}
	for _, g := range []core.GroupBy{core.ByOwner, core.ByUnit, core.BySystem, core.ByTag} {
		out = append(out, "/?view=security&board="+string(g))
	}
	return out
}

func TestStartPages(t *testing.T) {
	openForAll(t, startPages(), nil)
}

func TestStartManagement(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	page := v.get("/?view=management").has(t, 200, "Friday, 25 December 2026", "Attackers use two of our open flaws. We have them on 4 of 41 machines.", "All of them are proven open to attack.", "On 3 more nobody can tell yet.",
		"Six of 41 machines were not checked, so the numbers may be higher.", "It does not say that you were attacked.", "Open to attack 4", "Others not checked 5", "16 findings on 14 machines", "+3 since 26 November", "Who needs help first",
		"No owner", "Nobody is responsible for them.", "Name an owner", "We kept 13 of 26 promises in 90 days", "More open than on 27 November: 13 then, 16 now", "Two risks are carried on purpose", "The next one comes on 28 December")
	// All four figures say what they were.
	page.has(t, 200, "All proven, 3 more not decided. +1 since 26 November")
	if n := strings.Count(page.text(), " since 26 November"); n != 4 {
		t.Errorf("%d figures say what they were", n)
	}
	// No number of a flaw, no score and no command stands there.
	main := page.Body[strings.Index(page.Body, `<main`):]
	if m := regexp.MustCompile(`>[^<]*(CVE-\d|CVSS|sudo apt)`).FindString(main); m != "" {
		t.Errorf("the page for the management says %q", m)
	}
	visit(t, demo.Options{Size: demo.Large}, "m.okafor").get("/?view=management").has(t, 200, "Attackers use three of our open flaws. We have them on 20 of 500 machines.", "Six of these machines are proven open to attack, 14 run an old version.")
	visit(t, demo.Options{Size: demo.Small}, "m.okafor").get("/?view=management").has(t, 200, "One open flaw is proven open to attack, on 1 of 3 machines.", "No source that was read says that attackers use it.", "The chart starts with the second week")
	visit(t, demo.Options{Size: demo.Empty}, "m.okafor").get("/").has(t, 200, "Nothing is known yet. Add the first machine.")
	visit(t, demo.Options{Stale: true}, "m.okafor").get("/?view=management").has(t, 200, "The detection content is 9 days old.", "The detection content is old, so newer flaws are missing here.")
}

func TestStartProgramme(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	v.get("/?view=programme").has(t, 200, "23 exposed findings are late. Six of them for more than 30 days.", "489 more are late by version alone.", "8 tasks are open, 6 are late", "Exposed, no task", "exposed findings have no task yet. Show them", "One of 4 urgent updates has a machine that no task has", "git on 14 machines", "No task yet",
		"In 7 days 48 became 54", "On 18 December 48 findings were exposed, today 54.", "Where late work collects", "Waits for a decision", "18 machines without an owner", "38 of 500 machines were not checked", "The key is not accepted", "Install the key again")
}

func TestStartSecurity(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	a := v.get("/?view=security").has(t, 200, "Exposed now, proven", "findings on 50 of 500 machines, 9 more than on 26 November", "One mark is one machine", "Not checked, 3 exposed before 38", "Three flaws that attackers use are open here", "14by version",
		"Four updates close what attackers use", "All 51 updates", "The last 24 hours", "Detection content 42", "Scan all machines")
	if n := strings.Count(a.Body, `data-tip="`); n < 500 {
		t.Errorf("the board has %d marks for 500 machines", n)
	}
	a.has(t, 200, "Scans of the next three days", "Web and edge, weekdaysToday, 11:00Tags edge, web", "Nightly scanTomorrow, 05:00All machines500")
	v.get("/?view=security&board=system").has(t, 200, "RHEL 9.4")
	v.get("/?view=security&board=nonsense").has(t, 400, "Machines are grouped by owner, unit, system or tag.")
	v.get("/?view=nonsense").has(t, 400, "The start pages are")
	v.get("/?view=security&owner=Data").has(t, 200, "Owner: Data", "58 machines")
	v.as("l.costa")                                                                                       // a viewer reads everything and is offered no change
	v.get("/?view=security").hasNot(t, "Scan all machines", "New report", "Scans of the next three days") // nor may a viewer read the schedules
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/?view=security").has(t, 200, "No flaw that attackers are known to use is open here", "No source that was read says that attackers use one of them.", "One update closes open findings")
}

func TestStartWork(t *testing.T) {
	v := visit(t, demo.Options{}, "t.nakamura")
	v.get("/?view=work").has(t, 200, "Payments: two updates until 2 January, none is late", "First, attackers use these", "glibc", "to 2.36-9+deb12u3", "sudo apt-get update && sudo apt-get install --only-upgrade libc6", "payments-ledger-reconciliation-worker-03",
		"This week", "One window for all of it", "None of them is the kernel.", "Nothing. What you report as installed waits here until a scan has proven it.", "All your machines were checked in the last scan.")
	v.as("j.hale")
	v.get("/?view=work").has(t, 200, "Platform: one update, and it is late", "0 of 3 proven", "S. Iyer reported it today, 06:05 UTC.", "After that: openssh for Debian 12", "edge-lb-03 and build-runner-07: no answer.", "4 findings, each proven by a scan")
	v.as("m.okafor") // in no team: no command is made for machines that nobody chose
	v.get("/?view=work").has(t, 200, "You are in no team yet.", "Choose one").hasNot(t, "--only-upgrade")
}

func TestStartAudit(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/?view=audit").has(t, 200, "1 January to 25 December 2026: 359 scans of 41 machines", "0 + 41 \u2212 0 = 41.", "December 2026", "On 9 days a machine had no good scan of the last 8 days.", "12 months", "The policy is version 1 of 14 September 2026, set by M. Okafor.",
		"Who carries which risk?", "6 findings were closed in 14 days, each by a scan", "1:8.9p1-3ubuntu0.13", "41 changes in 30 days.", "How many were open to attack?", "December 2026122", "There is no older number")
	a := v.get("/?view=audit&period=2026-Q4&tag=web").has(t, 200, "1 October to 25 December 2026: 86 scans of 41 machines", "Quarter", "October 2026", "Findings with a date, 1 October to 25 December 2026.", "closed in this period, each by a scan")
	a.hasNot(t, "September 2026390")
	if !strings.Contains(a.Body, `<option value="2026-Q4" selected>1 October to today`) || !strings.Contains(a.Body, `<input type="hidden" name="tag" value="web">`) || !strings.Contains(a.Body, `<option value="2026-Q3">1 July to 30 September 2026`) {
		t.Error("the period is not chosen in the form")
	}
	// The list behind a number has the same period.
	list := v.get(a.href(t, "/findings/closed?closed_before=2026-12-26&closed_since=2026-10-01")).has(t, 200, "from 1 October to 25 December 2026", "Closed since: 1 October 2026", "Closed before: 26 December 2026")
	v.checkPage(list)
	if a := v.get("/findings/closed?filter=form&is.closed=since-2026-10-01..2026-12-26&q=web"); a.Status != 303 || a.Header.Get("Location") != "/findings/closed?closed_before=2026-12-26&closed_since=2026-10-01&q=web" {
		t.Errorf("the filter leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	v.get("/?view=audit&period=2026-Q9").has(t, 400, "A period is a quarter such as 2026-Q4.")
}

// TestStartLead: the first sentence says what is known, and never more. Nobody
// reads "nothing is open" without the machines that were not checked.
func TestStartLead(t *testing.T) {
	lead := func(a core.AnswerBlock, f core.FiguresBlock) *startLead {
		b := startBuilder{blocks: map[core.BlockID]core.Block{core.BlockAnswer: {Answer: &a}, core.BlockFigures: {Figures: &f}}}
		return b.lead()
	}
	for _, x := range []struct {
		name string
		a    core.AnswerBlock
		f    core.FiguresBlock
		head string
		red  bool
		text string
		key  string
	}{
		{"nobody can tell", core.AnswerBlock{Case: core.AnswerAttacked, UsedFlaws: 1, UsedMachines: 2, UsedUndecided: 2, UsedNotChecked: 1, Machines: 5, NotChecked: 2}, core.FiguresBlock{}, "Attackers use one flaw that we may have. Nobody can tell yet on 2 of 5 machines.", false, "Two of 5 machines were not checked", "u2 t2 n1"},
		{"by version", core.AnswerBlock{Case: core.AnswerAttacked, UsedFlaws: 2, UsedMachines: 3, UsedVersion: 3, Machines: 5}, core.FiguresBlock{}, "Attackers use two of our open flaws. We have them on 3 of 5 machines.", false, "They run old versions. None of them is proven open to attack.", "va3 t2"},
		{"by version, and another one is proven", core.AnswerBlock{Case: core.AnswerAttacked, UsedFlaws: 1, UsedMachines: 3, UsedVersion: 3, Machines: 5, Extents: core.Extents{Proven: core.Extent{Findings: 16, Flaws: 4, Machines: 4}, ProvenOthers: core.Extent{Findings: 16, Flaws: 4, Machines: 4}}}, core.FiguresBlock{}, "Attackers use one of our open flaws. We have it on 3 of 5 machines.", false, "They run old versions. It is not proven open to attack. 4 other flaws are proven open to attack, on 4 machines.", "va3 t2"},
		{"exposed", core.AnswerBlock{Extents: core.Extents{Proven: core.Extent{Findings: 6, Flaws: 4, Machines: 2}}, Case: core.AnswerExposed, Machines: 5, NotChecked: 2, ExposedNotChecked: 1}, core.FiguresBlock{Exposed: core.Figure{Now: 4}, ExposedMachines: 2}, "Four open flaws are proven open to attack, on 2 of 5 machines.", true, "No source that was read says that attackers use one of them.", "x2 t2 n1"},
		{"exposed, and nobody can tell", core.AnswerBlock{Extents: core.Extents{Proven: core.Extent{Findings: 4, Flaws: 4, Machines: 2}}, Case: core.AnswerExposed, Machines: 5, UsedFlaws: 1, UsedMachines: 1, UsedUndecided: 1}, core.FiguresBlock{Exposed: core.Figure{Now: 4}, ExposedMachines: 2}, "Four open flaws are proven open to attack, on 2 of 5 machines.", true, "On 1 machine nobody can tell yet about a flaw that attackers use.", "x2 t3"},
		{"only versions", core.AnswerBlock{Extents: core.Extents{Versions: core.Extent{Findings: 2, Flaws: 1, Machines: 2}}, Case: core.AnswerByVersion, Machines: 5, Uncovered: 1}, core.FiguresBlock{ByVersion: 1}, "Nothing is proven open to attack, and old versions are installed.", false, "1 flaw comes from the version alone, on 2 machines. Nobody has looked whether it can be reached. On 1 machine not everything could be checked.", "t5"},
		{"checked in part", core.AnswerBlock{Case: core.AnswerGaps, Machines: 5, Uncovered: 2, OldCode: 1, ReadLess: 1, ContentFiles: 1}, core.FiguresBlock{}, "Nothing is open where we looked.", false, "On 2 machines not everything could be checked. On 1 machine a program runs since before its update, with the old code. On 1 machine less could be read than before. 1 file of the detection content is not in use as it was signed, so flaws can be missing here.", "t5"},
		{"gaps", core.AnswerBlock{Case: core.AnswerGaps, Machines: 5, NotChecked: 5, ContentStale: true}, core.FiguresBlock{}, "Nothing is open where we looked.", false, "Five of 5 machines were not checked, so the numbers may be higher. The detection content is old", "n5"},
		{"never scanned", core.AnswerBlock{Case: core.AnswerNotScanned, Machines: 1, NotChecked: 1}, core.FiguresBlock{}, "No machine has been checked yet.", false, "So nothing is known about it. That is no good news.", "n1"},
		{"one is paused", core.AnswerBlock{Extents: core.Extents{Proven: core.Extent{Findings: 1, Flaws: 1, Machines: 1}}, Case: core.AnswerExposed, Machines: 1, Paused: 1, ExposedNotChecked: 1}, core.FiguresBlock{Exposed: core.Figure{Now: 1}, ExposedMachines: 1, Paused: 1}, "One open flaw is proven open to attack, on 1 of 2 machines.", true, "1 machine is paused and was not checked.", "x1 t1"},
		{"all are paused", core.AnswerBlock{Case: core.AnswerNoMachine, Paused: 2}, core.FiguresBlock{}, "No machine is switched on for checks.", false, "2 machines are paused and were not checked.", ""},
		{"clean and paused", core.AnswerBlock{Case: core.AnswerClean, Machines: 4, Paused: 1}, core.FiguresBlock{}, "Nothing is open on 4 machines.", false, "All of them were checked, with current data. 1 more machine is paused and was not checked.", "t4 n1"},
		{"nobody has looked for days", core.AnswerBlock{Case: core.AnswerNotCurrent, Machines: 5, NotChecked: 5}, core.FiguresBlock{}, "No machine was checked for more than 8 days, or the last scan did not get in.", false, "Nobody knows what is open there now.", "n5"},
		{"a release without fixes", core.AnswerBlock{Case: core.AnswerEnded, Machines: 5, Extents: core.Extents{Ended: core.Extent{Findings: 1, Flaws: 1, Machines: 1}}}, core.FiguresBlock{}, "Nothing is proven open to attack.", false, "1 machine has something that gets no security fixes any more.", "t5"},
		{"all checked", core.AnswerBlock{Case: core.AnswerClean, Machines: 5}, core.FiguresBlock{}, "Nothing is open on 5 machines.", false, "All of them were checked, with current data.", "t5"},
	} {
		got := lead(x.a, x.f)
		head := strings.Join(strings.Fields(got.Before+" "+got.Strong+" "+got.After), " ")
		var key []string
		n := 0
		for _, k := range got.Key {
			key, n = append(key, k.Class+itoa(k.N)), n+k.N
		}
		if head != x.head || got.Red != x.red || !strings.Contains(got.Text, x.text) || strings.Join(key, " ") != x.key || x.a.Case != core.AnswerNoMachine && n != x.a.Machines+x.a.Paused || len(got.Marks) != n {
			t.Errorf("%s:\n%s\n%s\nred %v, %v, %d marks", x.name, head, got.Text, got.Red, key, len(got.Marks))
		}
	}
	many := lead(core.AnswerBlock{Case: core.AnswerAttacked, UsedFlaws: 1, UsedMachines: 1, UsedProven: 1, Machines: core.MaxMarks + 1}, core.FiguresBlock{})
	if many.Bar == nil || many.Marks != nil {
		t.Errorf("more machines than marks need a bar")
	}
}

func TestStartWords(t *testing.T) {
	for got, want := range map[string]string{word(0): "no", word(12): "twelve", word(13): "13", word(1500): "1,500", someOf([]string{"a"}, 2): "a", someOf([]string{"a", "b", "c"}, 2): "a, b and c", someOf([]string{"a", "b", "c", "d"}, 2): "a, b and 2 more",
		calledIn("db-01.example.com"): "db-01", calledIn("10.1.2.3"): "10.1.2.3", calledIn("2001:db8::1"): "2001:db8::1", groupID(core.ByOwner, ""): "g-owner-none", groupID(core.ByOwner, "R & D"): "g-owner-r-d"} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// oldMachines are machines on which sshd runs since before its update.
type oldMachines struct{ core.Machines }

func (m oldMachines) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	x, err := m.Machines.Get(ctx, p, id)
	x.OldPrograms = []core.OldProgram{{Name: "sshd", Unit: "ssh.service" + demo.Hostile}}
	return x, err
}

func (m oldMachines) Health(ctx context.Context, p core.Principal) (core.MachineHealth, error) {
	h, err := m.Machines.Health(ctx, p)
	h.WaitForRestart = 2
	return h, err
}

// A package that has the fix is not all: what runs since before the update has
// the old code. The pages say so where they know it, and never that nothing
// keeps the flaw alive.
func TestAnUpdateThatWaitsForARestart(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	closed := v.get("/findings/closed").Body
	m := regexp.MustCompile(`href="(/findings/[a-z2-7]{26})[?"]`).FindStringSubmatch(closed)
	if m == nil {
		t.Fatal("the sample has no closed finding")
	}
	v.get(m[1]).has(t, 200, "A program that runs since before the update has the old code until it is restarted.")
	host := regexp.MustCompile(`href="(/machines/[a-z2-7]{26})"`).FindStringSubmatch(v.get("/machines").Body)
	v.get("/?view=security").hasNot(t, "since before its update")
	v.s.opts.Services.Machines = oldMachines{services.Machines}
	v.get(m[1]).has(t, 200, "An update waits for a restart: sshd (ssh.service", "What runs has the old code until then.")
	v.checkPage(v.get(host[1]).has(t, 200, "An update waits for a restart: sshd (ssh.service"))
	v.checkPage(v.get("/?view=security").has(t, 200, "On 2 machines a program runs since before its update or removal. See what waits for a restart"))
	v.get("/machines?restart=true").has(t, 200, "Update: Waits for a restart")
}

// The domain of a machine is left out of a sentence in a list, and nothing else is.
func TestWithoutDomain(t *testing.T) {
	for in, want := range map[string]string{
		"Install glibc on web-01.prod.example.com": "Install glibc on web-01",
		"Install glibc on web-01":                  "Install glibc on web-01",
		"Install glibc on 2 machines":              "Install glibc on 2 machines",
		"The scan ended on 10.40.12.183":           "The scan ended on 10.40.12.183",
		"S. Iyer works on: a.b.c, d.e.f":           "S. Iyer works on: a.b.c, d.e.f",
		"Nothing here":                             "Nothing here",
	} {
		if got := withoutDomain(in); got != want {
			t.Errorf("withoutDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestDatesOfWhatNobodyHasRated: flaws without a rating have dates too. The rows
// of both tables add up to their sums.
func TestDatesOfWhatNobodyHasRated(t *testing.T) {
	cells := []core.OnTimeCell{{Priority: model.LevelHigh, Importance: core.ImportanceNormal, Open: 1, Met: 1}, {Priority: model.LevelUnknown, Importance: core.ImportanceNormal, Open: 9, Met: 4, Missed: 1}}
	b := startBuilder{blocks: map[core.BlockID]core.Block{core.BlockOnTime: {OnTime: &core.OnTimeBlock{Off: true, Cells: cells, Sum: core.OnTimeCell{Open: 10, Met: 5, Missed: 1}}}, core.BlockFigures: {Figures: &core.FiguresBlock{}}}, page: &startPage{}}
	if err := b.kept(); err != nil {
		t.Fatal(err)
	}
	x, met, all, open := b.page.Kept, 0, 0, 0
	for _, r := range x.Rows {
		met, all = met+r.Met, all+r.All
	}
	for _, r := range x.Waiting {
		open += r.Open
	}
	if met != x.Met || all != x.All || open != 10 || x.Rows[len(x.Rows)-1].Name != "Not rated" {
		t.Errorf("%d of %d in the rows, %d of %d in the head, %d open: %+v", met, all, x.Met, x.All, open, x.Rows)
	}
}

// TestGroupSays: whoever has only the findings and not the machines is told as well
// what is proven.
func TestGroupSays(t *testing.T) {
	for want, x := range map[string]struct {
		n      core.GroupNumbers
		p      core.BoardGroup
		nobody bool
	}{
		"3 findings are proven open to attack, on machines of others.":                      {core.GroupNumbers{Findings: 3, Exposed: 3}, core.BoardGroup{}, false},
		"1 finding is proven open to attack, on a machine of others.":                       {core.GroupNumbers{Findings: 4, Exposed: 1}, core.BoardGroup{}, false},
		"3 findings are open, and nothing is proven.":                                       {core.GroupNumbers{Findings: 3, ByVersion: 3}, core.BoardGroup{}, false},
		"1 machine is open to attack. 2 machines were not checked.":                         {core.GroupNumbers{Findings: 9, Exposed: 2, NotChecked: 2}, core.BoardGroup{Exposed: 1}, false},
		"1 machine was not checked. Nobody is responsible for it.":                          {core.GroupNumbers{NotChecked: 1, Machines: 1}, core.BoardGroup{}, true},
		"2 machines have a flaw that attackers use. 1 finding is later than we promised.":   {core.GroupNumbers{Findings: 5, Late: 1}, core.BoardGroup{Used: 2}, false},
		"4 findings are proven open to attack. 6 machines are paused and were not checked.": {core.GroupNumbers{Findings: 4, Exposed: 4, Paused: 6}, core.BoardGroup{Paused: 6}, false},
	} {
		if got := groupSays(x.n, x.p, x.nobody); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
