package core_test

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Two attackers looked for numbers and sentences that are not true, with 500 made
// machines and their scans over 58 days. These tests hold what they found in the
// services, so that no page has to know it again.

func (o *office) pause(ms ...core.Machine) {
	o.t.Helper()
	o.update(func(tx core.Tx) error {
		for _, m := range ms {
			now, err := tx.Machine(bg, m.ID)
			if err != nil {
				return err
			}
			now.Enabled = false
			if err := tx.UpdateMachine(bg, now, operator.Actor(), o.now()); err != nil {
				return err
			}
		}
		return nil
	})
}

// proven is an admin who has just given the password again.
func (b *startBench) proven() core.Principal {
	p := admin
	p.ProofAt = b.now()
	return p
}

// ofPackage is a finding of an update of its own.
func ofPackage(id, pkg string, v model.Verdict, used bool) *model.Finding {
	f := benchFinding(id, v, model.LevelHigh)
	f.KEV, f.MatchedRow.Package = used, pkg
	return f
}

// "Nothing is proven open to attack" stood above 16 proven findings: the answer spoke
// about the attacked flaw alone, which was there by version.
func TestAProvenFlawBesideAnAttackedOne(t *testing.T) {
	b := newStart(t, newOffice(t))
	b.feed = map[string]bool{"CVE-1": true}
	for _, name := range []string{"a", "b"} {
		b.scanned(b.owned(name, "Web"), "x", ofPackage("CVE-1", "php", model.VerdictExposed, true), ofPackage("CVE-2", "openssh", model.VerdictExposed, false), ofPackage("CVE-3", "openssh", model.VerdictExposed, false))
	}
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartManagement, Owner: "Web"})
	if !blocks[core.BlockFigures].Figures.NoDates {
		t.Error("0 of 4 are late, where nobody has set a date")
	}
	a := blocks[core.BlockAnswer].Answer
	if a.Case != core.AnswerAttacked || a.UsedVersion != 2 || a.UsedProven != 0 || a.Proven != (core.Extent{Findings: 4, Flaws: 2, Machines: 2}) || a.ProvenOthers != a.Proven || a.Versions != (core.Extent{Findings: 2, Flaws: 1, Machines: 2}) {
		t.Errorf("%+v", a)
	}
	// 4 findings are two flaws on two machines. A sentence can say each of them.
	if f := blocks[core.BlockFigures].Figures; f.Exposed.Now != 4 || f.Extents != a.Extents {
		t.Errorf("%+v", f)
	}
}

// "Every machine was checked. Each of them was read in its last scan" stood over three
// paused machines, and a board without them was no board at all.
func TestPausedMachinesAreNamed(t *testing.T) {
	b := newStart(t, newOffice(t))
	flaw := benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh)
	first := b.now()
	paused := []core.Machine{b.owned("back-1", "Museum"), b.owned("back-2", "Museum")}
	for _, m := range paused {
		b.scanned(m, "x", flaw)
	}
	b.pause(paused...)
	b.wait(time.Hour)
	on := b.owned("web-1", "Web")
	b.scanned(on, "x")

	_, blocks := b.page(viewer, core.StartQuery{View: core.StartSecurity, Owner: "Museum"})
	f, board := blocks[core.BlockFigures].Figures, blocks[core.BlockBoard].Board
	if f.Machines != 0 || f.NotChecked.Now != 0 || f.Paused != 2 || f.ExposedMachines != 2 || !f.LastReadAt.IsZero() {
		t.Errorf("the figures: %+v", f)
	}
	if board.Machines != 0 || board.Paused != 2 || len(board.Groups) != 1 || board.Groups[0].Paused != 2 || board.Counts[core.BoardPaused] != 2 || len(board.Groups[0].Marks) != 2 || !board.Groups[0].Marks[0].Before {
		t.Errorf("the board: %+v", board)
	}
	_, blocks = b.page(viewer, core.StartQuery{View: core.StartSecurity})
	if f, board := blocks[core.BlockFigures].Figures, blocks[core.BlockBoard].Board; f.Machines != 1 || f.Paused != 2 || board.Machines != 1 || board.Paused != 2 || board.ReadToday != 1 || !f.LastReadAt.Equal(b.now()) {
		t.Errorf("all machines: %+v, %+v", f, board)
	}
	page, _ := b.page(viewer, core.StartQuery{View: core.StartSecurity})
	if s := page.State; s.Machines != 1 || s.Paused != 2 {
		t.Errorf("the state on every page: %+v", s)
	}

	// The groups of the list say it on both levels.
	g, err := core.NewGroupService(b.store, b.now).Findings(bg, viewer, core.GroupQuery{By: core.ByOwner, Then: core.ByMachine, Filter: core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Owners: []string{"Museum"}}}, core.Page{})
	no(t, err)
	if len(g.Items) != 1 || g.Items[0].Machines != 0 || g.Items[0].Paused != 2 || g.Items[0].NotChecked != 0 || g.All.Paused != 2 || len(g.Items[0].Groups) != 2 || g.Items[0].Groups[0].Paused != 1 || g.Items[0].Groups[0].NotChecked != 0 {
		t.Errorf("the groups: %+v", g.Items)
	}

	// A team that is known by a tag has its paused machines too.
	var museum core.Team
	b.update(func(tx core.Tx) error {
		for _, m := range paused {
			now, err := tx.Machine(bg, m.ID)
			if err != nil {
				return err
			}
			now.Tags = []string{"museum"}
			if err := tx.UpdateMachine(bg, now, operator.Actor(), b.now()); err != nil {
				return err
			}
		}
		return nil
	})
	museum, err = b.teams.Create(bg, admin, core.TeamInput{Name: "Guards", Tags: []string{"museum"}})
	no(t, err)
	_, blocks = b.page(viewer, core.StartQuery{View: core.StartSecurity, TeamID: museum.ID})
	if f := blocks[core.BlockFigures].Figures; f.Machines != 0 || f.Paused != 2 || f.ExposedMachines != 2 || f.Exposed.Now != 2 {
		t.Errorf("the team: %+v", f)
	}

	// The scan of others is no scan of these: the screen of the owner says nothing newer.
	_, key, err := b.walls.Create(bg, b.proven(), core.WallInput{Name: "Museum", Settings: core.WallSettings{Owner: "Museum", Group: core.ByOwner}, Days: 30})
	no(t, err)
	w, err := b.walls.Screen(bg, key, core.Client{Address: "127.0.0.1"})
	no(t, err)
	if !w.State.LastScanAt.IsZero() || w.Figures.Paused != 2 {
		t.Errorf("the screen of paused machines says that the last scan was at %v, and they were read at %v: %+v", w.State.LastScanAt, first, w.Figures)
	}
}

// "Nothing is open where we looked" stood there when nobody had looked for 12 days.
func TestNobodyHasLookedForDays(t *testing.T) {
	b := newStart(t, newOffice(t))
	m := b.owned("attic", "Attic")
	b.scanned(m, "x")
	b.wait((core.FreshDays + 4) * 24 * time.Hour)
	fresh := b.owned("web", "Web")
	b.scanned(fresh, "x")
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartManagement, Owner: "Attic"})
	if a := blocks[core.BlockAnswer].Answer; a.Case != core.AnswerNotCurrent || a.NotChecked != 1 {
		t.Errorf("%+v", a)
	}
	_, blocks = b.page(viewer, core.StartQuery{View: core.StartWork, Owner: "Attic"})
	if x := blocks[core.BlockInstall].Install; x.Total != 0 || x.Machines != 1 || x.NotChecked != 1 {
		t.Errorf("no update is waiting, and nobody can know that: %+v", x)
	}
	// The same for a paused machine with a flaw that a setting kept off when it was read.
	off := b.owned("off", "Cellar")
	b.scanned(off, "x", benchFinding("CVE-1", model.VerdictAffectedNotExposed, model.LevelHigh))
	b.pause(off)
	_, blocks = b.page(viewer, core.StartQuery{View: core.StartManagement, Owner: "Cellar"})
	if a := blocks[core.BlockAnswer].Answer; a.Case != core.AnswerNotCurrent || a.Machines != 0 || a.Paused != 1 {
		t.Errorf("one paused machine: %+v", a)
	}
	// The oldest machine of all says nothing about an owner whose machines are all fine.
	_, blocks = b.page(viewer, core.StartQuery{View: core.StartManagement, Owner: "Web"})
	if a := blocks[core.BlockAnswer].Answer; a.Case != core.AnswerClean {
		t.Errorf("%+v", a)
	}
}

// noLists is content without the lists about attacks.
type noLists struct{ *benchContent }

func (noLists) AttackRecord(string) *model.AttackRecord       { return &model.AttackRecord{} }
func (noLists) AttackSources() ([]model.AttackSource, string) { return nil, model.AttackNoData }
func (noLists) SettingsChanged(context.Context) error         { return nil }
func (noLists) Flaw(cve string) (core.Flaw, bool)             { return core.Flaw{ID: cve}, false }

// Without the lists about attacks each number about them was a zero.
func TestNoListsAboutAttacks(t *testing.T) {
	b := newStart(t, newOffice(t))
	content := noLists{benchContent: b.content}
	b.start = core.NewStartService(b.store, content, core.NewDashboardService(b.store, content, nil, b.now), core.NewActivityService(b.store, b.now), b.looks, b.now)
	m := b.owned("kiosk", "Kiosk")
	b.scanned(m, "x", ofPackage("CVE-1", "libwebp", model.VerdictExposed, true)) // while the lists were there
	b.wait(29 * 24 * time.Hour)
	b.scanned(m, "x", ofPackage("CVE-1", "libwebp", model.VerdictExposed, false))
	for _, v := range []core.StartView{core.StartManagement, core.StartProgramme, core.StartWork} {
		_, blocks := b.page(viewer, core.StartQuery{View: v, Owner: "Kiosk", Blocks: []core.BlockID{core.BlockAnswer, core.BlockFigures, core.BlockInstall}})
		if a, f, i := blocks[core.BlockAnswer].Answer, blocks[core.BlockFigures].Figures, blocks[core.BlockInstall].Install; a.Missing != model.AttackNoData || f.Missing != model.AttackNoData || i.Missing != model.AttackNoData {
			t.Errorf("%s: a zero without a word: %q %q %q", v, a.Missing, f.Missing, i.Missing)
		} else if f.UsedThen.Known || !f.Exposed.Known {
			t.Errorf("%s: one machine less since the lists are gone: %+v", v, f.UsedThen)
		}
	}
}

// "Every urgent update has somebody" rested on a task about two machines of another
// team, and the button "I installed it" reported the task of these.
func TestATaskForTwoMachinesIsNoneForTheOthers(t *testing.T) {
	b := newStart(t, newOffice(t))
	b.feed = map[string]bool{"CVE-1": true}
	flaw := ofPackage("CVE-1", "openssh", model.VerdictExposed, true)
	var web, back []core.Machine
	for _, name := range []string{"web-1", "web-2", "web-3"} {
		m := b.owned(name, "Web")
		b.scanned(m, "x", flaw)
		web = append(web, m)
	}
	for _, name := range []string{"back-1", "back-2"} {
		m := b.owned(name, "Payment team")
		b.scanned(m, "x", flaw)
		back = append(back, m)
	}
	b.make(core.NewTasks{Selection: core.FindingSelection{Filter: &core.FindingFilter{Machines: []string{back[0].ID, back[1].ID}}}, Assignee: core.AssigneeInput{TeamID: b.payments.ID}})
	install := func(q core.StartQuery) (*core.InstallBlock, core.InstallRow) {
		t.Helper()
		q.View, q.Blocks = core.StartProgramme, []core.BlockID{core.BlockInstall, core.BlockAttacks, core.BlockTasks}
		_, blocks := b.page(viewer, q)
		in := blocks[core.BlockInstall].Install
		if a := blocks[core.BlockAttacks].Attacks; a.Flaws[0].InTask != in.Rows[0].InTask || (a.Unassigned == 0) != (in.UsedAlone == 0) {
			t.Errorf("the flaw says %+v, and its update %+v", a.Flaws[0], in.Rows[0])
		}
		return in, in.Rows[0]
	}
	if in, row := install(core.StartQuery{Owner: "Web"}); row.Task != nil || row.InTask != 0 || row.Whole || in.UsedTotal != 1 || in.UsedAlone != 1 {
		t.Errorf("Web has no task: %+v %+v", in, row)
	}
	if in, row := install(core.StartQuery{}); row.Task == nil || row.InTask != 2 || row.Machines != 5 || row.Whole || in.UsedAlone != 1 {
		t.Errorf("two of five machines are in a task: %+v", row)
	}
	if in, row := install(core.StartQuery{Owner: "Payment team"}); row.Task == nil || row.InTask != 2 || !row.Whole || in.UsedAlone != 0 {
		t.Errorf("the team has all of its machines in the task: %+v", row)
	}
	// The list of an owner without a task counts none.
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartProgramme, Owner: "Web", Blocks: []core.BlockID{core.BlockTasks}})
	if n := blocks[core.BlockTasks].Tasks.Counts.Open; n != 0 {
		t.Errorf("Web has %d open tasks", n)
	}

	// The list of the updates says the same about the machines that it has, and the page of
	// the update about all of them.
	for owner, want := range map[string]core.FixCare{"Web": {}, "Payment team": {InTask: 2, Whole: true}, "": {InTask: 2}} {
		f := core.FindingFilter{}
		if owner != "" {
			f.Owners = []string{owner}
		}
		list, err := b.findings.Fixes(bg, viewer, f, core.Page{})
		no(t, err)
		if c := list.Items[0].Care; c == nil || c.InTask != want.InTask || c.Whole != want.Whole || (c.Task != nil) != (want.InTask > 0) {
			t.Errorf("the updates of %q: %+v, want %+v", owner, c, want)
		}
	}
	all, err := b.findings.Fixes(bg, viewer, core.FindingFilter{}, core.Page{})
	no(t, err)
	if g, err := b.findings.Fix(bg, viewer, all.Items[0].Key); err != nil || g.Care == nil || g.Care.InTask != 2 || g.Machines != 5 || g.Care.Whole {
		t.Errorf("the page of the update: %+v, %v", g.Care, err)
	}

	// One machine is reported as installed. The update stays for the two others.
	one := b.make(core.NewTasks{Selection: core.FindingSelection{Filter: &core.FindingFilter{Machines: []string{web[0].ID}}}})
	b.wait(time.Hour)
	_, err = b.tasks.Change(bg, operator, one.ID, core.TaskChange{State: ptr(core.TaskWaiting)})
	no(t, err)
	if _, row := install(core.StartQuery{Owner: "Web"}); row.Machines != 3 || row.InTask != 1 || row.Waiting != 1 || row.Whole {
		t.Errorf("one of three is reported: %+v", row)
	}
}

// "Eight updates, eight are late" stood for 14: the list was cut, and nobody said so.
// And the date of a row was that of its first five findings.
func TestAShortListIsNotAll(t *testing.T) {
	b := newStart(t, newOffice(t))
	_, _, err := core.NewTargetService(b.store, b.now).Set(bg, admin, []core.TargetRule{{Name: "all", Verdicts: []model.Verdict{model.VerdictExposed}, Days: 5}}, false)
	no(t, err)
	b.feed = map[string]bool{"CVE-1": true}
	first := b.owned("z-first", "Back")
	b.scanned(first, "x", ofPackage("CVE-1", "sudo", model.VerdictExposed, true))
	want := ask(b.bench, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, first.ID) })["CVE-1"].DueAt
	b.wait(20 * 24 * time.Hour)
	b.scanned(first, "x", ofPackage("CVE-1", "sudo", model.VerdictExposed, true))
	var list []*model.Finding
	for i := range 12 {
		list = append(list, ofPackage("CVE-2"+string(rune('a'+i)), "lib"+string(rune('a'+i)), model.VerdictExposed, false))
	}
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		b.scanned(b.owned(name, "Back"), "x", append(slices.Clone(list), ofPackage("CVE-1", "sudo", model.VerdictExposed, true), ofPackage("CVE-9", "zlib", model.VerdictAffectedExposureUnknown, false))...) // the last has no date
	}
	b.wait(6 * 24 * time.Hour)
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartSecurity, Owner: "Back"})
	if in := blocks[core.BlockInstall].Install; len(in.Rows) != 8 || in.Total != 14 || in.LateTotal != 13 {
		t.Errorf("%d rows, %d updates, %d late", len(in.Rows), in.Total, in.LateTotal)
	}
	if f := blocks[core.BlockAttacks].Attacks.Flaws[0]; !f.DueAt.Equal(want) || want.IsZero() {
		t.Errorf("the date of the flaw is %v, and the earliest one is %v", f.DueAt, want)
	}
}

// More attacked flaws than one page of a list has.
func TestEveryAttackedFlawIsCounted(t *testing.T) {
	b := newStart(t, newOffice(t))
	b.feed = map[string]bool{}
	var list []*model.Finding
	for i := range core.MaxPageSize + 7 {
		id := "CVE-2024-" + strconv.Itoa(10000+i)
		b.feed[id] = true
		list = append(list, ofPackage(id, "php", model.VerdictExposed, true))
	}
	b.scanned(b.owned("old", "Web"), "x", list...)
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartManagement, Blocks: []core.BlockID{core.BlockAnswer, core.BlockAttacks}})
	if a, x := blocks[core.BlockAnswer].Answer, blocks[core.BlockAttacks].Attacks; x.Total != len(list) || x.Findings != len(list) || a.UsedFlaws != len(list) {
		t.Errorf("%d flaws are used in attacks, the answer says %d and the list %d, with %d findings", len(list), a.UsedFlaws, x.Total, x.Findings)
	}
}

// "We kept 6 of 13 promises" counted what was closed, next to 3,838 dates that were over.
func TestADateThatIsOverIsNotKept(t *testing.T) {
	b := newStart(t, newOffice(t))
	_, _, err := core.NewTargetService(b.store, b.now).Set(bg, admin, []core.TargetRule{{Name: "all", Verdicts: []model.Verdict{model.VerdictExposed}, Days: 5}}, false)
	no(t, err)
	fixed, open := b.owned("fixed", "Web"), b.owned("open", "Web")
	flaws := []*model.Finding{ofPackage("CVE-1", "a", model.VerdictExposed, false), ofPackage("CVE-2", "b", model.VerdictExposed, false), ofPackage("CVE-3", "c", model.VerdictExposed, false)}
	b.scanned(fixed, "x", flaws[0])
	b.scanned(open, "x", flaws...)
	b.wait(24 * time.Hour)
	b.scanned(fixed, "x")
	at := func() *core.OnTimeBlock {
		_, blocks := b.page(viewer, core.StartQuery{View: core.StartManagement})
		return blocks[core.BlockOnTime].OnTime
	}
	if o := at(); o.Share != 100 || o.Sum.Met != 1 || o.Sum.Dates() != 1 || o.Sum.Late != 0 {
		t.Errorf("no date is over yet: %+v", o)
	}
	b.wait(10 * 24 * time.Hour)
	if o := at(); o.Share != 25 || o.Sum.Met != 1 || o.Sum.Missed != 0 || o.Sum.Passed != 3 || o.Sum.Dates() != 4 || o.Sum.Late != 3 {
		t.Errorf("three dates are over: %+v", o)
	}
}

// "None of them ends in the next 30 days" stood on the page of every owner, about a risk
// of others that ended in 16, and a false alarm took the place of a risk in a cut list.
func TestRisksOfThePage(t *testing.T) {
	b := newStart(t, newOffice(t))
	web, data := b.owned("web", "Web", "prod"), b.owned("data", "Data")
	var alarms []*model.Finding
	for i := range 9 {
		alarms = append(alarms, benchFinding("CVE-9"+string(rune('0'+i)), model.VerdictExposed, model.LevelLow))
	}
	b.scanned(web, "x", append(slices.Clone(alarms), benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-2", model.VerdictExposed, model.LevelHigh))...)
	b.scanned(data, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-3", model.VerdictExposed, model.LevelHigh))
	exceptions := core.NewExceptionService(b.store, b.notices, b.now)
	except := func(x core.NewException, days int) {
		t.Helper()
		x.Reason, x.ExpiresAt = "x", b.now().AddDate(0, 0, days)
		_, _, err := exceptions.Create(bg, operator, x)
		no(t, err)
	}
	id := func(m core.Machine, flaw string) core.FindingSelection {
		return core.FindingSelection{IDs: []string{ask(b.bench, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) })[flaw].ID}}
	}
	for _, f := range alarms {
		except(core.NewException{Kind: core.ExceptionFalseAlarm, Fault: core.FaultPatched, Scope: core.ScopeFinding, Findings: id(web, f.ID)}, 5)
	}
	except(core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: id(web, "CVE-1")}, 16)
	except(core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeTag, DetectionID: "CVE-2", Tag: "prod"}, 20)
	except(core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: id(data, "CVE-3")}, 90)
	for owner, want := range map[string][3]int{"": {3, 2, 9}, "Web": {2, 2, 9}, "Data": {1, 0, 0}} {
		_, blocks := b.page(viewer, core.StartQuery{View: core.StartManagement, Owner: owner})
		if d := blocks[core.BlockDecisions].Decisions; [3]int{d.InForce, d.EndingRisks, d.EndingAlarms} != want {
			t.Errorf("%q: %d risks, %d of them end soon, and %d false alarms, want %v", owner, d.InForce, d.EndingRisks, d.EndingAlarms, want)
		}
	}
}

// A task that ended because its machines were deleted was "proven by a scan" in the news.
func TestATaskThatEndedWithoutAProof(t *testing.T) {
	o := newOffice(t)
	a, b := o.owned("a", "Payments"), o.owned("b", "Payments")
	flaw := benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh)
	o.scanned(a, "x", flaw)
	o.scanned(b, "x", flaw)
	task := o.make(core.NewTasks{Assignee: core.AssigneeInput{TeamID: o.payments.ID}})
	_, err := core.NewMachineService(core.MachineOptions{Store: o.store, Engine: o.engine, Now: o.now}).Delete(bg, operator, core.MachineSelection{IDs: []string{b.ID}}, "scrapped")
	no(t, err)
	o.scanned(a, "x")
	if d := o.task(task.ID); d.Task.State != core.TaskGone || d.Task.EndedAt.IsZero() {
		t.Fatalf("%+v", d.Task)
	}
	if got := o.news(o.hand); got != "ended assigned" {
		t.Errorf("the news: %q", got)
	}
}

// A release without support was "one open flaw, proven open to attack".
func TestWhatGetsNoFixesIsNoFlaw(t *testing.T) {
	b := newStart(t, newOffice(t))
	m := b.owned("old", "Web")
	ended := &model.Finding{ID: model.PlatformEOLID, Kind: model.FindingPlatform, Title: model.PlatformEOLTitle, Verdict: model.VerdictExposed, Basis: model.BasisPlatformEOL, Priority: model.LevelHigh, Tier: model.TierT2, Severity: model.Severity{Label: model.LevelHigh},
		Confidence: model.ConfidenceLocal, Origin: &model.RowOrigin{Row: &model.Row{Distro: "debian", Release: "10"}}}
	b.scanned(m, "x", ended)
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartManagement, Blocks: []core.BlockID{core.BlockAnswer, core.BlockFigures, core.BlockBoard}})
	a, board := blocks[core.BlockAnswer].Answer, blocks[core.BlockBoard].Board
	if a.Case != core.AnswerEnded || a.Proven != (core.Extent{}) || a.Ended != (core.Extent{Findings: 1, Flaws: 1, Machines: 1}) || a.ExposedNotChecked != 0 {
		t.Errorf("%+v", a)
	}
	if board.Counts[core.BoardEnded] != 1 || board.Groups[0].Exposed != 0 || board.Groups[0].Ended != 1 {
		t.Errorf("%+v", board)
	}
	// Beside a flaw that is proven, each is counted as what it is.
	b.scanned(m, "x", ended, benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	_, blocks = b.page(viewer, core.StartQuery{View: core.StartManagement, Blocks: []core.BlockID{core.BlockAnswer, core.BlockFigures}})
	if a, f := blocks[core.BlockAnswer].Answer, blocks[core.BlockFigures].Figures; a.Case != core.AnswerExposed || a.Proven.Findings != 1 || a.Ended.Findings != 1 || f.Exposed.Now != 2 {
		t.Errorf("%+v %+v", a, f)
	}
}

// "Nothing proven, all checked" stood under a machine that nobody could judge.
func TestAGroupIsNotAllCheckedWhenNobodyCouldJudge(t *testing.T) {
	b := newStart(t, newOffice(t))
	b.scanned(b.owned("web", "Web"), "x", benchFinding("CVE-1", model.VerdictVersionUnknown, model.LevelLow))
	old := b.owned("rocky", "Lab")
	b.scanned(old, "x")
	b.update(func(tx core.Tx) error {
		return tx.MarkScanned(bg, old.ID, core.ScanMark{At: b.now(), OS: "Rocky Linux 9.3", Access: core.AccessState{Level: core.AccessFull}, Versions: core.VersionCheck{State: core.VersionNone, Platform: "rocky 9.3"}})
	})
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartSecurity})
	for _, g := range blocks[core.BlockBoard].Board.Groups {
		if want := map[string][2]int{"Web": {1, 0}, "Lab": {0, 1}}[g.Key]; [2]int{g.Undecided, g.Uncovered} != want {
			t.Errorf("%s: %d not decided, %d checked in part, want %v", g.Key, g.Undecided, g.Uncovered, want)
		}
	}
}

// A day on which nobody had looked was a day with zero exposed findings.
func TestNoNumberForADayWithoutAScan(t *testing.T) {
	b := newStart(t, newOffice(t))
	m := b.owned("a", "Web")
	b.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	_, blocks := b.page(viewer, core.StartQuery{View: core.StartProgramme, Blocks: []core.BlockID{core.BlockMovement}})
	today := core.DayOf(b.now())
	if x := blocks[core.BlockMovement].Movement; x.From != today || x.To != today || x.Start != x.End {
		t.Errorf("from %s to %s, %d became %d", x.From, x.To, x.Start, x.End)
	}
	_, key, err := b.walls.Create(bg, b.proven(), core.WallInput{Name: "All", Days: 30})
	no(t, err)
	w, err := b.walls.Screen(bg, key, core.Client{Address: "127.0.0.1"})
	no(t, err)
	if len(w.Trend.Days) != 1 || w.Trend.Days[0].Day != today {
		t.Errorf("the line on the wall has %d days", len(w.Trend.Days))
	}
}

// A mounted disk and a web address have no key that is not installed yet.
func TestADiskHasNoKey(t *testing.T) {
	for kind, want := range map[core.AccessKind]core.Trouble{core.AccessRootfs: core.TroubleNeverScanned, core.AccessWeb: core.TroubleNeverScanned, core.AccessSSH: core.TroubleNotSetUp} {
		m := core.Machine{Kind: kind, Enabled: true, HostKey: core.HostKeyApproved, CredentialID: "x"}
		if got := core.TroubleOf(m); got != want {
			t.Errorf("%s: %q, want %q", kind, got, want)
		}
		if text := core.TroubleWords(want); kind != core.AccessSSH && strings.Contains(text, "key") {
			t.Errorf("%s: %s", kind, text)
		}
	}
}
