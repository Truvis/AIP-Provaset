package store

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestToFixAgainstTheRule makes findings by chance and compares what the store counts with the
// rule of core.UseOfFindings, for one machine, for some, and for all.
func TestToFixAgainstTheRule(t *testing.T) {
	s, c := newStore(t)
	r := rand.New(rand.NewPCG(7, 11))
	pick := func(n int) int { return r.IntN(n) }
	var machines []core.Machine
	for i := range 4 {
		tags := []string{}
		if i < 2 {
			tags = []string{"edge"}
		}
		machines = append(machines, addMachine(t, s, fmt.Sprintf("m-%d", i), tags...))
	}
	const unread = "systemd" // only checks that nobody has read have found anything of it
	packages := []string{"linux", "openssl", "nginx", "expat", unread}
	hows := map[model.UseState]model.UseHow{model.UseNow: model.HowLoaded, model.UseNotKnown: model.HowNoData, model.UseCanStart: model.HowLoadable, model.UseOnDisk: model.HowNotLoaded, model.UseBlocked: model.HowBlocked,
		model.UseNotInstalled: model.HowNoPackage, model.UseNotBuilt: model.HowNoSetting}
	var all []core.Finding
	uses := map[string]map[string]core.SeenUse{}
	for _, m := range machines {
		uses[m.ID] = map[string]core.SeenUse{}
		for i := range 90 {
			verdict := []model.Verdict{model.VerdictExposed, model.VerdictExposed, model.VerdictAffectedNotExposed, model.VerdictVersionUnknown}[pick(4)]
			f := newFinding(m, fmt.Sprintf("CVE-2099-%04d", i), verdict, model.Levels()[pick(6)])
			f.KEV = i%11 == 0 // it belongs to the flaw, and is the same on every machine
			f.Fix.Package = packages[i%len(packages)]
			if i%len(packages) == 3 {
				f.Fix.Kind, f.FixedVersion = core.FixNone, ""
			}
			f.Unread = f.Fix.Package == unread
			f.OpenedAt = now.Add(-time.Duration(pick(4000)) * time.Hour)
			f.FirstSeenAt = f.OpenedAt
			if pick(10) > 0 {
				u := model.Use{State: model.UseStates()[pick(7)], Part: fmt.Sprintf("part%d", pick(9))}
				a := model.Applies{Answer: model.Answers()[pick(5)], Why: fmt.Sprintf("reason %d", pick(3)), Takes: [][]string{{"account-here"}, {"use-loaded-x", "nf-tables"}}}
				if f.Fix.Package == "nginx" {
					u.State, a.Answer = model.UseNotBuilt, model.AnswerNotInUse // a group in which nothing counts
				}
				u.How = hows[u.State]
				uses[m.ID][f.DetectionID] = core.SeenUse{Use: &u, Applies: &a}
				f.InUse, f.Applies = &u, &a
			}
			all = append(all, f)
		}
	}
	save(t, s, all...)
	store := func() {
		t.Helper()
		update(t, s, func(tx core.Tx) error {
			for _, m := range machines {
				if err := tx.SaveUse(ctx, m.ID, uses[m.ID]); err != nil {
					return err
				}
			}
			return nil
		})
		checkNumbers(t, s)
	}
	store()

	compare := func(what string, f core.FindingFilter, keep func(core.Finding) bool) {
		t.Helper()
		f = core.ToDoFilter(f)
		got := pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.FixGroup], error) { return r.FixesToDo(ctx, f, p) })
		groups := map[string][]core.Finding{}
		var counts core.ToFixCounts
		for _, x := range all {
			if x.State == core.FindingOpen && x.Status == core.FindingOpen && x.Verdict != model.VerdictVersionUnknown && keep(x) {
				groups[x.Fix.Key()] = append(groups[x.Fix.Key()], x)
				counts.Findings.Add(x.InUse)
				counts.Applies.Add(x.Applies.AnswerOf(), 1)
				if x.KEV {
					counts.Attacked.Add(x.InUse)
					counts.AttackedApplies.Add(x.Applies.AnswerOf(), 1)
				}
			}
		}
		var want []core.FixGroup
		for key, list := range groups {
			g := core.FixGroup{Key: key, Fix: list[0].Fix, Findings: len(list), InUse: core.UseOfFindings(list)}
			want = append(want, g)
			if counts.Things++; g.InUse.Now {
				counts.Now++
			}
			if g.Kind == core.FixNone {
				counts.NoUpdate++
			}
		}
		if len(got) != len(want) {
			t.Fatalf("%s: %d groups, want %d", what, len(got), len(want))
		}
		for _, g := range got {
			i := slices.IndexFunc(want, func(w core.FixGroup) bool { return w.Key == g.Key })
			if i < 0 {
				t.Fatalf("%s: the group %+v is too much", what, g.Fix)
			}
			same(t, what+" "+g.Package, *g.InUse, *want[i].InUse)
			if g.Findings != want[i].Findings || g.InUse.Flaws.Total() != g.Detections || g.InUse.Applies.Total() != g.Detections {
				t.Errorf("%s %s: %d findings of %d flaws, want %d and %d", what, g.Package, g.Findings, g.InUse.Flaws.Total(), want[i].Findings, g.Detections)
			}
		}
		for i := 1; i < len(got); i++ {
			a, b := got[i-1].InUse, got[i].InUse
			if pair := []core.FixGroup{got[i], got[i-1]}; len(pair) == 2 {
				if core.SortToDo(pair); pair[0].Key == got[i].Key && (a.Now != b.Now || a.Severity != b.Severity || a.Unread != b.Unread || a.Answer != b.Answer) {
					t.Errorf("%s: %s stands before %s, and the rule has them the other way round", what, got[i-1].Package, got[i].Package)
				}
			}
			if !a.Now && b.Now || a.Now == b.Now && a.AttackedApplies.Counting() == 0 && b.AttackedApplies.Counting() > 0 && !b.Unread {
				t.Errorf("%s: %s stands before %s", what, got[i-1].Package, got[i].Package)
			}
		}
		n := get(t, s, func(r core.Reader) (core.ToFixCounts, error) { return r.CountToDo(ctx, f) })
		same(t, what+" counts", n, counts)
	}
	everywhere := func() {
		t.Helper()
		compare("all", core.FindingFilter{}, func(core.Finding) bool { return true })
		compare("one machine", core.FindingFilter{Machines: []string{machines[1].ID}}, func(f core.Finding) bool { return f.Machine.ID == machines[1].ID })
		compare("a tag", core.FindingFilter{Tags: []string{"edge"}}, func(f core.Finding) bool { return f.Machine.ID == machines[0].ID || f.Machine.ID == machines[1].ID })
		compare("in use", core.FindingFilter{Use: []model.UseState{model.UseNow, model.UseNotKnown, model.UseCanStart}}, func(f core.Finding) bool {
			return slices.Contains([]model.UseState{model.UseNow, model.UseNotKnown, model.UseCanStart}, f.InUse.StateOf())
		})
		compare("an answer", core.FindingFilter{Answers: []model.Answer{model.AnswerYes, model.AnswerOnlyIf}}, func(f core.Finding) bool {
			return f.Applies.AnswerOf() == model.AnswerYes || f.Applies.AnswerOf() == model.AnswerOnlyIf
		})
		yes := true
		compare("attacked", core.FindingFilter{KEV: &yes}, func(f core.Finding) bool { return f.KEV })
	}
	everywhere()

	// The next scan sees a few parts otherwise, and then nothing new.
	for i := range all {
		if f := &all[i]; i%23 == 0 {
			u, a := model.Use{State: model.UseNow, How: model.HowBuiltIn}, model.Applies{Answer: model.AnswerYes, Why: "it is in the kernel itself", Takes: [][]string{{"use-built-in"}}}
			uses[f.Machine.ID][f.DetectionID], f.InUse, f.Applies = core.SeenUse{Use: &u, Applies: &a}, &u, &a
		}
	}
	store()
	everywhere()
	store()

	// What an exception covers is not to be fixed, and it comes back at its end.
	covered := 0
	var some []core.Finding
	for i := range all {
		if f := &all[i]; i%7 == 0 && f.Verdict != model.VerdictVersionUnknown {
			some = append(some, *f)
			f.Status = core.FindingAccepted
			covered++
		}
	}
	accept(t, s, now.Add(time.Hour), some...)
	everywhere()
	c.t = now.Add(2 * time.Hour)
	for i := range all {
		all[i].Status = core.FindingOpen
	}
	everywhere()

	// The finding itself says it, and what no scan has told is empty.
	for i := range 40 {
		f := get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, all[i].ID) })
		same(t, f.DetectionID, f.InUse, all[i].InUse)
		same(t, f.DetectionID, f.Applies, all[i].Applies)
	}
}

func contents(at time.Time, scan string, packages ...string) *core.MachineContents {
	c := &core.MachineContents{Measured: true, At: at, ScanID: scan, Inventory: &model.Inventory{Complete: true, Programs: []model.RunningProgram{}}}
	for i := 0; i+1 < len(packages); i += 2 {
		c.Inventory.Packages = append(c.Inventory.Packages, model.InventoryPackage{Name: packages[i], Version: packages[i+1]})
	}
	return c
}

func TestContents(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	read := func() *core.MachineContents {
		return get(t, s, func(r core.Reader) (*core.MachineContents, error) { return r.ContentsOfMachine(ctx, m.ID) })
	}
	put := func(c *core.MachineContents) {
		t.Helper()
		update(t, s, func(tx core.Tx) error { return tx.SaveContents(ctx, m.ID, c) })
	}
	changes := func() []core.ContentsChanges {
		return pages(t, s, 20, func(r core.Reader, p core.Page) (core.List[core.ContentsChanges], error) {
			return r.ContentsChanges(ctx, m.ID, p)
		})
	}
	if read() != nil {
		t.Error("nothing was read, and something is there")
	}
	first := contents(now, "scan-1", "bash", "5.2", "openssl", "3.0.1")
	put(first)
	same(t, "contents", read(), first)
	again := contents(now.Add(time.Hour), "scan-2", "bash", "5.2", "openssl", "3.0.1")
	put(again)
	same(t, "the same again", read(), again)
	if list := changes(); len(list) != 0 {
		t.Errorf("nothing changed: %+v", list)
	}
	later := contents(now.Add(2*time.Hour), "scan-3", "curl", "8.1", "openssl", "3.0.2")
	put(later)
	same(t, "changes", changes(), []core.ContentsChanges{{At: later.At, ScanID: "scan-3", Before: again.At, N: 3, Changes: []core.ContentsChange{
		{Kind: core.ContentsPackage, Step: core.ContentsWent, Name: "bash", From: "5.2"},
		{Kind: core.ContentsPackage, Step: core.ContentsCame, Name: "curl", To: "8.1"},
		{Kind: core.ContentsPackage, Step: core.ContentsVersion, Name: "openssl", From: "3.0.1", To: "3.0.2"},
	}}})
	for i := range core.MaxContentsScans + 5 {
		put(contents(now.Add(time.Duration(i+3)*time.Hour), fmt.Sprintf("scan-%d", i+4), "openssl", fmt.Sprintf("4.%d", i)))
	}
	if list := changes(); len(list) != core.MaxContentsScans || list[0].Changes[0].To != fmt.Sprintf("4.%d", core.MaxContentsScans+4) {
		t.Errorf("%d changes stay, the newest is %+v", len(list), list[0])
	}
	put(nil)
	if read() != nil {
		t.Error("what nobody could read is not what was there before")
	}
}
