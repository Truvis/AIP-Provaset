package store

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The kinds in the view fix_work are written in SQL. They have to be those of the rule.
func TestWorkOfFixes(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "m-1")
	var fs []core.Finding
	for i, k := range core.FixKinds() {
		f := newFinding(m, fmt.Sprintf("CVE-2099-%04d", i), model.VerdictExposed, model.LevelHigh)
		f.Fix.Kind = k
		fs = append(fs, f)
	}
	save(t, s, fs...)
	for _, f := range fs {
		got := get(t, s, func(r core.Reader) ([]string, error) {
			return all(ctx, r.(*tx), func(row scanner) (s string, err error) { return s, row.Scan(&s) },
				"SELECT y.fix FROM fix_work w JOIN fixes y ON y.seq = w.also WHERE w.fix = (SELECT seq FROM fixes WHERE fix = ?) ORDER BY 1", core.StoredFix(f.Fix))
		})
		want := []string{core.StoredFix(f.Fix)}
		if slices.Contains(core.WorkedKinds(), f.Fix.Kind) {
			want = nil
			for _, k := range core.WorkedKinds() {
				x := f.Fix
				x.Kind = k
				want = append(want, core.StoredFix(x))
			}
		}
		slices.Sort(want)
		same(t, string(f.Fix.Kind), got, want)
	}
}

// Findings by chance, and what the store says about them against the rule in Go: the answer
// of each, one flaw under its most urgent answer, the rating and never a lowered priority,
// and what is under an exception apart.
func TestVulnerabilitiesAgainstTheRule(t *testing.T) {
	s, c := newStore(t)
	r := rand.New(rand.NewPCG(3, 5))
	var machines []core.Machine
	for i := range 4 {
		tags := []string{}
		if i < 2 {
			tags = []string{"edge"}
		}
		machines = append(machines, addMachine(t, s, fmt.Sprintf("m-%d", i), tags...))
	}
	packages := []string{"linux", "openssl", "nginx", "expat", "systemd"}
	shown := []model.Verdict{model.VerdictExposed, model.VerdictPotential, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed, model.VerdictAffectedNotExposed, model.VerdictVersionUnknown}
	var all []core.Finding
	for _, m := range machines {
		for i := range 90 {
			if r.IntN(6) == 0 {
				continue
			}
			f := newFinding(m, fmt.Sprintf("CVE-2099-%04d", i), shown[r.IntN(len(shown))], model.Levels()[i%6])
			f.Severity = f.Priority
			if f.Verdict == model.VerdictAffectedNotExposed {
				f.Basis = []model.Basis{model.BasisMitigationApplied, model.BasisPreconditionFalse}[r.IntN(2)]
				f.Tier, f.Reviewed = []model.Tier{model.TierT1, model.TierT2}[r.IntN(2)], r.IntN(3) > 0
				if f.Priority == model.LevelHigh {
					f.Priority = model.LevelMedium // as an approved detection lowers it
				}
			}
			if f.Verdict == model.VerdictExposed && r.IntN(3) == 0 {
				f.MissingFacts = []string{"sshd"}
			}
			if r.IntN(3) == 0 {
				f.Origin = core.OriginFeed
			}
			f.KEV = i%11 == 0
			f.Fix.Package = packages[i%len(packages)]
			switch i % 9 {
			case 3:
				f.Fix.Kind, f.FixedVersion = core.FixNone, ""
			case 5:
				f.Fix.Kind = core.FixRestart
			case 7:
				f.Fix = core.Fix{Kind: core.FixUnknown, Package: f.Fix.Package}
			case 8:
				f.Fix.Kind = core.FixSetting
			}
			f.DueAt = now.AddDate(0, 0, r.IntN(60)-10)
			f.DueRule = "high"
			all = append(all, f)
		}
	}
	save(t, s, all...)
	var covered []core.Finding
	for i := range all {
		if i%13 == 0 {
			covered = append(covered, all[i])
		}
	}
	accept(t, s, now.AddDate(0, 1, 0), covered...)
	checkNumbers(t, s)
	isCovered := map[string]bool{}
	for _, f := range covered {
		isCovered[f.ID] = true
	}

	compare := func(what string, f core.FindingFilter, keep func(core.Finding) bool) {
		t.Helper()
		type cell struct {
			core.VulnCell
		}
		want, wantDue := map[cell]int{}, map[core.Fix]time.Time{}
		flaws := map[core.Fix]map[string]*core.VulnFlaw{}
		hosts := map[core.Fix]map[string]core.Answer{}
		for _, x := range all {
			if !keep(x) {
				continue
			}
			status := core.FindingOpen
			if isCovered[x.ID] {
				status = core.FindingAccepted
			}
			want[cell{core.VulnCell{Fix: x.Fix, Status: status, Answer: x.Answer(), Severity: x.Severity, Attacked: x.KEV}}]++
			if status != core.FindingOpen {
				continue
			}
			if d := wantDue[x.Fix]; d.IsZero() || x.DueAt.Before(d) {
				wantDue[x.Fix] = x.DueAt
			}
			thing := x.Fix.Thing()
			if flaws[thing] == nil {
				flaws[thing], hosts[thing] = map[string]*core.VulnFlaw{}, map[string]core.Answer{}
			}
			v := flaws[thing][x.DetectionID]
			if v == nil {
				v = &core.VulnFlaw{ID: x.DetectionID, Title: x.Title, Answer: core.AnswerNotInUse, Severity: x.Severity, Attacked: x.KEV}
				flaws[thing][x.DetectionID] = v
			}
			v.Machines++
			if x.Answer().Place() < v.Answer.Place() {
				v.Answer = x.Answer()
			}
			if a, known := hosts[thing][x.Machine.ID]; !known || x.Answer().Place() < a.Place() {
				hosts[thing][x.Machine.ID] = x.Answer()
			}
		}
		got := map[cell]int{}
		for _, c := range get(t, s, func(r core.Reader) ([]core.VulnCell, error) { return r.VulnCells(ctx, f) }) {
			n := c.N
			c.N = 0
			got[cell{c}] += n
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s: the cells are\n%v\nwant\n%v", what, got, want)
		}
		due := map[core.Fix]time.Time{}
		for _, p := range get(t, s, func(r core.Reader) ([]core.VulnPlace, error) { return r.VulnDates(ctx, f) }) {
			if !p.DueAt.IsZero() {
				due[p.Fix] = p.DueAt
			}
		}
		for fix, d := range wantDue {
			if !d.IsZero() && !due[fix].Equal(d.Truncate(time.Millisecond)) {
				t.Errorf("%s: %v is due %v, want %v", what, fix, due[fix], d)
			}
		}
		open := f
		open.States = []core.FindingState{core.FindingOpen}
		things := slices.Collect(maps.Keys(flaws))
		places := get(t, s, func(r core.Reader) ([]core.VulnPlace, error) { return r.VulnPlaces(ctx, open, things) })
		counts := get(t, s, func(r core.Reader) ([]core.VulnFlawCount, error) { return r.VulnFlawCounts(ctx, open, things) })
		for i, thing := range things {
			var n, w core.AnswerCounts
			attacked, wantAttacked := 0, 0
			for _, c := range counts {
				if c.Thing == i {
					n.Add(c.Answer, c.N)
					if c.Attacked {
						attacked += c.N
					}
				}
			}
			for _, v := range flaws[thing] {
				if w.Add(v.Answer, 1); v.Attacked {
					wantAttacked++
				}
			}
			if n != w || attacked != wantAttacked || places[i].Machines != len(hosts[thing]) || len(places[i].Names) != len(hosts[thing]) || places[i].FirstSeen.IsZero() {
				t.Errorf("%s: %v has %+v, %d used in attacks, on %d machines, since %v, want %+v, %d, %d", what, thing, n, attacked, places[i].Machines, places[i].FirstSeen, w, wantAttacked, len(hosts[thing]))
			}
			list := get(t, s, func(r core.Reader) ([]core.VulnFlaw, error) { return r.VulnFlaws(ctx, open, thing) })
			if len(list) != len(flaws[thing]) {
				t.Errorf("%s: %v lists %d flaws, want %d", what, thing, len(list), len(flaws[thing]))
			}
			for _, v := range list {
				if *flaws[thing][v.ID] != v {
					t.Errorf("%s: %v lists %+v, want %+v", what, thing, v, *flaws[thing][v.ID])
				}
			}
			on := get(t, s, func(r core.Reader) ([]core.VulnMachine, error) { return r.VulnHosts(ctx, open, thing, 10, 0) })
			if len(on) != len(hosts[thing]) {
				t.Errorf("%s: %v is on %d machines, want %d", what, thing, len(on), len(hosts[thing]))
			}
			for _, h := range on {
				i := slices.IndexFunc(all, func(x core.Finding) bool { return x.ID == h.FindingID })
				if x := all[i]; h.Applies.Answer != hosts[thing][h.Machine.ID] || x.Answer() != h.Applies.Answer || x.Fix.Thing() != thing || x.Machine.ID != h.Machine.ID || isCovered[x.ID] {
					t.Errorf("%s: %v on %s says %s by %+v, want %s", what, thing, h.Machine.Name, h.Applies.Answer, x, hosts[thing][h.Machine.ID])
				}
			}
		}
	}
	compare("all", core.FindingFilter{}, func(core.Finding) bool { return true })
	compare("one machine", core.FindingFilter{Machines: []string{machines[1].ID}}, func(f core.Finding) bool { return f.Machine.ID == machines[1].ID })
	compare("a tag", core.FindingFilter{Tags: []string{"edge"}}, func(f core.Finding) bool { return f.Machine.ID == machines[0].ID || f.Machine.ID == machines[1].ID })
	thing := core.Fix{Kind: core.FixUnknown, Package: "nginx"}
	compare("one thing", thing.Filter(core.FindingFilter{}), func(f core.Finding) bool { return f.Fix.Thing() == thing })

	// An exception that ran out does not hold, also before anybody has written its end.
	c.t = now.AddDate(0, 2, 0)
	isCovered = map[string]bool{}
	for i := range all {
		all[i].DueAt = time.Time{} // without a date: what an exception does to it is the business of other tests
	}
	compare("after the exceptions", core.FindingFilter{}, func(core.Finding) bool { return true })
}

func TestClosedVulnerabilities(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "app-01"), addMachine(t, s, "app-02")
	make := func(m core.Machine, id string, kind core.FixKind, closed bool) core.Finding {
		f := newFinding(m, id, model.VerdictExposed, model.LevelHigh)
		if f.Fix.Kind = kind; closed {
			f.State, f.Status, f.Resolution, f.ClosedAt = core.FindingResolved, core.FindingResolved, core.ResolvedFixedVersion, now
		}
		return f
	}
	save(t, s, make(a, "CVE-2099-0001", core.FixUpdate, true), make(a, "CVE-2099-0002", core.FixUpdate, true), make(a, "CVE-2099-0003", core.FixNone, false), make(b, "CVE-2099-0001", core.FixUpdate, false), make(b, "CVE-2099-0002", core.FixUpdate, true))
	thing := make(a, "", core.FixUpdate, false).Fix
	done := get(t, s, func(r core.Reader) ([]core.VulnClosed, error) {
		return r.VulnClosedOn(ctx, thing, now.AddDate(0, 0, -1))
	})
	// On app-02 one of two is closed, so nothing is done there. What waits for its maker on
	// app-01 is no reason to say that the update is missing.
	if len(done) != 1 || done[0].Machine.Name != "app-01" || done[0].CVEs != 2 {
		t.Errorf("closed on %+v, want app-01 with two", done)
	}
	list := get(t, s, func(r core.Reader) ([]core.VulnClosed, error) {
		return r.VulnClosedAll(ctx, core.FindingFilter{}, now.AddDate(0, 0, -1))
	})
	if len(list) != 1 || list[0].Machines != 2 || list[0].CVEs != 2 {
		t.Errorf("closed in all: %+v, want one fix on two machines with two flaws", list)
	}
}
