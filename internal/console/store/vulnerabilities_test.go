package store

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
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
			if f.Verdict == model.VerdictExposed {
				f.Basis = []model.Basis{model.BasisConditionMet, model.BasisUnconditional}[r.IntN(2)]
				if r.IntN(3) == 0 {
					f.MissingFacts = []string{"sshd"}
				}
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
	// What a scan said about each. Of some it has said nothing.
	uses := map[string]map[string]core.SeenUse{}
	for i := range all {
		answers := append(model.Answers(), "")
		a := model.Applies{Answer: answers[r.IntN(len(answers))], Why: fmt.Sprintf("reason %d", r.IntN(3))}
		if a.Answer == "" {
			continue
		}
		f := &all[i]
		u := model.Use{State: model.UseStates()[r.IntN(len(model.UseStates()))], How: model.HowRuns}
		if uses[f.Machine.ID] == nil {
			uses[f.Machine.ID] = map[string]core.SeenUse{}
		}
		uses[f.Machine.ID][f.DetectionID], f.InUse, f.Applies = core.SeenUse{Use: &u, Applies: &a}, &u, &a
	}
	for id, of := range uses {
		if err := s.Update(ctx, func(tx core.Tx) error { return tx.SaveUse(ctx, id, of) }); err != nil {
			t.Fatal(err)
		}
	}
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
		// The things to fix of each machine, by severity.
		type on struct {
			machine string
			thing   core.Fix
		}
		type worst struct {
			counting, any  int
			attacked, work bool
		}
		type group struct {
			machine  string
			severity model.Level
			waits    bool
		}
		each, wantOn, gotOn := map[on]worst{}, map[group][2]int{}, map[group][2]int{}
		for _, x := range all {
			if !keep(x) || isCovered[x.ID] {
				continue
			}
			k := on{x.Machine.ID, x.Fix.Thing()}
			v, known := each[k]
			if !known {
				v = worst{counting: -1, any: -1}
			}
			if v.any = max(v.any, x.Severity.Rank()); x.Answer().Counts() {
				v.counting = max(v.counting, x.Severity.Rank())
			}
			v.attacked, v.work = v.attacked || x.KEV, v.work || !x.Fix.Kind.Waits()
			each[k] = v
		}
		for k, v := range each {
			g := group{machine: k.machine, waits: !v.work}
			if v.counting < 0 {
				v.counting = v.any
			}
			if v.work {
				g.severity = levelOfRank(v.counting)
			}
			n := wantOn[g]
			if n[0]++; v.attacked {
				n[1]++
			}
			wantOn[g] = n
		}
		for _, v := range get(t, s, func(r core.Reader) ([]core.VulnOnMachine, error) { return r.VulnOnMachines(ctx, open) }) {
			gotOn[group{v.MachineID, v.Severity, v.Waits}] = [2]int{v.N, v.Attacked}
		}
		if !maps.Equal(gotOn, wantOn) {
			t.Errorf("%s: on the machines\n%v\nwant\n%v", what, gotOn, wantOn)
		}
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
	// A text finds the fixes of a flaw and of a machine, and nothing that is under no fix.
	for text, keep := range map[string]func(core.Finding) bool{"2099-0007": func(f core.Finding) bool { return f.DetectionID == "CVE-2099-0007" }, "M-2": func(f core.Finding) bool { return f.Machine.Name == "m-2" }, "no such text": func(core.Finding) bool { return false }} {
		want, got := map[core.Fix]bool{}, map[core.Fix]bool{}
		for _, x := range all {
			if keep(x) {
				want[x.Fix] = true
			}
		}
		for _, x := range get(t, s, func(r core.Reader) ([]core.Fix, error) { return r.VulnTexts(ctx, text) }) {
			got[x] = true
		}
		if !maps.Equal(got, want) {
			t.Errorf("%q finds %v, want %v", text, got, want)
		}
	}
	compare("one thing", thing.Filter(core.FindingFilter{}), func(f core.Finding) bool { return f.Fix.Thing() == thing })

	// An exception that ran out does not hold, also before anybody has written its end.
	c.t = now.AddDate(0, 2, 0)
	isCovered = map[string]bool{}
	for i := range all {
		all[i].DueAt = time.Time{} // without a date: what an exception does to it is the business of other tests
	}
	compare("after the exceptions", core.FindingFilter{}, func(core.Finding) bool { return true })
	compare("one machine after the exceptions", core.FindingFilter{Machines: []string{machines[1].ID}}, func(f core.Finding) bool { return f.Machine.ID == machines[1].ID })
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

// TestRuledOutIsNoRepair: the content says now that a machine does not have a flaw. Nobody kept a
// date with that, no task is done, and nothing of it is open "again" later.
func TestRuledOutIsNoRepair(t *testing.T) {
	s, _ := newStore(t)
	all := []core.Finding{}
	for i, why := range []core.Resolution{core.ResolvedRuledOut, core.ResolvedNotAffected, core.ResolvedFixedVersion} {
		f := newFinding(addMachine(t, s, fmt.Sprintf("app-%02d", i)), "CVE-2099-0001", model.VerdictExposed, model.LevelHigh)
		f.DueAt, f.State, f.Status, f.Resolution, f.ClosedAt = now.AddDate(0, 0, 5), core.FindingResolved, core.FindingResolved, why, now.Add(-time.Minute)
		all = append(all, f)
	}
	save(t, s, all...)
	from, to := now.AddDate(0, 0, -1), now.AddDate(0, 0, 1)
	dates := get(t, s, func(r core.Reader) ([]core.ClosedDates, error) {
		return r.ClosedDates(ctx, core.FindingFilter{}, from, to)
	})
	if len(dates) != 1 || dates[0].Met != 1 {
		t.Errorf("the dates that were kept: %+v", dates)
	}
	cells := get(t, s, func(r core.Reader) ([]core.OnTimeCell, error) {
		every, _, err := r.OnTime(ctx, core.FindingFilter{}, from, to)
		return every, err
	})
	if len(cells) != 1 || cells[0].Met != 1 {
		t.Errorf("in time: %+v", cells)
	}
	yes := true
	if list := get(t, s, func(r core.Reader) (core.List[core.Finding], error) {
		return r.Findings(ctx, core.FindingFilter{DueMet: &yes}, "", core.Ascending, core.Page{})
	}); len(list.Items) != 1 {
		t.Errorf("the list behind it has %d", len(list.Items))
	}
	for i, f := range all {
		for _, k := range []core.Task{{Kind: core.TaskUpdate, Fix: f.Fix}, {Kind: core.TaskSetting, DetectionID: f.DetectionID}} {
			proven := get(t, s, func(r core.Reader) (int, error) { n, _, err := r.ClosedOn(ctx, k, f.Machine.ID, from); return n, err })
			if proven > 0 != (i == 2) {
				t.Errorf("%s proves %d of a task (%s)", f.Resolution, proven, k.Kind)
			}
		}
	}
	for _, e := range []core.SpanEnd{core.SpanEnd(core.ResolvedRuledOut), core.SpanEnd(core.ResolvedNotAffected)} {
		if e.Fixed() {
			t.Errorf("a trend counts %s as fixed", e)
		}
	}
}

// The state of every machine that is scanned: what went wrong with the last scan, and when
// one was good. A machine that is paused or removed is not among them.
func TestMachineStates(t *testing.T) {
	s, _ := newStore(t)
	for _, name := range []string{"app-01", "app-02", "app-03", "app-04"} {
		addMachine(t, s, name)
	}
	read := now.Add(-time.Hour)
	for _, x := range []struct {
		set  string
		args []any
	}{
		{"os = 'Debian 13', owner = 'Web', access_level = 'full', access_checked_at = ?, last_good_scan_at = ?, host_key = 'approved' WHERE name = 'app-01'", []any{ms(read), ms(read)}},
		{"error_kind = 'login', last_error = 'refused', access_level = 'none', access_checked_at = ?, host_key = 'approved' WHERE name = 'app-02'", []any{ms(read)}},
		{"enabled = 0 WHERE name = 'app-03'", nil},
		{"removed_at = ? WHERE name = 'app-04'", []any{ms(read)}},
	} {
		if _, err := s.write.Exec("UPDATE machines SET "+x.set, x.args...); err != nil {
			t.Fatal(err)
		}
	}
	got := get(t, s, func(r core.Reader) ([]core.MachineState, error) { return r.MachineStates(ctx) })
	if len(got) != 2 || got[0].Machine.Name != "app-01" || got[1].Machine.Name != "app-02" {
		t.Fatalf("the machines are %+v", got)
	}
	if g := got[0]; g.OS != "Debian 13" || g.Owner != "Web" || g.Trouble != "" || !g.ReadAt.Equal(read.Truncate(time.Millisecond)) {
		t.Errorf("a machine that was read: %+v", g)
	}
	if g := got[1]; g.Trouble == "" || !g.ReadAt.IsZero() {
		t.Errorf("a machine that refused the login: %+v", g)
	}
}

// The lines of the list of machines are the states of all machines, and those that are paused.
func TestMachineLines(t *testing.T) {
	s, _ := newStore(t)
	addMachine(t, s, "app-01", "web")
	addMachine(t, s, "app-02", "web")
	addMachine(t, s, "app-03")
	addMachine(t, s, "app-04", "web")
	read := ms(now.Add(-time.Hour))
	for _, x := range []string{"os = 'Debian 13', version_state = 'none', access_level = 'full', host_key = 'approved', last_good_scan_at = ?1 WHERE name = 'app-01'", "enabled = 0 WHERE name = 'app-02' AND ?1 > 0", "error_kind = 'login', last_error = 'refused', access_level = 'none', access_checked_at = ?1, host_key = 'approved' WHERE name = 'app-03'", "removed_at = ?1 WHERE name = 'app-04'"} {
		if _, err := s.write.Exec("UPDATE machines SET "+x, read); err != nil {
			t.Fatal(err)
		}
	}
	lines := func(f core.MachineFilter) []core.MachineLine {
		return get(t, s, func(r core.Reader) ([]core.MachineLine, error) { return r.MachineLines(ctx, f) })
	}
	all, states := lines(core.MachineFilter{}), get(t, s, func(r core.Reader) ([]core.MachineState, error) { return r.MachineStates(ctx) })
	var stand []core.MachineStanding
	var on []core.MachineState
	for _, m := range all {
		if stand = append(stand, m.Standing()); m.Enabled {
			on = append(on, m.MachineState)
		}
		// Read as a whole, a machine has the same line.
		whole := get(t, s, func(r core.Reader) (core.Machine, error) { return r.Machine(ctx, m.Machine.ID) })
		if got := core.LineOf(whole); got != m {
			t.Errorf("as a whole %+v, as a line %+v", got, m)
		}
	}
	same(t, "the standings", stand, []core.MachineStanding{core.StandingNotCompared, core.StandingPaused, core.StandingNotScanned})
	same(t, "the states of those that are scanned", on, states)
	if some := lines(core.MachineFilter{Tag: "web"}); len(some) != 2 {
		t.Errorf("with a tag: %+v", some)
	}
}

// What the scans opened and closed on one machine, by fix. What other machines have is not
// in it, and a flaw that is gone without an update is not one that was repaired.
func TestMachineEvents(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "app-01"), addMachine(t, s, "app-02")
	later := now.Add(time.Hour)
	make := func(m core.Machine, id, source string, end core.Resolution) core.Finding {
		f := newFinding(m, id, model.VerdictExposed, model.LevelHigh)
		if f.Fix.Package = source; end != "" {
			f.State, f.Status, f.Resolution, f.ClosedAt = core.FindingResolved, core.FindingResolved, end, later
		}
		return f
	}
	save(t, s, make(a, "CVE-2099-0001", "openssh", core.ResolvedFixedVersion), make(a, "CVE-2099-0002", "openssh", core.ResolvedFixedVersion), make(a, "CVE-2099-0003", "nginx", core.ResolvedPackageGone), make(a, "CVE-2099-0004", "nginx", ""), make(b, "CVE-2099-0001", "openssh", ""))
	rows := get(t, s, func(r core.Reader) ([]core.MachineEventRow, error) { return r.MachineEvents(ctx, a.ID) })
	got := map[string]int{}
	for _, x := range rows {
		when := "first"
		if x.At.Equal(later) {
			when = "then"
		}
		for what, n := range map[string]int{"opened": x.Opened, "closed": x.Closed, "updated": x.Updated} {
			if n > 0 {
				got[when+" "+x.Fix.Package+" "+what] += n
			}
		}
	}
	same(t, "the events", got, map[string]int{"first openssh opened": 2, "first nginx opened": 2, "then openssh closed": 2, "then openssh updated": 2, "then nginx closed": 1})
}

// What people decided about a vulnerability and wrote about it, the newest first. One thing
// that somebody did to many findings is one line.
func TestDecisionsOfAVulnerability(t *testing.T) {
	s, c := newStore(t)
	a, b := addMachine(t, s, "app-01"), addMachine(t, s, "app-02")
	fs := []core.Finding{newFinding(a, "CVE-2099-0001", model.VerdictExposed, model.LevelHigh), newFinding(a, "CVE-2099-0002", model.VerdictExposed, model.LevelHigh), newFinding(b, "CVE-2099-0001", model.VerdictExposed, model.LevelHigh)}
	other := newFinding(b, "CVE-2099-0003", model.VerdictExposed, model.LevelHigh)
	other.Fix.Package = "nginx"
	save(t, s, append(fs, other)...)
	thing := fs[0].Fix.Thing()
	look := func() []core.VulnEvent {
		return get(t, s, func(r core.Reader) ([]core.VulnEvent, error) { return r.VulnDecisions(ctx, thing, 10) })
	}
	if got := look(); len(got) != 0 {
		t.Errorf("nobody has decided anything: %+v", got)
	}
	c.t = now.Add(time.Hour)
	xs := except(t, s, core.ExceptionFalseAlarm, now.AddDate(0, 1, 0), fs...)
	c.t = now.Add(2 * time.Hour)
	update(t, s, func(tx core.Tx) error {
		for _, x := range xs {
			if err := tx.EndException(ctx, x.ID, core.EndRevoked, anna, c.t); err != nil {
				return err
			}
		}
		return nil
	})
	c.t = now.Add(3 * time.Hour)
	note, owner, due := "wait for the window", "Web", now.AddDate(0, 0, 9)
	update(t, s, func(tx core.Tx) error { // a date is no note
		_, err := tx.ChangeWork(ctx, core.FindingSelection{IDs: []string{fs[0].ID}}, core.WorkChange{DueAt: &due}, anna, c.t.Add(-time.Minute))
		return err
	})
	update(t, s, func(tx core.Tx) error {
		_, err := tx.ChangeWork(ctx, core.FindingSelection{IDs: []string{fs[0].ID, fs[1].ID, other.ID}}, core.WorkChange{Note: &note}, anna, c.t)
		return err
	})
	c.t = now.Add(4 * time.Hour)
	update(t, s, func(tx core.Tx) error { // an owner is no word about the vulnerability
		_, err := tx.ChangeWork(ctx, core.FindingSelection{IDs: []string{fs[0].ID, fs[2].ID}}, core.WorkChange{Owner: &owner}, anna, c.t)
		return err
	})
	got := look()
	if len(got) != 3 || got[0].Kind != core.VulnNoted || got[0].Text != note || got[1].Kind != core.VulnOpenedAgain || got[2].Kind != core.VulnAcceptedNow || !got[2].Alarm || got[2].Text != "behind a firewall" || got[2].By.Name != anna.Name {
		t.Errorf("the decisions: %+v", got)
	}
	if got[1].Flaw+got[1].Machine+got[2].Flaw+got[2].Machine != "" {
		t.Errorf("a decision about everything names a part: %+v", got)
	}
	// Before design A a risk was accepted for one finding. That is not the risk of all of it.
	c.t = now.Add(5 * time.Hour)
	except(t, s, core.ExceptionAcceptedRisk, now.AddDate(0, 1, 0), fs[0])
	if got = look(); len(got) != 4 || got[0].Flaw != "CVE-2099-0001" || got[0].Machine != "app-01" {
		t.Errorf("the decision about one finding: %+v", got)
	}
	// Comments on a finding of it, and not those on another one.
	update(t, s, func(tx core.Tx) error {
		for i, f := range []core.Finding{fs[2], other} {
			if err := tx.InsertComment(ctx, core.Comment{ID: core.NewID(), On: core.On{Kind: core.OnFinding, ID: f.ID}, At: c.t, By: anna, Text: fmt.Sprint("comment ", i)}); err != nil {
				return err
			}
		}
		return nil
	})
	comments := get(t, s, func(r core.Reader) ([]core.Comment, error) { return r.VulnComments(ctx, thing, 10) })
	if len(comments) != 1 || comments[0].Text != "comment 0" {
		t.Errorf("the comments: %+v", comments)
	}
}

// A flaw has one title for all machines. The one of a check that nobody has read takes no place of
// another and gives way to any other. The version that it names counts while nobody else names one.
func TestTitlesThatNobodyHasRead(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "web-01", ""), addMachine(t, s, "web-02", "")
	found := func(m core.Machine, id, title, fixed string) core.Finding {
		f := newFinding(m, id, model.VerdictExposed, model.LevelHigh)
		f.Title, f.FixedVersion, f.Unread = title, fixed, strings.HasPrefix(title, model.UnreadTitle)
		return f
	}
	fix := found(a, "CVE-2099-0001", "", "").Fix
	look := func(step, title, version string, unread bool, beyond int, named ...string) {
		t.Helper()
		open := core.FindingFilter{States: []core.FindingState{core.FindingOpen}}
		err := s.View(ctx, func(r core.Reader) error {
			list, err := r.Findings(ctx, core.FindingFilter{DetectionID: "CVE-2099-0001"}, "", core.Ascending, core.Page{})
			if err != nil {
				return err
			}
			for _, f := range list.Items {
				if f.Title != title {
					t.Errorf("%s: the title is %q, want %q", step, f.Title, title)
				}
			}
			places, err := r.VulnPlaces(ctx, open, []core.Fix{fix.Thing()})
			if err != nil {
				return err
			}
			if p := places[0]; p.FixedVersion != version || len(p.Versions) != 0 || p.Unread != unread || p.Beyond != beyond {
				t.Errorf("%s: the thing has %q, %v, unread %v, beyond %d, want %q, %v, %d", step, p.FixedVersion, p.Versions, p.Unread, p.Beyond, version, unread, beyond)
			}
			groups, err := r.FindingsByFix(ctx, open, core.Page{})
			if err == nil && (len(groups.Items) != 1 || groups.Items[0].FixedVersion != version || groups.Items[0].Unread != unread || groups.Items[0].Beyond != beyond) {
				t.Errorf("%s: the update is %+v", step, groups.Items)
			}
			if err != nil {
				return err
			}
			all, err := r.FixedVersions(ctx)
			if !slices.Equal(all[fix.Key()], named) {
				t.Errorf("%s: %q end findings of somebody else, want %q", step, all[fix.Key()], named)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// What the page needs to count what stays open, and to say who gives the worst word.
	rests := func(step string, f core.FindingFilter, later []core.VulnFlaw, unread []core.VulnUnread) {
		t.Helper()
		f.States = []core.FindingState{core.FindingOpen}
		got := get(t, s, func(r core.Reader) ([]core.VulnFlaw, error) { return r.VulnLater(ctx, f, fix.Thing(), []string{"999"}) })
		if !reflect.DeepEqual(got, later) && len(got)+len(later) > 0 {
			t.Errorf("%s: later are %+v, want %+v", step, got, later)
		}
		if got := get(t, s, func(r core.Reader) ([]core.VulnUnread, error) { return r.VulnUnread(ctx, f) }); !reflect.DeepEqual(got, unread) && len(got)+len(unread) > 0 {
			t.Errorf("%s: unread are %+v, want %+v", step, got, unread)
		}
	}
	first := found(a, "CVE-2099-0001", "Not reviewed: Nothing to do", "999")
	save(t, s, first)
	rests("one of its own", core.FindingFilter{}, []core.VulnFlaw{{ID: "CVE-2099-0001", Answer: core.AnswerNotChecked}}, []core.VulnUnread{{Fix: fix, Answer: core.AnswerNotChecked, Severity: model.LevelHigh, Own: true, Says: true, Rates: true, N: 1}})
	look("nobody else names it", "Not reviewed: Nothing to do", "999", true, 0)
	save(t, s, found(a, "CVE-2099-0002", "Another flaw", "1.5"))
	look("somebody names another version", "Not reviewed: Nothing to do", "1.5", false, 1, "1.5")
	save(t, s, found(b, "CVE-2099-0001", "A flaw in openssh", "1.4"))
	look("the version data has the flaw on another machine", "A flaw in openssh", "1.5", false, 1, "1.4", "1.5")
	// The machines of each group of detections, all in one pass.
	each := get(t, s, func(r core.Reader) ([]int, error) {
		return r.MachinesWithEach(ctx, map[string][]int{"CVE-2099-0001": {0, 2}, "CVE-2099-0002": {2}, "CVE-2099-9999": {1}}, 4)
	})
	for i, ids := range [][]string{{"CVE-2099-0001"}, {"CVE-2099-9999"}, {"CVE-2099-0001", "CVE-2099-0002"}, nil} {
		if n := get(t, s, func(r core.Reader) (int, error) {
			return r.MachinesWith(ctx, func(id string) bool { return slices.Contains(ids, id) })
		}); each[i] != n {
			t.Errorf("group %d has %d machines at once and %d alone", i, each[i], n)
		}
	}
	if !slices.Equal(each, []int{2, 0, 2, 0}) {
		t.Errorf("%v machines", each)
	}
	update(t, s, func(tx core.Tx) error {
		if err := tx.SaveUse(ctx, b.ID, map[string]core.SeenUse{"CVE-2099-0001": {Applies: &model.Applies{Answer: core.AnswerYes, Why: "it on. Not reviewed", Unread: true}}}); err != nil {
			return err
		}
		return tx.SaveUse(ctx, a.ID, map[string]core.SeenUse{"CVE-2099-0001": {Applies: &model.Applies{Answer: core.AnswerOnlyIf, Why: "it is on. Not reviewed", Unread: true}}, "CVE-2099-0002": {Applies: &model.Applies{Answer: core.AnswerYes, Why: "it is on"}}})
	})
	rests("and the answers of both", core.FindingFilter{}, []core.VulnFlaw{{ID: "CVE-2099-0001", Answer: core.AnswerOnlyIf}}, []core.VulnUnread{{Fix: fix, Answer: core.AnswerYes, Severity: model.LevelHigh, Says: true, N: 1}, {Fix: fix, Answer: core.AnswerOnlyIf, Severity: model.LevelHigh, Own: true, Says: true, Rates: true, N: 1}})
	rests("on the other machine", core.FindingFilter{Machines: []string{b.ID}}, nil, []core.VulnUnread{{Fix: fix, Answer: core.AnswerYes, Severity: model.LevelHigh, Says: true, N: 1}})
	rests("of nobody", core.FindingFilter{NoOwner: true}, []core.VulnFlaw{{ID: "CVE-2099-0001", Answer: core.AnswerOnlyIf}}, []core.VulnUnread{{Fix: fix, Answer: core.AnswerYes, Severity: model.LevelHigh, Says: true, N: 1}, {Fix: fix, Answer: core.AnswerOnlyIf, Severity: model.LevelHigh, Own: true, Says: true, Rates: true, N: 1}})
	first.Title = "Not reviewed: Mark it as a false alarm"
	update(t, s, func(tx core.Tx) error {
		return tx.SaveFindings(ctx, []core.FindingChange{{Finding: first, Result: &model.Finding{ID: first.DetectionID, Title: first.Title, Verdict: first.Verdict}}}, anna)
	})
	look("and the scan comes again", "A flaw in openssh", "1.5", false, 1, "1.4", "1.5")
}
