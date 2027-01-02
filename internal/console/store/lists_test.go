package store

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The lists of fixes, closed findings and exceptions ask for more than the
// first interfaces gave: filters by release, reason and target date, the worst
// finding of a group, and what no update ends.

func TestFixListQueries(t *testing.T) {
	s, _ := newStore(t)
	a, b, c := addMachine(t, s, "alpha"), addMachine(t, s, "bravo"), addMachine(t, s, "charlie")
	update(t, s, func(tx core.Tx) error {
		for i, m := range []core.Machine{a, b, c} {
			m.Owner, m.OS = []string{"Platform", "Platform", "Data"}[i], "Debian 12"
			if err := tx.UpdateMachine(ctx, m, anna, now); err != nil {
				return err
			}
			if err := tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now, OS: "Debian 12"}); err != nil {
				return err
			}
		}
		return nil
	})
	fix := func(kind core.FixKind, release, pkg string) core.Fix {
		return core.Fix{Kind: kind, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: release, Package: pkg}
	}
	f1 := newFinding(a, "CVE-2026-1", model.VerdictExposed, model.LevelHigh)
	f1.DueAt = now.AddDate(0, 0, 9)
	f2 := newFinding(a, "CVE-2026-2", model.VerdictAffectedNotExposed, model.LevelLow)
	f2.DueAt, f2.FixedVersion = now.AddDate(0, 0, 3), "1.6"
	f3 := newFinding(b, "CVE-2026-1", model.VerdictAffectedNotExposed, model.LevelHigh)
	f4 := newFinding(c, "CVE-2026-1", model.VerdictExposed, model.LevelHigh)
	f4.Fix = fix(core.FixUpdate, "1", "openssh") // no part of "12"
	none := newFinding(c, "CVE-2026-3", model.VerdictExposed, model.LevelHigh)
	none.Fix, none.FixedVersion, none.Package = fix(core.FixNone, "12", "sudo"), "", "sudo"
	unknown := newFinding(b, "CVE-2026-4", model.VerdictVersionUnknown, model.LevelHigh)
	unknown.Fix, unknown.FixedVersion = core.Fix{Kind: core.FixUnknown}, ""
	unknown2 := newFinding(c, "CVE-2026-4", model.VerdictVersionUnknown, model.LevelHigh)
	unknown2.Fix, unknown2.FixedVersion = core.Fix{Kind: core.FixUnknown}, ""
	banner := newFinding(a, "CVE-2026-5", model.VerdictPotential, model.LevelHigh)
	banner.Fix, banner.FixedVersion, banner.Package = core.Fix{Kind: core.FixUnknown}, "", "nginx"
	save(t, s, f1, f2, f3, f4, none, unknown, unknown2, banner)

	key := f1.Fix.Key()
	list := func(f core.FindingFilter) []string {
		var out []string
		for _, x := range pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.Finding], error) {
			return r.Findings(ctx, f, core.SortFindingMachine, core.Ascending, p)
		}) {
			out = append(out, x.ID)
		}
		n := get(t, s, func(r core.Reader) (core.FindingTotal, error) { return r.TotalFindings(ctx, f, core.MaxTotal) })
		if n.N != len(out) {
			t.Errorf("%+v: the list has %d findings, the total is %d", f, len(out), n.N)
		}
		slices.Sort(out)
		return out
	}
	ids := func(fs ...core.Finding) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.ID)
		}
		slices.Sort(out)
		return out
	}
	same(t, "platform", list(core.FindingFilter{Platforms: []string{"debian 12"}}), ids(f1, f2, f3, none))
	same(t, "two platforms", list(core.FindingFilter{Platforms: []string{"debian 12", "debian 1"}}), ids(f1, f2, f3, f4, none))
	same(t, "a platform that is no pattern", list(core.FindingFilter{Platforms: []string{"debian %", "% 12", "debian 1_"}}), []string(nil))

	groups := get(t, s, func(r core.Reader) (core.List[core.MachineGroup], error) {
		return r.FindingsByMachine(ctx, core.FindingFilter{FixKey: key}, core.Page{})
	})
	if len(groups.Items) != 2 || groups.Items[0].Worst == nil || groups.Items[0].Worst.ID != f1.ID || !groups.Items[0].DueAt.Equal(f2.DueAt) || groups.Items[0].Worst.Owner != "Platform" || groups.Items[1].Worst.ID != f3.ID {
		t.Errorf("machines of an update: %+v", groups.Items)
	}
	flaws := get(t, s, func(r core.Reader) (core.List[core.DetectionGroup], error) {
		return r.FindingsByDetection(ctx, core.FindingFilter{FixKey: key}, core.Page{})
	})
	if len(flaws.Items) != 2 || flaws.Items[0].Worst.ID != f1.ID || flaws.Items[1].Worst.FixedVersion != "1.6" {
		t.Errorf("flaws of an update: %+v", flaws.Items)
	}
	if g := get(t, s, func(r core.Reader) (core.List[core.MachineGroup], error) {
		return r.FindingsByMachine(ctx, core.FindingFilter{}, core.Page{})
	}); g.Items[0].Worst != nil {
		t.Error("a list of all machines looks for the worst finding of each")
	}

	fixes := get(t, s, func(r core.Reader) (core.List[core.FixGroup], error) {
		return r.FindingsByFix(ctx, core.FindingFilter{Owners: []string{"platform"}, FixKinds: []core.FixKind{core.FixUpdate}}, core.Page{})
	})
	if len(fixes.Items) != 1 {
		t.Fatalf("updates of one owner: %+v", fixes.Items)
	}
	same(t, "machines of one owner", fixes.Items[0].Names, []core.MachineRef{a.Ref(), b.Ref()})

	for _, tc := range []struct {
		f    core.FindingFilter
		want string
		n    int
	}{
		{core.FindingFilter{}, "openssh-server on Debian 12 no_vendor_data 2/2, sudo on Debian 12 no_fix 1/1 charlie, nginx on  banner_only 1/1 alpha", 4},
		{core.FindingFilter{Owners: []string{"Data"}}, "openssh-server on Debian 12 no_vendor_data 1/1 charlie, sudo on Debian 12 no_fix 1/1 charlie", 2},
		{core.FindingFilter{FixKinds: []core.FixKind{core.FixNone, core.FixUpdate}}, "sudo on Debian 12 no_fix 1/1 charlie", 1},
		{core.FindingFilter{FixKinds: []core.FixKind{core.FixUpdate}}, "", 0},
	} {
		var got []string
		view(t, s, func(r core.Reader) error {
			parts, n, err := r.FindingsWithoutUpdate(ctx, tc.f, 10)
			if n != tc.n {
				t.Errorf("%+v: %d findings, want %d", tc.f, n, tc.n)
			}
			for _, p := range parts {
				line := p.Package + " on " + p.System + " " + string(p.Why) + " " + string(rune('0'+p.Machines)) + "/" + string(rune('0'+p.Findings))
				if p.Machine != nil {
					line += " " + p.Machine.Name
				}
				got = append(got, line)
			}
			return err
		})
		if strings.Join(got, ", ") != tc.want {
			t.Errorf("%+v:\ngot  %s\nwant %s", tc.f, strings.Join(got, ", "), tc.want)
		}
	}

	// How much the updates close, and how much of what is exposed by version.
	count := func(f core.FindingFilter) core.FixCounts {
		f.FixKinds = []core.FixKind{core.FixUpdate}
		return get(t, s, func(r core.Reader) (core.FixCounts, error) { return r.CountFixes(ctx, f) })
	}
	same(t, "updates", count(core.FindingFilter{States: []core.FindingState{core.FindingOpen}}), core.FixCounts{Groups: 2})
	feed := func(m core.Machine, id string, f core.Fix) core.Finding {
		x := newFinding(m, id, model.VerdictExposed, model.LevelHigh)
		x.Origin, x.Fix = core.OriginFeed, f
		return x
	}
	v1, v2, v3 := feed(a, "CVE-2026-7", f1.Fix), feed(b, "CVE-2026-7", f1.Fix), feed(c, "CVE-2026-8", fix(core.FixNone, "12", "zlib"))
	save(t, s, v1, v2, v3)
	same(t, "updates with version data", count(core.FindingFilter{States: []core.FindingState{core.FindingOpen}}), core.FixCounts{Groups: 2, ByVersion: 1, Versions: 2})
	same(t, "of one machine", count(core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Machines: []string{b.ID}}), core.FixCounts{Groups: 1, ByVersion: 1, Versions: 1})
	update(t, s, func(tx core.Tx) error {
		for _, m := range []core.Machine{a, b, c} {
			if err := tx.RemoveMachine(ctx, m.ID, anna, now); err != nil {
				return err
			}
		}
		return nil
	})
	same(t, "nothing", count(core.FindingFilter{States: []core.FindingState{core.FindingOpen}}), core.FixCounts{})
}

func TestClosedListQueries(t *testing.T) {
	s, _ := newStore(t)
	a := addMachine(t, s, "alpha")
	closed := func(detection string, why core.Resolution, due, at time.Time) core.Finding {
		f := newFinding(a, detection, model.VerdictExposed, model.LevelHigh)
		f.OpenedAt, f.FirstSeenAt = now.AddDate(0, -2, 0), now.AddDate(0, -2, 0)
		f.State, f.Status, f.Resolution, f.DueAt, f.ClosedAt = core.FindingResolved, core.FindingResolved, why, due, at
		return f
	}
	early := closed("CVE-2026-1", core.ResolvedFixedVersion, now, now.AddDate(0, 0, -3))
	late := closed("CVE-2026-2", core.ResolvedFixedVersion, now.AddDate(0, 0, -9), now.AddDate(0, 0, -2))
	gone := closed("CVE-2026-3", core.ResolvedPackageGone, time.Time{}, now.AddDate(0, 0, -1))
	open := newFinding(a, "CVE-2026-4", model.VerdictExposed, model.LevelHigh)
	open.DueAt = now.AddDate(0, 0, -1)
	save(t, s, open)
	// The closing scan read another version than the one that had the flaw.
	update(t, s, func(tx core.Tx) error {
		var changes []core.FindingChange
		for _, f := range []core.Finding{early, late, gone} {
			c := history(f)
			if f.Resolution == core.ResolvedFixedVersion {
				c.Events[1].After.InstalledVersion = "1.5"
			}
			changes = append(changes, c)
		}
		return tx.SaveFindings(ctx, changes, anna)
	})
	yes, no := true, false
	for name, tc := range map[string]struct {
		f    core.FindingFilter
		want string
	}{
		"fixed version": {core.FindingFilter{Resolutions: []core.Resolution{core.ResolvedFixedVersion}}, "CVE-2026-2=1.5 CVE-2026-1=1.5"},
		"package gone":  {core.FindingFilter{Resolutions: []core.Resolution{core.ResolvedPackageGone}}, "CVE-2026-3="},
		"in time":       {core.FindingFilter{DueMet: &yes}, "CVE-2026-1=1.5"},
		"late":          {core.FindingFilter{DueMet: &no}, "CVE-2026-2=1.5"},
		"both":          {core.FindingFilter{DueMet: &no, Resolutions: []core.Resolution{core.ResolvedPackageGone}}, ""},
	} {
		var got []string
		for _, f := range pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Finding], error) {
			return r.Findings(ctx, tc.f, core.SortFindingClosed, core.Descending, p)
		}) {
			got = append(got, f.DetectionID+"="+f.ClosedVersion)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %v, want %s", name, got, tc.want)
		}
	}
	if f := get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, early.ID) }); f.ClosedVersion != "1.5" || f.InstalledVersion != "1.0" {
		t.Errorf("one finding: %q was %q", f.ClosedVersion, f.InstalledVersion)
	}
}

// TestUpdateSystems: the filter offers every system with an update that ends
// something, and no other.
func TestUpdateSystems(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "a")
	var fs []core.Finding
	for i, x := range []core.Fix{
		{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "22.04", Package: "openssh"},
		{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh"},
		{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "sudo"},
		{Kind: core.FixNone, Ecosystem: model.EcosystemRPM, Distro: "rhel", Release: "9", Package: "cups"},
		{Kind: core.FixUpdate, Ecosystem: model.EcosystemAPK, Distro: "alpine", Release: "3.20", Package: "openssl"},
	} {
		f := newFinding(m, fmt.Sprint("CVE-2024-", 1000+i), model.VerdictExposed, model.LevelHigh)
		f.Fix = x
		fs = append(fs, f)
	}
	last := &fs[len(fs)-1]
	last.State, last.Status, last.ClosedAt, last.Resolution = core.FindingResolved, core.FindingResolved, now, core.ResolvedFixedVersion
	save(t, s, fs...)
	got := get(t, s, func(r core.Reader) ([]core.Fix, error) { return r.UpdateSystems(ctx) })
	same(t, "systems", got, []core.Fix{{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12"}, {Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "22.04"}})
}

// TestPlansOfTheExceptions: no page of the exceptions reads every finding there
// is. With 550,000 of them one row took 0.3 seconds.
func TestPlansOfTheExceptions(t *testing.T) {
	s, _ := newStore(t)
	plan := get(t, s, func(r core.Reader) ([]string, error) {
		return all(ctx, r.(*tx), func(row scanner) (x string, err error) {
			var a, b, c int
			return x, row.Scan(&a, &b, &c, &x)
		}, "EXPLAIN QUERY PLAN SELECT "+exceptionColumns+" FROM "+exceptionFrom+" WHERE x.ended_at = 0")
	})
	if len(plan) < 5 {
		t.Fatalf("the plan: %q", plan)
	}
	for _, step := range plan {
		if strings.HasPrefix(step, "SCAN ") && step != "SCAN x USING INDEX exceptions_in_force" && !strings.HasPrefix(step, "SCAN (subquery") {
			t.Errorf("%s", step)
		}
	}
}

func TestExceptionLists(t *testing.T) {
	s, clock := newStore(t)
	a, b := addMachine(t, s, "alpha", "web"), addMachine(t, s, "bravo", "web")
	f1, f2, f3 := newFinding(a, "CVE-2026-1", model.VerdictExposed, model.LevelHigh), newFinding(b, "CVE-2026-1", model.VerdictExposed, model.LevelHigh), newFinding(a, "CVE-2026-2", model.VerdictExposed, model.LevelHigh)
	f3.KEV = true
	save(t, s, f1, f2, f3)
	day := func(n int) time.Time { return now.AddDate(0, 0, n) }
	insert := func(x core.Exception) core.Exception {
		x.ID, x.Kind, x.CreatedBy, x.CreatedAt = core.NewID(), core.ExceptionAcceptedRisk, anna, clock.now()
		update(t, s, func(tx core.Tx) error { _, err := tx.InsertException(ctx, x); return err })
		clock.t = clock.t.Add(time.Minute)
		return x
	}
	wide := insert(core.Exception{Scope: core.ScopeTag, Tag: "web", DetectionID: "CVE-2026-1", Reason: "own build 100% patched", ExpiresAt: day(30)})
	one := insert(core.Exception{Scope: core.ScopeFinding, FindingID: f3.ID, DetectionID: "CVE-2026-2", Reason: "replaced soon", ExpiresAt: day(10)})
	yes, no := true, false
	names := map[string]string{wide.ID: "wide", one.ID: "one"}
	check := func(what string, f core.ExceptionFilter, want string) {
		t.Helper()
		var got []string
		for _, x := range pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Exception], error) { return r.Exceptions(ctx, f, p) }) {
			got = append(got, names[x.ID])
		}
		if n := get(t, s, func(r core.Reader) (int, error) { return r.CountExceptions(ctx, f) }); n != len(got) || strings.Join(got, " ") != want {
			t.Errorf("%s: %v and %d, want %s", what, got, n, want)
		}
	}
	check("the next to end first", core.ExceptionFilter{InForce: &yes}, "one wide")
	check("the newest first", core.ExceptionFilter{}, "one wide")
	check("text of the reason", core.ExceptionFilter{Query: "100% P"}, "wide")
	check("text of the tag", core.ExceptionFilter{Query: "web"}, "wide")
	check("text of the machine", core.ExceptionFilter{Query: "ALPHA"}, "one")
	check("text of the title", core.ExceptionFilter{Query: "title of cve-2026-2"}, "one")
	check("scope", core.ExceptionFilter{Scope: core.ScopeTag}, "wide")
	check("ends soon", core.ExceptionFilter{EndsWithin: 14}, "one")
	check("covers nothing", core.ExceptionFilter{Covers: &no}, "")
	check("covers something", core.ExceptionFilter{Covers: &yes}, "one wide")
	check("contradiction", core.ExceptionFilter{InForce: &no, EndsWithin: 14}, "")

	x := get(t, s, func(r core.Reader) (core.Exception, error) { return r.Exception(ctx, one.ID) })
	if x.Title != "Title of CVE-2026-2" || !x.KEV || x.Findings != 1 || x.Returned != 0 {
		t.Errorf("one exception: %+v", x)
	}
	// One runs out, a person ends the other one. Their findings come back.
	clock.t = day(11)
	update(t, s, func(tx core.Tx) error { return tx.EndException(ctx, wide.ID, core.EndRevoked, anna, clock.now()) })
	check("the last ended first, also when nobody recorded it", core.ExceptionFilter{InForce: &no}, "wide one")
	check("ended lately", core.ExceptionFilter{EndedWithin: 60}, "wide one")
	update(t, s, func(tx core.Tx) error { _, err := tx.EndExpiredExceptions(ctx, clock.now(), anna); return err })
	for id, want := range map[string]int{wide.ID: 2, one.ID: 1} {
		if x := get(t, s, func(r core.Reader) (core.Exception, error) { return r.Exception(ctx, id) }); x.Returned != want || x.Findings != 0 {
			t.Errorf("%s: %d findings came back, want %d", names[id], x.Returned, want)
		}
	}
	clock.t = day(80)
	check("ended long ago", core.ExceptionFilter{EndedWithin: 60}, "")
}

// TestSystemOfAMachineOfVersion1: version 1 stored no result of the version data. Until its next
// scan such a machine counts under the name that it gave itself, and no page fails because of it.
func TestSystemOfAMachineOfVersion1(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	save(t, s, newFinding(m, "CVE-2024-6387", model.VerdictExposed, model.LevelHigh))
	if err := s.Update(ctx, func(w core.Tx) error {
		_, err := w.(*tx).exec(ctx, "UPDATE machines SET os = 'Debian 12', last_good_scan_at = 5, version_json = ''")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	same(t, "systems", get(t, s, func(r core.Reader) ([]core.SystemMachines, error) { return r.Systems(ctx) }), []core.SystemMachines{{System: "Debian 12", Machines: 1}})
	same(t, "open by system", get(t, s, func(r core.Reader) (map[string]int, error) { return r.OpenBySystem(ctx, "CVE-2024-6387") }), map[string]int{"Debian 12": 1})
}
