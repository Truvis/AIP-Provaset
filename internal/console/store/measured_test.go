package store

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"reflect"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestMachinesOfAScan: every filter says the same in SQL and in Go, and what nobody
// measured comes back as nothing and not as zero.
func TestMachinesOfAScan(t *testing.T) {
	s, _ := newStore(t)
	owners, tags := []string{"", "Data", "Web"}, []string{"prod", "edge"}
	var ms []core.Machine
	for i := range 40 {
		m := addMachine(t, s, fmt.Sprintf("m%%-%02d", i))
		m.Owner = owners[i%3]
		if i%4 < 2 {
			m.Tags = []string{tags[i%4]}
		}
		update(t, s, func(tx core.Tx) error { return tx.UpdateMachine(ctx, m, anna, now) })
		ms = append(ms, m)
	}
	scan := addScan(t, s, now, ms...)
	random := rand.New(rand.NewPCG(1, 2))
	counts := func() *core.ExposedCounts {
		if random.IntN(3) == 0 {
			return nil
		}
		return &core.ExposedCounts{Exposed: random.IntN(2), ByVersion: random.IntN(3)}
	}
	for i := range ms {
		x := core.ScanTarget{ScanID: scan.ID, Position: i, State: core.TargetStates()[random.IntN(7)], StartedAt: now, FinishedAt: now.Add(time.Duration(random.IntN(20)) * time.Second)}
		switch x.State {
		case core.TargetCompleted:
			if x.Used = counts(); random.IntN(2) == 0 {
				x.Unknown = []string{"sshd"}
			}
		case core.TargetFailed:
			x.Was = counts()
		case core.TargetRunning:
			x.FinishedAt = time.Time{}
		case core.TargetQueued:
			x.StartedAt, x.FinishedAt = time.Time{}, time.Time{}
		}
		update(t, s, func(tx core.Tx) error { return tx.UpdateScanTarget(ctx, x) })
	}
	gone := ms[7]
	update(t, s, func(tx core.Tx) error { return tx.RemoveMachine(ctx, gone.ID, anna, now) })
	list := func(f core.TargetFilter) []core.ScanTarget {
		t.Helper()
		out := pages(t, s, 7, func(r core.Reader, p core.Page) (core.List[core.ScanTarget], error) {
			return r.TargetsOf(ctx, scan.ID, f, p)
		})
		if n := get(t, s, func(r core.Reader) (int, error) { return r.CountTargets(ctx, scan.ID, f) }); n != len(out) {
			t.Errorf("%+v: %d machines, and %d are counted", f, len(out), n)
		}
		return out
	}
	all := list(core.TargetFilter{})
	if len(all) != len(ms) {
		t.Fatalf("%d machines", len(all))
	}
	plain := pages(t, s, 50, func(r core.Reader, p core.Page) (core.List[core.ScanTarget], error) {
		return r.ScanTargets(ctx, scan.ID, nil, p)
	})
	for i := range all {
		x := all[i]
		if x.Owner = ""; !reflect.DeepEqual(x, plain[i]) {
			t.Errorf("machine %d is another one with a filter", i)
		}
	}
	filters := []core.TargetFilter{{Part: true}, {Used: true}, {WasExposed: true}, {Owner: "data"}, {NoOwner: true}, {Tag: "PROD"}, {Query: "%-1"}, {Query: "_"}, {Slower: 9},
		{States: []core.TargetState{core.TargetCompleted, core.TargetFailed}, Owner: "Web", Slower: 3}, {States: []core.TargetState{core.TargetCompleted}, Part: true, Used: true, Tag: "edge"}}
	some := 0
	for _, f := range filters {
		want := []int{}
		for i, x := range all {
			if f.Matches(x, x.Owner, ms[i].Tags) {
				want = append(want, x.Position)
			}
		}
		got := []int{}
		for _, x := range list(f) {
			got = append(got, x.Position)
		}
		some += len(want)
		same(t, fmt.Sprintf("%+v", f), got, want)
		q := core.EncodeTargetFilter(f)
		if back, err := core.ParseTargetFilter(q); err != nil || !reflect.DeepEqual(back, f) {
			t.Errorf("%s becomes %+v, %v", q.Encode(), back, err)
		}
	}
	if some < 40 {
		t.Errorf("the filters select %d machines in all: this test shows nothing", some)
	}
	for _, bad := range []string{"slower=0", "slower=1e3", "state=eaten", "nothing=1"} {
		if _, err := core.ParseTargetFilter(queryOf(t, bad)); err == nil {
			t.Errorf("%s is a filter", bad)
		}
	}
}

// TestRunsOfADetection: the last scan of each machine beside the one before.
func TestRunsOfADetection(t *testing.T) {
	s, c := newStore(t)
	const id = "CVE-2024-6387"
	results := func(v model.Verdict) map[string]*model.Finding {
		return map[string]*model.Finding{id: answer(id, v, model.LevelHigh, "1.0")}
	}
	clear := func() map[string]*model.Finding { return results(model.VerdictNotAffected) }
	exposed, off := results(model.VerdictExposed), results(model.VerdictAffectedNotExposed)
	last := now.Add(day)
	names := map[string]string{}
	play := func(name string, first, second map[string]*model.Finding) core.Machine {
		m := addMachine(t, s, name)
		names[name] = m.ID
		e := newEngine(t, s, c, m, id)
		e.scan(now, first)
		if second != nil {
			e.scan(last, second)
		}
		return m
	}
	play("same", exposed, exposed)
	play("still clear", clear(), clear())
	play("new", clear(), exposed)
	play("gone", exposed, clear())
	play("another", exposed, off)
	other := addMachine(t, s, "never asked")
	newEngine(t, s, c, other).scan(last, map[string]*model.Finding{})
	// The last scan of this one failed, so it says nothing today.
	failed := play("failed", clear(), exposed)
	update(t, s, func(tx core.Tx) error {
		return tx.MarkScanned(ctx, failed.ID, core.ScanMark{At: last, Error: "no answer", Access: core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorTimeout}})
	})

	update(t, s, func(tx core.Tx) error {
		for i, name := range []string{"same", "new", "gone", "failed"} {
			good, err := tx.LastGoodScan(ctx, names[name])
			if err != nil {
				return err
			}
			if err := tx.SaveDetectionTimes(ctx, names[name], good.ScanID, map[string]time.Duration{id: time.Duration(i+1) * 100 * time.Microsecond, "CVE-1": 0}); err != nil {
				return err
			}
		}
		return nil
	})
	runs := get(t, s, func(r core.Reader) (core.DetectionRuns, error) { return r.RunsOf(ctx, id) })
	changed := map[string]core.AnswerChange{}
	for _, x := range runs.Changed {
		changed[x.Machine.Name] = x.Change
		if x.FindingID == "" || !x.At.Equal(last) {
			t.Errorf("%+v", x)
		}
	}
	same(t, "the changes", changed, map[string]core.AnswerChange{"new": core.AnswerNew, "gone": core.AnswerGone, "another": core.AnswerAnother})
	if runs.Machines != 5 || runs.New != 1 || runs.Gone != 1 || runs.Another != 1 || runs.Same() != 2 || runs.Failed != 0 {
		t.Errorf("%+v", runs)
	}
	if runs.Measured != 3 || runs.Median != 200 || runs.Longest != 300 || runs.Total != 600 || runs.Took[names["gone"]] != 300 {
		t.Errorf("the times: %+v", runs)
	}
	if one := get(t, s, func(r core.Reader) (core.DetectionRuns, error) { return r.RunsOf(ctx, "CVE-1") }); one.Machines != 0 || one.Took[names["same"]] != 1 {
		t.Errorf("a detection that took no time at all: %+v", one)
	}
	// Times of an older scan say nothing about the last one.
	newEngine(t, s, c, core.Machine{ID: names["same"], Name: "same", Target: "ssh://same"}, id).scan(last.Add(time.Hour), exposed)
	if runs := get(t, s, func(r core.Reader) (core.DetectionRuns, error) { return r.RunsOf(ctx, id) }); runs.Measured != 2 {
		t.Errorf("%d machines have a time", runs.Measured)
	}
	for _, strange := range []string{"", `a"b`, "$.x", "CVE-0"} {
		if runs := get(t, s, func(r core.Reader) (core.DetectionRuns, error) { return r.RunsOf(ctx, strange) }); runs.Machines+runs.Measured != 0 {
			t.Errorf("%q: %+v", strange, runs)
		}
	}
	if n := get(t, s, func(r core.Reader) (map[string]int, error) { return r.FailedDetections(ctx) }); len(n) != 0 {
		t.Errorf("%v", n)
	}
	all, used := core.ExposedCounts{}, core.ExposedCounts{}
	view(t, s, func(r core.Reader) (err error) { all, used, err = r.ExposedOn(ctx, names["same"]); return err })
	if all.Exposed != 1 || all.ByVersion != 0 || used != (core.ExposedCounts{}) {
		t.Errorf("%+v %+v", all, used)
	}
}

func queryOf(t *testing.T, text string) url.Values {
	t.Helper()
	q, err := url.ParseQuery(text)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// TestPackagesWithoutData: what is installed and cannot be compared, over all machines,
// and what the list is not about.
func TestPackagesWithoutData(t *testing.T) {
	s, _ := newStore(t)
	check := func(name string, v *core.VersionCheck) core.Machine {
		m := addMachine(t, s, name)
		mark := core.ScanMark{At: now, OS: "Debian 12", Access: core.AccessState{Level: core.AccessFull}, Versions: *v}
		update(t, s, func(tx core.Tx) error { return tx.MarkScanned(ctx, m.ID, mark) })
		return m
	}
	gaps := func(list ...string) *core.VersionCheck {
		v := &core.VersionCheck{State: core.VersionPartial, Files: []string{}, Reasons: []string{}, NotCheckedN: len(list)}
		for _, name := range list {
			v.NotChecked = append(v.NotChecked, model.NotChecked{Package: name, Reason: "Not built by Debian"})
		}
		return v
	}
	a, b := check("a", gaps("ledger", "runner")), check("b", gaps("ledger", "ledger"))
	cut := gaps("ledger")
	cut.NotCheckedN = core.MaxNotChecked + 5
	check("c", cut)
	check("full", &core.VersionCheck{State: core.VersionFull, Files: []string{}, Reasons: []string{}, NotChecked: []model.NotChecked{}})
	check("none", &core.VersionCheck{State: core.VersionNone, Files: []string{}, Reasons: []string{}, NotChecked: []model.NotChecked{}})
	addMachine(t, s, "never scanned")
	off := check("off", gaps("ledger", "only here"))
	update(t, s, func(tx core.Tx) error {
		off.Enabled = false
		return tx.UpdateMachine(ctx, off, anna, now)
	})
	got := get(t, s, func(r core.Reader) (core.PackageGaps, error) { return r.PackagesWithoutData(ctx) })
	if got.Machines != 3 || got.NotAsked != 2 || got.Cut != 1 || len(got.Packages) != 2 {
		t.Fatalf("%+v", got)
	}
	if x := got.Packages[0]; x.Package != "ledger" || x.Machines != 3 || x.Reason != "Not built by Debian" || len(x.First) != 3 || x.First[0] != a.Ref() || x.First[1] != b.Ref() {
		t.Errorf("%+v", x)
	}
	if x := got.Packages[1]; x.Package != "runner" || x.Machines != 1 {
		t.Errorf("%+v", x)
	}
}

// TestEveryTableHasAKind: a new table is counted where people look for it.
func TestEveryTableHasAKind(t *testing.T) {
	s, _ := newStore(t)
	rest := []string{"api_tokens", "attack_changes", "attack_states", "content_versions", "deliveries", "destinations", "detection_sets", "detection_versions", "findings_bulk", "intel_links", "pins", "reviews", "saved_filters", "sessions", "settings",
		"schema_migrations", "target_policies", "team_members", "team_owners", "team_tags", "teams", "user_settings", "users", "walls"}
	known := map[string]int{}
	for _, name := range rest {
		known[name]++
	}
	for _, list := range kindsOfData {
		for _, name := range list {
			known[name]++
		}
	}
	rows, err := s.read.Query("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if known[name] != 1 {
			t.Errorf("the table %s is in %d kinds of data", name, known[name])
		}
		delete(known, name)
	}
	for name := range known {
		t.Errorf("there is no table %s", name)
	}
	sizes := get(t, s, func(r core.Reader) (map[core.DataKind]int64, error) { return r.DataBytes(ctx) })
	sum := int64(0)
	for _, k := range core.DataKinds() {
		if sizes[k] <= 0 {
			t.Errorf("%s has %d bytes", k, sizes[k])
		}
		sum += sizes[k]
	}
	var pages, size int64
	if err := s.read.QueryRow("SELECT (SELECT page_count FROM pragma_page_count), (SELECT page_size FROM pragma_page_size)").Scan(&pages, &size); err != nil {
		t.Fatal(err)
	}
	if len(sizes) != len(core.DataKinds()) || sum > pages*size || sum < pages*size/2 {
		t.Errorf("%d kinds have %d of %d bytes", len(sizes), sum, pages*size)
	}
	if err := core.MeasureData(ctx, s, now); err != nil {
		t.Fatal(err)
	}
	about, err := core.NewDashboardService(s, nil, nil, nil).About(ctx, core.Principal{Kind: core.KindUser, ID: "u", UserID: "u", Name: "u", Roles: core.Roles{core.RoleOperator}})
	if err != nil || about.Data == nil || !about.Data.At.Equal(now) || about.Data.Bytes[core.DataFindings] <= 0 {
		t.Errorf("%+v %v", about.Data, err)
	}
}
