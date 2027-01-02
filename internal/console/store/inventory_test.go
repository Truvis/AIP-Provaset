package store

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestTroubleInTheStore holds the SQL of the filters by trouble against
// core.TroubleOf, for every mixture of what it looks at.
func TestTroubleInTheStore(t *testing.T) {
	s, _ := newStore(t)
	credential := core.NewID()
	update(t, s, func(tx core.Tx) error {
		return tx.InsertCredential(ctx, core.Credential{ID: credential, Name: "fleet", Kind: core.CredentialSSHKey, PublicKey: "ssh-ed25519 AAAA", Fingerprint: "SHA256:x", CreatedBy: anna, CreatedAt: now}, core.CredentialSecret{PrivateKey: core.Sealed("x")})
	})
	n := 0
	update(t, s, func(w core.Tx) error {
		for _, kind := range []core.AccessKind{core.AccessSSH, core.AccessWeb} {
			for _, key := range []any{nil, credential} {
				for _, host := range []core.HostKeyStatus{core.HostKeyNone, core.HostKeyWaiting, core.HostKeyApproved, core.HostKeyChanged, core.HostKeyRefused} {
					for _, checked := range []int64{0, 5} {
						for _, good := range []int64{0, now.Add(-(core.FreshDays*24*time.Hour + time.Second)).UnixMilli(), now.Add(-core.FreshDays * 24 * time.Hour).UnixMilli(), now.Add(core.ClockSlack).UnixMilli(), now.Add(core.ClockSlack + time.Second).UnixMilli()} {
							for _, level := range []core.AccessLevel{core.AccessUnknown, core.AccessNone, core.AccessReduced} {
								for i, kindOf := range append([]core.ErrorKind{""}, core.ErrorKinds()...) {
									text := []string{"", "connect: connection refused"}[n/8%2] // with "": an access check has worked since the scan that failed
									if i > 0 {
										text = []string{"connect: connection refused", "i/o timeout", ""}[n/8%3] // "": an access check has failed, and no scan
									}
									n++
									m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("m%04d", n), Kind: kind, Target: fmt.Sprintf("ssh://provaset@m%d:22", n), Tags: []string{}, Enabled: true, HostKey: host, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: anna, CreatedAt: now}
									if err := w.InsertMachine(ctx, m); err != nil {
										return err
									}
									if _, err := w.(*tx).exec(ctx, "UPDATE machines SET credential_id = ?, host_key = ?, access_checked_at = ?, last_good_scan_at = ?, error_kind = ?, last_error = ?, access_level = ? WHERE id = ?", key, string(host), checked, good, string(kindOf), text, string(level), m.ID); err != nil {
										return err
									}
								}
							}
						}
					}
				}
			}
		}
		return nil
	})
	machines := func(f core.MachineFilter) []core.Machine {
		return pages(t, s, 200, func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
			return r.Machines(ctx, f, core.SortMachineName, core.Ascending, p)
		})
	}
	all := machines(core.MachineFilter{})
	if len(all) != n || n < 300 {
		t.Fatalf("%d machines of %d", len(all), n)
	}
	want := map[core.Trouble][]string{}
	for _, m := range all {
		x := core.TroubleOf(m)
		want[x] = append(want[x], m.Name)
	}
	names := func(list []core.Machine) (out []string) {
		for _, m := range list {
			out = append(out, m.Name)
		}
		return out
	}
	for _, x := range core.Troubles() {
		if got := names(machines(core.MachineFilter{Trouble: x})); !slices.Equal(got, want[x]) {
			t.Errorf("%s: the store finds %d machines, core %d", x, len(got), len(want[x]))
		}
		if len(want[x]) == 0 {
			t.Errorf("no machine has the trouble %s, so the test says nothing about it", x)
		}
	}
	yes, no := true, false
	if got := names(machines(core.MachineFilter{Checked: &yes})); !slices.Equal(got, want[core.TroubleNone]) {
		t.Errorf("checked: %d machines, want %d", len(got), len(want[core.TroubleNone]))
	}
	if got := len(machines(core.MachineFilter{Checked: &no})); got != n-len(want[core.TroubleNone]) {
		t.Errorf("not checked: %d machines", got)
	}
}

// TestMachineFilters reads the filters and orders that the page of machines
// offers.
func TestMachineFilters(t *testing.T) {
	s, _ := newStore(t)
	web, db, old := addMachine(t, s, "web-01", "web"), addMachine(t, s, "db-01"), addMachine(t, s, "old-01")
	version := addMachine(t, s, "version-01")
	db.Owner, db.Notes, web.Owner = "Data", "Restart 100% at night", ""
	update(t, s, func(w core.Tx) error {
		if err := w.UpdateMachine(ctx, db, anna, now); err != nil {
			return err
		}
		_, err := w.(*tx).exec(ctx, "UPDATE machines SET os = 'Debian 12', last_good_scan_at = 5, access_level = 'full' WHERE name IN ('web-01', 'db-01', 'version-01')")
		if err == nil {
			_, err = w.(*tx).exec(ctx, "UPDATE machines SET created_at = ? WHERE name = 'old-01'", ms(now.AddDate(0, 0, -40)))
		}
		return err
	})
	byVersion := newFinding(version, "CVE-2026-0003", model.VerdictExposed, model.LevelHigh)
	byVersion.Origin = core.OriginFeed
	accepted := newFinding(db, "CVE-2026-0004", model.VerdictExposed, model.LevelHigh)
	save(t, s, newFinding(web, "CVE-2026-0001", model.VerdictExposed, model.LevelHigh), newFinding(db, "CVE-2026-0002", model.VerdictPotential, model.LevelLow), byVersion, accepted)
	accept(t, s, now.Add(24*time.Hour), accepted)
	for _, tc := range []struct {
		what string
		f    core.MachineFilter
		want string
	}{
		{"exposed", core.MachineFilter{Findings: core.FindingsExposed}, "web-01"},
		{"by version", core.MachineFilter{Findings: core.FindingsByVersion}, "version-01"},
		{"other findings, one under an exception", core.MachineFilter{Findings: core.FindingsOther}, "db-01"},
		{"nothing open, and never scanned is not nothing", core.MachineFilter{Findings: core.FindingsNone}, ""},
		{"no owner", core.MachineFilter{NoOwner: true}, "old-01 version-01 web-01"},
		{"no tag", core.MachineFilter{NoTag: true}, "db-01 old-01 version-01"},
		{"no system", core.MachineFilter{NoOS: true}, "old-01"},
		{"a system", core.MachineFilter{OS: "Debian 12"}, "db-01 version-01 web-01"},
		{"added lately", core.MachineFilter{AddedWithin: 30}, "db-01 version-01 web-01"},
		{"the note", core.MachineFilter{Query: "100% at"}, "db-01"},
		{"a wildcard is a letter", core.MachineFilter{Query: "1_0"}, ""},
	} {
		list := pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
			return r.Machines(ctx, tc.f, core.SortMachineName, core.Ascending, p)
		})
		got := ""
		for _, m := range list {
			got += " " + m.Name
		}
		if got = trim(got); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.what, got, tc.want)
		}
	}
	order := func(by core.MachineSort, order core.Order) string {
		got := ""
		for _, m := range pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
			return r.Machines(ctx, core.MachineFilter{}, by, order, p)
		}) {
			got += " " + m.Name
		}
		return trim(got)
	}
	if got := order(core.SortMachineFindings, core.Descending); got != "web-01 version-01 db-01 old-01" {
		t.Errorf("by findings: %s", got)
	}
	if got := order(core.SortMachineAccess, core.Ascending); got != "old-01 db-01 version-01 web-01" {
		t.Errorf("by access: %s", got)
	}
	_ = old
}

func trim(s string) string {
	if s != "" {
		return s[1:]
	}
	return s
}

// TestScanFilters selects scans by several states, by day and by a machine.
func TestScanFilters(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "web-01"), addMachine(t, s, "db-01")
	first, second := addScan(t, s, now.AddDate(0, 0, -3), a, b), addScan(t, s, now, b)
	first.State = core.ScanFailed
	update(t, s, func(tx core.Tx) error { return tx.UpdateScan(ctx, first) })
	// Scans that have ended, with and without a gap.
	var ended []string
	for i, x := range []struct {
		state   core.ScanState
		skipped int
	}{{core.ScanCompleted, 0}, {core.ScanCompleted, 1}, {core.ScanCompletedWithErrors, 0}, {core.ScanCancelled, 0}, {core.ScanInterrupted, 0}} {
		scan := addScan(t, s, now.AddDate(0, 0, -20-i), a)
		scan.State, scan.MachinesSkipped = x.state, x.skipped
		update(t, s, func(tx core.Tx) error { return tx.UpdateScan(ctx, scan) })
		ended = append(ended, scan.ID)
	}
	for _, tc := range []struct {
		f    core.ScanFilter
		want []string
	}{
		{core.ScanFilter{States: []core.ScanState{core.ScanFailed, core.ScanInterrupted}}, []string{first.ID, ended[4]}},
		{core.ScanFilter{States: []core.ScanState{core.ScanFailed, core.ScanQueued}}, []string{second.ID, first.ID}},
		{core.ScanFilter{Since: now.AddDate(0, 0, -1)}, []string{second.ID}},
		{core.ScanFilter{Query: "web", Since: now.AddDate(0, 0, -9)}, []string{first.ID}},
		// What ended without having read every machine, whatever it is called.
		{core.ScanFilter{NotAll: true}, append([]string{first.ID}, ended[1:]...)},
		{core.ScanFilter{NotAll: true, States: []core.ScanState{core.ScanQueued}}, append([]string{second.ID, first.ID}, ended[1:]...)},
		{core.ScanFilter{NotAll: true, MachineID: b.ID}, []string{first.ID}},
		{core.ScanFilter{Query: "%"}, nil},
	} {
		var got []string
		for _, x := range pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Scan], error) { return r.Scans(ctx, tc.f, p) }) {
			got = append(got, x.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

// TestScanOfADeletedMachine: its name stays in its scans, and nothing leads to a page that is
// not there any more.
func TestScanOfADeletedMachine(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "web-01"), addMachine(t, s, "db-01")
	scan := addScan(t, s, now, a, b)
	targets := func() []core.ScanTarget {
		return get(t, s, func(r core.Reader) (core.List[core.ScanTarget], error) {
			return r.ScanTargets(ctx, scan.ID, nil, core.Page{})
		}).Items
	}
	if x := targets(); x[0].Machine != a.Ref() || x[1].Machine != b.Ref() {
		t.Fatalf("%+v", x)
	}
	update(t, s, func(tx core.Tx) error { return tx.RemoveMachine(ctx, a.ID, anna, now) })
	if x := targets(); x[0].Machine != (core.MachineRef{Name: "web-01"}) || x[1].Machine != b.Ref() {
		t.Errorf("after the end of web-01: %+v and %+v", x[0].Machine, x[1].Machine)
	}
}

// TestScheduleChanges keeps who changed a schedule, that it takes all
// machines, and why a run was left out.
func TestScheduleChanges(t *testing.T) {
	s, _ := newStore(t)
	x := core.Schedule{ID: core.NewID(), Name: "Nightly", All: true, Machines: []core.MachineRef{}, Tags: []string{}, Cadence: core.Cadence{Kind: core.CadenceDaily, Hour: 2, Zone: "UTC"}, Enabled: true, NextRunAt: now, CreatedBy: anna, CreatedAt: now}
	update(t, s, func(tx core.Tx) error { return tx.InsertSchedule(ctx, x) })
	read := func() core.Schedule {
		return get(t, s, func(r core.Reader) (core.Schedule, error) { return r.Schedule(ctx, x.ID) })
	}
	if got := read(); !got.All || !got.ChangedAt.IsZero() || got.ChangedBy.Name != "" {
		t.Errorf("a new schedule: %+v", got)
	}
	x.ChangedBy, x.ChangedAt, x.Enabled = anna, now.Add(time.Hour), false
	update(t, s, func(tx core.Tx) error { return tx.UpdateSchedule(ctx, x) })
	if got := read(); got.ChangedBy != anna || !got.ChangedAt.Equal(x.ChangedAt) || !got.All {
		t.Errorf("after the change: %+v", got)
	}
	update(t, s, func(tx core.Tx) error {
		return tx.SkipScheduleRun(ctx, x.ID, now, now.Add(24*time.Hour), "The run before was still going on.")
	})
	if got := read(); !got.SkippedAt.Equal(now) || got.SkipReason == "" || !got.NextRunAt.Equal(now.Add(24*time.Hour)) {
		t.Errorf("after a run that was left out: %+v", got)
	}
	update(t, s, func(tx core.Tx) error { return tx.SetScheduleRun(ctx, x.ID, now, now, "") })
	if got := read(); !got.SkippedAt.IsZero() || got.SkipReason != "" {
		t.Errorf("a run that started leaves the old reason: %+v", got)
	}
}

// TestMachineMarks: findings by version are only counted, those under an
// exception are left out, and a machine without a current answer never has the
// mark of a clean one.
func TestMachineMarks(t *testing.T) {
	s, clock := newStore(t)
	a, b, off := addMachine(t, s, "a"), addMachine(t, s, "b"), addMachine(t, s, "off")
	exposed, version, more, risk := newFinding(a, "CVE-1", model.VerdictExposed, model.LevelLow), newFinding(a, "CVE-2", model.VerdictExposed, model.LevelHigh), newFinding(a, "CVE-3", model.VerdictExposed, model.LevelHigh), newFinding(a, "CVE-4", model.VerdictExposed, model.LevelHigh)
	version.Origin, more.Origin = core.OriginFeed, core.OriginFeed
	risk.Fix.Package = "sudo"
	update(t, s, func(tx core.Tx) error {
		a.Tags = []string{"web", "blue"}
		if err := tx.UpdateMachine(ctx, a, anna, now); err != nil {
			return err
		}
		off.Enabled = false
		if err := tx.UpdateMachine(ctx, off, anna, now); err != nil {
			return err
		}
		return tx.MarkScanned(ctx, a.ID, core.ScanMark{At: now, OS: "Debian 12", Access: core.AccessState{Level: core.AccessFull}})
	})
	// One with no update for a source package: the package of the finding names it.
	bare := newFinding(a, "CVE-5", model.VerdictVersionUnknown, model.LevelLow)
	bare.Fix, bare.Package = core.Fix{Kind: core.FixUnknown}, "cups"
	// What is not known about a package goes before what is known not to be
	// exposed.
	kept, banner := newFinding(a, "CVE-6", model.VerdictAffectedNotExposed, model.LevelHigh), newFinding(a, "CVE-7", model.VerdictPotential, model.LevelHigh)
	kept.Fix, kept.Package, banner.Fix, banner.Package = bare.Fix, "cups", bare.Fix, "cups"
	safe, open := newFinding(a, "CVE-8", model.VerdictAffectedNotExposed, model.LevelHigh), newFinding(a, "CVE-9", model.VerdictVersionUnknown, model.LevelLow)
	safe.Fix.Package, open.Fix.Package = "nginx", "nginx"
	save(t, s, exposed, version, more, risk, bare, kept, banner, safe, open)
	update(t, s, func(tx core.Tx) error {
		_, err := tx.InsertException(ctx, core.Exception{ID: core.NewID(), Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, DetectionID: "CVE-4", FindingID: risk.ID, Reason: "r", CreatedBy: anna, CreatedAt: now, ExpiresAt: now.Add(time.Hour), DetectionSHA256: risk.DetectionSHA256, Exposed: true, MaxPriority: model.LevelHigh})
		return err
	})
	marks := func() []core.MachineMark {
		return get(t, s, func(r core.Reader) ([]core.MachineMark, error) { return r.MachineMarks(ctx) })
	}
	want := []core.MachineMark{{Machine: a.Ref(), Tags: []string{"blue", "web"}, Checked: true, LastGoodScanAt: now, ByVersion: 2, Packages: []core.PackageMark{{Package: "openssh", Verdict: model.VerdictExposed}, {Package: "cups", Verdict: model.VerdictPotential}, {Package: "nginx", Verdict: model.VerdictVersionUnknown}}},
		{Machine: b.Ref(), Tags: []string{}}}
	same(t, "marks", marks(), want)
	if got := marks(); got[0].Kind() != core.MachineExposed || got[1].Kind() != core.MachineNotChecked {
		t.Errorf("%s %s", got[0].Kind(), got[1].Kind())
	}
	// A finding under an exception is not open for a reader, on no page.
	numbers := func(when string, risks int) {
		t.Helper()
		open := get(t, s, func(r core.Reader) (map[string]int, error) { return r.OpenDetections(ctx) })
		by := get(t, s, func(r core.Reader) (map[string]int, error) { return r.OpenBySystem(ctx, "CVE-4") })
		hits := get(t, s, func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "CVE-4") })
		of := get(t, s, func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "openssh-server") })
		if open["CVE-4"] != risks || open["CVE-1"] != 1 || by["Debian 12"] != risks || hits.Detections[0].Open != risks || of.Packages[0].Open != 5+risks {
			t.Errorf("%s: open %v, by system %v, search %+v %+v", when, open, by, hits.Detections, of.Packages)
		}
	}
	numbers("under an exception", 0)
	clock.t = now.Add(2 * time.Hour) // the exception has run out
	numbers("after the exception", 1)
	want[0].Packages = slices.Insert(want[0].Packages, 1, core.PackageMark{Package: "sudo", Verdict: model.VerdictExposed})
	same(t, "marks after the exception", marks(), want)
}
