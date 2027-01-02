package store

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

func TestAttackStates(t *testing.T) {
	s, _ := newStore(t)
	web, db := addMachine(t, s, "web-01"), addMachine(t, s, "db-01")
	a, b, c := newFinding(web, "CVE-2024-0001", model.VerdictExposed, model.LevelHigh), newFinding(db, "CVE-2024-0001", model.VerdictExposed, model.LevelHigh), newFinding(web, "CVE-2024-0002", model.VerdictAffectedNotExposed, model.LevelLow)
	b.Origin = core.OriginFeed
	c.KEV = true
	save(t, s, a, b, c)
	used := core.AttackState{Answer: core.AttackUsed, Listed: true, Assessed: true, TracesFirst: true, Since: "2024-02-03"}
	code := core.AttackState{Answer: core.AttackCodePublic, Reported: true, Ransomware: true}
	update(t, s, func(tx core.Tx) error {
		return tx.SaveAttackStates(ctx, map[string]core.AttackState{"CVE-2024-0001": code, "CVE-2024-0002": used, "CVE-1999-0001": used}) // the last one has no finding here
	})
	known := map[string]core.AttackKnown{}
	for _, k := range get(t, s, func(r core.Reader) ([]core.AttackKnown, error) { return r.AttackStates(ctx) }) {
		known[k.DetectionID] = k
	}
	same(t, "the states", known, map[string]core.AttackKnown{
		"CVE-2024-0001": {DetectionID: "CVE-2024-0001", State: code, Stored: true, Open: 2}, "CVE-2024-0002": {DetectionID: "CVE-2024-0002", State: used, Stored: true, Open: 1},
	})
	same(t, "the numbers", get(t, s, func(r core.Reader) ([]core.AttackCounts, error) { return r.AttackNumbers(ctx) }), []core.AttackCounts{
		{Answer: core.AttackUsed, Findings: 1, Flaws: 1, Assessed: 1}, {Answer: core.AttackCodePublic, Findings: 2, Flaws: 1, Ransomware: 1}, {Answer: core.AttackNotKnown}, {Answer: core.AttackNoReport},
	})

	change := core.AttackChange{At: now, DetectionID: "CVE-2024-0001", Kind: core.AttackAnswerChanged, Before: core.AttackState{Answer: core.AttackNoReport}, After: code, ContentVersion: 7}
	later := core.AttackChange{At: now.Add(time.Hour), DetectionID: "CVE-2024-0002", Kind: core.AttackRansomware, Before: used, After: used, ContentVersion: 8}
	update(t, s, func(tx core.Tx) error { return tx.AddAttackChanges(ctx, []core.AttackChange{change, later}) })
	list := get(t, s, func(r core.Reader) (core.List[core.AttackChange], error) {
		return r.AttackChanges(ctx, "", core.Page{})
	})
	if len(list.Items) != 2 || list.Items[0].DetectionID != "CVE-2024-0002" || list.Items[1].Machines != 2 || list.Items[1].Exposed != 2 || list.Items[1].Title != "Title of CVE-2024-0001" || list.Items[1].After != code || list.Items[0].Exposed != 0 {
		t.Errorf("%+v", list.Items)
	}
	one := get(t, s, func(r core.Reader) (core.List[core.AttackChange], error) {
		return r.AttackChanges(ctx, "CVE-2024-0001", core.Page{})
	})
	if len(one.Items) != 1 || !one.Items[0].At.Equal(now) {
		t.Errorf("%+v", one.Items)
	}
	if _, err := s.write.ExecContext(ctx, "UPDATE attack_changes SET machines = 0"); err == nil {
		t.Error("what became known can be changed later")
	}

	// New content says that attackers use a flaw: the finding follows, with its
	// numbers, its history and its spans.
	open := get(t, s, func(r core.Reader) ([]core.Finding, error) {
		return r.OpenOfDetections(ctx, []string{"CVE-2024-0001"})
	})
	if len(open) != 2 {
		t.Fatalf("%d findings", len(open))
	}
	var changes []core.FindingChange
	for _, f := range open {
		ch, ok := core.UsedChanged(f, true, web, nil, 9, now.Add(time.Hour))
		if !ok {
			t.Fatal("nothing changed")
		}
		if _, again := core.UsedChanged(ch.Finding, true, web, nil, 9, now.Add(time.Hour)); again {
			t.Error("it changes twice")
		}
		changes = append(changes, ch)
	}
	update(t, s, func(tx core.Tx) error { return tx.SaveFindings(ctx, changes, core.System("content").Actor()) })
	f := get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, a.ID) })
	if !f.KEV || f.Verdict != a.Verdict || !f.LastSeenAt.Equal(a.LastSeenAt) || f.Attacks.Answer != core.AttackUsed {
		t.Errorf("%+v", f)
	}
	events := get(t, s, func(r core.Reader) (core.List[core.FindingEvent], error) {
		return r.FindingEvents(ctx, a.ID, core.Page{})
	}).Items
	if e := events[0]; e.Kind != core.EventChanged || e.Cause != core.CauseContent || e.ContentVersion != 9 || e.Reason != core.ReasonAttacks || e.ScanID != "" || !e.After.KEV {
		t.Errorf("%+v", e)
	}
}

// TestCVEMachines: what the answers about one flaw rest on.
func TestCVEMachines(t *testing.T) {
	s, _ := newStore(t)
	web, db, off, shop := addMachine(t, s, "web-01"), addMachine(t, s, "db-01"), addMachine(t, s, "off-01"), addMachine(t, s, "new-01")
	off.Enabled = false
	scan := addScan(t, s, now, web, db)
	inventory := &core.Inventory{Packages: []core.InstalledPackage{{Name: "libssl3", Version: "3.0.1-1", Source: "openssl"}, {Name: "openssl", Version: "3.0.1-1"}, {Name: "zlib1g", Version: "1.3", Source: "zlib"}}}
	f := newFinding(web, "CVE-2024-0001", model.VerdictExposed, model.LevelHigh)
	closed := newFinding(db, "CVE-2024-0001", model.VerdictExposed, model.LevelHigh)
	closed.State, closed.ClosedAt, closed.Resolution = core.FindingResolved, now, core.ResolvedFixedVersion
	save(t, s, f, closed)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.UpdateMachine(ctx, off, anna, now), tx.SaveInventory(ctx, web.ID, inventory), tx.SaveInventory(ctx, db.ID, inventory),
			tx.MarkScanned(ctx, web.ID, core.ScanMark{At: now, ScanID: scan.ID, OS: "Debian 12", Access: core.AccessState{Level: core.AccessFull}, Versions: core.VersionCheck{State: core.VersionPartial, Platform: "debian 12", NotChecked: []model.NotChecked{{Package: "openssl", Reason: "from elsewhere"}}}}))
	})
	rows := func(names ...string) map[string]core.CVEMachineRow {
		out := map[string]core.CVEMachineRow{}
		for _, r := range get(t, s, func(r core.Reader) ([]core.CVEMachineRow, error) {
			return r.CVEMachines(ctx, []string{"CVE-2024-0001"}, names)
		}) {
			out[r.Machine.Name] = r
		}
		return out
	}
	got := rows("openssl")
	if len(got) != 4 || !got["off-01"].Paused || got["web-01"].Paused {
		t.Fatalf("a machine that is paused is there and has a mark: %v", got)
	}
	if r := got["web-01"]; r.Platform != "debian 12" || r.Finding == nil || r.Finding.ID != f.ID || len(r.Installed) != 2 || r.Installed[0].Source != "openssl" || len(r.NotCompared) != 1 || r.NotCompared[0].Reason != "from elsewhere" || r.Trouble != core.TroubleNone {
		t.Errorf("%+v", r)
	}
	if r := got["db-01"]; r.Finding == nil || r.Finding.State != core.FindingResolved {
		t.Errorf("%+v", r)
	}
	if r := got["new-01"]; r.Finding != nil || !r.LastGoodScanAt.IsZero() || r.Trouble == core.TroubleNone {
		t.Errorf("%s was never read: %+v", shop.Name, r)
	}
	if r := rows("libssl3")["web-01"]; len(r.Installed) != 1 || r.Installed[0].Name != "libssl3" { // a statement about a binary package
		t.Errorf("%+v", r.Installed)
	}

	// The table follows the list of the last scan, and one of version 1 that is
	// not in it yet answers from the list itself.
	inventory.Packages = []core.InstalledPackage{{Name: "libssl3", Version: "3.0.2-1", Source: "openssl"}}
	update(t, s, func(tx core.Tx) error { return tx.SaveInventory(ctx, web.ID, inventory) })
	if r := rows("openssl")["web-01"]; len(r.Installed) != 1 || r.Installed[0].Version != "3.0.2-1" {
		t.Errorf("%+v", r.Installed)
	}
	if _, err := s.write.ExecContext(ctx, "UPDATE machine_inventory SET listed = 0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.write.ExecContext(ctx, "DELETE FROM installed"); err != nil {
		t.Fatal(err)
	}
	if r := rows("openssl"); len(r["web-01"].Installed) != 1 || len(r["db-01"].Installed) != 2 {
		t.Errorf("%+v %+v", r["web-01"].Installed, r["db-01"].Installed)
	}
	update(t, s, func(tx core.Tx) error { return tx.SaveInventory(ctx, web.ID, inventory) }) // the same list as before
	var listed int
	if err := s.write.QueryRowContext(ctx, "SELECT count(*) FROM installed").Scan(&listed); err != nil || listed != 1 {
		t.Errorf("%d packages are listed: %v", listed, err)
	}
	update(t, s, func(tx core.Tx) error { return tx.SaveInventory(ctx, web.ID, nil) })
	if r := rows("openssl")["web-01"]; len(r.Installed) != 0 {
		t.Errorf("the packages could not be read, and the old ones are still there: %+v", r.Installed)
	}
}

func TestReportsNaming(t *testing.T) {
	s, _ := newStore(t)
	add := func(ready bool, at time.Time, flaws ...string) core.Report {
		r := core.Report{ID: core.NewID(), Definition: core.ReportDefinition{Type: core.ReportTechnical, Title: "All of it"}, RequestedBy: anna, Trigger: core.TriggerManual, State: core.ReportQueued, CreatedAt: at, ExpiresAt: now.AddDate(1, 0, 0)}
		update(t, s, func(tx core.Tx) error {
			if err := tx.InsertReport(ctx, r); err != nil {
				return err
			}
			if _, _, err := tx.ClaimReport(ctx); err != nil {
				return err
			}
			if !ready {
				return tx.FailReport(ctx, r.ID, "no", at)
			}
			return tx.FinishReport(ctx, r.ID, core.ReportData{Document: []byte("{}"), From: at, To: at, AsOf: at, Flaws: flaws}, at)
		})
		return r
	}
	old, young := add(true, now.Add(-time.Hour), "CVE-1", "CVE-2", "CVE-1"), add(true, now, "CVE-1")
	add(false, now, "CVE-1")
	view(t, s, func(r core.Reader) error {
		list, n, err := r.ReportsNaming(ctx, []string{"CVE-1"}, 1)
		if n != 2 || len(list) != 1 || list[0].ID != young.ID {
			t.Errorf("%d %+v", n, list)
		}
		if list, n, _ := r.ReportsNaming(ctx, []string{"CVE-2"}, 3); n != 1 || list[0].ID != old.ID {
			t.Errorf("%d %+v", n, list)
		}
		if _, n, _ := r.ReportsNaming(ctx, []string{"CVE-3"}, 3); n != 0 {
			t.Errorf("%d reports name a flaw that none has", n)
		}
		return err
	})
}

// The words of the groups come from the numbers of the table.
func TestAttackGroupsHaveWords(t *testing.T) {
	s, _ := newStore(t)
	web := addMachine(t, s, "web-01")
	var all []core.Finding
	states := map[string]core.AttackState{}
	for i, a := range model.Attacks() {
		f := newFinding(web, "CVE-2024-000"+string(rune('1'+i)), model.VerdictExposed, model.LevelHigh)
		f.KEV = a == core.AttackUsed
		all, states[f.DetectionID] = append(all, f), core.AttackState{Answer: a}
	}
	save(t, s, all...)
	update(t, s, func(tx core.Tx) error { return tx.SaveAttackStates(ctx, states) })
	for _, then := range []core.GroupBy{core.ByNothing, core.ByMachine, core.ByDetection, core.ByFix} {
		var keys []string
		for _, c := range get(t, s, func(r core.Reader) ([]core.GroupCell, error) {
			return r.GroupCells(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, core.ByAttacks, then)
		}) {
			if c.N > 0 {
				keys = append(keys, c.Key)
			}
		}
		slices.Sort(keys)
		if want := "exploit_public exploited none_stated not_looked"; strings.Join(keys, " ") != want {
			t.Errorf("then %s: %v", cmp.Or(string(then), "nothing"), keys)
		}
	}
}
