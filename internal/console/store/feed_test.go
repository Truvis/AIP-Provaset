package store

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// A result of version data is kept in two parts. What comes out has to be what
// went in, to the last field.
func TestResultsOfVersionData(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "a"), addMachine(t, s, "b")
	whole := func(p, j int, edit func(f *model.Finding)) *model.Finding {
		f := feedFinding(feedHost{level: 3}, p, j)
		if edit != nil {
			edit(f)
		}
		f.Normalize()
		return f
	}
	exploited := func(f *model.Finding) {
		f.KEV, f.Exploited = true, &model.Exploited{Added: "2099-01-02", Due: "2099-01-23", Ransomware: true}
		f.ThreatReports = []model.ThreatReport{{Publisher: "TRUV.IS", Report: "TT-20990101-1", Title: "A report", URL: "https://tti.truv.is/reports/a.html", Activity: model.ActivityExploited, AsOf: "2099-01-03", Proofs: []string{"https://example.org/"}, LinkedBy: model.LinkedByRule, ReadAt: now}}
	}
	plainOne := func(f *model.Finding) { f.KEV = false }
	results := map[string]*model.Finding{
		"plain":                     whole(3, 1, plainOne),
		"the next flaw":             whole(3, 2, plainOne),
		"exploited":                 whole(3, 5, exploited),
		"with notes":                whole(3, 6, func(f *model.Finding) { plainOne(f); f.Notes = []string{"the upgrade may be incomplete"} }),
		"no fix":                    whole(3, 10, plainOne),
		"lowered":                   whole(3, 14, func(f *model.Finding) { plainOne(f); f.Priority = model.LevelInfo }),           // cannot be split
		"known from a detection":    whole(3, 15, func(f *model.Finding) { f.KEV = true }),                                        // nor this
		"without a row":             whole(3, 16, func(f *model.Finding) { plainOne(f); f.MatchedRow = nil; f.Affected = nil }),   // an open question
		"with an id like a pattern": whole(3, 17, func(f *model.Finding) { plainOne(f); f.References[1].URL = "https://x/{id}" }), // text of the feed
	}
	var changes []core.FindingChange
	ids := map[string]string{}
	for name, r := range results {
		for _, m := range []core.Machine{a, b} {
			c := core.ApplyScan(m, nil, core.MachineResult{State: core.TargetCompleted, Results: []core.DetectionResult{core.NewDetectionResult(r.ID, r, "", false)}}, core.ScanStamp{At: now}, core.NewID)
			ids[m.ID+name] = c[0].Finding.ID
			changes = append(changes, c...)
		}
	}
	update(t, s, func(tx core.Tx) error {
		if err := tx.SaveFindings(ctx, changes, anna); err != nil {
			return err
		}
		return tx.MarkScanned(ctx, a.ID, core.ScanMark{At: now, Access: core.AccessState{Level: core.AccessFull}})
	})
	for name, want := range results {
		for _, m := range []core.Machine{a, b} {
			got := get(t, s, func(r core.Reader) (*model.Finding, error) { return r.FindingResult(ctx, ids[m.ID+name]) })
			want := *want
			want.Origin = nil // it is not a part of the stored result
			if !reflect.DeepEqual(got, &want) {
				t.Errorf("%s:\ngot  %+v\nwant %+v", name, got, &want)
			}
		}
	}
	number := func(q string) (n int) {
		t.Helper()
		if err := s.read.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// "plain" and the ones like it share a shape. Two are kept whole on both machines.
	if n := number("SELECT count(*) FROM finding_shapes"); n > 6 {
		t.Errorf("%d shapes for %d results", n, len(changes))
	}
	if n := number("SELECT count(*) FROM finding_results"); n != 4 {
		t.Errorf("%d whole results, want 4", n)
	}
	if n := number("SELECT count(*) FROM findings WHERE last_seen_at != 0"); n != 0 {
		t.Errorf("%d new findings name their scan themselves", n)
	}

	// Nothing uses the shapes of machines that are gone.
	before := number("SELECT count(*) FROM finding_shapes")
	update(t, s, func(tx core.Tx) error {
		if n, err := tx.SweepResults(ctx); err != nil || n != 0 {
			t.Errorf("%d shapes in use were deleted, %v", n, err)
		}
		for _, m := range []core.Machine{a, b} {
			if err := tx.RemoveMachine(ctx, m.ID, anna, now); err != nil {
				return err
			}
		}
		if _, err := tx.PurgeMachines(ctx, now.Add(time.Hour)); err != nil {
			return err
		}
		n, err := tx.SweepResults(ctx)
		if n != before {
			t.Errorf("%d of %d shapes were deleted", n, before)
		}
		return err
	})
}

// A scan that says the same as before writes no finding, and the page still
// shows when it was seen last.
func TestRepeatedScanWritesNothing(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "a")
	h := feedHost{index: 1, share: 5, level: 6}
	rowsOf := func() (text string) {
		t.Helper()
		if err := s.read.QueryRow("SELECT group_concat(id || state || last_seen_at || ifnull(last_scan, '-') || not_checked || shape) FROM (SELECT * FROM findings ORDER BY seq)").Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	invented := time.Duration(0)
	scan := func(at time.Time) core.Scan {
		x := addScan(t, s, at, m)
		update(t, s, func(tx core.Tx) error {
			_, err := feedScan(tx, x.ID, m, h, nil, "a", at, &invented)
			return err
		})
		return x
	}
	first := scan(now)
	one := func() core.Finding {
		return get(t, s, func(r core.Reader) (core.List[core.Finding], error) {
			return r.Findings(ctx, core.FindingFilter{}, core.SortFindingUrgency, core.Descending, core.Page{Limit: 1})
		}).Items[0]
	}
	if f := one(); !f.LastSeenAt.Equal(now) || f.LastScanID != first.ID {
		t.Errorf("after the first scan: %s %s", f.LastSeenAt, f.LastScanID)
	}
	before := rowsOf()
	second := scan(now.Add(day))
	if rowsOf() != before {
		t.Error("a scan that says the same has written findings")
	}
	f := one()
	if !f.LastSeenAt.Equal(now.Add(day)) || f.LastScanID != second.ID || !f.FirstSeenAt.Equal(now) {
		t.Errorf("after the second scan: %s %s", f.LastSeenAt, f.LastScanID)
	}

	// Not looked at: the finding keeps the last scan that saw it.
	third := addScan(t, s, now.Add(2*day), m)
	update(t, s, func(tx core.Tx) error {
		current, err := tx.FindingsOfMachine(ctx, m.ID)
		if err != nil {
			return err
		}
		res := core.MachineResult{State: core.TargetCompleted, Results: []core.DetectionResult{{DetectionID: f.DetectionID, Reason: "the package could not be compared"}}}
		for id, x := range current {
			if id != f.DetectionID {
				result, err := tx.FindingResult(ctx, x.ID)
				if err != nil {
					return err
				}
				result.Origin = &model.RowOrigin{ApprovedBy: "Jane Example", Digest: x.DetectionSHA256}
				res.Results = append(res.Results, core.NewDetectionResult(id, result, "", false))
			}
		}
		changes := core.ApplyScan(m, current, res, core.ScanStamp{ScanID: third.ID, At: now.Add(2 * day), Compare: vercmp.Compare}, core.NewID)
		if err := tx.SaveFindings(ctx, changes, anna); err != nil {
			return err
		}
		return tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now.Add(2 * day), ScanID: third.ID, Access: core.AccessState{Level: core.AccessFull}})
	})
	if f = one(); !f.NotChecked || !f.LastSeenAt.Equal(now.Add(day)) || f.LastScanID != second.ID {
		t.Errorf("not looked at: %+v", f)
	}
	list := get(t, s, func(r core.Reader) (core.List[core.Finding], error) {
		return r.Findings(ctx, core.FindingFilter{SeenSince: now.Add(2 * day)}, core.SortFindingLastSeen, core.Descending, core.Page{Limit: 200})
	})
	all := get(t, s, func(r core.Reader) (core.FindingTotal, error) {
		return r.TotalFindings(ctx, core.FindingFilter{}, 1<<30)
	})
	if len(list.Items) != min(all.N-1, 200) {
		t.Errorf("%d findings were seen by the third scan, want all %d but one", len(list.Items), all.N)
	}

	// The update that ends them, and what stays in the history.
	h.level = 12
	scan(now.Add(3 * day))
	counts := map[core.FindingState]int{}
	for _, c := range get(t, s, func(r core.Reader) ([]core.FindingCount, error) { return r.CountFindings(ctx, core.FindingFilter{}) }) {
		counts[c.Status] += c.N
	}
	if counts[core.FindingResolved] == 0 || counts[core.FindingOpen] == 0 || counts[core.FindingOpen]+counts[core.FindingResolved] != all.N {
		t.Errorf("after the update: %v", counts)
	}
	closed := get(t, s, func(r core.Reader) (core.List[core.Finding], error) {
		return r.Findings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingResolved}}, core.SortFindingClosed, core.Descending, core.Page{Limit: 1})
	}).Items[0]
	if !closed.LastSeenAt.Equal(now.Add(2*day)) && !closed.LastSeenAt.Equal(now.Add(day)) || !closed.ClosedAt.Equal(now.Add(3*day)) || closed.Resolution != core.ResolvedFixedVersion {
		t.Errorf("a closed finding: %+v", closed)
	}
	update(t, s, func(tx core.Tx) error {
		n, err := tx.RebuildSpans(ctx)
		if n != 0 {
			t.Errorf("the spans of %d findings do not follow from their events", n)
		}
		return err
	})
}

// Bytes in the names and versions of packages that are no text.
func TestHostileVersionData(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "a")
	r := feedFinding(feedHost{level: 3}, 3, 1)
	r.Package, r.InstalledVersion, r.KEV = "lib\xff\x00", "1.0\"\\\x00\x01\xfe]\n[", false
	r.MatchedRow.Package = r.Package
	changes := core.ApplyScan(m, nil, core.MachineResult{State: core.TargetCompleted, Results: []core.DetectionResult{core.NewDetectionResult(r.ID, r, "", false)}}, core.ScanStamp{At: now}, core.NewID)
	save := func() {
		update(t, s, func(tx core.Tx) error {
			if err := tx.SaveFindings(ctx, changes, anna); err != nil {
				return err
			}
			return tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now, Access: core.AccessState{Level: core.AccessFull}})
		})
	}
	save()
	f := get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, changes[0].Finding.ID) })
	if f.Package != "lib\uFFFD\uFFFD" || !strings.HasPrefix(f.InstalledVersion, "1.0\"\\\uFFFD\x01\uFFFD]\n[") {
		t.Errorf("%q %q", f.Package, f.InstalledVersion)
	}
}

// What WithoutVersion leaves out and what VersionSums adds up are the same
// findings, for a list and for the history.
func TestVersionSums(t *testing.T) {
	s, _ := newStore(t)
	m, h := addMachine(t, s, "a"), feedHost{index: 1, share: 8, level: 6}
	invented := time.Duration(0)
	x := addScan(t, s, now, m)
	update(t, s, func(tx core.Tx) error {
		_, err := feedScan(tx, x.ID, m, h, nil, "a", now, &invented)
		return err
	})
	some := get(t, s, func(r core.Reader) (core.List[core.Finding], error) {
		return r.Findings(ctx, core.FindingFilter{KEV: new(bool)}, core.SortFindingUrgency, core.Descending, core.Page{Limit: 5})
	}).Items
	// Two of them get an exception, and one of these has run out.
	update(t, s, func(tx core.Tx) error {
		for i, end := range []time.Time{now.Add(day), now.Add(-time.Minute)} {
			e := core.Exception{ID: core.NewID(), Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, FindingID: some[i].ID, DetectionID: some[i].DetectionID, Machine: &core.MachineRef{ID: m.ID, Name: m.Name}, Reason: "x", ExpiresAt: end, CreatedBy: anna, CreatedAt: now.Add(-time.Hour)}
			if _, err := tx.InsertException(ctx, e); err != nil {
				return err
			}
		}
		return nil
	})
	open := []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}
	list := func(f core.FindingFilter) []core.Finding {
		f.States = open
		return pages(t, s, 50, func(r core.Reader, p core.Page) (core.List[core.Finding], error) {
			return r.Findings(ctx, f, core.SortFindingUrgency, core.Descending, p)
		})
	}
	all, kept := list(core.FindingFilter{}), list(core.FindingFilter{WithoutVersion: true})
	listed := map[string]bool{}
	for _, f := range kept {
		listed[f.ID] = true
	}
	type key struct {
		priority model.Level
		fix      core.Fix
	}
	want, got := map[key]int{}, map[key]int{}
	for _, f := range all {
		if out := f.Shown() == core.ExposedByVersion && !f.KEV && !f.Accepted(now); out == listed[f.ID] {
			t.Errorf("%s is listed: %v", f.DetectionID, listed[f.ID])
		} else if out {
			want[key{f.Priority, f.Fix}]++
		}
	}
	for _, x := range get(t, s, func(r core.Reader) ([]core.VersionSum, error) { return r.VersionSums(ctx, m.ID) }) {
		got[key{x.Priority, x.Fix}] += x.N
		if x.ApprovedBy != "Jane Example" || !x.OpenedAt.Equal(now) || x.InstalledVersion == "" {
			t.Errorf("%+v", x)
		}
	}
	if !reflect.DeepEqual(got, want) || len(want) == 0 {
		t.Errorf("the sums are %v, want %v", got, want)
	}
	if n := len(get(t, s, func(r core.Reader) ([]core.VersionSum, error) { return r.VersionSums(ctx, "nobody") })); n != 0 {
		t.Errorf("%d sums for no machine", n)
	}
	events := pages(t, s, 50, func(r core.Reader, p core.Page) (core.List[core.FindingChangeRow], error) {
		return r.FindingChanges(ctx, core.ChangeFilter{From: now, To: now.Add(time.Second), Kinds: []core.EventKind{core.EventOpened}, WithoutVersion: true}, p)
	})
	if len(events) != len(kept) {
		t.Errorf("%d events, want those of %d findings", len(events), len(kept))
	}
	versions := get(t, s, func(r core.Reader) (map[string][]string, error) { return r.FixedVersions(ctx) })
	for _, f := range all {
		if f.FixedVersion != "" && !slices.Contains(versions[f.Fix.Key()], f.FixedVersion) {
			t.Errorf("%s is missing for %s: %v", f.FixedVersion, f.Fix.Key(), versions[f.Fix.Key()])
		}
	}
}
