package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

var (
	ctx  = context.Background()
	now  = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	anna = core.Actor{Kind: core.KindUser, ID: "anna-id", Name: "anna", DisplayName: "Anna S."}
)

// clock is a time that a test moves.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newStore(t testing.TB) (*Store, *clock) {
	t.Helper()
	c := &clock{now}
	s := openAt(t, filepath.Join(t.TempDir(), "console.db"), c)
	t.Cleanup(func() { checkNumbers(t, s) })
	return s, c
}

// checkNumbers compares the tables that triggers keep with a count of the
// rows. It runs at the end of every test that has a store of its own.
func checkNumbers(t testing.TB, s *Store) {
	t.Helper()
	for table, q := range map[string]string{
		"closed_by_machine":   "SELECT machine, state, facet, urgency, count(*) FROM findings WHERE state IN ('resolved', 'retired') GROUP BY 1, 2, 3, 4",
		"closed_by_detection": "SELECT detection, state, facet, urgency, count(*) FROM findings WHERE state IN ('resolved', 'retired') GROUP BY 1, 2, 3, 4",
		"closed_in_all":       "SELECT state, facet, count(*) FROM findings WHERE state IN ('resolved', 'retired') GROUP BY 1, 2",
		"open_by_machine":     "SELECT machine, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3",
		"open_by_fix":         "SELECT fix, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3",
		"open_by_detection":   "SELECT detection, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3",
		"open_by_machine_fix": "SELECT machine, fix, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4",
		"open_fix_versions":   "SELECT fix, fixed_version, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4",
		"open_fix_detections": "SELECT fix, detection, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4",
		"open_use":            "SELECT machine, fix, use, answer, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4, 5, 6",
		"open_use_by_fix":     "SELECT fix, use, answer, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4, 5",
		"open_use_flaws":      "SELECT fix, detection, use, answer, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4, 5, 6",
		"open_by_package":     "SELECT package, count(*) FROM findings WHERE state = 'open' GROUP BY 1",
		"span_days": `SELECT 0, facet, start_day, begins, count(*) FROM finding_spans GROUP BY 1, 2, 3, 4
			UNION ALL SELECT 1, facet, end_day, closing, count(*) FROM finding_spans GROUP BY 1, 2, 3, 4`,
	} {
		var wrong int
		if err := s.read.QueryRow("SELECT (SELECT count(*) FROM (SELECT * FROM " + table + " EXCEPT SELECT * FROM (" + q + "))) + (SELECT count(*) FROM (SELECT * FROM (" + q + ") EXCEPT SELECT * FROM " + table + "))").Scan(&wrong); err != nil || wrong > 0 {
			t.Errorf("%s: %d numbers are wrong, %v", table, wrong, err)
		}
	}
}

func openAt(t testing.TB, path string, c *clock) *Store {
	t.Helper()
	s, err := Open(ctx, path, Options{Now: c.now, Compare: vercmp.Compare})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// update and view run one transaction and fail the test on an error.
func update(t testing.TB, s *Store, f func(tx core.Tx) error) {
	t.Helper()
	if err := s.Update(ctx, f); err != nil {
		t.Fatal(err)
	}
}

func view(t testing.TB, s *Store, f func(r core.Reader) error) {
	t.Helper()
	if err := s.View(ctx, f); err != nil {
		t.Fatal(err)
	}
}

// get runs one query.
func get[T any](t testing.TB, s *Store, f func(r core.Reader) (T, error)) T {
	t.Helper()
	var out T
	view(t, s, func(r core.Reader) (err error) { out, err = f(r); return err })
	return out
}

// wantCode checks the code of an error.
func wantCode(t testing.TB, err error, code core.Code) {
	t.Helper()
	var e *core.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("got error %v, want code %s", err, code)
	}
	if e.Message == "" {
		t.Errorf("error %v has no message for the user", err)
	}
}

func same(t testing.TB, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\ngot  %+v\nwant %+v", what, got, want)
	}
}

// pages reads a list page by page and checks that no page is too long.
func pages[T any](t testing.TB, s *Store, limit int, f func(r core.Reader, p core.Page) (core.List[T], error)) []T {
	t.Helper()
	var out []T
	page := core.Page{Limit: limit}
	for range 10_000 {
		list := get(t, s, func(r core.Reader) (core.List[T], error) { return f(r, page) })
		if len(list.Items) > limit {
			t.Fatalf("a page of %d has %d rows", limit, len(list.Items))
		}
		if list.Next != "" && len(list.Items) != limit {
			t.Fatalf("a page with %d of %d rows says there are more", len(list.Items), limit)
		}
		out = append(out, list.Items...)
		if list.Next == "" {
			return out
		}
		page.Cursor = list.Next
	}
	t.Fatal("the list does not end")
	return nil
}

func addMachine(t testing.TB, s *Store, name string, tags ...string) core.Machine {
	t.Helper()
	m := core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessSSH, Target: "ssh://provaset@" + name + ":22", Tags: tags,
		Enabled: true, HostKey: core.HostKeyNone, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: anna, CreatedAt: now}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	update(t, s, func(tx core.Tx) error { return tx.InsertMachine(ctx, m) })
	return m
}

func newFinding(m core.Machine, detection string, v model.Verdict, p model.Level) core.Finding {
	return core.Finding{ID: core.NewID(), Machine: m.Ref(), Kind: m.Kind, DetectionID: detection, Title: "Title of " + detection, State: core.FindingOpen, Status: core.FindingOpen,
		Verdict: v, Origin: core.OriginDetection, Basis: model.BasisConditionMet, Severity: p, Priority: p, Tier: model.TierT3, Package: "openssh-server",
		InstalledVersion: "1.0", FixedVersion: "1.5", FirstSeenAt: now, OpenedAt: now, LastSeenAt: now, Work: core.Work{State: core.WorkNone},
		Fix: core.Fix{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh"}}
}

func save(t testing.TB, s *Store, fs ...core.Finding) {
	t.Helper()
	var changes []core.FindingChange
	for _, f := range fs {
		changes = append(changes, history(f))
	}
	update(t, s, func(tx core.Tx) error { return tx.SaveFindings(ctx, changes, anna) })
}

// history makes the change that brings a finding into the store as if scans
// had found it and closed it.
func history(f core.Finding) core.FindingChange {
	c := core.FindingChange{Finding: f, New: true, Result: &model.Finding{ID: f.DetectionID, Title: f.Title, Verdict: f.Verdict}}
	open := f
	open.State = core.FindingOpen
	snap := open.Snapshot(f.OpenedAt)
	snap.Accepted = false
	c.Events = append(c.Events, core.FindingEvent{FindingID: f.ID, At: f.OpenedAt, Kind: core.EventOpened, Cause: core.CauseMachine, After: snap})
	switch f.State {
	case core.FindingResolved:
		c.Events = append(c.Events, core.FindingEvent{FindingID: f.ID, At: f.ClosedAt, Kind: core.EventResolved, Cause: core.CauseMachine, Before: &snap, After: f.Snapshot(f.ClosedAt), Reason: string(f.Resolution)})
	case core.FindingRetired:
		c.Events = append(c.Events, core.FindingEvent{FindingID: f.ID, At: f.ClosedAt, Kind: core.EventRetired, Cause: core.CauseContent, Before: &snap, After: f.Snapshot(f.ClosedAt)})
	}
	return c
}

// accept covers findings with an exception of their own.
func accept(t testing.TB, s *Store, until time.Time, fs ...core.Finding) []core.Exception {
	t.Helper()
	return except(t, s, core.ExceptionAcceptedRisk, until, fs...)
}

func except(t testing.TB, s *Store, kind core.ExceptionKind, until time.Time, fs ...core.Finding) []core.Exception {
	t.Helper()
	var out []core.Exception
	update(t, s, func(tx core.Tx) error {
		for _, f := range fs {
			x := core.Exception{ID: core.NewID(), Kind: kind, Scope: core.ScopeFinding, FindingID: f.ID, Reason: "behind a firewall", CreatedBy: anna, CreatedAt: s.now(), ExpiresAt: until}
			if n, err := tx.InsertException(ctx, x); err != nil || n != 1 {
				t.Errorf("the exception covers %d findings: %v", n, err)
			}
			out = append(out, x)
		}
		return nil
	})
	return out
}

func addScan(t testing.TB, s *Store, created time.Time, machines ...core.Machine) core.Scan {
	t.Helper()
	scan := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: anna, State: core.ScanQueued, Machines: len(machines), CreatedAt: created}
	var targets []core.ScanTarget
	for i, m := range machines {
		targets = append(targets, core.ScanTarget{ScanID: scan.ID, Position: i, Machine: m.Ref(), Target: m.Target, State: core.TargetQueued})
	}
	update(t, s, func(tx core.Tx) error { return tx.InsertScan(ctx, scan, targets) })
	return scan
}
