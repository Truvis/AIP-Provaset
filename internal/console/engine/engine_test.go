package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
	"provaset/schema"
)

// TestLifeCycle plays the table of CONSOLE.md section 8 with whole scans, row
// by row, on one machine.
func TestLifeCycle(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("web-01")
	other := b.machine("web-02")
	missing := func(id, why string) func(context.Context, *content.Set, scan.Options) answer {
		return func(ctx context.Context, set *content.Set, o scan.Options) answer {
			a := finds()(ctx, set, o)
			for i := range a.results {
				if a.results[i].DetectionID == id {
					a.results[i] = scan.Result{DetectionID: id, Reason: why}
				}
			}
			return a
		}
	}
	type want struct {
		status     core.FindingState
		notChecked bool
		verdict    model.Verdict
		event      string // the last one, "" when there is no new one
	}
	events := 0
	for _, row := range []struct {
		name string
		host func(context.Context, *content.Set, scan.Options) answer
		set  *content.Set
		want want
	}{
		{"machine failed, no finding yet", fails("connection refused"), nil, want{}},
		{"a listed verdict, no finding yet", finds(result("CVE-1", model.VerdictExposed)), nil, want{core.FindingOpen, false, model.VerdictExposed, "opened by machine (first_scan)"}},
		{"the same verdict", finds(result("CVE-1", model.VerdictExposed)), nil, want{core.FindingOpen, false, model.VerdictExposed, ""}},
		{"machine failed", fails("connection refused"), nil, want{core.FindingOpen, false, model.VerdictExposed, ""}},
		{"another verdict", finds(result("CVE-1", model.VerdictAffectedNotExposed)), nil, want{core.FindingOpen, false, model.VerdictAffectedNotExposed, "changed by machine"}},
		{"in the content and not evaluated", missing("CVE-1", "the expression failed"), nil, want{core.FindingOpen, true, model.VerdictAffectedNotExposed, ""}},
		{"evaluated, not affected", finds(result("CVE-1", model.VerdictNotAffected)), nil, want{core.FindingResolved, false, model.VerdictAffectedNotExposed, "resolved by machine (fixed_version)"}},
		{"not evaluated after the fix", missing("CVE-1", "the expression failed"), nil, want{core.FindingResolved, true, model.VerdictAffectedNotExposed, ""}},
		{"listed again", finds(result("CVE-1", model.VerdictExposed)), nil, want{core.FindingOpen, false, model.VerdictExposed, "reopened by machine"}},
		{"the package is gone", finds(), nil, want{core.FindingResolved, false, model.VerdictExposed, "resolved by machine (package_gone)"}},
		{"and is back", finds(result("CVE-1", model.VerdictExposed)), nil, want{core.FindingOpen, false, model.VerdictExposed, "reopened by machine"}},
		{"a new version of the detection skips it", finds(), skipped(contentSet(2, "CVE-2", "CVE-3"), "CVE-1"), want{core.FindingOpen, true, model.VerdictExposed, ""}},
		{"the detection left the content", finds(), contentSet(3, "CVE-2", "CVE-3"), want{core.FindingRetired, false, model.VerdictExposed, "retired by content"}},
		{"the detection is back", finds(result("CVE-1", model.VerdictExposed)), contentSet(4, "CVE-1", "CVE-2"), want{core.FindingOpen, false, model.VerdictExposed, "reopened by machine"}},
		{"the detection was revoked", finds(), revoked(contentSet(5, "CVE-2"), "CVE-1"), want{core.FindingRetired, false, model.VerdictExposed, "retired by content"}},
	} {
		if row.set != nil {
			b.deliver(row.set)
			_, err := b.content.Pull(bg, operator)
			no(t, err)
		}
		b.wait(time.Hour)
		b.host(m, row.host)
		s := b.scan(m, other)
		f, there := b.findings(m)["CVE-1"]
		if !there {
			if row.want.status != "" {
				t.Fatalf("%s: there is no finding", row.name)
			}
			continue
		}
		if f.Status != row.want.status || f.NotChecked != row.want.notChecked || f.Verdict != row.want.verdict {
			t.Errorf("%s: the finding is %s, not checked %v, %s. Want %+v", row.name, f.Status, f.NotChecked, f.Verdict, row.want)
		}
		if f.FirstSeenAt.After(start.Add(3 * time.Hour)) {
			t.Errorf("%s: first seen moved to %s", row.name, f.FirstSeenAt)
		}
		list := strings.Split(b.history(f), ", ")
		if row.want.event == "" && len(list) != events || row.want.event != "" && (len(list) != events+1 || list[len(list)-1] != row.want.event) {
			t.Errorf("%s: the history is %q, want %q as the new event", row.name, list, row.want.event)
		}
		events = len(list)
		if s.ContentVersion != b.content.active.Load().version || s.ContentKeyID != "key-1" {
			t.Errorf("%s: the scan names content %d and key %s", row.name, s.ContentVersion, s.ContentKeyID)
		}
	}
	if len(b.findings(other)) != 0 {
		t.Error("the neighbour has findings")
	}
	versions, err := b.content.Versions(bg, viewer, core.Page{})
	no(t, err)
	if v := versions.Items[0]; v.Version != 5 || v.Retired != 1 || !slices.Equal(v.Removed, []string{"CVE-1"}) || !v.Compared {
		t.Errorf("the last version of the content: %+v", v)
	}
	if v := versions.Items[1]; v.Version != 4 || !slices.Equal(v.Added, []string{"CVE-1"}) || !slices.Equal(v.Removed, []string{"CVE-3"}) {
		t.Errorf("the version before: %+v", v)
	}
	b.update(func(tx core.Tx) error {
		n, err := tx.RebuildSpans(bg)
		if n != 0 {
			t.Errorf("the spans of %d findings do not follow from their events", n)
		}
		return err
	})
}

// skipped adds a detection that is in the index and was not loaded.
func skipped(s *content.Set, id string) *content.Set {
	s.Index.Entries = append(s.Index.Entries, model.IndexEntry{ID: id, SHA256: strings.Repeat("a", 64)})
	s.Skipped = append(s.Skipped, model.SkippedDetection{ID: id, Reason: "a test failed"})
	return s
}

func revoked(s *content.Set, id string) *content.Set {
	s.Index.Entries = append(s.Index.Entries, model.IndexEntry{ID: id, SHA256: strings.Repeat("a", 64)})
	s.Index.Revoked = []string{id}
	return s
}

// TestScanEnds: what the machines say makes the state, the numbers, the
// machine and the report.
func TestScanEnds(t *testing.T) {
	b := newBench(t)
	b.start()
	good, bad, half := b.machine("good"), b.machine("bad"), b.machine("half")
	kev := result("CVE-1", model.VerdictExposed)
	kev.KEV = true
	b.host(good, finds(kev, result("CVE-2", model.VerdictVersionUnknown)))
	b.host(bad, fails("not finished within 5s: reading"))
	b.host(half, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		a := finds()(ctx, set, o)
		a.unknown = []string{"sshd"}
		return a
	})
	s := b.scan(good, bad, half)
	if s.State != core.ScanCompletedWithErrors || s.Machines != 3 || s.MachinesFailed != 1 || s.Counts.Exposed != 1 || s.NewExposed != 1 || s.NewKEV != 1 || !s.HasReport || s.StartedAt.IsZero() || s.FinishedAt.IsZero() {
		t.Errorf("the scan: %+v", s)
	}
	if s.Opened != 2 || s.Closed != 0 || s.Scope.All || s.Scope.Machine != "bad" {
		t.Errorf("what it was, and what it changed: %+v", s)
	}
	ts := b.targets(s.ID) // in the order of the names: bad, good, half
	if x := ts[0]; x.State != core.TargetFailed || x.ErrorKind != core.ErrorTimeout || x.Error != "not finished within 5s: reading" || x.Access != core.AccessNone {
		t.Errorf("bad: %+v", x)
	}
	if x := ts[1]; x.State != core.TargetCompleted || x.Access != core.AccessFull || x.Evaluated != 3 || x.Counts.Exposed != 1 || !slices.Equal(x.New.ExposedIn, []string{"CVE-1"}) {
		t.Errorf("good: %+v", x)
	}
	if x := ts[2]; x.Access != core.AccessReduced || !slices.Equal(x.Unknown, []string{"sshd"}) || x.UnknownFacts != 1 || len(x.Lost) != 0 {
		t.Errorf("half: %+v", x)
	}
	if x := ts[1]; x.Opened != 2 || x.Closed != 0 || x.OS != "Debian GNU/Linux 12" || x.Before != nil {
		t.Errorf("good: %+v", x)
	}
	if m := b.read(good); m.OS != "Debian GNU/Linux 12" || m.LastError != "" || m.LastGoodScanAt.IsZero() {
		t.Errorf("good: %+v", m)
	}
	if m := b.read(bad); m.LastError == "" || !m.LastGoodScanAt.IsZero() || m.LastScanAt.Before(start) || m.Access.ErrorKind != core.ErrorTimeout {
		t.Errorf("bad: %+v", m)
	}
	rest, err := b.scans.Start(bg, operator, core.NewScan{NotCheckedBy: s.ID})
	no(t, err)
	if rest = b.done(rest.ID); rest.Machines != 1 || b.targets(rest.ID)[0].Machine != bad.Ref() {
		t.Errorf("the rest of the scan: %+v", rest)
	}
	_, err = b.scans.Start(bg, operator, core.NewScan{NotCheckedBy: s.ID, All: true})
	wantError(t, err, core.CodeInvalid, "not both")
	_, err = b.scans.Start(bg, operator, core.NewScan{NotCheckedBy: b.scan(good).ID})
	wantError(t, err, core.CodeConflict, "left no machine out")
	if s = b.scan(bad); s.State != core.ScanFailed || s.Error == "" {
		t.Errorf("only a machine that fails: %+v", s)
	}
	if s = b.scan(good); s.State != core.ScanCompleted || s.NewExposed != 0 {
		t.Errorf("only a good machine, again: %+v", s)
	}
	b.host(good, finds(result("CVE-3", model.VerdictExposed), result("CVE-1", model.VerdictNotAffected)))
	if s = b.scan(good); s.Opened != 1 || s.Closed != 2 {
		t.Errorf("two findings go and one comes: %+v", s)
	}
	check, err := b.scans.Start(bg, operator, core.NewScan{Kind: core.KindAccess, MachineIDs: []string{bad.ID}})
	no(t, err)
	if x := b.targets(b.done(check.ID).ID)[0]; x.Before == nil || x.Before.Trouble != core.TroubleTimeout {
		t.Errorf("an access check does not remember how the machine was before: %+v", x)
	}
}

// TestDueDates: a scan gives a new finding the date of the policy in force.
func TestDueDates(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("a")
	if _, _, err := core.NewTargetService(b.store, b.time).Set(bg, person("ada", core.RoleAdmin), []core.TargetRule{{Name: "All", Days: 10}}, false); err != nil {
		t.Fatal(err)
	}
	b.host(m, finds(result("CVE-1", model.VerdictExposed)))
	b.scan(m)
	if f := b.findings(m)["CVE-1"]; f.DueRule != "All" || !f.DueAt.Equal(start.Add(10*24*time.Hour)) {
		t.Errorf("due %s by %q", f.DueAt, f.DueRule)
	}
}

// TestReport: the report of a scan is the one that the scanner makes for all
// machines at once.
func TestReport(t *testing.T) {
	b := newBench(t)
	b.deliver(contentSet(1, "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"))
	b.start()
	var ms []core.Machine
	for i := range 5 {
		m := b.machine(fmt.Sprintf("m%d", i))
		b.host(m, finds(result("CVE-2024-0001", model.VerdictExposed), result("CVE-2024-0003", model.VerdictNotAffected)))
		ms = append(ms, m)
	}
	b.host(ms[2], fails("no route <to> \"host\" & \u2028"))
	s := b.scan(ms...)
	var out bytes.Buffer
	no(t, b.scans.Report(bg, viewer, s.ID, &out))
	if errs := schema.Validate(schema.ReportID, out.Bytes()); errs != nil {
		t.Fatalf("the report breaks its schema: %v", errs)
	}
	var got model.Report
	no(t, json.Unmarshal(out.Bytes(), &got))
	var want model.Report
	for i, m := range ms {
		one, err := b.run(bg, b.set, []string{m.Target}, scan.Options{OnResult: func(string, scan.Result) {}})
		no(t, err)
		if want = *one; i == 0 {
			want.Targets = nil
		}
		got.Targets[i].FactsSummary, one.Targets[0].FactsSummary = nil, nil // has the time
		if !reflect.DeepEqual(got.Targets[i], one.Targets[0]) {
			t.Errorf("machine %d:\ngot  %+v\nwant %+v", i, got.Targets[i], one.Targets[0])
		}
	}
	want.Targets = got.Targets
	want.Tally()
	got.GeneratedAt, want.GeneratedAt, got.Content.AgeSeconds, want.Content.AgeSeconds = time.Time{}, time.Time{}, nil, nil
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the report:\ngot  %+v\nwant %+v", got, want)
	}
	if got.Summary.Targets != 5 || got.Summary.TargetsFailed != 1 || got.Summary.Counts.Exposed != 4 {
		t.Errorf("the summary: %+v", got.Summary)
	}
}

// TestPanicAndHang: a machine that makes the scanner panic, and one that never
// comes back, are failures of their own. The others are scanned, and the
// engine goes on.
func TestPanicAndHang(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce, o.MachineTimeout = 2, 200*time.Millisecond })
	b.start()
	panics, hangs, good := b.machine("a-panics"), b.machine("b-hangs"), b.machine("c-good")
	release := make(chan struct{})
	defer close(release)
	b.host(panics, func(context.Context, *content.Set, scan.Options) answer {
		panic("a parser met a file that it did not expect")
	})
	b.host(hangs, func(context.Context, *content.Set, scan.Options) answer { <-release; return answer{} })
	b.host(good, finds(result("CVE-1", model.VerdictExposed)))
	begin := time.Now()
	s := b.scan(panics, hangs, good)
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("the scan took %s", took)
	}
	ts := b.targets(s.ID)
	if s.State != core.ScanCompletedWithErrors || s.MachinesFailed != 2 || ts[2].State != core.TargetCompleted {
		t.Errorf("the scan: %+v, %+v", s, ts[2])
	}
	if !strings.Contains(ts[0].Error, "internal error") || ts[0].ErrorKind != core.ErrorOther {
		t.Errorf("the panic: %+v", ts[0])
	}
	if !strings.Contains(ts[1].Error, "not finished within 200ms") || ts[1].ErrorKind != core.ErrorTimeout {
		t.Errorf("the hang: %+v", ts[1])
	}
	// Both places are free again, and so are the machines.
	b.host(panics, clean)
	b.host(hangs, clean)
	if s = b.scan(panics, hangs, good); s.State != core.ScanCompleted {
		t.Errorf("the next scan: %+v", s)
	}
}

// TestCancel: at once, without a change to any finding, also when the result
// comes in later or the machine does not let go.
func TestCancel(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 2 })
	b.start()
	stubborn, polite, waiting := b.machine("a"), b.machine("b"), b.machine("c")
	for _, m := range []core.Machine{stubborn, polite, waiting} {
		b.host(m, finds(result("CVE-1", model.VerdictExposed)))
	}
	b.scan(stubborn, polite)
	b.wait(24 * time.Hour) // so the third one comes last below
	b.scan(waiting)
	last := b.time()
	b.notices.take()
	before := []core.Machine{b.read(stubborn), b.read(polite), b.read(waiting)}

	release, began := make(chan struct{}), make(chan struct{}, 2)
	b.host(stubborn, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		began <- struct{}{}
		<-release
		return finds()(ctx, set, o) // would resolve the finding
	})
	b.host(polite, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		began <- struct{}{}
		<-ctx.Done()
		return answer{}
	})
	b.wait(time.Hour)
	s := b.queue(stubborn, polite, waiting)
	<-began
	<-began
	begin := time.Now()
	no(t, b.scans.Cancel(bg, operator, s.ID))
	if s = b.done(s.ID); s.State != core.ScanCancelled || time.Since(begin) > 4*time.Second {
		t.Errorf("after %s: %+v", time.Since(begin), s)
	}
	for i, x := range b.targets(s.ID) {
		if x.State != core.TargetCancelled || x.Error != "" {
			t.Errorf("machine %d: %+v", i, x)
		}
	}
	close(release)
	// The machines are free, whatever the old scan still does.
	b.host(stubborn, finds(result("CVE-1", model.VerdictExposed)))
	b.host(polite, finds(result("CVE-1", model.VerdictExposed)))
	for i, m := range []core.Machine{stubborn, polite, waiting} {
		if f := b.findings(m)["CVE-1"]; f.Status != core.FindingOpen || f.LastSeenAt.After(last) {
			t.Errorf("%s: %+v", m.Name, f)
		}
		if got := b.read(m); !reflect.DeepEqual(got, before[i]) {
			t.Errorf("the machine changed:\n%+v\n%+v", got, before[i])
		}
	}
	sameLines(t, "notices", b.notices.take(), []string{})
	if s = b.scan(stubborn, polite); s.State != core.ScanCompleted {
		t.Errorf("the next scan: %+v", s)
	}
}

// TestCancelledConnectionIsNoFailure: when a connection is ended by the engine,
// the machine did not fail, whatever the scanner makes of it.
func TestCancelledConnectionIsNoFailure(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("a")
	began := make(chan struct{})
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		close(began)
		<-ctx.Done()
		return answer{}
	})
	s := b.queue(m)
	<-began
	b.engine.CancelScan(s.ID) // and nobody has written it into the store
	if s = b.done(s.ID); s.MachinesFailed != 0 || b.read(m).LastError != "" {
		t.Errorf("%+v", s)
	}
}

// TestCancelBeforeTheConnection: a cancel that comes between the claim of a
// machine and the moment at which the engine could be told.
func TestCancelBeforeTheConnection(t *testing.T) {
	b := newBench(t)
	m := b.machine("a")
	b.host(m, finds(result("CVE-1", model.VerdictExposed)))
	b.content.load(bg)
	close(b.content.loaded)
	s := b.queue(m)
	var claimed core.ScanTarget
	b.update(func(tx core.Tx) (err error) { claimed, _, err = tx.ClaimScanTarget(bg, b.time()); return err })
	no(t, b.scans.Cancel(bg, operator, s.ID)) // the engine knows no job
	r := &run{content: b.content.active.Load(), running: map[int]*job{}}
	ctx, cancel := context.WithCancel(bg)
	b.engine.do(bg, ctx, r, &job{cancel: cancel}, s, claimed, m)
	if len(b.scanned) != 0 {
		t.Error("the machine was scanned")
	}
	if x := b.targets(s.ID)[0]; x.State != core.TargetCancelled {
		t.Errorf("%+v", x)
	}
	// And one that is only seen when the result is stored.
	s2 := b.queue(m)
	b.update(func(tx core.Tx) (err error) { claimed, _, err = tx.ClaimScanTarget(bg, b.time()); return err })
	no(t, b.scans.Cancel(bg, operator, s2.ID))
	out := b.engine.scan(bg, r.content, &job{}, s2, m)
	if out.report.Error != "" || len(out.results) != 3 {
		t.Fatalf("%+v", out)
	}
	no(t, b.engine.store(bg, r, s2, claimed, out))
	if x := b.targets(s2.ID)[0]; x.State != core.TargetCancelled || len(b.findings(m)) != 0 || r.report.Len() != 0 {
		t.Errorf("a result of a cancelled scan was stored: %+v, %d findings", x, len(b.findings(m)))
	}
}

// TestBounds: a bounded number of machines at once, and a machine in one scan
// at a time.
func TestBounds(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 3 })
	var ms []core.Machine
	busy := make([]atomic.Int32, 10)
	// The first machines wait for each other, so that the result does not
	// depend on how fast the queue is.
	var inside atomic.Int32
	three := make(chan struct{})
	for i := range 10 {
		m := b.machine(fmt.Sprintf("m%d", i))
		b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
			if busy[i].Add(1) > 1 {
				t.Errorf("machine %d is in two running scans", i)
			}
			if inside.Add(1) == 3 {
				close(three)
			}
			select {
			case <-three:
			case <-time.After(4 * time.Second):
			}
			time.Sleep(5 * time.Millisecond)
			busy[i].Add(-1)
			return clean(ctx, set, o)
		})
		ms = append(ms, m)
	}
	b.start()
	var scans []core.Scan
	for range 4 {
		scans = append(scans, b.queue(ms...))
	}
	for _, s := range scans {
		if s = b.done(s.ID); s.State != core.ScanCompleted {
			t.Errorf("%+v", s)
		}
	}
	if b.most != 3 {
		t.Errorf("%d machines were scanned at the same time, want 3", b.most)
	}
	if len(b.scanned) != 40 {
		t.Errorf("%d machines were scanned, want 40", len(b.scanned))
	}
}

// TestPeopleDoNotWaitBehindScans: an access check that somebody waits for
// starts while every place of the scans is taken, and a client that gives up
// takes no place.
func TestPeopleDoNotWaitBehindScans(t *testing.T) {
	release := make(chan struct{})
	b := newBench(t, func(b *bench, o *Options) {
		o.MachinesAtOnce = 1
		o.facts = func(ctx context.Context, target string, _ []*model.Detection, _ scan.Options) (*model.Facts, error) {
			if strings.HasSuffix(target, "slow") {
				<-release
			}
			return &model.Facts{OS: &model.OSFact{ID: "debian"}}, nil
		}
	})
	b.start()
	busy, wanted, slow := b.machine("busy"), b.machine("wanted"), b.machine("slow")
	began := make(chan struct{})
	b.host(busy, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		close(began)
		<-release
		return clean(ctx, set, o)
	})
	s := b.queue(busy)
	<-began
	if r, err := b.engine.CheckAccess(bg, wanted); err != nil || r.Error != "" {
		t.Errorf("%+v, %v", r, err)
	}
	done := make(chan error, maxPeople)
	for range maxPeople {
		go func() { _, err := b.engine.CheckAccess(bg, slow); done <- err }()
	}
	b.until("every place is taken", func() bool { return len(b.engine.people) == maxPeople })
	ctx, cancel := context.WithTimeout(bg, 20*time.Millisecond)
	defer cancel()
	if _, err := b.engine.CheckAccess(ctx, wanted); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a client that gave up got %v", err)
	}
	close(release)
	for range maxPeople {
		no(t, <-done)
	}
	if r, err := b.engine.CheckAccess(bg, wanted); err != nil || r.Error != "" || len(b.engine.people) != 0 {
		t.Errorf("%+v, %v, %d places are still taken", r, err, len(b.engine.people))
	}
	b.done(s.ID)
}

// TestCheckAgainGoesFirst: what a person asks for does not wait behind a
// nightly scan, and no window holds it back.
func TestCheckAgainGoesFirst(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 1 })
	first, second, wanted := b.machine("a"), b.machine("b"), b.machine("c")
	began, release := make(chan struct{}), make(chan struct{})
	b.host(first, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		began <- struct{}{}
		<-release
		return clean(ctx, set, o)
	})
	b.start()
	var nightly core.Scan
	b.update(func(tx core.Tx) (err error) {
		nightly, err = core.QueueScan(bg, tx, scheduler, b.time(), core.NewScan{MachineIDs: []string{first.ID, second.ID}, Trigger: core.TriggerSchedule, StartBefore: start.Add(time.Hour)})
		return err
	})
	b.engine.Wake()
	<-began
	again := b.queue(wanted)
	b.wait(2 * time.Hour) // the window is over
	close(release)
	if s := b.done(again.ID); s.State != core.ScanCompleted {
		t.Errorf("the check that somebody asked for: %+v", s)
	}
	s := b.done(nightly.ID)
	if s.State != core.ScanCompletedWithErrors || s.MachinesSkipped != 1 || s.MachinesFailed != 0 {
		t.Errorf("the nightly scan: %+v", s)
	}
	ts := b.targets(nightly.ID)
	if ts[0].State != core.TargetCompleted || ts[1].State != core.TargetSkipped {
		t.Errorf("a machine that was being scanned at the end of the window is %s, the next one %s", ts[0].State, ts[1].State)
	}
	if m := b.read(second); !m.LastScanAt.Equal(second.LastScanAt) || m.LastError != "" {
		t.Errorf("the machine that was left over: %+v", m)
	}
	sameLines(t, "notices", b.notices.take(), []string{"schedule.cut_short: A schedule: 1 of 2 machines was left over | The latest time to start another machine was 25 December 2026, 11:00 UTC. The next run begins with them."})
}

// TestRestart: what ran when the console died is interrupted and never goes on
// by itself, its results so far stay, and its machines are free.
func TestRestart(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 1 })
	done, hangs, waits := b.machine("a"), b.machine("b"), b.machine("c")
	b.host(done, finds(result("CVE-1", model.VerdictExposed)))
	began, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	b.host(hangs, func(context.Context, *content.Set, scan.Options) answer { close(began); <-release; return answer{} })
	stop := b.start()
	s := b.queue(done, hangs, waits)
	<-began
	if took := stop(); took > 4*time.Second {
		t.Errorf("the engine took %s to stop, and the console gives it five", took)
	}
	for i, want := range []core.TargetState{core.TargetCompleted, core.TargetRunning, core.TargetQueued} {
		if x := b.targets(s.ID)[i]; x.State != want {
			t.Errorf("after the stop machine %d is %s: nothing may look finished that is not", i, x.State)
		}
	}
	b.wait(time.Hour)
	next := newBench(t, func(n *bench, o *Options) {
		n.store.Close()
		n.path, n.at = b.path, b.at
		b.store.Close()
		n.store = n.open()
		o.Store, n.content.opts.Store = n.store, n.store
		o.Mounts = []string{"/mnt/a", "/mnt/b", "/mnt/c"}
	})
	next.start()
	s = next.done(s.ID)
	if s.State != core.ScanInterrupted || !s.FinishedAt.Equal(start.Add(time.Hour)) || s.Counts.Exposed != 1 {
		t.Errorf("the scan: %+v", s)
	}
	states := []core.TargetState{}
	for _, x := range next.targets(s.ID) {
		states = append(states, x.State)
	}
	if want := []core.TargetState{core.TargetCompleted, core.TargetInterrupted, core.TargetInterrupted}; !slices.Equal(states, want) {
		t.Errorf("the machines are %v", states)
	}
	if f := next.findings(done)["CVE-1"]; f.Status != core.FindingOpen {
		t.Errorf("the finding from before the end: %+v", f)
	}
	if len(next.scanned) != 0 {
		t.Errorf("the scan went on by itself: %v", next.scanned)
	}
	// Nobody had been told of the finding when the console died.
	sameLines(t, "notices", next.notices.take(), []string{
		"scan.failed: A scan was interrupted because the console stopped | 1 of 3 machines was checked before that. The rest is not scanned again on its own.",
		"finding.exposed: 1 new exposed finding on 1 machine | a: 1 (CVE-1)"})
	if s = next.scan(done, hangs, waits); s.State != core.ScanCompleted {
		t.Errorf("the next scan: %+v", s)
	}
}

// TestStopWaits: the caller closes the database after Run, so nothing may still
// be on its way then.
func TestStopWaits(t *testing.T) {
	b := newBench(t)
	stop := b.start()
	m := b.machine("a")
	began := make(chan struct{})
	var ended atomic.Bool
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		close(began)
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		ended.Store(true)
		return answer{}
	})
	b.queue(m)
	<-began
	stop()
	if !ended.Load() {
		t.Error("the engine has stopped and a machine is still being scanned")
	}
}

// TestContentChangesInTheMiddle: a scan uses one version of the content from
// its first machine to its last.
func TestContentChangesInTheMiddle(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 1 })
	b.start()
	first, second := b.machine("a"), b.machine("b")
	both := finds(result("CVE-1", model.VerdictExposed), result("CVE-9", model.VerdictExposed))
	b.host(first, both)
	b.host(second, both)
	b.scan(first, second)
	b.notices.take()

	began, release := make(chan struct{}), make(chan struct{})
	b.host(first, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		close(began)
		<-release
		return both(ctx, set, o)
	})
	b.wait(time.Hour)
	s := b.queue(first, second)
	<-began
	b.deliver(contentSet(2, "CVE-2", "CVE-9")) // CVE-1 is gone, CVE-9 is new
	if st, err := b.content.Pull(bg, operator); err != nil || st.Info.ContentVersion != 2 {
		t.Fatalf("%+v, %v", st, err)
	}
	close(release)
	if s = b.done(s.ID); s.ContentVersion != 1 {
		t.Errorf("the scan says content %d", s.ContentVersion)
	}
	for _, m := range []core.Machine{first, second} {
		fs := b.findings(m)
		if _, found := fs["CVE-9"]; found || fs["CVE-1"].Status != core.FindingOpen {
			t.Errorf("%s was scanned with the content that came in the middle: %+v", m.Name, fs)
		}
	}
	b.host(first, both)
	b.wait(time.Hour)
	if s = b.scan(first, second); s.ContentVersion != 2 {
		t.Errorf("the next scan says content %d", s.ContentVersion)
	}
	fs := b.findings(second)
	if fs["CVE-1"].Status != core.FindingRetired || b.history(fs["CVE-9"]) != "opened by content" {
		t.Errorf("after the next scan: %s, %s", fs["CVE-1"].Status, b.history(fs["CVE-9"]))
	}
	v, err := b.content.Versions(bg, viewer, core.Page{})
	no(t, err)
	if v.Items[0].Opened != 2 || v.Items[0].Retired != 2 {
		t.Errorf("the effect of version 2: %+v", v.Items[0])
	}
	// What the machine itself changed is no effect of the content.
	b.host(first, finds(result("CVE-9", model.VerdictExposed), result("CVE-2", model.VerdictExposed)))
	b.wait(time.Hour)
	b.scan(first)
	if v, err = b.content.Versions(bg, viewer, core.Page{}); err != nil || v.Items[0].Opened != 2 || b.history(b.findings(first)["CVE-2"]) != "opened by machine" {
		t.Errorf("a new flaw on the machine: %+v, %s, %v", v.Items[0], b.history(b.findings(first)["CVE-2"]), err)
	}
}

// TestNoContent: without content, or with content that is too old, no machine
// is contacted and none changes. An access check goes on.
func TestNoContent(t *testing.T) {
	for name, tt := range map[string]struct {
		set    *content.Set
		after  time.Duration
		reason string
	}{
		"no content":      {nil, 0, "There is no detection content yet"},
		"content too old": {contentSet(7, "CVE-1"), 40 * 24 * time.Hour, "is 40 days old, and the configuration accepts at most 30 days"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, func(b *bench, o *Options) {
				o.facts = func(context.Context, string, []*model.Detection, scan.Options) (*model.Facts, error) {
					return &model.Facts{OS: &model.OSFact{ID: "debian"}}, nil
				}
			})
			b.deliver(tt.set)
			b.wait(tt.after)
			b.start()
			ms := []core.Machine{b.machine("a"), b.machine("b")}
			s := b.scan(ms...)
			if s.State != core.ScanFailed || !strings.Contains(s.Error, tt.reason) || s.MachinesFailed != 0 || s.HasReport {
				t.Errorf("%+v", s)
			}
			if m := b.read(ms[0]); !m.LastScanAt.Equal(ms[0].LastScanAt) || m.LastError != "" || len(b.scanned) != 0 {
				t.Errorf("a machine was touched: %+v, %v", m, b.scanned)
			}
			for _, x := range b.targets(s.ID) {
				if x.State != core.TargetCancelled || x.Mark() != core.MarkNotChecked {
					t.Errorf("%+v", x)
				}
			}
			if n := b.notices.take(); len(n) == 0 || !strings.Contains(n[len(n)-1], "A scan of 2 machines failed") {
				t.Errorf("notices: %q", n)
			}
			check, err := b.scans.Start(bg, operator, core.NewScan{Kind: core.KindAccess, MachineIDs: []string{ms[0].ID}})
			no(t, err)
			if s = b.done(check.ID); s.State != core.ScanCompleted {
				t.Errorf("an access check: %+v", s)
			}
		})
	}
}

// TestStaleContent: content past its end is used in strict mode, and the scan
// says so.
func TestStaleContent(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("a")
	strict := make(chan bool, 1)
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		strict <- o.Strict
		return clean(ctx, set, o)
	})
	if s := b.scan(m); s.Strict || s.ContentStale || <-strict {
		t.Errorf("good content: %+v", s)
	}
	b.wait(15 * 24 * time.Hour)
	if s := b.scan(m); !s.Strict || !s.ContentStale || !<-strict {
		t.Errorf("content that is out of date: %+v", s)
	}
	// Content that runs out between two machines of one scan.
	b.deliver(contentSet(2, "CVE-1"))
	b.set.Index.ExpiresAt = b.time().Add(time.Hour)
	_, err := b.content.Pull(bg, operator)
	no(t, err)
	b.engine.opts.MachinesAtOnce = 1
	last := b.machine("b")
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		defer b.wait(2 * time.Hour)
		return clean(ctx, set, o)
	})
	s := b.scan(m, last)
	var out bytes.Buffer
	no(t, b.scans.Report(bg, viewer, s.ID, &out))
	if !s.Strict || !s.ContentStale || !strings.Contains(out.String(), `"stale":true`) || !strings.Contains(out.String(), `"strict":true`) {
		t.Errorf("the content ran out during the scan: %+v", s)
	}
	b.notices.take()
	if st, err := b.content.Status(bg, viewer); err != nil || !st.Info.Stale || st.Refused {
		t.Errorf("status: %+v, %v", st, err)
	}
	no(t, b.content.tellStale(bg))
	no(t, b.content.tellStale(bg))
	if n := b.notices.take(); len(n) != 1 || !strings.HasPrefix(n[0], "content.stale: Detection content 2 is out of date | It was good until 9 January 2027") {
		t.Errorf("notices: %q", n)
	}
}

// TestStrictByConfiguration: scan.strict of the configuration holds for a scan
// that nobody called strict.
func TestStrictByConfiguration(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.Strict = true })
	b.start()
	m := b.machine("a")
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		if !o.Strict {
			t.Error("the scanner was not told")
		}
		return clean(ctx, set, o)
	})
	if s := b.scan(m); !s.Strict {
		t.Errorf("%+v", s)
	}
}

// TestAccessIsCompared: a machine that is read less well than before is told
// of once, also when the scan worked, and a lost login is no progress.
func TestAccessIsCompared(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("web-01")
	reads := func(unknown ...string) func(context.Context, *content.Set, scan.Options) answer {
		return func(ctx context.Context, set *content.Set, o scan.Options) answer {
			a := finds()(ctx, set, o)
			a.unknown = unknown
			return a
		}
	}
	for _, step := range []struct {
		name    string
		host    func(context.Context, *content.Set, scan.Options) answer
		level   core.AccessLevel
		kind    core.ErrorKind
		lost    []string
		notices []string
	}{
		{"first scan", reads("listeners"), core.AccessReduced, "", nil, nil},
		{"sshd is lost", reads("listeners", "sshd"), core.AccessReduced, "", []string{"sshd"}, []string{"machine.access_reduced: 1 machine is read less well than before | web-01: no longer readable: sshd"}},
		{"still lost", reads("listeners", "sshd"), core.AccessReduced, "", []string{"sshd"}, nil},
		{"no connection", fails("connection refused"), core.AccessNone, core.ErrorOther, []string{"sshd"}, []string{"scan.failed: A scan of 1 machine failed | None of the machines could be checked.", "machine.unreachable: 1 machine could not be checked | web-01: Another problem"}},
		{"still none", fails("connection refused"), core.AccessNone, core.ErrorOther, []string{"sshd"}, []string{"scan.failed: A scan of 1 machine failed | None of the machines could be checked."}},
		{"everything is back", reads(), core.AccessFull, "", nil, nil},
	} {
		b.host(m, step.host)
		b.wait(time.Hour)
		b.scan(m)
		if a := b.read(m).Access; a.Level != step.level || a.ErrorKind != step.kind || !slices.Equal(a.Lost, step.lost) {
			t.Errorf("%s: %+v", step.name, a)
		}
		sameLines(t, step.name, b.notices.take(), append([]string{}, step.notices...))
		o := ask(b, func(r core.Reader) (core.AccessOverview, error) { return r.AccessOverview(bg) })
		if step.name == "sshd is lost" && (len(o.Groups) != 1 || o.Groups[0].Fact != "sshd" || len(o.Unreadable) != 1 || o.Unreadable[0].Fact != "listeners") {
			t.Errorf("the overview: %+v", o)
		}
	}
}

// TestVerdictsInTheLog: the log uses the words of the lists. What only the version
// says is "exposed by version" there too.
func TestVerdictsInTheLog(t *testing.T) {
	change := func(id string, origin core.Origin, before *core.FindingSnapshot, now model.Verdict) core.FindingChange {
		return core.FindingChange{Finding: core.Finding{DetectionID: id, Origin: origin, State: core.FindingOpen, Verdict: now}, Events: []core.FindingEvent{{Before: before}}}
	}
	got := verdictChanges([]core.FindingChange{
		change("CVE-2", core.OriginFeed, nil, model.VerdictExposed), change("CVE-1", core.OriginDetection, nil, model.VerdictExposed),
		change("CVE-3", core.OriginFeed, &core.FindingSnapshot{State: core.FindingOpen, Verdict: model.VerdictExposed}, model.VerdictVersionUnknown),
		change("CVE-4", core.OriginFeed, &core.FindingSnapshot{State: core.FindingOpen, Verdict: model.VerdictExposed}, model.VerdictExposed),
	})
	want := []runlog.Change{{ID: "CVE-1", Was: core.LogNotFound, Now: "exposed"}, {ID: "CVE-2", Was: core.LogNotFound, Now: "exposed_by_version"}, {ID: "CVE-3", Was: "exposed_by_version", Now: "version_unknown"}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestScanChanges: what a scan changed can be listed, and nothing of the scans
// before and after it.
func TestScanChanges(t *testing.T) {
	b := newBench(t)
	b.start()
	one, two := b.machine("a"), b.machine("b")
	b.host(one, finds(result("CVE-1", model.VerdictExposed), result("CVE-2", model.VerdictExposed)))
	b.host(two, finds(result("CVE-1", model.VerdictExposed)))
	first := b.scan(one, two)
	b.wait(time.Hour)
	b.host(one, finds(result("CVE-1", model.VerdictAffectedNotExposed)))
	b.host(two, finds(result("CVE-1", model.VerdictExposed), result("CVE-3", model.VerdictExposed)))
	second := b.scan(one, two)
	b.wait(time.Hour)
	third := b.scan(one, two)
	for id, want := range map[string]map[core.EventKind]int{
		first.ID:  {core.EventOpened: 3},
		second.ID: {core.EventOpened: 1, core.EventResolved: 1, core.EventChanged: 1},
		third.ID:  {},
	} {
		c, err := b.scans.Changes(bg, viewer, id, nil, core.Page{})
		no(t, err)
		n := 0
		for _, x := range c.Counts {
			n += x
		}
		if !reflect.DeepEqual(c.Counts, want) || len(c.List.Items) != n {
			t.Errorf("got %v and %d rows, want %v", c.Counts, len(c.List.Items), want)
		}
	}
	c, err := b.scans.Changes(bg, viewer, second.ID, []core.EventKind{core.EventResolved}, core.Page{})
	if err != nil || len(c.List.Items) != 1 || len(c.Counts) != 3 || c.List.Items[0].Finding.DetectionID != "CVE-2" || c.List.Items[0].Event.After.InstalledVersion != "1.0" {
		t.Errorf("%+v, %v", c, err)
	}
	_, err = b.scans.Changes(bg, viewer, second.ID, []core.EventKind{"eaten"}, core.Page{})
	wantError(t, err, core.CodeInvalid)
	_, err = b.scans.Changes(bg, viewer, core.NewID(), nil, core.Page{})
	wantError(t, err, core.CodeNotFound)
}

// TestAccessCheck: a check of many machines makes no finding, is not the last
// good scan, and what only the check asks for does not count as lost.
func TestAccessCheck(t *testing.T) {
	facts := map[string]func() (*model.Facts, error){}
	b := newBench(t, func(b *bench, o *Options) {
		o.facts = func(_ context.Context, target string, dets []*model.Detection, _ scan.Options) (*model.Facts, error) {
			if len(dets) != 3 {
				t.Errorf("the check asks for the facts of %d detections", len(dets))
			}
			return facts[target]()
		}
	})
	b.start()
	good, gone, empty := b.machine("a"), b.machine("b"), b.machine("c")
	b.host(good, finds(result("CVE-1", model.VerdictExposed)))
	first := b.scan(good, gone, empty)
	b.notices.take()
	facts[good.Target] = func() (*model.Facts, error) {
		return &model.Facts{OS: &model.OSFact{ID: "debian"}, Pkg: map[string]model.PkgFact{}, SSHD: map[string]string{}, Unknown: []model.UnknownFact{{Path: "kv./etc/x", Reason: "permission denied"}}}, nil
	}
	facts[gone.Target] = func() (*model.Facts, error) { return nil, errors.New("connection refused") }
	facts[empty.Target] = func() (*model.Facts, error) {
		return &model.Facts{Unknown: []model.UnknownFact{{Path: "os", Reason: "/etc/os-release does not exist"}, {Path: "pkg", Reason: "x"}}}, nil
	}
	b.wait(time.Hour)
	s, err := b.scans.Start(bg, operator, core.NewScan{Kind: core.KindAccess, MachineIDs: []string{good.ID, gone.ID, empty.ID}})
	no(t, err)
	if s = b.done(s.ID); s.State != core.ScanCompletedWithErrors || s.HasReport || s.Counts.Total() != 0 || s.MachinesFailed != 2 {
		t.Errorf("%+v", s)
	}
	r := ask(b, func(r core.Reader) (core.AccessResult, error) { return r.AccessResult(bg, good.ID) })
	if len(r.Unknown) != 1 || len(r.Needed) != 0 || r.Error != "" || r.ContentVersion != 1 || !r.CheckedAt.Equal(start.Add(time.Hour)) {
		t.Errorf("the result: %+v", r)
	}
	m := b.read(good)
	if m.Access.Level != core.AccessFull || len(m.Access.Lost) != 0 || !m.LastScanAt.Equal(start) || m.LastError != "" {
		t.Errorf("good: %+v", m)
	}
	if m = b.read(gone); m.Access.Level != core.AccessNone || m.LastError != "" || !m.LastGoodScanAt.Equal(start) {
		t.Errorf("gone: %+v", m)
	}
	if m = b.read(empty); m.Access.ErrorKind != core.ErrorPlatform {
		t.Errorf("empty: %+v", m.Access)
	}
	if f := b.findings(good)["CVE-1"]; f.Status != core.FindingOpen || f.LastScanID != first.ID {
		t.Errorf("the finding: %+v", f)
	}
	if g := ask(b, func(r core.Reader) (*core.GoodScan, error) { return r.LastGoodScan(bg, good.ID) }); g.ScanID != first.ID {
		t.Error("the access check counts as a scan")
	}
}

// TestNotices: one message for a scan, whatever the number of machines, and
// nothing about what an exception covers or what was known before.
func TestNotices(t *testing.T) {
	b := newBench(t)
	b.start()
	var ms []core.Machine
	for i := range 23 {
		ms = append(ms, b.machine(fmt.Sprintf("m%02d", i)))
	}
	kev := result("CVE-2", model.VerdictAffectedExposureUnknown)
	kev.KEV = true
	safe := result("CVE-3", model.VerdictAffectedNotExposed)
	safe.KEV = true
	for _, m := range ms {
		b.host(m, finds(result("CVE-1", model.VerdictExposed)))
	}
	b.host(ms[0], finds(result("CVE-1", model.VerdictExposed), kev, safe))
	b.scan(ms...)
	n := b.notices.take()
	if len(n) != 2 || n[0] != "finding.known_exploited: 1 new known exploited finding on 1 machine | m00: 1 (CVE-2)" {
		t.Fatalf("notices:\n%s", strings.Join(n, "\n"))
	}
	if !strings.HasPrefix(n[1], "finding.exposed: 23 new exposed findings on 23 machines | m00: 1 (CVE-1) | m01:") || !strings.HasSuffix(n[1], "| m19: 1 (CVE-1) | and 3 more") {
		t.Errorf("exposed: %s", n[1])
	}
	b.wait(time.Hour)
	b.scan(ms...)
	sameLines(t, "the same again", b.notices.take(), []string{})

	// An exception for all machines covers what opens later. Nobody is told.
	exceptions := core.NewExceptionService(b.store, b.notices, b.time)
	b.host(ms[1], finds(result("CVE-1", model.VerdictExposed), result("CVE-3", model.VerdictExposed)))
	b.wait(time.Hour)
	b.scan(ms[1])
	b.notices.take()
	_, _, err := exceptions.Create(bg, operator, core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeAll, DetectionID: "CVE-3", Reason: "r", ExpiresAt: b.time().Add(24 * time.Hour)})
	no(t, err)
	b.host(ms[2], finds(result("CVE-1", model.VerdictExposed), result("CVE-3", model.VerdictExposed)))
	b.wait(time.Hour)
	b.scan(ms[2])
	sameLines(t, "covered by an exception", b.notices.take(), []string{})
	if f := b.findings(ms[2])["CVE-3"]; f.Status != core.FindingAccepted {
		t.Errorf("the finding: %+v", f)
	}
	// It comes back when it was fixed and is found again, and when it gets
	// worse.
	b.host(ms[3], finds())
	b.host(ms[4], finds(result("CVE-1", model.VerdictAffectedNotExposed)))
	b.wait(time.Hour)
	b.scan(ms[3], ms[4])
	sameLines(t, "fixed and better", b.notices.take(), []string{})
	b.host(ms[3], finds(result("CVE-1", model.VerdictExposed)))
	b.host(ms[4], finds(result("CVE-1", model.VerdictExposed)))
	b.wait(time.Hour)
	b.scan(ms[3], ms[4])
	sameLines(t, "back again and worse", b.notices.take(), []string{"finding.exposed: 2 new exposed findings on 2 machines | m03: 1 (CVE-1) | m04: 1 (CVE-1)"})

	// A change of something that was exposed and known to be exploited before.
	b.host(ms[5], finds(result("CVE-1", model.VerdictExposed), kev))
	b.wait(time.Hour)
	b.scan(ms[5])
	b.notices.take()
	other, otherKEV := result("CVE-1", model.VerdictExposed), result("CVE-2", model.VerdictAffectedExposureUnknown)
	other.InstalledVersion, otherKEV.InstalledVersion, otherKEV.KEV = "1.1", "1.1", true
	b.host(ms[5], finds(other, otherKEV))
	b.wait(time.Hour)
	b.scan(ms[5])
	if h := b.history(b.findings(ms[5])["CVE-1"]); !strings.HasSuffix(h, "changed by machine") {
		t.Fatalf("nothing has changed: %s", h)
	}
	sameLines(t, "another version, still exposed", b.notices.take(), []string{})

	// A console without notifications stores its results as well.
	b.notices.fail(core.NotImplemented("Notifier"))
	b.host(ms[3], finds())
	b.wait(time.Hour)
	b.scan(ms[3])
	b.host(ms[3], finds(result("CVE-1", model.VerdictExposed)))
	if s := b.scan(ms[3]); s.State != core.ScanCompleted || s.NewExposed != 1 {
		t.Errorf("without notifications: %+v", s)
	}
}

// TestExposedByVersion: what version data alone calls exposed is counted
// apart, and nobody is told of it unless it is known to be exploited
// (decision U1).
func TestExposedByVersion(t *testing.T) {
	b := newBench(t)
	b.content.load(bg)
	close(b.content.loaded)
	m := b.machine("a")
	s := b.queue(m)
	var claimed core.ScanTarget
	b.update(func(tx core.Tx) (err error) { claimed, _, err = tx.ClaimScanTarget(bg, b.time()); return err })
	r := &run{content: b.content.active.Load(), running: map[int]*job{}}
	b.host(m, finds(result("CVE-1", model.VerdictExposed), result("CVE-2", model.VerdictExposed), result("CVE-3", model.VerdictExposed)))
	out := b.engine.scan(bg, r.content, &job{}, s, m)
	for i := range out.results {
		if id := out.results[i].DetectionID; id != "CVE-1" {
			out.results[i].Origin, out.results[i].ApprovedBy = core.OriginFeed, "somebody"
			out.results[i].Finding.KEV = id == "CVE-3"
		}
	}
	no(t, b.engine.store(bg, r, s, claimed, out))
	x := b.targets(s.ID)[0]
	if x.Counts.Exposed != 3 || x.ByVersion != 2 || x.Mark() != core.MarkExposed {
		t.Errorf("%+v", x)
	}
	if want := (core.NewFindings{Exposed: 2, KEV: 1, ExposedIn: []string{"CVE-1", "CVE-3"}, KEVIn: []string{"CVE-3"}}); !reflect.DeepEqual(x.New, want) {
		t.Errorf("new: %+v, want %+v", x.New, want)
	}
	if s = ask(b, func(r core.Reader) (core.Scan, error) { return r.Scan(bg, s.ID) }); s.ByVersion != 2 || s.NewExposed != 2 || s.NewKEV != 1 {
		t.Errorf("%+v", s)
	}
	if f := b.findings(m)["CVE-2"]; f.Shown() != core.ExposedByVersion || f.ApprovedBy != "somebody" {
		t.Errorf("%+v", f)
	}
}

// TestReportedFixedDuringTheScan: a scan that began before somebody reported
// the fix cannot have seen it. The next one can.
func TestReportedFixedDuringTheScan(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("a")
	exposed := finds(result("CVE-1", model.VerdictExposed))
	b.host(m, exposed)
	b.scan(m)
	b.wait(time.Hour)
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		b.wait(time.Minute)
		done := core.WorkReportedFixed
		if _, err := core.NewFindingService(b.store, b.engine, nil, b.time).Change(bg, operator, core.FindingSelection{IDs: []string{b.findings(m)["CVE-1"].ID}}, core.WorkChange{State: &done}); err != nil {
			t.Error(err)
		}
		b.wait(time.Minute)
		return exposed(ctx, set, o)
	})
	b.scan(m)
	if f := b.findings(m)["CVE-1"]; f.Work.State != core.WorkReportedFixed {
		t.Errorf("a scan that began before the report says %s", f.Work.State)
	}
	b.host(m, exposed)
	b.wait(time.Hour)
	b.scan(m)
	if f := b.findings(m)["CVE-1"]; f.Work.State != core.WorkInProgress || !strings.HasSuffix(b.history(f), "not_fixed by machine") {
		t.Errorf("the next scan still finds it: %s, %s", f.Work.State, b.history(f))
	}
}

// TestDeletedDuringTheScan: the result of a machine that is gone is dropped,
// and the scan ends.
func TestDeletedDuringTheScan(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 1 })
	b.start()
	m, next := b.machine("a"), b.machine("b")
	began, release := make(chan struct{}), make(chan struct{})
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		close(began)
		<-release
		return finds(result("CVE-1", model.VerdictExposed))(ctx, set, o)
	})
	s := b.queue(m, next)
	<-began
	b.update(func(tx core.Tx) error {
		return errors.Join(tx.RemoveMachine(bg, m.ID, operator.Actor(), b.time()), tx.RemoveMachine(bg, next.ID, operator.Actor(), b.time()))
	})
	close(release)
	if s = b.done(s.ID); s.State != core.ScanCancelled || s.Error == "" || s.HasReport {
		t.Errorf("%+v", s)
	}
	for _, x := range b.targets(s.ID) {
		if x.State != core.TargetCancelled || !strings.Contains(x.Error, "deleted") {
			t.Errorf("%+v", x)
		}
	}
	if len(b.findings(m)) != 0 {
		t.Error("a deleted machine got findings")
	}
}

// badStore fails some updates.
type badStore struct {
	core.Store
	mu    sync.Mutex
	fails int // the next updates that fail, -1 for all
	why   error
}

func (s *badStore) set(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails = n
}

func (s *badStore) Update(ctx context.Context, f func(core.Tx) error) error {
	s.mu.Lock()
	fail := s.fails != 0
	if s.fails > 0 {
		s.fails--
	}
	s.mu.Unlock()
	if fail {
		return s.why
	}
	return s.Store.Update(ctx, f)
}

// TestBusyDatabase: a result waits until it can be stored. It is not lost, and
// it does not count as a failure of the machine.
func TestBusyDatabase(t *testing.T) {
	var bad *badStore
	b := newBench(t, func(b *bench, o *Options) {
		bad = &badStore{Store: b.store, why: &core.Error{Code: core.CodeUnavailable, Message: "The database is busy."}}
		o.Store = bad
	})
	bad.set(3) // also what was left over cannot be marked at first
	b.start()
	m := b.machine("a")
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		bad.set(4)
		return finds(result("CVE-1", model.VerdictExposed))(ctx, set, o)
	})
	b.until("the engine takes the queue", func() bool { bad.mu.Lock(); defer bad.mu.Unlock(); return bad.fails == 0 })
	if s := b.scan(m); s.State != core.ScanCompleted || b.findings(m)["CVE-1"].Status != core.FindingOpen {
		t.Errorf("%+v", s)
	}
}

// TestResultThatCannotBeStored: when only this result breaks something, the
// machine gets an error, and the engine goes on.
func TestResultThatCannotBeStored(t *testing.T) {
	var picky *pickyStore
	b := newBench(t, func(b *bench, o *Options) {
		picky = &pickyStore{Store: b.store}
		o.Store = picky
	})
	b.start()
	m := b.machine("a")
	b.host(m, finds(result("CVE-1", model.VerdictExposed)))
	b.scan(m)
	b.host(m, finds())
	picky.on.Store(true)
	b.wait(time.Hour)
	s := b.scan(m)
	if s.State != core.ScanFailed || !strings.Contains(b.targets(s.ID)[0].Error, "could not be stored") {
		t.Fatalf("%+v, %+v", s, b.targets(s.ID)[0])
	}
	if f := b.findings(m)["CVE-1"]; f.Status != core.FindingOpen || f.Priority != model.LevelHigh {
		t.Errorf("the finding: %+v", f)
	}
	picky.on.Store(false)
	if s = b.scan(m); s.State != core.ScanCompleted {
		t.Errorf("the next scan: %+v", s)
	}
}

// pickyStore refuses to store findings.
type pickyStore struct {
	core.Store
	on atomic.Bool
}

type pickyTx struct{ core.Tx }

func (pickyTx) SaveFindings(context.Context, []core.FindingChange, core.Actor) error {
	return errors.New("a constraint of the database")
}

func (s *pickyStore) Update(ctx context.Context, f func(core.Tx) error) error {
	return s.Store.Update(ctx, func(tx core.Tx) error {
		if s.on.Load() {
			tx = pickyTx{tx}
		}
		return f(tx)
	})
}

// TestCloseFails: when the end of a scan cannot be stored, it is tried again,
// and the notices are sent once.
func TestCloseFails(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("a")
	b.host(m, finds(result("CVE-1", model.VerdictExposed)))
	b.notices.fail(errors.New("the notice could not be written"))
	s := b.queue(m)
	b.until("a try fails", func() bool { b.notices.mu.Lock(); defer b.notices.mu.Unlock(); return b.notices.failed > 0 })
	if x := ask(b, func(r core.Reader) (core.Scan, error) { return r.Scan(bg, s.ID) }); x.State != core.ScanRunning || x.HasReport {
		t.Errorf("a part of the end was stored: %+v", x)
	}
	// Somebody wakes the engine all the time. The pauses grow all the same,
	// because the report is made again for each try.
	for range 100 {
		b.engine.Wake()
		time.Sleep(3 * time.Millisecond)
	}
	b.notices.mu.Lock()
	if n := b.notices.failed; n > 15 {
		t.Errorf("%d tries in 300 ms", n)
	}
	b.notices.mu.Unlock()
	b.notices.fail(nil)
	b.untilWithin(10*time.Second, "the scan ends", func() bool {
		b.engine.Wake()
		return ask(b, func(r core.Reader) (core.Scan, error) { return r.Scan(bg, s.ID) }).State.Ended()
	})
	b.done(s.ID)
	sameLines(t, "notices", b.notices.take(), []string{"finding.exposed: 1 new exposed finding on 1 machine | a: 1 (CVE-1)"})
}

// TestLostMachineInTheQueue: a place in the queue without a machine does not
// hold up the ones behind it.
func TestLostMachineInTheQueue(t *testing.T) {
	b := newBench(t)
	b.start()
	good := b.machine("b")
	var s core.Scan
	b.update(func(tx core.Tx) error {
		s = core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: operator.Actor(), State: core.ScanQueued, CreatedAt: b.time()}
		return tx.InsertScan(bg, s, []core.ScanTarget{{Machine: core.MachineRef{Name: "gone"}, Target: "rootfs:/mnt/gone", State: core.TargetQueued}, {Position: 1, Machine: good.Ref(), Target: good.Target, State: core.TargetQueued}})
	})
	b.engine.Wake()
	if s = b.done(s.ID); s.State != core.ScanCompleted {
		t.Errorf("%+v", s)
	}
	if x := b.targets(s.ID)[0]; x.State != core.TargetCancelled {
		t.Errorf("%+v", x)
	}
}

// TestSwitchedOffInTheQueue: a machine that somebody switches off while it waits
// for its turn is not contacted any more, and the others are.
func TestSwitchedOffInTheQueue(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 1 })
	b.start()
	first, off, last := b.machine("a"), b.machine("b"), b.machine("c")
	began, release := make(chan struct{}), make(chan struct{})
	b.host(first, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		close(began)
		<-release
		return clean(ctx, set, o)
	})
	s := b.queue(first, off, last)
	<-began
	off.Enabled = false
	b.update(func(tx core.Tx) error { return tx.UpdateMachine(bg, off, operator.Actor(), b.time()) })
	close(release)
	if s = b.done(s.ID); s.State != core.ScanCompleted || s.MachinesFailed != 0 {
		t.Errorf("the scan: %+v", s)
	}
	b.mu.Lock()
	scanned := slices.Clone(b.scanned)
	b.mu.Unlock()
	if !slices.Equal(scanned, []string{first.Target, last.Target}) {
		t.Errorf("these machines were contacted: %v", scanned)
	}
	if x := b.targets(s.ID)[1]; x.State != core.TargetCancelled || x.Error != "The machine was switched off before its turn." {
		t.Errorf("its line in the scan: %+v", x)
	}
	if m := b.read(off); m.LastError != "" || !m.LastGoodScanAt.IsZero() {
		t.Errorf("the machine: %+v", m)
	}
}
