package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestKeeper: what is past its retention time goes, and says so in the audit
// log. Findings stay.
func TestKeeper(t *testing.T) {
	b := newBench(t)
	b.start()
	m, gone := b.machine("web-01"), b.machine("old-01")
	b.host(m, finds(result("CVE-1", model.VerdictExposed)))
	old := b.scan(m, gone)
	b.update(func(tx core.Tx) error {
		return tx.RemoveMachine(bg, gone.ID, operator.Actor(), b.time())
	})
	b.wait(10 * 24 * time.Hour)
	fresh := b.scan(m)
	exceptions := core.NewExceptionService(b.store, b.notices, b.time)
	k := NewKeeper(KeeperOptions{Store: b.store, Exceptions: exceptions, Log: testLog(t), Now: b.time, ScanReports: 15 * 24 * time.Hour, Audit: 12 * 24 * time.Hour})
	no(t, k.purge(bg))
	has := func(id string) bool {
		return ask(b, func(r core.Reader) (core.Scan, error) { return r.Scan(bg, id) }).HasReport
	}
	if !has(old.ID) || !has(fresh.ID) {
		t.Error("a report went before its time")
	}
	purged := func() []core.AuditEntry {
		return ask(b, func(r core.Reader) (core.List[core.AuditEntry], error) {
			return r.AuditEntries(bg, core.AuditFilter{Action: core.ActionPurge}, core.Page{})
		}).Items
	}
	if n := purged(); len(n) != 0 {
		t.Errorf("nothing was deleted and the audit log says %+v", n)
	}
	b.wait(6 * 24 * time.Hour)
	b.evenly()
	no(t, k.purge(bg))
	if has(old.ID) || !has(fresh.ID) {
		t.Error("the old report is there, or the new one is not")
	}
	if ask(b, func(r core.Reader) (core.Scan, error) { return r.Scan(bg, old.ID) }).State == "" {
		t.Error("the scan went with its report")
	}
	if f := b.findings(m)["CVE-1"]; f.Status != core.FindingOpen {
		t.Errorf("the finding: %+v", f)
	}
	if err := b.store.View(bg, func(r core.Reader) error { _, err := r.Machine(bg, gone.ID); return err }); err == nil {
		t.Error("the deleted machine is still there")
	}
	var what []string
	for _, e := range purged() {
		what = append(what, e.Object.Name+" "+e.Details["number"])
	}
	if got := strings.Join(what, ", "); got != "entries of the audit log 1, logs of scans 1, deleted machines 1, scan reports 1" {
		t.Errorf("the audit log says %q", got)
	}

	// Without a retention time nothing is deleted.
	k = NewKeeper(KeeperOptions{Store: b.store, Exceptions: exceptions, Now: b.time})
	b.wait(10 * 365 * 24 * time.Hour)
	b.evenly()
	no(t, k.purge(bg))
	if !has(fresh.ID) {
		t.Error("a retention time of zero deletes everything")
	}

	ctx, cancel := context.WithCancel(bg)
	done := make(chan error)
	go func() { done <- k.Run(ctx) }()
	b.until("the first sweep", func() bool {
		return b.store.View(bg, func(r core.Reader) error { _, err := r.Setting(bg, "exceptions.ends_told"); return err }) == nil
	})
	cancel()
	no(t, <-done)
}

// TestTheChartKnowsWhenAnExceptionEnds: the headline counts a finding as open from
// the second on in which its exception ends, and the chart reads the history. The
// next sweep could be ten minutes away.
func TestTheChartKnowsWhenAnExceptionEnds(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("web-01")
	b.host(m, finds(result("CVE-1", model.VerdictExposed)))
	b.scan(m)
	exceptions := core.NewExceptionService(b.store, b.notices, b.time)
	exposed := func() int {
		day := core.DayOf(b.time())
		points := ask(b, func(r core.Reader) ([]core.TrendPoint, error) {
			return r.Trend(bg, core.SpanFilter{Verdicts: []model.Verdict{model.VerdictExposed}}, day, day, core.FreshDays)
		})
		return points[0].Total()
	}
	_, _, err := exceptions.Create(bg, operator, core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: core.FindingSelection{IDs: []string{b.findings(m)["CVE-1"].ID}},
		Reason: "Until the weekend", ExpiresAt: b.time().Add(300 * time.Millisecond)})
	no(t, err)
	if n := exposed(); n != 0 {
		t.Fatalf("%d are exposed under an exception", n)
	}
	k := NewKeeper(KeeperOptions{Store: b.store, Exceptions: exceptions, Log: testLog(t), Now: b.time})
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error)
	go func() { done <- k.Run(ctx) }()
	b.until("the first sweep", func() bool {
		return b.store.View(bg, func(r core.Reader) error { _, err := r.Setting(bg, "exceptions.ends_told"); return err }) == nil
	})
	time.Sleep(100 * time.Millisecond) // it looks for the next end
	b.wait(time.Second)
	b.untilWithin(20*time.Second, "the end of the exception in the chart", func() bool { return exposed() == 1 })
	cancel()
	no(t, <-done)
}

// What the dashboard shows about the past is computed as soon as the console runs.
func TestKeeperWarmsTheDashboard(t *testing.T) {
	b := newBench(t)
	ctx, stop := context.WithCancel(bg)
	warm := make(chan struct{}, 1)
	k := NewKeeper(KeeperOptions{Store: b.store, Exceptions: core.NewExceptionService(b.store, b.notices, b.time), Log: testLog(t), Now: b.time, Warm: func(context.Context) error { warm <- struct{}{}; return nil }})
	done := make(chan error, 1)
	go func() { done <- k.Run(ctx) }()
	select {
	case <-warm:
	case <-time.After(time.Minute):
		t.Error("nobody has computed it")
	}
	stop()
	no(t, <-done)
}
