package engine

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// withGate gives a bench a gate, as the wiring does.
func withGate(gate *core.Gate) func(*bench, *Options) {
	return func(b *bench, o *Options) { o.Gate, o.MachinesAtOnce = gate, 2 }
}

func newGate() *core.Gate { return core.NewDialer(core.NetworkPolicy{}).Gate() }

// TestStopEndsTheMachines: the machines that are being read end without a
// change, those that wait do not start, and nothing starts at the end.
func TestStopEndsTheMachines(t *testing.T) {
	gate := newGate()
	b := newBench(t, withGate(gate))
	b.scans.SetStop(core.StopOptions{Gate: gate})
	b.start()
	var ms, before []core.Machine
	for _, name := range []string{"a", "b", "c", "d"} {
		m := b.machine(name)
		b.host(m, finds(result("CVE-1", model.VerdictExposed)))
		ms = append(ms, m)
	}
	b.scan(ms...)
	b.notices.take()
	for _, m := range ms {
		before = append(before, b.read(m))
	}
	began := make(chan struct{}, 4)
	for _, m := range ms {
		b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
			began <- struct{}{}
			<-ctx.Done()
			return answer{err: "the connection was lost"} // what a closed connection looks like
		})
	}
	b.wait(time.Hour)
	s := b.queue(ms...)
	<-began
	<-began
	_, err := b.scans.StopAll(bg, operator, "storage alarm")
	no(t, err)
	if s = b.done(s.ID); s.State != core.ScanCancelled || s.MachinesFailed != 0 {
		t.Errorf("the scan: %+v", s)
	}
	same := func(when string) {
		t.Helper()
		for i, m := range ms {
			if got := b.read(m); !reflect.DeepEqual(got, before[i]) {
				t.Errorf("%s, the machine changed:\n%+v\n%+v", when, got, before[i])
			}
			if f := b.findings(m)["CVE-1"]; f.Status != core.FindingOpen || f.NotChecked {
				t.Errorf("%s, the finding on %s: %+v", when, m.Name, f)
			}
		}
	}
	same("after the stop")
	for _, x := range b.targets(s.ID) {
		if x.State != core.TargetCancelled || x.Error != "" {
			t.Errorf("a machine of the scan: %+v", x)
		}
	}
	sameLines(t, "notices", b.notices.take(), []string{})

	// A person who checks the access of one machine gets the reason, and the
	// machine does not look as if it did not answer.
	if r, err := b.engine.CheckAccess(bg, ms[0]); !errors.Is(err, core.ErrStopped) || r.Error != "" {
		t.Errorf("an access check: %+v, %v", r, err)
	}
	_, err = b.scans.GoOn(bg, operator)
	no(t, err)
	b.engine.Wake()
	time.Sleep(50 * time.Millisecond)
	if len(began) != 0 {
		t.Error("a machine was contacted when the stop was lifted")
	}
	same("after the end of the stop")
	for _, m := range ms {
		b.host(m, clean)
	}
	rest, err := b.scans.Start(bg, operator, core.NewScan{NotCheckedBy: s.ID})
	no(t, err)
	if rest = b.done(rest.ID); rest.Machines != 4 || rest.State != core.ScanCompleted {
		t.Errorf("the rest: %+v", rest)
	}
}

// TestStopWithoutTheStore: the database cannot be written, so the scan is
// still in it and has machines that wait. None of them is contacted.
func TestStopWithoutTheStore(t *testing.T) {
	gate := newGate()
	b := newBench(t, withGate(gate))
	b.start()
	var ms []core.Machine
	began := make(chan struct{}, 4)
	for _, name := range []string{"a", "b", "c", "d"} {
		m := b.machine(name)
		b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
			began <- struct{}{}
			<-ctx.Done()
			return answer{err: "the connection was lost"}
		})
		ms = append(ms, m)
	}
	s := b.queue(ms...)
	<-began
	<-began
	gate.Close(core.Stop{Since: b.time(), By: operator.Actor(), Reason: "storage alarm", Unstored: true})
	b.until("the two machines are free", func() bool {
		n := ask(b, func(r core.Reader) (map[core.TargetState]int, error) { return r.CountScanTargets(bg, s.ID) })
		return n[core.TargetCancelled] == 2 && n[core.TargetQueued] == 2
	})
	b.engine.Wake()
	time.Sleep(50 * time.Millisecond)
	if len(began) != 0 {
		t.Error("a machine that waited was contacted")
	}
	if n := ask(b, func(r core.Reader) (map[core.TargetState]int, error) { return r.CountScanTargets(bg, s.ID) }); n[core.TargetQueued] != 2 {
		t.Errorf("the queue was worked off: %v", n)
	}
	for _, m := range ms {
		if x := b.read(m); !x.LastScanAt.Equal(m.LastScanAt) || x.LastError != "" || x.Access.Level != core.AccessUnknown {
			t.Errorf("a machine changed: %+v", x)
		}
	}
}

// TestStopInAnAccessCheck: the check that a stop ends is an error of the stop,
// also when that was lifted before the check came back.
func TestStopInAnAccessCheck(t *testing.T) {
	gate := newGate()
	b := newBench(t, withGate(gate), func(_ *bench, o *Options) {
		o.facts = func(ctx context.Context, _ string, _ []*model.Detection, _ scan.Options) (*model.Facts, error) {
			gate.Close(core.Stop{Reason: "storage alarm"})
			gate.Lift()
			return nil, errors.New("the connection was lost")
		}
	})
	b.content.load(bg)
	close(b.content.loaded)
	if r, err := b.engine.CheckAccess(bg, b.machine("a")); !errors.Is(err, core.ErrStopped) || r.Error != "" || r.ErrorKind != "" {
		t.Errorf("%+v, %v", r, err)
	}
}

// TestStopAndSchedules: a plan whose time comes during a stop is left out with
// the reason, once for each time, and runs at its next time after the end.
func TestStopAndSchedules(t *testing.T) {
	b, s := planner(t)
	b.scans.SetStop(core.StopOptions{Gate: newGate()})
	b.goTo(at(t, "2026-12-20T12:00:00Z"))
	x, err := s.Create(bg, operator, nightly(b.machine("web-01").ID))
	no(t, err)
	_, err = b.scans.StopAll(bg, operator, "storage alarm")
	no(t, err)
	b.goTo(at(t, "2026-12-21T01:30:00Z"))
	no(t, s.look(bg))
	no(t, s.look(bg))
	if n := len(b.queued(x.ID)); n != 0 {
		t.Errorf("%d scans of a plan wait during a stop", n)
	}
	x, err = s.Get(bg, operator, x.ID)
	no(t, err)
	if !strings.Contains(x.SkipReason, "Everything is stopped since 20 December 2026, 12:00 UTC by") || !strings.Contains(x.SkipReason, "storage alarm") || !x.LastRunAt.IsZero() || !x.NextRunAt.Equal(at(t, "2026-12-22T01:30:00Z")) {
		t.Errorf("the plan: %+v", x)
	}
	if _, err := s.RunNow(bg, operator, x.ID); !errors.Is(err, core.ErrStopped) {
		t.Errorf("a person starts the plan: %v", err)
	}
	b.goTo(at(t, "2026-12-21T09:00:00Z"))
	_, err = b.scans.GoOn(bg, operator)
	no(t, err)
	no(t, s.look(bg))
	if n := len(b.queued(x.ID)); n != 0 {
		t.Error("a plan starts when the stop is lifted")
	}
	b.goTo(at(t, "2026-12-22T01:30:00Z"))
	no(t, s.look(bg))
	if n := len(b.queued(x.ID)); n != 1 {
		t.Errorf("%d runs at the next time", n)
	}
}
