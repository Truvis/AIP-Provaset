package core_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// stopBench is a bench whose scans can be stopped.
type stopBench struct {
	*bench
	scans    *core.ScanService
	gate     *core.Gate
	searches int
}

func newStopBench(t *testing.T, change func(core.Store) core.Store) *stopBench {
	s := &stopBench{bench: newBench(t), gate: core.NewDialer(testNetworks).Gate()}
	var db core.Store = s.store
	if change != nil {
		db = change(db)
	}
	s.scans = core.NewScanService(db, s.engine, s.now)
	s.scans.SetStop(core.StopOptions{Gate: s.gate, EndSearch: func(context.Context, core.Principal) error { s.searches++; return nil }})
	return s
}

func (s *stopBench) stored() *core.Stop {
	s.t.Helper()
	return ask(s.bench, func(r core.Reader) (*core.Stop, error) { return core.StoredStop(bg, r) })
}

// TestStopAll: everything that runs or waits is cancelled with the stop in one
// transaction, nothing new gets into the queue, whoever asks, and nothing
// starts at the end.
func TestStopAll(t *testing.T) {
	s := newStopBench(t, nil)
	var all []string
	for _, name := range []string{"a", "b", "c", "d"} {
		all = append(all, s.machine(name).ID)
	}
	start := func(in core.NewScan) core.Scan {
		t.Helper()
		scan, err := s.scans.Start(bg, operator, in)
		no(t, err)
		return scan
	}
	ended := start(core.NewScan{MachineIDs: all[:1]})
	no(t, s.scans.Cancel(bg, operator, ended.ID))
	one := start(core.NewScan{MachineIDs: all})
	s.wait(time.Second)
	check := start(core.NewScan{Kind: core.KindAccess, MachineIDs: all[3:]})
	s.update(func(tx core.Tx) error { _, _, err := tx.ClaimScanTarget(bg, s.now()); return err })
	s.engine.cancelled = nil

	_, err := s.scans.StopAll(bg, viewer, "because")
	wantError(t, err, core.CodeForbidden)
	_, err = s.scans.GoOn(bg, viewer)
	wantError(t, err, core.CodeForbidden)
	_, err = s.scans.StopAll(bg, operator, " ")
	wantError(t, err, core.CodeInvalid, "Say in a few words why")
	_, err = s.scans.StopAll(bg, operator, strings.Repeat("\u00e4", core.MaxStopReason+1))
	wantError(t, err, core.CodeInvalid, "200 characters")
	_, err = s.scans.GoOn(bg, operator)
	wantError(t, err, core.CodeConflict, "Nothing is stopped")
	if s.gate.Stopped() != nil || s.stored() != nil {
		t.Fatal("a refused stop stops something")
	}

	s.wait(time.Minute)
	began := time.Now()
	gone, cancel := context.WithCancel(bg)
	cancel() // the person has closed the page already
	stop, err := s.scans.StopAll(gone, operator, " storage alarm ")
	no(t, err)
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("a stop without an open connection took %s", took)
	}
	if stop.Unstored || stop.Reason != "storage alarm" || stop.By.Name != "otto" || !stop.Since.Equal(s.now()) {
		t.Errorf("the stop: %+v", stop)
	}
	if x := s.stored(); x == nil || x.Reason != "storage alarm" || !x.Since.Equal(s.now()) || x.By != operator.Actor() {
		t.Errorf("stored is %+v", x)
	}
	if got, err := s.scans.Stopped(bg, viewer); err != nil || got == nil || got.Unstored {
		t.Errorf("a viewer sees %+v, %v", got, err)
	}
	e := s.audited(operator, core.ActionScanStopAll)
	if e.Details["reason"] != "storage alarm" || e.Details["scans"] != "2" || e.Details["machines"] != "4" {
		t.Errorf("the entry: %+v", e.Details)
	}
	want := []string{one.ID, check.ID}
	slices.Sort(want)
	if slices.Sort(s.engine.cancelled); !slices.Equal(s.engine.cancelled, want) || s.searches != 1 {
		t.Errorf("the engine was told %v and the search %d times", s.engine.cancelled, s.searches)
	}
	for _, id := range want {
		if x, err := s.scans.Get(bg, viewer, id); err != nil || x.State != core.ScanCancelled || x.EndedBy.Name != "otto" || !x.FinishedAt.Equal(s.now()) {
			t.Errorf("a scan after the stop: %+v, %v", x, err)
		}
	}
	if x, _ := s.scans.Get(bg, viewer, ended.ID); !x.FinishedAt.Before(s.now()) {
		t.Errorf("a scan that had ended was changed: %+v", x)
	}

	// Nothing gets into the queue: a person, the API, check again, the check of
	// many, and the way that the scheduler takes.
	before := s.engine.woken
	token := operator
	token.Kind = core.KindToken
	machines := core.NewMachineService(core.MachineOptions{Store: s.store, Engine: s.engine, Now: s.now})
	for name, ask := range map[string]func() error{
		"a person": func() error { _, err := s.scans.Start(bg, operator, core.NewScan{All: true}); return err },
		"the API":  func() error { _, err := s.scans.Start(bg, token, core.NewScan{MachineIDs: all[:1]}); return err },
		"the rest": func() error { _, err := s.scans.Start(bg, operator, core.NewScan{NotCheckedBy: one.ID}); return err },
		"many": func() error {
			_, err := machines.CheckAccessMany(bg, operator, core.MachineSelection{IDs: all})
			return err
		},
		"scheduler": func() error {
			return s.store.Update(bg, func(tx core.Tx) error {
				_, err := core.QueueScan(bg, tx, core.System("scheduler"), s.now(), core.NewScan{All: true})
				return err
			})
		},
	} {
		err := ask()
		t.Run(name, func(t *testing.T) {
			wantError(t, err, core.CodeConflict, "Everything is stopped since", "by otto: storage alarm.")
		})
		if !errors.Is(err, core.ErrStopped) {
			t.Errorf("%s: the cause is lost: %v", name, err)
		}
	}
	if s.engine.woken != before {
		t.Error("the engine was woken while everything is stopped")
	}
	again, err := s.scans.StopAll(bg, admin, "me too")
	wantError(t, err, core.CodeConflict, "storage alarm")
	if again.Reason != "storage alarm" || s.stored().By != operator.Actor() {
		t.Error("a second stop has taken the place of the first")
	}

	s.wait(time.Hour)
	lifted, err := s.scans.GoOn(bg, admin)
	no(t, err)
	if lifted.Reason != "storage alarm" || s.gate.Stopped() != nil || s.stored() != nil {
		t.Errorf("after the end: %+v", lifted)
	}
	if e := s.audited(admin, core.ActionScanGoOn); e.Details["stopped_by"] != "otto" || e.Details["reason"] != "storage alarm" || e.Details["since"] == "" {
		t.Errorf("the entry: %+v", e.Details)
	}
	s.update(func(tx core.Tx) error {
		if x, ok, err := tx.ClaimScanTarget(bg, s.now()); ok || err != nil {
			t.Errorf("something waits after the end: %+v, %v", x, err)
		}
		return nil
	})
	if x := start(core.NewScan{NotCheckedBy: one.ID}); x.Machines != 3 { // the fourth still runs for this store
		t.Errorf("the rest has %d machines", x.Machines)
	}
}

// failsWhile is a store that cannot be written while broken is set.
type failsWhile struct {
	core.Store
	broken *bool
}

func (f failsWhile) Update(ctx context.Context, do func(core.Tx) error) error {
	if *f.broken {
		return commitFails{f.Store}.Update(ctx, do)
	}
	return f.Store.Update(ctx, do)
}

// TestStopThatIsNotStored: the gate stays closed, whatever the database does,
// and the person learns that a restart would open it.
func TestStopThatIsNotStored(t *testing.T) {
	broken := false
	s := newStopBench(t, func(db core.Store) core.Store { return failsWhile{db, &broken} })
	scan, err := s.scans.Start(bg, operator, core.NewScan{MachineIDs: []string{s.machine("a").ID}})
	no(t, err)
	broken = true
	stop, err := s.scans.StopAll(bg, operator, "storage alarm")
	no(t, err)
	if !stop.Unstored || s.gate.Stopped() == nil || !s.gate.Stopped().Unstored || s.stored() != nil || s.searches != 1 {
		t.Errorf("the stop: %+v, stored %+v, %d searches ended", stop, s.stored(), s.searches)
	}
	if _, err := s.scans.GoOn(bg, operator); err == nil || s.gate.Stopped() == nil {
		t.Errorf("a stop was lifted and nobody can read that: %v", err)
	}
	s.wait(time.Minute)
	broken = false
	stop, err = s.scans.StopAll(bg, admin, "again")
	no(t, err)
	if stop.Unstored || stop.Reason != "storage alarm" || stop.By.Name != "otto" || !stop.Since.Equal(s.now().Add(-time.Minute)) {
		t.Errorf("the second try: %+v", stop)
	}
	if x := s.stored(); x == nil || x.Reason != "storage alarm" || x.By.Name != "otto" {
		t.Errorf("stored is %+v", x)
	}
	if x, _ := s.scans.Get(bg, viewer, scan.ID); x.State != core.ScanCancelled {
		t.Errorf("the scan: %+v", x)
	}
	s.audited(admin, core.ActionScanStopAll)
	no3(s.scans.GoOn(bg, operator))(t)

	// What waits because the stop never got into the database does not start at
	// the end either.
	broken = true
	no3(s.scans.StopAll(bg, operator, "storage alarm"))(t)
	broken = false
	late, err := s.scans.Start(bg, operator, core.NewScan{All: true})
	no(t, err)
	no3(s.scans.GoOn(bg, operator))(t)
	if x, _ := s.scans.Get(bg, viewer, late.ID); x.State != core.ScanCancelled {
		t.Errorf("a scan starts at the end of a stop: %+v", x)
	}
}

// TestStopThatCannotBeRead: nobody knows that it was lifted, so it holds.
func TestStopThatCannotBeRead(t *testing.T) {
	s := newStopBench(t, nil)
	s.update(func(tx core.Tx) error {
		return tx.SetSetting(bg, core.Setting{Key: "scan.stop", Value: []byte(`"yes"`), UpdatedAt: s.now(), UpdatedBy: operator.Actor()})
	})
	if x := s.stored(); x == nil || !strings.Contains(x.Sentence(s.now()), "by otto: the stored reason cannot be read") {
		t.Errorf("%+v", x)
	}
}

// slowEngine is a machine that shows its key only when it is let go.
type slowEngine struct {
	*keyEngine
	began chan string
}

func (e *slowEngine) FetchHostKey(ctx context.Context, m core.Machine) (core.HostKey, error) {
	e.began <- m.Name
	<-ctx.Done()
	return core.HostKey{}, &core.Error{Code: core.CodeUnavailable, Message: "Nothing answers.", Err: ctx.Err()}
}

// TestStopAndHostKeys: a fetch that a stop ends says nothing about the machine.
// The worker asks nobody while everything is stopped, and tries the same
// machines after it.
func TestStopAndHostKeys(t *testing.T) {
	v := newInventory(t)
	gate := core.NewDialer(testNetworks).Gate()
	v.hostKeys.SetGate(gate)
	slow := &slowEngine{v.engine, make(chan string, 4)}
	v.hostKeys.SetEngine(slow)
	a, b := v.add("a", "10.0.0.1"), v.add("b", "10.0.0.2")
	round := make(chan error, 1)
	go func() { round <- core.Round(v.worker, bg, 0) }()
	person := make(chan error, 1)
	<-slow.began
	<-slow.began
	go func() { _, err := v.hostKeys.Fetch(bg, operator, a.ID); person <- err }()
	<-slow.began
	gate.Close(core.Stop{Since: v.now(), By: operator.Actor(), Reason: "storage alarm"})
	soon := func(ch chan error) error {
		t.Helper()
		select {
		case err := <-ch:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("a fetch goes on after the stop")
			return nil
		}
	}
	no(t, soon(round))
	wantError(t, soon(person), core.CodeConflict, "Everything is stopped")
	entries := len(v.audit())
	_, err := v.hostKeys.Fetch(bg, operator, b.ID)
	wantError(t, err, core.CodeConflict, "Everything is stopped")
	no(t, core.Round(v.worker, bg, 0))
	if len(slow.began) != 0 {
		t.Error("a machine was asked while everything is stopped")
	}
	for _, m := range []core.Machine{a, b} {
		if x := v.reload(m); x.Access.Level != core.AccessUnknown || x.Access.ErrorKind != "" || x.HostKey != core.HostKeyNone {
			t.Errorf("a stop has changed what is known of %s: %+v", m.Name, x.Access)
		}
	}
	if n := len(v.audit()); n != entries {
		t.Errorf("%d entries were added to the audit log", n-entries)
	}
	// c is imported during the stop, d after it. Lifting starts nothing: only d is
	// asked. The others are due after the usual hour, or when a person asks.
	c := v.add("c", "10.0.0.3")
	v.wait(time.Minute)
	no(t, core.Round(v.worker, bg, 0))
	gate.Lift()
	v.wait(time.Second)
	d := v.add("d", "10.0.0.4")
	v.hostKeys.SetEngine(v.engine)
	for _, m := range []core.Machine{a, c, d} {
		v.engine.show(m, newHostKey(t))
	}
	no(t, core.Round(v.worker, bg, 0))
	for m, want := range map[string]core.HostKeyStatus{a.ID: core.HostKeyNone, b.ID: core.HostKeyNone, c.ID: core.HostKeyNone, d.ID: core.HostKeyWaiting} {
		if x := v.reload(core.Machine{ID: m}); x.HostKey != want || x.Access.ErrorKind != "" {
			t.Errorf("right after the stop, %s: %s, %+v", x.Name, x.HostKey, x.Access)
		}
	}
	_, err = v.hostKeys.Fetch(bg, operator, c.ID)
	no(t, err)
	v.wait(time.Hour)
	no(t, core.Round(v.worker, bg, 0))
	if v.reload(a).HostKey != core.HostKeyWaiting || v.reload(b).Access.ErrorKind != core.ErrorUnreachable {
		t.Errorf("an hour after the stop: %+v and %+v", v.reload(a), v.reload(b).Access)
	}
}

// TestStopAndReview: a detection is not tried on a machine, and the log does
// not say that it was.
func TestStopAndReview(t *testing.T) {
	b := newBench(t)
	dir, _ := reviewDir(t)
	gate := core.NewDialer(testNetworks).Gate()
	s := core.NewReviewService(b.store, b.engine, core.ReviewOptions{Dir: dir, Now: b.now, Gate: gate, Lint: scan.Validate, Test: eval.RunTests})
	m := b.machine("web-01")
	stop := core.Stop{Since: b.now(), By: operator.Actor(), Reason: "storage alarm"}
	b.engine.facts = func(core.Machine, *model.Detection) (*model.Facts, error) {
		gate.Close(stop) // in the middle
		return nil, errors.New("the connection was lost")
	}
	_, err := s.Evaluate(bg, reviewer, "CVE-2024-6387", m.ID)
	wantError(t, err, core.CodeConflict, "Everything is stopped")
	n := len(b.audit())
	b.engine.facts = func(core.Machine, *model.Detection) (*model.Facts, error) {
		t.Error("the machine was read")
		return nil, errors.New("no")
	}
	_, err = s.Evaluate(bg, reviewer, "CVE-2024-6387", m.ID)
	wantError(t, err, core.CodeConflict, "Everything is stopped")
	if len(b.audit()) != n {
		t.Error("the audit log says that a detection was tried")
	}
}

// slowStoreFor makes every change wait, as a backup does that holds the
// database.
type slowStoreFor struct {
	core.Store
	wait time.Duration
}

func (s slowStoreFor) Update(ctx context.Context, do func(core.Tx) error) error {
	time.Sleep(s.wait)
	return s.Store.Update(ctx, do)
}

// TestStopDoesNotWait: a connection that nobody ends is closed within a second,
// although the database takes three to store the stop.
func TestStopDoesNotWait(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	no(t, err)
	defer ln.Close()
	ended := make(chan time.Time, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.Copy(io.Discard, c)
		ended <- time.Now()
	}()
	dialer := core.NewDialer(core.NetworkPolicy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	b := newBench(t)
	scans := core.NewScanService(slowStoreFor{b.store, 3 * time.Second}, b.engine, b.now)
	scans.SetStop(core.StopOptions{Gate: dialer.Gate()})
	conn, err := dialer.DialContext(bg, "tcp", ln.Addr().String())
	no(t, err)
	defer conn.Close()
	began := time.Now()
	stop, err := scans.StopAll(bg, operator, "storage alarm")
	no(t, err)
	select {
	case at := <-ended:
		if took := at.Sub(began); took > time.Second {
			t.Errorf("the connection was closed after %s", took)
		}
	case <-time.After(5 * time.Second):
		t.Error("the connection is open after the stop")
	}
	if stop.Unstored {
		t.Error("the stop was not stored")
	}
}
