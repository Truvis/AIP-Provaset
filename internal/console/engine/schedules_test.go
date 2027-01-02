package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/scan"
)

// planner is a bench with schedules. The engine does not run unless a test
// starts it: these tests are about what gets into the queue and when.
func planner(t *testing.T) (*bench, *Schedules) {
	b := newBench(t)
	return b, NewSchedules(ScheduleOptions{Store: b.store, Engine: b.engine, Notifier: b.notices, Log: testLog(t), Now: b.time})
}

func (b *bench) queued(schedule string) []core.Scan {
	b.t.Helper()
	return ask(b, func(r core.Reader) (core.List[core.Scan], error) {
		return r.Scans(bg, core.ScanFilter{ScheduleID: schedule}, core.Page{})
	}).Items
}

// finish ends the scans that wait, as if the engine had done them.
func (b *bench) finish() {
	b.t.Helper()
	b.update(func(tx core.Tx) error { _, err := tx.InterruptScans(bg, b.time()); return err })
}

func nightly(ids ...string) core.ScheduleInput {
	return core.ScheduleInput{Name: "Nightly", MachineIDs: ids, Enabled: true, Cadence: core.Cadence{Kind: core.CadenceDaily, Hour: 2, Minute: 30, Zone: "Europe/Berlin"}}
}

func at(t *testing.T, s string) time.Time {
	t.Helper()
	x, err := time.Parse(time.RFC3339, s)
	no(t, err)
	return x
}

func (b *bench) goTo(now time.Time) {
	b.mu.Lock()
	b.at = now
	b.mu.Unlock()
}

// TestScheduleRuns follows a daily schedule over the days on which the clocks
// of its zone change. It starts once a day, at the right moment.
func TestScheduleRuns(t *testing.T) {
	b, s := planner(t)
	b.goTo(at(t, "2026-03-27T12:00:00Z"))
	m := b.machine("web-01")
	x, err := s.Create(bg, operator, nightly(m.ID))
	no(t, err)
	var runs []string
	for now := b.time(); now.Before(at(t, "2026-03-31T00:00:00Z")); now = now.Add(5 * time.Minute) {
		b.goTo(now)
		before := len(b.queued(x.ID))
		no(t, s.look(bg))
		if scans := b.queued(x.ID); len(scans) > before {
			runs = append(runs, now.Format(time.RFC3339))
			if scans[0].Trigger != core.TriggerSchedule || scans[0].RequestedBy.Name != "scheduler" || !scans[0].StartBefore.IsZero() {
				t.Errorf("the scan: %+v", scans[0])
			}
			b.finish()
		}
	}
	// 02:30 does not exist on the 29th: the run is at 03:00 summer time.
	sameLines(t, "spring", runs, []string{"2026-03-28T01:30:00Z", "2026-03-29T01:00:00Z", "2026-03-30T00:30:00Z"})

	b.goTo(at(t, "2026-10-24T12:00:00Z"))
	no(t, s.look(bg))
	b.finish()
	runs = nil
	for now := b.time(); now.Before(at(t, "2026-10-27T00:00:00Z")); now = now.Add(5 * time.Minute) {
		b.goTo(now)
		before := len(b.queued(x.ID))
		no(t, s.look(bg))
		if len(b.queued(x.ID)) > before {
			runs = append(runs, now.Format(time.RFC3339))
			b.finish()
		}
	}
	// 02:30 comes twice on the 25th: the run is at the first one.
	sameLines(t, "autumn", runs, []string{"2026-10-25T00:30:00Z", "2026-10-26T01:30:00Z"})
}

// TestMissedRuns: a schedule that was missed while the console was down runs
// once, and not outside of its window.
func TestMissedRuns(t *testing.T) {
	b, s := planner(t)
	b.goTo(at(t, "2026-12-20T12:00:00Z"))
	m := b.machine("web-01")
	open, err := s.Create(bg, operator, nightly(m.ID))
	no(t, err)
	windowed := nightly(m.ID)
	windowed.Name, windowed.LatestStart = "Windowed", &core.TimeOfDay{Hour: 5}
	narrow, err := s.Create(bg, operator, windowed)
	no(t, err)

	// Down for four nights, and back at noon.
	b.goTo(at(t, "2026-12-24T11:00:00Z"))
	no(t, s.look(bg))
	no(t, s.look(bg))
	if n := len(b.queued(open.ID)); n != 1 {
		t.Errorf("%d runs for four missed nights, want 1", n)
	}
	if n := len(b.queued(narrow.ID)); n != 0 {
		t.Error("a run started at noon that may start until 05:00")
	}
	x, err := s.Get(bg, operator, narrow.ID)
	no(t, err)
	if x.SkipReason == "" || !x.SkippedAt.Equal(b.time()) || !x.NextRunAt.Equal(at(t, "2026-12-25T01:30:00Z")) || !x.LastRunAt.IsZero() {
		t.Errorf("the schedule that was left out: %+v", x)
	}
	if n := b.notices.take(); len(n) != 1 || !strings.HasPrefix(n[0], "schedule.cut_short: Windowed: no machine was scanned") {
		t.Errorf("notices: %q", n)
	}

	// Back at three in the night: the window is still open.
	b.finish()
	b.goTo(at(t, "2026-12-26T03:00:00Z"))
	no(t, s.look(bg))
	scans := b.queued(narrow.ID)
	if len(scans) != 1 || !scans[0].StartBefore.Equal(at(t, "2026-12-26T04:00:00Z")) {
		t.Errorf("in the window: %+v", scans)
	}
	if x, _ = s.Get(bg, operator, narrow.ID); x.SkipReason != "" || x.LastScanID != scans[0].ID || !x.LastRunAt.Equal(b.time()) {
		t.Errorf("after a run: %+v", x)
	}
}

// TestRunsDoNotOverlap: a schedule whose last scan is still going leaves a run
// out, and starts again when it is free.
func TestRunsDoNotOverlap(t *testing.T) {
	b, s := planner(t)
	m := b.machine("web-01")
	in := nightly(m.ID)
	in.Cadence = core.Cadence{Kind: core.CadenceHours, Hours: 1, Zone: "UTC"}
	x, err := s.Create(bg, operator, in)
	no(t, err)
	for hour := 1; hour <= 3; hour++ {
		b.goTo(start.Add(time.Duration(hour) * time.Hour))
		no(t, s.look(bg))
	}
	if n := len(b.queued(x.ID)); n != 1 {
		t.Errorf("%d scans of one schedule wait, want 1", n)
	}
	if x, _ = s.Get(bg, operator, x.ID); !strings.Contains(x.SkipReason, "had not ended") || !x.LastRunAt.Equal(start.Add(time.Hour)) {
		t.Errorf("%+v", x)
	}
	_, err = s.RunNow(bg, operator, x.ID)
	wantError(t, err, core.CodeConflict, "still running")
	b.finish()
	next := x.NextRunAt
	scan, err := s.RunNow(bg, operator, x.ID)
	if err != nil || scan.Trigger != core.TriggerManual || scan.ScheduleID != x.ID || !scan.StartBefore.IsZero() {
		t.Errorf("by hand: %+v, %v", scan, err)
	}
	if x, _ = s.Get(bg, operator, x.ID); !x.NextRunAt.Equal(next) {
		t.Errorf("a run by hand moved the next one from %s to %s", next, x.NextRunAt)
	}
	b.finish()
	b.goTo(start.Add(4 * time.Hour))
	no(t, s.look(bg))
	if n := len(b.queued(x.ID)); n != 3 {
		t.Errorf("%d scans, want 3", n)
	}
}

// TestScheduleChangedMeanwhile: a schedule that somebody has moved or switched
// off since it was found to be due does not start.
func TestScheduleChangedMeanwhile(t *testing.T) {
	b, s := planner(t)
	m := b.machine("web-01")
	x, err := s.Create(bg, operator, nightly(m.ID))
	no(t, err)
	late := x.NextRunAt.Add(time.Minute)
	in := nightly(m.ID)
	in.Enabled = false
	_, err = s.Update(bg, operator, x.ID, in)
	no(t, err)
	b.update(func(tx core.Tx) error { return s.start(bg, tx, x.ID, late) })
	in.Enabled = true
	_, err = s.Update(bg, operator, x.ID, in)
	no(t, err)
	b.update(func(tx core.Tx) error { return s.start(bg, tx, x.ID, b.time()) })
	if n := len(b.queued(x.ID)); n != 0 {
		t.Errorf("%d scans started", n)
	}
	b.update(func(tx core.Tx) error { return s.start(bg, tx, x.ID, late) })
	if n := len(b.queued(x.ID)); n != 1 {
		t.Errorf("%d scans started, want 1", n)
	}
}

// TestScheduleMachines: a tag and "all" mean the machines at the time of the
// run. A schedule without a machine leaves its run out, and the others run.
func TestScheduleMachines(t *testing.T) {
	b, s := planner(t)
	web := b.machine("web-01", "web")
	all, byTag, empty := nightly(), nightly(), nightly(web.ID)
	all.Name, all.All = "All", true
	byTag.Name, byTag.Tags = "Tag", []string{"web", " web ", ""}
	empty.Name = "Empty"
	var ids []string
	for _, in := range []core.ScheduleInput{empty, all, byTag} {
		x, err := s.Create(bg, operator, in)
		no(t, err)
		ids = append(ids, x.ID)
	}
	if x, _ := s.Get(bg, operator, ids[2]); !slices.Equal(x.Tags, []string{"web"}) {
		t.Errorf("the tags are %q", x.Tags)
	}
	b.update(func(tx core.Tx) error { return tx.RemoveMachine(bg, web.ID, operator.Actor(), b.time()) })
	b.machine("web-02", "web")
	b.machine("db-01")
	b.goTo(start.Add(24 * time.Hour))
	no(t, s.look(bg))
	if x, _ := s.Get(bg, operator, ids[0]); len(b.queued(ids[0])) != 0 || x.SkipReason == "" || !x.NextRunAt.After(b.time()) {
		t.Errorf("a schedule without a machine: %+v", x)
	}
	if n := b.queued(ids[1])[0].Machines; n != 2 {
		t.Errorf("all machines are %d, want 2", n)
	}
	if n := b.queued(ids[2])[0].Machines; n != 1 {
		t.Errorf("the tag has %d machines, want 1", n)
	}
}

func TestScheduleInput(t *testing.T) {
	b, s := planner(t)
	m := b.machine("web-01")
	for name, tt := range map[string]struct {
		change func(*core.ScheduleInput)
		code   core.Code
		field  string
	}{
		"no name":            {func(in *core.ScheduleInput) { in.Name = " " }, core.CodeInvalid, "name"},
		"a hidden character": {func(in *core.ScheduleInput) { in.Name = "a\u202eb" }, core.CodeInvalid, "name"},
		"no machine":         {func(in *core.ScheduleInput) { in.MachineIDs = nil }, core.CodeInvalid, "machine_ids"},
		"all and one":        {func(in *core.ScheduleInput) { in.All = true }, core.CodeInvalid, "machine_ids"},
		"no such machine":    {func(in *core.ScheduleInput) { in.MachineIDs = []string{core.NewID()} }, core.CodeNotFound, ""},
		"no such zone":       {func(in *core.ScheduleInput) { in.Cadence.Zone = "Mars/Olympus" }, core.CodeInvalid, "zone"},
		"quarterly": {func(in *core.ScheduleInput) {
			in.Cadence = core.Cadence{Kind: core.CadenceQuarterly, Day: 1, Zone: "UTC"}
		}, core.CodeInvalid, "cadence"},
		"a wrong window": {func(in *core.ScheduleInput) { in.LatestStart = &core.TimeOfDay{Hour: 24} }, core.CodeInvalid, "latest_start"},
	} {
		in := nightly(m.ID)
		tt.change(&in)
		_, err := s.Create(bg, operator, in)
		wantError(t, err, tt.code)
		if e := core.AsError(err); e.Field != tt.field {
			t.Errorf("%s: field %q, want %q", name, e.Field, tt.field)
		}
	}
	x, err := s.Create(bg, operator, nightly(m.ID))
	no(t, err)
	_, err = s.Create(bg, operator, nightly(m.ID))
	wantError(t, err, core.CodeConflict, "already")
	if !x.NextRunAt.Equal(at(t, "2026-12-26T01:30:00Z")) || x.CreatedBy.Name != "otto" || x.Machines[0].Name != "web-01" {
		t.Errorf("%+v", x)
	}

	// A new name does not move the next run, another time does, and a schedule
	// that is off has none.
	b.goTo(at(t, "2026-12-26T01:29:00Z"))
	in := nightly(m.ID)
	in.Name = "Every night"
	if y, err := s.Update(bg, operator, x.ID, in); err != nil || !y.NextRunAt.Equal(x.NextRunAt) || y.CreatedBy != x.CreatedBy {
		t.Errorf("%+v, %v", y, err)
	}
	b.goTo(at(t, "2026-12-26T01:31:00Z")) // it is due, and nobody has looked yet
	in.Name = "Each night"
	if y, err := s.Update(bg, operator, x.ID, in); err != nil || !y.NextRunAt.Equal(x.NextRunAt) {
		t.Errorf("a new name takes a run away that was due: %+v, %v", y, err)
	}
	in.Cadence.Hour = 1
	if y, err := s.Update(bg, operator, x.ID, in); err != nil || !y.NextRunAt.Equal(at(t, "2026-12-27T00:30:00Z")) {
		t.Errorf("%+v, %v", y, err)
	}
	in.Enabled = false
	if y, err := s.Update(bg, operator, x.ID, in); err != nil || !y.NextRunAt.IsZero() {
		t.Errorf("%+v, %v", y, err)
	}
	b.goTo(at(t, "2027-01-26T01:29:00Z"))
	no(t, s.look(bg))
	if len(b.queued(x.ID)) != 0 {
		t.Error("a schedule that is off runs")
	}
	in.Enabled = true
	if y, err := s.Update(bg, operator, x.ID, in); err != nil || !y.NextRunAt.After(b.time()) {
		t.Errorf("switched on again it is due at once: %+v, %v", y, err)
	}
	no(t, s.Delete(bg, operator, x.ID))
	_, err = s.Get(bg, operator, x.ID)
	wantError(t, err, core.CodeNotFound)
	wantError(t, s.Delete(bg, operator, x.ID), core.CodeNotFound)

	var actions []string
	for _, e := range ask(b, func(r core.Reader) (core.List[core.AuditEntry], error) {
		return r.AuditEntries(bg, core.AuditFilter{Action: "schedule."}, core.Page{})
	}).Items {
		actions = append(actions, string(e.Action))
	}
	slices.Reverse(actions)
	sameLines(t, "audit", actions, []string{"schedule.create", "schedule.update", "schedule.update", "schedule.update", "schedule.update", "schedule.update", "schedule.delete"})
}

// TestScheduleRoles: all of it needs operator, reading too.
func TestScheduleRoles(t *testing.T) {
	_, s := planner(t)
	for name, call := range map[string]func(p core.Principal) error{
		"list":   func(p core.Principal) error { _, err := s.List(bg, p, core.Page{}); return err },
		"get":    func(p core.Principal) error { _, err := s.Get(bg, p, "x"); return err },
		"create": func(p core.Principal) error { _, err := s.Create(bg, p, core.ScheduleInput{}); return err },
		"update": func(p core.Principal) error { _, err := s.Update(bg, p, "x", core.ScheduleInput{}); return err },
		"delete": func(p core.Principal) error { return s.Delete(bg, p, "x") },
		"run":    func(p core.Principal) error { _, err := s.RunNow(bg, p, "x"); return err },
	} {
		if err := call(viewer); !errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s as viewer: %v", name, err)
		}
		if err := call(person("r", core.RoleReviewer)); !errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s as reviewer: %v", name, err)
		}
		if err := call(operator); errors.Is(err, core.ErrForbidden) {
			t.Errorf("%s as operator: %v", name, err)
		}
	}
}

// TestScheduleIsScanned goes the whole way: the schedule is due, the engine
// takes it, and the machine has a result.
func TestScheduleIsScanned(t *testing.T) {
	b, s := planner(t)
	b.start()
	m := b.machine("web-01")
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		if !o.Strict {
			t.Error("the schedule is strict and the scan is not")
		}
		return clean(ctx, set, o)
	})
	in := nightly(m.ID)
	in.Strict = true
	x, err := s.Create(bg, operator, in)
	no(t, err)
	b.goTo(start.Add(24 * time.Hour))
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error)
	go func() { done <- s.Run(ctx) }()
	b.until("the scan starts", func() bool { return len(b.queued(x.ID)) == 1 })
	if scan := b.done(b.queued(x.ID)[0].ID); scan.State != core.ScanCompleted || !scan.Strict {
		t.Errorf("%+v", scan)
	}
	cancel()
	no(t, <-done)
}

// A clock that ran ahead for a minute, after a restart of a virtual machine for example.
// Nothing may wait for the day that it showed, and nothing that was written then counts
// as fresh.
func TestAClockThatRanAhead(t *testing.T) {
	// A time of time.Now is compared by what has passed since. The worker has to compare
	// what the clock says.
	_, real := planner(t)
	real.now = time.Now
	no(t, real.look(bg))
	if real.looked.IsZero() || real.looked != real.looked.Round(0) {
		t.Errorf("the worker does not remember the clock: %v", real.looked)
	}

	b, s := planner(t)
	b.goTo(at(t, "2026-12-26T12:00:00Z"))
	m := b.machine("web-01")
	x, err := s.Create(bg, operator, nightly(m.ID))
	no(t, err)
	no(t, s.look(bg))
	b.start()
	b.host(m, finds())
	good := func() { b.scan(m) }
	next := func() time.Time {
		return ask(b, func(r core.Reader) (core.Schedule, error) { return r.Schedule(bg, x.ID) }).NextRunAt
	}
	state := func() core.DataState {
		out, err := core.NewDashboardService(b.store, b.content, nil, b.time).State(bg, operator)
		no(t, err)
		return out
	}
	b.goTo(at(t, "2027-01-20T12:00:00Z"))
	no(t, s.look(bg))
	b.until("the scan of the schedule", func() bool { return len(b.queued(x.ID)) == 1 && b.queued(x.ID)[0].State.Ended() })
	good()
	if want := at(t, "2027-01-21T01:30:00Z"); !next().Equal(want) {
		t.Fatalf("next run %v, want %v", next(), want)
	}

	b.goTo(at(t, "2026-12-26T12:02:00Z"))
	again := NewSchedules(ScheduleOptions{Store: b.store, Engine: b.engine, Notifier: b.notices, Log: testLog(t), Now: b.time})
	for name, w := range map[string]*Schedules{"while it runs": s, "after a restart": again} {
		no(t, w.look(bg))
		if want := at(t, "2026-12-27T01:30:00Z"); !next().Equal(want) {
			t.Errorf("%s: next run %v, want %v", name, next(), want)
		}
	}
	list := ask(b, func(r core.Reader) (core.List[core.AuditEntry], error) {
		return r.AuditEntries(bg, core.AuditFilter{Action: core.ActionScheduleClock}, core.Page{})
	})
	if len(list.Items) != 1 || list.Items[0].Details["planned"] != "2027-01-21T01:30:00Z" {
		t.Errorf("the audit log: %+v", list.Items)
	}
	y := ask(b, func(r core.Reader) (core.Machine, error) { return r.Machine(bg, m.ID) })
	if !y.Outdated || core.TroubleOf(y) != core.TroubleOutdated || state().NotChecked != 1 {
		t.Errorf("a scan from a day that is still to come counts: %+v, state %+v", y.LastGoodScanAt, state())
	}
	good()
	if n := state().NotChecked; n != 0 {
		t.Errorf("%d machines are not checked after a new scan", n)
	}
}

// The pages say when the clock does not fit what is stored, and the keeper deletes
// nothing then.
func TestADoubtfulClock(t *testing.T) {
	b, _ := planner(t)
	start := at(t, "2026-12-26T12:00:00Z")
	doubt := func() core.ClockDoubt {
		t.Helper()
		out, err := core.NewDashboardService(b.store, b.content, nil, b.time).State(bg, operator)
		no(t, err)
		return out.Clock
	}
	sign := func(now time.Time) {
		b.goTo(now)
		b.update(func(tx core.Tx) error {
			return errors.Join(core.NoteClock(bg, tx, now), tx.AddAudit(bg, core.System("console").Entry(now, core.ActionLogin, core.Object{Kind: "user"})))
		})
	}
	may := func() bool {
		return ask(b, func(r core.Reader) (bool, error) { return core.MayDelete(bg, r, b.time()) })
	}
	b.goTo(start)
	if may() || doubt() != (core.ClockDoubt{}) {
		t.Error("a console that was never seen before")
	}
	for h := 0; h <= 96; h += 12 {
		sign(start.Add(time.Duration(h) * time.Hour))
	}
	good := b.time()
	if !may() || doubt() != (core.ClockDoubt{}) {
		t.Errorf("four good days: %t, %+v", may(), doubt())
	}
	// 500 days ahead, before and after the console has looked, and after a second start.
	ahead := good.Add(500 * 24 * time.Hour)
	b.goTo(ahead)
	if may() || doubt() != (core.ClockDoubt{Now: ahead, Other: good, Jump: true}) {
		t.Errorf("500 days ahead: %t, %+v", may(), doubt())
	}
	for range 2 {
		if sign(ahead.Add(time.Hour)); may() || !doubt().Jump {
			t.Errorf("500 days ahead, and the console has seen it: %t, %+v", may(), doubt())
		}
	}
	// Right again. A new entry of the log does not hide that it was wrong.
	b.goTo(good.Add(2 * time.Hour))
	if d := doubt(); may() || d.Jump || !d.Other.Equal(ahead.Add(time.Hour)) {
		t.Errorf("right again: %t, %+v", may(), d)
	}
	for _, h := range []int{3, 12, 24, 36, 48, 60, 70} {
		if sign(good.Add(time.Duration(h) * time.Hour)); may() || doubt() != (core.ClockDoubt{Now: b.time(), Other: ahead.Add(time.Hour)}) {
			t.Errorf("right again for %d hours: %t, %+v", h, may(), doubt())
		}
	}
	if sign(good.Add(76 * time.Hour)); !may() || doubt() != (core.ClockDoubt{}) {
		t.Errorf("right again for three days: %t, %+v", may(), doubt())
	}
	// A machine that was scanned meanwhile shows it until its next scan.
	m := b.machine("from-tomorrow")
	scanned := func(at time.Time) {
		b.update(func(tx core.Tx) error {
			return tx.MarkScanned(bg, m.ID, core.ScanMark{At: at, Access: core.AccessState{Level: core.AccessFull}})
		})
	}
	if scanned(b.time().Add(20 * 24 * time.Hour)); doubt() != (core.ClockDoubt{Now: b.time(), Other: b.time().Add(20 * 24 * time.Hour)}) {
		t.Errorf("a scan that is still to come: %+v", doubt())
	}
	if scanned(b.time()); doubt() != (core.ClockDoubt{}) {
		t.Errorf("after the next scan: %+v", doubt())
	}
	// Off for two weeks: said for three days, and off for a week: nothing.
	last := b.time()
	if sign(last.Add(14 * 24 * time.Hour)); may() || !doubt().Jump {
		t.Errorf("off for two weeks: %t, %+v", may(), doubt())
	}
	if sign(b.time().Add(7 * 24 * time.Hour)); may() || doubt() != (core.ClockDoubt{}) {
		t.Errorf("off for a week: %t, %+v", may(), doubt())
	}
}

// TestNothingStartsBeforeTheContent: after an update the stored content can be one that the
// new version does not read, and a schedule can be overdue. Its scan waits for the first
// pull, and when that brings nothing somebody is told, once.
func TestNothingStartsBeforeTheContent(t *testing.T) {
	b := newBench(t)
	s := NewSchedules(ScheduleOptions{Store: b.store, Engine: b.engine, Content: b.content, Notifier: b.notices, Log: testLog(t), Now: b.time})
	b.goTo(at(t, "2026-12-20T12:00:00Z"))
	m := b.machine("web-01")
	open, err := s.Create(bg, operator, nightly(m.ID))
	no(t, err)
	windowed := nightly(m.ID)
	windowed.Name, windowed.LatestStart = "Windowed", &core.TimeOfDay{Hour: 5}
	narrow, err := s.Create(bg, operator, windowed)
	no(t, err)
	runs := func() [2]int { return [2]int{len(b.queued(open.ID)), len(b.queued(narrow.ID))} }

	// The console starts, and nothing is known about its content yet.
	b.goTo(at(t, "2026-12-21T03:00:00Z"))
	no(t, s.look(bg))
	if n, told := runs(), b.notices.take(); n != [2]int{} || len(told) != 0 {
		t.Errorf("before the first pull: %v scans, told %q", n, told)
	}
	// The source does not answer. Both schedules wait, and each says so once.
	b.content.finish(bg, core.System("content"), pullRecord{At: b.time(), Error: "The content source did not deliver: no route"}, nil, nil)
	b.content.asked.Store(true)
	for range 3 {
		no(t, s.look(bg))
	}
	told := b.notices.take()
	if n := runs(); n != [2]int{} || len(told) != 2 || !strings.Contains(strings.Join(told, "\n"), "Nightly: the scan waits for detection content") || !strings.Contains(told[0], "no route") {
		t.Errorf("without content: %v scans, told %q", n, told)
	}
	// Another start of the console tells nobody again.
	again := NewSchedules(ScheduleOptions{Store: b.store, Engine: b.engine, Content: b.content, Notifier: b.notices, Log: testLog(t), Now: b.time})
	no(t, again.look(bg))
	if told := b.notices.take(); len(told) != 0 {
		t.Errorf("told once more after a start: %q", told)
	}
	// The content comes at noon: the one without a window starts, the other one waits for its next night.
	b.goTo(at(t, "2026-12-21T11:00:00Z"))
	b.content.use(b.set, b.time(), nil)
	no(t, s.look(bg))
	if n := runs(); n != [2]int{1, 0} {
		t.Errorf("with content: %v scans, want one of the first schedule", n)
	}
	x, err := s.Get(bg, operator, narrow.ID)
	no(t, err)
	if !strings.HasPrefix(x.SkipReason, "There was no detection content at the time") {
		t.Errorf("the reason of the run that was left out: %q", x.SkipReason)
	}
	// Content that is too old for the configuration is none.
	b.finish()
	b.goTo(b.time().Add(40 * 24 * time.Hour))
	b.content.asked.Store(false)
	no(t, s.look(bg))
	if n := len(b.queued(open.ID)); n != 1 {
		t.Errorf("with content that is too old: %d scans, want none more", n-1)
	}
}

// TestAScanOfAPersonWaitsForTheFirstPull: somebody presses "Scan now" while the console gets its
// content after an update. The scan waits for it and does not fail.
func TestAScanOfAPersonWaitsForTheFirstPull(t *testing.T) {
	b := newBench(t)
	set := b.set
	b.set = nil
	stop := b.start()
	defer stop()
	b.content.asked.Store(false)
	m := b.machine("web-01")
	scan := b.queue(m)
	b.engine.Wake()
	time.Sleep(100 * time.Millisecond)
	if x := ask(b, func(r core.Reader) (core.Scan, error) { return r.Scan(bg, scan.ID) }); x.State != core.ScanQueued {
		t.Fatalf("the scan is %s before the content: %s", x.State, x.Error)
	}
	b.content.use(set, b.time(), nil)
	b.content.asked.Store(true)
	b.engine.Wake()
	b.done(scan.ID)
}
