package engine

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/collect"
	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// TestWhichScanFoundIt: "the first scan" is one scan, and not every scan of its day.
func TestWhichScanFoundIt(t *testing.T) {
	b := newBench(t)
	b.start()
	web, db := b.machine("web-01"), b.machine("db-01")
	v := core.NewVulnService(b.store, b.engine, b.content, nil, b.scans, b.notices, b.time)
	b.host(web, finds(result("CVE-1", model.VerdictExposed)))
	b.host(db, finds())
	b.scan(web, db)
	b.wait(time.Hour)
	other := result("CVE-2", model.VerdictExposed)
	other.Package, other.MatchedRow = "other", &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "other", Fixed: "2.0"}
	b.host(db, finds(other))
	b.scan(db)
	list, err := v.List(bg, viewer, core.VulnFilter{}, 1)
	no(t, err)
	if len(list.Items) != 2 {
		t.Fatalf("%+v", list.Items)
	}
	for _, x := range list.Items {
		d, err := v.Get(bg, viewer, x.Key, core.FlawFilter{}, "")
		no(t, err)
		i := slices.IndexFunc(d.Events, func(e core.VulnEvent) bool { return e.Kind == core.VulnFound })
		if i < 0 || d.Events[i].First != (x.Names[0].Name == "web-01") {
			t.Errorf("%s on %s: %+v", x.Title, x.Names[0].Name, d.Events)
		}
	}
}

// TestThingsOfAScan: a scan keeps what it has changed in things to fix, and what each machine
// has to fix from then on. Two CVEs of one package are one thing, on two machines too.
func TestThingsOfAScan(t *testing.T) {
	b := newBench(t)
	b.start()
	web, db := b.machine("web-01"), b.machine("db-01")
	v := core.NewVulnService(b.store, b.engine, b.content, nil, b.scans, b.notices, b.time)
	both := finds(result("CVE-1", model.VerdictExposed), result("CVE-2", model.VerdictPotential))
	b.host(web, both)
	b.host(db, both)
	first := b.scan(web, db)
	if first.Things == nil || *first.Things != (core.ScanCount{New: 1}) || first.Opened != 4 {
		t.Fatalf("the first scan: %+v, %d findings", first.Things, first.Opened)
	}
	for _, x := range b.targets(first.ID) {
		if x.Things == nil || x.Things.New != 1 || x.Things.Fixed != 0 || x.Things.Severities != (core.SeverityCounts{High: 1}) {
			t.Errorf("%s: %+v", x.Machine.Name, x.Things)
		}
	}
	news, err := v.OfScan(bg, operator, first.ID)
	no(t, err)
	if len(news.New) != 1 || len(news.Fixed) != 0 || !news.Counted {
		t.Fatalf("%+v", news)
	}
	if x := news.New[0]; x.Title != "OpenSSH is out of date" || x.Machines != 2 || len(x.Names) != 2 || x.Names[0].Name != "db-01" || x.Do != "Update to 2.0" || x.Cause != core.CauseMachine || !x.Known || x.Severity != model.LevelHigh {
		t.Errorf("%+v", x)
	}

	// One CVE of two is gone, so the thing stays. Then all of it, on one machine.
	b.wait(time.Hour)
	b.host(web, finds(result("CVE-1", model.VerdictExposed), result("CVE-2", model.VerdictNotAffected)))
	if s := b.scan(web); *s.Things != (core.ScanCount{}) || s.Closed != 1 {
		t.Errorf("one of two: %+v, %d closed", s.Things, s.Closed)
	}
	b.wait(time.Hour)
	b.host(web, finds(result("CVE-1", model.VerdictNotAffected), result("CVE-2", model.VerdictNotAffected)))
	s := b.scan(web)
	if *s.Things != (core.ScanCount{Fixed: 1}) {
		t.Errorf("all of it: %+v", s.Things)
	}
	if x := b.targets(s.ID)[0]; x.Things.Severities.Total() != 0 || x.Things.Fixed != 1 {
		t.Errorf("the machine: %+v", x.Things)
	}
	if news, err = v.OfScan(bg, operator, s.ID); err != nil || len(news.Fixed) != 1 || news.Fixed[0].Version != "2.0" || news.Fixed[0].Names[0].Name != "web-01" {
		t.Errorf("%+v, %v", news, err)
	}
	// The dashboard has the numbers of that page.
	home, err := v.Home(bg, operator)
	no(t, err)
	if home.LastScan == nil || home.LastScan.ID != s.ID || home.LastScan.New != 0 || home.LastScan.Fixed != 1 {
		t.Errorf("the dashboard: %+v", home.LastScan)
	}

	// A scan that fails has closed nothing and counts nothing.
	b.host(db, fails("connection refused"))
	s = b.scan(db)
	if x := b.targets(s.ID)[0]; s.State != core.ScanFailed || *s.Things != (core.ScanCount{}) || x.Things != nil || len(b.findings(db)) != 2 {
		t.Errorf("a failed scan: %+v, %+v", s, x.Things)
	}
	// The old page still shows the numbers of its day.
	if x := b.targets(first.ID); x[0].Things.Severities.High != 1 || x[1].Things.Severities.High != 1 {
		t.Errorf("the first scan has changed: %+v", x)
	}
	// A machine that was removed is still named by its old scan.
	b.update(func(tx core.Tx) error { return tx.RemoveMachine(bg, db.ID, operator.Actor(), b.time()) })
	if news, err = v.OfScan(bg, operator, first.ID); err != nil || len(news.New) > 1 {
		t.Errorf("%+v, %v", news, err)
	}
}

// TestStopOfOneMachine: one machine is taken out of a scan, whether it waits or is being read.
// The others go on, nothing of it changes, and the scan does not look like a whole one.
func TestStopOfOneMachine(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) { o.MachinesAtOnce = 1 })
	b.start()
	ms := []core.Machine{b.machine("a"), b.machine("b"), b.machine("c")}
	for _, m := range ms {
		b.host(m, finds(result("CVE-1", model.VerdictExposed)))
		b.scan(m)
		b.wait(24 * time.Hour) // the queue takes the one that waited longest
	}
	began := make(chan struct{})
	b.host(ms[0], func(ctx context.Context, _ *content.Set, _ scan.Options) answer {
		close(began)
		<-ctx.Done()
		return answer{}
	})
	s := b.queue(ms...)
	<-began
	place := map[string]int{}
	for _, x := range b.targets(s.ID) {
		place[x.Machine.Name] = x.Position
	}
	wantError(t, b.scans.CancelMachine(bg, person("l.costa", core.RoleViewer), s.ID, place["a"]), core.CodeForbidden)
	wantError(t, b.scans.CancelMachine(bg, operator, s.ID, 99), core.CodeNotFound)
	no(t, b.scans.CancelMachine(bg, operator, s.ID, place["c"]))
	no(t, b.scans.CancelMachine(bg, operator, s.ID, place["a"]))
	s = b.done(s.ID)
	if s.State != core.ScanCompletedWithErrors || s.MachinesFailed != 0 {
		t.Errorf("the scan: %+v", s)
	}
	for _, x := range b.targets(s.ID) {
		switch x.Machine.Name {
		case "b":
			if x.State != core.TargetCompleted {
				t.Errorf("%+v", x)
			}
		default:
			if x.State != core.TargetCancelled || !strings.HasPrefix(x.Error, "Stopped by ") || x.Things != nil {
				t.Errorf("%+v", x)
			}
		}
	}
	for _, m := range ms {
		if f := b.findings(m)["CVE-1"]; f.Status != core.FindingOpen {
			t.Errorf("%s: %+v", m.Name, f)
		}
		if b.read(m).LastError != "" {
			t.Errorf("%s: a stop is no fault of the machine", m.Name)
		}
	}
	wantError(t, b.scans.CancelMachine(bg, operator, s.ID, place["b"]), core.CodeConflict, "ended")

	// In the moment between the turn of a machine and its job.
	b.engine.CancelTarget("later", 3, "Stopped by somebody.")
	if b.engine.early[targetKey("later", 3)] == "" {
		t.Error("the stop is forgotten")
	}
}

// TestCareReachesTheMachine: what somebody has chosen for a scan or a plan is how the
// connection rests.
func TestCareReachesTheMachine(t *testing.T) {
	b := newBench(t)
	defer func(was time.Duration) { rest = was }(rest)
	rest = 0
	for care, want := range map[core.CareProfile]collect.OpenOptions{"": {}, core.CareNormal: {}, core.CareCareful: {Gentle: true}, core.CareThorough: {Rest: -1}} {
		var o collect.OpenOptions
		b.engine.restWith(&o, care)
		if o.Gentle != want.Gentle || o.Rest != want.Rest || o.GentleFor != b.opts.MachineTimeout/3 {
			t.Errorf("%q: gentle %v, rest %s", care, o.Gentle, o.Rest)
		}
	}
	b.start()
	web := b.machine("web-01")
	_, err := b.scans.Start(bg, operator, core.NewScan{All: true, Care: "reckless"})
	wantError(t, err, core.CodeInvalid)
	s, err := b.scans.Start(bg, operator, core.NewScan{MachineIDs: []string{web.ID}, Care: core.CareCareful})
	no(t, err)
	if s = b.done(s.ID); s.Care != core.CareCareful {
		t.Errorf("%+v", s)
	}
}

// TestPlanForOneTime: it runs once, at its time, and is over. One that could not start says
// why, and one whose time has passed is refused.
func TestPlanForOneTime(t *testing.T) {
	b, s := planner(t)
	b.goTo(at(t, "2026-12-20T12:00:00Z"))
	m := b.machine("web-01")
	in := core.ScheduleInput{Name: "On Sunday", MachineIDs: []string{m.ID}, Enabled: true, Care: core.CareThorough, Cadence: core.Cadence{Kind: core.CadenceOnce, On: "2026-12-20", Hour: 22, Zone: "Europe/Berlin"}}
	x, err := s.Create(bg, operator, in)
	no(t, err)
	if !x.NextRunAt.Equal(at(t, "2026-12-20T21:00:00Z")) || x.Over() || x.Care != core.CareThorough {
		t.Errorf("%+v", x)
	}
	no(t, s.look(bg))
	if len(b.queued(x.ID)) != 0 {
		t.Fatal("it runs before its time")
	}
	b.goTo(at(t, "2026-12-20T21:00:04Z"))
	no(t, s.look(bg))
	scans := b.queued(x.ID)
	if len(scans) != 1 || scans[0].Care != core.CareThorough {
		t.Fatalf("%+v", scans)
	}
	if x, err = s.Get(bg, operator, x.ID); err != nil || x.Enabled || !x.NextRunAt.IsZero() || !x.Over() || x.LastScanID != scans[0].ID || len(x.Machines) != 1 {
		t.Errorf("after its time: %+v, %v", x, err)
	}
	b.finish()
	b.goTo(at(t, "2026-12-23T21:00:04Z"))
	no(t, s.look(bg))
	if len(b.queued(x.ID)) != 1 {
		t.Error("it ran again")
	}
	in.Name = "Too late"
	_, err = s.Create(bg, operator, in)
	wantError(t, err, core.CodeInvalid, "has passed")
	in.Cadence = core.Cadence{Kind: core.CadenceDaily, Zone: "UTC"}
	_, err = s.Create(bg, operator, in)
	wantError(t, err, core.CodeInvalid, "Fast is for one scan")
}
