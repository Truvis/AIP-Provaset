package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// scan is a scan of the estate. One that runs goes on in real time: four
// machines at once, each for Options.Pace.
type scan struct {
	core.Scan
	targets []core.ScanTarget
	started time.Time // real time
}

type scans struct {
	core.UnimplementedScans
	services
}

const atOnce = 4

// newScan makes a scan with one waiting target for each machine, by name.
func (w *World) newScan(id string, created time.Time, trigger core.ScanTrigger, by core.Actor, ms []*machine) *scan {
	x := &scan{Scan: core.Scan{ID: id, Kind: core.KindScan, Trigger: trigger, RequestedBy: by, State: core.ScanQueued, Machines: len(ms), CreatedAt: created,
		ContentVersion: 42, ContentKeyID: "provaset-2026", ContentStale: w.stale()}}
	ms = slices.Clone(ms)
	slices.SortFunc(ms, func(a, b *machine) int { return fold(a.Name, b.Name) })
	for i, m := range ms {
		x.targets = append(x.targets, core.ScanTarget{ScanID: id, Position: i, Machine: m.Ref(), Target: m.Target, State: core.TargetQueued, OS: m.OS})
	}
	return x
}

// startScan queues a scan. It begins at once.
func (w *World) startScan(p core.Principal, kind core.ScanKind, trigger core.ScanTrigger, schedule string, strict bool, ms []*machine) core.Scan {
	x := w.newScan(core.NewID(), w.now(), trigger, p.Actor(), ms)
	x.Kind, x.ScheduleID, x.Strict = kind, schedule, strict || w.stale()
	if len(ms) > 0 {
		x.Scope = core.ScanScope{All: len(ms) > 1 && len(ms) == len(w.machines), Machine: x.targets[0].Machine.Name}
	}
	if kind == core.KindAccess {
		for i := range x.targets {
			x.targets[i].Before = w.machineAt[x.targets[i].Machine.ID].Before()
		}
	}
	x.State, x.StartedAt, x.started = core.ScanRunning, w.now().Add(time.Minute), time.Now()
	w.scans = append([]*scan{x}, w.scans...)
	w.record(p, "scan.start", "scan", x.ID, itoa(len(ms))+" machines", nil)
	w.goOn()
	return x.Scan
}

// goOn moves running scans to where they are by now.
func (w *World) goOn() {
	for _, x := range w.scans {
		if x.State != core.ScanRunning {
			continue
		}
		spent := time.Since(x.started)
		left := 0
		for i := range x.targets {
			t := &x.targets[i]
			if t.State.Ended() {
				continue
			}
			left++
			since := spent - time.Duration(i/atOnce)*w.opts.Pace
			switch {
			case since < 0:
			case since < w.opts.Pace:
				t.State, t.StartedAt = core.TargetRunning, x.StartedAt.Add(time.Duration(i/atOnce)*30*time.Second)
				t.Phase = core.ScanPhase(1 + int(4*since/w.opts.Pace))
			default:
				left--
				w.finishTarget(x, t)
			}
		}
		if left == 0 {
			w.finishScan(x)
		}
	}
}

func (w *World) finishTarget(x *scan, t *core.ScanTarget) {
	defer func() {
		if m := w.machineAt[t.Machine.ID]; m != nil && x.Kind == core.KindScan {
			w.measure(t, m)
		}
	}()
	t.StartedAt = x.StartedAt.Add(time.Duration(t.Position/atOnce) * 30 * time.Second)
	t.Phase, t.FinishedAt = core.PhaseNone, t.StartedAt.Add(38*time.Second+time.Duration(t.Position*7%40)*time.Second)
	m := w.machineAt[t.Machine.ID]
	if m == nil {
		t.State, t.Error, t.ErrorKind = core.TargetFailed, "the machine was deleted", core.ErrorOther
		return
	}
	at := t.FinishedAt
	if x.Kind == core.KindAccess && t.Position < 2 && m.HostKey == core.HostKeyApproved && (m.raw != "" || len(m.Access.Lost) > 0) && m.address != Refusing {
		// Somebody has repaired the first two in the meantime.
		m.raw, m.unknown = "", nil // LastError stays: the last scan did fail
		m.Access = core.AccessState{Level: core.AccessFull, Facts: m.Access.Facts, Since: at}
	}
	ready := m.Kind != core.AccessSSH || m.HostKey == core.HostKeyApproved
	if ready && m.Kind == core.AccessSSH && !w.logIn(m) {
		t.State, t.Access, t.ErrorKind, t.Error = core.TargetFailed, core.AccessNone, m.Access.ErrorKind, m.raw
		if x.Kind == core.KindScan {
			m.LastScanAt, m.LastError = at, m.raw
		} else {
			m.AccessCheckedAt = at
		}
		return
	}
	// An admin has decided about the key, or an access check has got in since.
	repaired := ready && (m.Access.ErrorKind == core.ErrorHostKey || core.TroubleOf(m.Machine) == core.TroubleRepaired)
	if core.TroubleOf(m.Machine) != core.TroubleNone && !(ready && m.LastError == "") && !repaired {
		t.State, t.Access, t.ErrorKind = core.TargetFailed, core.AccessNone, cmp.Or(m.Access.ErrorKind, core.ErrorHostKey)
		t.Error = cmp.Or(m.raw, notReady(m))
		m.LastScanAt = at
		return
	}
	if x.Kind == core.KindScan {
		m.LastError = ""
	}
	if m.raw = ""; m.Access.Level != core.AccessFull && m.Access.Level != core.AccessReduced {
		m.Access.Level, m.Access.ErrorKind, m.Access.Since = core.AccessFull, "", at
	}
	t.State, t.Access, t.Facts, t.Unknown, t.UnknownFacts, t.Lost = core.TargetCompleted, m.Access.Level, m.Access.Facts, m.Access.Unknown, len(m.Access.Unknown), m.Access.Lost
	t.Evaluated = len(load().ids)
	if x.Kind == core.KindAccess {
		m.AccessCheckedAt = at
		return
	}
	m.LastScanAt, m.LastGoodScanAt, m.AccessCheckedAt = at, at, cmp.Or(m.AccessCheckedAt, at)
	if m.OS = cmp.Or(m.OS, "Debian 12"); m.Kind != core.AccessWeb {
		m.VersionState = cmp.Or(m.VersionState, core.VersionFull)
	}
	for _, f := range w.findings {
		if f.machine != m || f.State != core.FindingOpen {
			continue
		}
		f.UncheckedSince = time.Time{}
		// In the sample an update has arrived when somebody has reported the
		// finding as fixed. A scan of a real machine reads the version.
		if f.Work.State == core.WorkReportedFixed && f.FixedVersion != "" {
			w.close(f, core.ResolvedFixedVersion, newer(f.FixedVersion), at, x.ID)
			t.Closed++
			continue
		}
		f.LastSeenAt, f.LastScanID = at, x.ID
	}
	w.tallyTarget(t, m)
	t.Things = &core.TargetThings{MachineVulns: w.thingsOn(m)[m.ID], ScanCount: core.ScanCount{Fixed: min(t.Closed, 1)}} // finishScan counts what it changed
}

// newer is a version behind the fixed one, as a distribution has it later.
func newer(fixed string) string {
	if s, ok := strings.CutSuffix(fixed, "+deb12u3"); ok {
		return s + "+deb12u5"
	}
	return fixed
}

func (w *World) tallyTarget(t *core.ScanTarget, m *machine) {
	t.Counts = model.Counts{}
	t.ByVersion, t.OS = 0, m.OS
	for _, f := range w.findings {
		if f.machine == m && f.State == core.FindingOpen {
			t.Counts.Add(f.Verdict)
			t.ByVersion += btoi(f.Shown() == core.ExposedByVersion)
		}
	}
}

func (w *World) finishScan(x *scan) {
	x.FinishedAt = x.StartedAt.Add(time.Minute)
	x.MachinesFailed, x.Counts = 0, model.Counts{}
	stopped := 0
	for _, t := range x.targets {
		stopped += btoi(t.State == core.TargetCancelled)
		x.MachinesFailed += btoi(t.State == core.TargetFailed)
		x.Counts.Merge(t.Counts)
		x.ByVersion += t.ByVersion
		x.Closed += t.Closed
		if t.FinishedAt.After(x.FinishedAt) {
			x.FinishedAt = t.FinishedAt
		}
	}
	x.HasReport, x.MachinesSkipped = true, stopped
	w.countThings(x)
	switch {
	case stopped == len(x.targets):
		x.State, x.HasReport = core.ScanCancelled, false
	case x.MachinesFailed+stopped == 0:
		x.State = core.ScanCompleted
	case x.MachinesFailed+stopped == len(x.targets):
		x.State, x.Error = core.ScanFailed, "No machine could be read."
	default:
		x.State = core.ScanCompletedWithErrors
	}
	if d := x.FinishedAt.Sub(Now); d > w.later {
		w.later = d
	}
}

// running is the scan that a machine is in, nil without one.
func (w *World) running(m *machine) *core.RunningCheck {
	for _, x := range w.scans {
		if x.State.Ended() {
			continue
		}
		for _, t := range x.targets {
			if t.Machine.ID == m.ID && !t.State.Ended() {
				return &core.RunningCheck{ScanID: x.ID, Step: int(t.Phase), StartedAt: x.StartedAt}
			}
		}
	}
	return nil
}

// pastScan is a scan that has ended. good were read and failed were not.
// What was open on a machine then is taken from today, except what the history
// of its findings says about this scan.
func (w *World) pastScan(name string, started time.Time, took time.Duration, trigger core.ScanTrigger, by core.Actor, good, failed []*machine) *scan {
	x := w.newScan(ID("scan", name), started, trigger, by, slices.Concat(good, failed))
	x.StartedAt, x.FinishedAt, x.HasReport = started, started.Add(took), true
	for i := range x.targets {
		t := &x.targets[i]
		m := w.machineAt[t.Machine.ID]
		t.StartedAt, t.FinishedAt = started, started.Add(min(took, 40*time.Second+time.Duration(i)*time.Second))
		if slices.Contains(failed, m) {
			t.State, t.Access, t.Error, t.ErrorKind = core.TargetFailed, core.AccessNone, cmp.Or(m.raw, notReady(m)), cmp.Or(m.Access.ErrorKind, core.ErrorHostKey)
			w.measure(t, m)
			continue
		}
		t.State, t.Access, t.Facts, t.Unknown, t.UnknownFacts, t.Lost = core.TargetCompleted, m.Access.Level, m.Access.Facts, m.Access.Unknown, len(m.Access.Unknown), m.Access.Lost
		t.Evaluated = len(load().ids)
		w.tallyTarget(t, m)
		w.measure(t, m)
		x.Counts.Merge(t.Counts)
		x.ByVersion += t.ByVersion
	}
	if len(x.targets) == 1 {
		x.Scope.Machine = x.targets[0].Machine.Name
	}
	x.MachinesFailed, x.State = len(failed), core.ScanCompleted
	if len(failed) > 0 {
		x.State = core.ScanCompletedWithErrors
	}
	return x
}

// addScans is the list of scans of the sample, the newest first.
func (w *World) addScans() {
	var good, bad []*machine
	for _, m := range w.machines {
		if m.LastError == "" && !m.LastGoodScanAt.IsZero() {
			good = append(good, m)
		} else {
			bad = append(bad, m)
		}
	}
	tagged := func(tags ...string) (g, b []*machine) {
		for _, m := range w.machines {
			if slices.ContainsFunc(tags, func(t string) bool { return hasTag(m, t) }) {
				if slices.Contains(good, m) {
					g = append(g, m)
				} else {
					b = append(b, m)
				}
			}
		}
		return g, b
	}
	scheduler := core.System("scheduler").Actor()
	hale, okafor := w.person("j.hale"), w.person("m.okafor")
	deploy := core.Actor{Kind: core.KindToken, ID: ID("token", "Ticket sync"), Name: "Ticket sync"}
	schedule := func(x *scan, name string) *scan { x.ScheduleID = ID("schedule", name); return x }
	long := []*machine{w.byName(LongName)}
	web, webBad := tagged("web", "edge")
	onlyWeb, _ := tagged("web")
	everything := core.ScanScope{All: true}
	scope := func(x *scan, s core.ScanScope) *scan { x.Scope = s; return x }
	office, officeBad := tagged("office")
	w.scans = append(w.scans,
		scope(schedule(w.pastScan("nightly 25", at(2026, 12, 25, 5, 0), 12*time.Minute, core.TriggerSchedule, scheduler, good, bad), "Nightly scan"), everything),
		scope(w.pastScan("check 24", at(2026, 12, 24, 16, 20), 54*time.Second, core.TriggerManual, okafor, long, nil), core.ScanScope{Machine: LongName}))
	stopped := w.pastScan("stopped 24", at(2026, 12, 24, 13, 50), 4*time.Minute, core.TriggerManual, hale, good, bad)
	stopped.State, stopped.HasReport, stopped.MachinesFailed, stopped.Scope, stopped.EndedBy = core.ScanCancelled, false, 0, everything, okafor
	for i := range stopped.targets {
		if t := &stopped.targets[i]; i >= 12 {
			*t = core.ScanTarget{ScanID: t.ScanID, Position: t.Position, Machine: t.Machine, Target: t.Target, State: core.TargetCancelled}
		}
	}
	w.scans = append(w.scans, stopped, scope(schedule(w.pastScan("web 24", at(2026, 12, 24, 11, 0), 5*time.Minute, core.TriggerSchedule, scheduler, web, webBad), "Web and edge, weekdays"), core.ScanScope{Tags: []string{"web", "edge"}}),
		scope(schedule(w.pastScan("nightly 24", at(2026, 12, 24, 5, 0), 11*time.Minute, core.TriggerSchedule, scheduler, good, bad), "Nightly scan"), everything))
	cut := schedule(w.pastScan("office 23", at(2026, 12, 23, 18, 0), 2*time.Hour, core.TriggerSchedule, scheduler, office, officeBad), "Offices, in the evening")
	cut.StartBefore, cut.Scope = at(2026, 12, 23, 20, 0), core.ScanScope{Tags: []string{"office"}}
	for i := range cut.targets {
		if t := &cut.targets[i]; i >= 3 {
			*t = core.ScanTarget{ScanID: t.ScanID, Position: t.Position, Machine: t.Machine, Target: t.Target, State: core.TargetSkipped}
			cut.MachinesSkipped++
		}
	}
	cut.State, cut.MachinesFailed = core.ScanCompletedWithErrors, 0
	broken := w.pastScan("nightly 20", at(2026, 12, 20, 5, 0), 5*time.Minute, core.TriggerSchedule, scheduler, good, nil)
	broken.State, broken.HasReport, broken.Scope = core.ScanInterrupted, false, everything
	for i := range broken.targets {
		if t := &broken.targets[i]; i >= 17 {
			*t = core.ScanTarget{ScanID: t.ScanID, Position: t.Position, Machine: t.Machine, Target: t.Target, State: core.TargetInterrupted}
		}
	}
	old := w.pastScan("deploy 16", at(2026, 12, 16, 9, 30), 0, core.TriggerAPI, deploy, onlyWeb, nil)
	old.Scope = core.ScanScope{Tags: []string{"web"}}
	old.State, old.HasReport, old.Counts, old.ContentVersion, old.ContentStale = core.ScanFailed, false, model.Counts{}, 40, true
	old.Error = "The detection content is older than content.max_content_age allows. Nothing was scanned."
	for i := range old.targets {
		t := &old.targets[i]
		*t = core.ScanTarget{ScanID: t.ScanID, Position: t.Position, Machine: t.Machine, Target: t.Target, State: core.TargetCancelled}
	}
	w.scans = append(w.scans, cut)
	legacy, _ := tagged("legacy")
	build, _ := tagged("build")
	w.scans = append(w.scans, scope(schedule(w.pastScan("legacy 1", at(2026, 12, 1, 22, 0), 4*time.Minute, core.TriggerSchedule, scheduler, legacy, nil), "Legacy, once a month"), core.ScanScope{Tags: []string{"legacy"}}),
		scope(schedule(w.pastScan("build 12", at(2026, 12, 12, 8, 0), 6*time.Minute, core.TriggerSchedule, scheduler, build, nil), "Build machines, every 8 hours"), core.ScanScope{Tags: []string{"build"}}))
	for d := 23; d > 1; d-- {
		if d == 20 {
			w.scans = append(w.scans, schedule(broken, "Nightly scan"))
			continue
		}
		if d == 16 {
			w.scans = append(w.scans, old)
		}
		name := "of " + at(2026, 12, d, 0, 0).Format(time.DateOnly)
		w.scans = append(w.scans, scope(schedule(w.pastScan(name, at(2026, 12, d, 5, 0), 11*time.Minute, core.TriggerSchedule, scheduler, good, nil), "Nightly scan"), everything))
	}
	// A machine was read when the scan was done with it, as in a real console.
	for _, t := range w.scans[0].targets {
		if m := w.machineAt[t.Machine.ID]; t.State == core.TargetCompleted && m.LastGoodScanAt.Equal(lastNight) {
			if m.LastScanAt.Equal(m.LastGoodScanAt) {
				m.LastScanAt = t.FinishedAt
			}
			m.LastGoodScanAt = t.FinishedAt
		}
	}
	w.countChanges()
	w.countThings(w.scans...)
	slices.SortStableFunc(w.scans, func(a, b *scan) int { return b.CreatedAt.Compare(a.CreatedAt) })
}

func (w *World) scan(id string) (*scan, error) {
	i, err := find(w.scans, "scan", func(x *scan) bool { return x.ID == id })
	if err != nil {
		return nil, err
	}
	return w.scans[i], nil
}

func (w *World) matchScan(x *scan, f core.ScanFilter) bool {
	on := f.MachineID == "" && f.Query == "" || slices.ContainsFunc(x.targets, func(t core.ScanTarget) bool {
		return (f.MachineID == "" || t.Machine.ID == f.MachineID) && (f.Query == "" || contains(t.Machine.Name, f.Query) || contains(t.Target, f.Query))
	})
	state := len(f.States) == 0 || slices.Contains(f.States, x.State)
	if f.NotAll {
		state = len(f.States) > 0 && state || x.State.Ended() && (x.State != core.ScanCompleted || x.MachinesSkipped > 0)
	}
	return on && state && (f.Kind == "" || f.Kind == x.Kind) && (f.State == "" || f.State == x.State) &&
		(f.Trigger == "" || f.Trigger == x.Trigger) && (f.ScheduleID == "" || f.ScheduleID == x.ScheduleID) && !x.CreatedAt.Before(f.Since)
}

// shown is the scan with how many of its machines could be compared.
func (x *scan) shown() core.Scan {
	out := x.Scan
	out.MachinesCompared = 0
	for _, t := range x.targets {
		out.MachinesCompared += btoi(x.Kind == core.KindScan && t.State == core.TargetCompleted && !t.VersionState.Blind())
	}
	return out
}

func (w *World) scansOf(f core.ScanFilter) []core.Scan {
	var out []core.Scan
	for _, x := range w.scans {
		if w.matchScan(x, f) {
			out = append(out, x.shown())
		}
	}
	return out
}

func (s scans) List(ctx context.Context, p core.Principal, f core.ScanFilter, pg core.Page) (core.List[core.Scan], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Scan]{}, err
	}
	return page("scans", w.scansOf(f), pg)
}

func (s scans) Get(ctx context.Context, p core.Principal, id string) (core.Scan, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.Scan{}, err
	}
	return x.shown(), nil
}

func (s scans) Targets(ctx context.Context, p core.Principal, id string, states []core.TargetState, pg core.Page) (core.List[core.ScanTarget], error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.List[core.ScanTarget]{}, err
	}
	var out []core.ScanTarget
	for _, t := range x.targets {
		if len(states) == 0 || slices.Contains(states, t.State) {
			if m := w.machineAt[t.Machine.ID]; m == nil || m.Removed() { // its name stays, and nothing leads to it
				t.Machine.ID = ""
			}
			out = append(out, t)
		}
	}
	return page("targets", out, pg)
}

func (s scans) Times(ctx context.Context, p core.Principal, id string) (core.ScanTimes, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	out := core.ScanTimes{Slowest: []core.SlowMachine{}}
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return out, err
	}
	for _, t := range x.targets {
		if took := t.FinishedAt.Sub(t.StartedAt).Milliseconds(); !t.StartedAt.IsZero() && took >= 0 && (t.State == core.TargetCompleted || t.State == core.TargetFailed) {
			out.Slowest = append(out.Slowest, core.SlowMachine{Machine: t.Machine, Took: took, State: t.State, ErrorKind: t.ErrorKind})
		}
	}
	slices.SortStableFunc(out.Slowest, func(a, b core.SlowMachine) int { return cmp.Compare(b.Took, a.Took) })
	if out.Machines = len(out.Slowest); out.Machines > 0 {
		out.Median, out.Longest = out.Slowest[out.Machines/2].Took, out.Slowest[0].Took
	}
	out.Slowest = out.Slowest[:min(len(out.Slowest), core.MaxSlowest)]
	return out, nil
}

func (s scans) Progress(ctx context.Context, p core.Principal, id string) (core.ScanProgress, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.ScanProgress{}, err
	}
	var marks []byte
	var running []core.ScanTarget
	for _, t := range x.targets {
		mark := t.Mark()
		switch t.State {
		case core.TargetRunning:
			running = append(running, t)
		case core.TargetCompleted:
			if x.Kind == core.KindScan {
				mark = w.markOf(t.Machine.ID)
			}
		}
		marks = append(marks, byte(mark))
	}
	out := core.NewProgress(x.Scan, string(marks), running, w.now())
	for i := range out.Targets {
		// The clock of the sample stands. The time of a check goes on.
		t := running[i]
		out.Targets[i].Since = max(0, int((time.Since(x.started)-time.Duration(t.Position/atOnce)*w.opts.Pace)/time.Second))
	}
	return out, nil
}

// markOf is the mark of a machine that was read.
func (w *World) markOf(id string) core.Mark {
	mark := core.MarkNone
	for _, f := range w.findings {
		if f.Machine.ID != id || f.State != core.FindingOpen || f.Accepted(w.now()) {
			continue
		}
		switch f.Shown() {
		case model.VerdictExposed:
			return core.MarkExposed
		case core.ExposedByVersion:
			mark = core.MarkByVersion
		default:
			if mark == core.MarkNone {
				mark = core.MarkOther
			}
		}
	}
	return mark
}

func (s scans) Report(ctx context.Context, p core.Principal, id string, out io.Writer) error {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	if !x.HasReport {
		return core.NotFoundf("This scan has no report, or no longer.")
	}
	r := model.Report{ScannerVersion: brand.Version, GeneratedAt: x.FinishedAt, Strict: x.Strict, Content: w.contentStatus().Info}
	for _, t := range x.targets {
		tr := model.TargetReport{Target: t.Target, ID: t.Machine.Name, Transport: "ssh", Error: t.Error, Counts: t.Counts, DetectionsEvaluated: t.Evaluated}
		if t.Error == "" {
			for _, f := range w.findings {
				if f.Machine.ID == t.Machine.ID && f.State == core.FindingOpen {
					tr.Findings = append(tr.Findings, *f.result)
				}
			}
		}
		r.Targets = append(r.Targets, tr)
	}
	r.Normalize()
	r.Tally()
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	return e.Encode(r)
}

// chosen returns the enabled machines with these ids or tags.
func (w *World) chosen(all bool, ids, tags []string) []*machine {
	var out []*machine
	for _, m := range w.machines {
		if m.Enabled && (all || slices.Contains(ids, m.ID) || slices.ContainsFunc(tags, func(t string) bool { return hasTag(m, t) })) {
			out = append(out, m)
		}
	}
	return out
}

func (s scans) Start(ctx context.Context, p core.Principal, in core.NewScan) (core.Scan, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Scan{}, err
	}
	ids := in.MachineIDs
	if in.NotCheckedBy != "" {
		x, err := w.scan(in.NotCheckedBy)
		if err != nil {
			return core.Scan{}, err
		}
		ids = append(ids, x.notChecked()...)
	}
	switch {
	case in.All && len(in.MachineIDs)+len(in.Tags) > 0:
		return core.Scan{}, core.Invalidf("machine_ids", "Name machines and tags, or choose all machines, not both.")
	case !in.All && in.NotCheckedBy == "" && len(ids)+len(in.Tags) == 0:
		return core.Scan{}, core.Invalidf("machine_ids", "Name at least one machine or one tag.")
	}
	if err := core.CheckPlanCare(in.Care, core.CadenceOnce); err != nil {
		return core.Scan{}, err
	}
	if err := w.halted(); err != nil {
		return core.Scan{}, err
	}
	ms := w.chosen(in.All, ids, in.Tags)
	if len(ms) == 0 {
		return core.Scan{}, core.Conflictf("There is no machine to scan, or all of them are paused.")
	}
	if in.Once {
		for _, x := range w.scans {
			if !x.State.Ended() && x.Kind == core.KindScan && x.RequestedBy.ID == p.Actor().ID && x.Care == in.Care && time.Since(x.started) < core.TwiceWithin && len(x.targets) == len(ms) &&
				!slices.ContainsFunc(ms, func(m *machine) bool {
					return !slices.ContainsFunc(x.targets, func(t core.ScanTarget) bool { return t.Machine.ID == m.ID })
				}) {
				return x.Scan, nil
			}
		}
	}
	out := w.startScan(p, cmp.Or(in.Kind, core.KindScan), cmp.Or(in.Trigger, core.TriggerManual), in.ScheduleID, in.Strict, ms)
	out.Scope = core.ScanScope{All: in.All, Tags: in.Tags}
	if !in.All && len(in.Tags) == 0 {
		out.Scope.Machine = ms[0].Name
	}
	w.scans[0].Scope, w.scans[0].LogLevel, out.LogLevel = out.Scope, in.LogLevel, in.LogLevel
	w.scans[0].Care, out.Care = in.Care, in.Care
	return out, nil
}

// notChecked are the machines that it has no answer for.
func (x *scan) notChecked() (ids []string) {
	for _, t := range x.targets {
		if t.State.Ended() && t.State != core.TargetCompleted {
			ids = append(ids, t.Machine.ID)
		}
	}
	return ids
}

func (s scans) Left(ctx context.Context, p core.Principal, id string) (int, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return 0, err
	}
	return len(w.chosen(false, x.notChecked(), nil)), nil
}

func (s scans) Cancel(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	if x.State.Ended() {
		return core.Conflictf("This scan has ended already.")
	}
	x.State, x.FinishedAt, x.EndedBy = core.ScanCancelled, x.StartedAt.Add(time.Minute), p.Actor()
	for i := range x.targets {
		if !x.targets[i].State.Ended() {
			x.targets[i].State = core.TargetCancelled
		}
	}
	w.record(p, "scan.cancel", "scan", id, "", nil)
	return nil
}

// ---------- schedules ----------

type schedules struct {
	core.UnimplementedSchedules
	services
}

func (w *World) addSchedules() {
	okafor := w.person("m.okafor")
	all := func(name string, tags []string, c core.Cadence, latest *core.TimeOfDay, next, last time.Time, scan string) core.Schedule {
		x := core.Schedule{ID: ID("schedule", name), Name: name, Machines: []core.MachineRef{}, Tags: tags, Cadence: c, LatestStart: latest, Enabled: true, NextRunAt: next, LastRunAt: last, CreatedBy: okafor, CreatedAt: begin}
		if scan != "" {
			x.LastScanID = ID("scan", scan)
		}
		return x
	}
	clock := func(h, m int) *core.TimeOfDay { return &core.TimeOfDay{Hour: h, Minute: m} }
	const berlin = "Europe/Berlin"
	w.schedules = []core.Schedule{
		all("Nightly scan", []string{}, core.Cadence{Kind: core.CadenceDaily, Hour: 6, Zone: berlin}, clock(6, 30), at(2026, 12, 26, 5, 0), at(2026, 12, 25, 5, 0), "nightly 25"),
		all("Web and edge, weekdays", []string{"edge", "web"}, core.Cadence{Kind: core.CadenceWeekly, Weekdays: []time.Weekday{1, 2, 3, 4, 5}, Hour: 12, Zone: berlin}, nil, at(2026, 12, 25, 11, 0), at(2026, 12, 24, 11, 0), "web 24"),
		all("Offices, in the evening", []string{"office"}, core.Cadence{Kind: core.CadenceWeekly, Weekdays: []time.Weekday{1, 3, 5}, Hour: 18, Zone: "Europe/Lisbon"}, clock(20, 0), at(2026, 12, 25, 18, 0), at(2026, 12, 23, 18, 0), "office 23"),
		all("Legacy, once a month", []string{"legacy"}, core.Cadence{Kind: core.CadenceMonthly, Day: 1, Hour: 23, Zone: berlin}, clock(2, 0), at(2027, 1, 1, 22, 0), at(2026, 12, 1, 22, 0), "legacy 1"),
		all("Build machines, every 8 hours", []string{"build"}, core.Cadence{Kind: core.CadenceHours, Hours: 8, Zone: "UTC"}, nil, time.Time{}, at(2026, 12, 12, 8, 0), "build 12"),
	}
	w.schedules[0].All = true
	w.schedules[0].ChangedBy, w.schedules[0].ChangedAt = okafor, at(2026, 12, 14, 9, 12)
	w.schedules[4].Enabled, w.schedules[4].ChangedBy, w.schedules[4].ChangedAt = false, okafor, at(2026, 12, 12, 9, 30)
}

func (s schedules) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Schedule], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.Schedule]{}, err
	}
	return page("schedules", w.schedules, pg)
}

func (s schedules) Get(ctx context.Context, p core.Principal, id string) (core.Schedule, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.schedules, "schedule", func(x core.Schedule) bool { return x.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.Schedule{}, err
	}
	return w.schedules[i], nil
}

// put fills a schedule from its form.
func (w *World) put(x *core.Schedule, in core.ScheduleInput) error {
	var p core.Problems
	if n := len([]rune(strings.TrimSpace(in.Name))); n == 0 || n > core.MaxMachineName {
		p.Addf("name", "A schedule needs a name with at most %d characters.", core.MaxMachineName)
	}
	if slices.ContainsFunc(w.schedules, func(s core.Schedule) bool { return s.ID != x.ID && fold(s.Name, in.Name) == 0 }) {
		p.Addf("name", "Another schedule has this name.")
	}
	switch named := len(in.MachineIDs)+len(in.Tags) > 0; {
	case in.All && named:
		p.Addf("machine_ids", "Name machines and tags, or choose all machines, not both.")
	case !in.All && !named:
		p.Addf("machine_ids", "Choose all machines, a tag or at least one machine.")
	}
	if p.Add(in.Cadence.Check()); in.Cadence.Kind == core.CadenceQuarterly {
		p.Addf("cadence", "Four scans a year say little. Pick a day of every month at least.")
	}
	p.Add(core.CheckPlanCare(in.Care, in.Cadence.Kind))
	if next, err := in.Cadence.Next(w.now()); in.Enabled && err == nil && next.IsZero() {
		p.Addf("on", "This time has passed. Choose a later one.")
	}
	if err := p.Err(); err != nil {
		return err
	}
	x.Name, x.All, x.Tags, x.Cadence, x.LatestStart, x.Strict, x.Enabled = strings.TrimSpace(in.Name), in.All, append([]string{}, in.Tags...), in.Cadence, in.LatestStart, in.Strict, in.Enabled
	x.Care = in.Care
	x.Machines = []core.MachineRef{}
	for _, m := range w.chosen(false, in.MachineIDs, nil) {
		x.Machines = append(x.Machines, m.Ref())
	}
	x.NextRunAt = time.Time{}
	if in.Enabled {
		x.NextRunAt, _ = in.Cadence.Next(w.now())
	}
	return nil
}

func (s schedules) Create(ctx context.Context, p core.Principal, in core.ScheduleInput) (core.Schedule, error) {
	w, done := s.open(ctx)
	defer done()
	x := core.Schedule{ID: core.NewID(), CreatedBy: p.Actor(), CreatedAt: w.now()}
	if err := cmp.Or(p.Require(core.RoleOperator), w.put(&x, in)); err != nil {
		return core.Schedule{}, err
	}
	if in.Once {
		for _, y := range w.schedules {
			if y.CreatedBy.ID == x.CreatedBy.ID && y.CreatedAt.Equal(x.CreatedAt) && y.All == x.All && slices.Equal(y.Tags, x.Tags) && slices.Equal(y.Machines, x.Machines) && y.NextRunAt.Equal(x.NextRunAt) && y.Cadence.Kind == x.Cadence.Kind && y.Care == x.Care {
				return y, nil
			}
		}
	}
	w.schedules = append(w.schedules, x)
	w.record(p, "schedule.create", "schedule", x.ID, x.Name, nil)
	return x, nil
}

func (s schedules) Update(ctx context.Context, p core.Principal, id string, in core.ScheduleInput) (core.Schedule, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.schedules, "schedule", func(x core.Schedule) bool { return x.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.Schedule{}, err
	}
	if err := w.put(&w.schedules[i], in); err != nil {
		return core.Schedule{}, err
	}
	w.schedules[i].ChangedBy, w.schedules[i].ChangedAt = p.Actor(), w.now()
	w.record(p, "schedule.change", "schedule", id, in.Name, nil)
	return w.schedules[i], nil
}

func (s schedules) Delete(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.schedules, "schedule", func(x core.Schedule) bool { return x.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	w.record(p, "schedule.delete", "schedule", id, w.schedules[i].Name, nil)
	w.schedules = slices.Delete(w.schedules, i, i+1)
	return nil
}

func (s schedules) RunNow(ctx context.Context, p core.Principal, id string) (core.Scan, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.schedules, "schedule", func(x core.Schedule) bool { return x.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.Scan{}, err
	}
	if err := w.halted(); err != nil {
		return core.Scan{}, err
	}
	x := &w.schedules[i]
	var ids []string
	for _, m := range x.Machines {
		ids = append(ids, m.ID)
	}
	out := w.startScan(p, core.KindScan, core.TriggerManual, id, x.Strict, w.chosen(x.All, ids, x.Tags))
	out.Scope = core.ScanScope{All: x.All, Tags: x.Tags}
	w.scans[0].Scope, w.scans[0].Care, out.Care = out.Scope, x.Care, x.Care
	x.LastRunAt, x.LastScanID = w.now(), out.ID
	return out, nil
}

// notReady is the error of a machine that nobody has finished adding.
func notReady(m *machine) string {
	if m.CredentialID == "" {
		return "no SSH key is chosen for this machine"
	}
	return "the host key is not approved"
}
