package demo

import (
	"cmp"
	"context"
	"encoding/json"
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
		x.targets = append(x.targets, core.ScanTarget{ScanID: id, Position: i, Machine: m.Ref(), Target: m.Target, State: core.TargetQueued})
	}
	return x
}

// startScan queues a scan. It begins at once.
func (w *World) startScan(p core.Principal, kind core.ScanKind, trigger core.ScanTrigger, schedule string, strict bool, ms []*machine) core.Scan {
	x := w.newScan(core.NewID(), w.now(), trigger, p.Actor(), ms)
	x.Kind, x.ScheduleID, x.Strict = kind, schedule, strict || w.stale()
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
				t.Step = 1 + int(4*since/w.opts.Pace)
				t.Phase = core.ScanSteps()[t.Step-1]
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
	t.StartedAt = x.StartedAt.Add(time.Duration(t.Position/atOnce) * 30 * time.Second)
	t.Step, t.Phase, t.FinishedAt = 0, "", t.StartedAt.Add(38*time.Second)
	m := w.machineAt[t.Machine.ID]
	if m == nil {
		t.State, t.Error, t.ErrorKind = core.TargetFailed, "the machine was deleted", core.ErrorOther
		return
	}
	at := t.FinishedAt
	if core.TroubleOf(m.Machine) != core.TroubleNone && !(m.HostKey == core.HostKeyApproved && m.LastError == "") {
		t.State, t.Access, t.ErrorKind = core.TargetFailed, core.AccessNone, cmp.Or(m.Access.ErrorKind, core.ErrorHostKey)
		t.Error = cmp.Or(m.raw, "the host key is not approved")
		m.LastScanAt = at
		return
	}
	t.State, t.Access, t.Facts, t.Unknown, t.UnknownFacts, t.Lost = core.TargetCompleted, m.Access.Level, m.Access.Facts, m.Access.Unknown, len(m.Access.Unknown), m.Access.Lost
	t.Evaluated = len(load().ids)
	if x.Kind == core.KindAccess {
		m.AccessCheckedAt = at
		return
	}
	m.LastScanAt, m.LastGoodScanAt, m.AccessCheckedAt = at, at, cmp.Or(m.AccessCheckedAt, at)
	m.OS = cmp.Or(m.OS, "Debian 12")
	for _, f := range w.findings {
		if f.machine != m || f.State != core.FindingOpen {
			continue
		}
		f.UncheckedSince = time.Time{}
		// In the sample an update has arrived when somebody has reported the
		// finding as fixed. A scan of a real machine reads the version.
		if f.Work.State == core.WorkReportedFixed && f.FixedVersion != "" {
			w.close(f, core.ResolvedFixedVersion, newer(f.FixedVersion), at, x.ID)
			continue
		}
		f.LastSeenAt, f.LastScanID = at, x.ID
	}
	w.tallyTarget(t, m)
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
	for _, f := range w.findings {
		if f.machine == m && f.State == core.FindingOpen {
			t.Counts.Add(f.Verdict)
		}
	}
}

func (w *World) finishScan(x *scan) {
	x.FinishedAt = x.StartedAt.Add(time.Minute)
	x.MachinesFailed, x.Counts = 0, model.Counts{}
	for _, t := range x.targets {
		x.MachinesFailed += btoi(t.State == core.TargetFailed)
		x.Counts.Merge(t.Counts)
		if t.FinishedAt.After(x.FinishedAt) {
			x.FinishedAt = t.FinishedAt
		}
	}
	x.HasReport = true
	switch {
	case x.MachinesFailed == 0:
		x.State = core.ScanCompleted
	case x.MachinesFailed == len(x.targets):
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
				return &core.RunningCheck{ScanID: x.ID, Step: t.Step, StartedAt: x.StartedAt}
			}
		}
	}
	return nil
}

// pastScan is a scan that has ended. good were read and failed were not.
func (w *World) pastScan(name string, started time.Time, took time.Duration, trigger core.ScanTrigger, by core.Actor, good, failed []*machine) *scan {
	x := w.newScan(ID("scan", name), started, trigger, by, slices.Concat(good, failed))
	x.StartedAt, x.FinishedAt, x.HasReport = started, started.Add(took), true
	for i := range x.targets {
		t := &x.targets[i]
		m := w.machineAt[t.Machine.ID]
		t.StartedAt, t.FinishedAt = started, started.Add(min(took, 40*time.Second+time.Duration(i)*time.Second))
		if slices.Contains(failed, m) {
			t.State, t.Access, t.Error, t.ErrorKind = core.TargetFailed, core.AccessNone, cmp.Or(m.raw, "the host key is not approved"), cmp.Or(m.Access.ErrorKind, core.ErrorHostKey)
			continue
		}
		t.State, t.Access, t.Facts, t.Unknown, t.UnknownFacts, t.Lost = core.TargetCompleted, m.Access.Level, m.Access.Facts, m.Access.Unknown, len(m.Access.Unknown), m.Access.Lost
		t.Evaluated = len(load().ids)
		w.tallyTarget(t, m)
		x.Counts.Merge(t.Counts)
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
	office, officeBad := tagged("office")
	w.scans = append(w.scans,
		schedule(w.pastScan("nightly 25", at(2026, 12, 25, 5, 0), 12*time.Minute, core.TriggerSchedule, scheduler, good, bad), "Nightly scan"),
		w.pastScan("check 24", at(2026, 12, 24, 16, 20), 54*time.Second, core.TriggerManual, okafor, long, nil))
	stopped := w.pastScan("stopped 24", at(2026, 12, 24, 13, 50), 4*time.Minute, core.TriggerManual, hale, good, bad)
	stopped.State, stopped.HasReport, stopped.MachinesFailed = core.ScanCancelled, false, 0
	for i := range stopped.targets {
		if t := &stopped.targets[i]; i >= 12 {
			*t = core.ScanTarget{ScanID: t.ScanID, Position: t.Position, Machine: t.Machine, Target: t.Target, State: core.TargetCancelled}
		}
	}
	w.scans = append(w.scans, stopped, schedule(w.pastScan("web 24", at(2026, 12, 24, 11, 0), 5*time.Minute, core.TriggerSchedule, scheduler, web, webBad), "Web and edge, weekdays"),
		schedule(w.pastScan("nightly 24", at(2026, 12, 24, 5, 0), 11*time.Minute, core.TriggerSchedule, scheduler, good, bad), "Nightly scan"))
	cut := schedule(w.pastScan("office 23", at(2026, 12, 23, 18, 0), 2*time.Hour, core.TriggerSchedule, scheduler, office, officeBad), "Offices, in the evening")
	cut.StartBefore = at(2026, 12, 23, 20, 0)
	for i := range cut.targets {
		if t := &cut.targets[i]; i >= 3 {
			*t = core.ScanTarget{ScanID: t.ScanID, Position: t.Position, Machine: t.Machine, Target: t.Target, State: core.TargetSkipped}
			cut.MachinesSkipped++
		}
	}
	cut.State, cut.MachinesFailed = core.ScanCompletedWithErrors, 0
	broken := w.pastScan("nightly 20", at(2026, 12, 20, 5, 0), 5*time.Minute, core.TriggerSchedule, scheduler, good, nil)
	broken.State, broken.HasReport = core.ScanInterrupted, false
	for i := range broken.targets {
		if t := &broken.targets[i]; i >= 17 {
			*t = core.ScanTarget{ScanID: t.ScanID, Position: t.Position, Machine: t.Machine, Target: t.Target, State: core.TargetInterrupted}
		}
	}
	old := w.pastScan("deploy 16", at(2026, 12, 16, 9, 30), 0, core.TriggerAPI, deploy, web, nil)
	old.State, old.HasReport, old.Counts, old.ContentVersion, old.ContentStale = core.ScanFailed, false, model.Counts{}, 40, true
	old.Error = "The detection content is older than content.max_content_age allows. Nothing was scanned."
	for i := range old.targets {
		t := &old.targets[i]
		*t = core.ScanTarget{ScanID: t.ScanID, Position: t.Position, Machine: t.Machine, Target: t.Target, State: core.TargetCancelled}
	}
	w.scans = append(w.scans, cut)
	for d := 23; d > 1; d-- {
		if d == 20 {
			w.scans = append(w.scans, schedule(broken, "Nightly scan"))
			continue
		}
		if d == 16 {
			w.scans = append(w.scans, old)
		}
		name := "of " + at(2026, 12, d, 0, 0).Format(time.DateOnly)
		w.scans = append(w.scans, schedule(w.pastScan(name, at(2026, 12, d, 5, 0), 11*time.Minute, core.TriggerSchedule, scheduler, good, nil), "Nightly scan"))
	}
	slices.SortStableFunc(w.scans, func(a, b *scan) int { return b.CreatedAt.Compare(a.CreatedAt) })
}

func (w *World) scan(id string) (*scan, error) {
	i, err := find(w.scans, "scan", func(x *scan) bool { return x.ID == id })
	if err != nil {
		return nil, err
	}
	return w.scans[i], nil
}

func (s scans) List(ctx context.Context, p core.Principal, f core.ScanFilter, pg core.Page) (core.List[core.Scan], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Scan]{}, err
	}
	var out []core.Scan
	for _, x := range w.scans {
		on := f.MachineID == "" || slices.ContainsFunc(x.targets, func(t core.ScanTarget) bool { return t.Machine.ID == f.MachineID })
		if on && (f.Kind == "" || f.Kind == x.Kind) && (f.State == "" || f.State == x.State) && (f.Trigger == "" || f.Trigger == x.Trigger) && (f.ScheduleID == "" || f.ScheduleID == x.ScheduleID) {
			out = append(out, x.Scan)
		}
	}
	return page("scans", out, pg)
}

func (s scans) Get(ctx context.Context, p core.Principal, id string) (core.Scan, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.Scan{}, err
	}
	return x.Scan, nil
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
			out = append(out, t)
		}
	}
	return page("targets", out, pg)
}

func (s scans) Progress(ctx context.Context, p core.Principal, id string) (core.ScanProgress, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.ScanProgress{}, err
	}
	out := core.ScanProgress{ID: x.ID, State: x.State, Total: len(x.targets), FinishedAt: x.FinishedAt, Targets: []core.ScanTarget{}, Counts: map[string]int{}}
	names := core.ProgressCounts()
	for _, n := range names {
		out.Counts[n] = 0
	}
	var marks []byte
	for _, t := range x.targets {
		mark := core.ProgressWaiting
		switch {
		case t.State == core.TargetRunning:
			mark = core.ProgressRunning
			out.Targets = append(out.Targets, t)
		case t.State == core.TargetCompleted:
			mark = w.markOf(t.Machine.ID)
			out.Done++
		case t.State.Ended():
			mark = core.ProgressFailed
			out.Done++
			out.Failed++
		}
		marks = append(marks, byte(mark))
		out.Counts[names[mark]]++
	}
	out.Marks = string(marks)
	return out, nil
}

// markOf is the mark of a machine that was read.
func (w *World) markOf(id string) core.ProgressMark {
	mark := core.ProgressNothing
	for _, f := range w.findings {
		if f.Machine.ID != id || f.State != core.FindingOpen || f.Accepted(w.now()) {
			continue
		}
		switch f.Shown() {
		case model.VerdictExposed:
			return core.ProgressExposed
		case core.ExposedByVersion:
			mark = core.ProgressByVersion
		default:
			if mark == core.ProgressNothing {
				mark = core.ProgressOther
			}
		}
	}
	return mark
}

func (s scans) Report(ctx context.Context, p core.Principal, id string) ([]byte, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return nil, err
	}
	if !x.HasReport {
		return nil, core.NotFoundf("This scan has no report, or no longer.")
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
	return json.MarshalIndent(r, "", "  ")
}

// chosen returns the enabled machines with these ids or tags.
func (w *World) chosen(ids, tags []string) []*machine {
	var out []*machine
	for _, m := range w.machines {
		if m.Enabled && (slices.Contains(ids, m.ID) || slices.ContainsFunc(tags, func(t string) bool { return hasTag(m, t) })) {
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
	ms := w.chosen(in.MachineIDs, in.Tags)
	if len(ms) == 0 {
		return core.Scan{}, core.Invalidf("machines", "Choose at least one machine that is switched on.")
	}
	return w.startScan(p, cmp.Or(in.Kind, core.KindScan), cmp.Or(in.Trigger, core.TriggerManual), in.ScheduleID, in.Strict, ms), nil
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
	x.State, x.FinishedAt = core.ScanCancelled, x.StartedAt.Add(time.Minute)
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
	var every []string
	for _, t := range w.tags() {
		every = append(every, t.Tag)
	}
	clock := func(h, m int) *core.TimeOfDay { return &core.TimeOfDay{Hour: h, Minute: m} }
	const berlin = "Europe/Berlin"
	w.schedules = []core.Schedule{
		all("Nightly scan", every, core.Cadence{Kind: core.CadenceDaily, Hour: 6, Zone: berlin}, clock(6, 30), at(2026, 12, 26, 5, 0), at(2026, 12, 25, 5, 0), "nightly 25"),
		all("Web and edge, weekdays", []string{"edge", "web"}, core.Cadence{Kind: core.CadenceWeekly, Weekdays: []time.Weekday{1, 2, 3, 4, 5}, Hour: 12, Zone: berlin}, nil, at(2026, 12, 25, 11, 0), at(2026, 12, 24, 11, 0), "web 24"),
		all("Offices, in the evening", []string{"office"}, core.Cadence{Kind: core.CadenceWeekly, Weekdays: []time.Weekday{1, 3, 5}, Hour: 18, Zone: "Europe/Lisbon"}, clock(20, 0), at(2026, 12, 25, 18, 0), at(2026, 12, 23, 18, 0), "office 23"),
		all("Legacy, once a month", []string{"legacy"}, core.Cadence{Kind: core.CadenceMonthly, Day: 1, Hour: 23, Zone: berlin}, clock(2, 0), at(2027, 1, 1, 22, 0), at(2026, 12, 1, 22, 0), ""),
		all("Build machines, every 8 hours", []string{"build"}, core.Cadence{Kind: core.CadenceHours, Hours: 8, Zone: "UTC"}, nil, time.Time{}, at(2026, 12, 12, 8, 0), ""),
	}
	w.schedules[4].Enabled = false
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
	if len(in.MachineIDs) == 0 && len(in.Tags) == 0 {
		p.Addf("machines", "Choose machines or a tag.")
	}
	p.Add(in.Cadence.Check())
	if err := p.Err(); err != nil {
		return err
	}
	x.Name, x.Tags, x.Cadence, x.LatestStart, x.Strict, x.Enabled = strings.TrimSpace(in.Name), append([]string{}, in.Tags...), in.Cadence, in.LatestStart, in.Strict, in.Enabled
	x.Machines = []core.MachineRef{}
	for _, m := range w.chosen(in.MachineIDs, nil) {
		x.Machines = append(x.Machines, m.Ref())
	}
	x.NextRunAt = time.Time{}
	if in.Enabled {
		// Near enough for a sample: the engine knows every kind of cadence.
		x.NextRunAt, _ = core.TimeOfDay{Hour: in.Cadence.Hour, Minute: in.Cadence.Minute}.NextAfter(w.now(), in.Cadence.Zone)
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
	x := &w.schedules[i]
	var ids []string
	for _, m := range x.Machines {
		ids = append(ids, m.ID)
	}
	out := w.startScan(p, core.KindScan, core.TriggerManual, id, x.Strict, w.chosen(ids, x.Tags))
	x.LastRunAt, x.LastScanID = w.now(), out.ID
	return out, nil
}
