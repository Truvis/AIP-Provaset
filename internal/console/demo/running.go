package demo

import (
	"cmp"
	"context"
	"slices"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What listens and runs on the machines of the sample, taken from the same facts that
// their logs have.

// runs gives the facts of a machine the programs of its packages.
func runs(m *machine, f *model.Facts) {
	yes := true
	program := func(name, unit, exe string, listen ...model.Listener) {
		old := slices.ContainsFunc(m.OldPrograms, func(p core.OldProgram) bool { return p.Name == name && !p.Removed })
		if f.Instances == nil {
			f.Instances = map[string][]model.Instance{}
		}
		f.Instances[name] = append(f.Instances[name], model.Instance{Start: model.StartSystemd, Name: unit, Enabled: &yes, Running: &yes, Exe: exe, Replaced: &old, Args: []string{}, Listen: listen})
	}
	for _, p := range f.Pkg {
		switch {
		case f.Instances[p.Source] != nil || p.Source == "openssh" && f.Instances["sshd"] != nil:
		case p.Source == "openssh":
			unit, ok := map[string]string{"rhel": "sshd.service", "alpine": "sshd"}[f.OS.Family]
			if !ok {
				unit = "ssh.service"
			}
			program("sshd", unit, "/usr/sbin/sshd", model.Listener{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "sshd"})
		case p.Source == "nginx":
			ports := []model.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 80, Process: "nginx"}, {Proto: "tcp", Address: "0.0.0.0", Port: 443, Process: "nginx"}}
			program("nginx", "nginx.service", "/usr/sbin/nginx", ports...)
			f.Listeners = append(f.Listeners, ports...)
		}
	}
}

// watchedServices is what the last good scan saw on a machine, with the scan that it
// belongs to.
type watchedServices struct {
	at time.Time
	core.MachineServices
}

// servicesOf is what the last good scan of a machine saw. The machine that has waited
// longest for a scan was last read by a version that did not look.
func (w *World) servicesOf(m *machine) core.MachineServices {
	if m.LastGoodScanAt.IsZero() || m.Kind == core.AccessWeb {
		return core.MachineServices{Ports: []core.ListeningPort{}, Programs: []core.MachineProgram{}}
	}
	if x, ok := w.services[m.ID]; ok && x.at.Equal(m.LastGoodScanAt) {
		return x.MachineServices
	}
	if w.services == nil {
		w.services = map[string]watchedServices{}
	}
	s := core.MachineServices{Ports: []core.ListeningPort{}, Programs: []core.MachineProgram{}}
	if Now.Sub(m.LastGoodScanAt) < core.FreshDays*24*time.Hour {
		s = core.ServicesOfFacts(w.factsOf(m))
	}
	w.services[m.ID] = watchedServices{m.LastGoodScanAt, s}
	return s
}

func (t *deskTx) ServicesOf(ctx context.Context, id string) (core.MachineServices, error) {
	w, done := t.open(ctx)
	defer done()
	m := w.machineAt[id]
	if m == nil {
		return core.MachineServices{}, gone("machine")
	}
	return w.servicesOf(m), nil
}

func (t *deskTx) ProgramsOf(ctx context.Context, fixKeys, machineIDs []string) (map[string][]core.RunningProgram, error) {
	w, done := t.open(ctx)
	defer done()
	out := map[string][]core.RunningProgram{}
	for _, key := range fixKeys {
		fix, err := core.ParseFixKey(key)
		if err != nil {
			return nil, err
		}
		if list := w.programsOf(fix, machineIDs); len(list) > 0 {
			out[key] = list
		}
	}
	return out, nil
}

// programsOf are the programs that run from the package of an update, on some machines
// or on all that need it.
func (w *World) programsOf(fix core.Fix, machineIDs []string) []core.RunningProgram {
	machines := map[string]bool{}
	for _, id := range machineIDs {
		machines[id] = true
	}
	if len(machineIDs) == 0 {
		for _, f := range w.findings {
			if f.State == core.FindingOpen && f.Fix == fix {
				machines[f.machine.ID] = true
			}
		}
	}
	var out []core.RunningProgram
	for _, m := range w.machines {
		if !machines[m.ID] {
			continue
		}
		for _, p := range w.servicesOf(m).Programs {
			if p.Running == nil || !*p.Running || !slices.Contains(p.Names, fix.Package) {
				continue
			}
			i := slices.IndexFunc(out, func(x core.RunningProgram) bool { return x.Name == p.Name && x.Unit == p.Unit })
			if i < 0 {
				i, out = len(out), append(out, core.RunningProgram{Name: p.Name, Unit: p.Unit})
			}
			out[i].Machines++
		}
	}
	return out
}

// updates are the updates that the last three parts of a filter leave, nil when it does
// not have them.
func (w *World) updates(q core.FindingFilter) (map[core.Fix]bool, error) {
	if len(q.UpdateAttacks) == 0 && q.UpdateTask == nil && len(q.UpdateRestart) == 0 {
		return nil, nil
	}
	rest := q
	rest.UpdateAttacks, rest.UpdateTask, rest.UpdateRestart = nil, nil, nil
	list, err := w.matching(rest)
	if err != nil {
		return nil, err
	}
	worst := map[core.Fix]core.Attack{}
	for _, f := range list {
		if a, known := worst[f.Fix]; !known || f.Attacks.Answer.Weight() > a.Weight() {
			worst[f.Fix] = f.Attacks.Answer
		}
	}
	tasks := map[string]bool{}
	if q.UpdateTask != nil {
		for _, t := range w.tasksNow(func(x *deskTask) bool { return x.EndedAt.IsZero() && x.Kind == core.TaskUpdate }) {
			tasks[t.FixKey] = tasks[t.FixKey] || t.State.Open()
		}
	}
	out := map[core.Fix]bool{}
	for fix, answer := range worst {
		out[fix] = (len(q.UpdateAttacks) == 0 || slices.Contains(q.UpdateAttacks, answer)) && (q.UpdateTask == nil || *q.UpdateTask == tasks[fix.Key()]) &&
			(len(q.UpdateRestart) == 0 || fix.Kind == core.FixUpdate && slices.Contains(q.UpdateRestart, core.RestartOf(fix, w.programsOf(fix, nil)).Kind))
	}
	return out, nil
}

// inOpenTask reports whether an open task takes care of a finding.
func (w *World) inOpenTask(f *finding) bool {
	return slices.ContainsFunc(w.desk.tasks, func(x *deskTask) bool {
		return x.EndedAt.IsZero() && x.has(f) && slices.Contains(x.machines, f.machine.ID)
	})
}

// measuredSince is the day from which the scans of the sample keep what this version
// measures. The ones before are those of an older version.
var measuredSince = at(2026, 12, 20, 0, 0)

// exposedOn counts the exposed findings of a machine, and those that attackers use.
func (w *World) exposedOn(m *machine) (all, used core.ExposedCounts) {
	for _, f := range w.findings {
		if f.machine != m || f.State != core.FindingOpen {
			continue
		}
		proven, version := btoi(f.Shown() == model.VerdictExposed), btoi(f.Shown() == core.ExposedByVersion)
		all.Exposed, all.ByVersion = all.Exposed+proven, all.ByVersion+version
		if f.KEV {
			used.Exposed, used.ByVersion = used.Exposed+proven, used.ByVersion+version
		}
	}
	return all, used
}

// measure keeps what a scan says about a machine beside its numbers.
func (w *World) measure(t *core.ScanTarget, m *machine) {
	if t.StartedAt.Before(measuredSince) {
		return
	}
	all, used := w.exposedOn(m)
	switch t.State {
	case core.TargetCompleted:
		t.Used = &used
	case core.TargetFailed:
		t.Was = &all
	}
}

func (w *World) targetsOf(x *scan, f core.TargetFilter) []core.ScanTarget {
	var out []core.ScanTarget
	for _, t := range x.targets {
		var tags []string
		if m := w.machineAt[t.Machine.ID]; m != nil {
			t.Owner, tags = m.Owner, m.Tags
		}
		if f.Matches(t, t.Owner, tags) {
			out = append(out, t)
		}
	}
	return out
}

func (s scans) Machines(ctx context.Context, p core.Principal, id string, f core.TargetFilter, pg core.Page) (core.List[core.ScanTarget], error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.List[core.ScanTarget]{}, err
	}
	return page("targets", w.targetsOf(x, f), pg)
}

func (s scans) CountMachines(ctx context.Context, p core.Principal, id string, f core.TargetFilter) (int, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return 0, err
	}
	return len(w.targetsOf(x, f)), nil
}

// lastScanOf is the newest scan that has checked a machine.
func (w *World) lastScanOf(m *machine) string {
	for _, x := range w.scans {
		for _, t := range x.targets {
			if t.Machine.ID == m.ID && t.State == core.TargetCompleted && x.Kind == core.KindScan {
				return x.ID
			}
		}
	}
	return ""
}

func (s scans) OfDetection(ctx context.Context, p core.Principal, id string) (core.DetectionRuns, error) {
	w, done := s.open(ctx)
	defer done()
	out := core.DetectionRuns{Changed: []core.ChangedAnswer{}}
	if err := p.Require(core.RoleViewer); err != nil || load().detections[id] == nil {
		out.SetTimes(nil)
		return out, err
	}
	last, took := map[*machine]string{}, map[string]int64{}
	for _, m := range w.machines {
		if m.Kind == core.AccessSSH && m.Enabled && core.TroubleOf(m.Machine) == core.TroubleNone {
			out.Machines++
			last[m] = w.lastScanOf(m)
			took[m.ID] = 80 + int64(digest(id + m.ID)[0])
		}
	}
	for _, f := range w.findings {
		n := len(f.events)
		if f.DetectionID != id || n == 0 || last[f.machine] == "" || f.events[n-1].ScanID != last[f.machine] {
			continue
		}
		e := f.events[n-1]
		x := core.ChangedAnswer{Machine: f.machine.Ref(), FindingID: f.ID, ScanID: e.ScanID, At: e.At}
		switch e.Kind {
		case core.EventOpened, core.EventReopened:
			x.Change = core.AnswerNew
			out.New++
		case core.EventResolved, core.EventRetired:
			x.Change = core.AnswerGone
			out.Gone++
		case core.EventChanged:
			x.Change = core.AnswerAnother
			out.Another++
		default:
			continue
		}
		out.Changed = append(out.Changed, x)
	}
	out.SetTimes(took)
	return out, nil
}

func (s scans) FailedDetections(ctx context.Context, p core.Principal) (map[string]int, error) {
	return map[string]int{}, p.Require(core.RoleViewer)
}
