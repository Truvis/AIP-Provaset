package demo

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// installed are the packages on a machine that come from the source package of
// a finding.
func (w *World) installed(f *finding) []string {
	row := f.result.MatchedRow
	if row == nil {
		return nil
	}
	var out []string
	for name, v := range f.machine.packages {
		if v[1] == row.Package {
			out = append(out, name)
		}
	}
	if len(out) == 0 && f.Package != "" {
		out = []string{f.Package}
	}
	slices.Sort(out)
	return out
}

func (s findings) WithoutUpdate(ctx context.Context, p core.Principal, f core.FindingFilter) (core.WithoutUpdate, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.WithoutUpdate{}, err
	}
	if len(f.States) == 0 {
		f.States = []core.FindingState{core.FindingOpen}
	}
	list, err := w.some(f, "", core.Ascending)
	if err != nil {
		return core.WithoutUpdate{}, err
	}
	out := core.WithoutUpdate{Groups: []core.UnfixedPart{}, Settings: []core.SettingFix{}}
	machines := map[int]map[string]core.MachineRef{}
	exposed := map[string]int{}
	for _, x := range list {
		exposed[x.DetectionID] += btoi(x.Verdict == model.VerdictExposed)
		why, ok := core.WhyUnfixedOf(x)
		if !ok {
			continue
		}
		out.Findings++
		g := core.UnfixedPart{Package: cmp.Or(x.Fix.Package, x.Package), System: x.OS, Why: why}
		if g.Package == "openssh-client" { // the sample names the source package here
			g.Package = "openssh"
		}
		if why == core.UnfixedBanner {
			g.System = ""
		}
		i := slices.IndexFunc(out.Groups, func(o core.UnfixedPart) bool { return o.Package == g.Package && o.System == g.System && o.Why == g.Why })
		if i < 0 {
			i = len(out.Groups)
			out.Groups, machines[i] = append(out.Groups, g), map[string]core.MachineRef{}
		}
		out.Groups[i].Findings++
		machines[i][x.Machine.ID] = x.Machine
	}
	for i := range out.Groups {
		g := &out.Groups[i]
		if g.Machines = len(machines[i]); g.Machines == 1 {
			for _, m := range machines[i] {
				g.Machine = &m
			}
		}
	}
	slices.SortStableFunc(out.Groups, func(a, b core.UnfixedPart) int {
		return cmp.Or(btoi(a.Why == core.UnfixedBanner)-btoi(b.Why == core.UnfixedBanner), b.Findings-a.Findings, cmp.Compare(b.Package, a.Package), cmp.Compare(b.System, a.System))
	})
	for _, id := range slices.Sorted(maps.Keys(exposed)) {
		d := load().detections[id]
		if d == nil || exposed[id] == 0 {
			continue
		}
		for _, m := range d.Mitigations {
			x := core.SettingOf(d, m)
			if x.Exposed = exposed[id]; w.opts.Hostile {
				x.Setting, x.File, x.SideEffect = x.Setting+Hostile, "", x.SideEffect+Hostile
			}
			out.Settings = append(out.Settings, x)
		}
	}
	slices.SortStableFunc(out.Settings, func(a, b core.SettingFix) int { return b.Exposed - a.Exposed })
	return out, nil
}

func (s findings) Gone(ctx context.Context, p core.Principal, since time.Time) (core.Gone, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.Gone{}, err
	}
	out := core.Gone{Items: []core.GoneFinding{}}
	if w.opts.Size == Usual {
		for _, g := range load().closed.Gone {
			x := core.GoneFinding{N: 1, Why: map[string]core.SpanEnd{"Machine removed": core.SpanMachineRemoved, "Package removed": core.SpanEnd(core.ResolvedPackageGone)}[g.What], At: g.At.Add(5*time.Hour + 12*time.Minute)}
			x.Finding = core.Finding{ID: ID("finding", g.ID+"/"+g.Machine), DetectionID: g.ID, Title: load().detections[g.ID].Title, Machine: core.MachineRef{ID: ID("machine", g.Machine), Name: g.Machine}, State: core.FindingRemoved, Status: core.FindingRemoved}
			if w.opts.Hostile {
				x.Finding.Machine.Name += Hostile
			}
			if !x.At.Before(since) {
				out.Items = append(out.Items, x)
			}
		}
	}
	slices.SortStableFunc(out.Items, func(a, b core.GoneFinding) int { return b.At.Compare(a.At) })
	return out, nil
}
