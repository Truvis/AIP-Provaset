package demo

import (
	"cmp"
	"context"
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

// settings are the short texts about the settings of the design. The
// detection format has no place for them yet.
var settings = []core.SettingFix{
	{DetectionID: "CVE-2024-6387", Setting: "LoginGraceTime 0", File: "/etc/ssh/sshd_config", SideEffect: "sshd can then run out of free connections. That is an outage and not a break-in."},
	{DetectionID: "CVE-2024-47176", Setting: "BrowseRemoteProtocols none", File: "/etc/cups/cups-browsed.conf", SideEffect: "Printers in the network are no longer found by themselves."},
	{DetectionID: "CVE-2025-26465", Setting: "VerifyHostKeyDNS no", File: "/etc/ssh/ssh_config", SideEffect: "New host keys are then confirmed by hand."},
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
	for _, x := range settings {
		if x.Exposed = exposed[x.DetectionID]; x.Exposed == 0 {
			continue
		}
		d := load().detections[x.DetectionID]
		x.Title = d.Title
		if len(d.Mitigations) > 0 {
			x.Description = d.Mitigations[0].Description
		}
		if w.opts.Hostile {
			x.Setting, x.File, x.SideEffect = x.Setting+Hostile, "", x.SideEffect+Hostile
		}
		out.Settings = append(out.Settings, x)
	}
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
			x := core.GoneFinding{Why: map[string]core.SpanEnd{"Machine removed": core.SpanMachineRemoved, "Package removed": core.SpanEnd(core.ResolvedPackageGone)}[g.What], At: g.At.Add(5*time.Hour + 12*time.Minute)}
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
