package scan

import (
	"context"
	"runtime/debug"
	"slices"

	"provaset/internal/applies"
	"provaset/internal/collect"
	"provaset/internal/inuse"
	"provaset/internal/kernelparts"
	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/report"
)

// used is what a look at the target says about what it uses.
type used struct {
	running *model.RunningFact
	parts   *model.KernelPartsFact
	kernel  *kernelparts.Machine
	// readings are the answers to what the conditions of the flaws ask.
	readings map[string]model.Reading
	depends  map[string][]string
}

// inUse finds out what the machine has in use and what the conditions of its flaws ask, writes
// into the findings whether they apply, and makes the inventory for its page. Nothing of it is
// needed for a verdict. So a look that takes too long or breaks leaves everything "not known"
// and the scan good. An error is there only when the connection is lost: nothing of such a
// scan counts, wherever it broke off.
func (s *scanner) inUse(ctx context.Context, t collect.Transport, facts *model.Facts, tr *model.TargetReport, r *results) (users report.Users, err error) {
	defer func() {
		if x := recover(); x != nil {
			s.warnf("internal error while looking at what runs on %s: %v\n%s", tr.Target, x, debug.Stack())
			users, err = nil, nil
		}
	}()
	parts := inuse.New(facts, t.Live(), s.data.KernelParts(), nil).Parts
	flaws, packages, asks := kernelFlaws(tr.Findings), flawedPackages(facts, tr.Findings), applies.Wants(s.data.Applies(facts.OS), tr.Findings, parts)
	got := &used{}
	_, lost := s.guard(ctx, t, func() (*model.Facts, error) {
		look := *facts // this can go on after the time is over, and must not write into what others read
		*got = s.look(ctx, t, &look, flaws, packages, asks)
		return nil, collect.Lost(t)
	})
	switch {
	case ctx.Err() != nil:
		got = &used{} // the look may still be at work
	case lost != nil:
		return nil, lost
	}
	facts.Running, facts.KernelParts = got.running, got.parts
	facts.Readings = got.readings
	if got.depends != nil {
		facts.Depends = got.depends
	}
	j := inuse.New(facts, t.Live(), s.data.KernelParts(), got.kernel)
	j.Mark(tr.Findings)
	judge := applies.New(s.data.Applies(facts.OS), facts, parts)
	tr.Conditions = judge.Mark(tr.Findings)
	for _, said := range r.said {
		if f := said.Finding; f != nil && f.Verdict.Listed() {
			f.InUse = j.Of(f)
			f.Applies = judge.Of(f)
		}
	}
	tr.Inventory = inuse.Inventory(facts)
	return j.Users, nil
}

// look asks the target.
func (s *scanner) look(ctx context.Context, t collect.Transport, facts *model.Facts, flaws, packages []string, asks []applies.Ask) (out used) {
	out.running = collect.Running(ctx, t, facts, packages)
	out.depends = facts.Depends
	defer func() { out.readings = collect.Readings(ctx, t, facts, out.running, out.kernel, asks) }()
	parts := s.data.KernelParts()
	if len(flaws) == 0 || parts == nil && !slices.ContainsFunc(asks, func(a applies.Ask) bool { return a.OfKernel() }) {
		if t.Live() {
			out.parts = collect.KernelOf(ctx, t, facts)
		}
		return out
	}
	place, ok := inuse.New(facts, t.Live(), parts, nil).Place()
	out.kernel, out.parts = collect.KernelParts(ctx, t, facts, func(m *kernelparts.Machine) bool {
		return ok && slices.ContainsFunc(flaws, func(id string) bool { return parts.Missing(id, place, m) })
	})
	if out.parts != nil && ok {
		out.parts.Tree = place.Tree.Name
		out.parts.Proven = place.Proven && out.kernel.SameBuild && out.kernel.Settings != nil
	}
	return out
}

// kernelFlaws are the ids of the findings about a kernel.
func kernelFlaws(findings []model.Finding) (out []string) {
	for i := range findings {
		for _, a := range findings[i].Affected {
			if kernels.IsSource(a.Ecosystem, a.Source) && kernels.IsImage(a.Ecosystem, a.Package) {
				out = append(out, findings[i].ID)
				break
			}
		}
	}
	return out
}

// flawedPackages are the installed packages of the sources in which flaws were found, without
// those of the kernel.
func flawedPackages(facts *model.Facts, findings []model.Finding) (out []string) {
	sources := map[string]bool{}
	for i := range findings {
		f := &findings[i]
		for _, a := range f.Affected {
			if !kernels.IsSource(a.Ecosystem, a.Source) {
				sources[a.Source] = true
			}
		}
		if p, ok := facts.Pkg[f.Package]; ok && len(f.Affected) == 0 {
			source, _ := kernels.Alias(p.EffectiveSource(f.Package), "")
			sources[source] = true
		}
	}
	for name, p := range facts.Pkg {
		if source, _ := kernels.Alias(p.EffectiveSource(name), ""); sources[source] {
			out = append(out, name)
		}
	}
	return out
}

// setting reports whether a detection names a setting that ends its flaw.
func (s *scanner) setting(id string) bool { return s.settings[id] }

func settingsOf(dets []*model.Detection) map[string]bool {
	out := map[string]bool{}
	for _, d := range dets {
		if len(d.Mitigations) > 0 {
			out[d.ID] = true
		}
	}
	return out
}

// shuts says which steps shut some findings out, from the conditions that were read.
func shuts(conditions []model.ConditionRead) report.Shuts {
	return func(findings []*model.Finding) []model.ShutBy { return applies.ShutBy(findings, conditions) }
}
