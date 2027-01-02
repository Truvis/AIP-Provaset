package scan

import (
	"context"
	"maps"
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

// seen is what a look at a running target leaves for the answers that come last.
type seen struct {
	facts *model.Facts
	use   *inuse.Judge
	parts applies.Parts
}

// inUse finds out what the machine has in use and what the conditions of its flaws ask, and
// makes the inventory for its page. Nothing of it is needed for a verdict. So a look that
// takes too long or breaks leaves everything "not known" and the scan good. An error is there
// only when the connection is lost: nothing of such a scan counts, wherever it broke off.
func (s *scanner) inUse(ctx context.Context, t collect.Transport, facts *model.Facts, tr *model.TargetReport) (out *seen, err error) {
	out = &seen{facts: facts}
	defer func() {
		if x := recover(); x != nil {
			s.warnf("internal error while looking at what runs on %s: %v\n%s", tr.Target, x, debug.Stack())
			out, err = &seen{facts: facts}, nil
		}
	}()
	rules := s.data.Applies(facts.OS).Rules
	parts := inuse.New(facts, t.Live(), s.data.KernelParts(), nil, rules).Parts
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
	out.use, out.parts = inuse.New(facts, t.Live(), s.data.KernelParts(), got.kernel, rules), parts
	tr.Inventory = inuse.Inventory(facts)
	return out, nil
}

// answers says for every finding what the machine does with the thing that the flaw is in and
// whether it applies, and lists what to fix first. It comes last, when the verdicts stand and
// the real tests have been made: whatever is known about a flaw counts in one answer. x is
// nil for a target that is no running Unix system.
func (s *scanner) answers(tr *model.TargetReport, found answers, x *seen) {
	var users report.Users
	defer func() {
		if x := recover(); x != nil {
			s.warnf("internal error while answering what applies on %s: %v\n%s", tr.Target, x, debug.Stack())
			tr.Conditions = nil
			for i := range tr.Findings {
				tr.Findings[i].Applies = nil
			}
		}
		tr.ToFix = report.ToFix(tr.Findings, s.setting, users, shuts(tr.Conditions))
	}()
	var judge *applies.Judge
	switch {
	case x == nil:
		inuse.MarkSystems(tr.Findings)
		judge = applies.New(nil, &model.Facts{}, nil)
		judge.NotLooked()
	default:
		if x.use != nil {
			x.use.Mark(tr.Findings)
			users = x.use.Users
		}
		judge = applies.New(s.data.Applies(x.facts.OS), x.facts, x.parts)
	}
	for _, door := range s.opened(tr) {
		judge.Open(door)
	}
	tr.Conditions = judge.Mark(tr.Findings)
	marked := map[string]*model.Finding{}
	for i := range tr.Findings {
		marked[tr.Findings[i].ID] = &tr.Findings[i]
	}
	for _, r := range found { // a detection has a copy of its own
		f := r.Finding
		if f == nil || !f.Verdict.Listed() || marked[f.ID] == f {
			continue
		}
		if had := marked[f.ID]; had != nil {
			f.InUse = had.InUse
		} else if x != nil && x.use != nil {
			f.InUse = x.use.Of(f)
		}
		f.Applies = judge.Of(f)
	}
}

// opened are the doors of the target that a real test went through (docs/REAL_TESTS.md
// section 6). One that carries a doubt is none: another program may have answered.
func (s *scanner) opened(tr *model.TargetReport) (out []applies.Opened) {
	for _, t := range tr.Tried {
		if t.Result != model.TryOpen || t.Doubt != "" {
			continue
		}
		door := applies.Opened{Door: t.Door, Seen: t.Text, Reviewed: t.Reviewed}
		for _, test := range s.tests {
			if test.ID != t.Test {
				continue
			}
			for _, id := range t.Flaws {
				if flaw := test.Flaw(id); flaw != nil && flaw.Alone {
					door.Alone = append(door.Alone, id)
				}
			}
		}
		out = append(out, door)
	}
	return out
}

// look asks the target. What the conditions ask costs a second or two, and the look at
// everything that runs can take a minute, so most of them are asked before it: on a slow
// machine the time ends with that look.
func (s *scanner) look(ctx context.Context, t collect.Transport, facts *model.Facts, flaws, packages []string, asks []applies.Ask) (out used) {
	out.kernel, out.parts = s.lookAtKernel(ctx, t, facts, flaws, slices.ContainsFunc(asks, applies.Ask.OfKernel))
	out.readings = collect.Readings(ctx, t, facts, nil, out.kernel, slices.DeleteFunc(slices.Clone(asks), applies.Ask.OfPrograms))
	out.running = collect.Running(ctx, t, facts, packages)
	out.depends = facts.Depends
	rest := slices.DeleteFunc(slices.Clone(asks), func(a applies.Ask) bool { return !a.OfPrograms() })
	maps.Copy(out.readings, collect.Readings(ctx, t, facts, out.running, out.kernel, rest))
	return out
}

// lookAtKernel reads the parts of the kernel, when it has a flaw or a condition asks for them.
func (s *scanner) lookAtKernel(ctx context.Context, t collect.Transport, facts *model.Facts, flaws []string, asked bool) (*kernelparts.Machine, *model.KernelPartsFact) {
	parts := s.data.KernelParts()
	if len(flaws) == 0 || parts == nil && !asked {
		if t.Live() {
			return nil, collect.KernelOf(ctx, t, facts)
		}
		return nil, nil
	}
	place, ok := inuse.New(facts, t.Live(), parts, nil, s.data.Applies(facts.OS).Rules).Place()
	kernel, out := collect.KernelParts(ctx, t, facts, func(m *kernelparts.Machine) bool {
		return ok && slices.ContainsFunc(flaws, func(id string) bool { return parts.Missing(id, place, m) })
	})
	if out != nil && ok {
		out.Tree, out.TreeVersion = place.Tree.Name, place.Tree.Version
		out.Proven = place.Proven && kernel.SameBuild && kernel.Settings != nil
		out.NotCompared = place.NotCompared
	}
	return kernel, out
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
