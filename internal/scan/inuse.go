package scan

import (
	"context"
	"runtime/debug"

	"provaset/internal/collect"
	"provaset/internal/inuse"
	"provaset/internal/kernelparts"
	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/report"
)

// inUse finds out what the machine has in use, writes it into the findings, and makes the
// inventory. Every verdict stands before it begins, and none of them changes: whatever goes
// wrong here, a finding is then one of which nobody knows whether it is in use.
func (s *scanner) inUse(ctx context.Context, t collect.Transport, facts *model.Facts, tr *model.TargetReport, r *results) (users report.Users) {
	defer func() {
		if x := recover(); x != nil {
			s.warnf("internal error while looking at what runs on %s: %v\n%s", tr.Target, x, debug.Stack())
			users = nil
		}
	}()
	facts.Running = collect.Running(ctx, t, facts)
	parts := s.data.KernelParts()
	var kernel *kernelparts.Machine
	first := inuse.New(facts, t.Live(), parts, nil)
	if flaws := kernelFlaws(tr.Findings); parts != nil && len(flaws) > 0 {
		place, ok := first.Place()
		kernel, facts.KernelParts = collect.KernelParts(ctx, t, facts, func(m *kernelparts.Machine) bool {
			for _, id := range flaws {
				if ok && parts.Missing(id, place, m) {
					return true
				}
			}
			return false
		})
		if facts.KernelParts != nil && ok {
			facts.KernelParts.Tree = place.Tree.Name
			facts.KernelParts.Proven = place.Proven && kernel.SameBuild && kernel.Settings != nil
		}
	} else if t.Live() {
		facts.KernelParts = collect.KernelOf(ctx, t, facts)
	}
	j := inuse.New(facts, t.Live(), parts, kernel)
	j.Mark(tr.Findings)
	for _, said := range r.said {
		if f := said.Finding; f != nil && f.Verdict.Listed() {
			f.InUse = j.Of(f)
		}
	}
	tr.Inventory = inuse.Inventory(facts)
	return j.Users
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
