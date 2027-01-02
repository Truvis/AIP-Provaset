package eval

import "provaset/internal/model"

// Need returns the entries of det.Requires that can still change the result
// of the detection on a target, given the facts collected so far. It lets a
// scan leave alone what no verdict depends on. facts must hold os and pkg,
// collected or listed as unknown.
//
//   - When the rows say the target is affected, the answer is the whole
//     requires list: the conditions are evaluated.
//   - Otherwise, while a product row could not be checked because its product
//     fact is neither collected nor listed as unknown, the answer is those
//     product requests: they can still make the target affected. That holds
//     also when a package has the fix, because a second build of the product
//     can lie next to it.
//   - When a package has the fix, the answer is the list of the instances that
//     the detection asks for, without their settings: a process from before the
//     update does not have it.
//   - When nothing that the rows name is installed on a live target, the answer
//     is whether the program runs, and when it does, its instances: a server goes
//     on after its package was removed. Need has to be asked again for that.
//   - Otherwise it is empty. Evaluate looks at no condition of a detection
//     that is not affected, not applicable or has no row for the platform.
//
// The answer may repeat requests that were served already. A detection whose
// rows cannot be decided at all (Evaluate returns an error for it) needs
// nothing.
func Need(det *model.Detection, facts *model.Facts, opts Options) []model.FactRequest {
	if det == nil || facts == nil {
		return nil
	}
	decision, err := decideRows(det, facts, opts)
	if err != nil {
		return nil
	}
	if decision.state == model.ApplicabilityAffected {
		return append([]model.FactRequest(nil), det.Requires...)
	}
	open := map[string]bool{}
	for _, path := range decision.passed {
		ref, ok := model.ParseUnknownPath(path)
		if ok && ref.Fact == model.FactProduct && !listedUnknown(facts, path) {
			open[ref.Param] = true
		}
	}
	if decision.state == model.ApplicabilityNotAffected {
		for _, row := range det.Applicability.Rows {
			if row.Ecosystem == model.EcosystemProduct && facts.Product == nil && !listedUnknown(facts, model.UnknownProduct(row.Package)) {
				open[row.Package] = true
			}
		}
	}
	var out []model.FactRequest
	if decision.state == model.ApplicabilityNotAffected && decision.product == "" {
		for _, name := range watched(det) {
			out = append(out, model.FactRequest{Fact: model.FactInstances, Name: name})
		}
	}
	offline := facts.Target != nil && facts.Target.Transport == model.TransportRootfs
	if decision.state == model.ApplicabilityNotApplicable && !offline && facts.OS != nil && facts.Pkg != nil && !neverHere(det, facts) {
		for _, name := range watched(det) {
			if p, known := facts.Proc[name]; !known {
				if !listedUnknown(facts, model.UnknownProc(name)) {
					out = append(out, model.FactRequest{Fact: model.FactProc, Name: name})
				}
			} else if p.Running {
				out = append(out, model.FactRequest{Fact: model.FactInstances, Name: name})
			}
		}
	}
	for _, r := range det.Requires {
		if r.Fact == model.FactProduct && open[r.Name] {
			out = append(out, r)
		}
	}
	return out
}
