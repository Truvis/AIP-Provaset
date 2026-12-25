package eval

import "vscan/internal/model"

// Need returns the entries of det.Requires that can still change the result
// of the detection on a target, given the facts collected so far. It lets a
// scan leave alone what no verdict depends on. facts must hold os and pkg,
// collected or listed as unknown.
//
//   - While a product row was passed over because its product fact is neither
//     collected nor listed as unknown, the answer is those product requests:
//     the rows cannot be decided without them.
//   - Otherwise, when the rows say the target is affected, the answer is the
//     whole requires list: the conditions are evaluated.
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
	decision, err := decideApplicability(det, facts, opts.comparator())
	if err != nil {
		return nil
	}
	open := map[string]bool{}
	for _, path := range decision.passed {
		ref, ok := model.ParseUnknownPath(path)
		if ok && ref.Fact == model.FactProduct && !listedUnknown(facts, path) {
			open[ref.Param] = true
		}
	}
	var out []model.FactRequest
	for _, r := range det.Requires {
		if r.Fact == model.FactProduct && open[r.Name] {
			out = append(out, r)
		}
	}
	if len(out) > 0 {
		return out
	}
	if decision.state != model.ApplicabilityAffected {
		return nil
	}
	return append(out, det.Requires...)
}
