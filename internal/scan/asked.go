package scan

import (
	"slices"

	"provaset/internal/eval"
	"provaset/internal/model"
)

// Asked are the requests of one detection that matter on a target.
type Asked struct {
	Detection string
	Requests  []model.FactRequest
}

// leftBehind reports whether a request only finds out if a program still runs that
// has no package any more. No verdict of a machine without the program depends on
// it, so nobody has to hear of it.
func leftBehind(det *model.Detection, r model.FactRequest) bool {
	return r.Fact == model.FactProc && !slices.Contains(det.Requires, r)
}

// AskedOf lists what the detections ask for on a target whose facts are known.
// A detection whose software is not there asks for nothing and is left out.
func AskedOf(dets []*model.Detection, facts *model.Facts, strict bool) []Asked {
	opts := eval.Options{Strict: strict}
	first := *facts
	first.Product, first.Unknown = nil, nil
	for _, u := range facts.Unknown {
		if u.Path == model.UnknownOS || u.Path == model.UnknownPkg {
			first.Unknown = append(first.Unknown, u)
		}
	}
	var out []Asked
	for _, det := range dets {
		a := Asked{Detection: det.ID}
		for _, r := range slices.Concat(eval.Need(det, &first, opts), eval.Need(det, facts, opts)) {
			if !leftBehind(det, r) && !slices.Contains(a.Requests, r) {
				a.Requests = append(a.Requests, r)
			}
		}
		if len(a.Requests) > 0 {
			out = append(out, a)
		}
	}
	return out
}
