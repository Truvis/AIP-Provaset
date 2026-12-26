package scan

import (
	"context"
	"slices"
	"strings"

	"provaset/internal/eval"
	"provaset/internal/model"
)

// Unread says what the facts that could not be read mean for a scan of the
// same target. facts are what Facts returned for the detections, which asks
// for everything that any detection names, while a scan asks only for what
// matters on the target.
//
// needed are the names in facts.Unknown that a scan would have asked for too.
// affected are the detections that have no full answer because of one of
// them, a verdict that rests on a mitigation nobody could look at included.
// Both are sorted.
func Unread(ctx context.Context, dets []*model.Detection, facts *model.Facts, strict bool) (needed, affected []string) {
	if len(facts.Unknown) == 0 {
		return nil, nil
	}
	opts := eval.Options{Strict: strict}
	// What a scan knows when it decides about the products.
	first := *facts
	first.Product, first.Unknown = nil, nil
	for _, u := range facts.Unknown {
		if u.Path == model.UnknownOS || u.Path == model.UnknownPkg {
			first.Unknown = append(first.Unknown, u)
			needed = append(needed, u.Path)
		}
	}
	for _, det := range dets {
		for _, r := range slices.Concat(eval.Need(det, &first, opts), eval.Need(det, facts, opts)) {
			if leftBehind(det, r) {
				continue
			}
			for _, path := range r.UnknownPaths() {
				for _, u := range facts.Unknown {
					if model.UnknownCovers(u.Path, path) || model.UnknownCovers(path, u.Path) {
						needed = append(needed, u.Path)
					}
				}
			}
		}
		f, err := evaluate(ctx, det, facts, opts)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(f.MissingFacts, facts.IsUnknown) || slices.ContainsFunc(f.Notes, func(note string) bool {
			// A mitigation that could not be looked at stands in a note with
			// the names of its facts. The verdict is then a worse one than it
			// may have to be.
			return slices.ContainsFunc(strings.FieldsFunc(note, func(r rune) bool { return strings.ContainsRune(" ,()", r) }), facts.IsUnknown)
		}) {
			affected = append(affected, det.ID)
		}
	}
	slices.Sort(needed)
	slices.Sort(affected)
	return slices.Compact(needed), slices.Compact(affected)
}
