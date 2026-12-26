package collect

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"provaset/internal/model"
)

// Programs and libraries that no package manager installed (SPEC section 4, "parts").
// This file has the frame. Each reader is a file of its own that adds one entry to
// partReaders (docs/PLATFORMS.md section 5.5 says how).

// PartReader looks for the programs or the libraries of one kind on a target.
type PartReader struct {
	Kind model.PartKind
	// Read returns what it found. facts has os, pkg and what runs. want tells whether
	// somebody can say something about a name: a reader needs not look for others. It
	// names with unknown what it could not look at, by the path of model.UnknownParts:
	// a directory that the account may not enter is unknown and never empty.
	Read func(ctx context.Context, t Transport, facts *model.Facts, want func(name string) bool) (found []model.Part, unknown []model.UnknownFact, err error)
}

// partReaders is the table.
var partReaders []PartReader

// ReplacePartReaders puts other readers in the place of the table and returns the function
// that puts them back. It is for tests of the packages that scan.
func ReplacePartReaders(other []PartReader) (undo func()) {
	was := partReaders
	partReaders = other
	return func() { partReaders = was }
}

// maxParts is the most programs and libraries of one target.
const maxParts = 100_000

// Parts looks for the programs and libraries that the content has rows about. want tells
// for a kind and a name whether it has any, and kinds which kinds it speaks about at all.
// Without a reader for a kind the fact stays as it is, and nothing is said about it.
func Parts(ctx context.Context, t Transport, facts *model.Facts, kinds func(model.PartKind) bool, want func(model.PartKind, string) bool) error {
	for _, r := range partReaders {
		if !kinds(r.Kind) {
			continue
		}
		found, unknown, err := r.Read(ctx, t, facts, func(name string) bool { return want(r.Kind, name) })
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if facts.Parts == nil {
			facts.Parts = []model.Part{}
		}
		if err != nil {
			// What was found before the error stands. The rest is not known.
			facts.AddUnknown(model.UnknownParts(r.Kind, ""), clipReason(err.Error()))
		}
		for _, u := range unknown {
			facts.AddUnknown(u.Path, u.Reason)
		}
		if len(facts.Parts)+len(found) > maxParts {
			facts.AddUnknown(model.UnknownParts(r.Kind, ""), fmt.Sprintf("the target has more than %d programs and libraries", maxParts))
			found = found[:maxParts-len(facts.Parts)]
		}
		facts.Parts = append(facts.Parts, found...)
	}
	slices.SortStableFunc(facts.Parts, func(a, b model.Part) int {
		if a.Kind != b.Kind {
			return strings.Compare(string(a.Kind), string(b.Kind))
		}
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.Place, b.Place)
	})
	return nil
}

func clipReason(s string) string {
	if len(s) > 400 {
		return s[:400] + "..."
	}
	return s
}
