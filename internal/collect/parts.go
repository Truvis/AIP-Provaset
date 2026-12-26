package collect

import (
	"context"
	"fmt"
	"maps"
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
	ctx = context.WithValue(ctx, partSearchKey{}, newPartSearch(t, facts))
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

// partSearch is what the readers of one target know together, so that five readers list the
// processes and read the configuration of the web server once.
type partSearch struct {
	c        *collector
	lines    map[string]string // the command line of every process
	linesErr error
	inside   map[string]bool   // processes that run in a container
	links    map[string]string // procLinks
	asked    map[string]bool   // the processes whose links and containers are known
	web      *webPlaces
}

type partSearchKey struct{}

func newPartSearch(t Transport, facts *model.Facts) *partSearch {
	return &partSearch{
		c: &collector{t: t, live: t.Live(), facts: &model.Facts{OS: facts.OS, Pkg: facts.Pkg}}, inside: map[string]bool{}, links: map[string]string{}, asked: map[string]bool{},
	}
}

// partSearchOf returns the one that the readers share, or a new one for a reader that is
// called alone.
func partSearchOf(ctx context.Context, t Transport, facts *model.Facts) *partSearch {
	if s, ok := ctx.Value(partSearchKey{}).(*partSearch); ok {
		return s
	}
	return newPartSearch(t, facts)
}

// processes returns the command line of every process that this account can see.
func (s *partSearch) processes(ctx context.Context) (map[string]string, error) {
	if s.lines == nil && s.linesErr == nil {
		s.lines, s.linesErr = s.c.commandLinesByPID(ctx)
	}
	return s.lines, s.linesErr
}

// about returns which of the processes run in containers, and the links of all of them.
func (s *partSearch) about(ctx context.Context, pids []string) (inside map[string]bool, links map[string]string) {
	var ask []string
	for _, pid := range pids {
		if !s.asked[pid] {
			s.asked[pid] = true
			ask = append(ask, pid)
		}
	}
	if len(ask) > 0 {
		maps.Copy(s.inside, s.c.containerProcesses(ctx, ask))
		maps.Copy(s.links, s.c.procLinks(ctx, ask))
	}
	return s.inside, s.links
}

func clipReason(s string) string {
	if len(s) > 400 {
		return s[:400] + "..."
	}
	return s
}
