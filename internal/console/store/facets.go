package store

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// A facet is verdict, priority and two flags of a finding or a span in one
// number from 0 to 119: 24 * verdict + 4 * priority + 2 * known exploited +
// flag. The flag is "reviewed" for a finding and "accepted" for a span. The
// tables refuse any other number (migrations/0001_initial.sql).
type facet int

const facets = 120

// facetVerdicts are the verdicts in the order of their number. Anything else
// counts as the first one.
var facetVerdicts = []model.Verdict{model.VerdictVersionUnknown, model.VerdictAffectedNotExposed, model.VerdictAffectedExposureUnknown, model.VerdictPotential, model.VerdictExposed}

func facetOf(v model.Verdict, p model.Level, kev, flag bool) facet {
	f := 24*max(slices.Index(facetVerdicts, v), 0) + 4*max(p.Rank(), 0)
	if kev {
		f += 2
	}
	if flag {
		f++
	}
	return facet(f)
}

func (f facet) verdict() model.Verdict { return facetVerdicts[f/24] }
func (f facet) rank() int              { return int(f / 4 % 6) }
func (f facet) priority() model.Level  { return levelOfRank(f.rank()) }
func (f facet) kev() bool              { return f/2%2 == 1 }
func (f facet) flag() bool             { return f%2 == 1 }

// facetsOf returns the facets that a filter for verdicts, priorities and flags
// leaves, nil when it leaves all of them.
func facetsOf(verdicts []model.Verdict, priorities []model.Level, kev, flag *bool) []facet {
	if len(verdicts) == 0 && len(priorities) == 0 && kev == nil && flag == nil {
		return nil
	}
	var ranks []int
	for _, p := range priorities {
		ranks = append(ranks, max(p.Rank(), 0))
	}
	out := []facet{}
	for f := range facet(facets) {
		if (len(verdicts) == 0 || slices.Contains(verdicts, f.verdict())) && (len(ranks) == 0 || slices.Contains(ranks, f.rank())) &&
			(kev == nil || f.kev() == *kev) && (flag == nil || f.flag() == *flag) {
			out = append(out, f)
		}
	}
	return out
}

func allFacets() []facet {
	out := make([]facet, facets)
	for i := range out {
		out[i] = facet(i)
	}
	return out
}

// numberList is a list of numbers in SQL. An empty list matches nothing.
func numberList[T ~int | ~int64](list []T) string {
	text := make([]string, len(list))
	for i, n := range list {
		text[i] = strconv.FormatInt(int64(n), 10)
	}
	return "(" + strings.Join(text, ", ") + ")"
}

// countVerdicts are the columns that add up f.n by verdict, the first of
// facetVerdicts first.
var countVerdicts = func() string {
	columns := make([]string, len(facetVerdicts))
	for i := range columns {
		columns[i] = fmt.Sprintf("coalesce(sum(f.n) FILTER (WHERE f.facet / 24 = %d), 0)", i)
	}
	return strings.Join(columns, ", ")
}()

// verdictCounts reads them.
type verdictCounts [5]int

func (v *verdictCounts) dest() []any { return []any{&v[0], &v[1], &v[2], &v[3], &v[4]} }

func (v *verdictCounts) counts() map[model.Verdict]int {
	out := map[model.Verdict]int{}
	for i, n := range v {
		if n > 0 {
			out[facetVerdicts[i]] = n
		}
	}
	return out
}

func levelOfRank(rank int) model.Level {
	for _, l := range model.Levels() {
		if l.Rank() == rank {
			return l
		}
	}
	return model.LevelUnknown
}

// begins is finding_spans.begins.
func begins(s core.FindingSpan) int {
	if !s.First() {
		return 0
	}
	n := 1 + 2*max(slices.Index(core.Causes(), s.Cause), 0)
	if s.Episode > 1 {
		n++
	}
	return n
}

// beginsAs reads it. ok is false when the episode went on.
func beginsAs(n int) (cause core.Cause, again, ok bool) {
	if n == 0 {
		return "", false, false
	}
	return core.Causes()[(n-1)/2], (n-1)%2 == 1, true
}
