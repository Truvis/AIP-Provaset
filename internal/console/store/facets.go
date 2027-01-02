package store

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// A facet is five properties of a finding or a span in one number:
//
//	72 * shown verdict + 12 * priority + 6 * known exploited + 3 * reviewed + kind of exception
//
// A span has no "reviewed". An exception that has run out still counts here:
// accepted_until says whether it is in force. The tables refuse any other
// number (migrations/0001_initial.sql).
type facet int

const facets = 432

// The columns of a facet f.facet in SQL.
const (
	rankOfFacet  = "f.facet / 12 % 6"
	kevOfFacet   = "f.facet / 6 % 2"
	kindOfFacet  = "f.facet % 3"
	exposedFacet = "f.facet >= 360"
	versionFacet = "f.facet BETWEEN 288 AND 359"
	// What no person has read: not reviewed, and a verdict that needs more than version data.
	unreadFacet = "f.facet / 3 % 2 = 0 AND (f.facet >= 360 OR f.facet BETWEEN 72 AND 215)"
)

// facetVerdicts are the shown verdicts in the order of their number. Anything
// else counts as the first one.
var facetVerdicts = []model.Verdict{model.VerdictVersionUnknown, model.VerdictAffectedNotExposed, model.VerdictAffectedExposureUnknown, model.VerdictPotential,
	core.ExposedByVersion, model.VerdictExposed}

func facetOf(shown model.Verdict, p model.Level, kev, reviewed bool, exception int) facet {
	f := 72*max(slices.Index(facetVerdicts, shown), 0) + 12*max(p.Rank(), 0) + exception
	if kev {
		f += 6
	}
	if reviewed {
		f += 3
	}
	return facet(f)
}

func (f facet) shown() model.Verdict  { return facetVerdicts[f/72] }
func (f facet) rank() int             { return int(f / 12 % 6) }
func (f facet) priority() model.Level { return levelOfRank(f.rank()) }
func (f facet) kev() bool             { return f/6%2 == 1 }
func (f facet) reviewed() bool        { return f/3%2 == 1 }
func (f facet) exception() int        { return int(f % 3) }

// Kinds of exception as numbers: findings.exception and finding_spans.accepted.
const (
	noException = iota
	acceptedRisk
	falseAlarm
)

func exceptionNumber(k core.ExceptionKind) int {
	switch k {
	case "":
		return noException
	case core.ExceptionFalseAlarm:
		return falseAlarm
	}
	return acceptedRisk
}

// spanException is finding_spans.accepted.
func spanException(s core.FindingSpan) int {
	switch {
	case !s.Accepted:
		return noException
	case s.FalseAlarm:
		return falseAlarm
	}
	return acceptedRisk
}

// facetsOf returns the facets that a filter for shown verdicts, priorities and
// flags leaves, nil when it leaves all of them.
func facetsOf(verdicts []model.Verdict, priorities []model.Level, kev, reviewed *bool) []facet {
	if len(verdicts) == 0 && len(priorities) == 0 && kev == nil && reviewed == nil {
		return nil
	}
	var ranks []int
	for _, p := range priorities {
		ranks = append(ranks, max(p.Rank(), 0))
	}
	out := []facet{}
	for f := range facet(facets) {
		if (len(verdicts) == 0 || slices.Contains(verdicts, f.shown())) && (len(ranks) == 0 || slices.Contains(ranks, f.rank())) &&
			(kev == nil || f.kev() == *kev) && (reviewed == nil || f.reviewed() == *reviewed) {
			out = append(out, f)
		}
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
// facetVerdicts first. Those under an exception, f.x, are left out.
var countVerdicts = func() string {
	columns := make([]string, len(facetVerdicts))
	for i := range columns {
		columns[i] = fmt.Sprintf("coalesce(sum(f.n - f.x) FILTER (WHERE f.facet / 72 = %d), 0)", i)
	}
	return strings.Join(columns, ", ")
}()

// verdictCounts reads them.
type verdictCounts [6]int

func (v *verdictCounts) dest() []any { return []any{&v[0], &v[1], &v[2], &v[3], &v[4], &v[5]} }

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
