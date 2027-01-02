package eval

import (
	"time"

	"provaset/internal/model"
)

// The log of an evaluation. It has names, versions and results and never the
// value of a setting: those stand in the evidence of the finding, redacted.

// traceBegin is the time, and nothing when nobody wants a log.
func traceBegin(log *model.Tracer) (t time.Time) {
	if log != nil {
		t = time.Now()
	}
	return t
}

// traceCompare writes down every comparison at the highest level.
func traceCompare(log *model.Tracer, id string, compare model.CompareFunc) model.CompareFunc {
	if !log.On(model.TraceEverything) {
		return compare
	}
	return func(scheme, a, b string) (int, error) {
		begin := time.Now()
		n, err := compare(scheme, a, b)
		e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceCompare, Result: model.TraceOK, Detection: id, Have: a, Op: sign(n), Fixed: b}
		if err != nil {
			e.Result, e.Op, e.Why = model.TraceFailed, "", model.WhySyntax
		}
		log.Add(model.TraceEverything, begin, e)
		return n, err
	}
}

func sign(n int) string {
	switch {
	case n < 0:
		return "<"
	case n > 0:
		return ">"
	}
	return "="
}

// traceRows writes down what each row said about an installed package, and why
// the ones that name a package could not be used.
func (a *applicability) traceRows(log *model.Tracer, id string, d rowDecision) {
	if log == nil || d.state == model.ApplicabilityNotApplicable || !log.On(model.TraceNormal) {
		return
	}
	at := time.Now()
	for _, x := range a.decisions {
		e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceRow, Detection: id, Package: x.pkg, Have: x.installed, Result: string(x.state)}
		if row := x.row; row != nil {
			e.Row, e.Fixed, e.From = row.ID, row.Fixed, row.Introduced
			switch {
			case row.Status == model.StatusNotAffected:
				e.Basis, e.Fixed = string(model.StatusNotAffected), ""
			case row.Fixed == "":
				e.Basis = string(row.Status)
			case x.state == model.ApplicabilityAffected:
				e.Op = "<"
			case x.state == model.ApplicabilityNotAffected:
				if e.Op = ">="; row.Introduced != "" {
					// The build can also be older than the flaw.
					if c, err := a.compare(row.Ecosystem.Scheme(), x.installed, row.Introduced); err == nil && c < 0 {
						e.Op, e.Fixed = "<", ""
					}
				}
			}
		}
		log.Add(model.TraceNormal, at, e)
	}
	// The packages of one source often say the same, and next to a row that decided
	// they say nothing.
	const most = 5
	said := map[string]bool{}
	for _, m := range a.open {
		if d.state == model.ApplicabilityAffected || len(said) == most {
			break
		}
		if said[m.why] {
			continue
		}
		said[m.why] = true
		why := model.WhyNoRow
		if m.aside || m.doubt {
			why = model.WhyNotCompared
		}
		log.Add(model.TraceNormal, at, model.TraceEvent{Stage: model.StageDecide, Event: model.TraceRow, Detection: id, Package: m.name, Have: m.fact.Version, Result: model.TraceUnknown, Why: why, Msg: m.why})
	}
	for _, path := range a.undecided {
		log.Add(model.TraceNormal, at, model.TraceEvent{Stage: model.StageDecide, Event: model.TraceRow, Detection: id, Result: model.TraceUnknown, Why: whyOf(a.facts, path), Missing: []string{path}})
	}
}

// whyOf is the cause why a fact is not known.
func whyOf(facts *model.Facts, path string) string {
	for _, u := range facts.Unknown {
		if model.UnknownCovers(u.Path, path) || model.UnknownCovers(path, u.Path) {
			return model.CauseOf(u.Reason)
		}
	}
	return model.WhyNotAsked
}

// readsOf are the facts that an expression reads, by their names.
func readsOf(c *compiled) []string {
	var out []string
	for _, r := range c.refs {
		out = append(out, r.canonical()...)
	}
	return sortedUnique(out)
}

func conditionResult(id string, c *compiled, out outcome) model.ConditionResult {
	return model.ConditionResult{ID: id, Result: out.value.String(), Reads: readsOf(c), Missing: out.missing}
}

func traceCondition(log *model.Tracer, begin time.Time, det, id string, c *compiled, out outcome, facts *model.Facts) {
	if !log.On(model.TraceNormal) {
		return
	}
	e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceCondition, Detection: det, ID: id, Result: out.value.String(), Reads: readsOf(c), Missing: out.missing}
	if out.value == isUnknown {
		if e.Why = model.WhySyntax; len(out.missing) > 0 { // the text of an error can quote a value
			e.Why = whyOf(facts, out.missing[0])
		}
	}
	if log.On(model.TraceEverything) {
		e.Cost = out.cost
	}
	log.Add(model.TraceNormal, begin, e)
}

func traceVerdict(log *model.Tracer, begin time.Time, f *model.Finding) {
	if log == nil {
		return
	}
	level := model.TraceNormal
	if f.Verdict == model.VerdictNotApplicable {
		level = model.TraceEverything
	}
	log.Add(level, begin, model.TraceEvent{Stage: model.StageDecide, Event: model.TraceVerdict, Detection: f.ID, Package: f.Package, Result: string(f.Verdict), Basis: string(f.Basis), Missing: f.MissingFacts})
}
