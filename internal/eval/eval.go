// Package eval decides what a detection means for one target.
//
// It owns four things (docs/SPEC.md sections 4 and 5):
//
//   - The CEL environment (env.go): the fact variables os, pkg, unit,
//     listeners, sshd, nginx, kv, file, sysctl, proc and product, typed after
//     the fact catalogue, the standard CEL library and the helpers
//     listening(proto, port), nginx_has(name) and vercmp(scheme, a, b). There
//     is no I/O. Every expression has a cost limit, enforced at lint time on
//     the worst case and at run time on the actual cost, and comprehension
//     macros may nest two deep.
//   - Three-valued (Kleene) evaluation over unknown facts (condition.go). A
//     fact listed in facts.unknown, and anything under it, is unknown. So is
//     a fact that was never collected. An unknown result carries the unknown
//     paths it depended on. A run-time error, such as a key that a known map
//     does not have, also makes the result unknown and never false. It
//     carries the path of the fact that the failing part read.
//   - The verdict function: applicability (applicability.go), the table in
//     SPEC section 5 (verdictFor) and the priority lowering rule.
//   - The lint rules (lint.go) and the embedded test runner (tests.go).
//
// Need (need.go) tells a scan which facts a detection still depends on.
//
// What an expression may assume about a missing entry:
//
//	pkg, product            a name that is not in a collected group is not
//	                        installed: "nginx" in pkg is false. Indexing it
//	                        (pkg["nginx"].version) is a run-time error, so
//	                        the result is unknown with the error as reason.
//	unit, kv, file,         every requested parameter has an entry when it
//	sysctl, proc            was collected. A missing entry means "not
//	                        collected" and is unknown.
//	kv[path][key], sshd[k]  a key that the file or the daemon does not set
//	                        is absent: "k" in kv[path] is false, and reading
//	                        kv[path]["k"] is a run-time error. An expression
//	                        that cares about a default must test for the key.
//
// eval imports vercmp for the default comparator, kernels for the names of
// kernel packages and model for every type in its signatures. It imports no
// other provaset package apart from schema.
package eval

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// Issue is a lint finding. It is an alias so that Lint has exactly the type
// content.Validator expects.
type Issue = model.Issue

// TestResult is the outcome of one embedded test.
type TestResult = model.TestResult

// Options controls one evaluation.
type Options struct {
	// Strict is true when the scan runs with --strict, or when stale content
	// forced strict mode. Priority is never lowered in strict mode.
	Strict bool
	// ContentExpired is true when the content set is older than its expiry.
	// Priority is never lowered with expired content.
	ContentExpired bool
	// Compare compares versions. Nil means vercmp.Compare. Tests inject a
	// fake here. It is used for the applicability rows and for the vercmp
	// helper in expressions.
	Compare model.CompareFunc
	// Trace takes the log of the evaluation: the rows, the conditions and the
	// verdict. The finding is the same with and without one.
	Trace *model.Tracer
	// Feeds are the version rows of the content. Nil when there are none. Then
	// only the versions themselves and the rows of the detection show where an
	// installed build comes from.
	Feeds Feeds
}

// comparator returns the comparator to use for these options.
func (o Options) comparator() model.CompareFunc {
	if o.Compare != nil {
		return o.Compare
	}
	return vercmp.Compare
}

// exposureState is the exposure column of the verdict table.
type exposureState int

const (
	exposureNone    exposureState = iota // the detection defines no exposure condition
	exposureTrue                         // the condition is true
	exposureFalse                        // the condition is false
	exposureUnknown                      // the condition could not be decided
)

// verdictFor is the verdict table of SPEC section 5. mitigated is true when
// at least one mitigation is true. A mitigation that is false, unknown or
// not defined counts as "no".
//
//	applicability    exposure        mitigated  verdict                    basis
//	not_applicable   any             any        not_applicable             not_installed
//	not_affected     any             any        not_affected               version
//	version_unknown  any             any        version_unknown            no_row_for_platform
//	affected         false           any        affected_not_exposed       precondition_false
//	affected         none/true/unk.  yes        affected_not_exposed       mitigation_applied
//	affected         none            no         exposed                    unconditional
//	affected         true            no         exposed                    condition_met
//	affected         unknown         no         affected_exposure_unknown  exposure_unknown
func verdictFor(app model.Applicability, exposure exposureState, mitigated bool) (model.Verdict, model.Basis) {
	switch app {
	case model.ApplicabilityNotApplicable:
		return model.VerdictNotApplicable, model.BasisNotInstalled
	case model.ApplicabilityNotAffected:
		return model.VerdictNotAffected, model.BasisVersion
	case model.ApplicabilityVersionUnknown:
		return model.VerdictVersionUnknown, model.BasisNoRow
	}
	switch {
	case exposure == exposureFalse:
		return model.VerdictAffectedNotExposed, model.BasisPreconditionFalse
	case mitigated:
		return model.VerdictAffectedNotExposed, model.BasisMitigationApplied
	case exposure == exposureNone:
		return model.VerdictExposed, model.BasisUnconditional
	case exposure == exposureTrue:
		return model.VerdictExposed, model.BasisConditionMet
	}
	return model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown
}

// conditions holds the compiled expressions of one detection.
type conditions struct {
	exposure    *compiled   // nil when the detection has no exposure condition
	mitigations []*compiled // one per mitigation, in order
}

// compileConditions compiles every expression of a detection. The error
// names the first expression that does not compile.
func compileConditions(det *model.Detection) (conditions, error) {
	var out conditions
	if det.Exposure != nil {
		c, err := compile(det.Exposure.Expr)
		if err != nil {
			return out, fmt.Errorf("exposure: %s", err.msg)
		}
		out.exposure = c
	}
	for _, m := range det.Mitigations {
		c, err := compile(m.Expr)
		if err != nil {
			return out, fmt.Errorf("mitigation %s: %s", m.ID, err.msg)
		}
		out.mitigations = append(out.mitigations, c)
	}
	return out, nil
}

// Evaluate applies one detection to one target's facts.
//
// On success it always returns a finding, whatever the verdict. A package
// that is not installed for any row yields verdict not_applicable (basis
// not_installed), not a nil finding. The caller decides what to list:
// Verdict.Listed is false for not_affected and not_applicable.
//
// The finding carries the matched row, the installed and fixed versions, the
// facts the verdict rests on (Evidence), the ids of mitigations that were
// true and, for affected_not_exposed, a Lowering note that says either that
// priority was lowered or why it was not. Priority equals the severity label
// unless it was lowered.
//
// MissingFacts lists the paths that kept the verdict open: for
// affected_exposure_unknown the paths the exposure condition depended on,
// for version_unknown the facts the rows needed (os, pkg, product.<name>).
// When the condition failed at run time, for example on a key the file does
// not set, MissingFacts names the fact the failing part read although that
// fact was collected, and Notes gives the error. MissingFacts is never empty
// for affected_exposure_unknown.
// A mitigation that could not be evaluated does not add to MissingFacts. It
// is reported in Notes with the paths it depended on, as the verdict table
// asks ("note unknown mitigations").
//
// Probes are not run here. That is package probe.
//
// An error means the detection could not be evaluated at all: an expression
// that does not compile, a version that cannot be parsed, an expression that
// ran into the cost limit, an exposure condition that fails without reading
// any fact. The caller reports the detection as failed for
// this target. It must not treat the error as "not affected".
func Evaluate(det *model.Detection, facts *model.Facts, opts Options) (*model.Finding, error) {
	return EvaluateContext(context.Background(), det, facts, opts)
}

// EvaluateContext is Evaluate with a context. The evaluation of the
// conditions stops, with an error, when ctx ends or after MaxEvalTime.
func EvaluateContext(ctx context.Context, det *model.Detection, facts *model.Facts, opts Options) (*model.Finding, error) {
	if det == nil {
		return nil, errors.New("no detection to evaluate")
	}
	if facts == nil {
		return nil, fmt.Errorf("%s: no facts", det.ID)
	}
	begin := traceBegin(opts.Trace)
	// Compile first, so that a broken detection fails on every target and
	// not only on the affected ones.
	conds, err := compileConditions(det)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", det.ID, err)
	}
	decision, err := decideApplicability(det, facts, opts)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", det.ID, err)
	}

	finding := &model.Finding{
		ID:               det.ID,
		Aliases:          det.OtherCVEs(),
		Kind:             model.FindingDetection,
		Title:            det.Title,
		Confidence:       model.ConfidenceLocal,
		Severity:         det.Severity,
		Priority:         det.Severity.Label,
		Tier:             det.Validation.Tier,
		KEV:              det.KEV,
		Reviewed:         det.Provenance.Reviewed(),
		Package:          decision.pkg,
		InstalledVersion: decision.installed,
		Affected:         decision.affected,
		Evidence:         decision.evidence,
		Notes:            decision.notes,
		References:       append([]model.Reference(nil), det.References...),
	}
	if !finding.Priority.Valid() {
		finding.Priority = model.LevelUnknown
	}
	if decision.row != nil {
		row := *decision.row
		finding.MatchedRow = &row
		finding.FixedVersion = row.Fixed
	}
	if decision.about != nil {
		row := *decision.about
		finding.Origin = &model.RowOrigin{Row: &row}
	}

	ctx, cancel := context.WithTimeoutCause(ctx, MaxEvalTime, fmt.Errorf("no result after %s", MaxEvalTime))
	defer cancel()
	exposure, mitigated := exposureNone, false
	if decision.state == model.ApplicabilityAffected {
		s := newSession(facts, opts.Compare, append([]*compiled{conds.exposure}, conds.mitigations...)...)
		var evidence []model.FactValue
		if conds.exposure != nil {
			start := traceBegin(opts.Trace)
			out, err := s.eval(ctx, conds.exposure)
			if err != nil {
				return nil, fmt.Errorf("%s: exposure: %w", det.ID, err)
			}
			finding.Conditions = append(finding.Conditions, conditionResult("exposure", conds.exposure, out))
			traceCondition(opts.Trace, start, det.ID, "exposure", conds.exposure, out, facts)
			switch out.value {
			case isTrue:
				exposure = exposureTrue
			case isFalse:
				exposure = exposureFalse
			default:
				if len(out.missing) == 0 {
					// Nothing about the target can change this result, so it
					// is a defect of the detection and not an open question
					// about the host.
					return nil, fmt.Errorf("%s: exposure reads no fact and cannot be evaluated: %s", det.ID, out.reason)
				}
				exposure = exposureUnknown
				finding.MissingFacts = out.missing
				if note := unknownNote("exposure", out); note != "" {
					finding.Notes = append(finding.Notes, note)
				}
			}
			evidence = append(evidence, s.evidence(conds.exposure)...)
		}
		for i, c := range conds.mitigations {
			id := det.Mitigations[i].ID
			start := traceBegin(opts.Trace)
			out, err := s.eval(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("%s: mitigation %s: %w", det.ID, id, err)
			}
			finding.Conditions = append(finding.Conditions, conditionResult(model.MitigationPrefix+id, c, out))
			traceCondition(opts.Trace, start, det.ID, model.MitigationPrefix+id, c, out, facts)
			switch out.value {
			case isTrue:
				mitigated = true
				finding.MitigationsApplied = append(finding.MitigationsApplied, id)
				finding.Notes = append(finding.Notes, fmt.Sprintf("mitigation %s is true", id))
			case isUnknown:
				finding.Notes = append(finding.Notes, unknownNote("mitigation "+id, out))
			}
			evidence = append(evidence, s.evidence(c)...)
		}
		finding.Evidence = append(finding.Evidence, evidence...)
	}
	if decision.state == model.ApplicabilityVersionUnknown {
		finding.MissingFacts = decision.missing
		finding.NoStatement = decision.noStatement
		finding.Undecided = decision.undecided
	}

	finding.Verdict, finding.Basis = verdictFor(decision.state, exposure, mitigated)
	if finding.Verdict != model.VerdictAffectedExposureUnknown && finding.Verdict != model.VerdictVersionUnknown {
		// The paths of an unknown exposure do not matter once a mitigation
		// has decided the verdict.
		finding.MissingFacts = nil
	}
	if finding.Verdict == model.VerdictAffectedNotExposed {
		finding.Priority, finding.Lowering = lowered(det, finding.Priority, opts)
		finding.Lowering = truncate(finding.Lowering, maxLoweringLen)
	}
	finding.Evidence = dedupeEvidence(finding.Evidence)
	for i, note := range finding.Notes {
		finding.Notes[i] = truncate(note, maxNoteLen)
	}
	finding.Normalize()
	finding.Reason = model.ReasonOf(finding, det)
	traceVerdict(opts.Trace, begin, finding)
	return finding, nil
}

// unknownNote says why a condition could not be evaluated.
func unknownNote(what string, out outcome) string {
	switch {
	case out.reason != "" && len(out.missing) > 0:
		return fmt.Sprintf("%s could not be evaluated: %s (reading %s)", what, out.reason, strings.Join(out.missing, ", "))
	case out.reason != "":
		return fmt.Sprintf("%s could not be evaluated: %s", what, out.reason)
	case len(out.missing) > 0:
		return fmt.Sprintf("%s could not be evaluated: unknown facts: %s", what, strings.Join(out.missing, ", "))
	}
	return fmt.Sprintf("%s could not be evaluated", what)
}

// lowered applies the priority rule of SPEC section 5 to an
// affected_not_exposed finding. Priority is lowered one level only when the
// detection is T1 with may_lower and an approver, the scan is not strict
// and the content has not expired. The note says what happened and why.
func lowered(det *model.Detection, priority model.Level, opts Options) (model.Level, string) {
	var reasons []string
	v := det.Validation
	switch {
	case v.Tier != model.TierT1:
		reasons = append(reasons, fmt.Sprintf("tier %s content may not lower priority", v.Tier))
	case !v.MayLower:
		reasons = append(reasons, "the detection does not set may_lower")
	case len(v.ApprovedBy) == 0:
		reasons = append(reasons, "may_lower has no approver")
	}
	if opts.Strict {
		reasons = append(reasons, "strict mode")
	}
	if opts.ContentExpired {
		reasons = append(reasons, "the content is past its expiry")
	}
	if len(reasons) == 0 && priority.Lower() == priority {
		reasons = append(reasons, fmt.Sprintf("priority %s has no lower level", priority))
	}
	if len(reasons) > 0 {
		return priority, "not lowered: " + strings.Join(reasons, "; ")
	}
	return priority.Lower(), fmt.Sprintf("lowered from %s to %s: tier T1 content with may_lower, approved by %s",
		priority, priority.Lower(), strings.Join(v.ApprovedBy, ", "))
}

const (
	maxNoteLen     = 1000 // report schema: notes[] maxLength
	maxLoweringLen = 500  // report schema: lowering maxLength
)

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max - 3
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// dedupeEvidence keeps the first value recorded for each path. That something is set says
// less than what it is set to, so a value takes the place of a "true".
func dedupeEvidence(in []model.FactValue) []model.FactValue {
	at := map[string]int{}
	var out []model.FactValue
	for _, e := range in {
		i, seen := at[e.Path]
		if !seen {
			at[e.Path] = len(out)
			out = append(out, e)
			continue
		}
		_, more := e.Value.(bool)
		if set, only := out[i].Value.(bool); only && set && !more {
			out[i] = e
		}
	}
	return out
}

// sortedUnique returns a sorted copy of list without duplicates.
func sortedUnique(list []string) []string {
	out := append([]string(nil), list...)
	sort.Strings(out)
	n := 0
	for i, s := range out {
		if i == 0 || s != out[i-1] {
			out[n] = s
			n++
		}
	}
	return out[:n]
}
