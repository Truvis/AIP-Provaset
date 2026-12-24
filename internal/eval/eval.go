// Package eval decides what a detection means for one target.
//
// It owns four things (docs/SPEC.md sections 4 and 5):
//
//   - The CEL environment: the fact variables (os, pkg, unit, listeners, sshd,
//     nginx, kv, file, sysctl, proc, product), the helpers listening(proto,
//     port), nginx_has(name) and vercmp(scheme, a, b), no I/O, and an enforced
//     cost limit.
//   - Three-valued (Kleene) evaluation over unknown facts. An unknown result
//     carries the list of unknown paths it depended on. An expression that
//     reads a fact which is neither present nor listed as unknown, or that
//     fails at run time, is unknown. It is never false.
//   - The verdict function: the table in SPEC section 5, including the
//     priority lowering rule.
//   - The lint rules and the embedded test runner.
//
// eval imports vercmp for the default comparator and model for every type in
// its signatures. It imports no other vscan package.
package eval

import (
	"fmt"

	"vscan/internal/model"
	"vscan/internal/vercmp"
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
	// fake here.
	Compare model.CompareFunc
}

// comparator returns the comparator to use for these options.
func (o Options) comparator() model.CompareFunc {
	if o.Compare != nil {
		return o.Compare
	}
	return vercmp.Compare
}

// Evaluate applies one detection to one target's facts.
//
// On success it always returns a finding, whatever the verdict. A package
// that is not installed for any row yields verdict not_applicable (basis
// not_installed), not a nil finding. The caller decides what to list:
// Verdict.Listed is false for not_affected and not_applicable.
//
// The finding carries the matched row, the installed and fixed versions, the
// facts the verdict rests on (Evidence), the unknown paths it depended on
// (MissingFacts), the ids of mitigations that were true and, for
// affected_not_exposed, a Lowering note that says either that priority was
// lowered or why it was not. Probes are not run here. That is package probe.
//
// An error means the detection could not be evaluated at all (for example an
// expression that does not compile, or a version that cannot be parsed). The
// caller reports the detection as failed for this target. It must not treat
// the error as "not affected".
func Evaluate(det *model.Detection, facts *model.Facts, opts Options) (*model.Finding, error) {
	_ = opts.comparator()
	return nil, fmt.Errorf("eval.Evaluate: %w", model.ErrNotImplemented)
}

// Lint checks one detection document given as raw bytes: JSON Schema, CEL
// type-check and cost limit, the requires catalogue and allowlist, variables
// used without a matching requires entry, mandatory test coverage, the
// embedded tests, may_lower and evidence. It returns the parsed detection,
// or nil when the bytes cannot be parsed, and every issue found.
//
// A detection is usable only when model.HasErrors(issues) is false. Lint has
// the type content.Validator. It does not run the probe safe-check: callers
// that load probes add probe.Lint.
func Lint(raw []byte) (*model.Detection, []Issue) {
	return nil, []Issue{{
		Severity: model.SeverityError,
		Code:     "not_implemented",
		Message:  "eval.Lint: " + model.ErrNotImplemented.Error(),
	}}
}

// RunTests runs every embedded test of a detection and returns one result
// per test, in order. Tests run with Options{} (not strict, content not
// expired) and the default comparator. A detection with no tests yields an
// empty list, which model.AllPassed treats as a failure.
func RunTests(det *model.Detection) []TestResult {
	if det == nil {
		return nil
	}
	out := make([]TestResult, 0, len(det.Tests))
	for _, tc := range det.Tests {
		out = append(out, TestResult{
			Name:    tc.Name,
			Passed:  false,
			Want:    tc.Expect,
			Message: "eval.RunTests: " + model.ErrNotImplemented.Error(),
		})
	}
	return out
}
