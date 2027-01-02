package eval

import (
	"context"
	"fmt"
	"strings"

	"provaset/internal/model"
)

// testUnknownReason is the reason recorded for a path a test lists in
// "unknown".
const testUnknownReason = "listed as unknown by the test"

// RunTests runs every embedded test of a detection and returns one result
// per test, in order. Tests run with Options{} (not strict, content not
// expired) and the default comparator. A detection with no tests yields an
// empty list, which model.AllPassed treats as a failure.
//
// A test's unknown set is test.unknown plus test.facts.unknown. A test
// passes when the verdict matches and every other expectation that is set
// matches too: basis, priority, and missing_facts as a set.
func RunTests(det *model.Detection) []TestResult { return RunTestsWithin(context.Background(), det) }

// RunTestsWithin is RunTests with an end. A test that runs or begins after it has failed.
func RunTestsWithin(ctx context.Context, det *model.Detection) []TestResult {
	if det == nil {
		return nil
	}
	out := make([]TestResult, 0, len(det.Tests))
	for i := range det.Tests {
		out = append(out, runTest(ctx, det, &det.Tests[i]))
	}
	return out
}

func runTest(ctx context.Context, det *model.Detection, tc *model.Test) TestResult {
	result := TestResult{Name: tc.Name, Want: tc.Expect}
	if ctx.Err() != nil {
		result.Message = "the time for the tests of this detection was over"
		return result
	}
	facts := testFacts(tc)
	got, err := EvaluateContext(ctx, det, facts, Options{})
	if err != nil {
		result.Message = "evaluation failed: " + err.Error()
		return result
	}
	result.Got = got

	var diffs []string
	if got.Verdict != tc.Expect.Verdict {
		diffs = append(diffs, fmt.Sprintf("verdict: want %s, got %s (basis %s)", tc.Expect.Verdict, got.Verdict, got.Basis))
	}
	if tc.Expect.Basis != "" && got.Basis != tc.Expect.Basis {
		diffs = append(diffs, fmt.Sprintf("basis: want %s, got %s", tc.Expect.Basis, got.Basis))
	}
	if tc.Expect.Priority != "" && got.Priority != tc.Expect.Priority {
		diffs = append(diffs, fmt.Sprintf("priority: want %s, got %s", tc.Expect.Priority, got.Priority))
	}
	if tc.Expect.MissingFacts != nil {
		want, have := sortedUnique(tc.Expect.MissingFacts), sortedUnique(got.MissingFacts)
		if strings.Join(want, "\n") != strings.Join(have, "\n") {
			diffs = append(diffs, fmt.Sprintf("missing_facts: want [%s], got [%s]", strings.Join(want, ", "), strings.Join(have, ", ")))
		}
	}
	if len(diffs) > 0 {
		if len(got.Notes) > 0 {
			diffs = append(diffs, "notes: "+strings.Join(got.Notes, " | "))
		}
		result.Message = strings.Join(diffs, "; ")
		return result
	}
	result.Passed = true
	return result
}

// testFacts returns the facts of a test with the paths of test.unknown
// added to facts.unknown. The test itself is not changed.
func testFacts(tc *model.Test) *model.Facts {
	facts := tc.Facts
	facts.Unknown = append([]model.UnknownFact(nil), tc.Facts.Unknown...)
	for _, path := range tc.Unknown {
		facts.AddUnknown(path, testUnknownReason)
	}
	return &facts
}
