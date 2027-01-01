package model

import "fmt"

// IssueSeverity grades a lint issue.
type IssueSeverity string

const (
	// SeverityError blocks a detection: it is not loaded and not released.
	SeverityError IssueSeverity = "error"
	// SeverityWarning is reported and does not block.
	SeverityWarning IssueSeverity = "warning"
)

// Lint issue codes. One per lint rule in SPEC section 5, plus the probe
// safe-check of section 6.
const (
	IssueParse             = "parse"              // not JSON, or not decodable into a Detection
	IssueSchema            = "schema"             // schema violation
	IssueCELCompile        = "cel_compile"        // CEL fails to parse or type-check
	IssueCELCost           = "cel_cost"           // CEL exceeds the cost limit
	IssueRequiresCatalogue = "requires_catalogue" // a requires entry outside the catalogue or allowlist
	IssueRequiresMissing   = "requires_missing"   // a variable is used with no matching requires entry
	IssueTestsMissing      = "tests_missing"      // mandatory test coverage is missing
	IssueTestFailed        = "test_failed"        // an embedded test fails
	IssueMayLower          = "may_lower"          // may_lower without T1 and an approver
	IssueEvidenceMissing   = "evidence_missing"   // a condition has no evidence quote
	IssueDuplicateID       = "duplicate_id"       // two rows, mitigations or probes share an id
	IssueProbeUnsafe       = "probe_unsafe"       // a probe breaks the safe-check rules
	IssueRowBounds         = "row_bounds"         // a version bound does not parse, or the range is empty
	IssueRowRelease        = "row_release"        // an Ubuntu or Alpine row without the exact release
	IssueRowUnreachable    = "row_unreachable"    // warning: a row that can never decide
	IssueRedactedValue     = "redacted_value"     // warning: a condition reads a kv key whose value collectors replace
	IssueKVUnfit           = "kv_unfit"           // a kv request for a file that kv cannot read as its program does
	IssueRuntimeOnly       = "runtime_only"       // warning: exposure reads only runtime facts
	IssueOnlyAdd           = "only_add"           // something that a detection signed with a key that may only add must not say
	IssueShortText         = "short_text"         // met, not_met, setting, file or side_effect is not a short text on one line, or one of a pair is missing
)

// Issue is one lint finding about a detection. eval.Lint, probe.Lint and the
// content validator all report issues of this type.
type Issue struct {
	Severity IssueSeverity `json:"severity"`
	Code     string        `json:"code"`
	// Path is a JSON Pointer into the detection, for example
	// "/requires/1/path". Empty when the issue is about the whole document.
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

func (i Issue) String() string {
	if i.Path == "" {
		return fmt.Sprintf("%s [%s] %s", i.Severity, i.Code, i.Message)
	}
	return fmt.Sprintf("%s [%s] %s: %s", i.Severity, i.Code, i.Path, i.Message)
}

// HasErrors reports whether any issue has severity error.
func HasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Severity == SeverityError {
			return true
		}
	}
	return false
}

// TestResult is the outcome of one embedded test.
type TestResult struct {
	Name   string      `json:"name"`
	Passed bool        `json:"passed"`
	Want   Expectation `json:"want"`
	// Got is the finding the evaluator produced. Nil when evaluation
	// returned an error.
	Got *Finding `json:"got,omitempty"`
	// Message says why the test failed. Empty when it passed.
	Message string `json:"message,omitempty"`
}

// AllPassed reports whether every result passed. It is false for an empty
// list: a detection with no tests has not passed its tests.
func AllPassed(results []TestResult) bool {
	if len(results) == 0 {
		return false
	}
	for _, r := range results {
		if !r.Passed {
			return false
		}
	}
	return true
}
