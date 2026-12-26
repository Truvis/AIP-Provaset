package report

import (
	"bytes"
	"strings"
	"testing"

	"provaset/internal/model"
)

// What a harmless test saw stands in other words than what a version or a setting
// says, and one that saw nothing is said too.
func TestTableOfHarmlessTests(t *testing.T) {
	r := &model.Report{Targets: []model.TargetReport{{
		Target: "outside:192.0.2.7:22/ssh", Transport: model.TransportOutside, DetectionsEvaluated: 2, DetectionsWithoutProbe: 17,
		Findings: []model.Finding{{ID: "CVE-2099-0001", Title: "An offer", Verdict: model.VerdictExposed, Basis: model.BasisHarmlessTest,
			Confidence: model.ConfidenceHarmlessTest, Priority: model.LevelMedium, Tier: model.TierT3}},
		SafeTests: []model.SafeTestResult{
			{Detection: "CVE-2099-0001", Outcome: model.SafeSeen, Reason: "The service answers like a flawed one."},
			{Detection: "CVE-2099-0002", Outcome: model.SafeNotSeen, Reason: "That proves nothing."},
		},
	}}}
	r.Normalize()
	var out bytes.Buffer
	if err := WriteTable(&out, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"found: seen by a harmless test", "harmless test CVE-2099-0002: not_seen. That proves nothing.",
		"17 not run because they carry no harmless test for this service", "harmless_test",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the table lacks %q:\n%s", want, out.String())
		}
	}
	for basis, want := range map[model.Basis]string{
		model.BasisVersion: "by version", model.BasisUnconditional: "by version", model.BasisConditionMet: "by setting",
		model.BasisPreconditionFalse: "by setting", model.BasisRemoteBanner: "by what the service announces",
	} {
		if got := basis.SeenBy(); got != want {
			t.Errorf("%s: %q", basis, got)
		}
	}
}
