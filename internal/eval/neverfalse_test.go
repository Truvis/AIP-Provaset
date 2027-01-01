package eval

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

func TestNeverFalse(t *testing.T) {
	const x = `proc["a"].running`
	for expr, want := range map[string]bool{
		`{true: true}[` + x + `]`:                            true,
		x + ` || {true: true}[` + x + `]`:                    true,
		`{true: true}[` + x + `] || ` + x:                    true,
		`{true: true}[` + x + `] && {true: true}[` + x + `]`: true,
		x + ` ? true : {true: true}[` + x + `]`:              true,
		x:                                                    false,
		`{true: true}[` + x + `] && ` + x:                    false,
		`!{true: true}[` + x + `]`:                           false,
		x + ` ? false : {true: true}[` + x + `]`:             false,
		`{true: true, false: false}[` + x + `]`:              false,
		`{true: false}[` + x + `]`:                           false,
		`{"a": true}["a"]`:                                   false,
		`[true].exists(b, {true: true}[b])`:                  false,
	} {
		c, err := compile(expr)
		if err != nil {
			t.Fatalf("%s: %s", expr, err.msg)
		}
		if got := neverFalse(c.ast.NativeRep().Expr()); got != want {
			t.Errorf("%s: got %v, want %v", expr, got, want)
		}
	}
}

// A condition that cannot be false needs no test that expects "not exposed".
// It still needs one that expects "unknown", and a mitigation brings the
// other one back.
func TestLintOfAConditionThatIsNeverFalse(t *testing.T) {
	unit := model.FactRequest{Fact: model.FactUnit, Name: testUnit}
	missing := func(det *model.Detection) []string {
		det.Tests = det.Tests[:2]
		var out []string
		for _, issue := range lintDetectionJSON(t, det) {
			if issue.Code == model.IssueTestsMissing {
				out = append(out, strings.TrimPrefix(issue.Message, "no test expects "))
			}
		}
		return out
	}
	if got := missing(lintable(`{true: true}[unit["demo.service"].enabled]`, unit)); !sameSet(got, []string{"affected_exposure_unknown"}) {
		t.Errorf("a condition that is never false: missing %v", got)
	}
	withMitigation := lintable(`{true: true}[unit["demo.service"].enabled]`, unit, model.FactRequest{Fact: model.FactSysctl, Key: testSysctl})
	withMitigation.Mitigations = []model.Mitigation{mitigation("m1", mitigationExpr)}
	if got := missing(withMitigation); !sameSet(got, []string{"affected_not_exposed", "affected_exposure_unknown"}) {
		t.Errorf("the same with a mitigation: missing %v", got)
	}
}
