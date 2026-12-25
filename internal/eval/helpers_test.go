package eval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/spectest"
)

// Everything in these tests is synthetic: PROVASET-TEST ids, example.com URLs,
// a package called "demo". Nothing describes a real vulnerability.

const (
	testUnit   = "demo.service"
	testConf   = "/etc/demo/demo.conf"
	testSysctl = "kernel.demo_hardening"
)

func quote() []model.Quote {
	return []model.Quote{{Quote: "Synthetic evidence quote.", URL: "https://example.com/advisory"}}
}

func condition(expr string) *model.Condition {
	return &model.Condition{Expr: expr, Description: "synthetic condition", Origin: model.OriginQuoted, Evidence: quote()}
}

func mitigation(id, expr string) model.Mitigation {
	return model.Mitigation{ID: id, Condition: *condition(expr)}
}

func debRow() model.Row {
	return model.Row{
		ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12",
		Package: "demo", PackageKind: model.PackageBinary, Fixed: "2.0-1", Status: model.StatusFixed,
		Source: model.RowSource{Name: "example-tracker", URL: "https://example.com/tracker", Licence: "unstated"},
	}
}

// newDetection returns a detection with one row: demo on Debian 12, fixed
// in 2.0-1. No exposure, no mitigations, tier T3, severity high.
func newDetection(mods ...func(*model.Detection)) *model.Detection {
	d := &model.Detection{
		SchemaVersion: model.SchemaVersion,
		ID:            "PROVASET-TEST-9001",
		Title:         "Synthetic test detection",
		Summary:       "Synthetic. It does not describe a real vulnerability.",
		Severity:      model.Severity{Label: model.LevelHigh},
		References:    []model.Reference{{URL: "https://example.com/advisory", Kind: model.RefAdvisory}},
		Applicability: model.ApplicabilityRows{Rows: []model.Row{debRow()}},
		Requires:      []model.FactRequest{},
		Validation:    model.Validation{Tier: model.TierT3},
		Provenance: model.Provenance{
			AuthoredBy: model.AuthorHuman,
			Sources:    []model.SourceRef{{URL: "https://example.com/advisory"}},
		},
	}
	for _, mod := range mods {
		mod(d)
	}
	return d
}

// newFacts returns a Debian 12 target with demo 1.0-1 installed, which the
// row of newDetection calls affected.
func newFacts(mods ...func(*model.Facts)) *model.Facts {
	f := &model.Facts{
		OS:  &model.OSFact{ID: "debian", VersionID: "12", Family: "debian"},
		Pkg: map[string]model.PkgFact{"demo": {Version: "1.0-1", Source: "demo", Manager: model.ManagerDpkg}},
	}
	for _, mod := range mods {
		mod(f)
	}
	return f
}

func mustEvaluate(t *testing.T, det *model.Detection, facts *model.Facts, opts Options) *model.Finding {
	t.Helper()
	finding, err := Evaluate(det, facts, opts)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if finding == nil {
		t.Fatal("Evaluate returned no finding and no error")
	}
	return finding
}

// evalExpr evaluates one expression against facts, the way an exposure
// condition is evaluated.
func evalExpr(t *testing.T, expr string, facts *model.Facts) outcome {
	t.Helper()
	c, cerr := compile(expr)
	if cerr != nil {
		t.Fatalf("compile %q: %s", expr, cerr.msg)
	}
	out, err := newSession(facts, nil, c).eval(t.Context(), c)
	if err != nil {
		t.Fatalf("eval %q: %v", expr, err)
	}
	return out
}

func sameSet(a, b []string) bool {
	x, y := append([]string{}, a...), append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, "\n") == strings.Join(y, "\n")
}

func hasNote(f *model.Finding, substr string) bool {
	for _, n := range f.Notes {
		if strings.Contains(n, substr) {
			return true
		}
	}
	return false
}

func evidenceValue(f *model.Finding, path string) (any, bool) {
	for _, e := range f.Evidence {
		if e.Path == path {
			return e.Value, true
		}
	}
	return nil, false
}

// fixtureDoc loads schema/testdata/valid/detection.full.json as a generic
// JSON document that a test can damage in one place.
func fixtureDoc(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(spectest.RepoRoot(t), "schema", "testdata", "valid", "detection.full.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func encode(t *testing.T, doc any) []byte {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// at walks a decoded JSON document: at(doc, "applicability", "rows", 0).
func at(t *testing.T, doc any, path ...any) any {
	t.Helper()
	cur := doc
	for _, step := range path {
		switch key := step.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				t.Fatalf("at %v: %q is not in an object", path, key)
			}
			cur = m[key]
		case int:
			l, ok := cur.([]any)
			if !ok || key >= len(l) {
				t.Fatalf("at %v: index %d is not in a list", path, key)
			}
			cur = l[key]
		}
	}
	return cur
}

func object(t *testing.T, doc any, path ...any) map[string]any {
	t.Helper()
	m, ok := at(t, doc, path...).(map[string]any)
	if !ok {
		t.Fatalf("%v is not an object", path)
	}
	return m
}

func issueCodes(issues []Issue) []string {
	var out []string
	for _, i := range issues {
		out = append(out, string(i.Severity)+":"+i.Code)
	}
	return out
}

func findIssue(issues []Issue, code string) (Issue, bool) {
	for _, i := range issues {
		if i.Code == code {
			return i, true
		}
	}
	return Issue{}, false
}
