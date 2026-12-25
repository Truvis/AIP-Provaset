package eval

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/spectest"
)

// The shared valid fixtures lint clean, and their embedded tests pass.
func TestLintAcceptsValidFixtures(t *testing.T) {
	for _, fx := range spectest.ValidFixtures(t, "detection") {
		det, issues := Lint(fx.Data)
		if det == nil {
			t.Errorf("%s: no detection returned", fx.Name)
			continue
		}
		if len(issues) != 0 {
			t.Errorf("%s: unexpected issues:\n%s", fx.Name, formatIssues(issues))
		}
		if results := RunTests(det); !model.AllPassed(results) {
			t.Errorf("%s: embedded tests do not all pass: %+v", fx.Name, results)
		}
	}
}

// Every shared invalid detection fixture is rejected.
func TestLintRejectsInvalidFixtures(t *testing.T) {
	n := 0
	for _, fx := range spectest.Fixtures(t) {
		if fx.Kind != "detection" || fx.Valid {
			continue
		}
		n++
		if _, issues := Lint(fx.Data); !model.HasErrors(issues) {
			t.Errorf("%s: accepted", fx.Name)
		}
	}
	if n == 0 {
		t.Fatal("no invalid detection fixtures found")
	}
}

func formatIssues(issues []Issue) string {
	var b strings.Builder
	for _, i := range issues {
		b.WriteString("  " + i.String() + "\n")
	}
	return b.String()
}

// TestLintRules damages the valid fixture in one place per case and checks
// that the lint reports that rule, at that place, and no other rule. Rules
// that the schema also enforces may come with schema issues.
func TestLintRules(t *testing.T) {
	requires := func(doc map[string]any) []any { return doc["requires"].([]any) }
	tests := func(doc map[string]any) []any { return doc["tests"].([]any) }
	without := func(list []any, i int) []any {
		out := append([]any{}, list[:i]...)
		return append(out, list[i+1:]...)
	}
	cases := []struct {
		name   string
		code   string
		path   string // where the issue must point
		text   string // what the message must mention
		schema bool   // the schema rejects the document too
		mutate func(t *testing.T, doc map[string]any)
	}{
		// ---- schema violation ----
		{
			name: "schema: id does not match the pattern", code: model.IssueSchema, path: "/id", schema: true,
			mutate: func(t *testing.T, doc map[string]any) { doc["id"] = "CVE-2024-12" },
		},
		{
			name: "schema: unknown severity label", code: model.IssueSchema, path: "/severity/label", schema: true,
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "severity")["label"] = "urgent" },
		},
		{
			name: "schema: status fixed without a fixed version", code: model.IssueSchema, schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				// The rhel row decides no embedded test, so only the schema objects.
				r := object(t, doc, "applicability", "rows", 1)
				r["status"] = "fixed"
			},
		},

		// ---- CEL that fails to parse or type-check ----
		{
			name: "cel: unknown field of a fact", code: model.IssueCELCompile, path: "/exposure/expr", text: "undefined field 'enabld'",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "exposure")["expr"] = `unit["example-daemon.service"].enabld`
			},
		},
		{
			name: "cel: bool fact compared with a string", code: model.IssueCELCompile, path: "/exposure/expr", text: "no matching overload",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "exposure")["expr"] = `unit["example-daemon.service"].enabled == "yes"`
			},
		},
		{
			name: "cel: token list compared with a string", code: model.IssueCELCompile, path: "/exposure/expr", text: "no matching overload",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "exposure")["expr"] = `kv["/etc/example/daemon.conf"]["remoteprotocols"] == "legacy"`
			},
		},
		{
			name: "cel: undeclared variable", code: model.IssueCELCompile, path: "/exposure/expr", text: "undeclared reference to 'services'",
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "exposure")["expr"] = `services["x"].enabled` },
		},
		{
			name: "cel: syntax error", code: model.IssueCELCompile, path: "/exposure/expr", text: "Syntax error",
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "exposure")["expr"] = `unit["x"` },
		},
		{
			name: "cel: not a bool", code: model.IssueCELCompile, path: "/exposure/expr", text: "must be a bool",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "exposure")["expr"] = `kv["/etc/example/daemon.conf"]["remoteprotocols"]`
			},
		},
		{
			name: "cel: mitigation with a wrong helper call", code: model.IssueCELCompile, path: "/mitigations/0/expr",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "mitigations", 0)["expr"] = `!listening("udp")`
			},
		},
		{
			name: "cel: helper with an impossible protocol", code: model.IssueCELCompile, path: "/mitigations/0/expr", text: "\"tcp\" or \"udp\"",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "mitigations", 0)["expr"] = `!listening("icmp", 9631)`
			},
		},
		{
			name: "cel: vercmp with an unknown scheme", code: model.IssueCELCompile, path: "/exposure/expr", text: "unknown scheme",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "exposure")["expr"] = `vercmp("semver", product["nginx"].version, "1.20.1") < 0`
			},
		},

		// ---- CEL that exceeds the cost limit ----
		{
			name: "cost: listeners times directives", code: model.IssueCELCost, path: "/exposure/expr", text: "exceeds the limit",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "exposure")["expr"] = `listeners.exists(l, nginx.directives.exists(d, d.name == l.proto))`
			},
		},
		{
			name: "cost: comprehensions nested three deep", code: model.IssueCELCost, path: "/mitigations/0/expr", text: "nested 3 deep",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "mitigations", 0)["expr"] = `[1, 2].exists(a, [1, 2].exists(b, [1, 2].exists(c, a + b + c == 6)))`
			},
		},

		// ---- a requires entry outside the catalogue or the allowlist ----
		{
			name: "requires: fact outside the catalogue", code: model.IssueRequiresCatalogue, path: "/requires/4", text: "not in the catalogue", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "exec", "name": "id"})
			},
		},
		{
			name: "requires: os cannot be requested", code: model.IssueRequiresCatalogue, path: "/requires/4", text: "always collected", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "os"})
			},
		},
		{
			name: "requires: path outside the allowlist", code: model.IssueRequiresCatalogue, path: "/requires/4", text: "outside the allowlist", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "file", "path": "/root/.ssh/authorized_keys"})
			},
		},
		{
			name: "requires: path on the deny list", code: model.IssueRequiresCatalogue, path: "/requires/4", text: "deny list", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "kv", "path": "/etc/shadow", "format": "equals"})
			},
		},
		{
			name: "requires: private key", code: model.IssueRequiresCatalogue, path: "/requires/4", text: "deny list", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "file", "path": "/etc/ssl/private/server.key"})
			},
		},
		{
			name: "requires: path traversal", code: model.IssueRequiresCatalogue, path: "/requires/4", text: "..", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "file", "path": "/etc/../root/x"})
			},
		},
		{
			name: "requires: unit name that reads as an option", code: model.IssueRequiresCatalogue, path: "/requires/4", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "unit", "name": "--version"})
			},
		},
		{
			name: "requires: product outside the closed list", code: model.IssueRequiresCatalogue, path: "/requires/4", text: "is not one of", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "product", "name": "bash"})
			},
		},
		{
			name: "requires: one kv path with two formats", code: model.IssueRequiresCatalogue, path: "/requires/4", text: "one path has one format",
			mutate: func(t *testing.T, doc map[string]any) {
				doc["requires"] = append(requires(doc), map[string]any{"fact": "kv", "path": "/etc/example/daemon.conf", "format": "equals"})
			},
		},

		// ---- a variable used without a matching requires entry ----
		{
			name: "requires missing: unit", code: model.IssueRequiresMissing, path: "/exposure/expr", text: `unit["example-daemon.service"]`,
			mutate: func(t *testing.T, doc map[string]any) { doc["requires"] = without(requires(doc), 0) },
		},
		{
			name: "requires missing: kv path", code: model.IssueRequiresMissing, path: "/exposure/expr", text: `kv["/etc/example/daemon.conf"]`,
			mutate: func(t *testing.T, doc map[string]any) { doc["requires"] = without(requires(doc), 1) },
		},
		{
			name: "requires missing: kv request for another path", code: model.IssueRequiresMissing, path: "/exposure/expr", text: `kv["/etc/example/daemon.conf"]`,
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "requires", 1)["path"] = "/etc/example/other.conf"
			},
		},
		{
			name: "requires missing: listeners behind the listening helper", code: model.IssueRequiresMissing, path: "/mitigations/0/expr", text: "listeners",
			mutate: func(t *testing.T, doc map[string]any) { doc["requires"] = without(requires(doc), 2) },
		},
		{
			name: "requires missing: product row", code: model.IssueRequiresMissing, path: "/applicability/rows/3/package", text: `{"fact":"product","name":"nginx"}`,
			mutate: func(t *testing.T, doc map[string]any) { doc["requires"] = without(requires(doc), 3) },
		},
		{
			name: "requires missing: unit request for another unit", code: model.IssueRequiresMissing, path: "/exposure/expr", text: `unit["example-daemon.service"]`,
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "requires", 0)["name"] = "example-daemon.socket"
			},
		},
		{
			name: "requires missing: keyed fact used as a whole", code: model.IssueRequiresMissing, path: "/exposure/expr", text: "used as a whole",
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "exposure")["expr"] = `size(unit) > 0` },
		},
		{
			name: "requires missing: keyed fact with a computed key", code: model.IssueRequiresMissing, path: "/exposure/expr", text: "computed key",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "exposure")["expr"] = `unit[os.id + ".service"].enabled`
			},
		},

		// ---- missing mandatory tests ----
		{
			name: "tests missing: exposed", code: model.IssueTestsMissing, path: "/tests", text: "no test expects exposed",
			mutate: func(t *testing.T, doc map[string]any) { doc["tests"] = without(tests(doc), 0) },
		},
		{
			name: "tests missing: not_affected", code: model.IssueTestsMissing, path: "/tests", text: "no test expects not_affected",
			mutate: func(t *testing.T, doc map[string]any) { doc["tests"] = without(tests(doc), 1) },
		},
		{
			name: "tests missing: affected_not_exposed", code: model.IssueTestsMissing, path: "/tests", text: "no test expects affected_not_exposed",
			mutate: func(t *testing.T, doc map[string]any) { doc["tests"] = without(tests(doc), 2) },
		},
		{
			name: "tests missing: affected_exposure_unknown", code: model.IssueTestsMissing, path: "/tests", text: "no test expects affected_exposure_unknown",
			mutate: func(t *testing.T, doc map[string]any) { doc["tests"] = without(tests(doc), 3) },
		},

		// ---- a failing embedded test ----
		{
			name: "test failed: wrong basis", code: model.IssueTestFailed, path: "/tests/0", text: "basis: want unconditional, got condition_met",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "tests", 0, "expect")["basis"] = "unconditional"
			},
		},
		{
			name: "test failed: facts say otherwise", code: model.IssueTestFailed, path: "/tests/1", text: "verdict: want not_affected, got exposed",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "tests", 1, "facts", "pkg", "example-daemon")["version"] = "1.2.3-1"
			},
		},
		{
			name: "test failed: wrong missing facts", code: model.IssueTestFailed, path: "/tests/3", text: "missing_facts: want [listeners], got [unit.example-daemon.service.enabled]",
			mutate: func(t *testing.T, doc map[string]any) {
				object(t, doc, "tests", 3, "expect")["missing_facts"] = []any{"listeners"}
			},
		},
		{
			name: "test failed: wrong priority", code: model.IssueTestFailed, path: "/tests/2", text: "priority: want medium, got high",
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "tests", 2, "expect")["priority"] = "medium" },
		},

		// ---- may_lower without T1 and an approver ----
		{
			name: "may_lower: tier T3", code: model.IssueMayLower, path: "/validation/may_lower", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				v := object(t, doc, "validation")
				v["may_lower"] = true
				v["approved_by"] = []any{"reviewer-a"}
			},
		},
		{
			name: "may_lower: T1 without an approver", code: model.IssueMayLower, path: "/validation/may_lower", schema: true,
			mutate: func(t *testing.T, doc map[string]any) {
				doc["validation"] = map[string]any{"tier": "T1", "may_lower": true, "fixtures": []any{"lab/example"}, "approved_by": []any{}}
			},
		},

		// ---- evidence missing ----
		{
			name: "evidence: exposure with an empty list", code: model.IssueEvidenceMissing, path: "/exposure/evidence", schema: true,
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "exposure")["evidence"] = []any{} },
		},
		{
			name: "evidence: exposure without the field", code: model.IssueEvidenceMissing, path: "/exposure/evidence", schema: true,
			mutate: func(t *testing.T, doc map[string]any) { delete(object(t, doc, "exposure"), "evidence") },
		},
		{
			name: "evidence: mitigation with an empty list", code: model.IssueEvidenceMissing, path: "/mitigations/0/evidence", schema: true,
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "mitigations", 0)["evidence"] = []any{} },
		},
		{
			name: "evidence: quote without a URL", code: model.IssueEvidenceMissing, path: "/exposure/evidence/0", schema: true,
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "exposure", "evidence", 0)["url"] = "" },
		},

		// ---- duplicate ids ----
		{
			name: "duplicate id: rows", code: model.IssueDuplicateID, path: "/applicability/rows/1/id", text: "debian-12",
			mutate: func(t *testing.T, doc map[string]any) { object(t, doc, "applicability", "rows", 1)["id"] = "debian-12" },
		},
		{
			name: "duplicate id: mitigations", code: model.IssueDuplicateID, path: "/mitigations/1/id", text: "m1",
			mutate: func(t *testing.T, doc map[string]any) {
				list := doc["mitigations"].([]any)
				doc["mitigations"] = append(list, list[0])
			},
		},
	}

	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.code] = true
		t.Run(c.name, func(t *testing.T) {
			doc := fixtureDoc(t)
			c.mutate(t, doc)
			det, issues := Lint(encode(t, doc))
			if det == nil {
				t.Fatalf("no detection returned:\n%s", formatIssues(issues))
			}
			if !model.HasErrors(issues) {
				t.Fatal("the damaged document was accepted")
			}
			found := false
			for _, i := range issues {
				switch {
				case i.Code == c.code:
					if i.Severity != model.SeverityError {
						t.Errorf("%s is reported as %s", i.Code, i.Severity)
					}
					if (c.path == "" || i.Path == c.path) && strings.Contains(i.Message, c.text) {
						found = true
					}
				case i.Code == model.IssueSchema && c.schema:
					// expected company
				default:
					t.Errorf("unrelated issue: %s", i)
				}
			}
			if !found {
				t.Errorf("no %s issue at %q mentioning %q:\n%s", c.code, c.path, c.text, formatIssues(issues))
			}
			_, hasSchema := findIssue(issues, model.IssueSchema)
			if hasSchema != c.schema {
				t.Errorf("schema issue present: %v, want %v:\n%s", hasSchema, c.schema, formatIssues(issues))
			}
		})
	}
	// Every error rule of SPEC section 5 has at least one failing document.
	for _, code := range []string{
		model.IssueSchema, model.IssueCELCompile, model.IssueCELCost, model.IssueRequiresCatalogue,
		model.IssueRequiresMissing, model.IssueTestsMissing, model.IssueTestFailed, model.IssueMayLower,
		model.IssueEvidenceMissing, model.IssueDuplicateID,
	} {
		if !seen[code] {
			t.Errorf("no case for rule %s", code)
		}
	}
}

// Bytes that are not a detection at all.
func TestLintParseErrors(t *testing.T) {
	cases := map[string][]byte{
		"empty":         nil,
		"not json":      []byte(`{"id": `),
		"trailing data": []byte(`{} {}`),
		"an array":      []byte(`[]`),
		"a string":      []byte(`"detection"`),
		"null":          []byte(`null`),
	}
	for name, raw := range cases {
		det, issues := Lint(raw)
		if !model.HasErrors(issues) {
			t.Errorf("%s: accepted", name)
		}
		_, parse := findIssue(issues, model.IssueParse)
		_, schema := findIssue(issues, model.IssueSchema)
		if !parse && !schema {
			t.Errorf("%s: neither a parse nor a schema issue: %v", name, issueCodes(issues))
		}
		if (name == "not json" || name == "empty" || name == "trailing data" || name == "an array" || name == "a string") && det != nil {
			t.Errorf("%s: a detection was returned", name)
		}
	}

	// An unknown field is a schema violation and a strict-parse failure.
	doc := fixtureDoc(t)
	doc["script"] = "id"
	det, issues := Lint(encode(t, doc))
	if det != nil {
		t.Error("a document with an unknown field produced a detection")
	}
	if _, ok := findIssue(issues, model.IssueParse); !ok {
		t.Errorf("unknown field: no parse issue: %v", issueCodes(issues))
	}

	// The size cap comes before any parsing.
	big := append([]byte(`{"id":"`), bytes.Repeat([]byte("a"), model.MaxDetectionBytes)...)
	big = append(big, `"}`...)
	det, issues = Lint(big)
	if det != nil || len(issues) != 1 || issues[0].Code != model.IssueSchema || !strings.Contains(issues[0].Message, "limit") {
		t.Errorf("oversized document: det %v, issues %v", det != nil, issues)
	}
}

// lintable returns a complete detection with a listeners-based exposure and
// the four mandatory tests, all consistent, so that the lint has nothing to
// say except what the test changes.
func lintable(exposure string, requires ...model.FactRequest) *model.Detection {
	base := func(mods ...func(*model.Facts)) model.Facts { return *newFacts(mods...) }
	return newDetection(func(d *model.Detection) {
		d.Exposure = condition(exposure)
		d.Requires = requires
		d.Tests = []model.Test{
			{Name: "listening", Facts: base(func(f *model.Facts) {
				f.Listeners = []model.Listener{{Proto: "udp", Address: "0.0.0.0", Port: 9631}}
				f.Unit = map[string]model.UnitFact{testUnit: {Enabled: model.Bool(true), Active: model.Bool(true)}}
				f.Proc = map[string]model.ProcFact{"demod": {Running: true}}
			}), Expect: model.Expectation{Verdict: model.VerdictExposed}},
			{Name: "fixed", Facts: base(func(f *model.Facts) {
				f.Pkg["demo"] = model.PkgFact{Version: "2.0-1", Manager: model.ManagerDpkg}
			}), Expect: model.Expectation{Verdict: model.VerdictNotAffected}},
			{Name: "not listening", Facts: base(func(f *model.Facts) {
				f.Listeners = []model.Listener{}
				f.Unit = map[string]model.UnitFact{testUnit: {Enabled: model.Bool(false), Active: model.Bool(false)}}
				f.Proc = map[string]model.ProcFact{"demod": {Running: false}}
			}), Expect: model.Expectation{Verdict: model.VerdictAffectedNotExposed}},
			{Name: "offline", Facts: base(), Unknown: []string{
				model.UnknownListeners, model.UnknownUnitActive(testUnit), model.UnknownUnitEnabled(testUnit), model.UnknownProc("demod"),
			}, Expect: model.Expectation{Verdict: model.VerdictAffectedExposureUnknown}},
		}
	})
}

func lintDetectionJSON(t *testing.T, det *model.Detection) []Issue {
	t.Helper()
	raw, err := json.Marshal(det)
	if err != nil {
		t.Fatal(err)
	}
	parsed, issues := Lint(raw)
	if parsed == nil {
		t.Fatalf("the detection does not parse:\n%s", formatIssues(issues))
	}
	return issues
}

// Lint warning: an exposure expression that reads only runtime facts.
func TestLintRuntimeOnlyWarning(t *testing.T) {
	listeners := model.FactRequest{Fact: model.FactListeners}
	unit := model.FactRequest{Fact: model.FactUnit, Name: testUnit}
	proc := model.FactRequest{Fact: model.FactProc, Name: "demod"}
	cases := []struct {
		expr     string
		requires []model.FactRequest
		warn     bool
	}{
		{`listening("udp", 9631)`, []model.FactRequest{listeners}, true},
		{`listeners.exists(l, l.port == 9631 && l.proto == "udp")`, []model.FactRequest{listeners}, true},
		{`unit["demo.service"].active`, []model.FactRequest{unit}, true},
		{`proc["demod"].running`, []model.FactRequest{proc}, true},
		{`unit["demo.service"].active && listening("udp", 9631) && proc["demod"].running`, []model.FactRequest{unit, listeners, proc}, true},
		// One persisted fact is enough.
		{`unit["demo.service"].enabled`, []model.FactRequest{unit}, false},
		{`unit["demo.service"].enabled && listening("udp", 9631)`, []model.FactRequest{unit, listeners}, false},
		{`unit["demo.service"].enabled || unit["demo.service"].active`, []model.FactRequest{unit}, false},
		{`listening("udp", 9631) && os.id == "debian"`, []model.FactRequest{listeners}, false},
		{`listening("udp", 9631) && "demo" in pkg`, []model.FactRequest{listeners}, false},
	}
	for _, c := range cases {
		issues := lintDetectionJSON(t, lintable(c.expr, c.requires...))
		if model.HasErrors(issues) {
			t.Errorf("%s: errors:\n%s", c.expr, formatIssues(issues))
			continue
		}
		warning, warned := findIssue(issues, model.IssueRuntimeOnly)
		if warned != c.warn {
			t.Errorf("%s: runtime_only warning: %v, want %v", c.expr, warned, c.warn)
		}
		if warned && (warning.Severity != model.SeverityWarning || warning.Path != "/exposure/expr") {
			t.Errorf("%s: warning %+v", c.expr, warning)
		}
		if len(issues) > 1 || (len(issues) == 1 && !warned) {
			t.Errorf("%s: unexpected issues:\n%s", c.expr, formatIssues(issues))
		}
	}

	// The rule is about the exposure expression. A mitigation that reads
	// only runtime facts is not warned about.
	det := lintable(`unit["demo.service"].enabled`, unit, listeners)
	det.Mitigations = []model.Mitigation{mitigation("m1", `!listening("udp", 9631)`)}
	det.Tests[0].Expect.Verdict = model.VerdictExposed
	if issues := lintDetectionJSON(t, det); len(issues) != 0 {
		t.Errorf("mitigation on runtime facts:\n%s", formatIssues(issues))
	}
}

// A warning does not make a detection unusable.
func TestWarningIsNotAnError(t *testing.T) {
	issues := lintDetectionJSON(t, lintable(`listening("udp", 9631)`, model.FactRequest{Fact: model.FactListeners}))
	if len(issues) != 1 || model.HasErrors(issues) {
		t.Fatalf("issues:\n%s", formatIssues(issues))
	}
}

// Mandatory tests depend on what the detection can produce.
func TestMandatoryTestCoverage(t *testing.T) {
	exposed := model.Test{Name: "old", Facts: *newFacts(), Expect: model.Expectation{Verdict: model.VerdictExposed}}
	fixed := model.Test{Name: "new", Facts: *newFacts(func(f *model.Facts) {
		f.Pkg["demo"] = model.PkgFact{Version: "2.0-1", Manager: model.ManagerDpkg}
	}), Expect: model.Expectation{Verdict: model.VerdictNotAffected}}

	missing := func(det *model.Detection) []string {
		var out []string
		for _, i := range lintDetectionJSON(t, det) {
			if i.Code == model.IssueTestsMissing {
				out = append(out, strings.TrimPrefix(i.Message, "no test expects "))
			} else {
				t.Errorf("unexpected issue: %s", i)
			}
		}
		return out
	}

	// Version-only detection: exposed and not_affected.
	versionOnly := newDetection(func(d *model.Detection) { d.Validation.Tier = model.TierT2 })
	versionOnly.Tests = []model.Test{exposed, fixed}
	if got := missing(versionOnly); len(got) != 0 {
		t.Errorf("version-only with both tests: missing %v", got)
	}
	versionOnly.Tests = []model.Test{exposed}
	if got := missing(versionOnly); !sameSet(got, []string{"not_affected"}) {
		t.Errorf("version-only without a not_affected test: missing %v", got)
	}
	versionOnly.Tests = []model.Test{fixed}
	if got := missing(versionOnly); !sameSet(got, []string{"exposed"}) {
		t.Errorf("version-only without an exposed test: missing %v", got)
	}

	// With exposure logic: two more.
	withExposure := lintable(`unit["demo.service"].enabled`, model.FactRequest{Fact: model.FactUnit, Name: testUnit})
	withExposure.Tests = withExposure.Tests[:2]
	if got := missing(withExposure); !sameSet(got, []string{"affected_not_exposed", "affected_exposure_unknown"}) {
		t.Errorf("exposure logic with two tests: missing %v", got)
	}
	// A mitigation alone is exposure logic too.
	withMitigation := newDetection(func(d *model.Detection) {
		d.Mitigations = []model.Mitigation{mitigation("m1", mitigationExpr)}
		d.Requires = []model.FactRequest{{Fact: model.FactSysctl, Key: testSysctl}}
	})
	withMitigation.Tests = []model.Test{
		{Name: "old", Facts: *newFacts(func(f *model.Facts) { f.Sysctl = map[string]string{testSysctl: "0"} }), Expect: model.Expectation{Verdict: model.VerdictExposed}},
		fixed,
	}
	if got := missing(withMitigation); !sameSet(got, []string{"affected_not_exposed", "affected_exposure_unknown"}) {
		t.Errorf("mitigation with two tests: missing %v", got)
	}

	// Rows that are all "unfixed from the beginning" cannot produce
	// not_affected, so that test is not demanded.
	unfixed := newDetection(func(d *model.Detection) {
		d.Validation.Tier = model.TierT2
		d.Applicability.Rows[0].Status = model.StatusUnfixed
		d.Applicability.Rows[0].Fixed = ""
	})
	unfixed.Tests = []model.Test{exposed}
	if got := missing(unfixed); len(got) != 0 {
		t.Errorf("unfixed-only rows: missing %v, want nothing", got)
	}
	// With an introduced bound it can, and the test is demanded again.
	unfixed.Applicability.Rows[0].Introduced = "0.5-1"
	if got := missing(unfixed); !sameSet(got, []string{"not_affected"}) {
		t.Errorf("unfixed row with an introduced bound: missing %v", got)
	}
}

// The embedded tests are not run when an expression does not compile:
// there would be one failure per test for a single cause.
func TestLintSkipsTestsWhenExpressionsDoNotCompile(t *testing.T) {
	doc := fixtureDoc(t)
	object(t, doc, "exposure")["expr"] = `nosuch`
	_, issues := Lint(encode(t, doc))
	if _, ok := findIssue(issues, model.IssueTestFailed); ok {
		t.Errorf("test_failed reported next to a compile error:\n%s", formatIssues(issues))
	}
	if _, ok := findIssue(issues, model.IssueCELCompile); !ok {
		t.Errorf("no cel_compile issue:\n%s", formatIssues(issues))
	}
}

// The detection example in SPEC section 3 is an outline, not a finished
// detection: its mitigation expression is "..." and it has one placeholder
// test. The lint says exactly that.
func TestLintOnTheSpecExample(t *testing.T) {
	det, issues := Lint(spectest.Example(t, spectest.Detection))
	if det == nil {
		t.Fatalf("the SPEC example does not parse:\n%s", formatIssues(issues))
	}
	want := map[string]bool{model.IssueCELCompile: true, model.IssueTestsMissing: true}
	for _, i := range issues {
		if !want[i.Code] {
			t.Errorf("unexpected issue on the SPEC example: %s", i)
		}
	}
	if i, ok := findIssue(issues, model.IssueCELCompile); !ok || i.Path != "/mitigations/0/expr" {
		t.Errorf("the placeholder mitigation was not reported:\n%s", formatIssues(issues))
	}
	// Its exposure expression is real and compiles against the catalogue.
	if _, err := compile(det.Exposure.Expr); err != nil {
		t.Errorf("the SPEC exposure expression does not compile: %s", err.msg)
	}
}

// Lint is a content.Validator: it must be safe to call on anything.
func TestLintNeverPanics(t *testing.T) {
	doc := fixtureDoc(t)
	raw := encode(t, doc)
	for cut := 0; cut < len(raw); cut += 97 {
		Lint(raw[:cut])
	}
	for _, junk := range []string{`{"tests":null}`, `{"exposure":{}}`, `{"applicability":{"rows":[{}]}}`, `{"requires":[{}]}`, `{"mitigations":[{}]}`, `{"tests":[{}]}`} {
		if _, issues := Lint([]byte(junk)); !model.HasErrors(issues) {
			t.Errorf("%s: accepted", junk)
		}
	}
}
