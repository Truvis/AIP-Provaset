package eval

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// Rows whose mistake would only show on a target the row is for.
func TestLintRows(t *testing.T) {
	deb := func(id, release, introduced, fixed string) model.Row {
		return row(id, model.EcosystemDeb, "debian", release, "demo", model.PackageSource, introduced, fixed, model.StatusFixed)
	}
	withBinaries := func(r model.Row, names ...string) model.Row { r.Binaries = names; return r }
	rhel := func(id, release, fixed string) model.Row {
		return row(id, model.EcosystemRPM, "rhel", release, "demo", model.PackageSource, "", fixed, model.StatusFixed)
	}
	exact := func(distro, release string) model.Row {
		eco := model.EcosystemDeb
		if distro == "alpine" {
			eco = model.EcosystemAPK
		}
		return row("exact", eco, distro, release, "demo", model.PackageSource, "", "1.0-r1", model.StatusFixed)
	}
	for _, c := range []struct {
		name     string
		rows     []model.Row
		code     string
		severity model.IssueSeverity
		path     string
	}{
		{"good bounds", []model.Row{deb("a", "13", "2.0-1", "2.37-12")}, "", "", ""},
		{"fixed does not parse", []model.Row{deb("a", "13", "", "2.37_12")}, model.IssueRowBounds, model.SeverityError, "/applicability/rows/0/fixed"},
		{"introduced does not parse", []model.Row{deb("a", "13", "x y", "2.37-12")}, model.IssueRowBounds, model.SeverityError, "/applicability/rows/0/introduced"},
		{"introduced above fixed", []model.Row{deb("a", "13", "9.0-1", "2.37-12")}, model.IssueRowBounds, model.SeverityError, "/applicability/rows/0/introduced"},
		{"introduced equal to fixed", []model.Row{deb("a", "13", "2.37-12", "2.37-12")}, model.IssueRowBounds, model.SeverityError, "/applicability/rows/0/introduced"},
		{"ubuntu, exact", []model.Row{exact("ubuntu", "24.04")}, "", "", ""},
		{"ubuntu, major only", []model.Row{exact("ubuntu", "24")}, model.IssueRowRelease, model.SeverityError, "/applicability/rows/0/release"},
		{"alpine, exact", []model.Row{exact("alpine", "3.19")}, "", "", ""},
		{"alpine, major only", []model.Row{exact("alpine", "3")}, model.IssueRowRelease, model.SeverityError, "/applicability/rows/0/release"},
		{"alpine, patch release", []model.Row{exact("alpine", "3.19.1")}, model.IssueRowRelease, model.SeverityError, "/applicability/rows/0/release"},
		{"minor release first", []model.Row{rhel("a", "9.2", "1-1.el9_2"), rhel("b", "9", "1-2.el9")}, "", "", ""},
		{"minor release after the major release", []model.Row{rhel("a", "9", "1-2.el9"), rhel("b", "9.2", "1-1.el9_2")}, model.IssueRowUnreachable, model.SeverityWarning, "/applicability/rows/1/release"},
		{"same release twice", []model.Row{deb("a", "12", "", "1-1"), deb("b", "12", "", "1-2")}, model.IssueRowUnreachable, model.SeverityWarning, "/applicability/rows/1/release"},
		{"two ranges", []model.Row{deb("a", "12", "2.0-1", "2.4-1"), deb("b", "12", "3.0-1", "3.2-1")}, "", "", ""},
		{"two ranges, the later one first, one without a beginning and one without an end", []model.Row{withBinaries(deb("a", "12", "3.0-1", ""), "x"), withBinaries(deb("b", "12", "", "2.4-1"), "x")}, "", "", ""},
		{"two ranges that touch", []model.Row{deb("a", "12", "2.0-1", "3.0-1"), deb("b", "12", "3.0-1", "3.2-1")}, "", "", ""},
		{"two ranges that overlap", []model.Row{deb("a", "12", "2.0-1", "3.1-1"), deb("b", "12", "3.0-1", "3.2-1")}, model.IssueRowUnreachable, model.SeverityWarning, "/applicability/rows/1/release"},
		{"two ranges of two releases, the major one first", []model.Row{rhel("a", "9", "1-2.el9"), func() model.Row { r := rhel("b", "9.2", "3-1.el9_2"); r.Introduced = "2-1.el9"; return r }()}, model.IssueRowUnreachable, model.SeverityWarning, "/applicability/rows/1/release"},
		{"same release, other binaries", []model.Row{withBinaries(deb("a", "12", "", "1-1"), "x"), withBinaries(deb("b", "12", "", "1-2"), "y")}, "", "", ""},
		{"module build", []model.Row{rhel("a", "9", "1:1.22.1-3.module+el9.2.0+17617+2f289c6c")}, model.IssueRowUnreachable, model.SeverityWarning, "/applicability/rows/0/fixed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			issues := lintRows(c.rows)
			if c.code == "" {
				if len(issues) != 0 {
					t.Errorf("unexpected issues %v", issues)
				}
				return
			}
			if len(issues) != 1 || issues[0].Code != c.code || issues[0].Severity != c.severity || issues[0].Path != c.path {
				t.Errorf("issues %v, want one %s [%s] at %s", issues, c.severity, c.code, c.path)
			}
		})
	}
	// Lint runs the rule.
	doc := fixtureDoc(t)
	object(t, doc, "applicability", "rows", 0)["fixed"] = "1.2.3_1"
	if _, issues := Lint(encode(t, doc)); func() bool { _, ok := findIssue(issues, model.IssueRowBounds); return !ok }() {
		t.Errorf("Lint does not report the bound: %s", formatIssues(issues))
	}
}

// A short pattern with nested repeat counts compiles to a program large
// enough to keep a CPU busy for seconds.
func TestMatchesPatternIsBounded(t *testing.T) {
	const kv = `kv["/etc/demo/demo.conf"]["k"].exists(t, t.matches(`
	for expr, code := range map[string]string{
		kv + `"((([a-z]{0,10}){0,10}){0,9}b)+$"))`:         model.IssueCELCost,
		`matches(sshd["k"], "((([a-z]{0,10}){0,10}){9})")`: model.IssueCELCost,
		kv + `"(unclosed"))`:                               model.IssueCELCompile,
		`sshd["a"].matches(sshd["b"])`:                     model.IssueCELCompile,
		`sshd["a"].matches("a" + "b")`:                     model.IssueCELCompile,
	} {
		if _, err := compile(expr); err == nil || err.code != code {
			t.Errorf("compile(%s) = %v, want %s", expr, err, code)
		}
	}
	for _, expr := range []string{
		kv + `"(?i)(^|,)cups(,|$)"))`,
		`matches(sshd["k"], "^[a-z]{1,20}$")`,
	} {
		if _, err := compile(expr); err != nil {
			t.Errorf("compile(%s): %v", expr, err)
		}
	}
}

// Matching is charged by the size of the compiled pattern, so that many
// tokens and a large pattern together stop at the cost limit.
func TestMatchesRunTimeCost(t *testing.T) {
	c, cerr := compile(`kv["/etc/demo/demo.conf"]["k"].exists(t, t.matches("^([a-y]{0,30}){0,9}z$"))`)
	if cerr != nil {
		t.Fatal(cerr.msg)
	}
	tokens := make([]string, 1000)
	for i := range tokens {
		tokens[i] = strings.Repeat("a", 1024)
	}
	facts := newFacts(func(f *model.Facts) {
		f.KV = map[string]map[string][]string{testConf: {"k": tokens}}
	})
	start := time.Now()
	_, err := newSession(facts, nil, c).eval(t.Context(), c)
	if err == nil || !strings.Contains(err.Error(), "cost limit") {
		t.Errorf("eval = %v, want the cost limit", err)
	}
	if d := time.Since(start); d > MaxEvalTime {
		t.Errorf("the evaluation took %s", d)
	}
}

func TestEvaluateContextStops(t *testing.T) {
	det := newDetection(func(d *model.Detection) {
		d.Exposure = condition(`kv["/etc/demo/demo.conf"]["k"].exists(t, t.matches("^b$"))`)
	})
	tokens := make([]string, 1000)
	for i := range tokens {
		tokens[i] = "a"
	}
	facts := newFacts(func(f *model.Facts) {
		f.KV = map[string]map[string][]string{testConf: {"k": tokens}}
	})
	cause := errors.New("target timeout")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(cause)
	if f, err := EvaluateContext(ctx, det, facts, Options{}); !errors.Is(err, cause) {
		t.Errorf("EvaluateContext on a cancelled context = %v, %v", f, err)
	}
	if f, err := EvaluateContext(t.Context(), det, facts, Options{}); err != nil || f.Verdict != model.VerdictAffectedNotExposed {
		t.Errorf("EvaluateContext = %v, %v", f, err)
	}
}

// A key that two sections set is there and has no one value.
func TestAmbiguousKeyIsUnknown(t *testing.T) {
	facts := newFacts(func(f *model.Facts) {
		f.KV = map[string]map[string][]string{testConf: {
			"enabled": {model.KVAmbiguous}, "auth.anonymous.enabled": {"true"}, "metrics.enabled": {"false"},
		}}
	})
	for expr, want := range map[string]truth{
		`"enabled" in kv["/etc/demo/demo.conf"]`:                                                      isTrue,
		`kv["/etc/demo/demo.conf"]["enabled"].exists(t, t == "true")`:                                 isUnknown,
		`"enabled" in kv["/etc/demo/demo.conf"] && kv["/etc/demo/demo.conf"]["enabled"][0] == "true"`: isUnknown,
		`kv["/etc/demo/demo.conf"]["auth.anonymous.enabled"][0] == "true"`:                            isTrue,
	} {
		got := evalExpr(t, expr, facts)
		if got.value != want {
			t.Errorf("%s is %s, want %s", expr, got.value, want)
		}
		if want == isUnknown && (!sameSet(got.missing, []string{"kv./etc/demo/demo.conf"}) || !strings.Contains(got.reason, "more than one section")) {
			t.Errorf("%s: missing %v, reason %q", expr, got.missing, got.reason)
		}
	}
}

// The report must not carry the arguments of a target's configuration. It has the directives
// that the condition asks for, with the place of each.
func TestDirectiveEvidenceHasNoArguments(t *testing.T) {
	det := newDetection(func(d *model.Detection) {
		d.Exposure = condition(`nginx.directives.exists(d, d.name == "resolver" || d.name == "mp4" || d.name.startsWith("set_"))`)
	})
	facts := newFacts(func(f *model.Facts) {
		f.Nginx = &model.NginxFact{Version: "1.18.0", Modules: []string{}, Directives: []model.NginxDirective{
			{Name: "resolver", Args: []string{"127.0.0.11"}, Context: "http", At: "/etc/nginx/nginx.conf line 9"},
			{Name: "set_real_ip_from", Args: []string{"10.0.0.1"}, Context: "http"},
			{Name: "fastcgi_param", Args: []string{"DB_PASS", "hunter2"}, Context: "http/server"},
			{Name: "fastcgi_param", Args: []string{"DB_USER", "app"}, Context: "http/server"},
		}}
	})
	got := mustEvaluate(t, det, facts, Options{})
	said := map[string]any{}
	for _, e := range got.Evidence {
		if strings.HasPrefix(e.Path, "nginx.") {
			said[e.Path] = e.Value
		}
	}
	want := map[string]any{"nginx.resolver": []string{"[http], /etc/nginx/nginx.conf line 9"}, "nginx.mp4": false, "nginx.set_real_ip_from": []string{"[http]"}}
	if got.Verdict != model.VerdictExposed || !reflect.DeepEqual(said, want) || got.Reason.Read != "resolver in /etc/nginx/nginx.conf line 9, set_real_ip_from is set" {
		t.Errorf("verdict %s, evidence %v, reason %q", got.Verdict, said, got.Reason.Read)
	}
	// A condition that asks for no name gets all of them, still without the words.
	det.Exposure = condition(`nginx.directives.exists(d, d.args.size() > 1)`)
	value, _ := evidenceValue(mustEvaluate(t, det, facts, Options{}), "nginx.directives")
	if list, _ := value.([]string); !sameSet(list, []string{"resolver [http]", "set_real_ip_from [http]", "fastcgi_param [http/server]"}) {
		t.Errorf("evidence %v", value)
	}
}

// Only the packages an expression names are handed to CEL.
func TestPackageMapHoldsWhatIsRead(t *testing.T) {
	facts := newFacts(func(f *model.Facts) { f.Pkg["other"] = dpkg("1-1") })
	for expr, want := range map[string]int{
		`"demo" in pkg && pkg["demo"].version == "1.0-1"`: 1,
		`"absent" in pkg`:                                      0,
		`pkg.exists(p, p == "other")`:                          2,
		`"demo" in pkg && size(pkg) == 2`:                      2,
		`pkg[os.id == "debian" ? "demo" : "x"].version != "1"`: 2,
	} {
		c, cerr := compile(expr)
		if cerr != nil {
			t.Fatalf("%s: %s", expr, cerr.msg)
		}
		s := newSession(facts, nil, c)
		if got := len(s.activation()[model.FactPkg].(map[string]any)); got != want {
			t.Errorf("%s: %d packages handed over, want %d", expr, got, want)
		}
		if _, err := s.eval(t.Context(), c); err != nil {
			t.Errorf("%s: %v", expr, err)
		}
	}
}
