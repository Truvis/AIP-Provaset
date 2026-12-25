package probe

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/spectest"
	"provaset/schema"
)

func TestLintAcceptsTheSpecExample(t *testing.T) {
	var p model.Probe
	if err := model.DecodeStrict(spectest.Example(t, spectest.Probe), &p); err != nil {
		t.Fatalf("SPEC probe example does not decode: %v", err)
	}
	if issues := Lint(detWith(p)); len(issues) != 0 {
		t.Errorf("SPEC probe example fails the lint: %v", issues)
	}
	if issues := Lint(detWith(specProbe())); len(issues) != 0 {
		t.Errorf("test probe fails the lint: %v", issues)
	}
}

func TestLintAcceptsTheFullFixture(t *testing.T) {
	for _, fx := range spectest.ValidFixtures(t, "detection") {
		det, err := model.ParseDetection(fx.Data)
		if err != nil {
			t.Fatalf("%s: %v", fx.Name, err)
		}
		if issues := Lint(det); len(issues) != 0 {
			t.Errorf("%s fails the probe lint: %v", fx.Name, issues)
		}
	}
}

func TestLintNothingToCheck(t *testing.T) {
	if issues := Lint(nil); issues != nil {
		t.Errorf("nil detection: %v", issues)
	}
	if issues := Lint(detWith()); issues != nil {
		t.Errorf("detection without probes: %v", issues)
	}
}

// One failing detection per safe-check rule. Each case breaks exactly one
// rule of an otherwise valid probe and names the message it expects.
func TestLintSafeCheckRules(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*model.Probe)
		path   string
		want   string
	}{
		// SPEC section 6: method GET, HEAD or OPTIONS only.
		{"method POST", func(p *model.Probe) { p.Request.Method = "POST" }, "/probes/0/request/method", "only GET, HEAD and OPTIONS"},
		{"method PUT", func(p *model.Probe) { p.Request.Method = "PUT" }, "/probes/0/request/method", "only GET, HEAD and OPTIONS"},
		{"method DELETE", func(p *model.Probe) { p.Request.Method = "DELETE" }, "/probes/0/request/method", "only GET, HEAD and OPTIONS"},
		{"method TRACE", func(p *model.Probe) { p.Request.Method = "TRACE" }, "/probes/0/request/method", "only GET, HEAD and OPTIONS"},
		{"method CONNECT", func(p *model.Probe) { p.Request.Method = "CONNECT" }, "/probes/0/request/method", "only GET, HEAD and OPTIONS"},
		{"method lower case", func(p *model.Probe) { p.Request.Method = "get" }, "/probes/0/request/method", "only GET, HEAD and OPTIONS"},
		{"method empty", func(p *model.Probe) { p.Request.Method = "" }, "/probes/0/request/method", "only GET, HEAD and OPTIONS"},

		// SPEC section 6: path at most 200 characters.
		{"path of 201 characters", func(p *model.Probe) { p.Request.Path = "/" + strings.Repeat("a", MaxPathLen) }, "/probes/0/request/path", "at most 200"},
		// SPEC section 6: no "..".
		{"path with dot dot", func(p *model.Probe) { p.Request.Path = "/a/../etc/passwd" }, "/probes/0/request/path", `contains ".."`},
		{"query with dot dot", func(p *model.Probe) { p.Request.Path = "/a?file=..x" }, "/probes/0/request/path", `contains ".."`},
		// SPEC section 6: no percent-encoded dots or slashes.
		{"percent-encoded dot, lower case", func(p *model.Probe) { p.Request.Path = "/a/%2e%2e/b" }, "/probes/0/request/path", "percent-encoded dot"},
		{"percent-encoded dot, upper case", func(p *model.Probe) { p.Request.Path = "/a/%2E/b" }, "/probes/0/request/path", "percent-encoded dot"},
		{"percent-encoded slash", func(p *model.Probe) { p.Request.Path = "/a%2Fb" }, "/probes/0/request/path", "percent-encoded slash"},
		{"percent-encoded backslash", func(p *model.Probe) { p.Request.Path = "/a%5cb" }, "/probes/0/request/path", "percent-encoded slash or backslash"},
		// SPEC section 6: no query longer than 100 characters.
		{"query of 101 characters", func(p *model.Probe) { p.Request.Path = "/status?" + strings.Repeat("a", MaxQueryLen+1) }, "/probes/0/request/path", "at most 100"},

		// Engine rules on the path.
		{"path without leading slash", func(p *model.Probe) { p.Request.Path = "index.html" }, "/probes/0/request/path", `must start with "/"`},
		{"path empty", func(p *model.Probe) { p.Request.Path = "" }, "/probes/0/request/path", `must start with "/"`},
		{"absolute url as path", func(p *model.Probe) { p.Request.Path = "http://other.example/" }, "/probes/0/request/path", `must start with "/"`},
		{"path with a space", func(p *model.Probe) { p.Request.Path = "/a b" }, "/probes/0/request/path", "only URL path and query characters"},
		{"path with CR LF", func(p *model.Probe) { p.Request.Path = "/a\r\nHost: x" }, "/probes/0/request/path", "only URL path and query characters"},
		{"path with a fragment", func(p *model.Probe) { p.Request.Path = "/a#b" }, "/probes/0/request/path", "only URL path and query characters"},
		{"path with a backslash", func(p *model.Probe) { p.Request.Path = `/a\b` }, "/probes/0/request/path", "only URL path and query characters"},
		{"path with a non-ASCII character", func(p *model.Probe) { p.Request.Path = "/caf\u00e9" }, "/probes/0/request/path", "only URL path and query characters"},
		{"double encoding", func(p *model.Probe) { p.Request.Path = "/a/%252e%252e/b" }, "/probes/0/request/path", "double encoding"},
		{"percent-encoded NUL", func(p *model.Probe) { p.Request.Path = "/a%00" }, "/probes/0/request/path", "control character"},
		{"percent-encoded CR LF", func(p *model.Probe) { p.Request.Path = "/a%0d%0aX-Injected:1" }, "/probes/0/request/path", "control character"},
		{"malformed escape", func(p *model.Probe) { p.Request.Path = "/a%zz" }, "/probes/0/request/path", "hexadecimal escape"},
		{"truncated escape", func(p *model.Probe) { p.Request.Path = "/a%4" }, "/probes/0/request/path", "hexadecimal escape"},
		{"two question marks", func(p *model.Probe) { p.Request.Path = "/a?b=1?c=2" }, "/probes/0/request/path", `more than one "?"`},

		// The regex is compilable, anchored and within the size limits.
		{"regex does not compile", func(p *model.Probe) { p.Match.Regex = "^nginx/([0-9.]+" }, "/probes/0/match/regex", "does not compile"},
		{"regex uses a backreference", func(p *model.Probe) { p.Match.Regex = `^(a)\1` }, "/probes/0/match/regex", "does not compile"},
		{"regex uses lookahead", func(p *model.Probe) { p.Match.Regex = "^nginx(?=/)" }, "/probes/0/match/regex", "does not compile"},
		{"regex not anchored", func(p *model.Probe) { p.Match.Regex = "nginx/([0-9.]+)" }, "/probes/0/match/regex", "not anchored"},
		{"regex anchored in one branch only", func(p *model.Probe) { p.Match.Regex = "^nginx/([0-9.]+)|apache" }, "/probes/0/match/regex", "not anchored"},
		{"regex anchored at the end only", func(p *model.Probe) { p.Match.Regex = "nginx/([0-9.]+)$" }, "/probes/0/match/regex", "not anchored"},
		{"regex anchored per line only", func(p *model.Probe) { p.Match.Regex = "(?m)^nginx/([0-9.]+)" }, "/probes/0/match/regex", "not anchored"},
		{"regex of 501 characters", func(p *model.Probe) { p.Match.Regex = "^nginx/([0-9.]+)" + strings.Repeat("a", MaxRegexLen-15) }, "/probes/0/match/regex", "at most 500"},
		{"regex program too large", func(p *model.Probe) { p.Match.Regex = "^nginx/([0-9.]+)" + strings.Repeat("[a-z]{1000}", 4) }, "/probes/0/match/regex", "instructions"},
		{"regex empty", func(p *model.Probe) { p.Match.Regex = "" }, "/probes/0/match/regex", "regex is empty"},
		{"regex matches the empty string", func(p *model.Probe) { p.Match.Regex = "^(.*)" }, "/probes/0/match/regex", "matches the empty string"},

		// The match and its result.
		{"header with a colon", func(p *model.Probe) { p.Match.Header = "Server: x" }, "/probes/0/match/header", "header name"},
		{"header empty", func(p *model.Probe) { p.Match.Header = "" }, "/probes/0/match/header", "header name"},
		{"cookie header", func(p *model.Probe) { p.Match.Header = "set-cookie" }, "/probes/0/match/header", "may not be matched"},
		{"cookie header, second form", func(p *model.Probe) { p.Match.Header = "Set-Cookie2" }, "/probes/0/match/header", "may not be matched"},
		{"version group that does not exist", func(p *model.Probe) { p.Match.VersionGroup = 2 }, "/probes/0/match/version_group", "does not exist"},
		{"version group out of range", func(p *model.Probe) { p.Match.VersionGroup = 10 }, "/probes/0/match/version_group", "outside 1 to 9"},
		{"version group negative", func(p *model.Probe) { p.Match.VersionGroup = -1 }, "/probes/0/match/version_group", "outside 1 to 9"},
		{"affected without version group", func(p *model.Probe) { p.Match.VersionGroup = 0 }, "/probes/0/match/version_group", "needs match.version_group"},
		{"unknown scheme", func(p *model.Probe) { p.Affected.Scheme = "semver" }, "/probes/0/affected/scheme", "not one of deb, rpm, apk, generic"},
		{"introduced is not a version", func(p *model.Probe) { p.Affected.Introduced = "1.0 or later" }, "/probes/0/affected/introduced", "not a well-formed version"},
		{"fixed is not a version", func(p *model.Probe) { p.Affected.Fixed = "1.20.1; rm" }, "/probes/0/affected/fixed", "not a well-formed version"},
		{"protocol tcp", func(p *model.Probe) { p.Protocol = "tcp" }, "/probes/0/protocol", "only \"http\""},
		{"protocol https", func(p *model.Probe) { p.Protocol = "https" }, "/probes/0/protocol", "only \"http\""},
		{"result exposed", func(p *model.Probe) { p.Result = model.VerdictExposed }, "/probes/0/result", "can only yield"},
		{"result not_affected", func(p *model.Probe) { p.Result = model.VerdictNotAffected }, "/probes/0/result", "can only yield"},
		{"result empty", func(p *model.Probe) { p.Result = "" }, "/probes/0/result", "can only yield"},
		{"id empty", func(p *model.Probe) { p.ID = "" }, "/probes/0/id", "probe id"},
		{"id with a dot", func(p *model.Probe) { p.ID = "p.1" }, "/probes/0/id", "probe id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := specProbe()
			c.mutate(&p)
			issues := Lint(detWith(p))
			if len(issues) != 1 {
				t.Fatalf("got %d issues, want exactly 1: %v", len(issues), issues)
			}
			got := issues[0]
			if got.Severity != model.SeverityError || got.Code != model.IssueProbeUnsafe {
				t.Errorf("issue = %s [%s], want error [%s]", got.Severity, got.Code, model.IssueProbeUnsafe)
			}
			if got.Path != c.path {
				t.Errorf("path = %q, want %q", got.Path, c.path)
			}
			if !strings.Contains(got.Message, c.want) {
				t.Errorf("message = %q, want it to contain %q", got.Message, c.want)
			}
			if !model.HasErrors(issues) {
				t.Error("model.HasErrors is false")
			}
		})
	}
}

// SPEC section 6: at most 3 requests per detection.
func TestLintRequestCountLimit(t *testing.T) {
	probes := func(n int) []model.Probe {
		var out []model.Probe
		for i := 0; i < n; i++ {
			p := specProbe()
			p.ID = fmt.Sprintf("p%d", i+1)
			out = append(out, p)
		}
		return out
	}
	if issues := Lint(detWith(probes(MaxProbesPerDetection)...)); len(issues) != 0 {
		t.Errorf("three probes must pass: %v", issues)
	}
	issues := Lint(detWith(probes(MaxProbesPerDetection + 1)...))
	if len(issues) != 1 {
		t.Fatalf("four probes: got %d issues, want 1: %v", len(issues), issues)
	}
	if issues[0].Code != model.IssueProbeUnsafe || issues[0].Path != "/probes" || !strings.Contains(issues[0].Message, "at most 3 requests") {
		t.Errorf("issue = %+v", issues[0])
	}
}

// SPEC section 6: no request body. The probe type has no place for a body
// or for request headers, so the rule holds by construction: strict decoding
// and the schema both refuse the fields, and Lint never sees them.
func TestLintRequestBodyCannotBeExpressed(t *testing.T) {
	for _, extra := range []string{`"body": "x=1"`, `"headers": {"X-Forwarded-For": "127.0.0.1"}`, `"data": "x"`} {
		raw := []byte(`{"id": "p1", "protocol": "http", "request": {"method": "GET", "path": "/", ` + extra + `},
			"match": {"header": "Server", "regex": "^nginx/([0-9.]+)", "version_group": 1},
			"affected": {"scheme": "generic", "introduced": "0.6.18", "fixed": "1.20.1"}, "result": "potential"}`)
		var p model.Probe
		if err := model.DecodeStrict(raw, &p); err == nil {
			t.Errorf("strict decoding accepted a probe request with %s", extra)
		}
		if err := schema.Validate(schema.ProbeRef, raw); err == nil {
			t.Errorf("the schema accepted a probe request with %s", extra)
		}
	}
	// The request type holds a method and a path and nothing else.
	raw, err := json.Marshal(model.ProbeRequest{Method: "GET", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"method":"GET","path":"/"}` {
		t.Errorf("model.ProbeRequest gained a field: %s. Add a lint rule and a test for it", raw)
	}
}

func TestLintDuplicateProbeIDs(t *testing.T) {
	a, b := specProbe(), specProbe()
	issues := Lint(detWith(a, b))
	if len(issues) != 1 {
		t.Fatalf("got %d issues, want 1: %v", len(issues), issues)
	}
	if issues[0].Code != model.IssueDuplicateID || issues[0].Path != "/probes/1/id" || issues[0].Severity != model.SeverityError {
		t.Errorf("issue = %+v", issues[0])
	}
}

func TestLintReportsEveryProbe(t *testing.T) {
	a, b := specProbe(), specProbe()
	b.ID = "p2"
	a.Request.Method = "POST"
	b.Request.Path = "/a/../b?" + strings.Repeat("q", MaxQueryLen+1)
	issues := Lint(detWith(a, b))
	var paths []string
	for _, i := range issues {
		paths = append(paths, i.Path)
	}
	want := "/probes/0/request/method /probes/1/request/path /probes/1/request/path"
	if got := strings.Join(paths, " "); got != want {
		t.Errorf("issue paths = %q, want %q", got, want)
	}
}

func TestLintAcceptsSafeVariants(t *testing.T) {
	ok := []func(*model.Probe){
		func(p *model.Probe) { p.Request.Method = "HEAD" },
		func(p *model.Probe) { p.Request.Method = "OPTIONS" },
		func(p *model.Probe) { p.Request.Path = "/" + strings.Repeat("a", MaxPathLen-1) },
		func(p *model.Probe) { p.Request.Path = "/status?" + strings.Repeat("a", MaxQueryLen) },
		func(p *model.Probe) { p.Request.Path = "/a%20b/c%7Ed?x=%41&y=(1,2);z=a:b@c" },
		func(p *model.Probe) { p.Request.Path = "/.well-known/security.txt" },
		func(p *model.Probe) { p.Affected = nil; p.Match.VersionGroup = 0 },
		func(p *model.Probe) { p.Affected = nil },
		func(p *model.Probe) { p.Affected.Introduced = "" },
		func(p *model.Probe) { p.Affected.Fixed = "" },
		func(p *model.Probe) { p.Match.Regex = `\Anginx/([0-9.]+)` },
		func(p *model.Probe) { p.Match.Regex = "(?i)^NGINX/([0-9.]+)" },
		func(p *model.Probe) { p.Match.Regex = "^(?:nginx|openresty)/([0-9.]+)" },
		func(p *model.Probe) { p.Match.Regex = "^(nginx)/([0-9.]+)$"; p.Match.VersionGroup = 2 },
		func(p *model.Probe) { p.Match.Header = "x-powered-by" },
		func(p *model.Probe) {
			p.Match.Header = "WWW-Authenticate"
			p.Match.Regex = `^Basic realm="example ([0-9.]+)"`
		},
		func(p *model.Probe) { p.Affected.Scheme = model.SchemeDeb; p.Affected.Fixed = "1:1.2.3-4+deb12u1~bpo" },
	}
	for i, mutate := range ok {
		p := specProbe()
		mutate(&p)
		if issues := Lint(detWith(p)); len(issues) != 0 {
			t.Errorf("variant %d (%+v) fails the lint: %v", i, p, issues)
		}
	}
}

// The schema and the lint must agree on the shared probe cases. A case the
// schema rejects is either impossible to decode strictly (the type has no
// such field) or fails the lint. A case the schema accepts passes the lint.
func TestLintAgreesWithTheSchemaCases(t *testing.T) {
	for _, c := range spectest.CasesFor(t, "#/$defs/probe") {
		t.Run(c.Name, func(t *testing.T) {
			var p model.Probe
			err := model.DecodeStrict(c.Doc, &p)
			if c.Valid {
				if err != nil {
					t.Fatalf("valid case does not decode: %v", err)
				}
				if issues := Lint(detWith(p)); len(issues) != 0 {
					t.Errorf("the schema accepts this probe and the lint does not: %v", issues)
				}
				return
			}
			if err != nil {
				return // not expressible in the model at all
			}
			if issues := Lint(detWith(p)); !model.HasErrors(issues) {
				t.Errorf("the schema rejects this probe and the lint accepts it: %s", c.Doc)
			}
		})
	}
}

// Every lint rule is stricter than or equal to the schema: whatever the lint
// accepts in the rule table above must also be acceptable to the schema.
func TestLintIsNotLooserThanTheSchema(t *testing.T) {
	variants := []model.Probe{specProbe()}
	p := specProbe()
	p.Request = model.ProbeRequest{Method: "HEAD", Path: "/a%20b?x=1"}
	variants = append(variants, p)
	p = specProbe()
	p.Affected = nil
	p.Match.VersionGroup = 0
	variants = append(variants, p)
	for _, v := range variants {
		if issues := Lint(detWith(v)); len(issues) != 0 {
			t.Fatalf("variant fails the lint: %v", issues)
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(schema.ProbeRef, raw); err != nil {
			t.Errorf("the lint accepts a probe the schema rejects: %v\n%s", err, raw)
		}
	}
}

// Paths built from the pieces that matter, checked against the schema: the
// lint never accepts a path the schema rejects, and when it rejects a path
// the schema accepts, the reason is one of the rules the engine adds.
func TestLintPathAgainstTheSchema(t *testing.T) {
	pieces := []string{
		"/", "/", "a", "b1", ".", "..", "-", "_", "~", "%2e", "%2E", "%2f", "%5C", "%25", "%41", "%20", "%00", "%0a",
		"%zz", "%", "?", "x=1", "&", " ", "#", "\\", "\r\n", "\u00e9", ":", "@", "//", "(", ")", "*", "'", ";",
	}
	engineOnly := []string{"double encoding", "control character", "hexadecimal escape"}

	// A small linear congruential generator keeps the test deterministic.
	state := uint32(20261224)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>8) % n
	}
	checked, rejected := 0, 0
	for i := 0; i < 3000; i++ {
		var b strings.Builder
		if next(10) != 0 {
			b.WriteByte('/')
		}
		for n := next(7); n > 0; n-- {
			b.WriteString(pieces[next(len(pieces))])
		}
		path := b.String()

		p := specProbe()
		p.Request.Path = path
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		schemaOK := schema.Validate(schema.ProbeRef, raw) == nil
		msgs := lintPath(path)
		checked++
		if len(msgs) > 0 {
			rejected++
		}
		switch {
		case len(msgs) == 0 && !schemaOK:
			t.Errorf("lint accepts %q and the schema rejects it", path)
		case len(msgs) > 0 && schemaOK:
			for _, m := range msgs {
				added := false
				for _, rule := range engineOnly {
					added = added || strings.Contains(m, rule)
				}
				if !added {
					t.Errorf("schema accepts %q and the lint rejects it for a SPEC rule: %s", path, m)
				}
			}
		}
	}
	if rejected < checked/4 || rejected > checked*9/10 {
		t.Errorf("%d of %d generated paths were rejected: the generator no longer exercises both sides", rejected, checked)
	}
}
