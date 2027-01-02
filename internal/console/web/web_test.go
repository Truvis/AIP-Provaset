package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

var update = flag.Bool("update", false, "rewrite testdata/routes.txt")

var now = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

// fakeAuth knows one session and one token per name. A name lists roles, and
// can end in a state: "admin+old" has an old proof of identity.
type fakeAuth struct {
	core.UnimplementedAuth
	extended []bool
}

func fakePrincipal(kind core.PrincipalKind, name string) (core.Principal, error) {
	base, state, _ := strings.Cut(name, "+")
	if state == "expired" || base == "" {
		return core.Principal{}, &core.Error{Code: core.CodeUnauthenticated, Message: "Your session has ended. Sign in again."}
	}
	p := core.Principal{Kind: kind, ID: name + "-id", Name: name, UserID: "u", ProofAt: now.Add(-time.Minute)}
	for _, r := range strings.Split(base, ",") {
		if r != "none" {
			p.Roles = append(p.Roles, core.Role(r))
		}
	}
	switch state {
	case "old":
		p.ProofAt = now.Add(-time.Hour)
	case "code":
		p.Pending = core.PendingCode
	case "password":
		p.Pending = core.PendingPassword
	case "totp":
		p.Pending = core.PendingEnrolment
	}
	return p, nil
}

func (f *fakeAuth) Session(_ context.Context, value string, _ core.Client, extend bool) (core.Principal, error) {
	f.extended = append(f.extended, extend)
	return fakePrincipal(core.KindUser, value)
}

func (f *fakeAuth) Token(_ context.Context, value string, _ core.Client) (core.Principal, error) {
	return fakePrincipal(core.KindToken, value)
}

type fakeSetup struct {
	core.UnimplementedSetup
	needed bool
	err    error
}

func (f *fakeSetup) Needed(context.Context) (bool, error) { return f.needed, f.err }

type fakeAudit struct {
	core.UnimplementedAudit
	entries []core.AuditEntry
}

func (f *fakeAudit) Record(_ context.Context, e core.AuditEntry) error {
	f.entries = append(f.entries, e)
	return nil
}

type fixture struct {
	*Server
	auth  *fakeAuth
	setup *fakeSetup
	audit *fakeAudit
	log   *bytes.Buffer
}

// served is what the handlers of the tests answer.
const served = "served"

// newServer builds a server in which every route has a handler that only says
// that the request was admitted.
func newServer(t testing.TB, change func(*Options)) *fixture {
	t.Helper()
	f := &fixture{auth: &fakeAuth{}, setup: &fakeSetup{}, audit: &fakeAudit{}, log: &bytes.Buffer{}}
	services := core.NewUnimplementedServices()
	services.Auth, services.Setup, services.Audit = f.auth, f.setup, f.audit
	opts := Options{
		Services: services, PublicURL: &url.URL{Scheme: "https", Host: "scan.example.com:8443"},
		Log: slog.New(slog.NewTextHandler(f.log, nil)), Now: func() time.Time { return now },
		override: func(routes []Route) []Route {
			for i := range routes {
				if routes[i].Access.String() != "always" { // the pages have tests of their own
					routes[i].Handler = func(w http.ResponseWriter, r *Request) error {
						if _, err := io.Copy(io.Discard, r.Body); err != nil {
							return err
						}
						_, err := io.WriteString(w, served)
						return err
					}
				}
			}
			return routes
		},
	}
	if change != nil {
		change(&opts)
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	f.Server = s
	return f
}

type req struct {
	method, path, session, token, body string
	header                             map[string]string
	remote                             string
}

func (f *fixture) do(r req) *http.Response {
	if r.method == "" {
		r.method = "GET"
	}
	hr := httptest.NewRequest(r.method, r.path, strings.NewReader(r.body))
	hr.Host = "scan.example.com:8443"
	if r.remote != "" {
		hr.RemoteAddr = r.remote
	}
	if r.session != "" {
		hr.AddCookie(&http.Cookie{Name: SessionCookie, Value: r.session})
	}
	if r.token != "" {
		hr.Header.Set("Authorization", "Bearer "+r.token)
	}
	for k, v := range r.header {
		if k == "Host" {
			hr.Host = v
			continue
		}
		hr.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.Handler().ServeHTTP(w, hr)
	return w.Result()
}

func body(t testing.TB, resp *http.Response) string {
	t.Helper()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// fillPath replaces the wildcards of a pattern.
func fillPath(pattern string) string {
	p := strings.ReplaceAll(pattern, "{id}", strings.Repeat("a", 26))
	p = strings.ReplaceAll(p, "{path...}", "console.css")
	p = strings.ReplaceAll(p, "{key}", core.Fix{Kind: core.FixUpdate, Package: "openssl"}.Key())
	p = strings.ReplaceAll(p, "{format}", "pdf")
	return strings.ReplaceAll(p, "{$}", "")
}

// TestRouteTable compares the table with a reviewed copy, one file for each
// area. A change of who may do what shows up as a change of testdata/routes.
//
//	go test ./internal/console/web -run TestRouteTable -update
func TestRouteTable(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "routes", "*.txt"))
	for _, a := range newServer(t, nil).areas() {
		var b strings.Builder
		for _, r := range a.routes {
			extra := ""
			if r.Proof {
				extra += " proof"
			}
			if r.Live {
				extra += " live"
			}
			if r.MaxBody != 0 {
				extra += fmt.Sprintf(" body=%d", r.MaxBody)
			}
			fmt.Fprintf(&b, "%-6s %-45s %s%s\n", r.Method, r.Pattern, r.Access, extra)
		}
		file := filepath.Join("testdata", "routes", a.name+".txt")
		files = slices.DeleteFunc(files, func(name string) bool { return name == file })
		if *update {
			if err := os.WriteFile(file, []byte(b.String()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Error(err)
		}
		if b.String() != string(want) {
			t.Errorf("the routes of the area %s have changed. Check who may do what, then run with -update.\ngot:\n%s", a.name, b.String())
		}
	}
	if len(files) > 0 {
		t.Errorf("no area has these files: %v", files)
	}
}

// TestAuthorizationMatrix walks the whole table with every role, with no
// session, with an expired one and with tokens. The expectation comes from
// the role table of CONSOLE.md section 5, written down again here.
func TestAuthorizationMatrix(t *testing.T) {
	has := map[string][]string{ // what each role includes
		"none":        {},
		"viewer":      {"viewer"},
		"contributor": {"viewer", "contributor"},
		"operator":    {"viewer", "contributor", "operator"},
		"reviewer":    {"viewer", "reviewer"},
		"auditor":     {"viewer", "auditor"},
		"admin":       {"viewer", "contributor", "operator", "admin"},
	}
	f := newServer(t, nil)
	granted := func(r Route, role string) bool {
		return slices.ContainsFunc(strings.Split(r.Access.String(), " or "), func(want string) bool { return slices.Contains(has[role], want) })
	}
	checked := 0
	for _, r := range f.routes {
		path := fillPath(r.Pattern)
		access := r.Access.String()
		open := access == "always" || access == "public"
		ok := func(what string, q req, want bool, refused ...int) {
			t.Helper()
			q.method, q.path = r.Method, path
			resp := f.do(q)
			text := body(t, resp)
			passed := resp.StatusCode == 200 && (access == "always" || strings.HasPrefix(text, served))
			if passed != want {
				t.Errorf("%s with %s: status %d, want admitted = %v", r.name(), what, resp.StatusCode, want)
			}
			if !want && !slices.Contains(refused, resp.StatusCode) {
				t.Errorf("%s with %s: status %d, want one of %v", r.name(), what, resp.StatusCode, refused)
			}
			checked++
		}
		// Pages send the browser to the login, the API answers 401.
		signIn := 303
		if r.API() {
			signIn = 401
		}
		ok("no session", req{}, open, signIn, 404)
		ok("an expired session", req{session: "admin+expired"}, open, signIn, 404)
		ok("a made-up token", req{token: "admin+expired"}, open, signIn, 404)
		if open || access == "setup only" {
			continue // the rest is about people
		}
		for role := range has {
			signedIn := access == "signed in" || access == "any session"
			ok("a session of "+role, req{session: role}, signedIn || granted(r, role), 403, 409)
			ok("a session of "+role+" with an old proof", req{session: role + "+old"}, (signedIn || granted(r, role)) && !r.Proof, 303, 403, 409)
			// The API takes tokens, the pages do not, and a token proves no
			// identity.
			ok("a token of "+role, req{token: role}, r.API() && granted(r, role) && !r.Proof, 303, 401, 403)
			// With a token the cookie does not count.
			ok("a token of nobody and a session of "+role, req{token: "none", session: role}, false, 303, 401, 403)
		}
		for _, state := range []string{"code", "password", "totp"} {
			want := access == "any session" || access == "signed in" && state != "code" || access == "code pending" && state == "code"
			ok("a session of admin and reviewer that waits for "+state, req{session: "admin,reviewer+" + state}, want, 303, 401, 403, 409)
		}
	}
	if checked < 1000 {
		t.Errorf("only %d requests were made", checked)
	}
}

// TestRolesOfSection5 holds the table against the sentences of CONSOLE.md
// section 5, so that a new route cannot be added with the wrong role and then
// be waved through with -update.
func TestRolesOfSection5(t *testing.T) {
	begins := func(pattern string, prefixes ...string) bool {
		return slices.ContainsFunc(prefixes, func(p string) bool { return pattern == p || strings.HasPrefix(pattern, p+"/") })
	}
	s := newServer(t, nil).Server
	moved := slices.Concat(s.dashboardMoved(), s.vulnerabilitiesMoved(), s.machinesMoved(), s.scansMoved(), s.settingsMoved(), s.reportsMoved())
	for _, r := range s.Routes() {
		access := r.Access.String()
		page := strings.TrimPrefix(r.Pattern, "/api/v1")
		changes := r.Method != get
		if access == "always" || access == "public" || access == "setup only" || access == "code pending" {
			continue
		}
		if r.Method == get && slices.ContainsFunc(moved, func(m Moved) bool { return m.From == r.Pattern }) {
			continue // it shows nothing, and leads to a page with a role of its own
		}
		// A viewer reads. What is a viewer's own: filters, views and pins, the page
		// "For me", what they watch, the look of the pages, and a question.
		if changes && access == "viewer" && !begins(page, "/views", "/for-me", "/watches", "/account/appearance", "/cve/{id}/watch", "/vulnerabilities/{key}/ask") && page != "/requests" && (page != "/appearance" || r.Method != patch) {
			t.Errorf("%s changes something and needs only viewer", r.name())
		}
		// Only admin: credentials, users, tokens, changed host keys, mail and
		// webhook destinations, the audit log, settings.
		adminOnly := changes && begins(page, "/credentials") || page == "/settings/logins/new" || page == "/settings/logins/{id}/delete" || page == "/settings/logins/host-keys/{id}/change" || begins(page, "/settings/users", "/settings/tokens", "/settings/api", "/settings/notifications", "/settings/due-dates") || page == "/settings/reports" ||
			changes && begins(page, "/targets", "/teams", "/appearance/organisation") || page == "/host-keys/{id}/approve-changed" ||
			begins(page, "/settings/teams", "/settings/walls", "/settings/appearance", "/settings/about", "/appearance/colour", "/settings/log", "/console-log") || strings.HasSuffix(page, "/facts/file") || changes && page == "/logs/settings" || changes && page == "/intel-links/settings" ||
			changes && (page == "/attacks/settings" || page == "/settings/content/threat-reports" || page == "/settings/logs") || begins(page, "/settings/content/tests") ||
			r.Method == remove && page == "/comments/{id}"
		if adminOnly != (access == "admin") {
			t.Errorf("%s needs %s", r.name(), access)
		}
		// The audit log is what an auditor has beyond a viewer, and nothing else.
		if begins(page, "/settings/audit") != (access == "admin or auditor") {
			t.Errorf("%s needs %s", r.name(), access)
		}
		if begins(page, "/review", "/settings/content/review") != (access == "reviewer") {
			t.Errorf("%s needs %s", r.name(), access)
		}
		// A contributor has tasks, comments and answers, and no route that starts a
		// scan but the check of an own task. The services look at the teams.
		if own := changes && (begins(page, "/tasks/{id}") && page != "/tasks/{id}/machines" || begins(page, "/comments") && access != "admin" || page == "/requests/{id}" ||
			begins(page, "/vulnerabilities/{key}") && page != "/vulnerabilities/{key}/ask" && page != "/vulnerabilities/{key}/requests/{id}"); own != (access == "contributor") {
			t.Errorf("%s needs %s", r.name(), access)
		}
		// Discovery, schedules and the list of keys are for operators, also
		// for reading.
		if (begins(page, "/discovery", "/discoveries", "/schedules", "/credentials", "/report-templates", "/report-plans", "/reports/templates", "/reports/brands", "/reports/plans", "/settings/discovery", "/scans/plans", "/settings/reports") || page == "/settings/logins" || page == "/settings/logins/{id}") && access == "viewer" {
			t.Errorf("%s is open to viewers", r.name())
		}
		// Fresh proof of identity. Taking a right away needs none: it must be
		// quick.
		proof := changes && page != "/settings/users/{id}/sessions" && (begins(page, "/credentials", "/settings/users") || page == "/settings/api/tokens/new" || page == "/settings/api/screens/new" || page == "/settings/logins/new" || page == "/settings/logins/{id}/delete" ||
			page == "/settings/logins/host-keys/{id}/change" || page == "/host-keys/{id}/approve-changed" || page == "/settings/content/tests/new" ||
			page == "/account/totp/disable" || page == "/account/totp/recovery-codes")
		if proof != r.Proof {
			t.Errorf("%s: a fresh proof of identity is asked for: %v", r.name(), r.Proof)
		}
	}
}

// TestPathValues: what a path names is checked before a service sees it.
func TestPathValues(t *testing.T) {
	fix := core.Fix{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssl"}
	request := func(name, value string) *Request {
		hr := httptest.NewRequest("GET", "/", nil)
		hr.SetPathValue(name, value)
		return &Request{Request: hr}
	}
	if got, err := request("key", fix.Key()).PathFix(); err != nil || got != fix {
		t.Errorf("fix: %+v %v", got, err)
	}
	if got, err := request("format", "xlsx").PathFormat(); err != nil || got != core.FormatXLSX {
		t.Errorf("format: %q %v", got, err)
	}
	for _, bad := range []string{"", "..", "exe", "PDF", strings.Repeat("a", 5000)} {
		if _, err := request("key", bad).PathFix(); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("fix %.20q: %v", bad, err)
		}
		if _, err := request("format", bad).PathFormat(); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("format %.20q: %v", bad, err)
		}
	}
}

func TestSetupGate(t *testing.T) {
	f := newServer(t, nil)
	f.setup.needed = true
	for _, r := range f.routes {
		resp := f.do(req{method: r.Method, path: fillPath(r.Pattern), session: "admin,reviewer"})
		text := body(t, resp)
		switch access := r.Access.String(); {
		case access == "always":
			if resp.StatusCode != 200 {
				t.Errorf("%s before the setup: %d", r.name(), resp.StatusCode)
			}
		case access == "setup only":
			if text != served {
				t.Errorf("%s before the setup: %d", r.name(), resp.StatusCode)
			}
		case r.API():
			if resp.StatusCode != 503 || !strings.Contains(text, "setup_required") {
				t.Errorf("%s before the setup: %d %s", r.name(), resp.StatusCode, text)
			}
		default:
			if resp.StatusCode != 303 || resp.Header.Get("Location") != "/setup" {
				t.Errorf("%s before the setup: %d %s", r.name(), resp.StatusCode, resp.Header.Get("Location"))
			}
		}
	}
	f.setup.needed = false
	for _, method := range []string{"GET", "POST"} {
		if resp := f.do(req{method: method, path: "/setup", session: "admin"}); resp.StatusCode != 404 {
			t.Errorf("%s /setup after the setup: %d", method, resp.StatusCode)
		}
	}
	f.setup.err = errors.New("disk")
	if resp := f.do(req{path: "/login"}); resp.StatusCode != 500 {
		t.Errorf("without an answer about the setup nothing may be served: %d", resp.StatusCode)
	}
}

// TestBadTables: each mistake in the table stops the start.
func TestBadTables(t *testing.T) {
	good := Route{Method: "GET", Pattern: "/x", Access: viewer}
	with := func(f func(*Route)) []Route { r := good; f(&r); return []Route{r} }
	for name, tc := range map[string]struct {
		routes []Route
		want   string
	}{
		"no access declared":     {with(func(r *Route) { r.Access = Access{} }), "does not declare who may call it"},
		"no role named":          {with(func(r *Route) { r.Access = Need() }), "names no role"},
		"unknown role":           {with(func(r *Route) { r.Access = Need("root") }), `no role "root"`},
		"open without the list":  {with(func(r *Route) { r.Access = Public }), "not on the list of open routes"},
		"always without list":    {with(func(r *Route) { r.Access = Always }), "not on the list of open routes"},
		"proof without session":  {[]Route{{Method: "GET", Pattern: "/login", Access: Public, Proof: true}}, "proof of identity needs a session"},
		"API for all signed in":  {with(func(r *Route) { r.Pattern, r.Access = "/api/v1/x", SignedIn }), "must name a role"},
		"unknown method":         {with(func(r *Route) { r.Method = "PUT" }), "method must be"},
		"no method":              {with(func(r *Route) { r.Method = "" }), "method must be"},
		"no path":                {with(func(r *Route) { r.Pattern = "x" }), "must be a path"},
		"host in the pattern":    {with(func(r *Route) { r.Pattern = "GET /x" }), "must be a path"},
		"everything below":       {with(func(r *Route) { r.Pattern = "/x/" }), "matches everything below"},
		"live change":            {with(func(r *Route) { r.Method, r.Live = "POST", true }), "only GET can be live"},
		"twice":                  {[]Route{good, good}, "in the table twice"},
		"two patterns in a tie":  {[]Route{{Method: "GET", Pattern: "/a/{x}/b", Access: viewer}, {Method: "GET", Pattern: "/a/c/{y}", Access: viewer}}, "conflicts with"},
		"pattern that is broken": {with(func(r *Route) { r.Pattern = "/{" }), "route GET /{"},
	} {
		_, err := New(Options{Services: core.NewUnimplementedServices(), PublicURL: &url.URL{Scheme: "https", Host: "x"}, override: func([]Route) []Route { return tc.routes }})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if _, err := New(Options{}); err == nil {
		t.Error("a server without a public URL starts")
	}
}

func TestEveryRouteIsBuilt(t *testing.T) {
	for _, r := range newServer(t, func(o *Options) { o.override = nil }).Routes() {
		if r.Handler == nil {
			t.Errorf("%s has no handler", r.name())
		}
	}
}

func TestNotBuiltAnswersClearly(t *testing.T) {
	f := newServer(t, func(o *Options) {
		o.override = func(list []Route) []Route {
			for i := range list {
				if list[i].name() == "GET /api/v1/machines" {
					list[i].Handler = nil
				}
			}
			return list
		}
	})
	if got := f.NotBuilt(); len(got) != 1 {
		t.Fatalf("not built: %v", got)
	}
	if resp := f.do(req{path: "/api/v1/machines", session: "none"}); resp.StatusCode != 403 {
		t.Errorf("a route without a handler must check first: %d", resp.StatusCode)
	}
	if resp := f.do(req{path: "/api/v1/machines", session: "viewer"}); resp.StatusCode != 501 {
		t.Errorf("a route without a handler answers with %d", resp.StatusCode)
	}
}

func TestSecurityHeaders(t *testing.T) {
	f := newServer(t, nil)
	want := map[string]string{
		"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
			"font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		"X-Content-Type-Options":     "nosniff",
		"Referrer-Policy":            "same-origin",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Cache-Control":              "no-store",
		"Strict-Transport-Security":  "",
	}
	for _, q := range []req{{path: "/findings", session: "viewer"}, {path: "/findings"}, {path: "/nothing"}, {path: "/healthz"}, {path: "/api/v1/findings"},
		{path: "/", header: map[string]string{"Host": "evil.example"}}, {method: "POST", path: "/logout", session: "viewer", header: map[string]string{"Sec-Fetch-Site": "cross-site"}}} {
		resp := f.do(q)
		for name, value := range want {
			if got := resp.Header.Get(name); got != value {
				t.Errorf("%s %s (%d): %s is %q, want %q", q.method, q.path, resp.StatusCode, name, got, value)
			}
		}
		if len(resp.Header.Get("X-Request-Id")) != 26 {
			t.Errorf("%s has no request id", q.path)
		}
	}
	if got := newServer(t, func(o *Options) { o.HSTS = true }).do(req{path: "/login"}).Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Errorf("HSTS is %q", got)
	}
}

func TestCrossSiteRequests(t *testing.T) {
	f := newServer(t, nil)
	for _, tc := range []struct {
		name   string
		header map[string]string
		want   int
	}{
		{"own form", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://scan.example.com:8443"}, 200},
		{"no browser", nil, 200},
		{"another site", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, 403},
		{"another name of the same domain", map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://other.example.com"}, 403},
		{"old browser, another site", map[string]string{"Origin": "https://evil.example"}, 403},
		{"old browser, a page without an origin", map[string]string{"Origin": "null"}, 403},
		{"old browser, own form", map[string]string{"Origin": "https://scan.example.com:8443"}, 200},
	} {
		for _, r := range []req{{method: "POST", path: "/scans"}, {method: "DELETE", path: "/api/v1/machines/" + strings.Repeat("a", 26)}} {
			r.session, r.header = "admin", tc.header
			if resp := f.do(r); resp.StatusCode != tc.want {
				t.Errorf("%s: %s %s gives %d, want %d", tc.name, r.method, r.path, resp.StatusCode, tc.want)
			}
		}
	}
}

func TestHostHeader(t *testing.T) {
	f := newServer(t, func(o *Options) { o.Aliases = []string{"scan", "10.0.0.5:9000", "[2001:db8::1]"} })
	for host, want := range map[string]int{
		"scan.example.com:8443": 200, "SCAN.example.com:8443": 200, "scan.example.com.:8443": 200, "scan:8443": 200, "10.0.0.5:9000": 200, "[2001:db8::1]:8443": 200,
		"scan.example.com": 421, "scan.example.com:443": 421, "scan": 421, "10.0.0.5:8443": 421, "evil.example:8443": 421, "scan.example.com:8443.evil.example": 421, "": 421, "localhost:8443": 421,
	} {
		if resp := f.do(req{path: "/login", header: map[string]string{"Host": host}}); resp.StatusCode != want {
			t.Errorf("host %q gives %d, want %d", host, resp.StatusCode, want)
		}
	}
	if resp := f.do(req{path: "/healthz", header: map[string]string{"Host": "localhost:8443"}}); resp.StatusCode != 200 {
		t.Errorf("the health check depends on the name: %d", resp.StatusCode)
	}
	if resp := f.do(req{method: "POST", path: "/healthz", header: map[string]string{"Host": "localhost:8443"}}); resp.StatusCode != 421 {
		t.Errorf("only the health check itself is excepted: %d", resp.StatusCode)
	}
	std := newServer(t, func(o *Options) { o.PublicURL = &url.URL{Scheme: "https", Host: "scan.example.com"} })
	for host, want := range map[string]int{"scan.example.com": 200, "scan.example.com:443": 200, "scan.example.com:80": 421} {
		if resp := std.do(req{path: "/login", header: map[string]string{"Host": host}}); resp.StatusCode != want {
			t.Errorf("default port, host %q gives %d, want %d", host, resp.StatusCode, want)
		}
	}
}

func TestProxy(t *testing.T) {
	var seen core.Client
	f := newServer(t, func(o *Options) {
		o.BehindProxy = true
		o.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
		inner := o.override
		o.override = func(routes []Route) []Route {
			routes = inner(routes)
			for i := range routes {
				if routes[i].Pattern == "/login" {
					routes[i].Handler = func(w http.ResponseWriter, r *Request) error { seen = r.Client; return nil }
				}
			}
			return routes
		}
	})
	for _, tc := range []struct {
		name, remote, forwarded string
		status                  int
		want                    string
	}{
		{"through the proxy", "10.0.0.2:1", "192.0.2.7", 200, "192.0.2.7"},
		{"two proxies", "10.0.0.2:1", "192.0.2.7, 10.0.0.9", 200, "192.0.2.7"},
		{"a client that lies", "10.0.0.2:1", "127.0.0.1, 192.0.2.7", 200, "192.0.2.7"},
		{"a client that sends rubbish", "10.0.0.2:1", "rubbish, 192.0.2.7", 200, "192.0.2.7"},
		{"rubbish from the proxy", "10.0.0.2:1", "192.0.2.7, rubbish", 200, "10.0.0.2"},
		{"with a port", "10.0.0.2:1", "[2001:db8::7]:443", 200, "2001:db8::7"},
		{"mapped address", "[::ffff:10.0.0.2]:1", "::ffff:192.0.2.7", 200, "192.0.2.7"},
		{"no header", "10.0.0.2:1", "", 200, "10.0.0.2"},
		{"past the proxy", "192.0.2.7:1", "", 403, ""},
		{"past the proxy with a header", "192.0.2.7:1", "10.0.0.2", 403, ""},
	} {
		seen = core.Client{}
		header := map[string]string{}
		if tc.forwarded != "" {
			header["X-Forwarded-For"] = tc.forwarded
		}
		resp := f.do(req{path: "/login", remote: tc.remote, header: header})
		if resp.StatusCode != tc.status || seen.Address != tc.want {
			t.Errorf("%s: status %d and address %q, want %d and %q", tc.name, resp.StatusCode, seen.Address, tc.status, tc.want)
		}
	}
	proxied := map[string]string{"Host": "console:8080", "X-Forwarded-Host": "scan.example.com:8443"}
	if resp := f.do(req{path: "/login", remote: "10.0.0.2:1", header: proxied}); resp.StatusCode != 200 {
		t.Errorf("forwarded host: %d", resp.StatusCode)
	}
	if resp := f.do(req{path: "/healthz", remote: "192.0.2.7:1"}); resp.StatusCode != 200 {
		t.Errorf("health check past the proxy: %d", resp.StatusCode)
	}
	// Without a proxy in the configuration, nobody can choose an address or a
	// host by header.
	plain := newServer(t, nil)
	if resp := plain.do(req{path: "/login", header: proxied}); resp.StatusCode != 421 {
		t.Errorf("a forwarded host counts without a proxy: %d", resp.StatusCode)
	}
	plain.do(req{path: "/login", remote: "192.0.2.9:1", header: map[string]string{"X-Forwarded-For": "192.0.2.7"}})
	if log := plain.log.String(); !strings.Contains(log, "client=192.0.2.9") || strings.Contains(log, "192.0.2.7") {
		t.Errorf("a forwarded address counts without a proxy: %s", log)
	}
}

func TestBodyLimit(t *testing.T) {
	f := newServer(t, nil)
	big := strings.Repeat("x", DefaultMaxBody+1)
	if resp := f.do(req{method: "POST", path: "/machines", session: "operator", body: big[1:]}); resp.StatusCode != 200 {
		t.Errorf("a body at the limit: %d", resp.StatusCode)
	}
	if resp := f.do(req{method: "POST", path: "/machines", session: "operator", body: big}); resp.StatusCode != 413 {
		t.Errorf("a body over the limit: %d", resp.StatusCode)
	}
	resp := f.do(req{method: "POST", path: "/api/v1/machines", session: "operator", body: big})
	if text := body(t, resp); resp.StatusCode != 413 || !strings.Contains(text, `"too_large"`) || !strings.Contains(text, "1024 KB") {
		t.Errorf("API: %d %s", resp.StatusCode, text)
	}
	if resp := f.do(req{method: "POST", path: "/machines/import", session: "operator", body: big}); resp.StatusCode != 200 {
		t.Errorf("an import has a larger limit: %d", resp.StatusCode)
	}
}

func TestLiveRequestsDoNotExtend(t *testing.T) {
	f := newServer(t, nil)
	f.do(req{path: "/scans", session: "viewer"})
	f.do(req{path: "/api/v1/scans/" + strings.Repeat("a", 26) + "/progress", session: "viewer"})
	if !slices.Equal(f.auth.extended, []bool{true, false}) {
		t.Errorf("activity: %v", f.auth.extended)
	}
}

func TestDeniedRequestsAreRecorded(t *testing.T) {
	f := newServer(t, nil)
	id := strings.Repeat("b", 26)
	f.do(req{method: "POST", path: "/settings/logins/" + id + "/delete", session: "operator", remote: "192.0.2.7:99"})
	f.do(req{method: "POST", path: "/settings/logins/" + id + "/delete"})                       // nobody
	f.do(req{method: "POST", path: "/settings/logins/" + id + "/delete", session: "admin+old"}) // proof
	f.do(req{method: "POST", path: "/settings/logins/" + id + "/delete", session: "admin"})     // allowed
	f.do(req{method: "DELETE", path: "/api/v1/machines/" + id, token: "viewer", remote: "192.0.2.8:99"})
	want := []core.AuditEntry{
		{At: now, By: core.Actor{Kind: core.KindUser, ID: "operator-id", Name: "operator"}, Address: "192.0.2.7", Action: core.ActionDenied,
			Object: core.Object{Kind: "route", ID: "POST /settings/logins/{id}/delete"}, Outcome: core.OutcomeDenied},
		{At: now, By: core.Actor{Kind: core.KindToken, ID: "viewer-id", Name: "viewer"}, Address: "192.0.2.8", Action: core.ActionDenied,
			Object: core.Object{Kind: "route", ID: "DELETE /api/v1/machines/{id}"}, Outcome: core.OutcomeDenied},
	}
	if fmt.Sprint(f.audit.entries) != fmt.Sprint(want) {
		t.Errorf("recorded %+v\nwant     %+v", f.audit.entries, want)
	}
}

func TestRedirectsAndErrors(t *testing.T) {
	f := newServer(t, nil)
	id := strings.Repeat("a", 26)
	for _, tc := range []struct {
		q        req
		status   int
		location string
	}{
		{req{path: "/findings?state=open&q=a%20b"}, 303, "/login?next=%2Ffindings%3Fstate%3Dopen%26q%3Da%2520b"},
		{req{path: "/"}, 303, "/login"},
		{req{method: "POST", path: "/scans", header: map[string]string{"Referer": "https://scan.example.com:8443/machines?tag=x"}}, 303, "/login?next=%2Fmachines%3Ftag%3Dx"},
		{req{method: "POST", path: "/scans"}, 303, "/login"},
		// A form waits on the page that asks for the password. One with a secret
		// is not kept there.
		{req{method: "POST", path: "/settings/logins/" + id + "/delete", session: "admin+old", header: map[string]string{"Referer": "https://scan.example.com:8443/credentials"}}, 403, ""},
		{req{method: "POST", path: "/settings/logins/new", session: "admin+old", body: "private_key=x", header: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Referer": "https://scan.example.com:8443/settings/logins/new"}}, 303, "/reauth?next=%2Fsettings%2Flogins%2Fnew"},
		{req{path: "/findings", session: "admin+expired"}, 303, "/login?ended=1&next=%2Ffindings"},
		{req{path: "/findings", session: "viewer+code"}, 303, "/login/code"},
		{req{path: "/findings", session: "viewer+password"}, 303, "/account"},
		{req{path: "/findings", session: "none"}, 403, ""},
		{req{path: "/nothing", session: "admin"}, 404, ""},
		{req{method: "POST", path: "/findings", session: "admin"}, 405, ""},
	} {
		resp := f.do(tc.q)
		if resp.StatusCode != tc.status || resp.Header.Get("Location") != tc.location {
			t.Errorf("%s %s: %d %s, want %d %s", tc.q.method, tc.q.path, resp.StatusCode, resp.Header.Get("Location"), tc.status, tc.location)
		}
	}
	if resp := f.do(req{method: "PATCH", path: "/api/v1/detections", session: "admin"}); resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Errorf("wrong method: %d, Allow %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	resp := f.do(req{path: "/api/v1/findings"})
	if text := body(t, resp); resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != "Bearer" || resp.Header.Get("Content-Type") != "application/json" ||
		text != `{"error":{"code":"unauthenticated","message":"Sign in first.","field":"","fields":[]}}`+"\n" {
		t.Errorf("API without a session: %d %s", resp.StatusCode, text)
	}
	if text := body(t, f.do(req{path: "/api/v1/nothing"})); !strings.HasPrefix(text, `{"error":{"code":"not_found"`) {
		t.Errorf("unknown address of the API: %s", text)
	}
	for _, code := range core.Codes() {
		if s := status(code); s < 400 || s == 500 && code != core.CodeInternal {
			t.Errorf("code %s has status %d", code, s)
		}
	}
}

// failing builds a server whose start page runs h.
func failing(t *testing.T, h Handler) *fixture {
	return newServer(t, func(o *Options) {
		o.override = func(routes []Route) []Route {
			for i := range routes {
				if routes[i].Pattern == "/{$}" || routes[i].Pattern == "/api/v1/content" {
					routes[i].Handler = h
				}
			}
			return routes
		}
	})
}

func TestHandlerErrors(t *testing.T) {
	secret := errors.New("open /data/secret: <b>no</b>")
	for name, tc := range map[string]struct {
		h      Handler
		status int
		shown  string
		logged string
	}{
		"plain error": {func(http.ResponseWriter, *Request) error { return secret }, 500, "Something went wrong</h1><p>Nothing was changed.", "/data/secret"},
		"panic":       {func(http.ResponseWriter, *Request) error { panic(secret) }, 500, "Something went wrong", "panic in a request"},
		"known error": {func(http.ResponseWriter, *Request) error { return core.Conflictf("The name <x> is taken.") }, 409, "The name &lt;x&gt; is taken.", ""},
		"slow down": {func(http.ResponseWriter, *Request) error {
			return &core.Error{Code: core.CodeTooMany, Message: "Wait.", RetryAfter: 1500 * time.Millisecond}
		}, 429, "Wait.", ""},
		"unknown page": {func(w http.ResponseWriter, r *Request) error { return core.Internal(errors.New("no page")) }, 500, "Something went wrong", "no page"},
	} {
		f := failing(t, tc.h)
		resp := f.do(req{path: "/", session: "viewer"})
		text := body(t, resp)
		if resp.StatusCode != tc.status || !strings.Contains(text, tc.shown) || strings.Contains(text, "secret") {
			t.Errorf("%s: %d %s", name, resp.StatusCode, text)
		}
		if tc.status == 500 && !strings.Contains(text, "For support: <code>"+resp.Header.Get("X-Request-Id")) {
			t.Errorf("%s: the page does not name the request", name)
		}
		if !strings.Contains(f.log.String(), tc.logged) || !strings.Contains(f.log.String(), resp.Header.Get("X-Request-Id")) {
			t.Errorf("%s: the log lacks %q: %s", name, tc.logged, f.log.String())
		}
		if tc.status == 429 && resp.Header.Get("Retry-After") != "2" {
			t.Errorf("Retry-After is %q", resp.Header.Get("Retry-After"))
		}
		api := body(t, f.do(req{path: "/api/v1/content", session: "viewer"}))
		var parsed ErrorBody
		if err := json.Unmarshal([]byte(api), &parsed); err != nil || parsed.Error.Message == "" || strings.Contains(api, "secret") {
			t.Errorf("%s: the API says %s (%v)", name, api, err)
		}
	}
}

// TestHalfAnAnswer: an error after the first byte must not look like a
// complete answer.
func TestHalfAnAnswer(t *testing.T) {
	f := failing(t, func(w http.ResponseWriter, r *Request) error {
		io.WriteString(w, "first part")
		w.(*response).ResponseWriter.(http.Flusher).Flush()
		return errors.New("disk failed")
	})
	srv := httptest.NewUnstartedServer(f.Handler())
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	srv.Start()
	defer srv.Close()
	hr, _ := http.NewRequest("GET", srv.URL, nil)
	hr.Host = "scan.example.com:8443"
	hr.AddCookie(&http.Cookie{Name: SessionCookie, Value: "viewer"})
	resp, err := srv.Client().Do(hr)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if data, err := io.ReadAll(resp.Body); err == nil {
		t.Errorf("a cut answer looks complete: %q", data)
	}
}

func TestLogHasNoSecrets(t *testing.T) {
	f := newServer(t, nil)
	f.do(req{path: "/findings?q=typed-text", session: "viewer", header: map[string]string{"User-Agent": "agent\x1b[31m"}})
	f.do(req{path: "/api/v1/findings", token: "viewer"})
	f.do(req{path: "/login%0Afake%1B", session: "sess-value"})
	log := f.log.String()
	for _, bad := range []string{"typed-text", "Bearer", "sess-value", "\nfake", "\x1b"} {
		if strings.Contains(log, bad) {
			t.Errorf("the log has %q:\n%s", bad, log)
		}
	}
	if !strings.Contains(log, "path=/findings status=200") || !strings.Contains(log, "user=viewer") {
		t.Errorf("the log lacks the request:\n%s", log)
	}
}

func TestBrowserCookie(t *testing.T) {
	w := httptest.NewRecorder()
	SetSession(w, core.SignIn{Value: "v", ExpiresAt: time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC), Browser: "a.b"})
	if got := w.Header().Values("Set-Cookie"); len(got) != 2 || got[1] != "__Host-browser=a.b; Path=/; Max-Age=15552000; HttpOnly; Secure; SameSite=Strict" {
		t.Errorf("%q", got)
	}
	for value, want := range map[string]string{"a.b": "a.b", "": "", strings.Repeat("a", maxBrowserCookie+1): ""} {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: BrowserCookie, Value: value})
		if got := browserOf(r); got != want {
			t.Errorf("a cookie of %d letters: %d", len(value), len(got))
		}
	}
}

func TestSessionCookie(t *testing.T) {
	w := httptest.NewRecorder()
	SetSession(w, core.SignIn{Value: "v", ExpiresAt: now.Add(time.Hour)})
	if got := w.Header().Get("Set-Cookie"); got != "__Host-session=v; Path=/; Expires=Fri, 25 Dec 2026 11:00:00 GMT; HttpOnly; Secure; SameSite=Strict" {
		t.Errorf("cookie: %s", got)
	}
	w = httptest.NewRecorder()
	ClearSession(w)
	if got := w.Header().Get("Set-Cookie"); !strings.Contains(got, "Max-Age=0") || !strings.Contains(got, "Secure") {
		t.Errorf("cleared cookie: %s", got)
	}
}

func TestSafeNext(t *testing.T) {
	for _, good := range []string{"/", "/findings", "/findings?state=open&q=x", "/machines/abc"} {
		if got := SafeNext(good); got != good {
			t.Errorf("%q becomes %q", good, got)
		}
	}
	for _, bad := range []string{"", "findings", "//evil.example", "https://evil.example", `/\evil.example`, "/\t/evil.example", "javascript:alert(1)", "/login", "/logout", "/reauth?next=/", "/setup",
		"/api/v1/findings", "/x\r\nSet-Cookie: a=b", "/" + strings.Repeat("a", 2000), "/%zz"} {
		if got := SafeNext(bad); got != "/" {
			t.Errorf("%q becomes %q", bad, got)
		}
	}
}

func TestReadJSON(t *testing.T) {
	type input struct {
		Name string `json:"name"`
	}
	for text, ok := range map[string]bool{`{"name":"x"}`: true, `{"name":"x"} `: true, `{"nam":"x"}`: false, `{"name":"x"}{}`: false, `{"name":1}`: false, ``: false, `[`: false} {
		var in input
		err := ReadJSON(&Request{Request: httptest.NewRequest("POST", "/", strings.NewReader(text))}, &in)
		if ok != (err == nil) || !ok && !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestStatic(t *testing.T) {
	f := newServer(t, nil)
	link, err := f.asset("console.css")
	if err != nil {
		t.Fatal(err)
	}
	resp := f.do(req{path: link})
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/css; charset=utf-8" || resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Errorf("%s: %d %v", link, resp.StatusCode, resp.Header)
	}
	if resp := f.do(req{path: "/static/console.css", header: map[string]string{"If-None-Match": resp.Header.Get("ETag")}}); resp.StatusCode != 304 || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("without the digest: %d %v", resp.StatusCode, resp.Header)
	}
	for _, path := range []string{"/static/", "/static/none.css", "/static/../web.go", "/static/%2e%2e/web.go"} {
		if resp := f.do(req{path: path}); resp.StatusCode == 200 {
			t.Errorf("%s is served", path)
		}
	}
	if _, err := f.asset("none.css"); err == nil {
		t.Error("a missing file has an address")
	}
	if _, err := loadStatic(fstest.MapFS{"static/a.html": &fstest.MapFile{}}); err == nil {
		t.Error("a file of an unknown kind is served")
	}
}

func TestHealth(t *testing.T) {
	var err error
	f := newServer(t, func(o *Options) { o.Health = func(context.Context) error { return err } })
	f.setup.err = errors.New("the setup does not matter")
	if resp := f.do(req{path: "/healthz"}); resp.StatusCode != 200 || body(t, resp) != "ok\n" {
		t.Error("healthy console")
	}
	err = errors.New("disk /dev/x failed")
	if resp := f.do(req{path: "/healthz"}); resp.StatusCode != 503 || body(t, resp) != "unavailable\n" {
		t.Error("a failure must say unavailable and nothing else")
	}
}

func TestTemplates(t *testing.T) {
	f := newServer(t, nil)
	load := func(files map[string]string) (map[string]error, error) {
		fsys := fstest.MapFS{}
		for name, text := range files {
			fsys["templates/"+name] = &fstest.MapFile{Data: []byte(text)}
		}
		_, err := f.loadTemplates(fsys)
		return nil, err
	}
	frame := `<title>{{.Title}}</title>{{template "content" .}}`
	page := `{{define "content"}}x{{end}}`
	if _, err := load(map[string]string{"frame/console.html": frame, "pages/gate/error.html": page, "partials/p.html": `{{define "p"}}{{end}}`}); err != nil {
		t.Error(err)
	}
	for name, files := range map[string]map[string]string{
		"no frame":                 {"pages/gate/error.html": page},
		"no error page":            {"frame/console.html": frame, "pages/gate/x.html": page},
		"page without its content": {"frame/console.html": frame, "pages/gate/error.html": "x"},
		"the same name twice":      {"frame/console.html": frame, "pages/gate/error.html": page, "pages/x/error.html": page},
		"broken page":              {"frame/console.html": frame, "pages/gate/error.html": "{{define \"content\"}}{{end"},
		"unknown function":         {"frame/console.html": frame, "pages/gate/error.html": `{{define "content"}}{{raw .}}{{end}}`},
	} {
		if _, err := load(files); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A page that fails halfway becomes an error page and not half a page.
	f = failing(t, func(w http.ResponseWriter, r *Request) error {
		return f.Render(w, r, 200, "error", "t", struct{ Other int }{1})
	})
	resp := f.do(req{path: "/", session: "viewer"})
	if text := body(t, resp); resp.StatusCode != 500 || strings.Count(text, "<html") != 1 {
		t.Errorf("%d %s", resp.StatusCode, text)
	}
}

// TestTemplateFunctions renders hostile text with every helper.
func TestTemplateFunctions(t *testing.T) {
	f := newServer(t, nil)
	templates, err := f.loadTemplates(fstest.MapFS{
		"templates/frame/console.html": &fstest.MapFile{Data: []byte(`{{template "content" .}}`)},
		"templates/parts/p.html":       &fstest.MapFile{Data: []byte(`{{define "p"}}{{end}}`)},
		"templates/areas/dashboard/error.html": &fstest.MapFile{Data: []byte(`{{define "content"}}[{{visible .Data.Text 12}}] [{{with link .Data.Bad}}<a href="{{.}}">{{end}}] ` +
			`[{{with link .Data.Good}}<a href="{{.}}">{{end}}] [{{verdict .Data.Verdict}}] [{{machinetime .Data.Zero}}] [{{if .Can "admin"}}admin{{end}}]{{end}}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.templates = templates
	r := &Request{Request: httptest.NewRequest("GET", "/", nil), Now: now, Principal: core.Principal{Kind: core.KindUser, Roles: core.Roles{core.RoleAdmin}}}
	w := httptest.NewRecorder()
	if err := f.Render(w, r, 200, "error", "t", map[string]any{"Text": "<b>\u202ex</b> and more", "Bad": "javascript:alert(1)", "Good": "https://example.com/?a=1&b=2",
		"Verdict": model.VerdictExposed, "Zero": time.Time{}}); err != nil {
		t.Fatal(err)
	}
	want := `[&lt;b&gt;[U&#43;202E]x&lt;/b&gt; an [...]] [] [<a href="https://example.com/?a=1&amp;b=2">] [Exposed] [never] [admin]`
	if got := w.Body.String(); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// TestSourcesKeepTheRules reads the templates, the scripts and the code of
// this package and looks for what the Content Security Policy forbids or what
// would switch escaping off.
func TestSourcesKeepTheRules(t *testing.T) {
	rules := []struct {
		files, what string
		pattern     *regexp.Regexp
	}{
		{"templates", "an inline style", regexp.MustCompile(`(?i)<style|\sstyle\s*=`)},
		{"templates", "an inline script", regexp.MustCompile(`(?i)<script(?:\s[^>]*)?>\s*[^<\s]`)},
		{"templates", "a script without src", regexp.MustCompile(`(?i)<script\s*>`)},
		{"templates", "an event handler attribute", regexp.MustCompile(`(?i)\son[a-z]+\s*=`)},
		{"templates", "a javascript: address", regexp.MustCompile(`(?i)javascript:`)},
		{"templates", "a file from another host", regexp.MustCompile(`(?i)(src|<link[^>]*href)\s*=\s*["']?(https?:)?//`)},
		{"static", "an address of another host", regexp.MustCompile(`(?i)(url\(|@import|fetch\(|import\s)[^\n]*(https?:)?//[a-z]`)},
		{"static", "text that becomes markup or code", regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function`)},
		{"code", "a type that switches escaping off", regexp.MustCompile(`template\.(HTML|HTMLAttr|JS|JSStr|CSS|URL|Srcset)\b`)},
	}
	seen := map[string]int{}
	check := func(group, name string) {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		seen[group]++
		for _, rule := range rules {
			if rule.files == group && rule.pattern.Match(data) {
				t.Errorf("%s has %s: %q", name, rule.what, rule.pattern.Find(data))
			}
		}
	}
	for group, globs := range map[string][]string{
		"templates": {"templates/*.html", "templates/*/*.html", "templates/*/*/*.html"},
		"static":    {"static/*.js", "static/*.css", "static/*/*.js", "static/*/*.css"},
		"code":      {"*.go"},
	} {
		for _, glob := range globs {
			names, _ := filepath.Glob(glob)
			for _, name := range names {
				if !strings.HasSuffix(name, "_test.go") {
					check(group, name)
				}
			}
		}
	}
	if seen["templates"] < 80 || seen["static"] < 2 || seen["code"] < 5 {
		t.Errorf("read %v", seen)
	}
}

// Every parameter that the reference names is one that the route takes.
func TestDocumentedParameters(t *testing.T) {
	f := newServer(t, func(o *Options) { o.override = nil })
	id := strings.Repeat("a", 26)
	n := 0
	for _, r := range f.Routes() {
		if r.Method != "GET" || !strings.HasPrefix(r.Pattern, "/api/") {
			continue
		}
		path := regexp.MustCompile(`\{\w+\}`).ReplaceAllString(r.Pattern, id)
		for _, q := range r.Doc.Query {
			name, _, _ := strings.Cut(q, ":")
			n++
			if text := body(t, f.do(req{path: path + "?" + name + "=", token: "admin"})); strings.Contains(text, "has no filter") {
				t.Errorf("%s does not take %s: %s", r.Pattern, name, text)
			}
		}
	}
	if n < 50 {
		t.Errorf("only %d parameters were tried", n)
	}
}
