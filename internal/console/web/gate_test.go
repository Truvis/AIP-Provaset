package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
	"provaset/internal/qr"
)

// searchPages are those of the search.
func searchPages() []string {
	return []string{
		"/search", "/search?q=nginx", "/search?q=print-gw", "/search?q=cve-2024-6387", "/search?q=CVE-2026-990012", "/search?q=billing-04", "/search?q=CVE-2026-115506", "/search?q=payments", "/search?q=" + url.QueryEscape(demo.Hostile),
	}
}

func TestSearchPages(t *testing.T) { openForAll(t, searchPages(), nil) }

func TestSearch(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/search?q=cve-2024-6387").has(t, 200, "Yes, CVE-2024-6387 is on your machines. 7 of 41 are exposed.", "6 machines were not checked in the last scan, so there may be more.", "Updates that end it", "Reviewed by A. Moreau.")
	v.get("/search?q=CVE-2026-990012").has(t, 200, "Provaset has no detection for CVE-2026-990012.", "That says nothing about your machines.").hasNot(t, "No open finding")
	v.get("/search?q=nginx").has(t, 200, "3 updates, 2 flaws, 10 findings, 2 tasks", "10 findings", "No name, address, owner or tag has nginx in it.")
	v.get("/search?q=print-gw").has(t, 200, "3 machines for print-gw", "No package, update or flaw has print-gw in its name.")
	v.get("/search?q=192.168.8.20").has(t, 200, "print-gw-01")
	v.get("/search?q=billing-04").has(t, 200, "Nothing has billing-04 in its name.", "legacy-billing-01", "Add a machine")
	v.get("/search?q=").has(t, 200, "Type a part of the name of a machine")
	v.get("/search?q="+strings.Repeat("x", 201)).has(t, 400)
	v.as("l.costa")
	v.get("/search?q=billing-04").has(t, 200).hasNot(t, "Add a machine", "audit log")
	v.as("m.okafor")
	v.get("/search?q=billing-04").has(t, 200, "audit log")

	// A CVE that has a detection and no finding.
	small := visit(t, demo.Options{Size: demo.Small}, "l.costa")
	a := small.get("/search?q=CVE-2024-47176")
	a.has(t, 200, "No machine that was read has CVE-2024-47176", "1 machine does not have it, for this reason: ", "For 2 machines nobody can say.")
}

// An exception does not change a verdict, so "none is known to be exposed" is
// wrong where the exposed ones are accepted.
func TestAnswerAboutACVE(t *testing.T) {
	for want, tt := range map[string]struct {
		n                 map[model.Verdict]int
		accepted, covered int
	}{
		"Yes, CVE-1 is on your machines. 300 of 500 are exposed.":                        {map[model.Verdict]int{model.VerdictExposed: 300}, 2, 2},
		"Yes, CVE-1 is on your machines. 1 of 500 is exposed by version.":                {map[model.Verdict]int{core.ExposedByVersion: 1}, 0, 0},
		"Yes, CVE-1 is on your machines. The one that is exposed is under an exception.": {map[model.Verdict]int{model.VerdictVersionUnknown: 1}, 1, 1},
		"Yes, CVE-1 is on your machines. All 2 that are exposed are under an exception.": {nil, 3, 2},
		"CVE-1 was found on your machines, and none of them is known to be exposed.":     {map[model.Verdict]int{model.VerdictAffectedNotExposed: 1}, 1, 0},
	} {
		if _, lead, text := cveWords("CVE-1", tt.n, tt.accepted, tt.covered, core.DataState{Machines: 500}); lead != want || tt.accepted > 0 && !strings.Contains(text, "under an exception") {
			t.Errorf("%q, want %q. Then %q", lead, want, text)
		}
	}
	// The numbers are those of all machines, and not of one page.
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	v.s.opts.Services.Findings = manyFindingsOfOne{v.s.opts.Services.Findings}
	v.get("/search?q=CVE-2024-6387").has(t, 200, "433 of 500 are exposed.")
}

func TestSetup(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Unclaimed}, "")
	v.checkPage(v.get("/setup").has(t, 200, "Set up this console", "Not your name, not the word Provaset", `sudo docker logs provaset-console 2>&1 | grep -A1 "setup token"`))
	if a := v.get("/login"); a.Status != 303 || a.Header.Get("Location") != "/setup" {
		t.Errorf("a console without a user leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	// Every problem at once, and no password comes back.
	a := v.post("/setup", url.Values{"token": {"wrong"}, "name": {"a b"}, "pw": {"short secret"}, "pw2": {"another secret"}})
	a.has(t, 400, "No user was made. 1 field needs a look: the repeated password.")
	a = v.post("/setup", url.Values{"token": {"wrong"}, "name": {"a b"}, "pw": {"short"}, "pw2": {"short"}})
	a.has(t, 400, "No user was made. 3 fields need a look: the setup token, the user name and the password.", "A restart makes a new one")
	if !strings.Contains(a.Body, `value="a b"`) || strings.Contains(a.Body, `"short"`) || strings.Contains(a.Body, `"wrong"`) {
		t.Error("the name must stay, and the password and the token must not")
	}
	v.checkPage(a)
	v.post("/setup", url.Values{"token": {demo.SetupToken}, "name": {"m.okafor"}, "pw": {demo.Password}, "pw2": {demo.Password}}).has(t, 200, "The first admin is made, and you are signed in.")
	v.get("/setup").has(t, 404)

	// Somebody who guesses has to wait, and the entries stay.
	v = visit(t, demo.Options{Size: demo.Unclaimed}, "")
	guess := url.Values{"token": {"wrong"}, "name": {"m.okafor"}, "pw": {demo.Password}, "pw2": {demo.Password}}
	for range 3 {
		v.post("/setup", guess).has(t, 400)
	}
	a = v.post("/setup", guess)
	a.has(t, 429, "No user was made.", "Wait 40 seconds, then try again.")
	if !strings.Contains(a.Body, `value="m.okafor"`) || strings.Contains(a.Body, demo.Password) {
		t.Error("the name must stay and the password must not")
	}
}

func TestLogin(t *testing.T) {
	v := visit(t, demo.Options{}, "")
	v.checkPage(v.get("/login?next=/findings%3Fkev=true").has(t, 200, "To the console at console.example.com", "Lost your password?"))
	a := v.post("/login", url.Values{"name": {"j.hale"}, "pw": {"wrong password"}})
	a.has(t, 401, "The user name or the password is wrong. Try again in 4 seconds.", "no account is locked for good")
	v.checkPage(a)
	if !strings.Contains(a.Body, `aria-invalid="true" aria-describedby="pw-err"`) {
		t.Error("the field of the password does not say what is wrong")
	}
	if a.Header.Get("Location") != "" || !strings.Contains(a.Body, `value="j.hale"`) || strings.Contains(a.Body, "wrong password") {
		t.Error("the name must stay, and the password must not come back")
	}
	// An unknown name gets the same answer.
	v.post("/login", url.Values{"name": {"nobody"}, "pw": {"x"}}).has(t, 401, "The user name or the password is wrong. Try again in 4 seconds.")

	next := url.Values{"next": {"/findings?kev=true"}}
	in := url.Values{"name": {"j.hale"}, "pw": {demo.Password}, "next": next["next"]}
	v.checkPage(v.post("/login", in).has(t, 200, "Your code", "Six digits from the app on your phone.", "You sign in as j.hale.", "Use a recovery code"))
	if got := v.get("/findings"); got.Status != 303 || got.Header.Get("Location") != "/login/code" {
		t.Errorf("without the code a page answers %d %s", got.Status, got.Header.Get("Location"))
	}
	code := func(name, c string) url.Values { return url.Values{name: {c}, "next": next["next"]} }
	a = v.post("/login/code", code("otp", "111111"))
	a.has(t, 400, "This code does not fit.")
	if strings.Contains(a.Body, "111111") {
		t.Error("the wrong code is on the page")
	}
	v.checkPage(a)
	v.post("/login/code", code("otp", demo.UsedCode)).has(t, 400, "This code was used already. Wait for the next one.")
	// The recovery code has a page of its own, and the address goes along.
	a = v.get(v.get("/login/code?next=/findings%3Fkev=true").href(t, "/login/code?next="))
	v.checkPage(a.has(t, 200, "One of the ten codes that you kept", "Use the app instead"))
	if !strings.Contains(a.Body, `name="next" value="/findings?kev=true"`) || strings.Contains(a.Body, `name="otp"`) {
		t.Error("the page of the recovery code lost the page to go to, or asks for the code of the phone")
	}
	a = v.post("/login/code", code("rec", "wrong"))
	a.has(t, 400, "Recovery code", "none of the recovery codes that are left").hasNot(t, "Six digits")
	v.checkPage(a)
	v.post("/login/code", code("otp", demo.Code)).has(t, 200, "Findings", "Used in attacks")

	// Signing out, and a session that ends.
	v.post("/logout", nil).has(t, 200, "You are signed out.")
	v.as("j.hale")
	v.w.EndSessions()
	a = v.get("/findings?kev=true")
	if a.Header.Get("Location") != "/login?ended=1&next=%2Ffindings%3Fkev%3Dtrue" {
		t.Errorf("the end of a session leads to %s", a.Header.Get("Location"))
	}
	// Whether it was the time or a new password, nobody can say here.
	v.s.opts.IdleLimit, v.s.opts.SessionLimit = 30*time.Minute, 8*time.Hour
	v.checkPage(v.get(a.Header.Get("Location")).has(t, 200, "Your session has ended. That happens after 30 minutes without use, after 8 hours in any case, and when you or an admin end it. Sign in, and you come back to the same page with its filter.", "Sign in as somebody else"))
	// Nothing outside of the console, and no page that signs in or out.
	for _, to := range []string{"https://example.org/", "//example.org", "/logout", `/\example.org`} {
		if a := v.get("/login?next=" + url.QueryEscape(to)); strings.Contains(a.Body, `name="next"`) {
			t.Errorf("the login page keeps the address %q", to)
		}
	}
}

func TestOneTimePassword(t *testing.T) {
	v := visit(t, demo.Options{}, "")
	v.post("/login", url.Values{"name": {"d.park"}, "pw": {demo.Password}}).has(t, 200, "Choose a password of your own").hasNot(t, "Password now", "Findings", "Signed in")
	if a := v.get("/findings"); a.Header.Get("Location") != "/account" {
		t.Errorf("before the change a page leads to %q", a.Header.Get("Location"))
	}
	a := v.post("/account/password", url.Values{"new": {"short"}, "rep": {"short"}})
	a.has(t, 400, "Your password was not changed. 1 field needs a look: the new password.")
	v.checkPage(a)
	v.post("/account/password", url.Values{"new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 200, "Your password was changed.", "machines")
}

// TestQRPath draws the code again from the path and compares it.
func TestQRPath(t *testing.T) {
	code, err := qr.Encode("otpauth://totp/Provaset:anna?secret=QZ7M4KXN2WTBY6JC5HRPD3VLGFSEAUO4&issuer=Provaset")
	if err != nil {
		t.Fatal(err)
	}
	side, path := qrPath(code)
	dark := map[[2]int]bool{}
	for _, run := range strings.Split(path, "M")[1:] {
		var x, y, n int
		if _, err := fmt.Sscanf(run, "%d %d.5h%d", &x, &y, &n); err != nil {
			t.Fatalf("%q: %v", run, err)
		}
		for i := range n {
			dark[[2]int{x + i, y}] = true
		}
	}
	if side != code.Size+8 {
		t.Errorf("the side is %d for a code of %d", side, code.Size)
	}
	for y := range side {
		for x := range side {
			if dark[[2]int{x, y}] != code.Dark(x-4, y-4) {
				t.Fatalf("the module %d, %d is wrong", x, y)
			}
		}
	}
}

func TestProofKeepsTheForm(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.w.AgeProof()
	form := url.Values{"name": {"n.new"}, "dn": {"N. <b>New</b>"}, "role": {"viewer", "operator"}}
	a := v.post("/settings/users", form)
	a.has(t, 403, "Add the user n.new", "Your entries are kept.", "Confirm and add the user")
	v.checkPage(a)
	kept := url.Values{"pw": {demo.Password}}
	for _, m := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`).FindAllStringSubmatch(a.Body, -1) {
		kept.Add(m[1], strings.NewReplacer("&lt;", "<", "&gt;", ">", "&#34;", `"`, "&amp;", "&").Replace(m[2]))
	}
	v.post("/reauth", kept).has(t, 200, "N. <b>New</b> was added", "Operator, viewer", "one-time-")
	v.get("/settings/users").has(t, 200, "n.new")

	// Only a form that waits for a proof is sent on. Everything else leads back.
	v.w.AgeProof()
	for _, to := range []string{"/settings/content/pull", "https://example.org/", "/nothing", "/api/v1/targets", ""} {
		a := v.send("POST", "/reauth", strings.NewReader(url.Values{"to": {to}, "from": {"/settings/users"}, "pw": {demo.Password}}.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
		if a.Status != 303 || a.Header.Get("Location") != "/settings/users" {
			t.Errorf("%q: %d %s", to, a.Status, a.Header.Get("Location"))
		}
	}
	// The role is asked again behind the password.
	v.as("j.hale")
	v.post("/reauth", url.Values{"to": {"/settings/users"}, "from": {"/"}, "pw": {demo.Password}, "kept.name": {"x"}}).has(t, 403)
	// A form with a secret is not carried through a page.
	v.as("m.okafor")
	v.w.AgeProof()
	a = v.send("POST", "/settings/tokens", strings.NewReader("name=x&private_key=abc"), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin", "Referer": "https://console.example.com/settings/tokens"})
	if a.Status != 303 || a.Header.Get("Location") != "/reauth?next=%2Fsettings%2Ftokens" || strings.Contains(a.Body, "abc") {
		t.Errorf("a form with a key: %d %s", a.Status, a.Header.Get("Location"))
	}
}

func TestErrorPages(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get("/settings/audit")
	a.has(t, 403, "403", "Your role cannot open the audit log", "It needs the role admin or auditor. You are signed in as l.costa with the role viewer.", "M. Okafor and T. Brandt are admins. They give roles under Settings, Users.").hasNot(t, "If it happens again")
	v.checkPage(a)
	v.get("/reports/new").has(t, 403, "Your role cannot open the form for a new report", "It needs the role operator.")
	v.post("/reports/selection", nil).has(t, 403, "Your role cannot do this")
	v.get("/reports/"+demo.ID("report", "x")).has(t, 404, "There is no page at this address", "Look for it")
	v.get("/reports?type=x").has(t, 400, "The address or the form cannot be read", "If it happens again")
}

func TestWhatWasRefused(t *testing.T) {
	for route, want := range map[string]string{"POST /host-keys/{id}/approve-changed": "Trust the new host key of a machine", "GET /settings/audit": "The audit log", "POST /exceptions": "A change of the exceptions",
		"PATCH /api/v1/findings": "The API", "POST /settings/users": "A change of the users", "GET /nothing": "A page"} {
		if got := askedFor(route); got != want {
			t.Errorf("%s is called %q, want %q", route, got, want)
		}
	}
	visit(t, demo.Options{}, "m.okafor").get("/settings/audit").has(t, 200, "Trust the new host key of a machine", "Needs the role admin. POST /host-keys/{id}/approve-changed")
}

func TestRecoveryCodeHasItsOwnWords(t *testing.T) {
	v := visit(t, demo.Options{}, "")
	v.post("/login", url.Values{"name": {"j.hale"}, "pw": {demo.Password}})
	v.post("/login/code", url.Values{"rec": {"wrong"}}).has(t, 400, "This is none of the recovery codes that are left.").hasNot(t, "the clock of your phone")
	v.post("/login/code", url.Values{"otp": {"111111"}}).has(t, 400, "the clock of your phone")
}

// slowPreview reads for as long as it may.
type slowPreview struct{ core.Reports }

func (slowPreview) Preview(ctx context.Context, _ core.Principal, _ core.ReportDefinition) (core.ReportOutline, error) {
	<-ctx.Done()
	return core.ReportOutline{}, errors.New("interrupted") // as a database says it
}

// TestPageLimit: a page that takes too long is given up, and it says how to
// get there with less.
func TestPageLimit(t *testing.T) {
	slow := func(w http.ResponseWriter, r *Request) error {
		<-r.Context().Done()
		return fmt.Errorf("read the findings: %w", r.Context().Err())
	}
	f := newServer(t, func(o *Options) {
		o.PageLimit = 20 * time.Millisecond
		o.override = func(routes []Route) []Route {
			for i := range routes {
				if p := routes[i].Pattern; routes[i].Method == get && (p == "/findings" || p == "/reports") {
					routes[i].Handler = slow
				}
			}
			return routes
		}
	})
	for path, want := range map[string][]string{
		"/findings?q=x":             {"This list takes too long", "A filter that leaves fewer findings helps.", `href="/findings?verdict=exposed"`, `href="/findings?q=x"`},
		"/findings?verdict=exposed": {"Only known exploited"},
		"/reports":                  {"This page takes too long", "The console stopped after 0 seconds, so that others can go on working. Nothing was changed.", "Try again"},
	} {
		resp := f.do(req{path: path, session: "viewer"})
		text := body(t, resp)
		if resp.StatusCode != 503 {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
		for _, x := range want {
			if !strings.Contains(text, x) {
				t.Errorf("%s: %q is missing", path, x)
			}
		}
	}
	for _, r := range f.Routes() {
		if file := strings.Contains(r.Pattern, "export") || strings.Contains(r.Pattern, "/files/") || r.Pattern == "/reports/draft"; r.limited() && (file || r.Method != get) {
			t.Errorf("%s has a time limit", r.name())
		}
	}
}

func TestFlash(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	// A cookie that somebody else wrote is text like any other, and a link in
	// it leads nowhere outside of the console.
	for _, value := range []string{"nonsense", "eyJMZWFkIjoiPHNjcmlwdD4ifQ"} {
		v.cookies["__Host-flash"] = value
		a := v.get("/")
		a.has(t, 200)
		v.checkPage(a)
	}
}

func TestNavigationFollowsTheRoutes(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	nav := func() string {
		body := v.get("/findings").Body
		return body[strings.Index(body, "<nav"):strings.Index(body, "<main")]
	}
	viewer := nav()
	v.as("m.okafor")
	admin := nav() + v.get("/settings/users").Body
	for _, path := range []string{"/settings/users", "/settings/audit"} {
		if strings.Contains(viewer, `href="`+path+`"`) || !strings.Contains(admin, `href="`+path+`"`) && !strings.Contains(v.get(path).Body, "not built") {
			t.Errorf("%s: a viewer must not be offered it, an admin must", path)
		}
	}
	if !strings.Contains(viewer, `aria-current="page"`) {
		t.Error("the page is not marked in the navigation")
	}
	// A page that does not exist has the navigation too, and the search.
	v.get("/nothing/here").has(t, 404, "There is no page at this address", "Look for it", "Start")
	v.as("")
	v.get("/nothing/here").has(t, 404, "There is no page at this address").hasNot(t, "Detections")
}

func TestLiveRequestsOfAPage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	path := "/findings/" + findingID("CVE-2024-6387", demo.LongName)
	auth := &watchAuth{Auth: v.s.opts.Services.Auth}
	v.s.opts.Services.Auth = auth
	v.get(path)
	v.send("GET", path, nil, map[string]string{"Provaset-Live": "1"})
	if !slices.Equal(auth.extended, []bool{true, false}) {
		t.Errorf("sessions were extended %v, a request that a page makes on its own must not do that", auth.extended)
	}
	// A form with that header is still a form.
	v.send("POST", path, strings.NewReader("work=none"), map[string]string{"Provaset-Live": "1", "Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
	if !auth.extended[len(auth.extended)-1] {
		t.Error("a form with the header of a live request did not extend the session")
	}
}

type watchAuth struct {
	core.Auth
	extended []bool
}

func (a *watchAuth) Session(ctx context.Context, value string, c core.Client, extend bool) (core.Principal, error) {
	a.extended = append(a.extended, extend)
	return a.Auth.Session(ctx, value, c, extend)
}
