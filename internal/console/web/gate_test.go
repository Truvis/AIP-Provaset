package web

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/qr"
)

// The search finds machines, things to fix, numbers, programs, ports, reports and settings, and
// only what the person may open.
func TestSearch(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/search?q=cve-2024-6387")
	if a.Status != 303 || a.Header.Get("Location") != "/cve/CVE-2024-6387" {
		t.Errorf("a number leads to %d %q", a.Status, a.Header.Get("Location"))
	}
	v.get("/search?q=CVE-2026-990012").has(t, 303)
	v.get("/cve/CVE-2026-990012").has(t, 200, "Nobody knows yet").hasNot(t, "No machine has it")
	v.get("/search?q=nginx").has(t, 200, "Vulnerabilities", "nginx is out of date", "Programs", "on ")
	v.get("/search?q=openssh").has(t, 200, "More than ", "8+", "CVE-2024-6387", "openssh-server")
	v.get("/search?q=print-gw").has(t, 200, "Machines 3", "print-gw-01", "Debian 12")
	v.get("/search?q=192.168.8.20").has(t, 200, "print-gw-01")
	v.get("/search?q=port+22").has(t, 200, "Ports", "22 tcp", "sshd on ")
	v.get("/search?q=443/tcp").has(t, 200, "443 tcp", "nginx")
	v.get("/search?q=stop").has(t, 200, "Stop all scans")
	// Who knows only the team finds its machines.
	if a = v.get("/search?q=platf").has(t, 200, "Owners and tags", "Platform"); !strings.Contains(a.Body, `href="/machines?who=%3DPlatform"`) {
		t.Error("a team does not lead to its machines")
	}
	v.get("/machines?who=%3DPlatform").has(t, 200, "Platform").hasNot(t, "Back office", "Nothing matches")
	v.get("/search?q=nothing-has-this-name").has(t, 200, "0 results", "Nothing has this name.")
	v.get("/search?q=").has(t, 200, "Search")
	v.get("/search?q="+strings.Repeat("x", 201)).has(t, 400)
	// The suggestions are the same in short, in a part of a page that the script takes.
	part := v.send("GET", "/search/suggest?q=openssh", nil, map[string]string{"Provaset-Live": "1"})
	part.has(t, 200, "OpenSSH is out of date", "Everything about “openssh”")
	if strings.Contains(part.Body, "<nav") || !strings.Contains(part.Body, `<symbol id="i-`) {
		t.Error("the suggestions are a whole page, or have no icons")
	}
	// The first column of each row is its icon. Without one the name stands in 18 pixels.
	if rows := regexp.MustCompile(`<a href="[^"]*">(<[^>]*>)`).FindAllStringSubmatch(part.Body, -1); len(rows) < 5 || slices.ContainsFunc(rows, func(m []string) bool { return !strings.HasPrefix(m[1], "<svg") }) {
		t.Errorf("a row has no icon: %q", rows)
	}
	v.as("l.costa")
	v.get("/search?q=stop").has(t, 200).hasNot(t, "Stop all scans")
	v.get("/search?q=audit").has(t, 200).hasNot(t, "Audit log")
	v.as("m.okafor")
	v.get("/search?q=audit").has(t, 200, "Settings", "Audit log")
	// A number that has a check and no machine with it.
	small := visit(t, demo.Options{Size: demo.Small}, "l.costa")
	small.get("/cve/CVE-2024-47176").has(t, 200, "No machine is known to have it, 2 not known")
}

// TestSetup: the first start, with every mistake at once, and somebody who guesses the token.
func TestSetup(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Unclaimed}, "")
	v.checkPage(v.get("/setup").has(t, 200, "Set up Provaset", "Token", "Password again", `sudo docker logs provaset-console 2>&1 | grep -A1 "setup token"`))
	if a := v.get("/login"); a.Status != 303 || a.Header.Get("Location") != "/setup" {
		t.Errorf("a console without a user leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	a := v.post("/setup", url.Values{"token": {"wrong"}, "name": {"a b"}, "pw": {"short secret"}, "pw2": {"another secret"}})
	a.has(t, 400, "Nothing was set up.", "Not the same as above.", "Write your name.", "A user name has only the letters a to z")
	a = v.post("/setup", url.Values{"token": {"wrong"}, "dn": {"Anna Smith"}, "name": {"a b"}, "pw": {"short"}, "pw2": {"short"}}).has(t, 400, "Nothing was set up.")
	if n := strings.Count(a.Body, `aria-invalid="true"`); n != 3 {
		t.Errorf("%d fields say what is wrong, want the token, the name and the password", n)
	}
	if !strings.Contains(a.Body, `value="a b"`) || !strings.Contains(a.Body, `value="Anna Smith"`) || strings.Contains(a.Body, `"short"`) || strings.Contains(a.Body, `"wrong"`) {
		t.Error("the name must stay, and the password and the token must not")
	}
	v.checkPage(a)
	// The token is no part of an address.
	in := url.Values{"token": {demo.SetupToken}, "dn": {"Mona Okafor"}, "name": {"m.okafor"}, "pw": {demo.Password}, "pw2": {demo.Password}}
	first := v.send("POST", "/setup", strings.NewReader(in.Encode()), ownForm)
	if to := first.Header.Get("Location"); first.Status != 303 || to != "/account/totp?first=1" {
		t.Errorf("after the first start: %d %q", first.Status, to)
	}
	// The one-time code is offered at once and can wait.
	a = v.get("/account/totp?first=1").has(t, 200, "One-time code", "Set it up", "Later")
	a.hasNot(t, "Vulnerabilities")
	v.checkPage(a)
	a = v.post("/account/totp", url.Values{"first": {"1"}}).has(t, 200, "Six digits from the app")
	v.checkPage(a)
	a = v.post("/account/totp/confirm", url.Values{"otp": {demo.Code}, "first": {"1"}}).has(t, 200, "Keep these codes", "I have kept them")
	a.hasNot(t, "Vulnerabilities")
	v.get("/").has(t, 200, "Add your first machine", "Mona Okafor") // the name of the person, and not "Administrator"
	v.get("/setup").has(t, 404)
	v.post("/setup", in).has(t, 404)

	// Somebody who guesses has to wait, and the entries stay.
	v = visit(t, demo.Options{Size: demo.Unclaimed}, "")
	in.Set("token", "wrong")
	for range 3 {
		v.post("/setup", in).has(t, 400)
	}
	a = v.post("/setup", in).has(t, 429, "Wait 40 seconds, then try again.")
	if !strings.Contains(a.Body, `value="m.okafor"`) || strings.Contains(a.Body, demo.Password) {
		t.Error("the name must stay and the password must not")
	}
}

// TestLogin: a name that nobody has and a wrong password get the same page, byte for byte but for
// the name that was typed.
func TestLogin(t *testing.T) {
	v := visit(t, demo.Options{}, "")
	a := v.get("/login?next=/vulnerabilities%3Fsev=high").has(t, 200, "Sign in", "Forgotten the password?", "scripts/reset-admin.sh NAME")
	v.checkPage(a)
	if strings.Contains(a.Body, "j.hale") || regexp.MustCompile(`\b\d+\.\d+\.\d+\b`).MatchString(a.text()) {
		t.Error("the page names a user or a version")
	}
	wrong := v.post("/login", url.Values{"name": {"j.hale"}, "pw": {"wrong password"}}).has(t, 401, "Name or password is wrong. Try again in 4 seconds")
	v.checkPage(wrong)
	if !strings.Contains(wrong.Body, `aria-invalid="true" aria-describedby="pw-err"`) {
		t.Error("the field of the password does not say what is wrong")
	}
	if wrong.Header.Get("Location") != "" || !strings.Contains(wrong.Body, `value="j.hale"`) || strings.Contains(wrong.Body, "wrong password") {
		t.Error("the name must stay, and the password must not come back")
	}
	nobody := v.post("/login", url.Values{"name": {"x.nobody"}, "pw": {"wrong password"}}).has(t, 401)
	same := func(a answer, name string) string {
		return regexp.MustCompile(`For support: \S+`).ReplaceAllString(strings.ReplaceAll(a.Body, name, "NAME"), "")
	}
	if same(wrong, "j.hale") != same(nobody, "x.nobody") {
		t.Error("the page says whether a name exists")
	}
	// The console asks for a wait: the page says how long, and keeps the name.
	v.s.opts.Services.Auth = slowAuth{v.s.opts.Services.Auth}
	a = v.post("/login", url.Values{"name": {"j.hale"}, "pw": {"wrong password"}}).has(t, 429, "Too many tries", "Try again in 15 minutes")
	v.checkPage(a)
	if !strings.Contains(a.Body, `value="j.hale"`) || strings.Contains(a.Body, "wrong password") {
		t.Error("after too many tries the name is gone, or the password is there")
	}
	v.s.opts.Services.Auth = v.s.opts.Services.Auth.(slowAuth).Auth

	const to = "/vulnerabilities?sev=high"
	in := url.Values{"name": {"j.hale"}, "pw": {demo.Password}, "next": {to}}
	v.checkPage(v.post("/login", in).has(t, 200, "Your code", "Six digits from the app", "Use a recovery code", "Somebody else"))
	for _, path := range []string{"/vulnerabilities", "/settings", "/account", "/reauth"} { // half a sign-in opens nothing
		if got := v.get(path); got.Status != 303 || got.Header.Get("Location") != "/login/code" {
			t.Errorf("without the code %s answers %d %s", path, got.Status, got.Header.Get("Location"))
		}
	}
	code := func(name, c string) url.Values { return url.Values{name: {c}, "next": {to}} }
	a = v.post("/login/code", code("otp", "111111")).has(t, 400, "This code does not fit.")
	if strings.Contains(a.Body, "111111") {
		t.Error("the wrong code is on the page")
	}
	v.checkPage(a)
	v.post("/login/code", code("otp", demo.UsedCode)).has(t, 400, "This code was used already. Wait for the next one.")
	// The recovery code has a page of its own, and the address goes along.
	a = v.get(v.get("/login/code?next=/vulnerabilities%3Fsev=high").href(t, "/login/code?")).has(t, 200, "Recovery code", "One of the ten that you kept", "Use the app")
	v.checkPage(a)
	if !strings.Contains(a.Body, `name="next" value="`+to+`"`) || strings.Contains(a.Body, `name="otp"`) {
		t.Error("the page of the recovery code lost the page to go to, or asks for the code of the phone")
	}
	a = v.post("/login/code", code("rec", "wrong")).has(t, 400, "Recovery code", "none of the recovery codes that are left")
	a.hasNot(t, "Six digits", "the clock of your phone")
	v.checkPage(a)
	if a = v.post("/login/code", code("otp", demo.Code)).has(t, 200, "Vulnerabilities"); a.Path != to {
		t.Errorf("after signing in: %s, want %s", a.Path, to)
	}

	// Signing out ends the session, and not only the cookie.
	old := v.cookies[SessionCookie]
	v.post("/logout", nil).has(t, 200, "You are signed out")
	v.cookies[SessionCookie] = old
	if a := v.get("/vulnerabilities"); a.Status != 303 || !strings.HasPrefix(a.Header.Get("Location"), "/login") {
		t.Errorf("the cookie of before opens a page: %d %s", a.Status, a.Header.Get("Location"))
	}
	// A session that ends.
	v.as("j.hale")
	v.w.EndSessions()
	a = v.get("/vulnerabilities?sev=high")
	if a.Header.Get("Location") != "/login?ended=1&next=%2Fvulnerabilities%3Fsev%3Dhigh" {
		t.Errorf("the end of a session leads to %s", a.Header.Get("Location"))
	}
	v.s.opts.IdleLimit = 30 * time.Minute
	v.checkPage(v.get(a.Header.Get("Location")).has(t, 200, "Sign in again", "You were signed out after 30 minutes without use, or somebody has ended it.", "You come back to the same page."))
}

// slowAuth asks everybody to wait.
type slowAuth struct{ core.Auth }

func (slowAuth) Login(context.Context, string, string, core.Client) (core.SignIn, error) {
	return core.SignIn{}, &core.Error{Code: core.CodeTooMany, Message: "Too many tries.", RetryAfter: 14*time.Minute + 10*time.Second}
}

// TestNowhereElse: no page before or after the sign-in leads out of the console, and none leads to a
// page that signs in or out.
func TestNowhereElse(t *testing.T) {
	bad := []string{"https://example.org/", "//example.org", "/logout", "/login", "/setup", `/\example.org`, "/\t/example.org", "javascript:alert(1)", "http:example.org", "/%2f/example.org/..//x", "///example.org"}
	for _, to := range bad {
		v := visit(t, demo.Options{}, "")
		if kept := regexp.MustCompile(`name="next" value="([^"]*)"`).FindStringSubmatch(v.get("/login?next=" + url.QueryEscape(to)).Body); kept != nil && !ofThisHost(kept[1]) {
			t.Errorf("the login page keeps the address %q", to)
		}
		// Sent with the form, past the page.
		in := url.Values{"name": {"l.costa"}, "pw": {demo.Password}, "next": {to}}
		a := v.send("POST", "/login", strings.NewReader(in.Encode()), ownForm)
		inHouse(t, v, "signing in with "+to, a)
		v.as("m.okafor")
		v.w.AgeProof()
		inHouse(t, v, "the password again with "+to, v.send("POST", "/reauth", strings.NewReader(url.Values{"from": {to}, "pw": {demo.Password}}.Encode()), ownForm))
		for _, m := range hrefs.FindAllStringSubmatch(v.get("/reauth?next="+url.QueryEscape(to)).Body, -1) {
			if !ofThisHost(html.UnescapeString(m[1])) {
				t.Errorf("the page for the password leads to %q for %q", m[1], to)
			}
		}
		inHouse(t, v, "the look with "+to, v.send("POST", "/account/appearance", strings.NewReader(url.Values{"mode": {"dark"}, "next": {to}}.Encode()), ownForm))
	}
}

// ofThisHost reads an address as a browser does, for which a backslash is a slash.
func ofThisHost(to string) bool {
	u, err := (&url.URL{Scheme: "https", Host: "console.example.com", Path: "/"}).Parse(strings.ReplaceAll(to, `\`, "/"))
	return err == nil && u.Host == "console.example.com" && u.Scheme == "https" && !strings.ContainsAny(to, "\\\t\r\n")
}

// inHouse fails when an answer leads to another host.
func inHouse(t *testing.T, v *visitor, what string, a answer) {
	t.Helper()
	to := a.Header.Get("Location")
	if to == "" {
		return
	}
	path, _, _ := strings.Cut(to, "?")
	if !ofThisHost(to) || slices.Contains([]string{"/logout", "/login"}, path) && v.who.Kind != "" {
		t.Errorf("%s leads to %q", what, to)
	}
}

// TestOneTimePassword: whoever got a password from somebody else chooses an own one first, and
// until then no other page opens.
func TestOneTimePassword(t *testing.T) {
	v := visit(t, demo.Options{}, "")
	a := v.post("/login", url.Values{"name": {"d.park"}, "pw": {demo.Password}}).has(t, 200, "Choose your own password")
	a.hasNot(t, "Password now", "Vulnerabilities")
	v.checkPage(a)
	if a := v.get("/vulnerabilities"); a.Header.Get("Location") != "/account" {
		t.Errorf("before the change a page leads to %q", a.Header.Get("Location"))
	}
	v.checkPage(v.post("/account/password", url.Values{"new": {"short"}, "rep": {"short"}}).has(t, 400, "A password has at least 12 characters."))
	v.post("/account/password", url.Values{"new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 200, "Vulnerabilities")
}

func TestAccount(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/account").has(t, 200, "Your account", "j.hale, Operator", "On, 10 recovery codes left", "Safari on iPhone", "This one", "Sign out the others", "Name in reports")
	v.checkPage(a)
	wrong := v.post("/account/password", url.Values{"old": {"a wrong sentence"}, "new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 400, "This is not your password")
	for _, secret := range []string{"a wrong sentence", "a better sentence"} {
		if strings.Contains(wrong.Body, secret) {
			t.Errorf("the page sends %q back", secret)
		}
	}
	v.post("/account/password", url.Values{"old": {demo.Password}, "new": {"a better sentence"}, "rep": {"another one"}}).has(t, 400, "Not the same as above.")
	id := regexp.MustCompile(`name="session" value="([a-z2-7]+)"`).FindStringSubmatch(a.Body)
	if id == nil {
		t.Fatal("no other session can be ended")
	}
	v.post("/account/sessions/end", url.Values{"session": {id[1]}}).has(t, 200, "Signed out")
	v.post("/account/sessions/end", url.Values{"session": {id[1]}}).has(t, 404)
	// A new password ends every other session.
	v = visit(t, demo.Options{}, "j.hale")
	v.post("/account/password", url.Values{"old": {demo.Password}, "new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 200).hasNot(t, "Safari on iPhone")
	v.post("/account/sessions/end", url.Values{"do": {"all"}}).has(t, 200, "Sign in")
	if a := v.get("/account"); a.Status != 303 {
		t.Errorf("after signing out everywhere the account answers %d", a.Status)
	}
	// The sessions are those of the person: another one cannot be ended from here.
	v.as("l.costa")
	v.post("/account/sessions/end", url.Values{"session": {id[1]}}).has(t, 404)
}

// TestOneTimeCodes: the picture for the app, the ten recovery codes, which are shown once, and a
// code that is only switched off with the password.
func TestOneTimeCodes(t *testing.T) {
	v := visit(t, demo.Options{}, "s.iyer")
	v.get("/account").has(t, 200, "One-time codeOff", "Set it up")
	v.get("/account/totp").has(t, 200, "Off. With it, nobody signs in as you who knows only your password.")
	a := v.post("/account/totp", nil).has(t, 200, "Scan this with an app", "QZ7M")
	v.checkPage(a)
	if a.Header.Get("Cache-Control") != "no-store" {
		t.Error("a browser may keep the page with the secret of the app")
	}
	path := regexp.MustCompile(`<path stroke="#000" d="(M[0-9Mhm .]+)"/>`).FindStringSubmatch(a.Body)
	if path == nil {
		t.Fatal("the page has no picture for the app")
	}
	if a := v.post("/account/totp/confirm", url.Values{"otp": {"999999"}}); !strings.Contains(a.Body, path[1]) || a.Status != 400 {
		t.Errorf("a wrong code: status %d, and the same picture has to stay", a.Status)
	}
	a = v.post("/account/totp/confirm", url.Values{"otp": {demo.Code}}).has(t, 200, "Keep these codes", "They are shown only now.")
	v.checkPage(a)
	codes := regexp.MustCompile(`name="shown" value="([^"]+)"`).FindAllStringSubmatch(a.Body, -1)
	if len(codes) != 10 || a.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d codes, %q", len(codes), a.Header.Get("Cache-Control"))
	}
	form := url.Values{}
	for _, c := range codes {
		form.Add("shown", c[1])
		for _, page := range []string{"/account", "/account/totp"} {
			v.get(page).hasNot(t, c[1])
		}
	}
	file := v.post("/account/totp/codes-file", form)
	if file.Header.Get("Content-Disposition") != `attachment; filename="provaset-recovery-codes.txt"` || !strings.Contains(file.Body, codes[9][1]) || file.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("the file: %v\n%s", file.Header, file.Body)
	}
	v.post("/account/totp/codes-file", url.Values{"shown": {"<script>"}}).has(t, 400)

	// Switching it off asks for the password when the last proof is old, and then does it.
	v.w.AgeProof()
	a = v.post("/account/totp/disable", nil).has(t, 403, "Your password again", "You switch your one-time code off.", "Switch it off")
	v.checkPage(a)
	a = v.post("/reauth", keptForm(a, "wrong")).has(t, 400, "This is not your password", "Switch it off")
	v.get("/account").has(t, 200, "One-time codeOn")
	v.post("/reauth", keptForm(a, demo.Password)).has(t, 200, "One-time codeOff")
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

// TestProofKeepsTheForm: a form that needs the password waits behind the question for it, and
// nothing else gets through there.
func TestProofKeepsTheForm(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.w.AgeProof()
	form := url.Values{"name": {"n.new"}, "dn": {"N. <b>New</b>"}, "role": {"viewer", "operator"}}
	a := v.post("/settings/users/new", form).has(t, 403, "Your password again", "You add the person n.new.", "Add the person")
	v.checkPage(a)
	v.get("/settings/users").hasNot(t, "N. <b>New</b>")
	v.post("/reauth", keptForm(a, demo.Password)).has(t, 200, "N. <b>New</b>", "one-time-")
	v.get("/settings/users").has(t, 200, "N. <b>New</b>", "Operator")

	// Only a form that waits for a proof is sent on. Everything else leads back.
	v.w.AgeProof()
	for _, to := range []string{"/settings/content/pull", "https://example.org/", "/nothing", "/api/v1/targets", ""} {
		a := v.send("POST", "/reauth", strings.NewReader(url.Values{"to": {to}, "from": {"/settings/users"}, "pw": {demo.Password}}.Encode()), ownForm)
		if a.Status != 303 || a.Header.Get("Location") != "/settings/users" {
			t.Errorf("%q: %d %s", to, a.Status, a.Header.Get("Location"))
		}
	}
	// The role is asked again behind the password.
	v.as("j.hale")
	v.post("/reauth", url.Values{"to": {"/settings/users/new"}, "from": {"/"}, "pw": {demo.Password}, "kept.name": {"x"}}).has(t, 403)
	// A form with a secret is not carried through a page.
	v.as("m.okafor")
	v.w.AgeProof()
	a = v.send("POST", "/settings/api/tokens/new", strings.NewReader("name=x&private_key=abc"), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin", "Referer": "https://console.example.com/settings/api/tokens/new"})
	if a.Status != 303 || a.Header.Get("Location") != "/reauth?next=%2Fsettings%2Fapi%2Ftokens%2Fnew" || strings.Contains(a.Body, "abc") {
		t.Errorf("a form with a key: %d %s", a.Status, a.Header.Get("Location"))
	}
}

// dangerous are the forms of this area that need a fresh password. The list stands here once more, so
// that nobody takes one out by chance.
var dangerous = []string{"POST /settings/users/new", "POST /settings/users/{id}", "POST /settings/users/{id}/reset-password", "POST /settings/users/{id}/reset-totp", "POST /settings/users/{id}/delete", "POST /settings/api/tokens/new", "POST /settings/api/screens/new", "POST /settings/content/tests/new",
	"POST /settings/logins/new", "POST /settings/logins/{id}/delete", "POST /settings/logins/host-keys/{id}/change", "POST /credentials/generate", "POST /account/totp/disable", "POST /account/totp/recovery-codes"}

// TestEveryDangerousStepNeedsThePassword: each of them asks, names what it is about to do, and does
// nothing before.
func TestEveryDangerousStepNeedsThePassword(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	for _, r := range v.s.routes {
		if r.API() || !r.Proof {
			continue
		}
		if !slices.Contains(dangerous, r.name()) {
			t.Errorf("%s needs the password and is not in the list of this test", r.name())
		}
		if words := proofWords[r.name()]; words[0] == "" || words[1] == "" {
			t.Errorf("%s does not say what it is about to do", r.name())
		}
	}
	for _, name := range dangerous {
		if !slices.ContainsFunc(v.s.routes, func(r Route) bool { return r.name() == name && r.Proof }) {
			t.Errorf("%s does not ask for the password", name)
			continue
		}
		v.w.AgeProof()
		before := len(v.audit(t))
		path := strings.ReplaceAll(strings.TrimPrefix(name, "POST "), "{id}", demo.ID("user", "j.hale"))
		a := v.post(path, url.Values{"name": {"x"}}).has(t, 403, "Your password again")
		v.checkPage(a)
		if after := len(v.audit(t)); after != before {
			t.Errorf("%s has changed something before the password", name)
		}
	}
}

func TestErrorPages(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get("/settings/audit").has(t, 403, "Your role does not allow this", "It needs the role admin or auditor.", "An administrator can change it: M. Okafor and T. Brandt.", "Dashboard")
	a.hasNot(t, "For support")
	v.checkPage(a)
	v.get("/reports/new").has(t, 403, "It needs the role operator.")
	v.post("/reports", nil).has(t, 403, "Your role does not allow this")
	a = v.get("/reports/"+demo.ID("report", "x")).has(t, 404, "This page is not there", "The address is wrong, or it was deleted.", "Vulnerabilities", "Machines")
	v.checkPage(a)
	v.checkPage(v.get("/vulnerabilities?sev=x").has(t, 400, "This cannot be read", "For support: "))
}

func TestWhatWasRefused(t *testing.T) {
	for route, want := range map[string]string{"POST /host-keys/{id}/approve-changed": "Accept a changed host key", "GET /settings/audit": "The audit log", "POST /exceptions": "A change of the exceptions",
		"PATCH /api/v1/findings": "The API", "POST /settings/users": "Add a person", "GET /nothing": "A page"} {
		if got := askedFor(route); got != want {
			t.Errorf("%s is called %q, want %q", route, got, want)
		}
	}
	visit(t, demo.Options{}, "m.okafor").get("/settings/audit").has(t, 200, "Accept a changed host key", "Needs the role admin. POST /host-keys/{id}/approve-changed")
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
				if p := routes[i].Pattern; routes[i].Method == get && (p == "/vulnerabilities" || p == "/reports") {
					routes[i].Handler = slow
				}
			}
			return routes
		}
	})
	for path, want := range map[string][]string{
		"/vulnerabilities":     {"This takes too long", "A filter makes it shorter.", "Try again"},
		"/vulnerabilities?q=x": {"This takes too long", "Nothing was changed.", `href="/vulnerabilities?q=x"`},
		"/reports":             {"This takes too long", "Nothing was changed.", "Try again"},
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
		if file := strings.Contains(r.Pattern, "export") || strings.Contains(r.Pattern, "/files/"); r.limited() && (file || r.Method != get) {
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
		body := v.get("/vulnerabilities").Body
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
	v.get("/nothing/here").has(t, 404, "This page is not there", "Dashboard", "Vulnerabilities")
	v.as("")
	v.get("/nothing/here").has(t, 404, "This page is not there").hasNot(t, "Vulnerabilities")
}

func TestLiveRequestsOfAPage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	path := "/vulnerabilities"
	auth := &watchAuth{Auth: v.s.opts.Services.Auth}
	v.s.opts.Services.Auth = auth
	v.get(path)
	v.send("GET", path, nil, map[string]string{"Provaset-Live": "1"})
	if !slices.Equal(auth.extended, []bool{true, false}) {
		t.Errorf("sessions were extended %v, a request that a page makes on its own must not do that", auth.extended)
	}
	// A form with that header is still a form.
	v.send("POST", "/account/appearance", strings.NewReader("mode=dark"), map[string]string{"Provaset-Live": "1", "Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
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

// TestWhatTheRightPasswordLearns: who has the right password reads what is wrong with the account.
// "Name or password is wrong" would send them round in circles.
func TestWhatTheRightPasswordLearns(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.post("/settings/users/"+demo.ID("user", "j.hale"), url.Values{"do": {"disable"}}).has(t, 200)
	v.as("")
	a := v.post("/login", url.Values{"name": {"j.hale"}, "pw": {demo.Password}}).has(t, 401, "This account is disabled. An administrator can enable it again.")
	a.hasNot(t, "Name or password is wrong")
	v.checkPage(a)
	v.post("/login", url.Values{"name": {"j.hale"}, "pw": {"another one"}}).has(t, 401, "Name or password is wrong").hasNot(t, "disabled")
}

// TestDeployedPages: on a console from compose.yaml nobody has a script, so no page names one.
func TestDeployedPages(t *testing.T) {
	for _, x := range []struct {
		size demo.Options
		who  string
		path string
		says string
	}{
		{demo.Options{Size: demo.Unclaimed}, "", "/setup", "The token stands at the end of the log of the container console"},
		{demo.Options{}, "", "/login", "reset-password NAME"},
		{demo.Options{}, "m.okafor", "/settings/about", "Last backup"},
		{demo.Options{}, "m.okafor", "/settings/notifications", ""},
		{demo.Options{}, "m.okafor", "/settings/discovery", ""},
	} {
		v := visit(t, x.size, x.who)
		v.s.opts.Deployed = true
		a := v.get(x.path).has(t, 200, x.says)
		v.checkPage(a)
		if strings.Contains(a.Body, "scripts/") || strings.Contains(a.Body, "configuration file") {
			t.Errorf("%s names a script or a file that nobody has there", x.path)
		}
	}
}
