package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/qr"
)

// Tests of the pages about reports, settings, the account and the sign-in.

func reportNamed(title, day, owner string) string {
	return "/reports/" + demo.ID("report", title+day+"/"+owner)
}

// officePages are the pages of this area by the role that they need.
func officePages() map[string][]string {
	at := func(area, kind, name string) string { return area + demo.ID(kind, name) }
	return map[string][]string{
		"l.costa": {"/reports", "/reports?q=summary&type=executive&covers=all&since=30&by=planned", "/reports?q=nothing-has-this-name", "/reports?columns=type&columns=kept&columns=pages&columns=brand", "/reports?by=s.iyer", "/reports?since=year&by=j.hale", "/settings/content", "/account", "/reauth", "/reauth?next=/findings",
			reportNamed("What to install, and where", "2026-12-25", ""), reportNamed("Findings of the web machines", "2026-12-25", ""), reportNamed("Everything about the edge machines", "2026-12-23", ""), reportNamed("Evidence for the last 13 weeks", "2026-12-25", ""), reportNamed("Fixes by owner", "2026-12-21", "Web"), reportNamed("Vulnerability summary for management", "2026-12-25", "")},
		"j.hale": {"/reports/new", "/reports/new?type=technical", "/reports/new?type=remediation&scope=each&when=plan", "/reports/new?type=changes&period=dates&from=2026-12-01&to=2026-12-20", "/reports/new?type=closed", "/reports/new?type=targets", "/reports/new?type=accepted", "/reports/new?type=coverage", "/reports/new?type=evidence", "/reports/new?tag=web",
			"/reports/new?template=" + demo.ID("template", "Board, one page"), "/reports/new?plan=" + demo.ID("plan", "Fixes by owner"), "/reports/new?plan=" + demo.ID("plan", "Evidence of the quarter"), "/reports/new?plan=" + demo.ID("plan", "Legacy machines"),
			"/reports/templates", "/reports/brands", "/reports/templates/new", "/reports/templates/new?from=evidence", at("/reports/templates/", "template", "Fixes for an owner"), at("/reports/templates/", "template", "Monthly report to customers"), "/reports/brands/new", at("/reports/brands/", "brand", "Fennmark"), at("/reports/brands/", "brand", "Oriel IT services"),
			"/reports/plans", at("/reports/plans/", "plan", "Fixes by owner"), at("/reports/plans/", "plan", "Summary for management"), at("/reports/plans/", "plan", "Legacy machines"), at("/reports/plans/", "plan", "Evidence of the quarter")},
		"m.okafor": {"/settings/users", "/settings/users?limit=3", "/settings/users/new", at("/settings/users/", "user", "j.hale"), at("/settings/users/", "user", "m.okafor"), at("/settings/users/", "user", "d.park"), at("/settings/users/", "user", "k.novak"), "/settings/tokens", "/settings/due-dates", "/settings/reports", "/settings/notifications", "/settings/notifications/new?kind=smtp", "/settings/notifications/new?kind=webhook",
			at("/settings/notifications/", "destination", "Operations chat"), at("/settings/notifications/", "destination", "Mail to operations"), at("/settings/notifications/", "destination", "Mail to operations") + "?when=all&dstate=failed",
			"/settings/audit", "/settings/audit?when=any&limit=10", "/settings/audit?who=token", "/settings/audit?who=t.brandt&q=vault-01&when=two&since=2026-12-24&until=2026-12-25", "/settings/audit?area=sign_in&out=failed&ip=10.10.4.9&when=30"},
	}
}

// TestOfficePages opens every page of the area in every estate, two of them
// with hostile text, and holds it to the rules of all pages.
func TestOfficePages(t *testing.T) {
	for _, opts := range []demo.Options{{Size: demo.Empty}, {Size: demo.Small}, {Size: demo.Usual}, {Size: demo.Usual, Stale: true}, {Size: demo.Large}, {Size: demo.Usual, Hostile: true}, {Size: demo.Large, Hostile: true}} {
		t.Run(fmt.Sprintf("%s hostile=%v stale=%v", opts.Size, opts.Hostile, opts.Stale), func(t *testing.T) {
			v := visit(t, opts, "l.costa")
			names := []string{"l.costa", "j.hale", "m.okafor"} // each may do what those before may
			pages := officePages()
			for i, needs := range names {
				for _, path := range pages[needs] {
					for k, name := range names {
						if k > i && opts.Size != demo.Usual {
							continue // once is enough
						}
						v.as(name)
						a := v.get(path)
						sparse := opts.Size != demo.Usual && opts.Size != demo.Large
						switch {
						case k < i && a.Status == 403, k >= i && a.Status == 200, k >= i && sparse && a.Status == 404:
						default:
							t.Errorf("%s as %s: status %d\n%.300s", path, name, a.Status, a.text())
						}
						v.checkPage(a)
						if raw := rawHostile(a.Body); raw != "" {
							t.Errorf("%s has the raw text %q", path, raw)
						}
					}
				}
			}
		})
	}
}

// typed is what a field holds. It stays as somebody typed it, or a form that is
// saved without a change would change it.
var typed = regexp.MustCompile(`(?s)\svalue="[^"]*"|<textarea.*?</textarea>`)

// rawHostile returns a part of the hostile text that stands in a page as it is.
func rawHostile(body string) string {
	body = typed.ReplaceAllString(body, "")
	for _, raw := range []string{"<script>alert", "<img src=x", "\u202e", "\x1b", `href="javascript`} {
		if strings.Contains(body, raw) {
			return raw
		}
	}
	return ""
}

// TestHostileOffice makes sure that hostile text reaches these pages at all.
func TestHostileOffice(t *testing.T) {
	v := visit(t, demo.Options{Hostile: true}, "m.okafor")
	for _, path := range []string{"/reports", "/settings/audit?when=any", "/settings/users", "/settings/notifications", "/reports/plans", "/reports/templates", "/settings/tokens"} {
		a := v.get(path)
		a.Body = typed.ReplaceAllString(a.Body, "")
		if !strings.Contains(a.Body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s has no hostile text", path)
		}
	}
}

// ---------- sign-in ----------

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
	if a.Header.Get("Location") != "" || !strings.Contains(a.Body, `value="j.hale"`) || strings.Contains(a.Body, "wrong password") {
		t.Error("the name must stay, and the password must not come back")
	}
	// An unknown name gets the same answer.
	v.post("/login", url.Values{"name": {"nobody"}, "pw": {"x"}}).has(t, 401, "The user name or the password is wrong. Try again in 4 seconds.")

	next := url.Values{"next": {"/findings?kev=true"}}
	in := url.Values{"name": {"j.hale"}, "pw": {demo.Password}, "next": next["next"]}
	v.checkPage(v.post("/login", in).has(t, 200, "Enter your one-time code", "Signing in as j.hale. The password was right."))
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
	if a := v.post("/login/code", code("rec", "wrong")); !strings.Contains(a.Body, "<details open>") {
		t.Error("the form for the recovery code is closed after a mistake in it")
	}
	v.post("/login/code", code("otp", demo.Code)).has(t, 200, "Findings", "Known exploited")

	// Signing out, and a session that ends.
	v.post("/logout", nil).has(t, 200, "You are signed out.")
	v.as("j.hale")
	v.w.EndSessions()
	a = v.get("/findings?kev=true")
	if a.Header.Get("Location") != "/login?ended=1&next=%2Ffindings%3Fkev%3Dtrue" {
		t.Errorf("the end of a session leads to %s", a.Header.Get("Location"))
	}
	v.checkPage(v.get(a.Header.Get("Location")).has(t, 200, "Your session has ended.", "All findings", "The filter", "Sign in as somebody else"))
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

func TestAccount(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/account").has(t, 200, "Signed in as j.hale with the role operator", "10 of 10 recovery codes are left", "Safari on iPhone", "this one", "Sign out everywhere, here too")
	v.post("/account/password", url.Values{"old": {"wrong"}, "new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 400, "This is not your password. Nothing was changed.")
	v.post("/account/password", url.Values{"old": {demo.Password}, "new": {"a better sentence"}, "rep": {"another one"}}).has(t, 400, "This is not the same password as above.")
	other := regexp.MustCompile(`name="session" value="([a-z2-7]+)"`)
	id := other.FindStringSubmatch(v.get("/account").Body)
	if id == nil {
		t.Fatal("no other session can be ended")
	}
	v.post("/account/sessions/end", url.Values{"session": {id[1]}}).has(t, 200, "The session was ended.")
	v.post("/account/sessions/end", url.Values{"session": {id[1]}}).has(t, 404)
	v.post("/account/password", url.Values{"old": {demo.Password}, "new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 200, "Your password was changed.").hasNot(t, "Safari on iPhone")
	v.post("/account/sessions/end", url.Values{"do": {"all"}}).has(t, 200, "You are signed out everywhere.")
	if a := v.get("/account"); a.Status != 303 {
		t.Errorf("after signing out everywhere the account answers %d", a.Status)
	}
}

func TestOneTimeCodes(t *testing.T) {
	v := visit(t, demo.Options{}, "s.iyer")
	v.get("/account").has(t, 200, "Off. Whoever knows your password can sign in as you, start scans and accept risks.")
	a := v.post("/account/totp", nil)
	a.has(t, 200, "Set up the one-time code", "QZ7M 4KXN")
	v.checkPage(a)
	path := regexp.MustCompile(`<path stroke="#000" d="(M[0-9Mhm .]+)"/>`).FindStringSubmatch(a.Body)
	if path == nil {
		t.Fatal("the page has no QR code")
	}
	if a := v.post("/account/totp/confirm", url.Values{"otp": {"999999"}}); !strings.Contains(a.Body, path[1]) || a.Status != 400 {
		t.Errorf("a wrong code: status %d, and the same picture has to stay", a.Status)
	}
	a = v.post("/account/totp/confirm", url.Values{"otp": {demo.Code}})
	a.has(t, 200, "The one-time code is on. Save these ten codes.")
	v.checkPage(a)
	codes := regexp.MustCompile(`name="shown" value="([^"]+)"`).FindAllStringSubmatch(a.Body, -1)
	if len(codes) != 10 {
		t.Fatalf("%d codes", len(codes))
	}
	form := url.Values{}
	for _, c := range codes {
		form.Add("shown", c[1])
	}
	file := v.post("/account/totp/codes-file", form)
	if file.Header.Get("Content-Disposition") != `attachment; filename="provaset-recovery-codes.txt"` || !strings.Contains(file.Body, codes[9][1]) || file.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("the file: %v\n%s", file.Header, file.Body)
	}
	v.post("/account/totp/codes-file", url.Values{"shown": {"<script>"}}).has(t, 400)

	// Switching it off asks for the password when the last proof is old, and
	// then does it.
	v.w.AgeProof()
	a = v.post("/account/totp/disable", nil)
	a.has(t, 403, "Enter your password again", "Switch your one-time code off", "Confirm and switch it off")
	v.checkPage(a)
	v.post("/reauth", url.Values{"to": {"/account/totp/disable"}, "from": {"/account"}, "pw": {"wrong"}}).has(t, 400, "This is not your password. Nothing was changed.", "Confirm and switch it off")
	v.post("/reauth", url.Values{"to": {"/account/totp/disable"}, "from": {"/account"}, "pw": {demo.Password}}).has(t, 200, "The one-time code is off.")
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

// ---------- the password again ----------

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
	v.post("/reauth", kept).has(t, 200, "N. <b>New</b> was added.", "Operator, viewer", "one-time-")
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

// ---------- users and tokens ----------

func TestUsers(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/users").has(t, 200, "10 people, 9 can sign in. 2 of them are admins.", "Reviewer, viewer", "Has not signed in yet", "Approve a detection")
	a := v.post("/settings/users", url.Values{"name": {"a b"}, "dn": {""}})
	a.has(t, 400, "No user was added. 3 fields need a look: the sign-in name, the name in reports and the roles.", "Choose at least one role.")
	v.post("/settings/users", url.Values{"name": {"j.hale"}, "dn": {"Another"}, "role": {"viewer"}}).has(t, 400, "There is a user with this name already.")
	v.post("/settings/users", url.Values{"name": {"x.y"}, "dn": {"X"}, "role": {"root"}}).has(t, 400)
	hale, okafor := "/settings/users/"+demo.ID("user", "j.hale"), "/settings/users/"+demo.ID("user", "m.okafor")
	v.get(hale).has(t, 200, "3 of 10", "Monitoring", "Firefox on Linux", "Asked for a report")
	v.post(hale, url.Values{"dn": {"J. Hale"}, "role": {"viewer"}}).has(t, 200, "The changes are saved.", "Viewer")
	v.post(hale, url.Values{"dn": {""}, "role": {"viewer"}}).has(t, 400, "1 field needs a look: the name in reports.")
	v.post(hale, url.Values{"do": {"disable"}}).has(t, 200, "The account is disabled.", "Enable")
	v.post(hale+"/reset-password", nil).has(t, 200, "J. Hale has a new password.", "one-time-", "Once, until 27 December, 07:40 UTC")
	v.post(hale+"/reset-totp", nil).has(t, 200, "The one-time code of J. Hale is off.")

	// The last admin stays.
	v.post("/settings/users/"+demo.ID("user", "t.brandt"), url.Values{"do": {"disable"}}).has(t, 200)
	for _, form := range []url.Values{{"do": {"disable"}}, {"dn": {"M. Okafor"}, "role": {"viewer"}}} {
		v.post(okafor, form).has(t, 409, "Nothing was changed.", "M. Okafor is the last admin who can sign in.")
	}
	v.post(okafor+"/delete", nil).has(t, 409, "M. Okafor is the last admin")
	v.post(okafor+"/sessions", nil).has(t, 400)
	v.post(hale+"/delete", nil).has(t, 200, "The account of J. Hale is deleted.")
	v.get(hale).has(t, 404)
	v.as("s.iyer")
	v.post("/settings/users", url.Values{"name": {"x"}}).has(t, 403)
}

func TestTokens(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/tokens").has(t, 200, "4 programs can use the API. One token ends in 9 days.", "3 Jan 2027, in 9 days", "Revoked on 1 Dec", "Today, 05:30 from 10.10.0.88")
	v.post("/settings/tokens", url.Values{"name": {""}, "role": {"reviewer"}, "ends": {"90"}}).has(t, 400, "No token was made. 2 fields need a look: the name and the role.")
	a := v.post("/settings/tokens", url.Values{"name": {"Dash <i>"}, "role": {"viewer"}, "ends": {"30"}})
	a.has(t, 200, "The token Dash <i> was made.", "curl -H", "https://console.example.com/api/v1/findings?verdict=exposed", "24 January 2027")
	v.checkPage(a)
	v.post("/settings/tokens/"+demo.ID("token", "Monitoring")+"/revoke", nil).has(t, 200, "The token is revoked.", "Revoked on 25 Dec")
	v.post("/settings/tokens/"+demo.ID("token", "Monitoring")+"/revoke", nil).has(t, 409)
	visit(t, demo.Options{Size: demo.Small}, "m.okafor").get("/settings/tokens").has(t, 200, "No program uses the API.")
}

// ---------- content, due dates, messages, audit log ----------

func TestContentPage(t *testing.T) {
	v := visit(t, demo.Options{Stale: true}, "j.hale")
	v.get("/settings/content").has(t, 200, "The content is 9 days old. New flaws are not found until this works again.", "What went wrong", "no such host", "curl -I https://content.", "Versions 39 to 42", "4 findings were retired, not closed", "When it is older than 30 days, then no scan starts")
	v.post("/settings/content/pull", nil).has(t, 200, "Version 42 is still the newest.").hasNot(t, "What went wrong")
	v.as("l.costa")
	v.get("/settings/content").has(t, 200, "Detection content").hasNot(t, "Get new content now")
	v.post("/settings/content/pull", nil).has(t, 403)

	// A line for each kind of version data, and the one that the content does not have is the clearest of them.
	v = visit(t, demo.Options{Size: demo.Large}, "j.hale")
	v.get("/settings/content").has(t, 200, "What is missing here is compared on no machine", "Windows and the products of Microsoft", "46 files, 331,770 statements", "402 of 1,867", "Network devices and virtualisation", "Nothing")
}

func TestDueDates(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/due-dates").has(t, 200, "Show what it changes", "Since 14 September 2026", "M. Okafor", "180 days")
	form := url.Values{"kev-all": {"14"}, "critical-all": {"15"}, "high-all": {"30"}, "high-net": {"14"}, "medium-all": {"90"}, "medium-net": {"30"}, "low-all": {"180"}, "do": {"preview"}}
	v.get("/settings/due-dates")
	a := v.post("/settings/due-dates", form)
	a.has(t, 200, "Not saved yet.", "would get an earlier date", "Late today:", "Save as version 2", "Discard", "What it changes")
	v.checkPage(a)
	if !strings.Contains(a.Body, `name="high-net" type="number" min="1" max="3650" value="14"`) {
		t.Error("the preview lost what was typed")
	}
	form.Set("high-net", "soon")
	form.Set("low-imp", "0")
	v.post("/settings/due-dates", form).has(t, 400, "2 fields need a look: High, reachable from the internet and Low, important machines.")
	v.post("/settings/due-dates", url.Values{"do": {"save"}}).has(t, 400, "Add at least one rule")
	form.Set("high-net", "14")
	form.Del("low-imp")
	form.Set("do", "save")
	v.post("/settings/due-dates", form).has(t, 200, "Version 2 is in force.", "internet 14", "14 September 2026 to 25 December 2026")
	v.post("/settings/due-dates", url.Values{"do": {"off"}}).has(t, 200, "The due dates are switched off.", "Off. No finding has a due date, so none can be late.", "Switch the due dates on", "exposed findings get a due date")

	// Rules that somebody has set through the API and that the matrix cannot
	// show are named, not lost in silence.
	if a := v.json("POST", "/api/v1/targets", `{"rules":[{"name":"Edge","days":3,"reachable":["yes"]}]}`, nil); a.Status != 200 {
		t.Fatalf("the API: %d %s", a.Status, a.Body)
	}
	v.get("/settings/due-dates").has(t, 200, "The policy in force has rules that this page cannot show. Edge (3 days).")
}

func TestNotifications(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/notifications").has(t, 200, "3 destinations. 1 of them does not accept messages now.", "Failing since today, 05:13", "Who hears what", "Access reduced", "fennmark.example")
	chat, mail := "/settings/notifications/"+demo.ID("destination", "Operations chat"), "/settings/notifications/"+demo.ID("destination", "Mail to operations")
	v.get(chat).has(t, 200, "1 of 3", "This destination does not accept messages since today, 05:13 UTC.", "403 Forbidden", "The secret on the other side may have been changed.", "3 messages wait, the next try is at 08:20 UTC.", "Provaset-Signature")
	v.get(mail+"?when=all").has(t, 200, "Given up after 12 tries", "550 5.1.1 User unknown", "Send again")
	v.post(chat+"/test", nil).has(t, 200, "The test message arrived. The answer was 200 OK after 0.2 seconds. The 3 messages that waited are sent now too.")
	delivery := regexp.MustCompile(`name="delivery" value="([a-z2-7]+)"`).FindStringSubmatch(v.get(mail + "?when=all").Body)
	if delivery == nil {
		t.Fatal("no message can be sent again")
	}
	v.post(mail+"/resend", url.Values{"delivery": {delivery[1]}}).has(t, 200, "The message is sent again.")

	// Mistakes in every field at once, and no secret comes back.
	a := v.post("/settings/notifications", url.Values{"kind": {"smtp"}, "name": {""}, "srv": {"mail.example.com"}, "port": {"99999"}, "from": {"x"}, "to": {""}, "usr": {"u"}, "pw": {"hunter2 hunter2"}})
	a.has(t, 400, "Nothing was saved.", "The port is a number from 1 to 65535.")
	a = v.post("/settings/notifications", url.Values{"kind": {"smtp"}, "name": {""}, "srv": {"mail.example.com"}, "port": {"465"}, "from": {"x"}, "to": {"a@example.com, b"}, "usr": {"u"}, "pw": {"hunter2 hunter2"}, "event-scan-failed": {"daily"}})
	a.has(t, 400, "3 fields need a look: the name, the sender and the recipients.", "b is no mail address.")
	if strings.Contains(a.Body, "hunter2") || !strings.Contains(a.Body, `<option value="daily" selected>`) {
		t.Error("the password is on the page, or the choice of an event is lost")
	}
	v.checkPage(a)
	v.post("/settings/notifications", url.Values{"kind": {"webhook"}, "name": {"Pager"}, "url": {"http://example.com"}, "sec": {"short"}}).has(t, 400, "2 fields need a look: the address and the secret.")
	v.post("/settings/notifications", url.Values{"kind": {"webhook"}, "name": {"Pager"}, "url": {"https://pager.example.com/x"}, "sec": {"a long shared secret"}, "event-scan-failed": {"now"}}).has(t, 200, "Pager is added.", "Send a test message")
	v.post("/settings/notifications", url.Values{"kind": {"fax"}}).has(t, 400)
	// Without a network for messages nothing is sent, and the page says it.
	v.get("/settings/notifications").hasNot(t, "Notifications are switched off.")
	v.s.opts.NotificationsOff = true
	a = v.get("/settings/notifications").has(t, 200, "Notifications are switched off.", "network.notification_networks")
	v.checkPage(a)
	v.s.opts.NotificationsOff = false
	v.post(chat, url.Values{"do": {"off"}}).has(t, 200, "Operations chat is switched off.", "Switch on")
	v.post(chat, url.Values{"do": {"delete"}}).has(t, 200, "Operations chat is deleted.")

	v.post("/settings/notifications", url.Values{"do": {"daily"}, "at": {"7 o'clock"}, "zone": {"Mars/Olympus"}}).has(t, 400, "2 fields need a look: the time and the time zone.")
	v.post("/settings/notifications", url.Values{"do": {"daily"}, "at": {"06:45"}, "zone": {"Europe/Lisbon"}}).has(t, 200, "The daily summary goes out at 06:45, Europe/Lisbon.")
	v.post("/settings/reports", url.Values{"dom": {"fennmark.example, not a domain"}}).has(t, 400, "1 field needs a look: the domains.")
	v.post("/settings/reports", url.Values{"dom": {"Fennmark.example, @oriel.example"}}).has(t, 200, "Reports can go as a file to fennmark.example, oriel.example.")
	visit(t, demo.Options{Size: demo.Small}, "m.okafor").get("/settings/notifications").has(t, 200, "Nobody gets a message.")
}

func TestAuditLog(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/audit").has(t, 200, "Today, 25 December", "Yesterday, 24 December", "Nobody signed in", "Token Ticket sync", "Refused", "With password and one-time code")
	v.get("/settings/audit?who=token").has(t, 200, "1 entry", "Who: A token").hasNot(t, "Nobody signed in198")
	v.get("/settings/audit?who=t.brandt&q=vault-01&when=two&since=2026-12-24&until=2026-12-25").has(t, 200, "0 entries match", "Nothing in this time fits the filters.")
	v.get("/settings/audit?who=t.brandt&when=today").has(t, 200, "At another time there is one entry that fits.", "The same, any time (1)")
	for _, bad := range []string{"who=nobody-here", "area=x", "out=x", "when=x", "nonsense=1", "when=two&since=x", "when=two&since=2026-12-25&until=2026-12-01"} {
		v.get("/settings/audit?"+bad).has(t, 400)
	}
	if a := v.get("/settings/audit?filter=form&q=&who=token&area=&out=&when=&since=&until=&ip="); a.Header.Get("Location") != "/settings/audit?who=token" {
		t.Errorf("the filter leads to %s", a.Header.Get("Location"))
	}
	a := v.get("/settings/audit/export?area=sign_in&when=any&format=csv")
	if a.Status != 200 || a.Header.Get("Content-Type") != "text/csv; charset=utf-8" || !strings.Contains(a.Body, "auth.login") || strings.Contains(a.Body, "scan.start") {
		t.Errorf("the CSV: %d %v %.200s", a.Status, a.Header, a.Body)
	}
	var list []core.AuditEntry
	if a := v.get("/settings/audit/export?format=json&when=any"); json.Unmarshal([]byte(a.Body), &list) != nil || len(list) < 20 {
		t.Errorf("the JSON has %d entries", len(list))
	}
	v.get("/settings/audit").has(t, 200, "Exported the audit log")
	v.get("/settings/audit/export?format=exe").has(t, 400)
}

// ---------- reports ----------

func TestReportList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/reports")
	a.has(t, 200, "15 reports the newest first", "Being made, step 2 of 4", "Failed. See why", "6 owners, 6 reports", "Open the 6 reports", "The report Fixes by owner did not reach Workplace on 21 December.", "28 Dec Fixes by owner", "4 planned")
	run := regexp.MustCompile(`value="(run-\d+)"`).FindStringSubmatch(a.Body)
	if run == nil {
		t.Fatal("the run cannot be selected")
	}
	v.get("/reports?run="+strings.TrimPrefix(run[1], "run-")).has(t, 200, "6 reports the newest first", "Machines of Web")
	v.get("/reports?type=executive&by=planned").has(t, 200, "1 report the newest first", "Type: Executive summary", "Made by: Planned")
	v.get("/reports?q=no-such-title").has(t, 200, "No report fits these filters.")
	for _, bad := range []string{"type=x", "covers=x", "since=x", "run=x", "plan=x", "nonsense=1"} {
		v.get("/reports?"+bad).has(t, 400)
	}

	// One archive with every file of a selection. The names in it are made by
	// the console and never by a title.
	summary := strings.TrimPrefix(reportNamed("Vulnerability summary for management", "2026-12-25", ""), "/reports/")
	a = v.post("/reports/selection", url.Values{"do": {"zip"}, "report": {summary, run[1]}})
	z, err := zip.NewReader(strings.NewReader(a.Body), int64(len(a.Body)))
	if err != nil || a.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("the archive: %v %v", err, a.Header)
	}
	if len(z.File) != 2+6*3 {
		t.Errorf("the archive has %d files", len(z.File))
	}
	for _, f := range z.File {
		if !regexp.MustCompile(`^2026-12-\d\d-[a-z]+-[a-z2-7]{8}/provaset-[a-z]+-[0-9-]+\.[a-z]+$`).MatchString(f.Name) {
			t.Errorf("a file is called %q", f.Name)
		}
	}
	v.post("/reports/selection", url.Values{"do": {"zip"}}).has(t, 200, "Nothing is selected.")
	v.post("/reports/selection", url.Values{"do": {"keep"}, "report": {summary}}).has(t, 200, "1 report is kept without end.")
	v.post("/reports/selection", url.Values{"do": {"delete"}, "report": {summary, run[1]}, "list": {"type=remediation"}}).has(t, 200, "7 reports were deleted.")
	v.post("/reports/selection", url.Values{"do": {"delete"}, "report": {"../x"}}).has(t, 400)
	v.as("l.costa")
	v.post("/reports/selection", url.Values{"do": {"delete"}, "report": {summary}}).has(t, 403)
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get("/reports").has(t, 200, "There is no report yet.", "Good first reports")
}

func TestReport(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	plan := reportNamed("What to install, and where", "2026-12-25", "")
	v.get(plan).has(t, 200, "16 updates close", "4 of the exposed ones are known exploited.", "Handing over. 4 pages, A4", "Since it was made nothing was scanned again", "Earlier ones", "What changed since", "What is in it", "Nobody got this report from Provaset.")
	v.get(reportNamed("Evidence for the last 13 weeks", "2026-12-25", "")).has(t, 200, "File in the ZIP", "manifest.json", "sha256sum findings.csv", "Without end", "Let it go at its time")
	v.get(reportNamed("Everything about the edge machines", "2026-12-23", "")).has(t, 200, "This report was not made.", "Make it again", "What to do")
	v.get(reportNamed("Fixes by owner", "2026-12-21", "Workplace")).has(t, 200, "Given up after 12 tries", "550 5.1.1 User unknown", "Machines of Workplace")
	for _, format := range []string{"html", "pdf", "csv"} {
		a := v.get(plan + "/files/" + format)
		if a.Status != 200 || a.Header.Get("Content-Type") != core.ReportFormat(format).ContentType() || !strings.HasPrefix(a.Header.Get("Content-Disposition"), `attachment; filename="provaset-remediation-2026-12-25.`) || a.Header.Get("Content-Security-Policy") != contentSecurityPolicy {
			t.Errorf("%s: %d %v", format, a.Status, a.Header)
		}
	}
	v.get(plan+"/files/exe").has(t, 404)
	v.post(plan, url.Values{"action": {"keep"}}).has(t, 200, "This report is kept without end.")
	v.post(plan, url.Values{"action": {"release"}}).has(t, 200, "removed when its time is over")
	v.post(plan, url.Values{"action": {"nonsense"}}).has(t, 400)
	v.post(reportNamed("Everything about the edge machines", "2026-12-23", ""), url.Values{"action": {"again"}}).has(t, 200, "being made", "Freeze the data")
	v.post(reportNamed("Findings of the web machines", "2026-12-25", ""), url.Values{"action": {"cancel"}}).has(t, 200, "Findings of the web machines was cancelled.")
	v.as("l.costa")
	v.get(plan).has(t, 200, "Download the report").hasNot(t, "Keep without end", "Make it again")
	v.post(plan, url.Values{"action": {"delete"}}).has(t, 403)
}

// TestReportProgress follows a report from the form to its files.
func TestReportProgress(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.send("POST", "/reports", strings.NewReader(reportForm(nil).Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
	to := a.Header.Get("Location")
	if a.Status != 303 || !strings.HasPrefix(to, "/reports/") {
		t.Fatalf("%d %s\n%s", a.Status, to, a.text())
	}
	a = v.get(to).has(t, 200, "This report", "being made", "Cancel the report")
	if !strings.Contains(a.Body, `id="state" data-poll`) || !strings.Contains(a.Body, `id="steps" data-poll`) {
		t.Error("the page does not ask for itself again")
	}
	for range 10 {
		a = v.get(to)
	}
	a.has(t, 200, "Download the report", "A summary")
	if strings.Contains(a.Body, "data-poll") {
		t.Error("the page of a finished report still asks")
	}
	// The question that the page asks by itself ends with a sentence.
	a = v.send("GET", to, nil, map[string]string{"Provaset-Live": "1"})
	a.has(t, 200, "The report is ready. Open the report", "Done")
	if strings.Contains(a.Body, "data-poll") || !strings.Contains(a.Body, `id="state" role="status"`) || !strings.Contains(a.Body, `id="steps"`) {
		t.Error("the last answer to the page has not both parts, or it goes on asking")
	}
	v.checkPage(a)
	failed := reportNamed("Everything about the edge machines", "2026-12-23", "")
	v.send("GET", failed, nil, map[string]string{"Provaset-Live": "1"}).has(t, 200, "This report was not made. See why")
}

// reportForm is the form of a new report as a browser sends it, with changes.
func reportForm(change url.Values) url.Values {
	v := url.Values{"type": {"executive"}, "shown": {"executive"}, "order": {"answer,first_actions,trend,period_flow,targets_short,by_group,not_checked_short"}, "section": {"answer", "trend"}, "scope": {"all"}, "period": {"30"}, "title": {"A summary"}, "zone": {"Europe/Berlin"}, "size": {"a4"},
		"format": {"html", "pdf"}, "when": {"now"}, "every": {"week"}, "day": {"1"}, "mday": {"1"}, "time": {"07:30"}, "dest": {nobody}, "send": {"link"}, "accepted": {"1"}}
	for k, x := range change {
		v[k] = x
	}
	return v
}

func TestReportForm(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/reports/new")
	a.has(t, 200, "from one of 3 templates", "16 findings are exposed on 14 of 41 machines.", "50 open, 1 accepted", "6 machines were not checked", "What this report cannot tell", "Fennmark", "An admin has allowed this for fennmark.example")
	draft := regexp.MustCompile(`href="(/reports/draft\?[^"]+)"`).FindStringSubmatch(a.Body)
	if draft == nil {
		t.Fatal("the pages cannot be looked at before")
	}
	if d := v.get(strings.ReplaceAll(draft[1], "&amp;", "&")); d.Status != 200 || d.Header.Get("Content-Disposition") != `attachment; filename="provaset-draft-executive.html"` {
		t.Errorf("the draft: %d %v", d.Status, d.Header)
	}

	// Without a script: the arrows, another type, the preview.
	a = v.post("/reports", reportForm(url.Values{"down": {"answer"}}))
	a.has(t, 200, "New report")
	if !strings.Contains(a.Body, `name="order" value="first_actions,answer,trend,period_flow,targets_short,by_group,not_checked_short"`) || strings.Count(a.Body, `name="section" value="trend" checked`) != 1 || strings.Contains(a.Body, `name="section" value="by_group" checked`) {
		t.Error("the section did not move, or the choice of the sections is lost")
	}
	a = v.post("/reports", reportForm(url.Values{"type": {"remediation"}, "do": {"preview"}, "title": {reportTitles[core.ReportExecutive]}, "scope": {"each"}}))
	a.has(t, 200, "This type has no period.", "16 updates close", "6 reports. The largest is Platform", "Columns, 22 of 22", "XLSX")
	if !strings.Contains(a.Body, `value="What to install, and where"`) {
		t.Error("the usual title of the type did not change with it")
	}
	v.checkPage(a)

	// Everything that is wrong at once, and nothing is lost.
	a = v.post("/reports", reportForm(url.Values{"period": {"dates"}, "from": {"2026-12-25"}, "to": {"2026-12-01"}, "scope": {"one"}, "machine": {"no-such-machine"}, "title": {""}, "zone": {"Mars/Olympus"}, "format": nil, "intro": {"Dear reader"}}))
	a.has(t, 400, "Nothing was made yet. 5 fields need a look: the machine, the period, the title, the time zone and the files.", "The first day lies after the last day.", "No machine has the name or address no-such-machine.", "Dear reader")
	v.checkPage(a)
	v.post("/reports", reportForm(url.Values{"scope": {"one"}, "machine": {"web-0"}})).has(t, 400, "Several machines fit: web-01, web-02")
	v.post("/reports", reportForm(url.Values{"intro": {strings.Repeat("x", 2001)}})).has(t, 400, "the introduction")
	v.post("/reports", reportForm(url.Values{"scope": {"each"}, "type": {"remediation"}, "shown": {"remediation"}})).has(t, 200, "6 reports are being made, one for each owner.")

	// A template from the form, with a name that is free.
	v.post("/reports", reportForm(url.Values{"do": {"template"}, "title": {"Quarterly board"}})).has(t, 200, "The template is saved.", "Quarterly board")
	v.post("/reports", reportForm(url.Values{"do": {"template"}, "title": {"Quarterly board"}})).has(t, 400, "Another template has the name Quarterly board.")
	v.as("l.costa")
	v.post("/reports", reportForm(nil)).has(t, 403)
}

func TestReportDefinitionRoundTrip(t *testing.T) {
	// What a form shows and somebody saves without a change is the same
	// definition again.
	v := visit(t, demo.Options{}, "j.hale")
	var plans core.List[core.ReportPlan]
	v.json("GET", "/api/v1/report-plans", "", &plans)
	for _, x := range plans.Items {
		if x.TemplateID != "" {
			continue
		}
		form := formOn(v.get("/reports/new?plan="+x.ID).has(t, 200, "Save the changes"), "/reports/plans/"+x.ID)
		v.post("/reports/plans/"+x.ID, form).has(t, 200, "The changes are saved.")
		var after core.List[core.ReportPlan]
		v.json("GET", "/api/v1/report-plans", "", &after)
		i := slices.IndexFunc(after.Items, func(y core.ReportPlan) bool { return y.ID == x.ID })
		y := after.Items[i]
		before, _ := json.Marshal([]any{x.Name, x.Cadence, x.AfterScheduleID, x.Destinations, x.Attach, x.OnlyChanges, x.Enabled})
		now, _ := json.Marshal([]any{y.Name, y.Cadence, y.AfterScheduleID, y.Destinations, y.Attach, y.OnlyChanges, y.Enabled})
		if !sameDefinition(x.Definition, y.Definition) || !bytes.Equal(before, now) {
			t.Errorf("%s changed:\n%+v\n%+v\n%s\n%s", x.Name, x.Definition, y.Definition, before, now)
		}
	}
}

var (
	inputTag  = regexp.MustCompile(`<input\b[^>]*>`)
	selectTag = regexp.MustCompile(`(?s)<select\b[^>]*\bname="([^"]+)"[^>]*>(.*?)</select>`)
	optionTag = regexp.MustCompile(`<option value="([^"]*)"( selected)?>`)
	areaTag   = regexp.MustCompile(`(?s)<textarea\b[^>]*\bname="([^"]+)"[^>]*>(.*?)</textarea>`)
	attribute = regexp.MustCompile(`\b(name|value|type)="([^"]*)"`)
)

// formOn reads a form from a page as a browser would send it.
func formOn(a answer, action string) url.Values {
	i := strings.Index(a.Body, `action="`+action+`"`)
	if i < 0 {
		return nil
	}
	html, _, _ := strings.Cut(a.Body[i:], "</form>")
	plain := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&#34;", `"`, "&#39;", "'", "&#43;", "+", "&amp;", "&")
	out := url.Values{}
	for _, tag := range inputTag.FindAllString(html, -1) {
		at := map[string]string{}
		for _, m := range attribute.FindAllStringSubmatch(tag, -1) {
			at[m[1]] = plain.Replace(m[2])
		}
		if at["name"] != "" && (at["type"] != "checkbox" && at["type"] != "radio" || strings.HasSuffix(tag, " checked>")) {
			out.Add(at["name"], at["value"])
		}
	}
	for _, m := range selectTag.FindAllStringSubmatch(html, -1) {
		options := optionTag.FindAllStringSubmatch(m[2], -1)
		chosen := false
		for _, o := range options {
			if o[2] != "" {
				out.Add(m[1], plain.Replace(o[1]))
				chosen = true
			}
		}
		if !chosen && len(options) > 0 {
			out.Add(m[1], plain.Replace(options[0][1]))
		}
	}
	for _, m := range areaTag.FindAllStringSubmatch(html, -1) {
		out.Add(m[1], plain.Replace(m[2]))
	}
	return out
}

func TestReportPlans(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/reports/plans").has(t, 200, "4 of 5 are on. The next one is made on Monday.", "Every Monday, 07:30 Berlin", "1 of 6 not delivered", "Every quarter, day 1, 05:00 Berlin", "After Legacy, once a month", "Workplace did not get the report Fixes by owner on 21 December.")
	fixes := "/reports/plans/" + demo.ID("plan", "Fixes by owner")
	v.get(fixes).has(t, 200, "The next run is on Monday, 28 December, at 07:30 in Berlin.", "Report of 21 December", "No owner", "550 5.1.1 User unknown", "One report for each owner")
	v.post(fixes, url.Values{"do": {"off"}}).has(t, 200, "Fixes by owner is switched off.", "It is switched off.")
	v.post(fixes, url.Values{"do": {"on"}}).has(t, 200, "Fixes by owner is switched on.")
	v.post(fixes+"/run", nil).has(t, 200, "6 reports are being made, one for each owner.")

	a := v.post("/reports", reportForm(url.Values{"when": {"plan"}, "pname": {""}, "time": {"half past"}, "send": {"file"}, "dest": {nobody}}))
	a.has(t, 400, "Nothing was saved. 3 fields need a look: the time, the name of the planned report and the way of sending.", "Plan the report")
	a = v.post("/reports", reportForm(url.Values{"when": {"plan"}, "pname": {"Monthly board"}, "every": {"month"}, "mday": {"-1"}, "dest": {demo.ID("destination", "Mail to management")}, "send": {"file"}, "changed": {"1"}}))
	a.has(t, 200, "The report Monthly board is planned.", "Every month, last day, 07:30 Berlin", "The files go to Mail to management as an attachment.", "Something changed")
	v.post("/reports", reportForm(url.Values{"when": {"plan"}, "pname": {"Monthly board"}})).has(t, 400, "Another planned report has the name Monthly board.")
	v.post("/reports", reportForm(url.Values{"when": {"plan"}, "pname": {"After the scan"}, "every": {"after"}})).has(t, 400, "the scan schedule")
	v.post(fixes+"/delete", nil).has(t, 200, "The planned report Fixes by owner is deleted.")
	v.get(fixes).has(t, 404)

	small := visit(t, demo.Options{Size: demo.Small}, "j.hale")
	small.get("/reports/plans").has(t, 200, "No report is planned.", "Plan the fixes for each owner")
}

func TestReportTemplates(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/reports/templates").has(t, 200, "Fixes for an owner", "5 of 7", "1 planned report", "Oriel IT services", "Provaset, no logo", "Built in", "Evidence pack")
	id := "/reports/templates/" + demo.ID("template", "Fixes for an owner")
	a := v.get(id)
	a.has(t, 200, "5 of 7 are on.", "The next run of Fixes by owner uses what you save here.", "Known exploited, then exposed")
	form := formOn(a, id)
	form.Set("up", "updates")
	if a := v.post(id, form); !strings.Contains(a.Body, `name="order" value="updates,plan_summary,`) {
		t.Error("the section did not move up")
	}
	form.Del("up")
	form.Set("name", "")
	form["format"] = nil
	v.post(id, form).has(t, 400, "The template was not saved. 2 fields need a look: the name and the files.")
	form.Set("name", "Fixes, short")
	form.Set("format", "pdf")
	form["section"] = []string{"updates"}
	v.post(id, form).has(t, 200, "The template Fixes, short is saved.", "3 of 7 are on.")
	form.Set("do", "copy")
	v.post(id, form).has(t, 400, "Another template has the name Fixes, short.")
	form.Set("name", "A copy")
	v.post(id, form).has(t, 200, "The template A copy is saved.", "A copy")
	v.post(id, url.Values{"do": {"delete"}}).has(t, 409, "Nothing was deleted.", "The planned report Fixes by owner uses this template.")
	v.post("/reports/templates/"+demo.ID("template", "Monthly report to customers")+"/delete", nil).has(t, 200, "The template Monthly report to customers is deleted.")
}

func TestBrands(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	id := "/reports/brands/" + demo.ID("brand", "Fennmark")
	v.get(id).has(t, 200, "The default brand", "2 templates use it", "Contrast on white 6.1 to 1.", "Show it above")
	logo := v.get("/reports/brands/logo/" + demo.ID("brand", "Fennmark"))
	if logo.Status != 200 || logo.Header.Get("Content-Type") != "image/png" || !strings.HasPrefix(logo.Body, "\x89PNG") {
		t.Errorf("the logo: %d %v", logo.Status, logo.Header)
	}
	send := func(path string, fields map[string]string, file []byte) answer {
		t.Helper()
		var b bytes.Buffer
		const line = "line-between-the-parts"
		for k, x := range fields {
			fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=%q\r\n\r\n%s\r\n", line, k, x)
		}
		fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"logo\"; filename=\"x.png\"\r\nContent-Type: image/png\r\n\r\n%s\r\n--%s--\r\n", line, file, line)
		a := v.send("POST", path, &b, map[string]string{"Content-Type": "multipart/form-data; boundary=" + line, "Sec-Fetch-Site": "same-origin"})
		if a.Status == 303 {
			return v.get(a.Header.Get("Location"))
		}
		return a
	}
	light := map[string]string{"name": "Fennmark", "by": "Night <b>shift</b>", "colour": "#5fb8c9"}
	a := send(id, light, nil)
	a.has(t, 400, "The brand was not saved. 1 field needs a look: the colour.", "2.2 to 1", "The nearest colour that works is #", "Night <b>shift</b>")
	v.checkPage(a)
	better := regexp.MustCompile(`#[0-9a-f]{6}</span>\.</b> It is the same colour`).FindString(a.Body)
	if better == "" {
		t.Fatal("no darker colour is proposed")
	}
	if c, err := core.ContrastToWhite(better[:7]); err != nil || c < core.MinAccentContrast || c > 5.2 {
		t.Errorf("the proposed colour %s has the contrast %v", better[:7], c)
	}
	// Looking at it stores nothing.
	send(id, map[string]string{"name": "Another", "colour": "#123456", "do": "preview"}, []byte("x")).has(t, 200, "The new logo is not in the picture above.", "Another")
	v.get(id).has(t, 200, "Fennmark")
	send(id, map[string]string{"name": "Fennmark", "colour": "#0a6b80"}, []byte("<svg onload=alert(1)>")).has(t, 400, "The logo must be a PNG or a JPEG picture.")
	png, err := os.ReadFile("../../../design/sample/logo-oriel.png")
	if err != nil {
		t.Fatal(err)
	}
	send("/reports/brands", map[string]string{"name": "New one", "colour": "#0a6b80", "default": "1"}, png).has(t, 200, "The brand New one is saved.", "The default brand")
	if n := strings.Count(v.get("/reports/templates").text(), "the default"); n != 1 {
		t.Errorf("%d brands are the default", n)
	}
	send("/reports/brands", map[string]string{"name": "new one", "colour": "#0a6b80"}, nil).has(t, 400, "Another brand has the name")
	send(id, map[string]string{"name": "Fennmark", "colour": "red"}, nil).has(t, 400, "Write the colour as #")
	send(id, map[string]string{"do": "delete"}, nil).has(t, 409, "Nothing was deleted.", "still used by the template")
	if a := send(id, map[string]string{"name": strings.Repeat("x", LogoMaxBody)}, nil); a.Status != 413 {
		t.Errorf("a form over the limit: %d", a.Status)
	}
}

func TestOfficeAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var list core.List[core.Report]
	v.json("GET", "/api/v1/reports?type=changes&limit=1", "", &list)
	if len(list.Items) != 1 || list.Next == "" || list.Items[0].Outline == nil {
		t.Fatalf("%d reports, next %q", len(list.Items), list.Next)
	}
	id := list.Items[0].ID
	var x core.Report
	if v.json("GET", "/api/v1/reports/"+id, "", &x); x.ID != id {
		t.Errorf("got the report %q", x.ID)
	}
	if v.json("PATCH", "/api/v1/reports/"+id, `{"keep":true}`, &x); !x.Keep {
		t.Error("the report is not kept")
	}
	if a := v.json("GET", "/api/v1/reports/"+id+"/files/html", "", nil); a.Status != 200 || a.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("the file: %d %v", a.Status, a.Header)
	}
	var made ReportsMade
	a := v.json("POST", "/api/v1/reports", `{"type":"executive","title":"By a program","formats":["pdf"],"period":{"kind":"last_days","days":30}}`, &made)
	if a.Status != 201 || len(made.Reports) != 1 || a.Header.Get("Location") != "/api/v1/reports/"+made.Reports[0].ID {
		t.Errorf("create: %d %v", a.Status, a.Header)
	}
	if a := v.json("DELETE", "/api/v1/reports/"+id, "", nil); a.Status != 204 {
		t.Errorf("delete: %d", a.Status)
	}
	var templates core.List[core.ReportTemplate]
	if v.json("GET", "/api/v1/report-templates", "", &templates); len(templates.Items) != 3 {
		t.Errorf("%d templates", len(templates.Items))
	}
	if a := v.json("POST", "/api/v1/report-plans/"+demo.ID("plan", "Fixes by owner")+"/run", "", &made); a.Status != 201 || len(made.Reports) != 6 {
		t.Errorf("run: %d with %d reports", a.Status, len(made.Reports))
	}
	var status core.ContentStatus
	if v.json("GET", "/api/v1/content", "", &status); status.Info.ContentVersion != 42 {
		t.Errorf("the content has version %d", status.Info.ContentVersion)
	}
	if a := v.json("POST", "/api/v1/content/pull", "", &status); a.Status != 200 {
		t.Errorf("pull: %d", a.Status)
	}
	var policy core.TargetPolicy
	if v.json("GET", "/api/v1/targets", "", &policy); policy.Version != 1 || len(policy.Rules) != 5 {
		t.Errorf("the policy %+v", policy)
	}
	for _, x := range []struct {
		method, path, body string
		status             int
		field              string
	}{
		{"GET", "/api/v1/reports?type=x", "", 400, "type"}, {"GET", "/api/v1/reports/x", "", 404, ""}, {"PATCH", "/api/v1/reports/" + id, `{}`, 400, "keep"}, {"POST", "/api/v1/reports", `{"type":"x"}`, 400, "type"},
		{"POST", "/api/v1/reports", `{"type":"executive","title":"","formats":["csv"]}`, 400, "formats"}, {"POST", "/api/v1/targets", `{"rules":[]}`, 403, ""}, {"POST", "/api/v1/reports", `{"type":"executive","nonsense":1}`, 400, ""},
	} {
		var e ErrorBody
		if a := v.json(x.method, x.path, x.body, &e); a.Status != x.status || x.field != "" && e.Error.Field != x.field {
			t.Errorf("%s %s: %d %+v, want %d and the field %q", x.method, x.path, a.Status, e.Error, x.status, x.field)
		}
	}
	v.as("l.costa")
	if a := v.json("POST", "/api/v1/reports", `{"type":"executive","title":"x","formats":["pdf"]}`, nil); a.Status != 403 {
		t.Errorf("a viewer made a report: %d", a.Status)
	}
}

func TestWordsOfReports(t *testing.T) {
	// Every section and every column has words, and none of them claims more
	// than a scan can.
	bannedWords := regexp.MustCompile(`(?i)\b(pci|compliant|compliance|certified|passed|safe|secure|clean)\b|\x{2014}`)
	for _, typ := range core.ReportTypes() {
		if reportAnswers[typ] == "" || reportTitles[typ] == "" {
			t.Errorf("%s has no words", typ)
		}
		for _, x := range core.ReportSections(typ) {
			if sectionTexts[x.Name] == "" || bannedWords.MatchString(sectionTexts[x.Name]) {
				t.Errorf("the section %s: %q", x.Name, sectionTexts[x.Name])
			}
		}
		if s := listSection[typ]; s != "" && !slices.ContainsFunc(core.ReportSections(typ), func(x core.ReportSection) bool { return x.Name == s }) {
			t.Errorf("%s has no section %s for its columns", typ, s)
		}
	}
	at := func(day, hour int) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, time.UTC) }
	for got, want := range map[string]string{fileSize(900): "900 bytes", fileSize(58 << 10): "58 KB", fileSize(1_468_006): "1.4 MB", span(now, at(18, 0), at(25, 0)): "18 to 25 Dec", span(now, time.Date(2026, 9, 28, 0, 0, 0, 0, time.UTC), at(25, 0)): "28 Sep to 25 Dec", contrastText(4.49): "4.4",
		lengthOf(30 * time.Minute): "30 minutes", lengthOf(8 * time.Hour): "8 hours", lengthOf(30 * 24 * time.Hour): "30 days", browserName("curl/8.5.0"): "curl", andMore([]string{"a", "b", "c"}, 3): "a, b and c"} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestErrorPages(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get("/settings/audit")
	a.has(t, 403, "Your role cannot open the audit log.", "It needs the role admin. You are signed in as l.costa with the role viewer.", "M. Okafor and T. Brandt are admins. They give roles under Settings, Users.").hasNot(t, "If it happens again")
	v.checkPage(a)
	v.get("/reports/new").has(t, 403, "Your role cannot open the form for a new report.", "It needs the role operator.")
	v.post("/reports/selection", nil).has(t, 403, "Your role cannot do this.")
	v.get("/reports/"+demo.ID("report", "x")).has(t, 404, "There is no page at this address.", "Look for it")
	v.get("/reports?type=x").has(t, 400, "The address or the form cannot be read.", "If it happens again")
}

// slowPreview reads for as long as it may.
type slowPreview struct{ core.Reports }

func (slowPreview) Preview(ctx context.Context, _ core.Principal, _ core.ReportDefinition) (core.ReportOutline, error) {
	<-ctx.Done()
	return core.ReportOutline{}, errors.New("interrupted") // as a database says it
}

// TestLargePreview: nobody waits long for the form of a report, and a report can
// be made that is too large for a preview.
func TestLargePreview(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.PreviewLimit = 20 * time.Millisecond
	v.s.opts.Services.Reports = slowPreview{v.s.opts.Services.Reports}
	begin := time.Now()
	a := v.get("/reports/new?type=technical").has(t, 200, "This report has too many findings for a preview.", "It is made in the background", "What this report cannot tell", "Make the report")
	v.checkPage(a)
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("the form took %s", took)
	}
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
		"/findings?q=x":             {"This list takes too long.", "A filter that leaves fewer findings helps.", `href="/findings?verdict=exposed"`, `href="/findings?q=x"`},
		"/findings?verdict=exposed": {"Only known exploited"},
		"/reports":                  {"This page takes too long.", "The console stopped after 0 seconds, so that others can go on working. Nothing was changed.", "Try again"},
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
