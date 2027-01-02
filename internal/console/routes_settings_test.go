package console

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// firstStart makes the first admin.
func (w *tour) firstStart() {
	t, c := w.t, w.c
	e := w.e
	setup := c.page("/setup")
	account := url.Values{"token": {"wrong"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {"a tram"}}
	if a := setup.submit("/setup", account, 400, ""); strings.Contains(string(a.body), "lighthouse") || !strings.Contains(string(a.body), `value="anna"`) {
		t.Errorf("the refused setup: %s", a.text)
	}
	account.Set("token", setupToken(e.r))
	account.Set("pw2", firstPassword)
	setup.submit("/setup", account, 303, "/")
	c.page("/", "Add your first machine").hasNot("Nothing to fix", "0 to fix")
	eventually(t, "the first pull of the content", func() bool { return at(c.want("/api/v1/content"), "active") == true })
}

// dueDates sets the policy.
func (w *tour) dueDates() {
	c := w.c
	due := c.page("/settings/due-dates", "Off. No finding has a due date, so none can be late")
	due.submit("/settings/due-dates", url.Values{"critical-all": {"soon"}, "do": {"save"}}, 400, "").has("Nothing was saved", "Give a whole number from 1 to 3,650")
	days := url.Values{"kev-all": {"14"}, "high-all": {"30"}, "high-net": {"7"}, "critical-all": {""}, "medium-all": {""}, "low-all": {""}, "do": {"preview"}}
	due.submit("/settings/due-dates", days, 200, "").has("Not saved yet").submit("/settings/due-dates", url.Values{"do": {"save"}}, 303, "/settings/due-dates").follow("Version 1 is in force")
	c.want("/api/v1/targets")
	rules := map[string]any{"rules": []any{map[string]any{"name": "Exposed by version", "days": 90, "verdicts": []string{"exposed_by_version"}}}}
	c.call("POST", "/api/v1/targets/preview", rules, 200)
	c.call("POST", "/api/v1/targets", rules, 200)
	c.page("/settings/due-dates", "The policy in force has rules that this page cannot show")
}

// settingsAndPeople: users, tokens, one-time codes, the review workspace, the
// content and the audit log.
func settingsAndPeople(t *testing.T, c *client) {
	t.Helper()
	// Detections, content, review.
	c.page("/detections", "Content 1 knows 18 flaws. 7 of them were studied one by one", "1 of the 2 machines whose system is known runs a platform with version data", "1 with Alpine 3.19.1")
	c.page("/detections?conditions=true", "Checks: version and settings Clear all")
	c.page("/detections?origin=feed&platform=debian+12&group=security&product=openssl&type=version", "4 flaws", "Product group: Cryptography Product: OpenSSL")
	c.page("/detections/CVE-2024-6387", "Exposed on none of your 4 machines. 1 is affected, and whether it is exposed is unknown")
	c.page("/detections/CVE-2024-6387/runs", "It ran on", "Not known first", "Did not run")
	c.want("/api/v1/detections/CVE-2024-6387/last-scan")
	for _, list := range []string{"detections", "packages"} {
		if a := c.send("GET", "/detections/quality/export?format=csv&list="+list, "", nil); a.status != 200 || !strings.Contains(a.header.Get("Content-Disposition"), "attachment") {
			c.t.Errorf("the %s of the quality as a file: %d", list, a.status)
		}
	}
	c.page("/detections/quality", "Of 7 detections that were studied one by one", "What the last versions did here")
	c.page("/detections/CVE-2099-0002", "By version alone", "Whether an attacker can reach it was not checked")
	if a := c.send("GET", "/api/v1/detections/CVE-2099-0077", "", nil); a.status != 404 || !strings.Contains(string(a.body), "The number was rejected") {
		t.Errorf("a detection that was taken back: %d %s", a.status, a.body)
	}
	if words := c.want("/api/v1/detections/words"); at(words, "groups.0.label") != "Cryptography" {
		t.Errorf("the words of the catalogue: %v", words)
	}
	c.want("/api/v1/detections/coverage")
	c.want("/api/v1/detections?severity=high")
	c.want("/api/v1/detections/counts")
	c.want("/api/v1/detections/CVE-2024-6387")
	c.page("/settings/content", "7 loaded, none skipped").submit("/settings/content/pull", nil, 303, "/settings/content").follow("Version 1 is still the newest")
	c.call("POST", "/api/v1/content/pull", nil, 200)
	c.want("/api/v1/content/versions")
	// Where real tests run. The whole list is replaced, and a rule for everybody cannot
	// switch on what touches a machine.
	rules := c.call("POST", "/api/v1/test-rules", map[string]any{"policies": []any{map[string]any{"at": "tag:web", "set": map[string]any{"tests.ask": false}, "reason": "fell over in March"}}}, 200)
	if text(rules, "policies.0.at") != "tag:web" || text(c.want("/api/v1/test-rules"), "policies.0.reason") != "fell over in March" {
		t.Errorf("the rules for real tests: %v", rules)
	}
	c.call("POST", "/api/v1/test-rules", map[string]any{"policies": []any{map[string]any{"at": "organisation", "set": map[string]any{"tests.touch": true}, "reason": "all of them"}}}, 400)
	c.page("/settings/content", "Real tests").submit("/settings/content/tests", url.Values{"tests-at": {"tag"}, "tests-name": {"lab"}, "tests-reason": {"A lab"}}, 303, "/settings/content#tests").follow("Tests that touch are on", "fell over in March")
	c.page("/settings/content", "Real tests").submit("/settings/content/tests/off", url.Values{"at": {"tag:lab"}}, 303, "/settings/content#tests").follow("Tests that touch are off")
	c.call("POST", "/api/v1/test-rules", map[string]any{"policies": []any{}}, 200)
	if a := c.send("GET", "/review", "", nil); a.status != 403 { // an admin is no reviewer (decision C6)
		t.Errorf("an admin opens the review workspace: %d", a.status)
	}

	teams(c)
	looks(c)
	ownReports(c)
	auditor(c)
	c.page("/settings/about", "Answers in", "Runs since", "Good until")

	// Another person, who signs in with a one-time password.
	fresh := c.page("/settings/users/new")
	fresh.submit("/settings/users", url.Values{"name": {"a b"}}, 400, "").has("2 fields need a look")
	made := fresh.submit("/settings/users", url.Values{"name": {"rob"}, "dn": {"R. Hale"}, "role": {"viewer", "reviewer"}}, 200, "").has("It is shown only now")
	first := made.find(`>([a-z]{4}-[a-z]{4}-[0-9]{4}-[a-z]{4}-[a-z]{4})<`)
	rob := ""
	for _, m := range regexp.MustCompile(`"/settings/users/([a-z2-7]{26})"`).FindAllStringSubmatch(string(c.page("/settings/users", "R. Hale").body), -1) {
		if strings.Contains(c.page("/settings/users/"+m[1]).text, "R. Hale") {
			rob = m[1]
		}
	}
	user := "/settings/users/" + rob
	c.page(user, "has not signed in yet", "The person has to choose a new one")
	other := &client{t: t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	in := other.page("/login?next=" + url.QueryEscape("/review"))
	in.submit("/login", url.Values{"name": {"rob"}, "pw": {"wrong"}}, 401, "").has("The user name or the password is wrong")
	time.Sleep(1100 * time.Millisecond) // the wait after a wrong password
	in.submit("/login", url.Values{"name": {"rob"}, "pw": {first}}, 303, "/account").follow("Choose your own password", "with a one-time password")
	if a := other.send("GET", "/review", "", nil); a.status == 200 || !strings.Contains(a.text+a.header.Get("Location"), "password") && a.header.Get("Location") != "/account" {
		t.Errorf("before the new password: %d to %q %s", a.status, a.header.Get("Location"), a.main())
	}
	pass := other.page("/account")
	pass.submit("/account/password", url.Values{"new": {"short"}, "rep": {"short"}}, 400, "").has("Your password was not changed")
	pass.submit("/account/password", url.Values{"new": {"seven grey herons"}, "rep": {"seven grey herons"}}, 303, "/").follow("Your password was changed", "The one-time password does not work any more")

	// The review workspace. The sample detections may have a name already.
	file := filepath.Join(c.r.cfg.ReviewDir, "CVE-2024-6387.json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, regexp.MustCompile(`("reviewed_by":\s*)\[[^\]]*\]`).ReplaceAll(data, []byte("${1}[]")), 0o644); err != nil {
		t.Fatal(err)
	}
	other.page("/review", "Seven files wait for a person")
	item := "/review/CVE-2024-6387"
	page := other.page(item, "No person has read this file yet")
	machine := regexp.MustCompile(`<option value="([a-z2-7]{26})"[^>]*>edge-01`).FindStringSubmatch(string(page.body))
	if machine == nil {
		t.Fatalf("the machine cannot be chosen: %s", page.main())
	}
	page.submit(item+"/evaluate#tried", url.Values{"machine": {machine[1]}}, 200, "")
	page.submit(item, url.Values{"do": {"reject"}}, 400, "").has("The decision needs a look: the comment")
	page.submit(item, url.Values{"do": {"approve"}}, 400, "").has("14 questions have no answer yet")
	yes := url.Values{"do": {"approve"}}
	for _, m := range regexp.MustCompile(`name="(q-[a-z0-9-]+)" value="yes"`).FindAllStringSubmatch(string(page.body), -1) {
		yes.Set(m[1], "yes")
	}
	if want := len(core.ReviewChecklist()); len(yes)-1 != want {
		t.Errorf("the page asks %d questions, want %d", len(yes)-1, want)
	}
	page.submit(item, yes, 303, "/review").follow("CVE-2024-6387 is approved", "Six files wait for a person")

	// One-time codes.
	const herons = "seven grey herons"
	setup := other.page("/account").submit("/account/totp", nil, 200, "").has("Until the last step nothing changes")
	key := `>([A-Z2-7]{4}(?: [A-Z2-7]{4})+)<`
	setup.submit("/account/totp/confirm", url.Values{"otp": {"000000"}}, 400, "").has("This code is not right")
	secret := strings.ReplaceAll(other.page("/account").submit("/account/totp", nil, 200, "").find(key), " ", "")
	time.Sleep(1100 * time.Millisecond)
	done := setup.submit("/account/totp/confirm", url.Values{"otp": {code(t, secret, time.Now())}}, 200, "").has("Save these ten codes")
	codes := regexp.MustCompile(`name="shown" value="([^"]+)"`).FindAllStringSubmatch(string(done.body), -1)
	if len(codes) != 10 {
		t.Fatalf("%d recovery codes: %s", len(codes), done.main())
	}
	if a := done.submit("/account/totp/codes-file", nil, 200, ""); !strings.Contains(string(a.body), codes[9][1]) || !strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") {
		t.Errorf("the codes as a file: %v %s", a.header, a.body)
	}
	other.page("/account").submit("/logout", nil, 303, "/login").follow("You are signed out")
	in = other.page("/login?next=" + url.QueryEscape("/findings"))
	in.submit("/login", url.Values{"name": {"rob"}, "pw": {herons}}, 303, "/login/code")
	other.page("/login/code?next=%2Ffindings", "Six digits from the app on your phone").submit("/login/code", url.Values{"otp": {"123"}}, 400, "").has("neither a code of 6 digits nor one of your unused recovery codes")
	time.Sleep(1100 * time.Millisecond)
	other.page("/login/code?with=recovery&next=%2Ffindings", "One of the ten codes that you kept").submit("/login/code", url.Values{"rec": {codes[0][1]}}, 303, "/findings")
	proof := other.page("/reauth?next=%2Faccount", "Enter your password again")
	proof.submit("/reauth", url.Values{"pw": {"wrong"}}, 400, "").has("This is not your password")
	time.Sleep(1100 * time.Millisecond)
	proof.submit("/reauth", url.Values{"pw": {herons}}, 303, "/account").follow("9")
	other.page("/account").submit("/account/totp/recovery-codes", nil, 200, "").has("Save these ten codes", "They are new")
	mine := c.page("/account").submit("/account/totp", nil, 200, "")
	mine.submit("/account/totp/confirm", url.Values{"otp": {code(t, strings.ReplaceAll(mine.find(key), " ", ""), time.Now())}}, 200, "")
	c.page("/account").submit("/account/totp/disable", nil, 303, "/account").follow("The one-time code is off")

	// An admin takes care of the account.
	c.page(user).submit(user, url.Values{"dn": {""}}, 400, "").has("Nothing was changed")
	c.page(user).submit(user, url.Values{"role": {"viewer"}}, 303, user).follow("The changes are saved", "Viewer")
	if a := other.send("GET", "/api/v1/machines", "", nil); a.status != 401 {
		t.Errorf("a session after a change of the roles: %d", a.status)
	}
	c.page(user).submit(user+"/reset-totp", nil, 303, user)
	other.page("/login").submit("/login", url.Values{"name": {"rob"}, "pw": {herons}}, 303, "/")
	c.page(user).submit(user+"/sessions", nil, 303, user)
	if a := other.send("GET", "/account", "", nil); a.status == 200 {
		t.Error("an admin has ended the sessions, and one goes on")
	}
	c.page(user).submit(user+"/reset-password", nil, 200, "").has("It is shown only now", "All sessions of R. Hale have ended")
	c.page(user).submit(user, url.Values{"do": {"disable"}}, 303, user).follow("The account is disabled. All of its sessions have ended")
	own := ""
	for _, m := range regexp.MustCompile(`"/settings/users/([a-z2-7]{26})"`).FindAllStringSubmatch(string(c.page("/settings/users").body), -1) {
		if m[1] != rob {
			own = "/settings/users/" + m[1]
		}
	}
	c.page(own).submit(own, url.Values{"role": {"viewer"}}, 409, "").has("is the last admin who can sign in")
	c.page(user).submit(user+"/delete", nil, 303, "/settings/users").follow("The account of R. Hale is deleted")

	// Tokens.
	blank := c.page("/settings/tokens", "No program uses the API")
	blank.submit("/settings/tokens", url.Values{"name": {""}}, 400, "").has("No token was made")
	token := blank.submit("/settings/tokens", url.Values{"name": {"Pipeline"}, "role": {"operator"}, "ends": {"30"}}, 200, "").has("The token Pipeline was made", "Operator")
	program := &client{t: t, r: c.r, cookies: map[string]string{}, token: token.find(`>(provaset_[A-Za-z0-9_-]+)<`), tracker: c.tracker}
	program.want("/api/v1/machines")
	program.call("POST", "/api/v1/targets", map[string]any{"off": true}, 403)
	if a := program.send("GET", "/machines", "", nil); a.status == 200 {
		t.Errorf("a token on a page: %d", a.status)
	}
	list := c.page("/settings/tokens", "Pipeline")
	revoke := list.find(`action="(/settings/tokens/[a-z2-7]{26}/revoke)"`)
	list.submit(revoke, nil, 303, "/settings/tokens")
	if a := program.send("GET", "/api/v1/machines", "", nil); a.status != 401 {
		t.Errorf("a revoked token: %d", a.status)
	}

	// The audit log knows about it, and has no secret.
	c.page("/settings/audit?area=settings&out=ok&when=any", "Revoked a token Pipeline")
	c.page("/settings/audit?q=nothing-like-this", "Nothing in this time fits the filters")
	c.page("/settings/audit?when=two&since=" + time.Now().UTC().Format(time.DateOnly) + "&until=" + time.Now().UTC().Format(time.DateOnly))
	a := c.send("GET", "/settings/audit/export", "", nil)
	if a.status != 200 || bytes.Count(a.body, []byte("\n")) < 50 {
		t.Errorf("the export of the audit log: %d %.200s", a.status, a.body)
	}
	for _, never := range []string{firstPassword, secret, first, codes[0][1], program.token, "a shared key", "PRIVATE KEY"} {
		if bytes.Contains(a.body, []byte(never)) || strings.Contains(c.r.log.String(), never) {
			t.Errorf("the audit log or the log has %q", never)
		}
	}

	// A new password, and the other sessions of the same person.
	c.page("/account").submit("/account/password", url.Values{"old": {firstPassword}, "new": {"a ferry to the island"}, "rep": {"a ferry to the island"}}, 303, "/account")
	again := &client{t: t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	again.page("/login").submit("/login", url.Values{"name": {"anna"}, "pw": {"a ferry to the island"}}, 303, "/")
	c.page("/account").submit("/account/sessions/end", nil, 303, "/account")
	if a := again.send("GET", "/", "", nil); a.status == 200 {
		t.Errorf("an ended session: %d", a.status)
	}
	c.page("/account")
}

// teams: one is made, changed and deleted.
func teams(c *client) {
	c.page("/settings", "Discovery", "Users and teams", "Audit log")
	c.page("/settings/teams", "Platform")
	fresh := c.page("/settings/teams/new", "Name and members")
	fresh.submit("/settings/teams", url.Values{"tname": {" "}}, 400, "").has("No team was added")
	made := fresh.submit("/settings/teams", url.Values{"tname": {"Edge"}, "towner": {"edge team"}}, 303, "/settings/teams").follow("Edge was added")
	team := made.find(`href="(/settings/teams/[a-z2-7]{26})"`)
	c.page(team, "@edge").submit(team, url.Values{"tname": {"Edge and gates"}}, 303, team).follow("Edge and gates is stored", "@edge-and-gates")
	c.page(team).submit(team+"/delete", nil, 303, "/settings/teams").follow("was deleted")
}

// looks: the appearance of a person and of the organisation, and a screen on a
// wall.
func looks(c *client) {
	mine := c.page("/account/appearance", "Only for you", "As my role")
	mine.submit("/account/appearance", url.Values{"palette": {"kiln"}}, 303, "/account/appearance").follow("Saved.")
	c.page("/account/appearance").submit("/account/appearance", url.Values{"do": {"usual"}}, 303, "/account/appearance").follow("as the organisation has them")
	everybody := c.page("/settings/appearance", "What everybody gets who has not chosen")
	shown := everybody.submit("/settings/appearance", url.Values{"ocol": {"#0b7a4b"}, "do": {"show"}}, 200, "").has("Not saved yet")
	c.send("GET", shown.find(`href="(/settings/appearance/colour/[a-f0-9]{6}[.]css)"`), "", nil)
	everybody.submit("/settings/appearance", url.Values{"ocol": {"green"}, "do": {"save"}}, 400, "").has("Nothing was saved")
	everybody.submit("/settings/appearance", url.Values{"ocol": {"#0b7a4b"}, "oname": {"Oriel"}, "do": {"save"}}, 303, "/settings/appearance").follow("The look is stored")

	walls := c.page("/settings/walls", "New screen")
	walls.submit("/settings/walls", url.Values{"name": {""}}, 400, "").has("No key was made")
	made := walls.submit("/settings/walls", url.Values{"name": {"Hall"}, "wnames": {"1"}}, 200, "").has("The key for Hall")
	screen := &client{t: c.t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	screen.send("GET", made.find(`(/wall/open[?]key=wall_[A-Za-z0-9_-]{43})`), "", nil)
	if a := screen.send("GET", "/wall", "", nil); a.status != 200 || !strings.Contains(a.text, "Last events") {
		c.t.Errorf("the screen: %d %.300s", a.status, a.text)
	}
	c.page("/settings/walls", "Hall").submit(c.page("/settings/walls").find(`action="(/settings/walls/[a-z2-7]{26}/revoke)"`), nil, 303, "/settings/walls").follow("The key is revoked")
	if a := screen.send("GET", "/wall", "", nil); a.status != 401 || !strings.Contains(a.text, "The key of this screen is over") {
		c.t.Errorf("the screen after its key was revoked: %d %.300s", a.status, a.text)
	}
}

// ownReports: links are added, changed, imported and deleted.
func ownReports(c *client) {
	fresh := c.page("/own-reports/new", "Add a link")
	link := url.Values{"title": {"Loader review"}, "url": {"http://wiki.example/1"}, "kind": {"report"}, "for": {"cve"}, "cves": {"CVE-2023-4911"}, "handling": {"TLP:AMBER"}}
	fresh.submit("/own-reports", link, 400, "").has("The link was not added", "the address")
	link.Set("url", "https://wiki.example/1")
	list := fresh.submit("/own-reports", link, 303, "/own-reports").follow("The link is stored", "Loader review", "TLP:AMBER")
	id := list.find(`name="link" value="([a-z2-7]{26})" data-item="Loader review"`)
	list.submit("/own-reports/selection", url.Values{"link": {id}, "do": {"change"}}, 303, "/own-reports/"+id)
	link.Set("title", "Loader review, part 2")
	c.page("/own-reports/"+id, "Change a link").submit("/own-reports/"+id, link, 303, "/own-reports").follow("Loader review, part 2")
	csv := "title,url,target\nBuild rules,https://wiki.example/3,tag:build\n"
	c.page("/own-reports/import", "Import links").submit("/own-reports/import", url.Values{"lines": {csv}}, 200, "").has("1 line: 1 new, 0 changed, 0 refused").
		submit("/own-reports/import", url.Values{"lines": {csv}, "do": {"store"}}, 303, "/own-reports").follow("1 link is stored", "Build rules")
	c.page("/own-reports/"+id).submit("/own-reports/"+id+"/delete", nil, 303, "/own-reports").follow("The link is deleted")
}

// auditor: somebody who reads the audit log and may list no users.
func auditor(c *client) {
	made := c.page("/settings/users/new").submit("/settings/users", url.Values{"name": {"eve"}, "dn": {"E. Audit"}, "role": {"auditor"}}, 200, "").has("E. Audit was added")
	first := made.find(`>([a-z]{4}-[a-z]{4}-[0-9]{4}-[a-z]{4}-[a-z]{4})<`)
	eve := &client{t: c.t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	eve.page("/login").submit("/login", url.Values{"name": {"eve"}, "pw": {first}}, 303, "/account")
	eve.page("/account").submit("/account/password", url.Values{"new": {"nine quiet foxes"}, "rep": {"nine quiet foxes"}}, 303, "/")
	eve.page("/settings/audit?when=any", "Added a user", "E. Audit")
	if a := eve.send("GET", "/settings/audit/export?format=csv&when=any", "", nil); a.status != 200 {
		c.t.Errorf("the export for an auditor: %d %.200s", a.status, a.body)
	}
	if a := eve.send("GET", "/settings/users", "", nil); a.status != 403 {
		c.t.Errorf("an auditor lists the users: %d", a.status)
	}
	user := c.page("/settings/users").find(`"(/settings/users/[a-z2-7]{26})">E[.] Audit<`)
	c.page(user).submit(user+"/delete", nil, 303, "/settings/users")
}
