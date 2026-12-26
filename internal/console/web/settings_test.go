package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// settingPages are the pages of this area by the role that they need. Whoever
// builds a page adds it here with every state that an address can lead to.
func settingPages() map[string][]string {
	at := func(area, kind, name string) string { return area + demo.ID(kind, name) }
	return map[string][]string{
		"l.costa": {"/settings", "/settings/content", "/account", "/account/appearance", "/own-reports", "/own-reports?for=tag&old=true", "/own-reports?q=nothing-like-this", "/reauth", "/reauth?next=/findings"},
		"j.hale":  {"/own-reports/new", "/own-reports/new?product=openssh", "/own-reports/import", "/own-reports/" + demo.ID("link", "Loader review, payments cluster")},
		"m.okafor": {"/settings/users", "/settings/users?limit=3", "/settings/users/new", at("/settings/users/", "user", "j.hale"), at("/settings/users/", "user", "m.okafor"), at("/settings/users/", "user", "d.park"), at("/settings/users/", "user", "k.novak"), "/settings/tokens", "/settings/teams", "/settings/teams/new", "/settings/about", "/settings/appearance", "/settings/walls", "/settings/due-dates", "/settings/reports", "/settings/notifications", "/settings/notifications/new?kind=smtp", "/settings/notifications/new?kind=webhook",
			at("/settings/notifications/", "destination", "Operations chat"), at("/settings/notifications/", "destination", "Mail to operations"), at("/settings/notifications/", "destination", "Mail to operations") + "?when=all&dstate=failed",
			"/settings/audit", "/settings/audit?when=any&limit=10", "/settings/audit?who=token", "/settings/audit?who=t.brandt&q=vault-01&when=two&since=2026-12-24&until=2026-12-25", "/settings/audit?area=sign_in&out=failed&ip=10.10.4.9&when=30"},
	}
}

// TestSettingPages opens every page of the area in every estate, two of them
// with hostile text, and holds it to the rules of all pages.
func TestSettingPages(t *testing.T) { openEverywhere(t, settingPages()) }

// TestHostileOffice makes sure that hostile text reaches these pages at all.
func TestHostileOffice(t *testing.T) {
	v := visit(t, demo.Options{Hostile: true}, "m.okafor")
	for _, path := range []string{"/settings/audit?when=any", "/settings/users", "/settings/notifications", "/settings/tokens", "/reports", "/reports/plans", "/reports/templates"} {
		a := v.get(path)
		a.Body = typed.ReplaceAllString(a.Body, "")
		if !strings.Contains(a.Body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s has no hostile text", path)
		}
	}
}

func TestAccount(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/account").has(t, 200, "Signed in as j.hale with the role operator", "10 of 10 recovery codes are left", "Safari on iPhone", "This one", "Sign out everywhere, here too")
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
	v.get("/account").has(t, 200, "One-time code is offWhoever knows your password can sign in as you, start scans and accept risks.")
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
	a.has(t, 200, "Save these ten codes", "The one-time code is on.")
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

func TestUsers(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/users").has(t, 200, "11 people, 10 can sign in. Two of them are admins.", "Reviewer, viewer", "Has to choose a password", "Reads detections before release and approves them", "5 of 10 people who can sign in protect it with a one-time code.")
	a := v.post("/settings/users", url.Values{"name": {"a b"}, "dn": {""}})
	a.has(t, 400, "No user was added. 3 fields need a look: the sign-in name, the name in reports and the roles.", "Choose at least one role.")
	v.post("/settings/users", url.Values{"name": {"j.hale"}, "dn": {"Another"}, "role": {"viewer"}}).has(t, 400, "There is a user with this name already.")
	v.post("/settings/users", url.Values{"name": {"x.y"}, "dn": {"X"}, "role": {"root"}}).has(t, 400)
	hale, okafor := "/settings/users/"+demo.ID("user", "j.hale"), "/settings/users/"+demo.ID("user", "m.okafor")
	v.get(hale).has(t, 200, "3 of 11", "Monitoring", "Firefox on Linux", "Asked for a report", "j.hale, operator, signed in now. Added on")
	v.post(hale, url.Values{"dn": {"J. Hale"}, "role": {"viewer"}}).has(t, 200, "The changes are saved.", "Viewer")
	v.post(hale, url.Values{"dn": {""}, "role": {"viewer"}}).has(t, 400, "1 field needs a look: the name in reports.")
	v.post(hale, url.Values{"do": {"disable"}}).has(t, 200, "The account is disabled.", "Enable")
	v.post(hale+"/reset-password", nil).has(t, 200, "J. Hale has a new password", "one-time-", "Once, until 27 December, 07:40 UTC")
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

	// A new person can join teams at once.
	list := v.get("/settings/users/new")
	team := regexp.MustCompile(`name="team" value="([a-z2-7]{26})">Web<`).FindStringSubmatch(list.Body)
	if team == nil {
		t.Fatal("no team can be chosen")
	}
	a = v.post("/settings/users", url.Values{"name": {"n.new"}, "dn": {"N. New"}, "role": {"contributor"}, "team": {team[1], strings.Repeat("a", 26)}})
	a.has(t, 200, "N. New was added", "TeamsWeb", "The person was not taken into a team that is gone.")
	v.checkPage(a)
	v.get("/settings/teams/"+team[1]).has(t, 200, "Two members.")

	v.as("s.iyer")
	v.post("/settings/users", url.Values{"name": {"x"}}).has(t, 403)
}

func TestTokens(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/tokens").has(t, 200, "Four programs can use the API. One token ends in 9 days.", "3 Jan 2027, in 9 days", "Old build job, revoked on 1 December 2026.", "Today, 05:30From 10.10.0.88", "M. Okafor")
	v.post("/settings/tokens", url.Values{"name": {""}, "role": {"reviewer"}, "ends": {"90"}}).has(t, 400, "No token was made. 2 fields need a look: the name and the role.")
	a := v.post("/settings/tokens", url.Values{"name": {"Dash <i>"}, "role": {"viewer"}, "ends": {"30"}})
	a.has(t, 200, "The token Dash <i> was made", "curl -H", "https://console.example.com/api/v1/findings?verdict=exposed", "24 January 2027")
	v.checkPage(a)
	v.post("/settings/tokens/"+demo.ID("token", "Monitoring")+"/revoke", nil).has(t, 200, "The token is revoked.", "Monitoring, revoked on 25 December 2026.")
	v.post("/settings/tokens/"+demo.ID("token", "Monitoring")+"/revoke", nil).has(t, 409)
	visit(t, demo.Options{Size: demo.Small}, "m.okafor").get("/settings/tokens").has(t, 200, "No program uses the API")
}

func TestDueDates(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/due-dates").has(t, 200, "Show what it changes", "Since 14 September 2026", "M. Okafor", "180", "late today. A due date never closes anything.")
	form := url.Values{"kev-all": {"14"}, "critical-all": {"15"}, "high-all": {"30"}, "high-net": {"14"}, "medium-all": {"90"}, "medium-net": {"30"}, "low-all": {"180"}, "do": {"preview"}}
	v.get("/settings/due-dates")
	a := v.post("/settings/due-dates", form)
	a.has(t, 200, "Not saved yet.", "would get an earlier date", "Late today:", "Save as version 2", "Discard", "For example")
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
	v.post("/settings/due-dates", form).has(t, 200, "Version 2 is in force.", "on the internet 14", "14 September 2026 to 25 December 2026")
	v.post("/settings/due-dates", url.Values{"do": {"off"}}).has(t, 200, "The due dates are switched off.", "Off. No finding has a due date, so none can be late.", "Switch the due dates on", "exposed findings get a date")

	// Rules that somebody has set through the API and that the matrix cannot
	// show are named, not lost in silence.
	if a := v.json("POST", "/api/v1/targets", `{"rules":[{"name":"Edge","days":3,"reachable":["yes"]}]}`, nil); a.Status != 200 {
		t.Fatalf("the API: %d %s", a.Status, a.Body)
	}
	v.get("/settings/due-dates").has(t, 200, "The policy in force has rules that this page cannot show. Edge (3 days).")
}

func TestNotifications(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/notifications").has(t, 200, "Three destinations. One of them does not accept messages now.", "Failing since today, 05:13", "Who hears what", "Access reduced", "A scan refused a repair")
	chat, mail := "/settings/notifications/"+demo.ID("destination", "Operations chat"), "/settings/notifications/"+demo.ID("destination", "Mail to operations")
	v.get(chat).has(t, 200, "1 of 3", "This destination does not accept messages since today, 05:13 UTC.", "403 Forbidden", "The secret on the other side may have been changed.", "Three messages wait, the next try is at 08:20 UTC.", "Provaset-Signature")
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

	// The usual label of a link to an own report, on the same page. A mistake in one
	// part stores nothing of the other.
	v.post("/settings/reports", url.Values{"dom": {"fennmark.example"}, "from": {"Threat intelligence"}, "label": {"TLP:RED"}}).has(t, 400, "Nothing was changed.", "the label")
	v.get("/settings/reports").has(t, 200, "Reports and mail").hasNot(t, "retention.report_days")
	a = v.post("/settings/reports", url.Values{"dom": {""}, "from": {"Threat intelligence"}, "label": {"TLP:GREEN"}})
	a.has(t, 200, "Reports go out as a link only.")
	if !strings.Contains(a.Body, `<option value="TLP:GREEN" selected>`) || !strings.Contains(a.Body, `value="Threat intelligence"`) {
		t.Error("the usual label is not on the page")
	}
	visit(t, demo.Options{Size: demo.Small}, "m.okafor").get("/settings/notifications").has(t, 200, "Nobody gets a message")
}

func TestAuditLog(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/audit").has(t, 200, "Today25 December, times in UTC", "Yesterday24 December, times in UTC", "Nobody signed in", "Token Ticket sync", "Refused", "With password and one-time code")
	v.get("/settings/audit?who=token").has(t, 200, "1 entry", "Who: A token").hasNot(t, "Nobody signed in198")
	v.get("/settings/audit?who=t.brandt&q=vault-01&when=two&since=2026-12-24&until=2026-12-25").has(t, 200, "Nothing in this time fits the filters")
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

	// An auditor reads the log and the export, and is led to no page that says no.
	v.as("audit-2026")
	a = v.get("/settings/audit?when=any")
	a.has(t, 200, "Exported the audit log", "With password and one-time code")
	v.checkPage(a)
	v.get("/settings/audit?who=j.hale&when=any").has(t, 200, "Who: J. Hale")
	if a := v.get("/settings/audit/export?format=csv&when=any"); a.Status != 200 {
		t.Errorf("the export for an auditor: %d", a.Status)
	}
	v.get("/settings/audit/export?format=exe").has(t, 400)
}

// A message that nobody has tried does not show the answer to another one.
func TestAMessageBehindAnotherOne(t *testing.T) {
	for want, x := range map[string]core.Delivery{
		"Waits behind another one":    {State: core.DeliveryPending, LastError: "connection refused"},
		"On its way":                  {State: core.DeliveryPending},
		"Waits for the next try":      {State: core.DeliveryPending, Attempts: 1, LastError: "connection refused"},
		"Waits for the daily summary": {State: core.DeliveryPending, Digest: true},
	} {
		if row := newSentRow(x); row.Mark.Text != want || (row.LastError != "") != (x.Attempts > 0) {
			t.Errorf("%q: %+v", want, row)
		}
	}
}

func TestOneMessageForOneScan(t *testing.T) {
	v := visit(t, demo.Options{Pace: 1 << 40}, "j.hale")
	a := v.post("/machines/"+machineOf("web-03")+"/check", nil).has(t, 200, "This machine is being checked now.")
	if n := strings.Count(a.Body, "Open the scan"); n != 1 {
		t.Errorf("%d buttons lead to the scan", n)
	}
}

// TestSettingsStart: one line for each page, with what it says today, and only
// for who may open it.
func TestSettingsStart(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "m.okafor")
	v.get("/settings").has(t, 200, "Operations chat does not accept messages since today, 05:13 UTC. Three messages wait. Look at it", "11 people, 2 admins", "7 teams with members, machines and a destination",
		"14 days when attackers use a flaw, 15 to 180 by priority", "3 destinations, one does not accept messages", "Content 42, 18 hours old")
	v.as("j.hale")
	v.get("/settings").has(t, 200, "What you see here depends on your role", "Detection content").hasNot(t, "Operations chat", "API tokens", "Audit log", "Notifications")
	v.as("audit-2026")
	v.get("/settings").has(t, 200, "Audit log").hasNot(t, "API tokens")
	visit(t, demo.Options{Size: demo.Empty}, "m.okafor").get("/settings").has(t, 200, "No team yet", "No program uses the API", "Nobody gets a message")
}

func TestTeams(t *testing.T) {
	for _, opts := range []demo.Options{{Size: demo.Usual}, {Size: demo.Large, Hostile: true}} {
		v := visit(t, opts, "m.okafor")
		for _, m := range regexp.MustCompile(`href="(/settings/teams/[a-z2-7]{26})"`).FindAllStringSubmatch(v.get("/settings/teams").Body, -1) {
			a := v.get(m[1])
			a.has(t, 200, "Name and members", "Texts of the owner that mean this team", "Save the team")
			v.checkPage(a)
			if raw := rawHostile(a.Body); raw != "" {
				t.Errorf("%s has the raw text %q", m[1], raw)
			}
		}
	}

	v := visit(t, demo.Options{}, "m.okafor")
	team := v.get("/settings/teams").href(t, "/settings/teams/new")
	form := url.Values{"tname": {""}, "towner": {"Night, night"}, "member": {demo.ID("user", "j.hale")}}
	a := v.post("/settings/teams", form)
	a.has(t, 400, "No team was added.", "1 field needs a look: the name", "Everything you typed is still here.")
	if !strings.Contains(a.Body, `value="`+demo.ID("user", "j.hale")+`" checked`) || !strings.Contains(a.Body, `value="Night, night"`) {
		t.Error("the refused form has lost what was typed")
	}
	v.checkPage(a)
	form.Set("tname", "Night shift")
	form.Set("ttags", "nowhere")
	v.post("/settings/teams", form).has(t, 200, "Night shift was added. No machine belongs to it.", "Owners Night shift and Night, tag nowhere")
	v.post("/settings/teams", form).has(t, 409, "No team was added.", "the name")
	for _, m := range regexp.MustCompile(`href="(/settings/teams/[a-z2-7]{26})">([^<]*)<`).FindAllStringSubmatch(v.get("/settings/teams").Body, -1) {
		if m[2] == "Night shift" {
			team = m[1]
		}
	}
	v.get(team).has(t, 200, "No machine belongs to it. One member.", "@night-shift")
	form.Del("member")
	v.post(team, form).has(t, 200, "Night shift is stored. Nobody is in it yet, so a task for it would tell no one.")
	v.get("/settings/teams").has(t, 200, "Night shift has nobody. A task for it would tell no one.")
	form.Set("tname", strings.Repeat("x", 61))
	v.post(team, form).has(t, 400, "The team was not changed.")
	v.as("j.hale")
	v.get(team).has(t, 403)
	v.post(team+"/delete", nil).has(t, 403)
	v.as("m.okafor")
	v.post(team+"/delete", nil).has(t, 200, "Night shift was deleted. Its tasks have nobody now.")
	v.get(team).has(t, 404)
	visit(t, demo.Options{Size: demo.Empty}, "m.okafor").get("/settings/teams").has(t, 200, "There is no team yet")
}

// TestAppearance: a person chooses the own look, on the page and back to that
// of the organisation.
func TestAppearance(t *testing.T) {
	v := visit(t, demo.Options{}, "r.lindqvist")
	a := v.get("/account/appearance")
	a.has(t, 200, "Only for you.", "As my role", "High contrast", "The board, what is new, what attackers use")
	form := formOn(a, "/account/appearance")
	form.Set("palette", "kiln")
	form.Set("density", "compact")
	form.Set("start", "audit")
	a = v.post("/account/appearance", form)
	a.has(t, 200, "Saved. Every device where you sign in looks like this now.")
	if !strings.Contains(a.Body, `data-palette="kiln"`) || !strings.Contains(a.Body, `data-density="compact"`) || !strings.Contains(a.Body, `name="start" value="audit" checked`) {
		t.Error("the choice is not on the next page")
	}
	form.Set("do", "usual")
	a = v.post("/account/appearance", form)
	a.has(t, 200, "Your pages look as the organisation has them now.")
	if !strings.Contains(a.Body, `<html lang="en" data-palette="harbour"`) || !strings.Contains(a.Body, `name="start" value="" checked`) {
		t.Error("the look is not that of the organisation again")
	}
	v.post("/account/appearance", url.Values{"palette": {"pink"}}).has(t, 400)
}

// TestLookOfTheOrganisation: a colour is shown before it is stored, and the
// choice of the people can be taken away.
func TestLookOfTheOrganisation(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	form := formOn(v.get("/settings/appearance"), "/settings/appearance")
	form.Set("ocol", "#0b7a4b")
	form.Set("do", "show")
	a := v.post("/settings/appearance", form)
	a.has(t, 200, "Not saved yet. The preview shows the colour.", "White text on the frame has")
	v.checkPage(a)
	sheet := a.href(t, "/settings/appearance/colour/")
	if css := v.get(sheet); css.Status != 200 || !strings.Contains(css.Body, `[data-palette="org"]`) || !strings.HasPrefix(css.Header.Get("Content-Type"), "text/css") {
		t.Errorf("the style sheet of the preview: %d %s", css.Status, css.Header.Get("Content-Type"))
	}
	v.get("/settings/appearance/colour/x.css").has(t, 404)
	form.Set("ocol", "green")
	v.post("/settings/appearance", form).has(t, 400, "This colour cannot be shown.", "the colour")
	form.Set("do", "save")
	v.post("/settings/appearance", form).has(t, 400, "Nothing was saved.")
	form.Set("ocol", "#0b7a4b")
	form.Set("palette", "org")
	form.Set("oname", "Harbour town")
	form.Del("may")
	v.post("/settings/appearance", form).has(t, 200, "The look is stored. Everybody has these colours now. High contrast can still be chosen.", "Harbour town")
	v.as("j.hale")
	a = v.get("/account/appearance")
	a.has(t, 200, "An admin has chosen the colours for everybody.").hasNot(t, "Cobalt")
	v.get("/settings/appearance").has(t, 403)
	v.get(sheet).has(t, 403)
	// Without the colour the theme goes too.
	v.as("m.okafor")
	form.Set("seen", v.get("/settings/appearance").value(t, "seen")) // the page is opened again
	form.Set("ocol", "")
	v.post("/settings/appearance", form).has(t, 200, "Give a colour, and this shows what the console makes of it").hasNot(t, "Harbour town High")
}

// TestWall: a key opens the screen and nothing else, and a screen without a key
// that works has no number.
// TestWallSaysWhatIsNotDecided: a zero beside "Used in attacks" would say that no
// machine has such a flaw, also when nobody can tell.
func TestWallSaysWhatIsNotDecided(t *testing.T) {
	for want, f := range map[string]core.FiguresBlock{"1 not decided": {Machines: 18, UsedUndecided: 1}, "2 more not decided": {Machines: 18, UsedMachines: 3, UsedUndecided: 2}, "": {Machines: 18, UsedMachines: 3}} {
		page := newWallPage(core.WallScreen{Figures: &f}, demo.Now)
		if got := page.Rows[0]; got.Text != "Used in attacks" || got.N != f.UsedMachines || got.More != want {
			t.Errorf("%+v, want %q", got, want)
		}
	}
}

func TestWall(t *testing.T) {
	for _, names := range []bool{false, true} {
		v := visit(t, demo.Options{Size: demo.Large}, "m.okafor")
		form := url.Values{"name": {"Operations room"}, "wgroup": {"owner"}, "wends": {"180"}}
		if names {
			form.Set("wnames", "1")
		}
		a := v.post("/settings/walls", form)
		a.has(t, 200, "The key for Operations room", "It is shown only now.", "It ends on 23 June 2027.")
		v.checkPage(a)
		path := regexp.MustCompile(`/wall/open\?key=wall_[A-Za-z0-9_-]{43}`).FindString(a.text())
		v.as("")
		if a := v.get(path); a.Status != 303 || a.Header.Get("Location") != "/wall" {
			t.Fatalf("the key opens %d %s", a.Status, a.Header.Get("Location"))
		}
		a = v.get("/wall")
		a.has(t, 200, "Open to attack now, proven", "on 50 of 500 machines", "Containers", "Exposed, used in attacks 4", "30 days")
		if strings.Contains(a.Body, "<a ") || strings.Contains(a.Body, "<form") {
			t.Error("the screen has a link or a form")
		}
		v.checkPage(a)
		if got := strings.Contains(a.Body, "Do first"); got != names {
			t.Errorf("names %v: the updates are there: %v", names, got)
		}
		if got := strings.Contains(a.Body, "ledger"); got != names {
			t.Errorf("names %v: a machine is named: %v", names, got)
		}
		if a := v.get("/findings"); a.Status == 200 {
			t.Error("the key opens the findings")
		}
		v.as("m.okafor")
		list := v.get("/settings/walls")
		list.has(t, 200, "One screen", "Operations room", "Now")
		v.post(list.href(t, "/settings/walls/"), nil).has(t, 200, "The key is revoked. The screen goes dark within a minute.", "Operations room, revoked on 25 December 2026.")
		v.get("/wall").has(t, 401, "The key of this screen is over").hasNot(t, "Containers", "Exposed")
		v.as("m.okafor")
		v.post("/settings/walls", form).has(t, 200, "The key for Operations room")
	}

	// A screen shows its numbers with what makes them doubtful.
	wrong := visit(t, demo.Options{Gaps: true}, "m.okafor")
	opened := wrong.post("/settings/walls", url.Values{"name": {"Hall"}, "wgroup": {"owner"}, "wends": {"30"}})
	wrong.as("")
	wrong.get(regexp.MustCompile(`/wall/open\?key=wall_[A-Za-z0-9_-]{43}`).FindString(opened.text()))
	wrong.checkPage(wrong.get("/wall").has(t, 200, "The clock is wrong, or it was: something here is from 19 January 2027"))

	v := visit(t, demo.Options{}, "m.okafor")
	v.post("/settings/walls", url.Values{"name": {""}, "wgroup": {"owner"}, "wends": {"30"}, "wtag": {"a,b"}}).has(t, 400, "No key was made.", "the name")
	v.get("/wall/open?key=wall_nothing").has(t, 401, "The key of this screen is over")
	v.get("/wall").has(t, 401, "The key of this screen is over")
	hostile := visit(t, demo.Options{Size: demo.Large, Hostile: true}, "m.okafor")
	a := hostile.post("/settings/walls", url.Values{"name": {"Hall"}, "wgroup": {"tag"}, "wends": {"30"}, "wnames": {"1"}})
	hostile.get(regexp.MustCompile(`/wall/open\?key=wall_[A-Za-z0-9_-]{43}`).FindString(a.text()))
	if a = hostile.get("/wall"); a.Status != 200 || rawHostile(a.Body) != "" {
		t.Errorf("hostile text on the screen: %d %q", a.Status, rawHostile(a.Body))
	}
}

func TestOwnReports(t *testing.T) {
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get("/own-reports").has(t, 200, "There is no link yet")
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get("/own-reports")
	a.has(t, 200, "Loader review, payments cluster", "CVE-2023-4911", "Tag payments", "TLP:AMBER", "to be read again").hasNot(t, "Add a link", "Delete")
	if !strings.Contains(a.Body, `href="https://intel.example/reports/2026-118" rel="noreferrer"`) {
		t.Error("the link says where it is opened from")
	}
	v.get("/own-reports?for=product").has(t, 200, "How we restart sshd").hasNot(t, "Loader review")
	v.get("/own-reports?for=nonsense").has(t, 400)
	v.post("/own-reports", url.Values{}).has(t, 403)

	v.as("j.hale")
	form := url.Values{"title": {"Loader flaws, incident of October"}, "url": {"http://wiki.example/ti/2026-020"}, "kind": {"report"}, "day": {"2026-12-25"}, "review": {"soon"}, "for": {"cve"}, "cves": {"CVE-2023-4911, nonsense"}, "handling": {"other"}, "word": {"tlp:red"}}
	a = v.post("/own-reports", form)
	a.has(t, 400, "The link was not added.", "the day to read it again", "Everything you typed is still here.")
	v.checkPage(a)
	form.Set("review", "2027-06-25")
	v.post("/own-reports", form).has(t, 400, "The link was not added.", "the address")
	form.Set("cves", "nonsense, CVE-2023-4911")
	form.Set("url", "https://wiki.example/ti/2026-020")
	form.Set("word", "Internal")
	v.post("/own-reports", form).has(t, 400, "nonsense: Name a flaw such as CVE-2023-46604.")
	form.Set("word", "TLP:RED")
	form.Set("cves", "CVE-2023-4911")
	v.post("/own-reports", form).has(t, 400, "TLP:RED is meant for named people only.")
	form.Set("handling", "TLP:GREEN")
	form.Set("cves", "CVE-2023-4911, CVE-2021-3156")
	v.post("/own-reports", form).has(t, 200, "2 links are stored. One for each flaw.", "Loader flaws, incident of October")

	list := v.get("/own-reports?q=Loader+flaws")
	ids := regexp.MustCompile(`name="link" value="([a-z2-7]{26})"`).FindAllStringSubmatch(list.Body, -1)
	if len(ids) != 2 {
		t.Fatalf("%d links", len(ids))
	}
	v.post("/own-reports/selection", url.Values{"do": {"change"}}).has(t, 200, "Nothing was changed. Select a link first.")
	v.post("/own-reports/selection", url.Values{"do": {"change"}, "link": {ids[0][1], ids[1][1]}}).has(t, 200, "One link can be changed at a time.")
	a = v.post("/own-reports/selection", url.Values{"do": {"change"}, "link": {ids[0][1]}})
	a.has(t, 200, "Change a link")
	path := "/own-reports/" + ids[0][1]
	change := formOn(a, path)
	if change.Get("handling") != "TLP:GREEN" || change.Get("review") != "2027-06-25" {
		t.Errorf("the form of a link has %v", change)
	}
	change.Set("title", "Loader flaws, incident of November")
	change.Set("review", "")
	v.post(path, change).has(t, 200, "The link is stored. It stands wherever CVE-", "incident of November")
	change.Set("seen", v.get(path).value(t, "seen"))
	change.Set("title", "")
	v.post(path, change).has(t, 400, "The link was not changed.", "the title")
	v.post(path+"/delete", nil).has(t, 200, "The link is deleted.").hasNot(t, "incident of November")
	v.post("/own-reports/selection", url.Values{"do": {"delete"}, "link": {ids[1][1]}}).has(t, 200, "1 link is deleted.").hasNot(t, "incident of October")
	v.get(path).has(t, 404)

	csv := "title,url,target,handling,colour\nBrowser flaws,https://wiki.example/1,CVE-2026-119373,green,red\nBoard paper,https://wiki.example/2,CVE-2023-4911,TLP:RED,\nBuild rules,https://wiki.example/3,tag:build,,\n"
	v.post("/own-reports/import", url.Values{"lines": {" "}}).has(t, 400, "Nothing was stored.", "Choose a file with these columns")
	v.post("/own-reports/import", url.Values{"lines": {"a,b\n1,2"}}).has(t, 400, "Nothing was stored.", "a column target has to be there")
	a = v.post("/own-reports/import", url.Values{"lines": {csv}})
	a.has(t, 200, "3 lines: 2 new, 0 changed, 1 refused", "Refused: TLP:RED is meant for named people only.", "Columns that nobody knows are left out: colour.", "Store 2 links, leave 1 out")
	v.checkPage(a)
	i := strings.LastIndex(a.Body, `action="/own-reports/import"`)
	kept := formOn(answer{Body: a.Body[i:]}, "/own-reports/import")
	kept.Set("do", "store")
	v.post("/own-reports/import", kept).has(t, 200, "2 links are stored.", "Browser flaws", "Tag build").hasNot(t, "Board paper")
}

// TestAbout: what the page says comes from the console, and what needs a look
// is counted.
func TestAbout(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "m.okafor")
	a := v.get("/settings/about")
	a.has(t, 200, "The console runs. One thing needs a look.", "Answers in", "Good until 7 January 2027", "3 wait", "Operations chat does not accept them", "Runs since", "Findings with their history, tasks and commentsAlways96.0 MB", "Logs of scansAlways71.0 MB", "The sizes are those of today, 04:02 UTC.").hasNot(t, "Audit log400")
	v.s.opts.ScanReportDays, v.s.opts.AuditDays, v.s.opts.Health = 200, 400, func(context.Context) error { return errors.New("the disk is gone") }
	v.get("/settings/about").has(t, 200, "Two things need a look.", "Does not answer", "Audit log400 days", "Logs of scans200 days. The commands 30 days").hasNot(t, "the disk is gone")
	v.as("j.hale")
	v.get("/settings/about").has(t, 403, "the page about the console")
	visit(t, demo.Options{Stale: true}, "m.okafor").get("/settings/about").has(t, 200, "Could not be fetched")
	visit(t, demo.Options{Stopped: true}, "m.okafor").get("/settings/about").has(t, 200, "Everything is stopped")
}

type newerContent struct{ core.Content }

func (c newerContent) Status(ctx context.Context, p core.Principal) (core.ContentStatus, error) {
	s, err := c.Content.Status(ctx, p)
	s.LastError = core.ContentTooNew + " Update the console, and it takes the content by itself. What the source said: the index needs engine 0.6.0, this is 0.5.0"
	return s, err
}

// A source with content for a newer version is no fault of the network, and nobody has to
// look for one.
func TestContentForANewerVersion(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.s.opts.Services.Content = newerContent{v.s.opts.Services.Content}
	page := v.get("/settings/content").has(t, 200, "The content at the source is for a newer version of Provaset.", "Update the console first", "the index needs engine 0.6.0, this is 0.5.0")
	page.hasNot(t, "firewall", "its signature was not right")
	v.checkPage(page)
	v.checkPage(v.get("/settings/about").has(t, 200, "Needs a newer version of Provaset", "Version 42 stays in use until the console is updated"))
}
