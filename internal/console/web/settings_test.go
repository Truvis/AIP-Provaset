package web

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

const aID = `[a-z2-7]{26}`

// settingsPages are where the walk over the area begins: the list and each of its entries.
var settingsPages = []string{"/settings", "/settings/discovery", "/settings/logins", "/settings/logins/new", "/settings/logins/new?how=own", "/settings/logins/refused", "/settings/logins/host-keys", "/settings/users", "/settings/users/new", "/settings/teams/new",
	"/settings/content", "/settings/content/checks", "/settings/content/checks?origin=feed", "/settings/content/checks?quality=unread", "/settings/content/gaps", "/settings/content/links", "/settings/content/links/new", "/settings/content/links/import", "/settings/due-dates", "/settings/notifications",
	"/settings/notifications/new?kind=smtp", "/settings/notifications/new?kind=webhook", "/settings/reports/brands", "/settings/api", "/settings/api/tokens/new", "/settings/api/screens/new", "/settings/appearance", "/settings/logs", "/settings/logs?of=console", "/settings/audit", "/settings/about",
	"/account", "/account/password", "/account/totp", "/reauth"}

// TestSettingsPages is the walk over the area. It is the first test of it.
func TestSettingsPages(t *testing.T) {
	walk(t, settingsPages, `^/(settings|account)\b`)
}

// TestReviewPages walks over what only a reviewer opens.
func TestReviewPages(t *testing.T) {
	for _, opts := range []demo.Options{{}, {Hostile: true}, {Size: demo.Small}} {
		v := visit(t, opts, "r.lindqvist")
		list := v.get("/settings/content/checks?st=wait").has(t, 200)
		v.checkPage(list)
		n := 0
		for _, m := range regexp.MustCompile(`href="(/settings/content/review/[^"]+)"`).FindAllStringSubmatch(list.Body, -1) {
			a := v.get(m[1]).has(t, 200)
			v.checkPage(a)
			if raw := rawHostile(a.Body); raw != "" {
				t.Errorf("%s has the raw text %q", m[1], raw)
			}
			n++
		}
		if opts.Size == "" && n < 4 {
			t.Errorf("%d files wait", n)
		}
	}
}

// TestHostileSettings: hostile text reaches these pages, and comes out as text.
func TestHostileSettings(t *testing.T) {
	v := visit(t, demo.Options{Hostile: true}, "m.okafor")
	for _, path := range []string{"/settings/audit?when=any", "/settings/users", "/settings/notifications", "/settings/api", "/settings/logins", "/settings/discovery", "/settings/content/links", "/settings/logs"} {
		a := v.get(path).has(t, 200)
		if raw := rawHostile(a.Body); raw != "" {
			t.Errorf("%s has the raw text %q", path, raw)
		}
		if body := typed.ReplaceAllString(a.Body, ""); !strings.Contains(body, "&lt;script&gt;") && !strings.Contains(body, "&lt;img") && !strings.Contains(body, "\\u202e") {
			t.Errorf("%s has no hostile text, so this test proves nothing for it", path)
		}
	}
}

// TestSettingsList: twelve entries in one list without groups, each only for who may open it, and
// what needs somebody says so at its entry.
func TestSettingsList(t *testing.T) {
	entries := func(a answer) (out []string) {
		_, list, _ := strings.Cut(a.Body, `<nav aria-label="Settings"`)
		list, _, _ = strings.Cut(list, "</nav>")
		for _, m := range regexp.MustCompile(`(?s)<a href="(/settings[^"]*)"`).FindAllStringSubmatch(list, -1) {
			out = append(out, m[1])
		}
		if strings.Contains(list, "<h2") || strings.Contains(list, "<h3") {
			t.Error("the list has groups")
		}
		return out
	}
	every := []string{"/settings/discovery", "/settings/logins", "/settings/users", "/settings/content", "/settings/due-dates", "/settings/notifications", "/settings/reports/brands", "/settings/api", "/settings/appearance", "/settings/logs", "/settings/audit", "/settings/about"}
	v := visit(t, demo.Options{}, "m.okafor")
	if got := entries(v.get("/settings")); !slices.Equal(got, every) {
		t.Errorf("an admin has %q", got)
	}
	for name, not := range map[string][]string{
		"j.hale":     {"/settings/users", "/settings/due-dates", "/settings/notifications", "/settings/api", "/settings/appearance", "/settings/audit", "/settings/about"},
		"l.costa":    {"/settings/discovery", "/settings/logins", "/settings/users", "/settings/audit", "/settings/api", "/settings/about"},
		"audit-2026": {"/settings/discovery", "/settings/logins", "/settings/users", "/settings/api", "/settings/about"},
	} {
		v.as(name)
		got := entries(v.get("/settings").has(t, 200))
		if len(got) == 0 || !slices.Contains(got, "/settings/content") {
			t.Errorf("%s has %q", name, got)
		}
		for _, path := range not {
			if slices.Contains(got, path) {
				t.Errorf("%s is offered %s", name, path)
			}
		}
		if slices.Contains(got, "/settings/audit") != (name == "audit-2026") {
			t.Errorf("%s and the audit log: %q", name, got)
		}
	}
}

// TestSettingsMarks: an entry that needs somebody says what it needs, and a destination that takes
// no messages since when.
func TestSettingsMarks(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	a := v.get("/settings/due-dates").has(t, 200, "Logins and keysA host key has changed", "NotificationsRefused since 05:13 UTC")
	a.hasNot(t, "Detection contentNothing")
	v.checkPage(a)
	// Its page says it at the destination too, and the destination has the answer of the other side.
	v.get("/settings/notifications").has(t, 200, "Operations chat", "Refused since today, 05:13")
	// It is repaired: the mark is gone.
	chat := "/settings/notifications/" + demo.ID("destination", "Operations chat")
	v.post(chat+"/test", nil).has(t, 200)
	v.get("/settings/due-dates").has(t, 200).hasNot(t, "Refused since")
	// Who may not open an entry has no mark of it.
	v = visit(t, demo.Options{}, "l.costa")
	v.get("/settings").has(t, 200).hasNot(t, "Refused since", "A host key has changed")
	// Old content.
	visit(t, demo.Options{Stale: true}, "l.costa").get("/settings").has(t, 200, "Detection content9 days old")
}

func TestUsers(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/users").has(t, 200, "J. Hale", "Password to choose", "Disabled", "No one-time code", "S. Iyer", "Teams 5", "External audit 2026", "Auditor")
	a := v.post("/settings/users/new", url.Values{"name": {"a b"}, "dn": {""}})
	a.has(t, 400, "Choose at least one role.")
	if n := strings.Count(a.Body, `aria-invalid="true"`); n < 2 {
		t.Errorf("%d fields say what is wrong", n)
	}
	v.checkPage(a)
	v.post("/settings/users/new", url.Values{"name": {"j.hale"}, "dn": {"Another"}, "role": {"viewer"}}).has(t, 400, "There is a user with this name already.")
	v.post("/settings/users/new", url.Values{"name": {"x.y"}, "dn": {"X"}, "role": {"root"}}).has(t, 400)
	hale, okafor := "/settings/users/"+demo.ID("user", "j.hale"), "/settings/users/"+demo.ID("user", "m.okafor")
	v.get(hale).has(t, 200, "J. Hale", "Monitoring", "Firefox on Linux", "j.hale", "Last login")
	v.post(hale, url.Values{"dn": {"J. Hale"}, "role": {"viewer"}}).has(t, 200, "Saved")
	if got := formOn(v.get(hale), hale); !slices.Equal(got["role"], []string{"viewer"}) {
		t.Errorf("the roles are %q", got["role"])
	}
	v.post(hale, url.Values{"dn": {""}, "role": {"viewer"}}).has(t, 400)
	v.post(hale, url.Values{"do": {"disable"}}).has(t, 200, "Disabled", "Enable")

	// A new password is shown once, on the answer to the form, and never again.
	a = v.post(hale+"/reset-password", nil).has(t, 200, "one-time-", "It is shown only once.")
	secret := regexp.MustCompile(`one-time-[A-Za-z0-9-]+`).FindString(a.text())
	if a.Header.Get("Cache-Control") != "no-store" || secret == "" {
		t.Errorf("the page with the password: %q %q", secret, a.Header.Get("Cache-Control"))
	}
	v.get(hale).hasNot(t, secret)
	v.get("/settings/users").hasNot(t, secret)
	v.get("/settings/audit?when=any").has(t, 200).hasNot(t, secret)
	v.post(hale+"/reset-totp", nil).has(t, 200)

	// The last admin stays.
	v.post("/settings/users/"+demo.ID("user", "t.brandt"), url.Values{"do": {"disable"}}).has(t, 200)
	for _, form := range []url.Values{{"do": {"disable"}}, {"dn": {"M. Okafor"}, "role": {"viewer"}}} {
		v.post(okafor, form).has(t, 409, "M. Okafor is the last admin who can sign in.")
	}
	v.post(okafor+"/delete", nil).has(t, 409, "M. Okafor is the last admin")
	v.post(okafor+"/sessions", nil).has(t, 400)
	v.post(hale+"/delete", nil).has(t, 200)
	v.get("/settings/users").has(t, 200).hasNot(t, "J. Hale")
	v.get(hale).has(t, 404)

	// A new person can join teams at once.
	team := regexp.MustCompile(`name="team" value="(` + aID + `)"[^>]*>(?:<[^>]+>)*Web<`).FindStringSubmatch(v.get("/settings/users/new").Body)
	if team == nil {
		t.Fatal("no team can be chosen")
	}
	a = v.post("/settings/users/new", url.Values{"name": {"n.new"}, "dn": {"N. New"}, "role": {"contributor"}, "team": {team[1]}}).has(t, 200, "N. New", "one-time-", "It is shown only once.")
	v.checkPage(a)
	if got := formOn(v.get("/settings/teams/"+team[1]), "/settings/teams/"+team[1]); len(got["member"]) != 2 {
		t.Errorf("the team has %d people", len(got["member"]))
	}
	v.as("s.iyer")
	v.post("/settings/users/new", url.Values{"name": {"x"}}).has(t, 403)
}

func TestTeams(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	form := url.Values{"tname": {""}, "towner": {"Night, night"}, "member": {demo.ID("user", "j.hale")}}
	a := v.post("/settings/teams/new", form).has(t, 400)
	if !strings.Contains(a.Body, `value="`+demo.ID("user", "j.hale")+`" checked`) || !strings.Contains(a.Body, `value="Night, night"`) {
		t.Error("the refused form has lost what was typed")
	}
	v.checkPage(a)
	form.Set("tname", "Night shift")
	form.Set("ttags", "nowhere")
	v.post("/settings/teams/new", form).has(t, 200, "Night shift")
	v.post("/settings/teams/new", form).has(t, 409)
	team := regexp.MustCompile(`href="(/settings/teams/` + aID + `)">Night shift<`).FindStringSubmatch(v.get("/settings/users").Body)
	if team == nil {
		t.Fatal("the team is not in the list")
	}
	if got := formOn(v.get(team[1]), team[1]); got.Get("ttags") != "nowhere" || len(got["member"]) != 1 {
		t.Errorf("the team has %v", got)
	}
	form.Del("member")
	v.post(team[1], form).has(t, 200, "Nobody is in it")
	form.Set("tname", strings.Repeat("x", 61))
	v.post(team[1], form).has(t, 400)
	v.as("j.hale")
	v.get(team[1]).has(t, 403)
	v.post(team[1]+"/delete", nil).has(t, 403)
	v.as("m.okafor")
	v.post(team[1]+"/delete", nil).has(t, 200).hasNot(t, ">Night shift<")
	v.get(team[1]).has(t, 404)
	visit(t, demo.Options{Size: demo.Empty}, "m.okafor").get("/settings/users").has(t, 200, "No team yet")
}

// TestTokens: a token is shown once, on the answer to the form. No list, no address, no log and no
// later page has it.
func TestTokens(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/api").has(t, 200, "Tokens for programs 4", "In 9 days", "Made by M. Okafor", "from 10.10.0.88", "Old build job", "Import test", "Never", "Read, and start scans")
	v.post("/settings/api/tokens/new", url.Values{"name": {""}, "role": {"reviewer"}, "ends": {"2027-03-25"}}).has(t, 400)
	// The answer to the form is the page. Nothing is led on to an address that has the token.
	a := v.send("POST", "/settings/api/tokens/new", strings.NewReader(url.Values{"name": {"Dash <i>"}, "role": {"viewer"}, "ends": {"2027-01-24"}}.Encode()), ownForm).has(t, 200, "Dash <i>", "It is shown only once.", "curl", "https://console.example.com/api/v1/")
	token := regexp.MustCompile(`\b[a-z2-7]{52}\b`).FindString(a.Body)
	if token == "" || a.Header.Get("Cache-Control") != "no-store" || a.Header.Get("Location") != "" {
		t.Fatalf("the token is %q, %v", token, a.Header)
	}
	v.checkPage(a)
	for _, path := range []string{"/settings/api", "/settings/audit?when=any", "/settings/logs?of=console"} {
		v.get(path).has(t, 200).hasNot(t, token)
	}
	// It asks once more, and says what stops.
	v.get("/settings/api").has(t, 200, "Take away", "Programs that use Monitoring stop at once.", "Take it away")
	gone := "/settings/api/tokens/" + demo.ID("token", "Monitoring") + "/revoke"
	a = v.post(gone, nil).has(t, 200)
	if _, list, ok := strings.Cut(a.text(), "No longer in use"); !ok || !strings.Contains(list, "Monitoring") {
		t.Error("a token that was taken away is not with the ones of before")
	}
	v.post(gone, nil).has(t, 409)
	visit(t, demo.Options{Size: demo.Small}, "m.okafor").get("/settings/api").has(t, 200, "No program uses the API", "No screen yet")
}

func TestDueDates(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	page := v.get("/settings/due-dates").has(t, 200, "Used in attacks", "Critical", "Show what changes", "Switch off", "14 September 2026")
	form := formHaving(t, page, "/settings/due-dates", "critical-all")
	if form.Get("critical-all") != "15" || form.Get("high-net") != "" {
		t.Fatalf("the rules in force: %v", form)
	}
	form.Set("high-net", "14")
	form.Set("do", "preview")
	a := v.post("/settings/due-dates", form).has(t, 200, "Nothing is saved yet")
	v.checkPage(a)
	if got := formHaving(t, a, "/settings/due-dates", "critical-all"); got.Get("high-net") != "14" || got.Get("critical-all") != "15" {
		t.Errorf("the preview lost what was chosen: %v", got)
	}
	if got := formHaving(t, v.get("/settings/due-dates"), "/settings/due-dates", "critical-all"); got.Get("high-net") != "" {
		t.Error("looking at a change has saved it")
	}
	bad := url.Values{}
	for k, x := range form {
		bad[k] = x
	}
	bad.Set("high-net", "soon")
	bad.Set("low-all", "0")
	v.post("/settings/due-dates", bad).has(t, 400)
	form.Set("do", "save")
	v.post("/settings/due-dates", form).has(t, 200, "Saved", "CVEs on machines have another date now.").hasNot(t, "findings have")
	if got := formHaving(t, v.get("/settings/due-dates"), "/settings/due-dates", "critical-all"); got.Get("high-net") != "14" {
		t.Errorf("after the change: %v", got)
	}
	v.get("/settings/audit?when=any").has(t, 200, "Set the due dates")
	// Switching off asks once more, with what ends.
	ask := v.get("/settings/due-dates").has(t, 200, "Switch off", "Switch them off")
	if !regexp.MustCompile(`The dates of [\d,]+ CVEs on machines go\.`).MatchString(ask.text()) {
		t.Error("nothing says what ends with the dates")
	}
	off := v.post("/settings/due-dates", url.Values{"do": {"off"}}).has(t, 200, "Switch on", "No due dates are set", "Dates of CVEs on machines:")
	// The first dates after that are no other dates.
	on := formHaving(t, off, "/settings/due-dates", "critical-all")
	on.Set("do", "save")
	v.post("/settings/due-dates", on).has(t, 200, "CVEs on machines have a date now.").hasNot(t, "another date")

	// Rules that somebody has set through the API and that the page cannot show are named, not
	// lost in silence.
	if a := v.json("POST", "/api/v1/targets", `{"rules":[{"name":"Edge","days":3,"reachable":["yes"]}]}`, nil); a.Status != 200 {
		t.Fatalf("the API: %d %s", a.Status, a.Body)
	}
	v.get("/settings/due-dates").has(t, 200, "Edge")
	v.as("j.hale")
	v.get("/settings/due-dates").has(t, 403)
	v.post("/settings/due-dates", form).has(t, 403)
}

func TestNotifications(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/notifications").has(t, 200, "Refused since today, 05:13", "What is sent", "New and used in attacks", "Daily summary")
	chat, mail := "/settings/notifications/"+demo.ID("destination", "Operations chat"), "/settings/notifications/"+demo.ID("destination", "Mail to operations")
	v.get(chat).has(t, 200, "It takes no message since today, 05:13", "403 Forbidden", "3 messages wait, the next try is today, 08:20 UTC", "Waits for the next try", "Delivered")
	v.get(mail).has(t, 200, "Send again")
	v.post(chat+"/test", nil).has(t, 200, "The test has arrived").hasNot(t, "It takes no message")
	delivery := regexp.MustCompile(`name="delivery" value="([a-z2-7]+)"`).FindStringSubmatch(v.get(mail).Body)
	if delivery == nil {
		t.Fatal("no message can be sent again")
	}
	v.post(mail+"/resend", url.Values{"delivery": {delivery[1]}}).has(t, 200)

	// Mistakes in every field at once, and no secret comes back.
	const add = "/settings/notifications/new"
	v.post(add, url.Values{"kind": {"smtp"}, "name": {""}, "srv": {"mail.example.com"}, "port": {"99999"}, "from": {"x"}, "to": {""}, "usr": {"u"}, "pw": {"hunter2 hunter2"}}).has(t, 400, "The port is a number from 1 to 65535.").hasNot(t, "hunter2")
	a := v.post(add, url.Values{"kind": {"smtp"}, "name": {""}, "srv": {"mail.example.com"}, "port": {"465"}, "from": {"x"}, "to": {"a@example.com, b"}, "usr": {"u"}, "pw": {"hunter2 hunter2"}, "event-scan-failed": {"daily"}})
	a.has(t, 400, "b is no mail address.")
	if strings.Contains(a.Body, "hunter2") || !strings.Contains(a.Body, `<option value="daily" selected>`) {
		t.Error("the password is on the page, or the choice of an event is lost")
	}
	v.checkPage(a)
	v.post(add, url.Values{"kind": {"webhook"}, "name": {"Pager"}, "url": {"http://example.com"}, "sec": {"short"}}).has(t, 400)
	a = v.post(add, url.Values{"kind": {"webhook"}, "name": {"Pager"}, "url": {"https://pager.example.com/x"}, "sec": {"a long shared secret"}, "event-scan-failed": {"now"}}).has(t, 200, "Pager", "Send a test")
	// The secret is stored and no page shows it: an empty field keeps it.
	for _, page := range []answer{a, v.get("/settings/notifications"), v.get("/settings/audit?when=any")} {
		if strings.Contains(page.Body, "a long shared secret") {
			t.Errorf("%s has the secret", page.Path)
		}
	}
	v.post(add, url.Values{"kind": {"fax"}}).has(t, 400)
	// The help fits this form, which has a field for the port, and a server with its port is taken
	// apart.
	v.post(add, url.Values{"kind": {"smtp"}, "name": {"M"}, "srv": {""}, "port": {"465"}, "from": {"a@example.com"}, "to": {"b@example.com"}}).has(t, 400, "Name the mail server, for example mail.example.com.").hasNot(t, "with its port")
	apart := v.post(add, url.Values{"kind": {"smtp"}, "name": {""}, "srv": {"mail.example.com:587"}, "port": {"465"}, "from": {"a@example.com"}, "to": {"b@example.com"}}).has(t, 400)
	if got := formHaving(t, apart, add, "srv"); got.Get("srv") != "mail.example.com" || got.Get("port") != "587" {
		t.Errorf("the server with its port became %q and %q", got.Get("srv"), got.Get("port"))
	}
	// Without a network for messages nothing is sent, and the page says it.
	v.get("/settings/notifications").hasNot(t, "notification_networks")
	v.s.opts.NotificationsOff = true
	off := v.get("/settings/notifications").has(t, 200, "No message leaves this server", "notification_networks:", "then start the console again")
	off.hasNot(t, "Add mail", "Add a web address") // a long form would end in "switched off"
	v.checkPage(off)
	if a := v.send("GET", add+"?kind=smtp", nil, nil); a.Status != 303 || a.Header.Get("Location") != "/settings/notifications" {
		t.Errorf("the form is offered while messages are off: %d", a.Status)
	}
	v.s.opts.NotificationsOff = false
	v.post(chat, url.Values{"do": {"off"}}).has(t, 200, "Switch on")
	v.post(chat+"/delete", nil).has(t, 200).hasNot(t, ">Operations chat<")
	v.get(chat).has(t, 404)

	v.post("/settings/notifications", url.Values{"do": {"daily"}, "at": {"7 o'clock"}, "zone": {"Mars/Olympus"}}).has(t, 400)
	a = v.post("/settings/notifications", url.Values{"do": {"daily"}, "at": {"06:45"}, "zone": {"Europe/Lisbon"}}).has(t, 200)
	if got := formOn(a, "/settings/notifications"); got.Get("at") != "06:45" || got.Get("zone") != "Europe/Lisbon" {
		t.Errorf("the daily summary: %v", got)
	}
	v.post("/settings/reports", url.Values{"dom": {"fennmark.example, not a domain"}}).has(t, 422, "Nothing was saved.", "is no mail domain")
	v.post("/settings/reports", url.Values{"dom": {"Fennmark.example, @oriel.example"}}).has(t, 200, "Saved", "Report brands")

	// The usual label of a link to an own report, on the same page. A mistake in one
	// part stores nothing of the other.
	v.post("/settings/reports", url.Values{"dom": {"fennmark.example"}, "from": {"Threat intelligence"}, "label": {"TLP:RED"}}).has(t, 422, "Nothing was saved.", "Label")
	v.get("/settings/reports").has(t, 200, "Report brands").hasNot(t, "retention.report_days")
	a = v.post("/settings/reports", url.Values{"dom": {""}, "from": {"Threat intelligence"}, "label": {"TLP:GREEN"}})
	a.has(t, 200, "Saved")
	if !strings.Contains(a.Body, `<option value="TLP:GREEN" selected>`) || !strings.Contains(a.Body, `value="Threat intelligence"`) {
		t.Error("the usual label is not on the page")
	}
	visit(t, demo.Options{Size: demo.Small}, "m.okafor").get("/settings/notifications").has(t, 200, "Nobody gets a message")
}

// silentSince is a destination whose messages have not arrived for a while.
type silentSince struct {
	core.Destinations
	health core.DestinationHealth
}

func (f silentSince) Health(context.Context, core.Principal, string) (core.DestinationHealth, error) {
	return f.health, nil
}

// TestMailThatFailsForWeeks: a channel that is broken stays broken on every page until a message
// arrives, and the day on which that began does not move.
func TestMailThatFailsForWeeks(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	began := demo.Now.AddDate(0, 0, -22)
	v.s.opts.Services.Destinations = silentSince{v.s.opts.Services.Destinations, core.DestinationHealth{Any: true, FailingSince: began, Error: "connection refused"}}
	since := moment(demo.Now, began)
	v.get("/settings/notifications").has(t, 200, "Refused since "+since).hasNot(t, "None yet", "None in 7 days")
	v.get("/settings/users").has(t, 200, "NotificationsRefused since 3 Dec")
	v.get("/settings/about").has(t, 200, "MessagesRefused since "+since)
	v.get("/settings/notifications/"+demo.ID("destination", "Mail to operations")).has(t, 200, "It takes no message since "+since, "connection refused")
	v.s.opts.Services.Destinations = silentSince{v.s.opts.Services.Destinations, core.DestinationHealth{}}
	v.get("/settings/notifications").has(t, 200, "None yet").hasNot(t, "Refused")
	v.s.opts.Services.Destinations = silentSince{v.s.opts.Services.Destinations, core.DestinationHealth{Any: true, LastDelivered: demo.Now.AddDate(0, 0, -19)}}
	v.get("/settings/notifications").has(t, 200, "6 Dec, ").hasNot(t, "None", "Refused")
}

// A message that nobody has tried does not show the answer to another one.
func TestAMessageBehindAnotherOne(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	page := v.get("/settings/notifications/"+demo.ID("destination", "Mail to operations")).has(t, 200)
	if strings.Contains(page.text(), "Waits behind another one connection refused") {
		t.Error("a message that nobody tried has an error")
	}
	for want, x := range map[string]core.Delivery{
		"Waits behind another one":    {State: core.DeliveryPending, LastError: "connection refused"},
		"On its way":                  {State: core.DeliveryPending},
		"Waits for the next try":      {State: core.DeliveryPending, Attempts: 1, LastError: "connection refused"},
		"Waits for the daily summary": {State: core.DeliveryPending, Digest: true},
	} {
		if row := newSentRow(demo.Now, x); row.State != want || (row.Error != "") != (x.Attempts > 0) {
			t.Errorf("%q: %+v", want, row)
		}
	}
}

// Line 12 of MUST-HOLD: work that has ended was proven by nobody, so the words do not say it.
func TestEndedIsNotProven(t *testing.T) {
	if got := strings.ToLower(noticeText(core.NoticeTaskDone)); !strings.Contains(got, "ended") || strings.Contains(got, "fixed") || strings.Contains(got, "proven") {
		t.Errorf("the words are %q", got)
	}
}

func TestAuditLog(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/audit").has(t, 200, "Today, 07:12", "24 Dec, 14:05", "Nobody signed in", "Token Ticket sync", "Refused", "With password and one-time code")
	v.get("/settings/audit?who=token").has(t, 200, "Token Ticket sync").hasNot(t, "198.51.100.23")
	v.get("/settings/audit?who=t.brandt&q=vault-01&when=two&since=2026-12-24&until=2026-12-25").has(t, 200, "Nothing matches")
	v.get("/settings/audit?who=t.brandt&when=today").has(t, 200, "Nothing matches in this time", "1 entry at any time")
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
	if a := v.get("/settings/audit/export?format=json&when=any"); a.Status != 200 || strings.Count(a.Body, `"action"`) < 20 {
		t.Errorf("the JSON: %d, %d entries", a.Status, strings.Count(a.Body, `"action"`))
	}
	v.get("/settings/audit").has(t, 200, "Exported the audit log")

	// An auditor reads the log and the export, and changes nothing.
	v.as("audit-2026")
	a = v.get("/settings/audit?when=any").has(t, 200, "Exported the audit log")
	v.checkPage(a)
	v.get("/settings/audit?who=j.hale&when=any").has(t, 200, "J. Hale")
	v.get("/settings/audit/export?format=csv&when=any").has(t, 200)
	v.get("/settings/audit/export?format=exe").has(t, 400)
	v.as("l.costa")
	v.get("/settings/audit").has(t, 403)
	v.get("/settings/audit/export?format=csv").has(t, 403)
}

func TestOneMessageForOneScan(t *testing.T) {
	v := visit(t, demo.Options{Pace: 1 << 40}, "j.hale")
	a := v.post("/machines/"+machineOf("web-03")+"/check", nil).has(t, 200, "web-03", "Started today")
	if n := strings.Count(a.Body, "Open the scan"); n != 1 {
		t.Errorf("%d buttons lead to the scan", n)
	}
}

// TestLogs: the logs of scans are for everybody, what the console itself says only for an admin.
func TestLogsInSettings(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/logs").has(t, 200, "web-04", "The login was refused", "The console", "Write down", "Keep: every command", "30 days", "print-gw-01", "Writes everything down until today, 18:00")
	v.get("/settings/logs?of=console").has(t, 200, "A message could not be delivered", "destination: Operations", "New content is in use")
	problems := v.get("/settings/logs?of=console&problems=true").has(t, 200, "The content could not be updated")
	problems.hasNot(t, "New content is in use")
	v.get("/settings/logs?of=console&q=operations").has(t, 200, "A message could not be delivered").hasNot(t, "New content is in use")
	v.get("/settings/logs?of=console&q=nothing-like-it").has(t, 200, "Nothing matches")
	form := formHaving(t, v.get("/settings/logs"), "/settings/logs", "level")
	form.Set("level", "steps")
	if got := formHaving(t, v.post("/settings/logs", form).has(t, 200), "/settings/logs", "level"); got.Get("level") != "steps" {
		t.Errorf("the level is %q", got.Get("level"))
	}
	v.post("/settings/logs", url.Values{"level": {"everything"}}).has(t, 400)
	for _, name := range []string{"j.hale", "l.costa", "audit-2026"} {
		v.as(name)
		v.get("/settings/logs").has(t, 200, "web-04").hasNot(t, "Write down", "The console")
		v.get("/settings/logs?of=console").has(t, 403)
		v.post("/settings/logs", form).has(t, 403)
	}
}

// TestAbout: what the page says comes from the console, and it never says what an error was.
func TestAbout(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "m.okafor")
	v.get("/settings/about").has(t, 200, "Answers in", "good until 7 January 2027", "MessagesRefused since today, 05:13 UTC Operations chat", "Runs since", "96.0 MB", "Measured today, 04:02", "Last backup", "ClockRight", "free")
	v.s.opts.ScanReportDays, v.s.opts.AuditDays, v.s.opts.Health = 200, 400, func(context.Context) error { return errors.New("the disk is gone") }
	v.get("/settings/about").has(t, 200, "Does not answer", "Audit log400 days").hasNot(t, "the disk is gone")
	for _, name := range []string{"j.hale", "l.costa", "audit-2026"} {
		v.as(name)
		v.get("/settings/about").has(t, 403, "Your role does not allow this")
	}
	visit(t, demo.Options{Gaps: true}, "m.okafor").get("/settings/about").has(t, 200, "19 January 2027")
	visit(t, demo.Options{Stopped: true}, "m.okafor").get("/settings/about").has(t, 200, "stopped")
}
