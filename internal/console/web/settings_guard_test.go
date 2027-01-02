package web

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// What protects the settings, the account and the sign-in. Each test goes over the table of routes,
// so a route that somebody adds later is in it.

// guarded are the routes of this area.
func guarded(s *Server) []Route {
	var out []Route
	for _, r := range s.routes {
		for _, start := range []string{"/settings", "/account", "/credentials", "/host-keys", "/access", "/login", "/logout", "/reauth", "/setup"} {
			if r.Pattern == start || strings.HasPrefix(r.Pattern, start+"/") {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

func pathOf(r Route, id string) string {
	return regexp.MustCompile(`\{[a-z]+\}`).ReplaceAllString(r.Pattern, id)
}

// TestNoFormFromAnotherSite: a form that another site sends changes nothing, whoever is signed in.
func TestNoFormFromAnotherSite(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	before, n := len(v.audit(t)), 0
	for _, r := range guarded(v.s) {
		if r.Method != post {
			continue
		}
		n++
		body := url.Values{"name": {"x"}, "dn": {"X"}, "role": {"viewer"}, "do": {"save"}, "pw": {demo.Password}}.Encode()
		for what, header := range map[string]map[string]string{
			"another site":      {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
			"a neighbour":       {"Origin": "https://other.example.com", "Sec-Fetch-Site": "same-site"},
			"an old browser":    {"Origin": "https://evil.example"},
			"a page of no site": {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
		} {
			header["Content-Type"] = "application/x-www-form-urlencoded"
			if a := v.send("POST", pathOf(r, demo.ID("user", "j.hale")), strings.NewReader(body), header); a.Status != 403 {
				t.Errorf("%s from %s: %d", r.name(), what, a.Status)
			}
		}
	}
	if n < 40 {
		t.Errorf("only %d forms were tried", n)
	}
	if after := len(v.audit(t)); after != before {
		t.Errorf("%d entries in the audit log after forms from other sites", after-before)
	}
	if a := v.get("/account"); a.Status != 200 {
		t.Error("another site has signed somebody out")
	}
}

// TestRolesInSettings: who may not do something gets no answer that says more than that, on every
// route of the area. What each role may is the table below, and not what the routes say of themselves.
func TestRolesInSettings(t *testing.T) {
	v := visit(t, demo.Options{}, "")
	reads := func(path string, starts ...string) bool {
		for _, x := range starts {
			if path == x || strings.HasPrefix(path, x+"/") {
				return true
			}
		}
		return false
	}
	everybody := []string{"/settings/content", "/settings/logs", "/settings/logins/refused", "/settings/logins/host-keys", "/account", "/reauth", "/logout", "/access", "/host-keys", "/settings/attacks"}
	may := func(name string, r Route) bool {
		if r.Pattern == "/settings" || reads(r.Pattern, "/account", "/reauth", "/logout") || r.Pattern == "/login" {
			return true
		}
		if r.Method == get && reads(r.Pattern, everybody...) && !reads(r.Pattern, "/settings/content/review", "/settings/content/links/new", "/settings/content/links/import", "/settings/content/links/{id}") {
			return true
		}
		switch name {
		case "r.lindqvist":
			return reads(r.Pattern, "/settings/content/review")
		case "audit-2026":
			return reads(r.Pattern, "/settings/audit")
		}
		return false
	}
	// A viewer, an auditor and a contributor change nothing here, and a reviewer only reviews.
	for _, name := range []string{"l.costa", "audit-2026", "t.nakamura", "r.lindqvist"} {
		v.as(name)
		before := len(v.audit(t))
		for _, r := range guarded(v.s) {
			if r.Access.kind == accessSetup || r.Access.kind == accessCodePending || may(name, r) {
				continue
			}
			path := pathOf(r, demo.ID("user", "j.hale"))
			var a answer
			if r.Method == post {
				a = v.send("POST", path, strings.NewReader("name=x&do=save"), ownForm)
			} else if a = v.send("GET", path, nil, nil); a.Status == 200 || a.Status == 404 {
				t.Errorf("%s opens %s with %d", name, r.name(), a.Status)
				continue
			}
			if a.Status != 403 {
				t.Errorf("%s as %s: %d %s", r.name(), name, a.Status, a.Header.Get("Location"))
			}
		}
		for _, e := range v.audit(t)[:len(v.audit(t))-before] {
			if e.Action != core.ActionDenied {
				t.Errorf("%s has left %q in the audit log", name, e.Action)
			}
		}
	}
	// Nobody who is not signed in gets further than the login.
	v.as("")
	for _, r := range guarded(v.s) {
		if r.Access.kind == accessSetup || r.Access.kind == accessPublic {
			continue
		}
		path := pathOf(r, demo.ID("user", "j.hale"))
		a := v.send("GET", path, nil, nil)
		if r.Method == post {
			a = v.send("POST", path, strings.NewReader("name=x"), ownForm)
		}
		if to := a.Header.Get("Location"); a.Status != 303 || !strings.HasPrefix(to, "/login") {
			t.Errorf("%s without a session: %d %q", r.name(), a.Status, to)
		}
	}
}

// TestReviewerFindsNoPath: what was read on a machine is for who works on it. The search of a
// reviewer, a viewer or an auditor does not say where a path stands (Doors 1 of MUST-HOLD), and no
// page of the settings names a path of this server to them.
func TestReviewerFindsNoPath(t *testing.T) {
	for name, finds := range map[string]bool{"j.hale": true, "m.okafor": true, "r.lindqvist": false, "l.costa": false, "audit-2026": false} {
		v := visit(t, demo.Options{}, name)
		a := v.get("/settings/logs?q=%2Fetc%2Fssh").has(t, 200)
		if got := strings.Contains(a.Body, `class="row"`); got != finds {
			t.Errorf("%s finds the logs with /etc/ssh: %v", name, got)
		}
	}
	for _, name := range []string{"r.lindqvist", "l.costa", "audit-2026"} {
		v := visit(t, demo.Options{}, name)
		for _, path := range []string{"/settings/content", "/settings/content/checks", "/settings/content/checks?st=wait", "/settings/content/review/CVE-2024-6387", "/settings/logins/refused", "/settings/logins/refused/" + machineOf("print-gw-02"), "/settings/logs", "/settings/content/gaps"} {
			a := v.get(path)
			if m := regexp.MustCompile(`/srv/|/var/lib/|/data/|/run/secrets`).FindString(a.text()); m != "" {
				t.Errorf("%s shows %s the path %s", path, name, m)
			}
		}
	}
}

// TestEveryChangeIsInTheAuditLog makes one change of each kind, and finds who did it.
func TestEveryChangeIsInTheAuditLog(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	chat, hale := "/settings/notifications/"+demo.ID("destination", "Operations chat"), "/settings/users/"+demo.ID("user", "j.hale")
	k := pendingKey(t, v, machineOf("legacy-billing-02"))
	shown := k.ID + "/" + k.Fingerprint
	for _, x := range []struct {
		path string
		form url.Values
	}{
		{"/settings/users/new", url.Values{"name": {"n.new"}, "dn": {"N. New"}, "role": {"viewer"}}},
		{hale, url.Values{"dn": {"J. Hale"}, "role": {"viewer"}}},
		{hale + "/sessions", url.Values{"do": {"all"}}},
		{hale + "/reset-password", nil},
		{hale + "/reset-totp", nil},
		{hale + "/delete", nil},
		{"/settings/teams/new", url.Values{"tname": {"Night shift"}}},
		{"/settings/api/tokens/new", url.Values{"name": {"Export"}, "role": {"viewer"}, "ends": {"2027-01-24"}}},
		{"/settings/api/tokens/" + demo.ID("token", "Monitoring") + "/revoke", nil},
		{"/settings/api/screens/new", url.Values{"name": {"Hall"}, "ends": {"2027-01-24"}}},
		{"/settings/due-dates", url.Values{"do": {"off"}}},
		{chat + "/test", nil},
		{chat, url.Values{"do": {"off"}}},
		{chat + "/delete", nil},
		{"/settings/notifications", url.Values{"do": {"daily"}, "at": {"06:45"}, "zone": {"Europe/Lisbon"}}},
		{"/settings/appearance", formOn(v.get("/settings/appearance"), "/settings/appearance")},
		{"/settings/logs", url.Values{"level": {"steps"}}},
		{"/settings/content/threat-reports", url.Values{}},
		{"/settings/logins/new", url.Values{"how": {"new"}, "name": {"fleet-2027"}}},
		{"/settings/logins/host-keys/" + machineOf("legacy-billing-02") + "/decide", url.Values{"do": {"compare"}, "shown": {shown}, "line": {k.Fingerprint}}},
		{"/settings/logins/host-keys/" + machineOf("legacy-billing-02") + "/change", url.Values{"what": {"keep"}, "shown": {shown}}},
		{"/settings/content/links/new", url.Values{"title": {"T"}, "url": {"https://wiki.example/1"}, "kind": {"report"}, "for": {"tag"}, "tag": {"web"}, "handling": {""}}},
	} {
		before := len(v.audit(t))
		a := v.post(x.path, x.form).has(t, 200)
		now := v.audit(t)
		if len(now) == before {
			t.Errorf("%s has left nothing in the audit log\n%.300s", x.path, a.text())
			continue
		}
		if e := now[0]; e.By.Name != "m.okafor" {
			t.Errorf("%s: %+v does not say who it was", x.path, e)
		}
	}
}
