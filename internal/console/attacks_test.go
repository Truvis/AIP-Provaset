package console

import (
	"net/url"
	"strings"
	"testing"

	"provaset/internal/console/core"
)

// attacksAndOneFlaw reads what is known about attacks through the whole console,
// with a content that has no lists: every answer but those of our own detections
// is "not known", and no machine is called clear for that.
func attacksAndOneFlaw(t *testing.T, c *client) {
	t.Helper()
	page := c.want("/api/v1/cves/CVE-2024-6387")
	if at(page, "machines") == 0.0 || at(page, "have") == 0.0 || text(page, "attacks.answer") != "not_looked" || text(page, "attacks.missing") != "no_data" || !strings.HasPrefix(text(page, "attacks.sentence"), "Not known. ") {
		t.Errorf("one flaw: %v %v %v", at(page, "machines"), at(page, "have"), at(page, "attacks"))
	}
	if n := at(page, "have").(float64) + at(page, "unknown").(float64) + at(page, "clear").(float64); n != at(page, "machines") {
		t.Errorf("%v machines in the parts, %v in all", n, at(page, "machines"))
	}
	query := text(page, "groups.0.query")
	if _, err := url.ParseQuery(query); err != nil || query == "" {
		t.Errorf("the query of a part: %q %v", query, err)
	}
	if l := c.want("/api/v1/cves/CVE-2024-6387/machines?" + query); text(l, "items.0.reason") == "" {
		t.Errorf("a machine without a reason: %v", at(l, "items.0"))
	}
	for _, path := range []string{"/api/v1/cves/CVE-2024-6387/machines/export?format=csv", "/cve/CVE-2024-6387/export?format=xlsx"} {
		if a := c.send("GET", path, "", nil); a.status != 200 || len(a.body) == 0 {
			t.Errorf("%s: %d", path, a.status)
		}
	}
	if r := c.want("/api/v1/cves/CVE-2099-7777"); at(r, "known") != false || at(r, "clear") != 0.0 || at(r, "unknown") != at(r, "machines") {
		t.Errorf("a flaw that nothing names: %v", r)
	}
	if r := c.want("/api/v1/cves/CVE-2023-4911/attacks"); text(r, "answer") != "exploited" || text(r, "statements.0.publisher") != "CISA" {
		t.Errorf("a flaw that our detection calls used: %v", r)
	}
	c.call("GET", "/api/v1/cves/openssl", nil, 404)
	// Our own detection says that CISA lists this one. The finding has the mark,
	// also when the content has no list.
	if l := c.want("/api/v1/findings?state=open&attacks=exploited"); len(at(l, "items").([]any)) == 0 || at(l, "items.0.used_in_attacks") != true || text(l, "items.0.attacks.answer") != "exploited" {
		t.Errorf("findings that attackers use: %v", l)
	}
	o := c.want("/api/v1/attacks")
	if text(o, "missing") != "no_data" || at(o, "settings.threat_reports") != true || len(at(o, "counts").([]any)) != 4 {
		t.Errorf("the lists: %v", o)
	}
	c.want("/api/v1/attacks/changes?cve=CVE-2023-4911")
	c.call("POST", "/api/v1/attacks/settings", map[string]any{"threat_reports": false}, 200)
	if s := c.want("/api/v1/attacks/settings"); at(s, "threat_reports") != false {
		t.Errorf("the settings: %v", s)
	}
	c.call("POST", "/api/v1/attacks/settings", map[string]any{"threat_reports": true}, 200)

	// The small things that pages show beside a list.
	scan := text(c.want("/api/v1/scans?limit=50"), "items.0.id")
	if x := c.want("/api/v1/scans/" + scan + "/times"); at(x, "machines") == nil || at(x, "slowest") == nil {
		t.Errorf("how long the machines took: %v", x)
	}
	first := c.call("POST", "/api/v1/requests/access", nil, 200)
	if again := c.call("POST", "/api/v1/requests/access", nil, 200); at(again, "owners") != 0.0 || at(again, "without_owner") != at(first, "without_owner") {
		t.Errorf("the owners are asked twice: %v, then %v", first, again)
	}
	if a := c.want("/api/v1/about"); at(a, "database_bytes") == 0.0 || text(a, "version") == "" || at(a, "backup_at") != nil {
		t.Errorf("the console about itself: %v", a)
	}
	// The button on the page of a CVE, as a browser sends it. The page is not
	// built yet.
	home := c.r.cfg.Server.PublicURL.String()
	sent := c.send("POST", "/cve/CVE-2024-6387/brief", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"handling": {"TLP:AMBER"}}.Encode()), "Origin", home, "Referer", home+"/cve/CVE-2024-6387")
	if sent.status != 303 || !strings.HasPrefix(sent.header.Get("Location"), "/reports/") {
		t.Fatalf("making a brief: %d %s", sent.status, sent.main())
	}
	eventually(t, "a threat brief", func() bool {
		r := c.want("/api/v1/reports?limit=1")
		return text(r, "items.0.definition.type") == "brief" && text(r, "items.0.state") == "ready"
	})
	made := c.want("/api/v1/reports?limit=1")
	if s := text(made, "items.0.outline.answer"); !strings.HasPrefix(s, "Whether attackers use a flaw in ") {
		t.Errorf("the brief begins with %q", s)
	}
	if p := c.want("/api/v1/cves/CVE-2024-6387"); at(p, "made_total") == 0.0 || text(p, "made.0.type") != "brief" {
		t.Errorf("the page of the flaw does not name the brief: %v", at(p, "made"))
	}
	// The tests after this one count the reports.
	admin := core.Principal{Kind: core.KindUser, ID: "x", UserID: "x", Name: "x", Roles: core.Roles{core.RoleAdmin, core.RoleOperator}}
	if err := c.r.parts.services.Reports.Delete(t.Context(), admin, text(made, "items.0.id")); err != nil {
		t.Error(err)
	}
}
