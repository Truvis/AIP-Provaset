package web

import (
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// dropped are the forms of before design A whose page is gone, and what does the same now.
// Nobody has a link to a form, so none of them leads anywhere. The API keeps all of them.
var dropped = map[string]string{
	"POST /tasks":                 "POST /vulnerabilities/{key}",
	"POST /tasks/{id}":            "POST /vulnerabilities/{key}",
	"POST /tasks/{id}/machines":   "POST /vulnerabilities/{key}",
	"POST /tasks/{id}/check":      "POST /vulnerabilities/{key}/check",
	"POST /findings/{id}":         "POST /vulnerabilities/{key}",
	"POST /findings/{id}/check":   "POST /vulnerabilities/{key}/check",
	"POST /findings/check":        "POST /vulnerabilities/{key}/check",
	"POST /findings/change":       "POST /vulnerabilities/{key}",
	"POST /findings/selection":    "POST /vulnerabilities/{key}",
	"POST /exceptions":            "POST /vulnerabilities/{key}",
	"POST /exceptions/extend":     "POST /vulnerabilities/{key}",
	"POST /exceptions/revoke":     "POST /vulnerabilities/{key}",
	"POST /comments":              "POST /vulnerabilities/{key}/comments",
	"POST /comments/{id}":         "POST /vulnerabilities/{key}/comments",
	"POST /comments/{id}/remove":  "POST /vulnerabilities/{key}/comments/{id}/remove",
	"POST /requests":              "POST /vulnerabilities/{key}/ask",
	"POST /requests/{id}":         "POST /vulnerabilities/{key}/requests/{id}",
	"POST /watches":               "POST /cve/{id}/watch",
	"POST /for-me/read":           "GET /vulnerabilities",
	"POST /filters":               "GET /vulnerabilities",
	"POST /filters/{id}/delete":   "GET /vulnerabilities",
	"POST /filters/pins":          "GET /vulnerabilities",
	"POST /activity/save-view":    "GET /settings/audit",
	"POST /scans/{id}/cancel":     "POST /scans/{id}/{what}",
	"GET /scans/{id}/report":      "GET /scans/{id}/{what}",
	"POST /schedules":             "POST /scans",
	"POST /schedules/{id}":        "POST /scans/plans/{id}",
	"POST /schedules/{id}/delete": "POST /scans/plans/{id}",
	"POST /schedules/{id}/run":    "POST /scans",

	"POST /reports/basket":              "GET /reports",
	"POST /reports/builder":             "POST /reports",
	"POST /reports/selection":           "POST /reports/{id}",
	"POST /reports/templates/{id}/copy": "POST /reports/templates",
	"POST /reports/brands":              "POST /settings/reports/brands",
	"POST /reports/brands/{id}":         "POST /settings/reports/brands/{id}",
	"POST /reports/brands/{id}/delete":  "POST /settings/reports/brands/{id}/delete",

	"POST /settings/users":                 "POST /settings/users/new",
	"POST /settings/teams":                 "POST /settings/teams/new",
	"POST /settings/tokens":                "POST /settings/api/tokens/new",
	"POST /settings/tokens/{id}/revoke":    "POST /settings/api/tokens/{id}/revoke",
	"POST /settings/walls":                 "POST /settings/api/screens/new",
	"POST /settings/walls/{id}/revoke":     "POST /settings/api/screens/{id}/revoke",
	"POST /settings/attacks":               "POST /settings/content/threat-reports",
	"POST /settings/log":                   "POST /settings/logs",
	"POST /discovery":                      "POST /settings/discovery",
	"POST /discovery/take-back":            "POST /settings/discovery/take-back",
	"POST /discovery/{id}/add":             "POST /settings/discovery/{id}/add",
	"POST /discovery/{id}/cancel":          "POST /settings/discovery/{id}/cancel",
	"POST /discovery/{id}/leave-out":       "POST /settings/discovery/{id}/leave-out",
	"POST /credentials/import":             "POST /settings/logins/new",
	"POST /credentials/{id}/delete":        "POST /settings/logins/{id}/delete",
	"GET /wall/data":                       "GET /wall",
	"POST /access/ask":                     "GET /settings/logins/refused",
	"POST /access/acknowledge":             "POST /settings/logins/refused/fine",
	"POST /host-keys/{id}/compare":         "POST /machines/{id}/host-key",
	"POST /host-keys/{id}/approve":         "POST /machines/{id}/host-key",
	"POST /host-keys/approve":              "POST /settings/logins/host-keys",
	"POST /host-keys/compare":              "POST /settings/logins/host-keys/compare",
	"POST /host-keys/{id}/approve-changed": "POST /settings/logins/host-keys/{id}/change",
	"POST /review/{id}":                    "POST /settings/content/review/{id}",
	"POST /review/{id}/evaluate":           "POST /settings/content/review/{id}/evaluate",
	"POST /own-reports":                    "POST /settings/content/links/new",
	"POST /own-reports/import":             "POST /settings/content/links/import",
	"POST /own-reports/selection":          "POST /settings/content/links/{id}/delete",
	"POST /own-reports/{id}":               "POST /settings/content/links/{id}",
	"POST /own-reports/{id}/delete":        "POST /settings/content/links/{id}/delete",
}

// TestNoAddressIsLost: every address of before design A is still served, leads to its new
// place, or is a form that another one has taken the place of. testdata/addresses-before.txt
// is the route table of that time.
func TestNoAddressIsLost(t *testing.T) {
	data, err := os.ReadFile("testdata/addresses-before.txt")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t, nil)
	have := map[string]bool{}
	for _, r := range s.Routes() {
		have[r.name()] = true
	}
	lines := strings.Fields(strings.ReplaceAll(string(data), " ", "\x00"))
	if len(lines) < 240 {
		t.Fatalf("%d addresses", len(lines))
	}
	for _, line := range lines {
		before := strings.ReplaceAll(line, "\x00", " ")
		if have[before] {
			continue
		}
		if strings.Contains(before, " /api/") {
			t.Errorf("%s: the API has lost an address", before)
			continue
		}
		if now := dropped[before]; !have[now] {
			t.Errorf("%s is gone, and nothing says where it is now", before)
		}
	}
	for before, now := range dropped {
		if have[before] || !have[now] {
			t.Errorf("%s: its entry in dropped is wrong", before)
		}
	}
}

// TestMovedAddresses opens every old address as somebody who may: each one leads to a page
// with a 301, and that page is there.
func TestMovedAddresses(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	var finding, covered *core.Finding
	p := v.who
	list, err := v.s.opts.Services.Findings.List(demo.With(t.Context(), v.w), p, core.FindingFilter{}, "", core.Ascending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		if f := &list.Items[i]; f.Status == core.FindingOpen && finding == nil && f.Fix.Kind == core.FixUpdate {
			finding = f
		} else if f.ExceptionID != "" && covered == nil {
			covered = f
		}
	}
	tasks, err := v.s.opts.Services.Tasks.List(demo.With(t.Context(), v.w), p, core.TaskFilter{}, "", core.Page{Limit: 1})
	if err != nil || len(tasks.Items) == 0 || finding == nil || covered == nil {
		t.Fatal(err, len(tasks.Items), finding, covered)
	}
	ids := map[string]string{"/findings/": finding.ID, "/exceptions/": covered.ExceptionID, "/tasks/": tasks.Items[0].ID, "/machines/": finding.Machine.ID, "/fixes/": finding.Fix.Key(), "/scans/": demo.ID("scan", "nightly 25"), "/schedules/": demo.ID("schedule", "Nightly scan")}
	every := slices.Concat(v.s.dashboardMoved(), v.s.vulnerabilitiesMoved(), v.s.machinesMoved(), v.s.scansMoved(), v.s.settingsMoved(), v.s.reportsMoved())
	if len(every) < 50 {
		t.Errorf("%d addresses", len(every))
	}
	inBraces := regexp.MustCompile(`\{[a-z]+\}`)
	for _, m := range every {
		path := strings.ReplaceAll(m.From, "{n}", "0")
		if inBraces.MatchString(path) {
			id := ""
			for start, x := range ids {
				if strings.HasPrefix(path, start) {
					id = x
				}
			}
			if id == "" { // the pages of the other areas have tests of their own
				id = strings.Repeat("a", 26)
			}
			path = inBraces.ReplaceAllString(path, id)
		}
		if v.as("m.okafor"); m.Access.String() == "reviewer" {
			v.as("r.lindqvist")
		}
		a := v.send("GET", path, nil, nil)
		to := a.Header.Get("Location")
		if a.Status != http.StatusMovedPermanently || !strings.HasPrefix(to, "/") || a.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %q %q", path, a.Status, to, a.Header.Get("Cache-Control"))
			continue
		}
		next := v.send("GET", strings.Split(to, "#")[0], nil, nil)
		if strings.HasPrefix(to, "/reports?type=") && next.Status == http.StatusSeeOther { // the nearest type of today
			next = v.get(next.Header.Get("Location"))
		}
		if next.Status != 200 && !strings.Contains(path, strings.Repeat("a", 26)) && next.Status != http.StatusFound {
			t.Errorf("%s leads to %s, which answers %d", path, to, next.Status)
		}
		if next.Status == http.StatusMovedPermanently {
			t.Errorf("%s leads to %s, which has moved too", path, to)
		}
	}
	// What a link in a mail of before says is still in the new address.
	for from, want := range map[string]string{
		"/findings?kev=true&overdue=true":                            "/vulnerabilities?more=attacked&more=late",
		"/findings?priority=critical&priority=high&x=1":              "/vulnerabilities?sev=critical&sev=high",
		"/findings?state=accepted&owner=Data":                        "/vulnerabilities?owner=Data&st=accepted",
		"/findings?q=CVE-2024-6387":                                  "/vulnerabilities?q=CVE-2024-6387",
		"/findings?machine=" + finding.Machine.ID:                    "/vulnerabilities?machine=" + finding.Machine.ID,
		"/findings?priority=nonsense":                                "/vulnerabilities",
		"/exceptions/new?finding=" + finding.ID:                      vulnHref(core.VulnKey(finding.Fix)),
		"/exceptions/new?detection=CVE-2024-6387&scope=all":          "/vulnerabilities",
		"/tasks?who=mine":                                            "/vulnerabilities?who=me",
		"/machines/export?format=csv&owner=Web":                      "/reports/data/machines?format=csv&owner=Web",
		"/for-me":                                                    "/vulnerabilities?who=me",
		"/schedules/new?tag=web":                                     "/scans/new?s=rep&tag=web",
		"/cve?q=CVE-2024-6387":                                       "/search?q=CVE-2024-6387",
		"/logs?machine=" + finding.Machine.ID:                        "/settings/logs?machine=" + finding.Machine.ID,
		"/machines/" + finding.Machine.ID + "/why?cve=CVE-2024-6387": "/cve/CVE-2024-6387",
	} {
		if a := v.send("GET", from, nil, nil); a.Header.Get("Location") != want {
			t.Errorf("%s leads to %q, want %q", from, a.Header.Get("Location"), want)
		}
	}
	// The address of a machine had the query of the list that it was opened from.
	for _, q := range []string{"?findings=exposed", "?order=desc&sort=name", "?access=reduced&owner=Web+team&sort=last_scan", "?credential=" + finding.Machine.ID, "?kind=ssh&group=owner"} {
		v.get(machineHref(finding.Machine.ID)+q).has(t, 200, finding.Machine.Name, "Filter")
	}
	v.get(machineHref(finding.Machine.ID)+"?nonsense=1").has(t, 400, "There is no filter with the name")
	// Who could not open the old page does not learn where the new one is.
	v.as("l.costa")
	if a := v.send("GET", "/settings/walls", nil, nil); a.Status != http.StatusForbidden {
		t.Errorf("a viewer gets %d for the screens", a.Status)
	}
	if a := v.send("GET", "/activity", nil, nil); a.Header.Get("Location") != "/" {
		t.Errorf("a viewer is led to %q in the place of the time line", a.Header.Get("Location"))
	}
}
