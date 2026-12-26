package console

import (
	"context"
	"database/sql"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// signedIn makes the first admin of an estate and waits for its content.
func signedIn(t *testing.T, e *estateOf) *client {
	t.Helper()
	c := &client{t: t, r: e.r, cookies: map[string]string{}, tracker: newTracker(t, e.r)}
	c.page("/setup").submit("/setup", url.Values{"token": {setupToken(e.r)}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {firstPassword}}, 303, "/")
	eventually(t, "the first pull of the content", func() bool { return at(c.want("/api/v1/content"), "active") == true })
	return c
}

// scanned starts a scan of machines and waits for its end.
func scanned(t *testing.T, c *client, machines ...string) string {
	t.Helper()
	id := text(c.call("POST", "/api/v1/scans", map[string]any{"machine_ids": machines}, 201), "id")
	eventually(t, "the end of the scan", func() bool {
		s := text(c.want("/api/v1/scans/"+id), "state")
		return s != "queued" && s != "running"
	})
	return id
}

// webServer answers every request with one header Server.
func webServer(t *testing.T, address, name string) string {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Server", name) }))
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.URL
}

// reportText makes a report about everything and returns its text.
func reportText(t *testing.T, e *estateOf, typ core.ReportType) string {
	t.Helper()
	ctx, s := context.Background(), e.r.parts.services
	p := core.Principal{Kind: core.KindUser, Name: "anna", Roles: core.Roles{core.RoleAdmin, core.RoleOperator}, ProofAt: time.Now()}
	people, err := s.Users.List(ctx, p, core.Page{})
	if err != nil {
		t.Fatal(err)
	}
	p.ID, p.UserID = people.Items[0].ID, people.Items[0].ID
	made, err := s.Reports.Create(ctx, p, core.ReportDefinition{Type: typ, Title: "State", Formats: []core.ReportFormat{core.FormatHTML}})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the report", func() bool {
		x, err := s.Reports.Get(ctx, p, made[0].ID)
		return err == nil && x.State == core.ReportReady
	})
	c := &client{t: t, r: e.r, cookies: map[string]string{}, tracker: newTracker(t, e.r)}
	c.page("/login").submit("/login", url.Values{"name": {"anna"}, "pw": {firstPassword}}, 303, "/")
	return strings.Join(strings.Fields(html.UnescapeString(tags.ReplaceAllString(string(c.send("GET", "/reports/"+made[0].ID+"/files/html", "", nil).body), " "))), " ")
}

// TestWebServerThatHidesItsVersion: "Server: nginx" says nothing about the
// flaws of that nginx. No page and no report may read as if somebody had
// looked and found none.
func TestWebServerThatHidesItsVersion(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	address := webServer(t, "127.91.0.20:0", "nginx")
	id := text(c.call("POST", "/api/v1/machines", map[string]any{"kind": "web", "name": "shop", "url": address}, 201), "id")
	scan := scanned(t, c, id)

	m := c.want("/api/v1/machines/" + id)
	if text(m, "version_state") != "undecided" || text(m, "last_error") != "" {
		t.Errorf("the machine: %v", m)
	}
	const why = "The server shows no version that a detection could compare, so nothing could be decided."
	c.page("/", "Not decided", why, "1 web address shows no version that every detection could compare, so its flaws are not known.").
		hasNot("Nothing is open").hasNot("Every check ran")
	c.page("/machines/"+id, "Not decided.", why).hasNot("Nothing open. ").hasNot("1 detection was checked")
	c.page("/machines", "Shows no version")
	c.page("/machines?versions=undecided", "shop")
	c.page("/scans/"+scan, "the server shows no version that a detection could compare").hasNot("Everything that was asked for")
	if r := reportText(t, e, core.ReportExecutive); !strings.Contains(r, "Nothing could be decided. 1 web address shows no version") || strings.Contains(r, "was checked with") || strings.Contains(r, "No open findings") {
		t.Errorf("the executive report: %s", r)
	}
	if r := reportText(t, e, core.ReportCoverage); !strings.Contains(r, "Checked, everything could be read 0") || !strings.Contains(r, "Checked, some facts could not be read 1") || !strings.Contains(r, "Web address 1 "+why) {
		t.Errorf("the coverage report: %s", r)
	}

	// One that shows a version without the flaw is clean, and the report counts
	// the detection that looked at it, not the content.
	c.call("PATCH", "/api/v1/machines/"+id, map[string]any{"enabled": false}, 200)
	fixed := text(c.call("POST", "/api/v1/machines", map[string]any{"kind": "web", "name": "docs", "url": webServer(t, "127.91.0.21:0", "nginx/1.28.0")}, 201), "id")
	scanned(t, c, fixed)
	if m := c.want("/api/v1/machines/" + fixed); text(m, "version_state") != "" {
		t.Errorf("the other machine: %v", m)
	}
	c.page("/machines/"+fixed, "Nothing open. 1 detection was checked on this machine.")
	if r := reportText(t, e, core.ReportExecutive); !strings.Contains(r, "The machine was checked with 1 detection.") {
		t.Errorf("the executive report: %s", r)
	}
}

// mounted adds one of the mounted systems of the estate and returns its id and
// where its files are.
func mounted(c *client, e *estateOf, name string) (id, root string) {
	return text(c.call("POST", "/api/v1/machines", map[string]any{"kind": "rootfs", "mount": name, "name": name}, 201), "id"), filepath.Join(e.dir, "mounts", name)
}

func edit(t *testing.T, file string, change func(string) string) {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(change(string(raw))), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestScansThatAreTooOld: a scan of nine days ago says nothing about now. The
// overview, the lists, the chart and the reports have one rule for it.
func TestScansThatAreTooOld(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	a, _ := mounted(c, e, "debian12")
	b, _ := mounted(c, e, "rocky9")
	scanned(t, c, a, b)
	scanned(t, c, a, b) // after the first scan the page is another one
	c.page("/", "All 2 machines were checked.")
	today := time.Now().UTC().Format(time.DateOnly)
	checked := func() string {
		x := c.want("/api/v1/trend?from=" + today + "&to=" + today)
		return fmt.Sprint(at(x, "days.0.checked"), " of ", at(x, "days.0.machines"))
	}

	// The time of the scan goes back, because the clock of a running console
	// cannot go on.
	db, err := sql.Open("sqlite", "file:"+e.r.cfg.DatabaseFile()+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	back := func(d time.Duration) {
		t.Helper()
		for _, q := range []string{"UPDATE machines SET created_at = created_at - ?1, last_scan_at = last_scan_at - ?1, last_good_scan_at = last_good_scan_at - ?1", "UPDATE scan_targets SET finished_at = finished_at - ?1"} {
			if _, err := db.Exec(q, d.Milliseconds()); err != nil {
				t.Fatal(err)
			}
		}
	}
	back(8*24*time.Hour - time.Hour)
	c.page("/", "All 2 machines were checked.")
	if got := checked(); got != "2 of 2" {
		t.Errorf("the chart an hour before the end of the eighth day: %s", got)
	}
	back(2 * time.Hour)
	day := time.Now().Add(-8*24*time.Hour - time.Hour).UTC().Format("2 January 2006")
	c.page("/", "2 machines were not checked, so the real number may be higher.", "The last scan was good and is more than 8 days ago. No scan has looked at it since.", "Scan it again").
		hasNot("machines were checked").hasNot("Every check ran")
	c.page("/machines/"+a, "Not checked since "+day+".", "Check again")
	c.page("/machines?checked=false", "debian12", "rocky9", "Last scan is old")
	c.page("/access", "0 of 2 machines were checked", "Not scanned lately 2").hasNot("could be read.")
	if got := checked(); got != "0 of 2" {
		t.Errorf("the chart: %s", got)
	}
	if x := c.want("/api/v1/machines?checked=true"); at(x, "items.0") != nil {
		t.Errorf("the API has a checked machine: %v", x)
	}
	if r := reportText(t, e, core.ReportExecutive); !strings.Contains(r, "No machine was checked. This report cannot say what is exposed now.") {
		t.Errorf("the report: %s", r)
	}

	// The next scan is an answer again.
	scanned(t, c, a, b)
	c.page("/", "All 2 machines were checked.")
}
