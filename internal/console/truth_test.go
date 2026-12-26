package console

import (
	"context"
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
