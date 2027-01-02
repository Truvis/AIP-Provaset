package console

import (
	"context"
	"database/sql"
	"errors"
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
	c.page("/setup").submit("/setup", url.Values{"token": {setupToken(e.r)}, "dn": {"Anna Smith"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {firstPassword}}, 303, "/account/totp")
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
	_, page, _ := strings.Cut(string(c.send("GET", "/reports/"+made[0].ID+"/files/html", "", nil).body), "<body")
	return strings.Join(strings.Fields(html.UnescapeString(tags.ReplaceAllString("<body"+page, " "))), " ")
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
	for _, page := range []string{"/", "/vulnerabilities"} {
		c.page(page, "Nothing could be compared", "What is open on the machine is not known.").hasNot("Nothing to fix")
	}
	c.page("/machines/"+id, "Not compared", why, "Nothing could be compared").hasNot("Nothing to fix").hasNot("Nothing open")
	c.page("/machines", "One machine, not compared", "Not compared", "The server shows no version")
	c.page("/machines?versions=undecided", "shop")
	c.page("/scans/"+scan, "Not compared", "The server shows no version").hasNot("Nothing new")
	c.page("/scans?st=done", "1 of 1 machine 1 not compared", "Not counted").hasNot("0 new").hasNot("0 fixed")
	if x := c.want("/api/v1/scans/" + scan); at(x, "machines_compared") != 0.0 || text(x, "state") != "completed" {
		t.Errorf("the scan: %v", x)
	}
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
	c.page("/machines/"+fixed, "Nothing to fix", "Scanned today").hasNot("host key")
	c.page("/", "Nothing to fix on 1 machine", "1 is paused.").hasNot("All 1 machines").hasNot("The machine was scanned.")
	if r := reportText(t, e, core.ReportExecutive); !strings.Contains(r, "The machine was checked with 1 detection.") {
		t.Errorf("the executive report: %s", r)
	}

	// A machine that was deleted is still named by its scan, without a link into nothing.
	if a := c.send("DELETE", "/api/v1/machines/"+id+"?reason=gone", "", nil); a.status != 204 {
		t.Fatalf("the end of the machine: %d %s", a.status, a.body)
	}
	if a := c.page("/scans/"+scan, "shop", "Not compared"); strings.Contains(string(a.body), "/machines/"+id) {
		t.Error("the scan leads to a machine that is not there")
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
	const lead, looked, never = "/", "OpenSSH is out of date", "No scan for days"
	c.page(lead, looked).hasNot(never)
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
	c.page(lead, looked).hasNot(never)
	if got := checked(); got != "2 of 2" {
		t.Errorf("the chart an hour before the end of the eighth day: %s", got)
	}
	back(2 * time.Hour)
	day := time.Now().Add(-8*24*time.Hour - time.Hour).UTC().Format("2 January")
	c.page(lead, looked, "Not scanned debian12 "+never, "Not scanned rocky9 "+never)
	c.page("/vulnerabilities", looked, "2 machines were not scanned")
	c.page("/machines/"+a, "Not scanned", "Nobody has scanned it for days", "What stands here is from "+day+".", "Scan now").hasNot("Scanned today")
	c.page("/machines?checked=false", "debian12", "rocky9", "Not scanned", "Last on ")
	c.page("/settings/logins/refused", "0 machines").hasNot("debian12") // an old scan is no login that was refused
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
	c.page(lead, looked).hasNot(never)
}

// TestPackagesThatCannotBeRead: when the list of packages or the release cannot
// be read, the fault is on the machine and not in the content, and nothing that
// the content knows is called installed.
func TestPackagesThatCannotBeRead(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	id, root := mounted(c, e, "debian12")
	scanned(t, c, id)
	before := at(c.want("/api/v1/findings/counts?machine="+id+"&state=open"), "total")

	// A directory in the place of a file cannot be read by anybody, root
	// included.
	hide := func(names []string) (back func()) {
		for _, name := range names {
			if err := os.Rename(filepath.Join(root, name), filepath.Join(root, name+".away")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return func() {
			for _, name := range names {
				if err := errors.Join(os.Remove(filepath.Join(root, name)), os.Rename(filepath.Join(root, name+".away"), filepath.Join(root, name))); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, tt := range []struct {
		hidden    []string
		why, lead string // lead is the title of what nobody knows to be there
	}{
		{[]string{"var/lib/dpkg/status"}, "The list of installed packages could not be read, so nothing was compared with the version data.", "Installed software could not be read"},
		{[]string{"etc/os-release", "usr/lib/os-release"}, "The release of the system could not be read, so nothing was compared with the version data.", ""},
	} {
		back := hide(tt.hidden)
		scanned(t, c, id)
		if m := c.want("/api/v1/machines/" + id); text(m, "version_state") != "unread" || text(m, "last_error") != "" {
			t.Errorf("%s: %v", tt.hidden, m)
		}
		c.page("/machines/"+id, tt.why).hasNot("has no version data")
		c.page("/machines?versions=unread", "debian12", "Not compared", "The packages could not be read")
		c.page("/", "Not compared debian12 The packages could not be read")
		c.page("/vulnerabilities", "1 machine could not be compared")
		c.page("/machines?versions=none").hasNot("debian12")
		if r := reportText(t, e, core.ReportCoverage); !strings.Contains(r, tt.why) || strings.Contains(r, "no version data for") {
			t.Errorf("%s: the coverage report: %s", tt.hidden, r)
		}
		// A flaw of a program that is not there.
		list := c.want("/api/v1/findings?machine=" + id + "&q=CVE-2021-23017&state=open")
		if tt.lead != "" {
			f := text(list, "items.0.id")
			if kind := text(list, "items.0.fix.kind"); kind != "unread" {
				t.Fatalf("the kind of the finding is %q: %v", kind, list)
			}
			c.page("/findings/"+f, tt.lead, "Let the scanner read what is installed", "See what could not be read on debian12", "Not checked").hasNot("Closes").hasNot("is out of date").hasNot("Run this on").hasNot("Another build").hasNot("install the package of this release")
		}
		if n := at(c.want("/api/v1/findings/counts?machine="+id+"&state=open"), "total"); n.(float64) < before.(float64) {
			t.Errorf("%s: %v findings are open, %v were", tt.hidden, n, before)
		}
		back()
	}
}

// TestNobodyHoldsASignInUp: the attack of the review of 26 December 2026, with
// requests. Everybody is behind one address, as with an SSH tunnel.
func TestNobodyHoldsASignInUp(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	login := func(cookies map[string]string, name, password string) (*client, int) {
		x := &client{t: t, r: e.r, cookies: cookies, tracker: c.tracker}
		body := url.Values{"name": {name}, "pw": {password}}.Encode()
		return x, x.send("POST", "/login", "application/x-www-form-urlencoded", strings.NewReader(body)).status
	}
	for i := range 21 {
		if _, status := login(map[string]string{}, fmt.Sprint("ghost", i), "wrongwrongwrong"); status != 401 {
			t.Fatalf("try %d: %d", i, status)
		}
	}
	if _, status := login(map[string]string{}, "anna", firstPassword); status != 303 {
		t.Errorf("the right password after 21 failures of others: %d", status)
	}
	// With the name of the admin too. His browser knows him.
	// The first wait is a second, and to look at a password can take a slow computer as long.
	// So three of them count, and then it is four seconds.
	for wrong, end := 0, time.Now().Add(time.Minute); wrong < 3; time.Sleep(100 * time.Millisecond) {
		if _, status := login(map[string]string{}, "anna", "wrongwrongwrong"); status == 401 {
			wrong++
		}
		if time.Now().After(end) {
			t.Fatalf("%d wrong passwords in a minute", wrong)
		}
	}
	if _, status := login(map[string]string{}, "anna", firstPassword); status != 429 {
		t.Errorf("a stranger with the name waits no more: %d", status)
	}
	mark := c.cookies["__Host-browser"]
	if x, status := login(map[string]string{"__Host-browser": mark}, "anna", firstPassword); mark == "" || status != 303 || x.cookies["__Host-session"] == "" {
		t.Errorf("the admin in his browser: %d, mark %q", status, mark)
	}
}

// TestPausedMachinesAreCounted: "1 finding is exposed on 1 of 1 machine", and the
// exposed one was another machine, which is paused.
func TestPausedMachinesAreCounted(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	old, _ := mounted(c, e, "debian12")
	other, _ := mounted(c, e, "rocky9")
	scanned(t, c, old, other)
	scanned(t, c, old, other) // after the first scan the page is another one
	const lead = "/"
	c.page(lead, "OpenSSH is out of date", "3 to fix").hasNot("aused").hasNot("Not scanned")
	c.call("PATCH", "/api/v1/machines/"+old, map[string]any{"enabled": false}, 200)
	c.page(lead, "OpenSSH is out of date", "3 to fix", "Paused 1 machine").hasNot("1 of 1 machine").hasNot("Not scanned")
	c.page("/vulnerabilities", "1 machine is paused")
	if r := reportText(t, e, core.ReportExecutive); !strings.Contains(r, "on 1 of 2 machines") {
		t.Errorf("the report has other numbers: %s", r)
	}
	c.call("PATCH", "/api/v1/machines/"+other, map[string]any{"enabled": false}, 200)
	c.page(lead, "OpenSSH is out of date", "3 to fix", "Paused 2 machines").hasNot("No machine is switched on").hasNot("Add the first machine").hasNot("of 0 machines were")
	c.page("/settings/logins/refused", "0 machines")
}

// TestARestoredBackupIsInTheAuditLog: a backup brings back users and tokens that
// were taken away after it. Its log cannot know that, so the console says when it
// was started with one.
func TestARestoredBackupIsInTheAuditLog(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	ctx, cfg := context.Background(), e.r.cfg
	c.page("/settings/api/tokens/new").submit("/settings/api/tokens/new", url.Values{"name": {"leaver"}, "role": {"viewer"}}, 200, "")
	copied := filepath.Join(t.TempDir(), "backup.db")
	if err := Backup(ctx, cfg, copied); err != nil {
		t.Fatal(err)
	}
	made := time.Now().UTC().Format("2006-01-02 15:04 UTC")
	c.page("/settings/audit").hasNot("backup") // the console it was made from has nothing to say

	restart := func() *client {
		t.Helper()
		e.r = runWithin(t, cfg, nil, patient)
		again := &client{t: t, r: e.r, cookies: map[string]string{}, tracker: newTracker(t, e.r)}
		again.page("/login").submit("/login", url.Values{"name": {"anna"}, "pw": {firstPassword}}, 303, "/")
		return again
	}
	halt := func() {
		t.Helper()
		e.r.stop()
		if err := errors.Join(e.r.wait(t), e.r.Close()); err != nil {
			t.Fatal(err)
		}
	}
	halt()
	raw, err := os.ReadFile(copied)
	if err != nil {
		t.Fatal(err)
	}
	for _, more := range []string{"-wal", "-shm"} {
		os.Remove(cfg.DatabaseFile() + more)
	}
	if err := os.WriteFile(cfg.DatabaseFile(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c = restart()
	c.page("/settings/audit", "Started with a restored backup", "Backup made: "+made)
	if !strings.Contains(e.r.log.String(), "the console was started with a backup") {
		t.Errorf("the log does not say it: %s", e.r.log)
	}
	// Once, and not at every start.
	halt()
	c = restart()
	if n := strings.Count(c.page("/settings/audit").text, "Started with a restored backup"); n != 1 {
		t.Errorf("the log says it %d times", n)
	}
}

// TestNumbersAndDaysOnThePages: a page names the day of its own source, counts as
// open what is open, says how many machines a scan has checked, and says which tool
// a command needs. Findings 9 to 11 and 13 of the review of 26 December 2026.
func TestNumbersAndDaysOnThePages(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	id, _ := mounted(c, e, "debian12")
	_, gone := mounted(c, e, "rocky9")
	all := func() {
		t.Helper()
		scan := text(c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201), "id")
		eventually(t, "the end of the scan", func() bool {
			s := text(c.want("/api/v1/scans/"+scan), "state")
			return s != "queued" && s != "running"
		})
	}
	all()
	c.page("/scans", "All machines", "Done 2 of 2 machines")

	detection := ""
	for _, x := range at(c.want("/api/v1/findings?machine="+id+"&state=open&limit=200"), "items").([]any) {
		if text(x, "origin") != "feed" {
			detection = text(x, "id")
		}
	}
	open := int(at(c.want("/api/v1/findings/counts?machine="+id+"&state=open"), "total").(float64))
	c.page("/machines/"+id, "OpenSSH is out of date").hasNot("Nothing is open")
	c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "accepted_risk", "scope": "finding", "ids": []string{detection}, "reason": "Only the lab can reach it", "expires_at": time.Now().AddDate(0, 0, 30).Format(time.DateOnly)}, 201)
	if n := int(at(c.want("/api/v1/findings/counts?machine="+id+"&state=open"), "total").(float64)); n != open-1 {
		t.Fatalf("%d are open, %d were", n, open)
	}
	c.page("/machines/" + id).hasNot("Nothing is open")
	rest := map[string][]string{} // one exception for each flaw
	for _, x := range at(c.want("/api/v1/findings?machine="+id+"&state=open&limit=200"), "items").([]any) {
		rest[text(x, "detection_id")] = append(rest[text(x, "detection_id")], text(x, "id"))
	}
	for _, ids := range rest {
		c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "accepted_risk", "scope": "finding", "ids": ids, "reason": "The machine is replaced this week", "expires_at": time.Now().AddDate(0, 0, 30).Format(time.DateOnly)}, 201)
	}
	c.page("/machines/"+id, "Nothing is open but what was accepted", "decisions").hasNot("Nothing to fix")
	c.page("/machines/"+id+"?st=accepted", "OpenSSH is out of date", "Accepted").hasNot("Nothing matches")

	if err := os.RemoveAll(gone); err != nil {
		t.Fatal(err)
	}
	all()
	c.page("/scans", "Done 1 of 2 machines 1 not scanned")

	for _, x := range at(c.want("/api/v1/fixes"), "items").([]any) {
		if text(x, "package") == "openssl" && text(x, "kind") == "update" {
			c.page("/fixes/"+text(x, "key"), "sudo needrestart -r l", "needrestart comes with sudo apt-get install needrestart")
		}
	}
}

// TestAFormGoesOnAfterTheProof: a form that waited for the password again goes on
// with it. The proof is younger than the request that carries it, by the time that
// the hash takes, and was refused as one from the future.
func TestAFormGoesOnAfterTheProof(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	db, err := sql.Open("sqlite", "file:"+e.r.cfg.DatabaseFile()+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("UPDATE sessions SET proof_at = proof_at - ?", (core.ProofMaxAge + time.Minute).Milliseconds()); err != nil {
		t.Fatal(err)
	}
	asked := c.page("/settings/api/tokens/new").submit("/settings/api/tokens/new", url.Values{"name": {"ci"}, "role": {"viewer"}}, 403, "").has("Your password again", "You make the token ci")
	asked.submit("/reauth", url.Values{"pw": {"wrong"}}, 400, "").has("This is not your password")
	time.Sleep(1100 * time.Millisecond) // the delay after a wrong one
	made := asked.submit("/reauth", url.Values{"pw": {firstPassword}}, 200, "")
	if !strings.Contains(string(made.body), "provaset_") {
		t.Errorf("no token was made: %s", made.text)
	}
}
