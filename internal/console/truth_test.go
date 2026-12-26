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
	c.page("/?view=management", "Nothing is open where we looked.", "On 1 machine not everything could be compared.").hasNot("Nothing is open on")
	c.page("/?view=security", "1 web address shows no version that every detection could compare, so its flaws are not known.").hasNot("Nothing is open on")
	c.page("/machines/"+id, "Not decided.", why, "Nothing could be compared").hasNot("Nothing open").hasNot("found no flaw")
	c.page("/machines/"+id+"/findings", "An empty list says nothing here", "No detection got an answer from the last scan").hasNot("Nothing is open on this machine")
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
	c.page("/machines/"+fixed, "Nothing open in what was read")
	c.page("/machines/"+fixed+"/findings", "Nothing is open on this machine", "The last scan checked 1 detection here")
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
	const lead, looked, never = "/?view=management", "on 1 of 2 machines.", "not checked, so the numbers"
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
	day := time.Now().Add(-8*24*time.Hour - time.Hour).UTC().Format("2 January 2006")
	c.page(lead, "Two of 2 machines were not checked, so the numbers may be higher.")
	c.page("/?view=security", "2 of 2 machines were not checked", "Not scanned lately", "Scan it again")
	c.page("/machines/"+a, "Not checked since "+day+".", "The last scan was good and is more than 8 days ago. No scan has looked at it since.", "Check again").hasNot("A failed scan closes nothing")
	c.page("/machines?checked=false", "debian12", "rocky9", "Last scan is old")
	c.page("/access", "2 machines were not checked.", "Not scanned lately: 2 machines", "Scan these again").hasNot("could be read.")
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
		why, lead string
	}{
		{[]string{"var/lib/dpkg/status"}, "The list of installed packages could not be read, so nothing was compared with the version data.", "It is not known whether this is installed."},
		{[]string{"etc/os-release", "usr/lib/os-release"}, "The release of the system could not be read, so nothing was compared with the version data.", ""},
	} {
		back := hide(tt.hidden)
		scanned(t, c, id)
		if m := c.want("/api/v1/machines/" + id); text(m, "version_state") != "unread" || text(m, "last_error") != "" {
			t.Errorf("%s: %v", tt.hidden, m)
		}
		c.page("/machines/"+id, tt.why).hasNot("has no version data")
		c.page("/machines?versions=unread", "debian12", "Packages not read")
		c.page("/machines?versions=none").hasNot("debian12")
		c.page("/?view=security", "1 machine with a package list or a release that could not be read").hasNot("unknown: ,")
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
			c.page("/findings/"+f, tt.lead, "Install nothing because of this finding.", "the access to this machine").hasNot("The package is installed").hasNot("Another build").hasNot("install the package of this release")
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
	for range 4 {
		login(map[string]string{}, "anna", "wrongwrongwrong")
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
	const lead = "/?view=management"
	c.page(lead, "on 1 of 2 machines.").hasNot("paused").hasNot("not checked, so")
	c.call("PATCH", "/api/v1/machines/"+old, map[string]any{"enabled": false}, 200)
	c.page(lead, "on 1 of 2 machines.", "1 machine is paused and was not checked.").hasNot("1 of 1 machine").hasNot("not checked, so")
	if r := reportText(t, e, core.ReportExecutive); !strings.Contains(r, "on 1 of 2 machines") {
		t.Errorf("the report has other numbers: %s", r)
	}
	c.call("PATCH", "/api/v1/machines/"+other, map[string]any{"enabled": false}, 200)
	c.page(lead, "on 1 of 2 machines.", "2 machines are paused and were not checked.").hasNot("No machine is switched on").hasNot("Add the first machine").hasNot("of 0 machines were")
	c.page("/access", "All 2 machines are paused").hasNot("There is nothing to log in to")
}

// TestARestoredBackupIsInTheAuditLog: a backup brings back users and tokens that
// were taken away after it. Its log cannot know that, so the console says when it
// was started with one.
func TestARestoredBackupIsInTheAuditLog(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	ctx, cfg := context.Background(), e.r.cfg
	c.page("/settings/tokens").submit("/settings/tokens", url.Values{"name": {"leaver"}, "role": {"viewer"}, "ends": {"30"}}, 200, "")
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
	c.page("/scans", "The last scan of all machines ran today", "It checked all 2 machines that there were.")

	// The data for Debian was read three days after that for Red Hat.
	feed, detection := "", ""
	for _, x := range at(c.want("/api/v1/findings?machine="+id+"&state=open&limit=200"), "items").([]any) {
		if text(x, "origin") == "feed" {
			feed = text(x, "id")
		} else {
			detection = text(x, "id")
		}
	}
	c.page("/findings/"+feed, "read 23 December 2026, 18:00 UTC").hasNot("read 20 December 2026")

	open := int(at(c.want("/api/v1/findings/counts?machine="+id+"&state=open"), "total").(float64))
	c.page("/machines/"+id, fmt.Sprint(" of ", open, " findings")).hasNot("under an exception")
	c.page("/machines/"+id+"/findings", fmt.Sprint(open, " open findings in ")).hasNot("under an exception")
	c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "accepted_risk", "scope": "finding", "ids": []string{detection}, "reason": "Only the lab can reach it", "expires_at": time.Now().AddDate(0, 0, 30).Format(time.DateOnly)}, 201)
	if n := int(at(c.want("/api/v1/findings/counts?machine="+id+"&state=open"), "total").(float64)); n != open-1 {
		t.Fatalf("%d are open, %d were", n, open)
	}
	c.page("/machines/"+id, fmt.Sprint(" of ", open-1, " findings"), "1 more is under an exception.")
	c.page("/machines/"+id+"/findings", fmt.Sprint(open-1, " open findings and 1 under an exception in "))
	rest := map[string][]string{} // one exception for each flaw
	for _, x := range at(c.want("/api/v1/findings?machine="+id+"&state=open&limit=200"), "items").([]any) {
		rest[text(x, "detection_id")] = append(rest[text(x, "detection_id")], text(x, "id"))
	}
	for _, ids := range rest {
		c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "accepted_risk", "scope": "finding", "ids": ids, "reason": "The machine is replaced this week", "expires_at": time.Now().AddDate(0, 0, 30).Format(time.DateOnly)}, 201)
	}
	c.page("/machines/"+id, "Nothing open but what an exception covers", fmt.Sprint(open, " findings are open, and exceptions cover all of them.")).hasNot("found no flaw").hasNot("Nothing open in what was read")

	if err := os.RemoveAll(gone); err != nil {
		t.Fatal(err)
	}
	all()
	c.page("/scans", "It checked 1 of 2.").hasNot("All machines were")

	for _, x := range at(c.want("/api/v1/fixes"), "items").([]any) {
		if text(x, "package") == "openssl" && text(x, "kind") == "update" {
			c.page("/fixes/"+text(x, "key"), "sudo needrestart -r l lists them. A plain system does not have that tool: sudo apt-get install needrestart brings it.")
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
	asked := c.page("/settings/tokens").submit("/settings/tokens", url.Values{"name": {"ci"}, "role": {"viewer"}, "ends": {"30"}}, 403, "").has("Enter your password again", "Make the API token ci")
	asked.submit("/reauth", url.Values{"pw": {"wrong"}}, 400, "").has("This is not your password")
	time.Sleep(1100 * time.Millisecond) // the delay after a wrong one
	made := asked.submit("/reauth", url.Values{"pw": {firstPassword}}, 200, "")
	if !strings.Contains(string(made.body), "provaset_") {
		t.Errorf("no token was made: %s", made.text)
	}
}
