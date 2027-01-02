package console

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// whatIsNotChecked looks at pages with machines that nobody has checked.
func (w *tour) whatIsNotChecked() {
	c := w.c
	// What is not checked is never shown as good.
	c.page("/", "to fix", "Not scanned", "db-replica-03", "mail-01")
	c.page("/machines/"+w.mounts["debian12"], "Scanned today", "The version data covers this system only in part", "OpenSSH is out of date")
	c.page("/machines/"+w.mounts["alpine319"], "Not compared", "The content has no version data for Alpine 3.19")
	c.page("/machines", "2 not scanned, 2 not compared", "Not compared No version data")
	c.page("/machines?versions=none", "edge-01").hasNot("web-01")
	c.page("/machines/"+w.sshID, "Never scanned", "Not scanned", "The login was refused", "Nothing read yet").hasNot("Nothing to fix")
}

// lists opens the lists with filters, right and wrong ones, and their files.
func (w *tour) lists() {
	t, c := w.t, w.c
	mounts, all := w.mounts, w.all
	// A mistyped filter never shows everything.
	for _, path := range []string{"/scans?stat=failed", "/vulnerabilities?sev=hihg", "/vulnerabilities?ans=perhaps", "/vulnerabilities?st=opne", "/vulnerabilities?sv=high", "/api/v1/vulnerabilities?sev=hihg", "/reports/data/exceptions?kin=x", "/settings/content/checks?platfrom=x", "/settings/audit?outcome=denied", "/reports/data/findings?verdit=exposed",
		"/machines?tga=web", "/scans?st=broken", "/machines?ordre=up", "/api/v1/scans?stat=failed", "/api/v1/trend?tga=web", "/api/v1/detections/counts?found=perhaps", "/api/v1/reports?state=broken"} {
		if a := c.send("GET", path, "", nil); a.status != 400 {
			t.Errorf("GET %s: %d", path, a.status)
		}
	}
	found := c.want("/api/v1/findings?detection=CVE-2024-6387&machine=" + mounts["debian12"])
	id := text(found, "items.0.id")
	alpine := text(c.want("/api/v1/findings?detection=CVE-2024-6387&machine="+mounts["alpine319"]), "items.0.id")
	c.want("/api/v1/findings/" + id)
	c.want("/api/v1/findings/" + id + "/history")
	for _, path := range []string{"/findings/" + id + "/evidence", "/api/v1/findings/" + id + "/evidence"} {
		if a := c.send("GET", path, "", nil); a.status != 200 || !strings.Contains(string(a.body), "Evidence for CVE-2024-6387 on ") || !strings.Contains(string(a.body), "What is not in this file") {
			t.Errorf("GET %s: %d %.200s", path, a.status, a.body)
		}
	}
	c.want("/api/v1/findings/counts?state=open")
	c.want("/api/v1/findings?sort=due&order=asc&limit=2")
	if a := c.send("GET", "/api/v1/findings?verdit=exposed", "", nil); a.status != 400 || text(a.data, "error.field") != "verdit" {
		t.Errorf("a mistyped filter: %d %s", a.status, a.body)
	}
	if a := c.send("GET", "/api/v1/findings?limit=100000", "", nil); a.status != 400 {
		t.Errorf("a limit that is too large: %d", a.status)
	}
	key := ""
	for _, f := range at(c.want("/api/v1/fixes?kev=false"), "items").([]any) {
		if text(f, "package") == "openssh" && text(f, "kind") == "update" && text(f, "distro") == "debian" {
			key = text(f, "key")
		}
	}
	c.want("/api/v1/fixes/" + key)

	// The same numbers on the list, on the page of one and in the files. Every finding belongs to one thing to fix.
	c.page("/vulnerabilities", "to fix", "OpenSSH is out of date", "2 machines were not scanned")
	thing := c.want("/api/v1/vulnerabilities?machine=" + mounts["debian12"] + "&q=openssh")
	w.page = "/vulnerabilities/" + text(thing, "items.0.key")
	c.want("/api/v1" + w.page + "?ans=all&page=1")
	c.page(w.page, "Scan again to check", "Does it apply here?", "1:9.2p1-2+deb12u2", "CVE-2024-6387")
	if a := c.send("GET", "/findings/"+id, "", nil); a.status != 301 || !strings.HasPrefix(a.header.Get("Location"), w.page) {
		t.Errorf("the address of a finding: %d to %q, want %s", a.status, a.header.Get("Location"), w.page)
	}
	if a := c.send("GET", "/fixes/"+key, "", nil); a.status != 301 || !strings.HasPrefix(a.header.Get("Location"), "/vulnerabilities/") {
		t.Errorf("the address of an update: %d to %q, want %s", a.status, a.header.Get("Location"), w.page)
	}
	c.page("/vulnerabilities?sev=high&ans=only_if&more=attacked&owner=Platform&st=open")
	c.page("/search?q=openssh", "openssh", "Programs")
	if a := c.send("GET", "/search/suggest?q=openssh", "", nil); a.status != 200 || !strings.Contains(string(a.body), w.page) {
		t.Errorf("the suggestions: %d %s", a.status, a.body)
	}
	if a := c.send("GET", "/search?q=CVE-2024-6387", "", nil); a.status != 302 && a.status != 303 || a.header.Get("Location") != "/cve/CVE-2024-6387" {
		t.Errorf("a number in the search: %d to %q", a.status, a.header.Get("Location"))
	}
	c.page("/cve/CVE-2024-6387", "2 machines have it, 3 not known", "web-01", "The machine was never read")
	c.page("/cve/CVE-2099-99999", "Nobody knows yet").submit("/cve/CVE-2099-99999/watch", nil, 303, "/cve/CVE-2099-99999")
	c.want("/api/v1/search?q=CVE-2024")
	todo := c.want("/api/v1/to-fix?machine=" + w.mounts["debian12"])
	counts := c.want("/api/v1/to-fix/counts?machine=" + w.mounts["debian12"])
	if n := len(at(todo, "items").([]any)); n == 0 || at(counts, "things") != float64(n) || at(todo, "items.0.in_use.now") != true || text(todo, "items.0.in_use.since") == "" {
		t.Errorf("the things to fix: %v, %v", todo, counts)
	}
	c.want("/api/v1/findings?use=in_use&use=not_known")
	c.want("/api/v1/trend?tag=web")
	for path, begins := range map[string]string{"/reports/data/findings?state=open": "finding_id,", "/reports/data/findings?format=json": "{", "/api/v1/findings/export?format=xlsx&columns=machine,verdict": "PK"} {
		a := c.send("GET", path, "", nil)
		if a.status != 200 || a.header.Get("Provaset-Rows") != fmt.Sprint(all) || !strings.Contains(a.header.Get("Content-Disposition"), fmt.Sprintf("-%d-rows.", all)) || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %v %.200s", path, a.status, a.header, a.body)
		}
	}
	for path, begins := range map[string]string{"/reports/data/updates": "package,", "/reports/data/update?key=" + url.QueryEscape(key): "machine,", "/reports/data/machines": "name,", "/reports/data/machines?format=xlsx&tag=web": "PK", "/reports/data/scans": "id,",
		"/reports/data/scans?format=json": "{", "/reports/data/scan?id=" + w.scanID: "", "/reports/data/exceptions": "", "/reports/data/checks": "detection_id,", "/reports/data/cve?id=CVE-2024-6387": "", "/reports/data/cannot-read?list=packages": ""} {
		a := c.send("GET", path, "", nil)
		if a.status != 200 || !strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %v %.200s", path, a.status, a.header, a.body)
		}
	}
	w.id, w.alpine, w.key = id, alpine, key
}

// workOnVulnerabilities gives one to a person, and changes findings through the API.
func (w *tour) workOnVulnerabilities() {
	t, c := w.t, w.c
	mounts, all, id, alpine := w.mounts, w.all, w.id, w.alpine
	there := "/vulnerabilities?machine=" + mounts["debian12"] // Alpine has an openssh of its own
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"due_at": "2027-04-01", "work": "none"}, 200)
	if f := c.want("/api/v1/findings/" + id); text(f, "finding.work.due_at") != "2027-04-01T23:59:59Z" {
		t.Errorf("the due date: %v", at(f, "finding.work"))
	}
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"due_at": "soon"}, 400)
	if n := c.call("PATCH", "/api/v1/findings", map[string]any{"filter": "state=open&machine=" + mounts["rocky9"], "owner": "Build"}, 200); at(n, "changed") != 5.0 {
		t.Errorf("changed: %v", n)
	}
	c.call("PATCH", "/api/v1/findings", map[string]any{"owner": "Build"}, 400) // nothing is named: never "all"
	c.call("PATCH", "/api/v1/findings", map[string]any{"ids": []string{id, alpine}, "owner": "Platform"}, 200)
	c.call("PATCH", "/api/v1/findings", map[string]any{"filter": "state=open", "note": "seen by the team"}, 200)
	if n := c.want("/api/v1/findings?limit=200"); strings.Count(fmt.Sprint(n), "seen by the team") != all {
		t.Errorf("a note for all of them: %v", n)
	}

	// Status, person and date on the page of the vulnerability: one task behind it, on every machine.
	later := time.Now().UTC().AddDate(0, 0, 12)
	page := c.page(w.page)
	page.submit(w.page, url.Values{"due": {"2027-02-31"}}, 422, "").has("Nothing was changed")
	anna := page.find(`<option value="(user:[a-z2-7]{26})"[^>]*>`)
	page.submit(w.page, url.Values{"person": {anna}, "due": {later.Format(time.DateOnly)}, "status": {"in_progress"}}, 303, w.page).follow("Saved", "In progress", "Anna Smith took it")
	if f := c.want("/api/v1/findings/" + id); text(f, "finding.work.due_at") != later.Format(time.DateOnly)+"T23:59:59Z" {
		t.Errorf("the due date of a finding after that of its vulnerability: %v, want %s", at(f, "finding.work"), later.Format(time.DateOnly))
	}
	c.page(there+"&who=me", "OpenSSH is out of date")
	c.page(there + "&who=nobody").hasNot("OpenSSH is out of date")

	// Comments: written, refused, taken away.
	page = c.page(w.page)
	page.submit(w.page+"/comments", url.Values{"text": {"Sunday, @anna and @nobody-here"}}, 303, w.page).follow("Sunday, @anna")
	page.submit(w.page+"/comments", url.Values{"text": {" "}}, 400, "").has("Write something first")
	page = c.page(w.page)
	page.submit(page.find(`action="(`+w.page+`/comments/[a-z2-7]{26}/remove)"`), nil, 303, w.page).follow().hasNot("Sunday, @anna")
}

// exceptions accepts a risk, extends and ends it.
func (w *tour) exceptions() {
	t, c := w.t, w.c
	there := "/vulnerabilities?machine=" + w.mounts["debian12"]
	soon, later := time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly), time.Now().UTC().AddDate(0, 0, 60).Format(time.DateOnly)
	ask := c.page(w.page+"?ask=accepted", "Accept the risk")
	ask.submit(w.page, url.Values{"reason": {""}, "until": {soon}}, 422, "").has("Write a reason")
	ask.submit(w.page, url.Values{"reason": {"No way in from outside"}, "until": {"2099-01-01"}}, 422, "")
	ask.submit(w.page, url.Values{"reason": {"No way in from outside"}, "until": {soon}}, 303, w.page).follow("Accepted", "No way in from outside", "Anna Smith accepted the risk No way in from outside")
	c.page(there).hasNot("OpenSSH is out of date")
	c.page(there+"&st=accepted", "OpenSSH is out of date")
	c.page("/", "1 accepted")
	// The finding stays what it is. Only nobody has to work on it.
	if f := c.want("/api/v1/findings/" + w.id); text(f, "finding.state") != "accepted" || text(f, "finding.verdict") != "exposed" {
		t.Errorf("an accepted finding: %v", f)
	}
	exception := text(c.want("/api/v1/exceptions?state=in_force"), "items.0.id")
	c.want("/api/v1/exceptions/" + exception)
	c.want("/api/v1/exceptions/" + exception + "/findings")
	if a := c.send("GET", "/exceptions/"+exception, "", nil); a.status != 301 || !strings.HasPrefix(a.header.Get("Location"), w.page) {
		t.Errorf("the address of an exception: %d to %q", a.status, a.header.Get("Location"))
	}
	c.page(w.page+"?ask=accepted").submit(w.page, url.Values{"reason": {"The window has moved"}, "until": {later}}, 303, w.page).follow("The window has moved")
	c.page(w.page).submit(w.page, url.Values{"status": {"open"}}, 303, w.page).follow().hasNot("Accepted until")
	c.page(there, "OpenSSH is out of date")
	if f := c.want("/api/v1/findings/" + w.id); text(f, "finding.state") != "open" {
		t.Errorf("a finding after the end of the acceptance: %v", f)
	}
	made := c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "false_alarm", "scope": "tag", "tag": "web", "detection_id": "CVE-2023-4911", "reason": "A test", "expires_at": soon}, 201)
	second := text(made, "exceptions.0.id")
	c.call("POST", "/api/v1/exceptions/extend", map[string]any{"ids": []string{second}, "reason": "Still", "expires_at": time.Now().UTC().AddDate(0, 0, 90).Format(time.DateOnly)}, 200)
	c.call("POST", "/api/v1/exceptions/revoke", map[string]any{"ids": []string{second}}, 200)

	// Somebody who may not accept a risk asks for it, and an admin refuses.
	first := c.page("/settings/users/new").submit("/settings/users/new", url.Values{"name": {"vic"}, "dn": {"V. Viewer"}, "role": {"viewer"}}, 200, "").find(`>([a-z]{4}-[a-z]{4}-[0-9]{4}-[a-z]{4}-[a-z]{4})<`)
	vic := &client{t: t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	vic.page("/login").submit("/login", url.Values{"name": {"vic"}, "pw": {first}}, 303, "/account")
	vic.page("/account/password").submit("/account/password", url.Values{"new": {"five red kites"}, "rep": {"five red kites"}}, 303, "/")
	vic.page(w.page+"?ask=accepted", "Ask to accept the risk").submit(w.page+"/ask", url.Values{"reason": {"Nobody can reach it"}}, 303, w.page).follow("Waits for an answer")
	asked := c.page(w.page, "Nobody can reach it")
	asked.submit(asked.find(`action="(`+w.page+`/requests/[a-z2-7]{26})"`), url.Values{"answer": {"no"}}, 303, w.page).follow().hasNot("Waits for an answer")
	user := c.page("/settings/users").find(`"(/settings/users/[a-z2-7]{26})">V[.] Viewer<`)
	c.page(user).submit(user+"/delete", nil, 303, "/settings/users")
}

// repairedMachine installs an update and lets a scan see it.
func (w *tour) repairedMachine() {
	t, c := w.t, w.c
	there := "/vulnerabilities?machine=" + w.mounts["debian12"]
	// Nothing is installed yet: the page says so.
	scanned := c.page(w.page).submit(w.page+"/check", nil, 303, w.page)
	eventually(t, "the scan of the page", w.idle)
	scanned.follow("the update is not installed yet")

	// A machine is repaired: the finding is resolved.
	status := filepath.Join(w.e.dir, "mounts", "debian12", "var/lib/dpkg/status")
	packages, err := os.ReadFile(status)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(status, bytes.ReplaceAll(packages, []byte("1:9.2p1-2+deb12u2"), []byte("1:9.2p1-2+deb12u7")), 0o644); err != nil {
		t.Fatal(err)
	}
	scanned = c.page(w.page).submit(w.page+"/check", nil, 303, w.page)
	eventually(t, "the finding to be resolved", func() bool { return text(c.want("/api/v1/findings/"+w.id), "finding.state") == "resolved" })
	eventually(t, "the scan of the page", w.idle)
	scanned.follow("Fixed", "Anna Smith took it") // who did it does not go with the work
	c.page(there).hasNot("OpenSSH is out of date")
	c.page(there+"&st=fixed", "OpenSSH is out of date")
	c.page("/findings/"+w.id, "Fixed")
	c.call("PATCH", "/api/v1/findings/"+w.id, map[string]any{"note": "too late"}, 409)
	eventually(t, "a third scan", w.ended(text(c.call("POST", "/api/v1/findings/check", map[string]any{"ids": []string{w.alpine}}, 201), "id")))
}
