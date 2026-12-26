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
	sshID, mounts, onWeb := w.sshID, w.mounts, w.onWeb
	// What is not checked is never shown as good.
	c.page("/", "2 of 5 machines were not checked")
	c.page("/?view=security", "2 findings on 1 of 5 machines", "2 of 5 machines were not checked", "db-replica-03. Never read", "mail-01. Never read", "1 finding is not decided")
	c.page("/machines/"+mounts["debian12"], "2 exposed", "By version 3", fmt.Sprintf("Findings %d", onWeb))
	c.page("/machines/"+mounts["alpine319"], "Exposure unknown", "The content has no version data for alpine 3.19")
	c.page("/machines", "Exposure unknown No version data")
	c.page("/machines?versions=none", "edge-01").hasNot("web-01")
	c.page("/machines/"+sshID, "Never read", "did not accept the key", "An empty list says nothing about it")
}

// lists opens the lists with filters, right and wrong ones, and their files.
func (w *tour) lists() {
	t, c := w.t, w.c
	mounts, all := w.mounts, w.all
	// A mistyped filter never shows everything.
	for _, path := range []string{"/scans?stat=failed", "/exceptions?kin=x", "/detections?platfrom=x", "/settings/audit?outcome=denied", "/findings?verdit=exposed", "/machines?tga=web", "/scans?state=broken", "/findings?sort=size", "/findings?group=colour", "/findings?order=up", "/machines?order=up",
		"/api/v1/scans?stat=failed", "/api/v1/trend?tga=web", "/api/v1/detections/counts?found=perhaps", "/api/v1/reports?state=broken"} {
		if a := c.send("GET", path, "", nil); a.status != 400 {
			t.Errorf("GET %s: %d", path, a.status)
		}
	}
	c.page("/findings", fmt.Sprint(all, " open findings on 3 machines"), "Used in attacks")
	c.page("/findings?group=machine", fmt.Sprint(all, " open findings on 3 machines"))
	c.page("/findings?group=none&sort=priority&order=desc", "The highest priority first", "High")
	c.page("/findings?state=open&state=resolved&kev=false&owner=", "2 machines were not checked, so something may be missing here")
	found := c.want("/api/v1/findings?detection=CVE-2024-6387&machine=" + mounts["debian12"])
	id := text(found, "items.0.id")
	c.page("/findings/" + id + "?state=open&sort=urgency&order=desc")
	alpine := text(c.want("/api/v1/findings?detection=CVE-2024-6387&machine="+mounts["alpine319"]), "items.0.id")
	c.page("/findings/" + alpine)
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
	c.page("/fixes")
	fixes := c.want("/api/v1/fixes?kev=false")
	key := ""
	for _, f := range at(fixes, "items").([]any) {
		if text(f, "package") == "openssh" && text(f, "kind") == "update" {
			key = text(f, "key")
		}
	}
	c.page("/fixes/" + key)
	c.want("/api/v1/fixes/" + key)
	c.page("/search?q=openssh")
	c.send("GET", "/cve?q=CVE-2024-6387", "", nil)
	c.page("/cve/CVE-2024-6387", "The answer for each machine", "Fixed in")
	c.want("/api/v1/search?q=CVE-2024")
	c.want("/api/v1/trend?tag=web")
	for path, begins := range map[string]string{"/findings/export?state=open": "finding_id,", "/findings/export?format=json": "{", "/api/v1/findings/export?format=xlsx&columns=machine,verdict": "PK"} {
		a := c.send("GET", path, "", nil)
		if a.status != 200 || a.header.Get("Provaset-Rows") != fmt.Sprint(all) || !strings.Contains(a.header.Get("Content-Disposition"), fmt.Sprintf("-%d-rows.", all)) || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %v %.200s", path, a.status, a.header, a.body)
		}
	}
	for path, begins := range map[string]string{"/fixes/export": "package,", "/fixes/" + key + "/export": "machine,", "/machines/export": "name,", "/machines/export?format=xlsx&tag=web": "PK", "/scans/export": "id,", "/scans/export?format=json": "{",
		"/exceptions/export": "", "/detections/export": "detection_id,"} {
		a := c.send("GET", path, "", nil)
		if a.status != 200 || !strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %v %.200s", path, a.status, a.header, a.body)
		}
	}
	w.id, w.alpine, w.key = id, alpine, key
}

// workOnFindings changes one finding, some and all.
func (w *tour) workOnFindings() {
	t, c := w.t, w.c
	mounts, all, id, alpine := w.mounts, w.all, w.id, w.alpine
	one := c.page("/findings/" + id)
	one.submit("/findings/"+id, url.Values{"owner": {"Data"}, "due": {"2027-02-31"}, "ticket": {"http://tickets.example.com/1"}}, 400, "").has("2 fields need a look: the due date and the ticket")
	one.submit("/findings/"+id, url.Values{"work": {"in_progress"}, "owner": {"Data"}, "due": {"2027-03-01"}, "ticket": {"https://tickets.example.com/1"}, "note": {"waits for the window"}}, 303, "/findings/"+id).follow("The changes are saved")
	if f := c.want("/api/v1/findings/" + id); text(f, "finding.work.due_at") != "2027-03-01T23:59:59Z" {
		t.Errorf("the due date: %v", at(f, "finding.work"))
	}
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"due_at": "2027-04-01", "work": "none"}, 200)
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"due_at": "soon"}, 400)
	if n := c.call("PATCH", "/api/v1/findings", map[string]any{"filter": "state=open&machine=" + mounts["rocky9"], "owner": "Build"}, 200); at(n, "changed") != 5.0 {
		t.Errorf("changed: %v", n)
	}
	c.call("PATCH", "/api/v1/findings", map[string]any{"owner": "Build"}, 400) // nothing is named: never "all"
	both := url.Values{"finding": {id, alpine}, "do": {"owner"}}
	c.page("/findings?group=machine").submit("/findings/selection", both, 200, "").has("Change 2 findings", "They are on 2 machines").
		submit("/findings/change", url.Values{"owner": {"Platform"}}, 303, "/findings").follow("2 findings belong to Platform now")
	// The plain list has every finding. A group shows its first parts until somebody asks for all of them.
	c.page("/findings?group=none").submit("/findings/selection", both, 200, "").submit("/findings/change", url.Values{"do": {"due"}, "due": {"tomorrow"}}, 400, "").has("Give a date as year, month and day")
	c.page("/findings/selection?state=open", fmt.Sprintf("Change all %d findings that match the filter", all)).submit("/findings/change", url.Values{"do": {"note"}, "note": {"seen by the team"}}, 303, "/findings")
	if n := c.want("/api/v1/findings?limit=200"); !strings.Contains(fmt.Sprint(n), "waits for the window") || strings.Count(fmt.Sprint(n), "seen by the team") != all {
		t.Errorf("a note for all of them: %v", n)
	}
	filter := c.page("/findings/save-filter?kev=true", "Matches now 1 finding")
	filter.submit("/filters", url.Values{"name": {""}}, 400, "")
	filter.submit("/filters", url.Values{"name": {"Exploited"}}, 303, "/findings").follow("The view Exploited is saved")
	filter = c.page("/findings/save-filter?kev=true")
	view := filter.find(`name="pin" value="([a-z2-7]{26})"`)
	filter.submit("/filters/pins", url.Values{"pin": {view}}, 303, "/findings/save-filter").follow("The view is pinned.", "Your pinned views")
	filter.submit("/filters/"+filter.find(`action="/filters/([a-z2-7]{26})/delete"`)+"/delete", nil, 303, "/findings/save-filter")
	c.page("/fixes/save-filter?kev=true")
	c.page("/machines/save-filter?tag=web")
}

// exceptions accepts a risk, extends and ends it.
func (w *tour) exceptions() {
	c := w.c
	id, alpine := w.id, w.alpine
	accept := c.page("/exceptions/new?finding=" + id)
	accept.submit("/exceptions", url.Values{"until": {"2099-01-01"}}, 400, "").has("2 fields need a look: the reason and the end date")
	soon, later := time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly), time.Now().UTC().AddDate(0, 0, 60).Format(time.DateOnly)
	accept.submit("/exceptions", url.Values{"kind": {"risk"}, "scope": {"one"}, "why": {"No way in from outside"}, "until": {soon}}, 303, "/findings/"+id).follow("The risk of 1 finding is accepted until", "The verdict stays: exposed.")
	c.page("/?view=security", "1 finding on 1 of 5 machines")
	c.page("/findings?state=open&state=accepted").submit("/findings/selection", url.Values{"finding": {id, alpine}, "do": {"accept"}}, 200, "").has("1 is under an exception already")
	exception := text(c.want("/api/v1/exceptions?state=in_force"), "items.0.id")
	c.page("/exceptions", "One is in force", "No way in from outside")
	x := c.page("/exceptions/"+exception, "It covers 1 finding, which stays exposed")
	x.submit("/exceptions/extend", url.Values{"until": {later}}, 400, "").has("1 field needs a look: the reason")
	x.submit("/exceptions/extend", url.Values{"until": {later}, "why2": {"The window has moved"}}, 303, "/exceptions/"+exception).follow("The window has moved")
	c.want("/api/v1/exceptions/" + exception)
	c.want("/api/v1/exceptions/" + exception + "/findings")
	c.page("/exceptions/"+exception).submit("/exceptions/revoke", nil, 303, "/exceptions").follow("1 finding is back in the open list", "Ended by a person")
	made2 := c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "false_alarm", "scope": "tag", "tag": "web", "detection_id": "CVE-2023-4911", "reason": "A test", "expires_at": soon}, 201)
	second := text(made2, "exceptions.0.id")
	c.call("POST", "/api/v1/exceptions/extend", map[string]any{"ids": []string{second}, "reason": "Still", "expires_at": time.Now().UTC().AddDate(0, 0, 90).Format(time.DateOnly)}, 200)
	c.call("POST", "/api/v1/exceptions/revoke", map[string]any{"ids": []string{second}}, 200)
}

// repairedMachine installs an update and lets a scan see it.
func (w *tour) repairedMachine() {
	t, c := w.t, w.c
	e, id, alpine, key := w.e, w.id, w.alpine, w.key
	// A machine is repaired: the finding is resolved.
	status := filepath.Join(e.dir, "mounts", "debian12", "var/lib/dpkg/status")
	packages, err := os.ReadFile(status)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(status, bytes.ReplaceAll(packages, []byte("1:9.2p1-2+deb12u2"), []byte("1:9.2p1-2+deb12u7")), 0o644); err != nil {
		t.Fatal(err)
	}
	c.page("/findings/"+id).submit("/findings/"+id+"/check", nil, 303, "/findings/"+id)
	eventually(t, "the finding to be resolved", func() bool { return text(c.want("/api/v1/findings/"+id), "finding.state") == "resolved" })
	c.page("/findings/"+id, "Repaired", "A fixed version is installed")
	c.page("/findings/closed", "2 findings closed in the last 30 days")
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"note": "too late"}, 409)
	both := url.Values{"finding": {alpine}, "do": {"again"}}
	c.page("/findings").submit("/findings/selection", both, 200, "").has("Check 1 machine again").submit("/findings/check", nil, 303, "/findings").follow("A scan of 1 machine has begun")
	eventually(t, "a third scan", w.ended(text(c.call("POST", "/api/v1/findings/check", map[string]any{"ids": []string{alpine}}, 201), "id")))
	c.page("/fixes/"+key).submit("/findings/check", nil, 303, ".*")
}
