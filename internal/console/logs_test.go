package console

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"provaset/internal/console/core"
)

// logsAndWhy goes through the API of the logs and of the answers after a scan of three
// mounted systems, with an ssh server that refuses every login beside them.
func logsAndWhy(t *testing.T, c *client, scanID, sshID string, mounts map[string]string) {
	t.Helper()
	refuse := func(status int, method, path string, body any) {
		t.Helper()
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		if a := c.send(method, path, "application/json", bytes.NewReader(data)); a.status != status {
			t.Errorf("%s %s: %d, want %d. %.300s", method, path, a.status, status, a.body)
		}
	}
	// Which place has the Debian machine?
	place := -1
	for i, x := range at(c.want("/api/v1/scans/"+scanID+"/targets"), "items").([]any) {
		if text(x, "machine.id") == mounts["debian12"] {
			place = int(at(x, "position").(float64))
			if place != i {
				t.Logf("the place %d is the row %d", place, i)
			}
		}
	}
	target := fmt.Sprintf("/api/v1/scans/%s/targets/%d", scanID, place)

	// The list.
	list := c.want("/api/v1/logs?kind=ssh&kind=rootfs&days=1")
	if at(list, "total").(float64) < 3 || at(list, "items.0.id") == nil || at(list, "kinds.content") == nil {
		t.Errorf("the logs: %.900s", fmt.Sprint(list))
	}
	refused := c.want("/api/v1/logs?machine=" + sshID)
	if text(refused, "items.0.result") != "failed" || text(refused, "items.0.cause") != "login" || text(refused, "items.0.kind") != "access" {
		t.Errorf("the check that was refused: %.900s", fmt.Sprint(refused))
	}
	for _, by := range core.LogGroupBys() {
		if g := c.want("/api/v1/logs/groups?group=" + string(by)); at(g, "groups.0.runs") == nil {
			t.Errorf("by %s: %v", by, g)
		}
	}
	update := text(c.want("/api/v1/logs?kind=content"), "items.0.id")
	if l := c.want("/api/v1/logs/" + update); text(l, "run.result") != "read" || !strings.Contains(fmt.Sprint(at(l, "lines")), "content") {
		t.Errorf("the log of a content update: %.600s", fmt.Sprint(l))
	}

	// One log, at every look.
	log := c.want(target + "/log")
	if text(log, "run.machine.id") != mounts["debian12"] || at(log, "commands") != true || at(log, "lines.0.text") == nil {
		t.Errorf("the log: %.900s", fmt.Sprint(log))
	}
	all := c.want(target + "/log?lines=all&limit=20")
	next := c.want(fmt.Sprintf("%s/log?lines=all&limit=20&after=%v", target, at(all, "last")))
	if at(next, "lines.0.n").(float64) <= at(all, "last").(float64) || at(all, "more") != true {
		t.Errorf("the second page of the lines: %v after %v", at(next, "lines.0.n"), at(all, "last"))
	}
	if l := c.want(target + "/log?lines=all&detection=CVE-2024-6387&stage=decide"); at(l, "lines.0.det") != "CVE-2024-6387" {
		t.Errorf("the lines of a detection: %.600s", fmt.Sprint(l))
	}
	most := 0.0
	for _, x := range at(log, "lines").([]any) {
		if at(x, "problem") != true {
			continue
		}
		e := c.want(fmt.Sprintf("%s/log/elsewhere?line=%v", target, at(x, "n")))
		most = max(most, at(e, "machines").(float64))
		if l := c.want("/api/v1/logs?" + text(e, "query")); at(l, "total") != at(e, "machines").(float64)+1 {
			t.Errorf("the filter of elsewhere leaves %v, and %v other machines have it", at(l, "total"), at(e, "machines"))
		}
	}
	if most < 1 {
		t.Error("no line has the same problem on another machine")
	}
	if x := c.want(target + "/log/compare"); text(x, "run.id") == "" || at(x, "before") != nil {
		t.Errorf("the first scan is compared: %.600s", fmt.Sprint(x))
	}

	// What was read, and the files.
	facts := c.want(target + "/facts?group=pkg&limit=5")
	if at(facts, "items.4.name") == nil || text(facts, "group") != "pkg" || text(facts, "next") == "" {
		t.Errorf("the facts: %.600s", fmt.Sprint(facts))
	}
	page := strings.Replace(strings.TrimPrefix(target, "/api/v1"), "/targets/", "/machines/", 1)
	for _, path := range []string{target + "/log/file", page + "/log/file", target + "/facts/file", page + "/facts/file"} {
		a := c.send("GET", path, "", nil)
		first, _, _ := bytes.Cut(a.body, []byte("\n"))
		if strings.HasSuffix(path, "facts/file") {
			first = a.body
		}
		if a.status != 200 || !strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment; filename=\"provaset-") || !json.Valid(first) {
			t.Errorf("%s: %d %v %.200s", path, a.status, a.header, a.body)
		}
	}
	look := c.want(target + "/bundle?cve=CVE-2024-6387&cve=CVE-2024-3094&facts=true")
	if text(look, "files.0.name") != "manifest.json" || at(look, "files.3.text") == nil || strings.Contains(fmt.Sprint(at(look, "files")), "web-01") || text(look, "names.0.real") != "web-01" {
		t.Errorf("the look at a bundle: %.900s", fmt.Sprint(look))
	}
	for path, send := range map[string][2]string{target + "/bundle": {"application/json", `{"cves":["CVE-2024-6387"]}`}, page + "/bundle/file": {"application/x-www-form-urlencoded", "cve=CVE-2024-6387%2C+CVE-2024-3094&facts=true"}} {
		a := c.send("POST", path, send[0], strings.NewReader(send[1]))
		if z, err := zip.NewReader(bytes.NewReader(a.body), int64(len(a.body))); a.status != 200 || err != nil || len(z.File) < 3 || a.header.Get("Content-Type") != "application/zip" {
			t.Errorf("%s: %d %v %.200s", path, a.status, err, a.body)
		}
	}

	// Why not?
	why := func(machine, cve string) map[string]any {
		return c.want("/api/v1/machines/" + machine + "/why?cve=" + cve)
	}
	if w := why(mounts["debian12"], "cve-2024-6387"); text(w, "answer") != "has_it" || text(w, "finding_id") == "" || at(w, "steps") == nil || at(w, "fault") != nil {
		t.Errorf("a flaw on the list: %.900s", fmt.Sprint(w))
	}
	if w := why(sshID, "CVE-2024-6387"); text(w, "answer") != "not_read" || text(w, "mark") != "not_known" {
		t.Errorf("a machine that nobody could read: %v", w)
	}
	if w := why(mounts["rocky9"], "CVE-2099-31337"); text(w, "answer") != "no_data" || text(w, "mark") != "not_known" {
		t.Errorf("a CVE that nobody knows: %v", w)
	}
	for _, path := range []string{"/api/v1/why?cve=CVE-2024-6387", "/api/v1/detections/CVE-2024-6387/runs", "/api/v1/why?cve=CVE-2024-6387&mark=not_known&limit=1"} {
		o := c.want(path)
		sum := 0.0
		for _, g := range at(o, "groups").([]any) {
			sum += at(g, "machines").(float64)
		}
		if at(o, "machines").(float64) < 4 || sum != at(o, "machines") || at(o, "items.0.sentence") == nil {
			t.Errorf("%s: %.900s", path, fmt.Sprint(o))
		}
	}
	// Every finding of the console has its answer, and none of them is a fault.
	for _, machine := range mounts {
		for _, f := range at(c.want("/api/v1/findings?state=open&limit=200&machine="+machine), "items").([]any) {
			w := why(machine, text(f, "detection_id"))
			if want := text(f, "verdict"); at(w, "fault") != nil || want != "version_unknown" && (text(w, "answer") != "has_it" || text(w, "verdict") != want) {
				t.Errorf("%s of %s: %.500s", text(f, "detection_id"), machine, fmt.Sprint(w))
			}
		}
	}

	// The page of a CVE answers from what is stored, and this service from the facts. The
	// quick one may know less, and never more.
	for _, id := range []string{"CVE-2024-6387", "CVE-2023-4911", "CVE-2025-26465", "CVE-2021-3156", "CVE-2024-47176", "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0004", "CVE-2099-0005", "CVE-2099-31337"} {
		exact := map[string]any{}
		for _, x := range at(c.want("/api/v1/why?limit=200&cve="+id), "items").([]any) {
			exact[text(x, "machine.id")] = x
		}
		a := c.send("GET", "/api/v1/cves/"+id+"/machines?limit=200", "", nil)
		if a.status == 404 {
			continue // nothing in the content names it
		}
		for _, x := range at(a.data, "items").([]any) {
			quick, sure := text(x, "mark"), text(exact[text(x, "machine.id")], "mark")
			if quick != sure && quick != "not_known" || sure == "has" && quick != "has" {
				t.Errorf("%s on %s is %s (%s) on the page of the CVE and %s for the scanner: %.400s", id, text(x, "machine.name"), quick, text(x, "answer"), sure, text(exact[text(x, "machine.id")], "sentence"))
			}
		}
	}

	// The levels.
	if s := c.want("/api/v1/logs/settings"); text(s, "level") != "normal" {
		t.Errorf("the levels: %v", s)
	}
	c.call("POST", "/api/v1/logs/settings", map[string]any{"level": "steps"}, 200)
	c.call("POST", "/api/v1/logs/settings", map[string]any{"level": "normal"}, 200)
	c.call("POST", "/api/v1/machines/"+mounts["debian12"]+"/log-level", map[string]any{"hours": 2}, 200)
	if s := c.want("/api/v1/logs/settings"); text(s, "machines.0.machine.id") != mounts["debian12"] {
		t.Errorf("the machine that writes everything down: %v", s)
	}
	if l := c.want("/api/v1/console-log"); text(l, "lines.0.text") == "" {
		t.Errorf("the log of the console: %v", l)
	}

	// Nothing mistyped shows everything, and what does not exist is not found.
	other := core.NewID()
	for _, path := range []string{"/api/v1/logs?knd=ssh", "/api/v1/logs?kind=sssh", "/api/v1/logs?result=good", "/api/v1/logs?days=many", "/api/v1/logs?cause=x", "/api/v1/logs/groups?group=owner", "/api/v1/logs/groups?kidn=ssh", target + "/log?line=all", target + "/log?lines=most", target + "/log?after=-1",
		target + "/log/elsewhere?n=3", target + "/facts?group=secrets", target + "/facts?grp=pkg", target + "/bundle?fact=true", target + "/bundle?cve=openssl", "/api/v1/why", "/api/v1/why?cve=CVE-2024-6387&ownr=x", "/api/v1/why?cve=CVE-2024-6387&mark=good", "/api/v1/detections/x/runs", "/api/v1/machines/" + sshID + "/why?cve=x",
		"/api/v1/machines/" + sshID + "/why?id=CVE-2024-6387", "/api/v1/console-log?from=1"} {
		refuse(400, "GET", path, nil)
	}
	for _, path := range []string{"/api/v1/logs/" + other, "/api/v1/logs/x", "/api/v1/scans/" + other + "/targets/0/log", "/api/v1/scans/" + scanID + "/targets/99/log", "/api/v1/scans/" + scanID + "/targets/x/log", "/api/v1/scans/" + scanID + "/targets/99/log/file", "/api/v1/scans/" + scanID + "/targets/99/facts/file",
		"/api/v1/machines/" + other + "/why?cve=CVE-2024-6387", target + "/log/elsewhere?line=99999"} {
		refuse(404, "GET", path, nil)
	}
	refuse(400, "POST", "/api/v1/logs/settings", map[string]any{"level": "everything"})
	refuse(400, "POST", "/api/v1/machines/"+sshID+"/log-level", map[string]any{"hours": 48})
	refuse(400, "POST", "/api/v1/scans", map[string]any{"all": true, "log_level": "loud"})
	refuse(400, "POST", target+"/bundle", map[string]any{"cve": "CVE-2024-6387"})
}
