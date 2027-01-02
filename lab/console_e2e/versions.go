package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// skipped says that a part needs a release with version data.
func (r *run) skipped() bool {
	if r.release == "" {
		fmt.Println("  left out: this run has no content with version data (-release)")
	}
	return r.release == ""
}

// all returns every entry of a list of the API.
func (r *run) all(path string) (out []any) {
	next := ""
	for {
		page := r.api.get(path + "&limit=200" + next)
		out = append(out, list(page, "items")...)
		cursor := text(page, "next")
		if cursor == "" {
			return out
		}
		next = "&cursor=" + url.QueryEscape(cursor)
	}
}

const byVersion = "exposed_by_version"

// versionData: the first scan of two machines with old packages has found what
// the feeds of the vendor know, and the console keeps it apart from what the
// detections found.
func (r *run) versionData() {
	if r.skipped() {
		return
	}
	// Who approved the lists stands on the page of the content and at each finding. When nobody
	// has, these say that, and never nothing.
	page := r.admin.page("/settings/content", "Approved by", "Packages of Linux distributions")
	status := r.admin.get("/api/v1/content")
	r.approvedBy = text(status, "rows.approved_by")
	check(number(status, "rows.platforms") > 10 && at(status, "catalogue") == true, "the version data on the page of the content: %v", at(status, "rows"))
	page.has(cmp.Or(r.approvedBy, "Nobody yet"))
	for _, f := range list(status, "feeds") {
		// Rows are approved as a batch. Links and claims about attacks are so one by one.
		rows := slices.Contains(list(f, "kinds"), any("rows"))
		check(text(f, "url") != "" && text(f, "licence") != "" && text(f, "newest") != "" && (!rows || (number(f, "unapproved") == 0) == (r.approvedBy != "")), "a feed without its source or licence, or with another approval: %v", f)
	}
	m := r.api.get("/api/v1/machines/" + r.stays.id)
	// A release with the lists of distributions alone covers it in part, and every page about the
	// machine says what nobody has compared.
	reasons := fmt.Sprint(at(m, "version_check.reasons"))
	r.inPart = text(m, "version_state") == "partial" && len(list(m, "version_check.reasons")) == 1 && strings.Contains(reasons, "no version data about programs and libraries")
	check((text(m, "version_state") == "full" || r.inPart) && len(list(m, "version_check.files")) > 0, "the version data does not cover %s: %v", r.stays.name, m)
	if r.inPart {
		r.admin.page("/machines/"+r.stays.id, "covers this system only in part", "no version data about programs and libraries")
	}

	found := r.all("/api/v1/findings?state=open&verdict=" + byVersion + "&machine=" + r.stays.id)
	check(len(found) > 100, "only %d findings by version on a system of June 2024", len(found))
	total := number(r.api.get("/api/v1/findings/counts?state=open&verdict="+byVersion+"&machine="+r.stays.id), "total")
	check(total == len(found), "%d findings by version are listed and %d counted", len(found), total)
	for _, f := range found {
		check(text(f, "origin") == "feed" && text(f, "approved_by") == r.approvedBy && text(f, "shown") != "exposed", "a finding by version: %v", f)
	}
	ours := r.all("/api/v1/findings?state=open&verdict=exposed&machine=" + r.stays.id)
	for _, f := range ours {
		check(text(f, "origin") == "detection", "a finding by version counts as exposed: %v", f)
	}
	fmt.Printf("  %d findings by version on %s, and %d exposed by what its settings say\n", len(found), r.stays.name, len(ours))

	// The update of OpenSSL that the next step installs.
	for _, f := range r.all("/api/v1/findings?state=open&verdict=" + byVersion + "&machine=" + r.repaired.id) {
		if text(f, "fix.package") == "openssl" && text(f, "fixed_version") == "3.0.13-1~deb12u1" {
			r.before = append(r.before, text(f, "id"))
		}
	}
	check(len(r.before) > 0, "no finding ends with OpenSSL 3.0.13")
	d := r.api.get("/api/v1/findings/" + r.before[0])
	installed := fmt.Sprint(at(d, "installed"))
	check(strings.Contains(installed, "libssl3"), "the finding does not name the installed packages of the update: %v", installed)
	var fix any
	for _, x := range r.all("/api/v1/fixes?q=openssl") {
		if text(x, "package") == "openssl" && text(x, "kind") == "update" {
			fix = r.api.get("/api/v1/fixes/" + text(x, "key"))
		}
	}
	check(number(fix, "exposed") == 0 && number(fix, "by_version") >= len(r.before) && number(fix, "machines") == 2, "the update of OpenSSL: %v", fix)

	// The search over everything that the content knows.
	hit := r.api.get("/api/v1/detections?origin=feed&q=" + text(d, "finding.detection_id"))
	check(text(hit, "items.0.id") == text(d, "finding.detection_id") && number(hit, "items.0.open_findings") == 2, "the search does not find the flaw: %v", hit)
	r.onlyExploited(append(found, ours...))
}

// versionsRepaired: the update has ended the findings that it says it ends, on
// the machine that has it.
func (r *run) versionsRepaired() {
	if r.release == "" {
		return
	}
	for _, id := range r.before {
		f := r.api.get("/api/v1/findings/" + id)
		check(text(f, "finding.state") == "resolved" && text(f, "finding.resolution") == "fixed_version", "OpenSSL is updated, and the finding is still there: %v", f)
	}
	left := number(r.api.get("/api/v1/findings/counts?state=open&verdict="+byVersion+"&machine="+r.repaired.id), "total")
	other := number(r.api.get("/api/v1/findings/counts?state=open&verdict="+byVersion+"&machine="+r.stays.id), "total")
	check(left > 0 && other >= left+len(r.before), "%d findings by version are left on %s, and %d on the machine without the update", left, r.repaired.name, other)
	fmt.Printf("  the update has ended %d findings by version\n", len(r.before))
}

// otherSystems adds a Rocky Linux, for which the content has no version data,
// and a Red Hat system that is only there as files.
func (r *run) otherSystems() {
	if r.skipped() {
		return
	}
	r.rocky = r.l.host("app-01", r.rockyImage, 12, "sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e")
	made := r.api.call("POST", "/api/v1/machines", map[string]any{"kind": "ssh", "name": r.rocky.name, "address": r.rocky.address, "credential_id": r.key, "tags": []string{"systems"}}, 201)
	r.rocky.id = text(made, "id")
	r.install(r.rocky)
	r.approve(r.rocky)
	made = r.api.call("POST", "/api/v1/machines", map[string]any{"kind": "rootfs", "name": "image-01", "mount": "red-hat", "tags": []string{"systems"}}, 201)
	r.files = &machine{name: "image-01", id: text(made, "id")}
	scan := r.ended(text(r.api.call("POST", "/api/v1/scans", map[string]any{"tags": []string{"systems"}}, 201), "id"))
	check(text(scan, "state") == "completed" && number(scan, "machines") == 2, "the scan of the other systems: %v", scan)

	// Without version data: checked, and never clean.
	m := r.api.get("/api/v1/machines/" + r.rocky.id)
	check(text(m, "version_state") == "none" && text(m, "last_error") == "", "%s: %v", r.rocky.name, m)
	check(number(r.api.get("/api/v1/findings/counts?state=open&verdict="+byVersion+"&machine="+r.rocky.id), "total") == 0, "findings by version without version data")
	r.admin.page("/", "Not compared", r.rocky.name, "No version data for this system")
	r.admin.page("/machines/"+r.rocky.id, "Not compared", "The content has no version data for").hasNot("Nothing to fix")
	r.admin.page("/machines?st=not_compared", r.rocky.name)
	listed := r.all("/api/v1/machines?versions=none")
	check(len(listed) == 1 && text(listed[0], "id") == r.rocky.id, "the list of machines without version data: %v", listed)
	covered := r.api.get("/api/v1/detections/coverage")
	check(strings.Contains(fmt.Sprint(at(covered, "without")), "ocky"), "the coverage does not name Rocky Linux: %v", at(covered, "without"))

	// Red Hat Enterprise Linux 8.6: the versions of its own extended support.
	red := r.all("/api/v1/findings?state=open&verdict=" + byVersion + "&machine=" + r.files.id)
	check(len(red) > 100, "only %d findings by version on Red Hat Enterprise Linux 8.6", len(red))
	minor, exploited := 0, 0
	for _, f := range red {
		if strings.Contains(text(f, "fixed_version"), ".el8_6") {
			minor++
		}
		if at(f, "kev") == true {
			exploited++
		}
	}
	check(minor > 50 && exploited > 0, "%d fixes of 8.6 and %d flaws known to be exploited", minor, exploited)
	r.hook.expect("finding.known_exploited")
	r.onlyExploited(red)
	fmt.Printf("  %d findings by version on Red Hat Enterprise Linux 8.6, %d of them known exploited\n", len(red), exploited)
}

// onlyExploited: a flaw that only the version says is in no message, unless
// attackers are known to use it.
func (r *run) onlyExploited(findings []any) {
	r.hook.mu.Lock()
	defer r.hook.mu.Unlock()
	sent := r.hook.all.String()
	for _, f := range findings {
		id := text(f, "detection_id")
		if at(f, "kev") != true && text(f, "origin") == "feed" {
			check(!strings.Contains(sent, id+`"`) && !strings.Contains(sent, id+" "), "a message names %s, which is only exposed by version", id)
		}
	}
}

// versionReport: a report counts what the version alone says apart.
func (r *run) versionReport(kind string, body []byte) {
	if r.release == "" || kind != "technical" && kind != "executive" && kind != "coverage" {
		return
	}
	var doc any
	check(json.Unmarshal(body, &doc) == nil, "%s: the JSON is broken", kind)
	for verdict, field := range map[string]string{"exposed": "findings.exposed", byVersion: "findings." + byVersion} {
		want := number(r.api.get("/api/v1/findings/counts?state=open&verdict="+verdict), "total")
		check(number(doc, field) == want && want > 0, "the report %s counts %d as %s, the console %d", kind, number(doc, field), verdict, want)
	}
	check(number(doc, "machines.without_version_data") == 1, "the report %s does not count the machine without version data: %v", kind, at(doc, "machines"))
	names := []string{}
	for _, m := range list(doc, "machine_list") {
		gap := text(m, "version_gap")
		if text(m, "name") == r.stays.name && (gap != "") != r.inPart {
			wrong("the report %s says about %s: %q", kind, r.stays.name, gap)
		}
		if gap != "" && !strings.Contains(gap, "only in part") {
			names = append(names, text(m, "name"))
		}
	}
	check(slices.Equal(names, []string{r.rocky.name}), "machines with a gap in the version data: %v", names)
}
