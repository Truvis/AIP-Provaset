package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// fixKey is the key of an update of the sample.
func fixKey(eco model.Ecosystem, distro, release, pkg string) string {
	return core.Fix{Kind: core.FixUpdate, Ecosystem: eco, Distro: distro, Release: release, Package: pkg}.Key()
}

func exceptionID(detection, rest string) string { return demo.ID("exception", detection+"/"+rest) }

// workPages are the pages about the work on findings, with every state that an
// address can lead to.
func workPages() []string {
	openssh := fixKey(model.EcosystemDeb, "debian", "12", "openssh")
	return []string{
		"/fixes", "/fixes?owner=Platform", "/fixes?owner=", "/fixes?q=nothing-has-this-name", "/fixes?platform=debian+12&kev=false&overdue=true", "/fixes?fix_kind=unknown", "/fixes/save-filter?owner=Platform",
		"/fixes/" + openssh, "/fixes/" + openssh + "?owner=Platform", "/fixes/" + fixKey(model.EcosystemDeb, "debian", "12", "not-there"), "/fixes/" + fixKey(model.EcosystemDeb, "debian", "12", "expat"),
		"/fixes/" + core.Fix{Kind: core.FixUnknown}.Key(),
		"/findings/closed", "/findings/closed?closed_within=90", "/findings/closed?closed_within=7&due_met=false", "/findings/closed?why=machine_removed", "/findings/closed?resolution=package_gone&closed_within=90", "/findings/closed?closed_since=2026-01-01&verdict=exposed&owner=Web",
		"/findings/save-filter", "/findings/save-filter?state=resolved&closed_within=30",
		"/exceptions", "/exceptions?kind=false_alarm", "/exceptions?ends_within=14&covers=false", "/exceptions?state=ended", "/exceptions?q=nothing-has-this-name",
		"/exceptions/" + exceptionID("CVE-2021-3156", findingID("CVE-2021-3156", "legacy-erp-01")), "/exceptions/" + exceptionID("CVE-2023-4911", "web"), "/exceptions/" + exceptionID("CVE-2022-41741", "build"),
		"/search", "/search?q=nginx", "/search?q=print-gw", "/search?q=cve-2024-6387", "/search?q=CVE-2026-990012", "/search?q=billing-04", "/search?q=CVE-2026-115506", "/search?q=payments", "/search?q=" + url.QueryEscape(demo.Hostile),
		"/detections", "/detections?q=expat", "/detections?q=openssh", "/detections?origin=feed", "/detections?conditions=true&severity=high", "/detections?platform=debian+12&kev=true&found=true", "/detections?q=CVE-2026-990012", "/detections?q=nothing-has-this-name&probe=true",
		"/detections/CVE-2024-6387", "/detections/CVE-2021-23017", "/detections/CVE-2021-3156", "/detections/CVE-2024-47176", "/detections/CVE-2025-26465", "/detections/CVE-2026-115506",
	}
}

// reviewPages are those of the review workspace.
func reviewPages() []string {
	return []string{"/review", "/review/CVE-2024-6387", "/review/CVE-2022-41741", "/review/CVE-2025-4598", "/review/CVE-2024-48990"}
}

func TestWorkPages(t *testing.T) {
	for _, opts := range []demo.Options{{Size: demo.Empty}, {Size: demo.Small}, {Size: demo.Usual}, {Size: demo.Usual, Stale: true, AllRead: true}, {Size: demo.Large}, {Size: demo.Usual, Hostile: true}, {Size: demo.Large, Hostile: true}} {
		t.Run(fmt.Sprintf("%s hostile=%v stale=%v", opts.Size, opts.Hostile, opts.Stale), func(t *testing.T) {
			v := visit(t, opts, "j.hale")
			names := map[string][]string{"j.hale": workPages(), "r.lindqvist": reviewPages()}
			if opts == (demo.Options{Size: demo.Usual}) {
				names["l.costa"], names["m.okafor"] = workPages(), workPages()
			}
			for name, list := range names {
				v.as(name)
				for _, path := range list {
					a := v.get(path)
					full := opts.Size == demo.Usual || opts.Size == demo.Large
					switch {
					case a.Status == 200:
					case a.Status == 404 && !full && regexp.MustCompile(`^/(exceptions|review)/`).MatchString(path): // the small estates have neither
					case a.Status == 303 && strings.HasPrefix(a.Header.Get("Location"), "/detections?q=CVE-2026-115506"): // only the large one has version data
						continue
					default:
						t.Errorf("%s as %s: status %d\n%.300s", path, name, a.Status, a.text())
					}
					v.checkPage(a)
					if opts.Hostile {
						for _, raw := range []string{"<script>alert", "<img src=x", `href="javascript`} {
							if strings.Contains(a.Body, raw) {
								t.Errorf("%s has the raw text %q", path, raw)
							}
						}
						// The value of a choice comes back as it was sent, so only
						// what a person sees has the characters made visible.
						if seen := quoted.ReplaceAllString(a.Body, ""); strings.ContainsAny(seen, "\u202e\x1b") {
							t.Errorf("%s shows a control character", path)
						}
					}
				}
			}
		})
	}
}

func TestFactsOfAnExpression(t *testing.T) {
	requests := []model.FactRequest{{Fact: model.FactSSHD}, {Fact: model.FactUnit, Name: "ssh.service"}, {Fact: model.FactUnit, Name: "sshd.service"}, {Fact: model.FactProc, Name: "sshd"}, {Fact: model.FactListeners}, {Fact: model.FactNginx}, {Fact: model.FactKV, Path: "/etc/a.conf"}}
	for expr, want := range map[string]string{
		`sshd["logingracetime"] == "0"`: "sshd.logingracetime",
		`unit["ssh.service"].enabled || unit["sshd.service"].enabled || proc["sshd"].running`: "unit.ssh.service.enabled proc.sshd.running",
		`listening("udp", 631)`:       "listeners",
		`nginx_has("mp4")`:            "nginx",
		`"mode" in kv["/etc/a.conf"]`: "/etc/a.conf",
		`true`:                        "",
	} {
		var got []string
		for _, f := range factsOf(requests, expr) {
			got = append(got, strings.TrimPrefix(f.Fact, "kv."))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s reads %q, want %q", expr, got, want)
		}
	}
}

func TestFixes(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/fixes").has(t, 200, "16 updates close 39 of 50 open findings.", "No fixed version known 11 findings that no update closes today", "A changed setting ends the exposure", "LoginGraceTime 0", "1 to 16 of 16. End of the list.")
	v.get("/fixes?owner=Platform").has(t, 200, "Owner: Platform", "bastion-01")
	v.get("/fixes?q=nothing-has-this-name").has(t, 200, "0 updates match")
	v.get("/fixes?kev=perhaps").has(t, 400)
	v.get("/fixes?cursor=nonsense").has(t, 400)
	if a := v.get("/fixes?filter=form&q=&is.owner=none&kev="); a.Status != 303 || a.Header.Get("Location") != "/fixes?owner=" {
		t.Errorf("the filter leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	key := fixKey(model.EcosystemDeb, "debian", "12", "openssh")
	v.get("/fixes/"+key).has(t, 200, "Install openssh 1:9.2p1-2+deb12u5 or later on Debian 12", "Closes 9 findings on 6 machines. 3 are exposed, on 3 machines.", "sudo apt-get update && sudo apt-get install --only-upgrade openssh-client openssh-server", "CVE-2025-26465", "Check all 6 again")
	v.get("/fixes/"+fixKey(model.EcosystemDeb, "debian", "12", "expat")).has(t, 200, "expat on Debian 12", "Nothing waits for this any more.")
	v.get("/fixes/nonsense").has(t, 404)

	// Several updates of the list, and all machines of one, become a scan.
	list := v.get("/fixes")
	keys := regexp.MustCompile(`name="group" value="(fix:[^"]+)"`).FindAllStringSubmatch(list.Body, -1)
	if len(keys) != 16 {
		t.Fatalf("%d updates can be chosen, want 16", len(keys))
	}
	v.post("/findings/selection", url.Values{"do": {"owner"}, "group": {keys[0][1], keys[1][1]}, "from": {"/fixes"}}).has(t, 200, "3 findings")

	// A viewer reads it and is offered no change.
	v.as("l.costa")
	v.get("/fixes").has(t, 200, "16 updates").hasNot(t, "Make a remediation plan")
	v.get("/fixes/"+key).has(t, 200, "Install openssh").hasNot(t, "Check all 6 again", "Report as fixed")
	v.as("")
	if a := v.get("/fixes"); a.Status != 303 || !strings.HasPrefix(a.Header.Get("Location"), "/login") {
		t.Errorf("without a session: %d %s", a.Status, a.Header.Get("Location"))
	}
}

func TestClosedFindings(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	v.get("/findings/closed").has(t, 200, "17 findings closed in the last 30 days, the newest first", "In time", "44 days late", "Gone without a fix", "The machine was taken off the list")
	v.get("/findings/closed?closed_within=90&due_met=false").has(t, 200, "Due date: Late").hasNot(t, "In time 25")
	v.get("/findings/closed?why=machine_removed&closed_within=90").has(t, 200, "2 findings left with their machines", "web-05")
	v.get("/findings/closed?q=nothing-has-this-name").has(t, 200, "No finding was closed in the last 30 days.")
	v.get("/findings/closed?closed_within=forever").has(t, 400)
	v.get("/findings/closed?due_met=perhaps").has(t, 400)
	v.get("/findings/closed?why=nonsense").has(t, 400)
}

func TestExceptionList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/exceptions").has(t, 200, "4 are in force. They take 4 findings off the open list: 1 accepted risk and 3 false alarms.", "4 in force the next to end comes first", "Ended", "The date was reached", "20 findings came back to the open list")
	v.get("/exceptions?kind=false_alarm").has(t, 200, "Kind: False alarm", "mail-relay-01").hasNot(t, "legacy-erp-01")
	v.get("/exceptions?state=ended").has(t, 200, "5 ended the last one first")
	v.get("/exceptions?covers=nothing").has(t, 400)
	v.get("/exceptions?q=nothing-has-this-name").has(t, 200, "No exception matches")
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/exceptions").has(t, 200, "New exception")

	risk, unused := exceptionID("CVE-2021-3156", findingID("CVE-2021-3156", "legacy-erp-01")), exceptionID("CVE-2022-41741", "build")
	v.get("/exceptions/"+risk).has(t, 200, "Accepted until 31 January 2027, 37 more days.", "The vendor replaces this machine on 31 January.", "OPS-2174", "Why is it still acceptable?")
	v.get("/exceptions/"+exceptionID("CVE-2023-4911", "web")).has(t, 200, "Provaset false alarm", "web-01", "sha256")
	v.get("/exceptions/aaaaaaaaaaaaaaaaaaaaaaaaaa").has(t, 404)
	v.get("/exceptions/nonsense").has(t, 404)

	// Both fields are wrong: the page says it once for both, and keeps what
	// was typed.
	a := v.post("/exceptions/extend", url.Values{"id": {risk}, "until": {"2020-01-01"}, "why2": {" "}})
	a.has(t, 400, "2 fields need a look: ")
	if !strings.Contains(a.Body, `value="2020-01-01"`) {
		t.Error("the date that was typed is gone")
	}
	v.checkPage(a)
	v.post("/exceptions/extend", url.Values{"id": {risk}, "until": {"2030-01-01"}, "why2": {"The new machine comes later."}}).has(t, 400, "1 field needs a look")
	v.post("/exceptions/extend", url.Values{"id": {"nonsense"}, "until": {"2027-03-01"}, "why2": {"Later."}}).has(t, 404)
	v.post("/exceptions/extend", url.Values{"id": {risk}, "until": {"2027-03-01"}, "why2": {"The new machine <b>comes</b> later."}}).has(t, 200, "The exception goes on until 1 March 2027.")
	v.get("/exceptions/"+risk).has(t, 200, "Accepted until 1 March 2027", "The new machine <b>comes</b> later.", "Extended, until 1 March 2027")

	v.post("/exceptions/revoke", url.Values{}).has(t, 400)
	v.post("/exceptions/revoke", url.Values{"id": {unused}}).has(t, 200, "The exception for CVE-2022-41741 ended. It covered nothing, so no finding came back.", "3 in force")
	v.post("/exceptions/revoke", url.Values{"id": {risk}}).has(t, 200, "1 finding is back in the open list.")
	v.get("/exceptions/"+risk).has(t, 200, "Ended by a person").hasNot(t, "End it now")

	v.as("l.costa")
	other := exceptionID("CVE-2023-4911", "web")
	v.get("/exceptions/"+other).has(t, 200).hasNot(t, "End it now", "Extend it")
	v.post("/exceptions/extend", url.Values{"id": {other}, "until": {"2027-03-01"}, "why2": {"x"}}).has(t, 403)
	v.post("/exceptions/revoke", url.Values{"id": {other}}).has(t, 403)
}

func TestSavedFilters(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/findings/save-filter").has(t, 200, "Nobody has saved a filter yet.")
	v.post("/filters", url.Values{"name": {"Too late"}, "page": {"findings"}, "query": {"closed_within=30&due_met=false&state=resolved"}}).has(t, 200, "The filter Too late is saved.", "Closed findings")
	v.get("/fixes/save-filter?owner=Platform").has(t, 200, "Back to the fixes", "OwnerPlatform")
	v.post("/filters", url.Values{"name": {"Platform"}, "page": {"fixes"}, "query": {"owner=Platform"}, "who": {"all"}, "overview": {"yes"}}).has(t, 200, "The filter Platform is saved.", "Owner: Platform", "Change or delete")
	a := v.get("/findings/save-filter").has(t, 200, "Saved filters", "Too late", "Platform", "Only you", "Everybody, from j.hale")
	del := regexp.MustCompile(`action="(/filters/[a-z2-7]+/delete)"`).FindAllStringSubmatch(a.Body, -1)
	if len(del) != 2 {
		t.Fatalf("%d filters can be deleted, want 2", len(del))
	}
	if m := regexp.MustCompile(`data-l="Matches now">(\d+)<`).FindAllStringSubmatch(a.Body, -1); len(m) != 2 || m[0][1] == "0" || m[1][1] == "0" {
		t.Errorf("the filters match %q findings", m)
	}
	// Somebody else sees what is shared, and cannot delete it.
	v.as("s.iyer")
	b := v.get("/findings/save-filter").has(t, 200, "Everybody, from j.hale")
	b.hasNot(t, "Too late", "Delete the filter")
	for _, x := range del {
		if a := v.post(x[1], nil); a.Status != 403 && a.Status != 404 {
			t.Errorf("s.iyer deletes a filter of j.hale: %d", a.Status)
		}
	}
	v.as("t.brandt") // an admin can
	v.get("/findings/save-filter").has(t, 200, "Delete the filter Platform")
	v.as("j.hale")
	for _, x := range del {
		v.post(x[1], nil).has(t, 200, "The filter is deleted.")
	}
	v.get("/findings/save-filter").has(t, 200, "Nobody has saved a filter yet.")
	v.get("/findings/save-filter?verdict=nonsense").has(t, 400)
	v.post("/filters", url.Values{"name": {"x"}, "query": {"%zz"}}).has(t, 400)
}

func TestSearch(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/search?q=cve-2024-6387").has(t, 200, "Yes, CVE-2024-6387 is on your machines. 7 of 41 are exposed.", "6 machines were not checked in the last scan, so there may be more.", "Updates that end it", "Reviewed by A. Moreau.")
	v.get("/search?q=CVE-2026-990012").has(t, 200, "Provaset has no detection for CVE-2026-990012.", "That says nothing about your machines.").hasNot(t, "No open finding")
	v.get("/search?q=nginx").has(t, 200, "3 updates, 2 detections, 10 findings for nginx", "All 10 findings", "No name, address, owner or tag has nginx in it.")
	v.get("/search?q=print-gw").has(t, 200, "3 machines for print-gw", "No package, update or detection has print-gw in its name.")
	v.get("/search?q=192.168.8.20").has(t, 200, "print-gw-01")
	v.get("/search?q=billing-04").has(t, 200, "Nothing has billing-04 in its name.", "legacy-billing-01", "Add a machine")
	v.get("/search?q=").has(t, 200, "Type a part of the name of a machine")
	v.get("/search?q="+strings.Repeat("x", 201)).has(t, 400)
	v.as("l.costa")
	v.get("/search?q=billing-04").has(t, 200).hasNot(t, "Add a machine", "audit log")
	v.as("m.okafor")
	v.get("/search?q=billing-04").has(t, 200, "audit log")

	// A CVE that has a detection and no finding.
	small := visit(t, demo.Options{Size: demo.Small}, "l.costa")
	a := small.get("/search?q=CVE-2024-47176")
	a.has(t, 200, "No open finding of CVE-2024-47176.", "1 of 3 machines were checked in the last scan.")
}

func TestDetections(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "l.costa")
	v.get("/detections").has(t, 200, "Provaset checks 62,491 flaws with content 42. 7 of them were studied one by one, 5 of these with the settings that decide.", "483 of the 494 machines whose system is known run a platform with version data.", "Also covered, without a machine here", "11 machines run a system without version data.", "All 62,484, found here first").hasNot(t, "0xc")
	v.get("/detections?q=expat").has(t, 200, "flaws in ", "of them are open on", "The update of expat on Debian 12")
	v.get("/detections?platform=debian+12&found=true").has(t, 200, "Platform: Debian 12", "Found here: Yes")
	v.get("/detections?platform=nonsense").has(t, 200, "No detection matches.")
	v.get("/detections?severity=nonsense").has(t, 400)
	v.get("/detections?origin=feed&cursor=nonsense").has(t, 400)
	if a := v.get("/detections?filter=form&q=&is.checks=version&severity=&kev="); a.Status != 303 || a.Header.Get("Location") != "/detections?conditions=false" {
		t.Errorf("the filter leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	v.get("/detections?q=CVE-2026-990012").has(t, 200, "Provaset has no detection for CVE-2026-990012.")

	// Pages of a long list: each row once.
	seen, path := map[string]bool{}, "/detections?q=expat&limit=10"
	row, next := regexp.MustCompile(`<a class="main row-t" href="/detections/([^"]+)"`), regexp.MustCompile(`rel="next"[^>]*href="([^"]*)"|href="([^"]*)"[^>]*rel="next"`)
	for range 10 {
		a := v.get(path).has(t, 200)
		for _, m := range row.FindAllStringSubmatch(a.Body, -1) {
			if seen[m[1]] {
				t.Errorf("%s is there twice", m[1])
			}
			seen[m[1]] = true
		}
		m := next.FindStringSubmatch(a.Body)
		if m == nil {
			break
		}
		path = strings.ReplaceAll(m[1]+m[2], "&amp;", "&")
	}
	if len(seen) != 18 {
		t.Errorf("%d detections of expat on the pages, want 18", len(seen))
	}

	v.get("/detections/CVE-2026-115506").has(t, 200, "Exposed by version on 27 of your 500 machines.", "Whether an attacker can reach it was not checked.", "Batch review by R. Lindqvist", "Nothing else is read.", "called batch review, and never reviewed").hasNot(t, "Reviewed by")
	usual := visit(t, demo.Options{}, "l.costa")
	usual.get("/detections/CVE-2024-6387").has(t, 200, "Exposed on 7 of your 41 machines.", `sshd["logingracetime"] == "0"`, "Set LoginGraceTime to 0 in /etc/ssh/sshd_config.", "Fixed versions", "What it cannot see", "By A. Moreau")
	usual.get("/detections/CVE-2021-23017").has(t, 200, "Only a web address was looked at")
	usual.get("/detections/nonsense").has(t, 404)
	if a := usual.get("/detections/CVE-2026-115506"); a.Status != 303 || a.Header.Get("Location") != "/detections?q=CVE-2026-115506" {
		t.Errorf("a CVE without a detection leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	usual.get("/detections").has(t, 200, "This content has no version data", "Debian 12", "of 7")
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get("/detections").has(t, 200, "Detections")
}

// reviewAnswers are the fields of the review form as the page has them.
func reviewAnswers(t *testing.T, a answer, value string) url.Values {
	t.Helper()
	out := url.Values{"sha256": {regexp.MustCompile(`name="sha256" value="([0-9a-f]{64})"`).FindStringSubmatch(a.Body)[1]}}
	for _, m := range regexp.MustCompile(`name="(q-[a-z0-9-]+)" value="yes"`).FindAllStringSubmatch(a.Body, -1) {
		out.Set(m[1], value)
	}
	if len(out) != 15 {
		t.Fatalf("the page asks %d questions, want 14", len(out)-1)
	}
	return out
}

func TestReview(t *testing.T) {
	const path = "/review/CVE-2024-6387"
	v := visit(t, demo.Options{}, "r.lindqvist")
	v.get("/review").has(t, 200, "5 files wait for a person, 3 of them are ready to read.", "changed since its review of 12 December", "lint and a test must be repaired first", "by A. Moreau on 23 December, not changed since", "/srv/provaset/detections", "Decided")
	page := v.get(path).has(t, 200, "Changed since its last review. A. Moreau approved another version of this file on 12 December.", "Worded by a model, no vendor names this setting", "The vendor names this setting", "14 of 14 give the expected verdict.", "0 of 14 questions answered")

	// Nothing answered: every open question is named at once.
	form := url.Values{"sha256": reviewAnswers(t, page, "yes")["sha256"], "do": {"approve"}, "comment": {"Read <i>twice</i>."}}
	a := v.post(path, form).has(t, 400, "Nothing was recorded. 14 questions have no answer yet: version rows, no version from memory", "Answer this before you approve.", "Read <i>twice</i>.")
	v.checkPage(a)
	form = reviewAnswers(t, page, "yes")
	form.Set("do", "approve")
	form.Set("q-tier", "no")
	form.Set("q-tier-note", "The fixtures are not listed.")
	form.Del("q-lint")
	v.post(path, form).has(t, 400, "1 question has no answer yet: lint. 1 more is answered with no.", "Approve needs a yes here.", "13 of 14 questions answered")
	if a := v.post(path, form); !strings.Contains(a.Body, "The fixtures are not listed.") {
		t.Error("the note of a question is gone")
	}
	form.Set("q-lint", "yes")
	v.post(path, form).has(t, 400, "1 question is answered with no: tier.")
	form.Set("do", "nonsense")
	v.post(path, form).has(t, 400)
	form.Set("do", "reject")
	form.Set("comment", " ")
	v.post(path, form).has(t, 400, "Nothing was recorded. The decision needs a look: the comment.")

	// The file is another one now.
	form = reviewAnswers(t, page, "yes")
	form.Set("do", "approve")
	v.w.EditReviewFile("CVE-2024-6387")
	v.post(path, form).has(t, 409, "The file changed while you were reading, so nothing was recorded.", "Your answers are kept below.", "14 of 14 questions answered", "Load the new file")
	form.Set("sha256", "<script>")
	v.post(path, form).has(t, 409, "You saw another version")
	form = reviewAnswers(t, v.get(path), "yes")
	form.Set("do", "approve")
	v.post(path, form).has(t, 200, "CVE-2024-6387 is approved. Your name now stands in provenance.reviewed_by of the file.", "4 files wait for a person")

	// A file with errors offers no approval, and refuses one.
	const broken = "/review/CVE-2025-4598"
	page = v.get(broken).has(t, 200, "It cannot be approved yet: lint and a test must be repaired first.").has(t, 200, "Reject")
	if strings.Contains(page.Body, `value="approve"`) {
		t.Error("a file with an error of lint can be approved")
	}
	form = reviewAnswers(t, page, "yes")
	form.Set("do", "approve")
	if a := v.post(broken, form); a.Status != 409 && a.Status != 400 {
		t.Errorf("a file with an error of lint was approved: %d", a.Status)
	}
	form = url.Values{"sha256": form["sha256"], "do": {"reject"}, "comment": {"Repair lint first."}}
	v.post(broken, form).has(t, 200, "CVE-2025-4598 is rejected.", "Repair lint first.")

	v.get("/review/CVE-1999-0001").has(t, 404)
	for _, name := range []string{"l.costa", "j.hale"} {
		v.as(name)
		v.get("/review").has(t, 403)
		v.get(path).has(t, 403)
		v.post(path, form).has(t, 403)
		v.post(path+"/evaluate", url.Values{"machine": {"bastion-01"}}).has(t, 403)
	}
	visit(t, demo.Options{Size: demo.Small}, "r.lindqvist").get("/review").has(t, 200, "No file waits for a review.")
}

func TestReviewEvaluate(t *testing.T) {
	const path = "/review/CVE-2024-6387"
	v := visit(t, demo.Options{}, "r.lindqvist")
	page := v.get(path)
	if m := regexp.MustCompile(`<option value="([a-z2-7]{26})"[^>]*>bastion-02`).FindStringSubmatch(page.Body); m == nil {
		t.Fatal("bastion-02 cannot be chosen")
	} else {
		a := v.post(path+"/evaluate", url.Values{"sha256": {"x"}, "machine": {m[1]}, "q-rows": {"yes"}, "q-rows-note": {"Seen."}})
		a.has(t, 200, "Affected, not exposed. Read today at", "nothing was stored.", "sshd.logingracetime", "1 of 14 questions answered")
		if !strings.Contains(a.Body, `value="Seen."`) && !strings.Contains(a.Body, ">Seen.<") {
			t.Error("the note of a question is gone")
		}
		v.checkPage(a)
	}
	v.post(path+"/evaluate", url.Values{"machine": {"nobody-knows-it"}}).has(t, 200, "It could not be tried. There is no machine with this name.")
	v.post(path+"/evaluate", url.Values{}).has(t, 200, "It could not be tried. Choose a machine.")
}

// TestChecklistOfTheGuide makes sure that the page has its own words and its
// place for each question that a reviewer has to answer.
func TestChecklistOfTheGuide(t *testing.T) {
	text, err := os.ReadFile("../../../docs/AUTHORING.md")
	if err != nil {
		t.Fatal(err)
	}
	_, part, _ := strings.Cut(string(text), "\n## 8.")
	part, _, _ = strings.Cut(part, "\n## ")
	var lines []string
	for _, m := range regexp.MustCompile(`(?m)^- \[ \] (.*(?:\n  .*)*)`).FindAllStringSubmatch(part, -1) {
		lines = append(lines, strings.Join(strings.Fields(m[1]), " "))
	}
	// The console writes the name itself, so nobody is asked about it.
	if last := len(lines) - 1; last < 0 || lines[last] != "Your name is in `provenance.reviewed_by`." {
		t.Fatalf("the last line of the guide is another one: %q", lines)
	} else {
		lines = lines[:last]
	}
	if len(lines) != len(reviewQuestions) {
		t.Fatalf("the guide has %d questions, the page %d", len(lines), len(reviewQuestions))
	}
	for _, q := range askedOf(lines) {
		if strings.HasPrefix(q.ID, "x") {
			t.Errorf("the page has no words for: %s", q.Line)
		}
	}
	// A question that is new is asked in its own words.
	if q := askedOf([]string{lines[0], "The `new` line."}); len(q) != 2 || q[1].Text != "The new line." || q[1].Line != "The `new` line." {
		t.Errorf("a new question is asked as %+v", q)
	}
}

func TestListExports(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	openssh := fixKey(model.EcosystemDeb, "debian", "12", "openssh")
	for _, x := range []struct {
		path, name string
		rows       int
	}{{"/fixes/export?", "fixes", 16}, {"/fixes/" + openssh + "/export?", "", 6}, {"/exceptions/export?", "exceptions", 9}, {"/exceptions/export?kind=false_alarm&", "exceptions", 0}, {"/detections/export?", "detections", 7}, {"/findings/export?state=resolved&closed_within=30&", "findings", 17}} {
		for format, kind := range map[string]string{"csv": "text/csv; charset=utf-8", "json": "application/json", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"} {
			a := v.get(x.path + "format=" + format)
			if a.Status != 200 || a.Header.Get("Content-Type") != kind || !strings.HasPrefix(a.Header.Get("Content-Disposition"), `attachment; filename="provaset-`+x.name) || !strings.Contains(a.Header.Get("Content-Disposition"), "."+format) {
				t.Errorf("%s%s: %d %v\n%.200s", x.path, format, a.Status, a.Header, a.Body)
				continue
			}
			switch format {
			case "csv":
				rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(a.Body, "\ufeff"))).ReadAll()
				if err != nil || x.rows > 0 && len(rows) != x.rows+1 {
					t.Errorf("%scsv: %d rows with the head, want %d: %v", x.path, len(rows), x.rows+1, err)
				}
			case "json":
				if !json.Valid([]byte(a.Body)) {
					t.Errorf("%sjson is no JSON: %.200s", x.path, a.Body)
				}
			case "xlsx":
				z, err := zip.NewReader(bytes.NewReader([]byte(a.Body)), int64(len(a.Body)))
				if err != nil {
					t.Errorf("%sxlsx: %v", x.path, err)
					continue
				}
				for _, f := range z.File {
					if r, err := f.Open(); err != nil {
						t.Error(err)
					} else if _, err := io.Copy(io.Discard, r); err != nil {
						t.Error(err)
					}
				}
			}
		}
		v.get(x.path+"format=exe").has(t, 400, "An export is csv, xlsx or json.")
	}
	v.get("/fixes/export?format=csv&verdict=nonsense").has(t, 400)
	v.get("/fixes/nonsense/export?format=csv").has(t, 404)

	// A cell that begins like a formula is text in a spreadsheet, and the
	// export stands in the audit log.
	h := visit(t, demo.Options{Hostile: true}, "j.hale")
	h.post("/exceptions/extend", url.Values{"id": {exceptionID("CVE-2023-4911", "web")}, "until": {"2027-03-01"}, "why2": {`=HYPERLINK("https://example.com")`}}).has(t, 200)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(h.get("/exceptions/export?format=csv").Body, "\ufeff"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		for _, cell := range row {
			if cell != "" && strings.ContainsRune("=+@", rune(cell[0])) {
				t.Errorf("a cell of the export is a formula: %q", cell)
			}
		}
	}
}

func TestWorkAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var fixes core.List[core.FixGroup]
	v.json("GET", "/api/v1/fixes?limit=5", "", &fixes)
	if len(fixes.Items) != 5 || fixes.Next == "" {
		t.Errorf("%d updates, next %q", len(fixes.Items), fixes.Next)
	}
	var fix core.FixGroup
	if v.json("GET", "/api/v1/fixes/"+fixKey(model.EcosystemDeb, "debian", "12", "openssh"), "", &fix); fix.Findings != 9 || fix.Machines != 6 {
		t.Errorf("the update closes %d findings on %d machines", fix.Findings, fix.Machines)
	}
	var list core.List[core.Exception]
	if v.json("GET", "/api/v1/exceptions?state=in_force", "", &list); len(list.Items) != 4 {
		t.Fatalf("%d exceptions in force", len(list.Items))
	}
	id := exceptionID("CVE-2023-4911", "web")
	var x core.Exception
	if v.json("GET", "/api/v1/exceptions/"+id, "", &x); x.ID != id || x.Findings != 2 {
		t.Errorf("got the exception %q with %d findings", x.ID, x.Findings)
	}
	var covered core.List[core.CoveredFinding]
	if v.json("GET", "/api/v1/exceptions/"+id+"/findings", "", &covered); len(covered.Items) != 2 {
		t.Errorf("%d findings are covered", len(covered.Items))
	}
	a := v.json("POST", "/api/v1/exceptions/extend", `{"ids": ["nonsense"], "reason": "", "expires_at": "2020-01-01"}`, nil)
	if a.Status != 400 || !strings.Contains(a.Body, "ids") || !strings.Contains(a.Body, "reason") || !strings.Contains(a.Body, "expires_at") {
		t.Errorf("three wrong fields: %d %s", a.Status, a.Body)
	}
	if a := v.json("POST", "/api/v1/exceptions/extend", `{"ids": ["`+id+`"], "reason": "The new image comes later.", "expires_at": "2027-07-30"}`, nil); a.Status != 200 || strings.TrimSpace(a.Body) != `{"changed":1}` {
		t.Errorf("extend: %d %s", a.Status, a.Body)
	}
	if a := v.json("POST", "/api/v1/exceptions/revoke", `{"ids": ["`+id+`"]}`, nil); a.Status != 200 || strings.TrimSpace(a.Body) != `{"changed":1}` {
		t.Errorf("revoke: %d %s", a.Status, a.Body)
	}
	if v.json("GET", "/api/v1/exceptions/"+id, "", &x); x.EndReason != core.EndRevoked {
		t.Errorf("the exception ended with %q", x.EndReason)
	}
	var rows core.List[core.DetectionRow]
	if v.json("GET", "/api/v1/detections?severity=high", "", &rows); len(rows.Items) != 5 {
		t.Errorf("%d detections of severity high", len(rows.Items))
	}
	var one core.DetectionDetail
	if v.json("GET", "/api/v1/detections/CVE-2024-6387", "", &one); one.Row.ID != "CVE-2024-6387" || len(one.Platforms) != 15 {
		t.Errorf("the detection %q has %d platforms", one.Row.ID, len(one.Platforms))
	}
	if a := v.json("GET", "/api/v1/search?q=nginx", "", nil); a.Status != 200 || !strings.Contains(a.Body, "CVE-2021-23017") {
		t.Errorf("search: %d %.200s", a.Status, a.Body)
	}
	for path, want := range map[string]int{"/api/v1/search": 400, "/api/v1/fixes?verdict=nonsense": 400, "/api/v1/fixes/nonsense": 404, "/api/v1/exceptions?kind=nonsense": 400, "/api/v1/exceptions/aaaaaaaaaaaaaaaaaaaaaaaaaa": 404, "/api/v1/detections?severity=nonsense": 400, "/api/v1/detections/nonsense": 404} {
		if a := v.json("GET", path, "", nil); a.Status != want {
			t.Errorf("%s: %d, want %d", path, a.Status, want)
		}
	}
	v.as("l.costa")
	for _, path := range []string{"/api/v1/exceptions/extend", "/api/v1/exceptions/revoke"} {
		if a := v.json("POST", path, `{"ids": ["`+id+`"]}`, nil); a.Status != 403 {
			t.Errorf("%s as a viewer: %d", path, a.Status)
		}
	}
}

// vendorFindings answers like a vendor whose fixes cost money. No version row
// says so today, so the sample has none.
type vendorFindings struct{ core.Findings }

func (f vendorFindings) WithoutUpdate(context.Context, core.Principal, core.FindingFilter) (core.WithoutUpdate, error) {
	return core.WithoutUpdate{Findings: 6, Groups: []core.UnfixedPart{
		{Package: "expat", System: "Ubuntu 20.04", Why: core.UnfixedSubscription, Machines: 3, Findings: 4},
		{Package: "xz-utils", System: "Debian 12", Why: core.UnfixedNoFix, Machines: 1, Findings: 1},
		{Package: "cups" + demo.Hostile, System: "Debian 12", Why: core.UnfixedSetting, Machines: 1, Findings: 1}}}, nil
}

func (f vendorFindings) Fix(context.Context, core.Principal, string) (core.FixGroup, error) {
	return core.FixGroup{Fix: core.Fix{Kind: core.FixSubscription, Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "20.04", Package: "expat"}, FixedVersion: "2.2.9-1ubuntu0.8+esm1", Findings: 4, Machines: 3}, nil
}

func TestFixNeedsSubscription(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	v.s.opts.Services.Findings = vendorFindings{services.Findings}
	a := v.get("/fixes")
	a.has(t, 200, "The fix needs a subscription 4 findings. The vendor has a fixed version for customers with a subscription", "expat on Ubuntu 20.04", "No fixed version known 2 findings that no update closes today", "xz-utils on Debian 12")
	v.checkPage(a)
	one := v.get("/fixes/" + core.Fix{Kind: core.FixSubscription, Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "20.04", Package: "expat"}.Key())
	one.has(t, 200, "The fix of expat on Ubuntu 20.04 needs a subscription").hasNot(t, "apt-get")
	v.checkPage(one)
}

// versionsOverview changes the numbers of the findings by version alone.
type versionsOverview struct {
	core.Dashboard
	updates, closed int
}

func (d versionsOverview) Overview(ctx context.Context, p core.Principal) (core.Overview, error) {
	o, err := d.Dashboard.Overview(ctx, p)
	o.Counts = slices.DeleteFunc(slices.Clone(o.Counts), func(c core.FindingCount) bool { return c.Verdict == core.ExposedByVersion })
	o.Counts = append(o.Counts, core.FindingCount{Status: core.FindingOpen, Verdict: core.ExposedByVersion, Priority: model.LevelLow, N: 499})
	o.UpdatesByVersion, o.VersionsWithUpdate = d.updates, d.closed
	return o, err
}

// The overview never says that updates close what has no fix.
func TestOverviewCountsWhatUpdatesClose(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	for want, d := range map[string]versionsOverview{
		"Behind these stand 499 findings by version alone, closed by 3 updates.":         {updates: 3, closed: 499},
		"Behind these stand 499 findings by version alone. 1 update closes 332 of them.": {updates: 1, closed: 332},
		"Behind these stand 499 findings by version alone, and no update closes them.":   {},
	} {
		d.Dashboard = services.Dashboard
		v.s.opts.Services.Dashboard = d
		v.get("/").has(t, 200, want)
	}
}

// Every reason why there is no update has its own words, on the list below the
// updates and in the column where the fixed version would stand.
func TestReasonsWithoutAnUpdate(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.Services.Findings = unfixedFindings{v.s.opts.Services.Findings}
	a := v.get("/fixes")
	a.has(t, 200, "nginx on Debian 12Another build than the vendor data is for", "openssl on Debian 12The vendor has not decided yet", "sudo on CentOS 7This release gets no fixes any more", "vim on Rocky 9No vendor data for this release")
	v.checkPage(a)
	for _, kind := range []core.FixKind{core.FixBuild, core.FixRelease} {
		if !strings.Contains(a.Body, "fix_kind="+string(kind)) {
			t.Errorf("no link leads to the findings that end with %s", kind)
		}
	}
}

type unfixedFindings struct{ core.Findings }

func (f unfixedFindings) WithoutUpdate(context.Context, core.Principal, core.FindingFilter) (core.WithoutUpdate, error) {
	return core.WithoutUpdate{Findings: 5, Groups: []core.UnfixedPart{
		{Package: "nginx", System: "Debian 12", Why: core.UnfixedBuild, Machines: 1, Findings: 2},
		{Package: "openssl", System: "Debian 12", Why: core.UnfixedUndecided, Machines: 1, Findings: 1},
		{Package: "sudo", System: "CentOS 7", Why: core.UnfixedRelease, Machines: 1, Findings: 1},
		{Package: "vim", System: "Rocky 9", Why: core.UnfixedNoData, Machines: 1, Findings: 1}}}, nil
}

// oldMachines are machines on which sshd runs since before its update.
type oldMachines struct{ core.Machines }

func (m oldMachines) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	x, err := m.Machines.Get(ctx, p, id)
	x.OldPrograms = []core.OldProgram{{Name: "sshd", Unit: "ssh.service" + demo.Hostile}}
	return x, err
}

type oldOverview struct{ core.Dashboard }

func (d oldOverview) Overview(ctx context.Context, p core.Principal) (core.Overview, error) {
	o, err := d.Dashboard.Overview(ctx, p)
	o.Machines.WaitForRestart = 2
	return o, err
}

// A package that has the fix is not all: what runs since before the update has
// the old code. The pages say so where they know it, and never that nothing
// keeps the flaw alive.
func TestAnUpdateThatWaitsForARestart(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	closed := v.get("/findings/closed").Body
	m := regexp.MustCompile(`href="(/findings/[a-z2-7]{26})[?"]`).FindStringSubmatch(closed)
	if m == nil {
		t.Fatal("the sample has no closed finding")
	}
	v.get(m[1]).has(t, 200, "A program that runs since before the update has the old code until it is restarted.")
	host := regexp.MustCompile(`href="(/machines/[a-z2-7]{26})"`).FindStringSubmatch(v.get("/machines").Body)
	v.s.opts.Services.Machines = oldMachines{services.Machines}
	v.get(m[1]).has(t, 200, "An update waits for a restart: sshd (ssh.service", "What runs has the old code until then.")
	v.checkPage(v.get(host[1]).has(t, 200, "An update waits for a restart: sshd (ssh.service"))
	v.get("/").hasNot(t, "since before its update")
	v.s.opts.Services.Dashboard = oldOverview{services.Dashboard}
	v.checkPage(v.get("/").has(t, 200, "On 2 machines a program runs since before its update or removal. See what waits for a restart"))
	v.get("/machines?restart=true").has(t, 200, "Update: Waits for a restart")
}
