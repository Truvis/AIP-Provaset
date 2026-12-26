package web

import (
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// detectionPages are those of the detections.
func detectionPages() []string {
	return []string{
		"/detections", "/detections?q=expat", "/detections?q=openssh", "/detections?origin=feed", "/detections?conditions=true&severity=high", "/detections?platform=debian+12&kev=true&found=true", "/detections?q=CVE-2026-990012", "/detections?q=nothing-has-this-name&probe=true",
		"/detections/CVE-2024-6387", "/detections/CVE-2021-23017", "/detections/CVE-2021-3156", "/detections/CVE-2024-47176", "/detections/CVE-2025-26465", "/detections/CVE-2026-115506",
		"/detections/quality", "/detections/CVE-2024-6387/runs", "/detections/CVE-2025-26465/runs", "/detections/CVE-2021-3156/runs", "/detections/CVE-2026-115506/runs",
	}
}

// reviewPages are those of the review workspace.
func reviewPages() []string {
	return []string{"/review", "/review/CVE-2024-6387", "/review/CVE-2022-41741", "/review/CVE-2025-4598", "/review/CVE-2024-48990"}
}

func TestDetectionPages(t *testing.T) { openForAll(t, detectionPages(), reviewPages()) }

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

func TestDetections(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "l.costa")
	v.get("/detections").has(t, 200, "Content 42 knows 62,491 flaws. 7 of them were studied one by one, 5 of these with the settings that decide.", "483 of the 494 machines whose system is known run a platform with version data", "Also covered, without a machine here", "11 machines run a system without version data.", "All 62,484", "165 are found on your machines", "Lab test").hasNot(t, "0xc")
	v.get("/detections?q=expat").has(t, 200, "flaws in ", "of them are open on", "The update of expat on Debian 12")
	v.get("/detections?platform=debian+12&found=true").has(t, 200, "Platform: Debian 12", "Found here: Yes")
	v.get("/detections?platform=nonsense").has(t, 200, "No detection matches")
	v.get("/detections?severity=nonsense").has(t, 400)
	v.get("/detections?origin=feed&cursor=nonsense").has(t, 400)
	if a := v.get("/detections?filter=form&q=&is.checks=version&severity=&kev="); a.Status != 303 || a.Header.Get("Location") != "/detections?conditions=false" {
		t.Errorf("the filter leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	v.get("/detections?q=CVE-2026-990012").has(t, 200, "Provaset has no detection for CVE-2026-990012", "Watch")

	// Pages of a long list: each row once.
	seen, path := map[string]bool{}, "/detections?q=expat&limit=10"
	row, next := regexp.MustCompile(`<th scope="row" class="n"><a class="cve" href="/detections/([^"]+)"`), regexp.MustCompile(`rel="next"[^>]*href="([^"]*)"|href="([^"]*)"[^>]*rel="next"`)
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
	// The machines stand on a page of their own: those where nobody knows first,
	// and the ones that were not checked never as an answer.
	runs := v.get("/detections/CVE-2024-6387/runs").has(t, 200, "The answer for each machine", "It ran on 462 machines in the last scan", "2 not known", "Did not run 38", "Not known first", "backup-01", "With an answer", "38 machines were not checked in the last scan.")
	inOrder(t, runs.text(), "Not known first", "Version unknown", "With an answer", "Exposed")
	if n := strings.Count(runs.Body, `<th scope="row" class="n">`); n != 2+runRows {
		t.Errorf("%d machines on a page of the runs", n)
	}
	v.get(runs.href(t, "/detections/CVE-2024-6387/runs?cursor=")).has(t, 200, "With an answer")
	v.get("/detections/CVE-2025-26465/runs").has(t, 200, "92 not known", "Not known 84", "/etc/ssh/ssh_config", "All of them")
	if a := v.get("/detections/CVE-2026-990012/runs"); a.Status != 303 {
		t.Errorf("the runs of a flaw without a detection: %d", a.Status)
	}
	v.get("/detections/quality").has(t, 200, "Of 7 detections that were studied one by one, 6 had no clear answer everywhere and 2 were read by no person yet.", "Failed on", "Not known on", "No person yet", "Content 42",
		"Packages with nothing to compare with", "more machines no package was compared at all, and they are not in this list.")
	for _, format := range []string{"csv", "xlsx", "json"} {
		v.get("/detections/quality/export?list=detections&format="+format).has(t, 200)
		v.get("/detections/quality/export?list=packages&format="+format).has(t, 200)
	}
	if a := v.get("/detections/quality/export?list=detections&format=csv"); strings.Count(a.Body, "\n") != 8 || !strings.Contains(a.Body, "failed_on,not_known_on") {
		t.Errorf("the file: %s", a.Body)
	}
	v.get("/detections/quality/export?list=machines&format=csv").has(t, 400, "The lists are detections and packages.")
	v.get("/detections/quality/export?list=packages&format=csv&q=1").has(t, 400)
	gaps := visit(t, demo.Options{Gaps: true}, "j.hale")
	gaps.checkPage(gaps.get("/detections/quality").has(t, 200, "Installed here, and nothing to compare with", "php7.4", "A flaw in one of them is not found. 1 machine has at least one."))
	gaps.get("/detections/quality/export?list=packages&format=csv").has(t, 200, "php7.4")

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
	v.get("/review").has(t, 200, "Five files wait for a person, three of them are ready to read.", "Changed since its review of 12 December", "Lint and a test must be repaired first", "By A. Moreau on 23 December, not changed since", "/srv/provaset/detections", "Decided")
	page := v.get(path).has(t, 200, "Changed since its last review. A. Moreau approved another version of this file on 12 December.", "Worded by a model, no vendor names this setting", "The vendor names this setting", "14 of 14 tests give the expected verdict", "Version rows0 of 2", "0 of 14 questions answered")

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
	v.post(path, form).has(t, 200, "CVE-2024-6387 is approved. Your name now stands in provenance.reviewed_by of the file.", "Four files wait for a person")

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
	visit(t, demo.Options{Size: demo.Small}, "r.lindqvist").get("/review").has(t, 200, "No file waits for a review")
}

func TestReviewEvaluate(t *testing.T) {
	const path = "/review/CVE-2024-6387"
	v := visit(t, demo.Options{}, "r.lindqvist")
	page := v.get(path)
	if m := regexp.MustCompile(`<option value="([a-z2-7]{26})"[^>]*>bastion-02`).FindStringSubmatch(page.Body); m == nil {
		t.Fatal("bastion-02 cannot be chosen")
	} else {
		a := v.post(path+"/evaluate", url.Values{"sha256": {"x"}, "machine": {m[1]}, "q-rows": {"yes"}, "q-rows-note": {"Seen."}})
		a.has(t, 200, "Affected, not exposedRead today at", "nothing was stored.", "sshd.logingracetime", "1 of 14 questions answered")
		if !strings.Contains(a.Body, `value="Seen."`) && !strings.Contains(a.Body, ">Seen.<") {
			t.Error("the note of a question is gone")
		}
		v.checkPage(a)
	}
	v.post(path+"/evaluate", url.Values{"machine": {"nobody-knows-it"}}).has(t, 200, "It could not be triedThere is no machine with this name.")
	v.post(path+"/evaluate", url.Values{}).has(t, 200, "It could not be triedChoose a machine.")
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

// A CVE that a detection answers for under an alias has one answer: that of
// the detection, and never "found nowhere".
func TestAnotherDetectionAnswers(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	a := v.get("/detections/CVE-2022-41742").has(t, 200, "The detection CVE-2022-41741 answers for this CVE.", "Open CVE-2022-41741")
	if strings.Contains(a.text(), "Found on none") {
		t.Error("the page says that no machine has it")
	}
	v.get("/detections?q=CVE-2022-41742").has(t, 200, "See CVE-2022-41741")
	v.get("/search?q=CVE-2022-41742").has(t, 200, "Yes, CVE-2022-41742 is on your machines.", "The detection CVE-2022-41741 answers for this CVE too.")
	v.get("/search?q=mp4").has(t, 200, "See CVE-2022-41741")
	v.get("/detections/CVE-2022-41741").has(t, 200, "Also called CVE-2022-41742", "Your machines")
}

func TestContentPage(t *testing.T) {
	v := visit(t, demo.Options{Stale: true}, "j.hale")
	v.get("/settings/content").has(t, 200, "The content is 9 days old. New flaws are not found until this works again.", "What went wrong", "no such host", "curl -I https://content.", "Versions 39 to 42", "4 findings were retired, not closed", "When it is older than 30 days, then no scan starts")
	v.post("/settings/content/pull", nil).has(t, 200, "Version 42 is still the newest.").hasNot(t, "What went wrong")
	v.as("l.costa")
	v.get("/settings/content").has(t, 200, "Detection content").hasNot(t, "Get new content now")
	v.post("/settings/content/pull", nil).has(t, 403)

	// A line for each kind of version data, and the one that the content does not have is the clearest of them.
	v = visit(t, demo.Options{Size: demo.Large}, "j.hale")
	v.get("/settings/content").has(t, 200, "What is missing here is compared on no machine", "Windows and the products of Microsoft", "46 files, 331,770 statements", "402 of 1,867", "Network devices and virtualisation", "Nothing")
}
