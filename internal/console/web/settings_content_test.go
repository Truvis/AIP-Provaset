package web

import (
	"context"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// Detection content: what is loaded, the checks with a page for each, their review, and the links
// to own reports.

func TestContentPage(t *testing.T) {
	const page = "/settings/content"
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get(page).has(t, 200, "Version 42", "Up to date", "Checks", "Approved byVersion dataNobody yet", "From", "Sources 7", "CISA, known exploited", "Used in attacks", "24 Dec", "Links to own reports 4", "Versions of before, and the key", "Only content that one of these keys has signed is used.")
	a.hasNot(t, "Update now", "Add a link", "Does it apply here", "Daily checks")
	v.checkPage(a)
	v.post(page+"/pull", nil).has(t, 403)
	v.post(page+"/threat-reports", url.Values{"threat_reports": {"on"}}).has(t, 403)
	if strings.Contains(a.Body, `action="/settings/content/threat-reports"`) {
		t.Error("a viewer has the switch")
	}

	// The update does not work: the page says since when the content is old, what was said, and how
	// somebody finds out whether the server reaches the source.
	v = visit(t, demo.Options{Stale: true}, "j.hale")
	a = v.get(page).has(t, 200, "9 days old", "The last update did not work", "no such host", "curl -I https://content.")
	a.hasNot(t, "Up to date")
	v.checkPage(a)
	v.post(page+"/pull", nil).has(t, 200, "Version 42 is the newest").hasNot(t, "The last update did not work")
	v.as("l.costa")
	v.get(page).has(t, 200).hasNot(t, "Update now")

	// A line for each kind of version data, and the one that the content does not have is clear.
	visit(t, demo.Options{Size: demo.Large}, "j.hale").get(page).has(t, 200, "What is in it", "Windows and the products of Microsoft", "Network devices and virtualisation", "Nothing, so no flaw of these is found")

	// Machines of a system without version data are counted as in the list of the systems.
	v = visit(t, demo.Options{Size: demo.Large}, "j.hale")
	c, err := v.s.opts.Services.Content.Coverage(demo.With(t.Context(), v.w), v.who)
	if err != nil || len(c.Without) == 0 {
		t.Fatal(err, len(c.Without))
	}
	n := 0
	for _, x := range c.Without {
		n += x.Machines
	}
	v.get(page).has(t, 200, "Machines without dataOnly checks of their own look at these systemsMachines without data: "+num(n))

	// The switch for threat reports is for an admin.
	v = visit(t, demo.Options{}, "m.okafor")
	form := formOn(v.get(page), page+"/threat-reports")
	form.Del("threat_reports")
	v.post(page+"/threat-reports", form).has(t, 200, "Threat reports are off")
	form = formOn(v.get(page), page+"/threat-reports")
	if form.Get("threat_reports") != "" {
		t.Error("the switch is still on")
	}
	form.Set("threat_reports", "on")
	v.post(page+"/threat-reports", form).has(t, 200, "Threat reports are on")
	v.get("/settings/audit").has(t, 200, "M. Okafor")
}

// TestSourcesOfContent: with the files of a real release each publisher stands there once, by its
// name and with what it gives. The lists about attacks are feeds of the same content, and were a
// second row of "Fixed versions" each.
func TestSourcesOfContent(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "m.okafor")
	status, err := v.s.opts.Services.Content.Status(demo.With(t.Context(), v.w), v.who)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(status.Feeds); n < 12 {
		t.Fatalf("the sample has %d feeds, so this test proves nothing", n)
	}
	a := v.get("/settings/content").has(t, 200, "Sources 12", "Ubuntu security notices", "Microsoft security updates", "SOFA, updates of macOS", "SUSE updates of openSUSE", "MITRE ATT&CK")
	_, list, _ := strings.Cut(a.Body, `id="sources"`)
	list, _, _ = strings.Cut(list, "</section>")
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?s)<td class="wide"><b>(.*?)</b>.*?</td><td>(.*?)</td>`).FindAllStringSubmatch(list, -1) {
		name := strings.TrimSpace(tagsOf.ReplaceAllString(m[1], ""))
		if seen[name] {
			t.Errorf("%s stands there twice", name)
		}
		seen[name] = true
		if m[2] == "" {
			t.Errorf("%s gives nothing", name)
		}
	}
	for _, f := range status.Feeds {
		if seen[f.Feed] || strings.Contains(list, ">"+f.Feed) {
			t.Errorf("the page shows the code %q of a feed", f.Feed)
		}
	}
	if strings.Contains(a.Body, "{id}") || strings.Contains(a.Body, "%7bid%7d") || strings.Contains(a.Body, "%7Bid%7D") {
		t.Error("a link has the place of a CVE in it")
	}
	a.hasNot(t, "Files with a problem", "An update repairs") // a text about a whole feed is no file
	about := v.get("/settings/about").has(t, 200, "Whose work is in it 12", "Microsoft security updates")
	about.hasNot(t, "msrc-cvrf", "cisa-ssvc", "CISA list of exploited flaws")
	v.checkPage(a)
	v.checkPage(about)
}

// What is new in the content since design A was drawn: the file about what flaws need is a source, a
// detection that nobody has read says so, and the part that may only add has its line.
func TestNewKindsOfContent(t *testing.T) {
	if got := feedGives(core.FeedStatus{Kinds: []model.BundleKind{model.BundleApplies}}); got == "" {
		t.Error("the conditions of flaws have no row among the sources")
	}
	for _, c := range []struct {
		in    *model.AddedInfo
		shown bool
		value string
		bad   bool
	}{
		{nil, false, "", false},
		{&model.AddedInfo{Status: model.BundleCurrent, DetectionsLoaded: 12, GeneratedAt: demo.Now}, true, "12", false},
		{&model.AddedInfo{Status: model.BundleLastGood, DetectionsLoaded: 12, GeneratedAt: demo.Now, Reason: "the signature does not fit"}, true, "12", true},
		{&model.AddedInfo{Status: model.BundleMissing, Reason: "there is none at the source"}, true, "None", true},
	} {
		if row, shown := automaticRow(demo.Now, c.in); shown != c.shown || row.Value != c.value || row.Bad != c.bad {
			t.Errorf("%+v: %+v, %v", c.in, row, shown)
		}
	}
	p := &checkPage{}
	p.facts(core.DetectionDetail{Row: core.DetectionRow{Origin: core.OriginDetection, Automatic: true}})
	if len(p.Facts) == 0 || p.Facts[0].Text != core.AutomaticDetection {
		t.Errorf("the page of an automatic check says %+v", p.Facts)
	}
}

// changedContent answers with a state of the content that the sample does not have. setContent puts it
// behind every page.
type changedContent struct {
	core.Content
	change func(*core.ContentStatus)
}

func (v *visitor) setContent(change func(*core.ContentStatus)) {
	services := &v.s.opts.Services
	if old, ok := services.Content.(changedContent); ok {
		services.Content = old.Content
	}
	services.Content = changedContent{services.Content, change}
	if old, ok := services.Dashboard.(stateOf); ok {
		services.Dashboard = old.Dashboard
	}
	services.Dashboard = stateOf{services.Dashboard, services.Content}
}

type stateOf struct {
	core.Dashboard
	content core.Content
}

func (s stateOf) State(ctx context.Context, p core.Principal) (core.DataState, error) {
	x, err := s.Dashboard.State(ctx, p)
	status, _ := s.content.Status(ctx, p)
	x.SetContent(status)
	return x, err
}

func (c changedContent) Status(ctx context.Context, p core.Principal) (core.ContentStatus, error) {
	s, err := c.Content.Status(ctx, p)
	c.change(&s)
	return s, err
}

// TestBadFilesOfContent: "Up to date" is not said while files cannot be used, and every page says
// the same number. A list that is cut names its total.
func TestBadFilesOfContent(t *testing.T) {
	v := visit(t, demo.Options{Gaps: true}, "m.okafor")
	a := v.get("/settings/content").has(t, 200, "2 files have a problem", "Files with a problem 2", "rows/debian-11.jsonl.gz")
	a.hasNot(t, "Up to date")
	if !strings.Contains(a.Body, `<a href="#files">2 files have a problem</a>`) {
		t.Error("the state does not lead to the files")
	}
	v.get("/settings/users").has(t, 200, "Detection content2 files have a problem")
	v.get("/settings/about").has(t, 200, "2 files have a problem")

	feeds := []core.FeedStatus{}
	for _, name := range []string{"cve-list", "msrc-cvrf", "ubuntu-osv", "maker-curl", "suse-oval"} {
		f := core.FeedStatus{Feed: name, Kinds: []model.BundleKind{model.BundleRows}, Files: 21, Missing: 21}
		for i := range core.MaxFeedProblems {
			f.Problems = append(f.Problems, "rows/"+name+"-"+num(i)+".jsonl.gz cannot be used, and there is no older copy: a newer form")
		}
		feeds = append(feeds, f)
	}
	feeds[4].Missing, feeds[4].Problems = 0, []string{"it names only flaws that an update repairs. A machine can have flaws without an update, and no list here has them"}
	v.setContent(func(s *core.ContentStatus) { s.Feeds = feeds })
	a = v.get("/settings/content").has(t, 200, "84 files have a problem", "Files with a problem 84", "And 44 more")
	a.hasNot(t, "Names only flaws")
	if strings.Contains(a.Body, `<td class="wide mono">it</td>`) {
		t.Error("a sentence about a feed stands there as the file \"it\"")
	}
	v.get("/settings/about").has(t, 200, "84 files have a problem")
}

// TestNameOfASource: a source has a name for people, and not the one of its file.
func TestNameOfASource(t *testing.T) {
	for _, feed := range []string{"provaset-readers", "kernel-cna", "amazon-alas"} {
		if name := feedTitle(feed); strings.Contains(name, feed) || name == "" {
			t.Errorf("%s is called %q", feed, name)
		}
	}
}

// TestContentThatIsRefused: content that came and was refused is not a line that is broken.
func TestContentThatIsRefused(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.setContent(func(s *core.ContentStatus) {
		s.LastError = core.ContentUnsigned + " What the check said: index signature does not verify: key id provaset-2026"
	})
	a := v.get("/settings/content").has(t, 200, "The new content was refused: its signature does not fit", "Somebody may have changed it.", "Version 42 stays in use", "Not updated")
	a.hasNot(t, "The last update did not work", "Up to date")
	v.checkPage(a)
	v.get("/settings/users").has(t, 200, "Detection contentNew content was refused")
	v.get("/settings/about").has(t, 200, "The new one was refused")
	v.setContent(func(s *core.ContentStatus) { s.LastError = "The content source did not deliver: no such host" })
	v.get("/settings/content").has(t, 200, "The last update did not work").hasNot(t, "was refused")
	v.get("/settings/users").has(t, 200, "Detection contentNot updated")
	if got := runResult(core.RunLog{Kind: core.LogContent, Result: core.LogFailed, What: core.ContentRefused + " The one in use stays"}).Text; got != "Refused" {
		t.Errorf("the log says %q", got)
	}
}

// TestContentThatLoads: after a start the stored content is read for a while. No page says then
// that there is none.
func TestContentThatLoads(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.setContent(func(s *core.ContentStatus) {
		*s = core.ContentStatus{Loading: true, Source: s.Source, Info: model.ContentInfo{ContentVersion: 6}}
	})
	a := v.get("/settings/content").has(t, 200, "Loading version 6")
	a.hasNot(t, "No content yet", "Missing", "There is no detection content yet", "Nothing loaded yet")
	v.checkPage(a)
	v.get("/settings/about").has(t, 200, "Detection contentLoading").hasNot(t, "None yet")
	v.get("/").has(t, 200).hasNot(t, "There is no detection content yet")
	if got := newWallPage(core.WallScreen{State: core.DataState{ContentLoading: true}}, demo.Now).Doubts; len(got) != 0 {
		t.Errorf("the screen on the wall says %q", got)
	}
}

type newerContent struct{ core.Content }

func (c newerContent) Status(ctx context.Context, p core.Principal) (core.ContentStatus, error) {
	s, err := c.Content.Status(ctx, p)
	s.LastError = core.ContentTooNew + " Update the console, and it takes the content by itself. What the source said: the index needs engine 0.6.0, this is 0.5.0"
	return s, err
}

// A source with content for a newer version is no fault of the network, and nobody has to look for
// one.
func TestContentForANewerVersion(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.s.opts.Services.Content = newerContent{v.s.opts.Services.Content}
	page := v.get("/settings/content").has(t, 200, "The newest content needs a newer version of Provaset", "Update the console, and it takes the content by itself.")
	page.hasNot(t, "firewall", "curl -I", "The last update did not work")
	v.checkPage(page)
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

// TestChecks: the list, its filters, and the files of it.
func TestChecks(t *testing.T) {
	const page = "/settings/content/checks"
	v := visit(t, demo.Options{Size: demo.Large}, "l.costa")
	a := v.get(page).has(t, 200, "Checks", "OpenSSH", "Version and setting", "Open here", "False alarms", "Not read", "Systems", "Debian 12", "No data. Only ")
	a.hasNot(t, "0xc", "wait for a review")
	v.checkPage(a)
	v.get(page+"?q=expat").has(t, 200, "expat")
	v.get(page+"?platform=debian+12&found=true").has(t, 200, "Debian 12")
	v.get(page+"?q=nothing-has-this-name").has(t, 200, "Nothing matches")
	for _, bad := range []string{"severity=nonsense", "origin=feed&cursor=nonsense", "st=x", "quality=x", "nonsense=1"} {
		v.get(page+"?"+bad).has(t, 400)
	}
	v.get(page+"?q=CVE-2026-990012").has(t, 200, "No check knows CVE-2026-990012", "Open it")

	// Pages of a long list: each row once.
	seen, path := map[string]bool{}, page+"?q=expat&limit=10"
	row, next := regexp.MustCompile(`<a class="row" href="/settings/content/checks/([^"]+)"`), regexp.MustCompile(`rel="next"[^>]*href="([^"]*)"|href="([^"]*)"[^>]*rel="next"`)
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
		t.Errorf("%d checks of expat on the pages, want 18", len(seen))
	}

	usual := visit(t, demo.Options{}, "l.costa")
	usual.get(page).has(t, 200, "7 checks", "cups-browsed")
	usual.get(page+"?quality=alarms").has(t, 200, "VerifyHostKeyDNS").hasNot(t, "cups-browsed")
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get(page).has(t, 200, "Checks")
}

// TestPageOfACheck: what it looks at, where it applies, and who stands behind it. A machine where
// nobody knows is never an answer.
func TestPageOfACheck(t *testing.T) {
	const page = "/settings/content/checks/"
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get(page+"CVE-2024-6387").has(t, 200, "OpenSSH", "What it looks at", "The fix is missing", "sshd.logingracetime", "Nothing prevents it", "Machines 10", "Not checked", "Protected", "LoginGraceTime 0", "6 machines were not scanned", "Fixed versions 15", "Debian 12", "Not affected, says the maker", "Who stands behind it", "Approved byA. Moreau", "Tried in the lab")
	v.checkPage(a)
	if strings.Contains(a.Body, "Review it") {
		t.Error("a viewer is offered the review")
	}
	if !strings.Contains(v.get(page+"CVE-2024-6387?all=1").has(t, 200).text(), "Alpine") {
		t.Error("the whole list of versions is shorter than the cut one")
	}
	v.get(page+"CVE-2021-23017").has(t, 200, "A web address shows an old version")
	v.get(page+"nonsense").has(t, 404)
	// A number that has no check leads to its own page, which says what is known.
	if a := v.get(page + "CVE-2026-115506"); a.Status != 303 || a.Header.Get("Location") != "/cve/CVE-2026-115506" {
		t.Errorf("a CVE without a check leads to %d %s", a.Status, a.Header.Get("Location"))
	}

	// Where a CVE stands in the version data alone, the name is that of who approved the data as a whole.
	v = visit(t, demo.Options{Size: demo.Large}, "l.costa")
	v.get(page+"CVE-2026-115506").has(t, 200, "Approved byR. Lindqvist the version data as a whole")
	// A CVE that a check answers for under another number has one answer: that of the check.
	a = v.get(page+"CVE-2022-41742").has(t, 200, "answers for this CVE")
	a.hasNot(t, "No machine is known to have it")
	v.get("/settings/content/checks?q=CVE-2022-41742").has(t, 200, "Answered by CVE-2022-41741")
	v.get("/cve/CVE-2022-41742").has(t, 200)
}

// TestPackagesWithoutData: a flaw in them is not found, and the page says so.
func TestPackagesWithoutData(t *testing.T) {
	v := visit(t, demo.Options{Gaps: true}, "j.hale")
	a := v.get("/settings/content/gaps").has(t, 200, "Packages without data", "No flaw in them is found.", "php7.4")
	v.checkPage(a)
	if file := v.get(a.href(t, "/reports/data/")); file.Status != 200 {
		t.Errorf("the file: %d", file.Status)
	}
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

// TestReview: a file is approved by a person who has answered every question with yes, and only the
// file that this person has read.
func TestReview(t *testing.T) {
	// The number is that of the files that somebody can decide about now. The others are named.
	for want, x := range map[string][]core.ReviewItem{
		"3 files wait for a review, 1 is not ready and 1 was rejected": {{Ready: true}, {Ready: true}, {Ready: true}, {}, {Ready: true, SHA256: "a", Last: &core.Review{Decision: core.ReviewRejected, SHA256: "a"}}},
		"1 file waits for a review":                                    {{Ready: true}},
		"2 are not ready":                                              {{}, {}},
		"":                                                             {},
	} {
		if got := reviewsWait(x); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	visit(t, demo.Options{}, "r.lindqvist").get("/settings/content/checks?st=wait").has(t, 200, "3 files wait for a review, 1 is not ready and 1 was rejected")
	const path, list = "/settings/content/review/CVE-2024-6387", "/settings/content/checks?st=wait"
	v := visit(t, demo.Options{}, "r.lindqvist")
	a := v.get(list).has(t, 200, "CVE-2024-6387", "CVE-2025-4598")
	v.checkPage(a)
	page := v.get(path).has(t, 200, "Changed since its last review", "Worded by a model, no maker names this setting", "The maker names this setting", "14 of 14", "0 of 14 answered", "Approving writes the name R. Lindqvist into the file.")
	v.checkPage(page)

	// Nothing answered: every open question is named at once.
	form := url.Values{"sha256": reviewAnswers(t, page, "yes")["sha256"], "do": {"approve"}, "comment": {"Read <i>twice</i>."}}
	a = v.post(path, form).has(t, 400, "Nothing was recorded.14 questions have no answer yet: version rows, no version from memory", "Answer this before you approve.", "Read <i>twice</i>.")
	v.checkPage(a)
	form = reviewAnswers(t, page, "yes")
	form.Set("do", "approve")
	form.Set("q-tier", "no")
	form.Set("q-tier-note", "The fixtures are not listed.")
	form.Del("q-lint")
	a = v.post(path, form).has(t, 400, "1 question has no answer yet: lint. 1 more is answered with no.", "13 of 14 answered")
	if !strings.Contains(a.Body, "The fixtures are not listed.") {
		t.Error("the note of a question is gone")
	}
	form.Set("q-lint", "yes")
	v.post(path, form).has(t, 400, "1 question is answered with no: tier.")
	form.Set("do", "nonsense")
	v.post(path, form).has(t, 400)
	form.Set("do", "reject")
	form.Set("comment", " ")
	v.post(path, form).has(t, 400, "Nothing was recorded.", "the comment")

	// The file is another one now.
	form = reviewAnswers(t, page, "yes")
	form.Set("do", "approve")
	v.w.EditReviewFile("CVE-2024-6387")
	v.post(path, form).has(t, 409, "The file changed while you were reading, so nothing was recorded.", "14 of 14 answered", "Load the new file").hasNot(t, "Approve ")
	form.Set("sha256", "<script>")
	v.post(path, form).has(t, 409, "You saw")
	form = reviewAnswers(t, v.get(path), "yes")
	form.Set("do", "approve")
	v.post(path, form).has(t, 200, "CVE-2024-6387 is approved", "Your name stands in the file now.")

	// A file with errors offers no approval, and refuses one.
	const broken = "/settings/content/review/CVE-2025-4598"
	page = v.get(broken).has(t, 200, "Reject")
	if strings.Contains(page.Body, `value="approve"`) {
		t.Error("a file with an error of lint can be approved")
	}
	form = reviewAnswers(t, page, "yes")
	form.Set("do", "approve")
	if a := v.post(broken, form); a.Status != 409 && a.Status != 400 {
		t.Errorf("a file with an error of lint was approved: %d", a.Status)
	}
	form = url.Values{"sha256": form["sha256"], "do": {"reject"}, "comment": {"Repair lint first."}}
	v.post(broken, form).has(t, 200, "CVE-2025-4598 is rejected")

	v.get("/settings/content/review/CVE-1999-0001").has(t, 404)
	// Not even an admin reviews without the role.
	for _, name := range []string{"l.costa", "j.hale", "m.okafor", "audit-2026"} {
		v.as(name)
		v.get(path).has(t, 403)
		v.post(path, form).has(t, 403)
		v.post(path+"/evaluate", url.Values{"machine": {"bastion-01"}}).has(t, 403)
	}
	visit(t, demo.Options{Size: demo.Small}, "r.lindqvist").get(list).has(t, 200, "No file waits for a review")
}

func TestReviewEvaluate(t *testing.T) {
	const path = "/settings/content/review/CVE-2024-6387"
	v := visit(t, demo.Options{}, "r.lindqvist")
	m := regexp.MustCompile(`<option value="([a-z2-7]{26})"[^>]*>bastion-02`).FindStringSubmatch(v.get(path).Body)
	if m == nil {
		t.Fatal("bastion-02 cannot be chosen")
	}
	a := v.post(path+"/evaluate", url.Values{"sha256": {"x"}, "machine": {m[1]}, "q-rows": {"yes"}, "q-rows-note": {"Seen."}}).has(t, 200, "nothing was stored", "sshd.logingracetime", "1 of 14 answered")
	if !strings.Contains(a.Body, `value="Seen."`) {
		t.Error("the note of a question is gone")
	}
	v.checkPage(a)
	v.post(path+"/evaluate", url.Values{"machine": {"nobody-knows-it"}}).has(t, 200, "It could not be triedThere is no machine with this name.")
	v.post(path+"/evaluate", url.Values{}).has(t, 200, "It could not be triedChoose a machine.")
}

// TestChecklistOfTheGuide makes sure that the page has its own words and its place for each question
// that a reviewer has to answer.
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
	page, err := templateFiles.ReadFile("templates/areas/settings/settings-review.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range askedOf(lines) {
		if strings.HasPrefix(q.ID, "x") {
			t.Errorf("the page has no words for: %s", q.Line)
		} else if !strings.Contains(string(page), `(index .Asked "`+q.ID+`")`) {
			t.Errorf("the page does not ask %s", q.ID)
		}
	}
	// A question that is new is asked in its own words.
	if q := askedOf([]string{lines[0], "The `new` line."}); len(q) != 2 || q[1].Text != "The new line." || q[1].Line != "The `new` line." {
		t.Errorf("a new question is asked as %+v", q)
	}
}

// TestLinks: links to own reports. TLP:RED never gets into the console, and the other side does not
// learn where a link was opened.
func TestLinks(t *testing.T) {
	const page = "/settings/content/links"
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get(page).has(t, 200, "No link yet", "Add a link")
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get(page).has(t, 200, "Loader review, payments cluster", "CVE-2023-4911", "Tag payments", "TLP:AMBER", "Read it again")
	a.hasNot(t, "Add a link", "Change")
	if !strings.Contains(a.Body, `href="https://intel.example/reports/2026-118"`) || strings.Contains(a.Body, `rel="noopener"`) || !regexp.MustCompile(`href="https://intel\.example/reports/2026-118"[^>]*noreferrer`).MatchString(a.Body) {
		t.Error("the link says where it is opened from")
	}
	v.get(page+"?for=product").has(t, 200, "How we restart sshd").hasNot(t, "Loader review")
	v.get(page+"?for=nonsense").has(t, 400)
	v.post(page+"/new", url.Values{}).has(t, 403)

	v.as("j.hale")
	form := url.Values{"title": {"Loader flaws, incident of October"}, "url": {"http://wiki.example/ti/2026-020"}, "kind": {"report"}, "day": {"2026-12-25"}, "review": {"soon"}, "for": {"cve"}, "cves": {"CVE-2023-4911, nonsense"}, "handling": {"other"}, "word": {"tlp:red"}}
	v.checkPage(v.post(page+"/new", form).has(t, 400, "The link was not added."))
	form.Set("review", "2027-06-25")
	v.post(page+"/new", form).has(t, 400, "The link was not added.")
	form.Set("cves", "nonsense, CVE-2023-4911")
	form.Set("url", "https://wiki.example/ti/2026-020")
	form.Set("word", "Internal")
	v.post(page+"/new", form).has(t, 400, "nonsense: Name a flaw such as CVE-2023-46604.")
	form.Set("word", "TLP:RED")
	form.Set("cves", "CVE-2023-4911")
	v.post(page+"/new", form).has(t, 400, "TLP:RED is meant for named people only.")
	form.Set("handling", "TLP:GREEN")
	form.Set("cves", "CVE-2023-4911, CVE-2021-3156")
	v.post(page+"/new", form).has(t, 200, "Loader flaws, incident of October")
	ids := regexp.MustCompile(`href="(`+page+`/`+aID+`)"`).FindAllStringSubmatch(v.get(page+"?q=Loader+flaws").Body, -1)
	if len(ids) != 2 {
		t.Fatalf("%d links, want one for each CVE", len(ids))
	}
	path := ids[0][1]
	change := formOn(v.get(path).has(t, 200), path)
	if change.Get("handling") != "TLP:GREEN" || change.Get("review") != "2027-06-25" {
		t.Errorf("the form of a link has %v", change)
	}
	change.Set("title", "Loader flaws, incident of November")
	v.post(path, change).has(t, 200, "The link is saved", "incident of November")
	change.Set("seen", v.get(path).value(t, "seen"))
	change.Set("title", "")
	v.post(path, change).has(t, 400, "The link was not changed.")
	v.post(path+"/delete", nil).has(t, 200, "The link is deleted").hasNot(t, "incident of November")
	v.get(path).has(t, 404)

	csv := "title,url,target,handling,colour\nBrowser flaws,https://wiki.example/1,CVE-2026-119373,green,red\nBoard paper,https://wiki.example/2,CVE-2023-4911,TLP:RED,\nBuild rules,https://wiki.example/3,tag:build,,\n"
	v.post(page+"/import", url.Values{"lines": {" "}}).has(t, 400, "Choose a file, or paste its lines.")
	v.post(page+"/import", url.Values{"lines": {"a,b\n1,2"}}).has(t, 400, "a column target has to be there")
	a = v.post(page+"/import", url.Values{"lines": {csv}}).has(t, 200, "2 new", "TLP:RED is meant for named people only.", "Columns that nobody knows: colour")
	v.checkPage(a)
	kept := formOn(a, page+"/import")
	kept.Set("do", "store")
	v.post(page+"/import", kept).has(t, 200, "2 links are saved", "Browser flaws", "Tag build").hasNot(t, "Board paper")
}

type twiceFixed struct{ core.Content }

// Detection has one fixed version from the check and from the version data, and another one.
func (c twiceFixed) Detection(ctx context.Context, p core.Principal, id string) (core.DetectionDetail, error) {
	d, err := c.Content.Detection(ctx, p, id)
	row := func(fixed, url string, machines int) core.DetectionPlatform {
		return core.DetectionPlatform{Listed: true, Machines: machines, Row: model.Row{Distro: "debian", Release: "12", Package: "openssh", Fixed: fixed, Status: model.StatusFixed, Source: model.RowSource{URL: url}}}
	}
	d.Platforms = []core.DetectionPlatform{row("1:9.2p1-2", "", 3), row("1:9.2p1-2", "https://security-tracker.debian.org/tracker/CVE-2024-6387", 3), row("1:9.2p1-9", "", 0)}
	return d, err
}

// TestAFixedVersionStandsOnce: the check and the version data say the same, and that is one line,
// with the link of the one that has it.
func TestAFixedVersionStandsOnce(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.Services.Content = twiceFixed{v.s.opts.Services.Content}
	a := v.get(checkHref("CVE-2024-6387")).has(t, 200, "1:9.2p1-9")
	if n := strings.Count(a.Body, "1:9.2p1-2<"); n != 1 {
		t.Errorf("the fixed version stands %d times", n)
	}
	a.href(t, "https://security-tracker.debian.org/tracker/CVE-2024-6387")
}

type newDaily struct{ core.Content }

// Pull brings two new daily checks and no new version of the first part.
func (c newDaily) Pull(ctx context.Context, p core.Principal) (core.ContentStatus, error) {
	s, err := c.Content.Pull(ctx, p)
	s.Info.Added = &model.AddedInfo{Status: model.BundleCurrent, ContentVersion: 7, DetectionsLoaded: 2, GeneratedAt: demo.Now, ExpiresAt: demo.Now.AddDate(0, 0, 14)}
	return s, err
}

func TestUpdateNowNamesTheNewDailyChecks(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.s.opts.Services.Content = newDaily{v.s.opts.Services.Content}
	v.post("/settings/content/pull", nil).has(t, 200, "2 new daily checks").hasNot(t, "is the newest")
}

type countedCoverage struct {
	core.Content
	asked *int
}

func (c countedCoverage) Coverage(ctx context.Context, p core.Principal) (core.Coverage, error) {
	*c.asked++
	return c.Content.Coverage(ctx, p)
}

// With many findings that question takes seconds, and the page needs its answer twice.
func TestThePageOfTheChecksAsksOnce(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	asked := 0
	v.s.opts.Services.Content = countedCoverage{v.s.opts.Services.Content, &asked}
	if v.get("/settings/content/checks").has(t, 200); asked != 1 {
		t.Errorf("asked %d times", asked)
	}
}

// TestHelperRows: a console from compose.yaml says what becomes of the version data, and a viewer
// gets no reason that names a server.
func TestHelperRows(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	for _, x := range []struct {
		status           core.HelperStatus
		value, sub, less string
		bad              bool
	}{
		{core.HelperStatus{State: core.HelperOff}, "Off", "PROVASET_VERSION_DATA", "", false},
		{core.HelperStatus{State: core.HelperWaiting}, "Not fetched yet", "", "", false},
		{core.HelperStatus{State: core.HelperFetching, Part: "Packages of Linux distributions", Now: "SUSE", Since: now.Add(-time.Minute)}, "Being fetched", "Packages of Linux distributions. Since ", "SUSE", false},
		{core.HelperStatus{State: core.HelperCurrent, DoneAt: now.Add(-time.Hour), NextAt: now.Add(15 * time.Hour)}, "", "Next ", "", false},
		{core.HelperStatus{State: core.HelperHeld, Problem: "suse"}, "Waits for a yes", "much more than usual", "accept", true},
		{core.HelperStatus{State: core.HelperFailed, Problem: "proxy.example.com does not answer."}, "Not fetched", "", "proxy.example.com does not answer", true},
		{core.HelperStatus{State: core.HelperFailed, DoneAt: now.Add(-50 * time.Hour)}, "Last ", "", "", true},
		{core.HelperStatus{State: core.HelperSilent}, "Not known", "say nothing", "", true},
	} {
		rows := helperRows(now, &x.status, true)
		if len(rows) != 1 || rows[0].Name != "Version data" || rows[0].Value == "" || !strings.HasPrefix(rows[0].Value, x.value) || !strings.Contains(rows[0].Sub, x.sub) || !strings.Contains(rows[0].Sub, x.less) || rows[0].Bad != x.bad || strings.Contains(rows[0].Sub, "..") {
			t.Errorf("%s: %+v", x.status.State, rows)
		}
		if seen := helperRows(now, &x.status, false)[0]; x.less != "" && strings.Contains(seen.Sub, x.less) {
			t.Errorf("%s: a viewer sees %q", x.status.State, seen.Sub)
		}
	}
	rows := helperRows(now, &core.HelperStatus{State: core.HelperCurrent, DoneAt: now, Version: "99.0.0", OtherVersion: true}, true)
	if len(rows) != 2 || !rows[1].Bad || !strings.Contains(rows[1].Value, "99.0.0") {
		t.Errorf("%+v", rows)
	}
}
