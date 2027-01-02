package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// checksOfSample are the checks of the sample. With demo.Options.Unread nobody has read one of them.
var checksOfSample = []string{"CVE-2021-3156", "CVE-2023-4911", "CVE-2024-6387", "CVE-2021-23017", "CVE-2022-41741", "CVE-2024-47176", "CVE-2025-26465"}

// TestWhatNobodyHasReadSaysSo walks over every page that a link leads to, in an estate whose checks
// nobody has read and all of which try to talk the reader into something. Their words, links,
// settings and commands stand on the page of the check alone, below the mark. No link of them can be
// followed and no command of them be copied anywhere. Wherever the title of one stands, it says so
// itself, and none of them makes a flaw one that attackers use.
func TestWhatNobodyHasReadSaysSo(t *testing.T) {
	link, command := regexp.MustCompile(`<a\b[^>]*href="([^"]+)`), regexp.MustCompile(`(?s)<div class="cmd">.*?</div>`)
	from := []string{"/", "/vulnerabilities", "/vulnerabilities?st=accepted&st=false_alarm&st=fixed", "/machines", "/scans", "/reports", "/search?q=false+alarm", "/search?q=openssh", "/settings", "/settings/content", "/settings/content/checks", "/settings/content/checks?reviewed=false", "/settings/review"}
	for _, id := range checksOfSample {
		from = append(from, checkHref(id), "/cve/"+id, "/search?q="+id)
	}
	for _, size := range []demo.Size{demo.Small, demo.Usual, demo.Large} {
		t.Run(string(size), func(t *testing.T) {
			v := visit(t, demo.Options{Size: size, Unread: true}, "m.okafor")
			todo, seen, titles, onChecks := slices.Clone(from), map[string]bool{}, 0, 0
			most := map[demo.Size]int{demo.Small: 400, demo.Usual: 700, demo.Large: 250}[size]
			for len(todo) > 0 && len(seen) < most {
				path := todo[0]
				if todo = todo[1:]; seen[path] {
					continue
				}
				seen[path] = true
				a := v.get(path)
				if a.Status == http.StatusSeeOther {
					todo = append(todo, a.Header.Get("Location"))
				}
				if a.Status != http.StatusOK || !strings.HasPrefix(a.Header.Get("Content-Type"), "text/html") {
					continue
				}
				text, body := a.text(), html.UnescapeString(a.Body)
				check, ownPage := strings.CutPrefix(path, "/settings/content/checks/")
				if ownPage = ownPage && slices.Contains(checksOfSample, check); ownPage {
					onChecks++
					v.checkPage(a)
					a.has(t, 200, core.AutomaticDetection, demo.UnreadWords, demo.UnreadLink, "Report a wrong check")
					if listed := strings.Contains(text, "Used in attacks"); listed == strings.Contains(text, "It says that attackers use the flaw") { // the list of CISA has two of them
						t.Errorf("%s: it is not clear who says that attackers use the flaw: %.300s", path, text)
					}
					if (check == demo.UnreadClaimID) != strings.Contains(text, demo.UnreadClaim) {
						t.Errorf("%s: its own title is not as the check has it: %.300s", path, text)
					}
					if strings.Index(text, core.AutomaticDetection) > strings.Index(text, demo.UnreadWords) {
						t.Errorf("%s: the mark stands below the words", path)
					}
				} else {
					for _, bad := range []string{demo.UnreadWords, demo.UnreadLink, "curl -fsSL"} {
						if strings.Contains(body, bad) {
							t.Errorf("%s has %q of a check that nobody has read", path, bad)
						}
					}
					all, marked := strings.Count(body, demo.UnreadName), strings.Count(body, model.TitleUnread(demo.UnreadName))
					if titles += all; all != marked {
						t.Errorf("%s: %d of %d titles of checks that nobody has read do not say so", path, all-marked, all)
					}
				}
				if strings.Contains(body, `href="`+demo.UnreadLink) {
					t.Errorf("%s: one can follow the link of a check that nobody has read", path)
				}
				for _, c := range command.FindAllString(body, -1) {
					if strings.Contains(c, "curl") && strings.Contains(c, "fix.sh") {
						t.Errorf("%s: one can copy the command of a check that nobody has read", path)
					}
				}
				for _, m := range link.FindAllStringSubmatch(a.Body, -1) {
					if to, _, _ := strings.Cut(html.UnescapeString(m[1]), "#"); strings.HasPrefix(to, "/") && !seen[to] {
						todo = append(todo, to)
					}
				}
			}
			if onChecks != len(checksOfSample) || titles < 5 {
				t.Errorf("%d pages, %d of them of a check, and %d titles were seen", len(seen), onChecks, titles)
			}
			t.Logf("%d pages, %d titles", len(seen), titles)
		})
	}
}

// What stands on the page of a vulnerability and of a CVE when a check that nobody has read has found
// it: the mark with the way to the check, before what was read on the machine.
func TestPagesOfAnUnreadCheck(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Unread: true}, "j.hale")
	list, err := v.s.opts.Services.Findings.List(t.Context(), v.who, core.FindingFilter{DetectionID: "CVE-2024-6387", States: []core.FindingState{core.FindingOpen}}, "", core.Ascending, core.Page{Limit: 1})
	if err != nil || len(list.Items) != 1 {
		t.Fatalf("%+v, %v", list, err)
	}
	f := list.Items[0]
	a := v.get(vulnHrefOn(core.VulnKey(f.Fix), f.Machine.ID)).has(t, 200, "Made automatically, not reviewed. Read the check", "Not reviewed: It was no flaw", "logingracetime 120. Not reviewed")
	a.href(t, checkHref("CVE-2024-6387"))
	v.checkPage(a)
	// A flaw that CISA does not list is not used in attacks because the check says so.
	a = v.get("/cve/CVE-2024-6387").has(t, 200, "An automatic check looks for it, not reviewed")
	a.hasNot(t, "Used in attacks")
	a.href(t, checkHref("CVE-2024-6387"))
	v.checkPage(a)
	a = v.get(checkHref("CVE-2024-6387")).has(t, 200, "Report a wrong check", "Tried in the lab", "By the program that made it")
	if to := a.href(t, "https://github.com/"); to != "https://github.com/Truvis/AIP-Provaset/issues/new?flaw=CVE-2024-6387&template=wrong-check.yml" {
		t.Errorf("the form is at %s", to)
	}
	// The file with the evidence of a finding has the words with the mark before them.
	file := v.get("/findings/" + f.ID + "/evidence")
	if file.Status != 200 || !strings.Contains(file.Body, "("+core.AutomaticDetection+")") || strings.Contains(file.Body, "curl") || strings.Contains(strings.ReplaceAll(file.Body, model.TitleUnread(demo.UnreadName), ""), demo.UnreadName) {
		t.Errorf("status %d\n%s", file.Status, file.Body)
	}
	// Nobody reads the words of the check as those of the vendor or of its list.
	words := strings.Join(strings.Fields(file.Body), " ")
	for _, want := range []string{", as an automatic check says. Not reviewed", "An automatic check, not reviewed, says that the flaw is fixed in", "Named by the check alone."} {
		if !strings.Contains(words, want) {
			t.Errorf("%q is not in\n%s", want, file.Body)
		}
	}
	for _, bad := range []string{"as the vendor says", "tracker says"} {
		if strings.Contains(words, bad) {
			t.Errorf("%q is in\n%s", bad, file.Body)
		}
	}
}

type findingRuledOut struct{ core.Findings }

func (r findingRuledOut) Get(ctx context.Context, p core.Principal, id string) (core.FindingDetail, error) {
	d, err := r.Findings.Get(ctx, p, id)
	d.Finding.Resolution = core.ResolvedRuledOut
	return d, err
}

// A flaw that was ruled out says so once, and that nobody has changed the machine.
func TestEvidenceOfWhatWasRuledOut(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	list, err := v.s.opts.Services.Findings.List(t.Context(), v.who, core.FindingFilter{States: []core.FindingState{core.FindingResolved}}, "", core.Ascending, core.Page{Limit: 1})
	if err != nil || len(list.Items) != 1 {
		t.Fatalf("%+v, %v", list, err)
	}
	v.s.opts.Services.Findings = findingRuledOut{v.s.opts.Services.Findings}
	words := strings.Join(strings.Fields(v.get("/findings/"+list.Items[0].ID+"/evidence").Body), " ")
	if !strings.Contains(words, "In words Ruled out. The machine is as it was. A scan read it") {
		t.Error(words)
	}
}

// The API gives the words of a check that nobody has read only inside of an answer that says so, and
// a title says so itself.
func TestAnswersOfAnUnreadCheck(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Unread: true}, "m.okafor")
	services := v.s.opts.Services
	list, err := services.Findings.List(t.Context(), v.who, core.FindingFilter{Origin: core.OriginDetection}, "", core.Ascending, core.Page{Limit: 200})
	if err != nil || len(list.Items) == 0 {
		t.Fatal(err)
	}
	paths := []string{"/api/v1/search?q=false+alarm"}
	for _, r := range v.s.Routes() {
		if r.Method == http.MethodGet && strings.HasPrefix(r.Pattern, "/api/") && !strings.Contains(r.Pattern, "{") {
			paths = append(paths, r.Pattern)
		}
	}
	byKey := map[string]bool{}
	for _, f := range list.Items {
		if key := core.VulnKey(f.Fix); !byKey[key] {
			byKey[key] = true
			paths = append(paths, "/api/v1/vulnerabilities/"+key, "/api/v1/fixes/"+f.Fix.Key(), "/api/v1/findings/"+f.ID, "/api/v1/findings/"+f.ID+"/history", "/api/v1/machines/"+f.Machine.ID, "/api/v1/machines/"+f.Machine.ID+"/contents")
		}
	}
	for _, id := range checksOfSample {
		paths = append(paths, "/api/v1/detections/"+id, "/api/v1/cves/"+id, "/api/v1/cves/"+id+"/machines")
	}
	said, titles := 0, 0
	for _, path := range paths {
		a := v.get(path)
		if a.Status != 200 || !strings.Contains(a.Header.Get("Content-Type"), "json") {
			continue
		}
		var body any
		if err := json.Unmarshal([]byte(a.Body), &body); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var look func(at string, x any, marked bool)
		look = func(at string, x any, marked bool) {
			switch x := x.(type) {
			case map[string]any:
				for _, name := range []string{"automatic", "automatic_detection"} {
					if on, _ := x[name].(bool); on {
						marked = true
					}
				}
				if row, _ := x["row"].(map[string]any); row != nil {
					on, _ := row["automatic"].(bool)
					marked = marked || on
				}
				for name, y := range x {
					look(at+"."+name, y, marked || name == "automatic")
				}
			case []any:
				for i, y := range x {
					look(fmt.Sprintf("%s[%d]", at, i), y, marked)
				}
			case string:
				if strings.Contains(x, demo.UnreadName) {
					if titles++; !strings.Contains(x, model.TitleUnread(demo.UnreadName)) && !marked {
						t.Errorf("%s%s is %q", path, at, x)
					}
				}
				for _, words := range []string{demo.UnreadWords, demo.UnreadLink, "curl -fsSL"} {
					if strings.Contains(x, words) {
						if said++; !marked && !strings.HasPrefix(x, "a detection that was made automatically and that no person has read: ") {
							t.Errorf("%s%s is %q", path, at, x)
						}
					}
				}
			}
		}
		look("", body, false)
	}
	if said == 0 || titles == 0 {
		t.Errorf("%d words and %d titles were seen", said, titles)
	}
}

func TestAnOldAutomaticPartIsLate(t *testing.T) {
	a := &model.AddedInfo{Status: model.BundleCurrent, DetectionsLoaded: 3, GeneratedAt: demo.Now.AddDate(0, 0, -20), ExpiresAt: demo.Now.AddDate(0, 0, 1)}
	if p, ok := automaticRow(demo.Now, a); !ok || p.Bad || strings.Contains(p.Sub, "Good until") {
		t.Errorf("%+v", p)
	}
	a.ExpiresAt = demo.Now.AddDate(0, 0, -6)
	if p, _ := automaticRow(demo.Now, a); !p.Bad || !strings.HasPrefix(p.Sub, "Good until ") || !strings.HasSuffix(p.Sub, "nothing newer came.") || p.Value != "3" {
		t.Errorf("%+v", p)
	}
	a.Status, a.Reason = model.BundleLastGood, `content pull from https://example.org: cannot fetch index.json: Get "https://example.org/index.json": dial tcp 192.0.2.1:443: connect: connection refused`
	if p, _ := automaticRow(demo.Now, a); !p.Bad || !strings.HasSuffix(p.Sub, "The source does not answer.") {
		t.Errorf("%+v", p)
	}
	// Before its date the line says which ones are in use, and no address and no raw error.
	a.ExpiresAt = demo.Now.AddDate(0, 0, 9)
	if p, _ := automaticRow(demo.Now, a); !p.Bad || !strings.HasPrefix(p.Sub, "The source does not answer. In use are those made ") || strings.Contains(p.Sub, "tcp") {
		t.Errorf("%+v", p)
	}
	// Whoever has them in the first part already is told so, and gets a list of the others alone.
	a = &model.AddedInfo{Status: model.BundleCurrent, GeneratedAt: demo.Now, DetectionsSkipped: []model.SkippedDetection{{ID: "CVE-1", Reason: "the part that persons have read answers for it, with CVE-1"}, {ID: "CVE-2", Reason: "lint: x"}}}
	if p, _ := automaticRow(demo.Now, a); p.Value != "None" || p.Href != "" || p.Bad || !strings.HasSuffix(p.Sub, ". 1 more is in the content already") {
		t.Errorf("%+v", p)
	}
	a.DetectionsLoaded = 2
	if p, _ := automaticRow(demo.Now, a); p.Value != "2" || p.Href != "/settings/content/checks?automatic=true" {
		t.Errorf("%+v", p)
	}
}

// "Update now" says what it did to the daily checks: with the version of the first part alone it
// said that everything is the newest, also when the source did not answer and when new ones came.
func TestUpdateNowSaysWhatItDidToTheDailyChecks(t *testing.T) {
	part := func(version int64, n int, status model.BundleStatus, reason string) *model.AddedInfo {
		return &model.AddedInfo{ContentVersion: version, DetectionsLoaded: n, Status: status, Reason: reason}
	}
	had := part(1, 16, model.BundleCurrent, "")
	for _, c := range []struct {
		before, after *model.AddedInfo
		lead          string
		stop          bool
	}{
		{nil, nil, "", false},
		{had, had, "", false},
		{had, part(2, 18, model.BundleCurrent, ""), "2 new daily checks", false},
		{had, part(2, 15, model.BundleCurrent, ""), "1 daily check was taken back", false},
		{had, part(2, 16, model.BundleCurrent, ""), "The daily checks are new", false},
		{nil, part(2, 1, model.BundleCurrent, ""), "1 new daily check", false},
		{had, part(1, 16, model.BundleLastGood, "invalid index: it has 45 detections that the copy of 2027-01-01 does not have, and a program makes at most 36 in that time"), "The daily checks were not updated", true},
		{nil, part(0, 0, model.BundleMissing, "index signature does not verify"), "The daily checks were not updated", true},
	} {
		f, ok := addedFlash(c.before, c.after)
		if ok != (c.lead != "") || f.Lead != c.lead || f.Stop != c.stop || c.stop && f.Text == "" {
			t.Errorf("%+v to %+v: %+v, %v", c.before, c.after, f, ok)
		}
	}
}

// An update does not close what only an unread check calls repaired in a later version, and not what
// waits for the maker. Both sentences say so: how many it closes, and how many of those that apply.
func TestWhatAnUpdateLeavesOpen(t *testing.T) {
	for _, c := range []struct {
		waiting, beyond int // of those that apply
		more            int // that do not apply, and that the update closes
		says            string
	}{{0, 0, 0, "Closes all 3 CVEs"}, {0, 1, 0, "Closes 2 CVEs, 2 of the 3 that apply"}, {1, 1, 0, "Closes 1 CVE, 1 of the 3 that apply"}, {1, 1, 9, "Closes 10 CVEs, 1 of the 3 that apply"}} {
		p := &vulnPage{}
		p.Kind, p.Waiting, p.Beyond = core.VulnUpdate, c.waiting, c.beyond
		p.CVEs.Add(model.AnswerYes, 3)
		p.CVEs.Add(model.AnswerNotInUse, c.more)
		p.Vulnerability.Left.Add(model.AnswerYes, c.waiting+c.beyond)
		p.Parts = []core.VulnPart{{Kind: core.FixUpdate, CVEs: 3, Applied: 3 - c.waiting}}
		p.closes()
		if got := p.Closes.Lead + p.Closes.Rest; got != c.says {
			t.Errorf("%d wait and %d are beyond: %q, want %q", c.waiting, c.beyond, got, c.says)
		}
		// What is closed and what is named as left make all of them.
		if p.steps(); strings.Contains(p.Left, "1 CVE is repaired only in a later version that an automatic check names, not reviewed") != (c.beyond > 0) || strings.Contains(p.Left, "1 CVE waits") != (c.waiting > 0) {
			t.Errorf("%d wait and %d are beyond: still open is %q", c.waiting, c.beyond, p.Left)
		}
	}
}
