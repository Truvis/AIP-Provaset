package web

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

func findingID(flaw, machine string) string { return demo.ID("finding", flaw+"/"+machine) }

// samplePages are the pages that are built, with every state that an address
// can lead to. Whoever builds a page adds it here.
func samplePages() []string {
	long := demo.LongName
	return []string{
		"/findings", "/findings?group=machine", "/findings?group=machine&then=fix", "/findings?group=update", "/findings?group=none", "/findings?group=none&sort=due&order=asc", "/findings?group=unit", "/findings?group=product", "/findings?group=attacks&then=owner", "/findings?group=due", "/findings?group=scan",
		"/findings?group=tag&then=none", "/findings?group=system&then=machine", "/findings?group=detection&open=CVE-2024-6387", "/findings?group=owner&then=detection&open=-", "/findings?group=owner&open=", "/findings?group=owner&state=open&state=accepted&state=false_alarm",
		"/findings?verdict=exposed&due=late&due=week&unit=x&system=Debian+12&product=openssh&with_tag=&importance=high",
		"/findings?panel=1", "/findings?state=resolved&group=none", "/findings?tag=payments&owner=Web", "/findings?q=nothing-has-this-name", "/findings?kev=true&verdict=exposed&state=open",
		"/findings?columns=verdict&columns=ticket&columns=work&columns=first_seen&columns=checked&columns=severity",
		"/findings/selection", "/findings/save-filter?kev=true",
		"/exceptions/new", "/exceptions/new?finding=" + findingID("CVE-2024-6387", long),
		"/findings/" + findingID("CVE-2024-6387", long), "/findings/" + findingID("CVE-2024-6387", "bastion-02"), "/findings/" + findingID("CVE-2024-47176", "print-gw-01"),
		"/findings/" + findingID("CVE-2021-3156", "legacy-erp-01"), "/findings/" + findingID("CVE-2021-3156", "legacy-billing-02"), "/findings/" + findingID("CVE-2021-23017", "shop.example.com"),
		"/findings/" + findingID("CVE-2024-6387", "web-03"), "/stop",
	}
}

func TestPagesOfTheSample(t *testing.T) {
	for _, opts := range []demo.Options{{Size: demo.Empty}, {Size: demo.Small}, {Size: demo.Usual}, {Size: demo.Usual, Stale: true, AllRead: true}, {Size: demo.Large}, {Size: demo.Usual, Hostile: true}, {Size: demo.Large, Hostile: true}, {Size: demo.Usual, Stopped: true}} {
		t.Run(fmt.Sprintf("%s hostile=%v stale=%v stopped=%v", opts.Size, opts.Hostile, opts.Stale, opts.Stopped), func(t *testing.T) {
			v := visit(t, opts, "j.hale")
			names := []string{"j.hale"}
			if opts == (demo.Options{Size: demo.Usual, Stopped: opts.Stopped}) {
				names = append(names, "l.costa", "m.okafor")
			}
			for _, name := range names {
				v.as(name)
				for _, path := range samplePages() {
					a := v.get(path)
					operator := strings.HasPrefix(path, "/findings/selection") || strings.HasPrefix(path, "/exceptions/new") || path == "/stop"
					switch {
					case a.Status == 200, a.Status == 403 && operator && name == "l.costa":
					case a.Status == 404 && opts.Size != demo.Usual && opts.Size != demo.Large, a.Status == 404 && strings.Contains(path, findingID("CVE-2024-6387", "web-03")):
						// this machine is not in the small estate, and closed findings only in the usual one
					default:
						t.Errorf("%s as %s: status %d\n%.300s", path, name, a.Status, a.text())
					}
					v.checkPage(a)
					if bar := strings.Contains(a.text(), "Everything is stopped since 07:02 UTC by j.hale: storage alarm."); bar != opts.Stopped {
						t.Errorf("%s as %s: the bar of the stop is there: %v", path, name, bar)
					}
					if opts.Hostile && strings.Contains(a.Body, "alert(1)") && !strings.Contains(a.Body, "alert(1)&lt;/script&gt;") && !strings.Contains(a.Body, "%3Cscript%3Ealert") {
						t.Errorf("%s shows a hostile text in another way than as text", path)
					}
				}
			}
		})
	}
}

// TestHostileText makes sure that the test above looks at something.
func TestHostileText(t *testing.T) {
	v := visit(t, demo.Options{Hostile: true}, "j.hale")
	// The value of a field stays as it is, because it comes back with the form.
	value := regexp.MustCompile(`(?s)\svalue="[^"]*"|<textarea.*?</textarea>`)
	for _, path := range []string{"/", "/findings?group=none", "/findings?group=machine", "/findings/" + findingID("CVE-2024-6387", "bastion-02")} {
		a := v.get(path)
		a.Body = value.ReplaceAllString(a.Body, "")
		if !strings.Contains(a.Body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s has no hostile text", path)
		}
		for _, raw := range []string{"<script>alert", "<img", "\u202e", "\x1b", `href="javascript`} {
			if strings.Contains(a.Body, raw) {
				t.Errorf("%s has the raw text %q", path, raw)
			}
		}
	}
}

func TestFindingList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/findings").has(t, 200, "50 open findings on 26 machines", "No owner3 machines, 8 findings2exposed2used2late1not checked", "sudo to 1.8.23-10.el7_9.1RHEL 7.9, 2 machines, closes 2 findings", "Not checked since 16 Dec", "Task: to do", "Select the 8 findings of this group")
	v.get("/findings?group=machine").has(t, 200, "50 open findings on 26 machines", "The page of this machine")
	v.get("/findings?group=attacks").has(t, 200, "Used in attacksAt least one source says that attackers use the flaw. It does not say that you were attacked. 7 findings", "It does not say that you were attacked.")
	v.get("/findings?group=due&then=owner").has(t, 200, "LateThe date has passed. 7 findings")
	v.get("/findings?group=scan").has(t, 200, "opened by it, still open")
	v.get("/findings?group=owner&state=open&state=accepted").has(t, 200, "1 more under an exception")
	v.get("/findings?verdict=exposed").has(t, 200, "16 of 50 open findings", "Verdict: Exposed", "Earliest due date first")
	v.get("/findings?tag=payments&owner=Web").has(t, 200, "0 findings", "The tag payments has 3 machines")
	v.get("/findings?verdict=nonsense").has(t, 400)
	v.get("/findings?group=nonsense").has(t, 400, "Findings cannot be grouped by")
	v.get("/findings?cursor=nonsense&group=none").has(t, 400)
	v.as("l.costa") // a viewer selects nothing
	v.get("/findings").has(t, 200, "50 open findings").hasNot(t, "Select the 8 findings", "Make a task")
	v.as("j.hale")

	// What stands under an exception is not counted as exposed in its group.
	id := regexp.MustCompile(`href="/findings/([a-z2-7]{26})`).FindStringSubmatch(v.get("/findings?group=none&detection=CVE-2024-6387&verdict=exposed&state=open&platform=debian+12").Body)[1]
	exposed := func() (n string) {
		m := regexp.MustCompile(`openssh</b>.{0,300}?Debian 12,.*?<span class="gc[ z]*">(\d+)<small>exposed`).FindStringSubmatch(strings.ReplaceAll(v.get("/findings?group=product&then=fix").Body, "\n", ""))
		if m == nil {
			t.Fatal("there is no group for the update of openssh")
		}
		return m[1]
	}
	before, _ := strconv.Atoi(exposed())
	v.post("/exceptions", url.Values{"do": {"accept"}, "finding": {id}, "why": {"It is replaced soon."}, "until": {"2027-01-20"}}).has(t, 200)
	if after, _ := strconv.Atoi(exposed()); after != before-1 {
		t.Errorf("%d are exposed in the group, and %d after one was accepted", before, after)
	}

	// The form of the filter sends every field. The address afterwards has only
	// what was set, so that it can be sent to somebody.
	a := v.get("/findings?filter=form&q=&is.owner=none&priority=&kev=true&tag=")
	if a.Status != 303 || a.Header.Get("Location") != "/findings?kev=true&owner=" {
		t.Errorf("the filter leads to %d %s", a.Status, a.Header.Get("Location"))
	}

	// Every row of the pages of a flat list is there once.
	large := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	rows := regexp.MustCompile(`name="finding" value="([a-z2-7]+)"`)
	next := regexp.MustCompile(`href="([^"]*cursor=[^"]*)"[^>]*rel="next"|rel="next"[^>]*href="([^"]*cursor=[^"]*)"`)
	seen := map[string]int{}
	path := "/findings?group=none&q=openssh&limit=50"
	for range 20 {
		a := large.get(path)
		a.has(t, 200)
		for _, m := range rows.FindAllStringSubmatch(a.Body, -1) {
			seen[m[1]]++
		}
		m := next.FindStringSubmatch(a.Body)
		if m == nil {
			break
		}
		path = strings.ReplaceAll(m[1]+m[2], "&amp;", "&")
	}
	total, err := demo.Services(large.w).Findings.Total(context.Background(), core.Principal{Kind: core.KindUser, UserID: "x", Roles: core.Roles{core.RoleViewer}}, core.FindingFilter{Query: "openssh", States: []core.FindingState{core.FindingOpen}})
	if err != nil {
		t.Fatal(err)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("the finding %s is on %d pages", id, n)
		}
	}
	if len(seen) != total.N || total.N < 100 {
		t.Errorf("the pages have %d findings, the list %d", len(seen), total.N)
	}
}

// TestFacets: the number beside a filter is that of the list behind it, also
// when another filter is set.
func TestFacets(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	facet := regexp.MustCompile(`<li><a href="([^"]+)" class="[^"]*"[^>]*><svg.*?</svg><span>([^<]+)</span><span class="num">([\d,]+)`)
	for _, path := range []string{"/findings", "/findings?verdict=exposed", "/findings?owner=Data&overdue=true", "/findings?group=attacks&kev=true"} {
		n := 0
		for _, m := range facet.FindAllStringSubmatch(v.get(path).Body, -1) {
			to := strings.ReplaceAll(m[1], "&amp;", "&")
			if strings.Contains(to, "work=") { // a saved view
				continue
			}
			n++
			v.get(with1(to, "group=none")).has(t, 200, m[3]+" of 3,434 open findings")
		}
		if n < 6 {
			t.Errorf("%s has %d filters", path, n)
		}
	}
}

// with1 adds a parameter to an address, in the place of the one that it has.
func with1(address, pair string) string {
	path, query, _ := strings.Cut(address, "?")
	q, _ := url.ParseQuery(query)
	name, v, _ := strings.Cut(pair, "=")
	q.Set(name, v)
	return path + "?" + q.Encode()
}

// TestFindingInItsGroup: a finding that was opened from a group knows its place
// in it, and leads back to the list with its groups.
func TestFindingInItsGroup(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	m := regexp.MustCompile(`href="(/findings/[^"]+)" title="legacy-billing-02`).FindStringSubmatch(v.get("/findings?group=owner").Body)
	if m == nil {
		t.Fatal("the list has no link to the finding")
	}
	a := v.get(strings.ReplaceAll(m[1], "&amp;", "&")).has(t, 200, "1 of 2, this update")
	if !strings.Contains(a.Body, `href="/findings?group=owner"`) {
		t.Error("the way back has no groups")
	}
	next := regexp.MustCompile(`href="([^"]+)" rel="next"`).FindStringSubmatch(a.Body)
	if next == nil {
		t.Fatal("there is no next one")
	}
	v.get(strings.ReplaceAll(next[1], "&amp;", "&")).has(t, 200, "legacy-billing-01", "2 of 2, this update")
}

func TestFindingWork(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Millisecond}, "j.hale")
	path := "/findings/" + findingID("CVE-2024-6387", demo.LongName)
	form := url.Values{"work": {"in_progress"}, "owner": {"Data"}, "due": {"2027-02-01"}, "ticket": {"https://tickets.example.com/OPS-1"}, "note": {"a note\nwith two lines"}}
	v.post(path, form).has(t, 200, "Data", "1 Feb 2027", "OPS-1", "a note with two lines")
	if v.cookies["__Host-flash"] != "" {
		t.Error("the message is still there after it was shown")
	}

	// A form with mistakes comes back with everything that was typed.
	form.Set("ticket", "javascript:alert(1)")
	form.Set("due", "tomorrow")
	form.Set("note", "a new note")
	a := v.post(path, form)
	a.has(t, 400, "Nothing was changed. 2 fields need a look: the due date and the ticket.", "a new note")
	if !strings.Contains(a.Body, `value="javascript:alert(1)"`) {
		t.Error("the ticket that was typed is gone")
	}
	v.as("l.costa")
	v.post(path, form).has(t, 403)

	// Reported as fixed, checked again, resolved.
	v.as("j.hale")
	v.post(path, url.Values{"work": {"reported_fixed"}}).has(t, 200, "Reported fixed")
	v.post(path+"/check", nil).has(t, 200)
	time.Sleep(20 * time.Millisecond)
	v.get(path).has(t, 200, "Repaired and checkedA scan read the fixed version", "Before,", "Open for", "A fixed version is installed")
}

// TestFindingPage: the verdict with what to do comes first, in words that fit
// the state, and the work, the attacks and the discussion have their place.
func TestFindingPage(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	path := "/findings/" + findingID("CVE-2023-4911", demo.LongName)
	v.get(path).has(t, 200, "Exposed, and attackers use this flaw", "ExposedEvery link holds", "Install glibc 2.36-9+deb12u3 or later", "Programs that run keep the old code until they start again", "Used in attacks.", "Known exploited. Ransomware use: not known to CISA.", "Entry", "First seen here",
		"Loader review, payments cluster", "TLP:AMBER", "1 more for the machine", "T. Nakamura", "Install glibc on 1 machine", "In progress, 0 of 1 proven", "14 days, by the rule Known exploited", "The batch jobs of payments run as one.", "It does not say that you were attacked.")
	if to := v.get(path).has(t, 200, "Make a threat brief"); !strings.Contains(to.Body, `action="/cve/CVE-2023-4911/brief"`) {
		t.Error("the button for a threat brief leads elsewhere")
	}
	unread := "/findings/" + findingID("CVE-2024-47176", "print-gw-01")
	v.get(unread).has(t, 200, "Affected, exposure unknown", "For a clear answer first, make one file readable", "sudo setfacl -m u:provaset:r /etc/cups/cups-browsed.conf", "Exploit code is public. No report of attacks was found in 3 sources", "An undecided finding has no date", "1 other machine needs the same update", "Make a task")
	v.get("/findings/"+findingID("CVE-2021-3156", "legacy-erp-01")).has(t, 200, "Risk accepted until 31 January 2027", "J. Hale accepted it on 23 December 2026: The vendor replaces this machine on 31 January.", "The verdict stays: exposed.", "Extend or end it").hasNot(t, "I installed it")
	v.get("/findings/"+findingID("CVE-2021-3156", "legacy-billing-02")).has(t, 200, "This machine was not checked since 16 December 2026. The finding is as old as that, and it stays open.")
	v.get("/findings/"+findingID("CVE-2021-23017", "shop.example.com")).has(t, 200, "Potential, by banner only", "Add this machine with SSH access.")

	// The buttons move the state alone, and nobody can set the last one.
	v.post(unread, url.Values{"move": {"reported_fixed"}}).has(t, 200, "Reported as installed. A scan has to prove it.", "Waiting for a check")
	v.post(unread, url.Values{"move": {"reported_fixed"}}).has(t, 200, "Nothing was different.")
	v.post(unread, url.Values{"move": {"none"}}).has(t, 200, "Moved back to to do.")
	v.post(unread, url.Values{"move": {"done"}}).has(t, 400)
	v.post("/comments", url.Values{"on": {"finding"}, "id": {strings.TrimPrefix(unread, "/findings/")}, "text": {"I look at it tomorrow."}, "next": {unread}}).has(t, 200, "The comment is written.", "I look at it tomorrow.")
	v.as("l.costa")
	v.get(unread).has(t, 200, "I look at it tomorrow.", "To do").hasNot(t, "I installed it", "Move to", "Make a task", "Write a comment", "Make a threat brief")
	v.post(unread, url.Values{"move": {"in_progress"}}).has(t, 403)
}

func TestSelection(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	x, y := findingID("CVE-2024-6387", "bastion-01"), findingID("CVE-2024-6387", "web-01")
	other := findingID("CVE-2021-3156", "legacy-billing-01")
	v.post("/findings/selection", url.Values{"do": {"accept"}, "finding": {x, y}}).has(t, 200, "Accept the risk of 2 findings", "Exposed", "bastion-01", "web-01")
	// One reason cannot fit two flaws (decision U2).
	v.post("/findings/selection", url.Values{"do": {"accept"}, "finding": {x, other}}).has(t, 200, "One reason has to fit all of them", "CVE-2021-3156").hasNot(t, "Until")
	v.post("/findings/selection", url.Values{"do": {"again"}, "finding": {x, other}}).has(t, 200, "Check 2 machines again", "It checks everything on them")
	v.post("/findings/selection", url.Values{"do": {"work"}, "finding": {x}}).has(t, 200, "Report 1 finding as installed", "Nobody can close a finding by hand.")
	v.post("/findings/selection", url.Values{"do": {"due"}, "finding": {x, other}}).has(t, 200, "Change 2 findings", "What is in itExposed2", "Attackers use the flaw of 1", "Not offered here")
	v.post("/findings/selection", url.Values{"do": {"owner"}}).has(t, 200, "Nothing is selected.")
	v.post("/exceptions", url.Values{"do": {"accept"}, "finding": {x, y}, "why": {""}, "until": {""}}).has(t, 400, "The exception was not made. 2 fields need a look: the reason and the end date.")
	v.post("/exceptions", url.Values{"do": {"accept"}, "finding": {x, y}, "why": {"The port is closed from outside."}, "until": {"2027-03-01"}}).has(t, 200, "Findings")
	v.get("/findings/"+x).has(t, 200, "Risk accepted", "The port is closed from outside.")

	// A closed group stands for all of its findings.
	v.post("/findings/selection", url.Values{"do": {"owner"}, "group": {"detection:CVE-2021-23017"}, "list": {"state=open"}}).has(t, 200, "4 findings")
	v.post("/findings/selection", url.Values{"do": {"owner"}, "group": {"in:owner=&fix=" + fixKey(model.EcosystemRPM, "rhel", "7.9", "sudo")}, "list": {"owner=Data&group=owner"}}).has(t, 200, "2 findings", "legacy-billing-01")
	v.post("/findings/selection", url.Values{"do": {"owner"}, "group": {"in:nonsense=1"}}).has(t, 400, "There is no such group of findings.")
	v.post("/findings/change", url.Values{"do": {"owner"}, "finding": {y, other}, "owner": {"Night shift"}}).has(t, 200, "2 findings belong to Night shift now.")
	// All that match a filter.
	v.get("/findings/selection?owner=Night+shift&state=open").has(t, 200, "Change all 1 findings")
	v.get("/findings/selection?state=open").has(t, 200, "This is every finding. No filter is set.")
	v.as("l.costa")
	v.post("/findings/change", url.Values{"do": {"owner"}, "finding": {y}, "owner": {"x"}}).has(t, 403)
}

func TestExport(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	for format, kind := range map[string]string{"csv": "text/csv; charset=utf-8", "json": "application/json"} { // the sample writes no xlsx
		for _, path := range []string{"/findings/export?kev=true&format=", "/api/v1/findings/export?kev=true&format="} {
			a := v.get(path + format)
			if a.Status != 200 || a.Header.Get("Content-Type") != kind || a.Header.Get("Content-Disposition") != `attachment; filename="provaset-findings-2026-12-25-17-rows.`+format+`"` || a.Body == "" {
				t.Errorf("%s%s: %d %v", path, format, a.Status, a.Header)
			}
		}
	}
	v.get("/findings/export?format=exe").has(t, 400, "An export is csv, xlsx or json.")
	v.get("/findings/export?verdict=nonsense").has(t, 400)
}

// A date that somebody sets lies ahead. The date of the rule can have passed.
func TestDueDateAhead(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	id := findingID("CVE-2024-6387", "db-replica-01")
	v.post("/findings/change", url.Values{"finding": {id}, "do": {"due"}, "due": {"2020-01-01"}}).has(t, 400, "The date has passed already. Take today or a later day.")
	v.post("/findings/change", url.Values{"finding": {id}, "do": {"due"}, "due": {"2026-12-25"}}).has(t, 200, "is due on 25 December 2026 now")
	v.post("/findings/"+id, url.Values{"work": {"none"}, "owner": {""}, "due": {"2020-01-01"}}).has(t, 400, "The date has passed already.")
}

func TestFilters(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/findings/save-filter?owner=Data&kev=true&group=owner&then=fix").has(t, 200, "Save this view", "Used in attacks", "Everybody", "Pinned views stand in the navigation with their number, at most eight. You have none", "None yet.")
	v.post("/filters", url.Values{"name": {""}, "query": {"owner=Data&kev=true"}}).has(t, 400, "The filter was not saved. 1 field needs a look: the name.")
	v.post("/filters", url.Values{"name": {"Data, exploited"}, "query": {"owner=Data&kev=true"}, "pin": {"yes"}}).has(t, 200, "The view Data, exploited is saved. It is pinned to the navigation, with its number.", "Pinned views")
	a := v.get("/findings/save-filter").has(t, 200, "Saved views", "Data, exploited", "Your pinned views")
	id := regexp.MustCompile(`name="unpin" value="([a-z2-7]{26})"`).FindStringSubmatch(a.Body)
	if id == nil {
		t.Fatal("the view is not among the pinned ones")
	}
	v.post("/filters/pins", url.Values{"unpin": {id[1]}}).has(t, 200, "The view left the navigation. What was saved stays.", "Data, exploited", "None yet.")
	v.post("/filters/pins", url.Values{"pin": {id[1]}, "next": {"/findings"}}).has(t, 200, "The view is pinned.", "open findings")
	v.post("/filters/pins", nil).has(t, 400, "Choose one view to pin or to take away.")
	v.post("/filters/pins", url.Values{"pin": {"nonsense"}}).has(t, 404)
	v.as("l.costa") // it is not shared
	v.get("/findings").hasNot(t, "Data, exploited")
}

func TestFindingAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var list core.List[core.Finding]
	v.json("GET", "/api/v1/findings?verdict=exposed&state=open&limit=10", "", &list)
	if len(list.Items) != 10 || list.Next == "" {
		t.Fatalf("%d items, next %q", len(list.Items), list.Next)
	}
	var rest core.List[core.Finding]
	v.json("GET", "/api/v1/findings?verdict=exposed&state=open&limit=10&cursor="+url.QueryEscape(list.Next), "", &rest)
	if len(rest.Items) != 6 || rest.Next != "" || rest.Items[0].ID == list.Items[9].ID {
		t.Errorf("the second page has %d items, next %q", len(rest.Items), rest.Next)
	}
	id := list.Items[0].ID
	var detail core.FindingDetail
	if v.json("GET", "/api/v1/findings/"+id, "", &detail); detail.Finding.ID != id {
		t.Errorf("got the finding %q", detail.Finding.ID)
	}
	var changed Changed
	v.json("PATCH", "/api/v1/findings/"+id, `{"owner":"Night shift","due_at":"2027-02-01"}`, &detail)
	if detail.Finding.Owner != "Night shift" || detail.Finding.DueAt.Format(time.DateOnly) != "2027-02-01" {
		t.Errorf("after the change: %q %v", detail.Finding.Owner, detail.Finding.DueAt)
	}
	// The day that somebody names counts as a whole.
	if detail.Finding.DueAt.Format(time.TimeOnly) != "23:59:59" {
		t.Errorf("due at %v", detail.Finding.DueAt)
	}
	v.json("PATCH", "/api/v1/findings", `{"filter":"owner=Night+shift","work":"in_progress"}`, &changed)
	if changed.Changed != 1 {
		t.Errorf("%d findings were changed through a filter", changed.Changed)
	}
	var history core.List[core.FindingEvent]
	if v.json("GET", "/api/v1/findings/"+id+"/history", "", &history); len(history.Items) < 3 {
		t.Errorf("the history has %d entries", len(history.Items))
	}
	var counts struct{ Counts []core.FindingCount }
	if v.json("GET", "/api/v1/findings/counts?state=open&verdict=exposed", "", &counts); len(counts.Counts) == 0 {
		t.Error("no counts")
	}
	var scan core.Scan
	if a := v.json("POST", "/api/v1/findings/check", `{"ids":["`+id+`"]}`, &scan); a.Status != 201 || a.Header.Get("Location") != "/api/v1/scans/"+scan.ID {
		t.Errorf("check: %d %v", a.Status, a.Header)
	}
	var trend TrendAnswer
	if v.json("GET", "/api/v1/trend?verdict=exposed", "", &trend); len(trend.Days) != 30 || trend.Days[29].Total() != 16 {
		t.Errorf("the trend has %d days", len(trend.Days))
	}
	var made struct {
		Exceptions []core.Exception
		Findings   int
	}
	if a := v.json("POST", "/api/v1/exceptions", `{"kind":"accepted_risk","scope":"finding","ids":["`+id+`"],"reason":"The port is closed.","expires_at":"2027-03-01"}`, &made); a.Status != 201 || made.Findings != 1 {
		t.Errorf("exception: %d %+v", a.Status, made)
	}

	for _, x := range []struct {
		method, path, body string
		status             int
		field              string
	}{
		{"GET", "/api/v1/findings?verdict=nonsense", "", 400, "verdict"}, {"GET", "/api/v1/findings?nonsense=1", "", 400, "nonsense"},
		{"GET", "/api/v1/findings/" + strings.Repeat("a", 26), "", 404, ""}, {"GET", "/api/v1/findings/x", "", 404, ""},
		{"PATCH", "/api/v1/findings", `{"work":"in_progress"}`, 400, ""}, {"PATCH", "/api/v1/findings", `{"filter":"%zz","work":"none"}`, 400, "filter"},
		{"PATCH", "/api/v1/findings/" + id, `{"due_at":"soon"}`, 400, "due_at"}, {"PATCH", "/api/v1/findings/" + id, `{"nonsense":1}`, 400, ""},
		{"POST", "/api/v1/exceptions", `{"kind":"accepted_risk","scope":"finding","ids":["` + id + `"]}`, 400, "reason"},
		{"GET", "/api/v1/trend?from=x", "", 400, "from"}, {"GET", "/api/v1/trend?package=openssh", "", 400, "package"},
	} {
		var e ErrorBody
		if a := v.json(x.method, x.path, x.body, &e); a.Status != x.status || x.field != "" && e.Error.Field != x.field {
			t.Errorf("%s %s: %d %+v, want %d and the field %q", x.method, x.path, a.Status, e.Error, x.status, x.field)
		}
	}
	v.as("l.costa")
	if a := v.json("PATCH", "/api/v1/findings/"+id, `{"owner":"x"}`, nil); a.Status != 403 {
		t.Errorf("a viewer changed a finding: %d", a.Status)
	}
}

func TestNewestFirst(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	path := "/findings/" + findingID("CVE-2024-6387", demo.LongName)
	a := v.post(path, url.Values{"work": {"reported_fixed"}}).has(t, 200, "The changes are saved.")
	_, history, _ := strings.Cut(a.text(), "DiscussionShow")
	inOrder(t, history, "07:40", "Reported fixed", "05:12", "Checked, no change", "24 Dec, 16:20", "First seen, exposed")
}

func TestWordsOfAnEmptyList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/findings?tag=payments&owner=Web").has(t, 200, "Nothing matches both filters.", "Take off Owner: Web (3)", "Take off Tag: payments")
	v.get("/machines?tag=payments&owner=Web").has(t, 200, "No machine matches both filters", "Take off Owner: Web (3)", "With one filter less, some machines match.")
}

// TestButtonsFollowTheCheck: a page that waits for a check asks for its buttons
// too. Else "Check again" is missing until somebody loads the page again.
func TestButtonsFollowTheCheck(t *testing.T) {
	const button = "Check again<"
	for page, bar := range map[string]string{
		"/machines/" + machineOf("web-03"):                  `(?s)<header [^>]*id="title"( data-poll)?[^>]*>(.*?)</header>`,
		"/findings/" + findingID("CVE-2024-6387", "web-03"): `(?s)<div [^>]*id="stay"( data-poll)?[^>]*>(.*?</div>)`,
	} {
		look := func(a answer) (asks, has bool) {
			m := regexp.MustCompile(bar).FindStringSubmatch(a.Body)
			if m == nil {
				t.Fatalf("%s has no such part", page)
			}
			return m[1] != "", strings.Contains(m[2], button)
		}
		v := visit(t, demo.Options{Pace: 1 << 40}, "j.hale")
		if asks, has := look(v.get(page)); asks || !has {
			t.Errorf("%s: asks %v, button %v before the check", page, asks, has)
		}
		v.post(page+"/check", nil)
		if asks, has := look(v.get(page)); !asks || has {
			t.Errorf("%s: the buttons do not wait for the check", page)
		}
		v = visit(t, demo.Options{Pace: time.Millisecond}, "j.hale")
		v.post(page+"/check", nil)
		time.Sleep(20 * time.Millisecond)
		if asks, has := look(v.send("GET", page, nil, map[string]string{"Provaset-Live": "1"})); asks || !has {
			t.Errorf("%s: no button after the check", page)
		}
	}
}

func TestMessageBesideWork(t *testing.T) {
	w := &Working{Running: true, Href: "/scans/x"}
	if f := beside(&Flash{Lead: "The key is trusted.", Href: "/scans/x", Link: "Open the scan"}, w); f == nil || f.Href != "" || f.Lead == "" {
		t.Errorf("a message with the same button: %+v", f)
	}
	if f := beside(&Flash{Begun: true, Href: "/scans/x"}, w); f != nil {
		t.Errorf("a message that says the same: %+v", f)
	}
	for _, f := range []*Flash{beside(&Flash{Href: "/scans/y"}, w), beside(&Flash{Href: "/scans/x"}, nil), beside(&Flash{Href: "/scans/x"}, &Working{Href: "/scans/x"})} {
		if f == nil || f.Href == "" {
			t.Errorf("another message lost its button: %+v", f)
		}
	}
	if beside(nil, w) != nil {
		t.Error("no message became one")
	}
}

func TestNobodyIsAskedForTheOwnerThatIsNotThere(t *testing.T) {
	for n, want := range map[int]string{0: "None of them has an owner now.", 1: "1 of them has an owner now. It is replaced.", 3: "3 of them have an owner now. It is replaced."} {
		if got := ownedNow(n); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}

func TestCommandsShowEverything(t *testing.T) {
	c := newCommand("echo 'a\u202eb\x1b[31m'\nsudo true")
	text := ""
	for _, p := range c.Parts {
		text += p.Text
	}
	if text != "echo 'a[U+202E]b[U+001B][31m'\nsudo true" {
		t.Errorf("%q", text)
	}
}

func TestAChainIsShort(t *testing.T) {
	for text, want := range map[string]string{
		"An sshd server is set to start (ssh.service, sshd.service, ssh.socket or sshd.socket is enabled) or an sshd process is running. False when it is not.": "An sshd server is set to start or an sshd process is running.",
		"LoginGraceTime is 0 in the effective sshd configuration, so sshd never drops a connection for not authenticating in time. The vendors say more.":       "LoginGraceTime is 0 in the effective sshd configuration.",
		"The parsed nginx configuration (includes followed) contains a resolver directive.":                                                                     "The parsed nginx configuration (includes followed) contains a resolver directive.",
	} {
		if got := shortly(text); got != want {
			t.Errorf("%q", got)
		}
	}
}

// Decision U16: a link has the short text of the detection for its outcome, and
// the description when the author wrote none.
func TestAChainHasTheShortTexts(t *testing.T) {
	c := model.Condition{Expr: `kv["/etc/x"]["mode"] == ["open"]`, Description: "The mode is open.", Met: "The mode is open here.", NotMet: "The mode is closed here."}
	m := model.Mitigation{ID: "m1", Condition: model.Condition{Expr: `kv["/etc/x"]["guard"] == ["on"]`, Description: "The guard is on.", Met: "The guard stands.", NotMet: "No guard stands."}, SideEffect: "It is slower."}
	bareC, bareM := c, m
	bareC.Met, bareC.NotMet, bareM.Met, bareM.NotMet, bareM.SideEffect = "", "", "", "", ""
	guard := []model.FactValue{{Path: "kv./etc/x.mode", Value: "open"}, {Path: "kv./etc/x.guard", Value: "on"}}
	for name, tt := range map[string]struct {
		verdict     model.Verdict
		basis       model.Basis
		bare        bool
		first, next string
	}{
		"exposed":                {model.VerdictExposed, model.BasisConditionMet, false, "Met. The mode is open here.", "Not in place. No guard stands."},
		"exposed, no texts":      {model.VerdictExposed, model.BasisConditionMet, true, "Met. The mode is open.", "Not in place. This would prevent it: The guard is on."},
		"not met":                {model.VerdictAffectedNotExposed, model.BasisPreconditionFalse, false, "Not met. The mode is closed here.", "Not in place. No guard stands."},
		"not met, no texts":      {model.VerdictAffectedNotExposed, model.BasisPreconditionFalse, true, "Not met. It asks: The mode is open.", "Not in place. This would prevent it: The guard is on."},
		"prevented":              {model.VerdictAffectedNotExposed, model.BasisMitigationApplied, false, "Met. The mode is open here.", "In place. The guard stands."},
		"prevented, no texts":    {model.VerdictAffectedNotExposed, model.BasisMitigationApplied, true, "Met. The mode is open.", "In place. The guard is on."},
		"not known":              {model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, false, "Not known. It asks: The mode is open.", "Not in place. No guard stands."},
		"the guard is unknown":   {model.VerdictExposed, model.BasisConditionMet, false, "Met. The mode is open here.", "Not known. The setting could not be read. An unknown mitigation does not lower a verdict."},
		"one value decides both": {model.VerdictExposed, model.BasisConditionMet, false, "Met. The mode is open here.", "Not in place. No guard stands."},
		"nothing is known":       {model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, false, "Not known. It asks: The mode is open.", "Not known. It depends on the same value."},
	} {
		det := &model.Detection{Exposure: &c, Mitigations: []model.Mitigation{m}}
		if tt.bare {
			det = &model.Detection{Exposure: &bareC, Mitigations: []model.Mitigation{bareM}}
		}
		r := &model.Finding{Verdict: tt.verdict, Basis: tt.basis, Evidence: guard}
		if tt.basis == model.BasisMitigationApplied {
			r.MitigationsApplied = []string{"m1"}
		}
		switch name {
		case "nothing is known":
			r.Evidence, r.MissingFacts = nil, []string{"kv./etc/x"}
		case "the guard is unknown":
			r.Evidence = guard[:1]
		case "one value decides both":
			det.Mitigations[0].Expr = `kv["/etc/x"]["mode"] == ["shut"]`
			r.Evidence = guard[:1]
		}
		chain := newChain(chainInput{detail: core.FindingDetail{Finding: core.Finding{Verdict: tt.verdict, Basis: tt.basis}, Result: r, Detection: det}})
		if got := chain[1].State + " " + chain[1].Text; got != tt.first {
			t.Errorf("%s: the condition is %q, want %q", name, got, tt.first)
		}
		if got := chain[2].State + " " + chain[2].Text; got != tt.next {
			t.Errorf("%s: the mitigation is %q, want %q", name, got, tt.next)
		}
		if side := slices.Contains(chain[2].Also, "Side effect: It is slower."); side != (name == "prevented") {
			t.Errorf("%s: what else is said: %q", name, chain[2].Also)
		}
		// The API and the reports say the same.
		links := core.ChainOf(r, det, "").Links
		want := map[string][2]string{"exposed": {c.Met, m.NotMet}, "not met": {c.NotMet, m.NotMet}, "prevented": {c.Met, m.Met}, "not known": {"", m.NotMet}, "the guard is unknown": {c.Met, ""}, "one value decides both": {c.Met, m.NotMet}}[name]
		if links[1].Short != want[0] || links[2].Short != want[1] || links[1].Text != c.Description {
			t.Errorf("%s: %+v", name, links)
		}
	}
}

// "LoginGraceTime is not 0" stood above the 0 that was read: the setting of a mounted
// disk is in its file, and nobody can list there what else runs. The page says that this
// is not known, and it names no command that did not run.
func TestASettingThatIsNotEnough(t *testing.T) {
	det := &model.Detection{Exposure: &model.Condition{Expr: `unit["ssh.service"].enabled`, Description: "A server starts.", Met: "A server starts."},
		Mitigations: []model.Mitigation{{ID: "m1", Condition: model.Condition{Expr: `sshd["logingracetime"] == "0" && every_instance("sshd", i, true)`, Description: "LoginGraceTime is 0.", Met: "It is 0.", NotMet: "LoginGraceTime is not 0 for every ssh server."}}}}
	r := &model.Finding{Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Notes: []string{"mitigation m1 could not be evaluated: unknown facts: instances.sshd.complete"},
		Evidence: []model.FactValue{{Path: "unit.ssh.service.enabled", Value: true}, {Path: "sshd.logingracetime", Value: "0"}}}
	link := newChain(chainInput{machine: core.Machine{Kind: core.AccessRootfs}, detail: core.FindingDetail{Finding: core.Finding{Verdict: r.Verdict, Basis: r.Basis}, Result: r, Detection: det}})[2]
	if link.State != "Not known." || strings.Contains(link.Text, "not 0") || len(link.Reads) != 2 || link.Reads[0].Value != "0" || link.Reads[0].From != "the files of sshd" || link.Reads[1].Path != "everything that runs sshd" || !link.Reads[1].Missing {
		t.Errorf("%+v", link)
	}
	if l := core.ChainOf(r, det, "").Links[2]; l.Outcome != core.ChainUnknown || l.Short != "" || len(l.Reads) != 1 || !slices.Equal(l.Missing, []string{"instances.sshd.complete"}) {
		t.Errorf("the API: %+v", l)
	}
}

// A list says that the version data does not cover a machine, whether something
// is open on it or not. A machine that nobody has read says so in another way.
func TestAMachineWithoutVersionData(t *testing.T) {
	read := demo.Now.AddDate(0, 0, -1)
	for name, tt := range map[string]struct {
		m    core.Machine
		open map[model.Verdict]int
		want string
	}{
		"covered":                 {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull}, nil, ""},
		"no data, nothing open":   {core.Machine{LastGoodScanAt: read, VersionState: core.VersionNone}, nil, "No version data"},
		"no data, something open": {core.Machine{LastGoodScanAt: read, VersionState: core.VersionNone}, map[model.Verdict]int{model.VerdictExposed: 1}, "No version data"},
		"in part":                 {core.Machine{LastGoodScanAt: read, VersionState: core.VersionPartial}, nil, "Compared in part"},
		"an old release":          {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, EndOfSupport: "2024-06-30"}, nil, "Release without support"},
		"an old program":          {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, OldPrograms: []core.OldProgram{{Name: "sshd"}}}, nil, "Waits for a restart"},
		"both":                    {core.Machine{LastGoodScanAt: read, VersionState: core.VersionNone, OldPrograms: []core.OldProgram{{Name: "sshd"}}}, nil, "No version data, waits for a restart"},
		"never read":              {core.Machine{VersionState: core.VersionNone}, nil, ""},
		"containers":              {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, Containers: &model.Containers{Count: 1}}, nil, "1 container not checked"},
		"at least two":            {core.Machine{LastGoodScanAt: read, VersionState: core.VersionPartial, Containers: &model.Containers{Count: 2, Unknown: "x"}}, nil, "Compared in part, at least 2 containers not checked"},
		"containers not known":    {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, Containers: &model.Containers{Unknown: "x"}, OldPrograms: []core.OldProgram{{Name: "sshd"}}}, nil, "Containers not known, waits for a restart"},
	} {
		if got := newMachineRow(demo.Now, tt.m, core.MachineGroup{Verdicts: tt.open, Findings: len(tt.open)}).Gap; got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// A setting that is not there is "not set". "false" would be its value.
func TestASettingThatIsNotThere(t *testing.T) {
	rows, also := readings([]model.FactValue{{Path: "kv./etc/ssh/ssh_config.verifyhostkeydns", Value: false}, {Path: "nginx.resolver", Value: true}, {Path: "kv./etc/x.mode", Value: []string{"on"}}, {Path: "unit.a.service.enabled", Value: false}, {Path: "proc.a.running", Value: true}}, nil, model.EcosystemDeb)
	var got []string
	for _, r := range rows {
		got = append(got, r.Path+" "+r.Value)
	}
	if want := []string{"verifyhostkeydns in /etc/ssh/ssh_config not set", "nginx.resolver set", "mode in /etc/x on", "proc.a.running true"}; !slices.Equal(got, want) || len(also) != 1 || !strings.Contains(also[0], "a.service") {
		t.Errorf("%q, %q", got, also)
	}
	links := core.ChainOf(&model.Finding{Verdict: model.VerdictAffectedNotExposed, Evidence: []model.FactValue{{Path: "kv./etc/ssh/ssh_config.verifyhostkeydns", Value: false}}}, nil, "").Links
	if len(links) != 3 || len(links[1].Reads) != 1 || links[1].Reads[0].Value != "not set" {
		t.Errorf("the API and the reports: %+v", links)
	}
}

// A history names the scan by its schedule, or by who asked for it.
func TestAScanHasAName(t *testing.T) {
	anna := core.Actor{Kind: core.KindUser, Name: "anna", DisplayName: "A. Berg"}
	for want, of := range map[string]*core.ScanOrigin{
		"Scan": nil, "Every night": {Trigger: core.TriggerSchedule, By: anna, Schedule: "Every night"}, "Scan of a schedule": {Trigger: core.TriggerSchedule},
		"Scan by A. Berg": {Trigger: core.TriggerManual, By: anna},
	} {
		if got := scanOfText(of); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	v := visit(t, demo.Options{}, "j.hale")
	m := regexp.MustCompile(`href="(/findings/[a-z2-7]{26})[?"]`).FindStringSubmatch(v.get("/findings?group=none").Body)
	v.get(m[1]).has(t, 200, "Nightly scanChecked, no change")
}

type manyFindingsOfOne struct{ core.Findings }

func (manyFindingsOfOne) Count(context.Context, core.Principal, core.FindingFilter) ([]core.FindingCount, error) {
	return []core.FindingCount{{Status: core.FindingOpen, Verdict: model.VerdictExposed, Priority: model.LevelHigh, N: 400}, {Status: core.FindingOpen, Verdict: model.VerdictExposed, Priority: model.LevelLow, N: 33}}, nil
}

func TestTitlesKeepTheDotsOfACut(t *testing.T) {
	for text, want := range map[string]string{"A flaw.": "A flaw", "the old ones and any...": "the old ones and any...", "No stop": "No stop"} {
		if got := title(text, 0); got != want {
			t.Errorf("%q became %q", text, got)
		}
	}
}

// Ubuntu has versions for everybody that are above the fix for subscribers and do not
// have it. "Installed 1.2, fixed in 1+esm2" alone would read like a mistake.
func TestChainOfAFixForSubscribers(t *testing.T) {
	r := &model.Finding{Verdict: model.VerdictExposed, FixedVersion: "5:6.0.16-1ubuntu1+esm2",
		Affected:   []model.AffectedPackage{{Source: "redis", Package: "redis-server", InstalledVersion: "5:6.0.16-1ubuntu1.2", FixedVersion: "5:6.0.16-1ubuntu1+esm2", Subscription: "Ubuntu Pro", InstalledIsHigher: true}},
		MatchedRow: &model.Row{Distro: "ubuntu", Release: "22.04", Package: "redis", Fixed: "5:6.0.16-1ubuntu1+esm2"}}
	fix := core.Fix{Kind: core.FixSubscription, Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "22.04", Package: "redis"}
	c := newChain(chainInput{detail: core.FindingDetail{Finding: core.Finding{Verdict: model.VerdictExposed, Origin: core.OriginFeed, Fix: fix, FixedVersion: r.FixedVersion}, Result: r}})[0]
	if c.State != "Without the fix." || c.Text != "The fix is only in Ubuntu Pro." || !strings.Contains(c.Says, "does not have this fix, also when its number is higher") || c.Pair == nil || c.Pair.Second != "Fixed for subscribers in" {
		t.Errorf("%+v %+v", c, c.Pair)
	}
	fix.Distro = "example"
	if w := core.WordsOfPaid(fix); strings.Contains(w.Where+w.Number+w.Do, "Ubuntu") {
		t.Errorf("another vendor: %+v", w)
	}
}

// The page says why a version cannot be judged, in the words of the scanner.
func TestWhyAVersionIsUnknown(t *testing.T) {
	f := core.FindingDetail{Finding: core.Finding{Verdict: model.VerdictVersionUnknown}, Result: &model.Finding{Verdict: model.VerdictVersionUnknown,
		Notes: []string{"openssl 3.5.0-1 was built for Debian 13 and not for Debian 12, so this data does not say whether it has the fix"}}}
	if c := newChain(chainInput{detail: f}); c[0].Says != f.Result.Notes[0]+"." {
		t.Errorf("%+v", c[0])
	}
	// A release without support is no package and has no version.
	old := core.FindingDetail{Finding: core.Finding{Verdict: model.VerdictExposed, Basis: model.BasisPlatformEOL}, Result: &model.Finding{Kind: model.FindingPlatform, Verdict: model.VerdictExposed, Basis: model.BasisPlatformEOL,
		Evidence: []model.FactValue{{Path: "os.id", Value: "debian"}, {Path: "os.version_id", Value: "11"}}, Notes: []string{"debian 11 has had no security fixes for everybody since 2026-08-31."}}}
	if c := newChain(chainInput{detail: old}); len(c) != 2 || c[0].Name != "Release" || c[0].Pair != nil || len(c[0].Reads) != 2 || c[0].Says != old.Result.Notes[0] || !c[1].End {
		t.Errorf("%+v", c)
	}
	f.Result.Notes, f.Detection = nil, &model.Detection{}
	if c := newChain(chainInput{detail: f}); !strings.Contains(c[0].Says, "The detection has data for 0 releases") {
		t.Errorf("%+v", c[0])
	}
	if !asksFor(`any_instance( "sshd", i, i.running)`, model.FactRequest{Fact: model.FactInstances, Name: "sshd"}) || asksFor(`any_instance("nginx", i, true)`, model.FactRequest{Fact: model.FactInstances, Name: "sshd"}) {
		t.Error("which server an expression asks for")
	}
	if row := newSourceRow(core.AccessSource{Fact: "instances.sshd", Read: true, N: 2}, model.EcosystemDeb); row.Name != "Places that start a server, sshd" || row.Result.Text != "2 places" || row.From == "" {
		t.Errorf("%+v", row)
	}
}

// A group shows its first parts, and the rest comes with one click. The link says
// how much it is, and a group that somebody has asked for has all of it.
func TestTheFirstPartsOfAGroup(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	a := v.get("/findings").has(t, 200, "10 more updates with 110 findings")
	for i, g := range strings.Split(a.Body, `<details class="grp"`)[1:] {
		if n := strings.Count(g, `<details class="upd"`); n > partsOfGroup+1 {
			t.Errorf("group %d shows %d parts", i, n)
		}
	}
	all := v.get("/findings?group=owner&then=fix&open=Workplace")
	if g := strings.Split(all.Body, `<details class="grp"`); !slices.ContainsFunc(g, func(s string) bool { return strings.Count(s, `<details class="upd"`) > partsOfGroup+1 }) {
		t.Error("a group that was asked for does not have more parts")
	}
	if one := v.get("/findings?group=unit"); strings.Count(one.Body, `<details class="grp"`) != 1 || strings.Count(one.Body, `<details class="upd"`) <= partsOfGroup+1 {
		t.Error("a group that is alone is cut")
	}
}

func TestTheNameOfASource(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.openssh.com/txt/release-9.8":                   "OpenSSH",
		"https://www.cve.org/CVERecord?id=CVE-2024-6387":            "CVE record",
		"https://security-tracker.debian.org/tracker/CVE-2024-6387": "Debian tracker",
		"https://www.example.org/advisory":                          "example.org",
		"https://openssh.com.example.net/looks-like-it":             "openssh.com.example.net",
	} {
		if got := siteOf(in); got != want {
			t.Errorf("siteOf(%q) = %q, want %q", in, got, want)
		}
	}
}
