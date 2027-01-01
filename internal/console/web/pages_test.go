package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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

// visitor opens the pages of the sample as one person. It keeps cookies like a
// browser. Every page and every form of the console can be tested with it,
// without a browser and without the real services.
type visitor struct {
	t       testing.TB
	s       *Server
	w       *demo.World
	cookies map[string]string
	who     core.Principal // zero while nobody is signed in
}

// visit starts a console with an estate of the sample and signs somebody in.
// "" stays signed out.
func visit(t testing.TB, opts demo.Options, name string) *visitor {
	t.Helper()
	w := demo.New(opts)
	s, err := New(Options{Services: demo.Services(w), PublicURL: &url.URL{Scheme: "https", Host: "console.example.com"}, Now: func() time.Time { return demo.Now }, Sample: demo.Notice})
	if err != nil {
		t.Fatal(err)
	}
	v := &visitor{t: t, s: s, w: w, cookies: map[string]string{}}
	v.as(name)
	return v
}

// as signs in as another person of the same estate.
func (v *visitor) as(name string) {
	v.t.Helper()
	delete(v.cookies, SessionCookie)
	v.who = core.Principal{}
	if name == "" {
		return
	}
	value, err := v.w.SignIn(name)
	if err != nil {
		v.t.Fatal(err)
	}
	v.cookies[SessionCookie] = value
	if v.who, err = demo.Services(v.w).Auth.Session(context.Background(), value, core.Client{}, false); err != nil {
		v.t.Fatal(err)
	}
}

// answer is what came back.
type answer struct {
	Status int
	Header http.Header
	Body   string
	Path   string // the address that was asked
}

func (v *visitor) send(method, path string, body io.Reader, header map[string]string) answer {
	v.t.Helper()
	r := httptest.NewRequest(method, path, body)
	r.Host = "console.example.com"
	for k, x := range header {
		r.Header.Set(k, x)
	}
	for k, x := range v.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: x})
	}
	w := httptest.NewRecorder()
	v.s.Handler().ServeHTTP(w, r)
	res := w.Result()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			delete(v.cookies, c.Name)
		} else {
			v.cookies[c.Name] = c.Value
		}
	}
	return answer{res.StatusCode, res.Header, w.Body.String(), path}
}

func (v *visitor) get(path string) answer { v.t.Helper(); return v.send("GET", path, nil, nil) }

// post sends a form and follows the redirect that a form ends with.
func (v *visitor) post(path string, form url.Values) answer {
	v.t.Helper()
	a := v.send("POST", path, strings.NewReader(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	if a.Status == http.StatusSeeOther {
		return v.get(a.Header.Get("Location"))
	}
	return a
}

// json calls the API with a token of the sample.
func (v *visitor) json(method, path, body string, out any) answer {
	v.t.Helper()
	a := v.send(method, path, strings.NewReader(body), map[string]string{"Content-Type": "application/json", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	if out != nil {
		if err := json.Unmarshal([]byte(a.Body), out); err != nil {
			v.t.Fatalf("%s %s: %v\n%.300s", method, path, err, a.Body)
		}
	}
	return a
}

// has fails when a text is not in the answer. The text is written as a person
// reads it: tags are taken out and entities are written as characters.
func (a answer) has(t testing.TB, status int, texts ...string) answer {
	t.Helper()
	if a.Status != status {
		t.Fatalf("%s: status %d, want %d\n%.400s", a.Path, a.Status, status, a.text())
	}
	page := a.text()
	for _, x := range texts {
		if !strings.Contains(page, x) {
			t.Errorf("%s: %q is not on the page", a.Path, x)
		}
	}
	return a
}

func (a answer) hasNot(t testing.TB, texts ...string) {
	t.Helper()
	page := a.text()
	for _, x := range texts {
		if strings.Contains(page, x) {
			t.Errorf("%s: %q is on the page", a.Path, x)
		}
	}
}

var (
	tagsOf  = regexp.MustCompile(`(?s)<svg.*?</svg>|<[^>]*>`)
	spaces  = regexp.MustCompile(`\s+`)
	hrefs   = regexp.MustCompile(`(?:href|action|src)="([^"]*)"`)
	ids     = regexp.MustCompile(`\sid="([^"]*)"`)
	formTag = regexp.MustCompile(`<form\b[^>]*>`)
	quoted  = regexp.MustCompile(`="[^"]*"`)
	// otherAction is the address of a button that has its own.
	otherAction = regexp.MustCompile(`<button\b[^>]*formaction="([^"]*)"`)
	inFields    = regexp.MustCompile(`(?s)\svalue="[^"]*"|<textarea.*?</textarea>`)
	inline      = regexp.MustCompile(`(?i)<[^>]*\s(style|on[a-z]+)=|<script>|<style`)
	banned      = regexp.MustCompile(`(?i)(?:href|src|action)="\s*javascript:|ZgotmplZ|&lt;no value&gt;|%!|\x{2014}`)
)

func (a answer) text() string {
	s := tagsOf.ReplaceAllString(a.Body, "")
	for _, e := range [][2]string{{"&#39;", "'"}, {"&#34;", `"`}, {"&#43;", "+"}, {"&lt;", "<"}, {"&gt;", ">"}, {"&amp;", "&"}} {
		s = strings.ReplaceAll(s, e[0], e[1])
	}
	return spaces.ReplaceAllString(s, " ")
}

// checkPage holds a page to the rules that every page has: no inline script or
// style, no other host, no link that leads nowhere, no id twice, no change with
// GET.
func (v *visitor) checkPage(a answer) {
	v.t.Helper()
	if m := banned.FindString(a.Body) + inline.FindString(quoted.ReplaceAllString(a.Body, `=""`)); m != "" {
		v.t.Errorf("%s has %q", a.Path, m)
	}
	if !strings.Contains(a.Body, demo.Notice) {
		v.t.Errorf("%s does not say that its data is invented", a.Path)
	}
	// What a field holds is what somebody typed. Everything else is visible.
	if i := strings.IndexFunc(inFields.ReplaceAllString(a.Body, ""), func(r rune) bool { return r != '\n' && core.Visible(string(r), 0) != string(r) }); i >= 0 {
		text := inFields.ReplaceAllString(a.Body, "")
		v.t.Errorf("%s has a character that nobody can see: %q", a.Path, text[max(0, i-80):min(len(text), i+20)])
	}
	seen := map[string]bool{}
	for _, m := range ids.FindAllStringSubmatch(a.Body, -1) {
		if seen[m[1]] {
			v.t.Errorf("%s has the id %q twice", a.Path, m[1])
		}
		seen[m[1]] = true
	}
	method := map[string]string{}
	for _, m := range otherAction.FindAllStringSubmatch(a.Body, -1) {
		method[m[1]] = "POST" // a button that sends its form somewhere else
	}
	for _, tag := range formTag.FindAllString(a.Body, -1) {
		if m := hrefs.FindStringSubmatch(tag); m != nil && strings.Contains(tag, `method="post"`) {
			method[m[1]] = "POST"
		}
	}
	for _, m := range hrefs.FindAllStringSubmatch(a.Body, -1) {
		to := strings.ReplaceAll(m[1], "&amp;", "&")
		if strings.HasPrefix(to, "https://") || strings.HasPrefix(to, "http://") || to == "" {
			continue
		}
		if id, ok := strings.CutPrefix(to, "#"); ok {
			if !seen[id] {
				v.t.Errorf("%s has a link to #%s, which is not there", a.Path, id)
			}
			continue
		}
		if !strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "?") {
			v.t.Errorf("%s has the address %q", a.Path, to)
			continue
		}
		if strings.HasPrefix(to, "?") {
			continue
		}
		how := "GET"
		if method[m[1]] != "" {
			how = method[m[1]]
		}
		to, _, _ = strings.Cut(to, "#")
		r := httptest.NewRequest(how, to, nil)
		_, pattern := v.s.mux.Handler(r)
		if pattern == "" {
			v.t.Errorf("%s leads to %s %s, and there is no such route", a.Path, how, to)
		}
		// Nobody is sent to a page that says no.
		if i := slices.IndexFunc(v.s.routes, func(x Route) bool { return x.name() == pattern }); i >= 0 && v.who.Kind != "" && v.s.routes[i].Access.kind == accessRoles && !slices.ContainsFunc(v.s.routes[i].Access.roles, v.who.Roles.Has) {
			v.t.Errorf("%s offers %s %s to %s, whose role may not use it", a.Path, how, to, v.who.Name)
		}
	}
}

func findingID(flaw, machine string) string { return demo.ID("finding", flaw+"/"+machine) }

// samplePages are the pages that are built, with every state that an address
// can lead to. Whoever builds a page adds it here.
func samplePages() []string {
	long := demo.LongName
	return []string{
		"/", "/?by=tag", "/?by=owner",
		"/findings", "/findings?group=machine", "/findings?group=update", "/findings?group=none", "/findings?group=none&sort=due&order=asc",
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

func TestOverview(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/").has(t, 200, "16 findings are exposed on 14 of 41 machines.", "Start with the 4 that attackers are known to use. 6 machines were not checked, so the real number may be higher.",
		"4 known exploited", "All 16 updates", "legacy-billing-02", "Compare the two keys", "2 more machines were read less well than before.", "13 with an exposed finding", "Why the number moved in 7 days", "Scan all machines")
	v.as("l.costa") // a viewer reads everything and is offered no change
	v.get("/").hasNot(t, "Scan all machines", "New report")
	visit(t, demo.Options{Size: demo.Large}, "j.hale").get("/").has(t, 200, "54 findings are exposed on 50 of 500 machines.", "3,258 findings by version", "One mark is one machine", "38 of 500 machines not checked")
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/").has(t, 200, "1 of 3 machines is checked", "Your machines", "The chart starts tomorrow.")
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get("/").has(t, 200, "Nothing is known yet. Add the first machine.")
	visit(t, demo.Options{Stale: true}, "j.hale").get("/").has(t, 200, "The detection content is 9 days old.")
}

func TestFindingList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/findings").has(t, 200, "51 findings in 7 detections", "End of the list.")
	v.get("/findings?group=machine").has(t, 200, "51 findings on")
	v.get("/findings?tag=payments&owner=Web").has(t, 200, "0 findings match", "The tag payments has 3 machines")
	// An update closes several flaws, so each row names its flaw and its machine.
	if a := v.get("/findings?group=update").has(t, 200, "51 findings in"); !regexp.MustCompile(`(?s)<td class="name"><a class="main" href="[^"]+"><span class="clip"[^>]*><span class="mono">CVE-2024-6387</span>.{0,300}?<td data-l="Machine">`).MatchString(a.Body) {
		t.Error("a row in the list by update does not name its flaw")
	}
	v.get("/findings?verdict=nonsense").has(t, 400)
	v.get("/findings?cursor=nonsense&group=none").has(t, 400)

	// What stands under an exception is not counted as exposed in its group.
	id := regexp.MustCompile(`href="/findings/([a-z2-7]{26})`).FindStringSubmatch(v.get("/findings?group=none&detection=CVE-2024-6387&verdict=exposed&state=open&platform=debian+12").Body)[1]
	exposed := func() (n string) {
		m := regexp.MustCompile(`openssh</a>.*?Debian 12<.*?<b>(\d+) exposed</b>`).FindStringSubmatch(strings.ReplaceAll(v.get("/findings?group=update").Body, "\n", ""))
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
	total, err := demo.Services(large.w).Findings.Total(context.Background(), core.Principal{Kind: core.KindUser, UserID: "x", Roles: core.Roles{core.RoleViewer}}, core.FindingFilter{Query: "openssh", States: []core.FindingState{core.FindingOpen, core.FindingAccepted}})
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
	v.get(path).has(t, 200, "Resolved. A scan read the fixed version", "Before,", "Open for", "A fixed version is installed")
}

func TestSelection(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	x, y := findingID("CVE-2024-6387", "bastion-01"), findingID("CVE-2024-6387", "web-01")
	other := findingID("CVE-2021-3156", "legacy-billing-01")
	v.post("/findings/selection", url.Values{"do": {"accept"}, "finding": {x, y}}).has(t, 200, "Accept the risk of 2 findings?", "bastion-01", "web-01")
	// One reason cannot fit two flaws (decision U2).
	v.post("/findings/selection", url.Values{"do": {"accept"}, "finding": {x, other}}).has(t, 200, "Choose one", "CVE-2021-3156").hasNot(t, "Write a reason")
	v.post("/findings/selection", url.Values{"do": {"owner"}}).has(t, 200, "Nothing is selected.")
	v.post("/exceptions", url.Values{"do": {"accept"}, "finding": {x, y}, "why": {""}, "until": {""}}).has(t, 400, "The exception was not made. 2 fields need a look: the reason and the end date.")
	v.post("/exceptions", url.Values{"do": {"accept"}, "finding": {x, y}, "why": {"The port is closed from outside."}, "until": {"2027-03-01"}}).has(t, 200, "Findings")
	v.get("/findings/"+x).has(t, 200, "Risk accepted", "The port is closed from outside.")

	// A closed group stands for all of its findings.
	v.post("/findings/selection", url.Values{"do": {"owner"}, "group": {"detection:CVE-2021-23017"}, "list": {"state=open"}}).has(t, 200, "4 findings")
	v.post("/findings/change", url.Values{"do": {"owner"}, "finding": {y, other}, "owner": {"Night shift"}}).has(t, 200, "2 findings belong to Night shift now.")
	// All that match a filter.
	v.get("/findings/selection?owner=Night+shift&state=open").has(t, 200, "Change all 1 findings")
	v.as("l.costa")
	v.post("/findings/change", url.Values{"do": {"owner"}, "finding": {y}, "owner": {"x"}}).has(t, 403)
}

func TestFlash(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	// A cookie that somebody else wrote is text like any other, and a link in
	// it leads nowhere outside of the console.
	for _, value := range []string{"nonsense", "eyJMZWFkIjoiPHNjcmlwdD4ifQ"} {
		v.cookies["__Host-flash"] = value
		a := v.get("/")
		a.has(t, 200)
		v.checkPage(a)
	}
}

func TestNavigationFollowsTheRoutes(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	nav := func() string {
		body := v.get("/findings").Body
		return body[strings.Index(body, "<nav"):strings.Index(body, "<main")]
	}
	viewer := nav()
	v.as("m.okafor")
	admin := nav() + v.get("/settings/users").Body
	for _, path := range []string{"/settings/users", "/settings/audit"} {
		if strings.Contains(viewer, `href="`+path+`"`) || !strings.Contains(admin, `href="`+path+`"`) && !strings.Contains(v.get(path).Body, "not built") {
			t.Errorf("%s: a viewer must not be offered it, an admin must", path)
		}
	}
	if !strings.Contains(viewer, `aria-current="page"`) {
		t.Error("the page is not marked in the navigation")
	}
	// A page that does not exist has the navigation too, and the search.
	v.get("/nothing/here").has(t, 404, "There is no page at this address.", "Look for it", "Overview")
	v.as("")
	v.get("/nothing/here").has(t, 404, "There is no page at this address.").hasNot(t, "Detections")
}

func TestLiveRequestsOfAPage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	path := "/findings/" + findingID("CVE-2024-6387", demo.LongName)
	auth := &watchAuth{Auth: v.s.opts.Services.Auth}
	v.s.opts.Services.Auth = auth
	v.get(path)
	v.send("GET", path, nil, map[string]string{"Provaset-Live": "1"})
	if !slices.Equal(auth.extended, []bool{true, false}) {
		t.Errorf("sessions were extended %v, a request that a page makes on its own must not do that", auth.extended)
	}
	// A form with that header is still a form.
	v.send("POST", path, strings.NewReader("work=none"), map[string]string{"Provaset-Live": "1", "Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
	if !auth.extended[len(auth.extended)-1] {
		t.Error("a form with the header of a live request did not extend the session")
	}
}

type watchAuth struct {
	core.Auth
	extended []bool
}

func (a *watchAuth) Session(ctx context.Context, value string, c core.Client, extend bool) (core.Principal, error) {
	a.extended = append(a.extended, extend)
	return a.Auth.Session(ctx, value, c, extend)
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

func TestFilters(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/findings/save-filter?owner=Data&kev=true").has(t, 200, "Save this filter", "Known exploited", "Everybody")
	v.post("/filters", url.Values{"name": {""}, "query": {"owner=Data&kev=true"}}).has(t, 400, "The filter was not saved. 1 field needs a look: the name.")
	v.post("/filters", url.Values{"name": {"Data, exploited"}, "query": {"owner=Data&kev=true"}, "overview": {"yes"}}).has(t, 200, "The filter Data, exploited is saved.")
	v.get("/").has(t, 200, "Data, exploited")
	v.as("l.costa")
	v.get("/").hasNot(t, "Data, exploited")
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

// instead gives a page another finding than the sample has.
type instead struct {
	core.Findings
	change func(d *core.FindingDetail)
}

func (i instead) Get(ctx context.Context, p core.Principal, id string) (core.FindingDetail, error) {
	d, err := i.Findings.Get(ctx, p, id)
	if err == nil {
		r := *d.Result
		d.Result, d.Detection = &r, nil
		i.change(&d)
		f := &d.Finding
		f.Fix, f.Origin = core.FixOf(d.Result, false), core.OriginFeed
		f.DetectionID, f.Package, f.InstalledVersion, f.FixedVersion, f.Verdict = d.Result.ID, d.Result.Package, d.Result.InstalledVersion, d.Result.FixedVersion, d.Result.Verdict
	}
	return d, err
}

// A program outside of packages, a device and Windows have findings without a row of a
// package, and the page of one has to stand all the same.
func TestPageOfAFindingAboutAProgram(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	program := func(d *core.FindingDetail) {
		*d.Result = model.Finding{ID: "CVE-2099-0002", Kind: model.FindingRows, Title: "A flaw in Confluence", Verdict: model.VerdictExposed, Basis: model.BasisVersion, Package: "confluence", InstalledVersion: "8.5.1", FixedVersion: "8.5.2",
			Affected: []model.AffectedPackage{{Source: "confluence", Ecosystem: "program", Package: "confluence", InstalledVersion: "8.5.1", FixedVersion: "8.5.2", Place: "/opt/atlassian/confluence"}},
			Origin:   &model.RowOrigin{Row: &model.Row{Ecosystem: "program", Distro: "maker-atlassian", Release: model.ReleaseAll, Package: "confluence"}}}
	}
	for name, c := range map[string]struct {
		change func(d *core.FindingDetail)
		has    []string
		not    []string
	}{
		"with a repair": {program, []string{"Install confluence", "8.5.2"}, []string{"apt-get"}},
		"a repair of Extended LTS": {func(d *core.FindingDetail) {
			row := &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "11", Package: "php7.4", PackageKind: model.PackageSource, Fixed: "7.4.33-1+deb11u13", Source: model.RowSource{Name: "debian-elts"}}
			*d.Result = model.Finding{ID: "CVE-2099-0003", Kind: model.FindingRows, Title: "A flaw in php7.4", Verdict: model.VerdictExposed, Basis: model.BasisVersion, Package: "php7.4-cli", InstalledVersion: "7.4.33-1+deb11u5", FixedVersion: row.Fixed, MatchedRow: row,
				Affected: []model.AffectedPackage{{Source: "php7.4", Package: "php7.4-cli", InstalledVersion: "7.4.33-1+deb11u5", FixedVersion: row.Fixed}}, Origin: &model.RowOrigin{Row: row}}
		}, []string{"Install php7.4", "only the repository of Freexian has it", "Debian 11 had ended"}, nil},
		"an unknown version": {func(d *core.FindingDetail) {
			program(d)
			d.Result.Verdict, d.Result.Basis, d.Result.FixedVersion, d.Result.Affected = model.VerdictVersionUnknown, model.BasisUndetermined, "", nil
			d.Result.Notes = []string{"confluence in /opt/atlassian/confluence: the data of Provaset has no statement about this version. That does not mean that it is fine"}
		}, []string{"Nothing is known about this version.", "has no statement about this version"}, []string{"Ask who built it"}},
		"a program without support": {func(d *core.FindingDetail) {
			*d.Result = model.Finding{ID: "PROGRAM-EOL-example-player", Kind: model.FindingPlatform, Title: "Example Player has had no security fixes since 2020-12-31", Verdict: model.VerdictExposed, Basis: model.BasisRetired,
				Notes: []string{"Its maker publishes no repairs any more. Flaws that are found now stay open. Replace it."}, Origin: &model.RowOrigin{Row: &model.Row{Distro: "example-player", Release: model.ReleaseAll}}}
		}, []string{"This program gets no security fixes any more.", "Replace it, remove it"}, []string{"This release", "Move to a release"}},
	} {
		v.s.opts.Services.Findings = instead{demo.Services(v.w).Findings, c.change}
		v.get("/findings/"+findingID("CVE-2024-6387", "bastion-02")).has(t, 200, c.has...).hasNot(t, c.not...)
		if t.Failed() {
			t.Fatal(name)
		}
	}
}
