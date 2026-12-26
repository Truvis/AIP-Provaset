package web

import (
	"bytes"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// TestStaticIsTheDesign makes sure that the console looks like the approved
// pages: its style sheets, fonts and icons are the files of design/, byte for
// byte. What only the running console needs stands in static/console.
func TestStaticIsTheDesign(t *testing.T) {
	read := func(name string) []byte {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	design := filepath.Join("..", "..", "..", "design")
	files := []string{"app.css", "themes.css", "icons/all.svg", "icons/logo.svg"}
	fonts, err := filepath.Glob(filepath.Join(design, "fonts", "*"))
	if err != nil || len(fonts) < 6 {
		t.Fatal("too few fonts and licences in the design", len(fonts), err)
	}
	for _, f := range fonts {
		files = append(files, "fonts/"+filepath.Base(f))
	}
	for _, f := range files {
		if !bytes.Equal(read(filepath.Join(design, f)), read(filepath.Join("static", f))) {
			t.Errorf("static/%s is another file than design/%s. Change the design first, build it, and copy the file", f, f)
		}
	}
	here, _ := filepath.Glob("static/fonts/*")
	if len(here) != len(fonts) {
		t.Errorf("static/fonts has %d files, the design %d", len(here), len(fonts))
	}
	// Every font of the style sheet is there, at an address that can be kept.
	served := visit(t, demo.Options{Size: demo.Empty}, "")
	for _, m := range regexp.MustCompile(`url\("?([^")]+)"?\)`).FindAllStringSubmatch(served.get("/static/app.css").Body, -1) {
		if strings.HasPrefix(m[1], "#") {
			continue // a pattern of the page itself
		}
		if a := served.get("/static/" + m[1]); a.Status != 200 || !strings.Contains(a.Header.Get("Cache-Control"), "immutable") {
			t.Errorf("%s: status %d, %q", m[1], a.Status, a.Header.Get("Cache-Control"))
		}
	}
	// The pieces of the console are served as one file and not one by one.
	if a := served.get("/static/app.js"); a.Status != 200 || !strings.HasPrefix(a.Body, "/* Provaset console.") || !strings.Contains(a.Body, "data-keep") {
		t.Errorf("app.js: %d %.60s", a.Status, a.Body)
	}
	served.get("/static/script/00_base.js").has(t, 404)
	// No colour is written outside of the themes.
	if m := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl`).FindString(served.get("/static/console.css").Body); m != "" {
		t.Errorf("the style sheet of the console has a colour of its own: %s", m)
	}
}

// Every class that a template names is one of the style sheets. A class that is
// left over from the first design would do nothing, and nobody would see it.
func TestTemplatesUseTheDesign(t *testing.T) {
	served := visit(t, demo.Options{Size: demo.Empty}, "")
	known := map[string]bool{}
	for _, m := range regexp.MustCompile(`\.([a-zA-Z][\w-]*)`).FindAllStringSubmatch(served.get("/static/app.css").Body+served.get("/static/console.css").Body, -1) {
		known[m[1]] = true
	}
	for _, name := range []string{"src", "att-none", "me", "k"} { // words that the design has without a rule of their own
		known[name] = true
	}
	files, _ := filepath.Glob("templates/*/*.html")
	pages, _ := filepath.Glob("templates/*/*/*.html")
	action := regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	for _, f := range append(files, pages...) {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`\sclass="((?:\{\{.*?\}\}|[^"])*)"`).FindAllStringSubmatch(string(data), -1) {
			for _, c := range strings.Fields(action.ReplaceAllString(m[1], " ")) {
				if !known[c] && !strings.HasSuffix(c, "-") {
					t.Errorf("%s: no style sheet has the class %q", f, c)
				}
			}
		}
	}
}

func TestForm(t *testing.T) {
	f := NewForm(url.Values{"why": {" a text "}, "until": {"x"}})
	f.Name("why", "reason", "the reason")
	f.Name("until", "expires_at", "the end date")
	f.Name("until", "expires_at", "the end date") // naming it again changes nothing
	if f.Refuse(nil) || f.Refuse(core.NotFoundf("gone")) || f.Refused {
		t.Error("only an input can be refused")
	}
	var p core.Problems
	f.Date("until", &p, "expires_at")
	p.Addf("scope", "No field of the page has this problem.")
	p.Addf("expires_at", "A second problem of the same field.")
	if !f.Refuse(p.Err()) || !f.Refused {
		t.Fatal("the problems were not taken")
	}
	if got := f.Summary(); !slices.Equal(got, []SummaryLine{{ID: "until", Name: "the end date", Last: true}}) {
		t.Errorf("summary %+v", got)
	}
	if got := f.General(); !slices.Equal(got, []string{"No field of the page has this problem."}) {
		t.Errorf("general %q", got)
	}
	x := f.Field(Field{ID: "until", Label: "Until", Type: "date"})
	if x.Value != "x" || !strings.HasPrefix(x.Error, "Give a date") || x.Name != "until" {
		t.Errorf("field %+v", x)
	}
	if f.Get("why") != "a text" || f.Field(Field{ID: "why"}).Value != " a text " {
		t.Error("what was typed must come back as it was, and is read without space around it")
	}
	if !f.Choice("kind", "risk", "", "", true).On || f.Choice("kind", "alarm", "", "", false).On {
		t.Error("the first choice is on when nothing was chosen")
	}
	if e := errors.New("disk"); f.Refuse(core.Internal(e)) {
		t.Error("a failure inside was taken as a mistake in the form")
	}
}

func TestVersions(t *testing.T) {
	// What differs is strong, and a part of a number is never cut.
	for _, x := range [][6]string{
		{"1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u5", "1:9.2p1-2+deb12u", "2", "1:9.2p1-2+deb12u", "5"},
		{"2.34-60.el9", "2.34-60.el9_2.7", "2.34-60.el9", "", "2.34-60.el9", "_2.7"},
		{"1.18.0", "1.20.1", "1.", "18.0", "1.", "20.1"},
	} {
		v := newVersions(x[0], x[1])
		got := [4]string{v.Installed.Same, v.Installed.Rest, v.Fixed.Same, v.Fixed.Rest}
		if got != [4]string{x[2], x[3], x[4], x[5]} {
			t.Errorf("%s and %s are cut into %q", x[0], x[1], got)
		}
	}
}

func TestWordsForDates(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	now := at("2026-12-25 07:40")
	for _, x := range []struct{ got, want string }{
		{moment(now, at("2026-12-25 05:12")), "today, 05:12"}, {moment(now, at("2026-12-24 23:59")), "24 Dec, 23:59"},
		{day(now, at("2026-12-16 01:00")), "16 Dec"}, {day(now, at("2027-01-02 00:00")), "2 Jan 2027"}, {longDay(at("2027-01-02 00:00")), "2 January 2027"},
		{dueAt(now, at("2026-12-17 00:00"), false).Late, "8 days late"}, {dueAt(now, at("2026-12-25 00:00"), false).In, "today"}, {dueAt(now, at("2026-12-26 00:00"), false).In, "in 1 day"},
		{count(1, "finding", "findings"), "1 finding"}, {count(3435, "finding", "findings"), "3,435 findings"},
	} {
		if x.got != x.want {
			t.Errorf("got %q, want %q", x.got, x.want)
		}
	}
}

func TestTrendScale(t *testing.T) {
	for highest, want := range map[int]int{0: 4, 3: 4, 4: 10, 17: 20, 57: 60, 81: 100, 400: 600, 3258: 4000} {
		if got := scaleFor(highest); got != want {
			t.Errorf("the axis for %d ends at %d, want %d", highest, got, want)
		}
	}
}

func TestFleet(t *testing.T) {
	m := func(name, owner string, checked bool, verdicts ...model.Verdict) core.MachineMark {
		x := core.MachineMark{Machine: core.MachineRef{ID: name, Name: name}, Owner: owner, Checked: checked}
		for i, v := range verdicts {
			x.Packages = append(x.Packages, core.PackageMark{Package: string(rune('a' + i)), Verdict: v})
		}
		return x
	}
	f := newFleet([]core.MachineMark{m("b", "Web", true, model.VerdictAffectedNotExposed), m("a", "Web", true, model.VerdictExposed), m("c", "", true), m("d", "Web", false, model.VerdictExposed)}, "")
	var got []string
	for _, r := range f.Rows {
		for _, x := range r.Ticks {
			name, _, _ := strings.Cut(x.Title, "|")
			got = append(got, r.Name+": "+name+" "+x.Class)
		}
	}
	for _, k := range f.Key {
		got = append(got, k.Text+" "+itoa(k.N))
	}
	want := []string{"Web: a x", "Web: b u", "Web: d n", "No owner: c o", "Exposed 1", "Other open findings 1", "Nothing open 1", "Not checked, 1 exposed before 1"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestLook(t *testing.T) {
	html := regexp.MustCompile(`<html [^>]*>`)
	v := visit(t, demo.Options{}, "j.hale")
	own := html.FindString(v.get("/machines").Body)
	if !strings.Contains(own, `data-palette="`) {
		t.Fatalf("the page does not say how it looks: %s", own)
	}
	// The choice of the menu is kept with the account and comes back to the page.
	a := v.send("POST", "/account/appearance", strings.NewReader("palette=kiln&mode=dark&density=compact&next=/machines?tag=web"), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
	if a.Status != 303 || a.Header.Get("Location") != "/machines?tag=web" {
		t.Errorf("the menu leads to %d %q", a.Status, a.Header.Get("Location"))
	}
	if got := html.FindString(v.get("/findings").Body); got != `<html lang="en" data-palette="kiln" data-theme="dark" data-density="compact">` {
		t.Errorf("after the choice: %s", got)
	}
	// The script asks for no page.
	if a := v.send("POST", "/account/appearance", strings.NewReader("mode=system"), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin", "Provaset-Live": "1"}); a.Status != 204 {
		t.Errorf("the script gets %d", a.Status)
	}
	if got := html.FindString(v.get("/findings").Body); got != `<html lang="en" data-palette="kiln" data-density="compact">` {
		t.Errorf("as the system: %s", got)
	}
	v.post("/account/appearance", url.Values{"palette": {"pink"}}).has(t, 400)
	v.post("/account/appearance", url.Values{"palette": {"kiln"}, "next": {"https://evil.example/"}}).has(t, 200, "Saved.")
	// Somebody else has a look of their own, and before the sign-in a cookie has it.
	v.as("l.costa")
	if got := html.FindString(v.get("/findings").Body); strings.Contains(got, "kiln") {
		t.Errorf("another person sees %s", got)
	}
	v.as("")
	v.cookies[LookCookie] = "spruce.dark.compact"
	if got := html.FindString(v.get("/login").Body); got != `<html lang="en" data-palette="spruce" data-theme="dark" data-density="compact">` {
		t.Errorf("before the sign-in: %s", got)
	}
	v.cookies[LookCookie] = `"><script>.x.y`
	if got := html.FindString(v.get("/login").Body); strings.Contains(got, "script") || !strings.Contains(got, `data-palette="`) {
		t.Errorf("a cookie that nobody wrote gives %s", got)
	}
}

// The script asks for a finding to show it beside its list. It gets the content
// alone, with the parts that it puts into the drawer.
func TestPartOfAPage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	path := "/findings/" + findingID("CVE-2024-6387", demo.LongName)
	a := v.send("GET", path, nil, map[string]string{"X-Part": "drawer"})
	a.has(t, 200, "Every link holds.")
	if strings.Contains(a.Body, "<nav class=\"rail\"") || strings.Count(a.Body, "data-part") != 3 || !strings.Contains(a.Body, `<symbol id="i-v-exposed"`) {
		t.Errorf("the part has the frame, or lacks its parts or icons:\n%.600s", a.Body)
	}
	if whole := v.get(path); len(whole.Body) < len(a.Body)+2000 {
		t.Error("the page is not longer than its part")
	}
}

func TestIcons(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	body := v.get("/findings").Body
	have := map[string]bool{}
	for _, m := range regexp.MustCompile(`<symbol id="i-([\w-]+)"`).FindAllStringSubmatch(body, -1) {
		if have[m[1]] {
			t.Errorf("the icon %s is on the page twice", m[1])
		}
		have[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`href="#i-([\w-]+)"`).FindAllStringSubmatch(body, -1) {
		if !have[m[1]] {
			t.Errorf("the page points to the icon %s and does not carry it", m[1])
		}
	}
	if have["stop"] && have["globe"] || len(have) < 10 {
		t.Errorf("the page carries %d icons, it should carry those that it uses", len(have))
	}
	if _, err := v.s.icons.name("nonsense"); err == nil {
		t.Error("a name without an icon is no mistake")
	}
}

// TestPinnedViews: what somebody has pinned stands in the navigation with its
// number, for that person alone, and a view of a page that is not built does not.
func TestPinnedViews(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	pinned := regexp.MustCompile(`(?s)<div class="pins">.*?</div>`)
	text := func() string { // main is not where it stands
		return strings.TrimSpace(spaces.ReplaceAllString(tagsOf.ReplaceAllString(pinned.FindString(v.get("/machines").Body), " "), " "))
	}
	if got := text(); got != "" {
		t.Errorf("nobody has pinned %q", got)
	}
	if a := v.json("POST", "/api/v1/views/pins", `{"pins":[{"standard":"used-no-owner"},{"standard":"internet-exposed"},{"standard":"still-there"}]}`, nil); a.Status != 200 {
		t.Fatalf("pinning: %d %s", a.Status, a.Body)
	}
	v.checkPage(v.get("/machines"))
	if got := text(); !strings.HasPrefix(got, "Pinned views Attackers use it, no owner 2 On the internet, exposed 6") {
		t.Errorf("the navigation has %q", got)
	}
	built := slices.ContainsFunc(newServer(t, func(o *Options) { o.override = nil }).Routes(), func(r Route) bool { return r.name() == "GET /tasks" && r.Handler != nil })
	if strings.Contains(text(), "Reported as fixed, still there") != built {
		t.Errorf("the page of the tasks is built: %v, and its view in the navigation is not the same", built)
	}
	v.as("l.costa")
	if got := text(); got != "" {
		t.Errorf("another person sees %q", got)
	}
}
