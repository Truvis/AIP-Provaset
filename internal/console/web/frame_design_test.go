package web

import (
	"io/fs"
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
)

// The frame of design A: five areas and the settings, the search, the scans that run with the
// way to stop them, and the bands.

// sideOf is the navigation of a page.
func sideOf(a answer) string {
	_, rest, _ := strings.Cut(a.Body, `<nav aria-label="Main">`)
	nav, _, _ := strings.Cut(rest, "</aside>")
	return nav
}

func TestFrame(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	here := regexp.MustCompile(`<a href="([^"]+)" aria-current="page"`)
	outside := regexp.MustCompile(`(?s)<(?:div class="tabs parts"|div class="old"|div class="seg mla links").*`) // old content has marks of its own
	for path, want := range map[string][]string{
		"/": {"/"}, "/search?q=x": nil, "/machines": {"/machines"}, "/machines/" + machineOf("web-01"): {"/machines"}, "/vulnerabilities": {"/vulnerabilities"}, "/cve/CVE-2024-6387": {"/vulnerabilities"}, "/scans": {"/scans"}, "/stop": {"/scans"}, "/scans/plans": {"/scans"},
		"/reports": {"/reports"}, "/account": {"/account"}, "/settings/users": {"/settings", "/settings/users"}, "/settings/teams": {"/settings", "/settings/users"}, "/settings/logins/refused": {"/settings"}, "/settings/content/checks": {"/settings"},
		"/settings/reports/brands": {"/settings", "/settings/reports/brands"}, "/settings": {"/settings", "/settings/discovery"}, "/settings/logs?of=console": {"/settings", "/settings/logs"}, "/settings/audit": {"/settings", "/settings/audit"},
	} {
		a := v.get(path).has(t, 200)
		var got []string
		for _, m := range here.FindAllStringSubmatch(outside.ReplaceAllString(a.Body, ""), -1) {
			got = append(got, m[1])
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v is marked, want %v", path, got, want)
		}
		v.checkPage(a)
	}
	// There is no sixth area, and nobody is offered a page that says no.
	for who, want := range map[string]int{"m.okafor": 12, "j.hale": 5, "l.costa": 2, "audit-2026": 3} {
		v.as(who)
		if n := strings.Count(sideOf(v.get("/")), `<span class="t">`); n != 6 {
			t.Errorf("%s has %d entries, want five areas and the settings", who, n)
		}
		a := v.get("/settings").has(t, 200)
		_, nav, _ := strings.Cut(a.Body, `<nav aria-label="Settings">`)
		nav, _, _ = strings.Cut(nav, "</nav>")
		if n := strings.Count(nav, "<a "); n < 1 || who == "m.okafor" && n != want {
			t.Errorf("%s has %d pages of the settings", who, n)
		}
	}
}

// Old pages say in a method to which page they belong. Each of these addresses has its entry.
func TestEveryPlaceHasAnEntry(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	place, n := regexp.MustCompile(`Place\(\) string \{(?s:.*?)\n\}|Place\(\) string \{[^\n]*\}`), 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range place.FindAll(data, -1) {
			for _, x := range regexp.MustCompile(`return "(/[^"?]*)`).FindAllSubmatch(m, -1) {
				_, area := entryOf(areas, string(x[1]))
				_, page := entryOf(settings, string(x[1]))
				if n++; area+page == 0 && !strings.HasPrefix(string(x[1]), "/account") && string(x[1]) != "/reauth" {
					t.Errorf("%s: a page at %s has no entry in the navigation", file, x[1])
				}
			}
		}
	}
	if n < 10 {
		t.Errorf("%d places", n)
	}
}

// "Stop" stands beside "Scans 62%" on every page while a scan runs, for who may stop, and on no
// page when none does (DECISIONS 3 of design A).
func TestStopWhileAScanRuns(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.One, Pace: time.Hour}, "j.hale")
	for _, path := range []string{"/", "/vulnerabilities", "/machines", "/settings"} {
		if a := v.get(path); strings.Contains(a.Body, "stop-b") || strings.Contains(a.Body, "data-live-scans") {
			t.Errorf("%s: nothing runs, and the page offers to stop it", path)
		}
	}
	v.post(vulnHref(kernelKey)+"/check", nil).has(t, 200, "Scanning log-01")
	for _, path := range []string{"/", "/vulnerabilities", "/machines", "/settings", "/account", vulnHref(kernelKey)} {
		a := v.get(path).has(t, 200, "% done", "Stop all scans")
		if n := strings.Count(a.Body, `<a class="stop-b" href="/stop">`); n != 2 { // beside the entry, and on top on a phone
			t.Errorf("%s: %d ways to stop", path, n)
		}
	}
	v.as("l.costa")
	a := v.get("/").has(t, 200, "% done")
	if strings.Contains(a.Body, "stop-b") {
		t.Error("a viewer is offered to stop the scans")
	}
	// The stop holds: everybody reads it on every page, and nothing offers to stop once more.
	v.as("j.hale")
	v.post("/stop", url.Values{"reason": {"storage alarm"}}).has(t, 200)
	for _, who := range []string{"j.hale", "l.costa"} {
		v.as(who)
		for _, path := range []string{"/", "/vulnerabilities", "/machines", "/settings", "/reports"} {
			a := v.get(path).has(t, 200, "All scans are stopped", "J. Hale")
			if link := strings.Contains(a.Body, `<a class="btn" href="/stop">Go on</a>`); link != (who == "j.hale") {
				t.Errorf("%s as %s: the way to go on is there: %v", path, who, link)
			}
		}
	}
}

// Content that is old makes every number doubtful, so every page says it.
func TestBands(t *testing.T) {
	v := visit(t, demo.Options{Stale: true}, "j.hale")
	for _, path := range []string{"/", "/vulnerabilities", "/machines"} {
		v.get(path).has(t, 200, "The detection content is 9 days old", "Get new content")
	}
	now := demo.Now
	if b := stateBands(&core.DataState{Machines: 3}, now); len(b) != 1 || b[0].Href != "/settings/content" {
		t.Errorf("without content: %+v", b)
	}
	if b := stateBands(&core.DataState{Machines: 3, ContentVersion: 4, ContentAt: now}, now); len(b) != 0 {
		t.Errorf("all is well, and a band says %+v", b)
	}
	if b := stoppedBand(&core.Stop{Since: now, Unstored: true, Reason: "x"}, now, false); !strings.Contains(b.Text, "a restart would lift it") || b.Href != "" {
		t.Errorf("%+v", b)
	}
}

// What a page of before the design has keeps its own style, and the new ones do not load it.
func TestTwoStyles(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	for path, old := range map[string]bool{"/": false, "/vulnerabilities": false, "/search?q=x": false, "/machines": false, "/scans": false, "/settings": false, "/settings/users": false, "/account": false, "/login": false} {
		a := v.get(path)
		if has := strings.Contains(a.Body, "/static/old.css"); has != old || strings.Contains(a.Body, `<div class="old"`) != old {
			t.Errorf("%s loads the old style: %v", path, has)
		}
	}
	beside, err := v.s.asset(besideOld)
	if err != nil {
		t.Fatal(err)
	}
	css := v.send("GET", beside, nil, nil).Body
	if strings.Contains(css[strings.Index(css, "to (.old)"):], ":root") || !strings.Contains(css, ":scope[data-theme=dark]") || !strings.Contains(css, ":scope[data-theme=system]") {
		t.Error("a selector of the root stands in the scope, where it matches nothing")
	}
	if n := strings.Count(css, "{") - strings.Count(css, "}"); n != 0 {
		t.Errorf("%d braces are open", n)
	}
}

// An entry of the settings with several pages leads to each of them, as long as they have
// their old content: no other page does.
func TestPartsOfASetting(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	for _, e := range settings {
		for _, part := range e.parts {
			if !v.s.mayOpen(v.who, part.Href) {
				continue
			}
			a := v.get(part.Href).has(t, 200)
			if !strings.Contains(a.Body, `class="old"`) {
				continue // it is built: the page itself has the way to what belongs to it
			}
			if want := `<a href="` + part.Href + `" aria-current="page">` + part.Text + `</a>`; !strings.Contains(a.Body, want) {
				t.Errorf("%s does not say where it is: no %s", part.Href, want)
			}
			for _, x := range e.parts {
				if got := strings.Contains(a.Body, `<a href="`+x.Href+`"`); got != v.s.mayOpen(v.who, x.Href) {
					t.Errorf("%s: a way to %s: %v", part.Href, x.Href, got)
				}
			}
		}
	}
}

// What a style hides as soon as there is a script needs a script that shows it again. A rule
// for a class alone hides the same class on pages that no such script knows: the buttons that
// approve host keys were gone in this way.
func TestHiddenByAScriptIsNamed(t *testing.T) {
	css, err := fs.Glob(staticFiles, "static/console/*.css")
	if err != nil || len(css) == 0 {
		t.Fatal(css, err)
	}
	rule := regexp.MustCompile(`(?:^|[}\s,])\.on\s([^,{}]+)\{[^}]*display:none`)
	for _, file := range css {
		text, err := staticFiles.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range rule.FindAllStringSubmatch(string(text), -1) {
			if !strings.Contains(m[1], "[data-") {
				t.Errorf("%s hides %s everywhere, and no script knows it by a data attribute", file, m[1])
			}
		}
	}
	v := visit(t, demo.Options{}, "m.okafor")
	if a := v.get("/settings/logins/host-keys").has(t, 200, "Approve the chosen ones"); strings.Contains(a.Body, "data-pickbar") {
		t.Error("the buttons for host keys wait for a script that only the list of machines has")
	}
}

// A class that no style sheet has is a mistake in writing, or something that was taken away in
// one place and not in the other.
func TestClassesHaveAStyle(t *testing.T) {
	css, err := fs.Glob(staticFiles, "static/console/*.css")
	if err != nil || len(css) == 0 {
		t.Fatal("no style", err)
	}
	known := map[string]bool{}
	for _, name := range css {
		data, err := fs.ReadFile(staticFiles, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`\.([a-zA-Z][\w-]*)`).FindAllSubmatch(data, -1) {
			known[string(m[1])] = true
		}
	}
	// Names of columns, of tables and for the script, without a look of their own.
	for _, name := range []string{"old", "interim", "hp", "c-x", "c-att", "c-sc", "t-cve", "t-risk", "t-run", "all-m", "count",
		"wall", "nets", "for", "hand", "t-key", "t-log", "t-ref", "t-less", "t-found", "t-to", "t-sent", "t-tok", "t-team", "t-link", "t-imp", "t-kind", "t-kept", "t-wf", "t-plat", "t-cm", "t-fix", "t-gap", "t-test"} {
		known[name] = true
	}
	for _, pattern := range []string{"templates/frame/*.html", "templates/parts/*.html", "templates/areas/*/*.html"} {
		files, err := fs.Glob(templateFiles, pattern)
		if err != nil || len(files) == 0 {
			t.Fatal(pattern, err)
		}
		for _, name := range files {
			data, err := fs.ReadFile(templateFiles, name)
			if err != nil {
				t.Fatal(err)
			}
			// What an action writes is not known here: a word with one in it is left out.
			data = regexp.MustCompile(`\{\{[^}]*\}\}`).ReplaceAll(data, []byte("\x00"))
			for _, m := range regexp.MustCompile(`class="([^"]*)"`).FindAllSubmatch(data, -1) {
				plain := regexp.MustCompile(`\S*\x00\S*`).ReplaceAllString(string(m[1]), " ")
				for _, class := range strings.Fields(plain) {
					if !known[class] {
						t.Errorf("%s has the class %q, which has no style", name, class)
					}
				}
			}
		}
	}
}
