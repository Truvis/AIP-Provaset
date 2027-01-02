package web

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// TestOwnLook: a person chooses the own look in the account, and goes back to that of everybody.
func TestOwnLook(t *testing.T) {
	v := visit(t, demo.Options{}, "r.lindqvist")
	a := v.get("/account").has(t, 200, "Appearance", "Light or dark", "High contrast", "Compact")
	form := formOn(a, "/account/appearance")
	form.Set("palette", "kiln")
	form.Set("density", "compact")
	a = v.post("/account/appearance", form).has(t, 200)
	if !strings.Contains(a.Body, `data-accent="petrol"`) || !strings.Contains(a.Body, `data-density="compact"`) {
		t.Error("the choice is not on the next page")
	}
	form.Set("do", "usual")
	a = v.post("/account/appearance", form).has(t, 200)
	if !strings.Contains(a.Body, `data-accent="blue"`) || strings.Contains(a.Body, `data-density="compact"`) {
		t.Error("the look is not that of everybody again")
	}
}

// TestLookOfTheOrganisation: a colour is shown before it is stored, and the choice of the people
// can be taken away.
func TestLookOfTheOrganisation(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	form := formOn(v.get("/settings/appearance"), "/settings/appearance")
	form.Set("ocol", "#0b7a4b")
	form.Set("do", "show")
	a := v.post("/settings/appearance", form).has(t, 200, "Nothing is saved yet")
	v.checkPage(a)
	sheet := a.href(t, "/settings/appearance/colour/")
	if css := v.get(sheet); css.Status != 200 || !strings.Contains(css.Body, `[data-palette="org"]`) || !strings.HasPrefix(css.Header.Get("Content-Type"), "text/css") {
		t.Errorf("the style sheet of the preview: %d %s", css.Status, css.Header.Get("Content-Type"))
	}
	v.get("/settings/appearance/colour/x.css").has(t, 404)
	form.Set("ocol", "green")
	v.post("/settings/appearance", form).has(t, 400)
	form.Set("do", "save")
	v.post("/settings/appearance", form).has(t, 400)
	form.Set("ocol", "#0b7a4b")
	form.Set("palette", "org")
	form.Set("oname", "Harbour town")
	form.Del("may")
	v.post("/settings/appearance", form).has(t, 200, "Harbour town")
	v.as("j.hale")
	v.get("/account").has(t, 200, "An administrator has chosen the colour for everybody").hasNot(t, "Forest", "Petrol")
	v.get("/settings/appearance").has(t, 403)
	v.post("/settings/appearance", form).has(t, 403)
	v.get(sheet).has(t, 403)
	// Without the colour the theme goes too.
	v.as("m.okafor")
	form.Set("seen", v.get("/settings/appearance").value(t, "seen")) // the page is opened again
	form.Set("ocol", "")
	form.Set("may", "1")
	if a = v.post("/settings/appearance", form).has(t, 200); strings.Contains(a.Body, `value="org"`) {
		t.Error("a colour that is gone can be chosen")
	}
}

// TestWallSaysWhatIsNotDecided: a zero beside "Used in attacks" would say that nothing here is used
// in attacks, also when nobody can tell.
func TestWallSaysWhatIsNotDecided(t *testing.T) {
	fix := func(n core.VulnNumbers, missing string) core.WallScreen {
		return core.WallScreen{Figures: &core.FiguresBlock{Machines: 18}, ToFix: &core.WallToFix{VulnNumbers: n, Missing: missing}}
	}
	if got := newWallPage(fix(core.VulnNumbers{ToFix: 4}, "The lists are not there."), demo.Now); got.Attacked != "?" {
		t.Errorf("without the lists about attacks the screen says %q", got.Attacked)
	}
	if got := newWallPage(fix(core.VulnNumbers{ToFix: 4}, ""), demo.Now); got.Attacked != "0" {
		t.Errorf("with the lists it says %q", got.Attacked)
	}
}

// TestWallAfterARefusedLogin: a scan that fails, or one of ten days ago, hides nothing that was
// found before. The screen says "No machine was scanned yet" only when that is so.
func TestWallAfterARefusedLogin(t *testing.T) {
	now := demo.Now
	screen := func(f core.FiguresBlock, n core.VulnNumbers) wallPage {
		return newWallPage(core.WallScreen{State: core.DataState{ContentVersion: 42, LastScanAt: f.LastReadAt}, Figures: &f, ToFix: &core.WallToFix{VulnNumbers: n}}, now)
	}
	found := core.VulnNumbers{ToFix: 22}
	for name, x := range map[string]struct {
		page   wallPage
		unseen string
		doubt  string
	}{
		"a refused login":    {screen(core.FiguresBlock{Machines: 1, NotChecked: core.Figure{Now: 1}, LastReadAt: now.Add(-time.Hour)}, found), "", "No machine has a current scan. The last good one was today, 06:40 UTC"},
		"ten days ago":       {screen(core.FiguresBlock{Machines: 1, NotChecked: core.Figure{Now: 1}, LastReadAt: now.AddDate(0, 0, -10)}, found), "", "No machine has a current scan. The last good one was 15 Dec, 07:40 UTC"},
		"all are paused":     {screen(core.FiguresBlock{Paused: 1}, found), "", "All machines are paused. The numbers are from their last scans"},
		"paused and unseen":  {screen(core.FiguresBlock{Paused: 1}, core.VulnNumbers{}), "All machines are paused", ""},
		"nobody has scanned": {screen(core.FiguresBlock{Machines: 2, NotChecked: core.Figure{Now: 2}}, core.VulnNumbers{}), "No machine was scanned yet", ""},
		"no machine":         {screen(core.FiguresBlock{}, core.VulnNumbers{}), "No machine yet", ""},
		"all is well":        {screen(core.FiguresBlock{Machines: 2, LastReadAt: now}, found), "", ""},
	} {
		if got := strings.Join(x.page.Doubts, "|"); x.page.Unseen != x.unseen || got != x.doubt {
			t.Errorf("%s: %q and %q, want %q and %q", name, x.page.Unseen, got, x.unseen, x.doubt)
		}
		if x.unseen == "" && x.page.ToFix != 22 {
			t.Errorf("%s hides what was found", name)
		}
	}
}

var wallKey = regexp.MustCompile(`/wall/open\?key=wall_[A-Za-z0-9_-]{43}`)

// TestWall: a key opens the screen and nothing else, and a screen without a key that works has no
// number.
func TestWall(t *testing.T) {
	const add = "/settings/api/screens/new"
	for _, names := range []bool{false, true} {
		v := visit(t, demo.Options{Size: demo.Large}, "m.okafor")
		form := url.Values{"name": {"Operations room"}, "ends": {"2027-06-23"}}
		if names {
			form.Set("names", "1")
		}
		a := v.send("POST", add, strings.NewReader(form.Encode()), ownForm).has(t, 200, "Operations room", "It is shown only once.", "23 June 2027")
		v.checkPage(a)
		path := wallKey.FindString(a.text())
		key := strings.TrimPrefix(path, "/wall/open?key=")
		if path == "" || a.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("the page with the key: %q", a.Header.Get("Cache-Control"))
		}
		v.get("/settings/api").has(t, 200, "Operations room").hasNot(t, key)
		v.get("/settings/audit?when=any").has(t, 200).hasNot(t, key)
		v.as("")
		// The key does not stay in the address.
		if a := v.get(path); a.Status != 303 || a.Header.Get("Location") != "/wall" {
			t.Fatalf("the key opens %d %s", a.Status, a.Header.Get("Location"))
		}
		a = v.get("/wall").has(t, 200, "Operations room", "to fix", "Used in attacks", "Trend", "Machines", "of 500", "Critical")
		if strings.Contains(a.Body, "<a ") || strings.Contains(a.Body, "<form") || strings.Contains(a.Body, "<button") {
			t.Error("the screen has a link, a form or a button")
		}
		v.checkPage(a)
		if got := strings.Contains(a.Body, "Fix these first"); got != names {
			t.Errorf("names %v: what to fix first is there: %v", names, got)
		}
		if got := strings.Contains(a.Body, "web-0"); got && !names {
			t.Error("a machine is named on a screen without names")
		}
		for _, other := range []string{"/", "/vulnerabilities", "/machines", "/settings", "/api/v1/findings"} {
			if a := v.get(other); a.Status == 200 {
				t.Errorf("the key opens %s", other)
			}
		}
		v.as("m.okafor")
		if gone := regexp.MustCompile(`action="(/settings/api/screens/` + aID + `/revoke)"`).FindStringSubmatch(v.get("/settings/api").Body); gone == nil {
			t.Fatal("the screen cannot be taken away")
		} else {
			v.post(gone[1], nil).has(t, 200)
		}
		v.get("/wall").has(t, 401, "The key of this screen is over").hasNot(t, "to fix", "Critical")
	}

	// A screen shows its numbers with what makes them doubtful.
	wrong := visit(t, demo.Options{Gaps: true}, "m.okafor")
	opened := wrong.post(add, url.Values{"name": {"Hall"}, "ends": {"2027-01-24"}})
	wrong.as("")
	wrong.get(wallKey.FindString(opened.text()))
	wrong.checkPage(wrong.get("/wall").has(t, 200, "19 January 2027"))

	v := visit(t, demo.Options{}, "m.okafor")
	v.post(add, url.Values{"name": {""}, "ends": {"2027-01-24"}, "tag": {"a,b"}}).has(t, 400)
	v.get("/wall/open?key=wall_nothing").has(t, 401, "The key of this screen is over")
	v.get("/wall").has(t, 401, "The key of this screen is over")
	hostile := visit(t, demo.Options{Size: demo.Large, Hostile: true}, "m.okafor")
	a := hostile.post(add, url.Values{"name": {"Hall <script>alert(1)</script>"}, "ends": {"2027-01-24"}, "names": {"1"}})
	hostile.get(wallKey.FindString(a.text()))
	if a = hostile.get("/wall"); a.Status != 200 || rawHostile(a.Body) != "" {
		t.Errorf("hostile text on the screen: %d %q", a.Status, rawHostile(a.Body))
	}
}
