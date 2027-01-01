package web

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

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

func TestLook(t *testing.T) {
	html := regexp.MustCompile(`<html [^>]*>`)
	v := visit(t, demo.Options{}, "j.hale")
	own := html.FindString(v.get("/machines").Body)
	if !strings.Contains(own, `data-accent="`) || !strings.Contains(own, `data-theme="`) {
		t.Fatalf("the page does not say how it looks: %s", own)
	}
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"}
	// The choice is kept with the account and comes back to the page.
	a := v.send("POST", "/account/appearance", strings.NewReader("palette=kiln&mode=dark&density=compact&next=/machines?tag=web"), form)
	if a.Status != 303 || a.Header.Get("Location") != "/machines?tag=web" {
		t.Errorf("the form leads to %d %q", a.Status, a.Header.Get("Location"))
	}
	if got := html.FindString(v.get("/vulnerabilities").Body); got != `<html lang="en" data-theme="dark" data-accent="petrol" data-density="compact">` {
		t.Errorf("after the choice: %s", got)
	}
	// The switch beside the name sends light or dark alone, and asks for no page.
	if a := v.send("POST", "/account/appearance", strings.NewReader("mode=system"), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin", "Provaset-Live": "1"}); a.Status != 204 {
		t.Errorf("the script gets %d", a.Status)
	}
	if got := html.FindString(v.get("/vulnerabilities").Body); got != `<html lang="en" data-theme="system" data-accent="petrol" data-density="compact">` {
		t.Errorf("as the system: %s", got)
	}
	v.post("/account/appearance", url.Values{"palette": {"pink"}}).has(t, 400)
	v.post("/account/appearance", url.Values{"palette": {"kiln"}, "next": {"https://evil.example/"}}).has(t, 200, "Saved.")
	// Every theme of before has a colour of the design, so nobody has to choose again.
	for _, p := range core.Palettes() {
		if accents[p][0] == "" || accents[p][1] == "" {
			t.Errorf("the theme %s has no colour", p)
		}
	}
	// Somebody else has a look of their own, and before the sign-in a cookie has it.
	v.as("l.costa")
	if got := html.FindString(v.get("/vulnerabilities").Body); strings.Contains(got, "petrol") {
		t.Errorf("another person sees %s", got)
	}
	v.as("")
	v.cookies[LookCookie] = "spruce.dark.compact"
	if got := html.FindString(v.get("/login").Body); got != `<html lang="en" data-theme="dark" data-accent="forest" data-density="compact">` {
		t.Errorf("before the sign-in: %s", got)
	}
	v.cookies[LookCookie] = `"><script>.x.y`
	if got := html.FindString(v.get("/login").Body); strings.Contains(got, "script") || !strings.Contains(got, `data-accent="`) {
		t.Errorf("a cookie that nobody wrote gives %s", got)
	}
}

func TestIcons(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	body := v.get("/vulnerabilities").Body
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
