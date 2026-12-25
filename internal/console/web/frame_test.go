package web

import (
	"bytes"
	"crypto/sha256"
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
// pages: its style sheet is the one of design/ with an addition at the end,
// and the fonts are the same files.
func TestStaticIsTheDesign(t *testing.T) {
	read := func(name string) []byte {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	design := filepath.Join("..", "..", "..", "design", "first")
	if !bytes.HasPrefix(read("static/app.css"), read(filepath.Join(design, "app.css"))) {
		t.Error("static/app.css does not begin with design/app.css. Change the design first, and put what only the running console needs below it")
	}
	fonts, err := filepath.Glob(filepath.Join(design, "fonts", "*.woff2"))
	if err != nil || len(fonts) == 0 {
		t.Fatal("no fonts in the design", err)
	}
	for _, f := range fonts {
		if sha256.Sum256(read(f)) != sha256.Sum256(read(filepath.Join("static", "fonts", filepath.Base(f)))) {
			t.Errorf("%s is another file than in static/fonts", f)
		}
	}
	// Every font of the style sheet is there, at an address that can be kept.
	served := visit(t, demo.Options{Size: demo.Empty}, "")
	for _, m := range regexp.MustCompile(`url\("?([^")]+)"?\)`).FindAllStringSubmatch(served.get("/static/app.css").Body, -1) {
		if a := served.get("/static/" + m[1]); a.Status != 200 || !strings.Contains(a.Header.Get("Cache-Control"), "immutable") {
			t.Errorf("%s: status %d, %q", m[1], a.Status, a.Header.Get("Cache-Control"))
		}
	}
	licences, err := filepath.Glob("static/fonts/*.txt")
	if err != nil || len(licences) < 2 {
		t.Errorf("the fonts have %d licences beside them", len(licences))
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

func TestEstateMarks(t *testing.T) {
	m := func(name string, checked bool, verdicts ...model.Verdict) core.MachineMark {
		x := core.MachineMark{Machine: core.MachineRef{ID: name, Name: name}, Checked: checked}
		for i, v := range verdicts {
			x.Packages = append(x.Packages, core.PackageMark{Package: string(rune('a' + i)), Verdict: v})
		}
		return x
	}
	groups := estate([]core.MachineMark{m("b", true, model.VerdictAffectedNotExposed), m("a", true, model.VerdictExposed), m("c", true), m("d", false, model.VerdictExposed)})
	var got []string
	for _, g := range groups {
		for _, x := range g.Machines {
			got = append(got, g.Text+": "+x.Name+" "+strings.Join(x.Blocks, "|"))
		}
	}
	want := []string{"with an exposed finding: a x", "with other open findings: b ", "checked, nothing open: c ", "not checked, 1 was exposed before: d xo"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
