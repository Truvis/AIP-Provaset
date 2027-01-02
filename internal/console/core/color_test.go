package core

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The generator of the design made testdata/organisation-themes.json. The
// console must come to the same colours, or a page looks other than the design.
func TestOrganisationThemeOfTheDesign(t *testing.T) {
	data, err := os.ReadFile("testdata/organisation-themes.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]struct {
		Light, Dark map[string]string
		Near        bool
	}
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	for colour, w := range want {
		got, check := OrganisationTheme(colour)
		for _, name := range ThemeNames() {
			if got.light[name] != w.Light[name] || got.dark[name] != w.Dark[name] {
				t.Errorf("%s --%s: %s and %s, want %s and %s", colour, name, got.light[name], got.dark[name], w.Light[name], w.Dark[name])
			}
		}
		if len(w.Light) != len(themeNames) || (check.Near != NearNothing) != w.Near {
			t.Errorf("%s: %d values, near %q", colour, len(w.Light), check.Near)
		}
	}
}

// Whatever colour an organisation has, text stays readable.
func TestEveryColourGivesAReadableTheme(t *testing.T) {
	step := 0x33
	if testing.Short() {
		step = 0x55
	}
	n := 0
	for r := 0; r < 256; r += step {
		for g := 0; g < 256; g += step {
			for b := 0; b < 256; b += step {
				colour := fmt.Sprintf("#%02x%02x%02x", r, g, b)
				theme, check := OrganisationTheme(colour)
				if weak := theme.weak(); len(weak) > 0 {
					t.Errorf("%s: %s", colour, strings.Join(weak, "; "))
				}
				if check.WhiteText < 7 {
					t.Errorf("%s: white text on the frame has %.1f", colour, check.WhiteText)
				}
				// What can be pressed never has a colour that means "exposed" or
				// "not known".
				for _, a := range []string{check.Accent, check.AccentDark} {
					if k := near(toOKLCH(a)); k != NearNothing {
						t.Errorf("%s: the accent %s could be taken for %q", colour, a, k)
					}
				}
				n++
			}
		}
	}
	if n < 64 {
		t.Errorf("only %d colours", n)
	}
}

func TestColourCheck(t *testing.T) {
	for colour, want := range map[string]ColourCheck{
		"#a3161c": {Frame: "#a3161c", Near: NearExposed, WhiteText: 7.8},
		"#f5a800": {Frame: "#795102", Near: NearUnknown, Darkened: true, WhiteText: 7},
		"#0055a4": {Frame: "#0055a4", WhiteText: 7.4},
	} {
		_, got := OrganisationTheme(colour)
		if got.Colour != colour || got.Frame != want.Frame || got.Near != want.Near || got.Darkened != want.Darkened || got.WhiteText != want.WhiteText {
			t.Errorf("%s: %+v", colour, got)
		}
	}
	for in, want := range map[string]string{" A3161C": "#a3161c", "#00ff00": "#00ff00"} {
		if got, err := ParseColour(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "#fff", "red", "#12345", "#1234567", "#a3161c;}", "url(x)", "#a3161c\n"[:7] + "x", "＃a3161c"} {
		if got, err := ParseColour(bad); err == nil {
			t.Errorf("%q was read as %q", bad, got)
		}
	}
	theme, _ := OrganisationTheme("#a3161c")
	css := theme.Stylesheet(PaletteOrganisation)
	if !regexp.MustCompile(`^/\*[^*]+\*/\n\[data-palette="org"\] \{\n(  --[a-z0-9]+: light-dark\(#[0-9a-f]{6}, #[0-9a-f]{6}\);\n){18}\}\nhtml:root\[data-accent="org"\] \{\n(  --[a-z0-9-]+: light-dark\(#[0-9a-f]{6}, #[0-9a-f]{6}\);\n){8}\}\n$`).MatchString(css) {
		t.Errorf("the stylesheet:\n%s", css)
	}
}

// Whatever colour an organisation has: white can be read on a button, and a link on every
// surface and on its tint.
func TestAccentOfTheOrganisation(t *testing.T) {
	value := regexp.MustCompile(`--([a-z0-9-]+): light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\)`)
	surfaces := [2][]string{surfacesLight, surfacesDark}
	css, err := os.ReadFile("../web/static/console/00_base.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range surfaces {
		if want := "--ground:" + x[0] + "; --card:" + strings.Replace(x[1], "#ffffff", "#fff", 1) + "; --well:" + x[2] + ";"; !strings.Contains(string(css), want) {
			t.Errorf("console.css has other surfaces than %s", want)
		}
	}
	for _, colour := range []string{"#a3161c", "#00ff00", "#ffff00", "#0a6b5b", "#000000", "#ffffff", "#7f00ff", "#1f4e79", "#ff7a00"} {
		theme, _ := OrganisationTheme(colour)
		rule := theme.accentRule(PaletteOrganisation)
		v := [2]map[string]string{{}, {}}
		for _, m := range value.FindAllStringSubmatch(rule, -1) {
			v[0][m[1]], v[1][m[1]] = m[2], m[3]
		}
		for i, mode := range []string{"light", "dark"} {
			for _, button := range []string{"accent", "accent-h"} {
				if c := Contrast("#ffffff", v[i][button]); c < 4.5 && !(i == 1 && button == "accent-h" && c >= 3.8) {
					t.Errorf("%s, %s: white on %s %s has %.2f", colour, mode, button, v[i][button], c)
				}
			}
			for _, on := range append(slices.Clone(surfaces[i]), v[i]["tint"]) {
				if c := Contrast(v[i]["accent-t"], on); c < 4.5 {
					t.Errorf("%s, %s: a link %s on %s has %.2f", colour, mode, v[i]["accent-t"], on, c)
				}
			}
		}
	}
}
