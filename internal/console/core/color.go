package core

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
)

// The colours of a theme are made from a few numbers in OKLCH and solved
// against the surfaces that they stand on, so that text is readable whatever
// colour an organisation chooses (CONSOLE_NEXT.md N2). The fixed themes are in
// the stylesheet of the console. This file makes the one of the organisation,
// by the same rules.

// oklch is a colour as lightness 0 to 1, chroma and hue in degrees.
type oklch struct{ L, C, H float64 }

func toLinear(c float64) float64 {
	if c <= .04045 {
		return c / 12.92
	}
	return math.Pow((c+.055)/1.055, 2.4)
}

func toGamma(c float64) float64 {
	if c <= .0031308 {
		return 12.92 * c
	}
	return 1.055*math.Pow(c, 1/2.4) - .055
}

// linearRGB reads "#rrggbb", which must be checked before.
func linearRGB(hex string) (out [3]float64) {
	var n [3]int
	fmt.Sscanf(hex, "#%02x%02x%02x", &n[0], &n[1], &n[2])
	for i, v := range n {
		out[i] = toLinear(float64(v) / 255)
	}
	return out
}

func toOKLCH(hex string) oklch {
	c := linearRGB(hex)
	l := math.Cbrt(.4122214708*c[0] + .5363325363*c[1] + .0514459929*c[2])
	m := math.Cbrt(.2119034982*c[0] + .6806995451*c[1] + .1073969566*c[2])
	s := math.Cbrt(.0883024619*c[0] + .2817188376*c[1] + .6299787005*c[2])
	a := 1.9779984951*l - 2.428592205*m + .4505937099*s
	b := .0259040371*l + .7827717662*m - .808675766*s
	return oklch{.2104542553*l + .793617785*m - .0040720468*s, math.Hypot(a, b), math.Mod(math.Atan2(b, a)*180/math.Pi+360, 360)}
}

// hex is the colour as "#rrggbb". Chroma is taken back until sRGB has it.
func (c oklch) hex() string {
	for ; ; c.C -= .002 {
		a, b := c.C*math.Cos(c.H*math.Pi/180), c.C*math.Sin(c.H*math.Pi/180)
		l, m, s := math.Pow(c.L+.3963377774*a+.2158037573*b, 3), math.Pow(c.L-.1055613458*a-.0638541728*b, 3), math.Pow(c.L-.0894841775*a-1.291485548*b, 3)
		rgb := [3]float64{4.0767416621*l - 3.3077115913*m + .2309699292*s, -1.2684380046*l + 2.6097574011*m - .3413193965*s, -.0041960863*l - .7034186147*m + 1.707614701*s}
		if c.C > 0 && slices.ContainsFunc(rgb[:], func(x float64) bool { return x < -1e-4 || x > 1.0001 }) {
			continue
		}
		var out strings.Builder
		out.WriteByte('#')
		for _, x := range rgb {
			fmt.Fprintf(&out, "%02x", int(math.RoundToEven(min(max(toGamma(max(0, x)), 0), 1)*255)))
		}
		return out.String()
	}
}

func luminance(hex string) float64 {
	c := linearRGB(hex)
	return .2126*c[0] + .7152*c[1] + .0722*c[2]
}

// Contrast is the ratio of WCAG 2.2 between two colours "#rrggbb", 1 to 21.
func Contrast(a, b string) float64 {
	x, y := luminance(a), luminance(b)
	return (max(x, y) + .05) / (min(x, y) + .05)
}

// solveOn is the colour of this chroma and hue nearest to the surfaces that
// still has the contrast on every one of them.
func solveOn(want float64, on []string, c, h float64, dark bool) string {
	for i := range 201 {
		l := float64(200-i) / 200
		if dark {
			l = float64(i) / 200
		}
		x := oklch{l, c, h}.hex()
		if (luminance(x) > luminance(on[0])) == dark && !slices.ContainsFunc(on, func(b string) bool { return Contrast(x, b) < want }) {
			return x
		}
	}
	if dark {
		return "#ffffff"
	}
	return "#000000"
}

// ThemeValues are the colours of a theme that may change, each for light and
// for dark: the custom properties of the stylesheet without their "--".
type ThemeValues struct {
	names []string
	light map[string]string
	dark  map[string]string
	// pressed is the colour of what can be pressed, for the accent of the console.
	pressed oklch
}

// themeNames are the custom properties that a theme sets, in the order of the
// file. A test compares them with the stylesheet of the console.
var themeNames = []string{"paper", "panel", "band", "rule", "rule2", "control", "ink", "ink2", "ink3", "accent", "wash", "rail", "rail2", "railink", "railink2", "accink", "field", "field2"}

// ThemeNames returns the custom properties that a theme sets.
func ThemeNames() []string { return slices.Clone(themeNames) }

// makeTheme makes the colours from the tone of the paper, the frame in light
// and dark, and the accent.
func makeTheme(paperC, paperH float64, rail, railDark oklch, accentC, accentH float64) ThemeValues {
	t := ThemeValues{names: themeNames, pressed: oklch{C: accentC, H: accentH}}
	for _, dark := range []bool{false, true} {
		v, pc := map[string]string{}, paperC
		frame := rail
		if dark {
			pc, frame = min(pc, .0075), railDark
			v["paper"], v["panel"], v["band"] = oklch{.188, pc*1.7 + .004, paperH}.hex(), oklch{.232, pc*1.9 + .004, paperH}.hex(), oklch{.278, pc*2 + .004, paperH}.hex()
		} else {
			v["paper"], v["panel"], v["band"] = oklch{.962, pc, paperH}.hex(), oklch{.993, pc * .25, paperH}.hex(), oklch{.935, pc * 1.25, paperH}.hex()
		}
		on := []string{v["paper"], v["panel"], v["band"]}
		if dark {
			v["rule"], v["rule2"] = oklch{.335, pc*1.9 + .003, paperH}.hex(), oklch{.44, pc*1.9 + .003, paperH}.hex()
			v["control"], v["ink"] = solveOn(3.2, on, pc*2, paperH, true), oklch{.945, pc * .8, paperH}.hex()
			v["ink2"], v["ink3"] = solveOn(7.6, on, pc*1.6, paperH, true), solveOn(4.9, on, pc*1.8, paperH, true)
			v["accent"], v["wash"] = solveOn(6.4, on, accentC*.72, accentH, true), oklch{.32, min(.06, accentC*.4), accentH}.hex()
		} else {
			v["rule"], v["rule2"] = oklch{.875, pc * 1.3, paperH}.hex(), oklch{.79, pc * 1.7, paperH}.hex()
			v["control"], v["ink"] = solveOn(3.2, on, pc*2.2, paperH, false), oklch{.215, min(.03, pc*2.4), paperH}.hex()
			v["ink2"], v["ink3"] = solveOn(7.4, on, pc*2.4, paperH, false), solveOn(4.9, on, pc*2.4, paperH, false)
			v["accent"], v["wash"] = solveOn(5.2, on, accentC, accentH, false), oklch{.925, min(.045, accentC*.32), accentH}.hex()
		}
		step := .085
		if dark {
			step = .08
		}
		v["rail"], v["rail2"] = frame.hex(), oklch{frame.L + step, frame.C * .95, frame.H}.hex()
		v["railink"], v["railink2"] = "#ffffff", solveOn(5.6, []string{v["rail"], v["rail2"]}, .02, rail.H, true)
		if v["accink"] = "#ffffff"; Contrast("#ffffff", v["accent"]) < 4.5 {
			v["accink"] = oklch{.17, .02, accentH}.hex()
		}
		v["field"], v["field2"] = v["rail"], oklch{frame.L + .06, frame.C * .95, rail.H}.hex()
		if dark {
			t.dark = v
		} else {
			t.light = v
		}
	}
	return t
}

// harbourAccent is the accent of the theme that Provaset comes with.
var harbourAccent = oklch{C: .135, H: 246}

// Near says which verdict a colour could be taken for.
type Near string

const (
	NearNothing Near = ""
	// NearExposed: close to the red of "Exposed".
	NearExposed Near = "exposed"
	// NearUnknown: close to the amber of what is not known.
	NearUnknown Near = "unknown"
)

// near compares a colour with the two that say that something is wrong. A
// frame may have such a colour, what can be pressed and the board may not.
func near(c oklch) Near {
	switch {
	case c.C <= .06:
	case c.H < 60 || c.H > 350:
		return NearExposed
	case c.H < 110:
		return NearUnknown
	}
	return NearNothing
}

// ColourCheck is what the console finds out about the colour of an
// organisation before it is used.
type ColourCheck struct {
	// Colour is the one that was given, Frame the one that the frame of the
	// console takes. It is darker when white text would not be readable.
	Colour   string `json:"colour"`
	Frame    string `json:"frame"`
	Darkened bool   `json:"darkened"`
	// WhiteText is the contrast of white text on Frame.
	WhiteText float64 `json:"white_text"`
	// Near names a verdict whose colour is close. Links, buttons and the board
	// then keep the colours of the theme Harbour and of a grey.
	Near Near `json:"near,omitempty"`
	// Accent is the colour of links and buttons in light and in dark.
	Accent     string `json:"accent"`
	AccentDark string `json:"accent_dark"`
}

var colourForm = regexp.MustCompile(`^#[0-9a-f]{6}$`)

// ParseColour reads "#a3161c" or "A3161C". Three digits are not a colour here:
// people mistype them.
func ParseColour(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !strings.HasPrefix(s, "#") {
		s = "#" + s
	}
	if !colourForm.MatchString(s) {
		return "", Invalidf("colour", "A colour has six digits or letters from a to f, such as #A3161C.")
	}
	return s, nil
}

// OrganisationTheme makes the theme of an organisation from its colour, which
// ParseColour has read. The frame takes it as it is, darker when white text
// would not be readable.
func OrganisationTheme(colour string) (ThemeValues, ColourCheck) {
	c := toOKLCH(colour)
	frame := c
	for Contrast("#ffffff", frame.hex()) < 7 {
		frame.L -= .01
	}
	accent, kind := oklch{C: min(c.C, .18), H: c.H}, near(c)
	if kind != NearNothing {
		accent = harbourAccent
	}
	t := makeTheme(.004, c.H, frame, oklch{max(.26, frame.L-.1), c.C * .8, c.H}, accent.C, accent.H)
	if kind != NearNothing {
		for _, v := range []map[string]string{t.light, t.dark} {
			v["field"], v["field2"] = oklch{.245, .008, c.H}.hex(), oklch{.325, .008, c.H}.hex()
		}
	}
	check := ColourCheck{Colour: colour, Frame: t.light["rail"], Darkened: frame.L != c.L, Near: kind, Accent: t.light["accent"], AccentDark: t.dark["accent"]}
	check.WhiteText = math.Floor(Contrast("#ffffff", check.Frame)*10) / 10
	return t, check
}

// PaletteOrganisation is the value of the attribute data-palette under which
// the stylesheet of the organisation stands.
const PaletteOrganisation Palette = "org"

// The surfaces of console.css: --ground, --card and --well.
var (
	surfacesLight = []string{"#f1f4f8", "#ffffff", "#f6f8fb"}
	surfacesDark  = []string{"#0a0f17", "#121925", "#0e141e"}
)

// accentRule is the accent of the new pages, beside those that console.css has: what can be
// pressed, the words of a link, a tint below them, and two steps for bars.
func (t ThemeValues) accentRule(p Palette) string {
	c, h := t.pressed.C, t.pressed.H
	light, dark := surfacesLight, surfacesDark
	bright := 1.0
	for bright > 0 && Contrast("#ffffff", oklch{bright, c * .8, h}.hex()) < 4.8 {
		bright -= .005
	}
	usual := solveOn(6.4, light, c, h, false)
	pairs := []struct{ name, light, dark string }{
		{"accent", usual, oklch{bright, c * .8, h}.hex()},
		{"accent-h", oklch{toOKLCH(usual).L - .07, c, h}.hex(), oklch{bright + .05, c * .8, h}.hex()},
		{"accent-t", usual, solveOn(7, dark, c*.6, h, true)},
		{"tint", oklch{.957, min(.016, c*.12), h}.hex(), oklch{.26, min(.035, c*.3), h}.hex()},
		{"tint2", oklch{.89, min(.045, c*.3), h}.hex(), oklch{.38, min(.07, c*.5), h}.hex()},
		{"u0", usual, oklch{.69, min(.11, c*.8), h}.hex()},
		{"u1", oklch{.68, min(.09, c*.6), h}.hex(), oklch{.49, min(.08, c*.6), h}.hex()},
		{"u2", oklch{.86, min(.05, c*.35), h}.hex(), oklch{.36, min(.05, c*.4), h}.hex()},
	}
	var b strings.Builder
	fmt.Fprintf(&b, "html:root[data-accent=%q] {\n", string(p))
	for _, x := range pairs {
		fmt.Fprintf(&b, "  --%s: light-dark(%s, %s);\n", x.name, x.light, x.dark)
	}
	b.WriteString("}\n")
	return b.String()
}

// Stylesheet is the theme as a file of its own. It has nothing but colours
// that this package has made, so nothing that somebody typed gets into it.
func (t ThemeValues) Stylesheet(p Palette) string {
	var b strings.Builder
	fmt.Fprintf(&b, "/* Written by the console from the colour of the organisation. */\n[data-palette=%q] {\n", string(p))
	for _, n := range t.names {
		fmt.Fprintf(&b, "  --%s: light-dark(%s, %s);\n", n, t.light[n], t.dark[n])
	}
	b.WriteString("}\n" + t.accentRule(p))
	return b.String()
}

// weak lists the pairs of a theme that miss the contrast they need, for the
// tests.
func (t ThemeValues) weak() (out []string) {
	for mode, v := range map[string]map[string]string{"light": t.light, "dark": t.dark} {
		pair := func(a, b string, want float64) {
			if c := Contrast(v[a], v[b]); c < want {
				out = append(out, fmt.Sprintf("%s: %s %s on %s %s has %.2f and needs %.1f", mode, a, v[a], b, v[b], c, want))
			}
		}
		for _, on := range []string{"paper", "panel", "band"} {
			pair("ink", on, 7)
			pair("ink2", on, 7)
			pair("ink3", on, 4.5)
			pair("accent", on, 4.5)
			pair("control", on, 3)
		}
		pair("railink", "rail", 4.5)
		pair("railink", "rail2", 4.5)
		pair("railink2", "rail", 4.5)
		pair("accink", "accent", 4.5)
	}
	return out
}
