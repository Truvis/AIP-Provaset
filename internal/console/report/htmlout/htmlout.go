// Package htmlout writes a report as one HTML file. The file has no script and
// asks no server for anything: style, fonts and logo are inside, and its own
// policy forbids everything else. It prints well, and it is the form for people
// who use a screen reader.
package htmlout

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"provaset/internal/console/report/fonts"
	"provaset/internal/console/report/page"
)

//go:embed report.css
var styles string

//go:embed report.html
var source string

// The look of design A has a style and templates of its own.
//
//go:embed plain.css
var plainStyles string

//go:embed plain.html
var plainSource string

var accentForm = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

const (
	latinRange    = "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD"
	latinExtRange = "U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF"
)

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"spans": spans, "breaks": breaks, "classes": classes, "logo": logo, "pct": pct, "kind": kind, "shapes": shapes, "marks": page.MarkShapes, "alert": page.AlertShapes, "nodes": page.NodeShapes, "points": points,
	"wire": wire, "bars": bars, "plots": plots, "heads": heads, "row": row, "ticks": ticks,
	"poly": poly, "dots": dots, "label": label, "sub": func(a, b float64) float64 { return a - b }, "two": func(list []page.Tick) bool { return len(list) > 0 && strings.Contains(list[0].Text, "\n") },
	"titled": strings.TrimSpace, "thousands": thousands, "weeks": weeks, "quiet": silent, "look": cellLook,
}).Parse(source + plainSource))

// view is the data of the template.
type view struct {
	*page.Page
	Front  page.Front
	Style  template.CSS
	Policy string
}

// Write writes the report.
func Write(w io.Writer, p *page.Page) error {
	accent := page.ColourInk
	if accentForm.MatchString(p.Brand.Accent) {
		accent = strings.ToLower(p.Brand.Accent)
	}
	var body bytes.Buffer
	// The text decides which fonts are needed, so it is written first.
	v, name, style := view{Page: p}, "plain", plainStyles
	if !p.Plain {
		v.Front, name, style = p.Front(), "body", styles
	}
	if err := tmpl.ExecuteTemplate(&body, name, v); err != nil {
		return err
	}
	var css strings.Builder
	face := func(family, file, weights, ranges string) {
		fmt.Fprintf(&css, "@font-face{font-family:%q;src:url(data:font/woff2;base64,%s) format(\"woff2\");font-weight:%s;unicode-range:%s}\n", family, base64.StdEncoding.EncodeToString(fonts.Web(file)), weights, ranges)
	}
	face("Instrument Sans", "instrument-sans-latin", "400 700", latinRange)
	face("Spline Sans Mono", "spline-sans-mono-latin", "300 700", latinRange)
	if strings.ContainsFunc(body.String(), extended) {
		face("Instrument Sans", "instrument-sans-latin-ext", "400 700", latinExtRange)
		face("Spline Sans Mono", "spline-sans-mono-latin-ext", "300 700", latinExtRange)
	}
	css.WriteString(style)
	fmt.Fprintf(&css, ":root{--brand:%s}@page{margin:14mm 16mm 15mm;@bottom-right{content:\"Page \" counter(page) \" of \" counter(pages);font:7.2pt sans-serif;color:%s}}", accent, page.ColourInk2)
	sum := sha256.Sum256([]byte(css.String()))
	return tmpl.ExecuteTemplate(w, "report", struct {
		view
		Body template.HTML
	}{view{p, v.Front, template.CSS(css.String()), "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; img-src data:; font-src data:; form-action 'none'; base-uri 'none'"},
		// The output of the template above, which has escaped every value.
		template.HTML(body.String())})
}

func extended(r rune) bool {
	return r >= 0x100 && r <= 0x2BA || r >= 0x1E00 && r <= 0x1EFF || r >= 0x20A0 && r <= 0x20C0 || r >= 0x2C60 && r <= 0x2C7F || r >= 0xA720 && r <= 0xA7FF
}

// piece is a span with places where it may be broken.
type piece struct {
	page.Span
	Parts []string
}

func spans(list []page.Span) []piece {
	out := make([]piece, len(list))
	for i, s := range list {
		out[i] = piece{s, breaks(s)}
	}
	return out
}

// breaks cuts a long name behind the signs at which it may go to the next
// line. The template puts a <wbr> there, which is no text.
func breaks(s page.Span) []string {
	if !s.Style.Has(page.Loose) || len(s.Text) < 12 {
		return []string{s.Text}
	}
	var out []string
	start := 0
	for i := 0; i < len(s.Text)-1; i++ {
		if strings.IndexByte(".-/_:@,", s.Text[i]) >= 0 && strings.IndexByte(".-/_:@,", s.Text[i+1]) < 0 {
			out = append(out, s.Text[start:i+1])
			start = i + 1
		}
	}
	return append(out, s.Text[start:])
}

// mostWhole is the longest text that is kept on one line. A version that is
// longer would push the page out of the window.
const mostWhole = 30

func classes(x page.Span) string {
	var out []string
	s := x.Style
	if utf8.RuneCountInString(x.Text) > mostWhole {
		s &^= page.Whole
	}
	for _, c := range []struct {
		style page.Style
		class string
	}{{page.Mono, "mono"}, {page.Quiet, "quiet"}, {page.Attend, "attend"}, {page.Act, "act"}, {page.Whole, "whole"}} {
		if s.Has(c.style) {
			out = append(out, c.class)
		}
	}
	return strings.Join(out, " ")
}

// logo is the picture of a brand. It was made by the encoder of the console,
// and the type is one of two.
func logo(b page.Brand) template.URL {
	if len(b.Logo) == 0 || b.LogoType != "image/png" && b.LogoType != "image/jpeg" {
		return ""
	}
	return template.URL("data:" + b.LogoType + ";base64," + base64.StdEncoding.EncodeToString(b.Logo))
}

func pct(v float64) string { return fmt.Sprintf("%.2f%%", 100*v) }

func kind(b page.Block) string {
	switch b.(type) {
	case page.Facts:
		return "facts"
	case page.Answer:
		return "answer"
	case page.Para:
		return "para"
	case page.Figures:
		return "figures"
	case page.Levels:
		return "levels"
	case page.Asks:
		return "asks"
	case page.Heading:
		return "heading"
	case page.Columns:
		return "columns"
	case page.Note:
		return "note"
	case page.Key:
		return "key"
	case page.Bar:
		return "bar"
	case *page.Table:
		return "table"
	case *page.Chart:
		return "chart"
	case page.MachineHead:
		return "machine"
	case page.Finding:
		return "finding"
	}
	return ""
}

type tlp struct{ Text, Class string }

// label is the label of the handling, nil for a report without one.
func label(p *page.Page) *tlp {
	text, colour := p.Label()
	if text == "" {
		return nil
	}
	return &tlp{text, map[string]string{"#ffc000": "amber", "#33ff00": "green"}[colour]}
}

// dot is one machine in the head of the first page.
type dot struct {
	X, Y  int
	Class string
}

// dots puts one dot for each machine into rows. The drawing is as wide as the
// page, so a dot of few machines is not larger than one of many.
func dots(d *page.Dots) (out struct {
	Dots       []dot
	Wide, High int
}) {
	n := 0
	for _, p := range d.Parts {
		for range p.N {
			out.Dots = append(out.Dots, dot{10*(n%page.DotRow) + 5, 10*(n/page.DotRow) + 5, "d-" + string(p.Fill)})
			n++
		}
	}
	out.Wide, out.High = 10*page.DotRow, 10*((n+page.DotRow-1)/page.DotRow)
	return out
}

// shape is one element of a small drawing.
type shape struct {
	page.Shape
	Path string
}

func shapes(list []page.Shape) []shape {
	out := make([]shape, len(list))
	for i, s := range list {
		out[i].Shape = s
		switch {
		case s.Low:
			out[i].Path = fmt.Sprintf("M%g %ga%g %g 0 0 0 %g 0z", s.X-s.R, s.Y, s.R, s.R, 2*s.R)
		case s.Half:
			out[i].Path = fmt.Sprintf("M%g %ga%g %g 0 0 1 0 %gz", s.X, s.Y-s.R, s.R, s.R, 2*s.R)
		case len(s.Line) > 0:
			var b strings.Builder
			for k, p := range s.Line {
				fmt.Fprintf(&b, "%s%g %g", map[bool]string{true: "M", false: "L"}[k == 0], p[0], p[1])
			}
			out[i].Path = b.String()
		}
	}
	return out
}

func points(c page.Curve) string {
	var b strings.Builder
	for i, p := range c.Points {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%.1f,%.2f", 1000*p[0], 100-100*p[1])
	}
	return b.String()
}

func poly(f page.Fill) string {
	if f == page.FillExposed {
		return "ln"
	}
	return "ln n"
}

func wire(l page.Link) string {
	c := map[page.Wire]string{page.WireLive: "live", page.WireGap: "gap-here", page.WireAfterGap: "after-gap", page.WireStop: "stop-here", page.WireAfterStop: "after-stop"}[l.Wire]
	if l.Verdict != "" {
		c += " end"
		if l.VerdictMark == page.MarkByVersion {
			c += " end-x"
		}
	}
	return strings.TrimSpace(c)
}

var fillClass = map[page.Fill]string{page.FillExposed: "fx", page.FillOther: "fq", page.FillAttend: "fa", page.FillInk: "fi", page.FillHollow: "fo", page.FillVersion: "fl", page.FillDone: "fd"}

// bars are the rectangles of a bar, with two pixels of paper between them.
type barPart struct {
	Class     string
	X, W      float64
	Thin, Gap bool
}

func bars(b page.Bar) []barPart {
	out := make([]barPart, 0, len(b.Parts))
	for i, p := range b.Parts {
		x := barPart{Class: fillClass[p.Fill], X: p.From, W: max(p.To-p.From, .004)}
		if p.Fill == page.FillNothing {
			x.Class, x.Thin = "fq", true
		}
		x.Gap = i > 0 && p.From > 0 && p.From >= b.Parts[i-1].To-1e-9 && p.From <= b.Parts[i-1].To+1e-9
		out = append(out, x)
	}
	return out
}

// plot is a plot with the numbers that a drawing in percent needs.
type plot struct {
	page.Plot
	Size string
	Grid []gridLine
}

type gridLine struct {
	Y, Text string
	Ground  bool
}

func plots(c *page.Chart) []plot {
	out := make([]plot, len(c.Plots))
	for i, p := range c.Plots {
		out[i] = plot{Plot: p, Size: map[bool]string{true: "low", false: "tall"}[p.Low]}
		for _, t := range p.Y {
			out[i].Grid = append(out[i].Grid, gridLine{pct(1 - t.At), t.Text, t.At == 0})
		}
	}
	return out
}

type tick struct {
	X, Anchor string
	Lines     []string
}

func ticks(list []page.Tick) []tick {
	out := make([]tick, len(list))
	for i, t := range list {
		out[i] = tick{pct(t.At), "middle", strings.Split(t.Text, "\n")}
		if len(out[i].Lines) == 1 {
			switch {
			case t.At <= .04:
				out[i].Anchor = "start"
			case t.At >= .96:
				out[i].Anchor = "end"
			}
		}
	}
	return out
}

func heads(c page.Col) []string { return strings.Split(c.Head, "\n") }

// colClass is the class of a column.
func colClass(c page.Col) string {
	switch {
	case c.Right:
		return "r"
	case c.Fit:
		return "w1"
	}
	return ""
}

type rowCell struct {
	page.Cell
	Head  bool // the first cell names the row
	Class string
}

func row(t *page.Table, r page.Row) []rowCell {
	out := make([]rowCell, len(r.Cells))
	for i, c := range r.Cells {
		out[i] = rowCell{Cell: c, Head: i == 0, Class: colClass(t.Cols[min(i, len(t.Cols)-1)])}
	}
	return out
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// silent reports whether nothing of the head of a table is for the eye.
func silent(t *page.Table) bool {
	for _, c := range t.Cols {
		if !c.Silent {
			return false
		}
	}
	return true
}

// cellLook is the class of a cell in the look of design A.
func cellLook(t *page.Table, i int, c page.Cell) string {
	switch x := t.Cols[min(i, len(t.Cols)-1)]; {
	case x.Right:
		return "r"
	case x.Fit:
		return "fit"
	}
	return ""
}

// The trend as columns of weeks. Places are in percent of the width, so the drawing fits
// every window.
type (
	weekBar  struct{ Class, X, Y, W, H string }
	weekText struct{ Class, X, Y, Anchor, Text string }
	weekRow  struct {
		Day string
		N   []int
	}
	weekView struct {
		Bars  []weekBar
		Texts []weekText
		Names []string
		Rows  []weekRow
	}
)

func weeks(c *page.Chart) (out weekView) {
	if len(c.Plots) == 0 || c.Plots[0].Data == nil {
		return out
	}
	const ground, room = 190.0, 180.0
	const wide = .88 // the names of the last column stand at the right
	px := func(v float64) string { return fmt.Sprintf("%.1f", v) }
	p := c.Plots[0]
	for _, x := range p.Columns {
		out.Bars = append(out.Bars, weekBar{string(x.Fill), pct(x.Left * wide), px(ground - room*x.To), pct((x.Right - x.Left) * wide), px(max(room*(x.To-x.From)-1.5, 1))})
	}
	for _, d := range p.Dots {
		out.Texts = append(out.Texts, weekText{"e", pct(d.X * wide), px(ground - room*d.Y - 7), "middle", d.Text})
	}
	for _, e := range p.Ends {
		out.Texts = append(out.Texts, weekText{"", pct(wide + .01), px(ground - room*e.Y + 4), "start", e.Strong + " " + e.Text})
	}
	for i, t := range c.X {
		x := weekText{"", pct(t.At * wide), "210", "middle", t.Text}
		if i == 0 {
			x.X, x.Anchor = "0", "start"
		}
		out.Texts = append(out.Texts, x)
	}
	for _, s := range p.Data.Series {
		out.Names = append(out.Names, s.Name)
	}
	for i, day := range p.Data.Names {
		r := weekRow{Day: day}
		for _, s := range p.Data.Series {
			r.N = append(r.N, s.Values[i])
		}
		out.Rows = append(out.Rows, r)
	}
	return out
}
