package pdfout

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/carlos7ags/folio/content"
	"github.com/carlos7ags/folio/font"
	"github.com/carlos7ags/folio/layout"

	"provaset/internal/console/core"
	"provaset/internal/console/report/page"
)

// Sheets lays a report out and returns its first pages as drawings, with the number of all of
// them. They are the pages of the PDF: the same code draws them, and this file reads what it
// drew. So a preview cannot show another page than the file has.
//
// Nothing holds it back while a file is being made: it is for the few rows of a preview.
func Sheets(ctx context.Context, p *page.Page, opts Options, most int) (out []core.Sheet, pages int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the PDF writer failed: %v\n%s", r, debug.Stack())
		}
	}()
	c, w, size, err := set(ctx, p, opts)
	if err != nil {
		return nil, 0, err
	}
	for i, s := range c.sheets[:min(len(c.sheets), most)] {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		res := &layout.PageResult{Stream: content.NewStream()}
		e := &sheetElement{sheet: s, w: w, page: p, number: i + 1, of: len(c.sheets)}
		e.draw(layout.DrawContext{Stream: res.Stream, Page: res, ActualText: true}, 0, size.Height)
		sheet, err := w.set.read(res, size.Height)
		if err != nil {
			return nil, 0, err
		}
		for i := range sheet.Texts { // on a screen nothing breaks a line of a drawing
			sheet.Texts[i].Text = strings.ReplaceAll(sheet.Texts[i].Text, "\u00a0", " ")
		}
		sheet.Width, sheet.Height = round2(size.Width), round2(size.Height)
		out = append(out, sheet)
	}
	return out, len(c.sheets), nil
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// note remembers which letter a glyph is, for the way back from a drawing.
func (t *typesetter) note(f *font.EmbeddedFont, r rune) {
	if t.letters[f] == nil {
		t.letters[f] = map[uint16]rune{}
	}
	if g := f.Face().GlyphIndex(r); g != 0 {
		if _, known := t.letters[f][g]; !known {
			t.letters[f][g] = r
		}
	}
}

// state is what the operators of a page have set.
type state struct {
	fill, stroke string
	wide         float64
	dash         string
}

var (
	hexPart = regexp.MustCompile(`<([0-9A-F]*)>|(-?[0-9.]+)`)
	spoken  = regexp.MustCompile(`(?s)^/Span <</ActualText \((.*)\)>> BDC$`)
)

// read turns the operators of a page into shapes and lines of text. The writer uses a few of
// them, each on a line of its own, and an unknown one is an error that a test finds.
func (t *typesetter) read(res *layout.PageResult, high float64) (core.Sheet, error) {
	var out core.Sheet
	fonts := map[string]*font.EmbeddedFont{}
	for _, f := range res.Fonts {
		fonts[f.Name] = f.Embedded
	}
	names := map[*font.EmbeddedFont]string{}
	for name, f := range t.fonts {
		names[f] = name
	}
	cur := state{fill: "#000000", stroke: "#000000", wide: 1}
	var saved []state
	var path strings.Builder
	var place [6]float64 // of a picture
	var face *font.EmbeddedFont
	size, spacing, x, y := 0.0, 0.0, 0.0, 0.0
	said, toSay := "", false
	at := func(v float64) string { return strconv.FormatFloat(round2(v), 'f', -1, 64) }
	end := 0.0 // where the last text ended
	text := func(s string, w float64) {
		if s == "" {
			return
		}
		look := faceWord(names[face])
		n := len(out.Texts)
		if n > 0 {
			last := &out.Texts[n-1]
			gap := x - end
			if last.Font == look && last.Fill == cur.fill && last.Size == round2(size) && last.Y == round2(high-y) && gap > -.02*size && gap < .7*size {
				if gap > .06*size {
					last.Text += " "
				}
				last.Text += s
				end = x + w
				last.W = round2(end - last.X)
				return
			}
		}
		end = x + w
		out.Texts = append(out.Texts, core.SheetText{X: round2(x), Y: round2(high - y), W: round2(w), Size: round2(size), Font: look, Fill: cur.fill, Text: s})
	}
	area := func(fill, stroke bool) {
		a := core.SheetArea{Path: path.String(), Fill: "none"}
		if fill {
			a.Fill = cur.fill
		}
		if stroke {
			a.Stroke, a.Wide, a.Dash = cur.stroke, round2(cur.wide), cur.dash
		}
		out.Areas = append(out.Areas, a)
		path.Reset()
	}
	for _, line := range strings.Split(string(res.Stream.Bytes()), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if m := spoken.FindStringSubmatch(line); m != nil {
			said, toSay = utf16Text(m[1]), true
			continue
		}
		words := strings.Fields(line)
		op := words[len(words)-1]
		if op == "TJ" || op == "Tj" {
			if face == nil {
				return out, fmt.Errorf("a preview has text without a font: %q", line)
			}
			var b strings.Builder
			w := 0.0
			upem := float64(max(face.Face().UnitsPerEm(), 1))
			for _, m := range hexPart.FindAllStringSubmatch(strings.TrimSuffix(line, op), -1) {
				if m[2] != "" {
					v, _ := strconv.ParseFloat(m[2], 64)
					w -= v / 1000 * size
					continue
				}
				glyphs, err := hex.DecodeString(m[1])
				if err != nil {
					return out, err
				}
				for i := 0; i+1 < len(glyphs); i += 2 {
					g := uint16(glyphs[i])<<8 | uint16(glyphs[i+1])
					if r, ok := t.letters[face][g]; ok {
						b.WriteRune(r)
					}
					w += float64(face.Face().GlyphAdvance(g))/upem*size + spacing
				}
			}
			s := b.String()
			if toSay { // the letters as they were written, and not as they were joined
				s, toSay = said, false
			}
			text(s, w)
			continue
		}
		v := make([]float64, 0, 6)
		for _, a := range words[:len(words)-1] {
			if n, err := strconv.ParseFloat(strings.Trim(a, "[]"), 64); err == nil {
				v = append(v, n)
			}
		}
		need := map[string]int{"rg": 3, "RG": 3, "w": 1, "m": 2, "l": 2, "c": 6, "re": 4, "Td": 2, "Tc": 1, "cm": 6}[op]
		if len(v) < need {
			return out, fmt.Errorf("a preview cannot read %q", line)
		}
		switch op {
		case "q":
			saved = append(saved, cur)
		case "Q":
			if n := len(saved); n > 0 {
				cur, saved = saved[n-1], saved[:n-1]
			}
		case "rg":
			cur.fill = rgb(v)
		case "RG":
			cur.stroke = rgb(v)
		case "w":
			cur.wide = v[0]
		case "d":
			cur.dash = ""
			if len(v) > 2 { // the last one is the phase
				cur.dash = at(v[0]) + " " + at(v[1])
			}
		case "m", "l":
			fmt.Fprintf(&path, "%s%s %s", map[string]string{"m": "M", "l": "L"}[op], at(v[0]), at(high-v[1]))
		case "c":
			fmt.Fprintf(&path, "C%s %s %s %s %s %s", at(v[0]), at(high-v[1]), at(v[2]), at(high-v[3]), at(v[4]), at(high-v[5]))
		case "re":
			fmt.Fprintf(&path, "M%s %sh%sv%sh%sz", at(v[0]), at(high-v[1]), at(v[2]), at(-v[3]), at(-v[2]))
		case "h":
			path.WriteByte('z')
		case "f", "f*":
			area(true, false)
		case "S":
			area(false, true)
		case "B":
			area(true, true)
		case "n":
			path.Reset()
		case "BT":
			x, y = 0, 0
		case "Td":
			x, y = x+v[0], y+v[1]
		case "Tc":
			spacing = v[0]
		case "Tf":
			face, size = fonts[strings.TrimPrefix(words[0], "/")], v[len(v)-1]
		case "cm":
			copy(place[:], v)
		case "Do":
			out.Images = append(out.Images, core.SheetImage{X: round2(place[4]), Y: round2(high - place[5] - place[3]), W: round2(place[0]), H: round2(place[3])})
		case "ET", "J", "j", "M", "EMC", "BDC", "BMC", "gs", "ri", "i", "Tw", "Tz":
		default:
			return out, fmt.Errorf("a preview cannot read %q", line)
		}
	}
	return out, nil
}

func rgb(v []float64) string {
	b := func(x float64) int { return int(math.Round(min(max(x, 0), 1) * 255)) }
	return fmt.Sprintf("#%02x%02x%02x", b(v[0]), b(v[1]), b(v[2]))
}

// faceWord is the font of a piece of text in the words of core.SheetText.
func faceWord(name string) string {
	mono, strong := strings.HasPrefix(name, "SplineSansMono"), strings.HasSuffix(name, "SemiBold")
	switch {
	case mono && strong:
		return "mono-semibold"
	case mono:
		return "mono"
	case strong:
		return "semibold"
	case strings.HasSuffix(name, "Medium"):
		return "medium"
	}
	return "regular"
}

// utf16Text reads a text of a PDF file: UTF-16 with escapes of its own.
func utf16Text(s string) string {
	var raw []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			raw = append(raw, s[i])
			continue
		}
		i++
		if k := strings.IndexByte("nrtbf", s[i]); k >= 0 {
			raw = append(raw, "\n\r\t\b\f"[k])
		} else if s[i] >= '0' && s[i] <= '7' && i+2 < len(s) {
			n, _ := strconv.ParseUint(s[i:i+3], 8, 8)
			raw, i = append(raw, byte(n)), i+2
		} else {
			raw = append(raw, s[i])
		}
	}
	var units []uint16
	for i := 0; i+1 < len(raw); i += 2 {
		if u := uint16(raw[i])<<8 | uint16(raw[i+1]); u != 0xFEFF {
			units = append(units, u)
		}
	}
	return string(utf16.Decode(units))
}
