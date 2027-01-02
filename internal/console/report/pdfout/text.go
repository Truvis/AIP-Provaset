package pdfout

import (
	"fmt"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/carlos7ags/folio/font"
	"github.com/carlos7ags/folio/layout"

	"provaset/internal/console/report/fonts"
	"provaset/internal/console/report/page"
)

// Sizes. One rem is 8.8 pt on paper, as in the stylesheet of the HTML report.
const (
	rem  = 8.8
	mm   = 72 / 25.4
	hair = 0.55 // a thin line
)

// faces are parsed once. A face is only read after that.
var faces = sync.OnceValues(func() (map[string]font.Face, error) {
	out := map[string]font.Face{}
	for _, name := range []string{"InstrumentSans-Regular", "InstrumentSans-Medium", "InstrumentSans-SemiBold", "InstrumentSansTabular-Regular", "InstrumentSansTabular-Medium", "InstrumentSansTabular-SemiBold",
		"SplineSansMono-Regular", "SplineSansMono-SemiBold", "NotoSans-Regular", "NotoSans-SemiBold", "NotoSansArabic-Regular", "NotoSansHebrew-Regular", "DroidSansFallback"} {
		f, err := font.ParseFont(fonts.PDF(name))
		if err != nil {
			return nil, fmt.Errorf("font %s: %w", name, err)
		}
		out[name] = f
	}
	return out, nil
})

// weight is how strong a text is.
type weight uint8

const (
	regular weight = iota
	medium
	semibold
)

var weightNames = [...]string{"Regular", "Medium", "SemiBold"}

// typesetter makes paragraphs. It belongs to one document, because it notes
// which letters of each font were used.
type typesetter struct {
	fonts map[string]*font.EmbeddedFont
	// covers remembers which font has a character, for each chain of fonts.
	covers map[string]map[rune]*font.EmbeddedFont
	// ink and quiet are the colours of text that has none of its own.
	ink, quiet string
	// letters are the runes of the glyphs that were used, for Sheets.
	letters map[*font.EmbeddedFont]map[uint16]rune
}

func newTypesetter() (*typesetter, error) {
	fs, err := faces()
	if err != nil {
		return nil, err
	}
	t := &typesetter{fonts: map[string]*font.EmbeddedFont{}, covers: map[string]map[rune]*font.EmbeddedFont{}, ink: page.ColourInk, quiet: page.ColourInk2, letters: map[*font.EmbeddedFont]map[uint16]rune{}}
	for name, f := range fs {
		t.fonts[name] = font.NewEmbeddedFont(f)
	}
	return t, nil
}

// look is how a text is set.
type look struct {
	size    float64 // in rem
	leading float64
	colour  string
	weight  weight
	tabular bool // digits of one width, for columns of numbers
	align   layout.Align
	spacing float64 // between letters, in parts of the size
}

// chain is the font for a style and those that step in for letters it lacks.
func chain(l look, s page.Style) (names []string) {
	w := l.weight
	if s.Has(page.Strong) {
		w = semibold
	}
	noto := "NotoSans-Regular"
	if w != regular {
		noto = "NotoSans-SemiBold"
	}
	first := "InstrumentSans-"
	if l.tabular {
		first = "InstrumentSansTabular-"
	}
	first += weightNames[w]
	if s.Has(page.Mono) {
		first = "SplineSansMono-Regular"
		if s.Has(page.Strong) {
			first = "SplineSansMono-SemiBold"
		}
	}
	return []string{first, noto, "NotoSansArabic-Regular", "NotoSansHebrew-Regular", "DroidSansFallback"}
}

const zeroWidthSpace = '\u200b'

// split cuts a text into pieces of one font. A character that no font has is
// written as its code, so it never disappears and never becomes an empty box.
// A letter and the marks above it stay together.
func (t *typesetter) split(text string, names []string) []layout.TextRun {
	key := strings.Join(names[:2], "+")
	covers := t.covers[key]
	if covers == nil {
		covers = map[rune]*font.EmbeddedFont{}
		t.covers[key] = covers
	}
	find := func(r rune) *font.EmbeddedFont {
		if f, ok := covers[r]; ok {
			return f
		}
		var found *font.EmbeddedFont
		for _, n := range names {
			if t.fonts[n].Face().GlyphIndex(r) != 0 {
				found = t.fonts[n]
				break
			}
		}
		covers[r] = found
		if found != nil {
			t.note(found, r)
		}
		return found
	}
	first := t.fonts[names[0]]
	if covers[' '] == nil { // what a line can have besides the letters of the text
		covers[' '] = first
		for _, r := range " \u00a0-[]U+0123456789ABCDEF" {
			t.note(first, r)
		}
	}
	text = strings.ToValidUTF8(text, "\uFFFD")
	var runs []layout.TextRun
	var b strings.Builder
	cur := first
	flush := func() {
		if b.Len() > 0 {
			runs = append(runs, layout.TextRun{Text: b.String(), Embedded: cur})
			b.Reset()
		}
	}
	use := func(f *font.EmbeddedFont) {
		if f != cur {
			flush()
			cur = f
		}
	}
	for i, r := range text {
		switch {
		case r == zeroWidthSpace:
			b.WriteRune(r)
			continue
		case r == ' ' || r == '\u00a0':
			// A space ends no Arabic or Hebrew text: the words around it are
			// put into their order together.
			if b.Len() == 0 {
				use(first)
			}
			b.WriteRune(r)
			continue
		}
		if unicode.Is(unicode.M, r) && b.Len() > 0 && cur.Face().GlyphIndex(r) != 0 {
			b.WriteRune(r)
			continue
		}
		// A hyphen or a digit in an Arabic or Hebrew name belongs to the name:
		// in a piece of its own it would stand on the wrong side.
		if (cur == t.fonts["NotoSansArabic-Regular"] || cur == t.fonts["NotoSansHebrew-Regular"]) && b.Len() > 0 && !unicode.IsLetter(r) && cur.Face().GlyphIndex(r) != 0 {
			b.WriteRune(r)
			continue
		}
		f := find(r)
		if f == nil {
			use(first)
			fmt.Fprintf(&b, "[U+%04X]", r)
			continue
		}
		// A letter followed by a mark that its font lacks goes with the mark.
		if next, _ := utf8.DecodeRuneInString(text[i+utf8.RuneLen(r):]); unicode.Is(unicode.M, next) && f.Face().GlyphIndex(next) == 0 {
			if g := find(next); g != nil && g.Face().GlyphIndex(r) != 0 {
				f = g
			}
		}
		use(f)
		b.WriteRune(r)
	}
	flush()
	return runs
}

// loosen puts places for a line break into a long name.
func loosen(s string) string {
	if len(s) < 12 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte(s[i])
		if i+1 < len(s) && strings.IndexByte(".-/_:@,", s[i]) >= 0 && strings.IndexByte(".-/_:@,", s[i+1]) < 0 {
			b.WriteRune(zeroWidthSpace)
		}
	}
	return b.String()
}

func colour(hex string) layout.Color { return layout.Hex(hex) }

// spanColour is the ink of a span.
func (t *typesetter) spanColour(l look, s page.Style) string {
	switch {
	case s.Has(page.Act):
		return page.ColourAct
	case s.Has(page.Attend):
		return page.ColourAttend
	case s.Has(page.Quiet):
		return t.quiet
	}
	return l.colour
}

// runs turns spans into runs.
func (t *typesetter) runs(spans []page.Span, l look) []layout.TextRun {
	var out []layout.TextRun
	for _, s := range spans {
		size := l.size * rem
		style := s.Style
		if style.Has(page.Mono) {
			size *= .92
		}
		if s.Mark != "" && s.Text != "" && utf8.RuneCountInString(s.Text) < 40 {
			// A sign and its word stay together.
			one := s
			one.Mark = ""
			one.Style |= page.Whole
			p := t.para([]page.Span{one}, l, 1e5)
			_, w := t.widths([]page.Span{one}, l)
			out = append(out, layout.RunInline(&signedText{sign: &sign{shapes: page.MarkShapes(s.Mark), box: page.MarkBox, size: size * 1.05, colour: s.Mark.Colour()}, text: p, width: w + size*1.4, hang: size * 1.4}))
			continue
		}
		if s.Mark != "" {
			out = append(out, layout.RunInline(&sign{shapes: page.MarkShapes(s.Mark), box: page.MarkBox, size: size * 1.05, gap: size * .12, colour: s.Mark.Colour()}))
		}
		text := s.Text
		if style.Has(page.Whole) {
			text = strings.ReplaceAll(text, " ", "\u00a0")
		} else if style.Has(page.Loose) {
			text = loosen(text)
		}
		ink := t.spanColour(l, style)
		if ink == t.quiet && style.Has(page.Strong) {
			ink = t.ink
		}
		if l.colour == t.quiet && style.Has(page.Strong) && !style.Has(page.Attend) {
			ink = t.ink
		}
		for _, r := range t.split(text, chain(l, style)) {
			r.FontSize = size
			r.Color = colour(ink)
			if l.spacing != 0 && !style.Has(page.Mono) {
				r.LetterSpacing = l.spacing * size
			}
			if style.Has(page.Mono) {
				r.LetterSpacing = -.015 * size
				// A space of this face is twice as wide as one of the text
				// around it.
				r.WordSpacing = -.28 * size
			}
			if s.Link != "" {
				line := colour(page.ColourControl)
				r.LinkURI, r.Decoration, r.DecorationColor = s.Link, layout.DecorationUnderline, &line
			}
			out = append(out, r)
		}
	}
	return out
}

// paragraph is a text that was broken into lines for one width.
type paragraph struct {
	plan   layout.LayoutPlan
	height float64
	hang   float64 // the lines stand so far to the right
	sign   *sign
}

func (t *typesetter) para(spans []page.Span, l look, width float64) *paragraph {
	p := &paragraph{}
	// A sign in front of the whole text hangs in the margin of it.
	if len(spans) > 0 && spans[0].Mark != "" {
		size := l.size * rem
		p.sign = &sign{shapes: page.MarkShapes(spans[0].Mark), box: page.MarkBox, size: size * 1.05, colour: spans[0].Mark.Colour()}
		p.hang = size * 1.5
		first := spans[0]
		first.Mark = ""
		spans = append([]page.Span{first}, spans[1:]...)
	}
	x := t.styled(spans, l)
	if x == nil {
		return p
	}
	p.plan = x.PlanLayout(layout.LayoutArea{Width: max(width-p.hang, 1), Height: 1e6, AtFragmentTop: true})
	p.height = p.plan.Consumed
	return p
}

func (t *typesetter) styled(spans []page.Span, l look) *layout.Paragraph {
	runs := t.runs(spans, l)
	if len(runs) == 0 {
		return nil
	}
	x := layout.NewStyledParagraph(runs...)
	x.SetLeading(l.leading).SetAlign(l.align).SetOrphans(0).SetWidows(0)
	return x
}

// widths are the narrowest and the widest useful width of a text.
func (t *typesetter) widths(spans []page.Span, l look) (least, most float64) {
	hang := 0.0
	if len(spans) > 0 && spans[0].Mark != "" {
		hang = l.size * rem * 1.5
		first := spans[0]
		first.Mark = ""
		spans = append([]page.Span{first}, spans[1:]...)
	}
	x := t.styled(spans, l)
	if x == nil {
		return hang, hang
	}
	return x.MinWidth() + hang + .2, x.MaxWidth() + hang + .2
}

// draw writes the lines at x, with y as the upper edge.
func (p *paragraph) draw(ctx layout.DrawContext, x, y float64) {
	if p.sign != nil {
		first := rem * 1.4
		if len(p.plan.Blocks) > 0 {
			first = p.plan.Blocks[0].Height
		}
		p.sign.draw(ctx, x, y-(first-p.sign.size)/2-.2)
	}
	for _, b := range p.plan.Blocks {
		drawBlock(ctx, b, x+p.hang, y)
	}
}

// drawBlock draws a placed block of the library with its links and children.
func drawBlock(ctx layout.DrawContext, b layout.PlacedBlock, x, y float64) {
	x, y = x+b.X, y-b.Y
	if b.Draw != nil {
		b.Draw(ctx, x, y)
	}
	for _, l := range b.Links {
		at, w := x, b.Width
		if l.W > 0 {
			at, w = x+l.X, l.W
		}
		ctx.Page.Links = append(ctx.Page.Links, layout.LinkArea{X: at, Y: y - b.Height, W: w, H: b.Height, URI: l.URI})
	}
	for _, c := range b.Children {
		drawBlock(ctx, c, x, y)
	}
	if b.PostDraw != nil {
		b.PostDraw(ctx, x, y)
	}
}

// sign is a small drawing. It is an element of the library, so that it can
// stand inside a line of text.
type sign struct {
	shapes    []page.Shape
	box, size float64
	gap       float64
	colour    string
}

func (s *sign) PlanLayout(layout.LayoutArea) layout.LayoutPlan {
	return layout.LayoutPlan{Status: layout.LayoutFull, Consumed: s.size, Blocks: []layout.PlacedBlock{{Width: s.size + s.gap, Height: s.size, Draw: func(ctx layout.DrawContext, x, y float64) {
		s.draw(ctx, x, y-s.size*.12)
	}}}}
}

// signedText is a sign with its word inside a line. It is as high as the line,
// so that the word stands on the same height as those around it.
type signedText struct {
	sign        *sign
	text        *paragraph
	width, hang float64
}

func (s *signedText) PlanLayout(layout.LayoutArea) layout.LayoutPlan {
	return layout.LayoutPlan{Status: layout.LayoutFull, Consumed: s.text.height, Blocks: []layout.PlacedBlock{{Width: s.width, Height: s.text.height, Draw: func(ctx layout.DrawContext, x, y float64) {
		s.sign.draw(ctx, x, y-(s.text.height-s.sign.size)/2-.2)
		s.text.draw(ctx, x+s.hang, y)
	}}}}
}

func (s *sign) draw(ctx layout.DrawContext, x, y float64) {
	c := ctx.Stream
	k := s.size / s.box
	col := colour(s.colour)
	c.SaveState()
	c.SetFillColorRGB(col.R, col.G, col.B)
	c.SetStrokeColorRGB(col.R, col.G, col.B)
	for _, f := range s.shapes {
		px, py := x+f.X*k, y-f.Y*k
		c.SetLineWidth(max(f.Width*k, .3))
		if f.Dash[0] > 0 {
			c.SetDashPattern([]float64{f.Dash[0] * k, f.Dash[1] * k}, 0)
		} else {
			c.SetDashPattern(nil, 0)
		}
		switch {
		case f.Low: // the lower half of a disc
			r := f.R * k
			const q = .5522847498
			c.MoveTo(px-r, py)
			c.CurveTo(px-r, py-q*r, px-q*r, py-r, px, py-r)
			c.CurveTo(px+q*r, py-r, px+r, py-q*r, px+r, py)
			c.ClosePath()
			c.Fill()
		case f.Half:
			// The right half of a disc, from two curves.
			r := f.R * k
			const q = .5522847498
			c.MoveTo(px, py+r)
			c.CurveTo(px+q*r, py+r, px+r, py+q*r, px+r, py)
			c.CurveTo(px+r, py-q*r, px+q*r, py-r, px, py-r)
			c.ClosePath()
			c.Fill()
		case len(f.Line) > 0:
			c.SetLineCap(2)
			for i, p := range f.Line {
				if i == 0 {
					c.MoveTo(x+p[0]*k, y-p[1]*k)
				} else {
					c.LineTo(x+p[0]*k, y-p[1]*k)
				}
			}
			c.Stroke()
			c.SetLineCap(0)
		default:
			c.Circle(px, py, f.R*k)
			if f.Filled {
				c.Fill()
			} else {
				c.Stroke()
			}
		}
	}
	c.RestoreState()
}
