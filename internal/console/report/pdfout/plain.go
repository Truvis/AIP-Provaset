package pdfout

import (
	"context"
	"fmt"
	"strings"

	folioimage "github.com/carlos7ags/folio/image"
	"github.com/carlos7ags/folio/layout"

	"provaset/internal/console/report/page"
)

// The look of design A: a line with the name of the report and the day above every page, the
// answer as a large title, and rows with a thin line between them. No cover and no box.

// roomy are the texts of this look.
var roomy = looks{
	body:    look{size: 1.2, leading: 1.45, colour: page.ColourPlainInk},
	small:   look{size: 1.1, leading: 1.45, colour: page.ColourPlainInk2},
	lead:    look{size: 1.42, leading: 1.5, colour: page.ColourPlainInk2},
	limit:   look{size: 1.1, leading: 1.45, colour: page.ColourPlainInk2},
	big:     look{size: 2.75, leading: 1.14, colour: page.ColourPlainInk, weight: semibold, spacing: -.03},
	factual: look{size: 1.15, leading: 1.45, colour: page.ColourPlainInk},
	factKey: look{size: 1.15, leading: 1.45, colour: page.ColourPlainInk2},
	figure:  look{size: 2.75, leading: 1.1, colour: page.ColourPlainInk, weight: semibold, spacing: -.02},
	h3:      look{size: 1.42, leading: 1.4, colour: page.ColourPlainInk, weight: semibold, spacing: -.01},
	keyText: look{size: 1.1, leading: 1.4, colour: page.ColourPlainInk2},
	cell:    look{size: 1.16, leading: 1.42, colour: page.ColourPlainInk, tabular: true},
	cellSub: look{size: 1.1, leading: 1.42, colour: page.ColourPlainInk, tabular: true},
	head:    look{size: 1.04, leading: 1.3, colour: page.ColourPlainInk2, weight: medium, tabular: true},
	top:     .62 * rem, end: .62 * rem,
}

const (
	badgeWide = 6.2 * rem
	badgeHigh = 1.9 * rem
	plainHead = 3.1 * rem // the line above every page with the room below it
)

// plainPages lays a report out in this look.
func (w *writer) plainPages(ctx context.Context, p *page.Page, accent string) (*composer, error) {
	w.plain, w.looks = true, roomy
	w.set.ink, w.set.quiet = page.ColourPlainInk, page.ColourPlainInk2
	w.paper.left, w.paper.right, w.paper.top, w.paper.bottom, w.paper.running = 17*mm, 17*mm, 14*mm, 18*mm, plainHead
	c := &composer{ctx: ctx, paper: w.paper, accent: accent}
	c.newSheet()
	c.y = w.paper.top + plainHead + .5*rem
	width := w.paper.content()
	if err := w.sender(c, p, width); err != nil {
		return nil, err
	}
	head := section{name: p.Title}
	add := func(spans []page.Span, l look, gap float64) {
		x := w.textPiece(spans, l, width)
		if x.gap = gap; x.height > 0 {
			head.pieces = append(head.pieces, x)
		}
	}
	title := w.big
	if len([]rune(p.Says)) > 60 {
		title.size = 2.2
	}
	add(plainText(p.Says), title, 0)
	add(p.More, w.lead, .7*rem)
	for _, s := range p.Cover {
		add(plainText(s), w.lead, .7*rem)
	}
	if err := c.place(head); err != nil {
		return nil, err
	}
	for _, s := range p.Sections {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := c.place(w.plainSection(s, width)); err != nil {
			return nil, err
		}
	}
	// The last paragraph alone on a page looks like a mistake, so it may come closer to the foot.
	c.bottom += 1.6 * rem
	return c, c.place(section{pieces: []piece{w.textPiece(p.Source, w.small, width)}})
}

// sender draws who sends the report: a logo, or the name of a brand. Without a brand the name
// of the product stands at the foot of every page.
func (w *writer) sender(c *composer, p *page.Page, width float64) error {
	high, wide := 3*rem, 0.0
	var logo *folioimage.Image
	var err error
	if len(p.Brand.Logo) > 0 {
		switch p.Brand.LogoType {
		case "image/png":
			logo, err = folioimage.NewPNG(p.Brand.Logo)
		case "image/jpeg":
			logo, err = folioimage.NewJPEG(p.Brand.Logo)
		}
		if err != nil {
			return fmt.Errorf("the logo cannot be read: %w", err)
		}
	}
	if logo == nil && len(p.Brand.By) == 0 {
		return nil
	}
	if logo != nil {
		if wide = high * logo.AspectRatio(); wide > width*.4 {
			high, wide = high*width*.4/wide, width*.4
		}
	}
	from := 0.0
	if wide > 0 {
		from = wide + .9*rem
	}
	name := w.set.para(plainText(p.Brand.Name), look{size: 1.5, leading: 1.3, colour: page.ColourPlainInk, weight: semibold, spacing: -.01}, width*.6-from)
	var by []*paragraph
	tall := 0.0
	for _, l := range p.Brand.By {
		x := w.set.para(plainText(l), look{size: 1.04, leading: 1.4, colour: page.ColourPlainInk2, align: layout.AlignRight}, width*.38)
		by = append(by, x)
		tall += x.height
	}
	all := max(high, name.height, tall)
	y := c.y
	c.add(w.paper.left, y, piece{draw: func(ctx layout.DrawContext, x, y float64) {
		if logo != nil {
			img := layout.NewImageElement(logo).SetSize(wide, high)
			for _, b := range img.PlanLayout(layout.LayoutArea{Width: wide + 1, Height: high + 1, AtFragmentTop: true}).Blocks {
				drawBlock(ctx, b, x, y-(all-high)/2)
			}
		}
		name.draw(ctx, x+from, y-(all-name.height)/2)
		at := y - (all-tall)/2
		for _, l := range by {
			l.draw(ctx, x+width*.62, at)
			at -= l.height
		}
	}})
	c.y += all + 1.6*rem
	return nil
}

func (w *writer) plainSection(s page.Section, width float64) section {
	out := section{name: s.Name, pieces: w.blocks(s.Blocks, width)}
	name := strings.TrimSpace(s.Name)
	if name == "" { // the head says what it is
		out.head, out.short = piece{}, piece{}
		out.name = ""
		return out
	}
	title := w.set.para(plainText(name), w.h3, width)
	out.head = piece{height: title.height + .35*rem, draw: title.draw}
	out.short = w.textPiece([]page.Span{{Text: name}, {Text: ", continued", Style: page.Quiet}}, w.h3, width)
	out.short.height += .35 * rem
	return out
}

// plain draws the head and the foot of a page.
func (e *sheetElement) plain(ctx layout.DrawContext, x, y float64) {
	w, p := e.w, e.page
	width, left := w.paper.content(), x+w.paper.left
	l := look{size: 1.06, leading: 1.3, colour: page.ColourPlainInk}
	strong := l
	strong.weight = semibold
	right := l
	right.colour, right.align = page.ColourPlainInk2, layout.AlignRight
	top := y - w.paper.top
	w.set.para(plainText(shorten(w, p.Title, strong, width*.66)), strong, width*.68).draw(ctx, left, top)
	w.set.para(plainText(p.Date), right, width*.3).draw(ctx, left+width*.7, top)
	accent := page.ColourPlainInk
	if accentForm.MatchString(p.Brand.Accent) {
		accent = strings.ToLower(p.Brand.Accent)
	}
	at := top - l.size*l.leading*rem - .55*rem
	line(ctx, left, at, left+width, at, accent, 1.3)
	for _, d := range e.sheet.draws {
		d.draw(ctx, x+d.x, y-d.y)
	}
	foot := look{size: 1, leading: 1.3, colour: page.ColourPlainInk2, tabular: true}
	at = y - w.paper.height + 9*mm + foot.size*foot.leading*rem
	w.set.para(plainText(shorten(w, p.Foot(), foot, width*.8)), foot, width*.82).draw(ctx, left, at)
	foot.align = layout.AlignRight
	w.set.para(plainText(fmt.Sprintf("%d of %d", e.number, e.of)), foot, width*.16).draw(ctx, left+width*.84, at)
}

// levels draws the severities side by side: a number, a bar in the colour, and the name.
func (w *writer) levels(list page.Levels, width float64) piece {
	const gap = .4 * rem
	each := (width - gap*float64(len(list)-1)) / float64(len(list))
	type one struct{ number, name *paragraph }
	var cols []one
	h := 0.0
	for _, x := range list {
		number := w.figure
		if x.N == 0 {
			number.colour = page.ColourPlainInk2
		}
		o := one{w.set.para(plainText(thousands(x.N)), number, each), w.set.para(plainText(x.Name), w.small, each)}
		h = max(h, o.number.height+1.5*rem+o.name.height)
		cols = append(cols, o)
	}
	return piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
		for i, o := range cols {
			at := x + float64(i)*(each+gap)
			o.number.draw(ctx, at, y)
			round(ctx, at, y-o.number.height-.3*rem, each, .55*rem, .18*rem, page.FillColour(list[i].Fill))
			o.name.draw(ctx, at, y-o.number.height-1.3*rem)
		}
	}}
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// round is a rectangle with round corners. y is its upper edge.
func round(ctx layout.DrawContext, x, y, w, h, r float64, hex string) {
	c, col := ctx.Stream, colour(hex)
	c.SaveState()
	c.SetFillColorRGB(col.R, col.G, col.B)
	c.RoundedRect(x, y-h, w, h, r)
	c.Fill()
	c.RestoreState()
}

// plainRow is a row of a table in this look. What a person has to copy stands in a box, and a
// short row has everything in its middle.
func (w *writer) plainRow(t *page.Table, r page.Row, widths, at []float64, width float64) piece {
	top, end := w.top, w.end
	if r.Kind == page.Group {
		top, end = 1.5*rem, .55*rem
	}
	type one struct {
		x, y, wide float64
		p          *paragraph
		code       bool
	}
	type column struct {
		texts []one
		high  float64
	}
	cols := make([]column, len(r.Cells))
	high, lines := 0.0, 0
	for i, c := range r.Cells {
		wide := widths[i]
		if r.Kind == page.Group {
			wide = width
		}
		y := 0.0
		if c.Badge.Text != "" {
			y = badgeHigh
		}
		for k, l := range c.Lines {
			lk := w.rowLook(r.Kind, i == 0)
			if l.Small {
				lk = w.cellSub
			}
			if t.Cols[i].Right && r.Kind != page.Group {
				lk.align = layout.AlignRight
			}
			x := one{x: at[i], y: y, wide: wide, code: l.Code}
			if l.Code {
				const pad = .55 * rem
				lk.size, lk.leading, lk.align = 1.02, 1.5, layout.AlignLeft
				x.p = w.fitting(l.Spans, lk, wide-2*pad, w.paper.height*.4)
				x.x, x.y = at[i]+pad, y+pad+.2*rem
				y += x.p.height + 2*pad + .5*rem
			} else {
				if k > 0 {
					y += .08 * rem
					x.y = y
				}
				x.p = w.fitting(l.Spans, lk, wide, w.paper.height*.5)
				y += x.p.height
			}
			cols[i].texts = append(cols[i].texts, x)
		}
		cols[i].high = y
		high, lines = max(high, y), max(lines, len(c.Lines))
	}
	high = max(high, w.cell.size*w.cell.leading*rem)
	middle := r.Kind == page.Plain && high < 4.2*w.cell.size*rem
	h := top + high + end
	return piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
		switch r.Kind {
		case page.Group:
			line(ctx, x, y-h, x+width, y-h, page.ColourPlainInk, 1.1)
		default:
			line(ctx, x, y-h, x+width, y-h, page.ColourPlainRule, .7)
		}
		for i, c := range r.Cells {
			off := 0.0
			if middle {
				off = (high - cols[i].high) / 2
			}
			if c.Badge.Text != "" {
				at, y := x+at[i], y-top-off
				if !middle {
					y += .12 * rem
				}
				round(ctx, at, y, badgeWide, badgeHigh, .45*rem, page.FillColour(c.Badge.Fill))
				word := w.set.para(plainText(c.Badge.Text), look{size: 1, leading: 1.2, colour: page.InkOn(c.Badge.Fill), weight: semibold, align: layout.AlignCenter}, badgeWide)
				word.draw(ctx, at, y-(badgeHigh-word.height)/2)
			}
			if c.Bar != nil {
				drawBar(ctx, *c.Bar, x+at[i], y-top-(high-barHigh)/2, widths[i], barHigh, 0, 0)
			}
			if c.Square != "" {
				drawSquare(ctx, c.Square, x+at[i], y-top-(high-barHigh)/2, squareW, barHigh)
			}
			for _, o := range cols[i].texts {
				if o.code {
					const pad = .55 * rem
					round(ctx, x+o.x-pad, y-top-off-o.y+pad, o.wide, o.p.height+2*pad, .4*rem, page.ColourPlainWell)
				}
				o.p.draw(ctx, x+o.x, y-top-off-o.y)
			}
		}
	}}
}
