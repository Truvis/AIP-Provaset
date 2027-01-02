// Package pdfout writes a report as a PDF file (PDF/A-2b). It is the only
// package that knows the library github.com/carlos7ags/folio: the library sets
// text, embeds fonts and writes the file, and this package decides what stands
// where.
//
// The file has no tags for screen readers, because the library marks only the
// first page (docs/research/reporting.md section 9.3). The HTML report is the
// form for people who need them.
package pdfout

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/carlos7ags/folio/document"
	folioimage "github.com/carlos7ags/folio/image"
	"github.com/carlos7ags/folio/layout"

	"provaset/internal/brand"
	"provaset/internal/console/report/draw"
	"provaset/internal/console/report/page"
)

// Options say how the file is made.
type Options struct {
	Letter bool
	// At is the time of the data. It stands in the file as the time it was
	// made, so that the same data gives the same bytes.
	At time.Time
	// Timeout ends the work. Zero means DefaultTimeout.
	Timeout time.Duration
}

// DefaultTimeout is far more than the largest report needs.
const DefaultTimeout = 3 * time.Minute

// one is held while a PDF is made. A large one needs some hundred megabytes, so
// there is never more than one at a time.
var one sync.Mutex

// writer holds what the parts of one document share.
type writer struct {
	ctx   context.Context
	set   *typesetter
	paper paper
	looks
	// plain is set for the look of design A.
	plain bool
}

var accentForm = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// Write writes the report. A panic of the library becomes an error: a strange
// name in a report must not end the console.
func Write(ctx context.Context, out io.Writer, p *page.Page, opts Options) (pages int, err error) {
	if opts.Timeout == 0 {
		opts.Timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	one.Lock()
	defer one.Unlock()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the PDF writer failed: %v\n%s", r, debug.Stack())
		}
	}()
	return write(ctx, out, p, opts)
}

// Pages lays a report out and says how many pages it has, without writing it.
// It is for a small part of a report: nothing holds it back while another file
// is being made.
func Pages(ctx context.Context, p *page.Page, opts Options) (pages int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the PDF writer failed: %v\n%s", r, debug.Stack())
		}
	}()
	c, _, _, err := set(ctx, p, opts)
	if err != nil {
		return 0, err
	}
	return len(c.sheets), nil
}

// set lays the report out on pages.
func set(ctx context.Context, p *page.Page, opts Options) (*composer, *writer, document.PageSize, error) {
	size := document.PageSizeA4
	set, err := newTypesetter()
	if err != nil {
		return nil, nil, size, err
	}
	if opts.Letter {
		size = document.PageSizeLetter
	}
	w := &writer{ctx: ctx, set: set, looks: classic, paper: paper{width: size.Width, height: size.Height, left: 16 * mm, right: 16 * mm, top: 13 * mm, bottom: 17 * mm, running: runningHead}}
	accent := page.ColourInk
	if accentForm.MatchString(p.Brand.Accent) {
		accent = strings.ToLower(p.Brand.Accent)
	}

	if p.Plain {
		c, err := w.plainPages(ctx, p, accent)
		return c, w, size, err
	}
	c := &composer{ctx: ctx, paper: w.paper, accent: accent}
	c.newSheet()
	front := p.Front()
	if err := w.cover(c, p, front, accent); err != nil {
		return nil, nil, size, err
	}
	for _, s := range page.Compact(front.Sections) {
		if err := ctx.Err(); err != nil {
			return nil, nil, size, err
		}
		if err := c.place(w.section(s, accent)); err != nil {
			return nil, nil, size, err
		}
	}
	return c, w, size, nil
}

func write(ctx context.Context, out io.Writer, p *page.Page, opts Options) (int, error) {
	c, w, size, err := set(ctx, p, opts)
	if err != nil {
		return 0, err
	}
	doc := document.NewDocument(size)
	doc.SetMargins(layout.Margins{})
	doc.SetTagged(false)
	doc.SetAutoBookmarks(true)
	doc.Info.Title = p.Title
	doc.Info.Author = p.Brand.Name
	doc.Info.Creator = brand.Full()
	doc.Info.Producer = brand.Full()
	doc.Info.Language = "en"
	doc.Info.CreationDate = opts.At.UTC()
	doc.Info.ModDate = opts.At.UTC()
	doc.SetViewerPreferences(document.ViewerPreferences{DisplayDocTitle: true})
	doc.SetPdfA(document.PdfAConfig{Level: document.PdfA2B})
	for i, s := range c.sheets {
		if i > 0 {
			doc.Add(layout.NewAreaBreak())
		}
		doc.Add(&sheetElement{sheet: s, w: w, page: p, number: i + 1, of: len(c.sheets)})
	}
	var file bytes.Buffer
	if _, err := doc.WriteToWithContext(ctx, &file, document.WriteOptions{Deterministic: true}); err != nil {
		return 0, err
	}
	if _, err := out.Write(printLinks(file.Bytes())); err != nil {
		return 0, err
	}
	return len(c.sheets), nil
}

var linkBorder = regexp.MustCompile(`(/Subtype /Link /Rect \[[0-9. -]+\] )/Border \[0\.0 0\.0 0\.0\]`)

// printLinks gives every link the flag "print". PDF/A asks for it (ISO 19005-2,
// 6.3.2), and folio v0.11.1 has no way to set it. The new text is exactly as
// long as the old one, so every offset in the file stays right.
func printLinks(file []byte) []byte {
	return linkBorder.ReplaceAll(file, []byte("${1}/Border [0 0 0] /F 4 "))
}

// section lays out a section of the page: its name, a remark, and what it holds.
func (w *writer) section(s page.Section, accent string) section {
	name := look{size: 1.18, leading: 1.3, colour: accent, weight: semibold, spacing: -.01}
	note := look{size: .92, leading: 1.4, colour: page.ColourInk2}
	width := w.paper.content()
	out := section{name: s.Name}
	if a, ok := asks(s); ok {
		if p, ok := w.asks(s, a, name, note, accent, width); ok {
			out.pieces = []piece{p}
			return out
		}
	}
	title := w.set.para(plainText(s.Name), name, width)
	out.head = piece{height: title.height + .5*rem, draw: title.draw}
	if s.Note != "" {
		remark := w.set.para(plainText(s.Note), note, width)
		out.head = piece{height: title.height + .1*rem + remark.height + .6*rem, draw: func(ctx layout.DrawContext, x, y float64) {
			title.draw(ctx, x, y)
			remark.draw(ctx, x, y-title.height-.1*rem)
		}}
	}
	out.short = w.textPiece([]page.Span{{Text: s.Name}, {Text: ", continued", Style: page.Quiet}}, name, width)
	out.short.height += .5 * rem
	out.pieces = w.blocks(s.Blocks, width)
	return out
}

func asks(s page.Section) (page.Asks, bool) {
	if len(s.Blocks) == 0 {
		return page.Asks{}, false
	}
	a, ok := s.Blocks[0].(page.Asks)
	return a, ok
}

// mostBox is the highest box that is drawn in one piece. A longer text is set
// like any other.
const mostBox = 400

// asks draws the requests for a decision with their name in one box.
func (w *writer) asks(s page.Section, a page.Asks, name, note look, accent string, width float64) (piece, bool) {
	const bar, side, top = .34 * rem, 1.5 * rem, .85 * rem
	inner := width - 2*side
	h := top
	var list []placed
	put := func(x float64, p *paragraph, gap float64) {
		list = append(list, placed{x, h, p.draw})
		h += p.height + gap
	}
	put(side, w.set.para(plainText(s.Name), name, inner), .4*rem)
	if s.Note != "" {
		put(side, w.set.para(plainText(s.Note), note, inner), .4*rem)
	}
	number := look{size: 1, leading: 1.45, colour: accent, weight: semibold}
	for i, x := range a.Items {
		n := w.set.para(plainText(fmt.Sprint(i+1)), number, 1.4*rem)
		list = append(list, placed{side, h, n.draw})
		put(side+1.8*rem, w.set.para(askText(x), w.body, inner-1.8*rem), .35*rem)
	}
	h += .15 * rem
	put(side, w.set.para(plainText(a.Foot), look{size: .84, leading: 1.4, colour: page.ColourInk2}, inner), top)
	return piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
		rect(ctx, x, y, width, h, page.ColourBand)
		rect(ctx, x, y, bar, h, accent)
		for _, d := range list {
			d.draw(ctx, x+d.x, y-d.y)
		}
	}}, h <= mostBox
}

func askText(x page.AskItem) []page.Span {
	if x.Do == "" {
		return plainText(x.Why)
	}
	return []page.Span{{Text: x.Do + " ", Style: page.Strong}, {Text: x.Why}}
}

// cover draws the head of the first page: a field in the colour of the sender
// from edge to edge, with the answer as its title.
func (w *writer) cover(c *composer, p *page.Page, f page.Front, accent string) error {
	const paperWhite = page.ColourPaper
	width, left := w.paper.content(), w.paper.left
	logoHeight, logoWidth := 2*rem, 0.0
	var logo *folioimage.Image
	if len(p.Brand.Logo) > 0 {
		var err error
		switch p.Brand.LogoType {
		case "image/png":
			logo, err = folioimage.NewPNG(p.Brand.Logo)
		case "image/jpeg":
			logo, err = folioimage.NewJPEG(p.Brand.Logo)
		}
		if err != nil {
			return fmt.Errorf("the logo cannot be read: %w", err)
		}
		if logo != nil {
			logoWidth = logoHeight * logo.AspectRatio()
			if most := width * .35; logoWidth > most {
				logoHeight, logoWidth = logoHeight*most/logoWidth, most
			}
		}
	}
	y := 9 * mm
	var list []placed
	add := func(x, y float64, put func(layout.DrawContext, float64, float64)) {
		list = append(list, placed{x, y, put})
	}
	// The first line: who sends it, how to reach them, and the handling.
	const plate = .25 * rem // the paper around a logo, which can have any colour
	from := 0.0
	if logoWidth > 0 {
		from = logoWidth + 2*plate + .8*rem
	}
	name := w.set.para(plainText(p.Brand.Name), look{size: 1.15, leading: 1.45, colour: paperWhite, weight: semibold}, width*.55-from)
	labelWidth := 0.0
	label, labelColour := p.Label()
	labelLook := look{size: .8, leading: 1.3, colour: labelColour, weight: semibold}
	if label != "" {
		_, most := w.set.widths(plainText(label), labelLook)
		labelWidth = most + .9*rem
	}
	var by []*paragraph
	high := 0.0
	byWidth := width*.45 - rem - labelWidth
	for _, l := range p.Brand.By {
		x := w.set.para(plainText(l), look{size: .84, leading: 1.35, colour: paperWhite, align: layout.AlignRight}, byWidth)
		by = append(by, x)
		high += x.height
	}
	tall := max(high, name.height, 1.6*rem)
	if logoWidth > 0 {
		tall = max(tall, logoHeight+2*plate)
		at := y + (tall-logoHeight)/2
		add(0, at-plate, func(ctx layout.DrawContext, x, y float64) {
			rect(ctx, x, y, logoWidth+2*plate, logoHeight+2*plate, paperWhite)
		})
		add(plate, at, func(ctx layout.DrawContext, x, y float64) {
			img := layout.NewImageElement(logo).SetSize(logoWidth, logoHeight)
			for _, b := range img.PlanLayout(layout.LayoutArea{Width: logoWidth + 1, Height: logoHeight + 1, AtFragmentTop: true}).Blocks {
				drawBlock(ctx, b, x, y)
			}
		})
	}
	add(from, y+(tall-name.height)/2, name.draw)
	at := y + (tall-high)/2
	labelGap := 0.0
	if label != "" {
		labelGap = labelWidth + rem
		text := w.set.para(plainText(label), labelLook, labelWidth)
		box := text.height + .3*rem
		add(width-labelWidth, y+(tall-box)/2, func(ctx layout.DrawContext, x, y float64) {
			rect(ctx, x, y, labelWidth, box, "#000000")
			text.draw(ctx, x+.45*rem, y-.15*rem)
		})
	}
	for _, l := range by {
		add(width-labelGap-byWidth, at, l.draw)
		at += l.height
	}
	y += tall + 1.3*rem
	put := func(s []page.Span, l look, wide, gap float64) {
		l.colour = paperWhite
		x := w.set.para(s, l, wide)
		add(0, y, x.draw)
		y += x.height + gap
	}
	put(plainText(f.Kick), look{size: 1, leading: 1.45}, width, .45*rem)
	title := look{size: 2.2, leading: 1.12, weight: semibold, spacing: -.026}
	put(plainText(f.Says), title, w.balance(f.Says, title, width), .7*rem)
	if len(f.More) > 0 {
		put(f.More, look{size: 1.05, leading: 1.45}, min(width, 50*rem), .5*rem)
	}
	for _, s := range p.Cover {
		x := w.set.para(plainText(s), look{size: 1.05, leading: 1.45, colour: paperWhite}, min(width, 50*rem)-.9*rem)
		add(0, y+.2*rem, func(ctx layout.DrawContext, px, py float64) {
			rect(ctx, px, py, .2*rem, x.height, paperWhite)
			x.draw(ctx, px+.9*rem, py)
		})
		y += x.height + .5*rem
	}
	if f.Dots != nil {
		y = w.dots(f.Dots, accent, width, y+.4*rem, add)
	}
	y += 1.1 * rem
	c.add(0, 0, piece{draw: func(ctx layout.DrawContext, px, py float64) {
		rect(ctx, px, py, w.paper.width, y, accent)
		for _, d := range list {
			d.draw(ctx, px+left+d.x, py-d.y)
		}
	}})
	c.y = y + 1.4*rem
	c.cur.used = true
	if len(f.Short) > 0 {
		s := w.short(f.Short, width)
		c.add(left, c.y, s)
		c.y += s.height
		if len(f.Left) > 0 {
			also := w.set.para(f.Also(), look{size: .84, leading: 1.4, colour: page.ColourInk2}, width)
			c.add(left, c.y+.6*rem, piece{draw: also.draw})
			c.y += .6*rem + also.height
		}
		c.y += 1.3 * rem
	}
	return nil
}

// balance is the smallest width at which a title has no more lines than at the
// whole one, so that its last line does not have one word.
func (w *writer) balance(s string, l look, width float64) float64 {
	high := w.set.para(plainText(s), l, width).height
	if high < 1.5*l.size*l.leading*rem {
		return width
	}
	low, best := width/2, width
	for best-low > 4 {
		mid := (low + best) / 2
		if w.set.para(plainText(s), l, mid).height > high+.1 {
			low = mid
		} else {
			best = mid
		}
	}
	return best
}

// dots draws one dot for each machine and the key below them.
func (w *writer) dots(d *page.Dots, ground string, width, y float64, add func(x, y float64, draw func(layout.DrawContext, float64, float64))) float64 {
	const row = page.DotRow
	step := width / row
	r := step * .36
	n := 0
	for _, p := range d.Parts {
		from, many := n, p.N
		n += p.N
		add(0, y, func(ctx layout.DrawContext, x, y float64) {
			for i := range many {
				k := from + i
				dot(ctx, p.Fill, x+(float64(k%row)+.5)*step, y-(float64(k/row)+.5)*step, r, ground)
			}
		})
	}
	y += float64((n+row-1)/row)*step + .5*rem
	x := 0.0
	l := look{size: .88, leading: 1.4, colour: page.ColourPaper}
	for _, p := range d.Parts {
		text := []page.Span{{Text: fmt.Sprint(p.N), Style: page.Strong}, {Text: " " + p.Text}}
		_, most := w.set.widths(text, l)
		t := w.set.para(text, l, most+2)
		add(x, y, func(ctx layout.DrawContext, x, y float64) {
			dot(ctx, p.Fill, x+.4*rem, y-t.height/2, .36*rem, ground)
			t.draw(ctx, x+1.2*rem, y)
		})
		x += most + 2.6*rem
	}
	return y + l.size*l.leading*rem
}

func dot(ctx layout.DrawContext, f page.Fill, x, y, r float64, ground string) {
	c := ctx.Stream
	c.SaveState()
	defer c.RestoreState()
	switch f {
	case page.FillExposed:
		col := colour(draw.DotExposed)
		c.SetFillColorRGB(col.R, col.G, col.B)
		c.Circle(x, y, r)
		c.Fill()
	case page.FillVersion:
		s := &sign{shapes: page.MarkShapes(page.MarkByVersion), box: page.MarkBox, size: 2 * r * page.MarkBox / 13.5, colour: draw.DotVersion}
		s.draw(ctx, x-s.size/2, y+s.size/2)
	case page.FillAttend: // a thick ring
		col := colour(draw.DotLost)
		c.SetStrokeColorRGB(col.R, col.G, col.B)
		c.SetLineWidth(r * .5)
		c.Circle(x, y, r*.75)
		c.Stroke()
	default:
		col := colour(page.Mix(ground, page.DotQuiet))
		c.SetFillColorRGB(col.R, col.G, col.B)
		c.Circle(x, y, r)
		c.Fill()
	}
}

// short draws the four facts about the data side by side.
func (w *writer) short(list []page.Short, width float64) piece {
	const side, top = .9 * rem, .6 * rem
	each := width / float64(len(list))
	type one struct{ name, value, text *paragraph }
	var cols []one
	h := 0.0
	for i, x := range list {
		inner := each - side
		if i > 0 {
			inner -= side
		}
		o := one{w.set.para(plainText(x.Name), look{size: .84, leading: 1.4, colour: page.ColourInk2}, inner), w.set.para(plainText(x.Value), look{size: 1, leading: 1.4, colour: page.ColourInk, weight: semibold}, inner),
			w.set.para(x.Text, look{size: .82, leading: 1.4, colour: page.ColourInk2}, inner)}
		h = max(h, o.name.height+o.value.height+o.text.height)
		cols = append(cols, o)
	}
	h += 2 * top
	return piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
		line(ctx, x, y, x+width, y, page.ColourControl, hair)
		line(ctx, x, y-h, x+width, y-h, page.ColourControl, hair)
		for i, o := range cols {
			at := x + float64(i)*each
			if i > 0 {
				line(ctx, at, y, at, y-h, page.ColourRule, hair)
				at += side
			}
			o.name.draw(ctx, at, y-top)
			o.value.draw(ctx, at, y-top-o.name.height)
			o.text.draw(ctx, at, y-top-o.name.height-o.value.height)
		}
	}}
}

// sheetElement is a page for the library. It draws everything at its place.
type sheetElement struct {
	sheet      *sheet
	w          *writer
	page       *page.Page
	number, of int
}

func (e *sheetElement) PlanLayout(area layout.LayoutArea) layout.LayoutPlan {
	h := area.Height
	blocks := []layout.PlacedBlock{{Width: area.Width, Height: h, Draw: e.draw}}
	for _, n := range e.sheet.names {
		blocks = append(blocks, layout.PlacedBlock{Y: n.y, Width: area.Width, Height: 1, HeadingText: n.name, BookmarkLevel: 1})
	}
	return layout.LayoutPlan{Status: layout.LayoutFull, Consumed: h, Blocks: blocks}
}

func (e *sheetElement) draw(ctx layout.DrawContext, x, y float64) {
	if e.page.Plain {
		e.plain(ctx, x, y)
		return
	}
	w, p := e.w, e.page
	width := w.paper.content()
	left := x + w.paper.left
	if e.number > 1 {
		l := look{size: .86, leading: 1.3, colour: page.ColourInk2}
		right := l
		right.align = layout.AlignRight
		says := p.ShortState(func(s string) bool { _, most := w.set.widths(plainText(s), right); return most <= width*.53 })
		state := w.set.para(plainText(says), right, width*.55)
		title := w.set.para([]page.Span{{Text: firstLine(w, p.Title, width*.42), Style: page.Strong}}, l, width*.44)
		title.draw(ctx, left, y-w.paper.top)
		state.draw(ctx, left+width*.45, y-w.paper.top)
		at := y - w.paper.top - l.size*l.leading*rem - .5*rem
		line(ctx, left, at, left+width, at, page.ColourRule, hair)
	}
	for _, d := range e.sheet.draws {
		d.draw(ctx, x+d.x, y-d.y)
	}
	foot := look{size: .82, leading: 1.3, colour: page.ColourInk2, tabular: true}
	at := y - w.paper.height + 8*mm + foot.size*foot.leading*rem
	handling := p.Handling
	if p.Footer != "" {
		handling += ". " + p.Footer
	}
	w.set.para(plainText(shorten(w, handling, foot, width*.62)), foot, width*.64).draw(ctx, left, at)
	foot.align = layout.AlignRight
	w.set.para(plainText(fmt.Sprintf("%s\u00a0\u00a0\u00a0\u00a0\u00a0Page %d of %d", p.Number, e.number, e.of)), foot, width*.34).draw(ctx, left+width*.66, at)
}

// firstLine is what fits into one line of the running head.
func firstLine(w *writer, s string, width float64) string {
	return shorten(w, s, look{size: .86, leading: 1.3, weight: semibold, colour: page.ColourInk}, width)
}

func shorten(w *writer, s string, l look, width float64) string {
	if _, most := w.set.widths(plainText(s), l); most <= width {
		return s
	}
	r := []rune(s)
	lo, hi := 0, len(r)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if _, most := w.set.widths(plainText(string(r[:mid])+" [...]"), l); most <= width {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return strings.TrimSpace(string(r[:lo])) + " [...]"
}
