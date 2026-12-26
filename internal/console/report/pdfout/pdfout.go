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
	w := &writer{ctx: ctx, set: set, paper: paper{width: size.Width, height: size.Height, left: 16 * mm, right: 16 * mm, top: 13 * mm, bottom: 17 * mm}}
	accent := page.ColourInk
	if accentForm.MatchString(p.Brand.Accent) {
		accent = strings.ToLower(p.Brand.Accent)
	}

	c := &composer{ctx: ctx, paper: w.paper, accent: accent}
	c.newSheet()
	if err := w.masthead(c, p, accent); err != nil {
		return nil, nil, size, err
	}
	for _, s := range p.Sections {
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

// section lays out a section of the page.
func (w *writer) section(s page.Section, accent string) section {
	out := section{name: s.Name, wide: s.Wide}
	name := look{size: 1.05, leading: 1.3, colour: accent, weight: semibold, spacing: -.006}
	note := look{size: .88, leading: 1.4, colour: page.ColourInk2}
	width := w.paper.content()
	title := w.set.para(plainText(s.Name), name, width)
	more := page.Span{Text: ", continued", Style: page.Quiet}
	if s.Wide {
		_, most := w.set.widths(plainText(s.Name), name)
		from := max(most, marginColumn) + marginGap
		remark := w.set.para(plainText(s.Note), note, width-from)
		drop := (name.size*name.leading - note.size*note.leading) * rem * .7
		out.head = piece{height: max(title.height, remark.height+drop), draw: func(ctx layout.DrawContext, x, y float64) {
			title.draw(ctx, x, y)
			if s.Note != "" {
				remark.draw(ctx, x+from, y-drop)
			}
		}}
		out.short = w.textPiece([]page.Span{{Text: s.Name}, more}, name, width)
		out.pieces = w.blocks(s.Blocks, width)
		return out
	}
	title = w.set.para(plainText(s.Name), name, marginColumn)
	remark := w.set.para(plainText(s.Note), note, marginColumn)
	out.head = piece{height: title.height, draw: title.draw}
	if s.Note != "" {
		out.head = piece{height: title.height + .2*rem + remark.height, draw: func(ctx layout.DrawContext, x, y float64) {
			title.draw(ctx, x, y)
			remark.draw(ctx, x, y-title.height-.2*rem)
		}}
	}
	out.short = w.textPiece([]page.Span{{Text: s.Name}, more}, name, marginColumn)
	out.pieces = w.blocks(s.Blocks, width-marginColumn-marginGap)
	return out
}

// masthead draws the brand and the title at the top of the first page.
func (w *writer) masthead(c *composer, p *page.Page, accent string) error {
	width := w.paper.content()
	who := look{size: 1.12, leading: 1.45, colour: page.ColourInk, weight: semibold}
	logoHeight, logoWidth := 1.9*rem, 0.0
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
			if most := width * .4; logoWidth > most {
				logoHeight, logoWidth = logoHeight*most/logoWidth, most
			}
		}
	}
	from := 0.0
	if logoWidth > 0 {
		from = logoWidth + .7*rem
	}
	name := w.set.para(plainText(p.Brand.Name), who, width*.6-from)
	by := look{size: .88, leading: 1.35, colour: page.ColourInk2, align: layout.AlignRight}
	var lines []*paragraph
	high := 0.0
	for _, l := range p.Brand.By {
		x := w.set.para(plainText(l), by, width*.38)
		lines = append(lines, x)
		high += x.height
	}
	tall := max(high, name.height)
	if logoWidth > 0 {
		tall = max(tall, logoHeight)
	}
	c.add(w.paper.left, c.y, piece{draw: func(ctx layout.DrawContext, x, y float64) {
		if logo != nil {
			img := layout.NewImageElement(logo).SetSize(logoWidth, logoHeight)
			for _, b := range img.PlanLayout(layout.LayoutArea{Width: logoWidth + 1, Height: logoHeight + 1, AtFragmentTop: true}).Blocks {
				drawBlock(ctx, b, x, y-(tall-logoHeight)/2)
			}
		}
		name.draw(ctx, x+from, y-(tall-name.height)/2)
		at := (tall - high) / 2
		for _, l := range lines {
			l.draw(ctx, x+width*.62, y-at)
			at += l.height
		}
	}})
	c.y += tall + .8*rem
	c.add(w.paper.left, c.y, piece{draw: func(ctx layout.DrawContext, x, y float64) { rect(ctx, x, y, width, .22*rem, accent) }})
	c.y += .22*rem + 1.3*rem
	title := w.set.para(plainText(p.Title), look{size: 2.1, leading: 1.12, colour: page.ColourInk, weight: semibold, spacing: -.022}, width)
	c.add(w.paper.left, c.y, piece{draw: title.draw})
	c.y += title.height + .3*rem
	sub := w.set.para(plainText(p.Subtitle), look{size: 1, leading: 1.45, colour: page.ColourInk2}, width)
	c.add(w.paper.left, c.y, piece{draw: sub.draw})
	c.y += sub.height
	for _, s := range p.Cover {
		note := w.set.para(plainText(s), look{size: 1.05, leading: 1.45, colour: page.ColourInk}, min(width, 52*rem))
		c.add(w.paper.left, c.y+.6*rem, piece{draw: note.draw})
		c.y += note.height + .6*rem
	}
	c.y += 1.2 * rem
	c.cur.used = true
	return nil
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
