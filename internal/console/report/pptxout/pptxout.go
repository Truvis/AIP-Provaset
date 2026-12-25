// Package pptxout writes a few slides (.pptx, ECMA-376) from the same page.Page
// as the other formats. A slide shows one section: its answer, its chart or the
// first rows of its list. Text, tables and charts can be changed in PowerPoint:
// a chart carries its numbers in a small workbook.
//
// The first slide has the section about the report, the last one what it cannot
// tell. A list that is longer than a slide says how many rows it has. The last
// slide names the sections that have no slide.
package pptxout

import (
	"bytes"
	"context"
	"fmt"
	"image"
	_ "image/jpeg" // the size of a logo
	_ "image/png"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// Options say how the file is made.
type Options struct {
	// At is the time of the data. It stands in the file as the time it was made.
	At time.Time
	// List names the file with the whole lists, "" when the report has none.
	List string
	// Every is set for a report whose sections somebody chose: none of them is
	// left out because another one says the same.
	Every bool
}

// A slide of 16 to 9 in points. One point is 12,700 of the units of the file.
const (
	slideWidth, slideHeight = 960.0, 540.0
	edge                    = 44.0
	content                 = slideWidth - 2*edge
	emu                     = 12700
)

// mostRows is the most rows of a list on a slide.
const mostRows = 10

// leftOut are sections that a deck does not show, because they repeat another
// one or are made for reading.
var leftOut = map[string]bool{"period_flow": true, "targets_short": true, "policy": true, "definitions": true, "check_again": true, "unchanged": true}

type deck struct {
	ctx    context.Context
	pack   *ooxml.Package
	page   *page.Page
	opts   Options
	accent string
	slides int
	charts int
	media  int
	logo   *logo
	rows   int
	// absent are the names of the sections without a slide, nothing those that
	// have one sentence: that there is nothing to list.
	absent  []string
	nothing []paragraph
}

type logo struct {
	name       string
	wide, high float64
}

var accentForm = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// Write writes the slides and returns the number of rows of lists that they
// show.
func Write(ctx context.Context, out io.Writer, p *page.Page, opts Options) (rows int, err error) {
	d := &deck{ctx: ctx, pack: ooxml.New(opts.At), page: p, opts: opts, accent: strings.TrimPrefix(page.ColourInk, "#")}
	if accentForm.MatchString(p.Brand.Accent) {
		d.accent = strings.ToLower(p.Brand.Accent[1:])
	}
	if len(p.Brand.Logo) > 0 {
		c, kind, err := image.DecodeConfig(bytes.NewReader(p.Brand.Logo))
		if err != nil {
			return 0, fmt.Errorf("the logo cannot be read: %w", err)
		}
		d.logo = &logo{name: "logo." + kind, wide: 40 * float64(c.Width) / float64(c.Height), high: 40}
		if d.logo.wide > 200 {
			d.logo.high, d.logo.wide = d.logo.high*200/d.logo.wide, 200
		}
		d.pack.Add("ppt/media/"+d.logo.name, "image/"+kind, p.Brand.Logo)
	}
	for _, s := range p.Sections {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if err := d.section(s); err != nil {
			return 0, err
		}
	}
	d.frame()
	return d.rows, d.pack.Write(out, ooxml.Properties{Title: p.Title, Subject: p.Subtitle, Author: p.Brand.Name, Program: brand.Name})
}

func (d *deck) section(s page.Section) error {
	switch {
	case s.Key == core.SectionAbout:
		d.opening(s)
		return nil
	case s.Key == core.SectionLimits:
		d.quiet()
		d.closing(s)
		return nil
	case leftOut[s.Key] && !d.opts.Every:
		d.absent = append(d.absent, s.Name)
		return nil
	}
	if len(s.Blocks) > 0 {
		if a, ok := s.Blocks[0].(page.Answer); ok {
			return d.statement(s, a)
		}
	}
	return d.plain(s)
}

// opening is the first slide: what the report is, and the section about it.
func (d *deck) opening(s page.Section) {
	c := d.slide("titleLayout")
	p := d.page
	y := 60.0
	if d.logo != nil {
		c.picture("../media/"+d.logo.name, edge, y, d.logo.wide, d.logo.high, "Logo of "+p.Brand.Name)
		c.box("Sender", edge+d.logo.wide+12, y, 440-d.logo.wide-12, d.logo.high, style{size: 18, bold: true, middle: true}, text(p.Brand.Name))
	} else {
		c.box("Sender", edge, y, 440, 40, style{size: 18, bold: true, middle: true}, text(p.Brand.Name))
	}
	size := 38.0
	lines := linesOf(p.Title, size, 440, true)
	for lines > 4 && size > 22 {
		size -= 4
		lines = linesOf(p.Title, size, 440, true)
	}
	c.placeholder("ctrTitle", style{size: size}, text(p.Title))
	sub := []paragraph{{spans: text(p.Subtitle)}, {spans: text(p.State)}}
	for _, l := range p.Brand.By {
		sub = append(sub, paragraph{spans: text(l)})
	}
	for _, l := range p.Cover {
		sub = append(sub, paragraph{spans: text(l), before: 8})
	}
	c.placeholder("subTitle", style{}, nil, sub...)

	c.box("About this report", 548, 60, 368, 24, style{size: 15, bold: true, colour: d.accent}, text(s.Name))
	y = 92
	for _, b := range s.Blocks {
		f, ok := b.(page.Facts)
		if !ok {
			continue
		}
		var rows [][]cell
		for _, x := range f.Items {
			rows = append(rows, []cell{{lines: one(page.Span{Text: x.Name, Style: page.Quiet})}, {lines: []page.Line{{Spans: x.Text}}}})
		}
		widths := []float64{92, 276}
		size := 13.0
		for high := 1000.0; high > 390 && size > 9; size-- {
			high = 0
			for _, r := range rows {
				high += float64(linesOf(page.PlainText(r[1].lines[0].Spans), size, widths[1]-10, false))*size*1.2 + 5
			}
			if high <= 390 {
				break
			}
		}
		c.table("What the report is about", edge+504, y, widths, nil, rows, size, true)
	}
	c.end()
}

// statement is a slide that says one thing: the sentence is its title.
func (d *deck) statement(s page.Section, a page.Answer) error {
	c := d.slide("statementLayout")
	size := 36.0
	for linesOf(a.Text, size, content, true) > 2 && size > 22 {
		size -= 2
	}
	c.placeholder("title", style{size: size}, text(strings.TrimSuffix(a.Text, ".")))
	y := 226.0
	for _, b := range s.Blocks[1:] {
		switch x := b.(type) {
		case page.Para:
			size, colour := 18.0, ink2
			if x.Look == page.Small {
				size = 14
			}
			h := c.para(edge, y, content, style{size: size, colour: colour}, x.Spans)
			y += h + 10
		case page.Figures:
			y = max(y+8, 330)
			const gap = 16.0
			wide := (content - gap*float64(len(x)-1)) / float64(max(len(x), 1))
			for i, f := range x {
				at := edge + float64(i)*(wide+gap)
				c.panel(at, y, wide, 122)
				c.box("Figure", at+16, y+10, wide-32, 56, style{size: 44, bold: true, middle: true}, text(f.Number))
				c.box("What it counts", at+16, y+68, wide-32, 46, style{size: 14, colour: ink2}, text(f.Label))
			}
			y += 122
		case *page.Table:
			if x.Data != nil && len(x.Data.Names) > 0 && y < 380 {
				c.bars(x.Data, s, edge, y+4, content, 486-y-4)
				y = 486
			}
		case *page.Chart:
			if y < 380 {
				y += c.chart(x, edge, y+4, content, 486-y-4)
			}
		}
		if y > 470 {
			break
		}
	}
	return c.end()
}

// plain is a slide with the name of a section, its remark, and a chart, a table
// or text.
func (d *deck) plain(s page.Section) error {
	blocks := s.Blocks
	if !slices.ContainsFunc(blocks, func(b page.Block) bool {
		switch b.(type) {
		case page.MachineHead, page.Finding, nil:
			return false
		}
		return true
	}) || slices.ContainsFunc(blocks, func(b page.Block) bool { _, ok := b.(page.MachineHead); return ok }) {
		d.absent = append(d.absent, s.Name)
		return nil
	}
	if x, ok := blocks[0].(page.Para); ok && len(blocks) == 1 && x.Look == page.Normal && s.Key != "text" {
		d.nothing = append(d.nothing, paragraph{spans: append([]page.Span{{Text: s.Name + ". ", Style: page.Strong}}, x.Spans...), after: 9})
		return nil
	}
	if s.Empty { // several of them, put together by the page
		for _, b := range blocks {
			if x, ok := b.(page.Para); ok {
				d.nothing = append(d.nothing, paragraph{spans: x.Spans, after: 9})
			}
		}
		return nil
	}
	c := d.slide("contentLayout")
	c.placeholder("title", style{size: titleSize(s.Name)}, text(s.Name))
	c.placeholder("body", style{}, text(s.Note))
	y := 122.0
	switch {
	case s.Note == "":
		y = 104
	case linesOf(s.Note, 14, content, false) > 1:
		y = 136
	}
	c.blocks(blocks, edge, y, content, s)
	return c.end()
}

// quiet is one slide for the sections that found nothing to list.
func (d *deck) quiet() {
	if len(d.nothing) == 0 {
		return
	}
	c := d.slide("contentLayout")
	c.placeholder("title", style{}, text("Nothing to list"))
	c.placeholder("body", style{}, text("The report looked for these. Each sentence says what it found."))
	c.box("Sections without a list", edge, 126, content, 350, style{size: 15}, nil, d.nothing...)
	c.end()
}

// titleSize is 0 for a title that fits as the layout has it.
func titleSize(s string) float64 {
	size := 30.0
	for linesOf(s, size, content, true) > 1 && size > 18 {
		size -= 2
	}
	if size == 30 {
		return 0
	}
	return size
}

// closing is the last slide: what the report cannot tell, and what the slides
// leave out.
func (d *deck) closing(s page.Section) {
	c := d.slide("contentLayout")
	c.placeholder("title", style{size: titleSize(s.Name)}, text(s.Name))
	c.placeholder("body", style{}, nil)
	var list []paragraph
	for _, b := range s.Blocks {
		if x, ok := b.(page.Para); ok {
			list = append(list, paragraph{spans: x.Spans, after: 9})
		}
	}
	y := 116.0
	c.box("Limits", edge, y, content, 280, style{size: 15}, nil, list...)
	var more []string
	if n := d.page.TotalRows; n > d.rows {
		where := ""
		if d.opts.List != "" {
			where = " All of them are in " + d.opts.List + "."
		}
		more = append(more, fmt.Sprintf("The slides show %s of %s rows of the lists.%s", number(d.rows), number(n), where))
	}
	if len(d.absent) > 0 {
		more = append(more, "These sections have no slide: "+strings.Join(d.absent, ", ")+". They are in the PDF, HTML and Word file of the report.")
	}
	if len(more) > 0 {
		c.panel(edge, 412, content, 66)
		c.box("Not on these slides", edge+16, 412, content-32, 66, style{size: 13, middle: true, colour: ink2}, text(strings.Join(more, " ")))
	}
	c.end()
}

func number(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func text(s string) []page.Span { return []page.Span{{Text: s}} }

func one(s page.Span) []page.Line { return []page.Line{{Spans: []page.Span{s}}} }
