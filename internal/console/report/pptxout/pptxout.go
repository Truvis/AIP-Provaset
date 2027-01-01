// Package pptxout writes a few slides (.pptx, ECMA-376) from the same page.Page
// as the other formats. A slide shows one section: its answer, its chart or the
// first rows of its list. Text, tables and charts can be changed in PowerPoint:
// a chart carries its numbers in a small workbook.
//
// The first slide has the section about the report, the last one what it cannot
// tell. A list that is longer than a slide says how many rows it has, and a text
// of the sender goes on on the next one. The last slide names the sections that
// have no slide, and those of which something had no room.
package pptxout

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/draw"
	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// Options say how the file is made.
type Options struct {
	// At is the time of the data. It stands in the file as the time it was made.
	At time.Time
	// Every is set for a report whose sections somebody chose: none of them is
	// left out because another one says the same.
	Every bool
}

// A slide of 16 to 9 in points. One point is 12,700 of the units of the file.
const (
	slideWidth, slideHeight = 960.0, 540.0
	edge                    = 44.0
	content                 = slideWidth - 2*edge
	coverWide               = 520.0 // of the head on the first slide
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
	front  page.Front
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
	// partly are the sections of which a slide shows a part without saying so
	// itself.
	partly []string
	// doubts are why some of nothing can be wrong.
	doubts []string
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
		plate, x, y, err := draw.Plate(p.Brand.Logo)
		if err != nil {
			return 0, fmt.Errorf("the logo cannot be read: %w", err)
		}
		d.logo = &logo{name: "logo.png", wide: 40 * float64(x) / float64(y), high: 40}
		if d.logo.wide > 200 {
			d.logo.high, d.logo.wide = d.logo.high*200/d.logo.wide, 200
		}
		d.pack.Add("ppt/media/"+d.logo.name, "image/png", plate)
	}
	d.front = p.Front()
	d.opening()
	for _, s := range d.front.Sections {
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
	case s.Key == core.SectionLimits:
		d.quiet()
		d.closing(s)
		return nil
	case leftOut[s.Key] && !d.opts.Every:
		d.absent = append(d.absent, s.Name)
		return nil
	}
	if len(s.Blocks) > 0 {
		switch x := s.Blocks[0].(type) {
		case page.Answer:
			return d.statement(s, x)
		case page.Figures:
			return d.numbers(s, x)
		case page.Asks:
			var list []paragraph
			for i, a := range x.Items {
				spans := []page.Span{{Text: fmt.Sprintf("%d. ", i+1), Style: page.Strong}}
				if a.Do != "" {
					spans = append(spans, page.Span{Text: a.Do + " ", Style: page.Strong})
				}
				list = append(list, paragraph{spans: append(spans, page.Span{Text: a.Why}), after: 14})
			}
			d.flow(s.Name, x.Foot, list, 20)
			return nil
		}
	}
	return d.plain(s)
}

// opening is the first slide: what the report is, and the section about it.
func (d *deck) opening() {
	const name = "About this report"
	c := d.slide("titleLayout")
	p := d.page
	const wide = 440.0
	left, room := edge, wide
	if d.logo != nil {
		c.picture("../media/"+d.logo.name, edge, 60+(40-d.logo.high)/2, d.logo.wide, d.logo.high, "Logo of "+p.Brand.Name)
		left, room = left+d.logo.wide+12, room-d.logo.wide-12
	}
	size, _ := fitting([]paragraph{{spans: []page.Span{{Text: p.Brand.Name, Style: page.Strong}}}}, room, 96, 18, 9)
	c.box("Sender", left, 32, room, 96, style{size: size, bold: true, middle: true, colour: paper}, text(p.Brand.Name))
	size = 38.0
	says := d.front.Says
	for size > 16 && float64(linesOf(says, size, wide, true))*lineHigh(text(says), size)*.95 > 172 {
		size -= 2
	}
	c.placeholder("ctrTitle", style{size: size}, text(says))
	var sub []paragraph
	if len(d.front.More) > 0 {
		sub = append(sub, paragraph{spans: d.front.More, after: 6})
	}
	sub = append(sub, paragraph{spans: text(d.front.Kick)}, paragraph{spans: text(p.State)})
	for _, l := range p.Brand.By {
		sub = append(sub, paragraph{spans: text(l)})
	}
	var cover []paragraph
	for _, l := range p.Cover {
		cover = append(cover, paragraph{spans: text(l), before: 8})
	}
	// A long note of the sender gets a slide of its own.
	size, ok := fitting(append(slices.Clone(sub), cover...), wide, 150, 15, 12)
	if ok {
		sub, cover = append(sub, cover...), nil
	} else {
		size, _ = fitting(sub, wide, 150, 15, 8)
	}
	c.placeholder("subTitle", style{size: size}, nil, sub...)

	c.box("About this report", 548, 60, 368, 24, style{size: 15, bold: true, colour: d.accent}, text(name))
	var facts []page.Fact
	for _, x := range d.front.Short {
		value := page.Span{Text: x.Value, Style: page.Strong}
		if len(x.Text) > 0 {
			value.Text += ". "
		}
		facts = append(facts, page.Fact{Name: x.Name, Text: append([]page.Span{value}, x.Text...)})
	}
	facts = append(facts, d.front.Left...)
	size, ok = factSize(facts, 92, 276, 400)
	if ok {
		c.table("What the report is about", 548, 92, []float64{92, 276}, nil, factRows(facts), size, true)
	} else {
		c.box("Where it stands", 548, 92, 368, 40, style{size: 13, colour: ink2}, text("The next slide says what the report is about."))
	}
	c.end()
	if !ok {
		c := d.slide("contentLayout")
		c.placeholder("title", style{}, text(name))
		c.placeholder("body", style{}, nil)
		size, _ := factSize(facts, 150, content-150, 380)
		c.table("What the report is about", edge, 100, []float64{150, content - 150}, nil, factRows(facts), size, true)
		c.end()
	}
	if len(cover) > 0 {
		d.flow("A note of the sender", "It stands below the title of the report. No scan says this.", cover, 15)
	}
}

func factRows(list []page.Fact) (rows [][]cell) {
	for _, x := range list {
		rows = append(rows, []cell{{lines: one(page.Span{Text: x.Name, Style: page.Quiet})}, {lines: []page.Line{{Spans: x.Text}}}})
	}
	return rows
}

// factSize is the largest size at which facts have room.
func factSize(list []page.Fact, names, texts, room float64) (size float64, ok bool) {
	for size = 13; size >= 9; size-- {
		high := 0.0
		for _, r := range factRows(list) {
			high += max(r[0].high(size, names, false), r[1].high(size, texts, false)) + 5
		}
		if high <= room {
			return size, true
		}
	}
	return 9, false
}

// numbers is a slide with a few large numbers. Their sentence stands on the
// first slide.
func (d *deck) numbers(s page.Section, x page.Figures) error {
	c := d.slide("contentLayout")
	c.placeholder("title", style{size: titleSize(s.Name)}, text(s.Name))
	c.placeholder("body", style{}, text(s.Note))
	c.blocks(s.Blocks[1:], edge, c.figures(x, 140)+10, content, s)
	return d.done(c, s)
}

// figures draws the numbers side by side and returns where they end.
func (c *canvas) figures(x page.Figures, y float64) float64 {
	const gap = 16.0
	wide := (content - gap*float64(len(x)-1)) / float64(max(len(x), 1))
	for i, f := range x {
		at := edge + float64(i)*(wide+gap)
		c.panel(at, y, wide, 122)
		size := 44.0
		for size > 16 && widthOf(f.Number, size, true) > wide-32 {
			size -= 2
		}
		c.box("Figure", at+16, y+10, wide-32, 56, style{size: size, bold: true, middle: true}, text(f.Number))
		c.box("What it counts", at+16, y+68, wide-32, 46, style{size: 14, colour: ink2}, text(f.Label))
	}
	return y + 132
}

// statement is a slide that says one thing: the sentence is its title.
func (d *deck) statement(s page.Section, a page.Answer) error {
	says := strings.TrimSuffix(a.Text, ".")
	var c *canvas
	y := 226.0
	if slices.ContainsFunc(s.Blocks, func(b page.Block) bool {
		switch b.(type) {
		case *page.Table, *page.Chart:
			return true
		}
		return false
	}) { // a drawing needs the room that a sentence alone leaves empty
		c, y = d.slide("contentLayout"), 96
		c.placeholder("title", style{size: titleSize(says)}, text(says))
		c.placeholder("body", style{}, nil)
	} else {
		c = d.slide("statementLayout")
		size := 36.0
		for linesOf(says, size, content, true) > 2 && size > 22 {
			size -= 2
		}
		c.placeholder("title", style{size: size}, text(says))
	}
	for i, b := range s.Blocks[1:] {
		if y > 470 {
			c.lost = c.lost || slices.ContainsFunc(s.Blocks[i+1:], matters)
			break
		}
		switch x := b.(type) {
		case page.Para:
			size := 18.0
			if x.Look == page.Small {
				size = 14
			}
			for y+highOf(x.Spans, size, content, false) > 496 && size > 10 {
				size--
			}
			y += c.para(edge, y, content, style{size: size, colour: ink2}, x.Spans) + 10
		case page.Figures:
			y = c.figures(x, max(y+8, 330))
		case *page.Table:
			if x.Data != nil && len(x.Data.Names) > 0 {
				if y >= 380 {
					c.lost = true
					continue
				}
				high := min(486-y-4-after(s.Blocks[i+2:], content), 78+float64(len(x.Data.Names))*34)
				c.bars(x.Data, s, edge, y+4, content, high)
				y += high + 8
				continue
			}
			y = c.blocks([]page.Block{x}, edge, y+4, content, s)
		case *page.Chart:
			if y >= 380 {
				c.lost = true
				continue
			}
			y += c.chart(x, edge, y+4, content, 486-y-4)
		default:
			y = c.blocks([]page.Block{x}, edge, y, content, s)
		}
	}
	return d.done(c, s)
}

// done ends the slide of a section and notes whether all of it is there.
func (d *deck) done(c *canvas, s page.Section) error {
	if c.lost {
		d.partly = append(d.partly, s.Name)
	}
	return c.end()
}

// plain is a slide with the name of a section, its remark, and a chart, a table
// or text.
func (d *deck) plain(s page.Section) error {
	blocks := s.Blocks
	if s.Key == core.ReportText || s.Key == "intro" {
		var list []paragraph
		for _, b := range blocks {
			if x, ok := b.(page.Para); ok {
				list = append(list, paragraph{spans: x.Spans, after: 8})
			}
		}
		d.flow(s.Name, s.Note, list, 15)
		return nil
	}
	if slices.ContainsFunc(blocks, func(b page.Block) bool {
		switch b.(type) {
		case page.MachineHead, page.Finding:
			return true
		}
		return false
	}) {
		// Pages of detail are for reading. A slide has the same rows as a table.
		if s.Brief == nil {
			d.absent = append(d.absent, s.Name)
			return nil
		}
		blocks = slices.DeleteFunc(slices.Clone(blocks), func(b page.Block) bool { _, ok := b.(page.Para); return !ok })
		blocks = append(blocks, s.Brief)
	}
	if !slices.ContainsFunc(blocks, func(b page.Block) bool {
		if t, ok := b.(*page.Table); ok && t.Tight { // a calendar, which no slide can hold
			return false
		}
		return matters(b)
	}) {
		d.absent = append(d.absent, s.Name)
		return nil
	}
	if x, ok := blocks[0].(page.Para); ok && len(blocks) == 1 && x.Look == page.Normal {
		d.nothing = append(d.nothing, paragraph{spans: append([]page.Span{{Text: s.Lead(), Style: page.Strong}}, x.Spans...), after: 9})
		return nil
	}
	if s.Empty { // several of them, put together by the page
		for _, b := range blocks {
			if x, ok := b.(page.Para); ok {
				d.nothing = append(d.nothing, paragraph{spans: x.Spans, after: 9})
			}
		}
		if s.Doubt != "" && !slices.Contains(d.doubts, s.Doubt) {
			d.doubts = append(d.doubts, s.Doubt)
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
	return d.done(c, s)
}

// quiet puts the sections that found nothing to list on one slide.
func (d *deck) quiet() {
	note := "The report looked for these. Each sentence says what it found."
	if len(d.doubts) > 0 {
		note += " " + strings.Join(d.doubts, " ")
	}
	d.flow("Nothing to list", note, d.nothing, 15)
}

// titleSize is 0 for a title that fits as the layout has it.
func titleSize(s string) float64 {
	size := 30.0
	for linesOf(s, size, content, true) > 1 && size > 18 {
		size -= 2
	}
	for highOf([]page.Span{{Text: s, Style: page.Strong}}, size, content, true) > 46 && size > 12 {
		size--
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
	size, _ := fitting(list, content, 270, 15, 10)
	c.box("Limits", edge, 116, content, 270, style{size: size}, nil, list...)
	var more []string
	if n := d.page.TotalRows; n > d.rows {
		var files []string
		for _, x := range d.page.Sections {
			if x.Total > 0 && x.File != "" && !slices.Contains(files, x.File) {
				files = append(files, x.File)
			}
		}
		where := ""
		if len(files) > 0 {
			where = " All of them are in " + strings.Join(files, " and in ") + "."
		}
		more = append(more, fmt.Sprintf("The slides show %s of %s rows of the lists.%s", number(d.rows), number(n), where))
	}
	const whole = " in the PDF, HTML and Word file of the report."
	if len(d.absent) > 0 {
		more = append(more, "These sections have no slide: "+names(d.absent)+". They are"+whole)
	}
	if len(d.partly) > 0 {
		more = append(more, "These had no room for everything: "+names(d.partly)+". All of it is"+whole)
	}
	if len(more) > 0 {
		spans := text(strings.Join(more, " "))
		size, _ := fitting([]paragraph{{spans: spans}}, content-32, 80, 13, 9)
		c.panel(edge, 396, content, 92)
		c.box("Not on these slides", edge+16, 396, content-32, 92, style{size: size, middle: true, colour: ink2}, spans)
	}
	c.end()
}

// names lists the names of sections, and counts those behind the first ones.
func names(list []string) string {
	out, n := list[0], 1
	for n < len(list) && utf8.RuneCountInString(out)+utf8.RuneCountInString(list[n]) < 300 {
		out += ", " + list[n]
		n++
	}
	if n < len(list) {
		out += fmt.Sprintf(" and %d more", len(list)-n)
	}
	return out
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
