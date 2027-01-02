package pdfout

import (
	"fmt"
	"strings"

	"github.com/carlos7ags/folio/layout"

	"provaset/internal/console/report/page"
)

// looks are those of the texts of a report. The numbers are those of the stylesheet.
type looks struct {
	body, small, lead, limit, big, factual, factKey, figure, h3, keyText, cell, cellSub, head look
	top, end                                                                                  float64 // room above and below the text of a row
}

var classic = looks{
	body:    look{size: 1, leading: 1.45, colour: page.ColourInk},
	small:   look{size: .88, leading: 1.4, colour: page.ColourInk2},
	lead:    look{size: 1.1, leading: 1.45, colour: page.ColourInk2},
	limit:   look{size: .92, leading: 1.45, colour: page.ColourInk2},
	big:     look{size: 1.62, leading: 1.2, colour: page.ColourInk, weight: semibold, spacing: -.018},
	factual: look{size: .88, leading: 1.4, colour: page.ColourInk},
	factKey: look{size: .88, leading: 1.4, colour: page.ColourInk3},
	figure:  look{size: 1.75, leading: 1.1, colour: page.ColourInk, weight: semibold, spacing: -.02},
	h3:      look{size: 1, leading: 1.45, colour: page.ColourInk, weight: semibold},
	keyText: look{size: .86, leading: 1.4, colour: page.ColourInk2},
	cell:    look{size: .92, leading: 1.4, colour: page.ColourInk, tabular: true},
	cellSub: look{size: .86, leading: 1.4, colour: page.ColourInk2, tabular: true},
	head:    look{size: .86, leading: 1.3, colour: page.ColourInk2, weight: medium, tabular: true},
	top:     .3 * rem, end: .27 * rem,
}

func plainText(s string) []page.Span { return []page.Span{{Text: s}} }

// textPiece is a paragraph as a piece.
func (w *writer) textPiece(spans []page.Span, l look, width float64) piece {
	p := w.set.para(spans, l, width)
	return piece{height: p.height, draw: p.draw}
}

// blocks lays out the blocks of a section under each other.
func (w *writer) blocks(list []page.Block, width float64) []piece {
	var out []piece
	var machine *piece
	for k, b := range list {
		ps := w.block(b, width)
		if len(ps) == 0 {
			continue
		}
		ps[0].gap = blockGap
		if x, ok := b.(page.Para); ok && x.Look == page.Limit {
			ps[len(ps)-1].keep = k < len(list)-1 // the last section stays on one page
			ps[0].gap = .4 * rem
		}
		if head, ok := b.(page.MachineHead); ok {
			ps[0].gap = 1.3 * rem
			again := w.machineHead(page.MachineHead{Name: head.Name, Text: plainText("continued")}, width)
			machine = &again
			out = append(out, ps...)
			continue
		}
		for i := range ps {
			if ps[i].again == nil {
				ps[i].again = machine
			}
		}
		if _, ok := b.(page.Note); ok && k > 0 && k < len(list)-1 {
			if _, ok := list[k-1].(page.MachineHead); ok {
				ps[len(ps)-1].keep = true // a remark about a machine stays with its first finding
			}
		}
		out = append(out, ps...)
	}
	return out
}

func (w *writer) block(b page.Block, width float64) []piece {
	switch x := b.(type) {
	case page.Facts:
		return w.facts(x, width)
	case page.Answer:
		p := w.textPiece(plainText(x.Text), w.big, width)
		p.keep = true
		return []piece{p}
	case page.Para:
		l := map[page.Look]look{page.Normal: w.body, page.Lead: w.lead, page.Small: w.small, page.Limit: w.limit}[x.Look]
		return []piece{w.textPiece(x.Spans, l, width)}
	case page.Figures:
		return []piece{w.figures(x, width)}
	case page.Levels:
		return []piece{w.levels(x, width)}
	case page.Asks: // one that is too long for a box
		var out []piece
		for i, a := range x.Items {
			p := w.textPiece(append(plainText(fmt.Sprintf("%d. ", i+1)), askText(a)...), w.body, width)
			p.gap = .35 * rem
			out = append(out, p)
		}
		return append(out, w.textPiece(plainText(x.Foot), w.small, width))
	case page.Heading:
		p := w.textPiece(plainText(x.Text), w.h3, width)
		p.keep = true
		return []piece{p}
	case page.Columns:
		return []piece{w.columns(x, width)}
	case page.Note:
		return []piece{w.note(x, width)}
	case page.Key:
		p := w.key(x, width)
		p.keep = true
		return []piece{p}
	case page.Bar:
		h := .62 * rem
		return []piece{{height: h, draw: func(ctx layout.DrawContext, px, py float64) { drawBar(ctx, x, px, py, width, h, 0, 0) }}}
	case *page.Table:
		return w.table(x, width)
	case *page.Chart:
		return []piece{w.chart(x, width)}
	case page.MachineHead:
		p := w.machineHead(x, width)
		p.keep = true
		return []piece{p}
	case page.Finding:
		return w.finding(x, width)
	}
	return nil
}

func (w *writer) facts(f page.Facts, width float64) []piece {
	const nameWidth, gap = 6.4 * rem, .8 * rem
	cols := 2
	if f.One {
		cols = 1
	}
	const between = 1.6 * rem
	colWidth := (width - between*float64(cols-1)) / float64(cols)
	var out []piece
	for i := 0; i < len(f.Items); i += cols {
		type one struct{ name, text *paragraph }
		var row []one
		h := 0.0
		for _, x := range f.Items[i:min(i+cols, len(f.Items))] {
			o := one{w.set.para(plainText(x.Name), w.factKey, nameWidth), w.set.para(x.Text, w.factual, colWidth-nameWidth-gap)}
			h = max(h, o.name.height, o.text.height)
			row = append(row, o)
		}
		p := piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
			for k, o := range row {
				at := x + float64(k)*(colWidth+between)
				o.name.draw(ctx, at, y)
				o.text.draw(ctx, at+nameWidth+gap, y)
			}
		}}
		if i > 0 {
			p.gap = .42 * rem
		}
		out = append(out, p)
	}
	if n := len(out); n > 2 {
		out[n-2].keep = true
	}
	return out
}

func (w *writer) figures(f page.Figures, width float64) piece {
	const gap = rem
	n := max(len(f), 4)
	colWidth := (width - gap*float64(n-1)) / float64(n)
	type one struct{ number, label *paragraph }
	var list []one
	h := 0.0
	for _, x := range f {
		o := one{w.set.para(plainText(x.Number), w.figure, colWidth), w.set.para(plainText(x.Label), w.small, colWidth)}
		h = max(h, .4*rem+o.number.height+o.label.height)
		list = append(list, o)
	}
	return piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
		for i, o := range list {
			at := x + float64(i)*(colWidth+gap)
			line(ctx, at, y, at+colWidth, y, page.ColourControl, hair)
			o.number.draw(ctx, at, y-.4*rem)
			o.label.draw(ctx, at, y-.4*rem-o.number.height)
		}
	}}
}

// columns puts two halves side by side. They are short, so they are one piece.
func (w *writer) columns(c page.Columns, width float64) piece {
	const gap = 2.4 * rem
	half := (width - gap) / 2
	stack := func(list []page.Block) (draws []placed, h float64) {
		var open *tableHead
		for i, p := range w.blocks(list, half) {
			if i > 0 {
				h += min(p.gap, .6*rem)
			}
			if p.table != nil && p.table != open {
				draws = append(draws, placed{0, h, p.table.head.draw})
				h += p.table.head.height
				open = p.table
			}
			draws = append(draws, placed{0, h, p.draw})
			h += p.height
		}
		return draws, h
	}
	left, a := stack(c.Left)
	right, b := stack(c.Right)
	return piece{height: max(a, b), draw: func(ctx layout.DrawContext, x, y float64) {
		for _, d := range left {
			d.draw(ctx, x, y-d.y)
		}
		for _, d := range right {
			d.draw(ctx, x+half+gap, y-d.y)
		}
	}}
}

func (w *writer) note(n page.Note, width float64) piece {
	const indent = 1.65 * rem
	h := .5*rem + 1.2
	var list []placed
	for i, item := range n.Items {
		if i > 0 {
			h += .2 * rem
		}
		p := w.set.para(item.Spans, w.body, width-indent)
		list = append(list, placed{indent, h, p.draw})
		h += p.height
	}
	alert := &sign{shapes: page.AlertShapes(), box: page.MarkBox, size: 1.05 * rem, colour: page.ColourOchre}
	return piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
		rect(ctx, x, y, width, 1.2, page.ColourOchre)
		alert.draw(ctx, x, y-.72*rem)
		for _, d := range list {
			d.draw(ctx, x+d.x, y-d.y)
		}
	}}
}

func (w *writer) key(k page.Key, width float64) piece {
	const box, high, gap, between = .9 * rem, .6 * rem, .45 * rem, 1.3 * rem
	x, y, rowHeight := 0.0, 0.0, w.keyText.size*w.keyText.leading*rem
	var list []placed
	put := func(fill page.Fill, text string) {
		_, most := w.set.widths(plainText(text), w.keyText)
		need := most
		if fill != "" {
			need += box + gap
		}
		if x > 0 && x+need > width {
			x, y = 0, y+rowHeight+.2*rem
		}
		at := x
		p := w.set.para(plainText(text), w.keyText, most+1)
		top := y
		list = append(list, placed{0, 0, func(ctx layout.DrawContext, px, py float64) {
			tx := px + at
			if fill != "" {
				drawSquare(ctx, fill, tx, py-top-(rowHeight-high)/2, box, high)
				tx += box + gap
			}
			p.draw(ctx, tx, py-top)
		}})
		x += need + between
	}
	for _, i := range k.Items {
		put(i.Fill, i.Text)
	}
	if k.Extra != "" {
		put("", k.Extra)
	}
	return piece{height: y + rowHeight, draw: func(ctx layout.DrawContext, px, py float64) {
		for _, d := range list {
			d.draw(ctx, px, py)
		}
	}}
}

func drawSquare(ctx layout.DrawContext, f page.Fill, x, y, wide, high float64) {
	switch f {
	case page.FillNothing:
		rect(ctx, x, y-high+1.2, wide, 1.2, page.ColourQuiet)
	case page.FillLine:
		line(ctx, x, y-high/2, x+wide, y-high/2, page.ColourControl, hair)
	case page.FillHollow:
		frame(ctx, x, y, wide, high, page.ColourQuiet, .75)
	case page.FillVersion:
		rect(ctx, x, y, wide, high, page.ColourVersionLight)
		rect(ctx, x, y-high/2, wide, high/2, page.ColourVersion)
	default:
		rect(ctx, x, y, wide, high, page.FillColour(f))
	}
}

// drawBar draws a bar. above and below say how far the lines of its grid reach
// over it.
func drawBar(ctx layout.DrawContext, b page.Bar, x, y, width, height, above, below float64) {
	for _, g := range b.Grid {
		line(ctx, x+g*width, y+above, x+g*width, y-height-below, page.ColourRule, hair)
	}
	if len(b.Grid) > 0 && b.Now >= 0 {
		line(ctx, x+b.Now*width, y+above, x+b.Now*width, y-height-below, page.ColourControl, .7)
	}
	const paper = 1.2 // between two parts that touch
	for i, p := range b.Parts {
		at, w := x+p.From*width, max((p.To-p.From)*width, .8)
		if i > 0 && p.From > 0 && p.From >= b.Parts[i-1].To-1e-9 && p.From <= b.Parts[i-1].To+1e-9 {
			at, w = at+paper, max(w-paper, .5)
		}
		drawSquare(ctx, p.Fill, at, y, w, height)
	}
}

func (w *writer) machineHead(m page.MachineHead, width float64) piece {
	name := look{size: 1.15, leading: 1.45, colour: page.ColourInk, weight: semibold, spacing: -.006}
	_, most := w.set.widths(m.Name, name)
	const gap = rem
	first := w.set.para(m.Name, name, width)
	rest := width - most - gap
	if rest > 14*rem && first.height < 1.8*rem*1.15 {
		text := w.set.para(m.Text, w.small, rest)
		// Both stand on one base line.
		drop := (name.size*name.leading - w.small.size*w.small.leading) * rem * .62
		return piece{height: max(first.height, text.height+drop) + .15*rem, draw: func(ctx layout.DrawContext, x, y float64) {
			first.draw(ctx, x, y)
			text.draw(ctx, x+most+gap, y-drop)
		}}
	}
	text := w.set.para(m.Text, w.small, width)
	return piece{height: first.height + text.height + .15*rem, draw: func(ctx layout.DrawContext, x, y float64) {
		first.draw(ctx, x, y)
		text.draw(ctx, x, y-first.height)
	}}
}

// finding lays out a finding with its chain. The pieces stay together on one
// page unless they are higher than one.
func (w *writer) finding(f page.Finding, width float64) []piece {
	title := w.set.para(plainText(f.Title), w.h3, width)
	var metas []placed
	x, y := 0.0, title.height+.1*rem
	rowHeight := w.small.size * w.small.leading * rem
	for _, m := range f.Meta {
		_, most := w.set.widths(m, w.small)
		most = min(most, width)
		if x > 0 && x+most > width {
			x, y = 0, y+rowHeight
		}
		p := w.set.para(m, w.small, most+1)
		metas = append(metas, placed{x, y, p.draw})
		if p.height > rowHeight*1.5 {
			y += p.height - rowHeight
		}
		x += most + 1.1*rem
	}
	y += rowHeight
	top := piece{height: y + .5*rem, keep: true, draw: func(ctx layout.DrawContext, px, py float64) {
		title.draw(ctx, px, py)
		for _, d := range metas {
			d.draw(ctx, px+d.x, py-d.y)
		}
		line(ctx, px, py-y-.5*rem, px+width, py-y-.5*rem, page.ColourRule, hair)
	}}
	out := []piece{top}
	for i, l := range f.Links {
		p := w.link(l, width, i == 0, i == len(f.Links)-1)
		p.keep = i < len(f.Links)-1
		out = append(out, p)
	}
	return out
}

func (w *writer) link(l page.Link, width float64, first, last bool) piece {
	const indent, c1, gap = 1.9 * rem, 14 * rem, 1.3 * rem
	rest := width - indent - c1 - 2*gap
	c2 := rest * 1.1 / 2.1
	c3 := rest - c2
	text := look{size: .86, leading: 1.4, colour: page.ColourInk}
	note := look{size: .82, leading: 1.4, colour: page.ColourInk2}
	stack := func(list []page.Line, width float64) (out []placed, h float64) {
		for i, x := range list {
			if i > 0 {
				h += .15 * rem
			}
			lk := text
			if x.Small {
				lk = note
			}
			p := w.set.para(x.Spans, lk, width)
			out = append(out, placed{0, h, p.draw})
			h += p.height
		}
		return out, h
	}
	name := w.set.para([]page.Span{{Text: l.Name, Style: page.Strong}}, text, c1)
	quietText := text
	quietText.colour = page.ColourInk2
	check := w.set.para(l.Check, quietText, c1)
	h := name.height
	if len(l.Check) > 0 {
		h += check.height
	}
	var mid, right []placed
	var big *paragraph
	if l.Verdict != "" {
		v := look{size: 1.05, leading: 1.2, colour: page.ColourInk, weight: semibold}
		if l.Wire == page.WireLive {
			v.colour = page.ColourAct
		} else if l.VerdictMark == page.MarkByVersion {
			v.colour = page.ColourVersion
		}
		big = w.set.para(plainText(l.Verdict), v, c2+gap+c3)
		var hm float64
		mid, hm = stack(l.Then, c2+gap+c3)
		for i := range mid {
			mid[i].y += big.height + .1*rem
		}
		h = max(h, hm+big.height+.1*rem)
	} else {
		var a, b float64
		mid, a = stack(l.Reads, c2)
		right, b = stack(l.Rests, c3)
		h = max(h, a, b)
	}
	const pad = .4 * rem
	h += 2*pad + .05*rem
	node := &sign{shapes: page.NodeShapes(l.Node, l.VerdictMark), box: page.NodeBox, size: 1.2 * rem, colour: page.ColourInk}
	wire, dashed, thick := page.ColourInk, false, .13*rem
	below, belowDashed, belowThick := "", false, .13*rem
	switch l.Wire {
	case page.WireLive:
		wire, node.colour = page.ColourAct, page.ColourAct
	case page.WireGap:
		node.colour, below, belowDashed = page.ColourOchre, page.ColourQuiet, true
	case page.WireAfterGap:
		wire, dashed = page.ColourQuiet, true
	case page.WireStop:
		below, belowThick = page.ColourQuiet, hair
	case page.WireAfterStop:
		wire, thick = page.ColourQuiet, hair
	}
	if l.Node == page.NodeVerdict && l.VerdictMark == page.MarkByVersion {
		node.colour = page.ColourVersion
	}
	return piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
		at := x + .6*rem
		centre := pad + .02*rem + .6*rem
		from, to := 0.0, h
		if first {
			from = centre
		}
		if last || below != "" {
			to = centre
		}
		wireLine(ctx, at, y-from, y-to, wire, thick, dashed)
		if below != "" && !last {
			wireLine(ctx, at, y-centre, y-h, below, belowThick, belowDashed)
		}
		// Paper behind the sign, so that the wire ends at its edge.
		rect(ctx, x, y-pad-.02*rem, 1.2*rem, 1.2*rem, page.ColourPaper)
		node.draw(ctx, x, y-pad-.02*rem)
		tx := x + indent
		name.draw(ctx, tx, y-pad)
		if len(l.Check) > 0 {
			check.draw(ctx, tx, y-pad-name.height)
		}
		tx += c1 + gap
		if big != nil {
			big.draw(ctx, tx, y-pad)
		}
		for _, d := range mid {
			d.draw(ctx, tx, y-pad-d.y)
		}
		for _, d := range right {
			d.draw(ctx, tx+c2+gap, y-pad-d.y)
		}
	}}
}

func wireLine(ctx layout.DrawContext, x, y1, y2 float64, hex string, thick float64, dashed bool) {
	c, col := ctx.Stream, colour(hex)
	c.SaveState()
	c.SetStrokeColorRGB(col.R, col.G, col.B)
	c.SetLineWidth(thick)
	if dashed {
		c.SetDashPattern([]float64{2.4, 1.8}, 0)
	}
	c.MoveTo(x, y1)
	c.LineTo(x, y2)
	c.Stroke()
	c.RestoreState()
}

// chart draws the plots under each other, with the labels of the scale at the
// left and the names of the lines at the right.
func (w *writer) chart(c *page.Chart, width float64) piece {
	left, gap, right := 1.9*rem, .55*rem, 7.6*rem
	if w.plain {
		left, gap = 0, 0
	}
	plotWidth := width - left - right - 2*gap
	label := look{size: .86, leading: 1, colour: w.small.colour, tabular: true}
	if w.plain {
		label.size = 1.02
	}
	y := 0.0
	var draws []placed
	add := func(x, y float64, f func(layout.DrawContext, float64, float64)) {
		draws = append(draws, placed{x, y, f})
	}
	text := func(s string, l look, x, y, wide float64, align layout.Align) {
		l.align = align
		p := w.set.para(plainText(s), l, wide)
		add(x, y, p.draw)
	}
	for i, p := range c.Plots {
		if i > 0 {
			y += 1.1 * rem
		}
		if p.Caption == "" {
			y -= .55 * rem
		}
		cap := w.set.para([]page.Span{{Text: p.Caption + " "}, {Text: p.Sub, Style: page.Quiet}}, look{size: .92, leading: 1.4, colour: page.ColourInk, weight: medium}, width)
		if p.Sub == "" {
			cap = w.set.para(plainText(p.Caption), look{size: .92, leading: 1.4, colour: page.ColourInk, weight: medium}, width)
		}
		add(0, y, cap.draw)
		y += cap.height + .55*rem
		height := 8.4 * rem
		if width < w.paper.content()*.6 { // beside something else
			height = 6.2 * rem
		}
		if w.plain {
			height = 12 * rem
		}
		if p.Low {
			height = 3.1 * rem
		}
		top, px := y, left+gap
		half := label.size * rem / 2
		for _, t := range p.Y {
			at := top + height*(1-t.At)
			text(t.Text, label, 0, at-half, left, layout.AlignRight)
			ink := page.ColourRule
			if t.At == 0 {
				ink = page.ColourControl
			}
			add(px, at, rule(plotWidth, ink, hair))
		}
		for _, e := range p.Events {
			add(px+e.At*plotWidth, top, func(ctx layout.DrawContext, x, y float64) {
				line(ctx, x, y, x, y-height, page.ColourControl, hair)
			})
			_, most := w.set.widths(plainText(e.Text), label)
			at := px + e.At*plotWidth + 4
			if e.At > .75 {
				at -= most + 8
			}
			under := top + 1
			if e.Low {
				under = top + height - label.size*label.leading*rem - 1.5
			}
			text(e.Text, label, at, under, most+2, layout.AlignLeft)
		}
		add(px, top, func(ctx layout.DrawContext, x, y float64) {
			for _, col := range p.Columns {
				from := y - height*(1-col.From)
				if col.From > 0 {
					from += 1.2
				}
				high := height * (col.To - col.From)
				if col.From > 0 {
					high -= 1.2
				}
				rect(ctx, x+col.Left*plotWidth, from+max(high, .5), (col.Right-col.Left)*plotWidth, max(high, .5), page.FillColour(col.Fill))
			}
			if p.Limit >= 0 {
				s, ink := ctx.Stream, colour(page.ColourInk2)
				s.SaveState()
				s.SetStrokeColorRGB(ink.R, ink.G, ink.B)
				s.SetLineWidth(.9)
				s.SetDashPattern([]float64{3.6, 2.6}, 0)
				s.MoveTo(x, y-height*(1-p.Limit))
				s.LineTo(x+plotWidth, y-height*(1-p.Limit))
				s.Stroke()
				s.RestoreState()
			}
			for _, l := range p.Lines {
				s, ink := ctx.Stream, colour(page.FillColour(l.Fill))
				s.SaveState()
				s.SetStrokeColorRGB(ink.R, ink.G, ink.B)
				s.SetLineWidth(1.25)
				s.SetLineJoin(1)
				s.SetLineCap(1)
				for k, q := range l.Points {
					qx, qy := x+q[0]*plotWidth, y-height*(1-q[1])
					if k == 0 {
						s.MoveTo(qx, qy)
					} else {
						s.LineTo(qx, qy)
					}
				}
				s.Stroke()
				s.RestoreState()
			}
			for _, d := range p.Dots {
				if d.Fill == "" {
					continue
				}
				s, ink := ctx.Stream, colour(page.FillColour(d.Fill))
				s.SaveState()
				s.SetFillColorRGB(1, 1, 1)
				s.Circle(x+d.X*plotWidth, y-height*(1-d.Y), 3.4)
				s.Fill()
				s.SetFillColorRGB(ink.R, ink.G, ink.B)
				s.Circle(x+d.X*plotWidth, y-height*(1-d.Y), 2.3)
				s.Fill()
				s.RestoreState()
			}
		})
		strongLabel := label
		strongLabel.weight, strongLabel.colour = semibold, w.body.colour
		for _, d := range p.Dots {
			if d.Text == "" {
				continue
			}
			_, most := w.set.widths(plainText(d.Text), strongLabel)
			at := top + height*(1-d.Y) - 1.5*rem
			if d.Fill == "" {
				at += .25 * rem
			}
			x := px + d.X*plotWidth - most/2
			if d.Below {
				at, x = top+height*(1-d.Y)+.55*rem, px+d.X*plotWidth
			}
			text(d.Text, strongLabel, x, at, most+2, layout.AlignLeft)
		}
		for _, e := range p.Ends {
			q := w.set.para([]page.Span{{Text: e.Strong, Style: page.Strong}, {Text: " " + e.Text}}, look{size: label.size, leading: 1.2, colour: label.colour, tabular: true}, right)
			add(px+plotWidth+gap+2, min(max(top+height*(1-e.Y)-half*1.2, top-half), top+height-half), q.draw)
		}
		y += height
	}
	y += .3 * rem
	lines := 1
	for _, t := range c.X {
		parts := strings.Split(t.Text, "\n")
		lines = max(lines, len(parts))
		for k, part := range parts {
			_, most := w.set.widths(plainText(part), label)
			x := left + gap + t.At*plotWidth - most/2
			if len(parts) == 1 {
				if t.At <= .04 {
					x = left + gap + t.At*plotWidth
				} else if t.At >= .96 {
					x = left + gap + t.At*plotWidth - most
				}
			}
			text(part, label, x, y+float64(k)*1.05*rem, most+2, layout.AlignLeft)
		}
	}
	y += 1.05 * rem * float64(lines)
	return piece{height: y, draw: func(ctx layout.DrawContext, x, y float64) {
		for _, d := range draws {
			d.draw(ctx, x+d.x, y-d.y)
		}
	}}
}
