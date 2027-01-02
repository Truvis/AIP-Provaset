package pdfout

import (
	"strings"
	"unicode/utf8"

	"github.com/carlos7ags/folio/layout"

	"provaset/internal/console/report/page"
)

const (
	cellGap  = .9 * rem
	barHigh  = .62 * rem
	squareW  = .95 * rem
	tightTop = .16 * rem
	tightEnd = .14 * rem
)

// table lays out a table: one width for each column, one piece for each row.
func (w *writer) table(t *page.Table, width float64) []piece {
	if t.Narrow {
		width = min(width, 30*rem)
	}
	widths := w.columnWidths(t, width)
	at := make([]float64, len(widths))
	for i := 1; i < len(widths); i++ {
		at[i] = at[i-1] + widths[i-1] + cellGap
		if t.Tight {
			at[i] -= cellGap
		}
	}
	h := &tableHead{head: w.headRow(t, widths, at, width)}
	var out []piece
	var group *piece
	for i, r := range t.Rows {
		p := w.row(t, r, widths, at, width)
		p.table, p.last = h, i == len(t.Rows)-1
		if r.Kind == page.Group {
			p.keep = true
			long := r
			first := r.Cells[0]
			spans, more := append([]page.Span{}, first.Lines[0].Spans...), "  continued"
			if w.plain { // the number behind the name is that of the whole
				spans, more = spans[:max(len(spans)-1, 1)], ", continued"
			}
			long.Cells = []page.Cell{{Lines: []page.Line{{Spans: append(spans, page.Span{Text: more, Style: page.Quiet})}}}}
			again := w.row(t, long, widths, at, width)
			group = &again
		} else if r.Kind == page.Sum {
			group = nil
		} else {
			p.group = group
		}
		out = append(out, p)
		if w.ctx.Err() != nil {
			return out
		}
	}
	// The last row, which is a total in some tables, never stands alone on a
	// page.
	if n := len(out); n > 1 && t.Rows[n-2].Kind == page.Plain {
		out[n-2].keep = true
	}
	return out
}

func (w *writer) rowLook(kind page.RowKind, first bool) look {
	l := w.cell
	switch {
	case w.plain && kind == page.Group:
		l.size, l.weight = 1.35, medium
	case w.plain: // the strong words of a row are marked one by one
	case kind == page.Sum:
		l.weight = semibold
	case first || kind == page.Group:
		l.weight = medium
	}
	return l
}

func (w *writer) headLook(c page.Col) look {
	l := w.head
	if c.Right {
		l.align = layout.AlignRight
	}
	return l
}

// columnWidths shares the width. A column that fits its text gets what it
// needs. The others get at least their longest word, and the rest by their
// share, but no more than they can use as long as others need it.
func (w *writer) columnWidths(t *page.Table, width float64) []float64 {
	n := len(t.Cols)
	least, most, share := make([]float64, n), make([]float64, n), make([]float64, n)
	gaps := cellGap * float64(n-1)
	if t.Tight {
		gaps = 0
	}
	avail := width - gaps
	for i, c := range t.Cols {
		share[i] = c.Share
		if c.Share == 0 && !c.Fit {
			share[i] = 1
		}
		if !c.Silent {
			for _, s := range strings.Split(c.Head, "\n") {
				a, b := w.set.widths(plainText(s), w.head)
				least[i], most[i] = max(least[i], a), max(most[i], b)
			}
		}
	}
	// The widest cells decide. Measuring is the slow part, so a text that was
	// measured before is not measured again.
	seen := map[string]bool{}
	for _, r := range t.Rows {
		if r.Kind == page.Group {
			continue
		}
		for i, c := range r.Cells {
			if c.Square != "" {
				least[i], most[i] = max(least[i], squareW), max(most[i], squareW)
			}
			if c.Badge.Text != "" {
				least[i], most[i] = max(least[i], badgeWide), max(most[i], badgeWide)
			}
			for _, l := range c.Lines {
				key := cellKey(i, l)
				if seen[key] {
					continue
				}
				seen[key] = true
				lk := w.rowLook(r.Kind, i == 0)
				if l.Small {
					lk = w.cellSub
				}
				if l.Code {
					continue // it breaks wherever it has to
				}
				a, b := w.set.widths(l.Spans, lk)
				a = max(a, w.unbroken(l.Spans, lk))
				least[i], most[i] = max(least[i], a), max(most[i], b)
			}
		}
	}
	out := make([]float64, n)
	if t.Tight {
		// A calendar: the marks have one width, the first and the last column
		// take the rest.
		marks := n - 2
		lastWidth := most[n-1] + rem
		w1 := min(1.9*rem, (avail-lastWidth-12*rem)/float64(max(marks, 1)))
		for i := 1; i < n-1; i++ {
			out[i] = w1
		}
		out[n-1] = lastWidth
		out[0] = avail - lastWidth - w1*float64(marks)
		return out
	}
	// A name of a hundred letters in a column that fits its text must not
	// starve the others: such columns get at most two thirds of the width.
	fitting := 0.0
	for i, c := range t.Cols {
		if c.Fit {
			most[i] = min(most[i], avail*.3)
			fitting += most[i]
		}
	}
	room := avail * .66
	if allFit(t) {
		room = avail
	}
	if fitting > room {
		for i, c := range t.Cols {
			if c.Fit {
				most[i] *= room / fitting
			}
		}
	}
	rest, flexible := avail, 0
	for i, c := range t.Cols {
		if c.Fit {
			out[i] = most[i]
			rest -= most[i]
		} else {
			// A word longer than a third of the table is broken.
			least[i] = min(least[i], avail*.34)
			flexible++
		}
	}
	if flexible == 0 {
		return out
	}
	need := 0.0
	for i, c := range t.Cols {
		if !c.Fit {
			need += least[i]
		}
	}
	if need > rest {
		// Too little room: every column gives in the same way.
		k := max(rest, avail*.3) / need
		for i, c := range t.Cols {
			if !c.Fit {
				out[i] = least[i] * k
			}
		}
		if rest < avail*.3 {
			sum := 0.0
			for _, x := range out {
				sum += x
			}
			for i := range out {
				out[i] *= avail / sum
			}
		}
		return out
	}
	for i, c := range t.Cols {
		if !c.Fit {
			out[i] = least[i]
		}
	}
	rest -= need
	for rest > .1 {
		sum := 0.0
		for i, c := range t.Cols {
			if !c.Fit && (out[i] < most[i] || c.Axis != nil || barColumn(t, i)) {
				sum += share[i]
			}
		}
		if sum == 0 {
			break
		}
		given := 0.0
		for i, c := range t.Cols {
			if c.Fit || out[i] >= most[i] && c.Axis == nil && !barColumn(t, i) {
				continue
			}
			add := rest * share[i] / sum
			if c.Axis == nil && !barColumn(t, i) {
				add = min(add, most[i]-out[i])
			}
			out[i] += add
			given += add
		}
		rest -= given
		if given < .05 {
			break
		}
	}
	if rest > .1 {
		// Every text fits in one line. The space that is left goes to all.
		sum := 0.0
		for i, c := range t.Cols {
			if !c.Fit {
				sum += share[i]
			}
		}
		for i, c := range t.Cols {
			if !c.Fit {
				out[i] += rest * share[i] / sum
			}
		}
	}
	return out
}

// unbroken is the width of the longest part of a line that must not be broken:
// a version is two pieces of text, and a number of it is never split.
func (w *writer) unbroken(spans []page.Span, l look) (most float64) {
	var run []page.Span
	for i := 0; i <= len(spans); i++ {
		if i < len(spans) && spans[i].Style.Has(page.Whole) {
			run = append(run, spans[i])
			continue
		}
		if len(run) > 0 {
			_, x := w.set.widths(run, l)
			most = max(most, x)
			run = nil
		}
	}
	return most
}

func allFit(t *page.Table) bool {
	for _, c := range t.Cols {
		if !c.Fit {
			return false
		}
	}
	return true
}

func barColumn(t *page.Table, i int) bool {
	for _, r := range t.Rows {
		if i < len(r.Cells) && r.Cells[i].Bar != nil {
			return true
		}
		if r.Kind == page.Plain {
			break
		}
	}
	return false
}

func cellKey(col int, l page.Line) string {
	var b strings.Builder
	b.WriteByte(byte(col))
	for _, s := range l.Spans {
		b.WriteByte(byte(s.Style))
		b.WriteString(string(s.Mark))
		b.WriteString(s.Text)
	}
	return b.String()
}

func (w *writer) headRow(t *page.Table, widths, at []float64, width float64) piece {
	silent := true
	type one struct {
		lines []*paragraph
		high  float64
	}
	cells := make([]one, len(t.Cols))
	high := 0.0
	for i, c := range t.Cols {
		if c.Silent {
			continue
		}
		silent = false
		l := w.headLook(c)
		if t.Tight && i > 0 && i < len(t.Cols)-1 {
			l.align = layout.AlignCenter
			l.size = min(l.size, widths[i]/rem*.5)
		}
		for _, s := range strings.Split(c.Head, "\n") {
			p := w.set.para(plainText(s), l, widths[i])
			cells[i].lines = append(cells[i].lines, p)
			cells[i].high += p.height
		}
		high = max(high, cells[i].high)
	}
	axis := false
	for _, c := range t.Cols {
		axis = axis || c.Axis != nil
	}
	if silent && !axis {
		// A table without a visible head begins with a line only when a total
		// opens it.
		return piece{height: .01, draw: func(layout.DrawContext, float64, float64) {}}
	}
	high = max(high, w.head.size*w.head.leading*rem)
	return piece{height: high + .35*rem, draw: func(ctx layout.DrawContext, x, y float64) {
		for i, c := range cells {
			top := high - c.high // the heads stand on the line
			for _, p := range c.lines {
				p.draw(ctx, x+at[i], y-top)
				top += p.height
			}
			for _, a := range t.Cols[i].Axis {
				p := w.set.para(plainText(a.Text), w.head, 5*rem)
				p.draw(ctx, x+at[i]+a.At*widths[i], y-high+p.height)
			}
		}
		ink := page.ColourControl
		if w.plain {
			ink = page.ColourPlainRule
		}
		line(ctx, x, y-high-.35*rem, x+width, y-high-.35*rem, ink, hair)
	}}
}

func (w *writer) row(t *page.Table, r page.Row, widths, at []float64, width float64) piece {
	if w.plain {
		return w.plainRow(t, r, widths, at, width)
	}
	top, end := w.top, w.end
	switch {
	case t.Tight:
		top, end = tightTop, tightEnd
	case t.Narrow: // a short sum
		top, end = .22*rem, .2*rem
	}
	if r.Kind == page.Group {
		top = .75 * rem
	}
	type one struct {
		x, y float64
		p    *paragraph
	}
	var texts []one
	high := w.cell.size * w.cell.leading * rem
	first := high
	for i, c := range r.Cells {
		wide := widths[i]
		if r.Kind == page.Group {
			wide = width
		}
		y := 0.0
		for _, l := range c.Lines {
			lk := w.rowLook(r.Kind, i == 0)
			if l.Small {
				lk = w.cellSub
			}
			if t.Cols[i].Right && r.Kind != page.Group {
				lk.align = layout.AlignRight
			}
			p := w.fitting(l.Spans, lk, wide, w.paper.height*.55)
			texts = append(texts, one{at[i], y, p})
			y += p.height
		}
		high = max(high, y)
	}
	h := top + high + end
	return piece{height: h, draw: func(ctx layout.DrawContext, x, y float64) {
		if r.Kind == page.Sum {
			line(ctx, x, y, x+width, y, page.ColourControl, hair)
		} else {
			ink := page.ColourRule
			if r.Kind == page.Group {
				ink = page.ColourControl
			}
			line(ctx, x, y-h, x+width, y-h, ink, hair)
		}
		for i, c := range r.Cells {
			if c.Bar != nil {
				off := top + (first-barHigh)/2
				drawBar(ctx, *c.Bar, x+at[i], y-off, widths[i], barHigh, off, h-off-barHigh)
			}
			if c.Square != "" {
				sx := x + at[i]
				if t.Tight {
					sx += (widths[i] - squareW) / 2
				}
				drawSquare(ctx, c.Square, sx, y-top-(first-barHigh)/2, squareW, barHigh)
			}
		}
		for _, o := range texts {
			o.p.draw(ctx, x+o.x, y-top-o.y)
		}
	}}
}

// fitting shortens a text that would be higher than a part of a page. A row is
// never cut, so it has to fit on one.
func (w *writer) fitting(spans []page.Span, l look, width, most float64) *paragraph {
	total := 0
	for _, s := range spans {
		total += utf8.RuneCountInString(s.Text)
	}
	// Breaking a text that is far too long into lines is slow, so it is cut
	// before by a careful guess: no letter is narrower than a quarter of its
	// size.
	keep := total
	if guess := int(width / (l.size * rem * .25) * most / (l.size * l.leading * rem)); guess < total {
		keep = guess
	}
	for range 6 {
		cut := spans
		if keep < total {
			cut = firstRunes(spans, max(keep, 1))
		}
		p := w.set.para(cut, l, width)
		if p.height <= most {
			return p
		}
		keep = int(float64(min(keep, total)) * most / p.height * .9)
	}
	return w.set.para([]page.Span{{Text: "[...]"}}, l, width)
}

// firstRunes is the beginning of a text with a sign that there was more.
func firstRunes(spans []page.Span, n int) []page.Span {
	var out []page.Span
	for _, s := range spans {
		r := []rune(s.Text)
		if len(r) >= n {
			s.Text = string(r[:n]) + " [...]"
			return append(out, s)
		}
		n -= len(r)
		out = append(out, s)
	}
	return out
}
