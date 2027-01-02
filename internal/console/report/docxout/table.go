package docxout

import (
	"fmt"
	"strings"

	"provaset/internal/console/report/draw"
	"provaset/internal/console/report/page"
)

// cellGap is the room at the right of a cell, in twips.
const cellGap = 160

const (
	textSize  = 8.5 // of a table, in points: the styles say the same
	smallSize = 8.0
)

// table writes a table with a head that every page repeats.
func (w *writer) table(t *page.Table) error {
	total := w.width
	if t.Narrow {
		total = min(total, 6200)
	}
	scale := 1.0
	if w.plain {
		scale = 1.19
	}
	widths := columnWidths(t, total, scale)
	silent := true
	for _, c := range t.Cols {
		silent = silent && c.Silent
	}
	w.startTable("ReportTable", w.what, widths, !silent)
	if !silent {
		w.raw(`<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>`)
		for i, c := range t.Cols {
			w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>%s</w:tcPr>`, widths[i], margin(t, i)))
			head := c.Head
			if c.Silent {
				head = "" // the drawing below needs no name for the eye
			}
			for _, s := range strings.Split(head, "\n") {
				w.cellPara("TableHead", align(t, i), text(s))
			}
			if len(c.Axis) > 0 {
				var names []string
				for _, a := range c.Axis {
					names = append(names, a.Text)
				}
				w.cellPara("TableHead", "", text(strings.Join(names, "\u2003")))
			}
			w.raw(`</w:tc>`)
		}
		w.raw(`</w:tr>`)
	}
	for k, r := range t.Rows {
		if k%256 == 0 {
			if err := w.ctx.Err(); err != nil {
				return err
			}
		}
		w.raw(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		if r.Kind == page.Group {
			w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>`, sum(widths)))
			if len(widths) > 1 {
				w.raw(fmt.Sprintf(`<w:gridSpan w:val="%d"/>`, len(widths)))
			}
			if w.plain {
				w.raw(`<w:tcBorders><w:bottom w:val="single" w:sz="10" w:space="0" w:color="`, hex(page.ColourPlainInk), `"/></w:tcBorders><w:tcMar><w:top w:w="240" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/></w:tcMar></w:tcPr>`)
			} else {
				w.raw(`<w:shd w:val="clear" w:color="auto" w:fill="F1F4F3"/><w:tcMar><w:top w:w="70" w:type="dxa"/><w:left w:w="80" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/></w:tcMar></w:tcPr>`)
			}
			for _, c := range r.Cells[:1] {
				for _, l := range c.Lines {
					// The name of a group stays with its first row.
					style := "TableText"
					if w.plain {
						style = "GroupName"
					}
					w.raw(`<w:p><w:pPr><w:pStyle w:val="`, style, `"/><w:keepNext/></w:pPr>`)
					w.spans(strongFirst(l.Spans))
					w.raw(`</w:p>`)
				}
			}
			w.raw(`</w:tc></w:tr>`)
			continue
		}
		for i := range t.Cols {
			var c page.Cell
			if i < len(r.Cells) {
				c = r.Cells[i]
			}
			if err := w.cell(t, r, c, i, widths[i]); err != nil {
				return err
			}
		}
		w.raw(`</w:tr>`)
	}
	w.endTable()
	return nil
}

// strongFirst makes the first words of a group strong.
func strongFirst(spans []page.Span) []page.Span {
	out := append([]page.Span{}, spans...)
	for i := range out {
		if out[i].Style&(page.Mono|page.Quiet|page.Attend) == 0 {
			out[i].Style |= page.Strong
		}
	}
	return out
}

func sum(list []int) (n int) {
	for _, x := range list {
		n += x
	}
	return n
}

func align(t *page.Table, i int) string {
	switch {
	case t.Cols[i].Right:
		return "right"
	case t.Tight && i > 0:
		return "center"
	}
	return ""
}

// margin takes the room at the right of the last cell away, so that the numbers
// stand at the edge, and makes the cells of a calendar narrow.
func margin(t *page.Table, i int) string {
	switch {
	case t.Tight:
		return `<w:tcMar><w:top w:w="10" w:type="dxa"/><w:bottom w:w="10" w:type="dxa"/><w:right w:w="0" w:type="dxa"/></w:tcMar>`
	case i == len(t.Cols)-1 && t.Cols[i].Right:
		return `<w:tcMar><w:right w:w="0" w:type="dxa"/></w:tcMar>`
	}
	return ""
}

func (w *writer) cellPara(style, align string, spans []page.Span) {
	w.raw(`<w:p><w:pPr><w:pStyle w:val="`, style, `"/>`)
	if align != "" {
		w.raw(`<w:jc w:val="`, align, `"/>`)
	}
	w.raw(`</w:pPr>`)
	w.spans(spans)
	w.raw(`</w:p>`)
}

func (w *writer) cell(t *page.Table, r page.Row, c page.Cell, i, width int) error {
	w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>`, width))
	if r.Kind == page.Sum {
		w.raw(`<w:tcBorders><w:top w:val="single" w:sz="6" w:space="0" w:color="`, hex(page.ColourControl), `"/></w:tcBorders>`)
	}
	w.raw(margin(t, i), `</w:tcPr>`)
	at := align(t, i)
	if c.Badge.Text != "" {
		w.badge(c.Badge)
	}
	switch {
	case c.Badge.Text != "":
	case c.Bar != nil:
		w.raw(`<w:p><w:pPr><w:pStyle w:val="TableText"/></w:pPr>`)
		if w.pictures < mostPictures {
			if err := w.drawing(draw.Bar(*c.Bar, float64(width-cellGap)/20, 10), 3, barText(*c.Bar), "Bar"); err != nil {
				return err
			}
		}
		w.raw(`</w:p>`)
	case c.Square != "":
		if at == "" && !t.Tight {
			at = "center"
		}
		w.raw(`<w:p><w:pPr><w:pStyle w:val="TableText"/><w:jc w:val="`, at, `"/></w:pPr>`)
		w.sign(c.Square.Sign(), page.FillColour(c.Square))
		w.raw(`</w:p>`)
	case len(c.Lines) == 0:
		w.cellPara("TableText", at, nil)
	}
	for _, l := range c.Lines {
		style := "TableText"
		if l.Small {
			style = "TableSmall"
		}
		if l.Code {
			w.cellPara("Command", "", l.Spans)
			continue
		}
		spans := l.Spans
		if r.Kind == page.Sum {
			spans = strongFirst(spans)
		}
		size := textSize
		if l.Small {
			size = smallSize
		}
		w.cellPara(style, at, ownLines(spans, size, float64(width-cellGap)/20))
	}
	w.raw(`</w:tc>`)
	return nil
}

func faceOf(s page.Style) draw.Face {
	switch {
	case s.Has(page.Mono) && s.Has(page.Strong):
		return draw.MonoBold
	case s.Has(page.Mono):
		return draw.Mono
	case s.Has(page.Strong):
		return draw.Bold
	}
	return draw.Regular
}

// ownLines puts a line break in front of a value that must not be broken when
// it does not fit behind the text before it. Word breaks a long id behind each
// hyphen, and a hyphen that Word does not break would hide the id from every
// search.
func ownLines(spans []page.Span, size, width float64) []page.Span {
	n := 0
	for _, s := range spans {
		if s.Style.Has(page.Whole) && strings.Contains(s.Text, "-") {
			n++
		}
	}
	if n != 1 { // with several names nobody knows where Word breaks the line
		return spans
	}
	out := make([]page.Span, 0, len(spans)+1)
	x := 0.0
	for _, s := range spans {
		face := faceOf(s.Style)
		if s.Mark != "" {
			x += 1.6 * size
		}
		if s.Style.Has(page.Whole) {
			wide := draw.Width(face, s.Text, size)
			if x > 0 && x+wide > width && wide <= width {
				out = append(out, page.Span{Text: lineBreak})
				x = 0
			}
			x += wide
			out = append(out, s)
			continue
		}
		space := draw.Width(face, " ", size)
		for i, word := range strings.Split(s.Text, " ") {
			if i > 0 {
				x += space
			}
			wide := draw.Width(face, word, size)
			if x > 0 && x+wide > width {
				x = 0
			}
			x += wide
		}
		out = append(out, s)
	}
	return out
}

// measure returns the longest word of a line and its whole width, in points.
func measure(spans []page.Span, size float64) (word, all float64) {
	cur := 0.0
	for _, s := range spans {
		face := faceOf(s.Style)
		if s.Mark != "" {
			cur += 1.6 * size
			all += 1.6 * size
		}
		width := draw.Width(face, s.Text, size)
		all += width
		if s.Style.Has(page.Whole) {
			cur += width
			word = max(word, cur)
			continue
		}
		cut := " "
		if s.Style.Has(page.Loose) {
			cut = " -"
		}
		for i, part := range strings.FieldsFunc(s.Text+"\x00", func(r rune) bool { return strings.ContainsRune(cut, r) }) {
			if i > 0 {
				cur = 0
			}
			cur += draw.Width(face, strings.TrimSuffix(part, "\x00"), size)
			word = max(word, cur)
		}
	}
	return word, all
}

// columnWidths shares the width, in twips. A column that fits its text gets
// what it needs. The others get at least their longest word, and the rest by
// their share, but no more than they can use as long as others need it.
//
// scale says how much larger the letters are than textSize.
func columnWidths(t *page.Table, total int, scale float64) []int {
	textSize, smallSize := textSize*scale, smallSize*scale
	n := len(t.Cols)
	least, most, share := make([]float64, n), make([]float64, n), make([]float64, n)
	const gap = float64(cellGap) / 20
	avail := float64(total) / 20
	for i, c := range t.Cols {
		share[i] = c.Share
		if c.Share == 0 && !c.Fit {
			share[i] = 1
		}
		if !c.Silent {
			for _, s := range strings.Split(c.Head, "\n") {
				a, b := measure([]page.Span{{Text: s, Style: page.Strong}}, smallSize)
				if c.Fit && b > 60 {
					b = max(a, b*.55) // a long head takes two lines
				}
				least[i], most[i] = max(least[i], a), max(most[i], b)
			}
		}
	}
	seen := map[string]bool{}
	for _, r := range t.Rows {
		if r.Kind == page.Group {
			continue
		}
		for i, c := range r.Cells {
			if c.Square != "" {
				least[i], most[i] = max(least[i], 9), max(most[i], 9)
			}
			if c.Badge.Text != "" {
				least[i], most[i] = max(least[i], badgeWide), max(most[i], badgeWide)
			}
			for _, l := range c.Lines {
				if l.Code {
					continue
				}
				key := fmt.Sprint(i, l.Small, page.PlainText(l.Spans))
				if seen[key] {
					continue
				}
				seen[key] = true
				size := textSize
				if l.Small {
					size = smallSize
				}
				spans := l.Spans
				if r.Kind == page.Sum {
					spans = strongFirst(spans)
				}
				a, b := measure(spans, size)
				least[i], most[i] = max(least[i], a), max(most[i], b)
			}
		}
	}
	out := make([]float64, n)
	last := gap
	if t.Cols[n-1].Right {
		last = 0
	}
	if t.Tight {
		marks := float64(max(n-2, 1))
		out[n-1] = most[n-1] + 12
		each := min(19, (avail-out[n-1]-110)/marks)
		for i := 1; i < n-1; i++ {
			out[i] = each
		}
		out[0] = avail - out[n-1] - each*marks
		return twips(out, total)
	}
	// Every number has a little air: Word measures a font in its own way.
	pad := func(i int) float64 {
		if i == n-1 {
			return last + 2
		}
		return gap + 2
	}
	for i := range out {
		least[i], most[i] = least[i]+pad(i), most[i]+pad(i)
	}
	fitting, flexible := 0.0, 0.0
	for i, c := range t.Cols {
		if c.Fit {
			most[i] = min(most[i], avail*.3)
			fitting += most[i]
		} else {
			flexible++
			least[i] = min(least[i], avail*.22)
		}
	}
	room := avail * .7
	if flexible == 0 {
		room = avail
	}
	if fitting > room {
		for i, c := range t.Cols {
			if c.Fit {
				most[i] *= room / fitting
			}
		}
		fitting = room
	}
	rest, need := avail-fitting, 0.0
	for i, c := range t.Cols {
		if out[i] = most[i]; !c.Fit {
			out[i] = least[i]
			need += least[i]
		}
	}
	if flexible == 0 {
		return twips(out, total)
	}
	if need > rest {
		for i, c := range t.Cols {
			if !c.Fit {
				out[i] *= rest / need
			}
		}
		return twips(out, total)
	}
	for rest -= need; rest > .5; {
		all := 0.0
		wants := func(i int) bool {
			return !t.Cols[i].Fit && (out[i] < most[i]-.01 || t.Cols[i].Axis != nil || bars(t, i))
		}
		for i := range t.Cols {
			if wants(i) {
				all += share[i]
			}
		}
		if all == 0 {
			break
		}
		given := 0.0
		for i := range t.Cols {
			if !wants(i) {
				continue
			}
			add := rest * share[i] / all
			if t.Cols[i].Axis == nil && !bars(t, i) {
				add = min(add, most[i]-out[i])
			}
			out[i] += add
			given += add
		}
		if rest -= given; given < .01 {
			break
		}
	}
	if rest > .5 { // nobody needs it: the first column that is not fitted takes it
		for i, c := range t.Cols {
			if !c.Fit {
				out[i] += rest
				break
			}
		}
	}
	return twips(out, total)
}

func bars(t *page.Table, i int) bool {
	for _, r := range t.Rows {
		if i < len(r.Cells) && r.Cells[i].Bar != nil {
			return true
		}
	}
	return false
}

func twips(list []float64, total int) []int {
	out := make([]int, len(list))
	for i, x := range list {
		out[i] = max(int(x*20), 100)
	}
	if n := sum(out); n > total && len(out) > 0 { // by rounding
		widest := 0
		for i := range out {
			if out[i] > out[widest] {
				widest = i
			}
		}
		out[widest] = max(out[widest]-(n-total), 100)
	}
	return out
}
