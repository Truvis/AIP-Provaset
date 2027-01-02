// Package txtout writes a report as plain text, for a mail or any editor: no marks, no
// colours, and columns that stand under each other in a font of one width. Commands are never
// broken, so that they can be copied.
package txtout

import (
	"bufio"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"provaset/internal/console/report/page"
)

// wide is the number of letters of a line.
const wide = 100

// Write writes the report.
func Write(out io.Writer, p *page.Page) error {
	w := writer{bufio.NewWriter(out)}
	w.pair(p.Title, p.Date)
	w.line(strings.Repeat("=", wide))
	w.line("")
	w.text(p.Says, 0)
	w.line("")
	if len(p.More) > 0 {
		w.text(page.PlainText(p.More), 0)
		w.line("")
	}
	if p.Brand.Name != "" && (len(p.Brand.By) > 0 || len(p.Brand.Logo) > 0) {
		w.text(strings.Join(append([]string{"From " + p.Brand.Name}, p.Brand.By...), ". "), 0)
		w.line("")
	}
	for _, s := range p.Cover {
		w.text(s, 0)
		w.line("")
	}
	for _, s := range p.Sections {
		if name := strings.TrimSpace(s.Name); name != "" {
			w.line("")
			w.text(name, 0)
			w.line(strings.Repeat("-", min(letters(name), wide)))
		}
		for _, b := range s.Blocks {
			w.block(b)
		}
	}
	w.line("")
	w.line(strings.Repeat("-", wide))
	w.text(page.PlainText(p.Source), 0)
	if foot := p.Foot(); foot != "" {
		w.text(foot, 0)
	}
	return w.Flush()
}

type writer struct{ *bufio.Writer }

func letters(s string) int { return utf8.RuneCountInString(s) }

// line ends with the two signs that every editor reads, also the oldest one of Windows.
func (w writer) line(s string) {
	w.WriteString(strings.TrimRightFunc(s, unicode.IsSpace))
	w.WriteString("\r\n")
}

// pair writes two texts, the second one at the right edge.
func (w writer) pair(a, b string) {
	if room := wide - letters(a) - letters(b); room > 1 {
		w.line(a + strings.Repeat(" ", room) + b)
		return
	}
	w.text(a, 0)
	w.line(b)
}

func (w writer) text(s string, indent int) {
	for _, l := range wrap(s, wide-indent) {
		w.line(strings.Repeat(" ", indent) + l)
	}
}

// wrap breaks a text between words, and a word that is longer than a line where it has to.
func wrap(s string, width int) (out []string) {
	width = max(width, 8)
	cur := ""
	for _, word := range strings.Fields(s) {
		for letters(word) > width {
			if cur != "" {
				out, cur = append(out, cur), ""
			}
			r := []rune(word)
			out, word = append(out, string(r[:width])), string(r[width:])
		}
		switch {
		case cur == "":
			cur = word
		case letters(cur)+1+letters(word) <= width:
			cur += " " + word
		default:
			out, cur = append(out, cur), word
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func (w writer) block(b page.Block) {
	switch x := b.(type) {
	case page.Para:
		w.text(page.PlainText(x.Spans), 0)
		w.line("")
	case page.Heading:
		w.line("")
		w.text(x.Text, 0)
	case page.Levels:
		var parts []string
		for _, l := range x {
			parts = append(parts, thousands(l.N)+" "+strings.ToLower(l.Name))
		}
		w.text(strings.Join(parts, ", "), 0)
		w.line("")
	case *page.Chart:
		w.chart(x)
	case *page.Table:
		w.table(x)
	}
}

func thousands(n int) string {
	s := strings.Builder{}
	d := []byte{}
	for ; n > 0 || len(d) == 0; n /= 10 {
		d = append(d, byte('0'+n%10))
	}
	for i := len(d) - 1; i >= 0; i-- {
		s.WriteByte(d[i])
		if i > 0 && i%3 == 0 {
			s.WriteByte(',')
		}
	}
	return s.String()
}

// chart writes the numbers that the picture shows.
func (w writer) chart(c *page.Chart) {
	for _, p := range c.Plots {
		if p.Data == nil {
			w.text(c.Label, 0)
			continue
		}
		t := &page.Table{Cols: []page.Col{{Head: "Week", Fit: true}}}
		for _, s := range p.Data.Series {
			t.Cols = append(t.Cols, page.Col{Head: s.Name, Right: true, Fit: true})
		}
		for i, name := range p.Data.Names {
			r := page.Row{Cells: []page.Cell{textCell(name)}}
			for _, s := range p.Data.Series {
				r.Cells = append(r.Cells, textCell(thousands(s.Values[i])))
			}
			t.Rows = append(t.Rows, r)
		}
		w.table(t)
	}
}

func textCell(s string) page.Cell {
	return page.Cell{Lines: []page.Line{{Spans: []page.Span{{Text: s}}}}}
}

// table writes the columns under each other. A column of bars is left out: its numbers stand
// beside it.
func (w writer) table(t *page.Table) {
	var cols []int
	for i := range t.Cols {
		bar := false
		for _, r := range t.Rows {
			bar = bar || i < len(r.Cells) && r.Cells[i].Bar != nil
		}
		if !bar {
			cols = append(cols, i)
		}
	}
	widths := columnWidths(t, cols)
	row := func(cells [][]cellLine) {
		left := 0
		for _, c := range cells {
			left += len(c)
		}
		for left > 0 {
			var line strings.Builder
			for k, c := range cells {
				var s string
				later := 0
				for _, x := range cells[k+1:] {
					later += len(x)
				}
				// A command takes its line alone, because it is never broken.
				if len(c) > 0 && !(c[0].code && later > 0 && letters(c[0].text) > widths[k]) {
					s, cells[k] = c[0].text, c[1:]
					left--
				}
				room := widths[k] - letters(s)
				if t.Cols[cols[k]].Right {
					line.WriteString(strings.Repeat(" ", max(room, 0)) + s)
				} else {
					line.WriteString(s + strings.Repeat(" ", max(room, 0)))
				}
				line.WriteString("  ")
			}
			w.line(line.String())
		}
	}
	visible := false
	head := make([][]cellLine, len(cols))
	for k, i := range cols {
		if c := t.Cols[i]; c.Head != "" && len(t.Cols) > 3 {
			visible = true
			for _, l := range wrap(strings.ReplaceAll(c.Head, "\n", " "), widths[k]) {
				head[k] = append(head[k], cellLine{text: l})
			}
		}
	}
	if visible {
		row(head)
		var line strings.Builder
		for k := range cols {
			line.WriteString(strings.Repeat("-", widths[k]) + "  ")
		}
		w.line(line.String())
	}
	tall := false // rows of several lines have an empty one between them
	for _, r := range t.Rows {
		for _, c := range r.Cells {
			tall = tall || len(c.Lines) > 1
		}
	}
	for n, r := range t.Rows {
		if r.Kind == page.Group {
			if n > 0 {
				w.line("")
			}
			w.text(strings.ReplaceAll(page.CellText(r.Cells[0], " "), "   ", ", "), 0)
			w.line(strings.Repeat("-", wide))
			continue
		}
		cells := make([][]cellLine, len(cols))
		for k, i := range cols {
			if i < len(r.Cells) {
				cells[k] = linesOf(r.Cells[i], widths[k])
			}
		}
		row(cells)
		if tall {
			w.line("")
		}
	}
	if !tall {
		w.line("")
	}
}

type cellLine struct {
	text string
	code bool
}

func linesOf(c page.Cell, width int) (out []cellLine) {
	if c.Badge.Text != "" {
		out = append(out, cellLine{text: c.Badge.Text})
	}
	for _, l := range c.Lines {
		s := strings.TrimSpace(page.PlainText(l.Spans))
		if l.Code {
			out = append(out, cellLine{"   " + s, true})
			continue
		}
		for _, x := range wrap(s, width) {
			out = append(out, cellLine{text: x})
		}
	}
	return out
}

// columnWidths gives a column that fits its text what it needs, and shares the rest.
func columnWidths(t *page.Table, cols []int) []int {
	most, least := make([]int, len(cols)), make([]int, len(cols))
	for k, i := range cols {
		if c := t.Cols[i]; len(t.Cols) > 3 {
			for _, word := range strings.Fields(c.Head) {
				least[k] = max(least[k], letters(word))
			}
			if most[k] = letters(c.Head); c.Fit {
				most[k] = least[k]
			}
		}
		for _, r := range t.Rows {
			if r.Kind == page.Group || i >= len(r.Cells) {
				continue
			}
			most[k] = max(most[k], letters(r.Cells[i].Badge.Text))
			for _, l := range r.Cells[i].Lines {
				if !l.Code {
					most[k] = max(most[k], letters(strings.TrimSpace(page.PlainText(l.Spans))))
				}
			}
		}
	}
	out := make([]int, len(cols))
	rest := wide - 2*(len(cols)-1)
	share := 0.0
	for k, i := range cols {
		if t.Cols[i].Fit {
			out[k] = min(most[k], 30)
			rest -= out[k]
		} else {
			share += max(t.Cols[i].Share, .1)
		}
	}
	for k, i := range cols {
		if t.Cols[i].Fit {
			continue
		}
		out[k] = max(int(float64(rest)*max(t.Cols[i].Share, .1)/share), 8)
	}
	// What one column does not need goes to those that do.
	spare := 0
	for k, i := range cols {
		if !t.Cols[i].Fit && out[k] > most[k] {
			spare += out[k] - most[k]
			out[k] = max(most[k], 1)
		}
	}
	for k, i := range cols {
		if !t.Cols[i].Fit && spare > 0 && out[k] < most[k] {
			add := min(spare, most[k]-out[k])
			out[k] += add
			spare -= add
		}
	}
	return out
}
