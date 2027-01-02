package docxout

import (
	"fmt"
	"strings"
	"unicode"

	"provaset/internal/console/core"
	"provaset/internal/console/report/draw"
	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// lineBreak stands for a new line inside of a paragraph. No text from outside
// has this character: core.Visible writes it as a code.
const lineBreak = "\v"

// para writes a paragraph of a style.
func (w *writer) para(style string, spans []page.Span) {
	w.raw(`<w:p><w:pPr><w:pStyle w:val="`, style, `"/></w:pPr>`)
	w.spans(spans)
	w.raw(`</w:p>`)
}

func (w *writer) sign(char, colour string) {
	w.raw(`<w:r><w:rPr><w:rFonts w:ascii="`+signs+`" w:hAnsi="`+signs+`" w:eastAsia="`+signs+`" w:cs="`+signs+`"/><w:color w:val="`, hex(colour), `"/></w:rPr><w:t xml:space="preserve">`, char, `</w:t></w:r>`)
}

// spans writes the runs of a paragraph.
func (w *writer) spans(list []page.Span) {
	for _, s := range list {
		if char := s.Mark.Sign(); char != "" {
			w.sign(char+"\u00a0", s.Mark.Colour())
		}
		if s.Text == "" {
			continue
		}
		if s.Text == lineBreak {
			w.raw(`<w:r><w:br/></w:r>`)
			continue
		}
		if s.Link != "" {
			if link, ok := core.SafeLink(s.Link); ok {
				w.raw(`<w:hyperlink r:id="`, w.link(link), `" w:history="1">`)
				w.runs(s, "Hyperlink")
				w.raw(`</w:hyperlink>`)
				continue
			}
		}
		w.runs(s, "")
	}
}

// runs writes the text of a span. Hebrew and Arabic get runs of their own, that
// say that they run from right to left.
func (w *writer) runs(s page.Span, style string) {
	var look strings.Builder
	switch {
	case style != "":
	case s.Style.Has(page.Mono):
		style = "Value"
	case s.Style.Has(page.Attend):
		style = "Attention"
	case s.Style.Has(page.Act):
		style = "Exposed"
	case s.Style.Has(page.Strong):
		style = "Strong"
	case s.Style.Has(page.Quiet):
		style = "Quiet"
	}
	if style != "" {
		look.WriteString(`<w:rStyle w:val="` + style + `"/>`)
	}
	if s.Style.Has(page.Strong) && style != "Strong" {
		look.WriteString(`<w:b/><w:bCs/>`)
	}
	if style == "Value" || style == "Hyperlink" {
		switch {
		case s.Style.Has(page.Attend):
			look.WriteString(`<w:color w:val="` + hex(page.ColourAttend) + `"/>`)
		case s.Style.Has(page.Quiet):
			look.WriteString(`<w:color w:val="` + hex(page.ColourInk2) + `"/>`)
		}
	}
	text := s.Text
	if s.Style.Has(page.Whole) {
		text = strings.ReplaceAll(text, " ", "\u00a0")
	}
	for _, x := range directions(text) {
		w.raw(`<w:r>`)
		if look.Len() > 0 || x.rtl {
			w.raw(`<w:rPr>`, look.String())
			if x.rtl {
				w.raw(`<w:rtl/>`)
			}
			w.raw(`</w:rPr>`)
		}
		w.raw(`<w:t xml:space="preserve">`, ooxml.Text(x.text), `</w:t></w:r>`)
	}
}

type direction struct {
	text string
	rtl  bool
}

// directions cuts a text where Hebrew or Arabic begins and ends.
func directions(s string) []direction {
	rtl := func(r rune) bool {
		return unicode.In(r, unicode.Hebrew, unicode.Arabic, unicode.Syriac, unicode.Thaana, unicode.Nko)
	}
	if !strings.ContainsFunc(s, rtl) {
		return []direction{{s, false}}
	}
	var out []direction
	from, now := 0, false
	for i, r := range s {
		next := now
		if unicode.IsLetter(r) {
			next = rtl(r)
		}
		if next != now && i > from {
			out = append(out, direction{s[from:i], now})
			from = i
		}
		now = next
	}
	return append(out, direction{s[from:], now})
}

func (w *writer) blocks(list []page.Block) error {
	for _, b := range list {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		if err := w.block(b); err != nil {
			return err
		}
	}
	return nil
}

func text(s string) []page.Span { return []page.Span{{Text: s}} }

func (w *writer) block(b page.Block) error {
	switch x := b.(type) {
	case page.Facts:
		w.facts(x)
	case page.Answer:
		w.para("Answer", text(x.Text))
	case page.Para:
		w.para(map[page.Look]string{page.Normal: "Normal", page.Lead: "Lead", page.Small: "Remark", page.Limit: "Limits"}[x.Look], x.Spans)
	case page.Figures:
		w.figures(x)
	case page.Levels:
		w.levels(x)
	case page.Asks:
		w.asks(x)
	case page.Heading:
		w.heading(2, text(x.Text))
	case page.Columns:
		// Two halves side by side would need a table that nobody can edit well.
		if err := w.blocks(x.Left); err != nil {
			return err
		}
		return w.blocks(x.Right)
	case page.Note:
		for i, l := range x.Items {
			spans := l.Spans
			w.raw(`<w:p><w:pPr><w:pStyle w:val="Callout"/></w:pPr>`)
			if i == 0 {
				w.sign("\u25B2\u00a0", page.ColourOchre)
			}
			w.spans(spans)
			w.raw(`</w:p>`)
		}
	case page.Key:
		w.key(x)
	case page.Bar:
		w.raw(`<w:p><w:pPr><w:pStyle w:val="Picture"/></w:pPr>`)
		if err := w.drawing(draw.Bar(x, float64(w.width)/20, 9), 3, barText(x), "Bar"); err != nil {
			return err
		}
		w.raw(`</w:p>`)
	case *page.Table:
		return w.table(x)
	case *page.Chart:
		w.raw(`<w:p><w:pPr><w:pStyle w:val="Picture"/></w:pPr>`)
		if err := w.drawing(draw.Chart(x, float64(w.width)/20), 3, x.Label, "Chart"); err != nil {
			return err
		}
		w.raw(`</w:p>`)
	case page.MachineHead:
		w.heading(2, x.Name)
		w.para("Meta", x.Text)
	case page.Finding:
		return w.finding(x)
	default:
		return fmt.Errorf("a Word document has no form for %T", b)
	}
	return nil
}

func (w *writer) key(k page.Key) {
	w.raw(`<w:p><w:pPr><w:pStyle w:val="KeyLine"/></w:pPr>`)
	for i, x := range k.Items {
		if i > 0 {
			w.spans(text("\u2003"))
		}
		w.sign(x.Fill.Sign()+"\u00a0", page.FillColour(x.Fill))
		w.spans([]page.Span{{Text: x.Text, Style: page.Whole}})
	}
	if k.Extra != "" {
		w.spans(text("\u2003" + k.Extra))
	}
	w.raw(`</w:p>`)
}

// barText says in words what a bar shows. The exact numbers stand beside it.
func barText(b page.Bar) string {
	names := map[page.Fill]string{page.FillExposed: "red", page.FillOther: "grey", page.FillAttend: "ochre", page.FillInk: "black", page.FillVersion: "violet grey, half filled", page.FillDone: "green", page.FillHollow: "a frame", page.FillNothing: "a line below", page.FillLine: "a thin line"}
	var parts []string
	for _, p := range b.Parts {
		parts = append(parts, fmt.Sprintf("%s %.0f%%", names[p.Fill], 100*(p.To-p.From)))
	}
	if len(parts) == 0 {
		return "An empty bar"
	}
	return "Bar: " + strings.Join(parts, ", ") + " of the width"
}

func (w *writer) startTable(style, caption string, widths []int, head bool) {
	total := 0
	for _, x := range widths {
		total += x
	}
	look := `<w:tblLook w:val="0000" w:firstRow="0" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="1" w:noVBand="1"/>`
	if head {
		look = `<w:tblLook w:val="0620" w:firstRow="1" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="1" w:noVBand="1"/>`
	}
	w.raw(`<w:tbl><w:tblPr><w:tblStyle w:val="`, style, `"/>`, fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, total), `<w:tblLayout w:type="fixed"/>`, look, `<w:tblCaption w:val="`, ooxml.Text(caption), `"/></w:tblPr><w:tblGrid>`)
	for _, x := range widths {
		w.raw(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, x))
	}
	w.raw(`</w:tblGrid>`)
}

// endTable closes a table. The empty line keeps two tables apart, which Word
// would join.
func (w *writer) endTable() {
	w.raw(`</w:tbl>`)
	w.para("TableEnd", nil)
}

// facts writes names and values. Many short ones stand in two columns.
func (w *writer) facts(f page.Facts) {
	cols := 1
	if !f.One && len(f.Items) > 9 {
		cols = 2
	}
	first := min(2100, w.width/4)
	if cols == 2 {
		first = 1750
	}
	rest := w.width/cols - first
	var widths []int
	for range cols {
		widths = append(widths, first, rest)
	}
	w.startTable("PlainTable", w.what, widths, false)
	for i := 0; i < len(f.Items); i += cols {
		w.raw(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for k := range cols {
			var x page.Fact
			if i+k < len(f.Items) {
				x = f.Items[i+k]
			}
			w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>`, first))
			w.para("Facts", []page.Span{{Text: x.Name, Style: page.Quiet}})
			w.raw(fmt.Sprintf(`</w:tc><w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>`, rest))
			w.para("Facts", x.Text)
			w.raw(`</w:tc>`)
		}
		w.raw(`</w:tr>`)
	}
	w.endTable()
}

func (w *writer) figures(f page.Figures) {
	if len(f) == 0 {
		return
	}
	n := max(len(f), 4)
	each := w.width / n
	widths := make([]int, len(f))
	for i := range widths {
		widths[i] = each
	}
	w.startTable("PlainTable", w.what+", in numbers", widths, false)
	w.raw(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
	for _, x := range f {
		w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:tcBorders><w:top w:val="single" w:sz="6" w:space="0" w:color="%s"/></w:tcBorders><w:tcMar><w:right w:w="200" w:type="dxa"/></w:tcMar></w:tcPr>`, each, hex(page.ColourControl)))
		w.para("FigureNumber", text(x.Number))
		w.para("FigureLabel", text(x.Label))
		w.raw(`</w:tc>`)
	}
	w.raw(`</w:tr>`)
	w.endTable()
}

// node is the character for a link of a chain, with its colour.
func node(l page.Link) (string, string) {
	c := page.ColourInk
	switch l.Wire {
	case page.WireLive:
		c = page.ColourAct
	case page.WireGap:
		c = page.ColourOchre
	}
	switch l.Node {
	case page.NodeHolds:
		return "\u25CF", c
	case page.NodeOpen:
		return "\u25CB", c
	case page.NodeBlank:
		return "\u25CC", c
	case page.NodeGap:
		return "\u25D0", c
	case page.NodeStop:
		return "\u2296", c
	}
	if v := l.VerdictMark.Colour(); v == page.ColourAct || v == page.ColourVersion {
		c = v
	}
	return l.VerdictMark.Sign(), c
}

// finding writes a finding with its chain of checks: one row for each check,
// what was read for it, and what it rests on.
func (w *writer) finding(f page.Finding) error {
	w.heading(3, text(f.Title))
	var meta []page.Span
	for i, m := range f.Meta {
		if i > 0 {
			meta = append(meta, page.Span{Text: "\u2002\u00b7\u2002", Style: page.Quiet})
		}
		meta = append(meta, m...)
	}
	w.para("Meta", meta)
	if len(f.Links) == 0 {
		return nil // what is known follows as facts
	}
	sign := 330
	rest := w.width - sign
	widths := []int{sign, rest * 30 / 100, rest * 34 / 100, 0}
	widths[3] = rest - widths[1] - widths[2]
	w.startTable("ReportTable", "How the verdict was reached", widths, true)
	w.raw(`<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>`)
	for i, h := range []string{"", "Check", "Read on the machine", "What it rests on"} {
		w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>`, widths[i]))
		w.para("TableHead", text(h))
		w.raw(`</w:tc>`)
	}
	w.raw(`</w:tr>`)
	lines := func(list []page.Line) {
		if len(list) == 0 {
			w.para("TableText", nil)
		}
		for _, l := range list {
			style := "TableText"
			if l.Small {
				style = "TableSmall"
			}
			w.para(style, l.Spans)
		}
	}
	for i, l := range f.Links {
		keep := "" // the checks of a finding stay together on a page
		if i < len(f.Links)-1 {
			keep = `<w:keepNext/>`
		}
		w.raw(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`, fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr><w:p><w:pPr><w:pStyle w:val="TableText"/>%s</w:pPr>`, widths[0], keep))
		w.sign(node(l))
		w.raw(`</w:p></w:tc>`, fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>`, widths[1]))
		w.para("TableText", []page.Span{{Text: l.Name, Style: page.Strong}})
		if len(l.Check) > 0 {
			w.para("TableText", l.Check)
		}
		if l.Verdict != "" {
			w.raw(fmt.Sprintf(`</w:tc><w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:gridSpan w:val="2"/></w:tcPr>`, widths[2]+widths[3]))
			style := page.Strong
			if l.Wire == page.WireLive {
				style |= page.Act
			}
			w.para("TableText", []page.Span{{Text: l.Verdict, Style: style}})
			lines(l.Then)
			w.raw(`</w:tc></w:tr>`)
			continue
		}
		w.raw(fmt.Sprintf(`</w:tc><w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>`, widths[2]))
		lines(l.Reads)
		w.raw(fmt.Sprintf(`</w:tc><w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>`, widths[3]))
		lines(l.Rests)
		w.raw(`</w:tc></w:tr>`)
	}
	w.endTable()
	return nil
}
