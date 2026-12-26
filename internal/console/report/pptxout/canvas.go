package pptxout

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"provaset/internal/console/core"
	"provaset/internal/console/report/draw"
	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// Colours without the sign in front, as the file has them.
var (
	ink     = strings.TrimPrefix(page.ColourInk, "#")
	ink2    = strings.TrimPrefix(page.ColourInk2, "#")
	control = strings.TrimPrefix(page.ColourControl, "#")
	rule    = strings.TrimPrefix(page.ColourRule, "#")
)

const (
	tint = "E9EFF2" // of a panel
	// paper is white: the text on the colour of the sender.
	paper = "FFFFFF"
	// face is on every computer that has an office program, and other systems
	// have one of the same widths.
	face      = "Arial"
	monoFace  = "Courier New"
	signsFace = "Segoe UI Symbol"
	// wider is how much wider the letters are than those that draw measures.
	wider = 1.05
)

// canvas is one slide while it is being written.
type canvas struct {
	d      *deck
	b      strings.Builder
	name   string
	layout string
	rels   []ooxml.Rel
	id     int
	err    error
	// lost is set when something of a section had no room.
	lost bool
}

// style is how a text is set.
type style struct {
	size   float64
	bold   bool
	colour string // "" for ink
	middle bool   // between the upper and the lower edge
	right  bool
	// inherit leaves size, weight and colour to the layout, except for what is
	// set here.
	inherit bool
}

type paragraph struct {
	spans         []page.Span
	before, after float64
}

func (d *deck) slide(layout string) *canvas {
	d.slides++
	c := &canvas{d: d, layout: layout, name: fmt.Sprintf("slide%d", d.slides), id: 1}
	n := map[string]int{"titleLayout": 1, "contentLayout": 2, "statementLayout": 3}[layout]
	c.rels = []ooxml.Rel{{ID: "rId1", Type: "slideLayout", Target: fmt.Sprintf("../slideLayouts/slideLayout%d.xml", n)}}
	return c
}

func (c *canvas) next() int { c.id++; return c.id }

func (c *canvas) rel(kind, target string, external bool) string {
	for _, r := range c.rels {
		if r.Type == kind && r.Target == target {
			return r.ID
		}
	}
	id := fmt.Sprintf("rId%d", len(c.rels)+1)
	c.rels = append(c.rels, ooxml.Rel{ID: id, Type: kind, Target: target, External: external})
	return id
}

const namespaces = `xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"`

const emptyGroup = `<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>`

// end stores the slide with its foot and its number.
func (c *canvas) end() error {
	foot, colour := c.d.page.Handling+". Report "+c.d.page.Number, "tx2"
	if c.layout == "titleLayout" { // it stands on the colour of the sender
		colour = "bg1"
		for r := []rune(foot); widthOf(foot, 10, false) > coverWide-edge-20 && len(r) > 1; {
			r = r[:len(r)-1]
			foot = strings.TrimSpace(string(r)) + " [...]"
		}
	}
	fmt.Fprintf(&c.b, `<p:sp><p:nvSpPr><p:cNvPr id="%d" name="Footer"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr><p:ph type="ftr" sz="quarter" idx="11"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:pPr algn="l"/><a:r><a:rPr lang="en-GB" sz="1000"><a:solidFill><a:schemeClr val="%s"/></a:solidFill><a:latin typeface="+mn-lt"/></a:rPr><a:t>%s</a:t></a:r></a:p></p:txBody></p:sp>`, c.next(), colour, ooxml.Text(foot))
	fmt.Fprintf(&c.b, `<p:sp><p:nvSpPr><p:cNvPr id="%d" name="Slide number"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr><p:ph type="sldNum" sz="quarter" idx="12"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:pPr algn="r"/><a:fld id="{B6F15528-21DE-4FAA-801E-634DDDAF4B2B}" type="slidenum"><a:rPr lang="en-GB" sz="1000"><a:solidFill><a:schemeClr val="tx2"/></a:solidFill><a:latin typeface="+mn-lt"/></a:rPr><a:t>%d</a:t></a:fld><a:endParaRPr lang="en-GB"/></a:p></p:txBody></p:sp>`, c.next(), c.d.slides)
	c.d.pack.Add("ppt/slides/"+c.name+".xml", "presentationml.slide+xml", []byte(ooxml.Header+`<p:sld `+namespaces+`><p:cSld><p:spTree>`+emptyGroup+c.b.String()+`</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>`))
	c.d.pack.Rels("ppt/slides/"+c.name+".xml", c.rels)
	return c.err
}

func frame(x, y, w, h float64) string {
	return fmt.Sprintf(`<a:off x="%d" y="%d"/><a:ext cx="%d" cy="%d"/>`, int(x*emu), int(y*emu), int(w*emu), int(h*emu))
}

// runs writes the text of a paragraph.
func (c *canvas) runs(list []page.Span, s style) string {
	var b strings.Builder
	run := func(t string, size float64, bold bool, colour, font, link string) {
		look := ""
		if size > 0 {
			look = fmt.Sprintf(` sz="%d"`, int(size*100))
		}
		if bold && !s.inherit {
			look += ` b="1"`
		}
		b.WriteString(`<a:r><a:rPr lang="en-GB"` + look + ` dirty="0">`)
		if colour != "" || !s.inherit {
			b.WriteString(`<a:solidFill>` + c.colour(colour) + `</a:solidFill>`)
		}
		if font == "" && !s.inherit {
			b.WriteString(`<a:latin typeface="+mn-lt"/>`) // said, because some programs keep the font of the text before
		}
		if font != "" {
			fmt.Fprintf(&b, `<a:latin typeface="%s"/><a:ea typeface="%s"/><a:cs typeface="%s"/>`, font, font, font)
		}
		if link != "" {
			fmt.Fprintf(&b, `<a:hlinkClick r:id="%s"/>`, link)
		}
		b.WriteString(`</a:rPr><a:t>` + ooxml.Text(t) + `</a:t></a:r>`)
	}
	for _, x := range list {
		if sign := x.Mark.Sign(); sign != "" {
			run(sign+"\u00a0", s.size, false, strings.TrimPrefix(x.Mark.Colour(), "#"), signsFace, "")
		}
		if x.Text == "" {
			continue
		}
		colour, font, link := s.colour, "", ""
		switch {
		case x.Style.Has(page.Attend):
			colour = strings.TrimPrefix(page.ColourAttend, "#")
		case x.Style.Has(page.Act):
			colour = strings.TrimPrefix(page.ColourAct, "#")
		case x.Style.Has(page.Quiet):
			colour = ink2
		}
		if x.Style.Has(page.Mono) {
			font = monoFace
		}
		if url, ok := core.SafeLink(x.Link); ok && x.Link != "" {
			link = c.rel("hyperlink", url, true)
		}
		run(x.Text, s.size, s.bold || x.Style.Has(page.Strong), colour, font, link)
	}
	return b.String()
}

// colour writes a colour, as one of the theme when it is one, so that a change
// of the theme changes the slides.
func (c *canvas) colour(hex string) string {
	switch hex {
	case "", ink:
		return `<a:schemeClr val="tx1"/>`
	case ink2:
		return `<a:schemeClr val="tx2"/>`
	case paper:
		return `<a:schemeClr val="bg1"/>`
	case c.d.accent:
		return `<a:schemeClr val="accent1"/>`
	}
	return `<a:srgbClr val="` + hex + `"/>`
}

func (c *canvas) paragraphs(s style, spans []page.Span, more []paragraph) string {
	list := more
	if spans != nil {
		list = append([]paragraph{{spans: spans}}, more...)
	}
	var b strings.Builder
	align := ""
	if s.right {
		align = ` algn="r"`
	}
	for _, p := range list {
		runs := c.runs(p.spans, s)
		if runs == "" {
			runs = nothing(s)
		}
		fmt.Fprintf(&b, `<a:p><a:pPr%s><a:spcBef><a:spcPts val="%d"/></a:spcBef><a:spcAft><a:spcPts val="%d"/></a:spcAft></a:pPr>%s</a:p>`, align, int(p.before*100), int(p.after*100), runs)
	}
	if len(list) == 0 {
		b.WriteString(`<a:p>` + nothing(s) + `</a:p>`)
	}
	return b.String()
}

// nothing ends a paragraph without text. It has a size: the usual 18 points
// would make every row with an empty cell higher than it was measured.
func nothing(s style) string {
	if s.size > 0 {
		return fmt.Sprintf(`<a:endParaRPr lang="en-GB" sz="%d"/>`, int(s.size*100))
	}
	return `<a:endParaRPr lang="en-GB"/>`
}

// box writes text at a place.
func (c *canvas) box(name string, x, y, w, h float64, s style, spans []page.Span, more ...paragraph) {
	anchor := "t"
	if s.middle {
		anchor = "ctr"
	}
	fmt.Fprintf(&c.b, `<p:sp><p:nvSpPr><p:cNvPr id="%d" name="%s"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm>%s</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:noFill/></p:spPr><p:txBody><a:bodyPr wrap="square" lIns="0" tIns="0" rIns="0" bIns="0" anchor="%s"><a:noAutofit/></a:bodyPr><a:lstStyle/>%s</p:txBody></p:sp>`,
		c.next(), ooxml.Text(name), frame(x, y, w, h), anchor, c.paragraphs(s, spans, more))
}

// para writes a paragraph and returns its height.
func (c *canvas) para(x, y, w float64, s style, spans []page.Span) float64 {
	h := highOf(spans, s.size, w, s.bold)
	c.box("Text", x, y, w, h, s, spans)
	return h
}

// placeholder fills a place of the layout. It keeps the position of the layout.
func (c *canvas) placeholder(kind string, s style, spans []page.Span, more ...paragraph) {
	s.inherit = true
	ph, name := `<p:ph type="`+kind+`"/>`, "Title"
	switch kind {
	case "body":
		ph, name = `<p:ph type="body" sz="quarter" idx="13"/>`, "Remark"
	case "subTitle":
		ph, name = `<p:ph type="subTitle" idx="1"/>`, "Subtitle"
	}
	fmt.Fprintf(&c.b, `<p:sp><p:nvSpPr><p:cNvPr id="%d" name="%s"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr>%s</p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>%s</p:txBody></p:sp>`, c.next(), name, ph, c.paragraphs(s, spans, more))
}

// panel is a quiet area behind text.
func (c *canvas) panel(x, y, w, h float64) {
	fmt.Fprintf(&c.b, `<p:sp><p:nvSpPr><p:cNvPr id="%d" name="Panel"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm>%s</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:solidFill><a:schemeClr val="bg2"/></a:solidFill><a:ln><a:noFill/></a:ln></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang="en-GB"/></a:p></p:txBody></p:sp>`, c.next(), frame(x, y, w, h))
}

func (c *canvas) picture(target string, x, y, w, h float64, says string) {
	id := c.rel("image", target, false)
	fmt.Fprintf(&c.b, `<p:pic><p:nvPicPr><p:cNvPr id="%d" name="Picture" descr="%s"/><p:cNvPicPr><a:picLocks noChangeAspect="1"/></p:cNvPicPr><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="%s"/><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr><a:xfrm>%s</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>`,
		c.next(), ooxml.Text(says), id, frame(x, y, w, h))
}

// drawing puts a chart without numbers on the slide as a picture.
//
// k is how much larger it stands on the slide than it was drawn.
func (c *canvas) drawing(p *draw.Picture, x, y, k float64, says string) {
	png, err := p.PNG(3)
	if err != nil {
		c.err = err
		return
	}
	c.d.media++
	name := fmt.Sprintf("chart%d", c.d.media)
	c.d.pack.Add("ppt/media/"+name+".png", "image/png", png)
	c.d.pack.Add("ppt/media/"+name+".svg", "image/svg+xml", p.SVG())
	raster, vector := c.rel("image", "../media/"+name+".png", false), c.rel("image", "../media/"+name+".svg", false)
	fmt.Fprintf(&c.b, `<p:pic><p:nvPicPr><p:cNvPr id="%d" name="Chart" descr="%s"/><p:cNvPicPr><a:picLocks noChangeAspect="1"/></p:cNvPicPr><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="%s"><a:extLst><a:ext uri="{96DAC541-7B7A-43D3-8B79-37D633B846F1}"><asvg:svgBlip xmlns:asvg="http://schemas.microsoft.com/office/drawing/2016/SVG/main" r:embed="%s"/></a:ext></a:extLst></a:blip><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr><a:xfrm>%s</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>`,
		c.next(), ooxml.Text(says), raster, vector, frame(x, y, p.W*k, p.H*k))
}

// widthOf measures a text in the font of the slides.
func widthOf(s string, size float64, bold bool) float64 {
	f := draw.Regular
	if bold {
		f = draw.Bold
	}
	return draw.Width(f, s, size) * wider
}

// monoWidth measures a text in the font for values, whose letters all have the
// same width. It is much wider than the other one.
func monoWidth(s string, size float64) float64 {
	w := 0.0
	for _, r := range s {
		switch {
		case r >= 0x1100: // from another font, as wide as high
			w += size
		default:
			w += .6 * size
		}
	}
	return w
}

// spansWidth is the width of spans on one line, with room for their signs.
func spansWidth(list []page.Span, size float64, bold bool) float64 {
	w := 0.0
	for _, s := range list {
		if s.Mark != "" {
			w += widthOf("MM", size, bold)
		}
		w += spanWidth(s, s.Text, size, bold)
	}
	return w
}

func spanWidth(s page.Span, text string, size float64, bold bool) float64 {
	if s.Style.Has(page.Mono) {
		return monoWidth(text, size)
	}
	return widthOf(text, size, bold || s.Style.Has(page.Strong))
}

// linesOf is how many lines a text needs.
func linesOf(s string, size, width float64, bold bool) int {
	return linesOfSpans(text(s), size, width, bold)
}

// linesOfSpans is how many lines spans need that follow each other.
func linesOfSpans(list []page.Span, size, width float64, bold bool) int {
	n, x, word := 1, 0.0, 0.0
	space := widthOf(" ", size, bold)
	end := func() {
		if word == 0 {
			return
		}
		if x > 0 && x+space+word > width {
			n, x = n+1, 0
		}
		if x > 0 {
			x += space
		}
		x += word
		for x > width { // a word longer than a line
			n, x = n+1, x-width
		}
		word = 0
	}
	for _, s := range list {
		if s.Mark != "" {
			word += widthOf("MM", size, bold)
		}
		for rest := s.Text; rest != ""; {
			i := strings.IndexFunc(rest, unicode.IsSpace)
			if i < 0 {
				word += spanWidth(s, rest, size, bold)
				break
			}
			word += spanWidth(s, rest[:i], size, bold)
			end()
			_, wide := utf8.DecodeRuneInString(rest[i:])
			rest = rest[i+wide:]
		}
	}
	end()
	return n
}

// lineHigh is the height of a line. Letters of many scripts come from other
// fonts, which are higher.
func lineHigh(list []page.Span, size float64) float64 {
	for _, s := range list {
		if strings.ContainsFunc(s.Text, func(r rune) bool { return r >= 0x590 && r < 0x2000 || r >= 0x2E80 }) {
			return size * 1.45
		}
	}
	return size * 1.2
}

func highOf(list []page.Span, size, width float64, bold bool) float64 {
	return float64(linesOfSpans(list, size, width, bold)) * lineHigh(list, size)
}

type cell struct {
	lines []page.Line
	// colour is that of a sign, "" for text.
	colour string
	right  bool
	sum    bool
	// all is the name of a group: it has the whole width.
	all bool
}

// table writes a table. head is nil for one without. It returns the height.
func (c *canvas) table(name string, x, y float64, widths []float64, head []cell, rows [][]cell, size float64, small bool) float64 {
	total, height := 0.0, 0.0
	for _, w := range widths {
		total += w
	}
	top, end := 4.0, 4.0
	if small {
		top, end = 2.5, 2.5
	}
	heightOf := func(r []cell, bold bool) float64 {
		most := size * 1.2
		for i, x := range r {
			wide := widths[i]
			if x.all {
				wide = total
			}
			most = max(most, x.high(size, wide, bold))
		}
		return most + top + end
	}
	var b strings.Builder
	row := func(r []cell, isHead bool) {
		h := heightOf(r, isHead)
		height += h
		fmt.Fprintf(&b, `<a:tr h="%d">`, int(h*emu))
		spanned := false
		for i, x := range r {
			merge := ""
			switch {
			case x.all && len(r) > 1:
				merge, spanned = fmt.Sprintf(` gridSpan="%d"`, len(r)), true
			case spanned:
				merge = ` hMerge="1"`
			}
			b.WriteString(`<a:tc` + merge + `><a:txBody><a:bodyPr/><a:lstStyle/>`)
			s := style{size: size, right: x.right, bold: x.sum}
			if isHead {
				s.bold, s.colour = true, ink2
			}
			if x.colour != "" {
				s.colour = x.colour
			}
			var list []paragraph
			for _, l := range x.lines {
				list = append(list, paragraph{spans: l.Spans})
			}
			b.WriteString(c.paragraphs(s, nil, list))
			left, right := 0.0, 10.0
			if i == len(r)-1 && x.right {
				right = 0
			}
			line := fmt.Sprintf(`<a:lnB w="6350"><a:solidFill><a:srgbClr val="%s"/></a:solidFill></a:lnB>`, map[bool]string{true: control, false: rule}[isHead])
			if small {
				line = `<a:lnB w="0"><a:noFill/></a:lnB>`
			}
			above := `<a:lnT w="0"><a:noFill/></a:lnT>`
			if x.sum {
				above = `<a:lnT w="9525"><a:solidFill><a:srgbClr val="` + control + `"/></a:solidFill></a:lnT>`
			}
			fmt.Fprintf(&b, `</a:txBody><a:tcPr marL="%d" marR="%d" marT="%d" marB="%d"><a:lnL w="0"><a:noFill/></a:lnL><a:lnR w="0"><a:noFill/></a:lnR>%s%s<a:noFill/></a:tcPr></a:tc>`, int(left*emu), int(right*emu), int(top*emu), int(end*emu), above, line)
		}
		b.WriteString(`</a:tr>`)
	}
	if head != nil {
		row(head, true)
	}
	for _, r := range rows {
		row(r, false)
	}
	first := ""
	if head != nil {
		first = ` firstRow="1"`
	}
	fmt.Fprintf(&c.b, `<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="%d" name="Table" descr="%s"/><p:cNvGraphicFramePr><a:graphicFrameLocks noGrp="1"/></p:cNvGraphicFramePr><p:nvPr/></p:nvGraphicFramePr><p:xfrm>%s</p:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl><a:tblPr%s/><a:tblGrid>`,
		c.next(), ooxml.Text(name), frame(x, y, total, height), first)
	for _, w := range widths {
		fmt.Fprintf(&c.b, `<a:gridCol w="%d"/>`, int(w*emu))
	}
	c.b.WriteString(`</a:tblGrid>` + b.String() + `</a:tbl></a:graphicData></a:graphic></p:graphicFrame>`)
	return height
}

// high is the height of a cell without its margins.
func (x cell) high(size, wide float64, bold bool) float64 {
	h := 0.0
	for _, l := range x.lines {
		h += highOf(l.Spans, size, wide-10, bold || x.sum)
	}
	return h
}

// after is the room that the remarks need that stand directly below a drawing.
func after(list []page.Block, w float64) (h float64) {
	for _, b := range list {
		x, ok := b.(page.Para)
		if !ok {
			break
		}
		if !showing(x) {
			h += highOf(x.Spans, 13, w, false) + 8
		}
	}
	return min(h, 90)
}

// key writes the names of the fills of a drawing.
func (c *canvas) key(k page.Key, x, y float64) {
	for _, i := range k.Items {
		fill := strings.TrimPrefix(page.FillColour(i.Fill), "#")
		fmt.Fprintf(&c.b, `<p:sp><p:nvSpPr><p:cNvPr id="%d" name="Colour of the key"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm>%s</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:solidFill><a:srgbClr val="%s"/></a:solidFill><a:ln><a:noFill/></a:ln></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang="en-GB"/></a:p></p:txBody></p:sp>`,
			c.next(), frame(x, y+4, 9, 9), fill)
		wide := widthOf(i.Text, 12, false) + 6
		c.box("Key", x+14, y, wide, 16, style{size: 12, colour: ink2}, text(i.Text))
		x += 14 + wide + 16
	}
}

// matters reports whether a reader misses something when a block is not there.
func matters(b page.Block) bool {
	switch v := b.(type) {
	case nil, page.Key:
		return false
	case page.Para:
		return !showing(v)
	}
	return true
}

// showing finds the remark that says how many rows a page shows. A slide shows
// fewer and says so itself.
func showing(p page.Para) bool {
	return p.Look == page.Small && len(p.Spans) == 2 && strings.HasPrefix(p.Spans[0].Text, "Showing ")
}

// blocks writes the blocks of a section from a place downwards.
func (c *canvas) blocks(list []page.Block, x, y, w float64, s page.Section) float64 {
	const floor = 486.0 // the foot stands below
	for i, b := range list {
		if y > floor-16 {
			c.lost = c.lost || slices.ContainsFunc(list[i:], matters)
			break
		}
		switch v := b.(type) {
		case page.Para:
			size, colour := 15.0, ""
			if v.Look == page.Small {
				size, colour = 12, ink2
			} else if v.Look == page.Lead {
				size, colour = 18, ink2
			}
			if showing(v) {
				continue
			}
			for y+highOf(v.Spans, size, w, false) > floor+10 && size > 11 {
				size--
			}
			if y+highOf(v.Spans, size, w, false) > floor+14 {
				c.lost = true
				continue
			}
			y += c.para(x, y, w, style{size: size, colour: colour}, v.Spans) + 8
		case page.Heading:
			y += c.para(x, y, w, style{size: 16, bold: true}, text(v.Text)) + 6
		case page.Note:
			for _, l := range v.Items {
				spans := append([]page.Span{{Text: "\u25B2 ", Style: page.Attend}}, l.Spans...)
				if y+highOf(spans, 16, w, false) > floor+8 {
					c.lost = true
					break
				}
				y += c.para(x, y, w, style{size: 16}, spans) + 10
			}
		case page.Figures:
			var parts []page.Span
			for _, f := range v {
				parts = append(parts, page.Span{Text: f.Number + " ", Style: page.Strong}, page.Span{Text: f.Label + "   "})
			}
			y += c.para(x, y, w, style{size: 15}, parts) + 8
		case page.Facts:
			var rows [][]cell
			room := floor - y
			for _, f := range v.Items {
				r := []cell{{lines: one(page.Span{Text: f.Name, Style: page.Quiet})}, {lines: []page.Line{{Spans: f.Text}}}}
				if room -= max(r[0].high(13, w*.24, false), r[1].high(13, w*.76, false)) + 5; room < 0 {
					c.lost = true
					break
				}
				rows = append(rows, r)
			}
			if len(rows) == 0 {
				continue
			}
			y += c.table(s.Name, x, y, []float64{w * .24, w * .76}, nil, rows, 13, true) + 10
		case page.Key:
			// A chart of PowerPoint has its own key, and a table has its numbers. A
			// drawing has neither.
			if i+1 < len(list) {
				if next, ok := list[i+1].(*page.Chart); ok && !native(next) {
					c.key(v, x, y)
					y += 20
				}
			}
		case page.Bar:
			y += c.shares(v, list, i, x, y, w, s) + 10
		case page.Columns:
			half := (w - 32) / 2
			y = max(c.blocks(v.Left, x, y, half, s), c.blocks(v.Right, x+half+32, y, half, s))
		case *page.Chart:
			y += c.chart(v, x, y, w, floor-y-after(list[i+1:], w)) + 8
		case *page.Table:
			if v.Data != nil && len(v.Data.Names) > 0 {
				high := min(floor-y-after(list[i+1:], w), 78+float64(len(v.Data.Names))*34)
				c.bars(v.Data, s, x, y, w, high)
				y += high + 8
				continue
			}
			high := c.list(v, x, y, w, floor-y, s)
			c.lost = c.lost || high == 0 && len(v.Rows) > 0
			y += high + 8
		}
	}
	return y
}

// list writes as many rows of a table as have room.
func (c *canvas) list(t *page.Table, x, y, w, room float64, s page.Section) float64 {
	var cols []int
	silent := true
	for i, col := range t.Cols {
		bar := false
		for _, r := range t.Rows {
			bar = bar || i < len(r.Cells) && r.Cells[i].Bar != nil
		}
		if !bar && !t.Tight {
			cols = append(cols, i)
			silent = silent && col.Silent
		}
	}
	if len(cols) == 0 {
		return 0
	}
	if t.Narrow {
		w = min(w, 520)
	}
	// A short list can be larger, as long as nothing has to be broken for it.
	size := 14.0
	if len(t.Rows) > 8 || !fits(t, cols, w, size) {
		size = 12
	}
	widths := tableWidths(t, cols, w, size)
	var head []cell
	if !silent {
		for _, i := range cols {
			head = append(head, cell{lines: one(page.Span{Text: strings.ReplaceAll(t.Cols[i].Head, "\n", " ")}), right: t.Cols[i].Right})
		}
	}
	// A row takes one line, or more where a text is long.
	used := 0.0
	if head != nil {
		used = size*2.4 + 8
	}
	var rows [][]cell
	shown, all := 0, 0
	full := false
	for _, r := range t.Rows {
		if r.Kind == page.Plain {
			all++
		}
		if full {
			continue
		}
		var row []cell
		tall := size * 1.2
		for k, i := range cols {
			x := cell{right: t.Cols[i].Right, sum: r.Kind != page.Plain, all: r.Kind == page.Group && k == 0}
			if i < len(r.Cells) && (r.Kind != page.Group || k == 0) {
				x.lines = r.Cells[i].Lines
				if q := r.Cells[i].Square; q != "" {
					x.lines, x.colour = one(page.Span{Text: q.Sign()}), strings.TrimPrefix(page.FillColour(q), "#")
				}
			}
			wide := widths[k]
			if x.all {
				wide = w
			}
			tall = max(tall, x.high(size, wide, false))
			row = append(row, x)
		}
		h := tall + 8
		if used+h > room-26 || shown >= mostRows && r.Kind == page.Plain {
			full = true
			continue
		}
		used += h
		if r.Kind == page.Plain {
			shown++
		}
		rows = append(rows, row)
	}
	// A heading without a row below it says nothing.
	for len(rows) > 0 && rows[len(rows)-1][0].sum && full {
		rows = rows[:len(rows)-1]
	}
	if len(rows) == 0 {
		return 0
	}
	high := c.table(s.Name, x, y, widths, head, rows, size, false)
	what, where := "lines", ". The others are in the PDF, HTML and Word file."
	if s.Total > 0 {
		all = s.Total
		c.d.rows += shown
		what, where = "rows", "."
		if s.File != "" {
			where = ". All are in " + s.File + "."
		}
	}
	if shown < all {
		c.box("How much is shown", x, y+high+6, w, 16, style{size: 12, colour: strings.TrimPrefix(page.ColourAttend, "#")}, text(fmt.Sprintf("The first %s of %s %s%s", number(shown), number(all), what, where)))
		high += 24
	}
	return high
}

// fits reports whether the cells of a table stand beside each other without a
// break.
func fits(t *page.Table, cols []int, w, size float64) bool {
	for k, need := range tableWidths(t, cols, w, size) {
		for _, r := range t.Rows {
			if i := cols[k]; r.Kind != page.Group && i < len(r.Cells) {
				for _, l := range r.Cells[i].Lines {
					if spansWidth(l.Spans, size, false) > need-10 {
						return false
					}
				}
			}
		}
	}
	return true
}

// tableWidths shares the width by what the cells need.
func tableWidths(t *page.Table, cols []int, w, size float64) []float64 {
	need := make([]float64, len(cols))
	sum := 0.0
	for k, i := range cols {
		if !t.Cols[i].Silent {
			need[k] = widthOf(strings.ReplaceAll(t.Cols[i].Head, "\n", " "), size, true)
		}
		for j, r := range t.Rows {
			if j > 60 {
				break
			}
			if r.Kind == page.Group || i >= len(r.Cells) {
				continue
			}
			for _, l := range r.Cells[i].Lines {
				need[k] = max(need[k], spansWidth(l.Spans, size, k == 0 || r.Kind == page.Sum))
			}
		}
		need[k] = min(need[k], w*.42) + 14
		sum += need[k]
	}
	if sum <= w {
		// The room that is left goes to the columns with text.
		free, texts := w-sum, 0
		for _, i := range cols {
			if !t.Cols[i].Right {
				texts++
			}
		}
		for k, i := range cols {
			if texts == 0 {
				need[k] += free / float64(len(cols))
			} else if !t.Cols[i].Right {
				need[k] += free / float64(texts)
			}
		}
		return need
	}
	// Too wide: what is narrow stays, the wide ones give.
	limit := w / float64(len(cols))
	fixed, wide := 0.0, 0.0
	for _, n := range need {
		if n <= limit {
			fixed += n
		} else {
			wide += n
		}
	}
	for k, n := range need {
		if n > limit {
			need[k] = math.Max(n*(w-fixed)/wide, 40)
		}
	}
	return need
}
