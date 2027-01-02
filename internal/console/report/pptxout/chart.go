package pptxout

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/console/report/draw"
	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// native reports whether PowerPoint can draw a chart by itself.
func native(x *page.Chart) bool {
	return !slices.ContainsFunc(x.Plots, func(p page.Plot) bool { return p.Data == nil || len(p.Data.Names) == 0 })
}

// chart writes the plots of a chart under each other, each as a chart of
// PowerPoint, or the whole as a picture when it has no numbers of its own.
func (c *canvas) chart(x *page.Chart, left, top, w, room float64) float64 {
	if !native(x) {
		p := draw.Chart(x, 600)
		k := min(w/p.W, room/p.H)
		c.drawing(draw.Chart(x, w/k), left, top, k, x.Label) // drawn again, so that it takes the whole width
		return p.H * k
	}
	parts := 0.0
	for _, p := range x.Plots {
		parts += map[bool]float64{true: 1, false: 2.2}[p.Low]
	}
	y := top
	for _, p := range x.Plots {
		high := (room - 24*float64(len(x.Plots))) * map[bool]float64{true: 1, false: 2.2}[p.Low] / parts
		spans := []page.Span{{Text: p.Caption, Style: page.Strong}}
		if p.Caption == "" { // the slide has the name already
			high, y = high+24, y-24
			spans[0].Text = " "
		}
		if p.Sub != "" {
			spans = append(spans, page.Span{Text: ", " + p.Sub, Style: page.Quiet})
		}
		for _, e := range p.Events {
			if i := int(e.At * float64(len(p.Data.Names))); i < len(p.Data.Names) {
				spans = append(spans, page.Span{Text: ". " + e.Text + " came on " + p.Data.Names[i], Style: page.Quiet})
			}
		}
		c.box("Name of the chart", left, y, w, 18, style{size: 13}, spans)
		says := p.Caption + ". " + x.Label
		kind := "line"
		if len(p.Lines) == 0 {
			kind = "column"
			if p.Data.Stacked {
				kind = "stack"
			}
		}
		c.graph(p.Data, kind, false, says, left, y+20, w, high)
		y += high + 24
	}
	return y - top
}

// bars writes the numbers of a table as a chart with horizontal bars.
func (c *canvas) bars(d *page.Data, s page.Section, x, y, w, h float64) {
	// A kind that nothing has needs no colour in the key.
	shown := &page.Data{Names: d.Names}
	for _, v := range d.Series {
		n := 0
		for _, k := range v.Values {
			n += k
		}
		if n > 0 {
			shown.Series = append(shown.Series, v)
		}
	}
	if len(shown.Series) == 0 {
		shown.Series = d.Series[:1]
	}
	says := s.Name + ". "
	if d.Unit != "" {
		c.box("What the bars count", x, y, w, 18, style{size: 13, bold: true}, text(d.Unit))
		says += d.Unit + ". "
		y, h = y+20, h-20
	}
	// The key stays when one kind is left of several: its colour says nothing
	// by itself.
	c.graph(shown, "bar", len(d.Series) > 1, says+inWords(shown), x, y, w, h)
}

// shares writes a bar of parts. Its numbers are in the key or the table that
// follows it.
func (c *canvas) shares(b page.Bar, list []page.Block, i int, x, y, w float64, s page.Section) float64 {
	const high = 16.0
	for _, p := range b.Parts {
		fill := strings.TrimPrefix(page.FillColour(p.Fill), "#")
		look := `<a:solidFill><a:srgbClr val="` + fill + `"/></a:solidFill><a:ln><a:noFill/></a:ln>`
		if p.Fill == page.FillHollow || p.Fill == page.FillNothing {
			look = `<a:noFill/><a:ln w="9525"><a:solidFill><a:srgbClr val="` + fill + `"/></a:solidFill></a:ln>`
		}
		fmt.Fprintf(&c.b, `<p:sp><p:nvSpPr><p:cNvPr id="%d" name="Part of the bar" descr="%.0f%% of the whole"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm>%s</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom>%s</p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang="en-GB"/></a:p></p:txBody></p:sp>`,
			c.next(), 100*(p.To-p.From), frame(x+p.From*w, y, max((p.To-p.From)*w-1.5, 1), high), look)
	}
	if i+1 < len(list) {
		if k, ok := list[i+1].(page.Key); ok {
			var spans []page.Span
			for _, item := range k.Items {
				spans = append(spans, page.Span{Text: item.Text + "      ", Style: map[bool]page.Style{true: page.Attend}[item.Fill == page.FillAttend]})
			}
			c.box("Key", x, y+high+6, w, 18, style{size: 14, bold: true}, spans)
			return high + 28
		}
	}
	return high
}

func inWords(d *page.Data) string {
	var lines []string
	for i, n := range d.Names {
		if i == 12 {
			lines = append(lines, fmt.Sprintf("and %d more", len(d.Names)-i))
			break
		}
		var parts []string
		for _, s := range d.Series {
			parts = append(parts, fmt.Sprintf("%s %d", strings.ToLower(s.Name), s.Values[i]))
		}
		lines = append(lines, n+": "+strings.Join(parts, ", "))
	}
	return strings.Join(lines, ". ") + "."
}

// graph writes a chart with the workbook behind it.
func (c *canvas) graph(d *page.Data, kind string, key bool, says string, x, y, w, h float64) {
	c.d.charts++
	n := c.d.charts
	book, err := workbook(d)
	if err != nil {
		c.err = err
		return
	}
	part := fmt.Sprintf("ppt/charts/chart%d.xml", n)
	c.d.pack.Add(fmt.Sprintf("ppt/embeddings/numbers%d.xlsx", n), "spreadsheetml.sheet", book)
	c.d.pack.Add(part, "drawingml.chart+xml", []byte(chartXML(d, kind, key, h)))
	c.d.pack.Rels(part, []ooxml.Rel{{ID: "rId1", Type: "package", Target: fmt.Sprintf("../embeddings/numbers%d.xlsx", n)}})
	id := c.rel("chart", fmt.Sprintf("../charts/chart%d.xml", n), false)
	fmt.Fprintf(&c.b, `<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="%d" name="Chart" descr="%s"/><p:cNvGraphicFramePr><a:graphicFrameLocks noGrp="1"/></p:cNvGraphicFramePr><p:nvPr/></p:nvGraphicFramePr><p:xfrm>%s</p:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart"><c:chart xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" r:id="%s"/></a:graphicData></a:graphic></p:graphicFrame>`,
		c.next(), ooxml.Text(says), frame(x, y, w, h), id)
}

// workbook has the numbers of a chart, so that PowerPoint can change them.
func workbook(d *page.Data) ([]byte, error) {
	var b bytes.Buffer
	columns := []string{"Name"}
	for _, s := range d.Series {
		columns = append(columns, s.Name)
	}
	book := core.NewWorkbook(&b)
	sheet, err := book.Sheet("Numbers", columns)
	if err != nil {
		return nil, err
	}
	for i, name := range d.Names {
		row := []any{name}
		for _, s := range d.Series {
			row = append(row, s.Values[i])
		}
		if err := sheet.Row(row...); err != nil {
			return nil, err
		}
	}
	if err := sheet.Close(); err != nil {
		return nil, err
	}
	err = book.Close()
	return b.Bytes(), err
}

// colours of a series: its area and the numbers on it.
func seriesColours(f page.Fill) (area, label string) {
	switch f {
	case page.FillNothing:
		return rule, ink
	case page.FillHollow:
		return "FFFFFF", ink
	case page.FillOther:
		return "6B7775", "FFFFFF" // darker than on paper, so that a white number can be read on it
	case page.FillAttend:
		return "8A6800", "FFFFFF"
	}
	return strings.TrimPrefix(page.FillColour(f), "#"), "FFFFFF"
}

// chartXML writes a chart that is so high. key adds the names of the colours.
func chartXML(d *page.Data, kind string, key bool, high float64) string {
	small := 12
	if kind == "bar" {
		// Bars that stand close need smaller names, or a program leaves some out.
		switch each := (high - 30) / float64(max(len(d.Names), 1)); {
		case each < 14:
			small = 9
		case each < 20:
			small = 10
		}
	}
	var b strings.Builder
	font := func(size int, colour string, bold bool) string {
		return fmt.Sprintf(`<c:txPr><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="%d" b="%d"><a:solidFill><a:srgbClr val="%s"/></a:solidFill><a:latin typeface="%s"/></a:defRPr></a:pPr><a:endParaRPr lang="en-GB"/></a:p></c:txPr>`, size*100, map[bool]int{true: 1}[bold], colour, face)
	}
	line := func(colour string, w int) string {
		return fmt.Sprintf(`<c:spPr><a:ln w="%d"><a:solidFill><a:srgbClr val="%s"/></a:solidFill></a:ln></c:spPr>`, w, colour)
	}
	const flags = `<c:showLegendKey val="0"/><c:showVal val="1"/><c:showCatName val="0"/><c:showSerName val="0"/><c:showPercent val="0"/><c:showBubbleSize val="0"/>`
	most := 0
	for i := range d.Names {
		sum := 0
		for _, s := range d.Series {
			sum += s.Values[i]
		}
		most = max(most, sum)
	}
	b.WriteString(ooxml.Header + `<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><c:roundedCorners val="0"/><c:chart><c:autoTitleDeleted val="1"/><c:plotArea><c:layout/>`)
	switch kind {
	case "line":
		b.WriteString(`<c:lineChart><c:grouping val="standard"/><c:varyColors val="0"/>`)
	case "column":
		b.WriteString(`<c:barChart><c:barDir val="col"/><c:grouping val="clustered"/><c:varyColors val="0"/>`)
	case "stack":
		b.WriteString(`<c:barChart><c:barDir val="col"/><c:grouping val="stacked"/><c:varyColors val="0"/>`)
	default:
		b.WriteString(`<c:barChart><c:barDir val="bar"/><c:grouping val="stacked"/><c:varyColors val="0"/>`)
	}
	for k, s := range d.Series {
		col := string(rune('B' + k))
		area, label := seriesColours(s.Fill)
		fmt.Fprintf(&b, `<c:ser><c:idx val="%d"/><c:order val="%d"/><c:tx><c:strRef><c:f>Numbers!$%s$1</c:f><c:strCache><c:ptCount val="1"/><c:pt idx="0"><c:v>%s</c:v></c:pt></c:strCache></c:strRef></c:tx>`, k, k, col, ooxml.Text(s.Name))
		switch {
		case kind == "line":
			fmt.Fprintf(&b, `<c:spPr><a:ln w="28575" cap="rnd"><a:solidFill><a:srgbClr val="%s"/></a:solidFill><a:round/></a:ln></c:spPr><c:marker><c:symbol val="none"/></c:marker>`, area)
			// The last value has its number.
			last := len(d.Names) - 1
			fmt.Fprintf(&b, `<c:dPt><c:idx val="%d"/><c:marker><c:symbol val="circle"/><c:size val="8"/><c:spPr><a:solidFill><a:srgbClr val="%s"/></a:solidFill><a:ln><a:noFill/></a:ln></c:spPr></c:marker><c:bubble3D val="0"/></c:dPt>`, last, area)
			fmt.Fprintf(&b, `<c:dLbls><c:dLbl><c:idx val="%d"/><c:spPr><a:noFill/></c:spPr>%s<c:dLblPos val="t"/>%s</c:dLbl>%s</c:dLbls>`, last, font(14, ink, true), flags, strings.ReplaceAll(flags, `showVal val="1"`, `showVal val="0"`))
		default:
			outline := `<a:ln><a:noFill/></a:ln>`
			if s.Fill == page.FillHollow {
				outline = `<a:ln w="9525"><a:solidFill><a:srgbClr val="` + control + `"/></a:solidFill></a:ln>`
			}
			fmt.Fprintf(&b, `<c:spPr><a:solidFill><a:srgbClr val="%s"/></a:solidFill>%s</c:spPr><c:invertIfNegative val="0"/>`, area, outline)
			if kind == "bar" {
				b.WriteString(`<c:dLbls>`)
				for i, v := range s.Values {
					if float64(v) < float64(most)*.03 { // no room for the number
						fmt.Fprintf(&b, `<c:dLbl><c:idx val="%d"/><c:delete val="1"/></c:dLbl>`, i)
					}
				}
				b.WriteString(`<c:spPr><a:noFill/></c:spPr>` + font(small, label, true) + `<c:dLblPos val="ctr"/>` + flags + `</c:dLbls>`)
			}
		}
		fmt.Fprintf(&b, `<c:cat><c:strRef><c:f>Numbers!$A$2:$A$%d</c:f><c:strCache><c:ptCount val="%d"/>`, len(d.Names)+1, len(d.Names))
		for i, n := range d.Names {
			fmt.Fprintf(&b, `<c:pt idx="%d"><c:v>%s</c:v></c:pt>`, i, ooxml.Text(n))
		}
		fmt.Fprintf(&b, `</c:strCache></c:strRef></c:cat><c:val><c:numRef><c:f>Numbers!$%s$2:$%s$%d</c:f><c:numCache><c:formatCode>General</c:formatCode><c:ptCount val="%d"/>`, col, col, len(d.Names)+1, len(d.Names))
		for i, v := range s.Values {
			fmt.Fprintf(&b, `<c:pt idx="%d"><c:v>%d</c:v></c:pt>`, i, v)
		}
		b.WriteString(`</c:numCache></c:numRef></c:val>`)
		if kind == "line" {
			b.WriteString(`<c:smooth val="0"/>`)
		}
		b.WriteString(`</c:ser>`)
	}
	switch kind {
	case "line":
		b.WriteString(`<c:marker val="1"/><c:axId val="1001"/><c:axId val="1002"/></c:lineChart>`)
	case "stack":
		b.WriteString(`<c:gapWidth val="50"/><c:overlap val="100"/><c:axId val="1001"/><c:axId val="1002"/></c:barChart>`)
	case "column":
		b.WriteString(`<c:gapWidth val="40"/><c:axId val="1001"/><c:axId val="1002"/></c:barChart>`)
	default:
		b.WriteString(`<c:gapWidth val="55"/><c:overlap val="100"/><c:axId val="1001"/><c:axId val="1002"/></c:barChart>`)
	}
	order, catAt, valAt := "minMax", "b", "l"
	if kind == "bar" {
		order, catAt, valAt = "maxMin", "l", "t"
	}
	every := ""
	if kind == "bar" {
		every = `<c:tickLblSkip val="1"/>`
	} else if len(d.Names) > 10 {
		n := (len(d.Names) + 7) / 8
		every = fmt.Sprintf(`<c:tickLblSkip val="%d"/><c:tickMarkSkip val="%d"/>`, n, n)
	}
	fmt.Fprintf(&b, `<c:catAx><c:axId val="1001"/><c:scaling><c:orientation val="%s"/></c:scaling><c:delete val="0"/><c:axPos val="%s"/><c:numFmt formatCode="General" sourceLinked="0"/><c:majorTickMark val="none"/><c:minorTickMark val="none"/><c:tickLblPos val="low"/>%s%s<c:crossAx val="1002"/><c:crosses val="autoZero"/><c:auto val="0"/><c:lblAlgn val="ctr"/><c:lblOffset val="100"/>%s<c:noMultiLvlLbl val="1"/></c:catAx>`,
		order, catAt, line(control, 9525), font(small, ink2, false), every)
	hidden := map[bool]int{true: 1}[kind == "bar"]
	grid := `<c:majorGridlines>` + line(rule, 6350) + `</c:majorGridlines>`
	if kind == "bar" {
		grid = ""
	}
	fmt.Fprintf(&b, `<c:valAx><c:axId val="1002"/><c:scaling><c:orientation val="minMax"/><c:min val="0"/></c:scaling><c:delete val="%d"/><c:axPos val="%s"/>%s<c:numFmt formatCode="#,##0" sourceLinked="0"/><c:majorTickMark val="none"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/><c:spPr><a:ln><a:noFill/></a:ln></c:spPr>%s<c:crossAx val="1001"/><c:crosses val="autoZero"/><c:crossBetween val="between"/>`, hidden, valAt, grid, font(12, ink2, false))
	if unit := unitOf(most); kind != "bar" {
		fmt.Fprintf(&b, `<c:majorUnit val="%d"/>`, unit)
	}
	b.WriteString(`</c:valAx><c:spPr><a:noFill/></c:spPr></c:plotArea>`)
	if key {
		b.WriteString(`<c:legend><c:legendPos val="t"/><c:overlay val="0"/>` + font(12, ink2, false) + `</c:legend>`)
	}
	b.WriteString(`<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/></c:chart>` + strings.Replace(font(12, ink, false), "<c:txPr>", "<c:spPr><a:noFill/><a:ln><a:noFill/></a:ln></c:spPr><c:txPr>", 1) + `<c:externalData r:id="rId1"><c:autoUpdate val="0"/></c:externalData></c:chartSpace>`)
	return b.String()
}

// unitOf is the step of a scale with two or three lines, a whole number.
func unitOf(most int) int {
	for unit := 1; ; unit *= 10 {
		for _, f := range []int{1, 2, 5} {
			if f*unit*3 >= most {
				return f * unit
			}
		}
	}
}
