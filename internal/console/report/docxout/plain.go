package docxout

import (
	"fmt"
	"strings"

	"provaset/internal/console/report/draw"
	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// The look of design A in Word: a line with the name of the report and the day above every
// page, the answer as a large title, and rows with a thin line between them.

// plainHead writes who sends the report, the answer and what stands behind it.
func (w *writer) plainHead(p *page.Page) error {
	if len(p.Brand.Logo) > 0 || len(p.Brand.By) > 0 {
		left := w.width * 6 / 10
		w.startTable("PlainTable", "Sender", []int{left, w.width - left}, false)
		cell := func(wide int) {
			w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr>`, wide))
		}
		w.raw(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		cell(left)
		w.raw(`<w:p><w:pPr><w:pStyle w:val="Sender"/></w:pPr>`)
		if len(p.Brand.Logo) > 0 {
			plate, x, y, err := draw.Plate(p.Brand.Logo)
			if err != nil {
				return fmt.Errorf("the logo cannot be read: %w", err)
			}
			high := 28.0
			wide := high * float64(x) / float64(y)
			if most := float64(left) / 20 * .6; wide > most {
				high, wide = high*most/wide, most
			}
			w.picture(w.media("png", pngExt, plate), "", wide, high, "Logo of "+p.Brand.Name, "Logo")
			w.raw(`<w:r><w:t xml:space="preserve">  </w:t></w:r>`)
		}
		w.spans(text(p.Brand.Name))
		w.raw(`</w:p></w:tc>`)
		cell(w.width - left)
		if len(p.Brand.By) == 0 {
			w.para("SenderLines", nil)
		}
		for _, s := range p.Brand.By {
			w.para("SenderLines", text(s))
		}
		w.raw(`</w:tc></w:tr>`)
		w.endTable()
	}
	w.para("Title", text(p.Says))
	if len(p.More) > 0 {
		w.para("Lead", p.More)
	}
	for _, s := range p.Cover {
		w.para("Lead", text(s))
	}
	return nil
}

// plainRunning writes the line above every page and the one below it.
func (w *writer) plainRunning(p *page.Page) {
	tab := fmt.Sprintf(`<w:tabs><w:tab w:val="clear" w:pos="4513"/><w:tab w:val="clear" w:pos="9026"/><w:tab w:val="right" w:pos="%d"/></w:tabs>`, w.width)
	run := func(s string) string { return `<w:r><w:t xml:space="preserve">` + ooxml.Text(s) + `</w:t></w:r>` }
	field := func(name string) string {
		return `<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> ` + name + ` </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>1</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>`
	}
	room := float64(w.width) / 20
	head := `<w:p><w:pPr><w:pStyle w:val="Header"/>` + tab + `</w:pPr><w:r><w:rPr><w:rStyle w:val="Strong"/><w:color w:val="` + hex(page.ColourPlainInk) + `"/></w:rPr><w:t xml:space="preserve">` + ooxml.Text(fit(p.Title, draw.Bold, 9.5, room-110)) + `</w:t></w:r><w:r><w:tab/></w:r>` + run(p.Date) + `</w:p>`
	for i := 1; i <= 2; i++ {
		w.pack.Add(fmt.Sprintf("word/header%d.xml", i), "wordprocessingml.header+xml", []byte(ooxml.Header+`<w:hdr `+namespaces+`>`+head+`</w:hdr>`))
	}
	w.pack.Add("word/footer1.xml", "wordprocessingml.footer+xml", []byte(ooxml.Header+`<w:ftr `+namespaces+`><w:p><w:pPr><w:pStyle w:val="Footer"/>`+tab+`</w:pPr>`+run(fit(p.Foot(), draw.Regular, 9, room-60))+`<w:r><w:tab/></w:r>`+field("PAGE")+run(" of ")+field("NUMPAGES")+`</w:p></w:ftr>`))
}

// levels writes the severities side by side: a number, a line in the colour, and the name.
func (w *writer) levels(list page.Levels) {
	if len(list) == 0 {
		return
	}
	each := w.width / len(list)
	widths := make([]int, len(list))
	for i := range widths {
		widths[i] = each
	}
	w.startTable("PlainTable", "Severity totals", widths, false)
	w.raw(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
	for _, x := range list {
		look := page.Style(0)
		if x.N == 0 {
			look = page.Quiet
		}
		w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>`, each))
		w.para("FigureNumber", []page.Span{{Text: number(x.N), Style: look}})
		w.raw(`</w:tc>`)
	}
	w.raw(`</w:tr><w:tr><w:trPr><w:cantSplit/></w:trPr>`)
	for _, x := range list {
		w.raw(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:tcBorders><w:top w:val="single" w:sz="40" w:space="0" w:color="%s"/></w:tcBorders><w:tcMar><w:top w:w="70" w:type="dxa"/></w:tcMar></w:tcPr>`, each, hex(page.FillColour(x.Fill))))
		w.para("FigureLabel", text(x.Name))
		w.raw(`</w:tc>`)
	}
	w.raw(`</w:tr>`)
	w.endTable()
}

func number(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// badgeWide is the width of the field of a severity, in points.
const badgeWide = 58

// badge is a word on a field in the colour of a severity.
func (w *writer) badge(b page.Badge) {
	w.raw(`<w:p><w:pPr><w:pStyle w:val="TableText"/><w:shd w:val="clear" w:color="auto" w:fill="`, hex(page.FillColour(b.Fill)), `"/><w:spacing w:before="10" w:after="0" w:line="276" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr><w:r><w:rPr><w:b/><w:bCs/><w:color w:val="`, hex(page.InkOn(b.Fill)), `"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr><w:t xml:space="preserve">`,
		ooxml.Text(strings.ReplaceAll(b.Text, " ", "\u00a0")), `</w:t></w:r></w:p>`)
}

// plainStyles are the styles of this look where they differ from the others.
func plainStyles(accent string) string {
	s := styles(accent)
	ink, ink2, rule := hex(page.ColourPlainInk), hex(page.ColourPlainInk2), hex(page.ColourPlainRule)
	set := func(id, ppr, rpr string) {
		from := strings.Index(s, `w:styleId="`+id+`"`)
		at := strings.Index(s[from:], `<w:pPr>`) + from
		end := strings.Index(s[from:], `</w:style>`) + from
		s = s[:at] + `<w:pPr>` + ppr + `</w:pPr><w:rPr>` + rpr + `</w:rPr>` + s[end:]
	}
	size := func(half int) string { return fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, half, half) }
	colour := func(c string) string { return `<w:color w:val="` + c + `"/>` }
	const bold = `<w:b/><w:bCs/>`
	set("Title", `<w:keepNext/><w:spacing w:before="200" w:after="80" w:line="240" w:lineRule="auto"/>`, bold+colour(ink)+`<w:spacing w:val="-12"/>`+size(50))
	set("Lead", `<w:spacing w:after="200" w:line="288" w:lineRule="auto"/>`, colour(ink2)+size(25))
	set("Sender", `<w:spacing w:after="0"/>`, bold+colour(ink)+size(26))
	set("SenderLines", `<w:spacing w:after="0" w:line="252" w:lineRule="auto"/><w:jc w:val="right"/>`, colour(ink2)+size(18))
	set("Heading1", `<w:keepNext/><w:keepLines/><w:spacing w:before="360" w:after="60" w:line="252" w:lineRule="auto"/><w:outlineLvl w:val="0"/>`, bold+colour(ink)+size(26))
	set("Heading2", `<w:keepNext/><w:keepLines/><w:spacing w:before="260" w:after="40" w:line="252" w:lineRule="auto"/><w:outlineLvl w:val="1"/>`, bold+colour(ink)+size(23))
	set("Header", `<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="6" w:color="`+accent+`"/></w:pBdr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/>`, colour(ink2)+size(19))
	set("Footer", `<w:spacing w:after="0" w:line="240" w:lineRule="auto"/>`, colour(ink2)+size(18))
	set("FigureNumber", `<w:keepNext/><w:spacing w:before="60" w:after="60" w:line="240" w:lineRule="auto"/>`, bold+colour(ink)+size(48))
	set("FigureLabel", `<w:spacing w:after="60" w:line="252" w:lineRule="auto"/>`, colour(ink2)+size(20))
	set("TableText", `<w:spacing w:after="0" w:line="259" w:lineRule="auto"/>`, colour(ink)+size(20))
	set("TableSmall", `<w:spacing w:after="0" w:line="259" w:lineRule="auto"/>`, colour(ink)+size(19))
	set("TableHead", `<w:keepNext/><w:spacing w:after="0" w:line="252" w:lineRule="auto"/>`, colour(ink2)+size(18))
	set("Remark", `<w:spacing w:before="160" w:after="100"/>`, colour(ink2)+size(19))
	s = strings.Replace(s, `</w:styles>`, `<w:style w:type="paragraph" w:customStyle="1" w:styleId="GroupName"><w:name w:val="Group"/><w:basedOn w:val="TableText"/><w:uiPriority w:val="1"/><w:qFormat/><w:pPr><w:keepNext/></w:pPr><w:rPr>`+size(24)+`</w:rPr></w:style><w:style w:type="paragraph" w:customStyle="1" w:styleId="Command"><w:name w:val="Command"/><w:basedOn w:val="Normal"/><w:uiPriority w:val="1"/><w:qFormat/><w:pPr><w:shd w:val="clear" w:color="auto" w:fill="`+hex(page.ColourPlainWell)+`"/><w:spacing w:before="50" w:after="80" w:line="264" w:lineRule="auto"/><w:ind w:left="60" w:right="60"/></w:pPr><w:rPr><w:noProof/>`+size(18)+`</w:rPr></w:style></w:styles>`, 1)
	return strings.NewReplacer(`w:color="`+hex(page.ColourRule)+`"`, `w:color="`+rule+`"`, `w:color="`+hex(page.ColourControl)+`"`, `w:color="`+rule+`"`, `<w:color w:val="`+hex(page.ColourInk2)+`"/>`, colour(ink2), `<w:color w:val="`+hex(page.ColourInk)+`"/>`, colour(ink),
		`<w:top w:w="50" w:type="dxa"/>`, `<w:top w:w="90" w:type="dxa"/>`, `<w:bottom w:w="50" w:type="dxa"/>`, `<w:bottom w:w="90" w:type="dxa"/>`).Replace(s)
}
