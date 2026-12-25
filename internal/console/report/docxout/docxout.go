// Package docxout writes a report as a Word document (.docx, ECMA-376). It draws
// the same page.Page as the HTML and the PDF report, so it cannot show other
// numbers.
//
// The document is made to be worked on: every look is a style, headings are
// headings, tables are tables with a head that repeats, and there is no text
// box, no locked part and no macro. Charts are pictures with a text that says
// what they show.
package docxout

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
	"provaset/internal/console/report/draw"
	"provaset/internal/console/report/fonts"
	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// Options say how the file is made.
type Options struct {
	Letter bool
	// At is the time of the data. It stands in the file as the time it was
	// made, so that the same data gives the same bytes.
	At time.Time
}

// Sizes in twentieths of a point, the unit of Word.
const (
	sideMargin = 907  // 16 mm
	topMargin  = 1190 // 21 mm, with the running head inside
	footMargin = 1080
)

// Limits. A picture for each row of a very long table would make a document
// that no program likes to open.
const mostPictures = 400

type writer struct {
	ctx      context.Context
	b        bytes.Buffer // the body
	pack     *ooxml.Package
	rels     []ooxml.Rel
	links    map[string]string
	bars     map[string]string // relation of a picture that is there already
	pictures int
	ids      int
	width    int // of the text, in twips
	accent   string
	// marks are the bookmarks of the headings, in order.
	marks  []mark
	prefix string // before the names of the bookmarks
	what   string // the section, as the name of its tables
}

// mark is a heading that the table of contents can lead to.
type mark struct {
	level int
	text  string
	name  string
}

var accentForm = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

const (
	pngExt, svgExt = "image/png", "image/svg+xml"
	pictureRel     = "image"
)

// Write writes the report.
func Write(ctx context.Context, out io.Writer, p *page.Page, opts Options) error {
	paperWidth, paperHeight := 11906, 16838
	if opts.Letter {
		paperWidth, paperHeight = 12240, 15840
	}
	w := &writer{ctx: ctx, pack: ooxml.New(opts.At), links: map[string]string{}, bars: map[string]string{}, width: paperWidth - 2*sideMargin, accent: strings.TrimPrefix(page.ColourInk, "#")}
	if accentForm.MatchString(p.Brand.Accent) {
		w.accent = strings.ToLower(p.Brand.Accent[1:])
	}
	if err := w.masthead(p); err != nil {
		return err
	}
	// The table of contents stands before the sections and is known after them.
	head := bytes.Clone(w.b.Bytes())
	w.b.Reset()
	for _, s := range p.Sections {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.section(s); err != nil {
			return err
		}
	}
	body := bytes.Clone(w.b.Bytes())
	w.b.Reset()
	if p.TotalRows > 0 {
		w.contents()
	}
	contents := bytes.Clone(w.b.Bytes())
	w.b = bytes.Buffer{}

	w.rels = append(w.rels, ooxml.Rel{ID: "rIdHead", Type: "header", Target: "header1.xml"}, ooxml.Rel{ID: "rIdNoHead", Type: "header", Target: "header2.xml"}, ooxml.Rel{ID: "rIdFoot", Type: "footer", Target: "footer1.xml"},
		ooxml.Rel{ID: "rIdStyles", Type: "styles", Target: "styles.xml"}, ooxml.Rel{ID: "rIdSettings", Type: "settings", Target: "settings.xml"}, ooxml.Rel{ID: "rIdFonts", Type: "fontTable", Target: "fontTable.xml"})
	var doc bytes.Buffer
	doc.Grow(len(head) + len(contents) + len(body) + 4096)
	doc.WriteString(ooxml.Header + `<w:document ` + namespaces + `><w:body>`)
	doc.Write(head)
	doc.Write(contents)
	doc.Write(body)
	fmt.Fprintf(&doc, `<w:sectPr><w:headerReference w:type="default" r:id="rIdHead"/><w:headerReference w:type="first" r:id="rIdNoHead"/><w:footerReference w:type="default" r:id="rIdFoot"/><w:footerReference w:type="first" r:id="rIdFoot"/>`+
		`<w:pgSz w:w="%d" w:h="%d"/><w:pgMar w:top="%d" w:right="%d" w:bottom="%d" w:left="%d" w:header="680" w:footer="510" w:gutter="0"/><w:cols w:space="708"/><w:titlePg/></w:sectPr></w:body></w:document>`,
		paperWidth, paperHeight, topMargin, sideMargin, footMargin, sideMargin)

	w.pack.Rels("", []ooxml.Rel{{ID: "rIdDoc", Type: "officeDocument", Target: "word/document.xml"}})
	w.pack.Add("word/document.xml", "wordprocessingml.document.main+xml", doc.Bytes())
	w.pack.Rels("word/document.xml", w.rels)
	w.pack.Add("word/styles.xml", "wordprocessingml.styles+xml", []byte(styles(w.accent)))
	w.pack.Add("word/settings.xml", "wordprocessingml.settings+xml", []byte(settings))
	w.fonts()
	w.running(p)
	return w.pack.Write(out, ooxml.Properties{Title: p.Title, Subject: p.Subtitle, Author: p.Brand.Name, Program: brand.Name})
}

const namespaces = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"`

func (w *writer) raw(parts ...string) {
	for _, s := range parts {
		w.b.WriteString(s)
	}
}

// fonts puts the fonts of the report into the file. A program that does not use
// them takes Arial.
func (w *writer) fonts() {
	var b strings.Builder
	b.WriteString(ooxml.Header + `<w:fonts ` + namespaces + `>`)
	var rels []ooxml.Rel
	for i, f := range []struct{ name, file, instead, panose, family, pitch string }{
		{sans, "InstrumentSans", "Arial", "020B0604020202020204", "swiss", "variable"},
		{mono, "SplineSansMono", "Consolas", "02060609030502080104", "modern", "fixed"},
	} {
		fmt.Fprintf(&b, `<w:font w:name="%s"><w:altName w:val="%s"/><w:panose1 w:val="%s"/><w:charset w:val="00"/><w:family w:val="%s"/><w:pitch w:val="%s"/>`, f.name, f.instead, f.panose, f.family, f.pitch)
		for k, kind := range []string{"embedRegular", "embedBold"} {
			data, key := ooxml.Obfuscate(fonts.Office(f.file, k == 1))
			id, name := fmt.Sprintf("rId%d", 2*i+k+1), fmt.Sprintf("fonts/font%d.odttf", 2*i+k+1)
			w.pack.Add("word/"+name, "obfuscatedFont", data)
			rels = append(rels, ooxml.Rel{ID: id, Type: "font", Target: name})
			fmt.Fprintf(&b, `<w:%s r:id="%s" w:fontKey="%s"/>`, kind, id, key)
		}
		b.WriteString(`</w:font>`)
	}
	b.WriteString(`<w:font w:name="` + signs + `"><w:altName w:val="DejaVu Sans"/><w:charset w:val="00"/><w:family w:val="swiss"/><w:pitch w:val="variable"/></w:font></w:fonts>`)
	w.pack.Add("word/fontTable.xml", "wordprocessingml.fontTable+xml", []byte(b.String()))
	w.pack.Rels("word/fontTable.xml", rels)
}

// running writes the head of the pages after the first one, and the foot.
func (w *writer) running(p *page.Page) {
	tab := fmt.Sprintf(`<w:tabs><w:tab w:val="clear" w:pos="4513"/><w:tab w:val="clear" w:pos="9026"/><w:tab w:val="right" w:pos="%d"/></w:tabs>`, w.width)
	run := func(s string) string { return `<w:r><w:t xml:space="preserve">` + ooxml.Text(s) + `</w:t></w:r>` }
	field := func(name string) string {
		return `<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> ` + name + ` </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>1</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>`
	}
	half := float64(w.width) / 20
	title := fit(p.Title, draw.Bold, 8, half-20-draw.Width(draw.Regular, p.State, 8)+half-half)
	if room := half - 20 - draw.Width(draw.Regular, p.State, 8); room < 120 {
		title = fit(p.Title, draw.Bold, 8, 120)
	}
	w.pack.Add("word/header1.xml", "wordprocessingml.header+xml", []byte(ooxml.Header+`<w:hdr `+namespaces+`><w:p><w:pPr><w:pStyle w:val="Header"/>`+tab+`</w:pPr><w:r><w:rPr><w:rStyle w:val="Strong"/></w:rPr><w:t xml:space="preserve">`+ooxml.Text(title)+`</w:t></w:r><w:r><w:tab/></w:r>`+run(p.State)+`</w:p></w:hdr>`))
	w.pack.Add("word/header2.xml", "wordprocessingml.header+xml", []byte(ooxml.Header+`<w:hdr `+namespaces+`><w:p><w:pPr><w:pStyle w:val="HeaderFirst"/></w:pPr></w:p></w:hdr>`))
	left := p.Handling
	if p.Footer != "" {
		left += ". " + p.Footer
	}
	left = fit(left, draw.Regular, 8, half-130)
	w.pack.Add("word/footer1.xml", "wordprocessingml.footer+xml", []byte(ooxml.Header+`<w:ftr `+namespaces+`><w:p><w:pPr><w:pStyle w:val="Footer"/>`+tab+`</w:pPr>`+run(left)+`<w:r><w:tab/></w:r>`+run(p.Number+"\u2003Page ")+field("PAGE")+run(" of ")+field("NUMPAGES")+`</w:p></w:ftr>`))
}

// fit cuts a text to one line of the running head.
func fit(s string, f draw.Face, size, width float64) string {
	if draw.Width(f, s, size) <= width {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && draw.Width(f, string(r)+" [...]", size) > width {
		r = r[:len(r)-1]
	}
	return strings.TrimSpace(string(r)) + " [...]"
}

// masthead writes the sender, a line in their colour, the title and what it is
// about.
func (w *writer) masthead(p *page.Page) error {
	left := w.width * 6 / 10
	w.raw(`<w:tbl><w:tblPr><w:tblStyle w:val="PlainTable"/>`, fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, w.width), `<w:tblLayout w:type="fixed"/><w:tblCellMar><w:left w:w="0" w:type="dxa"/><w:right w:w="0" w:type="dxa"/></w:tblCellMar><w:tblLook w:val="0000" w:firstRow="0" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="1" w:noVBand="1"/><w:tblCaption w:val="Sender"/></w:tblPr>`,
		fmt.Sprintf(`<w:tblGrid><w:gridCol w:w="%d"/><w:gridCol w:w="%d"/></w:tblGrid><w:tr><w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:pStyle w:val="Sender"/></w:pPr>`, left, w.width-left, left))
	if len(p.Brand.Logo) > 0 {
		c, kind, err := image.DecodeConfig(bytes.NewReader(p.Brand.Logo))
		if err != nil {
			return fmt.Errorf("the logo cannot be read: %w", err)
		}
		ext, media := "png", pngExt
		if kind == "jpeg" {
			ext, media = "jpeg", "image/jpeg"
		}
		high := 21.0
		wide := high * float64(c.Width) / float64(c.Height)
		if most := float64(left) / 20 * .6; wide > most {
			high, wide = high*most/wide, most
		}
		id := w.media(ext, media, p.Brand.Logo)
		w.picture(id, "", wide, high, "Logo of "+p.Brand.Name, "Logo")
		w.raw(`<w:r><w:t xml:space="preserve">  </w:t></w:r>`)
	}
	w.spans([]page.Span{{Text: p.Brand.Name}})
	w.raw(`</w:p></w:tc>`, fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr>`, w.width-left))
	if len(p.Brand.By) == 0 {
		w.para("SenderLines", nil)
	}
	for _, s := range p.Brand.By {
		w.para("SenderLines", []page.Span{{Text: s}})
	}
	w.raw(`</w:tc></w:tr></w:tbl>`)
	w.para("SenderLine", nil)
	w.para("Title", []page.Span{{Text: p.Title}})
	w.para("Subtitle", []page.Span{{Text: p.Subtitle}})
	for _, s := range p.Cover {
		w.para("CoverNote", []page.Span{{Text: s}})
	}
	return nil
}

// contents writes the table of contents: a field that Word can make again, with
// its lines already in it. It has no page numbers, because nobody knows them
// before Word has set the pages.
func (w *writer) contents() {
	deep := 0
	for _, m := range w.marks {
		if m.level == 2 {
			deep++
		}
	}
	levels := 1
	if deep > 0 && deep <= 40 {
		levels = 2
	}
	var list []mark
	for _, m := range w.marks {
		if m.level <= levels {
			list = append(list, m)
		}
	}
	if len(list) == 0 {
		return
	}
	w.para("ContentsHeading", []page.Span{{Text: "Contents"}})
	for i, m := range list {
		w.raw(fmt.Sprintf(`<w:p><w:pPr><w:pStyle w:val="TOC%d"/></w:pPr>`, m.level))
		if i == 0 {
			w.raw(`<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve">`, fmt.Sprintf(` TOC \o "1-%d" \n \h \z \u `, levels), `</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r>`)
		}
		w.raw(`<w:hyperlink w:anchor="`, m.name, `" w:history="1"><w:r><w:t xml:space="preserve">`, ooxml.Text(m.text), `</w:t></w:r></w:hyperlink>`)
		if i == len(list)-1 {
			w.raw(`<w:r><w:fldChar w:fldCharType="end"/></w:r>`)
		}
		w.raw(`</w:p>`)
	}
}

// heading writes a real heading, with a bookmark for the contents.
func (w *writer) heading(level int, spans []page.Span) {
	// The style of a heading is bold already, and Word takes the bold of a
	// style inside of a bold one as the opposite.
	spans = slices.Clone(spans)
	for i := range spans {
		spans[i].Style &^= page.Strong
	}
	w.ids++
	name := fmt.Sprintf("_Toc%08d", w.ids)
	w.marks = append(w.marks, mark{level, strings.TrimSpace(page.PlainText(spans)), name})
	w.raw(fmt.Sprintf(`<w:p><w:pPr><w:pStyle w:val="Heading%d"/></w:pPr><w:bookmarkStart w:id="%d" w:name="%s"/>`, level, w.ids, name))
	w.spans(spans)
	w.raw(fmt.Sprintf(`<w:bookmarkEnd w:id="%d"/></w:p>`, w.ids))
}

func (w *writer) section(s page.Section) error {
	w.what = s.Name
	w.heading(1, []page.Span{{Text: s.Name}})
	if s.Note != "" {
		w.para("SectionNote", []page.Span{{Text: s.Note}})
	}
	return w.blocks(s.Blocks)
}

// media stores a picture and returns its relation.
func (w *writer) media(ext, kind string, data []byte) string {
	w.pictures++
	name := fmt.Sprintf("media/image%d.%s", w.pictures, ext)
	id := fmt.Sprintf("rIdImage%d", w.pictures)
	w.pack.Add("word/"+name, kind, data)
	w.rels = append(w.rels, ooxml.Rel{ID: id, Type: pictureRel, Target: name})
	return id
}

// drawing puts a drawing into the line: as SVG, and as PNG for programs that do
// not know SVG.
func (w *writer) drawing(p *draw.Picture, scale float64, says, name string) error {
	svg := p.SVG()
	key := string(svg)
	png, ok := w.bars[key]
	if !ok {
		data, err := p.PNG(scale)
		if err != nil {
			return err
		}
		png = w.media("png", pngExt, data)
		w.bars[key], w.bars["svg "+key] = png, w.media("svg", svgExt, svg)
	}
	w.picture(png, w.bars["svg "+key], p.W, p.H, says, name)
	return nil
}

func (w *writer) picture(id, svg string, wide, high float64, says, name string) {
	w.ids++
	cx, cy := int(wide*12700), int(high*12700)
	vector := ""
	if svg != "" {
		vector = `<a:extLst><a:ext uri="{96DAC541-7B7A-43D3-8B79-37D633B846F1}"><asvg:svgBlip xmlns:asvg="http://schemas.microsoft.com/office/drawing/2016/SVG/main" r:embed="` + svg + `"/></a:ext></a:extLst>`
	}
	w.raw(fmt.Sprintf(`<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="%d" cy="%d"/><wp:docPr id="%d" name="%s %d" descr="%s"/><wp:cNvGraphicFramePr/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="%d" name="%s %d"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="%s">%s</a:blip><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>`,
		cx, cy, w.ids, name, w.ids, ooxml.Text(says), w.ids, name, w.ids, id, vector, cx, cy))
}

// link returns the relation of an address. It came through core.SafeLink.
func (w *writer) link(url string) string {
	id, ok := w.links[url]
	if !ok {
		id = fmt.Sprintf("rIdLink%d", len(w.links)+1)
		w.links[url] = id
		w.rels = append(w.rels, ooxml.Rel{ID: id, Type: "hyperlink", Target: url, External: true})
	}
	return id
}
