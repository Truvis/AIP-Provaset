package docxout

import (
	"fmt"
	"strings"

	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// The fonts of a report. They are in the file.
const (
	sans = "Instrument Sans"
	mono = "Spline Sans Mono"
	// signs is for the small signs before a word. Windows has it, other systems
	// take a font of their own that has these characters.
	signs = "Segoe UI Symbol"
)

const settings = ooxml.Header + `<w:settings ` + namespaces + `><w:zoom w:percent="100"/><w:embedTrueTypeFonts/><w:defaultTabStop w:val="720"/><w:characterSpacingControl w:val="doNotCompress"/>` +
	`<w:compat><w:compatSetting w:name="compatibilityMode" w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat><w:themeFontLang w:val="en-GB"/><w:decimalSymbol w:val="."/><w:listSeparator w:val=","/></w:settings>`

func hex(c string) string { return strings.TrimPrefix(c, "#") }

// styles makes the styles of the document. Whoever changes one of them changes
// the whole report.
func styles(accent string) string {
	var b strings.Builder
	ink, ink2, rule, control := hex(page.ColourInk), hex(page.ColourInk2), hex(page.ColourRule), hex(page.ColourControl)
	b.WriteString(ooxml.Header + `<w:styles ` + namespaces + `><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="` + sans + `" w:hAnsi="` + sans + `" w:eastAsia="Yu Gothic" w:cs="Arial"/><w:color w:val="` + ink + `"/><w:sz w:val="20"/><w:szCs w:val="20"/><w:lang w:val="en-GB" w:eastAsia="ja-JP" w:bidi="ar-SA"/></w:rPr></w:rPrDefault>` +
		`<w:pPrDefault><w:pPr><w:spacing w:after="100" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>`)
	para := func(id, name, based, next, ppr, rpr string, extra ...string) {
		custom := ""
		if len(extra) > 0 {
			custom = extra[0]
		}
		fmt.Fprintf(&b, `<w:style w:type="paragraph"%s w:styleId="%s"><w:name w:val="%s"/>`, custom, id, name)
		if based != "" {
			fmt.Fprintf(&b, `<w:basedOn w:val="%s"/>`, based)
		}
		if next != "" {
			fmt.Fprintf(&b, `<w:next w:val="%s"/>`, next)
		}
		fmt.Fprintf(&b, `<w:uiPriority w:val="1"/><w:qFormat/><w:pPr>%s</w:pPr><w:rPr>%s</w:rPr></w:style>`, ppr, rpr)
	}
	size := func(half int) string { return fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, half, half) }
	colour := func(c string) string { return `<w:color w:val="` + c + `"/>` }
	const bold, own, white = `<w:b/><w:bCs/>`, ` w:customStyle="1"`, "FFFFFF"

	para("Normal", "Normal", "", "", "", "", ` w:default="1"`)
	para("Title", "Title", "Normal", "CoverLead", `<w:keepNext/><w:spacing w:before="160" w:after="60" w:line="240" w:lineRule="auto"/>`, bold+colour(white)+`<w:spacing w:val="-10"/>`+size(46))
	para("Kick", "What the report is", "Normal", "Title", `<w:keepNext/><w:spacing w:after="0"/>`, colour(white)+size(20), own)
	para("CoverLead", "Cover lead", "Normal", "Normal", `<w:spacing w:after="80"/>`, colour(white)+size(21), own)
	para("CoverKey", "Cover key", "Normal", "Normal", `<w:spacing w:after="0"/>`, colour(white)+size(17), own)
	para("ShortValue", "Short fact", "Normal", "FigureLabel", `<w:spacing w:after="0" w:line="252" w:lineRule="auto"/>`, bold+size(20), own)
	para("Heading1", "heading 1", "Normal", "Normal", `<w:keepNext/><w:keepLines/><w:spacing w:before="340" w:after="80" w:line="252" w:lineRule="auto"/><w:outlineLvl w:val="0"/>`, bold+colour(accent)+size(25))
	para("Heading2", "heading 2", "Normal", "Normal", `<w:keepNext/><w:keepLines/><w:spacing w:before="260" w:after="40" w:line="252" w:lineRule="auto"/><w:outlineLvl w:val="1"/>`, bold+size(23))
	para("Heading3", "heading 3", "Normal", "Normal", `<w:keepNext/><w:keepLines/><w:spacing w:before="220" w:after="30" w:line="252" w:lineRule="auto"/><w:outlineLvl w:val="2"/>`, bold+size(20))
	para("Header", "header", "Normal", "", `<w:pBdr><w:bottom w:val="single" w:sz="4" w:space="5" w:color="`+rule+`"/></w:pBdr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/>`, colour(ink2)+size(16))
	para("HeaderFirst", "Header of the first page", "Header", "", `<w:pBdr><w:bottom w:val="nil"/></w:pBdr>`, "", own)
	para("Footer", "footer", "Normal", "", `<w:spacing w:after="0" w:line="240" w:lineRule="auto"/>`, colour(ink2)+size(16))
	para("ContentsHeading", "Contents heading", "Normal", "Normal", `<w:keepNext/><w:spacing w:before="200" w:after="60"/>`, bold+colour(accent)+size(25), own)
	para("TOC1", "toc 1", "Normal", "Normal", `<w:spacing w:after="30" w:line="252" w:lineRule="auto"/>`, size(19))
	para("TOC2", "toc 2", "Normal", "Normal", `<w:spacing w:after="10" w:line="252" w:lineRule="auto"/><w:ind w:left="280"/>`, colour(ink2)+size(18))

	para("Sender", "Sender", "Normal", "", `<w:spacing w:after="0"/>`, bold+colour(white)+size(23), own)
	para("SenderLines", "Sender lines", "Normal", "", `<w:spacing w:after="0" w:line="252" w:lineRule="auto"/><w:jc w:val="right"/>`, colour(white)+size(17), own)
	para("CoverNote", "Cover note", "Normal", "CoverNote", `<w:pBdr><w:left w:val="single" w:sz="12" w:space="8" w:color="FFFFFF"/></w:pBdr><w:spacing w:after="80"/><w:ind w:left="200"/>`, colour(white)+size(21), own)
	para("SectionNote", "Section note", "Normal", "Normal", `<w:keepNext/><w:spacing w:after="120" w:line="264" w:lineRule="auto"/>`, colour(ink2)+size(18), own)
	para("Answer", "Answer", "Normal", "Lead", `<w:keepNext/><w:spacing w:after="60" w:line="252" w:lineRule="auto"/>`, bold+`<w:spacing w:val="-4"/>`+size(32), own)
	para("Lead", "Lead", "Normal", "Normal", `<w:spacing w:after="140"/>`, colour(ink2)+size(22), own)
	para("Remark", "Remark", "Normal", "Normal", `<w:spacing w:before="80" w:after="100"/>`, colour(ink2)+size(17), own)
	para("Limits", "Limits", "Normal", "Limits", `<w:keepLines/><w:spacing w:after="70"/>`, colour(ink2)+size(19), own)
	para("Callout", "Callout", "Normal", "Normal", `<w:keepLines/><w:pBdr><w:top w:val="single" w:sz="10" w:space="5" w:color="`+hex(page.ColourOchre)+`"/></w:pBdr><w:spacing w:before="100" w:after="100"/>`, "", own)
	para("Facts", "Facts", "Normal", "Normal", `<w:spacing w:after="40" w:line="264" w:lineRule="auto"/>`, size(18), own)
	para("KeyLine", "Key", "Normal", "Normal", `<w:keepNext/><w:spacing w:before="40" w:after="60"/>`, colour(ink2)+size(17), own)
	para("Picture", "Picture", "Normal", "Normal", `<w:spacing w:before="60" w:after="60" w:line="240" w:lineRule="auto"/>`, "", own)
	para("FigureNumber", "Figure", "Normal", "FigureLabel", `<w:keepNext/><w:spacing w:before="40" w:after="0" w:line="240" w:lineRule="auto"/>`, bold+size(36), own)
	para("FigureLabel", "Figure label", "Normal", "", `<w:spacing w:after="60" w:line="252" w:lineRule="auto"/>`, colour(ink2)+size(17), own)
	para("Meta", "Details", "Normal", "Normal", `<w:keepNext/><w:spacing w:after="80" w:line="264" w:lineRule="auto"/>`, colour(ink2)+size(17), own)
	para("TableText", "Table text", "Normal", "", `<w:spacing w:after="0" w:line="252" w:lineRule="auto"/>`, size(17), own)
	para("TableSmall", "Table remark", "TableText", "", ``, colour(ink2)+size(16), own)
	para("TableHead", "Table head", "TableText", "", `<w:keepNext/>`, bold+colour(ink2)+size(16), own)
	para("TableEnd", "Space after a table", "Normal", "Normal", `<w:spacing w:after="0" w:line="120" w:lineRule="exact"/>`, size(8), own)

	char := func(id, name, rpr string, custom bool) {
		c := ""
		if custom {
			c = own
		}
		fmt.Fprintf(&b, `<w:style w:type="character"%s w:styleId="%s"><w:name w:val="%s"/><w:uiPriority w:val="2"/><w:qFormat/><w:rPr>%s</w:rPr></w:style>`, c, id, name, rpr)
	}
	char("Strong", "Strong", bold, false)
	char("Hyperlink", "Hyperlink", `<w:u w:val="single"/>`, false)
	char("Value", "Value", `<w:rFonts w:ascii="`+mono+`" w:hAnsi="`+mono+`" w:cs="Courier New"/>`, true)
	char("Quiet", "Quiet", colour(ink2), true)
	char("Attention", "Attention", colour(hex(page.ColourAttend)), true)
	char("Exposed", "Exposed", colour(hex(page.ColourAct)), true)

	b.WriteString(`<w:style w:type="table" w:default="1" w:styleId="PlainTable"><w:name w:val="Normal Table"/><w:uiPriority w:val="99"/><w:semiHidden/><w:unhideWhenUsed/><w:tblPr><w:tblInd w:w="0" w:type="dxa"/><w:tblCellMar><w:top w:w="0" w:type="dxa"/><w:left w:w="0" w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/><w:right w:w="0" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>`)
	line := func(where string, sz int, c string) string {
		return fmt.Sprintf(`<w:%s w:val="single" w:sz="%d" w:space="0" w:color="%s"/>`, where, sz, c)
	}
	fmt.Fprintf(&b, `<w:style w:type="table" w:customStyle="1" w:styleId="ReportTable"><w:name w:val="Report table"/><w:basedOn w:val="PlainTable"/><w:uiPriority w:val="40"/><w:qFormat/><w:tblPr><w:tblBorders>%s%s</w:tblBorders><w:tblCellMar><w:top w:w="50" w:type="dxa"/><w:left w:w="0" w:type="dxa"/><w:bottom w:w="50" w:type="dxa"/><w:right w:w="%d" w:type="dxa"/></w:tblCellMar></w:tblPr>`+
		`<w:tblStylePr w:type="firstRow"><w:tblPr/><w:tcPr><w:tcBorders>%s</w:tcBorders><w:vAlign w:val="bottom"/></w:tcPr></w:tblStylePr></w:style>`, line("bottom", 4, rule), line("insideH", 4, rule), cellGap, line("bottom", 6, control))
	b.WriteString(`</w:styles>`)
	return b.String()
}
