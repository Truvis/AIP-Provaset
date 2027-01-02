package pptxout

import (
	"fmt"
	"strings"

	"provaset/internal/console/report/ooxml"
	"provaset/internal/console/report/page"
)

// frame writes what all slides share: the theme with the colour of the sender,
// the master and three layouts. Whoever changes them changes every slide.
func (d *deck) frame() {
	rels := []ooxml.Rel{{ID: "rIdMaster", Type: "slideMaster", Target: "slideMasters/slideMaster1.xml"}, {ID: "rIdTheme", Type: "theme", Target: "theme/theme1.xml"}}
	var list strings.Builder
	for i := range d.slides {
		id := fmt.Sprintf("rIdSlide%d", i+1)
		rels = append(rels, ooxml.Rel{ID: id, Type: "slide", Target: fmt.Sprintf("slides/slide%d.xml", i+1)})
		fmt.Fprintf(&list, `<p:sldId id="%d" r:id="%s"/>`, 256+i, id)
	}
	d.pack.Rels("", []ooxml.Rel{{ID: "rIdDoc", Type: "officeDocument", Target: "ppt/presentation.xml"}})
	d.pack.Add("ppt/presentation.xml", "presentationml.presentation.main+xml", []byte(ooxml.Header+`<p:presentation `+namespaces+` saveSubsetFonts="1"><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rIdMaster"/></p:sldMasterIdLst><p:sldIdLst>`+list.String()+`</p:sldIdLst>`+
		fmt.Sprintf(`<p:sldSz cx="%d" cy="%d"/><p:notesSz cx="6858000" cy="9144000"/><p:defaultTextStyle><a:defPPr><a:defRPr lang="en-GB"/></a:defPPr></p:defaultTextStyle></p:presentation>`, int(slideWidth*emu), int(slideHeight*emu))))
	d.pack.Rels("ppt/presentation.xml", rels)
	d.pack.Add("ppt/theme/theme1.xml", "theme+xml", []byte(d.theme()))

	holder := func(id int, name, ph, at, body, look, says string) string {
		place := ""
		if at != "" {
			place = `<a:xfrm>` + at + `</a:xfrm>`
		}
		return fmt.Sprintf(`<p:sp><p:nvSpPr><p:cNvPr id="%d" name="%s"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr>%s</p:nvPr></p:nvSpPr><p:spPr>%s</p:spPr><p:txBody>%s<a:lstStyle>%s</a:lstStyle>%s</p:txBody></p:sp>`, id, name, ph, place, body, look, says)
	}
	says := func(s string) string { return `<a:p><a:r><a:rPr lang="en-GB"/><a:t>` + s + `</a:t></a:r></a:p>` }
	level := func(size int, colour string, bold bool, align string) string {
		return fmt.Sprintf(`<a:lvl1pPr marL="0" indent="0" algn="%s"><a:spcBef><a:spcPts val="0"/></a:spcBef><a:buNone/><a:defRPr sz="%d" b="%d"><a:solidFill><a:schemeClr val="%s"/></a:solidFill></a:defRPr></a:lvl1pPr>`, align, size*100, map[bool]int{true: 1}[bold], colour)
	}
	const bare, low = `<a:bodyPr lIns="0" tIns="0" rIns="0" bIns="0" anchor="t"><a:normAutofit/></a:bodyPr>`, `<a:bodyPr lIns="0" tIns="0" rIns="0" bIns="0" anchor="b"><a:normAutofit/></a:bodyPr>`
	foot := func(id int) string {
		return holder(id, "Footer", `<p:ph type="ftr" sz="quarter" idx="11"/>`, frame(edge, 504, 700, 16), bare, level(10, "tx2", false, "l"), `<a:p><a:endParaRPr lang="en-GB"/></a:p>`) +
			holder(id+1, "Slide number", `<p:ph type="sldNum" sz="quarter" idx="12"/>`, frame(slideWidth-edge-80, 504, 80, 16), bare, level(10, "tx2", false, "r"), `<a:p><a:fld id="{B6F15528-21DE-4FAA-801E-634DDDAF4B2B}" type="slidenum"><a:rPr lang="en-GB"/><a:t>1</a:t></a:fld><a:endParaRPr lang="en-GB"/></a:p>`)
	}
	var levels strings.Builder
	for i := 1; i <= 9; i++ {
		fmt.Fprintf(&levels, `<a:lvl%dpPr marL="%d" indent="0" algn="l" defTabSz="914400" rtl="0" eaLnBrk="1" latinLnBrk="0" hangingPunct="1"><a:spcBef><a:spcPts val="600"/></a:spcBef><a:buNone/><a:defRPr sz="1600" kern="1200"><a:solidFill><a:schemeClr val="tx1"/></a:solidFill><a:latin typeface="+mn-lt"/><a:ea typeface="+mn-ea"/><a:cs typeface="+mn-cs"/></a:defRPr></a:lvl%dpPr>`, i, (i-1)*228600, i)
	}
	master := ooxml.Header + `<p:sldMaster ` + namespaces + `><p:cSld><p:bg><p:bgPr><a:solidFill><a:schemeClr val="bg1"/></a:solidFill><a:effectLst/></p:bgPr></p:bg><p:spTree>` + emptyGroup +
		holder(2, "Title", `<p:ph type="title"/>`, frame(edge, 36, content, 42), low, "", says("Title")) +
		holder(3, "Text", `<p:ph type="body" idx="1"/>`, frame(edge, 122, content, 360), bare, "", says("Text")) + foot(4) +
		`</p:spTree></p:cSld><p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>` +
		`<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/><p:sldLayoutId id="2147483650" r:id="rId2"/><p:sldLayoutId id="2147483651" r:id="rId3"/></p:sldLayoutIdLst>` +
		`<p:txStyles><p:titleStyle><a:lvl1pPr algn="l" defTabSz="914400" rtl="0" eaLnBrk="1" latinLnBrk="0" hangingPunct="1"><a:lnSpc><a:spcPct val="95000"/></a:lnSpc><a:spcBef><a:spcPct val="0"/></a:spcBef><a:buNone/><a:defRPr sz="3000" b="1" kern="1200"><a:solidFill><a:schemeClr val="tx1"/></a:solidFill><a:latin typeface="+mj-lt"/><a:ea typeface="+mj-ea"/><a:cs typeface="+mj-cs"/></a:defRPr></a:lvl1pPr></p:titleStyle><p:bodyStyle>` + levels.String() + `</p:bodyStyle><p:otherStyle><a:defPPr><a:defRPr lang="en-GB"/></a:defPPr></p:otherStyle></p:txStyles></p:sldMaster>`
	d.pack.Add("ppt/slideMasters/slideMaster1.xml", "presentationml.slideMaster+xml", []byte(master))
	d.pack.Rels("ppt/slideMasters/slideMaster1.xml", []ooxml.Rel{{ID: "rId1", Type: "slideLayout", Target: "../slideLayouts/slideLayout1.xml"}, {ID: "rId2", Type: "slideLayout", Target: "../slideLayouts/slideLayout2.xml"},
		{ID: "rId3", Type: "slideLayout", Target: "../slideLayouts/slideLayout3.xml"}, {ID: "rId4", Type: "theme", Target: "../theme/theme1.xml"}})

	// The sender stands on every slide but the first.
	sender := ""
	layoutRels := []ooxml.Rel{{ID: "rId1", Type: "slideMaster", Target: "../slideMasters/slideMaster1.xml"}}
	if d.logo != nil {
		k := min(20/d.logo.high, 160/d.logo.wide) // a wide one must not stand over the title
		sender = fmt.Sprintf(`<p:pic><p:nvPicPr><p:cNvPr id="20" name="Logo" descr="%s"/><p:cNvPicPr><a:picLocks noChangeAspect="1"/></p:cNvPicPr><p:nvPr userDrawn="1"/></p:nvPicPr><p:blipFill><a:blip r:embed="rId2"/><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr><a:xfrm>%s</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>`,
			ooxml.Text("Logo of "+d.page.Brand.Name), frame(slideWidth-edge-d.logo.wide*k, 18+(20-d.logo.high*k)/2, d.logo.wide*k, d.logo.high*k))
		layoutRels = append(layoutRels, ooxml.Rel{ID: "rId2", Type: "image", Target: "../media/" + d.logo.name})
	}
	panel := fmt.Sprintf(`<p:sp><p:nvSpPr><p:cNvPr id="21" name="Panel"/><p:cNvSpPr/><p:nvPr userDrawn="1"/></p:nvSpPr><p:spPr><a:xfrm>%s</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:solidFill><a:schemeClr val="bg2"/></a:solidFill><a:ln><a:noFill/></a:ln></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang="en-GB"/></a:p></p:txBody></p:sp>`, frame(coverWide, 0, slideWidth-coverWide, slideHeight))
	cover := strings.NewReplacer(`id="21" name="Panel"`, `id="22" name="Colour of the sender"`, frame(coverWide, 0, slideWidth-coverWide, slideHeight), frame(0, 0, coverWide, slideHeight), `val="bg2"`, `val="accent1"`).Replace(panel)
	for i, x := range []struct{ kind, name, shapes string }{
		{"title", "Title and about", panel + cover + holder(2, "Title", `<p:ph type="ctrTitle"/>`, frame(edge, 150, 440, 176), low, level(38, "bg1", true, "l"), says("Title")) +
			holder(3, "Subtitle", `<p:ph type="subTitle" idx="1"/>`, frame(edge, 340, 440, 140), bare, level(15, "bg1", false, "l"), says("What it is"))},
		{"obj", "Title and content", sender + holder(2, "Title", `<p:ph type="title"/>`, frame(edge, 40, content, 42), low, level(30, "accent1", true, "l"), says("Title")) +
			holder(3, "Remark", `<p:ph type="body" sz="quarter" idx="13"/>`, frame(edge, 88, content, 34), bare, level(14, "tx2", false, "l"), says("Remark"))},
		{"titleOnly", "One statement", sender + holder(2, "Title", `<p:ph type="title"/>`, frame(edge, 96, content, 116), low, level(36, "tx1", true, "l"), says("The answer"))},
	} {
		kind := ` type="` + x.kind + `"`
		if x.kind == "obj" {
			kind = ` userDrawn="1"`
		}
		feet := foot(4)
		if i == 0 {
			feet = strings.Replace(strings.Replace(feet, frame(edge, 504, 700, 16), frame(edge, 504, coverWide-edge-20, 16), 1), `val="tx2"`, `val="bg1"`, 1)
		}
		name := fmt.Sprintf("ppt/slideLayouts/slideLayout%d.xml", i+1)
		d.pack.Add(name, "presentationml.slideLayout+xml", []byte(ooxml.Header+`<p:sldLayout `+namespaces+kind+` preserve="1"><p:cSld name="`+x.name+`"><p:spTree>`+emptyGroup+x.shapes+feet+`</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>`))
		if i == 0 {
			d.pack.Rels(name, layoutRels[:1])
		} else {
			d.pack.Rels(name, layoutRels)
		}
	}
}

func (d *deck) theme() string {
	colour := func(name, hex string) string {
		return `<a:` + name + `><a:srgbClr val="` + strings.TrimPrefix(hex, "#") + `"/></a:` + name + `>`
	}
	font := `<a:latin typeface="` + face + `"/><a:ea typeface=""/><a:cs typeface=""/>`
	const fill = `<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>`
	const line = `<a:ln w="6350"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln>`
	const effect = `<a:effectStyle><a:effectLst/></a:effectStyle>`
	return ooxml.Header + `<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="Report"><a:themeElements><a:clrScheme name="Report">` +
		colour("dk1", ink) + colour("lt1", "FFFFFF") + colour("dk2", ink2) + colour("lt2", tint) + colour("accent1", d.accent) + colour("accent2", page.ColourAct) + colour("accent3", page.ColourOchre) + colour("accent4", "6B7775") + colour("accent5", page.ColourInk) + colour("accent6", page.ColourRule) +
		colour("hlink", ink) + colour("folHlink", ink2) + `</a:clrScheme><a:fontScheme name="Report"><a:majorFont>` + font + `</a:majorFont><a:minorFont>` + font + `</a:minorFont></a:fontScheme>` +
		`<a:fmtScheme name="Report"><a:fillStyleLst>` + fill + fill + fill + `</a:fillStyleLst><a:lnStyleLst>` + line + line + line + `</a:lnStyleLst><a:effectStyleLst>` + effect + effect + effect + `</a:effectStyleLst><a:bgFillStyleLst>` + fill + fill + fill + `</a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>`
}
