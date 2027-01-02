package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/image/font/sfnt"

	"provaset/internal/console/core"
	"provaset/internal/console/report/docxout"
	"provaset/internal/console/report/fonts"
	"provaset/internal/console/report/mdout"
	"provaset/internal/console/report/page"
	"provaset/internal/console/report/pptxout"
)

// office is a Word document or a file of slides, read without a library that
// forgives mistakes.
type office struct {
	parts map[string][]byte
	// lines are the texts by paragraph, says the texts of pictures and charts.
	lines, says []string
}

// text has every word, without the signs that stand in front of some.
func (o *office) text() string {
	s := squeeze(strings.Join(append(slices.Clone(o.lines), o.says...), "\n"))
	for _, m := range marks {
		s = strings.ReplaceAll(s, m.Sign(), "")
	}
	return s
}

var marks = []page.Mark{page.MarkExposed, page.MarkByVersion, page.MarkUnknown, page.MarkStopped, page.MarkNoVersion, page.MarkBanner, page.MarkFlag}

// allowedFields are the only field codes that a document may have: the number
// of a page, the number of pages, and the table of contents.
var allowedFields = regexp.MustCompile(`^ (PAGE|NUMPAGES|TOC \\o "1-[12]" \\n \\h \\z \\u) $`)

// readOffice reads every part and fails on everything that an office program
// would refuse or that could do something by itself.
func readOffice(t testing.TB, data []byte) *office {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	o := &office{parts: map[string][]byte{}}
	for i, f := range z.File {
		if i == 0 && f.Name != "[Content_Types].xml" {
			t.Errorf("the first entry is %s", f.Name)
		}
		if f.Flags&8 != 0 {
			t.Errorf("%s has its size behind it, which LibreOffice refuses for a stored part", f.Name)
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if _, there := o.parts[f.Name]; there {
			t.Errorf("%s is there twice", f.Name)
		}
		if o.parts[f.Name], err = io.ReadAll(r); err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
	}
	var types struct {
		Defaults []struct {
			Extension   string `xml:"Extension,attr"`
			ContentType string `xml:"ContentType,attr"`
		} `xml:"Default"`
		Overrides []struct {
			PartName    string `xml:"PartName,attr"`
			ContentType string `xml:"ContentType,attr"`
		} `xml:"Override"`
	}
	if err := xml.Unmarshal(o.parts["[Content_Types].xml"], &types); err != nil {
		t.Fatal(err)
	}
	typed := map[string]bool{}
	for _, x := range types.Overrides {
		if o.parts[strings.TrimPrefix(x.PartName, "/")] == nil {
			t.Errorf("a type for %s, which is not there", x.PartName)
		}
		if strings.Contains(x.ContentType, "macro") || strings.Contains(x.ContentType, "oleObject") {
			t.Errorf("a part of the type %s", x.ContentType)
		}
		typed[strings.TrimPrefix(x.PartName, "/")] = true
	}
	for _, x := range types.Defaults {
		typed["."+x.Extension] = true
	}
	for name, part := range o.parts {
		if name != "[Content_Types].xml" && !typed[name] && !typed[path.Ext(name)] {
			t.Errorf("%s has no type", name)
		}
		if strings.HasSuffix(name, ".rels") {
			o.checkRels(t, name, part)
		} else if strings.HasSuffix(name, ".xml") {
			o.checkXML(t, name, part)
		}
	}
	return o
}

func (o *office) checkRels(t testing.TB, name string, part []byte) {
	t.Helper()
	var rels struct {
		List []struct {
			ID     string `xml:"Id,attr"`
			Type   string `xml:"Type,attr"`
			Target string `xml:"Target,attr"`
			Mode   string `xml:"TargetMode,attr"`
		} `xml:"Relationship"`
	}
	if err := xml.Unmarshal(part, &rels); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	seen := map[string]bool{}
	of := path.Dir(path.Dir(name)) // _rels/x.rels stands beside x
	for _, r := range rels.List {
		if seen[r.ID] {
			t.Errorf("%s has the id %s twice", name, r.ID)
		}
		seen[r.ID] = true
		if r.Mode == "External" {
			if !strings.HasSuffix(r.Type, "/hyperlink") || !strings.HasPrefix(r.Target, "https://") {
				t.Errorf("%s leads out of the file: %s %s", name, r.Type, r.Target)
			}
			continue
		}
		if target := path.Join(of, r.Target); o.parts[target] == nil {
			t.Errorf("%s names %s, which is not there", name, target)
		}
	}
	if own := strings.TrimSuffix(path.Join(of, path.Base(name)), ".rels"); name != "_rels/.rels" {
		for _, m := range regexp.MustCompile(`r:(?:id|embed|link)="([^"]*)"`).FindAllSubmatch(o.parts[own], -1) {
			if !seen[string(m[1])] {
				t.Errorf("%s uses %s, which has no target", own, m[1])
			}
		}
	}
}

func (o *office) checkXML(t testing.TB, name string, part []byte) {
	t.Helper()
	for _, bad := range []string{"<!DOCTYPE", "<!ENTITY", "w:object", "o:OLEObject", "w:altChunk", "w:fldSimple", "attachedTemplate", "documentProtection", "w:txbxContent", "<w:sdt>", "w:lock", "r:link=", "ppaction", "hlinkMouseOver", "javascript:"} {
		if bytes.Contains(part, []byte(bad)) && !(bad == "javascript:" && !regexp.MustCompile(`(Target|r:id)="javascript:`).Match(part)) {
			t.Errorf("%s has %q", name, bad)
		}
	}
	dec := xml.NewDecoder(bytes.NewReader(part))
	var line strings.Builder
	in := ""
	body := name == "word/document.xml" || strings.HasPrefix(name, "word/header") || strings.HasPrefix(name, "word/footer") || strings.HasPrefix(name, "ppt/slides/") || strings.HasPrefix(name, "ppt/charts/")
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		switch x := tok.(type) {
		case xml.StartElement:
			in = x.Name.Local
			for _, a := range x.Attr {
				if body && a.Name.Local == "descr" && a.Value != "" {
					o.says = append(o.says, a.Value)
				}
			}
		case xml.CharData:
			switch {
			case in == "instrText":
				if !allowedFields.MatchString(string(x)) {
					t.Errorf("%s has the field %q", name, x)
				}
			case in == "t" || in == "v" && body && strings.HasPrefix(name, "ppt/charts/"):
				line.Write(x)
			}
		case xml.EndElement:
			in = ""
			if (x.Name.Local == "p" || x.Name.Local == "v") && line.Len() > 0 {
				if body {
					o.lines = append(o.lines, line.String())
				}
				line.Reset()
			}
		}
	}
}

// words are the texts of a page that a format has to have. Drawings of a Word
// document have their words in the text that describes them, and Markdown has
// no key for colours.
func words(p *page.Page, format core.ReportFormat) []string {
	var out []string
	add := func(s ...string) { out = append(out, s...) }
	spans := func(list []page.Span) { add(page.PlainText(list)) }
	lines := func(list []page.Line) {
		for _, l := range list {
			spans(l.Spans)
		}
	}
	var walk func(list []page.Block)
	walk = func(list []page.Block) {
		for _, b := range list {
			switch x := b.(type) {
			case page.Facts:
				for _, f := range x.Items {
					add(f.Name)
					spans(f.Text)
				}
			case page.Answer:
				add(x.Text)
			case page.Para:
				spans(x.Spans)
			case page.Figures:
				for _, f := range x {
					add(f.Number, f.Label)
				}
			case page.Asks:
				for _, a := range x.Items {
					add(a.Do, a.Why)
				}
				add(x.Foot)
			case page.Heading:
				add(x.Text)
			case page.Columns:
				walk(x.Left)
				walk(x.Right)
			case page.Note:
				lines(x.Items)
			case page.Key:
				if format == core.FormatDOCX {
					for _, k := range x.Items {
						add(k.Text)
					}
				}
			case *page.Table:
				for i, c := range x.Cols {
					bar := len(x.Rows) > 0 && slices.ContainsFunc(x.Rows, func(r page.Row) bool { return i < len(r.Cells) && r.Cells[i].Bar != nil })
					if !c.Silent && !(bar && format == core.FormatMarkdown) {
						add(strings.ReplaceAll(c.Head, "\n", " "))
					}
				}
				for _, r := range x.Rows {
					for _, c := range r.Cells {
						lines(c.Lines)
					}
				}
			case *page.Chart:
				add(x.Label)
			case page.MachineHead:
				spans(x.Name)
				spans(x.Text)
			case page.Finding:
				add(x.Title)
				for _, m := range x.Meta {
					spans(m)
				}
				for _, l := range x.Links {
					add(l.Name, l.Verdict)
					spans(l.Check)
					lines(l.Reads)
					lines(l.Rests)
					lines(l.Then)
				}
			}
		}
	}
	add(p.Title, strings.TrimSuffix(p.Subtitle, "."), p.State[max(strings.LastIndex(p.State, "State of "), 0):], p.Brand.Name, p.Number) // the head of a page can cut the name in front of the date
	add(p.Cover...)
	add(p.Brand.By...)
	sections := p.Sections
	if format != core.FormatMarkdown { // which has the sections one after the other
		f := p.Front()
		add(f.Says)
		spans(f.More)
		for _, x := range f.Short {
			add(x.Name, x.Value)
			spans(x.Text)
		}
		for _, x := range f.Left {
			add(x.Name)
			spans(x.Text)
		}
		sections = f.Sections
	}
	for _, s := range sections {
		add(s.Name, s.Note)
		walk(s.Blocks)
	}
	return slices.DeleteFunc(out, func(s string) bool { return strings.TrimSpace(s) == "" })
}

var escaped = regexp.MustCompile("\\\\([\\\\`*_{}\\[\\]<>()#+\\-.!|~$])")

// markdownText takes the signs of Markdown away.
func markdownText(s string) string {
	s = escaped.ReplaceAllString(s, "$1")
	return squeeze(strings.NewReplacer("`", "", "**", "", "&amp;", "&").Replace(s))
}

func plainWords(s string) string {
	return strings.NewReplacer("`", "", "**", "", "\\", "").Replace(squeeze(s))
}

// checkWords compares the words of every format that has the whole page.
func (b *bench) checkWords(t *testing.T, r core.Report) *page.Page {
	t.Helper()
	var raw []byte
	err := b.store.View(ctx, func(rd core.Reader) (err error) { raw, err = rd.ReportDocument(ctx, r.ID); return err })
	if err != nil {
		t.Fatal(err)
	}
	doc, err := unmarshal(raw) // an evidence pack hands its document out to nobody
	if err != nil {
		t.Fatal(err)
	}
	p, err := page.Build(doc, core.MaxReportRows)
	if err != nil {
		t.Fatal(err)
	}
	name := string(r.Definition.Type)
	word := readOffice(t, b.download(t, r, core.FormatDOCX)).text()
	md := markdownText(string(b.download(t, r, core.FormatMarkdown)))
	md = strings.ReplaceAll(md, `\`, "")
	for _, s := range words(p, core.FormatDOCX) {
		if !strings.Contains(word, squeeze(s)) {
			t.Errorf("%s: the Word document lacks %q", name, s)
		}
	}
	for _, s := range words(p, core.FormatMarkdown) {
		if !strings.Contains(md, plainWords(s)) {
			t.Errorf("%s: the Markdown file lacks %q", name, s)
		}
	}
	return p
}

// The slides show a part of the page and nothing else: every text and every
// number on them stands in the page.
func (b *bench) checkSlides(t *testing.T, r core.Report, p *page.Page) {
	t.Helper()
	all := squeeze(strings.Join(texts(p), "\n") + "\n" + strings.Join(words(p, core.FormatDOCX), "\n"))
	numbers := map[string]bool{}
	var data func(list []page.Block)
	note := func(d *page.Data) {
		if d == nil {
			return
		}
		all += squeeze(d.Unit) + "\n"
		for _, n := range d.Names {
			all += squeeze(n) + "\n"
		}
		for _, s := range d.Series {
			all += squeeze(s.Name) + "\n"
			for _, v := range s.Values {
				numbers[fmt.Sprint(v)] = true
			}
		}
	}
	data = func(list []page.Block) {
		for _, x := range list {
			switch v := x.(type) {
			case *page.Table:
				note(v.Data)
			case *page.Chart:
				for _, q := range v.Plots {
					note(q.Data)
					all += squeeze(q.Caption+", "+q.Sub) + "\n"
				}
			case page.Columns:
				data(v.Left)
				data(v.Right)
			}
		}
	}
	for _, s := range p.Sections {
		data(s.Blocks)
		if x, ok := s.Blocks[0].(page.Para); ok { // a slide has the sections with one sentence together
			all += squeeze(s.Name+"."+page.PlainText(x.Spans)) + "\n"
		}
	}
	f := p.Front()
	all += squeeze("About this report") + "\n" + squeeze(f.Kick) + "\n"
	for _, x := range f.Short {
		all += squeeze(x.Value+". "+page.PlainText(x.Text)) + "\n"
	}
	for _, s := range f.Sections {
		if x, ok := s.Blocks[0].(page.Asks); ok {
			for i, a := range x.Items {
				all += squeeze(fmt.Sprintf("%d. %s %s", i+1, a.Do, a.Why)) + "\n"
			}
		}
	}
	o := readOffice(t, b.download(t, r, core.FormatPPTX))
	for _, line := range o.lines {
		own := regexp.MustCompile(`^(The first [\d,]+ of [\d,]+ rows|The slides show|These sections have no slide|Nothing to list$|The report looked for these|\d+$|.*\. Report R-|.*came on)`)
		if numbers[line] || own.MatchString(line) {
			continue
		}
		line = strings.TrimLeft(line, "\u25B2 ")
		for _, m := range marks {
			line = strings.ReplaceAll(line, m.Sign()+"\u00a0", "")
		}
		for _, part := range strings.Split(line, "      ") { // the entries of a key
			if !strings.Contains(all, squeeze(strings.TrimPrefix(part, ", "))) && !strings.Contains(all, squeeze(strings.ReplaceAll(part, ", ", " "))) {
				t.Errorf("%s: the slides have %q, which the report does not have", r.Definition.Type, part)
			}
		}
	}
	shown := 0
	for _, f := range b.report(t, r.ID).Files {
		if f.Format == core.FormatPPTX {
			shown = f.Rows
			if f.TotalRows != p.TotalRows || shown > p.Rows {
				t.Errorf("%s: the record of the slides says %d of %d rows, the page has %d of %d", r.Definition.Type, f.Rows, f.TotalRows, p.Rows, p.TotalRows)
			}
		}
	}
	if joined := strings.Join(o.lines, "\n"); shown < p.TotalRows && !strings.Contains(joined, fmt.Sprintf("The slides show %d of", shown)) {
		t.Errorf("%s: the slides do not say that they show %d of %d rows", r.Definition.Type, shown, p.TotalRows)
	}
}

// Word, Markdown and slides say what HTML and PDF say, for every type and for
// the three starting points of a custom report.
func TestOfficeFormatsShowTheSame(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 100, feed: 5})
	defs := []core.ReportDefinition{}
	for _, typ := range core.ReportTypes() {
		formats := []core.ReportFormat{core.FormatDOCX, core.FormatMarkdown}
		if slices.Contains(core.ReportFormats(typ), core.FormatPPTX) {
			formats = append(formats, core.FormatPPTX)
		}
		defs = append(defs, core.ReportDefinition{Type: typ, Title: "Numbers", CoverNote: "First line\nSecond line", Formats: formats})
	}
	for _, s := range core.ReportStarters() {
		s.Definition.Formats = []core.ReportFormat{core.FormatDOCX, core.FormatMarkdown, core.FormatPPTX, core.FormatHTML}
		defs = append(defs, s.Definition)
	}
	for _, def := range defs {
		r := b.make(t, def)
		p := b.checkWords(t, r)
		if slices.Contains(def.Formats, core.FormatPPTX) {
			b.checkSlides(t, r, p)
		}
		if def.Type != core.ReportCustom {
			continue
		}
		html := htmlText(b.download(t, r, core.FormatHTML))
		for _, s := range texts(p, core.FormatHTML) {
			for _, line := range strings.Split(s, "\n") {
				if !strings.Contains(html, squeeze(line)) {
					t.Errorf("the HTML of a custom report lacks %q", line)
				}
			}
		}
	}
}

// Text of machines and people stays text in Word, PowerPoint and Markdown.
func TestHostileTextInOfficeFormats(t *testing.T) {
	b := hostileBench(t)
	brand, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: `<script>1</script>`, PreparedBy: `"><img src=x>`, Contact: "@everyone", Footer: "=1+1", Accent: "#0a6b80"}})
	if err != nil {
		t.Fatal(err)
	}
	defs := []core.ReportDefinition{}
	for _, typ := range core.ReportTypes() {
		defs = append(defs, core.ReportDefinition{Type: typ})
	}
	// Every section of a custom report, in every level of detail.
	var items []core.ReportItem
	for i, part := range core.CustomParts() {
		items = append(items, core.ReportItem{Section: part.Key, Heading: typed(hostile[i%len(hostile)]), Detail: part.Details[i%len(part.Details)]})
		if i%6 == 0 {
			items = append(items, core.ReportItem{Section: core.ReportText, Heading: `{ DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc" }`, Text: strings.Join(hostile, "\n")[:min(3000, len(strings.Join(hostile, "\n")))]})
		}
		if len(items) > core.MaxReportItems-4 {
			defs = append(defs, core.ReportDefinition{Type: core.ReportCustom, Items: items})
			items = nil
		}
	}
	defs = append(defs, core.ReportDefinition{Type: core.ReportCustom, Items: items})
	for _, def := range defs {
		def.Title, def.Intro, def.BrandID = `=1+1 <script>alert(1)</script> { HYPERLINK "https://evil.example" }`, "<b>x</b>\r\n{{.}}\n=1\n# no heading\n- no list\n[x](javascript:alert(1))", brand.ID
		def.CoverNote = "![x](https://evil.example/pixel.png) @everyone #1\n]]></w:t><w:instrText>DDEAUTO</w:instrText>"
		def.Formats = core.ReportFormatsOf(func() core.ReportDefinition { d := def; return d }())
		def.Formats = slices.DeleteFunc(slices.Clone(def.Formats), func(f core.ReportFormat) bool {
			return f != core.FormatDOCX && f != core.FormatPPTX && f != core.FormatMarkdown
		})
		r := b.make(t, def)
		for _, f := range def.Formats {
			data := b.download(t, r, f)
			if f == core.FormatMarkdown {
				checkMarkdown(t, string(data))
				continue
			}
			o := readOffice(t, data)
			for _, bad := range []string{"scanaccount", "secretlogin", "\u202e", "\u200b", "\x00"} {
				for name, part := range o.parts {
					if (strings.HasSuffix(name, ".xml") || strings.HasSuffix(name, ".rels")) && bytes.Contains(part, []byte(bad)) {
						t.Errorf("%s %s: %s has %q", def.Type, f, name, bad)
					}
				}
			}
			if f == core.FormatDOCX && def.Type == core.ReportTechnical {
				for _, want := range []string{"[U+202E]", "\U0001F600", "日本語サーバ", "сервер", "=cmd|'/ccalc'!A0", "<script>alert(1)</script>"} {
					if !strings.Contains(o.text(), want) {
						t.Errorf("the Word document does not show %q as text", want)
					}
				}
			}
		}
	}
}

// checkMarkdown looks for everything that a ticket system would turn into more
// than text.
func checkMarkdown(t *testing.T, s string) {
	t.Helper()
	columns := 0
	for _, line := range strings.Split(s, "\n") {
		// What stands in code has no meaning. The fence is one or more signs.
		text := regexp.MustCompile("(`+)(?:[^`]|[^`].*?[^`])(`+)").ReplaceAllString(line, "")
		text = regexp.MustCompile(`\\.`).ReplaceAllString(text, "")
		for _, bad := range []string{"<", "![", "](javascript", "@everyone", "{{", "://evil", "www."} {
			if strings.Contains(strings.ReplaceAll(text, "](https://", "]("), bad) {
				t.Errorf("Markdown: %q is live in %.200q", bad, line)
			}
		}
		for _, bad := range []string{"scanaccount", "secretlogin", "\u202e", "\u200b", "\x00", "\r"} {
			if strings.Contains(line, bad) {
				t.Errorf("Markdown has %q", bad)
			}
		}
		if !strings.HasPrefix(line, "|") {
			columns = 0
			continue
		}
		n := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|")
		if columns == 0 {
			columns = n
		}
		if n != columns {
			t.Errorf("a row of a table has %d bars, its head %d: %.200q", n, columns, line)
		}
	}
}

// Any text gives a file that can be read, and the same data the same bytes.
func TestOfficeWritersWithRandomText(t *testing.T) {
	rnd := rand.New(rand.NewPCG(5, 5))
	word := func() string {
		var b strings.Builder
		for range 1 + rnd.IntN(50) {
			switch rnd.IntN(4) {
			case 0:
				b.WriteRune(rune(rnd.IntN(0x110000)))
			case 1:
				b.WriteByte("<>&\"'`|\\*_[](){}#+-=@~$!%"[rnd.IntN(25)])
			case 2:
				b.WriteByte(byte(rnd.IntN(256)))
			default:
				b.WriteByte(byte(32 + rnd.IntN(95)))
			}
		}
		return b.String() // not through core.Visible: the writers have to stand on their own
	}
	for range 60 {
		spans := func() []page.Span {
			return []page.Span{{Text: word(), Style: page.Style(rnd.IntN(128))}, {Text: word(), Mark: page.MarkFlag}, {Text: word(), Style: page.Mono}, {Text: word(), Link: "https://example.com/" + word()}, {Text: "x", Link: "javascript:alert(1)"}}
		}
		table := &page.Table{Cols: []page.Col{{Head: word(), Share: 1}, {Head: word(), Fit: true}, {Head: "bar", Silent: true}, {Head: word(), Right: true, Share: .2}}, Data: &page.Data{Series: []page.Series{{Name: word(), Fill: page.FillExposed}}}}
		for i := range 8 {
			table.Rows = append(table.Rows, page.Row{Kind: page.RowKind(rnd.IntN(3)), Cells: []page.Cell{{Lines: []page.Line{{Spans: spans()}}}, {Lines: []page.Line{{Spans: spans()}}}, {Bar: &page.Bar{Parts: []page.Part{{From: 0, To: rnd.Float64(), Fill: page.FillOther}}}}, {Lines: []page.Line{{Spans: spans(), Small: true}}}}})
			table.Data.Names, table.Data.Series[0].Values = append(table.Data.Names, word()), append(table.Data.Series[0].Values, i)
		}
		p := &page.Page{Title: word(), Subtitle: word(), State: word(), Handling: word(), Footer: word(), Number: "R-X", Cover: []string{word()}, TotalRows: 9, Brand: page.Brand{Name: word(), By: []string{word()}, Accent: word()}, Sections: []page.Section{
			{Key: core.SectionAbout, Name: word(), Blocks: []page.Block{page.Facts{Items: []page.Fact{{Name: word(), Text: spans()}}}}},
			{Name: word(), Note: word(), Blocks: []page.Block{page.Answer{Text: word()}, page.Para{Spans: spans()}, page.Figures{{Number: word(), Label: word()}}}},
			{Name: word(), Note: word(), Blocks: []page.Block{page.Para{Spans: spans()}, table, page.Note{Items: []page.Line{{Spans: spans()}}}, page.MachineHead{Name: spans(), Text: spans()}, page.Finding{Title: word(), Meta: [][]page.Span{spans()}, Links: []page.Link{{Name: word(), Check: spans(), Reads: []page.Line{{Spans: spans()}}}, {Name: word(), Verdict: word()}}}}},
			{Name: word(), Note: word(), Blocks: []page.Block{table}},
			{Key: core.SectionLimits, Name: word(), Blocks: []page.Block{page.Para{Spans: spans()}}},
		}}
		var a, z, slides, md bytes.Buffer
		if err := docxout.Write(ctx, &a, p, docxout.Options{At: sampleNow}); err != nil {
			t.Fatal(err)
		}
		if err := docxout.Write(ctx, &z, p, docxout.Options{At: sampleNow, Letter: false}); err != nil || !bytes.Equal(a.Bytes(), z.Bytes()) {
			t.Errorf("the same page gives another file: %v", err)
		}
		if _, err := pptxout.Write(ctx, &slides, p, pptxout.Options{At: sampleNow}); err != nil {
			t.Fatal(err)
		}
		if err := mdout.Write(&md, p); err != nil {
			t.Fatal(err)
		}
		readOffice(t, a.Bytes())
		readOffice(t, slides.Bytes())
	}
}

// The pieces that make a Word document one that people can work with.
func TestWordDocumentHasStructure(t *testing.T) {
	b := newBench(t, estate{machines: 12, days: 40, feed: 3})
	for _, size := range []core.PageSize{core.PageA4, core.PageLetter} {
		r := b.make(t, core.ReportDefinition{Type: core.ReportTechnical, PageSize: size, Formats: []core.ReportFormat{core.FormatDOCX}})
		o := readOffice(t, b.download(t, r, core.FormatDOCX))
		doc, styles := string(o.parts["word/document.xml"]), string(o.parts["word/styles.xml"])
		p, _ := page.Build(b.document(t, r), core.MaxReportRows)
		if n := strings.Count(doc, `<w:pStyle w:val="Heading1"/>`); n != len(p.Front().Sections) {
			t.Errorf("%d headings for %d sections", n, len(p.Front().Sections))
		}
		for _, need := range []string{`w:styleId="Heading1"`, `<w:name w:val="heading 1"/>`, `<w:outlineLvl w:val="0"/>`, `<w:name w:val="toc 1"/>`} {
			if !strings.Contains(styles, need) {
				t.Errorf("the styles lack %s", need)
			}
		}
		if tables, heads := strings.Count(doc, `<w:tblStyle w:val="ReportTable"/>`), strings.Count(doc, "<w:tblHeader/>"); heads < tables/2 || heads == 0 {
			t.Errorf("%d tables and %d heads that repeat", tables, heads)
		}
		paper := map[core.PageSize]string{core.PageA4: `w:w="11906" w:h="16838"`, core.PageLetter: `w:w="12240" w:h="15840"`}[size]
		if !strings.Contains(doc, paper) || !strings.Contains(doc, " TOC ") || !strings.Contains(string(o.parts["word/footer1.xml"]), "NUMPAGES") {
			t.Errorf("%s: paper, contents or page numbers are missing", size)
		}
		// Every line of the contents leads to a heading.
		for _, m := range regexp.MustCompile(`w:anchor="([^"]+)"`).FindAllStringSubmatch(doc, -1) {
			if !strings.Contains(doc, `w:name="`+m[1]+`"`) {
				t.Errorf("the contents lead to %s, which is not there", m[1])
			}
		}
	}
	// A chart is there as SVG and as PNG, and says in words what it shows.
	r := b.make(t, core.ReportDefinition{Type: core.ReportExecutive, Formats: []core.ReportFormat{core.FormatDOCX, core.FormatPPTX}})
	o := readOffice(t, b.download(t, r, core.FormatDOCX))
	svg, png := 0, 0
	for name, part := range o.parts {
		if strings.HasSuffix(name, ".svg") {
			svg++
			if err := xml.Unmarshal(part, new(struct{})); err != nil || bytes.Contains(part, []byte("<text")) || bytes.Contains(part, []byte("href")) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if strings.HasSuffix(name, ".png") {
			png++
		}
	}
	if svg == 0 || png < svg || !strings.Contains(strings.Join(o.says, "\n"), "Open exposed findings per day") {
		t.Errorf("%d drawings, %d of them for older programs, with the words %q", svg, png, o.says)
	}
	// The charts of the slides are charts, with their numbers in a workbook.
	s := readOffice(t, b.download(t, r, core.FormatPPTX))
	charts := 0
	for name, part := range s.parts {
		if strings.HasPrefix(name, "ppt/charts/chart") {
			charts++
		}
		if strings.HasSuffix(name, ".xlsx") {
			if sheets := workbook(t, part); len(sheets["Numbers"]) < 3 {
				t.Errorf("%s has %d rows", name, len(sheets["Numbers"]))
			}
		}
	}
	if charts < 3 {
		t.Errorf("%d charts on the slides", charts)
	}
}

// Word finds the bold face of a family by its names.
func TestOfficeFonts(t *testing.T) {
	for name, family := range map[string]string{"InstrumentSans": "Instrument Sans", "SplineSansMono": "Spline Sans Mono"} {
		for _, bold := range []bool{false, true} {
			f, err := sfnt.Parse(fonts.Office(name, bold))
			if err != nil {
				t.Fatal(err)
			}
			got, _ := f.Name(nil, sfnt.NameIDFamily)
			kind, _ := f.Name(nil, sfnt.NameIDSubfamily)
			if got != family || kind != map[bool]string{true: "Bold", false: "Regular"}[bold] {
				t.Errorf("%s, bold %v: %q %q", name, bold, got, kind)
			}
			if at, err := f.GlyphIndex(nil, 'A'); err != nil || at == 0 {
				t.Errorf("%s: no letter A", name)
			}
		}
	}
}

// LibreOffice opens the files and sets them on pages. It takes a while and is
// not on every machine:
//
//	PROVASET_SOFFICE=soffice go test ./internal/console/report -run TestLibreOffice -v
func TestLibreOfficeOpensTheFiles(t *testing.T) {
	tool := os.Getenv("PROVASET_SOFFICE")
	if tool == "" {
		t.Skip("PROVASET_SOFFICE names no program")
	}
	b := newBench(t, estate{machines: 30, days: 60, feed: 3})
	h := hostileBench(t)
	dir := t.TempDir()
	var files []string
	want := map[string]string{}
	put := func(b *bench, name string, def core.ReportDefinition) {
		r := b.make(t, def)
		for _, f := range def.Formats {
			file := filepath.Join(dir, name+"-"+string(f)+"."+string(f))
			if err := os.WriteFile(file, b.download(t, r, f), 0o600); err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
			want[strings.TrimSuffix(file, "."+string(f))+".pdf"] = "What this report cannot tell"
		}
	}
	both := []core.ReportFormat{core.FormatDOCX, core.FormatPPTX}
	put(b, "executive", core.ReportDefinition{Type: core.ReportExecutive, Formats: both})
	put(b, "changes", core.ReportDefinition{Type: core.ReportChanges, Formats: both, PageSize: core.PageLetter})
	put(b, "technical", core.ReportDefinition{Type: core.ReportTechnical, Formats: both[:1]})
	put(h, "hostile", core.ReportDefinition{Type: core.ReportTechnical, Formats: both[:1]})
	put(h, "hostile-changes", core.ReportDefinition{Type: core.ReportChanges, Formats: both})
	for i, s := range core.ReportStarters() {
		s.Definition.Formats = both
		put(b, fmt.Sprintf("custom-%d", i), s.Definition)
	}
	cmd := exec.Command(tool, append([]string{"--headless", "-env:UserInstallation=file://" + filepath.Join(dir, "profile"), "--convert-to", "pdf", "--outdir", dir}, files...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for file, words := range want {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Errorf("LibreOffice did not open it: %v", err)
			continue
		}
		if text := pdfText(t, data); text != "" && !strings.Contains(squeeze(text), squeeze(words)) {
			t.Errorf("%s does not end with the last section", filepath.Base(file))
		}
	}
}

// A report rests on the clock of the server: its date, the ages, and whether a machine
// was checked lately. When the clock does not fit what is stored, every type says so on
// its first page, in every format, and a report from a good day says nothing.
func TestEveryReportSaysThatTheClockIsWrong(t *testing.T) {
	b := briefBench(t, estate{machines: 12, days: 40, feed: 3})
	const says = "The clock of the server was wrong: something there is from 19 January 2027"
	has := func(text, want string) bool {
		return strings.Contains(strings.ReplaceAll(text, " ", ""), strings.ReplaceAll(want, " ", ""))
	}
	defs := []core.ReportDefinition{{Type: core.ReportBrief, CVE: "CVE-2023-4911"}}
	for _, typ := range core.ReportTypes() {
		defs = append(defs, core.ReportDefinition{Type: typ})
	}
	for _, x := range core.ReportStarters() {
		defs = append(defs, x.Definition)
	}
	for i := range defs {
		defs[i].Title, defs[i].Formats = "A day", []core.ReportFormat{core.FormatHTML, core.FormatPDF, core.FormatDOCX, core.FormatMarkdown}
	}
	if html := htmlText(b.download(t, b.make(t, defs[1]), core.FormatHTML)); has(html, "clock of the server") {
		t.Error("a report of a good day has a doubt")
	}
	b.content.signed = sampleNow.Add(25 * day) // so the clock is slow
	for _, def := range defs {
		formats := slices.DeleteFunc(slices.Clone(def.Formats), func(f core.ReportFormat) bool { return !slices.Contains(core.ReportFormats(def.Type), f) })
		def.Formats = formats
		r := b.make(t, def)
		for _, f := range formats {
			got := ""
			switch data := b.download(t, r, f); f {
			case core.FormatHTML:
				got = htmlText(data)
			case core.FormatPDF:
				if got = squeeze(pdfText(t, data)); got == "" {
					continue // no pdftotext here
				}
			case core.FormatDOCX:
				got = readOffice(t, data).text()
			case core.FormatMarkdown:
				got = markdownText(string(data))
			}
			if !has(got, says) {
				t.Errorf("%s %s does not say that the clock is wrong:\n%.900s", def.Type, f, got)
			}
		}
	}
	// A machine that was scanned while the clock ran ahead shows it until its next scan.
	b.content.signed = core.Machine{}.CreatedAt
	b.do(t, func(tx core.Tx) error {
		return tx.InsertMachine(ctx, core.Machine{ID: core.NewID(), Name: "from-tomorrow", Target: "root@from-tomorrow", Kind: core.AccessSSH, Enabled: true, Importance: core.ImportanceNormal, Internet: core.ReachUnknown,
			LastScanAt: sampleNow.Add(25 * day), LastGoodScanAt: sampleNow.Add(25 * day), CreatedAt: sampleNow.Add(-day)})
	})
	if html := htmlText(b.download(t, b.make(t, defs[1]), core.FormatHTML)); !has(html, says) {
		t.Errorf("a machine from the future: %.900s", html)
	}
	b.evenClock(t)
	b.clock = sampleNow.Add(40 * day) // and nobody saw the console in between
	if html := htmlText(b.download(t, b.make(t, defs[1]), core.FormatHTML)); !has(html, "The clock of the server went on by 40 days while nothing ran there, or it is wrong") {
		t.Errorf("after a jump: %.900s", html)
	}
}
