package report

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/report/page"
)

var (
	placeForm  = regexp.MustCompile(`<a:off x="(-?\d+)" y="(-?\d+)"/><a:ext cx="(-?\d+)" cy="(-?\d+)"/>`)
	shapeForm  = regexp.MustCompile(`(?s)<p:(sp|pic|graphicFrame)>.*?</p:(?:sp|pic|graphicFrame)>`)
	nameForm   = regexp.MustCompile(`<p:cNvPr id="\d+" name="([^"]*)"`)
	rowForm    = regexp.MustCompile(`<a:tr h="(\d+)">`)
	letterForm = regexp.MustCompile(`<a:t>([^<]*)</a:t>`)
)

type shape struct {
	name       string
	x, y, w, h int
	xml, text  string
}

// slidesOf reads the shapes of every slide, in their order.
func slidesOf(t *testing.T, data []byte) (out [][]shape) {
	t.Helper()
	o := readOffice(t, data)
	for i := 1; ; i++ {
		part, ok := o.parts[fmt.Sprintf("ppt/slides/slide%d.xml", i)]
		if !ok {
			return out
		}
		var list []shape
		for _, m := range shapeForm.FindAllString(string(part), -1) {
			s := shape{xml: m, name: nameForm.FindStringSubmatch(m)[1]}
			if p := placeForm.FindStringSubmatch(m); p != nil {
				for k, v := range []*int{&s.x, &s.y, &s.w, &s.h} {
					*v, _ = strconv.Atoi(p[k+1])
				}
			}
			for _, l := range letterForm.FindAllStringSubmatch(m, -1) {
				s.text += l[1]
			}
			list = append(list, s)
		}
		out = append(out, list)
	}
}

// checkDeck looks for what a reader of slides cannot see: a section that is not
// there without a word, a slide without content, something beyond the edge, a
// remark that stands over a row.
func checkDeck(t *testing.T, what string, data []byte, p *page.Page) string {
	t.Helper()
	slides := slidesOf(t, data)
	all := ""
	for i, list := range slides {
		content := 0
		var table shape
		for _, s := range list {
			all += squeeze(s.text) + "\n"
			if s.x < 0 || s.y < 0 || s.x+s.w > 960*12700+1 || s.y+s.h > 540*12700 {
				t.Errorf("%s, slide %d: %s leaves the slide: %d %d %d %d", what, i+1, s.name, s.x, s.y, s.w, s.h)
			}
			switch s.name {
			case "Title", "Remark", "Footer", "Slide number", "Panel":
			case "Table":
				table = s
				content++
				sum := 0
				for _, m := range rowForm.FindAllStringSubmatch(s.xml, -1) {
					n, _ := strconv.Atoi(m[1])
					sum += n
				}
				if d := sum - s.h; d > 12700 || d < -12700 {
					t.Errorf("%s, slide %d: the rows have %d, the table %d", what, i+1, sum, s.h)
				}
				if strings.Contains(s.xml, `<a:endParaRPr lang="en-GB"/>`) {
					t.Errorf("%s, slide %d: an empty cell has the usual size, which makes its row higher", what, i+1)
				}
			case "How much is shown":
				if s.y < table.y+table.h {
					t.Errorf("%s, slide %d: the remark stands over the table", what, i+1)
				}
			case "What the bars count":
				if strings.TrimSpace(s.text) == "" {
					t.Errorf("%s, slide %d: nothing says what the bars count", what, i+1)
				}
			default:
				if s.text != "" || s.name == "Chart" || s.name == "Part of the bar" {
					content++
				}
			}
		}
		if statement := !slices.ContainsFunc(list, func(s shape) bool { return s.name == "Remark" }); content == 0 && !statement {
			t.Errorf("%s, slide %d has a title and nothing else: %q", what, i+1, list[0].text)
		}
	}
	for _, s := range p.Sections {
		if name := squeeze(ooxmlText(s.Name)); s.Key != core.SectionAbout && !strings.Contains(all, name) && !strings.Contains(all, "more.They") && !strings.Contains(all, "more.All") {
			if len(s.Blocks) > 0 {
				if a, ok := s.Blocks[0].(page.Answer); ok && strings.Contains(all, squeeze(ooxmlText(strings.TrimSuffix(a.Text, ".")))) {
					continue
				}
			}
			if s.Empty {
				continue // its sentences have the names
			}
			t.Errorf("%s: the section %q is on no slide, and nothing says so", what, s.Name)
		}
	}
	return all
}

// ooxmlText is a text as it stands in a file.
func ooxmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(s)
}

func (b *bench) deck(t *testing.T, def core.ReportDefinition) (*page.Page, []byte) {
	t.Helper()
	def.Type, def.Formats = core.ReportCustom, []core.ReportFormat{core.FormatPPTX, core.FormatJSON}
	r := b.make(t, def)
	p, err := page.Build(b.document(t, r), core.MaxReportRows)
	if err != nil {
		t.Fatal(err)
	}
	return p, b.download(t, r, core.FormatPPTX)
}

// Every section of every type, in every level of detail, for machines with and
// without data: a deck has each of them or says that it has not.
func TestADeckLeavesNothingOutInSilence(t *testing.T) {
	estates := map[string]*bench{"60 machines": newBench(t, estate{machines: 60, days: 60, feed: 4}), "nobody looked": neverChecked(t)}
	if !testing.Short() {
		estates["hostile text"] = hostileBench(t)
	}
	for name, b := range estates {
		for _, detail := range core.ReportDetails() {
			for half := range slices.Chunk(core.CustomParts(), core.MaxReportItems) {
				var def core.ReportDefinition
				for _, part := range half {
					x := core.ReportItem{Section: part.Key}
					if slices.Contains(part.Details, detail) {
						x.Detail = detail
					}
					def.Items = append(def.Items, x)
				}
				p, data := b.deck(t, def)
				checkDeck(t, name+" "+string(detail), data, p)
			}
		}
	}
}

// What a person writes is on the slides to its last letter, or the last slide
// says that it is not.
func TestLongTextsStayOnTheSlides(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	brand, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: strings.Repeat("Donaudampfschiff ", 5) + "GmbH", PreparedBy: strings.Repeat("Many people ", 16), Contact: strings.Repeat("a.long.address.", 12) + "@example.com", Accent: "#000000"}, Logo: picture(t, "png", 1500, 40)})
	if err != nil {
		t.Fatal(err)
	}
	numbered := func(n int, between string) string {
		var s strings.Builder
		for i := range n {
			fmt.Fprintf(&s, "word%d%s", i, between)
		}
		return strings.TrimSpace(s.String())
	}
	japanese := strings.Repeat("脆弱性の一覧と対策についての説明", 200)
	for name, text := range map[string]string{"one paragraph": numbered(440, " "), "many lines": numbered(100, "\n"), "no spaces": numbered(440, "-"), "japanese": japanese, "one letter": "a"} {
		def := core.ReportDefinition{Title: strings.Repeat("A long title of a report ", 7) + "end", CoverNote: numbered(120, " "), Intro: string([]rune(text)[:min(len([]rune(text)), 1900)]), BrandID: brand.ID, Items: []core.ReportItem{
			{Section: core.ReportText, Heading: "Words", Text: text}, {Section: "executive.answer", Heading: strings.Repeat("W", core.MaxReportHeading)}}}
		p, data := b.deck(t, def)
		all := strings.ReplaceAll(checkDeck(t, name, data, p), "\n", "")
		if n := strings.Count(all, squeeze(strings.ReplaceAll(text, "\n", ""))); n < 1 && name != "one letter" {
			// The paragraphs go on over several slides, with their titles between.
			missing := 0
			for _, w := range strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '\n' || r == '-' }) {
				if len(w) < 20 && !strings.Contains(all, w) {
					missing++
				}
			}
			if missing > 1 { // a word can be cut in two where there are no spaces
				t.Errorf("%s: %d words are on no slide", name, missing)
			}
			if name == "japanese" && strings.Count(all, "脆") < 200 {
				t.Errorf("%s: %d of 200 signs are there", name, strings.Count(all, "脆"))
			}
		}
		if !strings.Contains(all, "word119") {
			t.Errorf("%s: the note below the title is cut", name)
		}
	}
	// More lines than anybody shows: the report says so.
	p, data := b.deck(t, core.ReportDefinition{Items: []core.ReportItem{{Section: core.ReportText, Heading: "Endless", Text: strings.Repeat("a\n", 1999)}, {Section: "executive.answer"}}})
	if all := checkDeck(t, "endless", data, p); !strings.Contains(all, "Thesehadnoroomforeverything:Endless") {
		t.Error("a text that is cut is not named")
	}
	if n := len(slidesOf(t, data)); n > 12 {
		t.Errorf("%d slides for one text", n)
	}
}

// A text without a place to break must not make the HTML report wider than its
// window: a long version is not kept on one line, and a heading can break.
func TestLongWordsBreakInHTML(t *testing.T) {
	b := hostileBench(t)
	r := b.make(t, core.ReportDefinition{Type: core.ReportCustom, Formats: []core.ReportFormat{core.FormatHTML}, Items: []core.ReportItem{{Section: "technical.findings", Detail: core.DetailFull}}})
	html := string(b.download(t, r, core.FormatHTML))
	whole := regexp.MustCompile(`class="[^"]*\bwhole\b[^"]*"[^>]*>(?:<bdi>)?([^<]*)<`).FindAllStringSubmatch(html, -1)
	if len(whole) == 0 {
		t.Fatal("nothing is kept on one line")
	}
	for _, m := range whole {
		if n := len([]rune(m[1])); n > 60 { // with the letters of an escape
			t.Errorf("%d letters are kept on one line: %s", n, m[1])
		}
	}
	if !strings.Contains(html, "h3, h4, p, dd, li, .host, .mono{overflow-wrap:anywhere") && !strings.Contains(html, "h3, h4, p, dd, li, .host, .mono { overflow-wrap: anywhere; }") {
		t.Error("the heading of a finding does not break")
	}
}
