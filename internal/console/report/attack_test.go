package report

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/page"
	"provaset/internal/console/report/pdfout"
	"provaset/internal/model"
)

// picture makes a logo.
func picture(t testing.TB, kind string, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{uint8(x), uint8(y), 120, uint8(255 - x%2*80)})
		}
	}
	var b bytes.Buffer
	var err error
	if kind == "png" {
		err = png.Encode(&b, img)
	} else {
		err = jpeg.Encode(&b, img, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// bomb is a small PNG that says it has many points.
func bomb(w, h uint32) []byte {
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	chunk := func(name string, data []byte) {
		binary.Write(&b, binary.BigEndian, uint32(len(data)))
		body := append([]byte(name), data...)
		b.Write(body)
		binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(body))
	}
	head := binary.BigEndian.AppendUint32(nil, w)
	head = binary.BigEndian.AppendUint32(head, h)
	chunk("IHDR", append(head, 8, 6, 0, 0, 0))
	chunk("IDAT", []byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01})
	chunk("IEND", nil)
	return b.Bytes()
}

func TestHostileLogos(t *testing.T) {
	good := picture(t, "png", 40, 40)
	withText := bytes.Replace(good, []byte("IDAT"), []byte("IDAT"), 1)
	withText = append(withText, []byte("<script>alert(1)</script>PK\x03\x04")...)
	for name, tc := range map[string]struct {
		data []byte
		ok   bool
	}{
		"png":               {good, true},
		"jpeg":              {picture(t, "jpeg", 1200, 100), true},
		"png with a tail":   {withText, true},
		"svg":               {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`), false},
		"gif":               {[]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"), false},
		"html":              {[]byte("<!doctype html><script>alert(1)</script>"), false},
		"no picture":        {[]byte("x"), false},
		"cut":               {good[:len(good)/2], false},
		"cut jpeg":          {picture(t, "jpeg", 40, 40)[:200], false},
		"only the start":    {[]byte("\x89PNG\r\n\x1a\n"), false},
		"too wide":          {picture(t, "png", 2001, 1), false},
		"bomb":              {bomb(1_000_000, 1_000_000), false},
		"bomb in the limit": {bomb(2000, 2000), false},
		"no size":           {bomb(0, 0), false},
		"too large":         {append(good, make([]byte, 1<<20)...), false},
	} {
		started := time.Now()
		out, kind, err := cleanLogo(tc.data)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err != nil {
			if e := wantCode(t, err, core.CodeInvalid); e.Field != "logo" {
				t.Errorf("%s: field %q", name, e.Field)
			}
			continue
		}
		if bytes.Contains(out, []byte("script")) || bytes.Contains(out, []byte("PK\x03\x04")) || kind != "image/png" && kind != "image/jpeg" {
			t.Errorf("%s: the bytes of the upload are still there (%s)", name, kind)
		}
		c, _, err := image.DecodeConfig(bytes.NewReader(out))
		if err != nil || max(c.Width, c.Height) > logoSide {
			t.Errorf("%s: %v %+v", name, err, c)
		}
		if d := time.Since(started); d > 5*time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
}

// Names that try to break out of each format.
var hostile = []string{
	`<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`, `</style><script>x</script>`, `{{.Page}}`, `javascript:alert(1)`, `&lt;b&gt;`,
	"=cmd|'/c calc'!A0", "+1+1", "-1+1", "@SUM(A1)", "\t=1+1", "\r=1", "a\r\nb", `=HYPERLINK("https://evil.example","x")`, "\uFF1D1+1", ` =1+1`, `"=1+1"`, `a","=1+1`,
	"web\u202e10-ecilop", "a\u0000b\u0007c", "\u200b\u2066x", "zalgo Z\u0335\u0321\u0353a\u0334", "\xff\xfe bad utf8", "(BT /F1 12 Tf (x) Tj ET", "%PDF-1.7 endstream endobj", "]]></x>",
	"日本語サーバ", "сервер", "διακομιστής", "\u0643\u0627\u0634\u064a\u0631", "\u05e9\u05e8\u05ea", "\u0e40\u0e0b\u0e34\u0e23\u0e4c\u0e1f", "\U0001F600", "counter(page) of counter(pages)", strings.Repeat("W", 100), strings.Repeat("a.", 45),
}

// typed is a text as a form accepts it: one line without hidden characters.
func typed(s string) string {
	s = strings.TrimSpace(core.Visible(s, 0))
	return s[:min(len(s), 60)]
}

// hostileBench has every one of them in every text that comes from outside.
func hostileBench(t *testing.T) *bench {
	b := newBench(t, estate{})
	b.do(t, func(tx core.Tx) error {
		if _, _, err := tx.InsertTargetPolicy(ctx, core.TargetPolicy{Rules: core.SuggestedTargets(), ValidFrom: sampleNow.Add(-50 * day), SetBy: hale}); err != nil {
			return err
		}
		scan := core.Scan{ID: core.NewID(), Trigger: core.TriggerManual, RequestedBy: hale, State: core.ScanCompleted, ContentVersion: 42, CreatedAt: sampleNow.Add(-2 * day), FinishedAt: sampleNow.Add(-2 * day)}
		var targets []core.ScanTarget
		b.scans = append(b.scans, scan)
		for i, h := range hostile {
			next := hostile[(i+1)%len(hostile)]
			m := core.Machine{ID: core.NewID(), Name: h, Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://scanaccount@h%d.example:22", i), Tags: []string{next}, Enabled: true, HostKey: core.HostKeyApproved, Owner: typed(next), OS: h, Importance: core.ImportanceNormal, Internet: core.ReachUnknown,
				LastScanAt: sampleNow, LastGoodScanAt: sampleNow, CreatedBy: hale, CreatedAt: sampleNow.Add(-60 * day)}
			if i%3 == 1 {
				m.LastError = "ssh: account scanaccount refused " + h
			}
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
			access := core.AccessState{Level: core.AccessReduced, Unknown: []string{h}, Lost: []string{h}, Since: sampleNow}
			if err := tx.SetAccess(ctx, m.ID, access); err != nil {
				return err
			}
			targets = append(targets, core.ScanTarget{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, Access: core.AccessReduced, Unknown: []string{h}, Lost: []string{h}, StartedAt: scan.CreatedAt, FinishedAt: scan.CreatedAt, Evaluated: 7})
			b.machines = append(b.machines, m)
		}
		if err := tx.InsertScan(ctx, scan, targets); err != nil {
			return err
		}
		for i, h := range hostile {
			next, m := hostile[(i+1)%len(hostile)], b.machines[i]
			r := &model.Finding{ID: fmt.Sprintf("CVE-2026-%05d", i), Title: h, Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT1, Package: next, InstalledVersion: h, FixedVersion: next,
				Evidence: []model.FactValue{{Path: h, Value: next}, {Path: "pkg." + h, Value: []any{next, h}}}, Lowering: h, References: []model.Reference{{URL: "javascript:alert(1)"}},
				MatchedRow: &model.Row{ID: "x", Ecosystem: model.EcosystemDeb, Distro: h, Release: next, Package: h, Fixed: next, Status: model.StatusFixed, Source: model.RowSource{Name: h, URL: "javascript:alert(1)//" + h, Licence: "x"}}}
			var changes []core.FindingChange
			l := b.life(m, r, core.OriginDetection, nil)
			l.f.ApprovedBy, l.f.NotChecked, l.f.NotCheckedReason = h, i%2 == 0, h
			l.open(sampleNow.Add(-40*day), core.CauseMachine)
			changes = append(changes, core.FindingChange{Finding: l.f, New: true, Result: r, Events: l.events})
			r2 := *r
			r2.ID = fmt.Sprintf("CVE-2027-%05d", i)
			l = b.life(m, &r2, core.OriginFeed, nil)
			l.f.ApprovedBy = h
			l.open(sampleNow.Add(-30*day), core.CauseContent)
			l.resolve(sampleNow.Add(-3*day), next, core.ResolvedFixedVersion)
			changes = append(changes, core.FindingChange{Finding: l.f, New: true, Result: &r2, Events: l.events})
			if err := tx.SaveFindings(ctx, changes, hale); err != nil {
				return err
			}
			if i%4 == 0 {
				if _, err := tx.InsertException(ctx, core.Exception{ID: core.NewID(), Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, FindingID: changes[0].Finding.ID, DetectionID: r.ID, Reason: h, CreatedBy: core.Actor{Kind: core.KindUser, ID: "x", Name: "secretlogin", DisplayName: h}, CreatedAt: sampleNow.Add(-time.Hour), ExpiresAt: sampleNow.Add(9 * day)}); err != nil {
					return err
				}
			}
		}
		d := core.Discovery{ID: core.NewID(), Network: "10.0.0.0/24", State: core.DiscoveryCompleted, RequestedBy: hale, CreatedAt: sampleNow.Add(-day), FinishedAt: sampleNow.Add(-day)}
		if err := tx.InsertDiscovery(ctx, d); err != nil {
			return err
		}
		var hosts []core.DiscoveredHost
		for i, h := range hostile {
			hosts = append(hosts, core.DiscoveredHost{DiscoveryID: d.ID, Address: fmt.Sprintf("10.0.0.%d", i+1), Name: h, OpenPorts: []int{22}, SeenAt: d.FinishedAt})
		}
		return tx.AddDiscoveredHosts(ctx, hosts)
	})
	for _, d := range b.content.detections {
		d.Exposure = &model.Condition{Expr: "true", Description: hostile[0], Evidence: []model.Quote{{Quote: hostile[1], URL: "javascript:alert(1)"}}}
	}
	b.content.detections[0].ID = "CVE-2026-00000"
	return b
}

var openTag = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9]*)`)

// The tags that the template of the HTML report writes. Any other one came from
// the data.
var ownTags = map[string]bool{}

func init() {
	for _, x := range strings.Fields("html head meta title style body main div p br img h1 h2 h3 h4 section header dl dt dd ul ol li span b a bdi wbr svg circle path rect line text tspan polyline table thead tbody tr th td figure article small") {
		ownTags[x] = true
	}
}

func TestHostileTextInEveryField(t *testing.T) {
	b := hostileBench(t)
	brand, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: `<script>1</script>`, PreparedBy: `"><img src=x>`, Contact: `</style>`, Footer: "=1+1", Accent: "#0a6b80"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range core.ReportTypes() {
		def := core.ReportDefinition{Type: typ, Title: `=1+1 <script>alert(1)</script>`, Intro: "<b>x</b>\r\n{{.}}\n=1", BrandID: brand.ID}
		r := b.make(t, def)
		if typ == core.ReportEvidence {
			continue
		}
		html := string(b.download(t, r, core.FormatHTML))
		for _, m := range openTag.FindAllStringSubmatch(html, -1) {
			if !ownTags[strings.ToLower(m[2])] {
				t.Fatalf("%s: the HTML has a tag <%s that the template does not write", typ, m[2])
			}
		}
		for _, bad := range []string{"<script", "onerror=alert(1)>", "href=\"javascript", "\u202e", "\u200b", "\x00", "scanaccount", "secretlogin", "</style><"} {
			if strings.Contains(html, bad) {
				t.Errorf("%s: the HTML has %q", typ, bad)
			}
		}
		if n := strings.Count(html, "</style>"); n != 1 {
			t.Errorf("%s: %d ends of a style", typ, n)
		}
		if typ == core.ReportExecutive {
			continue
		}
		for _, row := range b.rows(t, b.download(t, r, core.FormatCSV)) {
			for _, c := range row {
				if c == "" {
					continue
				}
				if first := []rune(c)[0]; strings.ContainsRune("=+-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20", first) {
					t.Fatalf("%s: a cell of the CSV begins like a formula: %q", typ, c)
				}
				if strings.ContainsAny(c, "\r\n\x00\u202e") || strings.Contains(c, "scanaccount") || strings.Contains(c, "secretlogin") {
					t.Fatalf("%s: a cell of the CSV has %q", typ, c)
				}
			}
		}
		workbook(t, b.download(t, r, core.FormatXLSX)) // reads every sheet, and fails on a formula
		if text := pdfText(t, b.download(t, r, core.FormatPDF)); text != "" {
			for _, want := range []string{"[U+202E]", "[U+1F600]", "日本語サーバ", "сервер", "διακομιστής"} {
				if typ == core.ReportTechnical && !strings.Contains(squeeze(text), squeeze(want)) {
					t.Errorf("the PDF does not show %q", want)
				}
			}
			if strings.Contains(text, "scanaccount") || strings.Contains(text, "secretlogin") {
				t.Errorf("%s: the PDF names an account", typ)
			}
		}
	}
	// The JSON has the untouched values, and the README of a pack says that the
	// CSV has not.
	doc := b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatJSON}}))
	found := false
	for _, f := range doc.FindingList {
		found = found || f.Title == "=cmd|'/c calc'!A0"
	}
	if !found {
		t.Error("the JSON does not have the value as it was read")
	}
}

// Text that no font can write must not end the console, and nothing may take
// long.
func TestPDFWithRandomText(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 3))
	word := func() string {
		var b strings.Builder
		for range 1 + rnd.IntN(60) {
			switch rnd.IntN(5) {
			case 0:
				b.WriteRune(rune(rnd.IntN(0x3000)))
			case 1:
				b.WriteRune(rune(0x300 + rnd.IntN(0x70)))
			case 2:
				b.WriteRune(rune(0x600 + rnd.IntN(0x100)))
			case 3:
				b.WriteRune(rune(rnd.IntN(0x110000)))
			default:
				b.WriteByte(byte(32 + rnd.IntN(95)))
			}
		}
		return core.Visible(b.String(), 0)
	}
	for i := range 24 {
		spans := func() []page.Span {
			return []page.Span{{Text: word(), Style: page.Style(rnd.IntN(128))}, {Text: word(), Mark: page.MarkFlag}, {Text: word(), Style: page.Mono}}
		}
		table := &page.Table{Cols: []page.Col{{Head: word(), Share: 1}, {Head: word(), Fit: true}, {Head: word(), Right: true, Share: .2}}}
		for range 12 {
			table.Rows = append(table.Rows, page.Row{Cells: []page.Cell{{Lines: []page.Line{{Spans: spans()}}}, {Lines: []page.Line{{Spans: spans()}}}, {Lines: []page.Line{{Spans: spans(), Small: true}}}}})
		}
		p := &page.Page{Title: word(), Subtitle: word(), State: word(), Handling: word(), Brand: page.Brand{Name: word(), By: []string{word()}}, Sections: []page.Section{
			{Name: word(), Note: word(), Blocks: []page.Block{page.Para{Spans: spans()}, table, page.Note{Items: []page.Line{{Spans: spans()}}}}}, {Name: word(), Note: word(), Wide: true, Blocks: []page.Block{page.Facts{Items: []page.Fact{{Name: word(), Text: spans()}}}, table}}}}
		started := time.Now()
		if _, err := pdfout.Write(ctx, &bytes.Buffer{}, p, pdfout.Options{At: sampleNow}); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		if d := time.Since(started); d > 20*time.Second {
			t.Errorf("run %d took %v", i, d)
		}
	}
}

func TestPDFStopsInTime(t *testing.T) {
	table := &page.Table{Cols: []page.Col{{Head: "a", Share: 1}}}
	for i := range 5000 {
		table.Rows = append(table.Rows, page.Row{Cells: []page.Cell{{Lines: []page.Line{{Spans: []page.Span{{Text: strings.Repeat("word ", 40) + strconv.Itoa(i)}}}}}}})
	}
	p := &page.Page{Title: "x", Sections: []page.Section{{Name: "s", Wide: true, Blocks: []page.Block{table}}}}
	started := time.Now()
	_, err := pdfout.Write(ctx, &bytes.Buffer{}, p, pdfout.Options{At: sampleNow, Timeout: 50 * time.Millisecond})
	if err == nil {
		t.Error("the time limit had no effect")
	}
	limit := 10 * time.Second
	if raceEnabled {
		limit = 2 * time.Minute // everything takes many times as long then
	}
	if d := time.Since(started); d > limit {
		t.Errorf("it took %v to stop", d)
	}
}

// Words that a report must not use, because they claim what no scanner can
// know (docs/research/reporting.md section 6). The last section has the one
// sentence that is allowed to have some of them.
var banned = regexp.MustCompile(`(?i)\bpci\b|complian|\bpassed\b|\bcertif|\battest|\bapproved\b|\bsafe\b|\bsecure\b|\bclean\b|\bhipaa\b|\bsoc ?2\b|\biso ?27001\b|\bgdpr\b`)

const allowedSentence = "This report is not a certificate, not an attestation and not a statement of compliance with any standard."

func TestBannedWords(t *testing.T) {
	// In every text of the sources that can end up in a report.
	sources := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.HasSuffix(path, ".html") {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sources++
			if m := banned.FindString(string(data)); m != "" {
				t.Errorf("%s has the word %q", path, m)
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		sources++
		set := token.NewFileSet()
		f, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if _, ok := n.(*ast.ImportSpec); ok {
				return false
			}
			if tag, ok := n.(*ast.Field); ok && tag.Tag != nil {
				tag.Tag = nil // names in JSON are no words of a report
			}
			x, ok := n.(*ast.BasicLit)
			if !ok || x.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(x.Value)
			if err != nil {
				t.Fatal(err)
			}
			for _, own := range []string{allowedSentence, "a statement of compliance with", "not a certificate, not an attestation", "This pack is not a certificate, not an attestation and not a statement of compliance with"} {
				s = strings.ReplaceAll(s, own, "")
			}
			if m := banned.FindString(s); m != "" {
				t.Errorf("%s: the text %q has the word %q", set.Position(x.Pos()), s, m)
			}
			if strings.Contains(s, "\u2014") {
				t.Errorf("%s: an em dash in %q", set.Position(x.Pos()), s)
			}
			return true
		})
		return nil
	})
	if err != nil || sources < 15 {
		t.Fatalf("%d files, %v", sources, err)
	}
	// In the names of the catalogue.
	for _, typ := range core.ReportTypes() {
		names := []string{core.ReportTypeLabel(typ)}
		for _, s := range core.ReportSections(typ) {
			names = append(names, s.Name, s.Title)
		}
		names = append(names, core.ReportColumns(typ)...)
		for _, n := range names {
			if n != "approved_by" && banned.MatchString(strings.ReplaceAll(n, "_", " ")) {
				t.Errorf("%s: %q", typ, n)
			}
		}
	}
	// And in whole reports, with data and without.
	for _, e := range []estate{{}, {machines: 40, days: 60, feed: 3}} {
		b := newBench(t, e)
		for _, typ := range core.ReportTypes()[:8] {
			doc := b.document(t, b.make(t, core.ReportDefinition{Type: typ, Formats: []core.ReportFormat{core.FormatJSON}}))
			for _, d := range doc.Chains { // the words of a detection are those of its vendor
				for i := range d.Links {
					d.Links[i].Quotes, d.Links[i].Text = nil, ""
				}
			}
			p, err := page.Build(doc, core.MaxReportRows)
			if err != nil {
				t.Fatal(err)
			}
			last := p.Sections[len(p.Sections)-1]
			if p.Sections[0].Key != core.SectionAbout || last.Key != core.SectionLimits {
				t.Errorf("%s: the first section is %s, the last %s", typ, p.Sections[0].Key, last.Key)
			}
			found := false
			for _, s := range texts(p) {
				found = found || s == allowedSentence
				s = strings.ReplaceAll(s, allowedSentence, "")
				if m := banned.FindString(s); m != "" {
					t.Errorf("%s: %q has the word %q", typ, s, m)
				}
				if strings.Contains(s, "\u2014") {
					t.Errorf("%s: an em dash in %q", typ, s)
				}
			}
			if !found {
				t.Errorf("%s: the last section does not say what the report is not", typ)
			}
		}
	}
}

// Nothing that a user can choose takes the first or the last section away.
func TestFixedSectionsStay(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	for _, typ := range core.ReportTypes()[:8] {
		all := core.ReportSections(typ)
		r := b.make(t, core.ReportDefinition{Type: typ, Formats: []core.ReportFormat{core.FormatJSON}, Sections: []string{all[len(all)-1].Name, all[0].Name}})
		p, err := page.Build(b.document(t, r), 10)
		if err != nil {
			t.Fatal(err)
		}
		if p.Sections[0].Key != core.SectionAbout || p.Sections[len(p.Sections)-1].Key != core.SectionLimits {
			t.Errorf("%s: %s first, %s last", typ, p.Sections[0].Key, p.Sections[len(p.Sections)-1].Key)
		}
	}
}

// Every section of the catalogue exists, alone and in any company.
func TestEverySectionAlone(t *testing.T) {
	for _, e := range []estate{{}, {machines: 30, days: 60, feed: 3}} {
		b := newBench(t, e)
		for _, typ := range core.ReportTypes()[:8] {
			for _, s := range core.ReportSections(typ) {
				doc := b.document(t, b.make(t, core.ReportDefinition{Type: typ, Formats: []core.ReportFormat{core.FormatJSON}, Sections: []string{s.Name}}))
				p, err := page.Build(doc, core.MaxReportRows)
				if err != nil {
					t.Fatal(err)
				}
				if len(p.Sections) < 3 {
					t.Errorf("%s: the section %s is missing", typ, s.Name)
				}
				for _, x := range p.Sections {
					if x.Name == "" || len(x.Blocks) == 0 {
						t.Errorf("%s: section %q of %s is empty", typ, x.Name, s.Name)
					}
				}
			}
		}
	}
}

// PDF and HTML show at most so many rows. They say how many there are and in
// which file, and CSV has all.
func TestRowLimit(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 100, feed: 5})
	for _, typ := range []core.ReportType{core.ReportTechnical, core.ReportRemediation, core.ReportChanges, core.ReportClosed, core.ReportTargets, core.ReportCoverage} {
		doc := b.document(t, b.make(t, core.ReportDefinition{Type: typ, Formats: []core.ReportFormat{core.FormatJSON}, Period: map[bool]core.ReportPeriod{true: {Kind: core.PeriodDays, Days: 60}}[core.DefaultPeriod(typ).Kind != ""]}))
		p, err := page.Build(doc, 25)
		if err != nil {
			t.Fatal(err)
		}
		if p.Rows > 25 || p.Rows < 20 || p.TotalRows <= 25 {
			t.Errorf("%s: %d of %d rows", typ, p.Rows, p.TotalRows)
		}
		all := strings.Join(texts(p), "\n")
		if !strings.Contains(all, "Showing ") || !strings.Contains(all, "The full list is in "+page.ListFile(typ)) {
			t.Errorf("%s: the cut list does not say so", typ)
		}
		full, _ := page.Build(doc, core.MaxReportRows)
		if full.Rows != full.TotalRows || strings.Contains(strings.Join(texts(full), "\n"), "The full list is in") {
			t.Errorf("%s: a whole list says that it is cut", typ)
		}
	}
}
