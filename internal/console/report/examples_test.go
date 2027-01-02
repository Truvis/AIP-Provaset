package report

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// exampleLogo is the mark of the invented company of the examples.
func exampleLogo(t testing.TB) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 512, 512))
	fill := func(x0, y0, x1, y1 int) {
		for y := y0; y < y1; y++ {
			for x := x0; x < x1; x++ {
				img.Set(x, y, color.NRGBA{10, 107, 128, 255})
			}
		}
	}
	fill(0, 0, 512, 136)
	fill(0, 188, 136, 512)
	fill(188, 188, 420, 324)
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestExamples writes every file of every type, for 500 machines, for 3 and
// for none:
//
//	PROVASET_REPORT_EXAMPLES=/some/directory go test ./internal/console/report -run TestExamples -v
//
// The company, its machines and people are invented, the detections are those
// of the repository.
func TestExamples(t *testing.T) {
	dir := os.Getenv("PROVASET_REPORT_EXAMPLES")
	if dir == "" {
		t.Skip("PROVASET_REPORT_EXAMPLES names no directory")
	}
	titles := map[core.ReportType]string{
		core.ReportExecutive: "Vulnerability summary for management", core.ReportTechnical: "Findings of all machines, in detail", core.ReportRemediation: "What to install, and where", core.ReportChanges: "Changes of the week",
		core.ReportClosed: "Findings closed since September", core.ReportTargets: "Due dates, met and missed", core.ReportAccepted: "Accepted risks and false alarms", core.ReportCoverage: "Which machines were checked, and how well",
		core.ReportEvidence: "Evidence for the last 13 weeks",
	}
	for _, e := range []struct {
		name string
		estate
	}{{"500-machines", estate{500, 100, 7}}, {"3-machines", estate{3, 60, 2}}, {"no-machine", estate{}}} {
		if only := os.Getenv("PROVASET_REPORT_ONLY"); only != "" && only != e.name {
			continue
		}
		b := newBench(t, e.estate)
		brand, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: "Fennmark", PreparedBy: "Operations", Contact: "operations@fennmark.example", Accent: "#0a6b80"}, Logo: exampleLogo(t)})
		if err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, e.name)
		if err := os.MkdirAll(out, 0o755); err != nil {
			t.Fatal(err)
		}
		for i, typ := range core.ReportTypes() {
			started := time.Now()
			r := b.make(t, core.ReportDefinition{Type: typ, Title: titles[typ], Zone: "Europe/Berlin", BrandID: brand.ID})
			line := fmt.Sprintf("%-12s %-12s %6.1f s", e.name, typ, time.Since(started).Seconds())
			for _, f := range r.Files {
				if err := os.WriteFile(filepath.Join(out, fmt.Sprintf("%d-%s.%s", i+1, typ, f.Format)), b.download(t, r, f.Format), 0o644); err != nil {
					t.Fatal(err)
				}
				line += fmt.Sprintf("  %s %d KB", f.Format, f.Size/1000)
				if f.Format == core.FormatPDF {
					line += fmt.Sprintf(" (%d of %d rows)", f.Rows, f.TotalRows)
				}
			}
			t.Log(line)
		}
		if e.machines == 0 {
			continue
		}
		// Three custom reports: one for each kind of reader, the second one about
		// what somebody picked by hand.
		for i, x := range customExamples(t, b) {
			x.Zone, x.BrandID = "Europe/Berlin", brand.ID
			r := b.make(t, x)
			dir := filepath.Join(dir, "custom-"+e.name)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			v, err := b.svc.PreviewSize(ctx, operator, x)
			if err != nil {
				t.Fatal(err)
			}
			line := fmt.Sprintf("%s custom %d: preview %d pages, %d of %d rows in %d ms.", e.name, i+1, v.Pages, v.Rows, v.TotalRows, time.Since(started).Milliseconds())
			for _, f := range r.Files {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d-%s.%s", i+1, []string{"management", "engineers", "it-team"}[i], f.Format)), b.download(t, r, f.Format), 0o644); err != nil {
					t.Fatal(err)
				}
				line += fmt.Sprintf("  %s %d KB (%d of %d rows)", f.Format, f.Size/1000, f.Rows, f.TotalRows)
			}
			t.Log(line)
		}
	}
}

// customExamples are the three starting points with a text, a note on the first
// page, and for the engineers a choice made by hand.
func customExamples(t testing.TB, b *bench) []core.ReportDefinition {
	t.Helper()
	var out []core.ReportDefinition
	for _, s := range core.ReportStarters() {
		out = append(out, s.Definition)
	}
	out[0].CoverNote = "For the meeting on 28 December. The two decisions we need are in the part What we ask for."
	out[0].Items = slices.Insert(out[0].Items, 4, core.ReportItem{Section: core.ReportText, Heading: "What we ask for",
		Text: "A window on the first weekend of January, so that the five updates below can be installed on every machine that needs them.\nA name for each machine without an owner. Nobody gets the message when one of them is late."})
	out[1].CoverNote = "Picked by hand from the list of findings after the scan of the night."
	var picks core.ReportPicks
	err := b.store.View(ctx, func(r core.Reader) error {
		list, err := r.Findings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, core.SortFindingUrgency, core.Descending, core.Page{Limit: 200})
		if err != nil {
			return err
		}
		for i, f := range list.Items {
			if i%9 == 2 && len(picks.Findings) < 12 {
				picks.Findings = append(picks.Findings, f.ID)
			}
			if i == 1 {
				picks.Machines = []string{f.Machine.ID}
			}
		}
		picks.Detections = []string{"CVE-2024-6387"}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out[1].Picks = picks
	for i := range out {
		out[i].Formats = core.ReportFormatsOf(out[i])
	}
	return out
}
