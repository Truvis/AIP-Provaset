package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// TestOutline: the preview says what the report then has, stores nothing, and
// every type has a sentence and all of its sections.
func TestOutline(t *testing.T) {
	b := newBench(t, estate{machines: 6, days: 30, feed: 3})
	operator := as(core.RoleOperator)
	for _, kind := range core.ReportTypes() {
		def := core.ReportDefinition{Type: kind, Title: "Outline", Formats: core.ReportFormats(kind)[:1], Period: core.DefaultPeriod(kind)}
		before, err := b.svc.Preview(ctx, operator, def)
		if err != nil {
			t.Errorf("%s: %v", kind, err)
			continue
		}
		if n, _ := b.svc.Count(ctx, operator, core.ReportFilter{Type: kind}); n != 0 {
			t.Errorf("%s: the preview has stored a report", kind)
		}
		if before.Answer == "" || before.Machines != 6 || len(before.Sections) != len(core.ReportSections(kind))+2 || before.Sections[0].Name != core.SectionAbout || before.Sections[len(before.Sections)-1].Name != core.SectionLimits {
			t.Errorf("%s: %+v", kind, before)
		}
		r := b.make(t, def)
		o := r.Outline
		if o == nil {
			t.Errorf("%s: the finished report has no outline", kind)
			continue
		}
		if o.Answer != before.Answer || o.Open != before.Open || o.Updates != before.Updates || o.Checked != before.Checked {
			t.Errorf("%s: the preview said %+v, the report %+v", kind, before, *o)
		}
		if hasPDF := def.Formats[0] == core.FormatPDF; hasPDF != (o.Pages > 0) {
			t.Errorf("%s as %v has %d pages", kind, def.Formats, o.Pages)
		}
		if kind == core.ReportEvidence && (len(o.Contents) < 5 || o.Contents[0].SHA256 == "") {
			t.Errorf("the files of the pack: %+v", o.Contents)
		}
	}
	list, err := b.svc.Find(ctx, as(core.RoleViewer), core.ReportFilter{Query: "outl"}, core.Page{Limit: 200})
	if err != nil || len(list.Items) != len(core.ReportTypes()) {
		t.Errorf("%d reports, %v", len(list.Items), err)
	}

	// One report for each owner: the preview names them.
	o, err := b.svc.Preview(ctx, operator, core.ReportDefinition{Type: core.ReportRemediation, Title: "x", Formats: []core.ReportFormat{core.FormatPDF}, PerOwner: true})
	if err != nil || len(o.Owners) == 0 || o.Owners[0].Machines == 0 {
		t.Errorf("%+v, %v", o.Owners, err)
	}
	// What Create refuses, a preview refuses too.
	_, err = b.svc.Preview(ctx, operator, core.ReportDefinition{Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatPDF}, BrandID: core.NewID()})
	wantCode(t, err, core.CodeInvalid)
}

func TestDraft(t *testing.T) {
	b := newBench(t, estate{machines: 2, days: 10})
	var out bytes.Buffer
	if err := b.svc.Draft(ctx, as(core.RoleOperator), core.ReportDefinition{Type: core.ReportTechnical, Title: "A <b>draft</b>", Formats: []core.ReportFormat{core.FormatPDF}}, &out); err != nil {
		t.Fatal(err)
	}
	if page := out.String(); !strings.HasPrefix(strings.ToLower(page), "<!doctype html>") || !strings.Contains(page, "A &lt;b&gt;draft&lt;/b&gt;") || !strings.Contains(page, "web-01") {
		t.Errorf("%.300s", page)
	}
	out.Reset()
	if err := b.svc.Draft(ctx, as(core.RoleOperator), core.ReportDefinition{Type: "x"}, &out); err == nil || out.Len() > 0 {
		t.Errorf("a definition that is wrong: %v, %d bytes", err, out.Len())
	}
	if sent, err := b.svc.Sent(ctx, as(core.RoleViewer), core.SentFilter{Since: time.Time{}}); err != nil || len(sent) != 0 {
		t.Errorf("%+v, %v", sent, err)
	}
}
