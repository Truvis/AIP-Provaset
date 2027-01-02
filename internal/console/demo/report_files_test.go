package demo

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/console/core"
)

// TestReportFiles makes every kind of file of every type, for the estates of the sample. With
// PROVASET_REPORT_FILES it writes them into that directory, to look at:
//
//	PROVASET_REPORT_FILES=/some/directory go test ./internal/console/demo -run TestReportFiles
func TestReportFiles(t *testing.T) {
	dir, only := os.Getenv("PROVASET_REPORT_FILES"), os.Getenv("PROVASET_REPORT_ONLY")
	for _, e := range []struct {
		name string
		Options
	}{{"41", Options{Size: Usual}}, {"1", Options{Size: One}}, {"1w", Options{Size: Waiting}}, {"3", Options{Size: Small}}, {"none", Options{Size: Empty}}, {"hostile", Options{Size: Usual, Hostile: true}}} {
		t.Run(e.name, func(t *testing.T) {
			w := New(e.Options)
			ctx := With(context.Background(), w)
			s := Services(w).Reports
			key, machine := "", ""
			list, err := Services(w).Vulnerabilities.List(ctx, boss, core.VulnFilter{}, 1)
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range list.Items {
				if v.Name == "OpenSSH" || key == "" {
					key = v.Key
				}
			}
			machines, err := Services(w).Machines.List(ctx, boss, core.MachineFilter{}, core.SortMachineName, core.Ascending, core.Page{Limit: 50})
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range machines.Items {
				if strings.HasPrefix(m.Name, "web-01") || machine == "" {
					machine = m.ID
				}
			}
			for _, typ := range append(core.ReportKinds(), core.ReportThing, core.ReportFlaw) {
				def := core.ReportDefinition{Type: typ, Title: core.ReportTypeLabel(typ)}
				for _, x := range core.ReportSections(typ) {
					def.Sections = append(def.Sections, x.Name)
				}
				switch typ {
				case core.ReportMachine:
					if machine == "" {
						continue
					}
					def.Scope.Machines = []string{machine}
				case core.ReportThing:
					if key == "" {
						continue
					}
					def.Vulnerability = key
				case core.ReportFlaw:
					def.CVE = "CVE-2024-6387"
				}
				for _, f := range core.ReportFormats(typ) {
					if only != "" && !strings.Contains(" "+only+" ", " "+string(f)+" ") {
						continue
					}
					def.Formats = []core.ReportFormat{f}
					if err := def.Check(Now); err != nil {
						t.Fatalf("%s %s: %v", typ, f, err)
					}
					file, outline, err := (reports{services: services{usual: w}}).real().Render(ctx, core.Report{ID: ID("report", string(typ)), Definition: def, RequestedBy: w.person("j.hale")}, f)
					if err != nil {
						t.Fatalf("%s %s: %v", typ, f, err)
					}
					switch body := string(file.Contents); f {
					case core.FormatHTML:
						if strings.Contains(body, "<script") || strings.Contains(body, "onerror=alert(1)>") {
							t.Errorf("%s: a name is markup in the HTML", typ)
						}
					case core.FormatText:
						if strings.ContainsAny(body, "\x1b\u202e\x00") {
							t.Errorf("%s: a name has a control sign in the text", typ)
						}
					}
					if len(file.Contents) == 0 || outline.Answer == "" {
						t.Errorf("%s %s has %d bytes and says %q", typ, f, len(file.Contents), outline.Answer)
					}
					if dir != "" {
						if err := os.MkdirAll(filepath.Join(dir, e.name), 0o755); err != nil {
							t.Fatal(err)
						}
						name := string(typ) + "." + string(f)
						if strings.HasSuffix(file.Name, ".zip") {
							name = string(typ) + "-csv.zip"
						}
						if err := os.WriteFile(filepath.Join(dir, e.name, name), file.Contents, 0o644); err != nil {
							t.Fatal(err)
						}
					}
					if f != core.FormatJSON {
						if _, err := s.Show(ctx, boss, def, f); err != nil {
							t.Errorf("preview of %s %s: %v", typ, f, err)
						}
					}
				}
			}
		})
	}
}

// BenchmarkShow is the preview of a report with 500 machines, as the page Reports asks for it.
func BenchmarkShow(b *testing.B) {
	w := New(Options{Size: Large})
	ctx := With(context.Background(), w)
	s := Services(w).Reports
	for _, typ := range []core.ReportType{core.ReportManagement, core.ReportWork, core.ReportLists} {
		b.Run(string(typ), func(b *testing.B) {
			def := core.ReportDefinition{Type: typ, Title: "x", Formats: core.ReportFormats(typ)[:1], Sections: core.ReportUsual(typ)}
			for b.Loop() {
				if _, err := s.Show(ctx, boss, def, def.Formats[0]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
