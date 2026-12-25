package report_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/probe"
	"provaset/internal/report"
	"provaset/internal/spectest"
	"provaset/schema"
)

// numeric compares dotted decimal versions. It stands in for vercmp.Compare,
// which this test must not depend on.
func numeric(_ string, a, b string) (int, error) {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y int
		var err error
		if i < len(as) {
			if x, err = strconv.Atoi(as[i]); err != nil {
				return 0, err
			}
		}
		if i < len(bs) {
			if y, err = strconv.Atoi(bs[i]); err != nil {
				return 0, err
			}
		}
		if x != y {
			if x < y {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

// A probe finding goes through both writers: the SPEC probe example runs
// against a local test server, the finding is put into a report, the JSON
// validates against the schema and the table shows the banner.
func TestProbeFindingThroughBothWriters(t *testing.T) {
	var p model.Probe
	if err := model.DecodeStrict(spectest.Example(t, spectest.Probe), &p); err != nil {
		t.Fatal(err)
	}
	det := &model.Detection{
		SchemaVersion: model.SchemaVersion,
		ID:            "PROVASET-TEST-0100",
		Title:         "Synthetic fixture: example server banner",
		Severity:      model.Severity{Label: model.LevelHigh},
		References:    []model.Reference{{URL: "https://example.com/advisory", Kind: model.RefAdvisory}},
		Validation:    model.Validation{Tier: model.TierT3},
		Probes:        []model.Probe{p},
	}

	for _, c := range []struct {
		banner string
		want   int
		exit   int
	}{
		{"nginx/1.18.0 (Ubuntu)", 1, model.ExitFindings},
		{"nginx/1.20.1", 0, model.ExitOK},
	} {
		t.Run(c.banner, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Server", c.banner)
				fmt.Fprintln(w, "ok")
			}))
			defer srv.Close()

			findings, err := probe.Run(context.Background(), srv.URL, det, probe.Options{Compare: numeric})
			if err != nil {
				t.Fatalf("probe.Run: %v", err)
			}
			if len(findings) != c.want {
				t.Fatalf("got %d findings, want %d", len(findings), c.want)
			}

			tr := model.TargetReport{Target: srv.URL, Transport: model.TransportHTTP, DetectionsEvaluated: 1}
			for _, f := range findings {
				tr.Findings = append(tr.Findings, f)
				tr.Counts.Add(f.Verdict)
			}
			rep := &model.Report{
				ScannerVersion: model.EngineVersion,
				GeneratedAt:    time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC),
				Content:        model.ContentInfo{ContentVersion: 1, Verified: true, DetectionsLoaded: 1},
				Targets:        []model.TargetReport{tr},
			}
			rep.Normalize()
			rep.Tally()

			var js bytes.Buffer
			if err := report.WriteJSON(&js, rep); err != nil {
				t.Fatalf("WriteJSON: %v", err)
			}
			if err := schema.Validate(schema.ReportID, js.Bytes()); err != nil {
				t.Fatalf("report with a probe finding does not validate: %v\n%s", err, js.Bytes())
			}
			var table bytes.Buffer
			if err := report.WriteTable(&table, rep); err != nil {
				t.Fatalf("WriteTable: %v", err)
			}
			if got := report.ExitCode(rep); got != c.exit {
				t.Errorf("ExitCode = %d, want %d", got, c.exit)
			}
			if c.want == 0 {
				if !strings.Contains(table.String(), "findings: none listed") {
					t.Errorf("table should say that nothing is listed:\n%s", table.String())
				}
				return
			}
			for _, must := range []string{
				"PROVASET-TEST-0100", "potential", "remote_banner", "1.18.0", "1.20.1",
				`evidence: probe.p1.header.Server = "nginx/1.18.0 (Ubuntu)"`,
				"potential 1,",
			} {
				if !strings.Contains(table.String(), must) {
					t.Errorf("table lacks %q:\n%s", must, table.String())
				}
			}
			if !strings.Contains(js.String(), `"verdict": "potential"`) || !strings.Contains(js.String(), `"confidence": "remote_banner"`) {
				t.Errorf("JSON lacks the probe verdict and confidence:\n%s", js.String())
			}
		})
	}
}
