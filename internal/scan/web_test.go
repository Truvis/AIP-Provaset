package scan

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"provaset/internal/model"
	"provaset/internal/probe"
	"provaset/internal/report"
)

func demoServer(version string, requests *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Server", "demo/"+version)
	})
}

func TestWebTargets(t *testing.T) {
	var requests atomic.Int64
	old := httptest.NewServer(demoServer("1.5", &requests))
	defer old.Close()
	fixed := httptest.NewServer(demoServer("2.1", &requests))
	defer fixed.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	set := contentSet(t,
		detection(t, "PROVASET-TEST-0001"),
		detection(t, "PROVASET-TEST-0002", withProbe("/"), unreviewed),
		detection(t, "PROVASET-TEST-0003", withProbe("/status")))
	rep := run(t, set, &lab{}, []string{old.URL, fixed.URL, gone.URL})

	tr := rep.Targets[0]
	if tr.Error != "" || tr.Transport != model.TransportHTTP || tr.DetectionsEvaluated != 2 || tr.DetectionsWithoutProbe != 1 || tr.Counts.Potential != 2 {
		t.Errorf("old server: %+v", tr)
	}
	f := findingOf(tr, "PROVASET-TEST-0002")
	if f == nil || f.Verdict != model.VerdictPotential || f.Confidence != model.ConfidenceRemoteBanner || f.InstalledVersion != "1.5" || f.Reviewed {
		t.Errorf("finding %+v", f)
	}
	if f := findingOf(tr, "PROVASET-TEST-0003"); f == nil || !f.Reviewed {
		t.Errorf("a probe finding of a reviewed detection is not marked as reviewed: %+v", f)
	}
	if tr := rep.Targets[1]; tr.Error != "" || len(tr.Findings) != 0 || tr.Counts.Total() != 0 || tr.DetectionsEvaluated != 2 {
		t.Errorf("fixed server: %+v", tr)
	}
	if tr := rep.Targets[2]; !strings.Contains(tr.Error, "did not answer") {
		t.Errorf("server that is gone: %+v", tr)
	}
	if n := requests.Load(); n != 4 {
		t.Errorf("%d requests, want 4: two probes on two servers", n)
	}
	if code := report.ExitCode(rep); code != model.ExitFindings {
		t.Errorf("exit code %d", code)
	}

	// Content without probes checks nothing on a web target. That is not a
	// clean result, and nothing is sent.
	rep = run(t, contentSet(t, detection(t, "PROVASET-TEST-0001")), &lab{}, []string{old.URL})
	if tr := rep.Targets[0]; !strings.Contains(tr.Error, "nothing was checked") {
		t.Errorf("content without probes: %+v", tr)
	}
	if code := report.ExitCode(rep); code != model.ExitError {
		t.Errorf("exit code %d, want %d", code, model.ExitError)
	}
	if requests.Load() != 4 {
		t.Error("a request was sent without a probe")
	}
}

func TestWebInsecureTLS(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewTLSServer(demoServer("1.5", &requests))
	defer srv.Close()
	srv.Config.ErrorLog = nil
	set := contentSet(t, detection(t, "PROVASET-TEST-0001", withProbe("/")), detection(t, "PROVASET-TEST-0002", withProbe("/x")))

	rep := run(t, set, &lab{}, []string{srv.URL})
	if tr := rep.Targets[0]; !strings.Contains(tr.Error, "certificate") {
		t.Errorf("self-signed certificate: %+v", tr)
	}

	var warnings bytes.Buffer
	rep = run(t, set, &lab{}, []string{srv.URL}, func(o *Options) { o.ProbeInsecureTLS, o.Warn = true, &warnings })
	if tr := rep.Targets[0]; tr.Error != "" || tr.Counts.Potential != 2 {
		t.Errorf("with the lab option: %+v", tr)
	}
	if n := strings.Count(warnings.String(), "\n"); n != 1 || !strings.Contains(warnings.String(), "not verified") {
		t.Errorf("want one warning line, got %q", warnings.String())
	}
	// No https target, no warning.
	warnings.Reset()
	plain := httptest.NewServer(demoServer("1.5", &requests))
	defer plain.Close()
	run(t, set, &lab{}, []string{plain.URL}, func(o *Options) { o.ProbeInsecureTLS, o.Warn = true, &warnings })
	if warnings.Len() != 0 {
		t.Errorf("warning without an https target: %q", warnings.String())
	}
}

// How the scan reacts to a target that stops answering, to a detection that
// cannot decide and to a panic.
func TestWebFailures(t *testing.T) {
	var raws [][]byte
	for i := 1; i <= 5; i++ {
		raws = append(raws, detection(t, fmt.Sprintf("PROVASET-TEST-000%d", i), withProbe("/")))
	}
	set := contentSet(t, raws...)
	unreachable := fmt.Errorf("probe p1: %w: timeout", probe.ErrUnreachable)
	hit := []model.Finding{{ID: "PROVASET-TEST-0001", Title: "x", Verdict: model.VerdictPotential, Basis: model.BasisRemoteBanner,
		Confidence: model.ConfidenceRemoteBanner, Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT3}}
	type answer struct {
		f     []model.Finding
		err   error
		panic bool
	}
	cases := []struct {
		name                 string
		answers              []answer // by detection. Missing ones answer with nothing
		calls, evald, failed int
		findings             int
		err                  string
	}{
		{"never answers: one try is enough", []answer{{err: unreachable}}, 1, 0, 0, 0, "did not answer"},
		{"one slow page", []answer{{}, {err: unreachable}, {}}, 5, 4, 1, 0, ""},
		{"stops answering: two tries, then no more", []answer{{f: hit}, {err: unreachable}, {err: unreachable}}, 3, 1, 4, 1, ""},
		{"a finding next to an error", []answer{{f: hit, err: unreachable}, {}, {}, {}, {}}, 5, 4, 1, 1, ""},
		{"cannot decide", []answer{{err: probe.ErrInconclusive}}, 5, 4, 1, 0, ""},
		{"panic", []answer{{panic: true}}, 5, 4, 1, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			rep := run(t, set, &lab{}, []string{"http://127.0.0.1:1"}, func(o *Options) {
				o.runProbes = func(_ context.Context, _ string, det *model.Detection, _ probe.Options) ([]model.Finding, error) {
					calls++
					n := int(det.ID[len(det.ID)-1] - '1')
					if n >= len(c.answers) {
						return nil, nil
					}
					if c.answers[n].panic {
						panic("boom")
					}
					return c.answers[n].f, c.answers[n].err
				}
			})
			tr := rep.Targets[0]
			if calls != c.calls || tr.DetectionsEvaluated != c.evald || len(tr.DetectionsFailed) != c.failed || len(tr.Findings) != c.findings {
				t.Errorf("%d calls, %d evaluated, %d failed, %d findings, want %d, %d, %d, %d", calls, tr.DetectionsEvaluated,
					len(tr.DetectionsFailed), len(tr.Findings), c.calls, c.evald, c.failed, c.findings)
			}
			if (c.err == "") != (tr.Error == "") || !strings.Contains(tr.Error, c.err) {
				t.Errorf("error %q, want %q", tr.Error, c.err)
			}
		})
	}
}
