package probe

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"provaset/internal/model"
)

// Ask must tell a fixed version from a banner that says nothing. Only a
// version that was read and is outside the range counts as Outside.
func TestAskTellsWhyThereIsNoFinding(t *testing.T) {
	headers := func(h http.Header) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			for k, vs := range h {
				w.Header()[k] = vs
			}
		}
	}
	second := func(edit func(*model.Probe)) []model.Probe {
		p := specProbe()
		p.ID = "p2"
		p.Request.Path = "/other"
		if edit != nil {
			edit(&p)
		}
		return []model.Probe{specProbe(), p}
	}
	one := []model.Probe{specProbe()}
	for _, c := range []struct {
		name     string
		probes   []model.Probe
		handler  http.HandlerFunc
		findings int
		version  string // of Outside, "" means nil
		err      error
	}{
		{"affected", one, banner("nginx/1.18.0"), 1, "", nil},
		{"fixed", one, banner("nginx/1.20.1"), 0, "1.20.1", nil},
		{"older than the flaw", one, banner("nginx/0.6.17"), 0, "0.6.17", nil},
		{"no header", one, headers(nil), 0, "", nil},
		{"version hidden", one, banner("nginx"), 0, "", nil},
		{"another product", one, banner("Apache/2.4.57"), 0, "", nil},
		{"version that cannot be compared", one, banner("nginx/1..2"), 0, "", ErrInconclusive},
		{"header twice, one fixed and one affected", one, headers(http.Header{"Server": {"nginx/1.25.0", "nginx/1.18.0"}}), 1, "", nil},
		{"header twice, one fixed and one not readable", one, headers(http.Header{"Server": {"nginx/1.25.0", "nginx/1..2"}}), 0, "", ErrInconclusive},
		{"two probes, both fixed", second(nil), banner("nginx/1.25.0"), 0, "1.25.0", nil},
		{"two probes, one sees nothing", second(func(p *model.Probe) { p.Match.Header = "X-Powered-By" }), banner("nginx/1.25.0"), 0, "", nil},
		{"two probes, one affected", second(func(p *model.Probe) { p.Affected = &model.ProbeAffected{Scheme: "generic", Fixed: "2.0"} }), banner("nginx/1.25.0"), 1, "", nil},
		{"a probe without a range has no version that is outside", []model.Probe{func() model.Probe { p := specProbe(); p.Affected = nil; return p }()}, banner("Apache"), 0, "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := newRecorder(t, false, c.handler)
			a, err := Ask(context.Background(), srv.URL, detWith(c.probes...), Options{Compare: dotted})
			if !errors.Is(err, c.err) {
				t.Fatalf("error %v, want %v", err, c.err)
			}
			if a.Findings == nil || len(a.Findings) != c.findings {
				t.Errorf("findings %+v, want %d", a.Findings, c.findings)
			}
			if (a.Outside != nil) != (c.version != "") {
				t.Fatalf("outside %+v, want version %q", a.Outside, c.version)
			}
			if a.Outside == nil {
				return
			}
			if a.Outside.Version != c.version {
				t.Errorf("version %q, want %q", a.Outside.Version, c.version)
			}
			if got := evidence(t, model.Finding{Evidence: a.Outside.Evidence}, "probe.p1.header.Server"); got != "nginx/"+c.version {
				t.Errorf("evidence %q", got)
			}
			if want := 4 * len(c.probes); len(a.Outside.Evidence) != want {
				t.Errorf("%d facts of evidence, want %d", len(a.Outside.Evidence), want)
			}
		})
	}

	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	if a, err := Ask(context.Background(), gone.URL, detWith(specProbe()), Options{Compare: dotted}); a.Outside != nil || !errors.Is(err, ErrUnreachable) {
		t.Errorf("a server that is gone: %+v %v", a, err)
	}
}
