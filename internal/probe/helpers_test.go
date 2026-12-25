package probe

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"provaset/internal/model"
	"provaset/schema"
)

// dotted is the comparator the tests inject: dotted decimal versions under
// the generic scheme. The package under test never imports vercmp.
func dotted(scheme, a, b string) (int, error) {
	if scheme != model.SchemeGeneric {
		return 0, fmt.Errorf("unknown scheme %q", scheme)
	}
	pa, err := dottedParts(a)
	if err != nil {
		return 0, err
	}
	pb, err := dottedParts(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		switch {
		case x < y:
			return -1, nil
		case x > y:
			return 1, nil
		}
	}
	return 0, nil
}

func dottedParts(v string) ([]int, error) {
	if v == "" {
		return nil, fmt.Errorf("empty version")
	}
	var out []int
	for _, part := range strings.Split(v, ".") {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid version %q", v)
		}
		out = append(out, n)
	}
	return out, nil
}

// specProbe is the probe of SPEC section 6: Server "^nginx/([0-9.]+)",
// affected from 0.6.18 up to and excluding 1.20.1.
func specProbe() model.Probe {
	return model.Probe{
		ID:       "p1",
		Protocol: "http",
		Request:  model.ProbeRequest{Method: "GET", Path: "/"},
		Match:    model.ProbeMatch{Header: "Server", Regex: "^nginx/([0-9.]+)", VersionGroup: 1},
		Affected: &model.ProbeAffected{Scheme: model.SchemeGeneric, Introduced: "0.6.18", Fixed: "1.20.1"},
		Result:   model.VerdictPotential,
	}
}

// detWith returns a synthetic detection that carries the given probes.
func detWith(probes ...model.Probe) *model.Detection {
	cvss := 7.5
	return &model.Detection{
		SchemaVersion: model.SchemaVersion,
		ID:            "PROVASET-TEST-0100",
		Title:         "Synthetic fixture: example server banner",
		Summary:       "Synthetic fixture.",
		Severity: model.Severity{
			Label:  model.LevelHigh,
			CVSSv3: &cvss,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		},
		KEV:        true,
		References: []model.Reference{{URL: "https://example.com/advisory", Kind: model.RefAdvisory}},
		Validation: model.Validation{Tier: model.TierT3},
		Probes:     probes,
	}
}

// seen is what a test server recorded about one request.
type seen struct {
	Method, Path, Query, Host, UserAgent string
	Header                               http.Header
	BodyLen                              int
	ContentLength                        int64
}

// recorder is a test server that records every request and answers with a
// handler.
type recorder struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []seen
}

func (r *recorder) requests() []seen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]seen(nil), r.reqs...)
}

func (r *recorder) count() int { return len(r.requests()) }

func (r *recorder) record(req *http.Request) {
	buf := make([]byte, 4096)
	n, _ := req.Body.Read(buf)
	r.mu.Lock()
	r.reqs = append(r.reqs, seen{
		Method: req.Method, Path: req.URL.EscapedPath(), Query: req.URL.RawQuery, Host: req.Host,
		UserAgent: req.Header.Get("User-Agent"), Header: req.Header.Clone(),
		BodyLen: n, ContentLength: req.ContentLength,
	})
	r.mu.Unlock()
}

func newRecorder(t *testing.T, tlsServer bool, h http.HandlerFunc) *recorder {
	t.Helper()
	r := &recorder{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.record(req)
		h(w, req)
	})
	r.Server = httptest.NewUnstartedServer(handler)
	// Refused handshakes and aborted bodies are expected in these tests.
	r.Server.Config.ErrorLog = log.New(io.Discard, "", 0)
	if tlsServer {
		r.Server.StartTLS()
	} else {
		r.Server.Start()
	}
	t.Cleanup(r.Server.Close)
	return r
}

// banner answers every request with one Server header.
func banner(value string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", value)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok\n")
	}
}

// evidence returns the value stored under one evidence path.
func evidence(t *testing.T, f model.Finding, path string) any {
	t.Helper()
	for _, e := range f.Evidence {
		if e.Path == path {
			return e.Value
		}
	}
	t.Fatalf("finding has no evidence %q: %+v", path, f.Evidence)
	return nil
}

// checkFinding asserts the fixed properties of every probe finding and that
// it validates against the finding definition of the report schema.
func checkFinding(t *testing.T, det *model.Detection, f model.Finding) {
	t.Helper()
	if f.ID != det.ID || f.Title != det.Title {
		t.Errorf("finding id and title = %q, %q; want those of the detection", f.ID, f.Title)
	}
	if f.Verdict != model.VerdictPotential {
		t.Errorf("verdict = %q, want potential", f.Verdict)
	}
	if f.Basis != model.BasisRemoteBanner {
		t.Errorf("basis = %q, want remote_banner", f.Basis)
	}
	if f.Confidence != model.ConfidenceRemoteBanner {
		t.Errorf("confidence = %q, want remote_banner", f.Confidence)
	}
	if f.Priority != det.Severity.Label || f.Severity.Label != det.Severity.Label {
		t.Errorf("priority %q and severity %q must equal the vendor severity %q", f.Priority, f.Severity.Label, det.Severity.Label)
	}
	if f.Lowering != "" || f.MatchedRow != nil || len(f.MissingFacts) != 0 {
		t.Errorf("a probe finding has no lowering, row or missing facts: %+v", f)
	}
	if len(f.Notes) == 0 || f.Notes[0] != noteBanner {
		t.Errorf("first note must be the banner caveat, got %q", f.Notes)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.FindingRef, raw); err != nil {
		t.Errorf("finding does not validate against the report schema: %v\n%s", err, raw)
	}
}
