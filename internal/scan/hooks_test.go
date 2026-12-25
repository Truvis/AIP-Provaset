package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"provaset/internal/model"
	"provaset/internal/probe"
)

// recorder keeps what OnResult was called with, by target.
type recorder struct {
	mu  sync.Mutex
	got map[string][]string
	all map[string]Result
}

func (r *recorder) set(o *Options) {
	r.got, r.all = map[string][]string{}, map[string]Result{}
	o.OnResult = func(target string, res Result) {
		r.mu.Lock()
		defer r.mu.Unlock()
		s := res.DetectionID[len("PROVASET-TEST-"):] + "=" + res.Reason
		if res.Finding != nil {
			s += string(res.Finding.Verdict)
		}
		if (res.Finding == nil) == (res.Reason == "") || res.Finding != nil && res.Finding.ID != res.DetectionID {
			s += " INCONSISTENT"
		}
		r.got[target] = append(r.got[target], s)
		r.all[target+" "+res.DetectionID] = res
	}
}

func (r *recorder) check(t *testing.T, target, want string) {
	t.Helper()
	if got := strings.Join(r.got[target], ", "); got != want {
		t.Errorf("%s:\ngot  %s\nwant %s", target, got, want)
	}
}

func TestOnResultOfHosts(t *testing.T) {
	set := contentSet(t,
		detection(t, "PROVASET-TEST-0001"),
		detection(t, "PROVASET-TEST-0002", forPackage("absent")),
		detection(t, "PROVASET-TEST-0003", withKV("/etc/demo.conf", "equals")),
		detection(t, "PROVASET-TEST-0004"))
	broken := *set.Detections[3] // the way no lint would let through
	broken.Exposure = &model.Condition{Expr: "nosuch == 1"}
	set.Detections[3] = &broken
	host := func(demo string) *fakeHost {
		return &fakeHost{files: map[string]string{"etc/os-release": debian12, statusFile: dpkg([3]string{"demo", demo, ""})}}
	}
	l := &lab{hosts: map[string]*fakeHost{
		"ssh://u@old": host("1.0-1"), "ssh://u@fixed": host("2.0-1"),
		"ssh://u@gone":  {openErr: errors.New("connection refused")},
		"ssh://u@blind": {files: map[string]string{"etc/hostname": "x"}},
	}}
	var r recorder
	rep := run(t, set, l, []string{"ssh://u@old", "ssh://u@fixed", "ssh://u@gone", "ssh://u@blind"}, r.set)

	bad := ""
	for _, tr := range rep.Targets[:2] {
		if len(tr.DetectionsFailed) != 1 {
			t.Fatalf("the detection that must fail did not: %+v", tr.DetectionsFailed)
		}
		bad = tr.DetectionsFailed[0].Reason
	}
	r.check(t, "ssh://u@old", "0001=exposed, 0002=not_applicable, 0003=affected_not_exposed, 0004="+bad)
	r.check(t, "ssh://u@fixed", "0001=not_affected, 0002=not_applicable, 0003=not_affected, 0004="+bad)
	// Nothing is said about a machine that could not be scanned.
	r.check(t, "ssh://u@gone", "")
	r.check(t, "ssh://u@blind", "")
	if f := r.all["ssh://u@fixed PROVASET-TEST-0001"].Finding; f == nil || f.InstalledVersion != "2.0-1" || f.MatchedRow == nil {
		t.Errorf("a result that is not listed must still have its version and row: %+v", f)
	}
	for _, tr := range rep.Targets {
		if n := tr.DetectionsEvaluated + len(tr.DetectionsFailed); tr.Error == "" && len(r.got[tr.Target]) != n {
			t.Errorf("%s: %d results for %d detections", tr.Target, len(r.got[tr.Target]), n)
		}
	}
}

func TestOnResultOfWebTargets(t *testing.T) {
	var requests atomic.Int64
	server := func(h http.Handler) string {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	old, fixed := server(demoServer("1.5", &requests)), server(demoServer("2.1", &requests))
	silent := server(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	odd := server(demoServer("1..5", &requests))
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"), detection(t, "PROVASET-TEST-0002", withProbe("/")))
	var r recorder
	rep := run(t, set, &lab{}, []string{old, fixed, silent, odd, gone.URL}, r.set)
	r.check(t, old, "0001=no probe for a web address, 0002=potential")
	r.check(t, fixed, "0001=no probe for a web address, 0002=not_affected")
	r.check(t, silent, "0001=no probe for a web address, 0002=the server shows no version")
	r.check(t, gone.URL, "")
	if got := r.got[odd]; len(got) != 2 || !strings.Contains(got[1], "could not be compared") {
		t.Errorf("a version that cannot be compared: %q", got)
	}
	f := r.all[fixed+" PROVASET-TEST-0002"].Finding
	if f == nil || f.Basis != model.BasisRemoteBanner || f.InstalledVersion != "2.1" || len(f.Evidence) != 4 || f.MissingFacts == nil {
		t.Errorf("the reading of a fixed server: %+v", f)
	}
	// The report stays as it was: a banner clears nothing there.
	if tr := rep.Targets[1]; len(tr.Findings) != 0 || tr.Counts.Total() != 0 || tr.DetectionsEvaluated != 1 {
		t.Errorf("the report of the fixed server changed: %+v", tr)
	}

	// A detection behind a server that stopped answering, and a finding next
	// to an error.
	raws := [][]byte{}
	for i := 1; i <= 4; i++ {
		raws = append(raws, detection(t, fmt.Sprintf("PROVASET-TEST-000%d", i), withProbe("/")))
	}
	hit := model.Finding{ID: "PROVASET-TEST-0001", Title: "x", Verdict: model.VerdictPotential, Basis: model.BasisRemoteBanner, Confidence: model.ConfidenceRemoteBanner,
		Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT3}
	lost := fmt.Errorf("probe p1: %w: timeout", probe.ErrUnreachable)
	run(t, contentSet(t, raws...), &lab{}, []string{"http://127.0.0.1:1"}, r.set, func(o *Options) {
		o.runProbes = func(_ context.Context, _ string, det *model.Detection, _ probe.Options) ([]model.Finding, error) {
			if det.ID == hit.ID {
				return []model.Finding{hit}, lost
			}
			return nil, lost
		}
	})
	r.check(t, "http://127.0.0.1:1", "0001=potential, 0002="+lost.Error()+", 0003=not run: the target stopped answering, 0004=not run: the target stopped answering")
}

// TestPanicInOnResult: the caller's mistake fails the target and not the
// process.
func TestPanicInOnResult(t *testing.T) {
	l := &lab{hosts: map[string]*fakeHost{"ssh://u@a": debianHost("1.0-1", nil)}}
	rep := run(t, contentSet(t, detection(t, "PROVASET-TEST-0001")), l, []string{"ssh://u@a"}, func(o *Options) {
		o.OnResult = func(string, Result) { panic("boom") }
	})
	if !strings.Contains(rep.Targets[0].Error, "boom") || len(rep.Targets[0].Findings) != 0 {
		t.Errorf("got %+v", rep.Targets[0])
	}
}

// TestHTTPClientSendsTheProbes: every connection of a probe, those of a
// redirect included, goes through the client of the caller.
func TestHTTPClientSendsTheProbes(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		demoServer("1.5", &requests).ServeHTTP(w, r)
	}))
	defer srv.Close()
	set := contentSet(t, detection(t, "PROVASET-TEST-0001", withProbe("/")))
	var dialled []string
	refuse := false
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		dialled = append(dialled, address)
		if refuse {
			return nil, errors.New("not in an allowed network")
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}}
	target := "http://scan-me.example:8080"
	rep := run(t, set, &lab{}, []string{target}, func(o *Options) { o.HTTPClient = client })
	if tr := rep.Targets[0]; tr.Error != "" || tr.Counts.Potential != 1 {
		t.Errorf("through the client: %+v", tr)
	}
	if !slices.Equal(dialled, []string{"scan-me.example:8080", "scan-me.example:8080"}) {
		t.Errorf("dialled %q", dialled)
	}
	refuse = true
	rep = run(t, set, &lab{}, []string{srv.URL}, func(o *Options) { o.HTTPClient = client })
	if tr := rep.Targets[0]; !strings.Contains(tr.Error, "not in an allowed network") || len(tr.Findings) != 0 {
		t.Errorf("a refused address: %+v", tr)
	}
	if _, err := Run(context.Background(), set, []string{srv.URL}, Options{HTTPClient: client, ProbeInsecureTLS: true}); err == nil {
		t.Error("a client of the caller and the lab option for the built-in one were accepted together")
	}
}

// TestOnResultWithRows: the last word about a CVE is what the report says, and
// the version data answers for those that the report does not list.
func TestOnResultWithRows(t *testing.T) {
	set := withRows(t, contentSet(t,
		detection(t, "CVE-2099-0001", withKV("/etc/demo.conf", "space")), // not exposed by its setting, and another package has the flaw
		detection(t, "CVE-2099-0002", func(doc map[string]any) { // only for Debian 13
			doc["applicability"].(map[string]any)["rows"].([]any)[0].(map[string]any)["release"] = "13"
			for _, tc := range doc["tests"].([]any) {
				tc.(map[string]any)["facts"].(map[string]any)["os"].(map[string]any)["version_id"] = "13"
			}
		})), nil, map[string][]string{ // nobody says anything about Debian 12
		"debian 12": {`{"package":"bundler","unfixed":["2099-0001"]}`, `{"package":"demo","fixed":{"0.9-1":["2099-0003"],"2.0-1":["2099-0004"]}}`}})
	h := hostWith(debian12, [3]string{"demo", "1.0-1", ""}, [3]string{"bundler", "1.0-1", ""})
	h.files["etc/demo.conf"] = "Mode closed\n"
	var got []string
	var about *RowAnswers
	tr := scanOne(t, set, h, func(o *Options) {
		o.OnResult = func(_ string, r Result) {
			if r.Finding == nil {
				got = append(got, r.DetectionID+": "+r.Reason)
				return
			}
			got = append(got, fmt.Sprintf("%s: %s %s", r.DetectionID, r.Finding.Kind, r.Finding.Verdict))
		}
		o.OnRows = func(_ string, a *RowAnswers) { about = a }
	})
	want := []string{"CVE-2099-0001: rows exposed", "CVE-2099-0002: " + reasonNoStatement, "CVE-2099-0004: rows exposed"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if len(tr.Findings) != 2 {
		t.Errorf("the report lists %d findings", len(tr.Findings))
	}
	if about == nil {
		t.Fatal("nobody can ask about the other CVEs")
	}
	if f := about.About("CVE-2099-0003", "demo").Finding; f == nil || f.Verdict != model.VerdictNotAffected {
		t.Errorf("a CVE that is fixed: %+v", f)
	}
	// Without version data there is nothing to ask.
	about = nil
	scanOne(t, contentSet(t, detection(t, "CVE-2099-0001")), h, func(o *Options) { o.OnRows = func(_ string, a *RowAnswers) { about = a } })
	if about != nil {
		t.Error("answers without version data")
	}
}
