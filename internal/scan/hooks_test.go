package scan

import (
	"context"
	"encoding/json"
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
	"time"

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
		o.runProbes = func(_ context.Context, _ string, det *model.Detection, _ probe.Options) (probe.Answer, error) {
			if det.ID == hit.ID {
				return probe.Answer{Findings: []model.Finding{hit}}, lost
			}
			return probe.Answer{}, lost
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

// What a caller that follows findings hears about version rows: every CVE
// that the target has, and what became of those that it had.
func TestOnResultOfRows(t *testing.T) {
	const own, broken = "CVE-2099-0001", "CVE-2099-0002"
	set := contentSet(t, detection(t, own, withKV("/etc/demo.conf", "space")), detection(t, broken))
	bad := *set.Detections[1]
	bad.Exposure = &model.Condition{Expr: "nosuch == 1"}
	set.Detections[1] = &bad
	set.Skipped = []model.SkippedDetection{{ID: "CVE-2099-0030", Reason: "wrong digest"}}
	idx := &model.Index{Platforms: []model.PlatformSupport{{Distro: "debian", Release: "12", EndOfSupport: "2020-01-01", URL: "https://example.org/"}}}
	withRows(t, set, idx, map[string][]string{"debian 12": {
		`{"package":"demo","unfixed":["2099-0001","2099-0002"]}`,
		`{"package":"lib","fixed":{"0.9-1":["2099-0010"],"2.0-1":["2099-0011"]},"undetermined":["2099-0012"]}`,
	}})
	host := hostWith(debian12, [3]string{"demo", "1.0-1", ""}, [3]string{"liblib1", "1.0-1", "lib"})
	var r recorder
	facts := 0
	earlier := func(id string, packages ...string) Earlier {
		return Earlier{ID: id, Distro: "debian", Release: "12", Packages: packages}
	}
	tr := scanOne(t, set, host, func(o *Options) {
		r.set(o)
		o.OnResult = func(_ string, res Result) {
			s := strings.TrimPrefix(res.DetectionID, "CVE-2099-")
			switch f := res.Finding; {
			case f != nil && res.Reason == "" && !res.Gone:
				s += "=" + string(f.Verdict) + "/" + string(f.Kind)
			case f == nil && res.Reason != "" && res.Gone:
				s += "=gone"
			case f == nil && res.Reason != "":
				s += "=open"
			default:
				s += "=INCONSISTENT"
			}
			r.got[""] = append(r.got[""], s)
			r.all[res.DetectionID] = res
		}
		o.OnFacts = func(_ string, f *model.Facts) { facts = len(f.Pkg) }
		o.Earlier = func(string) []Earlier {
			return []Earlier{earlier("CVE-2099-0011", "lib"), earlier("CVE-2099-0010", "lib"), earlier("CVE-2099-0040", "gone"),
				earlier("CVE-2099-0050", "lib"), earlier("CVE-2099-0030", "lib"), earlier("CHK-2026-0001"), earlier(own, "demo"), earlier(model.PlatformEOLID)}
		}
	})
	want := "0001=affected_not_exposed/detection 0002=exposed/rows 0011=exposed/rows 0012=version_unknown/rows PLATFORM-EOL=exposed/platform " +
		"CHK-2026-0001=gone 0010=not_affected/rows 0030=open 0040=not_applicable/rows 0050=gone"
	if got := strings.Join(r.got[""], " "); got != want {
		t.Errorf("\ngot  %s\nwant %s", got, want)
	}
	if facts != 2 {
		t.Errorf("OnFacts was called with %d packages", facts)
	}
	if len(tr.DetectionsFailed) != 1 {
		t.Errorf("failed: %+v", tr.DetectionsFailed)
	}
	if f := r.all["CVE-2099-0010"].Finding; f.InstalledVersion != "1.0-1" || f.MatchedRow == nil || f.MatchedRow.Fixed != "0.9-1" {
		t.Errorf("why it is fixed: %+v", f)
	}
	if f := r.all["CVE-2099-0012"].Finding; f.Origin == nil || f.Origin.Row == nil || f.Origin.Row.Package != "lib" || f.MatchedRow != nil {
		t.Errorf("the package of an open question: %+v", f.Origin)
	}
	// The report has the same findings as the caller hears of.
	listed := 0
	for _, x := range r.all {
		if x.Finding != nil && x.Finding.Verdict.Listed() {
			listed++
		}
	}
	if listed != len(tr.Findings) {
		t.Errorf("%d listed results and %d findings in the report", listed, len(tr.Findings))
	}

	// The release is left behind, and nothing is known about the new one.
	r.got[""] = nil
	next := hostWith("ID=debian\nVERSION_ID=\"13\"\n", [3]string{"liblib1", "3.0-1", "lib"})
	scanOne(t, set, next, func(o *Options) {
		o.OnResult = func(_ string, res Result) { r.all[res.DetectionID] = res }
		o.Earlier = func(string) []Earlier {
			return []Earlier{earlier("CVE-2099-0011", "lib"), earlier(model.PlatformEOLID)}
		}
	})
	if x := r.all["CVE-2099-0011"]; x.Finding != nil || x.Gone || !strings.Contains(x.Reason, "no version data for debian 13") {
		t.Errorf("a release without data: %+v", x)
	}
	if x := r.all[model.PlatformEOLID]; x.Finding == nil || x.Finding.Verdict != model.VerdictNotAffected {
		t.Errorf("a release that was left behind: %+v", x)
	}
}

// A CVE that a detection answers for under an alias has one answer, also for a
// caller that knows it from the version rows. And what the index takes back is
// no detection that could not be loaded.
func TestEarlierFindingsOfAnAlias(t *testing.T) {
	const id, alias = "CVE-2099-0001", "CVE-2099-0002"
	check := detection(t, id, withKV("/etc/demo.conf", "space"), func(doc map[string]any) { doc["aliases"] = []string{alias} })
	elsewhere := detection(t, "CVE-2099-0005", func(doc map[string]any) {
		doc["applicability"].(map[string]any)["rows"].([]any)[0].(map[string]any)["release"] = "13"
		for _, tc := range doc["tests"].([]any) {
			tc.(map[string]any)["facts"].(map[string]any)["os"].(map[string]any)["version_id"] = "13"
		}
	})
	files := map[string][]string{"debian 13": {`{"package":"demo","unfixed":["2099-0005"]}`}, "debian 12": {`{"package":"bundler","fixed":{"2.0-1":["2099-0002"]}}`, `{"package":"demo","fixed":{"2.0-1":["2099-0001","2099-0002"]}}`}}
	demo := [3]string{"demo", "1.0-1", ""}
	back := func(idx *model.Index) *model.Index { idx.Revoked = []string{id}; return idx }
	for _, c := range []struct {
		name    string
		dets    [][]byte
		idx     *model.Index
		pkgs    [][3]string
		earlier []Earlier
		want    string
	}{
		{"the rows had it before the detection came", [][]byte{check}, nil, [][3]string{demo}, []Earlier{{ID: alias, Packages: []string{"demo"}}},
			id + "=affected_not_exposed, " + alias + "=gone: the detection CVE-2099-0001 answers for this CVE"},
		{"it was about another package, which has the fix", [][]byte{check}, nil, [][3]string{demo, {"bundler", "2.0-1", ""}}, []Earlier{{ID: alias, Packages: []string{"bundler"}}},
			id + "=affected_not_exposed, " + alias + "=not_affected"},
		{"which is gone", [][]byte{check}, nil, [][3]string{demo}, []Earlier{{ID: alias, Packages: []string{"bundler"}}}, id + "=affected_not_exposed, " + alias + "=not_applicable"},
		{"which has the flaw", [][]byte{check}, nil, [][3]string{demo, {"bundler", "1.0-1", ""}}, []Earlier{{ID: alias, Packages: []string{"demo"}}}, id + "=affected_not_exposed, " + alias + "=exposed"},
		{"the detection is revoked", nil, back(&model.Index{}), [][3]string{demo}, []Earlier{{ID: id, Packages: []string{"demo"}}, {ID: alias, Packages: []string{"demo"}}}, id + "=exposed, " + alias + "=exposed"},
		{"and the update is there", nil, back(&model.Index{}), [][3]string{{"demo", "2.0-1", ""}}, []Earlier{{ID: id, Packages: []string{"demo"}}}, id + "=not_affected"},
		{"the id is withdrawn", nil, back(&model.Index{Withdrawn: []model.Withdrawn{{ID: id, Reason: "rejected"}}}), [][3]string{demo}, []Earlier{{ID: id, Packages: []string{"demo"}}},
			alias + "=exposed, " + id + "=gone: the content takes back everything about this CVE"},
		// The detection has no row for the release, and its feed is silent too.
		{"a detection without an answer, and a finding of a detection", [][]byte{elsewhere}, nil, [][3]string{demo}, []Earlier{{ID: "CVE-2099-0005", Packages: []string{"demo"}}},
			"CVE-2099-0005=gone: neither the detection nor the feed has a row for this release, " + id + "=exposed, " + alias + "=exposed"},
		{"a detection without an answer, and a finding of version data", [][]byte{elsewhere}, nil, [][3]string{demo}, []Earlier{{ID: "CVE-2099-0005", Packages: []string{"demo"}, Feed: true}},
			"CVE-2099-0005=open: the feed for debian 12 says nothing about this CVE and demo any more, and other version data still has the CVE, " + id + "=exposed, " + alias + "=exposed"},
	} {
		h := hostWith(debian12, c.pkgs...)
		h.files["etc/demo.conf"] = "Mode closed\n"
		set := withRows(t, contentSet(t, c.dets...), c.idx, files)
		if c.idx != nil { // as the loader does it
			c.idx.ExpiresAt = rowsTime.AddDate(10, 0, 0)
			set.Index = c.idx
			set.Skipped = append(set.Skipped, model.SkippedDetection{ID: id, Reason: "revoked by the index"})
		}
		for i := range c.earlier {
			c.earlier[i].Distro, c.earlier[i].Release = "debian", "12"
		}
		var got []string
		scanOne(t, set, h, func(o *Options) {
			o.Earlier = func(string) []Earlier { return c.earlier }
			o.OnResult = func(_ string, r Result) {
				s := r.DetectionID + "="
				switch {
				case r.Finding != nil:
					s += string(r.Finding.Verdict)
				case r.Gone:
					s += "gone: " + r.Reason
				default:
					s += "open: " + r.Reason
				}
				got = append(got, s)
			}
		})
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s:\ngot  %s\nwant %s", c.name, strings.Join(got, ", "), c.want)
		}
	}
}

// TestTimesAndMore: the caller gets the time of each detection, and the facts that it
// wants besides. Neither changes what the report says.
func TestTimesAndMore(t *testing.T) {
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"), detection(t, "PROVASET-TEST-0002", forPackage("absent")))
	files := map[string]string{"etc/os-release": debian12, statusFile: dpkg([3]string{"demo", "1.0-1", ""})}
	open := map[string]string{"etc/os-release": debian12, statusFile: files[statusFile], "proc/net/tcp": "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0 0 1\n", "proc/net/udp": "  sl\n"}
	l := &lab{hosts: map[string]*fakeHost{
		"ssh://u@ports": {files: open}, "ssh://u@none": {files: files}, "ssh://u@gone": {openErr: errors.New("connection refused")}, "rootfs:/x": {files: files, offline: true},
	}}
	targets := []string{"ssh://u@ports", "ssh://u@none", "ssh://u@gone", "rootfs:/x"}
	var mu sync.Mutex
	took, facts := map[string]map[string]time.Duration{}, map[string]*model.Facts{}
	plain := run(t, set, l, targets, func(o *Options) { o.OnFacts = func(string, *model.Facts) {} })
	rep := run(t, set, l, targets, func(o *Options) {
		o.Also = []model.FactRequest{{Fact: model.FactListeners}}
		o.OnTimes = func(target string, times map[string]time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			took[target] = times
		}
		o.OnFacts = func(target string, f *model.Facts) { mu.Lock(); defer mu.Unlock(); facts[target] = f }
	})
	for i := range plain.Targets {
		if s := plain.Targets[i].FactsSummary; s != nil {
			s.CollectedAt, rep.Targets[i].FactsSummary.CollectedAt = time.Time{}, time.Time{}
		}
		if sum := rep.Targets[i].FactsSummary; sum != nil { // what was read is said
			sum.Facts = slices.DeleteFunc(sum.Facts, func(s string) bool { return s == model.FactListeners })
		}
		a, _ := json.Marshal(plain.Targets[i])
		b, _ := json.Marshal(rep.Targets[i])
		if string(a) != string(b) {
			t.Errorf("the report is another one:\n%s\n%s", a, b)
		}
	}
	for _, target := range []string{targets[0], targets[1], targets[3]} {
		if len(took[target]) != 2 {
			t.Errorf("%s: %d times, want one for each detection", target, len(took[target]))
		}
	}
	if _, some := took[targets[2]]; some {
		t.Error("a machine that was not read has times")
	}
	if f := facts[targets[0]]; len(f.Listeners) != 1 || f.Listeners[0].Port != 22 {
		t.Errorf("the ports are %+v", f.Listeners)
	}
	for _, target := range []string{targets[1], targets[3]} {
		if f := facts[target]; f.Listeners != nil || f.IsUnknown(model.UnknownListeners) {
			t.Errorf("%s: what nobody needs is a gap now: %+v %+v", target, f.Listeners, f.Unknown)
		}
	}
}
