package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/report"
	"provaset/internal/spectest"
)

func debianHost(demo string, more map[string]string) *fakeHost {
	h := &fakeHost{files: map[string]string{
		"etc/os-release": debian12,
		statusFile:       dpkg([3]string{"base-files", "12.4", ""}, [3]string{"demo", demo, ""}),
	}}
	for k, v := range more {
		h.files[k] = v
	}
	return h
}

func run(t *testing.T, set *content.Set, l *lab, targets []string, edit ...func(*Options)) *model.Report {
	t.Helper()
	l.t = t
	opts := Options{openTransport: l.open}
	for _, e := range edit {
		e(&opts)
	}
	// The explanations have to agree with every scan of this package.
	var mu sync.Mutex
	var read []*model.Facts
	next := opts.OnFacts
	opts.OnFacts = func(target string, f *model.Facts) {
		mu.Lock()
		read = append(read, f)
		mu.Unlock()
		if next != nil {
			next(target, f)
		}
	}
	rep, err := Run(context.Background(), set, targets, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	checkReport(t, rep)
	for _, f := range read {
		agrees(t, set, f, rep.Strict)
	}
	return rep
}

func verdicts(tr model.TargetReport) map[string]model.Verdict {
	out := map[string]model.Verdict{}
	for _, f := range tr.Findings {
		out[f.ID] = f.Verdict
	}
	return out
}

func TestSampleContentLoads(t *testing.T) {
	set := samples(t)
	if len(set.Detections) < 7 || len(set.Skipped) != 0 { // samples fails when a file cannot be read
		t.Fatalf("%d sample detections load, %d skipped: %+v", len(set.Detections), len(set.Skipped), set.Skipped)
	}
}

// One target of each outcome, more targets than slots, and hosts that finish
// in another order than they were given in.
func TestRunManyTargets(t *testing.T) {
	set := contentSet(t,
		detection(t, "PROVASET-TEST-0001"),
		detection(t, "PROVASET-TEST-0002", withKV("/etc/demo.conf", "space"), unreviewed),
		detection(t, "PROVASET-TEST-0003", forPackage("other")))
	slow := debianHost("1.0-1", map[string]string{"etc/demo.conf": "Mode open\n"})
	slow.delay = 150 * time.Millisecond
	l := &lab{hosts: map[string]*fakeHost{
		"ssh://scan@slow":    slow,
		"ssh://scan@refused": {openErr: errors.New("ssh refused: connection refused")},
		"ssh://scan@panics":  {openPanic: "boom"},
		"ssh://scan@fixed":   debianHost("2.0-1", nil),
		"ssh://scan@closed":  debianHost("1.0-1", map[string]string{"etc/demo.conf": "Mode closed\n"}),
		"ssh://scan@empty":   {},
	}}
	for _, h := range l.hosts {
		h.delay += 30 * time.Millisecond // long enough to overlap without a limit
	}
	targets := []string{"ssh://scan@slow", "ssh://scan@refused", "ssh://scan@panics", "ssh://scan@fixed", "ssh://scan@closed", "ssh://scan@empty"}
	rep := run(t, set, l, targets, func(o *Options) { o.Concurrency = 2 })

	var got []string
	for _, tr := range rep.Targets {
		got = append(got, tr.Target)
	}
	if !reflect.DeepEqual(got, targets) {
		t.Errorf("target order %v, want %v", got, targets)
	}
	if l.max != 2 {
		t.Errorf("%d targets were open at the same time, want 2: the limit, and work in parallel up to it", l.max)
	}
	want := map[string]map[string]model.Verdict{
		"ssh://scan@slow":   {"PROVASET-TEST-0001": "exposed", "PROVASET-TEST-0002": "exposed"},
		"ssh://scan@fixed":  {},
		"ssh://scan@closed": {"PROVASET-TEST-0001": "exposed", "PROVASET-TEST-0002": "affected_not_exposed"},
	}
	wantErr := map[string]string{
		"ssh://scan@refused": "connection refused",
		"ssh://scan@panics":  "internal error while connecting: boom",
		"ssh://scan@empty":   "nothing on the target could be identified: os: ",
	}
	for _, tr := range rep.Targets {
		if w, ok := wantErr[tr.Target]; ok {
			if !strings.Contains(tr.Error, w) {
				t.Errorf("%s: error %q, want %q", tr.Target, tr.Error, w)
			}
			continue
		}
		if tr.Error != "" {
			t.Errorf("%s: %s", tr.Target, tr.Error)
		}
		if got := verdicts(tr); !reflect.DeepEqual(got, want[tr.Target]) {
			t.Errorf("%s: %v, want %v", tr.Target, got, want[tr.Target])
		}
		if tr.DetectionsEvaluated != 3 || tr.Counts.Total() != 3 || tr.Counts.NotApplicable != 1 {
			t.Errorf("%s: evaluated %d, counts %+v", tr.Target, tr.DetectionsEvaluated, tr.Counts)
		}
		if tr.Transport != model.TransportSSH || tr.ID == "" || tr.FactsSummary == nil || tr.FactsSummary.Packages != 2 {
			t.Errorf("%s: transport %q, id %q, summary %+v", tr.Target, tr.Transport, tr.ID, tr.FactsSummary)
		}
	}
	if rep.Summary.Targets != 6 || rep.Summary.TargetsFailed != 3 || rep.Summary.Counts.Exposed != 3 {
		t.Errorf("summary %+v", rep.Summary)
	}
	// Findings win over failed targets in the exit code.
	if code := report.ExitCode(rep); code != model.ExitFindings {
		t.Errorf("exit code %d, want %d", code, model.ExitFindings)
	}
	if f := findingOf(rep.Targets[0], "PROVASET-TEST-0001"); f == nil || !f.Reviewed {
		t.Errorf("a finding of a reviewed detection is not marked as reviewed: %+v", f)
	}
	if f := findingOf(rep.Targets[0], "PROVASET-TEST-0002"); f == nil || f.Reviewed {
		t.Errorf("a finding of an unreviewed detection is marked as reviewed: %+v", f)
	}
	for name, h := range l.hosts {
		if opened := h.openErr == nil && h.openPanic == ""; opened && h.closed != 1 {
			t.Errorf("%s was closed %d times", name, h.closed)
		}
	}

	// Without findings, a failed target decides.
	rep = run(t, set, l, []string{"ssh://scan@fixed", "ssh://scan@refused"})
	if code := report.ExitCode(rep); code != model.ExitError {
		t.Errorf("exit code %d, want %d", code, model.ExitError)
	}
	rep = run(t, set, l, []string{"ssh://scan@fixed"})
	if code := report.ExitCode(rep); code != model.ExitOK {
		t.Errorf("exit code %d, want %d", code, model.ExitOK)
	}
}

// A detection that cannot be evaluated on a target is reported there and the
// others go on.
func TestRunDetectionFailure(t *testing.T) {
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"), detection(t, "PROVASET-TEST-0002"))
	// Damage one detection after loading, the way no lint would let through.
	broken := *set.Detections[0]
	broken.Exposure = &model.Condition{Expr: "nosuch == 1"}
	set.Detections[0] = &broken
	l := &lab{hosts: map[string]*fakeHost{"docker:a": debianHost("1.0-1", nil)}}
	rep := run(t, set, l, []string{"docker:a"})
	tr := rep.Targets[0]
	if len(tr.DetectionsFailed) != 1 || tr.DetectionsFailed[0].ID != "PROVASET-TEST-0001" || tr.DetectionsFailed[0].Reason == "" {
		t.Errorf("failed detections: %+v", tr.DetectionsFailed)
	}
	if tr.DetectionsEvaluated != 1 || findingOf(tr, "PROVASET-TEST-0002") == nil {
		t.Errorf("the other detection was not evaluated: %+v", tr)
	}
}

// Facts are read only when a verdict can depend on them.
func TestRunCollectsOnlyWhatMatters(t *testing.T) {
	set := contentSet(t, detection(t, "PROVASET-TEST-0002", withKV("/etc/demo.conf", "space")))
	conf := map[string]string{"etc/demo.conf": "mode open\n"}
	affected, fixed := debianHost("1.0-1", conf), debianHost("2.0-1", conf)
	absent := &fakeHost{files: map[string]string{"etc/os-release": debian12, statusFile: dpkg([3]string{"base-files", "12.4", ""}), "etc/demo.conf": "mode open\n"}}
	l := &lab{hosts: map[string]*fakeHost{"docker:affected": affected, "docker:fixed": fixed, "docker:absent": absent}}
	run(t, set, l, []string{"docker:affected", "docker:fixed", "docker:absent"})
	if !affected.didRead("/etc/demo.conf") {
		t.Error("the configuration of the affected host was not read")
	}
	if fixed.didRead("/etc/demo.conf") || absent.didRead("/etc/demo.conf") {
		t.Error("a file was read on a host where no verdict depends on it")
	}
}

// Collecting in stages gives the same verdicts as collecting everything, for
// the real sample detections on hosts of every kind.
func TestStagedCollectionChangesNoVerdict(t *testing.T) {
	set := samples(t)
	nginxConf := map[string]string{"etc/nginx/nginx.conf": "http {\n resolver 127.0.0.11;\n server { listen 80; }\n}\n"}
	add := func(base map[string]string, more ...string) map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		for i := 0; i+1 < len(more); i += 2 {
			out[more[i]] = more[i+1]
		}
		return out
	}
	hosts := map[string]*fakeHost{
		"docker:ssh-vulnerable": {files: map[string]string{
			"etc/os-release": debian12, "etc/ssh/sshd_config": "PermitRootLogin no\n", "etc/ssh/ssh_config": "Host *\n VerifyHostKeyDNS yes\n",
			statusFile: dpkg([3]string{"openssh-server", "1:9.2p1-2+deb12u2", "openssh"}, [3]string{"openssh-client", "1:9.2p1-2+deb12u2", "openssh"}),
			"etc/systemd/system/multi-user.target.wants/ssh.service": "-> /lib/systemd/system/ssh.service",
			"lib/systemd/system/ssh.service":                         "[Install]\nWantedBy=multi-user.target\n",
		}},
		// VerifyHostKeyDNS is not set, so the condition of CVE-2025-26465
		// fails on the missing key.
		"docker:ssh-default": {files: map[string]string{
			"etc/os-release": debian12, "etc/ssh/ssh_config": "Host *\n SendEnv LANG\n",
			statusFile: dpkg([3]string{"openssh-client", "1:9.2p1-2+deb12u2", "openssh"}),
		}},
		"docker:cups": {files: map[string]string{
			"etc/os-release": debian12, "etc/cups/cups-browsed.conf": "BrowseRemoteProtocols dnssd cups\n",
			statusFile: dpkg([3]string{"cups-browsed", "1.28.17-3", "cups-filters"}),
			"etc/systemd/system/multi-user.target.wants/cups-browsed.service": "-> /lib/systemd/system/cups-browsed.service",
			"lib/systemd/system/cups-browsed.service":                         "[Install]\nWantedBy=multi-user.target\n",
		}},
		"docker:nginx-live": {
			files: add(nginxConf, "etc/os-release", debian12, statusFile, dpkg([3]string{"base-files", "12.4", ""})),
			cmds:  map[string]string{"nginx -v": "nginx version: nginx/1.20.0\n", "nginx -V": "nginx version: nginx/1.20.0\nconfigure arguments: --with-http_ssl_module\n"},
		},
		"docker:nginx-live-fixed": {
			files: add(nginxConf, "etc/os-release", debian12, statusFile, dpkg([3]string{"base-files", "12.4", ""})),
			cmds:  map[string]string{"nginx -v": "nginx version: nginx/1.21.6\n", "nginx -V": "nginx version: nginx/1.21.6\nconfigure arguments:\n"},
		},
		"rootfs:/nginx-offline": {offline: true, files: add(nginxConf, "etc/os-release", debian12, statusFile,
			dpkg([3]string{"base-files", "12.4", ""}), "usr/sbin/nginx", "ELF")},
		"rootfs:/plain-offline": {offline: true, files: map[string]string{"etc/os-release": debian12, statusFile: dpkg([3]string{"base-files", "12.4", ""})}},
		"docker:no-packages":    {files: map[string]string{"etc/os-release": "ID=scratch\n"}},
	}
	l := &lab{hosts: hosts, t: t}
	seen := map[model.Verdict]bool{}
	for target := range hosts {
		staged := run(t, set, l, []string{target}).Targets[0]
		facts, err := Facts(context.Background(), target, set.Detections, Options{openTransport: l.open})
		if err != nil {
			t.Fatal(err)
		}
		if f := findingOf(staged, "CVE-2025-26465"); target == "docker:ssh-default" &&
			(f == nil || !reflect.DeepEqual(f.MissingFacts, []string{"kv./etc/ssh/ssh_config"})) {
			t.Errorf("a condition that failed on a missing key does not name the file it read: %+v", f)
		}
		for _, det := range set.Detections {
			full, err := eval.Evaluate(det, facts, eval.Options{})
			if err != nil {
				t.Fatalf("%s %s: %v", target, det.ID, err)
			}
			seen[full.Verdict] = true
			got := findingOf(staged, det.ID)
			if got != nil {
				if got.InUse == nil && got.Package != "" {
					t.Errorf("%s %s: nothing says whether it is in use", target, det.ID)
				}
				if got.Applies == nil {
					t.Errorf("%s %s: nothing says whether it applies", target, det.ID)
				}
				got.InUse, got.Applies = nil, nil // the evaluation of one detection knows neither
			}
			switch {
			case !full.Verdict.Listed():
				if got != nil {
					t.Errorf("%s %s: staged %s, full %s", target, det.ID, got.Verdict, full.Verdict)
				}
			case got == nil:
				t.Errorf("%s %s: staged not listed, full %s", target, det.ID, full.Verdict)
			case !reflect.DeepEqual(got, full):
				t.Errorf("%s %s: findings differ\nstaged %+v\nfull   %+v", target, det.ID, got, full)
			}
		}
	}
	for _, v := range []model.Verdict{model.VerdictExposed, model.VerdictNotAffected, model.VerdictNotApplicable, model.VerdictVersionUnknown, model.VerdictAffectedExposureUnknown} {
		if !seen[v] {
			t.Errorf("no host produced %s: the comparison proves less than it should", v)
		}
	}
}

// Offline product facts, end to end: a host without nginx is not applicable,
// one with an nginx that no package explains is version_unknown.
func TestOfflineProductVerdicts(t *testing.T) {
	const id = "CVE-2021-23017"
	base := map[string]string{"etc/os-release": debian12, statusFile: dpkg([3]string{"base-files", "12.4", ""})}
	withNginx := map[string]string{"usr/local/nginx/sbin/nginx": "ELF"}
	for k, v := range base {
		withNginx[k] = v
	}
	l := &lab{hosts: map[string]*fakeHost{
		"rootfs:/without": {offline: true, files: base},
		"rootfs:/with":    {offline: true, files: withNginx},
	}}
	set := samples(t)
	rep := run(t, set, l, []string{"rootfs:/without", "rootfs:/with"})
	if f := findingOf(rep.Targets[0], id); f != nil {
		t.Errorf("without nginx: %s, want not_applicable (not listed)", f.Verdict)
	}
	if got := rep.Targets[0].Counts; got.NotApplicable != len(set.Detections) {
		t.Errorf("without nginx: counts %+v, want %d not_applicable", got, len(set.Detections))
	}
	f := findingOf(rep.Targets[1], id)
	if f == nil || f.Verdict != model.VerdictVersionUnknown || !reflect.DeepEqual(f.MissingFacts, []string{"product.nginx"}) {
		t.Errorf("with an unpackaged nginx: %+v, want version_unknown that misses product.nginx", f)
	}
}

// The example detection in SPEC section 3 says the right thing about what the
// kv parser really returns: upper case, commas, a key that is not set.
func TestSpecExampleFitsTheParser(t *testing.T) {
	det, err := model.ParseDetection(spectest.Example(t, spectest.Detection))
	if err != nil {
		t.Fatal(err)
	}
	det.Mitigations = nil // the example only shows "..." there
	set := &content.Set{Detections: []*model.Detection{det}}
	for conf, want := range map[string]model.Verdict{
		"BrowseRemoteProtocols dnssd cups\n":   model.VerdictExposed,
		"BrowseRemoteProtocols CUPS\n":         model.VerdictExposed,
		"browseremoteprotocols dnssd,Cups\n":   model.VerdictExposed,
		"BrowseRemoteProtocols none\n":         model.VerdictAffectedNotExposed,
		"BrowseRemoteProtocols cupsd\n":        model.VerdictAffectedNotExposed,
		"# BrowseRemoteProtocols dnssd cups\n": model.VerdictAffectedExposureUnknown,
	} {
		l := &lab{hosts: map[string]*fakeHost{"docker:a": {files: map[string]string{
			"etc/os-release": debian12, "etc/cups/cups-browsed.conf": conf,
			statusFile: dpkg([3]string{"cups-browsed", "1.28.17-3", "cups-filters"}),
			"etc/systemd/system/multi-user.target.wants/cups-browsed.service": "-> /lib/systemd/system/cups-browsed.service",
			"lib/systemd/system/cups-browsed.service":                         "[Install]\nWantedBy=multi-user.target\n",
		}}}}
		f := findingOf(run(t, set, l, []string{"docker:a"}).Targets[0], det.ID)
		if f == nil || f.Verdict != want {
			t.Errorf("%q: %+v, want %s", conf, f, want)
			continue
		}
		if want == model.VerdictAffectedExposureUnknown && !reflect.DeepEqual(f.MissingFacts, []string{"kv./etc/cups/cups-browsed.conf"}) {
			t.Errorf("%q: missing facts %v", conf, f.MissingFacts)
		}
	}
}

// Two detections that read one file in different formats cannot both be
// right about it, so neither gets a value.
func TestConflictingFormatsAreUnknown(t *testing.T) {
	set := contentSet(t,
		detection(t, "PROVASET-TEST-0001", withKV("/etc/demo.conf", "space")),
		detection(t, "PROVASET-TEST-0002", withKV("/etc/demo.conf", "equals")))
	l := &lab{hosts: map[string]*fakeHost{"docker:a": debianHost("1.0-1", map[string]string{"etc/demo.conf": "mode open\n"})}}
	tr := run(t, set, l, []string{"docker:a"}).Targets[0]
	for _, id := range []string{"PROVASET-TEST-0001", "PROVASET-TEST-0002"} {
		if f := findingOf(tr, id); f == nil || f.Verdict != model.VerdictAffectedExposureUnknown {
			t.Errorf("%s: %+v, want affected_exposure_unknown", id, f)
		}
	}
}

func TestContentStateInReport(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	l := &lab{hosts: map[string]*fakeHost{"docker:a": debianHost("1.0-1", nil)}}
	clock := func(o *Options) { o.Now = func() time.Time { return now } }

	// An unsigned directory: no version, no age, not verified.
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"))
	rep := run(t, set, l, []string{"docker:a"}, clock)
	if c := rep.Content; c.Verified || c.ContentVersion != 0 || c.AgeSeconds != nil || c.Stale || rep.Strict {
		t.Errorf("unsigned content: %+v, strict %v", c, rep.Strict)
	}

	// A signed set that was fresh when it was loaded and expired since.
	set.Index = &model.Index{ContentVersion: 7, GeneratedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
	set.Verified, set.KeyID, set.Stale = true, "test-1", false
	set.Skipped = []model.SkippedDetection{{ID: "PROVASET-TEST-0009", Reason: "sha256 mismatch"}}
	rep = run(t, set, l, []string{"docker:a"}, clock)
	c := rep.Content
	if !c.Stale || !rep.Strict || !c.Verified || c.ContentVersion != 7 || c.DetectionsLoaded != 1 || len(c.DetectionsSkipped) != 1 {
		t.Errorf("expired content: %+v, strict %v", c, rep.Strict)
	}
	if c.AgeSeconds == nil || *c.AgeSeconds != 48*3600 {
		t.Errorf("age %v, want 48 hours", c.AgeSeconds)
	}
	if !rep.GeneratedAt.Equal(now) {
		t.Errorf("generated at %v", rep.GeneratedAt)
	}

	set.Index.ExpiresAt = now.Add(time.Hour)
	if rep = run(t, set, l, []string{"docker:a"}, clock); rep.Strict || rep.Content.Stale {
		t.Error("fresh content was reported as stale or strict")
	}
	if rep = run(t, set, l, []string{"docker:a"}, clock, func(o *Options) { o.Strict = true }); !rep.Strict || rep.Content.Stale {
		t.Error("--strict is not reported, or fresh content is stale")
	}
}

func TestRunStops(t *testing.T) {
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"))
	hang := make(chan struct{})
	defer close(hang)
	l := &lab{t: t, hosts: map[string]*fakeHost{"docker:hangs": {hang: hang}, "docker:a": debianHost("1.0-1", nil)}}

	// A target that never answers fails after its time limit. The other one
	// is scanned.
	rep := run(t, set, l, []string{"docker:hangs", "docker:a"}, func(o *Options) { o.TargetTimeout = 300 * time.Millisecond })
	if e := rep.Targets[0].Error; !strings.Contains(e, "not finished within 300ms") {
		t.Errorf("error %q", e)
	}
	if rep.Targets[1].Error != "" || rep.Targets[1].Counts.Exposed != 1 {
		t.Errorf("the other target: %+v", rep.Targets[1])
	}

	// A cancelled run gives no report at all.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	started := time.Now()
	got, err := Run(ctx, set, []string{"docker:hangs"}, Options{openTransport: l.open})
	if got != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled run: report %v, error %v", got, err)
	}
	if d := time.Since(started); d > 5*time.Second {
		t.Errorf("the run took %s to stop", d)
	}
}

// A transport call that waits for the other side and does not look at its
// context ends with the target's time, so the scan goes on and returns.
func TestStuckTransportDoesNotHoldTheScan(t *testing.T) {
	old := stopGrace
	stopGrace = 200 * time.Millisecond
	defer func() { stopGrace = old }()
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"))
	stuck := func(deaf bool) *fakeHost {
		h := debianHost("1.0-1", nil)
		h.stuck, h.deaf, h.released = true, deaf, make(chan struct{})
		return h
	}
	deaf := stuck(true)
	defer close(deaf.released)
	l := &lab{t: t, hosts: map[string]*fakeHost{"docker:stuck": stuck(false), "docker:deaf": deaf, "docker:a": debianHost("1.0-1", nil)}}
	done := make(chan *model.Report, 1)
	go func() {
		done <- run(t, set, l, []string{"docker:stuck", "docker:deaf", "docker:a"}, func(o *Options) { o.TargetTimeout = 300 * time.Millisecond })
	}()
	select {
	case rep := <-done:
		for i := range 2 {
			if e := rep.Targets[i].Error; !strings.Contains(e, "not finished within 300ms") {
				t.Errorf("%s: error %q", rep.Targets[i].Target, e)
			}
		}
		if rep.Targets[2].Error != "" || rep.Targets[2].DetectionsEvaluated != 1 {
			t.Errorf("the healthy target: %+v", rep.Targets[2])
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the scan did not return")
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"))
	ctx := context.Background()
	opened := 0
	opts := Options{openTransport: func(string, collect.OpenOptions) (collect.Transport, error) {
		opened++
		return nil, errors.New("must not be called")
	}}
	if _, err := Run(ctx, nil, []string{"local:"}, opts); err == nil {
		t.Error("nil set was accepted")
	}
	if _, err := Run(ctx, set, nil, opts); err == nil {
		t.Error("an empty target list was accepted")
	}
	if _, err := Run(ctx, set, []string{"local:", "gopher://x"}, opts); !errors.Is(err, ErrTarget) {
		t.Errorf("unknown target form: %v", err)
	}
	if _, err := Facts(ctx, "https://example.com", nil, opts); !errors.Is(err, ErrTarget) {
		t.Errorf("facts from an https target: %v", err)
	}
	if opened != 0 {
		t.Errorf("%d targets were opened for bad input", opened)
	}
}

func TestCheckTarget(t *testing.T) {
	for _, target := range []string{
		"local:", "rootfs:/host", "ssh://scan@host1", "ssh://scan@host1:2222", "docker:lab", "http://127.0.0.1:8080", "https://www.example.com", "https://www.example.com/",
	} {
		if err := CheckTarget(target); err != nil {
			t.Errorf("CheckTarget(%q) = %v", target, err)
		}
	}
	for _, target := range []string{
		"", "host1", "ssh://host1", "rootfs:", "docker:", "http://", "http://host1/path", "https://host1?x=1", "ftp://host1", "HTTP://host1",
		"rootfs:/" + strings.Repeat("a", 3000),
	} {
		if err := CheckTarget(target); !errors.Is(err, ErrTarget) {
			t.Errorf("CheckTarget(%.40q) = %v, want ErrTarget", target, err)
		}
	}
	for _, target := range []string{"ssh://u:hunter2@host1", "http://u:hunter2@host1", "https://u:hunter2@host1", "ftp://u:hunter2@host1"} {
		if err := CheckTarget(target); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("a target with a password: %v", err)
		}
	}
}

// Warnings of several targets do not mix inside a line.
func TestWarningsAreWholeLines(t *testing.T) {
	var buf bytes.Buffer
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"))
	var targets []string
	l := &lab{t: t, hosts: map[string]*fakeHost{}}
	for i := range 12 {
		name := fmt.Sprintf("docker:h%d", i)
		targets = append(targets, name)
		l.hosts[name] = debianHost("1.0-1", nil)
	}
	open := func(target string, o collect.OpenOptions) (collect.Transport, error) {
		fmt.Fprintf(o.Warn, "warning: opening %s now\n", target)
		return l.open(target, o)
	}
	if _, err := Run(context.Background(), set, targets, Options{openTransport: open, Warn: &buf}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != len(targets) {
		t.Fatalf("%d lines, want %d", len(lines), len(targets))
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "warning: opening docker:h") || !strings.HasSuffix(line, " now") {
			t.Errorf("mixed line %q", line)
		}
	}
}
