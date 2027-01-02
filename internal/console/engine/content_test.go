package engine

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// source is a directory with signed content, and what a console needs to pull
// from it. The key is made by the test.
type source struct {
	t                  *testing.T
	dir, trust, state  string
	key                model.PrivateKey
	generated, expires time.Time
	engine             string // that the index asks for, 0.1.0 without one
}

func newSource(t *testing.T) *source {
	t.Helper()
	root := t.TempDir()
	s := &source{t: t, dir: filepath.Join(root, "content"), trust: filepath.Join(root, "trust"), state: filepath.Join(root, "state"), generated: start.Add(-time.Hour), expires: start.Add(14 * 24 * time.Hour)}
	public, private, err := content.GenerateKeyPair("test-1")
	no(t, err)
	s.key = private
	for _, d := range []string{filepath.Join(s.dir, "detections"), s.trust, s.state} {
		no(t, os.MkdirAll(d, 0o755))
	}
	data, err := json.Marshal(public)
	no(t, err)
	no(t, os.WriteFile(filepath.Join(s.trust, "test-1.json"), data, 0o644))
	return s
}

// publish signs a version with some of the sample detections. An id with "!"
// gets one more line, so that its digest is another one.
func (s *source) publish(version int64, ids ...string) {
	s.t.Helper()
	x := model.Index{SchemaVersion: model.SchemaVersion, ContentVersion: version, GeneratedAt: s.generated, ExpiresAt: s.expires, MinEngine: cmp.Or(s.engine, "0.1.0")}
	for _, id := range ids {
		id, changed := strings.CutSuffix(id, "!")
		raw, err := os.ReadFile(filepath.Join("../../../content/detections", id+".json"))
		no(s.t, err)
		if changed {
			raw = append(raw, '\n')
		}
		no(s.t, os.WriteFile(filepath.Join(s.dir, model.EntryPath(id)), raw, 0o644))
		var det model.Detection
		no(s.t, json.Unmarshal(raw, &det))
		x.Entries = append(x.Entries, model.IndexEntry{ID: id, Path: model.EntryPath(id), SHA256: sha(raw), Size: int64(len(raw)), Tier: det.Validation.Tier})
	}
	x.Normalize()
	index, err := json.Marshal(x)
	no(s.t, err)
	sig, err := content.SignIndex(index, s.key)
	no(s.t, err)
	data, err := json.Marshal(sig)
	no(s.t, err)
	no(s.t, os.WriteFile(filepath.Join(s.dir, "index.json"), index, 0o644))
	no(s.t, os.WriteFile(filepath.Join(s.dir, "index.json.sig"), data, 0o644))
}

func (s *source) content(b *bench) *Content {
	return NewContent(ContentOptions{Store: b.store, Notifier: b.notices, Log: testLog(s.t), Now: b.time, Source: s.dir, TrustDir: s.trust, StateDir: s.state,
		PullInterval: time.Hour, PullJitter: time.Minute, MaxAge: 30 * 24 * time.Hour})
}

var sample = []string{"CVE-2021-23017", "CVE-2023-4911", "CVE-2024-6387"}

// TestPull goes through internal/content with real signatures: a good version,
// a newer one, a wrong signature, a rollback, and a restart.
func TestPull(t *testing.T) {
	b := newBench(t)
	src := newSource(t)
	c := src.content(b)
	c.load(bg)
	close(c.loaded)
	if st, err := c.Status(bg, viewer); err != nil || st.Active || st.Refused || st.Loading || len(st.Keys) != 1 || !strings.HasPrefix(st.Keys[0].Fingerprint, "SHA256:") {
		t.Errorf("before the first pull: %+v, %v", st, err)
	}
	_, err := c.Pull(bg, operator)
	wantError(t, err, core.CodeUnavailable, "could not be pulled")
	src.publish(41, sample[:2]...)
	st, err := c.Pull(bg, operator)
	no(t, err)
	if !st.Active || st.Info.ContentVersion != 41 || !st.Info.Verified || st.Info.DetectionsLoaded != 2 || st.LastError != "" || !st.LastAttemptAt.Equal(b.time()) || st.Info.Stale {
		t.Errorf("after the first pull: %+v", st)
	}
	if c.ActiveDetection(sample[0]) == nil || c.ActiveDetection(sample[2]) != nil {
		t.Error("the active detections are not those of version 41")
	}

	src.publish(42, sample[0]+"!", sample[2])
	b.wait(time.Hour)
	_, err = c.Pull(bg, operator)
	no(t, err)
	v, err := c.Versions(bg, viewer, core.Page{})
	no(t, err)
	if x := v.Items[0]; len(v.Items) != 2 || x.Version != 42 || !x.Compared || !slices.Equal(x.Added, sample[2:]) || !slices.Equal(x.Changed, sample[:1]) || !slices.Equal(x.Removed, sample[1:2]) || x.KeyID != "test-1" {
		t.Errorf("version 42: %+v", v.Items)
	}
	if v.Items[1].Compared {
		t.Error("the first version was compared with nothing")
	}
	// The page of a detection says since when it is in use here, and which
	// content changed it last.
	marks := func(id string) (first, changed int64) {
		t.Helper()
		d, err := c.Detection(bg, viewer, id)
		no(t, err)
		if d.First != nil {
			first = d.First.Version
		}
		if d.Changed != nil {
			changed = d.Changed.Version
			if !d.Changed.At.Equal(v.Items[0].ActivatedAt) {
				t.Errorf("%s changed at %s, and version 42 came at %s", id, d.Changed.At, v.Items[0].ActivatedAt)
			}
		}
		return first, changed
	}
	if first, changed := marks(sample[0]); first != 41 || changed != 42 {
		t.Errorf("%s came with %d and changed with %d", sample[0], first, changed)
	}
	if first, changed := marks(sample[2]); first != 42 || changed != 0 {
		t.Errorf("%s came with %d and changed with %d", sample[2], first, changed)
	}

	keep := func(name string, word string) {
		t.Helper()
		b.wait(time.Hour)
		_, err := c.Pull(bg, operator)
		wantError(t, err, core.CodeUnavailable, "stays in use", word)
		st, _ := c.Status(bg, viewer)
		if st.Info.ContentVersion != 42 || !strings.Contains(st.LastError, word) || !st.LastAttemptAt.Equal(b.time()) {
			t.Errorf("%s: %+v", name, st)
		}
	}
	src.publish(43, sample...)
	index := filepath.Join(src.dir, "index.json")
	raw, err := os.ReadFile(index)
	no(t, err)
	no(t, os.WriteFile(index, append(raw, ' '), 0o644))
	keep("a changed index", core.ContentUnsigned)
	src.publish(40, sample...)
	keep("a rollback", core.ContentRefused)
	src.engine = "99.0.0"
	src.publish(44, sample...)
	keep("content for a newer engine", core.ContentTooNew+" Update the console, and it takes the content by itself.")
	keep("content for a newer engine", "the index needs engine 99.0.0, this is "+model.EngineVersion)
	src.engine = ""
	no(t, os.RemoveAll(index))
	keep("no index", "")

	again := src.content(b)
	if st, err := again.Status(bg, viewer); err != nil || st.Active || !st.Loading || st.Info.ContentVersion != 42 { // what a page says in the first seconds
		t.Errorf("before the stored content is read: %+v, %v", st, err)
	}
	again.load(bg)
	close(again.loaded)
	if st, err := again.Status(bg, viewer); err != nil || !st.Active || st.Info.ContentVersion != 42 || st.LastError == "" {
		t.Errorf("after a restart: %+v, %v", st, err)
	}
	if v, err = again.Versions(bg, viewer, core.Page{}); err != nil || len(v.Items) != 2 || !v.Items[0].Compared {
		t.Errorf("a restart changed the list of versions: %+v, %v", v, err)
	}

	list := ask(b, func(r core.Reader) (core.List[core.AuditEntry], error) {
		return r.AuditEntries(bg, core.AuditFilter{Action: core.ActionContentPull}, core.Page{})
	}).Items
	if len(list) != 8 || list[0].Outcome != core.OutcomeFailed || list[7].Outcome != core.OutcomeFailed || list[5].Outcome != core.OutcomeOK || list[5].Object.ID != "42" || list[5].Object.Name != "Version 42" || list[5].Details["key"] == "" {
		t.Errorf("audit: %+v", list)
	}
	_, err = c.Pull(bg, viewer)
	wantError(t, err, core.CodeForbidden)
}

// TestPullOnItsOwn: the worker pulls at once and says when it does it again. A
// pull that brings nothing new makes no entry in the audit log.
func TestPullOnItsOwn(t *testing.T) {
	b := newBench(t)
	src := newSource(t)
	src.publish(1, sample...)
	c := src.content(b)
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error)
	go func() { done <- c.Run(ctx) }()
	b.until("the content is there", func() bool {
		st, err := c.Status(bg, viewer)
		no(t, err)
		return st.Active && !st.NextPullAt.IsZero()
	})
	st, _ := c.Status(bg, viewer)
	if d := st.NextPullAt.Sub(start); d < time.Hour || d > time.Hour+time.Minute {
		t.Errorf("the next pull is in %s", d)
	}
	cancel()
	no(t, <-done)
	entries := func() int {
		return len(ask(b, func(r core.Reader) (core.List[core.AuditEntry], error) {
			return r.AuditEntries(bg, core.AuditFilter{}, core.Page{})
		}).Items)
	}
	if n := entries(); n != 1 {
		t.Errorf("%d entries for one new version", n)
	}
	no(t, c.pullOnce(bg, core.System("content")))
	if n := entries(); n != 1 {
		t.Errorf("%d entries after a pull that brought nothing", n)
	}
}

// TestScansWaitForTheContent: nothing starts before the console has looked
// whether there is stored content, and then at once. A scan would fail for no
// reason in the first moments otherwise.
func TestScansWaitForTheContent(t *testing.T) {
	b := newBench(t)
	b.start2(t)
	s := b.queue(b.machine("a"))
	time.Sleep(50 * time.Millisecond)
	if st, err := b.content.Status(bg, viewer); err != nil || !st.Loading {
		t.Errorf("%+v, %v", st, err)
	}
	if x := ask(b, func(r core.Reader) (core.Scan, error) { return r.Scan(bg, s.ID) }); x.State != core.ScanQueued {
		t.Errorf("the scan is %s before the content was looked at", x.State)
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error)
	began := time.Now()
	go func() { done <- b.content.Run(ctx) }()
	if s = b.done(s.ID); s.State != core.ScanCompleted || time.Since(began) > 3*time.Second {
		t.Errorf("%s after %s", s.State, time.Since(began))
	}
	cancel()
	no(t, <-done)
}

// TestOnePullAtATime: a second one is refused and does not wait.
func TestOnePullAtATime(t *testing.T) {
	b := newBench(t)
	began, release := make(chan struct{}), make(chan struct{})
	b.content.opts.pull = func(context.Context) (*content.Set, error) {
		close(began)
		<-release
		return contentSet(2, "CVE-1"), nil
	}
	close(b.content.loaded)
	done := make(chan error)
	go func() { _, err := b.content.Pull(bg, operator); done <- err }()
	<-began
	_, err := b.content.Pull(bg, operator)
	wantError(t, err, core.CodeConflict, "right now")
	close(release)
	no(t, <-done)
	// One whose client goes away changes nothing.
	ctx, cancel := context.WithCancel(bg)
	b.content.opts.pull = func(context.Context) (*content.Set, error) { cancel(); return contentSet(3, "CVE-1"), nil }
	if _, err := b.content.Pull(ctx, operator); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if b.content.active.Load().version != 2 {
		t.Error("the pull of a client that is gone was used")
	}
}

func TestDetections(t *testing.T) {
	b := newBench(t)
	src := newSource(t)
	entries, err := os.ReadDir("../../../content/detections")
	no(t, err)
	var all []string
	for _, e := range entries {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok {
			all = append(all, id)
		}
	}
	src.publish(1, all...)
	c := src.content(b)
	_, err = c.Detections(bg, viewer, core.DetectionFilter{}, core.Page{})
	no(t, err)
	close(c.loaded)
	no(t, c.pullOnce(bg, core.System("content")))
	b.content = c
	b.engine.opts.Content = c
	m := b.machine("web-01")
	b.start2(t)
	b.host(m, finds(result("CVE-2021-3156", model.VerdictExposed)))
	b.scan(m)

	ids := func(f core.DetectionFilter, limit int) []string {
		t.Helper()
		out := []string{}
		for page := (core.Page{Limit: limit}); ; {
			list, err := c.Detections(bg, viewer, f, page)
			no(t, err)
			for _, r := range list.Items {
				out = append(out, r.ID)
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				return out
			}
		}
	}
	want := slices.Clone(all)
	slices.Reverse(want)
	want = append([]string{"CVE-2021-3156"}, slices.DeleteFunc(want, func(s string) bool { return s == "CVE-2021-3156" })...)
	sameLines(t, "found here first, then the newest", ids(core.DetectionFilter{}, 2), want)
	yes, not := true, false
	sameLines(t, "found here", ids(core.DetectionFilter{Found: &yes}, 5), []string{"CVE-2021-3156"})
	if n := len(ids(core.DetectionFilter{Found: &not}, 5)); n != len(all)-1 {
		t.Errorf("%d are not found here", n)
	}
	sameLines(t, "a package", ids(core.DetectionFilter{Query: " SUDO "}, 5), []string{"CVE-2021-3156"})
	sameLines(t, "a probe", ids(core.DetectionFilter{Probe: &yes, Query: "nginx"}, 5), ids(core.DetectionFilter{Probe: &yes}, 5))
	for name, f := range map[string]core.DetectionFilter{"platform": {Platform: "debian 12"}, "severity": {Severity: model.LevelHigh}, "settings": {Conditions: &yes}, "known exploited": {KEV: &yes}, "reviewed": {Reviewed: &not}} {
		n, err := c.Counts(bg, viewer, f)
		no(t, err)
		if got := len(ids(f, 100)); n.All != got || got == 0 && name != "known exploited" {
			t.Errorf("%s: %d rows and a count of %d", name, got, n.All)
		}
	}
	n, err := c.Counts(bg, viewer, core.DetectionFilter{})
	if err != nil || n.All != len(all) || n.Found != 1 || n.Platforms["debian 12"] == 0 {
		t.Errorf("%+v, %v", n, err)
	}
	d, err := c.Detection(bg, viewer, "CVE-2021-3156")
	if err != nil || d.Row.OpenFindings != 1 || d.Detection.ID != "CVE-2021-3156" || !model.AllPassed(d.Tests) {
		t.Errorf("%+v, %v", d.Row, err)
	}
	_, err = c.Detection(bg, viewer, "CVE-1")
	wantError(t, err, core.CodeNotFound)
	for _, cursor := range []string{"x", "eA", strings.Repeat("a", 2000)} {
		_, err = c.Detections(bg, viewer, core.DetectionFilter{}, core.Page{Cursor: cursor})
		wantError(t, err, core.CodeInvalid)
	}
	_, err = c.Detections(bg, viewer, core.DetectionFilter{Severity: "severe"}, core.Page{})
	wantError(t, err, core.CodeInvalid, "severe")
	for name, call := range map[string]func(p core.Principal) error{
		"status":   func(p core.Principal) error { _, err := c.Status(bg, p); return err },
		"versions": func(p core.Principal) error { _, err := c.Versions(bg, p, core.Page{}); return err },
		"detections": func(p core.Principal) error {
			_, err := c.Detections(bg, p, core.DetectionFilter{}, core.Page{})
			return err
		},
		"counts":    func(p core.Principal) error { _, err := c.Counts(bg, p, core.DetectionFilter{}); return err },
		"detection": func(p core.Principal) error { _, err := c.Detection(bg, p, "x"); return err },
	} {
		if err := call(core.Principal{}); !errors.Is(err, core.ErrUnauthenticated) {
			t.Errorf("%s without a role: %v", name, err)
		}
	}
}

// TestAccessNamesWhatMatters: an access check says which of the unreadable
// facts a scan needs, and which detections have no full answer without them.
func TestAccessNamesWhatMatters(t *testing.T) {
	b := newBench(t, func(b *bench, o *Options) {
		o.facts = func(context.Context, string, []*model.Detection, scan.Options) (*model.Facts, error) {
			return &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12", Family: "debian"}, Pkg: map[string]model.PkgFact{"openssh-server": {Version: "1:9.2p1-2+deb12u2", Source: "openssh", Manager: "dpkg"}},
				Unknown: []model.UnknownFact{{Path: "sshd", Reason: "permission denied"}, {Path: "nginx", Reason: "not installed"}}}, nil
		}
	})
	src := newSource(t)
	src.publish(1, sample...)
	c := src.content(b)
	close(c.loaded)
	no(t, c.pullOnce(bg, core.System("content")))
	b.engine.opts.Content = c
	m := b.machine("web-01")
	r, err := b.engine.CheckAccess(bg, m)
	no(t, err)
	if !slices.Contains(r.Needed, "sshd") || slices.Contains(r.Needed, "nginx") || len(r.Unknown) != 2 || !slices.Equal(r.Affected, []string{"CVE-2024-6387"}) {
		t.Errorf("%+v", r)
	}
}

// start2 runs the engine with a content that is loaded already.
func (b *bench) start2(t *testing.T) {
	no(t, b.engine.Prepare(bg))
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	go func() { done <- b.engine.Run(ctx) }()
	t.Cleanup(func() { cancel(); no(t, <-done) })
}

// TestSkippedDetection: a detection whose own tests fail is not used, is
// listed as skipped, and is still in the content.
func TestSkippedDetection(t *testing.T) {
	b := newBench(t)
	src := newSource(t)
	src.publish(1, sample...)
	c := src.content(b)
	close(c.loaded)
	c.opts.pull = func(ctx context.Context) (*content.Set, error) {
		return content.Pull(ctx, content.PullOptions{Source: src.dir, TrustDir: src.trust, StateDir: src.state, Now: b.time, Validate: func(raw []byte) (*model.Detection, []model.Issue) {
			det, issues := scan.Validate(raw)
			if det != nil && det.ID == sample[1] {
				issues = append(issues, model.Issue{Severity: model.SeverityError, Code: "test_failed", Message: "it fails"})
			}
			return det, issues
		}})
	}
	st, err := c.Pull(bg, operator)
	if err != nil || st.Info.DetectionsLoaded != 2 || len(st.Info.DetectionsSkipped) != 1 {
		t.Fatalf("%+v, %v", st, err)
	}
	a := c.active.Load()
	if _, ok := a.entry(sample[1]); !ok || a.byID[sample[1]] != nil {
		t.Error("a detection that was skipped looks as if it had left the content")
	}
	if e, _ := a.entry(sample[2]); !e.Setting {
		t.Error("a mitigation is a setting that ends the exposure")
	}
}

func sha(raw []byte) string { return fmt.Sprintf("%x", sum(raw)) }

func sum(raw []byte) [32]byte { return sha256.Sum256(raw) }

// The page of the content names files with a problem. A file for a minor release that has
// only the rows that differ is none, and one that cannot be used comes first.
func TestProblemsOfFeeds(t *testing.T) {
	yes, no := true, false
	file := func(release string, complete *bool, status model.BundleStatus) model.BundleInfo {
		x := model.BundleInfo{Path: "rows/rhel-" + release + ".jsonl.gz", Kind: model.BundleRows, Feed: "redhat", Distro: "rhel", Release: release, Status: status, Complete: complete}
		if status != model.BundleCurrent {
			x.Reason = "sha256 mismatch"
		}
		return x
	}
	list := []model.BundleInfo{file("9", &yes, model.BundleCurrent)}
	for i := range 30 {
		list = append(list, file("9."+strconv.Itoa(i), &no, model.BundleCurrent))
	}
	if got := feedsOf(list)[0].Problems; len(got) != 0 {
		t.Errorf("a feed that was read in full: %q", got)
	}
	list = append(list, file("10", &no, model.BundleCurrent), file("8", &yes, model.BundleMissing), file("7", &yes, model.BundleLastGood))
	got := feedsOf(list)[0].Problems
	if len(got) != 3 || !strings.Contains(got[0], "rhel-8.jsonl.gz cannot be used") || !strings.Contains(got[1], "rhel-7.jsonl.gz is an older copy") || !strings.Contains(got[2], "rhel-10.jsonl.gz: the feed was not read in full") {
		t.Errorf("%q", got)
	}
	list[0].Status = model.BundleMissing
	if got = feedsOf(list)[0].Problems; len(got) != core.MaxFeedProblems || !strings.Contains(got[0], "rhel-9.jsonl.gz cannot be used") || !strings.Contains(got[1], "rhel-8.jsonl.gz") || !strings.Contains(got[2], "rhel-7.jsonl.gz is an older copy") {
		t.Errorf("without the file of the major release: %d, %q", len(got), got)
	}
}

// The files about systems, programs and Windows never say what is open. That is told once
// for the source, and does not stand for each of fifty files.
func TestProblemsOfTheFeedsAboutMakers(t *testing.T) {
	no := false
	var list []model.BundleInfo
	for _, x := range [][2]string{{"fortios", "all"}, {"panos", "all"}, {"windows-server", "2022"}, {"windows-client", "11-24h2"}, {"exchange-15.2", "all"}} {
		list = append(list, model.BundleInfo{Path: "rows/" + x[0] + "-" + x[1] + ".jsonl.gz", Kind: model.BundleRows, Feed: "cve-list", Distro: x[0], Release: x[1], Status: model.BundleCurrent, Complete: &no})
	}
	got := feedsOf(list)
	if len(got) != 1 || len(got[0].Problems) != 1 || !strings.Contains(got[0].Problems[0], "which flaws have no repair yet") {
		t.Fatalf("%+v", got)
	}
	if want := []string{"fortios", "panos", "windows-server 2022", "windows-client 11-24h2", "exchange-15.2"}; !slices.Equal(got[0].Platforms, want) {
		t.Errorf("%q", got[0].Platforms)
	}
}
