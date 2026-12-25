package content

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/model"
)

func TestPullActivatesVerifiedContent(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	indexBytes := f.publish(7, dets, func(idx *model.Index) { idx.Revoked = []string{"CVE-2020-0000"} })

	set := f.mustPull()
	if !set.Verified || set.Stale || set.LastKnownGood || set.KeyID != "test-1" {
		t.Errorf("set flags: verified %v, stale %v, last known good %v, key %q", set.Verified, set.Stale, set.LastKnownGood, set.KeyID)
	}
	if set.Source != f.source {
		t.Errorf("source %q, want %q", set.Source, f.source)
	}
	if set.Index == nil || set.Index.ContentVersion != 7 || len(set.Index.Revoked) != 1 {
		t.Fatalf("index: %+v", set.Index)
	}
	if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0002", "PROVASET-TEST-0003"}) {
		t.Errorf("loaded %v", got)
	}
	for id, raw := range dets {
		if !bytes.Equal(set.Raw[id], raw) {
			t.Errorf("Raw[%s] is not the exact file", id)
		}
	}
	if set.Skipped == nil || len(set.Skipped) != 0 {
		t.Errorf("Skipped must be empty and not nil: %#v", set.Skipped)
	}
	info := set.Info(f.now)
	if info.ContentVersion != 7 || !info.Verified || info.DetectionsLoaded != 3 || info.AgeSeconds == nil || *info.AgeSeconds != 3600 {
		t.Errorf("report block: %+v", info)
	}
	validateContentInfo(t, info)

	// The state directory holds the exact signed bytes and the detections.
	matches, _ := filepath.Glob(filepath.Join(f.state, setsDirName, "v7-*"))
	if len(matches) != 1 {
		t.Fatalf("set directories: %v", matches)
	}
	if !bytes.Equal(mustRead(t, filepath.Join(matches[0], IndexFile)), indexBytes) {
		t.Error("the stored index is not the exact signed bytes")
	}
	if !bytes.Equal(mustRead(t, filepath.Join(matches[0], SignatureFile)), mustRead(t, filepath.Join(f.source, SignatureFile))) {
		t.Error("the stored signature is not the fetched one")
	}
	for id, raw := range dets {
		if !bytes.Equal(mustRead(t, filepath.Join(matches[0], detectionsDirName, id+".json")), raw) {
			t.Errorf("stored detection %s differs", id)
		}
	}

	// LoadActive returns the same set from disk alone, with no source.
	if err := os.RemoveAll(f.source); err != nil {
		t.Fatal(err)
	}
	active, err := loadActive(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !active.Verified || active.KeyID != "test-1" || active.Source != f.source || active.Index.ContentVersion != 7 ||
		!equalStrings(detectionIDs(active), detectionIDs(set)) || active.LastKnownGood {
		t.Errorf("reloaded set differs: %+v", active)
	}
	for id, raw := range dets {
		if !bytes.Equal(active.Raw[id], raw) {
			t.Errorf("reloaded Raw[%s] differs", id)
		}
	}
	if exported, err := LoadActive(f.state); err != nil || exported.Index.ContentVersion != 7 {
		t.Errorf("LoadActive: %v", err)
	}
}

func TestPullKeepsPreviousSetAsLastKnownGood(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	for v := int64(1); v <= 3; v++ {
		f.now = f.now.Add(time.Hour)
		f.publish(v, dets)
		if set := f.mustPull(); set.Index.ContentVersion != v {
			t.Fatalf("pull %d: version %d", v, set.Index.ContentVersion)
		}
	}
	st, err := status(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if st.Active == nil || st.Active.ContentVersion != 3 || st.LastKnownGood == nil || st.LastKnownGood.ContentVersion != 2 || st.LastAcceptedVersion != 3 {
		t.Errorf("state: %+v / %+v / floor %d", st.Active, st.LastKnownGood, st.LastAcceptedVersion)
	}
	if st.Active.Detections != 3 || st.Active.KeyID != "test-1" || st.Active.Source != f.source || !st.Active.ActivatedAt.Equal(f.now) || st.Active.Skipped == nil {
		t.Errorf("active status: %+v", st.Active)
	}
	// Exactly two sets are kept: version 1 was removed when 3 came in.
	dirs, err := os.ReadDir(filepath.Join(f.state, setsDirName))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range dirs {
		names = append(names, d.Name())
	}
	if len(names) != 2 || !strings.HasPrefix(names[0], "v2-") || !strings.HasPrefix(names[1], "v3-") {
		t.Errorf("set directories %v, want one for version 2 and one for version 3", names)
	}
	// No temporary state file is left behind.
	top, _ := os.ReadDir(f.state)
	for _, e := range top {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temporary file left in the state directory: %s", e.Name())
		}
	}
}

func TestPullOfTheActiveIndexChangesNothing(t *testing.T) {
	f := withGoodV1(t)
	before := f.snapshot()
	for i := 0; i < 3; i++ {
		set := f.mustPull()
		if set.Index.ContentVersion != 1 || len(set.Detections) != 3 {
			t.Fatalf("pull %d: version %d, %d detections", i, set.Index.ContentVersion, len(set.Detections))
		}
	}
	if after := f.snapshot(); after != before {
		t.Errorf("pulling the active index again changed the state\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// The same holds when the set has a permanently failing detection.
	g := newFixture(t)
	dets := threeDetections(t)
	dets["PROVASET-TEST-0003"] = detectionBytes(t, "PROVASET-TEST-0003", setTitle("Synthetic fixture LINT-ERROR"))
	g.publish(1, dets)
	g.mustPull()
	before = g.snapshot()
	if set := g.mustPull(); len(set.Detections) != 2 || len(set.Skipped) != 1 {
		t.Fatalf("second pull: %d loaded, %d skipped", len(set.Detections), len(set.Skipped))
	}
	if after := g.snapshot(); after != before {
		t.Error("pulling the active index again changed the state of a set with a skipped detection")
	}
}

func TestPullCompletesASetWhenAMissingFileAppears(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	f.publish(1, dets)
	missing := filepath.Join(f.source, detectionsDirName, "PROVASET-TEST-0002.json")
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	if set := f.mustPull(); len(set.Detections) != 2 || len(set.Skipped) != 1 {
		t.Fatalf("first pull: %d loaded, %d skipped", len(set.Detections), len(set.Skipped))
	}

	mustWrite(t, missing, dets["PROVASET-TEST-0002"])
	set := f.mustPull()
	if len(set.Detections) != 3 || len(set.Skipped) != 0 {
		t.Fatalf("second pull: %d loaded, skipped %+v", len(set.Detections), set.Skipped)
	}
	st, err := status(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if st.Active.Detections != 3 || len(st.Active.Skipped) != 0 {
		t.Errorf("status after completion: %+v", st.Active)
	}
	// Completing the same index is not a new version: the incomplete copy
	// is replaced and does not become last known good.
	if st.LastKnownGood != nil {
		t.Errorf("last known good %+v, want none", st.LastKnownGood)
	}
	if dirs, _ := os.ReadDir(filepath.Join(f.state, setsDirName)); len(dirs) != 1 {
		t.Errorf("%d set directories, want 1", len(dirs))
	}
}

func TestPullReusesFilesAlreadyInTheStateDirectory(t *testing.T) {
	f := withGoodV1(t)
	dets := threeDetections(t)
	// Version 2 lists the same three detections and one new one. The three
	// old files are deleted from the source: if they still load, they came
	// from the state directory, after the same size and digest checks.
	dets["PROVASET-TEST-0004"] = detectionBytes(t, "PROVASET-TEST-0004", nil)
	f.publish(2, dets)
	for _, id := range []string{"PROVASET-TEST-0001", "PROVASET-TEST-0002", "PROVASET-TEST-0003"} {
		if err := os.Remove(filepath.Join(f.source, detectionsDirName, id+".json")); err != nil {
			t.Fatal(err)
		}
	}
	set := f.mustPull()
	if len(set.Detections) != 4 || len(set.Skipped) != 0 {
		t.Fatalf("version 2: %d loaded, skipped %+v", len(set.Detections), set.Skipped)
	}

	// A stored file whose digest is not the one the new index lists is not
	// reused. Version 3 changes detection 0001 and the source lacks it.
	changed := detectionBytes(t, "PROVASET-TEST-0001", setTitle("Synthetic fixture: changed in version 3"))
	dets["PROVASET-TEST-0001"] = changed
	f.publish(3, dets)
	for _, id := range []string{"PROVASET-TEST-0001", "PROVASET-TEST-0002", "PROVASET-TEST-0003", "PROVASET-TEST-0004"} {
		_ = os.Remove(filepath.Join(f.source, detectionsDirName, id+".json"))
	}
	set = f.mustPull()
	if len(set.Detections) != 3 || !strings.Contains(skippedReason(set, "PROVASET-TEST-0001"), "not found") {
		t.Errorf("version 3: loaded %v, skipped %+v", detectionIDs(set), set.Skipped)
	}

	// Version 4 changes detection 0002 without changing its length. The
	// stored copy has the right name and the right size and the wrong
	// digest, so it must not be used: the new bytes come from the source.
	old := dets["PROVASET-TEST-0002"]
	updated := bytes.Replace(old, []byte("version-only detection"), []byte("version-only DETECTION"), 1)
	if len(updated) != len(old) || bytes.Equal(updated, old) {
		t.Fatal("the test needs a change that keeps the length")
	}
	dets["PROVASET-TEST-0002"] = updated
	f.publish(4, dets)
	set = f.mustPull()
	if len(set.Detections) != 4 || len(set.Skipped) != 0 {
		t.Fatalf("version 4: loaded %v, skipped %+v", detectionIDs(set), set.Skipped)
	}
	if !bytes.Equal(set.Raw["PROVASET-TEST-0002"], updated) {
		t.Error("version 4 loaded the stored copy of a detection that changed")
	}
}

func TestPullHonoursRevocation(t *testing.T) {
	f := withGoodV1(t)
	// Version 2 still lists detection 0002 and revokes it. The file is in
	// the source and in the state directory, and must not load from either.
	f.publish(2, threeDetections(t), func(idx *model.Index) { idx.Revoked = []string{"PROVASET-TEST-0002"} })
	set := f.mustPull()
	if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0003"}) {
		t.Errorf("loaded %v", got)
	}
	if reason := skippedReason(set, "PROVASET-TEST-0002"); !strings.Contains(reason, "revoked") {
		t.Errorf("skip reason %q", reason)
	}
	active, err := loadActive(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range active.Detections {
		if d.ID == "PROVASET-TEST-0002" {
			t.Error("a revoked detection was loaded from the state directory")
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(f.state, setsDirName, "v2-*", detectionsDirName, "PROVASET-TEST-0002.json")); len(matches) != 0 {
		t.Errorf("a revoked detection was stored: %v", matches)
	}
}

func TestStatusAndLoadActiveWithoutContent(t *testing.T) {
	empty := t.TempDir()
	for name, dir := range map[string]string{
		"empty directory":   empty,
		"missing directory": filepath.Join(empty, "nope"),
		"no directory":      "",
	} {
		if _, err := LoadActive(dir); !errors.Is(err, ErrNoContent) || errors.Is(err, ErrVerification) {
			t.Errorf("%s: LoadActive: %v, want ErrNoContent", name, err)
		}
		if _, err := Status(dir); !errors.Is(err, ErrNoContent) {
			t.Errorf("%s: Status: %v, want ErrNoContent", name, err)
		}
	}
	// LoadActive and Status never create anything.
	if entries, _ := os.ReadDir(empty); len(entries) != 0 {
		t.Errorf("reading an empty state directory created %d entries", len(entries))
	}
}

func TestStatusIsSerialisable(t *testing.T) {
	f := withGoodV1(t)
	f.publish(2, threeDetections(t))
	f.mustPull()
	st, err := Status(f.state)
	if err != nil {
		t.Fatal(err)
	}
	raw := encodeJSON(t, st)
	for _, want := range []string{`"active"`, `"last_known_good"`, `"last_accepted_version": 2`, `"content_version": 2`, `"skipped": []`, `"key_id": "test-1"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("status JSON lacks %s:\n%s", want, raw)
		}
	}
}

func TestRevalidate(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	dets["PROVASET-TEST-0003"] = detectionBytes(t, "PROVASET-TEST-0003", setTitle("Synthetic fixture LINT-ERROR"))
	f.publish(1, dets)
	// A pull with a validator that accepts everything stores all three.
	lenient := func(raw []byte) (*model.Detection, []model.Issue) {
		det, err := model.ParseDetection(raw)
		if err != nil {
			return nil, []model.Issue{{Severity: model.SeverityError, Code: model.IssueParse, Message: err.Error()}}
		}
		return det, nil
	}
	f.mustPull(func(o *PullOptions) { o.Validate = lenient; o.SelfTest = nil })

	// LoadActive does not lint, so the set still holds all three.
	set, err := loadActive(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Detections) != 3 {
		t.Fatalf("loaded %d", len(set.Detections))
	}
	if err := set.Revalidate(fakeValidate); err != nil {
		t.Fatal(err)
	}
	if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0002"}) {
		t.Errorf("after Revalidate: %v", got)
	}
	if reason := skippedReason(set, "PROVASET-TEST-0003"); !strings.Contains(reason, "lint: cel_compile") {
		t.Errorf("skip reason %q", reason)
	}
	if _, ok := set.Raw["PROVASET-TEST-0003"]; ok {
		t.Error("Raw still holds the detection that failed")
	}
	if set.Info(f.now).DetectionsLoaded != 2 {
		t.Error("the report block does not reflect the revalidation")
	}
	if err := set.Revalidate(nil); err == nil {
		t.Error("Revalidate accepted a nil validator")
	}
}

func TestPullOptionErrors(t *testing.T) {
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	cases := map[string]func(*PullOptions){
		"no validator":          func(o *PullOptions) { o.Validate = nil },
		"no state directory":    func(o *PullOptions) { o.StateDir = " " },
		"no source":             func(o *PullOptions) { o.Source = "" },
		"bad engine version":    func(o *PullOptions) { o.EngineVersion = "one" },
		"source does not exist": func(o *PullOptions) { o.Source = filepath.Join(f.source, "nope") },
		"source is a file":      func(o *PullOptions) { o.Source = filepath.Join(f.source, IndexFile) },
		"unsupported scheme":    func(o *PullOptions) { o.Source = "ftp://example.com/content" },
		"plain http":            func(o *PullOptions) { o.Source = "http://example.com/content" },
		"file URL with a host":  func(o *PullOptions) { o.Source = "file://example.com/content" },
		"relative file URL":     func(o *PullOptions) { o.Source = "file:content" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			set, err := f.pull(edit)
			if err == nil || set != nil {
				t.Fatalf("set %v, error %v", set, err)
			}
			// These are usage or runtime errors (exit code 2), not content
			// verification failures (exit code 3).
			if errors.Is(err, ErrVerification) {
				t.Errorf("%v is reported as a verification failure", err)
			}
		})
	}

	t.Run("no trust directory", func(t *testing.T) {
		_, err := f.pull(func(o *PullOptions) { o.TrustDir = "" })
		if !errors.Is(err, ErrNoTrustedKeys) {
			t.Errorf("error %v, want ErrNoTrustedKeys", err)
		}
	})
	t.Run("missing index is not a verification failure", func(t *testing.T) {
		g := newFixture(t)
		_, err := g.pull()
		if err == nil || errors.Is(err, ErrVerification) {
			t.Errorf("error %v", err)
		}
	})
}

func TestPullFromFileURL(t *testing.T) {
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	for _, src := range []string{
		(&url.URL{Scheme: "file", Path: filepath.ToSlash(f.source)}).String(),
		"file://localhost" + filepath.ToSlash(f.source),
	} {
		set, err := f.pull(func(o *PullOptions) { o.Source = src })
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if len(set.Detections) != 3 || set.Source != f.source {
			t.Errorf("%s: %d detections, source %q", src, len(set.Detections), set.Source)
		}
	}
	// A path with a space survives percent-encoding.
	spaced := filepath.Join(filepath.Dir(f.source), "my content")
	if err := os.Rename(f.source, spaced); err != nil {
		t.Fatal(err)
	}
	src := (&url.URL{Scheme: "file", Path: filepath.ToSlash(spaced)}).String()
	if !strings.Contains(src, "%20") {
		t.Fatalf("test URL %q is not percent-encoded", src)
	}
	if set, err := f.pull(func(o *PullOptions) { o.Source = src }); err != nil || len(set.Detections) != 3 {
		t.Errorf("%s: %v", src, err)
	}
}

func TestConcurrentPullsIntoOneStateDirectory(t *testing.T) {
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			set, err := Pull(ctx, f.options())
			if err == nil && (set.Index.ContentVersion != 1 || len(set.Detections) != 3) {
				err = errors.New("wrong set")
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("pull %d: %v", i, err)
		}
	}
	if v := f.activeVersion(); v != 1 {
		t.Errorf("active version %d", v)
	}
	if dirs, _ := os.ReadDir(filepath.Join(f.state, setsDirName)); len(dirs) != 1 {
		t.Errorf("%d set directories after concurrent pulls, want 1", len(dirs))
	}
}

func TestPullWaitsForTheStateLock(t *testing.T) {
	f := withGoodV1(t)
	held, err := openStateDir(context.Background(), f.state)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = Pull(ctx, f.options())
	held.close()
	if runtimeHasFlock(t) {
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "locked by another pull") {
			t.Errorf("pull while the lock is held: %v", err)
		}
	}
	// Once the lock is free the pull goes through.
	if _, err := f.pull(); err != nil {
		t.Errorf("pull after the lock was released: %v", err)
	}
}

// runtimeHasFlock reports whether tryLock really locks on this platform.
func runtimeHasFlock(t *testing.T) bool {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lock")
	a, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := os.OpenFile(path, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if ok, err := tryLock(a); err != nil || !ok {
		return false
	}
	defer unlock(a)
	ok, _ := tryLock(b)
	return !ok
}
