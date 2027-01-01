package content

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/realtest"
	"provaset/internal/spectest"
)

func testFile(t testing.TB, name string) []byte {
	return mustRead(t, filepath.Join(spectest.RepoRoot(t), "schema", "testdata", "valid", "realtest."+name+".json"))
}

// touchesNow makes the web test one of the class touches, with a name in reviewed_by.
func touchesNow(raw []byte) []byte {
	raw = bytes.Replace(raw, []byte(`"OPTIONS"`), []byte(`"PROPFIND"`), 1)
	raw = bytes.Replace(raw, []byte(`"class": "asks"`), []byte(`"class": "touches"`), 1)
	return bytes.Replace(raw, []byte(`"reviewed_by": []`), []byte(`"reviewed_by": ["Jane Example"]`), 1)
}

// publishTests writes real-tests.json for the index that is published now.
func (f *fixture) publishTests(key model.PrivateKey, tests ...[]byte) {
	f.t.Helper()
	raw, sig, err := PackTests(tests, mustRead(f.t, filepath.Join(f.source, IndexFile)), key)
	if err != nil {
		f.t.Fatal(err)
	}
	mustWrite(f.t, filepath.Join(f.source, RealTestsFile), raw)
	mustWrite(f.t, filepath.Join(f.source, RealTestsSignatureFile), sig)
}

func names(tests []realtest.Loaded) string {
	var out []string
	for _, t := range tests {
		out = append(out, t.ID)
	}
	return strings.Join(out, ",")
}

// TestRealTestsComeWithTheContent: pulled, loaded again from the state directory and read
// from a directory, the tests are the same.
func TestRealTestsComeWithTheContent(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	f.publish(1, dets)
	f.publishTests(f.priv, testFile(t, "kernel"), touchesNow(testFile(t, "web")))
	check := func(way string, set *Set) {
		t.Helper()
		if names(set.AllTests()) != "kernel-bpf,web-writes" || set.TestsInfo.Loaded != 2 || len(set.TestsInfo.Problems)+len(set.TestsInfo.Skipped) != 0 {
			t.Errorf("%s: %s %+v", way, names(set.AllTests()), set.TestsInfo)
			return
		}
		if set.Tests[0].Reviewed() || !set.Tests[1].Reviewed() {
			t.Errorf("%s: who has read which one is wrong", way)
		}
		validateContentInfo(t, set.Info(f.now))
	}
	check("pull", f.mustPull())
	check("the same pull again", f.mustPull())
	set, err := loadActive(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	check("state directory", set)
	if set, err = loadDir(f.source, f.trust, false, f.now); err != nil {
		t.Fatal(err)
	}
	check("directory", set)

	// A release without the tests takes them back.
	f.publish(2, dets)
	os.Remove(filepath.Join(f.source, RealTestsFile))
	if set = f.mustPull(); len(set.Tests) != 0 || set.Info(f.now).Tests != nil {
		t.Errorf("tests that were taken back: %s %+v", names(set.Tests), set.TestsInfo)
	}
	if set, err = loadActive(f.state, f.now); err != nil || len(set.Tests) != 0 {
		t.Errorf("they are still in the state directory: %v %v", names(set.Tests), err)
	}
}

// TestRealTestsAreRefused: whatever is wrong with the file costs the tests and nothing else,
// and the report says it.
func TestRealTestsAreRefused(t *testing.T) {
	_, stranger := testKey("test-1", "another key with the same id")
	for name, c := range map[string]struct {
		damage func(f *fixture)
		want   string
	}{
		"no signature":            {func(f *fixture) { os.Remove(filepath.Join(f.source, RealTestsSignatureFile)) }, "signature is missing"},
		"another key":             {func(f *fixture) { f.publishTests(stranger, testFile(t, "kernel")) }, "does not verify"},
		"a changed byte":          {func(f *fixture) { change(f, RealTestsFile, "bpf-program", "io-uring") }, "does not verify"},
		"the file is cut":         {func(f *fixture) { change(f, RealTestsFile, `"tests":`, ``) }, "does not verify"},
		"those of an older index": {func(f *fixture) { f.publish(2, threeDetections(t)) }, "another version of the content"},
		"another signed file in its place": {func(f *fixture) {
			mustWrite(t, filepath.Join(f.source, RealTestsFile), mustRead(t, filepath.Join(f.source, IndexFile)))
			mustWrite(t, filepath.Join(f.source, RealTestsSignatureFile), mustRead(t, filepath.Join(f.source, SignatureFile)))
		}, "cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.publish(1, threeDetections(t))
			f.publishTests(f.priv, testFile(t, "kernel"))
			if set := f.mustPull(); len(set.Tests) != 1 {
				t.Fatalf("%+v", set.TestsInfo)
			}
			c.damage(f)
			for _, set := range []*Set{f.mustPull(), must(loadDir(f.source, f.trust, false, f.now))(t)} {
				if len(set.Tests) != 0 || len(set.Detections) != 3 || len(set.TestsInfo.Problems) != 1 || !strings.Contains(set.TestsInfo.Problems[0], c.want) {
					t.Errorf("%d tests, %d detections, %+v", len(set.Tests), len(set.Detections), set.TestsInfo)
				}
				validateContentInfo(t, set.Info(f.now))
			}
			if set := must(loadActive(f.state, f.now))(t); len(set.Tests) != 0 {
				t.Error("the old tests are still used")
			}
		})
	}
}

func must(set *Set, err error) func(*testing.T) *Set {
	return func(t *testing.T) *Set {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
}

func change(f *fixture, file, from, to string) {
	p := filepath.Join(f.source, file)
	raw := mustRead(f.t, p)
	if !bytes.Contains(raw, []byte(from)) {
		f.t.Fatalf("%s has no %q", file, from)
	}
	mustWrite(f.t, p, bytes.Replace(raw, []byte(from), []byte(to), 1))
}

// TestHarmfulTestIsNotLoaded: a valid signature does not make a harmful test a good one. The
// others in the file count.
func TestHarmfulTestIsNotLoaded(t *testing.T) {
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	harm := bytes.Replace(testFile(t, "web"), []byte(`"path": "/"`), []byte(`"path": "/admin/reboot"`), 1)
	unread := bytes.Replace(touchesNow(testFile(t, "web")), []byte(`"Jane Example"`), nil, 1)
	unread = bytes.Replace(unread, []byte(`"id": "web-writes"`), []byte(`"id": "web-unread"`), 1)
	f.publishTests(f.priv, harm, testFile(t, "kernel"), unread)
	set := f.mustPull()
	if names(set.Tests) != "kernel-bpf" || len(set.TestsInfo.Skipped) != 2 || !strings.Contains(set.TestsInfo.Skipped[0].Reason, "action") || !strings.Contains(set.TestsInfo.Skipped[1].Reason, "may only ask") {
		t.Errorf("%s %+v", names(set.Tests), set.TestsInfo)
	}
	validateContentInfo(t, set.Info(f.now))
}

// TestUnsignedTestsAreUnread: a directory for development has tests too, and nobody has read
// them, whatever they say.
func TestUnsignedTestsAreUnread(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "detections", "CVE-2099-0001.json"), detectionBytes(t, "CVE-2099-0001", nil))
	mustWrite(t, filepath.Join(dir, "tests", "kernel-bpf.json"), bytes.Replace(testFile(t, "kernel"), []byte(`"reviewed_by": []`), []byte(`"reviewed_by": ["Jane Example"]`), 1))
	mustWrite(t, filepath.Join(dir, "tests", "kernel-bpf.proof.json"), []byte("{}"))
	mustWrite(t, filepath.Join(dir, "tests", "web-writes.json"), touchesNow(testFile(t, "web")))
	mustWrite(t, filepath.Join(dir, "tests", "other.json"), testFile(t, "kernel"))
	set, err := LoadDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if names(set.Tests) != "kernel-bpf" || set.Tests[0].Reviewed() || len(set.TestsInfo.Skipped) != 2 {
		t.Errorf("%s %+v", names(set.Tests), set.TestsInfo)
	}
}

// TestOlderEnginesSeeNoTests: nothing in the index names the tests, so an engine that does
// not know them loads the same release.
func TestOlderEnginesSeeNoTests(t *testing.T) {
	f := newFixture(t)
	index := f.publish(1, threeDetections(t))
	f.publishTests(f.priv, testFile(t, "kernel"))
	var members map[string]json.RawMessage
	if err := json.Unmarshal(index, &members); err != nil {
		t.Fatal(err)
	}
	for name := range members {
		if strings.Contains(name, "test") {
			t.Errorf("the index has %q", name)
		}
	}
	set := f.mustPull(func(o *PullOptions) { o.EngineVersion = "0.4.0" })
	if len(set.Detections) != 3 || len(set.Tests) != 0 || len(set.TestsInfo.Problems) != 1 || !strings.Contains(set.TestsInfo.Problems[0], "newer engine") {
		t.Errorf("%d detections, %+v", len(set.Detections), set.TestsInfo)
	}
}
