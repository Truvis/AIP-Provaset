package content

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	f.publishTestsBack(key, nil, tests...)
}

func (f *fixture) publishTestsBack(key model.PrivateKey, takenBack []string, tests ...[]byte) {
	f.t.Helper()
	raw, sig, err := packTests(tests, takenBack, mustRead(f.t, filepath.Join(f.source, IndexFile)), key)
	if err != nil {
		f.t.Fatal(err)
	}
	mustWrite(f.t, filepath.Join(f.source, RealTestsFile), raw)
	mustWrite(f.t, filepath.Join(f.source, RealTestsSignatureFile), sig)
}

// packTests makes the two files of a release, as pipeline/provaforge/realtests.py does. takenBack are names of tests that the part
// that only adds must not bring, and index has the bytes of the index that they belong to.
func packTests(tests [][]byte, takenBack []string, index []byte, key model.PrivateKey) (raw, sig []byte, err error) {
	file := realtest.Set{SchemaVersion: realtest.SchemaVersion, Holds: realtest.Holds, IndexSHA256: digestOf(index), MinEngine: realtest.MinEngine, Tests: []json.RawMessage{}, TakenBack: takenBack}
	for _, t := range tests {
		var one bytes.Buffer
		if err := json.Compact(&one, t); err != nil {
			return nil, nil, err
		}
		file.Tests = append(file.Tests, one.Bytes())
	}
	if raw, err = json.Marshal(file); err != nil {
		return nil, nil, err
	}
	signature, err := SignIndex(raw, key)
	if err != nil {
		return nil, nil, err
	}
	if sig, err = json.Marshal(signature); err != nil {
		return nil, nil, err
	}
	return raw, append(sig, '\n'), nil
}

// addTests publishes tests in the part that only adds.
func (a *adder) addTests(key model.PrivateKey, takenBack []string, tests ...[]byte) {
	a.t.Helper()
	part := *a.fixture
	part.source = filepath.Join(a.source, AddedDir)
	part.publishTestsBack(key, takenBack, tests...)
}

// all are the tests that run, those of the part that only adds with a plus, and why others
// do not.
func all(set *Set) string {
	tests, info := set.AllTests()
	var out []string
	for _, t := range tests {
		mark := ""
		if t.Added {
			mark = "+"
		}
		if t.Reviewed() {
			mark += "read "
		}
		out = append(out, mark+t.ID)
	}
	for _, x := range info.Skipped {
		out = append(out, "not "+x.ID+": "+x.Reason)
	}
	return strings.Join(append(out, info.Problems...), "; ")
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
		if all(set) != "kernel-bpf; read web-writes" || set.TestsInfo.Loaded != 2 || len(set.TestsInfo.Problems)+len(set.TestsInfo.Skipped) != 0 {
			t.Errorf("%s: %s %+v", way, all(set), set.TestsInfo)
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

// TestTheKeyThatAddsBringsQuestionsOnly: what comes with a key that may only add counts as
// read by nobody, whatever it says, and the first part has the last word.
func TestTheKeyThatAddsBringsQuestionsOnly(t *testing.T) {
	signed := func(raw []byte) []byte {
		return bytes.Replace(raw, []byte(`"reviewed_by": []`), []byte(`"reviewed_by": ["Jane Example"]`), 1)
	}
	kernel, web := signed(testFile(t, "kernel")), signed(testFile(t, "web"))
	for name, c := range map[string]struct {
		publish func(a *adder)
		want    string // the start of it
	}{
		"a question": {func(a *adder) { a.addTests(a.priv, nil, kernel) }, "+kernel-bpf"},
		"beside those of the first part": {func(a *adder) {
			a.publishTests(a.fixture.priv, web)
			a.addTests(a.priv, nil, kernel)
		}, "+kernel-bpf; read web-writes"},
		"one that touches, with the name of a person": {func(a *adder) { a.addTests(a.priv, nil, touchesNow(testFile(t, "web")), kernel) }, "+kernel-bpf; not web-writes: "},
		"the name of one of the first part": {func(a *adder) {
			a.publishTests(a.fixture.priv, kernel)
			a.addTests(a.priv, nil, bytes.Replace(kernel, []byte(`"bpf-program"`), []byte(`"io-uring"`), 1))
		}, "read kernel-bpf; not kernel-bpf: the part that persons have read has a test"},
		"one that the first part takes back": {func(a *adder) {
			a.publishTestsBack(a.fixture.priv, []string{"kernel-bpf"}, web)
			a.addTests(a.priv, nil, kernel)
		}, "read web-writes; not kernel-bpf: the part that persons have read takes it back"},
		"it takes one of the first part back": {func(a *adder) {
			a.publishTests(a.fixture.priv, web)
			a.addTests(a.priv, []string{"web-writes"}, kernel)
		}, "read web-writes; the part that only adds: the real tests take one back"},
		"its key signs those of the first part":       {func(a *adder) { a.publishTests(a.priv, kernel) }, "index is signed with a key that is not trusted"},
		"the other key signs those of the added part": {func(a *adder) { a.addTests(a.fixture.priv, nil, kernel) }, "the part that only adds: "},
		"those of the first part, copied with their signature": {func(a *adder) {
			a.publishTests(a.fixture.priv, web)
			for _, x := range []string{RealTestsFile, RealTestsSignatureFile} {
				mustWrite(t, filepath.Join(a.source, AddedDir, x), mustRead(t, filepath.Join(a.source, x)))
			}
		}, "read web-writes; the part that only adds: "},
	} {
		t.Run(name, func(t *testing.T) {
			a := withAdder(t)
			a.publish(5, own(t, "CVE-2099-0001"))
			a.add(1, own(t, "CVE-2099-0002"))
			c.publish(a)
			for way, set := range map[string]*Set{"pull": a.mustPull(), "directory": must(loadDir(a.source, a.trust, false, a.now))(t), "state": must(loadActive(a.state, a.now))(t)} {
				want := c.want
				if way == "state" { // why a file is missing is known to the pull that looked
					want, _, _ = strings.Cut(want, "the part that only adds: ")
					if strings.HasPrefix(want, "index is signed") {
						want = errUnsure.Error()
					}
				}
				if got := all(set); !strings.HasPrefix(got, strings.TrimSuffix(want, "; ")) || want == "" && got != "" {
					t.Errorf("%s: %s", way, got)
				}
				validateContentInfo(t, set.Info(a.now))
			}
		})
	}
	// What was taken back stays so, whatever becomes of the file that says it: a source that
	// leaves it out or sends a damaged one brings no test back.
	for name, c := range map[string]struct {
		publish func(a *adder)
		want    string
	}{
		"the file is left out": {func(a *adder) {
			os.Remove(filepath.Join(a.source, RealTestsFile))
			os.Remove(filepath.Join(a.source, RealTestsSignatureFile))
		}, "not kernel-bpf: the part that persons have read takes it back"},
		"the file is damaged":              {func(a *adder) { mustWrite(t, filepath.Join(a.source, RealTestsFile), []byte("{}")) }, "not kernel-bpf: the real tests of the part that persons have read cannot be used"},
		"its signature is left out":        {func(a *adder) { os.Remove(filepath.Join(a.source, RealTestsSignatureFile)) }, "not kernel-bpf: the real tests of the part that persons have read cannot be used"},
		"signed with the key that adds":    {func(a *adder) { a.publishTests(a.priv) }, "not kernel-bpf: the real tests of the part that persons have read cannot be used"},
		"a person takes nothing back more": {func(a *adder) { a.publishTests(a.fixture.priv) }, "+kernel-bpf"},
	} {
		t.Run(name, func(t *testing.T) {
			a := withAdder(t)
			a.publish(5, own(t, "CVE-2099-0001"))
			a.add(1, own(t, "CVE-2099-0002"))
			a.publishTestsBack(a.fixture.priv, []string{"kernel-bpf"})
			a.addTests(a.priv, nil, kernel)
			a.mustPull()
			c.publish(a)
			for range 2 { // and the next pull does not forget it
				for way, set := range map[string]*Set{"pull": a.mustPull(), "state": must(loadActive(a.state, a.now))(t)} {
					if got := all(set); !strings.HasPrefix(got, c.want) {
						t.Errorf("%s: %s, want %s", way, got, c.want)
					}
				}
			}
		})
	}
	// A source that does not answer just now is no such case, as long as the copy from before
	// belongs to the same index.
	quiet := withAdder(t)
	quiet.publish(5, own(t, "CVE-2099-0001"))
	quiet.add(1, own(t, "CVE-2099-0002"))
	quiet.publishTestsBack(quiet.fixture.priv, []string{"web-writes"})
	quiet.addTests(quiet.priv, nil, kernel, testFile(t, "web"))
	cs := newContentServer(t, quiet.source)
	quiet.mustPull(viaHTTPS(cs))
	cs.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/content/"+RealTestsFile {
			return false
		}
		w.WriteHeader(503)
		return true
	}
	if got := all(quiet.mustPull(viaHTTPS(cs))); !strings.HasPrefix(got, "+kernel-bpf; not web-writes: the part that persons have read takes it back") {
		t.Errorf("a source that does not answer: %s", got)
	}
	// A test of the first part that this engine cannot use keeps its name all the same.
	late := withAdder(t)
	late.publish(5, own(t, "CVE-2099-0001"))
	late.add(1, own(t, "CVE-2099-0002"))
	late.publishTests(late.fixture.priv, bytes.Replace(kernel, []byte(`"bpf-program"`), []byte(`"a-later-question"`), 1))
	late.addTests(late.priv, nil, kernel)
	if got := all(late.mustPull()); !strings.HasPrefix(got, "not kernel-bpf: ") || !strings.Contains(got, "has a test with this name") {
		t.Error(got)
	}
	// Past its expiry the added part asks nothing any more.
	a := withAdder(t)
	a.publish(5, own(t, "CVE-2099-0001"))
	a.add(1, own(t, "CVE-2099-0002"))
	a.addTests(a.priv, nil, kernel)
	a.mustPull()
	if set := must(loadActive(a.state, a.now.Add(20*24*time.Hour)))(t); !strings.HasPrefix(all(set), "not kernel-bpf: the part that only adds is past its expiry") {
		t.Error(all(set))
	}
}
