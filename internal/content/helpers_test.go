package content

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/spectest"
	"provaset/schema"
)

// testNow is the fixed clock of every test in this package.
var testNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// testKey derives a key pair from a label, so tests are repeatable. These
// keys exist only in memory. No test key is written to the repository
// except the published RFC 8032 key under testdata/vectors.
func testKey(keyID, label string) (model.PublicKey, model.PrivateKey) {
	seed := sha256.Sum256([]byte("provaset content test key: " + label))
	return model.NewKeyFiles(keyID, ed25519.NewKeyFromSeed(seed[:]))
}

// fixture is a content source directory, a trust directory holding one key
// and an empty state directory.
type fixture struct {
	t      *testing.T
	source string
	trust  string
	state  string
	pub    model.PublicKey
	priv   model.PrivateKey
	now    time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	f := &fixture{
		t:      t,
		source: filepath.Join(base, "content"),
		trust:  filepath.Join(base, "trust"),
		state:  filepath.Join(base, "state"),
		now:    testNow,
	}
	f.pub, f.priv = testKey("test-1", "fixture")
	mustMkdir(t, filepath.Join(f.source, detectionsDirName))
	mustMkdir(t, f.trust)
	writeJSON(t, filepath.Join(f.trust, "test-1.json"), f.pub)
	return f
}

func mustMkdir(t testing.TB, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t testing.TB, path string, data []byte) {
	t.Helper()
	mustMkdir(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func encodeJSON(t testing.TB, v any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

func writeJSON(t testing.TB, path string, v any) {
	t.Helper()
	mustWrite(t, path, encodeJSON(t, v))
}

// detectionBytes returns a schema-valid synthetic detection with the given
// id, built from the shared fixture schema/testdata/valid/detection.t2-minimal.json.
// edit may change the document before it is encoded.
func detectionBytes(t testing.TB, id string, edit func(doc map[string]any)) []byte {
	t.Helper()
	base := mustRead(t, filepath.Join(spectest.RepoRoot(t), "schema", "testdata", "valid", "detection.t2-minimal.json"))
	var doc map[string]any
	if err := json.Unmarshal(base, &doc); err != nil {
		t.Fatal(err)
	}
	doc["id"] = id
	if edit != nil {
		edit(doc)
	}
	return encodeJSON(t, doc)
}

func setTitle(title string) func(map[string]any) {
	return func(doc map[string]any) { doc["title"] = title }
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// buildIndex makes an index for the given detections. Entries are in ID
// order, so the bytes are repeatable.
func (f *fixture) buildIndex(version int64, dets map[string][]byte) *model.Index {
	generated := f.now.Add(-time.Hour)
	idx := &model.Index{
		SchemaVersion:  model.SchemaVersion,
		ContentVersion: version,
		GeneratedAt:    generated,
		ExpiresAt:      generated.Add(14 * 24 * time.Hour),
		MinEngine:      "0.1.0",
	}
	ids := make([]string, 0, len(dets))
	for id := range dets {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		tier := model.TierT2
		if det, err := model.ParseDetection(dets[id]); err == nil && det.Validation.Tier.Released() {
			tier = det.Validation.Tier
		}
		idx.Entries = append(idx.Entries, model.IndexEntry{
			ID: id, Path: model.EntryPath(id), SHA256: sha256Hex(dets[id]), Size: int64(len(dets[id])), Tier: tier,
		})
	}
	idx.Normalize()
	return idx
}

// publish writes the detections, an index for them and its signature into
// the source directory, and returns the index bytes. edit may change the
// index before it is encoded and signed.
func (f *fixture) publish(version int64, dets map[string][]byte, edit ...func(*model.Index)) []byte {
	f.t.Helper()
	for id, raw := range dets {
		mustWrite(f.t, filepath.Join(f.source, detectionsDirName, id+".json"), raw)
	}
	idx := f.buildIndex(version, dets)
	for _, e := range edit {
		e(idx)
	}
	return f.publishIndex(encodeJSON(f.t, idx), f.priv)
}

// publishIndex writes exact index bytes and a signature made with key.
func (f *fixture) publishIndex(indexBytes []byte, key model.PrivateKey) []byte {
	f.t.Helper()
	sig, err := SignIndex(indexBytes, key)
	if err != nil {
		f.t.Fatal(err)
	}
	mustWrite(f.t, filepath.Join(f.source, IndexFile), indexBytes)
	writeJSON(f.t, filepath.Join(f.source, SignatureFile), sig)
	return indexBytes
}

func (f *fixture) options() PullOptions {
	return PullOptions{
		Source:   f.source,
		TrustDir: f.trust,
		StateDir: f.state,
		Validate: fakeValidate,
		SelfTest: fakeSelfTest,
		Now:      func() time.Time { return f.now },
	}
}

func (f *fixture) pull(edit ...func(*PullOptions)) (*Set, error) {
	f.t.Helper()
	opts := f.options()
	for _, e := range edit {
		e(&opts)
	}
	return Pull(context.Background(), opts)
}

func (f *fixture) mustPull(edit ...func(*PullOptions)) *Set {
	f.t.Helper()
	set, err := f.pull(edit...)
	if err != nil {
		f.t.Fatalf("pull: %v", err)
	}
	return set
}

// snapshot lists every file under the state directory with its digest, so a
// test can prove that a rejected pull changed nothing. The lock file is left
// out: it is created by the first pull and holds no state.
func (f *fixture) snapshot() string {
	f.t.Helper()
	var lines []string
	err := filepath.WalkDir(f.state, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		rel, _ := filepath.Rel(f.state, path)
		if d.IsDir() || rel == lockFileName {
			return nil
		}
		lines = append(lines, rel+" "+sha256Hex(mustRead(f.t, path)))
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// activeVersion returns the content version the state directory serves.
func (f *fixture) activeVersion() int64 {
	f.t.Helper()
	set, err := loadActive(f.state, f.now)
	if err != nil {
		f.t.Fatalf("load active: %v", err)
	}
	return set.Index.ContentVersion
}

// fakeValidate stands in for eval.Lint, which this package must not import.
// It parses the detection and reports an error for a title that asks for
// one, so tests can make a detection that passes the schema and fails lint.
func fakeValidate(raw []byte) (*model.Detection, []model.Issue) {
	det, err := model.ParseDetection(raw)
	if err != nil {
		return nil, []model.Issue{{Severity: model.SeverityError, Code: model.IssueParse, Message: err.Error()}}
	}
	var issues []model.Issue
	if strings.Contains(det.Title, "LINT-ERROR") {
		issues = append(issues, model.Issue{
			Severity: model.SeverityError, Code: model.IssueCELCompile, Path: "/exposure/expr", Message: "synthetic lint failure",
		})
	}
	if strings.Contains(det.Title, "LINT-WARNING") {
		issues = append(issues, model.Issue{
			Severity: model.SeverityWarning, Code: model.IssueRuntimeOnly, Message: "synthetic lint warning",
		})
	}
	if strings.Contains(det.Title, "LINT-PANIC") {
		panic("synthetic validator panic")
	}
	return det, issues
}

// fakeSelfTest stands in for eval.RunTests. An embedded test fails when its
// name says so.
func fakeSelfTest(det *model.Detection) []model.TestResult {
	results := make([]model.TestResult, 0, len(det.Tests))
	for _, test := range det.Tests {
		r := model.TestResult{Name: test.Name, Passed: !strings.Contains(test.Name, "FAILS"), Want: test.Expect}
		if !r.Passed {
			r.Message = "synthetic test failure"
		}
		results = append(results, r)
	}
	return results
}

func detectionIDs(set *Set) []string {
	ids := make([]string, 0, len(set.Detections))
	for _, d := range set.Detections {
		ids = append(ids, d.ID)
	}
	return ids
}

func skippedReason(set *Set, id string) string {
	for _, s := range set.Skipped {
		if s.ID == id {
			return s.Reason
		}
	}
	return ""
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// validateContentInfo checks a report content block against the report
// schema, so what this package hands to reports always fits.
func validateContentInfo(t testing.TB, info model.ContentInfo) {
	t.Helper()
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.ReportID+"#/$defs/content", raw); err != nil {
		t.Errorf("content info does not match the report schema: %v\n%s", err, raw)
	}
}

func TestMain(m *testing.M) {
	// Retries of failed requests should not slow the tests down.
	httpBackoff = time.Millisecond
	os.Exit(m.Run())
}
