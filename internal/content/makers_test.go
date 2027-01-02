package content

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/makers"
	"provaset/internal/model"
	"provaset/internal/spectest"
)

// exampleIndex publishes one of the two examples below schema/testdata, signed with the
// key of the test. Its times are those of the example, so the clock is set to them.
func exampleIndex(t *testing.T, name string, change func(string) string) *fixture {
	t.Helper()
	f := newFixture(t)
	dir := filepath.Join(spectest.RepoRoot(t), "schema", "testdata", name)
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if change != nil {
		text = change(text)
		if text == string(raw) {
			t.Fatal("nothing was changed")
		}
	}
	if err := os.CopyFS(f.source, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	f.publishIndex([]byte(text), f.priv)
	f.now = time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	return f
}

func TestIndexWithRowsOfMakers(t *testing.T) {
	f := exampleIndex(t, "makers", nil)
	set := f.mustPull()
	for name, set := range map[string]*Set{"pulled": set, "stored": mustLoad(t, f)} {
		for _, b := range set.Info(f.now).Bundles {
			if b.Status != model.BundleCurrent || b.Reason != "" || len(b.Skipped) > 0 || b.Rows == 0 {
				t.Errorf("%s: %+v", name, b)
			}
		}
		if set.Empty() || !set.Rows.HasRows() {
			t.Errorf("%s: the set counts as empty", name)
		}
		if w, _ := set.Rows.Windows(&model.OSFact{ID: model.WindowsServer, VersionID: "2025"}); w == nil {
			t.Errorf("%s: no rows about Windows Server 2025", name)
		}
		if w, _ := set.Rows.Windows(&model.OSFact{ID: model.WindowsServer, VersionID: "2022"}); w != nil {
			t.Errorf("%s: rows about a release that no file is about", name)
		}
		m := set.Rows.System("ivanti-epmm")
		if m == nil {
			t.Fatalf("%s: no rows about a system", name)
		}
		said, known, err := m.Judge("ivanti-epmm", makers.Question{Version: "12.5.0.1"})
		if !known || err != nil || len(said) != 3 { // 4 without the one that the index withdraws
			t.Errorf("%s: %v, %v, %v", name, said, known, err)
		}
		for _, c := range []struct {
			kind model.PartKind
			name string
			want int
		}{{model.PartProgram, "example-browser", 1}, {model.PartWindowsProgram, "exchange-15.2", 1}, {model.PartMaven, "org.example:example-core", 1}, {model.PartPyPI, "org.example:example-core", 0}, {model.PartProgram, "org.example:example-core", 0}, {model.PartProgram, "example", 0}} {
			if got := len(set.Rows.About(c.kind, c.name)); got != c.want {
				t.Errorf("%s: %d files about %s %s", name, got, c.kind, c.name)
			}
		}
		if set.Rows.HasParts(model.PartNPM) || !set.Rows.HasParts(model.PartMaven) || !set.Rows.HasParts(model.PartWindowsProgram) {
			t.Errorf("%s: the set speaks about other kinds than its files", name)
		}
		if r, over := set.Rows.Retired(model.RetiredModel, "er-1 rev b", f.now); !over || r.ID != "example-router-1" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// Content that is out there keeps its meaning.
func TestIndexesOfOlderVersions(t *testing.T) {
	f := exampleIndex(t, "bundles", nil)
	if set := f.mustPull(); set.Index.SchemaVersion != model.IndexSchema12 || !set.Rows.HasRows() {
		t.Errorf("version %s", set.Index.SchemaVersion)
	}
	// Version 1.3 has files that this engine does not read. The rows beside them count, and the report names them.
	f = exampleIndex(t, "bundles", func(s string) string {
		s = strings.Replace(s, `"schema_version": "1.2"`, `"schema_version": "1.3"`, 1)
		s = strings.Replace(s, `"min_engine": "0.3.0"`, `"min_engine": "0.5.0"`, 1)
		return strings.Replace(s, `"bundles": [`, `"bundles": [{"path": "intel/threat-reports.json", "kind": "intel", "sha256": "`+sha256Hex([]byte("{}\n"))+`", "size": 3, "raw_size": 3, "records": 1, "feed": "threat-reports", "feed_time": "2026-12-23T18:00:00Z", "url": "https://example.org/x", "licence": "own work"},`, 1)
	})
	mustWrite(t, filepath.Join(f.source, "intel", "threat-reports.json"), []byte("{}\n"))
	set := f.mustPull()
	if set.Index.SchemaVersion != model.IndexSchema13 || !set.Rows.HasRows() {
		t.Errorf("version %s", set.Index.SchemaVersion)
	}
	missing := 0
	for _, b := range set.Info(f.now).Bundles {
		if b.Status != model.BundleCurrent {
			missing++
			if b.Kind != model.BundleIntel || b.Reason == "" { // the file is empty
				t.Errorf("%+v", b)
			}
		}
	}
	if missing != 1 {
		t.Errorf("%d files are missing", missing)
	}
}

func TestIndexesThatDoNotFitTheirVersion(t *testing.T) {
	swap := func(old, new string) func(string) string {
		return func(s string) string { return strings.Replace(s, old, new, 1) }
	}
	for name, c := range map[string]struct {
		example string
		change  func(string) string
		want    string
	}{
		"retired in 1.3":                                {"makers", swap(`"schema_version": "1.4"`, `"schema_version": "1.3"`), "/retired"},
		"1.4 for an old engine":                         {"makers", swap(`"min_engine": "0.5.0"`, `"min_engine": "0.4.0"`), "needs 0.5.0 or later"},
		"1.6 of a development build, which wrote 0.5.0": {"makers", swap(`"schema_version": "1.4"`, `"schema_version": "1.6"`), ""},
		"1.6 as the pipeline writes it": {"makers", func(s string) string {
			return swap(`"min_engine": "0.5.0"`, `"min_engine": "0.6.0"`)(swap(`"schema_version": "1.4"`, `"schema_version": "1.6"`)(s))
		}, ""},
		"1.6 with what was carried to the next kernel": {"makers", func(s string) string {
			return swap(`"min_engine": "0.5.0"`, `"min_engine": "0.7.0"`)(swap(`"schema_version": "1.4"`, `"schema_version": "1.6"`)(s))
		}, ""},
		"1.3 for an old engine": {"bundles", swap(`"schema_version": "1.2"`, `"schema_version": "1.3"`), "needs 0.5.0 or later"},
		"a model twice":         {"makers", swap(`"example-player"`+"\n", `"er-1"`+"\n"), ""},
		"the same model twice": {"makers", func(s string) string {
			return swap("\"example-player\"\n", "\"er-1\"\n")(swap(`"kind": "program"`, `"kind": "model"`)(s))
		}, "matched twice"},
		"an entry twice": {"makers", swap(`"id": "example-player"`, `"id": "example-router-1"`), "listed twice"},
	} {
		f := exampleIndex(t, c.example, c.change)
		_, err := f.pull()
		if (c.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// The engine of before the form 1.1 of the files about what flaws take says that it is too old, and
// keeps what it has.
func TestOlderEngineAndWhatWasCarried(t *testing.T) {
	f := newFixture(t)
	f.publish(1, threeDetections(t), func(idx *model.Index) { idx.MinEngine = "0.6.0" })
	old := func(o *PullOptions) { o.EngineVersion = "0.6.0" }
	f.mustPull(old)
	f.publish(2, threeDetections(t), func(idx *model.Index) { idx.SchemaVersion, idx.MinEngine = model.IndexSchema16, "0.7.0" })
	if err := f.rejectedPull(ErrEngineTooOld, old); !strings.Contains(err.Error(), "the index needs engine 0.7.0, this is 0.6.0") {
		t.Error(err)
	}
	if v := f.activeVersion(); v != 1 {
		t.Errorf("version %d is in use", v)
	}
	f.mustPull()
}

// A file about something else than packages in an index that does not know it is a bad
// file, and the platforms beside it keep their rows.
func TestRowsOfMakersInAnOldIndex(t *testing.T) {
	f := exampleIndex(t, "makers", func(s string) string {
		i, j := strings.Index(s, `  "platforms": [`), strings.LastIndex(s, "}")
		s = strings.TrimRight(s[:i], ", \n") + "\n" + s[j:]
		s = strings.Replace(s, `"schema_version": "1.4"`, `"schema_version": "1.2"`, 1)
		return strings.Replace(s, `"min_engine": "0.5.0"`, `"min_engine": "0.3.0"`, 1)
	})
	set := f.mustPull()
	for _, b := range set.Info(f.now).Bundles {
		if b.Status != model.BundleMissing || !strings.Contains(b.Reason, "needs an index of version 1.4") {
			t.Errorf("%+v", b)
		}
	}
	if set.Rows.HasRows() || set.Rows.System("ivanti-epmm") != nil {
		t.Error("the rows are used")
	}
}
