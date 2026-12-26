package rows

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/spectest"
)

var feedTime = time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)

// rowsEntry is the index entry of a rows file with invented data.
func rowsEntry(distro, release string, records int) model.Bundle {
	yes := true
	b := model.Bundle{
		Kind: model.BundleRows, Distro: distro, Release: release, Complete: &yes, Records: records,
		Feed: "test-feed", FeedTime: feedTime, URL: "https://feed.example/{id}", Licence: "CC0-1.0",
		Batch: &model.BatchApproval{ApprovedBy: "Jane Example", ReportSHA256: strings.Repeat("ab", 32)},
	}
	b.Path = model.BundlePath(b)
	return b
}

func ecosystem(distro string) string {
	switch distro {
	case "alpine":
		return "apk"
	case "rhel":
		return "rpm"
	}
	return "deb"
}

// rowsText is a rows file: the header that belongs to the entry and the
// lines.
func rowsText(distro, release string, lines ...string) string {
	head := `{"kind":"rows","schema_version":"1.0","distro":"` + distro + `","release":"` + release + `","ecosystem":"` + ecosystem(distro) +
		`","package_kind":"source","feed":"test-feed","feed_time":"2026-12-23T18:00:00Z","url":"https://feed.example/{id}","licence":"CC0-1.0","subscription":"Example Pro"}`
	return head + "\n" + strings.Join(lines, "\n") + "\n"
}

func parseRows(t testing.TB, distro, release string, lines ...string) *File {
	t.Helper()
	return parseText(t, rowsEntry(distro, release, len(lines)), rowsText(distro, release, lines...))
}

// parseText reads a file and remembers its text, for the second run on a shelf.
func parseText(t testing.TB, e model.Bundle, text string) *File {
	t.Helper()
	f, err := Parse(e, []byte(text))
	if err != nil {
		t.Fatalf("%s %s: %v", e.Distro, e.Release, err)
	}
	texts.Store(f, text)
	return f
}

// Every test of this package runs twice: with the lines of the files in memory, and with
// the files on a shelf, as the scanner has them. The answers have to be the same.
var (
	onShelf bool
	texts   sync.Map // *File to its text
)

func TestMain(m *testing.M) {
	flag.Parse()
	code := m.Run()
	if bench := flag.Lookup("test.bench"); code == 0 && (bench == nil || bench.Value.String() == "") {
		onShelf = true
		if code = m.Run(); code != 0 {
			fmt.Println("the tests passed with the files in memory and failed with the files on a shelf")
		}
	}
	os.Exit(code)
}

// data puts files together as current copies.
func data(idx *model.Index, files ...*File) *Data {
	var l []Loaded
	shelf := NewShelf(idx)
	for _, f := range files {
		if text, known := texts.Load(f); onShelf && known {
			// A file belongs to one shelf, and some tests use one twice.
			f, _ = Parse(f.Entry, []byte(text.(string)))
			shelf.Put(f, []byte(text.(string)))
		}
		l = append(l, Loaded{Entry: f.Entry, File: f, Status: model.BundleCurrent})
	}
	return NewFrom(shelf, l, idx)
}

func hostFacts(distro, version string, pkgs map[string]model.PkgFact) *model.Facts {
	manager := map[string]string{"alpine": model.ManagerAPK, "rhel": model.ManagerRPM}[distro]
	if manager == "" {
		manager = model.ManagerDpkg
	}
	for name, p := range pkgs {
		p.Manager = manager
		pkgs[name] = p
	}
	return &model.Facts{OS: &model.OSFact{ID: distro, VersionID: version}, Pkg: pkgs}
}

func pkg(version, source, sourceVersion string) model.PkgFact {
	return model.PkgFact{Version: version, Source: source, SourceVersion: sourceVersion}
}

// expect checks which CVEs a host result calls affected, not affected and
// without a row. Ids are written without "CVE-".
func expect(t *testing.T, r *HostResult, affected, clean, without string) {
	t.Helper()
	state := func(s State) string {
		var out []string
		seen := map[ID]bool{}
		for id := range r.affected {
			seen[id] = true
		}
		for id := range r.clean {
			seen[id] = true
		}
		for id := range seen {
			if r.State(id.String(), nil) == s {
				out = append(out, strings.TrimPrefix(id.String(), "CVE-"))
			}
		}
		return sorted(out)
	}
	var none []string
	for id := range r.withoutRow {
		none = append(none, strings.TrimPrefix(id.String(), "CVE-"))
	}
	if got := state(Affected); got != affected {
		t.Errorf("affected: %q, want %q", got, affected)
	}
	if got := state(NotAffected); got != clean {
		t.Errorf("not affected: %q, want %q", got, clean)
	}
	if got := sorted(none); got != without {
		t.Errorf("without a row: %q, want %q", got, without)
	}
}

func sorted(list []string) string {
	for i := range list {
		for j := i; j > 0 && list[j] < list[j-1]; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	return strings.Join(list, " ")
}

func contains(t *testing.T, what, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("%s: %q does not contain %q", what, text, p)
		}
	}
}

func gz(t testing.TB, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// example loads schema/testdata/bundles.
func example(t testing.TB) (*model.Index, *Data) {
	t.Helper()
	dir := filepath.Join(spectest.RepoRoot(t), "schema", "testdata", "bundles")
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var idx model.Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	var loaded []Loaded
	shelf := NewShelf(&idx)
	for _, b := range idx.Bundles {
		packed, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(b.Path)))
		if err != nil {
			t.Fatal(err)
		}
		text, err := Unpack(packed, b.RawSize)
		if err != nil {
			t.Fatalf("%s: %v", b.Path, err)
		}
		f, err := Parse(b, text)
		if err != nil {
			t.Fatalf("%s: %v", b.Path, err)
		}
		if len(f.Skipped) > 0 {
			t.Fatalf("%s: skipped %+v", b.Path, f.Skipped)
		}
		if onShelf {
			shelf.Put(f, text)
		}
		loaded = append(loaded, Loaded{Entry: b, File: f, Status: model.BundleCurrent})
	}
	return &idx, NewFrom(shelf, loaded, &idx)
}
