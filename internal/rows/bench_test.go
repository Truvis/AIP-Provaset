package rows

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"provaset/internal/model"
)

// The measurements behind the targets of docs/COVERAGE.md section 1, rule 9.
// Without the environment variables the data is invented and has the size of
// the real feeds: two million rows in twelve releases.
//
//	PROVASET_BENCH_BUNDLES  a content directory with index.json and bundles
//	PROVASET_BENCH_FACTS    a facts document to evaluate against it
func benchFiles(b testing.TB) (entries []model.Bundle, packed [][]byte) {
	b.Helper()
	if dir := os.Getenv("PROVASET_BENCH_BUNDLES"); dir != "" {
		raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
		if err != nil {
			b.Fatal(err)
		}
		var idx model.Index
		if err := json.Unmarshal(raw, &idx); err != nil {
			b.Fatal(err)
		}
		for _, e := range idx.Bundles {
			data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(e.Path)))
			if err != nil {
				b.Fatal(err)
			}
			entries, packed = append(entries, e), append(packed, data)
		}
		return entries, packed
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	for release := range 12 {
		var lines []string
		for p := range 2000 {
			// One package in a hundred is a kernel with most of the rows.
			versions, perVersion := 4, 4
			if p%100 == 0 {
				versions, perVersion = 70, 100
			}
			fixed := map[string][]string{}
			n := 0
			for v := range versions {
				var ids []string
				for range perVersion {
					n += 1 + rnd.IntN(3)
					ids = append(ids, fmt.Sprintf("2099-%d", 100000+n))
				}
				fixed[fmt.Sprintf("1.%d-%d+deb12u%d", v, p%9+1, release)] = ids
			}
			text, _ := json.Marshal(map[string]any{"package": fmt.Sprintf("pkg%05d", p), "fixed": fixed})
			lines = append(lines, string(text))
		}
		e := rowsEntry("debian", fmt.Sprint(10+release), len(lines))
		raw := []byte(rowsText("debian", e.Release, lines...))
		e.RawSize = int64(len(raw))
		entries, packed = append(entries, e), append(packed, gz(b, raw))
	}
	return entries, packed
}

func loadAll(b testing.TB, entries []model.Bundle, packed [][]byte) *Data {
	loaded := make([]Loaded, len(entries))
	var wg sync.WaitGroup
	for i := range entries {
		wg.Go(func() {
			raw, err := Unpack(packed[i], entries[i].RawSize)
			if err != nil {
				b.Error(err)
				return
			}
			f, err := Parse(entries[i], raw)
			if err != nil {
				b.Errorf("%s: %v", entries[i].Path, err)
				return
			}
			loaded[i] = Loaded{Entry: entries[i], File: f, Status: model.BundleCurrent}
		})
	}
	wg.Wait()
	return New(loaded, nil)
}

func benchFacts(b testing.TB) *model.Facts {
	if file := os.Getenv("PROVASET_BENCH_FACTS"); file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			b.Fatal(err)
		}
		var f model.Facts
		if err := json.Unmarshal(raw, &f); err != nil {
			b.Fatal(err)
		}
		return &f
	}
	pkgs := map[string]model.PkgFact{}
	for p := range 500 {
		source := fmt.Sprintf("pkg%05d", p*3)
		pkgs["lib"+source] = pkg("1.2-3", source, "")
	}
	return hostFacts("debian", "12", pkgs)
}

func BenchmarkLoad(b *testing.B) {
	entries, packed := benchFiles(b)
	b.ReportAllocs()
	rows := 0
	for b.Loop() {
		d := loadAll(b, entries, packed)
		rows = 0
		for _, t := range d.tables {
			rows += t.File.Rows
		}
	}
	b.ReportMetric(float64(rows), "rows")
}

func BenchmarkHost(b *testing.B) {
	entries, packed := benchFiles(b)
	d := loadAll(b, entries, packed)
	facts := benchFacts(b)
	b.ReportAllocs()
	n := 0
	for b.Loop() {
		r := d.Host(facts)
		ids := r.IDs()
		n = len(ids)
		for _, id := range ids {
			if d.Finding(r, id, nil) == nil {
				b.Fatal(strings.Join(ids, " "))
			}
		}
	}
	b.ReportMetric(float64(n), "findings")
}
