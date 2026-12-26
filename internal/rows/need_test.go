package rows

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"provaset/internal/model"
	"provaset/internal/origin"
)

// invented makes a rows file with many packages, so that it needs several blocks.
func invented(r *rand.Rand, packages int) []string {
	id := func() string { return fmt.Sprintf("%d-%d", 2090+r.IntN(9), 1000+r.IntN(4000)) }
	list := func(used map[string]bool, n int) string {
		var ids []string
		for range n {
			if x := id(); !used[x] {
				used[x] = true
				ids = append(ids, x)
			}
		}
		slices.Sort(ids)
		if len(ids) == 0 {
			return ""
		}
		return `["` + strings.Join(ids, `","`) + `"]`
	}
	var out []string
	for i := range packages {
		name := fmt.Sprintf("pkg%04d", i)
		for _, binary := range []bool{false, true} {
			if binary && r.IntN(3) > 0 {
				continue
			}
			used := map[string]bool{}
			line := `{"package":"` + name + `"`
			if binary {
				line += `,"package_kind":"binary"`
			}
			n := 1 + r.IntN(40)
			if r.IntN(60) == 0 {
				n = 3000 // a kernel: longer than a block
			}
			for v := range 1 + r.IntN(3) {
				if ids := list(used, n); ids != "" {
					sep := `,`
					if v == 0 {
						line, sep = line+`,"fixed":{`, ""
					}
					line += fmt.Sprintf(`%s"%d.%d-1":%s`, sep, v+1, r.IntN(9), ids)
				}
			}
			line += "}"
			for _, status := range []string{"unfixed", "not_affected", "undetermined"} {
				if ids := list(used, r.IntN(6)); ids != "" {
					line += `,"` + status + `":` + ids
				}
			}
			out = append(out, line+"}")
		}
	}
	return out
}

// claims writes down what claims say, with the versions that they can be asked for.
func claims(list []origin.Claim) string {
	var out strings.Builder
	for _, c := range list {
		fmt.Fprintf(&out, "%s %v %q %v %+v %v", c.Release.Name, c.State, c.Bound, c.Before, *c.Row, c.Release.Versions)
		if c.Release.Bounds != nil {
			fmt.Fprint(&out, c.Release.Bounds())
		}
		out.WriteByte('\n')
	}
	return out.String()
}

// TestAShelfChangesNoAnswer compares two sets of the same files, one with every line in
// memory and one on a shelf, question by question.
func TestAShelfChangesNoAnswer(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	releases := map[string][]string{}
	for _, release := range []string{"11", "12", "13", "sid"} {
		releases[release] = invented(r, 200)
	}
	idx := &model.Index{Withdrawn: []model.Withdrawn{{ID: "CVE-2091-1234"}, {ID: "CVE-2092-2000"}}}
	for i := range 200 {
		idx.RevokedRows = append(idx.RevokedRows, model.RevokedRow{ID: fmt.Sprintf("CVE-%d-%d", 2090+i%9, 1000+i), Distro: "debian", Release: "12", Package: fmt.Sprintf("pkg%04d", i)})
	}
	load := func(shelve bool) *Data {
		shelf := NewShelf(idx)
		var loaded []Loaded
		for _, release := range []string{"11", "12", "13", "sid"} {
			text := rowsText("debian", release, releases[release]...)
			f := parseText(t, rowsEntry("debian", release, len(releases[release])), text)
			if len(f.Skipped) > 0 {
				t.Fatalf("skipped %+v", f.Skipped[0])
			}
			if shelve {
				if shelf.Put(f, []byte(text)); f.packages != nil || len(f.shelf.packed) < 3 {
					t.Fatalf("%s is in %d blocks", release, len(f.shelf.packed))
				}
			}
			loaded = append(loaded, Loaded{Entry: f.Entry, File: f, Status: model.BundleCurrent})
		}
		return NewFrom(shelf, loaded, idx)
	}
	memory, shelf := load(false), load(true)

	if !reflect.DeepEqual(memory.known, shelf.known) || !reflect.DeepEqual(memory.named(), shelf.named()) || !reflect.DeepEqual(memory.binaries, shelf.binaries) {
		t.Error("the files say something else together")
	}
	if a, b := memory.Bundles(), shelf.Bundles(); !reflect.DeepEqual(a, b) {
		t.Errorf("bundles %+v and %+v", a[1], b[1])
	}
	if !reflect.DeepEqual(memory.Listing(), shelf.Listing()) {
		t.Error("the listings differ")
	}
	for range 40 {
		id := fmt.Sprintf("CVE-%d-%d", 2090+r.IntN(9), 1000+r.IntN(4000))
		if a, b := memory.Statements(id), shelf.Statements(id); !reflect.DeepEqual(a, b) {
			t.Fatalf("%s: %d statements and %d", id, len(a), len(b))
		}
		p := origin.Package{Name: "x", Source: fmt.Sprintf("pkg%04d", r.IntN(210)), Version: "1.4-1", Ecosystem: model.EcosystemDeb}
		if a, b := claims(memory.Claims(id, "debian", p, "")), claims(shelf.Claims(id, "debian", p, "")); a != b {
			t.Fatalf("%s: claims\n%s\nand\n%s", id, a, b)
		}
	}
	for _, release := range []string{"11", "12", "13", "14"} {
		pkgs := map[string]model.PkgFact{}
		for i := range 200 {
			if name := fmt.Sprintf("pkg%04d", i); r.IntN(3) == 0 {
				pkgs[name] = pkg(fmt.Sprintf("%d.%d-1", 1+r.IntN(4), r.IntN(9)), "", "")
			} else if r.IntN(3) == 0 {
				pkgs[name+"-bin"] = pkg(fmt.Sprintf("%d.%d-1", 1+r.IntN(4), r.IntN(9)), name, "")
			}
		}
		facts := hostFacts("debian", release, pkgs)
		a, b := memory.Host(facts), shelf.Host(facts)
		for what, same := range map[string]bool{"IDs": reflect.DeepEqual(a.IDs(), b.IDs()), "Clean": slices.Equal(slices.Sorted(slices.Values(a.Clean())), slices.Sorted(slices.Values(b.Clean()))), "withoutRow": reflect.DeepEqual(a.withoutRow, b.withoutRow), "NotChecked": reflect.DeepEqual(a.NotChecked, b.NotChecked)} {
			if !same {
				t.Errorf("release %s: %s is not the same", release, what)
			}
		}
		if release != "14" && len(a.IDs()) < 300 {
			t.Errorf("release %s: only %d answers were compared", release, len(a.IDs()))
		}
		for i, id := range a.IDs() {
			if i%7 > 0 {
				continue
			}
			if x, y := memory.Finding(a, id, nil), shelf.Finding(b, id, nil); !reflect.DeepEqual(x, y) {
				t.Fatalf("release %s, %s: %+v and %+v", release, id, x, y)
			}
		}
	}
}

// TestOnlyWhatIsAskedForIsOpened counts work and not time: a machine with ten packages
// opens at most ten blocks of a file, and a second question none.
func TestOnlyWhatIsAskedForIsOpened(t *testing.T) {
	lines := invented(rand.New(rand.NewPCG(3, 4)), 2000)
	text := rowsText("debian", "12", lines...)
	f := parseText(t, rowsEntry("debian", "12", len(lines)), text)
	shelf := NewShelf(nil)
	shelf.Put(f, []byte(text))
	d := NewFrom(shelf, []Loaded{{Entry: f.Entry, File: f, Status: model.BundleCurrent}}, nil)
	own := d.For(&model.OSFact{ID: "debian", VersionID: "12"})
	if own == d || own.For(&model.OSFact{ID: "debian"}) != own || d.For(&model.OSFact{ID: "alpine"}) != d {
		t.Fatal("the data for a machine is made once, for the distribution of the machine")
	}
	asked := own.tables[0].asked
	for i := range 10 {
		key := fmt.Sprintf("pkg%04d", i*200)
		first := own.tables[0].at(key)
		if len(first) == 0 || first[0] != own.tables[0].at(key)[0] {
			t.Fatalf("%s: a second question gets other lines", key)
		}
	}
	if len(asked.have) != 10 || d.tables[0].asked != nil {
		t.Errorf("%d packages are kept", len(asked.have))
	}
	last := asked.last
	if own.tables[0].at("pkg0001"); asked.last == last {
		t.Error("another block was not opened")
	}
	if own.tables[0].at("aaa") != nil || own.tables[0].at("zzz") != nil || own.tables[0].at("pkg0001x") != nil || own.tables[0].at("binary:nothing") != nil {
		t.Error("a package without a line has one")
	}
}

// TestAShelfForMany: files are put there by several goroutines, and machines are judged
// side by side.
func TestAShelfForMany(t *testing.T) {
	shelf := NewShelf(nil)
	loaded := make([]Loaded, 6)
	var wg sync.WaitGroup
	for i := range loaded {
		wg.Go(func() {
			lines := invented(rand.New(rand.NewPCG(uint64(i), 9)), 100)
			text := rowsText("debian", fmt.Sprint(10+i), lines...)
			f := parseText(t, rowsEntry("debian", fmt.Sprint(10+i), len(lines)), text)
			shelf.Put(f, []byte(text))
			loaded[i] = Loaded{Entry: f.Entry, File: f, Status: model.BundleCurrent}
		})
	}
	wg.Wait()
	d := NewFrom(shelf, loaded, nil)
	facts := func() *model.Facts {
		pkgs := map[string]model.PkgFact{}
		for i := range 100 {
			pkgs[fmt.Sprintf("pkg%04d", i)] = pkg("1.5-1", "", "")
		}
		return hostFacts("debian", "12", pkgs)
	}
	want := d.Host(facts()).IDs()
	for range 8 {
		wg.Go(func() {
			if got := d.Host(facts()).IDs(); !slices.Equal(got, want) {
				t.Errorf("%d and %d CVEs", len(got), len(want))
			}
			d.Statements("CVE-2091-1500")
		})
	}
	wg.Wait()
}

func TestABlockThatWasChangedGivesNoAnswer(t *testing.T) {
	text := rowsText("debian", "12", `{"package":"openssl","fixed":{"3.0-2":["2099-0001"]}}`)
	f := parseText(t, rowsEntry("debian", "12", 1), text)
	shelf := NewShelf(nil)
	shelf.Put(f, []byte(text))
	d := NewFrom(shelf, []Loaded{{Entry: f.Entry, File: f, Status: model.BundleCurrent}}, nil)
	f.shelf.packed[0] = f.shelf.packed[0][:len(f.shelf.packed[0])/2]
	ends := func(what string, f func()) {
		t.Helper()
		defer func() {
			if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "a block cannot be opened") {
				t.Errorf("%s: recovered %v", what, r)
			}
		}()
		f()
	}
	ends("the statements", func() { d.Statements("CVE-2099-0001") })
	ends("the listing", func() { d.Listing() })
	ends("a host", func() {
		d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"openssl": pkg("3.0-1", "", "")}))
	})
}

// FuzzShelf reads any text as the lines of a file. Whatever the parser takes says the same
// with the lines in memory and in blocks.
func FuzzShelf(f *testing.F) {
	for _, s := range []string{
		`{"package":"a","unfixed":["2099-0001"]}` + "\n" + `{"package":"a","package_kind":"binary","fixed":{"1.0-1":["2099-0002"]}}` + "\n" + `{"package":"b","not_affected":["2099-0001"]}`,
		`{"package":"a","unfixed":["2099-0001"]}` + "\n" + `{"package":"b","x":1}` + "\n\n" + `{"package":"c","undetermined":["2099-0001"]}`,
		`{"package":"\u0061","ranges":[{"introduced":"1","fixed":"2","ids":["2099-0001"]}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, lines []byte) {
		raw := append([]byte(rowsText("debian", "12")), lines...)
		if len(lines) > 0 && lines[len(lines)-1] != '\n' {
			raw = append(raw, '\n')
		}
		read := func() *File {
			records := strings.Count(string(raw), "\n") - 1
			file, err := Parse(rowsEntry("debian", "12", records), raw)
			if err != nil {
				return nil
			}
			return file
		}
		memory, shelved := read(), read()
		if memory == nil {
			return
		}
		shelf := NewShelf(nil)
		shelf.Put(shelved, raw)
		a := NewFrom(NewShelf(nil), []Loaded{{Entry: memory.Entry, File: memory, Status: model.BundleCurrent}}, nil)
		b := NewFrom(shelf, []Loaded{{Entry: shelved.Entry, File: shelved, Status: model.BundleCurrent}}, nil)
		if !reflect.DeepEqual(a.Listing(), b.Listing()) || !reflect.DeepEqual(a.named(), b.named()) || !reflect.DeepEqual(a.known, b.known) {
			t.Fatalf("%q says something else on the shelf: %+v and %+v, %v and %v, %v and %v", lines, a.Listing(), b.Listing(), a.named(), b.named(), a.known, b.known)
		}
		pkgs := map[string]model.PkgFact{}
		for key, lines := range memory.packages {
			pkgs[lines[0].name] = pkg("1.0-1", "", "")
			if got := b.tables[0].at(key); len(got) != len(lines) {
				t.Fatalf("%q: %d lines and %d", key, len(lines), len(got))
			}
		}
		if x, y := a.Host(hostFacts("debian", "12", pkgs)).IDs(), b.Host(hostFacts("debian", "12", pkgs)).IDs(); !slices.Equal(x, y) {
			t.Fatalf("%q: %v and %v", lines, x, y)
		}
	})
}
