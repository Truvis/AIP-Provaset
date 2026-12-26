package makers

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"provaset/internal/cve"
	"provaset/internal/scheme"
)

type vectorFile struct {
	Head      json.RawMessage
	Lines     []json.RawMessage
	Questions []struct {
		Name, Version, System, Branch, Said string
		Patches, KBs                        []string
		Unless                              map[string][]string
	}
}

func (v *vectorFile) text() []byte {
	var out bytes.Buffer
	for _, l := range append([]json.RawMessage{v.Head}, v.Lines...) {
		out.Write(l)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// The answers of the reference in Python (provaforge/cvelist/vectors.py): for every bound
// of every file the version itself, the one below and the one above, a version of a
// branch that has ended, one that no record names, and texts that are no version. The
// file in testdata has a part of the flaws of every real file. PROVASET_JUDGE_VECTORS
// names one with all of them.
func TestTheAnswersOfTheReference(t *testing.T) {
	// The second file is about programs on Windows: provaforge.cvelist programs, then vectors with --flaws 12.
	files := []string{"testdata/judge.json", "testdata/judge-windows-programs.json"}
	if more := os.Getenv("PROVASET_JUDGE_VECTORS"); more != "" {
		files = append(files, more)
	}
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var all []vectorFile
		if err := json.Unmarshal(raw, &all); err != nil {
			t.Fatal(err)
		}
		questions, answers, schemes := 0, map[Answer]int{}, map[string]bool{}
		for i := range all {
			v := &all[i]
			f, err := Parse(v.text())
			if err != nil {
				t.Errorf("%.120s: %v", v.Head, err)
				continue
			}
			schemes[f.Scheme] = true
			wrong, at := 0, map[string][]Said{}
			for _, q := range v.Questions {
				questions++
				said, known, err := f.Judge(q.Name, Question{Version: q.Version, Patches: q.Patches, System: q.System, Branch: q.Branch, KBs: q.KBs})
				got := letters(said, answers)
				if err != nil {
					got = "-"
				}
				if !known || got != q.Said {
					t.Errorf("%s: %s %q %v: %s, want %s", f.Distro, q.Name, q.Version+q.Branch, q.Patches, got, q.Said)
					wrong++
				}
				if d := advice(f, q.Name, q.Version, said, at); d != "" {
					t.Errorf("%s: %s %q: %s", f.Distro, q.Name, q.Version, d)
					wrong++
				}
				open := map[string][]string{}
				for _, x := range said {
					for _, u := range x.Unless {
						open[x.ID.Short()] = append(open[x.ID.Short()], u.Patch)
					}
				}
				if !maps.EqualFunc(open, q.Unless, slices.Equal) {
					t.Errorf("%s: %q: unless %v, want %v", f.Distro, q.Version, open, q.Unless)
					wrong++
				}
				if wrong > 5 {
					break
				}
			}
		}
		if len(schemes) < 25 && name == files[0] {
			t.Errorf("the vectors have only %d schemes", len(schemes))
		}
		t.Logf("%s: %d files, %d questions, answers %v", name, len(all), questions, answers)
	}
}

func letters(said []Said, count map[Answer]int) string {
	said = slices.Clone(said)
	slices.SortFunc(said, func(a, b Said) int { return strings.Compare(a.ID.Short(), b.ID.Short()) }) // as in a file
	out := make([]byte, len(said))
	for i, x := range said {
		out[i] = "AUG"[x.Answer]
		count[x.Answer]++
		if (x.Answer == Unknown) != (x.Why != "") || x.Answer != Affected && x.Fixed+x.Later != "" {
			return fmt.Sprintf("%s has the answer %v, the reason %q and the repair %q", x.ID, x.Answer, x.Why, x.Fixed+x.Later)
		}
	}
	return string(out)
}

// advice makes sure that a version which a finding names as the repair is above the
// installed one and does not have the flaw by the same file.
// at keeps the answers for each version that was asked for.
func advice(f *File, name, version string, said []Said, at map[string][]Said) string {
	for _, x := range said {
		for _, v := range []string{x.Fixed, x.Later} {
			if v == "" || x.Answer != Affected || f.Scheme == schemeKB {
				continue
			}
			key := name + " " + v
			if at[key] == nil {
				at[key], _, _ = f.Judge(name, Question{Version: v})
			}
			i, known := slices.BinarySearchFunc(at[key], x.ID, func(y Said, id cve.ID) int { return cmp.Compare(y.ID, id) })
			if !known || at[key][i].Answer == Affected {
				return fmt.Sprintf("%s should be repaired in %s, and the file calls that version affected", x.ID, v)
			}
			s, _ := scheme.Get(f.Scheme)
			if l := f.about(name); f.Name == "" && l != nil { // a line can have a scheme of its own
				s, _ = l.scheme(&f.Header)
			}
			a, _ := s.Parse(version)
			b, _ := s.Parse(v)
			if order, ok := scheme.Compare(a, b); ok && order >= 0 {
				return fmt.Sprintf("%s is named as the repair of %s", v, x.ID)
			}
		}
	}
	return ""
}

const panos = `{"kind":"rows","schema_version":"1.3","distro":"panos","release":"all","ecosystem":"device","package_kind":"binary","scheme":"panos","feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"none"}` + "\n"

func file(t *testing.T, text string) *File {
	t.Helper()
	f, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func one(t *testing.T, f *File, name string, q Question, id string) Said {
	t.Helper()
	want, _ := cve.ParseCVE("CVE-" + id)
	said, known, err := f.Judge(name, q)
	if !known || err != nil {
		t.Fatal(known, err)
	}
	for _, x := range said {
		if x.ID == want {
			return x
		}
	}
	t.Fatalf("nothing about %s", id)
	return Said{}
}

func TestTheAdvice(t *testing.T) {
	f := file(t, panos+`{"package":"panos","ranges":[{"introduced":"10.2.0","fixed":"10.2.4-h16","ids":["2099-0001"]},{"introduced":"10.2.5","fixed":"10.2.7-h3","ids":["2099-0001"]},{"introduced":"9.1.0","ids":["2099-0001"]},{"introduced":"11.1.0","fixed":"11.1.2","ids":["2099-0001"]}]}`+"\n")
	for _, c := range []struct{ version, fixed, later string }{
		{"10.2.3", "10.2.4-h16", ""},
		{"10.2.4-h2", "10.2.4-h16", ""},
		{"10.2.6", "10.2.7-h3", ""},
		{"9.1.19", "", "10.2.4-h16"}, // the branch gets no repair, and the next one that has one is named
		{"11.1.1", "11.1.2", ""},
	} {
		if x := one(t, f, "panos", Question{Version: c.version}, "2099-0001"); x.Answer != Affected || x.Fixed != c.fixed || x.Later != c.later {
			t.Errorf("%s: %+v", c.version, x)
		}
	}
}

func TestARepairThatLeavesTheVersion(t *testing.T) {
	text := strings.Replace(panos, `"panos"`, `"ivanti-epmm"`, 1)
	text = strings.Replace(text, `"scheme":"panos"`, `"scheme":"ivanti"`, 1)
	f := file(t, text+`{"package":"ivanti-epmm","ranges":[{"introduced":"12.5.0.0","fixed":"12.5.0.9","ids":["2099-0001","2099-0002"]}],"else_unknown":["2099-0002"],`+
		`"unless":[{"patch":"RPM 2026-01","where":"in the list of installed packages of the appliance","from":"12.5.0.0","below":"12.5.0.5","ids":["2099-0001"]}]}`+"\n")
	for _, c := range []struct {
		name    string
		version string
		patches []string
		want    Answer
		unless  int
	}{
		{"nobody looked", "12.5.0.1", nil, Affected, 1},
		{"somebody looked, and there is none", "12.5.0.1", []string{}, Affected, 0},
		{"another patch is there", "12.5.0.1", []string{"RPM 2025-09"}, Affected, 0},
		{"the patch is there", "12.5.0.1", []string{"rpm 2026-01"}, Good, 0},
		{"the patch is not for this version", "12.5.0.5", nil, Affected, 0},
		{"nor does it help there", "12.5.0.5", []string{"RPM 2026-01"}, Affected, 0},
	} {
		x := one(t, f, "ivanti-epmm", Question{Version: c.version, Patches: c.patches}, "2099-0001")
		if x.Answer != c.want || len(x.Unless) != c.unless {
			t.Errorf("%s: %+v", c.name, x)
		}
		if other := one(t, f, "ivanti-epmm", Question{Version: c.version, Patches: c.patches}, "2099-0002"); other.Answer != Affected || other.Unless != nil {
			t.Errorf("%s: a flaw that the patch does not name: %+v", c.name, other)
		}
	}
}

// Ivanti's record of CVE-2023-46805 calls every older version of Connect Secure good, and
// 9.1R17 is open (docs/ATTACKED_FIRST.md 2.3).
func TestConnectSecure(t *testing.T) {
	raw, err := os.ReadFile("testdata/judge.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []vectorFile
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	for i := range all {
		if !strings.Contains(string(all[i].Head), `"ivanti-connect-secure"`) {
			continue
		}
		f := file(t, string(all[i].text()))
		if x := one(t, f, "ivanti-connect-secure", Question{Version: "9.1R17"}, "2023-46805"); x.Answer == Good {
			t.Errorf("%+v", x)
		}
		return
	}
	t.Fatal("no file about Connect Secure")
}

func TestFilesThatAreRefused(t *testing.T) {
	good := `{"package":"panos","ranges":[{"introduced":"10.2.0","fixed":"10.2.4","ids":["2099-0001","2099-0002"]}],"listed":{"9.1.1":["2099-0003"]},"repaired":[{"from":"10.2.4","ids":["2099-0001"]}],"unknown":[{"from":"9.1.1","ids":["2099-0003"]}],"else_unknown":["2099-0002"],"undetermined":["2099-0004"]}`
	file(t, panos+good+"\n")
	for name, c := range map[string]struct{ old, new string }{
		"another format":                   {`"schema_version":"1.3"`, `"schema_version":"1.2"`},
		"a package manager":                {`"ecosystem":"device"`, `"ecosystem":"deb"`},
		"a scheme that nobody knows":       {`"scheme":"panos"`, `"scheme":"guess"`},
		"a member that nobody knows":       {`"else_unknown"`, `"else_good"`},
		"a member twice":                   {`"undetermined"`, `"package":"x","undetermined"`},
		"a version of another form":        {`"fixed":"10.2.4"`, `"fixed":"10.2.x"`},
		"a range that ends in front":       {`"fixed":"10.2.4"`, `"fixed":"10.1.9"`},
		"a range over two branches":        {`"fixed":"10.2.4"`, `"fixed":"11.0.0"`},
		"ids in no order":                  {`["2099-0001","2099-0002"]`, `["2099-0002","2099-0001"]`},
		"an empty list":                    {`"else_unknown":["2099-0002"]`, `"else_unknown":[]`},
		"open and answered":                {`"undetermined":["2099-0004"]`, `"undetermined":["2099-0001"]`},
		"another system than the header":   {`"package":"panos"`, `"package":"fortios"`},
		"the members of a branch":          {`"undetermined"`, `"unfixed":["2099-0009"],"undetermined"`},
		"a patch for a flaw not named":     {`"undetermined"`, `"unless":[{"patch":"x","ids":["2099-0009"]}],"undetermined"`},
		"a patch without a name":           {`"undetermined"`, `"unless":[{"patch":"","ids":["2099-0001"]}],"undetermined"`},
		"no address":                       {`"url":"https://www.cve.org/CVERecord?id={id}"`, `"url":""`},
		"two lines about one system":       {good, good + "\n" + good},
		"a name for a system":              {`"scheme":"panos"`, `"scheme":"panos","name":"PAN-OS"`},
		"KB numbers without a branch":      {`"scheme":"panos"`, `"scheme":"kb"`},
		"nothing behind the header":        {good + "\n", ""},
		"no line feed at the end":          {`"2099-0004"]}` + "\n", `"2099-0004"]}`},
		"a control character in a version": {`"9.1.1":["2099-0003"]`, `"9.1.1\u0000":["2099-0003"]`},
	} {
		text := strings.Replace(panos+good+"\n", c.old, c.new, 1)
		if text == panos+good+"\n" {
			t.Errorf("%s: nothing was changed", name)
		} else if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

const programs = `{"kind":"rows","schema_version":"1.3","distro":"maker-x","release":"all","ecosystem":"program","package_kind":"binary","scheme":"early2","feed":"maker-x","feed_time":"2026-12-25T00:00:00Z","url":"https://example.org/{id}","licence":"none"}` + "\n"

// In a file about many programs a bad line costs its own program, and the report names it.
func TestABadLineAboutOneOfManyPrograms(t *testing.T) {
	line := func(name, version string) string {
		return `{"package":"` + name + `","ranges":[{"introduced":"1.0","fixed":"` + version + `","ids":["2099-0001"]}]}` + "\n"
	}
	f := file(t, programs+line("a", "1.2")+line("b", "wrong")+line("c", "1.4"))
	if len(f.Skipped) != 1 || f.Skipped[0].Name != "b" || f.Skipped[0].Line != 3 || !slices.Equal(f.Names(), []string{"a", "c"}) || f.Statements != 2 {
		t.Errorf("%+v, %v, %d", f.Skipped, f.Names(), f.Statements)
	}
	for name, known := range map[string]bool{"a": true, "b": false, "c": true, "d": false, "": false} {
		if _, ok, err := f.Judge(name, Question{Version: "1.1"}); ok != known || err != nil {
			t.Errorf("%q is known: %v, %v", name, ok, err)
		}
	}
	if _, err := Parse([]byte(programs + line("b", "1.2") + line("a", "1.2"))); err == nil {
		t.Error("lines in no order were read")
	}
	if _, err := Parse([]byte(programs + line("a", "1.2") + line("a", "1.4"))); err == nil {
		t.Error("a program with two lines was read")
	}
	if _, err := Parse([]byte(programs + line("a", "wrong"))); err == nil {
		t.Error("a file without a usable line was read")
	}
	// A library has other signs in its name.
	libs := strings.Replace(strings.Replace(programs, `"program"`, `"lib"`, 1), `"maker-x"`, `"npm"`, 1)
	if f := file(t, libs+line("@scope/name", "1.2")+line("org.apache:x", "1.2")); len(f.Names()) != 2 {
		t.Error(f.Names())
	}
}

func FuzzParse(f *testing.F) {
	f.Add(panos + `{"package":"panos","ranges":[{"introduced":"10.2.0","fixed":"10.2.4","ids":["2099-0001"]}]}` + "\n")
	f.Add(programs + `{"package":"a","scheme":"zimbra","listed":{"9.0.0-P1":["2099-0001"]},"unless":[{"patch":"x","ids":["2099-0001"]}]}` + "\n")
	f.Fuzz(func(t *testing.T, text string) {
		x, err := Parse([]byte(text))
		if err != nil {
			return
		}
		for _, name := range x.Names() {
			for _, v := range []string{"10.2.3", "9.0.0-P1", "", "1"} {
				said, known, _ := x.Judge(name, Question{Version: v})
				if !known || letters(said, map[Answer]int{}) == "" && len(said) > 0 {
					t.Error(name, v, said)
				}
			}
		}
	})
}
