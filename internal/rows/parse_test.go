package rows

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/spectest"
	"provaset/internal/vercmp"
	"provaset/schema"
)

func TestID(t *testing.T) {
	for _, s := range []string{"CVE-1999-0001", "CVE-2023-5363", "CVE-2026-123158", "CVE-2024-999999999999", "CVE-0000-0000"} {
		id, ok := ParseCVE(s)
		if !ok || id.String() != s {
			t.Errorf("%s: ok %v, back as %s", s, ok, id)
		}
	}
	for _, s := range []string{
		"", "CVE-", "2023-5363", "CVE-2023-536", "CVE-2023-05363", "CVE-2023-1234567890123", "CVE-2023-53a3",
		"CVE-23-5363", "CVE-2023_5363", "cve-2023-5363", "CVE-2023-5363 ", "CVE-+023-5363", "DSA-5532-1", "PLATFORM-EOL",
	} {
		if id, ok := ParseCVE(s); ok {
			t.Errorf("%q was read as %s", s, id)
		}
	}
}

func TestUnpack(t *testing.T) {
	raw := bytes.Repeat([]byte("one line of text\n"), 1000)
	packed := gz(t, raw)
	if got, err := Unpack(packed, int64(len(raw))); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("a good file: %d bytes, %v", len(got), err)
	}
	damaged := bytes.Clone(packed)
	damaged[len(damaged)-6] ^= 0xff // in the checksum
	cases := []struct {
		name   string
		packed []byte
		size   int64
		want   string
	}{
		{"longer than the index says", packed, int64(len(raw)) - 1, "more than the 16999 bytes"},
		{"shorter than the index says", packed, int64(len(raw)) + 1, "unpacks to 17000 bytes"},
		{"two members", append(bytes.Clone(packed), packed...), int64(len(raw)), "follow the gzip data"},
		{"something behind it", append(bytes.Clone(packed), 'x'), int64(len(raw)), "follow the gzip data"},
		{"wrong checksum", damaged, int64(len(raw)), "damaged gzip data"},
		{"cut off", packed[:len(packed)-12], int64(len(raw)), "gzip data"},
		{"not gzip", raw, int64(len(raw)), "not a gzip file"},
		{"empty", nil, 1, "not a gzip file"},
		{"raw_size over the cap", packed, model.MaxBundleRawBytes + 1, "outside 1.."},
		{"raw_size zero", packed, 0, "outside 1.."},
	}
	for _, c := range cases {
		got, err := Unpack(c.packed, c.size)
		if err == nil || !strings.Contains(err.Error(), c.want) || got != nil {
			t.Errorf("%s: %d bytes, error %v, want %q", c.name, len(got), err, c.want)
		}
	}
}

// A small file that unpacks to a very large one is stopped at the size the
// index gives, and not after it was unpacked.
func TestUnpackStopsEarly(t *testing.T) {
	bomb := gz(t, make([]byte, 96<<20))
	if len(bomb) > 1<<20 {
		t.Fatalf("the test file has %d bytes", len(bomb))
	}
	allocated := testing.AllocsPerRun(1, func() {
		if _, err := Unpack(bomb, 4096); err == nil || !strings.Contains(err.Error(), "more than the 4096 bytes") {
			t.Errorf("error %v", err)
		}
	})
	r := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			Unpack(bomb, 4096)
		}
	})
	if r.AllocedBytesPerOp() > 4<<20 {
		t.Errorf("%d bytes were allocated for 4096 (%v allocations)", r.AllocedBytesPerOp(), allocated)
	}
}

// For every scheme the version below really sorts below, also for the
// versions that a simpler rule gets wrong.
func TestBelow(t *testing.T) {
	cases := map[string][]string{
		model.SchemeDeb: {"1.0", "1.0-1", "3.0.11-1~deb12u2", "1:9.2p1-2+deb12u3", "6.1.195-1", "2.36-9+deb12u10", "0~git20200101-1", "1.0~", "0"},
		model.SchemeRPM: {"0:8.7p1-38.el9_4.1", "1:3.0.7-27.el9", "5.14.0-427.13.1.el9_4", "1.0^git1-1.el9", "1:18.20.4-1.module+el9.4.0+22195+c221878e", "0:0-0"},
		// Lowering the last digit of 8.201.08 gives 8.201.7, which is newer.
		model.SchemeAPK: {"8.201.08-r0", "1.2.3-r0", "1.2.3-r10", "9.6_p1-r0", "1.0a-r2", "2.0_rc1-r1", "1.0", "0-r0", "1.2.3~a1b2c3-r1", "3.4_git20240101-r0"},
	}
	for scheme, list := range cases {
		for _, v := range list {
			if err := checkVersion(scheme, v); err != nil {
				t.Errorf("%s %s: %v", scheme, v, err)
			}
			if c, err := vercmp.Compare(scheme, below(scheme, v), v); err != nil || c != -1 {
				t.Errorf("%s: %s against %s gives %d, %v", scheme, below(scheme, v), v, c, err)
			}
		}
	}
	for scheme, list := range map[string][]string{
		model.SchemeAPK: {"1.2.31-0", "1.2.x-r0", ""},
		model.SchemeDeb: {"", "a:1.0", "1.0 1"},
		model.SchemeRPM: {"", "x:1-1"},
	} {
		for _, v := range list {
			if checkVersion(scheme, v) == nil {
				t.Errorf("%s: %q passed", scheme, v)
			}
		}
	}
}

func TestParseRows(t *testing.T) {
	f := parseRows(t, "debian", "12",
		`{"package":"brotli","unfixed":["2099-0003"]}`,
		`{"package":"openssl","fixed":{"3.0.11-1~deb12u2":["2099-0001"],"3.0.13-1~deb12u1":["2099-0002","2099-0004"]},"fixed_subscription":{"3.0.14-1":["2099-0008"]},"unfixed":["2099-0005"],"not_affected":["2099-0006"],"ranges":[{"introduced":"1.0","fixed":"1.1","ids":["2099-0007"]},{"introduced":"2.0","ids":["2099-0007"]}]}`)
	if f.Rows != 9 || len(f.packages) != 2 || len(f.Skipped) != 0 {
		t.Errorf("%d rows, %d packages, skipped %v", f.Rows, len(f.packages), f.Skipped)
	}
	if n := len(f.packages["openssl"][0].all); n != 7 {
		t.Errorf("openssl has %d different ids, want 7", n)
	}
}

// Every bad line costs its package and nothing else, and it is named.
func TestBadLines(t *testing.T) {
	good := []string{`{"package":"aaa","unfixed":["2099-0001"]}`, `{"package":"zzz","unfixed":["2099-0001"]}`}
	cases := []struct{ name, line, pkg, reason string }{
		{"not JSON", `{"package":"bad","unfixed":[`, "bad", ""},
		{"not JSON at all", `hello`, "", ""},
		{"empty line", ``, "", ""},
		{"a list", `["2099-0001"]`, "", "expected an object"},
		{"unknown key", `{"package":"bad","unfixed":["2099-0002"],"run":"id"}`, "bad", `unknown key "run"`},
		{"unknown key first", `{"command":"id","package":"bad","unfixed":["2099-0002"]}`, "bad", `unknown key "command"`},
		{"repeated key", `{"package":"bad","unfixed":["2099-0002"],"unfixed":["2099-0003"]}`, "bad", "duplicate"},
		{"repeated version", `{"package":"bad","fixed":{"1.0-1":["2099-0002"],"1.0-1":["2099-0003"]}}`, "bad", "duplicate"},
		{"no package", `{"unfixed":["2099-0002"]}`, "", "no package"},
		{"no statement", `{"package":"bad"}`, "bad", "no statement"},
		{"empty fixed", `{"package":"bad","fixed":{}}`, "bad", "empty object"},
		{"empty ids", `{"package":"bad","unfixed":[]}`, "bad", "empty list"},
		{"empty ranges", `{"package":"bad","ranges":[]}`, "bad", "empty list"},
		{"null", `{"package":"bad","unfixed":null}`, "bad", "expected a list"},
		{"text for a list", `{"package":"bad","unfixed":"2099-0002"}`, "bad", "expected a list"},
		{"something behind it", `{"package":"bad","unfixed":["2099-0002"]} {}`, "bad", "follows"},
		{"long id form", `{"package":"bad","unfixed":["CVE-2099-0002"]}`, "bad", "CVE id"},
		{"number as id", `{"package":"bad","unfixed":[20990002]}`, "bad", "CVE id"},
		{"id with escape", `{"package":"bad","unfixed":["2099\u002d0002"]}`, "bad", "CVE id"},
		{"ids not sorted", `{"package":"bad","unfixed":["2099-0003","2099-0002"]}`, "bad", "ascending"},
		{"id twice in a list", `{"package":"bad","unfixed":["2099-0002","2099-0002"]}`, "bad", "ascending"},
		{"id fixed and unfixed", `{"package":"bad","fixed":{"1.0-1":["2099-0002"]},"unfixed":["2099-0002"]}`, "bad", "CVE-2099-0002 stands twice"},
		{"id under two versions", `{"package":"bad","fixed":{"1.0-1":["2099-0002"],"1.0-2":["2099-0002"]}}`, "bad", "stands twice"},
		{"id in a range and unfixed", `{"package":"bad","unfixed":["2099-0002"],"ranges":[{"introduced":"1.0","ids":["2099-0002"]}]}`, "bad", "stands twice"},
		{"version that does not parse", `{"package":"bad","fixed":{"a:1.0":["2099-0002"]}}`, "bad", "invalid version"},
		{"version with a space", `{"package":"bad","fixed":{"1.0 1":["2099-0002"]}}`, "bad", "characters"},
		{"empty version", `{"package":"bad","fixed":{"":["2099-0002"]}}`, "bad", "characters"},
		{"range without start", `{"package":"bad","ranges":[{"fixed":"1.0","ids":["2099-0002"]}]}`, "bad", "introduced"},
		{"range without ids", `{"package":"bad","ranges":[{"introduced":"1.0"}]}`, "bad", "ids"},
		{"range upside down", `{"package":"bad","ranges":[{"introduced":"2.0","fixed":"1.0","ids":["2099-0002"]}]}`, "bad", "not below its end"},
		{"range with unknown key", `{"package":"bad","ranges":[{"introduced":"1.0","ids":["2099-0002"],"x":1}]}`, "bad", "unknown key"},
		{"module on deb", `{"package":"bad","module":"nodejs:18","unfixed":["2099-0002"]}`, "bad", "only rpm"},
		{"module form", `{"package":"bad","module":"nodejs","unfixed":["2099-0002"]}`, "bad", "name:stream"},
		{"package name with a command", `{"package":"$(reboot)","unfixed":["2099-0002"]}`, "", "not a package name"},
		{"package name with a path", `{"package":"../../etc/passwd","unfixed":["2099-0002"]}`, "", "not a package name"},
		{"package name with an escape", `{"package":"bad\u001b[2J","unfixed":["2099-0002"]}`, "", "not a package name"},
		{"broken UTF-8", "{\"package\":\"bad\",\"unfixed\":[\"\xff\xfe\"]}", "bad", ""},
		{"too long", `{"package":"bad",` + strings.Repeat(" ", maxLineBytes) + `"unfixed":["2099-0002"]}`, "bad", "longer than 4 MB"},
	}
	for _, c := range cases {
		lines := []string{good[0], c.line, good[1]}
		f, err := Parse(rowsEntry("debian", "12", 3), []byte(rowsText("debian", "12", lines...)))
		if err != nil {
			t.Errorf("%s: the file was refused: %v", c.name, err)
			continue
		}
		if len(f.packages) != 2 || f.packages["aaa"] == nil || f.packages["zzz"] == nil {
			t.Errorf("%s: %d packages are left, want the two good ones", c.name, len(f.packages))
		}
		if len(f.Skipped) != 1 || f.Skipped[0].Line != 3 || f.Skipped[0].Name != c.pkg || !strings.Contains(f.Skipped[0].Reason, c.reason) || f.Skipped[0].Reason == "" {
			t.Errorf("%s: skipped %+v, want line 3, package %q, reason with %q", c.name, f.Skipped, c.pkg, c.reason)
		}
		for _, s := range f.Skipped {
			if strings.ContainsAny(s.Reason, "\x1b\n") || len(s.Reason) > 400 {
				t.Errorf("%s: the reason is not safe to print: %q", c.name, s.Reason)
			}
		}
	}
}

// What makes a whole file unusable.
func TestBadFiles(t *testing.T) {
	line := `{"package":"openssl","unfixed":["2099-0001"]}`
	good := rowsText("debian", "12", line)
	many := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(`{"package":"p%04d","unfixed":[]}`, i))
		}
		return append(out, `{"package":"q","unfixed":["2099-0001"]}`)
	}
	cases := []struct {
		name, text string
		records    int
		want       string
	}{
		{"empty", "", 1, "line feed"},
		{"no line feed at the end", strings.TrimSuffix(good, "\n"), 1, "line feed"},
		{"header only", rowsText("debian", "12", line)[:strings.Index(good, "\n")+1], 0, "no line is usable"},
		{"fewer lines than records", good, 2, "1 lines after the header, the index says 2"},
		{"more lines than records", good + line + "\n", 1, "2 lines after the header"},
		{"other release", rowsText("debian", "13", line), 1, `release is "13" in the file and "12" in the index`},
		{"other distribution", rowsText("ubuntu", "12", line), 1, "distro"},
		{"other kind", strings.Replace(good, `"kind":"rows"`, `"kind":"meta"`, 1), 1, "kind"},
		{"other feed", strings.Replace(good, "test-feed", "other", 1), 1, "feed"},
		{"other licence", strings.Replace(good, "CC0-1.0", "unstated", 1), 1, "licence"},
		{"other url", strings.Replace(good, "feed.example", "elsewhere.example", 1), 1, "url"},
		{"other feed time", strings.Replace(good, "2026-12-23T18", "2026-12-23T17", 1), 1, "feed_time"},
		{"newer format", strings.Replace(good, `"schema_version":"1.0"`, `"schema_version":"2.0"`, 1), 1, "schema_version"},
		{"unknown key in the header", strings.Replace(good, `"ecosystem"`, `"command":"id","ecosystem"`, 1), 1, "header"},
		{"repeated key in the header", strings.Replace(good, `"ecosystem"`, `"release":"12","ecosystem"`, 1), 1, "header"},
		{"unknown ecosystem", strings.Replace(good, `"deb"`, `"product"`, 1), 1, "ecosystem"},
		{"unknown package kind", strings.Replace(good, `"source"`, `"file"`, 1), 1, "package_kind"},
		{"hostile subscription", strings.Replace(good, "Example Pro", `x\u202ey`, 1), 1, "subscription"},
		{"header is no JSON", "x\n" + line + "\n", 1, "header"},
		{"lines not sorted", rowsText("debian", "12", line, `{"package":"brotli","unfixed":["2099-0001"]}`), 2, "brotli comes after openssl"},
		{"package twice", rowsText("debian", "12", line, line), 2, "openssl comes after openssl"},
		{"package twice, one of them bad", rowsText("debian", "12", line, `{"package":"openssl","unfixed":[]}`), 2, "openssl comes after openssl"},
		{"only bad lines", rowsText("debian", "12", `{"package":"openssl"}`), 1, "no line is usable, the first problem: line 2"},
		{"more than 100 bad lines", rowsText("debian", "12", many(101)...), 102, "more than 100 lines are bad"},
	}
	for _, c := range cases {
		f, err := Parse(rowsEntry("debian", "12", c.records), []byte(c.text))
		if err == nil || f != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	f, err := Parse(rowsEntry("debian", "12", 101), []byte(rowsText("debian", "12", many(100)...)))
	if err != nil || len(f.Skipped) != 100 || len(f.packages) != 1 {
		t.Errorf("100 bad lines are still a usable file: %v", err)
	}
}

func TestModuleLines(t *testing.T) {
	f := parseRows(t, "rhel", "9",
		`{"package":"nodejs","unfixed":["2099-0001"]}`,
		`{"package":"nodejs","module":"nodejs:18","unfixed":["2099-0001"]}`,
		`{"package":"nodejs","module":"nodejs:20","unfixed":["2099-0001"]}`)
	if len(f.packages["nodejs"]) != 3 {
		t.Errorf("%d lines for nodejs, want 3", len(f.packages["nodejs"]))
	}
	_, err := Parse(rowsEntry("rhel", "9", 2), []byte(rowsText("rhel", "9",
		`{"package":"nodejs","module":"nodejs:18","unfixed":["2099-0001"]}`, `{"package":"nodejs","unfixed":["2099-0001"]}`)))
	if err == nil {
		t.Error("the line without a module goes first")
	}
}

func metaFile(lines ...string) (model.Bundle, []byte) {
	b := model.Bundle{Kind: model.BundleMeta, Path: "meta/2099.jsonl.gz", Year: "2099", Records: len(lines), Feed: "cve-list",
		FeedTime: feedTime, URL: "https://cve.example/{id}", Licence: "x"}
	head := `{"kind":"meta","schema_version":"1.0","year":"2099","feed":"cve-list","feed_time":"2026-12-23T18:00:00Z","url":"https://cve.example/{id}","licence":"x"}`
	return b, []byte(head + "\n" + strings.Join(lines, "\n") + "\n")
}

func TestMeta(t *testing.T) {
	good := `{"id":"2099-9999","title":"Fine"}`
	b, text := metaFile(`{"id":"2099-0001","title":"Größe \"x\"","severity":"high","cvss_v3":7.5,"vector":"CVSS:3.1/AV:N","references":[{"url":"https://a.example/1","kind":"advisory"}]}`, good)
	f, err := Parse(b, text)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := ParseCVE("CVE-2099-0001")
	if m := f.meta[id]; m.Title != `Größe "x"` || m.Severity.Label != model.LevelHigh || *m.Severity.CVSSv3 != 7.5 || len(m.References) != 1 {
		t.Errorf("read as %+v", m)
	}
	id, _ = ParseCVE("CVE-2099-9999")
	if m := f.meta[id]; m.Severity.Label != model.LevelUnknown {
		t.Errorf("a CVE without a severity has %q", m.Severity.Label)
	}

	for _, c := range []struct{ name, line, id, reason string }{
		{"title with an escape sequence", `{"id":"2099-0001","title":"a\u001b[31mb"}`, "CVE-2099-0001", "title"},
		{"title that reorders text", `{"id":"2099-0001","title":"a\u202eb"}`, "CVE-2099-0001", "title"},
		{"title with a line break", `{"id":"2099-0001","title":"a\nb"}`, "CVE-2099-0001", "title"},
		{"title with a line separator", `{"id":"2099-0001","title":"a\u2028b"}`, "CVE-2099-0001", "title"},
		{"empty title", `{"id":"2099-0001","title":" "}`, "CVE-2099-0001", "title"},
		{"long title", `{"id":"2099-0001","title":"` + strings.Repeat("ä", 201) + `"}`, "CVE-2099-0001", "title"},
		{"no title", `{"id":"2099-0001"}`, "CVE-2099-0001", "title"},
		{"no id", `{"title":"x"}`, "", "no id"},
		{"other year", `{"id":"2098-0001","title":"x"}`, "CVE-2098-0001", "year 2099"},
		{"score", `{"id":"2099-0001","title":"x","cvss_v3":11}`, "CVE-2099-0001", "cvss_v3"},
		{"severity", `{"id":"2099-0001","title":"x","severity":"awful"}`, "CVE-2099-0001", "severity"},
		{"vector", `{"id":"2099-0001","title":"x","vector":"CVSS:3.1/<b>"}`, "CVE-2099-0001", "vector"},
		{"script as a reference", `{"id":"2099-0001","title":"x","references":[{"url":"javascript:alert(1)","kind":"other"}]}`, "CVE-2099-0001", "reference"},
		{"reference kind", `{"id":"2099-0001","title":"x","references":[{"url":"https://a.example","kind":"exploit"}]}`, "CVE-2099-0001", "kind"},
		{"unknown key", `{"id":"2099-0001","title":"x","exec":"id"}`, "CVE-2099-0001", "unknown"},
		{"repeated key", `{"id":"2099-0001","title":"x","title":"y"}`, "CVE-2099-0001", "duplicate"},
		{"no JSON", `x`, "", ""},
	} {
		b, text := metaFile(c.line, good)
		f, err := Parse(b, text)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(f.meta) != 1 || len(f.Skipped) != 1 || f.Skipped[0].Name != c.id || !strings.Contains(f.Skipped[0].Reason, c.reason) {
			t.Errorf("%s: %d usable, skipped %+v", c.name, len(f.meta), f.Skipped)
		}
	}
	b, text = metaFile(good, `{"id":"2099-0001","title":"x"}`)
	if _, err := Parse(b, text); err == nil {
		t.Error("lines out of order were accepted")
	}
	b, text = metaFile(good, good)
	if _, err := Parse(b, text); err == nil {
		t.Error("a repeated CVE was accepted")
	}
}

func TestSignals(t *testing.T) {
	entry := model.Bundle{Kind: model.BundleSignals, Path: "signals.json.gz", Records: 2, Feed: "cisa-kev", FeedTime: feedTime, URL: "https://kev.example/", Licence: "x"}
	doc := func(kev string) []byte {
		return []byte(`{"kind":"signals","schema_version":"1.0","feed":"cisa-kev","feed_time":"2026-12-23T18:00:00Z","url":"https://kev.example/","licence":"x","kev":[` + kev + `]}` + "\n")
	}
	one := `{"id":"2099-0001","added":"2099-01-02","due":"2099-01-23","ransomware":true}`
	f, err := Parse(entry, doc(one+`,{"id":"2099-0002","added":"2099-01-02","ransomware":false}`))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := ParseCVE("CVE-2099-0001")
	if f.kev[id] != (KEV{Added: "2099-01-02", Due: "2099-01-23", Ransomware: true}) {
		t.Errorf("read as %+v", f.kev[id])
	}
	for name, kev := range map[string]string{
		"wrong number":   one,
		"repeated id":    one + "," + one,
		"wrong order":    `{"id":"2099-0002","added":"2099-01-02","ransomware":false},` + one,
		"date":           one + `,{"id":"2099-0002","added":"2099-02-30","ransomware":false}`,
		"due date":       one + `,{"id":"2099-0002","added":"2099-02-03","due":"soon","ransomware":false}`,
		"no date":        one + `,{"id":"2099-0002","ransomware":false}`,
		"no ransomware":  one + `,{"id":"2099-0002","added":"2099-02-03"}`,
		"unknown key":    one + `,{"id":"2099-0002","added":"2099-02-03","ransomware":false,"run":"id"}`,
		"id form":        one + `,{"id":"CVE-2099-0002","added":"2099-02-03","ransomware":false}`,
		"something else": `1,2`,
	} {
		if _, err := Parse(entry, doc(kev)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The parser and schema/bundle.schema.json agree: what the example holds
// passes both, and a line that the schema refuses is a bad line.
func TestParserAgreesWithSchema(t *testing.T) {
	dir := filepath.Join(spectest.RepoRoot(t), "schema", "testdata", "bundles")
	for _, name := range []string{"rows/debian-12", "rows/ubuntu-22.04", "rows/rhel-9", "rows/rhel-9.2", "meta/2099"} {
		text, err := os.ReadFile(filepath.Join(dir, name+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		kind := strings.Split(name, "/")[0]
		for i, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
			ref := schema.BundleID + "#/$defs/" + kind + "_line"
			if i == 0 {
				ref = schema.BundleID + "#/$defs/" + kind + "_header"
			}
			if err := schema.Validate(ref, []byte(line)); err != nil {
				t.Errorf("%s line %d: %v", name, i+1, err)
			}
		}
	}
	for _, line := range []string{
		`{"package":"bad"}`, `{"package":"bad","unfixed":[]}`, `{"package":"bad","fixed":{}}`, `{"package":"bad","unfixed":["CVE-2099-0002"]}`,
		`{"package":"bad","unfixed":["2099-00012"]}`, `{"package":"bad","ranges":[{"ids":["2099-0002"]}]}`, `{"package":"a b","unfixed":["2099-0002"]}`,
		`{"package":"bad","x":1,"unfixed":["2099-0002"]}`, `{"package":"bad","fixed":{"1 0":["2099-0002"]}}`, `{"package":"bad","module":"x","unfixed":["2099-0002"]}`,
	} {
		p := lineParser{scheme: model.SchemeRPM, checked: map[string]error{}}
		if _, err := p.parse([]byte(line)); err == nil {
			t.Errorf("the parser accepts %s", line)
		}
		if err := schema.Validate(schema.RowsLineRef, []byte(line)); err == nil {
			t.Errorf("the schema accepts %s", line)
		}
	}
	example(t)
}

func FuzzLine(f *testing.F) {
	for _, s := range []string{
		`{"package":"openssl","fixed":{"3.0.11-1~deb12u2":["2099-0001"]},"unfixed":["2099-0005"],"not_affected":["2099-0006"]}`,
		`{"package":"a","module":"a:1","ranges":[{"introduced":"1","fixed":"2","ids":["2099-0001"]}]}`, `{`, `[]`, `{"package":1}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		p := lineParser{scheme: model.SchemeRPM, checked: map[string]error{}}
		out, err := p.parse(line)
		if err != nil {
			return
		}
		if !json.Valid(line) || !validPackage(out.name) || len(out.groups) == 0 || len(out.all) == 0 {
			t.Errorf("%q was read as %+v", line, out)
		}
		if err := schema.Validate(schema.RowsLineRef, line); err != nil {
			t.Errorf("%q: the parser accepts it, the schema does not: %v", line, err)
		}
	})
}

func TestReadableTitle(t *testing.T) {
	for title, want := range map[string]string{
		"openssl: OpenSSL: Denial of service":        "OpenSSL: Denial of service",
		"kernel: kernel: ipv4: validate checksum":    "kernel: ipv4: validate checksum",
		"openssl: compat-openssl: openssl: Leak":     "openssl: compat-openssl: openssl: Leak",
		"kernel: ipv4: validate checksum":            "kernel: ipv4: validate checksum",
		"kernel: isdn: cpai: check ctr-&gt;cnr":      "kernel: isdn: cpai: check ctr->cnr",
		"Don&#39;t corrupt it":                       "Don't corrupt it",
		"DoS in SHIFT_JISX0213 -&gt":                 "DoS in SHIFT_JISX0213 ->",
		"two&#10;lines":                              "two&#10;lines",
		"hidden&#x202e;order":                        "hidden&#x202e;order",
		"OpenSSH client accepts a forged host key":   "OpenSSH client accepts a forged host key",
		"glibc: glibc":                               "glibc: glibc",
		"a flaw in x: x allows more than it should.": "a flaw in x: x allows more than it should.",
	} {
		if got := readable(title); got != want {
			t.Errorf("%q becomes %q and not %q", title, got, want)
		}
	}
}
