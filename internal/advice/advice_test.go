package advice

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// The lists have the elements and the order that the makers use, with invented
// packages and CVEs.
func list(updates ...string) string {
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<updates>\n" + strings.Join(updates, "\n") + "\n</updates>\n"
}

func update(kind, about, references, packages string) string {
	return `<update status="final" type="` + kind + `" version="1" from="x"><id>X-1</id><title>` + about + `</title><issued date="2026-08-31 09:00:00"/><severity>Important</severity>` +
		`<description>` + about + ` &apos;text&apos;</description><references>` + references + `</references><pkglist><collection short="x"><name>x</name>` + packages + `</collection></pkglist></update>`
}

func cve(ids ...string) (out string) {
	for _, id := range ids {
		out += `<reference href="https://example.com/` + id + `" id="` + id + `" title="" type="cve"/>`
	}
	return out
}

func rpm(name, epoch, version, release, arch string) string {
	return fmt.Sprintf(`<package name=%q version=%q release=%q epoch=%q arch=%q><filename>x</filename><sum type="sha256">00</sum></package>`, name, version, release, epoch, arch)
}

func installed(have map[string][2]string) Installed {
	return func(name string) (string, string, bool) { p, ok := have[name]; return p[0], p[1], ok }
}

func read(t *testing.T, have map[string][2]string, text string) map[string]string {
	t.Helper()
	l := New(installed(have))
	if err := l.Read(t.Context(), strings.NewReader(text)); err != nil {
		t.Fatal(err)
	}
	return flat(l)
}

// flat writes the list as "package[:module] CVE" to version.
func flat(l *List) map[string]string {
	out := map[string]string{}
	for _, p := range l.Packages() {
		name := p.Name
		if p.Module != "" {
			name += "[" + p.Module + "]"
		}
		for version, ids := range p.Fixed {
			for _, id := range ids {
				out[name+" "+id] = version
			}
		}
	}
	return out
}

func TestReadKeepsWhatIsAboutInstalledPackages(t *testing.T) {
	x64 := [2]string{"x86_64", ""}
	got := read(t, map[string][2]string{"openssl-libs": x64, "tzdata": {"noarch", ""}, "bash": {"", ""}}, list(
		update("security", "x", cve("CVE-2026-0001", "CVE-2026-0002"),
			rpm("openssl-libs", "1", "3.0", "2.el9", "x86_64")+rpm("openssl-libs", "1", "3.0", "9.el9", "aarch64")+rpm("openssl", "1", "3.0", "2.el9", "x86_64")+rpm("tzdata", "0", "2026a", "1", "noarch")),
		update("bugfix", "x", cve("CVE-2026-0003"), rpm("bash", "", "5.1", "2", "s390x")), // dnf counts it, and the architecture of bash is not known
		update("bugfix", "mentions CVE-2026-0009", "", rpm("bash", "0", "5.1", "3", "x86_64")),
	))
	want := map[string]string{
		"openssl-libs CVE-2026-0001": "1:3.0-2.el9", "openssl-libs CVE-2026-0002": "1:3.0-2.el9",
		"tzdata CVE-2026-0001": "2026a-1", "tzdata CVE-2026-0002": "2026a-1", "bash CVE-2026-0003": "5.1-2",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// dnf offers an update as long as one advisory with the CVE is not installed.
func TestTheHighestVersionStands(t *testing.T) {
	have := map[string][2]string{"vim": {"x86_64", ""}}
	low, high := update("security", "x", cve("CVE-2026-0001"), rpm("vim", "2", "8.2", "2.el9", "x86_64")), update("security", "x", cve("CVE-2026-0001"), rpm("vim", "2", "8.2", "10.el9", "x86_64"))
	for _, text := range []string{list(low, high), list(high, low)} {
		if got := read(t, have, text); got["vim CVE-2026-0001"] != "2:8.2-10.el9" {
			t.Errorf("%v", got)
		}
	}
}

func TestFedoraNamesCVEsInWords(t *testing.T) {
	have := map[string][2]string{"rpm": {"x86_64", ""}}
	bug := `<reference href="https://bugzilla.example/1" id="1" type="bugzilla" title="CVE-2026-0001 rpm: a flaw [fedora-all]"/>`
	p := rpm("rpm", "0", "6.0", "2.fc45", "x86_64")
	if got := read(t, have, list(update("security", "Rebuild to address CVE-2026-0002, and CVE-2026-0003.", bug, p))); len(got) != 3 {
		t.Errorf("words of a security update: %v", got)
	}
	// A list that names CVEs as such means these and no others.
	if got := read(t, have, list(update("security", "Not about CVE-2026-0002.", bug+cve("CVE-2026-0004"), p))); len(got) != 1 {
		t.Errorf("references of the kind cve: %v", got)
	}
}

func TestModuleStreams(t *testing.T) {
	have := map[string][2]string{"nodejs": {"x86_64", "nodejs:18"}, "bash": {"x86_64", ""}}
	module := func(stream string) string {
		return `<module name="nodejs" stream="` + stream + `" version="1" context="9" arch="x86_64"/>`
	}
	build := func(v string) string { return rpm("nodejs", "1", v, "1.module+el9.1.0+1+aa", "x86_64") }
	got := read(t, have, list(
		update("security", "x", cve("CVE-2026-0001"), module("18")+build("18.1")),
		update("security", "x", cve("CVE-2026-0002"), module("20")+build("20.1")),
		update("security", "x", cve("CVE-2026-0003"), build("18.3")),                                     // no stream is named
		update("security", "x", cve("CVE-2026-0004"), rpm("nodejs", "1", "16.1", "1.el9", "x86_64")),     // the ordinary package
		update("security", "x", cve("CVE-2026-0005"), module("18")+rpm("bash", "0", "5", "1", "x86_64")), // bash is of no stream
	))
	want := map[string]string{"nodejs[nodejs:18] CVE-2026-0001": "1:18.1-1.module+el9.1.0+1+aa", "nodejs[nodejs:18] CVE-2026-0003": "1:18.3-1.module+el9.1.0+1+aa"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestHostileLists(t *testing.T) {
	defer func(n int64) { maxText = n }(maxText)
	maxText = 12 << 20
	have := installed(map[string][2]string{"vim": {"x86_64", ""}})
	good := update("security", "x", cve("CVE-2026-0001"), rpm("vim", "0", "8", "1", "x86_64"))
	for name, text := range map[string]string{
		"empty": "", "other XML": "<html><updates>" + good + "</updates></html>", "broken off": list(good, good)[:900], "no end": "<updates>" + good,
		"an entity":      strings.Replace(list(good), "&apos;", "&boom;", 1),
		"a bomb":         `<!DOCTYPE a [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><updates><update type="security"><title>&b;</title></update></updates>`,
		"another coding": strings.Replace(list(good), "UTF-8", "UTF-7", 1),
	} {
		if err := New(have).Read(t.Context(), strings.NewReader(text)); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	// One element without an end must not be held in memory as a whole.
	if err := New(have).Read(t.Context(), io.MultiReader(strings.NewReader("<updates><update type=\"security\"><title>"), endless('x'))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an endless title: %v", err)
	}
	if err := New(have).Read(t.Context(), io.MultiReader(strings.NewReader("<updates>"), &repeated{text: []byte("<a></a>")})); !errors.Is(err, ErrTooLarge) {
		t.Errorf("endless elements: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := New(have).Read(ctx, strings.NewReader(list(good))); !errors.Is(err, context.Canceled) {
		t.Errorf("after the end of its time: %v", err)
	}
	// Versions and names that are none do not get into the list.
	l := New(have)
	if err := l.Read(t.Context(), strings.NewReader(list(
		update("security", "x", cve("CVE-2026-0001; rm -rf /", "CVE-1-1", "<b>"[:0]+"cve-2026-2"), rpm("vim", "0", "8 x", "1", "x86_64")+rpm("vim", "-1", "8", "1", "x86_64")+rpm("vim", "0", "8", "$(id)", "x86_64")),
	))); err != nil || len(l.Packages()) != 0 {
		t.Errorf("%v %+v", err, l.Packages())
	}
}

type endless byte

func (e endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(e)
	}
	return len(p), nil
}

type repeated struct {
	text []byte
	at   int
}

func (r *repeated) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.text[r.at%len(r.text)]
		r.at++
	}
	return len(p), nil
}

// zchunk packs a text in chunks the way Fedora does.
func zchunk(t *testing.T, text string, dictionary int) []byte {
	t.Helper()
	number := func(n int) []byte { // the last byte has the high bit
		var out []byte
		for {
			b := byte(n & 0x7f)
			if n >>= 7; n == 0 {
				return append(out, b|0x80)
			}
			out = append(out, b)
		}
	}
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	var body, table []byte
	count := 1
	table = append(append(append(table, make([]byte, 16)...), number(dictionary)...), number(dictionary)...)
	for len(text) > 0 {
		n := min(len(text), 700)
		packed := enc.EncodeAll([]byte(text[:n]), nil)
		table = append(append(append(table, make([]byte, 16)...), number(len(packed))...), number(n)...)
		body = append(body, packed...)
		text = text[n:]
		count++
	}
	index := append(append(number(3), number(count)...), table...)
	header := append(make([]byte, 32), number(0)...) // checksum of the data, flags
	header = append(append(header, number(2)...), number(len(index))...)
	header = append(append(header, index...), number(0)...) // no signatures
	out := append([]byte("\x00ZCK1"), number(1)...)
	out = append(append(out, number(len(header))...), make([]byte, 32)...)
	return append(append(out, header...), body...)
}

func TestUnpack(t *testing.T) {
	text := list(update("security", strings.Repeat("words and more words ", 300), cve("CVE-2026-0001"), rpm("vim", "0", "8", "1", "x86_64")))
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte(text))
	w.Close()
	enc, _ := zstd.NewWriter(nil)
	for name, raw := range map[string][]byte{"plain": []byte(text), "gzip": gz.Bytes(), "zstd": enc.EncodeAll([]byte(text), nil), "zchunk": zchunk(t, text, 0)} {
		r, err := Unpack(raw)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got, err := io.ReadAll(r)
		if err != nil || string(got) != text {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
	}
	whole := zchunk(t, text, 0)
	for name, raw := range map[string][]byte{"empty": nil, "words": []byte("no list"), "a dictionary": zchunk(t, text, 5), "xz": []byte("\xfd7zXZ\x00rest"), "only a start": whole[:5], "half a table": whole[:90]} {
		if _, err := Unpack(raw); err == nil {
			t.Errorf("%s was unpacked", name)
		}
	}
	if r, err := Unpack(whole[:len(whole)-9]); err == nil {
		if _, err = io.ReadAll(r); err == nil {
			t.Error("a file that breaks off was read to its end")
		}
	}
}

func FuzzUnpack(f *testing.F) {
	f.Add([]byte("\x00ZCK1\x81\xff\xff\xff\xff\xff"))
	f.Add([]byte("\x1f\x8b\x08\x00"))
	f.Add([]byte(list(update("security", "x", cve("CVE-2026-0001"), rpm("vim", "0", "8", "1", "x86_64")))))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := Unpack(raw)
		if err != nil {
			return
		}
		l := New(func(string) (string, string, bool) { return "", "", true })
		_ = l.Read(t.Context(), io.LimitReader(r, 4<<20))
		for _, p := range l.Packages() {
			for version, ids := range p.Fixed {
				if strings.ContainsAny(version, " \n'\"$") || len(ids) == 0 {
					t.Errorf("version %q with %d ids", version, len(ids))
				}
			}
		}
	})
}

func TestReadIndex(t *testing.T) {
	data := func(kind, href string) string {
		return `<data type="` + kind + `"><checksum type="sha256">00</checksum><location href="` + href + `"/><timestamp>1798049197</timestamp></data>`
	}
	doc := func(parts ...string) []byte {
		return []byte(`<?xml version="1.0"?><repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1798049100</revision>` + strings.Join(parts, "") + `</repomd>`)
	}
	made := time.Unix(1798049197, 0).UTC()
	for name, c := range map[string]struct {
		text []byte
		want Index
	}{
		"one file":   {doc(data("primary", "repodata/p.xml.gz"), data("updateinfo", "repodata/ab-updateinfo.xml.gz")), Index{"ab-updateinfo.xml.gz", made}},
		"two of it":  {doc(data("updateinfo_zck", "repodata/b.zck"), data("updateinfo", "repodata/a.zst")), Index{"a.zst", made}},
		"no advices": {doc(data("primary", "repodata/p.xml.gz")), Index{"", made}},
		"no times":   {doc(), Index{"", time.Unix(1798049100, 0).UTC()}},
	} {
		if got, err := ReadIndex(c.text); err != nil || got != c.want {
			t.Errorf("%s: %+v %v, want %+v", name, got, err, c.want)
		}
	}
	for name, text := range map[string][]byte{"a way out": doc(data("updateinfo", "repodata/..")), "a command": doc(data("updateinfo", "repodata/a;id")), "no XML": []byte("x"), "other XML": []byte("<a/>")} {
		if got, err := ReadIndex(text); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
