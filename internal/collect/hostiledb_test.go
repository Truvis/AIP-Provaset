package collect

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/model"
)

// Berkeley DB hash file parts, as far as the reader looks at them.
const bdbPage = 4096

func bdbMeta(lastPage uint32) []byte {
	b := make([]byte, bdbPage)
	binary.LittleEndian.PutUint32(b[12:], 0x00061561) // hash magic
	binary.LittleEndian.PutUint32(b[16:], 9)
	binary.LittleEndian.PutUint32(b[20:], bdbPage)
	b[25] = 8 // hash metadata page
	binary.LittleEndian.PutUint32(b[32:], lastPage)
	return b
}

// bdbHashPage has one key and value pair. valueAt is where the page says the
// value is, and valuePage is the page the value continues on.
func bdbHashPage(valueAt uint16, valuePage uint32) []byte {
	b := make([]byte, bdbPage)
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint16(b[20:], 2)
	b[25] = 13 // hash page
	binary.LittleEndian.PutUint16(b[26:], 100)
	binary.LittleEndian.PutUint16(b[28:], valueAt)
	if int(valueAt)+12 <= len(b) {
		b[valueAt] = 3 // the value is on overflow pages
		binary.LittleEndian.PutUint32(b[valueAt+4:], valuePage)
		binary.LittleEndian.PutUint32(b[valueAt+8:], 100)
	}
	return b
}

func bdbValuePage(number, next uint32, kind byte) []byte {
	b := make([]byte, bdbPage)
	binary.LittleEndian.PutUint32(b[8:], number)
	binary.LittleEndian.PutUint32(b[16:], next)
	binary.LittleEndian.PutUint16(b[22:], 100)
	b[25] = kind
	return b
}

func ndbFile(slots func(i int) [4]uint32, blob [4]uint32) []byte {
	var b bytes.Buffer
	write := func(v ...uint32) { _ = binary.Write(&b, binary.LittleEndian, v) }
	write(0x506d7052, 0, 1, 1, 0, 0, 0, 0)
	for i := range 254 {
		s := slots(i)
		write(s[:]...)
	}
	write(blob[:]...)
	b.Write(make([]byte, 64))
	return b.Bytes()
}

const (
	ndbSlotMagic = 0x746f6c53
	ndbBlobMagic = 0x53626c42
)

func lower[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// A crafted rpm database costs one target its package list and nothing else:
// not the scanner process, not its memory, not a core that stays busy, not
// its standard output.
func TestHostileRPMDatabases(t *testing.T) {
	lower(t, &rpmReadTimeout, 2*time.Second)
	lower(t, &rpmReadMemory, 512<<20)
	const endless = "not done after 2s"
	join := func(pages ...[]byte) string { return string(bytes.Join(pages, nil)) }
	cases := map[string]struct{ file, content, reason string }{
		"index outside the page": {"Packages",
			join(bdbMeta(1), bdbHashPage(60000, 0)), "unexpected data"},
		"overflow page that names itself": {"Packages",
			join(bdbMeta(2), bdbHashPage(200, 2), bdbValuePage(2, 2, 7)), "unexpected data"},
		"value page of another type": {"Packages",
			join(bdbMeta(2), bdbHashPage(200, 2), bdbValuePage(2, 0, 5)), endless},
		"slot without a magic": {"Packages.db",
			string(ndbFile(func(int) [4]uint32 { return [4]uint32{} }, [4]uint32{})), "bad slot"},
		"blobs of 4 GB each": {"Packages.db",
			string(ndbFile(func(int) [4]uint32 { return [4]uint32{ndbSlotMagic, 1, 256, 1} }, [4]uint32{ndbBlobMagic, 1, 0, 0xfffffff0})), "unexpected data"},
	}
	stdout := captureStdout(t)
	before := cpuTime(t)
	for name, c := range cases {
		root := writeTree(t, map[string]string{
			"etc/os-release": "ID=rhel\nVERSION_ID=8.9\n", "var/lib/rpm/" + c.file: c.content,
		})
		// Only one file keeps the reader busy for ever. The others end by
		// themselves, and on a busy machine that can take more than 2 s.
		rpmReadTimeout = time.Minute
		if c.reason == endless {
			rpmReadTimeout = 2 * time.Second
		}
		// The same path serves a live target without an rpm command.
		for kind, tr := range map[string]Transport{"offline": openTree(t, root), "live": liveTree(t, root, nil)} {
			start := time.Now()
			facts := collectOK(t, tr)
			if got := reasonOf(facts, model.UnknownPkg); facts.Pkg != nil || !strings.Contains(got, c.reason) {
				t.Errorf("%s, %s: %d packages, reason %q, want %q", name, kind, len(facts.Pkg), got, c.reason)
			}
			if d := time.Since(start); c.reason == endless && d > 10*time.Second {
				t.Errorf("%s, %s: took %s", name, kind, d)
			}
		}
	}
	if out := stdout(); out != "" {
		t.Errorf("the reader wrote to the scanner's standard output: %q", out)
	}
	// Nothing keeps running in this process.
	time.Sleep(200 * time.Millisecond)
	idle := cpuTime(t)
	time.Sleep(300 * time.Millisecond)
	if used := cpuTime(t) - idle; used > 150*time.Millisecond {
		t.Errorf("this process used %s of CPU while idle", used)
	}
	if used := cpuTime(t) - before; used > 5*time.Second {
		t.Errorf("this process used %s of CPU for five small files", used)
	}
	// A healthy database is still read afterwards.
	if facts := collectOK(t, openFixture(t, "rocky9")); len(facts.Pkg) != len(wantRockyPkg) {
		t.Errorf("healthy database: %d packages, unknown %v", len(facts.Pkg), facts.Unknown)
	}
}

func TestRPMReaderStopsWithTheContext(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release":       "ID=rhel\nVERSION_ID=8.9\n",
		"var/lib/rpm/Packages": string(bytes.Join([][]byte{bdbMeta(2), bdbHashPage(200, 2), bdbValuePage(2, 0, 5)}, nil)),
	})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if facts, err := Collect(ctx, openTree(t, root), nil); err == nil {
		t.Errorf("facts %+v, want the context error", facts)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("stopped after %s", d)
	}
}

func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		t.Skip(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// captureStdout replaces the process's standard output. The returned
// function restores it and returns what was written.
func captureStdout(t *testing.T) func() string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := syscall.Dup(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Dup3(int(w.Fd()), 1, 0); err != nil {
		t.Fatal(err)
	}
	done := false
	restore := func() string {
		if done {
			return ""
		}
		done = true
		_ = syscall.Dup3(saved, 1, 0)
		_ = syscall.Close(saved)
		w.Close()
		out, _ := io.ReadAll(r)
		r.Close()
		return string(out)
	}
	t.Cleanup(func() { restore() })
	return restore
}

// rpm leaves a damaged header out of the list, reports it on standard error
// only and exits with 0.
func TestRPMErrorsOnStderr(t *testing.T) {
	line := strings.Join(rpmQueryArgv, " ")
	list := recorded(t, "rocky9/rpm-qa.txt")
	for name, c := range map[string]struct{ stderr, reason string }{
		"damaged header":        {"error: rpmdbNextIterator: skipping h#      79 \nHeader V4 RSA/SHA256 Signature, key ID 350d275d: BAD\nHeader SHA256 digest: BAD\n", "skipping h#"},
		"error after a warning": {"warning: something\nerror: rpmdb: BDB0113 Thread/process failed\n", "BDB0113"},
		"warning only":          {"warning: Generating 18 missing index(es), please wait...\n", ""},
		"nothing":               {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			facts := collectOK(t, liveFixture(t, "rocky9", map[string]fakeCmd{line: {stdout: list, stderr: c.stderr}}))
			if c.reason == "" {
				if len(facts.Pkg) != len(wantRockyPkg) {
					t.Errorf("%d packages, unknown %v", len(facts.Pkg), facts.Unknown)
				}
				return
			}
			wantUnknown(t, facts, model.UnknownPkg, c.reason)
			if facts.Pkg != nil {
				t.Errorf("a shortened list was accepted: %d packages", len(facts.Pkg))
			}
		})
	}
}

// The epoch of a source package comes from another package of the same build.
func TestSourceEpochFromASibling(t *testing.T) {
	pkgs, err := parseRPMQuery([]byte(strings.Join([]string{
		"perl-IO\t0\t1.43\t481.el9\tx86_64\tperl-5.32.1-481.el9.src.rpm",
		"perl-libs\t4\t5.32.1\t481.el9\tx86_64\tperl-5.32.1-481.el9.src.rpm",
		"perl-Old\t(none)\t1.0\t480.el9\tnoarch\tperl-5.32.1-480.el9.src.rpm", // another build
		"libfoo\t(none)\t1.0\t1.el9\tx86_64\tfoo-1.0-1.el9.src.rpm",
		"foo-sub\t(none)\t7\t1.el9\tx86_64\tfoo-1.0-1.el9.src.rpm",
	}, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"perl-IO": "4:5.32.1-481.el9", "perl-libs": "", "perl-Old": "5.32.1-480.el9", "foo-sub": "1.0-1.el9",
	} {
		if got := pkgs[name].SourceVersion; got != want {
			t.Errorf("%s: source version %q, want %q", name, got, want)
		}
	}
}

// A database that lists nothing was truncated or emptied.
func TestEmptyPackageDatabaseIsUnknown(t *testing.T) {
	const debian, alpine = "ID=debian\nVERSION_ID=12\n", "ID=alpine\nVERSION_ID=3.19.1\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"dpkg, zero bytes":  {map[string]string{"etc/os-release": debian, "var/lib/dpkg/status": ""}, "dpkg database: it lists no installed package"},
		"dpkg, blank lines": {map[string]string{"etc/os-release": debian, "var/lib/dpkg/status": "\n\n\n"}, "lists no installed package"},
		"dpkg, everything purged": {map[string]string{"etc/os-release": debian,
			"var/lib/dpkg/status": "Package: a\nStatus: deinstall ok config-files\nVersion: 1\n"}, "lists no installed package"},
		"dpkg status.d, no file": {map[string]string{"etc/os-release": debian, "var/lib/dpkg/status.d/": ""}, "lists no installed package"},
		"apk, zero bytes":        {map[string]string{"etc/os-release": alpine, "lib/apk/db/installed": ""}, "apk database: it lists no installed package"},
		"debian does not fall through to another database": {map[string]string{"etc/os-release": debian, "var/lib/dpkg/status": "",
			"lib/apk/db/installed": "P:musl\nV:1.2.4-r0\n\n"}, "dpkg database: it lists no installed package"},
	} {
		t.Run(name, func(t *testing.T) {
			facts := collectOK(t, openTree(t, writeTree(t, c.files)))
			wantUnknown(t, facts, model.UnknownPkg, c.want)
		})
	}
	t.Run("rpm -qa prints nothing", func(t *testing.T) {
		facts := collectOK(t, liveFixture(t, "rocky9", map[string]fakeCmd{strings.Join(rpmQueryArgv, " "): {}}))
		wantUnknown(t, facts, model.UnknownPkg, "rpm database: it lists no installed package")
	})
	t.Run("an unknown distribution may have a stray empty database", func(t *testing.T) {
		facts := collectOK(t, openTree(t, writeTree(t, map[string]string{
			"etc/os-release": "ID=homemade\n", "var/lib/dpkg/status": "", "lib/apk/db/installed": "P:musl\nV:1.2.4-r0\n\n"})))
		if len(facts.Pkg) != 1 {
			t.Errorf("pkg %v, unknown %v", facts.Pkg, facts.Unknown)
		}
	})
}

// The number of packages is bounded, and a text database is read as a
// stream.
func TestPackageCountIsBounded(t *testing.T) {
	lower(t, &maxPackages, 1000)
	var b strings.Builder
	for i := range 1001 {
		b.WriteString("Package: p" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + strconv.Itoa(i) + "\nVersion: 1\n\n")
	}
	root := writeTree(t, map[string]string{"etc/os-release": "ID=debian\n", "var/lib/dpkg/status": b.String()})
	facts := collectOK(t, openTree(t, root))
	wantUnknown(t, facts, model.UnknownPkg, "larger than the size cap")
	if facts.Pkg != nil {
		t.Errorf("a partial list was kept: %d", len(facts.Pkg))
	}
	long := "Package: a\nVersion: 1\nDepends: " + strings.Repeat("x", maxPkgLine) + "\n"
	if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte(long), 0o644); err != nil {
		t.Fatal(err)
	}
	wantUnknown(t, collectOK(t, openTree(t, root)), model.UnknownPkg, "malformed")
}
