package windows

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/rows"
)

const head = `{"kind":"rows","schema_version":"1.2","distro":"windows-server","release":"2025","ecosystem":"windows","package_kind":"binary","feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use","line":"10.0.26100","months":` +
	`{"10.0.26100.32230":"2026-01","10.0.26100.32370":"2026-02","10.0.26100.32522":"2026-03","10.0.26100.32690":"2026-04"}}` + "\n"

// The builds are those of Server 2025 in the CVE List. The ids are invented.
const body = `{"package":"windows-core-x64","fixed":{"10.0.26100.32230":["2099-0001"]}}` + "\n" +
	`{"package":"windows-x64","fixed":{"10.0.26100.32230":["2099-0001"],"10.0.26100.32370":["2099-0002"],"10.0.26100.32522":["2099-0003"],"10.0.26100.32690":["2099-0004"]},"undetermined":["2099-0009"]}` + "\n"

func parse(t *testing.T, text string) *File {
	t.Helper()
	f, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func server(update string) *model.Facts {
	return &model.Facts{
		OS: &model.OSFact{ID: model.WindowsServer, VersionID: "2025", Family: model.FamilyWindows, PrettyName: "Windows Server 2025",
			Build: "10.0.26100." + update, Installation: InstallServer, Edition: "ServerStandard", Arch: "x64"},
		WinUpdate: &model.WinUpdateFact{RestartDue: model.Bool(false)},
	}
}

func say(r *Result) string {
	var parts []string
	for _, h := range r.Affected {
		parts = append(parts, h.ID.String()+" affected")
	}
	for _, o := range r.Unknown {
		parts = append(parts, o.ID.String()+" unknown")
	}
	for _, id := range r.NotAffected {
		parts = append(parts, id.String()+" repaired")
	}
	return strings.ReplaceAll(strings.Join(parts, ", "), "CVE-2099-000", "")
}

var tested = Rules{NumberFollowsRestart: []string{"windows-server 2025", "windows-server 2022"}}

func TestDecide(t *testing.T) {
	f := parse(t, head+body)
	for _, c := range []struct{ name, update, want string }{
		{"monthly update of January", "32230", "2 affected, 3 affected, 4 affected, 9 unknown, 1 repaired"},
		// February 2026: the hotpatch has 32313 and the monthly update 32370.
		{"hotpatch of February", "32313", "3 affected, 4 affected, 2 unknown, 9 unknown, 1 repaired"},
		{"monthly update of February", "32370", "3 affected, 4 affected, 9 unknown, 1 repaired, 2 repaired"},
		{"hotpatch of March or a preview", "32440", "4 affected, 2 unknown, 3 unknown, 9 unknown, 1 repaired"},
		{"monthly update of April", "32690", "9 unknown, 1 repaired, 2 repaired, 3 repaired, 4 repaired"},
		{"newer than the data", "32800", "9 unknown, 1 repaired, 2 repaired, 3 repaired, 4 repaired"},
		{"before the first month", "1", "2 affected, 3 affected, 4 affected, 1 unknown, 9 unknown"},
	} {
		if got := say(Decide(f, server(c.update), tested)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestNothingIsNotAffectedBeforeTheTests(t *testing.T) {
	if len(Proven.NumberFollowsRestart) != 0 {
		t.Fatal("Proven says that test W5 was answered for a release. Name the recorded files in docs/WINDOWS_TESTING.md and change this test with them")
	}
	r := Decide(parse(t, head+body), server("32370"), Proven)
	if len(r.NotAffected) != 0 || r.Held != 2 || !strings.Contains(strings.Join(r.Incomplete, "\n"), "repairs of 2 CVEs") {
		t.Errorf("%s, held %d, %v", say(r), r.Held, r.Incomplete)
	}
	if got := say(r); got != "3 affected, 4 affected, 9 unknown" {
		t.Error(got)
	}
}

// What test W5 shows on one release says nothing about another.
func TestAProofCountsForItsReleaseOnly(t *testing.T) {
	f := parse(t, head+body)
	for release, want := range map[string]int{"windows-server 2025": 0, "windows-server 2022": 2, "windows-client 11-24h2": 2, "windows-server": 2, "": 2} {
		r := Decide(f, server("32370"), Rules{NumberFollowsRestart: []string{release}})
		if r.Held != want || len(r.NotAffected) != 2-want {
			t.Errorf("proven for %q: %s, held %d", release, say(r), r.Held)
		}
		if want > 0 && !strings.Contains(r.HeldWhy, "when Windows Server 2025 changes its build number") {
			t.Error(r.HeldWhy)
		}
	}
}

func TestARestartThatIsDueHoldsEveryRepairBack(t *testing.T) {
	f := parse(t, head+body)
	due := server("32690")
	due.WinUpdate.RestartDue = model.Bool(true)
	unread := server("32690")
	unread.WinUpdate = nil
	for name, facts := range map[string]*model.Facts{"due": due, "not known": unread} {
		r := Decide(f, facts, tested)
		if len(r.NotAffected) != 0 || r.Held != 4 {
			t.Errorf("restart %s: %s, held %d", name, say(r), r.Held)
		}
	}
	// What is missing stays missing, with a word about the restart.
	due.OS.Build = "10.0.26100.32230"
	r := Decide(f, due, tested)
	if got := say(r); got != "2 affected, 3 affected, 4 affected, 9 unknown" {
		t.Error(got)
	}
	if notes := strings.Join(f.Findings(r, due.OS)[0].Notes, "\n"); !strings.Contains(notes, "waits for a restart") || !strings.Contains(notes, "February 2026") {
		t.Error(notes)
	}
}

func TestAReleaseWithoutHotpatchIsDecidedByTheNumber(t *testing.T) {
	text := strings.NewReplacer(`"release":"2025"`, `"release":"2022"`, "26100", "20348").Replace(head + body)
	f := parse(t, text)
	facts := server("32440")
	facts.OS.VersionID, facts.OS.Build = "2022", "10.0.20348.32440"
	if got := say(Decide(f, facts, tested)); got != "3 affected, 4 affected, 9 unknown, 1 repaired, 2 repaired" {
		t.Error(got)
	}
	for _, edition := range []string{"ServerTurbine", "ServerTurbineCor", ""} {
		facts.OS.Edition = edition
		if got := say(Decide(f, facts, tested)); got != "4 affected, 2 unknown, 3 unknown, 9 unknown, 1 repaired" {
			t.Errorf("edition %q: %s", edition, got)
		}
	}
}

func TestWhatIsNotKnownIsNotCompared(t *testing.T) {
	f := parse(t, head+body)
	for name, change := range map[string]func(*model.Facts){
		"no release":        func(x *model.Facts) { x.OS.VersionID = "" },
		"no system":         func(x *model.Facts) { x.OS = nil },
		"no update number":  func(x *model.Facts) { x.OS.Build = "" },
		"not a build":       func(x *model.Facts) { x.OS.Build = "10.0.26100" },
		"another line":      func(x *model.Facts) { x.OS.Build = "10.0.26200.32690" },
		"another release":   func(x *model.Facts) { x.OS.VersionID = "2022" },
		"a client":          func(x *model.Facts) { x.OS.ID, x.OS.VersionID = model.WindowsClient, "11-24h2" },
		"no architecture":   func(x *model.Facts) { x.OS.Arch = "" },
		"no line":           func(x *model.Facts) { x.OS.Arch = "arm64" },
		"no kind of system": func(x *model.Facts) { x.OS.Installation = "" },
	} {
		facts := server("32690")
		change(facts)
		r := Decide(f, facts, tested)
		if len(r.Affected)+len(r.Unknown)+len(r.NotAffected)+r.Held != 0 || len(r.Incomplete) < 2 {
			t.Errorf("%s: %s, held %d, %v", name, say(r), r.Held, r.Incomplete)
		}
	}
	if r := Decide(nil, server("32690"), tested); len(r.Incomplete) != 2 || !strings.Contains(r.Incomplete[0], "no row data for Windows Server 2025") {
		t.Error(r.Incomplete)
	}
}

func TestAnUpdateThatNeedsASettingIsNeverEnough(t *testing.T) {
	f := parse(t, strings.ReplaceAll(head+body, `["2099-0001"]`, `["2023-24932"]`))
	r := Decide(f, server("32690"), tested)
	if len(r.Unknown) != 2 || r.Unknown[0].ID.String() != "CVE-2023-24932" || !strings.Contains(r.Unknown[0].Why, "certificate") {
		t.Errorf("%+v", r.Unknown)
	}
	if r = Decide(f, server("1000"), tested); len(r.Affected) != 3 {
		t.Error(say(r))
	}
}

// Machines are invented together with what they really have. A repair that is
// missing is never called repaired, and one that is there never affected.
func TestAgainstInventedMachines(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		type repair struct {
			month   int
			lcuOnly bool
		}
		start := rnd.IntN(12)
		n := 4 + rnd.IntN(20)
		full, hot := make([]int, n), make([]int, n)
		number := 1000
		f := &File{line: [3]int{10, 0, 26100}, lines: map[string]*statement{}}
		repairs := map[rows.ID]repair{}
		fixed := map[int][]rows.ID{}
		isQuarter := func(m int) bool { return (start+m)%3 == 0 }
		for m := range n {
			hot[m] = number + 1 + rnd.IntN(50) // above the last monthly update and below its own
			full[m] = hot[m] + 1 + rnd.IntN(100)
			number = full[m]
			f.months = append(f.months, monthly{full[m], time.Date(2025, time.Month(1+start+m), 1, 0, 0, 0, 0, time.UTC).Format("2006-01")})
			for k := range 3 {
				id, _ := rows.ParseCVE(fmt.Sprintf("CVE-2099-%d", 1000+m*3+k))
				repairs[id] = repair{m, k == 0}
				fixed[full[m]] = append(fixed[full[m]], id)
			}
		}
		at := rnd.IntN(n)
		var host int
		has := func(r repair) bool { return r.month <= at }
		switch rnd.IntN(3) {
		case 0:
			host = full[at]
		case 1: // a preview after the update of month at
			if host = full[at] + 1; at+1 < n && host >= full[at+1] {
				continue
			}
		case 2:
			base := at
			for base >= 0 && !isQuarter(base) {
				base--
			}
			if base < 0 || base == at {
				continue
			}
			host = hot[at]
			has = func(r repair) bool { return r.month <= base || r.month <= at && !r.lcuOnly }
		}
		for bound, ids := range fixed {
			a := f.decide(host, bound, true)
			for _, id := range ids {
				if truth := has(repairs[id]); a == repaired && !truth || a == affected && truth {
					t.Fatalf("host %d, bound %d, months %v, hotpatches %v: answer %d and the truth is %v", host, bound, f.months, hot, a, truth)
				}
			}
		}
	}
}

func TestParseRefusesWhatIsNotRight(t *testing.T) {
	for name, text := range map[string]string{
		"empty":                     "",
		"cut off":                   strings.TrimSuffix(head+body, "\n"),
		"only a header":             head,
		"another format":            strings.Replace(head, `"1.2"`, `"1.1"`, 1) + body,
		"another ecosystem":         strings.Replace(head, `"ecosystem":"windows"`, `"ecosystem":"deb"`, 1) + body,
		"an unknown release":        strings.Replace(head, `"release":"2025"`, `"release":"2028"`, 1) + body,
		"the line of another":       strings.Replace(head, `"line":"10.0.26100"`, `"line":"10.0.26200"`, 1) + body,
		"a month of another line":   strings.Replace(head, "10.0.26100.32370", "10.0.26200.32370", 1) + body,
		"months that go backwards":  strings.Replace(head, `"2026-04"`, `"2025-04"`, 1) + body,
		"a month that is no month":  strings.Replace(head, `"2026-04"`, `"2026-13"`, 1) + body,
		"an unknown member":         head + strings.Replace(body, `"undetermined"`, `"unfixed"`, 1),
		"a build of another line":   head + strings.Replace(body, "10.0.26100.32522", "10.0.26200.32522", 1),
		"the word publication":      head + strings.Replace(body, "10.0.26100.32522", "publication", 1),
		"an id twice":               head + strings.Replace(body, `"2099-0009"`, `"2099-0004"`, 1),
		"an id that is none":        head + strings.Replace(body, `"2099-0009"`, `"CVE-2099-0009"`, 1),
		"an unknown kind":           head + strings.Replace(body, "windows-x64", "windows-mips", 1),
		"lines in the wrong order":  head + strings.Replace(body, "windows-core-x64", "windows-x86", 1),
		"a member twice":            head + strings.Replace(body, `{"package":"windows-x64",`, `{"package":"windows-x64","package":"windows-x64",`, 1),
		"a line that says nothing":  head + `{"package":"windows-x64"}` + "\n",
		"a line that is not a line": head + "[]\n",
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBuilds(t *testing.T) {
	for _, s := range []string{"", "10.0.26100", "10.0.26100.", "10.0.26100.01", "10.0.26100.-1", "10.0.26100.+1", "10.0.26100.1.2", " 10.0.26100.1", "10.0.26100.99999999", "publication"} {
		if b, err := ParseBuild(s); err == nil {
			t.Errorf("%q is read as %v", s, b)
		}
	}
	a, _ := ParseBuild("10.0.26100.9974")
	b, _ := ParseBuild("10.0.26100.33822")
	c, _ := ParseBuild("10.0.26200.9974")
	if n, err := Compare(a, b); n != -1 || err != nil {
		t.Error(n, err)
	}
	if _, err := Compare(a, c); !errors.Is(err, ErrNotComparable) {
		t.Error(err)
	}
}

func TestIdentify(t *testing.T) {
	for _, c := range []struct {
		install, display string
		build            int
		want             string
	}{
		{InstallServer, "24H2", 26100, "windows-server 2025"},
		{InstallCore, "24H2", 26100, "windows-server 2025"},
		{InstallClient, "24H2", 26100, "windows-client 11-24h2"},
		{InstallServer, "", 17763, "windows-server 2019"},
		{InstallClient, "", 17763, "windows-client 10-1809"},
		{InstallServer, "21H2", 20348, "windows-server 2022"},
		{InstallServer, "23H2", 20348, "windows-server "}, // it contradicts itself
		{InstallServer, "", 20348, "windows-server "},
		{InstallServer, "26H2", 29000, "windows-server "},
		{InstallClient, "21H2", 20348, "windows-client "},
		{"Nano Server", "", 14393, "windows "},
		{"", "24H2", 26100, "windows "},
	} {
		os := &model.OSFact{Installation: c.install}
		reason := Identify(os, [3]int{10, 0, c.build}, c.display)
		if got := os.ID + " " + os.VersionID; got != c.want || (reason == "") != (os.VersionID != "") {
			t.Errorf("%s %s %d: %q (%s), want %q", c.install, c.display, c.build, got, reason, c.want)
		}
	}
	ltsc := SupportRelease(&model.OSFact{ID: model.WindowsClient, VersionID: "10-21h2", Edition: "EnterpriseS"})
	if ltsc.VersionID != "10-21h2-ltsc" {
		t.Error(ltsc.VersionID)
	}
}

// Real files are not in the repository. With PROVASET_WINDOWS_ROWS set to a
// directory that "python -m provaforge.cvelist" wrote, every file is read and
// every bound is tried from both sides.
func TestFilesOfTheReader(t *testing.T) {
	dir := os.Getenv("PROVASET_WINDOWS_ROWS")
	if dir == "" {
		t.Skip("PROVASET_WINDOWS_ROWS is not set")
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "rows", "windows-*.jsonl.gz"))
	if len(paths) == 0 {
		t.Fatal("no file")
	}
	for _, p := range paths {
		h, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(h)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(z)
		h.Close()
		if err != nil {
			t.Fatal(err)
		}
		f := parse(t, string(raw))
		bounds := 0
		for _, s := range f.lines {
			for b := range s.fixed {
				bounds++
				if f.decide(b, b, false) != repaired || f.decide(b-1, b, false) != affected || f.decide(b-1, b, true) == repaired || f.decide(b, b, true) == affected {
					t.Errorf("%s: bound %d is decided wrongly", p, b)
				}
			}
		}
		t.Logf("%s: %d kinds, %d months, %d bounds", filepath.Base(p), len(f.lines), len(f.months), bounds)
	}
}
