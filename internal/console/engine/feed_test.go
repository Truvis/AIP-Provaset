package engine

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/scan"
)

// feedSet is a signed set with version data. Keys of files are "debian 12",
// values the lines of the file. The digest of a file follows from its lines.
func feedSet(t testing.TB, version int64, files map[string][]string, edit ...func(*model.Index)) *content.Set {
	t.Helper()
	s := contentSet(version)
	for _, f := range edit {
		f(s.Index)
	}
	read := start.Add(-24 * time.Hour)
	var loaded []rows.Loaded
	load := func(e model.Bundle, header string, lines []string) {
		e.Feed, e.FeedTime, e.URL, e.Licence, e.Records = "test-feed", read, "https://feed.example/{id}", "CC0-1.0", len(lines)
		e.Batch = &model.BatchApproval{ApprovedBy: "Jane Example", ReportSHA256: strings.Repeat("a", 64)}
		e.Path = model.BundlePath(e)
		text := strings.Join(append([]string{fmt.Sprintf(header, read.Format(time.RFC3339))}, lines...), "\n") + "\n"
		e.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(version, text)))) // new every time, as with the real feeds
		f, err := rows.Parse(e, []byte(text))
		no(t, err)
		loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
		s.Index.Bundles = append(s.Index.Bundles, e)
	}
	complete, not := true, false
	for name, lines := range files {
		if name == "programs" { // the kind that every Linux machine needs beside its packages
			load(model.Bundle{Kind: model.BundleRows, Distro: name, Release: "all", Complete: &not},
				`{"kind":"rows","schema_version":"1.3","distro":"programs","release":"all","ecosystem":"program","package_kind":"binary","scheme":"early2","feed":"test-feed","feed_time":"%s","url":"https://feed.example/{id}","licence":"CC0-1.0"}`, lines)
			continue
		}
		if name == "meta" {
			load(model.Bundle{Kind: model.BundleMeta, Year: "2099"}, `{"kind":"meta","schema_version":"1.0","year":"2099","feed":"test-feed","feed_time":"%s","url":"https://feed.example/{id}","licence":"CC0-1.0"}`, lines)
			continue
		}
		distro, release, _ := strings.Cut(name, " ")
		if distro == "attacks" { // "attacks cisa-kev": read on the day before the start
			e := model.Bundle{Kind: model.BundleAttacks, Feed: release, FeedTime: read, URL: "https://list.example/{id}", Licence: "CC0-1.0", Records: len(lines)}
			e.Path = model.BundlePath(e)
			text := fmt.Sprintf(`{"kind":"attacks","schema_version":"1.0","feed":%q,"feed_time":%q,"url":%q,"licence":"CC0-1.0","read_on":%q}`, release, read.Format(time.RFC3339), e.URL, read.Format(time.DateOnly)) + "\n" + strings.Join(append(lines, ""), "\n")
			e.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(version, text))))
			f, err := rows.Parse(e, []byte(text))
			no(t, err)
			loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
			s.Index.Bundles = append(s.Index.Bundles, e)
			continue
		}
		eco := "deb"
		if distro == "rhel" {
			eco = "rpm"
		}
		load(model.Bundle{Kind: model.BundleRows, Distro: distro, Release: release, Complete: &complete},
			`{"kind":"rows","schema_version":"1.0","distro":"`+distro+`","release":"`+release+`","ecosystem":"`+eco+`","package_kind":"source","feed":"test-feed","feed_time":"%s","url":"https://feed.example/{id}","licence":"CC0-1.0","subscription":"Example Pro"}`, lines)
	}
	s.Rows = rows.New(loaded, s.Index)
	return s
}

// ofPrograms is a line about a program that no machine of the tests has.
var ofPrograms = []string{`{"package":"example-server","name":"Example Server","ranges":[{"introduced":"1.0","fixed":"1.2","ids":["2099-0900"]}]}`}

// disk is a mounted file system of a Debian machine.
type disk struct {
	t    testing.TB
	path string
}

func (d disk) write(release string, packages ...string) { // "libssl3 openssl 3.0.11-1"
	d.t.Helper()
	var status strings.Builder
	for _, p := range packages {
		f := strings.Fields(p)
		fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nSource: %s\nVersion: %s\n\n", f[0], f[1], f[2])
	}
	for name, text := range map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=\"" + release + "\"\nPRETTY_NAME=\"Debian GNU/Linux " + release + "\"\n", "var/lib/dpkg/status": status.String()} {
		file := filepath.Join(d.path, name)
		no(d.t, os.MkdirAll(filepath.Dir(file), 0o755))
		no(d.t, os.WriteFile(file, []byte(text), 0o644))
	}
}

// onDisk makes the engine scan mounted file systems with the real scanner.
func onDisk(_ *bench, o *Options) { o.run = scan.Run }

func (b *bench) disk(name string) (core.Machine, disk) {
	b.t.Helper()
	d := disk{b.t, b.t.TempDir()}
	m := core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessRootfs, Target: "rootfs:" + d.path, Enabled: true, HostKey: core.HostKeyNone,
		Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: b.time()}
	b.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
	b.engine.opts.Mounts = append(b.engine.opts.Mounts, d.path)
	return m, d
}

// say writes the findings of a machine: "0001 open exposed_by_version openssl".
func (b *bench) say(m core.Machine) string {
	var out []string
	for id, f := range b.findings(m) {
		s := strings.TrimPrefix(id, "CVE-2099-") + " " + string(f.Status) + " " + string(f.Shown()) + " " + string(f.Fix.Kind)
		if f.NotChecked {
			s += " unchecked"
		}
		if f.Resolution != "" {
			s += " " + string(f.Resolution)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func (b *bench) says(m core.Machine, step string, want ...string) {
	b.t.Helper()
	if got := b.say(m); got != strings.Join(want, "\n") {
		b.t.Errorf("%s:\ngot\n%s\nwant\n%s", step, got, strings.Join(want, "\n"))
	}
}

func (b *bench) pull(s *content.Set) {
	b.t.Helper()
	b.deliver(s)
	_, err := b.content.Pull(bg, operator)
	no(b.t, err)
}

// TestVersionData follows a machine through scans with version data, with the
// real scanner.
func TestVersionData(t *testing.T) {
	openssl := `{"package":"openssl","fixed":{"3.0.13-1":["2099-0001","2099-0002"]},"fixed_subscription":{"3.0.14-1":["2099-0003"]},"unfixed":["2099-0004"],"undetermined":["2099-0005"]}`
	meta := []string{`{"id":"2099-0001","title":"First flaw","severity":"critical","references":[{"url":"https://example.org/1","kind":"advisory"}]}`, `{"id":"2099-0002","title":"Second flaw","severity":"low"}`}
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, map[string][]string{"debian 12": {openssl}, "meta": meta, "programs": ofPrograms})
	b.start()
	m, d := b.disk("web-01")
	d.write("12", "libssl3 openssl 3.0.11-1", "openssl openssl 3.0.11-1", "vim vim 9.0-1")
	first := []string{
		"0001 open exposed_by_version update",
		"0002 open exposed_by_version update",
		"0003 open exposed_by_version subscription",
		"0004 open exposed_by_version no_fix",
		"0005 open version_unknown unknown",
	}

	s := b.scan(m)
	b.says(m, "the first scan", first...)
	if s.Counts.Exposed != 4 || s.ByVersion != 4 || s.NewExposed != 0 || s.NewKEV != 0 {
		t.Errorf("the numbers of the scan: %+v", s)
	}
	b.notices.take() // the end of a scan is no news here
	f := b.findings(m)["CVE-2099-0001"]
	if f.Title != "First flaw" || f.Severity != model.LevelCritical || f.Origin != core.OriginFeed || f.ApprovedBy != "Jane Example" || f.Reviewed || core.StoredFix(f.Fix) != "update|deb|debian|12|openssl" {
		t.Errorf("a finding: %+v", f)
	}
	if h := b.history(f); h != "opened by machine (first_scan)" {
		t.Errorf("history %q", h)
	}
	machine := b.read(m)
	if v := machine.Versions; machine.VersionState != core.VersionFull || v == nil || v.Platform != "debian 12" || v.Undetermined != 1 || !slices.Equal(v.Files, []string{"rows/debian-12.jsonl.gz"}) || !v.ReadAt.Equal(start.Add(-24*time.Hour)) {
		t.Errorf("what the data covers: %+v", v)
	}
	installed := ask(b, func(r core.Reader) ([]string, error) { return r.InstalledPackages(bg, f.Fix, m.ID) })
	if !slices.Equal(installed, []string{"libssl3", "openssl"}) {
		t.Errorf("the packages of the update: %q", installed)
	}

	// The same machine, and a file that is new and says the same.
	b.wait(24 * time.Hour)
	b.pull(feedSet(t, 2, map[string][]string{"debian 12": {openssl, `{"package":"zlib","unfixed":["2099-0006"]}`}, "meta": meta}))
	b.scan(m)
	b.says(m, "a repeated scan", first...)
	again := b.findings(m)["CVE-2099-0001"]
	if h := b.history(again); h != "opened by machine (first_scan)" || !again.LastSeenAt.After(f.LastSeenAt) || !again.FirstSeenAt.Equal(f.FirstSeenAt) {
		t.Errorf("a repeated scan: %q, last seen %s", h, again.LastSeenAt)
	}

	// The feed learns of a flaw in a package that was there, and somebody
	// installs a package with one.
	b.pull(feedSet(t, 3, map[string][]string{"debian 12": {openssl, `{"package":"vim","unfixed":["2099-0007"]}`, `{"package":"zlib","unfixed":["2099-0006"]}`}, "meta": meta}))
	d.write("12", "libssl3 openssl 3.0.11-1", "openssl openssl 3.0.11-1", "vim vim 9.0-1", "zlib1g zlib 1.2-1")
	b.scan(m)
	for id, want := range map[string]string{"CVE-2099-0007": "opened by content", "CVE-2099-0006": "opened by machine"} {
		if h := b.history(b.findings(m)[id]); h != want {
			t.Errorf("%s: %q, want %q", id, h, want)
		}
	}
	versions, err := b.content.Versions(bg, viewer, core.Page{})
	no(t, err)
	if v := versions.Items[0]; v.Opened != 1 || v.Files != 1 || v.FilesChanged != 1 {
		t.Errorf("what the content did: %+v", v)
	}

	// The update, and one package that is taken out.
	d.write("12", "libssl3 openssl 3.0.13-1", "openssl openssl 3.0.13-1", "vim vim 9.0-1")
	b.scan(m)
	b.says(m, "after the update",
		"0001 resolved exposed_by_version update fixed_version",
		"0002 resolved exposed_by_version update fixed_version",
		"0003 open exposed_by_version subscription",
		"0004 open exposed_by_version no_fix",
		"0005 open version_unknown unknown",
		"0006 resolved exposed_by_version no_fix package_gone",
		"0007 open exposed_by_version no_fix")
	if installed := ask(b, func(r core.Reader) ([]string, error) { return r.InstalledPackages(bg, f.Fix, "") }); len(installed) != 0 {
		t.Errorf("an update that is done still has packages: %q", installed)
	}

	// A detection of its own takes over, and the version data comes back when
	// it is taken out again.
	own := feedSet(t, 4, map[string][]string{"debian 12": {openssl, `{"package":"vim","unfixed":["2099-0007"]}`}, "meta": meta})
	own.Detections = append(own.Detections, &model.Detection{ID: "CVE-2099-0007", Title: "Vim opens a file", Severity: model.Severity{Label: model.LevelHigh},
		Applicability: model.ApplicabilityRows{Rows: []model.Row{{ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "vim", PackageKind: model.PackageSource, Status: model.StatusUnfixed}}}})
	own.Index.Entries = append(own.Index.Entries, model.IndexEntry{ID: "CVE-2099-0007", SHA256: strings.Repeat("b", 64)})
	b.pull(own)
	b.scan(m)
	if f := b.findings(m)["CVE-2099-0007"]; f.Origin != core.OriginDetection || f.Shown() != model.VerdictExposed || f.Title != "Vim opens a file" || f.ApprovedBy != "" {
		t.Errorf("with a detection of its own: %+v", f)
	}
	b.pull(feedSet(t, 5, map[string][]string{"debian 12": {openssl, `{"package":"vim","unfixed":["2099-0007"]}`}, "meta": meta}))
	b.scan(m)
	if f := b.findings(m)["CVE-2099-0007"]; f.Origin != core.OriginFeed || f.Shown() != core.ExposedByVersion || b.history(f) != "opened by content, changed by content, changed by content" {
		t.Errorf("and without it: %+v, %q", f, b.history(f))
	}

	// Another detection answers for the flaw under an alias.
	alias := feedSet(t, 6, map[string][]string{"debian 12": {openssl, `{"package":"vim","unfixed":["2099-0007"]}`}, "meta": meta})
	alias.Detections = append(alias.Detections, &model.Detection{ID: "CVE-2099-0008", Title: "Two flaws in Vim", Severity: model.Severity{Label: model.LevelHigh}, Aliases: []string{"CVE-2099-0007"},
		Applicability: model.ApplicabilityRows{Rows: []model.Row{{ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "vim", PackageKind: model.PackageSource, Status: model.StatusUnfixed}}}})
	alias.Index.Entries = append(alias.Index.Entries, model.IndexEntry{ID: "CVE-2099-0008", SHA256: strings.Repeat("c", 64)})
	b.pull(alias)
	b.scan(m)
	if f, by := b.findings(m)["CVE-2099-0007"], b.findings(m)["CVE-2099-0008"]; f.Status != core.FindingRetired || by.Status != core.FindingOpen || by.Shown() != model.VerdictExposed || !strings.HasSuffix(b.history(f), "retired by content (the detection CVE-2099-0008 answers for this CVE)") {
		t.Errorf("with a detection that has it as an alias: %+v, %q, and %+v", f, b.history(f), by)
	}
	b.pull(feedSet(t, 7, map[string][]string{"debian 12": {openssl, `{"package":"vim","unfixed":["2099-0007"]}`}, "meta": meta}))
	b.scan(m)
	if f := b.findings(m)["CVE-2099-0007"]; f.Status != core.FindingOpen || f.Reopened != 1 {
		t.Errorf("and without it: %+v", f)
	}

	// The feed names a flaw for another package only: a row can get lost on the
	// way, so the finding stays. Then no feed has the flaw any more. And then a
	// line cannot be read.
	less := strings.Replace(openssl, `"unfixed":["2099-0004"],`, "", 1)
	for i, step := range []struct{ name, vim, lost, bad string }{
		{"the row is for another package now", `{"package":"vim","unfixed":["2099-0004","2099-0007"]}`, "open exposed_by_version no_fix", ""},
		{"the row moved to a package that is not here", `{"package":"vim","unfixed":["2099-0007"]}`, "open exposed_by_version no_fix unchecked", ""},
		{"no feed has the flaw", `{"package":"vim","unfixed":["2099-0007"]}`, "retired exposed_by_version no_fix", ""},
		{"a line is bad", `{"package":"vim","fixed":{"not a version":["2099-0007"]}}`, "retired exposed_by_version no_fix", " unchecked"},
	} {
		zlib := `{"package":"zlib","unfixed":["2099-0006"]}`
		if i == 1 {
			zlib = `{"package":"zlib","unfixed":["2099-0004","2099-0006"]}`
		}
		b.pull(feedSet(t, int64(8+i), map[string][]string{"debian 12": {less, step.vim, zlib}, "meta": meta}))
		b.scan(m)
		b.says(m, step.name,
			"0001 resolved exposed_by_version update fixed_version",
			"0002 resolved exposed_by_version update fixed_version",
			"0003 open exposed_by_version subscription",
			"0004 "+step.lost,
			"0005 open version_unknown unknown",
			"0006 resolved exposed_by_version no_fix package_gone",
			"0007 open exposed_by_version no_fix"+step.bad,
			"0008 retired exposed no_fix"+step.bad)
	}
	machine = b.read(m)
	if machine.VersionState != core.VersionPartial || machine.Versions.NotCheckedN != 1 || machine.Versions.NotChecked[0].Package != "vim" {
		t.Errorf("a package that was not compared: %+v", machine.Versions)
	}

	// The machine moves to a release that nobody has data for. Nothing is
	// fixed by that.
	d.write("13", "libssl3 openssl 3.5.0-1", "openssl openssl 3.5.0-1", "vim vim 9.1-1")
	b.scan(m)
	machine = b.read(m)
	if machine.VersionState != core.VersionNone || !strings.Contains(machine.Versions.Text(), "no version data for debian 13") {
		t.Errorf("a release without data: %+v", machine.Versions)
	}
	for _, id := range []string{"CVE-2099-0003", "CVE-2099-0005", "CVE-2099-0007"} {
		if f := b.findings(m)[id]; f.Status != core.FindingOpen || !f.NotChecked {
			t.Errorf("%s was closed without a look: %+v", id, f)
		}
	}
	b.update(func(tx core.Tx) error {
		n, err := tx.RebuildSpans(bg)
		if n != 0 {
			t.Errorf("the spans of %d findings do not follow from their events", n)
		}
		return err
	})
}

// TestReleaseWithoutSupport: the end of support is a finding of its own, and
// a machine on such a release is never clean.
func TestReleaseWithoutSupport(t *testing.T) {
	ended := func(x *model.Index) {
		x.Platforms = []model.PlatformSupport{{Distro: "debian", Release: "10", EndOfSupport: "2024-06-30", URL: "https://example.org/"}, {Distro: "debian", Release: "12", EndOfSupport: "2028-06-30", URL: "https://example.org/"}}
	}
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, map[string][]string{"debian 10": {`{"package":"openssl","fixed":{"1.1-1":["2099-0001"]}}`}, "debian 12": {`{"package":"openssl","fixed":{"1.1-1":["2099-0001"]}}`}, "programs": ofPrograms}, ended)
	b.start()
	m, d := b.disk("old")
	d.write("10", "libssl openssl 1.1-1")
	s := b.scan(m)
	b.says(m, "a release without support", "PLATFORM-EOL open exposed release")
	f := b.findings(m)[model.PlatformEOLID]
	if f.Origin != core.OriginDetection || f.Fix.Platform() != "debian 10" || s.NewExposed != 1 {
		t.Errorf("the finding %+v of %+v", f, s)
	}
	if machine := b.read(m); machine.EndOfSupport != "2024-06-30" || machine.VersionState != core.VersionFull || !machine.Versions.Open() {
		t.Errorf("the machine %+v", machine.Versions)
	}
	health := ask(b, func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(bg) })
	if health.Unsupported != 1 || health.NoVersionData != 0 {
		t.Errorf("health %+v", health)
	}
	d.write("12", "libssl openssl 1.1-1")
	b.scan(m)
	b.says(m, "after the upgrade", "PLATFORM-EOL resolved exposed release supported_release")
	if machine := b.read(m); machine.EndOfSupport != "" || machine.Versions.Open() {
		t.Errorf("the machine after the upgrade %+v", machine.Versions)
	}
}

// TestAKindThatTheContentLacks: nothing is open, and nobody has looked for programs outside of packages.
func TestAKindThatTheContentLacks(t *testing.T) {
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, map[string][]string{"debian 12": {`{"package":"openssl","fixed":{"1.1-1":["2099-0001"]}}`}})
	b.start()
	m, d := b.disk("clean")
	d.write("12", "libssl openssl 1.1-1")
	b.scan(m)
	machine := b.read(m)
	if v := machine.Versions; machine.VersionState != core.VersionPartial || len(v.Reasons) != 1 || !strings.Contains(v.Reasons[0], "no version data about programs and libraries") {
		t.Errorf("a machine is called checked in full: %+v", v)
	}
	status := b.content.status()
	if len(status.Kinds) != 4 || status.Kinds[0].Files != 1 || status.Kinds[1].Files != 0 {
		t.Errorf("what the content holds: %+v", status.Kinds)
	}
}

// TestFeedNotices: a finding by version is news only when the flaw is known
// to be exploited (decision U1).
func TestFeedNotices(t *testing.T) {
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, map[string][]string{"debian 12": {`{"package":"openssl","unfixed":["2099-0001","2099-0002"]}`}})
	kev, err := rows.Parse(model.Bundle{Kind: model.BundleSignals, Records: 1, Feed: "kev", FeedTime: start.Add(-24 * time.Hour), URL: "https://example.org/", Licence: "x"},
		[]byte(`{"kind":"signals","schema_version":"1.0","feed":"kev","feed_time":"`+start.Add(-24*time.Hour).Format(time.RFC3339)+`","url":"https://example.org/","licence":"x","kev":[{"id":"2099-0002","added":"2099-01-02","ransomware":true}]}`))
	no(t, err)
	base := feedSet(t, 1, map[string][]string{"debian 12": {`{"package":"openssl","unfixed":["2099-0001","2099-0002"]}`}})
	b.set.Rows = rows.New(append(loadedOf(t, base), rows.Loaded{Entry: kev.Entry, File: kev, Status: model.BundleCurrent}), b.set.Index)
	b.start()
	m, d := b.disk("web-01")
	d.write("12", "libssl3 openssl 3.0.11-1")
	s := b.scan(m)
	if s.NewExposed != 1 || s.NewKEV != 1 || s.ByVersion != 2 {
		t.Errorf("%+v", s)
	}
	x := b.targets(s.ID)[0]
	if want := (core.NewFindings{Exposed: 1, KEV: 1, ExposedIn: []string{"CVE-2099-0002"}, KEVIn: []string{"CVE-2099-0002"}}); !reflect.DeepEqual(x.New, want) {
		t.Errorf("new: %+v", x.New)
	}
	if text := strings.Join(b.notices.take(), "\n"); strings.Contains(text, "CVE-2099-0001") || !strings.Contains(text, "CVE-2099-0002") {
		t.Errorf("the notices say\n%s", text)
	}
}

// loadedOf parses the rows of a set again, because files belong to one Data.
func loadedOf(t testing.TB, s *content.Set) []rows.Loaded {
	t.Helper()
	var out []rows.Loaded
	for _, e := range s.Index.Bundles {
		f, err := rows.Parse(e, []byte(`{"kind":"rows","schema_version":"1.0","distro":"debian","release":"12","ecosystem":"deb","package_kind":"source","feed":"test-feed","feed_time":"`+e.FeedTime.Format(time.RFC3339)+
			`","url":"https://feed.example/{id}","licence":"CC0-1.0"}`+"\n"+`{"package":"openssl","unfixed":["2099-0001","2099-0002"]}`+"\n"))
		no(t, err)
		out = append(out, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
	}
	return out
}

// TestSearchOverEverything: own detections and flaws that only the version
// data has are one list, with the words of the catalogue as filters.
func TestSearchOverEverything(t *testing.T) {
	set := feedSet(t, 7, map[string][]string{
		"debian 12":    {`{"package":"nginx","fixed":{"1.22.1-9":["2099-0001","2099-0002"]}}`, `{"package":"openssl","fixed":{"3.0.13-1":["2099-0003"]},"unfixed":["2099-0004"],"not_affected":["2099-0009"]}`},
		"ubuntu 24.04": {`{"package":"openssl","unfixed":["2099-0003"]}`},
		"meta":         {`{"id":"2099-0003","title":"A flaw in the handshake","severity":"high","references":[{"url":"https://example.org/3","kind":"advisory"}]}`},
	})
	debian := model.Row{ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "nginx", PackageKind: model.PackageSource, Status: model.StatusFixed, Fixed: "1.22.1-9"}
	set.Detections = []*model.Detection{
		{ID: "CVE-2099-0001", Title: "The resolver reads too far", Severity: model.Severity{Label: model.LevelCritical}, Aliases: []string{"CVE-2099-0002", "CVE-2099-0088", "NGX-1"}, Exposure: &model.Condition{Expr: "true"},
			Taxonomy: &model.Taxonomy{Type: "configuration", Products: []string{"nginx"}, Tags: []string{"code-execution"}}, Applicability: model.ApplicabilityRows{Rows: []model.Row{debian}}},
		{ID: "CHK-2026-0001", Title: "Not sorted yet", Severity: model.Severity{Label: model.LevelLow}},
	}
	set.Index.Entries = []model.IndexEntry{{ID: "CVE-2099-0001", SHA256: strings.Repeat("a", 64)}, {ID: "CHK-2026-0001", SHA256: strings.Repeat("b", 64)}}
	catalogue := &content.Catalogue{Words: content.Words{Groups: map[string]string{"web": "Web servers", "security": "Cryptography"},
		Products: map[string]content.Product{"nginx": {Label: "nginx", Group: "web", Packages: []string{"nginx"}}, "openssl": {Label: "OpenSSL", Group: "security", Packages: []string{"openssl*"}}}},
		TakenBack: []content.TakenBack{{ID: "CVE-2099-0099", TakesBack: "id", Date: "2026-12-01", Note: "The number was rejected."}}}
	b := newBench(t, onDisk)
	b.set = set
	b.content.opts.stored = func(*content.Set) (*content.Catalogue, error) { return catalogue, nil }
	b.start()
	m, d := b.disk("web-01")
	d.write("12", "libssl3 openssl 3.0.11-1", "nginx nginx 1.22.1-1")
	b.scan(m)

	ids := func(f core.DetectionFilter) string {
		t.Helper()
		var out []string
		page := core.Page{Limit: 2}
		for {
			list, err := b.content.Detections(bg, viewer, f, page)
			no(t, err)
			for _, r := range list.Items {
				out = append(out, strings.TrimPrefix(r.ID, "CVE-2099-"))
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				break
			}
		}
		n, err := b.content.Counts(bg, viewer, f)
		no(t, err)
		if n.All != len(out) {
			t.Errorf("%+v: %d in the list and %d in the numbers", f, len(out), n.All)
		}
		return strings.Join(out, " ")
	}
	yes, no2 := true, false
	for _, c := range []struct {
		f    core.DetectionFilter
		want string
	}{
		// What has open findings comes first, then the newest id.
		{core.DetectionFilter{}, "0004 0003 0001 0002 CHK-2026-0001"},
		{core.DetectionFilter{Query: "ngx-1"}, "0001"},
		{core.DetectionFilter{Query: "OPENSSL"}, "0004 0003"},
		{core.DetectionFilter{Query: "handshake"}, "0003"},
		{core.DetectionFilter{Query: "2099-0009"}, ""}, // not affected anywhere: nobody can have it
		{core.DetectionFilter{Group: "web"}, "0001 0002"},
		{core.DetectionFilter{Product: "openssl", Platform: "ubuntu 24.04"}, "0003"},
		{core.DetectionFilter{Type: "version"}, "0004 0003 0002"},
		{core.DetectionFilter{Type: "configuration"}, "0001"},
		{core.DetectionFilter{Tag: "code-execution"}, "0001"},
		{core.DetectionFilter{Tag: "no-such"}, ""},
		{core.DetectionFilter{Origin: core.OriginFeed}, "0004 0003 0002"},
		{core.DetectionFilter{Origin: core.OriginDetection}, "0001 CHK-2026-0001"},
		{core.DetectionFilter{Conditions: &yes}, "0001"},
		{core.DetectionFilter{Found: &no2}, "CHK-2026-0001"},
		{core.DetectionFilter{Severity: model.LevelHigh}, "0003"},
	} {
		if got := ids(c.f); got != c.want {
			t.Errorf("%+v:\ngot  %q\nwant %q", c.f, got, c.want)
		}
	}
	n, err := b.content.Counts(bg, viewer, core.DetectionFilter{})
	no(t, err)
	if n.Studied != 2 || n.Found != 4 || n.Machines != 1 || n.Packages != 2 || n.Groups["web"] != 2 || n.Platforms["debian 12"] != 4 || n.Types["version"] != 3 {
		t.Errorf("the numbers: %+v", n)
	}
	words, err := b.content.Words(bg, viewer)
	no(t, err)
	if len(words.Groups) != 2 || words.Groups[0].Label != "Cryptography" || words.Products[0].Group != "web" || words.Tags[0].Word != "code-execution" {
		t.Errorf("the words: %+v", words)
	}
	// 0001 answers for 0002 too, so nothing says that no machine has it.
	other, err := b.content.Detection(bg, viewer, "CVE-2099-0002")
	no(t, err)
	if _, own := b.findings(m)["CVE-2099-0002"]; own || other.Row.AnsweredBy != "CVE-2099-0001" || other.Row.OpenFindings != 0 {
		t.Errorf("a CVE that another detection answers for: %+v", other.Row)
	}
	if same, err := b.content.Detection(bg, viewer, "CVE-2099-0088"); err != nil || same.Row.ID != "CVE-2099-0001" {
		t.Errorf("a CVE that only an alias names: %+v %v", same.Row, err)
	}
	if same, err := b.content.Detection(bg, viewer, "NGX-1"); err == nil {
		t.Errorf("a nickname is no CVE: %+v", same.Row)
	}
	search := func() (out []string) {
		no(t, b.store.View(bg, func(r core.Reader) error {
			list, err := r.Findings(bg, core.FindingFilter{Query: "2099-0002"}, core.SortFindingUrgency, core.Descending, core.Page{})
			for _, f := range list.Items {
				out = append(out, f.DetectionID)
			}
			hits, more := r.Search(bg, "CVE-2099-0002")
			for _, h := range hits.Detections {
				out = append(out, fmt.Sprint(h.ID, " on ", h.Open))
			}
			return cmp.Or(err, more)
		}))
		return out
	}
	if got := search(); !slices.Equal(got, []string{"CVE-2099-0001", "CVE-2099-0001 on 1"}) {
		t.Errorf("a search for it finds %q", got)
	}
	one, err := b.content.Detection(bg, viewer, "CVE-2099-0003")
	no(t, err)
	if one.Detection != nil || one.Row.Title != "A flaw in the handshake" || one.Row.ApprovedBy != "Jane Example" || len(one.Platforms) != 2 || one.Platforms[0].Row.Fixed != "3.0.13-1" || one.Platforms[0].Machines != 1 || one.Platforms[0].Open != 1 ||
		one.Platforms[1].Row.Status != model.StatusUnfixed || len(one.References) != 1 || one.Platforms[0].ReadAt.IsZero() {
		t.Errorf("a flaw of the version data: %+v", one)
	}
	_, err = b.content.Detection(bg, viewer, "CVE-2099-0099")
	wantError(t, err, core.CodeNotFound, "The number was rejected")
	cover, err := b.content.Coverage(bg, viewer)
	no(t, err)
	if p := cover.Platforms[0]; p.Platform != "debian 12" || p.Machines != 1 || p.FixKnown != 3 || p.NoFix == nil || *p.NoFix != 1 || p.Packages != 2 || cover.Covered != 1 || len(cover.Without) != 0 {
		t.Errorf("what is covered: %+v", cover)
	}
	if p := cover.Products[1]; p.Name != "OpenSSL" || p.ByVersion != 2 || p.Machines != 1 {
		t.Errorf("the products: %+v", cover.Products)
	}
	status, err := b.content.Status(bg, viewer)
	no(t, err)
	if !status.Catalogue || status.Rows == nil || status.Rows.Platforms != 2 || status.Rows.ApprovedBy != "Jane Example" || len(status.Feeds) != 1 || status.Feeds[0].Files != 3 || len(status.Feeds[0].Platforms) != 2 {
		t.Errorf("the status: %+v %+v", status.Rows, status.Feeds)
	}
	d.write("13", "libssl3 openssl 3.5.0-1")
	b.scan(m)
	if cover, err = b.content.Coverage(bg, viewer); err != nil || cover.Covered != 0 || len(cover.Without) != 1 || cover.Without[0].System != "debian 13" || cover.Without[0].Machines != 1 {
		t.Errorf("a system without data: %+v %v", cover.Without, err)
	}
}

// A file of version data that fails on the way is used in its older copy. The next pull
// of the same content brings it, and the console has to take it then.
func TestAFileThatFailedOnce(t *testing.T) {
	b := newBench(t, onDisk)
	b.start()
	m, d := b.disk("db-01")
	d.write("12", "libssl3 openssl 3.0.11-1")
	before := feedSet(t, 11, map[string][]string{"debian 12": {`{"package":"openssl","fixed":{"3.0.9-1":["2099-0001"]}}`}})
	b.pull(before)
	whole := feedSet(t, 12, map[string][]string{"debian 12": {`{"package":"openssl","fixed":{"3.0.9-1":["2099-0001"],"3.0.15-1":["2099-0002"]}}`}})
	older := func(status model.BundleStatus) *content.Set {
		half := feedSet(t, 12, nil)
		half.Index = whole.Index
		x := rows.Loaded{Entry: whole.Index.Bundles[0], Status: status, Reason: "fetch failed: the file was not found at the source"}
		if status == model.BundleLastGood {
			old := before.Index.Bundles[0]
			text := `{"kind":"rows","schema_version":"1.0","distro":"debian","release":"12","ecosystem":"deb","package_kind":"source","feed":"test-feed","feed_time":"` + old.FeedTime.Format(time.RFC3339) +
				`","url":"https://feed.example/{id}","licence":"CC0-1.0","subscription":"Example Pro"}` + "\n" + `{"package":"openssl","fixed":{"3.0.9-1":["2099-0001"]}}` + "\n"
			f, err := rows.Parse(old, []byte(text))
			no(t, err)
			x.File = f
		}
		half.Rows = rows.New([]rows.Loaded{x}, half.Index)
		return half
	}
	for _, status := range []model.BundleStatus{model.BundleLastGood, model.BundleMissing} {
		b.pull(before)
		b.pull(older(status))
		st, err := b.content.Status(bg, operator)
		no(t, err)
		if st.Info.ContentVersion != 12 || len(st.Feeds) != 1 || st.Feeds[0].Old+st.Feeds[0].Missing != 1 {
			t.Fatalf("%s: %+v", status, st.Feeds)
		}
		b.scan(m)
		b.says(m, string(status))
		b.pull(whole)
		if st, _ = b.content.Status(bg, operator); st.Feeds[0].Old+st.Feeds[0].Missing != 0 {
			t.Errorf("%s: after the good pull: %+v", status, st.Feeds)
		}
		in := b.content.active.Load()
		b.pull(whole)
		if b.content.active.Load() != in {
			t.Errorf("%s: the same set was taken again", status)
		}
	}
	b.scan(m)
	b.says(m, "the whole file", "0002 open exposed_by_version update")
}
