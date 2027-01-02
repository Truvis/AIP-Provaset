package rows

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/origin"
	"provaset/internal/vercmp"
)

// What became of an earlier finding. The dangerous mistake is to call one
// fixed that nobody looked at.
func TestAnswer(t *testing.T) {
	deb := func(lines ...string) *File { return parseRows(t, "debian", "12", lines...) }
	openssl := `{"package":"openssl","fixed":{"3.0.13-1":["2099-0001","2099-0002"]},"unfixed":["2099-0005"],"not_affected":["2099-0006"],"ranges":[{"introduced":"3.0.5-1","fixed":"3.0.9-1","ids":["2099-0007"]}]}`
	other := parseRows(t, "debian", "11", `{"package":"openssl","unfixed":["2099-0001","2099-0008"]}`, `{"package":"zlib","unfixed":["2099-0001"]}`)
	host := func(list ...string) *model.Facts {
		pkgs := map[string]model.PkgFact{"base-files": pkg("12", "base-files", "")}
		for _, x := range list { // "libssl3 openssl 3.0.11-1"
			f := strings.Fields(x)
			pkgs[f[0]] = pkg(f[2], f[1], "")
		}
		return hostFacts("debian", "12", pkgs)
	}
	ask := func(id string, packages ...string) Question {
		return Question{ID: "CVE-" + id, Packages: packages, Distro: "debian", Release: "12"}
	}
	revoked := &model.Index{Revoked: []string{"CVE-2099-0001"}}
	withdrawn := &model.Index{Withdrawn: []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "rejected"}}}
	row := &model.Index{RevokedRows: []model.RevokedRow{{ID: "CVE-2099-0001", Distro: "debian", Release: "12", Package: "openssl"}}}
	partial := deb(openssl)
	no := false
	partial.Entry.Complete = &no
	brokenLine := parseRows(t, "debian", "12", openssl, `{"package":"zlib","fixed":{"not a version":["2099-0001"]}}`)
	if len(brokenLine.Skipped) != 1 {
		t.Fatalf("the bad line was not skipped: %+v", brokenLine.Skipped)
	}
	kernelRow := `{"package":"linux","fixed":{"6.1.90-1":["2099-0003"]}}`
	kernel := host("linux-image-6.1.0-20-amd64 linux 6.1.80-1", "linux-image-6.1.0-21-amd64 linux 6.1.90-1")
	kernel.Kernel = &model.KernelFact{Release: "6.1.0-99-custom"}
	fixedKernel := host("linux-image-6.1.0-20-amd64 linux 6.1.80-1", "linux-image-6.1.0-21-amd64 linux 6.1.90-1")
	fixedKernel.Kernel = &model.KernelFact{Release: "6.1.0-21-amd64", Package: "linux-image-6.1.0-21-amd64", PackageVersion: "6.1.90-1"}
	unread := host()
	unread.Pkg = nil
	nowhere := host()
	nowhere.OS = nil
	trixie := hostFacts("debian", "13", map[string]model.PkgFact{"libssl3": pkg("3.5.1-1", "openssl", "")})

	for _, c := range []struct {
		name    string
		data    *Data
		facts   *model.Facts
		ask     Question
		outcome Outcome
		says    string // verdict, installed version, fixed version and status of the row, or a part of the reason
	}{
		{"still there", data(nil, deb(openssl)), host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), Open, ""},
		{"updated", data(nil, deb(openssl)), host("libssl3 openssl 3.0.14-1"), ask("2099-0001", "openssl"), Settled, "not_affected 3.0.14-1 3.0.13-1 fixed"},
		{"one of two packages is updated", data(nil, deb(openssl)), host("libssl3 openssl 3.0.14-1", "openssl openssl 3.0.11-1"), ask("2099-0001", "openssl"), Open, ""},
		{"removed", data(nil, deb(openssl)), host(), ask("2099-0001", "openssl"), Settled, "not_applicable"},
		{"the vendor changed its mind", data(nil, deb(openssl)), host("libssl3 openssl 3.0.11-1"), ask("2099-0006", "openssl"), Settled, "not_affected 3.0.11-1  not_affected"},
		{"older than the flaw", data(nil, deb(openssl)), host("libssl3 openssl 3.0.1-1"), ask("2099-0007", "openssl"), Settled, "not_affected 3.0.1-1 3.0.9-1 fixed"},
		{"the feed dropped the row", data(nil, deb(openssl)), host("libssl3 openssl 3.0.11-1"), ask("2099-0008", "openssl"), Withdrawn, "no longer names openssl"},
		{"the feed dropped the package", data(nil, deb(openssl)), host("vim vim 9"), ask("2099-0001", "vim"), Withdrawn, "no longer names vim"},
		{"a feed that was not read in full dropped the row", data(nil, partial), host("libssl3 openssl 3.0.11-1"), ask("2099-0008", "openssl"), NotLooked, "not read in full"},
		{"the id is withdrawn", data(withdrawn, deb(openssl)), host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), Withdrawn, "takes back"},
		{"a detection is revoked, and the rows speak again", data(revoked, deb(openssl)), host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), Open, ""},
		{"the row is revoked", data(row, deb(openssl)), host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), Withdrawn, "takes back what it said"},
		{"a version that cannot be compared", data(nil, deb(openssl)), host("libssl3 openssl x:1-1"), ask("2099-0001", "openssl"), NotLooked, "openssl could not be compared"},
		{"a build from backports, and a fix from the line that Debian develops on", data(nil, deb(openssl)), host("libssl3 openssl 3.0.14-1~bpo12+1"), ask("2099-0001", "openssl"), Settled, "not_affected 3.0.14-1~bpo12+1 3.0.13-1 fixed"},
		{"one of an upstream series that nobody has seen", data(nil, deb(openssl)), host("libssl3 openssl 3.4.0-1~bpo12+1"), ask("2099-0001", "openssl"), Open, ""},
		{"a build from backports of a package without rows", data(nil, deb(openssl)), host("vim vim 9.1-1~bpo12+1"), ask("2099-0001", "vim"), Withdrawn, "no longer names vim"},
		{"another package with the flaw could not be compared", data(nil, brokenLine, other), host("libssl3 openssl 3.0.14-1", "zlib1g zlib 1.2"), ask("2099-0001", "openssl"), NotLooked, "zlib could not be compared"},
		{"and one without the flaw does not matter", data(nil, brokenLine, other), host("libssl3 openssl 3.0.14-1", "zlib1g zlib 1.2"), ask("2099-0002", "openssl"), Settled, "not_affected 3.0.14-1 3.0.13-1 fixed"},
		{"a kernel of nobody runs", data(nil, deb(kernelRow)), kernel, ask("2099-0003", "linux"), NotLooked, "running kernel could not be compared"},
		{"the fixed kernel runs", data(nil, deb(kernelRow)), fixedKernel, ask("2099-0003", "linux"), Settled, "not_affected 6.1.90-1 6.1.90-1 fixed"},
		{"no package list", data(nil, deb(openssl)), unread, ask("2099-0001", "openssl"), NotLooked, "list of installed packages"},
		{"no distribution", data(nil, deb(openssl)), nowhere, ask("2099-0001", "openssl"), NotLooked, "distribution could not be read"},
		{"a release without data", data(nil, deb(openssl)), trixie, ask("2099-0001", "openssl"), NotLooked, "no version data for debian 13"},
		{"the data of the release was taken out", data(nil, other), host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), Withdrawn, "no version data for debian 12 any more"},
		{"all version data was taken out", nil, host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), Withdrawn, "no version data any more"},
		{"the file of the release is bad", New([]Loaded{{Entry: rowsEntry("debian", "12", 1), Status: model.BundleMissing, Reason: "wrong digest"}}, nil), host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), NotLooked, "wrong digest"},
		{"a program that no package manager knows", data(nil, deb(openssl)), host("libssl3 openssl 3.0.14-1"), ask("2099-0001"), Withdrawn, "no check for this program"},
		{"the id of a detection", data(nil, deb(openssl)), host(), Question{ID: "CHK-2026-0001"}, Withdrawn, "no detection"},
	} {
		a := c.data.Answer(c.data.Host(c.facts), c.ask)
		got := a.Reason
		if f := a.Finding; f != nil {
			got = string(f.Verdict)
			if r := f.MatchedRow; r != nil {
				got += " " + f.InstalledVersion + " " + r.Fixed + " " + string(r.Status)
				if f.Origin == nil || f.Origin.Digest == "" || f.Origin.ApprovedBy != "Jane Example" {
					t.Errorf("%s: origin %+v", c.name, f.Origin)
				}
			}
		}
		if a.Outcome != c.outcome || a.Finding != nil && got != c.says || a.Finding == nil && !strings.Contains(got, c.says) {
			t.Errorf("%s: outcome %d, %q", c.name, a.Outcome, got)
		}
		if (a.Outcome == Settled) != (a.Finding != nil) || (a.Outcome == NotLooked || a.Outcome == Withdrawn) != (a.Reason != "") {
			t.Errorf("%s: inconsistent: %+v", c.name, a)
		}
	}
}

// A finding that rests on version data closes only when its package was compared
// and has the fix, or is gone. Everything else leaves it open: a package or a
// file that cannot be used, a feed that lost a row, data that is missing. The
// content can take a statement back, and then the finding is retired.
//
// Two teams wrote a rule for this, one in the console and one in its
// installation kit. The cases are those of both.
func TestVersionDataClosesOnlyWhatWasCompared(t *testing.T) {
	const line, other = `{"package":"openssl","fixed":{"3.0-2":["2099-0001"]}}`, `{"package":"vim","fixed":{"9-2":["2099-0001"]}}`
	file := func(release string, lines ...string) *File { return parseRows(t, "debian", release, lines...) }
	partial := file("12", other)
	no := false
	partial.Entry.Complete = &no
	one := func(name, source, version string) map[string]model.PkgFact {
		return map[string]model.PkgFact{name: pkg(version, source, "")}
	}
	with := func(a, b map[string]model.PkgFact) map[string]model.PkgFact {
		out := maps.Clone(a)
		maps.Copy(out, b)
		return out
	}
	ssl, vim := func(v string) map[string]model.PkgFact { return one("libssl3", "openssl", v) }, func(v string) map[string]model.PkgFact { return one("vim", "vim", v) }
	custom := hostFacts("debian", "12", one("linux-image-6.1.0-18-amd64", "linux", "6.1.76-1"))
	custom.Kernel = &model.KernelFact{Release: "6.9.1-custom"}
	unread := hostFacts("debian", "12", nil)
	unread.Pkg = nil
	back := &model.Index{RevokedRows: []model.RevokedRow{{ID: "CVE-2099-0001", Distro: "debian", Release: "12", Package: "openssl"}}}
	for _, c := range []struct {
		name    string
		data    *Data
		facts   *model.Facts
		about   string
		outcome Outcome
		says    string // the verdict or a part of the reason
	}{
		// Compared, or gone.
		{"the fix is installed", data(nil, file("12", line)), hostFacts("debian", "12", ssl("3.0-2")), "openssl", Settled, "not_affected"},
		{"still affected", data(nil, file("12", line)), hostFacts("debian", "12", ssl("3.0-1")), "openssl", Open, ""},
		{"the package is gone", data(nil, file("12", line)), hostFacts("debian", "12", vim("9-1")), "openssl", Settled, "not_applicable"},
		{"gone, and the feed has no row about it any more", data(nil, file("12", other)), hostFacts("debian", "12", vim("9-2")), "openssl", Settled, "not_applicable"},
		{"the kernel is gone and its headers are left", data(nil, file("12", `{"package":"linux","fixed":{"6.1.80-1":["2099-0001"]}}`)), hostFacts("debian", "12", one("linux-libc-dev", "linux", "6.1.76-1")), "linux", Settled, "not_affected"},
		// Not compared.
		{"the package cannot be compared, another one has the fix", data(nil, file("12", line, other)), hostFacts("debian", "12", with(ssl("x:1"), vim("9-2"))), "openssl", NotLooked, "openssl could not be compared"},
		{"another package with the flaw cannot be compared", data(nil, file("12", line, other)), hostFacts("debian", "12", with(ssl("3.0-2"), vim("x:1"))), "openssl", NotLooked, "vim could not be compared"},
		{"a kernel of somebody else runs", data(nil, file("12", `{"package":"linux","fixed":{"6.1.70-1":["2099-0001"]}}`)), custom, "linux", NotLooked, "running kernel could not be compared"},
		{"the packages could not be read", data(nil, file("12", line)), unread, "openssl", NotLooked, "list of installed packages"},
		{"the file is damaged", New([]Loaded{{Entry: rowsEntry("debian", "12", 1), Status: model.BundleMissing, Reason: "sha256 mismatch"}}, nil), hostFacts("debian", "12", ssl("3.0-2")), "openssl", NotLooked, "sha256 mismatch"},
		{"one of two files is damaged", New([]Loaded{{Entry: rowsEntry("rhel", "9.4", 1), Status: model.BundleMissing, Reason: "sha256 mismatch"}, {Entry: rowsEntry("rhel", "9", 1), File: parseRows(t, "rhel", "9", `{"package":"openssl","fixed":{"1:3.0.7-1.el9":["2099-0001"]}}`), Status: model.BundleCurrent}}, nil),
			hostFacts("rhel", "9.4", ssl("1:3.0.7-2.el9")), "openssl", NotLooked, "sha256 mismatch"},
		// The data says less than before.
		{"only a row for another package is left, and that one has the fix", data(nil, file("12", other)), hostFacts("debian", "12", with(ssl("3.0-1"), vim("9-2"))), "openssl", NotLooked, "says nothing about this CVE and openssl any more"},
		{"only another release has it now", data(nil, file("12", `{"package":"vim","unfixed":["2099-0009"]}`), file("13", line)), hostFacts("debian", "12", ssl("3.0-1")), "openssl", NotLooked, "openssl could not be compared: openssl 3.0-1 is in no data for Debian 12"},
		{"a line that cannot be read may have it", data(nil, file("12", `{"package":"vim","fixed":{"not a version":["2099-0001"]}}`, `{"package":"zlib","unfixed":["2099-0009"]}`)), hostFacts("debian", "12", ssl("3.0-1")), "openssl", NotLooked, "says nothing about this CVE"},
		{"the feed was not read in full", data(nil, partial), hostFacts("debian", "12", ssl("3.0-1")), "openssl", NotLooked, "not read in full"},
		{"a release without data", data(nil, file("12", line)), hostFacts("debian", "13", ssl("3.0-1")), "openssl", NotLooked, "no version data for debian 13"},
		{"the data of the release is gone", data(nil, file("13", line)), hostFacts("debian", "12", ssl("3.0-1")), "openssl", NotLooked, "no version data for debian 12 any more"},
		{"all version data is gone", nil, hostFacts("debian", "12", ssl("3.0-1")), "openssl", NotLooked, "no version data any more"},
		// The content takes it back.
		{"no feed names the CVE any more", data(nil, file("12", `{"package":"openssl","fixed":{"3.0-2":["2099-0009"]}}`)), hostFacts("debian", "12", ssl("3.0-1")), "openssl", Withdrawn, "no longer names openssl"},
		{"the row is revoked", data(back, file("12", line), file("13", line)), hostFacts("debian", "12", ssl("3.0-1")), "openssl", Withdrawn, "takes back what it said about this CVE and openssl"},
		{"the row is revoked and the feed is not complete", data(back, func() *File { f := file("12", line); f.Entry.Complete = &no; return f }()), hostFacts("debian", "12", ssl("3.0-1")), "openssl", Withdrawn, "takes back"},
		{"the CVE is withdrawn", data(&model.Index{Withdrawn: []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "rejected"}}}, file("12", line)), hostFacts("debian", "12", ssl("3.0-1")), "openssl", Withdrawn, "takes back everything"},
	} {
		a := c.data.Answer(c.data.Host(c.facts), Question{ID: "CVE-2099-0001", Packages: []string{c.about}, Distro: c.facts.OS.ID, Release: "12", Feed: true})
		got := a.Reason
		if a.Finding != nil {
			got = string(a.Finding.Verdict)
		}
		if a.Outcome != c.outcome || !strings.Contains(got, c.says) {
			t.Errorf("%s: outcome %d, %q", c.name, a.Outcome, got)
		}
	}
}

// onlyAgrees holds the short list of packages that an explanation of one CVE looks at
// (Only) against the full one: nobody may read "does not have it" on the page of a
// machine whose scan says anything else.
func onlyAgrees(t *testing.T, d *Data, r *HostResult) {
	t.Helper()
	if r.facts.OS == nil || r.facts.Pkg == nil {
		return
	}
	ids := map[ID]bool{}
	for _, x := range d.tables {
		x.File.each(func(lines []*packageLine) {
			for _, line := range lines {
				for _, id := range line.all {
					ids[id] = true
				}
			}
		})
	}
	for id := range ids {
		named := d.Named(id.String(), r.facts.OS)
		names := slices.Concat(named.Here, named.Distro)
		some := d.Host(Only(r.facts, names))
		if got, want := some.State(id.String(), nil), r.State(id.String(), nil); got != want {
			t.Errorf("%s about %q: %v from the packages that it is about, and %v from all", id, names, got, want)
			continue
		}
		a, b := d.Finding(some, id.String(), nil), d.Finding(r, id.String(), nil)
		if (a == nil) != (b == nil) || a != nil && (a.Verdict != b.Verdict || a.InstalledVersion != b.InstalledVersion || a.FixedVersion != b.FixedVersion || !slices.Equal(a.Notes, b.Notes)) {
			t.Errorf("%s: %+v from the packages that it is about, and %+v from all", id, a, b)
		}
		traceAgrees(t, r, id)
		_, open := some.Open(id.String(), names)
		if _, want := r.Open(id.String(), names); open != want {
			t.Errorf("%s: could not be compared is %t from the packages that it is about, and %t from all", id, open, want)
		}
	}
}

// traceAgrees: the lines of a log about a CVE say what the scan has decided, also when
// the rows of another release did.
func traceAgrees(t *testing.T, r *HostResult, id ID) {
	t.Helper()
	said := map[string]bool{}
	var lines []model.TraceEvent
	r.TraceCVE(model.NewTracer(model.TraceNormal, func(_ model.TraceLevel, _ time.Time, e model.TraceEvent) {
		said[e.Result] = true
		lines = append(lines, e)
		if e.Op != "" {
			c, err := vercmp.Compare(schemeOf(r), e.Have, e.Fixed)
			if err != nil || (c < 0) != (e.Op == "<") {
				t.Errorf("%s: the log says %s %s %s", id, e.Have, e.Op, e.Fixed)
			}
		}
	}), id.String())
	affected, clean, unknown := said[string(model.ApplicabilityAffected)], said[string(model.ApplicabilityNotAffected)], said[model.TraceUnknown] || said["undetermined"]
	good := true
	switch r.State(id.String(), nil) {
	case Affected:
		good = affected
	case Undetermined:
		good = unknown && !affected
	case NotAffected:
		good = clean && !affected && !unknown
	default:
		good = !affected
	}
	if !good {
		t.Errorf("%s is %v, and the log says %+v", id, r.State(id.String(), nil), lines)
	}
}

func schemeOf(r *HostResult) string {
	for _, t := range r.data.tablesOf(r.facts.OS.ID) {
		return t.File.ecosystem.Scheme()
	}
	return ""
}

// agree checks that Answer says about every CVE of the data what the host result
// says, whatever release a build is from. The row that it shows for a CVE that
// is gone has to be one that shows it.
func agree(t *testing.T, d *Data, r *HostResult) {
	t.Helper()
	onlyAgrees(t, d, r)
	packages := map[string]bool{}
	for name, p := range r.facts.Pkg {
		packages[p.EffectiveSource(name)] = true
	}
	for source := range packages {
		ids := map[ID]bool{}
		for _, t := range d.tablesOf(r.facts.OS.ID) {
			for _, line := range t.at(lineKey(source, false)) {
				for _, id := range line.all {
					ids[id] = true
				}
			}
		}
		for id := range ids {
			a := d.Answer(r, Question{ID: id.String(), Packages: []string{source}, Distro: r.facts.OS.ID, Release: r.facts.OS.VersionID})
			open := len(r.affected[id])+len(r.undecided[id]) > 0
			switch {
			case open != (a.Outcome == Open), a.Outcome == Settled && !r.isClean(id):
				t.Errorf("%s: answer %+v, open %t, clean %t", id, a, open, r.isClean(id))
			case a.Outcome != Settled && r.isClean(id):
				t.Errorf("%s: the host does not have it, and the answer is %+v", id, a)
			case a.Outcome != Settled:
				continue
			}
			f := a.Finding
			if f == nil || f.MatchedRow == nil {
				continue // an error, or a kernel that does not run
			}
			row, v := f.MatchedRow, f.InstalledVersion
			proves := row.Status == model.StatusNotAffected
			for _, bound := range []struct {
				version string
				is      int
			}{{row.Fixed, 1}, {row.Introduced, -1}} {
				if bound.version != "" {
					c, err := vercmp.Compare(row.Ecosystem.Scheme(), origin.WithoutBackport(v), bound.version)
					proves = proves || err == nil && (c == bound.is || c == 0 && bound.is == 1)
				}
			}
			if !proves {
				t.Errorf("%s: %s %s is not affected by %+v", id, f.Package, v, row)
			}
			if said := r.Settled(id.String()); said == nil || said.MatchedRow == nil {
				t.Errorf("%s: no row for a detection that asks: %+v", id, said)
			}
		}
	}
}

// Builds from another release than that of the host. The row that decides is
// the one of the release that the build is from.
func TestAnswerByOrigin(t *testing.T) {
	bookworm := `{"package":"openssl","published":["3.0.11-1~deb12u1","3.0.17-1~deb12u3"],"fixed":{"3.0.13-1~deb12u1":["2099-0001"]},"not_affected":["2099-0002"]}`
	trixie := published(t, "debian", "13", "latest", `{"package":"openssl","published":["3.5.4-1~deb13u1"],"fixed":{"3.2.0-1":["2099-0001"],"3.5.1-1":["2099-0002"]}}`)
	twelve, thirteen := published(t, "debian", "12", "latest", bookworm), trixie
	incomplete := published(t, "debian", "12", "latest", `{"package":"openssl","published":["3.0.11-1~deb12u1","3.0.17-1~deb12u3"],"unfixed":["2099-0009"]}`)
	no := false
	incomplete.Entry.Complete = &no
	ssl := func(release string, versions ...string) *model.Facts {
		pkgs := map[string]model.PkgFact{}
		for i, v := range versions {
			pkgs[[]string{"libssl3", "openssl"}[i]] = pkg(v, "openssl", "")
		}
		return hostFacts("debian", release, pkgs)
	}
	for _, c := range []struct {
		name    string
		files   []*File
		facts   *model.Facts
		id      string
		outcome Outcome
		says    string // release and fixed version of the row, or a part of the reason
	}{
		{"the build of the release", []*File{twelve, thirteen}, ssl("12", "3.0.17-1~deb12u3"), "2099-0001", Settled, "12 3.0.13-1~deb12u1"},
		{"trixie on bookworm", []*File{twelve, thirteen}, ssl("12", "3.5.4-1~deb13u1"), "2099-0001", Settled, "13 3.2.0-1"},
		{"the row of bookworm does not speak for it", []*File{twelve, thirteen}, ssl("12", "3.5.0-1~deb13u1"), "2099-0002", Open, ""},
		{"a build of nobody knows where", []*File{twelve}, ssl("12", "3.4.0-1"), "2099-0001", Open, ""},
		{"and with a newer release that has the fix", []*File{twelve, thirteen}, ssl("12", "3.4.0-1"), "2099-0001", Settled, "13 3.2.0-1"},
		{"a machine without version data, and a build that has some", []*File{twelve, thirteen}, ssl("11", "3.0.17-1~deb12u3"), "2099-0001", Settled, "12 3.0.13-1~deb12u1"},
		{"the same with a second build that nobody knows", []*File{twelve, thirteen}, ssl("11", "3.0.17-1~deb12u3", "1.1.1w-0+deb11u1"), "2099-0001", NotLooked, "no version data for debian 11"},
		{"two builds, and the feed of the release is not complete", []*File{incomplete, thirteen}, ssl("12", "3.0.17-1~deb12u3", "3.5.4-1~deb13u1"), "2099-0001", NotLooked, "not read in full"},
	} {
		d := data(nil, c.files...)
		r := d.Host(c.facts)
		a := d.Answer(r, Question{ID: "CVE-" + c.id, Packages: []string{"openssl"}, Distro: "debian", Release: "12"})
		got := a.Reason
		if a.Finding != nil && a.Finding.MatchedRow != nil {
			got = a.Finding.MatchedRow.Release + " " + a.Finding.MatchedRow.Fixed
		}
		if a.Outcome != c.outcome || !strings.Contains(got, c.says) {
			t.Errorf("%s: outcome %d, %q", c.name, a.Outcome, got)
		}
		if c.outcome != NotLooked {
			agree(t, d, r)
		}
	}
}

// The digest of a statement changes with the statement and not with the file.
func TestDigestOfAStatement(t *testing.T) {
	facts := hostFacts("debian", "12", map[string]model.PkgFact{"libssl3": pkg("3.0.1-1", "openssl", ""), "zlib1g": pkg("1.2-1", "zlib", "")})
	of := func(lines ...string) string {
		d := data(nil, parseRows(t, "debian", "12", lines...))
		return d.Finding(d.Host(facts), "CVE-2099-0001", nil).Origin.Digest
	}
	base := of(`{"package":"openssl","fixed":{"3.0.13-1":["2099-0001"]}}`)
	if base != of(`{"package":"openssl","fixed":{"3.0.13-1":["2099-0001","2099-0002"]},"unfixed":["2099-0003"]}`) {
		t.Error("another row of the file changed the digest")
	}
	for name, other := range map[string]string{
		"another fixed version": of(`{"package":"openssl","fixed":{"3.0.14-1":["2099-0001"]}}`),
		"no fix":                of(`{"package":"openssl","unfixed":["2099-0001"]}`),
		"for subscribers":       of(`{"package":"openssl","fixed_subscription":{"3.0.13-1":["2099-0001"]}}`),
		"undetermined":          of(`{"package":"openssl","undetermined":["2099-0001"]}`),
		"one more package":      of(`{"package":"openssl","fixed":{"3.0.13-1":["2099-0001"]}}`, `{"package":"zlib","unfixed":["2099-0001"]}`),
	} {
		if other == base {
			t.Errorf("%s: the digest is the same", name)
		}
	}
}
