package rows

import (
	"strings"
	"testing"

	"provaset/internal/model"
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
		{"the id is revoked", data(revoked, deb(openssl)), host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), Withdrawn, "takes back"},
		{"the row is revoked", data(row, deb(openssl)), host("libssl3 openssl 3.0.11-1"), ask("2099-0001", "openssl"), Withdrawn, "no longer names"},
		{"a version that cannot be compared", data(nil, deb(openssl)), host("libssl3 openssl x:1-1"), ask("2099-0001", "openssl"), NotLooked, "openssl could not be compared"},
		{"a build from backports", data(nil, deb(openssl)), host("libssl3 openssl 3.4.0-1~bpo12+1"), ask("2099-0001", "openssl"), NotLooked, "backports"},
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
