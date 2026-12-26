package rows

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

// A machine with Debian 11 after its end: the rows are those of Extended LTS, and the
// report says where their updates are.
func TestDebianAfterItsEnd(t *testing.T) {
	lines := []string{
		`{"package":"apache2","fixed":{"2.4.72-1~deb11u1":["2099-0001"]},"unfixed":["2099-0002"],"not_affected":["2099-0003"]}`,
		`{"package":"chromium","undetermined":["2099-0004"]}`,
	}
	e := rowsEntry("debian", "11", len(lines))
	e.Feed = "debian-elts"
	elts, err := Parse(e, []byte(strings.Replace(rowsText("debian", "11", lines...), `"test-feed"`, `"debian-elts"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	d := data(nil, elts, parseRows(t, "debian", "12", `{"package":"apache2","fixed":{"2.4.72-1~deb12u1":["2099-0001"]},"not_affected":["2099-0002"]}`))
	host := func(release string, pkgs map[string]model.PkgFact) *HostResult {
		return d.Host(hostFacts("debian", release, pkgs))
	}

	r := host("11", map[string]model.PkgFact{"apache2-bin": pkg("2.4.62-1~deb11u2", "apache2", ""), "chromium": pkg("120.0-1~deb11u1", "chromium", "")})
	expect(t, r, "2099-0001 2099-0002", "2099-0003", "")
	// Nobody has looked at chromium on this release. That is no "not affected".
	if s := r.State("CVE-2099-0004", nil); s == NotAffected || s == NoRow {
		t.Errorf("a package without support: %v", s)
	}
	if !d.Extended(&model.OSFact{ID: "debian", VersionID: "11"}) || d.Extended(&model.OSFact{ID: "debian", VersionID: "12"}) || (*Data)(nil).Extended(&model.OSFact{ID: "debian", VersionID: "11"}) {
		t.Error("only the rows of Debian 11 are from a feed that goes on")
	}
	contains(t, "the report", strings.Join(r.Incomplete, "\n"), "Debian 11 is from Extended LTS (Freexian)", "the ones of Debian do not have it", "has no answer")
	// The update ends the finding, and the flaw without a repair stays.
	expect(t, host("11", map[string]model.PkgFact{"apache2-bin": pkg("2.4.72-1~deb11u1", "apache2", "")}), "2099-0002", "2099-0001 2099-0003", "")
	// Debian 12 has rows of its own and no such sentence.
	r = host("12", map[string]model.PkgFact{"apache2-bin": pkg("2.4.62-1~deb12u2", "apache2", "")})
	expect(t, r, "2099-0001", "2099-0002", "")
	if strings.Contains(strings.Join(r.Incomplete, "\n"), "Extended") {
		t.Errorf("%q", r.Incomplete)
	}
}
