package rows

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

func parseAmazon(t testing.TB, lines ...string) *File {
	return parseFeed(t, "amazon-alas", false, "amzn", "2023", lines...)
}

// Every line of Amazon Linux is about a binary package, and only updates are named.
func TestAmazonLinux(t *testing.T) {
	d := data(nil, parseAmazon(t,
		`{"package":"httpd-core","package_kind":"binary","fixed":{"2.4.62-1.amzn2023":["2099-0001"]}}`,
		`{"package":"kernel","package_kind":"binary","fixed":{"6.1.150-174.273.amzn2023":["2099-0002","2099-0004"]}}`,
		`{"package":"kernel6.12","package_kind":"binary","fixed":{"1:6.12.48-67.114.amzn2023":["2099-0002","2099-0003"]}}`,
		`{"package":"mod_ssl","package_kind":"binary","fixed":{"1:2.4.62-1.amzn2023":["2099-0001"]}}`,
		`{"package":"python3.11","package_kind":"binary","fixed":{"3.11.14-1.amzn2023":["2099-0005"]}}`))
	amazon := func(version, source string) model.PkgFact {
		p := pkg(version, source, "")
		p.Vendor = "Amazon Linux"
		return p
	}
	host := func(pkgs map[string]model.PkgFact) *HostResult { return d.Host(suseFacts("amzn", "2023", pkgs)) }

	// mod_ssl has an epoch of its own. Taken for httpd it would always look repaired.
	expect(t, host(map[string]model.PkgFact{"httpd-core": amazon("2.4.58-1.amzn2023", "httpd"), "mod_ssl": amazon("1:2.4.58-1.amzn2023", "httpd")}), "2099-0001", "", "")
	expect(t, host(map[string]model.PkgFact{"mod_ssl": amazon("1:2.4.58-1.amzn2023", "httpd"), "httpd-core": amazon("2.4.62-1.amzn2023", "httpd")}), "2099-0001", "", "")
	expect(t, host(map[string]model.PkgFact{"httpd-core": amazon("2.4.62-1.amzn2023", "httpd")}), "", "2099-0001", "")

	// The two kernels are two packages. What repairs 6.12 says nothing about 6.1, and the other way round.
	r := host(map[string]model.PkgFact{"kernel": amazon("6.1.150-174.273.amzn2023", "kernel")})
	expect(t, r, "", "2099-0002 2099-0004", "")
	r = host(map[string]model.PkgFact{"kernel6.12": amazon("1:6.12.40-1.amzn2023", "kernel6.12")})
	expect(t, r, "2099-0002 2099-0003", "", "")
	// bpftool is built from the source of the kernel and is none.
	expect(t, host(map[string]model.PkgFact{"bpftool": amazon("6.1.100-1.amzn2023", "kernel")}), "", "", "")

	// A build of somebody else is not judged by the numbers of Amazon.
	other := amazon("3.11.15-1.el9", "python3.11")
	other.Vendor = "Example"
	if s := host(map[string]model.PkgFact{"python3.11": other}).State("CVE-2099-0005", nil); s == NotAffected {
		t.Error("a build of another vendor counts as repaired")
	}

	// Flaws without an update stand in no row, and the report says so.
	r = host(map[string]model.PkgFact{"python3.11": amazon("3.11.14-1.amzn2023", "python3.11")})
	contains(t, "the report", strings.Join(r.Incomplete, "\n"), "Amazon Linux 2023 knows only flaws that an update repairs", "can have flaws without an update")
	if d.Complete(&model.OSFact{ID: "amzn", VersionID: "2023"}) {
		t.Error("the file counts as complete")
	}
	if a := d.Answer(r, Question{ID: "CVE-2099-0009", Packages: []string{"python3.11"}, Distro: "amzn", Release: "2023", Feed: true}); a.Outcome == Settled {
		t.Errorf("silence settles a flaw: %+v", a)
	}
}
