package collect

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

func TestModuleStream(t *testing.T) {
	for label, want := range map[string]string{
		"nodejs:18:9070020251119205404:rhel9":    "nodejs:18",
		"virt:rhel:8100020240704072441:489197e6": "virt:rhel",
		"perl:5.32:1:2":                          "perl:5.32",
		"(none)":                                 "", "": "", "nodejs:18": "", ":18:1:2": "", "nodejs::1:2": "",
		"no de:18:1:2": "", "nodejs:$(id):1:2": "", "a\x1b:1:2:3": "", strings.Repeat("a", 65) + ":1:2:3": "",
	} {
		if got := moduleStream(label); got != want {
			t.Errorf("%q gives %q, want %q", label, got, want)
		}
	}
}

// The module stream of a live host, and a host whose rpm does not know the
// tag: it prints an error per package, no line, and exits with 0. The output
// was recorded on Rocky Linux 9 (rpm 4.16.1.3), the error with a tag that it
// does not have.
func TestModuleStreamFromRPM(t *testing.T) {
	node := "nodejs\t1\t18.20.8\t1.module+el9.7.0+40022+9ecc286c\tx86_64\tnodejs-18.20.8-1.module+el9.7.0+40022+9ecc286c.src.rpm"
	bash := "bash\t(none)\t5.1.8\t6.el9_1\tx86_64\tbash-5.1.8-6.el9_1.src.rpm"
	host := func(cmds map[string]fakeCmd) *model.Facts {
		return collectOK(t, liveFixture(t, "rocky9", cmds))
	}
	withLabel := host(map[string]fakeCmd{strings.Join(rpmQueryArgv, " "): {stdout: node + "\tnodejs:18:9070020251119205404:rhel9\tRocky Enterprise Software Foundation\n" + bash + "\t(none)\t(none)\n"}})
	if got := withLabel.Pkg["nodejs"]; got.Module != "nodejs:18" || got.Vendor != "Rocky Enterprise Software Foundation" || got.Version != "1:18.20.8-1.module+el9.7.0+40022+9ecc286c" {
		t.Errorf("nodejs %+v", got)
	}
	if got := withLabel.Pkg["bash"]; got.Module != "" || got.Vendor != model.NoVendor || got.Version != "5.1.8-6.el9_1" {
		t.Errorf("bash %+v", got)
	}
	old := host(map[string]fakeCmd{
		strings.Join(rpmQueryArgv, " "): {stderr: strings.Repeat("error: incorrect format: unknown tag: \"MODULARITYLABEL\"\n", 2)},
		strings.Join(rpmPlainArgv, " "): {stdout: bash + "\t\tRocky Enterprise Software Foundation\n"},
	})
	if got := old.Pkg["bash"]; got.Module != "" || got.Vendor != "Rocky Enterprise Software Foundation" || got.Version != "5.1.8-6.el9_1" {
		t.Errorf("an old rpm: %+v, unknown %+v", got, old.Unknown)
	}
	// Any other error still makes the list unusable.
	broken := host(map[string]fakeCmd{strings.Join(rpmQueryArgv, " "): {stdout: bash + "\t(none)\n", stderr: "error: rpmdb: damaged header\n"}})
	if broken.Pkg != nil {
		t.Errorf("a damaged database gave %d packages", len(broken.Pkg))
	}
}

// Who built a package. The Origin of a deb stands in the control data of
// Ubuntu's own packages on some releases and of derived distributions. An
// address is cut off: it can be the one of a person.
func TestVendorOfPackages(t *testing.T) {
	pkgs := map[string]model.PkgFact{}
	status := "Package: a\nStatus: install ok installed\nVersion: 1\nOrigin: Example <someone@example.org>\n\nPackage: b\nStatus: install ok installed\nVersion: 1\nMaintainer: Someone <someone@example.org>\n"
	if err := parseDpkgStatus(strings.NewReader(status), pkgs); err != nil {
		t.Fatal(err)
	}
	if err := parseAPKInstalled(strings.NewReader("P:c\nV:1-r0\nc:00ff\n\nP:d\nV:1-r0\nm:Someone <someone@example.org>\n"), pkgs); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"a": "Example", "b": "", "c": "", "d": model.NoVendor} {
		if got := pkgs[name].Vendor; got != want {
			t.Errorf("%s: vendor %q, want %q", name, got, want)
		}
	}
	for in, want := range map[string]string{
		"": "", "(none)": model.NoVendor, "Red Hat, Inc.": "Red Hat, Inc.", "NGINX Packaging <nginx-packaging@f5.com>": "NGINX Packaging",
		"two\nlines\x1b[1m": "two lines?[1m", "<only@example.org>": "", strings.Repeat("x", 500): strings.Repeat("x", 120),
	} {
		if got := vendorText(in); got != want {
			t.Errorf("vendorText(%q) = %q, want %q", in, got, want)
		}
	}
}
