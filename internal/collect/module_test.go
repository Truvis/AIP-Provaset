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
	withLabel := host(map[string]fakeCmd{strings.Join(rpmQueryArgv, " "): {stdout: node + "\tnodejs:18:9070020251119205404:rhel9\n" + bash + "\t(none)\n"}})
	if got := withLabel.Pkg["nodejs"]; got.Module != "nodejs:18" || got.Version != "1:18.20.8-1.module+el9.7.0+40022+9ecc286c" {
		t.Errorf("nodejs %+v", got)
	}
	if got := withLabel.Pkg["bash"]; got.Module != "" || got.Version != "5.1.8-6.el9_1" {
		t.Errorf("bash %+v", got)
	}
	old := host(map[string]fakeCmd{
		strings.Join(rpmQueryArgv, " "): {stderr: strings.Repeat("error: incorrect format: unknown tag: \"MODULARITYLABEL\"\n", 2)},
		strings.Join(rpmPlainArgv, " "): {stdout: bash + "\n"},
	})
	if got := old.Pkg["bash"]; got.Version != "5.1.8-6.el9_1" {
		t.Errorf("an old rpm: %+v, unknown %+v", got, old.Unknown)
	}
	// Any other error still makes the list unusable.
	broken := host(map[string]fakeCmd{strings.Join(rpmQueryArgv, " "): {stdout: bash + "\t(none)\n", stderr: "error: rpmdb: damaged header\n"}})
	if broken.Pkg != nil {
		t.Errorf("a damaged database gave %d packages", len(broken.Pkg))
	}
}
