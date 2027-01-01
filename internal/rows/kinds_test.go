package rows

import (
	"testing"

	"provaset/internal/model"
)

func TestTheKindOfAFile(t *testing.T) {
	for _, c := range []struct {
		distro, feed string
		want         model.DataKind
	}{
		{"debian", "debian-security-tracker", model.DataLinux},
		{"rhel", "redhat-csaf-vex", model.DataLinux},
		{"mariner", "azurelinux-osv", model.DataLinux},
		{"windows-server", "msrc-cvrf", model.DataWindows},
		{"windows-client", "cve-list", model.DataWindows},
		{"exchange-15.2", "msrc-cvrf", model.DataWindows},
		{"windows-programs", "cve-list", model.DataPrograms},
		{"programs", "cve-list", model.DataPrograms},
		{"maven", "cve-list", model.DataPrograms},
		{"maker-tomcat", "maker-tomcat", model.DataPrograms},
		{"macos", "maker-apple", model.DataPrograms},
		{"fortios", "cve-list", model.DataNetwork},
		{"esxi", "cve-list", model.DataNetwork},
	} {
		if got := model.DataKindOf(c.distro, c.feed); got != c.want {
			t.Errorf("%s from %s is %s, want %s", c.distro, c.feed, got, c.want)
		}
	}
}
