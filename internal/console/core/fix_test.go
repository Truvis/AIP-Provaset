package core

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

func TestUpdateCommand(t *testing.T) {
	for _, tc := range []struct {
		eco             model.Ecosystem
		distro, release string
		packages        string
		want            string
	}{
		{"deb", "debian", "12", "openssh-client openssh-server", "sudo apt-get update && sudo apt-get install --only-upgrade openssh-client openssh-server"},
		{"rpm", "rhel", "7.9", "sudo", "sudo yum update sudo"},
		{"rpm", "rhel", "9", "glibc", "sudo dnf upgrade glibc"},
		{"rpm", "sles", "15.7", "libopenssl3 openssl-3", "sudo zypper update libopenssl3 openssl-3"},
		{"rpm", "opensuse-tumbleweed", "all", "bash", "sudo zypper update bash"},
		{"rpm", "sl-micro", "6.1", "bash", "sudo transactional-update pkg update bash"},
		{"rpm", "azurelinux", "3", "openssl", "sudo tdnf update openssl"},
		{"rpm", "amzn", "2", "bash", "sudo yum update bash"},
		{"rpm", "amzn", "2023", "bash", "sudo dnf upgrade bash"},
		{"rpm", "rocky", "9", "bash", "sudo dnf upgrade bash"},
		{"apk", "alpine", "3.19", "libstdc++", "apk upgrade libstdc++"},
		{"product", "", "", "nginx", ""},
		{"deb", "debian", "12", "", ""},
	} {
		if got := UpdateCommand(tc.eco, tc.distro, tc.release, strings.Fields(tc.packages)); got != tc.want {
			t.Errorf("%s %s: %q, want %q", tc.distro, tc.release, got, tc.want)
		}
	}
	// The names come from a machine. One that a shell would read as more than
	// a name makes no command at all.
	for _, bad := range []string{"a;reboot", "$(id)", "a b", "-o=x", "a\nb", "`id`", "a&b", "ä", "", strings.Repeat("a", 200), "a\u202eb", "a'b"} {
		if got := UpdateCommand("deb", "debian", "12", []string{"good", bad}); got != "" {
			t.Errorf("%q is in a command: %s", bad, got)
		}
	}
}

func TestReadCommand(t *testing.T) {
	for path, want := range map[string]string{
		"/etc/cups/cups-browsed.conf": "sudo setfacl -m u:provaset:r /etc/cups/cups-browsed.conf",
		"/etc/a b;c":                  "sudo setfacl -m u:provaset:r '/etc/a b;c'",
		"/etc/it's":                   `sudo setfacl -m u:provaset:r '/etc/it'\''s'`,
		"etc/passwd":                  "", "/etc/a\nb": "", "/etc/\u202ea": "",
	} {
		if got := ReadCommand("provaset", path); got != want {
			t.Errorf("%q: %q, want %q", path, got, want)
		}
	}
	if got := ReadCommand("a;b", "/etc/x"); got != "" {
		t.Errorf("an odd account: %q", got)
	}
}

func TestFixSystem(t *testing.T) {
	for want, f := range map[string]Fix{"Debian 12": {Distro: "debian", Release: "12"}, "RHEL 9.4": {Distro: "rhel", Release: "9.4"}, "newos 1": {Distro: "newos", Release: "1"}, "": {}} {
		if got := FixSystem(f); got != want {
			t.Errorf("%+v is %q, want %q", f, got, want)
		}
	}
}

func TestNamesOfTheRPMFamilies(t *testing.T) {
	for want, fix := range map[string]Fix{
		"openSUSE Tumbleweed": {Distro: "opensuse-tumbleweed", Release: "all"}, "SLES 15.7": {Distro: "sles", Release: "15.7"}, "Azure Linux 2": {Distro: "mariner", Release: "2"}, "Fedora 45": {Distro: "fedora", Release: "45"},
	} {
		if got := FixSystem(fix); got != want {
			t.Errorf("%+v: %q, want %q", fix, got, want)
		}
	}
}
