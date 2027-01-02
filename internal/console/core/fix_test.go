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

// The command for a kernel of Debian and Ubuntu names what brings a new one. An
// upgrade of linux-image-6.8.0-31-generic finds nothing newer.
func TestUpdateOfAKernel(t *testing.T) {
	const upgrade, install = "sudo apt-get update && sudo apt-get install --only-upgrade ", "sudo apt-get update && sudo apt-get install "
	for name, tt := range map[string]struct {
		fix                      Fix
		installed, command, note string
	}{
		"a server":              {Fix{Ecosystem: "deb", Distro: "ubuntu", Release: "24.04", Package: "linux"}, "linux-generic linux-image-generic", upgrade + "linux-generic linux-image-generic", ""},
		"nothing brings one":    {Fix{Ecosystem: "deb", Distro: "ubuntu", Release: "24.04", Package: "linux"}, "linux-image-6.8.0-31-generic", install + "linux-image-virtual", "No installed package brings new kernels here."},
		"nobody knows the name": {Fix{Ecosystem: "deb", Distro: "ubuntu", Release: "24.04", Package: "linux-ibm"}, "linux-image-6.8.0-1005-ibm", "", "Install the package that depends on the newest kernel of this kind."},
		"some machines have it": {Fix{Ecosystem: "deb", Distro: "debian", Release: "12", Package: "linux"}, "linux-image-6.1.0-21-amd64 linux-image-amd64", upgrade + "linux-image-amd64", "Install linux-image-amd64 there."},
		"Red Hat":               {Fix{Ecosystem: "rpm", Distro: "rhel", Release: "9", Package: "kernel"}, "kernel-core kernel-modules", "sudo dnf upgrade kernel-core kernel-modules", ""},
		"no kernel":             {Fix{Ecosystem: "deb", Distro: "debian", Release: "12", Package: "linux-atm"}, "libatm1", upgrade + "libatm1", ""},
	} {
		tt.fix.Kind = FixUpdate
		command, note := UpdateOf(tt.fix, strings.Fields(tt.installed))
		if command != tt.command || !strings.Contains(note, tt.note) || (note == "") != (tt.note == "") {
			t.Errorf("%s: %q, %q", name, command, note)
		}
	}
	for source, want := range map[string]bool{"linux": true, "linux-hwe-6.8": true, "linux-firmware": false, "linux-atm": false} {
		if (Fix{Ecosystem: "deb", Package: source}).Kernel() != want {
			t.Errorf("%s is a kernel: %v", source, !want)
		}
	}

	// The packages of a machine, from its inventory.
	inv := &Inventory{Packages: []InstalledPackage{{Name: "linux-image-6.8.0-31-generic", Source: "linux"}, {Name: "linux-image-generic", Source: "linux-meta"}, {Name: "linux-modules-6.8.0-31-generic", Source: "linux"}}}
	fix := Fix{Kind: FixUpdate, Ecosystem: "deb", Distro: "ubuntu", Release: "24.04", Package: "linux"}
	if got := inv.InstalledFor([]Fix{fix})[StoredFix(fix)]; len(got) != 1 || got[0] != "linux-image-generic" {
		t.Errorf("behind the update stands %q", got)
	}
}

// A machine on which the kernel with the fix is installed needs a restart and no
// update.
func TestFixOfAWaitingKernel(t *testing.T) {
	kernel := func(note string, more ...model.AffectedPackage) *model.Finding {
		return &model.Finding{Kind: model.FindingRows, Verdict: model.VerdictExposed, Package: "linux-image-6.1.0-21-amd64", InstalledVersion: "6.1.90-1", FixedVersion: "6.1.177-1", Notes: []string{note},
			MatchedRow: &model.Row{Ecosystem: "deb", Distro: "debian", Release: "12", Package: "linux", Fixed: "6.1.177-1", Status: model.StatusFixed}, Affected: append([]model.AffectedPackage{{Source: "linux", Package: "linux-image-6.1.0-21-amd64", FixedVersion: "6.1.177-1"}}, more...)}
	}
	for name, tt := range map[string]struct {
		f    *model.Finding
		want FixKind
	}{
		"it has the fix":       {kernel("a kernel with the fix is installed and waits for a restart: 6.1.195-1"), FixRestart},
		"it does not":          {kernel("a newer kernel is installed and waits for a restart"), FixUpdate},
		"another package also": {kernel("a kernel with the fix is installed and waits for a restart: 6.1.195-1", model.AffectedPackage{Source: "bluez", Package: "bluez", FixedVersion: "2"}), FixUpdate},
	} {
		if got := FixOf(tt.f, false); got.Kind != tt.want || got.Package != "linux" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if w := WordsOfUnknown(Fix{Kind: FixRestart, Ecosystem: "deb", Package: "linux"}); w.Lead != "The update is installed. Restart the machine." {
		t.Errorf("%+v", w)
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
