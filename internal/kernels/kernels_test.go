package kernels

import (
	"cmp"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/spectest"
)

func TestAlias(t *testing.T) {
	for _, c := range [][4]string{
		{"linux-signed-amd64", "6.1.195+1", "linux", "6.1.195-1"},
		{"linux-signed-arm64", "5.10.209+2", "linux", "5.10.209-2"},
		{"linux-signed-amd64", "6.12.9+1~bpo12+1", "linux", "6.12.9-1~bpo12+1"},
		{"linux-signed", "5.15.0-91.101", "linux", "5.15.0-91.101"},
		{"linux-signed-aws", "5.15.0-1051.56", "linux-aws", "5.15.0-1051.56"},
		{"linux-signed-hwe-6.8", "6.8.0-40.40~22.04.3", "linux-hwe-6.8", "6.8.0-40.40~22.04.3"},
		{"linux-signed-6.12-amd64", "6.12.57+1~deb12u1", "linux-6.12", "6.12.57-1~deb12u1"},
		{"linux-signed-6.1-arm64", "6.1.137+1~deb11u1", "linux-6.1", "6.1.137-1~deb11u1"},
		{"linux-signed-azure-6.8", "6.8.0-1077.86~22.04.1", "linux-azure-6.8", "6.8.0-1077.86~22.04.1"},
		{"linux", "6.1.195-1", "linux", "6.1.195-1"},
		{"linux-signedness", "1+1", "linux-signedness", "1+1"},
		{"grub-efi-amd64-signed", "1+2.06+13", "grub-efi-amd64-signed", "1+2.06+13"},
	} {
		if s, v := Alias(c[0], c[1]); s != c[2] || v != c[3] {
			t.Errorf("%s %s became %s %s, want %s %s", c[0], c[1], s, v, c[2], c[3])
		}
	}
}

// The kernels that a release has, and those that it cannot have.
func TestSeries(t *testing.T) {
	for _, c := range []struct{ distro, release, source, want string }{
		{"debian", "12", "linux", "6.1"}, {"debian", "13", "linux", "6.12"}, {"debian", "12", "linux-6.12", "6.12"}, {"debian", "sid", "linux", ""},
		{"ubuntu", "22.04", "linux", "5.15"}, {"ubuntu", "22.04", "linux-hwe-6.8", "6.8"}, {"ubuntu", "22.04", "linux-firmware", ""}, {"ubuntu", "22.04", "linux-aws", "5.15"}, {"ubuntu", "25.10", "linux", "6.17"}, {"ubuntu", "26.04", "linux-raspi", "7.0"}, {"ubuntu", "24.04", "linux-lowlatency-hwe-6.11", "6.11"},
		{"ubuntu", "16.04", "linux", "4.4"}, {"ubuntu", "16.04", "linux-aws", "4.4"}, {"ubuntu", "16.04", "linux-hwe", ""}, {"ubuntu", "16.04", "linux-aws-hwe", ""}, {"ubuntu", "16.04", "linux-gcp", ""}, {"ubuntu", "18.04", "linux-gcp", "4.15"},
		{"ubuntu", "18.04", "linux-hwe-edge", ""}, {"ubuntu", "16.04", "linux-azure", ""}, {"ubuntu", "16.04", "linux-oracle", ""},
		{"rhel", "9.6", "kernel", "5.14"}, {"rhel", "10", "kernel", "6.12"}, {"rocky", "8.10", "kernel", "4.18"}, {"rhel", "9", "kernel-uek", ""}, {"fedora", "42", "kernel", ""},
	} {
		if got := Series(c.distro, c.release, c.source); got != c.want {
			t.Errorf("Series(%s, %s, %s) = %q, want %q", c.distro, c.release, c.source, got, c.want)
		}
	}
	for _, c := range []struct{ distro, series, source, want string }{
		{"debian", "6.1", "linux", "12"}, {"debian", "5.10", "linux", "11"}, {"ubuntu", "5.15", "linux", "22.04"},
		{"debian", "6.16", "linux", ""}, {"ubuntu", "6.1", "linux", ""}, {"ubuntu", "6.17", "linux-aws", "25.10"}, {"debian", "6.12", "linux-6.12", ""}, {"ubuntu", "6.8", "linux-hwe-6.8", ""}, {"rhel", "5.14", "kernel", ""},
	} {
		if got := ReleaseOf(c.distro, c.series, c.source); got != c.want {
			t.Errorf("ReleaseOf(%s, %s, %s) = %q, want %q", c.distro, c.series, c.source, got, c.want)
		}
	}
	for version, want := range map[string]bool{"6.8.0-060800.202403131158": true, "5.15.60-051560.202208110735": true, "6.9.0-060900rc1.202403241812": true,
		"5.15.0-100.110": false, "6.8.0-31.31": false, "6.8.0-40.40~22.04.3": false, "5.4.0-1050.52+cvm1": false, "6.1.140-1": false} {
		if Mainline(version) != want {
			t.Errorf("Mainline(%s) = %v", version, !want)
		}
	}
}

// Without the series of a release its kernel is not told from that of the release
// before, which a machine runs after an upgrade until it is started again.
func TestEveryReleaseWithRowsHasASeries(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(spectest.RepoRoot(t), "pipeline", "provaforge", "config.py"))
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(raw), "BUNDLE_RELEASES")
	list, _, _ = strings.Cut(list, "}")
	n := 0
	for _, m := range regexp.MustCompile(`"(debian|ubuntu|redhat)": \(([^)]*)\)`).FindAllStringSubmatch(list, -1) {
		for _, r := range regexp.MustCompile(`"([0-9.]+)"`).FindAllStringSubmatch(m[2], -1) {
			names := map[string][2]string{"redhat": {"rhel", "kernel"}}[m[1]]
			if n++; Series(cmp.Or(names[0], m[1]), r[1], cmp.Or(names[1], "linux")) == "" {
				t.Errorf("%s %s has no series", m[1], r[1])
			}
		}
	}
	if n < 8 {
		t.Errorf("only %d releases were found in config.py", n)
	}
}

func TestRebuiltAndLivePatches(t *testing.T) {
	for _, c := range [][3]string{{"linux-6.12", "6.12.122-1~deb12u1", "6.12.122-1"}, {"linux-6.1", "6.1.90-1~deb11u1", "6.1.90-1"}, {"linux", "6.12.122-1~deb12u1", ""},
		{"linux-6.12", "6.12.122-1", ""}, {"linux-hwe-6.8", "6.8.0-40.40~22.04.3", ""}, {"linux-6.12", "6.13.1-1~deb12u1", ""}} {
		if got, ok := Rebuilt(c[0], c[1]); got != c[2] || ok != (c[2] != "") {
			t.Errorf("Rebuilt(%s, %s) = %q, %v", c[0], c[1], got, ok)
		}
	}
	for version, want := range map[string]string{"5.14.0-427.126.1.el9_4": "kpatch-patch-5_14_0-427_126_1", "4.18.0-553.el8_10": "kpatch-patch-4_18_0-553", "5.14.0-70.el9": "kpatch-patch-5_14_0-70"} {
		if got := LivePatch(version); got != want || !IsLivePatch(got) {
			t.Errorf("LivePatch(%s) = %s", version, got)
		}
	}
	if IsLivePatch("kpatch") || IsLivePatch("kpatch-dnf") {
		t.Error("the tools of kpatch hold no patch")
	}
}

func TestNames(t *testing.T) {
	deb, rpm, apk := model.EcosystemDeb, model.EcosystemRPM, model.EcosystemAPK
	for _, c := range []struct {
		eco   model.Ecosystem
		names string
		want  bool
		check func(model.Ecosystem, string) bool
	}{
		{deb, "linux linux-aws linux-hwe-6.8 linux-raspi linux-oem-6.5", true, IsSource},
		{deb, "proxmox-kernel-signed-6.8 proxmox-kernel-6.8 pve-kernel pve-kernel-6.2", true, IsSource},
		{deb, "proxmox-kernel-helper pve-firmware proxmox-ve pve-manager", false, IsSource},
		{deb, "proxmox-kernel-6.8.12-9-pve-signed proxmox-kernel-6.8.12-9-pve pve-kernel-5.15.158-2-pve", true, IsImage},
		{deb, "linux-image-6.1.0-47-amd64-dbg linux-image-unsigned-6.8.0-40-generic-dbgsym linux-image-amd64-dbg", false, IsImage},
		{deb, "linux-image-6.1.0-47-amd64-unsigned linux-image-unsigned-6.8.0-40-generic", true, IsImage},
		{deb, "proxmox-kernel-6.8 proxmox-kernel-helper proxmox-default-kernel pve-kernel-5.15 proxmox-headers-6.8.12-9-pve", false, IsImage},
		{deb, "linux-firmware linux-base linux-atm util-linux syslinux linuxptp kernel", false, IsSource},
		{rpm, "kernel kernel-rt", true, IsSource},
		{rpm, "kernel-srpm-macros linux kernelshark", false, IsSource},
		{apk, "linux-lts linux-virt linux-rpi", true, IsSource},
		{apk, "linux-pam linux-headers linux-firmware", false, IsSource},
		{deb, "linux-image-6.1.0-18-amd64 linux-image-5.15.0-91-generic linux-image-unsigned-6.8.0-40-generic", true, IsImage},
		{deb, "linux-image-amd64 linux-image-generic linux-libc-dev linux-headers-6.1.0-18-amd64 linux-modules-5.15.0-91-generic linux-perf", false, IsImage},
		{rpm, "kernel kernel-core kernel-rt-core kernel-64k-core kernel-debug-core", true, IsImage},
		{rpm, "kernel-uki-virt kernel-debug-uki-virt kernel-64k-uki-virt kernel-rt-uki-virt kernel-uki-dtbloader", true, IsImage},
		{rpm, "kernel-headers kernel-devel kernel-tools kernel-tools-libs kernel-modules bpftool kernel-uki-virt-addons kernel-modules-core kernel-uki", false, IsImage},
		{deb, "linux-ftpd linux-ftpd-ssl linux-entra-sso linux-user-chroot linux-wlan-ng linux-restricted-modules", false, IsSource},
		{deb, "linux-6.1 linux-6.12 linux-fips linux-aws-fips linux-gcp-5.15", true, IsSource},
		{rpm, "kernel-modules kernel-modules-core kernel-rt-modules-core kernel-64k-modules", true, IsModules},
		{rpm, "kernel-core kernel-modules-extra kernel-devel", false, IsModules},
		{deb, "linux-modules-6.8.0-40-generic", true, IsModules},
		{deb, "linux-modules-extra-6.8.0-40-generic linux-modules-nvidia-535-6.8.0-40-generic linux-image-6.8.0-40-generic", false, IsModules},
		{apk, "linux-lts", false, IsModules},
		{deb, "linux-perf bpftool linux-cpupower libcpupower1 usbip hyperv-daemons rtla intel-sdsi linux-kbuild-6.12 linux-tools-6.8.0-163 linux-tools-common linux-cloud-tools-6.8.0-163", true, IsTool},
		{deb, "linux-image-6.12.124+deb13-amd64 linux-image-amd64 linux-image-6.12.124+deb13-amd64-dbg linux-modules-6.8.0-40-generic linux-headers-6.1.0-18-amd64 linux-libc-dev linux-source-6.12 linux-doc linux-bpf-dev proxmox-kernel-6.8.12-9-pve", false, IsTool},
		{rpm, "perf python3-perf bpftool kernel-tools kernel-tools-libs rtla rv libperf", true, IsTool},
		{rpm, "kernel kernel-core kernel-modules kernel-modules-core kernel-modules-extra kernel-headers kernel-devel kernel-uki-virt kernel-debug-core kernel-rt-core kernel-doc", false, IsTool},
		{apk, "linux-lts linux-virt", true, IsImage},
		{apk, "linux-lts-dev linux-headers", false, IsImage},
		{model.EcosystemProduct, "linux kernel linux-lts", false, IsSource},
		{model.EcosystemProduct, "linux kernel linux-lts", false, IsImage},
	} {
		for _, name := range strings.Fields(c.names) {
			if got := c.check(c.eco, name); got != c.want {
				t.Errorf("%s %s: %v", c.eco, name, got)
			}
		}
	}
}

// Every name in the feeds that starts like a kernel source is known for what it
// is. A program that counts as a kernel loses its flaws without a word, because
// it has no kernel image.
func TestLinuxSources(t *testing.T) {
	raw, err := os.ReadFile("testdata/linux-sources.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		kind, name, _ := strings.Cut(line, " ")
		n[kind]++
		if got := IsSource(model.EcosystemDeb, name); got != (kind == "kernel") {
			t.Errorf("%s is listed as %q, and IsSource says %v", name, kind, got)
		}
	}
	if n["kernel"] < 90 || n["other"] < 6 || len(n) != 2 {
		t.Errorf("read %v", n)
	}
}

func TestWhich(t *testing.T) {
	pkgs := map[string]model.PkgFact{"linux-image-6.1.0-48-amd64": {Version: "6.1.195-1", Source: "linux-signed-amd64", Manager: model.ManagerDpkg}}
	open := func(path string) []model.UnknownFact {
		return []model.UnknownFact{{Path: path, Reason: "because of x"}}
	}
	for _, c := range []struct {
		name    string
		facts   model.Facts
		want    State
		caveat  bool
		because string
	}{
		{"never asked", model.Facts{Pkg: pkgs}, NotKnown, false, ""},
		{"offline", model.Facts{Pkg: pkgs, Unknown: open(model.UnknownKernel)}, NotKnown, true, ""},
		{"offline and no kernel installed", model.Facts{Unknown: open(model.UnknownKernel)}, NotKnown, false, ""},
		{"all known", model.Facts{Pkg: pkgs, Kernel: &model.KernelFact{Release: "6.1.0-48-amd64", Package: "linux-image-6.1.0-48-amd64", PackageVersion: "6.1.190-1"}}, Known, false, ""},
		{"which build is not known", model.Facts{Pkg: pkgs, Kernel: &model.KernelFact{Release: "6.1.0-48-amd64", Package: "linux-image-6.1.0-48-amd64"}, Unknown: open(model.UnknownKernelVersion)}, KnownPackage, false, "because of x"},
		{"only the release", model.Facts{Pkg: pkgs, Kernel: &model.KernelFact{Release: "6.1.0-17-amd64"}, Unknown: open(model.UnknownKernelPackage)}, Foreign, false, "because of x"},
		{"a package that is not installed", model.Facts{Pkg: pkgs, Kernel: &model.KernelFact{Release: "6.0", Package: "linux-image-6.0", PackageVersion: "1"}}, Foreign, false, "no installed package"},
		{"nothing in the fact", model.Facts{Pkg: pkgs, Kernel: &model.KernelFact{}}, NotKnown, false, ""},
	} {
		got := Which(&c.facts)
		if got.State != c.want || !strings.Contains(got.Why, c.because) || (got.Package != "") != (c.want == Known || c.want == KnownPackage) {
			t.Errorf("%s: %+v", c.name, got)
		}
		if caveat := Caveat(&c.facts); (caveat != "") != c.caveat || c.caveat && !strings.Contains(caveat, "because of x") {
			t.Errorf("%s: caveat %q", c.name, caveat)
		}
	}
	if n := ForeignNote(Current{Release: "6.1.0-17-amd64", Why: "it was removed"}); !strings.Contains(n, "6.1.0-17-amd64") || !strings.Contains(n, "it was removed") {
		t.Errorf("note %q", n)
	}
}

func TestInstalledAndRunning(t *testing.T) {
	image := model.PkgFact{Version: "6.1.195-1", Source: "linux-signed-amd64", SourceVersion: "6.1.195+1", Manager: model.ManagerDpkg}
	headers := model.PkgFact{Version: "6.1.195-1", Source: "linux", Manager: model.ManagerDpkg}
	if Installed(map[string]model.PkgFact{"linux-libc-dev": headers}) || Installed(nil) {
		t.Error("headers are no kernel")
	}
	pkgs := map[string]model.PkgFact{"linux-libc-dev": headers, "linux-image-6.1.0-48-amd64": image}
	if !Installed(pkgs) {
		t.Error("the image was not seen")
	}
	yes := true
	for _, c := range []struct {
		name string
		k    *model.KernelFact
		ok   bool
		note string
	}{
		{"not collected", nil, false, "not known"},
		{"only the release", &model.KernelFact{Release: "6.9.0"}, false, "not known"},
		{"a package that is not installed", &model.KernelFact{Package: "linux-image-6.0", PackageVersion: "1"}, false, "not known"},
		{"known", &model.KernelFact{Package: "linux-image-6.1.0-48-amd64", PackageVersion: "6.1.190-1"}, true, ""},
		{"known and old", &model.KernelFact{Package: "linux-image-6.1.0-48-amd64", PackageVersion: "6.1.190-1", NewerInstalled: &yes}, true, "restart"},
	} {
		facts := &model.Facts{Pkg: pkgs, Kernel: c.k}
		if now := Which(facts); (now.State == Known) != c.ok || c.ok && (now.Package != c.k.Package || now.Version != "6.1.190-1") {
			t.Errorf("%s: %+v", c.name, now)
		}
		note := Note(facts, "linux-image-6.1.0-48-amd64", 1)
		if c.note == "" && note != "" || !strings.Contains(note, c.note) {
			t.Errorf("%s: note %q", c.name, note)
		}
	}
	if n := Note(&model.Facts{}, "a", 3); !strings.Contains(n, "3 kernels are installed") {
		t.Errorf("note %q", n)
	}
}
