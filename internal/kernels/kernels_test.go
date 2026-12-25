package kernels

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

func TestAlias(t *testing.T) {
	for _, c := range [][4]string{
		{"linux-signed-amd64", "6.1.195+1", "linux", "6.1.195-1"},
		{"linux-signed-arm64", "5.10.209+2", "linux", "5.10.209-2"},
		{"linux-signed-amd64", "6.12.9+1~bpo12+1", "linux", "6.12.9-1~bpo12+1"},
		{"linux-signed", "5.15.0-91.101", "linux", "5.15.0-91.101"},
		{"linux-signed-aws", "5.15.0-1051.56", "linux-aws", "5.15.0-1051.56"},
		{"linux-signed-hwe-6.8", "6.8.0-40.40~22.04.3", "linux-hwe-6.8", "6.8.0-40.40~22.04.3"},
		{"linux", "6.1.195-1", "linux", "6.1.195-1"},
		{"linux-signedness", "1+1", "linux-signedness", "1+1"},
		{"grub-efi-amd64-signed", "1+2.06+13", "grub-efi-amd64-signed", "1+2.06+13"},
	} {
		if s, v := Alias(c[0], c[1]); s != c[2] || v != c[3] {
			t.Errorf("%s %s became %s %s, want %s %s", c[0], c[1], s, v, c[2], c[3])
		}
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
		{deb, "linux-firmware linux-base linux-atm util-linux syslinux linuxptp kernel", false, IsSource},
		{rpm, "kernel kernel-rt", true, IsSource},
		{rpm, "kernel-srpm-macros linux kernelshark", false, IsSource},
		{apk, "linux-lts linux-virt linux-rpi", true, IsSource},
		{apk, "linux-pam linux-headers linux-firmware", false, IsSource},
		{deb, "linux-image-6.1.0-18-amd64 linux-image-5.15.0-91-generic linux-image-unsigned-6.8.0-40-generic", true, IsImage},
		{deb, "linux-image-amd64 linux-image-generic linux-libc-dev linux-headers-6.1.0-18-amd64 linux-modules-5.15.0-91-generic linux-perf", false, IsImage},
		{rpm, "kernel kernel-core kernel-rt-core kernel-64k-core kernel-debug-core", true, IsImage},
		{rpm, "kernel-headers kernel-devel kernel-tools kernel-tools-libs kernel-modules bpftool", false, IsImage},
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
		name, version, ok := Running(facts)
		if ok != c.ok || ok && (name != c.k.Package || version != "6.1.190-1") {
			t.Errorf("%s: %s %s %v", c.name, name, version, ok)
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
