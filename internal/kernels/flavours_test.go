package kernels

import (
	"testing"

	"provaset/internal/model"
)

func TestKernelsOfOtherRPMFamilies(t *testing.T) {
	rpm := model.EcosystemRPM
	for _, name := range []string{"kernel-default", "kernel-default-base", "kernel-azure", "kernel-rt", "kernel-64kb", "kernel-longterm", "kernel-hwe", "kernel6.12", "kernel-ueknext", "kernel-zfcpdump", "kernel-debug"} {
		if !IsImage(rpm, name) {
			t.Errorf("%s holds a kernel", name)
		}
	}
	for _, name := range []string{"kernel-default-devel", "kernel-default-extra", "kernel-default-livepatch", "kernel-default-vdso", "kernel-source", "kernel-macros", "kernel-syms", "kernel-firmware-all",
		"kernel-livepatch-6_4_0-150700_51-default", "dlm-kmp-default", "kernel-headers", "kernel-install-tools", "kernel6.12-headers"} {
		if IsImage(rpm, name) {
			t.Errorf("%s holds no kernel", name)
		}
	}
	for _, source := range []string{"kernel-default", "kernel-default-base", "kernel-source", "kernel-syms", "kernel-source-azure", "kernel-hwe", "kernel6.12"} {
		if !IsSource(rpm, source) {
			t.Errorf("%s is a source of a kernel", source)
		}
	}
	// Programs with flaws of their own. Taken for a part of a kernel, they would vanish from every report.
	for _, source := range []string{"kernel-firmware", "kernel-firmware-amdgpu", "kernel-livepatch", "kernelshark", "kernel-install-tools"} {
		if IsSource(rpm, source) {
			t.Errorf("%s is no kernel", source)
		}
	}
	for name, want := range map[string]string{"kernel-default": "default", "kernel-default-base": "default", "kernel-azure": "azure"} {
		if got := Flavour(name); got != want || !IsFlavoured(name) {
			t.Errorf("%s: flavour %q", name, got)
		}
	}
}
