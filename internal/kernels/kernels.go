// Package kernels knows how distributions package the Linux kernel.
//
// Distributions build a kernel image, sign it, and ship the signed image from
// a second source package. The feeds only name the first one. This package is
// the table that brings the two together. It also says which packages hold a
// kernel at all, because the headers and tools built from the same source do
// not run, and which of several installed kernels is the one that matters.
//
// It imports model and nothing else from provaset. Package eval uses it for
// the rows of single detections and package rows for those of bundles, so
// that both give one answer.
package kernels

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// debianArches are the architectures Debian builds signed packages for. In
// linux-signed-amd64 the last word is one of them, in linux-signed-aws of
// Ubuntu it is a flavour with a source package of its own.
var debianArches = []string{"amd64", "arm64", "i386", "armhf", "armel", "riscv64", "ppc64el", "s390x", "loong64"}

const signed = "linux-signed"

// Alias maps the source package of a signed kernel to the one the feeds name,
// with its version. Debian writes the version 6.1.195-1 of linux as 6.1.195+1
// in linux-signed-amd64, because the signed source has a revision of its own.
// Any other source is returned as it is.
func Alias(source, version string) (string, string) {
	rest, ok := strings.CutPrefix(source, signed)
	switch {
	case !ok:
		return source, version
	case rest == "":
		return "linux", version // Ubuntu
	case rest[0] != '-':
		return source, version
	case slices.Contains(debianArches, rest[1:]):
		return "linux", strings.Replace(version, "+", "-", 1)
	}
	return "linux" + rest, version // Ubuntu: linux-signed-aws, linux-signed-hwe-6.8
}

// notKernels are sources that look like a kernel by name and are none.
var notKernels = regexp.MustCompile(`^linux-(firmware|base|atm|wlan-ng|user-chroot|sgx).*$`)

var (
	debSource = regexp.MustCompile(`^linux(-[a-z0-9.+-]+)?$`)
	debImage  = regexp.MustCompile(`^linux-image-(unsigned-|uc-)?[0-9]`)
	rpmSource = regexp.MustCompile(`^kernel(-rt|-64k|-uek|-automotive|-lt|-ml)?$`)
	rpmImage  = regexp.MustCompile(`^kernel(-rt|-64k|-uek|-automotive|-lt|-ml|-zfcpdump|-debug)*(-core)?$`)
	apkSource = regexp.MustCompile(`^linux-(lts|virt|edge|stable|rpi[0-9]*|openpax|asahi)$`)
)

// IsSource reports whether a source package, after Alias, is a kernel.
func IsSource(eco model.Ecosystem, source string) bool {
	switch eco {
	case model.EcosystemDeb:
		return debSource.MatchString(source) && !notKernels.MatchString(source)
	case model.EcosystemRPM:
		return rpmSource.MatchString(source)
	case model.EcosystemAPK:
		return apkSource.MatchString(source)
	}
	return false
}

// IsImage reports whether a binary package built from a kernel source holds
// the kernel itself. The meta packages without a version in their name do
// not: they only pull in the newest one.
func IsImage(eco model.Ecosystem, name string) bool {
	switch eco {
	case model.EcosystemDeb:
		return debImage.MatchString(name)
	case model.EcosystemRPM:
		return rpmImage.MatchString(name)
	case model.EcosystemAPK:
		return apkSource.MatchString(name)
	}
	return false
}

// ecosystemOf returns the ecosystem of a package manager.
func ecosystemOf(manager string) model.Ecosystem {
	for _, e := range []model.Ecosystem{model.EcosystemDeb, model.EcosystemRPM, model.EcosystemAPK} {
		if e.Manager() == manager {
			return e
		}
	}
	return ""
}

// Installed reports whether any kernel image is installed. Containers have
// none: they run on the kernel of their host.
func Installed(pkgs map[string]model.PkgFact) bool {
	for name, p := range pkgs {
		eco := ecosystemOf(p.Manager)
		source, _ := Alias(p.EffectiveSource(name), "")
		if IsImage(eco, name) && IsSource(eco, source) {
			return true
		}
	}
	return false
}

// Running returns the installed package the running kernel came from and the
// version of the build that runs. That version can be lower than the one of
// the package on disk. ok is false when the kernel fact does not tell, and
// then every installed kernel has to be looked at.
func Running(facts *model.Facts) (name, version string, ok bool) {
	k := facts.Kernel
	if k == nil || k.Package == "" || k.PackageVersion == "" {
		return "", "", false
	}
	if _, installed := facts.Pkg[k.Package]; !installed {
		return "", "", false
	}
	return k.Package, k.PackageVersion, true
}

// Note says what a reader has to know about the kernel a finding names. images
// is the number of installed kernels it was chosen from.
func Note(facts *model.Facts, name string, images int) string {
	running, _, ok := Running(facts)
	switch {
	case ok && running == name:
		if n := facts.Kernel.NewerInstalled; n != nil && *n {
			return "a newer kernel is installed and waits for a restart"
		}
		return ""
	case images > 1:
		return fmt.Sprintf("%d kernels are installed and it is not known which one runs. The oldest, %s, was compared", images, name)
	}
	return "it is not known whether this kernel is the one that runs"
}
