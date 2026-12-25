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

// kernelFamilies are the words after "linux-" in the names of kernel sources of
// Debian and Ubuntu. Many other sources start with "linux-" too: linux-ftpd,
// linux-firmware, linux-atm, linux-entra-sso. A name that is missing here makes
// the headers of that kernel look like an ordinary package, which shows in a
// report. The opposite mistake would hide the flaws of a program without a
// word. testdata/linux-sources.txt holds every such name in the feeds.
const kernelFamilies = `[0-9]+\.[0-9]+|allwinner|aws|azure|bluefield|fips|gcp|gke|gkeop|hwe|ibm|intel|iot|kvm|laptop|lowlatency|nvidia|oem|oracle|raspi[0-9]?|realtime|riscv|snapdragon|starfive|ti|unstable|vmware|xilinx`

var (
	debSource = regexp.MustCompile(`^linux(-(` + kernelFamilies + `)(-[a-z0-9.+-]+)?)?$`)
	debImage  = regexp.MustCompile(`^linux-image-(unsigned-|uc-)?[0-9]`)
	rpmSource = regexp.MustCompile(`^kernel(-rt|-64k|-uek|-automotive|-lt|-ml)?$`)
	// The unified kernel image (kernel-uki-virt) holds the same kernel as
	// kernel-core. Virtual and confidential machines boot it, and it does not
	// need kernel-core. kernel-uki-virt-addons holds no kernel.
	rpmImage  = regexp.MustCompile(`^kernel(-rt|-64k|-uek|-automotive|-lt|-ml|-zfcpdump|-debug)*(-core|-uki-virt|-uki-dtbloader)?$`)
	apkSource = regexp.MustCompile(`^linux-(lts|virt|edge|stable|rpi[0-9]*|openpax|asahi)$`)

	debModules = regexp.MustCompile(`^linux-modules-[0-9]`)
	rpmModules = regexp.MustCompile(`^kernel(-rt|-64k|-uek|-automotive|-lt|-ml|-zfcpdump|-debug)*-modules(-core)?$`)
)

// IsSource reports whether a source package, after Alias, is a kernel.
func IsSource(eco model.Ecosystem, source string) bool {
	switch eco {
	case model.EcosystemDeb:
		return debSource.MatchString(source)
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

// IsModules reports whether a binary package holds the modules of a kernel.
// They are installed next to an image. Without one the image is of a kind that
// this package does not know.
func IsModules(eco model.Ecosystem, name string) bool {
	switch eco {
	case model.EcosystemDeb:
		return debModules.MatchString(name)
	case model.EcosystemRPM:
		return rpmModules.MatchString(name)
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
		if IsImage(ecosystemOf(p.Manager), name) {
			return true
		}
	}
	return false
}

// State says how much is known about the kernel that runs.
type State int

const (
	// NotKnown: nothing is known, as on an offline target. Any installed
	// kernel may be the one that runs.
	NotKnown State = iota
	// Known: the installed package and the version of the build that runs.
	Known
	// KnownPackage: the installed package. The build that runs is this one or
	// an older one of the same name, and nobody knows which.
	KnownPackage
	// Foreign: the release is known and no installed package accounts for it.
	// The package was removed, the kernel was built by hand or comes from
	// another vendor, or the target is a container on the kernel of its host.
	// What is installed says nothing about the kernel that runs then.
	Foreign
)

// Current is what the facts say about the kernel that runs.
type Current struct {
	State State
	// Release is the text of "uname -r". Empty when nothing is known.
	Release string
	// Package is the installed package for Known and KnownPackage.
	Package string
	// Version is the build that runs, for Known. It can be lower than the
	// version of the package on disk.
	Version string
	// Why is the reason that is given for Foreign and KnownPackage.
	Why string
}

// Which returns what is known about the kernel that runs.
func Which(facts *model.Facts) Current {
	k := facts.Kernel
	if k == nil {
		return Current{}
	}
	reason := func(paths ...string) string {
		for _, path := range paths {
			for _, u := range facts.Unknown {
				if u.Path == path && u.Reason != "" {
					return u.Reason
				}
			}
		}
		return ""
	}
	c := Current{Release: k.Release}
	_, installed := facts.Pkg[k.Package]
	switch {
	case k.Package != "" && installed && k.PackageVersion != "":
		c.State, c.Package, c.Version = Known, k.Package, k.PackageVersion
	case k.Package != "" && installed:
		c.State, c.Package, c.Why = KnownPackage, k.Package, reason(model.UnknownKernelVersion)
	case k.Package != "" || k.Release != "":
		c.State, c.Why = Foreign, reason(model.UnknownKernelPackage)
		if c.Why == "" {
			c.Why = "no installed package has this release"
		}
	}
	return c
}

// ForeignNote says why the installed kernels say nothing about the one that
// runs. It is for the state Foreign.
func ForeignNote(c Current) string {
	release := c.Release
	if release == "" {
		release = "of an unknown release"
	}
	return "the kernel that runs (" + release + ") belongs to no installed package that is known, so its flaws are not known: " + c.Why
}

// BuildNote says why the installed version of the package of the running
// kernel does not show that a fix is in use. It is for the state KnownPackage.
func BuildNote(c Current) string {
	s := "it holds the kernel that runs, and which build of it runs is not known. It may be older than the one on disk, so a fix on disk may not be in use"
	if c.Why != "" {
		s += ": " + c.Why
	}
	return s
}

// Caveat returns the sentence for the report of a target with an installed
// kernel when the kernel that runs was asked for and is not known. A report
// without findings needs it as well. It is empty otherwise.
func Caveat(facts *model.Facts) string {
	if !Installed(facts.Pkg) || Which(facts).State != NotKnown {
		return ""
	}
	for _, u := range facts.Unknown {
		if u.Path == model.UnknownKernel {
			return "it is not known which kernel runs (" + u.Reason + "): the oldest installed one was compared"
		}
	}
	return ""
}

// Note says what a reader has to know about the kernel a finding names. images
// is the number of installed kernels it was chosen from.
func Note(facts *model.Facts, name string, images int) string {
	c := Which(facts)
	switch {
	case (c.State == Known || c.State == KnownPackage) && c.Package == name:
		if n := facts.Kernel.NewerInstalled; n != nil && *n {
			return "a newer kernel is installed and waits for a restart"
		}
		return ""
	case images > 1:
		return fmt.Sprintf("%d kernels are installed and it is not known which one runs. The oldest, %s, was compared", images, name)
	}
	return "it is not known whether this kernel is the one that runs"
}
