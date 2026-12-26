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
	"cmp"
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
	// Debian 12 has a second kernel: linux-signed-6.12-amd64 is built from
	// linux-6.12.
	if m := secondRE.FindStringSubmatch(rest[1:]); m != nil && slices.Contains(debianArches, m[2]) {
		return "linux-" + m[1], strings.Replace(version, "+", "-", 1)
	}
	return "linux" + rest, version // Ubuntu: linux-signed-aws, linux-signed-hwe-6.8
}

var secondRE = regexp.MustCompile(`^([0-9]+\.[0-9]+)-([a-z0-9]+)$`)

// kernelFamilies are the words after "linux-" in the names of kernel sources of
// Debian and Ubuntu. Many other sources start with "linux-" too: linux-ftpd,
// linux-firmware, linux-atm, linux-entra-sso. A name that is missing here makes
// the headers of that kernel look like an ordinary package, which shows in a
// report. The opposite mistake would hide the flaws of a program without a
// word. testdata/linux-sources.txt holds every such name in the feeds.
const kernelFamilies = `[0-9]+\.[0-9]+|allwinner|aws|azure|bluefield|fips|gcp|gke|gkeop|hwe|ibm|intel|iot|kvm|laptop|lowlatency|nvidia|oem|oracle|raspi[0-9]?|realtime|riscv|snapdragon|starfive|ti|unstable|vmware|xilinx`

var (
	debSource = regexp.MustCompile(`^(linux(-(` + kernelFamilies + `)(-[a-z0-9.+-]+)?)?|(proxmox|pve)-kernel(-signed)?(-[0-9]+\.[0-9]+)?)$`)
	// Proxmox builds kernels of its own for Debian and names them in its own way.
	debImage  = regexp.MustCompile(`^(linux-image-(unsigned-|uc-)?[0-9]|(proxmox|pve)-kernel-[0-9].*-pve(-signed)?$)`)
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

// seriesOf is the upstream series of the kernel that a release came with and keeps.
// Every other one comes from somewhere else: from a newer release, from the
// kernel developers themselves, from a group that builds newer ones. Kernels with
// a series in the name of their source are not in the table.
var seriesOf = map[string]string{
	"debian 10": "4.19", "debian 11": "5.10", "debian 12": "6.1", "debian 13": "6.12",
	"ubuntu 14.04": "3.13", "ubuntu 16.04": "4.4", "ubuntu 18.04": "4.15", "ubuntu 20.04": "5.4", "ubuntu 22.04": "5.15", "ubuntu 24.04": "6.8",
	"rhel 7": "3.10", "rhel 8": "4.18", "rhel 9": "5.14", "rhel 10": "6.12",
}

var namedSeriesRE = regexp.MustCompile(`^linux-(?:[a-z][a-z0-9-]*-)?([0-9]+\.[0-9]+)$`)

// Series returns the upstream series that the kernel of a source package has in a
// release, "" when it is not known. release is a VERSION_ID or the release of a
// row.
func Series(distro, release, source string) string {
	if m := namedSeriesRE.FindStringSubmatch(source); m != nil {
		return m[1]
	}
	switch distro {
	case "rocky", "almalinux", "centos", "ol":
		distro = "rhel"
	}
	if distro == "rhel" {
		release, _, _ = strings.Cut(release, ".")
	}
	if source != "linux" && source != "kernel" && source != "kernel-rt" {
		return ""
	}
	return seriesOf[distro+" "+release]
}

var upstreamRE = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]+\.[0-9]+)(?:[^0-9]|$)`)

// UpstreamSeries returns the first two numbers of the version of the software in a
// package, 6.1 for 6.1.119-1, or "".
func UpstreamSeries(version string) string {
	if m := upstreamRE.FindStringSubmatch(version); m != nil {
		return m[1]
	}
	return ""
}

// ReleaseOf returns the release of a distribution that keeps an upstream series for
// its kernel, or "". It is the opposite of Series, and it says nothing about a
// source with the series in its name, which several releases can have.
func ReleaseOf(distro, series, source string) string {
	if source != "linux" {
		return ""
	}
	for key, of := range seriesOf {
		if d, release, _ := strings.Cut(key, " "); d == distro && of == series {
			return release
		}
	}
	return ""
}

// mainlineRE matches a build of the plain kernel that Ubuntu offers for tests:
// 6.8.0-060800.202403131158 and 6.9.0-060900rc1.202403241812. It has none of the
// fixes that Ubuntu adds.
var mainlineRE = regexp.MustCompile(`-0[0-9]{5}(rc[0-9]+)?\.[0-9]{12}$`)

// Mainline reports whether a version is one of a plain kernel without the changes
// of the distribution.
func Mainline(version string) bool { return mainlineRE.MatchString(version) }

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

// FixedAndWaits begins the note of a finding that only a restart ends.
const FixedAndWaits = "a kernel with the fix is installed and waits for a restart"

// Note says what a reader has to know about the kernel a finding names. images
// is the number of installed kernels it was chosen from, fixed the version of its
// source that has the fix, "" when there is none.
func Note(facts *model.Facts, name string, images int, fixed string, compare model.CompareFunc) string {
	c := Which(facts)
	switch {
	case (c.State == Known || c.State == KnownPackage) && c.Package == name:
		if n := facts.Kernel.NewerInstalled; n != nil && *n {
			if v := withFix(facts, name, fixed, compare); v != "" {
				return FixedAndWaits + ": " + v
			}
			return "a newer kernel is installed and waits for a restart"
		}
		return ""
	case images > 1:
		return fmt.Sprintf("%d kernels are installed and it is not known which one runs. The oldest, %s, was compared", images, name)
	}
	return "it is not known whether this kernel is the one that runs"
}

// withFix returns the highest version among the installed kernels of the source of
// one of them that is not below the fixed one, "" when there is none. A kernel of
// another upstream series does not count: 6.12.38 is above a fix in 6.1.119, and
// its number does not say whether it has it.
func withFix(facts *model.Facts, name, fixed string, compare model.CompareFunc) string {
	of, ok := facts.Pkg[name]
	if !ok || fixed == "" || compare == nil {
		return ""
	}
	eco := ecosystemOf(of.Manager)
	source, _ := Alias(of.EffectiveSource(name), "")
	best := ""
	for other, p := range facts.Pkg {
		from, version := Alias(p.EffectiveSource(other), p.EffectiveSourceVersion())
		if from != source || !IsImage(eco, other) || version == "" || UpstreamSeries(version) != UpstreamSeries(fixed) {
			continue
		}
		if c, err := compare(eco.Scheme(), version, cmp.Or(best, fixed)); err == nil && c >= 0 {
			best = version
		}
	}
	return best
}
