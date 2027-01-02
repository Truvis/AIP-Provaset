// Package kernels knows how distributions package the Linux kernel.
//
// Distributions build a kernel image, sign it, and ship the signed image from
// a second source package. The feeds only name the first one. This package is
// the table that brings the two together. It also says which packages hold a
// kernel at all, because the headers and tools built from the same source do
// not run, and which of several installed kernels is the one that matters.
//
// It imports model and vercmp and nothing else from provaset. Package eval uses it
// for the rows of single detections and package rows for those of bundles, so that
// both give one answer. Package collect uses its names of packages.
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
	rpmSource = regexp.MustCompile(`^kernel(-rt|-64k|-uek|-automotive|-lt|-ml)?$|` + moreSources)
	// The unified kernel image (kernel-uki-virt) holds the same kernel as
	// kernel-core. Virtual and confidential machines boot it, and it does not
	// need kernel-core. kernel-uki-virt-addons holds no kernel.
	rpmImage  = regexp.MustCompile(`^kernel(-rt|-64k|-uek|-automotive|-lt|-ml|-zfcpdump|-debug)*(-core|-uki-virt|-uki-dtbloader)?$|` + moreImages)
	apkSource = regexp.MustCompile(`^linux-(lts|virt|edge|stable|rpi[0-9]*|openpax|asahi)$`)

	// debSymbols are the debug symbols of a kernel: linux-image-6.1.0-47-amd64-dbg
	// of Debian and linux-image-6.8.0-40-generic-dbgsym of Ubuntu. Nothing in them
	// runs.
	debSymbols = regexp.MustCompile(`-dbg(sym)?$`)

	// debNoTool and rpmNoTool are the packages of a kernel that bring no program: the kernel
	// itself, its parts, headers, documents and the packages that only pull in others.
	debNoTool = regexp.MustCompile(`^(linux-(image|modules|headers|libc-dev|source|doc|config|support|compiler|buildinfo|bpf-dev)|(proxmox|pve)-(default-)?(kernel|headers))`)
	rpmNoTool = regexp.MustCompile(`^kernel(-rt|-64k|-uek|-automotive|-lt|-ml|-zfcpdump|-debug)*(-(core|modules|uki|headers|cross-headers|devel|doc|abi|srpm|debuginfo|selftests)([-.].*)?)?$`)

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
		return debImage.MatchString(name) && !debSymbols.MatchString(name)
	case model.EcosystemRPM:
		return rpmImage.MatchString(name)
	case model.EcosystemAPK:
		return apkSource.MatchString(name)
	}
	return false
}

// IsTool reports whether a binary package built from a kernel source brings a program of its
// own, such as perf or bpftool. A flaw in its files is a flaw of the kernel for the feeds. A
// package that nobody here knows counts as one.
func IsTool(eco model.Ecosystem, name string) bool {
	switch eco {
	case model.EcosystemDeb:
		return !debNoTool.MatchString(name)
	case model.EcosystemRPM:
		return !rpmNoTool.MatchString(name) && !rpmImage.MatchString(name)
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
// a series in the name of their source are not in the table. In Ubuntu all others
// have the series of the release, linux-aws and linux-raspi among them. The
// releases of Ubuntu between two that are kept for long are here because a machine
// runs their kernel after an upgrade until it is started again.
//
// A test looks that every release with rows has its series here.
var seriesOf = map[string]string{
	"debian 10": "4.19", "debian 11": "5.10", "debian 12": "6.1", "debian 13": "6.12",
	"ubuntu 14.04": "3.13", "ubuntu 16.04": "4.4", "ubuntu 18.04": "4.15", "ubuntu 20.04": "5.4", "ubuntu 21.10": "5.13", "ubuntu 22.04": "5.15",
	"ubuntu 22.10": "5.19", "ubuntu 23.04": "6.2", "ubuntu 23.10": "6.5", "ubuntu 24.04": "6.8", "ubuntu 24.10": "6.11", "ubuntu 25.04": "6.14",
	"ubuntu 25.10": "6.17", "ubuntu 26.04": "7.0", "ubuntu 26.10": "7.3",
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
	case "rocky", "almalinux", "almalinux-kitten", "centos", "ol":
		distro = "rhel"
	}
	if distro == "rhel" {
		release, _, _ = strings.Cut(release, ".")
	}
	if !ofRelease(distro, source) || distro == "ubuntu" && ownSeries(release, source) {
		return ""
	}
	return seriesOf[distro+" "+release]
}

// ownSeries reports whether a kernel of Ubuntu has a newer series than its release
// without saying so in its name. Since 18.04 the name has the series. Before that
// the kernels for newer hardware and for most clouds followed the next releases.
func ownSeries(release, source string) bool {
	if strings.Contains(source, "-hwe") || strings.Contains(source, "-edge") {
		return true
	}
	if release != "14.04" && release != "16.04" {
		return false
	}
	return slices.ContainsFunc([]string{"linux-azure", "linux-gcp", "linux-gke", "linux-oem", "linux-oracle"}, func(name string) bool { return source == name || strings.HasPrefix(source, name+"-") })
}

// ofRelease reports whether the kernel of a source package without a series in its
// name has the series of the release.
func ofRelease(distro, source string) bool {
	if distro == "ubuntu" {
		return debSource.MatchString(source) && strings.HasPrefix(source, "linux") && namedSeriesRE.FindString(source) == ""
	}
	return source == "linux" || source == "kernel" || source == "kernel-rt"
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
	if !ofRelease(distro, source) || series == "" || distro != "debian" && distro != "ubuntu" {
		return "" // a kernel for Enterprise Linux says it in its version
	}
	for key, of := range seriesOf {
		if d, release, _ := strings.Cut(key, " "); d == distro && of == series {
			return release
		}
	}
	return ""
}

// rebuiltRE matches what Debian adds to the version of a kernel that it builds again
// for an older release: 6.12.122-1~deb12u1.
var rebuiltRE = regexp.MustCompile(`~deb[0-9]+u[0-9.]+$`)

// Rebuilt returns the version of the source linux that a kernel of Debian is a new
// build of: 6.12.122-1 for linux-6.12 in 6.12.122-1~deb12u1. The second kernel of a
// release has a source with the series in its name, and nothing in it but the kernel
// of the next release. ok is false for every other kernel.
func Rebuilt(source, version string) (string, bool) {
	m, at := namedSeriesRE.FindStringSubmatch(source), rebuiltRE.FindStringIndex(version)
	if m == nil || source != "linux-"+m[1] || at == nil || UpstreamSeries(version) != m[1] {
		return "", false
	}
	return version[:at[0]], true
}

var (
	livePatchRE = regexp.MustCompile(`^kpatch-patch-[0-9]`)
	elTagRE     = regexp.MustCompile(`\.el[0-9]+(_[0-9]+)?$`)
)

// IsLivePatch reports whether a package of Red Hat holds changes for a kernel that
// runs. Its name has the kernel that it is for, and a package for any other does
// nothing.
func IsLivePatch(name string) bool { return livePatchRE.MatchString(name) }

// LivePatch is the name of the package with the live patches for a build of the
// kernel of Red Hat: kpatch-patch-5_14_0-427_126_1 for 5.14.0-427.126.1.el9_4.
func LivePatch(version string) string {
	return "kpatch-patch-" + strings.ReplaceAll(elTagRE.ReplaceAllString(version, ""), ".", "_")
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

// ByHand is the reason of a fact for a machine whose kernel no package brought. The
// modules of the kernel are there, so the target is no container.
const ByHand = "no installed package has the release that runs, and the modules of it are on this machine: the kernel was built or installed by hand, or its package was removed"

// Stray reports whether a target without any kernel package runs a kernel of its
// own. A container has none either, and says nothing about the kernel of its host.
func Stray(facts *model.Facts) bool {
	return !Installed(facts.Pkg) && Which(facts).State == Foreign && Which(facts).Why == ByHand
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

// Waiting is the sentence FixedAndWaits with the version of that kernel.
func Waiting(version string) string { return FixedAndWaits + ": " + version }

// Note says what a reader has to know about the kernel a finding names. images
// is the number of installed kernels it was chosen from. Whether the kernel that
// waits has the fix is for the caller to find out, see AfterRestart.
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
