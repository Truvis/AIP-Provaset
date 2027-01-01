package kernels

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// Build is the kernel that runs, as the rows name it.
type Build struct {
	Package string // the installed binary package
	Source  string // its source package, after Alias
	Version string // that of the source package
	// Fact is the package, with the version, source and vendor of this build.
	Fact model.PkgFact
}

// Running returns the build of the kernel that runs. Its version, source and vendor
// can differ from those of the package on disk. ok is false unless the state is
// Known or KnownPackage. For KnownPackage the build is that of the package.
//
//   - An update puts a newer build under the same name, on Debian and Ubuntu.
//   - An upgrade from Ubuntu 22.04 to 24.04 replaces
//     linux-image-6.8.0-163-generic of linux-hwe-6.8 by one of the same name that
//     is built from linux. See builtFrom.
//   - rpm keeps several kernels under one name, and the package list has the lowest
//     of them. A machine that was moved from CentOS to Red Hat has kernels of
//     both, and one that came from RHEL 9.2 has kernel-rt-core of kernel-rt and of
//     kernel.
func Running(facts *model.Facts) (b Build, ok bool) {
	c := Which(facts)
	if c.State != Known && c.State != KnownPackage {
		return Build{}, false
	}
	b.Package, b.Fact = c.Package, facts.Pkg[c.Package]
	b.Source, b.Version = Alias(b.Fact.EffectiveSource(c.Package), b.Fact.EffectiveSourceVersion())
	if c.State == KnownPackage {
		return b, true
	}
	if b.Fact.Manager == model.ManagerDpkg && c.Version != b.Version {
		if other := builtFrom(b.Source, c.Version, b.Version); other != "" {
			b.Source, b.Fact.Source = other, other
		}
	}
	for _, i := range facts.Kernel.Installed {
		if i.Package == c.Package && i.Version == c.Version {
			b.Fact.Vendor = i.Vendor
			if i.Source != "" {
				b.Source, b.Fact.Source = i.Source, i.Source
			}
			break
		}
	}
	b.Version, b.Fact.Version, b.Fact.SourceVersion = c.Version, c.Version, ""
	return b, true
}

// forOlder matches the version of a kernel that Ubuntu built for an older release
// again: 6.8.0-163.163~22.04.1.
var forOlder = regexp.MustCompile(`~([0-9]{2}\.[0-9]{2})(?:\.[0-9]+)?$`)

// builtFrom returns the source of a kernel of Ubuntu that runs, when it is another
// one than that of the package that took its place: the newer series that an older
// release offers has a source of its own there, and the packages have the same names
// in the release that it comes from. "" when the version does not show it.
func builtFrom(source, version, onDisk string) string {
	mark, series := forOlder.FindStringSubmatch(version), UpstreamSeries(version)
	if mark == nil || series == "" || strings.Contains(onDisk, "~"+mark[1]) {
		return ""
	}
	if m := namedSeriesRE.FindStringSubmatch(source); m != nil {
		return ""
	}
	switch source {
	case "linux", "linux-lowlatency":
		return source + "-hwe-" + series
	}
	return source + "-" + series
}

// Next returns the kernel that a machine starts next when that is a newer one than
// the one that runs, and nil when there is none or nobody knows. GRUB starts the
// highest one that is installed, from whatever source it was built. rpm machines
// start the newest of the kind that runs.
func Next(facts *model.Facts) *model.KernelImage {
	c := Which(facts)
	if c.State != Known || facts.Kernel.NewerInstalled == nil || !*facts.Kernel.NewerInstalled {
		return nil
	}
	of := facts.Pkg[c.Package]
	eco := ecosystemOf(of.Manager)
	var all []model.KernelImage
	if eco == model.EcosystemRPM {
		all = facts.Kernel.Installed
	} else {
		for _, name := range slices.Sorted(maps.Keys(facts.Pkg)) {
			if p := facts.Pkg[name]; p.Manager == of.Manager && IsImage(eco, name) {
				_, version := Alias(p.EffectiveSource(name), p.EffectiveSourceVersion())
				all = append(all, model.KernelImage{Package: name, Version: version, Vendor: p.Vendor})
			}
		}
	}
	order := func(a, b model.KernelImage) int {
		return cmp.Or(compare(eco, releaseIn(a), releaseIn(b)), compare(eco, a.Version, b.Version))
	}
	runs := model.KernelImage{Package: c.Package, Version: c.Version}
	next := runs
	for _, i := range all {
		if eco != model.EcosystemDeb && i.Package != c.Package {
			continue
		}
		if order(i, next) > 0 {
			next = i
		}
	}
	if next == runs {
		return nil
	}
	return &next
}

// releaseIn is the part of the name of a package of Debian or Ubuntu that says
// which kernel it holds: 6.8.0-40 for linux-image-6.8.0-40-generic. GRUB sorts by
// it. The other ones have one name for all versions, and then it is the version.
func releaseIn(i model.KernelImage) string {
	if m := aKernel.FindStringSubmatch(i.Package); m != nil {
		return m[1]
	}
	return i.Version
}

func compare(eco model.Ecosystem, a, b string) int {
	c, err := vercmp.Compare(eco.Scheme(), a, b)
	if err != nil {
		return 0
	}
	return c
}

// AfterRestart returns the facts of a machine as they are after the next start,
// reduced to the kernel that runs then, with this kernel. It returns nil when the
// same kernel starts again, or nobody knows. What the rows say about these facts is
// what a restart changes.
func AfterRestart(facts *model.Facts) (*model.Facts, *model.KernelImage) {
	next := Next(facts)
	if next == nil {
		return nil, nil
	}
	fact := facts.Pkg[next.Package]
	if fact.Manager == model.ManagerRPM {
		fact.Version, fact.SourceVersion, fact.Vendor = next.Version, "", next.Vendor
		if next.Source != "" {
			fact.Source = next.Source
		}
	}
	after := &model.Facts{OS: facts.OS, Pkg: map[string]model.PkgFact{next.Package: fact},
		Kernel: &model.KernelFact{Release: next.Version, Package: next.Package, PackageVersion: next.Version, NewerInstalled: model.Bool(false)}}
	return after, next
}
