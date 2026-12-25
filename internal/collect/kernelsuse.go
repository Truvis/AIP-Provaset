package collect

import (
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// installedKernel is a package that holds a kernel of SUSE.
type installedKernel struct{ name, version string }

// flavouredKernel finds the package of a running kernel of SUSE.
//
// The release is the version of the package without the last number of its
// release, and the flavour: 6.4.0-150700.53.3-default runs from
// kernel-default-6.4.0-150700.53.3.1. The last number counts builds of the same
// source. Two of them cannot be installed side by side, because their files have
// the same names, but one can replace the other while the old one runs on. So the
// version on disk is the one that runs only as far as the source goes, which is
// what a fix is about.
//
// kernel-default-base has the number of its own build behind that of the kernel:
// 6.4.0-150700.53.3.1.150700.17.2.1.
func flavouredKernel(release string, installed []installedKernel) (*kernelID, error) {
	var id *kernelID
	for _, k := range installed {
		base, ok := strings.CutSuffix(release, "-"+kernels.Flavour(k.name))
		if !ok || !strings.HasPrefix(k.version, base+".") || !validPkgToken(k.version) {
			continue
		}
		if id != nil {
			if lower, ok := lowerVersion(model.ManagerRPM, k.version, id.version); !ok || !lower {
				continue
			}
		}
		id = &kernelID{name: k.name, version: k.version}
	}
	if id == nil {
		return nil, noKernelPackage(release)
	}
	for _, k := range installed {
		if kernels.Flavour(k.name) == kernels.Flavour(id.name) {
			older, _ := lowerVersion(model.ManagerRPM, id.version, k.version)
			id.newer = id.newer || older
		}
	}
	return id, nil
}
