package eval

import (
	"fmt"
	"strings"

	"provaset/internal/model"
)

// This file holds what the version rows need to know about builds that are
// not the ones they were written for.

// otherEpoch reports whether a Debian package was packed with a higher epoch
// than the fixed version of the row while the rest of its version is lower.
// A distribution does not raise the epoch of a package inside a release.
// Somebody who packs an old build again does, to make it win over the
// archive, and then the version sorts above every fix without having one.
//
// Only source rows are asked: a binary package can have a version of its own,
// and then an epoch of its own, that has nothing to do with its source.
func otherEpoch(row *model.Row, installed string, compare model.CompareFunc) bool {
	if row.Ecosystem != model.EcosystemDeb || row.PackageKind != model.PackageSource || row.Status != model.StatusFixed {
		return false
	}
	epoch, rest := cutEpoch(installed)
	fixedEpoch, fixedRest := cutEpoch(row.Fixed)
	if epoch == fixedEpoch {
		return false
	}
	scheme := row.Ecosystem.Scheme()
	whole, err := compare(scheme, installed, row.Fixed)
	if err != nil || whole < 0 {
		return false
	}
	c, err := compare(scheme, rest, fixedRest)
	return err == nil && c < 0
}

func cutEpoch(version string) (epoch, rest string) {
	if e, r, ok := strings.Cut(version, ":"); ok {
		return strings.TrimLeft(e, "0"), r
	}
	return "", version
}

func otherEpochNote(row *model.Row, m installedMatch) string {
	return fmt.Sprintf("%s %s has another epoch than %s, the fixed version of %s %s, and is lower without it. "+
		"It is a build of somebody else, and the row says nothing about it", m.name, m.version(row), row.Fixed, row.Distro, row.Release)
}

// upstreamVersion returns the part of a package version that the program
// prints: "1:1.20.1-14.el9" gives "1.20.1", "2.4.57+dfsg-2" gives "2.4.57",
// "1.24.0-r15" gives "1.24.0".
func upstreamVersion(version string) string {
	_, v := cutEpoch(version)
	if i := strings.IndexAny(v, "-+~"); i >= 0 {
		v = v[:i]
	}
	return v
}

// buildsOf returns the versions of a product on the target that a product row
// is asked about. shipped is the installed package that ships the product, or
// nil, and covered says that a package row has decided about it. Its own
// build is then left out: a distribution fixes flaws without changing the
// version the program prints.
func buildsOf(product model.ProductFact, shipped *installedMatch, covered bool) []string {
	var out []string
	for _, v := range append([]string{product.Version}, product.Others...) {
		if covered && v == upstreamVersion(shipped.fact.Version) {
			continue
		}
		out = appendUnique(out, v)
	}
	return out
}
