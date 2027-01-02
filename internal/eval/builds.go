package eval

import (
	"fmt"

	"provaset/internal/model"
)

// This file looks at the builds of a product that lie next to the one that the
// rows have decided about. A hand-built nginx in /usr/local is often still there
// next to the package of the distribution, or the other way round, and only one
// of them is first in the search order.

// otherBuilds asks the product rows about every further program of a product. The
// package of the distribution is the business of its own rows. A further program
// can make the target affected, and one whose version is unknown keeps the answer
// open. That it is fine says nothing about the package.
func (a *applicability) otherBuilds(rows []model.Row) error {
	seen := map[string]bool{}
	for i := range rows {
		row := &rows[i]
		if row.Ecosystem != model.EcosystemProduct {
			continue
		}
		path := model.UnknownProduct(row.Package)
		if others := model.UnknownProductOthers(row.Package); listedUnknown(a.facts, others) && !seen[row.Package] {
			a.block(row, others, "a second program of this product is on the target and its version is unknown")
		}
		seen[row.Package] = true
		product, ok := a.facts.Product[row.Package]
		if !ok || listedUnknown(a.facts, path) {
			continue
		}
		for _, version := range a.furtherBuilds(row.Package, product, rows) {
			d, err := decideRow(row, row.Package, version, a.compare)
			if err != nil {
				return err
			}
			if d.state != model.ApplicabilityAffected {
				continue
			}
			at := ".others"
			if version == product.Version {
				at = ".version"
			}
			d.notes = append(d.notes, fmt.Sprintf("more than one %s is on this target: %s is a program of its own and not the installed package", row.Package, version))
			d.evidence = []model.FactValue{{Path: path + at, Value: version}}
			d.product, d.other = row.Package, true
			a.decisions = append(a.decisions, d)
		}
	}
	return nil
}

// furtherBuilds returns the versions of a product that neither the product row
// nor the rows of the installed package have looked at.
func (a *applicability) furtherBuilds(name string, product model.ProductFact, rows []model.Row) []string {
	var shipped *installedMatch
	if !a.pkgUnknown {
		shipped = productPackage(name, a.facts.Pkg)
	}
	ownVersion := ""
	if shipped != nil {
		ownVersion, _ = upstream(*shipped)
	}
	// ships reports whether a version can be that of the installed package. A
	// distribution fixes flaws without changing it, so its rows decide.
	ships := func(version string) bool {
		if shipped == nil {
			return false
		}
		if ownVersion == "" {
			return true
		}
		c, err := a.compare(model.SchemeGeneric, ownVersion, version)
		return err != nil || c == 0
	}
	covered, own := false, false
	if shipped != nil {
		_, unplaced := a.unplaced[shipped.name]
		covered = a.covered[shipped.source()] && !unplaced
		// A row for this platform names a package of the product that is not
		// there: the one that is comes from the project itself.
		own = covered || shipped.moduleBuild() || !a.knowsPackageOf(name, rows)
	}
	var out []string
	if covered && !ships(product.Version) {
		out = append(out, product.Version) // productRow has left it to the rows of the package
	}
	for _, version := range product.Others {
		if version != product.Version && !(own && ships(version)) {
			out = append(out, version)
		}
	}
	return out
}

// moduleBuild reports whether a package was built for a module stream of Red Hat.
// Such a package has the name that the project uses too, and it is Red Hat's own.
func (m installedMatch) moduleBuild() bool {
	return m.fact.Module != "" || moduleBuildRE.MatchString(m.fact.Version)
}
