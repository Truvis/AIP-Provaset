package model

import "time"

// AdvisoriesFact is what the package manager of the target knows about fixed flaws:
// the advisories of its own repositories, from the copy that it keeps on disk, as
// far as they are about installed packages. It is read only on distributions whose
// advisories Provaset may not ship (docs/PLATFORMS.md section 4.1).
type AdvisoriesFact struct {
	// Repos are the repositories whose advisories were read.
	Repos []AdvisoryRepo `json:"repos"`
	// Missing are repositories that are switched on and of which there is no copy.
	Missing []string `json:"missing,omitempty"`
	// Packages holds the installed packages that an advisory names.
	Packages []AdvisedPackage `json:"packages"`
	// Pinned is the release that the repositories are held at, when they do not
	// follow the newest one. Fixes of later releases are not in the list then.
	Pinned string `json:"pinned,omitempty"`
}

// AdvisoryRepo is one repository of the target.
type AdvisoryRepo struct {
	ID string `json:"id"`
	// Time is when the repository was made. The copy on the target is not newer.
	Time time.Time `json:"time,omitzero"`
}

// AdvisedPackage is an installed package with the CVEs that an advisory fixes in it,
// by fixed version. The highest version stands when several advisories name a CVE.
type AdvisedPackage struct {
	Name   string              `json:"name"`
	Module string              `json:"module,omitempty"`
	Fixed  map[string][]string `json:"fixed"`
}

// FactAdvisories is the name of the group. No detection can ask for it.
const FactAdvisories = "advisories"

// UnknownAdvisories is the path for a target whose package manager keeps no
// advisories, or whose copy could not be read.
const UnknownAdvisories = "advisories"

// AsksItself reports whether the advisories of a distribution are read on the
// target.
func AsksItself(distro string) bool {
	return distro == "amzn" || distro == "ol" || distro == "fedora"
}
