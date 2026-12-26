package rows

import (
	_ "embed"
	"slices"
	"strings"
	"sync"

	"provaset/internal/model"
	"provaset/internal/origin"
)

// The programs with a known flaw that a release of a distribution does not have and an
// older one had, such as python2.7 on Debian 12, and the versions that a release came
// out with where the version data does not tell them. The file says how to read it, and
// lab/tools/gone_packages.py makes it.
//
//go:embed gone.txt
var goneText string

// had is one release that has a program.
type had struct {
	release string
	// first is the version that the release came out with. "" when the version data has
	// it, or when nobody told.
	first string
}

// programs returns the releases that have a program, by "debian python2.7", and those
// of which every program is known by "debian *", the older one first.
var programs = sync.OnceValue(func() map[string][]had {
	out := map[string][]had{}
	for line := range strings.Lines(goneText) {
		if f := strings.Fields(line); len(f) > 2 && f[0] != "#" {
			for _, r := range f[2:] {
				release, first, _ := strings.Cut(r, "=")
				out[f[0]+" "+f[1]] = append(out[f[0]+" "+f[1]], had{release, first})
			}
		}
	}
	return out
})

// firstOf returns the version of a program that a release came out with, "" when the
// list does not say it.
func firstOf(distro, name, release string) string {
	list := programs()[distro+" "+name]
	if i := slices.IndexFunc(list, func(h had) bool { return h.release == release }); i >= 0 {
		return list[i].first
	}
	return ""
}

// lastWith returns what is known about a program and the release of a host. here is the
// entry of that release when it has the program. Otherwise before is the last release
// before it that does, when there is one. A release that came out after the list was
// made is taken for the newest one in it.
func lastWith(distro, name, version string) (here, before had) {
	all, list := programs()[distro+" *"], programs()[distro+" "+name]
	if len(all) == 0 {
		return here, before
	}
	is := func(h had) bool { return model.ReleaseMatches(h.release, version) }
	if newest := all[len(all)-1]; !slices.ContainsFunc(all, is) {
		if !origin.Later(version, newest.release) {
			return here, before
		}
		is = func(h had) bool { return h.release == newest.release }
	}
	if i := slices.IndexFunc(list, is); i >= 0 {
		return list[i], before
	}
	for _, h := range slices.Backward(list) {
		if origin.Later(version, h.release) {
			return here, h
		}
	}
	return here, before
}

// predates reports whether a build is older than the version that a release came out
// with, so that nothing which is said about that release holds for it.
func (h *host) predates(b binary, r had) bool {
	older, err := less(h.eco.Scheme(), b.version, r.first)
	return r.first != "" && err == nil && older
}

// leftBehind says that nobody knows the flaws of a package that an older release
// left on the machine. No file of the version data names it for the release of the
// host, and without a word it would look like a program without a known flaw.
//
// One of these shows it: the version names a release without version data, the build is
// older than the version that the release of the host came out with, that release does
// not have the program and an older one had it, or Debian names it for another release
// only. Debian's tracker names a package for every
// release that has it. The other distributions name one for a release only when it
// had a flaw there, so their silence means nothing.
func (h *host) leftBehind(p *installed) {
	if len(h.tables) == 0 || p.binary || p.kernel || h.skipped(p.name) {
		return
	}
	id, version := h.facts.OS.ID, h.facts.OS.VersionID
	here := origin.Title(id, version)
	for _, b := range p.binaries {
		what := p.name + " " + b.installed() + " "
		from := origin.BuiltFor(id, h.build(p, b))
		switch own, last := lastWith(id, p.name, version); {
		case from != "" && origin.Later(version, from) && len(h.d.tablesFor(&model.OSFact{ID: id, VersionID: from})) == 0:
			h.notChecked(p.name, what+"was built for "+origin.Title(id, from)+", for which there is no data, and was kept. Its flaws are not known")
		case h.predates(b, own):
			// One that an older release with version data came out with, or got later: that
			// data names no flaw of it, and nothing is said about it there.
			if slices.ContainsFunc(programs()[id+" "+p.name], func(r had) bool {
				return r.first != "" && origin.Later(version, r.release) && !h.predates(b, r) && len(h.d.tablesFor(&model.OSFact{ID: id, VersionID: r.release})) > 0
			}) {
				continue
			}
			h.notChecked(p.name, what+"is older than "+own.first+", with which "+here+" came out, so it is from somewhere else, and there is no data about it. Its flaws are not known")
		case last.release != "":
			why := ", and there is no data for that one"
			if tables := h.d.tablesFor(&model.OSFact{ID: id, VersionID: last.release}); len(tables) > 0 {
				why = ", and this is no version that is known of it"
				if id != "debian" && !named(tables, p.name) {
					// No known flaw there, and nothing is said about it there. That does not
					// hold for a build from before that release.
					if !h.predates(b, last) {
						continue
					}
					why = ". That one came out with " + last.first + ", and this build is older"
				}
			}
			// The archive of a release loses programs too: guix was in Debian 12.
			h.notChecked(p.name, what+"is a program that "+here+" does not have, or not any more. "+origin.Title(id, last.release)+" is the last release before it with this program"+why+". Its flaws are not known")
		case id == "debian" && h.d.Complete(h.facts.OS) && named(h.d.tablesOf(id), p.name):
			h.notChecked(p.name, what+"is in no data for "+here+", as every package of that release is, and it is no version that is known of another one. Its flaws are not known")
		default:
			continue
		}
		return
	}
}

// named reports whether one of the files says anything about a package.
func named(tables []*table, name string) bool {
	return slices.ContainsFunc(tables, func(t *table) bool { return t.skipped[name] != "" || len(t.File.packages[name]) > 0 })
}
