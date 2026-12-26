package rows

import (
	_ "embed"
	"slices"
	"strings"
	"sync"

	"provaset/internal/model"
	"provaset/internal/origin"
)

// The programs with a known flaw that the newest release of a distribution does not
// have, with the last one that had them, such as python2.7 of Debian 11.
// lab/tools/gone_packages.py makes the list.
//
//go:embed gone.txt
var goneText string

// leftFrom returns the last release of a distribution that had a program, by
// "debian python2.7".
var leftFrom = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	for line := range strings.Lines(goneText) {
		if f := strings.Fields(line); len(f) == 3 {
			out[f[0]+" "+f[2]] = f[1]
		}
	}
	return out
})

// leftBehind says that nobody knows the flaws of a package that an older release
// left on the machine. No file of the version data names it for the release of the
// host, and without a word it would look like a program without a known flaw.
//
// One of these shows it: the version names a release without version data, the last
// release that had the program came before that of the host, or Debian names the
// program for another release only. Debian's tracker names a package for every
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
		switch last := leftFrom()[id+" "+p.name]; {
		case from != "" && origin.Later(version, from) && len(h.d.tablesFor(&model.OSFact{ID: id, VersionID: from})) == 0:
			h.notChecked(p.name, what+"was built for "+origin.Title(id, from)+", for which there is no data, and was kept. Its flaws are not known")
		case last != "" && origin.Later(version, last):
			why := ", and there is no data for that one"
			if tables := h.d.tablesFor(&model.OSFact{ID: id, VersionID: last}); len(tables) > 0 {
				if id != "debian" && !named(tables, p.name) {
					continue // no known flaw there, and nothing is said about it there
				}
				why = ", and this is no version that is known of it"
			}
			h.notChecked(p.name, what+"is a program that "+here+" does not have. "+origin.Title(id, last)+" was the last release with it"+why+". Its flaws are not known")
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
