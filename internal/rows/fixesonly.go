package rows

import (
	"slices"

	"provaset/internal/kernels"
	"provaset/internal/origin"
)

// Some feeds list updates and not flaws. They name a flaw from the day on that its
// repair is out, and only for the releases that got it. Two things follow:
//
//   - A flaw without an update is in no row. The report says so on every host, and
//     nothing calls such a flaw "not affected": not the count, and not a detection
//     that asks the rows.
//   - What a release repaired before it came out is in no row of it either. A
//     package that an older service pack left on the machine is looked up in the
//     rows of that one too.

// fixesOnly holds these feeds, by the name in the header. Their files are not
// complete in the index.
var fixesOnly = map[string]bool{"suse-osv": true}

func (t *table) fixesOnly() bool { return fixesOnly[t.File.Entry.Feed] }

// FixesOnly reports whether a feed names only flaws that an update repairs.
func FixesOnly(feed string) bool { return fixesOnly[feed] }

// FixesOnlyText says it in a report. platform is the release.
func FixesOnlyText(platform string) string {
	return "the version data for " + platform + " knows only flaws that an update repairs. The machine can have flaws without an update, and this report does not list them"
}

// withOlderPacks adds the rows of older service packs to those of the host, for one
// build that can be from one of them. The rows of the host decide first. ok is false
// when there is nothing to add.
func (h *host) withOlderPacks(p *installed, b binary, here part) (out part, ok bool) {
	var have []string
	for _, t := range h.d.tablesOf(h.facts.OS.ID) {
		if t.fixesOnly() {
			have = append(have, t.File.Entry.Release)
		}
	}
	if len(have) == 0 {
		return part{}, false
	}
	packs, home := h.world(p).PacksBefore(h.build(p, b), h.facts.OS.VersionID, have)
	out = part{lines: slices.Clone(here.lines), files: slices.Clone(here.files), from: slices.Clone(here.from), added: len(here.lines)}
	for _, pack := range packs {
		lines, files := h.linesFor(p, pack)
		out.lines, out.files = append(out.lines, lines...), append(out.files, files...)
		out.from = append(out.from, slices.Repeat([]string{pack}, len(lines))...)
	}
	if len(out.lines) == out.added {
		return part{}, false
	}
	title := func(release string) string { return origin.Title(h.facts.OS.ID, release) }
	what, missing := "was built for "+title(home), "this flaw"
	if home == "" {
		what, out.unplaced = "names no service pack", true
	}
	if len(here.lines) == 0 {
		missing = "the package"
	}
	out.why = what + ", and the feed does not name " + missing + " for " + title(h.facts.OS.VersionID)
	one := *p
	one.binaries = []binary{b}
	out.installed = &one
	return out, true
}

// dropSilent takes back "not affected" for the CVEs that one installed program has
// repaired, while another one is there that may have them too: rows of some release
// name it for the CVE, and those of the host do not. The update for that one may not
// be out. Python 3.11 is repaired, and nobody has said a word about Python 3.13.
// Every flaw of this kind is counted among those without a row. host.count does that
// for lines about source packages, and these feeds write about binary ones.
func (h *host) dropSilent() {
	if !slices.ContainsFunc(h.tables, (*table).fixesOnly) {
		return
	}
	type program struct {
		known    [][]ID
		answered map[ID]bool
	}
	programs := map[string]*program{}
	of := func(source string) *program {
		if programs[source] == nil {
			programs[source] = &program{known: [][]ID{h.d.known[source]}, answered: map[ID]bool{}}
		}
		return programs[source]
	}
	for name, fact := range h.facts.Pkg {
		if source, _ := kernels.Alias(fact.EffectiveSource(name), ""); !h.r.isKernel(name) {
			x := of(source)
			x.known = append(x.known, h.d.known[lineKey(name, true)])
		}
	}
	for _, list := range h.r.looked {
		for _, x := range list {
			if x.kernel || x.comp == nil {
				continue
			}
			for i, line := range x.lines {
				if x.unplaced && i >= x.added {
					break
				}
				for _, id := range line.all {
					of(x.source).answered[id] = true
				}
			}
		}
	}
	for _, x := range programs {
		for _, ids := range x.known {
			for _, id := range ids {
				if !x.answered[id] {
					delete(h.r.clean, id)
					h.r.withoutRow[id] = true
				}
			}
		}
	}
}
