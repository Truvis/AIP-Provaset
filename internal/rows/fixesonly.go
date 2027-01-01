package rows

import (
	"fmt"
	"slices"

	"provaset/internal/kernels"
	"provaset/internal/origin"
)

// The rows of SUSE have two sources. Its OVAL files (suse-oval) name open flaws, and
// its records of updates (suse-osv) fill what those lack. Two kinds of files know a
// flaw only from the day on that its repair is out: the one of Tumbleweed, whose OVAL
// file has no open flaw at all (suse-oval-updates), and that of any release for which
// the OVAL files could not be had, so that the records stand alone. A flaw without an
// update is in no row there, and the report says so on every host.
//
// Amazon Linux (amazon-alas), AlmaLinux (almalinux-errata), Rocky Linux (rocky-updateinfo)
// and Alpine (alpine-secdb) have files of the second kind too. Their advisories and their
// database name what an update repairs. What is open stands on pages that are not read, or
// nowhere. Counted on the files of 2026-12-25: 53,306, 51,963 and 55,851 fixed flaws of
// the last three, and not one that is open.
//
// Two rules hold for all of them, because they are silent now and then about something
// that the maker knows:
//
//   - Silence is not "not affected": not in the count, and not for a detection that
//     asks the rows (dropSilent). Data.Complete is false for them, whatever the index says.
//   - What a service pack repaired before it came out can be in no row of it. A
//     package that an older one left on the machine is looked up in the rows of that
//     one too (withOlderPacks).

// fixesOnly holds the feeds that name only flaws with an update, by the name in the
// header. A test holds the table against the files of a content set.
var fixesOnly = map[string]bool{
	"suse-osv": true, "suse-oval-updates": true, "amazon-alas": true,
	"almalinux-errata": true, "rocky-updateinfo": true, "alpine-secdb": true,
}

// ofSUSE reports whether a file is from one of the two sources of SUSE, or from another
// feed that writes about binary packages alone. The second rule finds no older service
// pack for those.
func (t *table) ofSUSE() bool { return binaryFirst[t.File.Entry.Feed] }

func (t *table) fixesOnly() bool { return fixesOnly[t.File.Entry.Feed] }

// FixesOnly reports whether a feed names only flaws that an update repairs.
func FixesOnly(feed string) bool { return fixesOnly[feed] }

// FixesOnlyText says it in a report. platform is the release.
func FixesOnlyText(platform string) string {
	return "the version data for " + platform + " knows only flaws that an update repairs. The machine can have flaws without an update, and this report does not list them"
}

// NoOpenText says for Windows, a system or a program that its rows name no flaw without a
// repair. Makers publish a flaw when the update is out.
func NoOpenText(what string) string {
	return "the version data for " + what + " does not say which flaws have no repair yet. The machine can have flaws that this report does not list"
}

// extended holds the feeds about releases that their distribution has stopped to
// support, with what a reader has to know about the updates that they name.
var extended = map[string]string{
	"debian-elts": "the version data for %s is from Extended LTS (Freexian). A repair that came after the support of Debian ended is in the repository of Freexian, and the ones of Debian do not have it. About packages that nobody supports any more the data has no answer",
}

// ExtendedText returns the sentence for a feed about a release without support, ""
// for every other feed. platform is the release.
func ExtendedText(feed, platform string) string {
	if text, ok := extended[feed]; ok {
		return fmt.Sprintf(text, platform)
	}
	return ""
}

// withOlderPacks adds the rows of older service packs to those of the host, for one
// build that can be from one of them. The rows of the host decide first. ok is false
// when there is nothing to add.
func (h *host) withOlderPacks(p *installed, b binary, here part) (out part, ok bool) {
	var have []string
	for _, t := range h.d.tablesOf(h.facts.OS.ID) {
		if t.ofSUSE() {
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
	if !slices.ContainsFunc(h.tables, (*table).ofSUSE) {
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
