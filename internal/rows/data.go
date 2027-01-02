package rows

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"provaset/internal/applies"
	"provaset/internal/kernelparts"
	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Loaded is one bundle of the index with the copy that is used for it.
type Loaded struct {
	// Entry is what the index lists.
	Entry model.Bundle
	// File is the copy in use. Nil when there is none. File.Entry differs
	// from Entry when an older copy is used.
	File *File
	// Status says which copy File is.
	Status model.BundleStatus
	// Reason says why Entry is not in use. Empty for StatusCurrent.
	Reason string
}

// Data is the feed data of one content set. It is read-only.
type Data struct {
	loaded    []Loaded
	tables    []*table            // rows files, the more specific release first
	byDistro  map[string][]*table // the same, the older release first
	meta      map[string]meta     // by CVE year
	kev       map[ID]KEV
	threats   map[ID][]model.ThreatReport // reports that prove the exploitation of a CVE
	attacks   map[model.AttackFeed]*attackFile
	notes     map[ID]*note
	platforms []model.PlatformSupport
	retired   []model.Retired
	// threatsOff is true for an organisation that does not want the links.
	threatsOff bool
	// others are the files about Windows, systems, programs and libraries.
	others others
	// kernel says in which part of the kernel a flaw is. Nil when the content does not.
	kernel *kernelparts.Map
	// applies say for the flaws of a release what they take.
	applies []*applies.File
	// known lists, per source package, every CVE that some release has an
	// affected row for.
	known map[string][]ID
	// binaries are the binary packages that a file of a distribution has a line about.
	binaries map[string]map[string]struct{}
	// revoked are the CVEs that the index takes back, and rowsBack the single
	// rows.
	revoked  map[ID]bool
	rowsBack map[rowKey]bool
	// named is every CVE that a file names, made when it is first asked for.
	named func() map[ID]struct{}
	// machine is set when the rows of one target come from its own package manager.
	// See machine.go.
	machine *aboutMachine
}

type meta struct {
	file *File
	url  string
}

type table struct {
	*Loaded
	// skipped holds the reason per package whose line was not used, and
	// nameless how many lines did not even name one.
	skipped  map[string]string
	nameless int
	// asked is set in the data for one machine (Data.For).
	asked *asked
}

// New puts the files of one content set together and takes out the ids and the
// single rows that the index withdraws. A revoked detection takes nothing out:
// the rows speak again in its place. The files must not be used in another Data afterwards.
func New(loaded []Loaded, idx *model.Index) *Data { return NewFrom(NewShelf(idx), loaded, idx) }

// NewFrom is New for files of which some were put on a shelf before.
func NewFrom(shelf *Shelf, loaded []Loaded, idx *model.Index) *Data {
	d := &Data{loaded: loaded, meta: map[string]meta{}, known: shelf.known, binaries: shelf.binaries, byDistro: map[string][]*table{}}
	if idx != nil {
		d.platforms, d.retired = idx.Platforms, idx.Retired
	}
	for i := range loaded {
		l := &loaded[i]
		if l.File == nil {
			continue
		}
		switch l.File.Entry.Kind {
		case model.BundleRows:
			if l.File.other != nil {
				d.others.put(l, shelf.back)
				break
			}
			t := &table{Loaded: l, skipped: map[string]string{}}
			for _, s := range l.File.Skipped {
				if s.Name == "" {
					t.nameless++
				} else {
					t.skipped[s.Name] = s.Reason
				}
			}
			d.tables = append(d.tables, t)
			for _, lines := range l.File.packages {
				if lines[0].binary {
					shelf.binary(l.File.Entry.Distro, []string{lines[0].name})
				}
			}
		case model.BundleMeta:
			d.meta[l.File.Entry.Year] = meta{file: l.File, url: l.File.Entry.URL}
		case model.BundleSignals:
			d.kev = l.File.kev
		case model.BundleIntel:
			if d.threats == nil {
				d.threats = map[ID][]model.ThreatReport{}
			}
			for id, list := range l.File.threats {
				d.threats[id] = append(d.threats[id], list...)
			}
			if l.File.notes != nil {
				d.notes = l.File.notes
			}
		case model.BundleAttacks:
			if d.attacks == nil {
				d.attacks = map[model.AttackFeed]*attackFile{}
			}
			l.File.attacks.leaves(l.File.Skipped)
			d.attacks[l.File.attacks.feed] = l.File.attacks
		case model.BundleKernel:
			d.kernel = l.File.kernel
		case model.BundleApplies:
			d.applies = append(d.applies, l.File.applies)
		}
	}
	d.revoke(shelf.back)
	slices.SortStableFunc(d.tables, byPlace)
	for _, t := range d.tables {
		d.byDistro[t.File.Entry.Distro] = append(d.byDistro[t.File.Entry.Distro], t)
	}
	for _, list := range d.byDistro {
		sortReleases(list)
	}
	d.index()
	d.named = sync.OnceValue(func() map[ID]struct{} { return d.names(shelf.named) })
	return d
}

type rowKey struct {
	distro, release, name, module string
	id                            ID
}

// revoke removes the ids and the single rows that the index takes back. For the
// files on the shelf that was done when they were put there.
func (d *Data) revoke(back takenBack) {
	d.revoked, d.rowsBack = back.ids, back.rows
	for id := range back.ids {
		delete(d.kev, id)
		delete(d.threats, id)
		delete(d.notes, id)
		for _, f := range d.attacks {
			f.forget(id)
		}
	}
	var wg sync.WaitGroup
	for _, t := range d.tables {
		if t.File.shelf == nil {
			wg.Go(func() { back.from(t.File) })
		}
	}
	wg.Wait()
}

// names adds every CVE that a file has a statement about to those of the files on
// the shelf.
func (d *Data) names(out map[ID]struct{}) map[ID]struct{} {
	for _, t := range d.tables {
		for _, lines := range t.File.packages {
			for _, line := range lines {
				for _, id := range line.all {
					out[id] = struct{}{}
				}
			}
		}
	}
	return out
}

// stillNames reports whether some release or package has a statement about a
// CVE. It says yes when a file or a line could not be read: what is missing
// there is no statement.
func (d *Data) stillNames(id ID) bool {
	if _, ok := d.named()[id]; ok {
		return true
	}
	return slices.ContainsFunc(d.loaded, func(l Loaded) bool {
		return l.Entry.Kind == model.BundleRows && (l.File == nil || len(l.File.Skipped) > 0)
	})
}

// index completes known with the files that are not on the shelf. A release whose
// feed has no row for a CVE of an installed package makes no statement about it,
// and the report gives the number of those CVEs.
func (d *Data) index() {
	parts := map[string][][]ID{}
	for _, t := range d.tables {
		if !t.File.tellsKnown() {
			continue
		}
		for name, lines := range t.File.packages {
			for _, line := range lines {
				if ids := line.affected(); len(ids) > 0 {
					parts[name] = append(parts[name], ids)
				}
			}
		}
	}
	names := make([]string, 0, len(parts))
	for name := range parts {
		names = append(names, name)
	}
	results := make([][]ID, len(names))
	next := make(chan int)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range next {
				all := slices.Concat(parts[names[i]]...)
				slices.Sort(all)
				results[i] = slices.Clip(slices.Clone(slices.Compact(all)))
			}
		})
	}
	for i := range names {
		next <- i
	}
	close(next)
	wg.Wait()
	for i, name := range names {
		d.known[name] = union(d.known[name], results[i])
	}
}

// Bundles describes every bundle of the index for the report, in index
// order.
func (d *Data) Bundles() []model.BundleInfo {
	if d == nil {
		return nil
	}
	out := make([]model.BundleInfo, 0, len(d.loaded))
	for i := range d.loaded {
		out = append(out, d.loaded[i].info())
	}
	return out
}

// KernelParts says in which part of the kernel a flaw is. Nil when the content does not.
func (d *Data) KernelParts() *kernelparts.Map {
	if d == nil {
		return nil
	}
	return d.kernel
}

// rebuilds are the distributions whose packages are those of another one, built again.
var rebuilds = map[string]string{"almalinux": "rhel", "rocky": "rhel", "centos": "rhel"}

// Applies says what the flaws of a machine take. Nil when the content does not know its
// release. The file of RHEL holds for its rebuilds where they have none of their own: a flaw
// takes the same there, and the machine is asked itself.
func (d *Data) Applies(os *model.OSFact) *applies.File {
	if d == nil || os == nil {
		return nil
	}
	for _, id := range []string{os.ID, rebuilds[os.ID]} {
		var best *applies.File
		for _, f := range d.applies {
			if f.Distro == id && model.ReleaseMatches(f.Release, os.VersionID) && (best == nil || len(f.Release) > len(best.Release)) {
				best = f
			}
		}
		if best != nil {
			return best
		}
	}
	return nil
}

// Needs says what somebody needs to use a flaw of a package, as its reader wrote it down for
// a release. "" when nobody has read it.
func (d *Data) Needs(distro, release, source, id string) string {
	source, _ = kernels.Alias(source, "")
	if l, ok := d.Applies(&model.OSFact{ID: distro, VersionID: release}).Of(source, id, ""); ok {
		return l.Needs
	}
	return ""
}

// maxNamedLines is how many skipped lines a report names per file.
const maxNamedLines = MaxBadLines

func (l *Loaded) info() model.BundleInfo {
	e := l.Entry
	if l.File != nil {
		e = l.File.Entry
	}
	b := model.BundleInfo{
		Path: e.Path, Kind: e.Kind, Status: l.Status, Reason: l.Reason,
		Distro: e.Distro, Release: e.Release, Complete: e.Complete, Year: e.Year,
		Feed: e.Feed, FeedTime: e.FeedTime, URL: e.URL, Licence: e.Licence,
	}
	if e.Batch != nil {
		b.ApprovedBy = e.Batch.ApprovedBy
	}
	if l.File == nil {
		return b
	}
	b.Records = e.Records - len(l.File.Skipped)
	b.Rows = l.File.Rows
	for _, s := range l.File.Skipped[:min(len(l.File.Skipped), maxNamedLines)] {
		b.Skipped = append(b.Skipped, model.SkippedLine{Line: s.Line, Name: s.Name, Reason: s.Reason})
	}
	return b
}

// KEV returns the entry of the catalogue of known exploited vulnerabilities
// for an id of any form.
func (d *Data) KEV(id string) (KEV, bool) {
	if d == nil {
		return KEV{}, false
	}
	c, ok := ParseCVE(id)
	if !ok {
		return KEV{}, false
	}
	k, ok := d.kev[c]
	return k, ok
}

// Support returns the entry of the platform table for a release, the most
// specific one when several fit. ok is false when the table says nothing
// about the release.
func (d *Data) Support(os *model.OSFact) (best model.PlatformSupport, ok bool) {
	if d == nil || os == nil {
		return best, false
	}
	for _, p := range d.platforms {
		if p.Distro == os.ID && model.ReleaseMatches(p.Release, os.VersionID) && (!ok || len(p.Release) > len(best.Release)) {
			best, ok = p, true
		}
	}
	return best, ok
}

// Ended reports whether the support that p describes was over at now. The
// last day of support counts in full, in UTC.
func Ended(p model.PlatformSupport, now time.Time) bool {
	last, err := time.Parse(time.DateOnly, p.EndOfSupport)
	return err == nil && !now.UTC().Before(last.AddDate(0, 0, 1))
}

// tablesFor returns the rows files of a release, the most specific first.
func (d *Data) tablesFor(os *model.OSFact) []*table {
	if d == nil || os == nil {
		return nil
	}
	var out []*table
	for _, t := range d.tables {
		if e := t.File.Entry; e.Distro == os.ID && model.ReleaseMatches(e.Release, os.VersionID) {
			out = append(out, t)
		}
	}
	return out
}

// HasRows reports whether there are rows for any release, system or program.
func (d *Data) HasRows() bool {
	return d != nil && len(d.tables)+len(d.others.windows)+len(d.others.systems)+len(d.others.parts) > 0
}

// Covers reports whether there are rows for a release.
func (d *Data) Covers(os *model.OSFact) bool { return len(d.tablesFor(os)) > 0 }

// Complete reports whether a feed was read in full for a release, so that its silence says
// something. That of a feed which names only flaws with an update never does.
func (d *Data) Complete(os *model.OSFact) bool {
	return slices.ContainsFunc(d.tablesFor(os), func(t *table) bool {
		return t.File.Entry.Complete != nil && *t.File.Entry.Complete && !t.fixesOnly()
	})
}

// Extended reports whether the rows of a release come from a feed that goes on
// after its distribution has stopped to support it.
func (d *Data) Extended(os *model.OSFact) bool {
	return slices.ContainsFunc(d.tablesFor(os), func(t *table) bool { return extended[t.File.Entry.Feed] != "" })
}

// ForSubscribers reports whether the rows of a release go on after its end with what
// subscribers of the distribution get: those of Ubuntu do, for Ubuntu Pro.
func (d *Data) ForSubscribers(os *model.OSFact) bool {
	return os != nil && os.ID == "ubuntu" && d.Covers(os)
}

// missingFor returns the bundles of the index that hold rows of a release and
// have no usable copy.
func (d *Data) missingFor(os *model.OSFact) []Loaded {
	if d == nil || os == nil {
		return nil
	}
	var out []Loaded
	for _, l := range d.loaded {
		if l.File == nil && l.Entry.Kind == model.BundleRows && l.Entry.Distro == os.ID && model.ReleaseMatches(l.Entry.Release, os.VersionID) {
			out = append(out, l)
		}
	}
	return out
}

func since(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func platform(os *model.OSFact) string {
	if os.VersionID == "" {
		return os.ID
	}
	return fmt.Sprintf("%s %s", os.ID, os.VersionID)
}
