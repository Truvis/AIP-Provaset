package rows

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"provaset/internal/model"
	"provaset/internal/origin"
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
	loaded   []Loaded
	tables   []*table            // rows files, the more specific release first
	byDistro map[string][]*table // the same, the older release first
	meta     map[string]meta     // by CVE year
	kev      map[ID]KEV
	threats  map[ID][]model.ThreatReport // reports that prove the exploitation of a CVE
	attacks  map[model.AttackFeed]*attackFile
	notes    map[ID]*note
	// threatsOff is true for an organisation that does not want the links.
	threatsOff bool
	platforms  []model.PlatformSupport
	// known lists, per source package, every CVE that some release has an
	// affected row for.
	known map[string][]ID
	// revoked are the CVEs that the index takes back, and rowsBack the single
	// rows.
	revoked  map[ID]bool
	rowsBack map[rowKey]bool
	// named is every CVE that a file names, made when it is first asked for.
	named func() map[ID]struct{}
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
}

// New puts the files of one content set together and takes out the ids and the
// single rows that the index withdraws. A revoked detection takes nothing out:
// the rows speak again in its place. The files must not be used in another Data afterwards.
func New(loaded []Loaded, idx *model.Index) *Data {
	d := &Data{loaded: loaded, meta: map[string]meta{}, known: map[string][]ID{}, byDistro: map[string][]*table{}}
	if idx != nil {
		d.platforms = idx.Platforms
	}
	for i := range loaded {
		l := &loaded[i]
		if l.File == nil {
			continue
		}
		switch l.File.Entry.Kind {
		case model.BundleRows:
			t := &table{Loaded: l, skipped: map[string]string{}}
			for _, s := range l.File.Skipped {
				if s.Name == "" {
					t.nameless++
				} else {
					t.skipped[s.Name] = s.Reason
				}
			}
			d.tables = append(d.tables, t)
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
		}
	}
	if idx != nil {
		d.revoke(idx)
	}
	slices.SortStableFunc(d.tables, func(a, b *table) int {
		return cmp.Or(strings.Compare(a.File.Entry.Distro, b.File.Entry.Distro),
			-cmp.Compare(len(a.File.Entry.Release), len(b.File.Entry.Release)),
			strings.Compare(a.File.Entry.Release, b.File.Entry.Release))
	})
	for _, t := range d.tables {
		d.byDistro[t.File.Entry.Distro] = append(d.byDistro[t.File.Entry.Distro], t)
	}
	for _, list := range d.byDistro {
		sortReleases(list)
	}
	d.index()
	d.named = sync.OnceValue(d.names)
	return d
}

type rowKey struct {
	distro, release, name, module string
	id                            ID
}

// revoke removes the ids and the single rows that the index takes back.
func (d *Data) revoke(idx *model.Index) {
	ids := map[ID]bool{}
	for _, w := range idx.Withdrawn {
		if id, ok := ParseCVE(w.ID); ok {
			ids[id] = true
		}
	}
	keys := map[rowKey]bool{}
	d.revoked, d.rowsBack = ids, keys
	names := map[string]bool{}
	for _, r := range idx.RevokedRows {
		if id, ok := ParseCVE(r.ID); ok {
			keys[rowKey{r.Distro, r.Release, r.Package, r.Module, id}] = true
			names[r.Package] = true
		}
	}
	if len(ids) == 0 && len(keys) == 0 {
		return
	}
	for id := range ids {
		delete(d.kev, id)
		delete(d.threats, id)
		delete(d.notes, id)
		for _, f := range d.attacks {
			f.forget(id)
		}
	}
	var wg sync.WaitGroup
	for _, t := range d.tables {
		wg.Go(func() {
			f := t.File
			for _, lines := range f.packages {
				name := lines[0].name // a row is taken back for a source and a binary package alike
				byRow := names[name]
				if len(ids) == 0 && !byRow {
					continue
				}
				for _, line := range lines {
					gone := func(id ID) bool {
						return ids[id] || byRow && keys[rowKey{f.Entry.Distro, f.Entry.Release, name, line.module, id}]
					}
					if !slices.ContainsFunc(line.all, gone) {
						continue
					}
					line.all = slices.DeleteFunc(line.all, gone)
					for i := range line.groups {
						n := len(line.groups[i].ids)
						line.groups[i].ids = slices.DeleteFunc(line.groups[i].ids, gone)
						f.Rows -= n - len(line.groups[i].ids)
					}
				}
			}
		})
	}
	wg.Wait()
}

// names collects every CVE that a file has a statement about.
func (d *Data) names() map[ID]struct{} {
	out := map[ID]struct{}{}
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

// index builds known. A release whose feed has no row for a CVE of an
// installed package makes no statement about it, and the report gives the
// number of those CVEs.
func (d *Data) index() {
	parts := map[string][][]ID{}
	for _, t := range d.tables {
		if t.File.packageKind != model.PackageSource || origin.Developing(t.File.Entry.Release) {
			continue
		}
		for name, lines := range t.File.packages {
			for _, line := range lines {
				for _, g := range line.groups {
					if g.kind != groupNotAffected && g.kind != groupUndetermined && len(g.ids) > 0 {
						parts[name] = append(parts[name], g.ids)
					}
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
		d.known[name] = results[i]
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

// HasRows reports whether there are rows for any release.
func (d *Data) HasRows() bool { return d != nil && len(d.tables) > 0 }

// Covers reports whether there are rows for a release.
func (d *Data) Covers(os *model.OSFact) bool { return len(d.tablesFor(os)) > 0 }

// Complete reports whether a feed was read in full for a release.
func (d *Data) Complete(os *model.OSFact) bool {
	return slices.ContainsFunc(d.tablesFor(os), func(t *table) bool {
		return t.File.Entry.Complete != nil && *t.File.Entry.Complete
	})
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
