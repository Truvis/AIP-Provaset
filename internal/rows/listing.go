package rows

import (
	"cmp"
	"slices"
	"time"

	"provaset/internal/model"
	"provaset/internal/origin"
)

// Listing is every CVE that the files can make a finding of, for a list that
// people search. It is about the files and not about a host.
type Listing struct {
	// Files are the rows files in use.
	Files []ListedFile
	// Packages are the names that ListedCVE.Packages counts into, sorted.
	Packages []string
	// CVEs are in ascending order of id.
	CVEs []ListedCVE
}

// ListedCVE is one CVE.
type ListedCVE struct {
	ID ID
	// Files and Packages are places in the lists of the Listing, ascending.
	Files    []uint16
	Packages []uint32
}

// ListedFile is one rows file with its numbers.
type ListedFile struct {
	Distro, Release string
	Feed            string
	FeedTime        time.Time
	URL, Licence    string
	// Complete is true when the feed was read in full.
	Complete bool
	// Fixed is the number of CVEs with a fixed version, Unfixed of those that
	// are affected and have none, Exploited of those that are known to be
	// exploited, and Packages of the packages they are in. A CVE with a fixed
	// version in one package and none in another counts as unfixed.
	Fixed, Unfixed, Exploited, Packages int
	// Lists is true when the feed names flaws without a fixed version at all.
	// Alpine does not.
	Lists bool
}

// releases are the files about releases. The line that a distribution develops
// on helps to judge a build, and no machine is said to run it.
func (d *Data) releases() []*table {
	return slices.DeleteFunc(slices.Clone(d.tables), func(t *table) bool { return origin.Developing(t.File.Entry.Release) })
}

// Listing goes through all rows once, one file after the other, so that the rows
// of one file at a time are in memory. With ten million of them that takes some
// seconds, and a caller keeps the result.
func (d *Data) Listing() *Listing {
	l := &Listing{}
	if d == nil {
		return l
	}
	type row struct {
		id   ID
		name uint32 // the place in the order in which the names come
		open bool   // there is no fixed version
	}
	numbers := map[string]uint32{}
	at := map[ID]int{} // place in l.CVEs
	var all []row
	for i, t := range d.releases() {
		e := t.File.Entry
		f := ListedFile{Distro: e.Distro, Release: e.Release, Feed: e.Feed, FeedTime: e.FeedTime, URL: e.URL, Licence: e.Licence, Complete: e.Complete != nil && *e.Complete}
		all = all[:0]
		t.File.each(func(lines []*packageLine) {
			name, seen := numbers[lines[0].name]
			if !seen {
				name = uint32(len(l.Packages))
				numbers[lines[0].name] = name
				l.Packages = append(l.Packages, lines[0].name)
			}
			used := false
			for _, line := range lines {
				for j := range line.groups {
					g := &line.groups[j]
					if g.kind == groupNotAffected {
						continue
					}
					f.Lists = f.Lists || g.kind == groupUnfixed && len(g.ids) > 0
					used = used || len(g.ids) > 0
					for _, id := range g.ids {
						all = append(all, row{id, name, g.fixed == ""})
					}
				}
			}
			if used {
				f.Packages++
			}
		})
		slices.SortFunc(all, func(a, b row) int { return cmp.Or(cmp.Compare(a.id, b.id), cmp.Compare(a.name, b.name)) })
		for rest := all; len(rest) > 0; {
			id, n, unfixed := rest[0].id, 0, false
			place, known := at[id]
			if !known {
				place = len(l.CVEs)
				at[id] = place
				l.CVEs = append(l.CVEs, ListedCVE{ID: id})
			}
			c := &l.CVEs[place]
			c.Files = append(c.Files, uint16(i))
			for ; n < len(rest) && rest[n].id == id; n++ {
				unfixed = unfixed || rest[n].open
				if n == 0 || rest[n].name != rest[n-1].name {
					c.Packages = append(c.Packages, rest[n].name)
				}
			}
			if len(c.Files) > 1 {
				slices.Sort(c.Packages)
				c.Packages = slices.Compact(c.Packages)
			}
			if unfixed {
				f.Unfixed++
			} else {
				f.Fixed++
			}
			if _, exploited := d.kev[id]; exploited {
				f.Exploited++
			}
			rest = rest[n:]
		}
		l.Files = append(l.Files, f)
	}
	// The names get their place in the order of the alphabet.
	order := make([]uint32, len(l.Packages))
	for i := range order {
		order[i] = uint32(i)
	}
	slices.SortFunc(order, func(a, b uint32) int { return cmp.Compare(l.Packages[a], l.Packages[b]) })
	place, names := make([]uint32, len(order)), make([]string, len(order))
	for i, was := range order {
		place[was], names[i] = uint32(i), l.Packages[was]
	}
	l.Packages = names
	for i := range l.CVEs {
		c := &l.CVEs[i]
		for j, was := range c.Packages {
			c.Packages[j] = place[was]
		}
		slices.Sort(c.Packages)
		c.Files, c.Packages = slices.Clip(c.Files), slices.Clip(c.Packages)
	}
	slices.SortFunc(l.CVEs, func(a, b ListedCVE) int { return cmp.Compare(a.ID, b.ID) })
	if len(l.Packages) == 0 {
		l.Packages = nil
	}
	return l
}

// Meta returns what the CVE record says about an id of any form.
func (d *Data) Meta(id string) (Meta, bool) {
	c, ok := ParseCVE(id)
	if !ok {
		return Meta{}, false
	}
	return d.MetaOf(c)
}

// MetaOf is Meta for an id that was read already.
func (d *Data) MetaOf(id ID) (Meta, bool) {
	if d == nil {
		return Meta{}, false
	}
	m, ok := d.meta[id.Year()]
	if !ok {
		return Meta{}, false
	}
	v, ok := m.file.meta[id]
	return v, ok
}

// Exploited reports whether the catalogue of known exploited ones has the CVE.
func (d *Data) Exploited(id ID) bool {
	if d == nil {
		return false
	}
	_, ok := d.kev[id]
	return ok
}

// Platforms returns the table of the releases with the day on which their
// support ends.
func (d *Data) Platforms() []model.PlatformSupport {
	if d == nil {
		return nil
	}
	return d.platforms
}
