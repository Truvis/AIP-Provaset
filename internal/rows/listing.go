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

// Listing goes through all rows once. With two million of them that takes
// about a second, so a caller keeps the result.
func (d *Data) Listing() *Listing {
	l := &Listing{}
	if d == nil {
		return l
	}
	tables := d.releases()
	type row struct {
		id   ID
		rest uint64 // file, package and whether a fixed version exists
	}
	const (
		open      = 1
		nameShift = 1
		fileShift = 40
	)
	numbers := map[string]uint32{}
	for _, t := range tables {
		for _, lines := range t.File.packages {
			numbers[lines[0].name] = 0
		}
	}
	for name := range numbers {
		l.Packages = append(l.Packages, name)
	}
	slices.Sort(l.Packages)
	for i, name := range l.Packages {
		numbers[name] = uint32(i)
	}
	total := 0
	for _, t := range tables {
		total += t.File.Rows
	}
	all := make([]row, 0, total)
	for i, t := range tables {
		e := t.File.Entry
		l.Files = append(l.Files, ListedFile{Distro: e.Distro, Release: e.Release, Feed: e.Feed, FeedTime: e.FeedTime, URL: e.URL, Licence: e.Licence, Complete: e.Complete != nil && *e.Complete})
		for _, lines := range t.File.packages {
			used := false
			for _, line := range lines {
				for j := range line.groups {
					g := &line.groups[j]
					if g.kind == groupNotAffected {
						continue
					}
					rest := uint64(i)<<fileShift | uint64(numbers[line.name])<<nameShift
					if g.fixed == "" {
						rest |= open
					}
					if g.kind == groupUnfixed && len(g.ids) > 0 {
						l.Files[i].Lists = true
					}
					used = used || len(g.ids) > 0
					for _, id := range g.ids {
						all = append(all, row{id, rest})
					}
				}
			}
			if used {
				l.Files[i].Packages++
			}
		}
	}
	slices.SortFunc(all, func(a, b row) int { return cmp.Or(cmp.Compare(a.id, b.id), cmp.Compare(a.rest, b.rest)) })
	for len(all) > 0 {
		n := 1
		for n < len(all) && all[n].id == all[0].id {
			n++
		}
		c := ListedCVE{ID: all[0].id}
		_, exploited := d.kev[c.ID]
		unfixed := false
		for i, r := range all[:n] {
			file, name := uint16(r.rest>>fileShift), uint32(r.rest&(1<<fileShift-1)>>nameShift)
			unfixed = unfixed || r.rest&open != 0
			if i == n-1 || uint16(all[i+1].rest>>fileShift) != file {
				c.Files = append(c.Files, file)
				f := &l.Files[file]
				if unfixed {
					f.Unfixed++
				} else {
					f.Fixed++
				}
				if exploited {
					f.Exploited++
				}
				unfixed = false
			}
			c.Packages = append(c.Packages, name)
		}
		slices.Sort(c.Packages)
		c.Packages = slices.Clip(slices.Compact(c.Packages))
		l.CVEs = append(l.CVEs, c)
		all = all[n:]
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
