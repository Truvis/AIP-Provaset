package rows

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/origin"
)

// Naming says where the version data has a statement about one CVE, next to the
// release of one host. It answers "what is this CVE about" and says nothing
// about what is installed.
type Naming struct {
	// Here are the packages of the statements for the release, Distro those for
	// other releases of the distribution, each list sorted.
	Here, Distro []string
	// Others are the other releases that have a statement: "ubuntu 24.04".
	Others []string
	// Feed is the feed of the release, FeedTime its date, and Complete whether it
	// was read in full. Covered is false when there is no data for the release.
	Feed              string
	FeedTime          time.Time
	Covered, Complete bool
	// Lost is why a file with rows of the release cannot be used, "" when all can.
	Lost string
	// TakenBack is true when the content has withdrawn what it said.
	TakenBack bool
	// Programs are the programs and libraries outside of packages, and Systems the systems
	// of devices, that the content has a statement about, each list sorted.
	Programs, Systems []string
	// Windows is true when the rows of the Windows release have a statement.
	Windows bool
}

// Named looks one CVE up for the release of a host. It goes through every
// package, which takes some milliseconds, so a caller that asks about many hosts
// of one release keeps the answer.
func (d *Data) Named(id string, os *model.OSFact) Naming {
	var n Naming
	c, ok := ParseCVE(id)
	if d == nil || !ok || os == nil {
		return n
	}
	n.TakenBack = d.revoked[c]
	d.others.naming(&n, c, os)
	if lost := d.missingFor(os); len(lost) > 0 {
		n.Lost = "the version data " + lost[0].Entry.Path + " cannot be used: " + lost[0].Reason
	}
	own := d.tablesFor(os)
	if n.Covered = len(own) > 0; n.Covered {
		n.Feed, n.FeedTime, n.Complete = own[0].File.Entry.Feed, own[0].File.Entry.FeedTime, d.Complete(os)
	}
	here, distro := map[string]bool{}, map[string]bool{}
	for _, t := range d.tables {
		if origin.Developing(t.File.Entry.Release) {
			continue
		}
		into := distro
		if slices.Contains(own, t) {
			into = here
		}
		found := false
		t.File.about(c, func(lines []*packageLine) {
			for _, line := range lines {
				if _, has := slices.BinarySearch(line.all, c); has {
					found = true
					if t.File.Entry.Distro == os.ID {
						into[line.name] = true
					}
				}
			}
		})
		if found && !slices.Contains(own, t) {
			n.Others = append(n.Others, strings.TrimSpace(t.File.Entry.Distro+" "+t.File.Entry.Release))
		}
	}
	n.Here, n.Distro = slices.Sorted(maps.Keys(here)), slices.Sorted(maps.Keys(distro))
	slices.Sort(n.Others)
	n.Others = slices.Compact(n.Others)
	return n
}

// Beside returns the programs, the libraries, and the systems other than Linux
// distributions that the content has a statement about for one CVE. No list of packages
// has them. It goes through every file, so a caller keeps the answer.
func (d *Data) Beside(id string) []string {
	c, ok := ParseCVE(id)
	if d == nil || !ok || d.revoked[c] {
		return nil
	}
	var n Naming
	d.others.naming(&n, c, &model.OSFact{})
	return slices.Concat(n.Programs, n.Systems)
}

// naming adds what the files of format 1.3 say. What the index takes back is left out.
func (o *others) naming(n *Naming, id ID, os *model.OSFact) {
	seen := map[*Maker]bool{}
	of := func(m *Maker) (names []string) {
		if seen[m] || m.back.ids[id] {
			return nil
		}
		seen[m] = true
		e := m.File.Entry
		return slices.DeleteFunc(m.file.Naming(id), func(name string) bool { return m.back.rows[rowKey{e.Distro, e.Release, name, "", id}] })
	}
	for _, m := range o.systems {
		n.Systems = append(n.Systems, of(m)...)
	}
	for _, files := range o.parts {
		for _, m := range files {
			n.Programs = append(n.Programs, of(m)...)
		}
	}
	slices.Sort(n.Systems)
	slices.Sort(n.Programs)
	n.Systems, n.Programs = slices.Compact(n.Systems), slices.Compact(n.Programs)
	if l := o.windows[os.ID+" "+os.VersionID]; l != nil && !n.TakenBack {
		kept, text := l.File.other.windows, []byte(`"`+strings.TrimPrefix(id.String(), "CVE-")+`"`)
		for i := 0; i < kept.Len() && !n.Windows; i++ {
			n.Windows = bytes.Contains(kept.Open(i), text)
		}
	}
}

// Open reports whether an installed package that could not be compared can have
// the CVE, and why it could not be. packages are those that the CVE is about.
func (r *HostResult) Open(id string, packages []string) (why string, open bool) {
	c, ok := ParseCVE(id)
	if !ok || r == nil || r.facts.OS == nil || r.data == nil || len(r.data.tablesOf(r.facts.OS.ID)) == 0 {
		return "", false
	}
	return r.stillOpen(c, packages)
}

// Only returns facts with those of the installed packages that a decision about
// some packages can depend on: the packages themselves, everything that was
// built from the same source, every kernel and every live patch of one. A question about one CVE on
// hundreds of hosts then does not compare hundreds of packages on each. The
// answer is that of the full list, which a test holds.
func Only(facts *model.Facts, names []string) *model.Facts {
	if facts == nil || facts.Pkg == nil {
		return facts
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	some := *facts
	some.Pkg = map[string]model.PkgFact{}
	// A name can stand for a source package, a binary one, or one of several that
	// come from a source.
	for name, p := range facts.Pkg {
		if source, _ := kernels.Alias(p.EffectiveSource(name), ""); want[name] {
			want[source] = true
		}
	}
	for name, p := range facts.Pkg {
		source, _ := kernels.Alias(p.EffectiveSource(name), "")
		if want[source] || kernelPart(name, source, p) {
			some.Pkg[name] = p
		}
	}
	return &some
}

func kernelPart(name, source string, p model.PkgFact) bool {
	if kernels.IsLivePatch(name) {
		return true
	}
	for _, eco := range []model.Ecosystem{model.EcosystemDeb, model.EcosystemRPM, model.EcosystemAPK} {
		if (p.Manager == "" || eco.Manager() == p.Manager) && (kernels.IsImage(eco, name) || kernels.IsModules(eco, name) || kernels.IsSource(eco, source)) {
			return true
		}
	}
	return false
}
