package rows

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Outcome is what became of a finding that an earlier scan of the host had.
type Outcome int

const (
	// Open: the rows still list the CVE. Data.Finding has the finding.
	Open Outcome = iota
	// Settled: a row was compared and the host does not have the flaw, or the
	// package is not installed any more. Answer.Finding says which.
	Settled
	// NotLooked: the CVE could not be decided here. Answer.Reason says why.
	// The earlier finding still counts.
	NotLooked
	// Withdrawn: the content makes no statement about the CVE on this host any
	// more. That is no fix. Answer.Reason says what is gone.
	Withdrawn
)

// Question names an earlier finding.
type Question struct {
	// ID is the CVE, or the id of a detection that has left the content.
	ID string
	// Packages are the packages that the finding was about, by the names that
	// rows use: source packages, or binary ones for rows about these. Without
	// a name nothing can show that the flaw is gone.
	Packages []string
	// Distro and Release are those of the row that the finding rests on.
	Distro, Release string
	// Feed is true for a finding that rests on version data and not on a
	// detection. Nothing but the rows can close it.
	Feed bool
	// Except are source packages that a detection answers for, under an alias.
	// Rows for them are left out.
	Except map[string]bool
}

// Answer decides an earlier finding.
type Answer struct {
	Outcome Outcome
	// Finding is set for Settled: verdict not_affected with the row and the
	// installed version, or not_applicable.
	Finding *model.Finding
	// Reason is set for NotLooked and Withdrawn.
	Reason string
}

// Answer says what became of a CVE that had a finding on the host before. A
// scan lists what is there. What is not in the list can be fixed, can be
// unknown, or can have left the feed, and only the rows can tell these apart:
//
//   - A package of the finding that could not be compared leaves it open,
//     whatever other packages say.
//   - A row that was compared settles it, and so does a package that is gone.
//     Compared means by the rule of package origin: a row of another release
//     than that of the build settles nothing.
//   - The content takes a statement back by name (withdrawn, revoked_rows), or
//     when a feed that was read in full names the CVE nowhere any more. While it
//     still names the CVE for another package or release, a finding of the
//     version data stays open: a row can get lost on the way. The same goes for
//     data that is gone as a whole.
//   - A finding of a detection that has left the content (Question.Feed is
//     false) ends when the rows have nothing to say about it.
func (d *Data) Answer(r *HostResult, q Question) Answer {
	notLooked := func(why string) Answer { return Answer{Outcome: NotLooked, Reason: clip(why, 400)} }
	withdrawn := func(why string) Answer { return Answer{Outcome: Withdrawn, Reason: clip(why, 400)} }
	silence := func(why string) Answer {
		if q.Feed {
			return notLooked(why)
		}
		return withdrawn(why)
	}
	os := r.facts.OS
	switch {
	case d == nil:
		return silence("the content has no version data any more")
	case os == nil:
		return notLooked("the distribution could not be read")
	case r.facts.Pkg == nil:
		return notLooked("the list of installed packages could not be read")
	}
	id, ok := ParseCVE(q.ID)
	if !ok {
		return withdrawn("the content has no detection with this id any more")
	}
	if state := r.State(q.ID, q.Except); state == Affected || state == Undetermined {
		return Answer{Outcome: Open}
	}
	if d.revoked[id] {
		return withdrawn("the content takes back everything about this CVE")
	}
	if d.rowTakenBack(id, os, q.Packages) && !r.isClean(id) {
		return withdrawn("the content takes back what it said about this CVE and " + strings.Join(q.Packages, ", "))
	}
	if lost := d.missingFor(os); len(lost) > 0 {
		return notLooked("the version data " + lost[0].Entry.Path + " cannot be used: " + lost[0].Reason)
	}
	tables := d.tablesFor(os)
	if len(tables) == 0 {
		// The rows of another release decide about the builds that are from it.
		if f := r.compared(id, q.Packages); f != nil {
			return Answer{Outcome: Settled, Finding: f}
		}
		if q.Distro == os.ID && model.ReleaseMatches(q.Release, os.VersionID) {
			return silence("the content has no version data for " + platform(os) + " any more")
		}
		return notLooked("the content has no version data for " + platform(os))
	}
	if why, open := r.stillOpen(id, q.Packages); open {
		return notLooked(why)
	}
	if len(q.Packages) == 0 {
		return silence("the content has no check for this program any more")
	}
	var settled *model.Finding
	silent := "" // an installed package that no row names for this CVE
	for _, name := range q.Packages {
		found, installed := r.settle(id, name)
		if installed && found == nil {
			silent = name
			break
		}
		if settled == nil || settled.Verdict == model.VerdictNotApplicable && found != nil {
			settled = found
		}
	}
	switch {
	case silent == "" && settled != nil:
		return Answer{Outcome: Settled, Finding: settled}
	case silent == "":
		return Answer{Outcome: Settled, Finding: gone(q.ID)}
	case slices.ContainsFunc(tables, (*table).fixesOnly):
		return notLooked("the feed for " + platform(os) + " names only flaws that an update repairs, and it has no row about " + silent + " for this CVE")
	case !d.Complete(os):
		return notLooked("the feed for " + platform(os) + " was not read in full and has no row about " + silent + " for this CVE")
	case q.Feed && d.stillNames(id):
		return notLooked("the feed for " + platform(os) + " says nothing about this CVE and " + silent + " any more, and other version data still has the CVE")
	}
	return withdrawn("the feed for " + platform(os) + " no longer names " + silent + " for this CVE")
}

// rowTakenBack reports whether the index takes back the row that a finding about
// one of the packages rests on.
func (d *Data) rowTakenBack(id ID, os *model.OSFact, packages []string) bool {
	for key := range d.rowsBack {
		if key.id == id && key.distro == os.ID && model.ReleaseMatches(key.release, os.VersionID) && slices.Contains(packages, key.name) {
			return true
		}
	}
	return false
}

func gone(id string) *model.Finding {
	f := &model.Finding{ID: id, Title: id, Kind: model.FindingRows, Verdict: model.VerdictNotApplicable, Basis: model.BasisVersion, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelUnknown}, Priority: model.LevelUnknown, Tier: model.TierT2}
	f.Normalize()
	return f
}

// compared returns the row that settles a CVE when every one of the packages is
// installed and was compared with one, and no other package can have the flaw.
func (r *HostResult) compared(id ID, packages []string) (f *model.Finding) {
	if _, open := r.stillOpen(id, packages); open {
		return nil
	}
	for _, name := range packages {
		if f, _ = r.settle(id, name); f == nil || f.MatchedRow == nil {
			return nil
		}
	}
	return f
}

// leaveOpen notes a package that was not compared under all names that a row
// can have for it.
func (r *HostResult) leaveOpen(name, why string) {
	r.uncompared[name] = why
	if fact, ok := r.facts.Pkg[name]; ok {
		source, _ := kernels.Alias(fact.EffectiveSource(name), "")
		if _, known := r.uncompared[source]; !known {
			r.uncompared[source] = why
		}
	}
}

// stillOpen reports whether a package that could not be compared can have the
// CVE: one that the finding was about, or one that some release has a row of
// the CVE for.
func (r *HostResult) stillOpen(id ID, packages []string) (why string, open bool) {
	names := make([]string, 0, len(r.uncompared))
	for name := range r.uncompared {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		about := slices.Contains(packages, name)
		if name == theRunningKernel {
			about = slices.ContainsFunc(packages, r.isKernel)
		}
		if !about {
			_, about = slices.BinarySearch(r.data.known[name], id)
		}
		if about {
			return name + " could not be compared: " + r.uncompared[name], true
		}
	}
	if r.open[id] { // a kernel, and its rows are not in the data any more
		return "the kernel could not be compared", true
	}
	return "", false
}

func (r *HostResult) isKernel(name string) bool {
	for _, t := range r.data.tablesOf(r.facts.OS.ID) {
		if kernels.IsSource(t.File.ecosystem, name) || kernels.IsImage(t.File.ecosystem, name) {
			return true
		}
	}
	return false
}

// settle looks for the row that says that a package does not have a CVE.
// installed is false when no package of that name is there.
//
// The builds of a package can be from several releases. A feed that was read in
// full may be silent about some of them, and any other has to answer for all.
func (r *HostResult) settle(id ID, name string) (f *model.Finding, installed bool) {
	list := slices.Concat(r.looked[lineKey(name, false)], r.looked[lineKey(name, true)])
	silent := false
	for _, x := range list {
		one := r.settledBy(x, id)
		silent = silent || one == nil && !x.binary
		if f == nil {
			f = one
		}
	}
	if len(list) > 0 {
		if f == nil {
			f = r.settleBinaries(id, name)
		}
		if silent && !r.data.Complete(r.facts.OS) {
			f = nil
		}
		return f, true
	}
	if !r.present[name] {
		return nil, false
	}
	// It is there and was not looked up. A kernel that is installed next to the
	// one that runs does no harm. Anything else has no row that fits.
	if r.isKernel(name) || kernels.IsLivePatch(name) {
		f := gone(id.String())
		f.Verdict = model.VerdictNotAffected
		f.Notes = []string{"another kernel runs, or " + name + " is there without a kernel image"}
		return f, true
	}
	return nil, true
}

// settledBy returns the statement about a CVE that decided for the builds of a
// package, nil when no line has one. The first line decides: that of the most
// specific release. When it cannot speak for the build, the row of another
// release did.
func (r *HostResult) settledBy(x *looked, id ID) *model.Finding {
	if x.decidedByOwn(id) {
		return nil // the line about the binary package answers
	}
	for _, h := range r.elsewhere[id] {
		if h.pkg == x.installed {
			return h.settled(id)
		}
	}
	for i, line := range x.lines {
		if _, has := slices.BinarySearch(line.all, id); !has || x.comp == nil || x.unplaced && i >= x.added {
			continue
		}
		for j := range line.groups {
			g := &line.groups[j]
			if !slices.Contains(g.ids, id) {
				continue
			}
			bin := x.comp.any()
			if g.kind != groupNotAffected && g.kind != groupUnfixed {
				if b, _, err := x.comp.affected(g); err == nil && b != nil {
					bin = b
				}
			}
			h := &hit{file: x.files[i], pkg: x.installed, line: line, g: g, bin: *bin}
			if x.why != "" && i >= x.added {
				h.note = bin.name + " " + bin.installed() + " " + x.why
			}
			return h.settled(id)
		}
	}
	return nil
}

// Settled returns the statement that says that the host does not have a CVE, as
// a finding with verdict not_affected. Nil when there is none.
func (r *HostResult) Settled(id string) *model.Finding {
	c, ok := ParseCVE(id)
	if !ok || r == nil || !r.isClean(c) {
		return nil
	}
	keys := make([]string, 0, len(r.looked))
	for key := range r.looked {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		for _, x := range r.looked[key] {
			if f := r.settledBy(x, c); f != nil {
				return f
			}
		}
	}
	return nil
}

// settled is the finding for a statement that does not hold for the host.
func (h *hit) settled(id ID) *model.Finding {
	row := h.row(id)
	if h.g.kind == groupNotAffected {
		row.Status = model.StatusNotAffected
	}
	f := &model.Finding{ID: id.String(), Title: id.String(), Kind: model.FindingRows, Verdict: model.VerdictNotAffected, Basis: model.BasisVersion, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelUnknown}, Priority: model.LevelUnknown, Tier: model.TierT2,
		MatchedRow: row, Package: h.bin.name, InstalledVersion: h.bin.installed(), FixedVersion: h.g.fixed,
		Origin: &model.RowOrigin{Digest: digest([]*hit{h}, nil), Row: row}}
	if h.note != "" {
		f.Notes = []string{h.note}
	}
	if b := h.file.File.Entry.Batch; b != nil {
		f.Origin.ApprovedBy = strings.TrimSpace(b.ApprovedBy)
	}
	f.Normalize()
	return f
}

// digest is a fingerprint of the statements behind a finding. The time of the
// feed is not in it: every file is new every day, and most rows are not.
func digest(hits, open []*hit) string {
	texts := make([]string, 0, len(hits)+len(open))
	for _, h := range slices.Concat(hits, open) {
		e := h.file.File.Entry
		texts = append(texts, strings.Join([]string{e.Distro, e.Release, e.Feed, h.pkg.name, h.pkg.module, fmt.Sprint(h.g.kind, h.pkg.binary, h.doubt), h.g.introduced, h.g.fixed}, "\x00"))
	}
	slices.Sort(texts)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(texts), "\x01")))
	return hex.EncodeToString(sum[:16])
}

// Digests returns the digest of the compressed bytes of every rows file in
// use, by path. An older copy has the digest of that copy.
func (d *Data) Digests() map[string]string {
	out := map[string]string{}
	if d == nil {
		return out
	}
	for _, t := range d.tables {
		out[t.File.Entry.Path] = t.File.Entry.SHA256
	}
	return out
}

// Statement is what one file says about one CVE and one package, for people
// who look the CVE up. It says nothing about a host.
type Statement struct {
	Row model.Row
	// Subscription names the service that publishes the fixed version, ""
	// when everybody gets it.
	Subscription string
	// Undetermined is true when the feed names the package and has no answer.
	Undetermined bool
	FeedTime     time.Time
}

// Statements returns what the files say about one CVE, by release and package.
func (d *Data) Statements(id string) []Statement {
	c, ok := ParseCVE(id)
	if d == nil || !ok {
		return nil
	}
	// The text of ten million rows is searched for the number, so four files at a time.
	releases := d.releases()
	parts := make([][]Statement, len(releases))
	next := make(chan int)
	var failed atomic.Value
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range next {
				func() {
					defer func() {
						if r := recover(); r != nil {
							failed.Store(fmt.Sprint(r))
						}
					}()
					parts[i] = releases[i].statements(c)
				}()
			}
		})
	}
	for i := range releases {
		next <- i
	}
	close(next)
	wg.Wait()
	if r := failed.Load(); r != nil {
		panic(r) // the caller deals with it. In a goroutine it would end the program
	}
	out := slices.Concat(parts...)
	slices.SortStableFunc(out, func(a, b Statement) int {
		return cmp.Or(strings.Compare(a.Row.Distro, b.Row.Distro), strings.Compare(a.Row.Release, b.Row.Release), strings.Compare(a.Row.Package, b.Row.Package),
			strings.Compare(a.Row.Module, b.Row.Module), strings.Compare(a.Row.Fixed, b.Row.Fixed))
	})
	return out
}

// statements returns what one file says about a CVE.
func (t *table) statements(c ID) []Statement {
	var out []Statement
	t.File.about(c, func(lines []*packageLine) {
		for _, line := range lines {
			for i := range line.groups {
				g := &line.groups[i]
				if !slices.Contains(g.ids, c) {
					continue
				}
				h := hit{file: t, pkg: &installed{name: line.name, module: line.module, binary: line.binary}, line: line, g: g}
				s := Statement{Row: *h.row(c), Undetermined: g.kind == groupUndetermined, FeedTime: t.File.Entry.FeedTime}
				if g.kind == groupNotAffected {
					s.Row.Status = model.StatusNotAffected
				}
				if g.kind == groupSubscription {
					s.Subscription = t.File.subscription
				}
				out = append(out, s)
			}
		}
	})
	return out
}
