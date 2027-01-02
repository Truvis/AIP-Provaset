package rows

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
	"provaset/internal/origin"
)

// Texts of Finding.Review. They never say "reviewed": nobody has read the
// single rows.
const (
	reviewNobody = "feed data, no one approved the batch"
	reviewBatch  = "feed data, batch review by "
)

// Review returns the text of Finding.Review for findings that rest on a file.
func Review(b model.Bundle) string { return review(b) }

func review(b model.Bundle) string {
	if b.Feed == machineFeed {
		return reviewMachine
	}
	if b.Batch == nil || strings.TrimSpace(b.Batch.ApprovedBy) == "" {
		return reviewNobody
	}
	return reviewBatch + b.Batch.ApprovedBy
}

// Affected returns the statement of a feed that a source package has a CVE, as a
// row, when it is about a release. Nil when there is none, or when it is only a
// doubt about where the build comes from.
func (r *HostResult) Affected(id, source, release string) *model.Row {
	c, ok := ParseCVE(id)
	if !ok || r == nil {
		return nil
	}
	for _, h := range r.affected[c] {
		if h.pkg.source == source && !h.doubt && h.file.File.Entry.Release == release {
			return h.row(c)
		}
	}
	return nil
}

// IDs returns the CVEs that become a finding, in the order of a report: those
// that the rows call affected, and those about which a feed names an installed
// package and gives no answer.
func (r *HostResult) IDs() []string {
	out := make([]string, 0, len(r.affected)+len(r.undecided))
	for id := range r.affected {
		out = append(out, id.String())
	}
	for id := range r.undecided {
		if len(r.affected[id]) == 0 {
			out = append(out, id.String())
		}
	}
	slices.Sort(out)
	return out
}

// Clean returns the CVEs that have rows for installed packages and are not
// affected.
func (r *HostResult) Clean() []string {
	var out []string
	for id := range r.clean {
		if r.isClean(id) {
			out = append(out, id.String())
		}
	}
	return out
}

func (r *HostResult) isClean(id ID) bool {
	return r.clean[id] && !r.open[id] && len(r.affected[id]) == 0 && len(r.undecided[id]) == 0
}

// State says how the rows decided one CVE.
type State int

const (
	NoRow        State = iota // no row for an installed package, or only rows that were left out
	NotAffected               // rows, and all of them say that the host does not have the flaw
	Undetermined              // the feed gives no answer about a package, and no row says affected
	Affected
)

// State returns the decision about one CVE. Rows for the source packages in
// except are left out: a single detection decides about those (rule 7 of
// docs/COVERAGE.md section 1).
func (r *HostResult) State(id string, except map[string]bool) State {
	c, ok := ParseCVE(id)
	if !ok || r == nil {
		return NoRow
	}
	for _, h := range r.affected[c] {
		if !except[h.pkg.source] {
			return Affected
		}
	}
	for _, h := range r.undecided[c] {
		if !except[h.pkg.source] {
			return Undetermined
		}
	}
	if r.clean[c] && !r.open[c] {
		return NotAffected
	}
	return NoRow
}

// Answers reports whether a row about one CVE was compared with an installed
// source package.
func (r *HostResult) Answers(id, source string) bool {
	c, ok := ParseCVE(id)
	return ok && r != nil && slices.ContainsFunc(r.answered[source], func(l *packageLine) bool { return slices.Contains(l.all, c) })
}

// WithoutRow reports whether another release has a row for the CVE and an
// installed package, and this one has none.
func (r *HostResult) WithoutRow(id string) bool {
	c, ok := ParseCVE(id)
	return ok && r != nil && r.withoutRow[c]
}

// Counts returns the number of CVEs the rows call affected, those a feed has
// no answer about, those that are not affected, and those without a row.
func (r *HostResult) Counts() (affected, undetermined, notAffected, withoutRow int) {
	for id := range r.undecided {
		if len(r.affected[id]) == 0 {
			undetermined++
		}
	}
	for id := range r.clean {
		if r.isClean(id) {
			notAffected++
		}
	}
	return len(r.affected), undetermined, notAffected, len(r.withoutRow)
}

// Finding builds the finding for one CVE that the rows call affected, or about
// which a feed has no answer. It returns nil for any other. Rows for the source
// packages in except are left out.
func (d *Data) Finding(r *HostResult, id string, except map[string]bool) *model.Finding {
	c, ok := ParseCVE(id)
	if !ok || r == nil {
		return nil
	}
	var hits []*hit
	for _, h := range r.affected[c] {
		if !except[h.pkg.source] {
			hits = append(hits, h)
		}
	}
	var open []*hit
	for _, h := range r.undecided[c] {
		if !except[h.pkg.source] {
			open = append(open, h)
		}
	}
	if len(hits) == 0 && len(open) == 0 {
		return nil
	}
	first := open
	if len(hits) > 0 {
		first = hits
	}
	return d.finding(c, id, first[0], hits, open)
}

// finding writes the finding. first is the statement it is about, hits are all
// packages that are affected and open those without an answer.
func (d *Data) finding(c ID, id string, first *hit, hits, open []*hit) *model.Finding {
	entry := first.file.File.Entry
	f := &model.Finding{
		ID: id, Title: id, Kind: model.FindingRows,
		Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelUnknown}, Tier: model.TierT2,
		Review:  review(entry),
		Package: first.bin.name, InstalledVersion: first.bin.installed(), FixedVersion: first.g.fixed,
		Evidence: first.evidence,
	}
	f.Origin = &model.RowOrigin{Digest: digest(hits, open), Row: first.row(c)}
	if entry.Batch != nil {
		f.Origin.ApprovedBy = strings.TrimSpace(entry.Batch.ApprovedBy)
	}
	url := ""
	if len(hits) > 0 {
		f.MatchedRow = first.row(c)
		url = f.MatchedRow.Source.URL
	} else {
		f.Verdict, f.Basis, f.FixedVersion = model.VerdictVersionUnknown, model.BasisUndetermined, ""
		url = model.BundleURL(entry.URL, id)
	}
	f.References = append(f.References, model.Reference{URL: url, Kind: model.RefTracker})
	if m, ok := d.meta[c.Year()]; ok {
		if v, ok := m.file.meta[c]; ok {
			f.Title, f.Severity = v.Title, v.Severity
			f.References = append(f.References, v.References...)
		}
	}
	f.Priority = f.Severity.Label
	d.Mark(f, id)
	for i, h := range hits {
		// A feed that names binary packages names several of one source. They
		// are one update.
		if a := h.affected(); !slices.ContainsFunc(f.Affected, func(b model.AffectedPackage) bool { b.Package = a.Package; return a == b }) {
			f.Affected = append(f.Affected, a)
		} else {
			continue
		}
		if i > 0 {
			f.Evidence = merge(f.Evidence, h.evidence)
			if other := review(h.file.File.Entry); other != f.Review {
				f.Review += "; " + other
			}
		}
		if h.g.kind == groupSubscription {
			f.Notes = add(f.Notes, "the fixed version of "+h.pkg.name+" is published only for "+h.file.File.subscription)
		}
		if h.note != "" {
			f.Notes = add(f.Notes, h.note)
		}
		if h.waits != "" {
			f.Notes = add(f.Notes, h.waits)
		}
	}
	for _, h := range open {
		f.Evidence = merge(f.Evidence, h.evidence)
		if h.doubt {
			f.Notes = add(f.Notes, h.note)
			continue
		}
		f.Notes = add(f.Notes, fmt.Sprintf("the feed names %s %s for this CVE and has no answer about %s: it has not decided yet, or its fixed version cannot be read",
			h.file.File.Entry.Distro, h.file.File.Entry.Release, h.pkg.name))
	}
	f.Normalize()
	return f
}

func add(notes []string, s string) []string {
	if slices.Contains(notes, s) {
		return notes
	}
	return append(notes, s)
}

func merge(a, b []model.FactValue) []model.FactValue {
	out := slices.Clone(a)
	for _, v := range b {
		if !slices.ContainsFunc(out, func(have model.FactValue) bool { return have.Path == v.Path }) {
			out = append(out, v)
		}
	}
	return out
}

func (h *hit) affected() model.AffectedPackage {
	a := model.AffectedPackage{
		Source: h.pkg.source, Ecosystem: h.file.File.ecosystem, Module: h.pkg.module, Package: h.bin.name,
		InstalledVersion: h.bin.installed(), FixedVersion: h.g.fixed,
	}
	if h.g.kind == groupSubscription {
		a.Subscription = h.file.File.subscription
		lower, err := less(h.file.File.ecosystem.Scheme(), h.bin.version, h.g.fixed)
		a.InstalledIsHigher = err == nil && !lower
	}
	return a
}

// row writes the statement as an applicability row, the form in which every
// other part of the scanner and the reports know it.
func (h *hit) row(id ID) *model.Row {
	e := h.file.File.Entry
	r := &model.Row{
		ID:        strings.ToLower(e.Distro + "-" + e.Release),
		Ecosystem: h.file.File.ecosystem, Distro: e.Distro, Release: e.Release,
		Package: h.pkg.name, PackageKind: h.file.File.packageKind, Module: h.pkg.module,
		Introduced: h.g.introduced, Fixed: h.g.fixed, Status: model.StatusFixed,
		Source: model.RowSource{Name: e.Feed, URL: model.BundleURL(e.URL, id.String()), Licence: e.Licence},
	}
	if h.pkg.binary {
		r.PackageKind = model.PackageBinary
	}
	if h.g.fixed == "" {
		r.Status = model.StatusUnfixed
	}
	return r
}

func (k KEV) report() *model.Exploited {
	return &model.Exploited{Added: k.Added, Due: k.Due, Ransomware: k.Ransomware}
}

// Mark writes what the content says about the exploitation of a CVE into a
// finding that answers for it: the entry of the CISA catalogue, and the threat
// reports that prove it. The two stand side by side, and neither is turned into
// the other. Both are newer than a detection. When a detection answers for
// several CVEs, the first entry of the catalogue counts, and the reports of all
// of them stand once each. A CVE without a finding is never asked for.
func (d *Data) Mark(f *model.Finding, id string) {
	if k, ok := d.KEV(id); ok && f.Exploited == nil {
		f.KEV, f.Exploited = true, k.report()
	}
	for _, t := range d.ThreatReports(id) {
		if !slices.ContainsFunc(f.ThreatReports, func(x model.ThreatReport) bool { return x.Publisher == t.Publisher && x.Report == t.Report }) {
			f.ThreatReports = append(f.ThreatReports, t)
		}
	}
}

// FirstSentence is the start of the notes of a finding about something without support. It
// names what has none, since when, and the title does not: an id has one title everywhere.
func FirstSentence(f *model.Finding) string {
	if len(f.Notes) == 0 {
		return f.Title
	}
	first, _, _ := strings.Cut(f.Notes[0], ". ")
	return strings.TrimSuffix(first, ".")
}

// PlatformFinding returns the finding for a release that gets no security fixes for
// everybody any more, or nil. Several distributions go on with fixes for customers. The
// table does not know them, but for Ubuntu Pro, whose builds carry a mark.
func (d *Data) PlatformFinding(facts *model.Facts, now time.Time) *model.Finding {
	p, ok := d.Support(facts.OS)
	if !ok || !Ended(p, now) {
		return nil
	}
	later := "Flaws found after that day get no fix for everybody and are often not in the feeds, so the CVE results of this target are incomplete."
	switch {
	case d.Extended(facts.OS):
		later = "Flaws found after that day are in the version data as far as somebody still looks at the package. Their repairs are not in the repositories of the distribution."
	case d.ForSubscribers(facts.OS):
		later = "Flaws found after that day are in the version data as far as Ubuntu looks at the package. Nearly all repairs since then are for subscribers of Ubuntu Pro alone."
	case facts.IsWindows():
		later = "Microsoft publishes no repairs for this release any more, or only for customers who pay for them. Flaws found after that day are often not in the feeds, so the CVE results of this target are incomplete."
	}
	f := &model.Finding{
		ID: model.PlatformEOLID, Kind: model.FindingPlatform,
		// The same words for every release: a list of many machines has one title for an id.
		Title:   model.PlatformEOLTitle,
		Verdict: model.VerdictExposed, Basis: model.BasisPlatformEOL, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT2,
		Review: "support dates from the signed content",
		Evidence: []model.FactValue{
			{Path: "os.id", Value: facts.OS.ID}, {Path: "os.version_id", Value: facts.OS.VersionID},
		},
		Notes: []string{
			// Whoever reads the day takes it from the first sentence (console/core/versiondata.go).
			platform(facts.OS) + " has had no security fixes for everybody since " + p.EndOfSupport + ". " + later,
		},
		References: []model.Reference{{URL: p.URL, Kind: model.RefVendor}},
		Origin:     &model.RowOrigin{Row: &model.Row{Distro: p.Distro, Release: p.Release}},
	}
	f.Notes = append(f.Notes, attackedNote(p.Attacked)...)
	if facts.OS.ID == "ubuntu" {
		if !d.ForSubscribers(facts.OS) {
			f.Notes = append(f.Notes, "Subscribers of Ubuntu Pro still get fixes for it.")
		}
		var paid []string
		for name, fact := range facts.Pkg {
			if origin.ForSubscribers(fact.Version) {
				paid = append(paid, name)
			}
		}
		if len(paid) > 0 {
			name := slices.Min(paid)
			packages := "1 installed package is"
			if len(paid) > 1 {
				packages = fmt.Sprintf("%d installed packages are", len(paid))
			}
			say := packages + " from the archive for subscribers, for example " + name + " " + facts.Pkg[name].Version + ". So this machine has had such fixes. Is it still attached to Ubuntu Pro, and up to date?"
			if !d.ForSubscribers(facts.OS) {
				say += " The version data does not have the fixes of this release"
			}
			f.Notes = append(f.Notes, say)
			f.Evidence = append(f.Evidence, model.FactValue{Path: "pkg." + name + ".version", Value: facts.Pkg[name].Version})
		}
	}
	f.Normalize()
	return f
}
