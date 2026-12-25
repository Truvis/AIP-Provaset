package rows

import (
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// Texts of Finding.Review. They never say "reviewed": nobody has read the
// single rows.
const (
	reviewNobody = "feed data, no one approved the batch"
	reviewBatch  = "feed data, batch review by "
)

func review(b model.Bundle) string {
	if b.Batch == nil || strings.TrimSpace(b.Batch.ApprovedBy) == "" {
		return reviewNobody
	}
	return reviewBatch + b.Batch.ApprovedBy
}

// IDs returns the CVEs that the rows call affected, in the order of a report.
func (r *HostResult) IDs() []string {
	out := make([]string, 0, len(r.affected))
	for id := range r.affected {
		out = append(out, id.String())
	}
	slices.Sort(out)
	return out
}

// Clean returns the CVEs that have rows for installed packages and are not
// affected.
func (r *HostResult) Clean() []string {
	var out []string
	for id := range r.clean {
		if len(r.affected[id]) == 0 {
			out = append(out, id.String())
		}
	}
	return out
}

// State says how the rows decided one CVE.
type State int

const (
	NoRow       State = iota // no row for an installed package, or only rows that were left out
	NotAffected              // rows, and none of them says affected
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
		if !except[h.pkg.name] {
			return Affected
		}
	}
	if r.clean[c] {
		return NotAffected
	}
	return NoRow
}

// WithoutRow reports whether another release has a row for the CVE and an
// installed package, and this one has none.
func (r *HostResult) WithoutRow(id string) bool {
	c, ok := ParseCVE(id)
	return ok && r != nil && r.withoutRow[c]
}

// Counts returns the number of CVEs the rows call affected and not affected,
// and the number without a row.
func (r *HostResult) Counts() (affected, notAffected, withoutRow int) {
	for id := range r.clean {
		if len(r.affected[id]) == 0 {
			notAffected++
		}
	}
	return len(r.affected), notAffected, len(r.withoutRow)
}

// Finding builds the finding for one CVE that the rows call affected, or nil
// when they do not. Rows for the source packages in except are left out.
func (d *Data) Finding(r *HostResult, id string, except map[string]bool) *model.Finding {
	c, ok := ParseCVE(id)
	if !ok || r == nil {
		return nil
	}
	var hits []*hit
	for _, h := range r.affected[c] {
		if !except[h.pkg.name] {
			hits = append(hits, h)
		}
	}
	if len(hits) == 0 {
		return nil
	}
	first := hits[0]
	entry := first.file.File.Entry
	f := &model.Finding{
		ID: id, Title: id, Kind: model.FindingRows,
		Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelUnknown}, Tier: model.TierT2,
		Review:     review(entry),
		MatchedRow: first.row(c),
		Package:    first.bin.name, InstalledVersion: first.bin.version, FixedVersion: first.g.fixed,
		Evidence: first.evidence,
	}
	f.References = append(f.References, model.Reference{URL: f.MatchedRow.Source.URL, Kind: model.RefTracker})
	if m, ok := d.meta[c.Year()]; ok {
		if v, ok := m.file.meta[c]; ok {
			f.Title, f.Severity = v.Title, v.Severity
			f.References = append(f.References, v.References...)
		}
	}
	f.Priority = f.Severity.Label
	if k, ok := d.kev[c]; ok {
		f.KEV, f.Exploited = true, k.report()
	}
	for i, h := range hits {
		f.Affected = append(f.Affected, h.affected())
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
		Source: h.pkg.name, Module: h.pkg.module, Package: h.bin.name,
		InstalledVersion: h.bin.version, FixedVersion: h.g.fixed,
	}
	if h.g.kind == groupSubscription {
		a.Subscription = h.file.File.subscription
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
	if h.g.fixed == "" {
		r.Status = model.StatusUnfixed
	}
	return r
}

func (k KEV) report() *model.Exploited {
	return &model.Exploited{Added: k.Added, Due: k.Due, Ransomware: k.Ransomware}
}

// Mark writes the known exploited entry of the content into a finding that a
// single detection made. The catalogue is newer than the detection.
func (d *Data) Mark(f *model.Finding) {
	if k, ok := d.KEV(f.ID); ok {
		f.KEV, f.Exploited = true, k.report()
	}
}

// PlatformFinding returns the finding for a release that gets no security
// fixes any more, or nil.
func (d *Data) PlatformFinding(facts *model.Facts, now time.Time) *model.Finding {
	p, ok := d.Support(facts.OS)
	if !ok || !Ended(p, now) {
		return nil
	}
	f := &model.Finding{
		ID: model.PlatformEOLID, Kind: model.FindingPlatform,
		Title:   platform(facts.OS) + " has had no security fixes since " + p.EndOfSupport,
		Verdict: model.VerdictExposed, Basis: model.BasisPlatformEOL, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT2,
		Review: "support dates from the signed content",
		Evidence: []model.FactValue{
			{Path: "os.id", Value: facts.OS.ID}, {Path: "os.version_id", Value: facts.OS.VersionID},
		},
		Notes: []string{
			"No fixes are published for this release any more. Flaws found after " + p.EndOfSupport +
				" stay open and are often not in the feeds, so the CVE results of this target are incomplete.",
		},
		References: []model.Reference{{URL: p.URL, Kind: model.RefVendor}},
	}
	f.Normalize()
	return f
}
