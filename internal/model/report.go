package model

import (
	"time"
)

// Finding is the result of one detection on one target (SPEC sections 5 and
// 8). eval.Evaluate always returns one on success, including for
// not_affected and not_applicable. Only verdicts for which Verdict.Listed is
// true are written into a report by default.
type Finding struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Verdict    Verdict    `json:"verdict"`
	Basis      Basis      `json:"basis"`
	Confidence Confidence `json:"confidence"`
	// Severity is the vendor severity, copied from the detection.
	Severity Severity `json:"severity"`
	// Priority equals Severity.Label unless the lowering rule applied.
	Priority Level `json:"priority"`
	// Lowering explains, for affected_not_exposed, either that the priority
	// was lowered or why it was not (tier, may_lower, strict, stale content).
	// Empty for other verdicts.
	Lowering string `json:"lowering,omitempty"`
	Tier     Tier   `json:"tier"`
	KEV      bool   `json:"kev"`
	// Reviewed is true when the detection names at least one person in
	// provenance.reviewed_by. The table marks findings where it is false.
	Reviewed bool `json:"reviewed"`
	// MatchedRow is the applicability row that decided. Nil when no row
	// matched (version_unknown, not_applicable) and for probe findings.
	MatchedRow *Row `json:"matched_row,omitempty"`
	// Package is the installed binary package, or the product, the row
	// matched.
	Package          string `json:"package,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	// Evidence lists the facts the verdict rests on: canonical-style paths
	// and parsed values. Never raw file content.
	Evidence []FactValue `json:"evidence"`
	// MissingFacts lists the canonical paths the verdict depended on and
	// could not use: facts that are unknown, or a fact that the exposure
	// condition failed on, in which case Notes has the error. Never empty
	// for affected_exposure_unknown.
	MissingFacts []string `json:"missing_facts"`
	// MitigationsApplied lists the ids of mitigations that evaluated true.
	MitigationsApplied []string `json:"mitigations_applied,omitzero"`
	// Notes carries short human-readable remarks, for example a mitigation
	// that could not be evaluated.
	Notes      []string    `json:"notes,omitzero"`
	References []Reference `json:"references"`
}

// FactValue is one observed fact in a finding's evidence.
type FactValue struct {
	// Path names the fact, for example "unit.cups-browsed.service.enabled",
	// "pkg.cups-browsed.version" or "sshd.logingracetime".
	Path string `json:"path"`
	// Value is a JSON value: bool, number, string or a list of strings.
	Value any `json:"value"`
}

// Normalize replaces nil required slices with empty ones so the finding
// encodes with [] rather than null.
func (f *Finding) Normalize() {
	if f.Evidence == nil {
		f.Evidence = []FactValue{}
	}
	if f.MissingFacts == nil {
		f.MissingFacts = []string{}
	}
	if f.References == nil {
		f.References = []Reference{}
	}
}

// Counts holds the number of results per verdict.
type Counts struct {
	Exposed                 int `json:"exposed"`
	Potential               int `json:"potential"`
	AffectedExposureUnknown int `json:"affected_exposure_unknown"`
	AffectedNotExposed      int `json:"affected_not_exposed"`
	VersionUnknown          int `json:"version_unknown"`
	NotAffected             int `json:"not_affected"`
	NotApplicable           int `json:"not_applicable"`
}

func (c *Counts) field(v Verdict) *int {
	switch v {
	case VerdictExposed:
		return &c.Exposed
	case VerdictPotential:
		return &c.Potential
	case VerdictAffectedExposureUnknown:
		return &c.AffectedExposureUnknown
	case VerdictAffectedNotExposed:
		return &c.AffectedNotExposed
	case VerdictVersionUnknown:
		return &c.VersionUnknown
	case VerdictNotAffected:
		return &c.NotAffected
	case VerdictNotApplicable:
		return &c.NotApplicable
	}
	return nil
}

// Add counts one result with verdict v. An undefined verdict is ignored.
func (c *Counts) Add(v Verdict) {
	if p := c.field(v); p != nil {
		*p++
	}
}

// Get returns the count for verdict v.
func (c Counts) Get(v Verdict) int {
	if p := c.field(v); p != nil {
		return *p
	}
	return 0
}

// Merge adds every count of o to c.
func (c *Counts) Merge(o Counts) {
	for _, v := range Verdicts() {
		*c.field(v) += o.Get(v)
	}
}

// Total returns the sum over all verdicts.
func (c Counts) Total() int {
	n := 0
	for _, v := range Verdicts() {
		n += c.Get(v)
	}
	return n
}

// SkippedDetection names a detection that was not loaded, or not evaluated on
// a target, and says why. Skips are reported, never silent.
type SkippedDetection struct {
	ID     string `json:"id"`
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"`
}

// ContentInfo describes the content set a scan ran with. Every report carries
// it (SPEC section 7, rule 6).
type ContentInfo struct {
	// ContentVersion is 0 for an unsigned development directory without an
	// index.
	ContentVersion int64     `json:"content_version"`
	GeneratedAt    time.Time `json:"generated_at,omitzero"`
	ExpiresAt      time.Time `json:"expires_at,omitzero"`
	// AgeSeconds is the report time minus GeneratedAt. Nil when the content
	// has no generation time.
	AgeSeconds *int64 `json:"age_seconds,omitempty"`
	// Verified is true when the index signature verified against a trusted
	// key.
	Verified bool `json:"verified"`
	// Stale is true when ExpiresAt is in the past. Stale content forces
	// strict mode.
	Stale             bool               `json:"stale"`
	Source            string             `json:"source,omitempty"`
	KeyID             string             `json:"key_id,omitempty"`
	DetectionsLoaded  int                `json:"detections_loaded"`
	DetectionsSkipped []SkippedDetection `json:"detections_skipped"`
}

// FactsSummary is the short view of a target's facts that a report carries
// instead of the whole facts document.
type FactsSummary struct {
	OS       *OSFact `json:"os,omitempty"`
	Packages int     `json:"packages"`
	// Facts lists the fact groups that were collected.
	Facts []string `json:"facts"`
	// Unknown is the number of facts that could not be collected.
	Unknown     int       `json:"unknown"`
	CollectedAt time.Time `json:"collected_at,omitzero"`
}

// Summarize builds the report summary of a facts document.
func Summarize(f *Facts) *FactsSummary {
	if f == nil {
		return nil
	}
	s := &FactsSummary{
		OS:       f.OS,
		Packages: len(f.Pkg),
		Facts:    f.Groups(),
		Unknown:  len(f.UnknownPaths()),
	}
	if s.Facts == nil {
		s.Facts = []string{}
	}
	if f.Target != nil {
		s.CollectedAt = f.Target.CollectedAt
	}
	return s
}

// TargetReport is the result for one target.
type TargetReport struct {
	// Target is the target as given on the command line. It never contains a
	// secret.
	Target    string `json:"target"`
	ID        string `json:"id,omitempty"`
	Transport string `json:"transport"`
	// Error is set when the target could not be scanned at all. Findings is
	// then empty and the target counts as failed in the summary.
	Error        string        `json:"error,omitempty"`
	FactsSummary *FactsSummary `json:"facts_summary,omitempty"`
	// Unknown lists the facts that could not be collected on this target.
	Unknown []UnknownFact `json:"unknown"`
	// Findings holds the listed results: every verdict except not_affected
	// and not_applicable.
	Findings []Finding `json:"findings"`
	// Counts covers every evaluated detection, listed or not.
	Counts Counts `json:"counts"`
	// DetectionsEvaluated is the number of detections that produced a
	// result on this target.
	DetectionsEvaluated int `json:"detections_evaluated"`
	// DetectionsFailed lists detections whose evaluation returned an error
	// on this target.
	DetectionsFailed []SkippedDetection `json:"detections_failed"`
	// DetectionsWithoutProbe is set for http targets only: the number of
	// loaded detections that carry no probe and so were not run there.
	// Evaluated, failed and without probe add up to the detections loaded.
	DetectionsWithoutProbe int `json:"detections_without_probe,omitempty"`
}

// Summary totals a report.
type Summary struct {
	Targets       int    `json:"targets"`
	TargetsFailed int    `json:"targets_failed"`
	Counts        Counts `json:"counts"`
}

// Report is the output of a scan (SPEC section 8), validated by
// schema/report.schema.json.
type Report struct {
	SchemaVersion  string    `json:"schema_version"`
	ScannerVersion string    `json:"scanner_version"`
	GeneratedAt    time.Time `json:"generated_at"`
	// Strict is true when --strict was given or stale content forced it.
	Strict  bool           `json:"strict"`
	Content ContentInfo    `json:"content"`
	Targets []TargetReport `json:"targets"`
	Summary Summary        `json:"summary"`
}

// Normalize makes the report safe to encode: it sets SchemaVersion when it is
// empty and replaces every nil required slice with an empty one, down to each
// finding. It does not compute counts. That is Tally.
func (r *Report) Normalize() {
	if r.SchemaVersion == "" {
		r.SchemaVersion = SchemaVersion
	}
	if r.Content.DetectionsSkipped == nil {
		r.Content.DetectionsSkipped = []SkippedDetection{}
	}
	if r.Targets == nil {
		r.Targets = []TargetReport{}
	}
	for i := range r.Targets {
		t := &r.Targets[i]
		if t.Unknown == nil {
			t.Unknown = []UnknownFact{}
		}
		if t.Findings == nil {
			t.Findings = []Finding{}
		}
		if t.DetectionsFailed == nil {
			t.DetectionsFailed = []SkippedDetection{}
		}
		if t.FactsSummary != nil && t.FactsSummary.Facts == nil {
			t.FactsSummary.Facts = []string{}
		}
		for j := range t.Findings {
			t.Findings[j].Normalize()
		}
	}
}

// Tally recomputes Summary from the targets: the number of targets, the
// number that failed (Error set) and the sum of their counts.
func (r *Report) Tally() {
	s := Summary{Targets: len(r.Targets)}
	for _, t := range r.Targets {
		if t.Error != "" {
			s.TargetsFailed++
		}
		s.Counts.Merge(t.Counts)
	}
	r.Summary = s
}
