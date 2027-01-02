package model

import (
	"slices"
	"strings"
	"time"
)

// Finding is the result of one detection on one target (SPEC sections 5 and
// 8). eval.Evaluate always returns one on success, including for
// not_affected and not_applicable. Only verdicts for which Verdict.Listed is
// true are written into a report by default.
type Finding struct {
	ID string `json:"id"`
	// Aliases are the other CVEs that the detection answers for. They have no
	// finding of their own unless a feed names another package for them.
	Aliases []string `json:"aliases,omitempty"`
	// Kind says what the finding comes from. Empty in a report of schema
	// version 1.0, where every finding came from a detection.
	Kind       FindingKind `json:"kind,omitempty"`
	Title      string      `json:"title"`
	Verdict    Verdict     `json:"verdict"`
	Basis      Basis       `json:"basis"`
	Confidence Confidence  `json:"confidence"`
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
	// Review is set for findings that no person could review one by one: it
	// says that the row is feed data and who approved the batch, if anybody
	// did.
	Review string `json:"review,omitempty"`
	// Exploited is the entry of the CISA catalogue of known exploited
	// vulnerabilities. Nil when the content has none, also when KEV is true
	// because the detection says so.
	Exploited *Exploited `json:"exploited,omitempty"`
	// ThreatReports are published reports that prove the exploitation of the
	// CVE. They say nothing about the CISA catalogue, and KEV stays false when
	// only they speak of it.
	ThreatReports []ThreatReport `json:"threat_reports,omitempty"`
	// MatchedRow is the applicability row that decided. Nil when no row
	// matched (version_unknown, not_applicable) and for probe findings.
	MatchedRow *Row `json:"matched_row,omitempty"`
	// Package is the installed binary package, or the product, the row
	// matched.
	Package          string `json:"package,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	// Affected names every affected package on the target with the version
	// that fixes it. A report groups findings by it, because people install
	// updates of packages and not of CVEs. The first entry is the package
	// above. Empty for verdicts that are not Affected and for products that
	// were not installed from a package.
	Affected []AffectedPackage `json:"affected,omitempty"`
	// Applies says whether somebody can get at the flaw on this machine, and what decides it.
	// It changes neither the verdict nor the priority: only the repaired version ends a flaw.
	// Nil in a report of before version 1.5.
	Applies *Applies `json:"applies,omitempty"`
	// InUse is what the scan saw of the thing that the flaw is in. It is one of the conditions
	// behind Applies, and decides nothing alone. Nil when nobody looked.
	InUse *Use `json:"in_use,omitempty"`
	// Unless names repairs that leave the version as it was, when nobody could look
	// whether one of them is in place: "affected, unless patch X is in place".
	Unless []Unless `json:"unless,omitempty"`
	// Tried says what real tests found out about the doors that an attacker needs for this
	// flaw. The entry of the target has the details. No test closes a finding.
	Tried []TriedDoor `json:"tried,omitempty"`
	// Automatic is what a detection says that a program has made and that no person has
	// read (SPEC section 7.7). It can raise the verdict above and never lower it.
	Automatic *Automatic `json:"automatic,omitempty"`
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
	// NoStatement is true for version_unknown when the only reason is that no
	// row is for the distribution and release of the target. A scan with a
	// complete feed for the release counts such a CVE and does not list it.
	// It is not part of a report.
	NoStatement bool `json:"-"`
	// Undecided names the source packages that kept a detection at
	// version_unknown, when that is the only reason: its rows name them and
	// cannot be compared with the installed build. Rows of a feed may be able
	// to. It is not part of the report.
	Undecided []string `json:"-"`
	// Origin is set for a finding from version rows and for the one about the
	// release. A finding of a detection has it when its package has the fix or is gone,
	// and the program from before still runs: the row that it was about until then. It is
	// not part of the report, which has the same in words.
	Origin *RowOrigin `json:"-"`
	// Conditions has the result of the exposure condition and of each
	// mitigation that was evaluated, in the order of the detection. It is not part
	// of the report.
	Conditions []ConditionResult `json:"-"`
	// Reason is what decided, in words, for the answer in Applies. It is not part of the report,
	// which has it there.
	Reason Reason `json:"-"`
}

// MitigationUndecided says that a mitigation of this finding could not be evaluated, and
// names the facts that were not known. The setting itself can have been read: a disk says
// what a file has and not whether another server runs without it.
func (f *Finding) MitigationUndecided(id string) (missing []string, undecided bool) {
	for _, note := range f.Notes {
		rest, ok := strings.CutPrefix(note, "mitigation "+id+" could not be evaluated")
		if !ok {
			continue
		}
		undecided = true
		for _, before := range []string{"unknown facts: ", "(reading "} {
			if _, names, ok := strings.Cut(rest, before); ok {
				for _, name := range strings.Split(strings.TrimSuffix(names, ")"), ", ") {
					missing = append(missing, strings.TrimSpace(name))
				}
				return missing, true
			}
		}
	}
	return nil, undecided
}

// undecidedNote takes the id of the mitigation out of a note of MitigationUndecided.
func undecidedNote(note string) (id string, ok bool) {
	rest, mitigation := strings.CutPrefix(note, "mitigation ")
	id, _, undecided := strings.Cut(rest, " could not be evaluated")
	return id, mitigation && undecided
}

// IsUndecidedNote reports whether a note says that a mitigation could not be evaluated. Who takes
// over what a detection found takes over these too: NotRead rests on them.
func IsUndecidedNote(note string) bool { _, ok := undecidedNote(note); return ok }

// NotRead are the facts that keep a question about a result open: those of its verdict, and
// those of a setting that could have prevented an exposure. The scanner calls a flaw exposed
// when it could not read such a setting, and says so in a note.
func (f *Finding) NotRead() []string {
	var out []string
	if len(f.MissingFacts) > 0 {
		out = slices.Clone(f.MissingFacts)
	}
	if f.Verdict != VerdictExposed {
		return out
	}
	for _, note := range f.Notes {
		id, ok := undecidedNote(note)
		if !ok {
			continue
		}
		missing, _ := f.MitigationUndecided(id)
		if len(missing) == 0 {
			missing = []string{id}
		}
		for _, path := range missing {
			if !slices.Contains(out, path) {
				out = append(out, path)
			}
		}
	}
	return out
}

// ConditionResult is how one condition of a detection came out on a target.
type ConditionResult struct {
	// ID is "exposure", or MitigationPrefix with the id of the mitigation.
	ID string `json:"id"`
	// Result is TraceTrue, TraceFalse or TraceUnknown.
	Result string `json:"result"`
	// Reads are the facts that the expression names, Missing those of them that
	// kept it from having an answer. There are no values here.
	Reads   []string `json:"reads,omitempty"`
	Missing []string `json:"missing,omitempty"`
}

// MitigationPrefix stands in front of the id of a mitigation in the name of a
// condition.
const MitigationPrefix = "mitigation:"

// RowOrigin says which statement of a feed a finding rests on, for a caller
// that follows findings from scan to scan.
type RowOrigin struct {
	// ApprovedBy is who approved the batch of the rows, "" for nobody.
	ApprovedBy string
	// Digest changes when a statement behind the finding does: another fixed
	// version, or one more package. It stays when only other rows of the file
	// changed.
	Digest string
	// Row is the statement about the first package, also when the feed names
	// the package and has no answer. MatchedRow is nil then. For the finding
	// about the release it has the release and no package.
	Row *Row
}

// FindingKind says what a finding comes from.
type FindingKind string

const (
	FindingDetection FindingKind = "detection" // a single detection file
	FindingRows      FindingKind = "rows"      // version rows from a feed
	FindingPlatform  FindingKind = "platform"  // the tables of what gets no security fixes any more
)

// PlatformEOLID is the id of the finding for a release that gets no security
// fixes any more.
const PlatformEOLID = "PLATFORM-EOL"

// PlatformEOLTitle is its title. The first note names the system and the day.
const PlatformEOLTitle = "This release gets no security fixes for everybody any more"

// ModelEOLID is the id of the finding for a device whose model gets none, and
// ProgramEOLID the beginning of the id for a program: "PROGRAM-EOL-flash-player".
const (
	ModelEOLID   = "MODEL-EOL"
	ProgramEOLID = "PROGRAM-EOL"
)

// ModelEOLTitle is the title for every model. The first note names the one that it is about.
const ModelEOLTitle = "This device gets no security fixes any more"

// AffectedPackage is one package that has to be updated for a finding to go
// away.
type AffectedPackage struct {
	// Source is the source package, which is what an update replaces.
	Source string `json:"source"`
	// Ecosystem says how the versions of the package are compared. A program
	// that a detection knows by the version it prints can come from a package,
	// so the row that decided does not tell. Empty in reports that were
	// written before the field existed.
	Ecosystem Ecosystem `json:"ecosystem,omitempty"`
	// Module is the module stream on Red Hat systems, as "name:stream".
	Module string `json:"module,omitempty"`
	// Package is the installed binary package with the lowest version.
	Package          string `json:"package"`
	InstalledVersion string `json:"installed_version"`
	// FixedVersion is empty when no fixed version exists.
	FixedVersion string `json:"fixed_version,omitempty"`
	// Subscription names the paid service that publishes the fixed version.
	// Empty when everybody gets it.
	Subscription string `json:"subscription,omitempty"`
	// Place is where a program or a library lies that no package manager installed.
	Place string `json:"place,omitempty"`
	// NewerBranch is true when nobody names a repaired version for the branch of the
	// installed one. FixedVersion is then the first one of a newer branch, and what that
	// branch repaired later is not in it.
	NewerBranch bool `json:"newer_branch,omitempty"`
	// InstalledIsHigher is true when the installed version sorts above
	// FixedVersion and does not have the fix all the same: that one is for
	// subscribers, and the installed one came out for everybody. Whoever compares
	// the two versions would take the finding for a mistake.
	InstalledIsHigher bool `json:"installed_is_higher,omitempty"`
}

// Exploited is an entry of the CISA catalogue of known exploited
// vulnerabilities. Dates are YYYY-MM-DD.
type Exploited struct {
	Added      string `json:"added"`
	Due        string `json:"due,omitempty"` // for United States federal agencies
	Ransomware bool   `json:"ransomware"`
}

// ThreatReport is a link to a published report that proves the exploitation of a
// CVE (docs/INTEL.md). Provaset stores where the proof is and not what it says.
type ThreatReport struct {
	// Publisher is named wherever the link is shown.
	Publisher string `json:"publisher"`
	Report    string `json:"report"` // id of the publisher, for example "TT-20261021-129"
	Title     string `json:"title"`
	URL       string `json:"url"` // https, on the site of the publisher
	// Activity is ActivityExploited or, for a link that a person confirmed,
	// ActivityObserved.
	Activity string `json:"activity"`
	// LastReported is the latest activity that the report knows, for all CVEs
	// it names together: YYYY-MM-DD, or YYYY-MM when the report names no day.
	// Empty when the report calls the latest activity undated.
	LastReported string `json:"last_reported,omitempty"`
	AsOf         string `json:"as_of"` // YYYY-MM-DD, the day the report speaks of
	// Proofs are the addresses that the report gives. They can be on any site.
	Proofs []string `json:"proofs"`
	// LinkedBy is LinkedByRule or LinkedByPerson. ConfirmedBy and ConfirmedOn
	// are set for a person.
	LinkedBy    string    `json:"linked_by"`
	ConfirmedBy string    `json:"confirmed_by,omitempty"`
	ConfirmedOn string    `json:"confirmed_on,omitempty"`
	ReadAt      time.Time `json:"read_at"` // when this state of the report was read
}

// The words of a report about activity, and who made a link.
const (
	ActivityExploited = "exploited in the wild"
	ActivityObserved  = "observed in the wild"
	LinkedByRule      = "rule"
	LinkedByPerson    = "person"
)

// Statement says in one sentence what the report says, when, and who says so:
// "Exploited in the wild, latest activity in the report 2 November 2026, as of
// 24 December 2026. TRUV.IS TT-20261021-129". The date belongs to the report. A
// report that names several CVEs has one date for all of them, so it must not
// read as if this CVE was used on that day.
func (t ThreatReport) Statement() string {
	activity := t.Activity
	if activity != "" {
		activity = strings.ToUpper(activity[:1]) + activity[1:]
	}
	last := "date of the last activity not given"
	if t.LastReported != "" {
		last = "latest activity in the report " + longDate(t.LastReported)
	}
	return activity + ", " + last + ", as of " + longDate(t.AsOf) + ". " + t.Publisher + " " + t.Report
}

// longDate writes 2026-11-02 as "2 November 2026" and 2026-11 as "November
// 2026". Anything else stays as it is.
func longDate(s string) string {
	if d, err := time.Parse(time.DateOnly, s); err == nil {
		return d.Format("2 January 2006")
	}
	if d, err := time.Parse("2006-01", s); err == nil {
		return d.Format("January 2006")
	}
	return s
}

// KnownExploited reports whether anybody says that the CVE is exploited: the
// CISA catalogue, the detection or a threat report. It decides the order of
// work. Who says so stands in KEV and ThreatReports, and a page names it.
func (f *Finding) KnownExploited() bool { return f.KEV || len(f.ThreatReports) > 0 }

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

// Take takes one result with verdict v back, when another answer about the same flaw
// stands in its place.
func (c *Counts) Take(v Verdict) {
	if p := c.field(v); p != nil && *p > 0 {
		*p--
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
	// Bundles describes every bundle the index lists, with its feed, its age
	// and what could not be used of it.
	Bundles []BundleInfo `json:"bundles,omitempty"`
	// Tests says what became of the real tests of the content. Nil when it has none.
	Tests *TestsInfo `json:"tests,omitempty"`
	// Added is the part that a program has made and that may only add. Nil when this
	// scanner trusts no key for it.
	Added *AddedInfo `json:"added,omitempty"`
}

// AutomaticReview is the review text of a finding that only such a detection makes.
const AutomaticReview = "made automatically, not reviewed"

// Unread reports whether nothing but a detection that no person has read has made the finding. Its
// package and its version of the repair are then those of that detection too.
func (f *Finding) Unread() bool { return f != nil && f.Automatic != nil && f.Review == AutomaticReview }

// UnreadDecides reports whether what decides about the finding beside the version, its condition, was
// said by a detection that no person has read. Something else can have found the flaw as well.
func (f *Finding) UnreadDecides() bool {
	return f.Unread() || f.Automatic != nil && (f.Basis == BasisConditionMet || f.Basis == BasisExposureUnknown)
}

// UnreadRates reports whether the severity of the finding is that of a detection which no person has
// read. Something else can have found the flaw, without a rating.
func (f *Finding) UnreadRates() bool { return f.Unread() || f.Automatic != nil && f.Automatic.Rates }

// UnreadTitle stands before the title of a detection that a program has made and that no
// person has read, wherever the title goes: into a finding, and from there into every list,
// page, message and file. So no place can show it among the words of persons without saying
// so, also one that is built later. Only the page of the detection itself leaves it out,
// and has the mark beside it.
const UnreadTitle = "Not reviewed: "

// UnreadWhy stands behind the reason of an answer that rests on such a detection.
const UnreadWhy = ". Not reviewed"

// TitleUnread is a title with UnreadTitle before it, no longer than a title can be.
func TitleUnread(title string) string {
	r := []rune(UnreadTitle + strings.TrimPrefix(title, UnreadTitle))
	if len(r) > maxTitle {
		r = append(r[:maxTitle-3], []rune("...")...)
	}
	return string(r)
}

// maxTitle is the longest title of a detection and of a finding (schema/detection.schema.json).
const maxTitle = 200

// Automatic is the statement of a detection from the part of the content that may only
// add, after the rules for that part.
type Automatic struct {
	Verdict Verdict `json:"verdict"` // exposed, affected_exposure_unknown or version_unknown
	Basis   Basis   `json:"basis"`
	// Text says in a sentence what it rests on.
	Text string `json:"text"`
	// HeldBack is what it would say if a person had read it: affected_not_exposed.
	HeldBack Verdict `json:"held_back,omitempty"`
	// References are the links that it names. They never stand among those of the finding.
	References []Reference `json:"references,omitempty"`
	// SaysExploited is true when only this detection says that the flaw is used in attacks.
	// KEV of the finding is false then,
	// and the list of CISA in the content does not have it.
	SaysExploited bool `json:"says_exploited,omitempty"`
	// Rates is true when somebody else has made the finding without a rating, and its severity is
	// the one of this detection. Only high and critical count: a lower one would take the flaw out
	// of what nobody has rated.
	Rates bool `json:"rates,omitempty"`
	// TookOver is true when the finding was there before, from something else. Then this
	// detection cannot end it.
	TookOver bool `json:"took_over,omitempty"`
	// Denied is set when the version data calls the installed version not affected. One of the two
	// is wrong, and the version data is the word of the maker.
	Denied *Denied `json:"denied,omitempty"`
	// Found is the finding that the detection would make alone, for the one who says whether the
	// flaw applies (internal/applies). What Text and the links of it say is not repeated there.
	Found *Finding `json:"-"`
	// Before is the finding as it was without the detection, nil when nobody else has made one.
	Before *Finding `json:"-"`
}

// Denied is what the version data says against a detection that no person has read.
type Denied struct {
	// Source is the name of the feed, "" for a program that no package brought. Fixed is the version
	// that has the repair, "" when the maker says that the release never had the flaw.
	Source string `json:"source,omitempty"`
	Fixed  string `json:"fixed_version,omitempty"`
}

// Says is that in words, to go on with what the detection says: "The maker calls it repaired in 1.2-3".
func (d *Denied) Says() string {
	switch {
	case d.Fixed != "":
		return "The maker calls it repaired in " + d.Fixed
	case d.Source != "":
		return "The maker says that this release does not have it"
	}
	return "The version data calls the installed version not affected"
}

// AddedInfo describes the part of the content that may only add: detections that a
// program has made and that no person has read (SPEC section 7.7).
type AddedInfo struct {
	// Status says which copy is in use, as for a bundle. Reason says why it is not the
	// one that the source offers, or why there is none.
	Status BundleStatus `json:"status"`
	Reason string       `json:"reason,omitempty"`
	// The rest describes the copy in use. Its version is the minute in which it was made.
	ContentVersion    int64              `json:"content_version,omitempty"`
	GeneratedAt       time.Time          `json:"generated_at,omitzero"`
	ExpiresAt         time.Time          `json:"expires_at,omitzero"`
	Stale             bool               `json:"stale,omitempty"`
	Source            string             `json:"source,omitempty"`
	KeyID             string             `json:"key_id,omitempty"`
	DetectionsLoaded  int                `json:"detections_loaded"`
	DetectionsSkipped []SkippedDetection `json:"detections_skipped,omitempty"`
}

// BundleStatus says which copy of a bundle is in use.
type BundleStatus string

const (
	BundleCurrent  BundleStatus = "current"   // the file the index lists
	BundleLastGood BundleStatus = "last_good" // an older copy, because that file is bad
	BundleMissing  BundleStatus = "missing"   // none
)

// BundleInfo describes one bundle in a report. For BundleLastGood the fields
// describe the older copy, and Reason says why the newer one was refused.
type BundleInfo struct {
	Path       string       `json:"path"`
	Kind       BundleKind   `json:"kind"`
	Status     BundleStatus `json:"status"`
	Reason     string       `json:"reason,omitempty"`
	Distro     string       `json:"distro,omitempty"`
	Release    string       `json:"release,omitempty"`
	Complete   *bool        `json:"complete,omitempty"`
	Year       string       `json:"year,omitempty"`
	Feed       string       `json:"feed"`
	FeedTime   time.Time    `json:"feed_time"`
	URL        string       `json:"url"`
	Licence    string       `json:"licence"`
	ApprovedBy string       `json:"approved_by,omitempty"` // who approved the batch. Empty when nobody did
	Records    int          `json:"records"`               // usable lines or entries
	Rows       int          `json:"rows,omitempty"`        // statements about one CVE in one package
	// Skipped lists the lines that could not be used.
	Skipped []SkippedLine `json:"skipped,omitempty"`
}

// SkippedLine is one line of a bundle that could not be used.
type SkippedLine struct {
	Line   int    `json:"line"`
	Name   string `json:"name,omitempty"` // package or CVE id, when the line tells
	Reason string `json:"reason"`
}

// RunningKernel stands in the place of a package in NotChecked for a kernel that
// runs and belongs to no installed package.
const RunningKernel = "running kernel"

// NotChecked is an installed package that could not be compared with the row
// data. The names "running kernel" and RunningContainers stand for something that
// is no package.
type NotChecked struct {
	Package string `json:"package"`
	Reason  string `json:"reason"`
}

// RowData sums up what version rows said about one target.
type RowData struct {
	// Files lists the bundles that were used, the most specific release
	// first. Empty when there is no row data for the release.
	Files []string `json:"files"`
	// Packages is the number of installed source packages that were looked
	// up.
	Packages int `json:"packages"`
	// CVEsAffected and CVEsNotAffected count the CVEs the rows decided.
	// CVEsUndetermined counts those about which a feed names an installed
	// package and gives no answer.
	CVEsAffected     int `json:"cves_affected"`
	CVEsUndetermined int `json:"cves_undetermined"`
	CVEsNotAffected  int `json:"cves_not_affected"`
	// CVEsWithoutRow counts CVEs that a row of another release names for an
	// installed package while the feed of this release makes no statement.
	// They are not listed.
	CVEsWithoutRow int `json:"cves_without_row"`
	// NotChecked lists installed packages that could not be compared.
	NotChecked []NotChecked `json:"not_checked"`
}

// FactsSummary is the short view of a target's facts that a report carries
// instead of the whole facts document.
type FactsSummary struct {
	OS       *OSFact     `json:"os,omitempty"`
	Device   *DeviceFact `json:"device,omitempty"`
	Packages int         `json:"packages"`
	// Parts is the number of programs and libraries outside of packages.
	Parts int `json:"parts,omitempty"`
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
		Device:   f.Device,
		Packages: len(f.Pkg),
		Parts:    len(f.Parts),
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
	// ToFix is what there is to do, the most urgent first: one entry for each update, for each
	// package without one, and for each setting. Every finding that somebody can end is in
	// one of them. See tofix.go.
	ToFix []ToFix `json:"to_fix,omitempty"`
	// Conditions are what the flaws of this machine take, each once, with what was read. The
	// findings name them in applies.
	Conditions []ConditionRead `json:"conditions,omitempty"`
	// Inventory is what the machine has and runs. Nil for a target without packages.
	Inventory *Inventory `json:"inventory,omitempty"`
	// Findings holds the listed results: every verdict except not_affected
	// and not_applicable.
	Findings []Finding `json:"findings"`
	// Counts covers every evaluated detection, listed or not, every CVE that
	// version rows decided, and the finding about the release itself. One CVE
	// counts once.
	Counts Counts `json:"counts"`
	// RowData is nil for http targets, for targets that were not scanned and
	// in reports of schema version 1.0.
	RowData *RowData `json:"row_data,omitempty"`
	// Containers says which containers were noticed on the target. Nobody
	// looked into them: when there are some, or when that is not known,
	// RowData.NotChecked and Incomplete say so. Nil for targets that do not run,
	// for http targets, for targets that were not scanned and in reports of
	// older engines.
	Containers *Containers `json:"containers,omitempty"`
	// Incomplete says in sentences why the version checks of this target do
	// not cover everything: no row data for the release, an old copy of it,
	// a package that could not be compared, a release without support,
	// containers that were not looked into, a web server that does not say which
	// version it runs. A target with an entry here is never a clean one.
	Incomplete []string `json:"incomplete,omitempty"`
	// NotCompared lists the kinds of version data that say something about such a
	// machine and that the content does not have. Incomplete says it in a sentence.
	NotCompared []DataKind `json:"not_compared,omitempty"`
	// Tried lists the real tests that were meant for this target, those that found an open
	// door first, and also those that were not run, with the reason.
	Tried []Tried `json:"tried,omitempty"`
	// DetectionsEvaluated is the number of detections that produced a
	// result on this target.
	DetectionsEvaluated int `json:"detections_evaluated"`
	// DetectionsFailed lists detections whose evaluation returned an error
	// on this target, and those whose probe read no version there.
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

// ReportSchemaVersion is the schema_version of the reports this engine
// writes. Version 1.1 added kind, review, exploited and affected to findings,
// bundles to the content block, and row_data, containers and incomplete to targets.
// Version 1.2 added threat_reports to findings. Version 1.3 added unless to findings,
// place to affected packages, not_compared to targets, and device and parts to the
// summary of the facts. Version 1.4 added in_use to findings, and to_fix and inventory to
// targets. Version 1.5 added applies to findings and conditions to targets, and to_fix says
// how many flaws apply: counts stands in the place of in_use_now. Version 1.6
// added tried and automatic to findings, tried to targets, and tests and added to the content
// block. Version 1.7 added tree_version, not_compared and settings to the kernel of an inventory,
// the word new_build for how something is in use, and rates to automatic. A report of a lower version has none of what a higher one added and is still valid.
const ReportSchemaVersion = "1.7"

// reportSchema10 is the first version, without kinds.
const reportSchema10 = "1.0"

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
		r.SchemaVersion = ReportSchemaVersion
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
		if t.Containers != nil && t.Containers.Engines == nil {
			t.Containers.Engines = []ContainerEngine{}
		}
		if t.RowData != nil && t.RowData.Files == nil {
			t.RowData.Files = []string{}
		}
		if t.RowData != nil && t.RowData.NotChecked == nil {
			t.RowData.NotChecked = []NotChecked{}
		}
		for j := range t.Findings {
			t.Findings[j].Normalize()
			if t.Findings[j].Kind == "" && r.SchemaVersion != reportSchema10 {
				t.Findings[j].Kind = FindingDetection
			}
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
