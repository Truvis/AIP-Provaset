package model

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Detection is one detection document (SPEC section 3), validated by
// schema/detection.schema.json. The file name is <ID>.json.
type Detection struct {
	SchemaVersion string            `json:"schema_version"`
	ID            string            `json:"id"`
	Aliases       []string          `json:"aliases,omitzero"`
	Title         string            `json:"title"`
	Summary       string            `json:"summary"`
	Severity      Severity          `json:"severity"`
	KEV           bool              `json:"kev"`
	Taxonomy      *Taxonomy         `json:"taxonomy,omitempty"`
	References    []Reference       `json:"references"`
	Applicability ApplicabilityRows `json:"applicability"`
	// Requires lists fact requests from the closed catalogue. os and pkg are
	// always collected and are not listed.
	Requires []FactRequest `json:"requires"`
	// Exposure is nil when the detection has no exposure condition. Then an
	// affected package is exposed unconditionally unless a mitigation is true.
	Exposure    *Condition   `json:"exposure,omitempty"`
	Mitigations []Mitigation `json:"mitigations,omitzero"`
	Probes      []Probe      `json:"probes,omitzero"`
	// SafeTest is the harmless test of the flaw from outside. Nil when there is none.
	SafeTest   *SafeTest  `json:"safe_test,omitempty"`
	Validation Validation `json:"validation"`
	Provenance Provenance `json:"provenance"`
	Tests      []Test     `json:"tests"`
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-([0-9]{4}|[1-9][0-9]{4,11})$`)

// CVEs returns the CVEs that the detection answers for: its id and its aliases,
// as far as they are CVE ids.
func (d *Detection) CVEs() []string {
	var out []string
	for _, id := range append([]string{d.ID}, d.Aliases...) {
		if cveID.MatchString(id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// OtherCVEs returns the CVEs that the detection answers for besides its id.
func (d *Detection) OtherCVEs() []string {
	var out []string
	for _, id := range d.CVEs() {
		if id != d.ID {
			out = append(out, id)
		}
	}
	return out
}

// ApplicabilityRows is the "applicability" object of a detection. The first
// row that matches the target and whose package is installed decides.
type ApplicabilityRows struct {
	Rows []Row `json:"rows"`
}

// Taxonomy says where a detection stands in lists and filters. No verdict
// depends on it. The words come from closed lists that the pipeline checks
// before a release (docs/CONTENT_LAYOUT.md). The engine does not know the
// lists, so a new word needs no new engine.
type Taxonomy struct {
	Type       string   `json:"type"`                // what the check rests on, such as "version"
	Products   []string `json:"products"`            // at least one
	Subsystems []string `json:"subsystems,omitzero"` // "product/part"
	Tags       []string `json:"tags,omitzero"`
}

// Severity is the vendor severity of a detection.
type Severity struct {
	Label  Level    `json:"label"`
	CVSSv3 *float64 `json:"cvss_v3,omitempty"` // nil when no score is assigned
	Vector string   `json:"vector,omitempty"`
}

// Reference kinds.
const (
	RefAdvisory = "advisory"
	RefCVE      = "cve"
	RefTracker  = "tracker"
	RefVendor   = "vendor"
	RefPatch    = "patch"
	RefArticle  = "article"
	RefOther    = "other"
)

// Reference is a link shown with a finding.
type Reference struct {
	URL  string `json:"url"`
	Kind string `json:"kind"`
}

// Row is one applicability row: what one structured feed says about one
// package on one platform. Rows are generated from feeds, never by a model.
type Row struct {
	// ID is unique within the detection, for example "debian-12".
	ID        string    `json:"id"`
	Ecosystem Ecosystem `json:"ecosystem"`
	// Distro is the os-release ID the row applies to. Empty for product rows.
	Distro string `json:"distro,omitempty"`
	// Release is a major version ("12", "9") or an exact VERSION_ID for
	// Ubuntu and Alpine ("22.04", "3.19"). Empty for product rows. See
	// ReleaseMatches.
	Release string `json:"release,omitempty"`
	// Package is a package name, or a name from KnownProducts for product
	// rows.
	Package     string      `json:"package"`
	PackageKind PackageKind `json:"package_kind,omitempty"` // empty for product rows
	// Binaries narrows a source row to the binary packages that carry the
	// flaw. Empty means every binary package built from the source. A
	// package left over from an older release is then not mistaken for the
	// vulnerable one.
	Binaries []string `json:"binaries,omitempty"`
	// Module is the module stream an rpm row holds for, as "name:stream".
	// Such a row is compared only with packages of that stream, and a row
	// without a module never with a module build.
	Module string `json:"module,omitempty"`
	// Introduced is the first affected version. Empty means "from the
	// beginning".
	Introduced string `json:"introduced,omitempty"`
	// Fixed is the first fixed version in the native format. Empty when no
	// fix exists (status unfixed) or the row is not_affected.
	Fixed  string    `json:"fixed,omitempty"`
	Status RowStatus `json:"status"`
	Source RowSource `json:"source"`
}

// RowSource names the structured feed a row came from.
type RowSource struct {
	Name    string `json:"name"`    // for example "debian-security-tracker"
	URL     string `json:"url"`     // where the row can be checked
	Licence string `json:"licence"` // SPDX identifier, a short note, or "unstated"
}

// Quote is a verbatim piece of a source and where it was read.
type Quote struct {
	Quote string `json:"quote"`
	URL   string `json:"url"`
}

// Condition is a CEL expression over the fact variables with its origin and
// evidence. It is the shape of "exposure" and of each mitigation.
type Condition struct {
	Expr        string `json:"expr"`
	Description string `json:"description"`
	// Met and NotMet say in one short sentence what it means that the
	// expression is true, and that it is false. Empty when the author wrote
	// none. No verdict depends on them.
	Met      string  `json:"met,omitempty"`
	NotMet   string  `json:"not_met,omitempty"`
	Origin   Origin  `json:"origin"`
	Evidence []Quote `json:"evidence"`
}

// Mitigation is a condition that, when true, means the flaw is not reachable
// even though the package is affected.
type Mitigation struct {
	ID string `json:"id"`
	Condition
	// Setting is what a person writes to have it in place, for example
	// "LoginGraceTime 0", and File where. SideEffect is what it costs. Texts
	// for people, empty when the author wrote none.
	Setting    string `json:"setting,omitempty"`
	File       string `json:"file,omitempty"`
	SideEffect string `json:"side_effect,omitempty"`
}

// Probe is one declarative HTTP fingerprint (SPEC section 6).
type Probe struct {
	ID       string       `json:"id"`
	Protocol string       `json:"protocol"` // "http"
	Request  ProbeRequest `json:"request"`
	Match    ProbeMatch   `json:"match"`
	// Affected is the version range that makes a match a finding. Nil means
	// any match is a finding.
	Affected *ProbeAffected `json:"affected,omitempty"`
	Result   Verdict        `json:"result"` // always VerdictPotential
}

// ProbeRequest is the single request a probe sends. No body, no headers.
type ProbeRequest struct {
	Method string `json:"method"` // GET, HEAD or OPTIONS
	Path   string `json:"path"`
}

// ProbeMatch says which response header to read and how.
type ProbeMatch struct {
	Header string `json:"header"`
	Regex  string `json:"regex"` // RE2 syntax
	// VersionGroup is the capture group holding the version. 0 means the
	// probe does not extract a version.
	VersionGroup int `json:"version_group,omitempty"`
}

// ProbeAffected is the affected range for a fingerprinted version:
// Introduced <= version < Fixed, with an empty bound meaning unbounded.
type ProbeAffected struct {
	Scheme     string `json:"scheme"` // SchemeGeneric in practice
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

// Validation records how far a detection has been validated.
type Validation struct {
	Tier Tier `json:"tier"`
	// MayLower allows an affected_not_exposed verdict to lower priority by
	// one level. Only valid for T1 with a non-empty ApprovedBy.
	MayLower   bool     `json:"may_lower"`
	Fixtures   []string `json:"fixtures,omitzero"`
	ApprovedBy []string `json:"approved_by,omitzero"`
}

// Authors named in Provenance.AuthoredBy.
const (
	AuthorHuman      = "human"       // a person wrote it
	AuthorPipeline   = "pipeline"    // provaforge assembled it from its own recorded stages
	AuthorAIAssisted = "ai-assisted" // a model drafted it outside the pipeline
)

// Provenance records who wrote a detection and from what.
type Provenance struct {
	AuthoredBy      string      `json:"authored_by"`
	PipelineVersion string      `json:"pipeline_version,omitempty"`
	Model           string      `json:"model,omitempty"`
	ReviewedBy      []string    `json:"reviewed_by,omitzero"`
	Sources         []SourceRef `json:"sources"`
}

// Reviewed reports whether at least one person is named in ReviewedBy. A
// name that is only white space does not count.
func (p Provenance) Reviewed() bool {
	for _, name := range p.ReviewedBy {
		if strings.TrimSpace(name) != "" {
			return true
		}
	}
	return false
}

// SourceRef is one document the detection was derived from.
type SourceRef struct {
	URL       string    `json:"url"`
	SHA256    string    `json:"sha256,omitempty"`
	FetchedAt time.Time `json:"fetched_at,omitzero"`
}

// Test is one embedded test: facts in, expected verdict out.
type Test struct {
	Name string `json:"name"`
	// Facts is a partial facts document.
	Facts Facts `json:"facts"`
	// Unknown lists canonical paths to treat as unknown, in addition to
	// Facts.Unknown.
	Unknown []string    `json:"unknown,omitzero"`
	Expect  Expectation `json:"expect"`
}

// Expectation is what a test asserts about the finding. Only Verdict is
// mandatory. An empty Basis or Priority is not checked. A nil MissingFacts is
// not checked, an empty non-nil one asserts that nothing is missing.
type Expectation struct {
	Verdict      Verdict  `json:"verdict"`
	Basis        Basis    `json:"basis,omitempty"`
	Priority     Level    `json:"priority,omitempty"`
	MissingFacts []string `json:"missing_facts,omitzero"`
}

// HasExposureLogic reports whether the detection defines an exposure
// condition or at least one mitigation. Such detections need tests for
// affected_not_exposed and affected_exposure_unknown.
func (d *Detection) HasExposureLogic() bool {
	return d.Exposure != nil || len(d.Mitigations) > 0
}

// FileName returns "<ID>.json".
func (d *Detection) FileName() string { return d.ID + ".json" }

// DecodeStrict decodes exactly one JSON value from data into v. It rejects
// unknown object fields, a name that stands twice in one object, and anything
// but white space after the value.
//
// Of two members with one name the last one counts for most programs. A person
// who reads a signed index with two lists of revocations cannot tell which one
// is in force, so neither is.
func DecodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the JSON value")
	}
	names := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(true))
	if _, err := names.ReadValue(); err != nil {
		return err
	}
	return nil
}

// ParseDetection decodes a detection strictly. It does not validate it against
// the schema and does not lint it. That is eval.Lint.
func ParseDetection(data []byte) (*Detection, error) {
	var d Detection
	if err := DecodeStrict(data, &d); err != nil {
		return nil, fmt.Errorf("parse detection: %w", err)
	}
	return &d, nil
}
