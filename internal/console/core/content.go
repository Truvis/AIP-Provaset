package core

import (
	"context"
	"time"

	"provaset/internal/model"
)

// ContentStatus is the state of the detection content.
type ContentStatus struct {
	// Active is false until content was pulled once. The fields below are then
	// empty.
	Active  bool              `json:"active"`
	Info    model.ContentInfo `json:"info"`
	Revoked []string          `json:"revoked"`
	// PulledAt is when the active set was activated.
	PulledAt time.Time `json:"pulled_at,omitzero"`
	// LastAttemptAt and LastError describe the last pull, good or bad.
	LastAttemptAt time.Time `json:"last_attempt_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	NextPullAt    time.Time `json:"next_pull_at,omitzero"`
	// Refused is true when the content is older than content.max_content_age,
	// so that no scan starts.
	Refused bool `json:"refused"`
	// Loading is true for the moments after the start of the console in which
	// the stored content is checked.
	Loading bool `json:"loading"`
	// Source, PullInterval and MaxAge are what the configuration says. MaxAge
	// is zero when content of any age is used. Keys are the trusted keys.
	Source       string        `json:"source"`
	PullInterval time.Duration `json:"-"`
	MaxAge       time.Duration `json:"-"`
	Keys         []TrustedKey  `json:"keys"`
}

// TrustedKey is a key in the trust directory. Only content that one of them
// signed is used.
type TrustedKey struct {
	ID string `json:"id"`
	// Fingerprint is the SHA-256 of the 32 bytes of the key, in the form of
	// ssh-keygen: "SHA256:" and base64.
	Fingerprint string `json:"fingerprint"`
}

// ContentVersion is a set of content that was in use, for the question why
// the number of findings moved.
type ContentVersion struct {
	Version     int64     `json:"version"`
	ActivatedAt time.Time `json:"activated_at"`
	GeneratedAt time.Time `json:"generated_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	KeyID       string    `json:"key_id"`
	// Detections is how many were loaded, Skipped how many failed a check.
	Detections int `json:"detections"`
	Skipped    int `json:"skipped"`
	// Compared is false for the first version, and when the one before is not
	// known. The next fields are then empty.
	Compared bool `json:"compared"`
	// Added, Changed and Removed name detections, at most MaxVersionNames of
	// each. The numbers are exact.
	Added    []string `json:"added"`
	Changed  []string `json:"changed"`
	Removed  []string `json:"removed"`
	AddedN   int      `json:"added_n"`
	ChangedN int      `json:"changed_n"`
	RemovedN int      `json:"removed_n"`
	// Opened counts findings on machines that had been checked before and that
	// only this content found, Retired those whose detection it took away.
	Opened  int `json:"opened"`
	Retired int `json:"retired"`
}

// MaxVersionNames bounds the names in a ContentVersion.
const MaxVersionNames = 50

// DetectionRow is one detection of the active content in a list.
type DetectionRow struct {
	ID       string      `json:"id"`
	Title    string      `json:"title"`
	Severity model.Level `json:"severity"`
	KEV      bool        `json:"kev"`
	Tier     model.Tier  `json:"tier"`
	Reviewed bool        `json:"reviewed"`
	// Platforms are the distributions and products of the version rows, for
	// example "debian 12" or "nginx".
	Platforms []string `json:"platforms"`
	// Conditions is true when it looks at the configuration and not only at
	// versions. Probe is true when it can check a web address.
	Conditions bool `json:"conditions"`
	Probe      bool `json:"probe"`
	// Packages are those of the version rows.
	Packages []string `json:"packages"`
	// OpenFindings is the number of machines it hits now.
	OpenFindings int `json:"open_findings"`
}

// DetectionFilter selects detections. A zero field selects everything.
type DetectionFilter struct {
	Query    string // a part of the id, the title or a package name
	Severity model.Level
	Tier     model.Tier
	KEV      *bool
	Reviewed *bool
	Probe    *bool
	// Conditions selects detections that look at settings, or those that only
	// compare a version. Platform is one of DetectionRow.Platforms. Found
	// selects those with an open finding here, or without one.
	Conditions *bool
	Platform   string
	Found      *bool
}

// DetectionCounts are the numbers of the detections that a filter leaves.
type DetectionCounts struct {
	All        int `json:"all"`
	KEV        int `json:"known_exploited"`
	Reviewed   int `json:"reviewed"`
	Conditions int `json:"conditions"`
	Probe      int `json:"probe"`
	Found      int `json:"found"`
	// Platforms counts them by platform.
	Platforms map[string]int `json:"platforms"`
}

// DetectionDetail is one detection with the result of its embedded tests.
type DetectionDetail struct {
	Row       DetectionRow       `json:"row"`
	Detection *model.Detection   `json:"detection"`
	Tests     []model.TestResult `json:"tests"`
}

// Content shows and pulls the detection content. Reading needs viewer, Pull
// needs operator. internal/console/engine implements it, because it owns the
// active set. The set comes from internal/content only.
//
//console:service
type Content interface {
	Status(ctx context.Context, p Principal) (ContentStatus, error)
	// Pull fetches and verifies the content now. An error leaves the active
	// set in use.
	Pull(ctx context.Context, p Principal) (ContentStatus, error)
	// Versions lists the content that was in use, the newest first.
	Versions(ctx context.Context, p Principal, page Page) (List[ContentVersion], error)
	// Detections lists those with the most open findings here first, then the
	// newest id. Counts has the numbers for the same filter.
	Detections(ctx context.Context, p Principal, f DetectionFilter, page Page) (List[DetectionRow], error)
	Counts(ctx context.Context, p Principal, f DetectionFilter) (DetectionCounts, error)
	Detection(ctx context.Context, p Principal, id string) (DetectionDetail, error)
}

// ContentReader reads which content was in use.
type ContentReader interface {
	ContentVersions(ctx context.Context, page Page) (List[ContentVersion], error)
}

// ContentWriter records it.
type ContentWriter interface {
	// AddContentVersion records that a version came into use. A version that
	// is in the list already stays as it is.
	AddContentVersion(ctx context.Context, v ContentVersion) error
	// CountContentEffect adds to Opened and Retired of a version.
	CountContentEffect(ctx context.Context, version int64, opened, retired int) error
}
