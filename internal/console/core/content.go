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
	// Reviewed is how many of the loaded detections a person has reviewed.
	Reviewed int `json:"reviewed"`
	// Rows describes the version data of the feeds, nil without any.
	Rows *RowsStatus `json:"rows,omitempty"`
	// Refused is true when the content is older than content.max_content_age,
	// so that no scan starts.
	Refused bool `json:"refused"`
}

// RowsStatus is the version data in the content.
type RowsStatus struct {
	// Platforms is the number of distribution releases with data.
	Platforms int `json:"platforms"`
	// ApprovedBy is who approved the batch. That is not a review of single
	// rows.
	ApprovedBy string    `json:"approved_by,omitempty"`
	ApprovedAt time.Time `json:"approved_at,omitzero"`
	// ReadAt is when the feeds were read.
	ReadAt time.Time `json:"read_at,omitzero"`
}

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
	Detections(ctx context.Context, p Principal, f DetectionFilter, page Page) (List[DetectionRow], error)
	Detection(ctx context.Context, p Principal, id string) (DetectionDetail, error)
}
