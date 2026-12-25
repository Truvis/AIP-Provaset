package core

import (
	"context"
	"time"

	"provaset/internal/model"
)

// ReviewDecision is the outcome of a review.
type ReviewDecision string

const (
	ReviewApproved ReviewDecision = "approved"
	ReviewRejected ReviewDecision = "rejected"
)

// ReviewItem is a detection file that waits for a person.
type ReviewItem struct {
	// DetectionID is the name of the file without ".json".
	DetectionID string `json:"detection_id"`
	Title       string `json:"title"`
	// SHA256 is the hex digest of the file as it is now.
	SHA256 string `json:"sha256"`
	// ModifiedAt is when the file was written.
	ModifiedAt time.Time `json:"modified_at"`
	// Changed is true when somebody approved the file and it is another one
	// now (decision U10). ReviewedBy are the names that it still has.
	Changed    bool     `json:"changed_after_review"`
	ReviewedBy []string `json:"reviewed_by,omitempty"`
	// Last is the newest decision about the detection, nil without one. As long
	// as Last.SHA256 is SHA256, it was about this file.
	Last *Review `json:"last,omitempty"`
	// Issues are those of the lint, and whatever else is wrong with the file.
	Issues []model.Issue `json:"issues"`
	// TestsPassed and TestsTotal are the embedded tests.
	TestsPassed int `json:"tests_passed"`
	TestsTotal  int `json:"tests_total"`
	// ModelConditions is the number of conditions of origin "model", Conditions
	// that of all, mitigations included.
	ModelConditions int `json:"model_conditions"`
	Conditions      int `json:"conditions"`
	// Ready is true when nothing but the review is missing: no error of the
	// lint, and every embedded test passes.
	Ready bool `json:"ready"`
}

// Rejected reports whether the last decision was a rejection of the file as it
// is now.
func (r ReviewItem) Rejected() bool {
	return r.Last != nil && r.Last.Decision == ReviewRejected && r.Last.SHA256 == r.SHA256
}

// ReviewDetail is the page of one file.
type ReviewDetail struct {
	Item      ReviewItem         `json:"item"`
	Detection *model.Detection   `json:"detection"`
	Tests     []model.TestResult `json:"tests"`
	Earlier   []Review           `json:"earlier"`
	// Checklist are the questions that an approval has to answer with yes.
	Checklist []string `json:"checklist"`
}

// ChecklistAnswer is one question of docs/AUTHORING.md section 8 with the
// answer.
type ChecklistAnswer struct {
	Question string `json:"question"`
	Yes      bool   `json:"yes"`
	Note     string `json:"note,omitempty"`
}

// ReviewInput is the decision of a reviewer.
type ReviewInput struct {
	DetectionID string
	// SHA256 is the digest of the bytes the reviewer saw. The decision is
	// refused when the file has changed since.
	SHA256   string
	Decision ReviewDecision
	Answers  []ChecklistAnswer
	// Comment is required to reject.
	Comment string
}

// Review is a recorded decision. Reviews are only ever added.
type Review struct {
	ID          string `json:"id"`
	DetectionID string `json:"detection_id"`
	SHA256      string `json:"sha256"`
	// Written is the digest of the file with the name of the reviewer in it.
	// "" for a rejection. As long as the file has this digest it counts as
	// reviewed.
	Written  string            `json:"written_sha256,omitempty"`
	Decision ReviewDecision    `json:"decision"`
	Reviewer Actor             `json:"reviewer"`
	Answers  []ChecklistAnswer `json:"answers"`
	Comment  string            `json:"comment,omitempty"`
	At       time.Time         `json:"at"`
}

// Reviews is the review workspace (CONSOLE.md section 10). All methods need
// reviewer. internal/console/core implements it. Without review.dir in the
// configuration every method returns an error of code not_implemented that
// says so.
//
//console:service
type Reviews interface {
	// List reads the directory. Its length is bounded by the directory, so it
	// is not paged.
	List(ctx context.Context, p Principal) ([]ReviewItem, error)
	// Directory is review.dir of the configuration, for the words of the page.
	Directory(ctx context.Context, p Principal) (string, error)
	Get(ctx context.Context, p Principal, detectionID string) (ReviewDetail, error)
	// Evaluate runs the detection against the facts of one machine, read now
	// with the normal collectors. It stores nothing.
	Evaluate(ctx context.Context, p Principal, detectionID, machineID string) (*model.Finding, error)
	// Decide records the decision. An approval also writes the name of the
	// principal into provenance.reviewed_by of the file.
	Decide(ctx context.Context, p Principal, in ReviewInput) (Review, error)
	// History lists all recorded decisions, newest first.
	History(ctx context.Context, p Principal, page Page) (List[Review], error)
}

// ReviewReader reads recorded decisions.
type ReviewReader interface {
	// Reviews lists the newest first. An empty id means all detections.
	Reviews(ctx context.Context, detectionID string, page Page) (List[Review], error)
	// ApprovedFiles returns, for each detection that was ever approved,
	// Review.Written of its approvals.
	ApprovedFiles(ctx context.Context) (map[string][]string, error)
	// LatestReviews returns the newest decision about each detection.
	LatestReviews(ctx context.Context) (map[string]Review, error)
}

// ReviewWriter records decisions.
type ReviewWriter interface {
	InsertReview(ctx context.Context, r Review) error
}
