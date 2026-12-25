package core

import (
	"context"
	"time"
)

// MaxExceptionDays is the longest an accepted risk can last.
const MaxExceptionDays = 365

// EndReason says why an accepted risk is no longer in force.
type EndReason string

const (
	EndExpired EndReason = "expired"
	EndRevoked EndReason = "revoked"
	// EndWorse: the verdict got worse (CONSOLE.md section 8).
	EndWorse EndReason = "worse"
	// EndReopened: the finding was resolved or retired and came back.
	EndReopened EndReason = "reopened"
)

// Exception is an accepted risk. It hides nothing: the finding keeps its
// verdict and is counted as accepted.
type Exception struct {
	ID          string     `json:"id"`
	FindingID   string     `json:"finding_id"`
	DetectionID string     `json:"detection_id"`
	Machine     MachineRef `json:"machine"`
	Reason      string     `json:"reason"`
	CreatedBy   Actor      `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	// EndedAt is set when it ended before or at its expiry.
	EndedAt   time.Time `json:"ended_at,omitzero"`
	EndedBy   Actor     `json:"ended_by,omitzero"`
	EndReason EndReason `json:"end_reason,omitempty"`
}

// NewException is the input for an accepted risk.
type NewException struct {
	FindingID string
	Reason    string
	ExpiresAt time.Time
}

// Exceptions manages accepted risks. List needs viewer, the changes need
// operator. internal/console/core implements it.
//
//console:service
type Exceptions interface {
	// List shows the ones in force, or all with ended true.
	List(ctx context.Context, p Principal, ended bool, page Page) (List[Exception], error)
	// Accept needs a reason and an expiry within MaxExceptionDays. Only an
	// open finding can be accepted.
	Accept(ctx context.Context, p Principal, in NewException) (Exception, error)
	Revoke(ctx context.Context, p Principal, id string) error
	// Sweep records the end of accepted risks that ran out. Only the system
	// calls it. The findings are back in the open list before it runs.
	Sweep(ctx context.Context, p Principal) (int, error)
}

// ExceptionReader reads accepted risks.
type ExceptionReader interface {
	Exception(ctx context.Context, id string) (Exception, error)
	// ActiveException returns the one in force for a finding, or not found.
	ActiveException(ctx context.Context, findingID string) (Exception, error)
	Exceptions(ctx context.Context, ended bool, page Page) (List[Exception], error)
	// ExpiredExceptions returns those past their expiry whose end was not
	// recorded, at most limit.
	ExpiredExceptions(ctx context.Context, now time.Time, limit int) ([]Exception, error)
}

// ExceptionWriter changes accepted risks and keeps Finding.AcceptedUntil in
// step.
type ExceptionWriter interface {
	// InsertException is a conflict while another one is in force.
	InsertException(ctx context.Context, e Exception) error
	EndException(ctx context.Context, id string, reason EndReason, by Actor, at time.Time) error
}
