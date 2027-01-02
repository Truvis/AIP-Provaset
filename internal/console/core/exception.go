package core

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/model"
)

// Limits of an exception.
const (
	// MaxExceptionDays is the longest an exception can last, from the day it
	// is made or extended.
	MaxExceptionDays = 365
	MaxReason        = 2000
)

// ExceptionKind tells a decision about a risk from a fault of the product.
type ExceptionKind string

const (
	// ExceptionAcceptedRisk: the finding is right, and somebody lives with
	// it for a time.
	ExceptionAcceptedRisk ExceptionKind = "accepted_risk"
	// ExceptionFalseAlarm: the finding is wrong here. It ends when the
	// detection changes, because the reason may be gone.
	ExceptionFalseAlarm ExceptionKind = "false_alarm"
)

// ExceptionKinds returns every kind.
func ExceptionKinds() []ExceptionKind {
	return []ExceptionKind{ExceptionAcceptedRisk, ExceptionFalseAlarm}
}

// ExceptionScope says which findings an exception covers.
type ExceptionScope string

const (
	// ScopeFinding is one finding.
	ScopeFinding ExceptionScope = "finding"
	// ScopeTag is one detection on every machine with a tag, also on those
	// that get the tag later.
	ScopeTag ExceptionScope = "tag"
	// ScopeAll is one detection on every machine.
	ScopeAll ExceptionScope = "all"
)

// ExceptionScopes returns every scope, the narrowest first.
func ExceptionScopes() []ExceptionScope { return []ExceptionScope{ScopeFinding, ScopeTag, ScopeAll} }

// EndReason says why an exception no longer covers a finding, or why it ended
// as a whole.
type EndReason string

const (
	EndExpired EndReason = "expired"
	EndRevoked EndReason = "revoked"
	// EndWorse: the verdict got worse (CONSOLE.md section 8). An exception
	// with a wide scope goes on for its other findings.
	EndWorse EndReason = "worse"
	// EndClosed: the finding was resolved or its detection retired. The
	// exception belonged to a problem that is gone. When it comes back,
	// somebody has to decide again.
	EndClosed EndReason = "closed"
	// EndDetectionChanged: a false alarm ends when the detection changes.
	EndDetectionChanged EndReason = "detection_changed"
	// EndOutOfScope: the machine no longer has the tag.
	EndOutOfScope EndReason = "out_of_scope"
	// EndMachineRemoved: the machine was deleted.
	EndMachineRemoved EndReason = "machine_removed"
	// EndConfirmed: it was accepted while only a check had found it that no person has read, and now
	// somebody else says that the flaw is there.
	EndConfirmed EndReason = "confirmed"
)

// EndReasons returns every reason.
func EndReasons() []EndReason {
	return []EndReason{EndExpired, EndRevoked, EndWorse, EndClosed, EndDetectionChanged, EndOutOfScope, EndMachineRemoved, EndConfirmed}
}

// Exception is an accepted risk or a false alarm. It hides nothing: the
// finding keeps its verdict and is counted as accepted.
type Exception struct {
	ID          string         `json:"id"`
	Kind        ExceptionKind  `json:"kind"`
	Scope       ExceptionScope `json:"scope"`
	DetectionID string         `json:"detection_id"`
	// Title and KEV are those of the detection now.
	Title string `json:"title,omitempty"`
	KEV   bool   `json:"kev"`
	// FindingID and Machine are set for ScopeFinding, Tag for ScopeTag.
	FindingID string      `json:"finding_id,omitempty"`
	Machine   *MachineRef `json:"machine,omitempty"`
	Tag       string      `json:"tag,omitempty"`
	Reason    string      `json:"reason"`
	// Fault says what is wrong with a false alarm. TicketURL is an https link
	// into another system.
	Fault     Fault     `json:"fault,omitempty"`
	TicketURL string    `json:"ticket_url,omitempty"`
	CreatedBy Actor     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Extensions are the later decisions to go on, the oldest first.
	Extensions []ExceptionExtension `json:"extensions,omitempty"`
	// DetectionSHA256 is the detection at the time of the decision.
	DetectionSHA256 string `json:"detection_sha256,omitempty"`
	// Exposed and MaxPriority are the worst that the person saw: whether one
	// of the findings was exposed or potential, and their highest priority. A
	// finding that is worse is not covered.
	Exposed     bool        `json:"exposed"`
	MaxPriority model.Level `json:"max_priority"`
	// Unread is true when only a check that no person has read had found the flaw then. What
	// somebody else finds is not covered.
	Unread bool `json:"unread,omitempty"`
	// Findings is how many it covers now. Earlier is how often the same was
	// accepted before, which shows an exception that never ends.
	Findings int `json:"findings"`
	Earlier  int `json:"earlier"`
	// EndedAt is set when it ended before or at its expiry.
	EndedAt   time.Time `json:"ended_at,omitzero"`
	EndedBy   Actor     `json:"ended_by,omitzero"`
	EndReason EndReason `json:"end_reason,omitempty"`
	// Returned is how many findings went back to the open list when it ended.
	Returned int `json:"returned"`
}

// InForce reports whether the exception counts at now.
func (x Exception) InForce(now time.Time) bool { return x.EndedAt.IsZero() && x.ExpiresAt.After(now) }

// Covers reports whether an exception in force applies to an open finding on
// a machine with these tags. It does not when the finding is worse than what
// the person saw, when a false alarm was about another version of the
// detection, or when only a check had found it that no person has read, and now somebody else has.
func (x Exception) Covers(f Finding, tags []string) bool {
	switch {
	case f.State != FindingOpen || f.DetectionID != x.DetectionID:
		return false
	case x.Scope == ScopeFinding && x.FindingID != f.ID:
		return false
	case x.Scope == ScopeTag && !slices.ContainsFunc(tags, func(t string) bool { return strings.EqualFold(t, x.Tag) }):
		return false
	case x.Kind == ExceptionFalseAlarm && differ(x.DetectionSHA256, f.DetectionSHA256):
		return false
	case !x.Exposed && f.Verdict.Actionable(), x.Unread && !f.Unread:
		return false
	}
	return f.Priority.Rank() <= x.MaxPriority.Rank()
}

// differ reports whether two digests are known and not equal.
func differ(a, b string) bool { return a != "" && b != "" && a != b }

// Cover puts a finding under an exception.
func (x Exception) Cover(f *Finding, at time.Time) {
	f.ExceptionID, f.ExceptionKind = x.ID, x.Kind
	f.AcceptedSince, f.AcceptedUntil = at, x.ExpiresAt
}

// Uncover takes a finding out of its exception. The clock of a target stood
// still meanwhile, so its date moves by that time. A date that a person set
// stays.
func (f *Finding) Uncover(at time.Time) {
	if f.DueDays > 0 && !f.AcceptedSince.IsZero() && at.After(f.AcceptedSince) {
		f.DueAt = f.DueAt.Add(at.Sub(f.AcceptedSince))
	}
	f.ExceptionID, f.ExceptionKind = "", ""
	f.AcceptedSince, f.AcceptedUntil = time.Time{}, time.Time{}
}

// ExceptionExtension is a later decision to let an exception go on.
type ExceptionExtension struct {
	At     time.Time `json:"at"`
	By     Actor     `json:"by"`
	Reason string    `json:"reason"`
	// From and To are the end before and after.
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// CoveredFinding is a finding under an exception, now or earlier.
type CoveredFinding struct {
	ExceptionID string     `json:"exception_id"`
	FindingID   string     `json:"finding_id"`
	Machine     MachineRef `json:"machine"`
	Since       time.Time  `json:"since"`
	// Until and EndReason are set when it left.
	Until     time.Time `json:"until,omitzero"`
	EndReason EndReason `json:"end_reason,omitempty"`
}

// NewException is the input for an exception. With ScopeFinding it makes one
// for each finding of the selection, which must be findings of one detection
// (decision U2, SelectionPreview.Detections). With ScopeTag and ScopeAll it makes one
// for DetectionID.
type NewException struct {
	Kind        ExceptionKind
	Scope       ExceptionScope
	Findings    FindingSelection
	DetectionID string
	Tag         string
	Reason      string
	// Fault is for a false alarm, TicketURL is optional.
	Fault     Fault
	TicketURL string
	ExpiresAt time.Time
}

// Fault says what is wrong with a finding that somebody calls a false alarm.
type Fault string

const (
	// FaultPatched: the package has the patch, and its version does not show
	// it.
	FaultPatched Fault = "patched"
	// FaultCondition: the condition is not met, although the scan says so.
	FaultCondition Fault = "condition"
	// FaultRead: the wrong package or version was read.
	FaultRead  Fault = "wrong_value"
	FaultOther Fault = "other"
)

// Faults returns every fault in the order a page lists them.
func Faults() []Fault { return []Fault{FaultPatched, FaultCondition, FaultRead, FaultOther} }

// Check reports every problem of the input.
func (n NewException) Check(now time.Time) error {
	var p Problems
	if !slices.Contains(ExceptionKinds(), n.Kind) {
		p.Addf("kind", "Choose accepted_risk or false_alarm.")
	}
	switch n.Scope {
	case ScopeFinding:
		p.Add(n.Findings.Check())
	case ScopeTag, ScopeAll:
		if n.DetectionID == "" {
			p.Addf("detection_id", "Name the detection.")
		}
		if (n.Tag == "") == (n.Scope == ScopeTag) {
			p.Addf("tag", "Name a tag for the scope \"tag\", and none for \"all\".")
		}
	default:
		p.Addf("scope", "The scope is finding, tag or all.")
	}
	p.Add(CheckExceptionTerms(n.Reason, n.ExpiresAt, now))
	switch {
	case n.Fault == "":
	case !slices.Contains(Faults(), n.Fault):
		p.Addf("fault", "What is wrong is patched, condition, wrong_value or other.")
	case n.Kind != ExceptionFalseAlarm:
		p.Addf("fault", "Say what is wrong for a false alarm only.")
	}
	if n.TicketURL != "" {
		if link, ok := SafeLink(n.TicketURL); !ok || len(link) > MaxTicketURL {
			p.Addf("ticket_url", "A ticket link starts with https:// and has at most %d characters.", MaxTicketURL)
		}
	}
	return p.Err()
}

// CheckExceptionTerms checks the reason and the end of a new or extended
// exception.
func CheckExceptionTerms(reason string, expires, now time.Time) error {
	var p Problems
	if n := utf8.RuneCountInString(strings.TrimSpace(reason)); n == 0 || n > MaxReason {
		p.Addf("reason", "Give a reason with at most %d characters.", MaxReason)
	}
	// The end is that of a day, so the last possible day counts as a whole.
	if !expires.After(now) || expires.After(EndOfDay(now.AddDate(0, 0, MaxExceptionDays))) {
		p.Addf("expires_at", "The end must be in the future and at most %d days away.", MaxExceptionDays)
	}
	return p.Err()
}

// ExceptionFilter selects exceptions. The zero value selects all.
type ExceptionFilter struct {
	// InForce is nil for all, true for those in force, false for ended ones.
	InForce     *bool
	Kind        ExceptionKind
	DetectionID string
	// ExpiresBefore selects those that end soon.
	ExpiresBefore time.Time
	Scope         ExceptionScope
	// Query matches a part of the detection id, its title, the name of the
	// machine, the tag or the reason.
	Query string
	// Covers selects those that cover a finding now, or that cover none.
	Covers *bool
	// EndsWithin selects those in force that end in less than so many days,
	// EndedWithin those that ended in the last days.
	EndsWithin  int
	EndedWithin int
}

// Exceptions manages accepted risks and false alarms. Reading needs viewer,
// the changes need operator. internal/console/core implements it.
//
//console:service
type Exceptions interface {
	// List has the next to end first when the filter selects those in force,
	// the last ended first when it selects ended ones, and else the newest.
	List(ctx context.Context, p Principal, f ExceptionFilter, page Page) (List[Exception], error)
	// Total is the number of all matches.
	Total(ctx context.Context, p Principal, f ExceptionFilter) (int, error)
	Get(ctx context.Context, p Principal, id string) (Exception, error)
	// Covered lists the findings of an exception, those that left it too.
	Covered(ctx context.Context, p Principal, id string, page Page) (List[CoveredFinding], error)
	// Create needs a reason and an end within MaxExceptionDays. Only open
	// findings can be covered. It returns the exceptions it made and the
	// number of findings they cover. Findings that are covered already are
	// left out.
	Create(ctx context.Context, p Principal, in NewException) (made []Exception, findings int, err error)
	// Extend moves the end of exceptions, with a new reason.
	Extend(ctx context.Context, p Principal, ids []string, reason string, expires time.Time) error
	Revoke(ctx context.Context, p Principal, ids []string) error
	// Sweep records the end of exceptions that ran out, and tells of those
	// that end soon. Only the system calls it. The findings are back in the
	// open list before it runs.
	Sweep(ctx context.Context, p Principal) (int, error)
}

// ExceptionReader reads exceptions.
type ExceptionReader interface {
	Exception(ctx context.Context, id string) (Exception, error)
	// Exceptions and CountExceptions are Exceptions.List and Exceptions.Total.
	Exceptions(ctx context.Context, f ExceptionFilter, page Page) (List[Exception], error)
	CountExceptions(ctx context.Context, f ExceptionFilter) (int, error)
	CoveredFindings(ctx context.Context, exceptionID string, page Page) (List[CoveredFinding], error)
}

// ExceptionWriter changes exceptions. Each method also changes the findings,
// their history and their spans.
type ExceptionWriter interface {
	// InsertException stores an exception and puts every open finding in its
	// scope that no other one covers under it. It fills Exposed and
	// MaxPriority from these findings, and returns their number. It is a
	// conflict when the same exception is in force, and when no finding is
	// left to cover.
	InsertException(ctx context.Context, x Exception) (int, error)
	ExtendException(ctx context.Context, id string, e ExceptionExtension) error
	// EndException ends it for all findings. An exception that has ended is a
	// conflict.
	EndException(ctx context.Context, id string, reason EndReason, by Actor, at time.Time) error
	// InsertExceptions, ExtendExceptions and EndExceptions do the same for many at once.
	// Those that are inserted are for one finding each, and one whose finding is covered or
	// closed is left out. What has ended already is no conflict for EndExceptions.
	InsertExceptions(ctx context.Context, xs []Exception) (int, error)
	ExtendExceptions(ctx context.Context, ids []string, e ExceptionExtension) error
	EndExceptions(ctx context.Context, ids []string, reason EndReason, by Actor, at time.Time) error
	// EndExpiredExceptions ends what ran out before now, each at its own time.
	EndExpiredExceptions(ctx context.Context, now time.Time, by Actor) (int, error)
}
