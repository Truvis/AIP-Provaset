package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Actions of exceptions in the audit log.
const (
	ActionExceptionCreate Action = "exception.create"
	ActionExceptionExtend Action = "exception.extend"
	ActionExceptionRevoke Action = "exception.revoke"
)

// ExceptionService implements Exceptions.
type ExceptionService struct {
	UnimplementedExceptions
	store    Store
	notifier Notifier
	now      func() time.Time
}

// NewExceptionService makes the service. notifier and now may be nil.
func NewExceptionService(store Store, notifier Notifier, now func() time.Time) *ExceptionService {
	return &ExceptionService{store: store, notifier: notifier, now: clock(now)}
}

func (s *ExceptionService) List(ctx context.Context, p Principal, f ExceptionFilter, page Page) (List[Exception], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[Exception]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[Exception], error) { return r.Exceptions(ctx, f, page) })
}

func (s *ExceptionService) Get(ctx context.Context, p Principal, id string) (Exception, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Exception{}, err
	}
	if err := checkID(id, "exception"); err != nil {
		return Exception{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Exception, error) { return r.Exception(ctx, id) })
}

func (s *ExceptionService) Covered(ctx context.Context, p Principal, id string, page Page) (List[CoveredFinding], error) {
	if _, err := s.Get(ctx, p, id); err != nil {
		return List[CoveredFinding]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[CoveredFinding], error) {
		return r.CoveredFindings(ctx, id, page)
	})
}

func (s *ExceptionService) Create(ctx context.Context, p Principal, in NewException) ([]Exception, int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return nil, 0, err
	}
	now := s.now()
	if err := in.Check(now); err != nil {
		return nil, 0, err
	}
	x := Exception{Kind: in.Kind, Scope: in.Scope, DetectionID: in.DetectionID, Tag: strings.TrimSpace(in.Tag), Reason: strings.TrimSpace(in.Reason),
		CreatedBy: p.Actor(), CreatedAt: now, ExpiresAt: in.ExpiresAt.UTC()}
	var made []Exception
	covered := 0
	err := s.store.Update(ctx, func(tx Tx) error {
		// What a page shows is a snapshot. An exception that ran out since then
		// must not count as one that covers the finding.
		if _, err := tx.EndExpiredExceptions(ctx, now, System("exceptions").Actor()); err != nil {
			return err
		}
		all := []Exception{x}
		if in.Scope == ScopeFinding {
			var err error
			if all, err = onePerFinding(ctx, tx, x, in.Findings); err != nil {
				return err
			}
		}
		for _, x := range all {
			x.ID = NewID()
			n, err := tx.InsertException(ctx, x)
			if err != nil {
				return err
			}
			if x, err = tx.Exception(ctx, x.ID); err != nil {
				return err
			}
			made, covered = append(made, x), covered+n
		}
		return tx.AddAudit(ctx, createEntry(p, now, made, covered))
	})
	if err != nil {
		return nil, 0, err
	}
	return made, covered, nil
}

// onePerFinding makes an exception for each open finding of a selection that
// none covers yet. A reason that fits one flaw does not fit another, so the
// findings must all have one detection (decision U2).
func onePerFinding(ctx context.Context, tx Reader, x Exception, sel FindingSelection) ([]Exception, error) {
	ids, err := tx.SelectedFindings(ctx, sel)
	if err != nil {
		return nil, err
	}
	if len(ids) > MaxSelection {
		return nil, Invalidf("findings", "This covers %d findings. For more than %d, make one exception for a tag or for all machines.", len(ids), MaxSelection)
	}
	var out []Exception
	accepted := 0
	for _, id := range ids {
		f, err := tx.Finding(ctx, id)
		if err != nil {
			return nil, err
		}
		if x.DetectionID == "" {
			x.DetectionID = f.DetectionID
		}
		if f.DetectionID != x.DetectionID {
			return nil, Invalidf("findings", "These findings have different detections, among them %s and %s. One reason does not fit both. Filter to one detection first.",
				Visible(x.DetectionID, 60), Visible(f.DetectionID, 60))
		}
		if f.ExceptionID != "" {
			accepted++
			continue
		}
		x.FindingID, x.DetectionSHA256 = f.ID, f.DetectionSHA256
		out = append(out, x)
	}
	switch {
	case len(out) > 0:
		return out, nil
	case accepted > 0:
		return nil, Conflictf("An exception covers this already.")
	}
	return nil, Conflictf("None of these findings is open. Only an open finding can have an exception.")
}

func createEntry(p Principal, now time.Time, made []Exception, covered int) AuditEntry {
	x := made[0]
	object := Object{Kind: "exception", Name: x.DetectionID}
	if len(made) == 1 {
		object.ID = x.ID
	}
	e := p.Entry(now, ActionExceptionCreate, object)
	e.Details = map[string]string{"kind": string(x.Kind), "scope": string(x.Scope), "detection": x.DetectionID, "exceptions": strconv.Itoa(len(made)),
		"findings": strconv.Itoa(covered), "until": x.ExpiresAt.Format(time.RFC3339), "reason": x.Reason}
	if x.Tag != "" {
		e.Details["tag"] = x.Tag
	}
	if len(made) == 1 && x.Machine != nil {
		e.Details["machine"] = x.Machine.Name
	}
	return e
}

// each checks a list of ids and runs f for each exception in one transaction,
// so that either all of them change or none does.
func (s *ExceptionService) each(ctx context.Context, p Principal, ids []string, f func(tx Tx, x Exception, now time.Time) (AuditEntry, error)) error {
	if len(ids) == 0 {
		return Invalidf("ids", "Nothing is selected.")
	}
	if len(ids) > MaxSelection {
		return Invalidf("ids", "At most %d exceptions can be named in one call.", MaxSelection)
	}
	for _, id := range ids {
		if err := checkID(id, "exception"); err != nil {
			return err
		}
	}
	now := s.now()
	return s.store.Update(ctx, func(tx Tx) error {
		if _, err := tx.EndExpiredExceptions(ctx, now, System("exceptions").Actor()); err != nil {
			return err
		}
		done := map[string]bool{}
		for _, id := range ids {
			if done[id] {
				continue
			}
			done[id] = true
			x, err := tx.Exception(ctx, id)
			if err != nil {
				return err
			}
			if !x.InForce(now) {
				return Conflictf("The exception for %s has ended already.", Visible(x.DetectionID, 60))
			}
			entry, err := f(tx, x, now)
			if err != nil {
				return err
			}
			if err := tx.AddAudit(ctx, entry); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *ExceptionService) Extend(ctx context.Context, p Principal, ids []string, reason string, expires time.Time) error {
	if err := p.Require(RoleOperator); err != nil {
		return err
	}
	if err := CheckExceptionTerms(reason, expires, s.now()); err != nil {
		return err
	}
	reason, expires = strings.TrimSpace(reason), expires.UTC()
	return s.each(ctx, p, ids, func(tx Tx, x Exception, now time.Time) (AuditEntry, error) {
		e := p.Entry(now, ActionExceptionExtend, Object{Kind: "exception", ID: x.ID, Name: x.DetectionID})
		e.Details = map[string]string{"from": x.ExpiresAt.Format(time.RFC3339), "to": expires.Format(time.RFC3339), "reason": reason}
		return e, tx.ExtendException(ctx, x.ID, ExceptionExtension{At: now, By: p.Actor(), Reason: reason, From: x.ExpiresAt, To: expires})
	})
}

func (s *ExceptionService) Revoke(ctx context.Context, p Principal, ids []string) error {
	if err := p.Require(RoleOperator); err != nil {
		return err
	}
	return s.each(ctx, p, ids, func(tx Tx, x Exception, now time.Time) (AuditEntry, error) {
		e := p.Entry(now, ActionExceptionRevoke, Object{Kind: "exception", ID: x.ID, Name: x.DetectionID})
		e.Details = map[string]string{"findings": strconv.Itoa(x.Findings), "until": x.ExpiresAt.Format(time.RFC3339)}
		return e, tx.EndException(ctx, x.ID, EndRevoked, p.Actor(), now)
	})
}

// EndsSoonDays is how many days before the end of an exception people are
// told. The pages name the number. EndsSoon is the same as a time.
const (
	EndsSoonDays = 14
	EndsSoon     = EndsSoonDays * 24 * time.Hour
)

// settingEndsTold is up to which end people have been told.
const settingEndsTold = "exceptions.ends_told"

// Sweep writes the end of exceptions that ran out into the history. The
// findings are back in the open list at the right second without it. It also
// tells of those that end within EndsSoon, each end once: an exception that
// was extended is told of again before its new end.
func (s *ExceptionService) Sweep(ctx context.Context, p Principal) (int, error) {
	if p.Kind != KindSystem {
		return 0, &Error{Code: CodeForbidden, Message: "Only the console itself does this."}
	}
	now := s.now()
	soon, told, err := s.endingSoon(ctx, now)
	if err != nil {
		return 0, err
	}
	n := 0
	err = s.store.Update(ctx, func(tx Tx) (err error) {
		if n, err = tx.EndExpiredExceptions(ctx, now, p.Actor()); err != nil {
			return err
		}
		if len(soon) > 0 {
			notice := endsNotice(soon, now)
			if len(soon) == 1 {
				if notice.Path, err = pageOf(ctx, tx, On{OnException, soon[0].ID}); err != nil {
					return err
				}
			}
			if err := Tell(ctx, s.notifier, tx, notice); err != nil {
				return err
			}
		}
		value, err := json.Marshal(now.Add(EndsSoon))
		if err != nil || told.Equal(now.Add(EndsSoon)) {
			return err
		}
		return tx.SetSetting(ctx, Setting{Key: settingEndsTold, Value: value, UpdatedAt: now, UpdatedBy: p.Actor()})
	})
	return n, err
}

// endingSoon lists the exceptions in force whose end came into sight since the
// last sweep.
func (s *ExceptionService) endingSoon(ctx context.Context, now time.Time) (soon []Exception, told time.Time, err error) {
	err = s.store.View(ctx, func(r Reader) error {
		switch x, err := r.Setting(ctx, settingEndsTold); {
		case err == nil:
			if err := json.Unmarshal(x.Value, &told); err != nil {
				return fmt.Errorf("the setting %s: %w", settingEndsTold, err)
			}
		case !errors.Is(err, ErrNotFound):
			return err
		}
		yes := true
		f := ExceptionFilter{InForce: &yes, ExpiresBefore: now.Add(EndsSoon + time.Millisecond)}
		for page := (Page{Limit: MaxPageSize}); ; {
			list, err := r.Exceptions(ctx, f, page)
			if err != nil {
				return err
			}
			for _, x := range list.Items {
				// Whoever makes an exception for a few days knows its end.
				if x.ExpiresAt.After(told) && started(x).Before(x.ExpiresAt.Add(-EndsSoon)) {
					soon = append(soon, x)
				}
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				return nil
			}
		}
	})
	slices.SortFunc(soon, func(a, b Exception) int { return a.ExpiresAt.Compare(b.ExpiresAt) })
	return soon, told, err
}

// started is when somebody last decided about the end.
func started(x Exception) time.Time {
	if n := len(x.Extensions); n > 0 {
		return x.Extensions[n-1].At
	}
	return x.CreatedAt
}

// maxNoticeLines bounds the lines of a notice.
const maxNoticeLines = 20

func endsNotice(soon []Exception, now time.Time) Notice {
	n := Notice{Kind: NoticeExceptionEnds, At: now, Subject: Plural(len(soon), "exception ends", "exceptions end") + " within " + strconv.Itoa(EndsSoonDays) + " days", Path: decidedPage}
	for i, x := range soon {
		if i == maxNoticeLines {
			n.Lines = append(n.Lines, fmt.Sprintf("and %d more", len(soon)-i))
			break
		}
		where := "on all machines"
		switch {
		case x.Machine != nil:
			where = "on " + Visible(x.Machine.Name, MaxMachineName)
		case x.Scope == ScopeTag:
			where = "on machines with the tag " + Visible(x.Tag, MaxTagLength)
		}
		n.Lines = append(n.Lines, fmt.Sprintf("%s: %s %s, %s", x.ExpiresAt.UTC().Format("2 January 2006"), Visible(x.DetectionID, 60), where, Plural(x.Findings, "finding", "findings")))
	}
	return n
}

// SomeMachines is "1 of 5 machines was" and "3 of 5 machines were".
func SomeMachines(n, of int) string {
	were := " were"
	if n == 1 {
		were = " was"
	}
	return strings.TrimSpace(Plural(n, "", "")) + " of " + Plural(of, "machine", "machines") + were
}

// Plural is a number with its word: "1 finding", "3,772 findings".
func Plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s + " " + many
}
