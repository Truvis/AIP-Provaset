package demo

import (
	"cmp"
	"context"
	"slices"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

type exceptions struct {
	core.UnimplementedExceptions
	services
}

func (w *World) exceptionNow(x *exception) core.Exception {
	out := x.Exception
	out.Findings = 0
	for _, c := range x.covered {
		out.Findings += btoi(c.Until.IsZero())
	}
	if out.EndedAt.IsZero() && !out.ExpiresAt.After(w.now()) {
		out.EndedAt, out.EndReason, out.EndedBy = out.ExpiresAt, core.EndExpired, core.System("engine").Actor()
	}
	if d := load().detections[out.DetectionID]; d != nil {
		if out.Title, out.KEV = d.Title, d.KEV; w.automatic(d.ID) {
			out.Title, out.KEV = model.TitleOfUnread(d.ID, w.det(d.ID).Title), w.listed(d.ID)
		}
	}
	return out
}

func (s exceptions) List(ctx context.Context, p core.Principal, f core.ExceptionFilter, pg core.Page) (core.List[core.Exception], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Exception]{}, err
	}
	return page("exceptions", w.exceptionsOf(f), pg)
}

func (s exceptions) Total(ctx context.Context, p core.Principal, f core.ExceptionFilter) (int, error) {
	w, done := s.open(ctx)
	defer done()
	return len(w.exceptionsOf(f)), p.Require(core.RoleViewer)
}

// exceptionsOf are the matches of a filter: those in force by their end, ended
// ones the last first, all of them the newest first.
func (w *World) exceptionsOf(f core.ExceptionFilter) []core.Exception {
	yes, no := true, false
	if f.EndsWithin > 0 && f.InForce == nil {
		f.InForce = &yes
	} else if f.EndedWithin > 0 && f.InForce == nil {
		f.InForce = &no
	}
	out := []core.Exception{}
	for _, x := range w.exceptions {
		if e := w.exceptionNow(x); w.matchException(e, f) {
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b core.Exception) int {
		switch {
		case f.InForce == nil:
			return b.CreatedAt.Compare(a.CreatedAt)
		case *f.InForce:
			return a.ExpiresAt.Compare(b.ExpiresAt)
		}
		return b.EndedAt.Compare(a.EndedAt)
	})
	return out
}

func (w *World) matchException(e core.Exception, f core.ExceptionFilter) bool {
	now := w.now()
	machine := ""
	if e.Machine != nil {
		machine = e.Machine.Name
	}
	return (f.InForce == nil || *f.InForce == e.InForce(now)) && (f.Kind == "" || f.Kind == e.Kind) && (f.DetectionID == "" || f.DetectionID == e.DetectionID) &&
		(f.Scope == "" || f.Scope == e.Scope) && (f.Covers == nil || *f.Covers == (e.Findings > 0)) &&
		(f.ExpiresBefore.IsZero() || e.ExpiresAt.Before(f.ExpiresBefore)) &&
		(f.EndsWithin == 0 || e.InForce(now) && e.ExpiresAt.Before(now.AddDate(0, 0, f.EndsWithin))) &&
		(f.EndedWithin == 0 || !e.InForce(now) && !e.EndedAt.Before(now.AddDate(0, 0, -f.EndedWithin))) &&
		(f.Query == "" || contains(e.DetectionID, f.Query) || contains(e.Title, f.Query) || contains(machine, f.Query) || contains(e.Tag, f.Query) || contains(e.Reason, f.Query))
}

func (w *World) exception(id string) (*exception, error) {
	i, err := find(w.exceptions, "exception", func(x *exception) bool { return x.ID == id })
	if err != nil {
		return nil, err
	}
	return w.exceptions[i], nil
}

func (s exceptions) Get(ctx context.Context, p core.Principal, id string) (core.Exception, error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.exception(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.Exception{}, err
	}
	return w.exceptionNow(x), nil
}

func (s exceptions) Covered(ctx context.Context, p core.Principal, id string, pg core.Page) (core.List[core.CoveredFinding], error) {
	w, done := s.open(ctx)
	defer done()
	x, err := w.exception(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.List[core.CoveredFinding]{}, err
	}
	return page("covered", x.covered, pg)
}

func (s exceptions) Create(ctx context.Context, p core.Principal, in core.NewException) ([]core.Exception, int, error) {
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleOperator), in.Check(w.now())); err != nil {
		return nil, 0, err
	}
	// The findings of each exception.
	var groups [][]*finding
	base := core.Exception{Kind: in.Kind, Scope: in.Scope, Reason: in.Reason, Fault: in.Fault, TicketURL: in.TicketURL, CreatedBy: p.Actor(), CreatedAt: w.now(), ExpiresAt: in.ExpiresAt}
	open := func(f *finding) bool { return f.State == core.FindingOpen && !f.Accepted(w.now()) }
	switch in.Scope {
	case core.ScopeFinding:
		list, err := w.selected(in.Findings)
		if err != nil {
			return nil, 0, err
		}
		for _, f := range list {
			if f.DetectionID != list[0].DetectionID {
				return nil, 0, core.Conflictf("These findings have different detections. An exception needs one reason that fits all of them. Choose findings of one detection.")
			}
			if open(f) {
				groups = append(groups, []*finding{f})
			}
		}
	default:
		var g []*finding
		for _, f := range w.findings {
			if f.DetectionID == in.DetectionID && open(f) && (in.Scope == core.ScopeAll || hasTag(f.machine, in.Tag)) {
				g = append(g, f)
			}
		}
		if len(g) > 0 {
			groups = append(groups, g)
		}
		base.Tag = in.Tag
	}
	if len(groups) == 0 {
		return nil, 0, core.Conflictf("There is no open finding to cover.")
	}
	made, n := []core.Exception{}, 0
	for _, g := range groups {
		x := &exception{Exception: base}
		x.ID, x.DetectionID, x.DetectionSHA256 = core.NewID(), g[0].DetectionID, g[0].DetectionSHA256
		if in.Scope == core.ScopeFinding {
			x.FindingID, x.Machine = g[0].ID, ref(g[0])
		}
		for _, f := range g {
			x.Exposed, x.MaxPriority = x.Exposed || f.Verdict.Actionable(), higher(x.MaxPriority, f.Priority)
		}
		for _, f := range g {
			w.cover(x, f, w.now())
			n++
		}
		w.exceptions = append(w.exceptions, x)
		made = append(made, w.exceptionNow(x))
		w.record(p, "exception.create", "exception", x.ID, x.DetectionID, map[string]string{"kind": string(x.Kind)})
	}
	return made, n, nil
}

func (s exceptions) Extend(ctx context.Context, p core.Principal, ids []string, reason string, expires time.Time) error {
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleOperator), core.CheckExceptionTerms(reason, expires, w.now())); err != nil {
		return err
	}
	for _, id := range ids {
		x, err := w.exception(id)
		if err != nil {
			return err
		}
		if !x.InForce(w.now()) {
			return core.Conflictf("This exception has ended.")
		}
		x.Extensions = append(x.Extensions, core.ExceptionExtension{At: w.now(), By: p.Actor(), Reason: reason, From: x.ExpiresAt, To: expires})
		x.ExpiresAt = expires
		for _, c := range x.covered {
			if f := w.findingAt[c.FindingID]; c.Until.IsZero() && f != nil {
				before := f.snapshot(w.now())
				f.AcceptedUntil = expires
				f.event(core.FindingEvent{At: w.now(), Kind: core.EventAcceptanceExtended, Cause: core.CausePerson, By: p.Actor(), Reason: reason}, before)
			}
		}
		w.record(p, "exception.extend", "exception", x.ID, x.DetectionID, nil)
	}
	return nil
}

func (s exceptions) Revoke(ctx context.Context, p core.Principal, ids []string) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	for _, id := range ids {
		x, err := w.exception(id)
		if err != nil {
			return err
		}
		if !x.InForce(w.now()) {
			return core.Conflictf("This exception has ended already.")
		}
		x.EndedAt, x.EndReason, x.EndedBy = w.now(), core.EndRevoked, p.Actor()
		x.Returned = w.exceptionNow(x).Findings
		for i := range x.covered {
			c := &x.covered[i]
			f := w.findingAt[c.FindingID]
			if !c.Until.IsZero() || f == nil {
				continue
			}
			c.Until, c.EndReason = w.now(), core.EndRevoked
			before := f.snapshot(w.now())
			f.Uncover(w.now())
			f.event(core.FindingEvent{At: w.now(), Kind: core.EventAcceptanceEnded, Cause: core.CausePerson, By: p.Actor(), Reason: string(core.EndRevoked)}, before)
		}
		w.record(p, "exception.revoke", "exception", x.ID, x.DetectionID, nil)
	}
	return nil
}
