package core

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Actions of saved filters in the audit log.
const (
	ActionFilterSave   Action = "filter.save"
	ActionFilterDelete Action = "filter.delete"
)

// FilterService implements SavedFilters.
type FilterService struct {
	UnimplementedSavedFilters
	store Store
	now   func() time.Time
}

// NewFilterService makes the service. now may be nil.
func NewFilterService(store Store, now func() time.Time) *FilterService {
	return &FilterService{store: store, now: clock(now)}
}

func (s *FilterService) List(ctx context.Context, p Principal, page FilterPage) ([]SavedFilter, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	if page != "" && !slices.Contains([]FilterPage{FilterFindings, FilterFixes, FilterMachines}, page) {
		return nil, Invalidf("page", "A filter belongs to findings, fixes or machines.")
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]SavedFilter, error) { return r.SavedFilters(ctx, p.UserID, page) })
}

func (s *FilterService) Save(ctx context.Context, p Principal, in SavedFilter) (SavedFilter, error) {
	if err := p.Require(RoleViewer); err != nil {
		return SavedFilter{}, err
	}
	if p.UserID == "" {
		return SavedFilter{}, &Error{Code: CodeForbidden, Message: "A filter belongs to a user."}
	}
	in.Name, in.Query = strings.TrimSpace(in.Name), strings.TrimPrefix(strings.TrimSpace(in.Query), "?")
	if err := in.Check(); err != nil {
		return SavedFilter{}, err
	}
	// Where somebody was in the list when they saved it is no part of it.
	q, err := url.ParseQuery(in.Query)
	if err != nil {
		return SavedFilter{}, Invalidf("query", "The filter cannot be read.")
	}
	q.Del("cursor")
	q.Del("limit")
	if in.Page == FilterFindings && !q.Has("state") {
		// The page of findings shows open ones unless it is asked for others.
		// The number on the overview must count the same rows.
		q.Set("state", string(FindingOpen))
	}
	in.Query = q.Encode()

	now := s.now()
	f := SavedFilter{ID: NewID(), Name: in.Name, Page: in.Page, Query: in.Query, UserID: p.UserID, CreatedBy: p.Actor(), CreatedAt: now, Shared: in.Shared, Dashboard: in.Dashboard}
	err = s.store.Update(ctx, func(tx Tx) error {
		shared := false // whether somebody else sees it already
		if in.ID != "" {
			old, err := s.own(ctx, tx, p, in.ID)
			if err != nil {
				return err
			}
			f.ID, f.UserID, f.CreatedBy, f.CreatedAt, shared = old.ID, old.UserID, old.CreatedBy, old.CreatedAt, old.Shared
		} else {
			mine, err := tx.SavedFilters(ctx, p.UserID, "")
			if err != nil {
				return err
			}
			if n := count(mine, func(f SavedFilter) bool { return f.UserID == p.UserID }); n >= MaxSavedFilters {
				return Conflictf("You have %d saved filters, which is the most there can be. Delete one first.", n)
			}
		}
		// Changing what others see needs the same role as sharing it.
		if (f.Shared || shared) && !p.Roles.Has(RoleOperator) {
			return &Error{Code: CodeForbidden, Field: "shared", Message: "Sharing a filter needs the role operator. You can save it for yourself."}
		}
		if err := tx.SaveFilter(ctx, f); err != nil {
			return err
		}
		e := p.Entry(now, ActionFilterSave, Object{Kind: "filter", ID: f.ID, Name: f.Name})
		e.Details = map[string]string{"page": string(f.Page), "shared": strconv.FormatBool(f.Shared), "query": f.Query}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return SavedFilter{}, err
	}
	return f, nil
}

func (s *FilterService) Delete(ctx context.Context, p Principal, id string) error {
	if err := p.Require(RoleViewer); err != nil {
		return err
	}
	if err := checkID(id, "saved filter"); err != nil {
		return err
	}
	now := s.now()
	return s.store.Update(ctx, func(tx Tx) error {
		f, err := s.own(ctx, tx, p, id)
		if err != nil {
			return err
		}
		if err := tx.DeleteFilter(ctx, id); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, ActionFilterDelete, Object{Kind: "filter", ID: id, Name: f.Name}))
	})
}

// own returns a filter that the principal may change: their own, or for an
// admin one that is shared. Somebody else's private filter does not exist, for
// an admin too.
func (s *FilterService) own(ctx context.Context, r Reader, p Principal, id string) (SavedFilter, error) {
	if err := checkID(id, "saved filter"); err != nil {
		return SavedFilter{}, err
	}
	f, err := r.SavedFilter(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return SavedFilter{}, NotFoundf("This saved filter does not exist, or no longer.")
	case err != nil:
		return SavedFilter{}, err
	case p.UserID != "" && f.UserID == p.UserID:
		return f, nil
	case !f.Shared:
		return SavedFilter{}, NotFoundf("This saved filter does not exist, or no longer.")
	case !p.Roles.Has(RoleAdmin):
		return SavedFilter{}, &Error{Code: CodeForbidden, Message: "Only " + Visible(f.CreatedBy.Name, 60) + " or an admin can change this shared filter."}
	}
	return f, nil
}

func count[T any](list []T, f func(T) bool) int {
	n := 0
	for _, x := range list {
		if f(x) {
			n++
		}
	}
	return n
}
