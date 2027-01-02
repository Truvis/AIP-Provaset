package core

import (
	"context"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
)

// AuditService implements Audit.
type AuditService struct {
	UnimplementedAudit
	store Store
	now   func() time.Time
}

// NewAuditService makes the service. now may be nil.
func NewAuditService(store Store, now func() time.Time) *AuditService {
	return &AuditService{store: store, now: clock(now)}
}

func (s *AuditService) List(ctx context.Context, p Principal, f AuditFilter, page Page) (List[AuditEntry], error) {
	if err := p.Require(RoleAdmin, RoleAuditor); err != nil {
		return List[AuditEntry]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[AuditEntry], error) { return r.AuditEntries(ctx, f, page) })
}

func (s *AuditService) Count(ctx context.Context, p Principal, f AuditFilter) (int, error) {
	if err := p.Require(RoleAdmin, RoleAuditor); err != nil {
		return 0, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (int, error) { return r.CountAudit(ctx, f) })
}

// Export writes the entries that exist now. It is recorded before the first
// line is sent, so an export that somebody breaks off is in the log too. It
// reads page by page and not in one transaction: the log only grows at its
// end, and a slow reader holds nothing up.
func (s *AuditService) Export(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error {
	f, err := s.beginExport(ctx, p, f, "csv")
	if err != nil {
		return err
	}
	out, err := NewCSV(w, []string{"time", "kind", "who", "address", "action", "what", "object_kind", "object_id", "object", "outcome", "details"})
	if err != nil {
		return err
	}
	page := Page{Limit: MaxPageSize}
	for {
		var list List[AuditEntry]
		if err := s.store.View(ctx, func(r Reader) (err error) { list, err = r.AuditEntries(ctx, f, page); return err }); err != nil {
			return err
		}
		for _, e := range list.Items {
			var details []string
			for _, k := range slices.Sorted(maps.Keys(e.Details)) {
				details = append(details, k+": "+e.Details[k])
			}
			if err := out.Row(e.At, string(e.By.Kind), e.By.Name, e.Address, string(e.Action), ActionLabel(e.Action), e.Object.Kind, e.Object.ID, e.Object.Name, string(e.Outcome), strings.Join(details, "; ")); err != nil {
				return err
			}
		}
		if page.Cursor = list.Next; list.Next == "" {
			return out.Close()
		}
	}
}

// beginExport records an export and ends its filter now.
func (s *AuditService) beginExport(ctx context.Context, p Principal, f AuditFilter, format string) (AuditFilter, error) {
	if err := p.Require(RoleAdmin, RoleAuditor); err != nil {
		return f, err
	}
	now, ends := s.now(), !f.To.IsZero()
	if !ends || f.To.After(now) {
		f.To = now
	}
	return f, s.store.Update(ctx, func(tx Tx) error {
		// What a clock wrote that ran ahead has a time that is still to come. An export
		// without an end has it too.
		if !ends {
			later, err := tx.CountAudit(ctx, AuditFilter{From: now.Add(ClockSlack)})
			if err != nil {
				return err
			}
			if later > 0 {
				f.To = time.Time{}
			}
		}
		n, err := tx.CountAudit(ctx, f)
		if err != nil {
			return err
		}
		e := p.Entry(now, ActionAuditExport, Object{})
		e.Details = f.details()
		e.Details["entries"], e.Details["format"] = Plural(n, "entry", "entries"), format
		return tx.AddAudit(ctx, e)
	})
}

// details describes a filter in the audit log.
func (f AuditFilter) details() map[string]string {
	out := map[string]string{}
	for name, v := range map[string]string{"action": string(f.Action), "actor": f.ActorID, "object_id": f.ObjectID, "area": string(f.Area), "object": f.Query, "address": f.Address, "who": string(f.Who), "outcome": string(f.Outcome)} {
		if v != "" {
			out["filter_"+name] = Visible(v, 100)
		}
	}
	if !f.From.IsZero() {
		out["from"] = f.From.UTC().Format(time.RFC3339)
	}
	if !f.To.IsZero() {
		out["to"] = f.To.UTC().Format(time.RFC3339)
	}
	return out
}

// Record adds an entry outside of a change. The router and the workers call
// it. It takes no principal, because a refused request has nobody who could
// be asked for a role.
func (s *AuditService) Record(ctx context.Context, e AuditEntry) error {
	if e.At.IsZero() {
		e.At = s.now()
	}
	return s.store.Update(ctx, func(tx Tx) error { return tx.AddAudit(ctx, e) })
}
