package store

import (
	"testing"
	"time"

	"provaset/internal/console/core"
)

// The basket of a user, and pictures for single reports.
func TestReportExtras(t *testing.T) {
	s, _ := newStore(t)
	now := time.Date(2026, 12, 25, 7, 0, 0, 0, time.UTC)
	update(t, s, func(tx core.Tx) error {
		return tx.InsertUser(ctx, core.UserAuth{User: core.User{ID: "anna-id", Name: "anna", Roles: core.Roles{core.RoleOperator}, CreatedAt: now}, PasswordHash: "x"})
	})
	update(t, s, func(tx core.Tx) error {
		for i, kind := range []core.BasketKind{core.BasketFinding, core.BasketDetection, core.BasketFinding} {
			n, err := tx.AddBasketItems(ctx, "anna-id", kind, []string{"a", "b"}, now.Add(time.Duration(i)*time.Hour))
			if err != nil || n != []int{2, 2, 0}[i] {
				t.Errorf("step %d: %d new, %v", i, n, err)
			}
		}
		if _, err := tx.AddBasketItems(ctx, "nobody", core.BasketFinding, []string{"a"}, now); core.AsError(err) == nil || core.AsError(err).Code != core.CodeNotFound {
			t.Errorf("a basket of nobody: %v", err)
		}
		n, err := tx.DeleteBasketItems(ctx, "anna-id", core.BasketFinding, []string{"b", "c"})
		if err != nil || n != 1 {
			t.Errorf("one out: %d, %v", n, err)
		}
		return nil
	})
	items := get(t, s, func(r core.Reader) ([]core.BasketItem, error) { return r.BasketItems(ctx, "anna-id") })
	same(t, "the basket", items, []core.BasketItem{{Kind: core.BasketFinding, Ref: "a", AddedAt: now}, {Kind: core.BasketDetection, Ref: "a", AddedAt: now.Add(time.Hour)}, {Kind: core.BasketDetection, Ref: "b", AddedAt: now.Add(time.Hour)}})
	same(t, "the basket of another user", len(get(t, s, func(r core.Reader) ([]core.BasketItem, error) { return r.BasketItems(ctx, "ben-id") })), 0)
	anna := core.Actor{Kind: core.KindUser, ID: "anna-id", Name: "anna"}
	update(t, s, func(tx core.Tx) error {
		for _, id := range []string{"template", "plan", "waits", "free"} {
			if err := tx.InsertReportLogo(ctx, core.ReportLogo{ID: id, Type: "image/png", CreatedBy: anna, CreatedAt: now}, []byte("x"+id)); err != nil {
				return err
			}
		}
		if err := tx.SaveReportTemplate(ctx, core.ReportTemplate{ID: "t", Name: "t", Definition: core.ReportDefinition{LogoID: "template"}, CreatedBy: anna, CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := tx.SaveReportPlan(ctx, core.ReportPlan{ID: "p", Name: "p", Definition: core.ReportDefinition{LogoID: "plan"}, CreatedBy: anna, CreatedAt: now}); err != nil {
			return err
		}
		return tx.InsertReport(ctx, core.Report{ID: "r", Definition: core.ReportDefinition{LogoID: "waits"}, State: core.ReportQueued, RequestedBy: anna, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	})
	update(t, s, func(tx core.Tx) error {
		// Before their time nothing goes. After it, what nobody names.
		for i, at := range []time.Time{now, now.Add(30 * time.Minute)} {
			if n, err := tx.PurgeReportExtras(ctx, at, at); err != nil || n != []int{0, 2}[i] {
				t.Errorf("purge %d: %d, %v", i, n, err)
			}
		}
		return nil
	})
	if n := len(get(t, s, func(r core.Reader) ([]core.BasketItem, error) { return r.BasketItems(ctx, "anna-id") })); n != 2 {
		t.Errorf("%d entries after the purge", n)
	}
	for _, id := range []string{"template", "plan", "waits"} {
		update(t, s, func(tx core.Tx) error {
			data, l, err := tx.ReportLogo(ctx, id)
			if err != nil || string(data) != "x"+id || l.Type != "image/png" || l.Size != len(data) {
				t.Errorf("the logo %s: %q %+v %v", id, data, l, err)
			}
			return nil
		})
	}
	update(t, s, func(tx core.Tx) error {
		if _, _, err := tx.ReportLogo(ctx, "free"); core.AsError(err) == nil || core.AsError(err).Code != core.CodeNotFound {
			t.Errorf("a logo that nobody uses: %v", err)
		}
		_, err := tx.DeleteBasketItems(ctx, "anna-id", "", nil)
		return err
	})
}
