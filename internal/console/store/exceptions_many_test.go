package store

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Many exceptions at once leave the same rows as one after the other: in every table that
// one of them touches, for making, extending and ending them, also beside one with a wider
// scope and beside findings that are covered or closed already.
func TestManyExceptions(t *testing.T) {
	var findings []core.Finding
	var machines []core.Machine
	for i := range 2 {
		machines = append(machines, core.Machine{ID: core.NewID(), Name: fmt.Sprintf("m-%d", i), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://provaset@m-%d:22", i), Enabled: true, Tags: []string{"edge"}, CreatedBy: anna, CreatedAt: now, Importance: core.Importances()[1], Internet: core.ReachUnknown, HostKey: core.HostKeyApproved})
		for n := range 9 {
			f := newFinding(machines[i], fmt.Sprintf("CVE-2099-%04d", n), []model.Verdict{model.VerdictExposed, model.VerdictAffectedExposureUnknown}[n%2], model.LevelHigh)
			f.DetectionSHA256 = strings.Repeat("a", 64)
			if n == 8 {
				f.State, f.Status, f.Resolution, f.ClosedAt = core.FindingResolved, core.FindingResolved, core.ResolvedFixedVersion, now
			}
			findings = append(findings, f)
		}
	}
	wide := core.Exception{ID: core.NewID(), Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeTag, Tag: "edge", DetectionID: "CVE-2099-0003", Reason: "a lab", CreatedBy: anna, CreatedAt: now, ExpiresAt: now.AddDate(0, 6, 0)}
	ids := make([]string, len(findings))
	for i := range ids {
		ids[i] = core.NewID()
	}
	rows := func(s *Store) []string {
		var out []string
		for _, q := range []string{"SELECT * FROM exceptions ORDER BY id", "SELECT * FROM exception_findings ORDER BY exception_id, finding", "SELECT exception_id, at, by_actor, reason, from_at, to_at FROM exception_extensions ORDER BY exception_id, at",
			"SELECT id, state, facet, accepted_until, accepted_since, exception_id, exception, urgency FROM findings ORDER BY id", "SELECT finding, at, kind, cause, by_actor, (SELECT snapshot FROM snapshots WHERE seq = before), (SELECT snapshot FROM snapshots WHERE seq = after), reason, exposed_move FROM finding_events ORDER BY finding, at, kind", "SELECT finding, start_at, end_at, accepted, facet, end_reason FROM finding_spans ORDER BY finding, start_at, end_at"} {
			r, err := s.write.Query(q)
			if err != nil {
				t.Fatal(err)
			}
			columns, _ := r.Columns()
			for r.Next() {
				values := make([]any, len(columns))
				to := make([]any, len(columns))
				for i := range values {
					to[i] = &values[i]
				}
				if err := r.Scan(to...); err != nil {
					t.Fatal(err)
				}
				out = append(out, fmt.Sprintf("%.30s: %v", q[7:], values))
			}
			r.Close()
		}
		return out
	}
	play := func(many bool) (out [][]string) {
		s, c := newStore(t)
		update(t, s, func(tx core.Tx) error {
			for _, m := range machines {
				if err := tx.InsertMachine(ctx, m); err != nil {
					return err
				}
			}
			return nil
		})
		save(t, s, findings...)
		update(t, s, func(tx core.Tx) error { _, err := tx.InsertException(ctx, wide); return err })
		c.t = now.Add(time.Hour)
		var xs []core.Exception
		for i, f := range findings {
			xs = append(xs, core.Exception{ID: ids[i], Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, FindingID: f.ID, Reason: "behind a firewall", CreatedBy: anna, CreatedAt: c.t, ExpiresAt: now.AddDate(0, 1, 0)})
		}
		made := []string{}
		update(t, s, func(tx core.Tx) error {
			if many {
				n, err := tx.InsertExceptions(ctx, xs)
				if n != 14 {
					t.Errorf("%d exceptions were made, want 14: two findings are closed, and two covered", n)
				}
				return err
			}
			for _, x := range xs {
				if _, err := tx.InsertException(ctx, x); err != nil && core.AsError(err).Code != core.CodeConflict {
					return err
				}
			}
			return nil
		})
		thing := findings[0].Fix.Thing()
		made = get(t, s, func(r core.Reader) ([]string, error) { return r.VulnExceptions(ctx, thing) })
		if len(made) != 15 || !slices.Contains(made, wide.ID) {
			t.Errorf("%d exceptions are in force on it, want 14 and the wide one", len(made))
		}
		made = slices.DeleteFunc(made, func(id string) bool { return id == wide.ID })
		out = append(out, rows(s))
		c.t = now.Add(2 * time.Hour)
		longer := core.ExceptionExtension{At: c.t, By: anna, Reason: "the window has moved", To: now.AddDate(0, 2, 0)}
		update(t, s, func(tx core.Tx) error {
			if many {
				return tx.ExtendExceptions(ctx, made, longer)
			}
			for _, id := range made {
				if err := tx.ExtendException(ctx, id, longer); err != nil {
					return err
				}
			}
			return nil
		})
		out = append(out, rows(s))
		wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.ExtendExceptions(ctx, made, longer) }), core.CodeInvalid) // not later
		c.t = now.Add(3 * time.Hour)
		update(t, s, func(tx core.Tx) error {
			if many {
				return tx.EndExceptions(ctx, made, core.EndRevoked, anna, c.t)
			}
			for _, id := range made {
				if err := tx.EndException(ctx, id, core.EndRevoked, anna, c.t); err != nil {
					return err
				}
			}
			return nil
		})
		wantCode(t, s.Update(ctx, func(tx core.Tx) error {
			return tx.ExtendExceptions(ctx, made, core.ExceptionExtension{At: c.t, By: anna, Reason: "x", To: now.AddDate(0, 3, 0)})
		}), core.CodeConflict) // ended
		checkNumbers(t, s)
		return append(out, rows(s))
	}
	one, all := play(false), play(true)
	for i, step := range []string{"made", "extended", "ended"} {
		for j := range min(len(one[i]), len(all[i])) {
			if one[i][j] != all[i][j] {
				t.Errorf("%s: row %d is\n%s\nwant\n%s", step, j, all[i][j], one[i][j])
				break
			}
		}
		if len(one[i]) != len(all[i]) {
			t.Errorf("%s: %d rows, want %d", step, len(all[i]), len(one[i]))
		}
	}
}
