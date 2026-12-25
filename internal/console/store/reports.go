package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"provaset/internal/console/core"
)

const reviewColumns = "id, detection_id, sha256, decision, reviewer, answers_json, comment, at"

func scanReview(row scanner) (core.Review, error) {
	var r core.Review
	return r, row.Scan(&r.ID, &r.DetectionID, &r.SHA256, &r.Decision, fromJSON{&r.Reviewer}, fromJSON{&r.Answers}, &r.Comment, at{&r.At})
}

func (t *tx) Reviews(ctx context.Context, detectionID string, page core.Page) (core.List[core.Review], error) {
	p := paged[core.Review]{
		columns: reviewColumns, from: "reviews", name: "at", keys: []string{"at", "id"}, desc: true, scan: scanReview,
	}
	if detectionID != "" {
		p.where.add("detection_id = ?", detectionID)
	}
	return p.page(ctx, t, page)
}

func (t *tx) InsertReview(ctx context.Context, r core.Review) error {
	if r.Answers == nil {
		r.Answers = []core.ChecklistAnswer{}
	}
	_, err := t.exec(ctx, "INSERT INTO reviews ("+reviewColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		r.ID, r.DetectionID, r.SHA256, string(r.Decision), actor(r.Reviewer), asJSON{r.Answers}, r.Comment, ms(r.At))
	return err
}

const reportColumns = "id, definition_json, plan_id, requested_by, state, error, size, sha256, content_version, created_at, finished_at, expires_at"

func scanReport(row scanner) (core.Report, error) {
	var r core.Report
	return r, row.Scan(&r.ID, fromJSON{&r.Definition}, orEmpty{&r.PlanID}, fromJSON{&r.RequestedBy}, &r.State, &r.Error, &r.Size, &r.SHA256,
		&r.ContentVersion, at{&r.CreatedAt}, at{&r.FinishedAt}, at{&r.ExpiresAt})
}

func (t *tx) Report(ctx context.Context, id string) (core.Report, error) {
	r, err := scanReport(t.db.QueryRowContext(ctx, "SELECT "+reportColumns+" FROM reports WHERE id = ?", id))
	return r, missing(err, "report")
}

func (t *tx) Reports(ctx context.Context, page core.Page) (core.List[core.Report], error) {
	return paged[core.Report]{
		columns: reportColumns, from: "reports", name: "created", keys: []string{"created_at", "id"}, desc: true, scan: scanReport,
	}.page(ctx, t, page)
}

func (t *tx) ReportFile(ctx context.Context, id string) ([]byte, error) {
	var packed []byte
	err := t.db.QueryRowContext(ctx, "SELECT file FROM report_files WHERE report_id = ?", id).Scan(&packed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.NotFoundf("This report has no file. It is not finished, failed, or was removed.")
	}
	if err != nil {
		return nil, err
	}
	return unpack(packed)
}

func (t *tx) InsertReport(ctx context.Context, r core.Report) error {
	_, err := t.exec(ctx, "INSERT INTO reports ("+reportColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		r.ID, asJSON{r.Definition}, null(r.PlanID), actor(r.RequestedBy), string(r.State), r.Error, r.Size, r.SHA256,
		r.ContentVersion, ms(r.CreatedAt), ms(r.FinishedAt), ms(r.ExpiresAt))
	return err
}

func (t *tx) ClaimReport(ctx context.Context) (core.Report, bool, error) {
	r, err := scanReport(t.db.QueryRowContext(ctx, "SELECT "+reportColumns+" FROM reports WHERE state = 'queued' ORDER BY created_at, id LIMIT 1"))
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	r.State = core.ReportRunning
	return r, true, t.change(ctx, "report", "UPDATE reports SET state = 'running' WHERE id = ?", r.ID)
}

func (t *tx) FinishReport(ctx context.Context, id string, file []byte, contentVersion int64, when time.Time) error {
	packed, err := pack(file)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(file)
	n, err := t.exec(ctx, "UPDATE reports SET state = 'ready', error = '', size = ?, sha256 = ?, content_version = ?, finished_at = ? WHERE id = ? AND state = 'running'",
		len(file), hex.EncodeToString(sum[:]), contentVersion, ms(when), id)
	if err != nil {
		return err
	}
	if n == 0 {
		return core.Conflictf("This report is not being made right now. A finished report never changes.")
	}
	_, err = t.exec(ctx, "INSERT INTO report_files (report_id, file) VALUES (?, ?)", id, packed)
	return err
}

func (t *tx) FailReport(ctx context.Context, id, reason string, when time.Time) error {
	n, err := t.exec(ctx, "UPDATE reports SET state = 'failed', error = ?, finished_at = ? WHERE id = ? AND state IN ('queued', 'running')", reason, ms(when), id)
	if err == nil && n == 0 {
		return core.Conflictf("This report is not being made right now.")
	}
	return err
}

func (t *tx) RequeueReports(ctx context.Context) (int, error) {
	return t.exec(ctx, "UPDATE reports SET state = 'queued' WHERE state = 'running'")
}

func (t *tx) DeleteReport(ctx context.Context, id string) error {
	return t.change(ctx, "report", "DELETE FROM reports WHERE id = ?", id)
}

func (t *tx) DeleteExpiredReports(ctx context.Context, now time.Time) (int, error) {
	return t.exec(ctx, "DELETE FROM reports WHERE expires_at <= ?", ms(now))
}

const planColumns = "id, name, definition_json, cadence_json, destinations_json, enabled, next_run_at, last_run_at, created_by, created_at"

func scanPlan(row scanner) (core.ReportPlan, error) {
	var p core.ReportPlan
	return p, row.Scan(&p.ID, &p.Name, fromJSON{&p.Definition}, fromJSON{&p.Cadence}, fromJSON{&p.Destinations}, &p.Enabled,
		at{&p.NextRunAt}, at{&p.LastRunAt}, fromJSON{&p.CreatedBy}, at{&p.CreatedAt})
}

func (t *tx) ReportPlan(ctx context.Context, id string) (core.ReportPlan, error) {
	p, err := scanPlan(t.db.QueryRowContext(ctx, "SELECT "+planColumns+" FROM report_schedules WHERE id = ?", id))
	return p, missing(err, "saved report")
}

func (t *tx) ReportPlans(ctx context.Context, page core.Page) (core.List[core.ReportPlan], error) {
	return paged[core.ReportPlan]{
		columns: planColumns, from: "report_schedules", name: "name", keys: []string{"name", "id"}, scan: scanPlan,
	}.page(ctx, t, page)
}

func (t *tx) DueReportPlans(ctx context.Context, now time.Time) ([]core.ReportPlan, error) {
	return all(ctx, t, scanPlan, "SELECT "+planColumns+` FROM report_schedules
		WHERE enabled = 1 AND cadence_json != '' AND next_run_at > 0 AND next_run_at <= ? ORDER BY next_run_at, id`, ms(now))
}

func (t *tx) SaveReportPlan(ctx context.Context, p core.ReportPlan) error {
	var cadence any = ""
	if p.Cadence != nil {
		cadence = asJSON{p.Cadence}
	}
	_, err := t.exec(ctx, "INSERT INTO report_schedules ("+planColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, definition_json = excluded.definition_json, cadence_json = excluded.cadence_json,
			destinations_json = excluded.destinations_json, enabled = excluded.enabled, next_run_at = excluded.next_run_at`,
		p.ID, p.Name, asJSON{p.Definition}, cadence, asJSON{notNil(p.Destinations)}, p.Enabled, ms(p.NextRunAt), ms(p.LastRunAt),
		actor(p.CreatedBy), ms(p.CreatedAt))
	return taken(err, "name", "There is a saved report named %s already.", p.Name)
}

func (t *tx) SetReportPlanRun(ctx context.Context, id string, ranAt, next time.Time) error {
	return t.change(ctx, "saved report", "UPDATE report_schedules SET last_run_at = ?, next_run_at = ? WHERE id = ?", ms(ranAt), ms(next), id)
}

func (t *tx) DeleteReportPlan(ctx context.Context, id string) error {
	return t.change(ctx, "saved report", "DELETE FROM report_schedules WHERE id = ?", id)
}

func (t *tx) DailyStats(ctx context.Context, from, to core.Day) ([]core.DailyStat, error) {
	return all(ctx, t, func(row scanner) (s core.DailyStat, err error) {
		return s, row.Scan(&s.Day, &s.Verdict, &s.Priority, &s.Open, &s.Accepted, &s.KEV)
	}, "SELECT day, verdict, priority, open, accepted, kev FROM daily_stats WHERE day >= ? AND day <= ? ORDER BY day, verdict, priority", string(from), string(to))
}

func (t *tx) RecordDailyStats(ctx context.Context, day core.Day) error {
	if _, err := t.exec(ctx, "DELETE FROM daily_stats WHERE day = ?", string(day)); err != nil {
		return err
	}
	_, err := t.exec(ctx, `INSERT INTO daily_stats (day, verdict, priority, open, accepted, kev)
		SELECT ?1, verdict, priority, count(*) FILTER (WHERE accepted_until <= ?2), count(*) FILTER (WHERE accepted_until > ?2),
			count(*) FILTER (WHERE kev = 1 AND accepted_until <= ?2)
		FROM findings WHERE state = 'open' GROUP BY verdict, priority`, string(day), ms(t.now))
	return err
}
