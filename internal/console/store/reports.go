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

const reviewColumns = "id, detection_id, sha256, written, decision, reviewer, answers_json, comment, at"

func scanReview(row scanner) (core.Review, error) {
	var r core.Review
	return r, row.Scan(&r.ID, &r.DetectionID, &r.SHA256, &r.Written, &r.Decision, fromJSON{&r.Reviewer}, fromJSON{&r.Answers}, &r.Comment, at{&r.At})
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

func (t *tx) ApprovedFiles(ctx context.Context) (map[string][]string, error) {
	rows, err := all(ctx, t, func(row scanner) (r [2]string, err error) { return r, row.Scan(&r[0], &r[1]) },
		"SELECT DISTINCT detection_id, written FROM reviews WHERE decision = 'approved'")
	out := map[string][]string{}
	for _, r := range rows {
		out[r[0]] = append(out[r[0]], r[1])
	}
	return out, err
}

func (t *tx) LatestReviews(ctx context.Context) (map[string]core.Review, error) {
	list, err := all(ctx, t, scanReview, "SELECT "+reviewColumns+` FROM reviews
		WHERE id = (SELECT x.id FROM reviews x WHERE x.detection_id = reviews.detection_id ORDER BY x.at DESC, x.id DESC LIMIT 1)`)
	out := make(map[string]core.Review, len(list))
	for _, r := range list {
		out[r.DetectionID] = r
	}
	return out, err
}

func (t *tx) InsertReview(ctx context.Context, r core.Review) error {
	if r.Answers == nil {
		r.Answers = []core.ChecklistAnswer{}
	}
	_, err := t.exec(ctx, "INSERT INTO reviews ("+reviewColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		r.ID, r.DetectionID, r.SHA256, r.Written, string(r.Decision), actor(r.Reviewer), asJSON{r.Answers}, r.Comment, ms(r.At))
	return err
}

const reportColumns = "r.id, r.definition_json, r.owner, r.plan_id, r.requested_by, r.trigger, r.state, r.error, r.from_at, r.to_at, r.as_of, r.data_size, r.data_sha256, r.content_version, r.created_at, r.finished_at, r.expires_at, r.keep, r.outline_json, r.step"
const fileColumns = "format, name, row_count, total_rows, size, sha256, renderer, made_at"

func scanReport(row scanner) (core.Report, error) {
	r := core.Report{Files: []core.ReportFile{}}
	return r, row.Scan(&r.ID, fromJSON{&r.Definition}, &r.Owner, orEmpty{&r.PlanID}, fromJSON{&r.RequestedBy}, &r.Trigger, &r.State, &r.Error, at{&r.From}, at{&r.To}, at{&r.AsOf},
		&r.DataSize, &r.DataSHA256, &r.ContentVersion, at{&r.CreatedAt}, at{&r.FinishedAt}, at{&r.ExpiresAt}, &r.Keep, fromJSON{&r.Outline}, &r.Step)
}

func scanFile(row scanner) (core.ReportFile, error) {
	var f core.ReportFile
	return f, row.Scan(&f.Format, &f.Name, &f.Rows, &f.TotalRows, &f.Size, &f.SHA256, &f.Renderer, at{&f.MadeAt})
}

// withFiles adds the files of reports.
func (t *tx) withFiles(ctx context.Context, rs []core.Report) error {
	for i := range rs {
		files, err := all(ctx, t, scanFile, "SELECT "+fileColumns+" FROM report_files WHERE report_id = ? ORDER BY format", rs[i].ID)
		if err != nil {
			return err
		}
		rs[i].Files = files
	}
	return nil
}

func (t *tx) Report(ctx context.Context, id string) (core.Report, error) {
	r, err := scanReport(t.db.QueryRowContext(ctx, "SELECT "+reportColumns+" FROM reports r WHERE r.id = ?", id))
	if err != nil {
		return r, missing(err, "report")
	}
	one := []core.Report{r}
	err = t.withFiles(ctx, one)
	return one[0], err
}

func (t *tx) Reports(ctx context.Context, page core.Page) (core.List[core.Report], error) {
	out, err := paged[core.Report]{
		columns: reportColumns, from: "reports r", name: "created", keys: []string{"r.created_at", "r.id"}, desc: true, scan: scanReport,
	}.page(ctx, t, page)
	if err != nil {
		return out, err
	}
	return out, t.withFiles(ctx, out.Items)
}

// checked unpacks a stored file and compares it with its digest, so that what
// is handed out is what was stored.
func checked(packed []byte, sum string) ([]byte, error) {
	data, err := unpack(packed)
	if err != nil {
		return nil, err
	}
	if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != sum {
		return nil, errors.New("a stored report does not match its digest: the database is damaged or was changed")
	}
	return data, nil
}

func (t *tx) ReportDocument(ctx context.Context, id string) ([]byte, error) {
	var packed []byte
	var sum string
	err := t.db.QueryRowContext(ctx, "SELECT d.document, r.data_sha256 FROM report_documents d JOIN reports r ON r.id = d.report_id WHERE d.report_id = ?", id).Scan(&packed, &sum)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.NotFoundf("This report has no data. It is not finished, failed, or was removed.")
	}
	if err != nil {
		return nil, err
	}
	return checked(packed, sum)
}

func (t *tx) ReportFile(ctx context.Context, id string, format core.ReportFormat) (core.ReportFile, []byte, error) {
	var packed []byte
	f, err := scanFile(suffixed{t.db.QueryRowContext(ctx, "SELECT "+fileColumns+", contents FROM report_files WHERE report_id = ? AND format = ?", id, string(format)), []any{&packed}})
	if errors.Is(err, sql.ErrNoRows) {
		return f, nil, core.NotFoundf("This report has no file of this format.")
	}
	if err != nil {
		return f, nil, err
	}
	data, err := checked(packed, f.SHA256)
	return f, data, err
}

// suffixed reads some columns behind those that the wrapped function reads.
type suffixed struct {
	row  scanner
	dest []any
}

func (s suffixed) Scan(dest ...any) error { return s.row.Scan(append(dest, s.dest...)...) }

func (t *tx) InsertReport(ctx context.Context, r core.Report) error {
	if r.Trigger == "" {
		r.Trigger = core.TriggerManual
	}
	_, err := t.exec(ctx, `INSERT INTO reports (id, definition_json, owner, plan_id, requested_by, trigger, state, error, from_at, to_at, created_at, expires_at, keep)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, asJSON{r.Definition}, r.Owner, null(r.PlanID), actor(r.RequestedBy), string(r.Trigger), string(r.State), r.Error, ms(r.From), ms(r.To), ms(r.CreatedAt), ms(r.ExpiresAt), r.Keep)
	return err
}

func (t *tx) ClaimReport(ctx context.Context) (core.Report, bool, error) {
	r, err := scanReport(t.db.QueryRowContext(ctx, "SELECT "+reportColumns+" FROM reports r WHERE r.state = 'queued' ORDER BY r.created_at, r.id LIMIT 1"))
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	r.State, r.Step = core.ReportRunning, 1
	return r, true, t.change(ctx, "report", "UPDATE reports SET state = 'running', step = 1 WHERE id = ?", r.ID)
}

func (t *tx) SetReportStep(ctx context.Context, id string, step int) error {
	_, err := t.exec(ctx, "UPDATE reports SET step = ? WHERE id = ? AND state = 'running'", step, id)
	return err
}

func (t *tx) FinishReport(ctx context.Context, id string, d core.ReportData, when time.Time) error {
	packed, err := pack(d.Document)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(d.Document)
	var outline any = ""
	if d.Outline != nil {
		outline = asJSON{d.Outline}
	}
	n, err := t.exec(ctx, `UPDATE reports SET state = 'ready', step = 0, error = '', from_at = ?, to_at = ?, as_of = ?, data_size = ?, data_sha256 = ?, content_version = ?, finished_at = ?, outline_json = ?
		WHERE id = ? AND state = 'running'`,
		ms(d.From), ms(d.To), ms(d.AsOf), len(d.Document), hex.EncodeToString(sum[:]), d.ContentVersion, ms(when), outline, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return core.Conflictf("This report is not being made right now. A finished report never changes.")
	}
	if _, err := t.exec(ctx, "INSERT INTO report_documents (report_id, document) VALUES (?, ?)", id, packed); err != nil {
		return err
	}
	for _, f := range d.Files {
		if err := t.AddReportFile(ctx, id, f); err != nil {
			return err
		}
	}
	_, err = t.exec(ctx, "INSERT INTO report_flaws (flaw, report_id) SELECT value, ? FROM json_each(?) WHERE 1 ON CONFLICT DO NOTHING", id, asJSON{notNil(d.Flaws)})
	return err
}

func (t *tx) AddReportFile(ctx context.Context, id string, f core.RenderedFile) error {
	r, err := t.Report(ctx, id)
	if err != nil {
		return err
	}
	if r.State != core.ReportReady {
		return core.Conflictf("This report is not finished.")
	}
	packed, err := pack(f.Contents)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(f.Contents)
	_, err = t.exec(ctx, "INSERT INTO report_files (report_id, "+fileColumns+", contents) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		id, string(f.Format), f.Name, f.Rows, f.TotalRows, len(f.Contents), hex.EncodeToString(sum[:]), f.Renderer, ms(f.MadeAt), packed)
	return taken(err, "format", "This report has a file of this format already. A finished report never changes.")
}

func (t *tx) FailReport(ctx context.Context, id, reason string, when time.Time) error {
	n, err := t.exec(ctx, "UPDATE reports SET state = 'failed', error = ?, finished_at = ? WHERE id = ? AND state IN ('queued', 'running')", reason, ms(when), id)
	if err == nil && n == 0 {
		return core.Conflictf("This report is not being made right now.")
	}
	return err
}

func (t *tx) RequeueReports(ctx context.Context) (int, error) {
	return t.exec(ctx, "UPDATE reports SET state = 'queued', step = 0 WHERE state = 'running'")
}

func (t *tx) KeepReport(ctx context.Context, id string, keep bool) error {
	return t.change(ctx, "report", "UPDATE reports SET keep = ? WHERE id = ?", keep, id)
}

func (t *tx) DeleteReport(ctx context.Context, id string) error {
	return t.change(ctx, "report", "DELETE FROM reports WHERE id = ?", id)
}

func (t *tx) DeleteExpiredReports(ctx context.Context, now time.Time) (int, error) {
	return t.exec(ctx, "DELETE FROM reports WHERE expires_at <= ? AND keep = 0", ms(now))
}

const templateColumns = "id, name, definition_json, created_by, created_at, updated_at"

func scanTemplate(row scanner) (core.ReportTemplate, error) {
	var x core.ReportTemplate
	return x, row.Scan(&x.ID, &x.Name, fromJSON{&x.Definition}, fromJSON{&x.CreatedBy}, at{&x.CreatedAt}, at{&x.UpdatedAt})
}

func (t *tx) ReportTemplate(ctx context.Context, id string) (core.ReportTemplate, error) {
	x, err := scanTemplate(t.db.QueryRowContext(ctx, "SELECT "+templateColumns+" FROM report_templates WHERE id = ?", id))
	return x, missing(err, "report template")
}

func (t *tx) ReportTemplates(ctx context.Context, page core.Page) (core.List[core.ReportTemplate], error) {
	return paged[core.ReportTemplate]{
		columns: templateColumns, from: "report_templates", name: "name", keys: []string{"name", "id"}, scan: scanTemplate,
	}.page(ctx, t, page)
}

func (t *tx) SaveReportTemplate(ctx context.Context, x core.ReportTemplate) error {
	_, err := t.exec(ctx, "INSERT INTO report_templates ("+templateColumns+`) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, definition_json = excluded.definition_json, updated_at = excluded.updated_at`,
		x.ID, x.Name, asJSON{x.Definition}, actor(x.CreatedBy), ms(x.CreatedAt), ms(x.UpdatedAt))
	return taken(err, "name", "There is a report template named %s already.", x.Name)
}

func (t *tx) DeleteReportTemplate(ctx context.Context, id string) error {
	err := t.change(ctx, "report template", "DELETE FROM report_templates WHERE id = ?", id)
	if foreign(err) {
		e := core.Conflictf("A planned report still uses this template.")
		e.Err = err
		return e
	}
	return err
}

// brandSettings are the fields of a brand that nothing looks for.
type brandSettings struct {
	PreparedFor string `json:"prepared_for,omitempty"`
	PreparedBy  string `json:"prepared_by,omitempty"`
	Contact     string `json:"contact,omitempty"`
	Footer      string `json:"footer,omitempty"`
	Accent      string `json:"accent,omitempty"`
	HideProduct bool   `json:"hide_product,omitempty"`
	Tag         string `json:"tag,omitempty"`
	Default     bool   `json:"default,omitempty"`
}

const brandColumns = "id, name, settings_json, logo_type, created_by, created_at"

func scanBrand(row scanner) (core.Brand, error) {
	var b core.Brand
	var s brandSettings
	err := row.Scan(&b.ID, &b.Name, fromJSON{&s}, &b.LogoType, fromJSON{&b.CreatedBy}, at{&b.CreatedAt})
	b.PreparedFor, b.PreparedBy, b.Contact, b.Footer, b.Accent, b.HideProduct, b.Tag, b.Default = s.PreparedFor, s.PreparedBy, s.Contact, s.Footer, s.Accent, s.HideProduct, s.Tag, s.Default
	return b, err
}

func (t *tx) Brand(ctx context.Context, id string) (core.Brand, error) {
	b, err := scanBrand(t.db.QueryRowContext(ctx, "SELECT "+brandColumns+" FROM brands WHERE id = ?", id))
	return b, missing(err, "brand")
}

func (t *tx) Brands(ctx context.Context, page core.Page) (core.List[core.Brand], error) {
	return paged[core.Brand]{
		columns: brandColumns, from: "brands", name: "name", keys: []string{"name", "id"}, scan: scanBrand,
	}.page(ctx, t, page)
}

func (t *tx) BrandLogo(ctx context.Context, id string) (data []byte, contentType string, err error) {
	err = t.db.QueryRowContext(ctx, "SELECT logo, logo_type FROM brands WHERE id = ? AND logo IS NOT NULL", id).Scan(&data, &contentType)
	return data, contentType, missing(err, "logo")
}

func (t *tx) SaveBrand(ctx context.Context, b core.Brand, logo []byte) error {
	var stored any
	if len(logo) > 0 {
		stored = logo
		if b.LogoType == "" {
			return core.Invalidf("logo", "The logo has no type.")
		}
	} else {
		b.LogoType = ""
	}
	settings := brandSettings{b.PreparedFor, b.PreparedBy, b.Contact, b.Footer, b.Accent, b.HideProduct, b.Tag, b.Default}
	_, err := t.exec(ctx, "INSERT INTO brands ("+brandColumns+`, logo) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, settings_json = excluded.settings_json,
			logo_type = CASE WHEN ?8 THEN logo_type ELSE excluded.logo_type END, logo = CASE WHEN ?8 THEN logo ELSE excluded.logo END`,
		b.ID, b.Name, asJSON{settings}, b.LogoType, actor(b.CreatedBy), ms(b.CreatedAt), stored, logo == nil)
	if err == nil && b.Default { // one brand has it
		_, err = t.exec(ctx, "UPDATE brands SET settings_json = json_remove(settings_json, '$.default') WHERE id != ? AND json_extract(settings_json, '$.default')", b.ID)
	}
	return taken(err, "name", "There is a brand named %s already.", b.Name)
}

func (t *tx) DeleteBrand(ctx context.Context, id string) error {
	return t.change(ctx, "brand", "DELETE FROM brands WHERE id = ?", id)
}

const planColumns = "id, name, definition_json, template_id, cadence_json, after_schedule_id, destinations_json, attach, only_changes, enabled, next_run_at, last_run_at, created_by, created_at"

func scanPlan(row scanner) (core.ReportPlan, error) {
	var p core.ReportPlan
	return p, row.Scan(&p.ID, &p.Name, fromJSON{&p.Definition}, orEmpty{&p.TemplateID}, fromJSON{&p.Cadence}, orEmpty{&p.AfterScheduleID}, fromJSON{&p.Destinations},
		&p.Attach, &p.OnlyChanges, &p.Enabled, at{&p.NextRunAt}, at{&p.LastRunAt}, fromJSON{&p.CreatedBy}, at{&p.CreatedAt})
}

func (t *tx) ReportPlan(ctx context.Context, id string) (core.ReportPlan, error) {
	p, err := scanPlan(t.db.QueryRowContext(ctx, "SELECT "+planColumns+" FROM report_plans WHERE id = ?", id))
	return p, missing(err, "planned report")
}

func (t *tx) ReportPlans(ctx context.Context, page core.Page) (core.List[core.ReportPlan], error) {
	return paged[core.ReportPlan]{
		columns: planColumns, from: "report_plans", name: "name", keys: []string{"name", "id"}, scan: scanPlan,
	}.page(ctx, t, page)
}

func (t *tx) DueReportPlans(ctx context.Context, now time.Time) ([]core.ReportPlan, error) {
	return all(ctx, t, scanPlan, "SELECT "+planColumns+` FROM report_plans
		WHERE enabled = 1 AND cadence_json != '' AND next_run_at > 0 AND next_run_at <= ? ORDER BY next_run_at, id`, ms(now))
}

func (t *tx) PlansAfterSchedule(ctx context.Context, scheduleID string) ([]core.ReportPlan, error) {
	return all(ctx, t, scanPlan, "SELECT "+planColumns+" FROM report_plans WHERE enabled = 1 AND after_schedule_id = ? ORDER BY name, id", scheduleID)
}

func (t *tx) SaveReportPlan(ctx context.Context, p core.ReportPlan) error {
	if p.Cadence != nil && p.AfterScheduleID != "" {
		return core.Invalidf("after_schedule_id", "A plan runs at a time or after a schedule, not both.")
	}
	var cadence any = ""
	if p.Cadence != nil {
		cadence = asJSON{p.Cadence}
	}
	_, err := t.exec(ctx, "INSERT INTO report_plans ("+planColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, definition_json = excluded.definition_json, template_id = excluded.template_id, cadence_json = excluded.cadence_json,
			after_schedule_id = excluded.after_schedule_id, destinations_json = excluded.destinations_json, attach = excluded.attach, only_changes = excluded.only_changes,
			enabled = excluded.enabled, next_run_at = excluded.next_run_at`,
		p.ID, p.Name, asJSON{p.Definition}, null(p.TemplateID), cadence, null(p.AfterScheduleID), asJSON{notNil(p.Destinations)}, p.Attach, p.OnlyChanges, p.Enabled,
		ms(p.NextRunAt), ms(p.LastRunAt), actor(p.CreatedBy), ms(p.CreatedAt))
	if foreign(err) {
		return core.NotFoundf("The template or the schedule of the plan does not exist, or no longer.")
	}
	return taken(err, "name", "There is a planned report named %s already.", p.Name)
}

func (t *tx) SetReportPlanRun(ctx context.Context, id string, ranAt, next time.Time) error {
	return t.change(ctx, "planned report", "UPDATE report_plans SET last_run_at = ?, next_run_at = ? WHERE id = ?", ms(ranAt), ms(next), id)
}

func (t *tx) DeleteReportPlan(ctx context.Context, id string) error {
	return t.change(ctx, "planned report", "DELETE FROM report_plans WHERE id = ?", id)
}
