package store

import (
	"context"

	"provaset/internal/console/core"
)

// The questions that the pages of reports ask. There are thousands of reports
// and not millions, so what a definition says is read from its JSON.

const perOwner = "json_extract(r.definition_json, '$.per_owner')"

// scopeHas is a condition on a list in the scope of a report.
func scopeHas(name string) string {
	return "json_array_length(r.definition_json, '$.scope." + name + "') > 0"
}

func reportConds(f core.ReportFilter) (conds, error) {
	var c conds
	if f.Query != "" {
		like := contains(f.Query)
		c.add(`(json_extract(r.definition_json, '$.title') LIKE ? ESCAPE '\' OR r.owner LIKE ? ESCAPE '\'
			OR EXISTS (SELECT 1 FROM json_each(r.definition_json, '$.scope.owners') WHERE value LIKE ? ESCAPE '\')
			OR EXISTS (SELECT 1 FROM json_each(r.definition_json, '$.scope.tags') WHERE value LIKE ? ESCAPE '\')
			OR EXISTS (SELECT 1 FROM json_each(r.definition_json, '$.scope.machine_ids') j JOIN machines m ON m.id = j.value WHERE m.name LIKE ? ESCAPE '\'))`, like, like, like, like, like)
	}
	if f.Type != "" {
		c.add("json_extract(r.definition_json, '$.type') = ?", string(f.Type))
	}
	switch f.Covers {
	case "":
	case core.CoversAll:
		c.add("NOT coalesce(" + scopeHas("machine_ids") + ", 0) AND NOT coalesce(" + scopeHas("tags") + ", 0) AND NOT coalesce(" + scopeHas("owners") + ", 0) AND NOT coalesce(" + perOwner + ", 0)")
	case core.CoversOwner:
		c.add("(" + scopeHas("owners") + " OR " + perOwner + ")")
	case core.CoversTag:
		c.add(scopeHas("tags"))
	case core.CoversMachine:
		c.add(scopeHas("machine_ids"))
	default:
		return c, core.Invalidf("covers", "A report covers all machines, an owner, a tag or a machine.")
	}
	if f.PlanID != "" {
		c.add("r.plan_id = ?", f.PlanID)
	}
	if f.Planned != nil {
		c.add("(r.plan_id IS NOT NULL OR r.trigger = 'schedule') = ?", *f.Planned)
	}
	if f.By != "" {
		c.add("json_extract(r.requested_by, '$.name') = ?", f.By)
	}
	if !f.Since.IsZero() {
		c.add("r.created_at >= ?", ms(f.Since))
	}
	if !f.Run.IsZero() {
		c.add("r.created_at = ? AND "+perOwner, ms(f.Run))
	}
	// With a text, some reports of a run can match and others not. All that do
	// are in the list then.
	if f.OnePerRun && f.Query == "" {
		c.add("NOT (coalesce(" + perOwner + ", 0) AND EXISTS (SELECT 1 FROM reports x WHERE x.created_at = r.created_at AND x.id > r.id AND x.definition_json = r.definition_json))")
	}
	return c, nil
}

func (t *tx) FindReports(ctx context.Context, f core.ReportFilter, page core.Page) (core.List[core.Report], error) {
	c, err := reportConds(f)
	if err != nil {
		return core.List[core.Report]{Items: []core.Report{}}, err
	}
	out, err := paged[core.Report]{
		columns: reportColumns, from: "reports r", where: c, name: "created", keys: []string{"r.created_at", "r.id"}, desc: true, scan: scanReport,
	}.page(ctx, t, page)
	if err != nil {
		return out, err
	}
	return out, t.withFiles(ctx, out.Items)
}

func (t *tx) CountReports(ctx context.Context, f core.ReportFilter) (n int, err error) {
	c, err := reportConds(f)
	if err != nil {
		return 0, err
	}
	return n, t.db.QueryRowContext(ctx, "SELECT count(*) FROM reports r"+c.where(), c.args...).Scan(&n)
}

func (t *tx) ReportDeliveries(ctx context.Context, f core.SentFilter) ([]core.ReportDelivery, error) {
	var c conds
	c.add("y.event = ? AND coalesce(json_extract(y.notice_json, '$.report_id'), '') != ''", string(core.NoticeReportReady))
	if len(f.ReportIDs) > 0 {
		c.add("json_extract(y.notice_json, '$.report_id') IN (SELECT value FROM json_each(?))", asJSON{f.ReportIDs})
	}
	if f.Problems {
		c.add("(y.state = 'failed' OR y.last_error != '')")
	}
	if !f.Since.IsZero() {
		c.add("y.created_at >= ?", ms(f.Since))
	}
	c.args = append(c.args, core.MaxSent)
	return all(ctx, t, func(row scanner) (x core.ReportDelivery, err error) {
		return x, row.Scan(&x.ReportID, &x.Title, &x.Owner, &x.DestinationID, &x.DestinationName, &x.Attached, &x.State, &x.Attempts, &x.LastError, at{&x.CreatedAt}, at{&x.DeliveredAt})
	}, `SELECT json_extract(y.notice_json, '$.report_id'), coalesce(json_extract(r.definition_json, '$.title'), json_extract(y.notice_json, '$.subject')), coalesce(r.owner, ''),
			y.destination_id, d.name, coalesce(json_array_length(y.notice_json, '$.attach'), 0) > 0, y.state, y.attempts, y.last_error, y.created_at, y.delivered_at
		FROM `+deliveryFrom+` LEFT JOIN reports r ON r.id = json_extract(y.notice_json, '$.report_id')`+c.where()+" ORDER BY y.created_at DESC, y.id DESC LIMIT ?", c.args...)
}
