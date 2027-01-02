package store

import (
	"context"

	"provaset/internal/console/core"
)

const linkColumns = "id, target_kind, target, kind, title, url, day, owner, handling, summary, review_by, external_id, created_by, created_at, changed_by, changed_at"

func scanLink(row scanner) (core.OwnReport, error) {
	var x core.OwnReport
	return x, row.Scan(&x.ID, &x.TargetKind, &x.Target, &x.Kind, &x.Title, &x.URL, at{&x.Day}, &x.Owner, &x.Handling, &x.Summary, at{&x.ReviewBy}, &x.ExternalID,
		fromJSON{&x.CreatedBy}, at{&x.CreatedAt}, fromJSON{&x.ChangedBy}, at{&x.ChangedAt})
}

func (t *tx) OwnReport(ctx context.Context, id string) (core.OwnReport, error) {
	x, err := scanLink(t.db.QueryRowContext(ctx, "SELECT "+linkColumns+" FROM intel_links WHERE id = ?", id))
	return x, missing(err, "link")
}

func (t *tx) OwnReportByExternalID(ctx context.Context, externalID string, kind core.LinkTarget, target string) (core.OwnReport, error) {
	x, err := scanLink(t.db.QueryRowContext(ctx, "SELECT "+linkColumns+" FROM intel_links WHERE external_id = ? AND external_id != '' AND target_kind = ? AND target = ?", externalID, string(kind), target))
	return x, missing(err, "link")
}

func (t *tx) OwnReports(ctx context.Context, f core.OwnReportFilter, page core.Page) (core.List[core.OwnReport], error) {
	p := paged[core.OwnReport]{columns: linkColumns, from: "intel_links", name: "link", keys: []string{"created_at", "seq"}, desc: true, scan: scanLink}
	if f.TargetKind != "" {
		p.where.add("target_kind = ?", string(f.TargetKind))
	}
	if f.Target != "" {
		p.where.add("target = ?", f.Target)
	}
	if f.Kind != "" {
		p.where.add("kind = ?", string(f.Kind))
	}
	if f.Query != "" {
		like := contains(f.Query)
		p.where.add(`(title LIKE ? ESCAPE '\' OR target LIKE ? ESCAPE '\' OR owner LIKE ? ESCAPE '\')`, like, like, like)
	}
	if f.Old != nil {
		// The day itself still counts.
		p.where.add("(review_by > 0 AND review_by < ?) = ?", ms(t.now.AddDate(0, 0, -1)), *f.Old)
	}
	return p.page(ctx, t, page)
}

func (t *tx) CountOwnReports(ctx context.Context) (n int, err error) {
	return n, t.db.QueryRowContext(ctx, "SELECT count(*) FROM intel_links").Scan(&n)
}

func (t *tx) OwnReportsFor(ctx context.Context, to core.LinkedTo) ([]core.OwnReport, error) {
	return all(ctx, t, scanLink, "SELECT "+linkColumns+` FROM (
			SELECT * FROM intel_links WHERE target_kind = 'cve' AND target IN (SELECT value COLLATE NOCASE FROM json_each(?))
			UNION ALL SELECT * FROM intel_links WHERE target_kind = 'product' AND target IN (SELECT value COLLATE NOCASE FROM json_each(?))
			UNION ALL SELECT * FROM intel_links WHERE target_kind = 'tag' AND target IN (SELECT value COLLATE NOCASE FROM json_each(?)))
		ORDER BY target_kind = 'cve' DESC, target_kind = 'product' DESC, day DESC, seq DESC LIMIT 500`, asJSON{notNil(to.CVEs)}, asJSON{notNil(to.Products)}, asJSON{notNil(to.Tags)})
}

func (t *tx) SaveOwnReport(ctx context.Context, x core.OwnReport) error {
	_, err := t.exec(ctx, "INSERT INTO intel_links ("+linkColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET target_kind = excluded.target_kind, target = excluded.target, kind = excluded.kind, title = excluded.title, url = excluded.url, day = excluded.day, owner = excluded.owner,
			handling = excluded.handling, summary = excluded.summary, review_by = excluded.review_by, external_id = excluded.external_id, changed_by = excluded.changed_by, changed_at = excluded.changed_at`,
		x.ID, string(x.TargetKind), x.Target, string(x.Kind), x.Title, x.URL, ms(x.Day), x.Owner, string(x.Handling), x.Summary, ms(x.ReviewBy), x.ExternalID, actor(x.CreatedBy), ms(x.CreatedAt), actor(x.ChangedBy), ms(x.ChangedAt))
	return taken(err, "external_id", "Another link has this name for the same target.")
}

func (t *tx) DeleteOwnReports(ctx context.Context, ids []string) (int, error) {
	return t.exec(ctx, "DELETE FROM intel_links WHERE id IN (SELECT value FROM json_each(?))", asJSON{ids})
}
