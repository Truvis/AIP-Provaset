package store

import (
	"context"
	"time"

	"provaset/internal/console/core"
)

func (t *tx) BasketItems(ctx context.Context, userID string) ([]core.BasketItem, error) {
	return all(ctx, t, func(row scanner) (x core.BasketItem, err error) { return x, row.Scan(&x.Kind, &x.Ref, at{&x.AddedAt}) },
		"SELECT kind, ref, added_at FROM report_basket WHERE user_id = ? ORDER BY added_at, rowid", userID)
}

func (t *tx) AddBasketItems(ctx context.Context, userID string, kind core.BasketKind, refs []string, when time.Time) (int, error) {
	n, err := t.exec(ctx, `INSERT INTO report_basket (user_id, kind, ref, added_at)
		SELECT ?, ?, value, ? FROM json_each(?) WHERE true ON CONFLICT DO NOTHING`, userID, string(kind), ms(when), asJSON{notNil(refs)})
	if foreign(err) {
		return 0, core.NotFoundf("This user does not exist, or no longer.")
	}
	return n, err
}

func (t *tx) DeleteBasketItems(ctx context.Context, userID string, kind core.BasketKind, refs []string) (int, error) {
	if kind == "" {
		return t.exec(ctx, "DELETE FROM report_basket WHERE user_id = ?", userID)
	}
	return t.exec(ctx, "DELETE FROM report_basket WHERE user_id = ? AND kind = ? AND ref IN (SELECT value FROM json_each(?))", userID, string(kind), asJSON{notNil(refs)})
}

func (t *tx) ReportLogo(ctx context.Context, id string) (data []byte, l core.ReportLogo, err error) {
	err = t.db.QueryRowContext(ctx, "SELECT id, type, data, created_by, created_at FROM report_logos WHERE id = ?", id).Scan(&l.ID, &l.Type, &data, fromJSON{&l.CreatedBy}, at{&l.CreatedAt})
	l.Size = len(data)
	return data, l, missing(err, "logo")
}

func (t *tx) InsertReportLogo(ctx context.Context, l core.ReportLogo, data []byte) error {
	_, err := t.exec(ctx, "INSERT INTO report_logos (id, type, data, created_by, created_at) VALUES (?, ?, ?, ?, ?)", l.ID, l.Type, data, actor(l.CreatedBy), ms(l.CreatedAt))
	return err
}

func (t *tx) PurgeReportExtras(ctx context.Context, baskets, logos time.Time) (int, error) {
	n, err := t.exec(ctx, "DELETE FROM report_basket WHERE added_at < ?", ms(baskets))
	if err != nil {
		return 0, err
	}
	// A finished report has the picture in its own data. One that waits, a
	// template and a plan still need it.
	m, err := t.exec(ctx, `DELETE FROM report_logos WHERE created_at < ? AND id NOT IN (
		SELECT json_extract(definition_json, '$.logo_id') FROM report_templates WHERE json_extract(definition_json, '$.logo_id') IS NOT NULL
		UNION SELECT json_extract(definition_json, '$.logo_id') FROM report_plans WHERE json_extract(definition_json, '$.logo_id') IS NOT NULL
		UNION SELECT json_extract(definition_json, '$.logo_id') FROM reports WHERE state IN ('queued', 'running') AND json_extract(definition_json, '$.logo_id') IS NOT NULL)`, ms(logos))
	return n + m, err
}
