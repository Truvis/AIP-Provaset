package store

import (
	"context"

	"provaset/internal/console/core"
)

const versionColumns = "version, activated_at, generated_at, expires_at, key_id, detections, skipped, compared, added_json, changed_json, removed_json, added, changed, removed, opened, retired"

func scanVersion(row scanner) (core.ContentVersion, error) {
	var v core.ContentVersion
	return v, row.Scan(&v.Version, at{&v.ActivatedAt}, at{&v.GeneratedAt}, at{&v.ExpiresAt}, &v.KeyID, &v.Detections, &v.Skipped, &v.Compared,
		fromJSON{&v.Added}, fromJSON{&v.Changed}, fromJSON{&v.Removed}, &v.AddedN, &v.ChangedN, &v.RemovedN, &v.Opened, &v.Retired)
}

func (t *tx) ContentVersions(ctx context.Context, page core.Page) (core.List[core.ContentVersion], error) {
	return paged[core.ContentVersion]{
		columns: versionColumns, from: "content_versions", name: "version", keys: []string{"version"}, desc: true, scan: scanVersion,
	}.page(ctx, t, page)
}

func (t *tx) AddContentVersion(ctx context.Context, v core.ContentVersion) error {
	_, err := t.exec(ctx, "INSERT INTO content_versions ("+versionColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
		v.Version, ms(v.ActivatedAt), ms(v.GeneratedAt), ms(v.ExpiresAt), v.KeyID, v.Detections, v.Skipped, v.Compared,
		asJSON{notNil(v.Added)}, asJSON{notNil(v.Changed)}, asJSON{notNil(v.Removed)}, v.AddedN, v.ChangedN, v.RemovedN, v.Opened, v.Retired)
	return err
}

func (t *tx) CountContentEffect(ctx context.Context, version int64, opened, retired int) error {
	_, err := t.exec(ctx, "UPDATE content_versions SET opened = opened + ?, retired = retired + ? WHERE version = ?", opened, retired, version)
	return err
}
