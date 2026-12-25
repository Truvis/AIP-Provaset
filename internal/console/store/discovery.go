package store

import (
	"context"
	"time"

	"provaset/internal/console/core"
)

func (t *tx) DiscoveryRecord(ctx context.Context, discoveryID string, part int) (core.DiscoveryRecord, error) {
	r := core.DiscoveryRecord{DiscoveryID: discoveryID, Part: part}
	err := t.db.QueryRowContext(ctx, "SELECT lines, contents FROM discovery_records WHERE discovery_id = ? AND part = ?", discoveryID, part).Scan(&r.Lines, &r.Packed)
	return r, missing(err, "part of the record")
}

func (t *tx) AddDiscoveryRecord(ctx context.Context, r core.DiscoveryRecord) error {
	_, err := t.exec(ctx, "INSERT INTO discovery_records (discovery_id, part, lines, contents) VALUES (?, ?, ?, ?)", r.DiscoveryID, r.Part, r.Lines, r.Packed)
	return err
}

func (t *tx) DeleteDiscoveryRecords(ctx context.Context, before time.Time) (int, error) {
	return t.exec(ctx, "DELETE FROM discovery_records WHERE discovery_id IN (SELECT id FROM discoveries WHERE finished_at > 0 AND finished_at < ?)", ms(before))
}
