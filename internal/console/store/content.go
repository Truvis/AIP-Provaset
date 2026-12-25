package store

import (
	"context"

	"provaset/internal/console/core"
)

const versionColumns = "version, activated_at, generated_at, expires_at, key_id, detections, skipped, compared, added_json, changed_json, removed_json, added, changed, removed, files, files_changed, files_removed_json, opened, retired"

func scanVersion(row scanner) (core.ContentVersion, error) {
	var v core.ContentVersion
	return v, row.Scan(&v.Version, at{&v.ActivatedAt}, at{&v.GeneratedAt}, at{&v.ExpiresAt}, &v.KeyID, &v.Detections, &v.Skipped, &v.Compared,
		fromJSON{&v.Added}, fromJSON{&v.Changed}, fromJSON{&v.Removed}, &v.AddedN, &v.ChangedN, &v.RemovedN, &v.Files, &v.FilesChanged, fromJSON{&v.FilesRemoved}, &v.Opened, &v.Retired)
}

func (t *tx) ContentVersions(ctx context.Context, page core.Page) (core.List[core.ContentVersion], error) {
	return paged[core.ContentVersion]{
		columns: versionColumns, from: "content_versions", name: "version", keys: []string{"version"}, desc: true, scan: scanVersion,
	}.page(ctx, t, page)
}

func (t *tx) AddContentVersion(ctx context.Context, v core.ContentVersion) error {
	_, err := t.exec(ctx, "INSERT INTO content_versions ("+versionColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
		v.Version, ms(v.ActivatedAt), ms(v.GeneratedAt), ms(v.ExpiresAt), v.KeyID, v.Detections, v.Skipped, v.Compared,
		asJSON{notNil(v.Added)}, asJSON{notNil(v.Changed)}, asJSON{notNil(v.Removed)}, v.AddedN, v.ChangedN, v.RemovedN, v.Files, v.FilesChanged, asJSON{notNil(v.FilesRemoved)}, v.Opened, v.Retired)
	return err
}

func (t *tx) CountContentEffect(ctx context.Context, version int64, opened, retired int) error {
	_, err := t.exec(ctx, "UPDATE content_versions SET opened = opened + ?, retired = retired + ? WHERE version = ?", opened, retired, version)
	return err
}

// systemOf is the system of a machine m, as the version data names it, or as
// the machine calls itself before a scan has compared anything.
const systemOf = "coalesce(nullif(m.version_json ->> 'platform', ''), m.os)"

func (t *tx) Systems(ctx context.Context) ([]core.SystemMachines, error) {
	return all(ctx, t, func(row scanner) (s core.SystemMachines, err error) { return s, row.Scan(&s.System, &s.Machines) },
		"SELECT "+systemOf+" AS system, count(*) AS n FROM machines m WHERE m.enabled = 1 AND m.removed_at = 0 AND m.last_good_scan_at > 0 AND m.kind != 'web' GROUP BY system ORDER BY n DESC, system")
}

type numberOfName struct {
	name string
	n    int
}

func (t *tx) namedNumbers(ctx context.Context, query string, args ...any) (map[string]int, error) {
	rows, err := all(ctx, t, func(row scanner) (x numberOfName, err error) { return x, row.Scan(&x.name, &x.n) }, query, args...)
	out := make(map[string]int, len(rows))
	for _, x := range rows {
		out[x.name] = x.n
	}
	return out, err
}

func (t *tx) OpenDetections(ctx context.Context) (map[string]int, error) {
	return t.namedNumbers(ctx, "SELECT d.id, n.n FROM (SELECT detection, count(*) AS n FROM findings INDEXED BY findings_open_detection WHERE state = 'open' GROUP BY detection) n JOIN detections d ON d.seq = n.detection")
}

func (t *tx) OpenBySystem(ctx context.Context, detectionID string) (map[string]int, error) {
	return t.namedNumbers(ctx, "SELECT "+systemOf+` AS system, count(*) FROM findings f INDEXED BY findings_open_detection JOIN machines m ON m.seq = f.machine
		WHERE f.detection = (SELECT seq FROM detections WHERE id = ?) AND f.state = 'open' GROUP BY system`, detectionID)
}

func (t *tx) MachinesWith(ctx context.Context, f func(string) bool) (int, error) {
	if f == nil {
		var n int
		return n, t.db.QueryRowContext(ctx, "SELECT count(*) FROM machines m WHERE EXISTS (SELECT 1 FROM findings f INDEXED BY findings_open_machine WHERE f.machine = m.seq AND f.state = 'open')").Scan(&n)
	}
	// The detections are few next to the findings, and a machine is done with
	// its first match.
	type detection struct {
		seq int64
		id  string
	}
	list, err := all(ctx, t, func(row scanner) (d detection, err error) { return d, row.Scan(&d.seq, &d.id) }, "SELECT seq, id FROM detections")
	if err != nil {
		return 0, err
	}
	want := map[int64]bool{}
	for _, d := range list {
		if f(d.id) {
			want[d.seq] = true
		}
	}
	if len(want) == 0 {
		return 0, nil
	}
	machines, err := all(ctx, t, func(row scanner) (n int64, err error) { return n, row.Scan(&n) }, "SELECT seq FROM machines WHERE removed_at = 0")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, m := range machines {
		hit, err := t.anyOf(ctx, m, want)
		if err != nil {
			return n, err
		}
		if hit {
			n++
		}
	}
	return n, nil
}

// anyOf reports whether a machine has an open finding of one of the
// detections.
func (t *tx) anyOf(ctx context.Context, machine int64, want map[int64]bool) (bool, error) {
	rows, err := t.db.QueryContext(ctx, "SELECT detection FROM findings INDEXED BY findings_open_machine_detection WHERE machine = ? AND state = 'open'", machine)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var d int64
		if err := rows.Scan(&d); err != nil {
			return false, err
		}
		if want[d] {
			return true, nil
		}
	}
	return false, rows.Err()
}
