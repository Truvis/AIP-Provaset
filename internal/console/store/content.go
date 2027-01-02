package store

import (
	"context"
	"slices"

	"provaset/internal/console/core"
)

const versionColumns = "version, activated_at, generated_at, expires_at, key_id, detections, skipped, compared, added_json, changed_json, removed_json, added, changed, removed, files, files_changed, files_removed_json, opened, retired"

func scanVersion(row scanner) (core.ContentVersion, error) {
	var v core.ContentVersion
	return v, row.Scan(&v.Version, at{&v.ActivatedAt}, at{&v.GeneratedAt}, at{&v.ExpiresAt}, &v.KeyID, &v.Detections, &v.Skipped, &v.Compared,
		fromJSON{&v.Added}, fromJSON{&v.Changed}, fromJSON{&v.Removed}, &v.AddedN, &v.ChangedN, &v.RemovedN, &v.Files, &v.FilesChanged, fromJSON{&v.FilesRemoved}, &v.Opened, &v.Retired)
}

func (t *tx) ContentVersions(ctx context.Context, page core.Page) (core.List[core.ContentVersion], error) {
	out, err := paged[core.ContentVersion]{
		columns: versionColumns, from: "content_versions", name: "version", keys: []string{"version"}, desc: true, scan: scanVersion,
	}.page(ctx, t, page)
	if err != nil || len(out.Items) == 0 {
		return out, err
	}
	type proven struct {
		version int64
		n       int
	}
	first := out.Items[len(out.Items)-1]
	list, err := all(ctx, t, func(row scanner) (x proven, err error) { return x, row.Scan(&x.version, &x.n) },
		`SELECT content_version, count(DISTINCT finding) FROM finding_events INDEXED BY finding_events_exposed
		WHERE exposed_move != 0 AND exposed_move > 0 AND at >= ? AND kind = ? AND cause = ? AND content_version >= ? GROUP BY content_version`, ms(first.ActivatedAt), string(core.EventChanged), string(core.CauseContent), first.Version)
	for _, x := range list {
		for i := range out.Items {
			if out.Items[i].Version == x.version {
				out.Items[i].Proven = x.n
			}
		}
	}
	return out, err
}

func (t *tx) AddContentVersion(ctx context.Context, v core.ContentVersion) error {
	_, err := t.exec(ctx, "INSERT INTO content_versions ("+versionColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET detections = excluded.detections, skipped = excluded.skipped",
		v.Version, ms(v.ActivatedAt), ms(v.GeneratedAt), ms(v.ExpiresAt), v.KeyID, v.Detections, v.Skipped, v.Compared,
		asJSON{notNil(v.Added)}, asJSON{notNil(v.Changed)}, asJSON{notNil(v.Removed)}, v.AddedN, v.ChangedN, v.RemovedN, v.Files, v.FilesChanged, asJSON{notNil(v.FilesRemoved)}, v.Opened, v.Retired)
	return err
}

func (t *tx) MarkDetections(ctx context.Context, version int64, all, changed []string) error {
	if _, err := t.exec(ctx, "INSERT INTO detection_versions (detection_id, first, changed) SELECT value, ?, 0 FROM json_each(?) WHERE true ON CONFLICT DO NOTHING", version, asJSON{notNil(all)}); err != nil {
		return err
	}
	_, err := t.exec(ctx, "UPDATE detection_versions SET changed = ? WHERE detection_id IN (SELECT value FROM json_each(?)) AND first < ? AND changed < ?", version, asJSON{notNil(changed)}, version, version)
	return err
}

func (t *tx) DetectionVersions(ctx context.Context, detectionID string) (first, changed *core.ContentMark, err error) {
	marks, err := all(ctx, t, func(row scanner) (x struct {
		core.ContentMark
		first bool
	}, err error) {
		return x, row.Scan(&x.Version, at{&x.At}, &x.first)
	}, "SELECT v.version, v.activated_at, v.version = d.first FROM detection_versions d JOIN content_versions v ON v.version IN (d.first, d.changed) WHERE d.detection_id = ?", detectionID)
	for _, m := range marks {
		if m.first {
			first = &m.ContentMark
		} else {
			changed = &m.ContentMark
		}
	}
	return first, changed, err
}

// contentOfDays returns the content that opened findings on each of the days,
// by the scans of that day. A day on which more than one version did it has
// none, because nobody can say which one found how much.
func (t *tx) contentOfDays(ctx context.Context, days []int64) (map[int64]int64, error) {
	out := map[int64]int64{}
	if len(days) == 0 {
		return out, nil
	}
	const dayMS = 86_400_000
	type period struct{ version, from, to int64 }
	scans, err := all(ctx, t, func(row scanner) (p period, err error) { return p, row.Scan(&p.version, &p.from, &p.to) },
		`SELECT s.content_version, s.started_at / 86400000, max(CASE s.finished_at WHEN 0 THEN s.started_at + 86400000 ELSE s.finished_at END) / 86400000
		FROM scans s JOIN content_versions v ON v.version = s.content_version
		WHERE v.opened > 0 AND s.kind = 'scan' AND s.started_at > 0 AND s.started_at < ? AND (s.finished_at = 0 OR s.finished_at >= ?) GROUP BY 1, 2`, (slices.Max(days)+1)*dayMS, slices.Min(days)*dayMS)
	if err != nil {
		return nil, err
	}
	for _, day := range days {
		for _, s := range scans {
			switch {
			case day < s.from || day > s.to:
			case out[day] == 0:
				out[day] = s.version
			case out[day] != s.version:
				out[day] = -1
			}
		}
		out[day] = max(out[day], 0)
	}
	return out, nil
}

func (t *tx) CountContentEffect(ctx context.Context, version int64, opened, retired int) error {
	_, err := t.exec(ctx, "UPDATE content_versions SET opened = opened + ?, retired = retired + ? WHERE version = ?", opened, retired, version)
	return err
}

// systemOf is the system of a machine m, as the version data names it, or as
// the machine calls itself before a scan has compared anything. The column is empty for a
// machine that version 1 has scanned last.
const systemOf = "coalesce(nullif(nullif(m.version_json, '') ->> 'platform', ''), m.os)"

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
	// A finding under an exception is not open for a reader. The table counts it, and
	// few are covered.
	return t.namedNumbers(ctx, `SELECT d.id, n.n - coalesce(c.n, 0) FROM (SELECT detection, sum(n) AS n FROM open_by_detection GROUP BY detection) n
		JOIN detections d ON d.seq = n.detection LEFT JOIN (`+coveredBy("detection")+`) c ON c.of = n.detection WHERE n.n > coalesce(c.n, 0)`, ms(t.now))
}

// coveredBy counts the open findings under an exception that is in force, by a column of
// findings.
func coveredBy(column string) string {
	return "SELECT " + column + " AS of, count(*) AS n FROM findings INDEXED BY findings_open_covered WHERE state = 'open' AND accepted_until > 0 AND accepted_until > ? GROUP BY " + column
}

func (t *tx) OpenBySystem(ctx context.Context, detectionID string) (map[string]int, error) {
	return t.namedNumbers(ctx, "SELECT "+systemOf+` AS system, count(*) FROM findings f INDEXED BY findings_open_detection JOIN machines m ON m.seq = f.machine
		WHERE f.detection = (SELECT seq FROM detections WHERE id = ?) AND f.state = 'open' AND f.accepted_until <= ? GROUP BY system`, detectionID, ms(t.now))
}

func (t *tx) MachinesWithEach(ctx context.Context, of map[string][]int, n int) ([]int, error) {
	out := make([]int, n)
	if len(of) == 0 {
		return out, nil
	}
	// Each open finding of these detections is read once, out of the index.
	_, err := all(ctx, t, func(row scanner) (x struct{}, err error) {
		var i, machines int
		if err = row.Scan(&i, &machines); err == nil {
			out[i] = machines
		}
		return x, err
	}, `WITH some(detection, place) AS MATERIALIZED (SELECT d.seq, p.value FROM json_each(?) o JOIN detections d ON d.id = o.key, json_each(o.value) p)
		SELECT s.place, count(DISTINCT f.machine) FROM some s CROSS JOIN findings f INDEXED BY findings_open_detection ON f.detection = s.detection WHERE f.state = 'open' GROUP BY s.place`, asJSON{of})
	return out, err
}

func (t *tx) MachinesWith(ctx context.Context, f func(string) bool) (int, error) {
	if f == nil {
		var n int
		return n, t.db.QueryRowContext(ctx, "SELECT count(DISTINCT machine) FROM open_by_machine").Scan(&n)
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
	rows, err := t.db.QueryContext(ctx, "SELECT detection FROM findings INDEXED BY findings_open_machine WHERE machine = ? AND state = 'open'", machine)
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
