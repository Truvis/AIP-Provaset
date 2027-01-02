package store

import (
	"context"
	"time"

	"provaset/internal/console/core"
)

// nameOfObject names what an item or a watch w is about now. It is NULL for a
// thing that is gone.
const nameOfObject = `CASE kind_of WHEN 'finding' THEN (SELECT d.id || ' on ' || m.name FROM findings f JOIN detections d ON d.seq = f.detection JOIN machines m ON m.seq = f.machine WHERE f.id = object_of)
	WHEN 'task' THEN (SELECT title FROM tasks WHERE id = object_of) WHEN 'machine' THEN (SELECT name FROM machines WHERE id = object_of)
	WHEN 'exception' THEN (SELECT 'Exception for ' || detection_id FROM exceptions WHERE id = object_of) WHEN 'view' THEN (SELECT name FROM saved_filters WHERE id = object_of) ELSE object_of END`

func (t *tx) InboxItems(ctx context.Context, userID string, page core.Page) (core.List[core.InboxItem], error) {
	p := paged[core.InboxItem]{
		columns: "i.id, i.at, i.kind, i.kind_of, i.object_of, " + nameOfObject + ", i.n, i.by_actor, coalesce(c.text, q.text, ''), coalesce(q.about, ''), s.id, i.read_at > 0",
		from: `(SELECT *, on_kind AS kind_of, object AS object_of FROM inbox) i LEFT JOIN comments c ON c.id = i.comment_id LEFT JOIN requests q ON q.id = i.request_id
			LEFT JOIN scans s ON s.seq = i.scan`,
		name: "inbox", keys: []string{"i.seq"}, desc: true,
		scan: func(row scanner) (core.InboxItem, error) {
			var x core.InboxItem
			var about string
			err := row.Scan(&x.ID, at{&x.At}, &x.Kind, &x.On.Kind, &x.On.ID, orEmpty{&x.Name}, &x.N, fromJSON{&x.By}, &x.Text, &about, orEmpty{&x.ScanID}, &x.Read)
			if x.Name == "" {
				x.Name = about
			}
			return x, err
		},
	}
	p.where.add("i.user_id = ?", userID)
	return p.page(ctx, t, page)
}

func (t *tx) CountUnread(ctx context.Context, userID string) (n int, err error) {
	return n, t.db.QueryRowContext(ctx, "SELECT count(*) FROM inbox INDEXED BY inbox_unread WHERE user_id = ? AND read_at = 0", userID).Scan(&n)
}

func (t *tx) AddInbox(ctx context.Context, items []core.InboxItem) error {
	for _, x := range items {
		scan, err := t.scanNumber(ctx, x.ScanID)
		if err != nil {
			return err
		}
		if _, err := t.exec(ctx, `INSERT INTO inbox (id, user_id, at, kind, on_kind, object, by_actor, comment_id, request_id, scan, n, once) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (user_id, once) DO UPDATE SET n = n + excluded.n, at = excluded.at, read_at = 0`,
			x.ID, x.UserID, ms(x.At), string(x.Kind), string(x.On.Kind), x.On.ID, actor(x.By), null(x.CommentID), null(x.RequestID), scan, x.N, null(x.Once)); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) ReadInbox(ctx context.Context, userID string, ids []string, when time.Time) (int, error) {
	if len(ids) == 0 {
		return t.exec(ctx, "UPDATE inbox SET read_at = ? WHERE user_id = ? AND read_at = 0", ms(when), userID)
	}
	return t.exec(ctx, "UPDATE inbox SET read_at = ? WHERE user_id = ? AND read_at = 0 AND id IN (SELECT value FROM json_each(?))", ms(when), userID, asJSON{ids})
}

func (t *tx) PurgeInbox(ctx context.Context, before time.Time) (int, error) {
	return t.exec(ctx, "DELETE FROM inbox WHERE read_at > 0 AND read_at < ?", ms(before))
}

func (t *tx) WatchesOf(ctx context.Context, userID string) ([]core.Watch, error) {
	return all(ctx, t, func(row scanner) (w core.Watch, err error) {
		return w, row.Scan(&w.On.Kind, &w.On.ID, orEmpty{&w.Name}, at{&w.Since}, &w.Auto)
	}, "SELECT kind_of, object_of, "+nameOfObject+" AS name, since, auto FROM (SELECT *, kind AS kind_of, object AS object_of FROM watches WHERE user_id = ?) WHERE name IS NOT NULL ORDER BY since DESC, object_of", userID)
}

func (t *tx) Watching(ctx context.Context, userID string, on core.On) (yes bool, err error) {
	return yes, t.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM watches WHERE user_id = ? AND kind = ? AND object = ?)", userID, string(on.Kind), on.ID).Scan(&yes)
}

func (t *tx) Watchers(ctx context.Context, on core.On) ([]string, error) {
	return all(ctx, t, scanText, "SELECT user_id FROM watches WHERE kind = ? AND object = ? ORDER BY user_id", string(on.Kind), on.ID)
}

// watched leaves the ids that somebody watches.
func (t *tx) watched(ctx context.Context, kind core.ObjectKind, ids []string) ([]string, error) {
	return all(ctx, t, scanText, "SELECT DISTINCT object FROM watches WHERE kind = ? AND object IN (SELECT value FROM json_each(?)) ORDER BY object", string(kind), asJSON{notNil(ids)})
}

func (t *tx) WatchedFlaws(ctx context.Context, ids []string) ([]string, error) {
	return t.watched(ctx, core.OnCVE, ids)
}

func (t *tx) WatchedFindings(ctx context.Context, ids []string) ([]string, error) {
	return t.watched(ctx, core.OnFinding, ids)
}

func (t *tx) WatchedViews(ctx context.Context) ([]core.WatchedView, error) {
	return all(ctx, t, func(row scanner) (v core.WatchedView, err error) {
		v.Filter, err = scanFilter(prefixed{row, []any{&v.UserID, &v.Last}})
		return v, err
	}, "SELECT w.user_id, w.last, f.id, f.name, f.page, f.query, f.user_id, f.created_by, f.created_at, f.shared, f.dashboard FROM watches w JOIN saved_filters f ON f.id = w.object WHERE w.kind = 'view' AND (f.shared = 1 OR f.user_id = w.user_id) ORDER BY w.user_id, f.id")
}

func (t *tx) SetWatchedView(ctx context.Context, userID, filterID string, n int) error {
	return t.change(ctx, "watch", "UPDATE watches SET last = ? WHERE user_id = ? AND kind = 'view' AND object = ?", n, userID, filterID)
}

func (t *tx) SaveWatch(ctx context.Context, userID string, w core.Watch) error {
	_, err := t.exec(ctx, "INSERT INTO watches (user_id, kind, object, since, auto) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET auto = excluded.auto", userID, string(w.On.Kind), w.On.ID, ms(w.Since), w.Auto)
	return err
}

func (t *tx) DeleteWatch(ctx context.Context, userID string, on core.On) error {
	_, err := t.exec(ctx, "DELETE FROM watches WHERE user_id = ? AND kind = ? AND object = ?", userID, string(on.Kind), on.ID)
	return err
}

func (t *tx) LastVisit(ctx context.Context, userID string) (time.Time, error) {
	var before time.Time
	err := t.db.QueryRowContext(ctx, "SELECT before_at FROM user_settings WHERE user_id = ?", userID).Scan(at{&before})
	if isNoRows(err) {
		err = nil
	}
	return before, err
}

func (t *tx) TouchVisit(ctx context.Context, userID string, now time.Time) error {
	// A visit that is still to come was noted by a clock that ran ahead. With it nobody
	// would see news before that day comes.
	_, err := t.exec(ctx, `INSERT INTO user_settings (user_id, seen_at) VALUES (?1, ?2)
		ON CONFLICT (user_id) DO UPDATE SET before_at = CASE WHEN ?2 - seen_at >= ?3 THEN seen_at WHEN before_at > ?4 THEN 0 ELSE before_at END,
			seen_at = CASE WHEN seen_at > ?4 THEN ?2 ELSE max(seen_at, ?2) END`, userID, ms(now), core.VisitGap.Milliseconds(), ms(now.Add(core.ClockSlack)))
	return err
}
