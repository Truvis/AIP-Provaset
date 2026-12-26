package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The logs of scans and the facts behind them. The lines are three gzip files in
// one row, one for each level, because each is kept for a time of its own.

const logColumns = `r.id, r.kind, r.scan_id, coalesce(r.position, 0), r.machine_id, coalesce(m.name, ''), r.object_name, r.object_id, coalesce(m.owner, ''), coalesce(m.os, ''),
	r.level, r.result, r.cause, r.what, r.problems, r.unclear, r.lines, r.dropped, r.stages_json, r.engine, r.content_version, r.started_at, r.took_ms,
	r.detail IS NOT NULL, r.extra IS NOT NULL, r.facts IS NOT NULL, ` + logStays

const logTables = "run_logs r LEFT JOIN machines m ON m.id = r.machine_id"

// logStays is true for a log that no time ends: the newest one of its kind that has
// read the machine, and the newest one that has not.
const logStays = `r.machine_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM run_logs n WHERE n.machine_id = r.machine_id AND n.started_at > r.started_at
	AND (n.kind = 'access') = (r.kind = 'access') AND (n.result IN ('read', 'part')) = (r.result IN ('read', 'part')))`

func scanLog(row scanner) (core.RunLog, error) {
	var r core.RunLog
	var normal, everything bool
	err := row.Scan(&r.ID, &r.Kind, orEmpty{&r.ScanID}, &r.Position, orEmpty{&r.Machine.ID}, &r.Machine.Name, &r.Name, &r.ObjectID, &r.Owner, &r.System,
		&r.Level, &r.Result, &r.Cause, &r.What, &r.Problems, &r.Unclear, &r.Lines, &r.Dropped, fromJSON{&r.Stages}, &r.Engine, &r.ContentVersion, at{&r.StartedAt}, &r.TookMS,
		&normal, &everything, &r.Facts, &r.Stays)
	if err != nil {
		return r, err
	}
	if r.Stages == nil {
		r.Stages = []core.LogStage{}
	}
	if r.Detail = normal || everything; r.Detail && !r.Stays {
		r.DetailUntil = r.StartedAt.Add(core.KeepLogDetail)
		if !normal {
			r.DetailUntil = r.StartedAt.Add(core.KeepLogExtra)
		}
	}
	return r, nil
}

// logConds are the conditions of a filter, but for Query.
func logConds(f core.LogFilter, now time.Time) conds {
	var c conds
	c.add("(r.machine_id IS NULL OR r.machine_id NOT IN (SELECT id FROM machines WHERE removed_at != 0))")
	in(&c, "r.kind", f.Kinds)
	in(&c, "r.result", f.Results)
	in(&c, "r.cause", f.Causes)
	in(&c, "r.level", f.Levels)
	if f.MachineID != "" {
		c.add("r.machine_id = ?", f.MachineID)
	}
	if f.ScanID != "" {
		c.add("r.scan_id = ?", f.ScanID)
	}
	if f.Owner != nil {
		c.add("m.owner = ?", *f.Owner)
	}
	if f.Tag != "" {
		c.add("m.seq IN (SELECT machine FROM machine_tags WHERE tag = ?)", f.Tag)
	}
	if f.Detection != "" {
		c.add("r.seq IN (SELECT run FROM run_detections WHERE detection = ? AND state >= ?)", f.Detection, detectionState(false, f.NoResult))
	}
	if f.Same != "" {
		run, n, _ := core.ParseLineRef(f.Same) // one that nobody can read finds nothing
		c.add("r.seq IN (SELECT p.run FROM run_problems p WHERE p.same = (SELECT q.same FROM run_problems q JOIN run_logs o ON o.seq = q.run WHERE o.id = ? AND q.n = ?))", run, n)
	}
	if f.SameDigest != "" {
		c.add("r.seq IN (SELECT run FROM run_problems WHERE same = ?)", f.SameDigest)
	}
	if f.SlowerThan > 0 {
		c.add("r.took_ms > ?", int64(f.SlowerThan)*1000)
	}
	if f.Days > 0 {
		c.add("r.started_at >= ?", ms(now.AddDate(0, 0, -f.Days)))
	}
	if day := f.On.Time(); f.On != "" {
		c.add("r.started_at >= ? AND r.started_at < ?", ms(day), ms(day.AddDate(0, 0, 1)))
	}
	if f.Problems {
		c.add("r.problems + r.unclear > 0")
	}
	if f.Last {
		// An access check is a run of its own: it finds nothing.
		c.add(`(r.machine_id IS NULL OR NOT EXISTS (SELECT 1 FROM run_logs n WHERE n.machine_id = r.machine_id AND n.started_at > r.started_at AND (n.kind = 'access') = (r.kind = 'access')))`)
	}
	if f.LastGood {
		const good = "result IN ('read', 'part')"
		c.add("r." + good + " AND NOT EXISTS (SELECT 1 FROM run_logs n WHERE n.machine_id = r.machine_id AND n.started_at > r.started_at AND n." + good + " AND (n.kind = 'access') = (r.kind = 'access'))")
	}
	return c
}

func logList(f core.LogFilter, now time.Time) paged[core.RunLog] {
	return paged[core.RunLog]{columns: logColumns, from: logTables, where: logConds(f, now), name: "started", keys: []string{"r.started_at", "r.id"}, desc: true, scan: scanLog}
}

func (t *tx) RunLogs(ctx context.Context, f core.LogFilter, page core.Page) (core.List[core.RunLog], error) {
	p := logList(f, t.now)
	if f.Detection != "" {
		// The newest runs of a detection that stands in many of them are found on the
		// way through the list. Of one with few runs these are looked up.
		const many = 500
		var some int
		if err := t.db.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM run_detections WHERE detection = ? LIMIT ?)", f.Detection, many).Scan(&some); err != nil {
			return core.List[core.RunLog]{}, err
		}
		if some == many {
			rest := f
			rest.Detection = ""
			p.where = logConds(rest, t.now)
			p.where.add("EXISTS (SELECT 1 FROM run_detections d WHERE d.detection = ? AND d.run = r.seq AND d.state >= ?)", f.Detection, detectionState(false, f.NoResult))
		}
	}
	if f.Query != "" {
		like := contains(f.Query)
		p.where.add(`(r.object_name LIKE ? ESCAPE '\' OR m.name LIKE ? ESCAPE '\')`, like, like)
	}
	return p.page(ctx, t, page)
}

// logText is a log with its packed lines, for a search.
type logText struct {
	core.RunLog
	parts [3][]byte
}

func (t *tx) RunLogsWith(ctx context.Context, f core.LogFilter, page core.Page, most int) (core.List[core.RunLog], int, error) {
	out := core.List[core.RunLog]{Items: []core.RunLog{}}
	list := logList(f, t.now)
	p := paged[logText]{columns: list.columns + ", r.steps, r.detail, r.extra", from: list.from, where: list.where, name: list.name, keys: list.keys, desc: true,
		scan: func(row scanner) (x logText, err error) {
			x.RunLog, err = scanLog(rest{row, []any{&x.parts[0], &x.parts[1], &x.parts[2]}})
			return x, err
		}}
	want, opened := []byte(strings.ToLower(f.Query)), 0
	// One at a time costs a query for each. A batch can overshoot the page, and the
	// next page then begins behind the last one that was taken.
	const batch = 50
	for opened < most {
		if err := ctx.Err(); err != nil {
			return out, opened, err
		}
		from := page.Cursor
		some, err := p.page(ctx, t, core.Page{Cursor: from, Limit: min(batch, most-opened)})
		if err != nil {
			return out, opened, err
		}
		for _, x := range some.Items {
			opened++
			hit := strings.Contains(strings.ToLower(x.Name+"\n"+x.Machine.Name), string(want))
			for _, packed := range x.parts {
				if hit || len(packed) == 0 {
					continue
				}
				data, err := unpack(packed)
				if err != nil {
					return out, opened, err
				}
				hit = bytes.Contains(bytes.ToLower(data), want)
			}
			if hit {
				out.Items = append(out.Items, x.RunLog)
			}
			page.Cursor = encodeCursor(cursor{list.name + "-", []any{ms(x.StartedAt), x.ID}})
			if len(out.Items) == page.Size() {
				out.Next = page.Cursor
				return out, opened, nil
			}
		}
		if some.Next == "" {
			return out, opened, nil
		}
		out.Next = page.Cursor
	}
	return out, opened, nil
}

// rest adds destinations behind those of a row.
type rest struct {
	row  scanner
	more []any
}

func (r rest) Scan(dest ...any) error { return r.row.Scan(append(dest, r.more...)...) }

func (t *tx) RunLog(ctx context.Context, id string) (core.RunLog, error) {
	r, err := scanLog(t.db.QueryRowContext(ctx, "SELECT "+logColumns+" FROM "+logTables+" WHERE r.id = ?", id))
	return r, missing(err, "log")
}

func (t *tx) RunLogOf(ctx context.Context, scanID string, position int) (core.RunLog, error) {
	r, err := scanLog(t.db.QueryRowContext(ctx, "SELECT "+logColumns+" FROM "+logTables+" WHERE r.scan_id = ? AND r.position = ?", scanID, position))
	return r, missing(err, "log")
}

func (t *tx) RunLogLines(ctx context.Context, id string, level core.LogLevel) ([]model.TraceEvent, error) {
	var parts [3][]byte
	if err := t.db.QueryRowContext(ctx, "SELECT steps, detail, extra FROM run_logs WHERE id = ?", id).Scan(&parts[0], &parts[1], &parts[2]); err != nil {
		return nil, missing(err, "log")
	}
	out := []model.TraceEvent{}
	for i, packed := range parts {
		if len(packed) == 0 || i > slices.Index(core.LogLevels(), level) {
			continue
		}
		data, err := unpack(packed)
		if err != nil {
			return nil, err
		}
		for line := range bytes.Lines(data) {
			var e model.TraceEvent
			if err := json.Unmarshal(line, &e); err != nil {
				return nil, fmt.Errorf("a stored log is damaged: %w", err)
			}
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b model.TraceEvent) int { return a.N - b.N })
	return out, nil
}

func (t *tx) LogNumbers(ctx context.Context, f core.LogFilter, by string, most int) ([]core.LogNumber, error) {
	c := logConds(f, t.now)
	if f.Query != "" {
		like := contains(f.Query)
		c.add(`(r.object_name LIKE ? ESCAPE '\' OR m.name LIKE ? ESCAPE '\')`, like, like)
	}
	from, key, name, problems, slowest := logTables, "", "''", "sum(r.problems + r.unclear > 0)", "max(r.took_ms)"
	order := "bad DESC, n DESC, k"
	switch by {
	case "":
		key = "r.kind" // the index of the numbers begins with it. They are added up below
	case "kind", "result", "cause":
		key = "r." + by
	case "machine":
		key, name = "coalesce(r.machine_id, '')", "max(coalesce(m.name, r.object_name))"
	case "scan":
		key, order = "coalesce(r.scan_id, '')", "max(r.started_at) DESC, k"
	case "detection":
		// The other way round: the rows of the detections are read once, in their order,
		// and each asks only whether its run is one of the filter.
		c.parts = []string{"p.run IN (SELECT r.seq FROM " + from + c.where() + ")"}
		from, key, problems, slowest = "run_detections p", "p.detection", "count(*)", "0"
	default:
		return nil, fmt.Errorf("logs have no value %q", by)
	}
	if by == "" {
		most = 1000
	}
	list, err := all(ctx, t, func(row scanner) (n core.LogNumber, err error) {
		return n, row.Scan(&n.Key, &n.Name, &n.Runs, &n.Problems, &n.SlowestMS)
	},
		"SELECT "+key+" AS k, "+name+", count(*) AS n, "+problems+" AS bad, "+slowest+" FROM "+from+c.where()+" GROUP BY k ORDER BY "+order+" LIMIT ?", append(c.args, most)...)
	if by != "" || len(list) == 0 {
		return list, err
	}
	var sum core.LogNumber
	for _, n := range list {
		sum.Runs, sum.Problems, sum.SlowestMS = sum.Runs+n.Runs, sum.Problems+n.Problems, max(sum.SlowestMS, n.SlowestMS)
	}
	return []core.LogNumber{sum}, err
}

func (t *tx) LogScans(ctx context.Context, f core.LogFilter) ([]core.LogScans, error) {
	c := logConds(f, t.now)
	if f.Query != "" {
		like := contains(f.Query)
		c.add(`(r.object_name LIKE ? ESCAPE '\' OR m.name LIKE ? ESCAPE '\')`, like, like)
	}
	return all(ctx, t, func(row scanner) (s core.LogScans, err error) {
		return s, row.Scan(&s.Kind, &s.Schedule, &s.Trigger, &s.Scans, &s.Runs)
	}, "SELECT r.kind, coalesce(sch.name, ''), ls.trigger, count(DISTINCT ls.seq), count(*) AS n FROM "+logTables+" JOIN scans ls ON ls.id = r.scan_id LEFT JOIN schedules sch ON sch.id = ls.schedule_id"+
		c.where()+" GROUP BY r.kind, sch.id, ls.trigger ORDER BY n DESC, sch.name", c.args...)
}

func (t *tx) LogFacets(ctx context.Context, f core.LogFilter) ([]core.LogFacet, error) {
	f.Kinds, f.Results, f.Causes = nil, nil, nil
	c := logConds(f, t.now)
	if f.Query != "" {
		like := contains(f.Query)
		c.add(`(r.object_name LIKE ? ESCAPE '\' OR m.name LIKE ? ESCAPE '\')`, like, like)
	}
	return all(ctx, t, func(row scanner) (n core.LogFacet, err error) {
		return n, row.Scan(&n.Kind, &n.Result, &n.Cause, &n.Runs, &n.Problems)
	}, "SELECT r.kind, r.result, r.cause, count(*), sum(r.problems + r.unclear > 0) FROM "+logTables+c.where()+" GROUP BY r.kind, r.result, r.cause", c.args...)
}

// detectionState is what a run says about a detection: see run_detections.
func detectionState(unclear, failed bool) int {
	switch {
	case failed:
		return 2
	case unclear:
		return 1
	}
	return 0
}

func (t *tx) GoodRunBefore(ctx context.Context, machineID string, kind core.LogKind, before time.Time) (core.RunLog, bool, error) {
	r, err := scanLog(t.db.QueryRowContext(ctx, "SELECT "+logColumns+" FROM "+logTables+" WHERE r.machine_id = ? AND r.kind = ? AND r.result IN ('read', 'part') AND r.started_at < ? ORDER BY r.started_at DESC LIMIT 1",
		machineID, string(kind), ms(before)))
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

func (t *tx) FactsOf(ctx context.Context, machineIDs []string) (map[string]core.MachineFacts, error) {
	var c conds
	c.add("r.facts IS NOT NULL AND r.kind != 'access' AND r.result IN ('read', 'part')")
	if machineIDs != nil {
		c.add("r.machine_id IN (SELECT value FROM json_each(?))", asJSON{machineIDs})
	}
	// When the last good scan has none, those of an older one are no answer for today.
	c.add("NOT EXISTS (SELECT 1 FROM run_logs n WHERE n.machine_id = r.machine_id AND n.started_at > r.started_at AND n.kind != 'access' AND n.result IN ('read', 'part'))")
	list, err := all(ctx, t, func(row scanner) (f core.MachineFacts, err error) {
		return f, row.Scan(&f.MachineID, &f.RunID, orEmpty{&f.ScanID}, &f.Position, at{&f.At}, &f.ContentVersion, &f.Strict, &f.SHA256)
	}, `SELECT r.machine_id, r.id, r.scan_id, coalesce(r.position, 0), r.started_at, r.content_version, coalesce(s.strict, 0), d.sha256
		FROM run_logs r JOIN facts_documents d ON d.seq = r.facts LEFT JOIN scans s ON s.id = r.scan_id`+c.where(), c.args...)
	out := make(map[string]core.MachineFacts, len(list))
	for _, f := range list {
		out[f.MachineID] = f
	}
	return out, err
}

func (t *tx) FactsDocument(ctx context.Context, sha256 string) ([]byte, error) {
	var packed []byte
	if err := t.db.QueryRowContext(ctx, "SELECT contents FROM facts_documents WHERE sha256 = ?", sha256).Scan(&packed); err != nil {
		return nil, missing(err, "list of facts")
	}
	return unpack(packed)
}

func (t *tx) FactsOfRun(ctx context.Context, runID string) (string, error) {
	var digest string
	err := t.db.QueryRowContext(ctx, "SELECT d.sha256 FROM run_logs r JOIN facts_documents d ON d.seq = r.facts WHERE r.id = ?", runID).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return "", core.NotFoundf("The facts behind this run are not there. They are kept for %d days, and there are none for a machine that was not read, for a web address and for an access check.", int(core.KeepFacts/(24*time.Hour)))
	}
	return digest, err
}

func (t *tx) ContentOfFacts(ctx context.Context) ([]int64, error) {
	return all(ctx, t, func(row scanner) (n int64, err error) { return n, row.Scan(&n) }, "SELECT DISTINCT content_version FROM run_logs WHERE facts IS NOT NULL ORDER BY content_version DESC")
}

// LogWatches leaves out what ends later than anybody can choose: a clock that ran ahead
// began it, and it would write everything down for weeks.
func (t *tx) LogWatches(ctx context.Context, when time.Time) ([]core.LogWatch, error) {
	return all(ctx, t, func(row scanner) (w core.LogWatch, err error) {
		return w, row.Scan(&w.Machine.ID, &w.Machine.Name, at{&w.Until}, fromJSON{&w.By})
	}, "SELECT m.id, m.name, e.until, e.asked_by FROM log_everything e JOIN machines m ON m.id = e.machine_id WHERE e.until > ? AND e.until <= ? AND m.removed_at = 0 ORDER BY m.name, m.id", ms(when), ms(when.Add(core.MaxEverything+core.ClockSlack)))
}

func (t *tx) SetLogWatch(ctx context.Context, w core.LogWatch) error {
	if w.Until.IsZero() {
		_, err := t.exec(ctx, "DELETE FROM log_everything WHERE machine_id = ?", w.Machine.ID)
		return err
	}
	_, err := t.exec(ctx, "INSERT INTO log_everything (machine_id, until, asked_by) VALUES (?, ?, ?) ON CONFLICT (machine_id) DO UPDATE SET until = excluded.until, asked_by = excluded.asked_by", w.Machine.ID, ms(w.Until), actor(w.By))
	if foreign(err) {
		return core.NotFoundf("This machine does not exist, or no longer.")
	}
	return err
}

// packLines writes events as one JSON object in a line. No events are NULL.
func packLines(events []model.TraceEvent) (any, error) {
	if len(events) == 0 {
		return nil, nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for i := range events {
		if err := enc.Encode(&events[i]); err != nil {
			return nil, err
		}
	}
	return pack(b.Bytes())
}

func (t *tx) SaveRunLog(ctx context.Context, r core.RunLogRecord) error {
	var facts any
	if len(r.FactsJSON) > 0 {
		seq, err := t.saveFacts(ctx, r.FactsJSON)
		if err != nil {
			return err
		}
		facts = seq
	}
	var parts [3]any
	for i, events := range [][]model.TraceEvent{r.Steps, r.More, r.Extra} {
		var err error
		if parts[i], err = packLines(events); err != nil {
			return err
		}
	}
	if parts[0] == nil { // a run that never began still has a log
		empty, err := pack(nil)
		if err != nil {
			return err
		}
		parts[0] = empty
	}
	var position any
	if r.ScanID != "" {
		position = r.Position
	}
	name := r.Name
	if name == "" {
		name = r.Machine.Name
	}
	var seq int64
	err := t.db.QueryRowContext(ctx, `INSERT INTO run_logs (id, kind, scan_id, position, machine_id, object_id, object_name, level, result, cause, what, problems, unclear, lines, dropped,
			stages_json, engine, content_version, facts, started_at, took_ms, steps, detail, extra)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING seq`,
		r.ID, string(r.Kind), null(r.ScanID), position, null(r.Machine.ID), r.ObjectID, name, string(r.Level), string(r.Result), r.Cause, r.What, r.Problems, r.Unclear, r.Lines, r.Dropped,
		asJSON{r.Stages}, r.Engine, r.ContentVersion, facts, ms(r.StartedAt), r.TookMS, parts[0], parts[1], parts[2]).Scan(&seq)
	if foreign(err) {
		return core.NotFoundf("The machine or the scan of this log does not exist, or no longer.")
	}
	if err != nil {
		return err
	}
	problems := rows{insert: "INSERT INTO run_problems (run, n, same)", then: " ON CONFLICT DO NOTHING", width: 3}
	states := map[string]int{}
	for _, p := range r.Found {
		if p.Same != "" {
			problems.add(seq, p.N, p.Same)
		}
		if p.Detection != "" {
			states[p.Detection] = max(states[p.Detection], detectionState(p.Unclear, p.Failed))
		}
	}
	detections := rows{insert: "INSERT INTO run_detections (detection, run, state)", width: 3}
	for _, id := range slices.Sorted(maps.Keys(states)) {
		detections.add(id, seq, states[id])
	}
	if err := t.insertRows(ctx, &problems); err != nil {
		return err
	}
	return t.insertRows(ctx, &detections)
}

// saveFacts stores a facts document once.
func (t *tx) saveFacts(ctx context.Context, data []byte) (seq int64, err error) {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	err = t.db.QueryRowContext(ctx, "SELECT seq FROM facts_documents WHERE sha256 = ?", digest).Scan(&seq)
	if err == nil || !errors.Is(err, sql.ErrNoRows) {
		return seq, err
	}
	packed, err := pack(data)
	if err != nil {
		return 0, err
	}
	err = t.db.QueryRowContext(ctx, "INSERT INTO facts_documents (sha256, bytes, contents) VALUES (?, ?, ?) RETURNING seq", digest, len(data), packed).Scan(&seq)
	return seq, err
}

// bound takes the oldest lines and facts of each machine away that has more of them
// than most, in bytes as they are stored. A machine can have other settings and packages
// for every scan, and a scan can come every hour. A document that several runs share
// counts once.
func (t *tx) bound(ctx context.Context, most int64) error {
	const size = `coalesce(length(r.detail), 0) + coalesce(length(r.extra), 0) + CASE WHEN r.facts IS NULL OR EXISTS (SELECT 1 FROM run_logs n WHERE n.machine_id = r.machine_id AND n.facts = r.facts AND n.started_at > r.started_at) THEN 0
		ELSE (SELECT length(contents) FROM facts_documents WHERE seq = r.facts) END`
	const some = "(r.detail IS NOT NULL OR r.extra IS NOT NULL OR r.facts IS NOT NULL)"
	heavy, err := all(ctx, t, func(row scanner) (id string, err error) { return id, row.Scan(&id) },
		"SELECT r.machine_id FROM run_logs r WHERE r.machine_id IS NOT NULL AND "+some+" GROUP BY r.machine_id HAVING sum("+size+") > ?", most)
	if err != nil {
		return err
	}
	for _, id := range heavy {
		over := "seq IN (SELECT seq FROM (SELECT r.seq, sum(" + size + ") OVER (ORDER BY r.started_at DESC, r.seq DESC) AS total FROM run_logs r WHERE r.machine_id = ?1 AND " + some + ") WHERE total > ?2)"
		if _, err := t.exec(ctx, "UPDATE run_logs SET detail = NULL, extra = NULL WHERE "+over+" AND seq NOT IN (SELECT r.seq FROM run_logs r WHERE r.machine_id = ?1 AND "+logStays+")", id, most); err != nil {
			return err
		}
		if _, err := t.exec(ctx, "UPDATE run_logs SET facts = NULL WHERE facts IS NOT NULL AND "+over+` AND EXISTS (SELECT 1 FROM run_logs n
				WHERE n.machine_id = run_logs.machine_id AND n.started_at > run_logs.started_at AND n.facts IS NOT NULL AND n.kind != 'access' AND n.result IN ('read', 'part'))`, id, most); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) PurgeLogs(ctx context.Context, k core.LogKeep) (int, error) {
	const stays = "seq IN (SELECT r.seq FROM run_logs r WHERE " + logStays + ")"
	for _, x := range []struct {
		column string
		before time.Time
	}{{"extra", k.Extra}, {"detail", k.Detail}} {
		if x.before.IsZero() {
			continue
		}
		if _, err := t.exec(ctx, "UPDATE run_logs SET "+x.column+" = NULL WHERE "+x.column+" IS NOT NULL AND started_at < ? AND NOT "+stays, ms(x.before)); err != nil {
			return 0, err
		}
	}
	if !k.Facts.IsZero() {
		// Those of the last good scan stay: "why not" needs them.
		if _, err := t.exec(ctx, `UPDATE run_logs SET facts = NULL WHERE facts IS NOT NULL AND started_at < ? AND EXISTS (SELECT 1 FROM run_logs n
				WHERE n.machine_id = run_logs.machine_id AND n.started_at > run_logs.started_at AND n.facts IS NOT NULL AND n.kind != 'access' AND n.result IN ('read', 'part'))`, ms(k.Facts)); err != nil {
			return 0, err
		}
	}
	if k.MachineBytes > 0 {
		if err := t.bound(ctx, k.MachineBytes); err != nil {
			return 0, err
		}
	}
	gone := 0
	if !k.Detail.IsZero() {
		// Nobody asks what a look for content or a search did a month ago.
		n, err := t.exec(ctx, "DELETE FROM run_logs WHERE machine_id IS NULL AND started_at < ?", ms(k.Detail))
		if err != nil {
			return 0, err
		}
		gone += n
	}
	if !k.Steps.IsZero() {
		n, err := t.exec(ctx, "DELETE FROM run_logs WHERE started_at < ? AND NOT "+stays, ms(k.Steps))
		if err != nil {
			return gone, err
		}
		gone += n
	}
	if _, err := t.exec(ctx, "DELETE FROM facts_documents WHERE seq NOT IN (SELECT facts FROM run_logs WHERE facts IS NOT NULL)"); err != nil {
		return gone, err
	}
	_, err := t.exec(ctx, "DELETE FROM log_everything WHERE until <= ?", ms(t.now))
	return gone, err
}
