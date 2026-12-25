package store

import (
	"context"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

func (t *tx) SpansOf(ctx context.Context, findingID string) ([]core.FindingSpan, error) {
	return all(ctx, t, func(row scanner) (core.FindingSpan, error) {
		var from, to string
		s, err := scanSpan(prefixed{row, []any{orEmpty{&from}, orEmpty{&to}}})
		s.FindingID, s.StartScan, s.EndScan = findingID, from, to
		return s.FindingSpan, err
	}, "SELECT (SELECT id FROM scans WHERE seq = start_scan), (SELECT id FROM scans WHERE seq = end_scan), "+spanColumns+
		" FROM finding_spans WHERE finding = (SELECT seq FROM findings WHERE id = ?) ORDER BY start_at", findingID)
}

// scopeConds limits a column with machine numbers to a scope.
func scopeConds(c *conds, column string, s core.Scope) {
	if s.All() {
		return
	}
	var parts []string
	var args []any
	for _, x := range []struct {
		values []string
		query  string
	}{{s.Machines, machinesByID}, {s.Tags, machinesByTag}, {s.Owners, machinesByOwner}} {
		if len(x.values) > 0 {
			parts, args = append(parts, x.query), append(args, asJSON{x.values})
		}
	}
	c.add(column+" IN ("+strings.Join(parts, " UNION ")+")", args...)
}

// spanConds is a filter as conditions on p.
func spanConds(f core.SpanFilter) conds {
	var c conds
	if fs := facetsOf(f.Verdicts, f.Priorities, f.KEV, nil); fs != nil {
		c.add("p.facet IN " + facetList(fs))
	}
	scopeConds(&c, "p.machine", f.Scope)
	return c
}

// dayNumber counts days since 1970, as start_day and end_day do.
func dayNumber(d core.Day) int64 { return dayOf(d.Time().UnixMilli()) }

func dayOf(millis int64) int64 { return millis / 86400000 }

func dayOfNumber(n int64) core.Day { return core.DayOf(time.Unix(n*86400, 0)) }

// lastDay is end_day of a span that lasts.
const lastDay = forever / 86400000

// Trend counts what lasts now and goes back day by day: it takes away what
// began on a day and adds what ended on it. So it reads the open spans and
// those of the period, and not the whole history. Each of the two indexes is
// in the order of the groups, so nothing is sorted.
func (t *tx) Trend(ctx context.Context, f core.SpanFilter, from, to core.Day, fresh int) ([]core.TrendPoint, error) {
	first, last := dayNumber(from), dayNumber(to)
	if from.Time().IsZero() || to.Time().IsZero() || last < first || last-first >= core.MaxTrendDays {
		return nil, core.Invalidf("from", "Choose a period of 1 to %d days.", core.MaxTrendDays)
	}
	out := make([]core.TrendPoint, last-first+1)
	for i := range out {
		out[i] = core.TrendPoint{Day: dayOfNumber(first + int64(i)), Open: map[model.Level]int{}, Opened: map[core.Cause]int{}}
	}
	type group struct {
		day   int64
		facet facet
		what  int // begins or closing
		n     int
	}
	c := spanConds(f)
	// Both indexes begin with the day and the facet. A filter for facets finds
	// its rows directly on each day when the days are listed. Without one, a
	// range of days is quicker.
	some := facetsOf(f.Verdicts, f.Priorities, f.KEV, nil) != nil
	read := func(day, what, index string, first, last int64) ([]group, error) {
		where := conds{}
		with, from, args := "", "finding_spans p INDEXED BY "+index, []any(nil)
		if some {
			with, from, args = "WITH RECURSIVE days(day) AS (SELECT ? UNION ALL SELECT day + 1 FROM days WHERE day < ?) ", "days d CROSS JOIN "+from, []any{first, max(first, last)}
			where.add("p." + day + " = d.day")
		} else {
			where.add("p."+day+" BETWEEN ? AND ?", first, max(first, last))
		}
		where.join(c)
		return all(ctx, t, func(row scanner) (g group, err error) { return g, row.Scan(&g.day, &g.facet, &g.what, &g.n) },
			with+"SELECT p."+day+", p.facet, p."+what+", count(*) FROM "+from+where.where()+" GROUP BY p."+day+", p.facet, p."+what, append(args, where.args...)...)
	}
	var lastBegin, lastEnd int64
	if err := t.db.QueryRowContext(ctx, `SELECT coalesce((SELECT max(start_day) FROM finding_spans INDEXED BY finding_spans_start), 0),
		coalesce((SELECT max(end_day) FROM finding_spans INDEXED BY finding_spans_end WHERE end_day < ?), 0)`, int64(lastDay)).Scan(&lastBegin, &lastEnd); err != nil {
		return nil, err
	}
	lasting, err := read("end_day", "closing", "finding_spans_end", lastDay, lastDay)
	if err != nil {
		return nil, err
	}
	began, err := read("start_day", "begins", "finding_spans_start", first, lastBegin)
	if err != nil {
		return nil, err
	}
	ended, err := read("end_day", "closing", "finding_spans_end", first, lastEnd)
	if err != nil {
		return nil, err
	}

	// state is the number of open findings at the end of a day, by priority.
	type state struct {
		open          [6]int
		accepted, kev int
	}
	count := func(s *state, g group, sign int) {
		switch n := sign * g.n; {
		case g.facet.flag():
			s.accepted += n
		default:
			s.open[g.facet.rank()] += n
			if g.facet.kev() {
				s.kev += n
			}
		}
	}
	var now state
	for _, g := range lasting {
		count(&now, g, 1)
	}
	// undo takes one day back. The days after the period go first.
	undo := map[int64]*state{}
	newest := last
	back := func(g group, sign int) {
		if undo[g.day] == nil {
			undo[g.day] = &state{}
		}
		count(undo[g.day], g, sign)
		newest = max(newest, g.day)
	}
	for _, g := range began {
		back(g, -1)
		if cause, again, starts := beginsAs(g.what); starts && g.day <= last {
			p := &out[g.day-first]
			p.Opened[cause] += g.n
			if again {
				p.Reopened += g.n
			}
		}
	}
	for _, g := range ended {
		back(g, 1)
		if g.day <= last {
			switch p := &out[g.day-first]; g.what {
			case 1:
				p.Fixed += g.n
			case 2:
				p.ClosedOther += g.n
			}
		}
	}
	for day := newest; day >= first; day-- {
		if day <= last {
			p := &out[day-first]
			for rank, n := range now.open {
				if n != 0 {
					p.Open[levelOfRank(rank)] = n
				}
			}
			p.Accepted, p.KEV = now.accepted, now.kev
		}
		if u := undo[day]; u != nil {
			for rank := range now.open {
				now.open[rank] += u.open[rank]
			}
			now.accepted += u.accepted
			now.kev += u.kev
		}
	}
	return out, t.trendMachines(ctx, f.Scope, first, last, int64(max(fresh, 1)), out)
}

// trendMachines fills the machines of each day and how many of them had a
// good scan shortly before its end.
func (t *tx) trendMachines(ctx context.Context, scope core.Scope, first, last, fresh int64, out []core.TrendPoint) error {
	type machine struct {
		created, gone int64
		scans         string
	}
	var c conds
	scopeConds(&c, "m.seq", scope)
	rows, err := all(ctx, t, func(row scanner) (m machine, err error) {
		return m, row.Scan(&m.created, &m.gone, orEmpty{&m.scans})
	}, `SELECT m.created_at / 86400000, coalesce(min(nullif(m.removed_at, 0), nullif(m.disabled_at, 0)), nullif(m.removed_at, 0), nullif(m.disabled_at, 0), 253402300799999) / 86400000,
		(SELECT group_concat(DISTINCT s.finished_at / 86400000) FROM scan_targets s INDEXED BY scan_targets_good
			WHERE s.machine_id = m.id AND s.state = 'completed' AND s.kind = 'scan' AND s.finished_at >= ? AND s.finished_at < ?)
		FROM machines m`+c.where(), append([]any{(first - fresh + 1) * 86400000, (last + 1) * 86400000}, c.args...)...)
	if err != nil {
		return err
	}
	checked := make([]bool, len(out))
	for _, m := range rows {
		clear(checked)
		for _, s := range strings.Split(m.scans, ",") {
			day, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				continue // no scan in the period
			}
			for d := max(day, first); d < day+fresh && d <= last; d++ {
				checked[d-first] = true
			}
		}
		for d := max(m.created, first); d <= last && d < m.gone; d++ {
			out[d-first].Machines++
			if checked[d-first] {
				out[d-first].Checked++
			}
		}
	}
	return nil
}

const episodeColumns = `f.id, m.id, m.name, (SELECT id FROM detections WHERE seq = f.detection), p.episode, p.episode_at, p.cause, p.end_at, p.end_reason, (SELECT id FROM scans WHERE seq = p.end_scan),
	p.verdict, p.priority_rank, p.kev, p.accepted`

func scanEpisode(row scanner) (core.Episode, error) {
	var e core.Episode
	var rank int
	err := row.Scan(&e.FindingID, &e.Machine.ID, &e.Machine.Name, &e.DetectionID, &e.Episode, at{&e.StartAt}, &e.StartCause, spanEnd{&e.EndAt}, &e.EndReason, orEmpty{&e.EndScan},
		&e.Verdict, &rank, &e.KEV, &e.Accepted)
	e.Priority = levelOfRank(rank)
	if e.EndReason == core.SpanChanged {
		// The episode went on after the moment that was asked for.
		e.EndAt, e.EndReason, e.EndScan = time.Time{}, "", ""
	}
	return e, err
}

func (t *tx) Episodes(ctx context.Context, f core.EpisodeFilter, page core.Page) (core.List[core.Episode], error) {
	p := paged[core.Episode]{
		columns: episodeColumns, name: "end", keys: []string{"p.end_at", "p.seq"}, desc: true, scan: scanEpisode,
	}
	const joined = " JOIN findings f ON f.seq = p.finding JOIN machines m ON m.seq = p.machine"
	closed := !f.EndedFrom.IsZero() || !f.EndedTo.IsZero()
	switch {
	case closed && !f.OpenAt.IsZero():
		return core.List[core.Episode]{}, core.Invalidf("open_at", "Ask for closed episodes or for those that were open at a moment, not for both.")
	case closed:
		p.from = "finding_spans p INDEXED BY finding_spans_closed" + joined
		p.where.add("p.closing > 0")
		if !f.EndedFrom.IsZero() {
			p.where.add("p.end_at >= ?", ms(f.EndedFrom))
		}
		if !f.EndedTo.IsZero() {
			p.where.add("p.end_at < ?", ms(f.EndedTo))
		}
	case !f.OpenAt.IsZero():
		p.from = "finding_spans p" + joined
		p.where.add("p.start_at <= ? AND p.end_at > ?", ms(f.OpenAt), ms(f.OpenAt))
	default:
		p.from = "finding_spans p" + joined
		p.where.add("(p.closing > 0 OR p.end_at = 253402300799999)")
	}
	p.where.join(spanConds(f.SpanFilter))
	out, err := p.page(ctx, t, page)
	return out, err
}
