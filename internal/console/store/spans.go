package store

import (
	"context"
	"fmt"
	"slices"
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

// dayNumber counts days since 1970, as start_day and end_day do.
func dayNumber(d core.Day) int64 { return dayOf(d.Time().UnixMilli()) }

func dayOf(millis int64) int64 { return millis / 86400000 }

func dayOfNumber(n int64) core.Day { return core.DayOf(time.Unix(n*86400, 0)) }

// lastDay is end_day of a span that lasts.
const lastDay = forever / 86400000

// Trend counts what lasts now and goes back day by day: it takes away what
// began on a day and adds what ended on it. So it reads what is open and the
// period, and not the whole history. The numbers of all machines are in
// span_days, those of some machines are counted from their spans.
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
	// Day, facet and what are one number, because one number to group by is
	// quicker than three. A verdict is a filter here and not a group:
	// facet % 72 is the rest.
	read := func(side int, first, last int64) ([]group, error) {
		var c conds
		from, day, what := "span_days p", "day", "what"
		fs := facetsOf(f.Verdicts, f.Priorities, f.KEV, nil)
		if f.Scope.All() {
			c.add("p.side = ?", side)
			// The facet comes before the day in the key, so all are listed that
			// a span can have. "Reviewed" is not among them.
			reviewed := false
			fs = facetsOf(f.Verdicts, f.Priorities, f.KEV, &reviewed)
		} else {
			day, what = []string{"start_day", "end_day"}[side], []string{"begins", "closing"}[side]
			from = "finding_spans p INDEXED BY finding_spans_" + []string{"start", "end"}[side]
		}
		c.add("p."+day+" BETWEEN ? AND ?", first, last)
		if fs != nil {
			c.add("p.facet IN " + numberList(fs))
		}
		number := "p." + day + " * 7200 + p.facet % 72 * 100 + p." + what
		numbers := map[int64]int{}
		var err error
		if f.Scope.All() {
			// The sum of a row goes into the last eight digits.
			const digits = 100_000_000
			err = t.eachNumber(ctx, func(x int64) { numbers[x/digits] += int(x % digits) },
				fmt.Sprintf("SELECT group_concat((%s) * %d + p.n) FROM %s", number, digits, from)+c.where(), c.args...)
		} else {
			var machines conds
			scopeConds(&machines, "m.seq", f.Scope)
			numbers, err = t.countByMachine(ctx, machines, number, from, "p.machine", c)
		}
		out := make([]group, 0, len(numbers))
		for k, n := range numbers {
			out = append(out, group{k / 7200, facet(k % 7200 / 100), int(k % 100), n})
		}
		return out, err
	}
	lasting, err := read(1, lastDay, lastDay)
	if err != nil {
		return nil, err
	}
	began, err := read(0, first, lastDay)
	if err != nil {
		return nil, err
	}
	ended, err := read(1, first, lastDay-1)
	if err != nil {
		return nil, err
	}

	// state is the number of open findings at the end of a day, by priority.
	type state struct {
		open                  [6]int
		accepted, alarms, kev int
	}
	count := func(s *state, g group, sign int) {
		switch n := sign * g.n; {
		case g.facet.exception() == falseAlarm:
			s.alarms += n
		case g.facet.exception() == acceptedRisk:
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
			p.Accepted, p.FalseAlarms, p.KEV = now.accepted, now.alarms, now.kev
		}
		if u := undo[day]; u != nil {
			for rank := range now.open {
				now.open[rank] += u.open[rank]
			}
			now.accepted += u.accepted
			now.alarms += u.alarms
			now.kev += u.kev
		}
	}
	// The content is named where new detections found something.
	var days []int64
	for i, p := range out {
		if p.Opened[core.CauseContent] > 0 {
			days = append(days, first+int64(i))
		}
	}
	versions, err := t.contentOfDays(ctx, days)
	if err != nil {
		return nil, err
	}
	for day, version := range versions {
		out[day-first].ContentVersion = version
	}
	return out, t.trendMachines(ctx, f.Scope, first, last, int64(max(fresh, 1)), out)
}

// eachNumber calls f for every number of a query that gives texts with
// numbers and commas. A thousand rows come as one text, which is much quicker
// than row by row. To group them in SQL means to sort them, and the driver
// takes a lock for every row that it sorts, which ten readers at once feel.
func (t *tx) eachNumber(ctx context.Context, f func(int64), query string, args ...any) error {
	texts, err := all(ctx, t, func(row scanner) (s string, err error) { return s, row.Scan(orEmpty{&s}) }, query, args...)
	if err != nil {
		return err
	}
	for _, text := range texts {
		for text != "" {
			var x string
			x, text, _ = strings.Cut(text, ",")
			n, err := strconv.ParseInt(x, 10, 64)
			if err != nil {
				return err
			}
			f(n)
		}
	}
	return nil
}

// countByMachine counts how often each number comes up in the rows of some
// machines.
func (t *tx) countByMachine(ctx context.Context, machines conds, number, from, column string, c conds) (map[int64]int, error) {
	out := map[int64]int{}
	return out, t.eachNumber(ctx, func(n int64) { out[n]++ }, "SELECT (SELECT group_concat("+number+") FROM "+from+c.where()+" AND "+column+" = m.seq) FROM machines m"+machines.where(),
		append(slices.Clone(c.args), machines.args...)...)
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
		(SELECT group_concat(s.finished_at / 86400000) FROM scan_targets s INDEXED BY scan_targets_good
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
	p.verdict, p.priority_rank, p.kev, p.accepted != 0, p.origin`

func scanEpisode(row scanner) (core.Episode, error) {
	var e core.Episode
	var rank int
	err := row.Scan(&e.FindingID, &e.Machine.ID, &e.Machine.Name, &e.DetectionID, &e.Episode, at{&e.StartAt}, &e.StartCause, spanEnd{&e.EndAt}, &e.EndReason, orEmpty{&e.EndScan},
		&e.Verdict, &rank, &e.KEV, &e.Accepted, &e.Origin)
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
	if fs := facetsOf(f.Verdicts, f.Priorities, f.KEV, nil); fs != nil {
		p.where.add("p.facet IN " + numberList(fs))
	}
	scopeConds(&p.where, "p.machine", f.Scope)
	out, err := p.page(ctx, t, page)
	return out, err
}

// exposedAs says in SQL whether a snapshot of a finding counts as exposed: it
// is open, under no exception, and not exposed by version alone.
func exposedAs(column string) string {
	return "CASE WHEN " + column + " IS NULL THEN 0 ELSE " + column + "->>'$.state' = 'open' AND coalesce(" + column + "->>'$.accepted', 0) = 0 AND " + column + "->>'$.verdict' = 'exposed' AND coalesce(" + column + "->>'$.origin', '') != 'feed' END"
}

// ExposedMoves reads the events of a period that took a finding into the
// number of exposed ones or out of it. Most events do neither, so the database
// looks and not this program.
func (t *tx) ExposedMoves(ctx context.Context, after, until time.Time) ([]core.ExposedMove, error) {
	return all(ctx, t, func(row scanner) (m core.ExposedMove, err error) {
		var fix string
		err = row.Scan(&m.FindingID, at{&m.Event.At}, &m.Event.Kind, &m.Event.Cause, &m.Event.ContentVersion, &m.Event.Reason, &m.In, &m.Machine.ID, &m.Machine.Name, &m.Package, &fix, at{&m.AcceptedUntil})
		m.Event.FindingID = m.FindingID
		if x, ok := core.FixFromStored(fix); ok && x.Package != "" {
			m.Package = x.Package
		}
		return m, err
	}, `SELECT f.id, e.at, e.kind, e.cause, e.content_version, e.reason, `+exposedAs("ea.snapshot")+`, m.id, m.name, p.name, x.fix, f.accepted_until
		FROM finding_events e JOIN snapshots ea ON ea.seq = e.after LEFT JOIN snapshots eb ON eb.seq = e.before JOIN findings f ON f.seq = e.finding JOIN machines m ON m.seq = f.machine JOIN packages p ON p.seq = f.package JOIN fixes x ON x.seq = f.fix
		WHERE e.at > ? AND e.at <= ? AND e.kind NOT IN ('work', 'not_fixed', 'acceptance_extended') AND `+exposedAs("eb.snapshot")+` != `+exposedAs("ea.snapshot")+`
		ORDER BY e.at, e.seq`, ms(after), ms(until))
}

// GoneFindings reads the last period of findings that ended without a fix.
func (t *tx) GoneFindings(ctx context.Context, since time.Time, limit int) ([]core.GoneFinding, error) {
	return all(ctx, t, func(row scanner) (g core.GoneFinding, err error) {
		g.Finding, err = t.scanFinding(prefixed{row, []any{at{&g.At}, &g.Why}})
		return g, err
	}, "SELECT sp.end_at, sp.end_reason, "+findingColumns+" FROM finding_spans sp INDEXED BY finding_spans_closed JOIN "+strings.Replace(findingFrom, "findings f JOIN", "findings f ON f.seq = sp.finding JOIN", 1)+`
		WHERE sp.closing > 0 AND sp.end_at >= ? AND sp.end_reason IN (?, ?, ?) AND f.state != 'open' AND sp.episode = (SELECT max(episode) FROM finding_spans WHERE finding = sp.finding)
		ORDER BY sp.end_at DESC, sp.seq DESC LIMIT ?`, ms(since), string(core.ResolvedPackageGone), string(core.SpanRetired), string(core.SpanMachineRemoved), limit)
}
