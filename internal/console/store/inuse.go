package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// useNumber is the state as findings.use has it, the most urgent first, so the smallest
// number of a flaw on several machines is its most urgent one.
func useNumber(s model.UseState) int { return len(model.UseStates()) + 1 - s.Rank() }

func stateOfUse(n int) model.UseState {
	if all := model.UseStates(); n >= 1 && n <= len(all) {
		return all[n-1]
	}
	return model.UseNotKnown
}

func usesOf(states []model.UseState) []int {
	out := make([]int, len(states))
	for i, s := range states {
		out[i] = useNumber(s)
	}
	return out
}

// numbersOfAnswers are the answers as findings.answer has them: their places in model.Answers.
func numbersOfAnswers(answers []model.Answer) []int {
	out := make([]int, len(answers))
	for i, a := range answers {
		out[i] = a.Place()
	}
	return out
}

// countsNow is model.Answer.Counts, and levelNow the rank of the priority of a finding: a flaw
// that is attacked and that nobody has rated counts as critical, as in a report.
var (
	countsNow = fmt.Sprintf("(f.answer <= %d)", model.AnswerOnlyIf.Place())
	levelNow  = fmt.Sprintf("CASE WHEN %s AND %s = 0 THEN %d ELSE %[2]s END", kevOfFacet, rankOfFacet, model.LevelCritical.Rank())
)

// onlyUnread says that nobody but detections which no person has read has found anything of the
// update f.fix. Few updates have such a finding at all.
const onlyUnread = `(f.fix IN (SELECT fix FROM findings INDEXED BY findings_open_unread WHERE state = 'open' AND unread = 1)
	AND NOT EXISTS (SELECT 1 FROM findings o INDEXED BY findings_open_fix WHERE o.fix = f.fix AND o.state = 'open' AND o.unread = 0))`

// toDoNumbers are the open findings of a filter by update, use, answer and facet.
func (t *tx) toDoNumbers(ctx context.Context, f core.FindingFilter) (n numbers, quick bool, err error) {
	if n, quick, err = t.openNumbers(ctx, f, byUse, byAnswer, byFix); err == nil && !quick {
		n.from, n.args, err = t.findingRows(ctx, f, "f.fix, f.use, f.answer, f.facet, f.urgency, 1 AS n", "", "findings_open_fix")
	}
	return n, quick, err
}

// FixesToDo has the order of report.SortToFix. With several machines the numbers are those of
// findings.
func (t *tx) FixesToDo(ctx context.Context, f core.FindingFilter, page core.Page) (core.List[core.FixGroup], error) {
	out := core.List[core.FixGroup]{Items: []core.FixGroup{}}
	n, _, err := t.toDoNumbers(ctx, f)
	if err != nil {
		return out, err
	}
	groups, err := paged[int64]{
		columns: "f.fix", from: n.from, fromArgs: n.args, group: "f.fix", name: "to_fix", desc: true,
		keys: []string{
			"max(" + countsNow + ")",
			"max(" + kevOfFacet + " AND " + countsNow + ") AND NOT " + onlyUnread,
			"coalesce(max(" + levelNow + ") FILTER (WHERE " + countsNow + "), max(" + levelNow + "))",
			"NOT " + onlyUnread,
			"max(" + kevOfFacet + " AND " + countsNow + ")",
			"-min(f.answer)",
			"(SELECT fix NOT LIKE '" + string(core.FixNone) + "|%' FROM fixes WHERE seq = f.fix)",
			"coalesce(sum(f.n) FILTER (WHERE " + countsNow + "), 0)",
			"sum(f.n)",
			"-f.fix",
		},
		scan: func(row scanner) (n int64, err error) { return n, row.Scan(&n) },
	}.page(ctx, t, page)
	out.Next = groups.Next
	if err != nil || len(groups.Items) == 0 {
		return out, err
	}
	old, quick, err := t.fixNumbers(ctx, f)
	if err != nil {
		return out, err
	}
	if out.Items, err = t.fixGroups(ctx, f, old, quick, groups.Items); err != nil {
		return out, err
	}
	uses, err := t.fixUses(ctx, f, n, groups.Items)
	for i, seq := range groups.Items {
		out.Items[i].InUse = uses[seq]
	}
	return out, err
}

// fixUses fills in what some groups say about use and about what applies.
func (t *tx) fixUses(ctx context.Context, f core.FindingFilter, n numbers, seqs []int64) (map[int64]*core.FixUse, error) {
	out := map[int64]*core.FixUse{}
	for _, seq := range seqs {
		out[seq] = &core.FixUse{}
	}
	in := " f.fix IN " + numberList(seqs)
	rows := func(read func(row scanner) error, query string, args []any) error {
		_, err := all(ctx, t, func(row scanner) (x struct{}, err error) { return x, read(row) }, query, args...)
		return err
	}
	err := rows(func(row scanner) error {
		var fix int64
		var severity, highest int
		var now, unread bool
		if err := row.Scan(&fix, &now, &severity, &highest, &unread); err != nil {
			return err
		}
		u := out[fix]
		u.Unread, u.Now, u.Severity, u.Highest = unread, now, levelOfRank(severity), levelOfRank(highest)
		return nil
	}, "SELECT f.fix, max("+countsNow+"), coalesce(max("+levelNow+") FILTER (WHERE "+countsNow+"), max("+levelNow+")), max("+levelNow+"), "+onlyUnread+" FROM "+n.from+" WHERE"+in+" GROUP BY f.fix", n.args)
	if err != nil {
		return nil, err
	}

	// Each flaw once, in its most urgent state and with its most urgent answer on any machine.
	flaws, some, err := t.openNumbers(ctx, f, byUse, byAnswer, byFix, byDetection)
	if err != nil {
		return nil, err
	}
	if some {
		flaws.from += " WHERE" + in
	} else if flaws.from, flaws.args, err = t.findingRows(ctx, f, "f.fix, f.detection, f.use, f.answer, f.facet", " AND"+in, "findings_open_fix"); err != nil {
		return nil, err
	}
	each := "SELECT f.fix AS fix, f.detection AS detection, min(f.use) AS use, min(f.answer) AS answer, max(" + kevOfFacet + ") AS kev, max(f.facet / 12 % 6) AS level FROM " + flaws.from + " GROUP BY f.fix, f.detection"
	err = rows(func(row scanner) error {
		var fix int64
		var use, answer, flaws, attacked int
		if err := row.Scan(&fix, &use, &answer, &flaws, &attacked); err != nil {
			return err
		}
		u, s, a := out[fix], stateOfUse(use), model.AnswerAt(answer)
		u.Flaws.Set(s, u.Flaws.Get(s)+flaws)
		u.AttackedUse.Set(s, u.AttackedUse.Get(s)+attacked)
		u.Applies.Set(a, u.Applies.Get(a)+flaws)
		u.AttackedApplies.Set(a, u.AttackedApplies.Get(a)+attacked)
		u.Attacked += attacked
		return nil
	}, "SELECT fix, use, answer, count(*), sum(kev) FROM ("+each+") GROUP BY fix, use, answer", flaws.args)
	if err != nil {
		return nil, err
	}
	for _, u := range out {
		u.Answer = u.Applies.Answer()
	}
	var attacked []int64
	for seq, u := range out {
		if u.Attacked > 0 {
			attacked = append(attacked, seq)
		}
	}
	if len(attacked) > 0 {
		slices.Sort(attacked)
		err = rows(func(row scanner) error {
			var fix int64
			var id string
			if err := row.Scan(&fix, &id); err != nil {
				return err
			}
			out[fix].AttackedIDs = append(out[fix].AttackedIDs, id)
			return nil
		}, "SELECT fix, id FROM (SELECT x.fix, d.id, row_number() OVER (PARTITION BY x.fix ORDER BY x.answer, x.level DESC, d.id) AS place FROM ("+each+") x JOIN detections d ON d.seq = x.detection WHERE x.kev = 1) WHERE place <= "+
			fmt.Sprint(model.MaxNamedFlaws)+" ORDER BY fix, place", flaws.args)
		if err != nil {
			return nil, err
		}
	}

	// On how many machines something counts.
	machines, some, err := t.openNumbers(ctx, f, byAnswer, byFix, byMachine)
	if err != nil {
		return nil, err
	}
	if !some {
		if machines.from, machines.args, err = t.findingRows(ctx, f, "f.fix, f.machine, f.answer, f.facet", " AND"+in, "findings_open_fix"); err != nil {
			return nil, err
		}
	}
	err = rows(func(row scanner) error {
		var fix int64
		var n int
		if err := row.Scan(&fix, &n); err != nil {
			return err
		}
		out[fix].Machines = n
		return nil
	}, "SELECT f.fix, count(DISTINCT f.machine) FROM "+machines.from+" WHERE"+in+" AND "+countsNow+" GROUP BY f.fix", machines.args)
	if err != nil {
		return nil, err
	}
	return out, t.fixSince(ctx, f, seqs, out)
}

// fixSince finds the first open finding of each group. The index has them in this order, so
// the usual list takes one look for each group.
func (t *tx) fixSince(ctx context.Context, f core.FindingFilter, seqs []int64, out map[int64]*core.FixUse) error {
	take := func(query string, args []any) error {
		_, err := all(ctx, t, func(row scanner) (x struct{}, err error) {
			var fix, at int64
			if err := row.Scan(&fix, &at); err != nil {
				return x, err
			}
			if u := out[fix]; u != nil && (u.Since.IsZero() || at < u.Since.UnixMilli()) {
				u.Since = time.UnixMilli(at).UTC()
			}
			return x, nil
		}, query, args...)
		return err
	}
	places := f
	places.States, places.Verdicts, places.Exceptions = nil, nil, nil
	if !emptyFilter(places) {
		from, args, err := t.findingRows(ctx, f, "f.fix, f.opened_at", " AND f.fix IN "+numberList(seqs), "findings_open_fix")
		if err != nil {
			return err
		}
		return take("SELECT f.fix, min(f.opened_at) FROM "+from+" GROUP BY f.fix", args)
	}
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return err
	}
	for _, p := range parts {
		if p.closed || p.empty {
			continue
		}
		// One look for each group, and the lists of the condition are read once for all of them.
		query := "SELECT x.value, (SELECT f.opened_at FROM findings f INDEXED BY findings_open_fix_opened" + p.where.where() + " AND f.fix = x.value ORDER BY f.opened_at LIMIT 1) AS first FROM json_each(?) x WHERE first IS NOT NULL"
		if err := take(query, append(slices.Clone(p.where.args), asJSON{seqs})); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) CountToDo(ctx context.Context, f core.FindingFilter) (core.ToFixCounts, error) {
	var out core.ToFixCounts
	decided := core.ToDoFilter(f)
	n, _, err := t.toDoNumbers(ctx, decided)
	if err != nil {
		return out, err
	}
	if err := t.db.QueryRowContext(ctx, "SELECT count(*), coalesce(sum(now), 0), coalesce(sum((SELECT x.fix LIKE '"+string(core.FixNone)+"|%' FROM fixes x WHERE x.seq = g.fix)), 0) FROM (SELECT f.fix AS fix, max("+countsNow+") AS now FROM "+n.from+" GROUP BY f.fix) g", n.args...).
		Scan(&out.Things, &out.Now, &out.NoUpdate); err != nil {
		return out, err
	}
	_, err = all(ctx, t, func(row scanner) (x struct{}, err error) {
		var use, answer, findings, attacked int
		if err := row.Scan(&use, &answer, &findings, &attacked); err != nil {
			return x, err
		}
		s, a := stateOfUse(use), model.AnswerAt(answer)
		out.Findings.Set(s, out.Findings.Get(s)+findings)
		out.Attacked.Set(s, out.Attacked.Get(s)+attacked)
		out.Applies.Set(a, out.Applies.Get(a)+findings)
		out.AttackedApplies.Set(a, out.AttackedApplies.Get(a)+attacked)
		return x, nil
	}, "SELECT f.use, f.answer, sum(f.n), sum(f.n * ("+kevOfFacet+")) FROM "+n.from+" GROUP BY f.use, f.answer", n.args...)
	if err != nil {
		return out, err
	}
	if rest := (core.FindingFilter{Verdicts: []model.Verdict{model.VerdictVersionUnknown}}); len(f.Verdicts) == 0 {
		f.Verdicts = rest.Verdicts
		total, err := t.TotalFindings(ctx, f, core.MaxTotal)
		out.Undecided = total.N
		return out, err
	}
	return out, nil
}

// SaveUse writes only what is different. Many changes at once, such as those of a first scan,
// are added up once, as SaveFindings does it.
func (t *tx) SaveUse(ctx context.Context, machineID string, uses map[string]core.SeenUse) error {
	machine, err := t.liveMachine(ctx, machineID)
	if err != nil {
		return err
	}
	type stored struct {
		seq        int64
		detection  string
		use        int
		how, part  string
		answer     int
		why, takes string
		unread     int
	}
	list, err := all(ctx, t, func(row scanner) (s stored, err error) {
		return s, row.Scan(&s.seq, &s.detection, &s.use, &s.how, &s.part, &s.answer, &s.why, &s.takes, &s.unread)
	},
		"SELECT f.seq, d.id, f.use, f.use_how, f.use_part, f.answer, f.answer_why, f.answer_takes, f.answer_unread FROM findings f JOIN detections d ON d.seq = f.detection WHERE f.machine = ? AND f.state = 'open'", machine)
	if err != nil {
		return err
	}
	var rows jsonRows
	var seqs []int64
	for _, s := range list {
		want := stored{seq: s.seq, detection: s.detection, use: useNumber(model.UseNotKnown), answer: model.AnswerNotChecked.Place()}
		if u := uses[s.detection].Use; u != nil {
			want.use, want.how, want.part = useNumber(u.StateOf()), string(u.How), u.Part
		}
		if a := uses[s.detection].Applies; a != nil {
			want.answer, want.why, want.takes, want.unread = a.AnswerOf().Place(), a.Why, core.PackTakes(a.Takes), boolean(a.Unread)
		}
		if s != want {
			rows.add(want.seq, want.use, want.how, want.part, want.answer, want.why, want.takes, want.unread)
			seqs = append(seqs, s.seq)
		}
	}
	if len(seqs) == 0 {
		return nil
	}
	bulk := len(seqs) > 50
	count := func(sign string) error {
		for _, x := range openNumbers {
			if !strings.Contains(x.columns, byUse) {
				continue
			}
			if _, err := t.exec(ctx, "INSERT INTO "+x.table+" SELECT "+x.columns+", "+sign+"count(*) FROM findings NOT INDEXED WHERE seq IN (SELECT value FROM json_each(?)) GROUP BY "+x.columns+
				" ON CONFLICT DO UPDATE SET n = n + excluded.n", asJSON{seqs}); err != nil {
				return err
			}
			if _, err := t.exec(ctx, "DELETE FROM "+x.table+" WHERE n = 0"+zeroIn(x.table), machine); err != nil {
				return err
			}
		}
		return nil
	}
	if bulk {
		if err := errors.Join(count("-"), t.bulk(ctx, true)); err != nil {
			return err
		}
	}
	if err := t.updateJSON(ctx, "findings", "use, use_how, use_part, answer, answer_why, answer_takes, answer_unread", 7, &rows, ""); err != nil {
		return err
	}
	if bulk {
		return errors.Join(t.bulk(ctx, false), count(""))
	}
	return nil
}

// zeroIn narrows the search for numbers that became 0. Its value is the machine.
func zeroIn(table string) string {
	if table == "open_use" {
		return " AND machine = ?1"
	}
	return " AND fix IN (SELECT fix FROM open_by_machine_fix WHERE machine = ?1)"
}

func (t *tx) bulk(ctx context.Context, on bool) error {
	_, err := t.exec(ctx, "UPDATE findings_bulk SET active = ?", on)
	return err
}

func (t *tx) ContentsOfMachine(ctx context.Context, machineID string) (*core.MachineContents, error) {
	c, _, err := t.contentsOf(ctx, "machine = (SELECT seq FROM machines WHERE id = ?)", machineID)
	return c, err
}

func (t *tx) GroundsOfMachine(ctx context.Context, machineID string) (g core.Grounds, err error) {
	var packed []byte
	err = t.db.QueryRowContext(ctx, "SELECT at, contents FROM machine_contents WHERE machine = (SELECT seq FROM machines WHERE id = ?)", machineID).Scan(at{&g.At}, &packed)
	if errors.Is(err, sql.ErrNoRows) {
		return core.Grounds{}, nil
	}
	if err != nil {
		return g, err
	}
	data, err := unpack(packed)
	if err != nil {
		return g, err
	}
	var c struct { // nothing else of it is decoded
		Conditions []model.ConditionRead `json:"conditions"`
		Tried      []model.Tried         `json:"tried"`
	}
	err = json.Unmarshal(data, &c)
	g.Conditions, g.Tried = c.Conditions, c.Tried
	return g, err
}

func (t *tx) contentsOf(ctx context.Context, where string, arg any) (c *core.MachineContents, digest string, err error) {
	var packed []byte
	var when time.Time
	var scan string
	err = t.db.QueryRowContext(ctx, "SELECT at, scan, sha256, contents FROM machine_contents WHERE "+where, arg).Scan(at{&when}, &scan, &digest, &packed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	data, err := unpack(packed)
	if err != nil {
		return nil, "", err
	}
	c = &core.MachineContents{}
	err = json.Unmarshal(data, c)
	c.At, c.ScanID = when, scan
	return c, digest, err
}

func (t *tx) SaveContents(ctx context.Context, machineID string, c *core.MachineContents) error {
	machine, err := t.liveMachine(ctx, machineID)
	if err != nil {
		return err
	}
	if c == nil {
		// What was there before says nothing about now.
		_, err := t.exec(ctx, "DELETE FROM machine_contents WHERE machine = ?", machine)
		return err
	}
	bare := *c
	bare.At, bare.ScanID = time.Time{}, ""
	data, err := json.Marshal(bare)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	before, was, err := t.contentsOf(ctx, "machine = ?", machine)
	if err != nil {
		return err
	}
	if was == digest {
		_, err := t.exec(ctx, "UPDATE machine_contents SET at = ?, scan = ? WHERE machine = ?", ms(c.At), c.ScanID, machine)
		return err
	}
	if changes := core.CompareContents(before, c); changes != nil {
		list, err := json.Marshal(changes)
		if err != nil {
			return err
		}
		packed, err := pack(list)
		if err != nil {
			return err
		}
		if _, err := t.exec(ctx, "INSERT INTO machine_contents_changes (machine, at, changes) VALUES (?, ?, ?)", machine, ms(changes.At), packed); err != nil {
			return err
		}
		if _, err := t.exec(ctx, "DELETE FROM machine_contents_changes WHERE machine = ?1 AND seq NOT IN (SELECT seq FROM machine_contents_changes WHERE machine = ?1 ORDER BY seq DESC LIMIT ?2)", machine, core.MaxContentsScans); err != nil {
			return err
		}
	}
	packed, err := pack(data)
	if err != nil {
		return err
	}
	_, err = t.exec(ctx, "INSERT INTO machine_contents (machine, at, scan, sha256, contents) VALUES (?, ?, ?, ?, ?) ON CONFLICT (machine) DO UPDATE SET (at, scan, sha256, contents) = (excluded.at, excluded.scan, excluded.sha256, excluded.contents)",
		machine, ms(c.At), c.ScanID, digest, packed)
	return err
}

func (t *tx) ContentsChanges(ctx context.Context, machineID string, page core.Page) (core.List[core.ContentsChanges], error) {
	p := paged[core.ContentsChanges]{
		columns: "changes", from: "machine_contents_changes", name: "contents_changes", desc: true, keys: []string{"seq"},
		scan: func(row scanner) (c core.ContentsChanges, err error) {
			var packed []byte
			if err := row.Scan(&packed); err != nil {
				return c, err
			}
			data, err := unpack(packed)
			if err != nil {
				return c, err
			}
			return c, json.Unmarshal(data, &c)
		},
	}
	p.where.add("machine = (SELECT seq FROM machines WHERE id = ?)", machineID)
	return p.page(ctx, t, page)
}
