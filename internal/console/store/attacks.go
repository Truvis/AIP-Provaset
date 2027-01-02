package store

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The answers about attacks as numbers of attack_states.answer.
var attackNumbers = []core.Attack{core.AttackNotKnown, core.AttackNoReport, core.AttackCodePublic, core.AttackUsed}

func attackNumber(a core.Attack) int { return max(slices.Index(attackNumbers, a), 0) }

func attackOfNumber(n int) core.Attack {
	if n < 0 || n >= len(attackNumbers) {
		return core.AttackNotKnown
	}
	return attackNumbers[n]
}

// The bits of attack_states.flags.
const (
	flagListed = 1 << iota
	flagReported
	flagAssessed
	flagRansomware
	flagTraces
)

func attackFlags(a core.AttackState) int {
	n := 0
	for _, x := range []struct {
		on  bool
		bit int
	}{{a.Listed, flagListed}, {a.Reported, flagReported}, {a.Assessed, flagAssessed}, {a.Ransomware, flagRansomware}, {a.TracesFirst, flagTraces}} {
		if x.on {
			n |= x.bit
		}
	}
	return n
}

func attackState(answer, flags int, since string) core.AttackState {
	return core.AttackState{Answer: attackOfNumber(answer), Listed: flags&flagListed != 0, Reported: flags&flagReported != 0, Assessed: flags&flagAssessed != 0, Ransomware: flags&flagRansomware != 0, TracesFirst: flags&flagTraces != 0, Since: since}
}

// answerOf is the answer for a row f with facet and detection, and ak from
// joinAttacks. The mark of the finding decides about "used": it is what every
// number counts by. A flaw without a row is one that nobody has looked up.
const (
	joinAttacks = "LEFT JOIN attack_states ak ON ak.detection = f.detection"
	answerOf    = "CASE WHEN " + kevOfFacet + " = 1 THEN 3 ELSE min(coalesce(ak.answer, 0), 2) END"
)

// attackConds adds what a filter says about attacks. The mark in the facet
// answers for "used", and the small table for the others.
func attackConds(c *conds, f core.FindingFilter) {
	if len(f.Attacks) > 0 {
		var parts, others []string
		for _, a := range f.Attacks {
			if a == core.AttackUsed {
				parts = append(parts, kevOfFacet+" = 1")
			} else {
				others = append(others, strconv.Itoa(attackNumber(a)))
			}
		}
		if len(others) > 0 {
			// 0 is also what has no row. 3 with a finding that has not got the mark
			// counts as code that is public, as in answerOf.
			if slices.Contains(others, "2") {
				others = append(others, "3")
			}
			list := "(SELECT detection FROM attack_states WHERE answer IN (" + strings.Join(others, ", ") + "))"
			cond := "f.detection IN " + list
			if f.DetectionID != "" || len(f.Detections) > 0 || f.FixKey != "" {
				// A page asks for the first findings of dozens of groups at once. One
				// look for each is quicker than the list of all flaws for each.
				cond = "coalesce((SELECT answer FROM attack_states WHERE detection = f.detection), 0) IN (" + strings.Join(others, ", ") + ")"
			} else if slices.Contains(others, "0") {
				var rest []string
				for i := 1; i < len(attackNumbers); i++ {
					if !slices.Contains(others, strconv.Itoa(i)) {
						rest = append(rest, strconv.Itoa(i))
					}
				}
				cond = "f.detection NOT IN (SELECT detection FROM attack_states WHERE answer IN (" + strings.Join(rest, ", ") + "))"
			}
			parts = append(parts, "("+kevOfFacet+" = 0 AND "+cond+")")
		}
		c.add("(" + strings.Join(parts, " OR ") + ")")
	}
	if f.Ransomware != nil {
		c.add("f.detection " + map[bool]string{true: "IN", false: "NOT IN"}[*f.Ransomware] + " (SELECT detection FROM attack_states WHERE flags & " + strconv.Itoa(flagRansomware) + " != 0)")
	}
	if f.OwnReport != nil {
		// For the flaw, or for the package that the update is for.
		own := "(f.detection IN (SELECT d.seq FROM intel_links l JOIN detections d ON d.id = l.target COLLATE NOCASE WHERE l.target_kind = 'cve') OR f.fix IN (SELECT x.seq FROM fixes x WHERE " + packageOfFix + " COLLATE NOCASE IN (SELECT target FROM intel_links WHERE target_kind = 'product')))"
		if !*f.OwnReport {
			own = "NOT " + own
		}
		c.add(own)
	}
}

func (t *tx) AttackStates(ctx context.Context) ([]core.AttackKnown, error) {
	return all(ctx, t, func(row scanner) (k core.AttackKnown, err error) {
		var also, since string
		var answer, flags int
		err = row.Scan(&k.DetectionID, &also, &k.Stored, &answer, &flags, &since, &k.Open)
		if also != "" {
			k.Also = strings.Fields(also)
		}
		k.State = attackState(answer, flags, since)
		return k, err
	}, "SELECT d.id, d.also, a.detection IS NOT NULL, coalesce(a.answer, 0), coalesce(a.flags, 0), coalesce(a.since, ''), coalesce(n.n, 0) FROM detections d LEFT JOIN attack_states a ON a.detection = d.seq LEFT JOIN (SELECT detection, sum(n) AS n FROM open_by_detection GROUP BY detection) n ON n.detection = d.seq")
}

func (t *tx) SaveAttackStates(ctx context.Context, states map[string]core.AttackState) error {
	return t.attackStates(ctx, states, "DO UPDATE SET answer = excluded.answer, flags = excluded.flags, since = excluded.since")
}

func (t *tx) AddAttackStates(ctx context.Context, states map[string]core.AttackState) error {
	return t.attackStates(ctx, states, "DO NOTHING")
}

func (t *tx) attackStates(ctx context.Context, states map[string]core.AttackState, known string) error {
	type row struct {
		ID     string `json:"id"`
		Answer int    `json:"a"`
		Flags  int    `json:"f"`
		Since  string `json:"s"`
	}
	rows := make([]row, 0, len(states))
	for id, s := range states {
		rows = append(rows, row{id, attackNumber(s.Answer), attackFlags(s), s.Since})
	}
	_, err := t.exec(ctx, `INSERT INTO attack_states (detection, answer, flags, since)
		SELECT d.seq, value ->> 'a', value ->> 'f', value ->> 's' FROM json_each(?) CROSS JOIN detections d ON d.id = value ->> 'id' WHERE 1
		ON CONFLICT (detection) `+known, asJSON{rows})
	return err
}

func (t *tx) AddAttackChanges(ctx context.Context, changes []core.AttackChange) error {
	type row struct {
		ID      string `json:"id"`
		Kind    string `json:"k"`
		Before  string `json:"b"`
		After   string `json:"a"`
		Version int64  `json:"v"`
		At      int64  `json:"t"`
	}
	rows := []row{}
	for _, c := range changes {
		before, err := json.Marshal(c.Before)
		if err != nil {
			return err
		}
		after, err := json.Marshal(c.After)
		if err != nil {
			return err
		}
		rows = append(rows, row{c.DetectionID, string(c.Kind), string(before), string(after), c.ContentVersion, ms(c.At)})
	}
	// The machines are counted here, in the same transaction as the change.
	_, err := t.exec(ctx, `INSERT INTO attack_changes (at, detection, kind, before_json, after_json, content_version, machines, exposed)
		SELECT value ->> 't', d.seq, value ->> 'k', value ->> 'b', value ->> 'a', value ->> 'v',
			(SELECT coalesce(sum(n), 0) FROM open_by_detection WHERE detection = d.seq), (SELECT coalesce(sum(n), 0) FROM open_by_detection WHERE detection = d.seq AND facet >= 288)
		FROM json_each(?) CROSS JOIN detections d ON d.id = value ->> 'id' ORDER BY key`, asJSON{rows})
	return err
}

const attackChangeColumns = "c.at, d.id, d.title, c.kind, c.before_json, c.after_json, c.content_version, c.machines, c.exposed"

func scanAttackChange(row scanner) (c core.AttackChange, err error) {
	return c, row.Scan(at{&c.At}, &c.DetectionID, &c.Title, &c.Kind, fromJSON{&c.Before}, fromJSON{&c.After}, &c.ContentVersion, &c.Machines, &c.Exposed)
}

func (t *tx) AttackChanges(ctx context.Context, detectionID string, page core.Page) (core.List[core.AttackChange], error) {
	var c conds
	if detectionID != "" {
		c.add("c.detection = (SELECT seq FROM detections WHERE id = ?)", detectionID)
	}
	return paged[core.AttackChange]{
		name: "attack changes", columns: attackChangeColumns, from: "attack_changes c JOIN detections d ON d.seq = c.detection", where: c, keys: []string{"c.seq"}, desc: true, scan: scanAttackChange,
	}.page(ctx, t, page)
}

func (t *tx) AttackNumbers(ctx context.Context) ([]core.AttackCounts, error) {
	n, _, err := t.openNumbers(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, byDetection)
	if err != nil {
		return nil, err
	}
	rows, err := all(ctx, t, func(row scanner) (c core.AttackCounts, err error) {
		var answer int
		err = row.Scan(&answer, &c.Findings, &c.Flaws, &c.Assessed, &c.Ransomware)
		c.Answer = attackOfNumber(answer)
		return c, err
	}, "SELECT answer, sum(n), count(*), count(*) FILTER (WHERE flags & "+strconv.Itoa(flagAssessed)+"), count(*) FILTER (WHERE flags & "+strconv.Itoa(flagRansomware)+") FROM (SELECT max("+answerOf+") AS answer, sum(f.n) AS n, max(coalesce(ak.flags, 0)) AS flags FROM "+n.from+" "+joinAttacks+" GROUP BY f.detection) GROUP BY answer", n.args...)
	if err != nil {
		return nil, err
	}
	out := []core.AttackCounts{}
	for _, a := range model.Attacks() {
		c := core.AttackCounts{Answer: a}
		for _, r := range rows {
			if r.Answer == a {
				c = r
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func (t *tx) OpenOfDetections(ctx context.Context, detectionIDs []string) ([]core.Finding, error) {
	return all(ctx, t, t.scanKept, "SELECT "+findingColumns+keptColumns+" FROM "+strings.Replace(findingFrom, "findings f JOIN", "findings f INDEXED BY findings_open_detection JOIN", 1)+
		" WHERE f.state = 'open' AND f.detection IN (SELECT seq FROM detections WHERE id IN (SELECT value FROM json_each(?))) ORDER BY f.seq", asJSON{notNil(detectionIDs)})
}

func (t *tx) CVEMachines(ctx context.Context, detectionIDs, sources []string) ([]core.CVEMachineRow, error) {
	place := map[int64]int{}
	out, err := all(ctx, t, func(row scanner) (r core.CVEMachineRow, err error) {
		var seq int64
		err = row.Scan(&seq, &r.Machine.ID, &r.Machine.Name, &r.Kind, &r.OS, &r.Platform, &r.Owner, &r.Trouble, &r.Paused, at{&r.LastGoodScanAt}, &r.ContentVersion, &r.Failed, &r.Versions, &r.NotComparedN, &r.Unread)
		place[seq] = len(place)
		return r, err
	}, `SELECT m.seq, m.id, m.name, m.kind, m.os, coalesce(nullif(m.version_json, '') ->> 'platform', ''), m.owner, `+t.trouble()+`, m.enabled = 0, m.last_good_scan_at, coalesce(s.content_version, 0),
			coalesce((SELECT x.failed FROM scan_targets x WHERE x.scan_id = s.id AND x.machine_id = m.id), 0), m.version_state, coalesce(nullif(m.version_json, '') ->> 'not_checked_n', 0),
			m.kind != 'web' AND m.last_good_scan_at > 0 AND NOT EXISTS (SELECT 1 FROM machine_inventory i WHERE i.machine = m.seq)
		FROM machines m LEFT JOIN scans s ON s.seq = m.last_good_scan WHERE m.removed_at = 0 ORDER BY m.seq`)
	if err != nil {
		return nil, err
	}
	type found struct {
		machine int64
		f       core.Finding
	}
	// Each half names the states of an index: "not removed" would read every finding there is.
	const of = "detection IN (SELECT seq FROM detections WHERE id IN (SELECT value FROM json_each(?1)))"
	findings, err := all(ctx, t, func(row scanner) (x found, err error) {
		x.f, err = t.scanFinding(followed{row, []any{&x.machine}})
		return x, err
	}, "SELECT "+findingColumns+", f.machine FROM "+findingFrom+" WHERE f.seq IN (SELECT seq FROM findings WHERE state = 'open' AND "+of+
		" UNION ALL SELECT seq FROM findings WHERE state IN ('resolved', 'retired') AND "+of+") ORDER BY f.seq", asJSON{notNil(detectionIDs)})
	if err != nil {
		return nil, err
	}
	list := make([]core.Finding, len(findings))
	for i, x := range findings {
		list[i] = x.f
	}
	if err := t.closedVersions(ctx, list); err != nil {
		return nil, err
	}
	for i, x := range findings {
		at, ok := place[x.machine]
		if !ok {
			continue // deleted
		}
		// Two detections can speak about one flaw. The one that is open, and then
		// the more urgent one, counts.
		if old := out[at].Finding; old == nil || moreUrgent(list[i], *old) {
			out[at].Finding = &list[i]
		}
	}
	installed, err := t.installedOf(ctx, sources)
	if err != nil {
		return nil, err
	}
	for machine, list := range installed {
		if at, ok := place[machine]; ok {
			out[at].Installed = list
		}
	}
	type notCompared struct {
		machine int64
		n       model.NotChecked
	}
	open, err := all(ctx, t, func(row scanner) (x notCompared, err error) {
		return x, row.Scan(&x.machine, &x.n.Package, &x.n.Reason)
	}, "SELECT m.seq, j.value ->> 'package', j.value ->> 'reason' FROM machines m, json_each(coalesce(nullif(m.version_json, ''), '{}'), '$.not_checked') j WHERE m.removed_at = 0 AND m.version_state = 'partial'")
	for _, x := range open {
		if at, ok := place[x.machine]; ok {
			out[at].NotCompared = append(out[at].NotCompared, x.n)
		}
	}
	return out, err
}

func moreUrgent(a, b core.Finding) bool {
	if open := a.State == core.FindingOpen; open != (b.State == core.FindingOpen) {
		return open
	}
	return core.Urgency(a.Shown(), a.Priority, a.KEV, a.Reviewed) > core.Urgency(b.Shown(), b.Priority, b.KEV, b.Reviewed)
}

func (t *tx) ReportsNaming(ctx context.Context, flaws []string, most int) ([]core.Report, int, error) {
	const naming = "FROM reports r WHERE r.id IN (SELECT report_id FROM report_flaws WHERE flaw IN (SELECT value FROM json_each(?))) AND r.state = 'ready'"
	var n int
	if err := t.db.QueryRowContext(ctx, "SELECT count(*) "+naming, asJSON{notNil(flaws)}).Scan(&n); err != nil || n == 0 {
		return nil, 0, err
	}
	list, err := all(ctx, t, scanReport, "SELECT "+reportColumns+" "+naming+" ORDER BY r.created_at DESC, r.id DESC LIMIT ?", asJSON{notNil(flaws)}, most)
	return list, n, err
}
