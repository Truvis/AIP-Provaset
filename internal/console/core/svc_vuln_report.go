package core

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// What the reports have about the things to fix. They ask the service of the area
// Vulnerabilities and nothing else, so a page and a report cannot have different numbers.

// VulnReportQuery says what a report is about.
type VulnReportQuery struct {
	// Machines are ids. Nil means all of them.
	Machines   []string
	Severities []model.Level
	Answers    []Answer
	Attacked   bool
	// Late leaves what is over its date, and Kinds what somebody has to do.
	Late  bool
	Kinds []VulnKind
	// Who is the id of a user or a team, or VulnNobody. "" means everybody.
	Who string
	// Key is set for a report about one vulnerability.
	Key string
	// Most is how many rows get what only a row shows, 0 for all. The numbers are always
	// those of everything.
	// MostWaits is the same for those that wait for their maker.
	Most, MostWaits int
	// Steps, Why and Places fill in what somebody has to do, the reason of the answer and the
	// names of all machines. Each costs a question or more for each row.
	Steps, Why, Places bool
}

// VulnRow is a row of a report.
type VulnRow struct {
	Vulnerability
	// Why is the reason of the answer on the machine that has the most urgent one.
	Why string `json:"why,omitempty"`
	// On are all of its machines.
	On    []VulnRowMachine `json:"on,omitempty"`
	Steps []VulnDo         `json:"steps,omitempty"`
	// Keep is a setting that stands in the way and has to stay until the update is in.
	Keep string `json:"keep,omitempty"`
}

// VulnRowMachine is a machine of a row.
type VulnRowMachine struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Owner   string  `json:"owner,omitempty"`
	Answer  Answer  `json:"applies"`
	CVEs    int     `json:"cves"`
	Paused  bool    `json:"paused,omitempty"`
	Trouble Trouble `json:"trouble,omitempty"`
}

// VulnDo is one step of a fix.
type VulnDo struct {
	Text    string `json:"text"`
	Command string `json:"command,omitempty"`
}

// VulnTally counts things with a feature.
type VulnTally struct {
	Assignee   Assignee       `json:"assignee"`
	Severities SeverityCounts `json:"severities"`
	Things     int            `json:"things"`
	Late       int            `json:"late"`
	InProgress int            `json:"in_progress"`
}

// VulnReport is the answer.
type VulnReport struct {
	// Numbers are those of what the query leaves.
	Numbers VulnNumbers
	// Rows are what somebody can fix, in the order of the list, and Total how many there are.
	// Waits are those that wait for their maker.
	Rows       []VulnRow
	Total      int
	Waits      []VulnRow
	WaitsTotal int
	WaitsFor   string
	// WaitsAttacked is how many of those attackers use.
	WaitsAttacked int
	// Dated is how many of Rows have a date, and LateAt has the dates of those that are late.
	Dated  int
	LateAt map[Fix]time.Time
	// Keys are those of Rows and Waits, all of them.
	Keys map[string]bool
	// Answers counts Rows by their answer, all of them.
	Answers AnswerCounts
	// AnswersUnread are those of Answers that only a check gives which no person has read.
	AnswersUnread AnswerCounts
	// People are who has something, the one with the most first. Nobody comes last.
	People []VulnTally
	// Free are critical or high and nobody has them. First is the one that is late the longest.
	Free  int
	First *Vulnerability
	// Ended are things that get no fixes any more: a release or a program without support.
	Ended          int
	AttacksMissing string
}

// VulnDecided is what was decided about a thing: the risk was accepted, or it is a false alarm.
type VulnDecided struct {
	VulnRow
	Reason string `json:"reason"`
	By     string `json:"by"`
	// Open is true when a part of it is open all the same: the decision is about some of its
	// findings.
	Open bool `json:"open_too,omitempty"`
}

// base turns the machines of a query into a filter of findings.
func (q VulnReportQuery) base() FindingFilter { return FindingFilter{Machines: q.Machines} }

func (q VulnReportQuery) keep(t *thing, now time.Time) bool {
	a := t.Care.Assignee
	who := q.Who == "" || q.Who == VulnNobody && a.Nobody() || a.User != nil && a.User.ID == q.Who || a.Team != nil && a.Team.ID == q.Who
	return who && (len(q.Severities) == 0 || slices.Contains(q.Severities, t.Severity)) && (len(q.Answers) == 0 || slices.Contains(q.Answers, t.Answer)) && (!q.Attacked || t.Attacked) &&
		(!q.Late || t.Late(now)) && (len(q.Kinds) == 0 || slices.Contains(q.Kinds, t.Kind))
}

// Report collects the rows of a report from one snapshot. It asks for no role: the service of
// the reports has done that.
func (s *VulnService) Report(ctx context.Context, r Reader, q VulnReportQuery) (VulnReport, error) {
	out := VulnReport{AttacksMissing: s.missing(), Keys: map[string]bool{}, LateAt: map[Fix]time.Time{}}
	if q.Machines != nil && len(q.Machines) == 0 {
		return out, nil // no filter would mean every machine
	}
	now, base := s.now(), q.base()
	if q.Key != "" {
		fix, err := ParseFixKey(q.Key)
		if err != nil {
			return out, err
		}
		base = fix.Thing().Filter(base)
	}
	things, err := s.things(ctx, r, base)
	if err != nil {
		return out, err
	}
	if err := s.withCare(ctx, r, q.base(), things); err != nil {
		return out, err
	}
	var kept, rows, waits []*thing
	var first *thing // the one that is late the longest
	people := map[string]*VulnTally{}
	for _, t := range slices.SortedFunc(maps.Values(things), before(now)) {
		if !q.keep(t, now) {
			continue
		}
		kept = append(kept, t)
		if !t.decided() {
			out.Keys[t.Key] = true
		}
		switch {
		case t.decided():
		case t.Kind == VulnWaits:
			waits = append(waits, t)
			if t.Attacked {
				out.WaitsAttacked++
			}
		default:
			rows = append(rows, t)
			if !t.DueAt.IsZero() {
				out.Dated++
			}
			if out.Answers.Add(t.Answer, 1); t.unreadAnswer() {
				out.AnswersUnread.Add(t.Answer, 1)
			}
			key := t.Care.Assignee.Key()
			if people[key] == nil {
				people[key] = &VulnTally{Assignee: t.Care.Assignee}
			}
			p := people[key]
			p.Things++
			p.Severities.Add(t.Severity)
			if t.Late(now) {
				out.LateAt[t.fix] = t.DueAt
				p.Late++
				if first == nil || t.DueAt.Before(first.DueAt) {
					first = t
				}
			}
			if t.Status == VulnInProgress {
				p.InProgress++
			}
			if key == "" && t.Severity.Rank() >= model.LevelHigh.Rank() {
				out.Free++
			}
			if t.Fix.Kind == FixRelease {
				out.Ended++
			}
		}
	}
	out.Numbers, out.Total, out.WaitsTotal, out.WaitsFor = numbersOf(kept, now), len(rows), len(waits), waitsFor(waits)
	for _, p := range people {
		out.People = append(out.People, *p)
	}
	slices.SortFunc(out.People, func(a, b VulnTally) int {
		if a.Assignee.Nobody() != b.Assignee.Nobody() {
			if a.Assignee.Nobody() {
				return 1
			}
			return -1
		}
		return cmp.Or(b.Things-a.Things, strings.Compare(a.Assignee.Label(), b.Assignee.Label()))
	})
	if q.Most > 0 {
		rows = rows[:min(len(rows), q.Most)]
	}
	if q.MostWaits > 0 {
		waits = waits[:min(len(waits), q.MostWaits)]
	}
	if out.Rows, err = s.rows(ctx, r, q, rows, false); err != nil {
		return out, err
	}
	if out.Waits, err = s.rows(ctx, r, q, waits, false); err != nil {
		return out, err
	}
	if first != nil && first.Title == "" { // it is not among the first rows
		err = s.detail(ctx, r, q.base(), []*thing{first})
	}
	if first != nil {
		out.First = &first.Vulnerability
	}
	return out, err
}

// Key tells two assignees apart: two people can have one name, and a team and a person too. It
// is "" for nobody.
func (a Assignee) Key() string {
	switch {
	case a.Team != nil:
		return "team:" + a.Team.ID
	case a.User != nil:
		return "user:" + a.User.ID
	}
	return ""
}

// AssigneeNames names people and teams by their key. Two with the same name get what tells them
// apart: the login of a person, and the word "team".
func AssigneeNames(list []Assignee) map[string]string {
	same := map[string]map[string]bool{}
	for _, a := range list {
		name := strings.ToLower(a.Label())
		if same[name] == nil {
			same[name] = map[string]bool{}
		}
		same[name][a.Key()] = true
	}
	out := map[string]string{}
	for _, a := range list {
		name := a.Label()
		switch {
		case a.Nobody() || len(same[strings.ToLower(name)]) < 2:
		case a.Team != nil:
			name += " (team)"
		case a.User.Name != name:
			name += " (" + a.User.Name + ")"
		}
		out[a.Key()] = name
	}
	return out
}

// rowsAtOnce is how many things one question of the store is about.
const rowsAtOnce = 200

// HostsOfReport is the limit of VulnHosts for a report: all machines, and what the answer of
// the first one rests on.
const HostsOfReport = -1

// CameBack is a finding that was fixed and that a scan has found again.
type CameBack struct {
	Machine MachineRef
	Fix     Fix
	// Detection and Title are those of the finding, Open is true while it is still there.
	Detection, Title string
	At               time.Time
	Open             bool
}

func (s *VulnService) rows(ctx context.Context, r Reader, q VulnReportQuery, list []*thing, decided bool) ([]VulnRow, error) {
	out := make([]VulnRow, 0, len(list))
	base := q.base()
	f := base
	if f.States = []FindingState{FindingOpen}; decided {
		f.States = []FindingState{FindingAccepted, FindingFalseAlarm}
	}
	for part := range slices.Chunk(list, rowsAtOnce) {
		if err := s.detail(ctx, r, base, part); err != nil {
			return nil, err
		}
		programs := map[string][]RestartProgram{}
		contents := map[string]*MachineContents{}
		if q.Steps {
			var keys []string
			for _, t := range part {
				if t.Kind == VulnUpdate {
					keys = append(keys, t.Key)
				}
			}
			if len(keys) > 0 {
				var err error
				if programs, err = r.ProgramsOf(ctx, keys, q.Machines); err != nil {
					return nil, err
				}
			}
		}
		for _, t := range part {
			row := VulnRow{Vulnerability: t.Vulnerability}
			why := q.Why && !t.decided()
			var hosts []VulnMachine
			if why || q.Places {
				limit := HostsOfReport
				if !why {
					limit = 0
				} else if !q.Places {
					limit = 1
				}
				var err error
				if hosts, err = r.VulnHosts(ctx, f, t.fix, limit, 0); err != nil {
					return nil, err
				}
			}
			if why && len(hosts) > 0 {
				var d VulnDetail
				if err := s.conditions(ctx, r, &hosts[0], &d); err != nil {
					return nil, err
				}
				if a := hosts[0].Applies; a.Answer == t.Answer {
					row.Why = a.Why
					for _, c := range a.Conditions {
						if c.State == ConditionNotThere {
							row.Keep = cmp.Or(row.Keep, c.Keep)
						}
					}
				}
			}
			if q.Places {
				for _, h := range hosts {
					row.On = append(row.On, VulnRowMachine{ID: h.Machine.ID, Name: h.Machine.Name, Owner: h.Owner, Answer: h.Applies.Answer, CVEs: h.CVEs, Paused: h.Paused, Trouble: h.Trouble})
				}
			}
			if q.Steps && !t.decided() {
				var err error
				if row.Steps, err = s.steps(ctx, r, t, q.Machines, programs[t.Key]); err != nil {
					return nil, err
				}
				// What shuts flaws out is a setting of one machine, as on the page.
				if t.Machines == 1 && len(t.Names) == 1 && t.fix.Package != "" && t.Fix.Kind != FixSetting && t.Fix.Kind != FixRelease {
					id := t.Names[0].ID
					c, known := contents[id]
					if !known {
						if c, err = r.ContentsOfMachine(ctx, id); err != nil {
							return nil, err
						}
						contents[id] = c
					}
					if c != nil {
						row.Steps = withShutSteps(row.Steps, c.StepsOf(t.fix.Package))
					}
				}
			}
			out = append(out, row)
		}
	}
	return out, nil
}

// shutSteps is how many of the steps that shut flaws out stand in a report.
const shutSteps = 5

// withShutSteps puts what shuts flaws out until the update is there in front of the scan that
// ends a list of steps.
func withShutSteps(steps []VulnDo, shut []model.ShutBy) []VulnDo {
	at := max(0, len(steps)-1)
	for _, x := range shut[:min(len(shut), shutSteps)] {
		do := VulnDo{Text: "Until then this shuts out " + Plural(x.Flaws, "CVE", "CVEs"), Command: Visible(x.Do, 200)}
		if strings.Contains(x.Do, "`") { // words around it: "`install sctp /bin/false` in /etc/modprobe.d"
			do = VulnDo{Text: "Until then: " + Visible(model.PlainRead(x.Do), 200) + " shuts out " + Plural(x.Flaws, "CVE", "CVEs")}
		}
		steps = slices.Insert(steps, at, do)
		at++
	}
	return steps
}

// steps are what somebody has to do for a thing, in the words of its page. The last one is
// always a scan: only that proves it.
func (s *VulnService) steps(ctx context.Context, r Reader, t *thing, machines []string, programs []RestartProgram) ([]VulnDo, error) {
	var out []VulnDo
	add := func(text, command string) { out = append(out, VulnDo{Text: text, Command: command}) }
	has := func(kinds ...FixKind) bool {
		return slices.ContainsFunc(kinds, func(k FixKind) bool { return t.kinds[k] })
	}
	restart := RestartOf(t.fix, programs)
	if has(FixSubscription) {
		text := "Get the vendor's subscription"
		if of := t.Fix.Service(); of != "" {
			text = "Attach " + of
		}
		add(text, "")
	}
	updated := has(FixUpdate, FixSubscription, FixBuild, FixDisputed)
	if updated {
		machine := ""
		if len(machines) == 1 {
			machine = machines[0]
		}
		installed, err := r.InstalledPackages(ctx, t.fix, machine)
		if err != nil {
			return nil, err
		}
		f := t.fix
		f.Kind = FixUpdate
		command, _ := UpdateOf(f, installed)
		switch {
		case command != "":
			add("Install the update", command)
		case t.FixedVersion != "":
			add("Install "+Visible(t.FixedVersion, 120), "")
		default:
			add("Install the update of "+t.Name, "")
		}
	}
	if has(FixStop) {
		add("Stop the old program: its package is gone", "")
	}
	if updated || has(FixRestart) {
		switch {
		case restart.Kind == RestartMachine:
			add("Restart the machine", "")
		case t.fix.Package == "openssh" && !has(FixRestart): // its package does it by itself
		case restart.Kind == RestartService:
			names := restart.Names()
			text := "Restart " + strings.Join(names[:min(len(names), 3)], ", ")
			if n := len(names) - 3; n > 0 {
				text += " and " + Plural(n, "other program", "other programs")
			}
			add(text, "")
		case t.fix.Package != "":
			add("Restart what still uses the old version", "")
		}
	}
	if has(FixLivePatch) && !updated {
		add("Look whether the live patch is loaded", "sudo kpatch list")
	}
	switch t.Fix.Kind {
	case FixSetting:
		if det := s.content.ActiveDetection(t.FlawID); det != nil && !s.content.Automatic(det.ID) {
			for _, m := range det.Mitigations {
				if m.Setting != "" {
					text := "Set this"
					if m.File != "" {
						text += " in " + Visible(m.File, 120)
					}
					add(text, m.Setting)
					break
				}
			}
		}
		if len(out) == 0 {
			add("Change the setting", "")
		}
	case FixRelease:
		add(t.Do, "")
	case FixUnread:
		add("Let the scanner read what is installed", "")
	}
	if len(out) > 0 {
		add("Scan again to check", "")
	}
	return out, nil
}

// Decided are the things about which somebody decided, the first one to end first. A thing of
// which only a part is under a decision is there too.
func (s *VulnService) Decided(ctx context.Context, r Reader, machines []string) ([]VulnDecided, error) {
	if machines != nil && len(machines) == 0 {
		return nil, nil
	}
	q := VulnReportQuery{Machines: machines}
	things, err := s.things(ctx, r, q.base())
	if err != nil {
		return nil, err
	}
	var list []*thing
	for _, t := range slices.SortedFunc(maps.Values(things), before(s.now())) {
		if t.accepted > 0 {
			list = append(list, t)
		}
	}
	rows, err := s.rows(ctx, r, q, list, true)
	if err != nil {
		return nil, err
	}
	out := make([]VulnDecided, len(rows))
	for i, x := range rows {
		until, reason, by, err := s.decision(ctx, r, list[i].fix)
		if err != nil {
			return nil, err
		}
		if out[i] = (VulnDecided{VulnRow: x, Reason: reason, By: by.Public(), Open: !list[i].decided()}); out[i].Until.IsZero() {
			out[i].Until = until
		}
		if out[i].Open {
			out[i].Status = VulnAccepted
			if list[i].off == list[i].accepted {
				out[i].Status = VulnFalseAlarm
			}
		}
	}
	slices.SortStableFunc(out, func(a, b VulnDecided) int {
		if a.Until.IsZero() != b.Until.IsZero() {
			return cmp.Or(map[bool]int{true: 1, false: -1}[a.Until.IsZero()])
		}
		return a.Until.Compare(b.Until)
	})
	return out, nil
}

// ToDo is what somebody has to do about a thing of this kind, in the words of the filter.
func (k VulnKind) ToDo() string {
	return map[VulnKind]string{VulnUpdate: "Install an update", VulnSetting: "Change a setting", VulnWaits: "Wait for the maker"}[k]
}

// VulnProof is a thing of which scans have closed something, with each machine on which
// nothing is left to do.
type VulnProof struct {
	Key   string   `json:"key"`
	Kind  VulnKind `json:"kind"`
	Title string   `json:"title"`
	// System is the release that the fix is for: "debian 12".
	System   string      `json:"system,omitempty"`
	Severity model.Level `json:"severity"`
	Attacked bool        `json:"used_in_attacks"`
	CVEs     int         `json:"cves"`
	At       time.Time   `json:"at"`
	// On are the machines, the last one first.
	On []VulnDone `json:"on"`
	// Left are machines that still need it, and Decided those where somebody has accepted it or
	// called it a false alarm. Without both it is fixed everywhere, which is what the status
	// "Fixed" of the list means.
	Left    int `json:"left"`
	Decided int `json:"decided,omitempty"`
}

// Everywhere reports whether nothing of it is left on any machine.
func (x VulnProof) Everywhere() bool { return x.Left+x.Decided == 0 }

// KeptDates counts the due dates of one quarter, each thing once.
type KeptDates struct{ Met, Missed, Passed int }

// ClosedDates are the findings of one fix that had a due date and that a scan has closed in a
// time: before the date, or after it.
type ClosedDates struct {
	Fix         Fix
	Severity    model.Level
	Attacked    bool
	Met, Missed int
}

// Kept counts how the due dates of some quarters were kept, in the unit of every page: one
// thing to fix counts once in a quarter. late are the things that are over their date now
// (VulnReport.LateAt): each one is still open in the quarter of its date, so these numbers add
// up to the number of late ones. Of what scans have closed in a quarter, a thing is kept when
// every part of it was in time. What is late since then or before is not kept, whatever was
// closed of it.
func (s *VulnService) Kept(ctx context.Context, r Reader, q VulnReportQuery, late map[Fix]time.Time, quarters []QuarterSpan) ([]KeptDates, error) {
	out := make([]KeptDates, len(quarters))
	if q.Machines != nil && len(q.Machines) == 0 {
		return out, nil
	}
	for i, span := range quarters {
		for _, due := range late {
			if !due.Before(span.From) && due.Before(span.End) {
				out[i].Passed++
			}
		}
		closed, err := r.ClosedDates(ctx, q.base(), span.From, span.End)
		if err != nil {
			return nil, err
		}
		things := map[Fix]*ClosedDates{}
		for _, c := range closed {
			fix := c.Fix.Thing()
			if x := things[fix]; x == nil {
				things[fix] = &c
			} else {
				x.Met, x.Missed, x.Attacked = x.Met+c.Met, x.Missed+c.Missed, x.Attacked || c.Attacked
				if c.Severity.Rank() > x.Severity.Rank() {
					x.Severity = c.Severity
				}
			}
		}
		for fix, x := range things {
			if due, open := late[fix]; open && due.Before(span.End) || len(q.Severities) > 0 && !slices.Contains(q.Severities, x.Severity) || q.Attacked && !x.Attacked {
				continue
			}
			switch {
			case x.Missed > 0:
				out[i].Missed++
			case x.Met > 0:
				out[i].Met++
			}
		}
	}
	return out, nil
}

// Proven are what scans have closed from one moment to another: each machine on which nothing
// of a thing is left that somebody can do. The last one comes first.
func (s *VulnService) Proven(ctx context.Context, r Reader, machines []string, from, to time.Time) ([]VulnProof, error) {
	if machines != nil && len(machines) == 0 {
		return nil, nil
	}
	closed, err := r.VulnClosedAll(ctx, FindingFilter{Machines: machines}, from)
	if err != nil {
		return nil, err
	}
	things, err := s.things(ctx, r, FindingFilter{Machines: machines})
	if err != nil {
		return nil, err
	}
	inside := map[string]bool{}
	for _, id := range machines {
		inside[id] = true
	}
	found := map[Fix]bool{}
	var out []VulnProof
	for _, c := range closed {
		fix := c.Fix.Thing()
		if found[fix] || c.RuledOut {
			continue
		}
		found[fix] = true
		on, err := r.VulnClosedOn(ctx, fix, from)
		if err != nil {
			return nil, err
		}
		x := VulnProof{Key: fix.Key(), Kind: c.Fix.Work(), System: FixSystem(fix), Severity: model.LevelUnknown}
		for _, y := range on {
			if y.RuledOut || !y.At.Before(to) || machines != nil && !inside[y.Machine.ID] {
				continue
			}
			x.On, x.CVEs, x.Attacked = append(x.On, y.VulnDone), max(x.CVEs, y.CVEs), x.Attacked || y.Attacked
			if y.Severity.Rank() > x.Severity.Rank() {
				x.Severity = y.Severity
			}
		}
		if len(x.On) == 0 {
			continue
		}
		x.At = x.On[0].At
		if x.Title = ProgramName(fix.Package); fix.Kind == FixSetting || fix.Kind == FixRelease || fix.Package == "" {
			list, err := r.Findings(ctx, fix.Filter(FindingFilter{States: []FindingState{FindingResolved}}), SortFindingClosed, Descending, Page{Limit: 1})
			if err != nil {
				return nil, err
			}
			if len(list.Items) > 0 {
				x.Title = cmp.Or(Visible(strings.TrimSuffix(list.Items[0].Title, "."), 160), x.Title)
			}
		}
		if t := things[fix]; t != nil && t.open > t.waits {
			// Those that have the update and wait for the next one are not left to do.
			hosts, err := r.VulnHosts(ctx, FindingFilter{States: []FindingState{FindingOpen}, Machines: machines, Fixes: fix.doable()}, fix, 0, 0)
			if err != nil {
				return nil, err
			}
			x.Left = len(hosts)
		}
		if t := things[fix]; t != nil && t.accepted > 0 {
			hosts, err := r.VulnHosts(ctx, FindingFilter{States: []FindingState{FindingAccepted, FindingFalseAlarm}, Machines: machines}, fix, 0, 0)
			if err != nil {
				return nil, err
			}
			x.Decided = len(hosts)
		}
		out = append(out, x)
	}
	slices.SortStableFunc(out, func(a, b VulnProof) int { return b.At.Compare(a.At) })
	return out, nil
}

// VulnsOnMachines is what has to be fixed on some machines, on all of them for nil.
func VulnsOnMachines(ctx context.Context, r Reader, ids []string) (map[string]MachineVulns, error) {
	return vulnsOnMachines(ctx, r, ids)
}

// Weeks is the past of the trend of the dashboard: one point for each week before this one. It
// is empty before there are two weeks.
func (s *VulnService) Weeks(ctx context.Context) ([]VulnWeek, error) { return s.past(ctx, s.now()) }

// FlawsFor lists the CVEs of a thing for a report, the most urgent first, with the version
// that repairs each and, for the first ones, the reason of its answer.
func (s *VulnService) FlawsFor(ctx context.Context, r Reader, key string, machines []string, why int) ([]VulnFlaw, error) {
	fix, err := ParseFixKey(key)
	if err != nil {
		return nil, err
	}
	f := FindingFilter{States: []FindingState{FindingOpen}, Machines: machines}
	all, err := r.VulnFlaws(ctx, f, fix.Thing())
	if err != nil {
		return nil, err
	}
	sortFlaws(all)
	for from := 0; from < min(len(all), why); from += rowsAtOnce {
		part := all[from:min(from+rowsAtOnce, len(all), why)]
		ids := make([]string, len(part))
		for i, x := range part {
			ids[i] = x.ID
		}
		found, err := r.FirstFindings(ctx, fix.Thing().Filter(f), GroupDetection, ids, 1)
		if err != nil {
			return nil, err
		}
		for i := range part {
			x := &part[i]
			for _, one := range found[x.ID] {
				x.FixedVersion = cmp.Or(x.FixedVersion, one.FixedVersion)
				if one.Answer() != x.Answer {
					continue
				}
				var result *model.Finding // the answer of the last scan has its reason, and only an older one needs more
				if one.Origin == OriginDetection && (one.Applies == nil || one.Applies.Why == "") {
					if result, err = r.FindingResult(ctx, one.ID); err != nil {
						return nil, err
					}
				}
				x.Why = Explain(one, ConditionsOf(one, result, s.content.ActiveDetection(one.DetectionID), "", nil)).Why
			}
		}
	}
	return all, nil
}

// HostsFor lists the machines of a thing with what was read on each, the most urgent answer
// first, at most most of them.
func (s *VulnService) HostsFor(ctx context.Context, r Reader, key string, machines []string, most int) ([]VulnMachine, *VulnSettingHelp, error) {
	fix, err := ParseFixKey(key)
	if err != nil {
		return nil, nil, err
	}
	hosts, err := r.VulnHosts(ctx, FindingFilter{States: []FindingState{FindingOpen}, Machines: machines}, fix.Thing(), most, 0)
	if err != nil {
		return nil, nil, err
	}
	var d VulnDetail
	for i := range hosts {
		if err := s.conditions(ctx, r, &hosts[i], &d); err != nil {
			return nil, nil, err
		}
	}
	return hosts, d.Setting, nil
}
