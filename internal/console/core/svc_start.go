package core

import (
	"cmp"
	"context"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// StartService implements Start.
type StartService struct {
	UnimplementedStart
	store    Store
	content  Content
	board    Dashboard
	activity *ActivityService
	looks    Appearances
	now      func() time.Time
}

// NewStartService makes the service. now may be nil.
func NewStartService(store Store, content Content, board Dashboard, activity *ActivityService, looks Appearances, now func() time.Time) *StartService {
	return &StartService{store: store, content: content, board: board, activity: activity, looks: looks, now: clock(now)}
}

// Sizes of the lists in the blocks. Each block links to the whole list.
const (
	startFlaws    = 10
	startUpdates  = 8
	startGroups   = 8
	startTasks    = 10
	startEvents   = 8
	startReports  = 5
	startDays     = 30  // of the trend and of "before"
	startPeriod   = 90  // of the dates kept
	startMonths   = 12  // of the coverage
	startQuarters = 6   // that can be chosen in its place
	startClosed   = 14  // days
	startMovement = 7   // days
	longTrendDays = 90  // for the management
	maxFlawsCount = 200 // flaws whose machines are added up one by one
)

// run computes the blocks of one page. What several blocks need is computed
// once, so two blocks can never show two numbers for the same thing.
type run struct {
	s      *StartService
	p      Principal
	q      StartQuery
	now    time.Time
	base   FindingFilter // open findings of the page
	places map[string]bool
	status ContentStatus

	machines []BoardMachine
	paused   []BoardMachine // those that nobody scans. The numbers have their findings
	asked    bool
	here     map[string]bool // the ids of both
	parts    *Extents
	blocks   []BlockID // those of the page
	cells    map[GroupBy][]GroupCell
	numbers  *GroupNumbers
	line     []TrendPoint
	names    map[string]bool // usedOn
	worst    map[string]int
}

func (s *StartService) Page(ctx context.Context, p Principal, q StartQuery) (StartPage, error) {
	if err := p.Require(RoleViewer); err != nil {
		return StartPage{}, err
	}
	out := StartPage{Views: StartViews(), Teams: []TeamRef{}, Blocks: []Block{}}
	var problems Problems
	if q.View != "" && !slices.Contains(StartViews(), q.View) {
		problems.Addf("view", "The start pages are %s.", join(StartViews()))
	}
	if q.Group == "" {
		q.Group = ByOwner
	}
	if !slices.Contains([]GroupBy{ByOwner, ByUnit, BySystem, ByTag}, q.Group) {
		problems.Addf("group", "Machines are grouped by owner, unit, system or tag.")
	}
	for _, b := range q.Blocks {
		if !slices.Contains(Catalogue(), b) {
			problems.Addf("block", "There is no block %q.", Visible(string(b), 40))
		}
	}
	if _, _, ok := QuarterDays(q.Period); q.Period != "" && !ok {
		problems.Addf("period", "A period is a quarter such as %s.", QuarterName(s.now()))
	}
	if set := count([]string{q.Tag, q.Owner, q.TeamID}, func(s string) bool { return s != "" }); set > 1 {
		problems.Addf("tag", "Choose a tag, an owner or a team, one of them.")
	}
	if err := problems.Err(); err != nil {
		return out, err
	}
	if q.View == "" {
		look, err := s.looks.State(ctx, p)
		if err != nil {
			return out, err
		}
		q.View = look.Shown.Start
	}
	out.View, out.Tag, out.Owner = q.View, q.Tag, q.Owner
	var err error
	if out.State, err = s.board.State(ctx, p); err != nil {
		return out, err
	}
	r := &run{s: s, p: p, now: s.now(), base: FindingFilter{States: []FindingState{FindingOpen}}}
	if r.status, err = s.content.Status(ctx, p); err != nil {
		return out, err
	}
	blocks := q.Blocks
	if len(blocks) == 0 {
		blocks = StartBlocks(q.View)
	}
	return query(ctx, s.store, func(ctx context.Context, rd Reader) (StartPage, error) {
		if err := r.scope(ctx, rd, &q, &out); err != nil {
			return out, err
		}
		r.q, r.blocks = q, blocks
		for _, id := range blocks {
			b, err := r.block(ctx, rd, id)
			if err != nil {
				return out, err
			}
			out.Blocks = append(out.Blocks, b)
		}
		return out, nil
	})
}

// scope turns the filter of the page into one for findings.
func (r *run) scope(ctx context.Context, rd Reader, q *StartQuery, out *StartPage) error {
	if r.p.UserID != "" {
		ids, err := rd.TeamsOf(ctx, r.p.UserID)
		if err != nil {
			return err
		}
		for _, id := range ids {
			t, err := rd.Team(ctx, id)
			if err != nil {
				return err
			}
			out.Teams = append(out.Teams, t.Ref())
		}
	}
	if q.View == StartWork && q.TeamID == "" && q.Tag == "" && q.Owner == "" && len(out.Teams) > 0 {
		q.TeamID = out.Teams[0].ID
	}
	values := url.Values{}
	switch {
	case q.TeamID != "":
		if err := checkID(q.TeamID, "team"); err != nil {
			return err
		}
		t, err := rd.Team(ctx, q.TeamID)
		if err != nil {
			return err
		}
		ref := t.Ref()
		out.Team = &ref
		// A team that is known by its owners alone is a filter that every list
		// has. With tags it is the machines one by one.
		if len(t.Tags) == 0 {
			r.base.Owners = t.Owners
			values["owner"] = t.Owners
			break
		}
		if r.base.Machines, err = rd.MachinesOfTeam(ctx, q.TeamID); err != nil {
			return err
		}
		if len(r.base.Machines) == 0 {
			r.base.Machines = []string{"none"} // no machine has this id
		}
		values["owner"] = t.Owners // the nearest filter that an address can have
	case q.Tag != "":
		r.base.Tags = []string{q.Tag}
		values.Set("tag", q.Tag)
	case q.Owner != "":
		r.base.Owners = []string{q.Owner}
		values.Set("owner", q.Owner)
	}
	out.Query = values.Encode()
	return nil
}

// all reports whether the page is about every machine.
func (r *run) all() bool {
	return len(r.base.Machines) == 0 && len(r.base.Tags) == 0 && len(r.base.Owners) == 0
}

func (r *run) spans() SpanFilter {
	return SpanFilter{Scope: Scope{Machines: r.base.Machines, Tags: r.base.Tags, Owners: r.base.Owners}, Verdicts: []model.Verdict{model.VerdictExposed}}
}

// more is the address of a list with the filter of the page.
func (r *run) more(path string, parameters ...string) string {
	v := url.Values{}
	switch {
	case len(r.base.Tags) > 0:
		v["tag"] = r.base.Tags
	case r.q.TeamID != "" && len(r.base.Machines) > 0:
	case len(r.base.Owners) > 0:
		v["owner"] = r.base.Owners
	}
	for i := 0; i+1 < len(parameters); i += 2 {
		v.Add(parameters[i], parameters[i+1])
	}
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

// board reads the machines of the page with their worst state.
func (r *run) boardMachines(ctx context.Context, rd Reader) ([]BoardMachine, error) {
	if r.asked {
		return r.machines, nil
	}
	tag, owner := "", ""
	if len(r.base.Tags) == 1 {
		tag = r.base.Tags[0]
	}
	if len(r.base.Owners) == 1 {
		owner = r.base.Owners[0]
	}
	list, err := rd.BoardMachines(ctx, tag, owner, false)
	if err != nil {
		return nil, err
	}
	paused, err := rd.BoardMachines(ctx, tag, owner, true)
	if err != nil {
		return nil, err
	}
	if len(r.base.Machines) > 0 || len(r.base.Owners) > 1 {
		other := func(m BoardMachine) bool {
			if len(r.base.Machines) > 0 {
				return !slices.Contains(r.base.Machines, m.Machine.ID)
			}
			return !slices.ContainsFunc(r.base.Owners, func(o string) bool { return strings.EqualFold(o, m.Owner) })
		}
		list, paused = slices.DeleteFunc(list, other), slices.DeleteFunc(paused, other)
	}
	r.paused = paused
	r.machines, r.asked, r.places, r.here = list, true, map[string]bool{}, map[string]bool{}
	for _, m := range list {
		r.places[m.Machine.ID], r.here[m.Machine.ID] = true, true
	}
	for _, m := range paused {
		r.here[m.Machine.ID] = true
	}
	return list, nil
}

// listsMissing says why the lists about attacks give no answer today.
func (r *run) listsMissing() string {
	if lists, ok := r.s.content.(AttackContent); ok {
		_, missing := lists.AttackSources()
		return missing
	}
	return ""
}

// extents counts what is open in three ways: findings, different flaws and machines.
func (r *run) extents(ctx context.Context, rd Reader) (Extents, error) {
	if r.parts != nil {
		return *r.parts, nil
	}
	x := Extents{Missing: r.listsMissing()}
	machines, err := r.boardMachines(ctx, rd)
	if err != nil {
		return x, err
	}
	for _, m := range slices.Concat(machines, r.paused) {
		add := func(e *Extent, n int) {
			if n > 0 {
				e.Machines++
			}
		}
		add(&x.Proven, m.Exposed+m.ExposedUsed)
		add(&x.ProvenOthers, m.Exposed)
		add(&x.Versions, m.Version+m.VersionUsed)
		add(&x.Ended, m.Ended)
	}
	cells, err := rd.GroupCells(ctx, r.base, ByDetection, ByNothing)
	if err != nil {
		return x, err
	}
	seen := map[*Extent]map[string]bool{}
	add := func(e *Extent, id string, n int) {
		if n == 0 {
			return
		}
		if seen[e] == nil {
			seen[e] = map[string]bool{}
		}
		if e.Findings += n; !seen[e][id] {
			seen[e][id] = true
			e.Flaws++
		}
	}
	for _, c := range cells {
		if c.Exception != "" {
			continue
		}
		add(&x.Overdue, c.Key, c.Late)
		switch {
		case EndedSupport(c.Key):
			add(&x.Ended, c.Key, c.N)
		case c.Verdict == model.VerdictExposed:
			if add(&x.Proven, c.Key, c.N); !c.KEV {
				add(&x.ProvenOthers, c.Key, c.N)
			}
		case c.Verdict == ExposedByVersion:
			add(&x.Versions, c.Key, c.N)
		}
	}
	if x.Overdue.Findings > 0 {
		late := r.base
		late.Overdue = true
		sizes, err := rd.GroupSizes(ctx, late, ByNothing, ByNothing)
		if err != nil {
			return x, err
		}
		for _, s := range sizes {
			x.Overdue.Machines += s.Machines
		}
	}
	r.parts = &x
	return x, nil
}

// totals are the numbers of all open findings of the page.
func (r *run) totals(ctx context.Context, rd Reader) (GroupNumbers, error) {
	if r.numbers != nil {
		return *r.numbers, nil
	}
	// The groups of the page add up to the same, when nothing is in two of them.
	by := ByNothing
	if slices.Contains(r.blocks, BlockGroups) && (r.q.Group == ByOwner || r.q.Group == BySystem) {
		by = r.q.Group
	}
	cells, err := rd.GroupCells(ctx, r.base, by, ByNothing)
	if err != nil {
		return GroupNumbers{}, err
	}
	r.cells = map[GroupBy][]GroupCell{by: cells}
	r.numbers = &GroupNumbers{Verdicts: map[model.Verdict]int{}}
	for _, c := range cells {
		r.numbers.add(c)
	}
	return *r.numbers, nil
}

// counted is a reader that has the numbers of the groups already.
type counted struct {
	Reader
	cells map[GroupBy][]GroupCell
}

func (c counted) GroupCells(ctx context.Context, f FindingFilter, by, then GroupBy) ([]GroupCell, error) {
	if known := c.cells[by]; known != nil && then == ByNothing {
		return known, nil
	}
	return c.Reader.GroupCells(ctx, f, by, then)
}

func (r *run) trend(ctx context.Context, rd Reader, days int) ([]TrendPoint, error) {
	// The longest line that the page needs is asked for once.
	if r.line == nil {
		longest := startDays
		if r.q.View == StartManagement {
			longest = longTrendDays
		}
		today := DayOf(r.now)
		list, err := rd.Trend(ctx, r.spans(), DayOf(today.Time().AddDate(0, 0, 1-longest)), today, FreshDays)
		if err != nil {
			return nil, err
		}
		r.line = list
	}
	return r.line[max(0, len(r.line)-days):], nil
}

func (r *run) block(ctx context.Context, rd Reader, id BlockID) (b Block, err error) {
	b.ID = id
	switch id {
	case BlockAnswer:
		b.More = r.more("/findings", "state", "open")
		b.Answer, err = r.answer(ctx, rd)
	case BlockFigures:
		b.More = r.more("/findings", "state", "open", "verdict", string(model.VerdictExposed))
		b.Figures, err = r.figures(ctx, rd)
	case BlockAttacks:
		b.More = r.more("/findings", "state", "open", "kev", "true")
		b.Attacks, err = r.attacks(ctx, rd)
	case BlockInstall:
		b.More = r.more("/fixes")
		b.Install, err = r.install(ctx, rd)
	case BlockBlind:
		b.More = r.more("/machines", "checked", "false")
		b.Blind, err = r.blind(ctx, rd)
	case BlockReadLess:
		b.More = r.more("/machines", "read_less", "true")
		b.ReadLess, err = r.readLess(ctx, rd)
	case BlockTrend:
		b.More = "/activity"
		b.Trend, err = r.trendBlock(ctx, rd)
	case BlockMovement:
		b.More = "/activity?kind=finding"
		b.Movement, err = r.movement(ctx, rd)
	case BlockGroups:
		b.More = r.more("/findings", "group", string(r.q.Group), "then", string(ByFix))
		b.Groups, err = r.groups(ctx, rd)
	case BlockOnTime:
		b.More = r.more("/findings", "overdue", "true")
		b.OnTime, err = r.onTime(ctx, rd)
	case BlockDecisions:
		b.More = "/exceptions"
		b.Decisions, err = r.decisions(ctx, rd)
	case BlockTasks:
		b.More = "/tasks"
		b.Tasks, err = r.tasks(ctx, rd)
	case BlockActivity:
		b.More = "/activity"
		b.Activity, err = r.lastDay(ctx, rd)
	case BlockNews:
		b.More = "/activity"
		b.News, err = r.news(ctx, rd)
	case BlockContent:
		b.More = "/settings/content"
		b.Content, err = r.content(ctx, rd)
	case BlockCoverage:
		b.More = "/scans"
		b.Coverage, err = r.coverage(ctx, rd)
	case BlockBoard:
		b.More = r.more("/machines")
		var list []BoardMachine
		if list, err = r.boardMachines(ctx, rd); err == nil {
			board := NewBoard(r.q.Group, slices.Concat(list, r.paused), r.now)
			b.Board = &board
		}
	case BlockReports:
		b.More = "/reports"
		b.Reports, err = r.reports(ctx, rd)
	case BlockClosed:
		b.More = r.more("/findings/closed")
		b.Closed, err = r.closed(ctx, rd)
	}
	return b, err
}

// usedNow selects the open findings of a flaw that attackers use, unless a
// setting keeps it off.
func usedNow(f FindingFilter) FindingFilter {
	yes := true
	f.KEV = &yes
	f.Verdicts = slices.DeleteFunc(ShownVerdicts(), func(v model.Verdict) bool { return v == model.VerdictAffectedNotExposed })
	return f
}

func (r *run) answer(ctx context.Context, rd Reader) (*AnswerBlock, error) {
	n, err := r.totals(ctx, rd)
	if err != nil {
		return nil, err
	}
	machines, err := r.boardMachines(ctx, rd)
	if err != nil {
		return nil, err
	}
	parts, err := r.extents(ctx, rd)
	if err != nil {
		return nil, err
	}
	a := &AnswerBlock{Extents: parts, Machines: len(machines), Paused: len(r.paused), ContentStale: !r.status.Active || r.status.Info.Stale || r.status.Refused}
	for _, f := range r.status.Feeds {
		a.ContentFiles += f.Old + f.Missing
	}
	for _, m := range machines {
		switch {
		case !m.Checked:
			if a.NotChecked++; m.Exposed+m.ExposedUsed > 0 {
				a.ExposedNotChecked++
			}
		default:
			if m.Uncovered {
				a.Uncovered++
			}
			if m.OldCode {
				a.OldCode++
			}
			if m.ReadLess {
				a.ReadLess++
			}
		}
	}
	for _, m := range r.paused {
		if m.Exposed+m.ExposedUsed > 0 {
			a.ExposedNotChecked++
		}
	}
	names, worst, err := r.usedOn(ctx, rd)
	if err != nil {
		return nil, err
	}
	a.UsedFlaws, a.UsedMachines = len(names), len(worst)
	for _, m := range machines {
		if !m.Checked && worst[m.Machine.ID] > 0 {
			a.UsedNotChecked++
		}
	}
	for _, m := range r.paused {
		if worst[m.Machine.ID] > 0 {
			a.UsedNotChecked++
		}
	}
	for _, w := range worst {
		switch w {
		case 3:
			a.UsedProven++
		case 2:
			a.UsedVersion++
		default:
			a.UsedUndecided++
		}
	}
	switch {
	case a.Machines == 0 && n.Findings == 0:
		a.Case = AnswerNoMachine
	case a.UsedProven+a.UsedVersion > 0, a.UsedUndecided > 0 && parts.Proven.Findings == 0:
		a.Case = AnswerAttacked // and what is proven comes before what nobody can tell
	case parts.Proven.Findings > 0:
		a.Case = AnswerExposed
	case n.ByVersion > 0:
		a.Case = AnswerByVersion
	case parts.Ended.Findings > 0:
		a.Case = AnswerEnded
	case n.Findings > n.Verdicts[model.VerdictAffectedNotExposed]:
		a.Case = AnswerUndecided
	case a.Machines > 0 && !slices.ContainsFunc(machines, func(m BoardMachine) bool { return m.Read }):
		a.Case = AnswerNotScanned
	case a.Machines > 0 && a.NotChecked == a.Machines:
		a.Case = AnswerNotCurrent
	case a.Machines == 0 || a.NotChecked > 0 || a.Uncovered+a.OldCode+a.ReadLess+a.ContentFiles > 0 || a.ContentStale || len(r.status.Info.DetectionsSkipped) > 0 || n.Findings > 0:
		a.Case = AnswerGaps
	default:
		a.Case = AnswerClean
	}
	return a, nil
}

// usedOn finds the open flaws that attackers use, and for each machine that has
// one of them how sure that is: 3 when it is proven, 2 by version, 1 when nobody
// can tell.
func (r *run) usedOn(ctx context.Context, rd Reader) (names map[string]bool, worst map[string]int, err error) {
	if r.worst != nil {
		return r.names, r.worst, nil
	}
	cells, err := rd.GroupCells(ctx, usedNow(r.base), ByDetection, ByMachine)
	if err != nil {
		return nil, nil, err
	}
	r.names, r.worst = map[string]bool{}, map[string]int{}
	for _, c := range cells {
		if c.N == 0 {
			continue
		}
		r.names[c.Key] = true
		rank := 1
		switch c.Verdict {
		case model.VerdictExposed:
			rank = 3
		case ExposedByVersion:
			rank = 2
		}
		r.worst[c.Sub] = max(r.worst[c.Sub], rank)
	}
	return r.names, r.worst, nil
}

func (r *run) figures(ctx context.Context, rd Reader) (*FiguresBlock, error) {
	n, err := r.totals(ctx, rd)
	if err != nil {
		return nil, err
	}
	machines, err := r.boardMachines(ctx, rd)
	if err != nil {
		return nil, err
	}
	parts, err := r.extents(ctx, rd)
	if err != nil {
		return nil, err
	}
	f := &FiguresBlock{Extents: parts, ByVersion: n.ByVersion, Late: n.Late, Machines: len(machines), Paused: len(r.paused)}
	f.Exposed.Now, f.Used.Now = n.Exposed, n.Used
	switch policy, err := rd.TargetPolicy(ctx); {
	case err != nil && AsError(err).Code != CodeNotFound:
		return nil, err
	default:
		f.NoDates = err != nil || policy.Off
	}
	never := false
	for _, m := range machines {
		if !m.Checked {
			f.NotChecked.Now++
		}
		if m.ReadAt.After(f.LastReadAt) {
			f.LastReadAt = m.ReadAt
		}
		if never = never || !m.Read; f.OldestReadAt.IsZero() || m.ReadAt.Before(f.OldestReadAt) {
			f.OldestReadAt = m.ReadAt
		}
	}
	if never {
		f.OldestReadAt = time.Time{}
	}
	for _, m := range slices.Concat(machines, r.paused) {
		if m.Exposed+m.ExposedUsed+m.Ended > 0 {
			f.ExposedMachines++
		}
		if m.ExposedUsed > 0 {
			f.UsedProven++
		}
		if m.ExposedUsed+m.VersionUsed > 0 {
			f.UsedMachines++
		}
	}
	_, worst, err := r.usedOn(ctx, rd)
	if err != nil {
		return nil, err
	}
	for _, w := range worst {
		if w == 1 {
			f.UsedUndecided++
		}
	}
	late := r.base
	late.Overdue, late.Verdicts = true, []model.Verdict{model.VerdictExposed}
	total, err := rd.TotalFindings(ctx, late, MaxTotal)
	if err != nil {
		return nil, err
	}
	f.LateExposed = total.N
	line, err := r.trend(ctx, rd, startDays)
	if err != nil {
		return nil, err
	}
	if first := line[0]; first.Checked > 0 {
		f.Exposed.Before, f.Exposed.BeforeDay, f.Exposed.Known = first.Total(), first.Day, true
		f.NotChecked.Before, f.NotChecked.BeforeDay, f.NotChecked.Known = first.Machines-first.Checked, first.Day, true
		if f.UsedThen.Before, err = rd.UsedAtEnd(ctx, r.spans().Scope, first.Day); err != nil {
			return nil, err
		}
		f.UsedThen.BeforeDay, f.UsedThen.Known = first.Day, true
	}
	f.UsedThen.Now, f.LateThen.Now = f.UsedMachines, f.LateExposed
	f.LateThen.BeforeDay, f.LateThen.Before, f.LateThen.Known, err = rd.LateSince(ctx, r.spans().Scope, line[0].Day)
	return f, err
}

func (r *run) attacks(ctx context.Context, rd Reader) (*AttacksBlock, error) {
	used := usedNow(r.base)
	out := &AttacksBlock{Flaws: []AttackedFlaw{}}
	list, err := rd.FindingsByDetection(ctx, used, Page{Limit: maxFlawsCount})
	if err != nil {
		return nil, err
	}
	out.Total = len(list.Items)
	summary := AttackSummary{Flaws: out.Total}
	if out.Total > 0 {
		ransom, yes := used, true
		ransom.Ransomware = &yes
		some, err := rd.FindingsByDetection(ctx, ransom, Page{Limit: maxFlawsCount})
		if err != nil {
			return nil, err
		}
		out.Ransomware = len(some.Items)
	}
	if lists, ok := r.s.content.(AttackContent); ok {
		var sources []model.AttackSource
		sources, out.Missing = lists.AttackSources()
		for _, s := range sources {
			if s.Feed == model.FeedKEV {
				summary.ReadOn = s.ReadOn
			}
		}
	}
	board, err := r.boardMachines(ctx, rd)
	if err != nil {
		return nil, err
	}
	for _, m := range board {
		summary.All++
		if !m.Checked {
			summary.NotChecked++
		}
	}
	for _, m := range slices.Concat(board, r.paused) {
		if m.ExposedUsed+m.VersionUsed > 0 {
			summary.ExposedMachines++
		}
	}
	for _, g := range list.Items {
		if g.Verdicts[model.VerdictExposed]+g.Verdicts[ExposedByVersion] > 0 {
			summary.Exposed++
		}
	}
	sizes, err := rd.GroupSizes(ctx, used, ByNothing, ByNothing)
	if err != nil {
		return nil, err
	}
	for _, s := range sizes {
		out.Machines += s.Machines
	}
	summary.Machines, summary.Ransomware, summary.Missing = out.Machines, out.Ransomware, out.Missing
	out.Sentence = summary.Text(r.now)
	slices.SortStableFunc(list.Items, func(a, b DetectionGroup) int {
		return cmp.Or(b.Verdicts[model.VerdictExposed]-a.Verdicts[model.VerdictExposed], b.Machines-a.Machines)
	})
	var ids []string
	for i, g := range list.Items {
		for _, n := range g.Verdicts {
			out.Findings += n
		}
		if i < startFlaws {
			ids = append(ids, g.DetectionID)
			out.Flaws = append(out.Flaws, AttackedFlaw{DetectionID: g.DetectionID, Title: g.Title, Machines: g.Machines, Exposed: g.Verdicts[model.VerdictExposed], ByVersion: g.Verdicts[ExposedByVersion], Owners: []OwnerCount{}, Reports: []Linked{}})
			f := &out.Flaws[i]
			for v, n := range g.Verdicts {
				if v != model.VerdictExposed && v != ExposedByVersion {
					f.Undecided += n
				}
			}
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	narrow := used
	narrow.Detections = ids
	owners, err := rd.GroupSizes(ctx, narrow, ByDetection, ByOwner)
	if err != nil {
		return nil, err
	}
	first, err := rd.FirstFindings(ctx, used, GroupDetection, ids, 5)
	if err != nil {
		return nil, err
	}
	var asked []string
	for _, id := range ids {
		for _, f := range first[id] {
			asked = append(asked, f.ID)
		}
	}
	tasks, err := rd.TasksOfFindings(ctx, asked)
	if err != nil {
		return nil, err
	}
	// The first findings give a task and a product. A date and the number of machines that
	// somebody takes care of come from all of them.
	due, err := rd.FirstDue(ctx, used, ids)
	if err != nil {
		return nil, err
	}
	yes := true
	narrow.InTask = &yes
	cared, err := rd.GroupSizes(ctx, narrow, ByDetection, ByNothing)
	if err != nil {
		return nil, err
	}
	for i := range out.Flaws {
		f := &out.Flaws[i]
		f.DueAt = due[f.DetectionID]
		for _, s := range cared {
			if s.Key == f.DetectionID {
				f.InTask += s.Machines
			}
		}
		for _, s := range owners {
			if s.Key != f.DetectionID {
				continue
			}
			if s.Sub == "" {
				f.NoOwner += s.Machines
			} else {
				f.Owners = append(f.Owners, OwnerCount{Owner: s.Sub, Machines: s.Machines})
			}
		}
		slices.SortStableFunc(f.Owners, func(a, b OwnerCount) int {
			return cmp.Or(b.Machines-a.Machines, cmp.Compare(strings.ToLower(a.Owner), strings.ToLower(b.Owner)))
		})
		var products []string
		for k, x := range first[f.DetectionID] {
			if k == 0 {
				f.Package, f.FixKey = cmp.Or(x.Fix.Package, x.Package), x.Fix.Key()
				f.Attacks, f.Since, f.Ransomware = x.Attacks, x.Attacks.Since, x.Attacks.Ransomware
			}
			if p := x.Fix.Package; p != "" && !slices.Contains(products, p) {
				products = append(products, p)
			}
			if t, ok := tasks[x.ID]; ok && f.Task == nil {
				f.Task = &t
			}
		}
		if f.InTask < f.Machines {
			out.Unassigned++
		}
		linked, err := linkedTo(ctx, rd, LinkedTo{CVEs: []string{f.DetectionID}, Products: products}, r.now)
		if err != nil {
			return nil, err
		}
		f.Reports = linked.Open
	}
	return out, nil
}

func (r *run) install(ctx context.Context, rd Reader) (*InstallBlock, error) {
	f := r.base
	f.FixKinds = []FixKind{FixUpdate}
	list, err := rd.FindingsByFix(ctx, f, Page{Limit: startUpdates})
	if err != nil {
		return nil, err
	}
	out := &InstallBlock{Rows: []InstallRow{}}
	all, err := rd.CountFixes(ctx, f)
	if err != nil {
		return nil, err
	}
	used, err := rd.CountFixes(ctx, usedNow(f))
	if err != nil {
		return nil, err
	}
	out.Total, out.UsedTotal = all.Groups, used.Groups
	late, alone, no := f, usedNow(f), false
	late.Overdue, alone.InTask = true, &no
	for filter, to := range map[*FindingFilter]*int{&late: &out.LateTotal, &alone: &out.UsedAlone} {
		n, err := rd.CountFixes(ctx, *filter)
		if err != nil {
			return nil, err
		}
		*to = n.Groups
	}
	machines, err := r.boardMachines(ctx, rd)
	if err != nil {
		return nil, err
	}
	out.Machines, out.Paused, out.Missing = len(machines), len(r.paused), r.listsMissing()
	out.NotChecked = count(machines, func(m BoardMachine) bool { return !m.Checked })
	if _, out.NoUpdate, err = rd.FindingsWithoutUpdate(ctx, r.base, 1); err != nil {
		return nil, err
	}
	keys := make([]string, len(list.Items))
	for i, g := range list.Items {
		keys[i] = g.Key
	}
	open, err := rd.TasksOfFixes(ctx, keys)
	if err != nil {
		return nil, err
	}
	places := map[string][]TaskPlace{}
	if len(open) > 0 {
		ids := make([]string, len(open))
		for i, t := range open {
			ids[i] = t.ID
		}
		list, err := rd.TaskPlaces(ctx, ids)
		if err != nil {
			return nil, err
		}
		for _, p := range list {
			places[p.TaskID] = append(places[p.TaskID], p)
		}
	}
	for _, g := range list.Items {
		row := InstallRow{FixGroup: g, Kernel: g.Fix.Kernel(), Due: DueSpanOf(g.DueAt, r.now)}
		if !r.all() {
			installed, err := rd.InstalledPackages(ctx, g.Fix, "")
			if err != nil {
				return nil, err
			}
			row.Installed = installed
			row.Command, row.CommandNote = UpdateOf(g.Fix, installed)
		}
		r.takenCare(&row, open, places)
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

// takenCare finds out how many machines of an update an open task has. A task about other
// machines is none for these, and one about two of them is none for the rest.
func (r *run) takenCare(row *InstallRow, open []Task, places map[string][]TaskPlace) {
	cared, waiting, most := map[string]bool{}, map[string]bool{}, 0
	for _, t := range open {
		if t.FixKey != row.Key || !t.State.Open() {
			continue
		}
		on, beside := 0, 0
		for _, p := range places[t.ID] {
			switch {
			case !r.here[p.MachineID]:
				beside++
			case p.Left:
				on++
				if cared[p.MachineID] = true; t.State == TaskWaiting {
					waiting[p.MachineID] = true
				}
			}
		}
		if on > most {
			ref := t.Ref()
			most, row.Task, row.Whole = on, &ref, beside == 0 && on >= row.Machines
		}
	}
	row.InTask, row.Waiting = min(len(cared), row.Machines), min(len(waiting), row.Machines)
}

func (r *run) blind(ctx context.Context, rd Reader) (*BlindBlock, error) {
	if _, err := r.boardMachines(ctx, rd); err != nil {
		return nil, err
	}
	list, err := issues(ctx, rd)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(x MachineIssue) bool { return !r.places[x.Machine.ID] })
	out := &BlindBlock{Total: len(list), Groups: append([]IssueGroup{}, GroupIssues(list)...), Machines: []MachineIssue{}}
	if len(list) <= MaxIssues {
		out.Machines = list
	}
	return out, nil
}

func (r *run) readLess(ctx context.Context, rd Reader) (*ReadLessBlock, error) {
	if _, err := r.boardMachines(ctx, rd); err != nil {
		return nil, err
	}
	yes := true
	list, err := rd.SelectedMachines(ctx, MachineSelection{Filter: &MachineFilter{Enabled: &yes, ReadLess: true}})
	if err != nil {
		return nil, err
	}
	out := &ReadLessBlock{Machines: []MachineRef{}}
	for _, m := range list {
		if r.places[m.ID] {
			if out.Total++; len(out.Machines) < MaxIssues {
				out.Machines = append(out.Machines, m.Ref())
			}
		}
	}
	return out, nil
}

func (r *run) trendBlock(ctx context.Context, rd Reader) (*TrendBlock, error) {
	days := startDays
	if r.q.View == StartManagement {
		days = longTrendDays
	}
	line, err := r.trend(ctx, rd, days)
	if err != nil {
		return nil, err
	}
	n, err := r.totals(ctx, rd)
	if err != nil {
		return nil, err
	}
	out := &TrendBlock{Days: line, Content: []ContentVersion{}, Apart: n.Exposed - line[len(line)-1].Total()}
	versions, err := rd.ContentVersions(ctx, Page{Limit: 50})
	for _, v := range versions.Items {
		if v.Opened > 0 && !v.ActivatedAt.Before(line[0].Day.Time()) {
			out.Content = append(out.Content, v)
		}
	}
	return out, err
}

func (r *run) movement(ctx context.Context, rd Reader) (*Movement, error) {
	if _, err := r.boardMachines(ctx, rd); err != nil {
		return nil, err
	}
	line, err := r.trend(ctx, rd, startMovement+1)
	if err != nil {
		return nil, err
	}
	// On a day on which nobody had looked there is no number, and a zero would say that
	// everything got worse since then.
	for len(line) > 1 && line[0].Checked == 0 {
		line = line[1:]
	}
	from, to := line[0].Day, line[len(line)-1].Day
	end := func(d Day) time.Time { return EndOfDay(d.Time()).Add(time.Second - time.Millisecond) }
	moves, err := rd.ExposedMoves(ctx, end(from), end(to))
	if err != nil {
		return nil, err
	}
	if !r.all() {
		moves = slices.DeleteFunc(moves, func(m ExposedMove) bool { return !r.places[m.Machine.ID] })
	}
	m := NewMovement(from, to, line[0].Total(), line[len(line)-1].Total(), moves)
	return &m, nil
}

func (r *run) groups(ctx context.Context, rd Reader) (*GroupsBlock, error) {
	g, err := groupFindings(ctx, counted{rd, r.cells}, GroupQuery{Filter: r.base, By: r.q.Group, Open: []string{}}, Page{Limit: MaxPageSize})
	if err != nil {
		return nil, err
	}
	if r.q.View == StartProgramme {
		// Late work first, and not the raw number: a team with more machines
		// would always lose.
		slices.SortStableFunc(g.Items, func(a, b Group) int { return b.Late - a.Late })
	}
	return &GroupsBlock{By: r.q.Group, Groups: g.Items[:min(len(g.Items), startGroups)], Total: g.Total}, nil
}

func (r *run) onTime(ctx context.Context, rd Reader) (*OnTimeBlock, error) {
	since, before := DayOf(r.now.AddDate(0, 0, -startPeriod)), time.Time{}
	out := &OnTimeBlock{Since: since, Cells: []OnTimeCell{}, Share: -1}
	if from, end, ok := QuarterDays(r.q.Period); ok {
		since, before = DayOf(from), end
		out.Since, out.Until = since, r.lastDayOf(end)
	}
	policy, err := rd.TargetPolicy(ctx)
	if err != nil && AsError(err).Code != CodeNotFound {
		return nil, err
	}
	out.Off, out.Policy = err != nil || policy.Off, policy.Version
	cells, exposed, err := rd.OnTime(ctx, r.base, since.Time(), before)
	if err != nil {
		return nil, err
	}
	out.Cells = append(out.Cells, cells...)
	add := func(sum *OnTimeCell, c OnTimeCell) {
		sum.Open, sum.Late, sum.MonthLate, sum.Met, sum.Missed = sum.Open+c.Open, sum.Late+c.Late, sum.MonthLate+c.MonthLate, sum.Met+c.Met, sum.Missed+c.Missed
		sum.Passed += c.Passed
	}
	for _, c := range out.Cells {
		add(&out.Sum, c)
	}
	if n := out.Sum.Dates(); n > 0 {
		out.Share = 100 * out.Sum.Met / n
	}
	for _, c := range exposed {
		add(&out.Exposed, c)
	}
	return out, nil
}

func (r *run) decisions(ctx context.Context, rd Reader) (*DecisionsBlock, error) {
	machines, err := r.boardMachines(ctx, rd)
	if err != nil {
		return nil, err
	}
	yes := true
	out := &DecisionsBlock{Ending: []Exception{}, Asked: []Request{}}
	tags := map[string]bool{}
	for _, m := range slices.Concat(machines, r.paused) {
		for _, t := range m.Tags {
			tags[tagKey(t)] = true
		}
	}
	soon := r.now.AddDate(0, 0, 30)
	for page := (Page{Limit: MaxPageSize}); ; { // the first one to end comes first
		list, err := rd.Exceptions(ctx, ExceptionFilter{InForce: &yes}, page)
		if err != nil {
			return nil, err
		}
		for _, x := range list.Items {
			switch {
			case r.all():
			case x.Machine != nil && !r.here[x.Machine.ID], x.Machine == nil && x.Tag != "" && !tags[tagKey(x.Tag)]:
				continue // about others
			}
			risk, ends := x.Kind == ExceptionAcceptedRisk, x.ExpiresAt.Before(soon)
			switch {
			case risk && ends:
				out.InForce, out.EndingRisks = out.InForce+1, out.EndingRisks+1
			case risk:
				out.InForce++
			case ends:
				out.EndingAlarms++
			}
			if ends && len(out.Ending) < startEvents {
				out.Ending = append(out.Ending, x)
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	list, err := issues(ctx, rd)
	if err != nil {
		return nil, err
	}
	for _, x := range list {
		if !r.places[x.Machine.ID] {
			continue
		}
		switch x.Trouble {
		case TroubleKeyWaits, TroubleKeyChanged:
			out.HostKeys++
		case TroubleNotSetUp:
			out.NotSetUp++
		}
	}
	for _, m := range machines {
		if m.Owner == "" {
			out.NoOwner++
		}
	}
	if len(r.base.Owners) == 0 {
		free := r.base
		free.NoOwner = true
		total, err := rd.TotalFindings(ctx, free, MaxTotal)
		if err != nil {
			return nil, err
		}
		out.NoOwnerFindings = total.N
	}
	asked, err := rd.Requests(ctx, time.Time{})
	if err != nil {
		return nil, err
	}
	out.Asked = append(out.Asked, asked[:min(len(asked), startEvents)]...)
	return out, nil
}

func (r *run) tasks(ctx context.Context, rd Reader) (*TasksBlock, error) {
	open := []TaskState{TaskToDo, TaskInProgress, TaskWaiting}
	list, all, v, err := tasksFor(ctx, rd, r.p, TaskFilter{States: open}, SortTaskUrgency, r.now)
	if err != nil {
		return nil, err
	}
	if !r.all() { // the page of an owner or a team has the tasks about its machines, and its own
		if _, err := r.boardMachines(ctx, rd); err != nil {
			return nil, err
		}
		places, err := rd.TaskPlaces(ctx, nil)
		if err != nil {
			return nil, err
		}
		about := map[string]bool{}
		for _, p := range places {
			about[p.TaskID] = about[p.TaskID] || r.here[p.MachineID]
		}
		other := func(t Task) bool {
			return !about[t.ID] && (r.q.TeamID == "" || t.Assignee.Team == nil || t.Assignee.Team.ID != r.q.TeamID)
		}
		list, all = slices.DeleteFunc(list, other), slices.DeleteFunc(slices.Clone(all), other)
	}
	out := &TasksBlock{Counts: countTasks(all, v, r.now), Teams: []TeamTasks{}, Mine: []Task{}, Waiting: []Task{}}
	teams, err := rd.Teams(ctx)
	if err != nil {
		return nil, err
	}
	place := map[string]int{}
	for _, t := range list {
		// A task of a person counts for the team of the person.
		var team *TeamRef
		if t.Assignee.Team != nil {
			team = t.Assignee.Team
		} else if u := t.Assignee.User; u != nil {
			if i := slices.IndexFunc(teams, func(x Team) bool { return x.has(u.ID) }); i >= 0 {
				ref := teams[i].Ref()
				team = &ref
			}
		}
		key := ""
		if team != nil {
			key = team.ID
		}
		i, known := place[key]
		if !known {
			i = len(out.Teams)
			place[key] = i
			out.Teams = append(out.Teams, TeamTasks{Team: team})
		}
		x := &out.Teams[i]
		switch t.State {
		case TaskToDo:
			x.ToDo++
		case TaskInProgress:
			x.InProgress++
		case TaskWaiting:
			x.Waiting++
		}
		if t.Overdue(r.now) {
			x.Late++
		}
		own := TaskFilter{MyTeam: true}.matches(t, v, r.now)
		if r.q.TeamID != "" {
			own = key == r.q.TeamID
		}
		if r.q.View == StartWork && own {
			if t.State == TaskWaiting && len(out.Waiting) < startTasks {
				out.Waiting = append(out.Waiting, t)
			} else if t.State != TaskWaiting && len(out.Mine) < startTasks {
				out.Mine = append(out.Mine, t)
			}
		}
	}
	if r.q.View == StartProgramme {
		if err := r.withoutTask(ctx, rd, teams, place, out); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(out.Teams, func(a, b TeamTasks) int {
		return cmp.Or(b.Late-a.Late, b.ToDo+b.InProgress+b.Waiting-a.ToDo-a.InProgress-a.Waiting, b.NoTask-a.NoTask)
	})
	ended, err := rd.EndedTasks(ctx, r.now.AddDate(0, 0, -TaskEndedDays), maxEndedListed)
	if err != nil {
		return nil, err
	}
	out.Done = count(ended, func(t Task) bool { return t.State == TaskDone })
	for page := (Page{Limit: MaxPageSize}); ; {
		schedules, err := rd.Schedules(ctx, page)
		if err != nil {
			return nil, err
		}
		for _, x := range schedules.Items {
			if x.Enabled {
				out.NextScanAt = earlier(out.NextScanAt, x.NextRunAt)
			}
		}
		if page.Cursor = schedules.Next; page.Cursor == "" {
			return out, nil
		}
	}
}

// withoutTask counts the exposed findings of which no open task takes care, by team as
// its page counts them. A finding can belong to two teams and counts for both.
func (r *run) withoutTask(ctx context.Context, rd Reader, teams []Team, place map[string]int, out *TasksBlock) error {
	f, no := r.base, false
	f.InTask, f.Verdicts = &no, []model.Verdict{model.VerdictExposed}
	cells, err := rd.GroupCells(ctx, f, ByOwner, ByNothing)
	if err != nil {
		return err
	}
	byOwner := map[string]int{}
	for _, c := range cells {
		n := &GroupNumbers{Verdicts: map[model.Verdict]int{}}
		n.add(c)
		byOwner[FoldKey(ByOwner, c.Key)] += n.Exposed
		out.NoTask += n.Exposed
	}
	if out.NoTask == 0 {
		return nil
	}
	taken := map[string]bool{}
	var tagged []string // machines that belong to a team by a tag, too
	for _, t := range teams {
		n := 0
		for _, o := range t.Owners {
			taken[FoldKey(ByOwner, o)] = true
			n += byOwner[FoldKey(ByOwner, o)]
		}
		if len(t.Tags) > 0 {
			ids, err := rd.MachinesOfTeam(ctx, t.ID)
			if err != nil {
				return err
			}
			tagged, n = append(tagged, ids...), 0
			if ids = r.within(ids); len(ids) > 0 {
				g := f
				g.Machines = ids
				total, err := rd.TotalFindings(ctx, g, MaxTotal)
				if err != nil {
					return err
				}
				n = total.N
			}
		}
		i, known := place[t.ID]
		if !known {
			if n == 0 {
				continue
			}
			ref := t.Ref()
			i, out.Teams = len(out.Teams), append(out.Teams, TeamTasks{Team: &ref})
		}
		out.Teams[i].NoTask = n
	}
	var rest []string
	nobody := false
	for o, n := range byOwner {
		if n > 0 && !taken[o] {
			out.NoTaskNoTeam += n
			if rest = append(rest, o); o == "" {
				nobody = true
			}
		}
	}
	if tagged = r.within(tagged); len(tagged) > 0 && len(rest) > 0 {
		g := f
		g.Machines, g.Owners, g.NoOwner = tagged, slices.DeleteFunc(rest, func(o string) bool { return o == "" }), nobody
		total, err := rd.TotalFindings(ctx, g, MaxTotal)
		if err != nil {
			return err
		}
		out.NoTaskNoTeam -= total.N
	}
	if i, known := place[""]; known {
		out.Teams[i].NoTask = out.NoTaskNoTeam
	} else if out.NoTaskNoTeam > 0 {
		out.Teams = append(out.Teams, TeamTasks{NoTask: out.NoTaskNoTeam})
	}
	return nil
}

// within keeps the machines that the filter of the page leaves.
func (r *run) within(ids []string) []string {
	if len(r.base.Machines) == 0 {
		return ids
	}
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !slices.Contains(r.base.Machines, id) })
}

// lastDayOf is the last day of a period that ends before a time, and at most today.
func (r *run) lastDayOf(end time.Time) Day {
	if end.After(r.now) {
		return DayOf(r.now)
	}
	return DayOf(end.Add(-time.Second))
}

// activityFilter is the filter of the page for the time line.
func (r *run) activityFilter() ActivityFilter {
	f := ActivityFilter{}
	if len(r.base.Tags) > 0 {
		f.Tag = r.base.Tags[0]
	} else if len(r.base.Owners) > 0 {
		f.Owner = r.base.Owners[0]
	}
	return f
}

func (r *run) lastDay(ctx context.Context, rd Reader) (*ActivityBlock, error) {
	f := r.activityFilter()
	f.Days = 2
	if r.q.View == StartAudit {
		f.Days, f.Kinds, f.bare = startDays, []ActivityKind{ActivityPerson, ActivityAccess}, true
		if from, end, ok := QuarterDays(r.q.Period); ok {
			if end.After(r.now) {
				end = r.now
			}
			f.To, f.Days = end, max(1, int(math.Ceil(end.Sub(from).Hours()/24)))
		}
	}
	page, err := r.s.activity.list(ctx, rd, r.p, f, Page{Limit: MaxPageSize})
	if err != nil {
		return nil, err
	}
	out := &ActivityBlock{Entries: []ActivityEntry{}}
	for _, e := range page.Items {
		if r.q.View == StartAudit || r.now.Sub(e.At) <= 24*time.Hour {
			if out.Total++; len(out.Entries) < startEvents {
				out.Entries = append(out.Entries, e)
			}
		}
	}
	if r.q.View == StartAudit {
		out.Total = page.Total
	}
	return out, nil
}

func (r *run) news(ctx context.Context, rd Reader) (*NewsBlock, error) {
	out := &NewsBlock{Entries: []ActivityEntry{}, Items: []InboxItem{}}
	var err error
	if r.p.UserID != "" {
		if out.Since, err = rd.LastVisit(ctx, r.p.UserID); err != nil {
			return nil, err
		}
	}
	if out.Since.IsZero() {
		out.First, out.Since = true, r.now.AddDate(0, 0, -1)
	}
	// Somebody who was away for a season gets the last three months.
	if oldest := r.now.AddDate(0, 0, 1-MaxActivityDays); out.Since.Before(oldest) {
		out.Since = oldest
	}
	f := r.activityFilter()
	f.Days = min(int(DayOf(r.now).Time().Sub(DayOf(out.Since).Time())/(24*time.Hour))+1, MaxActivityDays)
	f.Kinds = []ActivityKind{ActivityScan, ActivityFinding, ActivityAccess, ActivityContent, ActivityAttackers}
	f.bare = true
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := r.s.activity.list(ctx, rd, r.p, f, page)
		if err != nil {
			return nil, err
		}
		for _, e := range list.Items {
			if !e.At.After(out.Since) {
				list.Next = ""
				break
			}
			if e.Kind == ActivityScan {
				out.Opened, out.Closed = out.Opened+e.Opened, out.Closed+e.Closed
				if !e.Problem {
					continue // the numbers say it
				}
			}
			if out.Total++; len(out.Entries) < startEvents {
				out.Entries = append(out.Entries, e)
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	if r.p.UserID == "" {
		return out, nil
	}
	items, err := rd.InboxItems(ctx, r.p.UserID, Page{Limit: startEvents})
	for _, x := range items.Items {
		if !x.Read && x.At.After(out.Since) {
			out.Items = append(out.Items, x)
		}
	}
	return out, err
}

func (r *run) content(ctx context.Context, rd Reader) (*ContentBlock, error) {
	out := &ContentBlock{Status: r.status, FalseAlarms: []FalseAlarms{}}
	scans, err := rd.Scans(ctx, ScanFilter{Kind: KindScan, States: []ScanState{ScanCompleted, ScanCompletedWithErrors}}, Page{Limit: 1})
	if err != nil {
		return nil, err
	}
	if len(scans.Items) > 0 {
		out.ScanID = scans.Items[0].ID
		if out.FailedMachines, out.FailedDetections, err = rd.FailedIn(ctx, out.ScanID); err != nil {
			return nil, err
		}
	}
	alarms := map[string]int{}
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := rd.Exceptions(ctx, ExceptionFilter{Kind: ExceptionFalseAlarm}, page)
		if err != nil {
			return nil, err
		}
		page.Cursor = list.Next
		for _, x := range list.Items {
			if r.now.Sub(x.CreatedAt) > startDays*24*time.Hour {
				page.Cursor = "" // the newest come first
				break
			}
			alarms[x.DetectionID]++
		}
		if page.Cursor == "" {
			break
		}
	}
	for id, n := range alarms {
		out.FalseAlarms = append(out.FalseAlarms, FalseAlarms{id, n})
	}
	slices.SortFunc(out.FalseAlarms, func(a, b FalseAlarms) int {
		return cmp.Or(b.N-a.N, cmp.Compare(a.DetectionID, b.DetectionID))
	})
	out.FalseAlarms = out.FalseAlarms[:min(len(out.FalseAlarms), startEvents)]
	return out, nil
}

func (r *run) coverage(ctx context.Context, rd Reader) (*CoverageBlock, error) {
	y, m, _ := r.now.UTC().Date()
	from, to := time.Date(y, m, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1-startMonths, 0), r.now
	out := &CoverageBlock{Period: r.q.Period, Periods: []string{}}
	if first, end, ok := QuarterDays(r.q.Period); ok {
		if from = first; end.Before(to) {
			to = end.Add(-time.Millisecond)
		}
		if from.After(r.now) {
			return nil, Invalidf("period", "This quarter has not begun.")
		}
	}
	// A quarter can be asked for from the one on in which the first machine came.
	for t := time.Date(y, (m-1)/3*3+1, 1, 0, 0, 0, 0, time.UTC); len(out.Periods) < startQuarters; t = t.AddDate(0, -3, 0) {
		p, err := rd.Population(ctx, t, t.AddDate(0, 3, 0).Add(-time.Millisecond))
		if err != nil {
			return nil, err
		}
		if p.Start+p.Added == 0 {
			break
		}
		out.Periods = append(out.Periods, QuarterName(t))
	}
	var err error
	if out.Population, err = rd.Population(ctx, from, to); err != nil {
		return nil, err
	}
	if out.Months, err = rd.ScanMonths(ctx, from); err != nil {
		return nil, err
	}
	last := to.UTC().Format("2006-01")
	out.Months = slices.DeleteFunc(out.Months, func(x CoverageMonth) bool { return x.Month > last })
	place := map[string]int{}
	for i, x := range out.Months {
		place[x.Month] = i
	}
	for t := from; !t.After(to); t = t.AddDate(0, 1, 0) {
		k := t.Format("2006-01")
		if _, ok := place[k]; !ok {
			place[k] = len(out.Months)
			out.Months = append(out.Months, CoverageMonth{Month: k}) // a month without a scan is a gap, and stands there
		}
		end := t.AddDate(0, 1, 0).Add(-time.Millisecond)
		if end.After(to) {
			end = to
		}
		if out.Months[place[k]].Population, err = rd.Population(ctx, t, end); err != nil {
			return nil, err
		}
	}
	// The day before is the number at the start.
	line, err := rd.Trend(ctx, SpanFilter{Verdicts: []model.Verdict{model.VerdictExposed}}, DayOf(from.AddDate(0, 0, -1)), DayOf(to), FreshDays)
	if err != nil {
		return nil, err
	}
	for i := 1; i < len(line); i++ {
		at, ok := place[string(line[i].Day)[:7]]
		if !ok {
			continue
		}
		m := out.Months[at].Exposed
		if m == nil {
			m = &ExposedMonth{Start: line[i-1].Total(), End: line[i].Total()}
			if line[i-1].Checked == 0 {
				if line[i].Checked == 0 {
					continue // nobody looked, so nobody knows
				}
				// What the first scan found was there before.
				m.Start, m.Since = m.End, line[i].Day
			}
			if out.Months[at].Exposed = m; m.Since != "" {
				continue
			}
		}
		for _, n := range line[i].Opened {
			m.New += n
		}
		m.Repaired, m.End = m.Repaired+line[i].Fixed, line[i].Total()
		m.Other = m.End - m.Start - m.New + m.Repaired
	}
	for _, d := range line[1:] {
		i, ok := place[string(d.Day)[:7]]
		if !ok || d.Machines == d.Checked {
			continue
		}
		x := &out.Months[i]
		if x.Gaps++; d.Machines-d.Checked > x.WorstMachines {
			x.WorstMachines, x.WorstDay = d.Machines-d.Checked, d.Day
		}
	}
	slices.SortFunc(out.Months, func(a, b CoverageMonth) int { return cmp.Compare(b.Month, a.Month) })
	return out, nil
}

func (r *run) reports(ctx context.Context, rd Reader) (*ReportsBlock, error) {
	out := &ReportsBlock{Ready: []Report{}}
	list, err := rd.Reports(ctx, Page{Limit: DefaultPageSize})
	if err != nil {
		return nil, err
	}
	for _, x := range list.Items {
		if x.State == ReportReady && len(out.Ready) < startReports {
			out.Ready = append(out.Ready, x)
		}
	}
	if !r.p.Roles.Has(RoleOperator) {
		return out, nil // the list of plans needs operator
	}
	for page := (Page{Limit: MaxPageSize}); ; {
		plans, err := rd.ReportPlans(ctx, page)
		if err != nil {
			return nil, err
		}
		for _, x := range plans.Items {
			if x.Enabled && !x.NextRunAt.IsZero() && (out.NextAt.IsZero() || x.NextRunAt.Before(out.NextAt)) {
				out.NextName, out.NextAt = x.Name, x.NextRunAt
			}
		}
		if page.Cursor = plans.Next; page.Cursor == "" {
			return out, nil
		}
	}
}

func (r *run) closed(ctx context.Context, rd Reader) (*ClosedBlock, error) {
	n, err := r.totals(ctx, rd)
	if err != nil {
		return nil, err
	}
	f := r.base
	f.States, f.ClosedWithin = []FindingState{FindingResolved}, startClosed
	out := &ClosedBlock{Days: startClosed, Open: n.Findings, ByVersion: n.ByVersion}
	if from, end, ok := QuarterDays(r.q.Period); ok {
		f.ClosedWithin, f.ClosedSince, f.ClosedBefore = 0, from, end
		out.From, out.To = DayOf(from), r.lastDayOf(end)
	}
	total, err := rd.TotalFindings(ctx, f, MaxTotal)
	if err != nil {
		return nil, err
	}
	list, err := rd.Findings(ctx, f, SortFindingClosed, Descending, Page{Limit: startReports})
	out.Closed, out.First = total.N, list.Items
	return out, err
}
