package core

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/model"
)

// Actions of vulnerabilities in the audit log. Status, person and date are changes of the
// task behind them, and accepting a risk makes exceptions, so these have their own.
const (
	ActionVulnAccept Action = "vulnerability.accept"
	ActionVulnReopen Action = "vulnerability.reopen"
	ActionVulnCheck  Action = "vulnerability.check"
)

// VulnService implements Vulnerabilities.
type VulnService struct {
	UnimplementedVulnerabilities
	store    Store
	engine   Engine
	content  VulnContent
	tasks    *TaskService
	scans    Scans
	notifier Notifier
	now      func() time.Time
	step     int // findings that one transaction decides about

	// trend is the history of past days, which does not change any more.
	trend struct {
		sync.Mutex
		first  Day
		points map[Day]SeverityCounts
	}
}

// VulnContent is what the service asks the content.
type VulnContent interface {
	ActiveDetection(id string) *model.Detection
	// Automatic reports whether an active detection is one that no person has read.
	Automatic(id string) bool
	AttackSources() ([]model.AttackSource, string)
}

// NewVulnService makes the service.
func NewVulnService(store Store, engine Engine, content VulnContent, tasks *TaskService, scans Scans, notifier Notifier, now func() time.Time) *VulnService {
	return &VulnService{store: store, engine: engine, content: content, tasks: tasks, scans: scans, notifier: notifier, now: clock(now), step: atOneStep}
}

// thing is a vulnerability while it is put together.
type thing struct {
	Vulnerability
	fix   Fix // of the thing
	open  int // findings that are open, and those of them that wait for the maker
	waits int
	// worst has the rank of the worst rating that counts, and of any.
	counting, any int
	accepted, off int // findings under an exception, those of them that are false alarms
	kinds         map[FixKind]bool
	past          []TaskRef // the work that ended with a proof
	hosts         int       // machines that have something of it, also those that only wait for the maker
	later         []string  // the versions behind Beyond
	// says counts the open findings by answer, rates those whose answer counts by the rank of their
	// severity, and rest the others. unread has the same numbers of those that rest on a detection
	// that no person has read, and own of those that nobody else has found.
	says, unread, own thingCounts
}

type thingCounts struct{ says, rates, rest [8]int }

// unreadAnswer reports whether the most urgent answer about a thing comes from detections alone that
// no person has read.
func (t *thing) unreadAnswer() bool {
	return t.unread.alone(t.says.says, t.unread.says, t.Answer.Place())
}

// rated reports whether the severity of a thing is that of some of its findings alone.
func (t *thing) rated(by *thingCounts) bool {
	if t.counting >= 0 {
		return by.alone(t.says.rates, by.rates, t.counting)
	}
	return t.any >= 0 && by.alone(t.says.rest, by.rest, t.any)
}

func (*thingCounts) alone(all, some [8]int, at int) bool { return all[at] > 0 && some[at] >= all[at] }

// behind reports whether nobody but such detections has found what gives a thing its severity.
// Everything else with this severity stands before it: nobody can push what persons and the makers
// say out of a list with false alarms.
func (t *thing) behind() bool { return t.rated(&t.own) }

// count adds findings. said is set when the answer is theirs, and rated when the severity is.
func (c *thingCounts) count(answer Answer, severity model.Level, said, rated bool, n int) {
	if said {
		c.says[answer.Place()] += n
	}
	switch {
	case !rated:
	case answer.Counts():
		c.rates[max(severity.Rank(), 0)] += n
	default:
		c.rest[max(severity.Rank(), 0)] += n
	}
}

// decided reports whether everything is under an exception.
func (t *thing) decided() bool { return t.open == 0 && t.accepted > 0 }

// VulnKey is the address of the vulnerability that a fix belongs to.
func VulnKey(f Fix) string { return f.Thing().Key() }

// things puts all vulnerabilities together that a filter of machines leaves. They have no
// numbers of machines and CVEs yet: detail fills them in for the rows of a page.
func (s *VulnService) things(ctx context.Context, r Reader, base FindingFilter) (map[Fix]*thing, error) {
	cells, err := r.VulnCells(ctx, base)
	if err != nil {
		return nil, err
	}
	out := map[Fix]*thing{}
	add := func(c VulnCell, covered bool) {
		fix := c.Fix.Thing()
		t := out[fix]
		if t == nil {
			t = &thing{fix: fix, counting: -1, any: -1, kinds: map[FixKind]bool{}}
			t.Key, t.Status, t.Answer = fix.Key(), VulnOpen, AnswerNotInUse
			out[fix] = t
		}
		if c.Status != FindingOpen {
			t.accepted += c.N
			if c.Status == FindingFalseAlarm {
				t.off += c.N
			}
			if !covered {
				return
			}
		} else {
			t.open += c.N
			t.says.count(c.Answer, c.Severity, true, true, c.N)
			if c.Fix.Kind.Waits() {
				t.waits += c.N
			}
		}
		t.kinds[c.Fix.Kind] = true
		t.Attacked = t.Attacked || c.Attacked
		if c.Answer.Place() < t.Answer.Place() {
			t.Answer = c.Answer
		}
		if t.any = max(t.any, c.Severity.Rank()); c.Answer.Counts() {
			t.counting = max(t.counting, c.Severity.Rank())
		}
	}
	for _, c := range cells {
		add(c, false)
	}
	// What is decided shows what was decided about. Its cells did not count so far.
	for _, c := range cells {
		if t := out[c.Fix.Thing()]; c.Status != FindingOpen && t.open == 0 {
			t.accepted, t.off = t.accepted-c.N, t.off-map[bool]int{true: c.N}[c.Status == FindingFalseAlarm]
			add(c, true)
		}
	}
	unread, err := r.VulnUnread(ctx, base)
	if err != nil {
		return nil, err
	}
	for _, c := range unread {
		if t := out[c.Fix.Thing()]; t != nil {
			t.unread.count(c.Answer, c.Severity, c.Says, c.Rates, c.N)
			t.own.count(c.Answer, c.Severity, c.Own, c.Own, c.N)
		}
	}
	for _, t := range out {
		rank := t.counting
		if rank < 0 {
			rank = t.any
		}
		t.Severity, t.UnreadRating = levelAt(rank), t.unreadAnswer() || t.rated(&t.unread)
		for _, k := range fixOrder {
			if t.kinds[k] {
				t.Fix = t.fix
				t.Fix.Kind = k
				break
			}
		}
		t.Kind, t.Name = t.Fix.Work(), ProgramName(t.fix.Package)
		if t.decided() {
			if t.Status = VulnAccepted; t.off == t.accepted {
				t.Status = VulnFalseAlarm
			}
		}
	}
	dates, err := r.VulnDates(ctx, base)
	if err != nil {
		return nil, err
	}
	for _, d := range dates {
		if t := out[d.Fix.Thing()]; t != nil && t.open > 0 {
			t.DueAt, t.Internet, t.FirstSeenAt = earlier(t.DueAt, d.DueAt), t.Internet || d.Internet, earlier(t.FirstSeenAt, d.FirstSeen)
		}
	}
	return out, nil
}

func levelAt(rank int) model.Level {
	for _, l := range model.Levels() {
		if l.Rank() == rank {
			return l
		}
	}
	return model.LevelUnknown
}

// withCare says who takes care of things: on the machines that base leaves, and on no
// others. A task for two machines of one team is none for the page of another team.
func (s *VulnService) withCare(ctx context.Context, r Reader, base FindingFilter, things map[Fix]*thing) error {
	machine := ""
	if len(base.Machines) == 1 {
		machine = base.Machines[0]
	}
	tasks, err := r.OpenTasks(ctx, machine)
	if err != nil || len(tasks) == 0 {
		return err
	}
	byID := map[string]Task{}
	var ids []string
	narrow := base
	narrow.States, narrow.Fixes = []FindingState{FindingOpen}, nil
	for _, x := range tasks {
		if t := things[x.Fix.Thing()]; t != nil && t.open > 0 && x.State.Open() {
			byID[x.ID], ids = x, append(ids, x.ID)
			narrow.Fixes = append(narrow.Fixes, keysOfFixes(t.fix.Parts())...)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	places, err := r.TaskPlaces(ctx, ids)
	if err != nil {
		return err
	}
	needs := map[Fix]map[string]bool{}
	for part := range slices.Chunk(slices.Compact(slices.Sorted(slices.Values(narrow.Fixes))), 900) {
		q := narrow
		q.Fixes = part
		cells, err := r.GroupCells(ctx, q, ByFix, ByMachine)
		if err != nil {
			return err
		}
		for _, c := range cells {
			fix, err := ParseFixKey(c.Key)
			if err != nil || c.N == 0 {
				continue
			}
			if fix = fix.Thing(); needs[fix] == nil {
				needs[fix] = map[string]bool{}
			}
			needs[fix][c.Sub] = true
		}
	}
	on := map[string]int{}
	cared := map[Fix]map[string]bool{}
	for _, p := range places {
		x := byID[p.TaskID]
		if fix := x.Fix.Thing(); p.Left && needs[fix][p.MachineID] {
			on[p.TaskID]++
			if cared[fix] == nil {
				cared[fix] = map[string]bool{}
			}
			cared[fix][p.MachineID] = true
		}
	}
	slices.SortStableFunc(tasks, func(a, b Task) int { return on[b.ID] - on[a.ID] })
	for _, x := range tasks { // the one with the most machines comes first
		if on[x.ID] == 0 {
			continue
		}
		t := things[x.Fix.Thing()]
		switch {
		case len(t.Care.Tasks) == 0 || t.Care.Assignee.Nobody():
			t.Care.Assignee = x.Assignee
		case !x.Assignee.Nobody() && x.Assignee.Key() != t.Care.Assignee.Key():
			t.Care.Others++
		}
		t.Care.Tasks, t.Care.InTask = append(t.Care.Tasks, x.Ref()), len(cared[t.fix])
		if x.State != TaskToDo {
			t.Status = VulnInProgress
		}
	}
	return nil
}

// withPast says who took care of things that a scan has found repaired. Their tasks have ended,
// so withCare does not know them, and a page would say that nobody had it. Where base chooses
// one machine the task has to have it, and for the machines of an owner or a tag nobody is
// named.
func (s *VulnService) withPast(ctx context.Context, r Reader, base FindingFilter, things []*thing) error {
	if len(things) == 0 || len(base.Owners)+len(base.Tags) > 0 || len(base.Machines) > 1 {
		return nil
	}
	ended, err := r.EndedTasks(ctx, s.now().AddDate(0, 0, -VulnFixedDays), MaxOpenTasks)
	if err != nil {
		return err
	}
	byFix := map[Fix]*thing{}
	for _, t := range things {
		byFix[t.fix] = t
	}
	var done []Task
	for _, x := range ended { // the last one first
		if byFix[x.Fix.Thing()] != nil && x.State == TaskDone {
			done = append(done, x)
		}
	}
	for _, x := range done {
		if len(base.Machines) == 1 {
			places, err := r.TaskMachines(ctx, x.ID)
			if err != nil {
				return err
			}
			if !slices.ContainsFunc(places, func(m TaskMachine) bool { return m.Machine.ID == base.Machines[0] }) {
				continue
			}
		}
		t := byFix[x.Fix.Thing()]
		if t.past = append(t.past, x.Ref()); t.Status == VulnFixed && t.Care.Assignee.Nobody() {
			t.Care.Assignee = x.Assignee
		}
	}
	return nil
}

// before is the order of the list (DECISIONS 2 of design A): where nothing can get at any
// flaw comes last, then late, severity, used in attacks, answer, reachable from the
// internet, and the date. Among those that are late, how late comes before the answer: a
// column that says "8 days late" above "67 days late" looks wrong. What only detections rate so
// that no person has read comes behind the others of its severity, also when it is late.
func before(now time.Time) func(a, b *thing) int {
	first := func(a, b bool) int {
		switch {
		case a == b:
			return 0
		case a:
			return -1
		}
		return 1
	}
	return func(a, b *thing) int {
		late := 0
		if a.Late(now) && b.Late(now) {
			late = strings.Compare(string(DayOf(a.DueAt)), string(DayOf(b.DueAt)))
		}
		x, y := a.behind(), b.behind()
		return cmp.Or(first(a.Answer.Counts(), b.Answer.Counts()), first(a.Late(now) && !x, b.Late(now) && !y), b.Severity.Rank()-a.Severity.Rank(), first(!x, !y), first(a.Attacked, b.Attacked), late, a.Answer.Place()-b.Answer.Place(),
			first(a.Internet, b.Internet), first(!a.DueAt.IsZero(), !b.DueAt.IsZero()), a.DueAt.Compare(b.DueAt), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.fix.join(), b.fix.join()))
	}
}

// fixed are the things that scans have found repaired in the last days and of which nothing is open
// that somebody could do. What was ruled out is not among them: nobody has repaired it.
func (s *VulnService) fixed(ctx context.Context, r Reader, base FindingFilter, things map[Fix]*thing) ([]*thing, error) {
	out, err := s.closed(ctx, r, base, things)
	return slices.DeleteFunc(out, func(t *thing) bool { return t.RuledOut }), err
}

// closed are the fixed things with those that were ruled out. They have a page too.
func (s *VulnService) closed(ctx context.Context, r Reader, base FindingFilter, things map[Fix]*thing) ([]*thing, error) {
	closed, err := r.VulnClosedAll(ctx, base, s.now().AddDate(0, 0, -VulnFixedDays))
	if err != nil {
		return nil, err
	}
	found := map[Fix]*thing{}
	var out []*thing
	for _, c := range closed {
		fix := c.Fix.Thing()
		if t := things[fix]; t != nil && (t.open > t.waits || t.accepted > 0) {
			continue
		}
		t := found[fix]
		if t == nil {
			t = &thing{fix: fix, any: -1}
			t.Key, t.Status, t.Fix, t.Name, t.Answer = fix.Key(), VulnFixed, c.Fix, ProgramName(fix.Package), AnswerNotChecked
			t.Kind, t.FixedAt, t.Names, t.RuledOut = c.Fix.Work(), c.At, []MachineRef{c.Machine}, c.RuledOut
			found[fix], out = t, append(out, t)
		}
		t.any, t.Attacked, t.Machines = max(t.any, c.Severity.Rank()), t.Attacked || c.Attacked, max(t.Machines, c.Machines)
		if t.RuledOut && !c.RuledOut { // another part of it was repaired, and that counts
			t.FixedAt, t.Names, t.RuledOut, t.CVEs.NotChecked = c.At, []MachineRef{c.Machine}, false, 0
		}
		if t.Severity = levelAt(t.any); t.RuledOut == c.RuledOut {
			t.CVEs.NotChecked += c.CVEs
		}
	}
	slices.SortStableFunc(out, func(a, b *thing) int { return b.FixedAt.Compare(a.FixedAt) })
	return out, s.withPast(ctx, r, base, out)
}

// detail fills in what only the rows of a page show.
func (s *VulnService) detail(ctx context.Context, r Reader, base FindingFilter, rows []*thing) error {
	for decided := range 2 { // what is open, and what is decided
		var part []*thing
		var fixes []Fix
		for _, t := range rows {
			if t.Status != VulnFixed && t.decided() == (decided == 1) {
				part, fixes = append(part, t), append(fixes, t.fix)
			}
		}
		if len(part) == 0 {
			continue
		}
		f := base
		if f.States = []FindingState{FindingOpen}; decided == 1 {
			f.States = []FindingState{FindingAccepted, FindingFalseAlarm}
		}
		places, err := r.VulnPlaces(ctx, f, fixes)
		if err != nil {
			return err
		}
		counts, err := r.VulnFlawCounts(ctx, f, fixes)
		if err != nil {
			return err
		}
		for i, t := range part {
			p := places[i]
			t.on(p)
			t.FixedVersion, t.Versions, t.Unread, t.later, t.FirstSeenAt, t.hosts = p.FixedVersion, p.Versions, p.Unread, p.Later, p.FirstSeen, p.Machines
			t.CVEs, t.Left = AnswerCounts{}, AnswerCounts{}
		}
		if decided == 0 {
			if err := s.needed(ctx, r, f, part); err != nil {
				return err
			}
		}
		for _, c := range counts {
			part[c.Thing].CVEs.Add(c.Answer, c.N)
		}
		if err := leftOf(ctx, r, f, part); err != nil {
			return err
		}
		if err := closesUnread(ctx, r, f, part); err != nil {
			return err
		}
		if decided == 1 {
			for _, t := range part {
				if t.Until, _, _, err = s.decision(ctx, r, t.fix); err != nil {
					return err
				}
			}
		}
	}
	for _, t := range rows {
		if t.Status != VulnFixed && (t.Kind == VulnSetting || t.Fix.Kind == FixRelease || t.Name == "") {
			flaws, err := r.VulnFlaws(ctx, base, t.fix)
			if err != nil {
				return err
			}
			if sortFlaws(flaws); len(flaws) > 0 {
				t.FlawID = flaws[0].ID
				if len(flaws) == 1 {
					t.Flaw = flaws[0].Title
				}
			}
		}
		t.say(s.settingOf(t.FlawID))
	}
	return nil
}

// leftOf counts what of each thing stays open when somebody has done everything that can be done:
// what waits for its maker, and what only a detection that no person has read calls repaired, in a
// later version than the one to install.
func leftOf(ctx context.Context, r Reader, f FindingFilter, things []*thing) error {
	var mixed []*thing
	var fixes []Fix
	f.Fixes = nil
	for _, t := range things {
		switch {
		case t.waits > 0 && t.waits == t.open:
			t.Left = t.CVEs
		case len(t.later) > 0:
			if err := t.leftLater(ctx, r, f); err != nil {
				return err
			}
		case t.waits == 0:
		default:
			mixed, fixes, f.Fixes = append(mixed, t), append(fixes, t.fix), append(f.Fixes, t.waiting()...)
		}
	}
	if len(mixed) == 0 {
		return nil
	}
	counts, err := r.VulnFlawCounts(ctx, f, fixes)
	for _, c := range counts {
		mixed[c.Thing].Left.Add(c.Answer, c.N)
	}
	for _, t := range mixed {
		t.Waiting = t.Left.Total()
	}
	return err
}

// closesUnread counts what of the flaws that end apply by the word of a detection alone that no
// person has read.
func closesUnread(ctx context.Context, r Reader, f FindingFilter, things []*thing) error {
	var some []*thing
	var fixes []Fix
	f.Fixes = nil
	for _, t := range things {
		if t.unread.says[AnswerYes.Place()] > 0 && t.Closes() > 0 {
			some, fixes, f.Fixes = append(some, t), append(fixes, t.fix), append(f.Fixes, t.fix.doable()...)
		}
	}
	if len(some) == 0 {
		return nil
	}
	counts, err := r.VulnYesUnread(ctx, f, fixes)
	if err != nil {
		return err
	}
	for i, t := range some {
		for version, n := range counts[i] {
			if !slices.Contains(t.later, version) { // those stay open
				t.ClosesUnread += n
			}
		}
		t.ClosesUnread = min(t.ClosesUnread, t.Closes())
	}
	return nil
}

// waiting are the keys of the parts of a thing that wait for the maker.
func (t *thing) waiting() (out []string) {
	for _, part := range t.fix.Parts() {
		if part.Kind.Waits() && t.kinds[part.Kind] {
			out = append(out, part.Key())
		}
	}
	return out
}

// leftLater is leftOf for a thing with flaws that are beyond its update. A flaw that waits on one
// machine and is beyond on another one counts once. Few things are like this.
func (t *thing) leftLater(ctx context.Context, r Reader, f FindingFilter) error {
	left := map[string]Answer{}
	add := func(list []VulnFlaw) {
		for _, x := range list {
			if was, known := left[x.ID]; !known || x.Answer.Place() < was.Place() {
				left[x.ID] = x.Answer
			}
		}
	}
	f.Fixes = nil // those of another thing
	later, err := r.VulnLater(ctx, f, t.fix, t.later)
	if err != nil {
		return err
	}
	if add(later); t.waits > 0 {
		f.Fixes = t.waiting()
		waits, err := r.VulnFlaws(ctx, f, t.fix)
		if err != nil {
			return err
		}
		add(waits)
		t.Waiting = len(waits)
	}
	t.Beyond = len(later)
	for _, a := range left {
		t.Left.Add(a, 1)
	}
	return nil
}

// on takes over on which machines it is.
func (t *thing) on(p VulnPlace) {
	t.Machines, t.Names, t.Paused, t.NotChecked, t.Internet = p.Machines, p.Names, p.Paused, p.NotChecked, p.Internet
}

// needed counts the machines on which somebody can do something. Almost every package has flaws
// that wait for the maker, so without this a machine that has the update would count for as long
// as any of them is open, and nobody would see that the work goes on.
func (s *VulnService) needed(ctx context.Context, r Reader, f FindingFilter, things []*thing) error {
	var some []*thing
	var fixes []Fix
	f.Fixes = nil
	for _, t := range things {
		if t.waits == 0 || t.Kind == VulnWaits {
			continue
		}
		some, fixes, f.Fixes = append(some, t), append(fixes, t.fix), append(f.Fixes, t.fix.doable()...)
	}
	if len(some) == 0 {
		return nil
	}
	places, err := r.VulnPlaces(ctx, f, fixes)
	if err != nil {
		return err
	}
	for i, t := range some {
		t.on(places[i])
	}
	return nil
}

// decision is the exception that holds for a thing: its end, its reason, who made it.
func (s *VulnService) decision(ctx context.Context, r Reader, fix Fix) (until time.Time, reason string, by Actor, err error) {
	list, err := r.Findings(ctx, fix.Filter(FindingFilter{States: []FindingState{FindingAccepted, FindingFalseAlarm}}), SortFindingUrgency, Descending, Page{Limit: 1})
	if err != nil || len(list.Items) == 0 {
		return until, "", by, err
	}
	x, err := r.Exception(ctx, list.Items[0].ExceptionID)
	if err != nil {
		return until, "", by, err
	}
	reason, by = x.Reason, x.CreatedBy
	if n := len(x.Extensions); n > 0 {
		reason, by = x.Extensions[n-1].Reason, x.Extensions[n-1].By
	}
	return x.ExpiresAt, reason, by, nil
}

func sortFlaws(list []VulnFlaw) {
	rank := func(f VulnFlaw) int { return map[bool]int{true: 0, false: 1}[f.Attacked] }
	slices.SortFunc(list, func(a, b VulnFlaw) int {
		return cmp.Or(rank(a)-rank(b), a.Answer.Place()-b.Answer.Place(), b.Severity.Rank()-a.Severity.Rank(), strings.Compare(b.ID, a.ID))
	})
}

func (s *VulnService) missing() string {
	_, missing := s.content.AttackSources()
	return missing
}

// keep reports whether a thing matches the filter, but for its severity.
func (f VulnFilter) keep(t *thing, me string, now time.Time, texts map[Fix]bool) bool {
	statuses := f.Statuses
	if len(statuses) == 0 {
		statuses = []VulnStatus{VulnOpen, VulnInProgress}
	}
	has := func(who string) bool {
		a := t.Care.Assignee
		switch who {
		case VulnNobody:
			return a.Nobody()
		case VulnMe:
			return a.User != nil && a.User.ID == me
		}
		return a.User != nil && a.User.ID == who || a.Team != nil && a.Team.ID == who
	}
	return slices.Contains(statuses, t.Status) && (len(f.Answers) == 0 || slices.Contains(f.Answers, t.Answer)) && (len(f.Kinds) == 0 || slices.Contains(f.Kinds, t.Kind)) &&
		(len(f.Who) == 0 || slices.ContainsFunc(f.Who, has)) && (!f.Attacked || t.Attacked) && (!f.Late || t.Late(now)) &&
		(f.Query == "" || texts[t.fix] || strings.Contains(strings.ToLower(t.Name), strings.ToLower(f.Query)) || strings.Contains(strings.ToLower(t.fix.Package), strings.ToLower(f.Query)))
}

func (s *VulnService) List(ctx context.Context, p Principal, f VulnFilter, page int) (VulnList, error) {
	if err := p.Require(RoleViewer); err != nil {
		return VulnList{}, err
	}
	now := s.now()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (VulnList, error) {
		out := VulnList{Items: []Vulnerability{}, Waits: []Vulnerability{}, People: []Assignee{}, AttacksMissing: s.missing(), Page: max(page, 1)}
		base := f.findings()
		things, err := s.things(ctx, r, base)
		if err != nil {
			return out, err
		}
		if err := s.withCare(ctx, r, base, things); err != nil {
			return out, err
		}
		all := slices.Collect(maps.Values(things))
		out.Numbers = numbersOf(all, now)
		seen := map[string]bool{}
		for _, t := range all {
			if a := t.Care.Assignee; !a.Nobody() && !seen[a.Key()] {
				seen[a.Key()] = true
				out.People = append(out.People, a)
			}
		}
		slices.SortFunc(out.People, func(a, b Assignee) int {
			return cmp.Or(strings.Compare(a.Label(), b.Label()), strings.Compare(a.Key(), b.Key()))
		})
		texts := map[Fix]bool{}
		if f.Query != "" {
			fixes, err := r.VulnTexts(ctx, strings.TrimSpace(f.Query))
			if err != nil {
				return out, err
			}
			for _, x := range fixes {
				texts[x.Thing()] = true
			}
		}
		var rows, waits []*thing
		for _, t := range all {
			if !f.keep(t, p.UserID, now, texts) {
				continue
			}
			if waiting := t.Kind == VulnWaits && !t.decided(); waiting && !slices.Contains(f.Kinds, VulnWaits) {
				waits = append(waits, t)
			} else {
				rows = append(rows, t)
			}
		}
		if slices.Contains(f.Statuses, VulnFixed) {
			fixed, err := s.fixed(ctx, r, base, things)
			if err != nil {
				return out, err
			}
			rows = append(rows, slices.DeleteFunc(fixed, func(t *thing) bool { return !f.keep(t, p.UserID, now, texts) })...)
		}
		if len(rows) == 0 && len(waits) > 0 {
			rows, waits, out.WaitsOnly = waits, nil, true
		}
		for _, t := range rows {
			out.Severities.Add(t.Severity)
		}
		if len(f.Severities) > 0 {
			other := func(t *thing) bool { return !slices.Contains(f.Severities, t.Severity) }
			rows, waits = slices.DeleteFunc(rows, other), slices.DeleteFunc(waits, other)
		}
		if order := before(now); len(f.Statuses) == 1 && f.Statuses[0] == VulnFixed {
			slices.SortStableFunc(waits, order) // the last one fixed is first already
		} else {
			slices.SortFunc(rows, order)
			slices.SortFunc(waits, order)
		}
		out.Total, out.WaitsTotal, out.WaitsFor = len(rows), len(waits), waitsFor(waits)
		for _, t := range waits {
			if t.Answer == AnswerYes {
				out.WaitsApply++
			}
		}
		if last := max(1, (out.Total+VulnPageSize-1)/VulnPageSize); out.Page > last {
			out.Page = last
		}
		from := (out.Page - 1) * VulnPageSize
		rows, waits = rows[from:min(from+VulnPageSize, len(rows))], waits[:min(len(waits), MaxVulnWaits)]
		if err := s.detail(ctx, r, base, slices.Concat(rows, waits)); err != nil {
			return out, err
		}
		for _, t := range rows {
			out.Items = append(out.Items, t.Vulnerability)
		}
		for _, t := range waits {
			out.Waits = append(out.Waits, t.Vulnerability)
		}
		return out, nil
	})
}

func numbersOf(all []*thing, now time.Time) (n VulnNumbers) {
	for _, t := range all {
		switch {
		case t.decided():
			n.Accepted++
		case t.Kind == VulnWaits:
			n.Waiting++
			n.WaitingBy.Add(t.Severity)
		default:
			n.ToFix++
			n.Severities.Add(t.Severity)
			if t.Attacked {
				n.Attacked++
			}
			if t.Late(now) {
				n.Late++
			}
		}
	}
	return n
}

func (s *VulnService) OnMachines(ctx context.Context, p Principal, ids []string) (map[string]MachineVulns, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	if ids != nil && len(ids) == 0 {
		return map[string]MachineVulns{}, nil
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (map[string]MachineVulns, error) {
		return vulnsOnMachines(ctx, r, ids)
	})
}

// ThingsOn is what one machine has to fix now, counted as everywhere. The engine keeps it
// with the scan that has just read the machine.
func ThingsOn(ctx context.Context, r Reader, machineID string) (MachineVulns, error) {
	on, err := vulnsOnMachines(ctx, r, []string{machineID})
	return on[machineID], err
}

func vulnsOnMachines(ctx context.Context, r Reader, ids []string) (map[string]MachineVulns, error) {
	rows, err := r.VulnOnMachines(ctx, FindingFilter{States: []FindingState{FindingOpen}, Machines: ids})
	if err != nil {
		return nil, err
	}
	out := map[string]MachineVulns{}
	for _, x := range rows {
		m := out[x.MachineID]
		if x.Waits {
			m.Waiting += x.N
		} else {
			m.Severities.Put(x.Severity, x.N)
			m.Attacked += x.Attacked
		}
		out[x.MachineID] = m
	}
	return out, nil
}

func (s *VulnService) Home(ctx context.Context, p Principal) (Home, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Home{}, err
	}
	now := s.now()
	out, err := query(ctx, s.store, func(ctx context.Context, r Reader) (Home, error) {
		out := Home{First: []Vulnerability{}, Trend: []VulnWeek{}, Machines: []HomeMachine{}, Missing: []HomeMachine{}, AttacksMissing: s.missing()}
		things, err := s.things(ctx, r, FindingFilter{})
		if err != nil {
			return out, err
		}
		if err := s.withCare(ctx, r, FindingFilter{}, things); err != nil {
			return out, err
		}
		all := slices.Collect(maps.Values(things))
		out.Numbers = numbersOf(all, now)
		if err := s.homeMachines(ctx, r, &out); err != nil {
			return out, err
		}
		if err := s.homeScan(ctx, r, things, &out); err != nil {
			return out, err
		}
		calm := out.Numbers.ToFix == 0
		all = slices.DeleteFunc(all, func(t *thing) bool { return t.decided() || (t.Kind == VulnWaits) != calm })
		slices.SortFunc(all, before(now))
		rows := all[:min(len(all), HomeFirst)]
		if err := s.detail(ctx, r, FindingFilter{}, rows); err != nil {
			return out, err
		}
		for _, t := range rows {
			out.First = append(out.First, t.Vulnerability)
			out.FirstApplied, out.FirstLeft, out.FirstNotChecked = out.FirstApplied+t.Closes(), out.FirstLeft+t.Left.Yes, out.FirstNotChecked+t.CVEs.NotChecked
			out.FirstUnread += t.ClosesUnread
		}
		if calm && len(all) > 0 {
			out.WaitsFor = waitsFor(all)
			fixes := make([]Fix, len(all))
			for i, t := range all {
				fixes[i] = t.fix
			}
			counts, err := r.VulnFlawCounts(ctx, FindingFilter{States: []FindingState{FindingOpen}}, fixes)
			if err != nil {
				return out, err
			}
			for _, c := range counts {
				out.Waiting.Add(c.Answer, c.N)
			}
		}
		return out, nil
	})
	if err != nil {
		return out, err
	}
	past, err := s.past(ctx, now)
	if err != nil {
		return out, err
	}
	if len(past) > 0 {
		out.Trend = append(past, VulnWeek{DayOf(now), out.Numbers.Severities})
	}
	return out, nil
}

// homeMachines are the machines most at risk, and those that the last scan did not read.
func (s *VulnService) homeMachines(ctx context.Context, r Reader, out *Home) error {
	states, err := r.MachineStates(ctx)
	if err != nil {
		return err
	}
	on, err := vulnsOnMachines(ctx, r, nil)
	if err != nil {
		return err
	}
	var list []HomeMachine
	for _, m := range states {
		x := HomeMachine{m, on[m.Machine.ID]}
		if m.Blind() {
			if out.MissingTotal++; m.Failed() {
				out.MissingFailed++
			}
			out.Missing = append(out.Missing, x)
		}
		list = append(list, x)
	}
	slices.SortStableFunc(out.Missing, func(a, b HomeMachine) int {
		switch {
		case a.Failed() == b.Failed():
			return 0
		case a.Failed():
			return -1
		}
		return 1
	})
	out.Missing = out.Missing[:min(len(out.Missing), 2)]
	slices.SortStableFunc(list, func(a, b HomeMachine) int { return worseFirst(a.MachineVulns, b.MachineVulns) })
	out.MachinesTotal = len(list)
	out.Machines = append(out.Machines, list[:min(len(list), HomeMachines)]...)
	return nil
}

// homeScan is what the last scan brought, counted in things to fix as everything here.
func (s *VulnService) homeScan(ctx context.Context, r Reader, things map[Fix]*thing, out *Home) error {
	list, err := r.Scans(ctx, ScanFilter{Kind: KindScan, States: []ScanState{ScanCompleted, ScanCompletedWithErrors, ScanFailed, ScanCancelled, ScanInterrupted}}, Page{Limit: 1})
	if err != nil || len(list.Items) == 0 {
		return err
	}
	x := list.Items[0]
	began := cmp.Or(x.StartedAt, x.CreatedAt)
	states, err := r.CountScanTargets(ctx, x.ID)
	if err != nil {
		return err
	}
	h := &HomeScan{ID: x.ID, At: cmp.Or(x.FinishedAt, began), Machines: x.Machines, Read: states[TargetCompleted], Compared: x.MachinesCompared}
	if x.Machines == 1 {
		targets, err := r.ScanTargets(ctx, x.ID, nil, Page{Limit: 1})
		if err != nil {
			return err
		}
		if len(targets.Items) == 1 {
			h.On = targets.Items[0].Machine.Name
		}
	}
	if x.Things != nil {
		h.New, h.Fixed, out.LastScan = x.Things.New, x.Things.Fixed, h
		return nil
	}
	for _, t := range things {
		if !t.decided() && t.Kind != VulnWaits && !t.FirstSeenAt.Before(began) {
			h.New++
		}
	}
	closed, err := s.fixed(ctx, r, FindingFilter{}, things)
	if err != nil {
		return err
	}
	for _, t := range closed {
		if t.Kind != VulnWaits && !t.FixedAt.Before(began) {
			h.Fixed++
		}
	}
	out.LastScan = h
	return nil
}

// Warm computes the history that the dashboard shows, so that nobody waits for it.
func (s *VulnService) Warm(ctx context.Context) error {
	_, err := s.past(ctx, s.now())
	return err
}

// past are the points of the trend before today, one for each week, from the first week in
// which somebody had looked. There is none before there are two weeks.
func (s *VulnService) past(ctx context.Context, now time.Time) ([]VulnWeek, error) {
	s.trend.Lock()
	defer s.trend.Unlock()
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]VulnWeek, error) {
		if s.trend.first == "" {
			first, err := r.FirstScanDay(ctx)
			if err != nil || first == "" {
				return nil, err
			}
			s.trend.first = first
		}
		var days, asked []Day
		for i := HomeWeeks - 1; i > 0; i-- {
			if d := DayOf(now.AddDate(0, 0, -7*i)); d >= s.trend.first {
				days = append(days, d)
			}
		}
		for _, d := range days {
			if _, known := s.trend.points[d]; !known {
				asked = append(asked, d)
			}
		}
		if len(asked) > 0 {
			counts, err := r.VulnHistory(ctx, asked)
			if err != nil {
				return nil, err
			}
			next := map[Day]SeverityCounts{}
			for i, d := range asked {
				next[d] = counts[i]
			}
			for _, d := range days { // what is older than the picture is forgotten
				if c, known := s.trend.points[d]; known {
					next[d] = c
				}
			}
			s.trend.points = next
		}
		out := make([]VulnWeek, len(days))
		for i, d := range days {
			out[i] = VulnWeek{d, s.trend.points[d]}
		}
		return out, nil
	})
}

// ---------- one vulnerability ----------

// one finds a vulnerability by its key. It is there as long as something is open or decided,
// and for VulnFixedDays after a scan has closed the last of it.
func (s *VulnService) one(ctx context.Context, r Reader, key string) (*thing, error) {
	fix, err := ParseFixKey(key)
	if err != nil {
		return nil, NotFoundf("This vulnerability does not exist, or no longer.")
	}
	base := fix.Thing().Filter(FindingFilter{})
	things, err := s.things(ctx, r, base)
	if err != nil {
		return nil, err
	}
	if err := s.withCare(ctx, r, FindingFilter{}, things); err != nil {
		return nil, err
	}
	t := things[fix.Thing()]
	if t != nil && (t.open > t.waits || t.decided()) {
		return t, nil
	}
	closed, err := s.closed(ctx, r, base, things)
	if err != nil {
		return nil, err
	}
	switch {
	case t != nil && len(closed) > 0 && closed[0].Kind != VulnWaits && !closed[0].RuledOut:
		t.FixedAt, t.past = closed[0].FixedAt, closed[0].past // what could be done is done, and the rest waits
		return t, nil
	case t != nil:
		return t, nil
	case len(closed) > 0:
		return closed[0], nil
	}
	return nil, NotFoundf("No machine has this vulnerability any more.")
}

func (s *VulnService) Get(ctx context.Context, p Principal, key string, flaws FlawFilter, scanID string) (VulnDetail, error) {
	if err := p.Require(RoleViewer); err != nil {
		return VulnDetail{}, err
	}
	if scanID != "" && !ValidID(scanID) {
		scanID = ""
	}
	now := s.now()
	out, err := query(ctx, s.store, func(ctx context.Context, r Reader) (VulnDetail, error) {
		t, err := s.one(ctx, r, key)
		if err != nil {
			return VulnDetail{}, err
		}
		if err := s.detail(ctx, r, FindingFilter{}, []*thing{t}); err != nil {
			return VulnDetail{}, err
		}
		d := VulnDetail{Vulnerability: t.Vulnerability, Parts: []VulnPart{}, Hosts: []VulnMachine{}, Events: []VulnEvent{}, Flaws: VulnFlaws{Items: []VulnFlaw{}, Shown: []Answer{}}}
		f := FindingFilter{States: []FindingState{FindingOpen}}
		if t.decided() {
			f.States = []FindingState{FindingAccepted, FindingFalseAlarm}
			if _, d.Reason, d.AcceptedBy, err = s.decision(ctx, r, t.fix); err != nil {
				return d, err
			}
		}
		if t.Status != VulnFixed {
			if err := s.parts(ctx, r, f, t, &d); err != nil {
				return d, err
			}
			d.HostsTotal = t.hosts
			d.HostsPage = min(max(flaws.Hosts, 1), max(1, (t.hosts+MaxVulnMachines-1)/MaxVulnMachines))
			if d.Hosts, err = r.VulnHosts(ctx, f, t.fix, MaxVulnMachines, (d.HostsPage-1)*MaxVulnMachines); err != nil {
				return d, err
			}
			if flaws.Machine != "" && d.HostsPage == 1 {
				one := f
				one.Machines = []string{flaws.Machine}
				asked, err := r.VulnHosts(ctx, one, t.fix, 1, 0)
				if err != nil {
					return d, err
				}
				if d.AskedFor = len(asked) == 1; d.AskedFor {
					rest := slices.DeleteFunc(d.Hosts, func(h VulnMachine) bool { return h.Machine.ID == flaws.Machine })
					d.Hosts = append(asked, rest[:min(len(rest), MaxVulnMachines-1)]...)
				}
			}
			for i := range d.Hosts {
				if err := s.conditions(ctx, r, &d.Hosts[i], &d); err != nil {
					return d, err
				}
			}
			for _, h := range d.Hosts {
				d.HostAnswers.Add(h.Applies.Answer, 1)
			}
			if t.hosts > len(d.Hosts) {
				all, err := r.VulnHosts(ctx, f, t.fix, 0, 0)
				if err != nil {
					return d, err
				}
				d.HostAnswers = AnswerCounts{}
				for _, h := range all {
					d.HostAnswers.Add(h.Applies.Answer, 1)
				}
			}
			for i := range d.Hosts {
				if err := s.others(ctx, r, f, t, &d.Hosts[i]); err != nil {
					return d, err
				}
			}
			if err := s.flaws(ctx, r, f, t, flaws, &d); err != nil {
				return d, err
			}
			if places, err := r.VulnPlaces(ctx, f, []Fix{t.fix}); err != nil {
				return d, err
			} else {
				d.RuleDueAt = places[0].RuleDueAt
			}
		}
		if t.Machines == 1 && len(d.Hosts) == 1 { // what shuts flaws out is a setting of one machine
			c, err := r.ContentsOfMachine(ctx, d.Hosts[0].Machine.ID)
			if err != nil {
				return d, err
			}
			if c != nil && t.fix.Package != "" && t.Fix.Kind != FixSetting && t.Fix.Kind != FixRelease {
				d.ShutBy = c.StepsOf(t.fix.Package)
			}
		}
		if d.Kind == VulnUpdate && d.Status != VulnFixed {
			if d.Installed, err = r.InstalledPackages(ctx, t.fix, ""); err != nil {
				return d, err
			}
			programs, err := r.ProgramsOf(ctx, []string{t.fix.Key()}, nil)
			if err != nil {
				return d, err
			}
			restart := RestartOf(t.fix, programs[t.fix.Key()])
			d.Restart = &restart
		}
		if d.Status == VulnFixed {
			if d.Reports, err = linkedTo(ctx, r, LinkedTo{Products: productsOf(t.fix)}, now); err != nil {
				return d, err
			}
		}
		done, err := r.VulnClosedOn(ctx, t.fix, now.AddDate(0, 0, -VulnFixedDays))
		if err != nil {
			return d, err
		}
		d.DoneTotal = len(done)
		for _, c := range done[:min(len(done), MaxVulnMachines)] {
			d.Done = append(d.Done, c.VulnDone)
		}
		if err := s.events(ctx, r, p, t, &d); err != nil {
			return d, err
		}
		asked, err := r.RequestsOfFix(ctx, t.Key)
		if err != nil {
			return d, err
		}
		if i := slices.IndexFunc(asked, Request.open); i >= 0 {
			d.Asked = &asked[i]
		}
		if d.People.People, err = people(ctx, r, worker); err != nil {
			return d, err
		}
		teams, err := r.Teams(ctx)
		if err != nil {
			return d, err
		}
		for _, x := range teams {
			d.People.Teams = append(d.People.Teams, x.Ref())
		}
		d.MayAccept = p.Roles.Has(RoleOperator)
		if d.MayWork = d.MayAccept; !d.MayWork && p.Roles.Has(RoleContributor) {
			d.MayWork, err = s.mayWork(ctx, r, p, t)
		}
		return d, err
	})
	if err != nil || out.Status == VulnFixed {
		return out, err
	}
	out.Scan, err = s.follow(ctx, p, out, scanID)
	return out, err
}

// mayWork reports whether a contributor works on a thing: a task of it belongs to the own
// teams, or all of its machines do.
func (s *VulnService) mayWork(ctx context.Context, r Reader, p Principal, t *thing) (bool, error) {
	own, err := teamsOf(ctx, r, p)
	if err != nil {
		return false, err
	}
	for _, ref := range t.Care.Tasks {
		x, err := r.Task(ctx, ref.ID)
		if err != nil {
			return false, err
		}
		if ok, err := own.task(ctx, r, x); ok || err != nil {
			return ok, err
		}
	}
	ids, err := s.machinesOf(ctx, r, t, false)
	if err != nil {
		return false, err
	}
	mine, err := own.machines(ctx, r, ids)
	return len(mine) > 0 && len(t.Care.Tasks) == 0, err
}

// machinesOf are the machines on which something of a thing is open, or only those on which
// somebody can do something about it.
func (s *VulnService) machinesOf(ctx context.Context, r Reader, t *thing, toDo bool) ([]string, error) {
	f := FindingFilter{States: []FindingState{FindingOpen}}
	if toDo {
		f.Fixes = t.fix.doable()
	}
	hosts, err := r.VulnHosts(ctx, f, t.fix, 0, 0)
	ids := make([]string, len(hosts))
	for i, h := range hosts {
		ids[i] = h.Machine.ID
	}
	return ids, err
}

// parts says what each of the fixes ends.
func (s *VulnService) parts(ctx context.Context, r Reader, f FindingFilter, t *thing, d *VulnDetail) error {
	d.Waiting = 0 // each part is asked for here
	for _, k := range fixOrder {
		if !t.kinds[k] {
			continue
		}
		fix := t.fix
		fix.Kind = k
		q := f
		q.Fixes = []string{fix.Key()}
		counts, err := r.VulnFlawCounts(ctx, q, []Fix{t.fix})
		if err != nil {
			return err
		}
		part := VulnPart{Kind: k}
		for _, c := range counts {
			if part.CVEs += c.N; c.Answer == AnswerYes {
				part.Applied += c.N
			}
		}
		places, err := r.VulnPlaces(ctx, q, []Fix{t.fix})
		if err != nil {
			return err
		}
		if part.Machines = places[0].Machines; k.Waits() && d.Kind != VulnWaits {
			d.Waiting += part.CVEs
		}
		d.Parts = append(d.Parts, part)
	}
	return nil
}

// conditions fills in what was read on a machine for the flaw that the answer is about.
func (s *VulnService) conditions(ctx context.Context, r Reader, h *VulnMachine, d *VulnDetail) error {
	f, err := r.Finding(ctx, h.FindingID)
	if err != nil {
		return err
	}
	result, err := r.FindingResult(ctx, h.FindingID)
	if err != nil {
		return err
	}
	det := s.content.ActiveDetection(f.DetectionID)
	m, err := r.Machine(ctx, h.Machine.ID)
	if err != nil {
		return err
	}
	if h.grounds, err = r.GroundsOfMachine(ctx, h.Machine.ID); err != nil {
		return err
	}
	h.Applies = Explain(f, ConditionsOf(f, result, det, m.Account(), Taken(h.grounds.Conditions, f.Applies)))
	if err := tried(ctx, r, h, d.Fix); err != nil {
		return err
	}
	if reader, ok := s.content.(FlawReader); ok {
		h.Applies.Needs = Visible(reader.Needs(f.Fix.Distro, f.Fix.Release, f.Fix.Package, f.DetectionID), 300)
	}
	if det == nil || f.Origin != OriginDetection && result.Automatic == nil {
		return nil
	}
	if s.content.Automatic(det.ID) { // its words and its settings stand on its page alone
		if !slices.Contains(d.Automatic, det.ID) {
			d.Automatic = append(d.Automatic, det.ID)
		}
		return nil
	}
	if f.Origin != OriginDetection {
		return nil
	}
	if d.Summary == "" && !(d.Fix.Kind == FixUnread && d.Fix.Package == "") { // then its flaws are of many programs
		d.Summary = firstSentences(det.Summary, 260)
	}
	for _, x := range det.Mitigations {
		if d.Setting == nil && x.Setting != "" && !slices.Contains(result.MitigationsApplied, x.ID) {
			d.Setting = &VulnSettingHelp{Flaw: det.ID, Setting: x.Setting, File: x.File, Text: x.Description, SideEffect: x.SideEffect}
		}
	}
	return nil
}

// tried fills in the real tests that answer for a flaw of the thing on a machine.
func tried(ctx context.Context, r Reader, h *VulnMachine, fix Fix) error {
	var ids []string
	for _, t := range h.grounds.Tried {
		ids = append(ids, t.Flaws...)
	}
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	f := fix.Filter(FindingFilter{States: []FindingState{FindingOpen}, Machines: []string{h.Machine.ID}})
	here, err := r.FirstFindings(ctx, f, GroupDetection, slices.Compact(ids), 1)
	h.Tried = h.grounds.TriedFor(slices.Collect(maps.Keys(here))...)
	return err
}

// others fills in the flaws of a machine with another answer than the one that it stands
// under: each by its name while they are few, and their number when there are many.
func (s *VulnService) others(ctx context.Context, r Reader, f FindingFilter, t *thing, h *VulnMachine) error {
	if !h.Mixed {
		return nil
	}
	f.Machines = []string{h.Machine.ID}
	counts, err := r.VulnFlawCounts(ctx, f, []Fix{t.fix})
	if err != nil {
		return err
	}
	var n AnswerCounts
	for _, c := range counts {
		n.Add(c.Answer, c.N)
	}
	var few []string
	on := map[string]Answer{}
	some := slices.ContainsFunc(Answers(), func(a Answer) bool { return a != h.Applies.Answer && n.Get(a) > 0 && n.Get(a) <= MaxOthers })
	if some && h.CVEs <= maxNamedOf { // a kernel has thousands, and they would be read for three names
		list, err := r.VulnFlaws(ctx, f, t.fix)
		if err != nil {
			return err
		}
		sortFlaws(list)
		for _, x := range list {
			if x.Answer != h.Applies.Answer && n.Get(x.Answer) <= MaxOthers {
				few, on[x.ID] = append(few, x.ID), x.Answer
			}
		}
	}
	found := map[string][]Finding{}
	if len(few) > 0 {
		if found, err = r.FirstFindings(ctx, t.fix.Filter(f), GroupDetection, few, 1); err != nil {
			return err
		}
	}
	for _, a := range Answers() {
		if a == h.Applies.Answer || n.Get(a) == 0 {
			continue
		}
		named := 0
		for _, id := range few {
			if on[id] != a || len(found[id]) == 0 {
				continue
			}
			one := found[id][0]
			x := VulnOther{Answer: a, ID: id, N: 1}
			result, err := r.FindingResult(ctx, one.ID)
			if err != nil {
				return err
			}
			conditions := ConditionsOf(one, result, s.content.ActiveDetection(one.DetectionID), "", Taken(h.grounds.Conditions, one.Applies))
			x.Why = Explain(one, conditions).Why
			for _, c := range conditions {
				if c.State == ConditionNotThere {
					x.Keep = cmp.Or(x.Keep, c.Keep)
				}
			}
			h.Others, named = append(h.Others, x), named+1
		}
		if left := n.Get(a) - named; left > 0 {
			h.Others = append(h.Others, VulnOther{Answer: a, N: left})
		}
	}
	return nil
}

// maxNamedOf is the most flaws of a package on one machine among which those with another answer
// are looked for by name. OpenSSH of a Debian that is two years old has more than 80.
const maxNamedOf = 500

// productsOf is the package of a fix, as links of the organisation name it.
func productsOf(fix Fix) []string {
	if fix.Package == "" {
		return []string{}
	}
	return []string{fix.Package}
}

func (s *VulnService) flaws(ctx context.Context, r Reader, f FindingFilter, t *thing, q FlawFilter, d *VulnDetail) error {
	all, err := r.VulnFlaws(ctx, f, t.fix)
	if err != nil {
		return err
	}
	sortFlaws(all)
	linked := LinkedTo{Products: productsOf(t.fix)}
	for _, x := range all {
		linked.CVEs = append(linked.CVEs, x.ID)
		if x.Attacked && len(d.AttackedIDs) < 10 {
			d.AttackedIDs = append(d.AttackedIDs, x.ID)
		}
	}
	if d.Reports, err = linkedTo(ctx, r, linked, s.now()); err != nil {
		return err
	}
	out := &d.Flaws
	if out.Shown = q.Answers; len(q.Answers) == 0 && !q.All && q.Query == "" {
		// A list with thousands begins with what matters most.
		if a := d.CVEs.Answer(); d.CVEs.Get(a) < d.CVEs.Total() {
			out.Shown = []Answer{a}
		}
	}
	text := strings.ToLower(strings.TrimSpace(q.Query))
	all = slices.DeleteFunc(all, func(x VulnFlaw) bool {
		return len(out.Shown) > 0 && !slices.Contains(out.Shown, x.Answer) || q.Attacked && !x.Attacked || text != "" && !strings.Contains(strings.ToLower(x.ID), text) && !strings.Contains(strings.ToLower(x.Title), text)
	})
	for _, x := range all {
		out.Severities.Add(x.Severity)
	}
	if len(q.Severities) > 0 {
		all = slices.DeleteFunc(all, func(x VulnFlaw) bool { return !slices.Contains(q.Severities, x.Severity) })
	}
	out.Total = len(all)
	out.Page = min(max(q.Page, 1), max(1, (out.Total+FlawPageSize-1)/FlawPageSize))
	from := (out.Page - 1) * FlawPageSize
	out.Items = all[from:min(from+FlawPageSize, len(all))]
	if out.Shown == nil {
		out.Shown = []Answer{}
	}
	if len(out.Items) == 0 {
		return nil
	}
	ids := make([]string, len(out.Items))
	for i, x := range out.Items {
		ids[i] = x.ID
	}
	// The version that repairs it, and the reason of the answer.
	found, err := r.FirstFindings(ctx, t.fix.Filter(f), GroupDetection, ids, MaxVulnMachines)
	if err != nil {
		return err
	}
	for i := range out.Items {
		x := &out.Items[i]
		for _, one := range found[x.ID] {
			x.FixedVersion = cmp.Or(x.FixedVersion, one.FixedVersion)
			if x.Why != "" || one.Answer() != x.Answer {
				continue
			}
			var result *model.Finding // what only the version data has says no more than its row
			if one.Origin == OriginDetection {
				if result, err = r.FindingResult(ctx, one.ID); err != nil {
					return err
				}
			}
			x.Why = Explain(one, ConditionsOf(one, result, s.content.ActiveDetection(one.DetectionID), "", nil)).Why
		}
	}
	return nil
}

func (s *VulnService) events(ctx context.Context, r Reader, p Principal, t *thing, d *VulnDetail) error {
	const most = 50
	comments, err := r.VulnComments(ctx, t.fix, most)
	if err != nil {
		return err
	}
	for _, c := range comments {
		e := VulnEvent{At: c.At, Kind: VulnCommented, By: c.By, Text: c.Text, CommentID: c.ID, Removed: !c.RemovedAt.IsZero()}
		e.MayRemove = !e.Removed && (p.Roles.Has(RoleAdmin) || c.UserID != "" && c.UserID == p.UserID)
		d.Events = append(d.Events, e)
	}
	decisions, err := r.VulnDecisions(ctx, t.fix, most)
	if err != nil {
		return err
	}
	d.Events = append(d.Events, decisions...)
	for _, ref := range slices.Concat(t.Care.Tasks, t.past[:min(len(t.past), 5)]) {
		list, err := r.TaskEvents(ctx, ref.ID, Page{Limit: most})
		if err != nil {
			return err
		}
		for _, e := range list.Items {
			if slices.Contains([]TaskEventKind{TaskCreated, TaskMoved, TaskAssigned, TaskDated, TaskNotFixed}, e.Kind) {
				d.Events = append(d.Events, VulnEvent{At: e.At, Kind: VulnTask, By: e.By, Task: &e})
			}
		}
	}
	asked, err := r.RequestsOfFix(ctx, t.Key)
	if err != nil {
		return err
	}
	for _, q := range asked[:min(len(asked), most)] { // who asked has to find the answer
		d.Events = append(d.Events, VulnEvent{At: q.At, Kind: VulnAskedNow, By: q.By, Text: q.Text, Until: q.Until})
		if !q.open() && q.Answer != answerYes {
			e := VulnEvent{At: q.AnsweredAt, Kind: VulnRefusedNow, By: q.AnsweredBy}
			if q.Answer != answerNo {
				e.Text = q.Answer
			}
			d.Events = append(d.Events, e)
		}
	}
	if !t.FirstSeenAt.IsZero() {
		e := VulnEvent{At: t.FirstSeenAt, Kind: VulnFound}
		first, err := r.FirstScanAt(ctx)
		if err != nil {
			return err
		}
		e.First = !first.IsZero() && !e.At.After(first) // a second scan on the same day is another one
		d.Events = append(d.Events, e)
	}
	if !t.FixedAt.IsZero() {
		d.Events = append(d.Events, VulnEvent{At: t.FixedAt, Kind: VulnClosedNow})
	}
	slices.SortStableFunc(d.Events, func(a, b VulnEvent) int { return b.At.Compare(a.At) })
	return nil
}

// follow is the scan that the page shows: one that runs on a machine of the thing, or the one
// that was asked for and has ended.
func (s *VulnService) follow(ctx context.Context, p Principal, d VulnDetail, scanID string) (*VulnScan, error) {
	on := map[string]VulnMachine{}
	for _, h := range d.Hosts {
		on[h.Machine.ID] = h
	}
	var targets []ScanTarget
	scan, err := query(ctx, s.store, func(ctx context.Context, r Reader) (Scan, error) {
		if scanID != "" {
			x, err := r.Scan(ctx, scanID)
			if errors.Is(err, ErrNotFound) {
				return Scan{}, nil
			}
			if err != nil {
				return x, err
			}
			list, err := r.ScanTargets(ctx, scanID, nil, Page{Limit: MaxPageSize})
			targets = list.Items
			return x, err
		}
		if len(on) == 0 {
			return Scan{}, nil
		}
		running, err := r.Scans(ctx, ScanFilter{Kind: KindScan, States: []ScanState{ScanQueued, ScanRunning}}, Page{Limit: 5})
		if err != nil {
			return Scan{}, err
		}
		for _, x := range running.Items {
			list, err := r.ScanTargets(ctx, x.ID, []TargetState{TargetQueued, TargetRunning}, Page{Limit: MaxPageSize})
			if err != nil {
				return Scan{}, err
			}
			if slices.ContainsFunc(list.Items, func(t ScanTarget) bool { _, ok := on[t.Machine.ID]; return ok }) {
				targets = list.Items
				return x, nil
			}
		}
		return Scan{}, nil
	})
	if err != nil || scan.ID == "" {
		return nil, err
	}
	out := &VulnScan{ID: scan.ID, State: scan.State, At: cmp.Or(scan.FinishedAt, scan.StartedAt, scan.CreatedAt), Still: []VulnMachine{}, Gone: []VulnDone{}, NotRead: []VulnNotRead{}}
	gone := map[string]VulnDone{}
	for _, x := range d.Done {
		gone[x.Machine.ID] = x
	}
	for _, t := range targets {
		h, still := on[t.Machine.ID]
		x, closed := gone[t.Machine.ID]
		if !still && !closed {
			continue
		}
		out.On = append(out.On, t.Machine)
		switch {
		case t.State == TargetQueued || t.State == TargetRunning:
		case t.State != TargetCompleted:
			out.NotRead = append(out.NotRead, VulnNotRead{t.Machine, t.ErrorKind})
		case closed && !x.At.Before(scan.CreatedAt):
			out.Gone = append(out.Gone, x) // what is left there waits for the maker, and this scan has closed the rest
		case still && h.Part.Waits() && d.Kind != VulnWaits:
			// Nothing can be done there, so the machine says nothing about the update.
		case still:
			out.Still = append(out.Still, h)
		default:
			out.Gone = append(out.Gone, x)
		}
	}
	if len(out.On) == 0 {
		return nil, nil
	}
	if !scan.State.Ended() {
		progress, err := s.scans.Progress(ctx, p, scan.ID)
		if err != nil {
			return nil, err
		}
		out.Percent = progress.Percent()
		for _, x := range progress.Targets {
			if _, mine := on[x.ID]; mine {
				out.Phase = x.Phase
			}
		}
	}
	return out, nil
}

// Percent says how far a scan is. The steps of the machines that run count too, so that a
// scan of one machine does not stand at 0 until it ends.
func (p ScanProgress) Percent() int {
	if p.Total == 0 {
		return 0
	}
	steps := 4 * p.Done
	for _, t := range p.Targets {
		steps += min(max(int(t.Step)-1, 0), 3)
	}
	return min(100*steps/(4*p.Total), 99)
}

// ---------- changes ----------

func (s *VulnService) Save(ctx context.Context, p Principal, key string, in VulnChange) error {
	if err := p.Require(RoleContributor); err != nil {
		return err
	}
	now := s.now()
	var problems Problems
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Status != nil {
		switch *in.Status {
		case VulnOpen, VulnInProgress:
		case VulnAccepted, VulnFalseAlarm:
			if err := p.Require(RoleOperator); err != nil {
				return err
			}
			if in.Until.IsZero() && *in.Status == VulnFalseAlarm {
				in.Until = EndOfDay(now.AddDate(0, 0, MaxExceptionDays)) // it is looked at again once a year
			}
			problems.Add(CheckExceptionTerms(in.Reason, in.Until, now))
		case VulnFixed:
			problems.Addf("status", "Only a scan can say that it is fixed.")
		default:
			problems.Addf("status", "The status is open, in_progress, accepted or false_alarm.")
		}
	}
	if err := problems.Err(); err != nil {
		return err
	}
	var rest steps
	again := false // what comes after all steps of a reopening
	err := s.store.Update(ctx, func(tx Tx) error {
		t, err := s.one(ctx, tx, key)
		if err != nil {
			return err
		}
		if t.Status == VulnFixed {
			return Conflictf("A scan has found it fixed. There is nothing left to change.")
		}
		if in.Status != nil {
			switch to := *in.Status; {
			case to == VulnAccepted || to == VulnFalseAlarm:
				if t.decided() && to != t.Status {
					if rest, err = s.reopen(ctx, tx, p, t, now); err != nil {
						return err
					}
					if again = len(rest) > 0; again {
						return nil
					}
				}
				rest, err = s.accept(ctx, tx, p, t, to, in.Reason, in.Until, now)
				return err
			case t.decided():
				if err := p.Require(RoleOperator); err != nil {
					return err
				}
				if rest, err = s.reopen(ctx, tx, p, t, now); err != nil {
					return err
				}
				if again = len(rest) > 0; again {
					return nil
				}
				if t, err = s.one(ctx, tx, key); err != nil {
					return err
				}
			}
		}
		return s.work(ctx, tx, p, t, in, now)
	})
	if err != nil {
		return err
	}
	if err := s.finish(ctx, rest); err != nil || !again {
		return err
	}
	return s.Save(ctx, p, key, in) // it is open now
}

// A decision can be about 200,000 findings: the kernels of 500 machines. In one transaction
// that holds the database for minutes, and no scan can write its result and nobody can sign in.
// So it goes in steps of atOneStep findings with a transaction each. What the decision is
// about is fixed with the first step, and the audit log names it there, in one entry.
type steps []func(ctx context.Context, tx Tx) error

const atOneStep = 1000

// finish does the steps after the first. It goes on when the browser has left, and when a step
// fails because somebody else has just decided about one of its findings. A console that is
// killed in between has decided about a part: the page shows the others as open.
func (s *VulnService) finish(ctx context.Context, rest steps) (first error) {
	ctx = context.WithoutCancel(ctx)
	for _, step := range rest {
		if err := s.store.Update(ctx, func(tx Tx) error { return step(ctx, tx) }); err != nil {
			if first == nil {
				first = err
			}
			if !errors.Is(err, ErrConflict) {
				break
			}
		}
	}
	return first
}

// inSteps does the first part of a list now and returns the others.
func inSteps[T any](ctx context.Context, tx Tx, step int, list []T, do func(ctx context.Context, tx Tx, part []T) error) (steps, error) {
	var rest steps
	for part := range slices.Chunk(list, step) {
		rest = append(rest, func(ctx context.Context, tx Tx) error { return do(ctx, tx, part) })
	}
	if len(rest) == 0 {
		return nil, nil
	}
	return rest[1:], rest[0](ctx, tx)
}

// work changes who does it, until when, and whether somebody has begun. Behind it is a task
// for all machines of the thing.
func (s *VulnService) work(ctx context.Context, tx Tx, p Principal, t *thing, in VulnChange, now time.Time) error {
	change := TaskChange{Assignee: in.Assignee, DueAt: in.DueAt}
	if in.Status != nil {
		state := TaskToDo
		if *in.Status == VulnInProgress {
			state = TaskInProgress
		}
		change.State = &state
	}
	if len(t.Care.Tasks) == 0 {
		nobody := in.Assignee == nil || *in.Assignee == (AssigneeInput{})
		if nobody && (in.DueAt == nil || in.DueAt.IsZero()) && (in.Status == nil || *in.Status == VulnOpen) {
			return nil // that is how it stands already
		}
	}
	own, err := teamsOf(ctx, tx, p)
	if err != nil {
		return err
	}
	ids, err := s.machinesOf(ctx, tx, t, t.Kind != VulnWaits)
	if err != nil {
		return err
	}
	if ids, err = own.machines(ctx, tx, ids); err != nil {
		return err
	}
	var tasks []Task
	for _, ref := range t.Care.Tasks {
		x, err := tx.Task(ctx, ref.ID)
		if err != nil {
			return err
		}
		if ok, err := own.task(ctx, tx, x); err != nil {
			return err
		} else if ok {
			tasks = append(tasks, x)
		}
	}
	if len(tasks) == 0 {
		if len(ids) == 0 || len(t.Care.Tasks) > 0 {
			return notYours("This vulnerability")
		}
		input := NewTasks{Selection: FindingSelection{Filter: new(t.fix.Filter(FindingFilter{States: []FindingState{FindingOpen}, Machines: ids}))}, Thing: &t.fix}
		if in.Assignee != nil {
			input.Assignee = *in.Assignee
		}
		if in.DueAt != nil {
			input.DueAt = *in.DueAt
		}
		made, err := s.tasks.create(ctx, tx, p, input, now)
		if err != nil {
			return err
		}
		if change.State != nil && *change.State == TaskInProgress {
			for _, x := range made {
				only := TaskChange{State: change.State}
				if input.Assignee != (AssigneeInput{}) {
					only.Assignee = &input.Assignee // somebody else begins
				}
				if err := s.tasks.change(ctx, tx, p, x.ID, only, now); err != nil {
					return err
				}
			}
		}
		return nil
	}
	// A machine that came later belongs to it too.
	if own.all {
		have := map[string]bool{}
		for _, x := range tasks {
			rows, err := tx.TaskMachines(ctx, x.ID)
			if err != nil {
				return err
			}
			for _, m := range rows {
				have[m.Machine.ID] = true
			}
		}
		if more := slices.DeleteFunc(ids, func(id string) bool { return have[id] }); len(more) > 0 {
			if err := s.tasks.grow(ctx, tx, p, tasks[0], more, now); err != nil {
				return err
			}
		}
	}
	for _, x := range tasks {
		one := change
		if one.State != nil && *one.State == x.Column {
			one.State = nil
		}
		if one.State != nil && *one.State == TaskInProgress && one.Assignee == nil && x.Assignee.User == nil && !x.Assignee.Nobody() {
			one.Assignee = &AssigneeInput{TeamID: x.Assignee.Team.ID} // it stays with the team
		}
		if one.State == nil && one.Assignee == nil && one.DueAt == nil {
			continue
		}
		if err := s.tasks.change(ctx, tx, p, x.ID, one, now); err != nil {
			return err
		}
	}
	return nil
}

// accept puts every open finding of a thing under an exception with one reason and one end.
// A flaw that becomes known tomorrow is not among them: nobody has decided about it.
func (s *VulnService) accept(ctx context.Context, tx Tx, p Principal, t *thing, to VulnStatus, reason string, until, now time.Time) (steps, error) {
	kind := ExceptionAcceptedRisk
	if to == VulnFalseAlarm {
		kind = ExceptionFalseAlarm
	}
	if _, err := tx.EndExpiredExceptions(ctx, now, System("exceptions").Actor()); err != nil {
		return nil, err
	}
	n := 0
	var rest steps
	if t.decided() { // the same decision with another end
		ids, err := tx.VulnExceptions(ctx, t.fix)
		if err != nil {
			return nil, err
		}
		longer := ExceptionExtension{At: now, By: p.Actor(), Reason: reason, To: until.UTC()}
		if rest, err = inSteps(ctx, tx, s.step, ids, func(ctx context.Context, tx Tx, ids []string) error { return tx.ExtendExceptions(ctx, ids, longer) }); err != nil {
			return nil, err
		}
		n = len(ids)
	} else {
		ids, err := tx.SelectedFindings(ctx, FindingSelection{Filter: new(t.fix.Filter(FindingFilter{States: []FindingState{FindingOpen}}))})
		if err != nil {
			return nil, err
		}
		if rest, err = inSteps(ctx, tx, s.step, ids, func(ctx context.Context, tx Tx, ids []string) error {
			xs := make([]Exception, len(ids))
			for i, id := range ids {
				xs[i] = Exception{ID: NewID(), Kind: kind, Scope: ScopeFinding, FindingID: id, Reason: reason, CreatedBy: p.Actor(), CreatedAt: now, ExpiresAt: until.UTC()}
			}
			made, err := tx.InsertExceptions(ctx, xs)
			n += made
			return err
		}); err != nil {
			return nil, err
		}
		if len(rest) > 0 {
			n = len(ids) // those of the other steps are not made yet
		}
	}
	e := p.Entry(now, ActionVulnAccept, Object{Kind: "vulnerability", ID: t.Key, Name: t.Name})
	e.Details = map[string]string{"kind": string(kind), "findings": strconv.Itoa(n), "until": until.UTC().Format(time.RFC3339), "reason": reason}
	return rest, tx.AddAudit(ctx, e)
}

func (s *VulnService) reopen(ctx context.Context, tx Tx, p Principal, t *thing, now time.Time) (steps, error) {
	ids, err := tx.VulnExceptions(ctx, t.fix)
	if err != nil {
		return nil, err
	}
	rest, err := inSteps(ctx, tx, s.step, ids, func(ctx context.Context, tx Tx, ids []string) error {
		return tx.EndExceptions(ctx, ids, EndRevoked, p.Actor(), now)
	})
	if err != nil {
		return nil, err
	}
	e := p.Entry(now, ActionVulnReopen, Object{Kind: "vulnerability", ID: t.Key, Name: t.Name})
	e.Details = map[string]string{"exceptions": strconv.Itoa(len(ids))}
	return rest, tx.AddAudit(ctx, e)
}

func (s *VulnService) CheckAgain(ctx context.Context, p Principal, key string) (Scan, error) {
	if err := p.Require(RoleContributor); err != nil {
		return Scan{}, err
	}
	now := s.now()
	var scan Scan
	err := s.store.Update(ctx, func(tx Tx) error {
		t, err := s.one(ctx, tx, key)
		if err != nil {
			return err
		}
		own, err := teamsOf(ctx, tx, p)
		if err != nil {
			return err
		}
		ids, err := s.machinesOf(ctx, tx, t, t.Kind != VulnWaits)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return Conflictf("No machine has it any more, so there is nothing to scan.")
		}
		if ids, err = own.machines(ctx, tx, ids); err != nil {
			return err
		}
		if len(ids) == 0 {
			return notYours("None of its machines")
		}
		if scan, err = QueueScan(ctx, tx, p, now, NewScan{MachineIDs: ids}); err != nil {
			return err
		}
		e := p.Entry(now, ActionVulnCheck, Object{Kind: "vulnerability", ID: t.Key, Name: t.Name})
		e.Details = map[string]string{"scan": scan.ID, "machines": strconv.Itoa(len(ids))}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return Scan{}, err
	}
	s.engine.Wake()
	return scan, nil
}

// Comment writes to the task of the thing, and to its worst finding while nobody has it.
func (s *VulnService) RemoveComment(ctx context.Context, p Principal, key, id string) error {
	if err := p.Require(RoleContributor); err != nil {
		return err
	}
	now := s.now()
	return s.store.Update(ctx, func(tx Tx) error {
		t, err := s.one(ctx, tx, key)
		if err != nil {
			return err
		}
		list, err := tx.VulnComments(ctx, t.fix, MaxPageSize)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(list, func(c Comment) bool { return c.ID == id })
		if i < 0 || !list[i].RemovedAt.IsZero() {
			return NotFoundf("This comment does not exist, or no longer.")
		}
		c := list[i]
		if !p.Roles.Has(RoleAdmin) && (c.UserID == "" || c.UserID != p.UserID) {
			return Forbiddenf("Only who wrote a comment can take it away, and an admin.")
		}
		c.Text, c.RemovedAt, c.RemovedBy = "", now, p.Actor()
		if err := tx.UpdateComment(ctx, c); err != nil {
			return err
		}
		e := p.Entry(now, ActionCommentRemove, Object{Kind: string(c.On.Kind), ID: c.On.ID, Name: t.Name})
		e.Details = map[string]string{"author": c.By.Name, "written": c.At.UTC().Format(time.RFC3339)}
		return tx.AddAudit(ctx, e)
	})
}

func (s *VulnService) Comment(ctx context.Context, p Principal, key, text string) (CommentResult, error) {
	if err := p.Require(RoleContributor); err != nil {
		return CommentResult{}, err
	}
	text, err := checkComment(text)
	if err != nil {
		return CommentResult{}, err
	}
	now := s.now()
	var out CommentResult
	return out, s.store.Update(ctx, func(tx Tx) error {
		t, err := s.one(ctx, tx, key)
		if err != nil {
			return err
		}
		c := Comment{ID: NewID(), At: now, By: p.Actor(), Text: text, UserID: p.UserID, Name: t.Name}
		if len(t.Care.Tasks) > 0 {
			c.On = On{OnTask, t.Care.Tasks[0].ID}
		} else {
			list, err := tx.Findings(ctx, t.fix.Filter(FindingFilter{}), SortFindingUrgency, Descending, Page{Limit: 1})
			if err != nil {
				return err
			}
			if len(list.Items) == 0 {
				return Conflictf("No machine has it any more.")
			}
			c.On = On{OnFinding, list.Items[0].ID}
		}
		own, err := teamsOf(ctx, tx, p)
		if err != nil {
			return err
		}
		if ok, err := own.may(ctx, tx, c.On); err != nil {
			return err
		} else if !ok {
			return notYours("This vulnerability")
		}
		out, err = addComment(ctx, tx, s.notifier, p, c)
		return err
	})
}

func (s *VulnService) AskToAccept(ctx context.Context, p Principal, key, reason string, until time.Time) (Request, error) {
	if err := person(p); err != nil {
		return Request{}, err
	}
	now := s.now()
	if err := CheckExceptionTerms(reason, until, now); err != nil {
		return Request{}, err
	}
	var q Request
	return q, s.store.Update(ctx, func(tx Tx) error {
		t, err := s.one(ctx, tx, key)
		if err != nil {
			return err
		}
		if t.open == 0 {
			return Conflictf("Nothing of it is open.")
		}
		open, err := tx.RequestsOfFix(ctx, t.Key)
		if err != nil {
			return err
		}
		if open = slices.DeleteFunc(open, func(q Request) bool { return !q.open() }); len(open) > 0 {
			return Conflictf("%s asked this already. It waits for an answer.", Visible(open[0].By.Name, 60))
		}
		q = Request{ID: NewID(), Kind: RequestAccept, FixKey: t.Key, About: t.Name, Text: strings.TrimSpace(reason), Until: until.UTC(), By: p.Actor(), At: now, UserID: p.UserID}
		if err := tx.InsertRequest(ctx, q); err != nil {
			return err
		}
		all, err := people(ctx, tx, func(u User) bool { return !u.Disabled && u.Roles.Has(RoleOperator) })
		if err != nil {
			return err
		}
		ids := make([]string, len(all))
		for i, u := range all {
			ids[i] = u.ID
		}
		if err := tellInbox(ctx, tx, ids, p.UserID, InboxItem{At: now, Kind: InboxAsked, By: p.Actor(), RequestID: q.ID}); err != nil {
			return err
		}
		if err := Tell(ctx, s.notifier, tx, Notice{Kind: NoticeAsked, At: now, Subject: "Can this risk be accepted?", Lines: []string{Visible(p.Actor().Public(), 100) + " asks about " + Visible(t.Name, 100)}, Path: vulnPage(t.fix)}); err != nil {
			return err
		}
		e := p.Entry(now, ActionRequestAsk, Object{Kind: "request", ID: q.ID, Name: t.Name})
		e.Details = map[string]string{"kind": string(q.Kind), "asked": "operators"}
		return tx.AddAudit(ctx, e)
	})
}

// The answers to a question whether a risk can be accepted. A refusal can have a text of its own
// in the place of the second.
const answerYes, answerNo = "Yes", "No"

// open reports whether nobody has answered a question yet.
func (q Request) open() bool { return q.AnsweredAt.IsZero() }

func (s *VulnService) AnswerAsked(ctx context.Context, p Principal, key, id string, yes bool, text string) error {
	if err := p.Require(RoleOperator); err != nil {
		return err
	}
	if err := checkID(id, "question"); err != nil {
		return err
	}
	text, err := checkRequestText(text)
	if err != nil {
		return err
	}
	now := s.now()
	var rest steps
	err = s.store.Update(ctx, func(tx Tx) error {
		q, err := tx.Request(ctx, id)
		if err != nil {
			return err
		}
		t, err := s.one(ctx, tx, key)
		if err != nil {
			return err
		}
		if q.Kind != RequestAccept || q.FixKey != t.Key {
			return NotFoundf("This question does not exist, or no longer.")
		}
		if !q.AnsweredAt.IsZero() {
			return Conflictf("This question has an answer from %s already.", Visible(q.AnsweredBy.Name, 60))
		}
		if q.Answer = cmp.Or(text, answerNo); yes {
			q.Answer = answerYes
			if err := CheckExceptionTerms(q.Text, q.Until, now); err != nil {
				return err
			}
			if rest, err = s.accept(ctx, tx, p, t, VulnAccepted, q.Text, q.Until, now); err != nil {
				return err
			}
		}
		q.AnsweredAt, q.AnsweredBy = now, p.Actor()
		if err := tx.UpdateRequest(ctx, q); err != nil {
			return err
		}
		if err := tellInbox(ctx, tx, []string{q.UserID}, p.UserID, InboxItem{At: now, Kind: InboxAnswered, By: p.Actor(), RequestID: q.ID}); err != nil {
			return err
		}
		e := p.Entry(now, ActionRequestAnswer, Object{Kind: "request", ID: q.ID, Name: t.Name})
		e.Details = map[string]string{"accepted": yesNo(yes)}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return err
	}
	return s.finish(ctx, rest)
}

// ---------- links from before design A ----------

func (s *VulnService) OfFinding(ctx context.Context, p Principal, id string) (string, error) {
	return s.keyOf(ctx, p, id, "finding", func(ctx context.Context, r Reader) (Fix, error) { f, err := r.Finding(ctx, id); return f.Fix, err })
}

func (s *VulnService) OfTask(ctx context.Context, p Principal, id string) (string, error) {
	return s.keyOf(ctx, p, id, "task", func(ctx context.Context, r Reader) (Fix, error) { t, err := r.Task(ctx, id); return t.Fix, err })
}

func (s *VulnService) OfException(ctx context.Context, p Principal, id string) (string, error) {
	return s.keyOf(ctx, p, id, "exception", func(ctx context.Context, r Reader) (Fix, error) {
		x, err := r.Exception(ctx, id)
		if err != nil {
			return Fix{}, err
		}
		if x.FindingID != "" {
			f, err := r.Finding(ctx, x.FindingID)
			return f.Fix, err
		}
		list, err := r.Findings(ctx, FindingFilter{DetectionID: x.DetectionID}, SortFindingUrgency, Descending, Page{Limit: 1})
		if err == nil && len(list.Items) == 0 {
			err = NotFoundf("No machine has this vulnerability any more.")
		}
		if err != nil {
			return Fix{}, err
		}
		return list.Items[0].Fix, nil
	})
}

func (s *VulnService) keyOf(ctx context.Context, p Principal, id, what string, fix func(ctx context.Context, r Reader) (Fix, error)) (string, error) {
	if err := p.Require(RoleViewer); err != nil {
		return "", err
	}
	if err := checkID(id, what); err != nil {
		return "", err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (string, error) {
		f, err := fix(ctx, r)
		if err != nil {
			return "", err
		}
		return VulnKey(f), nil
	})
}

// firstSentences are as many whole sentences of a text as fit, and at least one.
func firstSentences(s string, most int) string {
	s = Visible(strings.TrimSpace(s), 1000)
	end := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' && (i+1 == len(s) || s[i+1] == ' ') && (end == 0 || i < most) {
			end = i + 1
		}
	}
	if end == 0 {
		return s
	}
	return s[:end]
}
