package core

import (
	"cmp"
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ActionActivityExport is an export of the time line.
const ActionActivityExport Action = "audit.export_activity"

// ActivityService implements Activity.
type ActivityService struct {
	UnimplementedActivity
	store Store
	now   func() time.Time
}

// NewActivityService makes the service. now may be nil.
func NewActivityService(store Store, now func() time.Time) *ActivityService {
	return &ActivityService{store: store, now: clock(now)}
}

// concern is what somebody has to do with: the own teams, their machines, and
// what is watched.
type concern struct {
	userID   string
	machines map[string]bool
	things   map[On]bool
}

func concernOf(ctx context.Context, r Reader, p Principal) (concern, error) {
	c := concern{userID: p.UserID, machines: map[string]bool{}, things: map[On]bool{}}
	if p.UserID == "" {
		return c, nil
	}
	teams, err := r.TeamsOf(ctx, p.UserID)
	if err != nil {
		return c, err
	}
	for _, id := range teams {
		list, err := r.MachinesOfTeam(ctx, id)
		if err != nil {
			return c, err
		}
		for _, m := range list {
			c.machines[m] = true
		}
	}
	watches, err := r.WatchesOf(ctx, p.UserID)
	for _, w := range watches {
		if c.things[w.On] = true; w.On.Kind == OnMachine {
			c.machines[w.On.ID] = true
		}
	}
	return c, err
}

func (c concern) with(e ActivityEntry) bool {
	return c.userID != "" && e.By.ID == c.userID || c.things[e.about] || slices.ContainsFunc(e.machines, func(id string) bool { return c.machines[id] })
}

// entries reads the time line of a filter. all has the entries of the whole
// period on the chosen machines.
func (s *ActivityService) entries(ctx context.Context, r Reader, p Principal, f ActivityFilter) (from, to time.Time, all []ActivityEntry, keep func(ActivityEntry) bool, mine concern, err error) {
	now := s.now()
	if to = f.To; to.IsZero() || to.After(now) {
		to = now.Add(time.Millisecond)
	}
	days := cmp.Or(f.Days, ActivityDays)
	if days < 1 || days > MaxActivityDays {
		return from, to, nil, nil, mine, Invalidf("days", "The time line shows 1 to %d days at once.", MaxActivityDays)
	}
	// Whole days, so that the picture above the list has no half one.
	from = DayOf(to.Add(-time.Millisecond)).Time().AddDate(0, 0, 1-days)
	q := ActivityQuery{From: from, To: to, Discoveries: p.Roles.Has(RoleOperator), SignIns: p.Roles.HasAny(RoleAdmin, RoleAuditor)}
	if f.bare && len(f.Kinds) > 0 {
		q.Kinds = f.Kinds
	}
	var places map[string]bool
	if f.MachineID != "" || f.Tag != "" || f.Owner != "" {
		q.Machines, places = []string{}, map[string]bool{}
		if f.MachineID != "" {
			if !ValidID(f.MachineID) {
				return from, to, nil, nil, mine, NotFoundf("This machine does not exist, or no longer.")
			}
			q.Machines = append(q.Machines, f.MachineID)
		} else {
			list, err := r.SelectedMachines(ctx, MachineSelection{Filter: &MachineFilter{Tag: f.Tag, Owner: f.Owner}})
			if err != nil {
				return from, to, nil, nil, mine, err
			}
			for _, m := range list {
				q.Machines = append(q.Machines, m.ID)
			}
		}
		for _, id := range q.Machines {
			places[id] = true
		}
	}
	rows, err := r.ActivityRows(ctx, q)
	if err != nil {
		return from, to, nil, nil, mine, err
	}
	if places != nil { // "changed a machine, 10 times" counts these machines alone
		rows.Audit = slices.DeleteFunc(rows.Audit, func(e AuditEntry) bool { return e.Object.Kind == "machine" && !places[e.Object.ID] })
	}
	all = NewActivity(rows)
	if places != nil {
		// Scans were chosen by their machines already.
		all = slices.DeleteFunc(all, func(e ActivityEntry) bool {
			return e.Kind != ActivityScan && !slices.ContainsFunc(e.machines, func(id string) bool { return places[id] })
		})
	}
	if mine, err = concernOf(ctx, r, p); err != nil {
		return from, to, nil, nil, mine, err
	}
	text := strings.ToLower(strings.TrimSpace(f.Query))
	keep = func(e ActivityEntry) bool {
		return e.says(text) && (len(f.Kinds) == 0 || slices.Contains(f.Kinds, e.Kind)) && (len(f.ScanKinds) == 0 || slices.Contains(f.ScanKinds, e.ScanKind)) &&
			(!f.Problems || e.Problem) && (!f.Mine || mine.with(e)) && (f.ActorID == "" || e.By.ID == f.ActorID)
	}
	return from, to, all, keep, mine, nil
}

// says reports whether a text in small letters stands in the entry.
func (e ActivityEntry) says(text string) bool {
	return text == "" || strings.Contains(strings.ToLower(e.Title), text) || strings.Contains(strings.ToLower(e.Detail), text) ||
		slices.ContainsFunc(e.Machines, func(m MachineRef) bool { return strings.Contains(strings.ToLower(m.Name), text) })
}

func (s *ActivityService) List(ctx context.Context, p Principal, f ActivityFilter, page Page) (ActivityPage, error) {
	if err := p.Require(RoleViewer); err != nil {
		return ActivityPage{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (ActivityPage, error) { return s.list(ctx, r, p, f, page) })
}

// list is List on a snapshot that is open already. The start pages use it: a
// second connection for each page could leave none for anybody.
func (s *ActivityService) list(ctx context.Context, r Reader, p Principal, f ActivityFilter, page Page) (ActivityPage, error) {
	out := ActivityPage{Kinds: map[ActivityKind]int{}, ScanKinds: map[ActivityScanKind]int{}, People: []ActivityActor{}, Days: []ActivityDay{}, List: List[ActivityEntry]{Items: []ActivityEntry{}}}
	from, to, all, keep, mine, err := s.entries(ctx, r, p, f)
	if err != nil {
		return out, err
	}
	out.From, out.To = from, to
	if now := s.now(); f.To.IsZero() {
		rows, err := r.ActivityRows(ctx, ActivityQuery{From: now.Add(ClockSlack), To: now.AddDate(100, 0, 0), Discoveries: p.Roles.Has(RoleOperator), SignIns: p.Roles.HasAny(RoleAdmin, RoleAuditor)})
		if err != nil {
			return out, err
		}
		out.Later = len(NewActivity(rows))
	}
	days := map[Day]int{}
	for d := from; d.Before(to); d = d.AddDate(0, 0, 1) {
		days[DayOf(d)] = len(out.Days)
		out.Days = append(out.Days, ActivityDay{Day: DayOf(d), Kinds: map[ActivityKind]int{}, Problems: map[ActivityKind]int{}})
	}
	people := map[string]int{}
	for _, e := range all {
		out.Kinds[e.Kind]++
		if e.Kind == ActivityScan && e.ScanKind != "" {
			out.ScanKinds[e.ScanKind]++
		}
		if e.Problem {
			out.Problems++
		}
		if mine.with(e) {
			out.Mine++
		}
		if i, ok := days[DayOf(e.At)]; ok {
			if out.Days[i].Kinds[e.Kind]++; e.Problem {
				out.Days[i].Problems[e.Kind]++
			}
		}
		if e.By.Kind == KindUser && e.Kind != ActivityScan && e.Kind != ActivityReport {
			i, known := people[e.By.ID]
			if !known {
				i = len(out.People)
				people[e.By.ID] = i
				out.People = append(out.People, ActivityActor{By: e.By})
			}
			out.People[i].N++
		}
	}
	slices.SortStableFunc(out.People, func(a, b ActivityActor) int { return cmp.Or(b.N-a.N, cmp.Compare(a.By.Name, b.By.Name)) })
	out.People = out.People[:min(len(out.People), 20)]
	list := slices.DeleteFunc(slices.Clone(all), func(e ActivityEntry) bool { return !keep(e) })
	out.Total = len(list)
	out.List, err = s.page(list, page)
	return out, err
}

// page cuts one page. The cursor is the time and the id of the last entry: a
// new entry above it moves nothing, and one that is gone does no harm.
func (s *ActivityService) page(list []ActivityEntry, page Page) (List[ActivityEntry], error) {
	from := 0
	if page.Cursor != "" {
		at, id, ok := strings.Cut(page.Cursor, " ")
		n, err := strconv.ParseInt(at, 10, 64)
		if !ok || err != nil {
			return List[ActivityEntry]{Items: []ActivityEntry{}}, Invalidf("cursor", "The position in the list is not valid. Open the list again.")
		}
		last := time.UnixMilli(n)
		from = len(list)
		if i := slices.IndexFunc(list, func(e ActivityEntry) bool { return e.At.Before(last) || e.At.Equal(last) && e.ID > id }); i >= 0 {
			from = i
		}
	}
	to := min(from+page.Size(), len(list))
	out := List[ActivityEntry]{Items: append([]ActivityEntry{}, list[from:to]...)}
	if to < len(list) {
		out.Next = strconv.FormatInt(list[to-1].At.UnixMilli(), 10) + " " + list[to-1].ID
	}
	return out, nil
}

func (s *ActivityService) Export(ctx context.Context, p Principal, f ActivityFilter, opts ExportOptions, w io.Writer) (int, error) {
	if err := p.Require(RoleViewer); err != nil {
		return 0, err
	}
	var list []ActivityEntry
	read := func(r Reader) (int, error) {
		_, _, all, keep, _, err := s.entries(ctx, r, p, f)
		list = slices.DeleteFunc(all, func(e ActivityEntry) bool { return !keep(e) })
		return len(list), err
	}
	columns := []string{"at", "kind", "what", "detail", "who", "machines", "opened", "closed", "exposed", "not_checked", "problem", "scan_id", "page"}
	return exportOf(ctx, s.store, p.Entry(s.now(), ActionActivityExport, Object{Kind: "activity"}), opts, w, EncodeActivityFilter(f).Encode(), read, func(_ Reader, head exportHead) (int, error) {
		return writeTable(w, opts.Format, "Activity", columns, head, func(string) (rows [][]any, more string, err error) {
			for _, e := range list {
				rows = append(rows, []any{e.At, string(e.Kind), e.Title, e.Detail, e.By.Public(), e.MachineCount, e.Opened, e.Closed, e.Exposed, e.NotChecked, e.Problem, e.ScanID, e.Path})
			}
			return rows, "", nil
		})
	})
}
