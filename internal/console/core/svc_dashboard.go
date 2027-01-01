package core

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/model"
)

// DashboardService implements Dashboard.
type DashboardService struct {
	UnimplementedDashboard
	store   Store
	content Content
	reviews WaitingReviews
	now     func() time.Time
	// host looks at the disk and the last backup. nil when nobody has said how.
	host func() (ConsoleAbout, error)
}

// SetHost says how the console looks at its own disk.
func (s *DashboardService) SetHost(f func() (ConsoleAbout, error)) { s.host = f }

func (s *DashboardService) About(ctx context.Context, p Principal) (ConsoleAbout, error) {
	if err := p.Require(RoleOperator); err != nil {
		return ConsoleAbout{}, err
	}
	out := ConsoleAbout{}
	if s.host != nil {
		var err error
		if out, err = s.host(); err != nil {
			return out, err
		}
	}
	out.Version = brand.Full()
	out.Low = out.DiskKnown && out.DiskFree < max(MinDiskFree, out.Database)
	var err error
	out.Data, err = query(ctx, s.store, func(ctx context.Context, r Reader) (*DataSizes, error) { return dataSizes(ctx, r) })
	return out, err
}

// WaitingReviews says how many files wait in the review workspace, and whether
// it is switched on. ReviewService has it.
type WaitingReviews interface {
	Waiting(ctx context.Context, p Principal) (on bool, n int, err error)
}

// NewDashboardService makes the service. reviews and now may be nil.
func NewDashboardService(store Store, content Content, reviews WaitingReviews, now func() time.Time) *DashboardService {
	return &DashboardService{store: store, content: content, reviews: reviews, now: clock(now)}
}

// State is asked for by every page. It costs five small queries.
func (s *DashboardService) State(ctx context.Context, p Principal) (DataState, error) {
	if err := p.Require(RoleViewer); err != nil {
		return DataState{}, err
	}
	status, err := s.content.Status(ctx, p)
	if err != nil {
		return DataState{}, err
	}
	out, err := query(ctx, s.store, func(ctx context.Context, r Reader) (DataState, error) {
		h, err := r.MachineHealth(ctx)
		if err != nil {
			return DataState{}, err
		}
		out := DataState{Machines: h.Enabled, Paused: h.Disabled, NotChecked: h.NotChecked, NotCompared: h.NotCompared, ReadLess: h.ReadLess}
		scans, err := r.Scans(ctx, ScanFilter{Kind: KindScan, States: slices.DeleteFunc(ScanStates(), func(s ScanState) bool { return !s.Ended() })}, Page{Limit: 20})
		if err != nil {
			return out, err
		}
		now := s.now()
		for i, x := range scans.Items {
			// The scans of a clock that ran ahead stay at the top until their day comes.
			if i == 0 || InFuture(out.LastScanAt, now) && !InFuture(x.FinishedAt, now) {
				out.LastScanAt, out.First = x.FinishedAt, len(scans.Items) == 1
			}
		}
		signed := time.Time{}
		if status.Active {
			signed = status.Info.GeneratedAt
		}
		out.Clock, err = DoubtClock(ctx, r, now, signed, h.NewestScanAt)
		return out, err
	})
	if err != nil {
		return out, err
	}
	if status.Active {
		out.ContentVersion, out.ContentAt, out.ContentStale = status.Info.ContentVersion, status.Info.GeneratedAt, status.Info.Stale
	}
	if s.reviews != nil {
		out.Review, out.ReviewsWaiting, err = s.reviews.Waiting(ctx, p)
	}
	return out, err
}

func (s *DashboardService) Estate(ctx context.Context, p Principal) ([]MachineMark, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]MachineMark, error) { return r.MachineMarks(ctx) })
}

// Sizes of the lists on the overview. Each one links to the full list.
const (
	overviewFixes = 8
	overviewScans = 10
)

func (s *DashboardService) Overview(ctx context.Context, p Principal) (Overview, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Overview{}, err
	}
	status, err := s.content.Status(ctx, p)
	if err != nil {
		return Overview{}, err
	}
	now := s.now()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Overview, error) {
		o := Overview{Content: status, Issues: []MachineIssue{}, Running: []Scan{}, Filters: []FilterCount{}}
		var err error
		if o.Counts, err = r.CountFindings(ctx, FindingFilter{States: []FindingState{FindingOpen, FindingAccepted, FindingFalseAlarm}}); err != nil {
			return o, err
		}
		exposed, err := r.PreviewSelection(ctx, FindingSelection{Filter: &FindingFilter{States: []FindingState{FindingOpen}, Verdicts: []model.Verdict{model.VerdictExposed}}})
		if err != nil {
			return o, err
		}
		o.ExposedMachines = exposed.Machines
		updates := openOnly(FindingFilter{FixKinds: []FixKind{FixUpdate}})
		fixes, err := r.FindingsByFix(ctx, updates, Page{Limit: overviewFixes})
		if err != nil {
			return o, err
		}
		o.Fixes = fixes.Items
		n, err := r.CountFixes(ctx, updates)
		if err != nil {
			return o, err
		}
		o.Updates, o.UpdatesByVersion, o.VersionsWithUpdate = n.Groups, n.ByVersion, n.Versions
		overdue, err := r.TotalFindings(ctx, FindingFilter{Overdue: true}, MaxTotal)
		if err != nil {
			return o, err
		}
		o.Overdue = overdue.N
		if o.Machines, err = r.MachineHealth(ctx); err != nil {
			return o, err
		}
		if o.Access, err = r.AccessOverview(ctx); err != nil {
			return o, err
		}
		all, err := issues(ctx, r)
		if err != nil {
			return o, err
		}
		// GroupIssues sorts them too. Many are shown by their cause alone.
		if o.IssueGroups = GroupIssues(all); len(all) <= MaxIssues {
			o.Issues = all
		}
		yes := true
		less, err := r.Machines(ctx, MachineFilter{Enabled: &yes, ReadLess: true}, SortMachineName, Ascending, Page{Limit: MaxIssues})
		if err != nil {
			return o, err
		}
		for _, m := range less.Items {
			o.ReadLess = append(o.ReadLess, m.Ref())
		}
		for _, state := range []ScanState{ScanRunning, ScanQueued} {
			list, err := r.Scans(ctx, ScanFilter{State: state}, Page{Limit: overviewScans})
			if err != nil {
				return o, err
			}
			o.Running = append(o.Running, list.Items...)
		}
		if o.Filters, err = filterCounts(ctx, r, p); err != nil {
			return o, err
		}
		o.Clean, err = clean(ctx, r, o, now)
		return o, err
	})
}

// issues lists the enabled machines without a current answer, with the reason
// and the next step of each. A machine that the version data does not cover has
// an answer that is not complete: Overview.Machines counts these.
func issues(ctx context.Context, r Reader) ([]MachineIssue, error) {
	out := []MachineIssue{}
	enabled, checked := true, false
	machines, err := r.SelectedMachines(ctx, MachineSelection{Filter: &MachineFilter{Enabled: &enabled, Checked: &checked}})
	if err != nil || len(machines) == 0 {
		return out, err
	}
	waiting := map[string]time.Time{}
	if slices.ContainsFunc(machines, func(m Machine) bool { return m.HostKey == HostKeyWaiting || m.HostKey == HostKeyChanged }) {
		for page := (Page{Limit: MaxPageSize}); ; {
			keys, err := r.WaitingHostKeys(ctx, page)
			if err != nil {
				return out, err
			}
			for _, k := range keys.Items {
				if first, ok := waiting[k.Machine.ID]; !ok || k.FirstSeenAt.Before(first) {
					waiting[k.Machine.ID] = k.FirstSeenAt
				}
			}
			if page.Cursor = keys.Next; page.Cursor == "" {
				break
			}
		}
	}
	for _, m := range machines {
		if x, ok := m.Issue(waiting[m.ID]); ok {
			out = append(out, x)
		}
	}
	return out, nil
}

// filterCounts counts the matches of the standard filters and of those that the
// user put on the overview.
func filterCounts(ctx context.Context, r Reader, p Principal) ([]FilterCount, error) {
	out := []FilterCount{}
	filters := StandardFilters(FilterFindings)
	if p.UserID != "" {
		own, err := r.SavedFilters(ctx, p.UserID, "")
		if err != nil {
			return nil, err
		}
		// A shared filter stands on the overview of its owner, and of nobody
		// else who did not ask for it.
		filters = append(filters, slices.DeleteFunc(own, func(f SavedFilter) bool { return f.UserID != p.UserID })...)
	}
	for _, f := range filters {
		if !f.Dashboard {
			continue
		}
		n, err := countFilter(ctx, r, f)
		if err != nil {
			return nil, err
		}
		out = append(out, FilterCount{Filter: f, Total: n})
	}
	return out, nil
}

// countFilter counts what a filter matches now. One of the fixes counts the
// open findings that match, as the page of the fixes does.
func countFilter(ctx context.Context, r Reader, f SavedFilter) (FindingTotal, error) {
	q, err := url.ParseQuery(f.Query)
	if err != nil {
		return FindingTotal{}, err
	}
	switch f.Page {
	case FilterScans:
		sf, err := ParseScanFilter(q, PageParameters()...)
		if err != nil {
			return FindingTotal{}, err
		}
		n, err := r.CountScans(ctx, sf)
		return FindingTotal{N: n}, err
	case FilterActivity, FilterLogs, FilterTasks:
		return FindingTotal{}, nil // PinnedView.Total says which ones have a number
	}
	if f.Page == FilterMachines {
		mf, err := ParseMachineFilter(q, PageParameters()...)
		if err != nil {
			return FindingTotal{}, err
		}
		n, err := r.CountMachines(ctx, mf, GroupNothing)
		if err != nil {
			return FindingTotal{}, err
		}
		return FindingTotal{N: n[0].Machines}, nil
	}
	ff, err := ParseFindingFilter(q, PageParameters()...)
	if err != nil {
		return FindingTotal{}, err
	}
	if f.Page == FilterFixes {
		ff = openOnly(ff)
	}
	return r.TotalFindings(ctx, ff, MaxTotal)
}

// clean decides whether a page may show the green state. Everything that is
// not known counts against it: a machine that was never scanned, whose last
// scan failed or is old, that is read less well than before or waits for a
// host key, whose packages were not all compared with version data, a web server
// that shows no version, a machine whose release gets no fixes any more, on
// which something runs since before its update or on which containers run or may
// run, and content that is stale, missing or not complete.
func clean(ctx context.Context, r Reader, o Overview, now time.Time) (bool, error) {
	m := o.Machines
	if m.Enabled == 0 || m.NeverScanned > 0 || m.LastFailed > 0 || m.HostKeyPending > 0 || m.HostKeyChanged > 0 || m.ReadLess > 0 ||
		m.NoVersionData > 0 || m.PartVersionData > 0 || m.UnreadPackages > 0 || m.UndecidedWeb > 0 || m.Unsupported > 0 || m.WaitForRestart > 0 ||
		m.WithContainers > 0 || m.ContainersNotKnown > 0 {
		return false, nil
	}
	if !o.Content.Active || o.Content.Info.Stale || o.Content.Refused || len(o.Content.Info.DetectionsSkipped) > 0 {
		return false, nil
	}
	if slices.ContainsFunc(o.Counts, func(c FindingCount) bool { return c.Status == FindingOpen && c.N > 0 }) {
		return false, nil
	}
	yes := true
	oldest, err := r.Machines(ctx, MachineFilter{Enabled: &yes}, SortMachineLastScan, Ascending, Page{Limit: 1})
	if err != nil || len(oldest.Items) == 0 {
		return false, err
	}
	return !Outdated(oldest.Items[0].LastGoodScanAt, now), nil
}

func (s *DashboardService) Trend(ctx context.Context, p Principal, f SpanFilter, from, to Day) ([]TrendPoint, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	var problems Problems
	if from.Time().IsZero() {
		problems.Addf("from", "The first day is a date such as 2026-12-25.")
	}
	if to.Time().IsZero() {
		problems.Addf("to", "The last day is a date such as 2026-12-25.")
	}
	days := int(to.Time().Sub(from.Time())/(24*time.Hour)) + 1
	if problems.Err() == nil && (days < 1 || days > MaxTrendDays) {
		problems.Addf("to", "A trend has 1 to %d days, and the last day is not before the first.", MaxTrendDays)
	}
	for _, v := range f.Verdicts {
		if !slices.Contains(ShownVerdicts(), v) {
			problems.Addf("verdict", "There is no finding with the verdict %q.", Visible(string(v), 40))
		}
	}
	for _, l := range f.Priorities {
		if !slices.Contains(model.Levels(), l) {
			problems.Addf("priority", "There is no priority %q.", Visible(string(l), 40))
		}
	}
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]TrendPoint, error) { return r.Trend(ctx, f, from, to, FreshDays) })
}

// Movement explains the line of the exposed findings between the ends of two
// days.
func (s *DashboardService) Movement(ctx context.Context, p Principal, from, to Day) (Movement, error) {
	line, err := s.Trend(ctx, p, SpanFilter{Verdicts: []model.Verdict{model.VerdictExposed}}, from, to)
	if err != nil {
		return Movement{}, err
	}
	moves, err := query(ctx, s.store, func(ctx context.Context, r Reader) ([]ExposedMove, error) {
		return r.ExposedMoves(ctx, EndOfDay(from.Time()).Add(time.Second-time.Millisecond), EndOfDay(to.Time()).Add(time.Second-time.Millisecond))
	})
	if err != nil {
		return Movement{}, err
	}
	return NewMovement(from, to, line[0].Total(), line[len(line)-1].Total(), moves), nil
}

// maxSearchText is the longest text for the search box.
const maxSearchText = 200

func (s *DashboardService) Search(ctx context.Context, p Principal, text string) (SearchResult, error) {
	if err := p.Require(RoleViewer); err != nil {
		return SearchResult{}, err
	}
	text = strings.TrimSpace(text)
	if len([]rune(text)) > maxSearchText {
		return SearchResult{}, Invalidf("q", "Search for at most %d characters.", maxSearchText)
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (SearchResult, error) { return r.Search(ctx, text) })
}
