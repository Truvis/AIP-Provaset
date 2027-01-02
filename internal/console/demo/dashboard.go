package demo

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strconv"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

func itoa(n int) string { return strconv.Itoa(n) }

type dashboard struct {
	core.UnimplementedDashboard
	services
}

// open findings of the estate, exposed ones alone or all.
func (w *World) openOnes(verdicts ...model.Verdict) core.FindingFilter {
	return core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Verdicts: verdicts}
}

func (w *World) health() core.MachineHealth {
	var h core.MachineHealth
	for _, m := range w.machines {
		if !m.Enabled {
			h.Disabled++
			continue
		}
		h.Enabled++
		h.NeverScanned += btoi(m.LastGoodScanAt.IsZero())
		h.LastFailed += btoi(m.LastError != "")
		h.HostKeyPending += btoi(m.HostKey == core.HostKeyWaiting)
		h.HostKeyChanged += btoi(m.HostKey == core.HostKeyChanged)
		h.ReadLess += btoi(m.LastError == "" && len(m.Access.Lost) > 0)
		h.NotChecked += btoi(core.TroubleOf(m.Machine) != core.TroubleNone)
		h.NotCompared += btoi(m.VersionState.Blind() && core.TroubleOf(m.Machine) == core.TroubleNone)
		h.NoVersionData += btoi(m.VersionState == core.VersionNone)
		h.PartVersionData += btoi(m.VersionState == core.VersionPartial)
		h.Unsupported += btoi(m.EndOfSupport != "")
		h.WaitForRestart += btoi(len(m.OldPrograms) > 0)
		h.WithContainers += btoi(core.ContainersRun.Match(m.Containers))
		h.ContainersNotKnown += btoi(core.ContainersNotKnown.Match(m.Containers))
	}
	return h
}

func (w *World) issues() []core.MachineIssue {
	var out []core.MachineIssue
	for _, m := range w.machines {
		if !m.Enabled {
			continue
		}
		if x, ok := m.Issue(m.waiting); ok {
			out = append(out, x)
		}
	}
	return out
}

func (s dashboard) Overview(ctx context.Context, p core.Principal) (core.Overview, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.Overview{}, err
	}
	out := core.Overview{Machines: w.health(), Content: w.contentStatus(), Access: w.accessOverview()}
	out.Counts, _ = w.count(core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}})
	exposed, _ := w.some(w.openOnes(model.VerdictExposed), "", core.Ascending)
	names := map[string]bool{}
	for _, f := range exposed {
		names[f.Machine.ID] = true
	}
	out.ExposedMachines = len(names)
	f := w.openOnes()
	f.FixKinds = []core.FixKind{core.FixUpdate}
	fixes, _ := w.fixes(f)
	for _, x := range fixes {
		out.UpdatesByVersion += btoi(x.ByVersion > 0)
		out.VersionsWithUpdate += x.ByVersion
	}
	out.Updates, out.Fixes = len(fixes), fixes[:min(8, len(fixes))]
	late, _ := w.total(core.FindingFilter{Overdue: true})
	out.Overdue = late.N
	issues := w.issues()
	out.IssueGroups = core.GroupIssues(issues) // sorts them too
	if len(issues) <= core.MaxIssues {
		out.Issues = issues
	}
	for _, m := range w.machines {
		if m.Enabled && m.LastError == "" && len(m.Access.Lost) > 0 && len(out.ReadLess) < core.MaxIssues {
			out.ReadLess = append(out.ReadLess, m.Ref())
		}
	}
	for _, x := range w.scans {
		if !x.State.Ended() {
			out.Running = append(out.Running, x.Scan)
		}
	}
	out.Filters = w.filterCounts(p, core.FilterFindings, true)
	open, _ := w.total(w.openOnes())
	out.Clean = len(w.machines) > 0 && len(issues) == 0 && !w.stale() && open.N == 0
	return out, nil
}

func (s dashboard) About(_ context.Context, p core.Principal) (core.ConsoleAbout, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ConsoleAbout{}, err
	}
	return core.ConsoleAbout{Version: product + " 2.0", StartedAt: at(2026, 12, 21, 4, 2), Database: 412 << 20, DiskKnown: true, DiskFree: 31 << 30, DiskSize: 80 << 30, BackupAt: at(2026, 12, 25, 2, 30), BackupSize: 398 << 20,
		Data: &core.DataSizes{At: at(2026, 12, 25, 4, 2), Bytes: map[core.DataKind]int64{core.DataFindings: 96 << 20, core.DataMachines: 18 << 20, core.DataScans: 122 << 20, core.DataLogs: 71 << 20, core.DataFacts: 9 << 20, core.DataReports: 64 << 20, core.DataAudit: 11 << 20, core.DataRest: 2 << 20}}}, nil
}

func (s dashboard) State(ctx context.Context, p core.Principal) (core.DataState, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.DataState{}, err
	}
	h, c := w.health(), w.contentStatus()
	out := core.DataState{Machines: h.Enabled, Paused: h.Disabled, NotChecked: len(w.issues()), NotCompared: h.NotCompared, ReadLess: h.ReadLess, Review: true, Clock: w.clockDoubt()}
	out.SetContent(c)
	scans := 0
	for _, m := range w.machines {
		if m.LastScanAt.After(out.LastScanAt) && !core.InFuture(m.LastScanAt, w.now()) {
			out.LastScanAt = m.LastScanAt
		}
	}
	for _, x := range w.scans {
		scans += btoi(x.Kind == core.KindScan && x.State.Ended())
	}
	out.First = scans == 1
	if p.Roles.Has(core.RoleReviewer) {
		out.ReviewsWaiting = len(w.waitingReviews())
	}
	return out, nil
}

func (s dashboard) Estate(ctx context.Context, p core.Principal) ([]core.MachineMark, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	open, _ := w.some(w.openOnes(), "", core.Ascending)
	of := map[string][]core.Finding{}
	for _, f := range open {
		of[f.Machine.ID] = append(of[f.Machine.ID], f)
	}
	order := append(slices.DeleteFunc(core.ShownVerdicts(), func(v model.Verdict) bool { return v == model.VerdictAffectedNotExposed }), model.VerdictAffectedNotExposed)
	rank := func(v model.Verdict) int { return slices.Index(order, v) }
	out := []core.MachineMark{}
	for _, m := range w.machines {
		if !m.Enabled {
			continue
		}
		x := core.MachineMark{Machine: m.Ref(), Owner: m.Owner, Tags: m.Tags, Checked: core.TroubleOf(m.Machine) == core.TroubleNone, LastGoodScanAt: m.LastGoodScanAt}
		for _, f := range of[m.ID] {
			if f.Shown() == core.ExposedByVersion {
				x.ByVersion++
				continue
			}
			name := cmp.Or(f.Fix.Package, sourceOf(f))
			i := slices.IndexFunc(x.Packages, func(p core.PackageMark) bool { return p.Package == name })
			switch {
			case i < 0:
				x.Packages = append(x.Packages, core.PackageMark{Package: name, Verdict: f.Shown()})
			case rank(f.Shown()) < rank(x.Packages[i].Verdict):
				x.Packages[i].Verdict = f.Shown()
			}
		}
		slices.SortStableFunc(x.Packages, func(a, b core.PackageMark) int {
			return cmp.Or(rank(a.Verdict)-rank(b.Verdict), cmp.Compare(a.Package, b.Package))
		})
		out = append(out, x)
	}
	return out, nil
}

// sourceOf names the package of a finding that has no version row.
func sourceOf(f core.Finding) string {
	names := map[string]string{"CVE-2024-6387": "openssh", "CVE-2025-26465": "openssh", "CVE-2023-4911": "glibc", "CVE-2021-3156": "sudo"}
	return cmp.Or(names[f.DetectionID], f.Package)
}

// Trend draws the invented past of the sample. Its last day has the numbers
// of now.
func (s dashboard) Trend(ctx context.Context, p core.Principal, f core.SpanFilter, from, to core.Day) ([]core.TrendPoint, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	first, last := from.Time(), to.Time()
	if first.IsZero() || last.Before(first) || last.Sub(first) > core.MaxTrendDays*24*time.Hour {
		return nil, core.Invalidf("from", "Give a first and a last day, at most %d days apart.", core.MaxTrendDays)
	}
	today := core.DayOf(w.now()).Time()
	exposed, _ := w.total(w.openOnes(model.VerdictExposed))
	h := w.history
	out := []core.TrendPoint{}
	for d := first; !d.After(last); d = d.AddDate(0, 0, 1) {
		point := core.TrendPoint{Day: core.DayOf(d), Open: map[model.Level]int{}, Opened: map[core.Cause]int{}}
		i := len(h.Exposed) - 1 - int(today.Sub(d)/(24*time.Hour))
		if i >= 0 && i < len(h.Exposed) {
			point.Open[model.LevelHigh] = h.Exposed[i]
			point.Machines, point.Checked = h.Machines[i], h.Machines[i]-h.Unchecked[i]
		}
		if d.Equal(today) {
			point.Open[model.LevelHigh] = exposed.N
			point.Machines = w.health().Enabled
			point.Checked = point.Machines - len(w.issues())
		}
		if i == 20 { // the day on which content 41 came
			point.ContentVersion, point.Opened[core.CauseContent] = 41, map[Size]int{Large: 5}[w.opts.Size]
			if point.Opened[core.CauseContent] == 0 {
				point.Opened[core.CauseContent] = 2
			}
		}
		out = append(out, point)
	}
	return out, nil
}

func (s dashboard) Movement(ctx context.Context, p core.Principal, from, to core.Day) (core.Movement, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.Movement{}, err
	}
	now, _ := w.total(w.openOnes(model.VerdictExposed))
	out := core.Movement{From: from, To: to, End: now.N}
	refs := func(names ...string) []core.MachineRef {
		var out []core.MachineRef
		for _, n := range names {
			out = append(out, w.byName(n).Ref())
		}
		return out
	}
	until := at(2027, 1, 31, 0, 0)
	switch w.opts.Size {
	case Usual:
		out.Start = 14
		out.Lines = []core.MovementLine{
			{Kind: core.MoveNew, N: 3, Packages: []string{"glibc", "nginx", "openssh"}, MachineCount: 3},
			{Kind: core.MoveContent},
			{Kind: core.MoveBack, N: 1, Packages: []string{"openssh"}, Machines: refs("web-01"), MachineCount: 1},
			{Kind: core.MoveFixed, N: -1, Packages: []string{"openssh"}, Machines: refs("web-03"), MachineCount: 1},
			{Kind: core.MoveAccepted, N: -1, Packages: []string{"sudo"}, Machines: refs("legacy-erp-01"), MachineCount: 1, Until: until},
		}
	case Large:
		out.Start = 48
		out.Lines = []core.MovementLine{
			{Kind: core.MoveNew, N: 12, Packages: []string{"openssh", "nginx"}, MachineCount: 11},
			{Kind: core.MoveContent, N: 2, ContentVersion: 42},
			{Kind: core.MoveBack, N: 4, Packages: []string{"openssh"}, MachineCount: 4},
			{Kind: core.MoveFixed, N: -10, Packages: []string{"openssh", "glibc"}, MachineCount: 9},
			{Kind: core.MoveAccepted, N: -2, Packages: []string{"sudo"}, MachineCount: 2},
		}
	default:
		out.Lines = []core.MovementLine{{Kind: core.MoveNew, N: now.N, MachineCount: 1}}
	}
	sum := out.Start
	for _, l := range out.Lines {
		sum += l.N
	}
	// What was closed since the page was opened first.
	if d := out.End - sum; d != 0 {
		out.Lines = append(out.Lines, core.MovementLine{Kind: core.MoveOther, N: d, MachineCount: 1})
	}
	return out, nil
}

func (s dashboard) Search(ctx context.Context, p core.Principal, text string) (core.SearchResult, error) {
	w, done := s.open(ctx)
	defer done()
	out := core.SearchResult{Machines: []core.MachineRef{}, Detections: []core.DetectionHit{}, Packages: []core.PackageHit{}, Programs: []core.ProgramHit{}, Ports: []core.PortHit{}}
	if err := p.Require(core.RoleViewer); err != nil || text == "" {
		return out, err
	}
	for _, m := range w.machines {
		if contains(m.Name, text) || contains(m.address, text) {
			out.Machines = append(out.Machines, m.Ref())
		}
	}
	port, proto := core.PortOf(text)
	for _, m := range w.machines {
		for name := range m.packages {
			if !contains(name, text) {
				continue
			}
			i := slices.IndexFunc(out.Programs, func(h core.ProgramHit) bool { return h.Name == name })
			if i < 0 {
				i = len(out.Programs)
				out.Programs = append(out.Programs, core.ProgramHit{Name: name, First: m.Ref()})
			}
			out.Programs[i].Machines++
		}
		if port == 0 {
			continue
		}
		for _, l := range w.servicesOf(m).Ports {
			if l.Port != port || proto != "" && proto != l.Proto {
				continue
			}
			i := slices.IndexFunc(out.Ports, func(h core.PortHit) bool { return h.Proto == l.Proto && h.Program == l.Program })
			if i < 0 {
				i = len(out.Ports)
				out.Ports = append(out.Ports, core.PortHit{Port: port, Proto: l.Proto, Program: l.Program, First: m.Ref()})
			}
			out.Ports[i].Machines++
		}
	}
	slices.SortFunc(out.Programs, func(a, b core.ProgramHit) int { return cmp.Or(len(a.Name)-len(b.Name), cmp.Compare(a.Name, b.Name)) })
	for _, f := range w.findings {
		open := btoi(f.State == core.FindingOpen)
		if contains(f.DetectionID, text) || contains(f.Title, text) {
			i := slices.IndexFunc(out.Detections, func(h core.DetectionHit) bool { return h.ID == f.DetectionID })
			if i < 0 {
				i = len(out.Detections)
				out.Detections = append(out.Detections, core.DetectionHit{ID: f.DetectionID, Title: f.Title})
			}
			out.Detections[i].Open += open
		}
		if name := cmp.Or(f.Fix.Package, sourceOf(f.Finding)); contains(name, text) && open == 1 {
			i := slices.IndexFunc(out.Packages, func(h core.PackageHit) bool { return h.Name == name })
			if i < 0 {
				i = len(out.Packages)
				out.Packages = append(out.Packages, core.PackageHit{Name: name})
			}
			out.Packages[i].Open++
		}
	}
	slices.SortStableFunc(out.Detections, func(a, b core.DetectionHit) int { return b.Open - a.Open })
	slices.SortStableFunc(out.Packages, func(a, b core.PackageHit) int { return b.Open - a.Open })
	cut := func(n int) int {
		out.More = out.More || n > core.MaxSearchHits
		return min(n, core.MaxSearchHits)
	}
	out.Programs = out.Programs[:cut(len(out.Programs))]
	out.Machines, out.Detections, out.Packages = out.Machines[:cut(len(out.Machines))], out.Detections[:cut(len(out.Detections))], out.Packages[:cut(len(out.Packages))]
	return out, nil
}

// ---------- saved filters ----------

type savedFilters struct {
	core.UnimplementedSavedFilters
	services
}

func (w *World) filtersOf(p core.Principal, pg core.FilterPage) []core.SavedFilter {
	out := []core.SavedFilter{}
	for _, f := range w.filters {
		if (pg == "" || f.Page == pg) && (f.Shared || f.UserID == p.UserID) {
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, b core.SavedFilter) int { return fold(a.Name, b.Name) })
	return out
}

func (w *World) filterCounts(p core.Principal, pg core.FilterPage, dashboard bool) []core.FilterCount {
	out := []core.FilterCount{}
	for _, f := range append(core.StandardFilters(pg), w.filtersOf(p, pg)...) {
		if dashboard && !f.Dashboard {
			continue
		}
		c := core.FilterCount{Filter: f}
		q, _ := url.ParseQuery(f.Query)
		if f.Page == core.FilterFindings || f.Page == core.FilterFixes {
			if x, err := core.ParseFindingFilter(q, core.PageParameters()...); err == nil {
				if f.Page == core.FilterFixes && len(x.States) == 0 {
					x.States = []core.FindingState{core.FindingOpen}
				}
				c.Total, _ = w.total(x)
			}
		}
		if f.Page == core.FilterMachines {
			if x, err := core.ParseMachineFilter(q, core.PageParameters()...); err == nil {
				list, _ := w.sorted(x, "", core.Ascending)
				c.Total.N = len(list)
			}
		}
		out = append(out, c)
	}
	return out
}

func (s savedFilters) List(ctx context.Context, p core.Principal, pg core.FilterPage) ([]core.SavedFilter, error) {
	w, done := s.open(ctx)
	defer done()
	return w.filtersOf(p, pg), p.Require(core.RoleViewer)
}

func (s savedFilters) Counts(ctx context.Context, p core.Principal, pg core.FilterPage) ([]core.FilterCount, error) {
	w, done := s.open(ctx)
	defer done()
	return w.filterCounts(p, pg, false), p.Require(core.RoleViewer)
}

func (s savedFilters) Save(ctx context.Context, p core.Principal, in core.SavedFilter) (core.SavedFilter, error) {
	w, done := s.open(ctx)
	defer done()
	role := core.RoleViewer
	if in.Shared {
		role = core.RoleOperator
	}
	if err := cmp.Or(p.Require(role), in.Check()); err != nil {
		return in, err
	}
	if slices.ContainsFunc(w.filters, func(f core.SavedFilter) bool {
		return f.ID != in.ID && f.Page == in.Page && f.UserID == p.UserID && fold(f.Name, in.Name) == 0
	}) {
		return in, core.Invalidf("name", "You have a filter with this name already.")
	}
	if in.ID == "" {
		in.ID, in.UserID, in.CreatedBy, in.CreatedAt = core.NewID(), p.UserID, p.Actor(), w.now()
		w.filters = append(w.filters, in)
		return in, nil
	}
	i, err := find(w.filters, "filter", func(f core.SavedFilter) bool { return f.ID == in.ID })
	if err != nil {
		return in, err
	}
	in.UserID, in.CreatedBy, in.CreatedAt = w.filters[i].UserID, w.filters[i].CreatedBy, w.filters[i].CreatedAt
	w.filters[i] = in
	return in, nil
}

func (s savedFilters) Delete(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.filters, "filter", func(f core.SavedFilter) bool { return f.ID == id })
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return err
	}
	if w.filters[i].UserID != p.UserID && !p.Roles.Has(core.RoleAdmin) {
		return core.NotFoundf("There is no such filter, or no longer.")
	}
	w.filters = slices.Delete(w.filters, i, i+1)
	return nil
}

// ---------- target dates and content ----------

type targets struct {
	core.UnimplementedTargets
	services
}

// policy is the one in force, nil without any.
func (w *World) policy() *core.TargetPolicy {
	if len(w.policies) == 0 {
		return nil
	}
	return &w.policies[0]
}

func (s targets) Current(ctx context.Context, p core.Principal) (core.TargetPolicy, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.TargetPolicy{}, err
	}
	if w.policy() == nil {
		return core.TargetPolicy{}, core.NotFoundf("No due dates are set.")
	}
	return *w.policy(), nil
}

func (s targets) History(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.TargetPolicy], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.TargetPolicy]{}, err
	}
	return page("policies", w.policies, pg)
}

func (s targets) Set(ctx context.Context, p core.Principal, rules []core.TargetRule, off bool) (core.TargetPolicy, int, error) {
	w, done := s.open(ctx)
	defer done()
	x := core.TargetPolicy{Version: int64(len(w.policies) + 1), Off: off, Rules: rules, ValidFrom: w.now(), SetBy: p.Actor()}
	if err := cmp.Or(p.Require(core.RoleAdmin), x.Check()); err != nil {
		return x, 0, err
	}
	w.policies = append([]core.TargetPolicy{x}, w.policies...)
	n := 0
	for _, f := range w.findings {
		if f.State != core.FindingOpen {
			continue
		}
		before := f.DueAt
		x.SetDue(&f.Finding, f.machine.Machine, f.OpenedAt)
		n += btoi(!before.Equal(f.DueAt))
	}
	w.record(p, "target_policy.set", "target_policy", itoa(int(x.Version)), "", map[string]string{"findings": itoa(n)})
	return x, n, nil
}

type content struct {
	core.UnimplementedContent
	services
}

func (w *World) contentStatus() core.ContentStatus {
	s := load()
	out := core.ContentStatus{Active: true, Revoked: []string{}, PulledAt: signed.Add(35 * time.Minute), LastAttemptAt: Now.Add(-40 * time.Minute), NextPullAt: Now.Add(20 * time.Minute),
		Info: model.ContentInfo{ContentVersion: 42, GeneratedAt: signed, ExpiresAt: at(2027, 1, 7, 13, 30), Verified: true, Source: "https://content.fennmark.example/provaset",
			KeyID: "provaset-2026", DetectionsLoaded: len(s.ids), DetectionsSkipped: []model.SkippedDetection{}, Bundles: w.attackData().Bundles(), Tests: &model.TestsInfo{Loaded: 12}}}
	for _, d := range s.detections {
		out.Reviewed += btoi(d.Provenance.Reviewed())
	}
	if w.opts.Size == Large {
		out.Rows = &core.RowsStatus{Platforms: 12, ApprovedBy: "R. Lindqvist", ReadAt: feedsRead}
		// One kind is missing, so that the page shows how it says that.
		out.Kinds = []model.DataKindState{
			{Kind: model.DataLinux, Files: 12, Statements: 61_304, Oldest: feedsRead, Newest: feedsRead, Attacked: 308},
			{Kind: model.DataPrograms, Files: 14, Statements: 38_912, Oldest: feedsRead, Newest: feedsRead, Attacked: 221},
			{Kind: model.DataWindows, Files: 46, Statements: 331_770, Oldest: feedsRead, Newest: feedsRead, Attacked: 402},
			{Kind: model.DataNetwork},
		}
		out.Listed = 1867
		for i := range out.Kinds {
			out.Kinds[i].Words = out.Kinds[i].Kind.Words()
		}
	}
	if w.opts.Stale {
		out.Info.GeneratedAt, out.Info.ExpiresAt, out.Info.Stale = at(2026, 12, 15, 13, 30), at(2026, 12, 22, 13, 30), true
		out.PulledAt = at(2026, 12, 15, 14, 5)
		out.LastAttemptAt, out.NextPullAt = Now.Add(-28*time.Minute), Now.Add(32*time.Minute)
		out.LastError = "Get \"https://content.fennmark.example/provaset/index.json\": dial tcp: lookup content.fennmark.example: no such host"
	}
	out.Feeds = append(out.Feeds, w.badFiles()...)
	out.Feeds = append(out.Feeds, w.feeds(out.Info.Bundles)...)
	w.describeContent(&out)
	return out
}

func (s content) Status(ctx context.Context, p core.Principal) (core.ContentStatus, error) {
	w, done := s.open(ctx)
	defer done()
	return w.contentStatus(), p.Require(core.RoleViewer)
}

func (s content) Pull(ctx context.Context, p core.Principal) (core.ContentStatus, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ContentStatus{}, err
	}
	w.opts.Stale = false
	w.record(p, "content.pull", "content", "42", "Version 42", nil)
	return w.contentStatus(), nil
}
