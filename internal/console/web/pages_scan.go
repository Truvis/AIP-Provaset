package web

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

const (
	// scanTargets is how many machines of a scan its page reads. A larger scan
	// has its strip without names, and its lists say how many there are.
	scanTargets = 2000
	// checkedOnPage and missedOnPage are how many machines a list of the page
	// shows. The rest stands on a page of its own.
	checkedOnPage = 50
	missedOnPage  = 100
	// holdersOnPage is how many machines with containers it shows.
	holdersOnPage = 50
	lastChecked   = 6
	nextWaiting   = 24
)

// scanPage is the data of pages/scan.html, for a scan that runs and for one
// that has ended.
type scanPage struct {
	core.Scan
	Name     scanName
	When     string
	Bar      Bar
	Facts    []Pair
	Operator bool
	// Running is the page of a scan that runs. Ended is set for the last
	// answer to such a page.
	Running  bool
	Ended    bool
	Progress core.ScanProgress
	Before   string // how long the last scan like it took
	Steps    []runningRow

	Icon   Mark // in front of the answer
	Lead   string
	Text   string
	More   []sentenceWith
	Ticks  []Tick
	Key    []TickKey
	Todo   []sentenceWith
	Change []changeRow
	About  []Pair
	Links  []Segment

	Failed  []failedRow
	Groups  []failedGroup
	NFailed int
	Parts   []partRow
	NParts  int
	// Holders are machines on which containers run, or on which that is not
	// known. NHolders is their number. The page of a scan of one machine says it
	// in its first sentences.
	Holders  []containerRow
	NHolders int
	Checked  []checkedRow
	NChecked int
	Versions bool // a column for what is exposed by version
	Changed  bool // a column for changes
	Missed   []string
	NMissed  int
	Late     bool // the machines were left over at the end of the window
	Other    *otherScan
	Rows     []scanVersion
	// MoreRows says that the table has the most urgent findings only.
	// OfMachine is the machine, for the list with all of them.
	MoreRows  bool
	OfMachine string

	// Again is how many machines had no answer, for the button that scans
	// them.
	Again int
	One   string // the id of the machine, in a scan of one
	Later bool   // all machines were scanned again since
}

func (scanPage) Place() string { return "/scans" }

// sentenceWith is a sentence with a bold start and a link behind it.
type sentenceWith struct {
	Lead, Text string
	Href, Link string
	Tail       string // behind the link
	// Head is a heading above it, Quiet is set for what is less important.
	Head  string
	Quiet bool
}

// containerRow is a machine with containers, and what the scan noticed of them.
type containerRow struct {
	Machine Segment
	Say     string
}

type runningRow struct {
	core.TargetProgress
	Host Host
	OS   string
	Bars [4]string
}

type failedRow struct {
	ID, Name string
	Host     Host
	Cause    string
	Say, Raw string
	LastGood string
	Next     Segment
}

type failedGroup struct {
	N        int
	Cause    string
	Say      string
	Machines []Segment
	More     int
	Next     Segment
}

type partRow struct {
	Name     string
	Machines []Segment
	More     int
	Asked    []string // detections
	Next     Segment
}

type checkedRow struct {
	Host      Host
	OS        string
	Exposed   int
	Other     int
	ByVersion int
	Changed   string
	NotRead   string
	Took      string
}

type changeRow struct {
	Kind  string
	N     int
	Which []changeWhich
	Text  string
}

// changeWhich is one update, or one detection, with its machines.
type changeWhich struct {
	Package  string // "" when no update was the cause
	Machines []Segment
	Codes    []Segment
	More     int
}

type scanVersion struct {
	core.Finding
	Href        string
	Before, Now string
	Fixed       Versions
	Gone        bool
	weight      int // the urgency that it has, or had before it ended
}

type otherScan struct {
	Name, By, Since string
	N               int
}

func markClass(m core.Mark) string {
	return map[core.Mark]string{core.MarkExposed: "x", core.MarkByVersion: "xv", core.MarkOther: "u", core.MarkNone: "ok", core.MarkRunning: "run", core.MarkWaiting: "wait"}[m]
}

func otherOpen(t core.ScanTarget) int {
	return t.Counts.Potential + t.Counts.AffectedExposureUnknown + t.Counts.AffectedNotExposed + t.Counts.VersionUnknown
}

func tickOf(t core.ScanTarget) Tick {
	out := Tick{Class: cmp.Or(markClass(t.Mark()), "n"), Title: core.Visible(t.Machine.Name, 60) + ": "}
	switch t.State {
	case core.TargetQueued:
		out.Title += "waiting"
	case core.TargetRunning:
		out.Title += "being checked"
	case core.TargetCompleted:
		var words []string
		if n := t.Counts.Exposed - t.ByVersion; n > 0 {
			words = append(words, num(n)+" exposed")
		}
		if t.ByVersion > 0 {
			words = append(words, num(t.ByVersion)+" exposed by version")
		}
		if n := otherOpen(t); n > 0 {
			words = append(words, num(n)+" other open")
		}
		if len(words) == 0 {
			if words = []string{"nothing open"}; t.VersionState.Open() || t.Containers.Open() {
				words = []string{nothingFor(t.VersionState)}
			}
		}
		out.Title += strings.Join(words, ", ")
	default:
		out.Title += "not checked"
	}
	return out
}

func (s *Server) scanShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	q, err := readScanQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, scans := r.Context(), r.Principal, s.opts.Services.Scans
	x, err := scans.Get(ctx, p, id)
	if err != nil {
		return err
	}
	if x.Kind == core.KindAccess {
		return s.accessRun(w, r, x)
	}
	if show := r.URL.Query().Get("show"); show != "" {
		return s.scanMachines(w, r, x, show)
	}
	page := &scanPage{Scan: x, Name: nameOfScan(x), Operator: p.Roles.Has(core.RoleOperator), Running: !x.State.Ended()}
	page.When = sinceDay(r.Now, scanStart(x)) + ", " + scanStart(x).UTC().Format("15:04") + " UTC"
	page.Bar = Bar{Back: q.href(), BackText: "Scans", What: "scan"}
	n, err := scans.Neighbours(ctx, p, id, q.filter)
	if err != nil {
		return err
	}
	if n.Position > 0 {
		page.Bar.Position = num(n.Position) + " of " + num(n.Total.N)
	}
	if n.Previous != "" {
		page.Bar.Previous = q.one(n.Previous)
	}
	if n.Next != "" {
		page.Bar.Next = q.one(n.Next)
	}
	schedule := ""
	if names, _, err := s.scheduleNames(ctx, r); err != nil {
		return err
	} else if schedule = names[x.ScheduleID]; x.Trigger == core.TriggerSchedule {
		fact := Pair{Text: startedBy(x, schedule)}
		if schedule != "" {
			fact.Href = "/schedules/" + x.ScheduleID
		} else {
			fact.Text = "Started by a schedule"
		}
		page.Facts = append(page.Facts, fact)
	} else if x.Trigger == core.TriggerAPI {
		page.Facts = append(page.Facts, Pair{Text: "Started by the API token " + core.Visible(x.RequestedBy.Name, 60)})
	} else {
		page.Facts = append(page.Facts, Pair{Text: "Started by " + core.Visible(x.RequestedBy.Name, 60)})
	}
	if page.Running || live(r) {
		if err := s.scanRunning(ctx, r, page); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "scan", "Scan of "+page.Name.short()+", running", page)
	}
	if err := s.scanResult(ctx, r, page, schedule); err != nil {
		return err
	}
	title := "Scan of " + page.Name.short() + ", " + sinceDay(r.Now, scanStart(x))
	if word := map[core.ScanState]string{core.ScanFailed: "failed", core.ScanInterrupted: "interrupted", core.ScanCancelled: "cancelled"}[x.State]; word != "" {
		title = "Scan of " + sinceDay(r.Now, scanStart(x)) + ", " + word
	}
	return s.Render(w, r, http.StatusOK, "scan", title, page)
}

func (s *Server) targetsOf(ctx context.Context, r *Request, id string, most int, states ...core.TargetState) ([]core.ScanTarget, error) {
	return everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.ScanTarget], error) {
		page.Limit = min(page.Limit, most)
		return s.opts.Services.Scans.Targets(ctx, r.Principal, id, states, page)
	}, most)
}

// missedStates are the machines that a scan did not come to.
var missedStates = []core.TargetState{core.TargetCancelled, core.TargetInterrupted, core.TargetSkipped}

// scanStrip is one mark for each machine, with its name while there are not
// too many.
func scanStrip(progress core.ScanProgress, targets []core.ScanTarget, missed string) []Tick {
	out := make([]Tick, 0, len(progress.Marks))
	if len(targets) == len(progress.Marks) {
		slices.SortFunc(targets, func(a, b core.ScanTarget) int { return a.Position - b.Position })
		for i, t := range targets {
			tick := tickOf(t)
			if mark := markClass(core.Mark(progress.Marks[i])); mark != "" {
				tick.Class = mark
			} else if slices.Contains(missedStates, t.State) {
				tick.Class = missed
			}
			out = append(out, tick)
		}
		return out
	}
	for i := range len(progress.Marks) {
		out = append(out, Tick{Class: cmp.Or(markClass(core.Mark(progress.Marks[i])), "n")})
	}
	return out
}

func (s *Server) scanRunning(ctx context.Context, r *Request, page *scanPage) error {
	x, p, services := page.Scan, r.Principal, s.opts.Services
	progress, err := services.Scans.Progress(ctx, p, x.ID)
	if err != nil {
		return err
	}
	page.Progress, page.Ended = progress, x.State.Ended()
	limits, err := services.Machines.Limits(ctx, p)
	if err != nil {
		return err
	}
	if x.ContentVersion > 0 {
		page.Facts = append(page.Facts, Pair{Text: "Detection content " + num(x.ContentVersion)})
	}
	if limits.AtOnce > 0 && x.Machines > 1 {
		page.Facts = append(page.Facts, Pair{Text: count(limits.AtOnce, "machine", "machines") + " at the same time"})
	}
	last, err := s.lastWhole(ctx, r, time.Time{})
	if err != nil {
		return err
	}
	versions := last != nil && last.ByVersion > 0
	if x.Scope.All {
		if last != nil && last.ID != x.ID && last.FinishedAt.After(last.StartedAt) {
			page.Before = "The last scan of all machines took " + longDuration(last.FinishedAt.Sub(last.StartedAt)) + "."
		}
	}
	if !x.StartedAt.IsZero() && r.Now.Sub(x.StartedAt) >= time.Second {
		page.Before = strings.TrimSpace(page.Before + " This one has run for " + longDuration(r.Now.Sub(x.StartedAt)) + ".")
	}
	page.Before = strings.TrimSpace(page.Before + " You can leave this page, the scan goes on.")
	var targets []core.ScanTarget
	if x.Machines <= scanTargets {
		if targets, err = s.targetsOf(ctx, r, x.ID, scanTargets); err != nil {
			return err
		}
	}
	page.Ticks = scanStrip(progress, targets, "wait")
	page.Key = []TickKey{{Class: "x", Text: "exposed", N: progress.Counts.Exposed}, {Class: "u", Text: "other open findings", N: progress.Counts.Other}, {Class: "ok", Text: "nothing open", N: progress.Counts.None},
		{Class: "n", Text: "could not be checked", N: progress.Failed}, {Class: "run", Text: "being checked", N: progress.Counts.Running}, {Class: "wait", Text: "waiting", N: progress.Counts.Waiting}}
	if progress.Counts.ByVersion > 0 || versions {
		page.Key = slices.Insert(page.Key, 1, TickKey{Class: "xv", Text: "exposed by version only", N: progress.Counts.ByVersion})
	}
	systems := map[string]string{}
	for _, t := range targets {
		systems[t.Machine.ID] = core.Visible(t.OS, 60)
	}
	for _, t := range progress.Targets {
		row := runningRow{TargetProgress: t, Host: newHost(t.Name, machineHref(t.ID)), OS: systems[t.ID]}
		for i := range row.Bars {
			switch {
			case i+1 < int(t.Step):
				row.Bars[i] = "on"
			case i+1 == int(t.Step):
				row.Bars[i] = "now"
			}
		}
		page.Steps = append(page.Steps, row)
	}
	failed, err := s.targetsOf(ctx, r, x.ID, scanTargets, core.TargetFailed)
	if err != nil {
		return err
	}
	if err := s.scanFailures(ctx, r, page, failed); err != nil {
		return err
	}
	done, err := s.targetsOf(ctx, r, x.ID, scanTargets, core.TargetCompleted)
	if err != nil {
		return err
	}
	slices.SortStableFunc(done, func(a, b core.ScanTarget) int {
		return cmp.Or(b.FinishedAt.Compare(a.FinishedAt), b.Position-a.Position)
	})
	page.NChecked = progress.Done - progress.Failed
	page.checked(done[:min(lastChecked, len(done))])
	waiting, err := s.targetsOf(ctx, r, x.ID, nextWaiting, core.TargetQueued)
	if err != nil {
		return err
	}
	page.NMissed = progress.Counts.Waiting
	for _, t := range waiting {
		page.Missed = append(page.Missed, core.Visible(shortName(t.Machine.Name), 80))
	}
	page.Other, err = s.elsewhereNow(ctx, r, x.ID, waiting)
	return err
}

// elsewhereNow finds a waiting machine that another scan has.
func (s *Server) elsewhereNow(ctx context.Context, r *Request, id string, waiting []core.ScanTarget) (*otherScan, error) {
	list, err := s.opts.Services.Scans.List(ctx, r.Principal, core.ScanFilter{States: []core.ScanState{core.ScanRunning}}, core.Page{Limit: 10})
	if err != nil {
		return nil, err
	}
	var out *otherScan
	for _, x := range list.Items {
		if x.ID == id {
			continue
		}
		targets, err := s.targetsOf(ctx, r, x.ID, core.MaxPageSize, core.TargetRunning)
		if err != nil {
			return nil, err
		}
		for _, t := range targets {
			if !slices.ContainsFunc(waiting, func(w core.ScanTarget) bool { return w.Machine.ID == t.Machine.ID && w.Machine.ID != "" }) {
				continue
			}
			if out == nil {
				out = &otherScan{Name: core.Visible(shortName(t.Machine.Name), 80), By: startedBy(x, ""), Since: cmp.Or(t.StartedAt, scanStart(x)).UTC().Format("15:04")}
			}
			out.N++
		}
	}
	return out, nil
}

func (p *scanPage) checked(list []core.ScanTarget) {
	for _, t := range list {
		row := checkedRow{Host: newHost(t.Machine.Name, ""), OS: core.Visible(t.OS, 60), Exposed: t.Counts.Exposed - t.ByVersion, Other: otherOpen(t), ByVersion: t.ByVersion, Took: duration(t.FinishedAt.Sub(t.StartedAt))}
		if t.Machine.ID != "" {
			row.Host.Href = machineHref(t.Machine.ID)
		}
		var words []string
		if t.Closed > 0 {
			words = append(words, num(t.Closed)+" closed")
		}
		if t.Opened > 0 {
			words = append(words, num(t.Opened)+" new")
		}
		row.Changed = strings.Join(words, ", ")
		if n := len(t.Unknown); n > 0 && !strings.HasPrefix(t.Target, "http") {
			row.NotRead = sourceShort(t.Unknown[0])
			if n > 1 {
				row.NotRead += " and " + num(n-1) + " more"
			}
		}
		p.Versions = p.Versions || t.ByVersion > 0
		p.Checked = append(p.Checked, row)
	}
}

// issueOfTarget says why a machine was not checked by this scan. What the
// machine is like now counts only where the scan says nothing.
func issueOfTarget(t core.ScanTarget, m core.Machine, known bool) core.MachineIssue {
	if !known {
		m = core.Machine{ID: t.Machine.ID, Name: t.Machine.Name, Kind: core.AccessSSH, Target: t.Target, CredentialID: "x", HostKey: core.HostKeyApproved, LastGoodScanAt: t.FinishedAt, Enabled: true}
	}
	m.LastError, m.Access.ErrorKind, m.Access.Level, m.LastScanAt = cmp.Or(t.Error, "not checked"), t.ErrorKind, core.AccessNone, t.FinishedAt
	switch {
	case t.ErrorKind == core.ErrorHostKey && !m.LastGoodScanAt.IsZero():
		m.HostKey = core.HostKeyChanged
	case t.ErrorKind != core.ErrorHostKey && m.HostKey == core.HostKeyChanged:
		m.HostKey = core.HostKeyApproved
	}
	issue, _ := issueOf(m)
	return issue
}

// nextFor is the step that a person can take, for somebody who may take it.
func nextFor(p core.Principal, x core.MachineIssue) Segment {
	out := Segment{Text: core.NextStepLabel(x.Trouble), Href: nextStepHref(x)}
	if x.Trouble == core.TroubleKeyWaits && p.Roles.Has(core.RoleOperator) {
		out.Href = "/machines/new?machine=" + x.Machine.ID
	}
	if !p.Roles.Has(core.RoleOperator) {
		out = Segment{Text: "See its access", Href: machineHref(x.Machine.ID) + "/access"}
	}
	return out
}

// scanFailures lists the machines that could not be checked: one by one, or by
// cause when they are many.
func (s *Server) scanFailures(ctx context.Context, r *Request, page *scanPage, failed []core.ScanTarget) error {
	page.NFailed = len(failed)
	if len(failed) == 0 {
		return nil
	}
	f, enabled := false, true
	now := map[string]core.Machine{}
	list, err := everything(ctx, func(ctx context.Context, p core.Page) (core.List[core.Machine], error) {
		return s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Checked: &f, Enabled: &enabled}, core.SortMachineName, core.Ascending, p)
	}, scanTargets)
	if err != nil {
		return err
	}
	for _, m := range list {
		now[m.ID] = m
	}
	order := map[core.Trouble]int{}
	for i, t := range core.Troubles() {
		order[t] = i
	}
	type one struct {
		t     core.ScanTarget
		m     core.Machine
		known bool
		issue core.MachineIssue
	}
	var all []one
	for _, t := range failed {
		x := one{t: t}
		if x.m, x.known = now[t.Machine.ID]; !x.known && t.Machine.ID != "" && len(failed) <= core.MaxIssues {
			if x.m, err = s.opts.Services.Machines.Get(ctx, r.Principal, t.Machine.ID); err == nil {
				x.known = true
			} else if core.AsError(err).Code != core.CodeNotFound {
				return err
			}
		}
		x.issue = issueOfTarget(t, x.m, x.known)
		all = append(all, x)
	}
	slices.SortStableFunc(all, func(a, b one) int {
		return cmp.Or(order[a.issue.Trouble]-order[b.issue.Trouble], strings.Compare(strings.ToLower(a.t.Machine.Name), strings.ToLower(b.t.Machine.Name)))
	})
	if len(all) <= core.MaxIssues {
		for _, x := range all {
			row := failedRow{ID: x.t.Machine.ID, Name: core.Visible(x.t.Machine.Name, 100), Host: newHost(x.t.Machine.Name, ""), Cause: core.TroubleLabel(x.issue.Trouble), Say: whatHappened(r.Now, x.issue), Raw: core.Visible(x.t.Error, 200), LastGood: "Never"}
			if x.known {
				row.Host.Href, row.Next = machineHref(x.m.ID), nextFor(r.Principal, x.issue)
				if core.TroubleOf(x.m) == core.TroubleNone && !page.Running {
					row.Next = Segment{Text: "Nothing, it was read since"}
				}
				if !x.m.LastGoodScanAt.IsZero() {
					row.LastGood = day(r.Now, x.m.LastGoodScanAt)
				}
			} else if x.m.LastGoodScanAt.IsZero() {
				row.LastGood = ""
			}
			page.Failed = append(page.Failed, row)
		}
		return nil
	}
	for _, x := range all {
		n := len(page.Groups)
		cause := strings.ToLower(core.TroubleLabel(x.issue.Trouble))
		if n == 0 || page.Groups[n-1].Cause != cause {
			x.issue.Since = time.Time{}
			page.Groups = append(page.Groups, failedGroup{Cause: cause, Say: whatHappened(r.Now, x.issue), Next: Segment{Text: core.NextStepLabel(x.issue.Trouble), Href: "/access#" + string(x.issue.Trouble)}})
			if x.issue.Trouble == core.TroubleKeyWaits || x.issue.Trouble == core.TroubleKeyChanged {
				page.Groups[n].Next.Href = "/host-keys"
			}
			n++
		}
		g := &page.Groups[n-1]
		if g.N++; len(g.Machines) < 3 {
			m := Segment{Text: core.Visible(shortName(x.t.Machine.Name), 80)}
			if x.t.Machine.ID != "" {
				m.Href = machineHref(x.t.Machine.ID)
			}
			g.Machines = append(g.Machines, m)
		} else {
			g.More++
		}
	}
	return nil
}

// scanResult is the page of a scan that has ended.
func (s *Server) scanResult(ctx context.Context, r *Request, page *scanPage, schedule string) error {
	x, p, services := page.Scan, r.Principal, s.opts.Services
	progress, err := services.Scans.Progress(ctx, p, x.ID)
	if err != nil {
		return err
	}
	page.Progress = progress
	var failed, done, missed []core.ScanTarget
	if x.Machines <= scanTargets {
		all, err := s.targetsOf(ctx, r, x.ID, scanTargets)
		if err != nil {
			return err
		}
		for _, t := range all {
			switch t.State {
			case core.TargetFailed:
				failed = append(failed, t)
			case core.TargetCompleted:
				done = append(done, t)
			default:
				missed = append(missed, t)
			}
		}
		if len(all) == 1 {
			page.One = all[0].Machine.ID
		}
		page.Ticks = scanStrip(progress, all, map[bool]string{true: "wait", false: "n"}[x.State == core.ScanCancelled])
	} else {
		if failed, err = s.targetsOf(ctx, r, x.ID, scanTargets, core.TargetFailed); err != nil {
			return err
		}
		if done, err = s.targetsOf(ctx, r, x.ID, scanTargets, core.TargetCompleted); err != nil {
			return err
		}
		if missed, err = s.targetsOf(ctx, r, x.ID, scanTargets, missedStates...); err != nil {
			return err
		}
		page.Ticks = scanStrip(progress, nil, "n")
	}
	// Where nothing changes any more the worst stands first.
	order := []string{"x", "xv", "u", "ok", "n", "wait"}
	slices.SortStableFunc(page.Ticks, func(a, b Tick) int { return slices.Index(order, a.Class) - slices.Index(order, b.Class) })
	checked := progress.Done - progress.Failed
	page.Again, page.NChecked = progress.Failed, checked
	page.NMissed = max(0, progress.Failed-len(failed))
	for _, k := range []TickKey{{Class: "x", Text: "exposed", N: progress.Counts.Exposed}, {Class: "xv", Text: "exposed by version only", N: progress.Counts.ByVersion}, {Class: "u", Text: "other open findings", N: progress.Counts.Other}, {Class: "ok", Text: "nothing open", N: progress.Counts.None}} {
		if k.Counted = true; k.N > 0 || k.Class != "xv" {
			page.Key = append(page.Key, k)
		}
	}
	if progress.Failed > 0 {
		key := TickKey{Class: "n", Text: "not checked", N: progress.Failed, Counted: true}
		if x.State == core.ScanCancelled && len(failed) == 0 {
			key.Class, key.Text = "wait", "not checked by this scan"
		}
		page.Key = append(page.Key, key)
	}
	if err := s.scanFailures(ctx, r, page, failed); err != nil {
		return err
	}
	if len(done) > 0 && x.Scope.Machine == "" || x.Machines > 1 {
		slices.SortStableFunc(done, func(a, b core.ScanTarget) int {
			return strings.Compare(strings.ToLower(a.Machine.Name), strings.ToLower(b.Machine.Name))
		})
		page.Changed = x.State == core.ScanCompleted || x.State == core.ScanCompletedWithErrors
		page.checked(done[:min(checkedOnPage, len(done))])
	}
	for _, t := range missed {
		page.Late = page.Late || t.State == core.TargetSkipped
		if len(page.Missed) < missedOnPage {
			page.Missed = append(page.Missed, core.Visible(t.Machine.Name, 120))
		}
	}
	slices.Sort(page.Missed)
	page.holders(done)
	if err := s.scanParts(ctx, r, page, done); err != nil {
		return err
	}
	if err := s.scanAnswer(ctx, r, page, failed, done, missed); err != nil {
		return err
	}
	if err := s.scanAbout(ctx, r, page, schedule, done); err != nil {
		return err
	}
	if x.Machines == 1 && len(done) == 1 {
		return s.scanVersions(ctx, r, page, done[0])
	}
	return nil
}

// segmentOf is the machine with its link, unless it is gone.
func segmentOf(t core.ScanTarget) Segment {
	m := Segment{Text: core.Visible(shortName(t.Machine.Name), 80)}
	if t.Machine.ID != "" {
		m.Href = machineHref(t.Machine.ID)
	}
	return m
}

// holders lists the machines with containers, those with the most first.
func (p *scanPage) holders(done []core.ScanTarget) {
	var list []core.ScanTarget
	for _, t := range done {
		if t.Containers.Open() {
			list = append(list, t)
		}
	}
	slices.SortStableFunc(list, func(a, b core.ScanTarget) int { return b.Containers.Count - a.Containers.Count })
	p.NHolders = len(list)
	for _, t := range list[:min(holdersOnPage, len(list))] {
		p.Holders = append(p.Holders, containerRow{segmentOf(t), core.Visible(t.Containers.Text(), 600)})
	}
}

// scanParts lists what some machines did not show.
func (s *Server) scanParts(ctx context.Context, r *Request, page *scanPage, done []core.ScanTarget) error {
	machines := map[string][]Segment{}
	for _, t := range done {
		if strings.HasPrefix(t.Target, "http") || len(t.Unknown) == 0 {
			continue
		}
		page.NParts++
		for _, fact := range t.Unknown {
			machines[fact] = append(machines[fact], segmentOf(t))
		}
	}
	if len(machines) == 0 {
		return nil
	}
	overview, err := s.opts.Services.Machines.Access(ctx, r.Principal)
	if err != nil {
		return err
	}
	facts := sortedKeys(machines)
	slices.SortStableFunc(facts, func(a, b string) int { return len(machines[b]) - len(machines[a]) })
	for i, fact := range facts {
		if i == 10 {
			break
		}
		list := machines[fact]
		row := partRow{Name: sourceName(fact), Machines: list[:min(8, len(list))], More: max(0, len(list)-8), Next: Segment{Text: "Give read access", Href: "/access"}}
		for _, g := range append(slices.Clone(overview.Groups), overview.Unreadable...) {
			if g.Fact == fact && len(row.Asked) == 0 {
				row.Asked = g.Detections[:min(3, len(g.Detections))]
			}
		}
		page.Parts = append(page.Parts, row)
	}
	return nil
}

// kept says that the findings of machines without an answer stay, and how many
// there are.
func (s *Server) kept(ctx context.Context, r *Request, list []core.ScanTarget) (n int, never []string, some []string, err error) {
	var ids []string
	for _, t := range list {
		if t.Machine.ID != "" {
			ids = append(ids, t.Machine.ID)
		}
	}
	for part := range slices.Chunk(ids, core.MaxPageSize) {
		groups, err := s.opts.Services.Findings.ByMachine(ctx, r.Principal, core.FindingFilter{States: listStates(), Machines: part}, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return 0, nil, nil, err
		}
		have := map[string]int{}
		for _, g := range groups.Items {
			have[g.Machine.ID] = g.Findings
		}
		for _, t := range list {
			if !slices.Contains(part, t.Machine.ID) {
				continue
			}
			name := core.Visible(shortName(t.Machine.Name), 60)
			if have[t.Machine.ID] > 0 {
				n += have[t.Machine.ID]
				some = append(some, name)
			} else {
				never = append(never, name)
			}
		}
	}
	return n, never, some, nil
}

func (s *Server) scanAnswer(ctx context.Context, r *Request, page *scanPage, failed, done, missed []core.ScanTarget) error {
	x, p := page.Scan, r.Principal
	total, checked, no := x.Machines, page.NChecked, page.Again
	page.Icon = Mark{Icon: "check"}
	before := num(checked) + " of " + count(total, "machine was", "machines were") + " checked before that, and " + plural(checked, "its result counts.", "their results count.")
	if checked == 0 {
		before = "No machine was checked before that."
	}
	switch x.State {
	case core.ScanCompleted, core.ScanCompletedWithErrors:
		if no > 0 {
			page.Icon = Mark{Icon: "no-read", Class: "attend-i"}
			page.Lead = "Completed, " + num(no) + " of " + count(total, "machine was", "machines were") + " not checked."
		} else {
			page.Lead = "Completed, " + plural(total, "the machine was checked.", "all %s machines were checked.")
		}
	case core.ScanFailed:
		page.Icon = Mark{Icon: "alert", Class: "attend-i"}
		if page.Lead = "Failed, no machine was checked."; total == 1 {
			page.Lead = "Failed, the machine was not checked."
		}
		if x.Error != "" {
			if page.Text = core.Visible(sentence(x.Error), 400); total == 1 && len(failed) == 1 {
				page.Text = "" // the reason of the one machine stands below
			}
			if stay := "Nothing was changed, and every finding stayed as it was."; x.ContentStale {
				page.More = append(page.More, sentenceWith{Text: "Old content misses new flaws, so the scan did not start. " + stay})
			} else {
				page.More = append(page.More, sentenceWith{Text: stay})
			}
		} else {
			page.Text = "Every finding stays as it was."
		}
	case core.ScanInterrupted:
		page.Icon = Mark{Icon: "alert", Class: "attend-i"}
		page.Lead, page.Text = "Interrupted, the console stopped during the scan.", before
		if no > 0 {
			page.More = append(page.More, sentenceWith{Text: plural(no, "The other one was not touched.", "The other %s were not touched.") + " A scan is never continued on its own after a restart, because nobody would notice that a part of it is older."})
		}
	case core.ScanCancelled:
		page.Icon = Mark{Icon: "close"}
		page.Lead, page.Text = "Cancelled", before
		if x.EndedBy.Name != "" {
			page.Lead += " by " + core.Visible(x.EndedBy.Name, 60)
		}
		if d := x.FinishedAt.Sub(x.StartedAt); !x.StartedAt.IsZero() && d > 0 {
			page.Lead += " after " + longDuration(d)
		}
		page.Lead += "."
	}

	changes, err := s.opts.Services.Scans.Changes(ctx, p, x.ID, []core.EventKind{core.EventResolved, core.EventOpened, core.EventReopened, core.EventChanged, core.EventRetired}, core.Page{Limit: 200})
	if err != nil {
		return err
	}
	if x.State == core.ScanCompleted || x.State == core.ScanCompletedWithErrors {
		n, never, some, err := s.kept(ctx, r, append(slices.Clone(failed), missed...))
		if err != nil {
			return err
		}
		sum := changes.Counts[core.EventResolved] + changes.Counts[core.EventOpened] + changes.Counts[core.EventReopened] + changes.Counts[core.EventChanged]
		switch {
		case no > 0 && n > 0:
			page.Text = plural(n, "Their one finding stays as it was.", "Their %s findings stay as they were.")
		case no > 0:
			page.Text = "They have no open finding."
		case total == 1 && sum == 0 && len(done) == 1:
			t := done[0]
			open := t.Counts.Exposed + otherOpen(t)
			page.Text = "Nothing changed: " + plural(open, "its finding is still open.", "its %s findings are still open.")
			if open == 0 {
				page.Text = "Nothing is open on it, as before."
			}
		case sum == 0:
			page.Text = "Nothing changed."
		default:
			var words []string
			for _, w := range []struct {
				kind      core.EventKind
				one, many string
			}{
				{core.EventResolved, "is closed", "are closed"}, {core.EventOpened, "is new", "are new"}, {core.EventReopened, "came back", "came back"},
				{core.EventChanged, "changed its verdict or its version", "changed their verdict or their version"},
			} {
				n := changes.Counts[w.kind]
				if n == 0 {
					continue
				}
				// The first number says of what.
				one, many := "1 ", "%s "
				if len(words) == 0 {
					one, many = "1 finding ", "%s findings "
				}
				words = append(words, plural(n, one+w.one, many+w.many))
			}
			page.Text = sentence(joinWords(words)) + "."
			if total == 1 && len(done) == 1 {
				t := done[0]
				if exposed, open := t.Counts.Exposed-t.ByVersion, t.Counts.Exposed+otherOpen(t); open > 1 && exposed > 0 {
					page.Text += " " + num(exposed) + " of its " + num(open) + " open findings " + plural(exposed, "is", "are") + " exposed."
				}
			}
		}
		if page.Late {
			at := ""
			if !x.StartBefore.IsZero() {
				at = " at " + x.StartBefore.UTC().Format("15:04") + " UTC"
			}
			page.More = append(page.More, sentenceWith{Text: plural(len(missed), "One was", "%s were") + " not started, because the window of the schedule was over" + at + "."})
		}
		if total > 1 {
			page.changes(changes, n, never, some)
		}
	}
	if total == 1 && len(page.Holders) == 1 { // more have a list of their own
		page.Text = strings.TrimSpace(page.Text + " " + page.Holders[0].Say)
	}
	later, err := s.lastWhole(ctx, r, x.CreatedAt)
	if err != nil {
		return err
	}
	if x.State == core.ScanCancelled || x.State == core.ScanInterrupted {
		var cut []string
		for _, t := range missed {
			if !t.StartedAt.IsZero() {
				cut = append(cut, core.Visible(shortName(t.Machine.Name), 60))
			}
		}
		if x.State == core.ScanCancelled && no > 0 {
			text := "Nothing changed on " + plural(no, "it, and none of its findings was closed.", "them, and none of their findings was closed.")
			if text = strings.TrimSpace(text); checked == 0 {
				text = "Nothing changed, and no finding was closed."
			}
			if len(cut) > 0 {
				text += " " + plural(len(cut), "1 was", "%s were") + " being read when the scan ended: " + someNames(cut, 6) + ". What had been read was thrown away."
			}
			page.More = append(page.More, sentenceWith{Text: text})
			if checked > 0 {
				page.More[len(page.More)-1].Head = plural(no, "The other machine", "The other %s machines")
			}
		}
		page.Later = later != nil
		if later != nil && no > 0 {
			f := sentenceWith{Text: "The scan of " + sinceDay(r.Now, scanStart(*later)) + ", " + scanStart(*later).UTC().Format("15:04") + " UTC, has looked at all machines since.", Href: "/scans/" + later.ID, Link: "Open that scan", Quiet: true}
			page.More = append(page.More, f)
		}
	}
	if x.State == core.ScanFailed {
		return s.scanTodo(ctx, r, page, len(failed) == total)
	}
	return nil
}

// scanTodo says what to do about a scan that did not start.
func (s *Server) scanTodo(ctx context.Context, r *Request, page *scanPage, each bool) error {
	if each && page.Error == "" { // every machine has its own cause, in the table
		page.Todo = []sentenceWith{{Lead: "Repair the access.", Text: "Every machine has its own cause. They stand below."}, {Lead: "Start the scan again."}}
		return nil
	}
	status, err := s.opts.Services.Content.Status(ctx, r.Principal)
	if err != nil {
		return err
	}
	if page.ContentStale || !status.Active || status.Refused {
		pull := sentenceWith{Lead: "Pull the content.", Text: "Old content misses new flaws, so no scan starts with it.", Href: "/settings/content", Link: "Detection content"}
		if status.Active && !status.Refused && status.PulledAt.After(scanStart(page.Scan)) {
			pull = sentenceWith{Lead: "Pull the content.", Text: "This was done on " + clock(r.Now, status.PulledAt) + ". Content " + num(status.Info.ContentVersion) + " is in use since then."}
			pull.Text = strings.Replace(pull.Text, "on today", "today", 1)
		}
		page.Todo = append(page.Todo, pull)
		why := sentenceWith{Lead: "Find out why no content came before.", Href: "/settings/content", Link: "Detection content"}
		if pull.Href != "" {
			why.Href, why.Link = "", ""
		}
		if status.LastError != "" {
			why.Text = "The last error was: " + core.Visible(status.LastError, 300) + "."
		}
		page.Todo = append(page.Todo, why)
	} else {
		page.Todo = append(page.Todo, sentenceWith{Lead: "Repair what the error names."})
	}
	last := sentenceWith{Lead: "Start the scan again."}
	if page.Trigger == core.TriggerAPI {
		last.Text = "The API caller does not repeat it by itself."
	}
	page.Todo = append(page.Todo, last)
	return nil
}

// changes is the table "What this scan changed".
func (p *scanPage) changes(c core.ScanChanges, kept int, never, some []string) {
	for _, k := range []struct {
		kind core.EventKind
		text string
	}{{core.EventResolved, "Closed"}, {core.EventOpened, "New"}, {core.EventReopened, "Came back"}, {core.EventChanged, "Changed"}, {core.EventRetired, "No longer checked"}} {
		n := c.Counts[k.kind]
		if n == 0 && k.kind == core.EventRetired {
			continue
		}
		row := changeRow{Kind: k.text, N: n}
		shown := 0
		for _, x := range c.List.Items {
			if x.Event.Kind != k.kind {
				continue
			}
			pkg := ""
			if k.kind == core.EventResolved && x.Event.Cause == core.CauseMachine {
				pkg = core.Visible(x.Finding.Package, 80)
			}
			key := cmp.Or(pkg, core.Visible(x.Finding.DetectionID, 60))
			i := slices.IndexFunc(row.Which, func(w changeWhich) bool {
				return pkg != "" && w.Package == pkg || pkg == "" && w.Package == "" && len(w.Codes) > 0 && w.Codes[0].Text == key
			})
			if i < 0 {
				if len(row.Which) == 3 {
					continue
				}
				i = len(row.Which)
				row.Which = append(row.Which, changeWhich{Package: pkg})
			}
			shown++
			w := &row.Which[i]
			code := Segment{Text: core.Visible(x.Finding.DetectionID, 60), Href: "/findings/" + x.Finding.ID}
			if len(w.Codes) < 5 && !slices.ContainsFunc(w.Codes, func(s Segment) bool { return s.Text == code.Text }) {
				w.Codes = append(w.Codes, code)
			}
			m := Segment{Text: core.Visible(shortName(x.Finding.Machine.Name), 60), Href: machineHref(x.Finding.Machine.ID)}
			if slices.ContainsFunc(w.Machines, func(s Segment) bool { return s.Href == m.Href }) {
				continue
			}
			if len(w.Machines) < 3 {
				w.Machines = append(w.Machines, m)
			} else {
				w.More++
			}
		}
		if shown < n && len(row.Which) > 0 {
			row.Text = "And " + num(n-shown) + " more."
		}
		if n > 0 && k.kind == core.EventChanged {
			row.Text = strings.TrimSpace(row.Text + " Another version, verdict or priority. " + plural(n, "It stays open.", "They stay open."))
		}
		p.Change = append(p.Change, row)
	}
	if p.Again > 0 {
		row := changeRow{Kind: "Not checked, kept", N: kept}
		if len(some) > 0 {
			row.Text = "On " + someNames(some, 3) + "."
			if len(never) > 0 {
				row.Text += " " + plural(len(never), "The other machine has", "The other %s machines have") + " no open finding."
			}
		}
		p.Change = append(p.Change, row)
	}
}

func (s *Server) scanAbout(ctx context.Context, r *Request, page *scanPage, schedule string, done []core.ScanTarget) error {
	x := page.Scan
	utc := func(t time.Time) string {
		if days(scanStart(x), t) == 0 {
			return t.UTC().Format("15:04") + " UTC"
		}
		return sinceDay(r.Now, t) + ", " + t.UTC().Format("15:04") + " UTC"
	}
	by := Pair{Name: "Started by", Text: core.Visible(x.RequestedBy.Name, 60)}
	switch x.Trigger {
	case core.TriggerSchedule:
		if by.Text = "A schedule"; schedule != "" {
			by.Text, by.Sub, by.SubHref = "Schedule", core.Visible(schedule, 80), "/schedules/"+x.ScheduleID
		}
	case core.TriggerAPI:
		by.Text, by.Sub = "API token", by.Text
	}
	page.About = []Pair{by, {Name: "Started", Text: page.When}}
	if end := x.FinishedAt; !end.IsZero() {
		ended := Pair{Name: "Ended", Text: utc(end)}
		switch {
		case x.State == core.ScanCancelled:
			if ended.Name = "Cancelled"; x.EndedBy.Name != "" {
				ended.Sub = "by " + core.Visible(x.EndedBy.Name, 60)
			}
		case x.State == core.ScanInterrupted:
			ended.Name = "Stopped"
		case x.StartedAt.IsZero() || !end.After(x.StartedAt):
			ended.Text = "at once"
		case !x.StartBefore.IsZero():
			ended.Sub = "the last start allowed was " + x.StartBefore.UTC().Format("15:04")
		}
		page.About = append(page.About, ended)
		if d := end.Sub(x.StartedAt); !x.StartedAt.IsZero() && d >= time.Second && x.State != core.ScanCancelled && x.State != core.ScanInterrupted {
			page.About = append(page.About, Pair{Name: "Took", Text: longDuration(d)})
			if x.Machines > 1 {
				page.Facts = append(page.Facts, Pair{Text: scanStart(x).UTC().Format("15:04") + " to " + end.UTC().Format("15:04") + " UTC"})
			} else {
				page.Facts = append(page.Facts, Pair{Text: "Took " + longDuration(d)})
			}
		} else if x.State == core.ScanCancelled && !x.StartedAt.IsZero() {
			page.Facts = append(page.Facts, Pair{Text: scanStart(x).UTC().Format("15:04") + " to " + end.UTC().Format("15:04") + " UTC"})
		}
	}
	if x.ContentVersion > 0 {
		content := Pair{Name: "Content", Text: num(x.ContentVersion)}
		if x.State != core.ScanFailed {
			page.Facts = append(page.Facts, Pair{Text: "Detection content " + num(x.ContentVersion)})
		}
		status, err := s.opts.Services.Content.Status(ctx, r.Principal)
		if err != nil {
			return err
		}
		if status.Active && status.Info.ContentVersion == x.ContentVersion {
			content.Sub = "signed " + sinceDay(r.Now, status.Info.GeneratedAt) + ", valid until " + sinceDay(r.Now, status.Info.ExpiresAt)
			if status.Info.ExpiresAt.Year() == status.Info.GeneratedAt.Year()+1 {
				content.Sub = "signed " + sinceDay(r.Now, status.Info.GeneratedAt) + ", valid until " + status.Info.ExpiresAt.UTC().Format("2 January")
			}
		}
		page.About = append(page.About, content)
	}
	if len(done) > 0 {
		most := slices.MaxFunc(done, func(a, b core.ScanTarget) int {
			return cmp.Compare(a.Evaluated+a.Failed+a.WithoutProbe, b.Evaluated+b.Failed+b.WithoutProbe)
		})
		if n := most.Evaluated + most.Failed + most.WithoutProbe; n > 0 {
			d := Pair{Name: "Detections", Text: num(n) + ", none skipped"}
			if skipped := most.Failed + most.WithoutProbe; skipped > 0 {
				d.Text = num(n) + ", " + num(skipped) + " skipped"
			}
			page.About = append(page.About, d)
		}
		mode := Pair{Name: "Priority", Text: "Lowered where approved"}
		if x.Strict {
			if mode.Text = "Never lowered"; x.ContentStale {
				mode.Sub = "because the content was out of date"
			}
		}
		page.About = append(page.About, mode)
		if x.Machines == 1 {
			read := Pair{Name: "Read", Text: "Everything that was asked for"}
			if t := done[0]; t.VersionState == core.VersionUndecided {
				read.Text = "Not everything"
				read.Sub = "the server shows no version that a detection could compare"
			} else if t.UnknownFacts > 0 {
				read.Text = "Not everything"
				read.Sub = count(t.UnknownFacts, "value was", "values were") + " not readable"
			}
			page.About = append(page.About, read)
		}
	} else if x.State == core.ScanFailed && page.NFailed == 0 {
		page.About = append(page.About, Pair{Name: "Machines", Text: num(x.Machines) + ", none contacted"})
	}
	if x.HasReport {
		page.Links = append(page.Links, Segment{Text: "Full report as JSON", Href: "/scans/" + x.ID + "/report"})
	}
	return nil
}

const (
	// comparedRows is how many findings the table shows, and versionChanges how
	// many changes of the scan are looked through for the most urgent ones.
	comparedRows   = 50
	versionChanges = 5000
)

// scanVersions is the table with the versions before and now, for a scan of one
// machine: what the scan changed and then what stayed, the most urgent first.
func (s *Server) scanVersions(ctx context.Context, r *Request, page *scanPage, t core.ScanTarget) error {
	seen, whole := map[string]bool{}, true
	var rows []scanVersion
	for at := (core.Page{Limit: core.MaxPageSize}); ; {
		changes, err := s.opts.Services.Scans.Changes(ctx, r.Principal, page.ID, []core.EventKind{core.EventResolved, core.EventOpened, core.EventReopened, core.EventChanged}, at)
		if err != nil {
			return err
		}
		for _, c := range changes.List.Items {
			row := scanVersion{Finding: c.Finding, Href: "/findings/" + c.Finding.ID, Now: c.Event.After.InstalledVersion, Fixed: newVersions(c.Event.After.InstalledVersion, cmp.Or(c.Event.After.FixedVersion, c.Finding.FixedVersion)), Gone: c.Event.Kind == core.EventResolved}
			verdict := c.Event.After.Verdict
			if c.Event.Before != nil {
				row.Before = c.Event.Before.InstalledVersion
				if row.Gone { // it weighs what it weighed before it ended
					verdict = c.Event.Before.Verdict
				}
			}
			row.weight = core.Urgency(core.ShownVerdict(verdict, c.Finding.Origin), c.Finding.Priority, c.Finding.KEV, c.Finding.Reviewed)
			seen[c.Finding.DetectionID+" "+c.Finding.Package] = true
			rows = append(rows, row)
		}
		if at.Cursor = changes.List.Next; at.Cursor == "" {
			break
		}
		if len(rows) >= versionChanges {
			whole = false
			break
		}
	}
	heavy := func(a, b scanVersion) int { return b.weight - a.weight }
	slices.SortStableFunc(rows, heavy)
	page.Rows, page.MoreRows = rows[:min(comparedRows, len(rows))], len(rows) > comparedRows
	page.OfMachine = t.Machine.ID
	if !whole { // nobody can say here what stayed the same
		return nil
	}
	// What did not change is in the report of the scan. The report of one
	// machine is small. A larger one than this is left out.
	if !page.HasReport {
		return nil
	}
	out := &limited{left: 8 << 20}
	err := s.opts.Services.Scans.Report(ctx, r.Principal, page.ID, out)
	if errors.Is(err, errTooMuch) || errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var report model.Report
	if err := json.Unmarshal(out.data, &report); err != nil {
		return err
	}
	known := map[string]core.Finding{}
	if t.Machine.ID != "" {
		list, err := s.opts.Services.Findings.List(ctx, r.Principal, core.FindingFilter{Machines: []string{t.Machine.ID}}, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return err
		}
		for _, f := range list.Items {
			known[f.DetectionID+" "+f.Package] = f
		}
	}
	var same []scanVersion
	for _, target := range report.Targets {
		for _, x := range target.Findings {
			key := x.ID + " " + x.Package
			if seen[key] {
				continue
			}
			f, there := known[key]
			f.DetectionID, f.Title, f.Verdict, f.InstalledVersion, f.FixedVersion, f.Package = x.ID, x.Title, x.Verdict, x.InstalledVersion, x.FixedVersion, x.Package
			row := scanVersion{Finding: f, Before: x.InstalledVersion, Now: x.InstalledVersion, Fixed: newVersions(x.InstalledVersion, x.FixedVersion), weight: core.Urgency(f.Shown(), f.Priority, f.KEV, f.Reviewed)}
			if there {
				row.Href = "/findings/" + f.ID
			}
			same = append(same, row)
		}
	}
	slices.SortStableFunc(same, heavy)
	page.Rows, page.MoreRows = append(page.Rows, same[:min(comparedRows, len(same))]...), page.MoreRows || len(same) > comparedRows
	return nil
}

var errTooMuch = errors.New("more than the page can use")

// limited keeps what is written to it, up to a limit.
type limited struct {
	data []byte
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.left -= len(p); l.left < 0 {
		return 0, errTooMuch
	}
	l.data = append(l.data, p...)
	return len(p), nil
}

// scanMachinesPage is the data of pages/scan-machines.html: all machines of a
// scan that ended in one way.
type scanMachinesPage struct {
	ID      string
	Name    scanName
	When    string
	Title   string
	What    string
	Checked *scanPage
	Failed  []failedRow
	Names   []Host
	Pager   Pager
}

func (scanMachinesPage) Place() string { return "/scans" }

func (s *Server) scanMachines(w http.ResponseWriter, r *Request, x core.Scan, show string) error {
	states, ok := map[string][]core.TargetState{"checked": {core.TargetCompleted}, "failed": {core.TargetFailed}, "waiting": {core.TargetQueued}, "missed": missedStates}[show]
	if !ok {
		return core.Invalidf("show", "A scan has no list %q.", core.Visible(show, 40))
	}
	ctx := r.Context()
	list, err := s.opts.Services.Scans.Targets(ctx, r.Principal, x.ID, states, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: 100})
	if err != nil {
		return err
	}
	page := scanMachinesPage{ID: x.ID, Name: nameOfScan(x), When: sinceDay(r.Now, scanStart(x)) + ", " + scanStart(x).UTC().Format("15:04") + " UTC", Pager: newPager(r, len(list.Items), list.Next, "")}
	switch show {
	case "checked":
		page.Title, page.Checked = "Checked machines", &scanPage{Scan: x, Changed: x.State.Ended()}
		page.Checked.checked(list.Items)
	case "failed":
		page.Title, page.What = "Machines that could not be checked", "Their findings stay as they were."
		for _, t := range list.Items {
			issue := issueOfTarget(t, core.Machine{}, false)
			row := failedRow{ID: t.Machine.ID, Name: core.Visible(t.Machine.Name, 100), Host: newHost(t.Machine.Name, ""), Cause: core.TroubleLabel(issue.Trouble), Say: whatHappened(r.Now, issue), Raw: core.Visible(t.Error, 200)}
			if t.Machine.ID != "" {
				row.Host.Href = machineHref(t.Machine.ID)
				row.Next = nextFor(r.Principal, issue)
			}
			page.Failed = append(page.Failed, row)
		}
	default:
		if page.Title, page.What = "Waiting machines", "By name. The one whose last try is longest ago comes first."; show == "missed" {
			page.Title, page.What = "Machines that the scan did not come to", "None of their findings was closed."
		}
		for _, t := range list.Items {
			href := ""
			if t.Machine.ID != "" {
				href = machineHref(t.Machine.ID)
			}
			page.Names = append(page.Names, newHost(t.Machine.Name, href))
		}
	}
	return s.Render(w, r, http.StatusOK, "scan-machines", page.Title, page)
}

// accessRunPage is the data of pages/access-run.html: the check of the access
// of many machines.
type accessRunPage struct {
	ID          string
	Title, Lead string
	Running     bool
	Live        bool
	Work        *Work
	Rows        []accessRunRow
	Good        []string // ids of machines that can be read now and could not before
	NGood       int
	Operator    bool
	More        int
}

func (accessRunPage) Place() string { return "/access" }

type accessRunRow struct {
	Host   Host
	OS     string
	Now    Mark
	Say    string
	Before Mark
}

func (s *Server) accessRun(w http.ResponseWriter, r *Request, x core.Scan) error {
	ctx := r.Context()
	targets, err := s.targetsOf(ctx, r, x.ID, core.MaxSelection)
	if err != nil {
		return err
	}
	f := false
	now := map[string]core.Machine{}
	list, err := everything(ctx, func(ctx context.Context, p core.Page) (core.List[core.Machine], error) {
		return s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Checked: &f}, core.SortMachineName, core.Ascending, p)
	}, core.MaxSelection)
	if err != nil {
		return err
	}
	for _, m := range list {
		now[m.ID] = m
	}
	page := accessRunPage{ID: x.ID, Running: !x.State.Ended(), Live: x.State.Ended() && live(r), Operator: r.Principal.Roles.Has(core.RoleOperator)}
	done, again, bad, good := 0, 0, 0, 0
	for _, t := range targets {
		row := accessRunRow{Host: newHost(t.Machine.Name, ""), OS: core.Visible(t.OS, 60), Before: beforeMark(t.Before)}
		if t.Machine.ID != "" {
			row.Host.Href = machineHref(t.Machine.ID) + "/access"
		}
		wrong := t.Before != nil && (t.Before.Trouble != core.TroubleNone || len(t.Before.Lost) > 0)
		if t.State.Ended() {
			done++
		}
		switch t.State {
		case core.TargetQueued:
			row.Now = Mark{Text: "Waiting", Icon: "clock"}
		case core.TargetRunning:
			row.Now, row.Say = Mark{Text: "Being checked", Icon: "clock"}, core.ScanPhaseLabel(max(t.Phase, core.PhaseConnect))
		case core.TargetCompleted:
			switch {
			case len(t.Lost) > 0:
				bad++
				var lost []string
				for _, fact := range t.Lost {
					lost = append(lost, sourceShort(fact))
				}
				row.Now, row.Say = Mark{Text: "Less than before", Icon: "no-read", Kind: "attend"}, "Not readable: "+someNames(lost, 3)
			case wrong:
				again++
				row.Now, row.Say = Mark{Text: "Read fully", Icon: "check"}, "The login works again"
				if t.Before.Trouble == core.TroubleNone {
					row.Say = "Everything can be read again"
				} else if t.Before.Trouble == core.TroubleNotSetUp || t.Before.Trouble == core.TroubleNeverScanned || t.Before.Trouble == core.TroubleKeyWaits {
					row.Say = "The login works"
				}
				if t.Machine.ID != "" {
					page.Good = append(page.Good, t.Machine.ID)
				}
			default:
				good++
				row.Now, row.Say = Mark{Text: "Read fully", Icon: "check"}, "As before"
			}
			if n := len(t.Unknown); n > 0 && row.Now.Icon == "check" {
				row.Now.Text = "Read, " + count(n, "value", "values") + " not"
			}
		case core.TargetFailed:
			bad++
			m, known := now[t.Machine.ID]
			issue := issueOfTarget(t, m, known)
			row.Now, row.Say = troubleMark(issue.Trouble), whatHappened(r.Now, issue)
		default:
			bad++
			row.Now = Mark{Text: "Not checked", Icon: "close"}
			row.Say = map[core.TargetState]string{core.TargetCancelled: "The check was stopped", core.TargetInterrupted: "The console was stopped"}[t.State]
		}
		if page.Rows = append(page.Rows, row); len(page.Rows) > core.MaxPageSize {
			page.Rows = page.Rows[:core.MaxPageSize]
			page.More++
		}
	}
	page.NGood = len(page.Good)
	total := len(targets)
	switch {
	case page.Running || page.Live:
		page.Title, page.Lead = "Checking the access of "+count(total, "machine", "machines"), "One login per machine, nothing is scanned."
		page.Work = &Work{ID: "state", Running: page.Running, Done: done, Total: total, Label: "Machines checked", Reload: "/scans/" + x.ID, StopText: "Stop",
			Lead: num(done) + " of " + num(total) + plural(total, " is done.", " are done."), Text: plural(again, "1 can be read again.", "%s can be read again.") + " Started " + x.CreatedAt.UTC().Format("15:04") + " UTC."}
		if again == 0 {
			page.Work.Text = "Started " + x.CreatedAt.UTC().Format("15:04") + " UTC."
		}
		if page.Operator {
			page.Work.Stop = "/scans/" + x.ID + "/cancel"
		}
		if page.Live {
			page.Work.Lead = "The check is done."
		}
	default:
		page.Lead = "Nothing was scanned and no finding was changed."
		switch {
		case total == 0:
			page.Title = "No machine was checked."
		case bad == 0 && again == 0:
			page.Title = plural(total, "The machine can be read, as before.", "All %s machines can be read, as before.")
		case bad == 0 && good == 0:
			page.Title = plural(total, "The machine can be read again.", "All %s machines can be read again.")
		case bad == 0:
			page.Title = "All " + num(total) + " machines can be read."
		case again == 0 && good == 0:
			page.Title = plural(total, "The machine still needs work.", "None of the %s machines can be read again.")
		case again == 0:
			page.Title = num(good) + " of " + num(total) + " machines can be read."
		default:
			page.Title = num(again) + " of " + num(total) + " machines can be read again."
		}
		if bad > 0 && total > 1 {
			page.Lead = plural(bad, "1 still needs work. ", "%s still need work. ") + page.Lead
		}
	}
	return s.Render(w, r, http.StatusOK, "access-run", "Access check", page)
}
