package web

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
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
	missedOnPage = 12
	// holdersOnPage is how many machines with containers it shows.
	holdersOnPage = 12
	lastChecked   = 4
	nextWaiting   = 12
	// runningOnPage is how many machines that are being checked have a row of
	// their own, failedOnPage how many that could not be.
	runningOnPage = 6
	failedOnPage  = 6
	slowest       = 5
)

// scanPage is the data of pages/scan.html, for a scan that runs and for one
// that has ended.
type scanPage struct {
	core.Scan
	Name     scanName
	When     string
	Head     string // the title when it is not the name of the scan
	Sub      string
	Bar      Bar
	Operator bool
	// Running is the page of a scan that runs. Ended is set for the last
	// answer to such a page.
	Running  bool
	Ended    bool
	Progress core.ScanProgress
	Before   string // how long the last scan like it took
	Steps    []runningRow
	AtOnce   int // rows of the table of what runs

	// Tone and Icon are those of the answer about a scan of one machine, and of
	// one that did not start.
	Tone  string
	Icon  Mark
	Lead  string
	Text  string
	More  []sentenceWith
	Ticks []Tick
	// TicksHead is what the picture shows.
	TicksHead string
	Key       []TickKey
	Todo      []sentenceWith
	News      []Line // what it changed
	Than      string // what it is compared with
	About     []Pair
	JSON      string // the full result as a file
	Slow      []slowRow
	Usual     string

	Failed     []failedRow
	Causes     []Segment // the causes with their numbers
	NFailed    int
	Progressed Stack // how far a running scan is
	Parts      []partRow
	NParts     int
	// Holders are machines on which containers run, or on which that is not
	// known. NHolders is their number. The page of a scan of one machine says it
	// in its first sentences.
	Holders  []containerRow
	NHolders int
	Checked  []checkedRow
	NChecked int
	Versions bool // a column for what is exposed by version
	Changed  bool // a column for changes
	Logs     bool // a column for the log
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
}

type failedRow struct {
	ID, Name string
	Host     Host
	Owner    string
	Log      string
	Cause    string
	Say, Raw string
	LastGood string
	Next     Segment
}

type partRow struct {
	Name, Sub string
	Mono      bool
	N         int
	On        string   // the first machines
	Asked     []string // detections
	Next      Segment
}

// slowRow is a machine that took longer than most.
type slowRow struct {
	Host Host
	Took string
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
	Log       string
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
	return map[core.Mark]string{core.MarkExposed: "x", core.MarkByVersion: "v", core.MarkOther: "u", core.MarkNone: "o", core.MarkRunning: "i", core.MarkWaiting: "t"}[m]
}

func otherOpen(t core.ScanTarget) int {
	return t.Counts.Potential + t.Counts.AffectedExposureUnknown + t.Counts.AffectedNotExposed + t.Counts.VersionUnknown
}

func tickOf(t core.ScanTarget) Tick {
	out := Tick{Class: cmp.Or(markClass(t.Mark()), "n"), Title: core.Visible(t.Machine.Name, 60) + "|"}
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
	page.Bar = Bar{Back: q.href(), BackText: "Scans", What: "scan", Here: page.Name.listed(x).Text}
	if x.Machines == 1 && page.Name.Host != nil {
		page.Bar.Here = "One machine"
	}
	if word := map[core.ScanState]string{core.ScanFailed: "Failed", core.ScanInterrupted: "Interrupted", core.ScanCancelled: "Cancelled"}[x.State]; word != "" {
		page.Bar.Here = word
	}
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
	names, _, err := s.scheduleNames(ctx, r)
	if err != nil {
		return err
	}
	schedule := names[x.ScheduleID]
	page.Sub = "Started by " + startedBy(x, "")
	switch {
	case x.Trigger == core.TriggerSchedule && schedule != "":
		page.Head, page.Sub = core.Visible(schedule, 80)+", "+page.When, "Started by a schedule"
	case x.Trigger == core.TriggerSchedule:
		page.Sub = "Started by a schedule"
	case x.Trigger == core.TriggerAPI:
		page.Sub = "Started by the API token " + startedBy(x, "")
	}
	if page.Running || live(r) {
		page.Bar.Here = "Running"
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
	if page.Sub += "."; x.ContentVersion > 0 {
		page.Sub += " Content " + num(x.ContentVersion) + "."
	}
	if limits.AtOnce > 0 && x.Machines > 1 {
		page.Sub += " " + count(limits.AtOnce, "machine", "machines") + " at the same time."
	}
	last, err := s.lastWhole(ctx, r, time.Time{})
	if err != nil {
		return err
	}
	versions := last != nil && last.ByVersion > 0
	if x.Scope.All {
		if last != nil && last.ID != x.ID && last.FinishedAt.After(last.StartedAt) {
			page.Before = " The last scan of all machines took " + longDuration(last.FinishedAt.Sub(last.StartedAt)) + "."
		}
	}
	if !x.StartedAt.IsZero() && r.Now.Sub(x.StartedAt) >= time.Second {
		page.Before = "It has run for " + longDuration(r.Now.Sub(x.StartedAt)) + "." + page.Before
	}
	page.Before = strings.TrimSpace(page.Before + " You can leave this page, the scan goes on")
	page.AtOnce = runningOnPage
	var targets []core.ScanTarget
	if x.Machines <= scanTargets {
		if targets, err = s.targetsOf(ctx, r, x.ID, scanTargets); err != nil {
			return err
		}
	}
	page.Ticks = scanStrip(progress, targets, "t")
	page.Progressed = progressBar(progress)
	page.Key = []TickKey{{Class: "x", Text: "Exposed", N: progress.Counts.Exposed, Live: "exposed"}, {Class: "u", Text: "Not decided", N: progress.Counts.Other, Live: "other"}, {Class: "o", Text: "Nothing open in what was checked", N: progress.Counts.None, Live: "none"},
		{Class: "n", Text: "Not checked", N: progress.Failed, Live: "failed"}, {Class: "i", Text: "Being checked", N: progress.Counts.Running, Live: "running"}, {Class: "t", Text: "Waiting", N: progress.Counts.Waiting, Live: "waiting"}}
	if progress.Counts.ByVersion > 0 || versions {
		page.Key = slices.Insert(page.Key, 1, TickKey{Class: "v", Text: "By version", N: progress.Counts.ByVersion, Live: "byversion"})
	}
	for i := range page.Key {
		page.Key[i].Counted = true
	}
	systems := map[string]string{}
	for _, t := range targets {
		systems[t.Machine.ID] = core.Visible(t.OS, 60)
	}
	for _, t := range progress.Targets[:min(len(progress.Targets), runningOnPage)] {
		row := runningRow{TargetProgress: t, Host: newHost(t.Name, machineHref(t.ID)), OS: systems[t.ID]}
		page.Steps = append(page.Steps, row)
	}
	failed, err := s.targetsOf(ctx, r, x.ID, scanTargets, core.TargetFailed)
	if err != nil {
		return err
	}
	if err := s.scanFailures(ctx, r, page, failed, nil); err != nil {
		return err
	}
	page.Logs = s.mayOpen(p, logPattern)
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
		row := checkedRow{Host: newHost(t.Machine.Name, ""), OS: core.Visible(t.OS, 60), Exposed: t.Counts.Exposed - t.ByVersion, Other: otherOpen(t), ByVersion: t.ByVersion, Took: duration(t.FinishedAt.Sub(t.StartedAt)), Log: logHref(t)}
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

// scanFailures lists the machines that could not be checked, and how many there
// are of each cause. Those that were exposed at their last good scan come first,
// when the caller knows them.
func (s *Server) scanFailures(ctx context.Context, r *Request, page *scanPage, failed []core.ScanTarget, exposed map[string]int) error {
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
	type one struct {
		t     core.ScanTarget
		m     core.Machine
		known bool
		issue core.MachineIssue
	}
	var all []one
	causes := map[core.Trouble]int{}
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
		causes[x.issue.Trouble]++
		all = append(all, x)
	}
	before := func(x one) int { return min(exposed[x.t.Machine.ID], 1) }
	slices.SortStableFunc(all, func(a, b one) int {
		return cmp.Or(before(b)-before(a), strings.Compare(strings.ToLower(a.t.Machine.Name), strings.ToLower(b.t.Machine.Name)))
	})
	for _, t := range core.Troubles() {
		if n := causes[t]; n > 0 {
			to := "/access#" + string(t)
			if t == core.TroubleKeyWaits || t == core.TroubleKeyChanged {
				to = "/host-keys"
			}
			// Two causes can have one name for people: no answer, and refused.
			name := strings.ToLower(core.TroubleLabel(t))
			if i := slices.IndexFunc(page.Causes, func(s Segment) bool { return strings.HasSuffix(s.Text, " "+name) }); i >= 0 {
				before, _, _ := strings.Cut(page.Causes[i].Text, " ")
				page.Causes[i].Text = num(number(strings.ReplaceAll(before, ",", ""), 0, scanTargets)+n) + " " + name
				continue
			}
			page.Causes = append(page.Causes, Segment{Text: num(n) + " " + name, Href: to})
		}
	}
	logs := s.mayOpen(r.Principal, logPattern)
	for _, x := range all[:min(len(all), failedOnPage)] {
		row := newFailedRow(r, x.t, x.issue)
		if logs {
			row.Log = logHref(x.t)
		}
		row.LastGood = "Never"
		if x.known {
			row.Owner, row.Host.Href, row.Next = cmp.Or(core.Visible(x.m.Owner, 60), "No owner"), machineHref(x.m.ID), nextFor(r.Principal, x.issue)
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

func newFailedRow(r *Request, t core.ScanTarget, issue core.MachineIssue) failedRow {
	return failedRow{ID: t.Machine.ID, Name: core.Visible(t.Machine.Name, 100), Host: newHost(t.Machine.Name, ""), Cause: core.TroubleLabel(issue.Trouble), Say: whatHappened(r.Now, issue), Raw: core.Visible(t.Error, 200)}
}

// scanResult is the page of a scan that has ended.
func (s *Server) scanResult(ctx context.Context, r *Request, page *scanPage, schedule string) error {
	x, p, services := page.Scan, r.Principal, s.opts.Services
	progress, err := services.Scans.Progress(ctx, p, x.ID)
	if err != nil {
		return err
	}
	page.Progress = progress
	// A scan that was ended in the middle has marks for those that it did not come
	// to. They stay in their order, so that one sees how far it was.
	cut := x.State == core.ScanCancelled || x.State == core.ScanInterrupted
	var all, failed, done, missed []core.ScanTarget
	if x.Machines <= scanTargets {
		if all, err = s.targetsOf(ctx, r, x.ID, scanTargets); err != nil {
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
		page.Ticks = scanStrip(progress, all, map[bool]string{true: "t", false: "n"}[cut])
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
	// Nothing open on a machine that the scan could not check in full is no clean one, as
	// on the board of the start page.
	part := 0
	if len(all) == len(page.Ticks) {
		for i, t := range all { // sorted as the marks are
			if tick := &page.Ticks[i]; tick.Class == "o" && t.State == core.TargetCompleted && (t.VersionState.Open() || t.Containers.Open()) {
				tick.Class = "u"
				part++
			}
		}
	}
	// Where nothing changes any more the worst stands first.
	if order := []string{"x", "v", "u", "o", "n", "t"}; !cut {
		slices.SortStableFunc(page.Ticks, func(a, b Tick) int { return slices.Index(order, a.Class) - slices.Index(order, b.Class) })
	}
	checked := progress.Done - progress.Failed
	page.Again, page.NChecked = progress.Failed, checked
	page.NMissed = max(0, progress.Failed-len(failed))
	for _, k := range []TickKey{{Class: "x", Text: "Exposed", N: progress.Counts.Exposed}, {Class: "v", Text: "By version", N: progress.Counts.ByVersion}, {Class: "u", Text: "Not decided", N: progress.Counts.Other}, {Class: "u", Text: "Nothing open, checked in part", N: part}, {Class: "o", Text: map[bool]string{true: "Nothing open", false: "Nothing open in what was checked"}[len(all) > 0], N: progress.Counts.None - part}} {
		if k.Counted = true; k.N > 0 {
			page.Key = append(page.Key, k)
		}
	}
	page.TicksHead = "What it found, one mark for each machine"
	unread := progress.Failed
	if cut {
		page.TicksHead = plural(checked, "1 was checked, ", "%s were checked, ") + plural(progress.Failed, "1 was not", "%s were not")
		unread = len(failed)
	}
	if unread > 0 {
		page.Key = append(page.Key, TickKey{Class: "n", Text: "Not checked", N: unread, Counted: true})
	}
	if n := progress.Failed - unread; n > 0 {
		page.Key = append(page.Key, TickKey{Class: "t", Text: "Not checked by this scan", N: n, Counted: true})
	}
	var ids []core.Machine
	for _, t := range failed {
		if t.Machine.ID != "" {
			ids = append(ids, core.Machine{ID: t.Machine.ID})
		}
	}
	numbers, err := s.numbersOn(ctx, r, ids)
	if err != nil {
		return err
	}
	exposed := map[string]int{}
	for id, n := range numbers {
		exposed[id] = n.Exposed
	}
	if err := s.scanFailures(ctx, r, page, failed, exposed); err != nil {
		return err
	}
	page.Logs = s.mayOpen(p, logPattern)
	if !cut {
		page.slowest(done)
	}
	slices.SortStableFunc(done, func(a, b core.ScanTarget) int {
		return strings.Compare(strings.ToLower(a.Machine.Name), strings.ToLower(b.Machine.Name))
	})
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
	if err := s.scanAbout(ctx, r, page, schedule, done); err != nil {
		return err
	}
	if err := s.scanAnswer(ctx, r, page, failed, done, missed); err != nil {
		return err
	}
	if x.Machines == 1 && len(done) == 1 {
		return s.scanVersions(ctx, r, page, done[0])
	}
	return nil
}

// slowest are the machines that took longest, and the time that is usual.
func (p *scanPage) slowest(done []core.ScanTarget) {
	took := func(t core.ScanTarget) time.Duration {
		if t.StartedAt.IsZero() || t.FinishedAt.IsZero() {
			return 0
		}
		return t.FinishedAt.Sub(t.StartedAt)
	}
	list := slices.DeleteFunc(slices.Clone(done), func(t core.ScanTarget) bool { return took(t) <= 0 })
	if len(list) <= slowest {
		return
	}
	slices.SortStableFunc(list, func(a, b core.ScanTarget) int { return cmp.Compare(took(b), took(a)) })
	for _, t := range list[:slowest] {
		row := slowRow{Host: newHost(t.Machine.Name, ""), Took: duration(took(t))}
		if t.Machine.ID != "" {
			row.Host.Href = machineHref(t.Machine.ID)
		}
		p.Slow = append(p.Slow, row)
	}
	p.Usual = "Half of the machines took " + longDuration(max(took(list[len(list)/2]), time.Second)) + " or less."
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
		var names []string
		for _, m := range machines[fact] {
			names = append(names, m.Text)
		}
		row := partRow{Name: sourceName(fact), N: len(names), On: someNames(names, 3), Next: Segment{Text: "Make it readable", Href: "/access#reduced"}}
		if from, mono := sourceFrom(fact, ""); mono {
			row.Name, row.Sub, row.Mono = from, row.Name, true
		}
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
	page.Icon, page.Tone = Mark{Icon: "check"}, "a"
	before := core.SomeMachines(checked, total) + " checked before that, and " + plural(checked, "its result counts.", "their results count.")
	if checked == 0 {
		before = "No machine was checked before that."
	}
	switch x.State {
	case core.ScanCompleted, core.ScanCompletedWithErrors:
		if no > 0 {
			page.Icon, page.Tone = Mark{Icon: "no-read"}, "u"
			page.Lead = core.SomeMachines(no, total) + " not checked"
		} else {
			page.Lead = plural(total, "Checked", "All %s machines were checked")
		}
	case core.ScanFailed:
		page.Icon, page.Tone = Mark{Icon: "alert"}, "u"
		if page.Lead = "Failed, no machine was checked"; total == 1 {
			page.Lead = "Failed, the machine was not checked"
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
		page.Icon, page.Tone = Mark{Icon: "alert"}, "u"
		page.Lead, page.Text = "The console stopped during the scan", before
		if no > 0 {
			page.More = append(page.More, sentenceWith{Text: plural(no, "The other one was not touched.", "The other %s were not touched.") + " A scan is never continued on its own after a restart, because nobody would notice that a part of it is older."})
		}
	case core.ScanCancelled:
		page.Icon, page.Tone = Mark{Icon: "alert"}, "u"
		page.Lead, page.Text = "Cancelled", before
		if x.EndedBy.Name != "" {
			page.Lead += " by " + core.Visible(x.EndedBy.Public(), 60)
		}
		if d := x.FinishedAt.Sub(x.StartedAt); !x.StartedAt.IsZero() && d > 0 {
			page.Lead += " after " + longDuration(d)
		}
		page.Lead += "."
		page.Sub += ", " + lowerFirst(page.Lead)
		page.Sub = strings.TrimSuffix(page.Sub, ".")
	}
	page.Sub += "."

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
			page.Lead, page.Text = "Checked, and nothing changed", plural(open, "Its finding is still open.", "Its %s findings are still open.")
			if open == 0 {
				page.Lead, page.Text = "Checked, and nothing changed", "Nothing is open on it, as before."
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
		if total == 1 && len(done) == 1 {
			switch t := done[0]; {
			case t.Counts.Exposed-t.ByVersion > 0:
				page.Icon, page.Tone = Mark{Icon: "v-exposed"}, "x"
			case t.Counts.Exposed+otherOpen(t) > 0:
				page.Icon, page.Tone = Mark{Icon: "check"}, ""
			}
			if d := x.FinishedAt.Sub(x.StartedAt); !x.StartedAt.IsZero() && d > 0 {
				page.Sub += " It took " + longDuration(d) + "."
			}
		}
		if total > 1 {
			if page.Sub = num(checked) + " of " + num(total) + " machines were checked"; no == 0 {
				page.Sub = "All " + num(total) + " machines were checked"
			}
			if d := x.FinishedAt.Sub(x.StartedAt); !x.StartedAt.IsZero() && d > 0 {
				page.Sub += " in " + longDuration(d)
			}
			if page.Sub += "."; no > 0 {
				page.Sub += " " + plural(no, "1 was not", "%s were not")
				if page.Sub += ", and " + lowerFirst(plural(no, "its findings stay as they are.", "their findings stay as they are.")); n == 0 {
					page.Sub = strings.Replace(page.Sub, "findings stay as they are.", "findings did not change.", 1)
				}
			}
			if err := s.scanNews(ctx, r, page, changes, done, never, some, n); err != nil {
				return err
			}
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
			text := "Nothing changed on " + plural(no, "the other one, and none of its findings was closed.", "the other %s, and none of their findings was closed.")
			if text = strings.TrimSpace(text); checked == 0 {
				text = "Nothing changed, and no finding was closed."
			}
			if len(cut) > 0 {
				text += " " + plural(len(cut), "1 was", "%s were") + " being read when the scan ended: " + someNames(cut, 6) + ". What had been read was thrown away."
			}
			page.More = append(page.More, sentenceWith{Text: text})
		}
		page.Later = later != nil
		if later != nil && no > 0 {
			f := sentenceWith{Text: "The scan of " + sinceDay(r.Now, scanStart(*later)) + ", " + scanStart(*later).UTC().Format("15:04") + " UTC, has checked all machines since.", Href: "/scans/" + later.ID, Link: "Open that scan", Quiet: true}
			if later.MachinesFailed+later.MachinesSkipped > 0 {
				f.Text = strings.TrimSuffix(f.Text, "has checked all machines since.") + "has checked them since, except for those that could not be reached."
			}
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

// scanNews are the lines "What it changed".
func (s *Server) scanNews(ctx context.Context, r *Request, page *scanPage, c core.ScanChanges, done []core.ScanTarget, never, some []string, kept int) error {
	x := page.Scan
	opened, closed := "/findings?"+url.Values{"opened_in": {x.ID}}.Encode(), "/findings/closed?"+url.Values{"closed_in": {x.ID}}.Encode()
	add := func(icon, tone, text, sub, href string) {
		page.News = append(page.News, Line{Icon: icon, Tone: tone, Text: text, Sub: sub, Href: href})
	}
	if n := c.Counts[core.EventReopened]; n > 0 {
		add("v-exposed", "x", plural(n, "1 finding came back", "%s findings came back"), whichChanged(c, core.EventReopened), opened)
	}
	if n := c.Counts[core.EventOpened]; n > 0 {
		icon, tone, text := "v-byver", "", plural(n, "1 finding is new", "%s findings are new")
		if x.NewExposed > 0 {
			icon, tone = "v-exposed", "x"
			if text += ", " + num(x.NewExposed) + " exposed"; n == 1 {
				text = "1 finding is new and exposed"
			}
		}
		add(icon, tone, text, whichChanged(c, core.EventOpened), opened)
	}
	if n := c.Counts[core.EventResolved]; n > 0 {
		add("v-resolved", "d", plural(n, "1 finding closed", "%s findings closed"), whichChanged(c, core.EventResolved), closed)
	}
	if n := c.Counts[core.EventChanged]; n > 0 {
		add("activity", "", plural(n, "1 finding changed", "%s findings changed"), whichChanged(c, core.EventChanged)+". Another version, verdict or priority. "+plural(n, "It stays open", "They stay open"), "")
	}
	if n := c.Counts[core.EventRetired]; n > 0 {
		add("detections", "", plural(n, "1 finding is no longer checked", "%s findings are no longer checked"), whichChanged(c, core.EventRetired), "")
	}
	if len(page.News) == 0 {
		add("check", "", "No finding changed", "Every machine that was checked is as it was at its last good scan", "")
	}
	if page.Again > 0 {
		text, sub := count(page.Again, "machine was", "machines were")+" not checked", ""
		if x.Scope.All {
			before, err := s.wholeBefore(ctx, r, x)
			if err != nil {
				return err
			}
			if before != nil {
				last := before.MachinesFailed + before.MachinesSkipped
				if sub = num(last) + " in the scan before"; page.Again > last {
					text = plural(page.Again-last, "1 more machine was", "%s more machines were") + " not checked"
				}
			}
		}
		if len(some) > 0 {
			keep := plural(kept, "1 finding is kept", "%s findings are kept") + " on " + someNames(some, 2)
			sub = strings.TrimPrefix(sub+". "+keep, ". ")
		} else if len(never) > 0 && sub == "" {
			sub = "They have no open finding"
		}
		add("no-read", "u", text, sub, "#not-checked")
	}
	most := core.ScanTarget{}
	for _, t := range done {
		if t.Evaluated+t.Failed+t.WithoutProbe > most.Evaluated+most.Failed+most.WithoutProbe {
			most = t
		}
	}
	if n, skipped := most.Evaluated+most.Failed+most.WithoutProbe, most.Failed+most.WithoutProbe; n > 0 && skipped == 0 {
		add("detections", "", "No detection was skipped", count(n, "detection", "detections")+" of content "+num(x.ContentVersion), "")
	} else if n > 0 {
		add("detections", "u", count(skipped, "detection was", "detections were")+" skipped", num(n)+" are in content "+num(x.ContentVersion), "")
	}
	page.Than = "Every machine is compared with its last good scan before this one."
	return nil
}

// whichChanged names the first changes of one kind: "openssl on web-01 and 3
// more, CVE-2024-6387 on db-01".
func whichChanged(c core.ScanChanges, kind core.EventKind) string {
	type part struct {
		what string
		on   []string
	}
	var parts []*part
	shown := 0
	for _, x := range c.List.Items {
		if x.Event.Kind != kind {
			continue
		}
		what := core.Visible(x.Finding.DetectionID, 60)
		if kind == core.EventResolved && x.Event.Cause == core.CauseMachine && x.Finding.Package != "" {
			what = core.Visible(x.Finding.Package, 80) + " updated"
		} else if x.Finding.Package != "" {
			what += " in " + core.Visible(x.Finding.Package, 80)
		}
		i := slices.IndexFunc(parts, func(p *part) bool { return p.what == what })
		if i < 0 {
			if len(parts) == 2 {
				continue
			}
			i = len(parts)
			parts = append(parts, &part{what: what})
		}
		shown++
		if name := core.Visible(shortName(x.Finding.Machine.Name), 60); !slices.Contains(parts[i].on, name) {
			parts[i].on = append(parts[i].on, name)
		}
	}
	var words []string
	for _, p := range parts {
		words = append(words, p.what+" on "+someNames(p.on, 2))
	}
	out := strings.Join(words, ", ")
	if more := c.Counts[kind] - shown; more > 0 && out != "" {
		out += ", and " + num(more) + " more"
	}
	return out
}

// wholeBefore is the scan of all machines before another one.
func (s *Server) wholeBefore(ctx context.Context, r *Request, x core.Scan) (*core.Scan, error) {
	f := core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanCompleted, core.ScanCompletedWithErrors}}
	list, err := s.opts.Services.Scans.List(ctx, r.Principal, f, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	for i, y := range list.Items {
		if y.Scope.All && y.CreatedAt.Before(x.CreatedAt) {
			return &list.Items[i], nil
		}
	}
	return nil, nil
}

func (s *Server) scanAbout(ctx context.Context, r *Request, page *scanPage, schedule string, done []core.ScanTarget) error {
	x := page.Scan
	utc := func(t time.Time) string {
		if days(scanStart(x), t) == 0 {
			return t.UTC().Format("15:04") + " UTC"
		}
		return sinceDay(r.Now, t) + ", " + t.UTC().Format("15:04") + " UTC"
	}
	by := Pair{Name: "Started by", Text: startedBy(x, "")}
	switch x.Trigger {
	case core.TriggerSchedule:
		if by.Text = "A schedule"; schedule != "" {
			by.Text, by.Href = core.Visible(schedule, 80), "/schedules/"+x.ScheduleID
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
				ended.Sub = "By " + core.Visible(x.EndedBy.Public(), 60)
			}
		case x.State == core.ScanInterrupted:
			ended.Name = "Stopped"
		case x.StartedAt.IsZero() || !end.After(x.StartedAt):
			ended.Text = "At once"
		case !x.StartBefore.IsZero():
			ended.Sub = "The last start allowed was " + x.StartBefore.UTC().Format("15:04")
		}
		page.About = append(page.About, ended)
		if d := end.Sub(x.StartedAt); !x.StartedAt.IsZero() && d >= time.Second && x.State != core.ScanCancelled && x.State != core.ScanInterrupted {
			page.About = append(page.About, Pair{Name: "Took", Text: longDuration(d)})
		}
	}
	if x.ContentVersion > 0 {
		content := Pair{Name: "Content", Text: num(x.ContentVersion)}
		status, err := s.opts.Services.Content.Status(ctx, r.Principal)
		if err != nil {
			return err
		}
		if status.Active && status.Info.ContentVersion == x.ContentVersion {
			content.Sub = "Signed " + sinceDay(r.Now, status.Info.GeneratedAt) + ", valid until " + sinceDay(r.Now, status.Info.ExpiresAt)
			if status.Info.ExpiresAt.Year() == status.Info.GeneratedAt.Year()+1 {
				content.Sub = "Signed " + sinceDay(r.Now, status.Info.GeneratedAt) + ", valid until " + status.Info.ExpiresAt.UTC().Format("2 January")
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
		mode := Pair{Name: "Priority", Text: "Lowered where a person approved that"}
		if x.Strict {
			if mode.Text = "Never lowered"; x.ContentStale {
				mode.Sub = "Because the content was out of date"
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
		page.JSON = "/scans/" + x.ID + "/report"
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
			row.weight = core.Urgency(core.ShownVerdict(verdict, c.Finding.Origin), c.Finding.Priority, c.Finding.KEV)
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
			if !there { // the list has the most urgent findings only, and this one may be over
				f.Priority, f.KEV, f.Origin = x.Priority, x.KnownExploited(), core.NewDetectionResult(x.ID, &x, "", false).Origin
			}
			f.DetectionID, f.Title, f.Verdict, f.InstalledVersion, f.FixedVersion, f.Package = x.ID, x.Title, x.Verdict, x.InstalledVersion, x.FixedVersion, x.Package
			row := scanVersion{Finding: f, Before: x.InstalledVersion, Now: x.InstalledVersion, Fixed: newVersions(x.InstalledVersion, x.FixedVersion), weight: core.Urgency(f.Shown(), f.Priority, f.KEV)}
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
	Title   string
	What    string
	Lists   Segments
	Checked *scanPage
	Failed  []failedRow
	Logs    bool
	Names   []Host
	Rest    string
	Pager   Pager
}

func (scanMachinesPage) Place() string { return "/scans" }

func (s *Server) scanMachines(w http.ResponseWriter, r *Request, x core.Scan, show string) error {
	states, ok := map[string][]core.TargetState{"checked": {core.TargetCompleted}, "part": {core.TargetCompleted}, "failed": {core.TargetFailed}, "waiting": {core.TargetQueued}, "missed": missedStates}[show]
	if !ok {
		return core.Invalidf("show", "A scan has no list %q.", core.Visible(show, 40))
	}
	ctx := r.Context()
	progress, err := s.opts.Services.Scans.Progress(ctx, r.Principal, x.ID)
	if err != nil {
		return err
	}
	page := scanMachinesPage{ID: x.ID, Name: nameOfScan(x), Logs: s.mayOpen(r.Principal, logPattern)}
	names, _, err := s.scheduleNames(ctx, r)
	if err != nil {
		return err
	}
	when := sinceDay(r.Now, scanStart(x)) + ", " + scanStart(x).UTC().Format("15:04") + " UTC"
	by := "By the scan of " + when
	if name := names[x.ScheduleID]; name != "" {
		by = "By " + core.Visible(name, 80) + ", " + when
	}

	// The machines that were read in part are not a state of their own, so they
	// are looked for among all that were checked.
	var part []core.ScanTarget
	if progress.Done > progress.Failed && x.Machines <= scanTargets {
		done, err := s.targetsOf(ctx, r, x.ID, scanTargets, core.TargetCompleted)
		if err != nil {
			return err
		}
		for _, t := range done {
			if len(t.Unknown) > 0 && !strings.HasPrefix(t.Target, "http") {
				part = append(part, t)
			}
		}
	}
	var list core.List[core.ScanTarget]
	if show == "part" {
		if list.Items = part[:min(len(part), core.MaxPageSize)]; len(part) > len(list.Items) {
			page.Rest = num(len(part)-len(list.Items)) + " more are not shown here."
		}
		page.Pager = Pager{From: min(1, len(part)), To: len(list.Items), Of: count(len(part), "machine", "machines")}
	} else {
		if list, err = s.opts.Services.Scans.Targets(ctx, r.Principal, x.ID, states, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: scansOnPage}); err != nil {
			return err
		}
	}
	checked, missed := progress.Done-progress.Failed, 0
	if x.State.Ended() { // those that the scan did not come to count as not checked
		left, err := s.targetsOf(ctx, r, x.ID, scanTargets, missedStates...)
		if err != nil {
			return err
		}
		missed = min(len(left), progress.Failed)
	}
	failed, n := progress.Failed-missed, map[string]int{}
	n["checked"], n["failed"], n["part"], n["missed"], n["waiting"] = checked, failed, len(part), missed, progress.Counts.Waiting
	page.Lists = Segments{Label: "Which machines", Small: true}
	for _, l := range []struct{ show, text, icon string }{{"checked", "Checked", "check"}, {"failed", "Not checked", "no-read"}, {"missed", "Not reached", "alert"}, {"part", "Read in part", "eye"}, {"waiting", "Waiting", "wait"}} {
		if n[l.show] > 0 || l.show == show {
			page.Lists.Items = append(page.Lists.Items, Segment{Text: l.text + " " + num(n[l.show]), Icon: l.icon, Href: "/scans/" + x.ID + "?show=" + l.show, Current: l.show == show})
		}
	}
	if show != "part" {
		page.Pager = newPager(r, len(list.Items), list.Next, count(n[show], "machine", "machines"))
	}
	are := func(many string) string { return plural(n[show], "1 machine was", "%s machines were") + many }
	page.What = by + "."
	switch show {
	case "checked", "part":
		page.Title, page.Checked = are(" checked"), &scanPage{Scan: x, Changed: x.State.Ended(), Logs: page.Logs}
		if show == "part" {
			page.Title = are(" read in part")
			page.What += " What was not read is unknown, and unknown never counts as good."
		}
		page.Checked.checked(list.Items)
	case "failed":
		page.Title = are(" not checked")
		page.What += " Their findings stay as they were."
		for _, t := range list.Items {
			issue := issueOfTarget(t, core.Machine{}, false)
			row := newFailedRow(r, t, issue)
			if t.Machine.ID != "" {
				row.Host.Href = machineHref(t.Machine.ID)
				row.Next = nextFor(r.Principal, issue)
			}
			if page.Logs {
				row.Log = logHref(t)
			}
			page.Failed = append(page.Failed, row)
		}
	default:
		if page.Title, page.What = plural(n[show], "1 machine waits", "%s machines wait"), "By name. The one whose last try is longest ago comes first."; show == "missed" {
			page.Title, page.What = are(" not reached"), by+". None of their findings was closed."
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
				row.Now, row.Say = Mark{Text: "Read fully", Icon: "check", Kind: "good"}, "The login works again"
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
				row.Now, row.Say = Mark{Text: "Read fully", Icon: "check", Kind: "good"}, "As before"
			}
			if n := len(t.Unknown); n > 0 && row.Now.Icon == "check" {
				row.Now.Text, row.Now.Kind = "Read, "+count(n, "value", "values")+" not", "" // not proven, so not green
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
		page.Rows = append(page.Rows, row)
	}
	// What can be read stands first, then what still needs work, then what
	// has no answer yet.
	order := []string{"check", "no-read"}
	place := func(m Mark) int {
		if i := slices.Index(order, m.Icon); i >= 0 {
			return i
		} else if m.Text == "Being checked" {
			return 3
		} else if m.Text == "Waiting" {
			return 4
		}
		return 2
	}
	slices.SortStableFunc(page.Rows, func(a, b accessRunRow) int { return place(a.Now) - place(b.Now) })
	if n := len(page.Rows) - core.MaxPageSize; n > 0 {
		page.Rows, page.More = page.Rows[:core.MaxPageSize], n
	}
	page.NGood = len(page.Good)
	total := len(targets)
	switch {
	case page.Running || page.Live:
		page.Title, page.Lead = "Checking the access of "+count(total, "machine", "machines"), "One login for each machine, nothing is scanned."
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
			page.Title = "No machine was checked"
		case bad == 0 && again == 0:
			page.Title = plural(total, "The machine can be read, as before", "All %s machines can be read, as before")
		case bad == 0 && good == 0:
			page.Title = plural(total, "The machine can be read again", "All %s machines can be read again")
		case bad == 0:
			page.Title = "All " + num(total) + " machines can be read"
		case again == 0 && good == 0:
			page.Title = plural(total, "The machine still needs work", "None of the %s machines can be read again")
		case again == 0:
			page.Title = num(good) + " of " + num(total) + " machines can be read"
		default:
			page.Title = num(again) + " of " + num(total) + " machines can be read again"
		}
		if bad > 0 && total > 1 {
			page.Lead = plural(bad, "1 still needs work. ", "%s still need work. ") + page.Lead
		}
	}
	return s.Render(w, r, http.StatusOK, "access-run", "Access check", page)
}
