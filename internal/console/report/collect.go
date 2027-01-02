package report

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// MaxFindings is the most findings, events or closed findings that one report
// can hold. The document of a report is one piece in memory, and this bound
// keeps the console under a fixed limit. A report that would be larger is
// refused with a message that says how to make it smaller. The evidence pack
// is written row by row and has no such bound.
const MaxFindings = 200_000

// MaxChains is how many findings show their chain of checks. The others are
// lines of a table. A chain takes a third of a page.
const MaxChains = 100

// input is what a report is made of besides the store.
type input struct {
	report  core.Report
	brand   core.Brand
	logo    []byte
	plan    string // name of the plan
	content contentState
	compare model.CompareFunc
	// pastWeeks is the trend of the dashboard, for the types that count things to fix. quick is set
	// for a preview: it reads as many rows as it can show.
	pastWeeks []core.VulnWeek
	quick     int
	// maxFindings is MaxFindings outside of tests.
	maxFindings int
	// summed is set when there are more findings than that: the ones that are
	// exposed by version alone are then counted and not read one by one.
	summed bool
}

// contentState is what the content service says. It is read before the
// snapshot of the store.
type contentState struct {
	status core.ContentStatus
	rows   []core.DetectionRow
	detail func(id string) *model.Detection
	// attacks is nil when no content is loaded.
	attacks core.AttackContent
	// automatic reports whether that detection is one that no person has read.
	automatic func(id string) bool
}

// collector reads the data of one report from one snapshot of the store.
type collector struct {
	input
	ctx context.Context
	r   core.Reader
	def core.ReportDefinition
	now time.Time
	loc *time.Location
	doc *frozen.Document

	// machines are the records behind doc.MachineList, by position. The first
	// inScope of them exist now, the others were deleted in the period.
	machines []core.Machine
	index    map[string]int
	inScope  int

	// findings has every finding that the report knows of, by id.
	findings map[string]*info
	open     []*info             // open now, also under an exception, the most urgent first
	sums     []*info             // with summed, the others, many in each
	fixed    map[string][]string // with sums, the versions of each update
	history  *history
	attempts map[string][]attempt // by machine id, the oldest first
	picks    *picks               // of a custom report, nil without any
}

// info is what the report keeps of a finding in memory.
type info struct {
	id, detection, title string
	machine              int
	owner                string
	pkg                  string
	fix                  core.Fix
	fixed                string
	firstSeen, openedAt  time.Time
	closedAt             time.Time
	reopened             int
	dueAt                time.Time
	dueDays              int
	state                core.FindingState
	resolution           core.Resolution
	approved             string
	acceptedSince        time.Time
	now                  snap
	full                 *core.Finding // for open findings only
	// n is set for a sum: that many open findings that are alike. It has no
	// id, no detection and no full.
	n int
	// answer says whether the flaw applies on the machine.
	answer core.Answer
}

// weight is the number of findings that x stands for.
func (x *info) weight() int { return max(x.n, 1) }

// read is false for a finding of a detection that no person has read. Those that are only
// counted come from version data.
func (x *info) read() bool {
	return x.full == nil || x.full.Origin != core.OriginDetection || x.full.Reviewed
}

// allOpen visits the open findings and the sums.
func (c *collector) allOpen() iter.Seq[*info] {
	return func(yield func(*info) bool) {
		for _, list := range [][]*info{c.open, c.sums} {
			for _, x := range list {
				if !yield(x) {
					return
				}
			}
		}
	}
}

// snap is a finding at a moment, as the history has it.
type snap struct {
	open, accepted, alarm bool
	verdict               model.Verdict // as it is shown
	priority              model.Level
	kev                   bool
	installed             string
	episode               int
}

func snapOf(s *core.FindingSnapshot) snap {
	if s == nil {
		return snap{}
	}
	return snap{open: s.State == core.FindingOpen, accepted: s.Accepted, alarm: s.FalseAlarm, verdict: core.ShownVerdict(s.Verdict, s.Origin),
		priority: s.Priority, kev: s.KEV, installed: s.InstalledVersion, episode: s.Episode}
}

func (s snap) state() frozen.State {
	return frozen.State{Verdict: s.verdict, Priority: s.priority, Installed: s.installed}
}

func newCollector(ctx context.Context, r core.Reader, in input, now time.Time) (*collector, error) {
	c := &collector{input: in, ctx: ctx, r: r, def: in.report.Definition, now: now.UTC().Truncate(time.Millisecond), index: map[string]int{}, findings: map[string]*info{}}
	if c.maxFindings == 0 {
		c.maxFindings = MaxFindings
	}
	zone := c.def.Zone
	if zone == "" {
		zone = "UTC"
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return nil, core.Invalidf("zone", "There is no time zone %q.", core.Visible(zone, 60))
	}
	c.loc = loc
	size := c.def.PageSize
	if size == "" {
		size = core.PageA4
	}
	c.doc = &frozen.Document{
		Format: frozen.Format, Program: brand.Full(), ID: in.report.ID, Type: c.def.Type, Title: c.def.Title, Intro: c.def.Intro, Handling: c.def.Handling,
		Owner: in.report.Owner, NoOwner: in.report.Definition.PerOwner && in.report.Owner == "", Sections: sectionsOf(c.def), Columns: c.def.Columns, Zone: zone, PageSize: size, AsOf: c.now,
		Brand:       frozenBrand(in.brand, in.logo),
		Made:        frozen.Made{Trigger: in.report.Trigger, Plan: in.plan, By: in.report.RequestedBy.Public()},
		Scope:       frozen.Scope{Tags: c.def.Scope.Tags, Owners: c.def.Scope.Owners, Verdicts: c.def.Verdicts, Priorities: c.def.Priorities, KEVOnly: c.def.KEVOnly},
		MachineList: []frozen.Machine{}, CoverNote: c.def.CoverNote, Items: c.def.Items,
	}
	if c.doc.Handling == "" {
		c.doc.Handling = DefaultHandling
		if c.def.Type.Counted() {
			settings, err := readSettings(ctx, r)
			if err != nil {
				return nil, err
			}
			c.doc.Handling = settings.MarkText()
		}
	}
	return c, nil
}

// single reports whether this is one report of several, for one owner or for the machines that
// have none.
func (c *collector) single() bool { return c.def.PerOwner || c.report.Owner != "" }

// ofOwner reports whether something with this owner belongs to the report.
func (c *collector) ofOwner(owner string) bool {
	return !c.single() || strings.EqualFold(owner, c.report.Owner)
}

func (c *collector) collect() (doc *frozen.Document, err error) {
	var signed time.Time
	if c.content.status.Active {
		signed = c.content.status.Info.GeneratedAt
	}
	if c.doc.Clock, err = core.DoubtClock(c.ctx, c.r, c.now, signed); err != nil {
		return nil, err
	}
	if err := c.period(); err != nil {
		return nil, err
	}
	if err := c.readPicks(); err != nil {
		return nil, err
	}
	if err := c.readMachines(); err != nil {
		return nil, err
	}
	if c.def.Type == core.ReportEvidence {
		return c.doc, nil // evidence.go does the rest, row by row
	}
	if c.def.Type.Counted() {
		return c.doc, c.work()
	}
	if err := c.readFindings(); err != nil {
		return nil, err
	}
	if c.doc.Period != nil {
		if err := c.readHistory(); err != nil {
			return nil, err
		}
	}
	if err := c.readAttempts(); err != nil {
		return nil, err
	}
	c.numbers()
	c.contentNumbers()
	switch c.def.Type {
	case core.ReportExecutive:
		c.updates()
		c.trend()
		c.doc.Flow = c.flow()
		c.groups()
		c.asks()
		err = c.targets()
		c.doc.Updates = c.doc.Updates[:min(len(c.doc.Updates), 5)]
	case core.ReportTechnical:
		c.findingList()
		err = c.chains()
	case core.ReportRemediation:
		c.updates()
	case core.ReportChanges:
		c.doc.Flow = c.flow()
		err = c.changes()
	case core.ReportClosed:
		err = c.closed()
	case core.ReportTargets:
		c.findingList()
		err = c.targets()
	case core.ReportAccepted:
		err = c.accepted()
	case core.ReportCoverage:
		err = c.coverage()
	case core.ReportCustom:
		err = c.custom()
	case core.ReportBrief:
		err = c.brief()
	}
	return c.doc, err
}

// DefaultHandling is the line on every page when a definition has none.
const DefaultHandling = "Confidential: contains open weaknesses of the listed machines"

// sectionsOf are the sections of a definition, or those of its type.
func sectionsOf(d core.ReportDefinition) []string {
	if len(d.Sections) > 0 {
		return d.Sections
	}
	out := []string{}
	for _, s := range core.ReportSections(d.Type) {
		out = append(out, s.Name)
	}
	return out
}

// has reports whether the report shows a section.
func (c *collector) has(section string) bool {
	return slices.Contains(c.doc.Sections, section) || slices.ContainsFunc(c.def.Items, func(x core.ReportItem) bool { return strings.HasSuffix(x.Section, "."+section) })
}

// each reads a list page by page.
func each[T any](ctx context.Context, list func(core.Page) (core.List[T], error), visit func(T) error) error {
	page := core.Page{Limit: core.MaxPageSize}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l, err := list(page)
		if err != nil {
			return err
		}
		for _, x := range l.Items {
			if err := visit(x); err != nil {
				return err
			}
		}
		if l.Next == "" {
			return nil
		}
		page.Cursor = l.Next
	}
}

// errTooLarge marks the error of a report that holds more than it can.
var errTooLarge = errors.New("too large")

func (c *collector) tooLarge(what string) error {
	return fmt.Errorf("%w%w", core.Invalidf("scope", "This report would hold more than %d %s. Choose fewer machines, a shorter period or a filter. The evidence pack has no such limit.", c.maxFindings, what), errTooLarge)
}

// period turns the period of the definition into two moments.
func (c *collector) period() error {
	p := c.report.Definition.Period
	if p.Kind == core.PeriodNone {
		p = core.DefaultPeriod(c.def.Type)
		if c.def.Type == core.ReportCustom && !c.def.NeedsPeriod() {
			return nil // every part is about now
		}
	}
	from, to, err := periodBounds(p, c.now, c.report.From, c.loc)
	switch {
	case err != nil:
		return err
	case p.Kind == core.PeriodNone:
		return nil
	case p.Kind == core.PeriodScans:
		a, err := c.r.Scan(c.ctx, p.FromScan)
		if err != nil {
			return err
		}
		b, err := c.r.Scan(c.ctx, p.ToScan)
		if err != nil {
			return err
		}
		if a.FinishedAt.After(b.FinishedAt) {
			a, b = b, a
		}
		if a.FinishedAt.IsZero() || b.FinishedAt.IsZero() {
			return core.Invalidf("from_scan", "One of the scans has not ended yet.")
		}
		from, to = a.FinishedAt.Add(time.Millisecond), b.FinishedAt.Add(time.Millisecond)
		p.FromScan, p.ToScan = a.ID, b.ID
	}
	c.doc.Period = &frozen.Period{Kind: p.Kind, From: from.UTC(), To: to.UTC(), FromScan: p.FromScan, ToScan: p.ToScan}
	return nil
}

// periodBounds returns the first moment of a period and the first one after
// it. since is where the last run of a plan ended.
func periodBounds(p core.ReportPeriod, now, since time.Time, loc *time.Location) (from, to time.Time, err error) {
	end := now.Add(time.Millisecond) // what happened right now is inside
	local := now.In(loc)
	y, m, d := local.Date()
	switch p.Kind {
	case core.PeriodNone, core.PeriodScans:
		return time.Time{}, time.Time{}, nil
	case core.PeriodSinceLastRun:
		if !since.IsZero() && since.Before(now) {
			return since, end, nil
		}
		days := p.Days
		if days == 0 {
			days = 30
		}
		return now.AddDate(0, 0, -days), end, nil
	case core.PeriodDays:
		// The present day counts as one of them, so that a report of seven
		// days has seven days.
		return time.Date(y, m, d-p.Days+1, 0, 0, 0, 0, loc), end, nil
	case core.PeriodPreviousMonth:
		return time.Date(y, m-1, 1, 0, 0, 0, 0, loc), time.Date(y, m, 1, 0, 0, 0, 0, loc), nil
	case core.PeriodPreviousQuarter:
		first := (m-1)/3*3 + 1
		return time.Date(y, first-3, 1, 0, 0, 0, 0, loc), time.Date(y, first, 1, 0, 0, 0, 0, loc), nil
	case core.PeriodDates:
		if p.To.After(end) {
			p.To = end
		}
		return p.From, p.To, nil
	}
	return time.Time{}, time.Time{}, core.Invalidf("period", "There is no such period.")
}

// inside reports whether a machine belongs to the scope of the definition.
func (c *collector) inside(m core.Machine) bool {
	s := c.def.Scope
	if c.def.Type == core.ReportEvidence && !c.ofOwner(m.Owner) {
		return false // the pack of an owner has the machines of the owner
	}
	fold := func(list []string, x string) bool {
		return slices.ContainsFunc(list, func(y string) bool { return strings.EqualFold(x, y) })
	}
	return s.All() || slices.Contains(s.Machines, m.ID) || fold(s.Owners, m.Owner) || slices.ContainsFunc(m.Tags, func(t string) bool { return fold(s.Tags, t) })
}

func (c *collector) readMachines() error {
	read := func(f core.MachineFilter, keep func(core.Machine) bool) error {
		return each(c.ctx, func(p core.Page) (core.List[core.Machine], error) {
			return c.r.Machines(c.ctx, f, core.SortMachineName, core.Ascending, p)
		}, func(m core.Machine) error {
			if keep(m) && c.pickedMachine(m) {
				c.index[m.ID] = len(c.machines)
				c.machines = append(c.machines, m)
			}
			return nil
		})
	}
	if err := read(core.MachineFilter{}, c.inside); err != nil {
		return err
	}
	c.inScope = len(c.machines)
	if p := c.doc.Period; p != nil {
		if err := read(core.MachineFilter{Removed: true}, func(m core.Machine) bool { return c.inside(m) && !m.RemovedAt.Before(p.From) }); err != nil {
			return err
		}
	}
	for i, m := range c.machines {
		// Another entry of the audit log hides that the clock ran ahead, and a machine shows it
		// until its next scan. A report is read much later.
		if x := &c.doc.Clock; core.InFuture(m.LastScanAt, c.now) && (x.Jump || m.LastScanAt.After(x.Other)) {
			*x = core.ClockDoubt{Now: c.now, Other: m.LastScanAt}
		}
		x := frozen.Machine{
			ID: m.ID, Name: m.Name, Kind: m.Kind, Address: addressOf(m.Target), Tags: m.Tags, Owner: m.Owner, Importance: m.Importance, OS: m.OS,
			LastScan: m.LastScanAt, LastGood: m.LastGoodScanAt, Access: m.Access.Level, Unknown: m.Access.Unknown, Lost: m.Access.Lost, Since: m.Access.Since, AddedAt: m.CreatedAt, RemovedAt: m.RemovedAt,
			VersionState: m.VersionState, EndOfSupport: m.EndOfSupport, VersionGap: m.VersionText(), Restart: core.OldProgramsText(m.OldPrograms), Containers: m.Containers.Text(),
		}
		x.State, x.Reason = c.machineState(m)
		c.doc.MachineList = append(c.doc.MachineList, x)
		if slices.Contains(c.def.Scope.Machines, m.ID) && i < c.inScope {
			c.doc.Scope.Machines = append(c.doc.Scope.Machines, m.Name)
		}
	}
	return nil
}

// addressOf takes the account name out of a target: a report names no account
// of a machine.
func addressOf(target string) string {
	rest, ssh := core.CutSSH(target)
	if !ssh {
		return target
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	return strings.TrimSuffix(rest, ":22")
}

// noScanYet is the reason of a machine whose access nobody has tried, so nothing says that
// it is broken.
const noScanYet = "No scan was started yet."

// machineState says whether the report can speak about a machine, and why not.
// The text of an error stays out of reports: it can name an account.
func (c *collector) machineState(m core.Machine) (frozen.MachineState, string) {
	because := func() string {
		switch {
		case m.HostKey == core.HostKeyChanged:
			return "The host key changed. The login was refused."
		case m.HostKey == core.HostKeyWaiting:
			return "The host key waits for approval."
		case m.LastError != "" && m.Access.ErrorKind == core.ErrorHostKey:
			return "The machine showed another host key than the expected one."
		case m.LastError != "" && m.Access.ErrorKind != "":
			return core.ErrorKindLabel(m.Access.ErrorKind) + "."
		case m.LastError != "":
			return "The last scan failed."
		case m.Kind == core.AccessSSH && m.CredentialID == "":
			return "No key was chosen for the login yet."
		}
		return ""
	}
	switch {
	case !m.Enabled:
		return frozen.Off, "Switched off by a person."
	case m.LastGoodScanAt.IsZero():
		if why := because(); why != "" {
			return frozen.Never, why
		}
		return frozen.Never, noScanYet
	case m.LastError != "":
		return frozen.Failed, because()
	case core.InFuture(m.LastGoodScanAt, c.now):
		return frozen.Late, "The time of its last scan is still to come. The clock of the server was wrong, and nobody knows how old the scan is."
	case core.Outdated(m.LastGoodScanAt, c.now):
		return frozen.Late, "No scan was started for more than 8 days."
	}
	return frozen.Checked, ""
}

// selected reports whether a finding at a moment is open and passes the
// filters of the definition.
func (c *collector) selected(s snap) bool { return s.open && !s.accepted && c.passes(s) }

func (c *collector) passes(s snap) bool {
	d := &c.def
	return (len(d.Verdicts) == 0 || slices.Contains(d.Verdicts, s.verdict)) && (len(d.Priorities) == 0 || slices.Contains(d.Priorities, s.priority)) && (!d.KEVOnly || s.kev)
}

// add keeps a finding of the store. It returns nil when it is not about a
// machine or an owner of the report.
func (c *collector) add(f *core.Finding) *info {
	if x := c.findings[f.ID]; x != nil {
		return x
	}
	x := c.infoOf(f)
	if x != nil {
		c.findings[f.ID] = x
	}
	return x
}

func (c *collector) infoOf(f *core.Finding) *info {
	at, ok := c.index[f.Machine.ID]
	if !ok || !c.def.Type.Counted() && !c.ofOwner(f.Owner) || !c.picks.has(f) {
		return nil
	}
	x := &info{id: f.ID, detection: f.DetectionID, title: f.Title, machine: at, owner: f.Owner, pkg: f.Package, fix: f.Fix, fixed: f.FixedVersion, firstSeen: f.FirstSeenAt, openedAt: f.OpenedAt,
		closedAt: f.ClosedAt, reopened: f.Reopened, dueAt: f.DueAt, dueDays: f.DueDays, state: f.State, resolution: f.Resolution, acceptedSince: f.AcceptedSince, approved: f.ApprovedBy}
	s := f.Snapshot(c.now)
	x.now = snapOf(&s)
	return x
}

func (c *collector) readFindings() error {
	if c.picks != nil {
		return c.readPicked()
	}
	if !c.summed {
		// This count is quick, and reading 200,000 findings in vain is not.
		all, err := c.r.TotalFindings(c.ctx, c.openFilter(), 1<<30)
		if err != nil {
			return err
		}
		c.summed = all.N > c.maxFindings
	}
	if c.summed {
		if err := c.readSums(); err != nil {
			return err
		}
	}
	return c.eachOpen(func(f core.Finding) error {
		x := c.add(&f)
		if x == nil {
			return nil
		}
		if len(c.open) == c.maxFindings {
			return c.tooLarge("open findings")
		}
		x.full = &f
		c.open = append(c.open, x)
		return nil
	})
}

// eachOpen visits the open findings of the scope, those under an exception too.
// The store can narrow a scope of one kind; add looks at every finding again.
func (c *collector) eachOpen(visit func(f core.Finding) error) error {
	f := c.openFilter()
	f.WithoutVersion = c.summed
	return each(c.ctx, func(p core.Page) (core.List[core.Finding], error) {
		return c.r.Findings(c.ctx, f, core.SortFindingUrgency, core.Descending, p)
	}, visit)
}

// readSums reads the findings that a summed report does not list.
func (c *collector) readSums() (err error) {
	if c.fixed, err = c.r.FixedVersions(c.ctx); err != nil {
		return err
	}
	for i, m := range c.machines {
		if !m.RemovedAt.IsZero() {
			continue
		}
		list, err := c.r.VersionSums(c.ctx, m.ID)
		if err != nil {
			return err
		}
		for _, s := range list {
			if !c.ofOwner(s.Owner) {
				continue
			}
			c.sums = append(c.sums, &info{n: s.N, machine: i, owner: s.Owner, pkg: s.Fix.Package, fix: s.Fix, openedAt: s.OpenedAt, firstSeen: s.OpenedAt, dueAt: s.DueAt, dueDays: s.DueDays, state: core.FindingOpen, answer: s.Answer,
				approved: s.ApprovedBy, now: snap{open: true, verdict: core.ExposedByVersion, priority: s.Priority, installed: s.InstalledVersion}})
		}
	}
	return nil
}

func (c *collector) openFilter() core.FindingFilter {
	f := core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}}
	switch s := c.def.Scope; {
	case len(s.Machines) > 0 && len(s.Tags) == 0 && len(s.Owners) == 0:
		f.Machines = s.Machines
	case len(s.Tags) > 0 && len(s.Machines) == 0 && len(s.Owners) == 0:
		f.Tags = s.Tags
	}
	switch {
	case c.report.Owner != "":
		f.Owners = []string{c.report.Owner}
	case c.single():
		f.NoOwner = true
	}
	if c.def.Type == core.ReportBrief && c.content.attacks != nil {
		flaw, _ := c.content.attacks.Flaw(c.def.CVE)
		f.Detections = flaw.Detections
	}
	return f
}

// numbers counts machines and findings, and drops the machines that have
// nothing to do with the owner of the report.
func (c *collector) numbers() {
	if c.single() {
		c.keepMachines(c.report.Owner)
	}
	n := newCounter(c)
	for x := range c.allOpen() {
		n.add(x)
	}
	n.end()
	c.machineNumbers()
}

func (c *collector) machineNumbers() {
	n := &c.doc.Machines
	for i := range c.doc.MachineList[:c.inScope] {
		m := &c.doc.MachineList[i]
		n.InScope++
		switch m.State {
		case frozen.Checked:
			n.Checked++
			undecided := m.Kind == core.AccessWeb && m.VersionState.Open()
			if m.Access == core.AccessReduced || undecided || m.VersionState == core.VersionUnread {
				n.Reduced++
			}
			if undecided {
				n.Undecided++
			}
			if m.VersionState == core.VersionUnread {
				n.Unread++
			}
			if m.VersionGap != "" {
				n.VersionGaps++
			}
			if m.Restart != "" {
				n.Restart++
			}
			if m.Containers != "" {
				n.Containers++
			}
			if m.VersionState == core.VersionNone {
				n.NoVersionData++
			}
			if m.EndOfSupport != "" {
				n.Unsupported++
			}
		case frozen.Failed:
			n.Failed++
		case frozen.Late:
			n.Late++
		case frozen.Never:
			n.Never++
		case frozen.Off:
			n.Off++
		}
	}
	c.notChecked()
}

// counter counts open findings one by one.
type counter struct {
	c                 *collector
	f                 *frozen.FindingNumbers
	byVerdict         map[model.Verdict]*frozen.VerdictNumbers
	exposedOn, openOn map[int]bool
	approved          map[string]bool
	// used are the flaws that attackers use, usedOn what is known about each
	// machine that has one: 3 is exposed, 2 by version, 1 not known.
	used   map[string]bool
	usedOn map[int]int
}

func newCounter(c *collector) *counter {
	n := &counter{c: c, f: &c.doc.Findings, byVerdict: map[model.Verdict]*frozen.VerdictNumbers{}, exposedOn: map[int]bool{}, openOn: map[int]bool{}, approved: map[string]bool{}, used: map[string]bool{}, usedOn: map[int]int{}}
	for _, v := range core.ShownVerdicts() {
		n.f.ByVerdict = append(n.f.ByVerdict, frozen.VerdictNumbers{Verdict: v, Levels: make([]int, len(model.Levels()))})
	}
	for i := range n.f.ByVerdict {
		n.byVerdict[n.f.ByVerdict[i].Verdict] = &n.f.ByVerdict[i]
	}
	return n
}

func (n *counter) add(x *info) {
	c, f, s, w := n.c, n.f, x.now, x.weight()
	if !c.passes(s) {
		if !s.accepted {
			f.LeftOut += w
			if s.verdict == model.VerdictExposed {
				f.LeftOutExposed += w
			}
		}
		return
	}
	switch {
	case s.alarm:
		f.FalseAlarms += w
		return
	case s.accepted:
		f.Accepted += w
		return
	}
	f.Open += w
	if answer := x.answer; x.full != nil {
		f.Applies.Add(x.full.Answer(), w)
	} else {
		f.Applies.Add(answer, w)
	}
	c.doc.MachineList[x.machine].Open += w
	n.openOn[x.machine] = true
	if v := n.byVerdict[s.verdict]; v != nil {
		v.Total += w
		v.Levels[max(slices.Index(model.Levels(), s.priority), 0)] += w
	}
	late := !x.dueAt.IsZero() && !x.dueAt.After(c.now)
	if s.kev {
		f.KEV += w
		n.used[x.detection] = true
		n.usedOn[x.machine] = max(n.usedOn[x.machine], map[model.Verdict]int{model.VerdictExposed: 3, core.ExposedByVersion: 2}[s.verdict], 1)
	}
	if late {
		f.Overdue += w
	}
	switch s.verdict {
	case model.VerdictExposed:
		f.Exposed += w
		n.exposedOn[x.machine] = true
		if core.EndedSupport(x.detection) {
			f.Ended += w
		}
		if x.full != nil && (x.full.Unread || x.full.Applies != nil && x.full.Applies.Unread) {
			f.ExposedUnread += w
		}
		if s.kev {
			f.ExposedKEV += w
		}
		if late {
			f.OverdueExp += w
		}
	case core.ExposedByVersion:
		f.ByVersion += w
	}
	if c.doc.MachineList[x.machine].State != frozen.Checked {
		f.OldChecks += w
	}
	if x.n > 0 {
		f.Summed += w
	}
	switch {
	case x.n > 0 || x.full.Origin == core.OriginFeed:
		f.FromFeed += w
		if name := strings.TrimSpace(x.approved); name != "" {
			n.approved[name] = true
		}
	case !x.full.Reviewed:
		f.NotReviewed += w
	}
}

func (n *counter) end() {
	n.f.ExposedOn, n.f.OpenOn = len(n.exposedOn), len(n.openOn)
	n.f.UsedFlaws = len(n.used)
	for i, known := range n.usedOn {
		n.f.UsedLost += btoi(known >= 2 && n.c.doc.MachineList[i].State != frozen.Checked)
		n.f.UsedProven += btoi(known == 3)
		n.f.UsedOn += btoi(known >= 2)
		n.f.UsedMaybe += btoi(known == 1)
	}
	for name := range n.approved {
		n.f.BatchReviews = append(n.f.BatchReviews, name)
	}
	slices.Sort(n.f.BatchReviews)
}

// keepMachines drops the machines that are not of the owner and have no
// finding of the owner in the report. The positions change with it.
func (c *collector) keepMachines(owner string) {
	used := map[int]bool{}
	for _, x := range c.findings {
		used[x.machine] = true
	}
	for _, x := range c.sums {
		used[x.machine] = true
	}
	moved := map[int]int{}
	var machines []core.Machine
	list := []frozen.Machine{}
	inScope := 0
	for i, m := range c.machines {
		if !used[i] && !strings.EqualFold(m.Owner, owner) {
			delete(c.index, m.ID)
			continue
		}
		moved[i] = len(list)
		c.index[m.ID] = len(list)
		machines, list = append(machines, m), append(list, c.doc.MachineList[i])
		if i < c.inScope {
			inScope++
		}
	}
	for _, x := range c.findings {
		x.machine = moved[x.machine]
	}
	for _, x := range c.sums {
		x.machine = moved[x.machine]
	}
	c.machines, c.doc.MachineList, c.inScope = machines, list, inScope
}

// notChecked groups the machines that were not checked by the reason.
func (c *collector) notChecked() {
	by := map[string]*frozen.NotChecked{}
	for i, m := range c.doc.MachineList[:c.inScope] {
		if m.State == frozen.Checked || m.State == frozen.Off {
			continue
		}
		n := by[m.Reason]
		if n == nil {
			n = &frozen.NotChecked{Reason: m.Reason}
			by[m.Reason] = n
		}
		n.Machines = append(n.Machines, i)
		if !m.LastGood.IsZero() && (n.Oldest.IsZero() || m.LastGood.Before(n.Oldest)) {
			n.Oldest = m.LastGood
		}
	}
	for _, n := range by {
		c.doc.NotChecked = append(c.doc.NotChecked, *n)
	}
	slices.SortFunc(c.doc.NotChecked, func(a, b frozen.NotChecked) int {
		return cmp.Or(cmp.Compare(len(b.Machines), len(a.Machines)), cmp.Compare(a.Reason, b.Reason))
	})
}

func (c *collector) contentNumbers() {
	info := c.content.status.Info
	x := &c.doc.Content
	x.Known, x.Version, x.GeneratedAt, x.Stale, x.Loaded, x.Skipped = c.content.status.Active, info.ContentVersion, info.GeneratedAt, info.Stale, info.DetectionsLoaded, len(info.DetectionsSkipped)
	if c.content.attacks != nil {
		_, x.AttacksMissing = c.content.attacks.AttackSources()
	} else if !x.Known {
		x.AttacksMissing = model.AttackNoData
	}
	versions := map[int64]bool{}
	var delays []float64
	for i, m := range c.machines {
		if m.CreatedAt.Before(c.doc.FirstScanAt) || c.doc.FirstScanAt.IsZero() {
			c.doc.FirstScanAt = m.CreatedAt
		}
		var before time.Time
		for _, a := range c.attempts[m.ID] {
			if !a.ok {
				continue
			}
			if !before.IsZero() {
				delays = append(delays, a.at.Sub(before).Hours()/24)
			}
			before = a.at
		}
		if last := lastGood(c.attempts[m.ID], c.now); last != nil && i < c.inScope && m.Enabled {
			versions[last.content] = true
			c.doc.Strict = c.doc.Strict || last.strict
			c.doc.MachineList[i].Checks = &frozen.Checks{Evaluated: last.evaluated, Failed: last.failed, NotRun: last.notRun}
		}
	}
	for v := range versions {
		x.ScanVersions = append(x.ScanVersions, v)
	}
	slices.SortFunc(x.ScanVersions, func(a, b int64) int { return cmp.Compare(b, a) })
	c.doc.ScanDelay = median(delays)
}

// groups counts by owner, or by tag when no machine has an owner.
func (c *collector) groups() {
	list := c.doc.MachineList[:c.inScope]
	g := &frozen.Groups{By: "owner"}
	if !slices.ContainsFunc(list, func(m frozen.Machine) bool { return m.Owner != "" }) {
		g.By = "tag"
	}
	type machineNumbers struct{ exposed, byVersion, late int }
	numbers := make([]machineNumbers, len(c.doc.MachineList))
	for x := range c.allOpen() {
		if !c.selected(x.now) {
			continue
		}
		switch x.now.verdict {
		case model.VerdictExposed:
			numbers[x.machine].exposed++
		case core.ExposedByVersion:
			numbers[x.machine].byVersion++
		}
		if !x.dueAt.IsZero() && !x.dueAt.After(c.now) {
			numbers[x.machine].late += x.weight()
		}
	}
	rows := map[string]*frozen.Group{}
	for i, m := range list {
		names := []string{m.Owner}
		if g.By == "tag" {
			if names = m.Tags; len(names) == 0 {
				names = []string{""}
			}
		}
		for _, name := range names {
			key := strings.ToLower(name)
			r := rows[key]
			if r == nil {
				r = &frozen.Group{Name: name}
				rows[key] = r
			}
			r.Machines++
			switch {
			case m.State == frozen.Off:
				r.Off++
			case m.State != frozen.Checked:
				r.NotChecked++
			case numbers[i].exposed > 0:
				r.Exposed++
			case numbers[i].byVersion > 0:
				r.ByVersion++
			case m.Open > 0:
				r.Open++
			default:
				r.Nothing++
			}
			r.ExposedFindings += numbers[i].exposed
			r.Late += numbers[i].late
		}
	}
	for _, r := range rows {
		g.Rows = append(g.Rows, *r)
	}
	slices.SortFunc(g.Rows, func(a, b frozen.Group) int {
		if (a.Name == "") != (b.Name == "") {
			return cmp.Compare(b.Name, a.Name) // without one comes last
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	c.doc.Groups = g
}

// asks finds what the report asks somebody to decide, by three fixed rules. A
// rule without a case asks for nothing.
func (c *collector) asks() {
	type numbers struct {
		name                       string
		machines, notChecked, late int
		why                        map[frozen.MachineState]int
		used, exposed              map[int]bool
		since                      time.Time
	}
	owners := map[string]*numbers{}
	of := func(name string) *numbers {
		key := strings.ToLower(name)
		if owners[key] == nil {
			owners[key] = &numbers{name: name, used: map[int]bool{}, exposed: map[int]bool{}, why: map[frozen.MachineState]int{}}
		}
		return owners[key]
	}
	list := c.doc.MachineList[:c.inScope]
	for _, m := range list {
		o := of(m.Owner)
		o.machines++
		if m.State != frozen.Checked && m.State != frozen.Off {
			o.notChecked++
			why := m.State
			if why == frozen.Never && m.Reason != noScanYet {
				why = frozen.Failed
			}
			o.why[why]++
		}
	}
	for x := range c.allOpen() {
		if !c.selected(x.now) || x.now.verdict != model.VerdictExposed {
			continue
		}
		o := of(c.doc.MachineList[x.machine].Owner)
		o.exposed[x.machine] = true
		if x.now.kev {
			o.used[x.machine] = true
		}
		if !x.dueAt.IsZero() && !x.dueAt.After(c.now) {
			o.late += x.weight()
		}
		if o.since.IsZero() || x.firstSeen.Before(o.since) {
			o.since = x.firstSeen
		}
	}
	names := slices.Sorted(maps.Keys(owners)) // the first one wins when two are equal
	most := func(than func(a, b *numbers) int) *numbers {
		var best *numbers
		for _, k := range names {
			if o := owners[k]; k != "" && (best == nil || than(o, best) > 0) {
				best = o
			}
		}
		return best
	}
	if o := owners[""]; o != nil && len(o.exposed) > 0 {
		c.doc.Asks = append(c.doc.Asks, frozen.Ask{Kind: frozen.AskOwner, Machines: len(o.exposed), Of: o.machines, Since: o.since})
	}
	if o := most(func(a, b *numbers) int { return cmp.Or(len(a.used)-len(b.used), a.late-b.late) }); o != nil && len(o.used)+o.late > 0 {
		c.doc.Asks = append(c.doc.Asks, frozen.Ask{Kind: frozen.AskDate, Owner: o.name, Machines: len(o.used), Of: o.machines, Late: o.late})
	}
	if o := most(func(a, b *numbers) int { return a.notChecked - b.notChecked }); o != nil && o.notChecked > 0 {
		c.doc.Asks = append(c.doc.Asks, frozen.Ask{Kind: frozen.AskAccess, Owner: o.name, Machines: o.notChecked, Of: o.machines, Why: worst(o.why)})
	}
}

// worst is the state that most machines have, and the one that asks for a repair when two
// are equal.
func worst(n map[frozen.MachineState]int) (best frozen.MachineState) {
	for _, s := range []frozen.MachineState{frozen.Failed, frozen.Never, frozen.Late} {
		if n[s] > n[best] {
			best = s
		}
	}
	return best
}

func btoi(x bool) int {
	if x {
		return 1
	}
	return 0
}

// findingList puts the open findings into the document.
func (c *collector) findingList() {
	for _, x := range c.open {
		if !c.passes(x.now) {
			continue
		}
		f := x.full
		c.doc.FindingList = append(c.doc.FindingList, frozen.Finding{
			ID: f.ID, Machine: x.machine, Owner: f.Owner, Detection: f.DetectionID, Title: f.Title, Verdict: f.Shown(), Basis: f.Basis, Severity: f.Severity, Priority: f.Priority, KEV: f.KEV,
			State: f.StatusAt(c.now), Origin: f.Origin, Approved: f.ApprovedBy, Reviewed: f.Reviewed, Tier: f.Tier, Package: f.Package, Installed: f.InstalledVersion, Fixed: f.FixedVersion, Fix: f.Fix,
			FirstSeen: f.FirstSeenAt, OpenedAt: f.OpenedAt, LastSeen: f.LastSeenAt, DueAt: f.DueAt, DueRule: f.DueRule, Until: untilOf(f, c.now), Reopened: f.Reopened, Work: f.Work.State, LastScan: f.LastScanID,
			NotRun: notRun(f),
		})
	}
}

func untilOf(f *core.Finding, now time.Time) time.Time {
	if f.Accepted(now) {
		return f.AcceptedUntil
	}
	return time.Time{}
}

func notRun(f *core.Finding) string {
	switch {
	case !f.NotChecked:
		return ""
	case f.NotCheckedReason == "":
		return "The last scan could not check it."
	}
	return core.Visible(f.NotCheckedReason, 300)
}

func median(values []float64) float64 { return percentile(values, 50) }

// frozenBrand is a brand as a document keeps it.
func frozenBrand(b core.Brand, logo []byte) frozen.Brand {
	return frozen.Brand{Name: b.Name, PreparedFor: b.PreparedFor, PreparedBy: b.PreparedBy, Contact: b.Contact, Footer: b.Footer, Accent: b.Accent, HideProduct: b.HideProduct, LogoType: b.LogoType, Logo: logo}
}
