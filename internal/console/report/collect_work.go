package report

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// The data of the reports that count things to fix (core.ReportKinds). Every number comes
// from the service of the area Vulnerabilities, so a page and a report say the same.

// contentOfReport is what that service asks the content.
type contentOfReport struct{ contentState }

func (c contentOfReport) ActiveDetection(id string) *model.Detection {
	if c.detail == nil || id == "" {
		return nil
	}
	return c.detail(id)
}

func (c contentOfReport) Automatic(id string) bool { return c.automatic != nil && c.automatic(id) }

func (c contentOfReport) AttackSources() ([]model.AttackSource, string) {
	if c.attacks == nil {
		return nil, model.AttackNoData
	}
	return c.attacks.AttackSources()
}

// things is the service on the snapshot of the report.
func (c *collector) things() *core.VulnService {
	return core.NewVulnService(nil, nil, contentOfReport{c.content}, nil, nil, nil, func() time.Time { return c.now })
}

// wholeEstate reports whether the report is about every machine.
func (c *collector) wholeEstate() bool { return c.def.Scope.All() && !c.single() }

// machinesAsked are the ids for a question, nil when the report is about every machine.
func (c *collector) machinesAsked() []string {
	if c.wholeEstate() {
		return nil
	}
	out := []string{}
	for _, m := range c.doc.MachineList[:c.inScope] {
		out = append(out, m.ID)
	}
	return out
}

// work collects what the contents of the report need, and nothing else.
func (c *collector) work() (err error) {
	// A machine that was removed is not in these reports, and one report of several for the
	// owners is about the machines of its owner.
	var machines []core.Machine
	list := []frozen.Machine{}
	for i, m := range c.doc.MachineList[:c.inScope] {
		if c.ofOwner(m.Owner) {
			c.index[m.ID] = len(list)
			machines, list = append(machines, c.machines[i]), append(list, m)
		} else {
			delete(c.index, m.ID)
		}
	}
	c.machines, c.doc.MachineList, c.inScope = machines, list, len(list)
	c.machineNumbers()
	info := c.content.status.Info
	x := &c.doc.Content
	x.Known, x.Version, x.GeneratedAt, x.Stale, x.Loaded, x.Skipped = c.content.status.Active, info.ContentVersion, info.GeneratedAt, info.Stale, info.DetectionsLoaded, len(info.DetectionsSkipped)
	_, x.AttacksMissing = contentOfReport{c.content}.AttackSources()
	for _, f := range c.content.status.Feeds {
		x.Feeds++
		for _, name := range f.ApprovedBy {
			if name != "" && !slices.Contains(x.ApprovedBy, name) {
				x.ApprovedBy = append(x.ApprovedBy, name)
			}
		}
	}
	slices.Sort(x.ApprovedBy)
	c.doc.Findings.ByVerdict = []frozen.VerdictNumbers{}

	w := &frozen.Work{Severities: c.def.Severities, Answers: c.def.Answers, Attacked: c.def.KEVOnly, Late: c.def.LateOnly, Kinds: c.def.Kinds, Machines: []frozen.WorkMachine{}}
	c.doc.Work = w
	if err := c.workMachines(w); err != nil {
		return err
	}
	if c.def.Type == core.ReportFlaw {
		return c.brief()
	}
	if c.def.Person != "" {
		if w.Person, err = c.personName(c.def.Person); err != nil {
			return err
		}
	}
	s, asked := c.things(), c.machinesAsked()
	q := core.VulnReportQuery{Machines: asked, Severities: w.Severities, Answers: w.Answers, Attacked: w.Attacked, Late: w.Late, Kinds: w.Kinds, Who: c.def.Person, Key: c.def.Vulnerability, Most: c.quick, MostWaits: c.quick}
	q.Steps = c.has(core.PartSteps)
	q.Why = c.has(core.PartOpen) || c.has(core.PartTasks) || c.has(core.PartWaiting)
	q.Places = c.has(core.PartOpen) || c.has(core.PartTasks) || c.has(core.PartWaiting)
	if c.def.Type == core.ReportLists && c.quick == showLists {
		q.Places = false // pages name the first ones, and every row has these
	}
	if c.def.Type == core.ReportManagement {
		q.Most, q.Why, q.Places = mostFirst, true, false
	}
	if c.def.Type == core.ReportMachine {
		q.Places = false
	}
	if !c.has(core.PartWaiting) && c.def.Type != core.ReportThing {
		q.MostWaits = 1 // their number is enough
	}
	if w.Cut > 0 && c.quick == showLists && c.has(core.PartMachines) {
		q.MostWaits = 1 // they stand behind the list of the machines, on none of the pages that a preview shows
	}
	if c.def.Type == core.ReportThing {
		q.Most, q.MostWaits, q.Steps, q.Why, q.Places = 0, 0, true, true, true
	}
	got, err := s.Report(c.ctx, c.r, q)
	if err != nil {
		return err
	}
	w.Numbers, w.ByAnswer, w.Rows, w.Total, w.WaitsTotal, w.WaitsFor, w.People, w.Free, w.Ended = got.Numbers, got.Answers, got.Rows, got.Total, got.WaitsTotal, got.WaitsFor, got.People, got.Free, got.Ended
	w.WaitsAttacked, w.ByAnswerUnread = got.WaitsAttacked, got.AnswersUnread
	policy, err := c.r.TargetPolicy(c.ctx)
	if err != nil && core.AsError(err).Code != core.CodeNotFound {
		return err
	}
	w.NoDates = (err != nil || policy.Off) && got.Dated == 0 // dates of before the rule was switched off still count
	if got.First != nil {
		w.LatestTitle, w.LatestDue = got.First.Title, got.First.DueAt
	}
	if c.has(core.PartWaiting) || c.def.Type == core.ReportThing {
		w.Waits = got.Waits
	}
	w.Short = c.quick > 0 && (c.def.Type != core.ReportManagement && len(got.Rows) < got.Total || len(w.Waits) > 0 && len(w.Waits) < got.WaitsTotal)
	if c.has(core.PartTrend) && c.wholeEstate() && !w.Filtered() {
		if len(c.pastWeeks) > 0 { // the last point is now, and has the numbers of the report
			w.Weeks = append(slices.Clone(c.pastWeeks), core.VulnWeek{Day: core.DayOf(c.now), Severities: w.Numbers.Severities})
		}
	}
	for _, part := range []struct {
		need bool
		read func(*frozen.Work, *core.VulnService, []string) error
	}{
		{c.def.Type == core.ReportThing, c.workThing},
		{c.has(core.PartFixed) || c.def.Type == core.ReportProof, c.workFixed},
		{c.has(core.PartBack), c.workBack},
		{c.has(core.PartDates), func(w *frozen.Work, s *core.VulnService, _ []string) error { return c.workDates(w, s, q, got.LateAt) }},
		{c.has(core.PartAccepted) || c.has(core.PartDecide), c.workDecided},
		{c.has(core.PartDecide), func(w *frozen.Work, _ *core.VulnService, _ []string) error { return c.workAsked(w, got.Keys) }},
		{c.has(core.PartCVEs), c.workCVEs},
		{c.has(core.PartSoftware) || c.has(core.PartServices), c.workSoftware},
		{c.has(core.PartScans), c.workScans},
		{c.has(core.PartChecks), c.workChecks},
	} {
		if part.need {
			if err := part.read(w, s, asked); err != nil {
				return err
			}
		}
	}
	return nil
}

// mostFirst is how many rows "Fix these first" has.
const mostFirst = 5

// workMachines says what a scan knows about each machine.
func (c *collector) workMachines(w *frozen.Work) error {
	states, err := c.r.MachineStates(c.ctx)
	if err != nil {
		return err
	}
	most := showMachines
	if c.has(core.PartOpen) || c.has(core.PartCVEs) {
		most = showAfter
	}
	if c.quick > 0 && len(c.doc.MachineList) > most {
		w.Cut = most
	}
	on := map[string]core.MachineVulns{}
	if asked := c.machinesAsked(); (asked == nil || len(asked) > 0) && (c.has(core.PartRisk) || c.has(core.PartMachines) && c.def.Type == core.ReportLists || c.def.Type == core.ReportMachine) {
		if w.Cut > 0 && !c.has(core.PartRisk) && asked == nil { // in their order
			for _, m := range c.doc.MachineList[:w.Cut] {
				asked = append(asked, m.ID)
			}
		}
		if on, err = core.VulnsOnMachines(c.ctx, c.r, asked); err != nil {
			return err
		}
	}
	byID := map[string]core.MachineState{}
	for _, s := range states {
		byID[s.Machine.ID] = s
	}
	for i, m := range c.doc.MachineList {
		x := frozen.WorkMachine{Machine: i, MachineVulns: on[m.ID], State: frozen.WorkPaused}
		if s, ok := byID[m.ID]; ok {
			switch {
			case s.Failed():
				x.State, x.Trouble = frozen.WorkNotScanned, s.Trouble
				w.NotScanned++
			case s.Versions.Blind():
				x.State = frozen.WorkNotCompared
				w.NotCompared++
			default:
				x.State = frozen.WorkScanned
				w.Scanned++
			}
		} else {
			w.Paused++
		}
		if m.LastScan.After(w.LastScanAt) {
			w.LastScanAt = m.LastScan
		}
		if m.Containers != "" && x.State != frozen.WorkNotScanned {
			w.Containers++
		}
		w.Machines = append(w.Machines, x)
	}
	return nil
}

func (c *collector) personName(id string) (string, error) {
	if id == core.VulnNobody {
		return "Nobody", nil
	}
	gone := func(err error) bool { return core.AsError(err) != nil && core.AsError(err).Code == core.CodeNotFound }
	u, err := c.r.User(c.ctx, id)
	if err == nil {
		ref := u.Ref()
		return core.Assignee{User: &ref}.Label(), nil
	}
	if !gone(err) {
		return "", err
	}
	t, err := c.r.Team(c.ctx, id)
	if gone(err) {
		return "", core.Invalidf("person", "This person or team does not exist, or no longer.")
	}
	return t.Name, err
}

func (c *collector) workThing(w *frozen.Work, s *core.VulnService, asked []string) error {
	rows := append(slices.Clone(w.Rows), w.Waits...)
	if len(rows) == 0 {
		return nil // everything is fixed by now, and the report says so
	}
	most := 0
	if most = 500; c.quick > 0 {
		most = 10
	}
	hosts, setting, err := s.HostsFor(c.ctx, c.r, c.def.Vulnerability, asked, most)
	w.Thing = &frozen.WorkThing{Row: rows[0], Hosts: hosts, Setting: setting}
	return err
}

func (c *collector) workFixed(w *frozen.Work, s *core.VulnService, asked []string) (err error) {
	from, to := c.now.AddDate(0, 0, -core.VulnFixedDays), c.now.Add(time.Millisecond)
	if p := c.doc.Period; p != nil {
		from, to = p.From, p.To
	}
	if w.Fixed, err = s.Proven(c.ctx, c.r, asked, from, to); err == nil {
		w.FirstScan, err = c.r.FirstScanDay(c.ctx)
	}
	return err
}

// workBack lists what came back in the period, once for each machine.
func (c *collector) workBack(w *frozen.Work, _ *core.VulnService, _ []string) error {
	p := c.doc.Period
	if p == nil {
		return nil
	}
	type place struct {
		fix     core.Fix
		machine string
	}
	at := map[place]int{}
	list, err := c.r.CameBack(c.ctx, p.From, p.To)
	if err != nil {
		return err
	}
	slices.SortStableFunc(list, func(a, b core.CameBack) int { return b.At.Compare(a.At) })
	for _, f := range list {
		if _, here := c.index[f.Machine.ID]; !here {
			continue
		}
		fix := f.Fix.Thing()
		i, known := at[place{fix, f.Machine.ID}]
		if !known {
			i = len(w.Back)
			at[place{fix, f.Machine.ID}] = i
			title := core.ProgramName(fix.Package)
			if fix.Kind == core.FixSetting || fix.Package == "" {
				title = core.Visible(strings.TrimSuffix(f.Title, "."), 160)
			}
			w.Back = append(w.Back, frozen.WorkBack{Title: cmp.Or(title, f.Detection), Machine: f.Machine.Name, At: f.At})
		}
		x := &w.Back[i]
		x.CVEs++
		x.Open = x.Open || f.Open
	}
	return nil
}

// workDates counts the due dates of the last quarters, as far back as somebody has looked.
func (c *collector) workDates(w *frozen.Work, s *core.VulnService, q core.VulnReportQuery, late map[core.Fix]time.Time) error {
	first, err := c.r.FirstScanDay(c.ctx)
	if err != nil {
		return err
	}
	quarters := core.LastQuarters(c.now, core.ReportQuarters)
	for i, q := range quarters {
		if i > 0 && (first == "" || !first.Time().Before(q.End)) {
			quarters = quarters[:i]
			break
		}
	}
	kept, err := s.Kept(c.ctx, c.r, q, late, quarters)
	if err != nil {
		return err
	}
	for i, q := range quarters {
		x := frozen.WorkQuarter{Name: q.Name, From: q.From, To: q.End, Met: kept[i].Met, Missed: kept[i].Missed, Passed: kept[i].Passed}
		w.NoDates = w.NoDates && x.Dates() == 0
		w.Quarters = append(w.Quarters, x)
	}
	return nil
}

func (c *collector) workDecided(w *frozen.Work, s *core.VulnService, asked []string) (err error) {
	w.Decided, err = s.Decided(c.ctx, c.r, asked)
	return err
}

// workAsked lists the open questions whether a risk can be accepted. They are about a thing on
// all of its machines. A report about some machines or with a filter has those of its own
// things, and of all of them: a row that the report leaves out because its list is short can
// have a question too.
func (c *collector) workAsked(w *frozen.Work, own map[string]bool) error {
	list, err := c.r.Requests(c.ctx, time.Time{})
	if err != nil {
		return err
	}
	for _, x := range list {
		if x.Kind != core.RequestAccept || !x.AnsweredAt.IsZero() {
			continue
		}
		name, key := x.About, x.FixKey
		if fix, err := core.ParseFixKey(x.FixKey); err == nil {
			if key = fix.Thing().Key(); fix.Package != "" {
				name = core.ProgramName(fix.Package)
			}
		}
		if (!c.wholeEstate() || w.Filtered()) && !own[key] {
			continue
		}
		w.Asked = append(w.Asked, frozen.WorkAsked{About: name, By: x.By.Public(), At: x.At, Until: x.Until, Text: x.Text})
	}
	return nil
}

// workCVEs lists the CVEs of every row. A kernel has more than a thousand.
func (c *collector) workCVEs(w *frozen.Work, s *core.VulnService, asked []string) error {
	why := 0
	if c.def.Type == core.ReportThing {
		if why = 300; c.quick > 0 {
			why = 20
		}
	}
	for i, x := range append(slices.Clone(w.Rows), w.Waits...) {
		flaws, err := s.FlawsFor(c.ctx, c.r, x.Key, asked, why)
		if err != nil {
			return err
		}
		for _, f := range flaws {
			if c.quick > 0 && len(w.CVEs) >= c.quick {
				w.Short = true
				return nil
			}
			w.CVEs = append(w.CVEs, frozen.WorkCVE{Thing: x.Title, VulnFlaw: f, Waits: i >= len(w.Rows)})
		}
		if len(w.CVEs) > c.maxFindings {
			return c.tooLarge("CVEs")
		}
	}
	return nil
}

// workScans lists the scans, the newest first. A report about some machines has those in which
// one of them was.
func (c *collector) workScans(w *frozen.Work, _ *core.VulnService, asked []string) error {
	about := asked
	if asked == nil {
		about = []string{""} // all of them at once
	}
	known := map[string]bool{}
	var list []core.Scan
	for _, id := range about {
		n := 0
		err := each(c.ctx, func(p core.Page) (core.List[core.Scan], error) {
			if c.quick > 0 {
				p.Limit = c.quick
			}
			return c.r.Scans(c.ctx, core.ScanFilter{Kind: core.KindScan, MachineID: id}, p)
		}, func(x core.Scan) error {
			if !known[x.ID] {
				known[x.ID] = true
				list = append(list, x)
			}
			if n++; c.quick > 0 && n >= c.quick {
				w.Short = true
				return errStop
			}
			return nil
		})
		if err != nil && err != errStop {
			return err
		}
	}
	slices.SortStableFunc(list, func(a, b core.Scan) int { return b.CreatedAt.Compare(a.CreatedAt) })
	for _, x := range list {
		w.Scans = append(w.Scans, frozen.WorkScan{Start: x.StartedAt, End: x.FinishedAt, State: x.State, By: x.RequestedBy.Public(), Machines: x.Machines, NotScanned: x.MachinesFailed + x.MachinesSkipped, Opened: x.Opened, Closed: x.Closed, Content: x.ContentVersion})
	}
	return nil
}

func (c *collector) workChecks(w *frozen.Work, _ *core.VulnService, _ []string) error {
	for _, d := range c.content.rows {
		x := frozen.WorkCheck{ID: d.ID, Title: d.Title, Severity: d.Severity, Attacked: d.KEV || d.Attacks == core.AttackUsed, Software: d.Packages, Systems: d.Platforms, Settings: d.Conditions || d.Mitigations > 0, Machines: d.OpenFindings, Approved: slices.Clone(d.ReviewedBy)}
		if d.Automatic {
			x.Title = model.TitleUnread(x.Title)
		}
		if d.ApprovedBy != "" && !slices.Contains(x.Approved, d.ApprovedBy) {
			x.Approved = append(x.Approved, d.ApprovedBy)
		}
		w.Checks = append(w.Checks, x)
	}
	return nil
}

func (c *collector) workSoftware(w *frozen.Work, _ *core.VulnService, _ []string) error {
	if len(c.doc.MachineList) != 1 {
		return nil
	}
	seen, err := c.r.ContentsOfMachine(c.ctx, c.doc.MachineList[0].ID)
	if err != nil {
		return err
	}
	out := &frozen.WorkSoftware{Packages: []frozen.WorkPackage{}, Programs: []frozen.WorkProgram{}, Ports: []frozen.WorkPort{}}
	w.Software = out
	if seen == nil || !seen.Measured || seen.Inventory == nil {
		return nil
	}
	inv := seen.Inventory
	if out.Known, out.PortsRead = true, inv.PortsRead(); !inv.Complete {
		out.Holes = inv.NotKnown
	}
	for _, p := range inv.Packages {
		x := frozen.WorkPackage{Name: p.Name, Version: p.Version, Source: p.Source}
		if p.InUse != "" {
			x.Use = (&model.Use{State: model.UseNow, How: p.InUse}).Words()
		}
		out.Packages = append(out.Packages, x)
	}
	for _, p := range inv.Programs {
		if p.Processes > 0 {
			out.Programs = append(out.Programs, frozen.WorkProgram{Name: p.Name, Package: p.Package, Version: p.Version, Service: p.Unit, Old: p.Old, OldFile: p.OldFile, Gone: p.Gone, ByName: p.ByName, NoPackage: p.NoPackage})
		}
	}
	for _, p := range core.PortRows(c.machines[0], inv) {
		x := frozen.WorkPort{Port: p.Port, Proto: p.Proto, Reach: p.Words(), Unless: p.Unless(), Who: p.Reach, Likely: p.Likely, NoProgram: p.NoProgram, Addresses: []string{}}
		if p.Program != nil {
			x.Program, x.Package, x.Version, x.OldFile = p.Program.Name, p.Program.Package, p.Program.Version, p.Program.OldFile && !p.Program.Gone
		}
		for _, on := range p.On {
			x.Addresses = append(x.Addresses, on.Address)
		}
		out.Ports = append(out.Ports, x)
	}
	return nil
}

// weeksOf reads the trend before the snapshot of a report: the service of the console keeps
// the past, and a second reading of the whole history would take long.
func (s *Service) weeksOf(ctx context.Context, def core.ReportDefinition) ([]core.VulnWeek, error) {
	if s.vulns == nil || !def.Type.Counted() || !def.Scope.All() || def.PerOwner {
		return nil, nil
	}
	parts := sectionsOf(def)
	if !slices.Contains(parts, core.PartTrend) {
		return nil, nil
	}
	return s.vulns.Weeks(ctx)
}
