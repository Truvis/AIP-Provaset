package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// picks are the findings, machines, CVEs and updates that somebody chose for a
// custom report.
type picks struct {
	findings, machines, detections, updates map[string]bool
	// on are the machines of the picked findings.
	on map[string]bool
	// wide is true when a CVE or an update was picked. Every machine of the
	// scope then belongs to the report, because each one could have it.
	wide bool
	// scope are the ids of all machines of the scope, picked or not.
	scope []string
}

func setOf(list []string) map[string]bool {
	out := make(map[string]bool, len(list))
	for _, x := range list {
		out[x] = true
	}
	return out
}

// has reports whether a finding was picked. Without picks every finding is.
func (p *picks) has(f *core.Finding) bool {
	return p == nil || p.findings[f.ID] || p.machines[f.Machine.ID] || p.detections[f.DetectionID] || len(p.updates) > 0 && p.updates[f.Fix.Key()]
}

// readPicks looks up what was picked. What does not exist any more is counted
// and left out.
func (c *collector) readPicks() error {
	in := c.def.Picks
	if !in.Any() {
		return nil
	}
	detections := slices.Clone(in.Detections)
	for i, d := range detections {
		if len(d) > 4 && strings.EqualFold(d[:4], "CVE-") {
			detections[i] = strings.ToUpper(d)
		}
	}
	c.picks = &picks{findings: setOf(in.Findings), machines: setOf(in.Machines), detections: setOf(detections), updates: setOf(in.Updates), on: map[string]bool{}, wide: len(in.Detections)+len(in.Updates) > 0}
	said := &frozen.Picked{Findings: len(in.Findings), Machines: len(in.Machines), Detections: detections}
	c.doc.Scope.Picked = said
	for _, key := range in.Updates {
		fix, err := core.ParseFixKey(key)
		if err != nil {
			return core.Invalidf("picks.updates", "One of the updates cannot be read.")
		}
		name := fix.Package
		if name == "" {
			name = "no package"
		}
		said.Updates = append(said.Updates, strings.TrimSpace(name+" "+fix.Distro+" "+fix.Release))
	}
	for _, id := range in.Findings {
		f, err := c.r.Finding(c.ctx, id)
		if core.AsError(err) != nil && core.AsError(err).Code == core.CodeNotFound {
			said.Gone++
			continue
		}
		if err != nil {
			return err
		}
		c.picks.on[f.Machine.ID] = true
	}
	return nil
}

// pickedMachine reports whether a machine of the scope belongs to the report.
func (c *collector) pickedMachine(m core.Machine) bool {
	if c.picks == nil {
		return true
	}
	if !m.Removed() {
		c.picks.scope = append(c.picks.scope, m.ID)
	}
	if c.picks.wide || c.picks.machines[m.ID] || c.picks.on[m.ID] {
		return true
	}
	if !m.Removed() {
		c.doc.Machines.NotPicked++
	}
	return false
}

// readPicked reads the open findings that were picked, and counts the others of
// the scope.
func (c *collector) readPicked() error {
	for id := range c.picks.machines {
		if _, ok := c.index[id]; !ok {
			c.doc.Scope.Picked.Gone++
		}
	}
	base := c.openFilter()
	base.Machines, base.Tags = nil, nil // the index has the machines of the scope
	read := func(f core.FindingFilter) error {
		return each(c.ctx, func(p core.Page) (core.List[core.Finding], error) {
			return c.r.Findings(c.ctx, f, core.SortFindingUrgency, core.Descending, p)
		}, func(f core.Finding) error {
			if x := c.findings[f.ID]; x != nil {
				return nil // picked twice, as a finding and with its machine
			}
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
	var on []string
	for id := range c.picks.machines {
		if _, ok := c.index[id]; ok {
			on = append(on, id)
		}
	}
	slices.Sort(on)
	if len(on) > 0 {
		f := base
		f.Machines = on
		if err := read(f); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(keysOf(c.picks.detections)) {
		f := base
		f.DetectionID = id
		if err := read(f); err != nil {
			return err
		}
	}
	for _, key := range slices.Sorted(keysOf(c.picks.updates)) {
		f := base
		f.FixKey = key
		if err := read(f); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(keysOf(c.picks.findings)) {
		f, err := c.r.Finding(c.ctx, id)
		if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
			continue
		} else if err != nil {
			return err
		}
		_, here := c.index[f.Machine.ID]
		switch {
		case !here:
			c.doc.Scope.Picked.Gone++
			continue
		case f.State != core.FindingOpen:
			c.doc.Scope.Picked.Closed++
			continue
		case c.findings[id] != nil:
			continue
		}
		if x := c.add(&f); x != nil {
			x.full = &f
			c.open = append(c.open, x)
		}
	}
	name := func(x *info) string { return strings.ToLower(c.machines[x.machine].Name) }
	slices.SortFunc(c.open, func(a, b *info) int {
		return cmp.Or(cmp.Compare(core.Urgency(b.now.verdict, b.now.priority, b.now.kev, b.read()), core.Urgency(a.now.verdict, a.now.priority, a.now.kev, a.read())), strings.Compare(name(a), name(b)), strings.Compare(a.detection, b.detection))
	})
	// How much of the scope this is not.
	picked, pickedExposed := 0, 0
	for _, x := range c.open {
		if x.now.open && !x.now.accepted {
			picked++
			if x.now.verdict == model.VerdictExposed {
				pickedExposed++
			}
		}
	}
	rest := core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Owners: base.Owners}
	if !c.def.Scope.All() {
		if rest.Machines = c.picks.scope; len(rest.Machines) == 0 {
			return nil
		}
	}
	all, err := c.r.TotalFindings(c.ctx, rest, 1<<30)
	if err != nil {
		return err
	}
	rest.Verdicts = core.ExposedVerdicts()
	exposed, err := c.r.TotalFindings(c.ctx, rest, 1<<30)
	if err != nil {
		return err
	}
	c.doc.Findings.NotPicked, c.doc.Findings.NotPickedExposed = max(all.N-picked, 0), max(exposed.N-pickedExposed, 0)
	return nil
}

func keysOf(m map[string]bool) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// custom collects what the parts of a custom report need, and nothing else.
func (c *collector) custom() (err error) {
	needs := func(keys ...string) bool {
		return slices.ContainsFunc(c.def.Items, func(x core.ReportItem) bool {
			return slices.ContainsFunc(keys, func(k string) bool {
				return x.Section == k || strings.HasSuffix(k, ".") && strings.HasPrefix(x.Section, k)
			})
		})
	}
	past := c.doc.Period != nil
	if needs("executive.first_actions", "remediation.") {
		c.updates()
	}
	if past && needs("executive.trend") {
		c.trend()
	}
	if past && needs("executive.period_flow", "changes.") {
		c.doc.Flow = c.flow()
	}
	if needs("executive.by_group") {
		c.groups()
	}
	if needs("executive.decide") {
		c.asks()
	}
	if past && needs("executive.answer", "executive.targets_short", "targets.") {
		if err := c.targets(); err != nil {
			return err
		}
	}
	if needs("technical.findings", "targets.overdue", "targets.due_soon", "targets.paused") {
		c.findingList()
	}
	if full := c.fullFindings(); full > 0 {
		if err := c.readChains(full); err != nil {
			return err
		}
	}
	if past && needs("changes.") {
		if err := c.changes(); err != nil {
			return err
		}
	}
	if past && needs("closed.") {
		if err := c.closed(); err != nil {
			return err
		}
	}
	if past && needs("accepted.") {
		if err := c.accepted(); err != nil {
			return err
		}
	}
	if past && needs("coverage.") {
		if err := c.coverage(); err != nil {
			return err
		}
	}
	if past && needs("evidence.scans") {
		c.scanWeeks()
	}
	if slices.ContainsFunc(c.def.Items, func(x core.ReportItem) bool { return x.Group == core.ByScan }) {
		return c.scanRefs()
	}
	return nil
}

// fullFindings is how many findings show their chain of checks, 0 when no part
// asks for it.
func (c *collector) fullFindings() int {
	n := 0
	for _, x := range c.def.Items {
		if x.Section != "technical.findings" || x.Detail != core.DetailFull {
			continue
		}
		rows := x.Rows
		if rows == 0 || rows > core.MaxFullRows {
			rows = core.MaxFullRows
		}
		if x.Sort != "" {
			rows = core.MaxFullRows // the first rows of another order can be any
		}
		n = max(n, rows)
	}
	return n
}

// scanWeeks counts the scans of the machines of the report by week.
func (c *collector) scanWeeks() {
	e := &frozen.Evidence{Files: []frozen.File{}, Weeks: []frozen.Week{}}
	c.doc.Evidence = e
	bands, _ := c.weeksOf(true)
	for _, b := range bands {
		e.Weeks = append(e.Weeks, frozen.Week{Monday: b})
	}
	type scan struct {
		at     time.Time
		failed bool
	}
	scans := map[string]*scan{}
	for _, list := range c.attempts {
		for _, a := range list {
			if a.at.Before(c.doc.Period.From) || !a.at.Before(c.doc.Period.To) {
				continue
			}
			s := scans[a.scan]
			if s == nil {
				s = &scan{at: a.at}
				scans[a.scan] = s
			}
			if a.at.Before(s.at) {
				s.at = a.at
			}
			s.failed = s.failed || !a.ok
		}
	}
	for _, s := range scans {
		e.Scans++
		if s.failed {
			e.ScansWithError++
		}
		for i := len(e.Weeks) - 1; i >= 0; i-- {
			if !s.at.Before(e.Weeks[i].Monday) {
				if s.failed {
					e.Weeks[i].Errors++
				} else {
					e.Weeks[i].Good++
				}
				break
			}
		}
	}
}

// scanRefs looks up the scans that the rows name.
func (c *collector) scanRefs() error {
	c.doc.Scans = map[string]frozen.ScanRef{}
	add := func(id string) error {
		if _, ok := c.doc.Scans[id]; ok || id == "" {
			return nil
		}
		s, err := c.r.Scan(c.ctx, id)
		if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
			c.doc.Scans[id] = frozen.ScanRef{} // it was deleted, and nobody knows its time
			return nil
		} else if err != nil {
			return err
		}
		at := s.FinishedAt
		if at.IsZero() {
			at = s.CreatedAt
		}
		c.doc.Scans[id] = frozen.ScanRef{At: at, Content: s.ContentVersion}
		return nil
	}
	for _, f := range c.doc.FindingList {
		if err := add(f.LastScan); err != nil {
			return err
		}
	}
	for _, x := range c.doc.Changes {
		if err := add(x.Scan); err != nil {
			return err
		}
	}
	if c.doc.Closed != nil {
		for _, r := range c.doc.Closed.Rows {
			if err := add(r.Scan); err != nil {
				return err
			}
		}
	}
	return nil
}
