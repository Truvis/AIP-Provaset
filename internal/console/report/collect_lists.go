package report

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// updates groups the open findings of the report by what ends them: the most
// urgent group first, then the one that closes most.
func (c *collector) updates() {
	type key struct {
		fix     core.Fix
		machine int
	}
	groups := map[core.Fix]*frozen.Update{}
	versions := map[core.Fix]map[string]bool{}
	others := map[core.Fix]map[string]bool{} // versions that only detections name which nobody has read
	machines := map[key]*frozen.UpdateMachine{}
	owners := map[core.Fix]map[string]int{}
	urgency := map[core.Fix]int{}
	for x := range c.allOpen() {
		s := x.now
		if !c.selected(s) {
			continue
		}
		u := groups[x.fix]
		if u == nil {
			u = &frozen.Update{Fix: x.fix, Unread: true}
			groups[x.fix], versions[x.fix], others[x.fix], owners[x.fix] = u, map[string]bool{}, map[string]bool{}, map[string]int{}
		}
		k := key{x.fix, x.machine}
		m := machines[k]
		if m == nil {
			m = &frozen.UpdateMachine{Machine: x.machine, Installed: s.installed}
			machines[k] = m
		}
		unread := x.full != nil && x.full.Unread
		u.Unread = u.Unread && unread
		p, n := c.pair(s), x.weight()
		p.All, p.Exposed = n*p.All, n*p.Exposed
		u.All, u.Exposed, m.All, m.Exposed = u.All+p.All, u.Exposed+p.Exposed, m.All+p.All, m.Exposed+p.Exposed
		if s.verdict == core.ExposedByVersion {
			u.ByVersion += n
			m.ByVersion += n
		}
		u.KEV, m.KEV = u.KEV || s.kev, m.KEV || s.kev
		if s.priority.Rank() > u.Priority.Rank() || u.Priority == "" {
			u.Priority = s.priority
		}
		if s.priority.Rank() > m.Priority.Rank() || m.Priority == "" {
			m.Priority = s.priority
		}
		u.DueAt, m.DueAt = earlier(u.DueAt, x.dueAt), earlier(m.DueAt, x.dueAt)
		if m.Owner == "" {
			m.Owner = x.owner
		}
		if x.detection != "" {
			m.Detections = append(m.Detections, x.detection)
		}
		owners[x.fix][x.owner] += n
		if x.fixed != "" && unread {
			others[x.fix][x.fixed] = true
		} else if x.fixed != "" {
			versions[x.fix][x.fixed] = true
		} else if x.n > 0 {
			for _, v := range c.fixed[x.fix.Key()] {
				versions[x.fix][v] = true
			}
		}
		urgency[x.fix] = max(urgency[x.fix], core.Urgency(s.verdict, s.priority, s.kev, x.read()))
	}
	for k, m := range machines {
		slices.Sort(m.Detections)
		groups[k.fix].Machines = append(groups[k.fix].Machines, *m)
	}
	name := func(i int) string { return strings.ToLower(c.doc.MachineList[i].Name) }
	for fix, u := range groups {
		slices.SortFunc(u.Machines, func(a, b frozen.UpdateMachine) int {
			return cmp.Or(strings.Compare(name(a.Machine), name(b.Machine)), cmp.Compare(a.Machine, b.Machine))
		})
		if len(versions[fix]) == 0 && len(others[fix]) > 0 { // theirs counts while nobody else names one
			versions[fix], u.Unread = others[fix], true
		}
		var list []string
		for v := range versions[fix] {
			list = append(list, v)
		}
		slices.Sort(list)
		if v, ok := core.Highest(fix.Ecosystem, list, c.compare); ok {
			u.Version = v
		} else {
			u.Versions = list
		}
		for o := range owners[fix] {
			u.Owners = append(u.Owners, o)
		}
		slices.SortFunc(u.Owners, func(a, b string) int {
			return cmp.Or(cmp.Compare(owners[fix][b], owners[fix][a]), strings.Compare(a, b))
		})
		c.doc.Updates = append(c.doc.Updates, *u)
	}
	kinds := core.FixKinds()
	slices.SortFunc(c.doc.Updates, func(a, b frozen.Update) int {
		return cmp.Or(cmp.Compare(slices.Index(kinds, a.Fix.Kind), slices.Index(kinds, b.Fix.Kind)), cmp.Compare(urgency[b.Fix], urgency[a.Fix]), cmp.Compare(b.Exposed, a.Exposed),
			cmp.Compare(b.All, a.All), strings.Compare(a.Fix.Key(), b.Fix.Key()))
	})
	if c.def.Type == core.ReportRemediation || c.def.Type == core.ReportCustom && c.has("config_changes") {
		c.settings()
	}
	if c.def.Type == core.ReportExecutive {
		// "Do this first" is about what can be installed.
		c.doc.Updates = slices.DeleteFunc(c.doc.Updates, func(u frozen.Update) bool { return u.Fix.Kind != core.FixUpdate })
	}
}

// settings lists what ends an exposure without an update, for the findings
// that are exposed now.
func (c *collector) settings() {
	by := map[string]*frozen.Setting{}
	on := map[string]map[int]bool{}
	for _, x := range c.open {
		if !c.selected(x.now) || x.now.verdict != model.VerdictExposed {
			continue
		}
		if by[x.detection] == nil {
			text, automatic := c.settingOf(x.detection)
			if text == "" {
				continue
			}
			by[x.detection], on[x.detection] = &frozen.Setting{Detection: x.detection, Title: x.title, Text: text, Automatic: automatic}, map[int]bool{}
		}
		on[x.detection][x.machine] = true
		by[x.detection].Update = by[x.detection].Update || x.fix.Kind == core.FixUpdate
	}
	for id, s := range by {
		s.Machines = len(on[id])
		c.doc.Settings = append(c.doc.Settings, *s)
	}
	slices.SortFunc(c.doc.Settings, func(a, b frozen.Setting) int {
		// Behind all that somebody has read.
		last := func(s frozen.Setting) int { return map[bool]int{true: 1}[s.Automatic] }
		return cmp.Or(last(a)-last(b), cmp.Compare(b.Machines, a.Machines), strings.Compare(a.Detection, b.Detection))
	})
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// settingOf is what ends the exposure to a flaw, and whether no person has read the
// detection that says so.
func (c *collector) settingOf(detection string) (text string, automatic bool) {
	if c.content.detail == nil {
		return "", false
	}
	d := c.content.detail(detection)
	switch {
	case d == nil || len(d.Mitigations) == 0:
		return "", false
	case c.content.automatic != nil && c.content.automatic(detection):
		return core.UnreadSetting(detection).Words(), true
	}
	return core.SettingOf(d, d.Mitigations[0]).Words(), false
}

// chains reads how the verdicts of the most urgent findings were reached. A
// finding from version data has no chain: nobody looked at settings.
func (c *collector) chains() error {
	if !c.has("findings") {
		return nil
	}
	return c.readChains(MaxChains)
}

func (c *collector) readChains(most int) error {
	c.doc.Chains = map[string]frozen.Chain{}
	for _, f := range c.doc.FindingList {
		if len(c.doc.Chains) == most {
			break
		}
		if f.Origin == core.OriginFeed {
			continue
		}
		result, err := c.r.FindingResult(c.ctx, f.ID)
		if err != nil {
			if core.AsError(err).Code == core.CodeNotFound {
				continue
			}
			return err
		}
		var det *model.Detection
		if c.content.detail != nil {
			det = c.content.detail(f.Detection)
		}
		c.doc.Chains[f.ID] = core.ChainOf(result, det, c.doc.MachineList[f.Machine].OS)
	}
	return nil
}

// accepted lists the exceptions that have to do with the machines of the
// scope: those in force, and those that ended in the period.
func (c *collector) accepted() error {
	a := &frozen.Accepted{Exceptions: []frozen.Exception{}}
	c.doc.Accepted = a
	type subject struct{ detection, finding, tag string }
	times := map[subject][]core.Exception{}
	var order []subject
	covered := map[string][]*info{}
	for _, x := range c.open {
		if x.full.ExceptionID != "" && x.now.accepted {
			covered[x.full.ExceptionID] = append(covered[x.full.ExceptionID], x)
		}
	}
	// Packages have other names on other systems. An exception names the one of
	// the findings that it is about.
	pkg := func(x *info) string { return cmp.Or(x.fix.Package, x.pkg) }
	first := func(x, y *info) int { return cmp.Or(cmp.Compare(pkg(x), pkg(y)), cmp.Compare(x.id, y.id)) }
	titles, byID := map[string]*info{}, map[string]*info{}
	for _, x := range c.findings {
		byID[x.id] = x
		if titles[x.detection] == nil || first(x, titles[x.detection]) < 0 {
			titles[x.detection] = x
		}
	}
	about := func(x core.Exception) *info {
		if own := covered[x.ID]; len(own) > 0 {
			return slices.MinFunc(own, first)
		}
		return cmp.Or(byID[x.FindingID], titles[x.DetectionID])
	}
	err := each(c.ctx, func(p core.Page) (core.List[core.Exception], error) {
		return c.r.Exceptions(c.ctx, core.ExceptionFilter{}, p)
	}, func(x core.Exception) error {
		here, err := c.concerns(x, len(covered[x.ID]) > 0)
		if err != nil || !here {
			return err
		}
		k := subject{x.DetectionID, x.FindingID, x.Tag}
		if times[k] == nil {
			order = append(order, k)
		}
		times[k] = append(times[k], x)
		inForce := x.InForce(c.now)
		if !inForce && x.EndedAt.Before(c.doc.Period.From) && x.ExpiresAt.Before(c.doc.Period.From) {
			return nil
		}
		out := frozen.Exception{ID: x.ID, Kind: x.Kind, Scope: x.Scope, Tag: x.Tag, Detection: x.DetectionID, Reason: x.Reason, By: x.CreatedBy.Public(), At: x.CreatedAt, Until: x.ExpiresAt, Extended: len(x.Extensions), Earlier: x.Earlier,
			EndedAt: x.EndedAt, EndedBy: x.EndedBy.Public(), End: x.EndReason}
		if n := len(x.Extensions); n > 0 {
			// The last decision counts, with its reason and its name.
			out.Reason, out.By = x.Extensions[n-1].Reason, x.Extensions[n-1].By.Public()
		}
		if x.Machine != nil {
			out.Machine = x.Machine.Name
		}
		if !inForce && x.EndedAt.IsZero() {
			out.EndedAt, out.End, out.EndedBy = x.ExpiresAt, core.EndExpired, ""
		}
		if t := about(x); t != nil {
			out.Title, out.Package = t.title, pkg(t)
		}
		if inForce {
			worst := -1
			for _, f := range covered[x.ID] {
				out.Covers++
				out.KEV = out.KEV || f.now.kev
				if u := core.Urgency(f.now.verdict, "", false, true); u > worst {
					worst, out.Worst = u, f.now.verdict
				}
			}
		}
		a.Exceptions = append(a.Exceptions, out)
		if len(a.Exceptions) > c.maxFindings {
			return c.tooLarge("exceptions")
		}
		return nil
	})
	if err != nil {
		return err
	}
	slices.SortStableFunc(a.Exceptions, func(x, y frozen.Exception) int {
		fx, fy := x.InForce(c.now), y.InForce(c.now)
		switch {
		case fx != fy:
			if fx {
				return -1
			}
			return 1
		case fx:
			return x.Until.Compare(y.Until)
		}
		return y.EndedAt.Compare(x.EndedAt)
	})
	for _, k := range order {
		list := times[k]
		n := len(list)
		for _, x := range list {
			n += len(x.Extensions)
		}
		if n < 2 {
			continue
		}
		slices.SortFunc(list, func(x, y core.Exception) int { return x.CreatedAt.Compare(y.CreatedAt) })
		r := frozen.Renewed{Tag: k.tag, Detection: k.detection, Times: n, Since: list[0].CreatedAt}
		if t := titles[k.detection]; t != nil {
			r.Title = t.title
		}
		if m := list[0].Machine; m != nil {
			r.Machine = m.Name
		}
		for _, x := range list {
			end := x.ExpiresAt
			if !x.EndedAt.IsZero() {
				end = x.EndedAt
			}
			r.Until = end
			if end.After(c.now) {
				end = c.now
			}
			r.Days += frozen.Days(x.CreatedAt, end)
		}
		a.Renewed = append(a.Renewed, r)
	}
	slices.SortStableFunc(a.Renewed, func(x, y frozen.Renewed) int { return cmp.Compare(y.Days, x.Days) })
	return nil
}

// concerns reports whether an exception has to do with a machine of the
// report. One for all machines always does when the report is about all.
func (c *collector) concerns(x core.Exception, covers bool) (bool, error) {
	if covers || c.wholeEstate() && c.picks == nil {
		return true, nil
	}
	if x.Machine != nil {
		_, ok := c.index[x.Machine.ID]
		return ok, nil
	}
	found := false
	err := each(c.ctx, func(p core.Page) (core.List[core.CoveredFinding], error) { return c.r.CoveredFindings(c.ctx, x.ID, p) }, func(f core.CoveredFinding) error {
		_, ok := c.index[f.Machine.ID]
		found = found || ok
		return nil
	})
	return found, err
}

// weeks are the bands of a calendar: the Mondays of the period, or its months
// when there would be more than 26 of them.
func (c *collector) weeks() (bands []time.Time, byMonth bool) { return c.weeksOf(false) }

// weeksOf does the same. With always there are weeks, however many.
func (c *collector) weeksOf(always bool) (bands []time.Time, byMonth bool) {
	from, to := c.doc.Period.From.In(c.loc), c.doc.Period.To
	y, m, d := from.Date()
	monday := d - (int(from.Weekday())+6)%7
	for i := 0; ; i++ {
		at := time.Date(y, m, monday+7*i, 0, 0, 0, 0, c.loc)
		if !at.Before(to) {
			break
		}
		bands = append(bands, at.UTC())
	}
	if len(bands) <= 26 || always {
		return bands, false
	}
	bands = nil
	for i := 0; ; i++ {
		at := time.Date(y, m+time.Month(i), 1, 0, 0, 0, 0, c.loc)
		if !at.Before(to) {
			return bands, true
		}
		bands = append(bands, at.UTC())
	}
}

func (c *collector) coverage() error {
	v := &frozen.Coverage{}
	c.doc.Coverage = v
	v.Bands, v.ByMonth = c.weeks()
	for _, m := range c.machines[:c.inScope] {
		marks := make([]byte, len(v.Bands))
		for k, start := range v.Bands {
			end := c.doc.Period.To
			if k+1 < len(v.Bands) {
				end = v.Bands[k+1]
			}
			marks[k] = frozen.MarkNoScan
			if !m.CreatedAt.Before(end) || gone(m, start) {
				marks[k] = frozen.MarkAbsent
			}
			for _, a := range c.attempts[m.ID] {
				if a.at.Before(start) || !a.at.Before(end) || a.at.Before(c.doc.Period.From) {
					continue
				}
				if a.ok {
					marks[k] = frozen.MarkGood
					break
				}
				marks[k] = frozen.MarkFailed
			}
		}
		v.Marks = append(v.Marks, string(marks))
	}
	unknown, on := map[string]int{}, map[string]map[int]bool{}
	for _, x := range c.open {
		if !x.now.open || x.now.verdict != model.VerdictVersionUnknown {
			continue
		}
		os := c.doc.MachineList[x.machine].OS
		unknown[os]++
		if on[os] == nil {
			on[os] = map[int]bool{}
		}
		on[os][x.machine] = true
	}
	for os, n := range unknown {
		v.Platforms = append(v.Platforms, frozen.Platform{OS: os, Machines: len(on[os]), Findings: n})
	}
	slices.SortFunc(v.Platforms, func(a, b frozen.Platform) int {
		return cmp.Or(cmp.Compare(b.Findings, a.Findings), strings.Compare(a.OS, b.OS))
	})
	gaps := map[[2]string]int{}
	for _, m := range c.doc.MachineList[:c.inScope] {
		if m.State == frozen.Checked && m.VersionGap != "" {
			os := m.OS
			if m.Kind == core.AccessWeb {
				os = "Web address"
			}
			gaps[[2]string{os, m.VersionGap}]++
		}
	}
	for gap, n := range gaps {
		v.VersionGaps = append(v.VersionGaps, frozen.VersionGap{OS: gap[0], Machines: n, Text: gap[1]})
	}
	slices.SortFunc(v.VersionGaps, func(a, b frozen.VersionGap) int {
		return cmp.Or(cmp.Compare(b.Machines, a.Machines), strings.Compare(a.OS, b.OS), strings.Compare(a.Text, b.Text))
	})
	for _, d := range c.content.rows {
		if d.Reviewed {
			v.Content.Reviewed++
		} else {
			v.Content.NotReviewed++
		}
		if d.Tier == model.TierT1 {
			v.Content.LabTested++
		}
		if d.Probe {
			v.Content.FromOutside++
		}
	}
	return c.strangers(v)
}

// strangers are the addresses that the newest search of each network saw and
// that are no known machine.
func (c *collector) strangers(v *frozen.Coverage) error {
	if !c.has("not_in_inventory") || !c.wholeEstate() {
		return nil
	}
	known := map[string]bool{}
	seen := map[string]bool{}
	return each(c.ctx, func(p core.Page) (core.List[core.Discovery], error) { return c.r.Discoveries(c.ctx, p) }, func(d core.Discovery) error {
		if d.State != core.DiscoveryCompleted || known[d.Network] || d.FinishedAt.Before(c.doc.Period.From) || len(known) == 50 {
			return nil
		}
		known[d.Network] = true
		s := frozen.Search{Network: d.Network, At: d.FinishedAt}
		err := each(c.ctx, func(p core.Page) (core.List[core.DiscoveredHost], error) { return c.r.DiscoveredHosts(c.ctx, d.ID, p) }, func(h core.DiscoveredHost) error {
			s.Found++
			if h.Machine == nil && !seen[h.Address] {
				seen[h.Address] = true
				v.Strangers = append(v.Strangers, frozen.Stranger{Address: h.Address, Name: h.Name, Ports: h.OpenPorts, SeenAt: h.SeenAt})
			}
			return nil
		})
		v.Searches = append(v.Searches, s)
		return err
	})
}

// marshal writes a document as JSON.
func marshal(doc *frozen.Document) ([]byte, error) { return json.Marshal(doc) }

// unmarshal reads a stored document. A field of a later version is ignored, a
// document of another format is refused.
func unmarshal(data []byte) (*frozen.Document, error) {
	var doc frozen.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Format != frozen.Format {
		return nil, core.Conflictf("This report was made by another version of the console, and no further format can be made from it.")
	}
	return &doc, nil
}
