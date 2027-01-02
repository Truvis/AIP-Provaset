package report

import (
	"slices"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// brief freezes what the page of a flaw says about the machines of the report.
func (c *collector) brief() error {
	if c.content.attacks == nil {
		return core.Conflictf("No detection content is loaded, so nothing can be said about a flaw.")
	}
	here := func(m core.CVEMachine) bool { i, ok := c.index[m.Machine.ID]; return ok && i < c.inScope }
	p, list, err := core.ReadCVE(c.ctx, c.r, c.content.attacks, c.compare, c.now, c.def.CVE, here)
	if err != nil {
		return err
	}
	reasons := mostReasons
	if c.quick > 0 {
		reasons = 100 // more than the pages of a preview have room for
	}
	b := &frozen.Brief{ID: p.ID, Title: p.Title, Package: p.Package, Severity: p.Severity, Known: p.Known, Have: p.Have, Unknown: p.Unknown, Clear: p.Clear, NotRead: p.NotRead, Late: p.Late, States: p.States,
		Attacks: p.Attacks, Machines: []frozen.BriefMachine{}, Fixed: []core.FlawStatement{}, Links: []frozen.BriefLink{}, From: p.Reports.From}
	for _, m := range list {
		x := frozen.BriefMachine{Machine: c.index[m.Machine.ID], Platform: m.Platform, Answer: m.Answer, Mark: m.Mark, State: m.State, Reason: m.Reason, Package: m.Package, Installed: m.Installed, Fixed: m.Fixed,
			Finding: m.FindingID, DueAt: m.DueAt, Late: m.Late, Work: m.Work, Applies: m.Applies, Trouble: m.Trouble, Paused: m.Paused, ReadAt: m.CheckedAt}
		if c.def.Type == core.ReportFlaw && m.FindingID != "" && len(b.Machines) < reasons {
			if x.Why, err = c.reasonOf(m.FindingID, m.Applies); err != nil {
				return err
			}
		}
		b.Machines = append(b.Machines, x)
	}
	for _, f := range p.Fixed {
		if f.Machines > 0 || len(c.doc.MachineList) == 0 {
			b.Fixed = append(b.Fixed, f)
		}
	}
	for _, g := range p.Groups {
		if g.Mark == model.MarkUnknown {
			for _, x := range g.Parts {
				b.WhyUnknown = append(b.WhyUnknown, frozen.BriefReason{Reason: x.Label, Machines: x.N})
			}
		}
	}
	slices.SortStableFunc(b.WhyUnknown, func(x, y frozen.BriefReason) int { return y.Machines - x.Machines })
	kept, left := p.Reports.UpTo(highestOf(c.def.Handling))
	for _, x := range kept {
		b.Links = append(b.Links, frozen.BriefLink{Title: x.Title, URL: x.URL, Kind: x.Kind, Day: x.Day, Owner: x.Owner, Handling: x.Handling})
	}
	b.LinksLeftOut, b.LinksUpTo = left, highestOf(c.def.Handling)
	c.doc.Brief = b
	return nil
}

// mostReasons is how many machines of a report about one CVE have the reason of their answer.
const mostReasons = 500

// reasonOf says what was read that decided the answer of a finding, "" when the page of the
// CVE has another answer by now.
func (c *collector) reasonOf(id string, answer core.Answer) (string, error) {
	f, err := c.r.Finding(c.ctx, id)
	if err != nil {
		return "", err
	}
	if f.Applies != nil && f.Applies.Why != "" { // the sentence of the scan, as on every page
		if f.Answer() == answer {
			return core.Explain(f, nil).Why, nil
		}
		return "", nil
	}
	var result *model.Finding // what only the version data has says no more than its row
	if f.Origin == core.OriginDetection {
		if result, err = c.r.FindingResult(c.ctx, id); err != nil {
			return "", err
		}
	}
	var det *model.Detection
	if c.content.detail != nil {
		det = c.content.detail(f.DetectionID)
	}
	if a := core.Explain(f, core.ConditionsOf(f, result, det, "", nil)); a.Answer == answer {
		return a.Why, nil
	}
	return "", nil
}

// highestOf is the strictest label that a link in the report may have. The
// report has to carry a label of the protocol for more than TLP:GREEN: nobody
// knows how far a report without one goes.
func highestOf(handling string) core.Handling {
	h, err := core.CheckHandling(core.Handling(handling))
	if err == nil && slices.Contains(core.Handlings(), h) {
		return h
	}
	return core.TLPGreen
}

// flawsIn are the CVEs that a document names, for the page of each of them. An
// evidence pack names its findings in files and not here.
func flawsIn(d *frozen.Document) []string {
	seen := map[string]bool{}
	add := func(id string) {
		if core.IsCVE(id) {
			seen[id] = true
		}
	}
	for _, f := range d.FindingList {
		add(f.Detection)
	}
	for _, u := range d.Updates {
		for _, m := range u.Machines {
			for _, id := range m.Detections {
				add(id)
			}
		}
	}
	for _, s := range d.Settings {
		add(s.Detection)
	}
	for _, x := range d.Changes {
		add(x.Detection)
	}
	if d.Closed != nil {
		for _, x := range d.Closed.Rows {
			add(x.Detection)
		}
	}
	if d.Accepted != nil {
		for _, x := range d.Accepted.Exceptions {
			add(x.Detection)
		}
	}
	if d.Brief != nil {
		add(d.Brief.ID)
	}
	if d.Work != nil {
		for _, x := range d.Work.CVEs {
			add(x.ID)
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
