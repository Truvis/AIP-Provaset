package report

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/page"
	"provaset/internal/console/report/pdfout"
)

// Actions in the audit log that belong to custom reports.
const (
	actionCopy     core.Action = "report.template_copy"
	actionBasket   core.Action = "report.basket_add"
	actionNoBasket core.Action = "report.basket_remove"
	actionLogo     core.Action = "report.logo_save"
)

// checkPicks refuses a report of which nothing that was picked exists any more.
// Single things that are gone are no error: the report counts them.
func checkPicks(ctx context.Context, r core.Reader, in core.ReportPicks, p *core.Problems) error {
	if !in.Any() || len(in.Detections)+len(in.Updates) > 0 {
		return nil
	}
	there := func(err error) (bool, error) {
		if e := core.AsError(err); e != nil && e.Code != core.CodeNotFound {
			return false, err
		}
		return err == nil, nil
	}
	for _, id := range in.Findings {
		_, err := r.Finding(ctx, id)
		if ok, err := there(err); ok || err != nil {
			return err
		}
	}
	for _, id := range in.Machines {
		m, err := r.Machine(ctx, id)
		if err == nil && m.Removed() {
			continue
		}
		if ok, err := there(err); ok || err != nil {
			return err
		}
	}
	p.Addf("picks", "Nothing that was picked exists any more. Pick something else, or choose the content by machines and filters.")
	return nil
}

// CopyTemplate makes another template with the same definition.
func (s *Service) CopyTemplate(ctx context.Context, p core.Principal, id, name string) (core.ReportTemplate, error) {
	var out core.ReportTemplate
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	name = strings.TrimSpace(name)
	if name != "" {
		if err := core.CheckReportName(name); err != nil {
			return out, err
		}
	}
	now := s.time()
	err := s.store.Update(ctx, func(tx core.Tx) error {
		old, err := tx.ReportTemplate(ctx, id)
		if err != nil {
			return err
		}
		if name == "" {
			taken := map[string]bool{}
			if err := each(ctx, func(pg core.Page) (core.List[core.ReportTemplate], error) { return tx.ReportTemplates(ctx, pg) }, func(t core.ReportTemplate) error {
				taken[strings.ToLower(t.Name)] = true
				return nil
			}); err != nil {
				return err
			}
			base := []rune(old.Name)
			name = "Copy of " + string(base[:min(len(base), 80)])
			for n := 2; taken[strings.ToLower(name)]; n++ {
				name = "Copy " + strconv.Itoa(n) + " of " + string(base[:min(len(base), 80)])
			}
		}
		out = core.ReportTemplate{ID: core.NewID(), Name: name, Definition: old.Definition, CreatedBy: p.Actor(), CreatedAt: now, UpdatedAt: now}
		if err := tx.SaveReportTemplate(ctx, out); err != nil {
			return err
		}
		e := p.Entry(now, actionCopy, core.Object{Kind: "report_template", ID: out.ID, Name: out.Name})
		e.Details = map[string]string{"of": old.ID}
		return tx.AddAudit(ctx, e)
	})
	return out, err
}

// ownBasket refuses everybody who has no basket: a basket belongs to a person.
func ownBasket(p core.Principal) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	if p.Kind != core.KindUser || p.UserID == "" {
		return &core.Error{Code: core.CodeForbidden, Message: "A report basket belongs to a person in the console. A program names the picks in the definition of the report."}
	}
	return nil
}

// Basket returns what the user has collected, with names.
func (s *Service) Basket(ctx context.Context, p core.Principal) (core.ReportBasket, error) {
	out := core.ReportBasket{Items: []core.BasketItem{}}
	if err := ownBasket(p); err != nil {
		return out, err
	}
	err := s.store.View(ctx, func(r core.Reader) error {
		items, err := r.BasketItems(ctx, p.UserID)
		if err != nil {
			return err
		}
		for _, x := range items {
			if err := label(ctx, r, &x); err != nil {
				return err
			}
			out.Items = append(out.Items, x)
		}
		return nil
	})
	out.Picks = core.PicksOf(out.Items)
	return out, err
}

// label names an entry of a basket for people.
func label(ctx context.Context, r core.Reader, x *core.BasketItem) error {
	gone := func(err error) bool { return core.AsError(err) != nil && core.AsError(err).Code == core.CodeNotFound }
	x.Label = x.Ref
	switch x.Kind {
	case core.BasketFinding:
		f, err := r.Finding(ctx, x.Ref)
		if gone(err) {
			x.Gone, x.Label = true, "A finding that does not exist any more"
			return nil
		}
		if err != nil {
			return err
		}
		x.Label, x.Detail = f.DetectionID+" on "+f.Machine.Name, f.Title
		if f.State != core.FindingOpen {
			x.Detail = "Closed. " + x.Detail
		}
	case core.BasketMachine:
		m, err := r.Machine(ctx, x.Ref)
		if gone(err) || err == nil && m.Removed() {
			x.Gone, x.Label = true, "A machine that does not exist any more"
			return nil
		}
		if err != nil {
			return err
		}
		x.Label, x.Detail = m.Name, m.OS
	case core.BasketUpdate:
		fix, err := core.ParseFixKey(x.Ref)
		if err != nil {
			x.Gone, x.Label = true, "An update that cannot be read"
			return nil
		}
		x.Label, x.Detail = fix.Package, strings.TrimSpace(fix.Distro+" "+fix.Release)
		if x.Label == "" {
			x.Label = core.FixKindLabel(fix.Kind)
		}
	}
	return nil
}

// AddToBasket puts findings, machines, CVEs or updates into the basket of the
// user.
func (s *Service) AddToBasket(ctx context.Context, p core.Principal, in core.BasketInput) (n int, err error) {
	if err := ownBasket(p); err != nil {
		return 0, err
	}
	if err := in.Check(); err != nil {
		return 0, err
	}
	now := s.time()
	tooMany := func(n int) error {
		return core.Conflictf("A basket holds at most %d entries of one kind, and this would make %d. Use the filter for the scope of the report instead.", core.MaxReportPicks, n)
	}
	err = s.store.Update(ctx, func(tx core.Tx) error {
		refs := in.Refs
		add := func(id string) error {
			if refs = append(refs, id); len(refs) > core.MaxReportPicks {
				return tooMany(len(refs))
			}
			return nil
		}
		switch {
		case in.Findings != nil:
			total, err := tx.TotalFindings(ctx, *in.Findings, core.MaxReportPicks+1)
			if err != nil {
				return err
			}
			if total.N > core.MaxReportPicks {
				return core.Conflictf("More than %d findings match. Use the filter for the scope of the report instead.", core.MaxReportPicks)
			}
			err = each(ctx, func(pg core.Page) (core.List[core.Finding], error) {
				return tx.Findings(ctx, *in.Findings, core.SortFindingUrgency, core.Descending, pg)
			}, func(f core.Finding) error { return add(f.ID) })
			if err != nil {
				return err
			}
		case in.Machines != nil:
			err := each(ctx, func(pg core.Page) (core.List[core.Machine], error) {
				return tx.Machines(ctx, *in.Machines, core.SortMachineName, core.Ascending, pg)
			}, func(m core.Machine) error { return add(m.ID) })
			if err != nil {
				return err
			}
		case in.Kind == core.BasketFinding || in.Kind == core.BasketMachine:
			for _, id := range refs {
				var err error
				if in.Kind == core.BasketFinding {
					_, err = tx.Finding(ctx, id)
				} else {
					_, err = tx.Machine(ctx, id)
				}
				if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
					return core.Invalidf("ids", "One of the rows does not exist, or no longer. Load the list again.")
				} else if err != nil {
					return err
				}
			}
		}
		if n, err = tx.AddBasketItems(ctx, p.UserID, in.Kind, refs, now); err != nil || n == 0 {
			return err
		}
		all, err := tx.BasketItems(ctx, p.UserID)
		if err != nil {
			return err
		}
		have := 0
		for _, x := range all {
			if x.Kind == in.Kind {
				have++
			}
		}
		if have > core.MaxReportPicks {
			return tooMany(have)
		}
		e := p.Entry(now, actionBasket, core.Object{Kind: "report_basket", ID: p.UserID})
		e.Details = map[string]string{"kind": string(in.Kind), "entries": strconv.Itoa(n)}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// RemoveFromBasket takes entries out, or all of them when no kind is named.
func (s *Service) RemoveFromBasket(ctx context.Context, p core.Principal, kind core.BasketKind, refs []string) (n int, err error) {
	if err := ownBasket(p); err != nil {
		return 0, err
	}
	switch {
	case kind == "" && len(refs) > 0, kind != "" && !slices.Contains(core.BasketKinds(), kind):
		return 0, core.Invalidf("kind", "Say what is taken out: findings, machines, CVEs or updates.")
	case kind != "" && len(refs) == 0:
		return 0, core.Invalidf("ids", "Nothing is selected.")
	case len(refs) > core.MaxReportPicks:
		return 0, core.Invalidf("ids", "At most %d entries can be named in one call.", core.MaxReportPicks)
	}
	now := s.time()
	err = s.store.Update(ctx, func(tx core.Tx) error {
		if n, err = tx.DeleteBasketItems(ctx, p.UserID, kind, refs); err != nil || n == 0 {
			return err
		}
		e := p.Entry(now, actionNoBasket, core.Object{Kind: "report_basket", ID: p.UserID})
		e.Details = map[string]string{"entries": strconv.Itoa(n)}
		return tx.AddAudit(ctx, e)
	})
	return n, err
}

// SaveLogo stores a picture for one report.
func (s *Service) SaveLogo(ctx context.Context, p core.Principal, data []byte) (core.ReportLogo, error) {
	var out core.ReportLogo
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	if len(data) == 0 {
		return out, core.Invalidf("logo", "Choose a PNG or a JPEG picture.")
	}
	clean, kind, err := cleanLogo(data)
	if err != nil {
		return out, err
	}
	out = core.ReportLogo{ID: core.NewID(), Type: kind, Size: len(clean), CreatedBy: p.Actor(), CreatedAt: s.time()}
	err = s.store.Update(ctx, func(tx core.Tx) error {
		if err := tx.InsertReportLogo(ctx, out, clean); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(out.CreatedAt, actionLogo, core.Object{Kind: "report_logo", ID: out.ID}))
	})
	return out, err
}

// Logo returns a picture as it was made here, never the bytes that somebody
// uploaded.
func (s *Service) Logo(ctx context.Context, p core.Principal, id string) (data []byte, contentType string, err error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, "", err
	}
	err = s.store.View(ctx, func(r core.Reader) error {
		b, l, err := r.ReportLogo(ctx, id)
		data, contentType = b, l.Type
		return err
	})
	return data, contentType, err
}

// Limits of a preview. It has to answer while somebody looks at a form, so it
// reads the data of a report only when there is not too much of it. Tests lower
// the first two.
var (
	previewFindings = 50_000
	previewTime     = 6 * time.Second
)

// previewRows is how many rows are laid out to learn how many go on a page.
const previewRows = 1500

// onePreview is held while a preview reads data. A second one waits for it, so
// that two of them never need twice the memory.
var onePreview sync.Mutex

// PreviewSize says how large a report will be. It reads the data like the report
// does. When there is too much for a quick answer, it counts what the store can
// count at once, and says that the rest is not known.
func (s *Service) PreviewSize(ctx context.Context, p core.Principal, def core.ReportDefinition) (core.ReportSize, error) {
	var out core.ReportSize
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	now := s.time()
	if err := def.Check(now); err != nil {
		return out, err
	}
	if def.Type == core.ReportEvidence {
		return out, core.Invalidf("type", "An evidence pack has every row of its period and no preview.")
	}
	onePreview.Lock()
	defer onePreview.Unlock()
	out = core.ReportSize{Reports: 1, Sections: []core.ReportSizeSection{}, Formats: core.ReportFormatsOf(def), Remarks: []string{}, AsOf: now}
	content, err := s.readContent(ctx, false)
	if err != nil {
		return out, err
	}
	in := input{report: core.Report{ID: core.NewID(), Definition: def, RequestedBy: p.Actor(), Trigger: core.TriggerManual}, compare: s.compare, content: content, maxFindings: previewFindings}
	err = s.store.View(ctx, func(r core.Reader) error {
		if err := checkReferences(ctx, r, def); err != nil {
			return err
		}
		if def.PerOwner {
			owners, err := ownersOf(ctx, r, def)
			if err != nil {
				return err
			}
			out.Reports = len(owners)
			in.report.Definition.PerOwner = false // the numbers of all of them
			out.Remarks = append(out.Remarks, "One report for each owner. The numbers here are for all of them together.")
		}
		if err := in.readLook(ctx, r); err != nil {
			return err
		}
		quick, cancel := context.WithTimeout(ctx, previewTime)
		defer cancel()
		c, err := newCollector(quick, r, in, now)
		if err != nil {
			return err
		}
		enough := c.countFirst()
		if enough == nil {
			if _, err := c.collect(); err == nil {
				return previewOf(ctx, c, &out)
			} else if enough = err; ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if !errors.Is(enough, errTooLarge) && !errors.Is(enough, context.DeadlineExceeded) && quick.Err() == nil {
			return enough
		}
		c, err = newCollector(ctx, r, in, now)
		if err != nil {
			return err
		}
		return c.countOnly(&out)
	})
	if err != nil {
		return core.ReportSize{}, err
	}
	return out, nil
}

// countFirst refuses to read what a preview cannot read in time.
func (c *collector) countFirst() error {
	if c.def.Picks.Any() {
		return nil // they are few, and read by themselves
	}
	n, err := c.r.TotalFindings(c.ctx, c.openFilter(), previewFindings+1)
	if err != nil {
		return err
	}
	if n.N > previewFindings {
		return errTooLarge
	}
	return nil
}

func previewOf(ctx context.Context, c *collector, out *core.ReportSize) error {
	full, err := page.Build(c.doc, core.MaxReportRows)
	if err != nil {
		return err
	}
	out.Exact, out.Rows, out.TotalRows = true, full.Rows, full.TotalRows
	m, f := c.doc.Machines, c.doc.Findings
	out.Machines, out.MachinesChecked, out.Findings, out.LeftOut, out.NotPicked = m.InScope, m.Checked, f.Open, f.LeftOut, f.NotPicked
	for _, s := range full.Outline {
		out.Sections = append(out.Sections, core.ReportSizeSection{Key: s.Key, Title: s.Name, Rows: s.Rows, Total: s.Total, Known: true})
	}
	if out.Pages, err = pagesOf(ctx, c, full); err != nil {
		return err
	}
	if full.Rows < full.TotalRows {
		remark := fmt.Sprintf("The pages show %d of %d rows.", full.Rows, full.TotalRows)
		if slices.Contains(out.Formats, core.FormatXLSX) {
			remark += " XLSX has all of them."
		}
		out.Remarks = append(out.Remarks, remark)
	}
	if n := m.NotChecked(); n > 0 {
		out.Remarks = append(out.Remarks, core.SomeMachines(n, m.Enabled())+" not checked lately. The report says so.")
	}
	return nil
}

// pagesOf lays out the first rows and works out the rest from them.
func pagesOf(ctx context.Context, c *collector, full *page.Page) (int, error) {
	opts := pdfout.Options{Letter: c.doc.PageSize == core.PageLetter, At: c.doc.AsOf}
	if full.Rows <= previewRows {
		return pdfout.Pages(ctx, full, opts)
	}
	measure := func(rows int) (pages, shown int, err error) {
		p, err := page.Build(c.doc, rows)
		if err != nil {
			return 0, 0, err
		}
		pages, err = pdfout.Pages(ctx, p, opts)
		return pages, p.Rows, err
	}
	a, ra, err := measure(previewRows / 2)
	if err != nil {
		return 0, err
	}
	b, rb, err := measure(previewRows)
	if err != nil || rb <= ra {
		return b, err
	}
	return b + int(float64(b-a)/float64(rb-ra)*float64(full.Rows-rb)+.5), nil
}

// countOnly fills a preview with what the store can count at once.
func (c *collector) countOnly(out *core.ReportSize) error {
	if err := c.period(); err != nil {
		return err
	}
	if err := c.readPicks(); err != nil {
		return err
	}
	if err := c.readMachines(); err != nil {
		return err
	}
	c.machineNumbers()
	m := c.doc.Machines
	out.Machines, out.MachinesChecked = m.InScope, m.Checked
	f := c.openFilter()
	f.States = []core.FindingState{core.FindingOpen}
	if s := c.def.Scope; !s.All() {
		f.Tags, f.Machines = nil, nil
		for id := range c.index {
			f.Machines = append(f.Machines, id)
		}
		slices.Sort(f.Machines)
	}
	all, err := c.r.TotalFindings(c.ctx, f, 1<<30)
	if err != nil {
		return err
	}
	f.Verdicts, f.Priorities = c.def.Verdicts, c.def.Priorities
	if c.def.KEVOnly {
		yes := true
		f.KEV = &yes
	}
	in, err := c.r.TotalFindings(c.ctx, f, 1<<30)
	if err != nil {
		return err
	}
	out.Findings, out.LeftOut = in.N, all.N-in.N
	add := func(key, title string, rows int, known bool) {
		shown := min(rows, core.MaxReportRows-out.Rows)
		out.Sections = append(out.Sections, core.ReportSizeSection{Key: key, Title: title, Rows: shown, Total: rows, Known: known})
		out.Rows, out.TotalRows = out.Rows+shown, out.TotalRows+rows
	}
	rowsOf := func(kind core.ReportType, name string) (int, bool) {
		part, _ := core.CustomPartOf(string(kind) + "." + name)
		switch {
		case kind == core.ReportTechnical && name == "findings":
			return in.N, true
		case name == "machines" || name == "access":
			return m.InScope, true
		case name == "not_checked_short":
			return m.NotChecked(), true
		}
		return 0, !part.List()
	}
	add(core.SectionAbout, "About this report", 0, true)
	if c.def.Type == core.ReportCustom {
		titles := page.Titles(c.doc)
		for i, x := range c.def.Items {
			kind, name, _ := strings.Cut(x.Section, ".")
			n, known := rowsOf(core.ReportType(kind), name)
			if x.Section == core.ReportText {
				n, known = 0, true
			}
			before := out.Rows
			add(name, titles[i], n, known)
			if x.Rows > 0 && out.Rows-before > x.Rows {
				out.Sections[len(out.Sections)-1].Rows, out.Rows = x.Rows, before+x.Rows
			}
			if x.Section == core.ReportText {
				out.Sections[len(out.Sections)-1].Key = core.ReportText
			}
		}
	} else {
		for _, name := range c.doc.Sections {
			title := name
			for _, s := range core.ReportSections(c.def.Type) {
				if s.Name == name {
					title = s.Title
				}
			}
			n, known := rowsOf(c.def.Type, name)
			add(name, title, n, known)
		}
	}
	add(core.SectionLimits, "What this report cannot tell", 0, true)
	out.Remarks = append(out.Remarks, "There is too much data for an exact answer in time. The numbers are counts from the store, and the parts without a number are not known before the report is made.")
	return nil
}
