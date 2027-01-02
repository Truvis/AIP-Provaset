package demo

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Custom reports, the basket and the pictures for one report. The sizes of a
// preview are counts of the estate and no layout: this stand-in writes no file.

// ownBasket refuses everybody who has no basket, as the real service does.
func ownBasket(p core.Principal) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	if p.Kind != core.KindUser || p.UserID == "" {
		return &core.Error{Code: core.CodeForbidden, Message: "A report basket belongs to a person in the console. A program names the picks in the definition of the report."}
	}
	return nil
}

func (s reports) Basket(ctx context.Context, p core.Principal) (core.ReportBasket, error) {
	w, done := s.open(ctx)
	defer done()
	out := core.ReportBasket{Items: []core.BasketItem{}}
	if err := ownBasket(p); err != nil {
		return out, err
	}
	for _, x := range w.baskets[p.UserID] {
		w.name(&x)
		out.Items = append(out.Items, x)
	}
	out.Picks = core.PicksOf(out.Items)
	return out, nil
}

// name writes what an entry is, for people.
func (w *World) name(x *core.BasketItem) {
	x.Label = x.Ref
	switch x.Kind {
	case core.BasketFinding:
		f := w.findingAt[x.Ref]
		if f == nil {
			x.Gone, x.Label = true, "A finding that does not exist any more"
			return
		}
		x.Label, x.Detail = f.DetectionID+" on "+f.Machine.Name, f.Title
	case core.BasketMachine:
		m := w.machineAt[x.Ref]
		if m == nil {
			x.Gone, x.Label = true, "A machine that does not exist any more"
			return
		}
		x.Label, x.Detail = m.Name, m.OS
	case core.BasketUpdate:
		fix, err := core.ParseFixKey(x.Ref)
		if err != nil {
			x.Gone, x.Label = true, "An update that cannot be read"
			return
		}
		x.Label, x.Detail = cmp.Or(fix.Package, core.FixKindLabel(fix.Kind)), strings.TrimSpace(fix.Distro+" "+fix.Release)
	}
}

func (s reports) AddToBasket(ctx context.Context, p core.Principal, in core.BasketInput) (int, error) {
	if err := cmp.Or(ownBasket(p), in.Check()); err != nil {
		return 0, err
	}
	refs := in.Refs
	page := core.Page{Limit: core.MaxPageSize}
	for more := in.Findings != nil; more; more = page.Cursor != "" {
		list, err := findings{services: s.services}.List(ctx, p, *in.Findings, core.SortFindingUrgency, core.Descending, page)
		if err != nil {
			return 0, err
		}
		for _, f := range list.Items {
			refs = append(refs, f.ID)
		}
		page.Cursor = list.Next
	}
	for more := in.Machines != nil; more; more = page.Cursor != "" {
		list, err := machines{services: s.services}.List(ctx, p, *in.Machines, core.SortMachineName, core.Ascending, page)
		if err != nil {
			return 0, err
		}
		for _, m := range list.Items {
			refs = append(refs, m.ID)
		}
		page.Cursor = list.Next
	}
	if len(refs) > core.MaxReportPicks {
		return 0, core.Conflictf("More than %d of them match. Use the filter for the scope of the report instead.", core.MaxReportPicks)
	}
	w, done := s.open(ctx)
	defer done()
	have := w.baskets[p.UserID]
	n := 0
	for _, ref := range refs {
		if in.Kind == core.BasketFinding && w.findingAt[ref] == nil || in.Kind == core.BasketMachine && w.machineAt[ref] == nil {
			return 0, core.Invalidf("ids", "One of the rows does not exist, or no longer. Load the list again.")
		}
		if !slices.ContainsFunc(have, func(x core.BasketItem) bool { return x.Kind == in.Kind && x.Ref == ref }) {
			have, n = append(have, core.BasketItem{Kind: in.Kind, Ref: ref, AddedAt: w.now()}), n+1
		}
	}
	if w.baskets == nil {
		w.baskets = map[string][]core.BasketItem{}
	}
	w.baskets[p.UserID] = have
	return n, nil
}

func (s reports) RemoveFromBasket(ctx context.Context, p core.Principal, kind core.BasketKind, refs []string) (int, error) {
	w, done := s.open(ctx)
	defer done()
	switch err := ownBasket(p); {
	case err != nil:
		return 0, err
	case kind == "" && len(refs) > 0, kind != "" && !slices.Contains(core.BasketKinds(), kind):
		return 0, core.Invalidf("kind", "Say what is taken out: findings, machines, CVEs or updates.")
	case kind != "" && len(refs) == 0:
		return 0, core.Invalidf("ids", "Nothing is selected.")
	}
	before := len(w.baskets[p.UserID])
	if before == 0 {
		return 0, nil
	}
	w.baskets[p.UserID] = slices.DeleteFunc(w.baskets[p.UserID], func(x core.BasketItem) bool { return kind == "" || x.Kind == kind && slices.Contains(refs, x.Ref) })
	return before - len(w.baskets[p.UserID]), nil
}

func (s reports) CopyTemplate(ctx context.Context, p core.Principal, id, name string) (core.ReportTemplate, error) {
	t, err := s.Template(ctx, p, id)
	if err != nil {
		return t, err
	}
	t.ID, t.Name = "", cmp.Or(strings.TrimSpace(name), "Copy of "+t.Name)
	return s.SaveTemplate(ctx, p, t)
}

func (s reports) SaveLogo(ctx context.Context, p core.Principal, data []byte) (core.ReportLogo, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ReportLogo{}, err
	}
	kind := http.DetectContentType(data)
	if kind != "image/png" && kind != "image/jpeg" {
		return core.ReportLogo{}, core.Invalidf("logo", "The logo must be a PNG or a JPEG picture.")
	}
	out := core.ReportLogo{ID: core.NewID(), Type: kind, Size: len(data), CreatedBy: p.Actor(), CreatedAt: w.now()}
	if w.pictures == nil {
		w.pictures = map[string][]byte{}
	}
	w.pictures[out.ID] = data
	return out, nil
}

func (s reports) Logo(ctx context.Context, p core.Principal, id string) ([]byte, string, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, "", err
	}
	if len(w.pictures[id]) == 0 {
		return nil, "", gone("logo")
	}
	return w.pictures[id], http.DetectContentType(w.pictures[id]), nil
}

// PreviewSize counts what a list of findings would have. The other lists are
// "not known", which a page has to be able to say anyway.
func (s reports) PreviewSize(ctx context.Context, p core.Principal, d core.ReportDefinition) (core.ReportSize, error) {
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleOperator), d.Check(w.now())); err != nil {
		return core.ReportSize{}, err
	}
	o := w.outline(d, "", false)
	out := core.ReportSize{Exact: true, Machines: o.Machines, MachinesChecked: o.Checked, LeftOut: o.LeftOut, Reports: max(len(o.Owners), 1), Formats: core.ReportFormatsOf(d), Remarks: []string{}, Sections: []core.ReportSizeSection{}, AsOf: w.now()}
	picked := 0
	for _, m := range w.inScope(d, "", false) {
		for _, f := range w.findings {
			if f.machine == m && w.is(f).Status == core.FindingOpen {
				picked += btoi(!d.Picks.Any() || slices.Contains(d.Picks.Findings, f.ID) || slices.Contains(d.Picks.Machines, m.ID) || slices.Contains(d.Picks.Detections, f.DetectionID))
			}
		}
	}
	out.NotPicked = o.Open - picked
	out.Findings = max(picked-out.LeftOut, 0)
	for _, x := range o.Sections {
		row := core.ReportSizeSection{Key: x.Name, Title: x.Title, Known: true}
		if strings.HasSuffix(x.Name, "findings") {
			row.Total = out.Findings
			row.Rows = min(row.Total, core.MaxReportRows)
		} else if part, ok := core.CustomPartOf(x.Name); ok && part.List() {
			row.Known, out.Exact = false, false
		}
		out.Rows, out.TotalRows = out.Rows+row.Rows, out.TotalRows+row.Total
		out.Sections = append(out.Sections, row)
	}
	if out.Exact {
		out.Pages = 2 + len(d.Items)/3 + out.Rows/25
	}
	return out, nil
}

// customOutline has the parts that somebody chose, with the same words for what
// they hold as in the nine types.
func (w *World) customOutline(d core.ReportDefinition, out *core.ReportOutline, holds map[string]string) *core.ReportOutline {
	out.Sections = append(out.Sections, core.ReportPart{Name: core.SectionAbout, Title: "About this report"})
	for _, x := range d.Items {
		part, ok := core.CustomPartOf(x.Section)
		if !ok {
			out.Sections = append(out.Sections, core.ReportPart{Name: x.Section, Title: cmp.Or(x.Heading, "Text"), Holds: "Own text"})
			continue
		}
		out.Sections = append(out.Sections, core.ReportPart{Name: x.Section, Title: cmp.Or(x.Heading, part.Title), Holds: holds[part.Name]})
	}
	out.Sections = append(out.Sections, core.ReportPart{Name: core.SectionLimits, Title: "What this report cannot tell"})
	return out
}

// addCustom gives the sample a report of its own parts and a basket with
// something in it.
func (w *World) addCustom() {
	if w.opts.Size != Usual && w.opts.Size != Large {
		return
	}
	hale := w.person("j.hale")
	for _, f := range w.findings {
		if x := w.is(f); x.Status == core.FindingOpen && x.Shown() == model.VerdictExposed && len(w.baskets[hale.ID]) < 3 {
			if w.baskets == nil {
				w.baskets = map[string][]core.BasketItem{}
			}
			w.baskets[hale.ID] = append(w.baskets[hale.ID], core.BasketItem{Kind: core.BasketFinding, Ref: f.ID, AddedAt: at(2026, 12, 24, 15, 0)})
		}
	}
}
