package web

import (
	"provaset/internal/console/core"
)

// ReportCatalogue is what a program can choose from.
type ReportCatalogue struct {
	// Types are the nine types, Parts the sections of a custom report.
	Types    []ReportTypeChoice   `json:"types"`
	Parts    []core.CustomPart    `json:"parts"`
	Columns  []ColumnChoice       `json:"columns"`
	Starters []core.ReportStarter `json:"starters"`
	Limits   ReportLimits         `json:"limits"`
}

// ReportLimits are the limits of a definition.
type ReportLimits struct {
	Parts         int `json:"parts"`
	TextLength    int `json:"text_length"`
	HeadingLength int `json:"heading_length"`
	CoverLength   int `json:"cover_length"`
	Picks         int `json:"picks_of_a_kind"`
	RowsOnPages   int `json:"rows_on_pages"`
	RowsInFull    int `json:"rows_in_full"`
	ColumnsOnPage int `json:"columns_on_a_page"`
	Days          int `json:"days"`
}

func reportTypeChoices() []ReportTypeChoice {
	out := []ReportTypeChoice{}
	for _, t := range core.ReportTypes() {
		out = append(out, ReportTypeChoice{Type: t, Label: core.ReportTypeLabel(t), Sections: core.ReportSections(t), Columns: append([]string{}, core.ReportColumns(t)...), Formats: core.ReportFormats(t), Period: core.DefaultPeriod(t)})
	}
	return out
}

func (s *Server) apiReportCatalogue(r *Request) (any, error) {
	if err := only(Query(r.URL.Query())); err != nil {
		return nil, err
	}
	out := ReportCatalogue{Types: reportTypeChoices(), Parts: core.CustomParts(), Columns: []ColumnChoice{}, Starters: core.ReportStarters(),
		Limits: ReportLimits{core.MaxReportItems, core.MaxReportText, core.MaxReportHeading, core.MaxReportCover, core.MaxReportPicks, core.MaxReportRows, core.MaxFullRows, core.MaxPageColumns, core.MaxReportDays}}
	seen := map[string]bool{}
	for _, p := range out.Parts {
		for _, c := range p.Columns {
			if !seen[c] {
				seen[c] = true
				out.Columns = append(out.Columns, ColumnChoice{Name: c, Label: core.ReportColumnLabel(c)})
			}
		}
	}
	return out, nil
}

func (s *Server) apiPreviewReport(r *Request) (any, error) {
	var d core.ReportDefinition
	if err := ReadJSON(r, &d); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.PreviewSize(r.Context(), r.Principal, d)
}

// TemplateBody makes or changes a template. A field that is not sent stays as
// it is.
type TemplateBody struct {
	Name       *string                `json:"name,omitempty"`
	Definition *core.ReportDefinition `json:"definition,omitempty"`
}

func (s *Server) apiCreateTemplate(r *Request) (any, error) {
	var b TemplateBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	var t core.ReportTemplate
	b.apply(&t)
	return s.opts.Services.Reports.SaveTemplate(r.Context(), r.Principal, t)
}

func (b TemplateBody) apply(t *core.ReportTemplate) {
	if b.Name != nil {
		t.Name = *b.Name
	}
	if b.Definition != nil {
		t.Definition = *b.Definition
	}
}

func (s *Server) apiReportTemplate(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.Template(r.Context(), r.Principal, id)
}

func (s *Server) apiChangeTemplate(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var b TemplateBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	t, err := s.opts.Services.Reports.Template(r.Context(), r.Principal, id)
	if err != nil {
		return nil, err
	}
	b.apply(&t)
	return s.opts.Services.Reports.SaveTemplate(r.Context(), r.Principal, t)
}

func (s *Server) apiDeleteTemplate(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return nil, s.opts.Services.Reports.DeleteTemplate(r.Context(), r.Principal, id)
}

// CopyBody names the copy of a template. Without a name it gets one.
type CopyBody struct {
	Name string `json:"name,omitempty"`
}

func (s *Server) apiCopyTemplate(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var b CopyBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.CopyTemplate(r.Context(), r.Principal, id, b.Name)
}

// PlanBody makes or changes a planned report. A field that is not sent stays as
// it is. An empty after_schedule_id or template_id takes the value away, and so
// does a cadence for the schedule, and the other way round.
type PlanBody struct {
	Name            *string                `json:"name,omitempty"`
	Definition      *core.ReportDefinition `json:"definition,omitempty"`
	TemplateID      *string                `json:"template_id,omitempty"`
	Cadence         *core.Cadence          `json:"cadence,omitempty"`
	AfterScheduleID *string                `json:"after_schedule_id,omitempty"`
	// ByHand takes cadence and schedule away: the plan runs when somebody
	// starts it.
	ByHand       *bool    `json:"by_hand,omitempty"`
	Destinations []string `json:"destinations,omitempty"`
	Attach       *bool    `json:"attach,omitempty"`
	OnlyChanges  *bool    `json:"only_changes,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
}

func (b PlanBody) apply(p *core.ReportPlan) error {
	set := func(to *bool, from *bool) {
		if from != nil {
			*to = *from
		}
	}
	if b.Name != nil {
		p.Name = *b.Name
	}
	if b.Definition != nil {
		p.Definition, p.TemplateID = *b.Definition, ""
	}
	if b.TemplateID != nil {
		if b.Definition != nil && *b.TemplateID != "" {
			return core.Invalidf("template_id", "Send a definition or a template, not both.")
		}
		p.TemplateID = *b.TemplateID
	}
	if b.Cadence != nil {
		p.Cadence, p.AfterScheduleID = b.Cadence, ""
	}
	if b.AfterScheduleID != nil {
		if b.Cadence != nil && *b.AfterScheduleID != "" {
			return core.Invalidf("after_schedule_id", "A plan runs at a time or after a scan schedule, not both.")
		}
		if p.AfterScheduleID = *b.AfterScheduleID; p.AfterScheduleID != "" {
			p.Cadence = nil
		}
	}
	if b.ByHand != nil && *b.ByHand {
		p.Cadence, p.AfterScheduleID = nil, ""
	}
	if b.Destinations != nil {
		p.Destinations = b.Destinations
	}
	set(&p.Attach, b.Attach)
	set(&p.OnlyChanges, b.OnlyChanges)
	set(&p.Enabled, b.Enabled)
	return nil
}

func (s *Server) apiCreatePlan(r *Request) (any, error) {
	var b PlanBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	p := core.ReportPlan{Enabled: true}
	if err := b.apply(&p); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.SavePlan(r.Context(), r.Principal, p)
}

func (s *Server) apiReportPlan(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.Plan(r.Context(), r.Principal, id)
}

func (s *Server) apiChangePlan(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var b PlanBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	p, err := s.opts.Services.Reports.Plan(r.Context(), r.Principal, id)
	if err != nil {
		return nil, err
	}
	if err := b.apply(&p); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.SavePlan(r.Context(), r.Principal, p)
}

func (s *Server) apiDeletePlan(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return nil, s.opts.Services.Reports.DeletePlan(r.Context(), r.Principal, id)
}

func (s *Server) apiBasket(r *Request) (any, error) {
	if err := only(Query(r.URL.Query())); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.Basket(r.Context(), r.Principal)
}

// BasketBody puts entries of one kind into the basket: ids, or for findings and
// machines everything that a filter matches.
type BasketBody struct {
	Kind core.BasketKind `json:"kind"`
	SelectionBody
}

func (s *Server) apiAddToBasket(r *Request) (any, error) {
	var b BasketBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	if len(b.IDs) > 0 && b.Filter != nil {
		return nil, core.Invalidf("ids", "Send ids or a filter, not both.")
	}
	in, err := basketInput(b.Kind, b.selection())
	if err != nil {
		return nil, err
	}
	n, err := s.opts.Services.Reports.AddToBasket(r.Context(), r.Principal, in)
	return Changed{n}, err
}

func (s *Server) apiRemoveFromBasket(r *Request) (any, error) {
	q := Query(r.URL.Query())
	if err := only(q, "kind", "id"); err != nil {
		return nil, err
	}
	n, err := s.opts.Services.Reports.RemoveFromBasket(r.Context(), r.Principal, core.BasketKind(q.Get("kind")), r.URL.Query()["id"])
	return Changed{n}, err
}

// LogoBody is a PNG or JPEG picture of at most 1 MiB.
type LogoBody struct {
	Data []byte `json:"data"`
}

func (s *Server) apiSaveLogo(r *Request) (any, error) {
	var b LogoBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.SaveLogo(r.Context(), r.Principal, b.Data)
}
