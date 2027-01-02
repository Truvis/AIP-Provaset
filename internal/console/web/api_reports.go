package web

import (
	"net/url"
	"provaset/internal/console/core"
	"slices"
	"strconv"
	"strings"
	"time"
)

// customReportAPI are the routes of the API that came with the custom reports.
func (s *Server) customReportAPI() []Route {
	return []Route{
		{Method: get, Pattern: "/api/v1/report-catalogue", Access: viewer, Handler: s.answer(s.apiReportCatalogue), Doc: Doc{Summary: "What a report can have: types, sections of a custom report, columns, starting points and limits", Answer: ReportCatalogue{}}},
		{Method: post, Pattern: "/api/v1/reports/preview", Access: operator, Handler: s.answer(s.apiPreviewReport), Doc: Doc{Summary: "How many pages and rows a report will have. Nothing is stored", Body: core.ReportDefinition{}, Answer: core.ReportSize{}}},
		{Method: get, Pattern: "/api/v1/report-basket", Access: operator, Handler: s.answer(s.apiBasket), Doc: Doc{Summary: "What the signed-in user has picked for a report. A token has no basket", Answer: core.ReportBasket{}}},
		{Method: post, Pattern: "/api/v1/report-basket", Access: operator, Handler: s.answer(s.apiAddToBasket), Doc: Doc{Summary: "Pick findings, machines, CVEs or updates for a report", Body: BasketBody{}, Answer: Changed{}}},
		{Method: remove, Pattern: "/api/v1/report-basket", Access: operator, Handler: s.answer(s.apiRemoveFromBasket),
			Doc: Doc{Summary: "Take entries out of the basket, or all of them without a parameter", Query: []string{"kind: finding, machine, detection or update", "id: an entry of that kind. Repeat it for several"}, Answer: Changed{}}},
		{Method: post, Pattern: "/api/v1/report-logos", Access: operator, MaxBody: LogoMaxBody * 3 / 2, Handler: s.answer(s.apiSaveLogo), Doc: Doc{Summary: "Store a logo for one report. Its id goes into logo_id", Body: LogoBody{}, Answer: core.ReportLogo{}, Status: 201}},
		{Method: post, Pattern: "/api/v1/report-templates", Access: operator, Handler: s.answer(s.apiCreateTemplate), Doc: Doc{Summary: "Save a definition as a template", Body: TemplateBody{}, Answer: core.ReportTemplate{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/report-templates/{id}", Access: operator, Handler: s.answer(s.apiReportTemplate), Doc: Doc{Summary: "One report template", Answer: core.ReportTemplate{}}},
		{Method: patch, Pattern: "/api/v1/report-templates/{id}", Access: operator, Handler: s.answer(s.apiChangeTemplate), Doc: Doc{Summary: "Change the name or the definition of a template", Body: TemplateBody{}, Answer: core.ReportTemplate{}}},
		{Method: remove, Pattern: "/api/v1/report-templates/{id}", Access: operator, Handler: s.answer(s.apiDeleteTemplate), Doc: Doc{Summary: "Delete a template that no plan uses", Status: 204}},
		{Method: post, Pattern: "/api/v1/report-templates/{id}/copy", Access: operator, Handler: s.answer(s.apiCopyTemplate), Doc: Doc{Summary: "Copy a template", Body: CopyBody{}, Answer: core.ReportTemplate{}, Status: 201}},
		{Method: post, Pattern: "/api/v1/report-plans", Access: operator, Handler: s.answer(s.apiCreatePlan), Doc: Doc{Summary: "Plan a report: at a time, after a scan schedule, or by hand", Body: PlanBody{}, Answer: core.ReportPlan{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/report-plans/{id}", Access: operator, Handler: s.answer(s.apiReportPlan), Doc: Doc{Summary: "One planned report", Answer: core.ReportPlan{}}},
		{Method: patch, Pattern: "/api/v1/report-plans/{id}", Access: operator, Handler: s.answer(s.apiChangePlan), Doc: Doc{Summary: "Change a planned report", Body: PlanBody{}, Answer: core.ReportPlan{}}},
		{Method: remove, Pattern: "/api/v1/report-plans/{id}", Access: operator, Handler: s.answer(s.apiDeletePlan), Doc: Doc{Summary: "Delete a planned report. The reports that it made stay", Status: 204}},
	}
}

// ReportCatalogue is what a program can choose from.
type ReportCatalogue struct {
	// Types are the kinds of the page Reports, the two about one thing, and the nine of
	// version 1. Parts are the sections of a custom report.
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

// ReportTypeChoice is one of the nine types with its parts.
type ReportTypeChoice struct {
	Type     core.ReportType      `json:"type"`
	Label    string               `json:"label"`
	Sections []core.ReportSection `json:"sections"`
	Columns  []string             `json:"columns"`
	Formats  []core.ReportFormat  `json:"formats"`
	Period   core.ReportPeriod    `json:"period"`
}

// ColumnChoice is a column that a part can show.
type ColumnChoice struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	On    bool   `json:"on"`
}

func reportTypeChoices() []ReportTypeChoice {
	out := []ReportTypeChoice{}
	for _, t := range slices.Concat(core.ReportKinds(), []core.ReportType{core.ReportThing, core.ReportFlaw}, core.ReportTypes()) {
		out = append(out, ReportTypeChoice{Type: t, Label: core.ReportTypeLabel(t), Sections: core.ReportSections(t), Columns: append([]string{}, core.ReportColumns(t)...), Formats: core.ReportFormats(t), Period: core.DefaultPeriod(t)})
	}
	return out
}

func (s *Server) apiReportCatalogue(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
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
	if _, err := apiQuery(r); err != nil {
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
	in := core.BasketInput{Kind: b.Kind, Refs: b.IDs}
	if b.Filter != nil {
		switch b.Kind {
		case core.BasketFinding:
			sel, err := b.findings()
			if err != nil {
				return nil, err
			}
			in.Findings = sel.Filter
		case core.BasketMachine:
			sel, err := b.machines()
			if err != nil {
				return nil, err
			}
			in.Machines = sel.Filter
		default:
			return nil, core.Invalidf("filter", "A filter picks findings or machines.")
		}
	}
	n, err := s.opts.Services.Reports.AddToBasket(r.Context(), r.Principal, in)
	return Changed{n}, err
}

func (s *Server) apiRemoveFromBasket(r *Request) (any, error) {
	q, err := apiQuery(r, "kind", "id")
	if err != nil {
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

// readReportFilter reads the filter of the list, for the API.
func readReportFilter(q url.Values, now time.Time) (core.ReportFilter, error) {
	var f core.ReportFilter
	var problems core.Problems
	for name, values := range q {
		v := strings.TrimSpace(values[0])
		if v == "" || slices.Contains(core.PageParameters(), name) {
			continue
		}
		switch name {
		case "q":
			f.Query = v
		case "type":
			if f.Type = core.ReportType(v); !slices.Contains(core.AllReportTypes(), f.Type) {
				problems.Addf("type", "There is no type of report %q.", core.Visible(v, 40))
			}
		case "covers":
			if f.Covers = core.ReportCover(v); !slices.Contains(core.ReportCovers(), f.Covers) {
				problems.Addf("covers", "A report covers all machines, an owner, a tag or a machine.")
			}
		case "by":
			if v == "planned" {
				yes := true
				f.Planned = &yes
			} else {
				f.By = v
			}
		case "plan":
			if f.PlanID = v; !core.ValidID(v) {
				problems.Addf("plan", "This is no planned report.")
			}
		case "since":
			today := core.DayOf(now).Time()
			switch v {
			case "7":
				f.Since = today.AddDate(0, 0, -6)
			case "30":
				f.Since = today.AddDate(0, 0, -29)
			case "year":
				f.Since = time.Date(today.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
			default:
				problems.Addf("since", "Choose 7, 30 or year.")
			}
		case "run":
			ms, err := strconv.ParseInt(v, 10, 64)
			if err != nil || ms <= 0 {
				problems.Addf("run", "This is no run of a report.")
				continue
			}
			f.Run = time.UnixMilli(ms).UTC()
		default:
			problems.Addf(name, "The list of reports has no filter %q.", core.Visible(name, 40))
		}
	}
	return f, problems.Err()
}
