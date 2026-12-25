package web

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// ReportsPage lists reports, the last one first.
type ReportsPage struct {
	Reports []core.Report `json:"reports"`
	Next    string        `json:"next,omitempty"`
}

func (s *Server) reports(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Reports.List(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "reports", "Reports", ReportsPage{Reports: list.Items, Next: next(r, list.Next)})
}

// ReportsForm acts on several reports. Do is keep, release or delete.
type ReportsForm struct {
	IDs  []string `form:"ids" json:"ids"`
	Do   string   `form:"do" json:"do"`
	Next string   `form:"next" json:"next,omitempty"`
}

func (s *Server) changeReports(w http.ResponseWriter, r *Request) error {
	var f ReportsForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	return s.doReports(w, r, f)
}

func (s *Server) doReports(w http.ResponseWriter, r *Request, f ReportsForm) error {
	reports := s.opts.Services.Reports
	keep := func(id string) error { return reports.Keep(r.Context(), r.Principal, id, f.Do == "keep") }
	var action func(id string) error
	var notice string
	switch f.Do {
	case "keep":
		action, notice = keep, "report_kept"
	case "release":
		action, notice = keep, "report_released"
	case "delete":
		action, notice = func(id string) error { return reports.Delete(r.Context(), r.Principal, id) }, "report_deleted"
	default:
		return core.Invalidf("do", "Choose what to do with the report.")
	}
	if len(f.IDs) == 0 || len(f.IDs) > core.MaxPageSize {
		return core.Invalidf("ids", "Select 1 to %d reports.", core.MaxPageSize)
	}
	for i, id := range f.IDs {
		if err := action(id); err != nil {
			if e := core.AsError(err); i > 0 && e.Code != core.CodeInternal {
				return &core.Error{Code: e.Code, Message: core.Plural(i, "report is", "reports are") + " done. Then: " + e.Message, Err: e.Err}
			}
			return err
		}
	}
	return done(w, r, back(f.Next, "/reports"), notice, len(f.IDs))
}

// ReportDefinitionForm is what a report shall have in it, for a new report, a
// template and a plan. Covers is "all", "machines", "tags" or "owners", and
// Values names them. Period is a core.PeriodKind or "" for the state now.
type ReportDefinitionForm struct {
	Type       string   `form:"type" json:"type"`
	Title      string   `form:"title" json:"title"`
	Intro      string   `form:"intro" json:"intro"`
	Handling   string   `form:"handling" json:"handling"`
	Covers     string   `form:"covers" also:"scope" json:"covers"`
	Machines   []string `form:"machine_ids" json:"machine_ids"`
	Tags       []string `form:"tags" json:"tags"`
	Owners     []string `form:"owners" json:"owners"`
	PerOwner   bool     `form:"per_owner" json:"per_owner"`
	Verdicts   []string `form:"verdicts" json:"verdicts"`
	Priorities []string `form:"priorities" json:"priorities"`
	KEVOnly    bool     `form:"kev_only" json:"kev_only"`
	Period     string   `form:"period" json:"period"`
	Days       int      `form:"days" json:"days"`
	From       Date     `form:"from" json:"from"`
	To         Date     `form:"to" json:"to"`
	FromScan   string   `form:"from_scan" json:"from_scan"`
	ToScan     string   `form:"to_scan" json:"to_scan"`
	Sections   []string `form:"sections" json:"sections"`
	Columns    []string `form:"columns" json:"columns"`
	Formats    []string `form:"formats" json:"formats"`
	Zone       string   `form:"report_zone" also:"zone" json:"report_zone"`
	PageSize   string   `form:"page_size" json:"page_size"`
	BrandID    string   `form:"brand_id" json:"brand_id"`
	TemplateID string   `form:"template_id" json:"template_id"`
}

func strs[T ~string](in []T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(v)
	}
	return out
}

func typed[T ~string](in []string) []T {
	var out []T
	for _, v := range in {
		out = append(out, T(v))
	}
	return out
}

func definitionForm(d core.ReportDefinition) ReportDefinitionForm {
	f := ReportDefinitionForm{Type: string(d.Type), Title: d.Title, Intro: d.Intro, Handling: d.Handling, Covers: "all", Machines: d.Scope.Machines, Tags: d.Scope.Tags, Owners: d.Scope.Owners,
		PerOwner: d.PerOwner, Verdicts: strs(d.Verdicts), Priorities: strs(d.Priorities), KEVOnly: d.KEVOnly, Period: string(d.Period.Kind), Days: d.Period.Days, From: dateOf(d.Period.From),
		FromScan: d.Period.FromScan, ToScan: d.Period.ToScan, Sections: d.Sections, Columns: d.Columns, Formats: strs(d.Formats), Zone: d.Zone, PageSize: string(d.PageSize), BrandID: d.BrandID, TemplateID: d.TemplateID}
	if !d.Period.To.IsZero() { // the end is the first moment after the last day
		f.To = dateOf(d.Period.To.Add(-time.Second))
	}
	switch {
	case len(d.Scope.Machines) > 0:
		f.Covers = "machines"
	case len(d.Scope.Tags) > 0:
		f.Covers = "tags"
	case len(d.Scope.Owners) > 0:
		f.Covers = "owners"
	}
	return f
}

func (f ReportDefinitionForm) definition() (core.ReportDefinition, error) {
	d := core.ReportDefinition{Type: core.ReportType(f.Type), Formats: typed[core.ReportFormat](f.Formats), Title: strings.TrimSpace(f.Title), Intro: strings.TrimSpace(f.Intro), Handling: strings.TrimSpace(f.Handling),
		Sections: f.Sections, Columns: f.Columns, Verdicts: typed[model.Verdict](f.Verdicts), Priorities: typed[model.Level](f.Priorities), KEVOnly: f.KEVOnly,
		Zone: strings.TrimSpace(f.Zone), PageSize: core.PageSize(f.PageSize), PerOwner: f.PerOwner, TemplateID: f.TemplateID, BrandID: f.BrandID,
		Period: core.ReportPeriod{Kind: core.PeriodKind(f.Period)}}
	switch d.Period.Kind {
	case core.PeriodDays:
		d.Period.Days = f.Days
	case core.PeriodDates:
		d.Period.From = f.From.Start()
		if f.To != "" {
			d.Period.To = f.To.Start().AddDate(0, 0, 1)
		}
	case core.PeriodScans:
		d.Period.FromScan, d.Period.ToScan = f.FromScan, f.ToScan
	}
	switch f.Covers {
	case "all", "":
	case "machines":
		d.Scope.Machines = f.Machines
	case "tags":
		d.Scope.Tags = f.Tags
	case "owners":
		d.Scope.Owners = f.Owners
	default:
		return d, core.Invalidf("covers", "A report covers all machines, some machines, tags or owners.")
	}
	if f.Covers != "" && f.Covers != "all" && d.Scope.All() {
		return d, core.Invalidf("covers", "Choose at least one.")
	}
	return d, nil
}

// ReportChoices is what the forms for reports, templates and plans offer.
type ReportChoices struct {
	Types     []ReportTypeChoice    `json:"types"`
	Templates []core.ReportTemplate `json:"templates"`
	Brands    []core.Brand          `json:"brands"`
	Tags      []core.TagCount       `json:"tags"`
	Owners    []string              `json:"owners"`
	Machines  []core.Machine        `json:"machines"`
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

func (s *Server) reportChoices(r *Request) (c ReportChoices, err error) {
	c.Types = reportTypeChoices()
	all := core.Page{Limit: core.MaxPageSize}
	templates, err := s.opts.Services.Reports.Templates(r.Context(), r.Principal, all)
	if err != nil {
		return c, err
	}
	brands, err := s.opts.Services.Reports.Brands(r.Context(), r.Principal, all)
	if err != nil {
		return c, err
	}
	c.Templates, c.Brands = templates.Items, brands.Items
	if c.Tags, err = s.opts.Services.Machines.Tags(r.Context(), r.Principal); err != nil {
		return c, err
	}
	if c.Owners, err = s.opts.Services.Findings.Owners(r.Context(), r.Principal); err != nil {
		return c, err
	}
	c.Machines, err = s.machineChoice(r)
	return c, err
}

// ReportNewPage asks for a report. ?type= picks a type and ?template= a
// template to start from. ?machine= makes the report of one machine.
type ReportNewPage struct {
	Form     ReportDefinitionForm `json:"form"`
	Choices  ReportChoices        `json:"choices"`
	Problems Problems             `json:"problems"`
}

func (s *Server) reportNewData(r *Request, f ReportDefinitionForm, p Problems) (data ReportNewPage, err error) {
	data = ReportNewPage{Form: f, Problems: p}
	data.Choices, err = s.reportChoices(r)
	return data, err
}

// startDefinition is the form of a type before somebody changes it.
func startDefinition(t core.ReportType) core.ReportDefinition {
	formats := core.ReportFormats(t)
	d := core.ReportDefinition{Type: t, Title: core.ReportTypeLabel(t), Period: core.DefaultPeriod(t), Zone: "UTC", PageSize: core.PageA4}
	for _, want := range []core.ReportFormat{core.FormatPDF, core.FormatHTML, core.FormatZIP} {
		if slices.Contains(formats, want) {
			d.Formats = append(d.Formats, want)
		}
	}
	return d
}

func (s *Server) reportNew(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	if err := only(q, "type", "template", "machine"); err != nil {
		return err
	}
	kind, err := pick(q, "type", string(core.ReportExecutive), strs(core.ReportTypes())...)
	if err != nil {
		return err
	}
	d := startDefinition(core.ReportType(kind))
	if id := q.Get("template"); id != "" {
		t, err := s.opts.Services.Reports.Template(r.Context(), r.Principal, id)
		if err != nil {
			return err
		}
		if t.Definition.Type == core.ReportCustom {
			SeeOther(w, r, "/reports/builder?template="+t.ID)
			return nil
		}
		d = t.Definition
		d.TemplateID = t.ID
	}
	if m := q.Get("machine"); m != "" {
		d.Scope.Machines = []string{m}
	}
	data, err := s.reportNewData(r, definitionForm(d), Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-new", "New report", data)
}

func (s *Server) createReport(w http.ResponseWriter, r *Request) error {
	var f ReportDefinitionForm
	err := readForm(r, &f)
	var made []core.Report
	if err == nil {
		var d core.ReportDefinition
		if d, err = f.definition(); err == nil {
			made, err = s.opts.Services.Reports.Create(r.Context(), r.Principal, d)
		}
	}
	if err != nil {
		return s.again(w, r, err, "report-new", "New report", func(p Problems) (any, error) { return s.reportNewData(r, f, p) })
	}
	to := "/reports"
	if len(made) == 1 {
		to += "/" + made[0].ID
	}
	return done(w, r, to, "report_queued", len(made))
}

// ReportPage is one report with its files. Formats are those that it can have:
// one that is missing in Report.Files is made when somebody asks for it.
type ReportPage struct {
	Report   core.Report          `json:"report"`
	Formats  []core.ReportFormat  `json:"formats"`
	Sections []core.ReportSection `json:"sections"`
	Plan     *core.ReportPlan     `json:"plan,omitempty"`
}

func (s *Server) report(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	rep, err := s.opts.Services.Reports.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	data := ReportPage{Report: rep, Formats: core.ReportFormatsOf(rep.Definition), Sections: core.ReportSections(rep.Definition.Type)}
	for _, x := range rep.Definition.Items {
		part, _ := core.CustomPartOf(x.Section)
		title := x.Heading
		if title == "" {
			title = part.Title
		}
		data.Sections = append(data.Sections, core.ReportSection{Name: x.Section, Title: title})
	}
	if len(rep.Definition.Sections) > 0 {
		data.Sections = slices.DeleteFunc(data.Sections, func(x core.ReportSection) bool { return !slices.Contains(rep.Definition.Sections, x.Name) })
	}
	if rep.PlanID != "" && r.Principal.Roles.Has(core.RoleOperator) {
		plan, err := s.opts.Services.Reports.Plan(r.Context(), r.Principal, rep.PlanID)
		if e := core.AsError(err); e == nil {
			data.Plan = &plan
		} else if e.Code != core.CodeNotFound {
			return err
		}
	}
	return s.Render(w, r, http.StatusOK, "report", core.Visible(rep.Definition.Title, 200), data)
}

// ReportForm acts on one report. Do is keep, release or delete.
type ReportForm struct {
	Do string `form:"do" json:"do"`
}

func (s *Server) changeReport(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f ReportForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	to := "/reports/" + id
	if f.Do == "delete" {
		to = "/reports"
	}
	return s.doReports(w, r, ReportsForm{IDs: []string{id}, Do: f.Do, Next: to})
}

// reportFile sends one file. It is always a download: a report is a document of
// its own with its own styles, and the console never shows it as one of its
// pages.
func (s *Server) reportFile(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	format, err := r.PathFormat()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	file, err := s.opts.Services.Reports.Download(r.Context(), r.Principal, id, format, &b)
	if err != nil {
		return err
	}
	w.Header().Set("Provaset-SHA256", file.SHA256)
	s.download(w, file.Name, format.ContentType())
	_, err = slow(w, r).Write(b.Bytes())
	return ignoreWrite(err)
}

// ReportTemplatesPage lists templates and brands next to the built-in types.
type ReportTemplatesPage struct {
	Templates []core.ReportTemplate `json:"templates"`
	Next      string                `json:"next,omitempty"`
	Brands    []core.Brand          `json:"brands"`
	Types     []ReportTypeChoice    `json:"types"`
}

func (s *Server) reportTemplates(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Reports.Templates(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	c, err := s.reportChoices(r)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-templates", "Templates and brands", ReportTemplatesPage{Templates: list.Items, Next: next(r, list.Next), Brands: c.Brands, Types: c.Types})
}

// TemplateForm is a name and a definition.
type TemplateForm struct {
	Name string `form:"name" json:"name"`
	ReportDefinitionForm
}

// ReportTemplatePage makes or changes a template. Template is nil for a new
// one: POST /reports/templates makes it.
type ReportTemplatePage struct {
	Template *core.ReportTemplate `json:"template"`
	Form     TemplateForm         `json:"form"`
	Choices  ReportChoices        `json:"choices"`
	Problems Problems             `json:"problems"`
}

func (s *Server) templateData(r *Request, id string, f *TemplateForm, p Problems) (data ReportTemplatePage, err error) {
	data.Problems = p
	if id != "" {
		t, err := s.opts.Services.Reports.Template(r.Context(), r.Principal, id)
		if err != nil {
			return data, err
		}
		data.Template = &t
		if f == nil {
			f = &TemplateForm{Name: t.Name, ReportDefinitionForm: definitionForm(t.Definition)}
		}
	}
	if f == nil {
		f = &TemplateForm{ReportDefinitionForm: definitionForm(startDefinition(core.ReportExecutive))}
	}
	data.Form = *f
	data.Choices, err = s.reportChoices(r)
	return data, err
}

func (s *Server) reportTemplateNew(w http.ResponseWriter, r *Request) error {
	data, err := s.templateData(r, "", nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-template", "New template", data)
}

func (s *Server) reportTemplate(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.templateData(r, id, nil, Problems{})
	if err != nil {
		return err
	}
	if data.Template.Definition.Type == core.ReportCustom {
		SeeOther(w, r, "/reports/builder?template="+id)
		return nil
	}
	return s.Render(w, r, http.StatusOK, "report-template", core.Visible(data.Template.Name, 100), data)
}

// optionalID is the id of the path, "" on a route that makes something new.
func optionalID(r *Request) (string, error) {
	if r.PathValue("id") == "" {
		return "", nil
	}
	return r.PathID()
}

func (s *Server) saveTemplate(w http.ResponseWriter, r *Request) error {
	id, err := optionalID(r)
	if err != nil {
		return err
	}
	var f TemplateForm
	if err = readForm(r, &f); err == nil {
		var d core.ReportDefinition
		if d, err = f.definition(); err == nil {
			_, err = s.opts.Services.Reports.SaveTemplate(r.Context(), r.Principal, core.ReportTemplate{ID: id, Name: strings.TrimSpace(f.Name), Definition: d})
		}
	}
	if err != nil {
		return s.again(w, r, err, "report-template", "Template", func(p Problems) (any, error) { return s.templateData(r, id, &f, p) })
	}
	return done(w, r, "/reports/templates", "template_saved", 1)
}

// deleteOne answers a form with one button that deletes something.
func (s *Server) deleteOne(delete func(r *Request, id string) error, to, notice string) Handler {
	return func(w http.ResponseWriter, r *Request) error {
		id, err := r.PathID()
		if err != nil {
			return err
		}
		if err := readForm(r, &struct{}{}); err != nil {
			return err
		}
		if err := delete(r, id); err != nil {
			return err
		}
		return done(w, r, to, notice, 1)
	}
}

func (s *Server) deleteTemplate(r *Request, id string) error {
	return s.opts.Services.Reports.DeleteTemplate(r.Context(), r.Principal, id)
}

func (s *Server) deleteBrand(r *Request, id string) error {
	return s.opts.Services.Reports.DeleteBrand(r.Context(), r.Principal, id)
}

func (s *Server) deletePlan(r *Request, id string) error {
	return s.opts.Services.Reports.DeletePlan(r.Context(), r.Principal, id)
}

// BrandsPage lists the senders of reports.
type BrandsPage struct {
	Brands []core.Brand `json:"brands"`
	Next   string       `json:"next,omitempty"`
}

func (s *Server) brands(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Reports.Brands(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-brands", "Brands", BrandsPage{Brands: list.Items, Next: next(r, list.Next)})
}

// BrandForm is a sender. Logo is a PNG or JPEG file, NoLogo takes the stored
// one away.
type BrandForm struct {
	Name        string  `form:"name" json:"name"`
	PreparedFor string  `form:"prepared_for" json:"prepared_for"`
	PreparedBy  string  `form:"prepared_by" json:"prepared_by"`
	Contact     string  `form:"contact" json:"contact"`
	Footer      string  `form:"footer" json:"footer"`
	Accent      string  `form:"accent" json:"accent"`
	Tag         string  `form:"tag" json:"tag"`
	HideProduct bool    `form:"hide_product" json:"hide_product"`
	Logo        *Upload `form:"logo" json:"logo,omitempty"`
	NoLogo      bool    `form:"no_logo" json:"no_logo"`
}

// BrandPage makes or changes a brand. Brand is nil for a new one. The logo of
// a stored one is at /reports/brands/logo/{id}.
type BrandPage struct {
	Brand    *core.Brand     `json:"brand"`
	Form     BrandForm       `json:"form"`
	Tags     []core.TagCount `json:"tags"`
	Problems Problems        `json:"problems"`
}

func (s *Server) brandData(r *Request, id string, f *BrandForm, p Problems) (data BrandPage, err error) {
	data.Problems = p
	if id != "" {
		b, err := s.opts.Services.Reports.Brand(r.Context(), r.Principal, id)
		if err != nil {
			return data, err
		}
		data.Brand = &b
		if f == nil {
			f = &BrandForm{Name: b.Name, PreparedFor: b.PreparedFor, PreparedBy: b.PreparedBy, Contact: b.Contact, Footer: b.Footer, Accent: b.Accent, Tag: b.Tag, HideProduct: b.HideProduct}
		}
	}
	if f != nil {
		data.Form = *f
	}
	data.Tags, err = s.opts.Services.Machines.Tags(r.Context(), r.Principal)
	return data, err
}

func (s *Server) brandNew(w http.ResponseWriter, r *Request) error {
	data, err := s.brandData(r, "", nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-brand", "New brand", data)
}

func (s *Server) brand(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.brandData(r, id, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-brand", core.Visible(data.Brand.Name, 100), data)
}

func (s *Server) saveBrand(w http.ResponseWriter, r *Request) error {
	id, err := optionalID(r)
	if err != nil {
		return err
	}
	var f BrandForm
	if err = readForm(r, &f); err == nil {
		in := core.BrandInput{Brand: core.Brand{ID: id, Name: strings.TrimSpace(f.Name), PreparedFor: f.PreparedFor, PreparedBy: f.PreparedBy, Contact: f.Contact, Footer: f.Footer,
			Accent: strings.TrimSpace(f.Accent), Tag: strings.TrimSpace(f.Tag), HideProduct: f.HideProduct}}
		switch {
		case f.NoLogo:
			in.Logo = []byte{}
		case f.Logo != nil:
			in.Logo = f.Logo.Data
		}
		_, err = s.opts.Services.Reports.SaveBrand(r.Context(), r.Principal, in)
	}
	if err != nil {
		return s.again(w, r, err, "report-brand", "Brand", func(p Problems) (any, error) { return s.brandData(r, id, &f, p) })
	}
	return done(w, r, "/reports/brands", "brand_saved", 1)
}

// brandLogo sends a logo. The service has made the picture new from its
// pixels, so it is a picture and nothing else.
func (s *Server) brandLogo(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, contentType, err := s.opts.Services.Reports.BrandLogo(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if contentType != "image/png" && contentType != "image/jpeg" {
		return core.NotFoundf("This brand has no logo.")
	}
	w.Header().Set("Content-Type", contentType)
	_, err = w.Write(data)
	return ignoreWrite(err)
}

// ReportPlansPage lists the planned reports.
type ReportPlansPage struct {
	Plans        []core.ReportPlan     `json:"plans"`
	Next         string                `json:"next,omitempty"`
	Destinations []core.DestinationRef `json:"destinations"`
}

func (s *Server) reportPlans(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Reports.Plans(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	to, err := s.opts.Services.Reports.Destinations(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-plans", "Planned reports", ReportPlansPage{Plans: list.Items, Next: next(r, list.Next), Destinations: to})
}

// PlanForm plans a report. When is "cadence", "schedule" (after a scan
// schedule, AfterScheduleID) or "hand". With a template (UseTemplate) the
// definition is that of the template at each run.
type PlanForm struct {
	Name            string `form:"name" json:"name"`
	When            string `form:"when" json:"when"`
	AfterScheduleID string `form:"after_schedule_id" json:"after_schedule_id"`
	CadenceForm
	UseTemplate  bool     `form:"use_template" json:"use_template"`
	Destinations []string `form:"destinations" json:"destinations"`
	Attach       bool     `form:"attach" json:"attach"`
	OnlyChanges  bool     `form:"only_changes" json:"only_changes"`
	Enabled      bool     `form:"enabled" json:"enabled"`
	ReportDefinitionForm
}

func (f PlanForm) plan(id string) (core.ReportPlan, error) {
	p := core.ReportPlan{ID: id, Name: strings.TrimSpace(f.Name), Destinations: f.Destinations, Attach: f.Attach, OnlyChanges: f.OnlyChanges, Enabled: f.Enabled}
	var problems core.Problems
	switch f.When {
	case "cadence":
		c, err := f.cadence()
		problems.Add(err)
		p.Cadence = &c
	case "schedule":
		if p.AfterScheduleID = f.AfterScheduleID; p.AfterScheduleID == "" {
			problems.Addf("after_schedule_id", "Choose the schedule.")
		}
	case "hand":
	default:
		problems.Addf("when", "Choose when the report is made.")
	}
	if f.UseTemplate {
		p.TemplateID = f.TemplateID
	} else {
		var err error
		p.Definition, err = f.definition()
		problems.Add(err)
	}
	return p, problems.Err()
}

// ReportPlanPage makes or changes a plan. Plan is nil for a new one, which
// ?template= begins with a saved definition.
type ReportPlanPage struct {
	Plan         *core.ReportPlan      `json:"plan"`
	Form         PlanForm              `json:"form"`
	Runs         []time.Time           `json:"runs"`
	Choices      ReportChoices         `json:"choices"`
	Schedules    []core.Schedule       `json:"schedules"`
	Destinations []core.DestinationRef `json:"destinations"`
	Problems     Problems              `json:"problems"`
}

func (s *Server) planData(r *Request, id string, f *PlanForm, p Problems) (data ReportPlanPage, err error) {
	data.Problems, data.Runs = p, []time.Time{}
	if id != "" {
		plan, err := s.opts.Services.Reports.Plan(r.Context(), r.Principal, id)
		if err != nil {
			return data, err
		}
		data.Plan = &plan
		if f == nil {
			f = &PlanForm{Name: plan.Name, When: "hand", AfterScheduleID: plan.AfterScheduleID, Destinations: plan.Destinations, Attach: plan.Attach, OnlyChanges: plan.OnlyChanges, Enabled: plan.Enabled,
				UseTemplate: plan.TemplateID != "", ReportDefinitionForm: definitionForm(plan.Definition), CadenceForm: CadenceForm{Weekdays: []int{}}}
			if plan.TemplateID != "" {
				f.ReportDefinitionForm = definitionForm(startDefinition(core.ReportExecutive))
				f.TemplateID = plan.TemplateID
			}
			if plan.Cadence != nil {
				f.When, f.CadenceForm = "cadence", cadenceForm(*plan.Cadence)
			} else if plan.AfterScheduleID != "" {
				f.When = "schedule"
			}
		}
	}
	if f == nil {
		f = &PlanForm{When: "cadence", CadenceForm: CadenceForm{Kind: string(core.CadenceMonthly), Day: 1, Time: "07:00", Zone: "UTC", Weekdays: []int{}}, Enabled: true, Destinations: []string{},
			ReportDefinitionForm: definitionForm(startDefinition(core.ReportExecutive))}
	}
	data.Form = *f
	if f.When == "cadence" {
		if c, err := f.cadence(); err == nil {
			data.Runs = runs(c, r.Now)
		}
	}
	if data.Choices, err = s.reportChoices(r); err != nil {
		return data, err
	}
	schedules, err := s.opts.Services.Schedules.List(r.Context(), r.Principal, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return data, err
	}
	data.Schedules = schedules.Items
	data.Destinations, err = s.opts.Services.Reports.Destinations(r.Context(), r.Principal)
	return data, err
}

func (s *Server) planNew(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	if err := only(q, "template"); err != nil {
		return err
	}
	data, err := s.planData(r, "", nil, Problems{})
	if err != nil {
		return err
	}
	if id := q.Get("template"); id != "" {
		t, err := s.opts.Services.Reports.Template(r.Context(), r.Principal, id)
		if err != nil {
			return err
		}
		data.Form.UseTemplate, data.Form.TemplateID, data.Form.Name = true, t.ID, t.Name
	}
	return s.Render(w, r, http.StatusOK, "report-plan", "New plan", data)
}

func (s *Server) plan(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.planData(r, id, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-plan", core.Visible(data.Plan.Name, 100), data)
}

func (s *Server) savePlan(w http.ResponseWriter, r *Request) error {
	id, err := optionalID(r)
	if err != nil {
		return err
	}
	var f PlanForm
	if err = readForm(r, &f); err == nil {
		var plan core.ReportPlan
		plan, err = f.plan(id)
		if err == nil && id != "" && plan.TemplateID == "" {
			var old core.ReportPlan
			if old, err = s.opts.Services.Reports.Plan(r.Context(), r.Principal, id); err == nil {
				keepParts(&plan.Definition, old.Definition)
			}
		}
		if err == nil {
			_, err = s.opts.Services.Reports.SavePlan(r.Context(), r.Principal, plan)
		}
	}
	if err != nil {
		return s.again(w, r, err, "report-plan", "Plan", func(p Problems) (any, error) { return s.planData(r, id, &f, p) })
	}
	return done(w, r, "/reports/plans", "plan_saved", 1)
}

func (s *Server) runPlan(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	made, err := s.opts.Services.Reports.RunPlan(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return done(w, r, "/reports", "report_queued", len(made))
}
