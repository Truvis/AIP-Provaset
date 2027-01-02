package web

import (
	"cmp"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// Reports, Templates: saved definitions and brands. Reports, Planned: what is
// made by itself.

// plainBrand is the name of the look without a brand of one's own.
func (s *Server) plainBrand() string { return brand.Name + ", no logo" }

// libraryPage is the data of pages/report-templates.html.
type libraryPage struct {
	Templates []templateRow
	Brands    []brandRow
	Plain     string
	Types     []typeRow
	TypesN    string
}

type templateRow struct {
	ID, Name, Type, Sections, Brand, Used, Href, Use string
	Files                                            []string
}

type brandRow struct {
	core.Brand
	Used   string
	Colour Swatch
	Logo   string
}

type typeRow struct{ Type, Name, Answer, Icon string }

// typeIcons are the signs of the types of reports.
var typeIcons = map[core.ReportType]string{core.ReportExecutive: "manage", core.ReportTechnical: "findings", core.ReportRemediation: "fixes", core.ReportChanges: "route", core.ReportClosed: "v-resolved", core.ReportTargets: "calendar", core.ReportAccepted: "v-accepted",
	core.ReportCoverage: "eye", core.ReportEvidence: "audit"}

// formatList are the names of the files of a report, one for each.
func formatList(list []core.ReportFormat) []string {
	var out []string
	for _, f := range sortedFormats(list) {
		name, _, _ := formatText(f)
		out = append(out, name)
	}
	return out
}

// sectionsText says how many of the sections of a type are on, the first and
// the last one of every report included.
func sectionsText(d core.ReportDefinition) string {
	if d.Type == core.ReportCustom {
		return count(len(d.Items), "part", "parts")
	}
	all := len(core.ReportSections(d.Type)) + 2
	on := len(d.Sections) + 2
	if len(d.Sections) == 0 {
		on = all
	}
	return num(on) + " of " + num(all)
}

func (s *Server) reportLibrary(w http.ResponseWriter, r *Request) error {
	templates, err := s.allTemplates(r)
	if err != nil {
		return err
	}
	brands, err := s.allBrands(r)
	if err != nil {
		return err
	}
	plans, err := s.allPlans(r)
	if err != nil {
		return err
	}
	page := libraryPage{Plain: s.plainBrand()}
	names, uses := map[string]string{"": page.Plain}, map[string]int{}
	for _, b := range brands {
		names[b.ID] = core.Visible(b.Name, 100)
	}
	for _, t := range templates {
		uses[t.Definition.BrandID]++
		planned := 0
		for _, x := range plans {
			if x.TemplateID == t.ID {
				planned++
			}
		}
		row := templateRow{ID: t.ID, Name: core.Visible(t.Name, 100), Type: core.ReportTypeLabel(t.Definition.Type), Sections: sectionsText(t.Definition), Files: formatList(t.Definition.Formats), Brand: cmp.Or(names[t.Definition.BrandID], "Deleted"),
			Href: "/reports/templates/" + t.ID, Use: "/reports/new?template=" + t.ID}
		if t.Definition.Type == core.ReportCustom {
			row.Href, row.Use = builderPath("template", t.ID), builderPath("template", t.ID)
		}
		if planned > 0 {
			row.Used = count(planned, "plan", "plans")
		}
		page.Templates = append(page.Templates, row)
	}
	for _, b := range brands {
		row := brandRow{Brand: b, Colour: swatch(cmp.Or(b.Accent, "#101b21"))}
		if n := uses[b.ID]; n > 0 {
			row.Used = count(n, "template", "templates")
		}
		if b.LogoType != "" {
			row.Logo = "/reports/brands/logo/" + b.ID
		}
		page.Brands = append(page.Brands, row)
	}
	for _, t := range core.ReportTypes() {
		page.Types = append(page.Types, typeRow{string(t), core.ReportTypeLabel(t), reportAnswers[t], typeIcons[t]})
	}
	page.TypesN = countWord(len(page.Types))
	return s.Render(w, r, http.StatusOK, "report-templates", "Templates and brands", page)
}

// ---------- one template ----------

// templatePage is the data of pages/report-template.html.
type templatePage struct {
	Form     *Form
	New      bool
	Template core.ReportTemplate
	Type     string
	Plans    []Segment
	Sections []Section
	On       string
	Order    string
	Shown    core.ReportType
	Formats  []Choice
	Fields   map[string]Field
	Updates  bool // it has an order of updates
	Action   string
	Stop     string
	By       string
}

func (s *Server) templateNew(w http.ResponseWriter, r *Request) error {
	t := core.ReportType(cmp.Or(r.URL.Query().Get("from"), string(core.ReportExecutive)))
	if !slices.Contains(core.ReportTypes(), t) {
		return core.Invalidf("from", "There is no type of report %q.", core.Visible(string(t), 40))
	}
	d, err := s.usualDefinition(r, t)
	if err != nil {
		return err
	}
	form := NewForm(nil)
	if err := s.fillDefinition(r, form, d); err != nil {
		return err
	}
	return s.templateForm(w, r, http.StatusOK, form, core.ReportTemplate{Definition: d}, "")
}

func (s *Server) templateOf(r *Request) (core.ReportTemplate, error) {
	id, err := r.PathID()
	if err != nil {
		return core.ReportTemplate{}, err
	}
	return s.opts.Services.Reports.Template(r.Context(), r.Principal, id)
}

func (s *Server) templateView(w http.ResponseWriter, r *Request) error {
	t, err := s.templateOf(r)
	if err != nil {
		return err
	}
	if path := formOf(t.Definition, "template", t.ID); path != "" {
		SeeOther(w, r, path)
		return nil
	}
	form := NewForm(url.Values{"name": {t.Name}})
	if err := s.fillDefinition(r, form, t.Definition); err != nil {
		return err
	}
	return s.templateForm(w, r, http.StatusOK, form.Stored(templateWhole(t), templateShared), t, "")
}

func templateWhole(t core.ReportTemplate) url.Values { return wholeOf(t.Name, t.Definition) }

var templateShared = wholeShared("this template")

// templateForm shows a template. t is the stored one, the form what is on the
// page.
func (s *Server) templateForm(w http.ResponseWriter, r *Request, status int, form *Form, t core.ReportTemplate, stop string) error {
	kind := t.Definition.Type
	page := templatePage{Form: form, New: t.ID == "", Template: t, Type: core.ReportTypeLabel(kind), Shown: kind, Updates: kind == core.ReportRemediation, Action: "/reports/templates", Stop: stop, By: core.Visible(cmp.Or(t.CreatedBy.DisplayName, t.CreatedBy.Name, "the console"), 60)}
	form.Name("name", "name", "the name")
	s.nameReportFields(form)
	page.Sections, page.Order = reportSections(form, kind)
	on := 0
	for _, x := range page.Sections {
		on += map[bool]int{true: 1}[x.On || x.Fixed]
	}
	page.On = num(on) + " of " + num(len(page.Sections)) + " are on."
	page.Formats = formatChoices(form, kind)
	var shared reportFormPage
	if err := s.reportScope(r, form, &shared); err != nil {
		return err
	}
	look, err := s.lookFields(r, form)
	if err != nil {
		return err
	}
	page.Fields = shared.Fields
	for _, f := range append(look, form.Field(Field{ID: "name", Label: "Name", MaxLength: 100, Required: true})) {
		page.Fields[f.ID] = f
	}
	title := "New template"
	if !page.New {
		title, page.Action = core.Visible(t.Name, 100), "/reports/templates/"+t.ID
		plans, err := s.allPlans(r)
		if err != nil {
			return err
		}
		for _, x := range plans {
			if x.TemplateID == t.ID {
				page.Plans = append(page.Plans, Segment{Text: core.Visible(x.Name, 100), Href: "/reports/plans/" + x.ID})
			}
		}
	}
	return s.Render(w, r, status, "report-template", titleOf(form, title), page)
}

func (s *Server) templateCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	t := core.ReportType(form.Get("type"))
	if !slices.Contains(core.ReportTypes(), t) {
		return core.Invalidf("type", "Choose a type of report.")
	}
	d, err := s.usualDefinition(r, t)
	if err != nil {
		return err
	}
	return s.templateSave(w, r, form, core.ReportTemplate{Definition: d})
}

func (s *Server) templateChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	t, err := s.templateOf(r)
	if err != nil {
		return err
	}
	return s.templateSave(w, r, form, t)
}

// templateSave stores what the form has. What this form does not show, such as
// the title and the period, stays as it is in the template.
func (s *Server) templateSave(w http.ResponseWriter, r *Request, form *Form, old core.ReportTemplate) error {
	kind := old.Definition.Type
	form.Values.Set("type", string(kind))
	if form.Is("do", "delete") && old.ID != "" {
		return s.templateDrop(w, r, old)
	}
	if path := formOf(old.Definition, "template", old.ID); path != "" { // this form does not know its parts
		SeeOther(w, r, path)
		return nil
	}
	if move(form) {
		return s.templateForm(w, r, http.StatusOK, form, old, "")
	}
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	if form.Lead = "The template was not saved."; old.ID != "" && !form.Is("do", "copy") && !form.Rebase(templateWhole(old), templateShared) {
		return s.templateForm(w, r, http.StatusConflict, form, old, "")
	}
	t := old
	t.Name = form.Get("name")
	d := &t.Definition
	read, err := s.readDefinition(r, form)
	if err != nil {
		return err // this form has no field that could be wrong here
	}
	d.Sections, d.Columns, d.Formats, d.Verdicts, d.BrandID, d.PageSize, d.Zone, d.Handling = read.Sections, read.Columns, read.Formats, read.Verdicts, read.BrandID, read.PageSize, read.Zone, read.Handling
	if kind == core.ReportRemediation {
		d.UpdateOrder = read.UpdateOrder
	}
	if form.Is("do", "copy") {
		t.ID = ""
	}
	made, err := reports.SaveTemplate(ctx, p, t)
	if form.Refuse(taken(err, "name")) {
		return s.templateForm(w, r, statusOf(err), form, old, "")
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "The template " + core.Visible(made.Name, 100) + " is saved.", Href: "/reports/new?template=" + made.ID, Link: "Make a report from it"}
	return s.Done(w, r, "/reports/templates/"+made.ID, f)
}

func (s *Server) templateDelete(w http.ResponseWriter, r *Request) error {
	t, err := s.templateOf(r)
	if err != nil {
		return err
	}
	return s.templateDrop(w, r, t)
}

func (s *Server) templateDrop(w http.ResponseWriter, r *Request, t core.ReportTemplate) error {
	err := s.opts.Services.Reports.DeleteTemplate(r.Context(), r.Principal, t.ID)
	if errors.Is(err, core.ErrConflict) && formOf(t.Definition, "template", t.ID) == "" {
		form := NewForm(url.Values{"name": {t.Name}})
		if err := s.fillDefinition(r, form, t.Definition); err != nil {
			return err
		}
		return s.templateForm(w, r, http.StatusConflict, form, t, core.AsError(err).Message)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/reports/templates", Flash{Lead: "The template " + core.Visible(t.Name, 100) + " is deleted.", Text: "Reports that were made from it stay."})
}

// ---------- one brand ----------

// brandPage is the data of pages/report-brand.html.
type brandPage struct {
	Form     *Form
	New      bool
	Brand    core.Brand
	Used     string
	Look     brandLook
	Fields   map[string]Field
	NoLogo   bool
	Hide     bool
	Default  bool
	Action   string
	Stop     string
	Darker   Swatch // a colour that works, when the chosen one does not
	HasLogo  bool
	Unstored bool // a picture was chosen and is not in the drawing yet
}

// brandLook is the top of the first page of a report in small.
type brandLook struct {
	Name, By, Contact, Logo string
	Colour                  Swatch
}

func (s *Server) brandNew(w http.ResponseWriter, r *Request) error {
	return s.brandForm(w, r, http.StatusOK, brandFormOf(core.Brand{Accent: "#0a48b3"}), core.Brand{}, "")
}

func (s *Server) brandOf(r *Request) (core.Brand, error) {
	id, err := r.PathID()
	if err != nil {
		return core.Brand{}, err
	}
	return s.opts.Services.Reports.Brand(r.Context(), r.Principal, id)
}

func (s *Server) brandView(w http.ResponseWriter, r *Request) error {
	b, err := s.brandOf(r)
	if err != nil {
		return err
	}
	form := brandFormOf(b)
	return s.brandForm(w, r, http.StatusOK, form.Stored(form.Values, brandShared), b, "")
}

var brandShared = []Shared{{Key: "name", Words: "the name"}, {Key: "for", Words: "the line Prepared for"}, {Key: "by", Words: "the line Prepared by"}, {Key: "contact", Words: "the contact line"}, {Key: "foot", Words: "the line at the foot"}, {Key: "colour", Words: "the colour"},
	{Key: "tag", Words: "the tag"}, {Key: "noname", Words: "whether the name of the product stands in it", Box: true}, {Key: "default", Words: "whether it is the usual brand", Box: true}}

func brandFormOf(b core.Brand) *Form {
	v := url.Values{"name": {b.Name}, "for": {b.PreparedFor}, "by": {b.PreparedBy}, "contact": {b.Contact}, "foot": {b.Footer}, "colour": {b.Accent}, "tag": {b.Tag}}
	if b.HideProduct {
		v.Set("noname", "1")
	}
	if b.Default {
		v.Set("default", "1")
	}
	return NewForm(v)
}

func brandFrom(form *Form, old core.Brand) core.Brand {
	b := old
	b.Name, b.PreparedFor, b.PreparedBy, b.Contact, b.Footer = form.Get("name"), form.Get("for"), form.Get("by"), form.Get("contact"), form.Get("foot")
	b.Accent, b.Tag, b.HideProduct, b.Default = strings.ToLower(form.Get("colour")), form.Get("tag"), form.Has("noname"), form.Has("default")
	return b
}

func (s *Server) brandForm(w http.ResponseWriter, r *Request, status int, form *Form, b core.Brand, stop string) error {
	for _, x := range [][3]string{{"name", "name", "the name"}, {"for", "prepared_for", "the line Prepared for"}, {"by", "prepared_by", "the line Prepared by"}, {"contact", "contact", "the contact line"}, {"foot", "footer", "the line at the foot"}, {"logo", "logo", "the logo"}, {"colour", "accent", "the colour"}, {"tag", "tag", "the tag"}} {
		form.Name(x[0], x[1], x[2])
	}
	page := brandPage{Form: form, New: b.ID == "", Brand: b, NoLogo: form.Has("nologo"), Hide: form.Has("noname"), Default: form.Has("default"), Action: "/reports/brands", Stop: stop, HasLogo: b.LogoType != ""}
	page.Look = brandLook{Name: core.Visible(form.Get("name"), 100), By: core.Visible(form.Get("by"), 200), Contact: core.Visible(form.Get("contact"), 200), Colour: swatch(form.Get("colour"))}
	if page.HasLogo && !page.NoLogo {
		page.Look.Logo = "/reports/brands/logo/" + b.ID
	}
	hint := "At least " + contrastText(core.MinAccentContrast) + " to 1 is needed. It colours the head of the first page and the names of the sections. Charts keep their own colours, so that red always means exposed."
	if c, err := core.ContrastToWhite(form.Get("colour")); err == nil {
		hint = "Contrast on white " + contrastText(c) + " to 1. " + hint
		if c < core.MinAccentContrast {
			page.Darker = darker(form.Get("colour"))
		}
	}
	tags, err := s.opts.Services.Machines.Tags(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	options, known := []Option{{Value: "", Text: "Any machine"}}, form.Get("tag") == ""
	for _, t := range tags {
		options = append(options, Option{Value: t.Tag, Text: core.Visible(t.Tag, 60)})
		known = known || t.Tag == form.Get("tag")
	}
	if !known {
		options = append(options, Option{Value: form.Get("tag"), Text: core.Visible(form.Get("tag"), 60) + ", on no machine now"})
	}
	page.Fields = fieldsOf(form, Field{ID: "name", Label: "Name", MaxLength: 100, Required: true}, Field{ID: "for", Label: "Prepared for", MaxLength: 200}, Field{ID: "by", Label: "Prepared by", MaxLength: 200}, Field{ID: "contact", Label: "Contact line", MaxLength: 200}, Field{ID: "foot", Label: "Line at the foot of each page", MaxLength: 200},
		Field{ID: "logo", Label: "Logo", Type: "file", Accept: "image/png,image/jpeg", Hint: "PNG or JPEG, at most 1 MB and 2,000 by 2,000 pixels. The console draws the picture again, so nothing hidden in the file gets through."},
		Field{ID: "colour", Label: "Colour, as #rrggbb", InputClass: "mono", MaxLength: 7, Plain: true, Hint: hint},
		Field{ID: "tag", Label: "Reports on machines with this tag", Type: "select", Options: options, Hint: "Useful when you make reports for several customers: each tag gets its own brand."})
	title := "New brand"
	if !page.New {
		title, page.Action = "Brand "+core.Visible(b.Name, 100), "/reports/brands/"+b.ID
		templates, err := s.allTemplates(r)
		if err != nil {
			return err
		}
		n := 0
		for _, t := range templates {
			n += map[bool]int{true: 1}[t.Definition.BrandID == b.ID]
		}
		if page.Used = "No template uses it"; n > 0 {
			page.Used = count(n, "template uses it", "templates use it")
		}
	}
	return s.Render(w, r, status, "report-brand", titleOf(form, title), page)
}

// contrastText writes a contrast with one digit and never rounds it up.
func contrastText(c float64) string {
	tenths := int(math.Floor(c * 10))
	return itoa(tenths/10) + "." + itoa(tenths%10)
}

// darker makes a colour darker, step by step, until it can be read on white.
func darker(colour string) Swatch {
	rgb := [3]float64{}
	for i := range rgb {
		rgb[i] = float64(hexByte(colour[1+2*i : 3+2*i]))
	}
	for share := 0.98; share > 0; share -= 0.02 {
		out := "#"
		for _, c := range rgb {
			out += hexText(int(c * share))
		}
		if c, err := core.ContrastToWhite(out); err == nil && c >= core.MinAccentContrast {
			return Swatch(out)
		}
	}
	return "#000000"
}

const hexDigits = "0123456789abcdef"

func hexByte(s string) int {
	n := 0
	for _, c := range strings.ToLower(s) {
		n = n*16 + max(strings.IndexRune(hexDigits, c), 0)
	}
	return n
}

func hexText(n int) string { return string([]byte{hexDigits[n>>4&15], hexDigits[n&15]}) }

// brandUpload reads the form of a brand, which has a file.
func brandUpload(r *Request) (*Form, []byte, error) {
	if err := r.ParseMultipartForm(LogoMaxBody); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return nil, nil, badForm(err)
	}
	form := NewForm(r.PostForm)
	if r.MultipartForm == nil {
		return form, nil, nil
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["logo"]
	if len(files) == 0 || files[0].Size == 0 {
		return form, nil, nil
	}
	f, err := files[0].Open()
	if err != nil {
		return nil, nil, badForm(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, LogoMaxBody))
	return form, data, err
}

func (s *Server) brandCreate(w http.ResponseWriter, r *Request) error {
	form, logo, err := brandUpload(r)
	if err != nil {
		return err
	}
	return s.brandSave(w, r, form, logo, core.Brand{})
}

func (s *Server) brandChange(w http.ResponseWriter, r *Request) error {
	form, logo, err := brandUpload(r)
	if err != nil {
		return err
	}
	b, err := s.brandOf(r)
	if err != nil {
		return err
	}
	return s.brandSave(w, r, form, logo, b)
}

func (s *Server) brandSave(w http.ResponseWriter, r *Request, form *Form, logo []byte, old core.Brand) error {
	switch form.Get("do") {
	case "preview":
		if len(logo) > 0 {
			form.Lead = "The new logo is not in the picture."
			form.Refuse(core.Invalidf("logo", "It is drawn when the brand is saved. Choose the file again, a browser does not keep it."))
		}
		return s.brandForm(w, r, http.StatusOK, form, old, "")
	case "delete":
		if old.ID != "" {
			return s.brandDrop(w, r, old)
		}
	}
	if form.Lead = "The brand was not saved."; old.ID != "" && !form.Rebase(brandFormOf(old).Values, brandShared, map[string]string{"noname": yesNo(!old.HideProduct), "default": yesNo(old.Default)}) {
		return s.brandForm(w, r, http.StatusConflict, form, old, "")
	}
	in := core.BrandInput{Brand: brandFrom(form, old)}
	switch {
	case form.Has("nologo"):
		in.Logo = []byte{}
	case len(logo) > 0:
		in.Logo = logo
	case old.ID == "":
		in.Logo = []byte{}
	}
	b, err := s.opts.Services.Reports.SaveBrand(r.Context(), r.Principal, in)
	if form.Refuse(taken(err, "name")) {
		return s.brandForm(w, r, statusOf(err), form, old, "")
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/reports/brands/"+b.ID, Flash{Lead: "The brand " + core.Visible(b.Name, 100) + " is saved.", Text: "Reports that were made stay as they are."})
}

func (s *Server) brandDelete(w http.ResponseWriter, r *Request) error {
	b, err := s.brandOf(r)
	if err != nil {
		return err
	}
	return s.brandDrop(w, r, b)
}

func (s *Server) brandDrop(w http.ResponseWriter, r *Request, b core.Brand) error {
	err := s.opts.Services.Reports.DeleteBrand(r.Context(), r.Principal, b.ID)
	if errors.Is(err, core.ErrConflict) {
		return s.brandForm(w, r, http.StatusConflict, brandFormOf(b), b, core.AsError(err).Message)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/reports/templates", Flash{Lead: "The brand " + core.Visible(b.Name, 100) + " is deleted.", Text: "Reports that were made keep how they look."})
}

// brandLogo sends the logo that the console has drawn again. Its type is one
// of two, whatever the store says.
func (s *Server) brandLogo(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, kind, err := s.opts.Services.Reports.BrandLogo(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if kind != "image/png" && kind != "image/jpeg" {
		return core.NotFoundf("This brand has no logo.")
	}
	w.Header().Set("Content-Type", kind)
	_, err = w.Write(data)
	return ignoreWrite(err)
}

// ---------- planned reports ----------

// plansPage is the data of pages/report-plans.html.
type plansPage struct {
	Lead  string
	Plans []planRow
	Note  *undelivered
	Admin bool
	Empty *Empty
}

type planRow struct {
	ID, Name, Type string
	When, Zone     string
	After          *Segment
	Next           time.Time
	Last           *Mark
	To             string
	Enabled        bool
}

// lastRun is what became of the last run of a plan.
type lastRun struct {
	At      time.Time
	Reports []core.Report
	Sent    []core.ReportDelivery
}

func (s *Server) lastRunOf(r *Request, id string) (lastRun, error) {
	var out lastRun
	reports := s.opts.Services.Reports
	list, err := reports.Find(r.Context(), r.Principal, core.ReportFilter{PlanID: id}, core.Page{Limit: core.MaxPageSize})
	if err != nil || len(list.Items) == 0 {
		return out, err
	}
	out.At = list.Items[0].CreatedAt
	var ids []string
	for _, x := range list.Items {
		if x.CreatedAt.Equal(out.At) {
			out.Reports = append(out.Reports, x)
			ids = append(ids, x.ID)
		}
	}
	out.Sent, err = reports.Sent(r.Context(), r.Principal, core.SentFilter{ReportIDs: ids})
	return out, err
}

// mark says in a few words how the last run went.
func (x lastRun) mark(now time.Time, planned time.Time) *Mark {
	if len(x.Reports) == 0 {
		if planned.IsZero() {
			return nil
		}
		return &Mark{Text: "Ran " + moment(now.UTC(), planned), Icon: "check"}
	}
	failed, making, missed := 0, 0, map[string]bool{}
	for _, r := range x.Reports {
		failed += map[bool]int{true: 1}[r.State == core.ReportFailed]
		making += map[bool]int{true: 1}[r.State == core.ReportQueued || r.State == core.ReportRunning]
	}
	for _, d := range x.Sent {
		if d.Problem() {
			missed[d.ReportID] = true
		}
	}
	switch {
	case failed > 0:
		return &Mark{Text: num(failed) + " of " + num(len(x.Reports)) + " not made", Icon: "alert", Kind: "attend"}
	case making > 0:
		return &Mark{Text: "Being made", Icon: "again"}
	case len(missed) > 0:
		return &Mark{Text: num(len(missed)) + " of " + num(len(x.Reports)) + " not delivered", Icon: "alert", Kind: "attend"}
	case len(x.Sent) > 0:
		return &Mark{Text: "Sent " + moment(now.UTC(), x.At), Icon: "check"}
	}
	return &Mark{Text: "Made " + moment(now.UTC(), x.At), Icon: "check"}
}

// destinationNames are the names of the destinations by their id.
func (s *Server) destinationNames(r *Request) (map[string]core.DestinationRef, error) {
	list, err := s.opts.Services.Reports.Destinations(r.Context(), r.Principal)
	out := map[string]core.DestinationRef{}
	for _, d := range list {
		out[d.ID] = d
	}
	return out, err
}

func namesOf(ids []string, known map[string]core.DestinationRef) string {
	var out []string
	for _, id := range ids {
		if d, ok := known[id]; ok {
			out = append(out, core.Visible(d.Name, 60))
		} else {
			out = append(out, "a deleted destination")
		}
	}
	if len(out) == 0 {
		return "Nobody"
	}
	return strings.Join(out, ", ")
}

// whenOf says when a plan runs. After a schedule it is a link.
func (s *Server) whenOf(r *Request, x core.ReportPlan) (string, *Segment, error) {
	switch {
	case x.Cadence != nil:
		return cadenceText(*x.Cadence), nil, nil
	case x.AfterScheduleID == "":
		return "Only when somebody runs it", nil, nil
	}
	schedule, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, x.AfterScheduleID)
	if errors.Is(err, core.ErrNotFound) {
		return "After a scan schedule that is gone", nil, nil
	}
	return "After", &Segment{Text: core.Visible(schedule.Name, 100), Href: "/schedules/" + schedule.ID}, err
}

func (s *Server) planList(w http.ResponseWriter, r *Request) error {
	plans, err := s.allPlans(r)
	if err != nil {
		return err
	}
	page := plansPage{Admin: r.Principal.Roles.Has(core.RoleAdmin)}
	if len(plans) == 0 {
		page.Empty = &Empty{Icon: "calendar", Head: "No report is planned", Text: "A planned report is made by itself, every week or after a scan schedule, and the people who need it get a link. When a run fails, you get a message.",
			Actions: []Button{{Href: "/reports/new?type=remediation&scope=each&when=plan", Text: "Plan the fixes for each owner", Icon: "calendar", Main: true}, {Href: "/reports/new?type=executive&when=plan", Text: "Plan a management report"}}}
		return s.Render(w, r, http.StatusOK, "report-plans", "Planned reports", page)
	}
	names, err := s.destinationNames(r)
	if err != nil {
		return err
	}
	on := 0
	for _, x := range plans {
		on += map[bool]int{true: 1}[x.Enabled]
		row := planRow{ID: x.ID, Name: core.Visible(x.Name, 100), Type: core.ReportTypeLabel(x.Definition.Type), Next: x.NextRunAt, To: namesOf(x.Destinations, names), Enabled: x.Enabled}
		if !x.Enabled {
			row.Next = time.Time{}
		}
		if row.When, row.After, err = s.whenOf(r, x); err != nil {
			return err
		}
		if x.Definition.PerOwner {
			row.Type += ", one for each owner"
		}
		if x.Cadence != nil && x.Cadence.Kind != core.CadenceHours { // the city stands below
			row.Zone = cityOf(x.Cadence.Zone)
			row.When = strings.TrimSuffix(row.When, " "+row.Zone)
		}
		last, err := s.lastRunOf(r, x.ID)
		if err != nil {
			return err
		}
		row.Last = last.mark(r.Now, x.LastRunAt)
		page.Plans = append(page.Plans, row)
	}
	page.Lead = sentence(countWord(on)) + " of " + num(len(plans)) + " " + map[bool]string{true: "is", false: "are"}[on == 1] + " on."
	if next, _ := nextPlans(r.Now, plans, 1); len(next) > 0 {
		for _, x := range plans {
			if "/reports/plans/"+x.ID == next[0].Href {
				when := "on " + x.NextRunAt.UTC().Format("Monday")
				if n := days(r.Now, x.NextRunAt); n == 0 {
					when = "today"
				} else if n > 6 {
					when = "on " + x.NextRunAt.UTC().Format("2 January")
				}
				page.Lead += " The next one is made " + when + "."
			}
		}
	}
	if page.Note, err = s.lastUndelivered(r); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-plans", "Planned reports", page)
}

// planPage is the data of pages/report-plan.html.
type planPage struct {
	Plan       core.ReportPlan
	Bar        Bar
	Name       string
	After      *Segment
	Next       string
	Text       string
	Last       lastRun
	Head       string
	Rows       []planReport
	PerOwner   bool
	Definition []Pair
	Delivery   []Pair
	Earlier    []earlierRun
	Kept       int
}

// planReport is one report of the last run.
type planReport struct {
	Name, Href                 string
	Machines, Updates, Exposed int
	Known                      bool
	State                      []Mark
	Error                      string
}

type earlierRun struct {
	At            time.Time
	Href          string
	State         Mark
	Reports       int
	Open, Exposed int
	Known         bool
}

func (s *Server) planOf(r *Request) (core.ReportPlan, error) {
	id, err := r.PathID()
	if err != nil {
		return core.ReportPlan{}, err
	}
	return s.opts.Services.Reports.Plan(r.Context(), r.Principal, id)
}

func (s *Server) planView(w http.ResponseWriter, r *Request) error {
	x, err := s.planOf(r)
	if err != nil {
		return err
	}
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	page := planPage{Plan: x, Name: core.Visible(x.Name, 100), Bar: Bar{Back: "/reports/plans", BackText: "Planned", What: "planned report", Here: core.Visible(x.Name, 100)}, Kept: s.opts.ReportDays}
	plans, err := s.allPlans(r)
	if err != nil {
		return err
	}
	var ids []string
	for _, y := range plans {
		ids = append(ids, y.ID)
	}
	page.Bar.place(ids, x.ID, "/reports/plans/")
	d := x.Definition
	from := Pair{}
	if x.TemplateID != "" {
		t, err := reports.Template(ctx, p, x.TemplateID)
		if err != nil {
			return err
		}
		d, from = t.Definition, Pair{Name: "Template", Text: core.Visible(t.Name, 100), Href: "/reports/templates/" + t.ID}
	}
	page.PerOwner = d.PerOwner
	when, after, err := s.whenOf(r, x)
	if err != nil {
		return err
	}
	page.After = after
	switch {
	case !x.Enabled:
		page.Next, page.Text = "It is switched off.", "No report is made by itself until somebody switches it on."
	case x.Cadence != nil && !x.NextRunAt.IsZero():
		at := x.NextRunAt
		where := "UTC"
		if loc, err := time.LoadLocation(x.Cadence.Zone); err == nil {
			at, where = at.In(loc), "in "+cityOf(x.Cadence.Zone)
		} else {
			at = at.UTC()
		}
		page.Next = "The next run is on " + at.Format("Monday, 2 January, at 15:04") + " " + where + "."
	case after != nil:
		page.Next = "It runs when the scan of the schedule has ended."
	default:
		page.Next = "It runs only when somebody presses the button."
	}
	names, err := s.destinationNames(r)
	if err != nil {
		return err
	}
	if x.Enabled && len(x.Destinations) > 0 {
		page.Text = "A message with a link goes to " + namesOf(x.Destinations, names) + ". Whoever opens it signs in first."
		if x.Attach {
			page.Text = "The files go to " + namesOf(x.Destinations, names) + " as an attachment."
		}
	} else if x.Enabled {
		page.Text = "Nobody gets a message. The report stands in the list."
	}
	page.Definition = []Pair{{Name: "Type", Text: core.ReportTypeLabel(d.Type)}, {Name: "Covers", Text: reportCovers(d, "", 0)}, {Name: "Sections", Text: sectionsText(d)}, {Name: "Files", Text: formatNames(d.Formats)}}
	if d.Period.Kind != core.PeriodNone {
		page.Definition = append(page.Definition, Pair{Name: "Period", Text: periodText(d.Period)})
	}
	look := Pair{Name: "Brand", Text: s.plainBrand()}
	if d.BrandID != "" {
		b, err := reports.Brand(ctx, p, d.BrandID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if look.Text = "Deleted since then"; err == nil {
			look.Text, look.Href = core.Visible(b.Name, 100), "/reports/brands/"+b.ID
		}
	}
	page.Definition = append(page.Definition, look, Pair{Name: "Page", Text: map[bool]string{true: "Letter", false: "A4"}[d.PageSize == core.PageLetter] + ", " + core.Visible(cmp.Or(d.Zone, "UTC"), 60)})
	if from.Name != "" {
		page.Definition = append(page.Definition, from)
	}
	page.Definition = append(page.Definition, Pair{Name: "When", Text: when})
	if after != nil {
		page.Definition[len(page.Definition)-1] = Pair{Name: "When", Text: "After " + after.Text, Href: after.Href}
	}
	page.Definition = append(page.Definition, Pair{Name: "Planned by", Text: core.Visible(cmp.Or(x.CreatedBy.DisplayName, x.CreatedBy.Name), 60), Sub: longDay(x.CreatedAt)})
	page.Delivery = []Pair{{Name: "To", Text: namesOf(x.Destinations, names)}}
	if len(x.Destinations) > 0 {
		page.Delivery = append(page.Delivery, Pair{Name: "With", Text: map[bool]string{true: "The files", false: "A link, no file"}[x.Attach]}, Pair{Name: "Only when", Text: map[bool]string{true: "Something changed", false: "Always"}[x.OnlyChanges]})
	}
	if page.Last, err = s.lastRunOf(r, x.ID); err != nil {
		return err
	}
	page.Head = "No report was made yet"
	if len(page.Last.Reports) > 0 {
		page.Head = runHead(page.Last)
		for _, y := range page.Last.Reports {
			page.Rows = append(page.Rows, newPlanReport(d, y, page.Last.Sent))
		}
		slices.SortStableFunc(page.Rows, func(a, b planReport) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	}
	if page.Earlier, err = s.earlierRuns(r, x.ID, page.Last.At); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-plan", page.Name, page)
}

// runHead says in one line how the last run went.
func runHead(x lastRun) string {
	head := "The run of " + x.At.UTC().Format("2 January")
	failed, refused := 0, map[string]bool{}
	for _, r := range x.Reports {
		failed += btoi(r.State == core.ReportFailed)
	}
	for _, d := range x.Sent {
		if d.Problem() {
			refused[d.ReportID] = true
		}
	}
	switch {
	case failed > 0:
		return head + ": " + countWord(failed) + plural(failed, " report was not made", " reports were not made")
	case len(refused) > 0:
		return head + ": " + countWord(len(refused)) + plural(len(refused), " message was not delivered", " messages were not delivered")
	}
	return head
}

func newPlanReport(d core.ReportDefinition, x core.Report, sent []core.ReportDelivery) planReport {
	row := planReport{Name: core.Visible(x.Definition.Title, 200), Href: "/reports/" + x.ID}
	if d.PerOwner {
		row.Name = cmp.Or(core.Visible(x.Owner, 100), "No owner")
	}
	if o := x.Outline; o != nil {
		row.Known, row.Machines, row.Updates, row.Exposed = true, o.Machines, o.Updates, o.Exposed
	}
	switch x.State {
	case core.ReportFailed:
		row.State = append(row.State, Mark{Text: "Not made", Icon: "alert", Kind: "attend"})
	case core.ReportQueued, core.ReportRunning:
		row.State = append(row.State, Mark{Text: "Being made", Icon: "again"})
	}
	for _, m := range sent {
		if m.ReportID != x.ID {
			continue
		}
		mark := Mark{Text: core.Visible(m.DestinationName, 60), Icon: "check"}
		switch {
		case m.Problem():
			mark.Icon, mark.Kind = "alert", "attend"
			row.Error = core.Visible(m.LastError, 300)
		case m.State == core.DeliveryPending:
			mark.Icon, mark.Kind = "clock", "off"
		}
		row.State = append(row.State, mark)
	}
	return row
}

// earlierRuns are the runs before the last one whose reports still exist.
func (s *Server) earlierRuns(r *Request, id string, last time.Time) ([]earlierRun, error) {
	list, err := s.opts.Services.Reports.Find(r.Context(), r.Principal, core.ReportFilter{PlanID: id}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	var out []earlierRun
	for _, x := range list.Items {
		if !x.CreatedAt.Before(last) {
			continue
		}
		if n := len(out); n == 0 || !out[n-1].At.Equal(x.CreatedAt) {
			if len(out) == 10 {
				break
			}
			run := earlierRun{At: x.CreatedAt, Href: "/reports/" + x.ID, State: Mark{Text: "Made", Icon: "check"}}
			if x.Definition.PerOwner {
				run.Href = address("/reports", url.Values{"run": {strconv.FormatInt(x.CreatedAt.UnixMilli(), 10)}})
			}
			out = append(out, run)
		}
		run := &out[len(out)-1]
		run.Reports++
		if x.State == core.ReportFailed {
			run.State = Mark{Text: "Not all were made", Icon: "alert", Kind: "attend"}
		}
		if o := x.Outline; o != nil {
			run.Known = true
			run.Open += o.Open
			run.Exposed += o.Exposed
		}
	}
	return out, nil
}

func (s *Server) planCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Values.Set("when", "plan")
	return s.reportSent(w, r, form, nil)
}

func (s *Server) planChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	x, err := s.planOf(r)
	if err != nil {
		return err
	}
	if do := form.Get("do"); do == "on" || do == "off" {
		x.Enabled = do == "on"
		if _, err := s.opts.Services.Reports.SavePlan(r.Context(), r.Principal, x); err != nil {
			return err
		}
		f := Flash{Lead: core.Visible(x.Name, 100) + " is switched on."}
		if !x.Enabled {
			f = Flash{Lead: core.Visible(x.Name, 100) + " is switched off.", Text: "The reports that were made stay."}
		}
		return s.Done(w, r, "/reports/plans/"+x.ID, f)
	}
	def := x.Definition
	if x.TemplateID != "" {
		t, err := s.opts.Services.Reports.Template(r.Context(), r.Principal, x.TemplateID)
		if err != nil {
			return err
		}
		def = t.Definition
	}
	if path := formOf(def, "plan", x.ID); path != "" { // this form does not know its parts
		SeeOther(w, r, path)
		return nil
	}
	return s.reportSent(w, r, form, &x)
}

func (s *Server) planRun(w http.ResponseWriter, r *Request) error {
	x, err := s.planOf(r)
	if err != nil {
		return err
	}
	made, err := s.opts.Services.Reports.RunPlan(r.Context(), r.Principal, x.ID)
	if e := core.AsError(err); e != nil && (e.Code == core.CodeInvalid || e.Code == core.CodeConflict) {
		return s.Done(w, r, "/reports/plans/"+x.ID, Flash{Lead: "No report was made.", Text: e.Message, Stop: true})
	}
	if err != nil {
		return err
	}
	return s.reportsMade(w, r, made)
}

func (s *Server) planDelete(w http.ResponseWriter, r *Request) error {
	x, err := s.planOf(r)
	if err != nil {
		return err
	}
	if err := s.opts.Services.Reports.DeletePlan(r.Context(), r.Principal, x.ID); err != nil {
		return err
	}
	return s.Done(w, r, "/reports/plans", Flash{Lead: "The planned report " + core.Visible(x.Name, 100) + " is deleted.", Text: "The reports that were made stay."})
}
