package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
)

// BuilderMaxBody is the limit for the form of a custom report: forty texts and
// a logo of 1 MiB.
const BuilderMaxBody = 3 << 20

// customReportRoutes are the pages of a custom report.
func (s *Server) customReportRoutes() []Route {
	return []Route{
		// A custom report: put together, looked at, made or saved. The basket
		// is what a user has picked for one in the lists.
		{Method: get, Pattern: "/reports/builder", Access: operator, Handler: s.reportBuilder, Page: "report-builder"},
		{Method: post, Pattern: "/reports/builder", Access: operator, MaxBody: BuilderMaxBody, Handler: s.buildReport, Page: "report-builder", Form: ReportBuilderForm{}},
		{Method: get, Pattern: "/reports/basket", Access: operator, Handler: s.reportBasket, Page: "report-basket"},
		{Method: post, Pattern: "/reports/basket", Access: operator, Handler: s.changeBasket, Form: ReportBasketForm{}},
		{Method: get, Pattern: "/reports/logos/{id}", Access: operator, Handler: s.reportLogo},
		{Method: post, Pattern: "/reports/templates/{id}/copy", Access: operator, Handler: s.copyTemplate, Form: CopyForm{}},
	}
}

// ReportBuilderForm is a custom report. Everything but its parts is in
// ReportDefinitionForm, whose Type is always "custom". The type, sections and
// columns there are not used.
//
// The lists that begin with "part" have one entry for each part, in the same
// order: the page sends every field of every part, empty or not. PartSort is a
// column, with "-" in front for the highest first. PartRows is a number or
// nothing. PartCharts is "on" or "off". PartColumns are the ticked columns of
// all parts: the place of the part, counted from 0, a space and the name of the
// column, "2 due_at".
//
// Do says what the button does. "preview" shows the page with the size of the
// report, "create" makes it, "save" stores it in the template TemplateID and
// "save_new" in a new one with the name Name. "add" puts the section Add at the
// end, "up 2", "down 2" and "remove 2" move a part or take it away, and "update"
// shows the page again with what belongs to the parts as they are now. Every
// page works without a script because of these.
type ReportBuilderForm struct {
	Name string `form:"name" json:"name"`
	Do   string `form:"do" json:"do"`
	Add  string `form:"add" json:"add"`
	ReportDefinitionForm
	CoverNote string `form:"cover_note" json:"cover_note"`
	// LogoID is a stored picture, Logo a new one, NoLogo takes it away.
	LogoID string  `form:"logo_id" json:"logo_id"`
	Logo   *Upload `form:"logo" json:"logo,omitempty"`
	NoLogo bool    `form:"no_logo" json:"no_logo"`

	Parts       []string `form:"part" also:"items" json:"part"`
	PartHeading []string `form:"part_heading" json:"part_heading"`
	PartText    []string `form:"part_text" json:"part_text"`
	PartColumns []string `form:"part_columns" json:"part_columns"`
	PartSort    []string `form:"part_sort" json:"part_sort"`
	PartGroup   []string `form:"part_group" json:"part_group"`
	PartRows    []string `form:"part_rows" json:"part_rows"`
	PartDetail  []string `form:"part_detail" json:"part_detail"`
	PartCharts  []string `form:"part_charts" json:"part_charts"`

	// What was picked one by one. FromBasket takes the basket in its place.
	PickFindings   []string `form:"pick_findings" also:"picks.findings" json:"pick_findings"`
	PickMachines   []string `form:"pick_machines" also:"picks.machines" json:"pick_machines"`
	PickDetections []string `form:"pick_detections" also:"picks.detections" json:"pick_detections"`
	PickUpdates    []string `form:"pick_updates" also:"picks.updates" json:"pick_updates"`
	FromBasket     bool     `form:"from_basket" also:"picks" json:"from_basket"`
}

func builderForm(d core.ReportDefinition) ReportBuilderForm {
	f := ReportBuilderForm{ReportDefinitionForm: definitionForm(d), CoverNote: d.CoverNote, LogoID: d.LogoID,
		PickFindings: d.Picks.Findings, PickMachines: d.Picks.Machines, PickDetections: d.Picks.Detections, PickUpdates: d.Picks.Updates}
	f.setItems(d.Items)
	return f
}

// setItems fills the fields of the parts, and items reads them. The names and
// their rules are in core/report_form.go.
func (f *ReportBuilderForm) setItems(items []core.ReportItem) {
	v := core.ReportItemValues(items)
	f.Parts, f.PartHeading, f.PartText, f.PartColumns, f.PartSort, f.PartGroup = v["part"], v["part_heading"], v["part_text"], v["part_columns"], v["part_sort"], v["part_group"]
	f.PartRows, f.PartDetail, f.PartCharts = v["part_rows"], v["part_detail"], v["part_charts"]
}

func (f ReportBuilderForm) items() ([]core.ReportItem, error) {
	return core.ReportItemsOf(url.Values{"part": f.Parts, "part_heading": f.PartHeading, "part_text": f.PartText, "part_columns": f.PartColumns, "part_sort": f.PartSort, "part_group": f.PartGroup,
		"part_rows": f.PartRows, "part_detail": f.PartDetail, "part_charts": f.PartCharts})
}

// builderDefinition is the definition of the form. Items that cannot be read
// give an error, and everything else is read all the same.
func (f ReportBuilderForm) builderDefinition() (core.ReportDefinition, error) {
	var p core.Problems
	d, err := f.definition()
	p.Add(err)
	d.Type, d.Sections, d.Columns = core.ReportCustom, nil, nil
	d.CoverNote, d.LogoID = strings.TrimSpace(f.CoverNote), f.LogoID
	d.Picks = core.ReportPicks{Findings: f.PickFindings, Machines: f.PickMachines, Detections: f.PickDetections, Updates: f.PickUpdates}
	d.Items, err = f.items()
	p.Add(err)
	return d, p.Err()
}

// ReportPartView is one part of the form as the page draws it.
type ReportPartView struct {
	// Index is the place of the part, which the buttons "up 2" and the columns
	// "2 due_at" name. First and Last have no button for one of the two ways.
	Index int  `json:"index"`
	First bool `json:"first"`
	Last  bool `json:"last"`
	// Text is true for an own text. Part then has nothing but its key.
	Text bool            `json:"text"`
	Part core.CustomPart `json:"part"`
	Item core.ReportItem `json:"item"`
	// Columns are those that can be chosen, with their labels and whether they
	// are.
	Columns []ColumnChoice `json:"columns"`
	// Problems are those of this part, by the short names heading, text,
	// columns, sort, group, rows, detail and section.
	Problems map[string]string `json:"problems"`
}

// ReportBuilderPage puts a custom report together. ?starter= begins with one of
// the starting points, ?template= changes a saved one, ?report= goes on from a
// report that was made, also from one of the nine types, and ?basket=1 takes
// what is in the basket.
type ReportBuilderPage struct {
	Form  ReportBuilderForm `json:"form"`
	Parts []ReportPartView  `json:"parts"`
	// Catalogue are the sections that can be added.
	Catalogue []core.CustomPart    `json:"catalogue"`
	Starters  []core.ReportStarter `json:"starters"`
	Choices   ReportChoices        `json:"choices"`
	// Formats are those that the report can have with its present parts.
	Formats []core.ReportFormat `json:"formats"`
	Basket  core.ReportBasket   `json:"basket"`
	// Picked names what Form picks, as the basket does.
	Picked int `json:"picked"`
	// Template is the one that "save" changes, nil without one.
	Template *core.ReportTemplate `json:"template"`
	// Preview is there after the button "preview".
	Preview  *core.ReportSize `json:"preview"`
	Problems Problems         `json:"problems"`
}

func (s *Server) builderData(r *Request, f ReportBuilderForm, preview *core.ReportSize, p Problems) (data ReportBuilderPage, err error) {
	reports := s.opts.Services.Reports
	d, _ := f.builderDefinition() // what is wrong with it is in p already
	data = ReportBuilderPage{Form: f, Parts: []ReportPartView{}, Catalogue: core.CustomParts(), Starters: core.ReportStarters(), Formats: core.ReportFormatsOf(d), Picked: d.Picks.Len(), Preview: preview, Problems: p}
	for i, x := range d.Items {
		v := ReportPartView{Index: i, First: i == 0, Last: i == len(d.Items)-1, Text: x.Section == core.ReportText, Item: x, Columns: []ColumnChoice{}, Problems: map[string]string{}}
		v.Part, _ = core.CustomPartOf(x.Section)
		for _, c := range v.Part.Columns {
			v.Columns = append(v.Columns, ColumnChoice{c, core.ReportColumnLabel(c), slices.Contains(x.Columns, c)})
		}
		begins := "items." + strconv.Itoa(i) + "."
		for field, text := range p.Fields {
			if name, ok := strings.CutPrefix(field, begins); ok {
				v.Problems[name] = text
				delete(p.Fields, field) // it stands at the part
			}
		}
		data.Parts = append(data.Parts, v)
	}
	if data.Choices, err = s.reportChoices(r); err != nil {
		return data, err
	}
	if data.Basket, err = reports.Basket(r.Context(), r.Principal); err != nil {
		return data, err
	}
	if f.TemplateID != "" {
		t, err := reports.Template(r.Context(), r.Principal, f.TemplateID)
		if err == nil {
			data.Template = &t
		} else if core.AsError(err).Code != core.CodeNotFound {
			return data, err
		}
	}
	return data, nil
}

func (s *Server) reportBuilder(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	if err := only(q, "starter", "template", "report", "basket"); err != nil {
		return err
	}
	reports := s.opts.Services.Reports
	starters := core.ReportStarters()
	names := make([]string, len(starters))
	for i, x := range starters {
		names[i] = x.Name
	}
	name, err := pick(q, "starter", names[0], names...)
	if err != nil {
		return err
	}
	d := starters[slices.Index(names, name)].Definition
	form := ReportBuilderForm{}
	switch {
	case q.Get("template") != "":
		t, err := reports.Template(r.Context(), r.Principal, q.Get("template"))
		if err != nil {
			return err
		}
		d = t.Definition.AsCustom()
		if t.Definition.Type == core.ReportCustom {
			d.TemplateID, form.Name = t.ID, t.Name
		} else {
			d.TemplateID = "" // saving it must not change what one of the nine types is
		}
	case q.Get("report") != "":
		rep, err := reports.Get(r.Context(), r.Principal, q.Get("report"))
		if err != nil {
			return err
		}
		d = rep.Definition.AsCustom()
		if rep.Definition.Type != core.ReportCustom {
			d.TemplateID = ""
		}
	}
	if d.Zone == "" {
		d.Zone = "UTC"
	}
	if d.PageSize == "" {
		d.PageSize = core.PageA4
	}
	if q.Get("basket") == "1" {
		basket, err := reports.Basket(r.Context(), r.Principal)
		if err != nil {
			return err
		}
		d.Picks = basket.Picks
	}
	full := builderForm(d)
	full.Name = form.Name
	data, err := s.builderData(r, full, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-builder", "Report builder", data)
}

func (s *Server) buildReport(w http.ResponseWriter, r *Request) error {
	var f ReportBuilderForm
	reports := s.opts.Services.Reports
	show := func(preview *core.ReportSize) error {
		data, err := s.builderData(r, f, preview, Problems{})
		if err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "report-builder", "Report builder", data)
	}
	err := readForm(r, &f)
	var d core.ReportDefinition
	if err == nil {
		err = s.takeExtras(r, &f)
	}
	if err == nil {
		var moved bool
		if moved, err = f.move(); moved && err == nil {
			return show(nil)
		}
	}
	if err == nil {
		d, err = f.builderDefinition()
	}
	if err == nil {
		switch f.Do {
		case "preview":
			var v core.ReportSize
			if v, err = reports.PreviewSize(r.Context(), r.Principal, d); err == nil {
				return show(&v)
			}
		case "create":
			var made []core.Report
			if made, err = reports.Create(r.Context(), r.Principal, d); err == nil {
				to := "/reports"
				if len(made) == 1 {
					to += "/" + made[0].ID
				}
				return done(w, r, to, "report_queued", len(made))
			}
		case "save", "save_new":
			t := core.ReportTemplate{ID: f.TemplateID, Name: strings.TrimSpace(f.Name), Definition: d}
			if f.Do == "save_new" {
				t.ID = ""
			}
			if _, err = reports.SaveTemplate(r.Context(), r.Principal, t); err == nil {
				return done(w, r, "/reports/templates", "template_saved", 1)
			}
		default:
			err = core.Invalidf("do", "Choose what to do with the report.")
		}
	}
	return s.again(w, r, err, "report-builder", "Report builder", func(p Problems) (any, error) { return s.builderData(r, f, nil, p) })
}

// takeExtras stores a new logo and reads the basket, so that the form has their
// ids when the page comes back.
func (s *Server) takeExtras(r *Request, f *ReportBuilderForm) error {
	switch {
	case f.NoLogo:
		f.LogoID, f.NoLogo, f.Logo = "", false, nil
	case f.Logo != nil:
		l, err := s.opts.Services.Reports.SaveLogo(r.Context(), r.Principal, f.Logo.Data)
		if err != nil {
			return err
		}
		f.LogoID, f.Logo = l.ID, nil
	}
	if f.FromBasket {
		basket, err := s.opts.Services.Reports.Basket(r.Context(), r.Principal)
		if err != nil {
			return err
		}
		f.PickFindings, f.PickMachines, f.PickDetections, f.PickUpdates = basket.Picks.Findings, basket.Picks.Machines, basket.Picks.Detections, basket.Picks.Updates
		f.FromBasket = false
	}
	return nil
}

// move changes the parts of the form for a button that does that. moved is false
// for the other buttons.
func (f *ReportBuilderForm) move() (moved bool, err error) {
	if _, moved, _ := core.MoveReportItems(nil, f.Do, core.ReportText); !moved {
		return false, nil
	}
	items, err := f.items()
	if err != nil {
		return true, err
	}
	if items, _, err = core.MoveReportItems(items, f.Do, f.Add); err != nil {
		return true, err
	}
	f.setItems(items)
	f.Do, f.Add = "", ""
	return true, nil
}

// ReportBasketPage is what the user has collected for a report.
type ReportBasketPage struct {
	Basket core.ReportBasket `json:"basket"`
}

func (s *Server) reportBasket(w http.ResponseWriter, r *Request) error {
	b, err := s.opts.Services.Reports.Basket(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "report-basket", "Report basket", ReportBasketPage{b})
}

// ReportBasketForm collects rows of a list for a report, or takes them out. Do
// is "add finding", "add machine", "add detection" or "add update", the same
// with "remove", or "clear". The rows are those of the selection: ids of
// findings and machines, CVEs, or the keys of updates. "All that match" is for
// findings and machines. A list can send the form with a button of its own:
// formaction="/reports/basket" name="do" value="add finding".
type ReportBasketForm struct {
	Selection
	Do string `form:"do" json:"do"`
}

func (s *Server) changeBasket(w http.ResponseWriter, r *Request) error {
	var f ReportBasketForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	reports := s.opts.Services.Reports
	what, kind, _ := strings.Cut(f.Do, " ")
	switch what {
	case "add":
		in, err := basketInput(core.BasketKind(kind), f.Selection)
		if err != nil {
			return err
		}
		n, err := reports.AddToBasket(r.Context(), r.Principal, in)
		if err != nil {
			return err
		}
		return done(w, r, back(f.Next, "/reports/basket"), "basket_added", n)
	case "remove", "clear":
		if what == "remove" && kind == "" {
			return core.Invalidf("do", "Say what is taken out.")
		}
		n, err := reports.RemoveFromBasket(r.Context(), r.Principal, core.BasketKind(kind), f.IDs)
		if err != nil {
			return err
		}
		return done(w, r, back(f.Next, "/reports/basket"), "basket_removed", n)
	}
	return core.Invalidf("do", "Choose what to do with the basket.")
}

func basketInput(kind core.BasketKind, sel Selection) (core.BasketInput, error) {
	in := core.BasketInput{Kind: kind, Refs: sel.IDs}
	if !sel.All {
		return in, nil
	}
	in.Refs = nil
	switch kind {
	case core.BasketFinding:
		f, err := sel.findings()
		in.Findings = f.Filter
		return in, err
	case core.BasketMachine:
		f, err := sel.machines()
		in.Machines = f.Filter
		return in, err
	}
	return in, core.Invalidf("all", "Everything that matches can be picked in the lists of findings and machines.")
}

// reportLogo sends the picture of one report. It was made here from its points.
func (s *Server) reportLogo(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, contentType, err := s.opts.Services.Reports.Logo(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if contentType != "image/png" && contentType != "image/jpeg" {
		return core.NotFoundf("There is no such logo.")
	}
	w.Header().Set("Content-Type", contentType)
	_, err = w.Write(data)
	return ignoreWrite(err)
}

// CopyForm names the copy of a template. Without a name it gets one.
type CopyForm struct {
	Name string `form:"name" json:"name"`
}

func (s *Server) copyTemplate(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f CopyForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	t, err := s.opts.Services.Reports.CopyTemplate(r.Context(), r.Principal, id, f.Name)
	if err != nil {
		return err
	}
	to := "/reports/templates/" + t.ID
	if t.Definition.Type == core.ReportCustom {
		to = "/reports/builder?template=" + t.ID
	}
	return done(w, r, to, "template_copied", 1)
}

// keepParts gives a definition the parts of the stored one when a page that does
// not know them sends it back. The pages of templates and plans show the fields
// of the nine types, and a custom report must not lose its parts there.
func keepParts(d *core.ReportDefinition, stored core.ReportDefinition) {
	if d.Type != core.ReportCustom || stored.Type != core.ReportCustom || len(d.Items) > 0 {
		return
	}
	d.Items, d.Picks, d.CoverNote, d.LogoID = stored.Items, stored.Picks, stored.CoverNote, stored.LogoID
	d.Sections, d.Columns = nil, nil
}
