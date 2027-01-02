package web

import (
	"cmp"
	"net/http"
	"net/url"
	"strings"

	"provaset/internal/console/core"
)

// Templates: what somebody chose for a report, under a name.

// templatePage is the data of areas/reports/report-template.html.
type templatePage struct {
	Form   *Form
	New    bool
	ID     string
	Head   string
	Action string
	Name   Field
	Hidden []Hidden
	Facts  []Pair
	Back   string
	Stop   string // why it cannot be deleted
}

var templateShared = wholeShared("this template")

func (s *Server) templateOf(r *Request) (core.ReportTemplate, error) {
	id, err := r.PathID()
	if err != nil {
		return core.ReportTemplate{}, err
	}
	return s.opts.Services.Reports.Template(r.Context(), r.Principal, id)
}

func (s *Server) templateNew(w http.ResponseWriter, r *Request) error {
	return s.templateForm(w, r, http.StatusOK, nil, core.ReportTemplate{}, "")
}

func (s *Server) templateView(w http.ResponseWriter, r *Request) error {
	t, err := s.templateOf(r)
	if err != nil {
		return err
	}
	return s.templateForm(w, r, http.StatusOK, nil, t, "")
}

func (s *Server) templateForm(w http.ResponseWriter, r *Request, status int, form *Form, t core.ReportTemplate, stop string) error {
	page := templatePage{New: t.ID == "", ID: t.ID, Head: "Keep as template", Action: "/reports/templates", Stop: stop}
	if !page.New {
		page.Head, page.Action = core.Visible(t.Name, 100), "/reports/templates/"+t.ID
	}
	if form == nil {
		v := url.Values{"name": {t.Name}}
		for k, list := range r.URL.Query() {
			v[k] = list
		}
		if v.Has(planEdit) { // somebody came from a plan, and this name is the one of the plan
			v.Set("name", t.Name)
			delete(v, seenField)
		}
		if !page.New && !r.URL.Query().Has("type") {
			v.Set("type", baseTemplate+":"+t.ID)
		}
		form = NewForm(v)
		if !page.New {
			form.Stored(wholeOf(t.Name, t.Definition), templateShared)
		}
	}
	form.Name("name", "name", "the name")
	c, err := s.readChoice(r, form.Values)
	if err == nil {
		err = s.nameChoice(r, &c)
	}
	if err != nil && !form.Refused && !form.Refuse(err) {
		return err
	}
	if c.Def.Type == "" {
		return core.NotFoundf("There is no such template.")
	}
	page.Form = form
	page.Name = form.Field(Field{ID: "name", Label: "Name", Required: true, MaxLength: 100, Placeholder: core.Visible(c.Def.Title, 100), Focus: page.New})
	for _, name := range []string{"type", "of", "on", "part", "brand", "who", "time", "sev", "ans", "kind", "attacked", "late", "for", "file"} {
		for _, v := range c.query()[name] {
			page.Hidden = append(page.Hidden, Hidden{name, v})
		}
	}
	page.Back = address("/reports", c.query())
	page.Facts = []Pair{{Name: "Report", Text: core.ReportTypeLabel(c.Def.Type)}, {Name: "Contents", Text: partWords(c.Def)}, {Name: "File", Text: formatWords(c.Def.Formats)}}
	return s.Render(w, r, status, "report-template", titleOf(form, page.Head), page)
}

// partWords names the contents of a report.
func partWords(d core.ReportDefinition) string {
	var out []string
	for _, x := range core.ReportSections(d.Type) {
		for _, name := range d.Sections {
			if name == x.Name {
				out = append(out, strings.ReplaceAll(x.Title, ", 12", " of 12"))
			}
		}
	}
	if n := len(d.Items); n > 0 {
		return count(n, "part", "parts")
	}
	return cmp.Or(andMore(out, 20), "All")
}

func formatWords(list []core.ReportFormat) string {
	var out []string
	for _, f := range sortedFormats(list) {
		out = append(out, formatWord(f))
	}
	return andMore(out, 9)
}

func (s *Server) templateCreate(w http.ResponseWriter, r *Request) error {
	return s.templateSave(w, r, core.ReportTemplate{})
}

func (s *Server) templateChange(w http.ResponseWriter, r *Request) error {
	t, err := s.templateOf(r)
	if err != nil {
		return err
	}
	return s.templateSave(w, r, t)
}

func (s *Server) templateSave(w http.ResponseWriter, r *Request, old core.ReportTemplate) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "Nothing was saved."
	if old.ID != "" && !form.Rebase(wholeOf(old.Name, old.Definition), templateShared) {
		return s.templateForm(w, r, http.StatusConflict, form, old, "")
	}
	c, err := s.readChoice(r, form.Values)
	if err == nil {
		err = s.nameChoice(r, &c)
	}
	if err == nil {
		t := old
		t.Name, t.Definition = cmp.Or(form.Get("name"), cutName(c.Def.Title)), c.Def
		t.Definition.TemplateID = ""
		if c.Base == baseTemplate && c.ID == old.ID && sameReport(c.Def, c.Own) {
			t.Definition = old.Definition // only the name has changed, and a template of before stays as it was
		}
		t, err = s.opts.Services.Reports.SaveTemplate(r.Context(), r.Principal, t)
		if err = taken(err, "name"); err == nil {
			return s.Done(w, r, "/reports?type="+baseTemplate+"%3A"+t.ID, Flash{Lead: "Saved", Text: core.Visible(t.Name, 100)})
		}
	}
	if form.Refuse(err) {
		return s.templateForm(w, r, http.StatusUnprocessableEntity, form, old, "")
	}
	return err
}

func (s *Server) templateDelete(w http.ResponseWriter, r *Request) error {
	t, err := s.templateOf(r)
	if err != nil {
		return err
	}
	err = s.opts.Services.Reports.DeleteTemplate(r.Context(), r.Principal, t.ID)
	if e := core.AsError(err); e != nil && e.Code == core.CodeConflict { // a plan takes it at each run
		stop := e.Message
		plans, err := s.allPlans(r)
		if err != nil {
			return err
		}
		var names []string
		for _, x := range plans {
			if x.TemplateID == t.ID {
				names = append(names, core.Visible(x.Name, 60))
			}
		}
		if len(names) > 0 {
			stop = "It is sent regularly: " + andMore(names, 3) + "."
		}
		return s.templateForm(w, r, http.StatusConflict, nil, t, stop)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/reports", Flash{Lead: "Deleted", Text: core.Visible(t.Name, 100)})
}
