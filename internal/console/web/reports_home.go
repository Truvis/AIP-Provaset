package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// The page Reports: five kinds of report, what goes into one beside its pages as they come
// out, the reports that are sent regularly, those that were made, and every list as a file.

// reportsPage is the data of areas/reports/reports.html.
type reportsPage struct {
	Operator bool
	Start    *Empty
	First    *FirstScan

	// Maker is the upper part, nil for who may not make a report.
	Maker *reportMaker

	Plans   []planLine
	Missed  *reportMissed
	Made    []madeLine
	Only    string // what the list is limited to: a run, a plan, or words
	Foot    PageOf
	AllData bool // the lists as files, for who cannot make a report
}

// reportMaker is the form with the preview.
type reportMaker struct {
	Form      *Form
	Types     []reportType
	Templates []reportType
	Of, Was   string
	From      string   // see wayBack
	Carry     []Hidden // of the form of a plan that somebody has left for a look at the contents
	For       string   // what a report about one thing is about
	Machines  *machineField
	Who       *Field
	Time      *Field
	Severity  *Field
	Tokens    []choiceToken
	Parts     []partBox
	Brand     *Field
	Files     []fileChoice
	More      []Option // kinds of file that are not among the first ones
	Make      string
	Plan      string // where "Send it regularly" leads
	PlanWord  string
	Keep      string // where "Keep as template" leads
	Template  *templateActs
	Preview   *previewPart
	Large     bool // there is too much to show while somebody waits
	Single    bool
}

// reportType is a card.
type reportType struct {
	Value, Name, Sub, Class string
	On                      bool
}

// machineField is a list with groups: the machines, or the kinds of report.
type machineField struct {
	Name   string
	Error  string
	First  []Option
	Groups []optionGroup
}

type optionGroup struct {
	Name    string
	Options []Option
}

type partBox struct {
	Name, Text string
	On         bool
}

type fileChoice struct {
	Value, Text string
	On          bool
}

// choiceToken is something that a link chose and that has no field: "Used in attacks". Href is
// the same choice without it.
type choiceToken struct{ Name, Value, Text, Href string }

type templateActs struct{ ID, Name string }

// previewPart is the report as it comes out.
type previewPart struct {
	File   string // pages, table, text
	Count  string
	Sheets []core.Sheet
	// Logo is the address of the picture of the sender. New is set for one that nobody has saved:
	// the script puts it in.
	Logo   string
	New    bool
	Tables []previewTable
	Text   string
	Rest   string // "and 4 more pages"
	One    string // "Report 1 of 6: Data" for one of several
}

type previewTable struct {
	core.SheetTable
	Letters []string
	Rest    string
	N       int
}

// planLine is a report that is sent regularly.
type planLine struct {
	Name, Href, When, To, Next string
	Last                       *Result
	Off                        bool
}

// reportMissed is the newest report that somebody did not get.
type reportMissed struct{ Lead, Text, Href, Link string }

// madeLine is a report that was made.
type madeLine struct {
	ID, Name, Href, Day, By string
	State                   string // "", "Being made" or "Not made"
	Missed                  string
	Files                   []madeFile
	Many                    string // "5 reports" for a run with one for each owner
}

type madeFile struct{ Name, Href string }

const (
	madeRows = 8
	// longList is the most machines that a field lists.
	longList = 20_000
)

func (s *Server) reportList(w http.ResponseWriter, r *Request) error {
	return s.reportHome(w, r, http.StatusOK, nil)
}

// reportHome renders the page. refused is a form that could not be sent.
func (s *Server) reportHome(w http.ResponseWriter, r *Request, status int, refused *Form) error {
	ctx, p := r.Context(), r.Principal
	s.takeTime(w)
	page := reportsPage{Operator: p.Roles.Has(core.RoleOperator)}
	state, err := s.opts.Services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	if state.Machines+state.Paused == 0 || state.LastScanAt.IsZero() {
		if page.Start, page.First, err = s.firstDays(ctx, r, state, "reports"); err != nil {
			return err
		}
	}
	if page.Operator && page.Start == nil && page.First == nil {
		if page.Maker, err = s.reportMaker(r, refused); err != nil {
			return err
		}
		if refused == nil && page.Maker.Form.Refused {
			status = http.StatusUnprocessableEntity
		}
	}
	if live(r) { // only the upper part was asked for
		return s.Render(w, r, status, "reports", "Reports", page)
	}
	if page.Operator {
		if page.Plans, err = s.planLines(r); err != nil {
			return err
		}
	}
	if err := s.madeBefore(r, &page); err != nil {
		return err
	}
	page.AllData = page.Maker == nil && page.Start == nil && page.First == nil
	title := "Reports"
	if page.Maker != nil {
		title = titleOf(page.Maker.Form, title)
	}
	return s.Render(w, r, status, "reports", title, page)
}

// kindClass is the little picture on the card of a kind.
var kindCards = map[core.ReportType][2]string{
	core.ReportManagement: {"t-mgmt", "For decisions"}, core.ReportWork: {"t-work", "Tasks by person"}, core.ReportMachine: {"t-one", "All about it"}, core.ReportProof: {"t-proof", "Closed and checked"}, core.ReportLists: {"t-data", "For a spreadsheet"},
	core.ReportThing: {"t-one", "One vulnerability"}, core.ReportFlaw: {"t-one", "One CVE"},
}

// reportMaker builds the form from the address, or from what was refused.
func (s *Server) reportMaker(r *Request, refused *Form) (*reportMaker, error) {
	form := refused
	if form == nil {
		form = NewForm(wayBack(r.URL.Query()))
	}
	m := &reportMaker{Form: form}
	c, err := s.readChoice(r, form.Values)
	if err != nil && !form.Refused {
		if c.Def.Type == "" { // a link to a template that is gone
			return nil, err
		}
		form.Lead = "There is no preview."
		if !form.Refuse(err) {
			return nil, err
		}
	} else if err != nil && c.Def.Type == "" {
		return nil, err
	}
	d := c.Def
	m.Of, m.For = c.Value(), cmp.Or(d.Vulnerability, d.CVE)
	if err := s.scopeChoice(r, &c, m); err != nil {
		return nil, err
	}
	if !form.Refused {
		if err := s.nameChoice(r, &c); form.Refuse(err) {
			form.Lead = "There is no preview."
		} else if err != nil {
			return nil, err
		}
	}
	d, m.Was, m.From = c.Def, c.On, c.From
	file := bestFile(d)
	if err := s.choicePreview(r, d, file, m); err != nil { // before the fields: they say what is wrong with it
		return nil, err
	}
	plan := form.Get(planEdit)
	m.Carry = planCarry(form.Values)
	if err := s.choiceCards(r, c, plan, m); err != nil {
		return nil, err
	}
	if m.Machines != nil {
		m.Machines.Error = cmp.Or(form.Error("scope"), form.Error("on"))
	}
	if err := s.choiceFields(r, c, m); err != nil {
		return nil, err
	}
	offered := core.ReportFormatsOf(d)
	for _, f := range fileFormats {
		if slices.Contains(offered, f) {
			m.Files = append(m.Files, fileChoice{Value: string(f), Text: formatWord(f), On: f == file})
		}
	}
	if !slices.Contains(fileFormats, file) {
		m.Files = append(m.Files, fileChoice{Value: string(file), Text: formatWord(file), On: true})
	}
	m.Make = "Make " + formatWord(file)
	m.Plan, m.PlanWord, m.Keep = "/reports/plans/new", "Send it regularly", "/reports/templates/new"
	switch c.Base {
	case baseTemplate:
		m.Template = &templateActs{ID: c.ID, Name: core.Visible(c.Name, 100)}
	case basePlan:
		m.Plan, m.PlanWord = "/reports/plans/"+c.ID, "Use it for the plan"
	}
	if plan != "" { // somebody left its form for a look, and goes back with what was typed there
		if m.PlanWord = "Use it for the plan"; core.ValidID(plan) {
			m.Plan = "/reports/plans/" + plan
		}
	}
	return m, nil
}

// choicePreview draws the report.
func (s *Server) choicePreview(r *Request, d core.ReportDefinition, file core.ReportFormat, m *reportMaker) error {
	form := m.Form
	if form.Refused {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.opts.PreviewLimit) // nobody waits long for a form
	defer cancel()
	shown, err := s.opts.Services.Reports.Show(ctx, r.Principal, d, file)
	if ctx.Err() != nil && r.Context().Err() == nil {
		m.Large = true
		return nil
	}
	if form.Refuse(err) {
		form.Lead = "There is no preview."
		return nil
	}
	if err != nil {
		return err
	}
	m.Preview = newPreview(shown, file)
	if len(shown.Logo) > 0 {
		if m.Preview.Logo = "/settings/reports/brands/logo/" + d.BrandID; d.LogoID != "" {
			m.Preview.Logo = "/reports/logos/" + d.LogoID
		}
	}
	return nil
}

// choiceCards are the kinds, with one more for what a link began, and the templates.
func (s *Server) choiceCards(r *Request, c reportChoice, plan string, m *reportMaker) error {
	card := func(t core.ReportType, name, value string) reportType {
		x := kindCards[t]
		return reportType{Value: value, Name: name, Sub: x[1], Class: cmp.Or(x[0], "t-data"), On: value == c.Value()}
	}
	switch {
	case c.Base == "" && !slices.Contains(core.ReportKinds(), c.Def.Type):
		m.Types = append(m.Types, card(c.Def.Type, core.Visible(cmp.Or(c.Def.Title, core.ReportTypeLabel(c.Def.Type)), 80), c.Value()))
	case c.Base == baseAgain:
		x := card(c.Def.Type, core.Visible(c.Name, 80), c.Value())
		x.Sub = "Made before"
		m.Types = append(m.Types, x)
	case c.Base == basePlan:
		x := card(c.Def.Type, core.Visible(c.Name, 80), c.Value())
		x.Sub = "Sent regularly"
		m.Types = append(m.Types, x)
	case core.ValidID(plan): // another kind for a plan, and the way back to what it has
		p, err := s.opts.Services.Reports.Plan(r.Context(), r.Principal, plan)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err == nil {
			d, err := s.planDefinition(r, p)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				return err
			}
			x := card(d.Modern().Type, core.Visible(p.Name, 80), basePlan+":"+p.ID)
			x.Sub = "Sent regularly"
			m.Types = append(m.Types, x)
		}
	}
	for _, t := range core.ReportKinds() {
		m.Types = append(m.Types, card(t, core.ReportTypeLabel(t), string(t)))
	}
	m.Single = len(m.Types) == 5
	templates, err := s.allTemplates(r)
	if err != nil {
		return err
	}
	for _, t := range templates {
		x := card(t.Definition.Modern().Type, core.Visible(t.Name, 80), baseTemplate+":"+t.ID)
		m.Templates = append(m.Templates, x)
	}
	return nil
}

// machineChoice fills the field about machines, and chooses one for a report about a machine.
func (s *Server) scopeChoice(r *Request, c *reportChoice, m *reportMaker) error {
	d := &c.Def
	if d.Type == core.ReportThing || d.Type == core.ReportFlaw {
		return nil
	}
	ctx, p := r.Context(), r.Principal
	list, err := everyPage(ctx, longList, func(pg core.Page) (core.List[core.Machine], error) {
		return s.opts.Services.Machines.List(ctx, p, core.MachineFilter{}, core.SortMachineName, core.Ascending, pg)
	})
	if err != nil {
		return err
	}
	f := &machineField{Name: "on", Error: cmp.Or(m.Form.Error("scope"), m.Form.Error("on"))}
	if d.Type == core.ReportMachine {
		if len(d.Scope.Machines) != 1 || d.PerOwner {
			if m.Form.Refused || len(list) == 0 {
				c.On, f.First = "", []Option{{Value: "", Text: "Choose a machine", Selected: true}}
			} else {
				i := max(slices.IndexFunc(list, func(x core.Machine) bool { return onOf(c.On, x) }), 0)
				d.Scope, d.PerOwner, c.From, c.On = core.Scope{Machines: []string{list[i].ID}}, false, cmp.Or(c.On, fromAll), "machine:"+list[i].ID
			}
		}
	} else {
		f.First = []Option{{Value: "", Text: plural(len(list), "The machine", "All %s machines"), Selected: c.On == ""}}
		if c.On == "each" || slices.ContainsFunc(list, func(m core.Machine) bool { return m.Owner != "" }) && len(list) > 1 {
			f.First = append(f.First, Option{Value: "each", Text: "One report for each owner", Selected: c.On == "each"})
		}
		if c.Base != "" && scopeValue(c.Own.Scope) == "" && len(c.Own.Scope.Machines)+len(c.Own.Scope.Tags)+len(c.Own.Scope.Owners) > 0 {
			f.First = append([]Option{{Value: "same", Text: scopeWords(c.Own.Scope, list), Selected: c.On == "same"}}, f.First...)
		}
		owners, free := []string{}, false
		for _, x := range list {
			if x.Owner == "" {
				free = true
			} else if !slices.Contains(owners, x.Owner) {
				owners = append(owners, x.Owner)
			}
		}
		slices.SortFunc(owners, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		g := optionGroup{Name: "Owner"}
		for _, x := range owners {
			g.Options = append(g.Options, Option{Value: "owner:" + x, Text: core.Visible(x, 60), Selected: c.On == "owner:"+x})
		}
		if free {
			g.Options = append(g.Options, Option{Value: "owner:", Text: "No owner", Selected: c.On == "owner:"})
		}
		tags, err := s.opts.Services.Machines.Tags(ctx, p)
		if err != nil {
			return err
		}
		t := optionGroup{Name: "Tag"}
		for _, x := range tags {
			t.Options = append(t.Options, Option{Value: "tag:" + x.Tag, Text: core.Visible(x.Tag, 60), Selected: c.On == "tag:"+x.Tag})
		}
		f.Groups = append(f.Groups, g, t)
	}
	g := optionGroup{Name: "Machine"}
	for _, x := range list {
		g.Options = append(g.Options, Option{Value: "machine:" + x.ID, Text: core.Visible(x.Name, 100), Selected: c.On == "machine:"+x.ID})
	}
	f.Groups = slices.DeleteFunc(append(f.Groups, g), func(g optionGroup) bool { return len(g.Options) == 0 })
	m.Machines = f
	return nil
}

// onOf reports whether a machine belongs to a value of the field about machines.
func onOf(on string, m core.Machine) bool {
	kind, value, _ := strings.Cut(on, ":")
	return kind == "owner" && strings.EqualFold(m.Owner, value) || kind == "tag" && slices.Contains(m.Tags, value)
}

// scopeWords says which machines a template or a plan of before is about.
func scopeWords(x core.Scope, list []core.Machine) string {
	var out []string
	if len(x.Machines) > 0 {
		names := []string{}
		for _, m := range list {
			if slices.Contains(x.Machines, m.ID) {
				names = append(names, core.Visible(m.Name, 40))
			}
		}
		if out = names; len(names) == 0 {
			out = []string{count(len(x.Machines), "machine", "machines")}
		}
	}
	for _, o := range x.Owners {
		out = append(out, core.Visible(cmp.Or(o, "No owner"), 40))
	}
	for _, t := range x.Tags {
		out = append(out, core.Visible(t, 40))
	}
	return andMore(out, 2)
}

// choiceFields are the other fields beside the preview.
func (s *Server) choiceFields(r *Request, c reportChoice, m *reportMaker) error {
	d, form := c.Def, m.Form
	for _, x := range core.ReportSections(d.Type) {
		m.Parts = append(m.Parts, partBox{Name: x.Name, Text: x.Title, On: slices.Contains(d.Sections, x.Name)})
	}
	form.Name("brand", "brand_id", "the brand")
	form.Name("who", "person", "the person")
	form.Name("time", "period", "the time")
	form.Name("sev", "severities", "the severity")
	form.Name("on", "scope", "the machines")
	form.Name("part", "sections", "the contents")
	pick := func(x Field, value string) *Field {
		x.Type, x.ID, x.Error = "select", cmp.Or(x.ID, x.Name), form.Error(cmp.Or(x.ID, x.Name))
		found := false
		for i := range x.Options {
			x.Options[i].Selected = x.Options[i].Value == value
			found = found || x.Options[i].Selected
		}
		if !found { // what a template of before asked for
			x.Options = append([]Option{{Value: value, Text: "As before", Selected: true}}, x.Options...)
		}
		return &x
	}
	brands, err := s.allBrands(r)
	if err != nil {
		return err
	}
	list := []Option{{Value: "", Text: brand.Name}}
	for _, b := range brands {
		list = append(list, Option{Value: b.ID, Text: core.Visible(b.Name, 60)})
	}
	m.Brand = pick(Field{Name: "brand", Label: "Brand", Options: list}, d.BrandID)
	if d.Type == core.ReportWork {
		who := []Option{{Value: "", Text: "Everybody"}, {Value: core.VulnNobody, Text: "Nobody yet"}}
		people, err := s.opts.Services.Teams.Assignable(r.Context(), r.Principal)
		if err != nil {
			return err
		}
		m.Who = pick(Field{Name: "who", Label: "Person", Options: append(who, whoNames(people)...)}, d.Person)
	}
	if d.Type == core.ReportProof {
		var times []Option
		for _, x := range proofTimes {
			times = append(times, Option{Value: x.value, Text: x.text})
		}
		if timeValue(d.Period) == "" {
			times = append([]Option{{Value: "", Text: periodText(d.Period)}}, times...)
		}
		m.Time = pick(Field{Name: "time", Label: "Time", Options: times}, timeValue(d.Period))
	}
	if filtered(d.Type) {
		var levels []Option
		for _, x := range severityFloors {
			levels = append(levels, Option{Value: x.value, Text: x.text})
		}
		if v := joined(d.Severities); !slices.ContainsFunc(levels, func(o Option) bool { return o.Value == v }) {
			words := []string{}
			for _, l := range d.Severities {
				words = append(words, sevWord(l))
			}
			levels = append(levels, Option{Value: v, Text: andMore(words, 5)})
		}
		m.Severity = pick(Field{Name: "sev", Label: "Severity", Options: levels}, joined(d.Severities))
		token := func(name, value, text string) {
			q := c.query()
			q[name] = slices.DeleteFunc(slices.Clone(q[name]), func(v string) bool { return v == value })
			for _, x := range m.Carry {
				q.Add(x.Name, x.Value)
			}
			m.Tokens = append(m.Tokens, choiceToken{name, value, text, address("/reports", q)})
		}
		for _, a := range d.Answers {
			token("ans", string(a), a.Word())
		}
		for _, k := range d.Kinds {
			token("kind", string(k), k.ToDo())
		}
		if d.KEVOnly {
			token("attacked", "1", "Used in attacks")
		}
		if d.LateOnly {
			token("late", "1", "Late")
		}
	}
	return nil
}

// fileWord is the name of a kind of file on a button.
func formatWord(f core.ReportFormat) string {
	switch f {
	case core.FormatDOCX:
		return "Word"
	case core.FormatXLSX:
		return "Excel"
	case core.FormatPPTX:
		return "Slides"
	case core.FormatText:
		return "Text"
	case core.FormatMarkdown:
		return "Markdown"
	}
	return strings.ToUpper(string(f))
}

// newPreview turns the pages of the service into what the template draws.
func newPreview(x core.ReportPreview, file core.ReportFormat) *previewPart {
	p := &previewPart{File: "pages", Sheets: x.Sheets, Text: x.Text}
	if x.Of > 0 {
		p.One = "Report 1 of " + num(x.Of) + ": " + core.Visible(x.Owner, 100)
	}
	for _, s := range x.Sheets {
		for i := range s.Texts {
			if t := &s.Texts[i]; t.W > 0 && len(t.Text) <= 3 {
				t.X, t.W, t.Middle = t.X+t.W/2, 0, true
			}
		}
	}
	switch {
	case len(x.Tables) > 0:
		p.File, p.Count = "table", count(len(x.Tables), "sheet", "sheets")
		if file == core.FormatCSV {
			p.Count = count(len(x.Tables), "file", "files")
		}
		for i, t := range x.Tables {
			y := previewTable{SheetTable: t, N: i}
			for k := range max(len(t.Columns), 1) {
				y.Letters = append(y.Letters, column(k))
			}
			if more := t.Total - len(t.Rows); more > 0 && !t.More {
				y.Rest = "and " + count(more, "more row", "more rows")
			} else if t.More {
				y.Rest = "and more rows"
			} else if t.Total == 0 {
				y.Rest = "No rows"
			}
			p.Tables = append(p.Tables, y)
		}
	case x.Text != "":
		p.File, p.Count = "text", "One text"
		if x.About {
			p.Rest = "and more lines"
		}
	default:
		p.Count = count(x.Pages, "page", "pages")
		if x.About && x.Pages > 1 {
			p.Count = "About " + p.Count
		}
		if more := x.Pages - len(x.Sheets); more > 0 {
			p.Rest = "and " + count(more, "more page", "more pages")
			if x.About {
				p.Rest = "and about " + count(more, "more page", "more pages")
			}
		}
	}
	return p
}

// Right reports whether a column has numbers.
func (t previewTable) Right(k int) bool { return slices.Contains(t.Numbers, k) }

// column is the letter of a column of a workbook.
func column(k int) string {
	if k < 26 {
		return string(rune('A' + k))
	}
	return string(rune('A'+k/26-1)) + string(rune('A'+k%26))
}

// madeBefore lists the reports that were made.
func (s *Server) madeBefore(r *Request, page *reportsPage) error {
	ctx, p, reports, q := r.Context(), r.Principal, s.opts.Services.Reports, r.URL.Query()
	f := core.ReportFilter{OnePerRun: true, PlanID: q.Get("made-by"), Query: strings.TrimSpace(q.Get("q"))}
	if f.PlanID != "" && !core.ValidID(f.PlanID) {
		return core.NotFoundf("There is no such plan.")
	}
	limit := madeRows
	if at, err := strconv.ParseInt(q.Get("run"), 10, 64); err == nil && at > 0 {
		f.Run, f.OnePerRun, limit = time.UnixMilli(at).UTC(), false, core.MaxPageSize
	}
	list, err := reports.Find(ctx, p, f, core.Page{Cursor: q.Get("before"), Limit: limit})
	if err != nil {
		if e := core.AsError(err); e != nil && e.Code == core.CodeInvalid && q.Get("before") != "" {
			list, err = reports.Find(ctx, p, f, core.Page{Limit: limit})
		}
		if err != nil {
			return err
		}
	}
	total, err := reports.Count(ctx, p, f)
	if err != nil {
		return err
	}
	missed, err := s.notDelivered(r, list.Items)
	if err != nil {
		return err
	}
	for _, x := range list.Items {
		row := madeLine{ID: x.ID, Href: "/reports/" + x.ID, Name: core.Visible(x.Definition.Title, 200), Day: day(r.Now, x.CreatedAt), By: core.Visible(cmp.Or(x.RequestedBy.DisplayName, x.RequestedBy.Name), 60)}
		if x.PlanID != "" || x.Trigger == core.TriggerSchedule {
			row.By = "Sent regularly"
		}
		owner := core.Visible(x.OwnerLabel(), 60)
		if n := missed[x.CreatedAt]; n > 0 {
			row.Missed = "Not delivered"
		}
		switch {
		case owner != "" && !f.Run.IsZero():
			row.Name += ", " + owner
		case owner != "":
			n, err := reports.Count(ctx, p, core.ReportFilter{Run: x.CreatedAt})
			if err != nil {
				return err
			}
			if row.Many = count(n, "report", "reports"); n > 1 {
				row.Href = "/reports?run=" + strconv.FormatInt(x.CreatedAt.UnixMilli(), 10) + "#made"
			} else {
				row.Name += ", " + owner
				row.Many = ""
			}
		}
		if !f.Run.IsZero() || f.PlanID != "" && page.Only == "" {
			page.Only = core.Visible(x.Definition.Title, 200)
		}
		switch x.State {
		case core.ReportQueued, core.ReportRunning:
			row.State = "Being made"
		case core.ReportFailed:
			row.State = "Not made"
		default:
			if row.Many == "" {
				have := []core.ReportFormat{}
				for _, y := range x.Files {
					have = append(have, y.Format)
				}
				for _, y := range sortedFormats(have) {
					if row.Files = append(row.Files, madeFile{formatWord(y), "/reports/" + x.ID + "/files/" + string(y)}); len(row.Files) == 2 {
						break
					}
				}
			}
		}
		page.Made = append(page.Made, row)
	}
	if f.PlanID != "" && p.Roles.Has(core.RoleOperator) {
		if plan, err := reports.Plan(ctx, p, f.PlanID); err == nil {
			page.Only = core.Visible(plan.Name, 100)
		} else if !errors.Is(err, core.ErrNotFound) {
			return err
		}
	}
	if f.Query != "" {
		page.Only = "\u201c" + core.Visible(f.Query, 60) + "\u201d"
	}
	if total > limit || q.Get("before") != "" {
		first := number(q.Get("at"), 0, 1_000_000)
		page.Foot = PageOf{From: first + 1, To: first + len(list.Items), Total: max(total, first+len(list.Items))}
		keep := url.Values{} // the choice above the list does not go along
		for _, name := range []string{"made-by", "run", "q"} {
			if x := q.Get(name); x != "" {
				keep.Set(name, x)
			}
		}
		if list.Next != "" {
			page.Foot.Next = address("/reports", with(keep, "before", list.Next, "at", strconv.Itoa(first+len(list.Items)))) + "#made"
		}
		if first > 0 {
			page.Foot.Back = address("/reports", keep) + "#made"
		}
	}
	return nil
}

// notDelivered counts the reports of a list that somebody did not get, by the
// moment when they were asked for: a run has one.
func (s *Server) notDelivered(r *Request, list []core.Report) (map[time.Time]int, error) {
	out := map[time.Time]int{}
	since := r.Now
	for _, x := range list {
		if x.PlanID != "" && x.CreatedAt.Before(since) {
			since = x.CreatedAt
		}
	}
	if since.Equal(r.Now) {
		return out, nil
	}
	sent, err := s.opts.Services.Reports.Sent(r.Context(), r.Principal, core.SentFilter{Problems: true, Since: since})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, d := range sent {
		if seen[d.ReportID] {
			continue
		}
		seen[d.ReportID] = true
		at := time.Time{}
		for _, x := range list {
			if x.ID == d.ReportID {
				at = x.CreatedAt
			}
		}
		if at.IsZero() { // one report of a run whose first one stands in the list
			x, err := s.opts.Services.Reports.Get(r.Context(), r.Principal, d.ReportID)
			if errors.Is(err, core.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			at = x.CreatedAt
		}
		out[at]++
	}
	return out, nil
}

// reportsMade goes to the report that is being made, or to the list of a run.
func (s *Server) reportsMade(w http.ResponseWriter, r *Request, made []core.Report) error {
	switch len(made) {
	case 0:
		return s.Done(w, r, "/reports", Flash{Lead: "No report was made.", Text: "Nobody owns a machine that it covers.", Stop: true})
	case 1:
		s.waitForReport(r.Context(), r.Principal, made[0].ID)
		SeeOther(w, r, "/reports/"+made[0].ID)
		return nil
	}
	f := Flash{Lead: num(len(made)) + " reports are being made, one for each owner"}
	if slices.ContainsFunc(made, func(x core.Report) bool { return x.Owner == "" }) {
		f.Text = "One is about the machines without an owner."
	}
	return s.Done(w, r, "/reports?run="+strconv.FormatInt(made[0].CreatedAt.UnixMilli(), 10)+"#made", f)
}

func (s *Server) allPlans(r *Request) ([]core.ReportPlan, error) {
	return everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.ReportPlan], error) {
		return s.opts.Services.Reports.Plans(r.Context(), r.Principal, pg)
	})
}

func (s *Server) allTemplates(r *Request) ([]core.ReportTemplate, error) {
	return everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.ReportTemplate], error) {
		return s.opts.Services.Reports.Templates(r.Context(), r.Principal, pg)
	})
}

func (s *Server) allBrands(r *Request) ([]core.Brand, error) {
	return everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.Brand], error) {
		return s.opts.Services.Reports.Brands(r.Context(), r.Principal, pg)
	})
}
