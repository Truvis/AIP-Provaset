package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// The builder: a report from sections of every type, in any order, each with its
// own columns, and own text between them. docs/CONSOLE_API.md section 12.12 has
// the names of the fields. Every button sends the whole form, so the page works
// without a script, and nothing that was typed is lost.

// builderPage is the data of pages/report-builder.html. The scope, the period,
// the look and the plan are those of the form for the nine types.
type builderPage struct {
	reportFormPage
	Lead     string
	Back     Bar
	Starters []Segment
	Parts    []builderPart
	Last     int // the number of the last section
	Add      []builderGroup
	Adding   string
	Cover    Field
	// The basket, and what was picked for this definition before.
	Basket     Choice
	BasketText string
	BasketN    int
	Picked     *Choice
	Picks      []Hidden
	Logo       Field
	LogoID     string
	NoLogo     bool
	Size       *builderSize
	PlanOpen   bool
	SaveNew    bool // the template that it comes from can be stored again
	PlanID     string
	TemplateID string
	Nothing    bool
}

func (builderPage) Place() string { return "/reports" }

// builderPart is one section of the report with what can be chosen for it.
type builderPart struct {
	I, No                      int
	Key, Title, Kind, About    string
	Summary                    string // what is behind the fold
	Heading, Text, Group, Sort Field
	Rows                       Field
	Detail, Charts             *Pills
	Columns                    []Option
	ColumnsOn                  int
	Open, Bad, First, Last     bool
	Hidden                     []Hidden
	Errors                     []string
}

type builderGroup struct {
	Name    string
	Options []Option
}

// builderSize is the panel with the preview.
type builderSize struct {
	Head     string
	Leaf     Leaf
	Facts    []Pair
	Notes    []Note
	Asked    bool // somebody has asked for the numbers
	CanDraft bool
}

// starterEmpty begins without anything.
const starterEmpty = "empty"

var starterIcons = map[string]string{"executive": "manage", "engineer": "findings", "it_team": "fixes"}

func (s *Server) builderNew(w http.ResponseWriter, r *Request) error {
	ctx, p, reports, q := r.Context(), r.Principal, s.opts.Services.Reports, r.URL.Query()
	var def core.ReportDefinition
	var plan *core.ReportPlan
	form := NewForm(nil)
	switch {
	case q.Get("plan") != "":
		x, err := reports.Plan(ctx, p, q.Get("plan"))
		if err != nil {
			return err
		}
		def, plan = x.Definition, &x
		if x.TemplateID != "" {
			t, err := reports.Template(ctx, p, x.TemplateID)
			if err != nil {
				return err
			}
			def = t.Definition
		}
	case q.Get("template") != "":
		t, err := reports.Template(ctx, p, q.Get("template"))
		if err != nil {
			return err
		}
		if def = t.Definition; def.Type == core.ReportCustom {
			def.TemplateID = t.ID // saving stores it again
			form.Stored(templateWhole(t), templateShared)
		}
	case q.Get("report") != "":
		x, err := reports.Get(ctx, p, q.Get("report"))
		if err != nil {
			return err
		}
		def = x.Definition
		def.TemplateID = ""
		if def.Type == core.ReportEvidence {
			return core.Invalidf("report", "An evidence pack has fixed contents. It cannot be changed in the builder.")
		}
	default:
		usual, err := s.usualDefinition(r, core.ReportCustom)
		if err != nil {
			return err
		}
		name := q.Get("starter")
		if name == "" {
			name = core.ReportStarters()[0].Name
		}
		i := slices.IndexFunc(core.ReportStarters(), func(x core.ReportStarter) bool { return x.Name == name })
		switch {
		case i >= 0:
			def = core.ReportStarters()[i].Definition
		case name == starterEmpty:
			def = core.ReportDefinition{Type: core.ReportCustom, Period: usual.Period, Formats: []core.ReportFormat{core.FormatPDF, core.FormatDOCX}}
		default:
			return core.Invalidf("starter", "There is no starting point %q.", core.Visible(name, 40))
		}
		def.BrandID, def.Zone, def.PageSize, def.Handling = usual.BrandID, usual.Zone, usual.PageSize, usual.Handling
		form.Values.Set("starter", name)
	}
	def = def.AsCustom()
	if err := s.fillDefinition(r, form, def); err != nil {
		return err
	}
	for name, v := range core.ReportItemValues(def.Items) {
		form.Values[name] = v
	}
	for name, v := range def.Picks.Values() {
		form.Values[name] = v
	}
	form.Values.Set("cover_note", def.CoverNote)
	form.Values.Set("logo_id", def.LogoID)
	if def.Picks.Any() {
		form.Values.Set("picked", "1")
	}
	if q.Get("basket") == "1" {
		form.Values.Set("from_basket", "1")
	}
	if plan != nil {
		fillPlan(form, *plan)
		stored, err := s.planWhole(r, *plan)
		if err != nil {
			return err
		}
		form.Stored(stored, planShared)
	}
	return s.builderForm(w, r, http.StatusOK, form, false)
}

// builderUpload reads the form, which can have a picture.
func builderUpload(r *Request) (*Form, []byte, error) {
	if err := r.ParseMultipartForm(BuilderMaxBody); err != nil && !errors.Is(err, http.ErrNotMultipart) {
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
	data, err := io.ReadAll(io.LimitReader(f, BuilderMaxBody))
	return form, data, err
}

// partLists puts the choices that stand as round buttons on the page into the
// lists of the form. Buttons of several parts cannot have one name, so the page
// calls them detail-0, detail-1 and so on.
func partLists(v url.Values) {
	for _, x := range [][2]string{{"part_detail", "detail-"}, {"part_charts", "charts-"}} {
		if _, there := v[x[0]]; there && len(v[x[0]]) == len(v["part"]) {
			continue
		}
		list := make([]string, len(v["part"]))
		for i := range list {
			list[i] = v.Get(x[1] + strconv.Itoa(i))
			if x[0] == "part_charts" && list[i] == "" {
				list[i] = "on"
			}
		}
		v[x[0]] = list
	}
}

// builderDefinition reads the whole form.
func (s *Server) builderDefinition(r *Request, form *Form) (core.ReportDefinition, error) {
	var problems core.Problems
	form.Values.Set("type", string(core.ReportCustom))
	d, err := s.readDefinition(r, form)
	problems.Add(err)
	d.CoverNote, d.LogoID = strings.TrimSpace(strings.ReplaceAll(form.Values.Get("cover_note"), "\r\n", "\n")), form.Get("logo_id")
	if d.Items, err = core.ReportItemsOf(form.Values); err != nil {
		problems.Add(err)
	}
	switch {
	case form.Has("from_basket"):
		b, err := s.opts.Services.Reports.Basket(r.Context(), r.Principal)
		if err != nil {
			return d, err
		}
		if d.Picks = b.Picks; !d.Picks.Any() {
			problems.Addf("from_basket", "Your basket is empty. Take the tick away, or collect something first.")
		}
	case form.Has("picked"):
		d.Picks = core.ReportPicksOf(form.Values)
	}
	d.Formats = nil
	for _, f := range sortedFormats(core.ReportFormatsOf(d)) {
		if form.Is("format", string(f)) {
			d.Formats = append(d.Formats, f)
		}
	}
	return d, problems.Err()
}

func (s *Server) builderSend(w http.ResponseWriter, r *Request) error {
	form, logo, err := builderUpload(r)
	if err != nil {
		return err
	}
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	partLists(form.Values)
	do := form.Get("do")
	form.Lead = "Nothing was made."
	if form.Has("no_logo") {
		form.Values.Set("logo_id", "")
	} else if len(logo) > 0 {
		// A browser sends a file once. So it is stored now, whatever button was
		// pressed, and the form carries its id.
		x, err := reports.SaveLogo(ctx, p, logo)
		if err == nil {
			form.Values.Set("logo_id", x.ID)
		} else if !form.Refuse(renamed(err, "logo")) {
			return err
		}
	}
	form.Values.Del("no_logo")

	// A button that changes the parts brings the page back with the parts changed
	// and says nothing about what is not finished yet.
	add := form.Get("add")
	if do == "add text" {
		add = core.ReportText
	}
	items, err := core.ReportItemsOf(form.Values)
	if e := core.AsError(err); e != nil && e.Code == core.CodeInvalid && len(items) == 0 && len(form.Values["part"]) > 0 {
		return err // the form is not one of this page
	}
	changed, moved, bad := core.MoveReportItems(items, do, add)
	if moved {
		for name, v := range core.ReportItemValues(changed) {
			form.Values[name] = v
		}
		if bad != nil {
			form.Lead = "The sections stay as they were."
			form.Refuse(bad)
			return s.builderForm(w, r, http.StatusBadRequest, form, false)
		}
		if strings.HasPrefix(do, "add") {
			form.Values.Set("open", strconv.Itoa(len(changed)-1))
		}
		status := http.StatusOK
		if form.Refused { // the picture was no picture
			status = http.StatusBadRequest
		}
		return s.builderForm(w, r, status, form, false)
	}

	var plan *core.ReportPlan
	if id := form.Get("plan"); id != "" {
		x, err := reports.Plan(ctx, p, id)
		if err != nil {
			return err
		}
		plan = &x
	}
	if do == "plan" && plan == nil && form.Get("planning") == "" {
		// The first press opens the part about when and to whom.
		form.Values.Set("planning", "1")
		return s.builderForm(w, r, http.StatusOK, form, false)
	}
	// Only what stores something asks whether somebody else has done so.
	switch id := form.Get("template"); {
	case do == "plan" && plan != nil:
		if ok, err := s.planSeen(r, form, *plan); err != nil {
			return err
		} else if !ok {
			return s.builderForm(w, r, http.StatusConflict, form, false)
		}
	case do == "save" && id != "":
		old, err := reports.Template(ctx, p, id)
		if err != nil {
			return err
		}
		if form.Lead = "The template was not saved."; !form.Rebase(templateWhole(old), templateShared) {
			return s.builderForm(w, r, http.StatusConflict, form, false)
		}
		form.Lead = "Nothing was made."
	}
	d, err := s.builderDefinition(r, form)
	var problems core.Problems
	problems.Add(err)
	var x core.ReportPlan
	if do == "plan" {
		form.Lead = "Nothing was saved."
		old := core.ReportPlan{Enabled: true}
		if plan != nil {
			old = *plan
		}
		old.TemplateID, d.TemplateID = "", ""
		x, err = readPlan(form, d, old)
		problems.Add(err)
		problems.Add(x.Check(r.Now))
	} else if err := d.Check(r.Now); err != nil {
		problems.Add(err)
	}
	if err = problems.Err(); form.Refused || err != nil {
		if err != nil && !form.Refuse(err) {
			return err
		}
		return s.builderForm(w, r, http.StatusBadRequest, form, false)
	}
	switch do {
	case "", "preview", "update":
		return s.builderForm(w, r, http.StatusOK, form, do == "preview")
	case "draft":
		out := &lazyFile{w: w, contentType: core.FormatHTML.ContentType(), name: "provaset-draft-custom.html"}
		s.takeTime(w)
		if err := reports.Draft(ctx, p, d, out); err != nil {
			return err
		}
		out.start()
		return nil
	case "plan":
		if x, err = reports.SavePlan(ctx, p, x); err == nil {
			f := Flash{Lead: "The report " + core.Visible(x.Name, 100) + " is planned."}
			if plan != nil {
				f.Lead = "The changes are saved."
			}
			if !x.NextRunAt.IsZero() {
				f.Text = "The next one is made on " + x.NextRunAt.UTC().Format("Monday, 2 January, 15:04") + " UTC."
			}
			return s.Done(w, r, "/reports/plans/"+x.ID, f)
		}
		err = taken(err, "name")
	case "save", "save_new":
		in := core.ReportTemplate{Name: d.Title, Definition: d}
		if id := form.Get("template"); do == "save" && id != "" {
			old, err := reports.Template(ctx, p, id)
			if err != nil {
				return err
			}
			in.ID, in.Name = old.ID, old.Name
		}
		in.Definition.TemplateID = ""
		var t core.ReportTemplate
		if t, err = reports.SaveTemplate(ctx, p, in); err == nil {
			return s.Done(w, r, builderPath("template", t.ID), Flash{Lead: "The template " + core.Visible(t.Name, 100) + " is saved.", Text: "It stands under Templates and brands.", Href: "/reports/templates", Link: "Open them"})
		}
		err = taken(err, "title")
	case "create":
		d.TemplateID = ""
		var made []core.Report
		if made, err = reports.Create(ctx, p, d); err == nil {
			return s.reportsMade(w, r, made)
		}
	default:
		return core.Invalidf("do", "Choose what to do with the report.")
	}
	if form.Refuse(err) {
		return s.builderForm(w, r, http.StatusBadRequest, form, false)
	}
	return err
}

// renamed gives a problem without a field the name of one.
func renamed(err error, field string) error {
	if e := core.AsError(err); e != nil && e.Code == core.CodeInvalid && e.Field != field {
		return core.Invalidf(field, "%s", e.Message)
	}
	return err
}

// builderForm shows the page. counted asks for the numbers of the report, which
// can take seconds.
func (s *Server) builderForm(w http.ResponseWriter, r *Request, status int, form *Form, counted bool) error {
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	form.Values.Set("type", string(core.ReportCustom))
	page := builderPage{reportFormPage: reportFormPage{Form: form, KEV: form.Has("kev"), Accepted: form.Has("accepted"), Changed: form.Has("changed"), Shown: core.ReportCustom}, Lead: "Sections of every type, in any order.",
		Back: Bar{Back: "/reports", BackText: "Reports", Here: "Builder"}, PlanID: form.Get("plan"), TemplateID: form.Get("template"), LogoID: form.Get("logo_id")}
	s.nameReportFields(form)
	namePlanFields(form)
	form.Name("cover_note", "cover_note", "the note below the title")
	form.Name("logo", "logo", "the logo")
	form.Name("add", "add", "the section to add")
	form.Name("from_basket", "from_basket", "the basket")
	form.Name("parts", "items", "the sections")
	items, _ := core.ReportItemsOf(form.Values)
	s.builderParts(form, items, &page)
	if err := s.reportScope(r, form, &page.reportFormPage); err != nil {
		return err
	}
	s.reportTimes(r, form, core.ReportCustom, &page.reportFormPage)
	if err := s.reportLook(r, form, &page.reportFormPage); err != nil {
		return err
	}
	if page.PlanID != "" {
		x, err := reports.Plan(ctx, p, page.PlanID)
		if err != nil {
			return err
		}
		page.Plan = &x
		page.Lead = "The next run of " + core.Visible(x.Name, 100) + " uses what you save here. Reports that were made stay as they are."
		page.Back = Bar{Back: "/reports/plans/" + x.ID, BackText: core.Visible(x.Name, 100), Here: "Builder"}
	}
	if err := s.reportPlanFields(r, form, &page.reportFormPage); err != nil {
		return err
	}
	page.PlanOpen = page.Plan != nil || form.Get("planning") != ""
	if page.TemplateID != "" {
		t, err := reports.Template(ctx, p, page.TemplateID)
		switch {
		case err == nil:
			page.Template, page.SaveNew = &t, true
			page.Lead = "The template " + core.Visible(t.Name, 100) + ". Save it again, or make a report from it."
			page.Back = Bar{Back: "/reports/templates", BackText: "Templates and brands", Here: core.Visible(t.Name, 100)}
		case errors.Is(err, core.ErrNotFound):
			page.TemplateID = ""
		default:
			return err
		}
	}
	page.Fields["title"] = form.Field(Field{ID: "title", Label: "Title", MaxLength: core.MaxReportTitle, Required: true})
	page.Cover = form.Field(Field{ID: "cover_note", Label: "Note below the title", Type: "area", Rows: 2, MaxLength: core.MaxReportCover, Hint: "At most " + num(core.MaxReportCover) + " characters. The report says that a person wrote it"})
	page.Logo = form.Field(Field{ID: "logo", Label: "Logo for this report", Type: "file", Accept: "image/png,image/jpeg", Hint: "PNG or JPEG, at most 1 MB. Without one it is the logo of the brand"})
	for _, x := range core.ReportStarters() {
		page.Starters = append(page.Starters, Segment{Text: sentence(strings.TrimPrefix(x.Label, "For ")), Href: "/reports/builder?starter=" + x.Name, Icon: starterIcons[x.Name], Current: form.Get("starter") == x.Name})
	}
	page.Starters = append(page.Starters, Segment{Text: "Empty", Href: "/reports/builder?starter=" + starterEmpty, Icon: "plus", Current: form.Get("starter") == starterEmpty})

	basket, err := reports.Basket(ctx, p)
	if err != nil {
		return err
	}
	page.BasketN = len(basket.Items)
	page.Basket = Choice{Name: "from_basket", Value: "1", Head: "Only what is in the basket", Text: basketText(basket), On: form.Has("from_basket"), Many: true, End: count(page.BasketN, "entry", "entries")}
	if picks := core.ReportPicksOf(form.Values); picks.Any() {
		page.Picked = &Choice{Name: "picked", Value: "1", Head: "Only what was picked for it before", Text: "Without the tick it is about all findings below", On: form.Has("picked"), Many: true, End: count(picks.Len(), "pick", "picks")}
		page.Picks = hiddenOf(picks.Values())
	}

	d, err := s.builderDefinition(r, form)
	allowed := sortedFormats(core.ReportFormatsOf(core.ReportDefinition{Type: core.ReportCustom, Items: items}))
	for _, f := range allowed {
		name, text, _ := formatText(f)
		page.Formats = append(page.Formats, Choice{Name: "format", Value: string(f), Head: name, Text: text, On: form.Is("format", string(f)), Many: true})
	}
	page.Nothing = len(items) == 0
	page.Size = &builderSize{Head: "Preview", Leaf: Leaf{Head: s.leafHead(r, form.Get("brand")), Title: "Own report", Chapters: chaptersOf(items)}}
	if page.Nothing {
		page.Size.Head = "Nothing is in it yet"
	}
	if counted && err == nil {
		within, done := context.WithTimeout(ctx, max(s.opts.PreviewLimit, 8*time.Second))
		defer done()
		size, err := reports.PreviewSize(within, p, d)
		switch late := within.Err() != nil && ctx.Err() == nil; {
		case err == nil:
			page.Size = sizeOf(page.Size.Leaf, size)
		case late:
			page.Size.Asked = true
			page.Size.Notes = []Note{{Icon: "clock", Text: "This report is too large to be counted while you wait. It is made in the background, and its numbers are there when it is finished."}}
		case core.AsError(err) != nil && core.AsError(err).Code == core.CodeInvalid:
			form.Lead = "The preview needs a change first."
			form.Refuse(err)
			status = http.StatusBadRequest
		default:
			return err
		}
	}
	page.Errors = map[string]string{"formats": form.Error("formats"), "scope": form.Error("scope"), "attach": form.Error("attach"), "basket": form.Error("from_basket"), "parts": form.Error("parts"), "add": form.Error("add")}
	return s.Render(w, r, status, "report-builder", titleOf(form, "Report builder"), page)
}

// leafHead is the name at the head of the small page.
func (s *Server) leafHead(r *Request, id string) string {
	if core.ValidID(id) {
		if b, err := s.opts.Services.Reports.Brand(r.Context(), r.Principal, id); err == nil {
			return core.Visible(b.Name, 60)
		}
	}
	return brand.Name
}

// partTitle is what a part is called: its own heading, or that of the section.
func partTitle(x core.ReportItem) string {
	if x.Heading != "" {
		return core.Visible(x.Heading, core.MaxReportHeading)
	}
	if part, ok := core.CustomPartOf(x.Section); ok {
		return part.Title
	}
	return "Own text"
}

func chaptersOf(items []core.ReportItem) []Chapter {
	out := []Chapter{{Text: aboutTitle}}
	for _, x := range items {
		c := Chapter{Text: partTitle(x)}
		if x.Section == core.ReportText {
			c.Size = "Own text"
		}
		out = append(out, c)
	}
	return append(out, Chapter{Text: limitsTitle})
}

// basketText says what a report from the basket would be about.
func basketText(b core.ReportBasket) string {
	if len(b.Items) == 0 {
		return "Nothing is in it. Collect findings, machines, flaws or updates in the lists"
	}
	n := map[core.BasketKind]int{}
	for _, x := range b.Items {
		n[x.Kind]++
	}
	var says []string
	for _, x := range []struct {
		kind      core.BasketKind
		one, many string
	}{{core.BasketFinding, " finding", " findings"}, {core.BasketMachine, " machine", " machines"}, {core.BasketUpdate, " update", " updates"}, {core.BasketDetection, " flaw", " flaws"}} {
		if n[x.kind] > 0 {
			says = append(says, countWord(n[x.kind])+plural(n[x.kind], x.one, x.many))
		}
	}
	out := sentence(andMore(says, 4))
	if n[core.BasketDetection]+n[core.BasketUpdate] > 0 {
		out += ". A flaw or an update is looked for on every machine, so machines that were not checked stay in the report"
	}
	return out
}

// sizeOf is the preview with its numbers.
func sizeOf(leaf Leaf, x core.ReportSize) *builderSize {
	out := &builderSize{Leaf: leaf, Asked: true, CanDraft: true}
	// A number that nobody knows is no zero.
	rows, open := count(x.Rows, "row", "rows"), slices.ContainsFunc(x.Sections, func(sec core.ReportSizeSection) bool { return !sec.Known })
	switch {
	case open && x.Rows == 0:
		rows = "the rows are not known yet"
	case open:
		rows = "at least " + rows
	}
	if out.Head = sentence(rows); x.Pages > 0 {
		out.Head = "About " + count(x.Pages, "page", "pages") + ", " + rows
	}
	if x.Reports > 1 {
		out.Head = count(x.Reports, "report", "reports") + ", " + strings.ToLower(out.Head[:1]) + out.Head[1:]
	}
	for i := range out.Leaf.Chapters {
		if i >= len(x.Sections) || out.Leaf.Chapters[i].Size != "" {
			continue
		}
		c, sec := &out.Leaf.Chapters[i], x.Sections[i]
		c.Text = core.Visible(sec.Title, core.MaxReportHeading)
		switch {
		case !sec.Known:
			c.Size = "Not known yet"
		case sec.Total > sec.Rows:
			c.Size = num(sec.Rows) + " of " + count(sec.Total, "row", "rows")
		case sec.Total > 0:
			c.Size = count(sec.Total, "row", "rows")
		}
	}
	left := "Nothing"
	if x.LeftOut > 0 {
		left = count(x.LeftOut, "finding", "findings")
	}
	out.Facts = []Pair{{Name: "Machines", Text: num(x.Machines) + ", checked " + num(x.MachinesChecked)}, {Name: "Findings", Text: num(x.Findings)}, {Name: "Left out by filters", Text: left}}
	if x.NotPicked > 0 {
		out.Facts = append(out.Facts, Pair{Name: "Not picked", Text: count(x.NotPicked, "finding", "findings")})
	}
	if n := x.Machines - x.MachinesChecked; n > 0 {
		out.Notes = append(out.Notes, Note{Icon: "no-read", Text: plural(n, "1 machine was not checked. The report says it on its first page.", "%s machines were not checked. The report says it on its first page.")})
	}
	if x.NotPicked > 0 {
		out.Notes = append(out.Notes, Note{Icon: "alert", Text: plural(x.NotPicked, "1 finding is not in it, because you picked others. The report says so on its first page.", "%s findings are not in it, because you picked others. The report says so on its first page.")})
	}
	for _, m := range x.Remarks {
		out.Notes = append(out.Notes, Note{Icon: "question", Text: core.Visible(m, 400), Fact: true})
	}
	return out
}

// builderParts fills the sections with their fields.
func (s *Server) builderParts(form *Form, items []core.ReportItem, page *builderPage) {
	open := form.Get("open")
	for i, x := range items {
		at := strconv.Itoa(i)
		name := func(field, words string) string {
			id := field + "-" + at
			form.Name(id, "items."+at+"."+field, words+" of section "+itoa(i+2))
			return id
		}
		// A field of a list has the value of its place, and not that of its name.
		field := func(f Field, value string) Field {
			f.Value, f.Error = value, form.Error(f.ID)
			for k := range f.Options {
				f.Options[k].Selected = f.Options[k].Value == value
			}
			return f
		}
		part, known := core.CustomPartOf(x.Section)
		row := builderPart{I: i, No: i + 2, Key: x.Section, Title: partTitle(x), First: i == 0, Last: i == len(items)-1, Open: open == at}
		row.Heading = field(Field{ID: name("heading", "the heading"), Name: "part_heading", Label: "Heading", Type: "text", InputClass: "mid2", Hint: "At most " + num(core.MaxReportHeading) + " characters"}, x.Heading)
		hide := func(name, value string) { row.Hidden = append(row.Hidden, Hidden{name, value}) }
		if !known { // a text, or a section that is not there any more
			row.Kind, row.About, row.Summary = "Own text", "A person wrote this. The report says so", "Text"
			if x.Section != core.ReportText {
				row.Kind, row.About = "Not known", "This section does not exist any more. Take it out"
			}
			row.Text = field(Field{ID: name("text", "the text"), Name: "part_text", Label: "Text", Type: "area", Rows: 4, Hint: "At most " + num(core.MaxReportText) + " characters. A line break makes a paragraph"}, x.Text)
			row.Open = row.Open || x.Text == "" && x.Heading == ""
			hide("part_sort", "")
			hide("part_group", "")
			hide("part_rows", "")
			page.Parts = append(page.Parts, s.checkedPart(form, row, at))
			continue
		}
		row.Heading.Placeholder = part.Title
		row.Kind, row.About, row.Summary = core.ReportTypeLabel(part.Type), part.About, "Heading"
		if part.Text {
			row.Summary = "Your own text"
			row.Text = field(Field{ID: name("text", "the text"), Name: "part_text", Label: "Your own text", Type: "area", Rows: 4, Hint: "Leave it empty, and fixed rules write it from the numbers. Each line is one request, and the report says that a person wrote it"}, x.Text)
		} else {
			hide("part_text", "")
		}
		if part.List() {
			row.Summary = "Columns, order, groups"
			groups := []Option{{Text: "No groups"}}
			for _, g := range part.Groups {
				groups = append(groups, Option{Value: string(g), Text: groupWords[g]})
			}
			row.Group = field(Field{ID: name("group", "the groups"), Name: "part_group", Label: "Groups", Type: "select", Options: groups}, string(x.Group))
			chosen := x.Columns
			if len(chosen) == 0 {
				chosen = part.Usual
			}
			sort := x.Sort
			if x.Descending {
				sort = "-" + sort
			}
			row.Sort = field(Field{ID: name("sort", "the order"), Name: "part_sort", Label: "Order", Type: "select", Options: sortOptions(append(slices.Clone(chosen), x.Sort))}, sort)
			rows := ""
			if n := form.Values["part_rows"]; i < len(n) {
				rows = n[i]
			}
			row.Rows = field(Field{ID: name("rows", "the rows"), Name: "part_rows", Label: "Rows at most", Type: "number", InputClass: "short", Min: "1", Max: strconv.Itoa(core.MaxReportRows), Hint: "Empty for as many as the file can show, " + num(core.MaxReportRows)}, rows)
			row.Detail = &Pills{Legend: "Detail"}
			for _, v := range part.Details {
				row.Detail.Items = append(row.Detail.Items, Choice{Name: "detail-" + at, Value: string(v), Head: detailWords[v], On: x.Detail == v})
			}
			name("columns", "the columns")
			for _, c := range part.Columns {
				on := slices.Contains(chosen, c)
				row.ColumnsOn += btoi(on)
				row.Columns = append(row.Columns, Option{Value: at + " " + c, Text: core.ReportColumnLabel(c), Selected: on})
			}
		} else {
			hide("part_sort", "")
			hide("part_group", "")
			hide("part_rows", "")
		}
		if part.Charts {
			if row.Summary == "Heading" {
				row.Summary = "Heading and drawing"
			}
			row.Charts = &Pills{Legend: "Drawing", Items: []Choice{{Name: "charts-" + at, Value: "on", Head: "With the chart", On: !x.NoCharts}, {Name: "charts-" + at, Value: "off", Head: "Only the numbers", On: x.NoCharts}}}
		}
		page.Parts = append(page.Parts, s.checkedPart(form, row, at))
	}
	page.Last = len(items) + 2
	page.Adding = form.Get("add")
	var group *builderGroup
	for _, x := range core.CustomParts() {
		if label := core.ReportTypeLabel(x.Type); group == nil || group.Name != label {
			page.Add = append(page.Add, builderGroup{Name: label})
			group = &page.Add[len(page.Add)-1]
		}
		group.Options = append(group.Options, Option{Value: x.Key, Text: x.Title, Selected: x.Key == page.Adding})
	}
}

// checkedPart collects the problems of a part that stand at none of its fields,
// and opens it when it has one.
func (s *Server) checkedPart(form *Form, row builderPart, at string) builderPart {
	for _, f := range []string{"section", "columns", "detail"} {
		form.Name(f+"-"+at, "items."+at+"."+f, "section "+itoa(row.No))
		if m := form.Error(f + "-" + at); m != "" {
			row.Errors = append(row.Errors, m)
		}
	}
	for _, f := range []Field{row.Heading, row.Text, row.Group, row.Sort, row.Rows} {
		row.Bad = row.Bad || f.Error != ""
	}
	row.Bad = row.Bad || len(row.Errors) > 0
	row.Open = row.Open || row.Bad
	return row
}

var groupWords = map[core.GroupBy]string{core.ByMachine: "Machine", core.ByOwner: "Owner", core.ByProduct: "Product", core.ByAttacks: "Attacks", core.ByScan: "Scan"}

var detailWords = map[core.ReportDetail]string{core.DetailSummary: "Only the numbers", core.DetailNormal: "Table", core.DetailFull: "Everything"}

// sortOptions are the orders of a list: by each of its columns, the way round
// that people ask for first.
func sortOptions(columns []string) []Option {
	out := []Option{{Text: "Most urgent first"}}
	seen := map[string]bool{"": true}
	for _, c := range columns {
		if seen[c] {
			continue
		}
		seen[c] = true
		label := core.ReportColumnLabel(c)
		switch {
		case strings.HasSuffix(c, "_at") || c == "until" || c == "at":
			out = append(out, Option{Value: c, Text: label + ", earliest first"}, Option{Value: "-" + c, Text: label + ", latest first"})
		case slices.Contains([]string{"findings_closed", "exposed", "exposed_by_version", "open_findings", "days_open", "overdue_days", "machines", "extended"}, c) || strings.HasPrefix(c, "detections_"):
			out = append(out, Option{Value: "-" + c, Text: label + ", highest first"}, Option{Value: c, Text: label + ", lowest first"})
		default:
			out = append(out, Option{Value: c, Text: label}, Option{Value: "-" + c, Text: label + ", from the end"})
		}
	}
	return out
}

// ---------- the basket ----------

// basketPage is the data of pages/report-basket.html.
type basketPage struct {
	Sub   string
	Rows  []basketRow
	Gone  int
	Empty *Empty
}

func (basketPage) Place() string { return "/reports/basket" }

type basketRow struct {
	core.BasketItem
	Icon, Href, Do, Field, What string
}

func (s *Server) basketShow(w http.ResponseWriter, r *Request) error {
	b, err := s.opts.Services.Reports.Basket(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	page := basketPage{Sub: sentence(countWord(len(b.Items))) + plural(len(b.Items), " entry", " entries") + ", collected in the lists. A report takes a copy: emptying the basket changes nothing that was made."}
	if len(b.Items) == 0 {
		page.Sub = ""
		page.Empty = &Empty{Icon: "box", Head: "Nothing is in the basket", Text: "Collect findings, machines, flaws or updates while you work in the lists. Then make a report of exactly these.", Actions: []Button{{Href: "/findings", Text: "Findings", Main: true}, {Href: "/reports/builder", Text: "Make a report without it"}}}
		return s.Render(w, r, http.StatusOK, "report-basket", "Report basket", page)
	}
	for _, x := range b.Items {
		row := basketRow{BasketItem: x, Do: "remove " + string(x.Kind)}
		switch x.Kind {
		case core.BasketFinding:
			row.Icon, row.Field, row.What, row.Href = "findings", "finding", "Finding", "/findings/"+x.Ref
		case core.BasketMachine:
			row.Icon, row.Field, row.What, row.Href = "machines", "machine", "Machine", "/machines/"+x.Ref
		case core.BasketUpdate:
			row.Icon, row.Field, row.What, row.Href = "fixes", "fix", "Update", "/fixes/"+x.Ref
		default:
			row.Icon, row.Field, row.What = "detections", "detection", "Flaw. Looked for on every machine"
			if row.Href = "/findings?" + (url.Values{"detection": {x.Ref}}).Encode(); s.mayOpen(r.Principal, "/cve/{id}") && strings.HasPrefix(x.Ref, "CVE-") {
				row.Href = "/cve/" + x.Ref
			}
		}
		if x.Gone {
			row.Href = ""
			page.Gone++
		}
		if x.Detail != "" {
			row.What += ", " + core.Visible(x.Detail, 200)
		}
		page.Rows = append(page.Rows, row)
	}
	return s.Render(w, r, http.StatusOK, "report-basket", "Report basket", page)
}
