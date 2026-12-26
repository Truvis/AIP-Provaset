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

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The form of a report. It makes a report once, plans it, changes a planned
// report, and saves a template. Without a script every button sends the whole
// form, and the page comes back with everything that was typed.
//
// The names of the fields are those of the design. "shown" is the type for
// which the sections and files on the page were made: when another type is
// chosen meanwhile, those of the new type come in their place.

// reportFormPage is the data of pages/report-new.html.
type reportFormPage struct {
	Form      *Form
	Templates int
	Template  *core.ReportTemplate
	Plan      *core.ReportPlan
	Types     []Choice
	Scopes    map[string]Choice
	Periods   []Choice
	NoPeriod  bool
	Dates     Choice
	Sections  []Section
	Formats   []Choice
	When      map[string]Choice
	Send      map[string]Choice
	Fields    map[string]Field
	KEV       bool
	Accepted  bool
	Changed   bool
	Shown     core.ReportType
	Order     string
	Preview   *reportPreview
	Action    string
	Button    string
	CanPlan   bool
	Errors    map[string]string
	TypesN    string
	Starters  []Line
}

// reportPreview is what the report would contain.
type reportPreview struct {
	Say, More, Owners string
	Facts             []Pair
	Chapters          []Chapter
	Leaf              Leaf
	NotChecked        int
	Draft             string
	// Broken is set when the entries have a problem, so nothing can be
	// counted.
	Broken bool
}

func (s *Server) reportNew(w http.ResponseWriter, r *Request) error {
	ctx, p, reports, q := r.Context(), r.Principal, s.opts.Services.Reports, r.URL.Query()
	form := NewForm(nil)
	var plan *core.ReportPlan
	var def core.ReportDefinition
	switch {
	case q.Get("plan") != "" && q.Get("plan") != "1":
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
			def.TemplateID = t.ID
		}
		if path := formOf(def, "plan", x.ID); path != "" {
			SeeOther(w, r, path)
			return nil
		}
	case q.Get("template") != "":
		t, err := reports.Template(ctx, p, q.Get("template"))
		if err != nil {
			return err
		}
		def = t.Definition
		if path := formOf(def, "template", t.ID); path != "" {
			SeeOther(w, r, path)
			return nil
		}
		def.TemplateID = t.ID
	case q.Get("report") != "":
		x, err := reports.Get(ctx, p, q.Get("report"))
		if err != nil {
			return err
		}
		def = x.Definition
		if path := formOf(def, "report", x.ID); path != "" {
			SeeOther(w, r, path)
			return nil
		}
	default:
		t := core.ReportType(cmp.Or(q.Get("type"), string(core.ReportExecutive)))
		if !slices.Contains(core.ReportTypes(), t) {
			return core.Invalidf("type", "There is no type of report %q.", core.Visible(string(t), 40))
		}
		var err error
		if def, err = s.usualDefinition(r, t); err != nil {
			return err
		}
	}
	if err := s.fillDefinition(r, form, def); err != nil {
		return err
	}
	if plan != nil {
		fillPlan(form, *plan)
		stored, err := s.planWhole(r, *plan)
		if err != nil {
			return err
		}
		form.Stored(stored, planShared)
	}
	// Another page can choose some of it: "/reports/new?type=changes&from=...".
	for _, name := range []string{"scope", "own", "tag", "machine", "period", "from", "to", "when"} {
		if v := q.Get(name); v != "" {
			form.Values.Set(name, core.Visible(v, 200))
		}
	}
	if q.Get("scope") == "" {
		for name, scope := range map[string]string{"own": "owner", "tag": "tag", "machine": "one"} {
			if q.Get(name) != "" {
				form.Values.Set("scope", scope)
			}
		}
	}
	if id := q.Get("machine"); core.ValidID(id) {
		m, err := s.opts.Services.Machines.Get(ctx, p, id)
		if err != nil {
			return err
		}
		form.Values.Set("machine", m.Name)
		if q.Get("type") == string(core.ReportTechnical) && form.Get("title") == reportTitles[core.ReportTechnical] {
			form.Values.Set("title", "Findings of "+m.Name+", in detail")
		}
	}
	return s.reportForm(w, r, http.StatusOK, form, plan)
}

// usualDefinition is what a new report of a type starts with.
func (s *Server) usualDefinition(r *Request, t core.ReportType) (core.ReportDefinition, error) {
	d := core.ReportDefinition{Type: t, Title: reportTitles[t], Handling: handlingText, Formats: usualFormats(t), Period: core.DefaultPeriod(t), PageSize: core.PageA4, Zone: "UTC"}
	brands, err := s.allBrands(r)
	if err != nil {
		return d, err
	}
	for _, b := range brands {
		if b.Default {
			d.BrandID = b.ID
		}
	}
	// The time zone of the last report is a better guess than UTC.
	last, err := s.opts.Services.Reports.Plans(r.Context(), r.Principal, core.Page{Limit: 1})
	if err != nil {
		return d, err
	}
	for _, x := range last.Items {
		if x.Cadence != nil && x.Cadence.Zone != "" {
			d.Zone = x.Cadence.Zone
		}
	}
	return d, nil
}

func usualFormats(t core.ReportType) []core.ReportFormat {
	switch t {
	case core.ReportEvidence:
		return []core.ReportFormat{core.FormatZIP}
	case core.ReportExecutive:
		return []core.ReportFormat{core.FormatHTML, core.FormatPDF}
	}
	return []core.ReportFormat{core.FormatHTML, core.FormatPDF, core.FormatXLSX}
}

// fillDefinition writes a definition into the fields of the form.
func (s *Server) fillDefinition(r *Request, form *Form, d core.ReportDefinition) error {
	v := form.Values
	v.Set("type", string(d.Type))
	v.Set("shown", string(d.Type))
	v.Set("template", d.TemplateID)
	v.Set("title", d.Title)
	v.Set("intro", d.Intro)
	v.Set("mono", d.Handling)
	v.Set("brand", d.BrandID)
	v.Set("zone", cmp.Or(d.Zone, "UTC"))
	v.Set("size", string(cmp.Or(d.PageSize, core.PageA4)))
	switch scope := d.Scope; {
	case d.PerOwner:
		v.Set("scope", "each")
	case len(scope.Machines) > 0:
		v.Set("scope", "one")
		var names []string
		for _, id := range scope.Machines {
			m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
			switch {
			case err == nil:
				names = append(names, m.Name)
			case !errors.Is(err, core.ErrNotFound): // a machine that is gone falls out
				return err
			}
		}
		v.Set("machine", strings.Join(names, ", "))
	case len(scope.Tags) > 0:
		v.Set("scope", "tag")
		v["tag"] = slices.Clone(scope.Tags)
	case len(scope.Owners) > 0:
		v.Set("scope", "owner")
		v.Set("own", cmp.Or(scope.Owners[0], noOwner))
	default:
		v.Set("scope", "all")
	}
	v.Set("verdict", verdictChoice(d.Verdicts))
	v.Set("prio", priorityChoice(d.Priorities))
	if d.KEVOnly {
		v.Set("kev", "1")
	}
	if d.WithAccepted {
		v.Set("accepted", "1")
	}
	v.Set("sort", string(d.UpdateOrder))
	fillPeriod(v, cmp.Or(d.Period, core.DefaultPeriod(d.Type)))
	sections := d.Sections
	if len(sections) == 0 {
		for _, x := range core.ReportSections(d.Type) {
			sections = append(sections, x.Name)
		}
	}
	v["section"] = slices.Clone(sections)
	v.Set("order", strings.Join(sections, ","))
	columns := d.Columns
	if len(columns) == 0 {
		columns = core.ReportColumns(d.Type)
	}
	v["col"] = slices.Clone(columns)
	v["format"] = nil
	for _, f := range d.Formats {
		v.Add("format", string(f))
	}
	v.Set("when", "now")
	v.Set("send", "link")
	return nil
}

func fillPeriod(v url.Values, p core.ReportPeriod) {
	v.Set("period", "")
	switch p.Kind {
	case core.PeriodDays:
		v.Set("period", strconv.Itoa(p.Days))
	case core.PeriodPreviousMonth:
		v.Set("period", "month")
	case core.PeriodPreviousQuarter:
		v.Set("period", "quarter")
	case core.PeriodSinceLastRun:
		v.Set("period", "since")
	case core.PeriodDates:
		v.Set("period", "dates")
		v.Set("from", isoDate(p.From))
		v.Set("to", isoDate(lastDay(p.To)))
	case core.PeriodScans:
		v.Set("period", "scans")
		v.Set("from_scan", p.FromScan)
		v.Set("to_scan", p.ToScan)
	}
}

// noOwner stands for "no owner" in a field with owners.
const noOwner = "\u2205"

// The choices of the fields "verdict" and "prio" of the form.
var (
	verdictChoices = []struct {
		value, text string
		verdicts    []model.Verdict
	}{{"", "All open verdicts", nil}, {"exposed", "Exposed only", []model.Verdict{model.VerdictExposed, core.ExposedByVersion}},
		{"unknown", "Exposed and exposure unknown", []model.Verdict{model.VerdictExposed, core.ExposedByVersion, model.VerdictAffectedExposureUnknown}},
		{"seen", "Exposed, without those by version", []model.Verdict{model.VerdictExposed}}}
	priorityChoices = []struct {
		value, text string
		levels      []model.Level
	}{{"", "All", nil}, {"high", "High and above", []model.Level{model.LevelCritical, model.LevelHigh}}, {"critical", "Critical only", []model.Level{model.LevelCritical}}}
)

// ownChoice is a filter that this form does not offer. It was made through the
// API, is shown as it is, and is kept.
const ownChoice = "own:"

func verdictChoice(list []model.Verdict) string {
	for _, c := range verdictChoices {
		if sameSet(c.verdicts, list) {
			return c.value
		}
	}
	return ownChoice + commaList(list)
}

func priorityChoice(list []model.Level) string {
	for _, c := range priorityChoices {
		if sameSet(c.levels, list) {
			return c.value
		}
	}
	return ownChoice + commaList(list)
}

func sameSet[T comparable](a, b []T) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(x T) bool { return !slices.Contains(b, x) })
}

func commaList[T ~string](list []T) string {
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = string(x)
	}
	return strings.Join(out, ",")
}

func cutList[T ~string](s string) []T {
	var out []T
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, T(x))
		}
	}
	return out
}

// readDefinition reads the definition out of the form. Problems that only this
// form can see are in the error, under the names that the service uses.
func (s *Server) readDefinition(r *Request, form *Form) (core.ReportDefinition, error) {
	var problems core.Problems
	d := core.ReportDefinition{Type: core.ReportType(form.Get("type")), Title: form.Get("title"), Intro: strings.TrimSpace(strings.ReplaceAll(form.Values.Get("intro"), "\r\n", "\n")), Handling: form.Get("mono"), BrandID: form.Get("brand"),
		TemplateID: form.Get("template"), Zone: form.Get("zone"), PageSize: core.PageSize(form.Get("size")), KEVOnly: form.Has("kev"), WithAccepted: form.Has("accepted"), UpdateOrder: core.UpdateOrder(form.Get("sort"))}
	switch form.Get("scope") {
	case "", "all":
	case "each":
		d.PerOwner = true
	case "owner":
		if owner := form.Get("own"); owner == noOwner {
			d.Scope.Owners = []string{""}
		} else if owner != "" {
			d.Scope.Owners = []string{owner}
		} else {
			problems.Addf("owner", "Choose an owner.")
		}
	case "tag":
		for _, t := range form.Values["tag"] {
			if t != "" {
				d.Scope.Tags = append(d.Scope.Tags, t)
			}
		}
		if len(d.Scope.Tags) == 0 {
			problems.Addf("tag", "Choose a tag.")
		}
	case "one":
		ids, err := s.reportMachines(r, form.Get("machine"))
		problems.Add(err)
		d.Scope.Machines = ids
	default:
		problems.Addf("scope", "Choose which machines it covers.")
	}
	d.Verdicts = pick(form.Get("verdict"), func(v string) ([]model.Verdict, bool) {
		for _, c := range verdictChoices {
			if c.value == v {
				return c.verdicts, true
			}
		}
		return nil, false
	})
	d.Priorities = pick(form.Get("prio"), func(v string) ([]model.Level, bool) {
		for _, c := range priorityChoices {
			if c.value == v {
				return c.levels, true
			}
		}
		return nil, false
	})
	var err error
	if d.Period, err = readPeriod(form, d.Type); err != nil {
		problems.Add(err)
	}
	d.Sections = readSections(form, d.Type)
	d.Columns = readColumns(form, d.Type)
	allowed := core.ReportFormats(d.Type)
	for _, f := range formatOrder {
		if form.Is("format", string(f)) && slices.Contains(allowed, f) {
			d.Formats = append(d.Formats, f)
		}
	}
	if len(d.Formats) == 0 && form.Get("shown") != string(d.Type) {
		d.Formats = usualFormats(d.Type)
	}
	return d, problems.Err()
}

// pick turns a choice of the form into the list it stands for.
func pick[T ~string](v string, known func(string) ([]T, bool)) []T {
	if own, ok := strings.CutPrefix(v, ownChoice); ok {
		return cutList[T](own)
	}
	list, _ := known(v)
	return list
}

func readPeriod(form *Form, t core.ReportType) (core.ReportPeriod, error) {
	if core.DefaultPeriod(t).Kind == core.PeriodNone {
		return core.ReportPeriod{}, nil
	}
	switch v := form.Get("period"); v {
	case "":
		return core.DefaultPeriod(t), nil
	case "month":
		return core.ReportPeriod{Kind: core.PeriodPreviousMonth}, nil
	case "quarter":
		return core.ReportPeriod{Kind: core.PeriodPreviousQuarter}, nil
	case "since":
		return core.ReportPeriod{Kind: core.PeriodSinceLastRun, Days: core.DefaultPeriod(t).Days}, nil
	case "scans":
		return core.ReportPeriod{Kind: core.PeriodScans, FromScan: form.Get("from_scan"), ToScan: form.Get("to_scan")}, nil
	case "dates":
		var problems core.Problems
		p := core.ReportPeriod{Kind: core.PeriodDates, From: form.Date("from", &problems, "from"), To: form.Date("to", &problems, "to")}
		if form.Get("from") == "" {
			problems.Addf("from", "Give the first day.")
		}
		if form.Get("to") == "" {
			problems.Addf("to", "Give the last day.")
		} else {
			p.To = p.To.AddDate(0, 0, 1) // the end is not part of the period
		}
		if err := problems.Err(); err != nil {
			return p, err
		}
		if !p.From.Before(p.To) {
			return p, core.Invalidf("from", "The first day lies after the last day.")
		}
		return p, nil
	default:
		n := number(v, 0, core.MaxReportDays+1)
		if n < 1 || n > core.MaxReportDays {
			return core.ReportPeriod{}, core.Invalidf("days", "Choose a period.")
		}
		return core.ReportPeriod{Kind: core.PeriodDays, Days: n}, nil
	}
}

// sectionOrder is every section of a type in the order of the form.
func sectionOrder(form *Form, t core.ReportType) []string {
	var known, out []string
	for _, x := range core.ReportSections(t) {
		known = append(known, x.Name)
	}
	for _, name := range cutList[string](form.Get("order")) {
		if contains(known, name) && !contains(out, name) {
			out = append(out, name)
		}
	}
	if len(out) == 0 || form.Get("shown") != string(t) {
		return known
	}
	for _, name := range known {
		if !contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// readSections are the sections that are on, nil when it is the usual list.
func readSections(form *Form, t core.ReportType) []string {
	if form.Get("shown") != string(t) {
		return nil
	}
	var usual, out []string
	for _, x := range core.ReportSections(t) {
		usual = append(usual, x.Name)
	}
	for _, name := range sectionOrder(form, t) {
		if form.Is("section", name) {
			out = append(out, name)
		}
	}
	if slices.Equal(usual, out) {
		return nil
	}
	return out
}

func readColumns(form *Form, t core.ReportType) []string {
	all := core.ReportColumns(t)
	if form.Get("shown") != string(t) || len(all) == 0 {
		return nil
	}
	var out []string
	for _, name := range all {
		if form.Is("col", name) {
			out = append(out, name)
		}
	}
	if len(out) == len(all) || len(out) == 0 {
		return nil
	}
	return out
}

// move changes the order of the sections when one of the arrows was pressed.
func move(form *Form) bool {
	name, by := form.Get("up"), -1
	if name == "" {
		name, by = form.Get("down"), 1
	}
	if name == "" {
		return false
	}
	order := sectionOrder(form, core.ReportType(form.Get("type")))
	if i := slices.Index(order, name); i >= 0 && i+by >= 0 && i+by < len(order) {
		order[i], order[i+by] = order[i+by], order[i]
	}
	form.Values.Set("order", strings.Join(order, ","))
	return true
}

// reportMachines finds machines by name, address or id. Several stand with a
// comma between them.
func (s *Server) reportMachines(r *Request, text string) ([]string, error) {
	var ids []string
	for _, name := range strings.Split(text, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, core.MachineFilter{Query: name}, core.SortMachineName, core.Ascending, core.Page{Limit: 50})
		if err != nil {
			return nil, err
		}
		var exact []string
		for _, m := range list.Items {
			if strings.EqualFold(m.Name, name) || strings.EqualFold(m.Target, name) || m.ID == name {
				exact = append(exact, m.ID)
			}
		}
		switch {
		case len(exact) > 0: // the web and the SSH machine of one host have one name
			ids = append(ids, exact...)
		case len(list.Items) == 1:
			ids = append(ids, list.Items[0].ID)
		case len(list.Items) == 0:
			return nil, core.Invalidf("machine", "No machine has the name or address %s.", core.Visible(name, 100))
		default:
			var names []string
			for _, m := range list.Items {
				names = append(names, core.Visible(m.Name, 60))
			}
			return nil, core.Invalidf("machine", "Several machines fit: %s. Write the whole name.", andMore(names, 3))
		}
	}
	if len(ids) == 0 {
		return nil, core.Invalidf("machine", "Name a machine.")
	}
	return ids, nil
}

// ---------- the plan in the form ----------

const nobody = "none"

func fillPlan(form *Form, x core.ReportPlan) {
	v := form.Values
	v.Set("plan", x.ID)
	v.Set("when", "plan")
	v.Set("pname", x.Name)
	v.Set("every", "week")
	if c := x.Cadence; c != nil {
		v.Set("time", timeText(core.TimeOfDay{Hour: c.Hour, Minute: c.Minute}))
		if x.Definition.Zone == "" && c.Zone != "" {
			v.Set("zone", c.Zone) // the form has one zone for the report and its time
		}
		if len(c.Weekdays) > 0 {
			v.Set("day", strconv.Itoa(int(c.Weekdays[0])))
		}
		v.Set("mday", strconv.Itoa(cmp.Or(c.Day, 1)))
		switch c.Kind {
		case core.CadenceDaily:
			v.Set("every", "day")
		case core.CadenceMonthly:
			v.Set("every", "month")
		case core.CadenceQuarterly:
			v.Set("every", "quarter")
		case core.CadenceMonthlyWeekday, core.CadenceHours:
			v.Set("every", "own")
		}
		if len(c.Weekdays) > 1 {
			v.Set("every", "own")
		}
	} else if x.AfterScheduleID != "" {
		v.Set("every", "after")
		v.Set("after", x.AfterScheduleID)
	} else {
		v.Set("every", "hand")
	}
	v["dest"] = slices.Clone(x.Destinations)
	if len(x.Destinations) == 0 {
		v.Set("dest", nobody)
	}
	if x.Attach {
		v.Set("send", "file")
	}
	if x.OnlyChanges {
		v.Set("changed", "1")
	}
}

// readPlan reads the part of the form about when and to whom. old is the plan
// that is changed, or an empty one.
func readPlan(form *Form, d core.ReportDefinition, old core.ReportPlan) (core.ReportPlan, error) {
	x := old
	var problems core.Problems
	x.Name, x.Definition, x.OnlyChanges, x.Attach = form.Get("pname"), d, form.Has("changed"), form.Is("send", "file")
	x.Destinations = []string{}
	for _, id := range form.Values["dest"] {
		if id != "" && id != nobody {
			x.Destinations = append(x.Destinations, id)
		}
	}
	every := form.Get("every")
	if every == "own" && old.Cadence != nil {
		return x, nil // a rhythm that this form cannot show stays as it is
	}
	x.Cadence, x.AfterScheduleID = nil, ""
	switch every {
	case "hand":
		return x, nil
	case "after":
		if x.AfterScheduleID = form.Get("after"); x.AfterScheduleID == "" {
			problems.Addf("after_schedule_id", "Choose a scan schedule.")
		}
		return x, problems.Err()
	}
	at := readTime(form, "time", "time", &problems)
	c := &core.Cadence{Hour: at.Hour, Minute: at.Minute, Zone: cmp.Or(d.Zone, "UTC")}
	if old.Cadence != nil && old.Definition.Zone != "" && old.Definition.Zone == d.Zone {
		c.Zone = old.Cadence.Zone // two zones can be set through the API, and nobody has changed them here
	}
	switch every {
	case "day":
		c.Kind = core.CadenceDaily
	case "month", "quarter":
		c.Kind = map[string]core.CadenceKind{"month": core.CadenceMonthly, "quarter": core.CadenceQuarterly}[every]
		if c.Day, _ = strconv.Atoi(form.Get("mday")); c.Day == 0 {
			c.Day = 1
		}
	default:
		c.Kind = core.CadenceWeekly
		c.Weekdays = []time.Weekday{time.Weekday(number(form.Get("day"), 0, 6))}
	}
	x.Cadence = c
	return x, problems.Err()
}

// ---------- the page ----------

func (s *Server) reportForm(w http.ResponseWriter, r *Request, status int, form *Form, plan *core.ReportPlan) error {
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	t := core.ReportType(form.Get("type"))
	if !slices.Contains(core.ReportTypes(), t) {
		t = core.ReportExecutive
		form.Values.Set("type", string(t))
	}
	page := reportFormPage{Form: form, Plan: plan, KEV: form.Has("kev"), Accepted: form.Has("accepted"), Changed: form.Has("changed"), Shown: t, Action: "/reports", CanPlan: true}
	s.nameReportFields(form)
	namePlanFields(form)
	// Another type was chosen since the page was made: its own title, its own
	// files and its own period come in the place of the usual ones.
	if old := core.ReportType(form.Get("shown")); old != t && old != "" {
		if form.Get("title") == reportTitles[old] {
			form.Values.Set("title", reportTitles[t])
		}
		form.Values["format"] = nil
		for _, f := range usualFormats(t) {
			form.Values.Add("format", string(f))
		}
		form.Values["section"], form.Values["col"] = nil, core.ReportColumns(t)
		for _, x := range core.ReportSections(t) {
			form.Values.Add("section", x.Name)
		}
		form.Values.Set("order", "")
		if form.Get("period") == "" {
			fillPeriod(form.Values, core.DefaultPeriod(t))
		}
	}
	templates, err := s.allTemplates(r)
	if err != nil {
		return err
	}
	page.Templates = len(templates)
	if i := slices.IndexFunc(templates, func(x core.ReportTemplate) bool { return x.ID == form.Get("template") }); i >= 0 {
		page.Template = &templates[i]
	}
	for _, x := range core.ReportTypes() {
		page.Types = append(page.Types, form.Choice("type", string(x), core.ReportTypeLabel(x), reportAnswers[x], false))
	}
	page.TypesN = countWord(len(page.Types))
	for _, x := range core.ReportStarters() {
		page.Starters = append(page.Starters, Line{Icon: starterIcons[x.Name], Text: x.Label, Sub: x.For, Href: "/reports/builder?starter=" + x.Name})
	}
	page.Starters = append(page.Starters, Line{Icon: "box", Text: "From your basket", Sub: "What you have collected in the lists, and nothing else", Href: "/reports/builder?basket=1"},
		Line{Icon: "flag", Text: "Threat brief about one flaw", Sub: "Who has it, what is known about attacks, what to do. Look for the flaw first: the button is on its page", Href: "/search"})
	page.Sections, page.Order = reportSections(form, t)
	page.Formats = formatChoices(form, t)
	if err := s.reportScope(r, form, &page); err != nil {
		return err
	}
	s.reportTimes(r, form, t, &page)
	if err := s.reportLook(r, form, &page); err != nil {
		return err
	}
	if err := s.reportPlanFields(r, form, &page); err != nil {
		return err
	}
	d, err := s.readDefinition(r, form)
	if err == nil {
		// The preview reads what the report would read. With thousands of
		// findings that takes longer than somebody waits for a form.
		var o core.ReportOutline
		within, done := context.WithTimeout(ctx, s.opts.PreviewLimit)
		o, err = reports.Preview(within, p, d)
		switch late := within.Err() != nil && ctx.Err() == nil; {
		case err == nil:
			page.Preview = newPreview(r.Now, d, o, form)
		case late:
			page.Preview, err = largePreview(d), nil
		}
		done()
	}
	if e := core.AsError(err); e != nil {
		if e.Code != core.CodeInvalid && e.Code != core.CodeNotImplemented {
			return err
		}
		if page.Preview = (&reportPreview{Broken: true}); form.Refused || r.Method == http.MethodGet {
			// The problems stand at the fields already, or somebody has only just
			// opened the page.
		} else {
			form.Lead = "The preview needs a change first."
			form.Refuse(err)
		}
	}
	if page.Preview != nil && !page.Preview.Broken {
		page.Preview.Leaf = Leaf{Head: s.leafHead(r, form.Get("brand")), Title: core.ReportTypeLabel(t), Chapters: page.Preview.Chapters}
	}
	page.Button = "Make the report"
	switch {
	case plan != nil:
		page.Button, page.Action = "Save the changes", "/reports/plans/"+plan.ID
	case form.Is("when", "plan"):
		page.Button = "Plan the report"
	}
	page.Errors = map[string]string{"formats": form.Error("formats"), "scope": form.Error("scope"), "attach": form.Error("attach"), "sections": form.Error("sections")}
	title := "New report"
	if plan != nil {
		title = "Change " + core.Visible(plan.Name, 100)
	}
	return s.Render(w, r, status, "report-new", titleOf(form, title), page)
}

func (s *Server) nameReportFields(form *Form) {
	for _, x := range [][3]string{{"own", "owner", "the owner"}, {"tag", "tag", "the tag"}, {"machine", "machine", "the machine"}, {"scope", "per_owner", "the machines"}, {"from", "from", "the period"}, {"to", "to", "the last day"},
		{"sections", "sections", "the sections"}, {"title", "title", "the title"}, {"zone", "zone", "the time zone"}, {"size", "page_size", "the page size"}, {"mono", "handling", "the line at the foot"}, {"intro", "intro", "the introduction"},
		{"formats", "formats", "the files"}, {"time", "time", "the time"}, {"after", "after_schedule_id", "the scan schedule"}} {
		form.Name(x[0], x[1], x[2])
	}
}

func namePlanFields(form *Form) {
	form.Name("pname", "name", "the name of the planned report")
	form.Name("dest", "destinations", "the destination")
	form.Name("attach", "attach", "the way of sending")
}

// reportSections are the sections of the form with their arrows, and the
// order as one text for a hidden field.
func reportSections(form *Form, t core.ReportType) ([]Section, string) {
	titles := map[string]string{}
	for _, x := range core.ReportSections(t) {
		titles[x.Name] = x.Title
	}
	order := sectionOrder(form, t)
	out := []Section{{Text: aboutTitle, Sub: aboutSub, Fixed: true}}
	for i, name := range order {
		x := Section{Value: name, Text: titles[name], Sub: sectionTexts[name], On: form.Is("section", name), First: i == 0, Last: i == len(order)-1}
		if name == listSection[t] {
			for _, c := range core.ReportColumns(t) {
				x.Columns = append(x.Columns, Option{Value: c, Text: columnText(c), Selected: form.Is("col", c)})
				x.ColumnsOn += map[bool]int{true: 1}[form.Is("col", c)]
			}
		}
		out = append(out, x)
	}
	return append(out, Section{Text: limitsTitle, Sub: limitsSub, Fixed: true}), strings.Join(order, ",")
}

func formatChoices(form *Form, t core.ReportType) []Choice {
	var out []Choice
	for _, f := range sortedFormats(core.ReportFormats(t)) {
		name, text, _ := formatText(f)
		c := form.Choice("format", string(f), name, text, false)
		c.Many = true
		out = append(out, c)
	}
	return out
}

func (s *Server) reportScope(r *Request, form *Form, page *reportFormPage) error {
	ctx, p := r.Context(), r.Principal
	owners, err := s.opts.Services.Findings.Owners(ctx, p)
	if err != nil {
		return err
	}
	tags, err := s.opts.Services.Machines.Tags(ctx, p)
	if err != nil {
		return err
	}
	state, err := s.opts.Services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	var own, tag []Option
	for _, o := range owners {
		if o != "" {
			own = append(own, Option{Value: o, Text: core.Visible(o, 60)})
		}
	}
	each := "Each holds only the machines of its owner"
	if n := len(own); n > 0 {
		// Machines without an owner get a report too.
		marks, err := s.opts.Services.Dashboard.Estate(ctx, p)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(marks, func(m core.MachineMark) bool { return m.Owner == "" }) {
			n++
		}
		each = count(n, "report", "reports") + " in one run. " + each
	}
	own = append(own, Option{Value: noOwner, Text: "No owner"})
	for _, x := range tags {
		tag = append(tag, Option{Value: x.Tag, Text: core.Visible(x.Tag, 60)})
	}
	page.Scopes = map[string]Choice{
		"all": form.Choice("scope", "all", "All machines", count(state.Machines, "machine", "machines"), true), "owner": form.Choice("scope", "owner", "Machines of an owner", "", false),
		"tag": form.Choice("scope", "tag", "Machines with a tag", "", false), "one": form.Choice("scope", "one", "One machine", "", false), "each": form.Choice("scope", "each", "One report for each owner", each, false)}
	verdicts, priorities := []Option{}, []Option{}
	for _, c := range verdictChoices {
		verdicts = append(verdicts, Option{Value: c.value, Text: c.text})
	}
	for _, c := range priorityChoices {
		priorities = append(priorities, Option{Value: c.value, Text: c.text})
	}
	if v := form.Get("verdict"); strings.HasPrefix(v, ownChoice) {
		var names []string
		for _, x := range cutList[model.Verdict](strings.TrimPrefix(v, ownChoice)) {
			names = append(names, core.VerdictLabel(x))
		}
		verdicts = append(verdicts, Option{Value: v, Text: strings.Join(names, ", ")})
	}
	if v := form.Get("prio"); strings.HasPrefix(v, ownChoice) {
		priorities = append(priorities, Option{Value: v, Text: sentence(strings.ReplaceAll(strings.TrimPrefix(v, ownChoice), ",", ", "))})
	}
	page.Fields = fieldsOf(form, Field{ID: "own", Label: "Owner", Type: "select", Options: own}, Field{ID: "tag", Label: "Tag", Type: "select", Options: tag}, Field{ID: "machine", Label: "Name or address", Plain: true, Autocomplete: "off", MaxLength: 1000},
		Field{ID: "verdict", Label: "Verdicts", Type: "select", Options: verdicts}, Field{ID: "prio", Label: "Priority", Type: "select", Options: priorities},
		Field{ID: "sort", Label: "Order of the updates", Type: "select", Options: []Option{{Value: string(core.OrderUrgency), Text: "Used in attacks, then exposed"}, {Value: string(core.OrderDue), Text: "Earliest due date"}, {Value: string(core.OrderPackage), Text: "Name of the package"}}})
	return nil
}

// reportTimes are the choices of the period, with the days they mean today.
func (s *Server) reportTimes(r *Request, form *Form, t core.ReportType, page *reportFormPage) {
	usual := core.DefaultPeriod(t)
	if usual.Kind == core.PeriodNone {
		page.NoPeriod = true
		return
	}
	today := core.DayOf(r.Now).Time()
	last := []int{7, 30, 90}
	if v, err := strconv.Atoi(form.Get("period")); err == nil && !slices.Contains(last, v) && v > 0 {
		last = append(last, v)
		slices.Sort(last)
	}
	words := func(from, to time.Time) string {
		if from.Year() != to.Year() {
			return longDay(from) + " to " + longDay(to)
		}
		if from.Month() == to.Month() {
			return from.Format("2") + " to " + to.Format("2 January")
		}
		return from.Format("2 January") + " to " + to.Format("2 January")
	}
	for _, n := range last {
		page.Periods = append(page.Periods, form.Choice("period", strconv.Itoa(n), "Last "+num(n)+" days", words(today.AddDate(0, 0, 1-n), today), n == usual.Days))
	}
	month := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC)
	page.Periods = append(page.Periods, form.Choice("period", "month", "The month before", words(month.AddDate(0, -1, 0), month.AddDate(0, 0, -1)), false))
	quarter := time.Date(today.Year(), (today.Month()-1)/3*3+1, 1, 0, 0, 0, 0, time.UTC)
	page.Periods = append(page.Periods, form.Choice("period", "quarter", "The quarter before", words(quarter.AddDate(0, -3, 0), quarter.AddDate(0, 0, -1)), false))
	if form.Is("period", "scans") {
		page.Periods = append(page.Periods, form.Choice("period", "scans", "Between two scans", "The scans that were chosen through the API", false))
	}
	page.Periods = append(page.Periods, form.Choice("period", "since", "Since the last run", "For planned reports. No day is left out and none counts twice", false))
	page.Dates = form.Choice("period", "dates", "Between two days", "", false)
}

func (s *Server) reportLook(r *Request, form *Form, page *reportFormPage) error {
	fields, err := s.lookFields(r, form)
	if err != nil {
		return err
	}
	for _, f := range append(fields, form.Field(Field{ID: "from", Label: "From", Type: "date"}), form.Field(Field{ID: "to", Label: "To", Type: "date"}),
		form.Field(Field{ID: "title", Label: "Title", MaxLength: core.MaxReportTitle, Required: true}),
		form.Field(Field{ID: "intro", Label: "Introduction", Type: "area", Rows: 3, MaxLength: core.MaxReportIntro, Hint: "Plain text, up to 2,000 characters. Leave it empty if you need none"})) {
		page.Fields[f.ID] = f
	}
	return nil
}

// lookFields are the fields that the form of a report and that of a template
// share.
func (s *Server) lookFields(r *Request, form *Form) ([]Field, error) {
	brands, err := s.allBrands(r)
	if err != nil {
		return nil, err
	}
	var list []Option
	for _, b := range brands {
		list = append(list, Option{Value: b.ID, Text: core.Visible(b.Name, 100)})
	}
	list = append(list, Option{Value: "", Text: s.plainBrand()})
	look := Field{ID: "brand", Label: "Brand", Type: "select", Options: list}
	if id := form.Get("brand"); core.ValidID(id) {
		look.HintHref, look.HintLink = "/reports/brands/"+id, "Change this brand"
	}
	return []Field{form.Field(look), form.Field(zoneField("zone", "Time zone", "UTC is always printed too.")),
		form.Field(Field{ID: "size", Label: "Page size", Type: "select", Options: []Option{{Value: string(core.PageA4), Text: "A4"}, {Value: string(core.PageLetter), Text: "Letter"}}}),
		form.Field(Field{ID: "mono", Label: "Handling", MaxLength: 200, Suggest: handlingLines(), Hint: "Printed on each page. Choose a label, or write a line of your own"})}, nil
}

// handlingLines are proposed for the line that says how a report may be passed
// on: the labels of the Traffic Light Protocol, then the usual sentence.
func handlingLines() []string {
	var out []string
	for _, h := range core.Handlings() {
		out = append(out, string(h))
	}
	return append(out, handlingText)
}

func (s *Server) reportPlanFields(r *Request, form *Form, page *reportFormPage) error {
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	page.When = map[string]Choice{"now": form.Choice("when", "now", "Once, now", "It is ready in a few seconds, with many machines in a few minutes", true), "plan": form.Choice("when", "plan", "On a schedule", "Saved under Planned. Each run makes a new report", false)}
	settings, err := reports.Settings(ctx, p)
	if err != nil {
		return err
	}
	file := "The list of open flaws then lies in a mailbox. "
	if len(settings.AttachmentDomains) == 0 {
		file += "An admin has to allow a mail domain for this first"
	} else {
		var names []string
		for _, d := range settings.AttachmentDomains {
			names = append(names, core.Visible(d, 60))
		}
		file += "An admin has allowed this for " + andMore(names, 3)
	}
	page.Send = map[string]Choice{"link": form.Choice("send", "link", "Send a link", "The reader signs in to open it", true), "file": form.Choice("send", "file", "Attach the PDF", file, false)}
	to, err := reports.Destinations(ctx, p)
	if err != nil {
		return err
	}
	dest := []Option{{Value: nobody, Text: "Nobody, only keep it here"}}
	for _, d := range to {
		text := core.Visible(d.Name, 60)
		if !d.Enabled {
			text += ", switched off"
		}
		dest = append(dest, Option{Value: d.ID, Text: text})
	}
	schedules, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.Schedule], error) {
		return s.opts.Services.Schedules.List(ctx, p, pg)
	})
	if err != nil {
		return err
	}
	after := []Option{{Value: "", Text: "None"}}
	for _, x := range schedules {
		after = append(after, Option{Value: x.ID, Text: core.Visible(x.Name, 60)})
	}
	every := []Option{{Value: "day", Text: "Day"}, {Value: "week", Text: "Week"}, {Value: "month", Text: "Month"}, {Value: "quarter", Text: "Quarter"}, {Value: "after", Text: "After a scan schedule"}, {Value: "hand", Text: "Only when somebody runs it"}}
	if page.Plan != nil && page.Plan.Cadence != nil && form.Is("every", "own") {
		every = append(every, Option{Value: "own", Text: cadenceText(*page.Plan.Cadence)})
	}
	var weekday, day []Option
	for i := range 7 {
		d := time.Weekday((i + 1) % 7)
		weekday = append(weekday, Option{Value: strconv.Itoa(int(d)), Text: d.String()})
	}
	for d := 1; d <= 28; d++ {
		day = append(day, Option{Value: strconv.Itoa(d), Text: strconv.Itoa(d)})
	}
	day = append(day, Option{Value: strconv.Itoa(core.LastDay), Text: "The last day"})
	timeHint := "24 hours, in the time zone of the report"
	if x := page.Plan; x != nil && x.Cadence != nil && x.Definition.Zone != "" && x.Definition.Zone != x.Cadence.Zone {
		timeHint = "24 hours, in the time zone " + core.Visible(x.Cadence.Zone, 60)
	}
	form.Set("every", "week")
	form.Set("day", "1")
	form.Set("mday", "1")
	form.Set("time", "07:30")
	form.Set("dest", nobody)
	sendTo := Field{ID: "dest", Label: "Send to", Type: "select", Options: dest, Hint: "An admin adds destinations under Settings, Notifications."}
	if p.Roles.Has(core.RoleAdmin) {
		sendTo.Hint, sendTo.HintHref, sendTo.HintLink = "Destinations are under", "/settings/notifications", "Settings, Notifications"
	}
	for id, f := range fieldsOf(form, Field{ID: "every", Label: "Every", Type: "select", Options: every}, Field{ID: "day", Label: "On", Type: "select", Options: weekday, Hint: "For every week"}, Field{ID: "mday", Label: "Day of the month", Type: "select", Options: day, Hint: "For every month or quarter"},
		timeField("time", "At", timeHint), Field{ID: "after", Label: "Scan schedule", Type: "select", Options: after, Hint: "For after a scan schedule"}, Field{ID: "pname", Label: "Name of the planned report", MaxLength: 100}, sendTo) {
		page.Fields[id] = f
	}
	if len(form.Values["dest"]) > 1 { // more than one was set through the API
		page.Fields["dest"] = severalDestinations(form, sendTo)
	}
	return nil
}

// severalDestinations shows all destinations of a plan that has more than one.
func severalDestinations(form *Form, f Field) Field {
	f = form.Field(f)
	for i := range f.Options {
		f.Options[i].Selected = form.Is("dest", f.Options[i].Value)
	}
	f.Many = true
	return f
}

// largePreview is the part beside the form when there is too much to count
// while somebody waits. It has the sections and no numbers.
func largePreview(d core.ReportDefinition) *reportPreview {
	x := &reportPreview{Say: "This report has too many findings for a preview.", More: "It is made in the background, and its numbers are there when it is finished."}
	titles := map[string]string{}
	for _, y := range core.ReportSections(d.Type) {
		titles[y.Name] = y.Title
	}
	names := d.Sections
	if len(names) == 0 {
		for _, y := range core.ReportSections(d.Type) {
			names = append(names, y.Name)
		}
	}
	x.Chapters = []Chapter{{Text: "About this report", Size: "always"}}
	for _, name := range names {
		if titles[name] != "" {
			x.Chapters = append(x.Chapters, Chapter{Text: core.Visible(titles[name], 100)})
		}
	}
	x.Chapters = append(x.Chapters, Chapter{Text: "What this report cannot tell", Size: "always"})
	return x
}

func newPreview(now time.Time, d core.ReportDefinition, o core.ReportOutline, form *Form) *reportPreview {
	x := &reportPreview{Say: core.Visible(o.Answer, 300), More: core.Visible(o.More, 300), NotChecked: o.Machines - o.Checked}
	x.Facts = []Pair{{Name: "Machines", Text: num(o.Machines) + ", checked " + num(o.Checked)}}
	findings := num(o.Open) + " open, " + num(o.Accepted) + " accepted"
	if o.LeftOut > 0 {
		findings += ", " + num(o.LeftOut) + " left out"
	}
	if !d.WithAccepted && o.Accepted > 0 {
		findings += " left out"
	}
	x.Facts = append(x.Facts, Pair{Name: "Findings", Text: findings})
	if o.Pages > 0 {
		pages := num(o.Pages)
		if d.PerOwner {
			pages += ", all owners together"
		}
		x.Facts = append(x.Facts, Pair{Name: "Pages", Text: pages})
	}
	if d.Period.Kind != core.PeriodNone {
		x.Facts = append(x.Facts, Pair{Name: "Period", Text: periodText(d.Period)})
	}
	for _, c := range o.Sections {
		x.Chapters = append(x.Chapters, Chapter{Text: core.Visible(c.Title, 100), Size: core.Visible(c.Holds, 60)})
	}
	if n := len(o.Owners); n > 0 {
		name := func(p core.OwnerPart) string {
			return map[bool]string{true: "No owner"}[p.Owner == ""] + core.Visible(p.Owner, 60)
		}
		first, last := o.Owners[0], o.Owners[n-1]
		if x.Owners = count(n, "report", "reports") + "."; n > 1 {
			x.Owners += " The largest is " + name(first) + " with " + count(first.Machines, "machine", "machines") + ", the smallest is " + name(last) + " with " + num(last.Machines) + "."
		}
	}
	if d.Type != core.ReportEvidence {
		q := url.Values{}
		for name, v := range form.Values {
			if !contains([]string{"do", "up", "down", "plan", "when", "every", "day", "mday", "time", "after", "pname", "dest", "send", "changed"}, name) {
				q[name] = v
			}
		}
		x.Draft = "/reports/draft?" + q.Encode()
	}
	return x
}

// reportDraft hands out the report as it would look now. Nothing is stored.
func (s *Server) reportDraft(w http.ResponseWriter, r *Request) error {
	d, err := s.readDefinition(r, NewForm(r.URL.Query()))
	if err != nil {
		return err
	}
	out := &lazyFile{w: w, contentType: core.FormatHTML.ContentType(), name: "provaset-draft-" + string(d.Type) + ".html"}
	if !safeFile(out.name) {
		return core.Invalidf("type", "Choose a type of report.")
	}
	s.takeTime(w)
	if err := s.opts.Services.Reports.Draft(r.Context(), r.Principal, d, out); err != nil {
		return err
	}
	out.start()
	return nil
}

// reportCreate is every button of the form of a new report.
func (s *Server) reportCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	return s.reportSent(w, r, form, nil)
}

// planWhole is what the form of a planned report shows: what people decide about it, and
// the template that it takes its parts from.
func (s *Server) planWhole(r *Request, x core.ReportPlan) (url.Values, error) {
	x.Enabled, x.NextRunAt, x.LastRunAt = false, time.Time{}, time.Time{} // each run changes two of them, and a button the first
	if x.TemplateID == "" {
		return wholeOf(x), nil
	}
	t, err := s.opts.Services.Reports.Template(r.Context(), r.Principal, x.TemplateID)
	return wholeOf(x, t.Definition), err
}

var planShared = wholeShared("this planned report")

// planSeen reports false, with the question in the form, when somebody else has changed
// the plan since the page was made.
func (s *Server) planSeen(r *Request, form *Form, x core.ReportPlan) (bool, error) {
	stored, err := s.planWhole(r, x)
	if err != nil {
		return false, err
	}
	form.Lead = "Nothing was saved."
	return form.Rebase(stored, planShared), nil
}

// reportSent does what the form asks for. plan is the planned report that is
// changed, nil for a new report.
func (s *Server) reportSent(w http.ResponseWriter, r *Request, form *Form, plan *core.ReportPlan) error {
	if move(form) || form.Is("do", "preview") {
		return s.reportForm(w, r, http.StatusOK, form, plan)
	}
	if plan != nil && !form.Is("do", "template") {
		if ok, err := s.planSeen(r, form, *plan); err != nil {
			return err
		} else if !ok {
			return s.reportForm(w, r, http.StatusConflict, form, plan)
		}
	}
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	form.Lead = "Nothing was made yet."
	var problems core.Problems
	d, err := s.readDefinition(r, form)
	problems.Add(err)
	planned := plan != nil || form.Is("when", "plan")
	template := form.Is("do", "template")
	var x core.ReportPlan
	if planned && !template {
		form.Lead = "Nothing was saved."
		old := core.ReportPlan{Enabled: true}
		if plan != nil {
			old = *plan
		}
		old.TemplateID = "" // what stands in the form counts
		if id := form.Get("template"); id != "" {
			// A plan that names a template takes its definition at each run. That
			// is what somebody wants who has changed nothing in it.
			t, err := reports.Template(ctx, p, id)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				return err
			}
			if err == nil && sameDefinition(t.Definition, d) {
				old.TemplateID = id
			}
		}
		x, err = readPlan(form, d, old)
		problems.Add(err)
		problems.Add(x.Check(r.Now))
	} else {
		problems.Add(d.Check(r.Now))
	}
	if err = problems.Err(); err == nil {
		switch {
		case template:
			var t core.ReportTemplate
			name := d.Title
			d.TemplateID = ""
			if t, err = reports.SaveTemplate(ctx, p, core.ReportTemplate{Name: name, Definition: d}); err == nil {
				return s.Done(w, r, "/reports/templates/"+t.ID, Flash{Lead: "The template is saved.", Text: "Give it a name that says what it is for."})
			}
			err = taken(err, "title")
		case planned:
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
		default:
			var made []core.Report
			if made, err = reports.Create(ctx, p, d); err == nil {
				return s.reportsMade(w, r, made)
			}
		}
	}
	if form.Refuse(err) {
		return s.reportForm(w, r, http.StatusBadRequest, form, plan)
	}
	return err
}

// sameDefinition compares what two definitions ask for.
func sameDefinition(a, b core.ReportDefinition) bool {
	norm := func(d core.ReportDefinition) core.ReportDefinition {
		d.TemplateID = ""
		d.Zone, d.PageSize, d.Period = cmp.Or(d.Zone, "UTC"), cmp.Or(d.PageSize, core.PageA4), cmp.Or(d.Period, core.DefaultPeriod(d.Type))
		d.Formats = sortedFormats(d.Formats)
		usual := []string{}
		for _, x := range core.ReportSections(d.Type) {
			usual = append(usual, x.Name)
		}
		if slices.Equal(d.Sections, usual) {
			d.Sections = nil
		}
		if slices.Equal(d.Columns, core.ReportColumns(d.Type)) {
			d.Columns = nil
		}
		return d
	}
	x, y := norm(a), norm(b)
	return x.Type == y.Type && x.Title == y.Title && x.Intro == y.Intro && x.Handling == y.Handling && x.BrandID == y.BrandID && x.Zone == y.Zone && x.PageSize == y.PageSize && x.Period == y.Period && x.WithAccepted == y.WithAccepted && x.UpdateOrder == y.UpdateOrder &&
		slices.Equal(x.Formats, y.Formats) && slices.Equal(x.Sections, y.Sections) && slices.Equal(x.Columns, y.Columns) && sameScope(x, y)
}
