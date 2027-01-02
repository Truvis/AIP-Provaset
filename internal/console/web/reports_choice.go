package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What somebody chose for a report. It stands in the address of the page, so the preview, a
// link from another page, a plan and a template all speak the same few words:
//
//	type      one of the five, "vulnerability" or "cve", or "template:", "again:" and "plan:" with an id
//	for       the key of a vulnerability, or a CVE
//	on        the machines: "", "each" for one report for each owner, "owner:Web", "tag:edge",
//	          "machine:<id>", or "same" for those of the base. "was" is what stood there before
//	part      the contents, and "of" the type that the boxes belong to
//	who       a person or a team, for a work list
//	sev, ans  severities and answers, and attacked=1
//	time      the time that a proof covers
//	brand     the id of a brand
//	file      the kind of file

// Kinds of a base: what a choice began with.
const (
	baseTemplate = "template"
	baseAgain    = "again"
	basePlan     = "plan"
)

// reportChoice is a choice that was read.
type reportChoice struct {
	Def core.ReportDefinition
	// Base is a template, a report or a plan that the choice began with, "" for a type. ID and
	// Name are its own.
	Base, ID, Name string
	// Own is the definition of the base, or that of the type when nobody has chosen anything.
	Own core.ReportDefinition
	// On is the value of the field about machines.
	On string
}

// Value is the value of the field "type".
func (c reportChoice) Value() string {
	if c.Base != "" {
		return c.Base + ":" + c.ID
	}
	return string(c.Def.Type)
}

// fileFormats are the kinds of file on the page, in its order.
var fileFormats = []core.ReportFormat{core.FormatPDF, core.FormatDOCX, core.FormatXLSX, core.FormatCSV, core.FormatText}

// proofTimes are the times that a proof of fixes can cover.
var proofTimes = []struct {
	value, text string
	period      core.ReportPeriod
}{
	{"7", "Last 7 days", core.ReportPeriod{Kind: core.PeriodDays, Days: 7}}, {"30", "Last 30 days", core.ReportPeriod{Kind: core.PeriodDays, Days: 30}}, {"90", "Last 90 days", core.ReportPeriod{Kind: core.PeriodDays, Days: 90}},
	{"month", "The month before", core.ReportPeriod{Kind: core.PeriodPreviousMonth}}, {"quarter", "The quarter before", core.ReportPeriod{Kind: core.PeriodPreviousQuarter}},
}

// severityFloors are what the field about severities offers.
var severityFloors = []struct{ value, text string }{{"", "All"}, {"critical", "Critical"}, {"critical,high", "Critical and high"}, {"critical,high,medium", "Critical to medium"}}

// usualReport is what a type begins with.
func (s *Server) usualReport(r *Request, t core.ReportType) (core.ReportDefinition, error) {
	d := core.ReportDefinition{Type: t, Period: core.DefaultPeriod(t), Zone: "UTC", PageSize: core.PageA4, Sections: core.ReportUsual(t)}
	brands, err := s.allBrands(r)
	if err != nil {
		return d, err
	}
	for _, b := range brands {
		if b.Default {
			d.BrandID = b.ID
		}
	}
	return d, nil
}

// readChoice reads what somebody chose, from an address or from a form.
func (s *Server) readChoice(r *Request, v url.Values) (c reportChoice, err error) {
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	kind, id, based := strings.Cut(strings.TrimSpace(v.Get("type")), ":")
	for _, base := range []string{baseTemplate, baseAgain, basePlan} { // a link may name it alone
		if x := strings.TrimSpace(v.Get(base)); x != "" && v.Get("type") == "" {
			kind, id, based = base, x, true
		}
	}
	if based {
		if !core.ValidID(id) {
			return c, core.NotFoundf("There is no such report.")
		}
		c.Base, c.ID = kind, id
		switch kind {
		case baseTemplate:
			t, err := reports.Template(ctx, p, id)
			if err != nil {
				return c, err
			}
			c.Def, c.Name = t.Definition, t.Name
			c.Def.Title = cmp.Or(c.Def.Title, t.Name)
			c.Def.TemplateID = t.ID
		case baseAgain:
			x, err := reports.Get(ctx, p, id)
			if err != nil {
				return c, err
			}
			c.Def, c.Name = x.Definition, x.Definition.Title
			c.Def.Title = cutTitle(c.Def.Title)
			if len(c.Def.Formats) > 1 { // rows for a program do not hold somebody back who makes it here
				c.Def.Formats = slices.DeleteFunc(slices.Clone(c.Def.Formats), func(f core.ReportFormat) bool { return f == core.FormatJSON })
			}
		case basePlan:
			x, err := reports.Plan(ctx, p, id)
			if err != nil {
				return c, err
			}
			if c.Def, err = s.planDefinition(r, x); err != nil {
				return c, err
			}
			c.Name = x.Name
		default:
			return c, core.Invalidf("type", "There is no such kind of report.")
		}
		c.Def = c.Def.Modern()
		if len(c.Def.Sections) == 0 && c.Def.Type != core.ReportCustom {
			for _, x := range core.ReportSections(c.Def.Type) {
				c.Def.Sections = append(c.Def.Sections, x.Name)
			}
		}
	} else {
		t := core.ReportType(cmp.Or(kind, string(core.ReportManagement)))
		if slices.Contains(core.AllReportTypes(), t) && !t.Counted() { // an address of version 1
			if t = (core.ReportDefinition{Type: t}).Modern().Type; !t.Counted() {
				t = core.ReportManagement
			}
		}
		if !t.Counted() {
			return c, core.Invalidf("type", "There is no such kind of report.")
		}
		if c.Def, err = s.usualReport(r, t); err != nil {
			return c, err
		}
		switch t {
		case core.ReportThing:
			c.Def.Vulnerability = strings.TrimSpace(v.Get("for"))
		case core.ReportFlaw:
			c.Def.CVE = strings.ToUpper(strings.TrimSpace(v.Get("for")))
		}
	}
	c.Own = c.Def
	if c.On = scopeValue(c.Def.Scope); c.On == "" && c.Def.PerOwner && c.Def.Scope.All() {
		c.On = "each"
	}
	if based && c.On == "" && len(c.Def.Scope.Machines)+len(c.Def.Scope.Tags)+len(c.Def.Scope.Owners) > 0 {
		c.On = "same"
	}
	err = s.applyChoice(r, v, &c)
	return c, err
}

// scopeValue is a scope as the field has it, "" for all machines and for what the field has
// no word for.
func scopeValue(x core.Scope) string {
	switch len(x.Machines) + len(x.Tags) + len(x.Owners) {
	case 1:
		for _, v := range x.Machines {
			return "machine:" + v
		}
		for _, v := range x.Tags {
			return "tag:" + v
		}
		return "owner:" + x.Owners[0]
	}
	return ""
}

// applyChoice puts the fields into the definition that a choice began with.
func (s *Server) applyChoice(r *Request, v url.Values, c *reportChoice) error {
	d := &c.Def
	if d.Type == core.ReportThing || d.Type == core.ReportFlaw {
		d.Scope, c.On = core.Scope{}, ""
	} else if v.Has("on") && v.Get("on") != "same" {
		kind, value, _ := strings.Cut(v.Get("on"), ":")
		d.Scope, d.PerOwner = core.Scope{}, d.PerOwner && v.Get("on") == c.On
		switch kind {
		case "each":
			d.PerOwner = true
		case "machine":
			d.Scope.Machines = []string{value}
		case "tag":
			d.Scope.Tags = []string{value}
		case "owner":
			d.Scope.Owners = []string{value}
		case "":
		default:
			return core.Invalidf("scope", "Choose the machines again.")
		}
		c.On = v.Get("on")
	}
	if v.Get("of") == c.Value() { // the boxes that were there belong to this kind
		d.Sections = nil
		for _, x := range core.ReportSections(d.Type) {
			if slices.Contains(v["part"], x.Name) {
				d.Sections = append(d.Sections, x.Name)
			}
		}
		if len(d.Sections) == 0 && d.Type != core.ReportCustom {
			return core.Invalidf("sections", "Choose at least one part.")
		}
	}
	if err := s.choiceBrand(r, v, c); err != nil {
		return err
	}
	if d.Type == core.ReportWork && v.Has("who") {
		if d.Person = strings.TrimSpace(v.Get("who")); d.Person == core.VulnMe {
			d.Person = r.Principal.UserID
		}
	}
	if d.Type == core.ReportProof && v.Has("time") {
		for _, x := range proofTimes {
			if x.value == v.Get("time") {
				d.Period = x.period
			}
		}
	}
	if filtered(d.Type) {
		if v.Has("sev") {
			d.Severities = nil
			for _, x := range strings.Split(strings.Join(v["sev"], ","), ",") {
				if x = strings.TrimSpace(x); x != "" {
					d.Severities = append(d.Severities, model.Level(x))
				}
			}
		}
		if v.Has("ans") {
			d.Answers = nil
			for _, x := range v["ans"] {
				if x = strings.TrimSpace(x); x != "" {
					d.Answers = append(d.Answers, core.Answer(x))
				}
			}
		}
		if v.Has("attacked") {
			d.KEVOnly = v.Get("attacked") == "1"
		}
	}
	var files []core.ReportFormat
	if of := v.Get("of"); of == "" || of == c.Value() { // a list is best in Excel, whatever was chosen before
		for _, f := range strings.Split(v.Get("file"), ",") {
			if x := core.ReportFormat(f); slices.Contains(core.ReportFormatsOf(*d), x) && !slices.Contains(files, x) {
				files = append(files, x)
			}
		}
	}
	if len(files) > 0 {
		d.Formats = files
	} else if len(d.Formats) == 0 {
		d.Formats = core.ReportFormats(d.Type)[:1]
	}
	return nil
}

// choiceBrand takes the brand that somebody chose. A brand can be the one for machines with a
// tag: it comes with them, as long as nobody has chosen another one.
func (s *Server) choiceBrand(r *Request, v url.Values, c *reportChoice) error {
	chosen := strings.TrimSpace(v.Get("brand"))
	moved := v.Has("was") && v.Get("was") != v.Get("on")
	if v.Has("brand") && !moved {
		c.Def.BrandID = chosen
		return nil
	}
	if !v.Has("brand") && (c.Base != "" || c.On == "") {
		return nil
	}
	brands, err := s.allBrands(r)
	if err != nil {
		return err
	}
	proposed := func(on string) (string, error) {
		kind, value, _ := strings.Cut(on, ":")
		tags := []string{}
		switch kind {
		case "tag":
			tags = append(tags, value)
		case "machine":
			m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, value)
			if err != nil {
				return "", wrongChoice(err, "scope", "Choose a machine.")
			}
			tags = m.Tags
		}
		id := ""
		for _, b := range brands {
			if b.Tag != "" && slices.Contains(tags, b.Tag) {
				return b.ID, nil
			}
			if b.Default {
				id = b.ID
			}
		}
		return id, nil
	}
	if v.Has("brand") {
		before, err := proposed(v.Get("was"))
		if c.Def.BrandID = chosen; err != nil || before != chosen {
			return err
		}
	}
	c.Def.BrandID, err = proposed(c.On)
	return err
}

// filtered reports whether a type has the field about severities.
func filtered(t core.ReportType) bool {
	return slices.Contains(core.ReportKinds(), t) && t != core.ReportProof
}

// bestFile is the kind of file that the page opens with. A template of before can have a kind
// that the page does not show first.
func bestFile(d core.ReportDefinition) core.ReportFormat {
	for _, f := range d.Formats {
		if slices.Contains(fileFormats, f) {
			return f
		}
	}
	for _, f := range core.ReportFormatsOf(d) {
		if slices.Contains(fileFormats, f) {
			return f
		}
	}
	return d.Formats[0]
}

// titleOfChoice is the name of a report: its kind, with the machines or the person that it is
// about.
func titleOfChoice(c reportChoice, names map[string]string) string {
	d := c.Def
	switch {
	case c.Base != "" && d.Type == c.Own.Type && sameScope(d, c.Own) && d.Person == c.Own.Person && strings.TrimSpace(d.Title) != "":
		return d.Title
	case d.Type == core.ReportThing:
		return cmp.Or(names["for"], core.ReportTypeLabel(d.Type))
	case d.Type == core.ReportFlaw:
		return d.CVE
	}
	title := core.ReportTypeLabel(d.Type)
	if d.Type == core.ReportMachine && names["on"] != "" {
		return cutTitle(names["on"])
	}
	for _, x := range []string{names["who"], names["on"]} {
		if x != "" {
			title += ", " + x
		}
	}
	return cutTitle(title)
}

func cutTitle(s string) string {
	s = core.Visible(s, 0)
	if r := []rune(s); len(r) > core.MaxReportTitle {
		return string(r[:core.MaxReportTitle])
	}
	return s
}

// query is a choice as an address has it, for a link.
func (c reportChoice) query() url.Values {
	d := c.Def
	v := url.Values{"type": {c.Value()}, "of": {c.Value()}, "part": d.Sections, "brand": {d.BrandID}}
	if d.Type == core.ReportThing || d.Type == core.ReportFlaw {
		v.Set("for", cmp.Or(d.Vulnerability, d.CVE))
	} else {
		v.Set("on", c.On)
	}
	if d.Type == core.ReportWork {
		v.Set("who", d.Person)
	}
	if filtered(d.Type) {
		v.Set("sev", joined(d.Severities))
		if len(d.Answers) > 0 {
			v.Del("ans")
			for _, a := range d.Answers {
				v.Add("ans", string(a))
			}
		}
		if d.KEVOnly {
			v.Set("attacked", "1")
		}
	}
	if t := timeValue(d.Period); d.Type == core.ReportProof && t != "" {
		v.Set("time", t)
	}
	if len(d.Formats) > 0 {
		v.Set("file", joined(d.Formats))
	}
	return v
}

func joined[T ~string](list []T) string {
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = string(x)
	}
	return strings.Join(out, ",")
}

func timeValue(p core.ReportPeriod) string {
	for _, x := range proofTimes {
		if x.period == p {
			return x.value
		}
	}
	return ""
}

// reportMake makes the report that somebody chose.
func (s *Server) reportMake(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	c, err := s.readChoice(r, form.Values)
	if err == nil {
		err = s.nameChoice(r, &c)
	}
	var made []core.Report
	if err == nil {
		if c.Def.Title = cmp.Or(cutTitle(form.Get("title")), c.Def.Title); c.Base != baseTemplate {
			c.Def.TemplateID = ""
		}
		made, err = s.opts.Services.Reports.Create(r.Context(), r.Principal, c.Def)
	}
	if form.Lead = "No report was made."; form.Refuse(err) {
		return s.reportHome(w, r, http.StatusUnprocessableEntity, form)
	}
	if err != nil {
		return err
	}
	return s.reportsMade(w, r, made)
}

// nameChoice gives the report its title.
func (s *Server) nameChoice(r *Request, c *reportChoice) error {
	names := map[string]string{}
	if kind, value, _ := strings.Cut(c.On, ":"); kind == "machine" {
		m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, value)
		if err != nil {
			return wrongChoice(err, "scope", "Choose a machine.")
		}
		names["on"] = m.Name
	} else if names["on"] = value; kind == "owner" && value == "" {
		names["on"] = "no owner"
	}
	switch who := c.Def.Person; who {
	case "":
	case core.VulnNobody:
		names["who"] = "nobody yet"
	default:
		list, err := s.opts.Services.Teams.Assignable(r.Context(), r.Principal)
		if err != nil {
			return err
		}
		for _, x := range list.People {
			if x.ID == who {
				names["who"] = cmp.Or(x.DisplayName, x.Name)
			}
		}
		for _, x := range list.Teams {
			if x.ID == who {
				names["who"] = x.Name
			}
		}
		if names["who"] == "" {
			return core.Invalidf("person", "This person or team is not there any more.")
		}
	}
	if c.Def.Type == core.ReportThing {
		d, err := s.opts.Services.Vulnerabilities.Get(r.Context(), r.Principal, c.Def.Vulnerability, core.FlawFilter{}, "")
		if err != nil {
			return wrongChoice(err, "vulnerability", "This vulnerability is not there any more.")
		}
		names["for"] = cutTitle(d.Title)
	}
	c.Def.Title = titleOfChoice(*c, names)
	return nil
}

// wrongChoice makes a problem of the form out of something that is not there.
func wrongChoice(err error, field, says string) error {
	if e := core.AsError(err); e != nil && (e.Code == core.CodeNotFound || e.Code == core.CodeInvalid) {
		return core.Invalidf(field, "%s", says)
	}
	return err
}

// reportOfList begins a report with what somebody has filtered the list of vulnerabilities by:
// the work list of one person, or the data of the rest.
func reportOfList(f core.VulnFilter, q url.Values) string {
	v := url.Values{}
	switch {
	case len(q["machine"]) == 1:
		v.Set("on", "machine:"+f.Machine)
	case q.Get("owner") != "":
		v.Set("on", "owner:"+f.Owner)
	case q.Get("tag") != "":
		v.Set("on", "tag:"+f.Tag)
	}
	if len(f.Severities) > 0 {
		v.Set("sev", joined(f.Severities))
	}
	for _, a := range f.Answers {
		v.Add("ans", string(a))
	}
	if slices.Contains(q["more"], "attacked") {
		v.Set("attacked", "1")
	}
	if len(q["who"]) == 1 {
		v.Set("type", string(core.ReportWork))
		v.Set("who", q.Get("who"))
	} else if len(v) > 0 {
		v.Set("type", string(core.ReportLists))
	}
	return address("/reports", v)
}
