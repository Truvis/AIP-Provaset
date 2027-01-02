package web

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Reports that are sent regularly: which one, when, to whom, and what became of the last.

// planPage is the data of areas/reports/report-plan.html.
type planPage struct {
	Form   *Form
	New    bool
	ID     string
	Head   string
	Action string

	Reports  *machineField // the kinds and the templates, in groups
	Hidden   []Hidden
	Machines *machineField
	When     Field
	At       Field
	File     Field
	To       []destinationBox
	NoTo     bool // no mail address is set up
	Admin    bool
	MayFile  bool
	WithFile bool
	Changes  bool
	Name     Field
	Zone     Field

	Off  bool
	Next string
	Last *planRun
}

type destinationBox struct {
	ID, Name, Sub string
	On            bool
}

// planRun is the last run of a plan.
type planRun struct {
	When    string
	State   Result
	Reports []planReport
	All     string
}

type planReport struct {
	Name, Href, Error string
	State             Result // for one that went to nobody
	Sent              []sentLine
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

// result says in a few words how the last run went, nil before there is one.
func (x lastRun) result(now, planned time.Time) *Result {
	if len(x.Reports) == 0 {
		if planned.IsZero() {
			return nil
		}
		return &Result{Icon: "check", Lead: "Ran " + day(now, planned)} // nothing had changed, or the report is gone
	}
	failed, making, missed, waits := 0, false, map[string]bool{}, false
	for _, r := range x.Reports {
		failed += map[bool]int{true: 1}[r.State == core.ReportFailed]
		making = making || r.State == core.ReportQueued || r.State == core.ReportRunning
	}
	for _, d := range x.Sent {
		if d.Problem() {
			missed[d.ReportID] = true
		}
		waits = waits || d.State != core.DeliveryDelivered && !d.Problem()
	}
	of := ""
	if n := len(x.Reports); n > 1 {
		of = num(max(failed, len(missed))) + " of " + num(n) + " "
	}
	switch {
	case failed > 0:
		return &Result{Tone: "wrong", Icon: "alert", Lead: sentence(of + "not made")}
	case making:
		return &Result{Icon: "again", Lead: "Being made"}
	case len(missed) > 0:
		return &Result{Tone: "wrong", Icon: "alert", Lead: sentence(of + "not delivered")}
	case waits:
		return &Result{Icon: "clock", Lead: "On its way"}
	case len(x.Sent) > 0:
		return &Result{Tone: "good", Icon: "check", Lead: "Delivered " + day(now, x.At)}
	}
	return &Result{Icon: "check", Lead: "Made " + day(now, x.At)}
}

// planDefinition is what a plan makes at its next run.
func (s *Server) planDefinition(r *Request, x core.ReportPlan) (core.ReportDefinition, error) {
	if x.TemplateID == "" {
		return x.Definition, nil
	}
	t, err := s.opts.Services.Reports.Template(r.Context(), r.Principal, x.TemplateID)
	if err != nil {
		return x.Definition, err
	}
	d := t.Definition
	d.TemplateID, d.Title = t.ID, cmp.Or(d.Title, t.Name)
	return d, nil
}

// planLines are the plans on the page Reports.
func (s *Server) planLines(r *Request) ([]planLine, error) {
	plans, err := s.allPlans(r)
	if err != nil || len(plans) == 0 {
		return nil, err
	}
	known, err := s.destinationNames(r)
	if err != nil {
		return nil, err
	}
	schedules, err := s.planSchedules(r, plans)
	if err != nil {
		return nil, err
	}
	var out []planLine
	for _, x := range plans {
		run, err := s.lastRunOf(r, x.ID)
		if err != nil {
			return nil, err
		}
		line := planLine{Name: core.Visible(x.Name, 100), Href: "/reports/plans/" + x.ID, When: planWhen(x, schedules), To: destinationWords(x.Destinations, known), Last: run.result(r.Now, x.LastRunAt)}
		switch {
		case !x.Enabled:
			line.Off, line.Next = true, "Switched off"
		case !x.NextRunAt.IsZero():
			line.Next = day(r.Now, x.NextRunAt)
		}
		out = append(out, line)
	}
	return out, nil
}

// planWhen says when a plan runs.
func planWhen(x core.ReportPlan, schedules map[string]string) string {
	switch {
	case x.Cadence != nil:
		return cadenceText(*x.Cadence)
	case x.AfterScheduleID == "":
		return "When somebody sends it"
	}
	if name, ok := schedules[x.AfterScheduleID]; ok {
		return "After each scan " + name
	}
	return "After a scan that is not planned any more"
}

func (s *Server) planSchedules(r *Request, plans []core.ReportPlan) (map[string]string, error) {
	out := map[string]string{}
	if plans != nil && !slices.ContainsFunc(plans, func(x core.ReportPlan) bool { return x.AfterScheduleID != "" }) {
		return out, nil
	}
	list, err := everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.Schedule], error) {
		return s.opts.Services.Schedules.List(r.Context(), r.Principal, pg)
	})
	for _, x := range list {
		out[x.ID] = core.Visible(x.Name, 60)
	}
	return out, err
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

func destinationWords(ids []string, known map[string]core.DestinationRef) string {
	var out []string
	for _, id := range ids {
		if d, ok := known[id]; ok {
			out = append(out, core.Visible(d.Name, 60))
		} else {
			out = append(out, "an address that is gone")
		}
	}
	if len(out) == 0 {
		return "Nobody"
	}
	return sentence(andMore(out, 2))
}

func (s *Server) planOf(r *Request) (core.ReportPlan, error) {
	id, err := r.PathID()
	if err != nil {
		return core.ReportPlan{}, err
	}
	return s.opts.Services.Reports.Plan(r.Context(), r.Principal, id)
}

// planEdit says on the page Reports that somebody has left the form of a plan for a look at the
// contents: the id of the plan, or "new". What was typed in the form goes along, and comes back.
const planEdit = "edit"

var planFieldNames = []string{"when", "at", "zone", "to", "name", "changed", "attach", seenField}

// planCarry are the fields that go along, none when nobody has come from a plan.
func planCarry(v url.Values) []Hidden {
	edit := v.Get(planEdit)
	if edit != "new" && !core.ValidID(edit) {
		return nil
	}
	out := []Hidden{{planEdit, edit}}
	for _, name := range planFieldNames {
		for _, x := range v[name] {
			out = append(out, Hidden{name, x})
		}
	}
	return out
}

func (s *Server) planNew(w http.ResponseWriter, r *Request) error {
	return s.planForm(w, r, http.StatusOK, nil, core.ReportPlan{Enabled: true})
}

func (s *Server) planView(w http.ResponseWriter, r *Request) error {
	x, err := s.planOf(r)
	if err != nil {
		return err
	}
	return s.planForm(w, r, http.StatusOK, nil, x)
}

// planValues are the fields of a plan as it is stored.
func planValues(x core.ReportPlan) url.Values {
	v := url.Values{"to": slices.Clone(x.Destinations), "name": {x.Name}, "at": {"07:30"}, "zone": {"UTC"}, "when": {"weekly:1"}}
	switch {
	case x.Cadence != nil:
		v.Set("when", cadenceValue(*x.Cadence))
		v.Set("at", timeText(core.TimeOfDay{Hour: x.Cadence.Hour, Minute: x.Cadence.Minute}))
		v.Set("zone", cmp.Or(x.Cadence.Zone, "UTC"))
	case x.AfterScheduleID != "":
		v.Set("when", "after:"+x.AfterScheduleID)
	case x.ID != "":
		v.Set("when", "hand")
	}
	if x.Attach {
		v.Set("attach", "1")
	}
	if x.OnlyChanges {
		v.Set("changed", "1")
	}
	return v
}

// cadenceValue is a rhythm as the field has it, "own" for one that has no word there.
func cadenceValue(c core.Cadence) string {
	switch c.Kind {
	case core.CadenceDaily:
		return "daily"
	case core.CadenceWeekly:
		if len(c.Weekdays) == 1 {
			return "weekly:" + strconv.Itoa(int(c.Weekdays[0]))
		}
	case core.CadenceMonthly:
		if c.Day == 1 || c.Day == core.LastDay {
			return "monthly:" + strconv.Itoa(c.Day)
		}
	case core.CadenceQuarterly:
		if c.Day == 1 {
			return "quarterly"
		}
	}
	return "own"
}

var planShared = wholeShared("this plan")

// planStored is what the form of a plan shows, to notice a change of somebody else. The next
// run and the last one are no change of a person.
func planStored(x core.ReportPlan, d core.ReportDefinition) url.Values {
	x.Enabled, x.NextRunAt, x.LastRunAt = false, time.Time{}, time.Time{}
	return wholeOf(x, d)
}

// planForm shows a plan. form is nil for the first time, and has what was refused otherwise.
func (s *Server) planForm(w http.ResponseWriter, r *Request, status int, form *Form, x core.ReportPlan) error {
	page := planPage{New: x.ID == "", ID: x.ID, Head: "Send a report regularly", Action: "/reports/plans", Admin: r.Principal.Roles.Has(core.RoleAdmin), Off: x.ID != "" && !x.Enabled}
	stored := core.ReportDefinition{}
	if !page.New {
		page.Head, page.Action = core.Visible(x.Name, 100), "/reports/plans/"+x.ID
		d, err := s.planDefinition(r, x)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		stored = d
	}
	if form == nil {
		v := planValues(x)
		back := len(planCarry(r.URL.Query())) > 0
		if back { // a box without a tick is not in the address
			for _, name := range planFieldNames {
				delete(v, name)
			}
		}
		for k, list := range r.URL.Query() { // what was chosen on the page Reports
			v[k] = list
		}
		if !page.New && !r.URL.Query().Has("type") {
			v.Set("type", basePlan+":"+x.ID)
		}
		if form = NewForm(v); !page.New && !back { // else it knows from when it is
			form.Stored(planStored(x, stored), planShared)
		}
		delete(form.Values, seenField)
	}
	page.Form = form
	form.Name("type", "type", "the report")
	form.Name("when", "cadence", "the time")
	form.Name("at", "time", "the time of day")
	form.Name("zone", "zone", "the time zone")
	form.Name("to", "destinations", "who gets it")
	form.Name("name", "name", "the name")
	c, err := s.readChoice(r, form.Values)
	if err != nil {
		if !form.Refused && !form.Refuse(err) {
			return err
		}
		if c.Def.Type == "" {
			if c, err = s.readChoice(r, url.Values{}); err != nil {
				return err
			}
		}
	}
	maker := reportMaker{Form: form}
	if err := s.scopeChoice(r, &c, &maker); err != nil {
		return err
	}
	page.Machines = maker.Machines
	if err := s.nameChoice(r, &c); err != nil && !form.Refused && !form.Refuse(err) {
		return err
	}
	if err := s.planReports(r, c, &page); err != nil {
		return err
	}
	for _, name := range []string{"of", "part", "brand", "who", "time", "sev", "ans", "kind", "attacked", "late", "for"} {
		for _, v := range c.query()[name] {
			page.Hidden = append(page.Hidden, Hidden{name, v})
		}
	}
	if err := s.planFields(r, form, c, x, &page); err != nil {
		return err
	}
	if !page.New {
		if page.Last, err = s.planLast(r, x); err != nil {
			return err
		}
		if x.Enabled && !x.NextRunAt.IsZero() {
			page.Next = x.NextRunAt.In(r.Now.Location()).Format("2 January 2006, 15:04") + zoneWord(r.Now)
		}
	}
	return s.Render(w, r, status, "report-plan", titleOf(form, page.Head), page)
}

// planReports is the field about the report: what was chosen, the kinds and the templates.
func (s *Server) planReports(r *Request, c reportChoice, page *planPage) error {
	f := &machineField{Name: "type", Error: cmp.Or(page.Form.Error("type"), page.Form.Error("part"))}
	now := c.Value()
	if c.Base != "" && c.Base != baseTemplate || !slices.Contains(core.ReportKinds(), c.Def.Type) {
		f.First = []Option{{Value: now, Text: core.Visible(cmp.Or(c.Def.Title, core.ReportTypeLabel(c.Def.Type)), 80), Selected: true}}
	}
	kinds := optionGroup{Name: "Type"}
	for _, t := range core.ReportKinds() {
		kinds.Options = append(kinds.Options, Option{Value: string(t), Text: core.ReportTypeLabel(t), Selected: now == string(t)})
	}
	templates, err := s.allTemplates(r)
	if err != nil {
		return err
	}
	own := optionGroup{Name: "Template"}
	for _, t := range templates {
		v := baseTemplate + ":" + t.ID
		own.Options = append(own.Options, Option{Value: v, Text: core.Visible(t.Name, 80), Selected: v == now})
	}
	f.Groups = []optionGroup{kinds}
	if len(own.Options) > 0 {
		f.Groups = append(f.Groups, own)
	}
	page.Reports = f
	return nil
}

// planFields fills when, to whom and the rest.
func (s *Server) planFields(r *Request, form *Form, c reportChoice, x core.ReportPlan, page *planPage) error {
	when := []Option{{Value: "daily", Text: "Every day"}}
	for i := range 7 {
		d := time.Weekday((i + 1) % 7)
		when = append(when, Option{Value: "weekly:" + strconv.Itoa(int(d)), Text: "Every " + d.String()})
	}
	when = append(when, Option{Value: "monthly:1", Text: "First day of each month"}, Option{Value: "monthly:" + strconv.Itoa(core.LastDay), Text: "Last day of each month"}, Option{Value: "quarterly", Text: "First day of each quarter"})
	schedules, err := s.planSchedules(r, nil)
	if err != nil {
		return err
	}
	var after []Option
	for id, name := range schedules {
		after = append(after, Option{Value: "after:" + id, Text: "After each scan " + name})
	}
	slices.SortFunc(after, func(a, b Option) int {
		return cmp.Or(strings.Compare(a.Text, b.Text), strings.Compare(a.Value, b.Value))
	})
	when = append(append(when, after...), Option{Value: "hand", Text: "When somebody sends it"})
	if x.Cadence != nil && cadenceValue(*x.Cadence) == "own" {
		when = append([]Option{{Value: "own", Text: cadenceText(*x.Cadence)}}, when...)
	}
	page.When = form.Field(Field{ID: "when", Label: "When", Type: "select", Options: when})
	page.At = form.Field(Field{ID: "at", Label: "At", Type: "time", Hint: cityOf(cmp.Or(form.Get("zone"), "UTC"))})
	page.Zone = form.Field(Field{ID: "zone", Label: "Time zone", Plain: true, Autocomplete: "off", MaxLength: 60})
	page.Name = form.Field(Field{ID: "name", Label: "Name", MaxLength: 100, Placeholder: core.Visible(c.Def.Title, 100)})

	var files []Option
	value := joined(c.Def.Formats)
	for _, f := range core.ReportFormatsOf(c.Def) {
		files = append(files, Option{Value: string(f), Text: formatWord(f), Selected: string(f) == value})
	}
	if !slices.ContainsFunc(files, func(o Option) bool { return o.Selected }) {
		names := []string{}
		for _, f := range sortedFormats(c.Def.Formats) {
			names = append(names, formatWord(f))
		}
		files = append([]Option{{Value: value, Text: andMore(names, 4), Selected: true}}, files...)
	}
	page.File = Field{ID: "file", Name: "file", Label: "File", Type: "select", Options: files, Error: form.Error("file")}

	known, err := s.opts.Services.Reports.Destinations(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	for _, d := range known {
		b := destinationBox{ID: d.ID, Name: core.Visible(d.Name, 80), On: slices.Contains(form.Values["to"], d.ID)}
		if !d.Enabled {
			b.Sub = "Switched off"
		}
		page.To = append(page.To, b)
	}
	page.NoTo = len(known) == 0
	settings, err := s.opts.Services.Reports.Settings(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	page.WithFile, page.Changes = form.Is("attach", "1"), form.Is("changed", "1")
	page.MayFile = page.WithFile || len(settings.AttachmentDomains) > 0
	return nil
}

// planLast is the last run with every message of it.
func (s *Server) planLast(r *Request, x core.ReportPlan) (*planRun, error) {
	run, err := s.lastRunOf(r, x.ID)
	if err != nil {
		return nil, err
	}
	state := run.result(r.Now, x.LastRunAt)
	if state == nil {
		return nil, nil
	}
	out := &planRun{State: *state, When: sentence(momentIn(r.Now, cmpTime(run.At, x.LastRunAt))), All: "/reports?made-by=" + x.ID + "#made"}
	for _, y := range run.Reports {
		p := planReport{Name: core.Visible(y.Definition.Title, 200), Href: "/reports/" + y.ID}
		if who := y.OwnerLabel(); who != "" {
			p.Name += ", " + core.Visible(who, 60)
		}
		switch y.State {
		case core.ReportFailed:
			p.State, p.Error = Result{Tone: "wrong", Icon: "alert", Lead: "Not made"}, core.Visible(y.Error, 300)
		case core.ReportQueued, core.ReportRunning:
			p.State = Result{Icon: "again", Lead: "Being made"}
		default:
			p.State = Result{Icon: "check", Lead: "Made"}
		}
		p.Sent = sentLines(r, slices.DeleteFunc(slices.Clone(run.Sent), func(d core.ReportDelivery) bool { return d.ReportID != y.ID }))
		out.Reports = append(out.Reports, p)
	}
	return out, nil
}

func cmpTime(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	return a
}

// readPlan reads the fields about when and to whom into a plan.
func readPlan(form *Form, x *core.ReportPlan, problems *core.Problems) {
	old := x.Cadence
	x.Name, x.Attach, x.OnlyChanges, x.Destinations = form.Get("name"), form.Is("attach", "1"), form.Is("changed", "1"), []string{}
	for _, id := range form.Values["to"] {
		if id != "" && !slices.Contains(x.Destinations, id) {
			x.Destinations = append(x.Destinations, id)
		}
	}
	kind, value, _ := strings.Cut(form.Get("when"), ":")
	x.Cadence, x.AfterScheduleID = nil, ""
	switch kind {
	case "hand":
		return
	case "after":
		x.AfterScheduleID = value
		return
	}
	at := readTime(form, "at", "time", problems)
	zone := cmp.Or(form.Get("zone"), "UTC")
	if kind == "own" && old != nil { // a rhythm that the field has no word for, set through the API or before
		c := *old
		c.Hour, c.Minute, c.Zone = at.Hour, at.Minute, zone
		x.Cadence = &c
		return
	}
	n, _ := strconv.Atoi(value)
	c := &core.Cadence{Hour: at.Hour, Minute: at.Minute, Zone: zone}
	switch kind {
	case "daily":
		c.Kind = core.CadenceDaily
	case "weekly":
		c.Kind, c.Weekdays = core.CadenceWeekly, []time.Weekday{time.Weekday(n)}
	case "monthly":
		c.Kind, c.Day = core.CadenceMonthly, n
	case "quarterly":
		c.Kind, c.Day = core.CadenceQuarterly, 1
	default:
		problems.Addf("cadence", "Choose when it is sent.")
		return
	}
	x.Cadence = c
}

func (s *Server) planCreate(w http.ResponseWriter, r *Request) error {
	return s.planSave(w, r, core.ReportPlan{Enabled: true})
}

func (s *Server) planChange(w http.ResponseWriter, r *Request) error {
	x, err := s.planOf(r)
	if err != nil {
		return err
	}
	return s.planSave(w, r, x)
}

// planSave stores a new plan, or what was changed in one.
func (s *Server) planSave(w http.ResponseWriter, r *Request, x core.ReportPlan) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	if do := form.Get("do"); x.ID != "" && (do == "on" || do == "off") {
		x.Enabled = do == "on"
		if _, err := reports.SavePlan(ctx, p, x); err != nil {
			return err
		}
		return s.Done(w, r, "/reports/plans/"+x.ID, Flash{Lead: map[bool]string{true: "Switched on", false: "Switched off"}[x.Enabled]})
	}
	form.Lead = "Nothing was saved."
	if x.ID != "" {
		now, err := s.planDefinition(r, x)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if !form.Rebase(planStored(x, now), planShared) {
			return s.planForm(w, r, http.StatusConflict, form, x)
		}
	}
	var problems core.Problems
	c, err := s.readChoice(r, form.Values)
	if err == nil {
		err = s.nameChoice(r, &c)
	}
	problems.Add(err)
	in := x
	readPlan(form, &in, &problems)
	if in.Cadence != nil {
		c.Def.Zone = in.Cadence.Zone
	}
	in.TemplateID, in.Definition = "", c.Def
	in.Name = cmp.Or(in.Name, cutName(c.Def.Title))
	if c.Base == baseTemplate && sameReport(c.Def, c.Own) { // it follows the template when somebody changes that
		in.TemplateID, in.Definition = c.ID, core.ReportDefinition{}
	} else if c.Base == basePlan && x.TemplateID != "" && sameReport(c.Def, c.Own) {
		in.TemplateID, in.Definition = x.TemplateID, core.ReportDefinition{}
	} else {
		in.Definition.TemplateID = ""
	}
	if err = problems.Err(); err == nil {
		in, err = reports.SavePlan(ctx, p, in)
		err = taken(err, "name")
	}
	if form.Refuse(err) {
		return s.planForm(w, r, http.StatusUnprocessableEntity, form, x)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "Saved"}
	reaches, err := s.reachesSomebody(r, in)
	if err != nil {
		return err
	}
	switch next := longDay(in.NextRunAt); {
	case !reaches && next != "" && in.Enabled:
		f.Text = "The next one is made on " + next + ", and nobody gets it"
	case !reaches:
		f.Text = "Nobody gets it"
	case next != "" && in.Enabled:
		f.Text = "The next one is sent on " + next
	}
	return s.Done(w, r, "/reports/plans/"+in.ID, f)
}

// reachesSomebody reports whether a report of a plan goes to anybody: an address that is switched
// off gets none.
func (s *Server) reachesSomebody(r *Request, x core.ReportPlan) (bool, error) {
	if len(x.Destinations) == 0 {
		return false, nil
	}
	known, err := s.destinationNames(r)
	return slices.ContainsFunc(x.Destinations, func(id string) bool { return known[id].Enabled }), err
}

func cutName(s string) string {
	if r := []rune(s); len(r) > 100 {
		return string(r[:100])
	}
	return s
}

// sameReport reports whether two definitions ask for the same report, whatever it is called.
func sameReport(a, b core.ReportDefinition) bool {
	return a.Type == b.Type && a.BrandID == b.BrandID && a.Person == b.Person && a.Period == b.Period && slices.Equal(a.Sections, b.Sections) && slices.Equal(a.Formats, b.Formats) && slices.Equal(a.Severities, b.Severities) && slices.Equal(a.Answers, b.Answers) && slices.Equal(a.Kinds, b.Kinds) && a.LateOnly == b.LateOnly && sameScope(a, b)
}

func sameScope(a, b core.ReportDefinition) bool {
	return slices.Equal(a.Scope.Machines, b.Scope.Machines) && slices.Equal(a.Scope.Tags, b.Scope.Tags) && slices.Equal(a.Scope.Owners, b.Scope.Owners) && a.PerOwner == b.PerOwner && a.KEVOnly == b.KEVOnly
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
	return s.Done(w, r, "/reports", Flash{Lead: "Deleted", Text: core.Visible(x.Name, 100)})
}
