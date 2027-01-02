package web

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// One form for a scan now, one later and one that repeats, and for a plan that exists.

// scanForm is the data of areas/scans/scan-new.html and scan-plan.html.
type scanForm struct {
	Form    *Form
	Action  string
	Heading string

	All, Some Choice
	Tagged    *Choice
	List      []pickMachine
	Tags      []Choice
	NoMachine string // the problem of the machines
	// Idle says why there is no machine to choose from, "" when there is one.
	Idle string

	Cares  []Choice
	NoCare string

	Starts      [3]Choice // now, once, rep
	Day, Time   Field     // once
	Often, At   Field     // rep
	Until, Zone Field
	MoreOpen    bool
	// Sum is the line above the button: how many machines. Took is how long all of them
	// took last time, by how gentle that was, and the script puts it behind the number.
	Sum, SumAll string
	Took        map[string]string
	Plan        *scanPlanHead
	Stopped     bool
	// Ask is set when somebody has to say once more that the plan goes.
	Ask bool
}

func (scanForm) Place() string { return "/scans" }

// pickMachine is one machine to choose.
type pickMachine struct {
	ID, Name, System, Address, Words string
	On                               bool
}

// scanPlanHead is what stands on the page of a plan that exists.
type scanPlanHead struct {
	ID, Name    string
	Paused, Out bool // Out: its one time is over
	Next, Last  string
	LastHref    string
	Late        string
	Label       Field
	Scans       string
}

const maxPicked = 5000 // machines in the list to choose from

// The words of "How often". Everything else that a plan can have was made through the API
// and stays as it is.
var oftenDays = []time.Weekday{1, 2, 3, 4, 5, 6, 0}

func oftenOptions() []Option {
	out := []Option{{Value: "day", Text: "Every day"}}
	for _, d := range oftenDays {
		out = append(out, Option{Value: weekdayWord(d), Text: "Every " + d.String()})
	}
	return append(out, Option{Value: "first", Text: "First day of each month"}, Option{Value: "last", Text: "Last day of each month"})
}

func weekdayWord(d time.Weekday) string { return strings.ToLower(d.String()[:3]) }

// oftenOf is the word for a cadence, "keep" when the form has none for it.
func oftenOf(c core.Cadence) string {
	switch {
	case c.Kind == core.CadenceDaily:
		return "day"
	case c.Kind == core.CadenceWeekly && len(c.Weekdays) == 1:
		return weekdayWord(c.Weekdays[0])
	case c.Kind == core.CadenceMonthly && c.Day == 1:
		return "first"
	case c.Kind == core.CadenceMonthly && c.Day == core.LastDay:
		return "last"
	}
	return "keep"
}

func cadenceOf(word string, old *core.Schedule) (core.Cadence, bool) {
	for _, d := range oftenDays {
		if word == weekdayWord(d) {
			return core.Cadence{Kind: core.CadenceWeekly, Weekdays: []time.Weekday{d}}, true
		}
	}
	switch word {
	case "day":
		return core.Cadence{Kind: core.CadenceDaily}, true
	case "first":
		return core.Cadence{Kind: core.CadenceMonthly, Day: 1}, true
	case "last":
		return core.Cadence{Kind: core.CadenceMonthly, Day: core.LastDay}, true
	case "keep":
		if old != nil && old.Cadence.Kind != core.CadenceOnce {
			return old.Cadence, true
		}
	}
	return core.Cadence{}, false
}

// ---------- the page ----------

func (s *Server) scanNew(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	v := url.Values{"m": {"all"}, "care": {string(core.CareCareful)}, "s": {"now"}, "day": {r.Now.AddDate(0, 0, 1).Format(time.DateOnly)}, "time": {"22:00"}, "often": {"day"}, "at": {"22:00"}, "zone": {zoneOfReader(r.Now)}}
	if q.Get("s") == "rep" || q.Get("s") == "once" {
		v.Set("s", q.Get("s"))
	}
	if list := q["machine"]; len(list) > 0 {
		v.Set("m", "some")
		v["machine"] = list
	}
	if list := q["tag"]; len(list) > 0 {
		v.Set("m", "tag")
		v["tag"] = list
	}
	return s.scanFormShow(w, r, http.StatusOK, NewForm(v), nil)
}

func (s *Server) scanFormShow(w http.ResponseWriter, r *Request, status int, form *Form, plan *core.Schedule) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	page := scanForm{Form: form, Action: "/scans", Heading: "New scan"}
	form.Name("machines", "machine_ids", "the machines")
	form.Name("care", "care", "how gentle")
	form.Name("day", "on", "the day")
	clock := "at"
	if form.Is("s", "once") { // both have one name in the service
		clock = "time"
	}
	form.Name(clock, "time", "the time")
	form.Name("often", "cadence", "how often")
	form.Name("until", "latest_start", "the latest start")
	form.Name("zone", "zone", "the time zone")
	stop, err := services.Scans.Stopped(ctx, p)
	if err != nil {
		return err
	}
	page.Stopped = stop != nil

	machines, err := everything(ctx, func(ctx context.Context, at core.Page) (core.List[core.Machine], error) {
		return services.Machines.List(ctx, p, core.MachineFilter{Enabled: new(true)}, core.SortMachineName, core.Ascending, at)
	}, maxPicked)
	if err != nil {
		return err
	}
	chosen := map[string]bool{}
	for _, id := range form.Values["machine"] {
		chosen[id] = true
	}
	add := func(m core.Machine, paused bool) {
		x := pickMachine{ID: m.ID, Name: core.Visible(m.Name, core.MaxMachineName), System: cmp.Or(core.Visible(m.OS, 60), "Not scanned yet"), Address: core.Visible(m.Address(), 60), On: chosen[m.ID]}
		if paused {
			x.System = "Paused"
		}
		x.Words = strings.ToLower(x.Name + " " + x.Address + " " + core.Visible(m.Owner, 60) + " " + x.System)
		delete(chosen, m.ID)
		page.List = append(page.List, x)
	}
	for _, m := range machines {
		add(m, false)
	}
	if plan != nil { // a paused machine stays in its plan
		for _, ref := range plan.Machines {
			if chosen[ref.ID] {
				add(core.Machine{ID: ref.ID, Name: ref.Name}, true)
			}
		}
	}
	page.All = form.Choice("m", "all", "All machines", "", true)
	page.All.End = num(len(machines))
	page.Some = form.Choice("m", "some", "Some machines", "", false)
	tags, err := services.Machines.Tags(ctx, p)
	if err != nil {
		return err
	}
	for _, t := range tags {
		page.Tags = append(page.Tags, Choice{Name: "tag", Value: t.Tag, Head: core.Visible(t.Tag, 60), End: num(t.Machines), On: form.Is("tag", t.Tag)})
	}
	for _, t := range form.Values["tag"] { // one that no machine has now
		if t != "" && !slices.ContainsFunc(page.Tags, func(c Choice) bool { return c.Value == t }) {
			page.Tags = append(page.Tags, Choice{Name: "tag", Value: t, Head: core.Visible(t, 60), End: "0", On: true})
		}
	}
	if len(page.Tags) > 0 {
		c := form.Choice("m", "tag", "Machines with a tag", "", false)
		page.Tagged = &c
	}
	page.NoMachine = cmp.Or(form.Error("machines"), form.Error("tags"))

	for _, c := range core.ScanCares() {
		x := form.Choice("care", string(c), c.Label(), careWords[c], false)
		x.On = x.On || !form.Has("care") && c == core.CareNormal
		page.Cares = append(page.Cares, x)
	}
	page.NoCare = form.Error("care")

	page.Starts = [3]Choice{form.Choice("s", "now", "Now", "", plan == nil), form.Choice("s", "once", "Later", "", false), form.Choice("s", "rep", "Repeat", "", plan != nil)}
	if plan != nil {
		page.Starts[0] = Choice{}
	}
	page.Day = form.Field(Field{ID: "day", Label: "Day", Type: "date", Min: r.Now.Format(time.DateOnly)})
	page.Time = form.Field(Field{ID: "time", Label: "Time", Type: "time"})
	often := oftenOptions()
	if plan != nil && oftenOf(plan.Cadence) == "keep" && plan.Cadence.Kind != core.CadenceOnce {
		words, _, _ := strings.Cut(cadenceText(plan.Cadence), ", "+timeText(core.TimeOfDay{Hour: plan.Cadence.Hour, Minute: plan.Cadence.Minute}))
		often = append([]Option{{Value: "keep", Text: words}}, often...)
	}
	page.Often = form.Field(Field{ID: "often", Label: "How often", Type: "select", Options: often})
	page.At = form.Field(Field{ID: "at", Label: "Time", Type: "time"})
	if clock == "at" { // only one of the two is on the page
		page.Time.Error = ""
	}
	page.Until = form.Field(Field{ID: "until", Label: "No start after", Type: "time", Hint: "What has not begun by then is left out"})
	page.Zone = form.Field(Field{ID: "zone", Label: "Time zone", Plain: true, Autocomplete: "off", MaxLength: 60, Placeholder: "Europe/Berlin"})
	page.MoreOpen = form.Has("until") || zoneWord(r.Now) != "" || page.Zone.Error != "" || page.Until.Error != "" || form.Get("zone") != zoneOfReader(r.Now)
	if page.SumAll = count(len(machines), "machine", "machines"); len(machines) == 0 {
		page.Idle = "No machine yet"
		paused, err := s.pausedMachines(ctx, r)
		if err != nil {
			return err
		}
		if paused > 0 {
			page.Idle = "All machines are paused"
		}
		page.SumAll = page.Idle
	}
	switch {
	case form.Is("m", "some"):
		page.Sum = count(len(form.Values["machine"]), "machine", "machines")
	case form.Is("m", "all"):
		page.Sum = page.SumAll
	}
	if page.Took, err = s.lastTimes(ctx, r); err != nil {
		return err
	}
	name, title := "scan-new", "New scan"
	if plan != nil {
		if err := s.scanPlanHead(ctx, r, &page, *plan); err != nil {
			return err
		}
		name, title = "scan-plan", page.Heading
	}
	return s.Render(w, r, status, name, titleOf(form, title), page)
}

// careWords say what each level means, without a promise about the machine.
var careWords = map[core.CareProfile]string{
	core.CareCareful:  "Long rests between the questions. Takes longer",
	core.CareNormal:   "Short rests",
	core.CareThorough: "No rests. For one scan",
}

// lastTimes are how long all machines took last time, for each level of care that a scan of
// all of them had. What was never tried has no time, and no guess.
func (s *Server) lastTimes(ctx context.Context, r *Request) (map[string]string, error) {
	list, err := s.opts.Services.Scans.List(ctx, r.Principal, core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanCompleted, core.ScanCompletedWithErrors}}, core.Page{Limit: 100})
	out := map[string]string{}
	for _, x := range list.Items { // the newest first
		care := string(cmp.Or(x.Care, core.CareNormal))
		if _, known := out[care]; !known && x.Scope.All && !x.StartedAt.IsZero() && x.FinishedAt.After(x.StartedAt) {
			out[care] = tookWords(x.FinishedAt.Sub(x.StartedAt))
		}
	}
	return out, err
}

// ---------- what was sent ----------

// clockTime reads "06:30" and "6:30", and what a browser sends with seconds.
func clockTime(s string) (core.TimeOfDay, bool) {
	part := strings.Split(s, ":")
	if len(part) == 3 && part[2] == "00" {
		part = part[:2]
	}
	if len(part) != 2 || len(part[0]) > 2 || len(part[1]) != 2 {
		return core.TimeOfDay{}, false
	}
	hour, err1 := strconv.Atoi(part[0])
	minute, err2 := strconv.Atoi(part[1])
	t := core.TimeOfDay{Hour: hour, Minute: minute}
	return t, err1 == nil && err2 == nil && t.Valid()
}

// scanTargets reads which machines are meant.
func scanTargets(form *Form, in *core.NewScan, problems *core.Problems) {
	switch form.Get("m") {
	case "", "all":
		in.All = true
	case "some":
		for _, id := range form.Values["machine"] {
			if core.ValidID(id) && !slices.Contains(in.MachineIDs, id) {
				in.MachineIDs = append(in.MachineIDs, id)
			}
		}
		if len(in.MachineIDs) == 0 {
			problems.Addf("machine_ids", "Choose at least one machine.")
		}
	case "tag":
		if in.Tags = slices.DeleteFunc(slices.Clone(form.Values["tag"]), func(t string) bool { return strings.TrimSpace(t) == "" }); len(in.Tags) == 0 {
			problems.Addf("machine_ids", "Choose at least one tag.")
		}
	case "rest":
		in.NotCheckedBy = form.Get("scan")
	default:
		problems.Addf("machine_ids", "Choose which machines are scanned.")
	}
}

// scanPlanInput reads the form for a plan. old is nil for a new one. What a plan can have and the
// form has no field for stays as it is.
func (s *Server) scanPlanInput(r *Request, form *Form, old *core.Schedule) (core.ScheduleInput, error) {
	var problems core.Problems
	var on core.NewScan
	scanTargets(form, &on, &problems)
	in := core.ScheduleInput{Name: form.Get("name"), All: on.All, MachineIDs: on.MachineIDs, Tags: on.Tags, Care: core.CareProfile(form.Get("care")), Enabled: true}
	if on.NotCheckedBy != "" {
		problems.Addf("machine_ids", "Choose which machines are scanned.")
	}
	if old != nil {
		in.Strict, in.Enabled = old.Strict, old.Enabled || old.Over()
		if len(in.Tags) > 0 && len(old.Tags) > 0 {
			for _, m := range old.Machines {
				in.MachineIDs = append(in.MachineIDs, m.ID)
			}
		}
	}
	at := form.Get("at")
	if c := &in.Cadence; form.Is("s", "once") {
		at = form.Get("time")
		*c = core.Cadence{Kind: core.CadenceOnce, On: core.Day(form.Get("day"))}
	} else if form.Is("s", "rep") {
		known := false
		if *c, known = cadenceOf(form.Get("often"), old); !known {
			problems.Addf("cadence", "Choose how often.")
			c.Kind = core.CadenceDaily
		}
	} else {
		problems.Addf("cadence", "Choose when it starts.")
		c.Kind = core.CadenceDaily
	}
	c := &in.Cadence
	c.Zone = cmp.Or(form.Get("zone"), zoneOfReader(r.Now))
	start, ok := clockTime(at)
	if c.Hour, c.Minute = start.Hour, start.Minute; !ok {
		problems.Addf("time", "Give a time with 24 hours, for example 22:00.")
	}
	if c.Kind == core.CadenceHours {
		c.Hour = 0
	}
	if err := c.Check(); err != nil {
		for _, f := range core.AsError(err).FieldErrors() {
			if near := nearZone(c.Zone); f.Field == "zone" && near != "" {
				f.Message = "There is no time zone " + core.Visible(c.Zone, 60) + ". Did you mean " + near + "?"
			}
			problems.Addf(f.Field, "%s", f.Message)
		}
	}
	if form.Has("until") {
		until, fine := clockTime(form.Get("until"))
		// A window over midnight is common, one of nearly a day is a mistake.
		before := ((start.Hour-until.Hour)*60 + start.Minute - until.Minute + 24*60) % (24 * 60)
		switch {
		case !fine:
			problems.Addf("latest_start", "Give a time with 24 hours, for example 06:00.")
		case ok && c.Kind != core.CadenceHours && before == 0:
			problems.Addf("latest_start", "This is the start itself. Give a later time.")
		case ok && c.Kind != core.CadenceHours && before < 12*60:
			problems.Addf("latest_start", "This is %s before the start. Give a later time.", longDuration(time.Duration(before)*time.Minute))
		default:
			in.LatestStart = &until
		}
	}
	return in, problems.Err()
}

// scanPlanName makes a name for a new plan that no other one has. People can change it on
// its page.
func scanPlanName(in core.ScheduleInput, names map[string]string) string {
	name := scanPlanWords(in)
	taken := func(x string) bool {
		for _, have := range names {
			if strings.EqualFold(have, x) {
				return true
			}
		}
		return false
	}
	out := name
	for i := 2; taken(out); i++ {
		out = name + " " + itoa(i)
	}
	return out
}

// scanPlanRenamed is the name of a plan that somebody changes. One for a single time that the
// form has made has the day in it, so it follows. One that a person has given stays.
func scanPlanRenamed(old core.Schedule, in core.ScheduleInput, names map[string]string) string {
	if old.Cadence.Kind != core.CadenceOnce {
		return in.Name
	}
	was := scanPlanWords(core.ScheduleInput{Tags: old.Tags, Cadence: old.Cadence})
	rest, made := strings.CutPrefix(old.Name, was)
	if _, err := strconv.Atoi(strings.TrimPrefix(rest, " ")); rest != "" && err != nil {
		made = false
	}
	if in.Name != old.Name || !made || scanPlanWords(in) == was {
		return in.Name
	}
	others := maps.Clone(names)
	delete(others, old.ID)
	return scanPlanName(in, others)
}

// scanPlanWords say when a plan runs, and on which tags.
func scanPlanWords(in core.ScheduleInput) string {
	c := in.Cadence
	name := "Daily scan"
	switch {
	case c.Kind == core.CadenceOnce:
		name = "Scan on " + c.On.Time().Format("2 January 2006") + ", " + timeText(core.TimeOfDay{Hour: c.Hour, Minute: c.Minute})
	case c.Kind == core.CadenceWeekly:
		name = "Weekly scan"
	case c.Kind == core.CadenceMonthly:
		name = "Monthly scan"
	case c.Hour >= 19 || c.Hour < 7:
		name = "Nightly scan"
	}
	if len(in.Tags) > 0 && c.Kind != core.CadenceOnce {
		name += ", " + someNames(in.Tags, 2)
	}
	return core.Visible(name, core.MaxMachineName-4)
}

func (s *Server) scanCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	if form.Lead = "Nothing was started."; form.Is("s", "once") || form.Is("s", "rep") {
		in, err := s.scanPlanInput(r, form, nil)
		if err == nil {
			names, _, nerr := s.scheduleNames(ctx, r)
			if nerr != nil {
				return nerr
			}
			in.Name, in.Once = scanPlanName(in, names), true
			var x core.Schedule
			if x, err = services.Schedules.Create(ctx, p, in); err == nil {
				return s.Done(w, r, "/scans", Flash{Lead: "Planned: " + whenIn(r.Now, x.NextRunAt), Href: "/scans/plans/" + x.ID, Link: "Open the plan"})
			}
		}
		if form.Lead = "Nothing was planned."; !form.Refuse(err) {
			return err
		}
		return s.scanFormShow(w, r, http.StatusUnprocessableEntity, form, nil)
	}
	var problems core.Problems
	in := core.NewScan{Care: core.CareProfile(form.Get("care")), Once: true}
	scanTargets(form, &in, &problems)
	if in.NotCheckedBy != "" && !core.ValidID(in.NotCheckedBy) {
		return core.NotFoundf("There is no such scan, or no longer.")
	}
	var scan core.Scan
	if err = problems.Err(); err == nil {
		scan, err = services.Scans.Start(ctx, p, in)
	}
	if e := core.AsError(err); e != nil && e.Code == core.CodeConflict {
		if err = core.Invalidf("", "%s", e.Message); errors.Is(e, core.ErrStopped) {
			err = core.Invalidf("", "All scans are stopped. Somebody has to let them go on first.")
		}
	}
	if form.Refuse(err) {
		if form.Is("m", "rest") {
			form.Values.Set("m", "all")
		}
		return s.scanFormShow(w, r, http.StatusUnprocessableEntity, form, nil)
	}
	if err != nil {
		return err
	}
	SeeOther(w, r, "/scans/"+scan.ID)
	return nil
}

// nearZone is a zone with nearly the same name, "" without one.
func nearZone(name string) string {
	best, at := "", 3
	for _, z := range zones {
		d := distance(strings.ToLower(name), strings.ToLower(z))
		if city := strings.ToLower(z[strings.LastIndexByte(z, '/')+1:]); len(name) > 3 {
			d = min(d, distance(strings.ReplaceAll(strings.ToLower(name), " ", "_"), city))
		}
		if d < at {
			best, at = z, d
		}
	}
	return best
}

// distance is how many letters have to change to turn a into b.
func distance(a, b string) int {
	if len(a) > 60 || max(len(a)-len(b), len(b)-len(a)) > 3 {
		return 99
	}
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		left := row[0]
		row[0] = i + 1
		for j := range len(b) {
			d := left
			if a[i] != b[j] {
				d++
			}
			left, row[j+1] = row[j+1], min(d, row[j]+1, row[j+1]+1)
		}
	}
	return row[len(b)]
}

// ---------- a plan ----------

func (s *Server) scanPlanShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return s.scanFormShow(w, r, http.StatusOK, NewForm(scanPlanValues(x)).Stored(scanPlanValues(x), scanPlanShared), &x)
}

// scanPlanValues fills the form with a plan.
func scanPlanValues(x core.Schedule) url.Values {
	c := x.Cadence
	at := timeText(core.TimeOfDay{Hour: c.Hour, Minute: c.Minute})
	v := url.Values{"name": {x.Name}, "m": {"some"}, "care": {string(cmp.Or(x.Care, core.CareNormal))}, "zone": {c.Zone}, "s": {"rep"}, "often": {oftenOf(c)}, "at": {at}, "time": {at}}
	switch {
	case x.All:
		v.Set("m", "all")
	case len(x.Tags) > 0:
		v.Set("m", "tag")
		v["tag"] = slices.Sorted(slices.Values(x.Tags))
	default:
		for _, m := range x.Machines {
			v.Add("machine", m.ID)
		}
		slices.Sort(v["machine"])
	}
	if c.Kind == core.CadenceOnce {
		v.Set("s", "once")
		v.Set("day", string(c.On))
		v.Set("often", "day")
	}
	if x.LatestStart != nil {
		v.Set("until", timeText(*x.LatestStart))
	}
	return v
}

var scanPlanShared = []Shared{{Key: "name", Words: "the name"}, {Key: "m", ID: "machines", Words: "which machines"}, {Key: "machine", ID: "machines", Words: "the machines", Box: true}, {Key: "tag", ID: "machines", Words: "the tags", Box: true}, {Key: "care", Words: "how gentle it is"},
	{Key: "s", ID: "often", Words: "when it runs"}, {Key: "often", Words: "how often it runs"}, {Key: "at", Words: "the time"}, {Key: "day", Words: "the day"}, {Key: "time", Words: "the time"},
	{Key: "until", Words: "the latest start"}, {Key: "zone", Words: "the time zone"}}

func (s *Server) scanPlanHead(ctx context.Context, r *Request, page *scanForm, x core.Schedule) error {
	page.Heading, page.Action = core.Visible(x.Name, 80), "/scans/plans/"+x.ID
	h := &scanPlanHead{ID: x.ID, Name: page.Heading, Paused: !x.Enabled && !x.Over(), Out: x.Over(), Scans: "/scans?plan=" + x.ID}
	page.Form.Name("name", "name", "the name")
	h.Label = page.Form.Field(Field{ID: "name", Label: "Name", MaxLength: core.MaxMachineName, Autocomplete: "off"})
	if x.Enabled && !x.NextRunAt.IsZero() {
		h.Next = whenAt(r.Now, x.NextRunAt)
	}
	h.Late = scanMissed(r.Now, x)
	if x.LastScanID != "" {
		last, err := s.opts.Services.Scans.Get(ctx, r.Principal, x.LastScanID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err == nil {
			h.Last, h.LastHref = whenAt(r.Now, scanBegan(last)), "/scans/"+last.ID
		}
	}
	page.Plan, page.Ask = h, page.Form.Is("ask", "delete")
	return nil
}

// scanPlanSave is every button of the page of a plan.
func (s *Server) scanPlanSave(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, schedules := r.Context(), r.Principal, s.opts.Services.Schedules
	x, err := schedules.Get(ctx, p, id)
	if err != nil {
		return err
	}
	// "Go on" takes what was typed beside it, such as a new day for a plan whose time has
	// passed. "Pause" has to work whatever stands in the fields.
	name, do := core.Visible(x.Name, 80), form.Get("do")
	goes := do == "go" && form.Has("m")
	switch {
	case do == "pause", do == "go" && !goes:
		in := core.ScheduleInput{Name: x.Name, All: x.All, Tags: x.Tags, Cadence: x.Cadence, LatestStart: x.LatestStart, Strict: x.Strict, Care: x.Care, Enabled: do == "go"}
		for _, m := range x.Machines {
			in.MachineIDs = append(in.MachineIDs, m.ID)
		}
		now, err := schedules.Update(ctx, p, id, in)
		if err != nil {
			form = NewForm(scanPlanValues(x)).Stored(scanPlanValues(x), scanPlanShared)
			if form.Lead = "It is still paused."; form.Refuse(err) { // its one time has passed
				return s.scanFormShow(w, r, http.StatusUnprocessableEntity, form, &x)
			}
			return err
		}
		said := Flash{Lead: name + " is paused"}
		if now.Enabled {
			said = Flash{Lead: name + " goes on", Text: "Next: " + whenIn(r.Now, now.NextRunAt) + "."}
		}
		return s.Done(w, r, "/scans/plans/"+id, said)
	case do == "delete":
		if !form.Is("sure", "1") {
			again := NewForm(scanPlanValues(x)).Stored(scanPlanValues(x), scanPlanShared)
			again.Values.Set("ask", "delete")
			return s.scanFormShow(w, r, http.StatusOK, again, &x)
		}
		if err := schedules.Delete(ctx, p, id); err != nil {
			return err
		}
		return s.Done(w, r, "/scans", Flash{Lead: name + " is deleted", Text: "Its scans stay in the list."})
	}
	if form.Lead = "Nothing was saved."; goes {
		form.Lead = "It is still paused."
	}
	slices.Sort(form.Values["machine"]) // a browser sends them in the order of the page
	slices.Sort(form.Values["tag"])
	words := map[string]string{"m": map[string]string{"all": "all machines", "tag": "machines with a tag", "some": "some machines"}[scanPlanValues(x).Get("m")], "s": map[string]string{"once": "one time", "rep": "again and again"}[scanPlanValues(x).Get("s")]}
	if !form.Rebase(scanPlanValues(x), scanPlanShared, words) {
		return s.scanFormShow(w, r, http.StatusConflict, form, &x)
	}
	in, err := s.scanPlanInput(r, form, &x)
	var now core.Schedule
	if err == nil {
		names, _, nerr := s.scheduleNames(ctx, r)
		if nerr != nil {
			return nerr
		}
		in.Name, in.Enabled = scanPlanRenamed(x, in, names), in.Enabled || goes
		now, err = schedules.Update(ctx, p, id, in)
	}
	if form.Refuse(err) {
		return s.scanFormShow(w, r, http.StatusUnprocessableEntity, form, &x)
	}
	if err != nil {
		return err
	}
	said := Flash{Lead: "Saved"}
	if goes {
		said.Lead = core.Visible(now.Name, 80) + " goes on"
	}
	if now.Enabled && !now.NextRunAt.IsZero() {
		said.Text = "Next: " + whenIn(r.Now, now.NextRunAt) + "."
	} else if !now.Enabled {
		said.Text = "It is still paused."
	}
	return s.Done(w, r, "/scans/plans/"+id, said)
}
