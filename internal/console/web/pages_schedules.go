package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// schedulesPage is the data of pages/schedules.html.
type schedulesPage struct {
	Lead  string
	Days  []string // the heads of the drawing
	Rows  []scheduleRow
	Notes []sentenceWith
	More  string // how many notes have no room
	Empty Empty
}

type scheduleRow struct {
	core.Schedule
	What    string
	N       int
	When    string
	Where   string // "Berlin, until 06:30"
	Week    Week
	Next    string
	Off     string // since when it is off
	Last    *Mark
	LastDay string
	LastRef string
}

// scheduleNotes is how many schedules with a problem are named above the table.
const scheduleNotes = 3

// weekdayShort is "Mon".
func weekdayShort(d time.Weekday) string { return d.String()[:3] }

// whenText is how often a schedule runs.
func whenText(c core.Cadence) string {
	at := " at " + timeText(core.TimeOfDay{Hour: c.Hour, Minute: c.Minute})
	switch c.Kind {
	case core.CadenceHours:
		return "Every " + count(c.Hours, "hour", "hours") + " from " + timeText(core.TimeOfDay{Minute: c.Minute})
	case core.CadenceDaily:
		return "Every day" + at
	case core.CadenceWeekly:
		days := slices.Clone(c.Weekdays)
		slices.SortFunc(days, func(a, b time.Weekday) int { return int(a+6)%7 - int(b+6)%7 })
		if slices.Equal(days, []time.Weekday{1, 2, 3, 4, 5}) {
			return "Monday to Friday" + at
		}
		if len(days) == 1 {
			return days[0].String() + "s" + at
		}
		var names []string
		for _, d := range days {
			names = append(names, weekdayShort(d))
		}
		return strings.Join(names, ", ") + at
	case core.CadenceMonthly, core.CadenceQuarterly:
		text := "On day " + itoa(c.Day)
		if c.Day == core.LastDay {
			text = "On the last day"
		}
		if c.Kind == core.CadenceQuarterly {
			text += " of a quarter"
		}
		return text + at
	case core.CadenceMonthlyWeekday:
		if len(c.Weekdays) == 1 {
			return "On the " + weekWord(c.Week) + " " + c.Weekdays[0].String() + at
		}
	}
	return "At a time"
}

var weekWords = map[int]string{1: "first", 2: "second", 3: "third", 4: "fourth", core.LastDay: "last"}

func weekWord(n int) string { return cmp.Or(weekWords[n], "first") }

// zoneOf is the time zone of a cadence, UTC when this server does not know it.
func zoneOf(c core.Cadence) *time.Location {
	if loc, err := time.LoadLocation(c.Zone); err == nil {
		return loc
	}
	return time.UTC
}

// runsOf are the next runs of a cadence, at most n and none after the end.
func runsOf(c core.Cadence, from time.Time, n int, end time.Time) []time.Time {
	var out []time.Time
	for t := from; len(out) < n; {
		next, err := c.Next(t)
		if err != nil || !end.IsZero() && !next.Before(end) {
			break
		}
		out, t = append(out, next), next
	}
	return out
}

// scheduleWhat says what a schedule scans, and how many machines that are now.
func (s *Server) scheduleWhat(ctx context.Context, r *Request, x core.Schedule) (string, int, error) {
	enabled, machines := true, s.opts.Services.Machines
	switch {
	case x.All || len(x.Tags) == 1 && len(x.Machines) == 0:
		f, text := core.MachineFilter{Enabled: &enabled}, "All machines"
		if !x.All {
			f.Tag, text = x.Tags[0], "Tag "+core.Visible(x.Tags[0], 40)
		}
		n, err := machines.Count(ctx, r.Principal, f, core.GroupNothing)
		return text, oneCount(n).Machines, err
	case len(x.Tags) == 0:
		return "Chosen machines", len(x.Machines), nil
	}
	// A machine with two of the tags counts once.
	in, tags := map[string]bool{}, []string{}
	for _, m := range x.Machines {
		in[m.ID] = true
	}
	for _, tag := range x.Tags {
		tags = append(tags, core.Visible(tag, 40))
		list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
			return machines.List(ctx, r.Principal, core.MachineFilter{Enabled: &enabled, Tag: tag}, core.SortMachineName, core.Ascending, page)
		}, core.MaxImportMachines)
		if err != nil {
			return "", 0, err
		}
		for _, m := range list {
			in[m.ID] = true
		}
	}
	text := plural(len(tags), "Tag ", "Tags ") + strings.Join(tags, ", ")
	if len(x.Machines) > 0 {
		text += " and " + count(len(x.Machines), "machine", "machines")
	}
	return text, len(in), nil
}

func (s *Server) scheduleList(w http.ResponseWriter, r *Request) error {
	ctx := r.Context()
	_, list, err := s.scheduleNames(ctx, r)
	if err != nil {
		return err
	}
	var page schedulesPage
	if len(list) == 0 {
		page.Empty = Empty{Icon: "calendar", Head: "Nothing is scanned by itself", Text: "Without a schedule the findings get older until somebody starts a scan. Once a night is right for most machines. The content with new detections comes once a day too.",
			Actions: []Button{{Text: "Scan every night", Href: "/schedules/new", Icon: "calendar", Main: true}, {Text: "Scan once now", Href: "/scans/new"}}}
		return s.Render(w, r, http.StatusOK, "schedules", "Schedules", page)
	}
	for i := range 7 {
		page.Days = append(page.Days, weekdayShort(r.Now.UTC().AddDate(0, 0, i).Weekday())[:2])
	}
	on, whole := 0, ""
	for _, x := range list {
		row := scheduleRow{Schedule: x, When: whenText(x.Cadence), Where: cityOf(x.Cadence.Zone), Week: newWeek(r.Now, nil)}
		if row.What, row.N, err = s.scheduleWhat(ctx, r, x); err != nil {
			return err
		}
		if x.LatestStart != nil {
			row.Where += ", until " + timeText(*x.LatestStart)
		}
		if x.Enabled {
			on++
			zone := zoneOf(x.Cadence)
			row.Week = newWeek(r.Now.In(zone), runsOf(x.Cadence, r.Now, 7*24, r.Now.AddDate(0, 0, 7)))
			if row.Next = "Not planned"; !x.NextRunAt.IsZero() {
				on := day(r.Now, x.NextRunAt)
				switch days(r.Now.UTC(), x.NextRunAt.UTC()) {
				case 0:
					on = "Today"
				case 1:
					on = "Tomorrow"
				}
				row.Next = on + ", " + x.NextRunAt.UTC().Format("15:04")
			}
			if x.All && whole == "" {
				whole = core.Visible(x.Name, 80) + " has " + plural(row.N, "the one machine in it.", "all %s machines in it.")
			}
		} else if !x.ChangedAt.IsZero() {
			row.Off = "since " + sinceDay(r.Now, x.ChangedAt) + " by " + core.Visible(x.ChangedBy.Public(), 60)
		}
		if err := s.lastRun(ctx, r, &page, &row); err != nil {
			return err
		}
		page.Rows = append(page.Rows, row)
	}
	if n := len(page.Notes) - scheduleNotes; n > 0 {
		page.Notes = page.Notes[:scheduleNotes]
		page.More = plural(n, "1 more schedule", "%s more schedules") + " did not come to all of its machines. The table marks each one."
	}
	page.Lead = sentence(word(on)) + " of " + num(len(list)) + plural(on, " is on.", " are on.")
	if on == len(list) {
		page.Lead = plural(on, "It is on.", "All "+num(on)+" are on.")
	}
	if page.Lead += " " + whole; whole == "" {
		page.Lead += "No schedule has all machines in it."
	}
	return s.Render(w, r, http.StatusOK, "schedules", "Schedules", page)
}

// lastRun adds the last run of a schedule, and a note about one that did not
// come to all of its machines.
func (s *Server) lastRun(ctx context.Context, r *Request, page *schedulesPage, row *scheduleRow) error {
	x := row.Schedule
	name := core.Visible(x.Name, 80)
	if !x.SkippedAt.IsZero() {
		row.Last, row.LastDay = &Mark{Text: "Did not start", Icon: "alert", Kind: "attend"}, day(r.Now, x.SkippedAt)
		text := "The run of " + clock(r.Now, x.SkippedAt) + " was left out."
		if x.SkipReason != "" {
			text = core.Visible(sentence(x.SkipReason), 300)
		}
		page.Notes = append(page.Notes, sentenceWith{Lead: name + " did not start on " + sinceDay(r.Now, x.SkippedAt) + ".", Text: text, Href: "/schedules/" + x.ID, Link: "Look at the schedule"})
		return nil
	}
	if x.LastScanID == "" {
		return nil
	}
	scan, err := s.opts.Services.Scans.Get(ctx, r.Principal, x.LastScanID)
	if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
		return nil
	}
	if err != nil {
		return err
	}
	mark := resultOf(scan)
	if scan.MachinesSkipped > 0 {
		of := "the schedule " + name
		if len(x.Tags) == 1 && len(x.Machines) == 0 {
			of = "the tag " + core.Visible(x.Tags[0], 40)
		}
		note := sentenceWith{Lead: plural(scan.MachinesSkipped, "1 machine of ", "%s machines of ") + of + plural(scan.MachinesSkipped, " was", " were") + " not started in time on " + sinceDay(r.Now, scanStart(scan)) + ".", Href: "/schedules/" + x.ID, Link: "Give the schedule more time", Tail: ", or scan fewer machines in it."}
		if !scan.StartBefore.IsZero() {
			note.Text = "The window ended at " + scan.StartBefore.In(zoneOf(x.Cadence)).Format("15:04") + " in " + cityOf(x.Cadence.Zone) + "."
		}
		page.Notes = append(page.Notes, note)
	}
	row.Last, row.LastDay, row.LastRef = &mark, day(r.Now, scanStart(scan)), "/scans/"+scan.ID
	return nil
}

// schedulePage is the data of pages/schedule.html: the form, and for a
// schedule that exists what it has done.
type schedulePage struct {
	*core.Schedule
	ID, Heading string
	Bar         Bar
	Lead, Text  string
	On          bool
	Form        *Form
	Action      string

	Name     Field
	What     [3]Choice // all, tag, names
	Tags     []tagBox
	TagError string
	Names    Field
	How      [5]Choice // daily, weekly, monthly, weekday, hours
	Days     Pills
	DayError string
	MonthDay Field
	Week     Field
	Weekday  Field
	Hours    Field
	Time     Field
	Until    Field
	Zone     Field
	Strict   Choice
	Enabled  Choice

	City  string
	Runs  []plannedRun
	Ends  bool // the last start is on the day after
	Clock string
	Wrong int // how many fields stand in the way of the next runs
	Past  []pastRun
}

func (*schedulePage) Place() string { return "/schedules" }

type plannedRun struct {
	NextRun
	Until string
}

type pastRun struct {
	Href, When string
	Result     Mark
	Checked    string
	Say        string
	Took       string
}

var weekdayValues = map[string]time.Weekday{"mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6, "sun": 0}

func (s *Server) scheduleNew(w http.ResponseWriter, r *Request) error {
	names, list, err := s.scheduleNames(r.Context(), r)
	if err != nil {
		return err
	}
	form := NewForm(url.Values{"what": {"all"}, "cadence": {"daily"}, "time": {"02:00"}, "zone": {"UTC"}, "on": {"1"}})
	if len(list) > 0 {
		form.Values.Set("zone", core.Visible(list[0].Cadence.Zone, 60))
	}
	free := true
	for _, name := range names {
		free = free && !strings.EqualFold(name, "Nightly scan")
	}
	if free {
		form.Values.Set("name", "Nightly scan")
	}
	if tags := r.URL.Query()["tag"]; len(tags) > 0 {
		form.Values["tag"] = tags
		form.Values.Set("what", "tag")
		form.Values.Del("name")
	}
	return s.scheduleForm(w, r, http.StatusOK, form, nil)
}

func (s *Server) scheduleShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return s.scheduleForm(w, r, http.StatusOK, scheduleValues(x), &x)
}

// scheduleValues fills the form with a schedule.
func scheduleValues(x core.Schedule) *Form {
	c := x.Cadence
	v := url.Values{"name": {x.Name}, "tag": x.Tags, "time": {timeText(core.TimeOfDay{Hour: c.Hour, Minute: c.Minute})}, "zone": {c.Zone}}
	switch {
	case x.All:
		v.Set("what", "all")
	case len(x.Tags) > 0:
		v.Set("what", "tag")
	default:
		v.Set("what", "names")
	}
	var names []string
	for _, m := range x.Machines {
		names = append(names, m.Name)
	}
	v.Set("names", strings.Join(names, "\n"))
	if x.LatestStart != nil {
		v.Set("until", timeText(*x.LatestStart))
	}
	if x.Strict {
		v.Set("strict", "1")
	}
	if x.Enabled {
		v.Set("on", "1")
	}
	switch c.Kind {
	case core.CadenceHours:
		v.Set("cadence", "hours")
		v.Set("hours", itoa(c.Hours))
	case core.CadenceWeekly:
		v.Set("cadence", "weekly")
		for _, d := range c.Weekdays {
			v.Add("day", strings.ToLower(weekdayShort(d)))
		}
	case core.CadenceMonthlyWeekday:
		v.Set("cadence", "weekday")
		v.Set("week", weekWord(c.Week))
		if len(c.Weekdays) > 0 {
			v.Set("wday", strings.ToLower(weekdayShort(c.Weekdays[0])))
		}
	case core.CadenceMonthly, core.CadenceQuarterly:
		v.Set("cadence", "monthly")
		if v.Set("mday", itoa(c.Day)); c.Day == core.LastDay {
			v.Set("mday", "last")
		}
	default:
		v.Set("cadence", "daily")
	}
	return NewForm(v).Stored(v, scheduleShared)
}

var scheduleShared = []Shared{{Key: "name", Words: "the name"}, {Key: "what", Words: "what it scans"}, {Key: "tag", ID: "tags-err", Words: "the tags", Box: true}, {Key: "names", Words: "the machines"},
	{Key: "cadence", Words: "how often it runs"}, {Key: "hours", Words: "the hours between two runs"}, {Key: "day", ID: "days-err", Words: "the days", Box: true}, {Key: "week", Words: "the week"}, {Key: "wday", Words: "the weekday"},
	{Key: "mday", Words: "the day of the month"}, {Key: "time", Words: "the time"}, {Key: "until", Words: "the latest start"}, {Key: "zone", Words: "the time zone"}, {Key: "strict", Words: "the strict mode", Box: true}, {Key: "on", Words: "whether it is on", Box: true}}

// scheduleWords are the choices of a schedule in words.
func scheduleWords(x core.Schedule) map[string]string {
	v := scheduleValues(x).Values
	return map[string]string{"what": map[string]string{"all": "all machines", "tag": "machines with a tag", "names": "chosen machines"}[v.Get("what")],
		"cadence": map[string]string{"daily": "every day", "hours": "every few hours", "weekly": "on days of the week", "weekday": "on one weekday of the month", "monthly": "on a day of the month"}[v.Get("cadence")],
		"strict":  yesNo(x.Strict), "on": yesNo(x.Enabled)}
}

// clockTime reads "06:30" and "6:30".
func clockTime(s string) (core.TimeOfDay, bool) {
	h, m, ok := strings.Cut(s, ":")
	hour, err1 := strconv.Atoi(h)
	minute, err2 := strconv.Atoi(m)
	t := core.TimeOfDay{Hour: hour, Minute: minute}
	return t, ok && err1 == nil && err2 == nil && len(m) == 2 && len(h) <= 2 && t.Valid()
}

// scheduleInput reads the form. Everything that is wrong is said at once.
func (s *Server) scheduleInput(ctx context.Context, r *Request, form *Form, old *core.Schedule) (core.ScheduleInput, error) {
	in := core.ScheduleInput{Name: form.Get("name"), Strict: form.Is("strict", "1"), Enabled: form.Is("on", "1")}
	var problems core.Problems
	switch {
	case in.Name == "":
		problems.Addf("name", "Give the schedule a name.")
	case len([]rune(in.Name)) > core.MaxMachineName:
		problems.Addf("name", "A name has at most %d characters.", core.MaxMachineName)
	}
	switch form.Get("what") {
	case "all":
		in.All = true
	case "tag":
		if in.Tags = slices.DeleteFunc(slices.Clone(form.Values["tag"]), func(t string) bool { return strings.TrimSpace(t) == "" }); len(in.Tags) == 0 {
			problems.Addf("tags", "Choose at least one tag.")
		}
		if old != nil && !old.All && len(old.Tags) > 0 { // the API can combine tags and machines, and this page does not lose them
			for _, m := range old.Machines {
				in.MachineIDs = append(in.MachineIDs, m.ID)
			}
		}
	case "names":
		named, err := s.scheduleMachines(ctx, r, form.Get("names"), old)
		if err != nil {
			if e := core.AsError(err); e == nil || e.Code != core.CodeInvalid {
				return in, err
			}
			problems.Add(err)
		}
		in.MachineIDs = named
	default:
		problems.Addf("machine_ids", "Choose which machines are scanned.")
	}
	c := &in.Cadence
	c.Zone = cmp.Or(form.Get("zone"), "UTC")
	at, ok := clockTime(form.Get("time"))
	if c.Hour, c.Minute = at.Hour, at.Minute; !ok {
		c.Hour, c.Minute = 0, 0
		problems.Addf("time", "Write the time with hours and minutes, for example 06:30.")
	}
	switch form.Get("cadence") {
	case "daily":
		c.Kind = core.CadenceDaily
	case "weekly":
		c.Kind = core.CadenceWeekly
		for _, v := range form.Values["day"] {
			if d, known := weekdayValues[v]; known && !slices.Contains(c.Weekdays, d) {
				c.Weekdays = append(c.Weekdays, d)
			}
		}
		if len(c.Weekdays) == 0 {
			problems.Addf("weekdays", "Choose at least one day.")
		}
	case "monthly":
		if c.Kind, c.Day = core.CadenceMonthly, number(form.Get("mday"), 0, 28); form.Is("mday", "last") {
			c.Day = core.LastDay
		}
		if old != nil && old.Cadence.Kind == core.CadenceQuarterly { // made through the API
			c.Kind = core.CadenceQuarterly
		}
	case "weekday":
		c.Kind = core.CadenceMonthlyWeekday
		for n, word := range weekWords {
			if form.Is("week", word) {
				c.Week = n
			}
		}
		if d, known := weekdayValues[form.Get("wday")]; known {
			c.Weekdays = []time.Weekday{d}
		}
	case "hours":
		c.Kind, c.Hour = core.CadenceHours, 0
		n, err := strconv.Atoi(form.Get("hours"))
		if c.Hours = n; err != nil || n < 1 || n > 23 {
			problems.Addf("hours", "Write a number from 1 to 23.")
		}
	default:
		problems.Addf("cadence", "Choose how often it runs.")
	}
	if err := c.Check(); err != nil {
		e := core.AsError(err)
		for _, f := range e.FieldErrors() {
			if near := nearZone(c.Zone); f.Field == "zone" && near != "" {
				f.Message = "There is no time zone " + core.Visible(c.Zone, 60) + ". Did you mean " + near + "?"
			}
			problems.Addf(f.Field, "%s", f.Message)
		}
	}
	if form.Has("until") {
		until, fine := clockTime(form.Get("until"))
		// A window over midnight is common, one of nearly a day is a mistake.
		before := ((at.Hour-until.Hour)*60 + at.Minute - until.Minute + 24*60) % (24 * 60)
		switch {
		case !fine:
			problems.Addf("latest_start", "Write the time with hours and minutes, for example 06:30.")
		case ok && c.Kind != core.CadenceHours && before == 0:
			problems.Addf("latest_start", "This is the time of the start. Write a later time, or leave it empty.")
		case ok && c.Kind != core.CadenceHours && before < 12*60:
			problems.Addf("latest_start", "This is %s before the start. Write a later time, or leave it empty.", longDuration(time.Duration(before)*time.Minute))
		default:
			in.LatestStart = &until
		}
	}
	return in, problems.Err()
}

// scheduleMachines finds the machines that somebody has named. Those that the
// schedule has already are found by their name without a question to the list,
// so that a paused or renamed one does not stand in the way.
func (s *Server) scheduleMachines(ctx context.Context, r *Request, text string, old *core.Schedule) ([]string, error) {
	var ids, rest []string
	for l := range strings.SplitSeq(strings.ReplaceAll(text, "\r", "\n"), "\n") {
		l = strings.TrimSpace(l)
		i := -1
		if old != nil {
			i = slices.IndexFunc(old.Machines, func(m core.MachineRef) bool { return m.Name == l })
		}
		switch {
		case l == "":
		case i >= 0:
			ids = append(ids, old.Machines[i].ID)
		default:
			rest = append(rest, l)
		}
	}
	if len(rest) == 0 && len(ids) > 0 {
		return ids, nil
	}
	named, err := s.machinesNamed(ctx, r, strings.Join(rest, "\n"))
	for _, m := range named {
		if !slices.Contains(ids, m.ID) {
			ids = append(ids, m.ID)
		}
	}
	return ids, err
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

func (s *Server) scheduleCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	return s.scheduleSave(w, r, form, nil)
}

func (s *Server) scheduleUpdate(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if do := form.Get("do"); do == "on" || do == "off" {
		in := core.ScheduleInput{Name: x.Name, All: x.All, Tags: x.Tags, Cadence: x.Cadence, LatestStart: x.LatestStart, Strict: x.Strict, Enabled: do == "on"}
		for _, m := range x.Machines {
			in.MachineIDs = append(in.MachineIDs, m.ID)
		}
		if x, err = s.opts.Services.Schedules.Update(r.Context(), r.Principal, id, in); err != nil {
			return err
		}
		f := Flash{Lead: "The schedule " + core.Visible(x.Name, 80) + " is off.", Text: "Its machines are no longer scanned by it."}
		if x.Enabled {
			f.Lead, f.Text = "The schedule "+core.Visible(x.Name, 80)+" is on.", "Its next run is "+upcoming(r.Now, x.NextRunAt)+"."
		}
		return s.Done(w, r, "/schedules/"+id, f)
	}
	return s.scheduleSave(w, r, form, &x)
}

// scheduleSave creates a schedule or changes one, or works out the next runs
// of what is in the form.
func (s *Server) scheduleSave(w http.ResponseWriter, r *Request, form *Form, old *core.Schedule) error {
	ctx, p, schedules := r.Context(), r.Principal, s.opts.Services.Schedules
	if form.Lead = "The schedule was not created."; old != nil {
		if form.Lead = "The schedule was not changed."; !form.Rebase(scheduleValues(*old).Values, scheduleShared, scheduleWords(*old)) {
			return s.scheduleForm(w, r, http.StatusConflict, form, old)
		}
	}
	in, err := s.scheduleInput(ctx, r, form, old)
	if form.Is("do", "preview") {
		if form.Refuse(err) {
			form.Lead = "The next runs cannot be worked out."
			return s.scheduleForm(w, r, http.StatusBadRequest, form, old)
		}
		if err != nil {
			return err
		}
		return s.scheduleForm(w, r, http.StatusOK, form, old)
	}
	var x core.Schedule
	if err == nil {
		if old == nil {
			x, err = schedules.Create(ctx, p, in)
		} else {
			x, err = schedules.Update(ctx, p, old.ID, in)
		}
	}
	if form.Refuse(err) {
		return s.scheduleForm(w, r, http.StatusBadRequest, form, old)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "The schedule " + core.Visible(x.Name, 80) + " is saved.", Text: "It is off, so nothing runs."}
	if x.Enabled && !x.NextRunAt.IsZero() {
		f.Text = map[bool]string{true: "Its first run is ", false: "Its next run is "}[old == nil] + upcoming(r.Now, x.NextRunAt) + "."
	}
	return s.Done(w, r, "/schedules", f)
}

func (s *Server) scheduleForm(w http.ResponseWriter, r *Request, status int, form *Form, x *core.Schedule) error {
	ctx, now := r.Context(), r.Now
	page := &schedulePage{Schedule: x, Heading: "New schedule", Form: form, Action: "/schedules",
		Strict:  Choice{Name: "strict", Value: "1", Many: true, On: form.Is("strict", "1"), Head: "Never lower a priority", Text: "Every finding keeps the full priority, also where a person approved a lower one"},
		Enabled: Choice{Name: "on", Value: "1", Many: true, On: form.Is("on", "1"), Head: "The schedule is on"}}
	title := "New schedule"
	if x != nil {
		page.ID, page.Heading, page.Action, page.On = x.ID, core.Visible(x.Name, 80), "/schedules/"+x.ID, x.Enabled
		title = page.Heading
		if err := s.scheduleHead(ctx, r, page); err != nil {
			return err
		}
	}
	form.Name("name", "name", "Name")
	if form.Is("what", "tag") {
		form.Name("tags-err", "tags", "Tags")
	} else {
		form.Name("names", "machine_ids", "Machines")
	}
	form.Name("days-err", "weekdays", "Days")
	form.Name("mday", "day", "Day of the month")
	form.Name("week", "week", "Which one")
	form.Name("hours", "hours", "Hours between two runs")
	form.Name("time", "time", "Start at")
	form.Name("until", "latest_start", "Start no machine after")
	form.Name("zone", "zone", "Time zone")
	page.Name = form.Field(Field{ID: "name", Label: "Name", MaxLength: core.MaxMachineName, InputClass: "mid2", Hint: "It stands in the list of scans and in messages"})
	page.What = [3]Choice{form.Choice("what", "all", "All machines", "Also those that are added later", true), form.Choice("what", "tag", "Machines with a tag", "A machine belongs to it as soon as it gets the tag", false), form.Choice("what", "names", "Chosen machines", "The list stays as it is until you change it", false)}
	page.How = [5]Choice{form.Choice("cadence", "daily", "Every day", "", true), form.Choice("cadence", "weekly", "On some days of the week", "", false), form.Choice("cadence", "monthly", "Once a month", "", false),
		form.Choice("cadence", "weekday", "On a weekday of the month", "", false), form.Choice("cadence", "hours", "Every few hours", "", false)}
	if x != nil && x.Cadence.Kind == core.CadenceQuarterly {
		page.How[2].Head = "Once a quarter, in January, April, July and October"
	}
	var err error
	if page.Tags, err = s.tagBoxes(ctx, r, form); err != nil {
		return err
	}
	for _, t := range form.Values["tag"] { // a tag that no machine has now
		if t != "" && !slices.ContainsFunc(page.Tags, func(b tagBox) bool { return b.Tag == t }) {
			page.Tags = append(page.Tags, tagBox{Tag: t, Name: core.Visible(t, 60), On: true})
		}
	}
	page.TagError, page.DayError, page.Days = form.Error("tags-err"), form.Error("days-err"), weekdays(form)
	page.Names = form.Field(Field{ID: "names", Label: "Machines", Type: "area", Rows: 4, Plain: true, Hint: "One name or address for each line"})
	var monthDays, weeks, weekday []Option
	for d := 1; d <= 28; d++ {
		monthDays = append(monthDays, Option{Value: itoa(d), Text: itoa(d)})
	}
	for _, n := range []int{1, 2, 3, 4, core.LastDay} {
		weeks = append(weeks, Option{Value: weekWords[n], Text: sentence(weekWords[n])})
	}
	for i := range 7 {
		d := time.Weekday((i + 1) % 7)
		weekday = append(weekday, Option{Value: strings.ToLower(weekdayShort(d)), Text: d.String()})
	}
	form.Set("hours", "8")
	page.MonthDay = form.Field(Field{ID: "mday", Label: "Day of the month", Type: "select", InputClass: "short", Options: append(monthDays, Option{Value: "last", Text: "Last day"}), Hint: "Days 29 to 31 are missing in some months. Take the last day in their place"})
	page.Week = form.Field(Field{ID: "week", Label: "Which one", Type: "select", Options: weeks})
	page.Weekday = form.Field(Field{ID: "wday", Label: "Weekday", Type: "select", Options: weekday})
	page.Hours = form.Field(Field{ID: "hours", Label: "Hours between two runs", Type: "number", Min: "1", Max: "23", InputClass: "short", Hint: "From 1 to 23. They count from midnight, and the minutes of the time below count"})
	page.Time = form.Field(Field{ID: "time", Label: "Start at", InputMode: "numeric", MaxLength: 5, Placeholder: "00:00", InputClass: "mono short", Autocomplete: "off", Required: true, Hint: "24 hours"})
	page.Until = form.Field(Field{ID: "until", Label: "Start no machine after", InputMode: "numeric", MaxLength: 5, Placeholder: "00:00", InputClass: "mono short", Autocomplete: "off", Hint: "Empty for no limit"})
	page.Zone = form.Field(zoneField("zone", "Time zone", "City of the zone, or UTC"))

	// The next runs are those of the form and not of what is stored.
	in, err := s.scheduleInput(ctx, r, form, x)
	if e := core.AsError(err); err != nil && (e == nil || e.Code != core.CodeInvalid) {
		return err
	} else if err != nil {
		for _, f := range e.FieldErrors() {
			if !contains([]string{"name", "machine_ids", "tags"}, f.Field) {
				page.Wrong++
			}
		}
	}
	if page.Wrong == 0 {
		page.nextRuns(now, in)
	}
	return s.Render(w, r, status, "schedule", titleOf(form, title), page)
}

// nextRuns works out the next runs, and says when a change of the clocks moves
// them in UTC.
func (p *schedulePage) nextRuns(now time.Time, in core.ScheduleInput) {
	zone := zoneOf(in.Cadence)
	p.City = cityOf(in.Cadence.Zone)
	runs := runsOf(in.Cadence, now, 5, time.Time{})
	if len(runs) == 0 {
		return
	}
	c := in.Cadence
	start := core.TimeOfDay{Hour: c.Hour, Minute: c.Minute}
	if l := in.LatestStart; l != nil && c.Kind != core.CadenceHours {
		p.Ends = l.Hour*60+l.Minute <= start.Hour*60+start.Minute
	}
	_, first := runs[0].In(zone).Zone()
	for i, x := range nextRuns(zone, runs) {
		if t := runs[i].In(zone); t.Year() != now.In(zone).Year() {
			x.Local = t.Format("Monday, 2 January 2006, 15:04")
		}
		row := plannedRun{NextRun: x}
		if p.Ends {
			if last, err := in.LatestStart.NextAfter(runs[i], c.Zone); err == nil {
				row.Until = "until " + last.In(zone).Format("Monday, 15:04")
			}
			if _, offset := runs[i].In(zone).Zone(); offset != first {
				row.Until += ". " + map[bool]string{true: "Summer time", false: "Winter time"}[runs[i].In(zone).IsDST()]
			}
		}
		p.Runs = append(p.Runs, row)
	}
	if p.Ends || c.Kind == core.CadenceHours {
		return // the table says it, or the runs follow the hours of the day
	}
	_, change := now.In(zone).ZoneBounds()
	if change.IsZero() || change.After(now.AddDate(1, 0, 0)) {
		return
	}
	after, err := c.Next(change.Add(-time.Second))
	if err != nil || after.UTC().Format("15:04") == runs[0].UTC().Format("15:04") {
		return
	}
	city, local := cityOf(c.Zone), change.In(zone)
	p.Clock = "From " + after.In(zone).Format("2 January 2006") + " it starts at " + after.UTC().Format("15:04") + " UTC, because the clocks in " + city + " change "
	if after.In(zone).YearDay() == local.YearDay() {
		p.Clock += "that night. No run is left out or done twice."
	} else {
		p.Clock += "on " + local.Format("2 January") + ". For people there it stays at " + after.In(zone).Format("15:04") + "."
	}
}

func (s *Server) scheduleHead(ctx context.Context, r *Request, page *schedulePage) error {
	x, now := *page.Schedule, r.Now
	_, list, err := s.scheduleNames(ctx, r)
	if err != nil {
		return err
	}
	page.Bar = Bar{Back: "/schedules", BackText: "Schedules", Here: core.Visible(x.Name, 60), What: "schedule"}
	if i := slices.IndexFunc(list, func(y core.Schedule) bool { return y.ID == x.ID }); i >= 0 {
		page.Bar.Position = num(i+1) + " of " + num(len(list))
		if i > 0 {
			page.Bar.Previous = "/schedules/" + list[i-1].ID
		}
		if i < len(list)-1 {
			page.Bar.Next = "/schedules/" + list[i+1].ID
		}
	}
	by := " Made by " + core.Visible(x.CreatedBy.Public(), 60) + " on " + longDay(x.CreatedAt) + "."
	if !x.ChangedAt.IsZero() {
		by = " Changed by " + core.Visible(x.ChangedBy.Public(), 60) + " on " + sinceDay(now, x.ChangedAt) + "."
	}
	_, n, err := s.scheduleWhat(ctx, r, x)
	if err != nil {
		return err
	}
	switch zone := zoneOf(x.Cadence); {
	case !x.Enabled:
		page.Lead, page.Text = "This schedule is off.", "It starts nothing. Its machines are scanned by other schedules, or by hand."
	case x.NextRunAt.IsZero():
		page.Lead, page.Text = "No next run is planned.", "Save the schedule again to plan it."
	default:
		t := x.NextRunAt.In(zone)
		layout := "Monday, 2 January"
		if t.Year() != now.In(zone).Year() {
			layout += " 2006"
		}
		on := "on " + t.Format(layout)
		switch days(now.In(zone), t) {
		case 0:
			on = "today"
		case 1:
			on = "tomorrow"
		}
		at := " at " + t.Format("15:04") + " in " + cityOf(x.Cadence.Zone) + ", which is " + x.NextRunAt.UTC().Format("15:04") + " UTC."
		if cityOf(x.Cadence.Zone) == "UTC" {
			at = " at " + t.Format("15:04") + " UTC."
		}
		page.Lead, page.Text = "The next run is "+on+at, "It scans "+count(n, "machine", "machines")+"."
		if x.All {
			page.Text = "It scans " + plural(n, "the one machine", "all %s machines") + "."
		}
	}
	page.Text += by
	past, err := s.opts.Services.Scans.List(ctx, r.Principal, core.ScanFilter{ScheduleID: x.ID, Kind: core.KindScan}, core.Page{Limit: 5})
	if err != nil {
		return err
	}
	for _, y := range past.Items {
		at := scanStart(y)
		row := pastRun{Href: "/scans/" + y.ID, When: day(now, at) + ", " + at.UTC().Format("15:04"), Result: resultOf(y)}
		checked, err := s.checkedOf(ctx, r, y)
		if err != nil {
			return err
		}
		if row.Checked = num(checked) + " of " + num(y.Machines); y.State.Ended() && !y.StartedAt.IsZero() {
			row.Took = duration(y.FinishedAt.Sub(y.StartedAt))
		}
		if bad := y.MachinesFailed + y.MachinesSkipped; bad > 0 {
			failed, err := s.targetsOf(ctx, r, y.ID, 3, core.TargetFailed, core.TargetSkipped)
			if err != nil {
				return err
			}
			var names []string
			for _, t := range failed {
				names = append(names, core.Visible(shortName(t.Machine.Name), 60))
			}
			switch {
			case len(names) > 2:
				row.Say = strings.Join(names[:2], ", ") + " and " + num(bad-2) + " more"
			case len(names) > 0:
				row.Say = joinWords(names)
			}
		} else if y.Error != "" {
			row.Say = core.Visible(sentence(y.Error), 200)
		}
		page.Past = append(page.Past, row)
	}
	return nil
}

func (s *Server) scheduleRun(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	scan, err := s.opts.Services.Schedules.RunNow(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	SeeOther(w, r, "/scans/"+scan.ID)
	return nil
}

func (s *Server) scheduleDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if err := s.opts.Services.Schedules.Delete(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Done(w, r, "/schedules", Flash{Lead: "The schedule " + core.Visible(x.Name, 80) + " is deleted.", Text: "Its scans and all findings stay."})
}
