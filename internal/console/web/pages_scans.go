package web

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// ScansPage lists scans, the last one first. The filter has kind, state,
// trigger, machine and schedule.
type ScansPage struct {
	Filter Query       `json:"filter"`
	Scans  []core.Scan `json:"scans"`
	Next   string      `json:"next,omitempty"`
}

func scanFilter(q Query) (f core.ScanFilter, err error) {
	if err := only(q, "kind", "state", "trigger", "machine", "schedule"); err != nil {
		return f, err
	}
	states := []string{}
	for _, state := range core.ScanStates() {
		states = append(states, string(state))
	}
	kind, err := pick(q, "kind", "", string(core.KindScan), string(core.KindAccess))
	if err != nil {
		return f, err
	}
	state, err := pick(q, "state", "", states...)
	if err != nil {
		return f, err
	}
	trigger, err := pick(q, "trigger", "", string(core.TriggerManual), string(core.TriggerSchedule), string(core.TriggerAPI))
	return core.ScanFilter{Kind: core.ScanKind(kind), State: core.ScanState(state), Trigger: core.ScanTrigger(trigger), MachineID: q.Get("machine"), ScheduleID: q.Get("schedule")}, err
}

func (s *Server) scans(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	f, err := scanFilter(q)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Scans.List(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "scans", "Scans", ScansPage{Filter: q, Scans: list.Items, Next: next(r, list.Next)})
}

// ScanForm starts a scan. What is "all", "tags", "machines" or "rest": the
// machines that another scan left without an answer (Scan is its id).
type ScanForm struct {
	What     string   `form:"what" json:"what"`
	Tags     []string `form:"tags" json:"tags"`
	Machines []string `form:"machine_ids" json:"machine_ids"`
	Scan     string   `form:"not_checked_by" json:"not_checked_by,omitempty"`
	Strict   bool     `form:"strict" json:"strict"`
	Kind     string   `form:"kind" json:"kind"`
}

// ScanNewPage starts a scan.
type ScanNewPage struct {
	Form     ScanForm           `json:"form"`
	Tags     []core.TagCount    `json:"tags"`
	Machines []core.Machine     `json:"machines"`
	Health   core.MachineHealth `json:"health"`
	Content  core.ContentStatus `json:"content"`
	Problems Problems           `json:"problems"`
}

func (s *Server) scanNewData(r *Request, f ScanForm, p Problems) (data ScanNewPage, err error) {
	data = ScanNewPage{Form: f, Problems: p}
	services := s.opts.Services
	if data.Tags, err = services.Machines.Tags(r.Context(), r.Principal); err != nil {
		return data, err
	}
	if data.Machines, err = s.machineChoice(r); err != nil {
		return data, err
	}
	if data.Health, err = services.Machines.Health(r.Context(), r.Principal); err != nil {
		return data, err
	}
	data.Content, err = services.Content.Status(r.Context(), r.Principal)
	return data, err
}

// machineChoice lists the first machines by name, for a form in which people
// pick some. In a larger inventory they use a tag or the list of machines.
func (s *Server) machineChoice(r *Request) ([]core.Machine, error) {
	yes := true
	list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, core.MachineFilter{Enabled: &yes}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
	return list.Items, err
}

func (s *Server) scanNew(w http.ResponseWriter, r *Request) error {
	data, err := s.scanNewData(r, ScanForm{What: "all"}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "scan-new", "New scan", data)
}

func (s *Server) startScan(w http.ResponseWriter, r *Request) error {
	var f ScanForm
	err := readForm(r, &f)
	var scan core.Scan
	if err == nil {
		in := core.NewScan{Kind: core.ScanKind(f.Kind), Strict: f.Strict}
		switch f.What {
		case "all":
			in.All = true
		case "tags":
			in.Tags = f.Tags
		case "machines":
			in.MachineIDs = f.Machines
		case "rest":
			in.NotCheckedBy = f.Scan
		default:
			err = core.Invalidf("what", "Choose which machines to scan.")
		}
		if err == nil {
			scan, err = s.opts.Services.Scans.Start(r.Context(), r.Principal, in)
		}
	}
	if err != nil {
		return s.again(w, r, err, "scan-new", "New scan", func(p Problems) (any, error) { return s.scanNewData(r, f, p) })
	}
	return done(w, r, "/scans/"+scan.ID, "scan_queued", scan.Machines)
}

// ScanPage is one scan. While it runs, Progress has the state and the script
// asks /api/v1/scans/{id}/progress for the next one.
type ScanPage struct {
	Scan     core.Scan          `json:"scan"`
	Progress *core.ScanProgress `json:"progress,omitempty"`
	Schedule *core.Schedule     `json:"schedule,omitempty"`
	// NotChecked are the machines without an answer, Checked the others. The
	// parameter states picks what Checked lists.
	NotChecked []core.ScanTarget `json:"not_checked"`
	Checked    []core.ScanTarget `json:"checked"`
	Next       string            `json:"next,omitempty"`
	// Changes is what the scan did to findings. It is nil for an access check
	// and while the scan runs.
	Changes *core.ScanChanges `json:"changes,omitempty"`
}

var withoutAnswer = []core.TargetState{core.TargetFailed, core.TargetCancelled, core.TargetInterrupted, core.TargetSkipped}

func (s *Server) scan(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	scans := s.opts.Services.Scans
	data := ScanPage{}
	if data.Scan, err = scans.Get(r.Context(), r.Principal, id); err != nil {
		return err
	}
	if !data.Scan.State.Ended() {
		p, err := scans.Progress(r.Context(), r.Principal, id)
		if err != nil {
			return err
		}
		data.Progress = &p
	} else if data.Scan.Kind == core.KindScan {
		c, err := scans.Changes(r.Context(), r.Principal, id, nil, core.Page{Limit: core.DefaultPageSize})
		if err != nil {
			return err
		}
		data.Changes = &c
	}
	if data.Scan.ScheduleID != "" && r.Principal.Roles.Has(core.RoleOperator) {
		sched, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, data.Scan.ScheduleID)
		if e := core.AsError(err); e == nil {
			data.Schedule = &sched
		} else if e.Code != core.CodeNotFound { // it was deleted
			return err
		}
	}
	bad, err := scans.Targets(r.Context(), r.Principal, id, withoutAnswer, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	good, err := scans.Targets(r.Context(), r.Principal, id, []core.TargetState{core.TargetCompleted}, r.Page())
	if err != nil {
		return err
	}
	data.NotChecked, data.Checked, data.Next = bad.Items, good.Items, next(r, good.Next)
	return s.Render(w, r, http.StatusOK, "scan", "Scan of "+data.Scan.CreatedAt.UTC().Format("2006-01-02 15:04"), data)
}

func (s *Server) cancelScan(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.opts.Services.Scans.Cancel(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return done(w, r, "/scans/"+id, "scan_cancelled", 1)
}

// scanReport sends the JSON report of the scanner.
func (s *Server) scanReport(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	scan, err := s.opts.Services.Scans.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if !scan.HasReport {
		return core.NotFoundf("This scan has no report. It has not ended, it was interrupted, or the report is past its retention time.")
	}
	s.download(w, "scan-"+scan.CreatedAt.UTC().Format("2006-01-02-1504")+".json", "application/json")
	return s.opts.Services.Scans.Report(r.Context(), r.Principal, id, slow(w, r))
}

// CadenceForm says when something runs. Kind is a core.CadenceKind. Time and
// LatestStart are "05:00" in Zone. Day is 1 to 28, or -1 for the last day.
type CadenceForm struct {
	Kind     string `form:"cadence" json:"cadence"`
	Hours    int    `form:"hours" json:"hours"`
	Weekdays []int  `form:"weekdays" json:"weekdays"`
	Week     int    `form:"week" json:"week"`
	Day      int    `form:"day" json:"day"`
	Time     string `form:"time" json:"time"`
	Zone     string `form:"zone" json:"zone"`
}

func (f CadenceForm) cadence() (core.Cadence, error) {
	c := core.Cadence{Kind: core.CadenceKind(f.Kind), Hours: f.Hours, Week: f.Week, Day: f.Day, Zone: strings.TrimSpace(f.Zone)}
	for _, d := range f.Weekdays {
		c.Weekdays = append(c.Weekdays, time.Weekday(d))
	}
	t, err := clockOf("time", f.Time)
	if err != nil {
		return c, err
	}
	if t != nil {
		c.Hour, c.Minute = t.Hour, t.Minute
	}
	return c, nil
}

func cadenceForm(c core.Cadence) CadenceForm {
	f := CadenceForm{Kind: string(c.Kind), Hours: c.Hours, Weekdays: []int{}, Week: c.Week, Day: c.Day, Time: fmt.Sprintf("%02d:%02d", c.Hour, c.Minute), Zone: c.Zone}
	for _, d := range c.Weekdays {
		f.Weekdays = append(f.Weekdays, int(d))
	}
	return f
}

// clockOf reads a time of day such as "05:30". An empty field is nil.
func clockOf(field, text string) (*core.TimeOfDay, error) {
	if text = strings.TrimSpace(text); text == "" {
		return nil, nil
	}
	t, err := time.Parse("15:04", text)
	if err != nil {
		return nil, core.Invalidf(field, "Write the time as hours and minutes, for example 05:30.")
	}
	return &core.TimeOfDay{Hour: t.Hour(), Minute: t.Minute()}, nil
}

// runsShown is how many of the next runs a page lists.
const runsShown = 5

// runs lists the next times of a cadence, none when it has a mistake.
func runs(c core.Cadence, from time.Time) []time.Time {
	out := []time.Time{}
	for range runsShown {
		next, err := c.Next(from)
		if err != nil || next.IsZero() {
			break
		}
		out, from = append(out, next), next
	}
	return out
}

// SchedulesPage lists the scan schedules, each with its next runs.
type SchedulesPage struct {
	Schedules []ScheduleRow `json:"schedules"`
	Next      string        `json:"next,omitempty"`
}

// ScheduleRow is a schedule with its next runs.
type ScheduleRow struct {
	core.Schedule
	Runs []time.Time `json:"runs"`
}

func (s *Server) schedules(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Schedules.List(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	data := SchedulesPage{Schedules: []ScheduleRow{}, Next: next(r, list.Next)}
	for _, x := range list.Items {
		row := ScheduleRow{Schedule: x, Runs: []time.Time{}}
		if x.Enabled {
			row.Runs = runs(x.Cadence, r.Now)
		}
		data.Schedules = append(data.Schedules, row)
	}
	return s.Render(w, r, http.StatusOK, "schedules", "Schedules", data)
}

// ScheduleForm makes or changes a schedule. What is "all", "tags" or
// "machines". Do is "preview" to see the next runs, anything else saves.
type ScheduleForm struct {
	Name     string   `form:"name" json:"name"`
	What     string   `form:"what" json:"what"`
	Tags     []string `form:"tags" json:"tags"`
	Machines []string `form:"machine_ids" json:"machine_ids"`
	CadenceForm
	LatestStart string `form:"latest_start" json:"latest_start"`
	Strict      bool   `form:"strict" json:"strict"`
	Enabled     bool   `form:"enabled" json:"enabled"`
	Do          string `form:"do" json:"do,omitempty"`
}

func (f ScheduleForm) input() (core.ScheduleInput, error) {
	in := core.ScheduleInput{Name: strings.TrimSpace(f.Name), Strict: f.Strict, Enabled: f.Enabled}
	var problems core.Problems
	switch f.What {
	case "all":
		in.All = true
	case "tags":
		in.Tags = f.Tags
	case "machines":
		in.MachineIDs = f.Machines
	default:
		problems.Addf("what", "Choose which machines to scan.")
	}
	var err error
	in.Cadence, err = f.cadence()
	problems.Add(err)
	in.LatestStart, err = clockOf("latest_start", f.LatestStart)
	problems.Add(err)
	return in, problems.Err()
}

// SchedulePage makes or changes one schedule. Schedule is nil for a new one.
type SchedulePage struct {
	Schedule *core.Schedule `json:"schedule"`
	Form     ScheduleForm   `json:"form"`
	// Runs are the next runs of what the form says.
	Runs     []time.Time     `json:"runs"`
	Last     []core.Scan     `json:"last"`
	Tags     []core.TagCount `json:"tags"`
	Machines []core.Machine  `json:"machines"`
	Problems Problems        `json:"problems"`
}

func (s *Server) scheduleData(r *Request, id string, f *ScheduleForm, p Problems) (data SchedulePage, err error) {
	data.Problems, data.Last = p, []core.Scan{}
	if id != "" {
		x, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
		if err != nil {
			return data, err
		}
		data.Schedule = &x
		if f == nil {
			f = &ScheduleForm{Name: x.Name, What: "machines", Tags: x.Tags, Machines: []string{}, CadenceForm: cadenceForm(x.Cadence), Strict: x.Strict, Enabled: x.Enabled}
			for _, m := range x.Machines {
				f.Machines = append(f.Machines, m.ID)
			}
			if x.All {
				f.What = "all"
			} else if len(x.Tags) > 0 {
				f.What = "tags"
			}
			if x.LatestStart != nil {
				f.LatestStart = fmt.Sprintf("%02d:%02d", x.LatestStart.Hour, x.LatestStart.Minute)
			}
		}
		last, err := s.opts.Services.Scans.List(r.Context(), r.Principal, core.ScanFilter{ScheduleID: id}, core.Page{Limit: 10})
		if err != nil {
			return data, err
		}
		data.Last = last.Items
	}
	if f == nil {
		f = &ScheduleForm{What: "all", CadenceForm: CadenceForm{Kind: string(core.CadenceDaily), Time: "02:00", Zone: "UTC"}, Enabled: true}
	}
	data.Form = *f
	if c, err := f.cadence(); err == nil {
		data.Runs = runs(c, r.Now)
	} else {
		data.Runs = []time.Time{}
	}
	if data.Tags, err = s.opts.Services.Machines.Tags(r.Context(), r.Principal); err != nil {
		return data, err
	}
	data.Machines, err = s.machineChoice(r)
	return data, err
}

func (s *Server) scheduleNew(w http.ResponseWriter, r *Request) error {
	data, err := s.scheduleData(r, "", nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "schedule", "New schedule", data)
}

func (s *Server) schedule(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.scheduleData(r, id, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "schedule", core.Visible(data.Schedule.Name, 100), data)
}

func (s *Server) saveSchedule(w http.ResponseWriter, r *Request) error {
	id := ""
	if r.PathValue("id") != "" {
		var err error
		if id, err = r.PathID(); err != nil {
			return err
		}
	}
	var f ScheduleForm
	err := readForm(r, &f)
	var in core.ScheduleInput
	if err == nil {
		in, err = f.input()
	}
	if err == nil && f.Do == "preview" {
		data, err := s.scheduleData(r, id, &f, Problems{})
		if err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "schedule", "Schedule", data)
	}
	if err == nil {
		if id == "" {
			_, err = s.opts.Services.Schedules.Create(r.Context(), r.Principal, in)
		} else {
			_, err = s.opts.Services.Schedules.Update(r.Context(), r.Principal, id, in)
		}
	}
	if err != nil {
		return s.again(w, r, err, "schedule", "Schedule", func(p Problems) (any, error) { return s.scheduleData(r, id, &f, p) })
	}
	return done(w, r, "/schedules", "schedule_saved", 1)
}

func (s *Server) runSchedule(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	scan, err := s.opts.Services.Schedules.RunNow(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return done(w, r, "/scans/"+scan.ID, "scan_queued", scan.Machines)
}

func (s *Server) deleteSchedule(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.opts.Services.Schedules.Delete(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return done(w, r, "/schedules", "schedule_deleted", 1)
}

// DiscoveryForm searches a network. Network is one of the page or a part of
// one, in CIDR form. Other holds more ports, separated by commas.
type DiscoveryForm struct {
	Network string `form:"network" json:"network"`
	Ports   []int  `form:"ports" json:"ports"`
	Other   string `form:"other" json:"other"`
}

// DiscoveryPage starts a search and lists the earlier ones. Networks is empty
// when the configuration names none: the function is off then.
type DiscoveryPage struct {
	Networks []string             `json:"networks"`
	Ports    []core.DiscoveryPort `json:"ports"`
	// Rate is the number of tries in a second, for the text about the time
	// that a search takes.
	Rate     int              `json:"rate"`
	Earlier  []core.Discovery `json:"earlier"`
	Next     string           `json:"next,omitempty"`
	Form     DiscoveryForm    `json:"form"`
	Problems Problems         `json:"problems"`
}

func (s *Server) discoveryData(r *Request, f DiscoveryForm, p Problems) (data DiscoveryPage, err error) {
	data = DiscoveryPage{Ports: core.DiscoveryPorts(), Rate: core.DiscoveryRate, Form: f, Problems: p}
	if data.Networks, err = s.opts.Services.Discoveries.Networks(r.Context(), r.Principal); err != nil {
		return data, err
	}
	list, err := s.opts.Services.Discoveries.List(r.Context(), r.Principal, r.Page())
	data.Earlier, data.Next = list.Items, next(r, list.Next)
	return data, err
}

func (s *Server) discovery(w http.ResponseWriter, r *Request) error {
	f := DiscoveryForm{Ports: []int{}}
	for _, p := range core.DiscoveryPorts() {
		if p.Default {
			f.Ports = append(f.Ports, p.Port)
		}
	}
	data, err := s.discoveryData(r, f, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "discovery", "Discovery", data)
}

func (s *Server) startDiscovery(w http.ResponseWriter, r *Request) error {
	var f DiscoveryForm
	err := readForm(r, &f)
	var d core.Discovery
	if err == nil {
		ports := slices.Clone(f.Ports)
		for _, p := range words(f.Other) {
			n := 0
			if _, scanErr := fmt.Sscanf(p, "%d", &n); scanErr != nil || fmt.Sprint(n) != p {
				err = core.Invalidf("other", "Write ports as numbers, separated by commas.")
			}
			ports = append(ports, n)
		}
		if err == nil {
			d, err = s.opts.Services.Discoveries.Start(r.Context(), r.Principal, core.NewDiscovery{Network: strings.TrimSpace(f.Network), Ports: ports})
		}
	}
	if err != nil {
		return s.again(w, r, err, "discovery", "Discovery", func(p Problems) (any, error) { return s.discoveryData(r, f, p) })
	}
	SeeOther(w, r, "/discovery/"+d.ID)
	return nil
}

// AddFoundForm adds machines that a search has found. Hosts are addresses,
// Names has one name for each address, in the same order. An empty name means
// the one that the search found, or the address. The other fields are for all of
// them.
type AddFoundForm struct {
	Hosts        []string `form:"hosts" json:"hosts"`
	Names        []string `form:"names" json:"names"`
	User         string   `form:"user" json:"user"`
	CredentialID string   `form:"credential_id" json:"credential_id"`
	Tags         string   `form:"tags" json:"tags"`
	Owner        string   `form:"owner" json:"owner"`
}

// DiscoveryRunPage is one search. New are the addresses that belong to no
// known machine, Known the others.
type DiscoveryRunPage struct {
	Discovery   core.Discovery        `json:"discovery"`
	New         []core.DiscoveredHost `json:"new"`
	Known       []core.DiscoveredHost `json:"known"`
	Next        string                `json:"next,omitempty"`
	Credentials []core.Credential     `json:"credentials"`
	Form        AddFoundForm          `json:"form"`
	Problems    Problems              `json:"problems"`
}

func (s *Server) discoveryRunData(r *Request, id string, f AddFoundForm, p Problems) (data DiscoveryRunPage, err error) {
	data = DiscoveryRunPage{New: []core.DiscoveredHost{}, Known: []core.DiscoveredHost{}, Form: f, Problems: p}
	if data.Discovery, err = s.opts.Services.Discoveries.Get(r.Context(), r.Principal, id); err != nil {
		return data, err
	}
	page := r.Page()
	if page.Limit == 0 {
		page.Limit = core.MaxPageSize
	}
	list, err := s.opts.Services.Discoveries.Hosts(r.Context(), r.Principal, id, page)
	if err != nil {
		return data, err
	}
	data.Next = next(r, list.Next)
	for _, h := range list.Items {
		if h.Machine == nil {
			data.New = append(data.New, h)
		} else {
			data.Known = append(data.Known, h)
		}
	}
	data.Credentials, err = s.keys(r)
	return data, err
}

func (s *Server) discoveryRun(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.discoveryRunData(r, id, AddFoundForm{User: core.DefaultSSHUser}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "discovery-run", "Search of "+data.Discovery.Network, data)
}

func (s *Server) cancelDiscovery(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.opts.Services.Discoveries.Cancel(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return done(w, r, "/discovery/"+id, "discovery_cancelled", 1)
}

func (s *Server) addFound(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f AddFoundForm
	n := 0
	if err = readForm(r, &f); err == nil {
		var in []core.NewMachine
		if in, err = s.foundMachines(r, id, f); err == nil {
			n, err = s.opts.Services.Machines.CreateMany(r.Context(), r.Principal, in)
		}
	}
	if err != nil {
		return s.again(w, r, err, "discovery-run", "Discovery", func(p Problems) (any, error) { return s.discoveryRunData(r, id, f, p) })
	}
	return done(w, r, "/host-keys", "machines_imported", n)
}

// foundMachines makes the input for the chosen addresses. Only addresses that
// the search has found count.
func (s *Server) foundMachines(r *Request, id string, f AddFoundForm) ([]core.NewMachine, error) {
	if len(f.Names) != 0 && len(f.Names) != len(f.Hosts) {
		return nil, core.Invalidf("names", "Every chosen address needs its name.")
	}
	found := map[string]core.DiscoveredHost{}
	page := core.Page{Limit: core.MaxPageSize}
	for {
		list, err := s.opts.Services.Discoveries.Hosts(r.Context(), r.Principal, id, page)
		if err != nil {
			return nil, err
		}
		for _, h := range list.Items {
			found[h.Address] = h
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	in := []core.NewMachine{}
	for i, address := range f.Hosts {
		h, ok := found[address]
		if !ok {
			return nil, core.Invalidf("hosts", "The search has not found %s.", core.Visible(address, 100))
		}
		m := core.NewMachine{Kind: core.AccessSSH, Address: address, User: f.User, CredentialID: f.CredentialID, Tags: words(f.Tags), Owner: f.Owner}
		if len(f.Names) > 0 {
			m.Name = strings.TrimSpace(f.Names[i])
		}
		if m.Name == "" {
			m.Name = cmp.Or(strings.TrimSuffix(h.Name, "."), address)
		}
		// SSH on another port than 22, when that is what answered.
		if !slices.Contains(h.OpenPorts, 22) && slices.Contains(h.OpenPorts, 2222) {
			m.Port = 2222
		}
		in = append(in, m)
	}
	return in, nil
}
