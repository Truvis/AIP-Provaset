package demo

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/logs"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// product and address are what the calendar file says.
const (
	product = "Provaset"
	address = "https://console.example"
)

// quiet is the engine and the notifier of the sample: a scan runs by itself in
// goOn, and no message leaves.
type quiet struct{ core.Engine }

func (quiet) Wake()                                              {}
func (quiet) Notify(context.Context, core.Tx, core.Notice) error { return nil }

// startPages puts the invented movement of the sample into a start page.
type startPages struct {
	*core.StartService
	all *core.Services
}

func (s startPages) Page(ctx context.Context, p core.Principal, q core.StartQuery) (core.StartPage, error) {
	out, err := s.StartService.Page(ctx, p, q)
	for i := range out.Blocks {
		if m := out.Blocks[i].Movement; m != nil && q.Tag == "" && q.Owner == "" && q.TeamID == "" {
			whole, err := s.all.Dashboard.Movement(ctx, boss, m.From, m.To)
			if err != nil {
				return out, err
			}
			out.Blocks[i].Movement = &whole
		}
	}
	return out, err
}

// walls asks the clock of the estate, which a scan moves on: the proof of
// identity is measured against it.
type walls struct {
	*core.WallService
	store deskStore
	start core.Start
	looks core.Appearances
}

func (s walls) Create(ctx context.Context, p core.Principal, in core.WallInput) (core.Wall, string, error) {
	w, done := s.store.services.open(ctx)
	now := w.now()
	done()
	return core.NewWallService(s.store, s.start, s.looks, func() time.Time { return now }).Create(ctx, p, in)
}

// desks fills in the services of this file's subject.
func desks(s services, all *core.Services, now func() time.Time) {
	store := deskStore{services: s, all: all}
	tasks := core.NewTaskService(store, quiet{}, quiet{}, product, address, now)
	all.Tasks, all.Teams = tasks, core.NewTeamService(store, now)
	all.Comments, all.Inbox = core.NewCommentService(store, quiet{}, now), core.NewInboxService(store, now)
	all.Requests = core.NewRequestService(store, tasks, all.Machines, quiet{}, now)
	all.Groups = core.NewGroupService(store, now)
	things := func() core.Vulnerabilities {
		return core.NewVulnService(store, quiet{}, vulnContent{content{services: s}}, tasks, all.Scans, quiet{}, now)
	}
	all.Vulnerabilities = vulnerabilities{things(), things}
	activity := core.NewActivityService(store, now)
	all.Activity, all.Appearances, all.OwnReports = activity, core.NewAppearanceService(store, now), core.NewOwnReportService(store, now)
	all.Start = startPages{core.NewStartService(store, all.Content, all.Dashboard, activity, all.Appearances, now), all}
	all.Attacks = attacks{s, func(w *World) core.Attacks {
		return core.NewAttackService(store, content{services: services{usual: w}}, vercmp.Compare, now)
	}}
	all.Logs = logs.New(logs.Options{Store: store, Engine: logEngine{services: s}, Sets: sampleSets{}, Lines: consoleLines(), Now: now})
	all.Walls = walls{core.NewWallService(store, all.Start, all.Appearances, now).Counting(all.Vulnerabilities), store, all.Start, all.Appearances}
}

// pinned are the pins of a user, by the real service.
func (s savedFilters) pinned() *core.FilterService {
	return core.NewFilterService(deskStore{services: s.services, all: &core.Services{Findings: findings{services: s.services}, Machines: machines{services: s.services}, Scans: scans{services: s.services}}}, func() time.Time { return Now })
}

func (s savedFilters) Pins(ctx context.Context, p core.Principal) ([]core.PinnedView, error) {
	return s.pinned().Pins(ctx, p)
}

func (s savedFilters) SetPins(ctx context.Context, p core.Principal, pins []core.PinRef) ([]core.PinnedView, error) {
	return s.pinned().SetPins(ctx, p, pins)
}

// addDesk gives the estate teams, tasks, comments, questions, links and a
// colour. The tasks are made by the real service, at the time that each has in
// the sample.
func (w *World) addDesk() {
	w.desk = newDesk()
	if w.opts.Size == Unclaimed {
		return // nobody has been here
	}
	hale, iyer, nakamura, okafor, costa := w.person("j.hale"), w.person("s.iyer"), w.person("t.nakamura"), w.person("m.okafor"), w.person("l.costa")
	value, err := json.Marshal(core.OrganisationAppearance{Name: "Oriel", Colour: "#a3161c", UpdatedAt: at(2026, 12, 1, 9, 0), UpdatedBy: okafor})
	if err != nil {
		panic(err)
	}
	w.desk.settings["appearance.organisation"] = core.Setting{Key: "appearance.organisation", Value: value, UpdatedAt: at(2026, 12, 1, 9, 0), UpdatedBy: okafor}
	if w.opts.Size != Usual && w.opts.Size != Large {
		return
	}

	w.addAttackChanges()
	members := map[string][]string{"Payments": {"t.nakamura"}, "Platform": {"j.hale", "s.iyer"}, "Web": {"s.iyer"}, "Data": {"r.lindqvist"}, "Workplace": {"d.park"}, "Containers": {"j.hale"}, "Stores": {"a.moreau"}}
	teams := map[string]string{}
	for _, m := range w.machines {
		if m.Owner == "" || teams[m.Owner] != "" {
			continue
		}
		x := core.Team{ID: ID("team", m.Owner), Name: m.Owner, Handle: core.TeamHandle(m.Owner), Owners: []string{m.Owner}, CreatedAt: at(2026, 10, 5, 9, 0), Members: []core.PersonRef{}}
		if x.Name == "Payments" && len(w.destinations) > 0 {
			x.Destination = w.destinations[0].ID
		}
		for _, name := range members[m.Owner] {
			if u, err := w.user(name); err == nil {
				x.Members = append(x.Members, u.Ref())
			}
		}
		teams[m.Owner], w.desk.teams = x.ID, append(w.desk.teams, x)
	}

	// The clock stands still while a task is made.
	clock := Now
	ctx := With(context.Background(), w)
	var all core.Services
	s := services{usual: w}
	all = others(s)
	desks(s, &all, func() time.Time { return clock })
	as := func(a core.Actor, role core.Role) core.Principal {
		return core.Principal{Kind: core.KindUser, ID: a.ID, UserID: a.ID, Name: a.Name, DisplayName: a.DisplayName, Roles: core.Roles{role}}
	}
	w.desk.building = true
	defer func() { w.desk.building = false }()
	must := func(err error) {
		if err != nil {
			panic("the sample of tasks: " + err.Error()) // a mistake in this file
		}
	}
	make := func(when time.Time, by core.Actor, q core.FindingFilter, in core.NewTasks) string {
		clock = when
		q.States = []core.FindingState{core.FindingOpen}
		in.Selection = core.FindingSelection{Filter: &q}
		if list, err := w.some(q, "", core.Ascending); err != nil || len(list) == 0 {
			return "" // the smaller estate has no such finding
		}
		made, err := all.Tasks.Create(ctx, as(by, core.RoleOperator), in)
		if err != nil || len(made) == 0 {
			return "" // everything is in a task already
		}
		return made[0].ID
	}
	change := func(id string, when time.Time, by core.Actor, c core.TaskChange) {
		if clock = when; id != "" {
			_, err := all.Tasks.Change(ctx, as(by, core.RoleOperator), id, c)
			must(err)
		}
	}
	say := func(on core.On, when time.Time, by core.Actor, text string) {
		if clock = when; on.ID != "" {
			_, err := all.Comments.Add(ctx, as(by, core.RoleOperator), on, text)
			must(err)
		}
	}
	key := func(system, pkg string) string {
		for _, f := range w.findings {
			if f.State == core.FindingOpen && f.machine.OS == system && f.Fix.Package == pkg {
				return f.Fix.Key()
			}
		}
		return "none"
	}
	fix := func(system, pkg string) core.FindingFilter { return core.FindingFilter{FixKey: key(system, pkg)} }
	state := func(s core.TaskState) *core.TaskState { return &s }
	person := func(a core.Actor) core.AssigneeInput { return core.AssigneeInput{UserID: a.ID} }
	team := func(name string) core.AssigneeInput { return core.AssigneeInput{TeamID: teams[name]} }

	make(at(2026, 12, 12, 9, 10), hale, fix("RHEL 7.9", "sudo"), core.NewTasks{})
	loader := make(at(2026, 12, 23, 9, 30), hale, fix("Debian 12", "glibc"), core.NewTasks{Assignee: person(nakamura)})
	change(loader, at(2026, 12, 24, 10, 5), nakamura, core.TaskChange{State: state(core.TaskInProgress)})
	say(core.On{Kind: core.OnTask, ID: loader}, at(2026, 12, 24, 10, 7), nakamura, "The window for the payments machines is Sunday, 20:00 to 22:00. @j.hale can somebody from Platform be there for the restart?")
	say(core.On{Kind: core.OnTask, ID: loader}, at(2026, 12, 24, 13, 41), hale, "Yes, I am. The second node takes over first.")
	make(at(2026, 12, 20, 11, 0), hale, fix("RHEL 9.4", "glibc"), core.NewTasks{Assignee: team("Data")})
	ssh := fix("Debian 12", "openssh")
	ssh.Owners = []string{"Platform"}
	platform := make(at(2026, 12, 18, 8, 45), hale, ssh, core.NewTasks{Assignee: person(hale)})
	change(platform, at(2026, 12, 21, 7, 30), hale, core.TaskChange{State: state(core.TaskInProgress)})
	ssh.Owners = []string{"Workplace"}
	make(at(2026, 12, 18, 8, 46), hale, ssh, core.NewTasks{Assignee: team("Workplace")})
	nginx := make(at(2026, 12, 14, 14, 0), iyer, fix("Debian 11", "nginx"), core.NewTasks{Assignee: person(iyer)})
	change(nginx, at(2026, 12, 22, 9, 0), iyer, core.TaskChange{State: state(core.TaskInProgress)})
	change(nginx, at(2026, 12, 25, 6, 5), iyer, core.TaskChange{State: state(core.TaskWaiting)})
	back := make(at(2026, 12, 16, 10, 0), hale, fix("Ubuntu 22.04", "openssh"), core.NewTasks{Assignee: person(iyer)})
	change(back, at(2026, 12, 24, 15, 20), iyer, core.TaskChange{State: state(core.TaskWaiting)})
	w.notFixed(back)
	make(at(2026, 12, 22, 16, 30), hale, core.FindingFilter{DetectionID: "CVE-2024-6387", Owners: []string{"Payments"}, Verdicts: []model.Verdict{model.VerdictExposed}}, core.NewTasks{Setting: true, Assignee: team("Payments")})
	unwanted := make(at(2026, 12, 9, 12, 0), iyer, fix("Ubuntu 20.04", "nginx"), core.NewTasks{})
	change(unwanted, at(2026, 12, 17, 9, 0), okafor, core.TaskChange{State: state(core.TaskCancelled), Reason: "Both machines are replaced in January."})
	w.addDone()

	// A question of the manager, one that was answered, and what people watch.
	ask := func(when time.Time, in core.NewRequest) string {
		clock = when
		x, err := all.Requests.Ask(ctx, as(costa, core.RoleViewer), in)
		must(err)
		return x.ID
	}
	ask(at(2026, 12, 24, 16, 10), core.NewRequest{Kind: core.RequestDate, TeamID: teams["Data"], Text: "When does the update for glibc come? I need a day for the meeting on Monday."})
	if nginx != "" {
		id := ask(at(2026, 12, 21, 10, 0), core.NewRequest{Kind: core.RequestDate, TaskID: nginx, TeamID: teams["Platform"]})
		clock = at(2026, 12, 21, 11, 15)
		_, err := all.Requests.Answer(ctx, as(iyer, core.RoleOperator), id, core.RequestAnswer{Date: at(2026, 12, 25, 0, 0), Text: "On the 25th, in the morning."})
		must(err)
	}
	ask(at(2026, 12, 23, 9, 0), core.NewRequest{Kind: core.RequestOwner, Text: "Who has the old ERP machines?"})
	watch := func(by core.Actor, on core.On) {
		clock = at(2026, 12, 20, 9, 0)
		must(all.Inbox.Watch(ctx, as(by, core.RoleViewer), on, true))
	}
	watch(hale, core.On{Kind: core.OnCVE, ID: "CVE-2023-4911"})
	watch(hale, core.On{Kind: core.OnMachine, ID: w.byName(LongName).ID})
	watch(costa, core.On{Kind: core.OnCVE, ID: "CVE-2023-4911"})
	loop := core.On{Kind: core.OnFinding, ID: ID("finding", "CVE-2023-4911/"+LongName)}
	if w.findingAt[loop.ID] != nil {
		say(loop, at(2026, 12, 23, 9, 41), hale, "The loader flaw needs a user on the machine. The batch jobs of payments run as one.")
		say(loop, at(2026, 12, 23, 10, 2), nakamura, "The mitigation is no option for us, the vendor refuses support with it.")
	}

	link := func(kind core.LinkTarget, target string, what core.LinkKind, title, url, day, from string, label core.Handling, text string) {
		written, _ := time.Parse(time.DateOnly, day)
		x := core.OwnReport{ID: ID("link", title), TargetKind: kind, Target: target, Kind: what, Title: title, URL: url, Day: written, Owner: from, Handling: label, Summary: text, CreatedBy: okafor, CreatedAt: written.Add(33 * time.Hour)}
		if written.Before(at(2026, 6, 1, 0, 0)) {
			x.ReviewBy = written.AddDate(0, 6, 0)
			x.Old = true
		}
		w.desk.links = append(w.desk.links, x)
	}
	link(core.LinkProduct, "openssh", core.LinkPlaybook, "How we restart sshd without losing sessions", "https://wiki.example/ops/sshd-restart", "2026-02-11", "Platform", core.TLPGreen, "")
	link(core.LinkTag, "payments", core.LinkHunt, "Hunt on the payments machines, autumn", "https://intel.example/hunts/2026-31", "2026-10-28", "Threat intelligence", core.TLPAmberStrict, "No sign of a break-in. The logs reach back to 2 September.")
	link(core.LinkCVE, "CVE-2024-6387", core.LinkAdvisory, "Advisory to our customers about sshd", "https://www.example/advisories/2024-07", "2024-07-03", "Security", core.TLPClear, "")
	link(core.LinkCVE, "CVE-2023-4911", core.LinkReport, "Loader review, payments cluster", "https://intel.example/reports/2026-118", "2026-12-03", "Threat intelligence", core.TLPAmber, "Seen in two intrusions at companies like ours. The first step was a stolen account each time.")
	if w.opts.Hostile {
		return
	}
	w.stableIDs()
}

// notFixed sends a task back, as the scan of last night did.
func (w *World) notFixed(id string) {
	for _, x := range w.desk.tasks {
		if x.ID != id || id == "" {
			continue
		}
		scan := ID("scan", "nightly 25")
		x.Column, x.StateAt, x.NotFixedAt = core.TaskToDo, lastNight, lastNight
		m := w.machineAt[x.machines[0]].Ref()
		x.events = append(x.events, core.TaskEvent{TaskID: id, At: lastNight, Kind: core.TaskNotFixed, ScanID: scan, From: string(core.TaskWaiting), To: string(core.TaskToDo), Machine: &m, N: len(x.machines)})
		if u := x.Assignee.User; u != nil {
			w.desk.inbox = append([]core.InboxItem{{ID: core.NewID(), At: lastNight, Kind: core.InboxNotFixed, On: core.On{Kind: core.OnTask, ID: id}, N: len(x.machines), ScanID: scan, UserID: u.ID}}, w.desk.inbox...)
		}
	}
}

// addDone adds tasks that scans have ended in the last days: one for each
// update that was closed then.
func (w *World) addDone() {
	byFix := map[string]*deskTask{}
	hale := w.person("j.hale")
	for _, f := range w.findings {
		if f.State != core.FindingResolved || f.Resolution != core.ResolvedFixedVersion || f.ClosedAt.Before(Now.AddDate(0, 0, -core.TaskEndedDays)) || f.Fix.Kind != core.FixUpdate {
			continue
		}
		x := byFix[f.Fix.Key()]
		if x == nil {
			if len(byFix) == 4 {
				continue
			}
			made := f.ClosedAt.AddDate(0, 0, -4)
			x = &deskTask{Task: core.Task{ID: ID("task", "done "+f.Fix.Key()), Kind: core.TaskUpdate, Fix: f.Fix, FixKey: f.Fix.Key(), Package: f.Fix.Package, System: f.machine.OS, Version: f.FixedVersion,
				State: core.TaskWaiting, Column: core.TaskWaiting, StateAt: made.AddDate(0, 0, 3), ReportedAt: made.AddDate(0, 0, 3), ReportedBy: hale, CreatedBy: hale, CreatedAt: made}, proven: map[string]proof{}}
			x.events = []core.TaskEvent{{TaskID: x.ID, At: made, Kind: core.TaskCreated, By: hale}, {TaskID: x.ID, At: x.StateAt, Kind: core.TaskMoved, By: hale, From: string(core.TaskToDo), To: string(core.TaskWaiting)}}
			byFix[f.Fix.Key()], w.desk.tasks = x, append(w.desk.tasks, x)
		}
		if !slices.Contains(x.machines, f.machine.ID) {
			x.machines = append(x.machines, f.machine.ID)
			x.proven[f.machine.ID] = proof{f.ClosedAt, f.LastScanID}
		}
	}
	for _, x := range byFix {
		refs := []core.MachineRef{}
		for _, id := range x.machines {
			refs = append(refs, w.machineAt[id].Ref())
		}
		x.Title = core.TaskTitle(x.Kind, x.Package, "", refs)
	}
	w.tasksNow(func(x *deskTask) bool { return x.EndedAt.IsZero() })
}

// stableIDs gives tasks and comments ids that a test can write down:
// ID("task", title) and ID("comment", text).
func (w *World) stableIDs() {
	names := map[string]string{}
	for _, x := range w.desk.tasks {
		if !strings.HasPrefix(x.ID, ID("task", "done "+x.FixKey)) {
			names[x.ID] = ID("task", x.Title)
			if slices.ContainsFunc(w.desk.tasks, func(o *deskTask) bool { return o.ID == names[x.ID] }) {
				names[x.ID] = ID("task", x.Title+" "+x.System)
			}
			x.ID = names[x.ID]
		}
		for i := range x.events {
			x.events[i].TaskID = x.ID
		}
	}
	for i := range w.desk.comments {
		c := &w.desk.comments[i]
		names[c.ID] = ID("comment", c.Text)
		c.ID = names[c.ID]
	}
	named := func(id *string) {
		if n := names[*id]; n != "" {
			*id = n
		}
	}
	for i := range w.desk.comments {
		named(&w.desk.comments[i].On.ID)
	}
	for i := range w.desk.inbox {
		named(&w.desk.inbox[i].On.ID)
		named(&w.desk.inbox[i].CommentID)
	}
	for _, list := range w.desk.watches {
		for i := range list {
			named(&list[i].On.ID)
		}
	}
	for i := range w.desk.requests {
		named(&w.desk.requests[i].TaskID)
	}
}

// makeDeskHostile puts markup into what people have written. Machines, owners
// and packages have it already.
func (w *World) makeDeskHostile() {
	for i := range w.desk.teams {
		w.desk.teams[i].Name += Hostile
	}
	for _, x := range w.desk.tasks {
		x.Title += Hostile
		x.TicketURL = HostileLink
		if x.EndReason != "" {
			x.EndReason += Hostile
		}
		if x.Assignee.Team != nil {
			t := *x.Assignee.Team
			t.Name += Hostile
			x.Assignee.Team = &t
		}
	}
	for i := range w.desk.comments {
		w.desk.comments[i].Text += Hostile
	}
	for i := range w.desk.requests {
		w.desk.requests[i].Text += Hostile
		w.desk.requests[i].Answer += Hostile
	}
	for i := range w.desk.links {
		w.desk.links[i].Title += Hostile
		w.desk.links[i].Summary += Hostile
		w.desk.links[i].URL = HostileLink
	}
	look := w.desk.settings["appearance.organisation"]
	look.Value = []byte(strings.Replace(string(look.Value), "Oriel", "Oriel<b>&", 1))
	w.desk.settings[look.Key] = look
}
