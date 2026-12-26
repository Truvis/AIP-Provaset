package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The first part of a machine: what is open on it from the outside to the
// inside, what to do about it in one command, and how well it can be seen.

// machineOverview is the data of pages/machine.html.
type machineOverview struct {
	// Missing are the steps of a machine that nobody has looked into yet, About
	// what is known of it. Without them the page has all of the rest.
	Missing []machineStep
	About   []Pair

	Head   string // which packages are open to attack
	Layers []machineLayer
	// Banner is what the header of a web address says, nil for another machine.
	Banner []Pair

	Do      machineDo
	Updates []machineUpdateRow
	MoreUpd int
	Nights  *nights
	NightsH string
	Tasks   []Line
	TasksH  string
	Events  []Line
	Eye     *machineEye
}

// machineStep is one step on the way to the first scan.
type machineStep struct {
	Line
	Button *Button
}

// machineLayer is a part of the machine. Tone is that of the worst that is open
// in it: x, v1, u or nothing.
type machineLayer struct {
	Icon, Tone, Name, Sub string
	Tags                  []Chip
	End                   string
	Late                  bool
}

// machineDo says how much is open and what closes it.
type machineDo struct {
	Head    string
	N       int
	Say     string
	Bar     Stack
	Key     []TickKey
	Nothing string
	Command *Command
	Some    string // the command does not have all updates
	Note    string // what a person wrote about the machine
	Make    string
	All     string
}

// machineUpdateRow is an update that closes findings of the machine.
type machineUpdateRow struct {
	Name, Href, Sub string
	Version         Version
	Worst           string
	KEV             bool
	N               int
	Due             Due
}

// machineEye says how much of the machine can be seen.
type machineEye struct {
	Read, Of int
	Bar      Stack
	Lost     string // the first part that was not read
	Mono     bool
	Reason   string
	Text     string
	Command  *Command
}

const (
	overviewUpdates  = 6  // rows of the table
	overviewCommands = 6  // updates in the one command
	overviewTasks    = 3  // tasks
	overviewEvents   = 4  // events
	overviewPackages = 6  // names of packages in a layer
	overviewSettings = 6  // names of settings in a layer
	eventDays        = 92 // how far back the last events are looked for
)

func (s *Server) machineShow(w http.ResponseWriter, r *Request) error {
	page, err := s.machineHead(r, partOverview)
	if err != nil {
		return err
	}
	if page.Overview, err = s.machineOverview(r, page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine", core.Visible(page.Name, 100), page)
}

func (s *Server) machineOverview(r *Request, page *machinePage) (*machineOverview, error) {
	ctx, m := r.Context(), page.Machine
	out := &machineOverview{}
	if m.LastGoodScanAt.IsZero() {
		return out, s.machineMissing(ctx, r, page, out)
	}
	updates, err := s.updatesOf(ctx, r, page, 1)
	if err != nil {
		return nil, err
	}
	access, err := s.opts.Services.Machines.AccessResult(ctx, r.Principal, m.ID)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	for i, g := range updates {
		if i < overviewUpdates {
			out.Updates = append(out.Updates, newMachineUpdate(r.Now, g, m.Kind))
		}
	}
	out.MoreUpd = len(updates) - len(out.Updates)
	if m.Kind == core.AccessWeb {
		out.Banner = webBanner(access)
	} else {
		out.Head, out.Layers = machineLayers(page, updates, access)
	}
	out.Eye = newMachineEye(m, access)
	if out.Do, err = s.machineDo(ctx, r, page, updates); err != nil {
		return nil, err
	}
	scans, err := s.opts.Services.Scans.OfMachine(ctx, r.Principal, m.ID, core.Page{Limit: nightCount})
	if err != nil {
		return nil, err
	}
	if out.Nights = newNights(r.Now, scans.Items); out.Nights != nil {
		out.NightsH = nightsHead(out.Nights)
	}
	if err := s.machineTasks(ctx, r, page, out); err != nil {
		return nil, err
	}
	events, err := s.opts.Services.Activity.List(ctx, r.Principal, core.ActivityFilter{MachineID: m.ID, Days: eventDays}, core.Page{Limit: 2 * nightCount})
	if err != nil {
		return nil, err
	}
	lines := s.eventsHere(r, m, events.Items, scans.Items)
	for _, x := range lines[:min(len(lines), overviewEvents)] {
		out.Events = append(out.Events, Line{Icon: x.Icon, Tone: x.Tone, Text: x.Text, Sub: x.Sub, Href: x.Href, End: x.When})
	}
	return out, nil
}

// machineMissing are the steps to the first answer of a machine.
func (s *Server) machineMissing(ctx context.Context, r *Request, page *machinePage, out *machineOverview) error {
	m := page.Machine
	step := func(icon, tone, text, sub string) *machineStep {
		out.Missing = append(out.Missing, machineStep{Line: Line{Icon: icon, Tone: tone, Text: text, Sub: sub}})
		return &out.Missing[len(out.Missing)-1]
	}
	button := func(x *machineStep, text, href string) {
		if page.Operator {
			x.Button = &Button{Text: text, Href: href, Small: true}
		}
	}
	setup := "/machines/new?machine=" + m.ID
	step("check", "d", "Added", longDay(m.CreatedAt)+", by "+core.Visible(m.CreatedBy.Public(), 60))
	next := m.NextStep()
	if m.Kind == core.AccessSSH {
		switch {
		case next == core.StepCredential:
			button(step("key", "u", "It has no SSH key yet", "Choose one, and install its public half on the machine"), "Choose a key", setup)
			step("lock", "", "Then its host key", "A person compares it with the one that the machine prints")
		case m.HostKey == core.HostKeyChanged:
			button(step("lock", "u", "The host key changed", "The machine shows another identity than the one that was approved"), "Compare the two", machineHref(m.ID)+"/host-key")
		case m.HostKey == core.HostKeyRefused:
			button(step("lock", "u", "The host key was refused", "Nobody logs in before a key is approved"), "Look at it again", machineHref(m.ID)+"/host-key")
		case next == core.StepHostKey:
			button(step("lock", "u", "The host key waits for a person", "Print it on the machine and compare the two"), "Compare", setup)
		default:
			step("lock", "d", "Its host key is approved", "Provaset knows which machine it talks to")
		}
	}
	switch {
	case next == core.StepCheck:
		button(step("eye", "u", "The access was never checked", "One login shows what the account can read, and what not"), "Check the access", setup)
	case next == core.StepScan && (page.Trouble == core.TroubleNeverScanned || page.Trouble == core.TroubleNone):
		step("eye", "d", "The access is checked", "What the account can read stands under Access")
	case next == core.StepScan:
		issue, _ := issueOf(m)
		button(step("eye", "u", core.TroubleLabel(page.Trouble), whatHappened(r.Now, issue)), "Repair the access", machineHref(m.ID)+"/access")
	default:
		step("eye", "", "Then the access check", "What the account can read, and what not")
	}
	plan, err := s.scheduleOf(ctx, r, page)
	if err != nil {
		return err
	}
	last := "Then the first scan"
	if next == core.StepScan && page.Working == nil {
		last = "The first scan is next"
	} else if page.Working != nil && page.Working.Running {
		last = "The first scan"
	}
	sub := "In no schedule. Somebody has to start it"
	if !plan.None {
		sub = plan.Text + " takes it from then on"
	}
	step("scans", "", last, sub)
	out.About = append(s.wayOf(page), plan)
	return nil
}

// wayOf are the facts about the way to a machine.
func (s *Server) wayOf(page *machinePage) []Pair {
	m := page.Machine
	addr := Pair{Name: "Address", Text: core.Visible(m.Address(), 200), Mono: true}
	if m.Kind != core.AccessSSH {
		return []Pair{addr, {Name: "Reached by", Text: kindLabel(m)}}
	}
	if !strings.Contains(strings.TrimPrefix(m.Address(), "["), ":") {
		addr.Text += ":22"
	}
	key := s.keyPair(page)
	key.Name = "SSH key"
	return []Pair{key, {Name: "Account", Text: core.Visible(m.Account(), 60), Mono: true}, addr}
}

// scheduleOf is the schedule that scans the machine next.
func (s *Server) scheduleOf(ctx context.Context, r *Request, page *machinePage) (Pair, error) {
	next, err := s.opts.Services.Machines.NextScans(ctx, r.Principal, page.ID)
	if err != nil {
		return Pair{}, err
	}
	if len(next) == 0 {
		return Pair{Name: "Schedule", Text: "In none", None: true, Sub: "Somebody has to start its scans"}, nil
	}
	out := Pair{Name: "Schedule", Text: core.Visible(next[0].Name, 80), Sub: "Switched off"}
	if page.Operator {
		out.Href = "/schedules/" + next[0].ScheduleID
	}
	if at := next[0].NextRunAt; !at.IsZero() {
		out.Sub = "Next on " + day(r.Now, at) + ", " + at.UTC().Format("15:04") + " UTC"
	}
	return out, nil
}

// updatesOf are the findings of a machine by what ends them, the most urgent
// first, each with its first findings. The version and the date are those of
// this machine and not of all that need the same update.
func (s *Server) updatesOf(ctx context.Context, r *Request, page *machinePage, first int) ([]core.Group, error) {
	of := core.FindingFilter{States: listStates(), Machines: []string{page.ID}}
	groups, err := everything(ctx, func(ctx context.Context, at core.Page) (core.List[core.Group], error) {
		list, err := s.opts.Services.Groups.Findings(ctx, r.Principal, core.GroupQuery{Filter: of, By: core.ByFix, Open: []string{}}, at)
		return list.List, err
	}, core.MaxPageSize)
	if err != nil {
		return nil, err
	}
	own, err := everything(ctx, func(ctx context.Context, at core.Page) (core.List[core.FixGroup], error) {
		return s.opts.Services.Findings.Fixes(ctx, r.Principal, of, at)
	}, core.MaxPageSize)
	if err != nil {
		return nil, err
	}
	for i := range groups {
		if j := slices.IndexFunc(own, func(f core.FixGroup) bool { return f.Key == groups[i].Key }); j >= 0 {
			groups[i].Fix = &own[j]
		}
	}
	if first == 0 {
		return groups, nil
	}
	// The groups that are shown bring their first findings along.
	var open []string
	for _, g := range groups[:min(len(groups), machineGroups)] {
		open = append(open, g.Key)
	}
	if len(open) == 0 {
		return groups, nil
	}
	shown := of
	shown.Fixes = open
	list, err := s.opts.Services.Groups.Findings(ctx, r.Principal, core.GroupQuery{Filter: shown, By: core.ByFix, Open: open, First: first}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	for i := range groups {
		if j := slices.IndexFunc(list.Items, func(g core.Group) bool { return g.Key == groups[i].Key }); j >= 0 {
			groups[i].First = list.Items[j].First
		}
	}
	return groups, nil
}

// closes reports whether an update ends the findings of a group.
func closes(g core.Group) bool { return g.Fix != nil && g.Fix.Kind == core.FixUpdate }

// worstOfGroup is the most urgent verdict of a group.
func worstOfGroup(n core.GroupNumbers) string {
	for _, v := range core.ShownVerdicts() {
		if n.Verdicts[v] > 0 {
			return string(v)
		}
	}
	if n.FalseAlarms > 0 && n.Accepted == 0 {
		return "false_alarm"
	}
	return "accepted"
}

func newMachineUpdate(now time.Time, g core.Group, kind core.AccessKind) machineUpdateRow {
	out := machineUpdateRow{N: g.Findings + g.Accepted, Worst: worstOfGroup(g.GroupNumbers), KEV: g.Used > 0}
	if g.Fix != nil {
		out.Name, out.Due = core.Visible(g.Fix.Package, 80), dueAt(now, g.Fix.DueAt, false)
		out.KEV = out.KEV || g.Fix.KEV
	}
	if out.Name == "" && len(g.First) > 0 {
		out.Name = core.Visible(cmp.Or(g.First[0].Fix.Package, g.First[0].Package), 80)
	}
	if closes(g) && out.Name != "" {
		out.Href, out.Version = "/fixes/"+g.Key, Version{Same: core.Visible(g.Fix.FixedVersion, 120)}
		return out
	}
	out.Sub = "has no update"
	switch {
	case kind == core.AccessWeb:
		out.Sub = "only the banner was read"
	case g.Fix != nil && g.Fix.Kind != core.FixNone && g.Fix.Kind != "":
		out.Sub = lowerFirst(core.FixKindLabel(g.Fix.Kind))
		if g.Fix.Kind == core.FixUnknown {
			out.Sub = "no fixed version known"
		}
	}
	if out.Name == "" {
		out.Name, out.Sub = sentence(out.Sub), ""
	}
	return out
}

// machineLayers are the parts of the machine that are known by name, and the
// sentence above them. The ports and the services are not among them: no
// service says yet which of them belong to a finding (design/PAGES.md 10).
func machineLayers(page *machinePage, updates []core.Group, access core.AccessResult) (head string, out []machineLayer) {
	m := page.Machine
	lost := 0
	set := machineLayer{Icon: "settings", Name: "Is set"}
	more := 0
	for _, x := range access.Sources {
		if !x.Read {
			lost++
		}
		if _, file := settingsFile(x.Fact); !file && !slices.Contains([]string{"sshd", "nginx", "httpd", "php", "sysctl"}, x.Fact) {
			continue
		}
		name := strings.TrimSuffix(sourceShort(x.Fact), " settings")
		tag := Chip{Text: name + ", " + count(x.N, "setting", "settings")}
		if !x.Read {
			tag = Chip{Text: name, Kind: "u"}
		}
		if len(set.Tags) == overviewSettings {
			more++
			continue
		}
		set.Tags = append(set.Tags, tag)
	}
	if more > 0 {
		set.Tags = append(set.Tags, Chip{Text: num(more) + " more"})
	}
	if n := len(access.Sources); n > 0 {
		set.Sub, set.End = num(n-lost)+" of "+num(n)+" parts read", "All read"
		if lost > 0 {
			set.Tone, set.End, set.Late = "u", num(lost)+" not read", true
		}
		out = append(out, set)
	}

	tones := map[string]string{string(model.VerdictExposed): "x", string(core.ExposedByVersion): "v1", string(model.VerdictAffectedExposureUnknown): "u", string(model.VerdictVersionUnknown): "u", string(model.VerdictPotential): "u"}
	has := machineLayer{Icon: "box", Name: "Has installed"}
	for _, x := range access.Sources {
		if x.Fact == "pkg" && x.Read {
			has.Sub = count(x.N, "package", "packages")
		}
	}
	seen, exposed := map[string]string{}, []string{}
	var names []string
	for _, g := range updates {
		if g.Fix == nil || g.Fix.Package == "" || g.Findings == 0 {
			continue
		}
		name := core.Visible(g.Fix.Package, 60)
		tone, known := seen[name]
		if !known {
			names = append(names, name)
		}
		if worse := tones[worstOfGroup(g.GroupNumbers)]; !known || rankOfTone(worse) < rankOfTone(tone) {
			seen[name] = worse
		}
		if g.Exposed > 0 && !slices.Contains(exposed, name) {
			exposed = append(exposed, name)
		}
	}
	slices.SortStableFunc(names, func(a, b string) int { return rankOfTone(seen[a]) - rankOfTone(seen[b]) })
	for i, name := range names {
		if i == overviewPackages {
			has.Tags = append(has.Tags, Chip{Text: num(len(names)-i) + " more with findings"})
			break
		}
		has.Tags = append(has.Tags, Chip{Text: name, Kind: seen[name]})
		if i == 0 {
			has.Tone = seen[name]
		}
	}
	if has.End = "Nothing open"; page.Numbers.Findings > 0 {
		has.End = count(page.Numbers.Findings, "finding", "findings")
	}
	out = append(out, has)

	system := machineLayer{Icon: "machines", Name: "System", Tags: []Chip{{Text: cmp.Or(core.Visible(m.OS, 80), "Not known")}}, End: "Gets fixes"}
	switch {
	case m.EndOfSupport != "":
		system.Tone, system.End, system.Late = "u", "No fixes for everybody", true
		system.Sub = "public support ended on " + m.EndOfSupport
		if t, err := time.Parse(time.DateOnly, m.EndOfSupport); err == nil {
			system.Sub = "public support ended in " + t.Format("January 2006")
		}
	case m.VersionState == core.VersionNone:
		system.Tone, system.End, system.Late, system.Sub = "u", "Not compared", true, "no version data for it"
	case m.VersionState == core.VersionUnread:
		system.Tone, system.End, system.Late, system.Sub = "u", "Not compared", true, "the packages or the release could not be read"
	case m.VersionState == core.VersionUndecided:
		system.Tone, system.End, system.Late, system.Sub = "u", "Not decided", true, "the server shows no version"
	case m.VersionState == "":
		system.End = ""
	}
	if t, err := time.Parse(time.DateOnly, m.SupportEnds); err == nil && m.EndOfSupport == "" {
		left := days(page.Now, t)
		if left <= supportSoon {
			system.Tone, system.End, system.Late = "u", "Support ends in "+plural(max(left/30, 1), "a month", "%s months"), true
			if left < 45 {
				system.End = "Support ends in " + count(max(left, 0), "day", "days")
			}
		}
		system.Sub = strings.TrimPrefix(system.Sub+", supported until "+t.Format("January 2006"), ", ")
	}
	out = append(out, system)

	switch n := len(names); {
	case len(exposed) > 0:
		head = someNames(exposed, 3) + " " + plural(len(exposed), "is", "are") + " open to attack"
	case n > 0:
		head = plural(n, "1 package", "%s packages") + " with findings, nothing proven"
	case page.Numbers.Findings > 0:
		head = count(page.Numbers.Findings, "finding", "findings") + ", nothing proven"
	case excepted(page.Numbers) > 0:
		head = "Nothing open but what an exception covers"
	case m.VersionState == core.VersionUndecided || m.VersionState == core.VersionUnread:
		head = "Nothing could be compared"
	default:
		head = "Nothing open in what was read"
	}
	return head, out
}

func rankOfTone(tone string) int { return slices.Index([]string{"x", "v1", "u", ""}, tone) }

// machineDo is the panel with the one command.
func (s *Server) machineDo(ctx context.Context, r *Request, page *machinePage, updates []core.Group) (machineDo, error) {
	n, m := page.Numbers, page.Machine
	out := machineDo{Note: core.Visible(m.Notes, 600)}
	undecided := n.Verdicts[model.VerdictAffectedExposureUnknown] + n.Verdicts[model.VerdictVersionUnknown] + n.Verdicts[model.VerdictPotential]
	out.Bar = newStack("", "Findings", 0, Slice{Kind: "x", N: n.Exposed}, Slice{Kind: "v", N: n.ByVersion}, Slice{Kind: "u", N: undecided}, Slice{Kind: "s", N: n.Verdicts[model.VerdictAffectedNotExposed]})
	for _, k := range []TickKey{{Class: "x", Text: "Exposed", N: n.Exposed}, {Class: "v", Text: "By version", N: n.ByVersion}, {Class: "u", Text: "Not decided", N: undecided}, {Class: "s", Text: "Not exposed", N: n.Verdicts[model.VerdictAffectedNotExposed]}} {
		if k.Counted = true; k.N > 0 {
			out.Key = append(out.Key, k)
		}
	}
	closed := 0
	var real []core.Group
	for _, g := range updates {
		if closes(g) && g.Findings > 0 {
			real, closed = append(real, g), closed+g.Findings
		}
	}
	switch {
	case n.Findings == 0:
		out.Head = "Nothing open in what was read"
		out.Nothing = "The last scan found no flaw that the detection content knows. A flaw that has no detection is not found."
		if m.VersionState == core.VersionUndecided || m.VersionState == core.VersionUnread {
			out.Head, out.Nothing = "Nothing could be compared", "An empty list says nothing about this machine."
		}
		if k := excepted(n); k > 0 {
			out.Head = "Nothing open but what an exception covers"
			out.Nothing = plural(k, "1 finding is open, and an exception covers it.", "%s findings are open, and exceptions cover all of them.")
		}
	case len(real) == 0:
		out.Head = "Nothing to install"
	default:
		what := num(closed) + " of " + num(n.Findings) + " findings"
		if closed == n.Findings {
			what = plural(n.Findings, "it", "all %s findings")
		}
		out.Head = plural(len(real), "1 update closes ", "%s updates close ") + what
	}
	if n.Findings > 0 {
		if out.N, out.Say = n.Exposed, "exposed"; n.Exposed == 0 {
			out.N, out.Say = n.Findings, "open, nothing proven"
		}
		if n.Used > 0 {
			out.Say += ", " + num(n.Used) + " with a flaw that attackers use"
		}
		if k := excepted(n); k > 0 {
			out.Nothing = plural(k, "1 more is under an exception.", "%s more are under exceptions.")
		}
	}
	if len(real) == 0 || m.Kind == core.AccessWeb {
		return out, nil
	}
	out.All = address(machineHref(m.ID)+"/findings", queryOf(page.Query)) + "#commands"
	if page.Operator && s.mayOpen(r.Principal, "/tasks/new") {
		out.Make = address("/tasks/new", url.Values{"machine": {m.ID}})
	}
	var packages []string
	var fix core.Fix
	with, kernel := 0, false
	for _, g := range real[:min(len(real), overviewCommands)] {
		names, err := s.installedFor(ctx, r, g)
		if err != nil {
			return out, err
		}
		if len(names) == 0 {
			continue
		}
		if names = core.ToUpgrade(g.Fix.Fix, names); len(names) == 0 {
			kernel = true
			continue
		}
		with, fix = with+1, g.Fix.Fix
		for _, p := range names {
			if !slices.Contains(packages, p) {
				packages = append(packages, p)
			}
		}
	}
	if c := core.UpdateCommand(fix.Ecosystem, fix.Distro, fix.Release, packages); c != "" {
		x := newCommand(c)
		if out.Command = &x; with < len(real) {
			out.Some = plural(with, "The command has the most urgent update.", "The command has the %s most urgent updates.") + " All of them stand under Findings."
		}
		if kernel {
			out.Some = strings.TrimSpace(out.Some + " A kernel needs a command of its own, which stands there too.")
		}
	}
	return out, nil
}

// installedFor are the binary packages of an update on the machine, for the
// command that installs it. None means that nobody knows them.
func (s *Server) installedFor(ctx context.Context, r *Request, g core.Group) ([]string, error) {
	if len(g.First) == 0 {
		return nil, nil
	}
	d, err := s.opts.Services.Findings.Get(ctx, r.Principal, g.First[0].ID)
	if errors.Is(err, core.ErrNotFound) {
		return nil, nil // it is gone since the list was read
	}
	return d.Installed, err
}

// machineTasks are the open tasks that have the machine in them.
func (s *Server) machineTasks(ctx context.Context, r *Request, page *machinePage, out *machineOverview) error {
	list, err := s.opts.Services.Tasks.List(ctx, r.Principal, core.TaskFilter{MachineID: page.ID, States: []core.TaskState{core.TaskToDo, core.TaskInProgress, core.TaskWaiting}}, core.SortTaskUrgency, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	out.TasksH = "No task for this machine"
	if n := len(list.Items); n > 0 {
		out.TasksH = count(n, "task", "tasks") + " for this machine"
	}
	for i, t := range list.Items {
		if i == overviewTasks {
			break
		}
		who := core.Visible(t.Assignee.Label(), 80)
		out.Tasks = append(out.Tasks, Line{Icon: "work", Text: strings.TrimSuffix(core.Visible(t.Title, 200), " on "+core.Visible(page.Name, 200)), Href: "/tasks/" + t.ID, Sub: core.TaskStateLabel(t.State) + ", " + cmp.Or(who, "nobody yet"), End: num(t.Proven) + " of " + num(t.Machines)})
	}
	return nil
}

// eventsHere are events on the page of the machine that they happened on. A scan
// of many machines says what it did here, and scans without a change that follow
// each other are one line. scans are the last ones of the machine: an older scan
// says what it did as a whole.
func (s *Server) eventsHere(r *Request, m core.Machine, list []core.ActivityEntry, scans []core.MachineScan) []activityLine {
	var out []activityLine
	told := map[string]bool{} // scans that have a line of their own
	for _, e := range list {
		told[e.ScanID] = told[e.ScanID] || e.Kind == core.ActivityScan
	}
	same, newest := 0, time.Time{} // scans that are in the last line, and the time of the first of them
	for _, e := range list {
		e.Title = strings.ReplaceAll(e.Title, " on "+core.Visible(m.Name, core.MaxMachineName), "")
		x := s.activityLineOf(r.Principal, e, sentence(moment(r.Now, e.At)))
		i := slices.IndexFunc(scans, func(y core.MachineScan) bool { return y.Scan.ID == e.ScanID })
		if e.Kind == core.ActivityAccess && e.ScanID != "" { // what several machines have in common
			if i >= 0 && told[e.ScanID] && (scans[i].Target.State == core.TargetFailed || len(scans[i].Target.Lost) > 0) {
				continue // the line of the scan says it
			}
			if _, what, ok := strings.Cut(x.Text, " read less well: "); ok {
				x.Text = "Read less well: " + what
			} else if _, what, ok := strings.Cut(x.Text, ": "); ok {
				x.Text = sentence(what)
			}
		}
		if e.Kind != core.ActivityScan || i < 0 {
			out, same = append(out, x), 0
			continue
		}
		quiet := scanHere(&x, scans[i])
		if quiet && same > 0 {
			same++
			last := &out[len(out)-1]
			last.Text, last.Href = "Checked "+num(same)+" times, no change", machineHref(m.ID)+"/scans"
			last.Sub = "Since " + strings.Replace(moment(r.Now, e.At), "today, ", "", 1) + " UTC"
			if days(e.At, newest) > 0 {
				last.Sub = "From " + day(r.Now, e.At) + " to " + day(r.Now, newest)
			}
			continue
		}
		if same = 0; quiet {
			same, newest = 1, e.At
		}
		out = append(out, x)
	}
	return out
}

// scanHere writes what a scan did on one machine into its line. It reports
// whether nobody has to know more: the machine was read as before.
func scanHere(x *activityLine, y core.MachineScan) (quiet bool) {
	t := y.Target
	x.Icon, x.Tone, x.Chips = "scans", "", nil
	x.Sub = startedBy(y.Scan, y.Schedule)
	switch t.State {
	case core.TargetCompleted:
		if quiet = y.Changed == 0 && len(t.Lost) == 0; quiet {
			x.Text = "Checked, no change"
			return true
		}
		x.Text = "Checked"
		for _, part := range []struct {
			n    int
			what string
		}{{t.Opened, " opened"}, {t.Closed, " closed"}, {max(y.Changed-t.Opened-t.Closed, 0), " changed"}} {
			switch {
			case part.n == 0:
			case x.Text == "Checked":
				x.Text += ", " + count(part.n, "finding", "findings") + part.what
			default:
				x.Text += ", " + num(part.n) + part.what
			}
		}
		if n := len(t.Lost); n > 0 {
			x.Icon, x.Tone = "no-read", "u"
			x.Sub += ", " + count(n, "part", "parts") + " no longer readable"
		}
	case core.TargetFailed:
		x.Icon, x.Tone, x.Text = "no-read", "u", "Not checked: "+strings.ToLower(core.ErrorKindLabel(cmp.Or(t.ErrorKind, core.ErrorOther)))
		x.Sub += ". Its findings stay as they were"
	default:
		x.Icon, x.Tone, x.Text = "alert", "u", "Not checked: "+map[core.TargetState]string{core.TargetCancelled: "the scan was cancelled", core.TargetInterrupted: "the console stopped", core.TargetSkipped: "the time of the schedule was over"}[t.State]
	}
	return false
}

// newMachineEye says how much could be read, and how to read the first part that
// could not be.
func newMachineEye(m core.Machine, access core.AccessResult) *machineEye {
	if len(access.Sources) == 0 {
		return nil
	}
	out := &machineEye{Of: len(access.Sources)}
	for _, x := range access.Sources {
		if x.Read {
			out.Read++
			continue
		}
		if out.Lost == "" {
			out.Lost, out.Mono = sourceName(x.Fact), false
			if from, mono := sourceFrom(x.Fact, ecosystemOf(m.OS)); mono {
				out.Lost, out.Mono = from, true
			}
			if out.Reason = "could not be read"; strings.Contains(x.Reason, "permission denied") {
				out.Reason = "permission denied"
			}
			if n := len(x.Detections); n > 0 {
				out.Text = plural(n, "One detection asks", "%s detections ask") + " for it, and their answer stays open."
				if n == 1 {
					out.Text = "One detection asks for it, and its answer stays open."
				}
			}
			if list, _ := openAgain(m.Account(), x.Fact); len(list) > 0 && m.Kind == core.AccessSSH {
				out.Command = &list[0]
			}
		}
	}
	switch {
	case m.Kind == core.AccessWeb:
		out.Text = "One header of the web server. Which package is installed cannot be seen from outside."
	case out.Lost == "":
		out.Text = "Everything that the detections ask for. Containers and programs built by hand are not looked at."
	}
	out.Bar = newStack("", "Parts", 0, Slice{"d", out.Read, "Read"}, Slice{"n", out.Of - out.Read, "Not read"})
	return out
}

// webBanner is what one request to a web server has told.
func webBanner(access core.AccessResult) []Pair {
	for _, x := range access.Sources {
		if x.Fact == "http" && x.Read {
			return []Pair{{Name: "Server", Text: cmp.Or(core.Visible(x.Value, 200), "It names none"), Mono: x.Value != ""}, {Name: "Read from", Text: "The header Server of one request"}}
		}
	}
	return []Pair{{Name: "Server", Text: "It names none", None: true}}
}

// nightsHead is the sentence above the marks of the last scans.
func nightsHead(n *nights) string {
	total, bad, less := len(n.Strip.Ticks), 0, 0
	for _, t := range n.Strip.Ticks {
		switch t.Class {
		case "no":
			bad++
		case "less":
			less++
		}
	}
	all := "the last " + num(total) + " scans"
	switch {
	case total == 1 && bad+less == 0:
		return "Its one scan read it"
	case total == 1:
		return "Its one scan could not read all of it"
	case bad+less == 0:
		return "Every one of " + all + " read it"
	case bad > 0 && less == 0:
		return num(bad) + " of " + all + " could not read it"
	}
	return num(bad+less) + " of " + all + " could not read all of it"
}

// supportSoon is how many days before the end of its support a release is shown in
// amber: half a year, to plan the way to the next one.
const supportSoon = 183
