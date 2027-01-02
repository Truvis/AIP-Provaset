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

// What is left of the pages of a machine before design A: the head above an old log, the
// access of one machine and the numbers beside old lists. Logs (/scans/{id}/machines/{n}/log)
// and "Login refused" (/settings/logins/refused/{id}) call it. It goes with them.

func (s *Server) chosenMachines(_ context.Context, _ *Request, form *Form) (core.MachineSelection, error) {
	return machinesOf(form.Values)
}

// export writes a list as a file in the format that the address names.
func (s *Server) export(w http.ResponseWriter, r *Request, what string, write func(opts core.ExportOptions, out *lazyFile) error) error {
	format := core.ExportFormat(cmp.Or(r.URL.Query().Get("format"), string(core.ExportCSV)))
	contentType := exportTypes[format]
	if contentType == "" {
		return core.Invalidf("format", "An export is csv, xlsx or json.")
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: contentType, name: "provaset-" + what + "-" + r.Now.UTC().Format(time.DateOnly) + "." + string(format)}
	if err := write(core.ExportOptions{Format: format}, out); err != nil {
		return err
	}
	out.start() // an export without a row is a file too
	return nil
}

func (s *Server) machineAccessShow(w http.ResponseWriter, r *Request) error {
	page, err := s.machineHead(r, partAccess)
	if err != nil {
		return err
	}
	if page.Access, err = s.machineAccess(r, page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-access", core.Visible(page.Name, 100)+", access", page)
}

// machineExport streams the machines that a filter leaves.
func (s *Server) machineExport(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	delete(q, "format")
	f, err := core.ParseMachineFilter(q, core.PageParameters()...)
	if err != nil {
		return err
	}
	return s.export(w, r, "machines", func(opts core.ExportOptions, out *lazyFile) error {
		_, err := s.opts.Services.Machines.Export(r.Context(), r.Principal, f, opts, out)
		return err
	})
}

// machineHeadOf is the head of a machine on a page whose address is that of
// something else, such as the log of a scan.
func (s *Server) machineHeadOf(r *Request, id string, list url.Values, part string) (*machinePage, error) {
	q, err := readMachineQuery(list)
	if err != nil {
		return nil, err
	}
	ctx, p, services, now := r.Context(), r.Principal, s.opts.Services, r.Now
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return nil, err
	}
	page := &machinePage{Machine: m, Now: now, Trouble: core.TroubleOf(m), Operator: p.Roles.Has(core.RoleOperator), Query: q.url.Encode(), who: p}
	page.Heading = newHost(m.Name, "")
	if m.Kind == core.AccessWeb && page.named() == "" {
		page.Heading = newHost(m.Address(), "")
	}
	n, err := services.Machines.Neighbours(ctx, p, id, q.filter, q.sort, q.order)
	if err != nil {
		return nil, err
	}
	page.Bar = Bar{Back: address("/machines", q.url), BackText: "Machines", Here: cmp.Or(core.Visible(m.Owner, 48), "No owner"), What: "machine"}
	if n.Position > 0 {
		page.Bar.Position = num(n.Position) + " of " + num(n.Total.N)
	}
	suffix := ""
	if part != partOverview && part != partSettings && part != partLog {
		suffix = "/" + part
	}
	at := func(id string) string {
		if id == "" {
			return ""
		}
		return address(machineHref(id)+suffix, q.url)
	}
	page.Bar.Previous, page.Bar.Next, page.Here = at(n.Previous), at(n.Next), at(id)
	if part == partSettings {
		page.Here = address(machineHref(id)+"/edit", q.url)
	}

	numbers, err := s.numbersOn(ctx, r, []core.Machine{m})
	if err != nil {
		return nil, err
	}
	page.Numbers = numbers[id]
	running, err := services.Scans.List(ctx, p, core.ScanFilter{MachineID: id, States: []core.ScanState{core.ScanQueued, core.ScanRunning}}, core.Page{Limit: 1})
	if err != nil {
		return nil, err
	}
	if len(running.Items) > 0 {
		page.Working = s.machineWorking(ctx, r, m, running.Items[0])
	}
	if page.Working == nil && live(r) {
		page.Working = &Working{ID: "state", Lead: "The check is done.", Text: "This page shows what was read."}
	}
	if page.Watched, err = services.Inbox.Watching(ctx, p, core.On{Kind: core.OnMachine, ID: id}); err != nil {
		return nil, err
	}
	page.CanLogin = page.Operator && m.Kind == core.AccessSSH && m.Enabled && len(running.Items) == 0 && m.HostKey == core.HostKeyApproved && m.CredentialID != ""
	// Nothing is wrong with the way in: a scan is what comes next.
	ready := page.Trouble == core.TroubleNone || page.Trouble == core.TroubleNeverScanned || page.Trouble == core.TroubleOutdated || page.Trouble == core.TroubleRepaired
	page.CanCheck = page.Operator && m.Enabled && len(running.Items) == 0 && ready
	if issue, ok := issueOf(m); ok && page.Operator && !ready && len(running.Items) == 0 {
		page.Next = Segment{Text: core.NextStepLabel(issue.Trouble), Href: nextStepHref(issue)}
		switch issue.Trouble {
		case core.TroubleKeyWaits, core.TroubleNotSetUp:
			page.Next = Segment{Text: "Go on with the setup", Href: "/machines/new?machine=" + id}
			if !m.LastGoodScanAt.IsZero() {
				page.Next.Text = core.NextStepLabel(issue.Trouble)
			}
			if m.HostKey == core.HostKeyApproved && issue.Trouble == core.TroubleKeyWaits {
				page.Next = Segment{} // decided, so that a check of the access is what comes next
			}
		case core.TroubleKeyChanged:
		default:
			page.Next = Segment{Text: "Repair the access", Href: machineHref(id) + "/access"}
			if part == partAccess {
				page.Next = Segment{}
			}
		}
	}
	page.head()
	page.notes(len(running.Items) > 0)
	last, err := services.Scans.OfMachine(ctx, p, id, core.Page{Limit: 1})
	if err != nil {
		return nil, err
	}
	page.tabs(s, part, q, last.Items)
	return page, nil
}

// numbersOn are the numbers of the findings on some machines, by their id. One
// that is not in it has nothing open.
func (s *Server) numbersOn(ctx context.Context, r *Request, list []core.Machine) (map[string]core.GroupNumbers, error) {
	out := map[string]core.GroupNumbers{}
	for part := range slices.Chunk(list, core.MaxPageSize) {
		// What an exception covers is no open finding, and it is no empty list either.
		q := core.GroupQuery{By: core.ByMachine, Open: []string{}, Filter: core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}}}
		for _, m := range part {
			q.Filter.Machines = append(q.Filter.Machines, m.ID)
		}
		groups, err := s.opts.Services.Groups.Findings(ctx, r.Principal, q, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return nil, err
		}
		for _, g := range groups.Items {
			out[g.Key] = g.GroupNumbers
		}
	}
	return out, nil
}

// openOn reads what is open on some machines, by their id.
func (s *Server) openOn(ctx context.Context, r *Request, list []core.Machine) (map[string]core.MachineGroup, error) {
	out := map[string]core.MachineGroup{}
	ids := make([]string, 0, len(list))
	for _, m := range list {
		ids = append(ids, m.ID)
	}
	for part := range slices.Chunk(ids, core.MaxPageSize) {
		groups, err := s.opts.Services.Findings.ByMachine(ctx, r.Principal, core.FindingFilter{States: listStates(), Machines: part}, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return nil, err
		}
		for _, g := range groups.Items {
			out[g.Machine.ID] = g
		}
	}
	return out, nil
}

// boardClass is the letter of a state in the design. A machine on which nothing
// is open and that was checked in part has the ring of what is not known.
func boardClass(m core.BoardMark) string {
	if m.Before {
		return "nx"
	}
	return map[core.BoardState]string{core.BoardExposedUsed: "xa", core.BoardExposed: "x", core.BoardVersionUsed: "va", core.BoardVersion: "v", core.BoardUndecided: "u", core.BoardNotExposed: "s", core.BoardEnded: "v", core.BoardPaused: "n",
		core.BoardUncovered: "u", core.BoardNothing: "o", core.BoardNotChecked: "n"}[m.State]
}

// machineLayer is a part of the machine. Tone is that of the worst that is open
// in it: x, v1, u or nothing.
type machineLayer struct {
	Icon, Tone, Name, Sub string
	Tags                  []Chip
	End                   string
	Late                  bool
}

// machinePage is what every part of a machine has: its head. Each part adds
// its own data.
type machinePage struct {
	core.Machine
	Now     time.Time
	Heading Host // the name in the title. That of a web address is the address, when it has no name of its own
	Bar     Bar
	// System stands in the head, Way says how a machine without SSH is reached.
	System, Way string
	Checked     string
	Late        bool // it has no good last scan
	Notes       []Note
	Tabs        Tabs
	Working     *Working
	Trouble     core.Trouble
	Next        Segment // the step that comes next for a machine in trouble
	Operator    bool
	CanCheck    bool
	CanLogin    bool // it is reached over SSH, and a check of the access makes sense
	Watched     bool
	Here        string // the page itself, for a form that comes back
	Numbers     core.GroupNumbers
	Query       string
	who         core.Principal

	Overview *machineOverview
	Access   *machineAccess
	Scans    *machineScans
	Settings *machineSettings
}

func newMachineRow(now time.Time, m core.Machine, g core.MachineGroup) machineRow {
	row := machineRow{Machine: m, Now: now, Host: newHost(m.Name, machineHref(m.ID)), System: systemOf(m), State: accessMark(m), LastGood: newLastGood(now, m), Open: openIn(g),
		OpenHref: "/findings?machine=" + m.ID, Exposed: g.Verdicts[model.VerdictExposed]}
	if row.Worst = string(worstOf(g)); !m.LastGoodScanAt.IsZero() {
		row.Gap = gapOf(m)
	}
	return row
}

// nothingFor says in a few words that nothing is open on a machine that was not
// compared in full.
func nothingFor(s core.VersionState) string {
	switch s {
	case core.VersionUndecided:
		return "nothing decided, the server shows no version"
	case core.VersionUnread:
		return "nothing compared, the packages could not be read"
	}
	return "nothing open in what could be compared"
}

func oneCount(list []core.MachineCount) core.MachineCount {
	if len(list) == 0 {
		return core.MachineCount{}
	}
	return list[0]
}

// openIn is how many findings of a group no exception covers. The lists show the
// others too, and nothing calls them open.
func openIn(g core.MachineGroup) int { return g.Findings - g.Accepted - g.FalseAlarms }

// The page of one machine has several parts, each with an address of its own.
const (
	partOverview = ""
	partAccess   = "access"
	partScans    = "history"
	partSettings = "edit"
	partLog      = "log" // it stands below a scan
)

func scanStart(x core.Scan) time.Time { return cmp.Or(x.StartedAt, x.CreatedAt) }

// startedBy names who or what started a scan.
func startedBy(x core.Scan, schedule string) string {
	switch {
	case schedule != "":
		return core.Visible(schedule, 80)
	case x.Trigger == core.TriggerSchedule:
		return "A schedule"
	case x.Trigger == core.TriggerAPI:
		return core.Visible(x.RequestedBy.Name, 60)
	}
	return core.Visible(x.RequestedBy.Public(), 60)
}

// stateBar is the bar of some machines by their worst state.
func stateBar(class string, n map[core.BoardState]int) Stack {
	return newStack(class, "Machines", 0, Slice{"x", n[core.BoardExposedUsed] + n[core.BoardExposed], ""}, Slice{"v", n[core.BoardVersionUsed] + n[core.BoardVersion], ""}, Slice{"v", n[core.BoardEnded], "Gets no fixes any more"}, Slice{"u", n[core.BoardUndecided], ""},
		Slice{"u", n[core.BoardUncovered], "Checked in part"}, Slice{"s", n[core.BoardNotExposed], ""}, Slice{"o", n[core.BoardNothing], ""}, Slice{"n", n[core.BoardNotChecked], ""}, Slice{"n", n[core.BoardPaused], "Paused"})
}

// stateKey is the key below it. before is how many of the machines that were not
// checked had something exposed at their last good scan.
func stateKey(n map[core.BoardState]int, before int) []TickKey {
	unread := TickKey{Class: "n", Text: "Not checked", N: n[core.BoardNotChecked], Href: "/access"}
	if before > 0 {
		unread.Text += ", " + num(before) + " exposed before"
	}
	var out []TickKey
	for _, k := range []TickKey{
		{Class: "xa", Text: "Exposed, used in attacks", N: n[core.BoardExposedUsed], Href: "/findings?group=machine&kev=true&verdict=exposed"},
		{Class: "x", Text: "Exposed", N: n[core.BoardExposed], Href: "/machines?checked=true&findings=exposed"},
		{Class: "va", Text: "Old version, attackers use the flaw", N: n[core.BoardVersionUsed], Href: "/findings?group=machine&kev=true&verdict=exposed_by_version"},
		{Class: "v", Text: "By version", N: n[core.BoardVersion], Href: "/machines?checked=true&findings=by_version"},
		{Class: "v", Text: "Gets no fixes any more", N: n[core.BoardEnded], Href: "/findings?group=machine&fix_kind=release"},
		{Class: "u", Text: "Not decided", N: n[core.BoardUndecided], Href: "/machines?checked=true&findings=other"},
		{Class: "s", Text: "Not exposed", N: n[core.BoardNotExposed], Href: "/machines?checked=true&findings=other"},
		{Class: "u", Text: "Nothing open, checked in part", N: n[core.BoardUncovered]},
		{Class: "o", Text: "Nothing open", N: n[core.BoardNothing]},
		unread,
	} {
		if k.Counted = true; k.N > 0 {
			out = append(out, k)
		}
	}
	return out
}

func (s *Server) machineAccess(r *Request, page *machinePage) (*machineAccess, error) {
	ctx, p, services, m, now := r.Context(), r.Principal, s.opts.Services, page.Machine, r.Now
	out := &machineAccess{Web: m.Kind == core.AccessWeb}
	result, err := services.Machines.AccessResult(ctx, p, m.ID)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	if m.Kind == core.AccessSSH && !m.LastGoodScanAt.IsZero() {
		seen, err := services.Machines.Services(ctx, p, m.ID)
		if err != nil {
			return nil, err
		}
		out.Running = newRunningPanel(m, seen)
	}
	unread := 0
	for _, x := range result.Sources {
		out.Sources = append(out.Sources, newSourceRow(x, ecosystemOf(m.OS)))
		if !x.Read {
			unread++
		}
	}
	// What could not be read stands first.
	slices.SortStableFunc(out.Sources, func(a, b SourceRow) int {
		return cmp.Compare(b.Result.Kind, a.Result.Kind)
	})
	if n := len(out.Sources); n > 0 {
		out.Head = num(n-unread) + " of " + count(n, "part", "parts") + " " + plural(n, "was", "were") + " read"
		if page.Trouble != core.TroubleNone {
			out.From = longDay(cmp.Or(m.LastGoodScanAt, result.CheckedAt))
			out.Head += ", on " + out.From
		}
	}
	switch m.Kind {
	case core.AccessWeb:
		out.Cannot = []string{"Which package is installed, and whether the vendor has put the fix into an older version number", "Settings, services and ports of the machine", "Anything about software that the web server does not name"}
	case core.AccessRootfs:
		out.Cannot = []string{"What runs and which ports are open. Nothing is started from a mounted file system", "Settings that a service got on its command line", "Software inside of containers"}
	default:
		out.Cannot = []string{"Files that only root may read. They are listed by name when a detection needs them", "Software inside of containers that run here",
			"Libraries of programming languages, and programs built by hand outside of the usual directories", "A server that was started with another settings file than the usual one"}
	}
	if page.Trouble != core.TroubleNone && page.Trouble != core.TroubleNeverScanned && page.Trouble != core.TroubleOutdated && page.Trouble != core.TroubleRepaired {
		if out.Repair, err = s.repairOf(ctx, r, page); err != nil {
			return nil, err
		}
	}
	if page.Trouble == core.TroubleNone && unread > 0 && m.Kind != core.AccessWeb {
		if out.Lost, out.Closed, err = s.lostFacts(ctx, r, m, result); err != nil {
			return nil, err
		}
	}
	if m.Kind == core.AccessWeb {
		return out, nil
	}
	list, err := services.Scans.OfMachine(ctx, p, m.ID, core.Page{Limit: nightCount})
	if err != nil {
		return nil, err
	}
	out.Nights = newNights(now, list.Items)
	if len(list.Items) > 0 && s.mayOpen(p, logPattern) {
		out.Log = logHref(list.Items[0].Target)
	}
	if m.Kind != core.AccessSSH {
		return out, nil
	}
	keys, err := services.HostKeys.List(ctx, p, m.ID)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		if k := &keys[i]; k.State == core.HostKeyTrusted {
			out.Key, out.Print = k, printCommandOf(m, k.Type)
			out.KeyBy = "since " + longDay(k.DecidedAt) + ", approved by " + core.Visible(k.DecidedBy.Public(), 60)
		}
	}
	out.Login = append(s.wayOf(page), Pair{Name: "Last login", Text: cmp.Or(longDay(m.LastGoodScanAt), "Never")})
	if page.Operator {
		out.KeyHref = "/machines/new?machine=" + m.ID + "&step=key"
	}
	return out, nil
}

func (s *Server) machineHead(r *Request, part string) (*machinePage, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	// The query is that of the list which the machine was opened from. Parts
	// with a list of their own add its cursor.
	return s.machineHeadOf(r, id, with(r.URL.Query(), "cursor", "", "from", "", "kind", ""), part)
}

// machineWorking is the message while a scan has the machine.
func (s *Server) machineWorking(ctx context.Context, r *Request, m core.Machine, x core.Scan) *Working {
	w := &Working{ID: "state", Running: true, Href: "/scans/" + x.ID, Link: "Open the scan", Lead: "This machine waits for its scan.", Text: "Its findings change when it is done."}
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.ScanTarget], error) {
		return s.opts.Services.Scans.Targets(ctx, r.Principal, x.ID, []core.TargetState{core.TargetRunning}, page)
	}, core.MaxPageSize)
	if err != nil {
		return w
	}
	for _, t := range list {
		if t.Machine.ID == m.ID && t.Phase > core.PhaseNone {
			w.Lead = "This machine is being checked now."
			w.Text = "Step " + itoa(int(t.Phase)) + " of " + itoa(len(core.ScanSteps())) + ", " + strings.ToLower(core.ScanPhaseLabel(t.Phase)) + "."
			return w
		}
	}
	// It is done, and the rest of the scan goes on.
	if x.State == core.ScanRunning {
		done, err := s.opts.Services.Scans.OfMachine(ctx, r.Principal, m.ID, core.Page{Limit: 1})
		if err == nil && len(done.Items) > 0 && done.Items[0].Scan.ID == x.ID && done.Items[0].Target.State.Ended() {
			return nil
		}
	}
	return w
}

// gapOf says in a few words that a list of findings is not complete, and that an
// empty one says little. "" when the version data covers the machine in full, no
// containers run there and nothing runs since before its update.
func gapOf(m core.Machine) string {
	var gaps []string
	switch {
	case m.VersionState == core.VersionUndecided:
		gaps = append(gaps, "shows no version")
	case m.VersionState == core.VersionUnread:
		gaps = append(gaps, "packages not read")
	case m.VersionState == core.VersionNone:
		gaps = append(gaps, "no version data")
	case m.EndOfSupport != "":
		gaps = append(gaps, "release without support")
	case m.VersionState == core.VersionPartial:
		gaps = append(gaps, "compared in part")
	}
	if c := m.Containers; c.Open() {
		gaps = append(gaps, map[bool]string{true: c.Short() + " not checked", false: c.Short()}[c.Count > 0])
	}
	if len(m.OldPrograms) > 0 {
		waits := "waits for a restart"
		if !slices.ContainsFunc(m.OldPrograms, func(p core.OldProgram) bool { return !p.Removed }) {
			waits = "runs a removed program"
		}
		gaps = append(gaps, waits)
	}
	return sentence(strings.Join(gaps, ", "))
}

// machineAccess is the part about what can be read.
type machineAccess struct {
	Sources []SourceRow
	Head    string // how many parts were read, and when
	From    string // the day of the reading, when a later scan failed
	Repair  *repair
	Lost    []LostFact // could be read before
	Closed  []LostFact // was never readable
	Running *runningPanel
	Cannot  []string
	Nights  *nights
	Key     *core.HostKey
	KeyBy   string
	Print   Command
	Login   []Pair
	KeyHref string
	Web     bool
	Log     string // the lines of the last scan, "" while there is no page for them
}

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

// head fills the line below the name.
func (p *machinePage) head() {
	m := p.Machine
	switch {
	case m.Kind == core.AccessWeb:
		p.System = "Web address, header only"
	case m.OS != "":
		p.System = core.Visible(m.OS, 80)
	default:
		p.System = "Never read"
	}
	if m.Kind == core.AccessRootfs {
		p.Way = "Mounted file system"
	}
	p.Late = p.Trouble != core.TroubleNone || !m.Enabled
	switch {
	case m.LastGoodScanAt.IsZero():
		p.Checked, p.Late = "Never checked", true
	case core.InFuture(m.LastGoodScanAt, p.Now):
		p.Checked = "The time of its last scan is still to come"
	case p.Late:
		p.Checked = "Not checked since " + longDay(m.LastGoodScanAt)
	default:
		p.Checked = "Checked " + moment(p.Now, m.LastGoodScanAt) + " UTC"
	}
}

// named is the address of a web server that somebody gave a name of its own.
// It is "" when the address says the name already.
func (p *machinePage) named() string {
	if p.Machine.Kind != core.AccessWeb || strings.Contains(p.Machine.Address(), p.Machine.Name) {
		return ""
	}
	return p.Machine.Address()
}

// Address is what the head shows of it, "" when the title says it already.
func (p *machinePage) Address() string {
	if p.Machine.Kind == core.AccessWeb {
		return core.Visible(p.named(), 200)
	}
	return core.Visible(p.Machine.Address(), 200)
}

// notes are what a reader has to know first: the machine was not read, or not
// as a whole.
func (p *machinePage) notes(waiting bool) {
	m := p.Machine
	kept := "Nothing is known about its flaws."
	if n := p.Numbers.Findings; n > 0 {
		kept = plural(n, "1 finding from that scan stays open.", "%s findings from that scan stay open.")
	} else if n := excepted(p.Numbers); n > 0 {
		kept = plural(n, "1 finding from that scan is under an exception.", "%s findings from that scan are under exceptions.")
	} else if !m.LastGoodScanAt.IsZero() {
		kept = "That scan found nothing, and nothing is known since."
	}
	issue, trouble := issueOf(m)
	say := ""
	if trouble {
		say = whatHappened(p.Now, issue)
	}
	if waiting && trouble && issue.Trouble != core.TroubleLogin && m.HostKey == core.HostKeyApproved {
		say = "Its next scan is waiting."
		if m.LastGoodScanAt.IsZero() {
			say = "Its first scan is waiting."
		}
	}
	add := func(icon, lead, text string, next Segment) {
		p.Notes = append(p.Notes, Note{Icon: icon, Lead: lead, Text: text, Href: next.Href, Link: next.Text})
	}
	switch {
	case !m.Enabled && m.LastGoodScanAt.IsZero():
		add("wait", "Its scans are paused.", "No schedule takes it, and it was never checked. An empty list says nothing about it.", Segment{})
	case !m.Enabled:
		add("wait", "Its scans are paused.", "No schedule takes it. What stands here is from "+longDay(m.LastGoodScanAt)+". "+kept, Segment{})
	case trouble && m.LastGoodScanAt.IsZero():
		add("no-read", "Provaset has never looked inside this machine.", strings.TrimSpace(say+" An empty list says nothing about it."), p.Next)
	case trouble && core.InFuture(m.LastGoodScanAt, p.Now):
		add("no-read", "Nobody knows how old the last scan is.", say+" "+kept, p.Next)
	case trouble && issue.Trouble == core.TroubleOutdated:
		add("no-read", "Not checked since "+longDay(m.LastGoodScanAt)+".", say+" "+kept, p.Next)
	case trouble:
		add("no-read", say, "What stands here is from "+longDay(m.LastGoodScanAt)+". "+kept+" A failed scan closes nothing.", p.Next)
	}
	gap := m.VersionText()
	if m.Versions != nil {
		gap = m.Versions.Text()
	}
	if gap != "" && !m.LastGoodScanAt.IsZero() {
		add("alert", gapLead(m.VersionState), gap, Segment{})
	}
	if said := core.Visible(m.Containers.Text(), 600); said != "" {
		if trouble || !m.Enabled {
			said = "That scan said about containers: " + said
		}
		add("box", "", said, Segment{})
	}
	if old := core.OldProgramsText(m.OldPrograms); old != "" {
		add("again", "", old, Segment{})
	}
}

// tabs are the parts of the machine. last is its last scan, which has the log
// that the tab leads to.
func (p *machinePage) tabs(s *Server, part string, q machineQuery, last []core.MachineScan) {
	base := machineHref(p.ID)
	at := func(suffix string) string { return address(base+suffix, q.url) }
	access := Tab{Text: "Access", Icon: "key", Href: "/settings/logins/refused/" + p.ID, Current: part == partAccess}
	if state := accessMark(p.Machine); state.Kind == "attend" && p.Trouble != core.TroubleRepaired {
		access.Attend = state.Text
	}
	p.Tabs = Tabs{Label: "Parts of this machine", Items: []Tab{{Text: "Overview", Icon: "start", Href: at(""), Current: part == partOverview},
		{Text: "Vulnerabilities", Icon: "vuln", Href: "/vulnerabilities?machine=" + p.ID}, access,
		{Text: "Scans", Icon: "scans", Href: at("/history"), Current: part == partScans}}}
	if len(last) > 0 && s.mayOpen(p.who, logPattern) {
		p.Tabs.Items = append(p.Tabs.Items, Tab{Text: "Log", Icon: "log", Href: logHref(last[0].Target), Current: part == partLog})
	}
	if p.Operator {
		p.Tabs.Items = append(p.Tabs.Items, Tab{Text: "Settings", Icon: "settings", Href: at("/edit"), Current: part == partSettings})
	}
}

// machineRow is one machine in a list.
type machineRow struct {
	core.Machine
	Now      time.Time // of the request
	Host     Host
	System   string
	Worst    string // the verdict of its worst open finding, "" without one
	Gap      string // how far the version data covers it, when that is not in full
	Open     int
	OpenHref string
	Exposed  int
	Late     int
	Used     bool // attackers use one of its flaws
	State    Mark // of the access
	LastGood LastGood
	Next     string
	Pick     bool
	Selected bool
	Cells    []findingCell
}

// machineScans is the third part.
type machineScans struct {
	Nights *nights
	Rows   []machineScanRow
	Pager  Pager
	Next   []Pair
	Kept   int // days that the report of a scan stays
}

// machineSettings is the last part.
type machineSettings struct {
	Form       *Form
	Name       Field
	Owner      Field
	Tags       Field
	Note       Field
	Importance Pills
	Internet   Pills
	Way        []Pair
	User, Port *Field // of a machine that is reached over SSH
	Key        *Field
	Enabled    Choice
	Came       []Pair // how it came into the list
	Everything string // until when its scans write everything down
}

func readMachineQuery(q url.Values) (machineQuery, error) {
	out := machineQuery{url: with(q, "cursor", "", "from", "", "open", "", "limit", "", "selected", "")}
	var err error
	if out.filter, err = core.ParseMachineFilter(q, append(core.PageParameters(), "selected")...); err != nil {
		return out, err
	}
	if out.sort = core.MachineSort(q.Get("sort")); out.sort != "" && !slices.Contains(core.MachineSorts(), out.sort) {
		return out, core.Invalidf("sort", "Machines cannot be sorted by %q.", core.Visible(string(out.sort), 40))
	}
	if out.order, err = orderOf(q); err != nil {
		return out, err
	}
	if out.sort == "" { // the most urgent first
		out.sort, out.order = core.SortMachineFindings, core.Descending
	}
	if out.group = cmp.Or(q.Get("group"), groupNone); !contains([]string{groupNone, groupOwner, groupUnit, groupTag, groupOS}, out.group) {
		return out, core.Invalidf("group", "Machines cannot be grouped by %q.", core.Visible(out.group, 40))
	}
	for _, c := range q["columns"] {
		if _, ok := machineColumns[c]; !ok {
			return out, core.Invalidf("columns", "There is no column %q.", core.Visible(c, 40))
		}
		out.columns = append(out.columns, c)
	}
	return out, nil
}

// worstOf is the most urgent verdict of a group that no exception covers.
func worstOf(g core.MachineGroup) model.Verdict {
	for _, v := range core.ShownVerdicts() {
		if g.Verdicts[v] > 0 {
			return v
		}
	}
	return ""
}

// lostFacts says what each part costs that could not be read, and how to change
// that. lost could be read before, closed never.
func (s *Server) lostFacts(ctx context.Context, r *Request, m core.Machine, result core.AccessResult) (lost, closed []LostFact, err error) {
	list, err := s.opts.Services.Findings.List(ctx, r.Principal, core.FindingFilter{States: listStates(), Machines: []string{m.ID}}, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, nil, err
	}
	fact := func(name string) LostFact {
		x := LostFact{Fact: name, Name: sourceName(name)}
		if from, mono := sourceFrom(name, ecosystemOf(m.OS)); mono {
			x.From = from
		}
		for _, u := range result.Unknown {
			if u.Path == name || model.UnknownCovers(u.Path, name) {
				x.Reason = core.Visible(u.Reason, 300)
			}
		}
		for _, y := range result.Sources {
			if y.Fact == name || strings.HasPrefix(name, y.Fact+".") {
				x.Detections, x.Reason = y.Detections, cmp.Or(x.Reason, core.Visible(y.Reason, 300))
			}
		}
		for _, f := range list.Items {
			if len(x.Findings) < 5 && (slices.Contains(x.Detections, f.DetectionID) || slices.ContainsFunc(f.MissingFacts, func(m string) bool { return m == name || model.UnknownCovers(name, m) })) {
				x.Findings = append(x.Findings, Segment{Text: core.Visible(f.DetectionID, 60), Href: "/findings/" + f.ID})
			}
		}
		x.Commands, x.Text = openAgain(m.Account(), name)
		return x
	}
	for _, name := range m.Access.Lost[:min(len(m.Access.Lost), 10)] {
		x := fact(name)
		x.Since, x.Until = day(r.Now, m.Access.Since), day(r.Now, m.Access.ReadUntil)
		lost = append(lost, x)
	}
	for _, y := range result.Sources {
		if y.Read || slices.ContainsFunc(m.Access.Lost, func(l string) bool { return l == y.Fact || strings.HasPrefix(l, y.Fact+".") }) || len(closed) == 10 {
			continue
		}
		closed = append(closed, fact(y.Fact))
	}
	return lost, closed, nil
}

// repairOf says what to do about a machine that could not be read.
func (s *Server) repairOf(ctx context.Context, r *Request, page *machinePage) (*repair, error) {
	m, now := page.Machine, r.Now
	issue, _ := issueOf(m)
	out := &repair{Raw: core.Visible(m.LastError, 300), Check: page.CanLogin}
	if out.Raw == "" && m.Access.ErrorKind != "" {
		if result, err := s.opts.Services.Machines.AccessResult(ctx, r.Principal, m.ID); err == nil {
			out.Raw = core.Visible(result.Error, 300)
		}
	}
	if !m.Access.Since.IsZero() {
		out.Note = "It has failed since " + sinceDay(now, m.Access.Since) + "."
	}
	port := cmp.Or(issue.Port, 22)
	switch page.Trouble {
	case core.TroubleKeyChanged:
		return &repair{Head: "Another host key than the approved one", Icon: "key", Text: "The machine shows another identity than the one that was approved. Provaset stopped before the login. After a new installation this is normal, without one it is not.", Main: Segment{Text: "Compare the two keys", Href: machineHref(m.ID) + "/host-key"}}, nil
	case core.TroubleKeyWaits, core.TroubleNotSetUp:
		next := Segment{Text: core.NextStepLabel(page.Trouble), Href: "/machines/new?machine=" + m.ID}
		if !page.Operator {
			next = Segment{}
		}
		if page.Trouble == core.TroubleKeyWaits && m.HostKey == core.HostKeyApproved {
			return &repair{Head: "Try the login again", Text: whatHappened(now, issue)}, nil
		}
		return &repair{Head: "Finish adding it", Text: whatHappened(now, issue), Main: next}, nil
	case core.TroubleLogin:
		out.Head, out.Icon, out.Journal = "The key is not accepted", "key", true
		out.Lead = "The machine answered and its host key is the approved one, but it refused the key " + core.Visible(m.CredentialName, 60) + "."
		out.Text = "The usual causes: the account was removed, the home directory was made again, or the file with the public key has wrong rights."
		if page.Operator && m.CredentialID != "" {
			c, err := s.opts.Services.Credentials.Get(ctx, r.Principal, m.CredentialID)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				return nil, err
			}
			limits, err := s.opts.Services.Machines.Limits(ctx, r.Principal)
			if err != nil {
				return nil, err
			}
			if setup, err := keySetupOf(m, c, limits.Sources); err == nil {
				if m.Windows() {
					out.Journal, out.Text = false, "The usual causes: the account was removed, the console has another address now, or a policy of your company keeps local accounts out."
				}
				out.Text += " This puts the key back. You can run it more than once."
				out.Before = &setup.Again
				if setup.Label != "" {
					out.After = setup.Label
				}
			}
			out.Other = Segment{Text: "Use another key", Href: "/machines/new?machine=" + m.ID + "&step=key"}
		}
	case core.TroubleRefused, core.TroubleNoAnswer:
		limits, err := s.opts.Services.Machines.Limits(ctx, r.Principal)
		if err != nil {
			return nil, err
		}
		out.Head, out.Sources, out.Port = "Repair the connection", limits.Sources, port
		c := newCommand("systemctl status ssh sshd")
		out.Lead, out.Text = "The address answers, but nothing listens on port "+itoa(port)+".", "Either sshd does not run, or it listens on another port. Look on the machine:"
		if page.Trouble == core.TroubleNoAnswer {
			c = newCommand("ip -brief address; sudo ss -lntp | grep sshd")
			out.Lead, out.Text = "Nothing answered on port "+itoa(port)+".", "The machine may be off, its address may have changed, or a firewall drops the packets. Look on the machine:"
		}
		if m.Kind != core.AccessSSH {
			out.Lead, out.Text = "The web server did not answer.", "It may be off, or a firewall drops the packets."
		} else {
			out.Before = &c
		}
	case core.TroubleTimeout:
		out.Head, out.Lead, out.Text = "Find out why it is slow", "The login worked, and the reading did not end in time.", "A machine under heavy load, or a file system that does not answer, are the usual causes. The next scan tries again."
	case core.TroublePlatform:
		out.Head, out.Lead, out.Text = "This system cannot be read", "Provaset knows how to read Linux systems with dpkg, rpm or apk.", "The machine is something else, or the file that names its system is missing."
	case core.TroubleNoFacts:
		out.Head, out.Lead, out.Text = "Give the account a shell", "The login worked, and no command gave an answer.", "The account needs /bin/sh as its shell, and the line in authorized_keys must have no command= in front."
		c := newCommand("sudo usermod --shell /bin/sh " + m.Account())
		if m.Account() != "" && core.ReadCommand(m.Account(), "/x") != "" {
			out.Before = &c
		}
	default:
		out.Head, out.Lead, out.Text = "Look at the error", "The last scan ended with an error that has no name here.", "Its text stands below. The log of the console has more about it."
	}
	return out, nil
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

// excepted is how many findings of a group an exception covers.
func excepted(n core.GroupNumbers) int { return n.Accepted + n.FalseAlarms }

// gapLead says how much could not be compared.
func gapLead(s core.VersionState) string {
	switch s {
	case core.VersionUndecided:
		return "Not decided."
	case core.VersionUnread:
		return "Nothing could be compared."
	}
	return "Not everything could be compared."
}

// Ways to group the list of machines.
const (
	groupOwner = "owner"
	groupUnit  = "unit"
	groupTag   = "tag"
	groupOS    = "os"
	groupNone  = "none"
)

// machineColumns are the columns that a person can choose, by their name in
// the address.
var machineColumns = map[string]Column{
	"findings":   {Text: "Worst finding"},
	"exposed":    {Text: "Exposed", Cell: "r"},
	"late":       {Text: "Late", Cell: "r"},
	"open":       {Text: "Open", Cell: "r"},
	"access":     {Text: "Access"},
	"checked":    {Text: "Last good scan", Cell: "nw"},
	"owner":      {Text: "Owner"},
	"tag":        {Text: "Tag"},
	"address":    {Text: "Address"},
	"key":        {Text: "SSH key"},
	"importance": {Text: "Importance"},
	"internet":   {Text: "Internet"},
	"added":      {Text: "Added"},
	"next":       {Text: "Next scan"},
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

// machineQuery is the query of the list of machines. The page of one machine
// has the same query, so that it knows its place.
type machineQuery struct {
	url     url.Values
	filter  core.MachineFilter
	sort    core.MachineSort
	order   core.Order
	group   string
	columns []string
}

type machineScanRow struct {
	Href, When, By  string
	Took            string
	Result          Mark
	Read            bool
	Exposed, Open   int
	Change, Changed string
	Code            string
	More            int
}

// machineStep is one step on the way to the first scan.
type machineStep struct {
	Line
	Button *Button
}

// machineUpdateRow is an update that closes findings of the machine.
type machineUpdateRow struct {
	Name, Href, Sub string
	Version         Version
	Worst           string
	Attacks         core.Attack
	N               int
	Due             Due
}

// newNights draws the last scans of a machine, the oldest first.
func newNights(now time.Time, list []core.MachineScan) *nights {
	if len(list) == 0 {
		return nil
	}
	n := map[string]int{}
	out := &nights{Strip: Strip{}}
	for i := len(list) - 1; i >= 0; i-- {
		x := list[i]
		at := scanStart(x.Scan)
		class, word := "ok", "read as before"
		switch {
		case !x.Target.State.Ended():
			continue
		case x.Target.State != core.TargetCompleted:
			class, word = "no", "not checked"
		case len(x.Target.Lost) > 0:
			class, word = "less", "read less well"
		}
		n[class]++
		out.Strip.Ticks = append(out.Strip.Ticks, Tick{Class: class, Title: day(now, at) + "|" + sentence(word)})
	}
	if len(out.Strip.Ticks) == 0 {
		return nil
	}
	words := num(n["ok"]) + " read as before"
	if n["less"] > 0 {
		words += ", " + num(n["less"]) + " read less well"
	}
	if n["no"] > 0 {
		words += ", " + num(n["no"]) + " not checked"
	}
	total := len(out.Strip.Ticks)
	out.Strip.Label = "The last " + count(total, "scan", "scans") + ": " + words
	for _, k := range []TickKey{{Class: "ok", Text: "Read as before"}, {Class: "less", Text: "Read less well"}, {Class: "no", Text: "Not checked"}} {
		if k.N, k.Counted, k.Scan = n[k.Class], true, true; k.N > 0 {
			out.Key = append(out.Key, k)
		}
	}
	return out
}

// nightCount is how many scans the strip has.
const nightCount = 30

// nights is the strip of the last scans.
type nights struct {
	Strip Strip
	Key   []TickKey
}

// repair says what to do about a machine that could not be read.
type repair struct {
	Head, Icon, Note, Lead, Text string
	Before                       *Command
	After                        string
	Raw                          string
	Main                         Segment // the next step, when it is a page of its own
	Check                        bool    // the button "Check access again"
	Other                        Segment
	Journal                      bool
	Sources                      []string
	Port                         int
}

// keyPair is the SSH key of a machine. Only an operator can open it.
func (s *Server) keyPair(page *machinePage) Pair {
	k := Pair{Name: "Key", Text: core.Visible(page.CredentialName, 60)}
	switch {
	case page.CredentialID == "":
		k.Text, k.Late = "None yet", true
	case page.Operator:
		k.Href = "/credentials/" + page.CredentialID
	}
	return k
}
