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

// The page of one machine has several parts, each with an address of its own.
const (
	partOverview = ""
	partAccess   = "access"
	partScans    = "history"
	partSettings = "edit"
	partLog      = "log" // it stands below a scan
)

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

func (*machinePage) Place() string { return "/machines" }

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

// nights is the strip of the last scans.
type nights struct {
	Strip Strip
	Key   []TickKey
}

// machineScans is the third part.
type machineScans struct {
	Nights *nights
	Rows   []machineScanRow
	Pager  Pager
	Next   []Pair
	Kept   int // days that the report of a scan stays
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

func (s *Server) machineScansShow(w http.ResponseWriter, r *Request) error {
	page, err := s.machineHead(r, partScans)
	if err != nil {
		return err
	}
	if page.Scans, err = s.machineScans(r, page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-scans", core.Visible(page.Name, 100)+", scans", page)
}

// ---------- the head ----------

func (s *Server) machineHead(r *Request, part string) (*machinePage, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	// The query is that of the list which the machine was opened from. Parts
	// with a list of their own add its cursor.
	return s.machineHeadOf(r, id, with(r.URL.Query(), "cursor", "", "from", "", "kind", ""), part)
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

// ---------- access ----------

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

// ---------- scans ----------

// nightCount is how many scans the strip has.
const nightCount = 30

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

func scanStart(x core.Scan) time.Time { return cmp.Or(x.StartedAt, x.CreatedAt) }

const scansOfMachine = 12

func (s *Server) machineScans(r *Request, page *machinePage) (*machineScans, error) {
	ctx, p, services, m, now := r.Context(), r.Principal, s.opts.Services, page.Machine, r.Now
	out := &machineScans{Kept: s.opts.ScanReportDays}
	last, err := services.Scans.OfMachine(ctx, p, m.ID, core.Page{Limit: nightCount})
	if err != nil {
		return nil, err
	}
	out.Nights = newNights(now, last.Items)
	list, err := services.Scans.OfMachine(ctx, p, m.ID, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: scansOfMachine})
	if err != nil {
		return nil, err
	}
	for _, x := range list.Items {
		out.Rows = append(out.Rows, newMachineScanRow(now, x))
	}
	total, err := services.Scans.Count(ctx, p, core.ScanFilter{MachineID: m.ID, Kind: core.KindScan})
	if err != nil {
		return nil, err
	}
	out.Pager = newPager(r, len(list.Items), list.Next, count(total, "scan", "scans"))
	next, err := services.Machines.NextScans(ctx, p, m.ID)
	if err != nil {
		return nil, err
	}
	for i, x := range next {
		if i == 5 {
			break
		}
		name := Pair{Name: "Schedule", Text: core.Visible(x.Name, 80)}
		if page.Operator {
			name.Href = "/schedules/" + x.ScheduleID
		}
		at := Pair{Name: "Starts", Text: "It is switched off", None: true}
		if !x.NextRunAt.IsZero() {
			at = Pair{Name: "Starts", Text: x.NextRunAt.UTC().Format("2 January, 15:04") + " UTC"}
		}
		why := "It is named there"
		if x.All {
			why = "It takes all machines"
		} else if x.Tag != "" {
			why = "It has the tag " + core.Visible(x.Tag, 60)
		}
		out.Next = append(out.Next, name, at, Pair{Name: "Why this one", Text: why})
	}
	return out, nil
}

func newMachineScanRow(now time.Time, x core.MachineScan) machineScanRow {
	t := x.Target
	at := cmp.Or(t.FinishedAt, scanStart(x.Scan))
	row := machineScanRow{Href: "/scans/" + x.Scan.ID, When: day(now, at) + ", " + at.UTC().Format("15:04"), By: startedBy(x.Scan, x.Schedule), Result: Mark{Text: "Checked", Icon: "check", Kind: "good"}, More: x.Changed - 1, Took: duration(t.FinishedAt.Sub(t.StartedAt))}
	if t.StartedAt.IsZero() || t.FinishedAt.IsZero() {
		row.Took = ""
	}
	switch t.State {
	case core.TargetQueued:
		row.Result = Mark{Text: "Waiting", Icon: "clock"}
	case core.TargetRunning:
		row.Result = Mark{Text: "Being checked", Icon: "clock"}
	case core.TargetCompleted:
		row.Read = true
		row.Open = t.Counts.Exposed + t.Counts.Potential + t.Counts.AffectedExposureUnknown + t.Counts.AffectedNotExposed + t.Counts.VersionUnknown
		row.Exposed = t.Counts.Exposed - t.ByVersion
		if len(t.Lost) > 0 {
			row.Result = Mark{Text: "Checked, " + count(len(t.Lost), "part", "parts") + " no longer read", Icon: "no-read", Kind: "attend"}
		}
	case core.TargetCancelled:
		row.Result = Mark{Text: "Cancelled", Icon: "close"}
	case core.TargetSkipped:
		row.Result = Mark{Text: "Not started in time", Icon: "no-read", Kind: "attend"}
	case core.TargetInterrupted:
		row.Result = Mark{Text: "Interrupted", Icon: "alert", Kind: "attend"}
	default:
		row.Result = Mark{Text: "Not checked, " + lowerFirst(core.ErrorKindLabel(cmp.Or(t.ErrorKind, core.ErrorOther))), Icon: "no-read", Kind: "attend"}
	}
	if len(x.Changes) > 0 {
		c := x.Changes[0]
		row.Code, row.Change, row.Changed = core.Visible(c.Finding.DetectionID, 60), changeWords(c.Event), core.CauseLabel(c.Event.Cause)
		if c.Event.Reason == core.ReasonFirstScan {
			row.Changed = "The first scan of this machine"
		}
	}
	return row
}

// changeWords says what an event did to a finding, after its name.
func changeWords(e core.FindingEvent) string {
	switch e.Kind {
	case core.EventOpened:
		return "is new"
	case core.EventReopened:
		return "came back"
	case core.EventResolved:
		return "is closed"
	case core.EventRetired:
		return "is no longer checked"
	case core.EventNotFixed:
		return "was reported as fixed and is still there"
	case core.EventAcceptanceEnded:
		return "is no longer covered by its exception"
	}
	if e.Before != nil && e.Before.Verdict != e.After.Verdict {
		return "is " + strings.ToLower(core.VerdictLabel(e.After.Verdict)) + " now"
	}
	return "changed"
}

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

// ---------- settings ----------

func (s *Server) machineEdit(w http.ResponseWriter, r *Request) error {
	return s.machineForm(w, r, http.StatusOK, nil)
}

// machineValues are the settings of a machine as the form has them.
func machineValues(m core.Machine) url.Values {
	v := url.Values{"mname": {m.Name}, "mowner": {m.Owner}, "mtags": {strings.Join(m.Tags, ", ")}, "importance": {string(m.Importance)}, "internet": {string(m.Internet)}, "mnote": {m.Notes}, "mkey": {m.CredentialID}}
	if m.Enabled {
		v.Set("enabled", "yes")
	}
	if m.Kind == core.AccessSSH {
		_, port := hostAndPort(m)
		v.Set("muser", m.Account())
		v.Set("mport", port)
	}
	return v
}

var machineShared = []Shared{{Key: "mname", Words: "the name"}, {Key: "mowner", Words: "the owner"}, {Key: "mtags", Words: "the tags"}, {Key: "importance", Words: "the importance"},
	{Key: "internet", Words: "whether the internet reaches it"}, {Key: "mnote", Words: "the note"}, {Key: "mkey", Words: "the key"}, {Key: "muser", Words: "the account"}, {Key: "mport", Words: "the port"}, {Key: "enabled", Words: "whether it is scanned", Box: true}}

// hostAndPort are the address of a machine with SSH and its port.
func hostAndPort(m core.Machine) (host, port string) {
	host, port = m.Address(), "22"
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") && !strings.Contains(host[:i], ":") {
		return host[:i], host[i+1:]
	}
	if i := strings.LastIndex(host, "]:"); i > 0 { // an IPv6 address
		return host[:i+1], host[i+2:]
	}
	return host, port
}

func (s *Server) machineForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	page, err := s.machineHead(r, partSettings)
	if err != nil {
		return err
	}
	ctx, m := r.Context(), page.Machine
	if form == nil {
		form = NewForm(machineValues(m)).Stored(machineValues(m), machineShared)
	}
	x := &machineSettings{Form: form, Enabled: Choice{Name: "enabled", Value: "yes", Many: true, On: form.Is("enabled", "yes"), Head: "Scan this machine", Text: "Without the tick no schedule takes it. Its findings stay open, and it counts as not checked"}}
	level, err := s.opts.Services.Logs.Settings(ctx, r.Principal)
	if err != nil {
		return err
	}
	for _, y := range level.Machines {
		if y.Machine.ID == m.ID && y.Until.After(r.Now) {
			x.Everything = moment(r.Now, y.Until) + " UTC"
		}
	}
	form.Name("mname", "name", "the name")
	form.Name("mowner", "owner", "the owner")
	form.Name("mtags", "tags", "the tags")
	form.Name("mnote", "notes", "the note")
	form.Name("mkey", "credential", "the key")
	x.Name = form.Field(Field{ID: "mname", Label: "Name", MaxLength: core.MaxMachineName, Hint: "Shown in lists and reports. At most " + itoa(core.MaxMachineName) + " characters"})
	if x.Owner, err = s.ownerInput(ctx, r, form, "mowner", "Findings take it over, unless they have their own"); err != nil {
		return err
	}
	x.Tags = form.Field(Field{ID: "mtags", Label: "Tags", Hint: "Separated by commas. Schedules use them"})
	x.Note = form.Field(Field{ID: "mnote", Label: "Note", Type: "area", Rows: 2, MaxLength: core.MaxNotes})
	x.Importance = Pills{Legend: "Importance", Items: importanceChoices(form, string(m.Importance))}
	x.Internet = Pills{Legend: "Reachable from the internet", Items: internetChoices(form, string(m.Internet))}
	x.Way = []Pair{{Name: "Address", Text: core.Visible(m.Address(), 200), Mono: true}}
	if m.Kind == core.AccessSSH {
		host, _ := hostAndPort(m)
		x.Way = []Pair{{Name: "Address", Text: core.Visible(host, 200), Mono: true}}
		form.Name("muser", "user", "the account")
		form.Name("mport", "port", "the port")
		user := form.Field(Field{ID: "muser", Label: "Account", InputClass: "mono", Plain: true, MaxLength: 32, Hint: "The key has to be in its list of keys on the machine"})
		number := form.Field(Field{ID: "mport", Label: "Port", InputClass: "mono", InputMode: "numeric", Plain: true, MaxLength: 5, Hint: "Where its ssh server listens"})
		x.User, x.Port = &user, &number
		keys, err := s.credentialList(ctx, r)
		if err != nil {
			return err
		}
		options := keyOptions(keys)
		if m.CredentialID == "" {
			options = append([]Option{{Value: "", Text: "None yet"}}, options...)
		}
		f := form.Field(Field{ID: "mkey", Label: "SSH key", Type: "select", Options: options, Hint: "Its public half has to be on the machine before you change this"})
		x.Key = &f
	}
	plan, err := s.scheduleOf(ctx, r, page)
	if err != nil {
		return err
	}
	x.Came = []Pair{{Name: "Added", Text: longDay(m.CreatedAt), Sub: "By " + core.Visible(m.CreatedBy.Public(), 60)}}
	if m.Kind == core.AccessSSH {
		key := Pair{Name: "Host key", Text: "Not approved yet", Late: true}
		keys, err := s.opts.Services.HostKeys.List(ctx, r.Principal, m.ID)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if k.State == core.HostKeyTrusted {
				key = Pair{Name: "Host key", Text: "Approved on " + longDay(k.DecidedAt)}
			}
		}
		x.Came = append(x.Came, key)
	}
	x.Came = append(x.Came, plan)
	page.Settings = x
	title := core.Visible(m.Name, 100) + ", settings"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-settings", title, page)
}

func (s *Server) machineUpdate(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	form.Lead = "The changes were not saved."
	if !form.Rebase(machineValues(m), machineShared, map[string]string{"importance": importanceLabel(m.Importance), "internet": internetLabel(m.Internet), "mkey": m.CredentialName, "enabled": yesNo(m.Enabled)}) {
		return s.machineForm(w, r, http.StatusConflict, form)
	}
	name, owner, notes, tags, enabled := form.Get("mname"), form.Get("mowner"), strings.TrimSpace(form.Values.Get("mnote")), splitTags(form.Get("mtags")), form.Is("enabled", "yes")
	in := core.MachineChange{Name: &name, Owner: &owner, Notes: &notes, Tags: &tags, Enabled: &enabled}
	if v := core.Importance(form.Get("importance")); v != "" {
		in.Importance = &v
	}
	if v := core.Reach(form.Get("internet")); v != "" {
		in.Internet = &v
	}
	if v := form.Get("mkey"); m.Kind == core.AccessSSH && v != m.CredentialID {
		in.CredentialID = &v
	}
	if m.Kind == core.AccessSSH {
		was := machineValues(m)
		_, sent := form.Values["muser"]
		if v := form.Get("muser"); sent && v != was.Get("muser") {
			in.User = &v
		}
		_, sent = form.Values["mport"]
		if v := form.Get("mport"); sent && v != was.Get("mport") {
			n, err := strconv.Atoi(v)
			if err != nil {
				n = 0 // the service names the problem
			}
			in.Port = &n
		}
	}
	var before core.SelectionPreview
	if owner != m.Owner {
		if before, err = services.Findings.Preview(ctx, p, core.FindingSelection{Filter: &core.FindingFilter{States: listStates(), Machines: []string{id}}}); err != nil {
			return err
		}
	}
	next, err := services.Machines.Update(ctx, p, id, in)
	if form.Refuse(err) {
		return s.machineForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "The changes are saved."}
	if owner != m.Owner && before.Findings > 0 {
		f.Text = "Findings without an owner of their own belong to " + core.Visible(cmp.Or(next.Owner, "nobody"), 60) + " now."
	}
	if in.CredentialID != nil {
		f.Text = strings.TrimSpace(f.Text + " The next login uses the key " + core.Visible(next.CredentialName, 60) + ".")
	}
	if in.User != nil || in.Port != nil {
		_, port := hostAndPort(next)
		f.Text = strings.TrimSpace(f.Text + " The next login is that of " + core.Visible(next.Account(), 60) + " at port " + core.Visible(port, 10) + ". Until then nobody knows whether it works, so check the access.")
	}
	return s.Done(w, r, machineHref(id)+"/edit", f)
}

// machineRemovePage is the data of pages/machine-remove.html.
type machineRemovePage struct {
	core.Machine
	Host     Host
	Findings int
	Exposed  int
	Reason   Field
	Form     *Form
	Remove   []Task
	Happens  []string
	Button   string
}

func (machineRemovePage) Place() string { return "/machines" }

func (s *Server) machineRemove(w http.ResponseWriter, r *Request) error {
	return s.machineRemoveForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) machineRemoveForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	open, err := s.openOn(ctx, r, []core.Machine{m})
	if err != nil {
		return err
	}
	g := open[id]
	form.Name("why", "reason", "the reason")
	page := machineRemovePage{Machine: m, Host: newHost(m.Name, machineHref(id)), Findings: g.Findings, Exposed: g.Verdicts[model.VerdictExposed], Form: form, Reason: removeReason(form)}
	page.Button = "Remove the machine"
	if g.Findings > 0 {
		page.Button += " and end " + count(g.Findings, "finding", "findings")
	}
	if m.CredentialID != "" {
		c, err := services.Credentials.Get(ctx, p, m.CredentialID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		page.Remove = removeCommands(m, c)
	}
	if n := g.Findings; n > 0 {
		page.Happens = append(page.Happens, plural(n, "Its open finding ends with the reason: machine removed. It is not counted as repaired.", "Its %s open findings end with the reason: machine removed. They are not counted as repaired."))
	}
	page.Happens = append(page.Happens, "Schedules and new reports leave the machine out. Reports that exist do not change.", "Its history"+s.historyKept())
	if len(page.Remove) > 0 {
		page.Happens = append(page.Happens, "The account and the key stay on the machine itself. The command beside this takes them away.")
	}
	title := "Remove a machine"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-remove", title, page)
}

// historyKept says how long the history of a machine stays after it was
// removed.
func (s *Server) historyKept() string {
	if s.opts.ScanReportDays > 0 {
		return " is kept for " + count(s.opts.ScanReportDays, "day", "days") + " and then deleted."
	}
	return " is kept as long as the reports of scans, and then deleted."
}

func (s *Server) machineDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, machines := r.Context(), r.Principal, s.opts.Services.Machines
	m, err := machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	var problems core.Problems
	if !form.Has("why") {
		problems.Addf("reason", "Say why. It is what the audit log keeps of this machine.")
	}
	if err = problems.Err(); err == nil {
		_, err = machines.Delete(ctx, p, core.MachineSelection{IDs: []string{id}}, form.Get("why"))
	}
	form.Lead = "The machine was not removed."
	if form.Refuse(err) {
		return s.machineRemoveForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/machines", Flash{Lead: core.Visible(m.Name, 100) + " is removed.", Text: "Its open findings ended with the reason \"machine removed\". Reports and the audit log keep its name."})
}
