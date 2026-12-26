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

// The page of one machine has four parts, each with an address of its own.
const (
	partFindings = ""
	partAccess   = "access"
	partScans    = "scans"
	partSettings = "edit"
)

// machinePage is what every part of a machine has: its head. Each part adds
// its own data.
type machinePage struct {
	core.Machine
	Host     Host
	Heading  Host // the name in the title. That of a web address is the address, when it has no name of its own
	Bar      Bar
	Facts    []Pair
	Shown    string // the mark of the answer, "" for a machine that was not checked
	Lead     string
	Answer   string
	Tabs     Tabs
	Working  *Working
	Trouble  core.Trouble
	Next     Segment // the step that comes next for a machine in trouble
	Operator bool
	CanCheck bool
	CanLogin bool // it is reached over SSH, and a check of the access makes sense
	Open     int
	Query    string

	Findings *machineFindings
	Access   *machineAccess
	Scans    *machineScans
	Settings *machineSettings
}

func (*machinePage) Place() string { return "/machines" }

// machineFindings is the first part.
type machineFindings struct {
	Groups []fixRows
	Empty  *Empty
	// Old is the day of the scan that the list is from, when a later one
	// failed.
	Old   string
	List  string
	Bulk  *Bulk
	About []Pair
	Tags  []string
	Notes string
	Way   []Pair
	State Mark
	Plan  []Pair
}

// fixRows are the findings of a machine that one update ends.
type fixRows struct {
	ID, Name, Href, Note string
	Version              string
	KEV                  bool
	Closes               bool
	N                    int
	Rows                 []findingRow
	More                 int
	MoreHref             string
}

// machineAccess is the second part.
type machineAccess struct {
	Result  *core.AccessResult
	Sources []SourceRow
	Unread  int
	From    string // the day of the reading, when a later scan failed
	Repair  *repair
	Lost    []LostFact
	Since   string
	Cannot  []Point
	Nights  *nights
	Key     *core.HostKey
	KeyBy   string
	Print   Command
	Login   []Pair
	KeyHref string
	Web     bool
}

// repair says what to do about a machine that could not be read.
type repair struct {
	Head, Note, Lead, Text string
	Before                 *Command
	After                  string
	Raw                    string
	Main                   Segment // the next step, when it is a page of its own
	Check                  bool    // the button "Check access again"
	Other                  Segment
	Journal                bool
	Sources                []string
	Port                   int
}

// nights is the strip of the last scans.
type nights struct {
	Strip Strip
	Text  string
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
	Importance []Choice
	Internet   []Choice
	Way        []Pair
	Key        *Field
	Enabled    bool
}

func (s *Server) machineShow(w http.ResponseWriter, r *Request) error {
	page, err := s.machineHead(r, partFindings)
	if err != nil {
		return err
	}
	if page.Findings, err = s.machineFindings(r, page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine", core.Visible(page.Name, 100), page)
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
	q, err := readMachineQuery(with(r.URL.Query(), "cursor", "", "from", ""))
	if err != nil {
		return nil, err
	}
	ctx, p, services, now := r.Context(), r.Principal, s.opts.Services, r.Now
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return nil, err
	}
	page := &machinePage{Machine: m, Host: newHost(m.Name, machineHref(id)), Trouble: core.TroubleOf(m), Operator: p.Roles.Has(core.RoleOperator), Query: q.url.Encode()}
	page.Heading = page.Host
	if m.Kind == core.AccessWeb && page.named() == "" {
		page.Heading = newHost(m.Address(), "")
	}
	n, err := services.Machines.Neighbours(ctx, p, id, q.filter, q.sort, q.order)
	if err != nil {
		return nil, err
	}
	page.Bar = Bar{Back: address("/machines", q.url), BackText: "Machines", What: "machine"}
	if n.Position > 0 {
		page.Bar.Position = num(n.Position) + " of " + num(n.Total.N)
	}
	suffix := ""
	if part != partFindings && part != partSettings {
		suffix = "/" + part
	}
	at := func(id string) string {
		if id == "" {
			return ""
		}
		return address(machineHref(id)+suffix, q.url)
	}
	page.Bar.Previous, page.Bar.Next = at(n.Previous), at(n.Next)

	open, err := s.openOn(ctx, r, []core.Machine{m})
	if err != nil {
		return nil, err
	}
	g := open[id]
	page.Open = openIn(g)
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
	if err := s.machineAnswer(ctx, r, page, g, len(running.Items) > 0); err != nil {
		return nil, err
	}
	page.head(now)
	page.CanLogin = page.Operator && m.Kind == core.AccessSSH && m.Enabled && len(running.Items) == 0 && m.HostKey == core.HostKeyApproved && m.CredentialID != ""
	// Nothing is wrong with the way in: a scan is what comes next.
	ready := page.Trouble == core.TroubleNone || page.Trouble == core.TroubleNeverScanned || page.Trouble == core.TroubleOutdated || page.Trouble == core.TroubleRepaired
	page.CanCheck = page.Operator && m.Enabled && len(running.Items) == 0 && ready
	if issue, ok := issueOf(m); ok && page.Operator && !ready && len(running.Items) == 0 {
		page.Next = Segment{Text: core.NextStepLabel(issue.Trouble), Href: nextStepHref(issue)}
		switch issue.Trouble {
		case core.TroubleKeyWaits:
			if page.Next.Href = "/machines/new?machine=" + id; m.HostKey == core.HostKeyApproved {
				page.Next = Segment{} // decided, so that a check of the access is what comes next
			}
		case core.TroubleKeyChanged, core.TroubleNotSetUp:
		default:
			page.Next = Segment{Text: "Repair the access", Href: machineHref(id) + "/access"}
			if part == partAccess {
				page.Next = Segment{}
			}
		}
	}
	page.tabs(part, q)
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

// head fills the line below the name.
func (p *machinePage) head(now time.Time) {
	m := p.Machine
	switch {
	case m.Kind == core.AccessWeb:
		if at := p.named(); at != "" {
			p.Facts = append(p.Facts, Pair{Text: core.Visible(at, 200), Mono: true})
		}
		p.Facts = append(p.Facts, Pair{Text: "Web address, header only"})
	case m.OS != "":
		p.Facts = append(p.Facts, Pair{Text: core.Visible(m.OS, 80)})
	}
	if m.Kind != core.AccessWeb {
		p.Facts = append(p.Facts, Pair{Text: core.Visible(m.Address(), 200), Mono: true})
	}
	if p.Trouble == core.TroubleNone && !m.LastGoodScanAt.IsZero() {
		p.Facts = append(p.Facts, Pair{Text: "Checked " + moment(now, m.LastGoodScanAt) + " UTC"})
	}
}

func (p *machinePage) tabs(part string, q machineQuery) {
	base := machineHref(p.ID)
	at := func(suffix string) string { return address(base+suffix, q.url) }
	access := Tab{Text: "Access", Href: at("/access"), Current: part == partAccess}
	switch {
	case p.Trouble != core.TroubleNone && p.Trouble != core.TroubleRepaired:
		access.Attend = "not read"
	case len(p.Machine.Access.Lost) > 0:
		access.Attend = "less than before"
	}
	p.Tabs = Tabs{Label: "Parts of this machine", Items: []Tab{{Text: "Findings", Href: at(""), Current: part == partFindings, N: p.Open, Zero: true}, access, {Text: "Scans", Href: at("/scans"), Current: part == partScans}}}
	if p.Operator {
		p.Tabs.Items = append(p.Tabs.Items, Tab{Text: "Settings", Href: at("/edit"), Current: part == partSettings})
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

// machineAnswer is the state of the machine in one or two sentences.
func (s *Server) machineAnswer(ctx context.Context, r *Request, page *machinePage, g core.MachineGroup, waiting bool) error {
	m, now := page.Machine, r.Now
	kept := "Nothing is known about its flaws."
	open := openIn(g)
	if open > 0 {
		kept = plural(open, "1 finding from that scan stays open.", "%s findings from that scan stay open.")
	} else if g.Findings > 0 {
		kept = plural(g.Findings, "1 finding from that scan is under an exception.", "%s findings from that scan are under exceptions.")
	} else if !m.LastGoodScanAt.IsZero() {
		kept = "That scan found nothing, and nothing is known since."
	}
	issue, trouble := issueOf(m)
	say := ""
	if trouble {
		say = whatHappened(now, issue)
	}
	if waiting && trouble && issue.Trouble != core.TroubleLogin && m.HostKey == core.HostKeyApproved {
		say = "Its next scan is waiting."
		if m.LastGoodScanAt.IsZero() {
			say = "Its first scan is waiting."
		}
	}
	switch {
	case !m.Enabled:
		page.Lead, page.Answer = "Its scans are paused.", "No schedule takes it. "+kept
		if m.LastGoodScanAt.IsZero() {
			page.Answer = "No schedule takes it, and it was never checked."
		}
		return nil
	case trouble && m.LastGoodScanAt.IsZero():
		page.Lead, page.Answer = "Never checked.", say+" "+kept
		return nil
	case trouble:
		page.Lead, page.Answer = "Not checked since "+longDay(m.LastGoodScanAt)+".", say+" "+kept
		if c := m.Containers; c.Open() {
			page.Answer += " That scan said about containers: " + core.Visible(c.Text(), 600)
		}
		return nil
	}
	worst, gap := worstOf(g), m.VersionText()
	if m.Versions != nil {
		gap = m.Versions.Text()
	}
	gap = strings.TrimSpace(gap + " " + core.Visible(m.Containers.Text(), 600))
	defer func() {
		if gap != "" {
			page.Answer = strings.TrimSpace(page.Answer + " " + gap)
		}
		if old := core.OldProgramsText(m.OldPrograms); old != "" {
			page.Answer = strings.TrimSpace(page.Answer + " " + old)
		}
	}()
	page.Shown = string(worst)
	fixes, err := s.opts.Services.Findings.Fixes(ctx, r.Principal, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Machines: []string{m.ID}, FixKinds: []core.FixKind{core.FixUpdate}}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	closes := 0
	for _, f := range fixes.Items {
		closes += f.Findings
	}
	updates := ""
	switch n := len(fixes.Items); {
	case n == 0:
	case closes == open && open == 1:
		updates = " 1 update closes it."
	case closes == open:
		updates = " " + plural(n, "1 update closes", "%s updates close") + " all " + num(open) + "."
	default:
		updates = " " + plural(n, "1 update closes", "%s updates close") + " " + num(closes) + " of them."
	}
	if k := g.Findings - open; k > 0 && open > 0 {
		updates += " " + plural(k, "1 more is under an exception.", "%s more are under exceptions.")
	}
	exposed, version := g.Verdicts[model.VerdictExposed], g.Verdicts[core.ExposedByVersion]
	switch worst {
	case "":
		page.Shown, page.Lead = "nothing", "Nothing open."
		page.Answer = "The last scan found no flaw that the detection content knows."
		if gap != "" { // no green mark for a machine that was compared in part
			page.Shown, page.Lead = "", "Nothing open in what could be compared."
			page.Answer = ""
			if m.VersionState == core.VersionUndecided {
				page.Lead = "Not decided."
			}
		}
		if g.Findings > 0 {
			page.Answer = plural(g.Findings, "1 finding is open, and an exception covers it.", "%s findings are open, and exceptions cover all of them.")
		}
	case model.VerdictExposed:
		page.Lead = "Exposed."
		known, err := s.opts.Services.Findings.Total(ctx, r.Principal, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Machines: []string{m.ID}, KEV: ptr(true), Verdicts: []model.Verdict{model.VerdictExposed}})
		if err != nil {
			return err
		}
		if open == 1 {
			page.Answer = "1 finding is open."
			if known.N > 0 {
				page.Answer = "1 finding is open, on a flaw that attackers are known to use."
			}
		} else {
			page.Answer = num(exposed) + " of " + num(open) + " open findings " + map[bool]string{true: "is", false: "are"}[exposed == 1] + " exposed"
			if known.N > 0 {
				page.Answer += ", " + num(known.N) + " on " + map[bool]string{true: "a flaw", false: "flaws"}[known.N == 1] + " that attackers are known to use"
			}
			if version > 0 {
				page.Answer += ", " + plural(version, "1 more is", "%s more are") + " exposed by version alone"
			}
			page.Answer += "."
		}
		page.Answer += updates
	case model.VerdictPotential:
		page.Lead, page.Answer = "Potential.", "The web server names a version with a known flaw. Only a login can show whether it is fixed."
	default:
		page.Lead = core.VerdictLabel(worst) + "."
		page.Answer = plural(open, "1 finding is open.", "%s findings are open.") + updates
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

// ---------- findings ----------

const rowsOfUpdate = 3

func (s *Server) machineFindings(r *Request, page *machinePage) (*machineFindings, error) {
	ctx, p, services, m, now := r.Context(), r.Principal, s.opts.Services, page.Machine, r.Now
	out := &machineFindings{Tags: m.Tags, Notes: m.Notes, State: accessMark(m)}
	// The way in is prepared, and a scan is on its way: nobody has to do
	// anything now.
	waits := page.Working != nil && page.Working.Running && page.Working.Href != "" && m.HostKey == core.HostKeyApproved &&
		(page.Trouble == core.TroubleNotSetUp || page.Trouble == core.TroubleKeyWaits || page.Trouble == core.TroubleNeverScanned)
	if waits {
		out.State.Text = "First scan waits"
		if !m.LastGoodScanAt.IsZero() {
			out.State.Text = "Next scan waits"
		}
	}
	query := url.Values{"group": {byMachine}, "machine": {m.ID}}
	out.List = query.Encode()
	if page.Trouble != core.TroubleNone && !m.LastGoodScanAt.IsZero() {
		out.Old = longDay(m.LastGoodScanAt)
	}
	filter := core.FindingFilter{States: listStates(), Machines: []string{m.ID}}
	groups, err := services.Findings.Fixes(ctx, p, filter, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	for i, g := range groups.Items {
		x := fixRows{ID: "u-" + itoa(i+1), Name: core.Visible(g.Fix.Package, 80), Href: "/fixes/" + g.Key, Version: core.Visible(g.FixedVersion, 120), KEV: g.KEV, N: g.Findings, Closes: g.Kind == core.FixUpdate}
		if !x.Closes || x.Name == "" {
			x.Href, x.Version, x.Name = "", "", core.FixKindLabel(g.Kind)
			x.Note = core.Visible(g.Fix.Package, 80)
			if of := g.Service(); g.Kind == core.FixSubscription && of != "" {
				x.Name = "The fix is only in " + of
			}
			if g.Kind == core.FixBuild {
				x.Name, x.Note = "No fixed version known", "another build than the vendor data is for"
			} else if slices.Contains([]core.FixKind{core.FixRestart, core.FixStop, core.FixUnread, core.FixDisputed, core.FixNewer, core.FixLivePatch}, g.Kind) {
				x.Note = ""
				if g.Kind == core.FixRestart && g.Kernel() {
					x.Note = "the new kernel is installed"
				}
			} else if g.Kind == core.FixUnknown && x.Note != "" {
				x.Name = "The vendor has not decided yet"
			} else if g.Kind == core.FixUnknown || g.Kind == "" {
				x.Name, x.Note = "No fixed version known", "no vendor data for this release"
				if m.Kind == core.AccessWeb {
					x.Note = "only the banner was read"
				}
			}
		}
		one := filter
		one.FixKey = g.Key
		limit := core.MaxPageSize
		if g.Findings > rowsOfUpdate+2 {
			limit = rowsOfUpdate
		}
		if i >= 25 { // the update has a page of its own
			limit = 1
		}
		list, err := services.Findings.List(ctx, p, one, core.SortFindingUrgency, core.Descending, core.Page{Limit: limit})
		if err != nil {
			return nil, err
		}
		if limit == core.MaxPageSize {
			sortForWork(list.Items)
		}
		for _, f := range list.Items {
			x.Rows = append(x.Rows, findingRow{Finding: f, Now: now, Href: address("/findings/"+f.ID, query), Due: newDue(now, f), Pick: page.Operator})
		}
		if x.More = g.Findings - len(list.Items); x.More > 0 {
			x.MoreHref = address("/findings", url.Values{"machine": {m.ID}, "fix": {g.Key}, "group": {byNothing}})
		}
		out.Groups = append(out.Groups, x)
	}
	if len(out.Groups) == 0 {
		out.Empty = &Empty{Head: "No open finding.", Text: "A flaw that has no detection is not found.", Actions: []Button{{Href: "/findings/closed", Text: "Show closed findings"}, {Href: "/detections", Text: "What the content covers"}}}
		if last, err := services.Scans.OfMachine(ctx, p, m.ID, core.Page{Limit: 1}); err != nil {
			return nil, err
		} else if len(last.Items) > 0 && last.Items[0].Target.State == core.TargetCompleted {
			t := last.Items[0]
			if checked := count(t.Target.Evaluated, "detection was", "detections were") + " checked on this machine."; t.Target.Evaluated > 0 && page.Shown == "nothing" {
				page.Answer = checked
			} else if t.Target.Evaluated > 0 { // what could not be compared stays there
				page.Answer = strings.TrimSpace(page.Answer + " " + checked)
			}
			looked := "The last scan checked " + count(t.Target.Evaluated, "detection", "detections") + " here, "
			if t.Target.Evaluated == 0 {
				looked = "No detection got an answer from the last scan, "
			}
			out.Empty.Text = looked + moment(now, t.Target.FinishedAt) + " UTC, with detection content " + num(t.Scan.ContentVersion) + ". A flaw that has no detection is not found."
		}
		if m.LastGoodScanAt.IsZero() {
			out.Empty = &Empty{Head: "There is nothing to show yet.", Text: "Provaset has never looked inside this machine. An empty list says nothing about it."}
			if waits {
				out.Empty.Actions = []Button{{Href: page.Working.Href, Text: page.Working.Link}}
			} else if page.Trouble != core.TroubleNeverScanned && page.Operator {
				out.Empty.Actions = []Button{{Href: machineHref(m.ID) + "/access", Text: "See what is missing"}}
			}
		}
	} else if page.Operator {
		out.Bulk = &Bulk{Many: "findings", Actions: []Option{{Value: "again", Text: "Check again"}, {Value: "owner", Text: "Set owner"}, {Value: "due", Text: "Set due date"}, {Value: "note", Text: "Add note"}, {Value: "accept", Text: "Accept risk"}}}
	}
	out.Way = []Pair{{Name: "Reached by", Text: kindLabel(m)}}
	if m.Kind == core.AccessSSH {
		host, port := m.Address(), "22"
		if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") {
			port = core.Visible(host[i+1:], 10)
		}
		out.Way = append(out.Way, Pair{Name: "Account", Text: core.Visible(m.Account(), 60), Mono: true}, Pair{Name: "Port", Text: port}, s.keyPair(page))
	}
	next, err := services.Machines.NextScans(ctx, p, m.ID)
	if err != nil {
		return nil, err
	}
	plan := Pair{Name: "Schedule", Text: "In none", None: true, Sub: "somebody has to start its scans"}
	if len(next) > 0 {
		plan = Pair{Name: "Schedule", Text: core.Visible(next[0].Name, 80), Sub: "switched off"}
		if page.Operator {
			plan.Href = "/schedules/" + next[0].ScheduleID
		}
		if !next[0].NextRunAt.IsZero() {
			plan.Sub = "next on " + day(now, next[0].NextRunAt) + ", " + next[0].NextRunAt.UTC().Format("15:04") + " UTC"
		}
	}
	out.Plan = []Pair{plan, {Name: "Added", Text: longDay(m.CreatedAt), Sub: "by " + core.Visible(m.CreatedBy.Name, 60)}}
	return out, nil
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
	switch {
	case err == nil:
		out.Result = &result
		for _, x := range result.Sources {
			out.Sources = append(out.Sources, newSourceRow(x, ecosystemOf(m.OS)))
			if !x.Read {
				out.Unread++
			}
		}
		if page.Trouble != core.TroubleNone && len(out.Sources) > 0 {
			out.From = longDay(cmp.Or(m.LastGoodScanAt, result.CheckedAt))
		}
	case !errors.Is(err, core.ErrNotFound):
		return nil, err
	}
	switch m.Kind {
	case core.AccessWeb:
		out.Cannot = points("close", "Which package is installed, and whether the vendor has put the fix into an older version number", "Settings, services and ports of the machine", "Anything about software that the web server does not name")
	case core.AccessRootfs:
		out.Cannot = points("close", "What runs and which ports are open. Nothing is started from a mounted file system", "Settings that a service got on its command line", "Software inside containers")
	default:
		out.Cannot = points("close", "Files that only root may read. They are listed by name when a detection needs them", "Software inside containers that run on the machine",
			"Libraries of programming languages, and programs that were built by hand outside the usual directories", "A server that was started with another settings file than the default one")
	}
	if page.Trouble != core.TroubleNone && page.Trouble != core.TroubleNeverScanned && page.Trouble != core.TroubleOutdated && page.Trouble != core.TroubleRepaired {
		if out.Repair, err = s.repairOf(ctx, r, page); err != nil {
			return nil, err
		}
	}
	if len(m.Access.Lost) > 0 && page.Trouble == core.TroubleNone {
		if out.Lost, err = s.lostFacts(ctx, r, m, result); err != nil {
			return nil, err
		}
	}
	if m.Kind == core.AccessWeb {
		return out, nil
	}
	if page.Trouble != core.TroubleNone && !m.LastScanAt.IsZero() || len(m.Access.Lost) > 0 {
		list, err := services.Scans.OfMachine(ctx, p, m.ID, core.Page{Limit: nightCount})
		if err != nil {
			return nil, err
		}
		out.Nights = newNights(now, list.Items)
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
			out.KeyBy = "approved on " + longDay(k.DecidedAt) + " by " + core.Visible(k.DecidedBy.Name, 60)
		}
	}
	addr := m.Address()
	if !strings.Contains(strings.TrimPrefix(addr, "["), ":") {
		addr += ":22"
	}
	key := s.keyPair(page)
	key.Name = "SSH key"
	last := longDay(m.LastGoodScanAt)
	out.Login = []Pair{{Name: "Account", Text: core.Visible(m.Account(), 60), Mono: true}, key, {Name: "Address", Text: core.Visible(addr, 200), Mono: true}, {Name: "Last login", Text: cmp.Or(last, "Never")}}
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
		return &repair{Head: "The host key changed", Text: "The machine shows another identity than the one that was approved. Provaset ended the connection before the login.", Main: Segment{Text: "Compare the two keys", Href: machineHref(m.ID) + "/host-key"}}, nil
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
		out.Head, out.Journal = "Repair the login", true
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
			out.Other = Segment{Text: "Install another key", Href: "/machines/new?machine=" + m.ID + "&step=key"}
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

// lostFacts says what each lost fact costs, and how to get it back.
func (s *Server) lostFacts(ctx context.Context, r *Request, m core.Machine, result core.AccessResult) ([]LostFact, error) {
	list, err := s.opts.Services.Findings.List(ctx, r.Principal, core.FindingFilter{States: listStates(), Machines: []string{m.ID}}, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	var out []LostFact
	for i, fact := range m.Access.Lost {
		if i == 10 {
			break
		}
		x := LostFact{Fact: fact, Name: sourceName(fact), Since: day(r.Now, m.Access.Since), Until: day(r.Now, m.Access.ReadUntil)}
		for _, u := range result.Unknown {
			if u.Path == fact || model.UnknownCovers(u.Path, fact) {
				x.Reason = core.Visible(u.Reason, 300)
			}
		}
		for _, y := range result.Sources {
			if y.Fact == fact || strings.HasPrefix(fact, y.Fact+".") {
				x.Detections = y.Detections
			}
		}
		for _, f := range list.Items {
			if len(x.Findings) < 5 && (slices.Contains(x.Detections, f.DetectionID) || slices.ContainsFunc(f.MissingFacts, func(m string) bool { return m == fact || model.UnknownCovers(fact, m) })) {
				x.Findings = append(x.Findings, Segment{Text: core.Visible(f.DetectionID, 60), Href: "/findings/" + f.ID})
			}
		}
		x.Commands, x.Text = openAgain(m.Account(), fact)
		out = append(out, x)
	}
	return out, nil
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
	out := &nights{Strip: Strip{Class: "nights"}}
	for i := len(list) - 1; i >= 0; i-- {
		x := list[i]
		at := scanStart(x.Scan)
		class, word := "", "read as before"
		switch {
		case !x.Target.State.Ended():
			continue
		case x.Target.State != core.TargetCompleted:
			class, word = "n", "not checked"
		case len(x.Target.Lost) > 0:
			class, word = "less", "read less well"
		}
		n[class]++
		out.Strip.Ticks = append(out.Strip.Ticks, Tick{Class: class, Title: day(now, at) + ": " + word})
	}
	if len(out.Strip.Ticks) == 0 {
		return nil
	}
	words := num(n[""]) + " read as before"
	if n["less"] > 0 {
		words += ", " + num(n["less"]) + " read less well"
	}
	if n["n"] > 0 {
		words += ", " + num(n["n"]) + " not checked"
	}
	total := len(out.Strip.Ticks)
	out.Strip.Label = "The last " + count(total, "scan", "scans") + ": " + words
	first, last := scanStart(list[len(list)-1].Scan), scanStart(list[0].Scan)
	out.Text = day(now, first) + " to " + day(now, last) + ", one mark per scan. " + words + "."
	if len(n) > 1 || n[""] == 0 {
		if n[""] > 0 {
			out.Key = append(out.Key, TickKey{Text: "Read as before"})
		}
		if n["less"] > 0 {
			out.Key = append(out.Key, TickKey{Class: "less", Text: "Read less well"})
		}
		if n["n"] > 0 {
			out.Key = append(out.Key, TickKey{Class: "n", Text: "Not checked"})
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
		why := "it is named there"
		if x.All {
			why = "it takes all machines"
		} else if x.Tag != "" {
			why = "the tag " + core.Visible(x.Tag, 60)
		}
		out.Next = append(out.Next, name, at, Pair{Name: "Takes the machine because of", Text: why})
		if x.All {
			out.Next[len(out.Next)-1] = Pair{Name: "Takes", Text: "All machines"}
		}
	}
	return out, nil
}

func newMachineScanRow(now time.Time, x core.MachineScan) machineScanRow {
	t := x.Target
	at := cmp.Or(t.FinishedAt, scanStart(x.Scan))
	row := machineScanRow{Href: "/scans/" + x.Scan.ID, When: day(now, at) + ", " + at.UTC().Format("15:04"), By: startedBy(x.Scan, x.Schedule), Result: Mark{Text: "Checked", Icon: "check"}, More: x.Changed - 1}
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
			row.Result = Mark{Text: "Read less well", Icon: "no-read", Kind: "attend"}
		}
	case core.TargetCancelled:
		row.Result = Mark{Text: "Cancelled", Icon: "close"}
	case core.TargetSkipped:
		row.Result = Mark{Text: "Not started in time", Icon: "no-read", Kind: "attend"}
	case core.TargetInterrupted:
		row.Result = Mark{Text: "Interrupted", Icon: "alert", Kind: "attend"}
	default:
		row.Result = Mark{Text: "Not checked", Icon: "no-read", Kind: "attend"}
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
	}
	return core.Visible(x.RequestedBy.Name, 60)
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
	return v
}

var machineShared = []Shared{{Key: "mname", Words: "the name"}, {Key: "mowner", Words: "the owner"}, {Key: "mtags", Words: "the tags"}, {Key: "importance", Words: "the importance"},
	{Key: "internet", Words: "whether the internet reaches it"}, {Key: "mnote", Words: "the note"}, {Key: "mkey", Words: "the key"}, {Key: "enabled", Words: "whether it is scanned", Box: true}}

func (s *Server) machineForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	page, err := s.machineHead(r, partSettings)
	if err != nil {
		return err
	}
	ctx, m := r.Context(), page.Machine
	if form == nil {
		form = NewForm(machineValues(m)).Stored(machineValues(m), machineShared)
	}
	x := &machineSettings{Form: form, Enabled: form.Is("enabled", "yes")}
	form.Name("mname", "name", "the name")
	form.Name("mowner", "owner", "the owner")
	form.Name("mtags", "tags", "the tags")
	form.Name("mnote", "notes", "the note")
	form.Name("mkey", "credential", "the key")
	x.Name = form.Field(Field{ID: "mname", Label: "Name", MaxLength: core.MaxMachineName, Hint: "Shown in lists and reports. At most " + itoa(core.MaxMachineName) + " characters."})
	if x.Owner, err = s.ownerInput(ctx, r, form, "mowner", "Findings take it over, unless they have their own."); err != nil {
		return err
	}
	x.Tags = form.Field(Field{ID: "mtags", Label: "Tags", Hint: "Separated by commas. Schedules use them."})
	x.Note = form.Field(Field{ID: "mnote", Label: "Note", Type: "area", Rows: 2, MaxLength: core.MaxNotes})
	x.Importance, x.Internet = importanceChoices(form, string(m.Importance)), internetChoices(form, string(m.Internet))
	x.Way = []Pair{{Name: "Address", Text: core.Visible(m.Address(), 200), Mono: true}}
	if m.Kind == core.AccessSSH {
		host, port := m.Address(), "22"
		if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") && !strings.Contains(host[:i], ":") {
			host, port = host[:i], host[i+1:]
		}
		x.Way = []Pair{{Name: "Address", Text: core.Visible(host, 200), Mono: true}, {Name: "Port", Text: core.Visible(port, 10), Mono: true}, {Name: "Account", Text: core.Visible(m.Account(), 60), Mono: true}}
		keys, err := s.credentialList(ctx, r)
		if err != nil {
			return err
		}
		options := keyOptions(keys)
		if m.CredentialID == "" {
			options = append([]Option{{Value: "", Text: "None yet"}}, options...)
		}
		f := form.Field(Field{ID: "mkey", Label: "SSH key", Type: "select", Options: options, Hint: "Its public half has to be on the machine before you change this."})
		x.Key = &f
	}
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
	if !form.Rebase(machineValues(m), machineShared) {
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
	Kept     string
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
	page := machineRemovePage{Machine: m, Host: newHost(m.Name, machineHref(id)), Findings: g.Findings, Exposed: g.Verdicts[model.VerdictExposed], Form: form, Reason: removeReason(form), Kept: "Its history" + s.historyKept()}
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
