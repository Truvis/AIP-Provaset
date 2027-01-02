package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The page of one machine: a head that says what it is and how bad it stands, and four tabs.
// What to fix has the rows and the numbers of the list of vulnerabilities, software and
// services are what the last good scan saw, and the history is one time line.

// The tabs, as the end of the address.
const (
	tabVulns    = ""
	tabSoftware = "/software"
	tabServices = "/services"
	tabHistory  = "/history"
)

// machineTop is the head of a machine: the template "machine-top".
type machineTop struct {
	ID, Name, Icon, Href string
	Facts                []machineFact
	State                []string // when it was scanned, and what keeps the numbers from being all
	Pill                 string   // not scanned, not compared, paused
	Mid                  *Scale
	Tabs                 []machineTab
	Edit, Scan           bool
	// Next stands in the place of "Scan now" when something else comes first.
	Next *Button
	// Running is the scan that has it now.
	Running *Result
	// Notes are what somebody has to know before reading on: why it was not scanned, and why
	// a list can have holes. The tabs that say what is open show them.
	Trouble *Result
	Notes   []string

	machine core.Machine
	vulns   core.MachineVulns
	have    core.MachineContents
}

// Long is true for a name that needs more than one line in large letters.
func (t *machineTop) Long() bool { return len([]rune(t.Name)) > 28 }

// Top is the head, for the template that every tab begins with.
func (t *machineTop) Top() *machineTop { return t }

type machineFact struct {
	Text string
	Mono bool
}

type machineTab struct {
	Text, More, Href string
	N                string
	Current          bool
}

// machineTopOf reads what every tab of a machine has.
func (s *Server) machineTopOf(r *Request, tab string) (*machineTop, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return nil, err
	}
	t := &machineTop{ID: id, Name: core.Visible(m.Name, core.MaxMachineName), Icon: machineIcon(m.Kind, m.OS), Href: machineHref(id), machine: m}
	on, err := services.Vulnerabilities.OnMachines(ctx, p, []string{id})
	if err != nil {
		return nil, err
	}
	t.vulns = on[id]
	if t.have, err = services.InUse.Contents(ctx, p, id); err != nil {
		return nil, err
	}
	scan, step, err := s.runningOf(r, id, core.KindScan)
	if err != nil {
		return nil, err
	}
	line := core.LineOf(m)
	operator := p.Roles.Has(core.RoleOperator)
	t.Edit = operator
	t.facts(r.Now, line)
	t.trouble(r.Now, line, operator)
	t.Scan = operator && m.Enabled && scan == nil && t.Next == nil
	if scan != nil {
		t.Running = &Result{Icon: "scans", Lead: "Scanning " + shortName(m.Name), Text: "Started " + atTime(r.Now, cmp.Or(scan.StartedAt, scan.CreatedAt)), Bar: true, Follow: true, Percent: max(0, int(step)-1) * 100 / len(core.ScanSteps())}
		if step == core.PhaseNone {
			t.Running.Lead = shortName(m.Name) + " waits for its turn"
		}
		if s.mayOpen(p, "/scans/"+scan.ID) {
			t.Running.Href, t.Running.Link = "/scans/"+scan.ID, "Open the scan"
		}
	}
	t.tabs(tab)
	return t, nil
}

func (t *machineTop) facts(now time.Time, line core.MachineLine) {
	m := t.machine
	add := func(text string, mono bool) {
		if text != "" {
			t.Facts = append(t.Facts, machineFact{text, mono})
		}
	}
	if add(systemWord(m), false); m.Address() != m.Name {
		add(core.Visible(m.Address(), 120), true)
	}
	if m.Kind == core.AccessRootfs && m.OS != "" {
		add("Mounted disk", false)
	}
	if m.Internet == core.ReachYes {
		add("On the internet", false)
	}
	add("Owner: "+cmp.Or(core.Visible(m.Owner, 60), "nobody"), false)
	scanned := "Scanned " + atTime(now, m.LastGoodScanAt)
	switch {
	case m.LastGoodScanAt.IsZero():
		scanned = "Never scanned"
	case core.InFuture(m.LastGoodScanAt, now):
		scanned = "Nobody knows when it was scanned"
	case line.Failed() || !m.Enabled:
		scanned = "Last scanned " + onDay(now, m.LastGoodScanAt)
	}
	t.State = append(t.State, scanned)
	if c := m.Containers; c.Open() && c.Count > 0 {
		t.State = append(t.State, count(c.Count, "container", "containers")+", not scanned")
	} else if c.Open() {
		t.State = append(t.State, "Whether containers run is not known")
	}
	standing := line.Standing()
	if standing != core.StandingRead {
		t.Pill = standingWords[standing]
	}
	if hasNumbers(m, standing, t.vulns) {
		mid := newScale(t.vulns.Severities, "")
		mid.Waiting, mid.WaitingWord = t.vulns.Waiting, "Waiting"
		t.Mid = &mid
	}
}

// hasNumbers reports whether a machine shows its numbers. Zeros say that somebody has looked:
// one that was not scanned, not compared or paused has numbers only when something is known to
// be there. What a later scan could not read is not worse or better by that.
func hasNumbers(m core.Machine, standing core.MachineStanding, on core.MachineVulns) bool {
	return !m.LastGoodScanAt.IsZero() && (standing == core.StandingRead || on.Severities.Total()+on.Waiting > 0)
}

// onDay is a day in a sentence: "today, 05:02", "on 12 December".
func onDay(now, t time.Time) string {
	if daysFrom(now, t) == 0 {
		return atTime(now, t)
	}
	return "on " + longOrShort(now, t)
}

// longOrShort is a day without the year when it is this one or near.
func longOrShort(now, t time.Time) string {
	local := t.In(now.Location())
	if local.Year() != now.Year() && daysFrom(now, t) < -200 {
		return local.Format("2 January 2006")
	}
	return local.Format("2 January")
}

// machineTroubles are the words above a machine without a good last scan, and what somebody
// does about it. The step of adding that failed has the commands.
var machineTroubles = map[core.Trouble][2]string{
	core.TroubleKeyChanged:   {"It shows another host key than the one you confirmed", "Compare the keys"},
	core.TroubleKeyWaits:     {"Its host key waits for a yes", "Compare the key"},
	core.TroubleNotSetUp:     {"It is not set up yet", "Go on adding it"},
	core.TroubleNeverScanned: {"No scan has read it yet", ""},
	core.TroubleOutdated:     {"Nobody has scanned it for days", ""},
	core.TroubleRepaired:     {"The last scan failed, and the login works again", ""},
	core.TroubleLogin:        {"The login was refused", "Fix the login"},
	core.TroubleNoAnswer:     {"It did not answer", "See what to do"},
	core.TroubleRefused:      {"Its port is closed", "See what to do"},
	core.TroubleTimeout:      {"The scan did not finish in time", ""},
	core.TroublePlatform:     {"This system cannot be read", ""},
	core.TroubleNoFacts:      {"The login works, and nothing could be read", "See what to do"},
	core.TroubleOther:        {"The last scan failed", ""},
}

func (t *machineTop) trouble(now time.Time, line core.MachineLine, operator bool) {
	m := t.machine
	older := ""
	if !m.LastGoodScanAt.IsZero() {
		if older = "What stands here is from " + longOrShort(now, m.LastGoodScanAt) + "."; core.InFuture(m.LastGoodScanAt, now) {
			older = ""
		}
	}
	if !m.Enabled {
		t.Trouble = &Result{Icon: "clock", Lead: "Nobody scans it", Text: older}
		if !m.DisabledAt.IsZero() {
			t.Trouble.Lead += " since " + longOrShort(now, m.DisabledAt)
		}
		if operator {
			t.Trouble.Href, t.Trouble.Link = t.Href+"/edit", "Edit"
		}
	} else if line.Trouble != core.TroubleNone {
		words := machineTroubles[line.Trouble]
		if line.Trouble == core.TroubleKeyWaits && !m.LetIn() { // the key is one of the steps, and not the first one
			words = machineTroubles[core.TroubleNotSetUp]
		}
		if keyDecided(m, line.Trouble) {
			words = [2]string{"Somebody has decided about its host key since the last scan", ""}
			older = strings.TrimSpace("The next scan tries the login again. " + older)
		}
		if line.Trouble == core.TroubleOutdated && core.InFuture(m.LastGoodScanAt, now) {
			words[0] = "Nobody knows how old the last scan is. Its time is still to come, so the clock of this server was wrong"
		}
		t.Trouble = &Result{Icon: "alert", Lead: words[0], Text: older}
		switch {
		case m.Kind == core.AccessWeb && m.LastError != "":
			x := webProblem(m.LastError)
			t.Trouble.Lead, words[1] = x.Lead, "See what to do"
		case line.Trouble == core.TroubleOther || line.Trouble == core.TroublePlatform:
			t.Trouble.Text = strings.TrimSpace(core.Visible(m.LastError, 200) + " " + older)
		}
		if words[1] != "" && operator && m.Kind != core.AccessRootfs {
			step := ""
			switch line.Trouble {
			case core.TroubleKeyChanged:
				t.Trouble.Href = "/settings/logins/host-keys/" + m.ID
			case core.TroubleLogin, core.TroubleNoAnswer, core.TroubleRefused, core.TroubleNoFacts, core.TroubleOther, core.TroubleTimeout:
				step = stepAccess
			}
			t.Trouble.Href, t.Trouble.Link = cmp.Or(t.Trouble.Href, wizardHref(m.ID, step)), words[1]
			if line.Trouble == core.TroubleKeyChanged || line.Trouble == core.TroubleKeyWaits || line.Trouble == core.TroubleNotSetUp { // a scan would fail before it began
				t.Next = &Button{Href: t.Trouble.Href, Text: words[1], Icon: "key", Main: true}
			}
		}
	}
	if m.LastGoodScanAt.IsZero() {
		return
	}
	note := func(text string) {
		if text != "" {
			t.Notes = append(t.Notes, core.Visible(text, 600))
		}
	}
	if m.Versions != nil {
		note(m.Versions.Text())
	} else {
		note(m.VersionText())
	}
	if c := m.Containers; c.Open() && c.Count == 0 {
		note(c.Text())
	}
	note(core.OldProgramsText(m.OldPrograms))
}

// keyDecided: the last scan stopped at a key that waited, and it does not wait any more.
func keyDecided(m core.Machine, t core.Trouble) bool {
	return t == core.TroubleKeyWaits && m.HostKey == core.HostKeyApproved
}

func (t *machineTop) tabs(current string) {
	tab := func(text, more, at string, n int) {
		x := machineTab{Text: text, More: more, Href: t.Href + at, Current: at == current}
		if n >= 0 {
			x.N = num(n)
		}
		t.Tabs = append(t.Tabs, x)
	}
	vulns, software, services := -1, -1, -1
	if t.Mid != nil {
		vulns = t.vulns.Severities.Total() + t.vulns.Waiting
	}
	if inv := t.have.Inventory; t.have.Measured && inv != nil {
		all := servicesOf(t.machine, inv)
		software, services = len(inv.Packages), len(all.Ports)+len(all.Others)
	}
	tab("Vulnerabilities", "", tabVulns, vulns)
	tab("Software", "", tabSoftware, software)
	tab("Services", " and ports", tabServices, services)
	tab("History", "", tabHistory, -1)
}

// machineVulnsPage is the data of areas/machines/machine-vulns.html.
type machineVulnsPage struct {
	*machineTop
	Filters Filters
	Rows    []vulnRow
	Waits   *vulnWaits
	Nothing string
	Foot    PageOf
	Start   *Empty
	// AttacksMissing says why "used in attacks" is not known.
	AttacksMissing string
}

func (machineVulnsPage) Place() string { return "/machines" }

// machineShow is the first tab: what to fix on the machine.
func (s *Server) machineShow(w http.ResponseWriter, r *Request) error {
	top, err := s.machineTopOf(r, tabVulns)
	if err != nil {
		return err
	}
	page := &machineVulnsPage{machineTop: top}
	f, q, err := readVulnQuery(r)
	if err != nil {
		// Before design A the address of a machine carried the filter and the sorting of the
		// list that it was opened from. A link of then opens the machine.
		if _, no := readMachineQuery(r.URL.Query()); no != nil {
			return err
		}
		f, q = core.VulnFilter{}, url.Values{}
	}
	// The machine is the one of the page. Of other machines this page says nothing.
	delete(q, "machine")
	delete(q, "owner")
	delete(q, "tag")
	f.Machine, f.Owner, f.Tag = top.ID, "", ""
	ctx, p := r.Context(), r.Principal
	list, err := s.opts.Services.Vulnerabilities.List(ctx, p, f, pageNumber(r.URL.Query()))
	if err != nil {
		return err
	}
	if len(q) == 0 && list.Total+list.WaitsTotal == 0 {
		if page.Start = top.nothing(list.Numbers.Accepted); list.Numbers.Accepted > 0 {
			n := list.Numbers.Accepted
			page.Start.Actions = append(page.Start.Actions, Button{Href: address(top.Href, url.Values{"st": {string(core.VulnAccepted), string(core.VulnFalseAlarm)}}), Text: count(n, "decision", "decisions"), Small: true})
		}
		return s.Render(w, r, http.StatusOK, "machine-vulns", top.Name, page)
	}
	if list.AttacksMissing != "" {
		page.AttacksMissing = sentence(core.AttacksMissingText(list.AttacksMissing))
	}
	here := listQuery{path: top.Href, q: q}
	if page.Filters, err = s.vulnFilters(ctx, r, here, list); err != nil {
		return err
	}
	for _, v := range list.Items {
		page.Rows = append(page.Rows, top.vulnRow(r.Now, v))
	}
	if list.Total > core.VulnPageSize {
		page.Foot = here.pageOf(list.Page, core.VulnPageSize, len(list.Items), list.Total)
	}
	if list.Total+list.WaitsTotal == 0 {
		page.Nothing = top.Href
	}
	waitsOnly := list.WaitsOnly || len(f.Kinds) == 1 && f.Kinds[0] == core.VulnWaits
	if waitsOnly { // the rows are those that wait, because nothing else is there
		page.Waits = &vulnWaits{Total: list.Total, Rows: page.Rows, Words: waitWords(list.Total, list.WaitsFor), Open: true}
		if page.Rows = nil; len(q["sev"]) == 0 { // the head has zeros and "2 Waiting", and so has the list
			page.Filters.Chips = nil
		}
	} else if list.WaitsTotal > 0 { // on every page: the head counts them, and somebody looks for them
		page.Waits = &vulnWaits{Total: list.WaitsTotal, Applies: list.WaitsApply, Open: len(list.Items) == 0 || q.Get("waits") != "", Words: waitWords(list.WaitsTotal, list.WaitsFor)}
		for _, v := range list.Waits {
			page.Waits.Rows = append(page.Waits.Rows, top.vulnRow(r.Now, v))
		}
		if list.WaitsTotal > len(list.Waits) {
			page.Waits.All = here.with("kind", string(core.VulnWaits))
		}
	}
	return s.Render(w, r, http.StatusOK, "machine-vulns", top.Name, page)
}

// vulnRow is a row whose link keeps the machine.
func (t *machineTop) vulnRow(now time.Time, v core.Vulnerability) vulnRow {
	x := newVulnRow(now, v)
	x.Href = vulnHrefOn(v.Key, t.ID)
	return x
}

// nothing is what stands in the place of an empty list. A tick needs a good scan of today or
// of the last days that compared everything.
//
// accepted is how many things are there that somebody has decided to live with.
func (t *machineTop) nothing(accepted int) *Empty {
	m := t.machine
	e := &Empty{Icon: "info", Head: "Nothing read yet"}
	if t.Trouble != nil && t.Trouble.Href != "" {
		e.Actions = []Button{{Href: t.Trouble.Href, Text: t.Trouble.Link, Small: true}}
	}
	switch gap := machineGap(m); {
	case m.LastGoodScanAt.IsZero():
	case m.VersionState.Blind():
		e.Head, e.Text = "Nothing could be compared", core.VersionStateLabel(m.VersionState)
	case t.Trouble != nil:
		e.Head = "Nothing was open at the last good scan"
	case len(m.OldPrograms) > 0:
		e.Icon, e.Head = "restart", "Restart needed"
	case gap != "":
		e.Head, e.Text = "Nothing to fix in what was scanned", gap
	default:
		e.Icon, e.Head = "check", "Nothing to fix"
	}
	if accepted > 0 && strings.HasPrefix(e.Head, "Nothing to fix") {
		e.Icon, e.Head = "info", "Nothing is open but what was accepted"
	}
	return e
}

// ---------- software ----------

// machineSoftwarePage is the data of areas/machines/machine-software.html.
type machineSoftwarePage struct {
	*machineTop
	Filters Filters
	Rows    []softwareRow
	Nothing string
	Foot    PageOf
	Start   *Empty
}

func (machineSoftwarePage) Place() string { return "/machines" }

type softwareRow struct {
	Name, Sub, Version, Use string
	Runs                    bool // now
	Old                     bool // something still runs with the version before this one
	Thing                   *core.PackageThing
	Href                    string
	N, Of                   string // CVEs, as in the lists of vulnerabilities
	// None is what stands there without one: "None" only for what was compared.
	None     string
	NoneHref string
}

func (s *Server) machineSoftware(w http.ResponseWriter, r *Request) error {
	top, err := s.machineTopOf(r, tabSoftware)
	if err != nil {
		return err
	}
	page := &machineSoftwarePage{machineTop: top}
	title := top.Name + ", software"
	if !top.have.Measured || top.have.Inventory == nil {
		page.Start = top.notSeen()
		return s.Render(w, r, http.StatusOK, "machine-software", title, page)
	}
	things, err := s.opts.Services.Vulnerabilities.OnMachine(r.Context(), r.Principal, top.ID)
	if err != nil {
		return err
	}
	q, err := readTabQuery(r, "q", "is")
	if err != nil {
		return err
	}
	for _, v := range q["is"] {
		if v != "used" && v != "open" {
			return core.Invalidf("is", "There is no %q to filter by.", core.Visible(v, 40))
		}
	}
	inv := top.have.Inventory
	find := strings.ToLower(q.Get("q"))
	var rows []softwareRow
	for _, p := range inv.Packages {
		x := softwareRow{Name: core.Visible(p.Name, 120), Version: core.Visible(p.Version, 120)}
		source := cmp.Or(p.Source, p.Name)
		if p.Source != "" {
			x.Sub = "Part of " + core.Visible(p.Source, 80)
		}
		if p.InUse != "" {
			x.Use = (&model.Use{State: model.UseNow, How: p.InUse}).Words()
			x.Runs = p.InUse == model.HowRuns || p.InUse == model.HowLoaded
			if x.Old = p.Old; p.Old {
				x.Use = "The old version still runs"
			}
		}
		if thing, open := things.Packages[source]; open {
			x.Thing, x.Href = &thing, vulnHrefOn(thing.Key, top.ID)
			if x.N, x.Of = cveCount(core.Vulnerability{Kind: thing.Kind, Fix: core.Fix{Kind: thing.Fix}, CVEs: thing.CVEs}); thing.Things > 1 {
				x.Href = address(top.Href, url.Values{"q": {source}})
			}
		} else {
			x.None, x.NoneHref = top.noVulnerability(p.Name, source, things)
		}
		if find != "" && !strings.Contains(strings.ToLower(p.Name+" "+p.Source+" "+p.Version), find) || slices.Contains(q["is"], "used") && x.Use == "" || slices.Contains(q["is"], "open") && x.Thing == nil {
			continue
		}
		rows = append(rows, x)
	}
	rank := func(x softwareRow) int {
		if x.Thing == nil {
			return -1
		}
		if x.Thing.Kind == core.VulnWaits {
			return x.Thing.Severity.Rank()
		}
		return 10 + x.Thing.Severity.Rank()
	}
	slices.SortStableFunc(rows, func(a, b softwareRow) int { // the packages are in the order of their names
		return cmp.Or(rank(b)-rank(a), btoi(b.Use != "")-btoi(a.Use != ""))
	})
	here := listQuery{path: top.Href + tabSoftware, q: q}
	page.Filters = Filters{Action: here.path, Clear: here.path, Find: &Find{Name: "q", Value: q.Get("q")}, Groups: []FilterGroup{here.group("Show", "is", [2]string{"used", "In use"}, [2]string{"open", "With vulnerabilities"})}}
	page.Filters.Tokens = here.tokens(page.Filters.Groups)
	page.Filters.N = len(page.Filters.Tokens)
	at := pageNumber(r.URL.Query())
	page.Rows, page.Foot = cutRows(here, rows, at, softwareRows)
	if len(rows) == 0 {
		if page.Nothing = here.path; len(inv.Packages) == 0 {
			page.Nothing, page.Start = "", &Empty{Icon: "info", Head: "No package could be read"}
		}
	}
	if !inv.Complete {
		page.Notes = append(page.Notes, "Not everything that runs could be seen, so more can be in use.")
	}
	return s.Render(w, r, http.StatusOK, "machine-software", title, page)
}

// noVulnerability is what stands beside a package without an open one. "None" is a statement: it
// needs version data that was compared, and nothing that somebody has decided to live with.
func (t *machineTop) noVulnerability(name, source string, things core.MachineThings) (text, href string) {
	if d, decided := things.Decided[source]; decided {
		return d.Status.Label(), vulnHrefOn(d.Key, t.ID)
	}
	m := t.machine
	if m.VersionState.Blind() || m.VersionState == core.VersionUnused {
		return "Not compared", ""
	}
	if v := m.Versions; v != nil {
		if slices.ContainsFunc(v.NotChecked, func(n model.NotChecked) bool { return n.Package == source || n.Package == name }) {
			return "Not compared", ""
		}
		if v.NotCheckedN > len(v.NotChecked) { // this one can be among those that are not named
			return "Not known", ""
		}
	}
	return "None", ""
}

// softwareRows is the number of rows of a page.
const softwareRows = 25

// cutRows is one page of rows that are all there.
func cutRows[T any](here listQuery, rows []T, page, size int) ([]T, PageOf) {
	if len(rows) <= size {
		return rows, PageOf{}
	}
	page = min(max(page, 1), (len(rows)+size-1)/size)
	part := rows[(page-1)*size : min(len(rows), page*size)]
	return part, here.pageOf(page, size, len(part), len(rows))
}

// readTabQuery reads the filter of a tab. A name that nobody knows is an error, as everywhere.
func readTabQuery(r *Request, names ...string) (url.Values, error) {
	out := url.Values{}
	for name, values := range r.URL.Query() {
		if name == "page" {
			continue
		}
		if !slices.Contains(names, name) {
			return nil, core.Invalidf(name, "There is no filter with the name %q.", core.Visible(name, 40))
		}
		for _, v := range values {
			if v = strings.TrimSpace(v); v != "" && !slices.Contains(out[name], v) && len([]rune(v)) <= maxSearch {
				out[name] = append(out[name], v)
			}
		}
	}
	return out, nil
}

// notSeen is what stands on a tab of which no scan has told anything.
func (t *machineTop) notSeen() *Empty {
	m := t.machine
	e := &Empty{Icon: "info", Head: "Nothing read yet"}
	switch {
	case m.Kind == core.AccessWeb:
		e.Head, e.Text = "Not known", "A web address tells nothing about what runs behind it."
	case !m.LastGoodScanAt.IsZero():
		e.Head, e.Text = "Not read at the last scan", "The next scan looks again."
	}
	if t.Trouble != nil && t.Trouble.Href != "" {
		e.Actions = []Button{{Href: t.Trouble.Href, Text: t.Trouble.Link, Small: true}}
	}
	return e
}
