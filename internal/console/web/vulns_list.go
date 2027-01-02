package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The list of the area Vulnerabilities: one row for each thing to fix, in the order of the
// service. What waits for its maker is one line at the end that opens.

// vulnListPage is the data of areas/vulnerabilities/vulnerabilities.html.
type vulnListPage struct {
	Report  string // the address that begins a report about what the list shows
	Numbers core.VulnNumbers
	// Start stands in the place of everything when there is nothing to list, and First
	// while the first scan runs.
	Start *Empty
	First *FirstScan

	Filters Filters
	Rows    []vulnRow
	// When is the head of the last column: a day on which something was fixed is no due date.
	When string
	// WaitsOnly is true when the rows are those that wait, because nothing else is there.
	// OneMachine leaves the column of the machine out.
	WaitsOnly, OneMachine bool
	Nothing               string // clears the filter that leaves nothing
	Foot                  PageOf
	Waits                 *vulnWaits
	// AttacksMissing says why "used in attacks" is not known. Unread are machines of which
	// nobody knows what is open now.
	AttacksMissing string
	Unread         []Pair
}

// vulnWaits is the line at the end, with the rows behind it.
type vulnWaits struct {
	Total   int
	Applies int
	Words   string // "packages wait for an update from Debian"
	Rows    []vulnRow
	All     string // the list of all of them, when there are more than these
	Open    bool
}

// vulnRow is a row, here and on the dashboard.
type vulnRow struct {
	core.Vulnerability
	Href, Icon string
	On, Sub    string // its machines, and what is not current about them
	N, Of      string // the CVEs
	Who        Who
	Due        string
	Late       bool
	Pill       string // accepted, false alarm, fixed
	Since      string
}

// vulnHref is the page of a vulnerability.
func vulnHref(key string) string { return "/vulnerabilities/" + url.PathEscape(key) }

// vulnHrefOn is the same page for somebody who comes from a machine: it stands first there.
func vulnHrefOn(key, machineID string) string {
	return address(vulnHref(key), url.Values{"machine": {machineID}})
}

func newVulnRow(now time.Time, v core.Vulnerability) vulnRow {
	x := vulnRow{Vulnerability: v, Href: vulnHref(v.Key), Icon: "update", Late: v.Late(now), Since: dayIn(now, v.FirstSeenAt)}
	if x.Kind == core.VulnSetting {
		x.Icon = "settings"
	}
	x.On = onMachines(v.Names, v.Machines)
	var not []string
	if v.NotChecked > 0 {
		not = append(not, shareOf(v.NotChecked, v.Machines, "not scanned"))
	}
	if v.Paused > 0 {
		not = append(not, shareOf(v.Paused, v.Machines, "paused"))
	}
	x.Sub = sentence(strings.Join(not, ", "))
	x.N, x.Of = cveCount(v)
	x.Who = careOf(v)
	switch v.Status {
	case core.VulnAccepted, core.VulnFalseAlarm:
		x.Pill = v.Status.Label()
		if !v.Until.IsZero() {
			x.Due = "Until " + dueDay(now, v.Until)
		}
	case core.VulnFixed:
		x.Pill, x.Due = "Fixed", dayIn(now, v.FixedAt)
	default:
		x.Due = dueWord(now, v.DueAt)
	}
	return x
}

// shareOf is a number of machines beside all of them: "not scanned", or "2 not scanned".
func shareOf(n, of int, what string) string {
	if n >= of {
		return what
	}
	return num(n) + " " + what
}

// onMachines names one or two machines and counts more.
func onMachines(names []core.MachineRef, n int) string {
	var out []string
	for _, m := range names {
		out = append(out, core.Visible(m.Name, core.MaxMachineName))
	}
	if words := strings.Join(out, ", "); n == 1 && len(out) == 1 || n == 2 && len(out) == 2 && len(words) <= 26 {
		return words
	}
	return count(n, "machine", "machines")
}

// cveCount says how many CVEs apply, of how many. What was not checked is never added to
// those that apply, and without one that does, the number alone stands there.
func cveCount(v core.Vulnerability) (n, of string) {
	total := v.CVEs.Total()
	switch {
	case v.Kind == core.VulnSetting || v.Fix.Kind == core.FixRelease:
		return "", ""
	case v.Applied() > 0 && v.Applied() < total:
		return num(v.Applied()), num(total)
	}
	return num(total), ""
}

// careOf names who takes care of it, and on how many machines when it is not all of them.
func careOf(v core.Vulnerability) Who {
	w := Who{Name: core.Visible(v.Care.Assignee.Label(), 60)}
	if w.Name == "" {
		return w
	}
	if v.Care.InTask < v.Machines && v.Status != core.VulnFixed {
		w.Part = num(v.Care.InTask) + " of " + count(v.Machines, "machine", "machines")
	} else if v.Care.Others > 0 {
		w.Part = "and " + num(v.Care.Others) + " more"
	}
	return w
}

// dueDay is a day that somebody has set, in a list. It is no time, so it is the same in every
// zone. The year stands there only when it is far away.
func dueDay(now, t time.Time) string {
	switch n := days(now, t); {
	case t.IsZero():
		return ""
	case n == 0:
		return "Today"
	case n > -200 && n < 200:
		return t.UTC().Format("2 Jan")
	}
	return t.UTC().Format("2 Jan 2006")
}

// dueWord is a date until which something should be done.
func dueWord(now, t time.Time) string {
	if n := days(now, t); !t.IsZero() && n < 0 {
		return count(-n, "day", "days") + " late"
	}
	return dueDay(now, t)
}

// readVulnQuery reads the address of the list. A value that nobody knows is an error, as
// everywhere: a filter that falls away silently would show another list than it says.
func readVulnQuery(r *Request) (f core.VulnFilter, q url.Values, err error) {
	q = url.Values{}
	for name, values := range r.URL.Query() {
		if name == "page" {
			continue
		}
		if !slices.Contains([]string{"sev", "ans", "kind", "who", "st", "more", "machine", "owner", "tag", "q"}, name) {
			return f, q, core.Invalidf(name, "There is no filter with the name %q.", core.Visible(name, 40))
		}
		for _, v := range values {
			if v = strings.TrimSpace(v); v != "" && !slices.Contains(q[name], v) {
				q.Add(name, v)
			}
		}
	}
	bad := func(name, v string) { err = core.Invalidf(name, "There is no %q to filter by.", core.Visible(v, 40)) }
	for _, v := range q["sev"] {
		if l := model.Level(v); l == model.LevelUnknown || slices.Contains(rated, l) {
			f.Severities = append(f.Severities, l)
		} else {
			bad("sev", v)
		}
	}
	for _, v := range q["ans"] {
		if a := core.Answer(v); slices.Contains(core.Answers(), a) {
			f.Answers = append(f.Answers, a)
		} else {
			bad("ans", v)
		}
	}
	for _, v := range q["kind"] {
		if k := core.VulnKind(v); k == core.VulnUpdate || k == core.VulnSetting || k == core.VulnWaits {
			f.Kinds = append(f.Kinds, k)
		} else {
			bad("kind", v)
		}
	}
	for _, v := range q["who"] {
		if v == core.VulnMe || v == core.VulnNobody || core.ValidID(v) {
			f.Who = append(f.Who, v)
		} else {
			bad("who", v)
		}
	}
	for _, v := range q["st"] {
		if st := core.VulnStatus(v); slices.Contains(core.VulnStatuses(), st) {
			f.Statuses = append(f.Statuses, st)
		} else {
			bad("st", v)
		}
	}
	for _, v := range q["more"] {
		switch v {
		case "attacked":
			f.Attacked = true
		case "late":
			f.Late = true
		default:
			bad("more", v)
		}
	}
	if f.Machine = q.Get("machine"); f.Machine != "" && !core.ValidID(f.Machine) {
		bad("machine", f.Machine)
	}
	f.Owner, f.Tag, f.Query = q.Get("owner"), q.Get("tag"), q.Get("q")
	if len([]rune(f.Query)) > maxSearch {
		bad("q", f.Query)
	}
	return f, q, err
}

func (s *Server) vulnList(w http.ResponseWriter, r *Request) error {
	f, q, err := readVulnQuery(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	list, err := services.Vulnerabilities.List(ctx, p, f, pageNumber(r.URL.Query()))
	if err != nil {
		return err
	}
	page := vulnListPage{Report: reportOfList(f, q), Numbers: list.Numbers, WaitsOnly: list.WaitsOnly || len(f.Kinds) == 1 && f.Kinds[0] == core.VulnWaits}
	page.When = "Due"
	if len(f.Statuses) == 1 && f.Statuses[0] == core.VulnFixed {
		page.When = "Fixed"
	}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	if len(q) == 0 && list.Total+list.WaitsTotal+list.Numbers.Accepted == 0 {
		if page.Start, page.First, err = s.firstDays(ctx, r, state, "vuln"); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "vulnerabilities", "Vulnerabilities", page)
	}
	page.Unread = notScanned(state)
	page.OneMachine = state.Machines+state.Paused == 1
	if list.AttacksMissing != "" {
		page.AttacksMissing = sentence(core.AttacksMissingText(list.AttacksMissing))
	}
	here := listQuery{path: "/vulnerabilities", q: q}
	page.Filters, err = s.vulnFilters(ctx, r, here, list)
	if err != nil {
		return err
	}
	for _, v := range list.Items {
		page.Rows = append(page.Rows, newVulnRow(r.Now, v))
	}
	page.Foot = here.pageOf(list.Page, core.VulnPageSize, len(list.Items), list.Total)
	if list.Total <= core.VulnPageSize {
		page.Foot = PageOf{}
	}
	if list.Total+list.WaitsTotal == 0 {
		page.Nothing = "/vulnerabilities"
	}
	if list.WaitsTotal > 0 { // on every page, so that nobody takes the rows for all there is
		waits := vulnWaits{Total: list.WaitsTotal, Applies: list.WaitsApply, Open: len(list.Items) == 0 || q.Get("waits") != ""}
		for _, v := range list.Waits {
			waits.Rows = append(waits.Rows, newVulnRow(r.Now, v))
		}
		waits.Words = waitWords(list.WaitsTotal, list.WaitsFor)
		if list.WaitsTotal > len(list.Waits) {
			waits.All = here.with("kind", string(core.VulnWaits))
		}
		page.Waits = &waits
	}
	return s.Render(w, r, http.StatusOK, "vulnerabilities", "Vulnerabilities", page)
}

// waitWords names the maker when it is one for all: "packages wait for an update from Debian".
// Without one the packages of a system that nobody could compare can be among them, and of those
// nobody knows whether there is an update.
func waitWords(n int, maker string) string {
	if maker == "" {
		return plural(n, "package has no known update", "packages have no known update")
	}
	return plural(n, "package waits for an update", "packages wait for an update") + " from " + maker
}

// notScanned names what the numbers of a page do not have from today.
func notScanned(state core.DataState) (out []Pair) {
	if state.NotChecked > 0 {
		out = append(out, Pair{Text: count(state.NotChecked, "machine was not scanned", "machines were not scanned"), Href: "/settings/logins/refused"})
	}
	if state.NotCompared > 0 {
		out = append(out, Pair{Text: count(state.NotCompared, "machine could not be compared", "machines could not be compared"), Href: "/machines?st=not_compared"})
	}
	if state.Paused > 0 {
		out = append(out, Pair{Text: count(state.Paused, "machine is paused", "machines are paused"), Href: "/machines?enabled=false"})
	}
	return out
}

func (s *Server) vulnFilters(ctx context.Context, r *Request, here listQuery, list core.VulnList) (Filters, error) {
	f := Filters{Action: here.path, Clear: here.path, Chips: here.sevChips(list.Severities, rated...)}
	var answers, statuses [][2]string
	for _, a := range core.Answers() {
		answers = append(answers, [2]string{string(a), a.Word()})
	}
	for _, st := range core.VulnStatuses() {
		statuses = append(statuses, [2]string{string(st), st.Label()})
	}
	people := [][2]string{{core.VulnMe, "Me"}, {core.VulnNobody, "Nobody"}}
	names := core.AssigneeNames(list.People)
	for _, a := range list.People {
		if a.User == nil || a.User.ID != r.Principal.UserID {
			people = append(people, [2]string{idOfAssignee(a), core.Visible(names[a.Key()], 80)})
		}
	}
	more := [][2]string{{"late", "Late"}}
	if knowsAttacks(list.AttacksMissing, list.Numbers.Attacked) {
		more = append([][2]string{{"attacked", "Used in attacks"}}, more...)
	}
	f.Groups = []FilterGroup{here.group("Applies", "ans", answers...),
		here.group("What to do", "kind", [2]string{string(core.VulnUpdate), "Install an update"}, [2]string{string(core.VulnSetting), "Change a setting"}, [2]string{string(core.VulnWaits), "Wait for the maker"}),
		here.group("Assigned to", "who", people...), here.group("Status", "st", statuses...), here.group("More", "more", more...)}
	if list.WaitsOnly && len(here.q) == 0 { // what nobody can repair has no person and no date
		f.Groups = f.Groups[:1]
	}
	f.Tokens = here.tokens(f.Groups)
	f.N = len(f.Tokens)
	// What came with a link: it has no box in the menu.
	for _, name := range []string{"sev", "machine", "owner", "tag", "q"} {
		for _, v := range here.q[name] {
			f.Keep = append(f.Keep, Hidden{name, v})
			text := ""
			switch name {
			case "machine":
				m, err := s.opts.Services.Machines.Get(ctx, r.Principal, v)
				if err != nil {
					return f, err
				}
				text = "On " + core.Visible(m.Name, 60)
			case "owner":
				text = "Owner: " + core.Visible(v, 60)
			case "tag":
				text = "Tag: " + core.Visible(v, 60)
			case "q":
				text = "“" + core.Visible(v, 60) + "”"
			}
			if text != "" {
				f.Tokens = append(f.Tokens, Token{Text: text, Href: here.with(name)})
			}
		}
	}
	return f, nil
}

// firstDays is what stands in the place of numbers that nobody has yet (BUILD 6 of design A):
// no machine, no good scan, the first scan that runs, and a machine on which everything was
// read and nothing is open. icon is the one of the area.
func (s *Server) firstDays(ctx context.Context, r *Request, state core.DataState, icon string) (*Empty, *FirstScan, error) {
	may := r.Principal.Roles.Has(core.RoleOperator)
	if state.Machines+state.Paused == 0 {
		e := &Empty{Icon: icon, Head: "No machine yet"}
		if may {
			e.Actions = []Button{{Href: "/machines/new", Text: "Add a machine", Icon: "plus", Main: true}}
		}
		return e, nil, nil
	}
	if state.LastScanAt.IsZero() || state.NotChecked >= state.Machines && state.Machines > 0 {
		first, err := s.firstScan(ctx, r, state)
		if first != nil || err != nil {
			return nil, first, err
		}
	}
	switch {
	case state.Machines == 0:
		return allPaused(icon), nil, nil
	case state.NotChecked >= state.Machines:
		e := &Empty{Icon: icon, Head: "Not scanned yet", Text: "No scan has read a machine so far."}
		if !state.LastScanAt.IsZero() {
			e.Text = "The last scan did not get into any machine."
			e.Actions = append(e.Actions, Button{Href: "/settings/logins/refused", Text: "See why"})
		}
		if may {
			e.Actions = append([]Button{{Href: "/scans/new", Text: "New scan", Icon: "scans", Main: true}}, e.Actions...)
		}
		return e, nil, nil
	case state.NotChecked+state.NotCompared >= state.Machines: // the scans were good and could compare nothing
		e := &Empty{Icon: "info", Head: "Nothing could be compared", Text: "What is open on " + plural(state.NotCompared, "the machine", "%s machines") + " is not known.", Actions: []Button{{Href: "/machines", Text: "Open the machines", Icon: "machines"}}}
		return e, nil, nil
	case state.NotChecked+state.NotCompared+state.Paused > 0:
		n := state.Machines - state.NotChecked - state.NotCompared
		e := &Empty{Icon: icon, Head: "Nothing to fix on " + count(n, "machine", "machines")}
		if state.NotChecked > 0 {
			e.Text = count(state.NotChecked, "machine was not scanned", "machines were not scanned")
			e.Actions = []Button{{Href: "/settings/logins/refused", Text: "See why"}}
		}
		if state.NotCompared > 0 {
			e.Text = strings.TrimPrefix(e.Text+", "+count(state.NotCompared, "could not be compared", "could not be compared"), ", ")
			e.Actions = append(e.Actions, Button{Href: "/machines", Text: "Open the machines", Icon: "machines"})
		}
		if state.Paused > 0 {
			e.Text = strings.TrimPrefix(e.Text+", "+count(state.Paused, "is paused", "are paused"), ", ")
		}
		e.Text = sentence(e.Text) + "."
		return e, nil, nil
	}
	e := &Empty{Icon: "check", Head: "Nothing to fix", Text: "All " + num(state.Machines) + " machines were scanned."}
	if state.Machines == 1 {
		e.Text = "The machine was scanned."
	}
	gaps, err := s.gaps(ctx, r)
	if len(gaps) > 0 { // somebody has looked, and not at everything: this is no tick
		e.Icon, e.Text = "info", e.Text+" "+strings.Join(gaps, ". ")+"."
		e.Actions = []Button{{Href: "/machines", Text: "Open the machines", Icon: "machines"}}
	}
	return e, nil, err
}

// gaps are what keeps a console without a finding from saying that all is well, each as a
// short sentence. None means that every machine was read and compared in full.
func (s *Server) gaps(ctx context.Context, r *Request) (out []string, err error) {
	start, err := s.opts.Services.Start.Page(ctx, r.Principal, core.StartQuery{View: core.StartManagement, Blocks: []core.BlockID{core.BlockAnswer}})
	if err != nil {
		return nil, err
	}
	var a *core.AnswerBlock
	for _, b := range start.Blocks {
		a = cmp.Or(a, b.Answer)
	}
	if a == nil || a.Case == core.AnswerClean {
		return nil, nil
	}
	containers, err := s.containersAnywhere(ctx, r)
	if err != nil {
		return nil, err
	}
	if containers != "" {
		out = append(out, containers)
	}
	health, err := s.opts.Services.Machines.Health(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	on := func(n int) string { return " on " + count(n, "machine", "machines") }
	if n := health.PartVersionData + health.UndecidedWeb; n > 0 {
		out = append(out, "Not everything could be compared"+on(n))
	}
	if a.OldCode > 0 {
		out = append(out, "An old version still runs"+on(a.OldCode))
	}
	if a.ReadLess > 0 {
		out = append(out, "Less could be read than before"+on(a.ReadLess))
	}
	if len(out) == 0 {
		out = append(out, "Some of the detection content could not be used")
	}
	return out, nil
}

// containersAnywhere says on how many machines containers run, or may run. No scan looks into
// them, and a page that says that nothing is there has to say that.
func (s *Server) containersAnywhere(ctx context.Context, r *Request) (string, error) {
	n := 0
	for _, f := range []core.ContainerFilter{core.ContainersRun, core.ContainersNotKnown} {
		list, err := s.opts.Services.Machines.Count(ctx, r.Principal, core.MachineFilter{Enabled: new(true), Containers: f}, core.GroupNothing)
		if err != nil {
			return "", err
		}
		for _, x := range list {
			n += x.Machines
		}
	}
	if n == 0 {
		return "", nil
	}
	return "Containers on " + count(n, "machine", "machines") + " were not scanned", nil
}

// firstScan is the scan that runs when there is no result to show yet, nil without one.
func (s *Server) firstScan(ctx context.Context, r *Request, state core.DataState) (*FirstScan, error) {
	scans, p := s.opts.Services.Scans, r.Principal
	list, err := scans.List(ctx, p, core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanQueued, core.ScanRunning}}, core.Page{Limit: 1})
	if err != nil || len(list.Items) == 0 {
		return nil, err
	}
	x := list.Items[0]
	progress, err := scans.Progress(ctx, p, x.ID)
	if err != nil {
		return nil, err
	}
	out := &FirstScan{Lead: "The first scan runs", Percent: progress.Percent()}
	if !state.LastScanAt.IsZero() {
		out.Lead = "A scan runs"
	}
	at := cmp.Or(x.StartedAt, x.CreatedAt)
	on, step := count(progress.Total, "machine", "machines"), 0
	for _, t := range progress.Targets {
		if step = max(step, int(t.Step)); progress.Total == 1 {
			on = core.Visible(t.Name, 60)
		}
	}
	out.Text = on + ", started " + whenIn(r.Now, at)
	if progress.Total > 1 {
		out.Text += ", " + num(progress.Done) + " done"
	}
	out.Stages = stagesOf(step)
	return out, nil
}
