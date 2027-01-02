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
)

// The list of the area Scans: what runs on top with how far it is, then what is planned and
// what is done in one list.

// scansPage is the data of areas/scans/scans.html.
type scansPage struct {
	// Start stands in the place of everything while nothing is planned and nothing was done.
	Start *Empty
	Runs  []runCard
	More  string // scans that run or wait besides

	Filters Filters
	Rows    []scanLine
	Nothing string
	Foot    PageOf

	MayStart, MayStop bool
	Stopped           bool // nothing starts
}

// scanLine is a scan or a plan in the list.
type scanLine struct {
	Href, Name, Sub string
	// Late says that a plan could not start at its last time, and why.
	Late  string
	Start string
	State string
	Good  bool // the state is good news
	// Read of Of machines were read. Not says how many were not, in words.
	Read, Of, Not string
	// New and Fixed are "" when nobody has counted them: a scan that failed, one that was
	// made by an older version, and a plan.
	New, Fixed, Took string
}

// runCard is a scan that runs or waits for its turn.
type runCard struct {
	ID, Name, Href, By string
	Percent            int
	Read, Not, Left    int
	Took, Ahead        string
	Waits              string // why it has not begun
	Tiles              []runTile
	Few                bool
	Rest               string // machines that have no tile
	// Stop is the address of the form that ends it, "" for who may not.
	Stop string
	Own  bool // on a page of its own
}

// runTile is one machine of it.
type runTile struct {
	Name, Class, Words, Pill string
	Done                     bool
	Step                     int
	Scale                    *Scale
}

const (
	// scansOnPage is how many scans the list has on a page, and runsShown how many of those
	// that run stand above it.
	scansOnPage = 25
	runsShown   = 3
	// tilesAll is the most machines that all have a tile. Of a larger scan those have one
	// that are being read.
	tilesAll = 18
)

// The states of the list. A plan has one of them alone.
var scanStates = [][2]string{{"plan", "Planned"}, {"done", "Done"}, {"not", "Not all scanned"}, {"stop", "Stopped"}}

// statesOf are the states behind a choice. "Not all scanned" is none of them: whatever ended
// without having read every machine is in it, as the words below the number of machines say.
var statesOf = map[string][]core.ScanState{
	"done": {core.ScanCompleted, core.ScanCompletedWithErrors},
	"stop": {core.ScanCancelled},
}

var endedStates = []core.ScanState{core.ScanCompleted, core.ScanCompletedWithErrors, core.ScanFailed, core.ScanCancelled, core.ScanInterrupted}

// oldScanQuery leads a filter of before the design to the one of today.
func oldScanQuery(q url.Values) (string, bool) {
	old := false
	for _, name := range []string{"state", "is.state", "trigger", "schedule", "since", "is.since", "q", "kind", "cursor", "from", "limit"} {
		old = old || q.Has(name)
	}
	if !old {
		return "", false
	}
	to := url.Values{}
	for _, v := range append(slices.Clone(q["state"]), q["is.state"]...) {
		st := map[string]string{"completed": "done", "completed_with_errors": "not", "partly": "not", "failed": "not", "interrupted": "not", "cancelled": "stop"}[v]
		if st != "" && !slices.Contains(to["st"], st) {
			to.Add("st", st)
		}
	}
	for old, name := range map[string]string{"schedule": "plan", "machine": "machine"} {
		if v := q.Get(old); core.ValidID(v) {
			to.Set(name, v)
		}
	}
	return address("/scans", to), true
}

func (s *Server) scanList(w http.ResponseWriter, r *Request) error {
	if to, old := oldScanQuery(r.URL.Query()); old {
		SeeOther(w, r, to)
		return nil
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	q := url.Values{}
	f := core.ScanFilter{Kind: core.KindScan}
	plans := true
	for name, values := range r.URL.Query() {
		switch name {
		case "page":
		case "st":
			for _, v := range values {
				if !slices.ContainsFunc(scanStates, func(x [2]string) bool { return x[0] == v }) {
					return core.Invalidf("st", "There is no %q to filter by.", core.Visible(v, 40))
				}
				if !slices.Contains(q["st"], v) {
					q.Add("st", v)
				}
				for _, state := range statesOf[v] {
					if !slices.Contains(f.States, state) {
						f.States = append(f.States, state)
					}
				}
			}
			f.NotAll = slices.Contains(q["st"], "not")
			plans = slices.Contains(q["st"], "plan")
		case "plan", "machine":
			if !core.ValidID(values[0]) {
				return core.Invalidf(name, "There is no %q to filter by.", core.Visible(values[0], 40))
			}
			q.Set(name, values[0])
		default:
			return core.Invalidf(name, "There is no filter with the name %q.", core.Visible(name, 40))
		}
	}
	f.ScheduleID, f.MachineID = q.Get("plan"), q.Get("machine")
	done := len(f.States) > 0 || f.NotAll || len(q["st"]) == 0
	if len(f.States) == 0 && !f.NotAll {
		f.States = endedStates
	}
	page := scansPage{MayStart: p.Roles.Has(core.RoleOperator)}
	names, schedules, err := s.scheduleNames(ctx, r)
	if err != nil {
		return err
	}
	stop, err := services.Scans.Stopped(ctx, p)
	if err != nil {
		return err
	}
	page.Stopped = stop != nil
	// What runs is in none of the states of the filter.
	if err := s.scansNow(ctx, r, &page, names, f, len(q["st"]) == 0); err != nil {
		return err
	}

	// Plans stand first, the next one on top. They are few, so they are on the first page.
	var rows []scanLine
	if plans && f.MachineID == "" {
		for _, x := range scanPlansInOrder(schedules) {
			if f.ScheduleID == "" || f.ScheduleID == x.ID {
				rows = append(rows, scanPlanLine(r, x, page.Stopped))
			}
		}
	}
	total := len(rows)
	if done {
		count, err := services.Scans.Count(ctx, p, f)
		if err != nil {
			return err
		}
		total += count
	}
	n := min(pageNumber(r.URL.Query()), lastPage(scansOnPage, total))
	from := (n - 1) * scansOnPage
	shown := rows[min(from, len(rows)):min(from+scansOnPage, len(rows))]
	if left := scansOnPage - len(shown); done && left > 0 {
		list, err := s.scansFrom(ctx, r, f, max(0, from-len(rows)), left)
		if err != nil {
			return err
		}
		for _, x := range list {
			line, err := s.scanLine(ctx, r, x, names[x.ScheduleID])
			if err != nil {
				return err
			}
			shown = append(shown, line)
		}
	}
	page.Rows = shown
	if total == 0 && len(q) == 0 && len(page.Runs) == 0 {
		if page.Start, err = s.noScans(ctx, r); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "scans", "Scans", page)
	}
	here := listQuery{path: "/scans", q: q}
	if page.Filters, err = s.scanFilters(ctx, r, here, names); err != nil {
		return err
	}
	if total > scansOnPage {
		page.Foot = here.pageOf(n, scansOnPage, len(shown), total)
	}
	if len(shown) == 0 && len(q) > 0 && len(page.Runs) == 0 {
		page.Nothing = "/scans"
	}
	return s.Render(w, r, http.StatusOK, "scans", "Scans", page)
}

// lastPage is the number of the last page of a list. An address behind the end shows it.
func lastPage(size, total int) int { return max(1, (total+size-1)/size) }

// scansFrom are some scans of a list, from a place on.
func (s *Server) scansFrom(ctx context.Context, r *Request, f core.ScanFilter, from, n int) ([]core.Scan, error) {
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Scan], error) {
		page.Limit = min(from+n, core.MaxPageSize)
		return s.opts.Services.Scans.List(ctx, r.Principal, f, page)
	}, from+n)
	return list[min(from, len(list)):min(from+n, len(list))], err
}

func (s *Server) scanFilters(ctx context.Context, r *Request, here listQuery, names map[string]string) (Filters, error) {
	f := Filters{Action: here.path, Clear: here.path}
	states := scanStates
	if !r.Principal.Roles.Has(core.RoleOperator) {
		states = states[1:] // who may not read plans gets none
	}
	f.Groups = []FilterGroup{here.group("State", "st", states...)}
	f.Tokens = here.tokens(f.Groups)
	f.N = len(f.Tokens)
	if v := here.q.Get("plan"); v != "" {
		f.Keep = append(f.Keep, Hidden{"plan", v})
		f.Tokens = append(f.Tokens, Token{Text: cmp.Or(core.Visible(names[v], 60), "One plan"), Href: here.with("plan")})
	}
	if v := here.q.Get("machine"); v != "" {
		m, err := s.opts.Services.Machines.Get(ctx, r.Principal, v)
		if err != nil {
			return f, err
		}
		f.Keep = append(f.Keep, Hidden{"machine", v})
		f.Tokens = append(f.Tokens, Token{Text: "On " + core.Visible(m.Name, 60), Href: here.with("machine")})
	}
	return f, nil
}

// ---------- names ----------

// scanOn says which machines a scan or a plan is about: "All machines", "Tags web and edge",
// "web-01 and 3 more".
func scanOn(all bool, tags []string, first string, n int) string {
	var words []string
	for _, t := range tags {
		words = append(words, core.Visible(t, 40))
	}
	first = core.Visible(first, core.MaxMachineName)
	switch {
	case all:
		return "All machines"
	case len(words) > 0:
		return plural(len(words), "Tag ", "Tags ") + someNames(words, 3)
	case first != "" && n == 1:
		return first
	case first != "":
		return first + " and " + num(n-1) + " more"
	}
	return count(n, "machine", "machines")
}

// scanTitle is what a scan is called, and what stands below it: the name of its plan with the
// machines, or the machines with who has started it.
func scanTitle(x core.Scan, plan string) (name, sub string) {
	on := scanOn(x.Scope.All, x.Scope.Tags, x.Scope.Machine, x.Machines)
	if x.Kind == core.KindAccess {
		return "Login check", on
	}
	if plan != "" {
		return core.Visible(plan, 80), on
	}
	return on, sentence(scanBy(x))
}

// scanBy is who or what has started it.
func scanBy(x core.Scan) string {
	switch x.Trigger {
	case core.TriggerSchedule:
		return "as planned"
	case core.TriggerAPI:
		return "by the API token " + core.Visible(x.RequestedBy.Name, 60)
	}
	return "by " + core.Visible(x.RequestedBy.Public(), 60)
}

// scheduleNames are the names of the schedules by id. A viewer may not read
// the schedules and gets none.
func (s *Server) scheduleNames(ctx context.Context, r *Request) (map[string]string, []core.Schedule, error) {
	if !r.Principal.Roles.Has(core.RoleOperator) {
		return nil, nil, nil
	}
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Schedule], error) {
		return s.opts.Services.Schedules.List(ctx, r.Principal, page)
	}, 1000)
	names := map[string]string{}
	for _, x := range list {
		names[x.ID] = x.Name
	}
	return names, list, err
}

// ---------- rows ----------

// scanPlansInOrder are those that wait for their time, the next one first, and then those that
// are paused. One that was for one time and has run is no plan any more.
func scanPlansInOrder(list []core.Schedule) []core.Schedule {
	list = slices.DeleteFunc(slices.Clone(list), core.Schedule.Over)
	place := func(x core.Schedule) int {
		if x.NextRunAt.IsZero() {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(list, func(a, b core.Schedule) int {
		return cmp.Or(place(a)-place(b), a.NextRunAt.Compare(b.NextRunAt), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
	})
	return list
}

func scanPlanOn(x core.Schedule) string {
	var names []string
	for _, m := range x.Machines {
		names = append(names, core.Visible(shortName(m.Name), 40))
	}
	if x.All || len(x.Tags) > 0 {
		on := scanOn(x.All, x.Tags, "", 0)
		if len(names) > 0 {
			on += ", " + someNames(names, 2)
		}
		return on
	}
	return someNames(names, 3)
}

func scanPlanLine(r *Request, x core.Schedule, stopped bool) scanLine {
	line := scanLine{Href: "/scans/plans/" + x.ID, Name: core.Visible(x.Name, 80), Sub: scanPlanOn(x), State: "Planned", Start: whenAt(r.Now, x.NextRunAt)}
	switch {
	case !x.Enabled:
		line.State, line.Start = "Paused", ""
	case x.NextRunAt.IsZero():
		line.State = "Did not start"
	case stopped:
		line.Start = "Waits"
	}
	line.Late = scanMissed(r.Now, x)
	return line
}

// scanMissed says that a plan did not start at its last time, and why, "" when it did.
func scanMissed(now time.Time, x core.Schedule) string {
	if x.SkippedAt.IsZero() {
		return ""
	}
	why := x.SkipReason
	if strings.HasPrefix(why, "Everything is stopped") { // an older version wrote the sentence of the stop down
		why = core.SkippedByStop
	}
	return "Did not start " + whenIn(now, x.SkippedAt) + ": " + lowerFirst(strings.TrimSuffix(core.Visible(why, 200), "."))
}

func (s *Server) scanLine(ctx context.Context, r *Request, x core.Scan, plan string) (scanLine, error) {
	line := scanLine{Href: "/scans/" + x.ID, Start: whenAt(r.Now, scanBegan(x)), Of: num(x.Machines)}
	line.Name, line.Sub = scanTitle(x, plan)
	line.State, line.Good = scanWord(x)
	if x.State == core.ScanCancelled && x.EndedBy.Name != "" {
		line.Sub = "Stopped by " + core.Visible(x.EndedBy.Public(), 60)
	}
	read, err := s.checkedOf(ctx, r, x)
	if err != nil {
		return line, err
	}
	// A machine with which nothing could be compared is no good news, and nobody reads a zero
	// when nobody has looked.
	if line.Read = num(read); read < x.Machines {
		line.Good, line.Not = false, num(x.Machines-read)+" not scanned"
	} else if n := read - x.MachinesCompared; n > 0 {
		line.Good, line.Not = false, num(n)+" not compared"
	}
	if x.Things != nil {
		if line.New, line.Fixed = num(x.Things.New), num(x.Things.Fixed); x.MachinesCompared == 0 { // but for what a detection of its own has seen
			line.New, line.Fixed = aboveZero(x.Things.New), aboveZero(x.Things.Fixed)
		}
	}
	if !x.StartedAt.IsZero() && read > 0 {
		line.Took = tookWords(x.FinishedAt.Sub(x.StartedAt))
	}
	return line, nil
}

// scanWord is the state of a scan for people. Good is true when it is over and nothing went
// wrong.
func scanWord(x core.Scan) (word string, good bool) {
	switch x.State {
	case core.ScanQueued:
		return "Waits", false
	case core.ScanRunning:
		return "Runs", false
	case core.ScanCompleted:
		return "Done", true
	case core.ScanFailed:
		return "Failed", false
	case core.ScanCancelled:
		return "Stopped", false
	case core.ScanInterrupted:
		return "Cut off", false
	}
	return "Done", false
}

// checkedOf is how many machines of a scan were read.
func (s *Server) checkedOf(ctx context.Context, r *Request, x core.Scan) (int, error) {
	if x.State == core.ScanCompleted {
		return x.Machines - x.MachinesSkipped, nil
	}
	p, err := s.opts.Services.Scans.Progress(ctx, r.Principal, x.ID)
	return p.Done - p.Failed, err
}

// scanBegan is when a scan began, or when somebody asked for it.
func scanBegan(x core.Scan) time.Time { return cmp.Or(x.StartedAt, x.CreatedAt) }

// ---------- what runs ----------

// scansNow are the scans that run or wait, the oldest first. A list of one plan or of one
// machine shows those of it alone, and the stop ends all of them everywhere.
func (s *Server) scansNow(ctx context.Context, r *Request, page *scansPage, names map[string]string, f core.ScanFilter, shown bool) error {
	active := core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanQueued, core.ScanRunning}}
	all, err := s.opts.Services.Scans.Count(ctx, r.Principal, active)
	if err != nil {
		return err
	}
	page.MayStop = all > 0 && r.Principal.Roles.Has(core.RoleOperator)
	if !shown || all == 0 {
		return nil
	}
	active.ScheduleID, active.MachineID = f.ScheduleID, f.MachineID
	list, err := everything(ctx, func(ctx context.Context, p core.Page) (core.List[core.Scan], error) {
		return s.opts.Services.Scans.List(ctx, r.Principal, active, p)
	}, core.MaxPageSize)
	if err != nil {
		return err
	}
	slices.SortStableFunc(list, func(a, b core.Scan) int { // those that read a machine come before those that wait
		return cmp.Or(btoi(a.State == core.ScanQueued)-btoi(b.State == core.ScanQueued), a.CreatedAt.Compare(b.CreatedAt))
	})
	for _, x := range list[:min(len(list), runsShown)] {
		card, err := s.runCard(ctx, r, x, names[x.ScheduleID])
		if err != nil {
			return err
		}
		page.Runs = append(page.Runs, card)
	}
	if n := len(list) - runsShown; n > 0 {
		waits := 0
		for _, x := range list[runsShown:] {
			waits += btoi(x.State == core.ScanQueued)
		}
		switch waits {
		case n:
			page.More = count(n, "more scan waits", "more scans wait")
		case 0:
			page.More = count(n, "more scan runs", "more scans run")
		default:
			page.More = count(n-waits, "more scan runs", "more scans run") + ", " + plural(waits, "1 waits", "%s wait")
		}
	}
	return nil
}

func (s *Server) runCard(ctx context.Context, r *Request, x core.Scan, plan string) (runCard, error) {
	progress, err := s.opts.Services.Scans.Progress(ctx, r.Principal, x.ID)
	if err != nil {
		return runCard{}, err
	}
	c := runCard{ID: x.ID, Href: "/scans/" + x.ID, Percent: progress.Percent(), Read: progress.Done - progress.Failed, Not: progress.Failed, Left: progress.Total - progress.Done, Few: progress.Total < 6}
	c.Name, _ = scanTitle(x, plan)
	c.By = "Started " + scanBy(x) + ", " + whenIn(r.Now, scanBegan(x))
	if r.Principal.Roles.Has(core.RoleOperator) {
		c.Stop = "/scans/" + x.ID + "/stop"
	}
	if x.State == core.ScanQueued {
		c.Waits = "Waits for its turn"
	}
	c.Took, c.Ahead = runTimes(r.Now, x, progress)
	var states []core.TargetState
	if progress.Total > tilesAll {
		states = []core.TargetState{core.TargetRunning}
	}
	targets, err := s.targetsOf(ctx, r, x.ID, tilesAll, states...)
	if err != nil {
		return c, err
	}
	sortRunning(targets)
	for _, t := range targets {
		c.Tiles = append(c.Tiles, newTile(t))
	}
	if n := progress.Total - len(targets); n > 0 {
		c.Rest = num(progress.Counts.Waiting) + " " + plural(progress.Counts.Waiting, "waits", "wait")
	}
	return c, nil
}

// runTimes says how long a scan has run, and how long it will take about, by the machines
// that are done.
func runTimes(now time.Time, x core.Scan, p core.ScanProgress) (took, ahead string) {
	if x.StartedAt.IsZero() {
		return "", ""
	}
	spent := now.Sub(x.StartedAt)
	if spent < time.Second {
		return "", ""
	}
	if left := p.Total - p.Done; p.Done > 0 && left > 0 && spent > 5*time.Second {
		ahead = tookAbout(spent / time.Duration(p.Done) * time.Duration(left))
	}
	return tookWords(spent), ahead
}

// runPlace is the place of a machine among the others: done, not scanned, being read, waiting.
func runPlace(t core.ScanTarget) int {
	switch t.State {
	case core.TargetCompleted:
		return 0
	case core.TargetRunning:
		return 2
	case core.TargetQueued:
		return 3
	}
	return 1
}

func sortRunning(list []core.ScanTarget) {
	slices.SortStableFunc(list, func(a, b core.ScanTarget) int {
		return cmp.Or(runPlace(a)-runPlace(b), a.FinishedAt.Compare(b.FinishedAt), a.StartedAt.Compare(b.StartedAt), a.Turn-b.Turn, a.Position-b.Position)
	})
}

func newTile(t core.ScanTarget) runTile {
	x := runTile{Name: core.Visible(shortName(t.Machine.Name), 60)}
	switch runPlace(t) {
	case 0:
		x.Class, x.Done = "done", true
		if t.Things != nil && !t.VersionState.Blind() {
			scale := newScale(t.Things.Severities, "")
			x.Scale = &scale
			if t.Things.Waiting > 0 && t.Things.Severities.Total() == 0 {
				x.Words = waitNote(t.Things.Waiting)
			}
		} else if t.VersionState.Blind() {
			x.Pill = "Not compared"
		}
	case 1:
		x.Class, x.Pill = "no", notRead(core.ScanRunning, t)
	case 2:
		x.Class, x.Words, x.Step = "now", stepWords[stepOf(t)-1], stepOf(t)
	default:
		x.Class, x.Words = "wait", "Waits"
	}
	return x
}

// stepWords are the four steps of a scan of one machine, for core.ScanPhase.
var stepWords = [4]string{"Logs in", "Reads", "Compares", "Saves"}

func stepOf(t core.ScanTarget) int { return min(max(int(t.Phase), 1), len(stepWords)) }

// notRead is the mark of a machine that a scan did not read. Only a person stops something.
func notRead(x core.ScanState, t core.ScanTarget) string {
	if t.State == core.TargetCancelled && (x == core.ScanCancelled || t.LeftOut()) {
		return "Stopped"
	}
	return "Not scanned"
}

// ---------- the first step ----------

// allPaused is the place of numbers while nothing may be scanned. Nobody has to add anything.
func allPaused(icon string) *Empty {
	return &Empty{Icon: icon, Head: "The scans of all machines are paused", Actions: []Button{{Href: "/machines", Text: "Open the machines", Icon: "machines"}}}
}

func (s *Server) pausedMachines(ctx context.Context, r *Request) (n int, err error) {
	counts, err := s.opts.Services.Machines.Count(ctx, r.Principal, core.MachineFilter{Enabled: new(false)}, core.GroupTrouble)
	for _, c := range counts {
		n += c.Machines
	}
	return n, err
}

// noScans is the page before the first scan and the first plan.
func (s *Server) noScans(ctx context.Context, r *Request) (*Empty, error) {
	counts, err := s.opts.Services.Machines.Count(ctx, r.Principal, core.MachineFilter{Enabled: new(true)}, core.GroupTrouble)
	if err != nil {
		return nil, err
	}
	total, ready := 0, 0
	for _, c := range counts {
		if total += c.Machines; c.Key == "" || c.Key == string(core.TroubleNeverScanned) {
			ready += c.Machines
		}
	}
	may := r.Principal.Roles.Has(core.RoleOperator)
	out := &Empty{Icon: "scans", Head: "No machine yet"}
	if total == 0 {
		paused, err := s.pausedMachines(ctx, r)
		if err != nil {
			return nil, err
		}
		if paused > 0 {
			return allPaused("scans"), nil
		}
		if may {
			out.Actions = []Button{{Href: "/machines/new", Text: "Add a machine", Icon: "plus", Main: true}}
		}
		return out, nil
	}
	out.Head = "No scan yet"
	switch waits := total - ready; {
	case waits == 0:
		out.Text = plural(ready, "The machine is ready.", "All %s machines are ready.")
	case ready == 0:
		out.Text = plural(waits, "The machine waits for its login.", "%s machines wait for their login.")
	default:
		out.Text = plural(ready, "1 machine is ready", "%s machines are ready") + ", " + plural(waits, "1 waits", "%s wait") + " for the login."
	}
	if ready > 0 && may {
		out.Actions = append(out.Actions, Button{Href: "/scans/new", Text: "New scan", Icon: "plus", Main: true})
	}
	if ready < total {
		out.Actions = append(out.Actions, Button{Href: "/machines", Text: "Open the machines", Icon: "machines"})
	}
	return out, nil
}
