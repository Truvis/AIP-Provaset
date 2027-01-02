package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// One scan. While it runs, its page says which machine is at which step, what waits and why,
// and ends one of them or all. When it is over, it says what was not read and how to repair
// that, what is new and what is fixed, and what each machine has.

// scanPage is the data of areas/scans/scan.html.
type scanPage struct {
	ID, Name, Sub string
	// Run is set while it runs, and Said when it did not come to its end.
	Run  *runCard
	Said *Result
	// Again is the button that scans what was not read, "" for who may not and when nothing of
	// it is left. AgainMain is false when something has to be repaired first.
	Again     string
	AgainMain bool
	Not       []missedGroup
	// Alone is true when the block of Not says all there is about the one machine.
	Alone bool
	// News are what it changed, nil when nobody has counted, and Calm says that nothing did.
	// Whole is true when every machine was read and compared, and nothing waits on any.
	News  *scanNews
	Calm  string
	Whole bool

	Logins bool // a check of the logins, which finds nothing
	// Next are the machines that a check of the logins got into, for who may scan them, and
	// NextText the button.
	Next     []string
	NextText string
	Filters  *Filters
	Rows     []targetLine
	Nothing  string
	Foot     PageOf
	Logs     bool
	Changes  bool // a machine has something new or fixed

	About  []Pair
	File   string
	Report bool
}

func (scanPage) Place() string { return "/scans" }

// missedGroup are machines with the same reason why a scan did not read them.
type missedGroup struct {
	Why, Names string
	N          int
	To, Do     string // the way to repair it
	Log        string // that of the machine when it is one
	// Href leads to the machine when it is the only one of the scan, and Still is then what
	// stands behind its name.
	Href, Still string
	named       bool // Names has all of them
}

// scanNews are the lists of what is new and fixed, and of what nobody has fixed and is gone
// all the same.
type scanNews struct {
	New, Fixed, Ruled            []newsLine
	NNew, NFixed                 string
	NRuled                       int
	MoreNew, MoreFixed, MoreRule string
	Waits                        string
}

type newsLine struct {
	core.ScanNewsRow
	Href, Text, On string
}

// targetLine is one machine of a scan.
type targetLine struct {
	Name, Href, Icon, System string
	Notes                    []string
	// Step is the one that it is at, from 1, and 5 when it is done. 0 has no steps.
	Step   int
	Word   string
	Pill   string
	Good   bool
	Why    string // behind "Not scanned"
	Scale  *Scale
	New    string
	Fixed  string
	Took   string
	Log    string
	Stop   string
	StopID string
}

const (
	// scanMachines is how many machines of a scan its page looks through, and machinesOnPage
	// how many it shows at once.
	scanMachines   = 5000
	machinesOnPage = 25
	// newsOnPage is how many things each of the two lists names before somebody asks for all.
	newsOnPage = 6
)

func (s *Server) targetsOf(ctx context.Context, r *Request, id string, most int, states ...core.TargetState) ([]core.ScanTarget, error) {
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.ScanTarget], error) {
		page.Limit = min(page.Limit, most)
		return s.opts.Services.Scans.Targets(ctx, r.Principal, id, states, page)
	}, most)
	return list[:min(len(list), most)], err
}

func (s *Server) scanShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	ctx, p := r.Context(), r.Principal
	x, err := s.opts.Services.Scans.Get(ctx, p, id)
	if err != nil {
		return err
	}
	here := listQuery{path: "/scans/" + id, q: url.Values{}, anchor: "#machines"}
	for _, name := range []string{"show", "in", "news"} {
		if v := strings.TrimSpace(r.URL.Query().Get(name)); v != "" {
			here.q.Set(name, core.Visible(v, maxSearch))
		}
	}
	names, _, err := s.scheduleNames(ctx, r)
	if err != nil {
		return err
	}
	page := scanPage{ID: id, Logins: x.Kind == core.KindAccess, Logs: s.mayOpen(p, logPattern), Report: s.mayOpen(p, "/reports/new")}
	page.Name, page.Sub = scanTitle(x, names[x.ScheduleID])
	targets, err := s.targetsOf(ctx, r, id, scanMachines)
	if err != nil {
		return err
	}
	if !x.State.Ended() {
		card, err := s.runCard(ctx, r, x, names[x.ScheduleID])
		if err != nil {
			return err
		}
		card.Own, page.Run = true, &card
		if err := s.scanRunning(ctx, r, &page, here, targets); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "scan", page.Name+", runs", page)
	}
	if err := s.scanOver(ctx, r, &page, here, x, names[x.ScheduleID], targets); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "scan", page.Name+", "+lowerFirst(dayOf(r.Now, scanBegan(x))), page)
}

// ---------- machines ----------

func newTargetLine(t core.ScanTarget) targetLine {
	x := targetLine{Name: core.Visible(t.Machine.Name, core.MaxMachineName), System: core.Visible(t.OS, 60), Icon: "server"}
	if strings.HasPrefix(t.Target, "http") {
		x.Icon, x.System = "globe", cmp.Or(x.System, "Web address")
	} else {
		x.Icon = machineIcon(core.AccessSSH, t.OS)
	}
	if t.Machine.ID != "" {
		x.Href = machineHref(t.Machine.ID)
	}
	if !t.StartedAt.IsZero() && !t.FinishedAt.IsZero() && t.State != core.TargetCancelled && t.State != core.TargetInterrupted {
		x.Took = tookWords(t.FinishedAt.Sub(t.StartedAt))
	}
	return x
}

// read fills in what a machine has that was read. A machine of which something is not known
// says so beside its numbers, so that zeros are never all that there is.
func (x *targetLine) read(t core.ScanTarget) {
	if t.Things != nil && t.Things.Waiting > 0 && !t.VersionState.Blind() {
		x.Notes = append(x.Notes, waitNote(t.Things.Waiting))
	}
	if n := len(t.Unknown); n > 0 {
		x.Notes = append(x.Notes, count(max(n, t.UnknownFacts), "thing", "things")+" not read")
	}
	if t.Containers.Open() {
		x.Notes = append(x.Notes, sentence(t.Containers.Short())+map[bool]string{true: ", not scanned"}[t.Containers.Count > 0])
	}
	switch {
	case t.VersionState.Blind():
		x.Pill, x.Why = "Not compared", core.VersionStateLabel(t.VersionState)
		// What a detection of its own has found or closed there is known. A zero is not.
		if t.Things != nil && t.Things.Severities.Total() > 0 {
			scale := newScale(t.Things.Severities, "")
			x.Scale = &scale
		}
		if t.Things != nil {
			x.New, x.Fixed = aboveZero(t.Things.New), aboveZero(t.Things.Fixed)
		}
		return
	case t.VersionState == core.VersionPartial:
		x.Notes = append(x.Notes, "Not all compared")
	}
	if t.Things == nil {
		x.Pill, x.Good = "Scanned", true
		return
	}
	scale := newScale(t.Things.Severities, "")
	x.Scale = &scale
	x.New, x.Fixed = num(t.Things.New), num(t.Things.Fixed)
}

// waitNote says that something is open for which there is no update yet. Without it five zeros
// look like a machine on which all is well.
func waitNote(n int) string { return plural(n, "1 waits for the maker", "%s wait for the maker") }

func (s *Server) scanRunning(ctx context.Context, r *Request, page *scanPage, here listQuery, targets []core.ScanTarget) error {
	sortRunning(targets)
	// What happens now is what somebody looks for. Then what went wrong, what is done and
	// what waits.
	place := func(t core.ScanTarget) int { return [4]int{2, 1, 0, 3}[runPlace(t)] }
	slices.SortStableFunc(targets, func(a, b core.ScanTarget) int {
		if d := place(a) - place(b); d != 0 {
			return d
		}
		if place(a) == 2 { // the last one that is done comes first
			return b.FinishedAt.Compare(a.FinishedAt)
		}
		return 0
	})
	elsewhere, err := s.readElsewhere(ctx, r, page.ID)
	if err != nil {
		return err
	}
	may := r.Principal.Roles.Has(core.RoleOperator) && len(targets) > 1
	shown := page.part(here, pageNumber(r.URL.Query()), targets, "")
	for _, t := range shown {
		x := newTargetLine(t)
		switch runPlace(t) {
		case 0:
			x.Step, x.Word = 5, "Done"
			x.read(t)
			if page.Logins {
				x.Word, x.Pill, x.Good, x.Scale = "", "Works", true, nil
			}
		case 1:
			x.Pill, x.Why = notRead(core.ScanRunning, t), s.whyNot(t)
		case 2:
			x.Step, x.Word = stepOf(t), stepWords[stepOf(t)-1]
			if d := r.Now.Sub(t.StartedAt); d > 0 {
				x.Took = tookWords(d)
			}
		default:
			x.Step, x.Word = 0, "Waits"
			if elsewhere[t.Machine.ID] {
				x.Word = "Waits, another scan reads it"
			}
		}
		if may && !t.State.Ended() {
			x.Stop, x.StopID = "/scans/"+t.ScanID+"/machines/"+itoa(t.Position)+"/stop", "stop-"+itoa(t.Position)
		}
		if page.Logs && t.State != core.TargetQueued {
			x.Log = logHref(t)
		}
		page.Rows = append(page.Rows, x)
	}
	return nil
}

// readElsewhere are the machines that another scan reads now. One machine is never read by two.
func (s *Server) readElsewhere(ctx context.Context, r *Request, id string) (map[string]bool, error) {
	list, err := s.opts.Services.Scans.List(ctx, r.Principal, core.ScanFilter{States: []core.ScanState{core.ScanRunning}}, core.Page{Limit: 10})
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, x := range list.Items {
		if x.ID == id {
			continue
		}
		targets, err := s.targetsOf(ctx, r, x.ID, core.MaxPageSize, core.TargetRunning)
		if err != nil {
			return nil, err
		}
		for _, t := range targets {
			if t.Machine.ID != "" {
				out[t.Machine.ID] = true
			}
		}
	}
	return out, nil
}

// whyNot is why a machine was not read, in a few words.
func (s *Server) whyNot(t core.ScanTarget) string {
	switch t.State {
	case core.TargetCancelled:
		return strings.TrimSuffix(core.Visible(t.Error, 120), ".")
	case core.TargetInterrupted:
		return "The console stopped"
	case core.TargetSkipped:
		return "The time of the plan was over"
	}
	return core.Visible(troubleWords(troubleOfTarget(t)), 120)
}

// troubleOfTarget is the kind of trouble that a scan had with a machine, as it was then.
func troubleOfTarget(t core.ScanTarget) core.Trouble {
	m := core.Machine{ID: t.Machine.ID, Name: t.Machine.Name, Kind: core.AccessSSH, Target: t.Target, CredentialID: "x", HostKey: core.HostKeyApproved, LastGoodScanAt: t.FinishedAt, LastScanAt: t.FinishedAt, Enabled: true}
	m.LastError, m.Access.ErrorKind, m.Access.Level = cmp.Or(t.Error, "not scanned"), t.ErrorKind, core.AccessNone
	if t.ErrorKind == core.ErrorHostKey {
		m.HostKey = core.HostKeyChanged
	}
	return core.TroubleOf(m)
}

// part takes the page of the machines that the address asks for.
func (p *scanPage) part(here listQuery, n int, list []core.ScanTarget, clear string) []core.ScanTarget {
	if len(list) == 0 && clear != "" {
		p.Nothing = clear
	}
	list, p.Foot = cutRows(here, list, n, machinesOnPage)
	return list
}

// ---------- a scan that is over ----------

// The choices above the machines of a scan that is over.
var scanShow = [][2]string{{"not", "Not scanned"}, {"changed", "New or fixed"}, {"part", "Not everything read"}}

func (s *Server) scanOver(ctx context.Context, r *Request, page *scanPage, here listQuery, x core.Scan, plan string, targets []core.ScanTarget) error {
	read := 0
	for _, t := range targets {
		read += btoi(t.State == core.TargetCompleted)
	}
	total, missing := x.Machines, x.Machines-read
	began := scanBegan(x)
	page.Sub = whenSpan(r.Now, began, cmp.Or(x.FinishedAt, began)) + ", " + num(read) + " of " + count(total, "machine", "machines")
	if read == total {
		page.Sub = whenSpan(r.Now, began, cmp.Or(x.FinishedAt, began)) + ", " + count(total, "machine", "machines")
	}
	if missing > 0 && !page.Logins && r.Principal.Roles.Has(core.RoleOperator) {
		left, err := s.opts.Services.Scans.Left(ctx, r.Principal, x.ID) // some can be paused or deleted by now
		if err != nil {
			return err
		}
		page.Again = againText(read, missing, left)
	}
	if page.Said = s.scanEnd(r, x, read, targets); page.Logins {
		if r.Principal.Roles.Has(core.RoleOperator) {
			for _, t := range targets {
				if t.State == core.TargetCompleted && t.Machine.ID != "" {
					page.Next = append(page.Next, t.Machine.ID)
				}
			}
			if page.NextText = "Scan these " + num(len(page.Next)) + " machines"; len(page.Next) == 1 {
				page.NextText = "Scan this machine"
			}
		}
		if x.State == core.ScanFailed {
			page.Said = nil
		}
	}
	page.missed(s, r, targets)
	if page.Alone && x.State == core.ScanFailed && !x.ContentStale && x.ContentVersion > 0 {
		page.Said = nil // the reason stands below, with the way to repair it
	}
	if err := s.scanChanged(ctx, r, page, x, here, targets); err != nil {
		return err
	}
	s.scanTable(r, page, here, x.State, targets)
	s.scanAbout(r, page, x, plan)
	return nil
}

// againText is the button that scans what a scan has not read. It promises what it does: left
// is how many of them are still there and not paused.
func againText(read, missing, left int) string {
	switch {
	case left == 0:
		return ""
	case read == 0 && left == missing:
		return "Scan again"
	case read == 0:
		return "Scan " + num(left) + " of " + num(missing) + " again"
	case left == missing:
		return "Scan the other " + num(left)
	}
	return "Scan " + num(left) + " of the other " + num(missing)
}

// scanEnd says why a scan did not come to its end, nil when it did.
func (s *Server) scanEnd(r *Request, x core.Scan, read int, targets []core.ScanTarget) *Result {
	before := ""
	switch {
	case read > 0:
		before = num(read) + " of " + count(x.Machines, "machine was", "machines were") + " scanned before. What was open on the others still is."
	case x.Machines == 1:
		before = "What was open on the machine still is."
		if len(targets) == 1 {
			before = "What was open on " + core.Visible(shortName(targets[0].Machine.Name), 60) + " still is."
		}
	default:
		before = "What was open on the machines still is."
	}
	switch x.State {
	case core.ScanFailed:
		out := &Result{Tone: "bad", Icon: "alert", Lead: "No machine was scanned", Text: before}
		if x.Machines == 1 {
			out.Lead = "The machine was not scanned"
		}
		if x.ContentStale || x.ContentVersion == 0 {
			out.Lead = "No scan starts with old detection content"
			if x.ContentVersion == 0 {
				out.Lead = "No scan starts without detection content"
			}
			if s.mayOpen(r.Principal, "/settings/content") {
				out.Href, out.Link = "/settings/content", "Get new content"
			}
		}
		return out
	case core.ScanInterrupted:
		return &Result{Tone: "bad", Icon: "alert", Lead: "The console stopped during this scan", Text: before}
	case core.ScanCancelled:
		lead := "Stopped"
		if x.EndedBy.Name != "" {
			lead += " by " + core.Visible(x.EndedBy.Public(), 60)
		}
		if !x.FinishedAt.IsZero() {
			lead += ", " + whenIn(r.Now, x.FinishedAt)
		}
		return &Result{Tone: "bad", Icon: "stop", Lead: lead, Text: before}
	}
	return nil
}

// missed groups the machines that were not read by the reason, the most first.
func (p *scanPage) missed(s *Server, r *Request, targets []core.ScanTarget) {
	type group struct {
		missedGroup
		names []string
		first core.ScanTarget
		t     core.Trouble
	}
	var list []*group
	for _, t := range targets {
		if t.State == core.TargetCompleted {
			continue
		}
		why, trouble := s.whyNot(t), core.TroubleNone
		switch t.State {
		case core.TargetFailed:
			trouble = troubleOfTarget(t)
		case core.TargetCancelled:
			if t.Error == "" {
				continue // the whole scan was stopped, which stands above
			}
		case core.TargetInterrupted:
			continue
		}
		i := slices.IndexFunc(list, func(g *group) bool { return g.Why == why })
		if i < 0 {
			i, list = len(list), append(list, &group{first: t, t: trouble, missedGroup: missedGroup{Why: why}})
		}
		list[i].N++
		list[i].names = append(list[i].names, core.Visible(shortName(t.Machine.Name), 60))
	}
	slices.SortStableFunc(list, func(a, b *group) int { return b.N - a.N })
	for _, g := range list {
		slices.Sort(g.names)
		g.Names, g.named = someNames(g.names, 4), len(g.names) <= 5
		if g.t != core.TroubleNone {
			g.To, g.Do = wayOut(core.HomeMachine{MachineState: core.MachineState{Machine: g.first.Machine, Trouble: g.t}})
			if g.N > 1 && strings.HasPrefix(g.To, "/settings/logins") { // all of them stand there
				g.To = strings.TrimSuffix(g.To, "/"+g.first.Machine.ID)
			}
			if g.first.Machine.ID == "" || g.Do == "Scan" || !s.mayOpen(r.Principal, g.To) {
				g.To, g.Do = "", ""
			}
		}
		if g.N == 1 && p.Logs && hasLog(g.first) {
			g.Log = logHref(g.first)
		}
		if p.AgainMain = p.AgainMain || g.To == ""; len(targets) == 1 {
			p.Alone, g.Still = true, ". What was open on it still is."
			if g.first.Machine.ID != "" {
				g.Href = machineHref(g.first.Machine.ID)
			}
		}
		p.Not = append(p.Not, g.missedGroup)
	}
	if len(p.Not) == 0 { // the scan was stopped or cut off, and there is nothing to repair
		p.AgainMain = true
	}
}

// hasLog says that a scan has begun with a machine, so that there is a log of it or a page
// that says why not.
func hasLog(t core.ScanTarget) bool {
	return t.State == core.TargetCompleted || t.State == core.TargetFailed || !t.StartedAt.IsZero()
}

// causeWords say why something is new when the machine is as it was.
var causeWords = map[core.Cause]string{core.CauseContent: "known since this content", core.CauseAccess: "read for the first time"}

// ruledWords say why something is gone that nobody has repaired.
var ruledWords = map[core.Cause]string{core.CauseContent: "The content says now that it is not affected", core.CauseAccess: "Read for the first time. It is not affected"}

// aboveZero is a number of a scan that could not compare everything: what it has seen counts,
// and nobody reads a zero where nobody has looked.
func aboveZero(n int) string {
	if n > 0 {
		return num(n)
	}
	return ""
}

func (s *Server) scanChanged(ctx context.Context, r *Request, page *scanPage, x core.Scan, here listQuery, targets []core.ScanTarget) error {
	// What nothing could be compared with has nothing new, and that is no good news. What
	// waits for its maker is open too.
	compared, waits := 0, false
	for _, t := range targets {
		compared += btoi(t.State == core.TargetCompleted && !t.VersionState.Blind())
		waits = waits || t.Things != nil && t.Things.Waiting > 0
	}
	if page.Logins {
		return nil
	}
	news, err := s.opts.Services.Vulnerabilities.OfScan(ctx, r.Principal, x.ID)
	if err != nil || !news.Counted {
		return err
	}
	if len(news.New)+len(news.Fixed)+len(news.RuledOut)+news.WaitsNew == 0 {
		if compared == 0 {
			return nil
		}
		if page.Calm = "Nothing new and nothing fixed"; compared < x.Machines {
			page.Calm += " on " + count(compared, "machine", "machines")
		}
		page.Whole = compared == x.Machines && !waits
		return nil
	}
	out := &scanNews{NNew: num(len(news.New)), NFixed: num(len(news.Fixed)), NRuled: len(news.RuledOut)}
	if compared == 0 {
		out.NNew, out.NFixed = cmp.Or(aboveZero(len(news.New)), "not known"), cmp.Or(aboveZero(len(news.Fixed)), "not known")
	}
	all := here.q.Get("news") == "all"
	lines := func(list []core.ScanNewsRow, say func(x core.ScanNewsRow) string) (out []newsLine, more string) {
		if len(list) > newsOnPage+1 && !all {
			more = "All " + num(len(list))
			list = list[:newsOnPage]
		}
		for _, x := range list {
			l := newsLine{ScanNewsRow: x, Text: say(x), On: onMachines(x.Names, x.Machines)}
			if x.Known {
				l.Href = vulnHref(x.Key)
			}
			out = append(out, l)
		}
		return out, more
	}
	out.New, out.MoreNew = lines(news.New, func(x core.ScanNewsRow) string {
		if why := causeWords[x.Cause]; why != "" {
			return x.Do + ", " + why
		}
		return x.Do
	})
	out.Fixed, out.MoreFixed = lines(news.Fixed, func(x core.ScanNewsRow) string {
		switch {
		case x.Version != "":
			return core.Visible(x.Version, 120) + " is installed"
		case x.Kind == core.VulnSetting:
			return "The setting was changed"
		}
		return "Fixed"
	})
	out.Ruled, out.MoreRule = lines(news.RuledOut, func(x core.ScanNewsRow) string { return cmp.Or(ruledWords[x.Cause], "It is not affected") })
	for _, more := range []*string{&out.MoreNew, &out.MoreFixed, &out.MoreRule} {
		if *more != "" {
			*more = strings.TrimSuffix(here.with("news", "all"), here.anchor)
		}
	}
	if n := news.WaitsNew; n > 0 {
		out.Waits = plural(n, "1 more waits for its maker", "%s more wait for their maker")
	}
	page.News = out
	return nil
}

func (s *Server) scanTable(r *Request, page *scanPage, here listQuery, state core.ScanState, targets []core.ScanTarget) {
	fits := map[string]func(t core.ScanTarget) bool{
		"not":     func(t core.ScanTarget) bool { return t.State != core.TargetCompleted },
		"changed": func(t core.ScanTarget) bool { return t.Things != nil && t.Things.New+t.Things.Fixed > 0 },
		"part": func(t core.ScanTarget) bool {
			return t.State == core.TargetCompleted && (len(t.Unknown) > 0 || t.VersionState.Open() || t.Containers.Open())
		},
	}
	if len(targets) > 6 {
		f := Filters{Action: here.path, Clear: here.with("show")}
		f.Groups = []FilterGroup{here.group("Machines", "show", scanShow...)}
		f.Groups[0].Choices = slices.DeleteFunc(f.Groups[0].Choices, func(c Choice) bool {
			fit := len(slices.DeleteFunc(slices.Clone(targets), func(t core.ScanTarget) bool { return !fits[c.Value](t) }))
			return !c.On && (fit == 0 || fit == len(targets))
		})
		if len(f.Groups[0].Choices) == 0 {
			f.Groups = nil
		}
		f.Tokens = here.tokens(f.Groups)
		if f.N = len(f.Tokens); len(targets) > machinesOnPage {
			f.Find = &Find{Name: "in", Value: here.q.Get("in")}
		} else if v := here.q.Get("in"); v != "" {
			f.Keep = append(f.Keep, Hidden{"in", v})
		}
		if v := here.q.Get("news"); v != "" {
			f.Keep = append(f.Keep, Hidden{"news", v})
		}
		if f.Groups != nil || f.Find != nil {
			page.Filters = &f // a scan that was stopped before the first answer has nothing to choose from
		}
	}
	page.Changes = slices.ContainsFunc(targets, fits["changed"])
	show, in := r.URL.Query()["show"], strings.ToLower(here.q.Get("in"))
	here.q["show"] = show
	list := slices.DeleteFunc(slices.Clone(targets), func(t core.ScanTarget) bool {
		if in != "" && !strings.Contains(strings.ToLower(t.Machine.Name), in) {
			return true
		}
		return len(show) > 0 && !slices.ContainsFunc(show, func(v string) bool { return fits[v] != nil && fits[v](t) })
	})
	slices.SortStableFunc(list, func(a, b core.ScanTarget) int {
		rank := func(t core.ScanTarget) [8]int { // not scanned, not compared, what has changed, then the worst
			out := [8]int{btoi(t.State != core.TargetCompleted), btoi(t.VersionState.Blind()), btoi(fits["changed"](t))}
			if t.Things != nil {
				c := t.Things.Severities
				out[3], out[4], out[5], out[6], out[7] = c.Critical, c.High, c.Medium, c.Low, c.NotRated+c.Info
			}
			return out
		}
		x, y := rank(a), rank(b)
		for i := range x {
			if x[i] != y[i] {
				return y[i] - x[i]
			}
		}
		return strings.Compare(strings.ToLower(a.Machine.Name), strings.ToLower(b.Machine.Name))
	})
	if len(show) == 0 {
		here.q.Del("show")
	}
	if page.Alone {
		return
	}
	said := map[string]bool{} // the reasons that stand above with the name of every machine
	for _, g := range page.Not {
		said[g.Why] = g.named
	}
	for _, t := range page.part(here, pageNumber(r.URL.Query()), list, here.path+here.anchor) {
		x := newTargetLine(t)
		if t.State == core.TargetCompleted {
			if x.read(t); page.Logins {
				x.Pill, x.Good, x.Scale = "Works", true, nil
			}
		} else if x.Pill, x.Why = notRead(state, t), s.whyNot(t); page.Logins && t.State == core.TargetFailed {
			x.Pill = "Does not work"
		}
		if t.State != core.TargetCompleted && said[x.Why] {
			x.Why = ""
		}
		// A scan that was refused took the first machine and did not begin with it.
		if page.Logs && hasLog(t) && (state != core.ScanFailed || t.State != core.TargetCancelled) {
			x.Log = logHref(t)
		}
		page.Rows = append(page.Rows, x)
	}
}

// scanAbout is what is rarely needed.
func (s *Server) scanAbout(r *Request, page *scanPage, x core.Scan, plan string) {
	by := Pair{Name: "Started", Text: sentence(scanBy(x))}
	if plan != "" {
		by.Text, by.Href = core.Visible(plan, 80), "/scans/plans/"+x.ScheduleID
	}
	page.About = []Pair{by}
	if !page.Logins {
		page.About = append(page.About, Pair{Name: "How gentle", Text: x.Care.Label()})
	}
	if x.ContentVersion > 0 {
		page.About = append(page.About, Pair{Name: "Detection content", Text: num(int(x.ContentVersion))})
	}
	if !x.StartBefore.IsZero() {
		page.About = append(page.About, Pair{Name: "No start after", Text: whenAt(r.Now, x.StartBefore)})
	}
	if to := "/scans/" + x.ID + "/report"; x.HasReport && s.mayOpen(r.Principal, to) {
		page.File = to
	}
}

// ---------- to do something ----------

// scanPart is what stands below a scan. "/scans/{id}/report" would meet "/scans/plans/{id}"
// in the router, so the last part is read here.
func (s *Server) scanPart(w http.ResponseWriter, r *Request) error {
	if r.PathValue("what") != "report" {
		return core.NotFoundf("This page does not exist.")
	}
	return s.scanReport(w, r)
}

func (s *Server) scanDo(w http.ResponseWriter, r *Request) error {
	if what := r.PathValue("what"); what != "stop" && what != "cancel" {
		return core.NotFoundf("This page does not exist.")
	}
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	to := "/scans/" + id
	if machine := cmp.Or(form.Get("machine"), r.URL.Query().Get("machine")); core.ValidID(machine) { // from "Add a machine"
		to = wizardHref(machine, stepAccess)
	}
	if err := s.opts.Services.Scans.Cancel(r.Context(), r.Principal, id); err != nil && core.AsError(err).Code != core.CodeConflict { // it can be over by now
		return err
	}
	SeeOther(w, r, to)
	return nil
}

// scanStopOne ends the scan of one machine.
func (s *Server) scanStopOne(w http.ResponseWriter, r *Request) error {
	id, n, err := r.place()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Scans.CancelMachine(r.Context(), r.Principal, id, n); err != nil {
		if e := core.AsError(err); e.Code != core.CodeConflict {
			return err
		}
		return s.Done(w, r, "/scans/"+id, Flash{Lead: "It was over before", Stop: true})
	}
	// The engine ends what it reads in its own time, so the scan can still run for a moment.
	targets, err := s.targetsOf(r.Context(), r, id, 2, core.TargetQueued, core.TargetRunning)
	if err != nil {
		return err
	}
	said := Flash{Lead: "Stopped for this machine", Text: "It was the last one."}
	if slices.ContainsFunc(targets, func(t core.ScanTarget) bool { return t.Position != n }) {
		said.Text = "The others go on."
	}
	return s.Done(w, r, "/scans/"+id, said)
}

// scanReport writes the full result of a scan. It can have more than 100 MB and goes through
// as it is read.
func (s *Server) scanReport(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: exportTypes[core.ExportJSON], name: "provaset-scan-" + id + ".json"}
	if err := s.opts.Services.Scans.Report(r.Context(), r.Principal, id, out); err != nil {
		if out.started {
			return ignoreWrite(err)
		}
		return err
	}
	return nil
}
