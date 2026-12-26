package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// trendDays is the period of the line that the API gives without another one.
const trendDays = 30

// The five start pages. core.Start computes the blocks, start_blocks.go turns
// each into what its partial takes, and partials/start.html draws it. A view is
// a list of blocks and no permission: everybody can open every view.

// startBlocks are the blocks that the drawing of a view has. They are those of
// core.StartBlocks but for two things: the board gives the groups their bars,
// and the programme sees the urgent updates with the people who have them.
func startBlocks(v core.StartView) []core.BlockID {
	switch v {
	case core.StartManagement:
		return []core.BlockID{core.BlockAnswer, core.BlockFigures, core.BlockAttacks, core.BlockGroups, core.BlockBoard, core.BlockOnTime, core.BlockTrend, core.BlockDecisions, core.BlockReports}
	case core.StartProgramme:
		return []core.BlockID{core.BlockFigures, core.BlockTasks, core.BlockInstall, core.BlockMovement, core.BlockGroups, core.BlockBoard, core.BlockOnTime, core.BlockDecisions, core.BlockBlind, core.BlockReadLess}
	case core.StartSecurity:
		return []core.BlockID{core.BlockFigures, core.BlockBoard, core.BlockNews, core.BlockAttacks, core.BlockAsk, core.BlockInstall, core.BlockBlind, core.BlockReadLess, core.BlockActivity, core.BlockContent}
	}
	return core.StartBlocks(v)
}

// startNames are the views in the words of the tabs, startIcons their icons.
var startNames = map[core.StartView]string{core.StartManagement: "Management", core.StartProgramme: "Programme", core.StartSecurity: "Security", core.StartWork: "My work", core.StartAudit: "Audit"}

var startIcons = map[core.StartView]string{core.StartManagement: "manage", core.StartProgramme: "route", core.StartSecurity: "findings", core.StartWork: "fixes", core.StartAudit: "audit"}

// startPage is the data of pages/start.html.
type startPage struct {
	View  string
	Tabs  Segments
	Head  string
	Sub   string
	Today string
	// Scope is the filter of the whole page, for example "Owner: Payments".
	Scope []Token
	// Content is that in use, for the band above the page when it is old.
	Content core.ContentStatus
	// Query is the filter of the page for a list.
	Query string
	// Keep are the parameters of the address that a form in the head has to send too.
	Keep []Hidden

	Lead      *startLead
	Figures   []startFigure
	Attacks   *startAttacks
	Help      []startGroup
	HelpRest  int // groups that are not on the page
	Kept      *startKept
	Trend     *startTrend
	Decisions *startDecisions
	Reports   []Line
	Tasks     *startTasks
	Urgent    *startUrgent
	Moves     *startMoves
	Groups    []startGroup
	Blind     *startBlind
	Board     *startBoard
	News      *startNews
	Install   *startInstall
	Activity  []Line
	Quality   []Pair
	Planned   *startPlanned
	Work      *startWork
	Audit     *startAudit
}

func (s *Server) start(w http.ResponseWriter, r *Request) error {
	ctx, p, services, now := r.Context(), r.Principal, s.opts.Services, r.Now
	q := r.URL.Query()
	in := core.StartQuery{View: core.StartView(q.Get("view")), Tag: q.Get("tag"), Owner: q.Get("owner"), TeamID: q.Get("team"), Period: q.Get("period"),
		Group: core.GroupBy(cmp.Or(q.Get("board"), q.Get("by")))} // "by" is the name that version 1 had
	if in.View == "" {
		look, err := services.Appearances.State(ctx, p)
		if err != nil {
			return err
		}
		in.View = look.Shown.Start
	}
	in.Blocks = startBlocks(in.View)
	data, err := services.Start.Page(ctx, p, in)
	if err != nil {
		return err
	}
	page := &startPage{View: string(data.View), Today: now.UTC().Format("Monday, 2 January 2006"), Query: data.Query}
	if page.Content, err = services.Content.Status(ctx, p); err != nil {
		return err
	}
	if data.State.Machines == 0 {
		// A console whose machines are all switched off has a start page that says
		// so, and not the one of the first day.
		health, err := services.Machines.Health(ctx, p)
		if err != nil {
			return err
		}
		if health.Enabled+health.Disabled == 0 {
			return s.Render(w, r, http.StatusOK, "start-none", "Start", startNone{Content: contentFacts(now, page.Content)})
		}
	}
	keep := with(q, "view", "", "by", "")
	page.Tabs = Segments{Label: "Start page for"}
	for _, v := range data.Views {
		href := with(keep, "view", string(v))
		if v != core.StartSecurity {
			delete(href, "board")
		}
		if v != core.StartWork {
			delete(href, "team")
		}
		if v != core.StartAudit {
			delete(href, "period")
		}
		page.Tabs.Items = append(page.Tabs.Items, Segment{Text: startNames[v], Href: address("/", href), Icon: startIcons[v], Current: v == data.View})
	}
	here := with(keep, "view", string(data.View))
	page.Keep = hiddenOf(here, "period", "team", "board")
	for _, name := range []string{"tag", "owner"} {
		if v := q.Get(name); v != "" {
			page.Scope = append(page.Scope, Token{Text: sentence(name) + ": " + core.Visible(v, 60), Href: address("/", with(here, name, ""))})
		}
	}
	b := startBuilder{s: s, r: r, ctx: ctx, now: now, page: page, data: data, here: here, blocks: map[core.BlockID]core.Block{}}
	for _, x := range data.Blocks {
		b.blocks[x.ID] = x
	}
	if err := b.build(); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "start", "Start, "+strings.ToLower(startNames[data.View]), page)
}

// startNone is the data of pages/start-none.html, a console without a machine.
type startNone struct{ Content []Pair }

// startBuilder makes the parts of the page.
type startBuilder struct {
	s      *Server
	r      *Request
	ctx    context.Context
	now    time.Time
	page   *startPage
	data   core.StartPage
	here   url.Values
	blocks map[core.BlockID]core.Block
	// tasks are open ones by id, with the person who has them.
	tasks map[string]core.Task
	// records are what is known about attacks on the first flaws of the block.
	records map[string]core.AttackRecord
}

func (b *startBuilder) build() error {
	page := b.page
	switch b.data.View {
	case core.StartManagement:
		if err := b.withTasks(); err != nil {
			return err
		}
		page.Lead, page.Figures, page.Attacks = b.lead(), b.figures("exposed"), b.attacks()
		page.Help, page.HelpRest = b.groups(4)
		page.Trend, page.Decisions, page.Reports = b.trend(), b.decisions(false), b.reports()
		return b.kept()
	case core.StartProgramme:
		if err := b.withTasks(); err != nil {
			return err
		}
		page.Figures, page.Tasks, page.Urgent, page.Moves = b.figures("late"), b.teamTasks(), b.urgent(), b.moves()
		page.Groups, _ = b.groups(8)
		page.Decisions = b.decisions(true)
		b.programmeHead()
		if err := b.kept(); err != nil {
			return err
		}
		return b.blind()
	case core.StartSecurity:
		if err := b.withRecords(); err != nil {
			return err
		}
		page.Figures, page.Board, page.News, page.Attacks = b.figures("exposed"), b.board(), b.news(), b.attacks()
		page.Install, page.Quality = b.install(), b.quality()
		for _, e := range b.blocks[core.BlockActivity].Activity.Entries {
			page.Activity = append(page.Activity, b.event(e))
		}
		var err error
		if page.Planned, err = b.planned(); err != nil {
			return err
		}
		return b.blind()
	case core.StartWork:
		return b.work()
	case core.StartAudit:
		return b.audit()
	}
	return nil
}

// withRecords reads what is known about attacks on the flaws that the block names.
func (b *startBuilder) withRecords() error {
	b.records = map[string]core.AttackRecord{}
	list := b.blocks[core.BlockAttacks].Attacks.Flaws
	for _, f := range list[:min(len(list), startFlawRows)] {
		x, err := b.s.attackRecord(b.ctx, b.r, f.DetectionID)
		if err != nil {
			return err
		}
		b.records[f.DetectionID] = x
	}
	return nil
}

// withTasks reads the open tasks about flaws that attackers use, because a block
// names a task and not who has it.
func (b *startBuilder) withTasks() error {
	yes := true
	list, err := b.s.opts.Services.Tasks.List(b.ctx, b.r.Principal, core.TaskFilter{KEV: &yes, States: []core.TaskState{core.TaskToDo, core.TaskInProgress, core.TaskWaiting}}, core.SortTaskUrgency, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	b.tasks = map[string]core.Task{}
	for _, t := range list.Items {
		b.tasks[t.ID] = t
	}
	return nil
}

// ---------- words ----------

var numberWords = []string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"}

// word is a number at the begin of a sentence or in a heading: a word up to
// twelve.
func word(n int) string {
	if n >= 0 && n < len(numberWords) {
		return numberWords[n]
	}
	return num(n)
}

// isAre is the verb behind a number.
func isAre(n int) string { return plural(n, "is", "are") }

// someOf names the first of a list: "a, b and 3 more".
func someOf(names []string, n int) string {
	if len(names) <= n || len(names) == n+1 && n > 1 {
		return enumerate(names)
	}
	return strings.Join(names[:n], ", ") + " and " + num(len(names)-n) + " more"
}

func shortNames(list []core.MachineRef) []string {
	var out []string
	for _, m := range list {
		out = append(out, calledIn(m.Name))
	}
	return out
}

// calledIn is a machine in a sentence: the part of its name before the first dot.
// An address has no such part and stays as it is.
func calledIn(name string) string {
	if strings.Trim(name, "0123456789.") == "" || strings.Contains(name, ":") {
		return core.Visible(name, 60)
	}
	return shortName(name)
}

// withoutDomain shortens the name of a machine at the end of a sentence, "Install
// glibc on web-01.prod.example.com", as every list does it. The page behind the
// sentence has the whole name.
func withoutDomain(s string) string {
	at := strings.LastIndex(s, " on ")
	if at < 0 {
		return s
	}
	head, name := s[:at+len(" on ")], s[at+len(" on "):]
	if strings.ContainsAny(name, " /:,") || strings.Count(name, ".") < 2 || strings.HasSuffix(name, ".") || len(name) > core.MaxMachineName {
		return s
	}
	return head + calledIn(name)
}

func ownersOf(list []core.OwnerCount) []string {
	var out []string
	for _, o := range list {
		out = append(out, cmp.Or(core.Visible(o.Owner, 60), "no owner"))
	}
	return out
}

// nextStepHref is the page on which the next step for a machine is done.
func nextStepHref(x core.MachineIssue) string {
	switch x.Trouble {
	case core.TroubleKeyChanged:
		return "/machines/" + x.Machine.ID + "/host-key"
	case core.TroubleKeyWaits:
		return "/host-keys"
	case core.TroubleNotSetUp:
		return "/machines/new?machine=" + url.QueryEscape(x.Machine.ID)
	case core.TroubleNeverScanned, core.TroubleOutdated, core.TroubleRepaired:
		return "/machines/" + x.Machine.ID
	}
	return "/machines/" + x.Machine.ID + "/access"
}

// whatHappened is the trouble with a machine in a sentence. The error text of
// the machine is not in it.
func whatHappened(now time.Time, x core.MachineIssue) string {
	since := func(what string) string {
		if x.Since.IsZero() {
			return what + "."
		}
		return what + " since " + sinceDay(now, x.Since) + "."
	}
	port := ""
	if x.Port > 0 {
		port = " on port " + itoa(x.Port)
	}
	switch x.Trouble {
	case core.TroubleKeyChanged:
		return "The host key changed. The login was refused."
	case core.TroubleKeyWaits:
		if x.Step != "" && x.Step != core.StepHostKey {
			return "A person has decided about its host key. The next scan tries the login again."
		}
		return since("Its host key waits for approval")
	case core.TroubleNotSetUp:
		if x.Since.IsZero() {
			return "The key is not installed yet."
		}
		return "Added on " + sinceDay(now, x.Since) + ", the key is not installed yet."
	case core.TroubleNeverScanned:
		return "It is set up, and no scan has looked at it yet."
	case core.TroubleOutdated:
		if core.InFuture(x.LastGoodScanAt, now) {
			return "The time of the last scan is still to come. The clock of this server was wrong, and nobody knows how old the scan is."
		}
		return "The last scan was good and is more than " + itoa(core.FreshDays) + " days ago. No scan has looked at it since."
	case core.TroubleRepaired:
		return "The last scan failed. The login works again since then, and no scan has looked at it yet."
	case core.TroubleLogin:
		return "The machine did not accept the key."
	case core.TroubleNoAnswer:
		return "No answer" + port + "."
	case core.TroubleRefused:
		return "The connection was refused" + port + "."
	case core.TroubleTimeout:
		return "The connection worked, and the check did not finish in time."
	case core.TroublePlatform:
		return "This system cannot be read by Provaset."
	case core.TroubleNoFacts:
		return "The login worked, and nothing could be read."
	}
	return "The last scan of it failed."
}

// sinceDay is "22 December", with the year when it is another one.
func sinceDay(now, t time.Time) string {
	if t.UTC().Year() == now.UTC().Year() {
		return t.UTC().Format("2 January")
	}
	return longDay(t)
}

// contentFacts are the facts about the detection content.
func contentFacts(now time.Time, c core.ContentStatus) []Pair {
	if !c.Active {
		return []Pair{{Name: "Version in use", Text: "None yet", Late: true, Sub: "without it nothing can be checked"}}
	}
	valid := Pair{Name: "Valid until", Text: longDay(c.Info.ExpiresAt)}
	if c.Info.Stale {
		valid.Text, valid.Late = sinceDay(now, c.Info.ExpiresAt)+", "+ago(now, c.Info.ExpiresAt), true
	}
	n := c.Info.DetectionsLoaded
	loaded := num(n) + ", none skipped"
	if k := len(c.Info.DetectionsSkipped); k > 0 {
		loaded = num(n) + ", " + num(k) + " skipped"
	}
	reviewed := Pair{Name: "Reviewed by a person", Text: num(c.Reviewed) + " of " + num(n)}
	if c.Rows != nil {
		loaded = num(n) + ", and version data for " + count(c.Rows.Platforms, "platform", "platforms")
		reviewed.Text += " detections"
		if c.Rows.ApprovedBy != "" {
			reviewed.Text += ". Version data: batch review by " + core.Visible(c.Rows.ApprovedBy, 100)
		}
	}
	if k := n - c.Reviewed; k > 0 {
		reviewed.Sub, reviewed.SubHref = plural(k, "Findings of the other one", "Findings of the other %s"), "/findings?reviewed=false"
	}
	version := Pair{Name: "Version in use", Text: num(c.Info.ContentVersion)}
	old, missing := 0, 0
	for _, f := range c.Feeds {
		old, missing = old+f.Old, missing+f.Missing
	}
	if old+missing > 0 {
		version.Late, version.SubHref = true, "/settings/content#files"
		version.Sub = plural(old+missing, "1 file of the content is not in use as it was signed", "%s files of the content are not in use as they were signed")
	}
	return []Pair{version, {Name: "Signed", Text: sinceDay(now, c.Info.GeneratedAt) + ", " + c.Info.GeneratedAt.UTC().Format("15:04") + " UTC"}, valid, {Name: "Detections", Text: loaded}, reviewed}
}

// scaleFor is a round number above the highest value of a plot.
func scaleFor(highest int) int {
	for step := 1; ; step *= 10 {
		for _, n := range []int{4, 10, 20, 40, 60, 80} {
			if n*step > highest {
				return n * step
			}
		}
	}
}

// enumerate writes "a, b and c".
func enumerate(names []string) string {
	switch n := len(names); n {
	case 0:
		return ""
	case 1:
		return names[0]
	default:
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
}
