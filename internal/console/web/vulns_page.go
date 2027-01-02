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

// The page of one vulnerability: what the last scan found out, the fix in numbered steps,
// whether it applies here with what was read on each machine, the CVEs, and beside them who
// does it until when, the reports about it, and what happened.

// vulnPage is the data of areas/vulnerabilities/vulnerability.html.
type vulnPage struct {
	core.VulnDetail
	Path    string
	Pill    string
	Attack  *vulnAttack
	Summary string

	Result *Result
	Gone   bool // a scan has read the repaired version on every machine
	Slim   bool // there is nothing to do: the maker has no fix yet
	// Said leads to the check when only one that nobody has read names all of it.
	Said    string
	Old     []string
	New     string
	Long    bool // the versions need a smaller type
	Closes  *vulnCloses
	Notes   []Point
	Steps   []vulnStep
	Interim *core.VulnSettingHelp // what helps until the update is in
	Shut    []*ShutStep           // the same, from what the flaws take
	Left    string                // what stays open after the fix

	Applies *vulnApplies
	Flaws   *vulnFlaws

	Form    *Form // status, person and date. Nil for who may not change them
	Status  Field
	Person  Field
	Due     Field
	Facts   []Pair // the same as text
	Ask     *vulnAskForm
	Asked   *vulnAsked
	AskHref string // for who may ask and not decide
	Reports []vulnReport
	Events  []vulnEvent
	Comment *Form
}

// vulnAttack says since when attackers use it.
type vulnAttack struct {
	Since      string
	Href, Link string // who says so
}

// vulnCloses says how many CVEs the fix ends.
type vulnCloses struct {
	Lead, Rest string
	Bar        []SplitPart
	Words      string
}

// vulnStep is one numbered step.
type vulnStep struct {
	Text       string
	Command    *Command
	Note       string
	Href, Link string
	Away       bool
	Done, Now  bool
	Again      bool // the button that scans again
	Off        bool // while a scan runs already
}

// vulnApplies is the block "Does it apply here?".
type vulnApplies struct {
	Read, Log string
	// One is the machine when there is one, Hosts are several.
	One    *vulnHost
	Hosts  []vulnHost
	Answer core.Answer
	// Lead is the number of CVEs that the answer is about.
	Lead  string
	On    string
	Split *Split
	Foot  PageOf
}

// vulnHost is one machine with what was read on it.
type vulnHost struct {
	ID, Name, Href, About string
	Answer                core.Answer
	Conditions            Conditions
	Open                  bool
	Not                   string // why what stands here is not from today
	Flaw                  string
	Needs                 string // what somebody needs to use this flaw
	Tried                 []TriedRow
	Check                 string // the page of the check behind it, when nobody has read that one
	Against               string // why it is open although a test got in
	Others                []vulnOther
}

// vulnOther is a CVE of the machine with another answer, or a number of them.
type vulnOther struct {
	Answer          core.Answer
	Text, Href, Why string
	Keep            string
	More            bool // not one CVE but the number of the others
}

// vulnFlaws are the CVEs.
type vulnFlaws struct {
	Count   string
	Filters Filters
	Rows    []vulnFlaw
	Clear   string
	Foot    PageOf
}

type vulnFlaw struct {
	core.VulnFlaw
	Href, Title, FixedIn string
}

type vulnAskForm struct {
	Form          *Form
	Head, Do      string
	To            string // where the form goes
	Status        string
	Reason, Until Field
	Cancel        string
}

// vulnAsked is a question that somebody asked.
type vulnAsked struct {
	ID, Lead, Until, Text string
	Mine, MayAnswer       bool
}

type vulnReport struct {
	Title, Href, Sub string
	Away             bool
}

type vulnEvent struct {
	Text, Quote, When string
	Remove            string // the address that takes a comment away
}

// vulnSeen are the fields that two people can change at once.
var vulnSeen = []Shared{{Key: "status", Words: "the status"}, {Key: "person", Words: "who has it"}, {Key: "due", Words: "the due date"}}

// assigneeValue is a person or a team in a field.
func assigneeValue(a core.Assignee) string {
	switch {
	case a.Team != nil:
		return "team:" + a.Team.ID
	case a.User != nil:
		return "user:" + a.User.ID
	}
	return ""
}

func (s *Server) vulnShow(w http.ResponseWriter, r *Request) error {
	return s.vulnRender(w, r, http.StatusOK, nil)
}

// readFlawQuery reads which CVEs the table shows.
func readFlawQuery(r *Request) (f core.FlawFilter, q url.Values, err error) {
	if r.Method != http.MethodGet {
		return core.FlawFilter{}, url.Values{}, nil
	}
	q = url.Values{}
	for _, name := range []string{"sev", "ans", "in", "more", "machine"} {
		for _, v := range r.URL.Query()[name] {
			if v = strings.TrimSpace(v); v != "" {
				q.Add(name, v)
			}
		}
	}
	for _, v := range q["sev"] {
		l := model.Level(v)
		if l != model.LevelUnknown && !slices.Contains(rated, l) {
			return f, q, core.Invalidf("sev", "There is no %q to filter by.", core.Visible(v, 40))
		}
		f.Severities = append(f.Severities, l)
	}
	for _, v := range q["ans"] {
		if v == "all" {
			f.All = true
		} else if a := core.Answer(v); slices.Contains(core.Answers(), a) {
			f.Answers = append(f.Answers, a)
		} else {
			return f, q, core.Invalidf("ans", "There is no %q to filter by.", core.Visible(v, 40))
		}
	}
	f.Attacked, f.Query, f.Page = slices.Contains(q["more"], "attacked"), q.Get("in"), pageNumber(r.URL.Query())
	f.Hosts = number(r.URL.Query().Get("machines"), 1, 10_000)
	if f.Machine = q.Get("machine"); f.Machine != "" && !core.ValidID(f.Machine) {
		return f, q, core.Invalidf("machine", "There is no %q to filter by.", core.Visible(f.Machine, 40))
	}
	return f, q, nil
}

// vulnRender shows the page, with a form that was refused when there is one.
func (s *Server) vulnRender(w http.ResponseWriter, r *Request, status int, refused *Form) error {
	f, q, err := readFlawQuery(r)
	if err != nil {
		return err
	}
	ctx, p, key := r.Context(), r.Principal, r.PathValue("key")
	scan := r.URL.Query().Get("scan")
	d, err := s.opts.Services.Vulnerabilities.Get(ctx, p, key, f, scan)
	if err != nil {
		return err
	}
	if d.Key != key && r.Method == http.MethodGet { // the key of one of its parts
		SeeOther(w, r, address(vulnHref(d.Key), r.URL.Query()))
		return nil
	}
	page := &vulnPage{VulnDetail: d, Path: vulnHref(d.Key), Gone: d.Status == core.VulnFixed}
	page.head(r.Now)
	if d.Attacked {
		if page.Attack, err = s.vulnAttack(ctx, r, d.AttackedIDs); err != nil {
			return err
		}
	}
	page.fix(r.Now)
	page.applies(r.Now, listQuery{path: page.Path, anchor: "#cves", q: q})
	page.flaws(listQuery{path: page.Path, anchor: "#cves", q: q})
	page.side(r, refused)
	page.reports()
	page.events(r.Now)
	title := d.Title
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "vulnerability", title, page)
}

// head is what stands above the two columns.
func (p *vulnPage) head(now time.Time) {
	switch p.VulnDetail.Status {
	case core.VulnAccepted, core.VulnFalseAlarm, core.VulnFixed:
		if p.Pill = p.VulnDetail.Status.Label(); p.RuledOut {
			p.Pill = "Ruled out"
		}
	}
	if p.Kind == core.VulnWaits {
		p.Title = p.Name + " has " + count(p.CVEs.Total(), "known flaw", "known flaws")
	}
	if p.Unread && p.VulnDetail.Status != core.VulnFixed {
		if p.Said = "/settings/content/checks?origin=detection&reviewed=false"; len(p.Automatic) == 1 {
			p.Said = checkHref(p.Automatic[0])
		}
	}
	p.Summary = core.Visible(p.VulnDetail.Summary, 400)
}

func (s *Server) vulnAttack(ctx context.Context, r *Request, ids []string) (*vulnAttack, error) {
	out := &vulnAttack{}
	if len(ids) == 0 || !core.IsCVE(ids[0]) {
		return out, nil
	}
	record, err := s.opts.Services.Attacks.Record(ctx, r.Principal, ids[0])
	if err != nil {
		return nil, err
	}
	for _, d := range record.Timeline { // the oldest first
		if at := dayOfText(d.Day); !at.IsZero() {
			out.Since = longDay(at)
			break
		}
	}
	for _, x := range record.Statements {
		y := newAttackSource(x)
		if y.Href != "" {
			out.Href, out.Link = y.Href, y.Name
			break
		}
	}
	return out, nil
}

// ---------- the fix ----------

func (p *vulnPage) part(k core.FixKind) *core.VulnPart {
	if i := slices.IndexFunc(p.Parts, func(x core.VulnPart) bool { return x.Kind == k }); i >= 0 {
		return &p.Parts[i]
	}
	return nil
}

// where names the machines that a step is for: those on which one of some parts is left.
func (p *vulnPage) where(kinds ...core.FixKind) string {
	var names []string
	n := 0
	for _, k := range kinds {
		if x := p.part(k); x != nil {
			n = max(n, x.Machines)
		}
	}
	if p.AskedFor && n > 1 && slices.Contains(kinds, p.Hosts[0].Part) { // somebody comes from this machine
		return core.Visible(p.Hosts[0].Machine.Name, 60) + " and " + count(n-1, "more machine", "more machines")
	}
	for _, h := range p.Hosts {
		if slices.Contains(kinds, h.Part) {
			names = append(names, core.Visible(h.Machine.Name, 60))
		}
	}
	switch {
	case len(names) == 0 || len(names) > 3 || n > len(names):
		return count(max(n, len(names)), "machine", "machines")
	case len(names) == 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func (p *vulnPage) fix(now time.Time) {
	for _, h := range p.Hosts {
		if v := core.Visible(h.Installed, 60); v != "" && h.Part != core.FixNone && !slices.Contains(p.Old, v) {
			p.Old = append(p.Old, v)
		}
	}
	if len(p.Old) > 2 {
		p.Old = []string{count(len(p.Old), "version", "versions")}
	}
	p.New = core.Visible(cmp.Or(p.FixedVersion, strings.Join(p.Versions, ", ")), 120)
	switch kind := p.VulnDetail.Fix.Kind; {
	case p.Gone:
		p.gone(now)
		return
	case p.Kind == core.VulnWaits:
		p.Slim, p.Old, p.New, p.Long = true, nil, p.Do, true
		p.waits(now)
		p.scanned(now)
		return
	case kind == core.FixSetting, p.New == "":
		p.Old, p.New = nil, p.Do
	case kind == core.FixRestart, kind == core.FixStop, kind == core.FixUnread, kind == core.FixLivePatch:
		p.Old, p.New = nil, p.Do
	}
	p.Long = len(p.New)+len(strings.Join(p.Old, "")) > 24
	p.closes()
	p.steps()
	p.scanned(now)
}

// gone is the page of something that a scan has found repaired.
func (p *vulnPage) gone(now time.Time) {
	res := Result{Tone: "ok", Icon: "check", Lead: "Fixed " + atTime(now, p.FixedAt)}
	if len(p.Done) > 0 && !slices.ContainsFunc(p.Done, func(d core.VulnDone) bool { return !ruledOut(d.Resolution) }) {
		res.Lead = "Ruled out " + atTime(now, p.FixedAt) // nobody has repaired it
	}
	if len(p.Done) > 0 {
		res.Text = doneText(p.Done[0])
		if n := p.DoneTotal; n > 1 {
			res.Text = count(n, "machine", "machines") + ", the last one: " + res.Text
		}
	}
	p.Result = &res
	if p.New == "" && len(p.Done) > 0 {
		p.New = core.Visible(p.Done[0].Version, 120)
	}
	if p.New == "" {
		p.New = p.Name
	}
	p.Long = len(p.New) > 24
	if p.Waiting > 0 {
		p.Left = count(p.Waiting, "CVE waits", "CVEs wait") + " for an update from " + core.MakerOf(p.VulnDetail.Fix)
	}
}

// ruledOut says that the content does not find the flaw in what is installed any more, and that
// nothing else has changed.
func ruledOut(r core.Resolution) bool { return r.RuledOut() || r == core.ResolvedBelowIntroduced }

// doneText says what the scan read that closed it.
func doneText(d core.VulnDone) string {
	name := core.Visible(d.Machine.Name, 60)
	switch {
	case ruledOut(d.Resolution):
		return core.ResolutionLabel(d.Resolution) + ": " + name
	case d.Version != "":
		return name + " has " + core.Visible(d.Version, 60)
	case d.Resolution == core.ResolvedPackageGone:
		return "It is no longer installed on " + name
	}
	return core.ResolutionLabel(d.Resolution) + " on " + name
}

func (p *vulnPage) waits(now time.Time) {
	text := ""
	if p.VulnDetail.Fix.Loose() {
		return
	}
	if !p.FixedAt.IsZero() && len(p.Done) > 0 { // somebody has installed what there was
		names := make([]string, 0, len(p.Done))
		for _, d := range p.Done {
			names = append(names, core.Visible(d.Machine.Name, 60))
		}
		p.Result = &Result{Tone: "ok", Icon: "check", Lead: p.hasUpdate(names, p.DoneTotal), Text: "Fixed " + atTime(now, p.FixedAt) + ": " + p.closedHere(p.Done)}
		if p.VulnDetail.Fix.Kind == core.FixNone {
			p.New = "No newer update from " + core.MakerOf(p.VulnDetail.Fix) + " yet"
		}
	}
	if at := p.readAt(); !at.IsZero() {
		text = "Looked " + atTime(now, at)
	}
	if text != "" {
		p.Notes = append(p.Notes, Point{Icon: "clock", Text: text})
	}
}

// hasUpdate says on which machines the update is installed, n in all.
func (p *vulnPage) hasUpdate(names []string, n int) string {
	if n > 3 || n > len(names) {
		return count(n, "machine has", "machines have") + " the update"
	}
	return enumerate(names) + plural(n, " has", " have") + " the update"
}

// closedHere says how many CVEs the update has closed, and how many wait for the next one.
func (p *vulnPage) closedHere(done []core.VulnDone) string {
	n, waiting := 0, p.Waiting
	for _, d := range done {
		n = max(n, d.CVEs)
	}
	if p.Kind == core.VulnWaits {
		waiting = p.CVEs.Total()
	}
	return count(n, "CVE is closed", "CVEs are closed") + ", " + count(waiting, "waits", "wait") + " for the next update from " + core.MakerOf(p.VulnDetail.Fix)
}

// readAt is when the last of its machines was read.
func (p *vulnPage) readAt() (at time.Time) {
	for _, h := range p.Hosts {
		if h.ReadAt.After(at) {
			at = h.ReadAt
		}
	}
	return at
}

func (p *vulnPage) closes() {
	total := p.CVEs.Total()
	if p.Kind == core.VulnSetting || p.VulnDetail.Fix.Kind == core.FixRelease || p.VulnDetail.Fix.Kind == core.FixUnread || total == 0 { // reading closes nothing
		return
	}
	c := &vulnCloses{}
	left := min(p.Vulnerability.Left.Total(), total) // waits for its maker, or only an unread check names a later version that ends it
	ends := total - left
	switch {
	case left == 0 && total == 1:
		c.Lead = "Closes the CVE"
	case left == 0:
		c.Lead = "Closes all " + num(total) + " CVEs"
	default:
		c.Lead = "Closes " + count(ends, "CVE", "CVEs")
		if p.Applied() > 0 {
			switch ends := p.Vulnerability.Closes(); {
			case ends == p.Applied():
				c.Rest = ", " + plural(ends, "including the one that applies", "including all "+num(ends)+" that apply")
			default:
				c.Rest = ", " + num(ends) + " of the " + num(p.Applied()) + " that apply"
			}
		} else {
			c.Rest = " of " + num(total)
		}
	}
	if n := p.CVEs.NotChecked; n > 0 && p.Applied() > 0 { // "1 of the 1 that apply" is not all of it
		c.Rest += ". " + num(n) + " not checked"
	}
	c.Words = num(ends) + " of " + count(total, "CVE", "CVEs") + " closed"
	n, classes := []int{ends}, []string{"r-on"}
	if left > 0 {
		n, classes = append(n, left), append(classes, "r-off")
	}
	for i, x := range barParts(n, .5, 1.4) {
		c.Bar = append(c.Bar, SplitPart{Class: classes[i], X: percent(x[0]), W: percent(x[1])})
	}
	p.Closes = c
}

// steps are what somebody has to do, and the scan that proves it. The console does none of
// it: it installs nothing.
func (p *vulnPage) steps() {
	fix := p.VulnDetail.Fix
	add := func(x vulnStep) { p.Steps = append(p.Steps, x) }
	restart := p.Restart
	if restart == nil {
		restart = &core.Restart{Kind: core.RestartUnknown}
	}
	if p.part(core.FixSubscription) != nil {
		x := vulnStep{Text: "Get the vendor's subscription for " + p.where(core.FixSubscription)}
		if of := fix.Service(); of != "" {
			x.Text = "Attach " + of + " on " + p.where(core.FixSubscription)
		}
		add(x)
	}
	updated := false // a command has the package
	for _, k := range []core.FixKind{core.FixUpdate, core.FixSubscription, core.FixBuild, core.FixDisputed} {
		if p.part(k) == nil || updated {
			continue
		}
		updated = true
		f := fix
		f.Kind = core.FixUpdate
		command, note := core.UpdateOf(f, p.Installed)
		x := vulnStep{Text: "Run this on " + p.where(core.FixUpdate, core.FixSubscription, core.FixBuild, core.FixDisputed), Note: note}
		if command == "" {
			x.Text = "Install " + cmp.Or(core.Visible(p.FixedVersion, 120), "the update of "+p.Name) + " on " + p.where(core.FixUpdate, core.FixSubscription, core.FixBuild, core.FixDisputed)
		} else {
			c := newCommand(strings.ReplaceAll(command, " && ", "\n"))
			x.Command = &c
		}
		if k == core.FixBuild {
			x.Text = "Install the package of this release on " + p.where(core.FixBuild)
		}
		add(x)
	}
	if p.part(core.FixStop) != nil {
		add(vulnStep{Text: "Stop the old program on " + p.where(core.FixStop), Note: "The package is gone, and its program still runs."})
	}
	waits := p.part(core.FixRestart) // installed already, and the old one runs
	if updated || waits != nil {
		x := vulnStep{Now: waits != nil && !updated}
		where := p.where(core.FixUpdate, core.FixRestart)
		switch {
		case restart.Kind == core.RestartMachine:
			if x.Text = "Restart " + where; x.Now {
				c := newCommand("sudo reboot")
				x.Command = &c
			}
		case fix.Package == "openssh" && waits == nil: // its package does it by itself
			p.Notes = append(p.Notes, Point{Icon: "restart", Text: "No restart of the machine"})
		case restart.Kind == core.RestartService:
			var names []string
			for _, y := range restart.Programs {
				if name := core.Visible(y.Name, 40); !slices.Contains(names, name) {
					names = append(names, name)
				}
			}
			plan := core.PlanRestart(restart.Programs)
			x.Text, x.Note = "Restart "+someNames(names, 3), leftToRestart(plan)
			if plan.Command() != "" {
				c := newCommand(plan.Command())
				x.Command = &c
			}
			if len(plan.Machine) == 0 {
				p.Notes = append(p.Notes, Point{Icon: "restart", Text: "No restart of the machine"})
			}
		case fix.Package != "":
			x.Text = "Restart what still uses the old version"
			if fix.Ecosystem == model.EcosystemDeb {
				c := newCommand("sudo needrestart -r l")
				x.Command, x.Note = &c, "needrestart comes with sudo apt-get install needrestart"
			}
		}
		if x.Now && !updated { // the first step is done, and the page shows that
			p.Steps = append([]vulnStep{{Text: "Install the update", Done: true}}, p.Steps...)
		}
		if x.Text != "" {
			add(x)
		}
	}
	if p.part(core.FixLivePatch) != nil && !updated {
		c := newCommand("sudo kpatch list")
		add(vulnStep{Text: "Look whether the live patch is loaded on " + p.where(core.FixLivePatch), Command: &c})
	}
	switch fix.Kind {
	case core.FixSetting:
		p.settingSteps()
	case core.FixRelease:
		x := vulnStep{Text: "Move " + p.where(core.FixRelease) + " to a release that still gets security fixes"}
		if fix.Package != "" {
			x.Text = "Install a version of " + p.Name + " that still gets security fixes on " + p.where(core.FixRelease)
		}
		add(x)
	case core.FixUnread:
		x := vulnStep{Text: "Let the scanner read what is installed"}
		if len(p.Hosts) > 0 {
			x.Href, x.Link = "/settings/logins/refused/"+p.Hosts[0].Machine.ID, "See what could not be read on "+core.Visible(p.Hosts[0].Machine.Name, 60)
		}
		add(x)
	}
	if p.Kind == core.VulnUpdate && p.Setting != nil {
		p.Interim = p.Setting
	}
	for _, x := range p.ShutBy[:min(len(p.ShutBy), 5)] {
		p.Shut = append(p.Shut, newShutStep(x.Do, x.Flaws))
	}
	if p.MayWork && p.VulnDetail.Status != core.VulnAccepted && p.VulnDetail.Status != core.VulnFalseAlarm {
		add(vulnStep{Again: true})
	}
	if p.Waiting > 0 {
		p.Left = count(p.Waiting, "CVE waits", "CVEs wait") + " for the next update from " + core.MakerOf(fix)
	}
	if p.Beyond > 0 {
		if p.Left != "" {
			p.Left += ". "
		}
		p.Left += count(p.Beyond, "CVE is", "CVEs are") + " repaired only in a later version that an automatic check names, not reviewed"
	}
}

func (p *vulnPage) settingSteps() {
	x := vulnStep{Text: "Change the setting on " + p.where(core.FixSetting)}
	if h := p.Setting; h != nil {
		x.Note = core.Visible(h.Text, 400)
		if h.Setting != "" {
			x.Text = "Set this on " + p.where(core.FixSetting)
			if h.File != "" {
				x.Text += ", in " + core.Visible(h.File, 120)
			}
			c := newCommand(h.Setting)
			x.Command = &c
		}
		if h.SideEffect != "" {
			x.Note = core.Visible(h.SideEffect, 300)
		}
	}
	p.Steps = append(p.Steps, x)
}

// scanned is what the scan says that the page follows, or the last one when something was
// installed and the old one still runs.
func (p *vulnPage) scanned(now time.Time) {
	x := p.Scan
	names := func(list []string) string {
		if len(list) > 3 {
			return count(len(list), "machine", "machines")
		}
		return enumerate(list)
	}
	if x == nil {
		if p.Kind == core.VulnUpdate && p.VulnDetail.Fix.Kind == core.FixRestart {
			p.Result = &Result{Icon: "restart", Lead: p.runsOld(), Text: "Scanned " + atTime(now, p.readAt())}
		}
		return
	}
	var on []string
	for _, m := range x.On {
		on = append(on, core.Visible(m.Name, 60))
	}
	if !x.State.Ended() {
		p.Result = &Result{Icon: "scans", Lead: "Scanning " + names(on), Text: cmp.Or(x.Phase, "Waits for its turn"), Bar: true, Percent: x.Percent, Follow: true}
		for i := range p.Steps {
			p.Steps[i].Off = true
		}
		return
	}
	var still, gone, versions []string
	for _, h := range x.Still {
		still = append(still, core.Visible(h.Machine.Name, 60))
		if v := core.Visible(h.Installed, 60); !slices.Contains(versions, v) { // "" where its package is gone
			versions = append(versions, v)
		}
	}
	for _, g := range x.Gone {
		gone = append(gone, core.Visible(g.Machine.Name, 60))
	}
	res := &Result{Icon: "alert", Text: "Scanned " + atTime(now, x.At)}
	old := "the old version"
	if len(versions) == 1 && versions[0] != "" {
		old = versions[0]
	}
	switch {
	case len(x.NotRead) > 0 && len(still)+len(gone) == 0:
		n := x.NotRead[0]
		res.Lead = core.Visible(n.Machine.Name, 60) + " was not scanned"
		if len(x.NotRead) > 1 {
			res.Lead = count(len(x.NotRead), "machine was", "machines were") + " not scanned"
		}
		if why := faultWords(n.Kind); why != "" {
			res.Lead += ": " + why
		}
		res.Text = "Tried " + atTime(now, x.At)
		if res.Href, res.Link = "/settings/logins/refused/"+n.Machine.ID, "See what to do"; n.Kind == core.ErrorLogin {
			res.Link = "Repair the login"
		}
	case len(gone) > 0 && len(still) > 0:
		res.Lead = names(gone) + plural(len(gone), " is fixed. ", " are fixed. ") + "Still " + old + " on " + names(still)
	case len(gone) > 0 && (p.Kind == core.VulnWaits || p.Waiting > 0): // the rest is the work of the maker
		res.Icon, res.Tone, res.Lead = "check", "ok", p.hasUpdate(gone, len(gone))
		res.Text += ". " + sentence(p.closedHere(x.Gone))
	case len(gone) > 0:
		res.Icon, res.Tone, res.Lead = "check", "ok", names(gone)+plural(len(gone), " is fixed", " are fixed")
	case len(still) > 0 && p.VulnDetail.Fix.Kind == core.FixRestart:
		res.Icon, res.Lead = "restart", p.runsOld()
	case len(still) > 0 && p.Kind == core.VulnSetting:
		res.Lead = "Still the same: the setting was not changed yet"
	case len(still) > 0 && p.Kind == core.VulnUpdate:
		res.Lead = "Still " + old + ": the update is not installed yet"
	case len(still) > 0:
		res.Lead = "No update from " + core.MakerOf(p.VulnDetail.Fix) + " yet"
	default:
		return
	}
	if n := len(x.NotRead); n > 0 && len(still)+len(gone) > 0 {
		res.Text += ". " + count(n, "machine was", "machines were") + " not scanned"
	}
	p.Result = res
}

// runsOld says that a restart is what is left.
func (p *vulnPage) runsOld() string {
	return "The update is installed, the old version still runs"
}

// faultWords is why a scan did not get into a machine, in a few words. A machine that is off gives
// no answer, as everywhere else.
func faultWords(k core.ErrorKind) string {
	if k == core.ErrorUnreachable {
		return "no answer"
	}
	return lowerFirst(core.ErrorKindLabel(k))
}

// atTime is a time after a verb: "today, 14:06", "24 December, 05:00". It is in the zone of
// now, which is the one of the reader: see readerNow.
func atTime(now, t time.Time) string {
	local := t.In(now.Location())
	switch {
	case t.IsZero():
		return "never"
	case daysFrom(now, t) == 0:
		return "today, " + clockOf(now, t, "15:04")
	case local.Year() != now.Year() && daysFrom(now, t) < -200:
		return clockOf(now, t, "2 January 2006, 15:04")
	}
	return clockOf(now, t, "2 January, 15:04")
}

// sinceThen says that a scan after the one that a page shows has failed, and why. What is
// only old has no words of its own: the date says it.
func sinceThen(t core.Trouble) string {
	switch t {
	case core.TroubleNone, core.TroubleNeverScanned, core.TroubleOutdated, core.TroubleNotSetUp, core.TroubleRepaired:
		return ""
	}
	return ". Not scanned since: " + lowerFirst(troubleWords(t))
}

// ---------- does it apply ----------

func (p *vulnPage) applies(now time.Time, here listQuery) {
	if p.Gone || len(p.Hosts) == 0 {
		return
	}
	a := &vulnApplies{Answer: p.Answer}
	hosts := max(p.HostsTotal, p.Machines) // also those that have the update and wait for the next one
	total := p.CVEs.Total()
	for i, h := range p.Hosts {
		name := core.Visible(h.Machine.Name, 100)
		x := vulnHost{ID: "on-" + h.Machine.ID, Name: name, Href: "/machines/" + h.Machine.ID, About: aboutHost(h), Answer: h.Applies.Answer, Conditions: newConditions(name, h.Applies), Open: i == 0 || !p.AskedFor && h.Applies.Answer != p.Hosts[i-1].Applies.Answer && i < 4}
		if total > 1 && h.Flaw != "" {
			x.Flaw = core.Visible(h.Flaw, 60)
		}
		x.Needs, x.Against = h.Applies.Needs, triedAgainst(h.Applies)
		if slices.Contains(p.Automatic, h.Flaw) {
			x.Check = checkHref(h.Flaw)
		}
		one := ""
		if total == 1 {
			one = h.Flaw
		}
		x.Tried = triedRows(now, h.Tried, one)
		for _, y := range h.Others {
			z := vulnOther{Answer: y.Answer, Text: core.Visible(y.ID, 60), Why: y.Why, Keep: core.Visible(y.Keep, 200)}
			if y.ID == "" {
				z.More, z.Text, z.Href = true, count(y.N, "more CVE", "more CVEs"), here.with("ans", string(y.Answer))
			} else if core.IsCVE(y.ID) {
				z.Href = flawHref(y.ID)
			}
			x.Others = append(x.Others, z)
		}
		switch {
		case h.Paused:
			x.Not = "Paused, read " + atTime(now, h.ReadAt)
		case h.ReadAt.IsZero():
			x.Not = "Never read"
		case daysFrom(now, h.ReadAt) < 0 || h.Trouble != core.TroubleNone:
			x.Not = "Read " + atTime(now, h.ReadAt) + sinceThen(h.Trouble)
		}
		a.Hosts = append(a.Hosts, x)
	}
	first := p.Hosts[0]
	if first.ScanID != "" {
		a.Log = "/scans/" + first.ScanID + "/machines/" + itoa(first.Position) + "/log"
	}
	if hosts == 1 {
		a.One, a.Hosts = &a.Hosts[0], nil
		if a.Read = a.One.Not; a.Read == "" {
			a.Read = "Read " + atTime(now, first.ReadAt)
		}
	} else if at := p.readAt(); !at.IsZero() {
		a.Read, a.Log = "Read "+atTime(now, at), ""
	}
	if total > 1 && hosts == 1 {
		a.Lead = num(p.CVEs.Get(p.Answer)) + " of " + num(total) + " CVEs"
		if p.CVEs.Get(p.Answer) == total {
			a.Lead = "All " + num(total) + " CVEs"
		}
	}
	if total > 1 {
		if p.CVEs.Get(p.Answer) < total {
			split := newSplit(p.CVEs, func(x core.Answer) string { return here.with("ans", string(x)) }, p.VulnDetail.Flaws.Shown)
			a.Split = &split
		}
	}
	if p.AskedFor && hosts > 1 {
		a.Answer, a.Lead = first.Applies.Answer, "on "+core.Visible(first.Machine.Name, 100)
		a.On = ". " + count(hosts-1, "more machine has it", "more machines have it")
	} else if hosts > 1 { // each answer with its machines, so that none of them is the sum of all
		n := p.HostAnswers
		if a.Lead = "on " + count(n.Get(p.Answer), "machine", "machines"); n.Get(p.Answer) == hosts {
			a.Lead = "on all " + num(hosts) + " machines"
		}
		for _, x := range core.Answers() {
			if x != p.Answer && n.Get(x) > 0 {
				a.On += ", " + strings.ToLower(x.Word()) + " on " + num(n.Get(x))
			}
		}
	}
	if hosts > core.MaxVulnMachines {
		at := func(n int) string {
			return address(here.path, url.Values{"machines": {itoa(n)}}) + "#applies"
		}
		n := max(p.HostsPage, 1)
		a.Foot = PageOf{From: (n-1)*core.MaxVulnMachines + 1, To: (n-1)*core.MaxVulnMachines + len(p.Hosts), Total: hosts}
		if n > 1 {
			a.Foot.Back = at(n - 1)
		}
		if a.Foot.To < hosts {
			a.Foot.Next = at(n + 1)
		}
	}
	p.Applies = a
}

// aboutHost is the system and the owner of a machine.
func aboutHost(h core.VulnMachine) string {
	out := core.Visible(h.OS, 60)
	if h.Owner != "" {
		out = strings.TrimPrefix(out+", "+core.Visible(h.Owner, 60), ", ")
	}
	return out
}

// ---------- the CVEs ----------

func (p *vulnPage) flaws(here listQuery) {
	total := p.CVEs.Total()
	if p.Gone || total == 0 || p.Kind == core.VulnSetting && total == 1 && !core.IsCVE(p.FlawID) {
		return
	}
	list := p.VulnDetail.Flaws
	f := &vulnFlaws{Count: num(total), Clear: here.path + "#cves"}
	chosen := len(here.q)
	if machine := here.q["machine"]; len(machine) > 0 { // it stays, and it is no choice of CVEs
		f.Clear = address(here.path, url.Values{"machine": machine}) + "#cves"
		chosen--
	}
	if list.Total < total {
		f.Count = num(list.Total) + " of " + num(total)
	}
	if total > core.FlawPageSize || chosen > 0 {
		shown := listQuery{path: here.path, anchor: here.anchor, q: url.Values{}}
		for k, v := range here.q {
			shown.q[k] = v
		}
		if len(shown.q["ans"]) == 0 { // the list began with the most urgent answer by itself
			for _, a := range list.Shown {
				shown.q.Add("ans", string(a))
			}
		}
		f.Filters = Filters{Action: here.path + "#cves", Clear: here.with("ans", "all"), Find: &Find{"in", here.q.Get("in")}, Chips: here.sevChips(list.Severities, rated[:4]...)}
		if list.Severities.Info > 0 {
			f.Filters.Chips = here.sevChips(list.Severities, rated...)
		}
		var answers [][2]string
		for _, a := range core.Answers() {
			if p.CVEs.Get(a) > 0 {
				answers = append(answers, [2]string{string(a), a.Word()})
			}
		}
		f.Filters.Groups = []FilterGroup{shown.group("Applies", "ans", answers...)}
		if p.Attacked {
			f.Filters.Groups = append(f.Filters.Groups, shown.group("More", "more", [2]string{"attacked", "Used in attacks"}))
		}
		f.Filters.Tokens = shown.tokens(f.Filters.Groups)
		for i := range f.Filters.Tokens { // without one they are all there
			if len(shown.q["ans"]) == 1 && strings.HasPrefix(f.Filters.Tokens[i].Text, "Applies: ") {
				f.Filters.Tokens[i].Href = here.with("ans", "all")
			}
		}
		f.Filters.N = len(f.Filters.Tokens)
		for _, name := range []string{"sev", "machine"} {
			for _, v := range here.q[name] {
				f.Filters.Keep = append(f.Filters.Keep, Hidden{name, v})
			}
		}
	}
	for _, x := range list.Items {
		y := vulnFlaw{VulnFlaw: x, Title: title(x.Title, 300), FixedIn: core.Visible(x.FixedVersion, 80)}
		if core.IsCVE(x.ID) {
			y.Href = flawHref(x.ID)
		}
		f.Rows = append(f.Rows, y)
	}
	if list.Total > core.FlawPageSize {
		f.Foot = here.pageOf(list.Page, core.FlawPageSize, len(list.Items), list.Total)
	}
	p.Flaws = f
}

// ---------- beside it ----------

// stored is the state that the form of status, person and date begins with.
func (p *vulnPage) stored() url.Values {
	return vulnStored(p.VulnDetail)
}

func vulnStored(d core.VulnDetail) url.Values {
	return url.Values{"status": {string(d.Status)}, "person": {assigneeValue(d.Care.Assignee)}, "due": {isoDate(d.DueAt)}}
}

func (p *vulnPage) side(r *Request, refused *Form) {
	now, status := r.Now, p.VulnDetail.Status
	stored := p.stored()
	ask := ""
	if r.Method == http.MethodGet {
		ask = r.URL.Query().Get("ask")
	}
	if refused != nil && refused.Get("form") == "ask" {
		ask = refused.Get("status")
	}
	if p.MayWork && status != core.VulnFixed {
		form := NewForm(url.Values{"status": stored["status"], "person": stored["person"], "due": stored["due"]}).Stored(stored, vulnSeen)
		if refused != nil && refused.Get("form") != "ask" {
			form = refused
		}
		form.Name("status", "status", "the status")
		form.Name("person", "assignee", "who has it")
		form.Name("due", "due_at", "the date")
		p.Form = form
		options := []Option{{Value: string(core.VulnOpen), Text: "Open"}, {Value: string(core.VulnInProgress), Text: "In progress"}}
		if p.Kind == core.VulnWaits { // nobody can begin something that its maker has to do
			options = options[:1]
		}
		if p.MayAccept || status == core.VulnAccepted || status == core.VulnFalseAlarm {
			accept, alarm := "Accept the risk", "False alarm"
			if status == core.VulnAccepted {
				accept = "Risk accepted"
			}
			options = append(options, Option{Value: string(core.VulnAccepted), Text: accept}, Option{Value: string(core.VulnFalseAlarm), Text: alarm})
		}
		p.Status = form.Field(Field{ID: "status", Label: "Status", Type: "select", Options: options})
		decided := status == core.VulnAccepted || status == core.VulnFalseAlarm
		if p.Kind != core.VulnWaits && !decided {
			people := []Option{{Value: "", Text: "Nobody"}}
			for _, x := range p.People.People {
				people = append(people, Option{Value: "user:" + x.ID, Text: core.Visible(cmp.Or(x.DisplayName, x.Name), 60)})
			}
			for _, x := range p.People.Teams {
				people = append(people, Option{Value: "team:" + x.ID, Text: core.Visible(x.Name, 60)})
			}
			if v := assigneeValue(p.Care.Assignee); v != "" && !slices.ContainsFunc(people, func(o Option) bool { return o.Value == v }) {
				people = append(people, Option{Value: v, Text: core.Visible(p.Care.Assignee.Label(), 60)})
			}
			p.Person = form.Field(Field{ID: "person", Label: "Assigned to", Type: "select", Options: people})
			if c := careOf(p.Vulnerability); c.Part != "" {
				p.Person.Hint = sentence(c.Part)
			}
			p.Due = form.Field(Field{ID: "due", Label: "Due", Type: "date"})
		}
	} else if status != core.VulnFixed {
		c := careOf(p.Vulnerability)
		p.Facts = []Pair{{Name: "Status", Text: status.Label()}}
		if p.Kind != core.VulnWaits {
			p.Facts = append(p.Facts, Pair{Name: "Assigned to", Text: cmp.Or(c.Name, "Nobody"), None: c.Name == "", Sub: c.Part}, Pair{Name: "Due", Text: cmp.Or(dueWord(now, p.DueAt), "None"), None: p.DueAt.IsZero()})
		}
	} else {
		p.Facts = []Pair{{Name: "Status", Text: "Fixed"}}
	}
	if !p.VulnDetail.Until.IsZero() {
		p.Facts = append(p.Facts, Pair{Name: "Until", Text: longDay(p.VulnDetail.Until)})
		if p.Reason != "" {
			p.Facts = append(p.Facts, Pair{Name: "Reason", Text: core.Visible(p.Reason, 500)})
		}
	}
	open := status == core.VulnOpen || status == core.VulnInProgress
	if !p.MayAccept && open && p.VulnDetail.Asked == nil {
		p.AskHref = p.Path + "?ask=accepted#ask"
	}
	extend := p.MayAccept && ask == string(core.VulnAccepted) && status == core.VulnAccepted
	if (ask == string(core.VulnAccepted) || ask == string(core.VulnFalseAlarm) && p.MayAccept) && (open || extend) {
		p.Ask = p.askForm(now, core.VulnStatus(ask), refused)
		p.AskHref = ""
	}
	if extendable := p.MayAccept && status == core.VulnAccepted && p.Ask == nil; extendable {
		p.AskHref = p.Path + "?ask=accepted#ask"
	}
	if x := p.VulnDetail.Asked; x != nil {
		p.Asked = &vulnAsked{ID: x.ID, Lead: core.Visible(cmp.Or(x.By.Public(), "Somebody"), 60) + " asks to accept the risk", Text: core.Visible(x.Text, 1000), Mine: x.By.ID == r.Principal.UserID, MayAnswer: p.MayAccept}
		if !x.Until.IsZero() {
			p.Asked.Until = "Until " + longDay(x.Until)
		}
	}
	if r.Principal.Roles.Has(core.RoleContributor) && status != core.VulnFixed {
		p.Comment = NewForm(url.Values{})
	}
}

// askForm is the form that accepts a risk, calls it a false alarm, or asks for it.
func (p *vulnPage) askForm(now time.Time, status core.VulnStatus, refused *Form) *vulnAskForm {
	form := refused
	if form == nil || form.Get("form") != "ask" {
		form = NewForm(url.Values{"until": {isoDate(now.AddDate(0, 3, 0))}})
		if status == core.VulnAccepted && !p.VulnDetail.Until.IsZero() {
			form.Set("until", isoDate(p.VulnDetail.Until))
			form.Set("reason", p.Reason)
		}
	}
	form.Name("reason", "reason", "the reason")
	form.Name("until", "expires_at", "the date")
	a := &vulnAskForm{Form: form, Head: "Accept the risk", Do: "Save", To: p.Path, Status: string(status), Cancel: p.Path}
	if status == core.VulnFalseAlarm {
		a.Head = "False alarm"
	} else {
		a.Until = form.Field(Field{ID: "until", Label: "Until", Type: "date", Required: true, Min: isoDate(now.AddDate(0, 0, 1)), Max: isoDate(now.AddDate(0, 0, core.MaxExceptionDays))})
	}
	if !p.MayAccept {
		a.Head, a.Do, a.To = "Ask to accept the risk", "Send", p.Path+"/ask"
	}
	a.Reason = form.Field(Field{ID: "reason", Label: "Reason", Type: "area", Rows: 2, Required: true, MaxLength: 1000, Focus: true})
	return a
}

// reports are what the organisation has written about it.
func (p *vulnPage) reports() {
	for _, x := range slices.Concat(p.VulnDetail.Reports.Open, p.VulnDetail.Reports.Folded) {
		link, ok := core.SafeLink(x.URL)
		if !ok {
			continue
		}
		y := vulnReport{Title: core.Visible(x.Title, 160), Href: link, Sub: hostOf(link), Away: true}
		if !x.Day.IsZero() {
			y.Sub = longDay(x.Day)
		}
		if x.Handling != "" { // who may get it
			y.Sub = strings.TrimPrefix(y.Sub+", "+core.Visible(string(x.Handling), 40), ", ")
		}
		p.Reports = append(p.Reports, y)
	}
}

// events are what happened, the newest first.
func (p *vulnPage) events(now time.Time) {
	for _, e := range p.VulnDetail.Events {
		who := core.Visible(e.By.Public(), 60)
		x := vulnEvent{When: dayTime(now, e.At)}
		// A decision of before design A could be about a part of it.
		it, on := "it", ""
		if e.Flaw != "" {
			it = core.Visible(e.Flaw, 60)
		}
		if e.Machine != "" {
			on = " on " + core.Visible(e.Machine, 100)
		}
		switch e.Kind {
		case core.VulnFound:
			x.Text = "Found by " + map[bool]string{true: "the first scan", false: "a scan"}[e.First]
		case core.VulnCommented:
			if x.Text, x.Quote = cmp.Or(who, "Somebody"), core.Visible(e.Text, 4000); e.Removed {
				x.Text, x.Quote = x.Text+" wrote a comment that was taken away", ""
			} else if e.MayRemove {
				x.Remove = p.Path + "/comments/" + e.CommentID + "/remove"
			}
		case core.VulnNoted:
			x.Text, x.Quote = cmp.Or(who, "Somebody")+" wrote a note", core.Visible(e.Text, 4000)
		case core.VulnAcceptedNow:
			x.Text = cmp.Or(who, "Somebody") + " accepted the risk"
			if e.Flaw != "" {
				x.Text += " of " + it
			}
			if x.Text += on; e.Alarm {
				x.Text = cmp.Or(who, "Somebody") + " marked " + it + on + " as a false alarm"
			}
			if !e.Until.IsZero() && !e.Alarm {
				x.Text += " until " + longDay(e.Until)
			}
			x.Quote = core.Visible(e.Text, 1000)
		case core.VulnOpenedAgain:
			x.Text, x.Quote = cmp.Or(who, "The end of the exception")+" opened "+it+on+" again", core.Visible(e.Text, 1000)
		case core.VulnAskedNow:
			if x.Text, x.Quote = cmp.Or(who, "Somebody")+" asked to accept the risk", core.Visible(e.Text, 1000); !e.Until.IsZero() {
				x.Text += " until " + longDay(e.Until)
			}
		case core.VulnRefusedNow:
			x.Text, x.Quote = cmp.Or(who, "Somebody")+" refused to accept it, so it stays open", core.Visible(e.Text, 1000)
		case core.VulnClosedNow:
			x.Text = "Fixed, a scan has read it"
		case core.VulnTask:
			if x.Text = taskEventText(now, who, e.Task); x.Text == "" {
				continue
			}
			x.Quote = core.Visible(e.Task.Reason, 1000)
		default:
			continue
		}
		p.Events = append(p.Events, x)
	}
}

// dayTime is a time in the activity: "22 December, 08:49".
func dayTime(now, t time.Time) string { return sentence(atTime(now, t)) }

// taskEventText says what somebody changed about who does it until when.
func taskEventText(now time.Time, who string, e *core.TaskEvent) string {
	if e == nil {
		return ""
	}
	who = cmp.Or(who, "Somebody")
	day := func(s string) string { return longDay(dayOfText(s)) }
	took := func() string {
		if e.To == "" {
			return who + " took the person out"
		}
		if to := core.Visible(e.To, 100); to != who {
			return who + " gave it to " + to
		}
		return who + " took it"
	}
	switch e.Kind {
	case core.TaskCreated:
		if e.To != "" {
			return took()
		}
	case core.TaskAssigned:
		return took()
	case core.TaskMoved:
		switch core.TaskState(e.To) {
		case core.TaskToDo:
			return who + " set it back to open"
		case core.TaskInProgress:
			return who + " began with it"
		case core.TaskWaiting:
			return who + " installed it, as they say"
		}
	case core.TaskDated:
		if e.To == "" {
			return who + " took the date out"
		}
		return who + " set the date to " + day(e.To)
	case core.TaskNotFixed:
		return "Still there after " + cmp.Or(onePlace(e), "a scan")
	}
	return ""
}

func onePlace(e *core.TaskEvent) string {
	if e.Machine == nil {
		return ""
	}
	return "a scan of " + core.Visible(e.Machine.Name, 60)
}
