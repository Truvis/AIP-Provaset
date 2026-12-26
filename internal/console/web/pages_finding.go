package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// findingPage is the data of pages/finding.html, and of the drawer beside the
// list.
type findingPage struct {
	core.FindingDetail
	Machine core.Machine
	Host    Host
	Bar     Bar
	// Shown names the mark in the answer, Head and Answer are the heading and the
	// sentence after it.
	Shown   string
	Head    string
	Answer  string
	Address string
	Flaw    string // the page of the flaw
	// MakeTask is the page that makes a task of the finding.
	MakeTask string
	// Reach says whether the machine can be reached from the internet.
	Reach Mark
	// What to do.
	FixLead    string
	FixVersion Version
	FixText    []FixSentence
	Command    *Command
	FixLink    string // the group of machines that need the same update
	// Remedy comes before the update when one value would give a clear answer.
	Remedy *Remedy
	// Facts stand below the command: what has to start again, and how many other
	// machines need the same.
	Facts     []FixFact
	Compare   []CompareRow
	CompareAt [2]time.Time // before and after
	Chain     []ChainLink
	Attacks   flawAttacks
	Reports   flawReports
	// The side column. Steps are the states of the work, Moves those that a
	// person can choose.
	Steps     []Step
	Moves     []Option
	First     string // the state that the first button sets, "" for none
	Task      *core.Task
	TaskTitle string
	Worker    Person // who has the task
	Now       string // the state in the bar that stays: "In progress, 2 Jan 2027"
	Talk      *Talk
	Log       string // the log of the scan that reached the verdict
	// Checked is that scan, nil when it is not one of the last ten. Reasons say why a
	// fact of the machine could not be read.
	Checked *core.MachineScan
	Reasons map[string]string
	Work    []Pair
	Form    *Form
	Edit    []Field
	CVSS    string
	// CVSSVersion is the version of the standard that the score is of.
	CVSSVersion string
	Vector      []string
	Content     string
	Source      []Pair
	Closed      string // what else the same update closed here
	// More is the address of older changes.
	More    string
	Others  *otherFindings
	Working *Working
	// CanCheck and CanExcept say which actions make sense now.
	CanCheck, CanExcept bool
	Query               string // of the list it was opened from
	Links               []model.Reference
	Summary             string
	Operator            bool
}

// Short is the machine as the bar calls it.
func (p *findingPage) Short() string { return calledIn(p.Machine.Name) }

// Place is the entry of the navigation: a closed finding belongs to the closed
// ones.
func (p *findingPage) Place() string {
	if p.Finding.State != core.FindingOpen {
		return "/findings/closed"
	}
	return "/findings"
}

// FixFact is a short fact with an icon, and a link where there is one.
type FixFact struct{ Icon, Text, Href string }

// FixSentence is a sentence below the update, with an optional version and an
// optional link.
type FixSentence struct {
	Before  string
	Version string
	After   string
	Href    string
	Link    string
}

// CompareRow is one value before and after.
type CompareRow struct {
	Name          string
	Before, After string
	Versions      *Versions
	Verdicts      bool
}

// historyRow is one entry of the history.
type historyRow struct {
	At     time.Time
	What   string
	Detail string
	Cause  string
	By     string
	Href   string
	Icon   string
	Tone   string
}

// otherFindings are the findings that the same update closes on the same
// machine.
type otherFindings struct {
	Package string
	N       int
	Rows    []findingRow
	Href    string
}

const historyRows = 50

func (s *Server) findingShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	q, err := readFindingQuery(r.URL.Query())
	if err != nil {
		return err
	}
	page, err := s.findingData(r.Context(), r, id, q)
	if err != nil {
		return err
	}
	return s.renderFinding(w, r, http.StatusOK, page)
}

func (s *Server) renderFinding(w http.ResponseWriter, r *Request, status int, page *findingPage) error {
	f := page.Finding
	title := core.Visible(f.DetectionID, 60) + " on " + core.Visible(f.Machine.Name, 100)
	if f.Status == core.FindingResolved {
		title += ", resolved"
	}
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "finding", title, page)
}

// findingData collects everything about one finding. q is the list it was
// opened from.
func (s *Server) findingData(ctx context.Context, r *Request, id string, q findingQuery) (*findingPage, error) {
	p, services, now := r.Principal, s.opts.Services, r.Now
	d, err := services.Findings.Get(ctx, p, id)
	if err != nil {
		return nil, err
	}
	f := d.Finding
	m, err := services.Machines.Get(ctx, p, f.Machine.ID)
	if err != nil {
		return nil, err
	}
	page := &findingPage{FindingDetail: d, Machine: m, Host: newHost(m.Name, "/machines/"+m.ID), Shown: shown(f), Operator: p.Roles.Has(core.RoleOperator), Query: q.url.Encode()}
	page.Address, page.Flaw = addressOf(m), flawHref(f.DetectionID)
	if err := s.findingBar(ctx, r, page, q); err != nil {
		return nil, err
	}
	reasons := map[string]string{}
	if result, err := services.Machines.AccessResult(ctx, p, m.ID); err == nil {
		for _, u := range result.Unknown {
			reasons[u.Path] = u.Reason
		}
	} else if !errors.Is(err, core.ErrNotFound) && !errors.Is(err, core.ErrNotImplemented) {
		return nil, err
	}
	events, err := services.Findings.History(ctx, p, id, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: historyRows})
	if err != nil {
		return nil, err
	}
	if events.Next != "" {
		page.More = address("/findings/"+id, with(q.url, "cursor", events.Next)) + "#talk"
	}
	switch f.Status {
	case core.FindingResolved, core.FindingRetired:
		if err := s.closedFinding(ctx, r, page, events.Items); err != nil {
			return nil, err
		}
	default:
		page.Chain = newChain(chainInput{now: now, detail: d, machine: m, reasons: reasons})
		page.Head, page.Answer = headOf(now, f, d.Exception)
		if f.Status == core.FindingOpen && f.Shown() == core.ExposedByVersion && core.OfOlderRelease(d.Result) {
			page.Answer = "The installed package is from an older release and older than the fix of this one. The machine was upgraded and kept it. No data says that the flaw came later, and it can be so. Install the package of this release."
		}
		if err := s.fixOf(ctx, r, page); err != nil {
			return nil, err
		}
		page.takeRemedy()
		if err := s.openWork(ctx, r, page); err != nil {
			return nil, err
		}
	}
	page.Reach = Mark{Text: "Not known whether the internet reaches it", Icon: "globe"}
	switch m.Internet {
	case core.ReachYes:
		page.Reach.Text = "Reachable from the internet"
	case core.ReachNo:
		page.Reach = Mark{Text: "Inside only", Icon: "lock"}
	}
	page.Form = NewForm(workValues(f)).Stored(workValues(f), workShared)
	page.fields()
	page.CanCheck = page.Operator && d.Running == nil && m.Enabled
	page.CanExcept = page.Operator && f.Status == core.FindingOpen
	if page.Working = workingOn(d.Running); page.Working == nil && live(r) {
		// The page that is open has waited for this.
		page.Working = &Working{ID: "state", Lead: "The check is done.", Text: "This page shows what the scan read."}
	}
	if err := s.aside(ctx, r, page); err != nil {
		return nil, err
	}
	here := []timeStep{{At: f.FirstSeenAt, Tone: "a", Head: "First seen here", Text: ago(now, f.FirstSeenAt)}}
	if !f.DueAt.IsZero() {
		here = append(here, timeStep{At: f.DueAt, Tone: "a", Head: "Due here", Text: whyDue(f)})
	}
	if !f.ClosedAt.IsZero() {
		here = append(here, timeStep{At: f.ClosedAt, Tone: "d", Head: "Closed here", Text: "By a scan"})
	}
	record, err := s.attackRecord(ctx, r, f.DetectionID)
	if err != nil {
		return nil, err
	}
	page.Attacks = newFlawAttacks(record, here...)
	if f.KEV && record.Answer != core.AttackUsed { // the detection answers for another number too
		page.Attacks.Answer = attackWord(core.AttackUsed)
		page.Attacks.Lead, page.Attacks.Text = "Used in attacks.", "The detection answers for more than one CVE, and attackers use one of them. For "+core.Visible(f.DetectionID, 60)+" alone: "+lowerFirst(record.Sentence)
	}
	to := core.LinkedTo{CVEs: []string{f.DetectionID}, Tags: m.Tags}
	if f.Fix.Package != "" {
		to.Products = []string{f.Fix.Package}
	}
	if page.Reports, err = s.flawReports(ctx, r, to, f.Work.TicketURL); err != nil {
		return nil, err
	}
	if core.IsCVE(f.DetectionID) && s.sends(r.Principal, "/cve/{id}/brief") {
		page.Reports.Brief = "/cve/" + f.DetectionID + "/brief"
	}
	var changes []TalkEntry
	for _, x := range historyOf(now, page, events.Items, r.URL.Query().Get("cursor") == "") {
		e := TalkEntry{At: x.At, Icon: x.Icon, Tone: x.Tone, Who: lowerScan(x.By), What: x.What, Sub: x.Detail, Href: x.Href}
		changes = append(changes, e)
	}
	may := (page.Operator || p.Roles.Has(core.RoleContributor)) && s.sends(p, "/comments")
	if page.Talk, err = s.newTalk(ctx, r, core.On{Kind: core.OnFinding, ID: id}, q.one(id)+"#talk", may, changes); err != nil {
		return nil, err
	}
	page.Talk.Narrow = true
	page.Reasons = reasons
	if f.LastScanID != "" && s.mayOpen(p, logPattern) {
		last, err := services.Scans.OfMachine(ctx, p, m.ID, core.Page{Limit: 10})
		if err != nil {
			return nil, err
		}
		for _, x := range last.Items {
			if x.Scan.ID == f.LastScanID {
				page.Checked = &x
				page.Log = logHref(x.Target) + "?" + url.Values{"lines": {"all"}, "detection": {f.DetectionID}}.Encode()
			}
		}
	}
	if d.Detection != nil {
		page.Summary, page.Links = d.Detection.Summary, d.Detection.References
	} else if d.Result != nil {
		page.Summary, page.Links = f.Title, d.Result.References
	}
	return page, nil
}

// addressOf is the address of a machine without the account.
func addressOf(m core.Machine) string {
	t := m.Target
	if rest, ok := strings.CutPrefix(t, "ssh://"); ok {
		if _, host, ok := strings.Cut(rest, "@"); ok {
			rest = host
		}
		t = strings.TrimSuffix(rest, ":22")
	}
	return core.Visible(t, 120)
}

// findingBar is the position in the list. A finding that was opened from
// nowhere stands in the list of its kind.
func (s *Server) findingBar(ctx context.Context, r *Request, page *findingPage, q findingQuery) error {
	f := page.Finding
	sort, order := q.ordering()
	filter, words := q.filter, ""
	// In a list with groups the neighbours are those of the same group, in the
	// order in which they stand there.
	if len(q.in) > 0 {
		inside, err := core.ParseFindingFilter(narrowed(core.EncodeFindingFilter(filter), q.in))
		if err != nil {
			return err
		}
		filter = inside
		switch {
		case q.in.Has("fix"):
			words = "this update"
		case q.in.Has("detection"):
			words = "this flaw"
		case q.in.Has("machine"):
			words = "this machine"
		default:
			words = "this group"
		}
	}
	back := address("/findings", q.url)
	if onlyClosed(q.url) {
		back, words = address("/findings/closed", with(q.url, "group", "", "sort", "", "order", "")), "closed"
	}
	link := func(id string) string { return q.one(id) }
	if len(q.url) == 0 {
		filter = core.FindingFilter{States: []core.FindingState{f.Status}, Verdicts: []model.Verdict{f.Shown()}}
		words = map[core.FindingState]string{core.FindingAccepted: "risk accepted", core.FindingFalseAlarm: "false alarm"}[f.Status]
		if f.Status == core.FindingOpen {
			words = strings.ToLower(core.VerdictLabel(f.Shown()))
		}
		if f.State != core.FindingOpen {
			back = "/findings/closed"
			filter = core.FindingFilter{States: []core.FindingState{core.FindingResolved, core.FindingRetired}, ClosedWithin: 30}
			sort, order, words = core.SortFindingClosed, core.Descending, "closed in the last 30 days"
		}
	}
	n, err := s.opts.Services.Findings.Neighbours(ctx, r.Principal, f.ID, filter, sort, order)
	if err != nil {
		return err
	}
	page.Bar = Bar{Back: back, BackText: "Findings", What: "finding"}
	if n.Position > 0 {
		page.Bar.Position = num(n.Position) + " of " + num(n.Total.N)
		if words != "" {
			page.Bar.Position += ", " + words
		}
	}
	if n.Previous != "" {
		page.Bar.Previous = link(n.Previous)
	}
	if n.Next != "" {
		page.Bar.Next = link(n.Next)
	}
	return nil
}

// headOf is the verdict as a heading and in one sentence.
func headOf(now time.Time, f core.Finding, x *core.Exception) (head, answer string) {
	switch f.Shown() {
	case model.VerdictExposed:
		head, answer = "Exposed", "This machine has the flaw, the affected part is in use, and nothing on it prevents the attack."
	case core.ExposedByVersion:
		head, answer = "Exposed by version", "The installed version has the flaw. Nobody has looked whether it can be reached on this machine."
	case model.VerdictAffectedExposureUnknown:
		head, answer = "Affected, exposure unknown", "The flaw is here. A value that decides about exposure was not read."
	case model.VerdictAffectedNotExposed:
		head, answer = "Affected, not exposed", "The flaw is here, and the settings of this machine keep it from being reached."
	case model.VerdictVersionUnknown:
		head, answer = "Version unknown", "The package is installed, and the data that this program has does not say whether this build has the fix."
		switch {
		case f.Fix.Kind == core.FixStop:
			head, answer = "Removed, and still running", "No package with the flaw is installed any more, and a program of it still runs. It has the old code until it is stopped."
		case f.Fix.Kind == core.FixUnread && f.InstalledVersion == "":
			head, answer = "Not read", "It is not known whether this is installed, because the list of packages, the release or a version could not be read."
		case f.Fix.Kind == core.FixUnread:
			answer = "The package is installed, and the release of the system or a version could not be read. So nothing can be said about this build."
		}
	case model.VerdictPotential:
		head, answer = "Potential, by banner only", "The version in the banner is affected. A banner is not proof."
	}
	if f.Fix.Kind == core.FixRelease {
		answer = core.WordsOfEnded(f.DetectionID).Answer
	}
	if x != nil && f.Status != core.FindingOpen {
		still := strings.ToLower(head[:1]) + head[1:]
		head, answer = "Risk accepted until "+longDay(x.ExpiresAt), core.Visible(x.CreatedBy.Public(), 80)+" accepted it on "+longDay(x.CreatedAt)+": "+sentenceEnd(core.Visible(x.Reason, 500))+" The verdict stays: "+still+"."
		if x.Kind == core.ExceptionFalseAlarm {
			head, answer = "Marked as a false alarm until "+longDay(x.ExpiresAt), core.Visible(x.CreatedBy.Public(), 80)+" marked it on "+longDay(x.CreatedAt)+": "+sentenceEnd(core.Visible(x.Reason, 500))+" The scan still says: "+still+"."
		}
		return head, answer
	}
	if f.KEV {
		if head += ", and attackers use this flaw"; f.Shown() != model.VerdictExposed {
			head = strings.TrimSuffix(head, ", and attackers use this flaw") + ". Attackers use this flaw"
		}
	}
	return head, answer
}

// sentenceEnd puts a full stop behind what a person has written.
func sentenceEnd(s string) string {
	if s = strings.TrimSpace(s); s == "" || strings.ContainsAny(s[len(s)-1:], ".!?") {
		return s
	}
	return s + "."
}

// fixOf says what ends the finding, and how many other machines need the same.
func (s *Server) fixOf(ctx context.Context, r *Request, page *findingPage) error {
	f, d, m := page.Finding, page.FindingDetail, page.Machine
	if f.Verdict == model.VerdictPotential {
		page.FixLead = "Add this machine with SSH access."
		if page.Operator {
			page.FixLink = "/machines/new"
		}
		page.FixText = []FixSentence{{Before: "Then Provaset reads the installed package and gives a firm answer."}}
		return nil
	}
	if f.FixedVersion == "" || f.Fix.Kind != core.FixUpdate {
		page.FixLead = map[core.FixKind]string{core.FixNone: "The vendor has no fixed version yet.", core.FixSetting: "The vendor has no fixed version yet. A setting ends the exposure.", core.FixSubscription: core.WordsOfPaid(f.Fix).Where,
			core.FixRelease: core.WordsOfEnded(f.DetectionID).Lead}[f.Fix.Kind]
		unknown := core.WordsOfUnknown(f.Fix)
		page.FixLead = cmp.Or(page.FixLead, unknown.Lead)
		page.FixText = []FixSentence{{Before: unknown.Do}}
		if f.Fix.Kind == core.FixUnread && f.InstalledVersion != "" {
			page.FixLead = "It is not known whether this build has the fix."
		}
		switch f.Fix.Kind {
		case core.FixSetting:
			page.FixText = []FixSentence{{Before: "It is named below under Mitigation. The finding stays open as not exposed until the update is there."}}
		case core.FixUnread:
			page.FixText = []FixSentence{{Before: "What could not be read, and how to change that, stands on the page about ", Href: machineHref(m.ID) + "/access", Link: "the access to this machine", After: ". Install nothing because of this finding."}}
		case core.FixSubscription:
			page.FixText = []FixSentence{{Before: core.WordsOfPaid(f.Fix).Do}}
		case core.FixRelease:
			page.FixText = []FixSentence{{Before: core.WordsOfEnded(f.DetectionID).Do}}
			if of := f.Fix.Service(); of != "" {
				page.FixText = []FixSentence{{Before: "Subscribers of " + of + " still get fixes for it. Attach the machine there if it is not, move to a release that still gets fixes for everybody, or accept the risk with a reason and an end date."}}
			}
		}
		return nil
	}
	// Not the row that decided: a program outside of packages, Windows and a device have none.
	page.FixLead = "Install " + core.Visible(f.Fix.Package, 100)
	page.FixVersion = Version{Same: core.Visible(f.FixedVersion, 120)}
	c, note := core.UpdateOf(f.Fix, d.Installed)
	if c != "" {
		x := newCommand(c)
		page.Command = &x
	}
	if note != "" {
		page.FixText = append(page.FixText, FixSentence{Before: note})
	}
	if row := d.Result.MatchedRow; row != nil && row.Source.Name == "debian-elts" {
		page.FixText = append(page.FixText, FixSentence{Before: "This is a version of Extended LTS (Freexian). When it came out after the support of " + core.FixSystem(f.Fix) + " had ended, only the repository of Freexian has it, and an update from Debian does not bring it."})
	}
	group, err := s.opts.Services.Findings.Fix(ctx, r.Principal, f.Fix.Key())
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	here := core.FindingFilter{States: listStates(), Machines: []string{m.ID}, FixKey: f.Fix.Key()}
	total, err := s.opts.Services.Findings.Total(ctx, r.Principal, here)
	if err != nil {
		return err
	}
	others := total.N - 1
	if f.Origin == core.OriginFeed {
		if others > 0 {
			page.FixText = append(page.FixText, FixSentence{Before: "The same update closes " + count(others, "more finding", "more findings") + " on this machine."})
		}
		if err := s.closedTogether(ctx, r, page, here, others); err != nil {
			return err
		}
	} else if group.FixedVersion != "" && group.FixedVersion != f.FixedVersion && others > 0 {
		page.FixText = append(page.FixText, FixSentence{Before: "Version ", Version: core.Visible(group.FixedVersion, 120), After: " also closes the other findings of this package here."})
	}
	page.Facts = []FixFact{{Icon: "again", Text: "Programs that run keep the old code until they start again"}}
	if f.Fix.Kernel() {
		page.Facts = []FixFact{{Icon: "restart", Text: "The new kernel runs after a restart of the machine"}}
	}
	if n := group.Machines - 1; n > 0 {
		page.Facts = append(page.Facts, FixFact{Icon: "machines", Text: plural(n, "1 other machine needs", "%s other machines need") + " the same update", Href: "/fixes/" + f.Fix.Key()})
	}
	return nil
}

// takeRemedy moves the command that makes a value readable from the chain to
// the head of the page.
func (p *findingPage) takeRemedy() {
	for i := range p.Chain {
		if l := &p.Chain[i]; l.Remedy != nil && p.Remedy == nil {
			p.Remedy, l.Remedy = l.Remedy, nil
		}
	}
}

// closedTogether lists what else the update closes on this machine, for a
// finding from version data: one update ends many of them.
func (s *Server) closedTogether(ctx context.Context, r *Request, page *findingPage, here core.FindingFilter, others int) error {
	if others < 1 {
		return nil
	}
	list, err := s.opts.Services.Findings.List(ctx, r.Principal, here, "", core.Ascending, core.Page{Limit: 11})
	if err != nil {
		return err
	}
	x := &otherFindings{Package: core.Visible(page.Finding.Fix.Package, 100), N: others, Href: address("/findings", with(core.EncodeFindingFilter(here), "group", byNothing))}
	for _, f := range list.Items {
		if f.ID != page.Finding.ID && len(x.Rows) < 10 {
			x.Rows = append(x.Rows, findingRow{Finding: f, Href: "/findings/" + f.ID, Versions: Versions{Fixed: Version{Same: core.Visible(f.FixedVersion, 120)}}})
		}
	}
	page.Others = x
	return nil
}

// whyDue says why a finding has its date, or why it has none.
func whyDue(f core.Finding) string {
	switch {
	case f.DueRule == core.DueByPerson:
		return "Set by a person"
	case !f.DueAt.IsZero() && f.DueRule != "" && f.DueDays > 0:
		return count(f.DueDays, "day", "days") + ", by the rule " + core.Visible(f.DueRule, 60)
	case !f.DueAt.IsZero():
		return "By the rule for due dates"
	}
	switch f.Shown() {
	case model.VerdictAffectedNotExposed:
		return "Not exposed has no date. The update is still needed"
	case model.VerdictExposed, core.ExposedByVersion:
		return "No rule for due dates gives it one"
	}
	return "An undecided finding has no date"
}

// workSteps are the states of the work in their order. Only a scan sets the last.
func workSteps(state core.WorkState, done bool) []Step {
	at := map[core.WorkState]int{core.WorkInProgress: 1, core.WorkReportedFixed: 2}[state]
	if done {
		at = 3
	}
	var out []Step
	for i, text := range []string{"To do", "In progress", "Waiting for a check", "Done, only by a scan"} {
		out = append(out, Step{Text: text, Done: i < at, Current: i == at})
	}
	return out
}

// openWork is the side column about the work on an open finding.
func (s *Server) openWork(ctx context.Context, r *Request, page *findingPage) error {
	f, now, x := page.Finding, r.Now, page.Exception
	tasks, _, err := s.people(ctx, r.Principal, []core.Finding{f})
	if err != nil {
		return err
	}
	if ref := tasks[f.ID]; ref != nil {
		t, err := s.opts.Services.Tasks.Get(ctx, r.Principal, ref.ID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err == nil {
			page.Task = &t.Task
			page.TaskTitle = taskTitle(t.Task)
			if t.Task.Kind == core.TaskUpdate && t.Task.Package != "" { // without the long names of machines
				page.TaskTitle = "Install " + core.Visible(t.Task.Package, 80) + " on " + count(t.Task.Machines, "machine", "machines")
			}
			page.Worker = newPerson(t.Task.Assignee.Label(), t.Task.Assignee.Team != nil)
		}
	}
	owner := Pair{Name: "Team", Text: core.Visible(f.Owner, 100), Sub: "From the machine"}
	switch {
	case f.Owner == "":
		owner.Text, owner.None, owner.Sub = "No owner", true, "The machine has none"
	case f.Work.Owner != "":
		owner.Sub = "Set for this finding"
	}
	due := Pair{Name: "Due", Text: "No date", None: true, Sub: whyDue(f)}
	if f.Status != core.FindingOpen && x != nil {
		due = Pair{Name: "Due", Text: "Not counted until " + longDay(x.ExpiresAt)}
	} else if d := dueAt(now, f.DueAt, false); d.Date != "" {
		if due.Text, due.None = strings.TrimSpace(d.Date+" "+d.In), false; d.Late != "" {
			due.Text, due.Late = d.Date+", "+d.Late, true
		}
	}
	page.Work = []Pair{owner, due}
	if f.Reopened > 0 {
		page.Work = append(page.Work, Pair{Name: "Came back", Text: sentence(times(f.Reopened))})
	}
	if t := ticketOf(f.Work.TicketURL); !t.None {
		t.Sub = "A link. Its state is not read"
		page.Work = append(page.Work, t)
	}
	if f.Status != core.FindingOpen {
		if x != nil {
			page.Now = "Until " + day(now, x.ExpiresAt)
		}
		return nil
	}
	state := cmp.Or(f.Work.State, core.WorkNone)
	if page.Task != nil && state == core.WorkNone { // somebody works on it through its task
		state = map[core.TaskState]core.WorkState{core.TaskInProgress: core.WorkInProgress, core.TaskWaiting: core.WorkReportedFixed}[page.Task.State]
		state = cmp.Or(state, core.WorkNone)
	}
	page.Steps = workSteps(state, false)
	page.Now = map[core.WorkState]string{core.WorkNone: "To do", core.WorkInProgress: "In progress", core.WorkReportedFixed: "Waiting for a check"}[state]
	if d := dueAt(now, f.DueAt, true); d.Date != "" {
		page.Now += ", " + d.Date
		if d.Late != "" {
			page.Now += ", " + d.Late
		}
	}
	if !page.Operator {
		return nil
	}
	for _, w := range []Option{{Value: string(core.WorkNone), Text: "To do"}, {Value: string(core.WorkInProgress), Text: "In progress"}, {Value: string(core.WorkReportedFixed), Text: "Waiting for a check"}} {
		if w.Value != string(state) {
			page.Moves = append(page.Moves, w)
		}
	}
	if page.Task == nil && f.Fix.Kind == core.FixUpdate && s.mayOpen(r.Principal, "/tasks/new") {
		page.MakeTask = address("/tasks/new", url.Values{"finding": {f.ID}})
	}
	if state != core.WorkReportedFixed && f.Fix.Kind == core.FixUpdate {
		page.First = string(core.WorkReportedFixed)
	}
	return nil
}

func times(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return num(n) + " times"
}

func ticketOf(link string) Pair {
	href, ok := core.SafeLink(link)
	if !ok {
		return Pair{Name: "Ticket", Text: "None", None: true}
	}
	// The last part of the address is what people call the ticket.
	text := strings.TrimSuffix(href, "/")
	text = text[strings.LastIndexByte(text, '/')+1:]
	if name, err := url.PathUnescape(text); err == nil {
		text = name
	}
	return Pair{Name: "Ticket", Text: core.Visible(text, 60), Href: href, Away: true}
}

// workValues is the work on a finding as the form has it.
func workValues(f core.Finding) url.Values {
	return url.Values{"work": {string(cmp.Or(f.Work.State, core.WorkNone))}, "owner": {f.Work.Owner}, "due": {isoDate(f.DueAt)}, "ticket": {f.Work.TicketURL}, "note": {f.Work.Note}}
}

var workShared = []Shared{{Key: "work", ID: "ws", Words: "the work"}, {Key: "owner", ID: "wo", Words: "the owner"}, {Key: "due", ID: "wd", Words: "the due date"}, {Key: "ticket", ID: "wt", Words: "the ticket"}, {Key: "note", ID: "wn", Words: "the note"}}

// fields are those of the form beside the finding.
func (p *findingPage) fields() {
	f := p.Form
	f.Name("ws", "work", "the work")
	f.Name("wo", "owner", "the owner")
	f.Name("wd", "due_at", "the due date")
	f.Name("wt", "ticket_url", "the ticket")
	f.Name("wn", "note", "the note")
	var states []Option
	for _, x := range core.WorkStates() {
		states = append(states, Option{Value: string(x), Text: core.WorkLabel(x)})
	}
	p.Edit = []Field{
		f.Field(Field{ID: "ws", Name: "work", Label: "Work", Type: "select", Options: states}),
		f.Field(Field{ID: "wo", Name: "owner", Label: "Owner", Placeholder: core.Visible(p.Machine.Owner, 60), MaxLength: core.MaxOwner, Hint: "Empty means the owner of the machine."}),
		f.Field(Field{ID: "wd", Name: "due", Label: "Due date", Type: "date", Hint: "Empty means the date of the rule."}),
		f.Field(Field{ID: "wt", Name: "ticket", Label: "Ticket", Type: "url", Placeholder: "https://", MaxLength: core.MaxTicketURL}),
		f.Field(Field{ID: "wn", Name: "note", Label: "Note", Type: "area", Rows: 2, MaxLength: core.MaxNotes}),
	}
}

// workingOn is the message while the machine is being checked.
func workingOn(c *core.RunningCheck) *Working {
	if c == nil {
		return nil
	}
	steps := []string{"connecting", "reading packages and settings", "checking against the content", "storing the result"}
	w := &Working{ID: "state", Running: true, Lead: "This machine is being checked now.", Href: "/scans/" + c.ScanID, Link: "Open the scan"}
	if c.Step < 1 || c.Step > len(steps) {
		w.Lead = "This machine waits for its check."
		w.Text = "The page shows before and after when it is done."
		return w
	}
	w.Text = fmt.Sprintf("Step %d of %d, %s", c.Step, len(steps), steps[c.Step-1])
	if !c.StartedAt.IsZero() {
		w.Text += ", started " + c.StartedAt.UTC().Format("15:04") + " UTC"
	}
	w.Text += ". The page shows before and after when it is done, usually within a minute."
	return w
}

// aside fills weight, detection and source.
func (s *Server) aside(ctx context.Context, r *Request, page *findingPage) error {
	d, f := page.FindingDetail, page.Finding
	if d.Result != nil && d.Result.Severity.CVSSv3 != nil {
		page.CVSS, page.CVSSVersion, page.Vector = cvssOf(d.Result.Severity)
	}
	status, err := s.opts.Services.Content.Status(ctx, r.Principal)
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	page.Content = num(status.Info.ContentVersion)
	if f.Origin != core.OriginFeed {
		reviewed := Pair{Name: "Reviewed", Text: "By no person yet"}
		lab := Pair{Name: "Lab test", Text: "No"}
		if d.Detection != nil && d.Detection.Provenance.Reviewed() {
			reviewed.Text = "By " + core.Visible(strings.Join(d.Detection.Provenance.ReviewedBy, ", "), 200)
		} else if f.Reviewed {
			reviewed.Text = "By a person"
		}
		if f.Tier == model.TierT1 {
			lab.Text = "Yes, on vulnerable, fixed and switched-off machines"
		}
		page.Source = []Pair{reviewed, lab, {Name: "Content", Text: page.Content}}
		return nil
	}
	source, review := Pair{Name: "Source"}, Pair{Name: "Review", Text: "By no person yet"}
	if d.Result != nil {
		source.Text = feedName(d.Result.MatchedRow)
	}
	if f.ApprovedBy != "" {
		review.Text, review.Sub = "Batch review by "+core.Visible(f.ApprovedBy, 100), "No person read this row on its own"
	}
	if at := feedReadAt(status.Info.Bundles, d.Result); !at.IsZero() {
		source.Sub = "read " + longDay(at) + ", " + at.UTC().Format("15:04") + " UTC"
	}
	page.Source = []Pair{source, review, {Name: "Lab test", Text: "No"}, {Name: "Content", Text: page.Content}}
	return nil
}

// feedReadAt is when the file was read that the row of a finding stands in. The
// files of the releases come from the same feed and can be of different days.
func feedReadAt(bundles []model.BundleInfo, f *model.Finding) time.Time {
	row := (*model.Row)(nil)
	if f != nil {
		if row = f.MatchedRow; row == nil && f.Origin != nil {
			row = f.Origin.Row
		}
	}
	if row == nil {
		return time.Time{}
	}
	for _, b := range bundles {
		if b.Kind == model.BundleRows && b.Status != model.BundleMissing && b.Distro == row.Distro && b.Release == row.Release && (row.Source.Name == "" || b.Feed == row.Source.Name) {
			return b.FeedTime
		}
	}
	return time.Time{}
}

// whyRetired is the reason of the scanner as a sentence without its end.
func whyRetired(reason string) string {
	return sentence(core.Visible(strings.TrimSuffix(reason, "."), 400))
}

// closedFinding fills the page of a finding that is resolved or retired: what
// was read before and after, and what else was closed.
func (s *Server) closedFinding(ctx context.Context, r *Request, page *findingPage, events []core.FindingEvent) error {
	f, now := page.Finding, r.Now
	var last *core.FindingEvent
	for i := range events {
		if e := &events[i]; e.Kind == core.EventResolved || e.Kind == core.EventRetired {
			last = e
			break
		}
	}
	installed := ""
	if last != nil && last.After.InstalledVersion != f.InstalledVersion {
		installed = last.After.InstalledVersion
	}
	closed := Pair{Name: "Closed", Text: longDay(f.ClosedAt), Sub: "by the scan of " + f.ClosedAt.UTC().Format("15:04") + " UTC"}
	if f.LastScanID != "" {
		closed.Href = "/scans/" + f.LastScanID
	}
	open := days(f.OpenedAt, f.ClosedAt)
	was := Pair{Name: "Due was", Text: "None", None: true}
	if !f.DueAt.IsZero() {
		was = Pair{Name: "Due was", Text: longDay(f.DueAt), Sub: count(days(f.ClosedAt, f.DueAt), "day", "days") + " to spare"}
		if n := days(f.DueAt, f.ClosedAt); n > 0 {
			was.Sub = count(n, "day", "days") + " late"
		}
	}
	owner := Pair{Name: "Owner", Text: cmp.Or(core.Visible(f.Owner, 100), "No owner")}
	again := Pair{Name: "Reopened", Text: "Never"}
	if f.Reopened > 0 {
		again.Text = sentence(times(f.Reopened))
	}
	page.Head, page.Now = map[bool]string{true: "Repaired and checked", false: "Retired, no longer checked"}[f.Status == core.FindingResolved], "Closed"
	if f.Status == core.FindingResolved && f.Resolution != core.ResolvedFixedVersion {
		page.Head = "Gone, checked by a scan"
	}
	if f.Status == core.FindingResolved {
		page.Steps = workSteps("", true)
	}
	page.Work = []Pair{{Name: "State", Text: core.StatusLabel(f.Status), Sub: map[bool]string{true: core.ResolutionLabel(f.Resolution)}[f.Status == core.FindingResolved]},
		closed, {Name: "Open for", Text: count(open, "day", "days"), Sub: "since " + longDay(f.OpenedAt)}, was, owner, ticketOf(f.Work.TicketURL), again}
	if f.Status == core.FindingRetired {
		page.Answer = "The detection is no longer in the content, so nobody checks this any more. This is not a fix: the flaw can still be here."
		if last != nil && last.Reason != "" {
			page.Answer = whyRetired(last.Reason) + ". This is not a fix: the flaw can still be here."
		}
		return nil
	}
	// The package has the fix. What runs has it only after a restart, and the
	// scanner looks at few programs.
	rest := "A program that runs since before the update has the old code until it is restarted."
	if old := core.OldProgramsText(page.Machine.OldPrograms); old != "" {
		if rest = old; slices.ContainsFunc(page.Machine.OldPrograms, func(p core.OldProgram) bool { return !p.Removed }) {
			rest += " What runs has the old code until then."
		}
	} else if f.Fix.Kernel() { // the scanner decides by the kernel that runs
		rest = ""
	}
	page.Answer = map[bool]string{true: "A scan read the fixed version " + moment(now, f.ClosedAt) + " UTC. " + rest,
		false: core.ResolutionLabel(f.Resolution) + ". A scan read it " + moment(now, f.ClosedAt) + " UTC."}[f.Resolution == core.ResolvedFixedVersion]
	if f.Resolution == core.ResolvedPackageGone { // and its program may be there
		page.Answer += " " + cmp.Or(core.OldProgramsText(page.Machine.OldPrograms), "A program that ran before the removal has the old code until it is stopped.")
	}
	page.Answer = strings.TrimSpace(page.Answer)
	page.Chain = closedChain(page.FindingDetail, page.Machine.OS, installed)
	v := newVersions(f.InstalledVersion, installed)
	if installed != "" {
		page.Compare = append(page.Compare, CompareRow{Name: core.Visible(packageOf(page.FindingDetail), 100), Versions: &v})
	}
	page.Compare = append(page.Compare, CompareRow{Name: "Verdict", Before: string(f.Shown()), After: string(core.FindingResolved), Verdicts: true})
	if last != nil && last.ContentVersion > 0 {
		before, err := s.contentBefore(ctx, r, f)
		if err != nil {
			return err
		}
		page.Compare = append(page.Compare, CompareRow{Name: "Content", Before: before, After: num(last.ContentVersion)})
	}
	page.CompareAt = [2]time.Time{f.LastSeenAt, f.ClosedAt}
	services := s.opts.Services
	here := core.FindingFilter{Machines: []string{f.Machine.ID}, States: []core.FindingState{core.FindingOpen}}
	left, err := services.Findings.Total(ctx, r.Principal, here)
	if err != nil {
		return err
	}
	if f.Fix.Kind == core.FixUpdate {
		together, err := services.Findings.List(ctx, r.Principal, core.FindingFilter{Machines: here.Machines, States: []core.FindingState{core.FindingResolved}, FixKey: f.Fix.Key()}, core.SortFindingClosed, core.Descending, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return err
		}
		n := -1
		for _, x := range together.Items {
			if x.LastScanID == f.LastScanID {
				n++
			}
		}
		if n > 0 {
			page.Closed = "The same update closed " + count(n, "more finding", "more findings") + ". "
		}
	}
	page.Closed += plural(left.N, "1 other finding stays open.", "%s other findings stay open.")
	if left.N == 0 {
		page.Closed = strings.TrimSuffix(page.Closed, "0 other findings stay open.") + "Nothing else is open."
	}
	return nil
}

// scanOfText names a scan in a history: by its schedule, or by who asked.
func scanOfText(of *core.ScanOrigin) string {
	switch {
	case of == nil:
		return "Scan"
	case of.Schedule != "":
		return core.Visible(of.Schedule, 80)
	case of.Trigger == core.TriggerSchedule:
		return "Scan of a schedule"
	case of.By.Name != "":
		return "Scan by " + core.Visible(of.By.Public(), 60)
	}
	return "Scan"
}

// contentBefore is the content of the last scan that saw a closed finding, ""
// when that scan is too long ago to look for.
func (s *Server) contentBefore(ctx context.Context, r *Request, f core.Finding) (string, error) {
	scans, err := s.opts.Services.Scans.OfMachine(ctx, r.Principal, f.Machine.ID, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return "", err
	}
	for _, x := range scans.Items {
		if x.Target.State == core.TargetCompleted && x.Scan.Kind == core.KindScan && x.Scan.ID != f.LastScanID && x.Target.FinishedAt.Before(f.ClosedAt) && x.Scan.ContentVersion > 0 {
			return num(x.Scan.ContentVersion), nil
		}
	}
	return "", nil
}

// historyOf writes the history of a finding for people. The last check that
// changed nothing is no event, so it is added from the machine.
func historyOf(now time.Time, page *findingPage, events []core.FindingEvent, first bool) []historyRow {
	f := page.Finding
	var out []historyRow
	scan := func(row *historyRow, id string, of *core.ScanOrigin) {
		if row.By = "The console"; id != "" {
			row.By, row.Href = scanOfText(of), "/scans/"+id
		}
	}
	checked := page.Machine.LastGoodScanAt
	if first && f.State == core.FindingOpen && !checked.IsZero() {
		newest := time.Time{}
		for _, e := range events {
			if e.ScanID != "" && e.At.After(newest) {
				newest = e.At
			}
		}
		if checked.After(newest) {
			row := historyRow{At: checked, What: "Checked, no change", Icon: "scans"}
			scan(&row, f.LastScanID, page.LastScan)
			out = append(out, row)
		}
	}
	for _, e := range events {
		row := historyRow{At: e.At, Cause: map[core.Cause]string{core.CauseMachine: "Machine", core.CauseContent: "Content", core.CauseAccess: "Access", core.CausePerson: "Person", core.CauseMode: "Scan mode"}[e.Cause]}
		if e.By.IsZero() || e.By.Kind == core.KindSystem {
			scan(&row, e.ScanID, e.ScanOf)
			if e.ScanID == "" && e.Cause != core.CausePerson {
				row.By = "A scan" // it is no longer stored
			}
		} else {
			row.By = core.Visible(e.By.Public(), 80)
		}
		row.What, row.Detail = describe(now, f, e)
		row.Icon, row.Tone = eventMark(e)
		out = append(out, row)
	}
	// Somebody may have worked on the finding since the last check.
	slices.SortStableFunc(out, func(a, b historyRow) int { return b.At.Compare(a.At) })
	return out
}

// lowerScan is a name in the middle of a line: "by a scan", "by Nightly scan".
func lowerScan(by string) string {
	return map[string]string{"Scan": "a scan", "A scan": "a scan", "The console": "the console", "Scan of a schedule": "a scan of a schedule"}[by] + map[bool]string{true: by}[by != "Scan" && by != "A scan" && by != "The console" && by != "Scan of a schedule"]
}

// eventMark is the icon of a change. Red is for what was proven to be exposed.
func eventMark(e core.FindingEvent) (icon, tone string) {
	switch e.Kind {
	case core.EventOpened, core.EventReopened, core.EventChanged, core.EventNotFixed:
		switch core.ShownVerdict(e.After.Verdict, e.After.Origin) {
		case model.VerdictExposed:
			return "v-exposed", "x"
		case core.ExposedByVersion:
			return "v-byver", ""
		case model.VerdictAffectedNotExposed:
			return "v-stopped", ""
		}
		return "v-unknown", "u"
	case core.EventResolved:
		return "v-resolved", "d"
	case core.EventAccepted, core.EventAcceptanceExtended, core.EventAcceptanceEnded:
		if e.After.FalseAlarm {
			return "v-alarm", ""
		}
		return "v-accepted", ""
	case core.EventWork:
		if a, b := e.WorkAfter, e.WorkBefore; a != nil && a.State == core.WorkReportedFixed && (b == nil || b.State != a.State) {
			return "check", ""
		} else if a != nil && (b == nil || !a.DueAt.Equal(b.DueAt)) && !a.DueAt.IsZero() {
			return "calendar", ""
		} else if a != nil && b != nil && a.TicketURL != b.TicketURL {
			return "ticket", ""
		}
		return "user", ""
	}
	return "machines", ""
}

func lowerVerdict(s core.FindingSnapshot) string {
	return strings.ToLower(core.VerdictLabel(core.ShownVerdict(s.Verdict, s.Origin)))
}

// describe says in a few words what an event was.
func describe(now time.Time, f core.Finding, e core.FindingEvent) (what, detail string) {
	switch e.Kind {
	case core.EventOpened:
		what = "First seen, " + lowerVerdict(e.After)
		switch {
		case e.Reason == core.ReasonFirstScan:
			detail = "The first scan of this machine"
		case e.Cause == core.CauseContent && e.After.Origin == core.OriginFeed:
			detail = "The version data of that day named a fixed version"
		case e.Cause == core.CauseContent:
			detail = "Content " + num(e.ContentVersion) + " added this detection"
		}
	case core.EventReopened:
		what = "Came back, " + lowerVerdict(e.After)
		if e.After.InstalledVersion != "" {
			detail = "Version read: " + core.Visible(e.After.InstalledVersion, 120)
		}
	case core.EventResolved:
		what, detail = "Resolved", core.ResolutionLabel(core.Resolution(e.Reason))
		if e.Before != nil && e.After.InstalledVersion != "" && e.Before.InstalledVersion != e.After.InstalledVersion {
			detail = core.Visible(e.Before.InstalledVersion, 120) + " became " + core.Visible(e.After.InstalledVersion, 120)
		}
	case core.EventRetired:
		what, detail = "Retired", cmp.Or(whyRetired(e.Reason), "The detection left the content")+". This is not a fix"
	case core.EventChanged:
		what = "Changed"
		if b := e.Before; b != nil {
			switch a := e.After; {
			case b.Verdict != a.Verdict || b.Origin != a.Origin:
				what = sentence(lowerVerdict(*b)) + " changed to " + lowerVerdict(a)
			case b.InstalledVersion != a.InstalledVersion:
				what = "Another version, still " + lowerVerdict(a)
				detail = core.Visible(b.InstalledVersion, 120) + " became " + core.Visible(a.InstalledVersion, 120)
			case b.Priority != a.Priority:
				what = "Priority changed from " + string(b.Priority) + " to " + string(a.Priority)
			case b.KEV != a.KEV && a.KEV:
				what = "Now known to be exploited"
			case b.FixedVersion != a.FixedVersion:
				what = "The vendor names another fixed version"
				detail = core.Visible(a.FixedVersion, 120)
			}
			if detail == "" {
				detail = map[core.Cause]string{core.CauseAccess: "What decides could not be read any more, or can be read again", core.CauseContent: "Content " + num(e.ContentVersion) + " has another version of the detection", core.CauseMode: "One of two scans kept the full severity of the vendor"}[e.Cause]
			}
		}
	case core.EventAccepted:
		what, detail = "Covered by an exception", core.Visible(e.Reason, 300)
		if e.After.FalseAlarm {
			what = "Marked as a false alarm"
		} else if e.After.Accepted {
			what = "Risk accepted"
		}
	case core.EventAcceptanceExtended:
		what, detail = "The exception goes on", core.Visible(e.Reason, 300)
	case core.EventAcceptanceEnded:
		what, detail = "The exception ended", core.EndReasonLabel(core.EndReason(e.Reason))
	case core.EventNotFixed:
		what = "Checked, still " + lowerVerdict(e.After)
		detail = "It was reported as fixed. The version read was the same, " + core.Visible(e.After.InstalledVersion, 120)
	case core.EventMachineRemoved:
		what = "The machine was deleted"
	case core.EventWork:
		return describeWork(now, e)
	default:
		what = "Changed"
	}
	return what, detail
}

func describeWork(now time.Time, e core.FindingEvent) (what, detail string) {
	b, a := e.WorkBefore, e.WorkAfter
	if a == nil {
		return "Work changed", ""
	}
	if b == nil {
		b = &core.Work{}
	}
	var done []string
	if a.State != b.State {
		done = append(done, map[core.WorkState]string{core.WorkNone: "work not started", core.WorkInProgress: "work in progress", core.WorkReportedFixed: "reported fixed"}[a.State])
	}
	if a.Owner != b.Owner {
		if done = append(done, "owner set to "+core.Visible(a.Owner, 100)); a.Owner == "" {
			done[len(done)-1] = "owner is that of the machine again"
		}
	}
	if !a.DueAt.Equal(b.DueAt) {
		if done = append(done, "due date set, "+longDay(a.DueAt)); a.DueAt.IsZero() {
			done[len(done)-1] = "due date is that of the rule again"
		}
	}
	if a.TicketURL != b.TicketURL {
		if done = append(done, "ticket set"); a.TicketURL == "" {
			done[len(done)-1] = "ticket taken out"
		}
	}
	if a.Note != b.Note {
		if done = append(done, "note changed"); b.Note == "" {
			done[len(done)-1] = "note added"
		}
		detail = core.Visible(a.Note, 300)
	}
	if len(done) == 0 {
		return "Work changed", detail
	}
	return sentence(strings.Join(done, ", ")), detail
}

// ---------- changes ----------

// findingMove is one of the buttons that change the state of the work alone.
func (s *Server) findingMove(w http.ResponseWriter, r *Request, form *Form, f core.Finding, q findingQuery) error {
	state := core.WorkState(form.Get("move"))
	if state == cmp.Or(f.Work.State, core.WorkNone) {
		return s.Done(w, r, q.one(f.ID), Flash{Lead: "Nothing was different.", Text: "The finding is as it was."})
	}
	// Somebody else can have moved it since the page was opened. Then the whole form
	// asks, with everything else as it is stored now.
	asked := NewForm(workValues(f))
	asked.Values.Set("work", string(state))
	asked.Values.Set(seenField, form.Values.Get(seenField))
	if !asked.Rebase(workValues(f), workShared, map[string]string{"work": core.WorkLabel(cmp.Or(f.Work.State, core.WorkNone))}) {
		page, err := s.findingData(r.Context(), r, f.ID, q)
		if err != nil {
			return err
		}
		page.Form = asked
		page.fields()
		return s.renderFinding(w, r, http.StatusConflict, page)
	}
	if _, err := s.opts.Services.Findings.Change(r.Context(), r.Principal, core.FindingSelection{IDs: []string{f.ID}}, core.WorkChange{State: &state}); err != nil {
		return err
	}
	done := Flash{Lead: "Moved to " + strings.ToLower(core.WorkLabel(state)) + "."}
	switch state {
	case core.WorkReportedFixed:
		done = Flash{Lead: "Reported as installed.", Text: "A scan has to prove it. Check again does it now."}
	case core.WorkNone:
		done.Lead = "Moved back to to do."
	}
	return s.Done(w, r, q.one(f.ID), done)
}

// findingChange stores the form beside the finding.
func (s *Server) findingChange(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	list, err := url.ParseQuery(form.Get("list"))
	if err != nil {
		list = url.Values{}
	}
	q, err := readFindingQuery(list)
	if err != nil {
		q = findingQuery{url: url.Values{}}
	}
	detail, err := s.opts.Services.Findings.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	f := detail.Finding
	if form.Has("move") { // the buttons for the state alone
		return s.findingMove(w, r, form, f, q)
	}
	again := func(status int, err error) error {
		page, err2 := s.findingData(r.Context(), r, id, q)
		if err2 != nil {
			return err2
		}
		page.Form = form
		page.fields()
		form.Refuse(err)
		page.fields()
		return s.renderFinding(w, r, status, page)
	}
	if !form.Rebase(workValues(f), workShared, map[string]string{"work": core.WorkLabel(cmp.Or(f.Work.State, core.WorkNone))}) {
		return again(http.StatusConflict, nil)
	}
	var problems core.Problems
	due := form.DateEnd("due", &problems, "due_at")
	// Only what differs is a change: a date of the rule that the form shows
	// must not become a date of a person.
	change := core.WorkChange{}
	if v := core.WorkState(form.Get("work")); v != f.Work.State {
		change.State = &v
	}
	if v := form.Get("owner"); v != f.Work.Owner {
		change.Owner = &v
	}
	if v := form.Get("note"); v != f.Work.Note {
		change.Note = &v
	}
	if v := form.Get("ticket"); v != f.Work.TicketURL {
		change.TicketURL = &v
	}
	if form.Get("due") != isoDate(f.DueAt) {
		change.DueAt = &due
		notPassed(&problems, due, r.Now)
	}
	to := q.one(id)
	if change.Empty() && problems.Err() == nil {
		return s.Done(w, r, to, Flash{Lead: "Nothing was different.", Text: "The finding is as it was."})
	}
	if err = problems.Err(); err == nil {
		_, err = s.opts.Services.Findings.Change(r.Context(), r.Principal, core.FindingSelection{IDs: []string{id}}, change)
	} else if !change.Empty() {
		problems.Add(change.Check())
		err = problems.Err()
	}
	if core.AsError(err) != nil && core.AsError(err).Code == core.CodeInvalid {
		return again(http.StatusBadRequest, err)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, to, Flash{Lead: "The changes are saved.", Text: "They stand in the discussion."})
}

// findingCheck starts a scan of the machine of one finding.
func (s *Server) findingCheck(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	if _, err := s.opts.Services.Findings.CheckAgain(r.Context(), r.Principal, core.FindingSelection{IDs: []string{id}}); err != nil {
		return err
	}
	to := "/findings/" + id
	if list, err := url.ParseQuery(form.Get("list")); err == nil {
		if q, err := readFindingQuery(list); err == nil {
			to = q.one(id)
		}
	}
	SeeOther(w, r, to)
	return nil
}
