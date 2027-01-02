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

// findingPage is the data of pages/finding.html, and of the panel beside the
// list.
type findingPage struct {
	core.FindingDetail
	Machine core.Machine
	Host    Host
	Bar     Bar
	// Shown names the mark in the answer, Answer is the sentence after it.
	Shown   string
	Answer  string
	Address string
	// What to do.
	FixLead    string
	FixVersion Version
	FixText    []FixSentence
	Command    *Command
	FixLink    string // the group of machines that need the same update
	Compare    []CompareRow
	CompareAt  [2]time.Time // before and after
	Chain      []ChainLink
	// The side column.
	Work []Pair
	Form *Form
	Edit []Field
	CVSS string
	// CVSSVersion is the version of the standard that the score is of.
	CVSSVersion string
	Vector      []string
	Content     string
	Source      []Pair
	Closed      string // what else the same update closed here
	History     []historyRow
	// More is the address of older entries.
	More    string
	Others  *otherFindings
	Working *Working
	// CanCheck and CanExcept say which actions make sense now.
	CanCheck, CanExcept bool
	Full                string // the page of the finding, for the panel
	Query               string // of the list it was opened from
	Links               []model.Reference
	Summary             string
	// Unread is what a detection says that no person has read, nil without one.
	Unread   *unreadCheck
	Operator bool
}

// Place is the entry of the navigation: a closed finding belongs to the closed
// ones.
func (p *findingPage) Place() string {
	if p.Finding.State != core.FindingOpen {
		return "/findings/closed"
	}
	return "/findings"
}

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
}

// otherFindings are the findings that the same update closes on the same
// machine.
type otherFindings struct {
	Package string
	N       int
	Rows    []findingRow
	Href    string
}

const historyRows = 20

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
	page := &findingPage{FindingDetail: d, Machine: m, Host: newHost(m.Name, "/machines/"+m.ID), Shown: shown(f), Operator: p.Roles.Has(core.RoleOperator), Query: q.url.Encode(), Full: q.one(id)}
	page.Address = addressOf(m)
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
		page.More = address("/findings/"+id, with(q.url, "cursor", events.Next)) + "#history"
	}
	switch f.Status {
	case core.FindingResolved, core.FindingRetired:
		if err := s.closedFinding(ctx, r, page, events.Items); err != nil {
			return nil, err
		}
	default:
		page.Chain = newChain(chainInput{now: now, detail: d, machine: m, reasons: reasons})
		page.Answer = answerOf(f)
		if f.Shown() == core.ExposedByVersion && core.OfOlderRelease(d.Result) {
			page.Answer = "The installed package is from an older release and older than the fix of this one. The machine was upgraded and kept it. No data says that the flaw came later, and it can be so. Install the package of this release."
		}
		if err := s.fixOf(ctx, r, page); err != nil {
			return nil, err
		}
		page.Work = openWork(now, f, d.Exception)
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
	page.History = historyOf(now, page, events.Items, r.URL.Query().Get("cursor") == "")
	page.aboutTheFlaw()
	return page, nil
}

// unreadCheck is what a page shows of a detection that a program has made and that no person
// has read. The mark stands directly above it, and its links are only text.
type unreadCheck struct {
	// Says is what it has found on this machine, "" on the page of the detection.
	Says, Summary string
	Links         []model.Reference
	// Href leads to the page of the detection.
	Href string
}

func (unreadCheck) Mark() string { return core.AutomaticDetection }

// SaysExploited is true when only a detection that no person has read says that the flaw is
// used in attacks.
func (p *findingPage) SaysExploited() bool {
	return p.Result != nil && p.Result.Automatic != nil && p.Result.Automatic.SaysExploited
}

// aboutTheFlaw fills what stands at the end of the page. Words and links of a detection that
// no person has read never stand in the place of those that somebody has.
func (p *findingPage) aboutTheFlaw() {
	d := p.FindingDetail
	said := (*model.Automatic)(nil)
	if d.Result != nil {
		said = d.Result.Automatic
	}
	if d.Detection != nil && !d.Automatic {
		p.Summary, p.Links = d.Detection.Summary, d.Detection.References
	} else if d.Finding.Origin == core.OriginFeed || said == nil && !d.Automatic {
		p.Summary = d.Finding.Title
		if d.Result != nil {
			p.Links = d.Result.References
		}
	}
	if said == nil && !d.Automatic {
		return
	}
	p.Unread = &unreadCheck{}
	if said != nil {
		p.Unread.Says, p.Unread.Links = sentence(strings.TrimSuffix(said.Text, "."))+".", said.References
	}
	if d.Automatic {
		p.Unread.Summary, p.Unread.Links, p.Unread.Href = d.Detection.Summary, d.Detection.References, "/detections/"+d.Detection.ID
	}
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
	switch q.group {
	case byDetection:
		filter.DetectionID, words = f.DetectionID, "this flaw"
	case byMachine:
		filter.Machines, words = []string{f.Machine.ID}, "this machine"
	case byUpdate:
		filter.FixKey, words = f.Fix.Key(), "this update"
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

// answerOf is the verdict in one sentence.
func answerOf(f core.Finding) string {
	if f.Fix.Kind == core.FixRelease {
		return core.WordsOfEnded(f.DetectionID).Answer
	}
	switch f.Shown() {
	case model.VerdictExposed:
		if f.Basis == model.BasisTriedOpen {
			return "This machine has the flaw, and a real test found the door open that an attacker needs for it."
		}
		return "This machine has the flaw, the affected part is in use, and nothing on it prevents the attack."
	case core.ExposedByVersion:
		return "The installed package has the flaw. Nothing else was checked, because this finding comes from version data alone."
	case model.VerdictAffectedExposureUnknown:
		return "The flaw is here. A value that decides about exposure was not read."
	case model.VerdictAffectedNotExposed:
		return "This machine has the flaw, but its settings keep the affected code from being reached."
	case model.VerdictVersionUnknown:
		switch {
		case f.Fix.Kind == core.FixStop:
			return "No package with the flaw is installed any more, and a program of it still runs. It has the old code until it is stopped."
		case f.Fix.Kind == core.FixUnread && f.InstalledVersion == "":
			return "It is not known whether this is installed, because the list of packages, the release or a version could not be read."
		case f.Fix.Kind == core.FixUnread:
			return "The package is installed, and the release of the system or a version could not be read. So nothing can be said about this build."
		}
		return "The package is installed, and the data that this program has does not say whether this build has the fix."
	case model.VerdictPotential:
		return "The version in the banner is affected. A banner is not proof."
	}
	return ""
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
	if f.Fix.Kind == core.FixSetting && d.Automatic { // from a scan with a detection that somebody had read
		f.Fix.Kind = core.FixNone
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
	if f.Origin == core.OriginDetection && d.Result.Automatic != nil {
		page.FixText = append(page.FixText, FixSentence{Before: core.AutomaticDetection + ": the check that names this version."})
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
	if f.Verdict == model.VerdictAffectedExposureUnknown && hasRemedy(page.Chain) {
		page.FixText = []FixSentence{{Before: "For a clear answer first, ", Href: "#readable", Link: "make one file readable", After: " and check again."}}
	}
	if n := group.Machines - 1; n > 0 {
		page.FixText = append(page.FixText, FixSentence{Href: "/fixes/" + f.Fix.Key(), Link: plural(n, "1 other machine needs", "%s other machines need") + " the same update", After: "."})
	}
	return nil
}

func hasRemedy(chain []ChainLink) bool {
	for _, l := range chain {
		if l.Remedy != nil {
			return true
		}
	}
	return false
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

// openWork is the side column about the work on an open finding.
func openWork(now time.Time, f core.Finding, x *core.Exception) []Pair {
	state := Pair{Name: "State", Text: core.StatusLabel(f.Status)}
	if f.Work.State != core.WorkNone && f.Work.State != "" {
		state.Sub = core.WorkLabel(f.Work.State)
	}
	owner := Pair{Name: "Owner", Text: core.Visible(f.Owner, 100), Sub: "from the machine"}
	switch {
	case f.Owner == "":
		owner.Text, owner.Sub = "No owner", "the machine has none"
	case f.Work.Owner != "":
		owner.Sub = "set for this finding"
	}
	due := Pair{Name: "Due", Text: "None set", None: true}
	if f.Status != core.FindingOpen {
		due = Pair{Name: "Due", Text: "Stands still", Sub: "while the exception lasts"}
	} else if d := dueAt(now, f.DueAt, false); d.Date != "" {
		due = Pair{Name: "Due", Text: d.Date}
		if d.Late != "" {
			due.Text, due.Late = d.Date+", "+d.Late, true
		} else {
			due.Sub = d.In
		}
		if f.DueRule == core.DueByPerson {
			due.Sub = strings.TrimPrefix(due.Sub+", set by a person", ", ")
		}
	}
	seen := Pair{Name: "First seen", Text: longDay(f.FirstSeenAt), Sub: ago(now, f.FirstSeenAt)}
	if f.Reopened > 0 {
		seen.Sub += ", came back " + times(f.Reopened)
	}
	exception := Pair{Name: "Exception", Text: "None", None: true}
	if x != nil {
		exception = Pair{Name: "Exception", Text: map[core.ExceptionKind]string{core.ExceptionAcceptedRisk: "Accepted until ", core.ExceptionFalseAlarm: "False alarm until "}[x.Kind] + longDay(x.ExpiresAt), Href: "/exceptions/" + x.ID}
	}
	return []Pair{state, owner, due, seen, ticketOf(f.Work.TicketURL), noteOf(f.Work.Note), exception}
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

func noteOf(note string) Pair {
	if strings.TrimSpace(note) == "" {
		return Pair{Name: "Note", Text: "None", None: true}
	}
	return Pair{Name: "Note", Text: core.Visible(note, 1000)}
}

// fields are those of the form beside the finding.
// workValues is the work on a finding as the form has it.
func workValues(f core.Finding) url.Values {
	return url.Values{"work": {string(cmp.Or(f.Work.State, core.WorkNone))}, "owner": {f.Work.Owner}, "due": {isoDate(f.DueAt)}, "ticket": {f.Work.TicketURL}, "note": {f.Work.Note}}
}

var workShared = []Shared{{Key: "work", ID: "ws", Words: "the work"}, {Key: "owner", ID: "wo", Words: "the owner"}, {Key: "due", ID: "wd", Words: "the due date"}, {Key: "ticket", ID: "wt", Words: "the ticket"}, {Key: "note", ID: "wn", Words: "the note"}}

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
		if d.Result != nil && d.Result.Automatic != nil {
			reviewed = Pair{Name: "Made", Text: core.AutomaticDetection}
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
	if d.Result != nil && d.Result.Automatic != nil {
		page.Source = append(page.Source, Pair{Name: "Also a check", Text: core.AutomaticDetection, Href: "/detections/" + f.DetectionID})
	}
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
		return "Scan by " + core.Visible(of.By.Name, 60)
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
			row := historyRow{At: checked, What: "Checked, no change"}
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
			row.By = core.Visible(e.By.Name, 80)
		}
		row.What, row.Detail = describe(now, f, e)
		out = append(out, row)
	}
	// Somebody may have worked on the finding since the last check.
	slices.SortStableFunc(out, func(a, b historyRow) int { return b.At.Compare(a.At) })
	return out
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
	if !form.Rebase(workValues(f), workShared) {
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
	return s.Done(w, r, to, Flash{Lead: "The changes are saved.", Text: "They are in the history below."})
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
