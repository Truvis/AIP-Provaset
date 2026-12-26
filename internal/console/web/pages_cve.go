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

// One flaw on all machines: who has it, who does not and why, and for whom nobody
// knows. The groups, the numbers and the reasons are those of Attacks.CVE. The
// same question for one machine, with each step, is the page "why not".

// cvePage is the data of pages/findings/cve.html.
type cvePage struct {
	ID, Title string
	Path      string // the address of the page
	From      string // the package
	Chips     []Chip
	// Known is false when nothing in the content names the flaw. Every machine is
	// "not known" then.
	Known    bool
	Machines int
	Content  int64
	// The three numbers count machines, each once.
	Have, Unknown, Clear int
	Proof, NotRead       string
	Bar                  Stack
	Key                  []TickKey
	Notes                []Note
	Groups               []cveGroup
	List                 *cveList
	Released             []platformRow
	AllReleased          string
	Changed              []Line
	Trust                []Pair
	Detection            string // the page of the detection
	Attacks              flawAttacks
	Reports              flawReports
	Watch, Watching      bool   // it can be watched, and this person does
	Record               string // the address at cve.org
	// Check is the filter of the findings that can be checked again.
	Check, Brief string
	Export       *Export
	Admin        bool
}

// Place: flaws stand among the detections.
func (*cvePage) Place() string { return "/detections" }

// cveGroup are the machines with one answer.
type cveGroup struct {
	ID, Icon, Tone, Title, Sub string
	N                          int
	Rows                       []cveRow
	All                        string
	AllText                    string
	Parts                      []Numbered
	Names                      []Segment
	More                       int
	Next                       *Segment
	Open                       bool
}

type cveRow struct {
	Name          Host
	System, Owner string
	Installed     Version
	HasVersion    bool
	Due           Due
	Work          string
	Unchecked     time.Time
	Answer, Icon  string // for the list of all machines
	Tone, Why     string
	Reason        string
	Checked       string
}

// cveList is the list of the machines with some of the answers.
type cveList struct {
	Head    string
	Filters FilterForm
	Rows    []cveRow
	Pager   Pager
	Back    string
}

const (
	cveRows     = 4 // of a group
	cveReleases = 10
	cveListed   = 50
)

// cveAsk is the box "Are we affected by it?".
func (s *Server) cveAsk(w http.ResponseWriter, r *Request) error {
	text := strings.TrimSpace(r.URL.Query().Get("q"))
	if m := cveNumber.FindStringSubmatch(text); m != nil {
		SeeOther(w, r, "/cve/"+strings.ToUpper(m[1]))
		return nil
	}
	SeeOther(w, r, address("/search", url.Values{"q": {text}}))
	return nil
}

func (s *Server) cveShow(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	m := cveNumber.FindStringSubmatch(id)
	if m == nil || !core.IsCVE(strings.ToUpper(m[1])) { // an entry of a feed that has no number: its page is that of the data
		if len(id) > 200 {
			return core.NotFoundf("There is no such flaw.")
		}
		det, err := s.opts.Services.Content.Detection(r.Context(), r.Principal, id)
		if errors.Is(err, core.ErrNotFound) {
			return core.NotFoundf("There is no such flaw.")
		} else if err != nil {
			return err
		}
		SeeOther(w, r, "/detections/"+url.PathEscape(det.Row.ID))
		return nil
	}
	if up := strings.ToUpper(m[1]); up != id {
		SeeOther(w, r, "/cve/"+up)
		return nil
	}
	if to, ok := clean(r, map[string]func(url.Values, string){"answer": cveAnswerField}); ok {
		SeeOther(w, r, to)
		return nil
	}
	page, err := s.cveData(r.Context(), r, id)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "cve", id, page)
}

// cveAnswerField reads the one field "Answer" of the form: an answer, or a state of
// those that have it.
func cveAnswerField(q url.Values, v string) {
	switch {
	case slices.Contains(core.CVEStates(), core.CVEState(v)):
		q.Set("state", v)
	case v == "never":
		q.Set("answer", string(model.AnswerNotRead))
		q.Set("read", "false")
	case v == "not_read":
		q.Set("answer", v)
		q.Set("read", "true")
	case slices.Contains(model.WhyMarks(), model.WhyMark(v)):
		q.Set("mark", v)
	default:
		q.Set("answer", v)
	}
}

// cveLook is how a group looks: its icon, its tone and its letter in the bar.
func cveLook(g core.CVEGroup) (icon, tone, kind string) {
	switch g.State {
	case core.CVEExposed:
		return "v-exposed", "x", "x"
	case core.CVEByVersion:
		return "v-byver", "", "v"
	case core.CVEUndecided:
		return "v-unknown", "u", "u"
	case core.CVENotExposed:
		return "v-stopped", "", "s"
	case core.CVEAccepted:
		return "v-accepted", "", "i"
	case core.CVEFalseAlarm:
		return "v-alarm", "", "i"
	}
	switch g.Answer {
	case model.AnswerRepaired:
		return "v-resolved", "d", "r"
	case model.AnswerNotAffected:
		return "v-stopped", "", "o"
	case model.AnswerNotInstalled:
		return "box", "", "o"
	case model.AnswerNoStatement, model.AnswerNoData:
		return "question", "u", "n"
	case model.AnswerOtherEntry:
		return "layers", "", "n"
	}
	return "no-read", "u", "n"
}

// cveProof are the states in a short list: "4 exposed, 1 not exposed".
var cveProof = map[core.CVEState]string{core.CVEExposed: "exposed", core.CVEByVersion: "by version", core.CVEUndecided: "undecided", core.CVENotExposed: "not exposed", core.CVEAccepted: "accepted", core.CVEFalseAlarm: "called a false alarm"}

func (s *Server) cveData(ctx context.Context, r *Request, id string) (*cvePage, error) {
	p, services, now := r.Principal, s.opts.Services, r.Now
	x, err := services.Attacks.CVE(ctx, p, id)
	if err != nil {
		return nil, err
	}
	path := "/cve/" + url.PathEscape(id)
	page := &cvePage{ID: id, Path: path, Title: x.Title, Known: x.Known, From: core.Visible(x.Package, 120), Machines: x.Machines, Content: x.ContentVersion, Have: x.Have, Unknown: x.Unknown, Clear: x.Clear,
		Record: "https://www.cve.org/CVERecord?id=" + id, Admin: p.Roles.Has(core.RoleAdmin)}

	if page.Title == id { // nobody has given it one
		page.Title = ""
	}

	// The head.
	page.Chips = append(page.Chips, attackChip(x.Attacks.Answer))
	severity, needs := cmp.Or(sentence(string(x.Severity.Label)), "Not rated"), ""
	if x.Severity.Label == model.LevelUnknown {
		severity = "Not rated"
	}
	if x.Severity.CVSSv3 != nil {
		score, _, vector := cvssOf(x.Severity)
		severity += ", CVSS " + score
		if slices.Contains(vector, "AV:L/") && !slices.Contains(vector, "PR:N/") {
			needs = "Needs an account on the machine"
		}
	}
	page.Chips = append(page.Chips, Chip{Text: severity})
	if needs != "" {
		page.Chips = append(page.Chips, Chip{Text: needs})
	}
	for _, t := range x.Attacks.Techniques {
		if t.Role == model.RoleWayIn && len(page.Chips) < 5 {
			page.Chips = append(page.Chips, Chip{Text: core.Visible(t.ID, 20), Kind: "id"})
		}
	}
	var proof []string
	for _, st := range core.CVEStates() {
		if n := x.States[st]; n > 0 {
			proof = append(proof, num(n)+" "+cveProof[st])
		}
	}
	if page.Proof = strings.Join(proof, ", "); x.Late > 0 {
		page.Proof += ". " + num(x.Late) + " late"
	}
	if x.NotRead > 0 {
		page.NotRead = num(x.NotRead) + " not checked"
	}

	// The machines.
	if err := s.cveGroups(ctx, r, page, x); err != nil {
		return nil, err
	}
	if f, on, err := cveFilterOf(r.URL.Query()); err != nil {
		return nil, err
	} else if on {
		if page.List, err = s.cveMachines(ctx, r, page, x, f); err != nil {
			return nil, err
		}
	}
	if x.Have == 0 && x.Machines > 0 {
		text := "Nothing was found on the machines that were read."
		if !x.Known {
			text = "Provaset has no data about " + id + ". That says nothing about your machines."
		}
		if x.Unknown > 0 {
			text += " For " + plural(x.Unknown, "1 machine", "%s machines") + " nobody can say. That is not the same as “nobody has it”."
		}
		page.Notes = append(page.Notes, Note{Icon: "question", Text: text, Fact: x.Known})
	}
	if x.Through != "" {
		page.Notes = append(page.Notes, Note{Icon: "detections", Fact: true, Text: "The detection " + core.Visible(x.Through, 60) + " answers for this CVE too.", Href: "/detections/" + url.PathEscape(x.Through), Link: "Open it"})
	}
	if x.Clear > 0 { // of the machines, and nobody has looked into their containers
		h, err := services.Machines.Health(ctx, p)
		if err != nil {
			return nil, err
		}
		if n := h.WithContainers + h.ContainersNotKnown; n > 0 {
			page.Notes = append(page.Notes, Note{Icon: "box", Fact: true, Text: "Containers run, or may run, on " + count(n, "machine", "machines") + ". No scan of a machine looks into them, so these numbers say nothing about the software in them.",
				Href: "/machines?containers=" + string(map[bool]core.ContainerFilter{true: core.ContainersRun, false: core.ContainersNotKnown}[h.WithContainers > 0]), Link: "Which machines"})
		}
	}
	export := func(format string) string {
		return address(path+"/export", with(r.URL.Query(), "format", format, "cursor", "", "from", ""))
	}
	page.Export = &Export{What: count(x.Machines, "machine", "machines"), Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}

	// The attacks and the reports.
	var here []timeStep
	if x.FirstSeenOn != nil {
		here = append(here, timeStep{At: x.FirstSeenAt, Tone: "a", Head: "First seen here", Text: "On " + calledIn(x.FirstSeenOn.Name)})
	}
	page.Attacks = newFlawAttacks(x.Attacks, here...)
	page.Reports = s.linkedReports(r, x.Reports, []string{id}, "")
	for _, m := range x.Made {
		page.Reports.Rows = append(page.Reports.Rows, flawLink{Icon: "reports", Title: core.Visible(m.Title, 200), Href: "/reports/" + m.ID, Own: true, Sub: "This console, " + longDay(m.At)})
	}
	if rest := x.MadeTotal - len(x.Made); rest > 0 {
		page.Reports.Rest = "It is in " + count(rest, "more report", "more reports") + " of this console."
	}
	if s.sends(p, "/cve/{id}/brief") {
		page.Brief = path + "/brief"
		page.Reports.Brief = page.Brief
	}
	switch page.Watching, err = services.Inbox.Watching(ctx, p, core.On{Kind: core.OnCVE, ID: id}); {
	case err == nil:
		page.Watch = true
	case core.AsError(err).Code != core.CodeInvalid:
		return nil, err
	}
	by := cmp.Or(x.Through, id)
	if p.Roles.Has(core.RoleOperator) && x.Have > 0 {
		page.Check = url.Values{"detection": {by}, "state": strs(openStates())}.Encode()
	}

	// What fixes it, what changed, and who says so.
	page.fixedIn(x)
	page.changes(now, x)
	det, err := services.Content.Detection(ctx, p, id)
	switch {
	case errors.Is(err, core.ErrNotFound):
	case err != nil:
		return nil, err
	default:
		page.Detection = "/detections/" + url.PathEscape(det.Row.ID)
		page.Title = cmp.Or(page.Title, det.Row.Title)
		d := detectionPage{DetectionDetail: det, ByFeed: det.Row.Origin == core.OriginFeed}
		d.facts(det)
		reads := "Package and version"
		if det.Row.Conditions || det.Row.Mitigations > 0 {
			reads = "Package, version and settings"
		}
		page.Trust = append(d.Trust[:min(len(d.Trust), 2)], Pair{Name: "Reads", Text: reads})
		if len(page.Released) > cveReleases {
			page.Released, page.AllReleased = page.Released[:cveReleases], page.Detection
		}
	}
	return page, nil
}

func (s *Server) cveGroups(ctx context.Context, r *Request, page *cvePage, x core.CVEPage) error {
	sum := map[string]int{}
	words := map[string]string{"x": "Have it, exposed", "v": "By version", "u": "Exposure unknown", "s": "Not exposed", "i": "Accepted or a false alarm", "n": "Not known", "r": "Repaired", "o": "Not affected or not installed"}
	for i, g := range x.Groups {
		icon, tone, kind := cveLook(g)
		if g.Mark == model.MarkHasNot && kind == "n" || g.Mark == model.MarkUnknown && kind != "n" {
			kind = "n" // a new answer is "not known" and never a good one
		}
		sum[kind] += g.N
		y := cveGroup{ID: "g" + itoa(i), Icon: icon, Tone: tone, Title: g.Title, Sub: g.About, N: g.N, Open: i == 0 && g.Mark == model.MarkHas}
		if g.Mark == model.MarkHas {
			rows, err := s.cveHave(ctx, r, g.First[:min(len(g.First), cveRows)])
			if err != nil {
				return err
			}
			y.Rows, y.AllText = rows, "All "+num(g.N)+" in the list"
			y.All = page.Path + "?" + g.Query
		} else {
			for _, part := range g.Parts {
				y.Parts = append(y.Parts, Numbered{N: part.N, Text: systemName(core.Visible(part.Label, 200))})
			}
			if len(y.Parts) == 1 && y.Parts[0].Text == y.Sub {
				y.Parts = nil
			}
			for _, m := range g.First {
				y.Names = append(y.Names, Segment{Text: m.Machine.Name, Href: "/machines/" + m.Machine.ID + "/why?" + url.Values{"cve": {x.ID}}.Encode()})
			}
			if y.More = g.N - len(y.Names); g.N > 1 {
				y.All, y.AllText = page.Path+"?"+g.Query, "Each with its reason"
			}
			if g.Answer == model.AnswerNotRead {
				y.Next = &Segment{Text: "What to do about it", Href: "/access"}
			}
			if g.Answer == model.AnswerNoData && page.Admin {
				y.Next = &Segment{Text: "Look for newer content", Href: "/settings/content"}
			}
		}
		page.Groups = append(page.Groups, y)
	}
	var bar []Slice
	for _, k := range []string{"x", "v", "u", "s", "i", "n", "r", "o"} {
		bar = append(bar, Slice{Kind: k, N: sum[k], Text: words[k]})
		if sum[k] > 0 {
			page.Key = append(page.Key, TickKey{Class: k, Text: words[k], N: sum[k], Counted: true})
		}
	}
	page.Bar = newStack("t", "Machines", 0, bar...)
	return nil
}

// cveHave are the rows of machines that have the flaw.
func (s *Server) cveHave(ctx context.Context, r *Request, list []core.CVEMachine) ([]cveRow, error) {
	var some []core.Finding
	for _, m := range list {
		if m.FindingID != "" {
			some = append(some, core.Finding{ID: m.FindingID})
		}
	}
	_, who, err := s.people(ctx, r.Principal, some)
	if err != nil {
		return nil, err
	}
	var out []cveRow
	for _, m := range list {
		href := "/machines/" + m.Machine.ID
		if m.FindingID != "" {
			href = "/findings/" + m.FindingID
		}
		row := cveRow{Name: newHost(m.Machine.Name, href), System: cmp.Or(core.Visible(m.OS, 60), "Web address"), Owner: m.Owner, Installed: newVersions(m.Installed, m.Fixed).Installed, HasVersion: m.Installed != "", Due: dueAt(r.Now, m.DueAt, false), Work: "To do"}
		if m.Task != nil {
			row.Work = core.TaskStateLabel(m.Task.State)
		} else if m.Work != "" && m.Work != core.WorkNone {
			row.Work = core.WorkLabel(m.Work)
		}
		if name := who[m.FindingID]; name != "" {
			row.Work += ", " + name
		}
		now, err := s.opts.Services.Machines.Get(ctx, r.Principal, m.Machine.ID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return nil, err
		}
		if t := core.TroubleOf(now); err == nil && t != core.TroubleNone {
			row.Unchecked = m.CheckedAt
		}
		if m.State == core.CVEAccepted || m.State == core.CVEFalseAlarm {
			row.Due, row.Work = Due{}, cveProofSentence(m.State)
		}
		out = append(out, row)
	}
	return out, nil
}

func cveProofSentence(s core.CVEState) string { return sentence(cveProof[s]) }

// cveFilterOf reads the filter of the list. on is false when none is set.
func cveFilterOf(q url.Values) (f core.CVEMachineFilter, on bool, err error) {
	if f, err = CVEMachineFilterOf(q); err != nil {
		return f, false, err
	}
	return f, len(f.Marks)+len(f.Answers)+len(f.States) > 0 || f.Read != nil || f.Paused != nil || f.Owner != "" || f.Query != "" || q.Get("cursor") != "" || q.Get("all") != "", nil
}

// cveMachines is the list of the machines with some of the answers, each with its
// reason.
func (s *Server) cveMachines(ctx context.Context, r *Request, page *cvePage, x core.CVEPage, f core.CVEMachineFilter) (*cveList, error) {
	q := r.URL.Query()
	list, err := s.opts.Services.Attacks.Machines(ctx, r.Principal, x.ID, f, core.Page{Cursor: q.Get("cursor"), Limit: cveListed})
	if err != nil {
		return nil, err
	}
	out := &cveList{Head: "Machines, each with its reason", Back: page.Path}
	chosen := ""
	switch {
	case len(f.States) == 1:
		chosen = string(f.States[0])
	case len(f.Answers) == 1 && f.Paused != nil && *f.Paused:
		chosen = "paused"
	case len(f.Answers) == 1 && f.Read != nil && !*f.Read:
		chosen = "never"
	case len(f.Answers) == 1:
		chosen = string(f.Answers[0])
	case len(f.Marks) == 1:
		chosen = string(f.Marks[0])
	}
	answers := []Option{{Text: "Any"}}
	for _, m := range model.WhyMarks() {
		if m != model.MarkSee {
			answers = append(answers, Option{Value: string(m), Text: m.Label()})
		}
	}
	for _, g := range x.Groups {
		v := string(cmp.Or(string(g.State), string(g.Answer)))
		if g.Answer == model.AnswerNotRead && strings.Contains(g.Query, "read=false") {
			v = "never"
		} else if strings.Contains(g.Query, "paused=true") {
			v = "paused"
		}
		if v == chosen {
			out.Head = g.Title
		}
		answers = append(answers, Option{Value: v, Text: g.Title})
	}
	owners, err := s.opts.Services.Findings.Owners(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	whose := []Option{{Text: "Anyone"}}
	for _, o := range owners {
		whose = append(whose, Option{Value: o, Text: core.Visible(o, 60)})
	}
	form := NewForm(url.Values{"answer": {chosen}, "owner": {f.Owner}})
	out.Filters = FilterForm{Action: page.Path, Text: f.Query, Hint: "Machine", Label: "Machine", Says: "Filter the machines", Clear: page.Path, Keep: []Hidden{{"all", "1"}}, Fields: []Field{
		form.Field(Field{ID: "answer", Label: "Answer", Type: "select", InputClass: "auto", Options: answers}),
		form.Field(Field{ID: "owner", Label: "Owner", Type: "select", InputClass: "auto", Options: whose}),
	}}
	for _, m := range list.Items {
		icon, tone, _ := cveLook(core.CVEGroup{Mark: m.Mark, Answer: m.Answer, State: m.State})
		row := cveRow{Name: newHost(m.Machine.Name, "/machines/"+m.Machine.ID), System: cmp.Or(core.Visible(m.OS, 60), "System not known"), Owner: m.Owner, Icon: icon, Tone: tone, Answer: m.Mark.Label(), Reason: core.Visible(m.Reason, 400),
			Why: "/machines/" + m.Machine.ID + "/why?" + url.Values{"cve": {x.ID}}.Encode(), Checked: "Never"}
		if m.State != "" {
			row.Answer = "Has it, " + cveProof[m.State]
		} else if m.Mark == model.MarkHasNot {
			row.Answer = m.Answer.Title()
		}
		if !m.CheckedAt.IsZero() {
			row.Checked = day(r.Now, m.CheckedAt)
		}
		out.Rows = append(out.Rows, row)
	}
	out.Pager = newPager(r, len(list.Items), list.Next, "")
	return out, nil
}

// fixedIn is the first fixed version of each release, those with machines that
// need it first.
func (page *cvePage) fixedIn(x core.CVEPage) {
	seen := map[string]bool{}
	for _, f := range x.Fixed {
		name := cmp.Or(platformName(f.Platform()), "From the web")
		row := platformRow{Name: name, Package: core.Visible(f.Package, 100), Fixed: Version{Same: core.Visible(f.Fixed, 120)}, Machines: f.Machines, Open: f.Need}
		switch {
		case f.Undetermined:
			row.Says = "Not decided by the vendor"
		case f.Status == model.StatusNotAffected:
			row.Says = "Not affected"
		case f.Fixed == "":
			row.NoFix = true
		case f.Subscription != "":
			row.Feed = "Only with " + core.Visible(f.Subscription, 60)
		}
		key := name + "\x00" + f.Fixed + row.Says
		if seen[key] {
			continue // several packages of one source
		}
		seen[key] = true
		page.Released = append(page.Released, row)
	}
}

// changes is what changed about the flaw, the newest first: what the sources say
// with their days, and what became known here.
func (page *cvePage) changes(now time.Time, x core.CVEPage) {
	type change struct {
		at time.Time
		Line
	}
	var list []change
	add := func(at time.Time, l Line) {
		if !at.IsZero() {
			l.Sub = strings.TrimPrefix(l.Sub+", "+longDay(at), ", ")
			list = append(list, change{at, l})
		}
	}
	if x.FirstSeenOn != nil {
		add(x.FirstSeenAt, Line{Icon: "findings", Text: "First seen here on " + calledIn(x.FirstSeenOn.Name), Href: "/machines/" + x.FirstSeenOn.ID})
	}
	for _, c := range x.Changes {
		title, detail := core.AttackChangeWords(c, x.ID)
		icon, tone := attackChangeLook(c)
		add(c.At, Line{Icon: icon, Tone: tone, Text: title, Sub: detail})
	}
	for _, d := range x.Attacks.Timeline {
		if d.Kind == model.DayPublished || d.Kind == model.DayAssessed {
			continue
		}
		title, _ := core.AttackDayWords(d)
		l := Line{Icon: "eye", Text: title}
		switch {
		case d.Attack:
			l.Icon, l.Tone = "flag-on", "x"
		case d.Kind == model.DayCode:
			l.Icon = "code"
		}
		add(dayOfText(d.Day), l)
	}
	slices.SortStableFunc(list, func(a, b change) int { return b.at.Compare(a.at) })
	for i, c := range list {
		if i == 8 {
			break
		}
		page.Changed = append(page.Changed, c.Line)
	}
}
