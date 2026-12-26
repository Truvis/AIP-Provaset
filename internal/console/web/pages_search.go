package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The search of the header. A CVE gets an answer about the machines, anything
// else what has the text in its name.

const (
	// searchRows is how many of a kind the page shows. Each one links to the
	// list with the rest.
	searchRows  = 10
	searchCVE   = 25
	searchFirst = 5 // updates, flaws, findings, tasks and reports
	maxSearch   = 200
)

// wordSearchPage is the data of pages/search.html.
type wordSearchPage struct {
	Text string
	// Found is "3 updates, 2 detections, 10 findings".
	Found      string
	CVE        *cveAnswer
	Updates    []fixRow
	AllUpdates string
	Detections []detectionLine
	AllFlaws   string
	Findings   []findingRow
	AllFound   string
	AllText    string
	Machines   []wordSearchMachine
	AllHosts   string // the list with the same words, when names or addresses have them
	MoreHosts  bool
	// NoMachine says that no name has the text, Elsewhere that nothing but
	// machines has it.
	NoMachine, Elsewhere string
	Affected             *Segment // the machines with a finding of the package
	Tasks                []Line
	NTasks               string
	AllTasks             string
	Reports              []flawLink
	NReports             string
	AllReports           string
	Pages                []Line // of the settings
	NUpdates, NFlaws     string
	NFindings            string
	Empty                *Empty
	Close                []Segment // names that are near
	Operator, Admin      bool
}

// wordSearchMachine is one machine in the results.
type wordSearchMachine struct {
	core.Machine
	Name     []Piece
	Href     string
	About    string
	Worst    string // the verdict
	Open     int
	LastGood string
	Late     bool
}

// cveAnswer is what is known about one CVE on the machines.
type cveAnswer struct {
	ID    string
	Shown string // the mark
	Lead  string
	Text  string
	// Covered is false when no detection knows the CVE.
	Covered   bool
	Record    string // the address of the record
	Title     string
	Page      string // the page of the flaw
	Tone      string // of the box
	Rows      []findingRow
	All       string
	N         int
	Updates   []fixRow
	Detection string // what it compares and who reviewed it
	Href      string
}

// Place: the search belongs to no entry of the navigation.
func (wordSearchPage) Place() string { return "/search" }

var cveNumber = regexp.MustCompile(`(?i)^\s*(CVE-\d{4}-\d{4,19})\s*$`)

func (s *Server) search(w http.ResponseWriter, r *Request) error {
	text := strings.TrimSpace(r.URL.Query().Get("q"))
	if len([]rune(text)) > maxSearch {
		return core.Invalidf("q", "Search for at most %d characters.", maxSearch)
	}
	page := wordSearchPage{Text: text, Operator: r.Principal.Roles.Has(core.RoleOperator), Admin: r.Principal.Roles.Has(core.RoleAdmin)}
	title := "Search"
	var err error
	if text != "" {
		title += ": " + core.Visible(text, 60)
		if m := cveNumber.FindStringSubmatch(text); m != nil {
			page.CVE, err = s.searchCVE(r.Context(), r, strings.ToUpper(m[1]))
		} else {
			err = s.searchText(r.Context(), r, &page)
		}
	}
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "search", title, page)
}

// openStates are what counts as open: with an exception a finding is still
// there.
func openStates() []core.FindingState {
	return []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}
}

// searchCVE answers the question whether a flaw is on the machines.
func (s *Server) searchCVE(ctx context.Context, r *Request, id string) (*cveAnswer, error) {
	services, p := s.opts.Services, r.Principal
	out := &cveAnswer{ID: id, Page: flawHref(id), Tone: "a", Record: "https://www.cve.org/CVERecord?id=" + id, Covered: true}
	det, err := services.Content.Detection(ctx, p, id)
	if errors.Is(err, core.ErrNotFound) {
		out.Covered = false
	} else if err != nil {
		return nil, err
	}
	// Another detection can have the CVE among its aliases. The machines are
	// then among the findings of that one, and "no open finding" would be wrong.
	by, more := id, ""
	switch other := det.Row.AnsweredBy; {
	case other != "":
		own, err := services.Findings.Total(ctx, p, core.FindingFilter{DetectionID: id, States: openStates()})
		if err != nil {
			return nil, err
		}
		if own.N > 0 {
			more = " In other packages the detection " + core.Visible(other, 60) + " answers for it."
			break
		}
		if det, err = services.Content.Detection(ctx, p, other); err != nil {
			return nil, err
		}
		by = other
	case out.Covered && det.Row.ID != id:
		by = det.Row.ID
	}
	if by != id {
		more = " The detection " + core.Visible(by, 60) + " answers for this CVE too."
	}
	out.Href = "/detections/" + url.PathEscape(by)
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return nil, err
	}
	f := core.FindingFilter{DetectionID: by, States: openStates()}
	list, err := services.Findings.List(ctx, p, f, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	total, err := services.Findings.Total(ctx, p, f)
	if err != nil {
		return nil, err
	}
	out.N, out.Title = total.N, det.Row.Title
	if len(list.Items) == 0 {
		if out.Covered {
			x, err := services.Attacks.CVE(ctx, p, id)
			if err != nil {
				return nil, err
			}
			out.Lead, out.Text = "No machine that was read has "+id, core.Visible(strings.TrimSuffix(det.Row.Title, "."), 300)+"."
			for _, g := range x.Groups { // the largest group that does not have it stands first among them
				if g.Mark == model.MarkHasNot {
					out.Text += " " + plural(x.Clear, "1 machine does not have it, for this reason: ", "%s machines do not have it, most for this reason: ") + lowerFirst(g.Title) + "."
					break
				}
			}
			switch {
			case x.Machines == 0:
				out.Lead, out.Text = "No machine is switched on for checks.", "So nothing can be said about "+id+"."
			case x.Unknown == 0:
				out.Tone = "d"
			case x.Clear == 0:
				out.Lead = "Nobody can say whether a machine has " + id
			}
			if x.Unknown > 0 {
				out.Text += plural(x.Unknown, " For 1 machine nobody can say. That is not the same as “it does not have it”.", " For %s machines nobody can say. That is not the same as “they do not have it”.")
			}
			out.Text += more
			out.Detection = howItChecks(det)
		}
		return out, nil
	}
	if out.Title == "" { // the detection left the content, and its findings are there
		out.Title = list.Items[0].Title
	}
	// The list has a page of them, the numbers all.
	counts, err := services.Findings.Count(ctx, p, f)
	if err != nil {
		return nil, err
	}
	numbers := map[model.Verdict]int{}
	accepted, covered := 0, 0
	for _, x := range counts {
		switch {
		case x.Status == core.FindingOpen:
			numbers[x.Verdict] += x.N
		default:
			accepted += x.N
			if x.Verdict == model.VerdictExposed || x.Verdict == core.ExposedByVersion {
				covered += x.N
			}
		}
	}
	out.Shown, out.Lead, out.Text = cveWords(id, numbers, accepted, covered, state)
	out.Tone = map[string]string{string(model.VerdictExposed): "x", string(core.ExposedByVersion): "u", string(model.VerdictAffectedExposureUnknown): "u"}[out.Shown]
	out.Tone = cmp.Or(out.Tone, "a")
	out.Text = core.Visible(strings.TrimSuffix(out.Title, "."), 300) + ". " + out.Text + more
	sortForWork(list.Items)
	for _, x := range list.Items[:min(len(list.Items), searchCVE)] {
		h := newHost(x.Machine.Name, "/findings/"+x.ID)
		row := findingRow{Finding: x, Now: r.Now, Name: &h, System: x.OS, Versions: Versions{Installed: Version{Same: core.Visible(x.InstalledVersion, 120)}}, Due: newDue(r.Now, x)}
		if x.Kind == core.AccessWeb {
			row.System = "web address"
		}
		out.Rows = append(out.Rows, row)
	}
	out.All = address("/findings", core.EncodeFindingFilter(f))
	fixes, err := services.Findings.Fixes(ctx, p, ofUpdates(core.FindingFilter{DetectionID: by, States: []core.FindingState{core.FindingOpen}}), core.Page{Limit: searchRows})
	if err != nil {
		return nil, err
	}
	for _, g := range fixes.Items {
		// What the whole update closes, and not this flaw alone.
		if whole, err := services.Findings.Fix(ctx, p, g.Key); err == nil {
			g = whole
		} else if !errors.Is(err, core.ErrNotFound) {
			return nil, err
		}
		out.Updates = append(out.Updates, fixRow{FixGroup: g, Href: "/fixes/" + g.Key, System: core.FixSystem(g.Fix)})
	}
	if out.Covered {
		out.Detection = howItChecks(det)
	}
	return out, nil
}

// cveWords is the answer in words: the mark, the first sentence and the rest.
// accepted are the findings under an exception, covered those of them that are
// exposed: an exception does not change a verdict.
func cveWords(id string, n map[model.Verdict]int, accepted, covered int, state core.DataState) (shown, lead, text string) {
	of := " of " + num(state.Machines)
	switch exposed, versions := n[model.VerdictExposed], n[core.ExposedByVersion]; {
	case exposed > 0:
		shown, lead = string(model.VerdictExposed), "Yes, "+id+" is on your machines. "+num(exposed)+of+plural(exposed, " is exposed.", " are exposed.")
		n[model.VerdictExposed] = 0
	case versions > 0:
		shown, lead = string(core.ExposedByVersion), "Yes, "+id+" is on your machines. "+num(versions)+of+plural(versions, " is exposed by version.", " are exposed by version.")
		n[core.ExposedByVersion] = 0
	case covered > 0:
		shown, lead = "", "Yes, "+id+" is on your machines. "+plural(covered, "The one that is exposed is under an exception.", "All %s that are exposed are under an exception.")
	default:
		shown, lead = string(model.VerdictAffectedExposureUnknown), id+" was found on your machines, and none of them is known to be exposed."
	}
	parts := verdictParts(n, "more ")
	if accepted > 0 {
		parts = append(parts, plural(accepted, "1 is under an exception", "%s are under an exception"))
	}
	if len(parts) > 0 {
		text = sentence(strings.Join(parts, ", ")) + ". "
	}
	if state.NotChecked > 0 {
		text += plural(state.NotChecked, "1 machine was not checked in the last scan, so there may be more.", "%s machines were not checked in the last scan, so there may be more.")
	} else {
		text += "All machines were checked."
	}
	return shown, lead, text
}

// verdictParts says how many machines have which verdict, the most urgent
// first. more goes before the noun of the first one that can take it.
func verdictParts(n map[model.Verdict]int, more string) []string {
	var out []string
	for _, x := range []struct {
		v         model.Verdict
		one, many string
	}{{model.VerdictExposed, "is exposed", "are exposed"}, {core.ExposedByVersion, "is exposed by version", "are exposed by version"}, {model.VerdictPotential, "shows an affected version in its banner", "show an affected version in their banner"},
		{model.VerdictAffectedExposureUnknown, "is affected, and whether it is exposed is unknown", "are affected, and whether they are exposed is unknown"},
		{model.VerdictVersionUnknown, "has a version that cannot be judged", "have a version that cannot be judged"}, {model.VerdictAffectedNotExposed, "is affected and not exposed", "are affected and not exposed"}} {
		if k := n[x.v]; k > 0 {
			out = append(out, num(k)+" "+more+plural(k, x.one, x.many))
			more = ""
		}
	}
	return out
}

// howItChecks is a detection in one or two sentences.
func howItChecks(d core.DetectionDetail) string {
	if d.Row.Origin == core.OriginFeed {
		text := "Compares the version and nothing else, because it comes from version data."
		if d.Row.ApprovedBy != "" {
			text += " Batch review by " + core.Visible(d.Row.ApprovedBy, 100) + "."
		}
		return text
	}
	var more []string
	if d.Row.Conditions {
		more = append(more, "one condition")
	}
	if n := d.Row.Mitigations; n > 0 {
		more = append(more, plural(n, "one mitigation", "%s mitigations"))
	}
	text := "Compares the version. No setting matters."
	if len(more) > 0 {
		text = "Compares the version, then checks " + strings.Join(more, " and ") + "."
	}
	if len(d.Row.ReviewedBy) > 0 {
		return text + " Reviewed by " + core.Visible(strings.Join(d.Row.ReviewedBy, ", "), 200) + "."
	}
	return text + " No person has reviewed it yet."
}

// searchText looks for a text in the names of everything.
func (s *Server) searchText(ctx context.Context, r *Request, page *wordSearchPage) error {
	services, p, text := s.opts.Services, r.Principal, page.Text
	var found []string
	add := func(n int, more bool, one, many string) string {
		if n == 0 {
			return ""
		}
		words := count(n, one, many)
		if more {
			words = "more than " + words
		}
		found = append(found, words)
		return sentence(words)
	}
	open := core.FindingFilter{Query: text, States: []core.FindingState{core.FindingOpen}}
	// The filter also finds updates by the name of a machine. Here the package
	// has to have the text.
	fixes, err := services.Findings.Fixes(ctx, p, ofUpdates(open), core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	low := strings.ToLower(text)
	n := 0
	for _, g := range fixes.Items {
		if strings.Contains(strings.ToLower(g.Package), low) {
			if n++; n <= searchFirst {
				page.Updates = append(page.Updates, fixRow{FixGroup: g, Href: "/fixes/" + g.Key, System: core.FixSystem(g.Fix)})
			}
		}
	}
	page.NUpdates = add(n, false, "update", "updates")
	page.AllUpdates = address("/fixes", url.Values{"q": {text}})

	flaws := core.DetectionFilter{Query: text}
	counts, err := services.Content.Counts(ctx, p, flaws)
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	if counts.All > 0 {
		list, err := services.Content.Detections(ctx, p, flaws, core.Page{Limit: searchFirst})
		if err != nil {
			return err
		}
		for _, d := range list.Items {
			line := newDetectionLine(d, text)
			line.Href = flawHref(d.ID)
			page.Detections = append(page.Detections, line)
		}
	}
	page.NFlaws = add(counts.All, false, "flaw", "flaws")
	page.AllFlaws = address("/detections", url.Values{"q": {text}})

	if err := s.searchMachines(ctx, r, page); err != nil {
		return err
	}
	if n+counts.All > 0 {
		open.States = listStates()
		total, err := services.Findings.Total(ctx, p, open)
		if err != nil {
			return err
		}
		list, err := services.Findings.List(ctx, p, open, core.SortFindingUrgency, core.Descending, core.Page{Limit: 50})
		if err != nil {
			return err
		}
		sortForWork(list.Items)
		for _, f := range list.Items[:min(len(list.Items), searchFirst)] {
			h := newHost(f.Machine.Name, "/findings/"+f.ID)
			page.Findings = append(page.Findings, findingRow{Finding: f, Now: r.Now, Name: &h, Versions: Versions{Installed: Version{Same: core.Visible(f.InstalledVersion, 120)}}, Due: newDue(r.Now, f)})
		}
		page.NFindings = add(total.N, total.More, "finding", "findings")
		page.AllFound, page.AllText = address("/findings", url.Values{"q": {text}, "group": {byNothing}}), "All of them"
		if total.N > 0 && len(page.Machines) == 0 {
			on, err := services.Findings.ByMachine(ctx, p, open, core.Page{Limit: core.MaxPageSize})
			if err != nil {
				return err
			}
			words := count(len(on.Items), "machine", "machines")
			if on.Next != "" {
				words = "more than " + words
			}
			page.Affected = &Segment{Text: words, Href: address("/findings", url.Values{"q": {text}, "group": {byMachine}})}
		}
	}
	if len(page.Machines) > 0 {
		m := len(page.Machines)
		add(m, page.MoreHosts, "machine", "machines")
	}
	if err := s.searchWork(ctx, r, page, add); err != nil {
		return err
	}
	page.Found = strings.Join(found, ", ")
	switch what := core.Visible(text, 100); {
	case len(found) == 0:
		return s.nothingFound(ctx, r, page)
	case len(page.Machines) == 0:
		page.NoMachine = "No name, address, owner or tag has " + what + " in it."
	case n+counts.All == 0:
		page.Elsewhere = "No package, update or flaw has " + what + " in its name."
	}
	return nil
}

// searchWork finds tasks, reports of the organisation and pages of the settings.
func (s *Server) searchWork(ctx context.Context, r *Request, page *wordSearchPage, add func(n int, more bool, one, many string) string) error {
	services, p, text := s.opts.Services, r.Principal, page.Text
	tasks, err := services.Tasks.List(ctx, p, core.TaskFilter{Query: text}, core.SortTaskUrgency, core.Page{Limit: core.MaxPageSize})
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	for _, t := range tasks.Items[:min(len(tasks.Items), searchFirst)] {
		who := "Nobody yet"
		if !t.Assignee.Nobody() {
			who = core.Visible(t.Assignee.Label(), 80)
		}
		page.Tasks = append(page.Tasks, Line{Icon: "work", Text: taskTitle(t), Href: "/tasks/" + t.ID, Sub: who + ", " + strings.ToLower(core.TaskStateLabel(t.State))})
	}
	page.NTasks = add(len(tasks.Items), tasks.Next != "", "task", "tasks")
	page.AllTasks = address("/tasks", url.Values{"q": {text}})

	reports, err := services.OwnReports.List(ctx, p, core.OwnReportFilter{Query: text}, core.Page{Limit: core.MaxPageSize})
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	for _, x := range reports.Items[:min(len(reports.Items), searchFirst)] {
		page.Reports = append(page.Reports, flawLink{Icon: cmp.Or(linkIcons[x.Kind], "link"), Tone: "a", Title: core.Visible(x.Title, core.MaxLinkTitle), Href: x.URL, Handling: x.Handling, Sub: linkTargetNames[x.TargetKind] + ": " + core.Visible(x.Target, 80)})
	}
	page.NReports = add(len(reports.Items), reports.Next != "", "report of your team", "reports of your team")
	page.AllReports = address("/own-reports", url.Values{"q": {text}})

	low := strings.ToLower(text)
	for _, g := range settings {
		for _, e := range g.Pages {
			if strings.Contains(strings.ToLower(e.Text), low) && s.mayOpen(p, e.Href) {
				page.Pages = append(page.Pages, Line{Icon: e.Icon, Tone: "a", Text: e.Text, Href: e.Href, Sub: settingFacts[e.Href].usual})
			}
		}
	}
	add(len(page.Pages), false, "page of the settings", "pages of the settings")
	return nil
}

// searchMachines finds machines by a part of the name or the address, and by
// their owner and tag.
func (s *Server) searchMachines(ctx context.Context, r *Request, page *wordSearchPage) error {
	services, p, text := s.opts.Services, r.Principal, page.Text
	var list []core.Machine
	for i, f := range []core.MachineFilter{{Query: text}, {Owner: text}, {Tag: text}} {
		some, err := services.Machines.List(ctx, p, f, core.SortMachineName, core.Ascending, core.Page{Limit: searchRows + 1})
		if err != nil {
			return err
		}
		if i == 0 && len(some.Items) > 0 {
			page.AllHosts = address("/machines", url.Values{"q": {text}})
		}
		for _, m := range some.Items {
			if !slices.ContainsFunc(list, func(x core.Machine) bool { return x.ID == m.ID }) {
				list = append(list, m)
			}
		}
	}
	if len(list) == 0 {
		return nil
	}
	if len(list) > searchRows {
		list, page.MoreHosts = list[:searchRows], true
	}
	var ids []string
	for _, m := range list {
		ids = append(ids, m.ID)
	}
	groups, err := services.Findings.ByMachine(ctx, p, core.FindingFilter{Machines: ids, States: []core.FindingState{core.FindingOpen}}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	for _, m := range list {
		x := wordSearchMachine{Machine: m, Name: marked(m.Name, text, 0), Href: "/machines/" + m.ID, About: core.Visible(cmp.Or(m.OS, "web address"), 60) + ", " + addressOf(m), LastGood: sentence(moment(r.Now, m.LastGoodScanAt)) + " UTC"}
		switch {
		case m.LastGoodScanAt.IsZero():
			x.LastGood, x.Late = "Never checked", true
		case m.LastError != "":
			x.LastGood, x.Late = day(r.Now, m.LastGoodScanAt)+", not checked since", true
		}
		for _, g := range groups.Items {
			if g.Machine.ID == m.ID {
				x.Open = g.Findings - g.Accepted - g.FalseAlarms
				for _, v := range core.ShownVerdicts() { // the most urgent first
					if g.Verdicts[v] > 0 {
						x.Worst = string(v)
						break
					}
				}
			}
		}
		page.Machines = append(page.Machines, x)
	}
	return nil
}

var searchWords = regexp.MustCompile(`[\pL\pN]{3,}`)

// nothingFound says what was searched, and which names are near.
func (s *Server) nothingFound(ctx context.Context, r *Request, page *wordSearchPage) error {
	words := searchWords.FindAllString(page.Text, 5)
	slices.SortFunc(words, func(a, b string) int { return len(b) - len(a) })
	for _, word := range words {
		if strings.EqualFold(word, page.Text) {
			continue
		}
		near, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Query: word}, core.SortMachineName, core.Ascending, core.Page{Limit: 3})
		if err != nil {
			return err
		}
		for _, m := range near.Items {
			page.Close = append(page.Close, Segment{Text: core.Visible(m.Name, 100), Href: "/machines/" + m.ID})
		}
		if len(page.Close) > 0 {
			break
		}
	}
	state, err := s.opts.Services.Dashboard.State(ctx, r.Principal)
	if err != nil {
		return err
	}
	page.Empty = &Empty{Head: "Nothing has " + core.Visible(page.Text, 100) + " in its name.", Text: "Machines, their owners and tags, packages, CVE numbers and titles of flaws, tasks, the reports of your team and the pages of the settings were searched."}
	if state.Machines > 0 {
		page.Empty.Actions = append(page.Empty.Actions, Button{Href: "/machines", Text: plural(state.Machines, "Your machine", "All %s machines")})
	}
	if page.Operator {
		page.Empty.Actions = append(page.Empty.Actions, Button{Href: "/machines/new", Text: "Add a machine"})
	}
	return nil
}
