package web

import (
	"cmp"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What the pages of before design A still call, from pages that are gone: the findings, the
// fixes, the start page, the tasks and the time line. Whoever builds the last page that calls
// one of these takes it out.

const (
	maxSearch = 200
	byNothing = "none"
)

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return strings.ReplaceAll(many, "%s", num(n))
}

// choose makes a field of the filter form. set are the values that are set
// now. When the field can show them it shows them; when it cannot, a hidden
// field keeps them and the field says so.
func choose(form *FilterForm, id, name, label, anything string, options []Option, set []string) Field {
	f := Field{ID: id, Name: name, Label: label, Type: "select", Options: []Option{{Value: "", Text: anything, Selected: len(set) == 0}}}
	found := false
	for _, o := range options {
		o.Selected = len(set) == 1 && set[0] == o.Value
		found = found || o.Selected
		f.Options = append(f.Options, o)
	}
	if len(set) > 0 && !found {
		f.Options = append([]Option{{Value: several, Text: "As set below", Selected: true}}, f.Options[1:]...)
		f.Options[0].Selected = true
		for _, v := range set {
			form.Keep = append(form.Keep, Hidden{"keep", name + "=" + v})
		}
	}
	return f
}

// sinceDay is "22 December", with the year when it is another one.
func sinceDay(now, t time.Time) string {
	if t.UTC().Year() == now.UTC().Year() {
		return t.UTC().Format("2 January")
	}
	return longDay(t)
}

type sideItem struct {
	Icon, Text, Href string
	N                int
	On, Attend       bool
}

// countWord writes a number up to twelve as a word, for the beginning of a
// sentence (design/README.md section 6).
func countWord(n int) string {
	words := []string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"}
	if n >= 0 && n < len(words) {
		return words[n]
	}
	return num(n)
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// sideGroup is a group of filters beside the list, each with its number.
type sideGroup struct {
	Head  string
	Items []sideItem
}

// openStates are what counts as open: with an exception a finding is still
// there.
func openStates() []core.FindingState {
	return []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}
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

// flawHref is the page of a flaw: who has it, and for whom nobody knows. An entry
// of a feed without a number of the CVE list has the page of the data alone.
func flawHref(id string) string {
	if !core.IsCVE(id) {
		return "/detections/" + url.PathEscape(id)
	}
	return "/cve/" + url.PathEscape(id)
}

// listStates are the states of what a machine still has: what is open, and what
// is open with an accepted risk. The list of findings has the open ones alone,
// as every number of the start page does, and the exceptions their own page.
func listStates() []core.FindingState {
	return []core.FindingState{core.FindingOpen, core.FindingAccepted}
}

// findingShortForms turn the choices of the filter form into names of the
// filter.
var findingShortForms = map[string]func(q url.Values, v string){
	"is.owner": func(q url.Values, v string) {
		if v == "none" {
			q.Add("owner", "")
		} else if name, ok := strings.CutPrefix(v, "="); ok {
			q.Add("owner", name)
		}
	},
	"is.state": func(q url.Values, v string) {
		if v == "excepted" {
			for _, x := range []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm} {
				q.Add("state", string(x))
			}
			return
		}
		q.Set("state", v)
	},
	"is.due": func(q url.Values, v string) {
		switch v {
		case "late":
			q.Set("overdue", "true")
		case "none":
			q.Set("no_due", "true")
		default:
			q.Set("due_within", v)
		}
	},
	"is.since": func(q url.Values, v string) {
		if n, ok := strings.CutPrefix(v, "before-"); ok {
			q.Set("opened_before", n)
		} else {
			q.Set("opened_within", v)
		}
	},
	"is.reviewed": func(q url.Values, v string) {
		switch v {
		case "yes":
			q.Set("reviewed", "true")
		case "no":
			q.Set("reviewed", "false")
			q.Set("origin", string(core.OriginDetection))
		case "feed":
			q.Set("origin", string(core.OriginFeed))
		}
	},
	// A field whose filter has more than one value, or one that the form does
	// not offer, keeps what is set.
	"keep": func(q url.Values, v string) {
		if name, value, ok := strings.Cut(v, "="); ok {
			q.Add(name, value)
		}
	},
}

// findingCell is one cell of a row: its name decides what stands in it.
type findingCell struct {
	Name, Label string
	Low         bool
}

// word is a number at the begin of a sentence or in a heading: a word up to
// twelve.
func word(n int) string {
	if n >= 0 && n < len(numberWords) {
		return numberWords[n]
	}
	return num(n)
}

// someOf names the first of a list: "a, b and 3 more".
func someOf(names []string, n int) string {
	if len(names) <= n || len(names) == n+1 && n > 1 {
		return enumerate(names)
	}
	return strings.Join(names[:n], ", ") + " and " + num(len(names)-n) + " more"
}

// activityLine is one event. When stands before it, a time or a date with it.
type activityLine struct {
	At                    time.Time
	When, Icon, Tone      string
	Text, Sub, Href, Mark string
	Chips                 []Chip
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

// keepView is what a query says about the view and not about the filter.
func keepView(u url.Values) url.Values {
	out := url.Values{}
	for _, name := range []string{"group", "then", "columns", "sort", "order"} {
		if v := u[name]; len(v) > 0 {
			out[name] = v
		}
	}
	return out
}

// boxes are the choices of a list of boxes, one for each option.
func boxes(form *Form, name string, options []Option) []Choice {
	var out []Choice
	for _, o := range options {
		c := form.Choice(name, o.Value, o.Text, "", false)
		c.Many = true
		out = append(out, c)
	}
	return out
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

func tagFilter(form *FilterForm, tags []core.TagCount, set []string) Field {
	var options []Option
	for _, t := range tags {
		options = append(options, Option{Value: t.Tag, Text: core.Visible(t.Tag, 60)})
	}
	return choose(form, "tag", "tag", "Tag", "Any", options, set)
}

// sortForWork orders the rows of a group: known exploited, then by verdict,
// then by the target date, then by name.
func sortForWork(list []core.Finding) {
	order := core.ShownVerdicts()
	excepted := func(f core.Finding) int {
		if f.Status == core.FindingOpen {
			return 0
		}
		return 1
	}
	due := func(f core.Finding) int64 {
		if f.DueAt.IsZero() {
			return 1 << 60
		}
		return f.DueAt.Unix()
	}
	known := func(f core.Finding) int {
		if f.KEV {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(list, func(a, b core.Finding) int {
		return cmp.Or(known(a)-known(b), slices.Index(order, a.Shown())-slices.Index(order, b.Shown()), excepted(a)-excepted(b), cmp.Compare(due(a), due(b)), cmp.Compare(a.Machine.Name, b.Machine.Name), cmp.Compare(a.DetectionID, b.DetectionID))
	})
}

func queryOf(s string) url.Values { q, _ := url.ParseQuery(s); return q }

func ownerFilter(form *FilterForm, owners []string, f core.FindingFilter) Field {
	var options []Option
	for _, o := range owners {
		options = append(options, Option{Value: "=" + o, Text: core.Visible(o, 60)})
	}
	options = append(options, Option{Value: "none", Text: "No owner"})
	var set []string
	for _, o := range f.Owners {
		set = append(set, "="+o)
	}
	if f.NoOwner {
		set = append(set, "none")
	}
	return choose(form, "owner", "is.owner", "Owner", "Anyone", options, set)
}

// orderOf reads the direction of a list. A mistyped one is an error, as every
// other part of a query.
func orderOf(q url.Values) (core.Order, error) {
	switch q.Get("order") {
	case "", "asc":
		return core.Ascending, nil
	case "desc":
		return core.Descending, nil
	}
	return core.Ascending, core.Invalidf("order", "The order is asc or desc.")
}

// ofUpdates narrows a filter to findings that an update ends.
func ofUpdates(f core.FindingFilter) core.FindingFilter {
	f.FixKinds = []core.FixKind{core.FixUpdate}
	return f
}

// leads reports whether an address that a service gave leads to a page that is
// built and that the role may open. The pattern of a route has its ids in
// braces.
func (s *Server) leads(p core.Principal, path string) bool {
	parts := strings.Split(path, "/")
	return slices.ContainsFunc(s.routes, func(r Route) bool {
		if r.Method != get || r.Handler == nil || !(r.Access.kind == accessSignedIn || p.Roles.HasAny(r.Access.roles...)) {
			return false
		}
		names := strings.Split(r.Pattern, "/")
		if len(names) != len(parts) {
			return false
		}
		for i, n := range names {
			if n != parts[i] && !(strings.HasPrefix(n, "{") && n != "{$}" && parts[i] != "") {
				return false
			}
		}
		return true
	})
}

// activityLineOf writes an event with its icon and its numbers.
func (s *Server) activityLineOf(p core.Principal, e core.ActivityEntry, when string) activityLine {
	out := activityLine{At: e.At, When: when, Icon: activityKinds[e.Kind][1], Text: withoutDomain(e.Title), Sub: e.Detail, Href: e.Path}
	if id, ok := strings.CutPrefix(e.Path, "/cve/"); ok && !s.mayOpen(p, "/cve/{id}") {
		if name, err := url.PathUnescape(id); err == nil {
			out.Href = "/findings?" + url.Values{"detection": {name}}.Encode()
		}
	}
	if out.Href != "" && !s.opens(p, out.Href) {
		out.Href = ""
	}
	chip := func(n int, one, many, icon, kind string) {
		if n > 0 {
			out.Chips = append(out.Chips, Chip{Text: plural(n, one, many), Icon: icon, Kind: kind})
		}
	}
	what, _, _ := strings.Cut(e.ID, "/")
	switch e.Kind {
	case core.ActivityScan:
		chip(e.Exposed, "1 exposed", "%s exposed", "v-exposed", "used")
		chip(e.Closed, "1 closed", "%s closed", "check", "done")
		chip(e.NotChecked, "1 not checked", "%s not checked", "no-read", "late")
		if e.Problem && e.NotChecked == 0 { // failed, cancelled or interrupted
			out.Tone = "u"
		}
	case core.ActivityFinding:
		switch {
		case e.Exposed > 0:
			out.Icon, out.Tone = "v-exposed", "x"
			chip(e.Exposed, "1 exposed", "%s exposed", "v-exposed", "used")
		case e.Problem:
			out.Icon, out.Tone = "alert", "u"
		default:
			out.Icon, out.Tone = "v-resolved", "d"
		}
	case core.ActivityAccess:
		if e.Problem {
			out.Icon, out.Tone = "no-read", "u"
		}
	case core.ActivityPerson:
		switch what {
		case "comment":
			out.Icon, out.Tone = "comment", "a"
		case "task":
			out.Icon = "work"
		case "request":
			out.Icon = "question"
		}
		if e.Problem {
			out.Icon, out.Tone = "alert", "u"
		}
	case core.ActivityAttackers:
		if e.Problem {
			out.Tone = "x"
		}
	case core.ActivityContent:
		chip(e.N, "1 detection new", "%s detections new", "", "")
	case core.ActivityDiscovery:
		chip(e.N, "1 new to the list", "%s new to the list", "", "")
	case core.ActivityReport, core.ActivitySignIn:
		if e.Problem {
			out.Icon, out.Tone = "alert", "u"
		}
	}
	return out
}

// ownerName gives machines without an owner to a team or to an owner by name.
func (s *Server) ownerName(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	sel := core.MachineSelection{IDs: form.Values["machine"]}
	if len(sel.IDs) == 0 {
		q, err := url.ParseQuery(form.Get("query"))
		if err != nil {
			return core.Invalidf("query", "The filter cannot be read.")
		}
		f, err := core.ParseMachineFilter(q)
		if err != nil {
			return err
		}
		f.NoOwner, f.Owner = true, ""
		sel.Filter = &f
	}
	back := SafeNext(cmp.Or(form.Get("next"), "/for-me"))
	named, err := s.opts.Services.Requests.NameOwner(r.Context(), r.Principal, sel, form.Get("owner"))
	if e := core.AsError(err); e != nil && (e.Code == core.CodeInvalid || e.Code == core.CodeConflict) {
		return s.Done(w, r, back, Flash{Stop: true, Lead: "No owner was named.", Text: e.Message})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, back, Flash{Lead: sentence(count(named.Machines, "machine", "machines")) + plural(named.Machines, " belongs to ", " belong to ") + core.Visible(named.Owner, 100) + " now.", Text: "Their findings follow, but for those that somebody has given to another owner."})
}

// several is the value of a choice that keeps what is set.
const several = ""

var numberWords = []string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"}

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

// calledIn is a machine in a sentence: the part of its name before the first dot.
// An address has no such part and stays as it is.
func calledIn(name string) string {
	if strings.Trim(name, "0123456789.") == "" || strings.Contains(name, ":") {
		return core.Visible(name, 60)
	}
	return shortName(name)
}

var activityKinds = map[core.ActivityKind][2]string{
	core.ActivityScan: {"Scans", "scans"}, core.ActivityFinding: {"Findings", "findings"}, core.ActivityAccess: {"Access and host keys", "key"}, core.ActivityPerson: {"People", "user"},
	core.ActivityAttackers: {"Attackers", "flag"}, core.ActivityContent: {"Content", "detections"}, core.ActivityReport: {"Reports", "reports"}, core.ActivityDiscovery: {"Discovery", "search"}, core.ActivitySignIn: {"Sign-ins", "lock"},
}

// opens reports whether somebody may open the page at a path with its values in
// it: "/scans/abc". An event can lead to a page that only another role has.
func (s *Server) opens(p core.Principal, to string) bool {
	path, _, _ := strings.Cut(to, "?")
	parts := strings.Split(path, "/")
	return slices.ContainsFunc(s.routes, func(r Route) bool {
		if r.Method != get || r.Handler == nil {
			return false
		}
		want := strings.Split(r.Pattern, "/")
		if len(want) != len(parts) {
			return false
		}
		for i, x := range want {
			if x != parts[i] && !strings.HasPrefix(x, "{") {
				return false
			}
		}
		return r.Access.kind == accessSignedIn || p.Roles.HasAny(r.Access.roles...)
	})
}

var cveNumber = regexp.MustCompile(`(?i)^\s*(CVE-\d{4}-\d{4,19})\s*$`)

// keepsSelection is the most ids that the way back carries in its address.
const keepsSelection = 40

// machineGroups is how many updates the list of a machine shows. The rest is a
// click away: a machine can have hundreds of findings. A test makes it smaller.
var machineGroups = 10

// trendDays is the period of the line that the API gives without another one.
const trendDays = 30

// apiActivityGroups is the time line in groups for programs.
func (s *Server) apiActivityGroups(r *Request) (any, error) {
	q := r.URL.Query()
	f, err := core.ParseActivityFilter(q, "group", "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Activity.Groups(r.Context(), r.Principal, f, cmp.Or(core.ActivityGrouping(q.Get("group")), core.ActivityByMachine), r.Page())
}

// keepRest carries along what the form does not offer.
func (form *FilterForm) keepRest(u url.Values, offered ...string) {
	for _, name := range sortedKeys(u) {
		if !contains(offered, name) {
			for _, v := range u[name] {
				form.Keep = append(form.Keep, Hidden{name, v})
			}
		}
	}
}

// sentenceEnd puts a full stop behind what a person has written.
func sentenceEnd(s string) string {
	if s = strings.TrimSpace(s); s == "" || strings.ContainsAny(s[len(s)-1:], ".!?") {
		return s
	}
	return s + "."
}
