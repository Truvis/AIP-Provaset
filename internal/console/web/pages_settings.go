package web

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Settings, Detection content and Settings, Due dates.

// ---------- detection content ----------

// contentPage is the data of pages/content.html.
type contentPage struct {
	Status   core.ContentStatus
	Every    string // "every hour"
	Facts    []Pair
	Versions []versionRow
	Keys     []keyRow
	Source   []Pair
	Operator bool
	// Lists are the bundles about attacks that the content has, with the day on
	// which each was read. Empty when the content names none.
	Lists []Pair
	// Problem is what the last attempt said, Try a command that tells whether
	// the server gets out. Both are nil when the last attempt worked.
	Problem, Try *Command
	// TooNew: the source has content for a newer version of Provaset.
	TooNew bool
	MaxAge string
	// Files names the files that are not in use as they were signed, and why.
	Files []contentFile
	// Kinds has a line for each kind of version data, also for one that is missing.
	Kinds []kindRow
	// Tests says where real tests run.
	Tests *testsPart
}

// kindRow is one kind of version data. From is empty for one that the content does not have.
type kindRow struct{ Name, Files, From, Attacked string }

func newKindRow(now time.Time, k model.DataKindState, listed int) kindRow {
	row := kindRow{Name: sentence(k.Words)}
	if k.Files == 0 {
		return row
	}
	row.Files, row.From = count(k.Files, "file", "files")+", "+num(k.Statements)+" statements", day(now, k.Newest)
	if oldest := day(now, k.Oldest); oldest != row.From {
		row.From += ", the oldest file " + oldest
	}
	if listed > 0 {
		row.Attacked = num(k.Attacked) + " of " + num(listed)
	}
	return row
}

// contentFile is a file of the content that this console could not use, or uses in an
// older copy.
type contentFile struct{ What, Why string }

type versionRow struct {
	Version                int64
	Since                  time.Time
	Added, Removed         []string
	AddedMore, RemovedMore int
	AddedN, RemovedN       int
	Changed                int
	Compared               bool
	Did                    string
}

type keyRow struct {
	ID, Signed string
	Print      Fingerprint
}

// interval writes how often something happens.
func interval(d time.Duration) string {
	switch {
	case d <= 0:
		return "only when somebody asks for it"
	case d == time.Hour:
		return "every hour"
	case d == 24*time.Hour:
		return "every day"
	}
	return "every " + lengthOf(d)
}

// maxContentFiles is how many files with a problem the page names.
const maxContentFiles = 40

func (s *Server) contentState(w http.ResponseWriter, r *Request) error {
	return s.contentPage(w, r, http.StatusOK, nil)
}

// contentPage shows the page. form is the one for real tests when it was refused.
func (s *Server) contentPage(w http.ResponseWriter, r *Request, code int, form *Form) error {
	ctx, p, content := r.Context(), r.Principal, s.opts.Services.Content
	status, err := content.Status(ctx, p)
	if err != nil {
		return err
	}
	page := contentPage{Status: status, Every: interval(status.PullInterval), Operator: p.Roles.Has(core.RoleOperator)}
	i := status.Info
	if status.MaxAge > 0 {
		page.MaxAge = lengthOf(status.MaxAge)
	}
	if status.Active {
		until := Pair{Name: "Good until", Text: longDay(i.ExpiresAt)}
		if i.Stale || i.ExpiresAt.Before(r.Now) {
			until.Text, until.Late = longDay(i.ExpiresAt)+", "+ago(r.Now, i.ExpiresAt), true
		}
		skipped := "none skipped"
		if n := len(i.DetectionsSkipped); n > 0 {
			skipped = num(n) + " skipped"
		}
		page.Facts = []Pair{{Name: "Version", Text: strconv.FormatInt(i.ContentVersion, 10)}, {Name: "Made", Text: i.GeneratedAt.UTC().Format("2 January, 15:04") + " UTC", Sub: age(r.Now, i.GeneratedAt) + " ago"},
			until, {Name: "In use since", Text: status.PulledAt.UTC().Format("2 January, 15:04") + " UTC"}, {Name: "Detections", Text: num(i.DetectionsLoaded) + " loaded, " + skipped, Href: "/detections"}}
		if fact, ok := automaticFact(r.Now, i.Added); ok {
			page.Facts = append(page.Facts, fact)
		}
		if v := status.Rows; v != nil {
			page.Facts = append(page.Facts, Pair{Name: "Version data", Text: count(v.Platforms, "platform", "platforms"), Sub: "Batch review by " + core.Visible(cmp.Or(v.ApprovedBy, "nobody"), 60)})
		}
	}
	if status.Active {
		for _, k := range status.Kinds {
			page.Kinds = append(page.Kinds, newKindRow(r.Now, k, status.Listed))
		}
		page.Facts = append(page.Facts, Pair{Name: "Read by a person", Text: num(status.Reviewed) + " of " + num(i.DetectionsLoaded)})
	}
	for _, b := range i.Bundles {
		if b.Kind != model.BundleSignals && b.Kind != model.BundleIntel && b.Kind != model.BundleAttacks {
			continue
		}
		x := Pair{Name: attackListName(b.Feed), Text: longDay(b.FeedTime)}
		switch b.Status {
		case model.BundleMissing:
			x.Text, x.Sub, x.Late = "Cannot be used", core.Visible(b.Reason, 200), true
		case model.BundleLastGood:
			x.Sub, x.Late = "An older copy, because the newer one is bad", true
		}
		// What a technique is and which one goes with a flaw does not get old: these stand among all sources.
		// The list of CISA comes in two files, for scanners of version 1 too.
		if f := model.AttackFeed(b.Feed); x.Late || f != model.FeedATTACK && f != model.FeedMapping && f != model.FeedNotes && !slices.Contains(page.Lists, x) {
			page.Lists = append(page.Lists, x)
		}
	}
	for _, f := range status.Feeds {
		for _, text := range f.Problems {
			what, why, _ := strings.Cut(text, " ")
			page.Files = append(page.Files, contentFile{strings.TrimSuffix(what, ":"), core.Visible(sentence(why), 500)})
		}
	}
	for _, d := range i.DetectionsSkipped {
		page.Files = append(page.Files, contentFile{core.Visible(d.ID, 60), core.Visible("Was skipped: "+d.Reason, 500)})
	}
	if rest := len(page.Files) - maxContentFiles; rest > 0 {
		page.Files = append(page.Files[:maxContentFiles], contentFile{"And " + num(rest) + " more", "The log of the console names them."})
	}
	versions, err := content.Versions(ctx, p, core.Page{Limit: 10})
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	for _, v := range versions.Items {
		page.Versions = append(page.Versions, newVersionRow(v))
	}
	for _, k := range status.Keys {
		page.Keys = append(page.Keys, keyRow{core.Visible(k.ID, 100), signedWith(k.ID, versions.Items, i), fingerprintBlocks(k.Fingerprint)})
	}
	source := cmp.Or(status.Source, i.Source)
	page.Source = []Pair{{Name: "Fetched", Text: sentence(page.Every)}}
	if !status.NextPullAt.IsZero() {
		page.Source[0].Text += ", next at " + status.NextPullAt.UTC().Format("15:04") + " UTC"
	}
	if page.MaxAge != "" {
		page.Source = append(page.Source, Pair{Name: "Refused", Text: "When it is older than " + page.MaxAge + ", then no scan starts"})
	} else {
		page.Source = append(page.Source, Pair{Name: "Refused", Text: "Never for its age. Scans go on in strict mode"})
	}
	page.Source = append([]Pair{{Name: "Address", Text: core.Visible(source, 300), Mono: true}}, append(page.Source, Pair{Name: "Set in", Text: "The configuration file, under content"})...)
	page.Status.Source = source
	if status.LastError != "" {
		c := newCommand(core.Visible(status.LastError, 2000))
		page.Problem, page.TooNew = &c, strings.HasPrefix(status.LastError, core.ContentTooNew)
		if link, ok := core.SafeLink(strings.TrimSuffix(source, "/") + "/index.json"); ok && !strings.ContainsAny(link, "'\"`$\\;|&<>()") {
			c := newCommand("curl -I " + link)
			page.Try = &c
		}
	}
	if page.Tests, err = s.testsPart(r, form); err != nil {
		return err
	}
	return s.Render(w, r, code, "content", "Detection content", page)
}

// attackListName is the name of a list about attacks for people.
func attackListName(feed string) string {
	return cmp.Or(feedNames[model.AttackFeed(feed)], core.Visible(feed, 60))
}

func newVersionRow(v core.ContentVersion) versionRow {
	x := versionRow{Version: v.Version, Since: v.ActivatedAt, AddedN: v.AddedN, RemovedN: v.RemovedN, Changed: v.ChangedN, Compared: v.Compared}
	const most = 5
	names := func(list []string, n int) ([]string, int) {
		short := list[:min(len(list), most)]
		return short, max(n, len(list)) - len(short)
	}
	x.Added, x.AddedMore = names(v.Added, v.AddedN)
	x.Removed, x.RemovedMore = names(v.Removed, v.RemovedN)
	var did []string
	if v.Opened > 0 {
		did = append(did, count(v.Opened, "finding was", "findings were")+" new, on machines that had been checked before")
	}
	if v.Retired > 0 {
		did = append(did, count(v.Retired, "finding was", "findings were")+" retired, not closed")
	}
	if x.Did = strings.Join(did, ". "); x.Did == "" {
		x.Did = "No new finding"
	}
	return x
}

// signedWith says which versions a key has signed, as far as the console
// knows them.
func signedWith(key string, versions []core.ContentVersion, now model.ContentInfo) string {
	low, high := int64(0), int64(0)
	add := func(id string, v int64) {
		if id != key || v == 0 {
			return
		}
		if low == 0 || v < low {
			low = v
		}
		high = max(high, v)
	}
	add(now.KeyID, now.ContentVersion)
	for _, v := range versions {
		add(v.KeyID, v.Version)
	}
	switch {
	case high == 0:
		return ""
	case low == high:
		return fmt.Sprintf("Version %d", high)
	}
	return fmt.Sprintf("Versions %d to %d", low, high)
}

func (s *Server) contentPull(w http.ResponseWriter, r *Request) error {
	before, err := s.opts.Services.Content.Status(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	after, err := s.opts.Services.Content.Pull(r.Context(), r.Principal)
	f := Flash{Lead: fmt.Sprintf("Version %d is in use.", after.Info.ContentVersion), Text: "The signature is right. The next scan uses it."}
	switch e := core.AsError(err); {
	case e != nil && (e.Code == core.CodeInternal || e.Code == core.CodeForbidden || e.Code == core.CodeNotImplemented):
		return err
	case e != nil: // the reason stands on the page
		f = Flash{Lead: "The content could not be fetched.", Text: e.Message + " What was in use stays in use.", Stop: true}
	case after.Info.ContentVersion == before.Info.ContentVersion && before.Active:
		f = Flash{Lead: fmt.Sprintf("Version %d is still the newest.", after.Info.ContentVersion), Text: "Nothing has changed."}
	}
	return s.Done(w, r, "/settings/content", f)
}

// ---------- due dates ----------

// duePage is the data of pages/due-dates.html.
type duePage struct {
	Form *Form
	Rows []dueRow
	// Off is true when no due dates are in force, Next the number that a new
	// version gets.
	Off     bool
	Next    int64
	Then    *core.TargetPreview // what switching them on would do
	Preview *duePreview
	History []policyRow
	// Other are rules of the policy in force that this form cannot show.
	Other []string
	// Late is how many exposed findings are past their date now, "" when nobody
	// counted.
	Late string
}

// dueRow is one priority in the matrix, dueCell one kind of machine.
type dueRow struct {
	Name  string
	Cells []dueCell
}

type dueCell struct {
	ID, Short, Label, Value, Else, Error string
}

// duePreview is what the numbers in the form would change.
type duePreview struct {
	core.TargetPreview
	Lead, Text string
	Rows       []dueChange
}

type dueChange struct {
	Host      Host
	Package   string
	Detection string
	Owner     string
	Now, Then Due
}

type policyRow struct {
	Version   int64
	Force, By string
	Days      []policyDays
}

type policyDays struct{ Name, Text, Sub string }

// dueRules are the rows of the matrix, dueMachines its columns. The name of a
// rule stands beside every date that follows from it.
var dueRules = []struct {
	id, name string
	level    model.Level // "" is known exploited
}{{"kev", "Used in attacks", ""}, {"critical", "Critical", model.LevelCritical}, {"high", "High", model.LevelHigh}, {"medium", "Medium", model.LevelMedium}, {"low", "Low", model.LevelLow}}

var dueMachines = []struct{ id, short, label, suffix string }{
	{"all", "Every machine", "every machine", ""}, {"imp", "Important machines", "important machines", ", important machine"}, {"net", "On the internet", "reachable from the internet", ", reachable from the internet"}}

// dueRule is one field of the matrix as a rule. It holds for exposed findings
// alone, also for those that are exposed by version.
func dueRule(row, column int, days int) core.TargetRule {
	x := core.TargetRule{Name: dueRules[row].name + dueMachines[column].suffix, Days: days, Verdicts: []model.Verdict{model.VerdictExposed}}
	if l := dueRules[row].level; l == "" {
		x.KnownExploited = true
	} else {
		x.Priorities = []model.Level{l}
	}
	switch column {
	case 1:
		x.Importance = []core.Importance{core.ImportanceHigh}
	case 2:
		x.Reachable = []core.Reach{core.ReachYes}
	}
	return x
}

// sameRule compares what two rules select.
func sameRule(a, b core.TargetRule) bool {
	return a.KnownExploited == b.KnownExploited && slices.Equal(a.Priorities, b.Priorities) && slices.Equal(a.Verdicts, b.Verdicts) && slices.Equal(a.Importance, b.Importance) && slices.Equal(a.Reachable, b.Reachable)
}

func dueID(row, column int) string { return dueRules[row].id + "-" + dueMachines[column].id }

// dueValues puts rules into the fields of the matrix. other are those that fit
// into none.
func dueValues(rules []core.TargetRule) (values url.Values, other []string) {
	values = url.Values{}
	for _, x := range rules {
		found := false
		for row := range dueRules {
			for column := range dueMachines {
				if id := dueID(row, column); !found && values.Get(id) == "" && sameRule(x, dueRule(row, column, 0)) {
					values.Set(id, strconv.Itoa(x.Days))
					found = true
				}
			}
		}
		if !found {
			other = append(other, core.Visible(x.Name, 60)+" ("+count(x.Days, "day", "days")+")")
		}
	}
	return values, other
}

// dueForm reads the matrix. A field that is no number is a problem of that
// field, and so is what the service finds wrong with a rule.
func dueForm(form *Form) ([]core.TargetRule, error) {
	var rules []core.TargetRule
	var problems core.Problems
	for row, x := range dueRules {
		for column, m := range dueMachines {
			id := dueID(row, column)
			text := form.Get(id)
			if text == "" {
				form.Name(id, id, x.name+", "+m.label)
				continue
			}
			days, err := strconv.Atoi(text)
			if err != nil || days < 1 || days > core.MaxTargetDays {
				form.Name(id, id, x.name+", "+m.label)
				problems.Addf(id, "Give a whole number from 1 to %s.", num(core.MaxTargetDays))
				continue
			}
			form.Name(id, fmt.Sprintf("rules.%d.days", len(rules)), x.name+", "+m.label)
			rules = append(rules, dueRule(row, column, days))
		}
	}
	return rules, problems.Err()
}

func dueRows(form *Form) []dueRow {
	var out []dueRow
	for row, x := range dueRules {
		r := dueRow{Name: x.name}
		for column, m := range dueMachines {
			c := dueCell{ID: dueID(row, column), Short: m.short, Label: m.label, Value: form.Get(dueID(row, column)), Error: form.Error(dueID(row, column))}
			if column > 0 {
				c.Else = form.Get(dueID(row, 0))
			}
			r.Cells = append(r.Cells, c)
		}
		out = append(out, r)
	}
	return out
}

func (s *Server) dueDates(w http.ResponseWriter, r *Request) error {
	return s.duePage(w, r, http.StatusOK, nil, nil)
}

// duePage shows the matrix. form is nil for the values in force, preview what
// the values of the form would change.
func (s *Server) duePage(w http.ResponseWriter, r *Request, status int, form *Form, preview *core.TargetPreview) error {
	ctx, p, targets := r.Context(), r.Principal, s.opts.Services.Targets
	current, err := targets.Current(ctx, p)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	page := duePage{Off: err != nil || current.Off, Next: current.Version + 1}
	rules := current.Rules
	if len(rules) == 0 { // never set, or switched off by an older version
		rules = nil
		for _, x := range core.SuggestedTargets() {
			x.Verdicts = []model.Verdict{model.VerdictExposed}
			rules = append(rules, x)
		}
	}
	values, other := dueValues(rules)
	if page.Other = other; form == nil {
		form = NewForm(values)
	}
	form.Stored(versionOf(current), dueShared)
	if page.Form, page.Rows = form, dueRows(form); page.Off && preview == nil && !form.Refused {
		x, err := targets.Preview(ctx, p, rules, false)
		if err != nil {
			return err
		}
		page.Then = &x
	}
	if preview != nil {
		page.Preview = newDuePreview(r.Now, *preview)
	} else if !page.Off {
		n, err := s.opts.Services.Findings.Total(ctx, p, core.FindingFilter{States: openStates()[:1], Verdicts: []model.Verdict{model.VerdictExposed, core.ExposedByVersion}, Overdue: true})
		if err != nil {
			return err
		}
		page.Late = num(n.N)
		if n.More {
			page.Late = "More than " + page.Late
		}
		page.Late += map[bool]string{true: " is", false: " are"}[n.N == 1 && !n.More] + " late today."
	}
	history, err := targets.History(ctx, p, core.Page{Limit: 20})
	if err != nil {
		return err
	}
	page.History = policyRows(r.Now, history.Items, history.Next == "")
	return s.Render(w, r, status, "due-dates", titleOf(form, "Due dates"), page)
}

func newDuePreview(now time.Time, x core.TargetPreview) *duePreview {
	out := &duePreview{TargetPreview: x}
	var parts []string
	for _, c := range []struct {
		n    int
		text string
	}{{x.Earlier, "get an earlier date"}, {x.Later, "get a later one"}, {x.Added, "get a date for the first time"}, {x.Removed, "lose their date"}} {
		if c.n > 0 {
			parts = append(parts, count(c.n, "finding", "findings")+" would "+c.text)
		}
	}
	if out.Lead = "These numbers change no date"; len(parts) > 0 {
		out.Lead = strings.Join(parts, ", ")
	}
	out.Text = "Late today: " + num(x.OverdueNow) + ". With these rules: " + num(x.OverdueThen) + ". Dates that people set by hand stay."
	for _, e := range x.Examples {
		f := e.Finding
		c := dueChange{Host: newHost(f.Machine.Name, "/findings/"+f.ID), Package: core.Visible(cmp.Or(f.Package, f.Title), 80), Detection: core.Visible(f.DetectionID, 60), Owner: f.Owner, Now: dueAt(now, f.DueAt, true), Then: dueAt(now, e.DueAt, true)}
		c.Now.Empty, c.Then.Empty = "None", "None"
		out.Rows = append(out.Rows, c)
	}
	return out
}

// policyRows lists the versions, the newest first. whole is true when the
// first version is among them.
func policyRows(now time.Time, list []core.TargetPolicy, whole bool) []policyRow {
	var out []policyRow
	for i, p := range list {
		x := policyRow{Version: p.Version, By: core.Visible(p.SetBy.Public(), 100), Force: "Since " + longDay(p.ValidFrom)}
		if i > 0 {
			x.Force = longDay(p.ValidFrom) + " to " + longDay(list[i-1].ValidFrom)
		}
		if p.Off {
			x.Force += ", switched off"
		}
		values, _ := dueValues(p.Rules)
		for row, r := range dueRules {
			d := policyDays{Name: r.name}
			if v := values.Get(dueID(row, 0)); v != "" && !p.Off {
				d.Text = v
				var more []string
				for column := 1; column < len(dueMachines); column++ {
					if v := values.Get(dueID(row, column)); v != "" {
						more = append(more, strings.ToLower(dueMachines[column].short)+" "+v)
					}
				}
				d.Sub = strings.Join(more, ", ")
			}
			x.Days = append(x.Days, d)
		}
		out = append(out, x)
	}
	if n := len(list); n > 0 && whole {
		x := policyRow{Force: "Until " + longDay(list[n-1].ValidFrom)}
		for _, r := range dueRules {
			x.Days = append(x.Days, policyDays{Name: r.name})
		}
		out = append(out, x)
	}
	return out
}

func versionOf(p core.TargetPolicy) url.Values {
	return url.Values{"version": {strconv.FormatInt(p.Version, 10)}}
}

var dueShared = []Shared{{Key: "version", Words: "the days", Only: true}}

func (s *Server) dueDatesSet(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, targets := r.Context(), r.Principal, s.opts.Services.Targets
	if form.Is("do", "off") {
		current, err := targets.Current(ctx, p)
		if err != nil {
			return err
		}
		if _, _, err := targets.Set(ctx, p, current.Rules, true); err != nil {
			return err
		}
		return s.Done(w, r, "/settings/due-dates", Flash{Lead: "The due dates are switched off.", Text: "Findings have no due date now, so none can be late. The versions stay."})
	}
	form.Lead = "Nothing was saved."
	current, err := targets.Current(ctx, p)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return err
	}
	if !form.Rebase(versionOf(current), dueShared) {
		return s.duePage(w, r, http.StatusConflict, form, nil)
	}
	rules, err := dueForm(form)
	if err == nil && form.Is("do", "preview") {
		var x core.TargetPreview
		if x, err = targets.Preview(ctx, p, rules, false); err == nil {
			return s.duePage(w, r, http.StatusOK, form, &x)
		}
	}
	if err == nil {
		var made core.TargetPolicy
		var n int
		if made, n, err = targets.Set(ctx, p, rules, false); err == nil {
			return s.Done(w, r, "/settings/due-dates", Flash{Lead: "Version " + strconv.FormatInt(made.Version, 10) + " is in force.", Text: count(n, "finding has", "findings have") + " another due date now."})
		}
	}
	if form.Refuse(err) {
		return s.duePage(w, r, statusOf(err), form, nil)
	}
	return err
}

// automaticFact is the line about the part of the content that may only add. ok is false
// when the console trusts no key for it.
func automaticFact(now time.Time, a *model.AddedInfo) (p Pair, ok bool) {
	if a == nil {
		return p, false
	}
	p = Pair{Name: "Automatic detections", Text: num(a.DetectionsLoaded) + ", made " + sinceDay(now, a.GeneratedAt), Href: "/detections"}
	if a.Status == model.BundleMissing {
		p = Pair{Name: "Automatic detections", Text: "None"}
	}
	if a.Status != model.BundleCurrent {
		p.Late, p.Sub = true, core.Visible(sentence(a.Reason), 300)
	}
	return p, true
}
