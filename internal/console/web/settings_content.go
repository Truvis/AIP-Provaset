package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Settings, Detection content: which version is loaded, from where, what is in it, who has
// approved it, and the links to own reports.
//
// Content of a new kind gets its line in contentRows, and its checks a word in checkLooks.
// Until there is any, neither says a word about it.

// contentPage is the data of settings-content.html.
type contentPage struct {
	Operator, Active bool
	// State is "Up to date", or why it is not: Good says which. StateHref leads to the reason.
	Version, Made, State, StateHref string
	Good, Loading                   bool
	Rows                            []contentRow
	// Problem is what the last attempt said, Try a command that tells whether the server gets
	// out.
	Problem *Result
	Said    *Command
	Try     *Command
	// Reports is the switch for the links to threat reports, Seen the state that the page
	// shows.
	Reports, Admin bool
	Seen           string
	HasReports     bool
	Kinds          []kindRow
	Sources        []sourceRow
	// Missing says why nobody knows what attackers use.
	Missing    string
	Links      []linkRow
	LinksTotal int
	Versions   []versionRow
	// Files names the files that are not in use as they were signed, and why. Bad is how many
	// there are.
	Files []contentFile
	Bad   int
	Keys  []Pair
	// Tests are the rules that say where real tests run (settings_tests.go).
	Tests []testRuleRow
	Asks  string
}

// contentRow is one line of the card.
type contentRow struct {
	Name, Sub, Value, Href string
	Bad                    bool
}

// kindRow is one kind of version data. Holds is empty for one that the content does not have:
// nothing of it is compared anywhere.
type kindRow struct{ Name, Holds, From string }

// sourceRow is a publisher whose data is in the content.
type sourceRow struct {
	Name, Href, Gives, Read, Note string
	Bad                           bool
}

// contentFile is a file of the content that this console could not use, or uses in an older
// copy.
type contentFile struct{ What, Why string }

type versionRow struct {
	Version     int64
	Since, Did  string
	New, Change string
}

func newKindRow(now time.Time, k model.DataKindState) kindRow {
	row := kindRow{Name: sentence(k.Words)}
	if k.Files == 0 {
		return row
	}
	row.Holds, row.From = num(k.Statements)+" statements in "+count(k.Files, "file", "files"), dueDay(now, k.Newest)
	return row
}

// maxContentFiles is how many files with a problem the page names.
const maxContentFiles = 40

func (s *Server) contentState(w http.ResponseWriter, r *Request) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	status, err := services.Content.Status(ctx, p)
	if err != nil {
		return err
	}
	attacks, err := services.Attacks.Overview(ctx, p)
	if err != nil {
		return err
	}
	now, i, bad := r.Now, status.Info, status.BadFiles()
	page := contentPage{Operator: p.Roles.Has(core.RoleOperator), Admin: p.Roles.Has(core.RoleAdmin), Active: status.Active, Version: "No content yet", State: "Missing", Reports: attacks.Settings.ThreatReports,
		Seen: NewForm(nil).Stored(attackValues(attacks.Settings), attackShared).Seen()}
	if status.Active {
		page.Version, page.Made = "Version "+strconv.FormatInt(i.ContentVersion, 10), "Published "+momentIn(now, i.GeneratedAt)
		switch {
		case status.Refused:
			page.State = "Too old, no scan starts"
		case i.Stale || i.ExpiresAt.Before(now):
			page.State = sentence(age(now, i.GeneratedAt)) + " old"
		case status.LastError != "":
			page.State = "Not updated"
		case bad > 0:
			page.State, page.StateHref = badFiles(bad), "#files"
		case status.Helper != nil && !slices.ContainsFunc(status.Kinds, func(k model.DataKindState) bool { return k.Files > 0 }):
			page.State = "No version data yet" // compose.yaml fetches it, and the first line says how far that is
			if status.Helper.State == core.HelperOff {
				page.State = "No version data"
			}
		default:
			page.State, page.Good = "Up to date", true
		}
		if err := s.contentRows(ctx, r, status, &page); err != nil {
			return err
		}
		for _, k := range status.Kinds {
			page.Kinds = append(page.Kinds, newKindRow(now, k))
		}
	}
	if status.Loading && !status.Active {
		page.Version, page.State, page.Loading = "Loading the stored content", "", true
		if i.ContentVersion > 0 {
			page.Version = "Loading version " + strconv.FormatInt(i.ContentVersion, 10)
		}
	}
	source := cmp.Or(status.Source, i.Source)
	from := core.Visible(source, 300)
	if _, url := core.SafeLink(source); !url && !page.Operator { // where things lie on the server is for who works on it
		from = "A folder of this server"
	}
	if status.Helper == nil {
		page.Rows = slices.Insert(page.Rows, 0, contentRow{Name: "From", Sub: "Set in the configuration file", Value: from})
	} else {
		page.Rows = slices.Insert(page.Rows, 0, helperRows(now, status.Helper, page.Operator)...)
	}
	if status.LastError != "" {
		page.Problem = &Result{Tone: "bad", Icon: "alert", Lead: "The last update did not work", Text: "Tried " + momentIn(now, status.LastAttemptAt)}
		if strings.HasPrefix(status.LastError, core.ContentRefused) {
			page.Problem.Lead = "The new content was refused"
			if strings.HasPrefix(status.LastError, core.ContentUnsigned) {
				page.Problem.Lead = "The new content was refused: its signature does not fit"
				page.Problem.Text = "Somebody may have changed it. " + page.Problem.Text
			}
			if status.Active {
				page.Problem.Text += ". " + page.Version + " stays in use"
			}
		} else if strings.HasPrefix(status.LastError, core.ContentTooNew) {
			page.Problem = &Result{Tone: "bad", Icon: "alert", Lead: "The newest content needs a newer version of Provaset", Text: "Update the console, and it takes the content by itself."}
		} else if link, ok := core.SafeLink(strings.TrimSuffix(source, "/") + "/index.json"); ok && !strings.ContainsAny(link, "'\"`$\\;|&<>()") {
			c := newCommand("curl -I " + link)
			page.Try = &c
		}
		if page.Operator {
			c := newCommand(core.Visible(status.LastError, 2000))
			page.Said = &c
		} else {
			page.Try = nil
		}
	}
	s.contentSources(now, status, attacks, &page)
	for _, k := range status.Keys {
		page.Keys = append(page.Keys, Pair{Name: core.Visible(k.ID, 100), Text: core.Visible(k.Fingerprint, 200), Mono: true})
	}
	links, err := services.OwnReports.List(ctx, p, core.OwnReportFilter{}, core.Page{Limit: fewRows + 1})
	if err != nil {
		return err
	}
	for _, x := range links.Items[:min(len(links.Items), fewRows)] {
		page.Links = append(page.Links, newLinkRow(now, x))
	}
	page.LinksTotal = len(links.Items)
	versions, err := services.Content.Versions(ctx, p, core.Page{Limit: 10})
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	for _, v := range versions.Items {
		page.Versions = append(page.Versions, newVersionRow(now, v))
	}
	asks := false
	if page.Tests, asks, err = s.testRules(r); err != nil {
		return err
	}
	page.Asks = asksWords(status, asks)
	return s.Render(w, r, http.StatusOK, "settings-content", "Detection content", page)
}

// helperRows say what the containers of compose.yaml are doing about the version data.
func helperRows(now time.Time, h *core.HelperStatus, operator bool) []contentRow {
	row := contentRow{Name: "Version data"}
	next := ""
	if !h.NextAt.IsZero() {
		next = "Next " + momentIn(now, h.NextAt)
	}
	problem := h.Problem
	if !operator {
		problem = ""
	}
	switch h.State {
	case core.HelperOff:
		row.Value, row.Sub = "Off", "Set in PROVASET_VERSION_DATA"
	case core.HelperWaiting:
		row.Value, row.Sub = "Not fetched yet", next
	case core.HelperFetching:
		row.Value, row.Sub = "Being fetched", sentences(h.Part, "Since "+momentIn(now, h.Since))
		if h.Now != "" && operator {
			row.Sub = sentences(row.Sub, "Now "+h.Now)
		}
	case core.HelperCurrent:
		row.Value, row.Sub = sentence(momentIn(now, h.DoneAt)), next
	case core.HelperHeld:
		row.Value, row.Sub, row.Bad = "Waits for a yes", sentences("Changed much more than usual", problem), true
		if operator {
			row.Sub = sentences(row.Sub, "To take it, type accept in a terminal of the container fetch")
		}
	case core.HelperFailed:
		row.Value, row.Sub, row.Bad = "Not fetched", sentences(problem, next), true
		if !h.DoneAt.IsZero() {
			row.Value = "Last " + momentIn(now, h.DoneAt)
		}
	default:
		row.Value, row.Sub, row.Bad = "Not known", "The containers sign and fetch say nothing", true
	}
	rows := []contentRow{row}
	if h.OtherVersion {
		rows = append(rows, contentRow{Name: "Helper", Sub: "This console is version " + brand.Version + ". Fetch both images again and deploy", Value: "Version " + h.Version, Bad: true})
	}
	return rows
}

// sentences puts the parts that are not empty one after the other, with a full stop between them.
func sentences(parts ...string) string {
	parts = slices.DeleteFunc(parts, func(s string) bool { return s == "" })
	for i := range parts[:max(len(parts)-1, 0)] {
		parts[i] = strings.TrimSuffix(parts[i], ".")
	}
	return strings.Join(parts, ". ")
}

// contentRows are the lines of the card: what is in the content, and who has approved it.
func (s *Server) contentRows(ctx context.Context, r *Request, status core.ContentStatus, page *contentPage) error {
	next := sentence(interval(status.PullInterval))
	if !status.NextPullAt.IsZero() {
		next += ", next " + momentIn(r.Now, status.NextPullAt)
	}
	counts, err := s.opts.Services.Content.Counts(ctx, r.Principal, core.DetectionFilter{})
	if err != nil {
		return err
	}
	page.Rows = []contentRow{{Name: "Automatic update", Sub: "In use since " + momentIn(r.Now, status.PulledAt), Value: next},
		{Name: "Checks", Sub: "Versions and settings", Value: num(counts.Studied), Href: "/settings/content/checks"}, {Name: "CVEs", Sub: "From the lists of the makers", Value: num(counts.All - counts.Studied), Href: "/settings/content/checks?origin=feed"}}
	if last := &page.Rows[2]; counts.All == counts.Studied {
		last.Value, last.Href = "None", ""
	}
	by, files := approvedBy(status)
	approved := contentRow{Name: "Approved by", Sub: "Version data", Value: cmp.Or(joinWords(by), "Nobody yet")}
	if len(by) > 0 && files > 0 {
		approved.Sub += ", " + count(files, "file", "files") + " by nobody yet"
	}
	page.Rows = append(page.Rows, approved)
	read := contentRow{Name: "Read by a person", Sub: "Checks", Value: num(status.Reviewed) + " of " + num(status.Info.DetectionsLoaded), Href: "/settings/content/checks?origin=detection&reviewed=false"}
	if status.Reviewed == 0 {
		read.Value = "None yet"
	} else if status.Reviewed >= status.Info.DetectionsLoaded {
		read.Href = ""
	}
	page.Rows = append(page.Rows, read)
	if fact, ok := automaticRow(r.Now, status.Info.Added); ok {
		page.Rows = append(page.Rows, fact)
	}
	gaps, err := s.opts.Services.Machines.WithoutData(ctx, r.Principal)
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	if n := len(gaps.Packages); n > 0 {
		page.Rows = append(page.Rows, contentRow{Name: "Packages without data", Sub: "No flaw in them is found, on " + count(gaps.Machines, "machine", "machines"), Value: num(n), Href: "/settings/content/gaps"})
	}
	c, err := s.opts.Services.Content.Coverage(ctx, r.Principal)
	if err != nil {
		return err
	}
	without := 0
	for _, x := range c.Without {
		without += x.Machines
	}
	if without > 0 {
		page.Rows = append(page.Rows, contentRow{Name: "Machines without data", Sub: "Only checks of their own look at these systems", Value: num(without), Href: "/settings/content/checks#systems"})
	}
	return nil
}

// automaticRow is the line about the part of the content that may only add. ok is false when the
// console trusts no key for it.
func automaticRow(now time.Time, a *model.AddedInfo) (row contentRow, ok bool) {
	if a == nil {
		return row, false
	}
	made := momentIn(now, a.GeneratedAt)
	row = contentRow{Name: "Daily checks", Sub: core.AutomaticDetection + ". Made " + made, Value: num(a.DetectionsLoaded), Href: "/settings/content/checks?automatic=true"}
	if n := alreadyThere(a); n > 0 {
		row.Sub += ". " + count(n, "more is", "more are") + " in the content already"
	}
	if a.DetectionsLoaded == 0 {
		row.Value, row.Href = "None", ""
	}
	why := ""
	if a.Status != model.BundleCurrent {
		why = addedWords(a.Reason) + "."
		if row.Bad, row.Sub = true, why; a.Status != model.BundleMissing {
			row.Sub += " In use are those made " + made
		}
	}
	if a.Stale || !a.ExpiresAt.IsZero() && now.After(a.ExpiresAt) {
		row.Bad, row.Sub = true, strings.TrimSpace("Good until "+longDay(a.ExpiresAt)+", and nothing newer came. "+why)
	}
	return row, true
}

// alreadyThere counts the checks of the part that may only add for which the first part has one.
func alreadyThere(a *model.AddedInfo) (n int) {
	for _, x := range a.DetectionsSkipped {
		if strings.HasPrefix(x.Reason, "the part that persons have read answers for it") {
			n++
		}
	}
	return n
}

// addedWords says in a few words why the part that may only add is not the one of its source. The
// log has the whole reason.
func addedWords(reason string) string {
	for _, x := range [][2]string{
		{"it is being looked at", "They are being looked at"},
		{"there is no added part at the source", "The source has none"},
		{"is not trusted any more", "Their key is not trusted any more"},
		{"a program makes at most", "The source has more new ones than a day brings, and a person lets them in: docs/RUNBOOK.md, section 7.3"},
		{"it was good until", "Those at the source are out of date"},
		{"index signature does not verify", "Their signature does not fit. Somebody may have changed them"},
		{"index is signed with a key that is not trusted", "They are signed with a key that is not trusted here"},
		{"cannot fetch", "The source does not answer"},
	} {
		if strings.Contains(reason, x[0]) {
			return x[1]
		}
	}
	return "The new ones were refused. The log of the console says why"
}

// addedFlash says what an update did to the daily checks, when that is the news of it.
func addedFlash(before, after *model.AddedInfo) (f Flash, ok bool) {
	switch {
	case after == nil:
		return f, false
	case after.Status != model.BundleCurrent:
		return Flash{Lead: "The daily checks were not updated", Text: addedWords(after.Reason) + ".", Stop: true}, true
	case before == nil:
		before = &model.AddedInfo{}
	case before.ContentVersion == after.ContentVersion:
		return f, false
	}
	switch n := after.DetectionsLoaded - before.DetectionsLoaded; {
	case n > 0:
		return Flash{Lead: count(n, "new daily check", "new daily checks"), Text: plural(n, "The next scan uses it.", "The next scan uses them.")}, true
	case n < 0:
		return Flash{Lead: count(-n, "daily check was", "daily checks were") + " taken back"}, true
	}
	return Flash{Lead: "The daily checks are new", Text: "The next scan uses them."}, true
}

// approvedBy names who has approved the version data, and how many files nobody has.
func approvedBy(status core.ContentStatus) (by []string, files int) {
	for _, f := range status.Feeds {
		files += f.Unapproved
		for _, name := range f.ApprovedBy {
			if name = core.Visible(name, 60); name != "" && !slices.Contains(by, name) {
				by = append(by, name)
			}
		}
	}
	if v := status.Rows; len(by) == 0 && v != nil && v.ApprovedBy != "" {
		by = append(by, core.Visible(v.ApprovedBy, 60))
	}
	return by, files
}

// badFiles are the words for files that are not in use as they were signed. About and the list of
// the settings say the same.
func badFiles(n int) string { return count(n, "file has a problem", "files have a problem") }

// feedGives says what a feed is good for, by what its files hold. It is "" for a list about
// attacks: those have rows of their own, with the day of each.
func feedGives(f core.FeedStatus) string {
	switch {
	case slices.Contains(f.Kinds, model.BundleRows):
		return "Fixed versions"
	case slices.Contains(f.Kinds, model.BundleKernel):
		return "Parts of the kernel"
	case slices.Contains(f.Kinds, model.BundleApplies):
		return "What flaws need"
	case slices.Contains(f.Kinds, model.BundleMeta):
		return "Titles and severity"
	}
	return ""
}

// feedHome is the place of a publisher, out of the address of one flaw there.
func feedHome(address string) string {
	if before, _, one := strings.Cut(address, "{id}"); one {
		before, _, _ = strings.Cut(before, "?")
		address = before[:strings.LastIndexByte(before, '/')+1]
	}
	link, _ := core.SafeLink(address)
	return link
}

// feedTitle is the name of a feed for people.
func feedTitle(feed string) string { return sentence(feeds[feed]) }

// attackGives say what a list about attacks is good for.
var attackGives = map[model.AttackFeed][2]string{
	model.FeedKEV: {"CISA, known exploited", "Used in attacks"}, model.FeedSSVC: {"CISA, assessments", "Exploit code and use"}, model.FeedTTI: {"TRUV.IS", "Threat reports"}, model.FeedRecords: {"CVE records", "Titles and dates"},
	model.FeedNotes: {"Notes of Provaset", "Where to look for traces"}, model.FeedMapping: {"Center for Threat-Informed Defense", "Techniques"}, model.FeedATTACK: {"MITRE ATT&CK", "Techniques"},
}

func attackListName(y model.AttackSource) string {
	name := cmp.Or(attackGives[y.Feed][0], core.Visible(y.Publisher, 100))
	if y.Version != "" && y.Feed == model.FeedATTACK {
		name += " " + core.Visible(y.Version, 30)
	}
	return name
}

// contentSources are the publishers, with the day on which each was read, and what is wrong
// with their files.
func (s *Server) contentSources(now time.Time, status core.ContentStatus, x core.AttackOverview, page *contentPage) {
	for _, f := range status.Feeds {
		// What is wrong with a file comes first among the texts of a feed. The others are about
		// the feed as a whole, and no file is called by them.
		for _, text := range f.Problems[:min(f.Missing+f.Old, len(f.Problems))] {
			what, why, _ := strings.Cut(text, " ")
			page.Files = append(page.Files, contentFile{core.Visible(strings.TrimSuffix(what, ":"), 200), core.Visible(sentence(why), 500)})
		}
		row := sourceRow{Name: cmp.Or(feedTitle(f.Feed), core.Visible(f.Feed, 60)), Gives: feedGives(f), Read: dueDay(now, f.Newest), Href: feedHome(f.URL)}
		if row.Gives == "" {
			continue
		}
		switch {
		case f.Missing > 0:
			row.Bad, row.Note = true, count(f.Missing, "file cannot be used", "files cannot be used")
		case f.Old > 0:
			row.Bad, row.Note = true, count(f.Old, "file is an older copy", "files are older copies")
		}
		page.Sources = append(page.Sources, row)
	}
	for _, d := range status.Info.DetectionsSkipped {
		page.Files = append(page.Files, contentFile{core.Visible(d.ID, 60), core.Visible("Left out: "+d.Reason, 500)})
	}
	page.Bad = status.BadFiles()
	page.Files = page.Files[:min(len(page.Files), maxContentFiles)]
	if rest := page.Bad - len(page.Files); rest > 0 && len(page.Files) > 0 {
		page.Files = append(page.Files, contentFile{"And " + num(rest) + " more", "The log of the console names them"})
	}
	for _, y := range x.Sources {
		row := sourceRow{Name: attackListName(y), Gives: cmp.Or(attackGives[y.Feed][1], "Attacks"), Read: dueDay(now, dayOfText(cmp.Or(y.ReadOn, y.AsOf)))}
		if y.Feed != model.FeedNotes {
			row.Href, _ = core.SafeLink(y.URL)
		}
		// Only the silence of a list gets old. What a technique is does not.
		answers := y.Feed != model.FeedATTACK && y.Feed != model.FeedMapping && y.Feed != model.FeedNotes
		switch {
		case y.Status != "" && y.Status != model.BundleCurrent:
			row.Bad, row.Note = true, cmp.Or(core.Visible(y.Problem, 200), "Not the newest one")
		case y.Old && answers:
			row.Bad, row.Note = true, "Too old to say that there is nothing"
		}
		page.HasReports = page.HasReports || y.Feed == model.FeedTTI
		page.Sources = append(page.Sources, row)
	}
	// Without the reports their source is not among the others, and the switch has to stay. An
	// admin can also decide before content with reports arrives.
	page.HasReports = page.HasReports || page.Admin
	if x.Missing != "" {
		page.Missing = sentence(core.AttacksMissingText(x.Missing))
	}
}

func newVersionRow(now time.Time, v core.ContentVersion) versionRow {
	x := versionRow{Version: v.Version, Since: sentence(moment(now, v.ActivatedAt))}
	if v.Compared {
		x.New, x.Change = num(v.AddedN), num(v.ChangedN)
	}
	var did []string
	if v.Opened > 0 {
		did = append(did, num(v.Opened)+" found with it")
	}
	if v.Proven > 0 {
		did = append(did, num(v.Proven)+" known before, proven with it")
	}
	if v.Retired > 0 {
		did = append(did, num(v.Retired)+" taken back")
	}
	x.Did = sentence(strings.Join(did, ", "))
	return x
}

func (s *Server) contentPull(w http.ResponseWriter, r *Request) error {
	before, err := s.opts.Services.Content.Status(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	after, err := s.opts.Services.Content.Pull(r.Context(), r.Principal)
	version := strconv.FormatInt(after.Info.ContentVersion, 10)
	f := Flash{Lead: "Version " + version + " is loaded", Text: "The next scan uses it."}
	switch e := core.AsError(err); {
	case e != nil && (e.Code == core.CodeInternal || e.Code == core.CodeForbidden || e.Code == core.CodeNotImplemented):
		return err
	case e != nil: // the reason stands on the page
		f = Flash{Lead: "Nothing was updated", Stop: true}
		if e.Code == core.CodeConflict { // somebody else is at it, which no page says
			f.Text = e.Message
		}
	case after.Info.ContentVersion == before.Info.ContentVersion && before.Active:
		f = Flash{Lead: "Version " + version + " is the newest"}
		if x, ok := addedFlash(before.Info.Added, after.Info.Added); ok {
			f = x
		}
	case after.Info.Added != nil && after.Info.Added.Status != model.BundleCurrent:
		f.Text += " The daily checks were not updated: " + lowerFirst(addedWords(after.Info.Added.Reason)) + "."
	}
	return s.Done(w, r, "/settings/content", f)
}

func attackValues(x core.AttackSettings) url.Values {
	if x.ThreatReports {
		return url.Values{"threat_reports": {"on"}}
	}
	return url.Values{}
}

var attackShared = []Shared{{Key: "threat_reports", Words: "whether links are shown", Box: true}}

// threatReportsSet switches the links to reports of TRUV.IS on or off. Without them no page
// and no new report names one, and the answers are made again from the other lists.
func (s *Server) threatReportsSet(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	now, err := s.opts.Services.Attacks.Overview(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form.Rebase(attackValues(now.Settings), attackShared) // with two answers nobody can want a third one
	x, err := s.opts.Services.Attacks.SaveSettings(r.Context(), r.Principal, core.AttackSettings{ThreatReports: form.Is("threat_reports", "on")})
	if err != nil {
		return err
	}
	f := Flash{Lead: "Threat reports are off"}
	if x.ThreatReports {
		f.Lead = "Threat reports are on"
	}
	return s.Done(w, r, "/settings/content", f)
}

// changesMoved finds the place of what a list about attacks has changed: the page of the
// flaw, or the lists.
func (s *Server) changesMoved(r *Request) (string, error) {
	if m := cveNumber.FindStringSubmatch(r.URL.Query().Get("cve")); m != nil {
		return "/cve/" + strings.ToUpper(m[1]), nil
	}
	return "/settings/content", nil
}

// ---------- packages that nothing can be compared with ----------

// gapsPage is the data of settings-gaps.html.
type gapsPage struct {
	Rows     []gapRow
	Total    int
	Foot     PageOf
	NotAsked int
	File     string
	// None says what an empty list means: nobody reads "every package" before one was compared.
	None string
}

type gapRow struct {
	Package, Why, On string
	Machines         int
}

func (gapsPage) Place() string { return "/settings/content" }
func (gapsPage) Alone() bool   { return true }

func (s *Server) contentGaps(w http.ResponseWriter, r *Request) error {
	gaps, err := s.opts.Services.Machines.WithoutData(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	const size = 25
	at, n := pageNumber(r.URL.Query()), len(gaps.Packages)
	from := min((at-1)*size, n)
	page := gapsPage{Total: n, NotAsked: gaps.NotAsked, File: "/reports/data/cannot-read?format=csv&list=packages"}
	for _, g := range gaps.Packages[from:min(from+size, n)] {
		var names []string
		for _, m := range g.First {
			names = append(names, core.Visible(m.Name, core.MaxMachineName))
		}
		x := gapRow{Package: core.Visible(g.Package, 100), Why: core.Visible(g.Reason, 300), On: joinWords(names), Machines: g.Machines}
		if g.Machines > len(names) {
			x.On = someNames(names, 2)
			if rest := g.Machines - min(2, len(names)); len(names) > 0 {
				x.On = strings.Join(names[:min(2, len(names))], ", ") + " and " + num(rest) + " more"
			}
		}
		page.Rows = append(page.Rows, x)
	}
	if n == 0 {
		state, err := s.opts.Services.Dashboard.State(r.Context(), r.Principal)
		if err != nil {
			return err
		}
		switch {
		case state.ContentVersion == 0 || state.LastScanAt.IsZero() || gaps.NotAsked > 0 && gaps.NotAsked >= state.Machines+state.Paused:
			page.None = "No package was compared yet"
		case gaps.NotAsked > 0 || state.Paused+state.NotChecked+state.NotCompared > 0:
			page.None = "No package without data on the machines that were compared"
		default:
			page.None = "Every package has data"
		}
	}
	page.Foot = listQuery{path: "/settings/content/gaps", q: r.URL.Query()}.pageOf(at, size, len(page.Rows), n)
	return s.Render(w, r, http.StatusOK, "settings-gaps", "Packages without data", page)
}
