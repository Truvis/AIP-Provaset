package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What the content can check: by platform, by product, one by one, and in a
// list that can have tens of thousands of entries.

const (
	// studiedRows is how many detections of their own the first page lists,
	// versionRows how many of those by version alone.
	studiedRows = 25
	versionRows = 5
	// detectionRows is a page of the list.
	detectionRows = 25
)

// detectionLine is one detection in a list.
type detectionLine struct {
	core.DetectionRow
	Href   string
	Marked []Piece
	Titled bool
	Found  string // the address of its findings
	Answer string // the address of the detection that answers for it
	// Beside says what it checks beside the version, Checks the same in a word.
	Beside, Checks string
	Package        string
	By             string // who reviewed it
	Lab            bool   // tested in the lab
}

func newDetectionLine(d core.DetectionRow, find string) detectionLine {
	x := detectionLine{DetectionRow: d, Href: "/detections/" + url.PathEscape(d.ID), Marked: marked(d.Title, find, 300), Found: address("/findings", url.Values{"detection": {d.ID}}), Checks: "Version"}
	x.Titled = d.Title != "" && d.Title != d.ID
	if d.AnsweredBy != "" {
		x.Answer = "/detections/" + url.PathEscape(d.AnsweredBy)
	}
	var beside []string
	if d.Conditions {
		beside = append(beside, "1 condition")
	}
	if d.Mitigations > 0 {
		beside = append(beside, count(d.Mitigations, "mitigation", "mitigations"))
	}
	if len(beside) > 0 {
		x.Checks = "Version and settings"
	}
	if d.Probe {
		beside, x.Checks = append(beside, "web banner"), x.Checks+", web"
	}
	x.Lab = d.Tier == model.TierT1
	x.Beside = cmp.Or(strings.Join(beside, ", "), "Nothing, the version decides")
	if len(d.Packages) > 0 {
		if x.Package = core.Visible(d.Packages[0], 60); len(d.Packages) > 1 {
			x.Package += ", " + num(len(d.Packages)-1) + " more"
		}
	}
	if len(d.ReviewedBy) > 0 {
		x.By = core.Visible(strings.Join(d.ReviewedBy, ", "), 100)
	}
	return x
}

// platformLine is one release with version data.
type platformLine struct {
	core.PlatformCoverage
	Name, Href, Feed string
	Unfixed          string // empty when the source does not list them
}

// detectionsPage is the data of pages/detections.html.
type detectionsPage struct {
	Status  core.ContentStatus
	Counts  core.DetectionCounts
	Lede    string
	Covers  string // the heading of the platforms
	Lines   []platformLine
	Others  string // platforms without a machine here
	Without int
	Lacking string // "3 with Debian 11, 2 with Ubuntu 20.04"
	Systems []core.SystemMachines
	Studied []detectionLine
	MoreOwn string
	Version []detectionLine
	Links   []Segment
	Product []core.ProductCoverage
	None    *Empty
}

func (detectionsPage) Place() string { return "/detections" }

// detectionShortForms turn the choices of the form into names of the filter.
var detectionShortForms = map[string]func(q url.Values, v string){
	"keep": findingShortForms["keep"],
	"is.checks": func(q url.Values, v string) {
		switch v {
		case "settings":
			q.Set("conditions", "true")
		case "version":
			q.Set("conditions", "false")
		case "web":
			q.Set("probe", "true")
		}
	},
}

// detections is the page about the content. With a filter it is a list.
func (s *Server) detections(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, detectionShortForms); ok {
		SeeOther(w, r, to)
		return nil
	}
	if len(r.URL.Query()) > 0 {
		return s.detectionList(w, r)
	}
	ctx, p, content := r.Context(), r.Principal, s.opts.Services.Content
	page := detectionsPage{}
	var err error
	if page.Status, err = content.Status(ctx, p); err != nil {
		return err
	}
	if !page.Status.Active {
		page.None = &Empty{Icon: "detections", Head: "There is no detection content yet", Text: "Provaset pulls it from the source in the configuration and uses it only when the signature is good. Until then no scan can start.",
			Actions: []Button{{Href: "/settings/content", Text: "Look at the content", Main: true}}}
		return s.Render(w, r, http.StatusOK, "detections", "Detections", page)
	}
	if page.Counts, err = content.Counts(ctx, p, core.DetectionFilter{}); err != nil {
		return err
	}
	page.lede()
	if err := s.coverage(ctx, r, &page); err != nil {
		return err
	}
	own, err := content.Detections(ctx, p, core.DetectionFilter{Origin: core.OriginDetection}, core.Page{Limit: studiedRows})
	if err != nil {
		return err
	}
	for _, d := range own.Items {
		page.Studied = append(page.Studied, newDetectionLine(d, ""))
	}
	if own.Next != "" {
		page.MoreOwn = "/detections?origin=" + string(core.OriginDetection)
	}
	if n := page.Counts.All - page.Counts.Studied; n > 0 {
		rows, err := content.Detections(ctx, p, core.DetectionFilter{Origin: core.OriginFeed}, core.Page{Limit: versionRows})
		if err != nil {
			return err
		}
		for _, d := range rows.Items {
			page.Version = append(page.Version, newDetectionLine(d, ""))
		}
		page.Links = []Segment{{Text: "All " + num(n), Href: "/detections?origin=" + string(core.OriginFeed)}, {Text: num(page.Counts.KEV) + " are on the CISA list of flaws that attackers use", Href: "/detections?kev=true"},
			{Text: num(page.Counts.Found) + " are found on your machines", Href: "/detections?found=true"}}
	}
	return s.Render(w, r, http.StatusOK, "detections", "Detections", page)
}

// lede says how much the content covers.
func (p *detectionsPage) lede() {
	c := p.Counts
	text := func(s string) { p.Lede += s }
	text("Content " + strconv.FormatInt(p.Status.Info.ContentVersion, 10) + " knows " + count(c.All, "flaw", "flaws") + ". ")
	settings := ""
	if c.Conditions > 0 {
		settings = ", " + num(c.Conditions) + " of these with the settings that decide"
	}
	if c.Studied == c.All {
		text(plural(c.All, "It was studied on its own", "All of them were studied one by one") + settings + ".")
		return
	}
	text(plural(c.Studied, "1 of them was studied on its own", "%s of them were studied one by one") + settings + ". All others are found by version alone.")
}

// coverage compares the content with the systems of the machines.
func (s *Server) coverage(ctx context.Context, r *Request, page *detectionsPage) error {
	c, err := s.opts.Services.Content.Coverage(ctx, r.Principal)
	if err != nil {
		return err
	}
	page.Product = c.Products
	for _, x := range c.Without {
		page.Without += x.Machines
	}
	all := c.Covered + page.Without
	if len(c.Platforms) == 0 {
		page.Systems = c.Without
		return nil
	}
	page.Covers = num(c.Covered) + " of the " + count(all, "machine", "machines") + " whose system is known " + map[bool]string{true: "runs", false: "run"}[c.Covered == 1] + " a platform with version data"
	var others, lacking []string
	for _, x := range c.Platforms {
		line := platformLine{PlatformCoverage: x, Name: platformName(x.Platform), Href: address("/detections", url.Values{"platform": {x.Platform}}), Feed: feedName(&model.Row{Source: x.Source})}
		if x.NoFix != nil {
			line.Unfixed = num(*x.NoFix)
		}
		if x.Machines == 0 {
			others = append(others, line.Name)
			continue
		}
		page.Lines = append(page.Lines, line)
	}
	page.Others = joinAnd(others)
	for _, x := range c.Without[:min(len(c.Without), 12)] {
		lacking = append(lacking, num(x.Machines)+" with "+core.Visible(systemName(x.System), 60))
	}
	if n := len(c.Without) - len(lacking); n > 0 {
		lacking = append(lacking, count(n, "more system", "more systems"))
	}
	page.Lacking = joinAnd(lacking)
	return nil
}

func joinAnd(list []string) string {
	if n := len(list); n > 1 {
		return strings.Join(list[:n-1], ", ") + " and " + list[n-1]
	}
	return strings.Join(list, "")
}

// ---------- the list ----------

// detectionListPage is the data of pages/detections-list.html.
type detectionListPage struct {
	Filters FilterForm
	Result  string
	What    string
	Hint    string // how many of them are open here
	Fix     *Segment
	Export  Export
	Rows    []detectionLine
	Pager   Pager
	Empty   *Empty
	// Missing is a CVE that no detection knows. Somebody can watch it, and
	// Watching says that this person does.
	Missing, Record, Here string
	Watch, Watching       bool
	Tips                  []string
	Example               string
	CanPull               bool
}

func (detectionListPage) Place() string { return "/detections?q=" }

func (s *Server) detectionList(w http.ResponseWriter, r *Request) error {
	u := with(r.URL.Query(), "cursor", "", "from", "", "limit", "")
	f, err := core.ParseDetectionFilter(u)
	if err != nil {
		return err
	}
	ctx, p, content := r.Context(), r.Principal, s.opts.Services.Content
	counts, err := content.Counts(ctx, p, f)
	if err != nil {
		return err
	}
	page := detectionListPage{Result: count(counts.All, "flaw", "flaws"), What: "those found here first"}
	if page.Filters, err = s.detectionFilters(ctx, r, f, u); err != nil {
		return err
	}
	title := "All flaws that Provaset can find"
	if f.Query != "" {
		title += ": " + core.Visible(f.Query, 60)
	}
	if counts.All == 0 {
		page.Result, page.What = "0 flaws", "match"
		if err := s.noDetection(ctx, r, f, &page); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "detections-list", title, page)
	}
	limit := r.Page()
	limit.Limit = cmp.Or(limit.Limit, detectionRows)
	list, err := content.Detections(ctx, p, f, limit)
	if err != nil {
		return err
	}
	for _, d := range list.Items {
		page.Rows = append(page.Rows, newDetectionLine(d, f.Query))
	}
	page.Pager = newPager(r, len(list.Items), list.Next, page.Result)
	export := func(format string) string {
		return address("/detections/export", with(core.EncodeDetectionFilter(f), "format", format))
	}
	page.Export = Export{What: count(counts.All, "detection", "detections"), Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}
	if f.Query != "" {
		page.What = "in " + count(counts.Packages, "package", "packages") + ", " + page.What
		if counts.Found > 0 {
			page.Hint = plural(counts.Found, "1 of them is open", "%s of them are open") + " on " + count(counts.Machines, "machine", "machines") + " here."
			fixes, err := s.opts.Services.Findings.Fixes(ctx, p, ofUpdates(core.FindingFilter{Query: f.Query, States: []core.FindingState{core.FindingOpen}}), core.Page{Limit: 50})
			if err != nil {
				return err
			}
			if len(fixes.Items) > 0 {
				g := slices.MaxFunc(fixes.Items, func(a, b core.FixGroup) int { return a.Findings - b.Findings })
				page.Fix = &Segment{Text: "The update of " + core.Visible(g.Package, 60) + " on " + core.FixSystem(g.Fix), Href: "/fixes/" + g.Key}
			}
		}
	}
	return s.Render(w, r, http.StatusOK, "detections-list", title, page)
}

// noDetection explains an empty list. That a flaw is in no list says nothing
// about the machines.
func (s *Server) noDetection(ctx context.Context, r *Request, f core.DetectionFilter, page *detectionListPage) error {
	status, err := s.opts.Services.Content.Status(ctx, r.Principal)
	if err != nil {
		return err
	}
	when := "There is no content on this console yet."
	if status.Info.ContentVersion > 0 {
		when = "Content " + num(status.Info.ContentVersion) + " is from " + status.Info.GeneratedAt.UTC().Format("2 January, 15:04") + " UTC."
	}
	if !status.NextPullAt.IsZero() {
		when += " The next look for new content is " + moment(r.Now, status.NextPullAt) + " UTC."
	}
	page.Tips = []string{"By a word of the title.", when}
	page.CanPull = r.Principal.Roles.Has(core.RoleOperator)
	if m := cveNumber.FindStringSubmatch(f.Query); m != nil {
		page.Missing = strings.ToUpper(m[1])
		page.Record = "https://www.cve.org/CVERecord?id=" + page.Missing
		page.Here = r.URL.RequestURI()
		switch page.Watching, err = s.opts.Services.Inbox.Watching(r.Context(), r.Principal, core.On{Kind: core.OnCVE, ID: page.Missing}); {
		case err == nil:
			page.Watch = true
		case core.AsError(err).Code != core.CodeInvalid && !errors.Is(err, core.ErrNotImplemented):
			return err
		}
		return nil
	}
	page.Empty = &Empty{Icon: "detections", Head: "No detection matches", Text: "The number, the title and the packages of the detections were searched. That a flaw is not in the content says nothing about your machines.",
		Actions: []Button{{Href: "/detections", Text: "All detections"}}}
	return nil
}

func (s *Server) detectionFilters(ctx context.Context, r *Request, f core.DetectionFilter, u url.Values) (FilterForm, error) {
	c, err := s.opts.Services.Content.Coverage(ctx, r.Principal)
	if err != nil {
		return FilterForm{}, err
	}
	var platforms []Option
	for _, x := range c.Platforms {
		platforms = append(platforms, Option{Value: x.Platform, Text: platformName(x.Platform)})
	}
	if len(platforms) == 0 { // without version data: what the detections name
		counts, err := s.opts.Services.Content.Counts(ctx, r.Principal, core.DetectionFilter{})
		if err != nil {
			return FilterForm{}, err
		}
		for _, name := range sortedKeys(counts.Platforms) {
			platforms = append(platforms, Option{Value: name, Text: platformName(name)})
		}
	}
	slices.SortStableFunc(platforms, func(a, b Option) int { return strings.Compare(a.Text, b.Text) })
	form := FilterForm{Action: "/detections", Text: f.Query, Label: "Is it covered?", Says: "Search the detections", Hint: "CVE, package, title", Clear: "/detections"}
	var checks []string
	switch {
	case f.Conditions != nil && *f.Conditions:
		checks = []string{"settings"}
	case f.Conditions != nil:
		checks = []string{"version"}
	case f.Probe != nil && *f.Probe:
		checks = []string{"web"}
	}
	yesNo := []Option{{Value: "true", Text: "Yes"}, {Value: "false", Text: "No"}}
	form.Fields = []Field{
		choose(&form, "platform", "platform", "Platform", "Any", platforms, u["platform"]),
		choose(&form, "checks", "is.checks", "Checks", "Any", []Option{{Value: "settings", Text: "Version and settings"}, {Value: "version", Text: "Version only"}, {Value: "web", Text: "Can read a web address"}}, checks),
		choose(&form, "found", "found", "Found here", "Any", yesNo, u["found"]),
	}
	form.Wider = []Field{
		choose(&form, "severity", "severity", "Severity", "Any", []Option{{Value: "critical", Text: "Critical"}, {Value: "high", Text: "High"}, {Value: "medium", Text: "Medium"}, {Value: "low", Text: "Low"}, {Value: "unknown", Text: "Not rated"}}, u["severity"]),
		choose(&form, "attacks", "attacks", "Attacks", "Any", attackOptions(), u["attacks"]),
		choose(&form, "kev", "kev", "On the CISA list", "Any", yesNo, u["kev"]),
		choose(&form, "reviewed", "reviewed", "Reviewed by a person", "Any", yesNo, u["reviewed"]),
	}
	words, err := s.opts.Services.Content.Words(ctx, r.Principal)
	if err != nil {
		return FilterForm{}, err
	}
	// The catalogue of the content sorts the detections. Without one there are
	// no words, and no fields for them.
	for _, x := range []struct {
		name, text string
		list       []core.DetectionWord
	}{{"group", "Product group", words.Groups}, {"product", "Product", words.Products}, {"type", "How it is decided", words.Types}, {"tag", "Effect", words.Tags}} {
		var options []Option
		for _, w := range x.list {
			options = append(options, Option{Value: w.Word, Text: core.Visible(cmp.Or(w.Label, w.Word), 80)})
		}
		if len(options) > 0 {
			form.Wider = append(form.Wider, choose(&form, x.name, x.name, x.text, "Any", options, u[x.name]))
		}
	}
	form.keepRest(u, "q", "platform", "conditions", "probe", "severity", "kev", "attacks", "found", "reviewed", "group", "product", "type", "tag")
	add := func(name, text string, params ...string) {
		if text != "" {
			var out []string
			for _, p := range params {
				out = append(out, p, "")
			}
			form.Tokens = append(form.Tokens, Token{Text: name + ": " + core.Visible(text, 120), Href: address("/detections", with(u, out...))})
		}
	}
	flag := func(v *bool, yes, no string) string {
		if v == nil {
			return ""
		}
		return map[bool]string{true: yes, false: no}[*v]
	}
	add("Text", f.Query, "q")
	if f.Platform != "" {
		add("Platform", platformName(f.Platform), "platform")
	}
	add("Checks", flag(f.Conditions, "version and settings", "version only"), "conditions")
	add("Checks", flag(f.Probe, "can read a web address", "no web address"), "probe")
	add("Checks", map[core.Origin]string{core.OriginFeed: "version only, from version data", core.OriginDetection: "studied one by one"}[f.Origin], "origin")
	if f.Severity != "" {
		add("Severity", cmp.Or(map[model.Level]string{model.LevelUnknown: "Not rated"}[f.Severity], sentence(string(f.Severity))), "severity")
	}
	if f.Tier != "" {
		add("Tier", string(f.Tier), "tier")
	}
	label := func(list []core.DetectionWord, word string) string {
		for _, w := range list {
			if w.Word == word {
				return cmp.Or(w.Label, word)
			}
		}
		return word
	}
	add("Product group", label(words.Groups, f.Group), "group")
	add("Product", label(words.Products, f.Product), "product")
	add("How it is decided", label(words.Types, f.Type), "type")
	add("Effect", label(words.Tags, f.Tag), "tag")
	add("On the CISA list", flag(f.KEV, "Yes", "No"), "kev")
	if f.Attacks != "" {
		add("Attacks", core.AttackLabel(f.Attacks), "attacks")
	}
	add("Reviewed by a person", flag(f.Reviewed, "Yes", "No"), "reviewed")
	add("Found here", flag(f.Found, "Yes", "No"), "found")
	return form, nil
}

// detectionExport streams the detections that a filter leaves.
func (s *Server) detectionExport(w http.ResponseWriter, r *Request) error {
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	f, err := core.ParseDetectionFilter(query)
	if err != nil {
		return err
	}
	columns := []string{"detection_id", "title", "packages", "severity", "known_exploited", "checks", "platforms", "machines_here", "reviewed_by", "batch_review_by", "tier"}
	return exportList(s, w, r, exportFile[core.DetectionRow]{name: "detections", sheet: "Detections", format: format, action: "content.export", filter: core.EncodeDetectionFilter(f).Encode(), columns: columns,
		list: func(ctx context.Context, p core.Page) (core.List[core.DetectionRow], error) {
			return s.opts.Services.Content.Detections(ctx, r.Principal, f, p)
		},
		row: func(d core.DetectionRow) []any {
			return []any{d.ID, d.Title, strings.Join(d.Packages, ", "), string(d.Severity), d.KEV, strings.ToLower(newDetectionLine(d, "").Checks), strings.Join(d.Platforms, ", "), d.OpenFindings, strings.Join(d.ReviewedBy, ", "), d.ApprovedBy, string(d.Tier)}
		}})
}

// ---------- one detection ----------

// detectionLink is one link of the chain that shows how a detection decides.
type detectionLink struct {
	Name, Asks string
	Icon       string
	Reads      []factLine
	Nothing    string
	Expr       string
	Quote      *Said
	Says       string
	Href, Link string
	Outs       []outcome // for the last link
}

// factLine is a value that a detection asks for.
type factLine struct {
	Fact, From string
	Words      bool // Fact is a sentence and not the name of a fact
}

// outcome is a possible verdict with its case.
type outcome struct{ Verdict, Text, When string }

// platformRow is what a detection says about one release.
type platformRow struct {
	Name     string
	Package  string
	Fixed    Version
	NoFix    bool
	Says     string
	Feed     string
	URL      string
	ReadAt   time.Time
	Machines int
	Open     int
	Found    string
}

// detectionPage is the data of pages/detection.html.
type detectionPage struct {
	core.DetectionDetail
	Bar      Bar
	Title    string
	Also     string
	Packages string
	ByFeed   bool
	Shown    string
	Lead     string
	Text     string
	Tabs     Tabs
	// Unknown counts machines where the answer is not known.
	Unknown int
	Links   []detectionLink
	N       int
	Found   string
	Update  *Segment
	Answer  *Segment // the detection that answers for it
	Each    string   // the page with the answer of each machine
	CVSS    string
	// CVSSVersion is the version of the standard that the score is of.
	CVSSVersion string
	Vector      []string
	Trust       []Pair
	Content     []Pair
	Checked     string
	// Released are the releases of the machines here, Rest all others.
	Released []platformRow
	Rest     []platformRow
	Several  bool // more than one package has rows
	Fixes    string
	Blind    []string
	Rowed    int
}

func (*detectionPage) Place() string { return "/detections" }

func (s *Server) detectionShow(w http.ResponseWriter, r *Request) error {
	page, err := s.detectionOf(w, r)
	if page == nil || err != nil {
		return err
	}
	d := page.DetectionDetail
	page.platforms()
	if page.ByFeed {
		page.Links = feedLinks(d.Row)
	} else if d.Detection != nil {
		page.Links = studiedLinks(d)
		page.Blind = blindSpots(d.Detection)
	}
	page.facts(d)
	return s.Render(w, r, http.StatusOK, "detection", core.Visible(d.Row.ID, 60)+", detection", page)
}

// detectionOf reads the detection of an address with what both of its parts have:
// the head, the tabs and what it found here. The page is nil when the answer was
// written already.
func (s *Server) detectionOf(w http.ResponseWriter, r *Request) (*detectionPage, error) {
	id := r.PathValue("id")
	if id == "" || len(id) > 200 {
		return nil, core.NotFoundf("There is no such detection.")
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	d, err := services.Content.Detection(ctx, p, id)
	if errors.Is(err, core.ErrNotFound) && cveNumber.MatchString(id) {
		// The list says what that means, and what can be done.
		SeeOther(w, r, address("/detections", url.Values{"q": {strings.ToUpper(id)}}))
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	page := &detectionPage{DetectionDetail: d, ByFeed: d.Row.Origin == core.OriginFeed, Title: cmp.Or(d.Row.Title, d.Row.ID), Found: address("/findings", url.Values{"detection": {d.Row.ID}})}
	page.Packages = core.Visible(strings.Join(d.Row.Packages, ", "), 200)
	if d.Detection != nil && len(d.Detection.Aliases) > 0 {
		page.Also = core.Visible(strings.Join(d.Detection.Aliases, ", "), 200)
	}
	if err := s.detectionBar(ctx, r, page); err != nil {
		return nil, err
	}
	if err := s.detectionHits(ctx, r, page); err != nil {
		return nil, err
	}
	here := "/detections/" + url.PathEscape(d.Row.ID)
	if cveNumber.MatchString(d.Row.ID) {
		page.Each = flawHref(d.Row.ID)
	}
	runs := Tab{Text: "Runs", Href: here + "/runs", Icon: "log", Current: strings.HasSuffix(r.URL.Path, "/runs")}
	if page.Unknown > 0 {
		runs.Attend = num(page.Unknown) + " not known"
	}
	page.Tabs = Tabs{Label: "Parts of this detection", Items: []Tab{{Text: "How it decides", Href: here, Icon: "detections", Current: !runs.Current}, runs}}
	return page, nil
}

// detectionBar is the place among the detections that were studied one by one,
// or among those of the same package.
func (s *Server) detectionBar(ctx context.Context, r *Request, page *detectionPage) error {
	page.Bar = Bar{Back: "/detections", BackText: "Detections", What: "detection"}
	page.Bar.Here = "Studied one by one"
	f := core.DetectionFilter{Origin: core.OriginDetection}
	if page.ByFeed {
		page.Bar.Here = "By version alone"
		if len(page.Row.Packages) == 0 {
			return nil
		}
		pkg := page.Row.Packages[0]
		f = core.DetectionFilter{Query: pkg}
		page.Bar.Back = address("/detections", url.Values{"q": {pkg}})
	}
	list, err := s.opts.Services.Content.Detections(ctx, r.Principal, f, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list.Items, func(d core.DetectionRow) bool { return d.ID == page.Row.ID })
	if i < 0 {
		return nil
	}
	if list.Next == "" {
		page.Bar.Position = num(i+1) + " of " + num(len(list.Items))
	}
	if i > 0 {
		page.Bar.Previous = "/detections/" + url.PathEscape(list.Items[i-1].ID)
	}
	if i+1 < len(list.Items) {
		page.Bar.Next = "/detections/" + url.PathEscape(list.Items[i+1].ID)
	}
	return nil
}

// detectionHits says which machines it hits.
func (s *Server) detectionHits(ctx context.Context, r *Request, page *detectionPage) error {
	services, p, id := s.opts.Services, r.Principal, page.Row.ID
	f := core.FindingFilter{DetectionID: id, States: openStates()}
	counts, err := services.Findings.Count(ctx, p, f)
	if err != nil {
		return err
	}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	n, accepted := map[model.Verdict]int{}, 0
	for _, c := range counts {
		page.N += c.N
		if c.Status == core.FindingOpen {
			n[c.Verdict] += c.N
		} else {
			accepted += c.N
		}
	}
	page.Unknown = n[model.VerdictAffectedExposureUnknown] + n[model.VerdictVersionUnknown] + n[model.VerdictPotential]
	of := " of your " + count(state.Machines, "machine", "machines") + "."
	if state.Machines == 1 {
		of = " of 1 machine."
	}
	switch exposed, versions := n[model.VerdictExposed], n[core.ExposedByVersion]; {
	case page.ByFeed && versions > 0:
		page.Shown, page.Lead = string(core.ExposedByVersion), "Exposed by version on "+num(versions)+of
		page.Text = "Their package has the flaw. Whether an attacker can reach it was not checked."
	case exposed > 0:
		page.Shown, page.Lead = string(model.VerdictExposed), "Exposed on "+num(exposed)+of
		n[model.VerdictExposed] = 0
	case page.N > 0:
		page.Shown, page.Lead = string(model.VerdictAffectedExposureUnknown), "Exposed on none"+of
	default:
		page.Lead = "Found on none" + of
	}
	if !page.ByFeed {
		parts := verdictParts(n, map[bool]string{true: "more ", false: ""}[page.Shown == string(model.VerdictExposed)])
		if accepted > 0 {
			parts = append(parts, plural(accepted, "1 is under an exception", "%s are under an exception"))
		}
		if len(parts) > 0 {
			page.Text = sentence(joinAnd(parts)) + "."
		}
	} else if accepted > 0 {
		page.Text += " " + plural(accepted, "1 is under an exception.", "%s are under an exception.")
	}
	if state.NotChecked > 0 {
		page.Checked = plural(state.NotChecked, "1 machine was not checked in the last scan.", "%s machines were not checked in the last scan.")
	}
	if by := core.Visible(page.Row.AnsweredBy, 60); by != "" {
		// "Found on none" would be about this id alone.
		page.Answer = &Segment{Text: "Open " + by, Href: "/detections/" + url.PathEscape(page.Row.AnsweredBy)}
		if page.N == 0 {
			page.Lead, page.Text = "The detection "+by+" answers for this CVE.", "Both are in the same packages. The machines that have it are listed there, with what their settings say."
			return nil
		}
		page.Text = strings.TrimSpace(page.Text + " This is about packages for which the detection " + by + " has no answer. The other machines are listed there.")
	}
	if page.N == 0 {
		page.Text = strings.TrimSpace(page.Text + " " + cmp.Or(page.Checked, "All of them were checked in the last scan."))
		return nil
	}
	list, err := services.Findings.List(ctx, p, f, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	sortForWork(list.Items)
	if page.ByFeed { // the update says on which machines
		if x := list.Items[0]; x.Fix.Kind == core.FixUpdate {
			page.Update = &Segment{Text: "Open the update", Href: "/fixes/" + x.Fix.Key()}
		}
	}
	return nil
}

// platforms fills the table of the releases.
func (p *detectionPage) platforms() {
	packages := map[string]bool{}
	for _, x := range p.DetectionDetail.Platforms {
		row := x.Row
		out := platformRow{Name: cmp.Or(platformName(core.Fix{Distro: row.Distro, Release: row.Release}.Platform()), core.Visible(row.Package, 60)+", from the web"), Package: core.Visible(row.Package, 100),
			Fixed: Version{Same: core.Visible(row.Fixed, 120)}, Feed: feedName(&row), URL: row.Source.URL, ReadAt: x.ReadAt, Machines: x.Machines, Open: x.Open}
		packages[row.Package] = true
		switch {
		case !x.Listed:
			out.Fixed, out.Says = Version{}, "Not in the data of this platform"
		case row.Status == model.StatusNotAffected:
			out.Says = "Not affected, says the vendor"
		case row.Fixed == "":
			out.NoFix = true
		}
		if row.Distro != "" {
			out.Found = address("/findings", url.Values{"detection": {p.Row.ID}, "platform": {core.Fix{Distro: row.Distro, Release: row.Release}.Platform()}})
		}
		p.Rowed += btoi(x.Listed)
		if x.Machines > 0 {
			p.Released = append(p.Released, out)
		} else {
			p.Rest = append(p.Rest, out)
		}
	}
	slices.SortStableFunc(p.Released, func(a, b platformRow) int { return b.Machines - a.Machines })
	if len(p.Released) == 0 {
		p.Released, p.Rest = p.Rest, nil
	}
	p.Several = len(packages) > 1
	p.Fixes = "A release without a row gives the verdict version unknown, never not affected."
	if !p.Several {
		p.Fixes = "Of the package " + core.Visible(strings.Join(sortedKeys(packages), ""), 100) + ". " + p.Fixes
	}
}

// facts is the side column.
func (p *detectionPage) facts(d core.DetectionDetail) {
	if d.Severity.CVSSv3 != nil {
		p.CVSS, p.CVSSVersion, p.Vector = cvssOf(d.Severity)
	}
	if p.ByFeed {
		review := Pair{Name: "Review", Text: "By no person yet"}
		if d.Row.ApprovedBy != "" {
			review = Pair{Name: "Review", Text: "Batch review by " + core.Visible(d.Row.ApprovedBy, 100), Sub: "No person read this row on its own."}
		}
		p.Trust = []Pair{review, {Name: "Lab test", Text: "No"}}
	} else {
		reviewed := Pair{Name: "Reviewed", Text: "By no person yet"}
		if len(d.Row.ReviewedBy) > 0 {
			reviewed.Text = "By " + core.Visible(strings.Join(d.Row.ReviewedBy, ", "), 200)
		}
		if d.Row.Automatic {
			reviewed = Pair{Name: "Made", Text: core.AutomaticDetection, Sub: "It can find more and never hide anything."}
		}
		lab := Pair{Name: "Lab test", Text: "No"}
		if d.Row.Tier == model.TierT1 {
			lab = Pair{Name: "Lab test", Text: "Yes", Sub: "On vulnerable, fixed and switched-off machines"}
		}
		lower := Pair{Name: "Priority", Text: "Never lowered", Sub: "No person has approved that here"}
		if x := d.Detection; x != nil && x.Validation.MayLower {
			lower = Pair{Name: "Priority", Text: "Lower when not exposed", Sub: "Approved by " + core.Visible(strings.Join(x.Validation.ApprovedBy, ", "), 200)}
		}
		p.Trust = []Pair{reviewed, lab, lower}
	}
	if x := d.First; x != nil {
		p.Content = append(p.Content, Pair{Name: "In use since", Text: "Content " + num(x.Version), Sub: longDay(x.At)})
	}
	if x := d.Changed; x != nil && (d.First == nil || x.Version != d.First.Version) {
		p.Content = append(p.Content, Pair{Name: "Last change", Text: "Content " + num(x.Version), Sub: longDay(x.At)})
	}
}

// cvssOf is the score, the version of the standard, and the vector in pieces
// between which it may break. Older flaws have a vector of version 3.0.
func cvssOf(s model.Severity) (score, version string, vector []string) {
	v := core.Visible(s.Vector, 200)
	version = "3"
	if name, rest, ok := strings.Cut(v, "/"); ok && strings.HasPrefix(name, "CVSS:") {
		version, v = strings.TrimPrefix(name, "CVSS:"), rest
	}
	for v != "" {
		i := strings.IndexByte(v, '/') + 1
		if i == 0 {
			i = len(v)
		}
		vector, v = append(vector, v[:i]), v[i:]
	}
	return oneDecimal(*s.CVSSv3), version, vector
}

// studiedLinks are the checks of a detection with a file of its own.
func studiedLinks(d core.DetectionDetail) []detectionLink {
	x := d.Detection
	pkg := core.Visible(strings.Join(d.Row.Packages, ", "), 100)
	n := len(x.Applicability.Rows)
	first := detectionLink{Name: "Version", Icon: "layers", Asks: "Is a package of " + pkg + " older than the fix?", Reads: []factLine{{Fact: "Installed version", From: "From dpkg, rpm or apk, with every package built from it", Words: true}},
		Says: "The first fixed version for " + count(n, "release", "releases") + ", as the distributions name it.", Href: "#fixed", Link: "All " + num(n)}
	out := []detectionLink{first}
	condition := func(name string, c *model.Condition) detectionLink {
		l := detectionLink{Name: name, Icon: map[bool]string{true: "question", false: "lock"}[name == "Condition"], Asks: firstSentence(c.Description), Reads: factsOf(x.Requires, c.Expr), Expr: c.Expr, Quote: said(c)}
		if len(l.Reads) == 0 {
			l.Nothing = "Nothing else is read."
		}
		return l
	}
	exposed, not := "The version is older", []string{}
	if x.Exposure != nil {
		out = append(out, condition("Condition", x.Exposure))
		exposed += ", the condition holds"
		not = append(not, "the condition does not hold")
	}
	for i := range x.Mitigations {
		name := "Mitigation"
		if len(x.Mitigations) > 1 {
			name += " " + num(i+1)
		}
		out = append(out, condition(name, &x.Mitigations[i].Condition))
	}
	if n := len(x.Mitigations); n > 0 {
		exposed += ", and nothing prevents it"
		not = append(not, plural(n, "the mitigation is in place", "a mitigation is in place"))
	}
	end := detectionLink{Name: "Verdict", Icon: "check", Outs: []outcome{{Verdict: string(model.VerdictExposed), When: exposed}}}
	if len(not) > 0 {
		end.Outs = append(end.Outs, outcome{Verdict: string(model.VerdictAffectedNotExposed), When: "The version is older, and " + strings.Join(not, " or ")},
			outcome{Verdict: string(model.VerdictAffectedExposureUnknown), When: "The version is older, and a value that decides could not be read"})
	}
	if len(x.Probes) > 0 {
		end.Outs = append(end.Outs, outcome{Verdict: string(model.VerdictPotential), When: "Only a web address was looked at, and its banner shows an affected version"})
	}
	end.Outs = append(end.Outs, outcome{Verdict: string(model.VerdictVersionUnknown), When: "There is no row for the release of the machine"})
	return append(out, end)
}

// feedLinks are the checks of a flaw that only the version data has.
func feedLinks(d core.DetectionRow) []detectionLink {
	pkg := core.Visible(strings.Join(d.Packages, ", "), 100)
	return []detectionLink{
		{Name: "Version", Icon: "layers", Asks: "Is a package of " + pkg + " older than the fix?", Reads: []factLine{{Fact: "Installed version", From: "From dpkg, rpm or apk, with every package built from it", Words: true}},
			Says: "The version data of the distributions.", Href: "#fixed", Link: "By platform"},
		{Name: "Condition and mitigation", Icon: "more", Asks: "Not looked at.", Nothing: "Nothing else is read.", Says: "The data says which version is fixed. It does not say when a machine can be attacked."},
		{Name: "Verdict", Icon: "check", Outs: []outcome{{Verdict: string(core.ExposedByVersion), When: "The installed version is older than the fix"}, {Text: "No finding", When: "The version is the fix or newer, or the distribution lists nothing"}}},
	}
}

var fieldOfFact = regexp.MustCompile(`\]\.([a-z_]+)`)

// factsOf are the values that an expression asks for, out of those that the
// detection requests.
func factsOf(requests []model.FactRequest, expr string) []factLine {
	var out []factLine
	units := []string{}
	for _, f := range requests {
		if !asksFor(expr, f) {
			continue
		}
		if f.Fact == model.FactUnit {
			if units = append(units, f.Name); len(units) > 1 {
				continue
			}
		}
		out = append(out, factLine{Fact: requestName(f, expr), From: requestFrom(f)})
	}
	if len(units) > 1 {
		for i := range out {
			if strings.HasPrefix(out[i].Fact, "unit.") {
				out[i].From = "or " + core.Visible(strings.Join(units[1:], ", "), 200)
			}
		}
	}
	return out
}

// asksFor says whether an expression uses the answer to a request:
// proc["sshd"] is the process sshd, and sshd["port"] its settings.
func asksFor(expr string, f model.FactRequest) bool {
	fact := string(f.Fact)
	if f.Fact == model.FactListeners {
		fact = "listening"
	}
	if f.Fact == model.FactInstances { // any_instance("sshd", ...)
		return strings.Contains(strings.ReplaceAll(expr, " ", ""), `_instance("`+f.Name+`"`)
	}
	if name := cmp.Or(f.Path, f.Name); name != "" {
		return strings.Contains(expr, fact+`["`+name+`"`) || strings.Contains(expr, `"`+name+`" in `+fact)
	}
	for at := 0; ; {
		i := strings.Index(expr[at:], fact)
		if i < 0 {
			return false
		}
		at += i
		before := at == 0 || !strings.ContainsRune(`"._`, rune(expr[at-1])) && !isWord(expr[at-1])
		at += len(fact)
		if before && at < len(expr) && strings.IndexByte("[(._", expr[at]) >= 0 {
			return true
		}
	}
}

func isWord(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

// requestName is a request as the name of the fact that comes back.
func requestName(f model.FactRequest, expr string) string {
	name := string(f.Fact)
	if part := cmp.Or(f.Path, f.Name); part != "" {
		name += "." + part
		// Which part of it the expression looks at: ["ssh.service"].enabled.
		if _, after, ok := strings.Cut(expr, `"`+part+`"`); ok {
			if m := fieldOfFact.FindStringSubmatch(after); m != nil && strings.HasPrefix(after, m[0]) {
				name += "." + m[1]
			} else if key := quotedKey.FindStringSubmatch(after); key != nil {
				name += "." + key[1]
			}
		}
	} else if key := quotedKey.FindStringSubmatch(expr[max(strings.Index(expr, name), 0)+min(len(name), len(expr)):]); key != nil && strings.Contains(expr, name+"[") {
		name += "." + key[1]
	}
	return core.Visible(strings.TrimPrefix(name, "kv."), 160)
}

var quotedKey = regexp.MustCompile(`^\]?\["([^"]+)"\]`)

// requestFrom says where the value of a request comes from.
func requestFrom(f model.FactRequest) string {
	switch f.Fact {
	case model.FactUnit:
		return "systemctl"
	case model.FactProc:
		return "Process list"
	case model.FactSSHD:
		return "sshd -T, the settings in effect"
	case model.FactListeners:
		return "ss -H -lntu"
	case model.FactNginx:
		return "nginx configuration, includes followed"
	case model.FactKV:
		return "The file, as pairs of name and value"
	case model.FactFile:
		return "The file, and who may read and change it"
	case model.FactSysctl:
		return "/proc/sys"
	case model.FactProduct:
		return "The program itself, with its version"
	case model.FactInstances:
		return "Processes, units and start scripts"
	}
	return "The machine"
}

// blindSpots are the limits of a detection that follow from what it reads.
func blindSpots(d *model.Detection) []string {
	out := []string{"A firewall or a filter in front of the machine. Exposed means: on the machine nothing prevents it."}
	runtime := false
	for _, f := range d.Requires {
		runtime = runtime || f.Fact == model.FactProc || f.Fact == model.FactListeners || f.Fact == model.FactUnit || f.Fact == model.FactInstances
	}
	if runtime {
		out = append(out, "An image that is read offline has no running processes. A program that is installed but not set to start then gives exposure unknown.")
	}
	return append(out, "A program that was built by hand and is not a package.")
}
