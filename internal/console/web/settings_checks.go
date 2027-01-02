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

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Settings, Detection content, Checks: what the content can find. A check of its own was
// written for one flaw or one setting. All others follow from the version data.

// checksPage is the data of settings-checks.html.
type checksPage struct {
	Head    string
	Filters Filters
	Rows    []checkRow
	Foot    Pager
	Of      PageOf // in the place of Foot for a list that is in memory
	Nothing string
	// Missing is a CVE that no check knows: its page says more.
	Missing string
	// Numbers is set when a row of the page has numbers of the last scans.
	Numbers bool
	// Platforms are the systems with version data, under the checks when no filter is set.
	Platforms []platformRow
	// Waiting are files that wait for a review, for who may decide.
	Waiting []waitRow
	Waits   string // "3 files wait for a review, 1 is not ready"
	Off     string // why there is no review
	Export  string
}

func (checksPage) Place() string { return "/settings/content" }
func (checksPage) Alone() bool   { return true }

// reviewsWait counts what somebody can read and decide now, and names the others apart: who
// plans by this number looks for work.
func reviewsWait(list []core.ReviewItem) string {
	ready, unready, rejected := 0, 0, 0
	for _, x := range list {
		switch {
		case x.Rejected():
			rejected++
		case x.Ready:
			ready++
		default:
			unready++
		}
	}
	var words []string
	if ready > 0 {
		words = append(words, plural(ready, "1 file waits for a review", "%s files wait for a review"))
	}
	if unready > 0 {
		words = append(words, plural(unready, "1 is not ready", "%s are not ready"))
	}
	if rejected > 0 {
		words = append(words, plural(rejected, "1 was rejected", "%s were rejected"))
	}
	return joinWords(words)
}

// checkRow is one check in the list. Numbers says that somebody has counted how often it was
// wrong and had no answer, which is done for checks of their own only.
type checkRow struct {
	Href, Title, ID, Looks string
	Waits, Attacked        bool
	Open                   int
	Alarms, NotRead        int
	Numbers                bool
	// See is the check that answers for this CVE, "" for one with an answer of its own.
	See, SeeHref string
}

type platformRow struct {
	Name, Href, Read      string
	Machines, Known, None string
	// NoData is set for a system that has machines here and no version data: only checks of
	// their own look at it.
	NoData bool
	Only   string // what looks at it all the same
}

// waitRow is a file that waits for a person.
type waitRow struct{ Href, Title, ID, State, Sub, Tests, Lint string }

func checkHref(id string) string { return "/settings/content/checks/" + url.PathEscape(id) }

// checkLooks says what a check looks at.
func checkLooks(d core.DetectionRow) string {
	looks := "Version"
	if d.Conditions || d.Mitigations > 0 {
		looks = "Version and setting"
	}
	if d.Probe {
		looks += ", web address"
	}
	return looks
}

func newCheckRow(d core.DetectionRow) checkRow {
	x := checkRow{Href: checkHref(d.ID), Title: title(d.Title, 200), ID: core.Visible(d.ID, 100), Looks: checkLooks(d), Attacked: d.Attacks == core.AttackUsed, Open: d.OpenFindings}
	if x.Title == "" || strings.TrimPrefix(x.Title, model.UnreadTitle) == x.ID {
		x.Title, x.ID = x.ID, core.Visible(strings.Join(d.Packages[:min(len(d.Packages), 3)], ", "), 100)
	}
	if d.Automatic {
		x.Title = model.TitleUnread(x.Title)
	}
	if d.AnsweredBy != "" {
		x.See, x.SeeHref = core.Visible(d.AnsweredBy, 60), checkHref(d.AnsweredBy)
	}
	return x
}

// qualityRow is a check of its own with what the last scans had to say about it.
type qualityRow struct {
	core.DetectionRow
	Failed, Unknown, Alarms int
}

const checksOnPage = 25

// checksQuery reads the address of the list. "st=wait" are the files that wait for a review,
// "q2" is quality: with false alarms, or not read somewhere.
type checksQuery struct {
	filter core.DetectionFilter
	q      url.Values
	wait   bool
	alarms bool
	unread bool
}

func readChecksQuery(r *Request) (out checksQuery, err error) {
	out.q = with(r.URL.Query(), "cursor", "", "from", "", "limit", "", "page", "")
	switch v := out.q.Get("st"); v {
	case "":
	case "wait":
		out.wait = true
	default:
		return out, core.Invalidf("st", "There is no %q to filter by.", core.Visible(v, 40))
	}
	for _, v := range out.q["quality"] {
		switch v {
		case "alarms":
			out.alarms = true
		case "unread":
			out.unread = true
		default:
			return out, core.Invalidf("quality", "There is no %q to filter by.", core.Visible(v, 40))
		}
	}
	out.filter, err = core.ParseDetectionFilter(out.q, "st", "quality")
	return out, err
}

// plain reports whether no filter is set: then the list has the checks of their own.
func (q checksQuery) plain() bool { return len(q.q) == 0 }

func (s *Server) checksShow(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, nil); ok {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readChecksQuery(r)
	if err != nil {
		return err
	}
	ctx, p, content := r.Context(), r.Principal, s.opts.Services.Content
	counts, err := content.Counts(ctx, p, core.DetectionFilter{})
	if err != nil {
		return err
	}
	page := checksPage{Head: count(counts.Studied, "check", "checks") + ", and " + count(counts.All-counts.Studied, "CVE", "CVEs") + " by version alone", Export: address("/reports/data/checks", with(core.EncodeDetectionFilter(q.filter), "format", "csv"))}
	if counts.All == counts.Studied {
		page.Head = count(counts.Studied, "check", "checks")
	}
	reviews := p.Roles.Has(core.RoleReviewer)
	waiting := map[string]bool{}
	if reviews {
		list, err := s.opts.Services.Reviews.List(ctx, p)
		if e := core.AsError(err); e != nil && e.Code == core.CodeNotImplemented {
			page.Off = core.Visible(e.Message, 300)
		} else if err != nil {
			return err
		}
		for _, x := range list {
			waiting[x.DetectionID] = true
			if q.wait {
				page.Waiting = append(page.Waiting, newWaitRow(x))
			}
		}
		page.Waits = reviewsWait(list)
	}
	covered, err := content.Coverage(ctx, p)
	if err != nil {
		return err
	}
	page.Filters = s.checksFilters(covered, q, reviews)
	if q.wait {
		if !reviews {
			return core.Forbiddenf("Your account does not have the role for this. It needs reviewer.")
		}
		if len(page.Waiting) == 0 && page.Off == "" {
			page.Off = "No file waits for a review"
		}
		return s.Render(w, r, http.StatusOK, "settings-checks", "Checks", page)
	}
	quality, err := s.qualityOf(ctx, r)
	if err != nil {
		return err
	}
	numbers := map[string]qualityRow{}
	for _, x := range quality {
		numbers[x.ID] = x
	}
	add := func(d core.DetectionRow) {
		x := newCheckRow(d)
		if n, ok := numbers[d.ID]; ok {
			page.Numbers, x.Numbers, x.Alarms, x.NotRead = true, true, n.Alarms, n.Failed+n.Unknown
		}
		x.Waits = waiting[d.ID]
		page.Rows = append(page.Rows, x)
	}
	if q.alarms || q.unread { // what nobody but this page counts
		var rows []core.DetectionRow
		for _, x := range quality {
			if (!q.alarms || x.Alarms > 0) && (!q.unread || x.Failed+x.Unknown > 0) && (q.filter.Query == "" || strings.Contains(strings.ToLower(x.ID+" "+x.Title), strings.ToLower(q.filter.Query))) {
				rows = append(rows, x.DetectionRow)
			}
		}
		at := pageNumber(r.URL.Query())
		from := min((at-1)*checksOnPage, len(rows))
		for _, d := range rows[from:min(from+checksOnPage, len(rows))] {
			add(d)
		}
		page.Of = listQuery{path: "/settings/content/checks", q: r.URL.Query()}.pageOf(at, checksOnPage, len(page.Rows), len(rows))
	} else {
		f := q.filter
		if q.plain() {
			f.Origin = core.OriginDetection
		}
		n, err := content.Counts(ctx, p, f)
		if err != nil {
			return err
		}
		limit := r.Page()
		limit.Limit = cmp.Or(limit.Limit, checksOnPage)
		list, err := content.Detections(ctx, p, f, limit)
		if err != nil {
			return err
		}
		for _, d := range list.Items {
			add(d)
		}
		page.Foot = newPager(r, len(list.Items), list.Next, count(n.All, "check", "checks"))
	}
	if len(page.Rows) == 0 {
		page.Nothing = "/settings/content/checks"
		if m := cveNumber.FindStringSubmatch(q.filter.Query); m != nil {
			page.Missing = strings.ToUpper(m[1])
		}
	}
	if q.plain() {
		s.platformRows(r, covered, &page)
	}
	return s.Render(w, r, http.StatusOK, "settings-checks", "Checks", page)
}

// platformRows are the systems with version data, those of the machines here first.
func (s *Server) platformRows(r *Request, c core.Coverage, page *checksPage) {
	for _, x := range c.Without {
		page.Platforms = append(page.Platforms, platformRow{Name: core.Visible(systemName(x.System), 100), Machines: num(x.Machines), NoData: true, Only: map[bool]string{true: "No data. Only " + count(x.Studied, "check looks", "checks look") + " at it", false: "No data, and no check looks at it"}[x.Studied > 0]})
	}
	for _, x := range c.Platforms {
		row := platformRow{Name: platformName(x.Platform), Href: address("/settings/content/checks", url.Values{"platform": {x.Platform}}), Read: dueDay(r.Now, x.ReadAt), Machines: num(x.Machines), Known: num(x.FixKnown)}
		if x.NoFix != nil {
			row.None = num(*x.NoFix)
		}
		page.Platforms = append(page.Platforms, row)
	}
}

func (s *Server) checksFilters(c core.Coverage, q checksQuery, reviews bool) Filters {
	l := listQuery{path: "/settings/content/checks", q: q.q}
	one := func(g FilterGroup) FilterGroup { g.One = true; return g }
	out := Filters{Action: l.path, Clear: l.path, Find: &Find{"q", q.q.Get("q")}, Groups: []FilterGroup{
		one(l.group("Looks at", "conditions", [2]string{"false", "Version"}, [2]string{"true", "Version and setting"})),
		one(l.group("On your machines", "found", [2]string{"true", "Open here"}, [2]string{"false", "Not open"})),
		one(l.group("Severity", "severity", [2]string{"critical", "Critical"}, [2]string{"high", "High"}, [2]string{"medium", "Medium"}, [2]string{"low", "Low"})),
		one(l.group("Read by a person", "reviewed", [2]string{"true", "Yes"}, [2]string{"false", "Nobody yet"})),
		l.group("Quality", "quality", [2]string{"alarms", "With false alarms"}, [2]string{"unread", "Could not read"})}}
	if reviews {
		out.Groups = append(out.Groups, one(l.group("Review", "st", [2]string{"wait", "Waits for a review"})))
	}
	var platforms [][2]string
	for _, x := range c.Platforms {
		if x.Machines > 0 || q.filter.Platform == x.Platform {
			platforms = append(platforms, [2]string{x.Platform, platformName(x.Platform)})
		}
	}
	if len(platforms) > 0 {
		out.Groups = append(out.Groups, one(l.group("System", "platform", platforms...)))
	}
	out.Tokens = l.tokens(out.Groups)
	out.N = len(out.Tokens)
	// What has no box stays in the address, and its small button takes it away.
	for _, name := range sortedKeys(q.q) {
		switch v := core.Visible(q.q.Get(name), 60); {
		case slices.ContainsFunc(out.Groups, func(g FilterGroup) bool {
			return g.Name == name && slices.ContainsFunc(g.Choices, func(c Choice) bool { return c.On })
		}):
		case name == "q":
			out.Tokens = append(out.Tokens, Token{"“" + v + "”", l.with(name)})
		default:
			words := sentence(name) + ": " + v
			switch {
			case name == "origin" && v == string(core.OriginFeed):
				words = "By version alone"
			case name == "origin":
				words = "Checks of their own"
			case name == "kev" && v == "true":
				words = "On the CISA list"
			case name == "automatic" && v == "true":
				words = "Daily checks"
			case name == "platform":
				words = platformName(v)
			case name == "attacks":
				words = core.AttackLabel(core.Attack(v))
			}
			out.Keep = append(out.Keep, Hidden{name, q.q.Get(name)})
			out.Tokens = append(out.Tokens, Token{words, l.with(name)})
		}
	}
	return out
}

// ---------- one check ----------

// checkPage is the data of settings-check.html.
type checkPage struct {
	ID, Title, Sub string
	Severity       model.Level
	Attacked       bool
	Text           string
	// Review leads to its file when that waits for a person.
	Review string
	// Answer is the check that answers for this CVE.
	Answer *Segment
	Looks  []lookRow
	// Machines are those with an answer, Silent how many were not scanned.
	Machines []checkMachine
	N        int
	Foot     Pager
	Silent   int
	Every    string // the page with the answer of every machine
	Facts    []Pair
	Fixed    []fixedRow
	FixedN   int
	Sources  []Segment
	// Unread is the mark of a check that nobody has read, and Claims that it alone says that
	// attackers use the flaw. Its addresses are text then, so that nobody follows one by chance.
	Unread string
	Claims bool
	Wrong  string // the public form for a check that is wrong
}

func (*checkPage) Place() string { return "/settings/content" }
func (*checkPage) Alone() bool   { return true }

// lookRow is one thing that a check looks at, and how it is read. Code says that How is a
// command or the name of a setting.
type lookRow struct {
	Needs string
	How   []lookHow
}

type lookHow struct {
	Text string
	Code bool
}

type checkMachine struct {
	Name, Href, Why, Read string
	Answer                core.Answer
	Code                  bool
	Pill                  string
}

type fixedRow struct {
	System, Package, Fixed, Note, Href string
	Machines                           int
}

const fixedRows = 12

func (s *Server) checkShow(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	if id == "" || len(id) > 200 {
		return core.NotFoundf("There is no such check.")
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	d, err := services.Content.Detection(ctx, p, id)
	if errors.Is(err, core.ErrNotFound) && cveNumber.MatchString(id) {
		SeeOther(w, r, "/cve/"+strings.ToUpper(strings.TrimSpace(id))) // the page of a CVE says that nobody knows it yet
		return nil
	}
	if err != nil {
		return err
	}
	row := newCheckRow(d.Row)
	page := &checkPage{ID: d.Row.ID, Title: strings.TrimPrefix(row.Title, model.UnreadTitle), Sub: row.ID, Severity: d.Row.Severity, Attacked: row.Attacked, Text: core.Visible(d.Summary, 1000)}
	if d.Row.Automatic && d.Detection != nil && page.Title == page.ID { // its own words, which stand here alone
		page.Title, page.Sub = title(d.Detection.Title, 200), page.ID
	}
	if d.Detection != nil && len(d.Detection.Aliases) > 0 {
		page.Sub += ", " + core.Visible(strings.Join(d.Detection.Aliases, ", "), 200)
	}
	if d.Row.Automatic {
		page.Unread, page.Claims = core.AutomaticDetection, d.Row.SaysExploited
	}
	if d.Row.Origin == core.OriginDetection {
		page.Wrong = wrongCheck(d.Row.ID)
	}
	if row.See != "" {
		page.Answer = &Segment{Text: row.See, Href: row.SeeHref}
	}
	if core.IsCVE(d.Row.ID) {
		page.Every = "/cve/" + d.Row.ID
	}
	if p.Roles.Has(core.RoleReviewer) {
		if list, err := services.Reviews.List(ctx, p); err == nil && slices.ContainsFunc(list, func(x core.ReviewItem) bool { return x.DetectionID == d.Row.ID }) {
			page.Review = "/settings/content/review/" + url.PathEscape(d.Row.ID)
		}
	}
	page.Looks = looksOf(d)
	if err := s.checkMachines(ctx, r, page); err != nil {
		return err
	}
	page.facts(d)
	for _, x := range d.Platforms {
		if !x.Listed {
			continue
		}
		f := fixedRow{System: cmp.Or(platformName(core.Fix{Distro: x.Row.Distro, Release: x.Row.Release}.Platform()), "Any system"), Package: core.Visible(x.Row.Package, 100), Fixed: core.Visible(x.Row.Fixed, 120), Machines: x.Machines}
		if !d.Row.Automatic || !x.ReadAt.IsZero() { // a row of its own, or one of the version data
			f.Href, _ = core.SafeLink(x.Row.Source.URL)
		}
		switch {
		case x.Row.Status == model.StatusNotAffected:
			f.Fixed, f.Note = "", "Not affected, says the maker"
		case f.Fixed == "":
			f.Note = "No fix yet"
		}
		// An automatic check and the version data mostly say the same, and one line is enough.
		if i := slices.IndexFunc(page.Fixed, func(y fixedRow) bool {
			return y.System == f.System && y.Package == f.Package && y.Fixed == f.Fixed && y.Note == f.Note
		}); i >= 0 {
			page.Fixed[i].Href, page.Fixed[i].Machines = cmp.Or(page.Fixed[i].Href, f.Href), max(page.Fixed[i].Machines, f.Machines)
			continue
		}
		page.Fixed = append(page.Fixed, f)
	}
	slices.SortStableFunc(page.Fixed, func(a, b fixedRow) int { return b.Machines - a.Machines })
	if page.FixedN = len(page.Fixed); r.URL.Query().Get("all") == "" {
		page.Fixed = page.Fixed[:min(len(page.Fixed), fixedRows)]
	}
	for _, x := range d.References {
		if d.Row.Automatic {
			page.Sources = append(page.Sources, Segment{Text: core.Visible(x.URL, 300)})
		} else if link, ok := core.SafeLink(x.URL); ok {
			page.Sources = append(page.Sources, Segment{Text: core.Visible(siteOf(x.URL), 200), Href: link})
		}
	}
	return s.Render(w, r, http.StatusOK, "settings-check", page.Title, page)
}

// wrongCheck is the public form for a check that says something wrong, with the number of the flaw
// and nothing of this console in it.
func wrongCheck(id string) string {
	q := url.Values{"template": {"wrong-check.yml"}}
	if core.IsCVE(id) {
		q.Set("flaw", id)
	}
	return brand.Repository + "/issues/new?" + q.Encode()
}

// checkMachines are the machines that the check has something to say about, those of which
// nobody knows among them.
func (s *Server) checkMachines(ctx context.Context, r *Request, page *checkPage) error {
	p, services := r.Principal, s.opts.Services
	f := core.FindingFilter{DetectionID: page.ID, States: openStates()}
	counts, err := services.Findings.Count(ctx, p, f)
	if err != nil {
		return err
	}
	for _, c := range counts {
		page.N += c.N
	}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	page.Silent = state.NotChecked
	list, err := services.Findings.List(ctx, p, f, core.SortFindingUrgency, core.Descending, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: checksOnPage})
	if err != nil {
		return err
	}
	for _, x := range list.Items {
		row := checkMachine{Name: core.Visible(x.Machine.Name, core.MaxMachineName), Href: machineHref(x.Machine.ID), Answer: x.Answer(), Why: core.Visible(x.InstalledVersion, 120), Code: x.InstalledVersion != ""}
		if !x.LastSeenAt.IsZero() {
			row.Read = sentence(moment(r.Now, x.LastSeenAt))
		}
		if d, err := services.Findings.Get(ctx, p, x.ID); err == nil {
			conditions := core.ConditionsOf(d.Finding, d.Result, d.Detection, "", d.Conditions)
			if a := core.Explain(d.Finding, conditions); a.Answer == row.Answer && a.Why != "" {
				row.Why = core.Visible(a.Why, 200)
				row.Code = slices.ContainsFunc(conditions, func(c core.AppliesCondition) bool { return c.Code && c.Read == a.Why })
			}
		} else if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		switch x.Status {
		case core.FindingAccepted:
			row.Pill = "Accepted"
		case core.FindingFalseAlarm:
			row.Pill = "False alarm"
		}
		page.Machines = append(page.Machines, row)
	}
	page.Foot = newPager(r, len(list.Items), list.Next, count(page.N, "machine", "machines"))
	return nil
}

// facts say who stands behind the check.
func (p *checkPage) facts(d core.DetectionDetail) {
	if d.Row.Origin == core.OriginFeed {
		by := Pair{Name: "Approved by", Text: "Nobody yet", Sub: "the version data as a whole"}
		if d.Row.ApprovedBy != "" {
			by.Text = core.Visible(d.Row.ApprovedBy, 100)
		}
		p.Facts = []Pair{by}
	} else {
		by := Pair{Name: "Approved by", Text: "Nobody yet"}
		if len(d.Row.ReviewedBy) > 0 {
			by.Text = core.Visible(strings.Join(d.Row.ReviewedBy, ", "), 200)
		}
		if d.Row.Automatic {
			by = Pair{Name: "Made", Text: core.AutomaticDetection}
		}
		p.Facts = []Pair{by}
		if !d.Row.Automatic {
			p.Facts = append(p.Facts, Pair{Name: "Tried in the lab", Text: map[bool]string{true: "Yes", false: "No"}[d.Row.Tier == model.TierT1]})
		} else if d.Detection != nil && len(d.Detection.Validation.Fixtures) > 0 {
			// Its tier says that nobody has looked at the proof, and not that there is none.
			p.Facts = append(p.Facts, Pair{Name: "Tried in the lab", Text: "By the program that made it", Sub: "on " + count(len(d.Detection.Validation.Fixtures), "machine", "machines")})
		}
	}
	if x := d.First; x != nil {
		p.Facts = append(p.Facts, Pair{Name: "Since", Text: longDay(x.At), Sub: "version " + num(x.Version)})
	}
	if x := d.Changed; x != nil && (d.First == nil || x.Version != d.First.Version) {
		p.Facts = append(p.Facts, Pair{Name: "Changed", Text: longDay(x.At), Sub: "version " + num(x.Version)})
	}
}

// looksOf are the things that a check looks at, in the order in which they decide.
func looksOf(d core.DetectionDetail) []lookRow {
	pkg := core.Visible(strings.Join(d.Row.Packages[:min(len(d.Row.Packages), 3)], ", "), 100)
	version := lookRow{Needs: "The fix is missing", How: []lookHow{{Text: strings.TrimSpace("The installed version of " + cmp.Or(pkg, "the program"))}}}
	x := d.Detection
	if x == nil {
		return []lookRow{version}
	}
	out := []lookRow{version}
	add := func(c *model.Condition) {
		row := lookRow{Needs: cmp.Or(core.Visible(c.Met, 200), firstSentence(c.Description))}
		for _, f := range factsOf(x.Requires, c.Expr) {
			row.How = append(row.How, lookHow{Text: f.Fact, Code: true}, lookHow{Text: f.From})
		}
		out = append(out, row)
	}
	if x.Exposure != nil {
		add(x.Exposure)
	}
	for i := range x.Mitigations {
		m := &x.Mitigations[i]
		row := lookRow{Needs: "Nothing prevents it: " + cmp.Or(core.Visible(m.Setting, 200), firstSentence(m.Description))}
		for _, f := range factsOf(x.Requires, m.Expr) {
			row.How = append(row.How, lookHow{Text: f.Fact, Code: true}, lookHow{Text: f.From})
		}
		out = append(out, row)
	}
	if len(x.Probes) > 0 {
		out = append(out, lookRow{Needs: "A web address shows an old version", How: []lookHow{{Text: "The header of one answer"}}})
	}
	return out
}

// factLine is a value that a check asks for.
type factLine struct{ Fact, From string }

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

// ---------- numbers and files ----------

// openVerdicts are the answers that say that nobody knows.
var openVerdicts = []model.Verdict{model.VerdictVersionUnknown, model.VerdictAffectedExposureUnknown, model.VerdictPotential}

// qualityOf reads the numbers of the detections that were studied one by one, those
// with something to look at first.
func (s *Server) qualityOf(ctx context.Context, r *Request) (rows []qualityRow, err error) {
	p, services := r.Principal, s.opts.Services
	own, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.DetectionRow], error) {
		return services.Content.Detections(ctx, p, core.DetectionFilter{Origin: core.OriginDetection}, pg)
	})
	if err != nil {
		return nil, err
	}
	failed, err := services.Scans.FailedDetections(ctx, p)
	if err != nil {
		return nil, err
	}
	unknown := map[string]int{}
	groups, err := services.Groups.Findings(ctx, p, core.GroupQuery{By: core.ByDetection, Open: []string{}, Numbers: true, Filter: core.FindingFilter{States: openStates()[:1], Verdicts: openVerdicts, Origin: core.OriginDetection}}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	for _, g := range groups.Items {
		unknown[g.Key] = g.Findings
	}
	start, err := services.Start.Page(ctx, p, core.StartQuery{View: core.StartSecurity, Blocks: []core.BlockID{core.BlockContent}})
	if err != nil {
		return nil, err
	}
	alarms := map[string]int{}
	for _, b := range start.Blocks {
		if b.Content != nil {
			for _, x := range b.Content.FalseAlarms {
				alarms[x.DetectionID] = x.N
			}
		}
	}
	for _, d := range own {
		rows = append(rows, qualityRow{DetectionRow: d, Failed: failed[d.ID], Unknown: unknown[d.ID], Alarms: alarms[d.ID]})
	}
	slices.SortStableFunc(rows, func(a, b qualityRow) int {
		return cmp.Or(b.Failed-a.Failed, b.Alarms-a.Alarms, b.Unknown-a.Unknown, strings.Compare(b.ID, a.ID))
	})
	return rows, nil
}

// qualityFile writes one of the two lists of the page as a file: the detections with
// their numbers, or the packages that nothing can be compared with.
func (s *Server) qualityFile(w http.ResponseWriter, r *Request) error {
	format, q, err := exportQuery(r)
	if err != nil {
		return err
	}
	for name := range q {
		if name != "list" {
			return core.Invalidf(name, "This list has no filter %q.", core.Visible(name, 40))
		}
	}
	switch list := q.Get("list"); list {
	case "", "detections":
		return exportList(s, w, r, exportFile[qualityRow]{name: "quality", sheet: "Detections", format: format, action: core.ActionContentExport, filter: "quality",
			columns: []string{"detection", "title", "failed_on", "not_known_on", "false_alarms_30_days", "reviewed_by_a_person", "lab_test"},
			list: func(ctx context.Context, _ core.Page) (core.List[qualityRow], error) {
				rows, err := s.qualityOf(ctx, r)
				return core.List[qualityRow]{Items: rows}, err
			},
			row: func(x qualityRow) []any {
				return []any{x.ID, x.Title, x.Failed, x.Unknown, x.Alarms, x.Reviewed, x.Tier == model.TierT1}
			}})
	case "packages":
		return exportList(s, w, r, exportFile[core.PackageGap]{name: "packages-without-data", sheet: "Packages", format: format, action: core.ActionContentExport, filter: "packages without data",
			columns: []string{"package", "why", "machines", "first_machines"},
			list: func(ctx context.Context, _ core.Page) (core.List[core.PackageGap], error) {
				gaps, err := s.opts.Services.Machines.WithoutData(ctx, r.Principal)
				return core.List[core.PackageGap]{Items: gaps.Packages}, err
			},
			row: func(x core.PackageGap) []any {
				var names []string
				for _, m := range x.First {
					names = append(names, m.Name)
				}
				return []any{x.Package, x.Reason, x.Machines, strings.Join(names, ", ")}
			}})
	}
	return core.Invalidf("list", "The lists are detections and packages.")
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
			return []any{d.ID, d.Title, strings.Join(d.Packages, ", "), string(d.Severity), d.KEV, strings.ToLower(checkLooks(d)), strings.Join(d.Platforms, ", "), d.OpenFindings, strings.Join(d.ReviewedBy, ", "), d.ApprovedBy, string(d.Tier)}
		}})
}
