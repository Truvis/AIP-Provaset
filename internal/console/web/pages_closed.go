package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Closed findings: what a scan closed, when, and whether it was in time. What
// left the open list without a fix stands apart.

const (
	// closedPeriod is what the page shows when the address names no period.
	closedPeriod = 30
	// goneDays is how far back the list of what is gone reaches.
	goneDays = 90
	// whyMachine is a choice of the page that is no filter of findings: those
	// of a deleted machine are in no list.
	whyMachine = "machine_removed"
)

// closedRow is one closed finding.
type closedRow struct {
	core.Finding
	Href string
	On   Host
	Now  Version
	When string
	Open int
	// InTime is set when it had a due date and met it, Late is how late it was.
	InTime bool
	Late   string
}

// closedPage is the data of pages/closed.html.
type closedPage struct {
	Sum      *closedSum // of 90 days, whatever the filter says
	Filters  FilterForm
	Findings string // "18 findings"
	What     string // "closed in the last 30 days, the newest first"
	Export   Export
	Rows     []closedRow
	Pager    Pager
	Gone     []core.GoneFinding
	GoneMore bool
	// OnlyGone is set when somebody asked for the findings of deleted machines.
	OnlyGone bool
	Empty    *Empty
	Nothing  bool
	Operator bool
}

func (closedPage) Place() string { return "/findings/closed" }

var closedShortForms = map[string]func(q url.Values, v string){
	"keep":     findingShortForms["keep"],
	"is.owner": findingShortForms["is.owner"],
	"is.closed": func(q url.Values, v string) {
		if day, ok := strings.CutPrefix(v, "since-"); ok {
			day, end, ended := strings.Cut(day, "..")
			if q.Set("closed_since", day); ended {
				q.Set("closed_before", end)
			}
		} else {
			q.Set("closed_within", v)
		}
	},
	"is.why": func(q url.Values, v string) {
		switch v {
		case whyMachine:
			q.Set("why", v)
		case string(core.FindingRetired):
			q.Set("state", v)
		default:
			q.Set("resolution", v)
		}
	},
}

// readClosedQuery reads the query of the list of closed findings.
func readClosedQuery(q url.Values) (findingQuery, error) {
	q = with(q, "why", "")
	out, err := readFindingQuery(q)
	if err != nil {
		return out, err
	}
	closed := []core.FindingState{core.FindingResolved, core.FindingRetired}
	if len(q["state"]) == 0 {
		out.filter.States = closed
	} else if slices.ContainsFunc(out.filter.States, func(s core.FindingState) bool { return !slices.Contains(closed, s) }) {
		return out, core.Invalidf("state", "A closed finding is resolved or retired.")
	}
	if out.filter.ClosedWithin == 0 && out.filter.ClosedSince.IsZero() && out.filter.ClosedBefore.IsZero() {
		out.filter.ClosedWithin = closedPeriod
	}
	out.path = "/findings/closed"
	return out, nil
}

// closedSum is how many findings were closed in 90 days, by what proves it.
type closedSum struct {
	Rows []Pair
	All  string
}

func (s *Server) closedSum(ctx context.Context, r *Request) (*closedSum, error) {
	ask := func(of ...core.Resolution) (core.FindingTotal, error) {
		return s.opts.Services.Findings.Total(ctx, r.Principal, core.FindingFilter{States: []core.FindingState{core.FindingResolved}, ClosedWithin: goneDays, Resolutions: of})
	}
	text := func(t core.FindingTotal) string { return map[bool]string{true: "More than "}[t.More] + num(t.N) }
	out := &closedSum{}
	all, err := ask()
	if err != nil {
		return nil, err
	}
	out.All = text(all)
	for _, x := range []struct {
		name string
		of   []core.Resolution
	}{{"By a fixed version", []core.Resolution{core.ResolvedFixedVersion}}, {"The package is gone", []core.Resolution{core.ResolvedPackageGone}}, {"Another version, older than the flaw", []core.Resolution{core.ResolvedBelowIntroduced}},
		{"The machine runs a newer release", []core.Resolution{core.ResolvedRelease}}, {"The vendor or the detection says so", []core.Resolution{core.ResolvedNotAffected, core.ResolvedOther}}, {"The banner changed, which proves nothing", []core.Resolution{core.ResolvedBanner}}} {
		t, err := ask(x.of...)
		if err != nil {
			return nil, err
		}
		if t.N > 0 {
			q := url.Values{"closed_within": {itoa(goneDays)}}
			for _, k := range x.of {
				q.Add("resolution", string(k))
			}
			out.Rows = append(out.Rows, Pair{Name: x.name, Text: text(t), Href: address("/findings/closed", q)})
		}
	}
	return out, nil
}

func (s *Server) closedList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, closedShortForms); ok {
		SeeOther(w, r, to)
		return nil
	}
	u := r.URL.Query()
	why := u.Get("why")
	if why != "" && why != whyMachine {
		return core.Invalidf("why", "There is no reason %q here.", core.Visible(why, 40))
	}
	q, err := readClosedQuery(u)
	if err != nil {
		return err
	}
	ctx, p, findings := r.Context(), r.Principal, s.opts.Services.Findings
	page := closedPage{Operator: p.Roles.Has(core.RoleOperator), OnlyGone: why == whyMachine}
	if page.Filters, err = s.closedFilters(ctx, r, q, u); err != nil {
		return err
	}
	since := r.Now.AddDate(0, 0, -goneDays)
	gone, err := findings.Gone(ctx, p, since)
	if err != nil {
		return err
	}
	page.Gone, page.GoneMore = gone.Items, gone.More
	if page.OnlyGone {
		page.Gone = slices.DeleteFunc(slices.Clone(page.Gone), func(g core.GoneFinding) bool { return g.Why != core.SpanMachineRemoved })
		n := 0
		for _, g := range page.Gone {
			n += g.N
		}
		page.Findings, page.What = count(n, "finding", "findings"), "left with their machines in the last "+itoa(goneDays)+" days"
		if len(page.Gone) == 0 {
			page.Empty = &Empty{Head: "No finding left with its machine.", Text: "Nobody deleted a machine with open findings in the last " + itoa(goneDays) + " days.", Actions: []Button{{Href: "/findings/closed", Text: "Closed findings"}}}
		}
		return s.Render(w, r, http.StatusOK, "closed", "Closed findings", page)
	}
	if page.Sum, err = s.closedSum(ctx, r); err != nil {
		return err
	}
	total, err := findings.Total(ctx, p, q.filter)
	if err != nil {
		return err
	}
	list, err := findings.List(ctx, p, q.filter, core.SortFindingClosed, core.Descending, r.Page())
	if err != nil {
		return err
	}
	// A finding that is opened from here knows this list.
	place := with(core.EncodeFindingFilter(q.filter), "group", byNothing, "sort", string(core.SortFindingClosed), "order", "desc")
	for _, f := range list.Items {
		page.Rows = append(page.Rows, closedRowOf(r.Now, f, address("/findings/"+f.ID, place)))
	}
	page.Findings, page.What = count(total.N, "finding", "findings"), closedWhen(q.filter)+", the newest first"
	if total.More {
		page.Findings = "More than " + page.Findings
	}
	page.Pager = newPager(r, len(list.Items), list.Next, page.Findings)
	export := func(format string) string {
		return address("/findings/export", with(core.EncodeFindingFilter(q.filter), "format", format))
	}
	page.Export = Export{What: page.Findings, Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}
	if total.N == 0 {
		if page.Empty, err = s.nothingClosed(ctx, r, q, len(page.Filters.Tokens) > 0); err != nil {
			return err
		}
		page.Nothing = page.Empty.Head == "Findings appear after the first scan."
	}
	return s.Render(w, r, http.StatusOK, "closed", "Closed findings", page)
}

func closedRowOf(now time.Time, f core.Finding, href string) closedRow {
	x := closedRow{Finding: f, Href: href, On: newHost(f.Machine.Name, "/machines/"+f.Machine.ID), When: day(now, f.ClosedAt) + ", " + f.ClosedAt.UTC().Format("15:04"), Open: max(days(f.OpenedAt, f.ClosedAt), 0)}
	if days(now, f.ClosedAt) == 0 {
		x.When = "Today, " + f.ClosedAt.UTC().Format("15:04")
	}
	if f.ClosedVersion != "" {
		x.Now = newVersions(f.InstalledVersion, f.ClosedVersion).Fixed
	}
	if !f.DueAt.IsZero() {
		if x.InTime = !f.ClosedAt.After(f.DueAt); !x.InTime {
			x.Late = count(max(days(f.DueAt, f.ClosedAt), 1), "day", "days") + " late"
		}
	}
	return x
}

// closedWhen is the period of a list in words.
func closedWhen(f core.FindingFilter) string {
	switch {
	case !f.ClosedSince.IsZero() && !f.ClosedBefore.IsZero():
		return "closed from " + longSpan(f.ClosedSince, f.ClosedBefore.Add(-time.Second))
	case !f.ClosedBefore.IsZero():
		return "closed before " + longDay(f.ClosedBefore)
	case !f.ClosedSince.IsZero():
		return "closed since " + longDay(f.ClosedSince)
	default:
		return "closed in the last " + count(f.ClosedWithin, "day", "days")
	}
}

func (s *Server) nothingClosed(ctx context.Context, r *Request, q findingQuery, filtered bool) (*Empty, error) {
	nothing, err := s.nothingScanned(ctx, r)
	if err != nil || nothing != nil {
		return nothing, err
	}
	out := &Empty{Head: "No finding was " + closedWhen(q.filter) + ".", Text: "A finding closes when a scan reads the fixed version. After an update, check the machine again."}
	if filtered {
		out.Text = "That is so for this filter. A longer period or fewer filters may show more."
		out.Actions = []Button{{Href: "/findings/closed", Text: "Without a filter"}}
	}
	if f := q.filter; f.ClosedWithin > 0 && f.ClosedWithin < 90 {
		out.Actions = append([]Button{{Href: q.href("closed_within", "90"), Text: "In the last 90 days"}}, out.Actions...)
	}
	out.Actions = append(out.Actions, Button{Href: "/findings", Text: "Open findings"})
	return out, nil
}

// closedFilters is the form above the list. u is what the address says.
func (s *Server) closedFilters(ctx context.Context, r *Request, q findingQuery, u url.Values) (FilterForm, error) {
	owners, err := s.opts.Services.Findings.Owners(ctx, r.Principal)
	if err != nil {
		return FilterForm{}, err
	}
	f := q.filter
	form := FilterForm{Action: "/findings/closed", Text: f.Query, Hint: "Machine, CVE, package", Clear: "/findings/closed"}
	year := "since-" + strconv.Itoa(r.Now.UTC().Year()) + "-01-01"
	period := []string{itoa(f.ClosedWithin)}
	if !f.ClosedSince.IsZero() {
		if period = []string{"since-" + isoDate(f.ClosedSince)}; !f.ClosedBefore.IsZero() {
			period[0] += ".." + isoDate(f.ClosedBefore)
		}
	}
	when := choose(&form, "closed", "is.closed", "Closed", "", []Option{{Value: "7", Text: "In the last 7 days"}, {Value: "30", Text: "In the last 30 days"}, {Value: "90", Text: "In the last 90 days"}, {Value: year, Text: "This year"}}, nil)
	when.Options = when.Options[1:]
	known := false
	for i := range when.Options {
		when.Options[i].Selected = when.Options[i].Value == period[0]
		known = known || when.Options[i].Selected
	}
	if !known {
		when.Options = append(when.Options, Option{Value: period[0], Text: sentence(strings.TrimPrefix(closedWhen(f), "closed ")), Selected: true})
	}
	var verdicts []Option
	for _, v := range core.ShownVerdicts() {
		if v != model.VerdictPotential && v != model.VerdictVersionUnknown {
			verdicts = append(verdicts, Option{Value: string(v), Text: core.VerdictLabel(v)})
		}
	}
	why := slices.Concat(texts(f.Resolutions, func(x core.Resolution) string { return string(x) }))
	if len(u["state"]) == 1 && len(why) == 0 {
		why = u["state"]
	}
	if u.Get("why") != "" {
		why = []string{whyMachine}
	}
	form.Fields = []Field{when, choose(&form, "was", "verdict", "Verdict before", "Any", verdicts, u["verdict"])}
	form.Wider = []Field{
		choose(&form, "why", "is.why", "Why", "Any", []Option{{Value: string(core.ResolvedFixedVersion), Text: "Fixed version read"}, {Value: string(core.ResolvedPackageGone), Text: "Package gone"}, {Value: whyMachine, Text: "Machine removed"}, {Value: string(core.FindingRetired), Text: "Detection retired"}}, why),
		ownerFilter(&form, owners, f), choose(&form, "due", "due_met", "Due date", "Any", []Option{{Value: "true", Text: "In time"}, {Value: "false", Text: "Late"}}, u["due_met"]),
	}
	form.keepRest(u, "q", "closed_within", "closed_since", "closed_before", "verdict", "resolution", "state", "why", "owner", "due_met")
	form.Tokens = s.findingTokens(ctx, r, findingQuery{path: q.path, url: with(u, "why", ""), filter: closedAsked(f, u)})
	if u.Get("why") != "" {
		form.Tokens = append(form.Tokens, Token{Text: "Why: Machine removed", Href: address("/findings/closed", with(u, "why", ""))})
	}
	if len(form.Tokens) > 0 && u.Get("why") == "" {
		form.Save = address("/findings/save-filter", core.EncodeFindingFilter(f))
	}
	return form, nil
}

// closedAsked is the filter without what the page adds by itself, for the
// marks of what somebody has set.
func closedAsked(f core.FindingFilter, u url.Values) core.FindingFilter {
	if u.Get("closed_within") == "" {
		f.ClosedWithin = 0
	}
	return f
}
