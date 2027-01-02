package web

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Reports: the list, one report, its files. The form that makes one is in
// pages_report_form.go, templates, brands and planned reports in
// pages_report_library.go.

// reportsPage is the data of pages/reports.html.
type reportsPage struct {
	// Many is set when more columns are shown than fit with their usual width.
	Many     bool
	Operator bool
	Filters  FilterForm
	Total    int
	Next     []planLink
	Plans    int
	Columns  *Columns
	Head     []Column
	Rows     []reportRow
	Pager    Pager
	Empty    *Empty
	// Nothing is set while there is no report at all.
	Nothing bool
	Note    *undelivered
	Kept    int
	List    string
	// Sub says how the reports of the page stand, Basket is what the reader has
	// collected.
	Sub    string
	Basket int
}

// planLink is a planned report beside the list.
type planLink struct{ Day, Name, Href, When string }

// undelivered is a report that somebody did not get.
type undelivered struct {
	Title, Who string
	At         time.Time
	Error      string
	Href       string
}

// reportRow is one report in the list, or one run with a report for each
// owner.
type reportRow struct {
	core.Report
	Pick, Href, Title, Label string
	Cells                    []reportCell
	// Run is the address of the reports of a run, RunN their number.
	Run  string
	RunN int
	// Kind is the type below the title, Missed says that somebody did not get it.
	Kind, Missed string
}

type reportCell struct {
	Name, Label, Class, Text string
	Href, Title              string
	Late                     bool
}

// reportColumns are the columns that can be chosen, with their width. The name
// of the report and its files are always there.
var reportListColumns = []struct{ name, label, class, cell string }{
	{"type", "Type", "w-152 lo", "lo"}, {"covers", "Covers", "w-152", ""}, {"period", "Period", "w-136", "nw"}, {"made", "Made (UTC)", "w-128", "nw"}, {"by", "By", "w-72 lo", "nw"}, {"kept", "Kept until", "w-104", ""}, {"brand", "Brand", "w-128", ""}, {"pages", "Pages", "w-56", "r"},
}

// The type stands below the title, so its column is not one of the usual ones.
var usualReportColumns = []string{"covers", "period", "made", "by"}

const (
	whoPlanned = "planned"
	runPrefix  = "run-"
)

// readReportFilter reads the filter of the list, for the page and for the
// API.
func readReportFilter(q url.Values, now time.Time) (core.ReportFilter, error) {
	var f core.ReportFilter
	var problems core.Problems
	for name, values := range q {
		v := strings.TrimSpace(values[0])
		if v == "" || slices.Contains(core.PageParameters(), name) {
			continue
		}
		switch name {
		case "q":
			f.Query = v
		case "type":
			if f.Type = core.ReportType(v); !slices.Contains(core.AllReportTypes(), f.Type) {
				problems.Addf("type", "There is no type of report %q.", core.Visible(v, 40))
			}
		case "covers":
			if f.Covers = core.ReportCover(v); !slices.Contains(core.ReportCovers(), f.Covers) {
				problems.Addf("covers", "A report covers all machines, an owner, a tag or a machine.")
			}
		case "by":
			if v == whoPlanned {
				yes := true
				f.Planned = &yes
			} else {
				f.By = v
			}
		case "plan":
			if f.PlanID = v; !core.ValidID(v) {
				problems.Addf("plan", "This is no planned report.")
			}
		case "since":
			today := core.DayOf(now).Time()
			switch v {
			case "7":
				f.Since = today.AddDate(0, 0, -6)
			case "30":
				f.Since = today.AddDate(0, 0, -29)
			case "year":
				f.Since = time.Date(today.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
			default:
				problems.Addf("since", "Choose 7, 30 or year.")
			}
		case "run":
			ms, err := strconv.ParseInt(v, 10, 64)
			if err != nil || ms <= 0 {
				problems.Addf("run", "This is no run of a report.")
				continue
			}
			f.Run = time.UnixMilli(ms).UTC()
		default:
			problems.Addf(name, "The list of reports has no filter %q.", core.Visible(name, 40))
		}
	}
	return f, problems.Err()
}

func (s *Server) reportList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, nil); ok {
		SeeOther(w, r, to)
		return nil
	}
	ctx, p, reports, q := r.Context(), r.Principal, s.opts.Services.Reports, r.URL.Query()
	// The types of design A, which links already name ("All data" has every old export). Until
	// its page of the reports is built, the nearest type of today opens.
	if near := map[string]string{"data": "technical", "work": "remediation"}[q.Get("type")]; near != "" {
		to := "/reports"
		if s.mayOpen(p, "/reports/new") {
			to = "/reports/new?type=" + near
		}
		SeeOther(w, r, to)
		return nil
	}
	f, err := readReportFilter(q, r.Now)
	if err != nil {
		return err
	}
	f.OnePerRun = f.Run.IsZero()
	page := reportsPage{Operator: p.Roles.Has(core.RoleOperator), Kept: s.opts.ReportDays, List: q.Encode()}
	list, err := reports.Find(ctx, p, f, r.Page())
	if err != nil {
		return err
	}
	if page.Total, err = reports.Count(ctx, p, f); err != nil {
		return err
	}
	if page.Total == 0 {
		n, err := reports.Count(ctx, p, core.ReportFilter{})
		if err != nil {
			return err
		}
		if n == 0 {
			page.Nothing = true
			page.Empty = &Empty{Icon: "reports", Head: "There is no report yet", Text: "A report is a frozen answer: it keeps the numbers of the moment when it is made, so that you can compare and hand over. "}
			if page.Operator {
				page.Empty.Text += "Most people start with one of these."
				for i, x := range []struct {
					t    core.ReportType
					icon string
				}{{core.ReportExecutive, "manage"}, {core.ReportRemediation, "fixes"}, {core.ReportCoverage, "eye"}} {
					page.Empty.Actions = append(page.Empty.Actions, Button{Href: "/reports/new?type=" + string(x.t), Text: core.ReportTypeLabel(x.t), Icon: x.icon, Main: i == 0})
				}
			} else {
				page.Empty.Text += "Somebody with the role operator can make one."
			}
			return s.Render(w, r, http.StatusOK, "reports", "Reports", page)
		}
		page.Empty = &Empty{Head: "No report fits these filters.", Text: "There " + map[bool]string{true: "is 1 report", false: "are " + num(n) + " reports"}[n == 1] + " in all.", Actions: []Button{{Href: "/reports", Text: "Clear all"}}}
	}
	if err := s.reportFilters(ctx, r, &page, q); err != nil {
		return err
	}
	chosen := q["columns"]
	if len(chosen) == 0 {
		chosen = usualReportColumns
	}
	page.Head = []Column{{Text: "Report"}}
	if page.Operator {
		page.Head = append([]Column{{Pick: true}}, page.Head...)
	}
	keep := with(q, "columns", "", "cursor", "", "from", "")
	page.Columns = &Columns{Action: "/reports", Keep: hiddenOf(keep)}
	for _, c := range reportListColumns {
		on := contains(chosen, c.name)
		page.Columns.Choices = append(page.Columns.Choices, Option{Value: c.name, Text: strings.TrimSuffix(c.label, " (UTC)"), Selected: on})
		if on {
			page.Head = append(page.Head, Column{Text: c.label, Cell: c.cell})
		}
	}
	page.Head = append(page.Head, Column{Text: "Files"})
	brands := map[string]string{}
	if contains(chosen, "brand") && page.Operator {
		all, err := s.allBrands(r)
		if err != nil {
			return err
		}
		for _, b := range all {
			brands[b.ID] = b.Name
		}
	}
	missed, err := s.notDelivered(r, list.Items)
	if err != nil {
		return err
	}
	if page.Operator {
		if b, err := reports.Basket(ctx, p); err == nil {
			page.Basket = len(b.Items)
		} else if e := core.AsError(err); e == nil || e.Code != core.CodeForbidden { // a token has none
			return err
		}
	}
	page.Sub = reportsStand(list.Items)
	for _, x := range list.Items {
		row := s.reportRow(r, x, chosen, brands)
		if n := missed[x.CreatedAt]; n > 0 && (x.Definition.PerOwner && f.OnePerRun) {
			row.Missed = num(n) + " not delivered"
		} else if missed[x.CreatedAt] > 0 && !x.Definition.PerOwner {
			row.Missed = "Not delivered to everybody"
		}
		if x.Definition.PerOwner && f.OnePerRun && f.Query == "" {
			if row.RunN, err = reports.Count(ctx, p, core.ReportFilter{Run: x.CreatedAt}); err != nil {
				return err
			}
			if row.RunN > 1 {
				ms := strconv.FormatInt(x.CreatedAt.UnixMilli(), 10)
				row.Run, row.Pick = "/reports?run="+ms, runPrefix+ms
				row.Kind += ", " + num(row.RunN) + " reports"
				row.Href, row.Title = row.Run, core.Visible(x.Definition.Title, 300)
				row.Label = "Select the " + num(row.RunN) + " reports " + row.Title + ", " + sentence(moment(r.Now.UTC(), x.CreatedAt))
				for i := range row.Cells {
					if row.Cells[i].Name == "covers" {
						row.Cells[i].Text = "Each owner"
					}
				}
			}
		}
		page.Rows = append(page.Rows, row)
	}
	page.Pager = newPager(r, len(list.Items), list.Next, count(page.Total, "report", "reports"))
	if page.Note, err = s.lastUndelivered(r); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "reports", "Reports", page)
}

// reportRow puts one report into the cells of the list.
func (s *Server) reportRow(r *Request, x core.Report, columns []string, brands map[string]string) reportRow {
	d := x.Definition
	made := sentence(moment(r.Now.UTC(), x.CreatedAt))
	row := reportRow{Report: x, Pick: x.ID, Href: "/reports/" + x.ID, Title: core.Visible(d.Title, 300), Kind: core.ReportTypeLabel(d.Type)}
	if d.Type == core.ReportCustom {
		row.Kind += ", " + count(len(d.Items), "part", "parts")
	}
	if x.Owner != "" {
		row.Title += ", " + core.Visible(x.Owner, 100)
	}
	row.Label = "Select " + row.Title + ", " + made
	machines := 0
	if x.Outline != nil {
		machines = x.Outline.Machines
	}
	for _, c := range reportListColumns {
		if !contains(columns, c.name) {
			continue
		}
		cell := reportCell{Name: c.name, Label: c.label, Class: c.cell}
		switch c.name {
		case "type":
			cell.Text = core.ReportTypeLabel(d.Type)
		case "covers":
			cell.Text = reportCovers(d, x.Owner, machines)
		case "period":
			cell.Text = reportPeriod(r.Now, x)
		case "made":
			cell.Text = made
		case "by":
			switch {
			case x.PlanID != "" && r.Principal.Roles.Has(core.RoleOperator):
				cell.Text, cell.Href = "Planned", "/reports/plans/"+x.PlanID
			case x.PlanID != "" || x.Trigger == core.TriggerSchedule:
				cell.Text = "Planned"
			default:
				cell.Text = core.Visible(cmp.Or(x.RequestedBy.DisplayName, x.RequestedBy.Name), 60)
			}
		case "kept":
			if cell.Text = day(r.Now, x.ExpiresAt); x.Keep {
				cell.Text = "Without end"
			}
		case "brand":
			cell.Text = cmp.Or(core.Visible(brands[d.BrandID], 60), map[bool]string{true: "None"}[d.BrandID == ""])
		case "pages":
			if x.Outline != nil && x.Outline.Pages > 0 {
				cell.Text = num(x.Outline.Pages)
			}
		}
		row.Cells = append(row.Cells, cell)
	}
	return row
}

// FileMark is the state of a report that has no files yet, nil for one that
// has them.
func (x reportRow) FileMark() *Mark {
	switch x.State {
	case core.ReportQueued:
		return &Mark{Text: "Waits to be made", Icon: "clock"}
	case core.ReportRunning:
		return &Mark{Text: "Being made, step " + itoa(max(x.Step, 1)) + " of " + itoa(len(core.ReportSteps())), Icon: "again"}
	}
	return nil
}

// FileLinks are the files of a report.
func (x reportRow) FileLinks() []Segment {
	var out []Segment
	var have []core.ReportFormat
	for _, f := range x.Files {
		have = append(have, f.Format)
	}
	for _, f := range sortedFormats(have) {
		name, _, _ := formatText(f)
		out = append(out, Segment{Text: name, Href: "/reports/" + x.ID + "/files/" + string(f)})
	}
	return out
}

func (s *Server) reportFilters(ctx context.Context, r *Request, page *reportsPage, q url.Values) error {
	reports := s.opts.Services.Reports
	form := NewForm(q)
	types := []Option{{Value: "", Text: "Any"}}
	for _, t := range core.AllReportTypes() {
		types = append(types, Option{Value: string(t), Text: core.ReportTypeLabel(t)})
	}
	// Whoever has asked for one of the last reports can be chosen.
	last, err := reports.Find(ctx, r.Principal, core.ReportFilter{OnePerRun: true}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	people := []string{}
	add := func(name string) {
		if name != "" && name != whoPlanned && !contains(people, name) {
			people = append(people, name)
		}
	}
	for _, x := range last.Items {
		if x.RequestedBy.Kind != core.KindSystem {
			add(x.RequestedBy.Name)
		}
	}
	add(q.Get("by"))
	slices.Sort(people)
	by := []Option{{Value: "", Text: "Anyone"}, {Value: whoPlanned, Text: "Planned"}}
	for _, name := range people {
		by = append(by, Option{Value: name, Text: core.Visible(name, 60)})
	}
	columns := q["columns"]
	page.Filters = FilterForm{Action: "/reports", Text: q.Get("q"), Hint: "Title or machine", Clear: address("/reports", url.Values{"columns": columns}), Fields: []Field{
		form.Field(Field{ID: "type", Label: "Type", Type: "select", Options: types}),
		form.Field(Field{ID: "by", Label: "Made by", Type: "select", Options: by}),
		form.Field(Field{ID: "since", Label: "Made", Type: "select", Options: []Option{{Value: "", Text: "Any time"}, {Value: "7", Text: "In the last 7 days"}, {Value: "30", Text: "In the last 30 days"}, {Value: "year", Text: "This year"}}})}, Wider: []Field{
		form.Field(Field{ID: "covers", Label: "Covers", Type: "select", Options: []Option{{Value: "", Text: "Any"}, {Value: string(core.CoversAll), Text: "All machines"}, {Value: string(core.CoversOwner), Text: "An owner"}, {Value: string(core.CoversTag), Text: "A tag"}, {Value: string(core.CoversMachine), Text: "One machine"}}})}}
	for _, c := range columns {
		page.Filters.Keep = append(page.Filters.Keep, Hidden{"columns", c})
	}
	if len(columns) == 0 {
		page.Filters.Clear = "/reports"
	}
	for _, x := range append(slices.Concat(page.Filters.Fields, page.Filters.Wider), Field{ID: "q", Label: "Text", Value: q.Get("q")}) {
		if x.Value == "" {
			continue
		}
		text := core.Visible(x.Value, 60)
		for _, o := range x.Options {
			if o.Selected {
				text = o.Text
			}
		}
		page.Filters.Tokens = append(page.Filters.Tokens, Token{x.Label + ": " + text, address("/reports", with(q, x.ID, "", "cursor", "", "from", ""))})
	}
	if q.Get("run") != "" {
		text := "One run"
		if ms, err := strconv.ParseInt(q.Get("run"), 10, 64); err == nil {
			text = "The run of " + moment(r.Now.UTC(), time.UnixMilli(ms))
		}
		page.Filters.Tokens = append(page.Filters.Tokens, Token{text, address("/reports", with(q, "run", ""))})
		page.Filters.Keep = append(page.Filters.Keep, Hidden{"run", q.Get("run")})
	}
	if q.Get("plan") != "" {
		page.Filters.Tokens = append(page.Filters.Tokens, Token{"One planned report", address("/reports", with(q, "plan", ""))})
		page.Filters.Keep = append(page.Filters.Keep, Hidden{"plan", q.Get("plan")})
	}
	if page.Operator {
		plans, err := s.allPlans(r)
		if err != nil {
			return err
		}
		page.Next, page.Plans = nextPlans(r.Now, plans, 3)
	}
	return nil
}

// nextPlans are the planned reports that come next, and the number of all
// that are switched on.
func nextPlans(now time.Time, plans []core.ReportPlan, most int) ([]planLink, int) {
	plans = slices.DeleteFunc(slices.Clone(plans), func(x core.ReportPlan) bool { return !x.Enabled })
	n := len(plans)
	plans = slices.DeleteFunc(plans, func(x core.ReportPlan) bool { return x.NextRunAt.IsZero() })
	slices.SortStableFunc(plans, func(a, b core.ReportPlan) int { return a.NextRunAt.Compare(b.NextRunAt) })
	var out []planLink
	for _, x := range plans[:min(len(plans), most)] {
		out = append(out, planLink{Day: x.NextRunAt.UTC().Format("2 Jan"), Name: core.Visible(x.Name, 60), Href: "/reports/plans/" + x.ID, When: planWhen(x)})
	}
	return out, n
}

// planWhen says in a few words how often a plan runs.
func planWhen(x core.ReportPlan) string {
	switch {
	case x.Cadence != nil:
		when, _, _ := strings.Cut(cadenceText(*x.Cadence), ",")
		return when
	case x.AfterScheduleID != "":
		return "After a scan schedule"
	}
	return "When somebody runs it"
}

// reportsStand says how the reports of a page stand: "Six are ready to hand on,
// one is being made, and one failed."
func reportsStand(list []core.Report) string {
	ready, making, failed := 0, 0, 0
	for _, x := range list {
		switch x.State {
		case core.ReportReady:
			ready++
		case core.ReportFailed:
			failed++
		default:
			making++
		}
	}
	var says []string
	for _, x := range []struct {
		n         int
		one, many string
	}{{ready, "is ready to hand on", "are ready to hand on"}, {making, "is being made", "are being made"}, {failed, "failed", "failed"}} {
		if x.n > 0 {
			says = append(says, countWord(x.n)+" "+plural(x.n, x.one, x.many))
		}
	}
	switch len(says) {
	case 0:
		return ""
	case 3:
		return sentence(says[0]) + ", " + says[1] + ", and " + says[2] + "."
	}
	return sentence(strings.Join(says, ", and ")) + "."
}

// notDelivered counts the reports of a page that somebody did not get, by the
// moment when they were asked for: a run has one.
func (s *Server) notDelivered(r *Request, list []core.Report) (map[time.Time]int, error) {
	out := map[time.Time]int{}
	since := r.Now
	for _, x := range list {
		if x.PlanID != "" && x.CreatedAt.Before(since) {
			since = x.CreatedAt
		}
	}
	if since.Equal(r.Now) {
		return out, nil
	}
	sent, err := s.opts.Services.Reports.Sent(r.Context(), r.Principal, core.SentFilter{Problems: true, Since: since})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, d := range sent {
		if seen[d.ReportID] {
			continue
		}
		seen[d.ReportID] = true
		at := time.Time{}
		for _, x := range list {
			if x.ID == d.ReportID {
				at = x.CreatedAt
			}
		}
		if at.IsZero() { // one report of a run whose first one stands in the list
			x, err := s.opts.Services.Reports.Get(r.Context(), r.Principal, d.ReportID)
			if errors.Is(err, core.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			at = x.CreatedAt
		}
		out[at]++
	}
	return out, nil
}

// lastUndelivered is the newest report of the last two weeks that somebody did
// not get.
func (s *Server) lastUndelivered(r *Request) (*undelivered, error) {
	list, err := s.opts.Services.Reports.Sent(r.Context(), r.Principal, core.SentFilter{Problems: true, Since: r.Now.AddDate(0, 0, -14)})
	if err != nil || len(list) == 0 {
		return nil, err
	}
	d := list[0]
	out := &undelivered{Title: core.Visible(d.Title, 200), Who: core.Visible(cmp.Or(d.Owner, d.DestinationName), 100), At: d.CreatedAt, Error: strings.TrimSuffix(core.Visible(d.LastError, 300), "."), Href: "/reports/" + d.ReportID + "#sent"}
	if r.Principal.Roles.Has(core.RoleAdmin) {
		out.Href = "/settings/notifications/" + d.DestinationID
	}
	return out, nil
}

// reportSelection does something with the reports that were ticked. A run is
// all of its reports.
func (s *Server) reportSelection(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	back := address("/reports", values(form.Get("list")))
	var ids []string
	for _, v := range form.Values["report"] {
		ms, isRun := strings.CutPrefix(v, runPrefix)
		if !isRun {
			if !core.ValidID(v) {
				return core.Invalidf("report", "This is no report.")
			}
			ids = append(ids, v)
			continue
		}
		f, err := readReportFilter(url.Values{"run": {ms}}, r.Now)
		if err != nil {
			return err
		}
		run, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.Report], error) { return reports.Find(ctx, p, f, pg) })
		if err != nil {
			return err
		}
		for _, x := range run {
			ids = append(ids, x.ID)
		}
	}
	if len(ids) == 0 {
		return s.Done(w, r, back, Flash{Lead: "Nothing is selected.", Text: "Tick the reports first.", Stop: true})
	}
	if len(ids) > shortList {
		return core.Invalidf("report", "Choose at most %s reports at once.", num(shortList))
	}
	n := count(len(ids), "report was", "reports were")
	switch form.Get("do") {
	case "zip":
		return s.reportZIP(w, r, ids)
	case "keep":
		for _, id := range ids {
			if err := reports.Keep(ctx, p, id, true); err != nil {
				return err
			}
		}
		return s.Done(w, r, back, Flash{Lead: sentence(count(len(ids), "report is", "reports are")) + " kept without end.", Text: "Somebody can let them go again on the page of each."})
	case "delete":
		done := 0
		for _, id := range ids {
			switch err := reports.Delete(ctx, p, id); {
			case err == nil:
				done++
			case !errors.Is(err, core.ErrNotFound): // somebody else was quicker
				return err
			}
		}
		n = count(done, "report was", "reports were")
		return s.Done(w, r, back, Flash{Lead: n + " deleted.", Text: "Their files are gone. The audit log keeps their names."})
	}
	return core.Invalidf("do", "Choose what to do with the reports.")
}

// values reads a query that a form carried along. Text that is none is empty.
func values(query string) url.Values {
	q, err := url.ParseQuery(query)
	if err != nil {
		return url.Values{}
	}
	return q
}

// reportZIP sends the files of several reports in one archive. Reports without
// a file are left out.
func (s *Server) reportZIP(w http.ResponseWriter, r *Request, ids []string) error {
	reports := s.opts.Services.Reports
	type file struct {
		report string
		folder string
		format core.ReportFormat
	}
	var list []file
	for _, id := range ids {
		x, err := reports.Get(r.Context(), r.Principal, id)
		if errors.Is(err, core.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		for _, f := range x.Files {
			list = append(list, file{id, folderName(x), f.Format})
		}
	}
	if len(list) == 0 {
		return s.Done(w, r, "/reports", Flash{Lead: "There is nothing to download.", Text: "None of the selected reports has a file.", Stop: true})
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: core.FormatZIP.ContentType(), name: "provaset-reports-" + r.Now.UTC().Format(time.DateOnly) + ".zip"}
	z := zip.NewWriter(out)
	for _, x := range list {
		var part bytesOf
		f, err := reports.Download(r.Context(), r.Principal, x.report, x.format, &part)
		if err != nil {
			return err
		}
		entry, err := z.CreateHeader(&zip.FileHeader{Name: x.folder + "/" + f.Name, Method: zip.Deflate, Modified: f.MadeAt})
		if err != nil {
			return err
		}
		if _, err := entry.Write(part); err != nil {
			return ignoreWrite(err)
		}
	}
	return z.Close()
}

// bytesOf collects what is written into it.
type bytesOf []byte

func (b *bytesOf) Write(p []byte) (int, error) { *b = append(*b, p...); return len(p), nil }

var _ io.Writer = (*bytesOf)(nil)

// folderName is the folder of a report in an archive. It has no text that
// people typed, so it is a safe name on every system.
func folderName(x core.Report) string {
	return x.CreatedAt.UTC().Format(time.DateOnly) + "-" + string(x.Definition.Type) + "-" + x.ID[:min(len(x.ID), 8)]
}

// ---------- one report ----------

// reportPage is the data of pages/report.html.
type reportPage struct {
	// Making is set while the report has no files yet.
	Making   bool
	Report   core.Report
	Bar      Bar
	Operator bool
	Title    string
	Sub      string
	PlanName string
	// Builder opens the same report in the builder, PlanIt the form that plans it.
	Builder, PlanIt string
	// While it is being made.
	Working *Working
	Work    *Work
	Steps   []stepRow
	// When it is ready.
	Fresh   Note
	Main    *Segment // the button that hands the best file out
	Files   []fileRow
	Also    []Segment // files beside the pack of evidence
	More    []Segment
	Made    []Pair
	Data    []Pair
	Kept    string
	Sent    []core.ReportDelivery
	Admin   bool
	Earlier []earlierRow
	Heads   []string
	Again   string
	Compare *Command
}

type stepRow struct {
	Text, Tone string
	Mark       Mark
	Wait       bool
}

type fileRow struct {
	Name, For, Size, Short, SHA256, Href string
	Rows                                 int
}

type earlierRow struct {
	At      time.Time
	Href    string
	This    bool
	Numbers []string
	Since   string
}

func (s *Server) reportOf(r *Request) (core.Report, error) {
	id, err := r.PathID()
	if err != nil {
		return core.Report{}, err
	}
	return s.opts.Services.Reports.Get(r.Context(), r.Principal, id)
}

func (s *Server) reportView(w http.ResponseWriter, r *Request) error {
	x, err := s.reportOf(r)
	if err != nil {
		return err
	}
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	d := x.Definition
	page := reportPage{Report: x, Operator: p.Roles.Has(core.RoleOperator), Admin: p.Roles.Has(core.RoleAdmin), Title: core.Visible(d.Title, core.MaxReportTitle), Again: "/reports/new?report=" + x.ID, PlanIt: "/reports/new?when=plan&report=" + x.ID,
		Bar: Bar{Back: "/reports", BackText: "Reports", What: "report", Here: map[core.ReportState]string{core.ReportReady: "Ready", core.ReportFailed: "Failed"}[x.State]}}
	if page.Bar.Here == "" {
		page.Bar.Here = "Being made"
	}
	if d.Type != core.ReportEvidence {
		page.Builder = builderPath("report", x.ID)
	}
	if d.Type == core.ReportCustom { // there is no other form for it
		page.Again, page.PlanIt, page.Builder = page.Builder, page.Builder, ""
	}
	if x.Owner != "" {
		page.Title += ", " + core.Visible(x.Owner, 100)
	}
	last, err := reports.Find(ctx, p, core.ReportFilter{OnePerRun: !d.PerOwner}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	var ids []string
	for _, y := range last.Items {
		ids = append(ids, y.ID)
	}
	if last.Next == "" { // else nobody has counted them
		page.Bar.place(ids, x.ID, "/reports/")
	}
	machines := 0
	if x.Outline != nil {
		machines = x.Outline.Machines
	}
	page.Sub = core.ReportTypeLabel(d.Type) + ". " + reportCovers(d, x.Owner, machines)
	if x.PlanID != "" && page.Operator {
		plan, err := reports.Plan(ctx, p, x.PlanID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		page.PlanName = core.Visible(plan.Name, 100)
	}
	title := page.Title
	switch x.State {
	case core.ReportQueued, core.ReportRunning:
		title = "Being made"
		page.Sub += ". Asked for " + momentIn(r.Now, x.CreatedAt) + ", by " + core.Visible(cmp.Or(x.RequestedBy.DisplayName, x.RequestedBy.Name), 60) + "."
		page.making(x)
	case core.ReportFailed:
		title = "Not made"
		if d.Period.Kind != core.PeriodNone {
			page.Sub += ", " + lowerFirst(periodText(d.Period))
		}
		page.Sub += "."
	default:
		page.Sub += ", " + lowerFirst(longPeriod(x)) + "."
		if err := s.fillReport(r, &page); err != nil {
			return err
		}
	}
	if live(r) && !page.Making {
		// The page of a report in the making asks for itself. This is the last
		// answer: the steps are done, and a link leads to the result.
		page.Steps = nil
		page.making(x)
		page.Work = nil
		page.Working = &Working{ID: "state", Lead: "The report is ready.", Href: "/reports/" + x.ID, Link: "Open the report"}
		if x.State == core.ReportFailed {
			page.Working.Lead, page.Working.Link = "This report was not made.", "See why"
		}
	}
	return s.Render(w, r, http.StatusOK, "report", title, page)
}

// lowerFirst is for a text in the middle of a sentence.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// making describes the steps of a report that is not finished.
func (page *reportPage) making(x core.Report) {
	steps := core.ReportSteps()
	now := x.Step
	switch x.State {
	case core.ReportQueued:
		now = 0
	case core.ReportRunning:
	case core.ReportFailed: // the steps after the one that failed were not done
	default:
		now = len(steps) + 1
	}
	page.Making = x.State == core.ReportQueued || x.State == core.ReportRunning
	if page.Making {
		page.Work = &Work{ID: "state", Running: true, Lead: "This report waits to be made", Text: "Another one is being made before it. You can leave this page, the report then stands in the list", Total: len(steps), Label: "Steps", Reload: "/reports/" + x.ID}
		if now > 0 {
			page.Work.Lead = steps[now-1] + ", step " + itoa(now) + " of " + itoa(len(steps))
			page.Work.Text, page.Work.Done = "You can leave this page, the report then stands in the list", now-1
		}
	}
	for i, text := range steps {
		row := stepRow{Text: text, Mark: Mark{Text: "To come", Icon: "more", Kind: "off"}, Wait: true}
		if i+1 < now {
			row = stepRow{Text: text, Tone: "d", Mark: Mark{Text: "Done", Icon: "check"}}
		} else if i+1 == now {
			row = stepRow{Text: text, Tone: "a", Mark: Mark{Text: "Now", Icon: "wait"}}
			if !page.Making {
				row.Tone = "u"
				row.Mark = Mark{Text: "Failed", Icon: "alert", Kind: "attend"}
			}
		} else if !page.Making {
			row.Mark = Mark{Text: "Not done", Icon: "wait", Kind: "off"}
		}
		page.Steps = append(page.Steps, row)
	}
}

// fillReport adds what a finished report has.
func (s *Server) fillReport(r *Request, page *reportPage) error {
	ctx, p, reports, x := r.Context(), r.Principal, s.opts.Services.Reports, page.Report
	d, o := x.Definition, x.Outline
	state, err := s.opts.Services.Dashboard.State(ctx, p)
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	if d.Type != core.ReportEvidence {
		if page.Fresh.Text = "Nothing was scanned again since it was made, so it still matches the console."; state.LastScanAt.After(x.AsOf) {
			page.Fresh.Text = "Machines were scanned since it was made, so the console can show other numbers. The report keeps its own."
		}
	} else {
		page.Fresh = Note{Icon: "audit", Text: "The pack shows what the console recorded. Whether that is enough for an audit is the decision of the auditor.", Fact: true}
	}
	var have []core.ReportFormat
	files := map[core.ReportFormat]core.ReportFile{}
	for _, f := range x.Files {
		have = append(have, f.Format)
		files[f.Format] = f
	}
	to := "/reports/" + x.ID + "/files/"
	for _, format := range sortedFormats(have) {
		f := files[format]
		_, _, use := formatText(format)
		if format == core.FormatPDF {
			paper := map[core.PageSize]string{core.PageLetter: "Letter"}[d.PageSize]
			if use += ". " + cmp.Or(paper, "A4"); o != nil && o.Pages > 0 {
				use = "Handing over. " + count(o.Pages, "page", "pages") + ", " + cmp.Or(paper, "A4")
			}
		}
		row := fileRow{Name: core.Visible(f.Name, 120), For: use, Size: fileSize(f.Size), SHA256: core.Visible(f.SHA256, 64), Short: core.Visible(f.SHA256, 0), Href: to + string(format)}
		row.Short = row.Short[:min(len(row.Short), 12)]
		if format == core.FormatCSV || format == core.FormatXLSX {
			row.Rows = f.Rows
		}
		if f.TotalRows > f.Rows {
			row.For += ". The first " + num(f.Rows) + " of " + num(f.TotalRows) + " rows"
		}
		page.Files = append(page.Files, row)
	}
	for _, format := range sortedFormats(core.ReportFormatsOf(d)) {
		if !slices.Contains(have, format) {
			name, _, _ := formatText(format)
			page.More = append(page.More, Segment{Text: name, Href: to + string(format)})
		}
	}
	if len(page.Files) > 0 {
		best := page.Files[0]
		if d.Type != core.ReportEvidence {
			page.Main = &Segment{Text: "Download the report, " + best.Size, Href: best.Href}
		} else if zip, ok := files[core.FormatZIP]; ok {
			page.Main = &Segment{Text: "Download the ZIP, " + fileSize(zip.Size), Href: to + string(core.FormatZIP)}
			for _, format := range sortedFormats(have) { // the same summary, beside the pack
				if name, _, _ := formatText(format); format != core.FormatZIP {
					page.Also = append(page.Also, Segment{Text: name + ", " + fileSize(files[format].Size), Href: to + string(format)})
				}
			}
			c := newCommand("sha256sum findings.csv")
			page.Compare = &c
		}
	}

	who := core.Visible(cmp.Or(x.RequestedBy.DisplayName, x.RequestedBy.Name), 60)
	by := who + ", by hand"
	made := Pair{Name: "By", Text: by}
	switch {
	case x.PlanID != "" && page.PlanName != "":
		made = Pair{Name: "By", Text: "The plan " + page.PlanName, Href: "/reports/plans/" + x.PlanID}
	case x.PlanID != "" || x.Trigger == core.TriggerSchedule:
		made.Text = "A planned report"
	case x.Trigger == core.TriggerAPI:
		made.Text = who + ", through the API"
	}
	page.Made = []Pair{made, {Name: "At", Text: day(r.Now, x.CreatedAt) + ", " + x.CreatedAt.UTC().Format("15:04") + " UTC"}}
	if page.Operator {
		b := Pair{Name: "Brand", Text: "None"}
		if d.BrandID != "" {
			brand, err := reports.Brand(ctx, p, d.BrandID)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				return err
			}
			if b.Text = "Deleted since then"; err == nil {
				b.Text, b.Href = core.Visible(brand.Name, 100), "/reports/brands/"+brand.ID
			}
		}
		page.Made = append(page.Made, b)
	}
	if d.Handling != "" {
		page.Made = append(page.Made, Pair{Name: "Handling", Text: core.Visible(d.Handling, 200)})
	}
	if o != nil {
		removed := ""
		if o.Removed > 0 {
			removed = ", and " + num(o.Removed) + " that " + map[bool]string{true: "was", false: "were"}[o.Removed == 1] + " removed"
		}
		page.Data = []Pair{{Name: "Machines", Text: num(o.Machines) + ", checked " + num(o.Checked) + removed}, {Name: "Findings", Text: num(o.Open) + " open, " + num(o.LeftOut) + " left out by filters"}}
		if !o.LastScanAt.IsZero() {
			page.Data = append([]Pair{{Name: "Last scan", Text: day(r.Now, o.LastScanAt) + ", " + o.LastScanAt.UTC().Format("15:04") + " UTC", Href: "/scans"}}, page.Data...)
		}
	}
	content := Pair{Name: "Content", Text: "Version " + strconv.FormatInt(x.ContentVersion, 10)}
	if o != nil && !o.ContentAt.IsZero() {
		content.Text += ", " + age(x.AsOf, o.ContentAt) + " old"
	}
	page.Data = append(page.Data, content)
	if o != nil {
		text := count(o.NotReviewed, "finding", "findings")
		if o.FromVersionData > 0 {
			text += ", and " + num(o.FromVersionData) + " by version data alone"
		}
		page.Data = append(page.Data, Pair{Name: "Read by no person", Text: text})
	}
	if page.Kept = "Kept until " + longDay(x.ExpiresAt); x.Keep {
		page.Kept = "Kept without end"
	}
	if page.Sent, err = reports.Sent(ctx, p, core.SentFilter{ReportIDs: []string{x.ID}}); err != nil {
		return err
	}
	return s.earlierReports(r, page)
}

// earlierReports lists the reports with the same definition that were made
// before.
func (s *Server) earlierReports(r *Request, page *reportPage) error {
	x := page.Report
	list, err := s.opts.Services.Reports.Find(r.Context(), r.Principal, core.ReportFilter{Type: x.Definition.Type, Query: x.Definition.Title}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	same := slices.DeleteFunc(list.Items, func(y core.Report) bool {
		return y.State != core.ReportReady || y.Outline == nil || y.Owner != x.Owner || y.Definition.Title != x.Definition.Title || y.CreatedAt.After(x.CreatedAt) || !sameScope(x.Definition, y.Definition)
	})
	if len(same) < 2 || x.Outline == nil {
		return nil
	}
	updates := x.Definition.Type == core.ReportRemediation
	page.Heads = []string{"Machines checked", "Open findings", "Exposed"}
	if updates {
		page.Heads = []string{"Updates", "Close", "Open findings", "Exposed"}
	}
	for _, y := range same[:min(len(same), 4)] {
		o := y.Outline
		row := earlierRow{At: y.CreatedAt, Href: "/reports/" + y.ID, This: y.ID == x.ID, Numbers: []string{num(o.Checked) + " of " + num(o.Machines), num(o.Open), num(o.Exposed)}}
		if updates {
			row.Numbers = []string{num(o.Updates), num(o.Closes), num(o.Open), num(o.Exposed)}
		}
		if !row.This {
			row.Since = address("/reports/new", url.Values{"type": {string(core.ReportChanges)}, "period": {"dates"}, "from": {isoDate(y.AsOf)}, "to": {isoDate(x.AsOf)}})
		}
		page.Earlier = append(page.Earlier, row)
	}
	return nil
}

func sameScope(a, b core.ReportDefinition) bool {
	return slices.Equal(a.Scope.Machines, b.Scope.Machines) && slices.Equal(a.Scope.Tags, b.Scope.Tags) && slices.Equal(a.Scope.Owners, b.Scope.Owners) && a.PerOwner == b.PerOwner && slices.Equal(a.Verdicts, b.Verdicts) && slices.Equal(a.Priorities, b.Priorities) && a.KEVOnly == b.KEVOnly &&
		slices.Equal(a.Picks.Findings, b.Picks.Findings) && slices.Equal(a.Picks.Machines, b.Picks.Machines) && slices.Equal(a.Picks.Detections, b.Picks.Detections) && slices.Equal(a.Picks.Updates, b.Picks.Updates)
}

// reportFile hands a file out, for the page and for the API. It is always a
// download: a report carries its style inside, and the policy of the console
// allows no style inside of a page.
func (s *Server) reportFile(w http.ResponseWriter, r *Request) error {
	x, err := s.reportOf(r)
	if err != nil {
		return err
	}
	format, err := r.PathFormat()
	if err != nil {
		return err
	}
	name := "provaset-report-" + folderName(x) + "." + string(format)
	if i := slices.IndexFunc(x.Files, func(f core.ReportFile) bool { return f.Format == format }); i >= 0 && safeFile(x.Files[i].Name) {
		name = x.Files[i].Name
	}
	// The service makes a file that is not there yet and says its digest
	// afterwards. A receiver compares it with the one on the page.
	var b bytes.Buffer
	file, err := s.opts.Services.Reports.Download(r.Context(), r.Principal, x.ID, format, &b)
	if err != nil {
		return err
	}
	if safeFile(file.Name) {
		name = file.Name
	}
	if file.SHA256 != "" {
		w.Header().Set("Provaset-SHA256", file.SHA256)
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: format.ContentType(), name: name}
	out.start()
	_, err = out.Write(b.Bytes())
	return ignoreWrite(err)
}

// safeFile reports whether a file name can go into a header as it is.
func safeFile(name string) bool {
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return name != "" && len(name) <= 200 && name[0] != '.'
}

// reportChange keeps a report, lets it go, deletes it or makes it again.
func (s *Server) reportChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	x, err := s.reportOf(r)
	if err != nil {
		return err
	}
	ctx, p, reports, here, title := r.Context(), r.Principal, s.opts.Services.Reports, "/reports/"+x.ID, core.Visible(x.Definition.Title, 200)
	switch form.Get("action") {
	case "keep":
		if err := reports.Keep(ctx, p, x.ID, true); err != nil {
			return err
		}
		return s.Done(w, r, here, Flash{Lead: "This report is kept without end."})
	case "release":
		if err := reports.Keep(ctx, p, x.ID, false); err != nil {
			return err
		}
		return s.Done(w, r, here, Flash{Lead: "This report is removed when its time is over.", Text: "That is on " + longDay(x.ExpiresAt) + "."})
	case "delete":
		if err := reports.Delete(ctx, p, x.ID); err != nil {
			return err
		}
		return s.Done(w, r, "/reports", Flash{Lead: title + " was deleted.", Text: "Its files are gone. The audit log keeps its name."})
	case "cancel":
		if x.State != core.ReportQueued && x.State != core.ReportRunning {
			return s.Done(w, r, here, Flash{Lead: "This report is finished already.", Stop: true})
		}
		if err := reports.Delete(ctx, p, x.ID); err != nil {
			return err
		}
		return s.Done(w, r, "/reports", Flash{Lead: title + " was cancelled.", Text: "Nothing of it is kept."})
	case "again":
		made, err := reports.Create(ctx, p, x.Definition)
		if err != nil {
			return err
		}
		return s.reportsMade(w, r, made)
	}
	return core.Invalidf("action", "Choose what to do with the report.")
}

// reportsMade goes to the report that is being made, or to the list of a run.
func (s *Server) reportsMade(w http.ResponseWriter, r *Request, made []core.Report) error {
	switch len(made) {
	case 0:
		return s.Done(w, r, "/reports", Flash{Lead: "No report was made.", Text: "Nobody owns a machine that it covers.", Stop: true})
	case 1:
		SeeOther(w, r, "/reports/"+made[0].ID)
		return nil
	}
	return s.Done(w, r, "/reports?run="+strconv.FormatInt(made[0].CreatedAt.UnixMilli(), 10), Flash{Lead: num(len(made)) + " reports are being made, one for each owner.", Text: "You can leave this page."})
}

func (s *Server) allPlans(r *Request) ([]core.ReportPlan, error) {
	return everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.ReportPlan], error) {
		return s.opts.Services.Reports.Plans(r.Context(), r.Principal, pg)
	})
}

func (s *Server) allTemplates(r *Request) ([]core.ReportTemplate, error) {
	return everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.ReportTemplate], error) {
		return s.opts.Services.Reports.Templates(r.Context(), r.Principal, pg)
	})
}

func (s *Server) allBrands(r *Request) ([]core.Brand, error) {
	return everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.Brand], error) {
		return s.opts.Services.Reports.Brands(r.Context(), r.Principal, pg)
	})
}
