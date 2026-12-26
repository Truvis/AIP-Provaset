package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"

	"provaset/internal/console/core"
)

// The machines of one scan as a list, with its filters and as a file.

// scanMachinesPage is the data of pages/scan-machines.html: all machines of a
// scan that ended in one way.
type scanMachinesPage struct {
	ID      string
	Name    scanName
	Title   string
	What    string
	Lists   Segments
	Filters FilterForm
	Export  Export
	Count   string
	Checked *scanPage
	Failed  []failedRow
	Logs    bool
	Names   []Host
	Empty   *Empty
	Pager   Pager
}

func (scanMachinesPage) Place() string { return "/scans" }

// scanLists are the lists of a scan. The filter of each is the one of its states.
var scanLists = []struct {
	show, text, icon string
	f                core.TargetFilter
}{
	{"checked", "Checked", "check", core.TargetFilter{States: []core.TargetState{core.TargetCompleted}}},
	{"failed", "Not checked", "no-read", core.TargetFilter{States: []core.TargetState{core.TargetFailed}}},
	{"missed", "Not reached", "alert", core.TargetFilter{States: missedStates}},
	{"part", "Read in part", "eye", core.TargetFilter{States: []core.TargetState{core.TargetCompleted}, Part: true}},
	{"waiting", "Waiting", "wait", core.TargetFilter{States: []core.TargetState{core.TargetQueued}}},
}

// scanMachineForms are the choices of the form that have another name in the filter.
var scanMachineForms = map[string]func(q url.Values, v string){"keep": findingShortForms["keep"], "is.owner": findingShortForms["is.owner"]}

// scanMachineFilter reads the filter of a list of a scan.
func scanMachineFilter(q url.Values, show string) (core.TargetFilter, error) {
	own, err := core.ParseTargetFilter(q, "show", "cursor", "from")
	if err != nil {
		return own, err
	}
	for _, l := range scanLists {
		if l.show == show {
			own.States, own.Part = l.f.States, l.f.Part
			return own, nil
		}
	}
	return own, core.Invalidf("show", "A scan has no list %q.", core.Visible(show, 40))
}

func (s *Server) scanMachines(w http.ResponseWriter, r *Request, x core.Scan, show string) error {
	if to, ok := clean(r, scanMachineForms); ok {
		SeeOther(w, r, to)
		return nil
	}
	f, err := scanMachineFilter(r.URL.Query(), show)
	if err != nil {
		return err
	}
	ctx, p, scans := r.Context(), r.Principal, s.opts.Services.Scans
	page := scanMachinesPage{ID: x.ID, Name: nameOfScan(x), Logs: s.mayOpen(p, logPattern)}
	names, _, err := s.scheduleNames(ctx, r)
	if err != nil {
		return err
	}
	when := sinceDay(r.Now, scanStart(x)) + ", " + scanStart(x).UTC().Format("15:04") + " UTC"
	by := "By the scan of " + when
	if name := names[x.ScheduleID]; name != "" {
		by = "By " + core.Visible(name, 80) + ", " + when
	}
	// The number beside each list follows the filter that is set.
	set := core.EncodeTargetFilter(core.TargetFilter{Owner: f.Owner, NoOwner: f.NoOwner, Tag: f.Tag, Query: f.Query, Slower: f.Slower, Used: f.Used, WasExposed: f.WasExposed})
	n := map[string]int{}
	page.Lists = Segments{Label: "Which machines", Small: true}
	for _, l := range scanLists {
		of := f
		of.States, of.Part = l.f.States, l.f.Part
		if n[l.show], err = scans.CountMachines(ctx, p, x.ID, of); err != nil {
			return err
		}
		if n[l.show] > 0 || l.show == show {
			page.Lists.Items = append(page.Lists.Items, Segment{Text: l.text + " " + num(n[l.show]), Icon: l.icon, Href: address("/scans/"+x.ID, with(set, "show", l.show)), Current: l.show == show})
		}
	}
	list, err := scans.Machines(ctx, p, x.ID, f, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: scansOnPage})
	if err != nil {
		return err
	}
	page.Pager = newPager(r, len(list.Items), list.Next, count(n[show], "machine", "machines"))
	page.Count = count(n[show], "machine", "machines")
	if page.Filters, err = s.scanMachineFilters(ctx, r, x, show, f, set); err != nil {
		return err
	}
	file := func(format string) string {
		return address("/scans/"+x.ID+"/machines/export", with(set, "show", show, "format", format))
	}
	page.Export = Export{What: page.Count, Links: []Segment{{Text: "CSV", Href: file("csv")}, {Text: "XLSX", Href: file("xlsx")}, {Text: "JSON", Href: file("json")}}}
	are := func(many string) string { return plural(n[show], "1 machine was", "%s machines were") + many }
	page.What = by + "."
	switch show {
	case "checked", "part":
		page.Title, page.Checked = are(" checked"), &scanPage{Scan: x, Changed: x.State.Ended(), Logs: page.Logs}
		if show == "part" {
			page.Title = are(" read in part")
			page.What += " What was not read is unknown, and unknown never counts as good."
		}
		page.Checked.checked(list.Items)
	case "failed":
		page.Title = are(" not checked")
		page.What += " Their findings stay as they were."
		now, err := s.uncheckedNow(ctx, r)
		if err != nil {
			return err
		}
		for _, t := range list.Items {
			m, known := now[t.Machine.ID]
			issue := issueOfTarget(t, m, known)
			row := newFailedRow(r, t, issue)
			if known && !m.LastGoodScanAt.IsZero() {
				row.LastGood = day(r.Now, m.LastGoodScanAt)
			} else if known {
				row.LastGood = "Never"
			}
			if t.Machine.ID != "" {
				row.Host.Href = machineHref(t.Machine.ID)
				row.Next = nextFor(p, issue)
				row.Owner = cmp.Or(core.Visible(t.Owner, 60), "No owner")
			}
			if page.Logs {
				row.Log = logHref(t)
			}
			page.Failed = append(page.Failed, row)
		}
	default:
		if page.Title, page.What = plural(n[show], "1 machine waits", "%s machines wait"), "By name. The one whose last try is longest ago comes first."; show == "missed" {
			page.Title, page.What = are(" not reached"), by+". None of their findings was closed."
		}
		for _, t := range list.Items {
			href := ""
			if t.Machine.ID != "" {
				href = machineHref(t.Machine.ID)
			}
			page.Names = append(page.Names, newHost(t.Machine.Name, href))
		}
	}
	if len(set) > 0 {
		page.What += " Owner and tag are those of today."
		if len(list.Items) == 0 {
			page.Empty = &Empty{Head: "No machine of this list matches the filter.", Actions: []Button{{Href: page.Filters.Clear, Text: "Clear the filter", Main: true}}}
		}
	}
	return s.Render(w, r, http.StatusOK, "scan-machines", page.Title, page)
}

// scanMachineFilters is the form above the list. set is the filter without the list.
func (s *Server) scanMachineFilters(ctx context.Context, r *Request, x core.Scan, show string, f core.TargetFilter, set url.Values) (FilterForm, error) {
	owners, err := s.ownerNames(ctx, r)
	if err != nil {
		return FilterForm{}, err
	}
	tags, err := s.opts.Services.Machines.Tags(ctx, r.Principal)
	if err != nil {
		return FilterForm{}, err
	}
	here := "/scans/" + x.ID
	form := FilterForm{Action: here, Text: f.Query, Hint: "Machine", Label: "Machine", Says: "Filter the machines of the scan", Keep: []Hidden{{"show", show}}, Clear: address(here, url.Values{"show": {show}})}
	var owned []string
	if f.Owner != "" {
		owned = append(owned, f.Owner)
	}
	form.Fields = []Field{ownerFilter(&form, owners, core.FindingFilter{Owners: owned, NoOwner: f.NoOwner}), tagFilter(&form, tags, set["tag"])}
	if show != "waiting" && show != "missed" {
		form.Fields = append(form.Fields, choose(&form, "slower", "slower", "Took longer than", "Any time", []Option{{Value: "5", Text: "5 seconds"}, {Value: "30", Text: "30 seconds"}, {Value: "120", Text: "2 minutes"}}, set["slower"]))
	}
	for name, on := range map[string]bool{"used": show == "checked" || show == "part", "was_exposed": show == "failed"} {
		if !on {
			for _, v := range set[name] {
				form.Keep = append(form.Keep, Hidden{name, v})
			}
		}
	}
	if show == "checked" || show == "part" {
		form.Fields = append(form.Fields, choose(&form, "used", "used", "Attacks", "Any", []Option{{Value: "true", Text: "Something open is used in attacks"}}, set["used"]))
	}
	if show == "failed" {
		form.Fields = append(form.Fields, choose(&form, "was_exposed", "was_exposed", "Before", "Any", []Option{{Value: "true", Text: "Something was exposed"}}, set["was_exposed"]))
	}
	token := func(text string, name string) {
		form.Tokens = append(form.Tokens, Token{Text: text, Href: address(here, with(set, name, "", "show", show))})
	}
	if f.Query != "" {
		token("Text: "+core.Visible(f.Query, 60), "q")
	}
	if f.Owner != "" {
		token("Owner: "+core.Visible(f.Owner, 60), "owner")
	}
	if f.NoOwner {
		token("Owner: No owner", "owner")
	}
	if f.Tag != "" {
		token("Tag: "+core.Visible(f.Tag, 60), "tag")
	}
	if f.Slower > 0 {
		token("Took longer than "+count(f.Slower, "second", "seconds"), "slower")
	}
	if f.Used {
		token("Something open is used in attacks", "used")
	}
	if f.WasExposed {
		token("Something was exposed before", "was_exposed")
	}
	return form, nil
}

// scanMachineExport writes the machines of a list as a file.
func (s *Server) scanMachineExport(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	show := cmp.Or(query.Get("show"), "all")
	f, err := core.ParseTargetFilter(query, "show")
	if show != "all" && err == nil {
		f, err = scanMachineFilter(query, show)
	}
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Scans.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	columns := []string{"machine", "machine_id", "os", "owner", "state", "cause", "exposed", "exposed_by_version", "other_open", "exposed_used_in_attacks", "exposed_by_version_used_in_attacks", "exposed_before", "exposed_by_version_before", "opened", "closed", "facts_not_read", "started_at", "took_ms"}
	return exportList(s, w, r, exportFile[core.ScanTarget]{name: "machines-of-scan", sheet: "Machines", format: format, action: core.ActionScanExportMachines, filter: "scan=" + x.ID + "&" + core.EncodeTargetFilter(f).Encode(), columns: columns,
		list: func(ctx context.Context, p core.Page) (core.List[core.ScanTarget], error) {
			return s.opts.Services.Scans.Machines(ctx, r.Principal, id, f, p)
		},
		row: func(t core.ScanTarget) []any {
			// An empty cell is not measured, and never zero.
			counted := func(checked bool, n int) any {
				if checked {
					return n
				}
				return nil
			}
			two := func(c *core.ExposedCounts) (exposed, byVersion any) {
				if c == nil {
					return nil, nil
				}
				return c.Exposed, c.ByVersion
			}
			good := t.State == core.TargetCompleted
			used, usedByVersion := two(t.Used)
			was, wasByVersion := two(t.Was)
			var took any
			if !t.StartedAt.IsZero() && !t.FinishedAt.Before(t.StartedAt) {
				took = int(t.FinishedAt.Sub(t.StartedAt).Milliseconds())
			}
			return []any{t.Machine.Name, t.Machine.ID, t.OS, t.Owner, string(t.State), string(t.ErrorKind), counted(good, t.Counts.Exposed-t.ByVersion), counted(good, t.ByVersion), counted(good, otherOpen(t)), used, usedByVersion, was, wasByVersion,
				counted(good, t.Opened), counted(good, t.Closed), counted(good, t.UnknownFacts), t.StartedAt, took}
		}})
}
