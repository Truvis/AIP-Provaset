package web

import (
	"net/http"
	"net/url"
	"strconv"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// FilterSaveForm saves the filter of a list. ID is empty for a new one.
type FilterSaveForm struct {
	ID        string `form:"id" json:"id,omitempty"`
	Name      string `form:"name" json:"name"`
	Page      string `form:"page" json:"page"`
	Query     string `form:"query" json:"query"`
	Shared    bool   `form:"shared" json:"shared"`
	Dashboard bool   `form:"dashboard" json:"dashboard"`
}

// FilterSavePage gives a filter a name. Total is how many rows it finds now.
type FilterSavePage struct {
	Form     FilterSaveForm    `json:"form"`
	Filter   Query             `json:"filter"`
	Total    core.FindingTotal `json:"total"`
	Problems Problems          `json:"problems"`
}

func (s *Server) filterData(r *Request, f FilterSaveForm, p Problems) (data FilterSavePage, err error) {
	q, err := url.ParseQuery(f.Query)
	if err != nil {
		return data, core.Invalidf("query", "The filter cannot be read.")
	}
	data = FilterSavePage{Form: f, Filter: Query(q), Problems: p}
	switch core.FilterPage(f.Page) {
	case core.FilterMachines:
		mf, err := core.ParseMachineFilter(q, core.PageParameters()...)
		if err != nil {
			return data, err
		}
		data.Total.N, err = s.countMachines(r, mf)
		return data, err
	case core.FilterFindings, core.FilterFixes:
		ff, err := core.ParseFindingFilter(q, core.PageParameters()...)
		if err != nil {
			return data, err
		}
		if len(ff.States) == 0 {
			ff.States = []core.FindingState{core.FindingOpen}
		}
		data.Total, err = s.opts.Services.Findings.Total(r.Context(), r.Principal, ff)
		return data, err
	}
	return data, core.Invalidf("page", "A filter belongs to findings, fixes or machines.")
}

func (s *Server) filterPage(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	data, err := s.filterData(r, FilterSaveForm{Page: q.Get("page"), Query: q.Get("query")}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "filter-save", "Save this filter", data)
}

func (s *Server) saveFilter(w http.ResponseWriter, r *Request) error {
	var f FilterSaveForm
	err := readForm(r, &f)
	var saved core.SavedFilter
	if err == nil {
		saved, err = s.opts.Services.SavedFilters.Save(r.Context(), r.Principal, core.SavedFilter{ID: f.ID, Name: f.Name, Page: core.FilterPage(f.Page), Query: f.Query, Shared: f.Shared, Dashboard: f.Dashboard})
	}
	if err != nil {
		return s.again(w, r, err, "filter-save", "Save this filter", func(p Problems) (any, error) { return s.filterData(r, f, p) })
	}
	return done(w, r, "/"+string(saved.Page)+"?"+saved.Query, "filter_saved", 1)
}

func (s *Server) deleteFilter(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f struct {
		Next string `form:"next"`
	}
	if err := readForm(r, &f); err != nil {
		return err
	}
	if err := s.opts.Services.SavedFilters.Delete(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return done(w, r, back(f.Next, "/findings"), "filter_deleted", 1)
}

// ExceptionsPage lists exceptions. The parameter state is "active" (the usual
// one) or "ended", kind and detection narrow it down.
type ExceptionsPage struct {
	Filter     Query            `json:"filter"`
	State      string           `json:"state"`
	Exceptions []core.Exception `json:"exceptions"`
	Next       string           `json:"next,omitempty"`
	// Accepted and FalseAlarms are the findings that exceptions cover now.
	Accepted    int `json:"accepted"`
	FalseAlarms int `json:"false_alarms"`
}

func (s *Server) exceptions(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	if err := only(q, "state", "kind", "detection"); err != nil {
		return err
	}
	data := ExceptionsPage{Filter: q}
	f, state, err := exceptionFilter(q)
	if err != nil {
		return err
	}
	data.State = state
	list, err := s.opts.Services.Exceptions.List(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	data.Exceptions, data.Next = list.Items, next(r, list.Next)
	counts, err := s.opts.Services.Findings.Count(r.Context(), r.Principal, core.FindingFilter{States: []core.FindingState{core.FindingAccepted, core.FindingFalseAlarm}})
	if err != nil {
		return err
	}
	for _, c := range counts {
		if c.Status == core.FindingFalseAlarm {
			data.FalseAlarms += c.N
		} else {
			data.Accepted += c.N
		}
	}
	return s.Render(w, r, http.StatusOK, "exceptions", "Exceptions", data)
}

func exceptionFilter(q Query) (f core.ExceptionFilter, state string, err error) {
	if state, err = pick(q, "state", "active", "active", "ended", "all"); err != nil {
		return f, state, err
	}
	if state != "all" {
		active := state == "active"
		f.InForce = &active
	}
	kind, err := pick(q, "kind", "", string(core.ExceptionAcceptedRisk), string(core.ExceptionFalseAlarm))
	f.Kind, f.DetectionID = core.ExceptionKind(kind), q.Get("detection")
	return f, state, err
}

// ExtendForm moves the end of exceptions, with a new reason.
type ExtendForm struct {
	IDs     []string `form:"ids" json:"ids"`
	Reason  string   `form:"reason" json:"reason"`
	Expires Date     `form:"expires_at" json:"expires_at"`
	Next    string   `form:"next" json:"next,omitempty"`
}

// ExceptionPage is one exception with the findings it covers and covered.
type ExceptionPage struct {
	Exception core.Exception        `json:"exception"`
	InForce   bool                  `json:"in_force"`
	Covered   []core.CoveredFinding `json:"covered"`
	Next      string                `json:"next,omitempty"`
	// Detection is nil when it has left the content.
	Detection *core.DetectionRow `json:"detection"`
	// LastDay is the latest day that the form may name.
	LastDay  Date       `json:"last_day"`
	Form     ExtendForm `json:"form"`
	Problems Problems   `json:"problems"`
}

func (s *Server) exceptionData(r *Request, id string, f ExtendForm, p Problems) (data ExceptionPage, err error) {
	x, err := s.opts.Services.Exceptions.Get(r.Context(), r.Principal, id)
	if err != nil {
		return data, err
	}
	covered, err := s.opts.Services.Exceptions.Covered(r.Context(), r.Principal, id, r.Page())
	if err != nil {
		return data, err
	}
	data = ExceptionPage{Exception: x, InForce: x.InForce(r.Now), Covered: covered.Items, Next: next(r, covered.Next), LastDay: lastExceptionDay(r), Form: f, Problems: p}
	d, err := s.opts.Services.Content.Detection(r.Context(), r.Principal, x.DetectionID)
	switch e := core.AsError(err); {
	case e == nil:
		data.Detection = &d.Row
	case e.Code != core.CodeNotFound && e.Code != core.CodeUnavailable:
		return data, err
	}
	return data, nil
}

// lastExceptionDay is the last day that ends within the longest time of an
// exception.
func lastExceptionDay(r *Request) Date {
	return dateOf(r.Now.AddDate(0, 0, core.MaxExceptionDays-1))
}

func (s *Server) exception(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.exceptionData(r, id, ExtendForm{IDs: []string{id}}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "exception", "Exception for "+data.Exception.DetectionID, data)
}

func (s *Server) extendExceptions(w http.ResponseWriter, r *Request) error {
	var f ExtendForm
	err := readForm(r, &f)
	if err == nil {
		err = s.opts.Services.Exceptions.Extend(r.Context(), r.Principal, f.IDs, f.Reason, f.Expires.End())
	}
	if err != nil {
		if len(f.IDs) != 1 {
			return err
		}
		return s.again(w, r, err, "exception", "Exception", func(p Problems) (any, error) { return s.exceptionData(r, f.IDs[0], f, p) })
	}
	return done(w, r, back(f.Next, "/exceptions"), "exceptions_extended", len(f.IDs))
}

// EndExceptionsForm ends exceptions now.
type EndExceptionsForm struct {
	IDs  []string `form:"ids" json:"ids"`
	Next string   `form:"next" json:"next,omitempty"`
}

func (s *Server) endExceptions(w http.ResponseWriter, r *Request) error {
	var f EndExceptionsForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	if err := s.opts.Services.Exceptions.Revoke(r.Context(), r.Principal, f.IDs); err != nil {
		return err
	}
	return done(w, r, back(f.Next, "/exceptions"), "exceptions_ended", len(f.IDs))
}

// ExceptionForm makes an exception: for the selected findings (scope
// "finding"), or for one detection on a tag ("tag") or on all machines ("all").
type ExceptionForm struct {
	Selection
	Kind      string `form:"kind" json:"kind"`
	Scope     string `form:"scope" json:"scope"`
	Detection string `form:"detection_id" json:"detection_id"`
	Tag       string `form:"tag" json:"tag"`
	Reason    string `form:"reason" json:"reason"`
	Expires   Date   `form:"expires_at" json:"expires_at"`
}

// ExceptionNewPage asks for kind, scope, reason and end. An exception is for
// one detection: with a mixed selection Preview.Detections is not 1, and the
// page asks to filter first (decision U2).
type ExceptionNewPage struct {
	Form     ExceptionForm         `json:"form"`
	Preview  core.SelectionPreview `json:"preview"`
	Examples []core.Finding        `json:"examples"`
	Title    string                `json:"detection_title"`
	Tags     []core.TagCount       `json:"tags"`
	// OnTag and OnAll are the open findings of the detection that the wider
	// scopes would cover now. OnTag has a number for each tag.
	OnTag    map[string]int `json:"on_tag"`
	OnAll    int            `json:"on_all"`
	LastDay  Date           `json:"last_day"`
	Problems Problems       `json:"problems"`
}

func (s *Server) exceptionNewData(r *Request, f ExceptionForm, p Problems) (data ExceptionNewPage, err error) {
	data = ExceptionNewPage{Form: f, Examples: []core.Finding{}, OnTag: map[string]int{}, LastDay: lastExceptionDay(r), Problems: p}
	findings := s.opts.Services.Findings
	if f.All || len(f.IDs) > 0 {
		sel, err := f.findings()
		if err != nil {
			return data, err
		}
		if data.Preview, err = findings.Preview(r.Context(), r.Principal, sel); err != nil {
			return data, err
		}
		if data.Examples, err = s.selected(r, sel); err != nil {
			return data, err
		}
		if data.Preview.Detections == 1 && len(data.Examples) > 0 && data.Form.Detection == "" {
			data.Form.Detection = data.Examples[0].DetectionID
		}
	}
	if data.Tags, err = s.opts.Services.Machines.Tags(r.Context(), r.Principal); err != nil || data.Form.Detection == "" {
		return data, err
	}
	open := core.FindingFilter{DetectionID: data.Form.Detection, States: []core.FindingState{core.FindingOpen}}
	all, err := findings.Total(r.Context(), r.Principal, open)
	if err != nil {
		return data, err
	}
	data.OnAll = all.N
	if one, err := findings.List(r.Context(), r.Principal, core.FindingFilter{DetectionID: data.Form.Detection}, core.SortFindingUrgency, core.Descending, core.Page{Limit: 1}); err != nil {
		return data, err
	} else if len(one.Items) > 0 {
		data.Title = one.Items[0].Title
	}
	for _, t := range data.Tags[:min(len(data.Tags), 50)] {
		one := open
		one.Tags = []string{t.Tag}
		n, err := findings.Total(r.Context(), r.Principal, one)
		if err != nil {
			return data, err
		}
		data.OnTag[t.Tag] = n.N
	}
	return data, nil
}

// exceptionNew opens the form for one finding (?finding=) or for one
// detection (?detection=).
func (s *Server) exceptionNew(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	if err := only(q, "finding", "detection", "kind"); err != nil {
		return err
	}
	f := ExceptionForm{Kind: q.Get("kind"), Detection: q.Get("detection"), Scope: string(core.ScopeAll)}
	if id := q.Get("finding"); id != "" {
		f.IDs, f.Scope, f.Next = []string{id}, string(core.ScopeFinding), "/findings/"+url.PathEscape(id)
	}
	if f.Kind == "" {
		f.Kind = string(core.ExceptionAcceptedRisk)
	}
	data, err := s.exceptionNewData(r, f, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "exception-new", "New exception", data)
}

func (s *Server) exceptionForSelection(w http.ResponseWriter, r *Request, sel Selection) error {
	data, err := s.exceptionNewData(r, ExceptionForm{Selection: sel, Kind: string(core.ExceptionAcceptedRisk), Scope: string(core.ScopeFinding)}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "exception-new", "New exception", data)
}

func (s *Server) createException(w http.ResponseWriter, r *Request) error {
	var f ExceptionForm
	err := readForm(r, &f)
	covered := 0
	if err == nil {
		in := core.NewException{Kind: core.ExceptionKind(f.Kind), Scope: core.ExceptionScope(f.Scope), Reason: f.Reason, ExpiresAt: f.Expires.End()}
		if in.Scope == core.ScopeFinding {
			in.Findings, err = f.findings()
		} else {
			in.DetectionID = f.Detection
			if in.Scope == core.ScopeTag {
				in.Tag = f.Tag
			}
		}
		if err == nil {
			_, covered, err = s.opts.Services.Exceptions.Create(r.Context(), r.Principal, in)
		}
	}
	if err != nil {
		return s.again(w, r, err, "exception-new", "New exception", func(p Problems) (any, error) { return s.exceptionNewData(r, f, p) })
	}
	return done(w, r, back(f.Next, "/exceptions"), "exception_made", covered)
}

// SearchPage is the result of the search box: machines, detections, packages
// and the updates and findings that belong to the text.
type SearchPage struct {
	Text     string            `json:"text"`
	Result   core.SearchResult `json:"result"`
	Fixes    []core.FixGroup   `json:"fixes"`
	Findings []core.Finding    `json:"findings"`
}

func (s *Server) search(w http.ResponseWriter, r *Request) error {
	data := SearchPage{Text: core.Visible(r.URL.Query().Get("q"), 200), Fixes: []core.FixGroup{}, Findings: []core.Finding{},
		Result: core.SearchResult{Machines: []core.MachineRef{}, Detections: []core.DetectionHit{}, Packages: []core.PackageHit{}}}
	if data.Text != "" {
		var err error
		if data.Result, err = s.opts.Services.Dashboard.Search(r.Context(), r.Principal, data.Text); err != nil {
			return err
		}
		f := core.FindingFilter{Query: data.Text, States: []core.FindingState{core.FindingOpen}}
		fixes, err := s.opts.Services.Findings.Fixes(r.Context(), r.Principal, f, core.Page{Limit: core.MaxSearchHits})
		if err != nil {
			return err
		}
		list, err := s.opts.Services.Findings.List(r.Context(), r.Principal, f, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxSearchHits})
		if err != nil {
			return err
		}
		data.Fixes, data.Findings = fixes.Items, list.Items
	}
	return s.Render(w, r, http.StatusOK, "search", "Search", data)
}

// OverviewPage answers what is exposed, which machines were not checked, and
// how old the content is. Overview.Clean is the only value that may turn the
// page green.
type OverviewPage struct {
	core.Overview
	// Exposed and ByVersion are open findings with these verdicts, KEV those
	// that are known to be exploited, Other the rest of the open ones.
	Exposed   int `json:"exposed"`
	ByVersion int `json:"by_version"`
	Other     int `json:"other"`
	KEV       int `json:"kev"`
	// Accepted and FalseAlarms are covered by an exception. They are not open
	// and not closed.
	Accepted    int               `json:"accepted"`
	FalseAlarms int               `json:"false_alarms"`
	Trend       []core.TrendPoint `json:"trend"`
	// Strip has one letter for each machine that is switched on, by name:
	// see core.Mark. It has the first 1000. StripMore is how many more there
	// are.
	Strip     []MachineMark `json:"strip"`
	StripMore int           `json:"strip_more"`
}

// MachineMark is one machine of the strip.
type MachineMark struct {
	core.MachineRef
	Mark string `json:"mark"`
}

const (
	trendDays = 30
	stripSize = 1000
)

func (s *Server) overview(w http.ResponseWriter, r *Request) error {
	o, err := s.opts.Services.Dashboard.Overview(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	data := OverviewPage{Overview: o, Strip: []MachineMark{}}
	for _, c := range o.Counts {
		switch {
		case c.Status == core.FindingAccepted:
			data.Accepted += c.N
			continue
		case c.Status == core.FindingFalseAlarm:
			data.FalseAlarms += c.N
			continue
		case c.Status != core.FindingOpen:
			continue
		case c.Verdict == model.VerdictExposed:
			data.Exposed += c.N
		case c.Verdict == core.ExposedByVersion:
			data.ByVersion += c.N
		default:
			data.Other += c.N
		}
		if c.KEV {
			data.KEV += c.N
		}
	}
	to := core.DayOf(r.Now)
	if data.Trend, err = s.opts.Services.Dashboard.Trend(r.Context(), r.Principal, core.SpanFilter{}, core.DayOf(r.Now.AddDate(0, 0, 1-trendDays)), to); err != nil {
		return err
	}
	yes := true
	page := core.Page{Limit: core.MaxPageSize}
	for len(data.Strip) < stripSize {
		list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, core.MachineFilter{Enabled: &yes}, core.SortMachineName, core.Ascending, page)
		if err != nil {
			return err
		}
		rows, err := s.machineRows(r, list.Items)
		if err != nil {
			return err
		}
		for _, m := range rows {
			data.Strip = append(data.Strip, MachineMark{m.Machine.Ref(), m.Mark})
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	data.StripMore = max(0, o.Machines.Enabled-len(data.Strip))
	return s.Render(w, r, http.StatusOK, "overview", overviewTitle(data), data)
}

// overviewTitle is the answer in one sentence.
func overviewTitle(d OverviewPage) string {
	switch {
	case d.Machines.Enabled == 0:
		return "There is no machine yet."
	case d.Exposed == 0 && !d.Clean:
		return "Nothing is known to be exposed, and not everything is known."
	case d.Exposed == 0:
		return "Nothing is exposed."
	}
	return core.Plural(d.Exposed, "finding is", "findings are") + " exposed on " + strconv.Itoa(d.ExposedMachines) + " of " + core.Plural(d.Machines.Enabled, "machine", "machines") + "."
}
