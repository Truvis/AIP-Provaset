package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// answer makes a handler of a function that returns what to send. nil sends
// no content.
func (s *Server) answer(f func(r *Request) (any, error)) Handler {
	return func(w http.ResponseWriter, r *Request) error {
		if err := limitOf(r); err != nil {
			return err
		}
		v, err := f(r)
		if err != nil {
			return err
		}
		code := r.route.Doc.Status
		switch {
		case v == nil:
			code = http.StatusNoContent
		case code == 0:
			code = http.StatusOK
		}
		if v == nil {
			w.WriteHeader(code)
			return nil
		}
		if at := whereIs(v); code == http.StatusCreated && at != "" {
			w.Header().Set("Location", at)
		}
		return WriteJSON(w, code, v)
	}
}

// whereIs is the address in the API of something that a call has made, "" for
// what has none.
func whereIs(v any) string {
	switch v := v.(type) {
	case core.Machine:
		return "/api/v1/machines/" + v.ID
	case core.Scan:
		return "/api/v1/scans/" + v.ID
	case core.Schedule:
		return "/api/v1/schedules/" + v.ID
	case core.Discovery:
		return "/api/v1/discoveries/" + v.ID
	case ReportsMade:
		if len(v.Reports) == 1 {
			return "/api/v1/reports/" + v.Reports[0].ID
		}
	}
	return ""
}

// apiQuery reads the parameters of a list and refuses those that the route
// does not know: a mistyped filter must not show everything.
func apiQuery(r *Request, known ...string) (url.Values, error) {
	q := r.URL.Query()
	for name := range q {
		if !contains(known, name) && name != "cursor" && name != "limit" {
			return q, core.Invalidf(name, "There is no parameter %q.", core.Visible(name, 40))
		}
	}
	return q, nil
}

// apiSort reads sort and order. An order that nobody asked for is the usual one
// of that sort.
func apiSort[S ~string](q url.Values, known []S, usual S, descending ...S) (S, core.Order, error) {
	sort := S(q.Get("sort"))
	if sort == "" {
		sort = usual
	}
	if !slices.Contains(known, sort) {
		return sort, core.Ascending, core.Invalidf("sort", "There is no order %q.", core.Visible(string(sort), 40))
	}
	switch q.Get("order") {
	case "":
		return sort, core.Order(slices.Contains(descending, sort)), nil
	case "asc":
		return sort, core.Ascending, nil
	case "desc":
		return sort, core.Descending, nil
	}
	return sort, core.Ascending, core.Invalidf("order", "The order is asc or desc.")
}

// listParameters are the parameters of the API next to a filter. The pages
// have two more, group and columns, which the API does not have.
var listParameters = []string{"sort", "order", "cursor", "limit"}

// SelectionBody names many objects: up to 1000 ids, or the query of a list as
// "filter". An empty filter means all of them, so it has to be there on
// purpose.
type SelectionBody struct {
	IDs    []string `json:"ids,omitempty"`
	Filter *string  `json:"filter,omitempty"`
}

// query checks that one of both is there and reads the filter.
func (b SelectionBody) query() (url.Values, error) {
	if len(b.IDs) > 0 && b.Filter != nil {
		return nil, core.Invalidf("ids", "Send ids or a filter, not both.")
	}
	if b.Filter == nil {
		return nil, nil
	}
	q, err := url.ParseQuery(strings.TrimPrefix(*b.Filter, "?"))
	if err != nil {
		return nil, core.Invalidf("filter", "The filter is the query of a list, for example state=open&kev=true.")
	}
	return q, nil
}

func (b SelectionBody) findings() (core.FindingSelection, error) {
	sel := core.FindingSelection{IDs: b.IDs}
	q, err := b.query()
	if err != nil {
		return sel, err
	}
	if q != nil {
		f, err := core.ParseFindingFilter(q, core.PageParameters()...)
		if err != nil {
			return sel, err
		}
		sel.Filter = &f
	}
	return sel, sel.Check()
}

func (b SelectionBody) machines() (core.MachineSelection, error) {
	sel := core.MachineSelection{IDs: b.IDs}
	q, err := b.query()
	if err != nil {
		return sel, err
	}
	if q != nil {
		f, err := core.ParseMachineFilter(q, core.PageParameters()...)
		if err != nil {
			return sel, err
		}
		sel.Filter = &f
	}
	return sel, sel.Check()
}

// Changed is the number of objects that a call has changed.
type Changed struct {
	Changed int `json:"changed"`
}

// timeOf reads a time of the API: RFC 3339, or a day, which means its end.
func timeOf(field, text string) (time.Time, error) {
	if text == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, text); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.DateOnly, text); err == nil {
		return core.EndOfDay(t), nil
	}
	return time.Time{}, core.Invalidf(field, "Write a day such as 2026-12-25, or a time such as 2026-12-25T17:00:00Z.")
}

func (s *Server) apiSearch(r *Request) (any, error) {
	q, err := apiQuery(r, "q")
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(q.Get("q"))
	switch {
	case text == "":
		return nil, core.Invalidf("q", "Give the text to look for as q.")
	case len([]rune(text)) > maxSearch:
		return nil, core.Invalidf("q", "Search for at most %d characters.", maxSearch)
	}
	return s.opts.Services.Dashboard.Search(r.Context(), r.Principal, text)
}

// apiTrend is the line of the overview for any set of findings.
func (s *Server) apiTrend(r *Request) (any, error) {
	q, err := apiQuery(r, "from", "to", "verdict", "priority", "kev", "machine", "tag", "owner")
	if err != nil {
		return nil, err
	}
	from, to := core.Day(q.Get("from")), core.Day(q.Get("to"))
	if to == "" {
		to = core.DayOf(r.Now)
	}
	if from == "" {
		from = core.DayOf(to.Time().AddDate(0, 0, 1-trendDays))
	}
	var problems core.Problems
	if from.Time().IsZero() {
		problems.Addf("from", "Give a day such as 2026-12-01.")
	}
	if to.Time().IsZero() {
		problems.Addf("to", "Give a day such as 2026-12-31.")
	}
	// The names are those of the filter of a list.
	f, err := core.ParseFindingFilter(q, "from", "to", "cursor", "limit")
	problems.Add(err)
	if err := problems.Err(); err != nil {
		return nil, err
	}
	days, err := s.opts.Services.Dashboard.Trend(r.Context(), r.Principal, core.SpanFilter{Scope: core.Scope{Machines: f.Machines, Tags: f.Tags, Owners: f.Owners},
		Verdicts: f.Verdicts, Priorities: f.Priorities, KEV: f.KEV}, from, to)
	return TrendAnswer{days}, err
}

// TrendAnswer is one entry for each day.
type TrendAnswer struct {
	Days []core.TrendPoint `json:"days"`
}

func (s *Server) apiMachines(r *Request) (any, error) {
	q := r.URL.Query()
	f, err := core.ParseMachineFilter(q, listParameters...)
	if err != nil {
		return nil, err
	}
	sort, order, err := apiSort(q, core.MachineSorts(), core.SortMachineName, core.SortMachineLastScan, core.SortMachineCreated, core.SortMachineFindings)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Machines.List(r.Context(), r.Principal, f, sort, order, r.Page())
}

func (s *Server) apiCreateMachine(r *Request) (any, error) {
	var in core.NewMachine
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Machines.Create(r.Context(), r.Principal, in)
}

// MachinesBody changes many machines. A field that is missing stays as it is.
type MachinesBody struct {
	SelectionBody
	AddTags      []string         `json:"add_tags,omitempty"`
	RemoveTags   []string         `json:"remove_tags,omitempty"`
	CredentialID *string          `json:"credential_id,omitempty"`
	Enabled      *bool            `json:"enabled,omitempty"`
	Importance   *core.Importance `json:"importance,omitempty"`
	Internet     *core.Reach      `json:"internet,omitempty"`
	Owner        *string          `json:"owner,omitempty"`
}

func (s *Server) apiChangeMachines(r *Request) (any, error) {
	var in MachinesBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	sel, err := in.machines()
	if err != nil {
		return nil, err
	}
	change := core.MachineBulkChange{AddTags: in.AddTags, RemoveTags: in.RemoveTags, CredentialID: in.CredentialID, Enabled: in.Enabled, Importance: in.Importance, Internet: in.Internet, Owner: in.Owner}
	if change.Empty() {
		return nil, core.Invalidf("", "The call changes nothing. Name at least one of add_tags, remove_tags, credential_id, enabled, importance, internet and owner.")
	}
	n, err := s.opts.Services.Machines.ChangeMany(r.Context(), r.Principal, sel, change)
	return Changed{n}, err
}

func (s *Server) apiMachine(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiChangeMachine(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var in core.MachineChange
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Machines.Update(r.Context(), r.Principal, id, in)
}

func (s *Server) apiDeleteMachine(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	q, err := apiQuery(r, "reason")
	if err != nil {
		return nil, err
	}
	// A machine that is not there is "not found", and not "0 deleted".
	if _, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id); err != nil {
		return nil, err
	}
	_, err = s.opts.Services.Machines.Delete(r.Context(), r.Principal, core.MachineSelection{IDs: []string{id}}, q.Get("reason"))
	return nil, err
}

func (s *Server) apiMachineAccess(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Machines.AccessResult(r.Context(), r.Principal, id)
}

func (s *Server) apiMachineServices(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Machines.Services(r.Context(), r.Principal, id)
}

func (s *Server) apiAccess(r *Request) (any, error) {
	return s.opts.Services.Machines.Access(r.Context(), r.Principal)
}

func (s *Server) apiCheckAccess(r *Request) (any, error) {
	var in SelectionBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	sel, err := in.machines()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Machines.CheckAccessMany(r.Context(), r.Principal, sel)
}

func (s *Server) apiAcknowledgeAccess(r *Request) (any, error) {
	var in SelectionBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	sel, err := in.machines()
	if err != nil {
		return nil, err
	}
	n, err := s.opts.Services.Machines.AcknowledgeAccess(r.Context(), r.Principal, sel)
	return Changed{n}, err
}

func (s *Server) apiCredentials(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Credentials.List(r.Context(), r.Principal, r.Page())
}

func (s *Server) apiScans(r *Request) (any, error) {
	f, err := core.ParseScanFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.List(r.Context(), r.Principal, f, r.Page())
}

// ScanBody starts a scan: of all machines, of those named by id or by tag, or
// of those that another scan left without an answer. Kind is "scan" or
// "access" for a check of the access, which makes no finding.
type ScanBody struct {
	Kind         core.ScanKind `json:"kind,omitempty"`
	All          bool          `json:"all,omitempty"`
	MachineIDs   []string      `json:"machine_ids,omitempty"`
	Tags         []string      `json:"tags,omitempty"`
	NotCheckedBy string        `json:"not_checked_by,omitempty"`
	Strict       bool          `json:"strict,omitempty"`
	// Care is careful, normal or thorough: how long the scan rests between two questions.
	Care core.CareProfile `json:"care,omitempty"`
	// LogLevel is steps, normal or everything, for this scan alone.
	LogLevel core.LogLevel `json:"log_level,omitempty"`
}

func (s *Server) apiStartScan(r *Request) (any, error) {
	var in ScanBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Start(r.Context(), r.Principal, core.NewScan{Trigger: core.TriggerAPI, Kind: in.Kind, All: in.All, MachineIDs: in.MachineIDs, Tags: in.Tags, NotCheckedBy: in.NotCheckedBy, Strict: in.Strict, Care: in.Care, LogLevel: in.LogLevel})
}

func (s *Server) apiScan(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiScanTargets(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	f, err := core.ParseTargetFilter(r.URL.Query(), core.PageParameters()...)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Machines(r.Context(), r.Principal, id, f, r.Page())
}

func (s *Server) apiDetectionLast(r *Request) (any, error) {
	return s.opts.Services.Scans.OfDetection(r.Context(), r.Principal, r.PathValue("id"))
}

// valuesOf reads a parameter that can stand there more than once.
func valuesOf[T ~string](q url.Values, name string, known []T) ([]T, error) {
	var out []T
	for _, v := range q[name] {
		if !slices.Contains(known, T(v)) {
			return nil, core.Invalidf(name, "%q is not one of: %s.", core.Visible(v, 40), strings.Join(strs(known), ", "))
		}
		out = append(out, T(v))
	}
	return out, nil
}

// strs is a list of names as plain texts.
func strs[T ~string](list []T) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = string(v)
	}
	return out
}

func (s *Server) apiScanProgress(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Progress(r.Context(), r.Principal, id)
}

func (s *Server) apiScanChanges(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	q, err := apiQuery(r, "kind")
	if err != nil {
		return nil, err
	}
	kinds, err := valuesOf(q, "kind", core.EventKinds())
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Changes(r.Context(), r.Principal, id, kinds, r.Page())
}

func (s *Server) apiScanNews(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Vulnerabilities.OfScan(r.Context(), r.Principal, id)
}

func (s *Server) apiCancelTarget(r *Request) (any, error) {
	id, n, err := r.place()
	if err != nil {
		return nil, err
	}
	if err := s.opts.Services.Scans.CancelMachine(r.Context(), r.Principal, id, n); err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiCancelScan(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	if err := s.opts.Services.Scans.Cancel(r.Context(), r.Principal, id); err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiFixes(r *Request) (any, error) {
	f, err := core.ParseFindingFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Findings.Fixes(r.Context(), r.Principal, f, r.Page())
}

func (s *Server) apiFix(r *Request) (any, error) {
	fix, err := r.PathFix()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Findings.Fix(r.Context(), r.Principal, fix.Key())
}

func (s *Server) apiVulnerabilities(r *Request) (any, error) {
	f, _, err := readVulnQuery(r)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Vulnerabilities.List(r.Context(), r.Principal, f, pageNumber(r.URL.Query()))
}

func (s *Server) apiVulnerability(r *Request) (any, error) {
	for name := range r.URL.Query() {
		if !slices.Contains([]string{"sev", "ans", "more", "in", "page", "machines"}, name) {
			return nil, core.Invalidf(name, "There is no filter with the name %q.", core.Visible(name, 40))
		}
	}
	f, _, err := readFlawQuery(r)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Vulnerabilities.Get(r.Context(), r.Principal, r.PathValue("key"), f, "")
}

func (s *Server) apiFindings(r *Request) (any, error) {
	q := r.URL.Query()
	f, err := core.ParseFindingFilter(q, listParameters...)
	if err != nil {
		return nil, err
	}
	sort, order, err := apiSort(q, core.FindingSorts(), core.SortFindingUrgency, core.SortFindingUrgency, core.SortFindingPriority, core.SortFindingFirstSeen, core.SortFindingLastSeen, core.SortFindingClosed)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Findings.List(r.Context(), r.Principal, f, sort, order, r.Page())
}

// CountsAnswer has numbers that add up to the total.
type CountsAnswer struct {
	Total  int                 `json:"total"`
	Counts []core.FindingCount `json:"counts"`
}

func (s *Server) apiFindingCounts(r *Request) (any, error) {
	f, err := core.ParseFindingFilter(r.URL.Query())
	if err != nil {
		return nil, err
	}
	counts, err := s.opts.Services.Findings.Count(r.Context(), r.Principal, f)
	out := CountsAnswer{Counts: counts}
	for _, c := range counts {
		out.Total += c.N
	}
	return out, err
}

// WorkBody is what people add to findings. A field that is missing stays as
// it is, an empty text clears it. DueAt is a day or a time. "" as due_at goes
// back to the date of the rules, and "" as owner to the owner of the machine.
// AddNote adds a line to the note and keeps what is there.
type WorkBody struct {
	Work      *core.WorkState `json:"work,omitempty"`
	Owner     *string         `json:"owner,omitempty"`
	Note      *string         `json:"note,omitempty"`
	AddNote   *string         `json:"add_note,omitempty"`
	TicketURL *string         `json:"ticket_url,omitempty"`
	DueAt     *string         `json:"due_at,omitempty"`
}

func (b WorkBody) change() (core.WorkChange, error) {
	c := core.WorkChange{State: b.Work, Owner: b.Owner, Note: b.Note, AddNote: b.AddNote, TicketURL: b.TicketURL}
	if b.DueAt != nil {
		due, err := timeOf("due_at", *b.DueAt)
		if err != nil {
			return c, err
		}
		c.DueAt = &due
	}
	return c, nil
}

// FindingsBody changes the work on many findings.
type FindingsBody struct {
	SelectionBody
	WorkBody
}

func (s *Server) apiChangeFindings(r *Request) (any, error) {
	var in FindingsBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	sel, err := in.findings()
	if err != nil {
		return nil, err
	}
	change, err := in.change()
	if err != nil {
		return nil, err
	}
	n, err := s.opts.Services.Findings.Change(r.Context(), r.Principal, sel, change)
	return Changed{n}, err
}

func (s *Server) apiCheckFindings(r *Request) (any, error) {
	var in SelectionBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	sel, err := in.findings()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Findings.CheckAgain(r.Context(), r.Principal, sel)
}

func (s *Server) apiFinding(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Findings.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiChangeFinding(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var in WorkBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	change, err := in.change()
	if err != nil {
		return nil, err
	}
	// One finding that is not there is "not found", and not "0 changed".
	if _, err := s.opts.Services.Findings.Get(r.Context(), r.Principal, id); err != nil {
		return nil, err
	}
	if _, err := s.opts.Services.Findings.Change(r.Context(), r.Principal, core.FindingSelection{IDs: []string{id}}, change); err != nil {
		return nil, err
	}
	return s.opts.Services.Findings.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiFindingHistory(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Findings.History(r.Context(), r.Principal, id, r.Page())
}

func (s *Server) apiExceptions(r *Request) (any, error) {
	f, err := core.ParseExceptionFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Exceptions.List(r.Context(), r.Principal, f, r.Page())
}

// ExceptionBody makes exceptions. With the scope "finding" it names findings
// by ids or filter, all of one detection. With "tag" or "all" it names the
// detection. ExpiresAt is a day or a time, at most a year ahead. Fault says what
// is wrong with a false alarm.
type ExceptionBody struct {
	SelectionBody
	Kind        core.ExceptionKind  `json:"kind"`
	Scope       core.ExceptionScope `json:"scope"`
	DetectionID string              `json:"detection_id,omitempty"`
	Tag         string              `json:"tag,omitempty"`
	Reason      string              `json:"reason"`
	ExpiresAt   string              `json:"expires_at"`
	Fault       core.Fault          `json:"fault,omitempty"`
	TicketURL   string              `json:"ticket_url,omitempty"`
}

// ExceptionsMade are the new exceptions and the number of findings that they
// cover.
type ExceptionsMade struct {
	Exceptions []core.Exception `json:"exceptions"`
	Findings   int              `json:"findings"`
}

func (s *Server) apiCreateException(r *Request) (any, error) {
	var b ExceptionBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	in := core.NewException{Kind: b.Kind, Scope: b.Scope, DetectionID: b.DetectionID, Tag: b.Tag, Reason: b.Reason, Fault: b.Fault, TicketURL: b.TicketURL}
	var problems core.Problems
	var err error
	if b.Scope == core.ScopeFinding || len(b.IDs) > 0 || b.Filter != nil {
		in.Findings, err = b.findings()
		problems.Add(err)
	}
	in.ExpiresAt, err = timeOf("expires_at", b.ExpiresAt)
	problems.Add(err)
	problems.Add(in.Check(r.Now))
	if err := problems.Err(); err != nil {
		return nil, err
	}
	made, n, err := s.opts.Services.Exceptions.Create(r.Context(), r.Principal, in)
	return ExceptionsMade{made, n}, err
}

// ExtendBody moves the end of exceptions.
type ExtendBody struct {
	IDs       []string `json:"ids"`
	Reason    string   `json:"reason"`
	ExpiresAt string   `json:"expires_at"`
}

func (s *Server) apiExtendExceptions(r *Request) (any, error) {
	var b ExtendBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	var problems core.Problems
	checkExceptionIDs(b.IDs, &problems)
	expires, err := timeOf("expires_at", b.ExpiresAt)
	problems.Add(err)
	problems.Add(core.CheckExceptionTerms(b.Reason, expires, r.Now))
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return Changed{len(b.IDs)}, s.opts.Services.Exceptions.Extend(r.Context(), r.Principal, b.IDs, b.Reason, expires)
}

// checkExceptionIDs checks which exceptions a call names.
func checkExceptionIDs(ids []string, problems *core.Problems) {
	switch {
	case len(ids) == 0:
		problems.Addf("ids", "Name at least one exception.")
	case len(ids) > core.MaxSelection:
		problems.Addf("ids", "At most %d exceptions can be named in one call.", core.MaxSelection)
	}
	for _, id := range ids {
		if !core.ValidID(id) {
			problems.Addf("ids", "%q is no id of an exception.", core.Visible(id, 40))
		}
	}
}

// IDsBody names objects.
type IDsBody struct {
	IDs []string `json:"ids"`
}

func (s *Server) apiRevokeExceptions(r *Request) (any, error) {
	var b IDsBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	var problems core.Problems
	checkExceptionIDs(b.IDs, &problems)
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return Changed{len(b.IDs)}, s.opts.Services.Exceptions.Revoke(r.Context(), r.Principal, b.IDs)
}

func (s *Server) apiException(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Exceptions.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiExceptionFindings(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Exceptions.Covered(r.Context(), r.Principal, id, r.Page())
}

func (s *Server) apiTargets(r *Request) (any, error) {
	return s.opts.Services.Targets.Current(r.Context(), r.Principal)
}

// TargetsBody is a policy for due dates. The shortest rule that fits counts.
type TargetsBody struct {
	Off   bool              `json:"off,omitempty"`
	Rules []core.TargetRule `json:"rules"`
}

// TargetsSet is the new policy and the number of findings whose date it has
// moved.
type TargetsSet struct {
	Policy  core.TargetPolicy `json:"policy"`
	Changed int               `json:"changed"`
}

func (s *Server) apiSetTargets(r *Request) (any, error) {
	var b TargetsBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	p, n, err := s.opts.Services.Targets.Set(r.Context(), r.Principal, b.Rules, b.Off)
	return TargetsSet{p, n}, err
}

func (s *Server) apiPreviewTargets(r *Request) (any, error) {
	var b TargetsBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	return s.opts.Services.Targets.Preview(r.Context(), r.Principal, b.Rules, b.Off)
}

func (s *Server) apiReports(r *Request) (any, error) {
	f, err := readReportFilter(r.URL.Query(), r.Now)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.Find(r.Context(), r.Principal, f, r.Page())
}

// ReportsMade are the reports that wait to be made: one, or one for each
// owner.
type ReportsMade struct {
	Reports []core.Report `json:"reports"`
}

func (s *Server) apiCreateReport(r *Request) (any, error) {
	var d core.ReportDefinition
	if err := ReadJSON(r, &d); err != nil {
		return nil, err
	}
	if err := d.Check(r.Now); err != nil {
		return nil, err
	}
	made, err := s.opts.Services.Reports.Create(r.Context(), r.Principal, d)
	return ReportsMade{made}, err
}

func (s *Server) apiReport(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.Get(r.Context(), r.Principal, id)
}

// ReportBody holds a report beyond its time, or lets it go.
type ReportBody struct {
	Keep *bool `json:"keep"`
}

func (s *Server) apiKeepReport(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var b ReportBody
	if err := ReadJSON(r, &b); err != nil {
		return nil, err
	}
	if b.Keep == nil {
		return nil, core.Invalidf("keep", "Send true to keep the report, or false.")
	}
	if err := s.opts.Services.Reports.Keep(r.Context(), r.Principal, id, *b.Keep); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiDeleteReport(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return nil, s.opts.Services.Reports.Delete(r.Context(), r.Principal, id)
}

func (s *Server) apiReportTemplates(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.Templates(r.Context(), r.Principal, r.Page())
}

func (s *Server) apiReportPlans(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.Plans(r.Context(), r.Principal, r.Page())
}

func (s *Server) apiRunPlan(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	made, err := s.opts.Services.Reports.RunPlan(r.Context(), r.Principal, id)
	return ReportsMade{made}, err
}

func (s *Server) apiSchedules(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Schedules.List(r.Context(), r.Principal, r.Page())
}

func (s *Server) apiCreateSchedule(r *Request) (any, error) {
	// A schedule that does not say so is on.
	in := core.ScheduleInput{Enabled: true}
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Schedules.Create(r.Context(), r.Principal, in)
}

func (s *Server) apiSchedule(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
}

// apiChangeSchedule changes the fields that the body names. The others keep
// their value.
func (s *Server) apiChangeSchedule(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	x, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
	if err != nil {
		return nil, err
	}
	in := core.ScheduleInput{Name: x.Name, All: x.All, Tags: x.Tags, Cadence: x.Cadence, LatestStart: x.LatestStart, Strict: x.Strict, Care: x.Care, Enabled: x.Enabled}
	for _, m := range x.Machines {
		in.MachineIDs = append(in.MachineIDs, m.ID)
	}
	// Decoding over the old cadence would leave fields of another kind in it.
	var body map[string]json.RawMessage
	if err := ReadJSON(r, &body); err != nil {
		return nil, err
	}
	names := func(name string) bool { _, ok := body[name]; return ok }
	if names("cadence") {
		in.Cadence = core.Cadence{}
	}
	// "All machines" and a choice of them exclude each other. The one that the
	// call names takes the place of the other.
	if names("all") && !names("machine_ids") && !names("tags") {
		if string(body["all"]) == "true" {
			in.MachineIDs, in.Tags = nil, nil
		}
	} else if !names("all") && (names("machine_ids") || names("tags")) {
		in.All = false
	}
	text, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if err := decodeJSON(strings.NewReader(string(text)), &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Schedules.Update(r.Context(), r.Principal, id, in)
}

func (s *Server) apiDeleteSchedule(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return nil, s.opts.Services.Schedules.Delete(r.Context(), r.Principal, id)
}

func (s *Server) apiRunSchedule(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Schedules.RunNow(r.Context(), r.Principal, id)
}

func (s *Server) apiDetections(r *Request) (any, error) {
	f, err := core.ParseDetectionFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Content.Detections(r.Context(), r.Principal, f, r.Page())
}

func (s *Server) apiDetectionCounts(r *Request) (any, error) {
	f, err := core.ParseDetectionFilter(r.URL.Query())
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Content.Counts(r.Context(), r.Principal, f)
}

func (s *Server) apiDetectionWords(r *Request) (any, error) {
	return s.opts.Services.Content.Words(r.Context(), r.Principal)
}

func (s *Server) apiDetectionCoverage(r *Request) (any, error) {
	return s.opts.Services.Content.Coverage(r.Context(), r.Principal)
}

func (s *Server) apiDetection(r *Request) (any, error) {
	id := r.PathValue("id")
	if len(id) > 200 {
		return nil, core.NotFoundf("There is no such detection.")
	}
	return s.opts.Services.Content.Detection(r.Context(), r.Principal, id)
}

func (s *Server) apiContent(r *Request) (any, error) {
	return s.opts.Services.Content.Status(r.Context(), r.Principal)
}

func (s *Server) apiContentVersions(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Content.Versions(r.Context(), r.Principal, r.Page())
}

func (s *Server) apiPullContent(r *Request) (any, error) {
	return s.opts.Services.Content.Pull(r.Context(), r.Principal)
}

func (s *Server) apiDiscovery(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Discoveries.Get(r.Context(), r.Principal, id)
}

// limitOf checks the parameter limit of the API. The pages are more patient.
func limitOf(r *Request) error {
	text := r.URL.Query().Get("limit")
	if text == "" {
		return nil
	}
	if n, err := strconv.Atoi(text); err != nil || n < 1 || n > core.MaxPageSize {
		return core.Invalidf("limit", "%s", fmt.Sprintf("The limit is a number from 1 to %d.", core.MaxPageSize))
	}
	return nil
}
