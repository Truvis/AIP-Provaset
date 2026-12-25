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
	"provaset/internal/model"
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
		return WriteJSON(w, code, v)
	}
}

// apiQuery reads the parameters of a list and refuses those that the route
// does not know: a mistyped filter must not show everything.
func apiQuery(r *Request, known ...string) (Query, error) {
	q := Query(r.URL.Query())
	return q, only(q, append(known, "cursor", "limit")...)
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

func (b SelectionBody) selection() Selection {
	s := Selection{IDs: b.IDs}
	if b.Filter != nil {
		s.All, s.Filter = true, *b.Filter
	}
	return s
}

func (b SelectionBody) findings() (core.FindingSelection, error) {
	if len(b.IDs) > 0 && b.Filter != nil {
		return core.FindingSelection{}, core.Invalidf("ids", "Send ids or a filter, not both.")
	}
	return b.selection().findings()
}

func (b SelectionBody) machines() (core.MachineSelection, error) {
	if len(b.IDs) > 0 && b.Filter != nil {
		return core.MachineSelection{}, core.Invalidf("ids", "Send ids or a filter, not both.")
	}
	return b.selection().machines()
}

// Changed is the number of objects that a call has changed.
type Changed struct {
	Changed int `json:"changed"`
}

// moment reads a time of the API: RFC 3339, or a day, which means its end.
func moment(field, text string) (time.Time, error) {
	if text == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, text); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.DateOnly, text); err == nil {
		return Date(core.DayOf(t)).End(), nil
	}
	return time.Time{}, core.Invalidf(field, "Write a day such as 2026-12-25, or a time such as 2026-12-25T17:00:00Z.")
}

func (s *Server) apiSearch(r *Request) (any, error) {
	q, err := apiQuery(r, "q")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Dashboard.Search(r.Context(), r.Principal, q.Get("q"))
}

func (s *Server) apiTrend(r *Request) (any, error) {
	q, err := apiQuery(r, "from", "to", "verdict", "priority", "kev", "machine", "tag", "owner")
	if err != nil {
		return nil, err
	}
	f := core.SpanFilter{Scope: core.Scope{Machines: q["machine"], Tags: q["tag"], Owners: q["owner"]}, Verdicts: typed[model.Verdict](q["verdict"]), Priorities: typed[model.Level](q["priority"])}
	kev, err := pick(q, "kev", "", "true", "false")
	if err != nil {
		return nil, err
	}
	if kev != "" {
		yes := kev == "true"
		f.KEV = &yes
	}
	to := core.Day(q.Get("to"))
	if to == "" {
		to = core.DayOf(r.Now)
	}
	from := core.Day(q.Get("from"))
	if from == "" {
		from = core.DayOf(to.Time().AddDate(0, 0, 1-trendDays))
	}
	days, err := s.opts.Services.Dashboard.Trend(r.Context(), r.Principal, f, from, to)
	return TrendAnswer{days}, err
}

// TrendAnswer is one entry for each day.
type TrendAnswer struct {
	Days []core.TrendPoint `json:"days"`
}

func (s *Server) apiMachines(r *Request) (any, error) {
	q := Query(r.URL.Query())
	f, err := core.ParseMachineFilter(url.Values(q), listParameters...)
	if err != nil {
		return nil, err
	}
	sort, order, err := sorting(q, []core.MachineSort{core.SortMachineName, core.SortMachineLastScan, core.SortMachineCreated}, core.SortMachineName, core.SortMachineLastScan, core.SortMachineCreated)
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
	n, err := s.opts.Services.Machines.ChangeMany(r.Context(), r.Principal, sel, core.MachineBulkChange{AddTags: in.AddTags, RemoveTags: in.RemoveTags, CredentialID: in.CredentialID,
		Enabled: in.Enabled, Importance: in.Importance, Internet: in.Internet, Owner: in.Owner})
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
	q, err := apiQuery(r, "kind", "state", "trigger", "machine", "schedule")
	if err != nil {
		return nil, err
	}
	delete(q, "cursor")
	f, err := scanFilter(q)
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
}

func (s *Server) apiStartScan(r *Request) (any, error) {
	var in ScanBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Start(r.Context(), r.Principal, core.NewScan{Kind: in.Kind, All: in.All, MachineIDs: in.MachineIDs, Tags: in.Tags, NotCheckedBy: in.NotCheckedBy, Strict: in.Strict})
}

func (s *Server) apiScan(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Get(r.Context(), r.Principal, id)
}

var targetStates = []core.TargetState{core.TargetQueued, core.TargetRunning, core.TargetCompleted, core.TargetFailed, core.TargetCancelled, core.TargetInterrupted, core.TargetSkipped}

func (s *Server) apiScanTargets(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	q, err := apiQuery(r, "state")
	if err != nil {
		return nil, err
	}
	states, err := several(q, "state", targetStates)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Targets(r.Context(), r.Principal, id, states, r.Page())
}

// several reads a parameter that can stand there more than once.
func several[T ~string](q Query, name string, known []T) ([]T, error) {
	values := typed[T](q[name])
	for _, v := range values {
		if !slices.Contains(known, v) {
			return nil, core.Invalidf(name, "%q is not one of: %s.", core.Visible(string(v), 40), strings.Join(strs(known), ", "))
		}
	}
	return values, nil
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
	kinds, err := several(q, "kind", core.EventKinds())
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Changes(r.Context(), r.Principal, id, kinds, r.Page())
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

func (s *Server) apiFindings(r *Request) (any, error) {
	q := Query(r.URL.Query())
	f, err := core.ParseFindingFilter(url.Values(q), listParameters...)
	if err != nil {
		return nil, err
	}
	sort, order, err := findingSort(q, core.SortFindingUrgency)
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
// it is, an empty text clears it. DueAt is a day or a time.
type WorkBody struct {
	Work      *core.WorkState `json:"work,omitempty"`
	Owner     *string         `json:"owner,omitempty"`
	Note      *string         `json:"note,omitempty"`
	TicketURL *string         `json:"ticket_url,omitempty"`
	DueAt     *string         `json:"due_at,omitempty"`
}

func (b WorkBody) change() (core.WorkChange, error) {
	c := core.WorkChange{State: b.Work, Owner: b.Owner, Note: b.Note, TicketURL: b.TicketURL}
	if b.DueAt != nil {
		due, err := moment("due_at", *b.DueAt)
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
	before, err := s.opts.Services.Findings.Get(r.Context(), r.Principal, id)
	if err != nil {
		return nil, err
	}
	n, err := s.opts.Services.Findings.Change(r.Context(), r.Principal, core.FindingSelection{IDs: []string{id}}, change)
	if err != nil {
		return nil, err
	}
	if n == 0 && before.Finding.Status != core.FindingOpen && before.Finding.Status != core.FindingAccepted && before.Finding.Status != core.FindingFalseAlarm {
		return nil, core.Conflictf("This finding is closed. Nothing is left to work on.")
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
	q, err := apiQuery(r, "state", "kind", "detection")
	if err != nil {
		return nil, err
	}
	f, _, err := exceptionFilter(q)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Exceptions.List(r.Context(), r.Principal, f, r.Page())
}

// ExceptionBody makes exceptions. With the scope "finding" it names findings
// by ids or filter, all of one detection. With "tag" or "all" it names the
// detection. ExpiresAt is a day or a time, at most a year ahead.
type ExceptionBody struct {
	SelectionBody
	Kind        core.ExceptionKind  `json:"kind"`
	Scope       core.ExceptionScope `json:"scope"`
	DetectionID string              `json:"detection_id,omitempty"`
	Tag         string              `json:"tag,omitempty"`
	Reason      string              `json:"reason"`
	ExpiresAt   string              `json:"expires_at"`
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
	expires, err := moment("expires_at", b.ExpiresAt)
	if err != nil {
		return nil, err
	}
	in := core.NewException{Kind: b.Kind, Scope: b.Scope, DetectionID: b.DetectionID, Tag: b.Tag, Reason: b.Reason, ExpiresAt: expires}
	if b.Scope == core.ScopeFinding || len(b.IDs) > 0 || b.Filter != nil {
		if in.Findings, err = b.findings(); err != nil {
			return nil, err
		}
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
	expires, err := moment("expires_at", b.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return Changed{len(b.IDs)}, s.opts.Services.Exceptions.Extend(r.Context(), r.Principal, b.IDs, b.Reason, expires)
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
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Reports.List(r.Context(), r.Principal, r.Page())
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
	var in core.ScheduleInput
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
	in := core.ScheduleInput{Name: x.Name, All: x.All, Tags: x.Tags, Cadence: x.Cadence, LatestStart: x.LatestStart, Strict: x.Strict, Enabled: x.Enabled}
	for _, m := range x.Machines {
		in.MachineIDs = append(in.MachineIDs, m.ID)
	}
	// Decoding over the old cadence would leave fields of another kind in it.
	var body map[string]json.RawMessage
	if err := ReadJSON(r, &body); err != nil {
		return nil, err
	}
	if _, ok := body["cadence"]; ok {
		in.Cadence = core.Cadence{}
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
	q, err := apiQuery(r, "q", "severity", "tier", "kev", "reviewed", "probe", "conditions", "platform", "found")
	if err != nil {
		return nil, err
	}
	delete(q, "cursor")
	f, err := detectionFilter(q)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Content.Detections(r.Context(), r.Principal, f, r.Page())
}

func (s *Server) apiDetectionCounts(r *Request) (any, error) {
	f, err := detectionFilter(Query(r.URL.Query()))
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Content.Counts(r.Context(), r.Principal, f)
}

func (s *Server) apiDetection(r *Request) (any, error) {
	return s.opts.Services.Content.Detection(r.Context(), r.Principal, r.PathValue("id"))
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
