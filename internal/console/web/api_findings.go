package web

import (
	"net/http"
	"net/url"
	"slices"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The JSON API of findings. It calls the same services as the pages. A list
// is {"items": [...], "next": "..."} and takes "cursor" and "limit". Without a
// state in the query a list has findings in every state: the default of the
// page is for people.

// apiFilter reads the filter and the order of a list.
func apiFilter(r *Request) (core.FindingFilter, core.FindingSort, core.Order, error) {
	q := r.URL.Query()
	f, err := core.ParseFindingFilter(q, core.PageParameters()...)
	return f, core.FindingSort(q.Get("sort")), core.Order(q.Get("order") == "desc"), err
}

func (s *Server) apiFindings(w http.ResponseWriter, r *Request) error {
	f, sort, order, err := apiFilter(r)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Findings.List(r.Context(), r.Principal, f, sort, order, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

func (s *Server) apiFindingCounts(w http.ResponseWriter, r *Request) error {
	f, _, _, err := apiFilter(r)
	if err != nil {
		return err
	}
	counts, err := s.opts.Services.Findings.Count(r.Context(), r.Principal, f)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, map[string]any{"counts": counts})
}

func (s *Server) apiFinding(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	d, err := s.opts.Services.Findings.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, d)
}

func (s *Server) apiFindingHistory(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Findings.History(r.Context(), r.Principal, id, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

// apiSelection names findings: {"ids": [...]} or {"filter": "state=open&..."}.
type apiSelection struct {
	IDs    []string `json:"ids"`
	Filter *string  `json:"filter"`
}

func (x apiSelection) selection() (core.FindingSelection, error) {
	sel := core.FindingSelection{IDs: x.IDs}
	if x.Filter != nil {
		q, err := url.ParseQuery(*x.Filter)
		if err != nil {
			return sel, core.Invalidf("filter", "The filter is no query, for example state=open&kev=true.")
		}
		f, err := core.ParseFindingFilter(q)
		if err != nil {
			return sel, err
		}
		sel.Filter = &f
	}
	return sel, sel.Check()
}

// apiWork is what an API call can change on a finding. A field that is left
// out stays as it is. "" as due_at goes back to the date of the target policy,
// and "" as owner to the owner of the machine.
type apiWork struct {
	Work      *core.WorkState `json:"work"`
	Owner     *string         `json:"owner"`
	Note      *string         `json:"note"`
	AddNote   *string         `json:"add_note"`
	TicketURL *string         `json:"ticket_url"`
	DueAt     *string         `json:"due_at"`
}

func (x apiWork) change() (core.WorkChange, error) {
	c := core.WorkChange{State: x.Work, Owner: x.Owner, Note: x.Note, AddNote: x.AddNote, TicketURL: x.TicketURL}
	if x.DueAt == nil {
		return c, nil
	}
	at, err := apiTime("due_at", *x.DueAt)
	c.DueAt = &at
	return c, err
}

// apiTime reads a day or a time. "" is the zero time.
func apiTime(field, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.DateOnly, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, core.Invalidf(field, "Give a day such as 2027-01-31, or a time in RFC 3339.")
}

func (s *Server) apiFindingsChange(w http.ResponseWriter, r *Request) error {
	var in struct {
		apiSelection
		apiWork
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	sel, err := in.selection()
	if err != nil {
		return err
	}
	return s.apiChange(w, r, sel, in.apiWork)
}

func (s *Server) apiFindingChange(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var in apiWork
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	// One finding that is not there is "not found", and not "0 changed".
	if _, err := s.opts.Services.Findings.Get(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.apiChange(w, r, core.FindingSelection{IDs: []string{id}}, in)
}

func (s *Server) apiChange(w http.ResponseWriter, r *Request, sel core.FindingSelection, in apiWork) error {
	change, err := in.change()
	if err != nil {
		return err
	}
	n, err := s.opts.Services.Findings.Change(r.Context(), r.Principal, sel, change)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, map[string]int{"changed": n})
}

func (s *Server) apiFindingsCheck(w http.ResponseWriter, r *Request) error {
	var in apiSelection
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	sel, err := in.selection()
	if err != nil {
		return err
	}
	scan, err := s.opts.Services.Findings.CheckAgain(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	w.Header().Set("Location", "/api/v1/scans/"+scan.ID)
	return WriteJSON(w, http.StatusAccepted, scan)
}

// apiExceptionCreate makes exceptions. With the scope "finding" it takes a
// selection of findings of one detection, else a detection.
func (s *Server) apiExceptionCreate(w http.ResponseWriter, r *Request) error {
	var in struct {
		apiSelection
		Kind        core.ExceptionKind  `json:"kind"`
		Scope       core.ExceptionScope `json:"scope"`
		DetectionID string              `json:"detection_id"`
		Tag         string              `json:"tag"`
		Reason      string              `json:"reason"`
		ExpiresAt   string              `json:"expires_at"`
		Fault       core.Fault          `json:"fault"`
		TicketURL   string              `json:"ticket_url"`
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	x := core.NewException{Kind: in.Kind, Scope: in.Scope, DetectionID: in.DetectionID, Tag: in.Tag, Reason: in.Reason, Fault: in.Fault, TicketURL: in.TicketURL}
	var problems core.Problems
	var err error
	if in.Scope == core.ScopeFinding {
		x.Findings, err = in.selection()
		problems.Add(err)
	}
	x.ExpiresAt, err = apiTime("expires_at", in.ExpiresAt)
	problems.Add(err)
	problems.Add(x.Check(r.Now))
	if err := problems.Err(); err != nil {
		return err
	}
	made, n, err := s.opts.Services.Exceptions.Create(r.Context(), r.Principal, x)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusCreated, map[string]any{"exceptions": made, "findings": n})
}

// apiTrend is the line of the overview for any set of findings. Without days
// it is the last 30.
func (s *Server) apiTrend(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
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
	delete(q, "from")
	delete(q, "to")
	// The names are those of the filter of a list. What a trend cannot answer
	// is an error and not ignored.
	for name := range q {
		if !slices.Contains([]string{"verdict", "priority", "kev", "machine", "tag", "owner"}, name) {
			problems.Addf(core.Visible(name, 60), "A trend takes from, to, verdict, priority, kev, machine, tag and owner.")
		}
	}
	f, err := core.ParseFindingFilter(q, sortedKeys(q)...)
	problems.Add(err)
	if err := problems.Err(); err != nil {
		return err
	}
	points, err := s.opts.Services.Dashboard.Trend(r.Context(), r.Principal, core.SpanFilter{Scope: core.Scope{Machines: f.Machines, Tags: f.Tags, Owners: f.Owners},
		Verdicts: append([]model.Verdict{}, f.Verdicts...), Priorities: f.Priorities, KEV: f.KEV}, from, to)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, map[string]any{"points": points})
}
