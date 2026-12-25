package web

import (
	"context"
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

// FilterChoices is what the filter bar of findings, fixes and closed findings
// offers besides fixed values.
type FilterChoices struct {
	Owners []string           `json:"owners"`
	Tags   []core.TagCount    `json:"tags"`
	Saved  []core.SavedFilter `json:"saved"`
}

func (s *Server) choices(r *Request, page core.FilterPage) (c FilterChoices, err error) {
	if c.Owners, err = s.opts.Services.Findings.Owners(r.Context(), r.Principal); err != nil {
		return c, err
	}
	if c.Tags, err = s.opts.Services.Machines.Tags(r.Context(), r.Principal); err != nil {
		return c, err
	}
	c.Saved, err = s.opts.Services.SavedFilters.List(r.Context(), r.Principal, page)
	return c, err
}

// openOnly is what lists of findings show when nobody asks for another state.
var openOnly = url.Values{"state": {string(core.FindingOpen)}}

// FixesPage lists the updates that end open findings, the most urgent first.
type FixesPage struct {
	Filter  Query           `json:"filter"`
	Fixes   []core.FixGroup `json:"fixes"`
	Next    string          `json:"next,omitempty"`
	Choices FilterChoices   `json:"choices"`
}

func (s *Server) fixes(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	f, err := core.ParseFindingFilter(r.URL.Query(), core.PageParameters()...)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Findings.Fixes(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	c, err := s.choices(r, core.FilterFixes)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "fixes", "Fixes", FixesPage{Filter: q, Fixes: list.Items, Next: next(r, list.Next), Choices: c})
}

// FixPage is one update: what it closes and on which machines. Command is
// empty, because the installed packages of a machine are needed for it
// (decision U18), and nothing delivers them yet.
type FixPage struct {
	Fix        core.FixGroup         `json:"fix"`
	Detections []core.DetectionGroup `json:"detections"`
	Machines   []FixMachine          `json:"machines"`
	// Next is the following page of the machines.
	Next string `json:"next,omitempty"`
	// Selection is the filter of all findings of this fix, for "all of them".
	Selection string `json:"selection"`
}

// FixMachine is a machine that waits for an update, with its most urgent
// finding that the update ends.
type FixMachine struct {
	core.MachineGroup
	Worst core.Finding `json:"worst"`
}

func (s *Server) fix(w http.ResponseWriter, r *Request) error {
	fix, err := r.PathFix()
	if err != nil {
		return err
	}
	findings := s.opts.Services.Findings
	data := FixPage{Machines: []FixMachine{}}
	if data.Fix, err = findings.Fix(r.Context(), r.Principal, fix.Key()); err != nil {
		return err
	}
	f := core.FindingFilter{FixKey: fix.Key(), States: []core.FindingState{core.FindingOpen}}
	data.Selection = core.EncodeFindingFilter(f).Encode()
	detections, err := findings.ByDetection(r.Context(), r.Principal, f, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	data.Detections = detections.Items
	machines, err := findings.ByMachine(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	data.Next = next(r, machines.Next)
	ids := make([]string, len(machines.Items))
	for i, m := range machines.Items {
		ids[i] = m.Machine.ID
	}
	worst, err := findings.First(r.Context(), r.Principal, f, core.GroupMachine, ids, 1)
	if err != nil {
		return err
	}
	for _, m := range machines.Items {
		row := FixMachine{MachineGroup: m}
		if list := worst[m.Machine.ID]; len(list) > 0 {
			row.Worst = list[0]
		}
		data.Machines = append(data.Machines, row)
	}
	return s.Render(w, r, http.StatusOK, "fix", "Fix", data)
}

// FindingsPage is the list of findings. Without a state in the address it
// shows open ones, and Filter then says so. Group is "detection" (the usual
// one), "machine" or "none". Groups is set for the first two, Findings for the
// last. Sort and Desc are for the group "none": in a group the most urgent
// finding is the first one.
type FindingsPage struct {
	Filter   Query               `json:"filter"`
	Group    string              `json:"group"`
	Sort     core.FindingSort    `json:"sort"`
	Desc     bool                `json:"desc"`
	Groups   []FindingGroup      `json:"groups,omitempty"`
	Findings []core.Finding      `json:"findings,omitempty"`
	Next     string              `json:"next,omitempty"`
	Counts   []core.FindingCount `json:"counts"`
	Total    int                 `json:"total"`
	Columns  []string            `json:"columns"`
	Choices  FilterChoices       `json:"choices"`
}

// FindingGroup is one detection or one machine with its first findings. More
// is how many are not listed here.
type FindingGroup struct {
	Detection *core.DetectionGroup `json:"detection,omitempty"`
	Machine   *core.MachineGroup   `json:"machine,omitempty"`
	Findings  []core.Finding       `json:"findings"`
	More      int                  `json:"more"`
	// Filter is the query that lists all findings of the group.
	Filter string `json:"filter"`
}

const (
	groupsOnPage    = 25
	findingsOfGroup = 10
)

// findingColumns are the columns that a person can choose, with those that
// are shown without a choice first.
var findingColumns = []string{"verdict", "priority", "installed", "fixed", "owner", "due", "first_seen", "severity", "work", "ticket", "last_seen"}

const usualColumns = 6

func columnsOf(q Query) ([]string, error) {
	chosen := q["columns"]
	if len(chosen) == 0 {
		return findingColumns[:usualColumns], nil
	}
	for _, c := range chosen {
		if !slices.Contains(findingColumns, c) {
			return nil, core.Invalidf("columns", "There is no column %q.", core.Visible(c, 40))
		}
	}
	return chosen, nil
}

func (s *Server) findings(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, openOnly)
	f, err := core.ParseFindingFilter(url.Values(q), core.PageParameters()...)
	if err != nil {
		return err
	}
	data := FindingsPage{Filter: q}
	if data.Columns, err = columnsOf(q); err != nil {
		return err
	}
	if data.Group, err = pick(q, "group", "detection", "detection", "machine", "none"); err != nil {
		return err
	}
	var order core.Order
	if data.Sort, order, err = findingSort(q, core.SortFindingUrgency); err != nil {
		return err
	}
	data.Desc = bool(order)
	findings := s.opts.Services.Findings
	page := r.Page()
	if data.Group != "none" && page.Limit == 0 {
		page.Limit = groupsOnPage
	}
	switch data.Group {
	case "none":
		list, err := findings.List(r.Context(), r.Principal, f, data.Sort, order, page)
		if err != nil {
			return err
		}
		data.Findings, data.Next = list.Items, next(r, list.Next)
	case "detection":
		list, err := findings.ByDetection(r.Context(), r.Principal, f, page)
		if err != nil {
			return err
		}
		data.Next = next(r, list.Next)
		ids := make([]string, len(list.Items))
		groups := make([]FindingGroup, len(list.Items))
		for i, d := range list.Items {
			one := f
			one.DetectionID = d.DetectionID
			ids[i], groups[i] = d.DetectionID, FindingGroup{Detection: &d, Filter: core.EncodeFindingFilter(one).Encode()}
		}
		if data.Groups, err = s.fillGroups(r, f, core.GroupDetection, ids, groups); err != nil {
			return err
		}
	case "machine":
		list, err := findings.ByMachine(r.Context(), r.Principal, f, page)
		if err != nil {
			return err
		}
		data.Next = next(r, list.Next)
		ids := make([]string, len(list.Items))
		groups := make([]FindingGroup, len(list.Items))
		for i, m := range list.Items {
			one := f
			one.Machines = []string{m.Machine.ID}
			ids[i], groups[i] = m.Machine.ID, FindingGroup{Machine: &m, Filter: core.EncodeFindingFilter(one).Encode()}
		}
		if data.Groups, err = s.fillGroups(r, f, core.GroupMachine, ids, groups); err != nil {
			return err
		}
	}
	if data.Counts, err = findings.Count(r.Context(), r.Principal, f); err != nil {
		return err
	}
	for _, c := range data.Counts {
		data.Total += c.N
	}
	if data.Choices, err = s.choices(r, core.FilterFindings); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "findings", "Findings", data)
}

// fillGroups adds the first findings to each group, all of them with one
// question to the store.
func (s *Server) fillGroups(r *Request, f core.FindingFilter, by core.FindingGroup, ids []string, groups []FindingGroup) ([]FindingGroup, error) {
	first, err := s.opts.Services.Findings.First(r.Context(), r.Principal, f, by, ids, findingsOfGroup)
	if err != nil {
		return nil, err
	}
	for i, id := range ids {
		g := &groups[i]
		if g.Findings = first[id]; g.Findings == nil {
			g.Findings = []core.Finding{}
		}
		n := 0
		if g.Detection != nil {
			for _, x := range g.Detection.Verdicts {
				n += x
			}
		} else {
			n = g.Machine.Findings
		}
		g.More = max(0, n-len(g.Findings))
	}
	return groups, nil
}

// ClosedPage lists findings that a scan closed, the last one first. Not
// resolved are those that ended without a fix: Retired is the number of
// findings whose detection left the content.
type ClosedPage struct {
	Filter   Query          `json:"filter"`
	Findings []core.Finding `json:"findings"`
	Next     string         `json:"next,omitempty"`
	Resolved int            `json:"resolved"`
	Retired  int            `json:"retired"`
	Choices  FilterChoices  `json:"choices"`
}

var closedStates = url.Values{"state": {string(core.FindingResolved), string(core.FindingRetired)}}

func (s *Server) closed(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, closedStates)
	f, err := core.ParseFindingFilter(url.Values(q), core.PageParameters()...)
	if err != nil {
		return err
	}
	for _, state := range f.States {
		if state != core.FindingResolved && state != core.FindingRetired {
			return core.Invalidf("state", "This page shows closed findings only. Open ones are on the page \"Findings\".")
		}
	}
	sort, order, err := findingSort(q, core.SortFindingClosed)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Findings.List(r.Context(), r.Principal, f, sort, order, r.Page())
	if err != nil {
		return err
	}
	data := ClosedPage{Filter: q, Findings: list.Items, Next: next(r, list.Next)}
	counts, err := s.opts.Services.Findings.Count(r.Context(), r.Principal, f)
	if err != nil {
		return err
	}
	for _, c := range counts {
		if c.Status == core.FindingRetired {
			data.Retired += c.N
		} else {
			data.Resolved += c.N
		}
	}
	if data.Choices, err = s.choices(r, core.FilterFindings); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "closed", "Closed findings", data)
}

// WorkForm is what people add to one finding. A field that is not in the
// form stays as it is, an empty one is cleared.
type WorkForm struct {
	Work   *string `form:"work" json:"work"`
	Owner  *string `form:"owner" json:"owner"`
	Due    *Date   `form:"due" json:"due"`
	Note   *string `form:"note" json:"note"`
	Ticket *string `form:"ticket_url" json:"ticket_url"`
}

func (f WorkForm) change() core.WorkChange {
	c := core.WorkChange{Owner: f.Owner, Note: f.Note, TicketURL: f.Ticket}
	if f.Work != nil {
		state := core.WorkState(*f.Work)
		c.State = &state
	}
	if f.Due != nil {
		due := f.Due.End()
		c.DueAt = &due
	}
	return c
}

// FindingPage is one finding: verdict, chain of checks, fix, work, history.
// Text from the machine and from content is in many of its fields. Show it with
// "visible".
type FindingPage struct {
	core.FindingDetail
	// Detection is the active version, nil when it has left the content.
	Detection *model.Detection `json:"detection"`
	Machine   core.Machine     `json:"machine"`
	// Similar is the number of other machines with an open finding of the
	// same detection.
	Similar int                 `json:"similar"`
	History []core.FindingEvent `json:"history"`
	// HistoryNext is the following page of the history.
	HistoryNext string `json:"history_next,omitempty"`
	// Readable has commands for the machine that make unreadable settings
	// readable. It is empty when nothing is missing, or nothing is known that
	// helps.
	Readable []core.Command `json:"readable,omitempty"`
	// List is the query of the list that the page was opened from. Previous
	// and following finding belong to it.
	List       string          `json:"list,omitempty"`
	Neighbours core.Neighbours `json:"neighbours"`
	// Checking is a scan of the machine that waits or runs, "" without one.
	Checking string   `json:"checking,omitempty"`
	Owners   []string `json:"owners"`
	Form     WorkForm `json:"form"`
	Problems Problems `json:"problems"`
}

func (s *Server) findingData(r *Request, id string, form *WorkForm, p Problems) (data FindingPage, err error) {
	ctx, services := r.Context(), s.opts.Services
	if data.FindingDetail, err = services.Findings.Get(ctx, r.Principal, id); err != nil {
		return data, err
	}
	data.Detection = data.FindingDetail.Detection
	f := data.Finding
	if data.Machine, err = services.Machines.Get(ctx, r.Principal, f.Machine.ID); err != nil {
		return data, err
	}
	same, err := services.Findings.Total(ctx, r.Principal, core.FindingFilter{DetectionID: f.DetectionID, States: []core.FindingState{core.FindingOpen}})
	if err != nil {
		return data, err
	}
	data.Similar = same.N
	if f.Status == core.FindingOpen {
		data.Similar--
	}
	page := core.Page{Cursor: r.URL.Query().Get("cursor")}
	history, err := services.Findings.History(ctx, r.Principal, id, page)
	if err != nil {
		return data, err
	}
	data.History, data.HistoryNext = history.Items, next(r, history.Next)
	data.Readable = readable(data.Machine, f.MissingFacts)

	if list := r.URL.Query().Get("list"); list != "" {
		q, err := url.ParseQuery(list)
		if err != nil {
			return data, core.Invalidf("list", "The list that this page was opened from cannot be read.")
		}
		filter, err := core.ParseFindingFilter(q, core.PageParameters()...)
		if err != nil {
			return data, err
		}
		sort, order, err := findingSort(Query(q), core.SortFindingUrgency)
		if err != nil {
			return data, err
		}
		data.List = q.Encode()
		if data.Neighbours, err = services.Findings.Neighbours(ctx, r.Principal, id, filter, sort, order); err != nil {
			return data, err
		}
	}
	if data.Checking, err = s.running(r, f.Machine.ID); err != nil {
		return data, err
	}
	if data.Owners, err = services.Findings.Owners(ctx, r.Principal); err != nil {
		return data, err
	}
	if form != nil {
		data.Form, data.Problems = *form, p
		return data, nil
	}
	work, own, due := string(f.Work.State), f.Work.Owner, dateOf(f.Work.DueAt)
	data.Form = WorkForm{Work: &work, Owner: &own, Due: &due, Note: &f.Work.Note, Ticket: &f.Work.TicketURL}
	return data, nil
}

// running returns a scan of a machine that has not ended.
func (s *Server) running(r *Request, machineID string) (string, error) {
	for _, state := range []core.ScanState{core.ScanRunning, core.ScanQueued} {
		list, err := s.opts.Services.Scans.List(r.Context(), r.Principal, core.ScanFilter{MachineID: machineID, State: state}, core.Page{Limit: 1})
		if err != nil {
			return "", err
		}
		if len(list.Items) > 0 {
			return list.Items[0].ID, nil
		}
	}
	return "", nil
}

// readable returns the commands that open what a scan could not read. The one
// case that is known are the settings of the ssh server on systems where only
// root may read them.
func readable(m core.Machine, missing []string) []core.Command {
	if m.Kind != core.AccessSSH || !slices.ContainsFunc(missing, func(f string) bool { return f == model.UnknownSSHD || strings.HasPrefix(f, "sshd.") }) {
		return nil
	}
	commands, err := core.ReadSSHDConfig(m.Account())
	if err != nil {
		return nil // an account name that cannot stand in a command
	}
	return commands
}

func (s *Server) finding(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.findingData(r, id, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "finding", data.Finding.DetectionID, data)
}

func (s *Server) changeFinding(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f WorkForm
	n := 0
	if err = readForm(r, &f); err == nil {
		n, err = s.opts.Services.Findings.Change(r.Context(), r.Principal, core.FindingSelection{IDs: []string{id}}, f.change())
	}
	if err != nil {
		return s.again(w, r, err, "finding", "Finding", func(p Problems) (any, error) { return s.findingData(r, id, &f, p) })
	}
	return done(w, r, back(r.URL.Query().Get("next"), "/findings/"+id), "findings_changed", n)
}

func (s *Server) checkFinding(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	scan, err := s.opts.Services.Findings.CheckAgain(r.Context(), r.Principal, core.FindingSelection{IDs: []string{id}})
	if err != nil {
		return err
	}
	return done(w, r, "/findings/"+id, "scan_queued", scan.Machines)
}

// FindingsForm is a bulk action on findings. The list sends the selection with
// Do to /findings/selection. That page shows number and effect, asks for the
// value, and sends all of it to /findings/change or /findings/check.
type FindingsForm struct {
	Selection
	// Do is owner, due, note, ticket, work, check or exception.
	Do string `form:"do" json:"do"`
	WorkForm
}

// FindingsConfirmPage stands between a selection and its effect (CONSOLE.md
// section 9): it names the number, and nothing has changed yet.
type FindingsConfirmPage struct {
	Form    FindingsForm          `json:"form"`
	Preview core.SelectionPreview `json:"preview"`
	// Examples are the first findings of the selection.
	Examples []core.Finding `json:"examples"`
	Owners   []string       `json:"owners"`
	Problems Problems       `json:"problems"`
}

var findingActions = []string{"owner", "due", "note", "ticket", "work", "check", "exception"}

func (s *Server) confirmData(r *Request, f FindingsForm, p Problems) (data FindingsConfirmPage, err error) {
	sel, err := f.findings()
	if err != nil {
		return data, err
	}
	data = FindingsConfirmPage{Form: f, Problems: p, Examples: []core.Finding{}}
	if data.Preview, err = s.opts.Services.Findings.Preview(r.Context(), r.Principal, sel); err != nil {
		return data, err
	}
	if data.Examples, err = s.selected(r, sel); err != nil {
		return data, err
	}
	data.Owners, err = s.opts.Services.Findings.Owners(r.Context(), r.Principal)
	return data, err
}

const examplesOnPage = 20

// selected returns the first findings of a selection.
func (s *Server) selected(r *Request, sel core.FindingSelection) ([]core.Finding, error) {
	if sel.Filter != nil {
		list, err := s.opts.Services.Findings.List(r.Context(), r.Principal, *sel.Filter, core.SortFindingUrgency, core.Descending, core.Page{Limit: examplesOnPage})
		return list.Items, err
	}
	out := []core.Finding{}
	for _, id := range sel.IDs[:min(len(sel.IDs), examplesOnPage)] {
		d, err := s.opts.Services.Findings.Get(r.Context(), r.Principal, id)
		if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
			continue // it was deleted with its machine meanwhile
		}
		if err != nil {
			return nil, err
		}
		out = append(out, d.Finding)
	}
	return out, nil
}

func (s *Server) selectFindings(w http.ResponseWriter, r *Request) error {
	var f FindingsForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	if !slices.Contains(findingActions, f.Do) {
		return core.Invalidf("do", "Choose what to do with the selection.")
	}
	f.Next = back(f.Next, "/findings")
	if f.Do == "exception" {
		return s.exceptionForSelection(w, r, f.Selection)
	}
	data, err := s.confirmData(r, f, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "findings-confirm", confirmTitle(f.Do), data)
}

func confirmTitle(do string) string {
	return map[string]string{"owner": "Set the owner", "due": "Set the due date", "note": "Set the note", "ticket": "Set the ticket", "work": "Set the state of the work", "check": "Check again"}[do]
}

func (s *Server) changeFindings(w http.ResponseWriter, r *Request) error {
	var f FindingsForm
	err := readForm(r, &f)
	f.Next = back(f.Next, "/findings")
	n := 0
	if err == nil {
		var sel core.FindingSelection
		if sel, err = f.findings(); err == nil {
			n, err = s.opts.Services.Findings.Change(r.Context(), r.Principal, sel, f.change())
		}
	}
	if err != nil {
		return s.again(w, r, err, "findings-confirm", confirmTitle(f.Do), func(p Problems) (any, error) { return s.confirmData(r, f, p) })
	}
	return done(w, r, f.Next, "findings_changed", n)
}

func (s *Server) checkFindings(w http.ResponseWriter, r *Request) error {
	var f struct {
		Selection
		Do string `form:"do"`
	}
	if err := readForm(r, &f); err != nil {
		return err
	}
	sel, err := f.findings()
	if err != nil {
		return err
	}
	scan, err := s.opts.Services.Findings.CheckAgain(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	return done(w, r, "/scans/"+scan.ID, "scan_queued", scan.Machines)
}

// exportFindings streams the filtered findings. format is csv, xlsx or json,
// columns names the columns. The file name has the number of rows.
func (s *Server) exportFindings(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	format, err := pick(q, "format", "csv", "csv", "xlsx", "json")
	if err != nil {
		return err
	}
	f, err := core.ParseFindingFilter(url.Values(q), append(core.PageParameters(), "format")...)
	if err != nil {
		return err
	}
	types := map[string]string{"csv": "text/csv; charset=utf-8", "xlsx": core.FormatXLSX.ContentType(), "json": "application/json"}
	columns := []string{}
	for _, c := range q["columns"] {
		columns = append(columns, words(c)...)
	}
	_, err = s.opts.Services.Findings.Export(r.Context(), r.Principal, f, core.ExportOptions{Format: core.ExportFormat(format), Columns: columns, Begin: func(rows int) {
		w.Header().Set("Provaset-Rows", strconv.Itoa(rows))
		s.download(w, fmt.Sprintf("findings-%s-%d-rows.%s", r.Now.UTC().Format("2006-01-02"), rows, format), types[format])
	}}, slow(w, r))
	return err
}

// download prepares an answer that a browser saves. name is made by the
// console and has no text of a user.
func (s *Server) download(w http.ResponseWriter, name, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
}

// slow gives a long answer the time that it needs, as long as the client goes
// on reading: every write moves the deadline of the connection.
func slow(w http.ResponseWriter, r *Request) *slowWriter {
	return &slowWriter{w: w, control: http.NewResponseController(w), ctx: r.Context()}
}

type slowWriter struct {
	w       http.ResponseWriter
	control *http.ResponseController
	ctx     context.Context
}

// writeStall is how long a client may take for one piece of a download.
const writeStall = 2 * time.Minute

func (s *slowWriter) Write(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	// A connection without deadlines, for example in a test, keeps the one
	// of the server.
	_ = s.control.SetWriteDeadline(time.Now().Add(writeStall))
	return s.w.Write(p)
}
