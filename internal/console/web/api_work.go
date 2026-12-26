package web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// whole is a list that has no further page.
func whole[T any](list []T, err error) (any, error) {
	if list == nil {
		list = []T{}
	}
	return core.List[T]{Items: list}, err
}

func (s *Server) apiStart(r *Request) (any, error) {
	q, err := apiQuery(r, "view", "tag", "owner", "team", "group", "block")
	if err != nil {
		return nil, err
	}
	ask := core.StartQuery{View: core.StartView(q.Get("view")), Tag: q.Get("tag"), Owner: q.Get("owner"), TeamID: q.Get("team"), Group: core.GroupBy(q.Get("group"))}
	for _, b := range q["block"] {
		if b != "" {
			ask.Blocks = append(ask.Blocks, core.BlockID(b))
		}
	}
	return s.opts.Services.Start.Page(r.Context(), r.Principal, ask)
}

func (s *Server) apiBoard(r *Request) (any, error) {
	q, err := apiQuery(r, "group", "tag", "owner")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Groups.Board(r.Context(), r.Principal, core.BoardQuery{By: core.GroupBy(q.Get("group")), Tag: q.Get("tag"), Owner: q.Get("owner")})
}

// GroupQueryOf reads group, then, open and first next to the filter of a list
// of findings. The page of the findings uses it too.
func GroupQueryOf(q url.Values) (core.GroupQuery, error) {
	out := core.GroupQuery{By: core.GroupBy(q.Get("group")), Then: core.GroupBy(q.Get("then"))}
	if q.Has("open") {
		out.Open = []string{}
		for _, k := range q["open"] {
			// An empty value closes all groups. The group of what has no owner has
			// the key "" and is written as "open=-".
			switch k {
			case "":
			case noKey:
				out.Open = append(out.Open, "")
			default:
				out.Open = append(out.Open, k)
			}
		}
	}
	if text := q.Get("first"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil {
			return out, core.Invalidf("first", "A group brings along 0 to %d findings.", core.MaxFirst)
		}
		out.First = n
	}
	f, err := core.ParseFindingFilter(q, append(core.PageParameters(), "first")...)
	out.Filter = f
	return out, err
}

// noKey stands for the group without a key in open=.
const noKey = "-"

func (s *Server) apiFindingGroups(r *Request) (any, error) {
	q, err := GroupQueryOf(r.URL.Query())
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Groups.Findings(r.Context(), r.Principal, q, r.Page())
}

func (s *Server) apiTasks(r *Request) (any, error) {
	q := r.URL.Query()
	f, err := core.ParseTaskFilter(q, "sort", "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Tasks.List(r.Context(), r.Principal, f, core.TaskSort(q.Get("sort")), r.Page())
}

func (s *Server) apiTaskBoard(r *Request) (any, error) {
	f, err := core.ParseTaskFilter(r.URL.Query())
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Tasks.Board(r.Context(), r.Principal, f)
}

// NewTasksBody asks for tasks. ids or filter name findings, as in a change of
// findings. split is "owner" or missing. due_at is a day or a time.
type NewTasksBody struct {
	SelectionBody
	Setting bool           `json:"setting,omitempty"`
	Split   core.TaskSplit `json:"split,omitempty"`
	UserID  string         `json:"user_id,omitempty"`
	TeamID  string         `json:"team_id,omitempty"`
	DueAt   string         `json:"due_at,omitempty"`
}

func (b NewTasksBody) read() (core.NewTasks, error) {
	out := core.NewTasks{Setting: b.Setting, Split: b.Split, Assignee: core.AssigneeInput{UserID: b.UserID, TeamID: b.TeamID}}
	var err error
	if out.Selection, err = b.findings(); err != nil {
		return out, err
	}
	out.DueAt, err = timeOf("due_at", b.DueAt)
	return out, err
}

// TasksMade are the tasks that a call has made.
type TasksMade struct {
	Tasks []core.Task `json:"tasks"`
}

func (s *Server) apiCreateTasks(r *Request) (any, error) {
	var in NewTasksBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	ask, err := in.read()
	if err != nil {
		return nil, err
	}
	made, err := s.opts.Services.Tasks.Create(r.Context(), r.Principal, ask)
	return TasksMade{made}, err
}

func (s *Server) apiPlanTasks(r *Request) (any, error) {
	var in NewTasksBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	ask, err := in.read()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Tasks.Plan(r.Context(), r.Principal, ask)
}

func (s *Server) apiTask(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Tasks.Get(r.Context(), r.Principal, id)
}

// TaskBody changes a task. A field that is missing stays as it is. state is
// todo, in_progress, waiting or cancelled, which needs a reason. An assignee
// without user_id and team_id is nobody. due_at is a day or a time, and "" goes
// back to the date of the findings.
type TaskBody struct {
	State     *core.TaskState     `json:"state,omitempty"`
	Take      bool                `json:"take,omitempty"`
	Assignee  *core.AssigneeInput `json:"assignee,omitempty"`
	DueAt     *string             `json:"due_at,omitempty"`
	TicketURL *string             `json:"ticket_url,omitempty"`
	Reason    string              `json:"reason,omitempty"`
}

func (s *Server) apiChangeTask(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var in TaskBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	change := core.TaskChange{State: in.State, Take: in.Take, Assignee: in.Assignee, TicketURL: in.TicketURL, Reason: in.Reason}
	if in.DueAt != nil {
		due, err := timeOf("due_at", *in.DueAt)
		if err != nil {
			return nil, err
		}
		change.DueAt = &due
	}
	return s.opts.Services.Tasks.Change(r.Context(), r.Principal, id, change)
}

func (s *Server) apiTaskHistory(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Tasks.History(r.Context(), r.Principal, id, r.Page())
}

// MachineIDsBody names machines.
type MachineIDsBody struct {
	MachineIDs []string `json:"machine_ids"`
}

func (s *Server) apiGrowTask(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var in MachineIDsBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Tasks.AddMachines(r.Context(), r.Principal, id, in.MachineIDs)
}

func (s *Server) apiCheckTask(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Tasks.CheckAgain(r.Context(), r.Principal, id)
}

// taskCalendar writes the calendar file, for the API and for the pages.
func (s *Server) taskCalendar(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	f, err := core.ParseTaskFilter(q, "task", "from", "minutes")
	if err != nil {
		return err
	}
	ask := core.CalendarQuery{TaskID: q.Get("task"), Filter: f}
	if text := q.Get("from"); text != "" {
		if ask.From, err = time.Parse(time.RFC3339, text); err != nil {
			return core.Invalidf("from", "Write a time such as 2026-12-25T20:00:00Z.")
		}
		if ask.Minutes, err = strconv.Atoi(q.Get("minutes")); err != nil {
			return core.Invalidf("minutes", "A window has 1 minute to 24 hours.")
		}
	}
	out := &lazyFile{w: w, contentType: "text/calendar; charset=utf-8", name: "provaset-tasks.ics"}
	return s.opts.Services.Tasks.Calendar(r.Context(), r.Principal, ask, out)
}

// onQuery reads "on" and "id".
func onQuery(q url.Values) core.On {
	return core.On{Kind: core.ObjectKind(q.Get("on")), ID: q.Get("id")}
}

func (s *Server) apiComments(r *Request) (any, error) {
	q, err := apiQuery(r, "on", "id")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Comments.List(r.Context(), r.Principal, onQuery(q), r.Page())
}

// CommentBody is a new comment on a finding, a task, an exception or a machine.
type CommentBody struct {
	On   core.ObjectKind `json:"on"`
	ID   string          `json:"id"`
	Text string          `json:"text"`
}

func (s *Server) apiAddComment(r *Request) (any, error) {
	var in CommentBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Comments.Add(r.Context(), r.Principal, core.On{Kind: in.On, ID: in.ID}, in.Text)
}

// TextBody is one text.
type TextBody struct {
	Text string `json:"text"`
}

func (s *Server) apiEditComment(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var in TextBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Comments.Edit(r.Context(), r.Principal, id, in.Text)
}

func (s *Server) apiRemoveComment(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return nil, s.opts.Services.Comments.Remove(r.Context(), r.Principal, id)
}

func (s *Server) apiForMe(r *Request) (any, error) {
	if _, err := apiQuery(r); err != nil {
		return nil, err
	}
	return s.opts.Services.Inbox.ForMe(r.Context(), r.Principal, r.Page())
}

func (s *Server) apiForMeCount(r *Request) (any, error) {
	return s.opts.Services.Inbox.Count(r.Context(), r.Principal)
}

func (s *Server) apiReadForMe(r *Request) (any, error) {
	var in IDsBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	n, err := s.opts.Services.Inbox.Read(r.Context(), r.Principal, in.IDs)
	return Changed{n}, err
}

func (s *Server) apiWatches(r *Request) (any, error) {
	return whole(s.opts.Services.Inbox.Watches(r.Context(), r.Principal))
}

// WatchBody begins to watch something, or stops with "watch": false.
type WatchBody struct {
	On    core.ObjectKind `json:"on"`
	ID    string          `json:"id"`
	Watch bool            `json:"watch"`
}

func (s *Server) apiWatch(r *Request) (any, error) {
	var in WatchBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return nil, s.opts.Services.Inbox.Watch(r.Context(), r.Principal, core.On{Kind: in.On, ID: in.ID}, in.Watch)
}

func (s *Server) apiRequests(r *Request) (any, error) {
	q, err := apiQuery(r, "answered")
	if err != nil {
		return nil, err
	}
	return whole(s.opts.Services.Requests.List(r.Context(), r.Principal, q.Get("answered") == "true"))
}

func (s *Server) apiAsk(r *Request) (any, error) {
	var in core.NewRequest
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Requests.Ask(r.Context(), r.Principal, in)
}

// AnswerBody answers a question. date is a day, one of both is needed.
type AnswerBody struct {
	Date string `json:"date,omitempty"`
	Text string `json:"text,omitempty"`
}

func (s *Server) apiAnswerRequest(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var in AnswerBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	day, err := timeOf("date", in.Date)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Requests.Answer(r.Context(), r.Principal, id, core.RequestAnswer{Date: day, Text: in.Text})
}

// OwnerBody names an owner for machines: ids or the filter of a list of
// machines.
type OwnerBody struct {
	SelectionBody
	Owner string `json:"owner"`
}

func (s *Server) apiNameOwner(r *Request) (any, error) {
	var in OwnerBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	sel, err := in.machines()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Requests.NameOwner(r.Context(), r.Principal, sel, in.Owner)
}

func (s *Server) apiTeams(r *Request) (any, error) {
	q, err := apiQuery(r, "mine")
	if err != nil {
		return nil, err
	}
	if q.Get("mine") == "true" {
		return whole(s.opts.Services.Teams.Mine(r.Context(), r.Principal))
	}
	return whole(s.opts.Services.Teams.List(r.Context(), r.Principal))
}

func (s *Server) apiTeam(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Teams.Get(r.Context(), r.Principal, id)
}

func (s *Server) apiCreateTeam(r *Request) (any, error) {
	var in core.TeamInput
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Teams.Create(r.Context(), r.Principal, in)
}

func (s *Server) apiChangeTeam(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var in core.TeamInput
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Teams.Update(r.Context(), r.Principal, id, in)
}

func (s *Server) apiDeleteTeam(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return nil, s.opts.Services.Teams.Delete(r.Context(), r.Principal, id)
}

func (s *Server) apiAssignees(r *Request) (any, error) {
	return s.opts.Services.Teams.Assignable(r.Context(), r.Principal)
}

func (s *Server) apiActivity(r *Request) (any, error) {
	f, err := core.ParseActivityFilter(r.URL.Query(), "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Activity.List(r.Context(), r.Principal, f, r.Page())
}

// activityExport writes the time line as a file, for the API and for the page.
func (s *Server) activityExport(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	format := core.ExportFormat(q.Get("format"))
	if format == "" {
		format = core.ExportCSV
	}
	contentType := exportTypes[format]
	if contentType == "" {
		return core.Invalidf("format", "An export is csv, xlsx or json.")
	}
	f, err := core.ParseActivityFilter(q, append(core.PageParameters(), "format")...)
	if err != nil {
		return err
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: contentType, name: "provaset-activity-" + r.Now.UTC().Format(time.DateOnly) + "." + string(format)}
	begin := func(rows int) {
		out.name = fmt.Sprintf("provaset-activity-%s-%d-rows.%s", r.Now.UTC().Format(time.DateOnly), rows, format)
		w.Header().Set("Provaset-Rows", itoa(rows))
	}
	if _, err := s.opts.Services.Activity.Export(r.Context(), r.Principal, f, core.ExportOptions{Format: format, Begin: begin}, out); err != nil {
		return err
	}
	out.start()
	return nil
}

// ViewsAnswer are the views of a user. Standard ones have a key, saved ones an
// id.
type ViewsAnswer struct {
	Standard []core.StandardView `json:"standard"`
	Saved    []core.SavedFilter  `json:"saved"`
	Pins     []core.PinnedView   `json:"pins"`
}

func (s *Server) apiViews(r *Request) (any, error) {
	saved, err := s.opts.Services.SavedFilters.List(r.Context(), r.Principal, "")
	if err != nil {
		return nil, err
	}
	pins, err := s.opts.Services.SavedFilters.Pins(r.Context(), r.Principal)
	return ViewsAnswer{core.StandardViews(), saved, pins}, err
}

// ViewBody is a view to save: the query of a page as the browser shows it, with
// group, sort and columns.
type ViewBody struct {
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name"`
	Page      core.FilterPage `json:"page"`
	Query     string          `json:"query"`
	Shared    bool            `json:"shared,omitempty"`
	Dashboard bool            `json:"dashboard,omitempty"`
}

func (s *Server) apiSaveView(r *Request) (any, error) {
	var in ViewBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.SavedFilters.Save(r.Context(), r.Principal, core.SavedFilter{ID: in.ID, Name: in.Name, Page: in.Page, Query: in.Query, Shared: in.Shared, Dashboard: in.Dashboard})
}

func (s *Server) apiDeleteView(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return nil, s.opts.Services.SavedFilters.Delete(r.Context(), r.Principal, id)
}

// PinsBody are the pins in their order.
type PinsBody struct {
	Pins []core.PinRef `json:"pins"`
}

func (s *Server) apiSetPins(r *Request) (any, error) {
	var in PinsBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return whole(s.opts.Services.SavedFilters.SetPins(r.Context(), r.Principal, in.Pins))
}

func (s *Server) apiAppearance(r *Request) (any, error) {
	return s.opts.Services.Appearances.State(r.Context(), r.Principal)
}

func (s *Server) apiChooseAppearance(r *Request) (any, error) {
	var in core.AppearanceChange
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Appearances.Choose(r.Context(), r.Principal, in)
}

func (s *Server) apiOrganisationAppearance(r *Request) (any, error) {
	return s.opts.Services.Appearances.Organisation(r.Context(), r.Principal)
}

// OrganisationBody is the appearance for everybody. fixed gives everybody the
// theme. High contrast can always be chosen.
type OrganisationBody struct {
	Name    string       `json:"name,omitempty"`
	Colour  string       `json:"colour,omitempty"`
	Palette core.Palette `json:"palette,omitempty"`
	Mode    core.Mode    `json:"mode,omitempty"`
	Fixed   bool         `json:"fixed,omitempty"`
}

func (s *Server) apiSetOrganisationAppearance(r *Request) (any, error) {
	var in OrganisationBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Appearances.SetOrganisation(r.Context(), r.Principal, core.OrganisationAppearance{Name: in.Name, Colour: in.Colour, Palette: in.Palette, Mode: in.Mode, Fixed: in.Fixed})
}

func (s *Server) apiCheckColour(r *Request) (any, error) {
	q, err := apiQuery(r, "colour")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Appearances.CheckColour(r.Context(), r.Principal, q.Get("colour"))
}

func (s *Server) apiLinks(r *Request) (any, error) {
	q, err := apiQuery(r, "target_kind", "target", "kind", "q", "old")
	if err != nil {
		return nil, err
	}
	f := core.OwnReportFilter{TargetKind: core.LinkTarget(q.Get("target_kind")), Target: q.Get("target"), Kind: core.LinkKind(q.Get("kind")), Query: q.Get("q")}
	switch q.Get("old") {
	case "":
	case "true", "false":
		old := q.Get("old") == "true"
		f.Old = &old
	default:
		return nil, core.Invalidf("old", "It is true or false.")
	}
	return s.opts.Services.OwnReports.List(r.Context(), r.Principal, f, r.Page())
}

func (s *Server) apiLinksFor(r *Request) (any, error) {
	q, err := apiQuery(r, "cve", "product", "tag")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.OwnReports.For(r.Context(), r.Principal, core.LinkedTo{CVEs: q["cve"], Products: q["product"], Tags: q["tag"]})
}

// LinkBody is one link. day and review_by are days. Without handling it gets
// the usual label.
type LinkBody struct {
	ID         string          `json:"id,omitempty"`
	TargetKind core.LinkTarget `json:"target_kind"`
	Target     string          `json:"target"`
	Kind       core.LinkKind   `json:"kind,omitempty"`
	Title      string          `json:"title"`
	URL        string          `json:"url"`
	Day        string          `json:"day,omitempty"`
	Owner      string          `json:"owner,omitempty"`
	Handling   *core.Handling  `json:"handling,omitempty"`
	Summary    string          `json:"summary,omitempty"`
	ReviewBy   string          `json:"review_by,omitempty"`
	ExternalID string          `json:"external_id,omitempty"`
}

// LinksBody are links to store in one step.
type LinksBody struct {
	Links []LinkBody `json:"links"`
}

// LinksAnswer are the links as they are stored.
type LinksAnswer struct {
	Links []core.OwnReport `json:"links"`
}

func (s *Server) apiSaveLinks(r *Request) (any, error) {
	var in LinksBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	list := make([]core.OwnReportInput, len(in.Links))
	for i, x := range in.Links {
		day := func(field, text string) (t time.Time, err error) {
			if text == "" {
				return t, nil
			}
			if t, err = time.Parse(time.DateOnly, text); err != nil {
				err = core.Invalidf(fmt.Sprintf("links.%d.%s", i, field), "Write a day such as 2027-03-31.")
			}
			return t, err
		}
		written, err := day("day", x.Day)
		if err != nil {
			return nil, err
		}
		review, err := day("review_by", x.ReviewBy)
		if err != nil {
			return nil, err
		}
		list[i] = core.OwnReportInput{ID: x.ID, TargetKind: x.TargetKind, Target: x.Target, Kind: x.Kind, Title: x.Title, URL: x.URL, Day: written, Owner: x.Owner, Handling: x.Handling, Summary: x.Summary, ReviewBy: review, ExternalID: x.ExternalID}
	}
	saved, err := s.opts.Services.OwnReports.Save(r.Context(), r.Principal, list)
	return LinksAnswer{saved}, err
}

func (s *Server) apiDeleteLinks(r *Request) (any, error) {
	var in IDsBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	n, err := s.opts.Services.OwnReports.Delete(r.Context(), r.Principal, in.IDs)
	return Changed{n}, err
}

// ImportLinksBody is a CSV file as text. store stores it, and good_only then
// leaves out the lines with a problem instead of refusing the file.
type ImportLinksBody struct {
	CSV      string `json:"csv"`
	Store    bool   `json:"store,omitempty"`
	GoodOnly bool   `json:"good_only,omitempty"`
}

// ImportLinksAnswer says what an import would do, and with store how many links
// it has stored.
type ImportLinksAnswer struct {
	Preview core.OwnReportImport `json:"preview"`
	Stored  int                  `json:"stored"`
}

func (s *Server) apiImportLinks(r *Request) (any, error) {
	var in ImportLinksBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	var out ImportLinksAnswer
	var err error
	if out.Preview, err = s.opts.Services.OwnReports.PreviewImport(r.Context(), r.Principal, strings.NewReader(in.CSV)); err != nil || !in.Store {
		return out, err
	}
	out.Stored, err = s.opts.Services.OwnReports.Import(r.Context(), r.Principal, strings.NewReader(in.CSV), in.GoodOnly)
	return out, err
}

func (s *Server) apiLinkSettings(r *Request) (any, error) {
	return s.opts.Services.OwnReports.Settings(r.Context(), r.Principal)
}

func (s *Server) apiSetLinkSettings(r *Request) (any, error) {
	var in core.OwnReportSettings
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.OwnReports.SaveSettings(r.Context(), r.Principal, in)
}

// organisationStyle serves the theme of the organisation. The name of the file
// follows from its contents, so a browser can keep it.
func (s *Server) organisationStyle(w http.ResponseWriter, r *Request) error {
	text, err := s.opts.Services.Appearances.Stylesheet(r.Context(), r.PathValue("file"))
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", staticTypes[".css"])
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, err = io.WriteString(w, text)
	return ignoreWrite(err)
}

// WallCookie holds the key of a wall screen. It is no session: only the two
// addresses below read it.
const WallCookie = "__Host-wall"

// wallOpen is the address that somebody opens on the screen once, with the key
// behind "key=". The key moves into a cookie, so that it does not stay in the
// line of the browser. The log of the console never has the query.
func (s *Server) wallOpen(w http.ResponseWriter, r *Request) error {
	key := r.URL.Query().Get("key")
	if _, err := s.opts.Services.Walls.Screen(r.Context(), key, r.Client); core.AsError(err) != nil && core.AsError(err).Code == core.CodeUnauthenticated {
		return s.wallOver(w, r)
	} else if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: WallCookie, Value: key, Path: "/", MaxAge: core.MaxWallDays * 24 * 60 * 60, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r.Request, "/wall", http.StatusSeeOther)
	return nil
}

// WallScreenOf is what the screen of a request shows. The page /wall calls it.
func (s *Server) WallScreenOf(r *Request) (core.WallScreen, error) {
	key := ""
	if c, err := r.Cookie(WallCookie); err == nil {
		key = c.Value
	}
	return s.opts.Services.Walls.Screen(r.Context(), key, r.Client)
}

func (s *Server) wallData(w http.ResponseWriter, r *Request) error {
	screen, err := s.WallScreenOf(r)
	if err != nil {
		if core.AsError(err).Code != core.CodeUnauthenticated {
			return err
		}
		// A screen that polls must not be sent to the login.
		return WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": string(core.CodeUnauthenticated), "message": core.AsError(err).Message}})
	}
	return WriteJSON(w, http.StatusOK, screen)
}
