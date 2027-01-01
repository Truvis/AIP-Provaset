package demo

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestDesk calls every read of the services for work, activity, groups, the
// start pages and the appearance, in every estate and for every role: a query
// that the sample lacks is a panic here and not on a page.
func TestDesk(t *testing.T) {
	reported := map[string]bool{}
	for _, opts := range []Options{{Size: Empty}, {Size: Small}, {Size: Usual}, {Size: Usual, Hostile: true}, {Size: Large}, {Size: Large, Hostile: true}} {
		for _, who := range []string{"l.costa", "t.nakamura", "j.hale", "m.okafor", "audit-2026"} {
			if who != "l.costa" && (opts.Hostile || opts.Size == Large) {
				continue // it takes long, and the roles are the same there
			}
			t.Run(fmt.Sprint(opts.Size, opts.Hostile, who), func(t *testing.T) {
				w, s, ctx, p := as(t, opts, who)
				auditor := who == "audit-2026"
				check := func(what string) func(v any, err error) {
					return func(v any, err error) {
						t.Helper()
						for _, x := range nulls(reflect.ValueOf(v), what) {
							if field := x[strings.LastIndex(x, ".")+1:]; err == nil && !reported[field] {
								reported[field] = true
								t.Errorf("null instead of a list: %s", x)
							}
						}
						if err != nil && !(auditor && core.AsError(err).Code == core.CodeForbidden) {
							t.Errorf("%s: %v", what, err)
						}
					}
				}
				for _, v := range core.StartViews() {
					for _, g := range []core.GroupBy{core.ByOwner, core.ByUnit, core.BySystem, core.ByTag} {
						page, err := s.Start.Page(ctx, p, core.StartQuery{View: v, Group: g})
						if check("start "+string(v))(page, err); err == nil && len(page.Blocks) == 0 {
							t.Errorf("%s has no block", v)
						}
					}
				}
				check("all blocks")(s.Start.Page(ctx, p, core.StartQuery{Blocks: core.Catalogue(), Tag: "payments"}))
				for _, by := range core.GroupBys() {
					for _, then := range append([]core.GroupBy{core.ByNothing}, core.GroupBys()...) {
						if by != then && (who == "l.costa" || then == core.ByNothing) {
							check("groups by " + string(by) + " and " + string(then))(s.Groups.Findings(ctx, p, core.GroupQuery{By: by, Then: then, First: 2}, core.Page{Limit: 5}))
						}
					}
					if by == core.ByOwner || by == core.ByUnit {
						check("board")(s.Groups.Board(ctx, p, core.BoardQuery{By: by}))
					}
				}
				list, err := s.Tasks.List(ctx, p, core.TaskFilter{}, "", core.Page{})
				check("tasks")(list, err)
				for _, x := range list.Items {
					check("task")(s.Tasks.Get(ctx, p, x.ID))
					check("history")(s.Tasks.History(ctx, p, x.ID, core.Page{}))
					check("comments")(s.Comments.List(ctx, p, core.On{Kind: core.OnTask, ID: x.ID}, core.Page{}))
					check("findings of a task")(s.Findings.List(ctx, p, core.FindingFilter{TaskID: x.ID}, "", core.Descending, core.Page{}))
				}
				check("board of tasks")(s.Tasks.Board(ctx, p, core.TaskFilter{}))
				var ids []string
				for _, f := range w.findings[:min(len(w.findings), 200)] {
					ids = append(ids, f.ID)
				}
				check("tasks of findings")(s.Tasks.OfFindings(ctx, p, ids))
				var out bytes.Buffer
				check("calendar")(nil, s.Tasks.Calendar(ctx, p, core.CalendarQuery{}, &out))
				check("activity")(s.Activity.List(ctx, p, core.ActivityFilter{Days: 30}, core.Page{}))
				check("activity of a tag")(s.Activity.List(ctx, p, core.ActivityFilter{Tag: "payments", Mine: !auditor}, core.Page{}))
				check("activity as a file")(s.Activity.Export(ctx, p, core.ActivityFilter{}, core.ExportOptions{Format: core.ExportCSV}, &out))
				check("for me")(s.Inbox.ForMe(ctx, p, core.Page{}))
				check("count")(s.Inbox.Count(ctx, p))
				check("watches")(s.Inbox.Watches(ctx, p))
				check("requests")(s.Requests.List(ctx, p, true))
				check("teams")(s.Teams.List(ctx, p))
				check("own teams")(s.Teams.Mine(ctx, p))
				check("assignable")(s.Teams.Assignable(ctx, p))
				check("links")(s.OwnReports.List(ctx, p, core.OwnReportFilter{}, core.Page{}))
				check("links of a flaw")(s.OwnReports.For(ctx, p, core.LinkedTo{CVEs: []string{"CVE-2023-4911"}, Products: []string{"openssh"}, Tags: []string{"payments"}}))
				check("settings of links")(s.OwnReports.Settings(ctx, p))
				state, err := s.Appearances.State(ctx, p)
				check("appearance")(state, err)
				if css, err := s.Appearances.Stylesheet(ctx, strings.TrimPrefix(state.Stylesheet, core.StylesheetPath)); err != nil || !strings.Contains(css, "--") {
					t.Errorf("the stylesheet %q: %v", state.Stylesheet, err)
				}
				check("pins")(s.SavedFilters.Pins(ctx, p))
			})
		}
	}
}

// TestTasksOfTheSample: the sample has a task in every column, and what a scan
// proves ends a task as in the product.
func TestTasksOfTheSample(t *testing.T) {
	for _, size := range []Size{Usual, Large} {
		_, s, ctx, p := as(t, Options{Size: size}, "j.hale")
		board := must[core.TaskBoard](t)(s.Tasks.Board(ctx, p, core.TaskFilter{}))
		if len(board.Columns) != 4 {
			t.Fatalf("%d columns", len(board.Columns))
		}
		for _, c := range board.Columns {
			var titles []string
			for _, x := range c.Tasks {
				titles = append(titles, x.Title)
			}
			t.Logf("%s, %s: %d %q", size, c.State, c.Total, titles)
			if c.Total == 0 && (size == Usual || c.State != core.TaskDone) || c.Total != len(c.Tasks) { // the past of the 500 is not known
				t.Errorf("%s: the column %s has %d tasks", size, c.State, c.Total)
			}
		}
	}

	w, s, ctx, p := as(t, Options{Pace: 4 * time.Millisecond}, "s.iyer")
	// One of its machines does not answer: two proofs do not end the task.
	unheard := ID("task", "Install nginx on 3 machines")
	if d := must[core.TaskDetail](t)(s.Tasks.Get(ctx, p, unheard)); d.Task.State != core.TaskWaiting || d.Task.Left != 3 || d.Task.Unreached != 1 {
		t.Errorf("%+v", d.Task)
	}
	id := ID("task", "Install glibc on db-replica-01")
	d := must[core.TaskDetail](t)(s.Tasks.Get(ctx, p, id))
	if d.Task.State != core.TaskToDo || d.Task.Left != 1 || d.Command == "" || len(d.Rows) != 1 {
		t.Fatalf("%+v", d)
	}
	todo, waiting := core.TaskInProgress, core.TaskWaiting
	must[core.TaskDetail](t)(s.Tasks.Change(ctx, p, id, core.TaskChange{State: &todo}))
	must[core.TaskDetail](t)(s.Tasks.Change(ctx, p, id, core.TaskChange{State: &waiting}))
	if f := must[core.List[core.Finding]](t)(s.Findings.List(ctx, p, core.FindingFilter{TaskID: id}, "", core.Descending, core.Page{})); len(f.Items) == 0 || f.Items[0].Work.State != core.WorkReportedFixed {
		t.Fatalf("the findings of the task: %+v", f.Items)
	}
	must[core.Stop](t)(s.Scans.StopAll(ctx, p, "Maintenance"))
	if _, err := s.Tasks.CheckAgain(ctx, p, id); !errors.Is(err, core.ErrStopped) {
		t.Errorf("a check while everything is stopped: %v", err)
	}
	must[core.Stop](t)(s.Scans.GoOn(ctx, p))
	scan := must[core.Scan](t)(s.Tasks.CheckAgain(ctx, p, id))
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if d = must[core.TaskDetail](t)(s.Tasks.Get(ctx, p, id)); d.Task.State == core.TaskDone {
			break
		}
	}
	if d.Task.State != core.TaskDone || d.Task.EndScanID != scan.ID || d.Task.Proven != 1 || !d.Task.EndedAt.After(Now) {
		t.Errorf("after the scan: %+v\n%+v", d.Task, d.Rows)
	}
	if e := must[core.List[core.TaskEvent]](t)(s.Tasks.History(ctx, p, id, core.Page{})); e.Items[0].Kind != core.TaskEnded {
		t.Errorf("the last event: %+v", e.Items[0])
	}
	if w.audit[0].Action != core.ActionTaskCheck && !slices.ContainsFunc(w.audit, func(e core.AuditEntry) bool { return e.Action == core.ActionTaskCheck }) {
		t.Error("the audit log has no entry of the check")
	}
}

// TestWorkOnTheSample changes something with each of the services.
func TestWorkOnTheSample(t *testing.T) {
	w, s, ctx, admin := as(t, Options{}, "m.okafor")
	person := func(name string) core.Principal {
		value, err := w.SignIn(name)
		if err != nil {
			t.Fatal(err)
		}
		return must[core.Principal](t)(s.Auth.Session(ctx, value, core.Client{}, true))
	}
	hale, nakamura, costa := person("j.hale"), person("t.nakamura"), person("l.costa")

	// A contributor works on tasks of the own team and on no other.
	mine, other := ID("task", "Install glibc on "+LongName), ID("task", "Install nginx on 3 machines")
	if _, err := s.Tasks.Change(ctx, nakamura, mine, core.TaskChange{Take: true}); err != nil {
		t.Error(err)
	}
	if _, err := s.Tasks.Change(ctx, nakamura, other, core.TaskChange{Take: true}); core.AsError(err).Code != core.CodeForbidden {
		t.Errorf("a task of another team: %v", err)
	}
	before := must[core.ForMeCount](t)(s.Inbox.Count(ctx, hale))
	c := must[core.CommentResult](t)(s.Comments.Add(ctx, nakamura, core.On{Kind: core.OnTask, ID: mine}, "@j.hale done"))
	must[core.CommentResult](t)(s.Comments.Edit(ctx, nakamura, c.Comment.ID, "@j.hale done, please look"))
	if after := must[core.ForMeCount](t)(s.Inbox.Count(ctx, hale)); after.Unread != before.Unread+1 {
		t.Errorf("the count went from %d to %d", before.Unread, after.Unread)
	}
	must[int](t)(s.Inbox.Read(ctx, hale, nil))
	if err := s.Comments.Remove(ctx, admin, c.Comment.ID); err != nil {
		t.Error(err)
	}
	team := must[[]core.Team](t)(s.Teams.List(ctx, costa))[1]
	q := must[core.Request](t)(s.Requests.Ask(ctx, costa, core.NewRequest{Kind: core.RequestDate, TeamID: team.ID, Text: "When?"}))
	must[core.Request](t)(s.Requests.Answer(ctx, hale, q.ID, core.RequestAnswer{Text: "Soon"}))
	yes := true
	must[core.OwnerNamed](t)(s.Requests.NameOwner(ctx, hale, core.MachineSelection{Filter: &core.MachineFilter{NoOwner: yes}}, "Platform"))
	x := must[core.Team](t)(s.Teams.Create(ctx, admin, core.TeamInput{Name: "Night shift", Members: []string{nakamura.UserID}}))
	must[core.Team](t)(s.Teams.Update(ctx, admin, x.ID, core.TeamInput{Name: "Night shift", Tags: []string{"office"}}))
	if err := s.Teams.Delete(ctx, admin, x.ID); err != nil {
		t.Error(err)
	}
	made := must[[]core.Task](t)(s.Tasks.Create(ctx, hale, core.NewTasks{Split: core.SplitOwner, Selection: core.FindingSelection{Filter: &core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Verdicts: []model.Verdict{model.VerdictExposed}}}}))
	if len(made) == 0 {
		t.Error("no task was made")
	}

	must[core.AppearanceState](t)(s.Appearances.Choose(ctx, costa, core.AppearanceChange{Mode: ptrTo(core.ModeDark)}))
	must[core.OrganisationAppearance](t)(s.Appearances.SetOrganisation(ctx, admin, core.OrganisationAppearance{Name: "Fennmark", Colour: "#0a6b5b"}))
	must[core.ColourCheck](t)(s.Appearances.CheckColour(ctx, admin, "#d00000"))
	pins := must[[]core.PinnedView](t)(s.SavedFilters.SetPins(ctx, costa, []core.PinRef{{Standard: core.StandardViews()[0].Key}}))
	if len(pins) != 1 {
		t.Errorf("%d pins", len(pins))
	}
	links := must[[]core.OwnReport](t)(s.OwnReports.Save(ctx, hale, []core.OwnReportInput{{TargetKind: core.LinkCVE, Target: "CVE-2023-4911", Title: "x", URL: "https://intel.example/1"}}))
	must[int](t)(s.OwnReports.Delete(ctx, hale, []string{links[0].ID}))
	csv := "target_kind,target,title,url\ncve,CVE-2021-3156,Sudo,https://intel.example/2\n"
	must[core.OwnReportImport](t)(s.OwnReports.PreviewImport(ctx, hale, strings.NewReader(csv)))
	must[int](t)(s.OwnReports.Import(ctx, hale, strings.NewReader(csv), false))
	must[core.OwnReportSettings](t)(s.OwnReports.SaveSettings(ctx, admin, core.OwnReportSettings{From: "Intelligence"}))

	wall, key, err := s.Walls.Create(ctx, admin, core.WallInput{Name: "Office", Settings: core.WallSettings{Group: core.ByOwner}, Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	screen := must[core.WallScreen](t)(s.Walls.Screen(ctx, key, core.Client{Address: "10.10.4.77"}))
	if len(screen.Board.Groups) == 0 {
		t.Error("the screen has no board")
	}
	if err := s.Walls.Revoke(ctx, admin, wall.ID); err != nil {
		t.Error(err)
	}
	if _, err := s.Walls.Screen(ctx, key, core.Client{}); core.AsError(err).Code != core.CodeUnauthenticated {
		t.Errorf("a key that was revoked: %v", err)
	}
	if len(must[[]core.Wall](t)(s.Walls.List(ctx, admin))) != 1 {
		t.Error("the list has no screen")
	}
	// Another visitor has none of it.
	if n := must[[]core.Wall](t)(s.Walls.List(With(context.Background(), New(Options{})), admin)); len(n) != 0 {
		t.Error("two estates share a screen")
	}
}

// nulls returns the lists in an answer that JSON would write as null although
// docs/openapi.yaml promises a list.
func nulls(v reflect.Value, path string) (out []string) {
	if !v.IsValid() {
		return nil
	}
	switch v.Type() { // the stand-in of another part has them
	case reflect.TypeFor[core.ContentVersion](), reflect.TypeFor[core.ContentStatus](), reflect.TypeFor[core.Report]():
		return nil
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			return nulls(v.Elem(), path)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			out = append(out, nulls(v.Index(i), path+"[]")...)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			name, options, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			if x := v.Field(i); (x.Kind() == reflect.Slice || x.Kind() == reflect.Map) && x.IsNil() && !strings.Contains(options, "omit") {
				out = append(out, path+"."+cmp.Or(name, f.Name))
			} else {
				out = append(out, nulls(x, path+"."+cmp.Or(name, f.Name))...)
			}
		}
	}
	return out
}

func ptrTo[T any](v T) *T { return &v }

// TestNumbersOfAScreen: a screen on a wall has the numbers of the pages, those of everything or of
// one owner, and names nothing unless an admin has allowed it.
func TestNumbersOfAScreen(t *testing.T) {
	w := New(Options{})
	s, ctx := Services(w), With(context.Background(), w)
	admin := core.Principal{Kind: core.KindUser, UserID: ID("user", "m.okafor"), Name: "m.okafor", Roles: core.Roles{core.RoleAdmin}, ProofAt: w.now()}
	for i, x := range []core.WallSettings{{}, {Names: true}, {Owner: "Web"}, {Owner: "Web", Names: true}, {Tag: "database"}, {Owner: "Nobody has this name"}} {
		_, key, err := s.Walls.Create(ctx, admin, core.WallInput{Name: "Hall " + strconv.Itoa(i), Settings: x, Days: 30})
		if err != nil {
			t.Fatal(err)
		}
		screen, err := s.Walls.Screen(ctx, key, core.Client{})
		if err != nil {
			t.Fatal(err)
		}
		list, err := s.Vulnerabilities.List(ctx, admin, core.VulnFilter{Owner: x.Owner, Tag: x.Tag}, 1)
		if err != nil {
			t.Fatal(err)
		}
		n := screen.ToFix
		if want := list.Total; n == nil || n.ToFix != want && !list.WaitsOnly || n.Severities.Total() != n.ToFix || n.Attacked > n.ToFix {
			t.Errorf("%+v: %+v, the list has %d", x, n, want)
			continue
		}
		if names := len(n.First) > 0; names != (x.Names && n.ToFix > 0) {
			t.Errorf("%+v names what to fix first: %v", x, names)
		}
		if weeks := len(n.Weeks) > 0; weeks != (x.Owner == "" && x.Tag == "") {
			t.Errorf("%+v has weeks: %v", x, weeks)
		}
	}
}
