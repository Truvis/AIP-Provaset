package core

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// InboxService implements Inbox.
type InboxService struct {
	UnimplementedInbox
	store Store
	now   func() time.Time
}

// NewInboxService makes the service. now may be nil.
func NewInboxService(store Store, now func() time.Time) *InboxService {
	return &InboxService{store: store, now: clock(now)}
}

// person refuses the console itself: only a user has a page "For me".
func person(p Principal) error {
	if err := p.Require(RoleViewer); err != nil {
		return err
	}
	if p.UserID == "" {
		return &Error{Code: CodeForbidden, Message: "Only a user has this page."}
	}
	return nil
}

func (s *InboxService) ForMe(ctx context.Context, p Principal, page Page) (ForMe, error) {
	out := ForMe{Tasks: []Task{}, Team: []Task{}, Asked: []Request{}, Items: List[InboxItem]{Items: []InboxItem{}}}
	if err := person(p); err != nil {
		return out, err
	}
	now := s.now()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (ForMe, error) {
		open := []TaskState{TaskToDo, TaskInProgress, TaskWaiting}
		mine, all, v, err := tasksFor(ctx, r, p, TaskFilter{Mine: true, States: open}, SortTaskUrgency, now)
		if err != nil {
			return out, err
		}
		out.Tasks = append(out.Tasks, mine...)
		team := TaskFilter{MyTeam: true, States: open}
		for _, t := range all {
			if t.Assignee.User == nil && team.matches(t, v, now) {
				out.Team = append(out.Team, t)
			}
		}
		sortTasks(out.Team, SortTaskUrgency, now)
		asked, err := r.Requests(ctx, time.Time{})
		if err != nil {
			return out, err
		}
		for _, x := range asked {
			if x.Team != nil && slices.Contains(v.teams, x.Team.ID) || x.Team == nil && p.Roles.Has(RoleOperator) {
				out.Asked = append(out.Asked, x)
			}
		}
		if out.Items, err = r.InboxItems(ctx, p.UserID, page); err != nil {
			return out, err
		}
		out.Count.Tasks = len(out.Tasks)
		out.Count.Unread, err = r.CountUnread(ctx, p.UserID)
		return out, err
	})
}

func (s *InboxService) Count(ctx context.Context, p Principal) (ForMeCount, error) {
	if err := person(p); err != nil {
		return ForMeCount{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (out ForMeCount, err error) {
		if out.Unread, err = r.CountUnread(ctx, p.UserID); err != nil {
			return out, err
		}
		out.Tasks, err = r.CountTasksOf(ctx, p.UserID)
		return out, err
	})
}

func (s *InboxService) Read(ctx context.Context, p Principal, ids []string) (int, error) {
	if err := person(p); err != nil {
		return 0, err
	}
	if len(ids) > MaxSelection {
		return 0, Invalidf("ids", "At most %d rows can be named in one call.", MaxSelection)
	}
	n := 0
	return n, s.store.Update(ctx, func(tx Tx) (err error) {
		n, err = tx.ReadInbox(ctx, p.UserID, ids, s.now())
		return err
	})
}

func (s *InboxService) Watches(ctx context.Context, p Principal) ([]Watch, error) {
	if err := person(p); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]Watch, error) { return r.WatchesOf(ctx, p.UserID) })
}

func (s *InboxService) Watching(ctx context.Context, p Principal, on On) (bool, error) {
	if err := person(p); err != nil {
		return false, err
	}
	if err := on.check(WatchKinds()); err != nil {
		return false, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (bool, error) { return r.Watching(ctx, p.UserID, on) })
}

func (s *InboxService) WatchedBy(ctx context.Context, p Principal, on On) ([]PersonRef, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	if err := on.check(WatchKinds()); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]PersonRef, error) {
		out := []PersonRef{}
		ids, err := r.Watchers(ctx, on)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			u, err := r.User(ctx, id)
			if err != nil {
				return nil, err
			}
			if !u.Disabled { // nobody reads what goes to an account that is off
				out = append(out, u.Ref())
			}
		}
		slices.SortFunc(out, func(a, b PersonRef) int {
			return cmp.Or(strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName)), strings.Compare(a.Name, b.Name))
		})
		return out, nil
	})
}

func (s *InboxService) Watch(ctx context.Context, p Principal, on On, yes bool) error {
	if err := person(p); err != nil {
		return err
	}
	if err := on.check(WatchKinds()); err != nil {
		return err
	}
	now := s.now()
	return s.store.Update(ctx, func(tx Tx) error {
		have, err := tx.Watching(ctx, p.UserID, on)
		if err != nil || have == yes {
			return err
		}
		if !yes {
			return tx.DeleteWatch(ctx, p.UserID, on)
		}
		// A flaw can be watched before anything here has it. Everything else has
		// to exist, and a filter must be one that the person can see.
		if on.Kind != OnCVE {
			if _, err := tx.NameOf(ctx, on); err != nil {
				return err
			}
		}
		n := 0
		if on.Kind == OnView {
			f, err := tx.SavedFilter(ctx, on.ID)
			if err != nil {
				return err
			}
			if f.UserID != p.UserID && !f.Shared {
				return NotFoundf("This saved filter does not exist, or no longer.")
			}
			if f.Page != FilterFindings && f.Page != FilterFixes && f.Page != FilterMachines {
				return Invalidf("id", "Only a view of findings, fixes or machines can be watched.")
			}
			total, err := countFilter(ctx, tx, f)
			if err != nil {
				return err
			}
			n = total.N
		}
		all, err := tx.WatchesOf(ctx, p.UserID)
		if err != nil {
			return err
		}
		if len(all) >= MaxWatches {
			return Conflictf("You watch %d things, which is the most there can be. Stop watching some of them first.", MaxWatches)
		}
		if err := tx.SaveWatch(ctx, p.UserID, Watch{On: on, Since: now}); err != nil || on.Kind != OnView {
			return err
		}
		return tx.SetWatchedView(ctx, p.UserID, on.ID, n)
	})
}

// Actions of questions in the audit log.
const (
	ActionRequestAsk    Action = "ask.question"
	ActionRequestAnswer Action = "ask.answer"
)

// MaxRequestText is the longest question and the longest answer.
const MaxRequestText = 500

// RequestService implements Requests.
type RequestService struct {
	UnimplementedRequests
	store    Store
	tasks    *TaskService
	machines Machines
	notifier Notifier
	now      func() time.Time
}

// NewRequestService makes the service. notifier and now may be nil.
func NewRequestService(store Store, tasks *TaskService, machines Machines, notifier Notifier, now func() time.Time) *RequestService {
	return &RequestService{store: store, tasks: tasks, machines: machines, notifier: notifier, now: clock(now)}
}

func checkRequestText(text string) (string, error) {
	text = strings.TrimSpace(text)
	if utf8.RuneCountInString(text) > MaxRequestText || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return "", Invalidf("text", "Write at most %d characters.", MaxRequestText)
	}
	return text, nil
}

func (s *RequestService) Ask(ctx context.Context, p Principal, in NewRequest) (Request, error) {
	if err := person(p); err != nil {
		return Request{}, err
	}
	var problems Problems
	text, err := checkRequestText(in.Text)
	problems.Add(err)
	in.Owner = strings.TrimSpace(in.Owner)
	problems.Add(checkOwner(&in.Owner))
	switch in.Kind {
	case RequestDate:
		if in.TaskID == "" && in.TeamID == "" && in.Owner == "" {
			problems.Addf("team_id", "Say whom you ask: a team, an owner or a task.")
		}
	case RequestOwner:
		in.TaskID, in.TeamID, in.Owner, in.FixKey = "", "", "", ""
	default:
		problems.Addf("kind", "Ask for a date or for an owner.")
	}
	for name, id := range map[string]string{"task_id": in.TaskID, "team_id": in.TeamID} {
		if id != "" && !ValidID(id) {
			problems.Addf(name, "This does not exist, or no longer.")
		}
	}
	fix := Fix{}
	if in.FixKey != "" {
		if fix, err = ParseFixKey(in.FixKey); err != nil {
			problems.Addf("fix", "This update does not exist, or no longer.")
		}
	}
	if err := problems.Err(); err != nil {
		return Request{}, err
	}
	now := s.now()
	q := Request{ID: NewID(), Kind: in.Kind, Owner: in.Owner, TaskID: in.TaskID, FixKey: in.FixKey, About: fix.Package, Text: text, By: p.Actor(), At: now, UserID: p.UserID}
	return q, s.store.Update(ctx, func(tx Tx) error {
		var team Team
		var err error
		switch {
		case in.TaskID != "":
			t, err := tx.Task(ctx, in.TaskID)
			if err != nil {
				return err
			}
			if err := t.ended(); err != nil {
				return err
			}
			q.About, q.FixKey, q.Owner = t.Title, "", ""
			if t.Assignee.Team != nil {
				in.TeamID = t.Assignee.Team.ID
			} else if t.Assignee.User != nil {
				// The person is asked, and with them their team.
				ids, err := tx.TeamsOf(ctx, t.Assignee.User.ID)
				if err != nil {
					return err
				}
				if len(ids) > 0 {
					in.TeamID = ids[0]
				}
			}
		case in.Owner != "" && in.TeamID == "":
			ref, err := teamOfOwner(ctx, tx, in.Owner)
			if err != nil {
				return err
			}
			if ref != nil {
				in.TeamID = ref.ID
			}
		}
		if in.TeamID != "" {
			if team, err = tx.Team(ctx, in.TeamID); err != nil {
				return err
			}
			ref := team.Ref()
			q.Team = &ref
		}
		open, err := tx.Requests(ctx, time.Time{})
		if err != nil {
			return err
		}
		for _, x := range open {
			same := x.Kind == q.Kind && x.TaskID == q.TaskID && x.FixKey == q.FixKey && strings.EqualFold(x.Owner, q.Owner) && (x.Team == nil) == (q.Team == nil) && (x.Team == nil || x.Team.ID == q.Team.ID)
			if same && x.UserID == p.UserID && now.Sub(x.At) < RequestAgain {
				return Conflictf("You asked this already on %s. It waits for an answer.", x.At.UTC().Format("2 January, 15:04 UTC"))
			}
		}
		if err := tx.InsertRequest(ctx, q); err != nil {
			return err
		}
		var ids []string
		if q.Team != nil && len(team.Members) > 0 {
			for _, m := range team.Members {
				ids = append(ids, m.ID)
			}
		} else {
			// Nobody is in charge there, so the people who run the scans get it.
			all, err := people(ctx, tx, func(u User) bool { return !u.Disabled && u.Roles.Has(RoleOperator) })
			if err != nil {
				return err
			}
			for _, u := range all {
				ids = append(ids, u.ID)
			}
		}
		on := On{}
		if q.TaskID != "" {
			on = On{OnTask, q.TaskID}
		}
		if err := tellInbox(ctx, tx, ids, p.UserID, InboxItem{At: now, Kind: InboxAsked, On: on, By: p.Actor(), RequestID: q.ID}); err != nil {
			return err
		}
		subject := "Until when will it be repaired?"
		if q.Kind == RequestOwner {
			subject = "Machines without an owner need one"
		}
		notice := Notice{Kind: NoticeAsked, At: now, Subject: subject, Lines: []string{Visible(p.Actor().Public(), 100) + " asks " + Visible(firstOf(team.Name, q.Owner, "the operators"), 100)}, Path: "/machines"}
		if q.TaskID != "" {
			page, err := pageOf(ctx, tx, on)
			if err != nil {
				return err
			}
			notice.Path = page
		}
		if q.About != "" {
			notice.Lines = append(notice.Lines, "About: "+Visible(q.About, 200))
		}
		if err := tellTeam(ctx, tx, s.notifier, team, notice); err != nil {
			return err
		}
		e := p.Entry(now, ActionRequestAsk, Object{Kind: "request", ID: q.ID, Name: firstOf(q.About, q.Owner, team.Name)})
		e.Details = map[string]string{"kind": string(q.Kind), "asked": firstOf(team.Name, q.Owner, "operators")}
		return tx.AddAudit(ctx, e)
	})
}

// firstOf is the first text that is not empty.
func firstOf(texts ...string) string {
	for _, t := range texts {
		if t != "" {
			return t
		}
	}
	return ""
}

func (s *RequestService) List(ctx context.Context, p Principal, answered bool) ([]Request, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	var since time.Time
	if answered {
		since = s.now().AddDate(0, 0, -30)
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]Request, error) { return r.Requests(ctx, since) })
}

func (s *RequestService) Answer(ctx context.Context, p Principal, id string, in RequestAnswer) (Request, error) {
	if err := p.Require(RoleContributor); err != nil {
		return Request{}, err
	}
	if err := checkID(id, "question"); err != nil {
		return Request{}, err
	}
	text, err := checkRequestText(in.Text)
	if err != nil {
		return Request{}, err
	}
	now := s.now()
	if text == "" && in.Date.IsZero() {
		return Request{}, Invalidf("date", "Name a day, or write why there is none.")
	}
	if !in.Date.IsZero() && (in.Date.Before(now.AddDate(0, 0, -1)) || in.Date.After(now.AddDate(0, 0, MaxTargetDays))) {
		return Request{}, Invalidf("date", "The day lies ahead, at most %d days.", MaxTargetDays)
	}
	var q Request
	return q, s.store.Update(ctx, func(tx Tx) error {
		if q, err = tx.Request(ctx, id); err != nil {
			return err
		}
		if !q.AnsweredAt.IsZero() {
			return Conflictf("This question has an answer from %s already.", Visible(q.AnsweredBy.Name, 60))
		}
		own, err := teamsOf(ctx, tx, p)
		if err != nil {
			return err
		}
		if !own.has(q.Team) {
			return notYours("This question")
		}
		q.AnsweredAt, q.AnsweredBy, q.Date, q.Answer = now, p.Actor(), in.Date, text
		if q.TaskID != "" && !in.Date.IsZero() {
			t, err := tx.Task(ctx, q.TaskID)
			if err != nil {
				return err
			}
			// A later date than the policy allows is an answer all the same. It
			// does not move the date of the task.
			if t.EndedAt.IsZero() && (own.all || t.RuleDueAt.IsZero() || !in.Date.After(t.RuleDueAt)) {
				if err := s.tasks.change(ctx, tx, p, t.ID, TaskChange{DueAt: &in.Date}, now); err != nil {
					return err
				}
			}
		}
		return s.answered(ctx, tx, p, q, now)
	})
}

// answered stores an answer and tells the one who asked.
func (s *RequestService) answered(ctx context.Context, tx Tx, p Principal, q Request, now time.Time) error {
	if err := tx.UpdateRequest(ctx, q); err != nil {
		return err
	}
	on := On{}
	if q.TaskID != "" {
		on = On{OnTask, q.TaskID}
	}
	if err := tellInbox(ctx, tx, []string{q.UserID}, p.UserID, InboxItem{At: now, Kind: InboxAnswered, On: on, By: p.Actor(), RequestID: q.ID}); err != nil {
		return err
	}
	e := p.Entry(now, ActionRequestAnswer, Object{Kind: "request", ID: q.ID, Name: firstOf(q.About, q.Owner)})
	e.Details = map[string]string{"date": dayText(q.Date)}
	return tx.AddAudit(ctx, e)
}

func (s *RequestService) NameOwner(ctx context.Context, p Principal, sel MachineSelection, owner string) (OwnerNamed, error) {
	if err := p.Require(RoleOperator); err != nil {
		return OwnerNamed{}, err
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return OwnerNamed{}, Invalidf("owner", "Name an owner.")
	}
	if sel.Filter != nil {
		// Machines that have an owner keep it.
		f := *sel.Filter
		f.Owner, f.NoOwner = "", true
		sel.Filter = &f
	}
	n, err := s.machines.ChangeMany(ctx, p, sel, MachineBulkChange{Owner: &owner})
	if err != nil {
		return OwnerNamed{}, err
	}
	now := s.now()
	return OwnerNamed{Machines: n, Owner: owner}, s.store.Update(ctx, func(tx Tx) error {
		left, err := tx.CountMachines(ctx, MachineFilter{NoOwner: true}, GroupNothing)
		if err != nil {
			return err
		}
		if len(left) > 0 && left[0].Machines > 0 {
			return nil // the question is not answered yet
		}
		open, err := tx.Requests(ctx, time.Time{})
		if err != nil {
			return err
		}
		for _, q := range open {
			if q.Kind == RequestOwner {
				q.AnsweredAt, q.AnsweredBy, q.Answer = now, p.Actor(), "Every machine has an owner now."
				if err := s.answered(ctx, tx, p, q, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
