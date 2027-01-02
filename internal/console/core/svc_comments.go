package core

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"
)

// Actions of comments in the audit log. It never has the text: a text that an
// admin took out would stay there.
const (
	ActionCommentAdd    Action = "comment.add"
	ActionCommentEdit   Action = "comment.edit"
	ActionCommentRemove Action = "comment.remove"
)

// CommentService implements Comments.
type CommentService struct {
	UnimplementedComments
	store    Store
	notifier Notifier
	now      func() time.Time
}

// NewCommentService makes the service. notifier and now may be nil.
func NewCommentService(store Store, notifier Notifier, now func() time.Time) *CommentService {
	return &CommentService{store: store, notifier: notifier, now: clock(now)}
}

// forReader fills what depends on the one who asks.
func (c Comment) forReader(p Principal, now time.Time) Comment {
	c.MayEdit = c.RemovedAt.IsZero() && c.UserID != "" && c.UserID == p.UserID && now.Sub(c.At) < CommentEdit && p.Roles.Has(RoleContributor)
	c.MayRemove = c.RemovedAt.IsZero() && p.Roles.Has(RoleAdmin)
	return c
}

func (s *CommentService) List(ctx context.Context, p Principal, on On, page Page) (List[Comment], error) {
	out := List[Comment]{Items: []Comment{}}
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	if err := on.check(CommentKinds()); err != nil {
		return out, err
	}
	now := s.now()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[Comment], error) {
		if _, err := r.NameOf(ctx, on); err != nil {
			return out, err
		}
		list, err := r.Comments(ctx, on, page)
		for i, c := range list.Items {
			list.Items[i] = c.forReader(p, now)
		}
		if err != nil || on.Kind != OnFinding || page.Cursor != "" {
			return list, err
		}
		note, err := noteOf(ctx, r, on)
		if note.Note {
			list.Items = append([]Comment{note}, list.Items...)
		}
		return list, err
	})
}

// noteOf is the note of a finding as a comment. The last change of the finding
// that wrote it says who did and when.
func noteOf(ctx context.Context, r Reader, on On) (Comment, error) {
	f, err := r.Finding(ctx, on.ID)
	if err != nil || f.Work.Note == "" {
		return Comment{}, err
	}
	c := Comment{On: on, Text: f.Work.Note, Note: true}
	events, err := r.FindingEvents(ctx, on.ID, Page{Limit: MaxPageSize})
	for _, e := range events.Items { // the newest first
		if e.WorkAfter != nil && e.WorkAfter.Note == c.Text && (e.WorkBefore == nil || e.WorkBefore.Note != c.Text) {
			c.At, c.By = e.At, e.By
			break
		}
	}
	return c, err
}

func (s *CommentService) Add(ctx context.Context, p Principal, on On, text string) (CommentResult, error) {
	var out CommentResult
	if err := p.Require(RoleContributor); err != nil {
		return out, err
	}
	if err := on.check(CommentKinds()); err != nil {
		return out, err
	}
	text, err := checkComment(text)
	if err != nil {
		return out, err
	}
	now := s.now()
	c := Comment{ID: NewID(), On: on, At: now, By: p.Actor(), Text: text, UserID: p.UserID}
	err = s.store.Update(ctx, func(tx Tx) error {
		own, err := teamsOf(ctx, tx, p)
		if err != nil {
			return err
		}
		if c.Name, err = tx.NameOf(ctx, on); err != nil {
			return err
		}
		if ok, err := own.may(ctx, tx, on); err != nil {
			return err
		} else if !ok {
			return notYours("This " + string(on.Kind))
		}
		out, err = addComment(ctx, tx, s.notifier, p, c)
		return err
	})
	out.Comment = out.Comment.forReader(p, now)
	return out, err
}

// addComment stores a comment, tells the people that it names and those who
// watch the thing, and makes the author one of them.
func addComment(ctx context.Context, tx Tx, n Notifier, p Principal, c Comment) (CommentResult, error) {
	out := CommentResult{Comment: c}
	if err := tx.InsertComment(ctx, c); err != nil {
		return out, err
	}
	told, err := tellMentioned(ctx, tx, n, p, c, nil, &out)
	if err != nil {
		return out, err
	}
	watchers, err := tx.Watchers(ctx, c.On)
	if err != nil {
		return out, err
	}
	var items []InboxItem
	for _, id := range watchers {
		if id != p.UserID && !slices.Contains(told, id) {
			items = append(items, InboxItem{ID: NewID(), UserID: id, At: c.At, Kind: InboxComment, On: c.On, By: c.By, CommentID: c.ID})
		}
	}
	if err := tx.AddInbox(ctx, items); err != nil {
		return out, err
	}
	if err := watchOwn(ctx, tx, p.UserID, c.On, c.At); err != nil {
		return out, err
	}
	e := p.Entry(c.At, ActionCommentAdd, Object{Kind: string(c.On.Kind), ID: c.On.ID, Name: c.Name})
	e.Details = map[string]string{"characters": strconv.Itoa(len([]rune(c.Text)))}
	return out, tx.AddAudit(ctx, e)
}

// tellMentioned puts a comment on "For me" of everybody it names, once for each
// person. Those in before have been told already. A team also gets a message at
// its destination.
func tellMentioned(ctx context.Context, tx Tx, n Notifier, p Principal, c Comment, before []string, out *CommentResult) (told []string, err error) {
	names := slices.DeleteFunc(Mentions(c.Text), func(m string) bool { return slices.Contains(before, m) })
	if len(names) == 0 {
		return nil, nil
	}
	teams, err := tx.Teams(ctx)
	if err != nil {
		return nil, err
	}
	var items []InboxItem
	tell := func(id string) {
		if id != p.UserID && !slices.Contains(told, id) {
			told = append(told, id)
			items = append(items, InboxItem{ID: NewID(), UserID: id, At: c.At, Kind: InboxMentioned, On: c.On, By: c.By, CommentID: c.ID})
		}
	}
	for _, name := range names {
		u, err := tx.UserAuthByName(ctx, name)
		if err == nil && !u.Disabled {
			out.Told = append(out.Told, u.Ref().label())
			tell(u.ID)
			continue
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		i := slices.IndexFunc(teams, func(t Team) bool { return t.Handle == name })
		if i < 0 {
			out.Unknown = append(out.Unknown, name)
			continue
		}
		t := teams[i]
		out.Told = append(out.Told, t.Name)
		for _, m := range t.Members {
			tell(m.ID)
		}
		page, err := pageOf(ctx, tx, c.On)
		if err != nil {
			return nil, err
		}
		if err := tellTeam(ctx, tx, n, t, Notice{Kind: NoticeMention, At: c.At, Subject: "A comment names the team " + t.Name, Lines: []string{Visible(c.By.Public(), 100) + " wrote about " + Visible(c.Name, 200)}, Path: page}); err != nil {
			return nil, err
		}
	}
	return told, tx.AddInbox(ctx, items)
}

func (p PersonRef) label() string {
	if p.DisplayName != "" {
		return p.DisplayName
	}
	return p.Name
}

// watchOwn makes a person watch what they work on. Somebody who stopped watching
// begins again with the next change, as in every tool of this kind.
func watchOwn(ctx context.Context, tx Tx, userID string, on On, now time.Time) error {
	if userID == "" || !slices.Contains(WatchKinds(), on.Kind) {
		return nil
	}
	if yes, err := tx.Watching(ctx, userID, on); err != nil || yes {
		return err
	}
	return tx.SaveWatch(ctx, userID, Watch{On: on, Since: now, Auto: true})
}

// tellTeam sends a notice to those who subscribed to its kind and to the
// destination of the team.
func tellTeam(ctx context.Context, tx Tx, n Notifier, t Team, notice Notice) error {
	if t.Destination != "" {
		notice.Destinations = []string{t.Destination}
	}
	return Tell(ctx, n, tx, notice)
}

// Edit does not ask for the team again: who wrote it could write there.
func (s *CommentService) Edit(ctx context.Context, p Principal, id, text string) (CommentResult, error) {
	var out CommentResult
	if err := p.Require(RoleContributor); err != nil {
		return out, err
	}
	if err := checkID(id, "comment"); err != nil {
		return out, err
	}
	text, err := checkComment(text)
	if err != nil {
		return out, err
	}
	now := s.now()
	err = s.store.Update(ctx, func(tx Tx) error {
		c, err := tx.Comment(ctx, id)
		switch {
		case err != nil:
			return err
		case c.UserID == "" || c.UserID != p.UserID:
			return &Error{Code: CodeForbidden, Message: "Only the author can correct a comment."}
		case !c.RemovedAt.IsZero():
			return Conflictf("The text of this comment was removed.")
		case now.Sub(c.At) >= CommentEdit:
			return Conflictf("A comment can be corrected for %d minutes. Write a new one.", int(CommentEdit/time.Minute))
		case c.Text == text:
			out.Comment = c
			return nil
		}
		before := Mentions(c.Text)
		c.Text, c.EditedAt = text, now
		if err := tx.UpdateComment(ctx, c); err != nil {
			return err
		}
		out.Comment = c
		if _, err := tellMentioned(ctx, tx, s.notifier, p, c, before, &out); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, ActionCommentEdit, Object{Kind: string(c.On.Kind), ID: c.On.ID, Name: c.Name}))
	})
	out.Comment = out.Comment.forReader(p, now)
	return out, err
}

func (s *CommentService) Remove(ctx context.Context, p Principal, id string) error {
	if err := p.Require(RoleAdmin); err != nil {
		return err
	}
	if err := checkID(id, "comment"); err != nil {
		return err
	}
	now := s.now()
	return s.store.Update(ctx, func(tx Tx) error {
		c, err := tx.Comment(ctx, id)
		if err != nil {
			return err
		}
		if !c.RemovedAt.IsZero() {
			return Conflictf("The text of this comment was removed already.")
		}
		c.Text, c.RemovedAt, c.RemovedBy = "", now, p.Actor()
		if err := tx.UpdateComment(ctx, c); err != nil {
			return err
		}
		e := p.Entry(now, ActionCommentRemove, Object{Kind: string(c.On.Kind), ID: c.On.ID, Name: c.Name})
		e.Details = map[string]string{"author": c.By.Name, "written": c.At.UTC().Format(time.RFC3339)}
		return tx.AddAudit(ctx, e)
	})
}
