package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// What people write about a finding, a task, an exception or a machine. The
// partial "talk" shows it beside the thing, together with what has changed. The
// forms are here, for every page that has one.

// Talk is the discussion of a thing: comments and changes in one stream, the
// newest first. The partial "talk" takes it.
type Talk struct {
	On  core.On
	Now time.Time
	// Entries are the newest, Older those that are folded away.
	Entries, Older []TalkEntry
	// May is set when the person may write here, Next is the page that the form
	// comes back to.
	May  bool
	Next string
	// Narrow offers comments alone or changes alone. It needs no script.
	Narrow bool
}

// TalkEntry is a comment or a change.
type TalkEntry struct {
	At time.Time
	// ID is set for a comment that can be corrected or removed.
	ID string
	// A comment has a person and lines. Note says that it is the note of a
	// finding.
	By                            *Person
	Lines                         [][]Piece
	Text                          string // as it was typed, for the field that corrects it
	Note, Edited, MayEdit, MayEnd bool
	RemovedBy                     string
	// A change has an icon and a sentence.
	Icon, Tone, Who, What, Sub, Href string
}

// talkShown is how many entries stand open.
const talkShown = 30

// maxTalk is how many comments a page reads. More than that nobody reads there.
const maxTalk = 1000

// newTalk reads the comments on a thing and puts them among its changes.
func (s *Server) newTalk(ctx context.Context, r *Request, on core.On, next string, may bool, changes []TalkEntry) (*Talk, error) {
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Comment], error) {
		return s.opts.Services.Comments.List(ctx, r.Principal, on, page)
	}, maxTalk)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	if slices.ContainsFunc(list, func(c core.Comment) bool { return strings.Contains(c.Text, "@") }) {
		who, err := s.opts.Services.Teams.Assignable(ctx, r.Principal)
		if err != nil {
			return nil, err
		}
		for _, p := range who.People {
			known[strings.ToLower(p.Name)] = true
		}
		for _, t := range who.Teams {
			known[core.TeamHandle(t.Name)] = true
		}
	}
	t := &Talk{On: on, Now: r.Now, May: may, Next: next}
	all := slices.Clone(changes)
	for _, c := range list {
		by := newPerson(cmp.Or(c.By.Public(), "The console"), false)
		e := TalkEntry{At: c.At, ID: c.ID, By: &by, Text: c.Text, Note: c.Note, Edited: !c.EditedAt.IsZero(), MayEdit: c.MayEdit, MayEnd: c.MayRemove}
		if c.By.IsZero() {
			e.By = nil
		}
		if !c.RemovedAt.IsZero() {
			e.RemovedBy = cmp.Or(core.Visible(c.RemovedBy.Public(), 100), "an admin")
			e.MayEdit, e.MayEnd = false, false
		} else {
			e.Lines = mentioned(c.Text, known)
		}
		all = append(all, e)
	}
	slices.SortStableFunc(all, func(a, b TalkEntry) int { return b.At.Compare(a.At) })
	n := min(len(all), talkShown)
	t.Entries, t.Older = all[:n], all[n:]
	return t, nil
}

// atName finds "@name" in a text, as core.Mentions does.
var atName = regexp.MustCompile(`(^|[^\pL\pN@._-])@([A-Za-z0-9][A-Za-z0-9._@-]*)`)

// mentioned cuts a text into lines, and each line where somebody is named that
// is known. Everything is made visible, so no character can hide.
func mentioned(text string, known map[string]bool) [][]Piece {
	var out [][]Piece
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		var pieces []Piece
		at := 0
		for _, m := range atName.FindAllStringSubmatchIndex(line, -1) {
			name := strings.TrimRight(line[m[4]:m[5]], "._-@")
			if !known[strings.ToLower(name)] {
				continue
			}
			from, to := m[4]-1, m[4]+len(name)
			if from > at {
				pieces = append(pieces, Piece{Text: core.Visible(line[at:from], 0)})
			}
			pieces, at = append(pieces, Piece{Text: core.Visible(line[from:to], 0), Hit: true}), to
		}
		if at < len(line) {
			pieces = append(pieces, Piece{Text: core.Visible(line[at:], 0)})
		}
		out = append(out, pieces)
	}
	return out
}

// commentPage is the data of pages/comment.html: a comment that was refused, with
// everything that was typed.
type commentPage struct {
	Form           *Form
	Text           Field
	Action, Button string
	On, ID         string
	Next, Head     string
}

// Place is the entry of the navigation: that of the thing that the comment is
// about.
func (p commentPage) Place() string {
	switch core.ObjectKind(p.On) {
	case core.OnTask:
		return "/tasks"
	case core.OnException:
		return "/exceptions"
	case core.OnMachine:
		return "/machines"
	}
	return "/findings"
}

// commentAdd writes a comment. It comes back to the page of the thing, or shows
// the text again when it was refused.
func (s *Server) commentAdd(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	on := core.On{Kind: core.ObjectKind(form.Get("on")), ID: form.Get("id")}
	made, err := s.opts.Services.Comments.Add(r.Context(), r.Principal, on, form.Values.Get("text"))
	if form.Refuse(err) {
		return s.commentAgain(w, r, form, commentPage{Action: "/comments", Button: "Comment", Head: "Write a comment"})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, talkBack(form, on), told("The comment is written.", made))
}

// commentEdit corrects an own comment.
func (s *Server) commentEdit(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	made, err := s.opts.Services.Comments.Edit(r.Context(), r.Principal, id, form.Values.Get("text"))
	if form.Refuse(err) {
		return s.commentAgain(w, r, form, commentPage{Action: "/comments/" + id, Button: "Save the comment", Head: "Correct a comment"})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, talkBack(form, made.Comment.On), told("The comment is corrected.", made))
}

// commentRemove takes the text of a comment out for good.
func (s *Server) commentRemove(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	if err := s.opts.Services.Comments.Remove(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Done(w, r, talkBack(form, core.On{}), Flash{Lead: "The text of the comment is gone for good.", Text: "A mark stays that says who removed it."})
}

// commentAgain shows what was typed with what is wrong with it. The page of the
// thing belongs to another area, so this is a page of its own.
func (s *Server) commentAgain(w http.ResponseWriter, r *Request, form *Form, page commentPage) error {
	form.Lead = "The comment was not written."
	form.Name("text", "text", "the text")
	page.Form, page.On, page.ID = form, form.Get("on"), form.Get("id")
	page.Next = talkBack(form, core.On{Kind: core.ObjectKind(page.On), ID: page.ID})
	page.Text = form.Field(Field{ID: "text", Label: "Comment", Type: "area", Rows: 10, Focus: true, Hint: "At most " + num(core.MaxComment) + " characters. @ calls a person or a team"})
	return s.Render(w, r, http.StatusBadRequest, "comment", titleOf(form, page.Head), page)
}

// talkBack is the page that a form of the discussion comes back to: the address
// in the form, or that of the thing.
func talkBack(form *Form, on core.On) string {
	if next := SafeNext(form.Get("next")); next != "/" {
		return next
	}
	return cmp.Or(on.Path(), "/")
}

// told says who hears of a comment, and which names nobody has.
func told(lead string, made core.CommentResult) Flash {
	f := Flash{Lead: lead}
	if len(made.Told) > 0 {
		f.Text = andMore(made.Told, 5) + " " + plural(len(made.Told), "hears", "hear") + " of it under For me."
	}
	if len(made.Unknown) > 0 {
		var names []string
		for _, n := range made.Unknown {
			names = append(names, "@"+n)
		}
		f.Text = strings.TrimSpace(f.Text + " Nobody has the name " + strings.Join(names, " or ") + ", so nobody was told there.")
	}
	return f
}

// watchChange begins to watch something, or stops.
func (s *Server) watchChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	on, yes := core.On{Kind: core.ObjectKind(form.Get("on")), ID: form.Get("id")}, form.Get("watch") != "no"
	if err := s.opts.Services.Inbox.Watch(r.Context(), r.Principal, on, yes); err != nil {
		return err
	}
	f := Flash{Lead: "You watch it.", Text: "What changes stands under For me."}
	if !yes {
		f = Flash{Lead: "You do not watch it any more."}
	}
	return s.Done(w, r, talkBack(form, on), f)
}

// askSend puts a question to a team or to the operators.
func (s *Server) askSend(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	in := core.NewRequest{Kind: core.RequestKind(form.Get("kind")), TeamID: form.Get("team_id"), Owner: form.Get("owner"), TaskID: form.Get("task_id"), FixKey: form.Get("fix"), Text: form.Get("text")}
	back := core.On{}
	if in.TaskID != "" {
		back = core.On{Kind: core.OnTask, ID: in.TaskID}
	}
	asked, err := s.opts.Services.Requests.Ask(r.Context(), r.Principal, in)
	if e := core.AsError(err); e != nil && (e.Code == core.CodeConflict || e.Code == core.CodeInvalid) {
		// Somebody has asked already, or the text is too long: that is said where the
		// question was asked.
		return s.Done(w, r, talkBack(form, back), Flash{Stop: true, Lead: "The question was not asked.", Text: e.Message})
	}
	if err != nil {
		return err
	}
	who := "The operators"
	if asked.Team != nil {
		who = "The team " + core.Visible(asked.Team.Name, core.MaxTeamName)
	}
	return s.Done(w, r, talkBack(form, back), Flash{Lead: "The question is asked.", Text: who + " will see it under For me, and you the answer. It changes no finding."})
}

// askAnswer answers a question with a day, a text or both.
func (s *Server) askAnswer(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	var problems core.Problems
	in := core.RequestAnswer{Date: form.DateEnd("date", &problems, "date"), Text: form.Get("text")}
	if err = problems.Err(); err == nil {
		_, err = s.opts.Services.Requests.Answer(r.Context(), r.Principal, id, in)
	}
	if e := core.AsError(err); e != nil && (e.Code == core.CodeInvalid || e.Code == core.CodeConflict) {
		return s.forMe(w, r, http.StatusBadRequest, &refusedAnswer{ID: id, Message: e.Message, Form: form})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/for-me", Flash{Lead: "The question is answered.", Text: "Who asked it sees the answer under For me."})
}

// ownerName gives machines without an owner to a team or to an owner by name.
func (s *Server) ownerName(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	sel := core.MachineSelection{IDs: form.Values["machine"]}
	if len(sel.IDs) == 0 {
		q, err := url.ParseQuery(form.Get("query"))
		if err != nil {
			return core.Invalidf("query", "The filter cannot be read.")
		}
		f, err := core.ParseMachineFilter(q)
		if err != nil {
			return err
		}
		f.NoOwner, f.Owner = true, ""
		sel.Filter = &f
	}
	back := SafeNext(cmp.Or(form.Get("next"), "/for-me"))
	named, err := s.opts.Services.Requests.NameOwner(r.Context(), r.Principal, sel, form.Get("owner"))
	if e := core.AsError(err); e != nil && (e.Code == core.CodeInvalid || e.Code == core.CodeConflict) {
		return s.Done(w, r, back, Flash{Stop: true, Lead: "No owner was named.", Text: e.Message})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, back, Flash{Lead: sentence(count(named.Machines, "machine", "machines")) + plural(named.Machines, " belongs to ", " belong to ") + core.Visible(named.Owner, 100) + " now.", Text: "Their findings follow, but for those that somebody has given to another owner."})
}
