package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// What people change on the page of a vulnerability. Every form works without a script: the
// answer is the same page, with what was done above it.

// vulnSave takes status, person and date, and the form that accepts a risk. Somebody who may
// not decide that sends the same form, and it becomes a question.
func (s *Server) vulnSave(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	s.takeTime(w) // the kernel of many machines has a hundred thousand findings
	key := r.PathValue("key")
	d, err := s.opts.Services.Vulnerabilities.Get(r.Context(), r.Principal, key, core.FlawFilter{}, "")
	if err != nil {
		return err
	}
	if form.Get("form") == "ask" {
		if !d.MayAccept {
			return core.Forbiddenf("Your account does not have the role for this.")
		}
		return s.vulnDecide(w, r, form, d)
	}
	if !d.MayWork {
		return core.Forbiddenf("Your account does not have the role for this.")
	}
	stored := vulnStored(d)
	words := map[string]string{"status": d.Status.Label(), "person": core.Visible(cmp.Or(d.Care.Assignee.Label(), "nobody"), 60)}
	if !form.Rebase(stored, vulnSeen, words) {
		form.Lead = "Nothing was changed."
		return s.vulnRender(w, r, http.StatusConflict, form)
	}
	var in core.VulnChange
	var problems core.Problems
	changed := func(name string) bool {
		return form.Values.Has(name) && form.Get(name) != stored.Get(name)
	}
	if changed("person") {
		kind, id, _ := strings.Cut(form.Get("person"), ":")
		switch {
		case kind == "user":
			in.Assignee = &core.AssigneeInput{UserID: id}
		case kind == "team":
			in.Assignee = &core.AssigneeInput{TeamID: id}
		default:
			in.Assignee = &core.AssigneeInput{}
		}
	}
	if changed("due") {
		due := time.Time{}
		if form.Has("due") {
			due = form.DateEnd("due", &problems, "due_at")
		}
		in.DueAt = &due
	}
	if err := problems.Err(); err != nil {
		form.Refuse(err)
		return s.vulnRender(w, r, http.StatusUnprocessableEntity, form)
	}
	to := vulnHref(d.Key)
	status := core.VulnStatus(form.Get("status"))
	asks := changed("status") && (status == core.VulnAccepted || status == core.VulnFalseAlarm)
	if changed("status") && !asks {
		in.Status = &status
	}
	if in != (core.VulnChange{}) {
		if err := s.opts.Services.Vulnerabilities.Save(r.Context(), r.Principal, key, in); err != nil {
			if !form.Refuse(err) {
				return err
			}
			return s.vulnRender(w, r, http.StatusUnprocessableEntity, form)
		}
	}
	if asks { // these need a reason, which the page asks for now
		SeeOther(w, r, to+"?"+url.Values{"ask": {string(status)}}.Encode()+"#ask")
		return nil
	}
	if in == (core.VulnChange{}) {
		return s.Done(w, r, to, Flash{Lead: "Nothing was changed."})
	}
	said := Flash{Lead: "Saved"}
	if in.Status != nil && (d.Status == core.VulnAccepted || d.Status == core.VulnFalseAlarm) {
		said.Lead = "Open again"
	}
	return s.Done(w, r, to, said)
}

// vulnAsk sends the question whether a risk can be accepted to those who may decide.
func (s *Server) vulnAsk(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	d, err := s.opts.Services.Vulnerabilities.Get(r.Context(), r.Principal, r.PathValue("key"), core.FlawFilter{}, "")
	if err != nil {
		return err
	}
	if d.MayAccept { // nobody asks themselves
		return core.Conflictf("You can accept the risk yourself.")
	}
	form.Set("form", "ask")
	return s.vulnDecide(w, r, form, d)
}

// vulnDecide accepts a risk, calls it a false alarm, or asks somebody who may.
func (s *Server) vulnDecide(w http.ResponseWriter, r *Request, form *Form, d core.VulnDetail) error {
	status := core.VulnStatus(form.Get("status"))
	if status != core.VulnAccepted && status != core.VulnFalseAlarm {
		return core.Invalidf("status", "Choose what to do with it.")
	}
	services, to := s.opts.Services.Vulnerabilities, vulnHref(d.Key)
	form.Name("reason", "reason", "the reason")
	form.Name("until", "expires_at", "the date")
	refuse := func(err error) error {
		if !form.Refuse(err) {
			return err
		}
		return s.vulnRender(w, r, http.StatusUnprocessableEntity, form)
	}
	var problems core.Problems
	until := form.DateEnd("until", &problems, "expires_at")
	if status == core.VulnAccepted && until.IsZero() && problems.Err() == nil {
		problems.Addf("expires_at", "Choose the day until which the risk is accepted.")
	}
	if !form.Has("reason") {
		problems.Addf("reason", "Write a reason.")
	}
	if err := problems.Err(); err != nil {
		return refuse(err)
	}
	if !d.MayAccept {
		if status != core.VulnAccepted {
			return core.Forbiddenf("Your account does not have the role for this.")
		}
		if _, err := services.AskToAccept(r.Context(), r.Principal, d.Key, form.Get("reason"), until); err != nil {
			return refuse(err)
		}
		return s.Done(w, r, to, Flash{Lead: "The question was sent"})
	}
	if err := services.Save(r.Context(), r.Principal, d.Key, core.VulnChange{Status: &status, Reason: form.Get("reason"), Until: until}); err != nil {
		return refuse(err)
	}
	said := Flash{Lead: "Risk accepted until " + longDay(until)}
	if status == core.VulnFalseAlarm {
		said.Lead = "Marked as a false alarm"
	}
	return s.Done(w, r, to, said)
}

// vulnAnswer answers a question whether the risk can be accepted.
func (s *Server) vulnAnswer(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	id, err := r.PathID()
	if err != nil {
		return err
	}
	answer, key := form.Get("answer"), r.PathValue("key")
	if answer != "yes" && answer != "no" {
		return core.Invalidf("answer", "Accept or refuse.")
	}
	if err := s.opts.Services.Vulnerabilities.AnswerAsked(r.Context(), r.Principal, key, id, answer == "yes", ""); err != nil {
		return err
	}
	return s.Done(w, r, vulnHref(key), Flash{Lead: map[bool]string{true: "Risk accepted", false: "Refused, it stays open"}[answer == "yes"]})
}

// vulnCheck scans the machines of a vulnerability again. It installs nothing.
func (s *Server) vulnCheck(w http.ResponseWriter, r *Request) error {
	key := r.PathValue("key")
	scan, err := s.opts.Services.Vulnerabilities.CheckAgain(r.Context(), r.Principal, key)
	if err != nil {
		return err
	}
	SeeOther(w, r, vulnHref(key)+"?scan="+scan.ID)
	return nil
}

func (s *Server) vulnComment(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	key := r.PathValue("key")
	if !form.Has("text") {
		return core.Invalidf("text", "Write something first.")
	}
	done, err := s.opts.Services.Vulnerabilities.Comment(r.Context(), r.Principal, key, form.Get("text"))
	if err != nil {
		return err
	}
	said := Flash{Lead: "The comment is there"}
	if n := len(done.Unknown); n > 0 {
		said.Text = core.Visible("@"+strings.Join(done.Unknown[:min(n, 3)], ", @"), 200) + " got no message: there is nobody with that name."
	}
	return s.Done(w, r, vulnHref(key)+"#activity", said)
}

func (s *Server) vulnCommentRemove(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	key := r.PathValue("key")
	d, err := s.opts.Services.Vulnerabilities.Get(r.Context(), r.Principal, key, core.FlawFilter{}, "")
	if err != nil {
		return err
	}
	// The comment has to stand on this page, and the reader has to be allowed to take it away.
	if !slices.ContainsFunc(d.Events, func(e core.VulnEvent) bool { return e.CommentID == id && e.MayRemove }) {
		return core.NotFoundf("This comment does not exist, or you did not write it.")
	}
	if err := s.opts.Services.Vulnerabilities.RemoveComment(r.Context(), r.Principal, key, id); err != nil {
		return err
	}
	return s.Done(w, r, vulnHref(key)+"#activity", Flash{Lead: "The comment is gone"})
}
