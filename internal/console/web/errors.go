package web

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// status maps an error code to an HTTP status.
func status(code core.Code) int {
	switch code {
	case core.CodeInvalid:
		return http.StatusBadRequest
	case core.CodeNotFound:
		return http.StatusNotFound
	case core.CodeMethod:
		return http.StatusMethodNotAllowed
	case core.CodeConflict:
		return http.StatusConflict
	case core.CodeUnauthenticated, core.CodeCodeRequired:
		return http.StatusUnauthorized
	case core.CodeForbidden, core.CodeProofRequired, core.CodeAccountIncomplete:
		return http.StatusForbidden
	case core.CodeTooMany:
		return http.StatusTooManyRequests
	case core.CodeTooLarge:
		return http.StatusRequestEntityTooLarge
	case core.CodeUnavailable, core.CodeSetupRequired:
		return http.StatusServiceUnavailable
	case core.CodeNotImplemented:
		return http.StatusNotImplemented
	}
	return http.StatusInternalServerError
}

// fail answers with an error: JSON for the API, else a redirect to the page
// that solves the problem, or an error page.
func (s *Server) fail(w http.ResponseWriter, r *Request, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		err = &core.Error{Code: core.CodeTooLarge, Message: "The request is larger than " + strconv.FormatInt(tooLarge.Limit>>10, 10) + " KB.", Err: err}
	}
	e := core.AsError(err)
	if errors.Is(err, context.DeadlineExceeded) && r.Context().Err() == nil && e.Code == core.CodeInternal {
		e = &core.Error{Code: core.CodeUnavailable, Message: "The console stopped after " + lengthOf(s.opts.PageLimit) + ".", Err: context.DeadlineExceeded}
	}
	s.failStatus(w, r, status(e.Code), e)
}

func (s *Server) failStatus(w http.ResponseWriter, r *Request, status int, e *core.Error) {
	switch {
	case errors.Is(e.Err, context.Canceled) && r.Context().Err() != nil:
		s.log.Debug("the client has gone", "request", r.ID)
	case e.Code == core.CodeInternal:
		s.log.Error("a request failed", "request", r.ID, "route", r.route.name(), "error", e.Err)
	case errors.Is(e, core.ErrStopped): // a person wanted that
	case e.Err != nil:
		s.log.Warn("a request failed", "request", r.ID, "route", r.route.name(), "error", e)
	}
	if started(w) {
		// The status is out already. Cutting the connection is the only way
		// left to say that the answer is not complete.
		panic(http.ErrAbortHandler)
	}
	w.Header().Del("Content-Disposition") // of a download that did not begin
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((e.RetryAfter+time.Second-1)/time.Second)))
	}
	if r.route.API() {
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		if err := WriteJSON(w, status, ErrorBody{ErrorInfo{e.Code, e.Message, e.Field, e.FieldErrors()}}); err != nil {
			s.log.Error("an error could not be sent", "request", r.ID, "error", err)
		}
		return
	}
	if e.Code == core.CodeProofRequired && r.Method == http.MethodPost && s.askProof(w, r) {
		return
	}
	if to := solution(r, e.Code); to != "" {
		if e.Code == core.CodeUnauthenticated {
			ClearSession(w)
		}
		SeeOther(w, r, to)
		return
	}
	page := ErrorPage{Status: status, Code: e.Code, Message: e.Message, Stopped: errors.Is(e, core.ErrStopped)}
	if r.Method == http.MethodGet && (e.Code == core.CodeInternal || e.Code == core.CodeUnavailable || e.Code == core.CodeTooMany) {
		page.Again = r.URL.RequestURI()
	}
	switch {
	case errors.Is(e.Err, context.DeadlineExceeded) && r.Method == http.MethodGet:
		page.Limit = lengthOf(s.opts.PageLimit)
		if page.Place = placeOf(r.URL.Path); page.Place == "the findings" {
			page.Narrow, page.Instead = Segment{Text: "Only exposed findings", Href: "/findings?verdict=exposed"}, Segment{Text: "By update instead", Href: "/fixes"}
			if r.URL.Query().Get("verdict") == "exposed" {
				page.Narrow = Segment{Text: "Only known exploited", Href: "/findings?verdict=exposed&kev=true"}
			}
		}
	case e.Code == core.CodeForbidden && r.Principal.UserID != "" && len(r.route.Access.roles) > 0 && !r.Principal.Roles.HasAny(r.route.Access.roles...):
		page.Need = r.route.Access.String()
		if r.Method == http.MethodGet {
			page.Place = placeOf(r.URL.Path)
		}
		// Without the names the page is still right.
		if admins, err := s.opts.Services.Users.Admins(r.Context(), r.Principal); err == nil && len(admins) > 0 {
			for i, name := range admins {
				admins[i] = core.Visible(name, 60)
			}
			page.Admins = andMore(admins, 5) + map[bool]string{true: " is an admin and gives", false: " are admins. They give"}[len(admins) == 1]
		}
	case status == http.StatusInternalServerError && r.Method == http.MethodGet && !started(w):
		page.Message = "Something in the console failed while it read " + cmp.Or(placeOf(r.URL.Path), "the page") + ". Nothing was changed. Scans go on."
	}
	if err := s.Render(w, r, status, "error", errorTitle(page), page); err != nil {
		s.log.Error("the error page could not be made", "request", r.ID, "error", err)
		http.Error(w, "Something went wrong inside the console.", http.StatusInternalServerError)
	}
}

// solution is the page on which a person can solve the problem.
func solution(r *Request, code core.Code) string {
	switch code {
	case core.CodeSetupRequired:
		return "/setup"
	case core.CodeUnauthenticated:
		// Somebody who had a session is told that it has ended.
		if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" && r.Method != http.MethodHead {
			return withNext("/login?ended=1", r)
		}
		return withNext("/login", r)
	case core.CodeCodeRequired:
		return "/login/code"
	case core.CodeAccountIncomplete:
		return "/account"
	case core.CodeProofRequired:
		return withNext("/reauth", r)
	}
	return ""
}

// withNext adds the page to come back to: the one that was asked for, or for
// a form the page that the form was on.
func withNext(to string, r *Request) string {
	next := r.URL.RequestURI()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		ref, err := url.Parse(r.Referer())
		if err != nil || ref.Path == "" {
			return to
		}
		next = ref.RequestURI()
	}
	return withNextPath(to, next)
}

func withNextPath(to, next string) string {
	if next = SafeNext(next); next == "/" {
		return to
	}
	join := "?"
	if strings.Contains(to, "?") {
		join = "&"
	}
	return to + join + "next=" + url.QueryEscape(next)
}

// SafeNext returns a path of this console that a user can be sent to after
// signing in. Everything that could lead to another site becomes "/": the
// value comes from the address bar.
func SafeNext(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Opaque != "" || !strings.HasPrefix(raw, "/") ||
		strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\r\n\t") || len(raw) > 2000 {
		return "/"
	}
	for _, p := range []string{"/login", "/logout", "/reauth", "/setup", "/api/"} {
		if strings.HasPrefix(u.Path, p) {
			return "/"
		}
	}
	return raw
}

// SeeOther sends the browser to another page of the console with GET. It is
// the end of every successful form.
func SeeOther(w http.ResponseWriter, r *Request, path string) {
	http.Redirect(w, r.Request, path, http.StatusSeeOther)
}

// ErrorBody is the JSON of an error (CONSOLE.md section 12).
type ErrorBody struct {
	Error ErrorInfo `json:"error"`
}

// ErrorInfo is the content of ErrorBody. Field is "" when the problem is not
// about one field. Fields has every problem of an input, the first one
// included, and is empty for other errors.
type ErrorInfo struct {
	Code    core.Code `json:"code"`
	Message string    `json:"message"`
	Field   string    `json:"field"`

	Fields []core.FieldError `json:"fields"`
}

// WriteJSON sends v. It encodes before it writes, so a value that cannot be
// encoded still becomes a clean error.
func WriteJSON(w http.ResponseWriter, status int, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, err = w.Write(append(data, '\n'))
	return ignoreWrite(err)
}

// ReadJSON decodes the body of an API request. Unknown fields and trailing
// data are errors, so that a typing mistake is not ignored.
func ReadJSON(r *Request, v any) error { return decodeJSON(r.Body, v) }

func decodeJSON(from io.Reader, v any) error {
	dec := json.NewDecoder(from)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.More() {
		err = errors.New("there is more after the JSON value")
	}
	var tooLarge *http.MaxBytesError
	if err == nil || errors.As(err, &tooLarge) {
		return err
	}
	e := core.Invalidf("", "The body of the request is not valid JSON for this address: %s.", core.Visible(strings.TrimPrefix(err.Error(), "json: "), 200))
	e.Err = err
	return e
}

// errorTitle is the title of the window.
func errorTitle(p ErrorPage) string {
	switch {
	case p.Status == http.StatusNotFound:
		return "There is no page at this address."
	case p.Limit != "":
		return "This takes too long."
	case p.Stopped:
		return "Everything is stopped."
	case p.Need != "" && p.Place != "":
		return "Your role cannot open " + p.Place + "."
	}
	return "Error"
}

// places are the parts of the console as a sentence names them.
var places = map[string]string{
	"/fixes": "the fixes", "/findings": "the findings", "/exceptions": "the exceptions", "/exceptions/new": "the form for a new exception", "/machines": "the machines", "/machines/new": "the form for a new machine", "/machines/import": "the import of a list", "/access": "the list of access", "/host-keys": "the host keys",
	"/discovery": "the search for machines", "/scans": "the scans", "/scans/new": "the form for a new scan", "/stop": "the stop of everything", "/schedules": "the schedules", "/reports": "the reports", "/reports/new": "the form for a new report", "/reports/plans": "the planned reports", "/reports/templates": "the templates", "/reports/brands": "the brands",
	"/detections": "the detections", "/review": "the reviews", "/settings/users": "the users", "/settings/tokens": "the API tokens", "/credentials": "the SSH keys", "/settings/content": "the detection content",
	"/settings/due-dates": "the due dates", "/settings/notifications": "the notifications", "/settings/reports": "the settings for reports", "/settings/audit": "the audit log",
	"/settings/teams": "the teams", "/settings/walls": "the wall screens", "/settings/appearance": "the look of the organisation", "/settings/about": "the page about the console", "/own-reports": "the own reports", "/own-reports/new": "the form for a new link", "/own-reports/import": "the import of links",
}

// placeOf names the part of the console that a path belongs to, "" for one
// that has no name.
func placeOf(path string) string {
	best := ""
	for p := range places {
		if under(path, p) && len(p) > len(best) {
			best = p
		}
	}
	return places[best]
}
