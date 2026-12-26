package web

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// The templates. base.html is the frame of every page: with the navigation
// for somebody who is signed in, without it before that. It calls the
// template "content", which each file in pages/ defines. Files in partials/
// define templates that all pages can call. All of them are parsed at start.
//
//go:embed templates
var templateFiles embed.FS

// View is what a template gets. Data is what the handler passed.
type View struct {
	// Product and Version come from internal/brand.
	Product string
	Version string
	// Page is the name of the page file, Title the heading of the window.
	Page  string
	Title string
	// Path is the path of the request.
	Path string
	// Principal is who is signed in. Kind is "" when nobody is.
	Principal core.Principal
	RequestID string
	Now       time.Time
	Data      any
	// Frame is set for a page with the navigation, nil before the sign-in.
	Frame *Frame
	// Flash says what the last action did. It is shown once.
	Flash *Flash
	// Sample is the notice of a console that shows invented data. "" in a real
	// one.
	Sample string
}

// Can reports whether the user has a role, for parts of a page that others
// must not be offered. The check that counts is in the router and in the
// service.
func (v View) Can(role core.Role) bool {
	return v.Principal.Pending == core.PendingNothing && v.Principal.Roles.Has(role)
}

// Role is the name of the highest role of the user, for the account menu.
func (v View) Role() string {
	var names []string
	for _, r := range v.Principal.Roles {
		names = append(names, string(r))
	}
	return strings.Join(names, " and ")
}

// ErrorPage is the data of pages/error.html.
type ErrorPage struct {
	Status  int
	Code    core.Code
	Message string
	// Again is the address to try once more, "" when that makes no sense.
	Again string
	// Place names what cannot be opened: "the audit log". Need is the role that
	// it needs, "" when the refusal is not about a role. Admins is the begin of
	// the sentence about the people who can give it.
	Place, Need, Admins string
	// Stopped is set when a person has stopped everything: there is no fault to
	// look for.
	Stopped bool
	// Limit is set when a page took too long: the time after which the console
	// stopped. Narrow and Instead lead to the same with less to read.
	Limit           string
	Narrow, Instead Segment
}

// loadTemplates parses every page together with the frame and the partials.
func (s *Server) loadTemplates(files fs.FS) (map[string]*template.Template, error) {
	base := template.New("base.html").Funcs(s.functions()).Option("missingkey=error")
	shared := []string{"templates/base.html"}
	partials, err := fs.Glob(files, "templates/partials/*.html")
	if err != nil {
		return nil, err
	}
	if base, err = base.ParseFS(files, append(shared, partials...)...); err != nil {
		return nil, err
	}
	pages, err := fs.Glob(files, "templates/pages/*.html")
	if err != nil {
		return nil, err
	}
	out := map[string]*template.Template{}
	for _, file := range pages {
		clone, err := base.Clone()
		if err != nil {
			return nil, err
		}
		page, err := clone.ParseFS(files, file)
		if err != nil {
			return nil, err
		}
		if page.Lookup("content") == nil {
			return nil, fmt.Errorf("%s does not define the template \"content\"", file)
		}
		out[strings.TrimSuffix(path.Base(file), ".html")] = page
	}
	if out["error"] == nil {
		return nil, errors.New("templates/pages/error.html is missing")
	}
	return out, nil
}

// Render sends a page. page is the name of a file in templates/pages without
// its suffix. The page is made completely before the first byte is sent, so
// an error in a template becomes an error page and never half a page.
//
// A page of somebody who is signed in gets the navigation. The entry of the
// page follows from its address. Data that has a method Place() string names
// another one, for example the page of a closed finding "/findings/closed".
func (s *Server) Render(w http.ResponseWriter, r *Request, status int, page, title string, data any) error {
	t := s.templates[page]
	if t == nil {
		return core.Internal(fmt.Errorf("there is no page template %q", page))
	}
	view := View{Product: brand.Name, Version: brand.Version, Page: page, Title: title, Path: r.URL.Path,
		Principal: r.Principal, RequestID: r.ID, Now: r.Now, Data: data, Sample: s.opts.Sample}
	if r.Principal.Kind == core.KindUser && r.Principal.Pending == core.PendingNothing && r.Principal.Roles.Has(core.RoleViewer) {
		place := r.URL.Path
		if d, ok := data.(interface{ Place() string }); ok {
			place = d.Place()
		}
		view.Frame = s.frame(r, place)
	}
	view.Flash = readFlash(w, r)
	var b bytes.Buffer
	if err := t.Execute(&b, view); err != nil {
		return core.Internal(fmt.Errorf("page %s: %w", page, err))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := w.Write(b.Bytes())
	return ignoreWrite(err)
}

// Pages lists the page templates, for tests.
func (s *Server) Pages() []string {
	var out []string
	for name := range s.templates {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// ---------- the frame ----------

// Frame is what stands around the content of a page: the navigation and the
// state of the data.
type Frame struct {
	Nav []NavEntry
	// State is nil when it could not be read. A page without it is better
	// than no page.
	State *core.DataState
	Now   time.Time
	// Search is the text in the search box.
	Search string
	// Stop is set while everything is stopped. Every page says so.
	Stop *core.Stop
}

// NavEntry is an area of the console, or a page below it.
type NavEntry struct {
	Text, Href string
	// Current is set for the entry of the page itself, Open for the area that
	// it belongs to.
	Current, Open bool
	Sub           []NavEntry
	// Waiting is a number of things that wait for a person. Attend makes it
	// ochre.
	Waiting int
	Attend  bool
}

// navigation is the whole navigation. Which entries a person gets follows
// from the route table: an entry is there when its page may be opened.
var navigation = []NavEntry{
	{Text: "Overview", Href: "/"},
	{Text: "Fixes", Href: "/fixes"},
	{Text: "Findings", Sub: []NavEntry{{Text: "All findings", Href: "/findings"}, {Text: "Exceptions", Href: "/exceptions"}, {Text: "Closed", Href: "/findings/closed"}}},
	{Text: "Machines", Sub: []NavEntry{{Text: "All machines", Href: "/machines"}, {Text: "Access", Href: "/access"}, {Text: "Discovery", Href: "/discovery"}}},
	{Text: "Scans", Sub: []NavEntry{{Text: "All scans", Href: "/scans"}, {Text: "Schedules", Href: "/schedules"}}},
	{Text: "Reports", Sub: []NavEntry{{Text: "All reports", Href: "/reports"}, {Text: "Planned", Href: "/reports/plans"}, {Text: "Templates", Href: "/reports/templates"}}},
	{Text: "Detections", Sub: []NavEntry{{Text: "All detections", Href: "/detections"}, {Text: "Review", Href: "/review"}}},
	{Text: "Settings", Sub: []NavEntry{{Text: "Users", Href: "/settings/users"}, {Text: "API tokens", Href: "/settings/tokens"}, {Text: "SSH keys", Href: "/credentials"},
		{Text: "Detection content", Href: "/settings/content"}, {Text: "Due dates", Href: "/settings/due-dates"}, {Text: "Notifications", Href: "/settings/notifications"}, {Text: "Audit log", Href: "/settings/audit"}}},
}

// elsewhere are pages that belong to an entry with another address.
var elsewhere = map[string]string{
	"/host-keys":        "/access",
	"/stop":             "/scans",
	"/reports/brands":   "/reports/templates",
	"/settings/reports": "/settings/notifications",
}

// mayOpen reports whether a principal can open the page at a path.
func (s *Server) mayOpen(p core.Principal, path string) bool {
	if path == "/" {
		path = "/{$}"
	}
	for _, r := range s.routes {
		if r.Method == get && r.Pattern == path {
			return p.Roles.HasAny(r.Access.roles...)
		}
	}
	return false
}

// under reports whether a page stands below an entry of the navigation.
func under(path, entry string) bool {
	return path == entry || entry != "/" && strings.HasPrefix(path, entry+"/")
}

// frame builds the frame of a page. Its state must not break the page, and it
// must not hold it up for long.
func (s *Server) frame(r *Request, place string) *Frame {
	f := &Frame{Now: r.Now}
	if r.URL.Path == "/search" {
		f.Search = r.URL.Query().Get("q")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	state, err := s.opts.Services.Dashboard.State(ctx, r.Principal)
	switch {
	case err == nil:
		f.State = &state
	case !errors.Is(err, core.ErrNotImplemented) && r.Context().Err() == nil:
		s.log.Error("the state of the data could not be read", "request", r.ID, "error", err)
	}
	if f.Stop, err = s.opts.Services.Scans.Stopped(ctx, r.Principal); err != nil && !errors.Is(err, core.ErrNotImplemented) && r.Context().Err() == nil {
		s.log.Error("it could not be read whether everything is stopped", "request", r.ID, "error", err)
	}
	for path, entry := range elsewhere {
		if under(place, path) {
			place = entry
		}
	}
	// The longest address that fits is the entry of the page.
	best := ""
	for _, area := range navigation {
		for _, e := range append([]NavEntry{area}, area.Sub...) {
			if e.Href != "" && under(place, e.Href) && len(e.Href) > len(best) {
				best = e.Href
			}
		}
	}
	for _, area := range navigation {
		if len(area.Sub) == 0 {
			if s.mayOpen(r.Principal, area.Href) {
				area.Current = area.Href == best
				f.Nav = append(f.Nav, area)
			}
			continue
		}
		var sub []NavEntry
		for _, e := range area.Sub {
			switch {
			case !s.mayOpen(r.Principal, e.Href), e.Href == "/review" && (f.State == nil || !f.State.Review):
				continue
			case e.Href == "/access" && f.State != nil:
				e.Waiting, e.Attend = f.State.NotChecked+f.State.ReadLess, true
			case e.Href == "/review":
				e.Waiting = f.State.ReviewsWaiting
			}
			e.Current = e.Href == best
			area.Open = area.Open || e.Current
			sub = append(sub, e)
		}
		if len(sub) == 0 {
			continue
		}
		area.Href, area.Sub = sub[0].Href, nil
		switch {
		case area.Open && len(sub) == 1: // an area with one page needs no second row
			area.Open, area.Current = false, true
		case area.Open:
			area.Sub = sub
		}
		f.Nav = append(f.Nav, area)
	}
	return f
}
