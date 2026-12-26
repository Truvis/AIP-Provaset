package web

import (
	"bytes"
	"cmp"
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
// template "content", which each file in pages/<area>/ defines. Files in
// partials/ define templates that all pages can call, one for each component of
// design/parts.html. All of them are parsed at start. design/BUILDING.md says
// which part is for what.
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
	// Look is how the page looks, for the attributes of <html>.
	Look Look
	// Here is the address of the page itself, "/" for the answer to a form.
	Here string
	// Frame is set for a page with the navigation, nil before the sign-in.
	Frame *Frame
	// Flash says what the last action did. It is shown once.
	Flash *Flash
	// Sample is the notice of a console that shows invented data. "" in a real
	// one.
	Sample string

	opens func(address string) bool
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

// Who is the name of the person for the menu of the account.
func (v View) Who() string {
	return core.Visible(cmp.Or(v.Principal.DisplayName, v.Principal.Name), core.MaxDisplayName)
}

// Opens reports whether the page at an address is built and may be opened, for a
// link that must not lead to a refusal.
func (v View) Opens(address string) bool { return v.opens != nil && v.opens(address) }

// ErrorPage is the data of the page "error".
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
	if err := s.icons.define(base); err != nil {
		return nil, err
	}
	shared := []string{"templates/base.html"}
	partials, err := fs.Glob(files, "templates/partials/*.html")
	if err != nil {
		return nil, err
	}
	if base, err = base.ParseFS(files, append(shared, partials...)...); err != nil {
		return nil, err
	}
	pages, err := fs.Glob(files, "templates/pages/*/*.html")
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
		name := strings.TrimSuffix(path.Base(file), ".html")
		if out[name] != nil {
			return nil, fmt.Errorf("%s: another area has a page of this name", file)
		}
		out[name] = page
	}
	if out["error"] == nil {
		return nil, errors.New("the page \"error\" is missing")
	}
	return out, nil
}

// Render sends a page. page is the name of a file in templates/pages/<area>
// without its suffix. The page is made completely before the first byte is sent,
// so an error in a template becomes an error page and never half a page.
//
// A page of somebody who is signed in gets the navigation. The entry of the
// page follows from its address. Data that has a method Place() string names
// another one, for example the page of a closed finding "/findings/closed".
//
// The script asks for the page of a finding with the header "X-Part: drawer",
// to show it beside a list. It gets the content without the frame.
func (s *Server) Render(w http.ResponseWriter, r *Request, status int, page, title string, data any) error {
	t := s.templates[page]
	if t == nil {
		return core.Internal(fmt.Errorf("there is no page template %q", page))
	}
	view := View{Product: brand.Name, Version: brand.Version, Page: page, Title: title, Path: r.URL.Path, Here: "/",
		Principal: r.Principal, RequestID: r.ID, Now: r.Now, Data: data, Sample: s.opts.Sample,
		opens: func(address string) bool { return s.mayOpen(r.Principal, address) }}
	if r.Method == http.MethodGet {
		view.Here = r.URL.RequestURI()
	}
	frame := "base.html"
	switch signedIn := r.Principal.Kind == core.KindUser && r.Principal.Pending == core.PendingNothing && r.Principal.Roles.Has(core.RoleViewer); {
	case signedIn && r.Header.Get("X-Part") == "drawer":
		frame = "part"
	case signedIn:
		place := r.URL.Path
		if d, ok := data.(interface{ Place() string }); ok {
			place = d.Place()
		}
		view.Frame = s.frame(r, place)
		fallthrough
	default:
		view.Look = s.look(r)
		view.Flash = readFlash(w, r)
	}
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, frame, view); err != nil {
		return core.Internal(fmt.Errorf("page %s: %w", page, err))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := w.Write(s.icons.fill(b.Bytes()))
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
