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

// The templates (design A). frame/ is what stands around every page: with the
// navigation for somebody who is signed in, without it before that. It calls the
// template "content", which each file in areas/<area>/ defines. Files in parts/ define
// templates that all pages can call, one for each part of the design. All of them are
// parsed at start. The page of the parts shows each one in every state (parts_page.go).
//
// pages/ and partials/ are the pages that are not built in the design yet, with their
// own parts. They stand in the same frame, inside of <div class="old">. Whoever builds a
// page deletes its old file, and the last one deletes both directories.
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
	// Old is set for content that is not built in the design yet.
	Old bool
	// Flash says what the last action did. It is shown once.
	Flash *Flash
	// AskZone is set while nobody knows the time zone of the reader: see askZone.
	AskZone bool
	// Deployed: see Options.Deployed.
	Deployed bool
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

// RoleWord is the highest role of the person, as people call it.
func (v View) RoleWord() string {
	for _, r := range []core.Role{core.RoleAdmin, core.RoleOperator, core.RoleReviewer, core.RoleAuditor, core.RoleContributor, core.RoleViewer} {
		if slices.Contains(v.Principal.Roles, r) {
			return roleWords[r]
		}
	}
	return ""
}

var roleWords = map[core.Role]string{core.RoleAdmin: "Administrator", core.RoleOperator: "Operator", core.RoleReviewer: "Reviewer", core.RoleAuditor: "Auditor", core.RoleContributor: "Contributor", core.RoleViewer: "Viewer"}

// Who is the name of the person for the menu of the account.
func (v View) Who() string {
	return core.Visible(cmp.Or(v.Principal.DisplayName, v.Principal.Name), core.MaxDisplayName)
}

// Opens reports whether the page at an address is built and may be opened, for a
// link that must not lead to a refusal.
func (v View) Opens(address string) bool { return v.opens != nil && v.opens(address) }

// ErrorPage is the data of the page "error": what happened in a few words, what follows from
// it, and where to go on. Support is set when the log has more under the number of the request.
type ErrorPage struct {
	Status  int
	Head    string
	Lines   []string
	Actions []Button
	Support bool
}

// pageTemplate is a page with everything that it can call.
type pageTemplate struct {
	*template.Template
	old bool
}

// loadTemplates parses every page together with the frame and the parts. An old page gets
// the old parts, so that a name can mean one thing there and another one here.
func (s *Server) loadTemplates(files fs.FS) (map[string]pageTemplate, error) {
	out := map[string]pageTemplate{}
	for _, set := range []struct {
		parts, pages string
		old          bool
	}{{"templates/parts/*.html", "templates/areas/*/*.html", false}, {"templates/partials/*.html", "templates/pages/*/*.html", true}} {
		base := template.New("console.html").Funcs(s.functions()).Funcs(designFunctions()).Option("missingkey=error")
		if err := s.icons.define(base); err != nil {
			return nil, err
		}
		base, err := base.ParseFS(files, "templates/frame/*.html")
		if err != nil {
			return nil, err
		}
		pages, err := fs.Glob(files, set.pages)
		if err != nil {
			return nil, err
		}
		if len(pages) == 0 {
			continue
		}
		if base, err = base.ParseFS(files, set.parts); err != nil {
			return nil, err
		}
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
			if out[name].Template != nil {
				return nil, fmt.Errorf("%s: another area has a page of this name", file)
			}
			out[name] = pageTemplate{page, set.old}
		}
	}
	if out["error"].Template == nil {
		return nil, errors.New("the page \"error\" is missing")
	}
	return out, nil
}

// Render sends a page. page is the name of a file in templates/areas/<area>
// without its suffix. The page is made completely before the first byte is sent,
// so an error in a template becomes an error page and never half a page.
//
// A page of somebody who is signed in gets the navigation. Its area follows from its
// address. Data that has a method Place() string names another one, Alone() bool leaves the list
// of the settings away, and Gate() bool puts the page into the frame of before the sign-in.
func (s *Server) Render(w http.ResponseWriter, r *Request, status int, page, title string, data any) error {
	t := s.templates[page]
	if t.Template == nil {
		return core.Internal(fmt.Errorf("there is no page template %q", page))
	}
	view := View{Product: brand.Name, Version: brand.Version, Page: page, Title: title, Path: r.URL.Path, Here: "/",
		Principal: r.Principal, RequestID: r.ID, Now: r.Now, Data: data, Sample: s.opts.Sample, Deployed: s.opts.Deployed, Old: t.old,
		opens: func(address string) bool { return s.mayOpen(r.Principal, address) }}
	if r.Method == http.MethodGet {
		view.Here = r.URL.RequestURI()
	}
	gate, _ := data.(interface{ Gate() bool })
	if r.Principal.Kind == core.KindUser && r.Principal.Pending == core.PendingNothing && r.Principal.Roles.Has(core.RoleViewer) && (gate == nil || !gate.Gate()) {
		place := r.URL.Path
		if d, ok := data.(interface{ Place() string }); ok {
			place = d.Place()
		}
		alone, _ := data.(interface{ Alone() bool })
		view.Frame = s.frame(r, place, alone != nil && alone.Alone())
	}
	view.Look = s.look(r)
	view.Flash = readFlash(w, r)
	view.AskZone = !t.old && view.Flash == nil && askZone(r)
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, "console.html", view); err != nil {
		return core.Internal(fmt.Errorf("page %s: %w", page, err))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := w.Write(s.icons.fill(b.Bytes()))
	return ignoreWrite(err)
}

// renderBare sends a part of a page for the script, in a small document of its own with the
// icons that it uses.
func (s *Server) renderBare(w http.ResponseWriter, r *Request, page string, data any) error {
	t := s.templates[page]
	if t.Template == nil {
		return core.Internal(fmt.Errorf("there is no page template %q", page))
	}
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, "bare", data); err != nil {
		return core.Internal(fmt.Errorf("page %s: %w", page, err))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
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
