package web

import (
	"bytes"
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

// The templates. base.html is the frame of every page and calls the template
// "content", which each file in pages/ defines. Files in partials/ define
// templates that all pages can call. All of them are parsed at start.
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
	// Path is the path of the request, for the navigation.
	Path string
	// Principal is who is signed in. Kind is "" when nobody is.
	Principal core.Principal
	RequestID string
	Now       time.Time
	Data      any
}

// Can reports whether the user has a role, for parts of a page that others
// must not be offered. The check that counts is in the router and in the
// service.
func (v View) Can(role core.Role) bool {
	return v.Principal.Pending == core.PendingNothing && v.Principal.Roles.Has(role)
}

// ErrorPage is the data of pages/error.html.
type ErrorPage struct {
	Status  int
	Code    core.Code
	Message string
}

// functions are the helpers of all templates. Escaping is the job of
// html/template. None of these returns a type that switches it off.
func (s *Server) functions() template.FuncMap {
	return template.FuncMap{
		// asset is the address of a static file with its digest.
		"asset": s.asset,
		// visible shows text from a target or from content: {{visible .Banner 200}}.
		"visible": func(text any, max int) string { return core.Visible(fmt.Sprint(text), max) },
		// link is the URL when it may become a link, else "":
		// {{with link .URL}}<a href="{{.}}" rel="noreferrer">{{end}}.
		"link": func(url string) string { link, _ := core.SafeLink(url); return link },
		// datetime and machinetime are for people and for <time datetime>.
		"datetime":    func(t time.Time) string { return formatTime(t, "2006-01-02 15:04 UTC") },
		"machinetime": func(t time.Time) string { return formatTime(t, time.RFC3339) },
		"verdict":     core.VerdictLabel,
		"status":      core.StatusLabel,
		"resolution":  core.ResolutionLabel,
		"cause":       core.CauseLabel,
		"work":        core.WorkLabel,
		"fixkind":     core.FixKindLabel,
		"exception":   core.ExceptionKindLabel,
		"endreason":   core.EndReasonLabel,
		"access":      core.AccessLabel,
		"errorkind":   core.ErrorKindLabel,
	}
}

func formatTime(t time.Time, layout string) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(layout)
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
func (s *Server) Render(w http.ResponseWriter, r *Request, status int, page, title string, data any) error {
	t := s.templates[page]
	if t == nil {
		return core.Internal(fmt.Errorf("there is no page template %q", page))
	}
	var b bytes.Buffer
	if err := t.Execute(&b, View{
		Product: brand.Name, Version: brand.Version, Page: page, Title: title, Path: r.URL.Path,
		Principal: r.Principal, RequestID: r.ID, Now: r.Now, Data: data,
	}); err != nil {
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
