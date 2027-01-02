package demo

import (
	"cmp"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
)

// Notice is what every page of a console with sample data says.
const Notice = "Sample data. These machines, people and findings are invented, and nothing here is scanned."

const (
	worldCookie   = "provaset-sample"
	sessionCookie = "__Host-session" // web.SessionCookie, which this package cannot import
	maxWorlds     = 64
)

// Server stands in front of the web server of the console. It gives every
// visitor an estate and answers the addresses below /demo:
//
//	/demo                              a page to choose an estate and a person
//	/demo/open?size=41&as=j.hale       a new estate, signed in as somebody. as= nobody
//	    &stale=1 &allread=1            old detection content, every machine checked
//	    &stopped=1                     somebody has stopped everything
//	    &pace=200ms &next=/findings    time of a check, page to go to
//	    &broken=slow, &broken=fail     the list of findings gives an error page
//	/demo/as?user=m.okafor&next=/      another person in the same estate
//	/demo/end                          every session ends, as after a long break
//	/demo/old-proof                    the last proof of identity is too old
//	/demo/edit-file?id=CVE-2024-6387   a file of the review workspace changes
type Server struct {
	console http.Handler
	mu      sync.Mutex
	worlds  map[string]*World
	order   []string // the oldest first
	// Unread is that of Options, for every estate. The services are made with the same.
	Unread bool
}

// NewServer wraps the console, which must have been made with Services.
func NewServer(console http.Handler) *Server {
	return &Server{console: console, worlds: map[string]*World{}}
}

func (s *Server) world(r *http.Request) *World {
	c, err := r.Cookie(worldCookie)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.worlds[c.Value]
}

func (s *Server) keep(w http.ResponseWriter, world *World) {
	id := core.NewID()
	s.mu.Lock()
	s.worlds[id] = world
	if s.order = append(s.order, id); len(s.order) > maxWorlds {
		delete(s.worlds, s.order[0])
		s.order = s.order[1:]
	}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: worldCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, "/demo")
	if !ok || path != "" && path[0] != '/' {
		if world := s.world(r); world != nil {
			r = r.WithContext(With(r.Context(), world))
		}
		s.console.ServeHTTP(w, r)
		return
	}
	q := r.URL.Query()
	next := cmp.Or(q.Get("next"), "/")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, `\`) {
		next = "/"
	}
	world := s.world(r)
	name := ""
	switch path {
	case "/open":
		opts := Options{Size: Size(cmp.Or(q.Get("size"), string(Usual))), Stale: q.Get("stale") != "", AllRead: q.Get("allread") != "", Hostile: q.Get("hostile") != "", Broken: q.Get("broken"), Many: q.Get("many") != "", Stopped: q.Get("stopped") != "", Gaps: q.Get("gaps") != "", Unread: s.Unread}
		if !slices.Contains(Sizes(), opts.Size) {
			http.Error(w, "There is no estate of this size.", http.StatusBadRequest)
			return
		}
		if p := q.Get("pace"); p != "" {
			d, err := time.ParseDuration(p)
			if err != nil || d <= 0 || d > time.Hour {
				http.Error(w, "The pace is a time such as 200ms.", http.StatusBadRequest)
				return
			}
			opts.Pace = d
		}
		world = New(opts)
		s.keep(w, world)
		if name = q.Get("as"); name == "" || opts.Size == Unclaimed {
			signOut(w)
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
	case "/as":
		name = q.Get("user")
	case "/edit-file": // somebody saves a file of the review workspace
		if world != nil {
			world.EditReviewFile(q.Get("id"))
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	case "/end", "/old-proof":
		if world != nil && path == "/end" {
			world.EndSessions()
		} else if world != nil {
			world.AgeProof()
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	case "", "/":
		s.choose(w, world)
		return
	}
	if world == nil {
		http.Redirect(w, r, "/demo", http.StatusSeeOther)
		return
	}
	value, err := world.SignIn(name)
	if err != nil {
		http.Error(w, "The sample has no such person.", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func signOut(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (s *Server) choose(w http.ResponseWriter, world *World) {
	type choice struct{ Size, Text string }
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Cache-Control", "no-store")
	chooser.Execute(w, map[string]any{
		"Notice": Notice, "Here": world != nil && len(world.users) > 0, "Password": Password, "Code": Code, "Token": SetupToken,
		"Sizes":  []choice{{"41", "41 machines, the usual one"}, {"500", "500 machines with version data"}, {"3", "3 machines on the first day"}, {"1", "one server with 1,178 open CVEs"}, {"1w", "one server on which nothing can be fixed"}, {"none", "no machine yet"}},
		"People": []choice{{"j.hale", "operator"}, {"m.okafor", "admin"}, {"r.lindqvist", "reviewer"}, {"l.costa", "viewer"}, {"t.nakamura", "contributor"}, {"audit-2026", "auditor"}},
	})
}

var chooser = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Sample data</title><link rel="stylesheet" href="/static/console.css"></head>
<body><main class="page" id="main">
<header class="head"><div><h1>Choose an estate</h1><p class="sub">{{.Notice}} Every choice makes a new estate that only you see. It is gone when this program ends.</p></div></header>
<section class="card"><table class="st"><thead><tr><th scope="col">Estate</th><th scope="col">Open it as</th></tr></thead><tbody>
{{range $s := .Sizes}}<tr><th scope="row" class="n"><b>{{.Text}}</b></th><td data-l="As"><div class="names">{{range $.People}}<a href="/demo/open?size={{$s.Size}}&amp;as={{.Size}}">{{.Text}}</a>{{end}}</div></td></tr>{{end}}
<tr><th scope="row" class="n"><b>41 machines, old detection content</b></th><td data-l="As"><a href="/demo/open?size=41&amp;stale=1&amp;as=j.hale">operator</a></td></tr>
<tr><th scope="row" class="n"><b>41 machines, all of them checked</b></th><td data-l="As"><a href="/demo/open?size=41&amp;allread=1&amp;as=j.hale">operator</a></td></tr>
<tr><th scope="row" class="n"><b>41 machines, everything is stopped</b></th><td data-l="As"><a href="/demo/open?size=41&amp;stopped=1&amp;as=j.hale">operator</a></td></tr>
<tr><th scope="row" class="n"><b>The first start</b></th><td data-l="As"><a href="/demo/open?size=setup&amp;next=/setup">nobody</a></td></tr>
<tr><th scope="row" class="n"><b>41 machines, signed out</b></th><td data-l="As"><a href="/demo/open?size=41&amp;next=/login">nobody</a></td></tr>
</tbody></table></section>
{{if .Here}}<h2 class="sec">In the estate that is open</h2><div class="names">{{range .People}}<a href="/demo/as?user={{.Size}}">Go on as {{.Text}}</a>{{end}}<a href="/demo/end">End every session</a><a href="/demo/old-proof">Make the last proof of identity too old</a></div>{{end}}
<p class="gap3">Password of everybody: <code>{{.Password}}</code>. One-time code: <code>{{.Code}}</code>. Setup token: <code>{{.Token}}</code>.</p>
</main></body></html>
`))
