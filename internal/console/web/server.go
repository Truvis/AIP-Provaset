// Package web is the browser side of the console: the route table, the
// checks in front of every route, the pages and the JSON API. It calls the
// services of internal/console/core and holds no data and no rule of its own.
//
// Every request passes the same steps, in this order (see Server.Handler):
//
//  1. observe      an id for the request, the log line, panics
//  2. secure       the security headers, on every answer
//  3. peer         the client address; behind a proxy, only the proxy may call
//  4. host         the Host header must name this console
//  5. crossOrigin  no state change that another site has started
//  6. the router   finds the route in the table
//  7. admit        setup, session or token, role, proof of identity
//  8. the body limit of the route, then its handler
//
// What a page does wrong cannot weaken steps 1 to 7: a handler never sees a
// request that they refuse.
package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Options configures New.
type Options struct {
	Services core.Services
	// PublicURL is the address of the console in a browser, without a path.
	PublicURL *url.URL
	// Aliases are further Host values, "name" or "name:port". Without a port
	// the one of PublicURL counts.
	Aliases []string
	// BehindProxy is set when a reverse proxy ends TLS. Only TrustedProxies
	// may then connect, and forwarded headers are read from them only.
	BehindProxy    bool
	TrustedProxies []netip.Prefix
	// HSTS tells browsers to use HTTPS only. It is for a certificate that
	// browsers accept: with a self-signed one it would lock users out.
	HSTS bool
	// Sample is what every page says of a console that shows invented data. A
	// real console never sets it.
	Sample string
	// IdleLimit, SessionLimit, ReportDays and AuditDays are what the
	// configuration says, for the sentences of the pages. 0 leaves a sentence
	// out.
	IdleLimit, SessionLimit time.Duration
	ReportDays, AuditDays   int
	// ScanReportDays is how long the report of a scan stays, and the history of
	// a machine that was removed.
	ScanReportDays int
	// RequireTOTP: admins and operators need one-time codes.
	RequireTOTP bool
	// NotificationsOff is set when the configuration names no network for
	// messages. Nothing is sent then, and the page about them says so.
	NotificationsOff bool
	// Deployed: the console runs from compose.yaml, so a page that tells how to
	// change something names a variable and no script.
	Deployed bool
	// PageLimit is how long the service calls of a page may take. 0 means 10
	// seconds.
	PageLimit time.Duration
	// PreviewLimit is how long the form for a report waits for its numbers. 0
	// means 2 seconds.
	PreviewLimit time.Duration
	// Health is asked by /healthz.
	Health func(ctx context.Context) error
	// Log gets one line per request. Nil discards them.
	Log *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	// override replaces the route table in tests of this package.
	override func([]Route) []Route
}

// Server serves the console. It is an http.Handler through Handler.
type Server struct {
	opts      Options
	log       *slog.Logger
	now       func() time.Time
	hosts     map[string]bool
	templates map[string]pageTemplate
	static    map[string]staticFile
	icons     icons
	routes    []Route
	mux       *http.ServeMux
	handler   http.Handler
	// started is when the console began, for the page about it.
	started time.Time
	// refusals are the requests that were refused a moment ago.
	refusals refusedRequests
}

// New checks the route table, parses the templates and builds the router. Any
// mistake in them is an error here, so the console does not start with it.
func New(opts Options) (*Server, error) {
	if opts.PublicURL == nil || opts.PublicURL.Host == "" {
		return nil, errors.New("web: the public URL is missing")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.PageLimit == 0 {
		opts.PageLimit = 10 * time.Second
	}
	if opts.PreviewLimit == 0 {
		opts.PreviewLimit = 2 * time.Second
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Health == nil {
		opts.Health = func(context.Context) error { return nil }
	}
	s := &Server{opts: opts, log: opts.Log, now: opts.Now, started: opts.Now(), hosts: map[string]bool{}, mux: http.NewServeMux()}
	for _, h := range append([]string{opts.PublicURL.Host}, opts.Aliases...) {
		s.hosts[s.canonicalHost(h, true)] = true
	}
	var err error
	if s.static, err = loadStatic(staticFiles); err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	if s.icons, err = loadIcons(staticFiles); err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	if s.templates, err = s.loadTemplates(templateFiles); err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	s.routes = s.Routes()
	if opts.override != nil {
		s.routes = opts.override(s.routes)
	}
	if err := checkRoutes(s.routes); err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	for _, r := range s.routes {
		if err := s.register(r); err != nil {
			return nil, fmt.Errorf("web: %w", err)
		}
	}
	protect, err := s.crossOrigin(http.HandlerFunc(s.route))
	if err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	s.handler = s.observe(s.secure(s.peer(s.host(protect))))
	return s, nil
}

// register adds one route. ServeMux panics when two patterns overlap without
// one being more specific, which is a mistake in the table like any other.
func (s *Server) register(r Route) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("route %s: %v", r.name(), p)
		}
	}()
	s.mux.Handle(r.Method+" "+r.Pattern, s.serve(r))
	return nil
}

// Handler returns the console as an HTTP handler, with every check in place.
func (s *Server) Handler() http.Handler { return s.handler }

// NotBuilt lists the routes without a handler. The console logs them at
// start.
func (s *Server) NotBuilt() []string {
	var out []string
	for _, r := range s.routes {
		if r.Handler == nil {
			out = append(out, r.name())
		}
	}
	slices.Sort(out)
	return out
}

// Request is a request that was admitted, with what the checks learned.
type Request struct {
	*http.Request
	// ID names the request in the log and on error pages.
	ID string
	// Principal is who asks. It is the zero value on routes without a
	// session.
	Principal core.Principal
	// Client is the address and the browser on the other end.
	Client core.Client
	// Now is the time of the request.
	Now   time.Time
	route Route
}

// Page reads the paging parameters cursor and limit.
func (r *Request) Page() core.Page {
	q := r.URL.Query()
	p := core.Page{Cursor: q.Get("cursor")}
	fmt.Sscan(q.Get("limit"), &p.Limit) // anything that is no number means the default
	return p
}

// PathID returns the path value "id" when it has the form of an id. Any other
// text is reported as not found, without asking the store.
func (r *Request) PathID() (string, error) {
	id := r.PathValue("id")
	if !core.ValidID(id) {
		return "", core.NotFoundf("This does not exist, or no longer.")
	}
	return id, nil
}

// PathFix returns the group of fixes that the path value "key" names.
func (r *Request) PathFix() (core.Fix, error) { return core.ParseFixKey(r.PathValue("key")) }

// PathFormat returns the path value "format" of a report.
func (r *Request) PathFormat() (core.ReportFormat, error) {
	f := core.ReportFormat(r.PathValue("format"))
	if !slices.Contains(core.AllReportFormats(), f) {
		return "", core.NotFoundf("A report has no format of this name.")
	}
	return f, nil
}

type contextKey struct{}

// request returns the Request that observe has put into the context.
func request(r *http.Request) *Request {
	out := *r.Context().Value(contextKey{}).(*Request)
	out.Request = r
	return &out
}

// route sends the request to its route. When there is none it tells an
// unknown address from a wrong method.
func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	if _, pattern := s.mux.Handler(r); pattern != "" {
		s.mux.ServeHTTP(w, r)
		return
	}
	req := request(r)
	var allowed []string
	for _, method := range []string{get, post, patch, remove} {
		probe := *r
		probe.Method = method
		if _, pattern := s.mux.Handler(&probe); pattern != "" {
			allowed = append(allowed, method)
			if method == get {
				allowed = append(allowed, http.MethodHead)
			}
		}
	}
	if len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		s.fail(w, req, &core.Error{Code: core.CodeMethod, Message: "This address does not accept the method of the request."})
		return
	}
	s.recognise(req)
	s.fail(w, req, core.NotFoundf("There is no page at this address."))
}

// serve is steps 7 and 8 for one route.
func (s *Server) serve(route Route) http.Handler {
	limit := route.MaxBody
	if limit == 0 {
		limit = DefaultMaxBody
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := request(r)
		req.route = route
		if err := s.admit(req); err != nil {
			s.fail(w, req, err)
			return
		}
		note(w, req.Principal)
		if route.Handler == nil {
			s.fail(w, req, core.NotImplemented("This page"))
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, limit)
		in := req
		if route.limited() {
			ctx, cancel := context.WithTimeout(r.Context(), s.opts.PageLimit)
			defer cancel()
			limited := *req
			limited.Request = req.WithContext(ctx)
			in = &limited
		}
		if err := route.Handler(w, in); err != nil {
			s.fail(w, req, err)
		}
	})
}
