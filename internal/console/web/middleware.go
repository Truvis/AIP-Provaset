package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
)

// response remembers what was sent, for the log and for error handling.
type response struct {
	http.ResponseWriter
	status    int
	principal core.Principal
}

func (w *response) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *response) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the connection.
func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// note keeps the principal for the log line.
func note(w http.ResponseWriter, p core.Principal) {
	if r, ok := w.(*response); ok {
		r.principal = p
	}
}

func started(w http.ResponseWriter) bool {
	r, ok := w.(*response)
	return ok && r.status != 0
}

// observe gives the request an id, logs it and turns a panic into an error
// page. The log has the path and not the query, which can hold a search text,
// and never a header.
func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(hw http.ResponseWriter, hr *http.Request) {
		begin := s.now()
		w := &response{ResponseWriter: hw}
		req := &Request{ID: core.NewID(), Now: readerNow(begin, hr), Client: core.Client{UserAgent: core.Visible(hr.UserAgent(), 200), Browser: browserOf(hr)},
			// Until the router has found the route, the path stands in for it.
			route: Route{Method: hr.Method, Pattern: hr.URL.Path}}
		r := hr.WithContext(context.WithValue(hr.Context(), contextKey{}, req))
		req.Request = r
		w.Header().Set("X-Request-Id", req.ID)
		defer func() {
			p := recover()
			if p != nil && p != http.ErrAbortHandler {
				s.log.Error("panic in a request", "request", req.ID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
				if !started(w) {
					s.fail(w, request(r), core.Internal(fmt.Errorf("panic: %v", p)))
					p = nil
				}
			}
			level := slog.LevelInfo
			if hr.URL.Path == "/healthz" && w.status == http.StatusOK {
				level = slog.LevelDebug
			}
			s.log.Log(context.WithoutCancel(r.Context()), level, "request", "request", req.ID, "method", hr.Method, "path", hr.URL.Path, "status", w.status,
				"took", s.now().Sub(begin).Round(time.Microsecond), "client", req.Client.Address, "user", w.principal.Name)
			if p != nil {
				panic(http.ErrAbortHandler) // the answer is cut off, and the client must notice
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// contentSecurityPolicy is the one of CONSOLE.md section 5. Scripts, styles
// and fonts come from the console only, and nothing is inline.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// secure sets the security headers. A handler can replace Cache-Control for
// static files and must leave the others alone.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if s.opts.HSTS {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// peer finds the address of the client. Behind a proxy it refuses everybody
// else, because the connection to the console is not encrypted then, and it
// reads the forwarded address.
func (s *Server) peer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// observe owns this value, so the log line sees the address too.
		req := r.Context().Value(contextKey{}).(*Request)
		addr, ok := parseAddr(r.RemoteAddr)
		if ok {
			req.Client.Address = addr.String()
		}
		if s.opts.BehindProxy && !isHealthCheck(r) {
			if !ok || !s.trusted(addr) {
				s.failStatus(w, request(r), http.StatusForbidden, &core.Error{Code: core.CodeForbidden,
					Message: "This console answers its proxy only. Open it at its public address."})
				return
			}
			if client, ok := s.forwardedFor(r); ok {
				req.Client.Address = client.String()
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) trusted(addr netip.Addr) bool {
	return slices.ContainsFunc(s.opts.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// forwardedFor reads X-Forwarded-For from the right: each proxy appends the
// address it saw, so the first address from the right that is not one of the
// trusted proxies is the client. What stands left of it was sent by the
// client and proves nothing.
func (s *Server) forwardedFor(r *http.Request) (netip.Addr, bool) {
	list := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, part := range slices.Backward(list) {
		addr, ok := parseAddr(strings.TrimSpace(part))
		if !ok {
			return netip.Addr{}, false
		}
		if !s.trusted(addr) {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

// parseAddr reads "address", "address:port" or "[address]:port".
func parseAddr(s string) (netip.Addr, bool) {
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	addr, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return addr.Unmap().WithZone(""), err == nil
}

// isHealthCheck: the health check of a container comes from inside, asks for
// "localhost", and gets one word.
func isHealthCheck(r *http.Request) bool {
	return r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead)
}

// host refuses a Host header that is not ours. Without this check another
// name that points to the console (DNS rebinding) would count as the same
// site.
func (s *Server) host(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if s.opts.BehindProxy {
			// Only a trusted proxy gets here: see peer.
			if f := r.Header.Get("X-Forwarded-Host"); f != "" {
				host = f
			}
		}
		if !isHealthCheck(r) && !s.hosts[s.canonicalHost(host, false)] {
			s.failStatus(w, request(r), http.StatusMisdirectedRequest, &core.Error{Code: core.CodeInvalid,
				Message: "This console is not set up for the name in the request. Open it at its public address, or add the name to server.aliases in its configuration."})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// canonicalHost lower-cases a Host value and makes the port explicit. For a
// configured name without a port the port of the public URL counts, for a
// request the default port of the scheme.
func (s *Server) canonicalHost(host string, configured bool) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = strings.Trim(host, "[]"), ""
	}
	if port == "" && configured {
		port = s.opts.PublicURL.Port()
	}
	if port == "" {
		port = "443"
		if s.opts.PublicURL.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(strings.TrimSuffix(name, "."), port)
}

// crossOrigin refuses state changes that another site has started. The
// SameSite cookie is the second line.
func (s *Server) crossOrigin(next http.Handler) (http.Handler, error) {
	c := http.NewCrossOriginProtection()
	// Behind a proxy that changes the Host header, a browser that sends
	// Origin only would look foreign. Our own origin is never foreign.
	if err := c.AddTrustedOrigin(s.opts.PublicURL.Scheme + "://" + s.opts.PublicURL.Host); err != nil {
		return nil, fmt.Errorf("public URL: %w", err)
	}
	c.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, request(r), &core.Error{Code: core.CodeForbidden, Message: "Another website has sent this request. Nothing was changed."})
	}))
	return c.Handler(next), nil
}

// SessionCookie is the name of the session cookie. The prefix makes browsers
// refuse it unless it is Secure, has Path=/ and names no domain.
const SessionCookie = "__Host-session"

// SetSession gives the browser the cookie of a session.
func SetSession(w http.ResponseWriter, in core.SignIn) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: in.Value, Path: "/", Expires: in.ExpiresAt,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	setBrowser(w, in)
}

// BrowserCookie marks a browser in which somebody has signed in: core.SignIn.Browser.
// It opens nothing, and signing out leaves it there.
const BrowserCookie = "__Host-browser"

// setBrowser gives the browser that mark.
func setBrowser(w http.ResponseWriter, in core.SignIn) {
	if in.Browser != "" {
		http.SetCookie(w, &http.Cookie{
			Name: BrowserCookie, Value: in.Browser, Path: "/", MaxAge: int(core.BrowserLife / time.Second),
			Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		})
	}
}

// maxBrowserCookie bounds what is read of it.
const maxBrowserCookie = 400

func browserOf(r *http.Request) string {
	if c, err := r.Cookie(BrowserCookie); err == nil && len(c.Value) <= maxBrowserCookie {
		return c.Value
	}
	return ""
}

// ClearSession removes the cookie.
func ClearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

// admit decides whether the request may reach its handler. On success
// r.Principal is set, except for routes that need no session.
func (s *Server) admit(r *Request) error {
	access := r.route.Access
	if access.kind == accessAlways {
		return nil
	}
	needed, err := s.opts.Services.Setup.Needed(r.Context())
	switch {
	case err != nil:
		return err
	case needed != (access.kind == accessSetup):
		if needed {
			return &core.Error{Code: core.CodeSetupRequired, Message: "This console has no user yet. Finish the setup first."}
		}
		return core.NotFoundf("The setup of this console is finished.")
	case access.kind == accessSetup, access.kind == accessPublic:
		return nil
	}
	if r.Principal, err = s.authenticate(r); err != nil {
		return err
	}
	if err := s.authorize(r); err != nil {
		if errors.Is(err, core.ErrForbidden) {
			s.denied(r)
		}
		return err
	}
	if r.route.Proof {
		return r.Principal.RequireProof(r.Now)
	}
	return nil
}

// recognise finds out who asks for an address that does not exist, so that the
// page about it has the navigation. It decides nothing and does not keep a
// session alive.
func (s *Server) recognise(r *Request) {
	cookie, err := r.Cookie(SessionCookie)
	if err != nil || cookie.Value == "" || strings.HasPrefix(r.URL.Path, "/api/") {
		return
	}
	p, err := s.opts.Services.Auth.Session(r.Context(), cookie.Value, r.Client, false)
	if p, err = check(p, core.KindUser, err); err == nil {
		r.Principal = p
	}
}

// authenticate finds out who asks. A request with an Authorization header is
// judged by that header alone, and only the API knows tokens.
func (s *Server) authenticate(r *Request) (core.Principal, error) {
	auth := s.opts.Services.Auth
	signIn := &core.Error{Code: core.CodeUnauthenticated, Message: "Sign in first."}
	if values := r.Header.Values("Authorization"); len(values) > 0 {
		scheme, token, _ := strings.Cut(values[0], " ")
		if len(values) != 1 || !r.route.API() || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
			return core.Principal{}, &core.Error{Code: core.CodeUnauthenticated, Message: "Send an API token as \"Authorization: Bearer <token>\", and only to /api/."}
		}
		p, err := auth.Token(r.Context(), strings.TrimSpace(token), r.Client)
		return check(p, core.KindToken, err)
	}
	cookie, err := r.Cookie(SessionCookie)
	if err != nil || cookie.Value == "" {
		return core.Principal{}, signIn
	}
	p, err := auth.Session(r.Context(), cookie.Value, r.Client, !r.route.Live && !r.route.Urgent && !live(r))
	return check(p, core.KindUser, err)
}

// check makes sure that a service that returns no error has returned the
// right kind of principal.
func check(p core.Principal, kind core.PrincipalKind, err error) (core.Principal, error) {
	if err != nil {
		return core.Principal{}, err
	}
	if p.Kind != kind || p.UserID == "" {
		return core.Principal{}, core.Internal(fmt.Errorf("the authentication returned a principal of kind %q", p.Kind))
	}
	return p, nil
}

// authorize compares the principal with the access of the route.
func (s *Server) authorize(r *Request) error {
	switch r.route.Access.kind {
	case accessAnySession:
		return nil
	case accessCodePending:
		if r.Principal.Pending != core.PendingCode {
			return core.Conflictf("You are signed in already.")
		}
		return nil
	case accessSignedIn:
		if r.Principal.Pending == core.PendingCode {
			return r.Principal.Require() // says that the code is outstanding
		}
		return nil
	case accessRoles:
		return r.Principal.Require(r.route.Access.roles...)
	}
	return core.Internal(errors.New("a route without a declared access was served"))
}

// denied records a request of a known user or token that lacked the role.
// Requests without a valid session are not recorded one by one: anybody can
// make them, and a full disk would be the result.
func (s *Server) denied(r *Request) {
	e := r.Principal.Entry(r.Now, core.ActionDenied, core.Object{Kind: "route", ID: r.route.name()})
	e.Address, e.Outcome = r.Client.Address, core.OutcomeDenied
	key := string(e.By.Kind) + " " + e.By.ID + " " + e.Object.ID
	if !s.refusals.first(key, func(more int) {
		e.At, e.Details = s.now(), map[string]string{"more": strconv.Itoa(more)}
		s.recordDenied(context.Background(), e)
	}) {
		return
	}
	s.recordDenied(context.WithoutCancel(r.Context()), e)
}

func (s *Server) recordDenied(ctx context.Context, e core.AuditEntry) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := s.opts.Services.Audit.Record(ctx, e); err != nil {
		s.log.Error("a denied request could not be recorded", "route", e.Object.ID, "error", err)
	}
}

// refusedEvery is how often the same request of the same person is written down. What comes
// in between is counted, and the number follows in one entry.
const refusedEvery = 5 * time.Minute

// refusedRequests keeps somebody from burying what really happened below thousands of lines.
type refusedRequests struct {
	every time.Duration // 0 is refusedEvery
	mu    sync.Mutex
	more  map[string]int
}

// first reports whether nothing like this was refused a moment ago. more gets the number of
// those that follow, when there were any.
func (x *refusedRequests) first(key string, more func(int)) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if _, again := x.more[key]; again {
		x.more[key]++
		return false
	}
	if x.more == nil {
		x.more = map[string]int{}
	}
	x.more[key] = 0
	time.AfterFunc(cmp.Or(x.every, refusedEvery), func() {
		x.mu.Lock()
		n := x.more[key]
		delete(x.more, key)
		x.mu.Unlock()
		if n > 0 {
			more(n)
		}
	})
	return true
}
