package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"provaset/internal/model"
)

// parseBase checks a probe target: "http://host[:port]" or
// "https://host[:port]", optionally with a trailing slash. Credentials, a
// path, a query and a fragment are refused, so the only thing a target can
// add to a request is where it goes.
func parseBase(raw string) (*url.URL, error) {
	bad := func(why string) (*url.URL, error) {
		return nil, fmt.Errorf("%w: %s (want http://host[:port] or https://host[:port])", ErrTarget, why)
	}
	if raw == "" {
		return bad("empty target")
	}
	if len(raw) > 2048 || strings.ContainsAny(raw, " \t\r\n") {
		return bad("target is too long or contains white space")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return bad("target is not a URL")
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return bad("scheme is not http or https")
	case u.User != nil:
		return bad("target carries credentials")
	case u.Hostname() == "":
		return bad("target has no host")
	case u.Opaque != "":
		return bad("target is not hierarchical")
	case u.Path != "" && u.Path != "/":
		return bad("target has a path")
	case u.RawQuery != "" || u.ForceQuery:
		return bad("target has a query")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return bad("target has a fragment")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// CheckTarget checks the form of a probe target without sending anything:
// "http://host[:port]" or "https://host[:port]". The error wraps ErrTarget
// and does not repeat the target, which may carry credentials by mistake.
func CheckTarget(baseURL string) error {
	_, err := parseBase(baseURL)
	return err
}

// origin returns scheme, lower-case host and effective port of a URL. Two
// URLs are on the same target only when their origins are equal.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// requestURL builds the URL of one probe. The path is sent exactly as the
// content wrote it. A path that would change the host or would be rewritten
// on the way is refused.
func requestURL(base *url.URL, path string) (*url.URL, error) {
	u, err := url.Parse(base.Scheme + "://" + base.Host + path)
	if err != nil {
		return nil, fmt.Errorf("%w: path cannot be used in a URL", ErrUnsafe)
	}
	if u.Host != base.Host || u.Scheme != base.Scheme || u.User != nil || u.Fragment != "" || u.RequestURI() != path {
		return nil, fmt.Errorf("%w: path does not survive URL parsing unchanged", ErrUnsafe)
	}
	return u, nil
}

// trace records what the redirect rule did during one probe.
type trace struct {
	followed int
	stopped  string // why a redirect was not followed, empty when none was refused
}

type traceKey struct{}

// redirectRule is the CheckRedirect of every client this package uses.
//
// A redirect is followed only when it stays on the origin of the first
// request (same scheme, host and port), the method is still one of the safe
// three and fewer than MaxRedirects redirects were followed. Otherwise the
// redirect response itself is returned to the caller: it came from the
// target, so it is a valid fingerprint, and nothing is sent anywhere else.
func redirectRule(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		tr, _ := req.Context().Value(traceKey{}).(*trace)
		stop := func(why string) error {
			if tr != nil {
				tr.stopped = why
			}
			return http.ErrUseLastResponse
		}
		if len(via) == 0 {
			return stop("redirect without a first request")
		}
		switch {
		case len(via) > MaxRedirects:
			return stop(fmt.Sprintf("more than %d redirects: the last one was not followed", MaxRedirects))
		case origin(req.URL) != origin(via[0].URL):
			return stop(fmt.Sprintf("redirect to %s was not followed: it leaves the target", printable(origin(req.URL), 100)))
		case !safeMethod(req.Method):
			return stop("redirect would change the request method: not followed")
		}
		if next != nil {
			if err := next(req, via); err != nil {
				return err
			}
		}
		if tr != nil {
			tr.followed++
		}
		return nil
	}
}

// runner holds what the probes of one Run call share.
type runner struct {
	base      *url.URL
	client    *http.Client
	owned     *http.Transport // the built-in transport, nil for a caller's client
	timeout   time.Duration
	userAgent string
	compare   model.CompareFunc
	insecure  bool
	log       *model.Tracer
}

func newRunner(base *url.URL, opts Options) (*runner, error) {
	r := &runner{
		base:      base,
		timeout:   opts.Timeout,
		userAgent: opts.UserAgent,
		compare:   opts.Compare,
		insecure:  opts.InsecureTLS,
		log:       opts.Trace,
	}
	if r.timeout <= 0 {
		r.timeout = DefaultTimeout
	}
	if r.userAgent == "" {
		r.userAgent = "provaset/" + model.EngineVersion
	}
	if len(r.userAgent) > 200 || !plainASCII(r.userAgent) {
		return nil, fmt.Errorf("%w: the user agent must be printable ASCII of at most 200 characters", ErrOptions)
	}

	if opts.HTTPClient != nil {
		if opts.InsecureTLS {
			return nil, fmt.Errorf("%w: InsecureTLS applies to the built-in client only, configure the transport of HTTPClient instead", ErrOptions)
		}
		c := *opts.HTTPClient
		c.CheckRedirect = redirectRule(opts.HTTPClient.CheckRedirect)
		c.Jar = nil // a fingerprint carries no cookies from one request to the next
		c.Transport = traced(c.Transport, opts.Trace)
		r.client = &c
		return r, nil
	}

	tr := &http.Transport{
		// Connect to the target itself. A proxy from the environment is
		// meant for content pulls and would change what is fingerprinted.
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: r.timeout}).DialContext,
		TLSHandshakeTimeout:    r.timeout,
		ResponseHeaderTimeout:  r.timeout,
		MaxResponseHeaderBytes: MaxHeaderBytes,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxConnsPerHost:        1,
		// HTTP/1.1 only: a custom TLS configuration without
		// ForceAttemptHTTP2 keeps the transport off HTTP/2.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.InsecureTLS},
	}
	r.owned = tr
	r.client = &http.Client{Transport: traced(tr, opts.Trace), CheckRedirect: redirectRule(nil)}
	if opts.InsecureTLS && opts.Warn != nil && base.Scheme == "https" {
		fmt.Fprintf(opts.Warn, "warning: TLS certificate verification is off for %s (lab option)\n", base.Host)
	}
	return r, nil
}

func (r *runner) close() {
	if r.owned != nil {
		r.owned.CloseIdleConnections()
	}
}

// response is what a probe keeps of an HTTP response: no body.
type response struct {
	status   int
	header   http.Header
	finalURL string
	trace    trace
}

// send performs one probe request and follows the redirect rule. The body is
// read up to MaxBodyBytes and thrown away, then the connection is closed.
func (r *runner) send(ctx context.Context, pl plan) (*response, error) {
	if !safeMethod(pl.probe.Request.Method) {
		return nil, fmt.Errorf("%w: method %q", ErrUnsafe, pl.probe.Request.Method)
	}
	u, err := requestURL(r.base, pl.probe.Request.Path)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	tr := &trace{}
	ctx = context.WithValue(ctx, traceKey{}, tr)

	// A nil body: no request body is ever sent.
	req, err := http.NewRequestWithContext(ctx, pl.probe.Request.Method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", r.userAgent)
	req.Header.Set("Accept", "*/*")
	// Ask for the plain representation. The body is not used, and this
	// keeps any transport from decompressing one.
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	// Draining a small body lets the exchange end cleanly. A large or
	// endless body is cut at the cap. Errors here do not matter: the
	// headers are already in hand.
	_, _ = io.CopyN(io.Discard, resp.Body, MaxBodyBytes)
	_ = resp.Body.Close()

	out := &response{status: resp.StatusCode, header: resp.Header, trace: *tr}
	if resp.Request != nil && resp.Request.URL != nil {
		out.finalURL = resp.Request.URL.String()
	} else {
		out.finalURL = u.String()
	}
	return out, nil
}

// One request at a time per target host. Run calls for the same host, on
// any port and from any goroutine, wait for each other here.
var hostLocks = struct {
	sync.Mutex
	m map[string]*hostLock
}{m: map[string]*hostLock{}}

type hostLock struct {
	ch   chan struct{}
	refs int
}

// acquire waits for the lock of one host and returns the function that
// releases it. It gives up when ctx ends.
func acquire(ctx context.Context, host string) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hostLocks.Lock()
	l := hostLocks.m[host]
	if l == nil {
		l = &hostLock{ch: make(chan struct{}, 1)}
		hostLocks.m[host] = l
	}
	l.refs++
	hostLocks.Unlock()

	drop := func() {
		hostLocks.Lock()
		l.refs--
		if l.refs == 0 {
			delete(hostLocks.m, host)
		}
		hostLocks.Unlock()
	}
	select {
	case l.ch <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-l.ch
				drop()
			})
		}, nil
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}
