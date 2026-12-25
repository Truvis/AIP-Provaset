package probe

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"provaset/internal/model"
)

func TestRunMatch(t *testing.T) {
	srv := newRecorder(t, false, banner("nginx/1.18.0 (Ubuntu)"))
	det := detWith(specProbe())

	findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	f := findings[0]
	checkFinding(t, det, f)

	if f.InstalledVersion != "1.18.0" || f.FixedVersion != "1.20.1" {
		t.Errorf("versions = %q, %q; want 1.18.0, 1.20.1", f.InstalledVersion, f.FixedVersion)
	}
	if !f.KEV || f.Tier != model.TierT3 {
		t.Errorf("kev and tier not copied from the detection: %v, %q", f.KEV, f.Tier)
	}
	if got := evidence(t, f, "probe.p1.header.Server"); got != "nginx/1.18.0 (Ubuntu)" {
		t.Errorf("header evidence = %q", got)
	}
	if got := evidence(t, f, "probe.p1.version"); got != "1.18.0" {
		t.Errorf("version evidence = %q", got)
	}
	if got := evidence(t, f, "probe.p1.status"); got != 200 {
		t.Errorf("status evidence = %v", got)
	}
	if got := evidence(t, f, "probe.p1.url"); got != "GET "+srv.URL+"/" {
		t.Errorf("url evidence = %q", got)
	}
	if len(f.References) != 1 || f.References[0].URL != "https://example.com/advisory" {
		t.Errorf("references not copied: %+v", f.References)
	}

	reqs := srv.requests()
	if len(reqs) != 1 {
		t.Fatalf("server saw %d requests, want 1", len(reqs))
	}
	r := reqs[0]
	if r.Method != "GET" || r.Path != "/" || r.Query != "" {
		t.Errorf("request = %s %s?%s, want GET /", r.Method, r.Path, r.Query)
	}
	if want := "provaset/" + model.EngineVersion; r.UserAgent != want {
		t.Errorf("User-Agent = %q, want %q", r.UserAgent, want)
	}
	if r.BodyLen != 0 || r.ContentLength > 0 {
		t.Errorf("request carried a body: %d bytes, Content-Length %d", r.BodyLen, r.ContentLength)
	}
	for _, name := range []string{"Cookie", "Authorization", "Content-Type", "Content-Length", "Transfer-Encoding"} {
		if v := r.Header.Get(name); v != "" {
			t.Errorf("request carried %s: %q", name, v)
		}
	}
	if got := r.Header.Get("Accept-Encoding"); got != "identity" {
		t.Errorf("Accept-Encoding = %q, want identity", got)
	}
}

func TestRunNoMatch(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"another product":      banner("Apache/2.4.57"),
		"no version in banner": banner("nginx"),
		"not at the start":     banner("proxy nginx/1.18.0"),
		"header absent": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		},
		"header empty": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", "")
		},
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			srv := newRecorder(t, false, handler)
			findings, err := Run(context.Background(), srv.URL, detWith(specProbe()), Options{Compare: dotted})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("got findings for a banner that does not match: %+v", findings)
			}
			if findings == nil {
				t.Error("an empty result should be an empty slice, not nil")
			}
			if srv.count() != 1 {
				t.Errorf("server saw %d requests, want 1", srv.count())
			}
		})
	}
}

// The affected range is introduced <= version < fixed. A version at or above
// fixed, or below introduced, yields nothing: never not_affected.
func TestRunVersionRange(t *testing.T) {
	cases := []struct {
		name, banner string
		want         bool
	}{
		{"below introduced", "nginx/0.6.17", false},
		{"at introduced", "nginx/0.6.18", true},
		{"inside", "nginx/1.0.0", true},
		{"just below fixed", "nginx/1.20.0", true},
		{"at fixed", "nginx/1.20.1", false},
		{"above fixed", "nginx/1.25.3", false},
		{"numeric not lexical", "nginx/1.9.15", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := newRecorder(t, false, banner(c.banner))
			det := detWith(specProbe())
			findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if got := len(findings) == 1; got != c.want {
				t.Fatalf("finding = %v, want %v (%+v)", got, c.want, findings)
			}
			for _, f := range findings {
				checkFinding(t, det, f)
				if f.Verdict == model.VerdictNotAffected {
					t.Error("a probe must never yield not_affected")
				}
			}
		})
	}
}

func TestRunOpenBounds(t *testing.T) {
	srv := newRecorder(t, false, banner("nginx/1.18.0"))

	p := specProbe()
	p.Affected.Introduced = ""
	if f, err := Run(context.Background(), srv.URL, detWith(p), Options{Compare: dotted}); err != nil || len(f) != 1 {
		t.Errorf("no lower bound: findings %d, err %v; want 1 finding", len(f), err)
	}
	p = specProbe()
	p.Affected.Fixed = ""
	f, err := Run(context.Background(), srv.URL, detWith(p), Options{Compare: dotted})
	if err != nil || len(f) != 1 {
		t.Fatalf("no upper bound: findings %d, err %v; want 1 finding", len(f), err)
	}
	if f[0].FixedVersion != "" || f[0].InstalledVersion != "1.18.0" {
		t.Errorf("versions = %q, %q", f[0].InstalledVersion, f[0].FixedVersion)
	}
}

// Without an affected block any match is a finding, and no comparator is
// needed.
func TestRunMatchWithoutRange(t *testing.T) {
	srv := newRecorder(t, false, banner("nginx/9.9.9"))
	p := specProbe()
	p.Affected = nil
	det := detWith(p)
	findings, err := Run(context.Background(), srv.URL, det, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	checkFinding(t, det, findings[0])
	if findings[0].InstalledVersion != "" || findings[0].FixedVersion != "" {
		t.Errorf("no range was compared, versions should be empty: %+v", findings[0])
	}
	if got := evidence(t, findings[0], "probe.p1.version"); got != "9.9.9" {
		t.Errorf("version evidence = %v", got)
	}
}

func TestRunMethodsAndQuery(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		t.Run(method, func(t *testing.T) {
			srv := newRecorder(t, false, banner("nginx/1.18.0"))
			p := specProbe()
			p.Request = model.ProbeRequest{Method: method, Path: "/status/a%20b?probe=1&x=%41"}
			findings, err := Run(context.Background(), srv.URL, detWith(p), Options{Compare: dotted})
			if err != nil || len(findings) != 1 {
				t.Fatalf("findings %d, err %v", len(findings), err)
			}
			reqs := srv.requests()
			if len(reqs) != 1 {
				t.Fatalf("server saw %d requests", len(reqs))
			}
			if r := reqs[0]; r.Method != method || r.Path != "/status/a%20b" || r.Query != "probe=1&x=%41" {
				t.Errorf("server saw %s %s?%s", r.Method, r.Path, r.Query)
			}
			if r := reqs[0]; r.BodyLen != 0 || r.ContentLength > 0 {
				t.Errorf("%s carried a body", method)
			}
		})
	}
}

func TestRunUserAgentOverride(t *testing.T) {
	srv := newRecorder(t, false, banner("nginx/1.18.0"))
	_, err := Run(context.Background(), srv.URL, detWith(specProbe()), Options{Compare: dotted, UserAgent: "provaset/9.9 (lab)"})
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.requests()[0].UserAgent; got != "provaset/9.9 (lab)" {
		t.Errorf("User-Agent = %q", got)
	}

	_, err = Run(context.Background(), srv.URL, detWith(specProbe()), Options{Compare: dotted, UserAgent: "x\r\nX-Injected: 1"})
	if !errors.Is(err, ErrOptions) {
		t.Errorf("a user agent with CR LF: got %v, want ErrOptions", err)
	}
	if srv.count() != 1 {
		t.Errorf("a refused user agent still sent a request")
	}
}

// A redirect to another host is not followed. The redirect response itself
// came from the target and is fingerprinted.
func TestRunRedirectToAnotherHostRefused(t *testing.T) {
	other := newRecorder(t, false, banner("nginx/1.0.0"))

	t.Run("redirect response matches", func(t *testing.T) {
		target := newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.18.0")
			http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
		})
		det := detWith(specProbe())
		findings, err := Run(context.Background(), target.URL, det, Options{Compare: dotted})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if other.count() != 0 {
			t.Fatalf("the other host received %d requests, want 0", other.count())
		}
		if target.count() != 1 {
			t.Errorf("target saw %d requests, want 1", target.count())
		}
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1 from the redirect response", len(findings))
		}
		checkFinding(t, det, findings[0])
		if got := evidence(t, findings[0], "probe.p1.status"); got != http.StatusFound {
			t.Errorf("status evidence = %v, want 302", got)
		}
		joined := strings.Join(findings[0].Notes, "\n")
		if !strings.Contains(joined, "was not followed") {
			t.Errorf("notes do not say that a redirect was refused: %q", findings[0].Notes)
		}
	})

	t.Run("redirect response does not match", func(t *testing.T) {
		before := other.count()
		target := newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/landing", http.StatusMovedPermanently)
		})
		findings, err := Run(context.Background(), target.URL, detWith(specProbe()), Options{Compare: dotted})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(findings) != 0 {
			t.Errorf("the other host's banner must not be used: %+v", findings)
		}
		if other.count() != before {
			t.Fatalf("the other host received a request")
		}
	})

	t.Run("same port, another host name", func(t *testing.T) {
		var target *recorder
		target = newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
			u, _ := url.Parse(target.URL)
			w.Header().Set("Server", "nginx/1.18.0")
			http.Redirect(w, r, "http://localhost:"+u.Port()+"/again", http.StatusFound)
		})
		findings, err := Run(context.Background(), target.URL, detWith(specProbe()), Options{Compare: dotted})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if target.count() != 1 {
			t.Fatalf("the redirect to another host name was followed: %d requests", target.count())
		}
		if len(findings) != 1 {
			t.Errorf("got %d findings, want 1", len(findings))
		}
	})

	// A client passed by the caller follows redirects anywhere by default.
	// The rule of this package still applies.
	t.Run("caller's client", func(t *testing.T) {
		before := other.count()
		target := newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
		})
		_, err := Run(context.Background(), target.URL, detWith(specProbe()), Options{Compare: dotted, HTTPClient: &http.Client{}})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if other.count() != before {
			t.Fatalf("the other host received a request through the caller's client")
		}
	})
}

func TestRunRedirectSameHost(t *testing.T) {
	// chain(n) redirects /r0 -> /r1 -> ... -> /r<n>, and only the last
	// response carries the banner.
	chain := func(n int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var i int
			fmt.Sscanf(r.URL.Path, "/r%d", &i)
			if i < n {
				http.Redirect(w, r, fmt.Sprintf("/r%d", i+1), http.StatusFound)
				return
			}
			w.Header().Set("Server", "nginx/1.18.0")
		}
	}
	p := specProbe()
	p.Request.Path = "/r0"

	t.Run("three redirects are followed", func(t *testing.T) {
		srv := newRecorder(t, false, chain(3))
		det := detWith(p)
		findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if srv.count() != 4 {
			t.Errorf("server saw %d requests, want 4", srv.count())
		}
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1", len(findings))
		}
		checkFinding(t, det, findings[0])
		if got := evidence(t, findings[0], "probe.p1.url"); got != "GET "+srv.URL+"/r3" {
			t.Errorf("url evidence = %q, want the final URL", got)
		}
		for _, r := range srv.requests() {
			if r.Method != "GET" || r.BodyLen != 0 {
				t.Errorf("redirected request was %s with %d body bytes", r.Method, r.BodyLen)
			}
		}
	})

	t.Run("a fourth redirect is not followed", func(t *testing.T) {
		srv := newRecorder(t, false, chain(10))
		findings, err := Run(context.Background(), srv.URL, detWith(p), Options{Compare: dotted})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if srv.count() != 1+MaxRedirects {
			t.Errorf("server saw %d requests, want %d", srv.count(), 1+MaxRedirects)
		}
		if len(findings) != 0 {
			t.Errorf("the banner sits behind too many redirects, got %+v", findings)
		}
	})
}

func TestRedirectRule(t *testing.T) {
	req := func(method, raw string) *http.Request {
		r, err := http.NewRequest(method, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := req("GET", "https://target.example/")
	cases := []struct {
		name   string
		next   *http.Request
		via    []*http.Request
		follow bool
	}{
		{"same origin", req("GET", "https://target.example/a"), []*http.Request{first}, true},
		{"same origin, explicit default port", req("GET", "https://target.example:443/a"), []*http.Request{first}, true},
		{"same origin, upper case host", req("GET", "https://TARGET.example/a"), []*http.Request{first}, true},
		{"downgrade to http", req("GET", "http://target.example/a"), []*http.Request{first}, false},
		{"another port", req("GET", "https://target.example:8443/a"), []*http.Request{first}, false},
		{"another host", req("GET", "https://other.example/a"), []*http.Request{first}, false},
		{"subdomain", req("GET", "https://www.target.example/a"), []*http.Request{first}, false},
		{"userinfo trick", req("GET", "https://target.example@other.example/a"), []*http.Request{first}, false},
		{"unsafe method", req("POST", "https://target.example/a"), []*http.Request{first}, false},
		{"third redirect", req("GET", "https://target.example/a"), []*http.Request{first, first, first}, true},
		{"fourth redirect", req("GET", "https://target.example/a"), []*http.Request{first, first, first, first}, false},
		{"left the origin earlier", req("GET", "https://target.example/a"),
			[]*http.Request{req("GET", "https://other.example/"), first}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := &trace{}
			next := c.next.WithContext(context.WithValue(context.Background(), traceKey{}, tr))
			err := redirectRule(nil)(next, c.via)
			if c.follow {
				if err != nil || tr.followed != 1 || tr.stopped != "" {
					t.Errorf("not followed: err %v, trace %+v", err, tr)
				}
				return
			}
			if !errors.Is(err, http.ErrUseLastResponse) || tr.stopped == "" || tr.followed != 0 {
				t.Errorf("followed: err %v, trace %+v", err, tr)
			}
		})
	}

	// The caller's own rule still runs, after this package's rule.
	deny := errors.New("caller says no")
	err := redirectRule(func(*http.Request, []*http.Request) error { return deny })(
		req("GET", "https://target.example/a"), []*http.Request{first})
	if !errors.Is(err, deny) {
		t.Errorf("caller's CheckRedirect was not consulted: %v", err)
	}
}

// countingTransport counts the body bytes the package reads.
type countingTransport struct {
	base http.RoundTripper
	read atomic.Int64
}

type countingBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (b countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.base.RoundTrip(req)
	if err == nil {
		resp.Body = countingBody{resp.Body, &c.read}
	}
	return resp, err
}

func TestRunOversizedBody(t *testing.T) {
	const bodySize = 8 << 20
	chunk := bytes.Repeat([]byte("A"), 32<<10)
	big := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		for sent := 0; sent < bodySize; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}

	t.Run("read stops at the cap", func(t *testing.T) {
		srv := newRecorder(t, false, big)
		ct := &countingTransport{base: &http.Transport{DisableKeepAlives: true}}
		det := detWith(specProbe())
		findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted, HTTPClient: &http.Client{Transport: ct}})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1: the headers are enough", len(findings))
		}
		checkFinding(t, det, findings[0])
		if got := ct.read.Load(); got > MaxBodyBytes || got == 0 {
			t.Errorf("read %d body bytes, want between 1 and %d", got, MaxBodyBytes)
		}
	})

	t.Run("endless body does not hold the probe", func(t *testing.T) {
		gone := make(chan struct{})
		srv := newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
			defer close(gone)
			w.Header().Set("Server", "nginx/1.18.0")
			for {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		})
		start := time.Now()
		findings, err := Run(context.Background(), srv.URL, detWith(specProbe()), Options{Compare: dotted, Timeout: 20 * time.Second})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1", len(findings))
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("Run took %v against an endless body", d)
		}
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Error("the connection was not closed after the cap")
		}
	})
}

func TestDrainCapIsSmallerThanTheBody(t *testing.T) {
	if MaxBodyBytes <= 0 || MaxBodyBytes > 1<<20 {
		t.Errorf("MaxBodyBytes = %d, want a small positive cap", MaxBodyBytes)
	}
	if MaxHeaderBytes <= 0 || MaxHeaderBytes > 1<<20 {
		t.Errorf("MaxHeaderBytes = %d, want a small positive cap", MaxHeaderBytes)
	}
}

func TestRunOversizedHeaders(t *testing.T) {
	srv := newRecorder(t, false, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Padding", strings.Repeat("p", 4*MaxHeaderBytes))
	})
	findings, err := Run(context.Background(), srv.URL, detWith(specProbe()), Options{Compare: dotted})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("a response with headers over the cap: got %v, want ErrUnreachable", err)
	}
	if len(findings) != 0 {
		t.Errorf("got findings from an over-sized header block: %+v", findings)
	}
}

// Only the first MaxMatchLen bytes of a value reach the regex, and at most
// MaxEvidenceLen characters are kept.
func TestRunLongHeaderValue(t *testing.T) {
	long := "nginx/1.18.0 " + strings.Repeat("x", 8000)
	srv := newRecorder(t, false, banner(long))
	det := detWith(specProbe())
	findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings %d, err %v", len(findings), err)
	}
	checkFinding(t, det, findings[0])
	got, _ := evidence(t, findings[0], "probe.p1.header.Server").(string)
	if len(got) != MaxEvidenceLen+len("...") || !strings.HasSuffix(got, "...") {
		t.Errorf("evidence is %d characters, want %d and a cut mark", len(got), MaxEvidenceLen+3)
	}

	// A version that only starts beyond the match window is not seen.
	p := specProbe()
	p.Match.Regex = "^x+ nginx/([0-9.]+)"
	srv2 := newRecorder(t, false, banner(strings.Repeat("x", MaxMatchLen)+" nginx/1.18.0"))
	findings, err = Run(context.Background(), srv2.URL, detWith(p), Options{Compare: dotted})
	if err != nil || len(findings) != 0 {
		t.Errorf("matched beyond the match window: findings %d, err %v", len(findings), err)
	}
}

func TestRunSlowServerTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)

	p2, p3 := specProbe(), specProbe()
	p2.ID, p3.ID = "p2", "p3"
	start := time.Now()
	findings, err := Run(context.Background(), srv.URL, detWith(specProbe(), p2, p3), Options{Compare: dotted, Timeout: 150 * time.Millisecond})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a server that never answers must be an error")
	}
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrUnreachable) {
		t.Errorf("error = %v, want a deadline error that wraps ErrUnreachable", err)
	}
	if len(findings) != 0 {
		t.Errorf("got findings from a server that never answered: %+v", findings)
	}
	if elapsed > 3*time.Second {
		t.Errorf("Run took %v with a 150 ms timeout", elapsed)
	}
	if srv.count() != 1 {
		t.Errorf("server saw %d requests: probes after a failed one must not be sent", srv.count())
	}
}

// A body that trickles in after the headers cannot hold the probe longer
// than the timeout, and the headers still count.
func TestRunSlowBody(t *testing.T) {
	srv := newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	start := time.Now()
	findings, err := Run(context.Background(), srv.URL, detWith(specProbe()), Options{Compare: dotted, Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Run took %v with a 200 ms timeout", d)
	}
}

func TestRunConnectionRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	findings, err := Run(context.Background(), "http://"+addr, detWith(specProbe()), Options{Compare: dotted, Timeout: 2 * time.Second})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("an unreachable target: got %v, want ErrUnreachable", err)
	}
	if len(findings) != 0 {
		t.Errorf("findings from an unreachable target: %+v", findings)
	}
	if !strings.Contains(err.Error(), "PROVASET-TEST-0100") || !strings.Contains(err.Error(), "p1") {
		t.Errorf("error does not name the detection and the probe: %v", err)
	}
}

func TestRunTLS(t *testing.T) {
	srv := newRecorder(t, true, banner("nginx/1.18.0"))
	det := detWith(specProbe())

	t.Run("verification failure", func(t *testing.T) {
		findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted})
		if err == nil {
			t.Fatal("a certificate from an unknown authority must be an error")
		}
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) || !errors.Is(err, ErrUnreachable) {
			t.Errorf("error = %v, want a certificate verification error that wraps ErrUnreachable", err)
		}
		if len(findings) != 0 {
			t.Errorf("findings without a verified connection: %+v", findings)
		}
		if srv.count() != 0 {
			t.Errorf("a request was sent over an unverified connection")
		}
	})

	t.Run("trusted certificate", func(t *testing.T) {
		findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted, HTTPClient: srv.Client()})
		if err != nil || len(findings) != 1 {
			t.Fatalf("findings %d, err %v", len(findings), err)
		}
		checkFinding(t, det, findings[0])
		for _, n := range findings[0].Notes {
			if n == noteInsecureTLS {
				t.Error("a verified connection is marked as unverified")
			}
		}
	})

	t.Run("lab option", func(t *testing.T) {
		var warn bytes.Buffer
		findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted, InsecureTLS: true, Warn: &warn})
		if err != nil || len(findings) != 1 {
			t.Fatalf("findings %d, err %v", len(findings), err)
		}
		checkFinding(t, det, findings[0])
		found := false
		for _, n := range findings[0].Notes {
			found = found || n == noteInsecureTLS
		}
		if !found {
			t.Errorf("the finding does not say that TLS was not verified: %q", findings[0].Notes)
		}
		if !strings.Contains(warn.String(), "verification is off") {
			t.Errorf("no warning was written: %q", warn.String())
		}
	})

	t.Run("lab option with a caller's client", func(t *testing.T) {
		before := srv.count()
		_, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted, InsecureTLS: true, HTTPClient: srv.Client()})
		if !errors.Is(err, ErrOptions) {
			t.Errorf("got %v, want ErrOptions", err)
		}
		if srv.count() != before {
			t.Error("a request was sent with refused options")
		}
	})

	t.Run("plain http target is not marked", func(t *testing.T) {
		plain := newRecorder(t, false, banner("nginx/1.18.0"))
		findings, err := Run(context.Background(), plain.URL, det, Options{Compare: dotted, InsecureTLS: true})
		if err != nil || len(findings) != 1 {
			t.Fatalf("findings %d, err %v", len(findings), err)
		}
		for _, n := range findings[0].Notes {
			if n == noteInsecureTLS {
				t.Error("an http target has no TLS to skip")
			}
		}
	})
}

// Run refuses a detection that fails the lint before sending anything.
func TestRunRefusesUnsafeDetection(t *testing.T) {
	srv := newRecorder(t, false, banner("nginx/1.18.0"))
	mutations := map[string]func(*model.Probe){
		"POST":            func(p *model.Probe) { p.Request.Method = "POST" },
		"dot dot":         func(p *model.Probe) { p.Request.Path = "/a/../b" },
		"encoded dot":     func(p *model.Probe) { p.Request.Path = "/a/%2e%2e/b" },
		"absolute url":    func(p *model.Probe) { p.Request.Path = "http://other.example/" },
		"long path":       func(p *model.Probe) { p.Request.Path = "/" + strings.Repeat("a", MaxPathLen) },
		"long query":      func(p *model.Probe) { p.Request.Path = "/?" + strings.Repeat("a", MaxQueryLen+1) },
		"header inject":   func(p *model.Probe) { p.Request.Path = "/a\r\nX-Injected: 1" },
		"bad regex":       func(p *model.Probe) { p.Match.Regex = "^nginx/([0-9.]+" },
		"unanchored":      func(p *model.Probe) { p.Match.Regex = "nginx/([0-9.]+)" },
		"result exposed":  func(p *model.Probe) { p.Result = model.VerdictExposed },
		"protocol tcp":    func(p *model.Probe) { p.Protocol = "tcp" },
		"cookie header":   func(p *model.Probe) { p.Match.Header = "Set-Cookie" },
		"missing group":   func(p *model.Probe) { p.Match.VersionGroup = 2 },
		"unknown scheme":  func(p *model.Probe) { p.Affected.Scheme = "semver" },
		"range, no group": func(p *model.Probe) { p.Match.VersionGroup = 0 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			p := specProbe()
			mutate(&p)
			findings, err := Run(context.Background(), srv.URL, detWith(p), Options{Compare: dotted})
			if !errors.Is(err, ErrUnsafe) {
				t.Errorf("got %v, want ErrUnsafe", err)
			}
			if len(findings) != 0 {
				t.Errorf("findings from a refused detection: %+v", findings)
			}
		})
	}

	four := detWith(specProbe(), specProbe(), specProbe(), specProbe())
	for i := range four.Probes {
		four.Probes[i].ID = fmt.Sprintf("p%d", i+1)
	}
	if _, err := Run(context.Background(), srv.URL, four, Options{Compare: dotted}); !errors.Is(err, ErrUnsafe) {
		t.Errorf("four probes: got %v, want ErrUnsafe", err)
	}

	if srv.count() != 0 {
		t.Fatalf("a refused detection sent %d requests", srv.count())
	}
}

func TestRunTargetValidation(t *testing.T) {
	bad := []string{
		"",
		"127.0.0.1:8080",
		"ftp://127.0.0.1",
		"file:///etc/passwd",
		"http://",
		"http://user:secret@127.0.0.1",
		"http://127.0.0.1/admin",
		"http://127.0.0.1/?x=1",
		"http://127.0.0.1?",
		"http://127.0.0.1/#frag",
		"http://127.0.0.1#",
		"http://127.0.0.1 /",
		"http://127.0.0.1\r\nHost: other",
		"http:opaque",
		"http://" + strings.Repeat("a", 3000),
	}
	for _, target := range bad {
		findings, err := Run(context.Background(), target, detWith(specProbe()), Options{Compare: dotted})
		if !errors.Is(err, ErrTarget) {
			t.Errorf("target %q: got %v, want ErrTarget", target, err)
		}
		if len(findings) != 0 {
			t.Errorf("target %q: findings %+v", target, findings)
		}
	}

	for _, good := range []string{"http://127.0.0.1", "http://127.0.0.1:8080/", "https://example.com", "http://[::1]:8080", "HTTP://EXAMPLE.com"} {
		if _, err := parseBase(good); err != nil {
			t.Errorf("target %q refused: %v", good, err)
		}
	}
}

func TestRunWithoutProbesOrDetection(t *testing.T) {
	det := detWith()
	findings, err := Run(context.Background(), "not a url", det, Options{})
	if err != nil || findings == nil || len(findings) != 0 {
		t.Errorf("a detection without probes: findings %v, err %v; want an empty result", findings, err)
	}
	if _, err := Run(context.Background(), "http://127.0.0.1", nil, Options{}); !errors.Is(err, ErrOptions) {
		t.Errorf("nil detection: got %v, want ErrOptions", err)
	}
}

func TestRunNeedsComparator(t *testing.T) {
	srv := newRecorder(t, false, banner("nginx/1.18.0"))
	_, err := Run(context.Background(), srv.URL, detWith(specProbe()), Options{})
	if !errors.Is(err, ErrOptions) {
		t.Errorf("got %v, want ErrOptions", err)
	}
	if srv.count() != 0 {
		t.Error("a request was sent although the result could not have been decided")
	}
}

// A header that matches with a version that cannot be compared is an error.
// It is not a miss.
func TestRunInconclusive(t *testing.T) {
	t.Run("comparator rejects the version", func(t *testing.T) {
		srv := newRecorder(t, false, banner("nginx/1.18.x"))
		p := specProbe()
		p.Match.Regex = "^nginx/([0-9a-z.]+)"
		findings, err := Run(context.Background(), srv.URL, detWith(p), Options{Compare: dotted})
		if !errors.Is(err, ErrInconclusive) {
			t.Errorf("got %v, want ErrInconclusive", err)
		}
		if len(findings) != 0 {
			t.Errorf("findings: %+v", findings)
		}
	})
	t.Run("optional group captured nothing", func(t *testing.T) {
		srv := newRecorder(t, false, banner("nginx"))
		p := specProbe()
		p.Match.Regex = "^nginx(?:/([0-9.]+))?"
		_, err := Run(context.Background(), srv.URL, detWith(p), Options{Compare: dotted})
		if !errors.Is(err, ErrInconclusive) {
			t.Errorf("got %v, want ErrInconclusive", err)
		}
	})
	t.Run("version too long", func(t *testing.T) {
		srv := newRecorder(t, false, banner("nginx/"+strings.Repeat("1", MaxVersionLen+1)))
		_, err := Run(context.Background(), srv.URL, detWith(specProbe()), Options{Compare: dotted})
		if !errors.Is(err, ErrInconclusive) {
			t.Errorf("got %v, want ErrInconclusive", err)
		}
	})
	t.Run("another value of the header decides", func(t *testing.T) {
		srv := newRecorder(t, false, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Server", "nginx/1.18.x")
			w.Header().Add("Server", "nginx/1.18.0")
		})
		p := specProbe()
		p.Match.Regex = "^nginx/([0-9a-z.]+)"
		findings, err := Run(context.Background(), srv.URL, detWith(p), Options{Compare: dotted})
		if err != nil || len(findings) != 1 {
			t.Errorf("findings %d, err %v; want the second value to match", len(findings), err)
		}
	})
}

// Several probes of one detection give one finding with the evidence of
// each. A probe that fails later does not lose the earlier match.
func TestRunSeveralProbes(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Server", "nginx/1.18.0")
		case "/api":
			w.Header().Set("X-Powered-By", "example-app/2.3")
		case "/none":
			w.Header().Set("Server", "nginx/1.25.0")
		}
	}
	p2 := model.Probe{
		ID: "p2", Protocol: "http", Result: model.VerdictPotential,
		Request: model.ProbeRequest{Method: "HEAD", Path: "/api"},
		Match:   model.ProbeMatch{Header: "x-powered-by", Regex: "^example-app/"},
	}
	p3 := specProbe()
	p3.ID = "p3"
	p3.Request.Path = "/none"

	srv := newRecorder(t, false, handler)
	det := detWith(specProbe(), p2, p3)
	findings, err := Run(context.Background(), srv.URL, det, Options{Compare: dotted})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want exactly 1 for one detection", len(findings))
	}
	f := findings[0]
	checkFinding(t, det, f)
	if got := evidence(t, f, "probe.p1.header.Server"); got != "nginx/1.18.0" {
		t.Errorf("p1 evidence = %v", got)
	}
	if got := evidence(t, f, "probe.p2.header.X-Powered-By"); got != "example-app/2.3" {
		t.Errorf("p2 evidence = %v", got)
	}
	for _, e := range f.Evidence {
		if strings.HasPrefix(e.Path, "probe.p3.") {
			t.Errorf("p3 did not match and must leave no evidence: %+v", e)
		}
	}
	var order []string
	for _, r := range srv.requests() {
		order = append(order, r.Method+" "+r.Path)
	}
	if got := strings.Join(order, ", "); got != "GET /, HEAD /api, GET /none" {
		t.Errorf("request order = %q", got)
	}

	// p1 matches, then the comparison of p3 fails: both are reported.
	p3.Match.Regex = "^nginx/([0-9a-z.]+)"
	srv2 := newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/none" {
			w.Header().Set("Server", "nginx/unknown")
			return
		}
		w.Header().Set("Server", "nginx/1.18.0")
	})
	findings, err = Run(context.Background(), srv2.URL, detWith(specProbe(), p3), Options{Compare: dotted})
	if !errors.Is(err, ErrInconclusive) || errors.Is(err, ErrUnreachable) {
		t.Errorf("got %v, want ErrInconclusive for p3 and not ErrUnreachable", err)
	}
	if len(findings) != 1 {
		t.Errorf("the match of p1 was lost: %d findings", len(findings))
	}
}

// One request at a time per target host, whatever the callers do.
func TestRunOneRequestAtATimePerHost(t *testing.T) {
	var inFlight, peak atomic.Int32
	srv := newRecorder(t, false, func(w http.ResponseWriter, _ *http.Request) {
		n := inFlight.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		inFlight.Add(-1)
		w.Header().Set("Server", "nginx/1.18.0")
	})
	p2 := specProbe()
	p2.ID = "p2"
	p2.Request.Path = "/second"

	const callers = 6
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			findings, err := Run(context.Background(), srv.URL, detWith(specProbe(), p2), Options{Compare: dotted})
			if err == nil && len(findings) != 1 {
				err = fmt.Errorf("got %d findings", len(findings))
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if srv.count() != callers*2 {
		t.Errorf("server saw %d requests, want %d", srv.count(), callers*2)
	}
	if got := peak.Load(); got != 1 {
		t.Errorf("up to %d requests were in flight at once, want 1", got)
	}
	hostLocks.Lock()
	left := len(hostLocks.m)
	hostLocks.Unlock()
	if left != 0 {
		t.Errorf("%d host locks were left behind", left)
	}
}

func TestAcquireGivesUpWithTheContext(t *testing.T) {
	release, err := acquire(context.Background(), "host.example")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := acquire(ctx, "host.example"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("second acquire: got %v, want a deadline error", err)
	}
	// Another host is not blocked.
	other, err := acquire(context.Background(), "other.example")
	if err != nil {
		t.Fatal(err)
	}
	other()
	release()
	release() // releasing twice must be harmless
	again, err := acquire(context.Background(), "host.example")
	if err != nil {
		t.Fatalf("lock was not released: %v", err)
	}
	again()
}

func TestRunCancelledContext(t *testing.T) {
	srv := newRecorder(t, false, banner("nginx/1.18.0"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	findings, err := Run(ctx, srv.URL, detWith(specProbe()), Options{Compare: dotted})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if len(findings) != 0 || srv.count() != 0 {
		t.Errorf("a cancelled run produced %d findings and %d requests", len(findings), srv.count())
	}
}

// rawServer answers every connection with fixed bytes. It is used for
// responses that net/http would not write itself.
func rawServer(t *testing.T, response string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4096)
				var got []byte
				for !bytes.Contains(got, []byte("\r\n\r\n")) {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					got = append(got, buf[:n]...)
				}
				io.WriteString(c, response)
			}(c)
		}
	}()
	return "http://" + l.Addr().String()
}

// Response text is hostile. Invalid UTF-8, C1 control characters (which some
// terminals read as escape sequences) and direction overrides never reach a
// finding.
func TestRunHostileBannerIsMadePrintable(t *testing.T) {
	target := rawServer(t, "HTTP/1.1 200 OK\r\n"+
		"Server: nginx/1.18.0 \xc2\x9b2J \xff\xfe \xe2\x80\xae tail\r\n"+
		"Content-Length: 0\r\nConnection: close\r\n\r\n")
	det := detWith(specProbe())
	findings, err := Run(context.Background(), target, det, Options{Compare: dotted})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	checkFinding(t, det, findings[0])
	got, _ := evidence(t, findings[0], "probe.p1.header.Server").(string)
	if got != "nginx/1.18.0 ?2J ?? ? tail" {
		t.Errorf("evidence = %q", got)
	}
}

// A response header with raw control characters is refused by the HTTP
// client. That is an error, not a miss, and nothing of it is kept.
func TestRunControlCharactersInHeaders(t *testing.T) {
	target := rawServer(t, "HTTP/1.1 200 OK\r\n"+
		"Server: nginx/1.18.0 \x1b[2J\x1b]0;owned\x07\r\n"+
		"Content-Length: 0\r\nConnection: close\r\n\r\n")
	findings, err := Run(context.Background(), target, detWith(specProbe()), Options{Compare: dotted})
	if err == nil {
		for _, f := range findings {
			for _, e := range f.Evidence {
				if s, ok := e.Value.(string); ok && strings.ContainsAny(s, "\x1b\x07") {
					t.Fatalf("an escape sequence reached the evidence: %q", s)
				}
			}
		}
		return
	}
	if len(findings) != 0 {
		t.Errorf("findings next to a malformed response: %+v", findings)
	}
}

func TestPrintable(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"nginx/1.18.0", 200, "nginx/1.18.0"},
		{"a\x00b\tc\nd\x1be", 200, "a?b?c?d?e"},
		{"caf\u00e9 \u65e5\u672c", 200, "caf\u00e9 \u65e5\u672c"},
		{"bad\xffbyte", 200, "bad?byte"},
		{"abcdef", 3, "abc..."},
		{"abc", 3, "abc"},
		{"", 3, ""},
		{"\u202egnp.exe", 200, "?gnp.exe"},
	}
	for _, c := range cases {
		if got := printable(c.in, c.max); got != c.want {
			t.Errorf("printable(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

// A cookie set by the target is not sent back on a redirect, even when the
// caller's client has a cookie jar.
func TestRunCarriesNoCookies(t *testing.T) {
	srv := newRecorder(t, false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"})
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		w.Header().Set("Server", "nginx/1.18.0")
	})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	findings, err := Run(context.Background(), srv.URL, detWith(specProbe()), Options{Compare: dotted, HTTPClient: client})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings %d, err %v", len(findings), err)
	}
	reqs := srv.requests()
	if len(reqs) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(reqs))
	}
	if c := reqs[1].Header.Get("Cookie"); c != "" {
		t.Errorf("the redirected request carried a cookie: %q", c)
	}
	if client.Jar == nil || client.CheckRedirect != nil {
		t.Error("the caller's client was modified")
	}
}

func TestOrigin(t *testing.T) {
	cases := map[string]string{
		"http://Example.COM/a":      "http://example.com:80",
		"https://example.com":       "https://example.com:443",
		"http://example.com:8080/x": "http://example.com:8080",
		"https://[::1]:8443/":       "https://[::1]:8443",
		"http://[::1]/":             "http://[::1]:80",
	}
	for raw, want := range cases {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := origin(u); got != want {
			t.Errorf("origin(%q) = %q, want %q", raw, got, want)
		}
	}
}
