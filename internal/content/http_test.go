package content

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"provaset/internal/model"
)

const testToken = "s3cr3t-content-token-0123456789"

// contentServer serves a fixture's source directory under /content/ over
// TLS and records what it was asked.
type contentServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []*http.Request
	// override, when set, may answer a request itself and return true.
	override func(w http.ResponseWriter, r *http.Request) bool
}

func newContentServer(t *testing.T, dir string) *contentServer {
	t.Helper()
	cs := &contentServer{}
	files := http.StripPrefix("/content/", http.FileServer(http.Dir(dir)))
	cs.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.mu.Lock()
		cs.requests = append(cs.requests, r.Clone(context.Background()))
		override := cs.override
		cs.mu.Unlock()
		if override != nil && override(w, r) {
			return
		}
		files.ServeHTTP(w, r)
	}))
	t.Cleanup(cs.Close)
	return cs
}

func (cs *contentServer) seen() []*http.Request {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return append([]*http.Request{}, cs.requests...)
}

func (cs *contentServer) count(path string) int {
	n := 0
	for _, r := range cs.seen() {
		if r.URL.Path == path {
			n++
		}
	}
	return n
}

// viaHTTPS points a pull at the server with the server's own client, which
// trusts the test certificate.
func viaHTTPS(cs *contentServer) func(*PullOptions) {
	return func(o *PullOptions) {
		o.Source = cs.URL + "/content"
		o.HTTPClient = cs.Client()
	}
}

func TestPullOverHTTPSWithToken(t *testing.T) {
	t.Setenv(TokenEnv, "  "+testToken+"\n")
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	cs := newContentServer(t, f.source)

	set := f.mustPull(viaHTTPS(cs))
	if len(set.Detections) != 3 || !set.Verified || set.Source != cs.URL+"/content" {
		t.Errorf("set: %d detections, verified %v, source %q", len(set.Detections), set.Verified, set.Source)
	}
	reqs := cs.seen()
	if len(reqs) != 6 {
		t.Errorf("%d requests, want 6 (index, signature, three detections, and whether there are real tests)", len(reqs))
	}
	for _, r := range reqs {
		if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
			t.Errorf("%s: Authorization %q", r.URL.Path, got)
		}
		if got := r.Header.Get("User-Agent"); got != "provaset/"+model.EngineVersion {
			t.Errorf("%s: User-Agent %q", r.URL.Path, got)
		}
		if r.Method != http.MethodGet || r.URL.RawQuery != "" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
	}

	// The token is nowhere in the state directory or in the set.
	err := filepath.WalkDir(f.state, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.Contains(string(mustRead(t, path)), testToken) {
			t.Errorf("the token was written to %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encodeJSON(t, set.Info(f.now))), testToken) {
		t.Error("the token is in the report block")
	}

	// A second pull of an unchanged source fetches only the index, its signature and the
	// real tests: the detections come from the state directory.
	before := len(cs.seen())
	f.mustPull(viaHTTPS(cs))
	if n := len(cs.seen()) - before; n != 3 {
		t.Errorf("second pull made %d requests, want 3", n)
	}

	// A trailing slash on the base URL is the same source.
	if _, err := f.pull(func(o *PullOptions) { o.Source = cs.URL + "/content/"; o.HTTPClient = cs.Client() }); err != nil {
		t.Errorf("base URL with a trailing slash: %v", err)
	}
}

func TestPullOverHTTPSWithoutToken(t *testing.T) {
	t.Setenv(TokenEnv, "")
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	cs := newContentServer(t, f.source)
	f.mustPull(viaHTTPS(cs))
	for _, r := range cs.seen() {
		if _, ok := r.Header["Authorization"]; ok {
			t.Errorf("%s: an Authorization header was sent without a token", r.URL.Path)
		}
	}
}

func TestNegativeRedirectToAnotherHost(t *testing.T) {
	t.Setenv(TokenEnv, testToken)

	// other is the host a redirect points at. It serves the same valid
	// content, so only the redirect policy can stop it from being used, and
	// it counts every request that reaches it.
	type hosts struct {
		f     *fixture
		cs    *contentServer
		other *contentServer
		hits  *atomic.Int32
	}
	setup := func(t *testing.T) hosts {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		h := hosts{f: f, cs: newContentServer(t, f.source), other: newContentServer(t, f.source), hits: &atomic.Int32{}}
		h.other.override = func(w http.ResponseWriter, r *http.Request) bool {
			h.hits.Add(1)
			return false
		}
		return h
	}
	redirect := func(h hosts, path, target string) {
		h.cs.override = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != path {
				return false
			}
			http.Redirect(w, r, target, http.StatusFound)
			return true
		}
	}
	// A client that would follow any redirect. Pull must not let it.
	permissive := func(h hosts) func(*PullOptions) {
		return func(o *PullOptions) {
			o.Source = h.cs.URL + "/content"
			c := h.cs.Client()
			c.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
			o.HTTPClient = c
		}
	}
	refused := func(t *testing.T, h hosts) {
		t.Helper()
		before := h.f.snapshot()
		set, err := h.f.pull(permissive(h))
		if err == nil || set != nil {
			t.Fatalf("the pull followed the redirect: set %v, error %v", set, err)
		}
		if !errors.Is(err, errRedirect) {
			t.Errorf("error %v, want the refused redirect", err)
		}
		if strings.Contains(err.Error(), testToken) {
			t.Error("the error holds the token")
		}
		if n := h.hits.Load(); n != 0 {
			t.Errorf("%d requests reached the other host", n)
		}
		if after := h.f.snapshot(); after != before {
			t.Error("a refused redirect changed the state directory")
		}
		if v := h.f.activeVersion(); v != 1 {
			t.Errorf("active version %d, want 1", v)
		}
	}

	t.Run("index redirected to another host", func(t *testing.T) {
		h := setup(t)
		redirect(h, "/content/index.json", h.other.URL+"/content/index.json")
		refused(t, h)
	})
	t.Run("signature redirected to another host", func(t *testing.T) {
		h := setup(t)
		redirect(h, "/content/index.json.sig", h.other.URL+"/content/index.json.sig")
		refused(t, h)
	})
	t.Run("index redirected to plain http on the same host", func(t *testing.T) {
		h := setup(t)
		redirect(h, "/content/index.json", "http://"+strings.TrimPrefix(h.cs.URL, "https://")+"/content/index.json")
		refused(t, h)
	})
	t.Run("index redirected to another name for the same address", func(t *testing.T) {
		h := setup(t)
		redirect(h, "/content/index.json", strings.Replace(h.cs.URL, "127.0.0.1", "localhost", 1)+"/content/index.json")
		refused(t, h)
	})
	t.Run("detection redirected to another host is skipped", func(t *testing.T) {
		// A fresh state directory, so the file cannot come from the cache.
		f := newFixture(t)
		f.publish(1, threeDetections(t))
		h := hosts{f: f, cs: newContentServer(t, f.source), other: newContentServer(t, f.source), hits: &atomic.Int32{}}
		h.other.override = func(w http.ResponseWriter, r *http.Request) bool { h.hits.Add(1); return false }
		redirect(h, "/content/detections/PROVASET-TEST-0002.json", h.other.URL+"/content/detections/PROVASET-TEST-0002.json")

		set, err := f.pull(permissive(h))
		if err != nil {
			t.Fatalf("a redirected detection aborted the pull: %v", err)
		}
		if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0003"}) {
			t.Errorf("loaded %v", got)
		}
		if reason := skippedReason(set, "PROVASET-TEST-0002"); !strings.Contains(reason, "redirect to another host refused") {
			t.Errorf("skip reason %q", reason)
		}
		if n := h.hits.Load(); n != 0 {
			t.Errorf("%d requests reached the other host", n)
		}
		// A refused redirect is not retried.
		if n := h.cs.count("/content/detections/PROVASET-TEST-0002.json"); n != 1 {
			t.Errorf("the redirected file was requested %d times, want 1", n)
		}
	})
	t.Run("redirect on the same host is followed", func(t *testing.T) {
		h := setup(t)
		h.cs.override = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasPrefix(r.URL.Path, "/mirror/") {
				http.StripPrefix("/mirror/", http.FileServer(http.Dir(h.f.source))).ServeHTTP(w, r)
				return true
			}
			if r.URL.Path == "/content/index.json" {
				http.Redirect(w, r, "/mirror/index.json", http.StatusMovedPermanently)
				return true
			}
			return false
		}
		set, err := h.f.pull(permissive(h))
		if err != nil || set.Index.ContentVersion != 2 {
			t.Fatalf("same-host redirect: %v", err)
		}
		if h.cs.count("/mirror/index.json") != 1 {
			t.Error("the same-host redirect was not followed")
		}
	})
	t.Run("a redirect loop on the same host ends", func(t *testing.T) {
		h := setup(t)
		redirect(h, "/content/index.json", "/content/index.json")
		set, err := h.f.pull(permissive(h))
		if err == nil || set != nil {
			t.Fatalf("a redirect loop produced a set: %v", err)
		}
		if !errors.Is(err, errRedirectLoop) || errors.Is(err, ErrVerification) {
			t.Errorf("error %v, want the redirect limit", err)
		}
		if n := h.cs.count("/content/index.json"); n > httpMaxRedirects+2 {
			t.Errorf("the loop was followed %d times", n)
		}
	})
	t.Run("the caller's client is not modified", func(t *testing.T) {
		h := setup(t)
		client := h.cs.Client()
		client.CheckRedirect = nil
		client.Timeout = 0
		if _, err := h.f.pull(func(o *PullOptions) { o.Source = h.cs.URL + "/content"; o.HTTPClient = client }); err != nil {
			t.Fatal(err)
		}
		if client.CheckRedirect != nil || client.Timeout != 0 {
			t.Error("Pull changed the HTTP client it was given")
		}
	})
}

func TestNegativeUnsafeSourceURLs(t *testing.T) {
	t.Setenv(TokenEnv, testToken)
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	cs := newContentServer(t, f.source)
	host := strings.TrimPrefix(cs.URL, "https://")
	for name, src := range map[string]string{
		"plain http":            "http://" + host + "/content",
		"credentials in URL":    "https://user:hunter2@" + host + "/content",
		"user name in URL":      "https://token@" + host + "/content",
		"query string":          cs.URL + "/content?token=hunter2",
		"empty query":           cs.URL + "/content?",
		"fragment":              cs.URL + "/content#frag",
		"no host":               "https:///content",
		"upper-case plain http": "HTTP://" + host + "/content",
	} {
		t.Run(name, func(t *testing.T) {
			before := len(cs.seen())
			set, err := f.pull(func(o *PullOptions) { o.Source = src; o.HTTPClient = cs.Client() })
			if err == nil || set != nil {
				t.Fatalf("source %q was accepted", src)
			}
			if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), testToken) {
				t.Errorf("the error repeats a credential: %v", err)
			}
			if n := len(cs.seen()) - before; n != 0 {
				t.Errorf("%d requests were sent for a refused source", n)
			}
		})
	}
}

func TestNegativeUnusableToken(t *testing.T) {
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	cs := newContentServer(t, f.source)
	for name, tok := range map[string]string{
		"line break":   "abc\r\nX-Injected: 1",
		"space inside": "abc def",
		"non-ASCII":    "tok\u00e9n",
		"too long":     strings.Repeat("a", maxTokenBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(TokenEnv, tok)
			_, err := f.pull(viaHTTPS(cs))
			if err == nil {
				t.Fatal("the token was accepted")
			}
			if !strings.Contains(err.Error(), TokenEnv) || strings.Contains(err.Error(), tok) {
				t.Errorf("error %q must name the variable and not its value", err)
			}
			if len(cs.seen()) != 0 {
				t.Error("a request was sent with an unusable token")
			}
		})
	}
	// A directory source does not read the token at all.
	t.Setenv(TokenEnv, "abc def")
	if _, err := f.pull(); err != nil {
		t.Errorf("directory source with an unusable token in the environment: %v", err)
	}
}

func TestNegativeOversizedOverHTTPS(t *testing.T) {
	t.Setenv(TokenEnv, "")
	big := func(w http.ResponseWriter, n int, declare bool) {
		if declare {
			w.Header().Set("Content-Length", strconv.Itoa(n))
		}
		chunk := []byte(strings.Repeat(" ", 64<<10))
		flusher, _ := w.(http.Flusher)
		for sent := 0; sent < n; {
			m := min(len(chunk), n-sent)
			if _, err := w.Write(chunk[:m]); err != nil {
				return // the client stopped reading
			}
			sent += m
			if !declare && flusher != nil {
				flusher.Flush()
			}
		}
	}
	for name, declare := range map[string]bool{"declared length": true, "chunked, no length": false} {
		t.Run("index, "+name, func(t *testing.T) {
			f := withGoodV1(t)
			f.publish(2, threeDetections(t))
			cs := newContentServer(t, f.source)
			cs.override = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/content/index.json" {
					return false
				}
				big(w, model.MaxIndexBytes+1, declare)
				return true
			}
			f.rejectedPull(ErrTooLarge, viaHTTPS(cs))
		})
		t.Run("signature, "+name, func(t *testing.T) {
			f := withGoodV1(t)
			f.publish(2, threeDetections(t))
			cs := newContentServer(t, f.source)
			cs.override = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/content/index.json.sig" {
					return false
				}
				big(w, model.MaxSignatureBytes+1, declare)
				return true
			}
			f.rejectedPull(ErrTooLarge, viaHTTPS(cs))
		})
		t.Run("detection, "+name, func(t *testing.T) {
			f := newFixture(t)
			f.publish(1, threeDetections(t))
			cs := newContentServer(t, f.source)
			cs.override = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/content/detections/PROVASET-TEST-0003.json" {
					return false
				}
				big(w, model.MaxDetectionBytes+1, declare)
				return true
			}
			set := f.mustPull(viaHTTPS(cs))
			if len(set.Detections) != 2 || !strings.Contains(skippedReason(set, "PROVASET-TEST-0003"), "exceeds the size cap") {
				t.Errorf("loaded %v, skipped %+v", detectionIDs(set), set.Skipped)
			}
			if n := cs.count("/content/detections/PROVASET-TEST-0003.json"); n != 1 {
				t.Errorf("an oversized file was requested %d times, want 1", n)
			}
		})
	}
}

func TestHTTPSStatusHandling(t *testing.T) {
	t.Setenv(TokenEnv, "")
	status := func(cs *contentServer, path string, code int, times int) *atomic.Int32 {
		var n atomic.Int32
		cs.override = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != path {
				return false
			}
			if int(n.Add(1)) > times {
				return false
			}
			http.Error(w, "synthetic failure", code)
			return true
		}
		return &n
	}
	const forever = 1 << 30

	t.Run("signature 404 is a missing signature", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		cs := newContentServer(t, f.source)
		n := status(cs, "/content/index.json.sig", http.StatusNotFound, forever)
		f.rejectedPull(ErrMissingSignature, viaHTTPS(cs))
		if n.Load() != 1 {
			t.Errorf("a 404 was requested %d times, want 1", n.Load())
		}
	})
	t.Run("signature 503 is not a missing signature", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		cs := newContentServer(t, f.source)
		n := status(cs, "/content/index.json.sig", http.StatusServiceUnavailable, forever)
		before := f.snapshot()
		set, err := f.pull(viaHTTPS(cs))
		if err == nil || set != nil {
			t.Fatalf("set %v, error %v", set, err)
		}
		if errors.Is(err, ErrVerification) {
			t.Errorf("a server error is reported as a verification failure: %v", err)
		}
		if n.Load() != httpAttempts {
			t.Errorf("%d attempts, want %d", n.Load(), httpAttempts)
		}
		if f.snapshot() != before {
			t.Error("the state directory changed")
		}
	})
	t.Run("index 404 is a plain error", func(t *testing.T) {
		f := withGoodV1(t)
		cs := newContentServer(t, f.source)
		status(cs, "/content/index.json", http.StatusNotFound, forever)
		_, err := f.pull(viaHTTPS(cs))
		if err == nil || errors.Is(err, ErrVerification) {
			t.Errorf("error %v", err)
		}
	})
	t.Run("index 403 is not retried", func(t *testing.T) {
		f := withGoodV1(t)
		cs := newContentServer(t, f.source)
		n := status(cs, "/content/index.json", http.StatusForbidden, forever)
		if _, err := f.pull(viaHTTPS(cs)); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Errorf("error %v", err)
		}
		if n.Load() != 1 {
			t.Errorf("%d attempts, want 1", n.Load())
		}
	})
	t.Run("a passing failure is retried", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t))
		cs := newContentServer(t, f.source)
		n := status(cs, "/content/detections/PROVASET-TEST-0001.json", http.StatusBadGateway, httpAttempts-1)
		set := f.mustPull(viaHTTPS(cs))
		if len(set.Detections) != 3 {
			t.Errorf("loaded %v, skipped %+v", detectionIDs(set), set.Skipped)
		}
		if n.Load() != httpAttempts {
			t.Errorf("%d attempts, want %d", n.Load(), httpAttempts)
		}
	})
	t.Run("a detection that keeps failing is skipped, then fetched by the next pull", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t))
		cs := newContentServer(t, f.source)
		status(cs, "/content/detections/PROVASET-TEST-0001.json", http.StatusTooManyRequests, httpAttempts)
		set := f.mustPull(viaHTTPS(cs))
		if len(set.Detections) != 2 || !strings.Contains(skippedReason(set, "PROVASET-TEST-0001"), "fetch failed") ||
			!strings.Contains(skippedReason(set, "PROVASET-TEST-0001"), "HTTP 429") {
			t.Fatalf("first pull: loaded %v, skipped %+v", detectionIDs(set), set.Skipped)
		}
		set = f.mustPull(viaHTTPS(cs))
		if len(set.Detections) != 3 || len(set.Skipped) != 0 {
			t.Errorf("second pull: loaded %v, skipped %+v", detectionIDs(set), set.Skipped)
		}
	})
	// outage makes every detection request fail with 503, or only the ones
	// pick selects, and counts the requests it refused.
	outage := func(cs *contentServer, pick func(path string) bool) *atomic.Int32 {
		var n atomic.Int32
		cs.override = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/content/detections/") || (pick != nil && !pick(r.URL.Path)) {
				return false
			}
			n.Add(1)
			http.Error(w, "synthetic outage", http.StatusServiceUnavailable)
			return true
		}
		return &n
	}
	// eleven is version 2 of the usual set: the three detections of version
	// 1, which a pull finds in the state directory, and eight new ones.
	eleven := func(t *testing.T) map[string][]byte {
		dets := threeDetections(t)
		for i := 4; i <= 11; i++ {
			id := fmt.Sprintf("PROVASET-TEST-%04d", i)
			dets[id] = detectionBytes(t, id, nil)
		}
		return dets
	}
	t.Run("a source that stops answering ends the pull and changes nothing", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, eleven(t))
		cs := newContentServer(t, f.source)
		n := outage(cs, nil)
		before := f.snapshot()
		set, err := f.pull(viaHTTPS(cs))
		if err == nil || set != nil {
			t.Fatalf("the pull went on through an outage: set %v, error %v", set, err)
		}
		if !errors.Is(err, errSourceDown) || errors.Is(err, ErrVerification) {
			t.Errorf("error %v, want the outage error and not a verification failure", err)
		}
		if got, want := int(n.Load()), maxUnavailableStreak*httpAttempts; got != want {
			t.Errorf("%d detection requests before giving up, want %d", got, want)
		}
		if f.snapshot() != before {
			t.Error("the interrupted pull changed the state directory")
		}
		if v := f.activeVersion(); v != 1 {
			t.Errorf("active version %d, want 1", v)
		}
		// When the source is back the same pull completes.
		cs.override = nil
		if set := f.mustPull(viaHTTPS(cs)); set.Index.ContentVersion != 2 || len(set.Detections) != 11 {
			t.Errorf("after the outage: version %d, %d detections", set.Index.ContentVersion, len(set.Detections))
		}
	})
	t.Run("an outage on the first pull activates nothing", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, eleven(t))
		cs := newContentServer(t, f.source)
		outage(cs, nil)
		if set, err := f.pull(viaHTTPS(cs)); !errors.Is(err, errSourceDown) || set != nil {
			t.Fatalf("set %v, error %v", set, err)
		}
		if _, err := loadActive(f.state, f.now); !errors.Is(err, ErrNoContent) {
			t.Errorf("state after the interrupted first pull: %v, want ErrNoContent", err)
		}
	})
	t.Run("scattered failures are skips and do not end the pull", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, eleven(t))
		cs := newContentServer(t, f.source)
		// Every second new detection fails. No run reaches the limit.
		failing := map[string]bool{}
		for _, i := range []int{4, 6, 8, 10} {
			failing[fmt.Sprintf("/content/detections/PROVASET-TEST-%04d.json", i)] = true
		}
		outage(cs, func(path string) bool { return failing[path] })
		set, err := f.pull(viaHTTPS(cs))
		if err != nil {
			t.Fatalf("scattered failures ended the pull: %v", err)
		}
		if len(set.Detections) != 7 || len(set.Skipped) != 4 || set.Index.ContentVersion != 2 {
			t.Errorf("version %d: %d loaded, %d skipped", set.Index.ContentVersion, len(set.Detections), len(set.Skipped))
		}
		for _, s := range set.Skipped {
			if !strings.Contains(s.Reason, "fetch failed") || !strings.Contains(s.Reason, "HTTP 503") {
				t.Errorf("%s: skip reason %q", s.ID, s.Reason)
			}
		}
	})
	t.Run("missing files are not an outage", func(t *testing.T) {
		// Eight files in a row are absent (404). The source answers, so
		// each one is a skip and the pull completes.
		f := withGoodV1(t)
		dets := eleven(t)
		f.publish(2, dets)
		for i := 4; i <= 11; i++ {
			if err := os.Remove(filepath.Join(f.source, detectionsDirName, fmt.Sprintf("PROVASET-TEST-%04d.json", i))); err != nil {
				t.Fatal(err)
			}
		}
		cs := newContentServer(t, f.source)
		set, err := f.pull(viaHTTPS(cs))
		if err != nil || len(set.Detections) != 3 || len(set.Skipped) != 8 {
			t.Fatalf("set %+v, error %v", set, err)
		}
	})
	t.Run("a server that does not answer", func(t *testing.T) {
		f := withGoodV1(t)
		cs := newContentServer(t, f.source)
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		cs.override = func(w http.ResponseWriter, r *http.Request) bool {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return true
		}
		client := cs.Client()
		client.Timeout = 100 * time.Millisecond
		start := time.Now()
		_, err := f.pull(func(o *PullOptions) { o.Source = cs.URL + "/content"; o.HTTPClient = client })
		if err == nil || errors.Is(err, ErrVerification) {
			t.Errorf("error %v", err)
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("the pull took %s", took)
		}
		if v := f.activeVersion(); v != 1 {
			t.Errorf("active version %d", v)
		}
	})
}

func TestDefaultHTTPClientHasTimeouts(t *testing.T) {
	t.Setenv(TokenEnv, "")
	s, err := newHTTPSource("https://example.com/content/", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if s.client.Timeout != httpRequestTimeout || s.client.CheckRedirect == nil || s.ownTransport == nil {
		t.Errorf("default client: timeout %s, redirect policy set %v", s.client.Timeout, s.client.CheckRedirect != nil)
	}
	if s.ownTransport.ResponseHeaderTimeout == 0 || s.ownTransport.TLSHandshakeTimeout == 0 || s.ownTransport.MaxResponseHeaderBytes == 0 {
		t.Errorf("default transport has an unbounded phase: %+v", s.ownTransport)
	}
	if got := s.String(); got != "https://example.com/content/" {
		t.Errorf("source text %q", got)
	}
}

func TestCheckSource(t *testing.T) {
	for _, src := range []string{
		"/content", "content", "./content", "file:///srv/content", "https://raw.example.com/o/r/main/content", " https://example.com ",
	} {
		if err := CheckSource(src); err != nil {
			t.Errorf("CheckSource(%q) = %v", src, err)
		}
	}
	for _, src := range []string{
		"", "  ", "http://example.com/content", "ftp://example.com/content", "file://otherhost/srv/content", "file:relative",
		"https://", "https://example.com/content?x=1", "https://example.com/content#x",
		"https://user:hunter2@example.com/content", "http://user:hunter2@example.com/content", "https://user:hunter2@exa mple.com/", "s3://user:hunter2@bucket",
	} {
		err := CheckSource(src)
		if err == nil {
			t.Errorf("CheckSource(%q) accepted it", src)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("CheckSource repeats a credential: %v", err)
		}
	}
}
