package content

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"provaset/internal/model"
)

// Limits and defaults for https sources.
const (
	httpRequestTimeout  = 60 * time.Second // one request, body included
	httpHeaderTimeout   = 30 * time.Second
	httpMaxHeaderBytes  = 64 << 10
	httpMaxRedirects    = 3 // same-host redirects followed per request
	httpAttempts        = 3 // tries per file for network errors, 429 and 5xx
	maxTokenBytes       = 4096
	maxSourceTextLength = 2048 // report schema limit for content.source
)

// httpBackoff is the wait before the second try of a request. The third try
// waits twice as long. Tests shorten it.
var httpBackoff = 500 * time.Millisecond

var (
	// errTooBig: a file is larger than the cap it was read with.
	errTooBig = errors.New("file is larger than its size cap")
	// errRedirect: the server answered with a redirect to another host.
	errRedirect = errors.New("redirect to another host refused")
	// errRedirectLoop: more same-host redirects than httpMaxRedirects.
	errRedirectLoop = errors.New("too many redirects")
	// errUnavailable: the source did not answer, or answered that it cannot
	// serve right now (network error, timeout, HTTP 429 or 5xx), and the
	// retries did not help. It says something about the source, not about
	// the file that was asked for.
	errUnavailable = errors.New("the source is not answering")
)

// source reads the files of one content base by their relative path.
type source interface {
	// fetch returns the whole file at rel, which is slash-separated and
	// relative to the base. It never returns more than max bytes: a larger
	// file fails with errTooBig and no partial data. A file that does not
	// exist fails with an error that matches fs.ErrNotExist.
	fetch(ctx context.Context, rel string, max int64) ([]byte, error)
	// String names the source for Set.Source. It never holds a credential.
	String() string
	close()
}

var schemePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// openSource picks the source type from the text of PullOptions.Source.
func openSource(raw string, client *http.Client) (source, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("content source is empty")
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "https://"):
		return newHTTPSource(s, client)
	case strings.HasPrefix(lower, "http://"):
		return nil, errors.New("content source: plain http is not accepted, use an https URL, a file URL or a directory")
	case strings.HasPrefix(lower, "file:"):
		p, err := fileURLPath(s)
		if err != nil {
			return nil, err
		}
		return newDirSource(p)
	case schemePattern.MatchString(s):
		return nil, fmt.Errorf("content source: scheme %q is not supported, use https, file or a directory", s[:strings.Index(s, "://")])
	default:
		return newDirSource(s)
	}
}

// SourceDir returns the directory of a source that is one. ok is false for a
// source with an https address and for one with a mistake.
func SourceDir(raw string) (dir string, ok bool) {
	s := strings.TrimSpace(raw)
	switch {
	case s == "":
		return "", false
	case strings.HasPrefix(strings.ToLower(s), "file:"):
		p, err := fileURLPath(s)
		return p, err == nil
	case schemePattern.MatchString(s):
		return "", false
	}
	return s, true
}

// CheckSource checks the form of a content source without fetching anything
// or looking at a directory. A caller that pulls later can refuse a source
// that can never work at the start. Error text never repeats a URL that
// carries credentials.
func CheckSource(raw string) error {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	if s != "" && !strings.HasPrefix(lower, "file:") && !schemePattern.MatchString(s) {
		return nil // a directory path, which may be mounted later
	}
	if strings.HasPrefix(lower, "file:") {
		_, err := fileURLPath(s)
		return err
	}
	src, err := openSource(s, nil) // an https source connects on its first fetch
	if err != nil {
		return err
	}
	src.close()
	return nil
}

// fileURLPath turns file:///abs/path or file://localhost/abs/path into a
// local path.
func fileURLPath(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" {
		return "", errors.New("content source: not a valid file URL")
	}
	if u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("content source: a file URL has the form file:///absolute/path")
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", fmt.Errorf("content source: a file URL cannot name the host %q", clip(u.Host, 80))
	}
	p := u.Path
	if !strings.HasPrefix(p, "/") {
		return "", errors.New("content source: a file URL has the form file:///absolute/path")
	}
	if runtime.GOOS == "windows" && len(p) >= 3 && p[2] == ':' {
		p = p[1:] // "/C:/content" is "C:/content"
	}
	return filepath.FromSlash(p), nil
}

// dirSource reads a content directory. Every read goes through an os.Root,
// so no relative path and no symbolic link can reach a file outside it.
type dirSource struct {
	path string
	root *os.Root
}

func newDirSource(p string) (*dirSource, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("content source %s: %w", abs, err)
	}
	return &dirSource{path: abs, root: root}, nil
}

func (d *dirSource) fetch(ctx context.Context, rel string, max int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return readRootFile(d.root, rel, max)
}

func (d *dirSource) String() string { return clip(d.path, maxSourceTextLength) }

func (d *dirSource) close() { _ = d.root.Close() }

// readRootFile reads a regular file below root. It refuses a path that is
// not safeRelPath, anything that is not a regular file (so a FIFO or device
// cannot block or flood the reader) and a file larger than max.
func readRootFile(root *os.Root, rel string, max int64) ([]byte, error) {
	if !safeRelPath(rel) {
		return nil, fmt.Errorf("path %q is not a safe relative path", clip(rel, 120))
	}
	name := filepath.FromSlash(rel)
	fi, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", rel)
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%s: %w (%d bytes, cap %d)", rel, errTooBig, fi.Size(), max)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err = f.Stat(); err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", rel)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: %w (cap %d)", rel, errTooBig, max)
	}
	return data, nil
}

// httpSource reads a content base over https.
type httpSource struct {
	base    *url.URL
	client  *http.Client
	token   string
	backoff time.Duration
	// ownTransport is closed when the pull ends. Nil when the caller gave
	// the client.
	ownTransport *http.Transport
}

func newHTTPSource(raw string, client *http.Client) (*httpSource, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// The parse error can quote the URL, which may hold a credential.
		return nil, errors.New("content source: not a valid URL")
	}
	if u.Scheme != "https" {
		return nil, errors.New("content source: only https URLs are accepted")
	}
	if u.User != nil {
		return nil, fmt.Errorf("content source: a URL must not carry credentials, set %s instead", TokenEnv)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("content source: a URL must not have a query or a fragment")
	}
	if u.Hostname() == "" || u.Opaque != "" {
		return nil, errors.New("content source: the URL has no host")
	}
	token, err := readToken()
	if err != nil {
		return nil, err
	}
	s := &httpSource{base: u, token: token, backoff: httpBackoff}
	if client != nil {
		c := *client // shallow copy: the caller's client is not modified
		s.client = &c
	} else {
		tr := newTransport()
		s.ownTransport = tr
		s.client = &http.Client{Transport: tr}
	}
	if s.client.Timeout == 0 {
		s.client.Timeout = httpRequestTimeout
	}
	s.client.Jar = nil
	s.client.CheckRedirect = s.checkRedirect
	return s, nil
}

// newTransport is the default transport with timeouts for every phase. It
// honours the proxy settings of the environment.
func newTransport() *http.Transport {
	var tr *http.Transport
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = def.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	tr.TLSHandshakeTimeout = 10 * time.Second
	tr.ResponseHeaderTimeout = httpHeaderTimeout
	tr.MaxResponseHeaderBytes = httpMaxHeaderBytes
	return tr
}

// readToken reads the optional bearer token. The value is never echoed.
func readToken() (string, error) {
	tok := strings.TrimSpace(os.Getenv(TokenEnv))
	if tok == "" {
		return "", nil
	}
	if len(tok) > maxTokenBytes {
		return "", fmt.Errorf("%s is longer than %d bytes", TokenEnv, maxTokenBytes)
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] > 0x7e {
			return "", fmt.Errorf("%s holds a character that cannot be sent in a header", TokenEnv)
		}
	}
	return tok, nil
}

// sameOrigin reports whether u is on the scheme, host and port of the base.
func (s *httpSource) sameOrigin(u *url.URL) bool {
	return u.Scheme == s.base.Scheme &&
		strings.EqualFold(u.Hostname(), s.base.Hostname()) &&
		effectivePort(u) == effectivePort(s.base)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// checkRedirect is the redirect policy of every https source: follow a
// redirect only when it stays on the same scheme, host and port, and only a
// few times. A redirect anywhere else is refused before any request is sent
// there, so neither the token nor the request reaches another host.
func (s *httpSource) checkRedirect(req *http.Request, via []*http.Request) error {
	if !s.sameOrigin(req.URL) {
		return fmt.Errorf("%w: %s", errRedirect, clip(req.URL.Host, 120))
	}
	if len(via) > httpMaxRedirects {
		return fmt.Errorf("%w: more than %d", errRedirectLoop, httpMaxRedirects)
	}
	return nil
}

func (s *httpSource) String() string { return clip(s.base.String(), maxSourceTextLength) }

func (s *httpSource) close() {
	if s.ownTransport != nil {
		s.ownTransport.CloseIdleConnections()
	}
}

func (s *httpSource) fetch(ctx context.Context, rel string, max int64) ([]byte, error) {
	if !safeRelPath(rel) {
		return nil, fmt.Errorf("path %q is not a safe relative path", clip(rel, 120))
	}
	u := s.base.JoinPath(strings.Split(rel, "/")...)
	if !s.sameOrigin(u) {
		return nil, fmt.Errorf("%s resolves outside the content source", rel)
	}
	var last error
	for attempt := 1; ; attempt++ {
		data, retry, err := s.get(ctx, u, rel, max)
		if err == nil {
			return data, nil
		}
		last = err
		if !retry || attempt >= httpAttempts || ctx.Err() != nil {
			break
		}
		wait := time.NewTimer(time.Duration(attempt) * s.backoff)
		select {
		case <-ctx.Done():
			wait.Stop()
			return nil, ctx.Err()
		case <-wait.C:
		}
	}
	return nil, last
}

// get performs one GET. retry is true for failures worth another try.
func (s *httpSource) get(ctx context.Context, u *url.URL, rel string, max int64) (data []byte, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, false, fmt.Errorf("%s: cannot build the request", rel)
	}
	req.Header.Set("User-Agent", "provaset/"+model.EngineVersion)
	req.Header.Set("Accept", "application/json, */*;q=0.1")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		// A refused redirect is a decision, not a passing failure: it is
		// not retried.
		for _, refusal := range []error{errRedirect, errRedirectLoop} {
			if errors.Is(err, refusal) {
				return nil, false, fmt.Errorf("%s: %w", rel, refusal)
			}
		}
		return nil, true, fmt.Errorf("%s: %s: %w", rel, s.redact(err.Error()), errUnavailable)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, false, fmt.Errorf("%s: HTTP %d: %w", rel, resp.StatusCode, fs.ErrNotExist)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, true, fmt.Errorf("%s: HTTP %d: %w", rel, resp.StatusCode, errUnavailable)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, false, fmt.Errorf("%s: HTTP %d: redirect without a usable location", rel, resp.StatusCode)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		hint := "the source needs a token in " + TokenEnv
		if s.token != "" {
			hint = "the source refused the token in " + TokenEnv
		}
		return nil, false, fmt.Errorf("%s: HTTP %d: %s", rel, resp.StatusCode, hint)
	default:
		return nil, false, fmt.Errorf("%s: HTTP %d", rel, resp.StatusCode)
	}
	if resp.ContentLength > max {
		return nil, false, fmt.Errorf("%s: %w (%d bytes, cap %d)", rel, errTooBig, resp.ContentLength, max)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, true, fmt.Errorf("%s: %s: %w", rel, s.redact(err.Error()), errUnavailable)
	}
	if int64(len(data)) > max {
		return nil, false, fmt.Errorf("%s: %w (cap %d)", rel, errTooBig, max)
	}
	return data, false, nil
}

// redact removes the token from text, should a library ever echo it, and
// bounds the text.
func (s *httpSource) redact(text string) string {
	if s.token != "" {
		text = strings.ReplaceAll(text, s.token, "[redacted]")
	}
	return clip(text, 300)
}
