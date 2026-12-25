package console

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
)

// buffer is a log that several goroutines write.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// running is a console that runs in the test.
type running struct {
	*Console
	addr   string
	log    *buffer
	notice *buffer
	stop   context.CancelFunc
	done   chan error
	client *http.Client
}

// short are limits that a test can wait for.
var short = limits{header: time.Second, web: 2 * time.Second, workers: time.Second}

func run(t *testing.T, cfg *Config, change func(*parts)) *running {
	t.Helper()
	r := &running{log: &buffer{}, notice: &buffer{}, done: make(chan error, 1)}
	c, err := New(context.Background(), cfg, Options{Log: slog.New(slog.NewTextHandler(r.log, nil)), Notice: r.notice, change: change, limits: short,
		listen: func(string, string) (net.Listener, error) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				r.addr = ln.Addr().String()
			}
			return ln, err
		}})
	if err != nil {
		t.Fatal(err)
	}
	r.Console = c
	t.Cleanup(func() { c.Close() })
	roots := x509.NewCertPool()
	if c.cert != nil {
		roots.AddCert(c.cert.Leaf)
	}
	r.client = &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: cfg.Server.PublicURL.Hostname()}, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, stop := context.WithCancel(context.Background())
	r.stop = stop
	started := make(chan struct{})
	go func() {
		close(started)
		r.done <- c.Run(ctx)
	}()
	<-started
	t.Cleanup(stop)
	for range 200 {
		if resp, err := r.get("/healthz"); err == nil {
			resp.Body.Close()
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the console does not answer. Log:\n%s", r.log)
	return nil
}

func (r *running) get(path string) (*http.Response, error) {
	scheme := "https"
	if r.tls == nil {
		scheme = "http"
	}
	if !strings.Contains(r.notice.String(), "is ready") {
		return nil, errors.New("not listening yet")
	}
	req, err := http.NewRequest("GET", scheme+"://"+r.addr+path, nil)
	if err != nil {
		return nil, err
	}
	req.Host = r.cfg.Server.PublicURL.Host
	return r.client.Do(req)
}

func (r *running) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(15 * time.Second):
		t.Fatalf("the console does not stop. Log:\n%s", r.log)
		return nil
	}
}

func TestServe(t *testing.T) {
	_, cfg := environment(t)
	r := run(t, cfg, nil)
	resp, err := r.get("/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "ok\n" || resp.ProtoMajor != 2 || resp.TLS.Version < tls.VersionTLS12 {
		t.Errorf("health: %d %q over HTTP/%d", resp.StatusCode, body, resp.ProtoMajor)
	}
	if resp.Header.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS with a self-signed certificate would lock users out")
	}
	// Until the login is built, everything else says so and gives nothing away.
	for _, path := range []string{"/", "/login", "/setup", "/findings", "/api/v1/machines"} {
		resp, err := r.get(path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 501 {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
	if fi, err := os.Stat(cfg.DataDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("data directory: %v %v", fi, err)
	}
	if n := r.notice.String(); !strings.Contains(n, "Provaset") || !strings.Contains(n, "https://localhost:8443") || !strings.Contains(n, fingerprint(*r.cert)) {
		t.Errorf("notice: %s", n)
	}
	if !strings.Contains(r.log.String(), "this build is not complete") {
		t.Error("the log does not say that parts are missing")
	}

	// A second console on the same data directory is refused.
	if _, err := New(context.Background(), cfg, Options{}); err == nil || !strings.Contains(err.Error(), "another console is running") {
		t.Errorf("second console: %v", err)
	}
	r.stop()
	if err := r.wait(t); err != nil {
		t.Errorf("a normal end returns %v", err)
	}
	if err := r.Close(); err != nil {
		t.Error(err)
	}
	c, err := New(context.Background(), cfg, Options{})
	if err != nil {
		t.Fatalf("after the end the directory is free: %v", err)
	}
	c.Close()
	if err := c.Close(); err != nil {
		t.Errorf("closing twice: %v", err)
	}
}

func TestPlainHTTPOnThisMachine(t *testing.T) {
	_, cfg := environment(t)
	cfg.Server.PublicURL.Scheme = "http"
	r := run(t, cfg, nil)
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "tls")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a certificate was made: %v", err)
	}
	if strings.Contains(r.notice.String(), "fingerprint") {
		t.Error("the notice talks about a certificate")
	}
}

type fakeSetup struct {
	core.UnimplementedSetup
	token string
	err   error
}

func (f fakeSetup) Needed(context.Context) (bool, error)  { return f.token != "", nil }
func (f fakeSetup) Begin(context.Context) (string, error) { return f.token, f.err }

func TestSetupTokenIsPrinted(t *testing.T) {
	_, cfg := environment(t)
	r := run(t, cfg, func(p *parts) { p.services.Setup = fakeSetup{token: "one-time-token"} })
	if n := r.notice.String(); !strings.Contains(n, "https://localhost:8443/setup") || !strings.Contains(n, "one-time-token") {
		t.Errorf("notice: %s", n)
	}
	if strings.Contains(r.log.String(), "one-time-token") {
		t.Error("the token is in the log")
	}
	r.stop()
	r.wait(t)
	r.Close()

	c, err := New(context.Background(), cfg, Options{change: func(p *parts) { p.services.Setup = fakeSetup{err: errors.New("no random numbers")} },
		listen: func(string, string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "no random numbers") {
		t.Errorf("a failed setup: %v", err)
	}
}

// fakeWorker records when it starts and stops.
type fakeWorker struct {
	name string
	run  func(ctx context.Context) error
}

func (f fakeWorker) Name() string                  { return f.name }
func (f fakeWorker) Run(ctx context.Context) error { return f.run(ctx) }

// TestOrderlyEnd: a request in progress is finished first, then the workers
// stop in reverse order, and the store is open until all of them have.
func TestOrderlyEnd(t *testing.T) {
	_, cfg := environment(t)
	var mu sync.Mutex
	var order []string
	note := func(s string) { mu.Lock(); defer mu.Unlock(); order = append(order, s) }
	var st *store.Store
	worker := func(name string) core.Worker {
		return fakeWorker{name, func(ctx context.Context) error {
			<-ctx.Done()
			if err := st.Ping(context.Background()); err != nil {
				t.Errorf("%s: the store is closed already: %v", name, err)
			}
			note(name)
			return nil
		}}
	}
	inHandler, release := make(chan struct{}), make(chan struct{})
	r := run(t, cfg, func(p *parts) {
		p.workers = []core.Worker{worker("engine"), worker("scheduler")}
		p.services.Setup = slowSetup{func() {
			close(inHandler)
			<-release
			note("request")
		}}
	})
	st = r.store
	answer := make(chan int, 1)
	go func() {
		resp, err := r.get("/login")
		if err != nil {
			answer <- 0
			return
		}
		resp.Body.Close()
		answer <- resp.StatusCode
	}()
	<-inHandler
	r.stop()
	time.Sleep(100 * time.Millisecond)
	if resp, err := net.DialTimeout("tcp", r.addr, time.Second); err == nil {
		resp.Close()
		t.Error("a console that stops still takes connections")
	}
	close(release)
	if code := <-answer; code != 501 {
		t.Errorf("the request in progress got status %d", code)
	}
	if err := r.wait(t); err != nil {
		t.Error(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(order, " "); got != "request scheduler engine" {
		t.Errorf("order: %s", got)
	}
}

type slowSetup struct{ wait func() }

func (s slowSetup) Begin(context.Context) (string, error) { return "", nil }
func (s slowSetup) Needed(context.Context) (bool, error)  { s.wait(); return false, nil }
func (s slowSetup) CreateAdmin(context.Context, core.SetupRequest, core.Client) (core.SignIn, error) {
	return core.SignIn{}, nil
}

// TestWorkerFails: a worker that ends by itself ends the console with an
// error, and the others still stop in order.
func TestWorkerFails(t *testing.T) {
	for name, tc := range map[string]struct {
		run  func(ctx context.Context) error
		want string
	}{
		"error":  {func(context.Context) error { return errors.New("disk full") }, "the worker bad stopped: disk full"},
		"panic":  {func(context.Context) error { panic("oh") }, "panic: oh"},
		"silent": {func(context.Context) error { return nil }, "it returned before the console ended"},
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg := environment(t)
			stopped := false
			release := make(chan struct{})
			r := run(t, cfg, func(p *parts) {
				p.workers = []core.Worker{
					fakeWorker{"good", func(ctx context.Context) error { <-ctx.Done(); stopped = true; return nil }},
					fakeWorker{"bad", func(ctx context.Context) error { <-release; return tc.run(ctx) }},
				}
			})
			close(release)
			if err := r.wait(t); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if !stopped {
				t.Error("the other worker was not stopped")
			}
		})
	}
}

// TestWorkerHangs: a worker that ignores the end does not keep the process.
func TestWorkerHangs(t *testing.T) {
	_, cfg := environment(t)
	release := make(chan struct{})
	defer close(release)
	r := run(t, cfg, func(p *parts) {
		p.workers = []core.Worker{fakeWorker{"stuck", func(context.Context) error { <-release; return nil }}}
	})
	begin := time.Now()
	r.stop()
	if err := r.wait(t); err == nil || !strings.Contains(err.Error(), "stuck did not stop in time") {
		t.Errorf("got %v", err)
	}
	if took := time.Since(begin); took < short.workers || took > short.web+short.workers {
		t.Errorf("took %s", took)
	}
}

func TestListenFails(t *testing.T) {
	_, cfg := environment(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg.Server.Listen = ln.Addr().String()
	c, err := New(context.Background(), cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Errorf("got %v", err)
	}
}

func TestCertificate(t *testing.T) {
	_, cfg := environment(t)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Aliases = []string{"Scan.example.com:9000", "10.0.0.5", "[2001:db8::1]"}
	now := time.Now()
	load := func(now time.Time) string {
		t.Helper()
		cert, selfSigned, err := certificate(cfg, now)
		if err != nil || !selfSigned {
			t.Fatal(selfSigned, err)
		}
		for _, name := range []string{"localhost", "scan.example.com", "10.0.0.5", "2001:db8::1"} {
			if err := cert.Leaf.VerifyHostname(name); err != nil {
				t.Error(err)
			}
		}
		if cert.Leaf.IsCA {
			t.Error("the certificate can sign others")
		}
		return fingerprint(cert)
	}
	first := load(now)
	if len(first) != 95 || strings.Count(first, ":") != 31 {
		t.Errorf("fingerprint %s", first)
	}
	if fi, err := os.Stat(filepath.Join(cfg.DataDir, "tls", "self-signed.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("key file: %v %v", fi, err)
	}
	if load(now.Add(300*24*time.Hour)) != first {
		t.Error("a start made a new certificate although the old one is good")
	}
	second := load(now.Add(380 * 24 * time.Hour))
	if second == first {
		t.Error("a certificate that runs out was not replaced")
	}
	cfg.Server.Aliases = append(cfg.Server.Aliases, "new.example.com")
	if load(now.Add(380*24*time.Hour)) == second {
		t.Error("a new name is not in the certificate")
	}

	// A certificate from files is used as it is.
	cfg.Server.CertFile, cfg.Server.KeyFile = filepath.Join(cfg.DataDir, "tls", "self-signed.crt"), filepath.Join(cfg.DataDir, "tls", "self-signed.key")
	if _, selfSigned, err := certificate(cfg, now); selfSigned || err != nil {
		t.Errorf("configured certificate: %v %v", selfSigned, err)
	}
	// A damaged pair is not replaced in silence.
	cfg.Server.CertFile, cfg.Server.KeyFile = "", ""
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "tls", "self-signed.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := certificate(cfg, now); err == nil || !strings.Contains(err.Error(), "Delete") {
		t.Errorf("damaged key: %v", err)
	}
}

func TestSubcommands(t *testing.T) {
	dir, cfg := environment(t)
	ctx := context.Background()
	if err := Backup(ctx, cfg, filepath.Join(dir, "early.db")); err == nil || !strings.Contains(err.Error(), "no database") {
		t.Errorf("backup before the first start: %v", err)
	}
	if _, err := ResetPassword(ctx, cfg, Options{}, "anna"); !errors.Is(err, core.ErrNotImplemented) {
		t.Errorf("reset-password: %v", err)
	}
	newKey := filepath.Join(dir, "new.key")
	if err := os.WriteFile(newKey, NewMasterKey(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RotateMasterKey(ctx, cfg, Options{}, newKey); err == nil || !strings.Contains(err.Error(), "can be read or changed by others") {
		t.Errorf("a new key that everybody can read: %v", err)
	}
	if err := os.Chmod(newKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RotateMasterKey(ctx, cfg, Options{}, newKey); !errors.Is(err, core.ErrNotImplemented) {
		t.Errorf("rotate-master-key: %v", err)
	}

	r := run(t, cfg, nil)
	// Next to a running console: a backup and a password reset work, a
	// rotation does not.
	if err := Backup(ctx, cfg, filepath.Join(dir, "copy.db")); err != nil {
		t.Error(err)
	}
	if _, err := ResetPassword(ctx, cfg, Options{}, "anna"); !errors.Is(err, core.ErrNotImplemented) {
		t.Errorf("reset-password next to a running console: %v", err)
	}
	if _, err := RotateMasterKey(ctx, cfg, Options{}, newKey); err == nil || !strings.Contains(err.Error(), "another console is running") {
		t.Errorf("rotation next to a running console: %v", err)
	}
	r.stop()
	r.wait(t)
	s, err := store.Open(ctx, filepath.Join(dir, "copy.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func TestLimitsFitIntoADockerStop(t *testing.T) {
	if defaultLimits.web+defaultLimits.workers >= 10*time.Second {
		t.Error("Docker would kill the console before it has ended")
	}
}

// TestSlowHeaders: a client that sends its header byte by byte is cut off.
func TestSlowHeaders(t *testing.T) {
	_, cfg := environment(t)
	cfg.Server.PublicURL.Scheme = "http"
	r := run(t, cfg, nil)
	conn, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "GET /healthz HTTP/1.1\r\n")
	conn.SetReadDeadline(time.Now().Add(short.header + 5*time.Second))
	begin := time.Now()
	line, err := bufio.NewReader(conn).ReadString('\n')
	if took := time.Since(begin); err == nil && !strings.Contains(line, "408") || took > short.header+2*time.Second {
		t.Errorf("after %s: %q %v", took, line, err)
	}
}
