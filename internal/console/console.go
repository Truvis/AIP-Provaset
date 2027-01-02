package console

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/logs"
	"provaset/internal/console/store"
	"provaset/internal/console/web"
	"provaset/internal/vercmp"
)

// Limits of the HTTP server. A handler that needs longer to write, for
// example for a download, moves its own deadline with
// http.ResponseController.
const (
	readTimeout    = time.Minute
	writeTimeout   = 2 * time.Minute
	idleTimeout    = 2 * time.Minute
	maxHeaderBytes = 64 << 10
)

// limits are the times that tests shorten.
type limits struct {
	// header is how long a client may take to send its request header.
	header time.Duration
	// web and workers are how long the end may take. Docker kills a container
	// 10 seconds after it asked it to stop, so both together stay below that.
	web, workers time.Duration
}

var defaultLimits = limits{header: 10 * time.Second, web: 4 * time.Second, workers: 5 * time.Second}

// Options are the parts of the process that New needs besides the
// configuration.
type Options struct {
	// Log gets what happens, one line each. Nil drops it.
	Log *slog.Logger
	// Notice gets the few lines that a person has to read at start: the
	// address, the fingerprint of a self-signed certificate and the setup
	// token. It is standard error. Nil drops them.
	Notice io.Writer
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	// listen replaces net.Listen in tests of this package.
	listen func(network, address string) (net.Listener, error)
	// change replaces parts in tests of this package.
	change func(*parts)
	// limits replaces defaultLimits in tests of this package.
	limits limits
}

// Console is a console that is ready to run.
type Console struct {
	cfg   *Config
	opts  Options
	log   *slog.Logger
	lock  *os.File
	store *store.Store
	parts parts
	web   *web.Server
	tls   *tls.Config // nil for plain HTTP
	// cert is set for a self-signed certificate: its fingerprint is printed.
	cert *tls.Certificate
	// lines are the last ones of the log, for an admin in the browser.
	lines *logs.Ring
}

// New checks the environment, takes the data directory, opens the database
// and builds every part. It listens nowhere yet. The caller calls Close when
// it is done, also after Run.
func New(ctx context.Context, cfg *Config, opts Options) (_ *Console, err error) {
	c, err := open(ctx, cfg, opts, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			c.Close()
		}
	}()
	if !cfg.Server.PlainHTTP() {
		cert, selfSigned, err := certificate(cfg, c.opts.Now())
		if err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
		c.tls = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		if selfSigned {
			c.cert = &cert
		}
	}
	c.web, err = web.New(web.Options{
		Services: c.parts.services, PublicURL: cfg.Server.PublicURL, Aliases: cfg.Server.Aliases,
		BehindProxy: cfg.Server.BehindProxy, TrustedProxies: cfg.Server.TrustedProxies,
		HSTS:   c.tls != nil && c.cert == nil,
		Health: c.store.Ping, Log: c.log, Now: c.opts.Now,
		IdleLimit: cfg.Auth.IdleLimit, SessionLimit: cfg.Auth.AbsoluteLimit, RequireTOTP: cfg.Auth.RequireTOTP, NotificationsOff: len(cfg.Network.Notification) == 0, Deployed: cfg.Deployed(),
		ReportDays: int(cfg.Retention.Reports / (24 * time.Hour)), AuditDays: int(cfg.Retention.Audit / (24 * time.Hour)), ScanReportDays: int(cfg.Retention.ScanReports / (24 * time.Hour)),
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// open is the part of New that the subcommands share: environment, lock,
// database and services. With alone false it does not need the data directory
// for itself, so it works next to a running console.
func open(ctx context.Context, cfg *Config, opts Options, alone bool) (_ *Console, err error) {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Notice == nil {
		opts.Notice = io.Discard
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.listen == nil {
		opts.listen = net.Listen
	}
	if opts.limits == (limits{}) {
		opts.limits = defaultLimits
	}
	c := &Console{cfg: cfg, opts: opts, lines: logs.NewRing(opts.Now())}
	c.log = slog.New(c.lines.Handler(opts.Log.Handler()))
	defer func() {
		if err != nil {
			c.Close()
		}
	}()
	if alone { // a subcommand beside a running console makes no key
		made, err := cfg.firstKey()
		if err != nil {
			return nil, err
		}
		if made {
			fmt.Fprintln(opts.Notice, keyNotice(cfg.MasterKeyFile))
		}
	}
	warnings, err := cfg.CheckEnvironment()
	for _, w := range warnings {
		c.log.Warn(w)
	}
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data_dir: %w", err)
	}
	if alone {
		if err := c.takeDataDir(); err != nil {
			return nil, err
		}
	}
	if c.store, err = store.Open(ctx, cfg.DatabaseFile(), store.Options{Now: opts.Now, Compare: vercmp.OfUpdates}); err != nil {
		return nil, err
	}
	if from, to, ok := c.store.Brought(); ok {
		c.log.Info("the database was brought to this version. An older one cannot open it any more, only a backup from before", "schema_before", from, "schema", to)
	}
	if alone {
		if err := c.givenKey(ctx); err != nil {
			return nil, err
		}
		if err := cfg.noteKey(); err != nil {
			return nil, fmt.Errorf("data_dir: %w", err)
		}
	}
	if c.parts, err = c.wire(ctx); err != nil {
		return nil, err
	}
	if opts.change != nil {
		opts.change(&c.parts)
	}
	return c, nil
}

// takeDataDir makes sure that one console uses the data directory. Two would
// both run every schedule.
func (c *Console) takeDataDir() error {
	f, err := os.OpenFile(filepath.Join(c.cfg.DataDir, "console.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("data_dir: %w", err)
	}
	c.lock = f
	switch ok, err := tryLock(f); {
	case err != nil:
		return fmt.Errorf("data_dir: %w", err)
	case !ok:
		return fmt.Errorf("another console is running on the data directory %s", c.cfg.DataDir)
	}
	return nil
}

// Close releases the database and the data directory.
func (c *Console) Close() error {
	var err error
	if c.store != nil {
		err = c.store.Close()
		c.store = nil
	}
	if c.lock != nil {
		c.lock.Close() // drops the lock
		c.lock = nil
	}
	return err
}

// noteRestore writes into the audit log that this database is a backup. Users,
// roles, tokens and passwords are those of the day it was made, and whatever was
// taken back since then holds again. The log of the backup knows nothing of that.
func (c *Console) noteRestore(ctx context.Context) error {
	var made time.Time
	err := c.store.Update(ctx, func(tx core.Tx) error {
		mark, err := tx.Setting(ctx, core.BackupMark)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(mark.Value, &made); err != nil {
			return err
		}
		if err := tx.DeleteSetting(ctx, core.BackupMark); err != nil {
			return err
		}
		e := core.System("console").Entry(time.Now(), core.ActionRestore, core.Object{Kind: "console"})
		e.Details = map[string]string{"backup_made": made.UTC().Format("2006-01-02 15:04 UTC")}
		return tx.AddAudit(ctx, e)
	})
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err == nil {
		c.log.Warn("the console was started with a backup: users, passwords, roles and API tokens are those of the time when it was made. Take back again what was taken back since", "backup made", made.UTC().Format(time.RFC3339))
	}
	return err
}

// Run serves until ctx ends, and then ends in order:
//
//  1. No new requests. Those in progress may finish, for a few seconds.
//  2. The workers stop, the last started one first. The engine marks
//     nothing as finished that is not.
//  3. Run returns. The caller closes the database after that.
//
// It returns nil after a normal end. When the listener or a worker fails on
// its own, the rest ends in the same order and Run returns that error.
func (c *Console) Run(ctx context.Context) error {
	ln, err := c.opts.listen("tcp", c.cfg.Server.Listen)
	if err != nil {
		return err
	}
	if err := c.noteRestore(ctx); err != nil {
		ln.Close()
		return fmt.Errorf("the restored backup cannot be noted in the audit log: %w", err)
	}
	for _, w := range c.parts.workers {
		if p, ok := w.(core.Preparer); ok {
			if err := p.Prepare(ctx); err != nil {
				ln.Close()
				return fmt.Errorf("the worker %s cannot start: %w", w.Name(), err)
			}
		}
	}
	if err := c.announce(ctx, ln.Addr()); err != nil {
		ln.Close()
		return err
	}
	srv := &http.Server{
		Handler: c.web.Handler(), TLSConfig: c.tls,
		ReadHeaderTimeout: c.opts.limits.header, ReadTimeout: readTimeout, WriteTimeout: writeTimeout, IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaderBytes,
		ErrorLog: slog.NewLogLogger(c.log.Handler(), slog.LevelDebug),
	}
	failed := make(chan error, 1+len(c.parts.workers))
	served := make(chan struct{})
	var running []*worker
	for _, w := range c.parts.workers {
		running = append(running, start(ctx, w, failed))
	}
	go func() {
		defer close(served)
		serve := srv.Serve
		if c.tls != nil {
			serve = func(ln net.Listener) error { return srv.ServeTLS(ln, "", "") }
		}
		if err := serve(ln); !errors.Is(err, http.ErrServerClosed) {
			failed <- fmt.Errorf("the web server stopped: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		c.log.Info("stopping")
	case err = <-failed:
		c.log.Error("stopping after a failure", "error", err)
	}

	grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.opts.limits.web)
	defer cancel()
	if serr := srv.Shutdown(grace); serr != nil {
		c.log.Warn("some requests did not finish in time", "error", serr)
		srv.Close()
	}
	<-served

	// When one worker takes too long, the others still hear that it is over.
	defer func() {
		for _, w := range running {
			w.stop()
		}
	}()
	deadline := time.After(c.opts.limits.workers)
	for _, w := range slices.Backward(running) {
		w.stop()
		select {
		case <-w.done:
		case <-deadline:
			// The process ends right after this, and with it the worker. What
			// it had not committed is not in the database.
			c.log.Error("a worker did not stop in time", "worker", w.name)
			return errors.Join(err, fmt.Errorf("the worker %s did not stop in time", w.name))
		}
	}
	c.log.Info("stopped")
	return err
}

// worker is a core.Worker that runs.
type worker struct {
	name string
	stop context.CancelFunc
	done chan struct{}
}

// start runs a worker until its stop is called. Its context does not end with
// that of Run, so that the web server can stop first. A worker that returns
// by itself, or panics, reports a failure.
func start(ctx context.Context, w core.Worker, failed chan<- error) *worker {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	out := &worker{name: w.Name(), stop: cancel, done: make(chan struct{})}
	go func() {
		defer close(out.done)
		err := func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("panic: %v\n%s", p, debug.Stack())
				}
			}()
			return w.Run(ctx)
		}()
		if ctx.Err() == nil {
			if err == nil {
				err = errors.New("it returned before the console ended")
			}
			failed <- fmt.Errorf("the worker %s stopped: %w", out.name, err)
		}
	}()
	return out
}

// announce prints what a person needs to open the console for the first time.
func (c *Console) announce(ctx context.Context, addr net.Addr) error {
	notice := func(format string, args ...any) { fmt.Fprintf(c.opts.Notice, format+"\n", args...) }
	notice("%s is ready at %s (listening on %s)", brand.Full(), c.cfg.Server.PublicURL, addr)
	if c.cert != nil {
		notice("The certificate is self-signed. Compare its SHA-256 fingerprint in the browser:\n  %s", fingerprint(*c.cert))
	}
	token, err := c.parts.services.Setup.Begin(ctx)
	switch {
	case errors.Is(err, core.ErrNotImplemented):
	case err != nil:
		return fmt.Errorf("setup: %w", err)
	case token != "":
		notice("This console has no user yet. Open %s/setup and enter this one-time setup token:\n  %s", c.cfg.Server.PublicURL, token)
	}
	if parts, pages := c.parts.notBuilt(), c.web.NotBuilt(); len(parts)+len(pages) > 0 {
		c.log.Warn("this build is not complete. These parts and pages answer with an error", "parts", strings.Join(parts, ", "), "pages", len(pages))
	}
	return nil
}
