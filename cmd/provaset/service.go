package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/device"
	"provaset/internal/model"
	"provaset/internal/policy"
	"provaset/internal/scan"
)

const runUsage = `usage: provaset run --config <file>

Runs until it is stopped: pulls signed content on an interval, scans the
configured targets on a schedule and writes one report file per scan round.
examples/provaset.yaml explains every setting. SIGINT and SIGTERM end it cleanly
with exit code 0. A round that is interrupted leaves no report.

The bearer token for an https content source is read from ` + content.TokenEnv + `.
`

// service is the loop behind "provaset run". One goroutine does everything in
// turn, so a pull never changes the content of a round that is running.
type service struct {
	cfg *config
	log *logger

	// The parts tests replace.
	now    func() time.Time
	wait   func(ctx context.Context, d time.Duration) error
	jitter func(max time.Duration) time.Duration
	pull   func(ctx context.Context) (*content.Set, error)
	load   func() (*content.Set, error)
	scan   func(ctx context.Context, set *content.Set) (*model.Report, error)

	// set is what rounds scan with. Nil until content was pulled once.
	set *content.Set

	// devices is devices_file. logins holds the devices that did not accept their login:
	// nobody uses it again until a person has looked.
	devices func(target string) (device.Access, error)
	logins  *logins
}

// allowed is scan.Options.Devices.
func (s *service) allowed(target string) (device.Access, error) {
	if s.devices == nil {
		return device.Access{}, nil
	}
	a, err := s.devices(target)
	if err == nil {
		err = s.logins.check(target, a)
	}
	if err != nil {
		return device.Access{}, err
	}
	return a, nil
}

func (s *service) deviceRefused(target string) {
	var a device.Access
	if s.devices != nil {
		a, _ = s.devices(target)
	}
	if err := s.logins.refused(target, a, s.now()); err != nil {
		s.log.printf("the device %s refused its login. That could not be written into %s, so a restart of the service would send it again: %v", target, s.logins.path, err)
		return
	}
	s.log.printf("the device %s refused its login. It is not asked again until the secret has changed or somebody runs \"provaset logins --forget\"", target)
}

func (a *app) service(ctx context.Context, args []string) (int, error) {
	fs := newFlags("run")
	file := fs.String("config", "", "")
	rest, err := fs.parse(args)
	if err != nil {
		return 0, err
	}
	if len(rest) > 0 {
		return 0, usagef("unexpected argument %q", rest[0])
	}
	if *file == "" {
		return 0, usagef("--config is required")
	}
	data, err := readCapped(*file, maxConfigBytes)
	if err != nil {
		return 0, err
	}
	cfg, err := parseConfig(data)
	if err != nil {
		return 0, fmt.Errorf("configuration %s: %w", *file, err)
	}
	if err := prepareReportDir(cfg.Report.Dir); err != nil {
		return 0, fmt.Errorf("configuration %s: report.dir: %w", *file, err)
	}
	// Without a key no pull can ever succeed. Say so now and not in the log
	// of a service that looks healthy. Not a content failure (exit code 3):
	// nothing was fetched yet.
	if _, err := content.LoadTrust(cfg.Content.TrustDir); err != nil {
		return 0, fmt.Errorf("configuration %s: content.trust_dir: %v", *file, err)
	}
	devices, err := a.devices(cfg.DevicesFile)
	if err != nil {
		return 0, fmt.Errorf("configuration %s: devices_file: %w", *file, err)
	}
	rules, err := readRules(cfg.RulesFile)
	if err != nil {
		return 0, fmt.Errorf("configuration %s: rules_file: %w", *file, err)
	}
	s := newService(cfg, rules, a.stderr, a.now)
	s.devices = devices
	s.run(ctx)
	return model.ExitOK, nil
}

func newService(cfg *config, rules *policy.Rules, stderr io.Writer, now func() time.Time) *service {
	s := &service{cfg: cfg, logins: newLogins(cfg.Content.StateDir), log: &logger{w: stderr, now: now}, now: now, wait: sleep, jitter: randomUpTo}
	c := &cfg.Content
	s.pull = func(ctx context.Context) (*content.Set, error) {
		return content.Pull(ctx, pullOptions(c.Source, c.AddedSource, c.TrustDir, c.StateDir, time.Duration(c.MaxContentAge), now))
	}
	s.load = func() (*content.Set, error) {
		return content.LoadActiveChecked(c.StateDir, c.TrustDir, scan.Validate, scan.Checks())
	}
	opts := scan.Options{Strict: cfg.Scan.Strict, NoThreatReports: !cfg.Scan.ThreatReports, Warn: s.log, Now: now, Rules: rules,
		OnTried: func(target string, t model.Tried) {
			s.log.printf("real test %s on %s: %s %s", t.Test, collect.RedactTarget(target), t.Result, t.Reason)
		},
		Started: func(target string) { s.log.printf("scanning %s", target) }}
	opts.Devices, opts.DeviceRefused = s.allowed, s.deviceRefused
	opts.Open.SSHKeyFile = cfg.SSH.KeyFile
	opts.Open.SSHKnownHostsFile = cfg.SSH.KnownHostsFile
	s.scan = func(ctx context.Context, set *content.Set) (*model.Report, error) {
		return scan.Run(ctx, set, cfg.Targets, opts)
	}
	return s
}

// run is the loop. It returns when ctx ends, which is the only way to stop
// it: a failed pull or round is logged and tried again at the next interval.
//
// The first pull happens at once. With scan.on_start the first round follows
// the first pull that succeeds. Every other pull and round starts one
// interval plus a random part of the jitter after the end of the one before.
// When both are due the pull goes first, so that the round uses new content.
func (s *service) run(ctx context.Context) {
	s.log.printf("provaset %s started: %d target(s), content from %s", scan.Version(), len(s.cfg.Targets), s.cfg.Content.Source)
	switch set, err := s.load(); {
	case err == nil:
		s.set = set
		s.log.printf("content version %d is active from an earlier pull, %d detection(s)", set.Index.ContentVersion, len(set.Detections))
	case !errors.Is(err, content.ErrNoContent):
		s.log.printf("the stored content cannot be used: %v", err)
	}

	onStart := s.cfg.Scan.OnStart
	nextPull := s.now()
	nextScan := s.after(s.cfg.Scan.Interval, s.cfg.Scan.Jitter)
	for {
		next := nextPull
		if nextScan.Before(next) {
			next = nextScan
		}
		if d := next.Sub(s.now()); d > 0 {
			if s.wait(ctx, d) != nil {
				break
			}
		}
		if !s.now().Before(nextPull) {
			ok := s.pullOnce(ctx)
			nextPull = s.after(s.cfg.Content.PullInterval, s.cfg.Content.PullJitter)
			if !ok && ctx.Err() == nil {
				s.log.printf("the next content pull is at %s", nextPull.UTC().Format(time.RFC3339))
			}
			if ok && onStart {
				onStart = false
				nextScan = s.now()
			}
		}
		if ctx.Err() != nil {
			break
		}
		if !s.now().Before(nextScan) {
			s.round(ctx)
			nextScan = s.after(s.cfg.Scan.Interval, s.cfg.Scan.Jitter)
		}
		if ctx.Err() != nil {
			break
		}
	}
	s.log.printf("stopped")
}

func (s *service) after(interval, jitter duration) time.Time {
	return s.now().Add(time.Duration(interval) + s.jitter(time.Duration(jitter)))
}

// pullOnce pulls content and reports whether the pull succeeded. Any failure
// leaves the current set in use.
func (s *service) pullOnce(ctx context.Context) bool {
	set, err := s.pull(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		if s.set == nil && set != nil {
			// The new set verified and could not be stored. This is the one
			// before it, which nothing had loaded yet.
			s.set = set
		}
		if s.set == nil {
			s.log.printf("content pull failed and there is no content yet: %v", err)
		} else {
			s.log.printf("content pull failed, version %d stays in use: %v", s.set.Index.ContentVersion, err)
		}
		return false
	}
	s.set = set
	s.log.printf("content version %d is active, signed by %s, expires %s: %d detection(s) loaded, %d skipped",
		set.Index.ContentVersion, set.KeyID, set.Index.ExpiresAt.UTC().Format(time.RFC3339), len(set.Detections), len(set.Skipped))
	for _, sk := range set.Skipped {
		s.log.printf("detection %s was skipped: %s", sk.ID, sk.Reason)
	}
	for _, b := range set.Rows.Bundles() {
		if b.Status != model.BundleCurrent {
			s.log.printf("%s: %s", b.Path, bundleTrouble(b))
		}
		if n := len(b.Skipped); n > 0 {
			s.log.printf("%s: %d line(s) could not be used, the first is line %d %s: %s", b.Path, n, b.Skipped[0].Line, b.Skipped[0].Name, b.Skipped[0].Reason)
		}
	}
	return true
}

// round scans every target once and writes one report file. Without usable
// content it does nothing but say so.
func (s *service) round(ctx context.Context) {
	started := s.now()
	if s.set == nil {
		s.log.printf("scan round skipped: no content was pulled yet")
		return
	}
	if err := s.set.CheckAge(started, time.Duration(s.cfg.Content.MaxContentAge)); err != nil {
		s.log.printf("scan round skipped until newer content arrives: %v", err)
		return
	}
	if s.set.Empty() {
		s.log.printf("the content has no usable detection and no version rows: this round checks nothing")
	}
	rep, err := s.scan(ctx, s.set)
	if ctx.Err() != nil {
		s.log.printf("scan round interrupted, no report was written")
		return
	}
	if err != nil {
		s.log.printf("scan round failed: %v", err)
		return
	}
	for _, tr := range rep.Targets {
		if tr.Error != "" {
			s.log.printf("target %s was not scanned: %s", tr.Target, tr.Error)
		}
		if n := len(tr.Incomplete); n > 0 {
			s.log.printf("target %s: the version checks are incomplete for %d reason(s), the first: %s", tr.Target, n, tr.Incomplete[0])
		}
	}
	path, err := s.save(rep, started)
	if err != nil {
		s.log.printf("the report of this round could not be written: %v", err)
		return
	}
	c := rep.Summary.Counts
	s.log.printf("scan round finished: %d target(s), %d not scanned, %d exposed, %d potential, %d exposure unknown, %d version unknown. Report %s",
		rep.Summary.Targets, rep.Summary.TargetsFailed, c.Exposed, c.Potential, c.AffectedExposureUnknown, c.VersionUnknown, path)
}

// save writes the report of a round that started at the given time as
// report-<UTC start>.json, or .txt for a table. A second round in the same
// second gets a number: no report is ever replaced.
func (s *service) save(rep *model.Report, started time.Time) (string, error) {
	data, err := render(rep, s.cfg.Report.Format, false)
	if err != nil {
		return "", err
	}
	ext := ".json"
	if s.cfg.Report.Format == formatTable {
		ext = ".txt"
	}
	base := filepath.Join(s.cfg.Report.Dir, "report-"+started.UTC().Format("20060102T150405Z"))
	path := base + ext
	for n := 2; ; n++ {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			break
		} else if err != nil {
			return "", err
		}
		path = fmt.Sprintf("%s-%d%s", base, n, ext)
	}
	return path, writeFile(path, data, 0o640)
}

// prepareReportDir creates the report directory when it is missing and
// checks that a file can be created in it, so that a wrong mount is found at
// the start and not after the first round.
func prepareReportDir(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".provaset-*.tmp")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

// sleep waits for d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// randomUpTo returns a random duration from 0 to max, both included.
func randomUpTo(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(max) + 1))
}

// logger writes one line per event with a UTC time stamp. Text that came from
// a target or a content source cannot break out of its line.
type logger struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

func (l *logger) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, "%s %s\n", l.now().UTC().Format(time.RFC3339), oneLine(fmt.Sprintf(format, args...)))
}

// Write logs text that another package wrote as a warning, line by line.
func (l *logger) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		l.printf("%s", line)
	}
	return len(p), nil
}
