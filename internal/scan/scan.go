// Package scan orchestrates a scan: plan the fact requests for the loaded
// detections, collect facts from each target, evaluate every detection, compare
// the installed packages with the version rows of the content, run probes
// against http and https targets and assemble the report.
//
// It is the only package that imports the other internal packages. The
// others stay independent of each other and get what they need injected:
// Validate goes into content, vercmp.Compare into probe.
//
// Rules this package keeps:
//
//   - One target that fails never stops the others. Its entry in the report
//     says why it failed.
//   - One detection that fails on a target never stops the others. It is
//     listed under detections_failed with a reason. A panic counts as a
//     failure of that one detection or target.
//   - The report lists targets in the order they were given and findings in
//     detection id order, whatever finished first.
//   - A target about which nothing could be learned is a failed target, not
//     a clean one.
//   - One CVE gives one result per target. A single detection decides about
//     the packages it has rows for, the feed data about all others, and the
//     more urgent answer counts (rows.go).
//   - What the version checks do not cover on a target is said on that
//     target.
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/probe"
	"provaset/internal/rows"
)

// Defaults for Options.
const (
	// DefaultConcurrency is how many targets are scanned at the same time.
	DefaultConcurrency = 4
	// DefaultTargetTimeout bounds the work on one target. Every command and
	// every probe has a much shorter limit of its own.
	DefaultTargetTimeout = 15 * time.Minute
)

// maxTargetLen is the longest target text. The report schema has the same
// limit.
const maxTargetLen = 2048

// ErrTarget marks a target that does not have one of the known forms.
var ErrTarget = errors.New("invalid target")

// Version returns the scanner version.
func Version() string { return model.EngineVersion }

// Validate is the check a detection must pass before it is loaded: the lint
// rules of eval, embedded tests included, and the safe-check of probe. It is
// a content.Validator.
func Validate(raw []byte) (*model.Detection, []model.Issue) {
	det, issues := eval.Lint(raw)
	if det != nil {
		issues = append(issues, probe.Lint(det)...)
	}
	return det, issues
}

// Checks names the checks of Validate and the program that makes them: the
// engine version and the digest of the running program. content remembers under
// this name which detections passed. Two builds with one version have different
// names, so that a repaired check looks at every detection again. It is empty,
// and nothing is remembered, when the program cannot read its own file.
var Checks = sync.OnceValue(func() string {
	file := "/proc/self/exe" // right also after the file was replaced by an upgrade
	if _, err := os.Stat(file); err != nil {
		if file, err = os.Executable(); err != nil {
			return ""
		}
	}
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return model.EngineVersion + " " + hex.EncodeToString(h.Sum(nil))
})

// Options configures Run and Facts.
type Options struct {
	// Strict is the --strict flag. Stale content forces strict mode whatever
	// this says.
	Strict bool
	// Concurrency is the number of targets scanned at the same time. Zero
	// means DefaultConcurrency.
	Concurrency int
	// TargetTimeout bounds the work on one target. Zero means
	// DefaultTargetTimeout.
	TargetTimeout time.Duration
	// Open configures the transports. Open.Warn is ignored: Warn is used.
	Open collect.OpenOptions
	// ProbeInsecureTLS switches certificate verification off for https
	// targets. For labs only. One warning is written to Warn.
	ProbeInsecureTLS bool
	// Warn receives warnings, one line each. Nil drops them.
	Warn io.Writer
	// Started is called when the work on a target begins, from several
	// goroutines. A service writes the target to its log: if a target ever
	// takes the process down, the log names those that were being scanned.
	Started func(target string)
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	// openTransport and runProbes replace collect.Open and probe.Run in this
	// package's own tests.
	openTransport func(target string, opts collect.OpenOptions) (collect.Transport, error)
	runProbes     func(ctx context.Context, baseURL string, det *model.Detection, opts probe.Options) ([]model.Finding, error)
}

// scanner is the state shared by the targets of one run. It is read-only
// once the first target starts.
type scanner struct {
	opts Options
	dets []*model.Detection
	eval eval.Options
	// data is the feed data of the content set. Nil when it has none, which
	// every report then says.
	data *rows.Data
	// started is the time of the run. It decides which releases are past
	// their support.
	started time.Time
}

func newScanner(dets []*model.Detection, opts Options) *scanner {
	if opts.Concurrency <= 0 {
		opts.Concurrency = DefaultConcurrency
	}
	if opts.TargetTimeout <= 0 {
		opts.TargetTimeout = DefaultTargetTimeout
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.openTransport == nil {
		opts.openTransport = collect.Open
	}
	if opts.runProbes == nil {
		opts.runProbes = probe.Run
	}
	if opts.Warn != nil {
		opts.Warn = &lockedWriter{w: opts.Warn}
	}
	opts.Open.Warn = opts.Warn
	return &scanner{opts: opts, dets: dets}
}

// Run scans every target with every detection of the set and returns the
// report, normalised and tallied.
//
// The error is for problems that leave nothing to report: no content set, no
// target, a target of an unknown form, a cancelled context. A target that
// cannot be scanned is not an error here. It is a TargetReport with Error
// set, and report.ExitCode turns it into an exit code.
//
// Content past its expiry forces strict mode. That is decided at the start
// of the run, also for a set that was still fresh when it was loaded.
func Run(ctx context.Context, set *content.Set, targets []string, opts Options) (*model.Report, error) {
	if set == nil {
		return nil, errors.New("no content set to scan with")
	}
	if len(targets) == 0 {
		return nil, errors.New("no targets to scan")
	}
	for _, t := range targets {
		if err := CheckTarget(t); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	s := newScanner(set.Detections, opts)
	started := s.opts.Now()
	s.data, s.started = set.Rows, started
	stale := set.Stale || set.Index != nil && started.After(set.Index.ExpiresAt)
	strict := opts.Strict || stale
	s.eval = eval.Options{Strict: strict, ContentExpired: stale}
	if s.data.HasRows() {
		s.eval.Feeds = s.data
	}
	if s.opts.ProbeInsecureTLS && s.opts.Warn != nil && anyHTTPS(targets) {
		fmt.Fprintln(s.opts.Warn, "warning: TLS certificates of https targets are not verified (--probe-insecure-tls). Anyone on the path can fake the answer. Use this option only in a lab.")
	}

	results := make([]model.TargetReport, len(targets))
	slots := make(chan struct{}, s.opts.Concurrency)
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i] = s.target(ctx, target)
		})
	}
	wg.Wait()
	// A run that was stopped is not reported: its later targets would look
	// like failed hosts.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("stopped: %w", err)
	}

	now := s.opts.Now()
	rep := &model.Report{
		ScannerVersion: Version(),
		GeneratedAt:    now.UTC().Truncate(time.Second),
		Strict:         strict,
		Content:        set.Info(now),
		Targets:        results,
	}
	rep.Content.Stale = stale
	rep.Normalize()
	rep.Tally()
	return rep, nil
}

// target scans one target. It always returns an entry for the report.
func (s *scanner) target(ctx context.Context, target string) (tr model.TargetReport) {
	tr = model.TargetReport{Target: target, Transport: transportOf(target)}
	defer func() {
		if r := recover(); r != nil {
			tr = model.TargetReport{
				Target: target, Transport: transportOf(target),
				Error: fmt.Sprintf("internal error: %v", r),
			}
			s.warnf("internal error while scanning %s: %v\n%s", target, r, debug.Stack())
		}
	}()
	if s.opts.Started != nil {
		s.opts.Started(target)
	}
	tctx, cancel := context.WithTimeout(ctx, s.opts.TargetTimeout)
	defer cancel()
	if tr.Transport == model.TransportHTTP {
		s.web(tctx, &tr)
	} else {
		s.host(tctx, &tr)
	}
	if tr.Error != "" && tctx.Err() != nil && ctx.Err() == nil {
		tr.Error = fmt.Sprintf("not finished within %s: %s", s.opts.TargetTimeout, tr.Error)
	}
	return tr
}

func (s *scanner) warnf(format string, args ...any) {
	if s.opts.Warn != nil {
		fmt.Fprintf(s.opts.Warn, "warning: "+format+"\n", args...)
	}
}

// lockedWriter lets several targets write warnings at the same time without
// mixing their lines.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// CheckTarget checks the form of a target of any kind without touching it:
// local:, rootfs:/path, ssh://user@host[:port], docker:<container>,
// http://host[:port] and https://host[:port]. The error wraps ErrTarget and
// never repeats credentials that were typed into a target by mistake.
func CheckTarget(target string) error {
	if len(target) > maxTargetLen {
		return fmt.Errorf("%w: longer than %d characters", ErrTarget, maxTargetLen)
	}
	if target == "" {
		return fmt.Errorf("%w: empty", ErrTarget)
	}
	var err error
	switch {
	case isHTTP(target):
		err = probe.CheckTarget(target)
	case collect.Understands(target):
		err = collect.CheckTarget(target)
	default:
		err = fmt.Errorf("target %q: expected local:, rootfs:/path, ssh://user@host[:port], docker:<container>, http://host[:port] or https://host[:port]",
			collect.RedactTarget(target))
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTarget, err)
	}
	return nil
}

func isHTTP(target string) bool {
	return strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://")
}

func anyHTTPS(targets []string) bool {
	for _, t := range targets {
		if strings.HasPrefix(t, "https://") {
			return true
		}
	}
	return false
}

// transportOf names the transport of a target that CheckTarget accepted.
func transportOf(target string) string {
	switch {
	case isHTTP(target):
		return model.TransportHTTP
	case strings.HasPrefix(target, "rootfs:"):
		return model.TransportRootfs
	case strings.HasPrefix(target, "ssh://"):
		return model.TransportSSH
	case strings.HasPrefix(target, "docker:"):
		return model.TransportDocker
	}
	return model.TransportLocal
}
