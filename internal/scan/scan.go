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
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/device"
	"provaset/internal/document"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/policy"
	"provaset/internal/probe"
	"provaset/internal/realtest"
	"provaset/internal/realtest/ask"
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
	return ValidateWithin(context.Background(), raw)
}

// ValidateWithin is Validate with an end. It is for the part of the content that may only
// add, where a file that takes too long costs itself.
func ValidateWithin(ctx context.Context, raw []byte) (*model.Detection, []model.Issue) {
	det, issues := eval.LintWithin(ctx, raw)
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
	// Devices tells what a person has allowed for a target of package device: its
	// approved identity and its secrets. Nil means that nobody has approved anything.
	Devices func(target string) (device.Access, error)
	// DeviceRefused is called when a device refused a login. A caller that scans again and
	// again must not use the login a second time before a person has looked.
	DeviceRefused func(target string)
	// FactsDir holds the recorded documents of targets "facts:<name>". Empty:
	// there are none, and such a target fails.
	FactsDir string
	// FactsMaxAge is how old a recorded document may be. Zero means
	// document.MaxAge, and document.MaxAgeOverSSH for one that a machine sends itself.
	FactsMaxAge time.Duration
	// ProbeInsecureTLS switches certificate verification off for https
	// targets. For labs only. One warning is written to Warn.
	ProbeInsecureTLS bool
	// HTTPClient sends the probes. Nil means the built-in client of package
	// probe. A caller that limits where the scanner may connect to passes a
	// client whose transport has its own dial function and no proxy. Redirects
	// go through it too. It cannot be combined with ProbeInsecureTLS.
	HTTPClient *http.Client
	// OnResult, when set, is called for every loaded detection of every
	// target that could be scanned, in the order of the content set, and then
	// for every finding of the version rows and of the platform table and for
	// the rest of Earlier, by id. No id comes twice. It is called from the
	// goroutine of the target and before Run returns. It is not called for a
	// target whose report ends with Error. Several targets call it at the
	// same time. When Run returns an error, what was reported before does not
	// count.
	//
	// The report has listed verdicts only and a number for the rest. A caller
	// that follows findings over time needs to know which detection was
	// evaluated and what it said.
	OnResult func(target string, r Result)
	// Earlier, when set, returns the findings that the caller has of a target
	// from earlier scans, whatever became of them. It is called once for each
	// target that could be read, before OnResult. Version rows are about tens
	// of thousands of CVEs, so OnResult is called for those that a target has,
	// and for those that Earlier names: fixed, not decided this time, or no
	// longer in the content. Without it a caller could not tell them apart.
	Earlier func(target string) []Earlier
	// LastTried, when set, returns the real tests that the last good scan of a target found
	// open. One that cannot be asked this time keeps its answer (EarlierTry).
	LastTried func(target string) []EarlierTry
	// OnFacts, when set, gets the facts of every target that could be read,
	// before OnResult. What runs there is among them. The caller must not change them.
	OnFacts func(target string, facts *model.Facts)
	// OnTimes, when set, gets how long each detection of the content took to
	// decide about a target, before OnResult and never for a web address. The
	// time to read the facts is not in it: several detections share them.
	OnTimes func(target string, took map[string]time.Duration)
	// Also are facts that the caller wants of a target besides what the
	// detections need. They change no answer. One that cannot be read is not
	// known and stands nowhere: nobody has to repair an access for it.
	Also []model.FactRequest
	// OnStep, when set, is called when a target gets to a step, from its
	// goroutine. It is for somebody who watches, and nothing depends on it.
	OnStep func(target string, s Step)
	// Trace, when set, is asked once for each target for the tracer that takes its
	// log. Nil means that nobody wants one of this target. The tracer goes into the
	// transport, the evaluation and the probes. Open.Trace is ignored. The report
	// is the same with and without a log.
	Trace func(target string) *model.Tracer
	// NoThreatReports leaves links to threat reports out of every finding,
	// and what they say out of the order of the findings.
	NoThreatReports bool
	// Warn receives warnings, one line each. Nil drops them.
	Warn io.Writer
	// Started is called when the work on a target begins, from several
	// goroutines. A service writes the target to its log: if a target ever
	// takes the process down, the log names those that were being scanned.
	Started func(target string)
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	// NoTests switches every real test off for this scan (docs/REAL_TESTS.md).
	NoTests bool
	// Rules say where real tests run. Nil means the built-in values: tests that ask are on,
	// and those that touch are off.
	Rules *policy.Rules
	// Subject tells what the caller knows about a target for the rules: its tags, its kind
	// and its address. Nil means nothing but the target itself.
	Subject func(target string) policy.Subject
	// Dial opens the connections of real tests to web addresses. Tests about a machine with
	// ssh:// go through Open.Dial. When HTTPClient is set and Dial is not, no real test asks a
	// web address: the caller limits where the scanner may connect to, and gave no way.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Lookup finds the addresses of a name for real tests, those alone that the scanner may
	// connect to. Nil means the resolver of the system.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// OnTried, when set, is called for every real test that was meant for a target, also for
	// one that was not run.
	OnTried func(target string, t model.Tried)

	// testLedger and testRest replace the shared ledger of connections and the rest between
	// two of them in tests of this package.
	testLedger *ask.Ledger
	testRest   time.Duration
	// openTransport and runProbes replace collect.Open and probe.Ask in this
	// package's own tests.
	openTransport func(target string, opts collect.OpenOptions) (collect.Transport, error)
	runProbes     func(ctx context.Context, baseURL string, det *model.Detection, opts probe.Options) (probe.Answer, error)
}

// Step is how far the scan of a target is. Until the first call the
// connection is being made.
type Step int

const (
	StepRead  Step = iota + 1 // connected and logged in, the facts are read
	StepCheck                 // the detections are evaluated
	StepTry                   // real tests are made
)

func (s *scanner) step(target string, step Step) {
	if s.opts.OnStep != nil {
		s.opts.OnStep(target, step)
	}
}

// Result is what a scan says about one detection on one target.
type Result struct {
	DetectionID string
	// Finding has the verdict, also not_affected and not_applicable. Nil means
	// that the detection was not evaluated here.
	//
	// On a web target a finding with verdict not_affected and basis
	// remote_banner says that the server announces a version outside the
	// affected range. A banner proves no fix, so the report has no such
	// finding.
	Finding *model.Finding
	// Finding.Kind says whether a version row gave the answer and not the
	// detection, and Finding.Origin which one.
	// Reason says why Finding is nil.
	Reason string
	// Gone is true when the content makes no statement about this id on the
	// target any more, although nothing shows that the flaw is gone: the
	// detection or the row was taken out. Finding is nil then.
	Gone bool
}

// Earlier is a finding that the caller knows from an earlier scan.
type Earlier struct {
	ID string
	// Distro, Release and Packages are those of the version row that the
	// finding rested on. Packages is empty for a finding without one, and for
	// a program that no package manager installed.
	Distro, Release string
	Packages        []string
	// Feed is true when the finding came from version data and not from a
	// detection. Such a finding ends only when the package was compared and has
	// the fix, when it is gone, or when the content takes the statement back.
	Feed bool
	// Added is true when only a detection of the part that may only add has made the
	// finding (model.Automatic without TookOver). Only such a finding can end because that
	// part says that the flaw is not there any more.
	Added bool
	// TookOver is true when such a detection holds the finding now and something else made it.
	// Closed is true when it is not open. An open one that is neither Added nor TookOver is that
	// of somebody else, and while nobody could look at it, it stays as it is.
	TookOver, Closed bool
}

// answers collects the results of one target until it is known whether the
// target could be scanned.
type answers []Result

func (r *answers) add(det *model.Detection, f *model.Finding) {
	*r = append(*r, Result{DetectionID: det.ID, Finding: f})
}

func (r *answers) missing(det *model.Detection, reason string) {
	*r = append(*r, Result{DetectionID: det.ID, Reason: reason})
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
	// tests are the real tests of the content.
	tests []realtest.Loaded
	// started is the time of the run. It decides which releases are past
	// their support.
	started time.Time
	// settings are the detections that name a setting that ends their flaw.
	settings map[string]bool
	// skipped holds the detections of the index that could not be loaded, with
	// the reason.
	skipped map[string]string
	// What the part of the content that may only add brings (added.go): its detections,
	// those that could not be loaded, whether all of it is missing, and which ids the
	// first part has settled.
	added        []*model.Detection
	addedSkipped map[string]string
	addedLost    bool
	settled      func(id string) bool
}

// evalFor returns the options for the detections on one target. The rows of its
// distribution stay read as long as somebody holds them.
func (s *scanner) evalFor(facts *model.Facts) eval.Options {
	o := s.eval
	if o.Feeds != nil {
		o.Feeds = s.data.For(facts.OS)
	}
	return o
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
	if opts.Warn != nil {
		opts.Warn = &lockedWriter{w: opts.Warn}
	}
	opts.Open.Warn = opts.Warn
	return &scanner{opts: opts, dets: dets, settings: settingsOf(dets)}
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
	if opts.HTTPClient != nil && opts.ProbeInsecureTLS {
		return nil, errors.New("ProbeInsecureTLS is for the built-in client. Configure the transport of HTTPClient instead")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	s := newScanner(set.Detections, opts)
	started := s.opts.Now()
	s.data, s.started, s.skipped = set.Rows, started, map[string]string{}
	s.tests, _ = set.AllTests()
	for _, x := range set.Skipped {
		if !takenBack(set.Index, x.ID) {
			s.skipped[x.ID] = x.Reason
		}
	}
	if opts.NoThreatReports {
		s.data = s.data.WithoutThreatReports()
	}
	s.useAdded(set)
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

// takenBack reports whether the index says that a detection does not count any
// more. The loader leaves it out like one that failed a check.
func takenBack(idx *model.Index, id string) bool {
	return idx != nil && (slices.Contains(idx.Revoked, id) || slices.ContainsFunc(idx.Withdrawn, func(w model.Withdrawn) bool { return w.ID == id }))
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
	log := s.trace(target)
	var found answers
	var x *seen
	switch tr.Transport {
	case model.TransportHTTP:
		s.web(tctx, &tr, &found, log)
	case model.TransportFacts:
		s.recorded(tctx, &tr, &found, log)
	default:
		switch {
		case collect.UnderstandsWindows(target):
			s.windowsMachine(tctx, &tr, &found, log)
		case device.Understands(target):
			s.device(tctx, &tr, &found, log)
		default:
			x = s.host(tctx, &tr, &found, log)
		}
	}
	if tr.Error != "" && tctx.Err() != nil && ctx.Err() == nil {
		tr.Error = fmt.Sprintf("not finished within %s: %s", s.opts.TargetTimeout, tr.Error)
	}
	if tr.Error == "" {
		s.answers(&tr, found, x)
	}
	s.lacking(&tr)
	if tr.Error == "" && s.opts.OnResult != nil {
		for _, r := range found {
			s.opts.OnResult(target, r)
		}
	}
	return tr
}

func (s *scanner) trace(target string) *model.Tracer {
	if s.opts.Trace == nil {
		return nil
	}
	return s.opts.Trace(target)
}

// lacking says which kinds of version data the content does not have at all, of those that say
// something about the machine. Without this nobody could tell a machine without flaws from
// one about which nobody has asked.
func (s *scanner) lacking(tr *model.TargetReport) {
	if tr.Error != "" || tr.FactsSummary == nil || tr.RowData == nil {
		return
	}
	var words []string
	for _, kind := range model.KindsFor(tr.FactsSummary.OS, tr.FactsSummary.Device) {
		// The package manager of the machine itself can answer for its packages.
		if s.data.HasKind(kind) || kind == model.DataLinux && len(tr.RowData.Files) > 0 {
			continue
		}
		tr.NotCompared = append(tr.NotCompared, kind)
		if kind == model.DataPrograms || kind == model.DataWindows { // about its release or its system a sentence is there already
			words = append(words, kind.Words())
		}
	}
	if len(words) > 0 {
		tr.Incomplete = append(slices.Clone(tr.Incomplete), "the content has no version data about "+strings.Join(words, ", and none about ")+". Nothing of that was compared on this machine")
	}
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
// local:, rootfs:/path, ssh://user@host[:port], ssh+windows://user@host[:port], docker:<container>, facts:<name>,
// http://host[:port] and https://host[:port], and those of package device. The error wraps ErrTarget and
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
	case document.Understands(target):
		_, err = document.Name(target)
	case collect.UnderstandsWindows(target):
		err = collect.CheckWindowsTarget(target)
	case device.Understands(target):
		err = device.CheckTarget(target)
	default:
		more := ""
		if forms := device.Forms(); len(forms) > 0 {
			more = ", or a device: " + strings.Join(forms, ", ")
		}
		err = fmt.Errorf("target %q: expected local:, rootfs:/path, ssh://user@host[:port], ssh+windows://user@host[:port], docker:<container>, facts:<name>, http://host[:port] or https://host[:port]%s",
			collect.RedactTarget(target), more)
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
	case NeedsHostKey(target):
		return model.TransportSSH
	case strings.HasPrefix(target, "docker:"):
		return model.TransportDocker
	case document.Understands(target):
		return model.TransportFacts
	case device.Understands(target):
		return device.Transport(target)
	}
	return model.TransportLocal
}
