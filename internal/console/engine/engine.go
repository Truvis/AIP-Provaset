package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// Options are the parts of an Engine.
type Options struct {
	Store       core.Store
	Content     *Content
	Dialer      core.Dialer
	Credentials core.Credentials
	HostKeys    core.HostKeys
	Notifier    core.Notifier // may be nil
	// Gate is that of the dialer. While it is closed no machine is taken out of
	// the queue. Without one nothing is ever stopped.
	Gate *core.Gate
	Log  *slog.Logger // nil drops the lines
	Now  func() time.Time

	// MachinesAtOnce is how many machines are scanned at the same time,
	// MachineTimeout how long one may take.
	MachinesAtOnce int
	MachineTimeout time.Duration
	// Strict is scan.strict of the configuration. It holds for every scan.
	Strict bool
	// Mounts are the paths that rootfs machines may name.
	Mounts []string

	// run and facts replace internal/scan in tests of this package, and
	// storeAgain the first pause before a result is stored again.
	run        func(ctx context.Context, set *content.Set, targets []string, opts scan.Options) (*model.Report, error)
	facts      func(ctx context.Context, target string, dets []*model.Detection, opts scan.Options) (*model.Facts, error)
	storeAgain time.Duration
	// grace is how long a scan may go on after its time was over or it was
	// cancelled, before the engine no longer waits for it.
	grace time.Duration
	// connect bounds a connection and its login.
	connect time.Duration
}

// Defaults that the configuration does not have.
const (
	// lookEvery is how often the queue is looked at when nobody calls Wake:
	// for windows that end, and as a second line.
	lookEvery = 5 * time.Second
	// maxPeople is how many machines are read at the same time for people who
	// wait for it, next to the scans.
	maxPeople = 8
	// maxFetches is how many host keys are fetched at the same time. It is
	// little work. The worker that fetches those of imported machines takes 32
	// of these places, and a person who adds a machine must not wait behind it.
	maxFetches = 40
)

// Engine runs the queue of scans. It implements core.Engine and core.Worker.
type Engine struct {
	core.UnimplementedEngine
	opts Options
	log  *slog.Logger
	now  func() time.Time
	wake chan struct{}
	// people and fetches have the places of maxPeople and maxFetches.
	people, fetches chan struct{}

	mu sync.Mutex
	// runs are the scans that this process works on, by id.
	runs map[string]*run
	// later is when a scan that could not be closed is tried again.
	later map[string]retry
	// early are machines that somebody has stopped in the moment between their turn and
	// their job, with the reason, by targetKey.
	early map[string]string
	// busy is the number of machines that are being scanned.
	busy     int
	prepared bool
	jobs     sync.WaitGroup
}

var (
	_ core.Engine   = (*Engine)(nil)
	_ core.Worker   = (*Engine)(nil)
	_ core.Preparer = (*Engine)(nil)
)

// run is a scan while it runs.
type run struct {
	// content is the set that the whole scan uses, whatever is pulled
	// meanwhile. Nil for an access check without content.
	content *activeSet
	running map[int]*job // by position
	// report has the entries of the machines that have ended.
	report core.ReportPacker
}

// job is one machine of a scan.
type job struct {
	cancel context.CancelFunc
	// why is set when somebody has stopped this machine and not its scan.
	why   atomic.Pointer[string]
	phase atomic.Int32
	// log is nil for a check that a person waits for: nobody asks for its lines.
	log *runlog.Recorder
}

// New makes an engine. It does nothing before Run.
func New(opts Options) *Engine {
	e := &Engine{opts: opts, log: logger(opts.Log), now: opts.Now, wake: make(chan struct{}, 1), people: make(chan struct{}, maxPeople), fetches: make(chan struct{}, maxFetches), runs: map[string]*run{}, later: map[string]retry{}, early: map[string]string{}}
	if e.now == nil {
		e.now = time.Now
	}
	if e.opts.MachinesAtOnce <= 0 {
		e.opts.MachinesAtOnce = scan.DefaultConcurrency
	}
	if e.opts.MachineTimeout <= 0 {
		e.opts.MachineTimeout = scan.DefaultTargetTimeout
	}
	if e.opts.run == nil {
		e.opts.run = scan.Run
	}
	if e.opts.facts == nil {
		e.opts.facts = scan.Facts
	}
	if e.opts.storeAgain <= 0 {
		e.opts.storeAgain = 200 * time.Millisecond
	}
	if e.opts.grace <= 0 {
		e.opts.grace = 15 * time.Second
	}
	if e.opts.connect <= 0 {
		e.opts.connect = 15 * time.Second
	}
	opts.Content.changed = e.Wake
	return e
}

// Name implements core.Worker.
func (e *Engine) Name() string { return "engine" }

// Wake implements core.Engine.
func (e *Engine) Wake() {
	select {
	case e.wake <- struct{}{}:
	default: // it is about to look anyway
	}
}

// CancelScan implements core.Engine. The state in the store is final already,
// so a result that comes in later is dropped. This ends the connections.
func (e *Engine) CancelScan(scanID string) {
	e.mu.Lock()
	if r := e.runs[scanID]; r != nil {
		for _, j := range r.running {
			j.cancel()
		}
	}
	e.mu.Unlock()
	e.Wake() // the scan has to be closed
}

func targetKey(scanID string, position int) string { return fmt.Sprint(scanID, "/", position) }

// CancelTarget implements core.Engine.
func (e *Engine) CancelTarget(scanID string, position int, why string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r := e.runs[scanID]; r != nil && r.running[position] != nil {
		r.running[position].stop(why)
		return
	}
	e.early[targetKey(scanID, position)] = why
}

func (j *job) stop(why string) {
	j.why.Store(&why)
	j.cancel()
}

// Phases implements core.Engine.
func (e *Engine) Phases(_ context.Context, scanID string) (map[int]core.ScanPhase, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[int]core.ScanPhase{}
	if r := e.runs[scanID]; r != nil {
		for i, j := range r.running {
			out[i] = core.ScanPhase(j.phase.Load())
		}
	}
	return out, nil
}

// Prepare implements core.Preparer. What was queued or running when the
// process before ended is interrupted: its connections are gone, and nobody
// would notice that a part of the scan is older than the rest. It has to happen
// before anybody can start a new scan, or that one would be interrupted too.
func (e *Engine) Prepare(ctx context.Context) error {
	e.mu.Lock()
	done := e.prepared
	e.prepared = true
	e.mu.Unlock()
	if done {
		return nil
	}
	ctx, cancel := context.WithTimeoutCause(ctx, prepareTimeout, errors.New("the database stayed busy"))
	defer cancel()
	if !e.again(ctx, "scans of the time before the start could not be marked", func(ctx context.Context) error {
		return e.opts.Store.Update(ctx, func(tx core.Tx) error {
			n, err := tx.InterruptScans(ctx, e.now())
			if n > 0 {
				e.log.Warn("scans were interrupted by the end of the console", "scans", n)
			}
			return err
		})
	}) {
		return context.Cause(ctx)
	}
	return nil
}

// prepareTimeout is how long the start waits for another process, for example
// a backup, to let go of the database.
const prepareTimeout = time.Minute

// Run implements core.Worker.
func (e *Engine) Run(ctx context.Context) error {
	defer e.stop()
	if err := e.Prepare(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for {
		e.look(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-e.wake:
		case <-tick.C:
		}
	}
}

// stopGrace is how long the end waits for the machines that are being scanned.
// The console gives all workers together five seconds.
const stopGrace = 3 * time.Second

// stop waits for the running machines. Their contexts have ended, and what
// they bring is not stored: the next start marks them as interrupted.
func (e *Engine) stop() {
	done := make(chan struct{})
	go func() { e.jobs.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(stopGrace):
		e.log.Warn("some machines were still being scanned at the end")
	}
}

// again runs f until it works, with growing pauses. It reports false when ctx
// ends first.
func (e *Engine) again(ctx context.Context, what string, f func(ctx context.Context) error) bool {
	for wait := e.opts.storeAgain; ; wait = min(2*wait, 30*time.Second) {
		err := f(ctx)
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		e.log.Error(what, "error", err, "next", wait)
		if !sleep(ctx, wait) {
			return false
		}
	}
}

// look works off what is due: windows that are over, machines that can start
// and scans that have ended.
func (e *Engine) look(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			e.log.Error("internal error in the queue", "error", r, "stack", string(debug.Stack()))
		}
	}()
	if err := e.skipLate(ctx); err != nil && ctx.Err() == nil {
		e.log.Error("the windows of schedules could not be checked", "error", err)
	}
	for ctx.Err() == nil {
		started, err := e.next(ctx)
		if err != nil && ctx.Err() == nil {
			e.log.Error("the queue could not be read", "error", err)
		}
		if err != nil || !started {
			break
		}
	}
	if err := e.closeScans(ctx); err != nil && ctx.Err() == nil {
		e.log.Error("a scan that has ended could not be closed", "error", err)
	}
}

// skipLate leaves out the machines of schedules whose window is over.
func (e *Engine) skipLate(ctx context.Context) error {
	return e.opts.Store.Update(ctx, func(tx core.Tx) error {
		now := e.now()
		late, err := tx.SkipLateTargets(ctx, now)
		if err != nil {
			return err
		}
		for id, n := range late {
			s, err := tx.Scan(ctx, id)
			if err != nil {
				return err
			}
			name := "A schedule"
			if s.ScheduleID != "" {
				if x, err := tx.Schedule(ctx, s.ScheduleID); err == nil {
					name = core.Visible(x.Name, core.MaxMachineName)
				}
			}
			e.log.Warn("the window of a schedule was over", "schedule", name, "scan", id, "skipped", n)
			if err := core.Tell(ctx, e.opts.Notifier, tx, core.Notice{Kind: core.NoticeScheduleCut, At: now, Path: "/scans/" + id,
				Subject: name + ": " + core.SomeMachines(n, s.Machines) + " left over",
				Lines:   []string{"The latest time to start another machine was " + s.StartBefore.UTC().Format("2 January 2006, 15:04 UTC") + ". The next run begins with them."}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// next starts the next machine of the queue when there is a free place. It
// reports whether it did.
func (e *Engine) next(ctx context.Context) (bool, error) {
	if e.opts.Gate.Stopped() != nil || !e.take() {
		return false, nil
	}
	started := false
	defer func() {
		if !started {
			e.free()
		}
	}()
	// Nothing starts before it is known whether there is stored content.
	select {
	case <-e.opts.Content.loaded:
	default:
		return false, nil // Content calls Wake
	}
	set := e.opts.Content.active.Load()
	var t core.ScanTarget
	var s core.Scan
	var m core.Machine
	level := core.LogNormal
	refused, lost := false, false
	err := e.opts.Store.Update(ctx, func(tx core.Tx) error {
		now := e.now()
		var ok bool
		var err error
		if t, ok, err = tx.ClaimScanTarget(ctx, now); err != nil || !ok {
			return err
		}
		if s, err = tx.Scan(ctx, t.ScanID); err != nil {
			return err
		}
		if s.State == core.ScanQueued {
			s.State, s.StartedAt = core.ScanRunning, now
			if set != nil {
				s.ContentVersion, s.ContentKeyID, s.ContentStale = set.version, set.set.KeyID, set.stale(now)
			}
			s.Strict = s.Strict || e.opts.Strict || s.ContentStale
			if problem := e.opts.Content.refused(set, now); problem != nil && s.Kind == core.KindScan {
				if ready, why := e.opts.Content.Ready(now); ready || why == "" {
					return errContentComes
				}
				// No machine is contacted, and nothing on it changes.
				refused = true
				s.State, s.Error, s.FinishedAt = core.ScanFailed, problem.Error(), now
				t.State, t.FinishedAt = core.TargetCancelled, now
				if _, err := tx.CancelQueuedTargets(ctx, s.ID, now); err != nil {
					return err
				}
				if err := tx.UpdateScanTarget(ctx, t); err != nil {
					return err
				}
			}
			if err := tx.UpdateScan(ctx, s); err != nil {
				return err
			}
		}
		if refused {
			return nil
		}
		m, err = tx.Machine(ctx, t.Machine.ID)
		if errors.Is(err, core.ErrNotFound) {
			// Deleting a machine cancels what waits for it. If a place in the
			// queue is left all the same, it must not hold up the ones behind it.
			lost = true
			t.State, t.Error, t.FinishedAt = core.TargetCancelled, "The machine was deleted.", now
			return tx.UpdateScanTarget(ctx, t)
		}
		if err == nil && !m.Enabled {
			// Somebody has switched it off since the scan was queued. That is how one
			// machine is left out, and a queue can be hours long.
			lost = true
			t.State, t.Error, t.FinishedAt = core.TargetCancelled, "The machine was paused before its turn.", now
			return tx.UpdateScanTarget(ctx, t)
		}
		started = err == nil
		if started {
			level = levelOf(ctx, tx, s, m, now)
		}
		return err
	})
	if errors.Is(err, errContentComes) {
		started = false
		return false, nil // Content calls Wake
	}
	if err != nil {
		started = false
		return false, err
	}
	if refused {
		e.log.Error("a scan did not start", "scan", s.ID, "error", s.Error)
		return true, nil // the next one may be an access check, which can
	}
	if lost {
		return true, nil
	}
	if !started {
		return false, nil
	}

	// A stop ends it like a cancel, also one that came since the look above.
	jctx, cancel := e.opts.Gate.Hold(ctx)
	j := &job{cancel: cancel, log: runlog.New(core.RunLog{Kind: core.LogKindOf(s.Kind, m.Kind), ScanID: s.ID, Position: t.Position, Machine: m.Ref(), Owner: m.Owner, System: m.OS, Level: level,
		Engine: scan.Version(), ContentVersion: s.ContentVersion, StartedAt: t.StartedAt})}
	j.phase.Store(int32(core.PhaseConnect))
	e.mu.Lock()
	r := e.runs[s.ID]
	if r == nil {
		r = &run{content: set, running: map[int]*job{}}
		e.runs[s.ID] = r
	}
	r.running[t.Position] = j
	if why, ok := e.early[targetKey(s.ID, t.Position)]; ok {
		delete(e.early, targetKey(s.ID, t.Position))
		j.stop(why)
	}
	e.mu.Unlock()
	e.jobs.Go(func() {
		defer e.Wake()
		defer e.free()
		defer func() {
			cancel()
			e.mu.Lock()
			delete(r.running, t.Position)
			e.mu.Unlock()
		}()
		e.do(ctx, jctx, r, j, s, t, m)
	})
	return true, nil
}

// errContentComes takes the claim of a machine back: the first pull since the start goes on.
var errContentComes = errors.New("the content is on its way")

func (e *Engine) take() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.busy >= e.opts.MachinesAtOnce {
		return false
	}
	e.busy++
	return true
}

func (e *Engine) free() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.busy--
}

// do scans one machine and stores the result. ctx ends with the console, jctx
// also when the scan is cancelled.
func (e *Engine) do(ctx, jctx context.Context, r *run, j *job, s core.Scan, t core.ScanTarget, m core.Machine) {
	// A scan can have been cancelled between the claim and the moment at which
	// CancelScan could find the job.
	if err := e.opts.Store.View(jctx, func(rd core.Reader) error {
		now, err := rd.Scan(jctx, s.ID)
		if err == nil && now.State.Ended() {
			j.cancel()
		}
		return err
	}); err != nil && jctx.Err() == nil {
		e.log.Warn("the state of the scan could not be read", "scan", s.ID, "error", err)
	}
	var out outcome
	if jctx.Err() == nil {
		out = e.guarded(jctx, j, func() outcome {
			if s.Kind == core.KindAccess {
				return e.check(jctx, r.content, j, s, m)
			}
			return e.scan(jctx, r.content, j, s, m)
		})
	}
	out.cancelled = jctx.Err() != nil
	if why := j.why.Load(); why != nil {
		out.why = *why
	}
	j.phase.Store(int32(core.PhaseStore))
	out.log, out.done = j.log, time.Now()
	tries := 0
	failed := func(why string) outcome {
		return outcome{kind: core.ErrorOther, report: model.TargetReport{Target: t.Target, Error: why}, log: j.log, done: out.done}
	}
	e.again(ctx, "the result of a machine could not be stored", func(ctx context.Context) error {
		// A result that cannot be stored must not keep the machine out of every
		// later scan. After some time, only that it failed is stored.
		if tries++; tries == maxStoreTries {
			out = failed("The result could not be stored in the database of the console.")
		}
		err := e.store(ctx, r, s, t, out)
		if value, number := (*json.MarshalerError)(nil), (*json.UnsupportedValueError)(nil); errors.As(err, &value) || errors.As(err, &number) {
			// The machine has written something that no time or number can be. Another try
			// changes nothing, and the database is not at fault.
			e.log.Error("a machine gave an answer that cannot be written down", "machine", m.ID, "error", err)
			out = failed("The machine gave an answer that cannot be read.")
			return e.store(ctx, r, s, t, out)
		}
		return err
	})
}

// maxStoreTries is how often the engine tries to store a result as it is.
const maxStoreTries = 8

// outcome is what became of one machine.
type outcome struct {
	cancelled bool
	why       string // who has stopped this machine alone
	report    model.TargetReport
	// kind is the cause of report.Error, and text says it better than the
	// scanner when the console itself refused something.
	kind    core.ErrorKind
	text    string
	results []core.DetectionResult
	// inventory is nil when the list of packages could not be read.
	inventory *core.Inventory
	// uses says for each finding whether the machine uses what the flaw is in, and whether it
	// applies, by detection.
	// contents is nil when nothing could be read.
	uses     map[string]core.SeenUse
	contents *core.MachineContents
	old      []core.OldProgram
	services *core.MachineServices // nil for a web address
	took     map[string]time.Duration
	strict   bool
	stale    bool
	// access is set for an access check, read for a scan that has read the
	// machine: both say what could be read, and the page of the machine shows
	// the last one.
	access, read *core.AccessResult
	// log is that of the run, nil without one, and done when the machine was let go.
	log  *runlog.Recorder
	done time.Time
}

func failed(target string, kind core.ErrorKind, format string, args ...any) outcome {
	return outcome{kind: kind, report: model.TargetReport{Target: target, Error: fmt.Sprintf(format, args...)}}
}

// guarded runs f so that nothing it does can stop the engine: a panic is a
// failure of this machine, and when f does not come back in time or after a
// cancel, it is left behind.
func (e *Engine) guarded(jctx context.Context, j *job, f func() outcome) outcome {
	ch := make(chan outcome, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				e.log.Error("internal error while scanning", "error", r, "stack", string(debug.Stack()))
				ch <- failed("", core.ErrorOther, "internal error: %v", r)
			}
		}()
		ch <- f()
	}()
	limit := time.NewTimer(e.opts.MachineTimeout + e.opts.grace)
	defer limit.Stop()
	select {
	case out := <-ch:
		return out
	case <-limit.C:
		e.log.Error("a scan did not end in its time and is left behind", "limit", e.opts.MachineTimeout)
		return failed("", core.ErrorTimeout, "not finished within %s: the scan did not come back", e.opts.MachineTimeout)
	case <-jctx.Done():
	}
	// Cancelled. The connections are closed, so f ends soon.
	select {
	case out := <-ch:
		return out
	case <-time.After(min(e.opts.grace, 2*time.Second)):
		return outcome{}
	}
}

// follow keeps the phase of the job next to what else wants to know the step.
func (j *job) follow(next func(string, scan.Step)) func(string, scan.Step) {
	return func(target string, to scan.Step) {
		next(target, to)
		switch to {
		case scan.StepRead:
			j.phase.Store(int32(core.PhaseRead))
		case scan.StepCheck:
			j.phase.Store(int32(core.PhaseCheck))
		}
	}
}

// scan runs the scanner once for one machine.
func (e *Engine) scan(ctx context.Context, set *activeSet, j *job, s core.Scan, m core.Machine) outcome {
	c, opts, err := e.connectWith(ctx, m, s.Care)
	if err != nil {
		return e.noWay(m, err)
	}
	j.record(c, &opts)
	opts.Strict, opts.OnStep = s.Strict, j.follow(opts.OnStep)
	if err := e.realTests(ctx, m, &opts); err != nil {
		return failed(m.Target, core.ErrorOther, "the rules for real tests could not be read: %v", err)
	}
	// What the machine had before is read first: without it a flaw of the
	// version data that is gone would not be told of.
	earlier, err := e.earlier(ctx, m.ID)
	if err != nil {
		return failed(m.Target, core.ErrorOther, "the earlier findings of the machine could not be read: %v", err)
	}
	last, err := e.lastTried(ctx, m.ID)
	if err != nil {
		return failed(m.Target, core.ErrorOther, "the real tests of the last scan could not be read: %v", err)
	}
	opts.LastTried = func(string) []scan.EarlierTry { return last }
	var results []core.DetectionResult
	var inventory *core.Inventory
	var old []core.OldProgram
	var services *core.MachineServices
	var took map[string]time.Duration
	uses := map[string]core.SeenUse{}
	read := newAccessResult(set)
	web := core.AccessSource{Fact: "http", Detections: []string{}}
	var mu sync.Mutex
	opts.Earlier = func(string) []scan.Earlier { return earlier }
	// Which ports are open belongs on the page of every machine. It is one command.
	opts.Also = []model.FactRequest{{Fact: model.FactListeners}}
	opts.OnFacts = func(_ string, f *model.Facts) {
		mu.Lock()
		defer mu.Unlock()
		inventory, old = inventoryOf(f), oldPrograms(set.set.Detections, f)
		seen := core.ServicesOfFacts(f)
		services = &seen
		j.log.KeepFacts(f)
		e.whatWasRead(ctx, set.set.Detections, f, &read)
	}
	opts.OnTimes = func(_ string, times map[string]time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		took = times
	}
	opts.OnResult = func(_ string, r scan.Result) {
		mu.Lock()
		defer mu.Unlock()
		if r.Finding != nil && (r.Finding.InUse != nil || r.Finding.Applies != nil) {
			// Both are of the moment, and are kept beside the result: a part that was loaded or a
			// setting that was changed does not make another finding.
			uses[r.DetectionID] = core.SeenUse{Use: r.Finding.InUse, Applies: r.Finding.Applies}
			f := *r.Finding
			f.InUse, f.Applies = nil, nil
			r.Finding = &f
		}
		results = append(results, core.NewDetectionResult(r.DetectionID, r.Finding, r.Reason, r.Gone))
		if m.Kind == core.AccessWeb {
			webAnswer(&web, r)
		}
	}
	rep, err := e.opts.run(ctx, set.set, []string{m.Target}, opts)
	switch {
	case err != nil:
		out := failed(m.Target, c.errorKind(err.Error()), "%v", err)
		out.text = c.words(err.Error())
		return out
	case len(rep.Targets) != 1:
		return failed(m.Target, core.ErrorOther, "the scanner answered for %d machines instead of one", len(rep.Targets))
	}
	out := outcome{report: rep.Targets[0], strict: rep.Strict, stale: rep.Content.Stale}
	if out.report.Error != "" {
		out.kind, out.text = c.errorKind(out.report.Error), c.words(out.report.Error)
		return out
	}
	mu.Lock()
	defer mu.Unlock()
	if m.Kind == core.AccessWeb {
		read.Sources = append(read.Sources, web)
	}
	out.results, out.inventory, out.old, out.services, out.took, out.read, out.uses = results, inventory, old, services, took, &read, uses
	if out.contents = core.ContentsOf(&out.report, s.ID, time.Time{}); out.contents != nil {
		out.old = core.WithOldOf(out.old, out.contents.Inventory) // a detection looks at a few programs only
	}
	return out
}

// newAccessResult is an access result in which nothing was read yet.
func newAccessResult(set *activeSet) core.AccessResult {
	r := core.AccessResult{Unknown: []model.UnknownFact{}, Needed: []string{}, Affected: []string{}, Sources: []core.AccessSource{}}
	if set != nil {
		r.ContentVersion = set.version
	}
	return r
}

// whatWasRead fills in what the facts of a machine say about the access to it.
func (e *Engine) whatWasRead(ctx context.Context, dets []*model.Detection, facts *model.Facts, r *core.AccessResult) {
	r.FactsSummary = model.Summarize(facts)
	r.Unknown = append(r.Unknown, facts.Unknown...)
	needed, affected := scan.Unread(ctx, dets, facts, e.opts.Strict)
	r.Needed, r.Affected = append(r.Needed, needed...), append(r.Affected, affected...)
	r.Sources = sourcesOf(dets, facts, e.opts.Strict)
}

// lastTried are the doors of a machine that its last good scan found open, each with the
// versions of its flaws: a test that cannot be asked again does not take a proven Yes away.
func (e *Engine) lastTried(ctx context.Context, machineID string) (out []scan.EarlierTry, err error) {
	err = e.opts.Store.View(ctx, func(r core.Reader) error {
		g, err := r.GroundsOfMachine(ctx, machineID)
		if err != nil {
			return err
		}
		for _, t := range g.All() {
			if t.Result != model.TryOpen || t.Doubt != "" {
				continue
			}
			on, err := r.FindingsOn(ctx, machineID, t.Flaws)
			if err != nil {
				return err
			}
			x := scan.EarlierTry{Tried: t, Installed: map[string]string{}}
			for id, f := range on {
				x.Installed[id] = f.InstalledVersion
			}
			out = append(out, x)
		}
		return nil
	})
	return out, err
}

// earlier names the findings of a machine for the scanner.
func (e *Engine) earlier(ctx context.Context, machineID string) ([]scan.Earlier, error) {
	var list []core.EarlierFinding
	if err := e.opts.Store.View(ctx, func(r core.Reader) (err error) { list, err = r.EarlierFindings(ctx, machineID); return err }); err != nil {
		return nil, err
	}
	out := make([]scan.Earlier, len(list))
	for i, f := range list {
		out[i] = scan.Earlier{ID: f.DetectionID, Distro: f.Fix.Distro, Release: f.Fix.Release, Feed: f.Feed, Added: f.Added, TookOver: f.TookOver, Closed: f.Closed}
		// A program that no package manager installed is not what a row of a
		// distribution is about, although both can have one name.
		if f.Fix.Package != "" && !f.Fix.Loose() && f.Fix.Ecosystem != model.EcosystemProduct {
			out[i].Packages = []string{f.Fix.Package}
		}
	}
	return out, nil
}

// inventoryOf takes the installed packages from the facts of a scan. Nil when
// the list could not be read.
func inventoryOf(f *model.Facts) *core.Inventory {
	if f == nil || f.Pkg == nil {
		return nil
	}
	inv := &core.Inventory{Packages: make([]core.InstalledPackage, 0, len(f.Pkg))}
	if f.Kernel != nil {
		inv.Kernel = f.Kernel.Release
	}
	for name, p := range f.Pkg {
		x := core.InstalledPackage{Name: name, Version: p.Version}
		if source, _ := kernels.Alias(p.EffectiveSource(name), ""); source != name {
			x.Source = source
		}
		inv.Packages = append(inv.Packages, x)
	}
	slices.SortFunc(inv.Packages, func(a, b core.InstalledPackage) int { return strings.Compare(a.Name, b.Name) })
	return inv
}

// oldPrograms lists what runs since before its update or the removal of its
// package. The scanner looks at the programs that a detection asks for, and at
// the kernel.
func oldPrograms(dets []*model.Detection, f *model.Facts) []core.OldProgram {
	var out []core.OldProgram
	if f == nil {
		return out
	}
	if k := f.Kernel; k != nil && k.NewerInstalled != nil && *k.NewerInstalled {
		out = append(out, core.OldProgram{Name: core.KernelProgram, Unit: core.Visible(k.Release, 100)})
	}
	type process struct{ program, name string }
	left := map[process]bool{}
	for _, det := range dets {
		for _, o := range eval.Orphans(det, f, eval.Options{}) {
			left[process{o.Program, o.Name}] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(f.Instances)) {
		for _, x := range f.Instances[name] {
			removed := left[process{name, x.Name}] && x.Running != nil && *x.Running
			if !removed && (x.Replaced == nil || !*x.Replaced) {
				continue
			}
			p := core.OldProgram{Name: core.Visible(name, 100), Removed: removed}
			if x.Name != name {
				p.Unit = core.Visible(x.Name, 100)
			}
			if !slices.Contains(out, p) && len(out) < core.MaxOldPrograms {
				out = append(out, p)
			}
		}
	}
	return out
}

// noWay is the outcome when a machine could not even be tried.
func (e *Engine) noWay(m core.Machine, err error) outcome {
	kind, text := core.ErrorOther, err.Error()
	if x := (*core.Error)(nil); errors.As(err, &x) {
		text = x.Message
	}
	if errors.Is(err, error(errNoKey)) {
		kind = core.ErrorLogin
	}
	return failed(m.Target, kind, "%s", text)
}

// check runs the collectors for an access check. It makes no finding.
func (e *Engine) check(ctx context.Context, set *activeSet, j *job, s core.Scan, m core.Machine) outcome {
	out := outcome{strict: s.Strict}
	r, err := e.access(ctx, set, j, m, e.opts.MachineTimeout)
	if err != nil {
		return e.noWay(m, err)
	}
	out.access, out.kind = &r, r.ErrorKind
	out.report = model.TargetReport{Target: m.Target, Error: r.Error, FactsSummary: r.FactsSummary, Unknown: r.Unknown}
	return out
}

// CheckAccess implements core.Engine. The caller stores the result. What a stop
// has cut off is no result: the machine would look as if it did not answer.
func (e *Engine) CheckAccess(ctx context.Context, m core.Machine) (r core.AccessResult, err error) {
	ctx, done := e.opts.Gate.Hold(ctx)
	defer done()
	defer func() {
		if stopped := core.StoppedBy(ctx); stopped != nil {
			r, err = core.AccessResult{}, stopped
		}
	}()
	release, err := place(ctx, e.people)
	if err != nil {
		return core.AccessResult{}, err
	}
	defer release()
	set, err := e.opts.Content.current(ctx)
	if err != nil {
		return core.AccessResult{}, err
	}
	return e.access(ctx, set, &job{}, m, e.interactiveTimeout())
}

// access reads everything that the content knows from a machine. A machine that
// cannot be read is a result with an error. An error of its own means that the
// console could not try.
func (e *Engine) access(ctx context.Context, set *activeSet, j *job, m core.Machine, limit time.Duration) (core.AccessResult, error) {
	r := newAccessResult(set)
	var dets []*model.Detection
	if set != nil {
		dets = set.set.Detections
	}
	c, opts, err := e.connect(ctx, m)
	if err != nil {
		if !errors.Is(err, error(errNoKey)) {
			return r, err
		}
		r.Error, r.ErrorKind, r.CheckedAt = errNoKey.Message, core.ErrorLogin, e.now()
		return r, nil
	}
	j.record(c, &opts)
	opts.TargetTimeout, opts.OnStep = limit, j.follow(opts.OnStep)
	opts.Also = []model.FactRequest{{Fact: model.FactListeners}} // as a scan does
	if m.Kind == core.AccessWeb {
		return e.accessWeb(ctx, set, c, opts, m, r)
	}
	facts, err := e.opts.facts(ctx, m.Target, dets, opts)
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	r.CheckedAt = e.now()
	if err != nil {
		text := err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			text = fmt.Sprintf("not finished within %s: %s", limit, text)
		}
		r.Error, r.ErrorKind = cut(c.words(text)), c.errorKind(text)
		return r, nil
	}
	if facts.OS == nil && facts.Pkg == nil && len(facts.Product) == 0 {
		// What a scan calls a failure is one here too.
		var why []string
		for _, u := range facts.Unknown {
			if u.Path == model.UnknownOS || u.Path == model.UnknownPkg {
				why = append(why, u.Path+": "+u.Reason)
			}
		}
		text := "nothing on the target could be identified: " + strings.Join(why, "; ")
		r.Error, r.ErrorKind = cut(text), c.errorKind(text)
		r.FactsSummary, r.Unknown = model.Summarize(facts), append(r.Unknown, facts.Unknown...)
		return r, nil
	}
	e.whatWasRead(ctx, dets, facts, &r)
	return r, nil
}

// accessWeb asks a web address with the probes of the content and forgets what
// they found. No facts can be read from it.
func (e *Engine) accessWeb(ctx context.Context, set *activeSet, c *connection, opts scan.Options, m core.Machine, r core.AccessResult) (core.AccessResult, error) {
	if set == nil {
		return r, core.Conflictf("A web address is checked with the detection content, and there is none yet.")
	}
	web := core.AccessSource{Fact: "http", Detections: []string{}}
	opts.NoTests = true                                                  // it asks only whether the address answers
	opts.OnResult = func(_ string, r scan.Result) { webAnswer(&web, r) } // one target, so one after the other
	rep, err := e.opts.run(ctx, set.set, []string{m.Target}, opts)
	if err != nil {
		return r, err
	}
	r.CheckedAt = e.now()
	if text := rep.Targets[0].Error; text != "" {
		r.Error, r.ErrorKind = cut(c.words(text)), c.errorKind(text)
		return r, nil
	}
	r.Sources = append(r.Sources, web)
	return r, nil
}

// webAnswer takes from the result of a detection what a web server says about
// itself. A server that names no version was asked and has not answered.
func webAnswer(x *core.AccessSource, r scan.Result) {
	if r.Finding == nil {
		if !x.Read && x.Reason == "" && r.Reason != "" && r.Reason != scan.ReasonNoProbe {
			x.Reason = cut(core.Visible(r.Reason, maxErrorText))
		}
		return
	}
	for _, v := range r.Finding.Evidence {
		if probe, header, ok := strings.Cut(v.Path, ".header."); ok && header != "" && strings.HasPrefix(probe, "probe.") {
			x.Read, x.Reason = true, ""
			x.Detections = append(x.Detections, r.DetectionID)
			if x.Value == "" {
				x.N, x.Value = 1, core.Visible(fmt.Sprint(v.Value), 100)
			}
			return
		}
	}
}

// maxErrorText bounds the text of an error that is kept. A machine writes a
// part of it.
const maxErrorText = 1000

func cut(s string) string {
	if r := []rune(s); len(r) > maxErrorText {
		return string(r[:maxErrorText]) + " [...]"
	}
	return s
}

// logWriter sends the warnings of the scanner to the log of the console.
type logWriter struct {
	log     *slog.Logger
	machine string
	run     *runlog.Recorder
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.run.Warned(string(p))
	w.log.Warn("the scanner says", "machine", w.machine, "text", core.Visible(strings.TrimSpace(string(p)), 4000))
	return len(p), nil
}
