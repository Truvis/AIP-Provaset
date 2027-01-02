package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
	"provaset/internal/vercmp"
)

var (
	bg    = context.Background()
	start = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	operator = person("otto", core.RoleOperator)
	viewer   = person("vera", core.RoleViewer)
)

func person(name string, roles ...core.Role) core.Principal {
	return core.Principal{Kind: core.KindUser, ID: name + "-id", UserID: name + "-id", Name: name, Roles: roles, Address: "192.0.2.1"}
}

// bench is an engine with a real store and a scanner that does what a test
// says.
type bench struct {
	t       *testing.T
	path    string
	store   *store.Store
	content *Content
	engine  *Engine
	scans   *core.ScanService
	notices *notebook
	opts    Options

	mu   sync.Mutex
	at   time.Time
	step time.Duration // the clock moves by it with each look
	// set is what the content source delivers, by the next pull.
	set *content.Set
	// hosts says what happens on a machine, by target.
	hosts map[string]func(ctx context.Context, set *content.Set, o scan.Options) answer
	// now and most count machines that are scanned at the same time.
	now, most int
	scanned   []string
	// tries counts the machines. Each one was tried a day after the one before,
	// so that the queue takes them in the order in which a test makes them.
	// Without that chance decides, see TestShortWindow.
	tries int
}

// answer is what the fake scanner says about one machine.
type answer struct {
	err     string // the machine could not be scanned
	unknown []string
	results []scan.Result
	// containers is what the machine shows of them.
	containers *model.Containers
	rows       *model.RowData
	inventory  *model.Inventory
	toFix      []model.ToFix
	tried      []model.Tried
	conditions []model.ConditionRead
}

// testLog shows the log of the engine next to a test that fails.
func testLog(t *testing.T) *slog.Logger { return slog.New(slog.NewTextHandler(testWriter{t}, nil)) }

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	if w.t.Context().Err() == nil { // a scan that was left behind may write later
		w.t.Log(strings.TrimSpace(string(p)))
	}
	return len(p), nil
}

func newBench(t *testing.T, edit ...func(*bench, *Options)) *bench {
	t.Helper()
	b := &bench{t: t, path: filepath.Join(t.TempDir(), "console.db"), notices: &notebook{}, at: start, hosts: map[string]func(context.Context, *content.Set, scan.Options) answer{}}
	b.store = b.open()
	b.set = contentSet(1, "CVE-1", "CVE-2", "CVE-3")
	b.content = NewContent(ContentOptions{Store: b.store, Notifier: b.notices, Now: b.time, Log: testLog(t), PullInterval: time.Hour, MaxAge: 30 * 24 * time.Hour,
		pull: func(context.Context) (*content.Set, error) { return b.source() }, load: func() (*content.Set, error) { return b.source() }})
	b.opts = Options{Store: b.store, Content: b.content, Notifier: b.notices, Now: b.time, Log: testLog(t), MachinesAtOnce: 4, MachineTimeout: 5 * time.Second,
		HostKeys: core.UnimplementedHostKeys{}, Credentials: core.UnimplementedCredentials{}, Dialer: core.UnimplementedDialer{},
		run: b.run, storeAgain: 5 * time.Millisecond, grace: 100 * time.Millisecond}
	for _, f := range edit {
		f(b, &b.opts)
	}
	b.engine = New(b.opts)
	b.scans = core.NewScanService(b.opts.Store, b.engine, b.time)
	return b
}

func (b *bench) open() *store.Store {
	b.t.Helper()
	s, err := store.Open(bg, b.path, store.Options{Now: b.time, Compare: vercmp.Compare})
	no(b.t, err)
	b.t.Cleanup(func() { s.Close() })
	return s
}

// start loads the content and runs the engine until the test ends.
func (b *bench) start() (stop func() time.Duration) {
	b.t.Helper()
	ctx, cancel := context.WithCancel(bg)
	b.content.load(ctx)
	b.content.asked.Store(true)
	close(b.content.loaded)
	no(b.t, b.engine.Prepare(ctx))
	done := make(chan error, 1)
	go func() { done <- b.engine.Run(ctx) }()
	var once sync.Once
	var took time.Duration
	stop = func() time.Duration {
		once.Do(func() {
			begin := time.Now()
			cancel()
			select {
			case err := <-done:
				no(b.t, err)
			case <-time.After(10 * time.Second):
				b.t.Error("the engine does not stop")
			}
			took = time.Since(begin)
		})
		return took
	}
	b.t.Cleanup(func() { stop() })
	return stop
}

func (b *bench) time() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.at = b.at.Add(b.step)
	return b.at
}

func (b *bench) wait(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.at = b.at.Add(d)
}

// evenly tells the console that it has run for four days with a good clock.
func (b *bench) evenly() {
	b.t.Helper()
	now := b.time()
	b.update(func(tx core.Tx) error {
		for at := now.Add(-4 * 24 * time.Hour); !at.After(now); at = at.Add(12 * time.Hour) {
			if err := core.NoteClock(bg, tx, at); err != nil {
				return err
			}
		}
		return nil
	})
}

func (b *bench) source() (*content.Set, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.set == nil {
		return nil, content.ErrNoContent
	}
	return b.set, nil
}

func (b *bench) deliver(s *content.Set) {
	b.mu.Lock()
	b.set = s
	b.mu.Unlock()
}

// contentSet is a signed set of detections without any contents. The digest
// has the version in it when the id ends in "!".
func contentSet(version int64, ids ...string) *content.Set {
	s := &content.Set{Verified: true, KeyID: "key-1", Raw: map[string][]byte{}, Index: &model.Index{ContentVersion: version, GeneratedAt: start.Add(-time.Hour), ExpiresAt: start.Add(14 * 24 * time.Hour)}}
	for _, id := range ids {
		id, changed := strings.CutSuffix(id, "!")
		digest := strings.Repeat("a", 64)
		if changed {
			digest = fmt.Sprintf("%064d", version)
		}
		s.Detections = append(s.Detections, &model.Detection{ID: id, Title: "Title of " + id})
		s.Index.Entries = append(s.Index.Entries, model.IndexEntry{ID: id, SHA256: digest})
	}
	return s
}

// run is the fake scanner. It keeps the promises of scan.Run.
func (b *bench) run(ctx context.Context, set *content.Set, targets []string, o scan.Options) (*model.Report, error) {
	target := targets[0]
	b.mu.Lock()
	b.now++
	b.most = max(b.most, b.now)
	b.scanned = append(b.scanned, target)
	f := b.hosts[target]
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.now--
		b.mu.Unlock()
	}()
	if f == nil {
		f = clean
	}
	a := f(ctx, set, o)
	if ctx.Err() != nil {
		return nil, fmt.Errorf("stopped: %w", ctx.Err())
	}
	tr := model.TargetReport{Target: target, Transport: model.TransportSSH, Error: a.err}
	if a.err == "" {
		tr.Containers, tr.RowData, tr.Inventory, tr.ToFix, tr.Conditions, tr.Tried = a.containers, a.rows, a.inventory, a.toFix, a.conditions, a.tried
		tr.FactsSummary = &model.FactsSummary{OS: &model.OSFact{ID: "debian", VersionID: "12", PrettyName: "Debian GNU/Linux 12"}, Packages: 1, Facts: []string{"os", "pkg", "sshd"}, CollectedAt: b.time()}
		for _, u := range a.unknown {
			tr.Unknown = append(tr.Unknown, model.UnknownFact{Path: u, Reason: "permission denied"})
		}
		for _, r := range a.results {
			o.OnResult(target, r)
			if r.Finding == nil {
				tr.DetectionsFailed = append(tr.DetectionsFailed, model.SkippedDetection{ID: r.DetectionID, Path: model.EntryPath(r.DetectionID), Reason: r.Reason})
				continue
			}
			tr.DetectionsEvaluated++
			tr.Counts.Add(r.Finding.Verdict)
			if r.Finding.Verdict.Listed() {
				tr.Findings = append(tr.Findings, *r.Finding)
			}
		}
	}
	stale := b.time().After(set.Index.ExpiresAt)
	rep := &model.Report{ScannerVersion: scan.Version(), GeneratedAt: b.time(), Strict: o.Strict || stale, Content: set.Info(b.time()), Targets: []model.TargetReport{tr}}
	rep.Content.Stale = stale
	rep.Normalize()
	rep.Tally()
	return rep, nil
}

// clean finds nothing with any detection.
func clean(_ context.Context, set *content.Set, _ scan.Options) answer {
	return finds()(nil, set, scan.Options{})
}

// finds makes a machine on which the named detections give the verdict, and
// all others do not apply.
func finds(list ...*model.Finding) func(context.Context, *content.Set, scan.Options) answer {
	return func(_ context.Context, set *content.Set, _ scan.Options) answer {
		var a answer
		for _, det := range set.Detections {
			f := result(det.ID, model.VerdictNotApplicable)
			for _, x := range list {
				if x.ID == det.ID {
					f = x
				}
			}
			a.results = append(a.results, scan.Result{DetectionID: det.ID, Finding: f})
		}
		return a
	}
}

func result(id string, v model.Verdict) *model.Finding {
	f := &model.Finding{ID: id, Title: "Title of " + id, Verdict: v, Basis: model.BasisConditionMet, Confidence: model.ConfidenceLocal, Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT1,
		Package: "openssh-server", InstalledVersion: "1.0", FixedVersion: "2.0",
		MatchedRow: &model.Row{ID: "r1", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh", PackageKind: model.PackageSource, Fixed: "2.0", Status: model.StatusFixed,
			Source: model.RowSource{Name: "tracker", URL: "https://example.com/tracker", Licence: "unstated"}}}
	if v == model.VerdictNotAffected {
		f.InstalledVersion = "2.0"
	}
	f.Normalize()
	return f
}

func fails(text string) func(context.Context, *content.Set, scan.Options) answer {
	return func(context.Context, *content.Set, scan.Options) answer { return answer{err: text} }
}

// host sets what happens on a machine.
func (b *bench) host(m core.Machine, f func(context.Context, *content.Set, scan.Options) answer) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hosts[m.Target] = f
}

// machine makes an offline machine: it needs neither a key nor a host key, so
// these tests are about the queue and the findings.
func (b *bench) machine(name string, tags ...string) core.Machine {
	b.t.Helper()
	m := core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessRootfs, Target: "rootfs:/mnt/" + name, Tags: append([]string{}, tags...), Enabled: true,
		HostKey: core.HostKeyNone, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: b.time()}
	if b.tries >= 0 {
		b.tries++
		m.LastScanAt = start.AddDate(-1, 0, b.tries)
	}
	b.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
	b.engine.opts.Mounts = append(b.engine.opts.Mounts, "/mnt/"+name)
	return m
}

func (b *bench) update(f func(tx core.Tx) error) {
	b.t.Helper()
	no(b.t, b.store.Update(bg, f))
}

func ask[T any](b *bench, f func(r core.Reader) (T, error)) T {
	b.t.Helper()
	var out T
	no(b.t, b.store.View(bg, func(r core.Reader) (err error) { out, err = f(r); return err }))
	return out
}

// queue starts a scan of machines.
func (b *bench) queue(ms ...core.Machine) core.Scan {
	b.t.Helper()
	var in core.NewScan
	for _, m := range ms {
		in.MachineIDs = append(in.MachineIDs, m.ID)
	}
	s, err := b.scans.Start(bg, operator, in)
	no(b.t, err)
	return s
}

// done waits until a scan has ended and was closed.
func (b *bench) done(id string) core.Scan {
	b.t.Helper()
	var s core.Scan
	b.until("the scan ends", func() bool {
		open := false
		no(b.t, b.store.View(bg, func(r core.Reader) (err error) {
			if s, err = r.Scan(bg, id); err != nil || !s.State.Ended() {
				return err
			}
			left, err := r.ScansToClose(bg, 100)
			open = slices.ContainsFunc(left, func(x core.Scan) bool { return x.ID == id })
			for _, state := range []core.TargetState{core.TargetRunning, core.TargetQueued} {
				n, cerr := r.CountScanTargets(bg, id)
				open, err = open || n[state] > 0, errors.Join(err, cerr)
			}
			return err
		}))
		return s.State.Ended() && !open
	})
	return s
}

// scan starts a scan of machines and waits for its end.
func (b *bench) scan(ms ...core.Machine) core.Scan {
	b.t.Helper()
	return b.done(b.queue(ms...).ID)
}

func (b *bench) until(what string, f func() bool) {
	b.t.Helper()
	// Long, because the race detector on a busy machine needs it. A test that
	// passes does not wait.
	b.untilWithin(3*time.Minute, what, f)
}

func (b *bench) untilWithin(limit time.Duration, what string, f func() bool) {
	b.t.Helper()
	for end := time.Now().Add(limit); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			b.t.Fatalf("waited %s until %s", limit, what)
		}
	}
}

func (b *bench) targets(id string) []core.ScanTarget {
	b.t.Helper()
	return ask(b, func(r core.Reader) (core.List[core.ScanTarget], error) {
		return r.ScanTargets(bg, id, nil, core.Page{Limit: core.MaxPageSize})
	}).Items
}

func (b *bench) findings(m core.Machine) map[string]core.Finding {
	b.t.Helper()
	return ask(b, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) })
}

// history is the history of a finding, the oldest event first.
func (b *bench) history(f core.Finding) string {
	b.t.Helper()
	var out []string
	for _, e := range slices.Backward(ask(b, func(r core.Reader) (core.List[core.FindingEvent], error) {
		return r.FindingEvents(bg, f.ID, core.Page{})
	}).Items) {
		text := string(e.Kind) + " by " + string(e.Cause)
		if e.Reason != "" {
			text += " (" + e.Reason + ")"
		}
		out = append(out, text)
	}
	return strings.Join(out, ", ")
}

func (b *bench) read(m core.Machine) core.Machine {
	b.t.Helper()
	return ask(b, func(r core.Reader) (core.Machine, error) { return r.Machine(bg, m.ID) })
}

func no(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantError(t *testing.T, err error, code core.Code, words ...string) {
	t.Helper()
	var e *core.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("got %v, want an error of code %s", err, code)
	}
	for _, w := range words {
		if !strings.Contains(e.Message, w) {
			t.Errorf("the message is %q and should have %q", e.Message, w)
		}
	}
}

// notebook is a Notifier that writes down what it is told.
type notebook struct {
	mu   sync.Mutex
	list []core.Notice
	err  error
	// failed counts the calls that got err.
	failed int
}

// fail makes every later call end with err.
func (n *notebook) fail(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.err, n.failed = err, 0
}

func (n *notebook) Notify(_ context.Context, _ core.Tx, x core.Notice) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.err == nil {
		n.list = append(n.list, x)
	} else {
		n.failed++
	}
	return n.err
}

// take returns the notices since the last call, each as one line.
func (n *notebook) take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []string{}
	for _, x := range n.list {
		out = append(out, string(x.Kind)+": "+x.Subject+" | "+strings.Join(x.Lines, " | "))
	}
	n.list = nil
	return out
}

func sameLines(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\ngot\n  %s\nwant\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}
