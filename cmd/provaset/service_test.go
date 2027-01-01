package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/schema"
)

// clockwork runs a service on a clock that only moves when the service
// waits. Everything that happens is recorded with its time.
type clockwork struct {
	s      *service
	log    bytes.Buffer
	at     time.Time
	start  time.Time
	until  time.Duration // the run is stopped at this time
	events []string
	cancel context.CancelFunc

	pulls   []func() (*content.Set, error) // by pull. The last one repeats
	scanned func(ctx context.Context) error
	took    time.Duration // how long a scan round takes
}

func (c *clockwork) event(what string) {
	c.events = append(c.events, fmt.Sprintf("%s %s", c.at.Sub(c.start), what))
}

func newSet(version int64, expires time.Time) *content.Set {
	return &content.Set{
		Index:      &model.Index{ContentVersion: version, GeneratedAt: expires.Add(-14 * 24 * time.Hour), ExpiresAt: expires},
		Detections: []*model.Detection{{ID: "PROVASET-TEST-0001"}},
		KeyID:      "test-1", Verified: true,
	}
}

func newClockwork(t *testing.T, edit func(*config)) *clockwork {
	t.Helper()
	cfg, err := parseConfig([]byte(minimalConfig))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Report.Dir, cfg.Content.StateDir = t.TempDir(), t.TempDir()
	if edit != nil {
		edit(cfg)
	}
	c := &clockwork{start: time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC), until: 13 * time.Hour}
	c.at = c.start
	c.pulls = []func() (*content.Set, error){func() (*content.Set, error) { return newSet(7, c.start.Add(30*24*time.Hour)), nil }}
	s := newService(cfg, nil, &c.log, func() time.Time { return c.at })
	s.load = func() (*content.Set, error) { return nil, content.ErrNoContent }
	s.wait = func(ctx context.Context, d time.Duration) error {
		if d <= 0 {
			t.Errorf("waited for %s", d)
		}
		if c.at.Add(d).Sub(c.start) >= c.until {
			c.at = c.start.Add(c.until)
			c.cancel()
			return context.Canceled
		}
		c.at = c.at.Add(d)
		return nil
	}
	s.jitter = func(max time.Duration) time.Duration { return max / 2 }
	n := 0
	s.pull = func(context.Context) (*content.Set, error) {
		c.event("pull")
		p := c.pulls[min(n, len(c.pulls)-1)]
		n++
		return p()
	}
	s.scan = func(ctx context.Context, set *content.Set) (*model.Report, error) {
		c.event(fmt.Sprintf("scan v%d", set.Index.ContentVersion))
		c.at = c.at.Add(c.took)
		if c.scanned != nil {
			if err := c.scanned(ctx); err != nil {
				return nil, err
			}
		}
		rep := &model.Report{ScannerVersion: "0.1.0", GeneratedAt: c.at, Content: set.Info(c.at),
			Targets: []model.TargetReport{{Target: "local:", Transport: model.TransportLocal}}}
		rep.Normalize()
		rep.Tally()
		return rep, nil
	}
	c.s = s
	return c
}

func (c *clockwork) run(t *testing.T) []string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	defer cancel()
	c.s.run(ctx)
	if !strings.HasSuffix(c.log.String(), " stopped\n") {
		t.Errorf("the log does not end with \"stopped\":\n%s", c.log.String())
	}
	return c.events
}

func (c *clockwork) wantEvents(t *testing.T, want ...string) {
	t.Helper()
	if !reflect.DeepEqual(c.events, want) {
		t.Errorf("events:\n  %s\nwant:\n  %s\nlog:\n%s", strings.Join(c.events, "\n  "), strings.Join(want, "\n  "), c.log.String())
	}
}

func (c *clockwork) reports(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(c.s.cfg.Report.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func (c *clockwork) wantLog(t *testing.T, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(c.log.String(), p) {
			t.Errorf("the log lacks %q:\n%s", p, c.log.String())
		}
	}
}

func hours(n int) duration { return duration(time.Duration(n) * time.Hour) }

// Intervals and jitter: every pull and round starts one interval plus jitter
// after the one before, and the pull goes first when both are due.
func TestServiceSchedule(t *testing.T) {
	c := newClockwork(t, func(cfg *config) {
		cfg.Content.PullInterval, cfg.Content.PullJitter = hours(4), duration(20*time.Minute) // 4h10m with half the jitter
		cfg.Scan.Interval, cfg.Scan.Jitter = hours(6), hours(1)                               // 6h30m
	})
	c.run(t)
	c.wantEvents(t,
		"0s pull", "0s scan v7",
		"4h10m0s pull", "6h30m0s scan v7", "8h20m0s pull", "12h30m0s pull")
	if got, want := c.reports(t), []string{"report-20261224T010000Z.json", "report-20261224T073000Z.json"}; !reflect.DeepEqual(got, want) {
		t.Errorf("reports %v, want %v", got, want)
	}
	for _, name := range c.reports(t) {
		data, err := os.ReadFile(filepath.Join(c.s.cfg.Report.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(schema.ReportID, data); err != nil {
			t.Errorf("%s does not validate: %v", name, err)
		}
	}
	c.wantLog(t, "2026-12-24T01:00:00Z provaset "+model.EngineVersion+" started", "content version 7 is active, signed by test-1", "scan round finished: 1 target(s), 0 not scanned")
}

func TestServiceIntervalCountsFromTheEndOfARound(t *testing.T) {
	c := newClockwork(t, func(cfg *config) { cfg.Content.PullInterval, cfg.Scan.Interval = hours(24), hours(2) })
	c.took, c.until = 3*time.Hour, 11*time.Hour
	c.run(t)
	c.wantEvents(t, "0s pull", "0s scan v7", "5h0m0s scan v7", "10h0m0s scan v7")
}

func TestServicePullBeforeScan(t *testing.T) {
	c := newClockwork(t, func(cfg *config) {
		cfg.Content.PullInterval, cfg.Scan.Interval = hours(6), hours(6)
		cfg.Scan.OnStart = false
	})
	c.run(t)
	c.wantEvents(t, "0s pull", "6h0m0s pull", "6h0m0s scan v7", "12h0m0s pull", "12h0m0s scan v7")
}

// on_start waits for the first pull that succeeds and applies once.
func TestServiceOnStart(t *testing.T) {
	c := newClockwork(t, func(cfg *config) { cfg.Content.PullInterval, cfg.Scan.Interval = hours(1), hours(24) })
	fail := func() (*content.Set, error) { return nil, errors.New("the source is not answering") }
	c.pulls = append([]func() (*content.Set, error){fail, fail}, c.pulls...)
	c.until = 5 * time.Hour
	c.run(t)
	c.wantEvents(t, "0s pull", "1h0m0s pull", "2h0m0s pull", "2h0m0s scan v7", "3h0m0s pull", "4h0m0s pull")
	c.wantLog(t, "content pull failed and there is no content yet: the source is not answering")
}

// A failed pull keeps the current set, whether it was pulled in this process
// or by an earlier one.
func TestServiceFailedPullKeepsContent(t *testing.T) {
	c := newClockwork(t, func(cfg *config) { cfg.Content.PullInterval, cfg.Scan.Interval = hours(5), hours(6) })
	good := c.pulls[0]
	bad := func() (*content.Set, error) { return nil, fmt.Errorf("pull: %w", content.ErrBadSignature) }
	c.pulls = []func() (*content.Set, error){good, bad, func() (*content.Set, error) { return newSet(8, c.start.Add(30*24*time.Hour)), nil }}
	c.run(t)
	c.wantEvents(t, "0s pull", "0s scan v7", "5h0m0s pull", "6h0m0s scan v7", "10h0m0s pull", "12h0m0s scan v8")
	c.wantLog(t, "content pull failed, version 7 stays in use: pull: index signature does not verify",
		"the next content pull is at "+c.start.Add(10*time.Hour).UTC().Format(time.RFC3339))

	c = newClockwork(t, nil)
	c.s.load = func() (*content.Set, error) { return newSet(5, c.start.Add(time.Hour*24)), nil }
	c.pulls = []func() (*content.Set, error){bad}
	c.until = 7 * time.Hour
	c.run(t)
	if last := c.events[len(c.events)-1]; last != "6h0m0s scan v5" {
		t.Errorf("last event %q, want the scheduled round with the stored set", last)
	}
	c.wantLog(t, "content version 5 is active from an earlier pull", "version 5 stays in use")

	// The new set verified and could not be stored: the one before it.
	c = newClockwork(t, func(cfg *config) { cfg.Scan.OnStart = false })
	c.pulls = []func() (*content.Set, error){func() (*content.Set, error) {
		return newSet(4, c.start.Add(time.Hour*24)), content.ErrActivation
	}}
	c.until = 7 * time.Hour
	c.run(t)
	if last := c.events[len(c.events)-1]; last != "6h0m0s scan v4" {
		t.Errorf("last event %q, want a round with the set that stays active", last)
	}
}

func TestServiceSkipsRoundsWithoutUsableContent(t *testing.T) {
	c := newClockwork(t, func(cfg *config) { cfg.Content.PullInterval = hours(24) })
	c.pulls = []func() (*content.Set, error){func() (*content.Set, error) { return nil, errors.New("down") }}
	c.until = 7 * time.Hour
	c.run(t)
	c.wantEvents(t, "0s pull")
	c.wantLog(t, "scan round skipped: no content was pulled yet")

	// The content was generated 14 days before it expires. It expires during
	// the run, so it is then older than the limit and refused.
	c = newClockwork(t, func(cfg *config) {
		cfg.Content.PullInterval = hours(100)
		cfg.Content.MaxContentAge = hours(24)
	})
	c.pulls = []func() (*content.Set, error){func() (*content.Set, error) { return newSet(7, c.start.Add(8*time.Hour)), nil }}
	c.run(t)
	c.wantEvents(t, "0s pull", "0s scan v7", "6h0m0s scan v7")
	c.wantLog(t, "scan round skipped until newer content arrives")
	if n := len(c.reports(t)); n != 2 {
		t.Errorf("%d reports, want 2", n)
	}
}

// A round that fails or whose report cannot be written does not end the
// service. No report is ever replaced.
func TestServiceRoundFailures(t *testing.T) {
	c := newClockwork(t, nil)
	n := 0
	c.scanned = func(context.Context) error {
		if n++; n == 1 {
			return errors.New("boom")
		}
		return nil
	}
	c.run(t)
	c.wantLog(t, "scan round failed: boom", "scan round finished")
	if got := c.reports(t); len(got) != 2 {
		t.Errorf("reports %v, want 2", got)
	}

	c = newClockwork(t, func(cfg *config) { cfg.Report.Dir = filepath.Join(cfg.Report.Dir, "gone") })
	c.run(t)
	c.wantLog(t, "the report of this round could not be written")

	c = newClockwork(t, func(cfg *config) { cfg.Report.Format = formatTable })
	taken := write(t, filepath.Join(c.s.cfg.Report.Dir, "report-20261224T010000Z.txt"), []byte("keep me"))
	c.until = time.Minute
	c.run(t)
	if data, _ := os.ReadFile(taken); string(data) != "keep me" {
		t.Error("an existing report was replaced")
	}
	if got := c.reports(t); !reflect.DeepEqual(got, []string{"report-20261224T010000Z-2.txt", "report-20261224T010000Z.txt"}) {
		t.Errorf("reports %v", got)
	}
}

// A signal in the middle of a pull or a round ends the service at once and
// leaves no report.
func TestServiceStopsDuringWork(t *testing.T) {
	c := newClockwork(t, nil)
	c.scanned = func(ctx context.Context) error {
		c.cancel()
		return ctx.Err()
	}
	c.run(t)
	c.wantEvents(t, "0s pull", "0s scan v7")
	c.wantLog(t, "scan round interrupted, no report was written")
	if got := c.reports(t); len(got) != 0 {
		t.Errorf("reports %v, want none", got)
	}

	c = newClockwork(t, nil)
	c.pulls = []func() (*content.Set, error){func() (*content.Set, error) {
		c.cancel()
		return nil, context.Canceled
	}}
	c.run(t)
	c.wantEvents(t, "0s pull")
	if strings.Contains(c.log.String(), "pull failed") {
		t.Errorf("a stop was logged as a failed pull:\n%s", c.log.String())
	}
}

func TestRandomUpTo(t *testing.T) {
	if d := randomUpTo(0); d != 0 {
		t.Errorf("randomUpTo(0) = %s", d)
	}
	low, high := false, false
	for range 2000 {
		d := randomUpTo(time.Second)
		if d < 0 || d > time.Second {
			t.Fatalf("randomUpTo(1s) = %s", d)
		}
		low, high = low || d < 200*time.Millisecond, high || d > 800*time.Millisecond
	}
	if !low || !high {
		t.Error("the jitter does not spread over its range")
	}
}

func TestLogLinesStayLines(t *testing.T) {
	var buf bytes.Buffer
	l := &logger{w: &buf, now: func() time.Time { return time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC) }}
	l.printf("target %s", "x\n2026-12-24T01:00:00Z forged\x1b[2J")
	fmt.Fprint(l, "one\ntwo\n")
	want := "2026-12-24T01:00:00Z target x 2026-12-24T01:00:00Z forged?[2J\n2026-12-24T01:00:00Z one\n2026-12-24T01:00:00Z two\n"
	if buf.String() != want {
		t.Errorf("log %q, want %q", buf.String(), want)
	}
}

// syncBuffer is the standard error of a process that is still running.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The whole service as a real process with real content: it pulls, scans on
// its short intervals, writes valid reports, goes on after a pull that fails
// and ends with code 0 on SIGTERM and on SIGINT.
func TestServiceProcess(t *testing.T) {
	for _, sig := range []os.Signal{syscall.SIGTERM, os.Interrupt} {
		t.Run(sig.String(), func(t *testing.T) {
			t.Parallel()
			c := freshContent(t)
			base := t.TempDir()
			reports := filepath.Join(base, "reports")
			cfg := write(t, filepath.Join(base, "provaset.yaml"), []byte(fmt.Sprintf(`version: 1
content:
  source: %s
  trust_dir: %s
  state_dir: %s
  pull_interval: 100ms
scan:
  interval: 150ms
  jitter: 20ms
report:
  dir: %s
targets:
  - rootfs:%s
  - rootfs:%s
`, c.dir, c.trust, filepath.Join(base, "state"), reports, rootfs(t, sshVulnerable), filepath.Join(base, "missing"))))

			var log syncBuffer
			cmd := exec.Command(os.Args[0], "run", "--config", cfg)
			cmd.Env = append(os.Environ(), "PROVASET_TEST_AS_BINARY=1")
			cmd.Stderr = &log
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Process.Kill()
			waitFor := func(what string) {
				t.Helper()
				for deadline := time.Now().Add(20 * time.Second); !strings.Contains(log.String(), what); {
					if time.Now().After(deadline) {
						t.Fatalf("the log never said %q:\n%s", what, log.String())
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			waitFor("content version 3 is active, signed by test-1")
			waitFor("scan round finished: 2 target(s), 1 not scanned, 1 exposed")
			// Named before they are read, so that the log of a process that
			// died says what it was working on.
			if started, _, _ := strings.Cut(log.String(), "scan round finished"); strings.Count(started, " scanning rootfs:") != 2 {
				t.Errorf("the log does not name the targets of the round:\n%s", log.String())
			}
			write(t, filepath.Join(c.dir, "index.json"), []byte("{}"))
			waitFor("content pull failed, version 3 stays in use")

			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("the service ended with %v:\n%s", err, log.String())
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("the service did not stop:\n%s", log.String())
			}
			if !strings.HasSuffix(log.String(), " stopped\n") {
				t.Errorf("the log does not end with \"stopped\":\n%s", log.String())
			}
			files, err := filepath.Glob(filepath.Join(reports, "*"))
			if err != nil || len(files) == 0 {
				t.Fatalf("no report was written: %v", err)
			}
			for _, f := range files {
				data, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				if err := schema.Validate(schema.ReportID, data); err != nil {
					t.Errorf("%s: %v", filepath.Base(f), err)
				}
			}
			if left, _ := filepath.Glob(filepath.Join(reports, ".*")); len(left) != 0 {
				t.Errorf("temporary files left behind: %v", left)
			}
		})
	}
}

func TestServiceRefusesToStart(t *testing.T) {
	base := t.TempDir()
	blocked := write(t, filepath.Join(base, "file"), nil)
	cfg := write(t, filepath.Join(base, "provaset.yaml"), []byte(strings.Replace(minimalConfig, "/reports", filepath.Join(blocked, "reports"), 1)))
	provaset(t, "run", "--config", cfg).want(t, 2, "", "report.dir")
	cfg = write(t, filepath.Join(base, "typo.yaml"), []byte(minimalConfig+"tragets: []\n"))
	provaset(t, "run", "--config", cfg).want(t, 2, "", `unknown key "tragets"`)

	// A trust directory without a usable key: no pull could ever succeed.
	empty := filepath.Join(base, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, trust := range []string{filepath.Join(base, "missing"), empty} {
		text := strings.NewReplacer("/reports", filepath.Join(base, "reports"), "/trust", trust).Replace(minimalConfig)
		cfg = write(t, filepath.Join(base, "trust.yaml"), []byte(text))
		provaset(t, "run", "--config", cfg).want(t, 2, "", "content.trust_dir: ")
	}
}
