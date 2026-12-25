package engine

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// ContentOptions are the parts of Content.
type ContentOptions struct {
	Store    core.Store
	Notifier core.Notifier // may be nil
	Log      *slog.Logger  // nil drops the lines
	Now      func() time.Time

	// The settings of the configuration.
	Source, TrustDir, StateDir string
	PullInterval, PullJitter   time.Duration
	MaxAge                     time.Duration // 0: content of any age is used

	// pull and load replace internal/content in tests of this package.
	pull func(ctx context.Context) (*content.Set, error)
	load func() (*content.Set, error)
}

// Content holds the set that scans use. It implements core.Content and is the
// worker that pulls.
type Content struct {
	core.UnimplementedContent
	opts   ContentOptions
	log    *slog.Logger
	now    func() time.Time
	active atomic.Pointer[activeSet]
	// loaded is closed once the stored content was looked at.
	loaded chan struct{}
	// pulling is held for the time of a pull.
	pulling sync.Mutex
	// changed wakes who waits for the stored content.
	changed func()

	mu   sync.Mutex
	last pullRecord
	next time.Time
}

var (
	_ core.Content       = (*Content)(nil)
	_ core.ActiveContent = (*Content)(nil)
	_ core.Worker        = (*Content)(nil)
)

// pullRecord is the last pull. It is kept in the store, so that a restart does
// not hide that the content source has not answered for days.
type pullRecord struct {
	At    time.Time `json:"at"`
	Error string    `json:"error,omitempty"`
}

const (
	settingLastPull  = "content.last_pull"
	settingStaleTold = "content.stale_told"
)

// NewContent makes the service. Nothing is loaded before Run.
func NewContent(opts ContentOptions) *Content {
	c := &Content{opts: opts, log: logger(opts.Log), now: opts.Now, loaded: make(chan struct{}), changed: func() {}}
	if c.now == nil {
		c.now = time.Now
	}
	if c.opts.pull == nil {
		c.opts.pull = func(ctx context.Context) (*content.Set, error) {
			return content.Pull(ctx, content.PullOptions{Source: opts.Source, TrustDir: opts.TrustDir, StateDir: opts.StateDir,
				Validate: scan.Validate, SelfTest: eval.RunTests, MaxContentAge: opts.MaxAge, Now: c.now})
		}
	}
	if c.opts.load == nil {
		c.opts.load = func() (*content.Set, error) {
			set, err := content.LoadActive(opts.StateDir)
			if err != nil {
				return nil, err
			}
			return set, set.Revalidate(scan.Validate)
		}
	}
	return c
}

func logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l
}

// activeSet is a set with what is asked of it again and again. It is never
// changed, so a scan that began with it keeps it while another one becomes
// active.
type activeSet struct {
	set     *content.Set
	version int64
	since   time.Time
	entries map[string]core.ContentEntry
	byID    map[string]*model.Detection
	rows    []core.DetectionRow
	text    []string // of each row, in lower case, for the search
}

func newActiveSet(set *content.Set, since time.Time) *activeSet {
	a := &activeSet{set: set, since: since, entries: map[string]core.ContentEntry{}, byID: map[string]*model.Detection{}}
	for _, det := range set.Detections {
		a.byID[det.ID] = det
		row, text := rowOf(det)
		a.rows, a.text = append(a.rows, row), append(a.text, text)
	}
	if set.Index != nil {
		a.version = set.Index.ContentVersion
		// Every entry of the index is in the content, also one that was skipped
		// because it failed a check. A revoked one is not.
		for _, e := range set.Index.Entries {
			if slices.Contains(set.Index.Revoked, e.ID) {
				continue
			}
			det := a.byID[e.ID]
			a.entries[e.ID] = core.ContentEntry{SHA256: e.SHA256, Setting: det != nil && len(det.Mitigations) > 0}
		}
	}
	return a
}

// entry has the form of core.ScanStamp.Content.
func (a *activeSet) entry(id string) (core.ContentEntry, bool) {
	e, ok := a.entries[id]
	return e, ok
}

func rowOf(det *model.Detection) (core.DetectionRow, string) {
	row := core.DetectionRow{ID: det.ID, Title: det.Title, Severity: det.Severity.Label, KEV: det.KEV, Tier: det.Validation.Tier, Reviewed: det.Provenance.Reviewed(),
		Conditions: det.Exposure != nil || len(det.Mitigations) > 0, Probe: len(det.Probes) > 0, Platforms: []string{}, Packages: []string{}}
	text := []string{det.ID, det.Title}
	for _, r := range det.Applicability.Rows {
		platform := strings.TrimSpace(r.Distro + " " + r.Release)
		if platform == "" {
			platform = r.Package
		}
		row.Platforms, row.Packages = append(row.Platforms, platform), append(row.Packages, r.Package)
	}
	slices.Sort(row.Platforms)
	slices.Sort(row.Packages)
	row.Platforms, row.Packages = slices.Compact(row.Platforms), slices.Compact(row.Packages)
	return row, strings.ToLower(strings.Join(append(text, row.Packages...), "\n"))
}

// use makes a set the active one.
func (c *Content) use(set *content.Set, since time.Time) *activeSet {
	a := newActiveSet(set, since)
	c.active.Store(a)
	return a
}

// current returns the set to scan with, once the stored one was looked at.
func (c *Content) current(ctx context.Context) (*activeSet, error) {
	select {
	case <-c.loaded:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return c.active.Load(), nil
}

// Asking implements core.ActiveContent.
func (c *Content) Asking(fact string) []string {
	a := c.active.Load()
	if a == nil {
		return nil
	}
	var out []string
	for _, d := range a.set.Detections {
		if slices.ContainsFunc(d.Requires, func(r model.FactRequest) bool {
			return slices.ContainsFunc(r.UnknownPaths(), func(path string) bool { return model.UnknownCovers(fact, path) || model.UnknownCovers(path, fact) })
		}) {
			out = append(out, d.ID)
		}
	}
	slices.Sort(out)
	return out
}

// ActiveDetection implements core.ActiveContent.
func (c *Content) ActiveDetection(id string) *model.Detection {
	if a := c.active.Load(); a != nil {
		return a.byID[id]
	}
	return nil
}

// Name implements core.Worker.
func (c *Content) Name() string { return "content" }

// Run loads the stored content, pulls at once, and then pulls again and again.
// The next pull starts one interval and a random part of the jitter after the
// end of the one before.
func (c *Content) Run(ctx context.Context) error {
	c.load(ctx)
	close(c.loaded)
	c.changed()
	for {
		// The outcome is on the page of the content and in the log.
		c.pullOnce(ctx, core.System("content"))
		wait := c.opts.PullInterval
		if c.opts.PullJitter > 0 {
			wait += rand.N(c.opts.PullJitter)
		}
		c.mu.Lock()
		c.next = c.now().Add(wait)
		c.mu.Unlock()
		for left := wait; left > 0; {
			// Content can become stale between two pulls.
			step := min(left, time.Hour)
			if !sleep(ctx, step) {
				return nil
			}
			left -= step
			if err := c.tellStale(ctx); err != nil && ctx.Err() == nil {
				c.log.Error("the notice about stale content could not be written", "error", err)
			}
		}
	}
}

// sleep waits and reports whether ctx is still good.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (c *Content) load(ctx context.Context) {
	err := c.opts.Store.View(ctx, func(r core.Reader) error {
		s, err := r.Setting(ctx, settingLastPull)
		if errors.Is(err, core.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return json.Unmarshal(s.Value, &c.last)
	})
	if err != nil && ctx.Err() == nil {
		c.log.Warn("the time of the last content pull is not known", "error", err)
	}
	set, err := c.opts.load()
	switch {
	case err == nil:
		a := c.use(set, c.activatedAt())
		c.log.Info("content from an earlier pull is in use", "version", a.version, "detections", len(a.rows))
		if err := c.record(ctx, nil, a, core.System("content")); err != nil && ctx.Err() == nil {
			c.log.Error("the content version could not be recorded", "error", err)
		}
	case !errors.Is(err, content.ErrNoContent):
		c.log.Error("the stored content cannot be used", "error", err)
	}
}

// activatedAt is when the stored set came into use.
func (c *Content) activatedAt() time.Time {
	if s, err := content.Status(c.opts.StateDir); err == nil && s.Active != nil {
		return s.Active.ActivatedAt
	}
	return c.now()
}

// pullOnce pulls and records the outcome. An error leaves the active set in
// use.
func (c *Content) pullOnce(ctx context.Context, p core.Principal) error {
	if !c.pulling.TryLock() {
		return core.Conflictf("The content is being pulled right now. Look again in a moment.")
	}
	defer c.pulling.Unlock()
	before := c.active.Load()
	set, err := c.opts.pull(ctx)
	if ctx.Err() != nil {
		return ctx.Err() // nobody waits any more, and nothing is known
	}
	if err != nil {
		if before == nil && set != nil {
			// The new set verified and could not be stored. This is the one
			// before it, which nothing had loaded yet.
			c.use(set, c.activatedAt())
		}
		c.log.Error("the content pull failed", "error", err)
		problem := &core.Error{Code: core.CodeUnavailable, Message: "The content could not be pulled, and the content that was in use stays in use. " + pullProblem(err), Err: err}
		if serr := c.finish(ctx, p, pullRecord{At: c.now(), Error: pullProblem(err)}, nil, nil); serr != nil {
			return serr
		}
		return problem
	}
	after := before
	if before == nil || set.Index == nil || before.version != set.Index.ContentVersion || before.set.Index.GeneratedAt != set.Index.GeneratedAt {
		after = c.use(set, c.activatedAt())
		c.log.Info("new content is in use", "version", after.version, "key", set.KeyID, "detections", len(set.Detections), "skipped", len(set.Skipped))
		for _, s := range set.Skipped {
			c.log.Warn("a detection was skipped", "id", s.ID, "reason", s.Reason)
		}
	}
	return c.finish(ctx, p, pullRecord{At: c.now()}, before, after)
}

// pullProblem is the error of a pull for people. The errors of package content
// name what failed and never have a token in them.
func pullProblem(err error) string {
	text := core.Visible(err.Error(), 500)
	switch {
	case errors.Is(err, content.ErrVerification):
		return "The content did not pass the checks of its signature or contents: " + text
	case errors.Is(err, content.ErrActivation):
		return "The content is good and could not be stored: " + text
	}
	return "The content source did not deliver: " + text
}

// finish stores the outcome of a pull. after is nil when it failed.
func (c *Content) finish(ctx context.Context, p core.Principal, last pullRecord, before, after *activeSet) error {
	c.mu.Lock()
	c.last = last
	c.mu.Unlock()
	value, err := json.Marshal(last)
	if err != nil {
		return err
	}
	err = c.opts.Store.Update(ctx, func(tx core.Tx) error {
		if err := tx.SetSetting(ctx, core.Setting{Key: settingLastPull, Value: value, UpdatedAt: last.At, UpdatedBy: p.Actor()}); err != nil {
			return err
		}
		if p.Kind == core.KindSystem && after == before {
			return nil // the usual case, once in every interval
		}
		e := p.Entry(last.At, core.ActionContentPull, core.Object{Kind: "content"})
		if after == nil {
			e.Outcome, e.Details = core.OutcomeFailed, map[string]string{"error": last.Error}
			if p.Kind == core.KindSystem {
				return nil // the log and the page have it
			}
		} else {
			e.Object.ID = strconv.FormatInt(after.version, 10)
		}
		return tx.AddAudit(ctx, e)
	})
	if err == nil && after != nil && after != before {
		err = c.record(ctx, before, after, p)
	}
	if err == nil {
		err = c.tellStale(ctx)
	}
	return err
}

// record keeps what is new in a version, compared with the one before.
func (c *Content) record(ctx context.Context, before, after *activeSet, _ core.Principal) error {
	if after.set.Index == nil {
		return nil
	}
	x := after.set.Index
	v := core.ContentVersion{Version: after.version, ActivatedAt: after.since, GeneratedAt: x.GeneratedAt, ExpiresAt: x.ExpiresAt, KeyID: after.set.KeyID,
		Detections: len(after.rows), Skipped: len(after.set.Skipped), Compared: before != nil}
	if before != nil {
		for id, e := range after.entries {
			if old, ok := before.entries[id]; !ok {
				v.Added = append(v.Added, id)
			} else if old.SHA256 != e.SHA256 {
				v.Changed = append(v.Changed, id)
			}
		}
		for id := range before.entries {
			if _, ok := after.entries[id]; !ok {
				v.Removed = append(v.Removed, id)
			}
		}
	}
	v.AddedN, v.ChangedN, v.RemovedN = len(v.Added), len(v.Changed), len(v.Removed)
	v.Added, v.Changed, v.Removed = someNames(v.Added), someNames(v.Changed), someNames(v.Removed)
	return c.opts.Store.Update(ctx, func(tx core.Tx) error { return tx.AddContentVersion(ctx, v) })
}

func someNames(ids []string) []string {
	slices.Sort(ids)
	return ids[:min(len(ids), core.MaxVersionNames)]
}

// stale reports whether a set is past its end at now.
func (a *activeSet) stale(now time.Time) bool {
	return a.set.Index != nil && now.After(a.set.Index.ExpiresAt)
}

// tellStale writes the notice that the content is stale, once for each
// version.
func (c *Content) tellStale(ctx context.Context) error {
	a, now := c.active.Load(), c.now()
	if a == nil || !a.stale(now) {
		return nil
	}
	version := strconv.FormatInt(a.version, 10)
	return c.opts.Store.Update(ctx, func(tx core.Tx) error {
		switch s, err := tx.Setting(ctx, settingStaleTold); {
		case err == nil && string(s.Value) == version:
			return nil
		case err != nil && !errors.Is(err, core.ErrNotFound):
			return err
		}
		c.mu.Lock()
		last := c.last.Error
		c.mu.Unlock()
		n := core.Notice{Kind: core.NoticeContentStale, At: now, Subject: fmt.Sprintf("Detection content %s is out of date", version), Path: "/settings/content",
			Lines: []string{"It was good until " + a.set.Index.ExpiresAt.UTC().Format("2 January 2006, 15:04 UTC") + ". Newer flaws are not found until new content arrives."}}
		if last != "" {
			n.Lines = append(n.Lines, last)
		}
		if err := core.Tell(ctx, c.opts.Notifier, tx, n); err != nil {
			return err
		}
		return tx.SetSetting(ctx, core.Setting{Key: settingStaleTold, Value: []byte(version), UpdatedAt: now, UpdatedBy: core.System("content").Actor()})
	})
}

// refused is why no scan may start with a set, nil when one may.
func (c *Content) refused(a *activeSet, now time.Time) error {
	if a == nil {
		//lint:ignore ST1005 a person reads this sentence as the reason of the scan
		return errors.New("There is no detection content yet. It has to be pulled first, see Settings, Detection content.")
	}
	if err := a.set.CheckAge(now, c.opts.MaxAge); err != nil {
		//lint:ignore ST1005 a person reads this sentence as the reason of the scan
		return fmt.Errorf("The detection content is %d days old, and the configuration accepts at most %d days. Old content misses new flaws, so no scan starts until new content was pulled.",
			int(now.Sub(a.set.Index.GeneratedAt).Hours()/24), int(c.opts.MaxAge.Hours()/24))
	}
	return nil
}

// Status implements core.Content.
func (c *Content) Status(_ context.Context, p core.Principal) (core.ContentStatus, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.ContentStatus{}, err
	}
	return c.status(), nil
}

func (c *Content) status() core.ContentStatus {
	now, a := c.now(), c.active.Load()
	c.mu.Lock()
	s := core.ContentStatus{LastAttemptAt: c.last.At, LastError: c.last.Error, NextPullAt: c.next}
	c.mu.Unlock()
	s.Source, s.PullInterval, s.MaxAge, s.Keys, s.Revoked = c.opts.Source, c.opts.PullInterval, c.opts.MaxAge, c.keys(), []string{}
	select {
	case <-c.loaded:
	default:
		s.Loading = true
	}
	s.Info.DetectionsSkipped = []model.SkippedDetection{} // a list, also before the first pull
	if a == nil {
		return s
	}
	for _, r := range a.rows {
		if r.Reviewed {
			s.Reviewed++
		}
	}
	s.Active, s.PulledAt, s.Refused = true, a.since, c.refused(a, now) != nil
	s.Info = a.set.Info(now)
	s.Info.Stale = a.stale(now)
	if s.Info.DetectionsSkipped == nil {
		s.Info.DetectionsSkipped = []model.SkippedDetection{}
	}
	if a.set.Index != nil {
		s.Revoked = append(s.Revoked, a.set.Index.Revoked...)
	}
	return s
}

// keys reads the trust directory. It is not read from the memory, because a
// person can change it at any time, and the next pull reads it too.
func (c *Content) keys() []core.TrustedKey {
	out := []core.TrustedKey{}
	trusted, err := content.LoadTrust(c.opts.TrustDir)
	if err != nil {
		return out
	}
	for _, k := range trusted {
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		out = append(out, core.TrustedKey{ID: k.KeyID, Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])})
	}
	return out
}

// Pull implements core.Content.
func (c *Content) Pull(ctx context.Context, p core.Principal) (core.ContentStatus, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ContentStatus{}, err
	}
	if _, err := c.current(ctx); err != nil {
		return core.ContentStatus{}, err
	}
	if err := c.pullOnce(ctx, p); err != nil {
		return core.ContentStatus{}, err
	}
	return c.status(), nil
}

// Versions implements core.Content.
func (c *Content) Versions(ctx context.Context, p core.Principal, page core.Page) (core.List[core.ContentVersion], error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.ContentVersion]{}, err
	}
	var out core.List[core.ContentVersion]
	err := c.opts.Store.View(ctx, func(r core.Reader) (err error) { out, err = r.ContentVersions(ctx, page); return err })
	return out, err
}

// matches returns the rows that a filter leaves, with their open findings.
func (c *Content) matches(ctx context.Context, f core.DetectionFilter) ([]core.DetectionRow, error) {
	a := c.active.Load()
	if a == nil {
		return nil, nil
	}
	if f.Severity != "" && !f.Severity.Valid() {
		return nil, core.Invalidf("severity", "There is no severity %q.", core.Visible(string(f.Severity), 40))
	}
	is := func(want *bool, have bool) bool { return want == nil || *want == have }
	query := strings.ToLower(strings.TrimSpace(f.Query))
	var out []core.DetectionRow
	var ids []string
	for i, r := range a.rows {
		if !is(f.KEV, r.KEV) || !is(f.Reviewed, r.Reviewed) || !is(f.Probe, r.Probe) || !is(f.Conditions, r.Conditions) ||
			f.Severity != "" && r.Severity != f.Severity || f.Tier != "" && r.Tier != f.Tier || f.Platform != "" && !slices.Contains(r.Platforms, f.Platform) ||
			!strings.Contains(a.text[i], query) {
			continue
		}
		out, ids = append(out, r), append(ids, r.ID)
	}
	open := map[string]int{}
	if err := c.opts.Store.View(ctx, func(r core.Reader) (err error) { open, err = r.OpenByDetection(ctx, ids); return err }); err != nil {
		return nil, err
	}
	out = slices.DeleteFunc(out, func(r core.DetectionRow) bool { return !is(f.Found, open[r.ID] > 0) })
	for i := range out {
		out[i].OpenFindings = open[out[i].ID]
	}
	return out, nil
}

// Detections implements core.Content.
func (c *Content) Detections(ctx context.Context, p core.Principal, f core.DetectionFilter, page core.Page) (core.List[core.DetectionRow], error) {
	out := core.List[core.DetectionRow]{Items: []core.DetectionRow{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	rows, err := c.matches(ctx, f)
	if err != nil {
		return out, err
	}
	order := func(a, b core.DetectionRow) int {
		return cmp.Or(cmp.Compare(b.OpenFindings, a.OpenFindings), strings.Compare(b.ID, a.ID))
	}
	slices.SortFunc(rows, order)
	start := 0
	if page.Cursor != "" {
		after, err := readDetectionCursor(page.Cursor)
		if err != nil {
			return out, err
		}
		i, found := slices.BinarySearchFunc(rows, after, order)
		if start = i; found {
			start++
		}
	}
	end := min(start+page.Size(), len(rows))
	out.Items = append(out.Items, rows[start:end]...)
	if end < len(rows) {
		out.Next = detectionCursor(rows[end-1])
	}
	return out, nil
}

// detectionCursor holds the sort key of the last row.
func detectionCursor(r core.DetectionRow) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(r.OpenFindings) + " " + r.ID))
}

func readDetectionCursor(s string) (core.DetectionRow, error) {
	data, err := base64.RawURLEncoding.DecodeString(s)
	n, id, ok := strings.Cut(string(data), " ")
	open, nerr := strconv.Atoi(n)
	if err != nil || nerr != nil || !ok || len(s) > 1024 {
		return core.DetectionRow{}, core.Invalidf("cursor", "The position in the list is not valid. Open the list again.")
	}
	return core.DetectionRow{ID: id, OpenFindings: open}, nil
}

// Counts implements core.Content.
func (c *Content) Counts(ctx context.Context, p core.Principal, f core.DetectionFilter) (core.DetectionCounts, error) {
	n := core.DetectionCounts{Platforms: map[string]int{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return n, err
	}
	rows, err := c.matches(ctx, f)
	for _, r := range rows {
		n.All++
		for _, x := range []struct {
			is bool
			n  *int
		}{{r.KEV, &n.KEV}, {r.Reviewed, &n.Reviewed}, {r.Conditions, &n.Conditions}, {r.Probe, &n.Probe}, {r.OpenFindings > 0, &n.Found}} {
			if x.is {
				*x.n++
			}
		}
		for _, platform := range r.Platforms {
			n.Platforms[platform]++
		}
	}
	return n, err
}

// Detection implements core.Content. The embedded tests run again: they take a
// few milliseconds and show what the detection does.
func (c *Content) Detection(ctx context.Context, p core.Principal, id string) (core.DetectionDetail, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.DetectionDetail{}, err
	}
	a := c.active.Load()
	if a == nil || a.byID[id] == nil {
		return core.DetectionDetail{}, core.NotFoundf("The content that is in use has no such detection.")
	}
	det := a.byID[id]
	row, _ := rowOf(det)
	open := map[string]int{}
	if err := c.opts.Store.View(ctx, func(r core.Reader) (err error) { open, err = r.OpenByDetection(ctx, []string{id}); return err }); err != nil {
		return core.DetectionDetail{}, err
	}
	row.OpenFindings = open[id]
	return core.DetectionDetail{Row: row, Detection: det, Tests: eval.RunTests(det)}, nil
}
