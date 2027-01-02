package engine

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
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
	AddedSource                string // empty: the directory added of Source
	StatusFile                 string // what the helper says about the version data, empty: there is none
	PullInterval, PullJitter   time.Duration
	MaxAge                     time.Duration // 0: content of any age is used

	// pull and load replace internal/content in tests of this package.
	pull func(ctx context.Context) (*content.Set, error)
	load func() (*content.Set, error)
	// catalogue fetches the catalogue of a set, stored reads the one that was
	// fetched before.
	catalogue func(ctx context.Context, set *content.Set) (*content.Catalogue, error)
	stored    func(set *content.Set) (*content.Catalogue, error)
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
	// asked is true once the first pull since the start has ended, well or not.
	asked atomic.Bool
	// pulling is held for the time of a pull, and byPerson is true when a person asked for it.
	pulling  sync.Mutex
	byPerson atomic.Bool
	// changed wakes who waits for the stored content.
	changed func()

	open openCounts
	// devices are the rules of the active set for recognising devices.
	devices atomic.Pointer[deviceRules]

	// noThreatReports is set when an admin does not want the links of
	// docs/INTEL.md. marking is held while the answers about attacks are written.
	noThreatReports atomic.Bool
	marking         sync.Mutex

	mu   sync.Mutex
	last pullRecord
	next time.Time

	older olderSet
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
	// The same for the part that may only add.
	settingAddedStaleTold = "content.added_stale_told"
)

// NewContent makes the service. Nothing is loaded before Run.
func NewContent(opts ContentOptions) *Content {
	c := &Content{opts: opts, log: logger(opts.Log), now: opts.Now, loaded: make(chan struct{}), changed: func() {}}
	if c.now == nil {
		c.now = time.Now
	}
	if c.opts.pull == nil {
		c.opts.pull = func(ctx context.Context) (*content.Set, error) {
			return content.Pull(ctx, content.PullOptions{Source: opts.Source, AddedSource: opts.AddedSource, TrustDir: opts.TrustDir, StateDir: opts.StateDir,
				Validate: scan.Validate, ValidateWithin: scan.ValidateWithin, SelfTest: eval.RunTests, Checks: scan.Checks(), MaxContentAge: opts.MaxAge, Now: c.now,
				First: func(set *content.Set) { c.early(ctx, set) }, Keep: c.wanted(ctx)})
		}
	}
	if c.opts.catalogue == nil {
		c.opts.catalogue = func(ctx context.Context, set *content.Set) (*content.Catalogue, error) {
			return content.PullCatalogue(ctx, content.PullOptions{Source: opts.Source, TrustDir: opts.TrustDir, StateDir: opts.StateDir}, set)
		}
	}
	if c.opts.stored == nil {
		c.opts.stored = func(set *content.Set) (*content.Catalogue, error) {
			return content.LoadCatalogue(opts.StateDir, opts.TrustDir, set)
		}
	}
	if c.opts.load == nil {
		c.opts.load = func() (*content.Set, error) {
			return content.LoadActiveChecked(opts.StateDir, opts.TrustDir, scan.Validate, scan.Checks())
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
	// dets are all detections: those that persons have read, and behind them those of the
	// part that may only add, which are in automatic too. rows has the platforms and
	// packages of each.
	dets      []*model.Detection
	automatic map[string]bool
	rows      []core.DetectionRow
	// catalogue is nil when the release has none.
	catalogue *content.Catalogue
	// list is everything that can be searched, made when it is asked for the
	// first time. words are its filters.
	list  func() *searchList
	words func() core.DetectionWords
	// bundles describes the files of version data, digests has the digest of
	// those with rows by path.
	bundles  []model.BundleInfo
	digests  map[string]string
	feeds    []core.FeedStatus
	status   *core.RowsStatus
	reviewed int
	// kinds is what there is of each kind of version data, made when it is asked for the
	// first time.
	kinds func() []model.DataKindState
	// flaws are the last CVEs that somebody has asked for: see Content.Flaw.
	flaws struct {
		sync.Mutex
		byID map[string]knownFlaw
	}
}

func newActiveSet(set *content.Set, since time.Time, catalogue *content.Catalogue) *activeSet {
	a := &activeSet{set: set, since: since, entries: map[string]core.ContentEntry{}, byID: map[string]*model.Detection{}, bundles: set.Rows.Bundles(), digests: set.Rows.Digests(), catalogue: catalogue}
	a.feeds, a.status = feedsOf(a.bundles), rowsStatus(a.bundles)
	a.kinds = sync.OnceValue(set.Rows.Kinds)
	a.list = sync.OnceValue(func() *searchList { return newSearchList(a) })
	a.words = sync.OnceValue(func() core.DetectionWords { return makeWords(a.list()) })
	a.dets, a.automatic = slices.Clone(set.Detections), map[string]bool{}
	if set.Added != nil {
		for _, det := range set.Added.Detections {
			a.dets, a.automatic[det.ID] = append(a.dets, det), true
		}
	}
	for _, det := range a.dets {
		a.byID[det.ID] = det
		a.rows = append(a.rows, rowOf(det))
		if det.Provenance.Reviewed() {
			a.reviewed++
		}
	}
	if set.Index != nil {
		a.version = set.Index.ContentVersion
		// Every entry of the index is in the content, also one that was skipped
		// because it failed a check. One that was taken back is not.
		for _, e := range set.Index.Entries {
			if slices.Contains(set.Index.Revoked, e.ID) || slices.ContainsFunc(set.Index.Withdrawn, func(w model.Withdrawn) bool { return w.ID == e.ID }) {
				continue
			}
			det := a.byID[e.ID]
			a.entries[e.ID] = core.ContentEntry{SHA256: e.SHA256, Setting: det != nil && len(det.Mitigations) > 0}
		}
		if set.Added != nil && set.Added.Index != nil {
			for _, e := range set.Added.Index.Entries {
				if a.automatic[e.ID] {
					// That a setting ends the exposure needs a person who has read it.
					a.entries[e.ID] = core.ContentEntry{SHA256: e.SHA256}
				}
			}
		}
	}
	return a
}

// filesOf returns the digests of the files that were compared with a machine.
func (a *activeSet) filesOf(tr *model.TargetReport) map[string]string {
	out := map[string]string{}
	if tr.RowData != nil {
		for _, path := range tr.RowData.Files {
			out[path] = a.digests[path]
		}
	}
	return out
}

// entry has the form of core.ScanStamp.Content.
func (a *activeSet) entry(id string) (core.ContentEntry, bool) {
	e, ok := a.entries[id]
	return e, ok
}

// rowOf reads the platforms and packages from the version rows.
func rowOf(det *model.Detection) core.DetectionRow {
	row := core.DetectionRow{ID: det.ID, Platforms: []string{}, Packages: []string{}}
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
	return row
}

// use makes a set the active one. The list for the search is made in the
// background, so that the first person who opens it does not wait.
func (c *Content) use(set *content.Set, since time.Time, catalogue *content.Catalogue) *activeSet {
	a := newActiveSet(set, since, catalogue)
	c.active.Store(a)
	go func() {
		defer func() { // the scans and all other pages need no list
			if r := recover(); r != nil {
				c.log.Error("the list for the search in the content could not be made", "version", a.version, "error", fmt.Sprint(r))
			}
		}()
		a.words()
	}()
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
	for _, d := range a.dets {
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

// Needs implements core.FlawReader.
func (c *Content) Needs(distro, release, source, id string) string {
	if a := c.active.Load(); a != nil && a.set != nil {
		return a.set.Rows.Needs(distro, release, source, id)
	}
	return ""
}

// Automatic implements core.ActiveContent.
func (c *Content) Automatic(id string) bool {
	a := c.active.Load()
	return a != nil && a.automatic[id]
}

// Name implements core.Worker.
func (c *Content) Name() string { return "content" }

// Run loads the stored content, pulls at once, and then pulls again and again.
// The next pull starts one interval and a random part of the jitter after the
// end of the one before, and at once when a source directory has new content.
func (c *Content) Run(ctx context.Context) error {
	c.load(ctx)
	close(c.loaded)
	c.changed()
	for {
		seen := c.sourceMark()
		// The outcome is on the page of the content and in the log.
		c.pullOnce(ctx, core.System("content"))
		if !c.asked.Swap(true) {
			c.changed() // whoever waited for content knows now whether there is some
		}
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
			fresh, ok := c.waitFor(ctx, step, seen)
			if !ok {
				return nil
			}
			if fresh {
				break
			}
			left -= step
			if err := c.tellStale(ctx); err != nil && ctx.Err() == nil {
				c.log.Error("the notice about stale content could not be written", "error", err)
			}
			// What the lists do not say means nothing any more once they are old.
			c.keepAttacks(ctx)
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
	if err := c.readAttackSettings(ctx); err != nil && ctx.Err() == nil {
		c.log.Error("the settings of the data about attacks could not be read", "error", err)
	}
	set, err := c.opts.load()
	switch {
	case err == nil:
		a := c.use(set, c.activatedAt(), c.catalogueOf(set, func() (*content.Catalogue, error) { return c.opts.stored(set) }))
		c.log.Info("content from an earlier pull is in use", "version", a.version, "detections", len(a.rows))
		c.useDeviceRules(ctx, a, false)
		if err := c.record(ctx, nil, a, core.System("content")); err != nil && ctx.Err() == nil {
			c.log.Error("the content version could not be recorded", "error", err)
		}
		c.keepAttacks(ctx)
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

// early takes what persons have released into use while the part that may only add is still
// being looked at. That part stays the one that was in use, so a scan in between neither
// loses its findings nor calls them gone.
func (c *Content) early(ctx context.Context, set *content.Set) {
	before := c.active.Load()
	if before != nil && before.sameFirst(set) {
		return
	}
	if before != nil && set.AddedInfo != nil && before.set.AddedInfo != nil {
		set = set.WithAdded(before.set)
	}
	a := c.use(set, c.activatedAt(), c.catalogueOf(set, func() (*content.Catalogue, error) { return c.opts.catalogue(ctx, set) }))
	c.tell(a)
}

// tell writes what came into use into the log.
func (c *Content) tell(a *activeSet) {
	c.log.Info("new content is in use", "version", a.version, "key", a.set.KeyID, "detections", len(a.set.Detections), "skipped", len(a.set.Skipped))
	for _, s := range a.set.Skipped {
		c.log.Warn("a detection was skipped", "id", s.ID, "reason", s.Reason)
	}
}

// pullOnce pulls and records the outcome. An error leaves the active set in
// use.
func (c *Content) pullOnce(ctx context.Context, p core.Principal) error {
	person := p.Kind != core.KindSystem
	for !c.pulling.TryLock() {
		// The console itself looks at new content by now. A person who asks at the same moment
		// waits for that, and then gets an answer about what is there now.
		if !person || c.byPerson.Load() {
			return core.Conflictf("The content is being pulled right now. Look again in a moment.")
		}
		if !sleep(ctx, 50*time.Millisecond) {
			return ctx.Err()
		}
	}
	c.byPerson.Store(person)
	defer func() {
		c.byPerson.Store(false)
		c.pulling.Unlock()
	}()
	before := c.active.Load()
	log := runlog.New(core.RunLog{Kind: core.LogContent, Name: "content", Engine: scan.Version(), StartedAt: c.now(), Level: core.LogNormal})
	begin := time.Now()
	set, err := c.opts.pull(ctx)
	if ctx.Err() != nil {
		return ctx.Err() // nobody waits any more, and nothing is known
	}
	defer func() { c.saveLog(ctx, log, begin, before, set, err) }()
	if err != nil {
		if before == nil && set != nil {
			// The new set verified and could not be stored. This is the one
			// before it, which nothing had loaded yet.
			c.use(set, c.activatedAt(), nil)
		}
		if before != nil {
			if rest := before.set.WithoutUntrusted(c.opts.TrustDir); rest != nil {
				c.use(rest, before.since, before.catalogue)
				c.log.Info("the automatic detections do not count any more: their key is not trusted")
			}
		}
		c.log.Error("the content pull failed", "error", err)
		problem := &core.Error{Code: core.CodeUnavailable, Message: "The content could not be pulled, and the content that was in use stays in use. " + pullProblem(err), Err: err}
		if serr := c.finish(ctx, p, pullRecord{At: c.now(), Error: pullProblem(err)}, nil, nil); serr != nil {
			return serr
		}
		return problem
	}
	after := before
	// After a change, and once after each start: then the log says what the part came to, and
	// scripts/take-daily-checks.sh waits for that line.
	tellAdded := func() {
		if x := set.Info(c.now()).Added; x != nil {
			c.log.Info("automatic detections", "status", x.Status, "reason", x.Reason, "detections", x.DetectionsLoaded, "skipped", len(x.DetectionsSkipped), "key", x.KeyID)
		}
	}
	fetched := func() *content.Catalogue {
		if now := c.active.Load(); now != nil && now != before && now.catalogue != nil && now.sameFirst(set) {
			return now.catalogue // early has it
		}
		return c.catalogueOf(set, func() (*content.Catalogue, error) { return c.opts.catalogue(ctx, set) })
	}
	if before == nil || !before.sameFirst(set) || !sameAdded(before.set, set) {
		told := c.active.Load()
		after = c.use(set, c.activatedAt(), fetched())
		if told == nil || !told.sameFirst(set) {
			c.tell(after)
		}
		tellAdded()
	} else {
		if !c.asked.Load() {
			tellAdded()
		}
		if before.catalogue == nil { // the same content as before, which came without it
			if cat := fetched(); cat != nil {
				before = c.use(before.set, before.since, cat)
				after = before
			}
		}
	}
	c.useDeviceRules(ctx, after, true)
	return c.finish(ctx, p, pullRecord{At: c.now()}, before, after)
}

// sameFirst reports whether the set in use has the same first part as another one: the same
// index, and the same files of it. A file that failed on the way is an older copy or is
// missing, and the next pull can bring it.
func (a *activeSet) sameFirst(set *content.Set) bool {
	return set.Index != nil && a.set.Index != nil && a.version == set.Index.ContentVersion && a.set.Index.GeneratedAt.Equal(set.Index.GeneratedAt) &&
		reflect.DeepEqual(a.bundles, set.Rows.Bundles()) && slices.Equal(a.set.Skipped, set.Skipped) && len(a.set.Detections) == len(set.Detections)
}

// sameAdded reports whether two sets have the same part that may only add, with the same
// words about it.
func sameAdded(a, b *content.Set) bool {
	if (a.Added == nil) != (b.Added == nil) || !reflect.DeepEqual(a.AddedInfo, b.AddedInfo) {
		return false
	}
	return a.Added == nil || a.Added.IndexSHA256 == b.Added.IndexSHA256 && slices.Equal(a.Added.Skipped, b.Added.Skipped)
}

// pullProblem is the error of a pull for people. The errors of package content
// name what failed and never have a token in them.
func pullProblem(err error) string {
	text := core.Visible(err.Error(), 500)
	switch {
	case errors.Is(err, content.ErrEngineTooOld):
		return core.ContentTooNew + " Update the console, and it takes the content by itself. What the source said: " + text
	case errors.Is(err, content.ErrBadSignature), errors.Is(err, content.ErrUnknownKey), errors.Is(err, content.ErrMissingSignature):
		return core.ContentUnsigned + " What the check said: " + text
	case errors.Is(err, content.ErrNoTrustedKeys):
		return "This server has no key to check content with: " + text
	case errors.Is(err, content.ErrVerification):
		return core.ContentRefused + " What the check said: " + text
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
			e.Object.Name, e.Details = "Version "+e.Object.ID, map[string]string{"key": after.set.KeyID}
		}
		return tx.AddAudit(ctx, e)
	})
	if err == nil && after != nil && after != before {
		if err = c.record(ctx, before, after, p); err == nil {
			c.keepAttacks(ctx)
		}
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
	v.Files, v.FilesRemoved = len(after.digests), []string{}
	if before != nil {
		for path, digest := range after.digests {
			if before.digests[path] != digest {
				v.FilesChanged++
			}
		}
		for path := range before.digests {
			if _, ok := after.digests[path]; !ok {
				v.FilesRemoved = append(v.FilesRemoved, path)
			}
		}
		v.FilesRemoved = someNames(v.FilesRemoved)
	}
	changed := slices.Concat(v.Added, v.Changed)
	v.AddedN, v.ChangedN, v.RemovedN = len(v.Added), len(v.Changed), len(v.Removed)
	v.Added, v.Changed, v.Removed = someNames(v.Added), someNames(v.Changed), someNames(v.Removed)
	return c.opts.Store.Update(ctx, func(tx core.Tx) error {
		if err := tx.AddContentVersion(ctx, v); err != nil {
			return err
		}
		return tx.MarkDetections(ctx, v.Version, slices.Collect(maps.Keys(after.entries)), changed)
	})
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
// version, and one for the part that may only add.
func (c *Content) tellStale(ctx context.Context) error {
	a, now := c.active.Load(), c.now()
	if a == nil {
		return nil
	}
	if x := a.set.Added; x != nil && x.Index != nil && now.After(x.Index.ExpiresAt) {
		err := c.tellOld(ctx, now, settingAddedStaleTold, x.Index, "The automatic detections are out of date",
			"Newer flaws are not found by them, and a wrong one that was taken out since still counts.")
		if err != nil {
			return err
		}
	}
	if !a.stale(now) {
		return nil
	}
	return c.tellOld(ctx, now, settingStaleTold, a.set.Index, fmt.Sprintf("Detection content %d is out of date", a.version), "Newer flaws are not found until new content arrives.")
}

func (c *Content) tellOld(ctx context.Context, now time.Time, key string, idx *model.Index, subject, effect string) error {
	version := strconv.FormatInt(idx.ContentVersion, 10)
	return c.opts.Store.Update(ctx, func(tx core.Tx) error {
		switch s, err := tx.Setting(ctx, key); {
		case err == nil && string(s.Value) == version:
			return nil
		case err != nil && !errors.Is(err, core.ErrNotFound):
			return err
		}
		c.mu.Lock()
		last := c.last.Error
		c.mu.Unlock()
		n := core.Notice{Kind: core.NoticeContentStale, At: now, Subject: subject, Path: "/settings/content",
			Lines: []string{"It was good until " + idx.ExpiresAt.UTC().Format("2 January 2006, 15:04 UTC") + ". " + effect}}
		if last != "" {
			n.Lines = append(n.Lines, last)
		}
		if err := core.Tell(ctx, c.opts.Notifier, tx, n); err != nil {
			return err
		}
		return tx.SetSetting(ctx, core.Setting{Key: key, Value: []byte(version), UpdatedAt: now, UpdatedBy: core.System("content").Actor()})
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

// Ready reports whether a scan can have content now. When it cannot, problem says why. It
// is empty as long as the first pull since the start goes on: after an update the stored
// content can be one that this version does not read, and the right one comes a moment
// later.
func (c *Content) Ready(now time.Time) (ok bool, problem string) {
	asked := c.asked.Load() // first: what the pull brought is there when this is true
	err := c.refused(c.active.Load(), now)
	if err == nil {
		return true, ""
	}
	if !asked {
		return false, ""
	}
	problem = err.Error()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last.Error != "" {
		problem += " " + c.last.Error
	}
	return false, problem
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
	s.Feeds, s.Kinds = []core.FeedStatus{}, []model.DataKindState{}
	s.Helper = helperStatus(c.opts.StatusFile, now)
	select {
	case <-c.loaded:
	default:
		s.Loading = true
		if x, err := content.Status(c.opts.StateDir); a == nil && err == nil && x.Active != nil {
			s.Info.ContentVersion = x.Active.ContentVersion
		}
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
	s.Reviewed, s.Rows, s.Feeds, s.Catalogue = a.reviewed, a.status, a.feeds, a.catalogue != nil
	s.Kinds, s.Listed = a.kinds(), a.set.Rows.Listed()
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
