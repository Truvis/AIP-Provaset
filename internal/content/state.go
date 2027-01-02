package content

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

const (
	stateFileName = "state.json"
	setsDirName   = "sets"
	lockFileName  = ".lock"
	// stateFormat is the layout version of state.json. A scanner refuses a
	// state directory written in a format it does not know. Format 2 added
	// the bundles of a set. A state file of format 1 is still read.
	stateFormat    = 2
	oldStateFormat = 1
	maxStateBytes  = 64 << 20
)

var (
	// setDirPattern is the only shape a set directory name may have. A
	// state file that names anything else is refused, so it cannot point
	// outside the sets directory.
	setDirPattern = regexp.MustCompile(`^v[0-9]{1,19}-[0-9]{1,20}$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// setRecord is what state.json keeps about one stored set.
type setRecord struct {
	// Dir is the directory name under sets/.
	Dir string `json:"dir"`
	// IndexSHA256 is the digest of the index bytes that were verified. The
	// stored index is checked against it before it is parsed again.
	IndexSHA256    string    `json:"index_sha256"`
	ContentVersion int64     `json:"content_version"`
	GeneratedAt    time.Time `json:"generated_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	ActivatedAt    time.Time `json:"activated_at"`
	Source         string    `json:"source"`
	KeyID          string    `json:"key_id"`
	// Detections is the number of detection files stored.
	Detections int `json:"detections"`
	// Skipped lists the index entries that were not stored, with the reason.
	Skipped []model.SkippedDetection `json:"skipped"`
	// Bundles has one record per bundle of the index, in index order.
	Bundles []bundleRecord `json:"bundles,omitempty"`
}

func (r *setRecord) status(now time.Time) *SetStatus {
	if r == nil {
		return nil
	}
	var bundles []model.BundleInfo
	for _, b := range r.Bundles {
		bundles = append(bundles, b.info())
	}
	return &SetStatus{
		Bundles:        bundles,
		ContentVersion: r.ContentVersion,
		GeneratedAt:    r.GeneratedAt,
		ExpiresAt:      r.ExpiresAt,
		ActivatedAt:    r.ActivatedAt,
		Source:         r.Source,
		KeyID:          r.KeyID,
		Detections:     r.Detections,
		Skipped:        append([]model.SkippedDetection{}, r.Skipped...),
		Stale:          now.After(r.ExpiresAt),
	}
}

func (r *setRecord) check(floor int64) error {
	switch {
	case !setDirPattern.MatchString(r.Dir):
		return errors.New("a set directory name is not valid")
	case !sha256Pattern.MatchString(r.IndexSHA256):
		return errors.New("an index digest is not valid")
	case r.ContentVersion < 1 || r.ContentVersion > floor:
		return errors.New("a content version is outside 1..last_accepted_version")
	case r.Detections < 0:
		return errors.New("a detection count is negative")
	}
	return nil
}

// stateDoc is state.json.
type stateDoc struct {
	Format int `json:"format"`
	// LastAcceptedVersion is the rollback floor. It never goes down.
	LastAcceptedVersion int64 `json:"last_accepted_version"`
	// LastAcceptedIndex is the digest of the index with that version. A
	// different index that claims the same version is a rollback too. A
	// state file written before this field existed does not have it.
	LastAcceptedIndex string     `json:"last_accepted_index,omitempty"`
	Active            *setRecord `json:"active,omitempty"`
	LastKnownGood     *setRecord `json:"last_known_good,omitempty"`
}

func (d *stateDoc) check() error {
	if d.Format != stateFormat && d.Format != oldStateFormat {
		return fmt.Errorf("format %d is not the supported format %d", d.Format, stateFormat)
	}
	if d.LastAcceptedVersion < 0 {
		return errors.New("last_accepted_version is negative")
	}
	if d.LastAcceptedIndex != "" && !sha256Pattern.MatchString(d.LastAcceptedIndex) {
		return errors.New("last_accepted_index is not a digest")
	}
	if d.Active == nil && d.LastKnownGood != nil {
		return errors.New("last_known_good is set without an active set")
	}
	for _, r := range []*setRecord{d.Active, d.LastKnownGood} {
		if r == nil {
			continue
		}
		if err := r.check(d.LastAcceptedVersion); err != nil {
			return err
		}
	}
	return nil
}

// acceptedIndex returns the digest of the index that set the rollback floor,
// or "" when it is not known. For a state file without the field it is the
// active set's, when that has the version of the floor.
func (d *stateDoc) acceptedIndex() string {
	if d.LastAcceptedIndex == "" && d.Active != nil && d.Active.ContentVersion == d.LastAcceptedVersion {
		return d.Active.IndexSHA256
	}
	return d.LastAcceptedIndex
}

// readState reads state.json. A missing file is an empty state and exists is
// false. A file that is there and cannot be understood is an error and never
// an empty state: treating it as empty would drop the rollback floor.
func readState(dir string) (doc *stateDoc, exists bool, err error) {
	path := filepath.Join(dir, stateFileName)
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &stateDoc{Format: stateFormat}, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("state directory %s: %w", dir, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxStateBytes {
		return nil, true, fmt.Errorf("%w: %s is not a usable state file", errIntegrity, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, true, fmt.Errorf("state directory %s: %w", dir, err)
	}
	doc = &stateDoc{}
	if err := model.DecodeStrict(data, doc); err != nil {
		return nil, true, fmt.Errorf("%w: %s is damaged: %s", errIntegrity, path, clip(err.Error(), 200))
	}
	if err := doc.check(); err != nil {
		return nil, true, fmt.Errorf("%w: %s is damaged: %v", errIntegrity, path, err)
	}
	return doc, true, nil
}

// stateDir is an open state directory with the pull lock held.
type stateDir struct {
	path string
	lock *os.File
}

// openStateDir creates the state directory when needed and takes its lock.
// It waits for another pull to finish until ctx ends.
func openStateDir(ctx context.Context, dir string) (*stateDir, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("state directory %s: %w", dir, err)
	}
	if err := os.MkdirAll(filepath.Join(abs, setsDirName), 0o755); err != nil {
		return nil, fmt.Errorf("state directory %s: %w", abs, err)
	}
	f, err := os.OpenFile(filepath.Join(abs, lockFileName), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, fmt.Errorf("state directory %s: %w", abs, err)
	}
	for {
		ok, err := tryLock(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("state directory %s: cannot lock: %w", abs, err)
		}
		if ok {
			return &stateDir{path: abs, lock: f}, nil
		}
		wait := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			wait.Stop()
			f.Close()
			return nil, fmt.Errorf("state directory %s is locked by another pull: %w", abs, ctx.Err())
		case <-wait.C:
		}
	}
}

func (sd *stateDir) close() {
	unlock(sd.lock)
	_ = sd.lock.Close()
}

func (sd *stateDir) setsPath() string { return filepath.Join(sd.path, setsDirName) }

// Origin of bytes returned by stateCache.lookup.
type cacheOrigin int

const (
	cacheMiss   cacheOrigin = iota
	cacheActive             // from the active set
	cacheOther              // from the last known good set
)

// stateCache serves detection files that the state directory already holds.
// A file is used only when its size and sha256 match the entry of the newly
// verified index, so the cache cannot weaken any check.
type stateCache struct {
	roots   []*os.Root
	origins []cacheOrigin
	records []*setRecord
}

func (sd *stateDir) cache(doc *stateDoc) *stateCache {
	c := &stateCache{}
	add := func(rec *setRecord, origin cacheOrigin) {
		if rec == nil {
			return
		}
		root, err := os.OpenRoot(filepath.Join(sd.setsPath(), rec.Dir))
		if err != nil {
			return
		}
		c.roots = append(c.roots, root)
		c.origins = append(c.origins, origin)
		c.records = append(c.records, rec)
	}
	add(doc.Active, cacheActive)
	add(doc.LastKnownGood, cacheOther)
	return c
}

func (c *stateCache) lookup(e model.IndexEntry) ([]byte, cacheOrigin) {
	for i, root := range c.roots {
		data, err := readRootFile(root, e.Path, model.MaxDetectionBytes)
		if err != nil || int64(len(data)) != e.Size {
			continue
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != e.SHA256 {
			continue
		}
		return data, c.origins[i]
	}
	return nil, cacheMiss
}

// indexIntact reports whether the stored index of a set still has the digest
// recorded for it.
func (sd *stateDir) indexIntact(rec *setRecord) bool {
	root, err := os.OpenRoot(filepath.Join(sd.setsPath(), rec.Dir))
	if err != nil {
		return false
	}
	defer root.Close()
	data, err := readRootFile(root, IndexFile, model.MaxIndexBytes)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) == rec.IndexSHA256
}

// bundleIntact reports whether a stored set still has the bytes of a bundle.
func (sd *stateDir) bundleIntact(rec *setRecord, b model.Bundle) bool {
	root, err := os.OpenRoot(filepath.Join(sd.setsPath(), rec.Dir))
	if err != nil {
		return false
	}
	defer root.Close()
	data, err := readRootFile(root, b.Path, model.MaxBundleBytes)
	return err == nil && checkPacked(b, data) == nil
}

func (c *stateCache) close() {
	for _, root := range c.roots {
		_ = root.Close()
	}
}

// activate stores a verified set and makes it the active one.
//
// The set is written to a new directory, synced and read back from disk.
// Only when the copy on disk matches does state.json change, in one rename.
// Any failure before that rename removes the new directory and leaves the
// state exactly as it was, so the previous set stays active.
//
// The previous active set becomes last known good, unless the new set is a
// re-activation of the same index, in which case the older last known good
// is kept.
func (sd *stateDir) activate(doc *stateDoc, set *Set, bundles *bundleResult, indexBytes, sigBytes []byte, indexSum string, now time.Time, engine string, hooks *pullHooks, keep func(version int64) bool) (*stateDoc, error) {
	version := set.Index.ContentVersion
	dir, err := os.MkdirTemp(sd.setsPath(), fmt.Sprintf("v%d-*", version))
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := os.Chmod(dir, 0o755); err != nil {
		return nil, err
	}
	if err := writeFileSync(filepath.Join(dir, IndexFile), indexBytes); err != nil {
		return nil, err
	}
	if err := writeFileSync(filepath.Join(dir, SignatureFile), sigBytes); err != nil {
		return nil, err
	}
	detDir := filepath.Join(dir, detectionsDirName)
	if err := os.Mkdir(detDir, 0o755); err != nil {
		return nil, err
	}
	for _, det := range set.Detections {
		raw, ok := set.Raw[det.ID]
		if !ok {
			return nil, fmt.Errorf("no bytes for detection %s", det.ID)
		}
		if err := writeFileSync(filepath.Join(dir, filepath.FromSlash(model.EntryPath(det.ID))), raw); err != nil {
			return nil, err
		}
	}
	dirs := []string{detDir}
	for path, packed := range bundles.packed {
		file := filepath.Join(dir, filepath.FromSlash(path))
		if parent := filepath.Dir(file); !slices.Contains(dirs, parent) && parent != dir {
			if err := os.Mkdir(parent, 0o755); err != nil {
				return nil, err
			}
			dirs = append(dirs, parent)
		}
		if err := writeFileSync(file, packed); err != nil {
			return nil, err
		}
	}
	for _, d := range append(dirs, dir, sd.setsPath()) {
		syncDir(d)
	}

	rec := &setRecord{
		Dir:            filepath.Base(dir),
		IndexSHA256:    indexSum,
		ContentVersion: version,
		GeneratedAt:    set.Index.GeneratedAt,
		ExpiresAt:      set.Index.ExpiresAt,
		ActivatedAt:    now.UTC(),
		Source:         set.Source,
		KeyID:          set.KeyID,
		Detections:     len(set.Detections),
		Skipped:        append([]model.SkippedDetection{}, set.Skipped...),
		Bundles:        bundles.records,
	}
	next := &stateDoc{
		Format:              stateFormat,
		LastAcceptedVersion: max(doc.LastAcceptedVersion, version),
		LastAcceptedIndex:   indexSum,
		Active:              rec,
	}
	switch {
	case doc.Active == nil:
	case doc.Active.IndexSHA256 == indexSum:
		next.LastKnownGood = doc.LastKnownGood
	default:
		next.LastKnownGood = doc.Active
	}
	if err := next.check(); err != nil {
		return nil, err
	}

	if hooks != nil && hooks.afterStage != nil {
		hooks.afterStage(dir)
	}

	// Read the staged set back. What is on disk must be what was verified.
	stored, err := loadRecord(sd.path, rec, now, engine, false, checks{})
	if err != nil {
		return nil, fmt.Errorf("the stored set did not read back: %w", err)
	}
	if len(stored.Detections) != len(set.Detections) {
		return nil, fmt.Errorf("the stored set read back %d detections, expected %d", len(stored.Detections), len(set.Detections))
	}
	for i, det := range stored.Detections {
		if det.ID != set.Detections[i].ID {
			return nil, fmt.Errorf("the stored set read back detection %s, expected %s", det.ID, set.Detections[i].ID)
		}
	}

	if err := sd.writeState(next); err != nil {
		return nil, err
	}
	committed = true
	sd.prune(next, sd.retire(doc, next, keep))
	return next, nil
}

// writeState replaces state.json atomically: a complete temporary file is
// synced and renamed over it. A reader sees the old file or the new one.
func (sd *stateDir) writeState(doc *stateDoc) error {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(sd.path, ".state-*.tmp")
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(sd.path, stateFileName)); err != nil {
		return err
	}
	renamed = true
	syncDir(sd.path)
	return nil
}

// prune removes set directories that neither state.json nor the list of older sets
// names any more, and
// temporary state files left by an interrupted write. It runs after a
// successful activation with the lock held. It only ever removes entries
// inside the state directory whose names this package generates.
func (sd *stateDir) prune(doc *stateDoc, older map[string]bool) {
	keep := maps.Clone(older)
	for _, r := range []*setRecord{doc.Active, doc.LastKnownGood} {
		if r != nil {
			keep[r.Dir] = true
		}
	}
	if entries, err := os.ReadDir(sd.setsPath()); err == nil {
		for _, e := range entries {
			if e.IsDir() && setDirPattern.MatchString(e.Name()) && !keep[e.Name()] {
				_ = os.RemoveAll(filepath.Join(sd.setsPath(), e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(sd.path); err == nil {
		for _, e := range entries {
			name := e.Name()
			if e.Type().IsRegular() && strings.HasPrefix(name, ".state-") && strings.HasSuffix(name, ".tmp") {
				_ = os.Remove(filepath.Join(sd.path, name))
			}
		}
	}
}

func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// syncDir flushes a directory entry to disk. Not every platform supports
// it, so a failure is ignored: the file contents are already synced.
func syncDir(path string) {
	if d, err := os.Open(path); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// loadRecord loads one stored set. The stored index must match the digest
// recorded when it was verified, and every stored detection must match the
// index. A mismatch is an error for the whole set, not a skip: it means the
// state directory was damaged after the set was stored.
//
// engine is the engine version the set's min_engine is compared with: a
// stored set that needs a newer engine than the running one is not loaded.
//
// With unpack false the bundles are only checked against their digests and
// Set.Rows stays nil.
func loadRecord(statePath string, rec *setRecord, now time.Time, engine string, unpack bool, c checks) (*Set, error) {
	root, err := os.OpenRoot(filepath.Join(statePath, setsDirName, rec.Dir))
	if err != nil {
		return nil, fmt.Errorf("%w: set %s: %v", errIntegrity, rec.Dir, err)
	}
	defer root.Close()
	indexBytes, err := readRootFile(root, IndexFile, model.MaxIndexBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: set %s: %v", errIntegrity, rec.Dir, err)
	}
	sum := sha256.Sum256(indexBytes)
	if hex.EncodeToString(sum[:]) != rec.IndexSHA256 {
		return nil, fmt.Errorf("%w: set %s: %s does not match the digest recorded at activation", errIntegrity, rec.Dir, IndexFile)
	}
	idx, err := parseIndex(indexBytes, engine)
	if err != nil {
		return nil, fmt.Errorf("set %s: %w", rec.Dir, err)
	}
	if idx.ContentVersion != rec.ContentVersion {
		return nil, fmt.Errorf("%w: set %s: the index is version %d, the record says %d", errIntegrity, rec.Dir, idx.ContentVersion, rec.ContentVersion)
	}
	if err := checkEngine(idx, engine); err != nil {
		return nil, fmt.Errorf("set %s: %w", rec.Dir, err)
	}
	known := make(map[string]model.SkippedDetection, len(rec.Skipped))
	for _, s := range rec.Skipped {
		known[s.ID] = s
	}
	ld := &entryLoader{
		idx:      idx,
		known:    known,
		strictIO: true,
		validate: c.validate,
		memory:   openChecks(statePath, c.name),
		read: func(e model.IndexEntry) ([]byte, error) {
			return readRootFile(root, e.Path, model.MaxDetectionBytes)
		},
	}
	out, err := ld.load(context.Background())
	if err != nil {
		return nil, fmt.Errorf("set %s: %w", rec.Dir, err)
	}
	if c.keep {
		ld.memory.saveAll()
	} else {
		ld.memory.save()
	}
	bl := &bundleLoader{
		idx: idx, records: rec.Bundles, unpack: unpack,
		read: func(b model.Bundle) ([]byte, error) { return readRootFile(root, b.Path, model.MaxBundleBytes) },
	}
	bundles, err := bl.loadStored()
	if err != nil {
		return nil, fmt.Errorf("set %s: %w", rec.Dir, err)
	}
	set := &Set{
		Index:      idx,
		Detections: out.dets,
		Raw:        out.raw,
		Skipped:    out.skipped,
		Rows:       bundles.data,
		Source:     rec.Source,
		KeyID:      rec.KeyID, IndexSHA256: rec.IndexSHA256,
		Verified: true,
		Stale:    now.After(idx.ExpiresAt),
	}
	sortSet(set)
	return set, nil
}

// LoadActive loads the active set from a state directory. It checks the
// stored index against the digest recorded when it was verified, re-checks
// every file against the index hashes and decodes strictly. It does not
// lint: call Set.Revalidate for that. It returns ErrNoContent when nothing
// has been pulled.
//
// When the active set is damaged or needs a newer engine and a last known
// good set is stored, LoadActive returns that set with LastKnownGood true.
// When neither loads, the error matches ErrVerification.
//
// Set.Stale is decided against the current time.
func LoadActive(stateDir string) (*Set, error) {
	return loadActive(stateDir, time.Now())
}

// LoadActiveChecked is LoadActive and Set.Revalidate in one step, for the start
// of a scan. The part that may only add counts only while its key is in trustDir. Without a
// directory nobody can tell, and the last pull decides. name is what PullOptions.Checks says. A file that passed the same
// checks of the same program before, at a pull or at an earlier start, is not
// checked again: its digest is compared with the index as always, and the state
// directory remembers the rest (checks.go).
func LoadActiveChecked(stateDir, trustDir string, v Validator, name string) (*Set, error) {
	if v == nil {
		return nil, errors.New("content.LoadActiveChecked: nil validator")
	}
	return loadBoth(stateDir, time.Now(), checks{validate: v, name: name, trustDir: trustDir})
}

// checks are the checks of a load. The zero value checks the schema alone.
type checks struct {
	validate Validator
	name     string
	// trustDir has the keys that may only add, "" when nobody has named it.
	trustDir string
	// adds is set for the part that may only add: its real tests count as read by nobody.
	adds bool
	// keep is set when the last pull was cut off: it has checked files that this set does not
	// have, and the next one goes on there.
	keep bool
}

func loadActive(stateDir string, now time.Time) (*Set, error) {
	return loadBoth(stateDir, now, checks{})
}

// loadBoth loads the active set and the part that may only add.
func loadBoth(stateDir string, now time.Time, c checks) (*Set, error) {
	set, err := loadActiveFor(stateDir, now, model.EngineVersion, c)
	if errors.Is(err, ErrNoContent) {
		if last, _ := readLastPull(filepath.Join(stateDir, AddedDir)); last.Alone {
			if part, info := loadAdded(stateDir, now, model.EngineVersion, c); part != nil {
				return alone(part, info), nil
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(set.KeyID, AddPrefix) { // it would get every right
		return nil, fmt.Errorf("%w in %s: what is there was signed by %q, and such a key may only add. Pull again", ErrNoContent, stateDir, set.KeyID)
	}
	set.setAdded(loadAdded(stateDir, now, model.EngineVersion, c))
	return set, nil
}

func loadActiveFor(stateDir string, now time.Time, engine string, c checks) (*Set, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, fmt.Errorf("%w: no state directory was given", ErrNoContent)
	}
	doc, _, err := readState(stateDir)
	if err != nil {
		return nil, err
	}
	if doc.Active == nil {
		return nil, fmt.Errorf("%w in %s", ErrNoContent, stateDir)
	}
	set, err := loadRecord(stateDir, doc.Active, now, engine, true, c)
	if err == nil {
		set.loadTests(stateDir, engine, c.adds)
		return set, nil
	}
	// A pull may have replaced the active set while it was being read.
	if again, _, rerr := readState(stateDir); rerr == nil && again.Active != nil && again.Active.Dir != doc.Active.Dir {
		doc = again
		if set, err = loadRecord(stateDir, doc.Active, now, engine, true, c); err == nil {
			set.loadTests(stateDir, engine, c.adds)
			return set, nil
		}
	}
	if doc.LastKnownGood != nil {
		if lkg, lerr := loadRecord(stateDir, doc.LastKnownGood, now, engine, true, c); lerr == nil {
			lkg.LastKnownGood = true
			lkg.loadTests(stateDir, engine, c.adds) // they belong to one index, mostly not to this one
			return lkg, nil
		}
	}
	return nil, fmt.Errorf("active content set in %s: %w", stateDir, err)
}

// Status reports what the state directory holds. It returns ErrNoContent
// when nothing has been pulled. SetStatus.Stale is decided against the
// current time. Status reads state.json only and does not check the stored
// files: LoadActive does that.
func Status(stateDir string) (*State, error) {
	now := time.Now()
	st, err := status(stateDir, now)
	added := addedState(stateDir, now)
	if errors.Is(err, ErrNoContent) && added != nil && added.State != nil { // it was pulled alone
		st, err = &State{}, nil
	}
	if err == nil {
		st.Added = added
	}
	return st, err
}

func status(stateDir string, now time.Time) (*State, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, fmt.Errorf("%w: no state directory was given", ErrNoContent)
	}
	doc, _, err := readState(stateDir)
	if err != nil {
		return nil, err
	}
	if doc.Active == nil {
		return nil, fmt.Errorf("%w in %s", ErrNoContent, stateDir)
	}
	return &State{
		Active:              doc.Active.status(now),
		LastKnownGood:       doc.LastKnownGood.status(now),
		LastAcceptedVersion: doc.LastAcceptedVersion,
	}, nil
}
