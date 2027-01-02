package content

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"provaset/internal/model"
	"provaset/internal/rows"
)

// bundleRecord is what state.json keeps about one bundle of a stored set.
type bundleRecord struct {
	// Entry describes the copy that is stored. For BundleMissing nothing is
	// stored and it is the entry of the index.
	Entry  model.Bundle       `json:"entry"`
	Status model.BundleStatus `json:"status"`
	Reason string             `json:"reason,omitempty"`
	// Skipped lists the lines of the copy that this engine cannot use. The rows
	// in them are not known to it, so nobody may take the file for a whole one.
	Skipped []model.SkippedLine `json:"skipped,omitempty"`
}

func (r bundleRecord) info() model.BundleInfo {
	l := rows.Loaded{Entry: r.Entry, Status: r.Status, Reason: r.Reason}
	info := rows.New([]rows.Loaded{l}, nil).Bundles()[0]
	info.Records = r.Entry.Records - len(r.Skipped)
	info.Skipped = r.Skipped
	return info
}

// held is a copy of a bundle that a content set of the state directory has.
type held struct {
	entry model.Bundle
	// read returns the packed bytes. They are checked against entry again.
	read func() ([]byte, error)
}

// bundleLoader reads the bundles of a verified index.
type bundleLoader struct {
	idx *model.Index
	// read returns the packed bytes of one bundle from the source, never
	// more than model.MaxBundleBytes.
	read func(b model.Bundle) ([]byte, error)
	// previous returns the copy the active set of the state directory holds
	// for a path. Nil when there is no state directory.
	previous func(path string) []held
	// records is set when a stored set is read back. The set then holds the
	// copies the records name, and a file that does not match its record is
	// an error for the set: the state directory was damaged.
	records []bundleRecord
	// unpack is false when only the digests are to be checked.
	unpack bool
	// shelf takes the rows of every file that is used.
	shelf *rows.Shelf
}

// bundleResult is what a content set has in bundles.
type bundleResult struct {
	data    *rows.Data
	records []bundleRecord
	packed  map[string][]byte // by path, the copies in use
}

// checkPacked is rule 1: size and digest of the packed bytes, before
// anything is unpacked.
func checkPacked(b model.Bundle, packed []byte) error {
	if int64(len(packed)) != b.Size {
		return fmt.Errorf("size mismatch: the file is %d bytes, the index says %d", len(packed), b.Size)
	}
	sum := sha256.Sum256(packed)
	if hex.EncodeToString(sum[:]) != b.SHA256 {
		return errors.New("sha256 mismatch: the file does not match the digest in the index")
	}
	return nil
}

// openBundle turns packed bytes into a checked file, whose rows go on the shelf. An error
// is why the file is a bad one (SPEC section 7.1, rules 1 and 2). A panic in the
// parser is contained, so one hostile file cannot take the scanner down.
func (l *bundleLoader) openBundle(b model.Bundle, packed []byte) (f *rows.File, err error) {
	defer func() {
		if r := recover(); r != nil {
			f, err = nil, fmt.Errorf("the parser panicked: %v", r)
		}
	}()
	if err := checkPacked(b, packed); err != nil {
		return nil, err
	}
	if b.Kind == model.BundleIntel {
		// Shipped as it is, so that the bytes a person reads are the signed ones.
		if b.RawSize != b.Size {
			return nil, fmt.Errorf("the file is not packed, and raw_size %d is not its size %d", b.RawSize, b.Size)
		}
		return rows.Parse(b, packed)
	}
	raw, err := rows.Unpack(packed, b.RawSize)
	if err != nil {
		return nil, err
	}
	if f, err = rows.Parse(b, raw); err != nil {
		return nil, err
	}
	if err := f.CheckIndex(l.idx.SchemaVersion); err != nil {
		return nil, err
	}
	l.shelf.Put(f, raw)
	return f, nil
}

// one bundle while it is being loaded.
type bundleWork struct {
	want   model.Bundle
	packed []byte // of want
	err    error  // why want is not usable
	use    model.Bundle
	usable []byte
	file   *rows.File
}

// load reads every bundle of the index. The only errors are a cancelled
// context, a source that stopped answering and, for a stored set, a damaged
// file. Everything else is a reason in the result.
func (l *bundleLoader) load(ctx context.Context) (*bundleResult, error) {
	list := make([]bundleWork, len(l.idx.Bundles))
	// Parsing takes longer than reading, and the files do not depend on each
	// other.
	defer sparing()()
	slots := newReaders()
	l.shelf = rows.NewShelf(l.idx)
	var wg sync.WaitGroup
	defer wg.Wait()
	for i, b := range l.idx.Bundles {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("stopped before the content was complete: %w", err)
		}
		w := &list[i]
		w.want = b
		w.packed, w.err = l.read(b)
		if w.err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, fmt.Errorf("stopped before the content was complete: %w", cerr)
			}
			if errors.Is(w.err, errSourceDown) {
				return nil, w.err
			}
			w.err = errors.New(fetchFailure(w.err, model.MaxBundleBytes))
		}
		slots.take(b.RawSize)
		wg.Go(func() {
			defer slots.give(b.RawSize)
			l.open(w)
		})
	}
	wg.Wait()

	out := &bundleResult{packed: map[string][]byte{}}
	loaded := make([]rows.Loaded, 0, len(list))
	for _, w := range list {
		r := bundleRecord{Entry: w.use, Status: model.BundleCurrent}
		switch {
		case w.file == nil:
			r = bundleRecord{Entry: w.want, Status: model.BundleMissing}
		case w.err != nil:
			r.Status = model.BundleLastGood
		}
		if w.err != nil {
			r.Reason = clip(w.err.Error(), maxReasonLength)
		}
		if w.file != nil {
			out.packed[w.want.Path] = w.usable
			for _, s := range w.file.Skipped {
				r.Skipped = append(r.Skipped, model.SkippedLine{Line: s.Line, Name: s.Name, Reason: s.Reason})
			}
		}
		out.records = append(out.records, r)
		loaded = append(loaded, rows.Loaded{Entry: w.want, File: w.file, Status: r.Status, Reason: r.Reason})
	}
	if len(loaded) > 0 || len(l.idx.Platforms) > 0 {
		out.data = rows.NewFrom(l.shelf, loaded, l.idx)
	}
	return out, nil
}

// While content is loaded, one file after the other becomes garbage. The usual setting lets
// the process grow to twice of what it needs before that is collected, so it is
// collected earlier for this time. Several sets can be loaded at once.
var loading struct {
	sync.Mutex
	n, usual int
}

const percentWhileLoading = 40

// sparing begins that and returns the function that ends it.
func sparing() func() {
	loading.Lock()
	defer loading.Unlock()
	if loading.n++; loading.n == 1 {
		loading.usual = debug.SetGCPercent(percentWhileLoading)
		if loading.usual >= 0 && loading.usual < percentWhileLoading {
			debug.SetGCPercent(loading.usual) // somebody asked for less
		}
	}
	return func() {
		loading.Lock()
		defer loading.Unlock()
		if loading.n--; loading.n == 0 {
			debug.SetGCPercent(loading.usual)
			debug.FreeOSMemory() // a service goes on for weeks after this
		}
	}
}

// readers lets files be read side by side, as many as fit: unpacked, a file takes
// some four times its size in memory until it is on the shelf.
type readers struct {
	mu   sync.Mutex
	free *sync.Cond
	n    int
	text int64
}

const (
	maxReaders     = 4
	maxReadingText = 12 << 20
)

func newReaders() *readers {
	r := &readers{}
	r.free = sync.NewCond(&r.mu)
	return r
}

func (r *readers) take(size int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.n > 0 && (r.n >= min(maxReaders, runtime.GOMAXPROCS(0)) || r.text+size > maxReadingText) {
		r.free.Wait()
	}
	r.n, r.text = r.n+1, r.text+size
}

func (r *readers) give(size int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n, r.text = r.n-1, r.text-size
	r.free.Broadcast()
}

// open checks and parses one bundle and falls back to the last good copy.
func (l *bundleLoader) open(w *bundleWork) {
	var older []held
	if l.previous != nil {
		for _, h := range l.previous(w.want.Path) {
			// Another feed under the same path is not an older copy of this
			// one: the index took it out, and the clocks of two publishers
			// say nothing about each other. A copy that claims to be newer
			// than this index is wrong about its time. If it counted, it
			// would keep every correct file away until that day.
			if h.entry.Feed == w.want.Feed && !h.entry.FeedTime.After(l.idx.GeneratedAt) {
				older = append(older, h)
			}
		}
	}
	if w.err == nil && w.want.FeedTime.After(l.idx.GeneratedAt) {
		w.err = fmt.Errorf("feed_time %s is later than the index, which was made at %s",
			w.want.FeedTime.UTC().Format(time.RFC3339), l.idx.GeneratedAt.UTC().Format(time.RFC3339))
	}
	if w.err == nil {
		// Rule 6. The copy counts also when its file is damaged by now.
		for _, h := range older {
			if h.entry.FeedTime.After(w.want.FeedTime) {
				w.err = fmt.Errorf("feed_time goes back: %s is older than %s of the copy in use",
					w.want.FeedTime.UTC().Format(time.RFC3339), h.entry.FeedTime.UTC().Format(time.RFC3339))
				break
			}
		}
	}
	if w.err == nil {
		if w.file, w.err = l.openBundle(w.want, w.packed); w.err == nil {
			w.use, w.usable, w.packed = w.want, w.packed, nil
			return
		}
	}
	w.packed = nil
	for _, h := range older {
		packed, err := h.read()
		if err != nil {
			continue
		}
		if f, err := l.openBundle(h.entry, packed); err == nil {
			w.use, w.usable, w.file = h.entry, packed, f
			return
		}
	}
}

// loadStored reads the bundles of a stored set back.
func (l *bundleLoader) loadStored() (*bundleResult, error) {
	out := &bundleResult{records: l.records, packed: map[string][]byte{}}
	if len(l.records) != len(l.idx.Bundles) {
		return nil, fmt.Errorf("%w: the record has %d bundles, the index %d", errIntegrity, len(l.records), len(l.idx.Bundles))
	}
	loaded := make([]rows.Loaded, len(l.records))
	errs := make([]error, len(l.records))
	defer sparing()()
	slots := newReaders()
	l.shelf = rows.NewShelf(l.idx)
	var wg sync.WaitGroup
	for i, r := range l.records {
		want := l.idx.Bundles[i]
		if r.Entry.Path != want.Path || r.Status == model.BundleCurrent && !sameBundle(r.Entry, want) {
			errs[i] = fmt.Errorf("%w: the record of bundle %d does not belong to the index", errIntegrity, i)
			continue
		}
		loaded[i] = rows.Loaded{Entry: want, Status: r.Status, Reason: r.Reason}
		if r.Status == model.BundleMissing {
			continue
		}
		wg.Go(func() {
			slots.take(r.Entry.RawSize)
			defer slots.give(r.Entry.RawSize)
			packed, err := l.read(r.Entry)
			if err == nil {
				err = checkPacked(r.Entry, packed)
			}
			if err != nil {
				errs[i] = fmt.Errorf("%w: %s: %s", errIntegrity, r.Entry.Path, clip(err.Error(), 300))
				return
			}
			if !l.unpack {
				return
			}
			f, err := l.openBundle(r.Entry, packed)
			if err != nil {
				// The bytes are the ones that were stored. An engine with
				// stricter rules than the one that stored them ends here.
				loaded[i].Status, loaded[i].Reason = model.BundleMissing, clip(err.Error(), maxReasonLength)
				return
			}
			loaded[i].File = f
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if l.unpack && (len(loaded) > 0 || len(l.idx.Platforms) > 0) {
		out.data = rows.NewFrom(l.shelf, loaded, l.idx)
	}
	return out, nil
}

// sameBundle reports whether two entries name the same bytes and say the same
// about them.
func sameBundle(a, b model.Bundle) bool {
	flat := func(x model.Bundle) (string, time.Time, bool, model.BatchApproval) {
		var batch model.BatchApproval
		if x.Batch != nil {
			batch = *x.Batch
		}
		return fmt.Sprintf("%q %q %q %d %d %d %q %q %q %q %q %q", x.Path, x.Kind, x.SHA256, x.Size, x.RawSize, x.Records,
			x.Distro, x.Release, x.Year, x.Feed, x.URL, x.Licence), x.FeedTime.UTC(), x.Complete != nil && *x.Complete, batch
	}
	at, af, ac, ab := flat(a)
	bt, bf, bc, bb := flat(b)
	return at == bt && af.Equal(bf) && ac == bc && ab == bb
}

func sameRecords(a, b []bundleRecord) bool {
	return slices.EqualFunc(a, b, func(x, y bundleRecord) bool {
		return x.Status == y.Status && x.Reason == y.Reason && sameBundle(x.Entry, y.Entry)
	})
}

// previousCopies returns the copy that the active set holds for the path of a
// bundle. That set carries every last good copy that is in use. The last known
// good set is not looked at: a path that the active set does not have was taken
// out by an index, perhaps because the data was wrong, and must not come back
// from there.
func (sd *stateDir) previousCopies(doc *stateDoc, cache *stateCache) func(path string) []held {
	return func(path string) []held {
		var out []held
		for i, rec := range cache.records {
			if cache.origins[i] != cacheActive {
				continue
			}
			for _, r := range rec.Bundles {
				if r.Entry.Path != path || r.Status == model.BundleMissing {
					continue
				}
				root := cache.roots[i]
				out = append(out, held{entry: r.Entry, read: func() ([]byte, error) {
					return readRootFile(root, path, model.MaxBundleBytes)
				}})
			}
		}
		return out
	}
}

// lookupBundle returns the bytes of a bundle that a stored set already has.
func (c *stateCache) lookupBundle(b model.Bundle) ([]byte, cacheOrigin) {
	for i, root := range c.roots {
		data, err := readRootFile(root, b.Path, model.MaxBundleBytes)
		if err == nil && checkPacked(b, data) == nil {
			return data, c.origins[i]
		}
	}
	return nil, cacheMiss
}

// fetchFailure words the reason for a file that could not be read.
func fetchFailure(err error, limit int64) string {
	switch {
	case errors.Is(err, errTooBig):
		return fmt.Sprintf("exceeds the size cap of %d bytes", limit)
	case errors.Is(err, errRedirect):
		return "fetch failed: redirect to another host refused"
	case errors.Is(err, fs.ErrNotExist):
		return "fetch failed: the file was not found at the source"
	default:
		return "fetch failed: " + err.Error()
	}
}
