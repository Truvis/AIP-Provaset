package content

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

// maxReasonLength bounds a skip reason. The report schema allows 2000.
const maxReasonLength = 600

// maxUnavailableStreak is how many fetches in a row may fail because the
// source did not answer before Pull gives up. A single file that cannot be
// fetched is skipped. A run of them means the source is down, and going on
// would only activate a set with its new detections missing. Files served
// from the state directory are not fetches and do not break a run.
const maxUnavailableStreak = 5

// errSourceDown ends a pull: the source stopped answering part way. It is
// not a verification failure and nothing in the state directory changes.
var errSourceDown = errors.New("the content source stopped answering")

// Pull fetches, verifies and activates content following the six rules in
// the package comment, and returns the set that is active afterwards.
//
// When the new set cannot be verified the error satisfies
// errors.Is(err, ErrVerification), nothing in the state directory changes
// and the previously active set stays active.
//
// When the new set verified but could not be activated, the error wraps
// ErrActivation and Pull also returns the previously active set with
// LastKnownGood set, or nil when there is none. This is the one case in
// which both results are non-nil.
//
// An index past expires_at is not an error unless MaxContentAge says so: it
// is activated like any other verified index and the set is marked Stale.
// A detection that cannot be fetched or does not pass a check is skipped and
// listed in Set.Skipped. Two things end a pull part way, with a plain error
// and an unchanged state: a cancelled context, and an https source that
// stops answering (maxUnavailableStreak files in a row).
//
// The part that may only add is pulled afterwards, also when the first one could not be.
// It cannot make Pull fail: Set.AddedInfo says what became of it.
func Pull(ctx context.Context, opts PullOptions) (*Set, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	set, err := pull(ctx, opts)
	if opts.First != nil && set != nil && err == nil {
		// Trouble with the other part costs the other part, also when it is only slow.
		early := *set
		early.setAdded(nil, notLooked(opts.TrustDir))
		opts.First(&early)
	}
	added, info := pullAdded(ctx, opts)
	if set != nil {
		set.setAdded(added, info)
	}
	return set, err
}

func clockOf(opts PullOptions) func() time.Time {
	if opts.Now == nil {
		return time.Now
	}
	return opts.Now
}

func engineOf(opts PullOptions) string { return cmp.Or(opts.EngineVersion, model.EngineVersion) }

func pull(ctx context.Context, opts PullOptions) (*Set, error) {
	if opts.Validate == nil {
		return nil, errors.New("content.Pull: PullOptions.Validate is required")
	}
	if strings.TrimSpace(opts.StateDir) == "" {
		return nil, errors.New("content.Pull: PullOptions.StateDir is required")
	}
	clock, engine := clockOf(opts), engineOf(opts)
	if _, err := model.CompareEngineVersions(engine, engine); err != nil {
		return nil, fmt.Errorf("content.Pull: %w", err)
	}

	trust := LoadTrust
	if opts.adds {
		trust = LoadTrustAdded
	}
	trusted, err := trust(opts.TrustDir)
	if err != nil {
		return nil, fmt.Errorf("content pull: %w", err)
	}
	src, err := openSource(opts.Source, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	defer src.close()

	sd, err := openStateDir(ctx, opts.StateDir)
	if err != nil {
		return nil, fmt.Errorf("content pull: %w", err)
	}
	defer sd.close()
	doc, _, err := readState(sd.path)
	if err != nil {
		return nil, fmt.Errorf("content pull: %w", err)
	}

	// Rule 1: fetch both files and verify before anything parses the index.
	indexBytes, err := src.fetch(ctx, IndexFile, model.MaxIndexBytes)
	if err != nil {
		if errors.Is(err, errTooBig) {
			return nil, fmt.Errorf("content pull from %s: %w: %v", src, ErrTooLarge, err)
		}
		return nil, fmt.Errorf("content pull from %s: cannot fetch %s: %w", src, IndexFile, err)
	}
	sigBytes, err := src.fetch(ctx, SignatureFile, model.MaxSignatureBytes)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("content pull from %s: %w: %s was not found", src, ErrMissingSignature, SignatureFile)
	case errors.Is(err, errTooBig):
		return nil, fmt.Errorf("content pull from %s: %w: %v", src, ErrTooLarge, err)
	default:
		return nil, fmt.Errorf("content pull from %s: cannot fetch %s: %w", src, SignatureFile, err)
	}
	keyID, err := VerifyIndex(indexBytes, sigBytes, trusted)
	if err != nil {
		return nil, fmt.Errorf("content pull from %s: %w", src, err)
	}

	// Rule 2: parse, schema-validate, rollback, engine.
	idx, err := parseIndex(indexBytes, engine)
	if err != nil {
		return nil, fmt.Errorf("content pull from %s: %w", src, err)
	}
	if opts.adds {
		err := checkAdded(idx, clock())
		if err == nil && opts.more != nil {
			err = opts.more(idx)
		}
		if err != nil {
			return nil, fmt.Errorf("content pull from %s: %w", src, err)
		}
	}
	if idx.ContentVersion < doc.LastAcceptedVersion {
		return nil, fmt.Errorf("content pull from %s: %w: offered %d, last accepted %d",
			src, ErrRollback, idx.ContentVersion, doc.LastAcceptedVersion)
	}
	sum := sha256.Sum256(indexBytes)
	indexSum := hex.EncodeToString(sum[:])
	if accepted := doc.acceptedIndex(); idx.ContentVersion == doc.LastAcceptedVersion && accepted != "" && accepted != indexSum {
		// Two signed indexes with one version have no order. The other one
		// may be older and lack a revocation.
		return nil, fmt.Errorf("content pull from %s: %w: this index and the one accepted before both have version %d and are not the same",
			src, ErrRollback, idx.ContentVersion)
	}
	if err := checkEngine(idx, engine); err != nil {
		return nil, fmt.Errorf("content pull from %s: %w", src, err)
	}

	// Rule 3: expiry. Stale content stays usable and is flagged, unless
	// MaxContentAge makes it fatal.
	now := clock()
	if err := checkAge(idx, now, opts.MaxContentAge); err != nil {
		return nil, fmt.Errorf("content pull from %s: %w", src, err)
	}

	// Rule 4 and the self-test half of rule 5. Files already held in the
	// state directory are reused when their size and digest match the new
	// index, so an unchanged detection does not depend on the network.
	cache := sd.cache(doc)
	defer cache.close()
	fromActive := map[string]bool{} // by path
	unavailable := 0                // fetches in a row that the source did not answer
	fetch := func(path string, limit int64) ([]byte, error) {
		data, err := src.fetch(ctx, path, limit)
		if !errors.Is(err, errUnavailable) {
			// The file arrived, or the source answered that it
			// cannot have it. Either way the source is there.
			unavailable = 0
			return data, err
		}
		unavailable++
		if unavailable >= maxUnavailableStreak {
			return nil, fmt.Errorf("%w: %d files in a row could not be fetched, the last one: %s",
				errSourceDown, unavailable, clip(err.Error(), 300))
		}
		return nil, err
	}
	memory := openChecks(sd.path, opts.Checks)
	ld := &entryLoader{
		idx:      idx,
		validate: opts.Validate,
		selfTest: opts.SelfTest,
		memory:   memory,
		read: func(e model.IndexEntry) ([]byte, error) {
			if data, origin := cache.lookup(e); origin != cacheMiss {
				fromActive[e.Path] = origin == cacheActive
				return data, nil
			}
			return fetch(e.Path, model.MaxDetectionBytes)
		},
	}
	if opts.adds {
		ld.tooMuch = overAdded(idx)
	}
	out, err := ld.load(ctx)
	if err != nil {
		memory.saveAll() // the next pull goes on where this one stopped
		return nil, fmt.Errorf("content pull from %s: %w", src, err)
	}
	memory.save()
	bl := &bundleLoader{
		idx:      idx,
		previous: sd.previousCopies(doc, cache),
		read: func(b model.Bundle) ([]byte, error) {
			if data, origin := cache.lookupBundle(b); origin != cacheMiss {
				fromActive[b.Path] = origin == cacheActive
				return data, nil
			}
			return fetch(b.Path, model.MaxBundleBytes)
		},
	}
	bundles, err := bl.load(ctx)
	if err != nil {
		return nil, fmt.Errorf("content pull from %s: %w", src, err)
	}
	set := &Set{
		Index:      idx,
		Detections: out.dets,
		Raw:        out.raw,
		Skipped:    out.skipped,
		Rows:       bundles.data,
		Source:     src.String(),
		KeyID:      keyID, IndexSHA256: indexSum,
		Verified: true,
		Stale:    now.After(idx.ExpiresAt),
	}
	sortSet(set)

	// Rule 5: activate. Nothing to do when this exact set is already active
	// with the same outcome and every loaded file came out of the active
	// set intact. A damaged active set is therefore rewritten by a pull.
	if doc.Active != nil && doc.Active.IndexSHA256 == indexSum && sameOutcome(doc.Active, set) && sameRecords(doc.Active.Bundles, bundles.records) {
		intact := sd.indexIntact(doc.Active)
		for _, det := range set.Detections {
			intact = intact && fromActive[model.EntryPath(det.ID)]
		}
		for _, r := range bundles.records {
			// A last good copy came out of a stored set too, but maybe not
			// out of the active one.
			intact = intact && (r.Status == model.BundleMissing || fromActive[r.Entry.Path] || r.Status == model.BundleLastGood && sd.bundleIntact(doc.Active, r.Entry))
		}
		if intact {
			set.pullTests(ctx, src, trusted, sd.path, engine, opts.adds)
			return set, nil
		}
	}
	if _, err := sd.activate(doc, set, bundles, indexBytes, sigBytes, indexSum, now, engine, opts.hooks, opts.Keep); err != nil {
		actErr := fmt.Errorf("content pull from %s: %w: %v", src, ErrActivation, err)
		if doc.Active == nil {
			return nil, actErr
		}
		fallback, lerr := loadActiveFor(sd.path, now, engine, checks{})
		if lerr != nil {
			return nil, fmt.Errorf("%w; the previous set could not be loaded either: %v", actErr, lerr)
		}
		if rerr := fallback.Revalidate(opts.Validate); rerr != nil {
			return nil, fmt.Errorf("%w; the previous set could not be checked: %v", actErr, rerr)
		}
		fallback.LastKnownGood = true
		return fallback, fmt.Errorf("%w; content version %d stays active", actErr, fallback.Index.ContentVersion)
	}
	// The real tests belong to the set that is active now, so they come last.
	set.pullTests(ctx, src, trusted, sd.path, engine, opts.adds)
	return set, nil
}

// checkEngine is the min_engine rule.
func checkEngine(idx *model.Index, engine string) error {
	order, err := model.CompareEngineVersions(idx.MinEngine, engine)
	if err != nil {
		return fmt.Errorf("%w: min_engine: %s", ErrInvalidIndex, clip(err.Error(), 200))
	}
	if order > 0 {
		return fmt.Errorf("%w: content version %d needs engine %s, this is %s",
			ErrEngineTooOld, idx.ContentVersion, idx.MinEngine, engine)
	}
	return nil
}

// sameOutcome reports whether a stored set record describes the same loaded
// and skipped detections as a freshly built set.
func sameOutcome(rec *setRecord, set *Set) bool {
	if rec.Detections != len(set.Detections) || len(rec.Skipped) != len(set.Skipped) {
		return false
	}
	for i := range rec.Skipped {
		if rec.Skipped[i] != set.Skipped[i] {
			return false
		}
	}
	return true
}

// entryLoader turns the entries of a verified index into detections.
type entryLoader struct {
	idx *model.Index
	// read returns the bytes of one entry, never more than
	// model.MaxDetectionBytes.
	read func(e model.IndexEntry) ([]byte, error)
	// validate and selfTest are the injected checks. Both may be nil.
	validate Validator
	selfTest SelfTester
	// memory knows the files that passed the checks before. May be nil.
	memory *checkMemory
	// known holds skips recorded when the set was stored. Those entries are
	// not read again and keep their reason.
	known map[string]model.SkippedDetection
	// tooMuch has the entries that are left out because there are too many, with the reason.
	tooMuch map[string]string
	// strictIO makes a read, size or digest failure an error for the whole
	// set instead of a skip. It is set when reading the state directory,
	// where such a failure means the stored set is damaged.
	strictIO bool
}

type loadResult struct {
	dets    []*model.Detection
	raw     map[string][]byte
	skipped []model.SkippedDetection
}

// load applies rule 4 to every entry: size and sha256 are checked before
// the bytes are parsed, then the detection is validated. A failing entry is
// skipped with a reason and the loop goes on. The only errors are a
// cancelled context, a source that stopped answering and, with strictIO, a
// damaged file.
func (l *entryLoader) load(ctx context.Context) (*loadResult, error) {
	out := &loadResult{raw: map[string][]byte{}, skipped: []model.SkippedDetection{}}
	revoked := make(map[string]string, len(l.idx.Revoked)+len(l.idx.Withdrawn))
	for _, id := range l.idx.Revoked {
		revoked[id] = "revoked by the index"
	}
	withdrawn := map[string]bool{}
	for _, w := range l.idx.Withdrawn {
		revoked[w.ID], withdrawn[w.ID] = "withdrawn by the index: "+w.Reason, true
	}
	skip := func(e model.IndexEntry, reason string) {
		out.skipped = append(out.skipped, model.SkippedDetection{
			ID: e.ID, Path: e.Path, Reason: clip(reason, maxReasonLength),
		})
	}
	for _, e := range l.idx.Entries {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("stopped before the content was complete: %w", context.Cause(ctx))
		}
		if why := revoked[e.ID]; why != "" {
			skip(e, why)
			continue
		}
		if prior, ok := l.known[e.ID]; ok {
			out.skipped = append(out.skipped, prior)
			continue
		}
		if why := l.tooMuch[e.ID]; why != "" {
			skip(e, why)
			continue
		}
		raw, err := l.read(e)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("stopped before the content was complete: %w", context.Cause(ctx))
			}
			if l.strictIO {
				return nil, fmt.Errorf("%w: %s: %s", errIntegrity, e.Path, clip(err.Error(), 300))
			}
			if errors.Is(err, errSourceDown) {
				return nil, err
			}
			skip(e, readFailure(err))
			continue
		}
		if int64(len(raw)) != e.Size {
			reason := fmt.Sprintf("size mismatch: the file is %d bytes, the index says %d", len(raw), e.Size)
			if l.strictIO {
				return nil, fmt.Errorf("%w: %s: %s", errIntegrity, e.Path, reason)
			}
			skip(e, reason)
			continue
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != e.SHA256 {
			reason := "sha256 mismatch: the file does not match the digest in the index"
			if l.strictIO {
				return nil, fmt.Errorf("%w: %s: %s", errIntegrity, e.Path, reason)
			}
			skip(e, reason)
			continue
		}
		// Only now are the bytes parsed.
		det, reason := checkDetection(raw, e.ID, e.Tier, l.validate, l.selfTest, l.memory.has(e.SHA256))
		if reason != "" {
			skip(e, reason)
			continue
		}
		if l.validate != nil {
			l.memory.pass(e.SHA256)
		}
		det.Aliases = slices.DeleteFunc(det.Aliases, func(id string) bool { return withdrawn[id] })
		out.dets = append(out.dets, det)
		out.raw[e.ID] = raw
	}
	if ctx.Err() != nil { // it ended with the last file
		return nil, fmt.Errorf("stopped before the content was complete: %w", context.Cause(ctx))
	}
	return out, nil
}

// readFailure words the skip reason for an entry that could not be read.
func readFailure(err error) string { return fetchFailure(err, model.MaxDetectionBytes) }

// checkDetection validates bytes whose size and digest are already checked.
// It returns the detection, or a reason why it must not be loaded.
//
// wantID is the id the bytes must carry. wantTier, when set, is the tier the
// index lists: a file that claims another tier is refused, which also keeps
// a draft out of a signed set because an index entry is never draft.
//
// passed is true for bytes that passed all checks of this program before. They
// are decoded, and nothing else about them is checked again.
func checkDetection(raw []byte, wantID string, wantTier model.Tier, validate Validator, selfTest SelfTester, passed bool) (*model.Detection, string) {
	if !passed {
		if err := schema.Validate(schema.DetectionID, raw); err != nil {
			return nil, "schema: " + err.Error()
		}
	}
	det, err := model.ParseDetection(raw)
	if err != nil {
		return nil, "parse: " + err.Error()
	}
	if det.ID != wantID {
		return nil, fmt.Sprintf("id mismatch: the file holds %q, expected %q", det.ID, wantID)
	}
	if wantTier != "" && det.Validation.Tier != wantTier {
		return nil, fmt.Sprintf("tier mismatch: the file says %q, the index says %q", det.Validation.Tier, wantTier)
	}
	if passed {
		return det, ""
	}
	return lintDetection(raw, det, validate, selfTest)
}

// lintDetection runs the injected validator and self-test over a detection
// that already parsed. A panic in either is contained and becomes a skip
// reason, so one hostile file cannot take the pull down.
func lintDetection(raw []byte, det *model.Detection, validate Validator, selfTest SelfTester) (*model.Detection, string) {
	if validate != nil {
		checked, issues, failure := runValidator(validate, raw)
		switch {
		case failure != "":
			return nil, "lint: " + failure
		case model.HasErrors(issues):
			return nil, "lint: " + summarizeIssues(issues)
		case checked == nil:
			return nil, "lint: the validator returned no detection"
		case checked.ID != det.ID:
			return nil, fmt.Sprintf("lint: the validator returned detection %q", checked.ID)
		}
		det = checked
	}
	if selfTest != nil {
		results, failure := runSelfTest(selfTest, det)
		if failure != "" {
			return nil, "self-test: " + failure
		}
		if !model.AllPassed(results) {
			return nil, "self-test: " + summarizeTests(results)
		}
	}
	return det, ""
}

func runValidator(v Validator, raw []byte) (det *model.Detection, issues []model.Issue, failure string) {
	defer func() {
		if r := recover(); r != nil {
			det, issues, failure = nil, nil, fmt.Sprintf("the validator panicked: %v", r)
		}
	}()
	det, issues = v(raw)
	return det, issues, ""
}

func runSelfTest(st SelfTester, det *model.Detection) (results []model.TestResult, failure string) {
	defer func() {
		if r := recover(); r != nil {
			results, failure = nil, fmt.Sprintf("the test runner panicked: %v", r)
		}
	}()
	return st(det), ""
}

// summarizeIssues names the first error-level issues.
func summarizeIssues(issues []model.Issue) string {
	var parts []string
	more := 0
	for _, i := range issues {
		if i.Severity != model.SeverityError {
			continue
		}
		if len(parts) == 3 {
			more++
			continue
		}
		text := i.Code
		if i.Path != "" {
			text += " at " + i.Path
		}
		if i.Message != "" {
			text += ": " + i.Message
		}
		parts = append(parts, text)
	}
	s := strings.Join(parts, "; ")
	if more > 0 {
		s += fmt.Sprintf("; and %d more", more)
	}
	return s
}

// summarizeTests names the embedded tests that did not pass.
func summarizeTests(results []model.TestResult) string {
	if len(results) == 0 {
		return "the detection has no embedded tests"
	}
	var failed []string
	for _, r := range results {
		if !r.Passed {
			text := fmt.Sprintf("%q", r.Name)
			if r.Message != "" {
				text += " (" + r.Message + ")"
			}
			failed = append(failed, text)
		}
	}
	return fmt.Sprintf("%d of %d embedded tests failed: %s", len(failed), len(results), strings.Join(failed, ", "))
}
