package content

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// The part of the content that may only add (docs/SPEC.md section 7.7).
//
// A program writes checks every day and publishes them without a person. It signs
// them with a key of its own. What a key may do is decided by the place of its file
// in the trust directory of the scanner, and never by the content:
//
//	<trust>/<key>.json            may do everything
//	<trust>/only-add/add-*.json   may only add
//
// What the second kind signs lies in a content base of its own, <source>/added. It
// has its own version, its own expiry and, in <state>/added, its own floor against
// going back. This file refuses what such a base may not hold at all. What its
// detections may say about a machine is decided by package scan.
//
// Without a key in only-add nothing is asked for, and what was there before does not
// count any more. Whatever is wrong with the added part costs the added part and
// nothing else.

// Places of the part that may only add.
const (
	// AddedDir holds it in a content base and in a state directory.
	AddedDir = "added"
	// OnlyAddDir holds its keys in a trust directory.
	OnlyAddDir = "only-add"
	// AddPrefix begins the id of each such key, and of no other.
	AddPrefix = "add-"
)

const (
	// maxAdded is how many detections the added part may have. More is no work of a
	// program that writes some each day, and would hold up every scan.
	maxAdded = 2000
	// addedAhead is how far the clock of the scanner may be behind.
	addedAhead = 24 * time.Hour
	// addedFor is how long an added index may be valid.
	addedFor = 31 * 24 * time.Hour

	lastPullFile = "last-pull.json"
)

// AddedVersion is the content version of an added index that is made at t: the minute.
// A version that somebody could choose would let a thief of the key take the highest
// one, and no later index would ever count again.
func AddedVersion(t time.Time) int64 { return t.Unix() / 60 }

// LoadTrustAdded reads the keys that may only add: every *.json file in the directory
// only-add of a trust directory. It returns ErrNoTrustedKeys when there is none, and
// refuses a key whose id does not begin with "add-" and one that may do everything as well.
func LoadTrustAdded(dir string) ([]model.PublicKey, error) { return addedKeys(dir, true) }

func addedKeys(dir string, refuseTestKey bool) ([]model.PublicKey, error) {
	keys, err := loadKeys(filepath.Join(dir, OnlyAddDir), refuseTestKey)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if !strings.HasPrefix(k.KeyID, AddPrefix) {
			return nil, fmt.Errorf("%w: %s: key id %q does not begin with %q, so it does not belong among the keys that may only add", errInvalidTrust, OnlyAddDir, k.KeyID, AddPrefix)
		}
	}
	if all, err := loadKeys(dir, false); err == nil {
		for _, k := range keys {
			if twin := sameKey(all, k); twin != "" {
				return nil, fmt.Errorf("%w: %s: key %q is the key %q, which may do everything", errInvalidTrust, OnlyAddDir, k.KeyID, twin)
			}
		}
	}
	return keys, nil
}

// keysApart refuses a key that may only add among those that may do everything, under
// its own name or another one. One wrong copy of a file would give a program all rights.
func keysApart(dir string, keys []model.PublicKey) error {
	for _, k := range keys {
		if strings.HasPrefix(k.KeyID, AddPrefix) {
			return fmt.Errorf("%w: key id %q begins with %q, so the key may only add. Its file belongs in %s", errInvalidTrust, k.KeyID, AddPrefix, filepath.Join(dir, OnlyAddDir))
		}
	}
	added, err := loadKeys(filepath.Join(dir, OnlyAddDir), false)
	if err != nil {
		return nil // LoadTrustAdded says what is wrong there
	}
	for _, k := range keys {
		if twin := sameKey(added, k); twin != "" {
			return fmt.Errorf("%w: key %q is the key %q of %s, which may only add", errInvalidTrust, k.KeyID, twin, OnlyAddDir)
		}
	}
	return nil
}

func sameKey(keys []model.PublicKey, k model.PublicKey) string {
	for _, x := range keys {
		if x.PublicKey == k.PublicKey {
			return x.KeyID
		}
	}
	return ""
}

// checkAdded holds the rules for the index of the added part. It refuses the whole
// index, because whoever writes one of these parts wants to take something away.
func checkAdded(idx *model.Index, now time.Time) error {
	for _, x := range []struct {
		name string
		n    int
	}{
		{"revoked", len(idx.Revoked)}, {"withdrawn", len(idx.Withdrawn)}, {"revoked_rows", len(idx.RevokedRows)},
		{"bundles", len(idx.Bundles)}, {"platforms", len(idx.Platforms)}, {"retired", len(idx.Retired)},
	} {
		if x.n > 0 {
			return fmt.Errorf("%w: its key may only add detections, and the index has %s", ErrInvalidIndex, x.name)
		}
	}
	switch {
	case len(idx.Entries) > maxAdded:
		return fmt.Errorf("%w: %d detections, at most %d may be added", ErrInvalidIndex, len(idx.Entries), maxAdded)
	case idx.ContentVersion != AddedVersion(idx.GeneratedAt):
		return fmt.Errorf("%w: content_version is %d: the version has to be the minute in which it was made, %d", ErrInvalidIndex, idx.ContentVersion, AddedVersion(idx.GeneratedAt))
	case idx.GeneratedAt.After(now.Add(addedAhead)):
		return fmt.Errorf("%w: it was made in the future, at %s", ErrInvalidIndex, idx.GeneratedAt.UTC().Format(time.RFC3339))
	case idx.ExpiresAt.Sub(idx.GeneratedAt) > addedFor:
		return fmt.Errorf("%w: it is valid until %s, longer than 31 days", ErrInvalidIndex, idx.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

var addedID = regexp.MustCompile(`^CVE-[0-9]{4}-([0-9]{4}|[1-9][0-9]{4,11})$`)

// AddedRules says what in a detection its place among the added ones forbids: a claim
// that a person stands behind it, and everything that is not a statement about one CVE.
func AddedRules(det *model.Detection) []model.Issue {
	var issues []model.Issue
	refuse := func(path, format string, args ...any) {
		issues = append(issues, model.Issue{Severity: model.SeverityError, Code: model.IssueOnlyAdd, Path: path, Message: fmt.Sprintf(format, args...)})
	}
	if !addedID.MatchString(det.ID) {
		refuse("/id", "%s is no CVE. A detection that is only added answers for one CVE", det.ID)
	}
	if len(det.Provenance.ReviewedBy) > 0 {
		refuse("/provenance/reviewed_by", "it names a person who has read it. Then it belongs into the part that persons have read, and the key of this part cannot say so")
	}
	if det.Provenance.AuthoredBy == model.AuthorHuman {
		refuse("/provenance/authored_by", "it says that a person wrote it. What is only added was made by a program")
	}
	if v := det.Validation; len(v.ApprovedBy) > 0 || v.MayLower {
		refuse("/validation", "it names a person who approved it, or wants to lower a priority")
	}
	if det.Validation.Tier != model.TierT2 && det.Validation.Tier != model.TierT3 {
		refuse("/validation/tier", "tier %s may say that a machine is safe, and nothing that is only added may. Use T3", det.Validation.Tier)
	}
	if n := len(det.Requires); n > model.MaxAddedRequests {
		refuse("/requires", "it asks a machine for %d things, and one detection that nobody has read may ask for %d", n, model.MaxAddedRequests)
	}
	for i, r := range det.Requires {
		if err := model.AddedMayAsk(r); err != nil {
			refuse(fmt.Sprintf("/requires/%d", i), "%s", err)
		}
	}
	if len(det.Probes) > 0 {
		refuse("/probes", "it sends requests. A question to a machine is a real test of its own (docs/REAL_TESTS.md)")
	}
	return issues
}

// onlyAdds is a validator with the rules of the added part. v may be nil.
func onlyAdds(v Validator) Validator {
	if v == nil {
		v = func(raw []byte) (*model.Detection, []model.Issue) {
			det, err := model.ParseDetection(raw)
			if err != nil {
				return nil, []model.Issue{{Severity: model.SeverityError, Code: model.IssueParse, Message: err.Error()}}
			}
			return det, nil
		}
	}
	return func(raw []byte) (*model.Detection, []model.Issue) {
		det, issues := v(raw)
		if det != nil {
			issues = append(slices.Clip(issues), AddedRules(det)...)
		}
		return det, issues
	}
}

// setAdded hangs the added part on the set. What the first part has an answer for, or
// has taken back, is the first part's own: the added detection is left out.
func (s *Set) setAdded(added *Set, info *model.AddedInfo) {
	s.Added, s.AddedInfo, s.settled = added, info, map[string]bool{}
	answers, takenBack := map[string]string{}, map[string]bool{}
	for _, det := range s.Detections {
		for _, id := range append([]string{det.ID}, det.Aliases...) {
			answers[id] = det.ID
		}
	}
	for _, x := range s.Skipped {
		answers[x.ID] = x.ID
	}
	if s.Index != nil {
		for _, e := range s.Index.Entries {
			answers[e.ID] = e.ID
		}
		for _, id := range s.Index.Revoked {
			takenBack[id] = true
		}
		for _, w := range s.Index.Withdrawn {
			takenBack[w.ID] = true
		}
	}
	for id := range answers {
		s.settled[id] = true
	}
	for id := range takenBack {
		s.settled[id] = true
	}
	if added == nil {
		return
	}
	kept := make([]*model.Detection, 0, len(added.Detections))
	for _, det := range added.Detections {
		why := ""
		if by := answers[det.ID]; by != "" {
			why = "the part that persons have read answers for it, with " + by
		}
		if takenBack[det.ID] {
			why = "the part that persons have read takes it back"
		}
		if why == "" {
			kept = append(kept, det)
			continue
		}
		added.Skipped = append(added.Skipped, model.SkippedDetection{ID: det.ID, Path: model.EntryPath(det.ID), Reason: why})
		delete(added.Raw, det.ID)
	}
	added.Detections = kept
	sortSet(added)
}

// Settles reports whether the first part has an answer for an id, or has taken it back.
func (s *Set) Settles(id string) bool { return s.settled[id] }

// addedInfo is the block about the added part in a report. Nil when it is off.
func (s *Set) addedInfo() *model.AddedInfo {
	if s.AddedInfo == nil {
		return nil
	}
	info := *s.AddedInfo
	if a := s.Added; a != nil {
		info.Source, info.KeyID, info.Stale = a.Source, a.KeyID, a.Stale
		info.DetectionsLoaded, info.DetectionsSkipped = len(a.Detections), slices.Clone(a.Skipped)
		if a.Index != nil {
			info.ContentVersion, info.GeneratedAt, info.ExpiresAt = a.Index.ContentVersion, a.Index.GeneratedAt, a.Index.ExpiresAt
		}
	}
	return &info
}

// addedSource is the place of the added part when nobody has named one.
func addedSource(source string) string {
	s := strings.TrimSpace(source)
	if schemePattern.MatchString(s) || strings.HasPrefix(strings.ToLower(s), "file:") {
		return strings.TrimRight(s, "/") + "/" + AddedDir
	}
	return filepath.Join(s, AddedDir)
}

// lastPull is what the last pull of the added part came to.
type lastPull struct {
	// On is false when the trust directory had no key that may only add. What is
	// stored does not count then.
	On     bool               `json:"on"`
	Status model.BundleStatus `json:"status,omitempty"`
	Reason string             `json:"reason,omitempty"`
}

func (l lastPull) info() *model.AddedInfo {
	return &model.AddedInfo{Status: l.Status, Reason: l.Reason}
}

// pullAdded pulls the added part. It never fails: what went wrong is said in the
// result. Nil, nil means that the part is off.
func pullAdded(ctx context.Context, opts PullOptions) (*Set, *model.AddedInfo) {
	if opts.Validate == nil || strings.TrimSpace(opts.StateDir) == "" || strings.TrimSpace(opts.TrustDir) == "" {
		return nil, nil // Pull has refused this already
	}
	state := filepath.Join(opts.StateDir, AddedDir)
	keys, err := LoadTrustAdded(opts.TrustDir)
	if errors.Is(err, ErrNoTrustedKeys) {
		if _, serr := os.Stat(state); serr == nil {
			keepLastPull(state, lastPull{})
		}
		return nil, nil
	}
	done := func(set *Set, l lastPull) (*Set, *model.AddedInfo) {
		l.On, l.Reason = true, clip(l.Reason, maxReasonLength)
		if set != nil || l.Status != model.BundleCurrent {
			if kerr := keepLastPull(state, l); kerr != nil && l.Reason == "" {
				l.Reason = clip("what the pull came to could not be written down: "+kerr.Error(), maxReasonLength)
			}
		}
		return set, l.info()
	}
	if err != nil {
		return done(nil, lastPull{Status: model.BundleMissing, Reason: err.Error()})
	}
	now, engine := clockOf(opts), engineOf(opts)
	o := opts
	o.adds, o.StateDir, o.AddedSource, o.hooks = true, state, "", nil
	o.Validate, o.MaxContentAge = onlyAdds(opts.Validate), 0
	if o.Checks != "" {
		o.Checks += " " + OnlyAddDir
	}
	if o.Source = opts.AddedSource; strings.TrimSpace(o.Source) == "" {
		o.Source = addedSource(opts.Source)
	}
	set, err := pull(ctx, o)
	if err == nil {
		return done(set, lastPull{Status: model.BundleCurrent})
	}
	why := err.Error()
	if errors.Is(err, fs.ErrNotExist) {
		why = "there is no added part at the source: " + why
	}
	old, lerr := loadActiveFor(state, now(), engine, checks{validate: o.Validate, name: o.Checks, adds: true})
	if lerr != nil {
		return done(nil, lastPull{Status: model.BundleMissing, Reason: why})
	}
	if !slices.ContainsFunc(keys, func(k model.PublicKey) bool { return k.KeyID == old.KeyID }) {
		return done(nil, lastPull{Status: model.BundleMissing, Reason: fmt.Sprintf("%s. The copy from before is signed with the key %s, which is not trusted any more", why, old.KeyID)})
	}
	return done(old, lastPull{Status: model.BundleLastGood, Reason: why})
}

// PullAdded pulls the added part alone, from opts.Source, and says why when it is not as
// it was signed. It is for the program that delivers it: Pull takes it along by itself.
func PullAdded(ctx context.Context, opts PullOptions) (*Set, error) {
	if opts.Validate == nil {
		return nil, errors.New("content.PullAdded: PullOptions.Validate is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	opts.adds, opts.Validate = true, onlyAdds(opts.Validate)
	set, err := pull(ctx, opts)
	if set != nil {
		set.setAdded(nil, nil)
	}
	return set, err
}

func keepLastPull(state string, l lastPull) error {
	data, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(state, 0o755); err != nil {
		return err
	}
	return replaceFile(state, lastPullFile, append(data, '\n'))
}

// addedState is the part of Status about the added part.
func addedState(stateDir string, now time.Time) *AddedState {
	state := filepath.Join(stateDir, AddedDir)
	last, on := readLastPull(state)
	if !on {
		return nil
	}
	out := &AddedState{Status: last.Status, Reason: last.Reason}
	if st, err := status(state, now); err == nil {
		out.State = st
	}
	return out
}

func readLastPull(state string) (l lastPull, on bool) {
	data, err := os.ReadFile(filepath.Join(state, lastPullFile))
	if err != nil || json.Unmarshal(data, &l) != nil {
		return l, false
	}
	return l, l.On
}

// loadAdded loads the added part from a state directory. Nil, nil means that it is off
// or was never pulled.
func loadAdded(stateDir string, now time.Time, engine string, c checks) (*Set, *model.AddedInfo) {
	state := filepath.Join(stateDir, AddedDir)
	last, on := readLastPull(state)
	if !on {
		return nil, nil
	}
	if last.Status == model.BundleMissing {
		return nil, last.info()
	}
	if c.name != "" {
		c.name += " " + OnlyAddDir
	}
	c.validate, c.adds = onlyAdds(c.validate), true
	set, err := loadActiveFor(state, now, engine, c)
	if err != nil {
		return nil, lastPull{Status: model.BundleMissing, Reason: clip(err.Error(), maxReasonLength)}.info()
	}
	if set.LastKnownGood && last.Status == model.BundleCurrent {
		last.Status, last.Reason = model.BundleLastGood, "the newest copy is damaged, so the one before it is used"
	}
	return set, last.info()
}

// loadAddedDir loads the added part of a content directory. trustDir is empty when the
// keys inside the directory are used, as for the first part. Unsigned files are read
// only where unsigned ones are allowed and nobody has signed anything.
func loadAddedDir(dir, trustDir string, allowUnsigned bool, now time.Time) (*Set, *model.AddedInfo) {
	part := filepath.Join(dir, AddedDir)
	if fi, err := os.Stat(part); err != nil || !fi.IsDir() {
		if _, err := LoadTrustAdded(trustDir); trustDir == "" || err != nil {
			return nil, nil
		}
		return nil, lastPull{Status: model.BundleMissing, Reason: "there is no added part in the directory"}.info()
	}
	missing := func(err error) (*Set, *model.AddedInfo) {
		return nil, lastPull{Status: model.BundleMissing, Reason: clip(err.Error(), maxReasonLength)}.info()
	}
	if trustDir != "" {
		if _, err := LoadTrustAdded(trustDir); errors.Is(err, ErrNoTrustedKeys) {
			return nil, nil
		}
	}
	set, err := loadDirPart(part, trustDir, dir, allowUnsigned, true, now)
	if err != nil {
		return missing(err)
	}
	return set, lastPull{Status: model.BundleCurrent}.info()
}
