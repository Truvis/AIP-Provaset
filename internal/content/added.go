package content

import (
	"cmp"
	"context"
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

	// addedBytes is how large its files may be together. A check has up to 240 kB, because
	// it carries its tests. What is over that is left out, the oldest flaws first.
	addedBytes = 64 << 20
	// addedTime is how long a pull of it may take.
	addedTime = 10 * time.Minute
	// A program makes some checks each day. More new ones than addedOnce, and addedDaily for
	// each day since the copy in use, are no work of it, and nobody takes them unseen.
	addedOnce, addedDaily = 24, 12

	lastPullFile = "last-pull.json"
)

// How long the checks of all files of the added part may take together, and those of one. An
// honest file takes some milliseconds. Variables, so that tests can lower them.
var (
	addedChecks = 2 * time.Minute
	addedFile   = 5 * time.Second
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
	case now.After(idx.ExpiresAt):
		// Who shows an old copy would bring back every false check that was taken out since.
		return fmt.Errorf("%w: it was good until %s", ErrExpired, idx.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// overAdded names the entries that are over addedBytes: the newest flaws are kept.
func overAdded(idx *model.Index) map[string]string {
	entries := slices.Clone(idx.Entries)
	slices.SortFunc(entries, func(a, b model.IndexEntry) int { // CVE-year-number, and a longer number is a higher one
		year := func(id string) string { return id[:min(len(id), 8)] }
		return -cmp.Or(strings.Compare(year(a.ID), year(b.ID)), cmp.Compare(len(a.ID), len(b.ID)), strings.Compare(a.ID, b.ID))
	})
	out, size := map[string]string{}, int64(0)
	for _, e := range entries {
		if size += e.Size; size > addedBytes {
			out[e.ID] = fmt.Sprintf("the added detections have more than %d MB together, and the newest flaws come first", addedBytes>>20)
		}
	}
	return out
}

// tooMany refuses an index that has more new detections than a program makes since the copy
// that is in use. A person lets it through by taking the key out and putting it back.
func tooMany(old *model.Index) func(*model.Index) error {
	return func(idx *model.Index) error {
		had := map[string]bool{}
		for _, e := range old.Entries {
			had[e.ID] = true
		}
		fresh := 0
		for _, e := range idx.Entries {
			if !had[e.ID] {
				fresh++
			}
		}
		days := int(max(idx.GeneratedAt.Sub(old.GeneratedAt), 0)/(24*time.Hour)) + 1
		if most := addedOnce + addedDaily*days; fresh > most {
			return fmt.Errorf("%w: it has %d detections that the copy of %s does not have, and a program makes at most %d in that time. A person who wants them takes the key out of %s, pulls, puts it back and pulls again",
				ErrInvalidIndex, fresh, old.GeneratedAt.UTC().Format(time.DateOnly), most, OnlyAddDir)
		}
		return nil
	}
}

// inUse is the index of the stored copy of the added part, nil when there is none that counts:
// the part was off, or the key of the copy is not trusted any more.
func inUse(state string, keys []model.PublicKey) *model.Index {
	if _, on := readLastPull(state); !on {
		return nil
	}
	doc, _, err := readState(state)
	if err != nil || doc.Active == nil || !trusts(keys, doc.Active.KeyID) {
		return nil
	}
	root, err := os.OpenRoot(filepath.Join(state, setsDirName, doc.Active.Dir))
	if err != nil {
		return nil
	}
	defer root.Close()
	raw, err := readRootFile(root, IndexFile, model.MaxIndexBytes)
	var idx model.Index
	if err != nil || json.Unmarshal(raw, &idx) != nil {
		return nil
	}
	return &idx
}

func trusts(keys []model.PublicKey, id string) bool {
	return slices.ContainsFunc(keys, func(k model.PublicKey) bool { return k.KeyID == id })
}

// budget is a validator for which all files together have addedChecks, and one of them has
// addedFile. over is called when nothing is left.
func budget(opts PullOptions, over func()) Validator {
	check := opts.ValidateWithin
	if check == nil {
		check = func(_ context.Context, raw []byte) (*model.Detection, []model.Issue) { return opts.Validate(raw) }
	}
	left := addedChecks
	return func(raw []byte) (*model.Detection, []model.Issue) {
		if left <= 0 {
			over()
			return nil, []model.Issue{{Severity: model.SeverityError, Code: model.IssueOnlyAdd, Message: "the time for the checks of the added part was over. The next pull goes on"}}
		}
		limit := min(addedFile, left)
		began := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		det, issues := check(ctx, raw)
		left -= time.Since(began)
		if ctx.Err() != nil && model.HasErrors(issues) {
			issues = []model.Issue{{Severity: model.SeverityError, Code: model.IssueOnlyAdd, Message: fmt.Sprintf("its checks take longer than %s", addedFile)}}
		}
		return det, issues
	}
}

// notLooked is what there is to say about the added part before it was looked at.
func notLooked(trustDir string) *model.AddedInfo {
	if _, err := LoadTrustAdded(trustDir); errors.Is(err, ErrNoTrustedKeys) {
		return nil
	}
	return lastPull{Status: model.BundleMissing, Reason: "it is being looked at"}.info()
}

// WithAdded is the set with the added part of another one. Neither of the two is changed.
func (s *Set) WithAdded(from *Set) *Set {
	out := *s
	var part *Set
	if from.Added != nil {
		p := *from.Added
		p.Detections, p.Skipped, p.Raw = slices.Clone(p.Detections), slices.Clone(p.Skipped), maps.Clone(p.Raw)
		part = &p
	}
	out.setAdded(part, from.AddedInfo)
	return &out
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
	for i, ref := range det.References {
		if !strings.HasPrefix(ref.URL, "https://") {
			refuse(fmt.Sprintf("/references/%d/url", i), "it is no address with https")
		}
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
	// Alone is true after PullAdded: whoever pulled it wants to scan without a first part.
	Alone bool `json:"alone,omitempty"`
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
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	defer time.AfterFunc(addedTime, func() { stop(fmt.Errorf("it took longer than %s", addedTime)) }).Stop()
	o := opts
	o.adds, o.StateDir, o.AddedSource, o.hooks, o.First = true, state, "", nil, nil
	o.Validate, o.MaxContentAge = onlyAdds(budget(opts, func() {
		stop(fmt.Errorf("the checks of its files take longer than %s. Those that passed are remembered, and the next pull goes on", addedChecks))
	})), 0
	if opts.ValidateWithin != nil {
		o.SelfTest = nil // it has run them
	}
	if old := inUse(state, keys); old != nil {
		o.more = tooMany(old)
	}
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
	old, lerr := loadActiveFor(state, now(), engine, checks{validate: onlyAdds(budget(opts, func() {})), name: o.Checks, adds: true, keep: true})
	if lerr != nil {
		return done(nil, lastPull{Status: model.BundleMissing, Reason: why})
	}
	if !trusts(keys, old.KeyID) {
		return done(nil, lastPull{Status: model.BundleMissing, Reason: fmt.Sprintf("%s. The copy from before is signed with the key %s, which is not trusted any more", why, old.KeyID)})
	}
	return done(old, lastPull{Status: model.BundleLastGood, Reason: why})
}

// PullAdded pulls the added part alone, from opts.Source, and says why when it is not as
// it was signed. It is for the program that delivers it, and for a scanner for which nobody
// has released the other part yet: Pull takes it along by itself. It is kept where the added
// part belongs, so it can never say more than that part, and a first part can still come.
func PullAdded(ctx context.Context, opts PullOptions) (*Set, error) {
	if opts.Validate == nil {
		return nil, errors.New("content.PullAdded: PullOptions.Validate is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	opts.adds, opts.Validate = true, onlyAdds(opts.Validate)
	if strings.TrimSpace(opts.StateDir) != "" {
		opts.StateDir = filepath.Join(opts.StateDir, AddedDir)
		if opts.Checks != "" {
			opts.Checks += " " + OnlyAddDir
		}
		if keys, err := LoadTrustAdded(opts.TrustDir); err == nil {
			if old := inUse(opts.StateDir, keys); old != nil {
				opts.more = tooMany(old)
			}
		}
	}
	set, err := pull(ctx, opts)
	if set != nil {
		set.setAdded(nil, nil)
	}
	if err == nil {
		err = keepLastPull(opts.StateDir, lastPull{On: true, Status: model.BundleCurrent, Alone: true})
	}
	return set, err
}

// alone is a set for a scanner that has the added part and no other one: a first part without
// anything in it, with the added one beside it under its own rules.
func alone(part *Set, info *model.AddedInfo) *Set {
	s := &Set{Index: &model.Index{SchemaVersion: part.Index.SchemaVersion, ContentVersion: part.Index.ContentVersion, GeneratedAt: part.Index.GeneratedAt, ExpiresAt: part.Index.ExpiresAt},
		Raw: map[string][]byte{}, Source: part.Source, KeyID: part.KeyID, IndexSHA256: part.IndexSHA256, Verified: part.Verified, Stale: part.Stale, LastKnownGood: part.LastKnownGood}
	s.setAdded(part, info)
	return s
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
//
// A copy counts only while its key is trusted: whoever takes a key out after a theft starts the
// program again, and must not wait for a source that answers.
func loadAdded(stateDir string, now time.Time, engine string, c checks) (*Set, *model.AddedInfo) {
	state := filepath.Join(stateDir, AddedDir)
	last, on := readLastPull(state)
	if !on {
		return nil, nil
	}
	if trust := trustAdded(c.trustDir); trust.off {
		return nil, nil
	} else if trust.err != nil {
		return nil, lastPull{Status: model.BundleMissing, Reason: clip(trust.err.Error(), maxReasonLength)}.info()
	}
	if last.Status == model.BundleMissing {
		return nil, last.info()
	}
	if c.name != "" {
		c.name += " " + OnlyAddDir
	}
	if c.validate != nil { // at the first start of another version nothing is remembered
		c.validate = budget(PullOptions{Validate: c.validate}, func() {})
	}
	c.validate, c.adds, c.keep = onlyAdds(c.validate), true, last.Status != model.BundleCurrent
	set, err := loadActiveFor(state, now, engine, c)
	if err != nil {
		return nil, lastPull{Status: model.BundleMissing, Reason: clip(err.Error(), maxReasonLength)}.info()
	}
	if set.LastKnownGood && last.Status == model.BundleCurrent {
		last.Status, last.Reason = model.BundleLastGood, "the newest copy is damaged, so the one before it is used"
	}
	if why := trustAdded(c.trustDir).refuses(set); why != "" {
		return nil, lastPull{Status: model.BundleMissing, Reason: why}.info()
	}
	return set, last.info()
}

// addedTrust is what the trust directory says about the added part now. Without a directory it
// says nothing.
type addedTrust struct {
	keys  []model.PublicKey
	known bool
	off   bool // it has no key that may only add
	err   error
}

func trustAdded(dir string) addedTrust {
	if strings.TrimSpace(dir) == "" {
		return addedTrust{}
	}
	keys, err := LoadTrustAdded(dir)
	if errors.Is(err, ErrNoTrustedKeys) {
		return addedTrust{known: true, off: true}
	}
	return addedTrust{keys: keys, known: true, err: err}
}

// refuses says why an added part does not count any more, "" when it does.
func (t addedTrust) refuses(part *Set) string {
	switch {
	case !t.known || part == nil:
		return ""
	case t.err != nil:
		return clip(t.err.Error(), maxReasonLength)
	case !trusts(t.keys, part.KeyID):
		return fmt.Sprintf("the copy is signed with the key %s, which is not trusted any more", part.KeyID)
	}
	return ""
}

// WithoutUntrusted is the set without its added part when the key of that part is not in the trust
// directory any more, and nil when nothing changes. A program that runs asks for it where a pull
// has failed: a source that does not answer keeps no stolen key in use.
func (s *Set) WithoutUntrusted(trustDir string) *Set {
	if s.Added == nil {
		return nil
	}
	trust := trustAdded(trustDir)
	why := trust.refuses(s.Added)
	if !trust.off && why == "" {
		return nil
	}
	out := *s
	if out.setAdded(nil, nil); !trust.off {
		out.setAdded(nil, lastPull{Status: model.BundleMissing, Reason: why}.info())
	}
	return &out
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
