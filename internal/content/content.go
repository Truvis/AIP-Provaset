// Package content fetches detection content, verifies it and keeps the
// scanner's content state (docs/SPEC.md section 7).
//
// Trust rules, in this order. Each has a negative test.
//
//  1. Fetch index.json and index.json.sig. Verify the signature against a
//     trusted key before parsing the index. Unknown key or bad signature:
//     reject.
//  2. Parse and schema-validate the index. Reject a content_version lower
//     than the last accepted one (rollback) and a min_engine newer than the
//     engine.
//  3. If expires_at is in the past, keep using the last content that
//     verified, mark it stale and force strict mode. MaxContentAge can make
//     staleness fatal.
//  4. For each entry fetch the file, check size and sha256 before parsing,
//     then schema-validate it and run the injected Validator. A failing
//     detection is skipped and reported. It never aborts the pull.
//  5. Run every detection's embedded tests in the new set. Activate the new
//     set atomically only if the index verified. Keep the previous set as
//     last known good and fall back to it only when activation fails.
//  6. Expose content version, age, and the detections loaded and skipped, so
//     every report can record them.
//
// How rule 3 is read here. Expiry never makes verified content unusable on
// its own. The active set stays in use after it expires and LoadActive marks
// it stale. An index that is already past expires_at when it is pulled is
// still the newest content the scanner can prove authentic, so it is
// activated like any other and marked stale. With MaxContentAge set, stale
// content whose generated_at is older than that fails with ErrExpired.
//
// How rule 4 is read here. A detection that cannot be fetched, has the wrong
// size or digest, or fails a check is skipped and listed. One thing is not a
// failing detection: an https source that stops answering. When several
// files in a row fail with a network error, HTTP 429 or a 5xx status, the
// pull ends with an error and the state is left as it was, because
// activating whatever happened to arrive before an outage would replace a
// complete set with a partial one.
//
// Bundles (SPEC section 7.1) go through the same rules with one addition. A
// bundle that cannot be used does not leave a hole where a good copy was: the
// last good copy of that path stays in use and is marked with the reason. Like
// a detection it never stops the pull. Reading and checking the lines is done
// by package rows.
//
// Sources are a directory path, a file:// URL or an https:// base URL (for
// example a GitHub raw URL ending in /content). Plain http is refused. An
// optional bearer token is read from the PROVASET_CONTENT_TOKEN environment
// variable and sent only to the source host. A redirect to another host is
// refused. Size caps: model.MaxIndexBytes, model.MaxSignatureBytes,
// model.MaxDetectionBytes and model.MaxBundleBytes.
//
// State directory layout (written only by Pull):
//
//	state.json                    active set, last known good, rollback floor
//	sets/v<version>-<n>/          one immutable directory per stored set
//	    index.json                the exact signed bytes
//	    index.json.sig            the signature that verified
//	    detections/<id>.json      the usable detections, exact bytes
//	    rows/, meta/, signals.json.gz
//	                              the bundles in use, exact bytes
//	.lock                         advisory lock held for the length of a pull
//
// A new set is written to a fresh directory, read back and checked, and only
// then made active by replacing state.json with a rename. A failure before
// that rename leaves the previous set active. The state directory is inside
// the scanner's trust boundary: LoadActive checks stored files against the
// stored index and does not consult the trust directory again.
//
// The directory added holds the same once more, for the part of the content that may
// only add, with last-pull.json for what its last pull came to (added.go).
//
// content imports model, schema and rows and nothing else from provaset. The
// detection validator and the test runner are injected so that it does not
// import eval.
package content

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"provaset/internal/model"
	"provaset/internal/realtest"
	"provaset/internal/rows"
)

// TokenEnv names the environment variable that holds an optional bearer
// token for https sources. The token is never accepted on the command line
// and never written to the state directory, a report or a log.
const TokenEnv = "PROVASET_CONTENT_TOKEN"

// File names inside a content base.
const (
	IndexFile     = "index.json"
	SignatureFile = "index.json.sig"
)

// Directory names inside a content base.
const (
	keysDirName       = "keys"
	detectionsDirName = "detections"
)

// Validator checks one detection given as raw bytes and returns the parsed
// detection (nil when it cannot be parsed) and every issue found. A
// detection is loaded only when model.HasErrors(issues) is false. eval.Lint
// has this type. A caller that loads probes wraps it to add probe.Lint.
type Validator func(raw []byte) (*model.Detection, []model.Issue)

// SelfTester runs a detection's embedded tests. eval.RunTests has this type.
type SelfTester func(det *model.Detection) []model.TestResult

// ErrVerification matches every error below with errors.Is. The CLI maps it
// to exit code model.ExitContent.
var ErrVerification = errors.New("content verification failed")

// verificationError is a sentinel that also matches ErrVerification.
type verificationError string

func (e verificationError) Error() string { return string(e) }

// Is makes errors.Is(err, ErrVerification) true for every sentinel of this
// type, and keeps errors.Is(err, ErrBadSignature) and the like working.
func (e verificationError) Is(target error) bool { return target == ErrVerification }

// Verification failures. Pull, LoadActive, LoadDir and VerifyIndex wrap
// these with detail. All of them satisfy errors.Is(err, ErrVerification).
var (
	// ErrMissingSignature: index.json.sig is absent or empty.
	ErrMissingSignature error = verificationError("index signature is missing")
	// ErrUnknownKey: the signature names a key that is not in the trust set.
	ErrUnknownKey error = verificationError("index is signed with a key that is not trusted")
	// ErrBadSignature: the signature file is malformed or does not verify
	// over the exact index bytes.
	ErrBadSignature error = verificationError("index signature does not verify")
	// ErrInvalidIndex: the index is not valid JSON or violates its schema.
	ErrInvalidIndex error = verificationError("index is not valid")
	// ErrRollback: content_version is lower than the last accepted version.
	ErrRollback error = verificationError("content version is lower than the last accepted version")
	// ErrEngineTooOld: min_engine is newer than this engine.
	ErrEngineTooOld error = verificationError("content needs a newer engine")
	// ErrExpired: the content is past expires_at and MaxContentAge makes
	// that fatal.
	ErrExpired error = verificationError("content is expired")
	// ErrTooLarge: the index or its signature is larger than its size cap.
	ErrTooLarge error = verificationError("content file exceeds its size cap")
	// ErrNoTrustedKeys: the trust directory holds no usable public key.
	ErrNoTrustedKeys error = verificationError("no trusted keys")
)

// Verification failures without an exported name. They match
// ErrVerification and nothing else.
var (
	// errInvalidTrust: a file in the trust directory is not a usable public
	// key, so the directory cannot be used to decide trust.
	errInvalidTrust error = verificationError("trust directory is not usable")
	// errIntegrity: what the state directory holds does not match what was
	// recorded when it was verified.
	errIntegrity error = verificationError("stored content does not match its record")
)

// ErrNoContent is returned by LoadActive and Status when the state directory
// holds no active content set. It is not a verification failure.
var ErrNoContent = errors.New("no active content set")

// ErrActivation is wrapped by Pull when a verified set could not be made
// active, for example because the state directory could not be written or
// the staged files did not read back intact. The previous set stays active.
// It is not a verification failure: the index did verify.
var ErrActivation = errors.New("content activation failed")

// PullOptions configures Pull.
type PullOptions struct {
	// Source is a directory path, a file:// URL or an https:// base URL.
	Source string
	// TrustDir holds the trusted public key files (model.PublicKey JSON).
	TrustDir string
	// StateDir is where the active set, last known good and the last
	// accepted content version are kept.
	StateDir string
	// EngineVersion is compared with the index's min_engine. Empty means
	// model.EngineVersion.
	EngineVersion string
	// Validate checks every detection. Required.
	Validate Validator
	// ValidateWithin is Validate with an end, for the part that may only add. Nil means that
	// Validate is used, and then one file can hold up that part.
	ValidateWithin func(ctx context.Context, raw []byte) (*model.Detection, []model.Issue)
	// SelfTest runs embedded tests for rule 5. Nil means Validate already
	// ran them, which is true for eval.Lint.
	SelfTest SelfTester
	// Checks names what Validate and SelfTest do, and the program that does it.
	// The state directory then remembers which files passed, and a file that
	// did is not checked again by the same program. Empty means that every file
	// is checked every time. scan.Checks has the name for the scanner.
	Checks string
	// AddedSource is where the part that may only add is, in the same forms as Source.
	// Empty means the directory "added" of Source. It is asked only when TrustDir has a
	// key for it (added.go).
	AddedSource string
	// MaxContentAge makes stale content fatal when the index's generated_at
	// is older than this. Zero means stale content is used and flagged.
	// Content that is not past expires_at is never refused for its age.
	MaxContentAge time.Duration
	// First, when set, gets the first part as soon as it is active, while the part that may
	// only add is still to be looked at. Its AddedInfo says that, and is nil when that part is
	// off. WithAdded gives it the one that is in use.
	First func(*Set)
	// Now is the clock. Nil means time.Now. Tests inject a fixed time.
	Now func() time.Time
	// Keep says which older versions stay in the state directory when a new one becomes
	// active, for LoadVersion. Nil keeps none. The active set and the last good one
	// always stay, and MaxOlder and MaxOlderBytes bound the others.
	Keep func(version int64) bool
	// HTTPClient is used for https sources. Nil means a client with
	// timeouts. Whatever client is given, Pull replaces its redirect policy
	// with one that refuses a redirect to another host.
	HTTPClient *http.Client

	// adds is set for the pull of the part that may only add. more refuses an index that has
	// grown too fast (added.go).
	adds bool
	more func(*model.Index) error
	// hooks is fault injection for this package's own tests.
	hooks *pullHooks
}

// pullHooks lets a test damage a staged set at a precise moment. Production
// code never sets it.
type pullHooks struct {
	// afterStage runs after the new set directory is written and synced and
	// before it is read back.
	afterStage func(setDir string)
}

// Set is a loaded content set.
type Set struct {
	// Index is the verified index. Nil for an unsigned directory loaded with
	// LoadDir and allowUnsigned.
	Index *model.Index
	// Detections holds the usable detections, sorted by ID. Revoked ids are
	// never present.
	Detections []*model.Detection
	// Raw holds the exact file bytes of each usable detection by ID.
	Raw map[string][]byte
	// Skipped lists detections that were not loaded, with the reason.
	Skipped []model.SkippedDetection
	// Rows is the feed data of the bundles (SPEC section 7.1), with what
	// could not be used of it. Nil when the index lists none. The methods
	// of a nil Data say that there is no row data.
	Rows *rows.Data
	// Tests are the real tests that belong to the set, sorted by id, and TestsInfo says
	// what became of the file that holds them (docs/REAL_TESTS.md section 9). AllTests has
	// those of both parts of the content.
	Tests     []realtest.Loaded
	TestsInfo model.TestsInfo
	// testsTakenBack are names of tests that the part that only adds must not bring.
	testsTakenBack []string
	// testsKnown: the file of this part that says so was read. testsUnsure: it is there or was
	// there, and could not be used.
	testsKnown, testsUnsure bool
	// Source is where the set came from. It never contains the token.
	Source string
	// IndexSHA256 is the digest of the bytes of the index. The catalogue of a
	// release names it. Empty when unsigned.
	IndexSHA256 string
	// KeyID is the key that signed the index. Empty when unsigned.
	KeyID string
	// Verified is true when the index signature verified against a trusted
	// key. It is always false for an unsigned directory.
	Verified bool
	// Stale is true when the index is past expires_at. The scan must then
	// run in strict mode and say so in the report.
	Stale bool
	// LastKnownGood is true when this set is the fallback and not the
	// newest set that was offered.
	LastKnownGood bool
	// Added is the part that a program has made and that may only add, a set with the
	// same rules. Its detections must not be mixed with the others: package scan decides
	// what they may say. Nil when there is none. AddedInfo says what became of it, and is
	// nil when this scanner trusts no key for it.
	Added     *Set
	AddedInfo *model.AddedInfo

	// settled are the ids that this set has an answer for, or has taken back (added.go).
	settled map[string]bool
}

// Empty reports whether the set has nothing to check a target with: no
// detection in either part and no version rows.
func (s *Set) Empty() bool {
	return len(s.Detections) == 0 && !s.Rows.HasRows() && (s.Added == nil || len(s.Added.Detections) == 0)
}

// Info renders the set as the content block of a report. now is the report
// time, used for the content age.
func (s *Set) Info(now time.Time) model.ContentInfo {
	info := model.ContentInfo{
		Verified:          s.Verified,
		Stale:             s.Stale,
		Source:            s.Source,
		KeyID:             s.KeyID,
		DetectionsLoaded:  len(s.Detections),
		DetectionsSkipped: append([]model.SkippedDetection{}, s.Skipped...),
		Bundles:           s.Rows.Bundles(),
		Added:             s.addedInfo(),
	}
	if _, i := s.AllTests(); i.Loaded+i.Added+len(i.Skipped)+len(i.Problems) > 0 {
		info.Tests = &i
	}
	if s.Index != nil {
		info.ContentVersion = s.Index.ContentVersion
		info.GeneratedAt = s.Index.GeneratedAt
		info.ExpiresAt = s.Index.ExpiresAt
		if !s.Index.GeneratedAt.IsZero() {
			age := int64(now.Sub(s.Index.GeneratedAt) / time.Second)
			if age < 0 {
				age = 0
			}
			info.AgeSeconds = &age
		}
	}
	return info
}

// Revalidate runs v over the raw bytes of every detection in the set. A
// detection with an error-level issue moves from Detections to Skipped. It
// is for sets loaded with LoadDir or LoadActive, which do not lint.
func (s *Set) Revalidate(v Validator) error {
	if s == nil {
		return errors.New("content.Set.Revalidate: nil set")
	}
	if v == nil {
		return errors.New("content.Set.Revalidate: nil validator")
	}
	kept := make([]*model.Detection, 0, len(s.Detections))
	for _, det := range s.Detections {
		if det == nil {
			continue
		}
		raw, ok := s.Raw[det.ID]
		if !ok {
			return fmt.Errorf("content.Set.Revalidate: no raw bytes for detection %s", det.ID)
		}
		checked, reason := lintDetection(raw, det, v, nil)
		if reason != "" {
			s.Skipped = append(s.Skipped, model.SkippedDetection{
				ID: det.ID, Path: model.EntryPath(det.ID), Reason: reason,
			})
			delete(s.Raw, det.ID)
			continue
		}
		kept = append(kept, checked)
	}
	s.Detections = kept
	sortSet(s)
	if s.Added != nil {
		if err := s.Added.Revalidate(onlyAdds(v)); err != nil {
			return err
		}
		s.setAdded(s.Added, s.AddedInfo)
	}
	return nil
}

// CheckAge applies the rule of PullOptions.MaxContentAge to a loaded set, so
// that a scan from LoadActive or LoadDir can enforce it too. It returns an
// error that wraps ErrExpired when the set is past expires_at at now and its
// index was generated more than maxAge before now. A maxAge of zero or less
// means stale content is never fatal. A set without an index has no expiry
// and always passes: it is already marked as not verified.
func (s *Set) CheckAge(now time.Time, maxAge time.Duration) error {
	if s == nil || s.Index == nil {
		return nil
	}
	return checkAge(s.Index, now, maxAge)
}

// checkAge is rule 3's fatal path: stale and older than maxAge.
func checkAge(idx *model.Index, now time.Time, maxAge time.Duration) error {
	if maxAge <= 0 || !now.After(idx.ExpiresAt) {
		return nil
	}
	if age := now.Sub(idx.GeneratedAt); age > maxAge {
		return fmt.Errorf("%w: content version %d expired at %s and was generated %s ago, the limit is %s",
			ErrExpired, idx.ContentVersion, idx.ExpiresAt.UTC().Format(time.RFC3339), age.Round(time.Second), maxAge)
	}
	return nil
}

// sortSet puts detections and skips in ID order and makes Skipped non-nil.
func sortSet(s *Set) {
	sort.SliceStable(s.Detections, func(i, j int) bool { return s.Detections[i].ID < s.Detections[j].ID })
	if s.Skipped == nil {
		s.Skipped = []model.SkippedDetection{}
	}
	sort.SliceStable(s.Skipped, func(i, j int) bool {
		if s.Skipped[i].ID != s.Skipped[j].ID {
			return s.Skipped[i].ID < s.Skipped[j].ID
		}
		return s.Skipped[i].Path < s.Skipped[j].Path
	})
}

// SetStatus summarises one stored content set.
type SetStatus struct {
	ContentVersion int64                    `json:"content_version"`
	GeneratedAt    time.Time                `json:"generated_at"`
	ExpiresAt      time.Time                `json:"expires_at"`
	ActivatedAt    time.Time                `json:"activated_at"`
	Source         string                   `json:"source"`
	KeyID          string                   `json:"key_id"`
	Detections     int                      `json:"detections"`
	Skipped        []model.SkippedDetection `json:"skipped"`
	// Bundles describes the stored bundles. Records counts the lines the
	// index gives, also those a scan has to skip.
	Bundles []model.BundleInfo `json:"bundles,omitempty"`
	Stale   bool               `json:"stale"`
}

// State is what "provaset content status" prints.
type State struct {
	// Active is the set scans use. Nil when nothing has been pulled.
	Active *SetStatus `json:"active,omitempty"`
	// LastKnownGood is the previous set, kept for fallback.
	LastKnownGood *SetStatus `json:"last_known_good,omitempty"`
	// LastAcceptedVersion is the rollback floor.
	LastAcceptedVersion int64 `json:"last_accepted_version"`
	// Added is the part that may only add, with the outcome of its last pull. Nil when it
	// is off.
	Added *AddedState `json:"added,omitempty"`
}

// AddedState is what the state directory holds of the part that may only add.
type AddedState struct {
	Status model.BundleStatus `json:"status"`
	Reason string             `json:"reason,omitempty"`
	*State
}
