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
//  3. If expires_at is in the past, keep using last known good, mark the
//     content stale and force strict mode. MaxContentAge can make staleness
//     fatal.
//  4. For each entry fetch the file, check size and sha256 before parsing,
//     then validate it with the injected Validator. A failing detection is
//     skipped and reported. It never aborts the pull.
//  5. Run every detection's embedded tests in the new set. Activate the new
//     set atomically only if the index verified. Keep the previous set as
//     last known good and fall back to it only when activation fails.
//  6. Expose content version, age, and the detections loaded and skipped, so
//     every report can record them.
//
// Sources are a directory path, a file:// URL or an https:// base URL (for
// example a GitHub raw URL ending in /content). An optional bearer token is
// read from the VSCAN_CONTENT_TOKEN environment variable and sent only to
// the source host. Size caps: model.MaxIndexBytes and
// model.MaxDetectionBytes.
//
// content imports model and schema and nothing else from vscan. The
// detection validator and the test runner are injected so that it does not
// import eval.
package content

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"vscan/internal/model"
)

// TokenEnv names the environment variable that holds an optional bearer
// token for https sources. The token is never accepted on the command line
// and never written to the state directory, a report or a log.
const TokenEnv = "VSCAN_CONTENT_TOKEN"

// File names inside a content base.
const (
	IndexFile     = "index.json"
	SignatureFile = "index.json.sig"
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

// ErrNoContent is returned by LoadActive and Status when the state directory
// holds no active content set. It is not a verification failure.
var ErrNoContent = errors.New("no active content set")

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
	// SelfTest runs embedded tests for rule 5. Nil means Validate already
	// ran them, which is true for eval.Lint.
	SelfTest SelfTester
	// MaxContentAge makes stale content fatal when the index's generated_at
	// is older than this. Zero means stale content is used and flagged.
	MaxContentAge time.Duration
	// Now is the clock. Nil means time.Now. Tests inject a fixed time.
	Now func() time.Time
	// HTTPClient is used for https sources. Nil means a client with
	// timeouts that does not follow redirects to another host.
	HTTPClient *http.Client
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
	// Source is where the set came from. It never contains the token.
	Source string
	// KeyID is the key that signed the index. Empty when unsigned.
	KeyID string
	// Verified is true when the index signature verified against a trusted
	// key.
	Verified bool
	// Stale is true when the index is past expires_at. The scan must then
	// run in strict mode and say so in the report.
	Stale bool
	// LastKnownGood is true when this set is the fallback and not the
	// newest set that was offered.
	LastKnownGood bool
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
	return fmt.Errorf("content.Set.Revalidate: %w", model.ErrNotImplemented)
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
	Stale          bool                     `json:"stale"`
}

// State is what "vscan content status" prints.
type State struct {
	// Active is the set scans use. Nil when nothing has been pulled.
	Active *SetStatus `json:"active,omitempty"`
	// LastKnownGood is the previous set, kept for fallback.
	LastKnownGood *SetStatus `json:"last_known_good,omitempty"`
	// LastAcceptedVersion is the rollback floor.
	LastAcceptedVersion int64 `json:"last_accepted_version"`
}

// Pull fetches, verifies and activates content following the six rules in
// the package comment, and returns the set that is active afterwards.
//
// When the new set cannot be verified the error satisfies
// errors.Is(err, ErrVerification), nothing in the state directory changes
// and the previously active set stays active.
func Pull(ctx context.Context, opts PullOptions) (*Set, error) {
	return nil, fmt.Errorf("content.Pull: %w", model.ErrNotImplemented)
}

// LoadActive loads the active set from a state directory. It re-checks every
// file against the stored index hashes and decodes strictly. It does not
// lint: call Set.Revalidate for that. It returns ErrNoContent when nothing
// has been pulled.
func LoadActive(stateDir string) (*Set, error) {
	return nil, fmt.Errorf("content.LoadActive: %w", model.ErrNotImplemented)
}

// LoadDir loads a content directory without a state directory, for
// "vscan scan --content <dir>" and for development.
//
// When the directory holds index.json and index.json.sig, the signature is
// verified against the keys in <dir>/keys and the entries against their
// hashes. That proves the directory is consistent. It is not a trust
// decision: the keys come from the same place as the content.
//
// When there is no signed index, LoadDir fails with ErrMissingSignature
// unless allowUnsigned is true. Then it loads every detections/*.json file
// and returns a set with Verified false and a nil Index.
func LoadDir(dir string, allowUnsigned bool) (*Set, error) {
	return nil, fmt.Errorf("content.LoadDir: %w", model.ErrNotImplemented)
}

// Status reports what the state directory holds. It returns ErrNoContent
// when nothing has been pulled.
func Status(stateDir string) (*State, error) {
	return nil, fmt.Errorf("content.Status: %w", model.ErrNotImplemented)
}

// LoadTrust reads every *.json public key file in dir. A file that is not a
// valid model.PublicKey is an error, not a skip. It returns ErrNoTrustedKeys
// when the directory holds none.
func LoadTrust(dir string) ([]model.PublicKey, error) {
	return nil, fmt.Errorf("content.LoadTrust: %w", model.ErrNotImplemented)
}

// SignIndex signs the exact bytes of an index with an Ed25519 private key
// and returns the value to store as index.json.sig. The scanner never signs.
// This exists for tests, the lab and development tooling. The release
// pipeline has its own implementation of the same format.
func SignIndex(indexBytes []byte, key model.PrivateKey) (model.Signature, error) {
	return model.Signature{}, fmt.Errorf("content.SignIndex: %w", model.ErrNotImplemented)
}

// VerifyIndex checks the detached signature sigBytes (the content of
// index.json.sig) over the exact bytes of the index against the trusted
// keys, and returns the id of the key that verified. It parses the
// signature file only. The index bytes are not parsed here, so it is safe to
// call before anything looks inside the index.
//
// Errors: ErrMissingSignature, ErrBadSignature, ErrUnknownKey,
// ErrNoTrustedKeys, ErrTooLarge.
func VerifyIndex(indexBytes, sigBytes []byte, trusted []model.PublicKey) (keyID string, err error) {
	return "", fmt.Errorf("content.VerifyIndex: %w", model.ErrNotImplemented)
}
