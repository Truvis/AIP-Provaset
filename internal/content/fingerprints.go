package content

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"provaset/internal/model"
	"provaset/internal/outside/recognise"
)

// Names of the recognition rules in a release and in the state directory.
const (
	FingerprintsFile          = "fingerprints.json"
	FingerprintsSignatureFile = "fingerprints.json.sig"
)

// ErrNoFingerprints: the release has no rules for recognising devices. Scans
// do not need them. A search then finds devices and cannot name them.
var ErrNoFingerprints = errors.New("the content has no rules for recognising devices")

// PullFingerprints fetches the recognition rules that belong to a set, checks
// them and keeps them in the state directory. The rules of trust are those of
// the catalogue: the signature is checked before anything looks inside, and the
// digest of the index has to be that of the set.
func PullFingerprints(ctx context.Context, opts PullOptions, set *Set) (*recognise.Set, error) {
	if set == nil || set.IndexSHA256 == "" {
		return nil, fmt.Errorf("%w: they belong to a signed index, and there is none", ErrNoFingerprints)
	}
	trusted, err := LoadTrust(opts.TrustDir)
	if err != nil {
		return nil, fmt.Errorf("fingerprints: %w", err)
	}
	src, err := openSource(opts.Source, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	defer src.close()
	fetch := func(name string, limit int64) ([]byte, error) {
		b, err := src.fetch(ctx, name, limit)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s was not found", ErrNoFingerprints, name)
		}
		if err != nil {
			return nil, fmt.Errorf("fingerprints: cannot fetch %s: %w", name, err)
		}
		return b, nil
	}
	raw, err := fetch(FingerprintsFile, recognise.MaxBytes)
	if err != nil {
		return nil, err
	}
	sig, err := fetch(FingerprintsSignatureFile, model.MaxSignatureBytes)
	if err != nil {
		return nil, err
	}
	out, err := checkFingerprints(raw, sig, trusted, set)
	if err != nil {
		return nil, err
	}
	sd, err := openStateDir(ctx, opts.StateDir)
	if err != nil {
		return nil, fmt.Errorf("fingerprints: %w", err)
	}
	defer sd.close()
	// Two files cannot be replaced at once. A pair that does not fit is refused
	// when it is read.
	if err := errors.Join(replaceFile(sd.path, FingerprintsFile, raw), replaceFile(sd.path, FingerprintsSignatureFile, sig)); err != nil {
		return nil, fmt.Errorf("fingerprints: %w", err)
	}
	return out, nil
}

// LoadFingerprints reads the rules that PullFingerprints has kept, with the same
// checks. The error matches ErrNoFingerprints when there are none for the set.
func LoadFingerprints(stateDir, trustDir string, set *Set) (*recognise.Set, error) {
	trusted, err := LoadTrust(trustDir)
	if err != nil {
		return nil, fmt.Errorf("fingerprints: %w", err)
	}
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoFingerprints, err)
	}
	defer root.Close()
	raw, err := readRootFile(root, FingerprintsFile, recognise.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoFingerprints, err)
	}
	sig, err := readRootFile(root, FingerprintsSignatureFile, model.MaxSignatureBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoFingerprints, err)
	}
	return checkFingerprints(raw, sig, trusted, set)
}

func checkFingerprints(raw, sig []byte, trusted []model.PublicKey, set *Set) (*recognise.Set, error) {
	if _, err := VerifyIndex(raw, sig, trusted); err != nil {
		return nil, fmt.Errorf("fingerprints: %w", err)
	}
	// One key signs several kinds of file. ParseSet accepts only this one.
	out, err := recognise.ParseSet(raw)
	if err != nil {
		return nil, fmt.Errorf("fingerprints: %s", clip(err.Error(), 300))
	}
	if set == nil || out.IndexSHA256 != set.IndexSHA256 {
		return nil, fmt.Errorf("%w: the ones at hand belong to another version of the content", ErrNoFingerprints)
	}
	return out, nil
}
