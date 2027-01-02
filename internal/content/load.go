package content

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

// LoadDir loads a content directory without a state directory, for
// "provaset scan --content <dir>" and for development.
//
// When the directory holds index.json and index.json.sig, the signature is
// verified against the keys in <dir>/keys and the entries against their
// hashes. That proves the directory is consistent. It is not a trust
// decision: the keys come from the same place as the content. Use
// LoadDirTrusted to verify against the scanner's own trust directory.
//
// A signed index is always verified, also when allowUnsigned is true. A
// signature that does not verify is an error and never a reason to fall
// back to unsigned loading.
//
// When there is no signed index, LoadDir fails with ErrMissingSignature
// unless allowUnsigned is true. Then it loads every detections/*.json file
// and returns a set with Verified false, an empty KeyID and a nil Index, so
// a report made from it says the content was not verified. Unsigned loading
// is for development only. It checks size, schema and file name, has no
// revocation list and no expiry, and accepts tier draft. Bundles are not
// loaded: only an index says what they are.
//
// A bundle that cannot be used has no last good copy here, because there is
// no state directory. The set is loaded without it, and Set.Rows says so.
//
// LoadDir does not lint: call Set.Revalidate. There is no rollback check
// because there is no state. Set.Stale is decided against the current time.
func LoadDir(dir string, allowUnsigned bool) (*Set, error) {
	return loadDir(dir, "", allowUnsigned, time.Now())
}

// LoadDirTrusted loads a signed content directory and verifies its index
// against the public keys in trustDir, the same trust decision Pull makes.
// It never loads unsigned content. It has no rollback protection because it
// keeps no state: use Pull and LoadActive where that matters.
func LoadDirTrusted(dir, trustDir string) (*Set, error) {
	if strings.TrimSpace(trustDir) == "" {
		return nil, fmt.Errorf("%w: no trust directory was given", ErrNoTrustedKeys)
	}
	return loadDir(dir, trustDir, false, time.Now())
}

func loadDir(dir, trustDir string, allowUnsigned bool, now time.Time) (*Set, error) {
	set, err := loadDirPart(dir, trustDir, dir, allowUnsigned, false, now)
	if err != nil {
		return nil, err
	}
	set.setAdded(loadAddedDir(dir, trustDir, allowUnsigned, now))
	return set, nil
}

// loadDirPart loads one part of a content directory: the first one, or with adds the one
// that may only add. base is the directory whose keys count when trustDir is empty.
func loadDirPart(dir, trustDir, base string, allowUnsigned, adds bool, now time.Time) (*Set, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("content directory is empty")
	}
	src, err := newDirSource(dir)
	if err != nil {
		return nil, err
	}
	defer src.close()

	indexBytes, indexErr := readRootFile(src.root, IndexFile, model.MaxIndexBytes)
	sigBytes, sigErr := readRootFile(src.root, SignatureFile, model.MaxSignatureBytes)
	for _, e := range []struct {
		name string
		err  error
	}{{IndexFile, indexErr}, {SignatureFile, sigErr}} {
		switch {
		case e.err == nil, errors.Is(e.err, fs.ErrNotExist):
		case errors.Is(e.err, errTooBig):
			return nil, fmt.Errorf("content directory %s: %w: %v", src, ErrTooLarge, e.err)
		default:
			return nil, fmt.Errorf("content directory %s: cannot read %s: %w", src, e.name, e.err)
		}
	}
	if indexErr != nil || sigErr != nil {
		if allowUnsigned {
			set, err := loadUnsigned(src)
			if err == nil && adds {
				err = set.Revalidate(onlyAdds(nil))
			}
			return set, err
		}
		switch {
		case indexErr == nil:
			return nil, fmt.Errorf("content directory %s: %w: %s was not found", src, ErrMissingSignature, SignatureFile)
		case sigErr == nil:
			return nil, fmt.Errorf("content directory %s: %w: %s was not found", src, ErrInvalidIndex, IndexFile)
		default:
			return nil, fmt.Errorf("content directory %s: %w: there is no signed index", src, ErrMissingSignature)
		}
	}

	load, where := trustedKeys, trustDir
	if adds {
		load = addedKeys
	}
	if trustDir == "" {
		where = filepath.Join(base, keysDirName)
	}
	keys, err := load(where, trustDir != "")
	if err != nil {
		return nil, fmt.Errorf("content directory %s: %w", src, err)
	}
	keyID, err := VerifyIndex(indexBytes, sigBytes, keys)
	if err != nil {
		return nil, fmt.Errorf("content directory %s: %w", src, err)
	}
	idx, err := parseIndex(indexBytes, model.EngineVersion)
	if err != nil {
		return nil, fmt.Errorf("content directory %s: %w", src, err)
	}
	if err := checkEngine(idx, model.EngineVersion); err != nil {
		return nil, fmt.Errorf("content directory %s: %w", src, err)
	}
	var validate Validator
	if adds {
		if err := checkAdded(idx, now); err != nil {
			return nil, fmt.Errorf("content directory %s: %w", src, err)
		}
		validate = onlyAdds(nil)
	}
	ld := &entryLoader{
		idx: idx, validate: validate,
		read: func(e model.IndexEntry) ([]byte, error) {
			return readRootFile(src.root, e.Path, model.MaxDetectionBytes)
		},
	}
	out, err := ld.load(context.Background())
	if err != nil {
		return nil, fmt.Errorf("content directory %s: %w", src, err)
	}
	bl := &bundleLoader{
		idx:  idx,
		read: func(b model.Bundle) ([]byte, error) { return readRootFile(src.root, b.Path, model.MaxBundleBytes) },
	}
	bundles, err := bl.load(context.Background())
	if err != nil {
		return nil, fmt.Errorf("content directory %s: %w", src, err)
	}
	set := &Set{
		Index:      idx,
		Detections: out.dets,
		Raw:        out.raw,
		Skipped:    out.skipped,
		Rows:       bundles.data,
		Source:     src.String(),
		KeyID:      keyID, IndexSHA256: digestOf(indexBytes),
		Verified: true,
		Stale:    now.After(idx.ExpiresAt),
	}
	sortSet(set)
	set.dirTests(src, keys, model.EngineVersion, adds)
	return set, nil
}

// loadUnsigned loads detections/*.json with no index. The result is marked
// unsigned: Verified false, no key, no index.
func loadUnsigned(src *dirSource) (*Set, error) {
	dir, err := src.root.Open(detectionsDirName)
	if err != nil {
		return nil, fmt.Errorf("content directory %s: cannot read %s: %w", src, detectionsDirName, err)
	}
	entries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return nil, fmt.Errorf("content directory %s: cannot read %s: %w", src, detectionsDirName, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	set := &Set{Raw: map[string][]byte{}, Skipped: []model.SkippedDetection{}, Source: src.String()}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		rel := detectionsDirName + "/" + name
		id := strings.TrimSuffix(name, ".json")
		skip := func(reason string) {
			set.Skipped = append(set.Skipped, model.SkippedDetection{
				ID: clip(id, 100), Path: clip(rel, 200), Reason: clip(reason, maxReasonLength),
			})
		}
		raw, err := readRootFile(src.root, rel, model.MaxDetectionBytes)
		if err != nil {
			skip(readFailure(err))
			continue
		}
		if err := schema.Validate(schema.DetectionID, raw); err != nil {
			skip("schema: " + err.Error())
			continue
		}
		det, err := model.ParseDetection(raw)
		if err != nil {
			skip("parse: " + err.Error())
			continue
		}
		if det.FileName() != name {
			skip(fmt.Sprintf("id mismatch: the file holds %q, the file name must be %q", det.ID, det.FileName()))
			continue
		}
		set.Detections = append(set.Detections, det)
		set.Raw[det.ID] = raw
	}
	sortSet(set)
	set.unsignedTests(src)
	return set, nil
}
