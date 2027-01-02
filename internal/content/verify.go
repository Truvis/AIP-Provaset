package content

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

// keyIDPattern is the key_id rule of schema/index.schema.json.
var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// rfc8032Test1Public is the public key of RFC 8032 section 7.1 TEST 1. Its
// private half is printed in the RFC and stored in testdata/vectors, so it
// can never be a trust anchor. LoadTrust refuses it.
var rfc8032Test1Public = []byte{
	0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
	0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
}

// GenerateKeyPair creates a new Ed25519 key pair and returns it as the two
// key file values of SPEC section 7. It is for development, the lab and
// tests. A key made here must never sign released content: release keys are
// created and held outside the scanner. The caller decides where the files
// go. A private key belongs under .dev-keys/ and never in the repository.
func GenerateKeyPair(keyID string) (model.PublicKey, model.PrivateKey, error) {
	if !keyIDPattern.MatchString(keyID) {
		return model.PublicKey{}, model.PrivateKey{}, fmt.Errorf("key id %q must match %s", keyID, keyIDPattern)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return model.PublicKey{}, model.PrivateKey{}, fmt.Errorf("generate key: %w", err)
	}
	pub, privFile := model.NewKeyFiles(keyID, priv)
	return pub, privFile, nil
}

// SignIndex signs the exact bytes of an index with an Ed25519 private key
// and returns the value to store as index.json.sig. The scanner never signs.
// This exists for tests, the lab and development tooling. The release
// pipeline has its own implementation of the same format.
//
// Ed25519 signatures are deterministic: the same key and bytes always give
// the same signature, in Go and in any other RFC 8032 implementation.
func SignIndex(indexBytes []byte, key model.PrivateKey) (model.Signature, error) {
	if len(indexBytes) == 0 {
		return model.Signature{}, errors.New("content.SignIndex: the index is empty")
	}
	if len(indexBytes) > model.MaxIndexBytes {
		return model.Signature{}, fmt.Errorf("content.SignIndex: %w: the index is %d bytes, the cap is %d",
			ErrTooLarge, len(indexBytes), model.MaxIndexBytes)
	}
	if !keyIDPattern.MatchString(key.KeyID) {
		return model.Signature{}, fmt.Errorf("content.SignIndex: key id %q must match %s", key.KeyID, keyIDPattern)
	}
	priv, err := key.Key()
	if err != nil {
		return model.Signature{}, fmt.Errorf("content.SignIndex: %w", err)
	}
	return model.NewSignature(key.KeyID, ed25519.Sign(priv, indexBytes)), nil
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
	if len(bytes.TrimSpace(sigBytes)) == 0 {
		return "", fmt.Errorf("%w: %s is absent or empty", ErrMissingSignature, SignatureFile)
	}
	if len(sigBytes) > model.MaxSignatureBytes {
		return "", fmt.Errorf("%w: %s is %d bytes, the cap is %d", ErrTooLarge, SignatureFile, len(sigBytes), model.MaxSignatureBytes)
	}
	if len(indexBytes) > model.MaxIndexBytes {
		return "", fmt.Errorf("%w: %s is %d bytes, the cap is %d", ErrTooLarge, IndexFile, len(indexBytes), model.MaxIndexBytes)
	}
	if err := schema.Validate(schema.SignatureRef, sigBytes); err != nil {
		return "", fmt.Errorf("%w: %s is malformed: %s", ErrBadSignature, SignatureFile, clip(err.Error(), 300))
	}
	var sig model.Signature
	if err := model.DecodeStrict(sigBytes, &sig); err != nil {
		return "", fmt.Errorf("%w: %s is malformed: %s", ErrBadSignature, SignatureFile, clip(err.Error(), 300))
	}
	raw, err := sig.Bytes()
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrBadSignature, clip(err.Error(), 300))
	}
	if len(trusted) == 0 {
		return "", fmt.Errorf("%w: nothing to verify key %q against", ErrNoTrustedKeys, sig.KeyID)
	}
	matched := false
	for _, k := range trusted {
		if k.KeyID != sig.KeyID {
			continue
		}
		pub, err := k.Key()
		if err != nil {
			return "", fmt.Errorf("%w: %s", errInvalidTrust, clip(err.Error(), 300))
		}
		matched = true
		if ed25519.Verify(pub, indexBytes, raw) {
			return k.KeyID, nil
		}
	}
	if !matched {
		return "", fmt.Errorf("%w: key id %q", ErrUnknownKey, sig.KeyID)
	}
	return "", fmt.Errorf("%w: key id %q", ErrBadSignature, sig.KeyID)
}

// LoadTrust reads every *.json public key file in dir. A file that is not a
// valid model.PublicKey is an error, not a skip. It returns ErrNoTrustedKeys
// when the directory holds none.
//
// Sub-directories and files whose name starts with a dot are ignored. A
// private key file in the trust directory is an error: a scanner host holds
// public keys only. The published RFC 8032 test key that signs
// testdata/vectors is refused, because its private half is public.
//
// A key that may only add is refused here, under its own name and under any other. Those
// keys are read by LoadTrustAdded.
func LoadTrust(dir string) ([]model.PublicKey, error) { return trustedKeys(dir, true) }

func trustedKeys(dir string, refuseTestKey bool) ([]model.PublicKey, error) {
	keys, err := loadKeys(dir, refuseTestKey)
	if err != nil {
		return nil, err
	}
	if err := keysApart(dir, keys); err != nil {
		return nil, err
	}
	return keys, nil
}

// loadKeys reads the public key files in dir. refuseTestKey is true when the
// result is used as a trust anchor.
func loadKeys(dir string, refuseTestKey bool) ([]model.PublicKey, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: no trust directory was given", ErrNoTrustedKeys)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: trust directory %s does not exist", ErrNoTrustedKeys, dir)
		}
		return nil, fmt.Errorf("%w: %v", errInvalidTrust, err)
	}
	var keys []model.PublicKey
	byID := map[string]model.PublicKey{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		fi, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errInvalidTrust, err)
		}
		if fi.IsDir() {
			continue
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s is not a regular file", errInvalidTrust, path)
		}
		if fi.Size() > model.MaxSignatureBytes {
			return nil, fmt.Errorf("%w: %s is %d bytes, a key file is at most %d", errInvalidTrust, path, fi.Size(), model.MaxSignatureBytes)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errInvalidTrust, err)
		}
		key, err := parsePublicKey(data)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", errInvalidTrust, path, err)
		}
		if refuseTestKey {
			if pub, _ := key.Key(); bytes.Equal(pub, rfc8032Test1Public) {
				return nil, fmt.Errorf("%w: %s holds the published RFC 8032 test key, whose private half is public; it cannot be trusted", errInvalidTrust, path)
			}
		}
		if prev, ok := byID[key.KeyID]; ok {
			if prev.PublicKey != key.PublicKey {
				return nil, fmt.Errorf("%w: %s: key id %q is already used by a different key", errInvalidTrust, path, key.KeyID)
			}
			continue
		}
		byID[key.KeyID] = key
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: %s holds no public key file", ErrNoTrustedKeys, dir)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].KeyID < keys[j].KeyID })
	return keys, nil
}

// parsePublicKey decodes and checks one public key file. The error never
// quotes the file, so a private key put there by mistake is not echoed.
func parsePublicKey(data []byte) (model.PublicKey, error) {
	if err := schema.Validate(schema.PublicKeyRef, data); err != nil {
		if schema.Validate(schema.PrivateKeyRef, data) == nil {
			return model.PublicKey{}, errors.New("this is a private key file; a trust directory holds public keys only")
		}
		var se *schema.Error
		if errors.As(err, &se) {
			paths := make([]string, 0, len(se.Violations))
			for _, v := range se.Violations {
				p := v.Path
				if p == "" {
					p = "/"
				}
				paths = append(paths, p)
			}
			return model.PublicKey{}, fmt.Errorf("not a public key file (schema violations at %s)", clip(strings.Join(paths, ", "), 200))
		}
		return model.PublicKey{}, errors.New("not a public key file (not valid JSON)")
	}
	var key model.PublicKey
	if err := model.DecodeStrict(data, &key); err != nil {
		return model.PublicKey{}, errors.New("not a public key file")
	}
	if _, err := key.Key(); err != nil {
		return model.PublicKey{}, err
	}
	return key, nil
}

// parseIndex schema-validates and decodes index bytes whose signature (or
// stored digest) has already been checked, then applies the rules the schema
// cannot express. A failure is ErrInvalidIndex, or ErrEngineTooOld when the
// index asks for a newer engine: that is looked at first, because a newer
// index may have fields this engine does not know, and "the index is not
// valid" would send its reader the wrong way.
func parseIndex(indexBytes []byte, engine string) (*model.Index, error) {
	var peek struct {
		MinEngine string `json:"min_engine"`
	}
	if json.Unmarshal(indexBytes, &peek) == nil {
		if cmp, err := model.CompareEngineVersions(peek.MinEngine, engine); err == nil && cmp > 0 {
			return nil, fmt.Errorf("%w: the index needs engine %s, this is %s", ErrEngineTooOld, peek.MinEngine, engine)
		}
	}
	if err := schema.Validate(schema.IndexID, indexBytes); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidIndex, clip(err.Error(), 500))
	}
	var idx model.Index
	if err := model.DecodeStrict(indexBytes, &idx); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidIndex, clip(err.Error(), 300))
	}
	if err := checkIndex(&idx); err != nil {
		return nil, err
	}
	idx.Normalize()
	return &idx, nil
}

// checkIndex holds the index rules that do not depend on the schema: entry
// paths stay inside the content base and name their own id, ids are unique,
// sizes are within the cap, and the index does not expire before it was
// generated. It repeats the path and size rules of the schema on purpose, so
// that a loosened schema cannot open a path traversal.
func checkIndex(idx *model.Index) error {
	if idx.ContentVersion < 1 {
		return fmt.Errorf("%w: content_version %d is not positive", ErrInvalidIndex, idx.ContentVersion)
	}
	if idx.GeneratedAt.IsZero() || idx.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: generated_at and expires_at are required", ErrInvalidIndex)
	}
	if !idx.ExpiresAt.After(idx.GeneratedAt) {
		return fmt.Errorf("%w: expires_at is not after generated_at", ErrInvalidIndex)
	}
	if _, err := model.CompareEngineVersions(idx.MinEngine, idx.MinEngine); err != nil {
		return fmt.Errorf("%w: min_engine: %s", ErrInvalidIndex, clip(err.Error(), 200))
	}
	seen := make(map[string]bool, len(idx.Entries))
	for i, e := range idx.Entries {
		if !safeRelPath(e.Path) {
			return fmt.Errorf("%w: entry %d: path %q leaves the content base", ErrInvalidIndex, i, clip(e.Path, 120))
		}
		if e.Path != model.EntryPath(e.ID) {
			return fmt.Errorf("%w: entry %d: path %q is not %q", ErrInvalidIndex, i, clip(e.Path, 120), clip(model.EntryPath(e.ID), 120))
		}
		if seen[e.ID] {
			return fmt.Errorf("%w: entry %d: id %q is listed twice", ErrInvalidIndex, i, clip(e.ID, 80))
		}
		seen[e.ID] = true
		if e.Size < 1 || e.Size > model.MaxDetectionBytes {
			return fmt.Errorf("%w: entry %d: size %d is outside 1..%d", ErrInvalidIndex, i, e.Size, model.MaxDetectionBytes)
		}
		if !e.Tier.Released() {
			return fmt.Errorf("%w: entry %d: tier %q is not a released tier", ErrInvalidIndex, i, clip(string(e.Tier), 20))
		}
	}
	return checkBundles(idx)
}

// checkBundles holds the rules for what the schema versions after 1.0 added: the version
// and min_engine fit, every path follows from the entry and stands once, the
// sizes are within their caps, also together, and the table of platforms does
// not contradict itself.
func checkBundles(idx *model.Index) error {
	if len(idx.Withdrawn) > 0 {
		if !idx.HasAtLeast(model.IndexSchema12) {
			return fmt.Errorf("%w: withdrawn needs schema_version %s", ErrInvalidIndex, model.IndexSchema12)
		}
		gone := map[string]bool{}
		for i, w := range idx.Withdrawn {
			if gone[w.ID] {
				return fmt.Errorf("%w: withdrawn %d: %s is listed twice", ErrInvalidIndex, i, clip(w.ID, 80))
			}
			gone[w.ID] = true
		}
	}
	if idx.SchemaVersion == model.IndexSchema10 {
		if len(idx.Bundles)+len(idx.RevokedRows)+len(idx.Platforms) > 0 {
			return fmt.Errorf("%w: bundles, revoked_rows and platforms need schema_version %s", ErrInvalidIndex, model.IndexSchema11)
		}
		return nil
	}
	least := model.IndexMinEngine11
	switch idx.SchemaVersion {
	case model.IndexSchema12:
		least = model.IndexMinEngine12
	case model.IndexSchema13:
		least = model.IndexMinEngine13
	case model.IndexSchema14:
		least = model.IndexMinEngine14
	case model.IndexSchema15:
		least = model.IndexMinEngine15
	case model.IndexSchema16:
		least = model.IndexMinEngine16
	}
	if cmp, err := model.CompareEngineVersions(idx.MinEngine, least); err != nil || cmp < 0 {
		return fmt.Errorf("%w: min_engine %s: an index of version %s needs %s or later", ErrInvalidIndex, clip(idx.MinEngine, 40), clip(idx.SchemaVersion, 10), least)
	}
	paths := map[string]bool{}
	var total int64
	for i, b := range idx.Bundles {
		if !safeRelPath(b.Path) {
			return fmt.Errorf("%w: bundle %d: path %q leaves the content base", ErrInvalidIndex, i, clip(b.Path, 120))
		}
		if want := model.BundlePath(b); b.Path != want {
			return fmt.Errorf("%w: bundle %d: path %q is not %q", ErrInvalidIndex, i, clip(b.Path, 120), clip(want, 120))
		}
		if paths[b.Path] {
			return fmt.Errorf("%w: bundle %d: path %q is listed twice", ErrInvalidIndex, i, clip(b.Path, 120))
		}
		paths[b.Path] = true
		if b.Size < 1 || b.Size > model.MaxBundleBytes || b.RawSize < 1 || b.RawSize > model.MaxBundleRawBytes {
			return fmt.Errorf("%w: bundle %d: size %d or raw_size %d is outside its cap", ErrInvalidIndex, i, b.Size, b.RawSize)
		}
		if (b.Kind == model.BundleIntel || b.Kind == model.BundleAttacks) && !idx.HasAtLeast(model.IndexSchema13) {
			return fmt.Errorf("%w: bundle %d: links to threat reports and data about attacks need schema_version %s", ErrInvalidIndex, i, model.IndexSchema13)
		}
		if b.Kind == model.BundleKernel && !idx.HasAtLeast(model.IndexSchema15) {
			return fmt.Errorf("%w: bundle %d: the parts of the kernel need schema_version %s", ErrInvalidIndex, i, model.IndexSchema15)
		}
		if b.Kind == model.BundleApplies && !idx.HasAtLeast(model.IndexSchema16) {
			return fmt.Errorf("%w: bundle %d: what the flaws of a release take needs schema_version %s", ErrInvalidIndex, i, model.IndexSchema16)
		}
		if b.Kind == model.BundleIntel {
			if b.Size != b.RawSize || b.Size > model.MaxIntelBytes {
				return fmt.Errorf("%w: bundle %d: size %d and raw_size %d of a file that is not packed have to be equal and within its cap", ErrInvalidIndex, i, b.Size, b.RawSize)
			}
		}
		total += b.RawSize
		if b.FeedTime.IsZero() {
			return fmt.Errorf("%w: bundle %d has no feed_time", ErrInvalidIndex, i)
		}
	}
	if total > model.MaxBundlesRawBytes {
		return fmt.Errorf("%w: the bundles unpack to %d bytes together, the cap is %d", ErrInvalidIndex, total, model.MaxBundlesRawBytes)
	}
	platforms := map[[2]string]bool{}
	for i, p := range idx.Platforms {
		key := [2]string{p.Distro, p.Release}
		if platforms[key] {
			return fmt.Errorf("%w: platform %d: %s %s is listed twice", ErrInvalidIndex, i, p.Distro, p.Release)
		}
		platforms[key] = true
		if _, err := time.Parse(time.DateOnly, p.EndOfSupport); err != nil {
			return fmt.Errorf("%w: platform %d: end_of_support %q is not a day", ErrInvalidIndex, i, clip(p.EndOfSupport, 40))
		}
		if p.Attacked != nil && !idx.HasAtLeast(model.IndexSchema14) {
			return fmt.Errorf("%w: platform %d: attacked needs schema_version %s", ErrInvalidIndex, i, model.IndexSchema14)
		}
	}
	return checkRetired(idx)
}

// checkRetired holds the rules for the table of models and programs without support. Two
// entries for one model would contradict each other.
func checkRetired(idx *model.Index) error {
	if len(idx.Retired) > 0 && !idx.HasAtLeast(model.IndexSchema14) {
		return fmt.Errorf("%w: retired needs schema_version %s", ErrInvalidIndex, model.IndexSchema14)
	}
	seen := map[string]bool{}
	for i, r := range idx.Retired {
		if seen[r.ID] {
			return fmt.Errorf("%w: retired %d: %s is listed twice", ErrInvalidIndex, i, clip(r.ID, 80))
		}
		seen[r.ID] = true
		for _, m := range r.Matches {
			key := string(r.Kind) + "\x00" + strings.ToLower(m)
			if seen[key] {
				return fmt.Errorf("%w: retired %d: %s is matched twice", ErrInvalidIndex, i, clip(m, 80))
			}
			seen[key] = true
		}
		if _, err := time.Parse(time.DateOnly, r.EndOfSupport); err != nil && r.EndOfSupport != "" {
			return fmt.Errorf("%w: retired %d: end_of_support %q is not a day", ErrInvalidIndex, i, clip(r.EndOfSupport, 40))
		}
	}
	return nil
}

// safeRelPath reports whether p is a relative, slash-separated path that
// stays inside the directory it is joined to: not absolute, no "..", no
// empty or "." segment, no backslash, colon or control character.
func safeRelPath(p string) bool {
	if p == "" || len(p) > 255 || strings.HasPrefix(p, "/") {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f || c == '\\' || c == ':' {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return filepath.IsLocal(filepath.FromSlash(p))
}

// clip shortens s to at most max bytes and replaces control characters, so
// text taken from an untrusted file cannot flood or garble an error, a
// report or the state file.
func clip(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= max {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f || r == '\uFFFD' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
