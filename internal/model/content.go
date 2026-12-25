package model

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Index is content/index.json (SPEC section 7), validated by
// schema/index.schema.json. The detached signature covers the exact bytes of
// the file, so an Index value is never re-encoded for verification.
type Index struct {
	SchemaVersion string `json:"schema_version"`
	// ContentVersion only ever grows. A lower value than the last accepted
	// one is a rollback and is rejected.
	ContentVersion int64     `json:"content_version"`
	GeneratedAt    time.Time `json:"generated_at"`
	// ExpiresAt is when the content becomes stale. Stale content stays in
	// use, is flagged in every report and forces strict mode.
	ExpiresAt time.Time `json:"expires_at"`
	// MinEngine is the lowest engine version that may load this content.
	MinEngine string       `json:"min_engine"`
	Entries   []IndexEntry `json:"entries"`
	// Revoked lists detection ids that must not be loaded.
	Revoked []string `json:"revoked"`
}

// IndexEntry describes one detection file.
type IndexEntry struct {
	ID     string `json:"id"`
	Path   string `json:"path"`   // "detections/<ID>.json", relative to the content base
	SHA256 string `json:"sha256"` // lower-case hex of the file bytes
	Size   int64  `json:"size"`   // bytes, at most MaxDetectionBytes
	Tier   Tier   `json:"tier"`   // never TierDraft
}

// Normalize replaces nil slices with empty ones so the index encodes with []
// rather than null.
func (x *Index) Normalize() {
	if x.Entries == nil {
		x.Entries = []IndexEntry{}
	}
	if x.Revoked == nil {
		x.Revoked = []string{}
	}
}

// EntryPath returns the index path for a detection id: "detections/<id>.json".
func EntryPath(id string) string { return "detections/" + id + ".json" }

// Signature is content/index.json.sig.
type Signature struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"` // AlgorithmEd25519
	Signature string `json:"signature"` // standard base64 of the 64 signature bytes
}

// PublicKey is a trusted key file: content/keys/<key_id>.json in the
// repository, or a file in the scanner's trust directory.
type PublicKey struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`  // AlgorithmEd25519
	PublicKey string `json:"public_key"` // standard base64 of the 32 raw bytes
}

// PrivateKey is a signing key file. It is never stored in the repository:
// development keys live under .dev-keys/, release keys come from a file or
// the PROVAFORGE_SIGNING_KEY environment variable, which holds this same JSON.
type PrivateKey struct {
	KeyID      string `json:"key_id"`
	Algorithm  string `json:"algorithm"`   // AlgorithmEd25519
	PrivateKey string `json:"private_key"` // standard base64 of the 32 byte seed
}

// Bytes decodes and checks the signature: Ed25519 and exactly 64 bytes.
func (s Signature) Bytes() ([]byte, error) {
	if s.Algorithm != AlgorithmEd25519 {
		return nil, fmt.Errorf("signature algorithm %q is not %q", s.Algorithm, AlgorithmEd25519)
	}
	b, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return nil, fmt.Errorf("signature is not standard base64: %w", err)
	}
	if len(b) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature is %d bytes, want %d", len(b), ed25519.SignatureSize)
	}
	return b, nil
}

// Key decodes and checks the public key: Ed25519 and exactly 32 bytes.
func (k PublicKey) Key() (ed25519.PublicKey, error) {
	if k.KeyID == "" {
		return nil, errors.New("public key has no key_id")
	}
	if k.Algorithm != AlgorithmEd25519 {
		return nil, fmt.Errorf("key %q: algorithm %q is not %q", k.KeyID, k.Algorithm, AlgorithmEd25519)
	}
	b, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("key %q: public_key is not standard base64: %w", k.KeyID, err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("key %q: public key is %d bytes, want %d", k.KeyID, len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// Key decodes and checks the private key seed and expands it. The error text
// never includes key material.
func (k PrivateKey) Key() (ed25519.PrivateKey, error) {
	if k.KeyID == "" {
		return nil, errors.New("private key has no key_id")
	}
	if k.Algorithm != AlgorithmEd25519 {
		return nil, fmt.Errorf("key %q: algorithm %q is not %q", k.KeyID, k.Algorithm, AlgorithmEd25519)
	}
	b, err := base64.StdEncoding.DecodeString(k.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("key %q: private_key is not standard base64", k.KeyID)
	}
	if len(b) != ed25519.SeedSize {
		return nil, fmt.Errorf("key %q: private key seed is %d bytes, want %d", k.KeyID, len(b), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// NewKeyFiles renders an Ed25519 key pair as the two key file values.
func NewKeyFiles(keyID string, priv ed25519.PrivateKey) (PublicKey, PrivateKey) {
	pub := priv.Public().(ed25519.PublicKey)
	return PublicKey{
		KeyID:     keyID,
		Algorithm: AlgorithmEd25519,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
	}, PrivateKey{
		KeyID:      keyID,
		Algorithm:  AlgorithmEd25519,
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Seed()),
	}
}

// NewSignature renders raw signature bytes as an index.json.sig value.
func NewSignature(keyID string, sig []byte) Signature {
	return Signature{
		KeyID:     keyID,
		Algorithm: AlgorithmEd25519,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
}

// CompareEngineVersions compares two "major.minor.patch" engine versions and
// returns -1, 0 or 1. It is used for the min_engine check.
func CompareEngineVersions(a, b string) (int, error) {
	pa, err := parseEngineVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseEngineVersion(b)
	if err != nil {
		return 0, err
	}
	for i := range pa {
		switch {
		case pa[i] < pb[i]:
			return -1, nil
		case pa[i] > pb[i]:
			return 1, nil
		}
	}
	return 0, nil
}

func parseEngineVersion(s string) ([3]int, error) {
	var out [3]int
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, fmt.Errorf("engine version %q is not major.minor.patch", s)
	}
	for i, p := range parts {
		if p == "" || len(p) > 6 || (len(p) > 1 && p[0] == '0') {
			return out, fmt.Errorf("engine version %q is not major.minor.patch", s)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, fmt.Errorf("engine version %q is not major.minor.patch", s)
		}
		out[i] = n
	}
	return out, nil
}
