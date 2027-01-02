package model

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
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
	// Bundles lists the files with rows, titles and signals from public
	// feeds (SPEC section 7.1). Schema version 1.1. Links to threat reports
	// and data about attacks need version 1.3, and rows about systems and programs
	// that are no packages of a distribution version 1.4.
	Bundles []Bundle `json:"bundles,omitempty"`
	// Revoked lists ids of detections that must not be loaded. Rows in bundles
	// that name the same CVE still count: only our own check is taken back.
	Revoked []string `json:"revoked"`
	// Withdrawn lists ids under which nothing may be reported, neither by a
	// detection nor by rows, with the reason. Schema version 1.2.
	Withdrawn []Withdrawn `json:"withdrawn,omitempty"`
	// RevokedRows takes back single rows of bundles. Schema version 1.1.
	RevokedRows []RevokedRow `json:"revoked_rows,omitempty"`
	// Platforms says when releases stop getting security fixes (SPEC
	// section 7.2). Schema version 1.1.
	Platforms []PlatformSupport `json:"platforms,omitempty"`
	// Retired says which models of devices and which programs get no security fixes any
	// more (SPEC section 7.2). Schema version 1.4.
	Retired []Retired `json:"retired,omitempty"`
}

// Versions of the index format.
const (
	IndexSchema10 = "1.0"
	IndexSchema11 = "1.1" // adds bundles, revoked_rows and platforms
	IndexSchema12 = "1.2" // adds withdrawn
	IndexSchema13 = "1.3" // adds bundles of the kinds intel and attacks
	// IndexSchema14 adds rows whose release is all, about systems and programs, rows
	// about Windows, retired, and the attacked flaws of a platform without support.
	IndexSchema14 = "1.4"
	// IndexSchema15 adds the bundle of the kind kernel.
	IndexSchema15 = "1.5"
	// IndexSchema16 is the version that can list files that say what flaws take.
	IndexSchema16 = "1.6"
	// IndexMinEngine11 is the lowest min_engine an index of version 1.1 may
	// name: the first engine that reads bundles.
	IndexMinEngine11 = "0.2.0"
	// IndexMinEngine12 is the same for version 1.2: the first engine that knows
	// the difference between a check that is taken back and an id.
	IndexMinEngine12 = "0.3.0"
	// IndexMinEngine13 is the same for version 1.3: the first engine that reads
	// links to threat reports and data about attacks.
	IndexMinEngine13 = "0.5.0"
	// IndexMinEngine14 is the same for version 1.4: the first engine that reads rows
	// about something else than packages.
	IndexMinEngine14 = "0.5.0"
	// IndexMinEngine15 is the same for version 1.5: the first engine that knows in which part
	// of the kernel a flaw is.
	IndexMinEngine15 = "0.5.0"
	// IndexMinEngine16 is the same for version 1.6: the first engine that knows what a flaw
	// takes. Two states of the main branch called themselves 0.5.0, and the older one does not know
	// these files. So the pipeline asks for 0.6.0, and an index that the newer one has made stays good.
	// Where such a file has the form 1.1 (applies.FormatBuilds) it asks for 0.7.0.
	IndexMinEngine16 = "0.5.0"
)

// HasAtLeast reports whether the index is of a schema version or a later one.
func (x *Index) HasAtLeast(version string) bool {
	all := []string{IndexSchema10, IndexSchema11, IndexSchema12, IndexSchema13, IndexSchema14, IndexSchema15, IndexSchema16}
	return slices.Index(all, x.SchemaVersion) >= slices.Index(all, version)
}

// BundleKind says what a bundle file holds.
type BundleKind string

const (
	BundleRows    BundleKind = "rows"    // version rows of one release from one feed
	BundleMeta    BundleKind = "meta"    // title, severity and references of the CVEs of one year
	BundleSignals BundleKind = "signals" // the CISA KEV catalogue
	// BundleIntel is a file that a person has read: links to threat reports, or
	// our own claims about attacks. It is not packed (SPEC section 7.3).
	BundleIntel BundleKind = "intel"
	// BundleAttacks is what one public list says about attacks (SPEC section
	// 7.4). The feed says which list, and how its lines are read.
	BundleAttacks BundleKind = "attacks"
	// BundleKernel says in which part of the kernel each flaw is (SPEC section 7.5).
	BundleKernel BundleKind = "kernel"
	// BundleApplies says for the flaws of one release what each of them takes, so that a scan
	// can say whether it applies on a machine (SPEC section 7.6).
	BundleApplies BundleKind = "applies"
)

// Bundle describes one bundle file in the index.
type Bundle struct {
	Path    string     `json:"path"`
	Kind    BundleKind `json:"kind"`
	SHA256  string     `json:"sha256"`   // of the compressed bytes
	Size    int64      `json:"size"`     // compressed, at most MaxBundleBytes
	RawSize int64      `json:"raw_size"` // unpacked, at most MaxBundleRawBytes
	Records int        `json:"records"`  // lines after the header, kev entries or links
	Distro  string     `json:"distro,omitempty"`
	Release string     `json:"release,omitempty"`
	// Complete is set for rows only. True means that the feed was read in
	// full and names open flaws too: a CVE without a row is one the feed makes
	// no statement about.
	Complete *bool     `json:"complete,omitempty"`
	Year     string    `json:"year,omitempty"` // meta only
	Feed     string    `json:"feed"`
	FeedTime time.Time `json:"feed_time"`
	URL      string    `json:"url"` // "{id}" stands for the CVE id
	Licence  string    `json:"licence"`
	// Batch is nil when nobody approved the batch.
	Batch *BatchApproval `json:"batch,omitempty"`
}

// BatchApproval names who approved a batch of rows, on which change report.
type BatchApproval struct {
	ApprovedBy   string `json:"approved_by"`
	ReportSHA256 string `json:"report_sha256"`
}

// BundlePath returns the only path the index may list for a bundle.
func BundlePath(b Bundle) string {
	switch b.Kind {
	case BundleRows:
		return "rows/" + b.Distro + "-" + b.Release + ".jsonl.gz"
	case BundleMeta:
		return "meta/" + b.Year + ".jsonl.gz"
	case BundleSignals:
		return "signals.json.gz"
	case BundleIntel:
		return "intel/" + b.Feed + ".json"
	case BundleAttacks:
		return "attacks/" + b.Feed + ".jsonl.gz"
	case BundleKernel:
		return "kernel.jsonl.gz"
	case BundleApplies:
		return "applies/" + b.Distro + "-" + b.Release + ".jsonl.gz"
	}
	return ""
}

// BundleURL puts a CVE id into the url of a bundle.
func BundleURL(url, id string) string { return strings.Replace(url, "{id}", id, 1) }

// Withdrawn is an id that is taken back as a whole, and why. The reason is a
// word from the lists of content/taxonomy.yaml.
type Withdrawn struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// RevokedRow names the row of one CVE for one package of one release.
type RevokedRow struct {
	ID      string `json:"id"`
	Distro  string `json:"distro"`
	Release string `json:"release"`
	Package string `json:"package"`
	Module  string `json:"module,omitempty"`
}

// PlatformSupport says until when a release gets security fixes.
type PlatformSupport struct {
	Distro  string `json:"distro"`
	Release string `json:"release"`
	// EndOfSupport is the last day, as YYYY-MM-DD, on which fixes are
	// published for everybody without a contract.
	EndOfSupport string `json:"end_of_support"`
	URL          string `json:"url"`
	// Attacked are the flaws on CISA's list that name this release, without CVE-. The
	// finding gives their number: nobody has judged them. Schema version 1.4.
	Attacked []string `json:"attacked,omitempty"`
}

// Retired is a model of a device, or a program, whose maker publishes no security fixes
// any more. A finding about it names no flaw: nobody has judged one.
type Retired struct {
	// ID is a short name of the entry: "flash-player", "d-link-dir-823x".
	ID   string      `json:"id"`
	Kind RetiredKind `json:"kind"`
	Name string      `json:"name"` // as a person reads it: "D-Link DIR-823X"
	// Matches are the values that a fact has: DeviceFact.Model, or Part.Name. They are
	// compared in full and without regard to case. Another hardware revision is another
	// device, so each one stands here.
	Matches []string `json:"matches"`
	// EndOfSupport is the last day with security fixes, as YYYY-MM-DD. Empty when the
	// maker or CISA says that it is over and names no day.
	EndOfSupport string `json:"end_of_support,omitempty"`
	URL          string `json:"url"`
	// Attacked are the flaws on CISA's list that name it, without CVE-.
	Attacked []string `json:"attacked,omitempty"`
}

// RetiredKind says what an entry of the table of retired things is about.
type RetiredKind string

const (
	RetiredModel   RetiredKind = "model"
	RetiredProgram RetiredKind = "program"
)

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
