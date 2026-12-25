package content

// Deterministic test vectors for the index signature format, kept in
// testdata/vectors so that the Python release step can be checked against
// the Go implementation: same key, same index bytes, same signature.
//
// Regenerate with:
//
//	go test ./internal/content/ -run TestVectors -update
//
// The signing key is the one printed in RFC 8032 section 7.1 (TEST 1). It
// is public knowledge, not a secret, and LoadTrust refuses it. No private
// key file is stored: the manifest quotes the RFC's seed, the way a
// known-answer test does, and a signer builds its key from that.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

var updateVectors = flag.Bool("update", false, "rewrite internal/content/testdata/vectors")

const (
	vectorsDir   = "testdata/vectors"
	vectorKeyID  = "rfc8032-test-1"
	vectorPubRel = "keys/rfc8032-test-1.json"
)

// vectorManifest is testdata/vectors/vectors.json.
type vectorManifest struct {
	Description string             `json:"description"`
	Format      int                `json:"format"`
	Key         vectorKey          `json:"key"`
	KnownAnswer vectorKnownAnswer  `json:"known_answer"`
	Index       vectorFile         `json:"index"`
	Signature   vectorSignature    `json:"signature"`
	Detections  []vectorFile       `json:"detections"`
	Negative    []vectorNegative   `json:"negative"`
	Expect      map[string]string  `json:"expect_values"`
	Scanner     vectorScannerFacts `json:"scanner"`
}

type vectorKey struct {
	KeyID         string `json:"key_id"`
	Algorithm     string `json:"algorithm"`
	Note          string `json:"note"`
	SeedHex       string `json:"seed_hex"`
	PublicHex     string `json:"public_hex"`
	PublicKeyFile string `json:"public_key_file"`
	SigningKey    string `json:"signing_key_document"`
}

type vectorKnownAnswer struct {
	Source       string `json:"source"`
	MessageHex   string `json:"message_hex"`
	SignatureHex string `json:"signature_hex"`
}

type vectorFile struct {
	ID     string `json:"id,omitempty"`
	File   string `json:"file"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

type vectorSignature struct {
	File            string `json:"file"`
	KeyID           string `json:"key_id"`
	Algorithm       string `json:"algorithm"`
	SignatureBase64 string `json:"signature_base64"`
	SignatureHex    string `json:"signature_hex"`
}

type vectorNegative struct {
	Name      string `json:"name"`
	Index     string `json:"index"`
	Signature string `json:"signature"`
	Expect    string `json:"expect"`
	Why       string `json:"why"`
}

type vectorScannerFacts struct {
	ContentVersion   int64  `json:"content_version"`
	DetectionsLoaded int    `json:"detections_loaded"`
	MaxIndexBytes    int    `json:"max_index_bytes"`
	MaxSigBytes      int    `json:"max_signature_bytes"`
	MaxDetBytes      int    `json:"max_detection_bytes"`
	SignedBytes      string `json:"signed_bytes"`
}

// vectorExpect maps the manifest's expect values to the scanner's errors.
var vectorExpect = map[string]error{
	"ok":                nil,
	"bad_signature":     ErrBadSignature,
	"unknown_key":       ErrUnknownKey,
	"missing_signature": ErrMissingSignature,
	"invalid_index":     ErrInvalidIndex,
}

func vectorKeys(t testing.TB) (model.PublicKey, model.PrivateKey) {
	t.Helper()
	return model.NewKeyFiles(vectorKeyID, ed25519.NewKeyFromSeed(mustHex(t, rfc8032Test1Seed)))
}

// buildVectors returns every file of the vectors directory by relative
// path. The two detections are taken as given, so the same function serves
// to write the directory and to check it.
func buildVectors(t testing.TB, dets map[string][]byte) map[string][]byte {
	t.Helper()
	pub, priv := vectorKeys(t)
	files := map[string][]byte{
		vectorPubRel: encodeJSON(t, pub),
	}

	generated := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	idx := &model.Index{
		SchemaVersion:  model.SchemaVersion,
		ContentVersion: 42,
		GeneratedAt:    generated,
		ExpiresAt:      generated.Add(14 * 24 * time.Hour),
		MinEngine:      "0.1.0",
		Revoked:        []string{"CVE-2020-0000"},
	}
	ids := make([]string, 0, len(dets))
	for id := range dets {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	manifest := vectorManifest{
		Description: "Test vectors for the provaset content index signature (docs/SPEC.md section 7). " +
			"A signer is correct when signing the bytes of index.file with the key gives signature.signature_base64. " +
			"A verifier is correct when it accepts index.file with signature.file and gives the listed result for every negative case.",
		Format: 1,
		Key: vectorKey{
			KeyID:         vectorKeyID,
			Algorithm:     model.AlgorithmEd25519,
			Note:          "RFC 8032 section 7.1 TEST 1. The seed is printed in the RFC. It is not a secret and must never be trusted. The scanner refuses this key as a trust anchor.",
			SeedHex:       rfc8032Test1Seed,
			PublicHex:     rfc8032Test1PublicHex,
			PublicKeyFile: vectorPubRel,
			SigningKey:    "No private key file is stored. Build the signing key document in memory: key_id and algorithm as given here, and private_key set to the standard base64 of the 32 bytes of seed_hex.",
		},
		KnownAnswer: vectorKnownAnswer{
			Source:       "RFC 8032 section 7.1 TEST 1: signature of the empty message",
			MessageHex:   "",
			SignatureHex: rfc8032Test1Signature,
		},
		Expect: map[string]string{
			"ok":                "the signature verifies and the index is valid",
			"bad_signature":     "the signature file is malformed or does not verify over the exact index bytes",
			"unknown_key":       "the signature names a key id that is not trusted",
			"missing_signature": "the signature file is absent or empty",
			"invalid_index":     "the signature verifies and the index is rejected for its content",
		},
	}
	for _, id := range ids {
		rel := model.EntryPath(id)
		files[rel] = dets[id]
		idx.Entries = append(idx.Entries, model.IndexEntry{
			ID: id, Path: rel, SHA256: sha256Hex(dets[id]), Size: int64(len(dets[id])), Tier: model.TierT2,
		})
		manifest.Detections = append(manifest.Detections, vectorFile{ID: id, File: rel, Size: len(dets[id]), SHA256: sha256Hex(dets[id])})
	}
	indexBytes := encodeJSON(t, idx)
	sig, err := SignIndex(indexBytes, priv)
	if err != nil {
		t.Fatal(err)
	}
	sigRaw, err := sig.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	files[IndexFile] = indexBytes
	files[SignatureFile] = encodeJSON(t, sig)
	manifest.Index = vectorFile{File: IndexFile, Size: len(indexBytes), SHA256: sha256Hex(indexBytes)}
	manifest.Signature = vectorSignature{
		File: SignatureFile, KeyID: sig.KeyID, Algorithm: sig.Algorithm,
		SignatureBase64: sig.Signature, SignatureHex: hex.EncodeToString(sigRaw),
	}
	manifest.Scanner = vectorScannerFacts{
		ContentVersion:   idx.ContentVersion,
		DetectionsLoaded: len(ids),
		MaxIndexBytes:    model.MaxIndexBytes,
		MaxSigBytes:      model.MaxSignatureBytes,
		MaxDetBytes:      model.MaxDetectionBytes,
		SignedBytes:      "the exact bytes of index.json, with no canonicalisation: one changed byte, a trailing newline included, breaks the signature",
	}

	// Negative cases. The two extra keys are derived in memory from fixed
	// labels. Only their signatures are stored.
	_, untrusted := testKey("untrusted-1", "vectors: untrusted key")
	_, impostor := testKey(vectorKeyID, "vectors: impostor using the trusted key id")
	sign := func(raw []byte, key model.PrivateKey) []byte {
		s, err := SignIndex(raw, key)
		if err != nil {
			t.Fatal(err)
		}
		return encodeJSON(t, s)
	}
	add := func(name, index, signature, expect, why string) {
		manifest.Negative = append(manifest.Negative, vectorNegative{Name: name, Index: index, Signature: signature, Expect: expect, Why: why})
	}

	tampered := bytes.Replace(indexBytes, []byte(`"content_version": 42`), []byte(`"content_version": 43`), 1)
	files["negative/tampered-index.json"] = tampered
	add("tampered-index-byte", "negative/tampered-index.json", SignatureFile, "bad_signature",
		"index.json with one digit changed, checked against the genuine signature")

	newline := append(append([]byte{}, indexBytes...), '\n')
	files["negative/extra-newline-index.json"] = newline
	add("index-with-extra-newline", "negative/extra-newline-index.json", SignatureFile, "bad_signature",
		"index.json with one newline appended: the same JSON value, different bytes")

	files["negative/untrusted-key.sig"] = sign(indexBytes, untrusted)
	add("signature-by-untrusted-key", IndexFile, "negative/untrusted-key.sig", "unknown_key",
		"a valid signature by a key whose id is not in keys/")

	files["negative/impostor-key.sig"] = sign(indexBytes, impostor)
	add("signature-by-impostor-key", IndexFile, "negative/impostor-key.sig", "bad_signature",
		"a valid signature by another key that claims the trusted key id")

	files["negative/malformed.sig"] = []byte(`{"key_id": "` + vectorKeyID + `", "algorithm": "ed25519", "signature": ` + "\n")
	add("malformed-signature-json", IndexFile, "negative/malformed.sig", "bad_signature",
		"the signature file is cut off and is not JSON")

	files["negative/empty.sig"] = []byte{}
	add("empty-signature-file", IndexFile, "negative/empty.sig", "missing_signature",
		"the signature file is empty")

	traversal := *idx
	traversal.Entries = append([]model.IndexEntry{}, idx.Entries...)
	traversal.Entries[0].Path = "detections/../../outside.json"
	traversalBytes := encodeJSON(t, &traversal)
	files["negative/path-traversal-index.json"] = traversalBytes
	files["negative/path-traversal-index.json.sig"] = sign(traversalBytes, priv)
	add("entry-path-traversal", "negative/path-traversal-index.json", "negative/path-traversal-index.json.sig", "invalid_index",
		"correctly signed by the trusted key, with an entry path that leaves the content base")

	files["vectors.json"] = encodeJSON(t, manifest)
	return files
}

func TestVectors(t *testing.T) {
	if *updateVectors {
		dets := map[string][]byte{
			"PROVASET-TEST-0001": detectionBytes(t, "PROVASET-TEST-0001", nil),
			"PROVASET-TEST-0002": detectionBytes(t, "PROVASET-TEST-0002", nil),
		}
		for rel, data := range buildVectors(t, dets) {
			mustWrite(t, filepath.Join(vectorsDir, filepath.FromSlash(rel)), data)
		}
		t.Logf("rewrote %s", vectorsDir)
	}
	read := func(rel string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(vectorsDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("%v (run: go test ./internal/content/ -run TestVectors -update)", err)
		}
		return data
	}

	var manifest vectorManifest
	if err := model.DecodeStrict(read("vectors.json"), &manifest); err != nil {
		t.Fatalf("vectors.json: %v", err)
	}

	t.Run("the files on disk are exactly what the generator produces", func(t *testing.T) {
		dets := map[string][]byte{}
		for _, d := range manifest.Detections {
			dets[d.ID] = read(d.File)
		}
		want := buildVectors(t, dets)
		for rel, data := range want {
			if got := read(rel); !bytes.Equal(got, data) {
				t.Errorf("%s differs from the generated bytes; run with -update and review the diff", rel)
			}
		}
		// Nothing else lives in the directory except the README.
		err := filepath.WalkDir(vectorsDir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(vectorsDir, path)
			rel = filepath.ToSlash(rel)
			if _, ok := want[rel]; !ok && rel != "README.md" {
				t.Errorf("unexpected file in the vectors directory: %s", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	// signingKey builds the private key document the way the manifest
	// tells a signer to: from key_id, algorithm and seed_hex.
	signingKey := func() model.PrivateKey {
		t.Helper()
		return model.PrivateKey{
			KeyID:      manifest.Key.KeyID,
			Algorithm:  manifest.Key.Algorithm,
			PrivateKey: base64.StdEncoding.EncodeToString(mustHex(t, manifest.Key.SeedHex)),
		}
	}

	t.Run("key", func(t *testing.T) {
		pubRaw := read(manifest.Key.PublicKeyFile)
		if err := schema.Validate(schema.PublicKeyRef, pubRaw); err != nil {
			t.Errorf("public key file: %v", err)
		}
		prv := signingKey()
		if err := schema.Validate(schema.PrivateKeyRef, encodeJSON(t, prv)); err != nil {
			t.Errorf("the signing key document built from the manifest: %v", err)
		}
		var pub model.PublicKey
		if err := model.DecodeStrict(pubRaw, &pub); err != nil {
			t.Fatal(err)
		}
		pubKey, err := pub.Key()
		if err != nil {
			t.Fatal(err)
		}
		prvKey, err := prv.Key()
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(pubKey) != manifest.Key.PublicHex || hex.EncodeToString(prvKey.Seed()) != manifest.Key.SeedHex {
			t.Error("the key files do not hold the key the manifest names")
		}
		if !bytes.Equal(prvKey.Public().(ed25519.PublicKey), pubKey) {
			t.Error("the public key file is not the public half of the seed in the manifest")
		}
		// The only key material in the repository is the published one.
		if manifest.Key.SeedHex != rfc8032Test1Seed || manifest.Key.PublicHex != rfc8032Test1PublicHex {
			t.Error("the vector key is not the published RFC 8032 TEST 1 key")
		}
		if sig := ed25519.Sign(prvKey, mustHex(t, manifest.KnownAnswer.MessageHex)); hex.EncodeToString(sig) != manifest.KnownAnswer.SignatureHex {
			t.Error("the known-answer signature does not match")
		}
	})

	t.Run("signing the index bytes reproduces the stored signature", func(t *testing.T) {
		indexBytes := read(manifest.Index.File)
		if len(indexBytes) != manifest.Index.Size || sha256Hex(indexBytes) != manifest.Index.SHA256 {
			t.Error("index.json does not match the size and digest in the manifest")
		}
		sig, err := SignIndex(indexBytes, signingKey())
		if err != nil {
			t.Fatal(err)
		}
		if sig.Signature != manifest.Signature.SignatureBase64 || sig.KeyID != manifest.Signature.KeyID || sig.Algorithm != manifest.Signature.Algorithm {
			t.Errorf("SignIndex gives %+v, the manifest says %+v", sig, manifest.Signature)
		}
		raw, _ := base64.StdEncoding.DecodeString(manifest.Signature.SignatureBase64)
		if hex.EncodeToString(raw) != manifest.Signature.SignatureHex {
			t.Error("signature_hex and signature_base64 disagree")
		}
		var stored model.Signature
		if err := model.DecodeStrict(read(manifest.Signature.File), &stored); err != nil {
			t.Fatal(err)
		}
		if stored != sig {
			t.Errorf("index.json.sig holds %+v, SignIndex gives %+v", stored, sig)
		}
	})

	t.Run("verification results", func(t *testing.T) {
		var pub model.PublicKey
		if err := json.Unmarshal(read(manifest.Key.PublicKeyFile), &pub); err != nil {
			t.Fatal(err)
		}
		trusted := []model.PublicKey{pub}
		check := func(name, indexRel, sigRel, expect string) {
			t.Helper()
			want, known := vectorExpect[expect]
			if !known {
				t.Fatalf("%s: unknown expect value %q", name, expect)
			}
			indexBytes := read(indexRel)
			_, err := VerifyIndex(indexBytes, read(sigRel), trusted)
			if err == nil {
				_, err = parseIndex(indexBytes, model.EngineVersion)
			}
			switch {
			case want == nil && err != nil:
				t.Errorf("%s: %v, want success", name, err)
			case want != nil && !errors.Is(err, want):
				t.Errorf("%s: %v, want %v", name, err, want)
			}
		}
		check("positive", manifest.Index.File, manifest.Signature.File, "ok")
		if len(manifest.Negative) < 7 {
			t.Errorf("%d negative cases in the manifest", len(manifest.Negative))
		}
		for _, n := range manifest.Negative {
			check(n.Name, n.Index, n.Signature, n.Expect)
			if _, ok := manifest.Expect[n.Expect]; !ok {
				t.Errorf("%s: expect value %q is not explained in expect_values", n.Name, n.Expect)
			}
		}
	})

	t.Run("the directory loads as signed content", func(t *testing.T) {
		at := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
		set, err := loadDir(vectorsDir, "", false, at)
		if err != nil {
			t.Fatal(err)
		}
		if !set.Verified || set.KeyID != manifest.Key.KeyID || set.Stale ||
			set.Index.ContentVersion != manifest.Scanner.ContentVersion || len(set.Detections) != manifest.Scanner.DetectionsLoaded || len(set.Skipped) != 0 {
			t.Errorf("set: verified %v, key %q, version %d, %d detections, skipped %+v",
				set.Verified, set.KeyID, set.Index.ContentVersion, len(set.Detections), set.Skipped)
		}
		for _, d := range manifest.Detections {
			raw := read(d.File)
			if len(raw) != d.Size || sha256Hex(raw) != d.SHA256 || !bytes.Equal(set.Raw[d.ID], raw) {
				t.Errorf("%s does not match the manifest", d.File)
			}
		}
	})

	t.Run("the published key is never accepted as a trust anchor", func(t *testing.T) {
		keysDir := filepath.Join(vectorsDir, "keys")
		if _, err := LoadTrust(keysDir); !errors.Is(err, errInvalidTrust) {
			t.Errorf("LoadTrust on the vector keys: %v", err)
		}
		if _, err := LoadDirTrusted(vectorsDir, keysDir); !errors.Is(err, ErrVerification) {
			t.Errorf("LoadDirTrusted with the vector keys: %v", err)
		}
		state := t.TempDir()
		set, err := Pull(t.Context(), PullOptions{
			Source: vectorsDir, TrustDir: keysDir, StateDir: state, Validate: fakeValidate,
			Now: func() time.Time { return testNow },
		})
		if set != nil || !errors.Is(err, ErrVerification) {
			t.Errorf("Pull trusting the vector key: %v, %v", set, err)
		}
		if _, err := loadActive(state, testNow); !errors.Is(err, ErrNoContent) {
			t.Errorf("state after the refused pull: %v", err)
		}
	})
}
