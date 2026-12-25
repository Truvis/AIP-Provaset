package content

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/schema"
)

// RFC 8032 section 7.1, TEST 1. A published known-answer test: the seed, the
// public key and the signature of the empty message.
const (
	rfc8032Test1Seed      = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	rfc8032Test1PublicHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	rfc8032Test1Signature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRFC8032KnownAnswer(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(mustHex(t, rfc8032Test1Seed))
	pub := priv.Public().(ed25519.PublicKey)
	if !bytes.Equal(pub, mustHex(t, rfc8032Test1PublicHex)) {
		t.Fatalf("public key %x", pub)
	}
	if !bytes.Equal(pub, rfc8032Test1Public) {
		t.Fatal("the refused test key in verify.go is not the RFC 8032 TEST 1 key")
	}
	if sig := ed25519.Sign(priv, nil); !bytes.Equal(sig, mustHex(t, rfc8032Test1Signature)) {
		t.Fatalf("signature of the empty message: %x", sig)
	}
	// The key file form signs to the same bytes, which is what the Python
	// release step must reproduce.
	pubFile, privFile := model.NewKeyFiles("rfc8032-test-1", priv)
	msg := []byte("{}\n")
	sig, err := SignIndex(msg, privFile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sig.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, ed25519.Sign(priv, msg)) || !ed25519.Verify(pub, msg, raw) {
		t.Error("SignIndex does not produce the plain Ed25519 signature of the bytes")
	}
	if id, err := VerifyIndex(msg, encodeJSON(t, sig), []model.PublicKey{pubFile}); err != nil || id != "rfc8032-test-1" {
		t.Errorf("VerifyIndex: %q, %v", id, err)
	}
}

func TestSignAndVerifyIndex(t *testing.T) {
	pub, priv := testKey("release-2026", "sign and verify")
	otherPub, otherPriv := testKey("other", "another key")
	index := []byte(`{"schema_version": "1.0", "content_version": 1}` + "\n")

	sig, err := SignIndex(index, priv)
	if err != nil {
		t.Fatal(err)
	}
	if sig.KeyID != "release-2026" || sig.Algorithm != model.AlgorithmEd25519 {
		t.Errorf("signature header: %+v", sig)
	}
	sigBytes := encodeJSON(t, sig)
	if err := schema.Validate(schema.SignatureRef, sigBytes); err != nil {
		t.Errorf("SignIndex output does not match the signature schema: %v", err)
	}
	// Signing is deterministic.
	again, _ := SignIndex(index, priv)
	if again != sig {
		t.Error("two signatures of the same bytes with the same key differ")
	}

	if id, err := VerifyIndex(index, sigBytes, []model.PublicKey{otherPub, pub}); err != nil || id != "release-2026" {
		t.Errorf("verify with the key among others: %q, %v", id, err)
	}
	// Any formatting of the signature file is fine: it is parsed as JSON.
	compact := []byte(`{"signature":"` + sig.Signature + `","algorithm":"ed25519","key_id":"release-2026"}`)
	if _, err := VerifyIndex(index, compact, []model.PublicKey{pub}); err != nil {
		t.Errorf("compact signature file: %v", err)
	}

	otherSig, _ := SignIndex(index, otherPriv)
	renamed := otherPub
	renamed.KeyID = "release-2026"
	cases := []struct {
		name    string
		index   []byte
		sig     []byte
		trusted []model.PublicKey
		want    error
	}{
		{"index changed", append(append([]byte{}, index...), ' '), sigBytes, []model.PublicKey{pub}, ErrBadSignature},
		{"index empty", nil, sigBytes, []model.PublicKey{pub}, ErrBadSignature},
		{"signature absent", index, nil, []model.PublicKey{pub}, ErrMissingSignature},
		{"signature blank", index, []byte("\n"), []model.PublicKey{pub}, ErrMissingSignature},
		{"signature malformed", index, []byte(`{"key_id":`), []model.PublicKey{pub}, ErrBadSignature},
		{"signature oversized", index, append(append([]byte{}, sigBytes...), bytes.Repeat([]byte{' '}, model.MaxSignatureBytes)...), []model.PublicKey{pub}, ErrTooLarge},
		{"signed by a key that is not trusted", index, encodeJSON(t, otherSig), []model.PublicKey{pub}, ErrUnknownKey},
		{"trusted key with the same id is a different key", index, sigBytes, []model.PublicKey{renamed}, ErrBadSignature},
		{"no trusted keys", index, sigBytes, nil, ErrNoTrustedKeys},
		{"trusted key is not usable", index, sigBytes, []model.PublicKey{{KeyID: "release-2026", Algorithm: "ed25519", PublicKey: "AAAA"}}, errInvalidTrust},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, err := VerifyIndex(tc.index, tc.sig, tc.trusted)
			if id != "" || !errors.Is(err, tc.want) || !errors.Is(err, ErrVerification) {
				t.Errorf("VerifyIndex = %q, %v; want %v", id, err, tc.want)
			}
		})
	}

	t.Run("SignIndex refuses bad input", func(t *testing.T) {
		if _, err := SignIndex(nil, priv); err == nil {
			t.Error("signed an empty index")
		}
		bad := priv
		bad.KeyID = "../x"
		if _, err := SignIndex(index, bad); err == nil {
			t.Error("signed with a key id that is not a valid key id")
		}
		bad = priv
		bad.PrivateKey = "c2hvcnQ="
		_, err := SignIndex(index, bad)
		if err == nil {
			t.Fatal("signed with a short seed")
		}
		if strings.Contains(err.Error(), bad.PrivateKey) {
			t.Error("the error quotes key material")
		}
	})
}

func TestGenerateKeyPair(t *testing.T) {
	pub, priv, err := GenerateKeyPair("dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.PublicKeyRef, encodeJSON(t, pub)); err != nil {
		t.Errorf("public key file: %v", err)
	}
	if err := schema.Validate(schema.PrivateKeyRef, encodeJSON(t, priv)); err != nil {
		t.Errorf("private key file: %v", err)
	}
	if pub.KeyID != "dev-1" || priv.KeyID != "dev-1" {
		t.Errorf("key ids %q and %q", pub.KeyID, priv.KeyID)
	}
	index := []byte("{}")
	sig, err := SignIndex(index, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyIndex(index, encodeJSON(t, sig), []model.PublicKey{pub}); err != nil {
		t.Errorf("a generated pair does not verify its own signature: %v", err)
	}
	pub2, priv2, _ := GenerateKeyPair("dev-1")
	if pub2.PublicKey == pub.PublicKey || priv2.PrivateKey == priv.PrivateKey {
		t.Error("two generated key pairs are equal")
	}
	for _, bad := range []string{"", "-dev", "dev 1", "../dev", strings.Repeat("k", 65)} {
		if _, _, err := GenerateKeyPair(bad); err == nil {
			t.Errorf("GenerateKeyPair(%q) succeeded", bad)
		}
	}
}

func TestLoadTrust(t *testing.T) {
	pubA, privA := testKey("key-a", "trust a")
	pubB, _ := testKey("key-b", "trust b")

	t.Run("reads every public key file, sorted by key id", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "zz.json"), pubA)
		writeJSON(t, filepath.Join(dir, "aa.json"), pubB)
		// Ignored: not .json, hidden, a sub-directory.
		mustWrite(t, filepath.Join(dir, "README.txt"), []byte("keys live here\n"))
		mustWrite(t, filepath.Join(dir, ".hidden.json"), []byte("{"))
		mustWrite(t, filepath.Join(dir, "old.json", "x.json"), []byte("{"))
		keys, err := LoadTrust(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 2 || keys[0] != pubA || keys[1] != pubB {
			t.Errorf("keys: %+v", keys)
		}
	})
	t.Run("the same key in two files is one key", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "a.json"), pubA)
		writeJSON(t, filepath.Join(dir, "copy.json"), pubA)
		if keys, err := LoadTrust(dir); err != nil || len(keys) != 1 {
			t.Errorf("keys %v, error %v", keys, err)
		}
	})

	refused := func(t *testing.T, dir string, want error) error {
		t.Helper()
		keys, err := LoadTrust(dir)
		if err == nil || keys != nil {
			t.Fatalf("LoadTrust = %v, %v; want %v", keys, err, want)
		}
		if !errors.Is(err, want) || !errors.Is(err, ErrVerification) {
			t.Errorf("error %v, want %v", err, want)
		}
		return err
	}
	t.Run("missing directory", func(t *testing.T) {
		refused(t, filepath.Join(t.TempDir(), "nope"), ErrNoTrustedKeys)
	})
	t.Run("no directory given", func(t *testing.T) {
		refused(t, "", ErrNoTrustedKeys)
	})
	t.Run("empty directory", func(t *testing.T) {
		refused(t, t.TempDir(), ErrNoTrustedKeys)
	})
	t.Run("a broken key file is an error, not a skip", func(t *testing.T) {
		for name, raw := range map[string]string{
			"not JSON":        `{"key_id": "key-b"`,
			"wrong algorithm": `{"key_id": "key-b", "algorithm": "rsa", "public_key": "` + pubB.PublicKey + `"}`,
			"short key":       `{"key_id": "key-b", "algorithm": "ed25519", "public_key": "AAAA"}`,
			"extra field":     `{"key_id": "key-b", "algorithm": "ed25519", "public_key": "` + pubB.PublicKey + `", "note": "x"}`,
			"no key id":       `{"algorithm": "ed25519", "public_key": "` + pubB.PublicKey + `"}`,
			"an array":        `[]`,
			"empty":           ``,
		} {
			dir := t.TempDir()
			writeJSON(t, filepath.Join(dir, "good.json"), pubA)
			mustWrite(t, filepath.Join(dir, "broken.json"), []byte(raw))
			err := refused(t, dir, errInvalidTrust)
			if !strings.Contains(err.Error(), "broken.json") {
				t.Errorf("%s: the error does not name the file: %v", name, err)
			}
		}
	})
	t.Run("a private key file is refused and not echoed", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "key-a.public.json"), pubA)
		writeJSON(t, filepath.Join(dir, "key-a.private.json"), privA)
		err := refused(t, dir, errInvalidTrust)
		if !strings.Contains(err.Error(), "private key") {
			t.Errorf("the error does not say what is wrong: %v", err)
		}
		if strings.Contains(err.Error(), privA.PrivateKey) {
			t.Error("the error quotes the private key")
		}
	})
	t.Run("one key id for two different keys", func(t *testing.T) {
		dir := t.TempDir()
		clash := pubB
		clash.KeyID = pubA.KeyID
		writeJSON(t, filepath.Join(dir, "a.json"), pubA)
		writeJSON(t, filepath.Join(dir, "b.json"), clash)
		refused(t, dir, errInvalidTrust)
	})
	t.Run("oversized key file", func(t *testing.T) {
		dir := t.TempDir()
		mustWrite(t, filepath.Join(dir, "big.json"), append(encodeJSON(t, pubA), bytes.Repeat([]byte{' '}, model.MaxSignatureBytes)...))
		refused(t, dir, errInvalidTrust)
	})
	t.Run("the published RFC 8032 test key is never a trust anchor", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "good.json"), pubA)
		writeJSON(t, filepath.Join(dir, "vector.json"), model.PublicKey{
			KeyID: "innocent-name", Algorithm: model.AlgorithmEd25519,
			PublicKey: base64.StdEncoding.EncodeToString(mustHex(t, rfc8032Test1PublicHex)),
		})
		err := refused(t, dir, errInvalidTrust)
		if !strings.Contains(err.Error(), "RFC 8032") {
			t.Errorf("error: %v", err)
		}
	})
	t.Run("a trust directory that is a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "trust")
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadTrust(path); !errors.Is(err, ErrVerification) {
			t.Errorf("error %v", err)
		}
	})
}

func TestClip(t *testing.T) {
	if got := clip("plain text", 100); got != "plain text" {
		t.Errorf("clip changed plain text: %q", got)
	}
	if got := clip("line one\nline two\x00\x1b[31m", 100); strings.ContainsAny(got, "\n\x00\x1b") {
		t.Errorf("clip kept control characters: %q", got)
	}
	if got := clip(strings.Repeat("x", 5000), 300); len(got) > 310 || !strings.HasSuffix(got, "...") {
		t.Errorf("clip did not bound the text: %d bytes", len(got))
	}
	if got := clip("ok \xff\xfe bytes", 100); strings.ContainsRune(got, '\uFFFD') {
		t.Errorf("clip kept invalid UTF-8: %q", got)
	}
}
