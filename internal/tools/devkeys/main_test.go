package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/schema"
)

func TestGenerateWritesUsableKeyFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	var log bytes.Buffer
	if err := generate(dir, "dev-1", false, rand.Reader, &log); err != nil {
		t.Fatal(err)
	}

	privRaw, err := os.ReadFile(privatePath(dir, "dev-1"))
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, err := os.ReadFile(publicPath(dir, "dev-1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.PrivateKeyRef, privRaw); err != nil {
		t.Errorf("private key file: %v", err)
	}
	if err := schema.Validate(schema.PublicKeyRef, pubRaw); err != nil {
		t.Errorf("public key file: %v", err)
	}

	var privFile model.PrivateKey
	var pubFile model.PublicKey
	if err := model.DecodeStrict(privRaw, &privFile); err != nil {
		t.Fatal(err)
	}
	if err := model.DecodeStrict(pubRaw, &pubFile); err != nil {
		t.Fatal(err)
	}
	if privFile.KeyID != "dev-1" || pubFile.KeyID != "dev-1" {
		t.Errorf("key ids: %q %q", privFile.KeyID, pubFile.KeyID)
	}
	signer, err := privFile.Key()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pubFile.Key()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("index bytes")
	if !ed25519.Verify(pub, msg, ed25519.Sign(signer, msg)) {
		t.Error("the two files are not a key pair")
	}

	// Modes: private key readable by the owner only.
	info, err := os.Stat(privatePath(dir, "dev-1"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("private key mode %o, want 0600", info.Mode().Perm())
	}
	info, _ = os.Stat(dir)
	if info.Mode().Perm() != 0o700 {
		t.Errorf("key directory mode %o, want 0700", info.Mode().Perm())
	}

	// Nothing secret in the log or in the public file, no temp files left.
	if strings.Contains(log.String(), privFile.PrivateKey) || strings.Contains(string(pubRaw), privFile.PrivateKey) {
		t.Error("private key material leaked")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("expected exactly two files, found %d", len(entries))
	}
}

func TestGenerateDoesNotOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	if err := generate(dir, "dev-1", false, rand.Reader, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(privatePath(dir, "dev-1"))

	err := generate(dir, "dev-1", false, rand.Reader, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("second run should refuse to overwrite, got %v", err)
	}
	after, _ := os.ReadFile(privatePath(dir, "dev-1"))
	if !bytes.Equal(before, after) {
		t.Error("the existing key was changed")
	}

	if err := generate(dir, "dev-1", true, rand.Reader, &bytes.Buffer{}); err != nil {
		t.Fatalf("-force: %v", err)
	}
	forced, _ := os.ReadFile(privatePath(dir, "dev-1"))
	if bytes.Equal(before, forced) {
		t.Error("-force did not replace the key")
	}
}

func TestGenerateRejectsBadKeyID(t *testing.T) {
	for _, id := range []string{"", "../escape", "a/b", "a b", ".hidden", strings.Repeat("k", 65)} {
		dir := t.TempDir()
		if err := generate(dir, id, false, rand.Reader, &bytes.Buffer{}); err == nil {
			t.Errorf("key id %q accepted", id)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("key id %q: files were written", id)
		}
	}
}
