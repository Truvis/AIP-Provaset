// Command devkeys generates an Ed25519 key pair for development and tests.
//
//	go run ./internal/tools/devkeys -out .dev-keys -key-id dev-1
//
// It writes two files in the formats of docs/SPEC.md section 7:
//
//	<out>/<key-id>.private.json   mode 0600, model.PrivateKey
//	<out>/<key-id>.public.json    mode 0644, model.PublicKey
//
// .dev-keys/ is git-ignored. A key made here is for the lab and for local
// runs only. It must never sign released content: release keys are created
// and held outside the repository.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"provaset/internal/model"
)

var keyIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func main() {
	out := flag.String("out", ".dev-keys", "directory to write the key files to")
	keyID := flag.String("key-id", "dev-1", "key id, also the file name stem")
	force := flag.Bool("force", false, "replace an existing key with the same id")
	flag.Parse()
	if err := generate(*out, *keyID, *force, rand.Reader, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "devkeys:", err)
		os.Exit(1)
	}
}

// privatePath and publicPath name the two files for a key id.
func privatePath(dir, keyID string) string { return filepath.Join(dir, keyID+".private.json") }
func publicPath(dir, keyID string) string  { return filepath.Join(dir, keyID+".public.json") }

// generate creates the key pair and writes both files. It never prints key
// material.
func generate(dir, keyID string, force bool, random io.Reader, log io.Writer) error {
	if !keyIDRE.MatchString(keyID) {
		return fmt.Errorf("key id %q must match %s", keyID, keyIDRE)
	}
	priv, pub := privatePath(dir, keyID), publicPath(dir, keyID)
	if !force {
		for _, p := range []string{priv, pub} {
			if _, err := os.Lstat(p); err == nil {
				return fmt.Errorf("%s exists, use -force to replace it", p)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_, key, err := ed25519.GenerateKey(random)
	if err != nil {
		return err
	}
	pubFile, privFile := model.NewKeyFiles(keyID, key)
	if err := writeJSON(priv, privFile, 0o600); err != nil {
		return err
	}
	if err := writeJSON(pub, pubFile, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(log, "wrote %s (private, mode 0600, do not commit)\nwrote %s (public)\n", priv, pub)
	return nil
}

// writeJSON writes v to a new temporary file with the final mode and renames
// it into place, so a private key is never readable by others, not even
// briefly, and a failed run leaves no partial file.
func writeJSON(path string, v any, mode os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".devkeys-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
