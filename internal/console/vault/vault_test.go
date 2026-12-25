package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
)

var (
	ctx = context.Background()
	now = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
)

func newStore(t testing.TB) *store.Store {
	t.Helper()
	s, err := store.Open(ctx, filepath.Join(t.TempDir(), "console.db"), store.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// keyFile writes a master key made of seed. Test keys are no secrets.
func keyFile(t testing.TB, seed byte) string {
	t.Helper()
	key := make([]byte, keyBytes)
	for i := range key {
		key[i] = seed + byte(i)*7
	}
	file := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func open(t testing.TB, file string, s core.Store) *Vault {
	t.Helper()
	v, err := Open(ctx, file, s, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func seal(t testing.TB, v *Vault, ref core.SecretRef, plain string) core.Sealed {
	t.Helper()
	s, err := v.Seal(ctx, ref, []byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSealAndOpen(t *testing.T) {
	v := open(t, keyFile(t, 1), newStore(t))
	ref := core.CredentialKeyRef("c1")
	for _, plain := range []string{"", "x", "a private key", strings.Repeat("k", 100_000)} {
		sealed := seal(t, v, ref, plain)
		if len(sealed) != overhead+len(plain) {
			t.Errorf("%d bytes for a secret of %d", len(sealed), len(plain))
		}
		if len(plain) > 3 && bytes.Contains(sealed, []byte(plain[:4])) {
			t.Error("the sealed secret shows the secret")
		}
		got, err := v.Open(ctx, ref, sealed)
		if err != nil || string(got) != plain {
			t.Errorf("got %d bytes, %v", len(got), err)
		}
	}
	// The same secret never looks the same, and no nonce or data key is used
	// twice.
	a, b := seal(t, v, ref, "same"), seal(t, v, ref, "same")
	for _, part := range [][2]int{{wrappedAt, wrappedAt + nonceBytes}, {wrappedAt + nonceBytes, secretAt}, {secretAt, secretAt + nonceBytes}, {secretAt + nonceBytes, len(a)}} {
		if bytes.Equal(a[part[0]:part[1]], b[part[0]:part[1]]) {
			t.Errorf("bytes %d to %d repeat", part[0], part[1])
		}
	}
	if _, err := v.Seal(ctx, ref, make([]byte, maxSecret+1)); err == nil {
		t.Error("a secret of any size is accepted")
	}
	for _, ref := range []core.SecretRef{{}, {Table: "t", Row: "r"}, {Table: "t", Field: "f"}, {Row: "r", Field: "f"}} {
		if _, err := v.Seal(ctx, ref, []byte("x")); err == nil {
			t.Errorf("%+v is accepted as a place", ref)
		}
	}
}

// TestMovedCiphertext: whoever can write to the database can copy bytes from
// one place to another. None of them opens there.
func TestMovedCiphertext(t *testing.T) {
	v := open(t, keyFile(t, 1), newStore(t))
	from := core.CredentialPassphraseRef("c1")
	sealed := seal(t, v, from, "secret")
	for name, to := range map[string]core.SecretRef{
		"row":              core.CredentialPassphraseRef("c2"),
		"field":            core.CredentialKeyRef("c1"),
		"table":            {Table: "users", Row: "c1", Field: "passphrase"},
		"shifted by one":   {Table: "credential", Row: "sc1", Field: "passphrase"},
		"shifted the rest": {Table: "credentials", Row: "c1passphrase", Field: ""},
		"with a length":    {Table: "credentials2:c1", Row: "", Field: "passphrase"},
	} {
		if got, err := v.Open(ctx, to, sealed); !errors.Is(err, ErrDamaged) || got != nil {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	// Parts of two secrets do not fit together, not even for the same place:
	// the data key belongs to its own secret.
	other := seal(t, v, from, "the older secret")
	mixed := append(slices.Clone(other[:secretAt]), sealed[secretAt:]...)
	if _, err := v.Open(ctx, from, mixed); !errors.Is(err, ErrDamaged) {
		t.Errorf("a data key opens another secret: %v", err)
	}
	// The wrapped data key of another place, with the secret of this one.
	foreign := seal(t, v, core.CredentialPassphraseRef("c2"), "x")
	mixed = append(slices.Clone(foreign[:secretAt]), sealed[secretAt:]...)
	if _, err := v.Open(ctx, from, mixed); !errors.Is(err, ErrDamaged) {
		t.Errorf("a data key from another row opens: %v", err)
	}
}

func TestDamagedCiphertext(t *testing.T) {
	v := open(t, keyFile(t, 1), newStore(t))
	ref := core.CredentialKeyRef("c1")
	sealed := seal(t, v, ref, "secret")
	// Every single bit counts.
	for i := range sealed {
		for bit := range 8 {
			bad := slices.Clone(sealed)
			bad[i] ^= 1 << bit
			got, err := v.Open(ctx, ref, bad)
			want := ErrDamaged
			if i >= 1 && i < wrappedAt {
				want = ErrOtherKey
			}
			if !errors.Is(err, want) || got != nil {
				t.Fatalf("byte %d, bit %d: got %q, %v", i, bit, got, err)
			}
		}
	}
	for n := range len(sealed) {
		if got, err := v.Open(ctx, ref, sealed[:n]); err == nil || got != nil {
			t.Fatalf("the first %d bytes open", n)
		}
	}
	if _, err := v.Open(ctx, ref, append(slices.Clone(sealed), 0)); !errors.Is(err, ErrDamaged) {
		t.Errorf("one byte more: %v", err)
	}
	if _, err := v.Open(ctx, ref, nil); !errors.Is(err, ErrDamaged) {
		t.Errorf("nothing: %v", err)
	}
}

func TestErrorsSayNothing(t *testing.T) {
	v := open(t, keyFile(t, 1), newStore(t))
	ref := core.CredentialKeyRef("c1")
	sealed := seal(t, v, ref, "secret")
	_, err := v.Open(ctx, core.CredentialKeyRef("c2"), sealed)
	var e *core.Error
	if !errors.As(err, &e) || e.Code != core.CodeInternal || e.Message == "" || strings.Contains(e.Message, "c2") {
		t.Errorf("got %#v", err)
	}
	if strings.Contains(err.Error(), "secret\"") {
		t.Errorf("the error shows the secret: %v", err)
	}
}

func TestMasterKeyFile(t *testing.T) {
	good := base64.StdEncoding.EncodeToString([]byte("0123456789abcdefghijklmnopqrstuv"))
	for name, tc := range map[string]struct {
		text string
		ok   bool
	}{
		"plain":             {good, true},
		"line break":        {good + "\n", true},
		"line break of DOS": {good + "\r\n", true},
		"empty":             {"", false},
		"a word":            {"secret", false},
		"31 bytes":          {base64.StdEncoding.EncodeToString([]byte("0123456789abcdefghijklmnopqrstu")), false},
		"16 bytes":          {base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), false},
		"24 bytes":          {base64.StdEncoding.EncodeToString([]byte("0123456789abcdefghijklmn")), false},
		"33 bytes":          {base64.StdEncoding.EncodeToString([]byte("0123456789abcdefghijklmnopqrstuvw")), false},
		"two keys":          {good + "\n" + good + "\n", false},
		"hexadecimal":       {strings.Repeat("0f", 32), false},
		"zeros":             {base64.StdEncoding.EncodeToString(make([]byte, 32)), false},
		"one word repeated": {base64.StdEncoding.EncodeToString([]byte(strings.Repeat("password", 4))), false},
		"very long":         {good + strings.Repeat("\n", 5000), false},
		"loose last bits":   {good[:42] + "3=", false},
	} {
		file := filepath.Join(t.TempDir(), "key")
		if err := os.WriteFile(file, []byte(tc.text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := readMasterKey(file)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && len(tc.text) > 10 && strings.Contains(err.Error(), tc.text[:10]) {
			t.Errorf("%s: the error quotes the key: %v", name, err)
		}
	}
	if _, err := readMasterKey(filepath.Join(t.TempDir(), "none")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
}

// addCredential stores a key with both secrets.
func addCredential(t testing.TB, s core.Store, v *Vault, id string) {
	t.Helper()
	c := core.Credential{ID: id, Name: id, Kind: core.CredentialSSHKey, CreatedAt: now, CreatedBy: core.System("test").Actor()}
	secret := core.CredentialSecret{PrivateKey: seal(t, v, core.CredentialKeyRef(id), "private "+id), Passphrase: seal(t, v, core.CredentialPassphraseRef(id), "phrase "+id)}
	if err := s.Update(ctx, func(tx core.Tx) error { return tx.InsertCredential(ctx, c, secret) }); err != nil {
		t.Fatal(err)
	}
}

func secretOf(t testing.TB, s core.Store, id string) core.CredentialSecret {
	t.Helper()
	var out core.CredentialSecret
	if err := s.View(ctx, func(r core.Reader) (err error) { out, err = r.CredentialSecret(ctx, id); return err }); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWrongMasterKey(t *testing.T) {
	s := newStore(t)
	right, wrong := keyFile(t, 1), keyFile(t, 2)
	v := open(t, right, s)
	addCredential(t, s, v, "c1")
	open(t, right, s) // the same key again is fine

	_, err := Open(ctx, wrong, s, Options{})
	if err == nil || !strings.Contains(err.Error(), "not the master key of this database") || !strings.Contains(err.Error(), v.key().name()) {
		t.Fatalf("a wrong master key is accepted or not named: %v", err)
	}
	// The secret itself says the same.
	other := open(t, wrong, newStore(t))
	if _, err := other.Open(ctx, core.CredentialKeyRef("c1"), secretOf(t, s, "c1").PrivateKey); !errors.Is(err, ErrOtherKey) {
		t.Errorf("got %v", err)
	}
	// A database whose mark was removed is judged by its secrets.
	if err := s.Update(ctx, func(tx core.Tx) error { return tx.DeleteSetting(ctx, checkKey) }); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, wrong, s, Options{}); !errors.Is(err, ErrOtherKey) {
		t.Errorf("without the mark a wrong key is accepted: %v", err)
	}
	open(t, right, s)
	// A mark that was exchanged does not count.
	if err := s.Update(ctx, func(tx core.Tx) error {
		return tx.SetSetting(ctx, core.Setting{Key: checkKey, Sealed: seal(t, v, core.SettingRef(checkKey), "something"), UpdatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, right, s, Options{}); !errors.Is(err, ErrDamaged) {
		t.Errorf("a mark with another value: %v", err)
	}
}

func TestRotate(t *testing.T) {
	s := newStore(t)
	oldFile, newFile := keyFile(t, 1), keyFile(t, 2)
	v := open(t, oldFile, s)
	addCredential(t, s, v, "c1")
	addCredential(t, s, v, "c2")
	before := secretOf(t, s, "c1")

	if _, err := v.Rotate(ctx, s, oldFile); err == nil || !strings.Contains(err.Error(), "in use already") {
		t.Errorf("a rotation to the same key: %v", err)
	}
	if _, err := v.Rotate(ctx, s, filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a rotation to a missing file")
	}
	n, err := v.Rotate(ctx, s, newFile)
	if err != nil || n != 4 {
		t.Fatalf("%d secrets, %v", n, err)
	}
	after := secretOf(t, s, "c1")
	if bytes.Equal(before.PrivateKey[wrappedAt:secretAt], after.PrivateKey[wrappedAt:secretAt]) {
		t.Error("the data key was not wrapped again")
	}
	if !bytes.Equal(before.PrivateKey[secretAt:], after.PrivateKey[secretAt:]) {
		t.Error("the secret itself was written")
	}
	// The vault goes on with the new key, and so does a new start.
	for name, v := range map[string]*Vault{"the same": v, "a new one": open(t, newFile, s)} {
		for _, id := range []string{"c1", "c2"} {
			got, err := v.Open(ctx, core.CredentialPassphraseRef(id), secretOf(t, s, id).Passphrase)
			if err != nil || string(got) != "phrase "+id {
				t.Errorf("%s vault: got %q, %v", name, got, err)
			}
		}
	}
	if _, err := Open(ctx, oldFile, s, Options{}); err == nil {
		t.Error("the old key still opens the database")
	}
	var log core.List[core.AuditEntry]
	if err := s.View(ctx, func(r core.Reader) (err error) {
		log, err = r.AuditEntries(ctx, core.AuditFilter{Action: core.ActionRotateKey}, core.Page{})
		return err
	}); err != nil || len(log.Items) != 1 || log.Items[0].Details["secrets"] != "4" {
		t.Errorf("audit log: %+v, %v", log.Items, err)
	}
}

// TestRotateAllOrNothing: one secret that does not open stops the rotation,
// and every secret keeps its old key.
func TestRotateAllOrNothing(t *testing.T) {
	s := newStore(t)
	v := open(t, keyFile(t, 1), s)
	for _, id := range []string{"c1", "c2", "c3"} {
		addCredential(t, s, v, id)
	}
	// Somebody has put the secret of c1 into c2.
	err := s.Update(ctx, func(tx core.Tx) error {
		_, err := tx.WalkSecrets(ctx, func(ref core.SecretRef, sealed core.Sealed) (core.Sealed, error) {
			if ref == core.CredentialKeyRef("c2") {
				return secretOf(t, s, "c1").PrivateKey, nil
			}
			return sealed, nil
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := v.Rotate(ctx, s, keyFile(t, 2)); !errors.Is(err, ErrDamaged) || n != 0 {
		t.Fatalf("%d secrets, %v", n, err)
	}
	for _, id := range []string{"c1", "c3"} {
		if got, err := v.Open(ctx, core.CredentialKeyRef(id), secretOf(t, s, id).PrivateKey); err != nil || string(got) != "private "+id {
			t.Errorf("%s after a failed rotation: %q, %v", id, got, err)
		}
	}
}
