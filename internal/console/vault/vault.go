// Package vault encrypts the secrets that the console stores (docs/CONSOLE.md
// section 5, "Stored keys").
//
// Every secret has a random data key of its own, used once. The data key is
// encrypted ("wrapped") with the master key, which lies in a file outside of
// the data directory. Both steps are AES-256-GCM and take the place of the
// secret (table, row and field) as additional data. A ciphertext that
// somebody copies to another row, another column or another kind of secret
// therefore does not open, and neither does a data key.
//
// A sealed secret looks like this:
//
//	 1 byte   version of this format, 1
//	 8 bytes  id of the master key, to tell "another key" from "damaged"
//	12 bytes  nonce of the data key
//	48 bytes  the data key, encrypted, with its tag
//	12 bytes  nonce of the secret
//	 n bytes  the secret, encrypted, with its tag of 16 bytes
//
// Version, key id and place are additional data too.
//
// A rotation of the master key encrypts the data keys again and leaves the
// rest as it is. It does not help against somebody who has the old master key
// and an old copy of the database: they can read the secrets that were in it.
// Then the SSH keys themselves have to be replaced.
package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"time"

	"provaset/internal/console/core"
)

const (
	version    = 1
	keyBytes   = 32
	idBytes    = 8
	nonceBytes = 12
	tagBytes   = 16

	wrappedAt = 1 + idBytes                                  // where the wrapped data key starts
	secretAt  = wrappedAt + nonceBytes + keyBytes + tagBytes // where the secret starts
	overhead  = secretAt + nonceBytes + tagBytes             // length of a sealed empty secret

	// maxSecret bounds one secret. An SSH key has a few kilobytes.
	maxSecret = 1 << 20
	// maxKeyFile is more than a key file with a line break has.
	maxKeyFile = 256
)

// checkKey is the setting with a sealed known value. The console finds out
// with it at start, and not at the first scan of the night, that the master
// key is another one.
const checkKey = "vault.check"

var checkValue = []byte("provaset")

// Errors of the vault. A user sees them only as a sentence without details.
var (
	// ErrOtherKey: the secret was sealed with another master key.
	ErrOtherKey = errors.New("vault: sealed with another master key")
	// ErrDamaged: the bytes were changed, cut, or moved to another place.
	ErrDamaged = errors.New("vault: damaged, or moved from another place")
)

// Options are the parts of the vault.
type Options struct {
	// Now is the clock for the records that the vault writes. Nil means
	// time.Now.
	Now func() time.Time
}

// Vault implements core.Vault.
type Vault struct {
	core.UnimplementedVault
	now func() time.Time

	mu     sync.RWMutex
	master masterKey
}

type masterKey struct {
	aead cipher.AEAD
	id   [idBytes]byte
}

// Open reads the master key file and checks it against the database: when the
// database was used with another master key, it returns an error that says so.
// The first start leaves the mark for that check.
func Open(ctx context.Context, keyFile string, s core.Store, opts Options) (*Vault, error) {
	master, err := readMasterKey(keyFile)
	if err != nil {
		return nil, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	v := &Vault{now: opts.Now, master: master}
	if err := v.checkMaster(ctx, s, keyFile); err != nil {
		return nil, err
	}
	return v, nil
}

// Fits says whether a key file has the master key of a database. It changes
// nothing. A database without a mark has no secrets yet, and every key fits.
func Fits(ctx context.Context, keyFile string, s core.Store) error {
	master, err := readMasterKey(keyFile)
	if err != nil {
		return err
	}
	var mark core.Setting
	err = s.View(ctx, func(r core.Reader) (err error) {
		mark, err = r.Setting(ctx, checkKey)
		return err
	})
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return (&Vault{now: time.Now, master: master}).compare(mark, keyFile)
}

// CheckKeyFile reads a master key file and says what is wrong with its
// contents.
func CheckKeyFile(file string) error {
	_, err := readMasterKey(file)
	return err
}

// readMasterKey reads a file with the standard base64 of 32 random bytes.
func readMasterKey(file string) (masterKey, error) {
	f, err := os.Open(file)
	if err != nil {
		return masterKey{}, fmt.Errorf("master key: %w", err)
	}
	defer f.Close()
	text, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return masterKey{}, fmt.Errorf("master key: %w", err)
	}
	defer clear(text)
	key := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	defer clear(key)
	n, err := base64.StdEncoding.Strict().Decode(key, bytes.TrimRight(text, "\r\n"))
	if err != nil || n != keyBytes || len(text) > maxKeyFile {
		// The error of the decoder is left out: it could quote the key.
		return masterKey{}, fmt.Errorf("master key: %s does not hold the base64 text of %d bytes. \"openssl rand -base64 %d\" makes such a file", file, keyBytes, keyBytes)
	}
	key = key[:n]
	if weak(key) {
		return masterKey{}, fmt.Errorf("master key: the key in %s is not random", file)
	}
	return newMasterKey(key)
}

// weak finds keys that nobody has drawn: one byte repeated, or a text. The
// chance that 32 random bytes have fewer than 16 different values is below
// one in a hundred billion.
func weak(key []byte) bool {
	seen := map[byte]bool{}
	for _, b := range key {
		seen[b] = true
	}
	return len(seen) < 16
}

func newMasterKey(key []byte) (masterKey, error) {
	aead, err := gcm(key)
	if err != nil {
		return masterKey{}, err
	}
	sum := sha256.Sum256(append([]byte("provaset master key id\x00"), key...))
	return masterKey{aead: aead, id: [idBytes]byte(sum[:idBytes])}, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// name is the id of a key as messages show it. It says nothing about the key.
func (m masterKey) name() string { return hex.EncodeToString(m.id[:]) }

// checkMaster compares the master key with the mark in the database. When
// there is no mark yet, every secret has to open, and then it leaves one.
func (v *Vault) checkMaster(ctx context.Context, s core.Store, keyFile string) error {
	var mark core.Setting
	err := s.View(ctx, func(r core.Reader) (err error) {
		mark, err = r.Setting(ctx, checkKey)
		return err
	})
	if errors.Is(err, core.ErrNotFound) {
		return s.Update(ctx, func(tx core.Tx) error { return v.mark(ctx, tx, keyFile) })
	}
	if err != nil {
		return err
	}
	return v.compare(mark, keyFile)
}

func (v *Vault) compare(mark core.Setting, keyFile string) error {
	value, err := v.Open(context.Background(), core.SettingRef(checkKey), mark.Sealed)
	if err == nil && !bytes.Equal(value, checkValue) {
		err = ErrDamaged
	}
	switch {
	case errors.Is(err, ErrOtherKey):
		return fmt.Errorf("the key in %s (id %s) is not the master key of this database, which has the id %s. Name the file with the right key in master_key_file. Without that key the stored secrets cannot be read",
			keyFile, v.key().name(), hex.EncodeToString(mark.Sealed[1:wrappedAt]))
	case err != nil:
		return fmt.Errorf("the mark that tells the right master key is damaged in the database: %w", err)
	}
	return nil
}

func (v *Vault) mark(ctx context.Context, tx core.Tx, keyFile string) error {
	// Somebody else, for example a subcommand, may have been faster.
	if mark, err := tx.Setting(ctx, checkKey); err == nil {
		return v.compare(mark, keyFile)
	} else if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	_, err := tx.WalkSecrets(ctx, func(ref core.SecretRef, sealed core.Sealed) (core.Sealed, error) {
		dataKey, err := v.key().unwrap(ref, sealed)
		clear(dataKey)
		if err != nil {
			return nil, fmt.Errorf("the key in %s does not open the stored secret %s of %s: %w", keyFile, ref.Field, ref.Table, err)
		}
		return sealed, nil
	})
	if err != nil {
		return err
	}
	sealed, err := v.Seal(ctx, core.SettingRef(checkKey), checkValue)
	if err != nil {
		return err
	}
	return tx.SetSetting(ctx, core.Setting{Key: checkKey, Sealed: sealed, UpdatedAt: v.now(), UpdatedBy: core.System("vault").Actor()})
}

func (v *Vault) key() masterKey {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.master
}

// Seal encrypts a secret for one place.
func (v *Vault) Seal(_ context.Context, ref core.SecretRef, plaintext []byte) (core.Sealed, error) {
	if len(plaintext) > maxSecret {
		return nil, core.Internal(fmt.Errorf("vault: a secret of %d bytes", len(plaintext)))
	}
	if ref.Table == "" || ref.Row == "" || ref.Field == "" {
		return nil, core.Internal(fmt.Errorf("vault: the place %+v is not complete", ref))
	}
	master := v.key()
	dataKey := make([]byte, keyBytes)
	defer clear(dataKey)
	rand.Read(dataKey) // never returns an error
	out := make([]byte, 0, overhead+len(plaintext))
	out = append(out, version)
	out = append(out, master.id[:]...)
	out = master.wrap(out, ref, dataKey)
	aead, err := gcm(dataKey)
	if err != nil {
		return nil, core.Internal(err)
	}
	nonce := make([]byte, nonceBytes)
	rand.Read(nonce)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, place("secret", ref, nil)), nil
}

// wrap appends the nonce and the encrypted data key.
func (m masterKey) wrap(out []byte, ref core.SecretRef, dataKey []byte) []byte {
	nonce := make([]byte, nonceBytes)
	rand.Read(nonce)
	out = append(out, nonce...)
	return m.aead.Seal(out, nonce, dataKey, place("data key", ref, m.id[:]))
}

// unwrap decrypts the data key of a sealed secret.
func (m masterKey) unwrap(ref core.SecretRef, sealed core.Sealed) ([]byte, error) {
	if len(sealed) < overhead || sealed[0] != version {
		return nil, ErrDamaged
	}
	if !bytes.Equal(sealed[1:wrappedAt], m.id[:]) {
		return nil, ErrOtherKey
	}
	nonce := sealed[wrappedAt : wrappedAt+nonceBytes]
	dataKey, err := m.aead.Open(nil, nonce, sealed[wrappedAt+nonceBytes:secretAt], place("data key", ref, m.id[:]))
	if err != nil {
		return nil, ErrDamaged
	}
	return dataKey, nil
}

// place is the additional data: what is encrypted, the version, and where it
// belongs. Every part has its length in front, so that no two places have the
// same bytes.
func place(what string, ref core.SecretRef, more []byte) []byte {
	out := []byte{version}
	for _, s := range []string{what, ref.Table, ref.Row, ref.Field, string(more)} {
		out = strconv.AppendInt(out, int64(len(s)), 10)
		out = append(out, ':')
		out = append(out, s...)
	}
	return out
}

// Open decrypts a secret. The caller overwrites the result after use.
func (v *Vault) Open(_ context.Context, ref core.SecretRef, sealed core.Sealed) ([]byte, error) {
	dataKey, err := v.key().unwrap(ref, sealed)
	if err != nil {
		return nil, refuse(ref, err)
	}
	defer clear(dataKey)
	aead, err := gcm(dataKey)
	if err != nil {
		return nil, core.Internal(err)
	}
	nonce := sealed[secretAt : secretAt+nonceBytes]
	plain, err := aead.Open(nil, nonce, sealed[secretAt+nonceBytes:], place("secret", ref, nil))
	if err != nil {
		return nil, refuse(ref, ErrDamaged)
	}
	return plain, nil
}

// refuse says what a user can do. The place goes to the log.
func refuse(ref core.SecretRef, err error) error {
	message := "A stored secret cannot be decrypted, because it is damaged. Enter it again."
	if errors.Is(err, ErrOtherKey) {
		message = "A stored secret was encrypted with another master key. Start the console with that key, or enter the secret again."
	}
	return &core.Error{Code: core.CodeInternal, Message: message, Err: fmt.Errorf("%s of %s %s: %w", ref.Field, ref.Table, ref.Row, err)}
}

// Rotate wraps every data key with the master key in newKeyFile. Either all
// secrets have the new key afterwards or none. The vault then works with the
// new key, and master_key_file has to name the new file before the next
// start.
func (v *Vault) Rotate(ctx context.Context, s core.Store, newKeyFile string) (int, error) {
	next, err := readMasterKey(newKeyFile)
	if err != nil {
		return 0, err
	}
	old := v.key()
	if next.id == old.id {
		return 0, errors.New("the new file holds the master key that is in use already. Nothing was changed")
	}
	n := 0
	err = s.Update(ctx, func(tx core.Tx) error {
		_, err := tx.WalkSecrets(ctx, func(ref core.SecretRef, sealed core.Sealed) (core.Sealed, error) {
			if ref != core.SettingRef(checkKey) {
				n++ // the mark of the vault is no secret that anybody has stored
			}
			dataKey, err := old.unwrap(ref, sealed)
			if err != nil {
				return nil, fmt.Errorf("the stored secret %s of %s %s cannot be read with the old key, so nothing was changed: %w", ref.Field, ref.Table, ref.Row, err)
			}
			defer clear(dataKey)
			out := make([]byte, 0, len(sealed))
			out = append(out, version)
			out = append(out, next.id[:]...)
			out = next.wrap(out, ref, dataKey)
			return append(out, sealed[secretAt:]...), nil
		})
		if err != nil {
			return err
		}
		e := core.System("command line").Entry(v.now(), core.ActionRotateKey, core.Object{Kind: "master_key", ID: next.name()})
		e.Details = map[string]string{"old_key": old.name(), "secrets": strconv.Itoa(n)}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return 0, err
	}
	v.mu.Lock()
	v.master = next
	v.mu.Unlock()
	return n, nil
}
