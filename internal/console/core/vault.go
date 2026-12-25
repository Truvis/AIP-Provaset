package core

import (
	"context"
	"log/slog"
)

// Sealed is an encrypted secret as the vault made it. Only the vault can read
// it. The type hides its bytes from logs and from JSON, so that a struct that
// ends up there by mistake gives nothing away.
type Sealed []byte

const sealedText = "[sealed]"

func (s Sealed) String() string               { return sealedText }
func (s Sealed) GoString() string             { return sealedText }
func (s Sealed) LogValue() slog.Value         { return slog.StringValue(sealedText) }
func (s Sealed) MarshalJSON() ([]byte, error) { return []byte(`"` + sealedText + `"`), nil }

// SecretRef names the place a sealed secret is stored in. The vault uses it
// as additional data, so a ciphertext that was moved to another row or column
// does not open.
type SecretRef struct {
	Table string
	Row   string
	Field string
}

// The places that hold a sealed secret. The store keeps the list of columns
// that WalkSecrets visits next to its migrations, and a test compares both.
const (
	SecretCredentialKey        = "credentials.private_key_sealed"
	SecretCredentialPassphrase = "credentials.passphrase_sealed"
	SecretUserTOTP             = "users.totp_secret_sealed"
	SecretDestination          = "destinations.secret_sealed"
	SecretSetting              = "settings.value_sealed"
)

// Vault encrypts and decrypts stored secrets with the master key
// (CONSOLE.md section 5, "Stored keys"). internal/console/vault implements
// it. It reads the master key file when it is made and holds no other state.
//
//console:service
type Vault interface {
	// Seal encrypts plaintext for the place ref names.
	Seal(ctx context.Context, ref SecretRef, plaintext []byte) (Sealed, error)
	// Open decrypts what Seal made for the same place. The caller overwrites
	// the result as soon as it is done with it.
	Open(ctx context.Context, ref SecretRef, sealed Sealed) ([]byte, error)
	// Rotate wraps the data key of every stored secret with the master key in
	// newKeyFile, in one transaction, and returns the number of secrets. The
	// secrets themselves are not written anywhere. It uses
	// SecretWriter.WalkSecrets.
	Rotate(ctx context.Context, s Store, newKeyFile string) (int, error)
}

// SecretWriter visits every sealed secret, whatever table it is in.
type SecretWriter interface {
	// WalkSecrets calls f for every sealed secret and stores what f returns
	// in its place. It returns the number of secrets. An error of f ends the
	// walk, and the transaction must then be given up.
	WalkSecrets(ctx context.Context, f func(ref SecretRef, sealed Sealed) (Sealed, error)) (int, error)
}
