package core

import (
	"context"
	"time"
)

// CredentialSSHKey is the only kind of credential (decision C5).
const CredentialSSHKey = "ssh_key"

// Credential is a stored SSH key as pages and API show it: the public half.
type Credential struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	// PublicKey is one authorized_keys line without options.
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	// Generated is true when the console made the pair, so that the private
	// half never existed anywhere else.
	Generated     bool      `json:"generated"`
	HasPassphrase bool      `json:"has_passphrase"`
	CreatedBy     Actor     `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
	LastUsedAt    time.Time `json:"last_used_at,omitzero"`
	// Machines is the number of machines that use it.
	Machines int `json:"machines"`
}

// CredentialSecret is the encrypted half. It goes from the store to the vault
// and nowhere else.
type CredentialSecret struct {
	PrivateKey Sealed
	// Passphrase is nil when the key has none.
	Passphrase Sealed
}

// ImportedKey is a private key that a user pasted. The implementation
// overwrites both slices when it is done.
type ImportedKey struct {
	Name       string
	PrivateKey []byte
	Passphrase []byte
}

// Credentials manages stored keys. List and Get need operator, the changes
// need admin and a fresh proof of identity. internal/console/core implements
// it with the Vault.
//
//console:service
type Credentials interface {
	List(ctx context.Context, p Principal, page Page) (List[Credential], error)
	Get(ctx context.Context, p Principal, id string) (Credential, error)
	// Generate makes an Ed25519 pair and stores it.
	Generate(ctx context.Context, p Principal, name string) (Credential, error)
	Import(ctx context.Context, p Principal, in ImportedKey) (Credential, error)
	// Delete is refused while a machine uses the key. The message names the
	// machines.
	Delete(ctx context.Context, p Principal, id string) error
	// Use decrypts the key for the time of f. Only the system may call it.
	// The slices are overwritten when f returns, so f must not keep them.
	Use(ctx context.Context, p Principal, id string, f func(privateKey, passphrase []byte) error) error
}

// CredentialReader reads stored keys.
type CredentialReader interface {
	Credential(ctx context.Context, id string) (Credential, error)
	Credentials(ctx context.Context, page Page) (List[Credential], error)
	CredentialSecret(ctx context.Context, id string) (CredentialSecret, error)
	// MachinesUsing names the machines that use the key, at most limit.
	MachinesUsing(ctx context.Context, id string, limit int) ([]MachineRef, error)
}

// CredentialWriter changes stored keys.
type CredentialWriter interface {
	InsertCredential(ctx context.Context, c Credential, secret CredentialSecret) error
	TouchCredential(ctx context.Context, id string, at time.Time) error
	// DeleteCredential is a conflict while a machine uses the key.
	DeleteCredential(ctx context.Context, id string) error
}
