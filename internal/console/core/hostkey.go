package core

import (
	"context"
	"time"
)

// HostKeyState is the decision about one host key.
type HostKeyState string

const (
	HostKeyPending  HostKeyState = "pending"
	HostKeyTrusted  HostKeyState = "trusted"
	HostKeyRejected HostKeyState = "rejected"
)

// HostKeyStatus sums the keys of a machine up.
type HostKeyStatus string

const (
	// HostKeyNone: no key was fetched yet, or the machine has none.
	HostKeyNone HostKeyStatus = "none"
	// HostKeyWaiting: a key waits for its first approval.
	HostKeyWaiting HostKeyStatus = "pending"
	// HostKeyApproved: a key is trusted and no other one waits.
	HostKeyApproved HostKeyStatus = "approved"
	// HostKeyChanged: a key is trusted and the machine has shown another one
	// that nobody decided about. Scans fail until somebody does.
	HostKeyChanged HostKeyStatus = "changed"
	// HostKeyRefused: only rejected keys are known.
	HostKeyRefused HostKeyStatus = "rejected"
)

// HostKey is an SSH host key that a machine has shown.
type HostKey struct {
	ID      string     `json:"id"`
	Machine MachineRef `json:"machine"`
	// Address is where the machine is reached, "10.20.1.15" or with a port that
	// is not 22. Changed is true when the machine has another key that is
	// trusted. Both follow from the machine, and Waiting lists changed keys
	// first.
	Address string `json:"address"`
	Changed bool   `json:"changed"`
	// Type is the key type of the SSH protocol, for example "ssh-ed25519".
	Type string `json:"type"`
	// Key is the key in SSH wire format.
	Key []byte `json:"key"`
	// Fingerprint is "SHA256:..." as ssh-keygen prints it.
	Fingerprint string       `json:"fingerprint"`
	State       HostKeyState `json:"state"`
	FirstSeenAt time.Time    `json:"first_seen_at"`
	LastSeenAt  time.Time    `json:"last_seen_at"`
	// Compared is what somebody found who compared the fingerprint with one
	// from the machine itself, nil when nobody did.
	Compared  *KeyComparison `json:"compared,omitempty"`
	DecidedBy Actor          `json:"decided_by,omitzero"`
	DecidedAt time.Time      `json:"decided_at,omitzero"`
	// Reason is why a changed key was trusted that nobody had compared.
	Reason string `json:"reason,omitempty"`
}

// KeyComparison is the result of comparing a key with a fingerprint that a
// person got in another way than over the network. An operator can make it, so
// that the admin who approves a changed key sees it.
type KeyComparison struct {
	Match bool `json:"match"`
	// Fingerprint is the one that the person pasted.
	Fingerprint string    `json:"fingerprint,omitempty"`
	By          Actor     `json:"by"`
	At          time.Time `json:"at"`
}

// SeenKey names a host key together with the fingerprint that the page
// showed. When both do not belong together, nothing is approved.
type SeenKey struct {
	ID          string
	Fingerprint string
}

// FirstApproval approves the first keys of one or many machines. For each key
// one of three things must hold: a stored comparison says that it is the right
// one, the person says that they compared it (ByHand), or they give a reason
// why no comparison is needed, which goes into the audit log.
type FirstApproval struct {
	Keys   []SeenKey
	ByHand bool
	Reason string
}

// ChangedKey is the approval of a changed host key.
type ChangedKey struct {
	// Fingerprint is the one the user saw.
	Fingerprint string
	History     HistoryChoice
	// Reason is required when no comparison says that the key is the right
	// one.
	Reason string
}

// HistoryChoice says what happens to the findings of a machine whose host key
// changed.
type HistoryChoice string

const (
	// HistoryKeep: it is the same machine. Its findings go on.
	HistoryKeep HistoryChoice = "keep"
	// HistoryNew: it was rebuilt. The old machine is retired and a new one
	// starts without findings.
	HistoryNew HistoryChoice = "new"
)

// HostKeys decides which host keys are trusted. internal/console/core
// implements it with the Engine.
//
//console:service
type HostKeys interface {
	// List returns every key a machine has shown. Needs viewer.
	List(ctx context.Context, p Principal, machineID string) ([]HostKey, error)
	// Get returns one key. Needs viewer.
	Get(ctx context.Context, p Principal, keyID string) (HostKey, error)
	// Waiting lists keys that need a decision, over all machines. Needs
	// viewer.
	Waiting(ctx context.Context, p Principal, page Page) (List[HostKey], error)
	// Fetch asks the machine for its host key without logging in and stores
	// it as pending. Needs operator.
	Fetch(ctx context.Context, p Principal, machineID string) (HostKey, error)
	// ApproveFirst trusts the first keys of machines, all of them or none, and
	// returns their number. Needs operator. It is a conflict when a machine has
	// a trusted key, because that is a changed key, and when a comparison says
	// that a key is not the right one. Other keys that wait for the same
	// machine are rejected.
	ApproveFirst(ctx context.Context, p Principal, in FirstApproval) (int, error)
	// ApproveChanged trusts a changed key and rejects the old ones. Needs
	// admin and a fresh proof of identity. When the machine was rebuilt, the
	// person decides whether the history goes on. It returns the id of the
	// machine that has the key now, which is a new one after HistoryNew. It is
	// also the way back for a key that was rejected by mistake.
	ApproveChanged(ctx context.Context, p Principal, keyID string, in ChangedKey) (machineID string, err error)
	// Compare compares waiting keys with text that a person pasted: one
	// fingerprint, or lines as ssh-keygen -l and ssh-keyscan print them, or the
	// .pub files themselves. It stores the result with each key and returns
	// those it could compare. keyID limits it to one key, "" means all that
	// wait. Needs operator. A line that names another machine never makes a
	// match, because that other machine could be the one that answers here.
	Compare(ctx context.Context, p Principal, keyID, text string) ([]HostKey, error)
	// Reject refuses a key for good. Needs operator.
	Reject(ctx context.Context, p Principal, keyID string) error
	// Verify is what a connection asks before it authenticates. It returns
	// nil for a trusted key. Any other key is stored as pending, and the
	// result is ErrHostKeyNotApproved or ErrHostKeyChanged. Only the system
	// may call it.
	Verify(ctx context.Context, p Principal, machineID, keyType string, key []byte) error
}

// Results of HostKeys.Verify. The connection ends before authentication.
var (
	ErrHostKeyNotApproved = &Error{Code: CodeConflict, Message: "Nobody has approved the host key of this machine yet."}
	ErrHostKeyChanged     = &Error{Code: CodeConflict, Message: "The machine shows another host key than the approved one. It may have been reinstalled, or somebody is in between."}
)

// HostKeyReader reads host keys.
type HostKeyReader interface {
	HostKey(ctx context.Context, id string) (HostKey, error)
	HostKeysOf(ctx context.Context, machineID string) ([]HostKey, error)
	WaitingHostKeys(ctx context.Context, page Page) (List[HostKey], error)
	// ApprovedBefore is the key that was approved last for an SSH machine at an address, when
	// that machine was deleted or has moved away since then. address is a part of Machine.Target, "10.0.0.5:22".
	ApprovedBefore(ctx context.Context, address string) (HostKey, error)
}

// HostKeyWriter changes host keys and keeps Machine.HostKey in step.
type HostKeyWriter interface {
	// SeeHostKey records that a machine showed a key. An unknown key is stored
	// as pending, with the given id. It returns the stored row and whether it
	// is new.
	SeeHostKey(ctx context.Context, k HostKey) (HostKey, bool, error)
	DecideHostKey(ctx context.Context, id string, state HostKeyState, reason string, by Actor, at time.Time) error
	// CompareHostKey stores a comparison. A decided key keeps the one it had.
	CompareHostKey(ctx context.Context, id string, c KeyComparison) error
}
