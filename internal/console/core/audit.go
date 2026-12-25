package core

import (
	"context"
	"io"
	"time"
)

// Outcome is how an action ended.
type Outcome string

const (
	OutcomeOK     Outcome = "ok"
	OutcomeDenied Outcome = "denied"
	OutcomeFailed Outcome = "failed"
)

// Action names what was done, "<area>.<verb>". Implementations add their own
// constants next to their code. The router writes ActionDenied.
type Action string

const (
	// ActionDenied: the router refused a request for want of a role.
	ActionDenied Action = "request.denied"
	// ActionLogin and ActionLoginFailed are written by internal/console/auth.
	ActionLogin       Action = "auth.login"
	ActionLoginFailed Action = "auth.login_failed"
	// ActionRotateKey is written by the command line.
	ActionRotateKey Action = "console.rotate_master_key"
)

// Object is what an action was done to. Name is a copy for people.
type Object struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// AuditEntry is one line of the audit log. Details never hold a secret, and
// the name that was typed in a failed login is stored as a hash only.
type AuditEntry struct {
	At      time.Time         `json:"at"`
	By      Actor             `json:"by"`
	Address string            `json:"address,omitempty"`
	Action  Action            `json:"action"`
	Object  Object            `json:"object,omitzero"`
	Outcome Outcome           `json:"outcome"`
	Details map[string]string `json:"details,omitempty"`
}

// Entry starts an audit entry for something the principal did. A service adds
// it in the same transaction as the change:
//
//	tx.AddAudit(ctx, p.Entry(now, "machine.create", core.Object{Kind: "machine", ID: m.ID, Name: m.Name}))
func (p Principal) Entry(at time.Time, action Action, object Object) AuditEntry {
	return AuditEntry{At: at, By: p.Actor(), Address: p.Address, Action: action, Object: object, Outcome: OutcomeOK}
}

// AuditFilter selects entries. A zero field selects everything.
type AuditFilter struct {
	// Action matches the whole name, or an area when it ends in a dot:
	// "auth." is every login, logout and failure.
	Action  Action
	ActorID string
	// ObjectID matches the id of the object.
	ObjectID string
	Outcome  Outcome
	From, To time.Time // To is exclusive
}

// Audit reads the audit log. All methods need admin. internal/console/core
// implements it.
//
//console:service
type Audit interface {
	List(ctx context.Context, p Principal, f AuditFilter, page Page) (List[AuditEntry], error)
	// Export writes every match as CSV and is itself recorded.
	Export(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error
	// Record adds an entry outside of a change, for example for a denied
	// request. The router calls it.
	Record(ctx context.Context, e AuditEntry) error
}

// AuditReader reads the audit log.
type AuditReader interface {
	// AuditEntries lists the newest first.
	AuditEntries(ctx context.Context, f AuditFilter, page Page) (List[AuditEntry], error)
}

// AuditWriter adds to the audit log. There is no way to change an entry. The
// only way to delete one is by age.
type AuditWriter interface {
	AddAudit(ctx context.Context, e AuditEntry) error
	// PurgeAudit deletes the entries from before the given moment, when their
	// retention time is over, and returns their number. The caller adds an
	// entry that says so.
	PurgeAudit(ctx context.Context, before time.Time) (int, error)
}
