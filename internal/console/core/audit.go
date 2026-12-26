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
// constants next to their code, and the name for people to actionLabels. The
// router writes ActionDenied.
type Action string

// BackupMark is the setting that a backup has and the console it was made from
// has not: when the backup was made. The first start with it writes ActionRestore
// and takes it away.
const BackupMark = "console.backup_made"

const (
	// ActionDenied: the router refused a request for want of a role.
	ActionDenied Action = "request.denied"
	// Written by the pages, for the lists that they export themselves.
	ActionFindingExportUpdates Action = "finding.export_updates"
	ActionFindingEvidence      Action = "finding.export_evidence"
	ActionExceptionExport      Action = "exception.export"
	ActionContentExport        Action = "content.export"
	ActionScanExportMachines   Action = "scan.export_machines"
	ActionLogExport            Action = "log.export"
	ActionCVEExport            Action = "finding.export_cve"
	// ActionRotateKey is written by the vault when the command line asks.
	ActionRotateKey Action = "console.rotate_master_key"
	// ActionRestore is written at the first start with a backup.
	ActionRestore Action = "console.restore"

	// Written by internal/console/auth.
	ActionSetup             Action = "auth.setup"
	ActionSetupFailed       Action = "auth.setup_failed"
	ActionLogin             Action = "auth.login"
	ActionLoginFailed       Action = "auth.login_failed"
	ActionLogout            Action = "auth.logout"
	ActionEndSessions       Action = "auth.end_sessions"
	ActionProofFailed       Action = "auth.proof_failed"
	ActionPasswordChange    Action = "auth.change_password"
	ActionTOTPOn            Action = "auth.codes_on"
	ActionTOTPOff           Action = "auth.codes_off"
	ActionRecoveryCodes     Action = "auth.new_recovery_codes"
	ActionTokenRefused      Action = "auth.token_refused"
	ActionUserCreate        Action = "user.create"
	ActionUserUpdate        Action = "user.update"
	ActionUserDelete        Action = "user.delete"
	ActionUserResetPassword Action = "user.reset_password"
	ActionUserResetTOTP     Action = "user.reset_codes"
	ActionUserEndSessions   Action = "user.end_sessions"
	ActionTokenCreate       Action = "token.create"
	ActionTokenRevoke       Action = "token.revoke"

	// Written by this package.
	ActionAuditExport          Action = "audit.export"
	ActionCredentialGenerate   Action = "credential.generate"
	ActionCredentialImport     Action = "credential.import"
	ActionCredentialDelete     Action = "credential.delete"
	ActionHostKeyFetch         Action = "host_key.fetch"
	ActionHostKeyApprove       Action = "host_key.approve"
	ActionHostKeyApproveChange Action = "host_key.approve_changed"
	ActionHostKeyCompare       Action = "host_key.compare"
	ActionHostKeyReject        Action = "host_key.reject"
	ActionHostKeyChanged       Action = "host_key.changed"
	ActionMachineCreate        Action = "machine.create"
	ActionMachineImport        Action = "machine.import"
	ActionMachineUpdate        Action = "machine.update"
	ActionMachineDelete        Action = "machine.delete"
	ActionMachineCheck         Action = "machine.check_access"
	ActionMachineAcknowledge   Action = "machine.acknowledge_access"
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
	// Area is a group of actions, Query a part of the name of the object, and
	// Address the exact address of the client.
	Area     AuditArea
	Query    string
	Address  string
	Outcome  Outcome
	From, To time.Time // To is exclusive
	// Who selects a kind of actor in the place of one: AuditByToken,
	// AuditBySystem or AuditByNobody.
	Who AuditWho
}

// AuditWho is a kind of actor.
type AuditWho string

const (
	AuditByToken  AuditWho = "token"
	AuditBySystem AuditWho = "system"
	// AuditByNobody is a request without a session: a failed login.
	AuditByNobody AuditWho = "nobody"
)

// Audit reads the audit log. All methods need admin or auditor. internal/console/core
// implements it.
//
//console:service
type Audit interface {
	List(ctx context.Context, p Principal, f AuditFilter, page Page) (List[AuditEntry], error)
	// Count is the number of all matches.
	Count(ctx context.Context, p Principal, f AuditFilter) (int, error)
	// Export writes every match as CSV and is itself recorded.
	Export(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error
	// ExportJSON does the same as a JSON array of AuditEntry.
	ExportJSON(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error
	// Record adds an entry outside of a change, for example for a denied
	// request. The router calls it.
	Record(ctx context.Context, e AuditEntry) error
}

// AuditReader reads the audit log.
type AuditReader interface {
	// AuditEntries lists the newest first.
	AuditEntries(ctx context.Context, f AuditFilter, page Page) (List[AuditEntry], error)
	CountAudit(ctx context.Context, f AuditFilter) (int, error)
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
