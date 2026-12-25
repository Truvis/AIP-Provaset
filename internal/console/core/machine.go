package core

import (
	"context"
	"io"
	"time"

	"provaset/internal/model"
)

// AccessKind says how a machine is reached. It decides what a scan can see.
type AccessKind string

const (
	// AccessSSH logs in and reads facts.
	AccessSSH AccessKind = "ssh"
	// AccessWeb sends HTTP requests and reads response headers only.
	AccessWeb AccessKind = "web"
	// AccessRootfs reads a mounted filesystem that the configuration names.
	AccessRootfs AccessKind = "rootfs"
)

// Limits of a machine record.
const (
	MaxMachineName = 100
	MaxTagLength   = 40
	MaxTags        = 20
	MaxNotes       = 4000
)

// Machine is one entry of the inventory. Web and SSH access to the same host
// are two machines.
type Machine struct {
	ID   string     `json:"id"`
	Name string     `json:"name"`
	Kind AccessKind `json:"kind"`
	// Target is the canonical target string of SPEC section 8:
	// "ssh://user@host:port", "https://host[:port]" or "rootfs:/path". It is
	// unique.
	Target string `json:"target"`
	// CredentialID is empty until a key was picked, and for other kinds.
	CredentialID   string   `json:"credential_id,omitempty"`
	CredentialName string   `json:"credential_name,omitempty"`
	Tags           []string `json:"tags"`
	Enabled        bool     `json:"enabled"`
	Notes          string   `json:"notes,omitempty"`
	// HostKey is the state of host key approval. Always "none" for machines
	// that are not reached over SSH.
	HostKey HostKeyStatus `json:"host_key"`
	// AccessCheckedAt is when the last access check ended. The result is read
	// with Machines.AccessResult.
	AccessCheckedAt time.Time `json:"access_checked_at,omitzero"`
	// LastScanAt is the end of the last scan, LastGoodScanAt of the last one
	// that did not fail. LastError is set when the last scan failed.
	LastScanAt     time.Time `json:"last_scan_at,omitzero"`
	LastGoodScanAt time.Time `json:"last_good_scan_at,omitzero"`
	LastError      string    `json:"last_error,omitempty"`
	// OS is what the last good scan found, for example "Debian GNU/Linux 12".
	OS        string    `json:"os,omitempty"`
	CreatedBy Actor     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Ref is the short form of the machine.
func (m Machine) Ref() MachineRef { return MachineRef{ID: m.ID, Name: m.Name} }

// MachineRef names a machine in a list of something else.
type MachineRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SetupStep is a step of "Add a machine" (CONSOLE.md section 6).
type SetupStep string

const (
	StepCredential SetupStep = "credential"
	StepHostKey    SetupStep = "host_key"
	StepCheck      SetupStep = "access_check"
	StepScan       SetupStep = "first_scan"
	StepDone       SetupStep = "done"
)

// NextStep is the step at which adding the machine goes on. It follows from
// what is stored, so the dialogue can be left and resumed at any point.
func (m Machine) NextStep() SetupStep {
	if m.Kind == AccessSSH {
		switch {
		case m.CredentialID == "":
			return StepCredential
		case m.HostKey != HostKeyApproved:
			return StepHostKey
		}
	}
	switch {
	case !m.LastGoodScanAt.IsZero():
		return StepDone
	case m.AccessCheckedAt.IsZero():
		return StepCheck
	}
	return StepScan
}

// NewMachine is the input for a new machine. For SSH: Address, Port and User.
// For a web address: URL. For an offline mount: Mount, the name of a rootfs
// entry of the configuration.
type NewMachine struct {
	Name         string
	Kind         AccessKind
	Address      string
	Port         int    // 0 means 22
	User         string // "" means DefaultSSHUser
	URL          string
	Mount        string
	CredentialID string
	Tags         []string
	Notes        string
}

// DefaultSSHUser is the account name that "Add a machine" suggests.
const DefaultSSHUser = "provaset"

// MachineChange is an edit. A nil field stays as it is. The address of a
// machine does not change: another address is another machine with another
// host key.
type MachineChange struct {
	Name         *string
	CredentialID *string
	Tags         *[]string
	Notes        *string
	Enabled      *bool
}

// MachineFilter selects machines. A zero field selects everything.
type MachineFilter struct {
	// Query matches a part of the name or the target.
	Query        string
	Kind         AccessKind
	Tag          string
	CredentialID string
	HostKey      HostKeyStatus
	Enabled      *bool
	// Problem selects by the outcome of the last scan.
	Problem MachineProblem
}

// MachineProblem says why a machine has no current answer.
type MachineProblem string

const (
	// ProblemNeverScanned: no scan of the machine was good so far.
	ProblemNeverScanned MachineProblem = "never_scanned"
	// ProblemLastFailed: the last scan failed.
	ProblemLastFailed MachineProblem = "last_failed"
)

// MachineSort is the order of a machine list.
type MachineSort string

const (
	SortMachineName     MachineSort = "name"
	SortMachineLastScan MachineSort = "last_scan"
	SortMachineCreated  MachineSort = "created"
)

// ImportLine is one line of a CSV import in the preview.
type ImportLine struct {
	// Line is the line number in the file, from 1.
	Line    int
	Input   NewMachine
	Target  string
	Problem string // empty when the line can be imported
}

// ImportPreview is what an import would do.
type ImportPreview struct {
	Lines []ImportLine
	Good  int
	Bad   int
}

// MaxImportMachines is the most lines of one import.
const MaxImportMachines = 10_000

// AccessResult is the outcome of an access check: what the console could read
// from the machine and what follows from what it could not read.
type AccessResult struct {
	CheckedAt time.Time `json:"checked_at"`
	// Error is set when the machine could not be reached or logged in to.
	Error        string              `json:"error,omitempty"`
	FactsSummary *model.FactsSummary `json:"facts_summary,omitempty"`
	Unknown      []model.UnknownFact `json:"unknown"`
	// Affected lists the detections that cannot give a full answer because
	// of an unknown fact.
	Affected []string `json:"affected"`
	// ContentVersion is the content the check planned its facts with.
	ContentVersion int64 `json:"content_version"`
}

// Machines is the inventory. Reading needs viewer, everything else operator.
// internal/console/core implements it with the Engine.
//
//console:service
type Machines interface {
	List(ctx context.Context, p Principal, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error)
	Get(ctx context.Context, p Principal, id string) (Machine, error)
	// Tags lists every tag with the number of its machines.
	Tags(ctx context.Context, p Principal) ([]TagCount, error)
	Create(ctx context.Context, p Principal, in NewMachine) (Machine, error)
	Update(ctx context.Context, p Principal, id string, in MachineChange) (Machine, error)
	// Delete removes the machine with its findings and their history. Scans
	// and reports keep its name.
	Delete(ctx context.Context, p Principal, id string) error
	// PreviewImport reads a CSV file and stores nothing. Import reads it
	// again and stores all lines, or none when one has a problem.
	PreviewImport(ctx context.Context, p Principal, csv io.Reader) (ImportPreview, error)
	Import(ctx context.Context, p Principal, csv io.Reader) (int, error)
	// CheckAccess connects once with the normal read-only collectors. It
	// makes no finding. AccessResult returns the last result.
	CheckAccess(ctx context.Context, p Principal, id string) (AccessResult, error)
	AccessResult(ctx context.Context, p Principal, id string) (AccessResult, error)
}

// TagCount is a tag with the number of machines that have it.
type TagCount struct {
	Tag      string `json:"tag"`
	Machines int    `json:"machines"`
}

// ScanMark is what a finished scan leaves on the machine.
type ScanMark struct {
	At time.Time
	// Error is empty after a good scan.
	Error string
	// OS is ignored after a failed scan.
	OS string
}

// MachineReader reads the inventory.
type MachineReader interface {
	Machine(ctx context.Context, id string) (Machine, error)
	MachineByTarget(ctx context.Context, target string) (Machine, error)
	Machines(ctx context.Context, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error)
	// SelectMachines returns the enabled machines that are named or that have
	// one of the tags, each once, by name. It is what a schedule scans.
	SelectMachines(ctx context.Context, ids, tags []string) ([]Machine, error)
	MachineTags(ctx context.Context) ([]TagCount, error)
	MachineHealth(ctx context.Context) (MachineHealth, error)
	AccessResult(ctx context.Context, machineID string) (AccessResult, error)
}

// MachineWriter changes the inventory.
type MachineWriter interface {
	// InsertMachine stores a machine with its tags. A taken target is a
	// conflict.
	InsertMachine(ctx context.Context, m Machine) error
	// UpdateMachine stores Name, CredentialID, Tags, Notes and Enabled.
	UpdateMachine(ctx context.Context, m Machine) error
	DeleteMachine(ctx context.Context, id string) error
	SetAccessResult(ctx context.Context, machineID string, r AccessResult) error
	MarkScanned(ctx context.Context, machineID string, mark ScanMark) error
}

// MachineHealth counts machines for the dashboard. The numbers cover enabled
// machines, except Disabled.
type MachineHealth struct {
	Enabled      int `json:"enabled"`
	Disabled     int `json:"disabled"`
	NeverScanned int `json:"never_scanned"`
	LastFailed   int `json:"last_failed"`
	// HostKeyPending counts machines that wait for a first approval,
	// HostKeyChanged those that showed another key than the approved one.
	HostKeyPending int `json:"host_key_pending"`
	HostKeyChanged int `json:"host_key_changed"`
}
