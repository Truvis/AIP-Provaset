package core

import (
	"context"
	"io"
	"slices"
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
	// "ssh://user@host:port", "ssh+windows://user@host:port",
	// "https://host[:port]" or "rootfs:/path". It is unique.
	Target string `json:"target"`
	// CredentialID is empty until a key was picked, and for other kinds.
	CredentialID   string   `json:"credential_id,omitempty"`
	CredentialName string   `json:"credential_name,omitempty"`
	Tags           []string `json:"tags"`
	Enabled        bool     `json:"enabled"`
	Notes          string   `json:"notes,omitempty"`
	// Importance, Internet and Owner are what people know about the machine.
	// Internet says whether it can be reached from the internet. Owner is a
	// team or a person, free text, and the owner of every finding that has
	// none of its own.
	Importance Importance `json:"importance"`
	Internet   Reach      `json:"internet"`
	Owner      string     `json:"owner,omitempty"`
	// HostKey is the state of host key approval. Always "none" for machines
	// that are not reached over SSH.
	HostKey HostKeyStatus `json:"host_key"`
	// AccessCheckedAt is when the last access check ended. The result is read
	// with Machines.AccessResult.
	AccessCheckedAt time.Time `json:"access_checked_at,omitzero"`
	// Access says how well the machine can be read, after the last scan.
	Access AccessState `json:"access"`
	// LastScanAt is the end of the last scan, LastGoodScanAt of the last one
	// that did not fail. LastError is set when the last scan failed.
	LastScanAt     time.Time `json:"last_scan_at,omitzero"`
	LastGoodScanAt time.Time `json:"last_good_scan_at,omitzero"`
	LastError      string    `json:"last_error,omitempty"`
	// Outdated is true when the last good scan is more than FreshDays ago. The
	// machine then counts as not checked. The store sets it from its clock.
	Outdated bool `json:"outdated,omitempty"`
	// OS is what the last good scan found, for example "Debian GNU/Linux 12".
	OS string `json:"os,omitempty"`
	// VersionState says how far the version data covers the machine, after
	// the last good scan. EndOfSupport is set when its release gets no
	// security fixes any more: the last day on which it did. Versions has the
	// details, and only Machines.Get and MachineReader.Machine fill it.
	VersionState VersionState `json:"version_state,omitempty"`
	EndOfSupport string       `json:"end_of_support,omitempty"`
	// SupportEnds is the last day on which the release gets security fixes, over
	// or still to come: "2028-06-30". Empty when the table of the content does
	// not have the release. Only Machines.Get fills it.
	SupportEnds string `json:"support_ends,omitempty"`
	// OldPrograms are those that ran since before an update at the last good
	// scan. Empty also when no detection looks at the programs of the machine.
	OldPrograms []OldProgram  `json:"old_programs,omitempty"`
	Versions    *VersionCheck `json:"version_check,omitempty"`
	// Containers are those that the last good scan noticed on the machine. It
	// did not look into them, so the machine was not checked in full. A count of 0
	// without a reason means that it looked and found none. Nil when nobody looked:
	// a web address, an unpacked file system, a machine that was never scanned.
	Containers *model.Containers `json:"containers,omitempty"`
	CreatedBy  Actor             `json:"created_by"`
	CreatedAt  time.Time         `json:"created_at"`
	// DisabledAt is set while the machine is not enabled.
	DisabledAt time.Time `json:"disabled_at,omitzero"`
	// RemovedAt is set when the machine was deleted. It is then in no list,
	// until the retention time is over and it is purged. Reports of a past
	// period name it.
	RemovedAt time.Time `json:"removed_at,omitzero"`
}

// Removed reports whether the machine was deleted.
func (m Machine) Removed() bool { return !m.RemovedAt.IsZero() }

// Ref is the short form of the machine.
func (m Machine) Ref() MachineRef { return MachineRef{ID: m.ID, Name: m.Name} }

// SupportContent knows how long a release gets security fixes. platform is
// written as Fix.Platform. internal/console/engine implements it.
type SupportContent interface {
	SupportEnds(platform string) string
}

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

// LetIn reports whether a login to the machine has ever worked. Until then nobody knows whether
// the commands that let Provaset in have run there.
func (m Machine) LetIn() bool {
	return !m.LastGoodScanAt.IsZero() || m.Access.Level == AccessFull || m.Access.Level == AccessReduced || len(m.Access.Facts) > 0
}

// NewMachine is the input for a new machine. For SSH: Address, Port and User.
// For a web address: URL. For an offline mount: Mount, the name of a rootfs
// entry of the configuration.
type NewMachine struct {
	Name    string     `json:"name,omitempty"`
	Kind    AccessKind `json:"kind,omitempty"`
	Address string     `json:"address,omitempty"`
	Port    int        `json:"port,omitempty"` // 0 means 22
	User    string     `json:"user,omitempty"` // "" means DefaultSSHUser
	// System says what answers over SSH. "" means SystemLinux.
	System       MachineSystem `json:"system,omitempty"`
	URL          string        `json:"url,omitempty"`
	Mount        string        `json:"mount,omitempty"`
	CredentialID string        `json:"credential_id,omitempty"`
	Tags         []string      `json:"tags,omitempty"`
	Notes        string        `json:"notes,omitempty"`
	Importance   Importance    `json:"importance,omitempty"` // "" means normal
	Internet     Reach         `json:"internet,omitempty"`   // "" means unknown
	Owner        string        `json:"owner,omitempty"`
}

// DefaultSSHUser is the account name that "Add a machine" suggests.
const DefaultSSHUser = "provaset"

// MachineChange is an edit. A nil field stays as it is. A machine can move to another address and
// keeps its history: its host key says that it is the same one. When another server answers
// there, its host key is another one too, and nothing is sent before a person has compared it.
// Address is a name or an IP address for a machine with SSH, and the whole address for the web.
type MachineChange struct {
	Name         *string     `json:"name,omitempty"`
	CredentialID *string     `json:"credential_id,omitempty"`
	Tags         *[]string   `json:"tags,omitempty"`
	Notes        *string     `json:"notes,omitempty"`
	Enabled      *bool       `json:"enabled,omitempty"`
	Importance   *Importance `json:"importance,omitempty"`
	Internet     *Reach      `json:"internet,omitempty"`
	Owner        *string     `json:"owner,omitempty"`
	Address      *string     `json:"address,omitempty"`
	User         *string     `json:"user,omitempty"`
	Port         *int        `json:"port,omitempty"`
}

// MachineBulkChange is an edit of many machines. A nil field and an empty
// list leave things as they are.
type MachineBulkChange struct {
	AddTags, RemoveTags []string
	CredentialID        *string
	Enabled             *bool
	Importance          *Importance
	Internet            *Reach
	Owner               *string
}

// Empty reports whether the change does nothing.
func (c MachineBulkChange) Empty() bool {
	return len(c.AddTags) == 0 && len(c.RemoveTags) == 0 && c.CredentialID == nil && c.Enabled == nil && c.Importance == nil && c.Internet == nil && c.Owner == nil
}

// MachineFilter selects machines. A zero field selects everything.
type MachineFilter struct {
	// Query matches a part of the name, the target or the note.
	Query        string
	Kind         AccessKind
	Tag          string
	CredentialID string
	HostKey      HostKeyStatus
	Enabled      *bool
	Importance   Importance
	Internet     Reach
	Owner        string
	// Access, ErrorKind and LostFact select by the state of the access.
	// ReadLess selects machines that lost at least one fact.
	Access    AccessLevel
	ErrorKind ErrorKind
	LostFact  string
	ReadLess  bool
	// WaitsForRestart selects machines with OldPrograms.
	WaitsForRestart bool
	// Containers selects machines on which containers run, or on which that is
	// not known.
	Containers ContainerFilter
	// Versions selects by what the version data covers, Unsupported machines
	// whose release gets no security fixes any more, or the others.
	Versions    VersionState
	Unsupported *bool
	// Removed selects deleted machines, and only these.
	Removed bool
	// Problem selects by the outcome of the last scan.
	Problem MachineProblem
	// Trouble selects by why there is no current answer: see TroubleOf. Checked
	// selects enabled machines with a good last scan, or enabled ones without.
	Trouble Trouble
	Checked *bool
	// NoOwner, NoTag and NoOS select machines about which this is not known.
	NoOwner, NoTag, NoOS bool
	// Unit is a business unit, the part of a tag behind "unit:". NoUnit selects
	// machines without one.
	Unit   string
	NoUnit bool
	// OS is the whole name of a system, as in Machine.OS.
	OS string
	// AddedWithin is a number of days.
	AddedWithin int
	// Findings selects by the worst open finding that no exception covers.
	Findings MachineFindings
}

// ContainerFilter selects machines by their containers.
type ContainerFilter string

const (
	ContainersRun      ContainerFilter = "running"
	ContainersNotKnown ContainerFilter = "unknown"
)

// ContainerFilters returns every filter.
func ContainerFilters() []ContainerFilter {
	return []ContainerFilter{ContainersRun, ContainersNotKnown}
}

// Match reports whether a machine with these containers is selected. The store
// asks the same in SQL.
func (f ContainerFilter) Match(c *model.Containers) bool {
	switch f {
	case ContainersRun:
		return c.Open() && c.Count > 0
	case ContainersNotKnown:
		return c.Open() && c.Count == 0
	}
	return true
}

// MachineFindings is the worst that is open on a machine.
type MachineFindings string

const (
	FindingsExposed   MachineFindings = "exposed"
	FindingsByVersion MachineFindings = "by_version"
	// FindingsOther: something is open, and nothing is exposed.
	FindingsOther MachineFindings = "other"
	// FindingsNone: the machine was read, and nothing is open. A machine that
	// was never read is not in it.
	FindingsNone MachineFindings = "none"
)

// MachineFindingsKinds returns every kind, the most urgent first.
func MachineFindingsKinds() []MachineFindings {
	return []MachineFindings{FindingsExposed, FindingsByVersion, FindingsOther, FindingsNone}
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
	// SortMachineFindings begins, descending, with the worst open finding, and
	// SortMachineAccess, ascending, with machines that could not be read.
	SortMachineFindings MachineSort = "findings"
	SortMachineAccess   MachineSort = "access"
)

// MachineSorts returns every order.
func MachineSorts() []MachineSort {
	return []MachineSort{SortMachineName, SortMachineLastScan, SortMachineCreated, SortMachineFindings, SortMachineAccess}
}

// ImportLine is one line of a CSV import in the preview.
type ImportLine struct {
	// Line is the line number in the file, from 1.
	Line int `json:"line"`
	// Input is what the line says, with what was filled in where it says
	// nothing.
	Input  NewMachine `json:"input"`
	Target string     `json:"target"`
	// CredentialName is the name of the key as the line has it, or of the one
	// that was filled in.
	CredentialName string `json:"credential"`
	// Problems is empty when the line can be imported. Field is the name of
	// the column.
	Problems []FieldError `json:"problems"`
}

// ImportOptions are the choices next to the file.
type ImportOptions struct {
	// CredentialID is the key for lines that name none, "" for no key.
	CredentialID string
	// Tag is added to the tags of every line. "" adds none.
	Tag string
	// SkipBad leaves lines with a problem out and stores the rest. Without it
	// one bad line stops the import. Preview ignores it and Expect.
	SkipBad bool
	// Expect is ImportPreview.Good as the person saw it. When something has
	// changed since and the number is another one, nothing is stored. 0 does
	// not check.
	Expect int
}

// ImportPreview is what an import would do.
type ImportPreview struct {
	Lines []ImportLine `json:"lines"`
	Good  int          `json:"good"`
	Bad   int          `json:"bad"`
	// Ignored are the columns that Provaset does not know.
	Ignored []string `json:"ignored"`
}

// MaxImportMachines is the most lines of one import.
const MaxImportMachines = 10_000

// AccessResult is the outcome of an access check: what the console could read
// from the machine and what follows from what it could not read. RecordAccess
// stores it together with the state of the access.
type AccessResult struct {
	CheckedAt time.Time `json:"checked_at"`
	// Error is set when the machine could not be reached or logged in to.
	Error string `json:"error,omitempty"`
	// ErrorKind is its cause, for the help that the page gives.
	ErrorKind    ErrorKind           `json:"error_kind,omitempty"`
	FactsSummary *model.FactsSummary `json:"facts_summary,omitempty"`
	// Unknown is everything that could not be read. An access check asks for
	// every fact that the content knows, a scan only for those that matter on
	// the machine. Needed are the names of those that a scan would ask for
	// too: these count when RecordAccess compares with the last scan.
	Unknown []model.UnknownFact `json:"unknown"`
	Needed  []string            `json:"needed"`
	// Affected lists the detections that cannot give a full answer because
	// of an unknown fact.
	Affected []string `json:"affected"`
	// ContentVersion is the content the check planned its facts with.
	ContentVersion int64 `json:"content_version"`
	// Sources are the lines of the table on the page /machines/{id}/access:
	// what was read and what was not, with a short result of each.
	Sources []AccessSource `json:"sources"`
}

// Machines is the inventory. Reading needs viewer, everything else operator.
// internal/console/core implements it with the Engine.
//
//console:service
type Machines interface {
	List(ctx context.Context, p Principal, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error)
	Get(ctx context.Context, p Principal, id string) (Machine, error)
	// Count counts the machines of a filter, in groups that are sorted by name.
	// With GroupNothing there is one group, also when nothing matches. A
	// machine with two tags is in two groups of GroupTag.
	Count(ctx context.Context, p Principal, f MachineFilter, by MachineGrouping) ([]MachineCount, error)
	// Neighbours are the machines before and after one in the list that has
	// this filter and this order, and its place there.
	Neighbours(ctx context.Context, p Principal, id string, f MachineFilter, sort MachineSort, order Order) (Neighbours, error)
	// Export writes the machines that match, one on each line, and returns
	// their number. There is no limit.
	Export(ctx context.Context, p Principal, f MachineFilter, opts ExportOptions, w io.Writer) (int, error)
	// NextScans lists the schedules that take the machine, the next run first.
	// A viewer may know it too.
	NextScans(ctx context.Context, p Principal, id string) ([]PlannedScan, error)
	// Limits says what the configuration sets for the way to the machines.
	Limits(ctx context.Context, p Principal) (MachineLimits, error)
	// Tags lists every tag with the number of its machines.
	Tags(ctx context.Context, p Principal) ([]TagCount, error)
	Create(ctx context.Context, p Principal, in NewMachine) (Machine, error)
	Update(ctx context.Context, p Principal, id string, in MachineChange) (Machine, error)
	// Mounts lists the names of the offline mounts of the configuration, for
	// NewMachine.Mount. Needs operator.
	Mounts(ctx context.Context, p Principal) ([]string, error)
	// Health counts machines by what is wrong with them. Needs viewer.
	Health(ctx context.Context, p Principal) (MachineHealth, error)
	// Preview says what a selection covers, before something is done to it.
	// Needs viewer.
	Preview(ctx context.Context, p Principal, sel MachineSelection) (MachinePreview, error)
	// Delete hides machines and ends their findings with the reason "machine
	// removed". The history stays until the retention time is over. The
	// addresses are free again at once. reason goes into the audit log. The
	// machines are deleted one after the other: after an error the number says
	// how many are gone.
	Delete(ctx context.Context, p Principal, sel MachineSelection, reason string) (int, error)
	// ChangeMany edits a selection and returns the number of machines that are
	// different now. A key is given to the SSH machines of the selection only.
	// Many machines are changed in parts: after an error the number says how
	// many are done.
	ChangeMany(ctx context.Context, p Principal, sel MachineSelection, change MachineBulkChange) (int, error)
	// PreviewImport reads a CSV file and stores nothing. Import reads it again
	// and stores the machines in one transaction, or none when a line has a
	// problem and opts does not leave such lines out. The host keys are then
	// fetched in the background.
	PreviewImport(ctx context.Context, p Principal, csv io.Reader, opts ImportOptions) (ImportPreview, error)
	Import(ctx context.Context, p Principal, csv io.Reader, opts ImportOptions) (int, error)
	// CreateMany adds machines that are reached over SSH, all of them or none,
	// for example those that a discovery found.
	CreateMany(ctx context.Context, p Principal, in []NewMachine) (int, error)
	// CheckAccess connects once with the normal read-only collectors. It
	// makes no finding. AccessResult returns the last result.
	CheckAccess(ctx context.Context, p Principal, id string) (AccessResult, error)
	AccessResult(ctx context.Context, p Principal, id string) (AccessResult, error)
	// Services is what the last good scan saw listen and run, with the open findings
	// of the packages that it comes from. A port or a program without a known package
	// says why.
	Services(ctx context.Context, p Principal, id string) (MachineServices, error)
	// WithoutData lists the installed packages that no version data is about.
	WithoutData(ctx context.Context, p Principal) (PackageGaps, error)
	// Access is the page /access: machines that cannot be read, or are read
	// less well than before, by cause. The machines of a cause come from List.
	Access(ctx context.Context, p Principal) (AccessOverview, error)
	// CheckAccessMany repeats the access check for a selection, as a scan of
	// the kind "access" that can be watched and cancelled like any other.
	CheckAccessMany(ctx context.Context, p Principal, sel MachineSelection) (Scan, error)
	// AcknowledgeAccess says that the lost facts of machines are meant to be
	// unreadable. They no longer count as lost.
	AcknowledgeAccess(ctx context.Context, p Principal, sel MachineSelection) (int, error)
}

// MachinePreview is the page between a selection of machines and its effect.
type MachinePreview struct {
	Machines int `json:"machines"`
	// Enabled are switched on. SSH are reached over SSH: only they can have a
	// key.
	Enabled int `json:"enabled"`
	SSH     int `json:"ssh"`
	// OpenFindings end when the machines are deleted. Findings under an
	// exception are not in it.
	OpenFindings FindingTotal `json:"open_findings"`
	// Examples are the first MaxPreviewRows machines by name.
	Examples []Machine `json:"examples"`
}

// TagCount is a tag with the number of machines that have it.
type TagCount struct {
	Tag      string `json:"tag"`
	Machines int    `json:"machines"`
}

// ScanMark is what a finished scan leaves on the machine.
type ScanMark struct {
	At time.Time
	// ScanID is the scan. Findings that it saw refer to it through the machine.
	ScanID string
	// Error is empty after a good scan.
	Error string
	// OS is ignored after a failed scan.
	OS string
	// Access is the state that NextAccess returned.
	Access AccessState
	// Versions is what the version data covers, OldPrograms what runs since
	// before an update, Containers what runs in containers, Services what listens and
	// runs. They are ignored after a failed scan.
	Versions    VersionCheck
	OldPrograms []OldProgram
	Containers  *model.Containers
	Services    *MachineServices
}

// MachineReader reads the inventory.
type MachineReader interface {
	// Inventory is what was installed at the last good scan, nil when nobody
	// knows.
	Inventory(ctx context.Context, machineID string) (*Inventory, error)
	// InstalledPackages returns the installed binary packages that an update
	// replaces, on one machine or, with "", on all machines with an open
	// finding that it ends. Empty when nobody knows.
	InstalledPackages(ctx context.Context, fix Fix, machineID string) ([]string, error)
	// Machine returns a deleted machine too, with RemovedAt set. The other
	// queries do not, unless the filter asks for it.
	Machine(ctx context.Context, id string) (Machine, error)
	MachineByTarget(ctx context.Context, target string) (Machine, error)
	Machines(ctx context.Context, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error)
	// CountMachines counts as Machines.Count, MachineNeighbours finds the
	// machines beside one in the list that Machines makes.
	CountMachines(ctx context.Context, f MachineFilter, by MachineGrouping) ([]MachineCount, error)
	MachineNeighbours(ctx context.Context, id string, f MachineFilter, sort MachineSort, order Order) (Neighbours, error)
	// SelectMachines returns the enabled machines that are named or that have
	// one of the tags, each once, by name. It is what a schedule scans.
	SelectMachines(ctx context.Context, ids, tags []string) ([]Machine, error)
	// SelectedMachines returns the machines of a selection by name, disabled
	// ones too.
	SelectedMachines(ctx context.Context, sel MachineSelection) ([]Machine, error)
	MachineTags(ctx context.Context) ([]TagCount, error)
	MachineHealth(ctx context.Context) (MachineHealth, error)
	// MachineMarks returns a mark for every machine that is switched on, by
	// name.
	MachineMarks(ctx context.Context) ([]MachineMark, error)
	AccessResult(ctx context.Context, machineID string) (AccessResult, error)
}

// MachineWriter changes the inventory. A deleted machine is not found by any
// of these.
type MachineWriter interface {
	// InsertMachine stores a machine with its tags. A taken target is a
	// conflict.
	InsertMachine(ctx context.Context, m Machine) error
	// UpdateMachine stores Name, CredentialID, Tags, Notes, Enabled,
	// Importance, Internet and Owner. A change of importance, reach or tags
	// also changes target dates and exceptions of the findings that depend on
	// them.
	// UpdateMachine stores what MachineChange has, and with it the target.
	UpdateMachine(ctx context.Context, m Machine, by Actor, at time.Time) error
	// RemoveMachine hides a machine, ends its findings, their spans and their
	// exceptions, takes it out of its schedules, cancels what waits in the
	// queue and forgets which key it used.
	RemoveMachine(ctx context.Context, id string, by Actor, at time.Time) error
	// ReplaceMachine removes a machine and inserts another one with the same
	// target, which takes its place in the schedules. It is for a machine
	// that was rebuilt and starts a new history.
	ReplaceMachine(ctx context.Context, oldID string, m Machine, by Actor, at time.Time) error
	// PurgeMachines deletes machines that were removed before t, with their
	// findings and the history of these. Scans and reports keep the name.
	PurgeMachines(ctx context.Context, before time.Time) (int, error)
	SetAccessResult(ctx context.Context, machineID string, r AccessResult) error
	// SaveInventory keeps what is installed, after SaveFindings, because it
	// also notes the packages behind each update that has open findings. Nil
	// means that the packages could not be read, and forgets them.
	SaveInventory(ctx context.Context, machineID string, inv *Inventory) error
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
	// ReadLess counts machines that were read less well than before.
	ReadLess int `json:"read_less"`
	// NotChecked counts machines without a current answer, for whatever
	// reason: see TroubleOf.
	NotChecked int `json:"not_checked"`
	// NotCompared counts machines with a current answer that says nothing: see
	// VersionState.Blind.
	NotCompared int `json:"not_compared"`
	// NoVersionData counts machines whose system has no version data,
	// PartVersionData those with something that could not be compared, and
	// Unsupported those on a release without security fixes. A machine can be
	// in the last one and in one of the others.
	NoVersionData   int `json:"no_version_data"`
	PartVersionData int `json:"part_version_data"`
	// UnreadPackages counts machines whose list of packages or release could
	// not be read, UndecidedWeb web addresses whose server did not show every
	// detection a version.
	UnreadPackages int `json:"unread_packages"`
	UndecidedWeb   int `json:"undecided_web"`
	Unsupported    int `json:"unsupported"`
	// WaitForRestart counts machines on which something runs since before an
	// update.
	WaitForRestart int `json:"wait_for_restart"`
	// WithContainers counts machines on which containers run that nobody looked
	// into, ContainersNotKnown those of which nobody knows whether any run.
	WithContainers     int `json:"with_containers"`
	ContainersNotKnown int `json:"containers_not_known"`
	// NewestScanAt is the latest time of a last scan. One that is still to come was
	// written by a clock that ran ahead.
	NewestScanAt time.Time `json:"newest_scan_at,omitzero"`
}

// CheckMachineDetails checks what people say about a machine and fills the
// defaults.
func CheckMachineDetails(importance *Importance, internet *Reach, owner *string) error {
	var p Problems
	if importance != nil {
		if *importance == "" {
			*importance = ImportanceNormal
		}
		if !slices.Contains(Importances(), *importance) {
			p.Addf("importance", "The importance is low, normal or high.")
		}
	}
	if internet != nil {
		if *internet == "" {
			*internet = ReachUnknown
		}
		if !slices.Contains(Reaches(), *internet) {
			p.Addf("internet", "Reachable from the internet is yes, no or unknown.")
		}
	}
	p.Add(checkOwner(owner))
	return p.Err()
}

// VersionText says in one sentence what the version data leaves open on the
// machine, "" when nothing.
func (m Machine) VersionText() string {
	return VersionCheck{State: m.VersionState, EndOfSupport: m.EndOfSupport, Platform: m.OS, Web: m.Kind == AccessWeb}.Text()
}
