# Console internals (v0.1)

How the packages of the web console fit together: the Go interfaces between them, who implements what, how the parts are wired, and the decisions that were made where `docs/CONSOLE.md` is silent. `CONSOLE.md` stays the contract for behaviour. This file is the contract between packages.

The code comments of `internal/console/core` have the rules of every method. `go doc ./internal/console/core Machines` prints them.

## 1. State of the build

Built and tested: `internal/brand`, `internal/console` (configuration, start, run, orderly end, certificate, `init`, `check-config`, `backup`, `health`), `internal/console/store` (all tables and queries), `internal/console/core` (types, interfaces, roles, errors, and the rules that need nothing but data: finding life cycle, spans, access, exceptions, target dates, fixes, filters) and `internal/console/web` (route table, checks, rendering, static files). The scanner has the hooks of section 9.1.

Also built and tested: `internal/console/vault`, `internal/console/auth`, and in `core` the dialer and the services for SSH keys, host keys, machines and the audit log, with the subcommands `reset-password` and `rotate-master-key`.

Also built and tested: `internal/console/engine` (queue, runner, content, schedules, retention) and in `core` the services for scans, findings and fixes, exceptions, due dates, saved filters, the overview with trend and search, and the review workspace. Section 10.2 has what they decide.

Also built and tested: `internal/console/report`, `internal/console/notify` and `internal/console/discover`. Section 10.3 has what they decide.

Also built and tested: in `web` every handler of the pages, all forms and the JSON API with `docs/openapi.yaml`. `TestEveryRoute` in `internal/console` calls every route with real services. `lab/console_e2e` does the same with the real binary and machines in containers.

**Not built: the templates, styles and scripts of the pages.** A page without a template answers `not_implemented`. Section 12 is for the people who build them. No service and no method of a service answers `not_implemented`, except where the configuration switches a part off: discovery, notifications and the review workspace. `TestNoMethodIsLeftUnimplemented` holds that.

## 2. Packages

```
internal/tools/consolestubs   writes core/unimplemented.go and section 4 of this file
internal/brand                name and versions. Imports internal/model
internal/qr                   QR codes for one-time codes, made in the process. Standard library only
internal/console/core         types, interfaces, rules, and the services that need nothing but the store and other interfaces.
                              Imports internal/model, the standard library and golang.org/x/crypto/ssh (format of keys)
internal/console/store        implements core.Store. Imports core
internal/console/vault        implements core.Vault. Imports core
internal/console/auth         implements Setup, Auth, Users, Tokens. Imports core and internal/qr
internal/console/engine       Engine, Content, Schedules, Keeper. Imports core, internal/scan, collect, content, eval, probe, vercmp
internal/console/report       Reports: collects the data, stores the frozen document, makes every format from it. Imports core
  report/frozen               the frozen document and its types
  report/metrics              time to fix, percentiles
  report/page                 the sections of a report as blocks, the same for every format that people read. custom.go has the parts of a custom report
  report/htmlout, pdfout      two writers. pdfout is the only package that imports folio
  report/docxout, pptxout, mdout  Word, PowerPoint and Markdown
  report/ooxml                the ZIP archive of XML parts that Word and PowerPoint read
  report/draw                 charts and bars as SVG and PNG, and the widths of letters. The only package that imports x/image
  report/lists                the tables for CSV, XLSX and the evidence pack
  report/fonts                fonts with their licences
internal/console/discover     Discoveries. Imports core
internal/console/notify       Notifier, Destinations. Imports core
internal/console/web          router, pages, JSON API. Imports core
internal/console              configuration and wiring. The only package that imports all of the above
```

Everything may import `core`. The other packages do not import each other: what one needs from another it gets as a `core` interface. A package has its own `Options` struct and never reads `console.Config`, which it cannot import.

Types that cross a package border live in `core`, one file per area. Each area file has the types, the service interface that pages and API call, and the storage interfaces (`...Reader`, `...Writer`) that `store` implements.

## 3. Who implements what

| Interface | Implemented in | Notes |
| --- | --- | --- |
| `Store`, `Reader`, `Tx` | `store` | Built. No other package writes SQL |
| `Vault` | `vault` | Built. `vault.Open` refuses a master key that is not the one of the database. Formats: section 9.2 |
| `Setup`, `Auth`, `Users`, `Tokens` | `auth` | Built. `auth.New` makes all four |
| `Credentials`, `HostKeys`, `Audit`, `Machines` | `core` | Built. `Credentials.Use` and `HostKeys.Verify` are for the engine. `HostKeyWorker` fetches the host keys of imported machines. `NewAccountSetup` makes the commands for a machine |
| `Scans`, `Findings`, `Exceptions`, `Targets`, `SavedFilters`, `Reviews`, `Dashboard` | `core` | Built. Everything that starts a scan goes through `QueueScan`, which writes the queue into the store, and calls `Engine.Wake` after the transaction. `Reviews` gets lint, tests and evaluation as functions, because `core` does not import the scan engine |
| `Dialer` (twice: for machines and for notices) | `core` | `NewDialer(NetworkPolicy{...})` in `network.go`. The rule is `NetworkPolicy.Check`. `Addresses` resolves a name and returns what may be dialled |
| `Engine`, `Content`, `Schedules` | `engine` | Built: `New`, `NewContent`, `NewSchedules`. All three are workers too, and `NewKeeper` makes the one for retention and `Exceptions.Sweep` |
| `ActiveContent` | `engine` | `Content` implements it: the active version of a detection without running its tests |
| `Reports` | `report` | Built: `report.New`. Worker: makes queued and planned reports, deletes old ones |
| `Discoveries` | `discover` | Built: `discover.New`. Worker: runs queued discoveries, one at a time |
| `Notifier`, `Destinations` | `notify` | Built: `notify.New` makes both. Worker: sends deliveries |
| `Worker` | every package with a loop | Added to `parts.workers` in `wire.go` |
| Pages and JSON API | `web` | Section 6 |

Services that live in `core` take `core.Store`, not `*store.Store`. Put them in files named `svc_<area>.go`.

An implementation embeds the matching `core.Unimplemented...` type. A method that is added to the interface later then answers `not_implemented` instead of breaking the build:

```go
type Service struct {
	core.UnimplementedMachines
	store  core.Store
	engine core.Engine
}
```

### 3.1 Rules for every service method

1. The first line checks the role: `if err := p.Require(core.RoleOperator); err != nil { return ..., err }`. Actions of section 5 "Fresh proof of identity" also call `p.RequireProof(now)`. The router has checked both. Two places must agree.
2. Input is checked with `core.Invalidf("field", ...)`. The field name is the name in the form and in the API.
3. The change and its audit entry go into one `Update`: `tx.AddAudit(ctx, p.Entry(now, "machine.create", core.Object{...}))`. A notice goes into the same transaction through `Notifier.Notify`.
4. Nothing slow runs inside `Update`: no network, no password hash, no scan. There is one writer.
5. A form shows every problem at once (decision U5). Collect them with `core.Problems`, which makes one `*core.Error` with a list, and read them with `FieldErrors()`. The checks of an input that need nothing but the input are methods in `core` and do that already: `WorkChange.Check`, `NewException.Check`, `TargetPolicy.Check`, `Cadence.Check`, `SavedFilter.Check`, `FindingSelection.Check`, `CheckMachineDetails`, `CheckDisplayName`. Call them, do not write them again.
6. An error for a user is a `*core.Error`. Every other error becomes "Something went wrong inside the console", with the cause in the log only.

To change an interface: edit the area file, run `go generate ./internal/console/core`, and commit the code, `unimplemented.go` and this file together. `TestStubsAreUpToDate` fails otherwise.

## 4. The interfaces

<!-- interfaces: written by go generate ./internal/console/core -->

`access.go`:

```go
type AccessReader interface {
	AccessOverview(ctx context.Context) (AccessOverview, error)
}

type AccessWriter interface {
	SetAccess(ctx context.Context, machineID string, s AccessState) error
	AcknowledgeAccess(ctx context.Context, machineID string, at time.Time) error
}
```

`audit.go`:

```go
type Audit interface {
	List(ctx context.Context, p Principal, f AuditFilter, page Page) (List[AuditEntry], error)
	Count(ctx context.Context, p Principal, f AuditFilter) (int, error)
	Export(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error
	Record(ctx context.Context, e AuditEntry) error
}

type AuditReader interface {
	AuditEntries(ctx context.Context, f AuditFilter, page Page) (List[AuditEntry], error)
	CountAudit(ctx context.Context, f AuditFilter) (int, error)
}

type AuditWriter interface {
	AddAudit(ctx context.Context, e AuditEntry) error
	PurgeAudit(ctx context.Context, before time.Time) (int, error)
}
```

`auth.go`:

```go
type Setup interface {
	Needed(ctx context.Context) (bool, error)
	Begin(ctx context.Context) (string, error)
	CreateAdmin(ctx context.Context, in SetupRequest, c Client) (SignIn, error)
}

type Auth interface {
	Login(ctx context.Context, name, password string, c Client) (SignIn, error)
	LoginCode(ctx context.Context, p Principal, code string, c Client) (SignIn, error)
	Logout(ctx context.Context, p Principal) error
	SignOutEverywhere(ctx context.Context, p Principal) error
	Account(ctx context.Context, p Principal) (Account, error)
	Sessions(ctx context.Context, p Principal) ([]SessionInfo, error)
	EndSession(ctx context.Context, p Principal, id string) error
	Session(ctx context.Context, value string, c Client, extend bool) (Principal, error)
	Token(ctx context.Context, value string, c Client) (Principal, error)
	Prove(ctx context.Context, p Principal, password string) (Principal, error)
	ChangePassword(ctx context.Context, p Principal, current, next string, c Client) (SignIn, error)
	BeginTOTP(ctx context.Context, p Principal) (TOTPEnrolment, error)
	ConfirmTOTP(ctx context.Context, p Principal, code string) ([]string, error)
	DisableTOTP(ctx context.Context, p Principal) error
	NewRecoveryCodes(ctx context.Context, p Principal) ([]string, error)
}

type SessionReader interface {
	Session(ctx context.Context, hash [32]byte) (Session, error)
	SessionsOfUser(ctx context.Context, userID string) ([]Session, error)
}

type SessionWriter interface {
	InsertSession(ctx context.Context, s Session) error
	TouchSession(ctx context.Context, hash [32]byte, at time.Time) error
	SetSessionProof(ctx context.Context, hash [32]byte, at time.Time) error
	DeleteSession(ctx context.Context, hash [32]byte) error
	DeleteSessionsOfUser(ctx context.Context, userID string) (int, error)
	DeleteOldSessions(ctx context.Context, now, idleSince time.Time) (int, error)
}

type Tokens interface {
	List(ctx context.Context, p Principal, page Page) (List[APIToken], error)
	Create(ctx context.Context, p Principal, in NewToken) (APIToken, string, error)
	Revoke(ctx context.Context, p Principal, id string) error
}

type TokenReader interface {
	APIToken(ctx context.Context, id string) (APIToken, error)
	APITokenByHash(ctx context.Context, hash [32]byte) (APIToken, error)
	APITokens(ctx context.Context, page Page) (List[APIToken], error)
}

type TokenWriter interface {
	InsertAPIToken(ctx context.Context, t APIToken, hash [32]byte) error
	TouchAPIToken(ctx context.Context, id string, at time.Time, from string) error
	RevokeAPIToken(ctx context.Context, id string, at time.Time) error
}
```

`content.go`:

```go
type Content interface {
	Status(ctx context.Context, p Principal) (ContentStatus, error)
	Pull(ctx context.Context, p Principal) (ContentStatus, error)
	Versions(ctx context.Context, p Principal, page Page) (List[ContentVersion], error)
	Detections(ctx context.Context, p Principal, f DetectionFilter, page Page) (List[DetectionRow], error)
	Counts(ctx context.Context, p Principal, f DetectionFilter) (DetectionCounts, error)
	Words(ctx context.Context, p Principal) (DetectionWords, error)
	Coverage(ctx context.Context, p Principal) (Coverage, error)
	Detection(ctx context.Context, p Principal, id string) (DetectionDetail, error)
}

type ContentReader interface {
	ContentVersions(ctx context.Context, page Page) (List[ContentVersion], error)
	Systems(ctx context.Context) ([]SystemMachines, error)
	OpenDetections(ctx context.Context) (map[string]int, error)
	MachinesWith(ctx context.Context, f func(detectionID string) bool) (int, error)
	OpenBySystem(ctx context.Context, detectionID string) (map[string]int, error)
}

type ContentWriter interface {
	AddContentVersion(ctx context.Context, v ContentVersion) error
	CountContentEffect(ctx context.Context, version int64, opened, retired int) error
}
```

`credential.go`:

```go
type Credentials interface {
	List(ctx context.Context, p Principal, page Page) (List[Credential], error)
	Get(ctx context.Context, p Principal, id string) (Credential, error)
	Generate(ctx context.Context, p Principal, name string) (Credential, error)
	Import(ctx context.Context, p Principal, in ImportedKey) (Credential, error)
	Delete(ctx context.Context, p Principal, id string) error
	Use(ctx context.Context, p Principal, id string, f func(privateKey, passphrase []byte) error) error
}

type CredentialReader interface {
	Credential(ctx context.Context, id string) (Credential, error)
	Credentials(ctx context.Context, page Page) (List[Credential], error)
	CredentialSecret(ctx context.Context, id string) (CredentialSecret, error)
	MachinesUsing(ctx context.Context, id string, limit int) ([]MachineRef, error)
}

type CredentialWriter interface {
	InsertCredential(ctx context.Context, c Credential, secret CredentialSecret) error
	TouchCredential(ctx context.Context, id string, at time.Time) error
	DeleteCredential(ctx context.Context, id string) error
}
```

`dashboard.go`:

```go
type Dashboard interface {
	Overview(ctx context.Context, p Principal) (Overview, error)
	Trend(ctx context.Context, p Principal, f SpanFilter, from, to Day) ([]TrendPoint, error)
	Search(ctx context.Context, p Principal, text string) (SearchResult, error)
}

type SearchReader interface {
	Search(ctx context.Context, text string) (SearchResult, error)
}
```

`discovery.go`:

```go
type Discoveries interface {
	Networks(ctx context.Context, p Principal) ([]string, error)
	List(ctx context.Context, p Principal, page Page) (List[Discovery], error)
	Get(ctx context.Context, p Principal, id string) (Discovery, error)
	Hosts(ctx context.Context, p Principal, id string, page Page) (List[DiscoveredHost], error)
	Start(ctx context.Context, p Principal, in NewDiscovery) (Discovery, error)
	Cancel(ctx context.Context, p Principal, id string) error
}

type DiscoveryReader interface {
	Discovery(ctx context.Context, id string) (Discovery, error)
	Discoveries(ctx context.Context, page Page) (List[Discovery], error)
	DiscoveredHosts(ctx context.Context, discoveryID string, page Page) (List[DiscoveredHost], error)
}

type DiscoveryWriter interface {
	InsertDiscovery(ctx context.Context, d Discovery) error
	UpdateDiscovery(ctx context.Context, d Discovery) error
	AddDiscoveredHosts(ctx context.Context, hosts []DiscoveredHost) error
	InterruptDiscoveries(ctx context.Context, at time.Time) (int, error)
}
```

`engine.go`:

```go
type Engine interface {
	Wake()
	CancelScan(scanID string)
	Phases(ctx context.Context, scanID string) (map[int]ScanPhase, error)
	FetchHostKey(ctx context.Context, m Machine) (HostKey, error)
	CheckAccess(ctx context.Context, m Machine) (AccessResult, error)
	CollectFacts(ctx context.Context, m Machine, det *model.Detection) (*model.Facts, error)
}

type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Allowed(addr netip.Addr) error
}

type Worker interface {
	Name() string
	Run(ctx context.Context) error
}

type Preparer interface {
	Prepare(ctx context.Context) error
}
```

`exception.go`:

```go
type Exceptions interface {
	List(ctx context.Context, p Principal, f ExceptionFilter, page Page) (List[Exception], error)
	Get(ctx context.Context, p Principal, id string) (Exception, error)
	Covered(ctx context.Context, p Principal, id string, page Page) (List[CoveredFinding], error)
	Create(ctx context.Context, p Principal, in NewException) (made []Exception, findings int, err error)
	Extend(ctx context.Context, p Principal, ids []string, reason string, expires time.Time) error
	Revoke(ctx context.Context, p Principal, ids []string) error
	Sweep(ctx context.Context, p Principal) (int, error)
}

type ExceptionReader interface {
	Exception(ctx context.Context, id string) (Exception, error)
	Exceptions(ctx context.Context, f ExceptionFilter, page Page) (List[Exception], error)
	CoveredFindings(ctx context.Context, exceptionID string, page Page) (List[CoveredFinding], error)
}

type ExceptionWriter interface {
	InsertException(ctx context.Context, x Exception) (int, error)
	ExtendException(ctx context.Context, id string, e ExceptionExtension) error
	EndException(ctx context.Context, id string, reason EndReason, by Actor, at time.Time) error
	EndExpiredExceptions(ctx context.Context, now time.Time, by Actor) (int, error)
}
```

`filter.go`:

```go
type SavedFilters interface {
	List(ctx context.Context, p Principal, page FilterPage) ([]SavedFilter, error)
	Save(ctx context.Context, p Principal, in SavedFilter) (SavedFilter, error)
	Delete(ctx context.Context, p Principal, id string) error
}

type SavedFilterReader interface {
	SavedFilter(ctx context.Context, id string) (SavedFilter, error)
	SavedFilters(ctx context.Context, userID string, page FilterPage) ([]SavedFilter, error)
}

type SavedFilterWriter interface {
	SaveFilter(ctx context.Context, f SavedFilter) error
	DeleteFilter(ctx context.Context, id string) error
}
```

`finding.go`:

```go
type Findings interface {
	List(ctx context.Context, p Principal, f FindingFilter, sort FindingSort, order Order, page Page) (List[Finding], error)
	ByDetection(ctx context.Context, p Principal, f FindingFilter, page Page) (List[DetectionGroup], error)
	ByMachine(ctx context.Context, p Principal, f FindingFilter, page Page) (List[MachineGroup], error)
	First(ctx context.Context, p Principal, f FindingFilter, by FindingGroup, ids []string, each int) (map[string][]Finding, error)
	Fixes(ctx context.Context, p Principal, f FindingFilter, page Page) (List[FixGroup], error)
	Fix(ctx context.Context, p Principal, key string) (FixGroup, error)
	Count(ctx context.Context, p Principal, f FindingFilter) ([]FindingCount, error)
	Total(ctx context.Context, p Principal, f FindingFilter) (FindingTotal, error)
	Get(ctx context.Context, p Principal, id string) (FindingDetail, error)
	Neighbours(ctx context.Context, p Principal, id string, f FindingFilter, sort FindingSort, order Order) (Neighbours, error)
	History(ctx context.Context, p Principal, id string, page Page) (List[FindingEvent], error)
	Owners(ctx context.Context, p Principal) ([]string, error)
	Preview(ctx context.Context, p Principal, sel FindingSelection) (SelectionPreview, error)
	Change(ctx context.Context, p Principal, sel FindingSelection, change WorkChange) (int, error)
	CheckAgain(ctx context.Context, p Principal, sel FindingSelection) (Scan, error)
	Export(ctx context.Context, p Principal, f FindingFilter, opts ExportOptions, w io.Writer) (int, error)
}

type FindingReader interface {
	Finding(ctx context.Context, id string) (Finding, error)
	FindingResult(ctx context.Context, id string) (*model.Finding, error)
	Findings(ctx context.Context, f FindingFilter, sort FindingSort, order Order, page Page) (List[Finding], error)
	FindingsByDetection(ctx context.Context, f FindingFilter, page Page) (List[DetectionGroup], error)
	FindingsByMachine(ctx context.Context, f FindingFilter, page Page) (List[MachineGroup], error)
	FindingsByFix(ctx context.Context, f FindingFilter, page Page) (List[FixGroup], error)
	FirstFindings(ctx context.Context, f FindingFilter, by FindingGroup, ids []string, each int) (map[string][]Finding, error)
	CountFindings(ctx context.Context, f FindingFilter) ([]FindingCount, error)
	TotalFindings(ctx context.Context, f FindingFilter, limit int) (FindingTotal, error)
	FindingNeighbours(ctx context.Context, id string, f FindingFilter, sort FindingSort, order Order) (Neighbours, error)
	SelectionMachines(ctx context.Context, sel FindingSelection) ([]MachineRef, error)
	PreviewSelection(ctx context.Context, sel FindingSelection) (SelectionPreview, error)
	SelectedFindings(ctx context.Context, sel FindingSelection) ([]string, error)
	OpenByDetection(ctx context.Context, detectionIDs []string) (map[string]int, error)
	Owners(ctx context.Context) ([]string, error)
	FindingsOfMachine(ctx context.Context, machineID string) (map[string]Finding, error)
	EarlierFindings(ctx context.Context, machineID string) ([]EarlierFinding, error)
	FindingsOn(ctx context.Context, machineID string, detectionIDs []string) (map[string]Finding, error)
	FindingEvents(ctx context.Context, findingID string, page Page) (List[FindingEvent], error)
	FindingChanges(ctx context.Context, f ChangeFilter, page Page) (List[FindingChangeRow], error)
	VersionSums(ctx context.Context, machineID string) ([]VersionSum, error)
	FixedVersions(ctx context.Context) (map[string][]string, error)
}

type FindingWriter interface {
	SaveFindings(ctx context.Context, changes []FindingChange, by Actor) error
	SweepResults(ctx context.Context) (int, error)
	ChangeWork(ctx context.Context, sel FindingSelection, change WorkChange, by Actor, at time.Time) (int, error)
}
```

`hostkey.go`:

```go
type HostKeys interface {
	List(ctx context.Context, p Principal, machineID string) ([]HostKey, error)
	Get(ctx context.Context, p Principal, keyID string) (HostKey, error)
	Waiting(ctx context.Context, p Principal, page Page) (List[HostKey], error)
	Fetch(ctx context.Context, p Principal, machineID string) (HostKey, error)
	ApproveFirst(ctx context.Context, p Principal, in FirstApproval) (int, error)
	ApproveChanged(ctx context.Context, p Principal, keyID string, in ChangedKey) (machineID string, err error)
	Compare(ctx context.Context, p Principal, keyID, text string) ([]HostKey, error)
	Reject(ctx context.Context, p Principal, keyID string) error
	Verify(ctx context.Context, p Principal, machineID, keyType string, key []byte) error
}

type HostKeyReader interface {
	HostKey(ctx context.Context, id string) (HostKey, error)
	HostKeysOf(ctx context.Context, machineID string) ([]HostKey, error)
	WaitingHostKeys(ctx context.Context, page Page) (List[HostKey], error)
}

type HostKeyWriter interface {
	SeeHostKey(ctx context.Context, k HostKey) (HostKey, bool, error)
	DecideHostKey(ctx context.Context, id string, state HostKeyState, reason string, by Actor, at time.Time) error
	CompareHostKey(ctx context.Context, id string, c KeyComparison) error
}
```

`machine.go`:

```go
type Machines interface {
	List(ctx context.Context, p Principal, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error)
	Get(ctx context.Context, p Principal, id string) (Machine, error)
	Tags(ctx context.Context, p Principal) ([]TagCount, error)
	Create(ctx context.Context, p Principal, in NewMachine) (Machine, error)
	Update(ctx context.Context, p Principal, id string, in MachineChange) (Machine, error)
	Mounts(ctx context.Context, p Principal) ([]string, error)
	Strip(ctx context.Context, p Principal) (MachineStrip, error)
	Health(ctx context.Context, p Principal) (MachineHealth, error)
	Preview(ctx context.Context, p Principal, sel MachineSelection) (MachinePreview, error)
	Delete(ctx context.Context, p Principal, sel MachineSelection, reason string) (int, error)
	ChangeMany(ctx context.Context, p Principal, sel MachineSelection, change MachineBulkChange) (int, error)
	PreviewImport(ctx context.Context, p Principal, csv io.Reader, opts ImportOptions) (ImportPreview, error)
	Import(ctx context.Context, p Principal, csv io.Reader, opts ImportOptions) (int, error)
	CreateMany(ctx context.Context, p Principal, in []NewMachine) (int, error)
	CheckAccess(ctx context.Context, p Principal, id string) (AccessResult, error)
	AccessResult(ctx context.Context, p Principal, id string) (AccessResult, error)
	Access(ctx context.Context, p Principal) (AccessOverview, error)
	CheckAccessMany(ctx context.Context, p Principal, sel MachineSelection) (Scan, error)
	AcknowledgeAccess(ctx context.Context, p Principal, sel MachineSelection) (int, error)
}

type MachineReader interface {
	Inventory(ctx context.Context, machineID string) (*Inventory, error)
	InstalledPackages(ctx context.Context, fix Fix, machineID string) ([]string, error)
	Machine(ctx context.Context, id string) (Machine, error)
	MachineByTarget(ctx context.Context, target string) (Machine, error)
	Machines(ctx context.Context, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error)
	SelectMachines(ctx context.Context, ids, tags []string) ([]Machine, error)
	SelectedMachines(ctx context.Context, sel MachineSelection) ([]Machine, error)
	MachineTags(ctx context.Context) ([]TagCount, error)
	MachineHealth(ctx context.Context) (MachineHealth, error)
	MachinesNow(ctx context.Context, limit int) ([]MachineNow, error)
	AccessResult(ctx context.Context, machineID string) (AccessResult, error)
}

type MachineWriter interface {
	InsertMachine(ctx context.Context, m Machine) error
	UpdateMachine(ctx context.Context, m Machine, by Actor, at time.Time) error
	RemoveMachine(ctx context.Context, id string, by Actor, at time.Time) error
	ReplaceMachine(ctx context.Context, oldID string, m Machine, by Actor, at time.Time) error
	PurgeMachines(ctx context.Context, before time.Time) (int, error)
	SetAccessResult(ctx context.Context, machineID string, r AccessResult) error
	SaveInventory(ctx context.Context, machineID string, inv *Inventory) error
	MarkScanned(ctx context.Context, machineID string, mark ScanMark) error
}
```

`notify.go`:

```go
type Destinations interface {
	List(ctx context.Context, p Principal, page Page) (List[Destination], error)
	Get(ctx context.Context, p Principal, id string) (Destination, error)
	Save(ctx context.Context, p Principal, in DestinationInput) (Destination, error)
	Delete(ctx context.Context, p Principal, id string) error
	Test(ctx context.Context, p Principal, id string) (Delivery, error)
	Resend(ctx context.Context, p Principal, deliveryID string) (Delivery, error)
	Deliveries(ctx context.Context, p Principal, destinationID string, page Page) (List[Delivery], error)
}

type Notifier interface {
	Notify(ctx context.Context, tx Tx, n Notice) error
}

type DestinationReader interface {
	Destination(ctx context.Context, id string) (Destination, error)
	Destinations(ctx context.Context, page Page) (List[Destination], error)
	DestinationSecret(ctx context.Context, id string) (Sealed, error)
	SubscribedDestinations(ctx context.Context, kind NoticeKind) ([]Destination, error)
	Delivery(ctx context.Context, id string) (Delivery, error)
	Deliveries(ctx context.Context, destinationID string, page Page) (List[Delivery], error)
	DueDeliveries(ctx context.Context, now time.Time, limit int) ([]Delivery, error)
}

type DestinationWriter interface {
	SaveDestination(ctx context.Context, d Destination, secret Sealed) error
	DeleteDestination(ctx context.Context, id string) error
	InsertDelivery(ctx context.Context, d Delivery) error
	UpdateDelivery(ctx context.Context, d Delivery) error
	DeleteOldDeliveries(ctx context.Context, before time.Time) (int, error)
}
```

`report.go`:

```go
type Reports interface {
	List(ctx context.Context, p Principal, page Page) (List[Report], error)
	Get(ctx context.Context, p Principal, id string) (Report, error)
	Create(ctx context.Context, p Principal, def ReportDefinition) ([]Report, error)
	Download(ctx context.Context, p Principal, id string, format ReportFormat, w io.Writer) (ReportFile, error)
	Keep(ctx context.Context, p Principal, id string, keep bool) error
	Delete(ctx context.Context, p Principal, id string) error
	Templates(ctx context.Context, p Principal, page Page) (List[ReportTemplate], error)
	Template(ctx context.Context, p Principal, id string) (ReportTemplate, error)
	SaveTemplate(ctx context.Context, p Principal, in ReportTemplate) (ReportTemplate, error)
	DeleteTemplate(ctx context.Context, p Principal, id string) error
	CopyTemplate(ctx context.Context, p Principal, id, name string) (ReportTemplate, error)
	PreviewSize(ctx context.Context, p Principal, def ReportDefinition) (ReportSize, error)
	Basket(ctx context.Context, p Principal) (ReportBasket, error)
	AddToBasket(ctx context.Context, p Principal, in BasketInput) (int, error)
	RemoveFromBasket(ctx context.Context, p Principal, kind BasketKind, refs []string) (int, error)
	SaveLogo(ctx context.Context, p Principal, data []byte) (ReportLogo, error)
	Logo(ctx context.Context, p Principal, id string) (data []byte, contentType string, err error)
	Brands(ctx context.Context, p Principal, page Page) (List[Brand], error)
	Brand(ctx context.Context, p Principal, id string) (Brand, error)
	BrandLogo(ctx context.Context, p Principal, id string) (data []byte, contentType string, err error)
	SaveBrand(ctx context.Context, p Principal, in BrandInput) (Brand, error)
	DeleteBrand(ctx context.Context, p Principal, id string) error
	Plans(ctx context.Context, p Principal, page Page) (List[ReportPlan], error)
	Plan(ctx context.Context, p Principal, id string) (ReportPlan, error)
	SavePlan(ctx context.Context, p Principal, in ReportPlan) (ReportPlan, error)
	RunPlan(ctx context.Context, p Principal, id string) ([]Report, error)
	DeletePlan(ctx context.Context, p Principal, id string) error
	Destinations(ctx context.Context, p Principal) ([]DestinationRef, error)
	Settings(ctx context.Context, p Principal) (ReportSettings, error)
	SaveSettings(ctx context.Context, p Principal, in ReportSettings) error
}

type ReportReader interface {
	Report(ctx context.Context, id string) (Report, error)
	Reports(ctx context.Context, page Page) (List[Report], error)
	ReportDocument(ctx context.Context, id string) ([]byte, error)
	ReportFile(ctx context.Context, id string, format ReportFormat) (ReportFile, []byte, error)
	ReportTemplate(ctx context.Context, id string) (ReportTemplate, error)
	ReportTemplates(ctx context.Context, page Page) (List[ReportTemplate], error)
	Brand(ctx context.Context, id string) (Brand, error)
	Brands(ctx context.Context, page Page) (List[Brand], error)
	BrandLogo(ctx context.Context, id string) (data []byte, contentType string, err error)
	ReportPlan(ctx context.Context, id string) (ReportPlan, error)
	ReportPlans(ctx context.Context, page Page) (List[ReportPlan], error)
	DueReportPlans(ctx context.Context, now time.Time) ([]ReportPlan, error)
	PlansAfterSchedule(ctx context.Context, scheduleID string) ([]ReportPlan, error)
	BasketItems(ctx context.Context, userID string) ([]BasketItem, error)
	ReportLogo(ctx context.Context, id string) (data []byte, l ReportLogo, err error)
}

type ReportWriter interface {
	InsertReport(ctx context.Context, r Report) error
	ClaimReport(ctx context.Context) (r Report, ok bool, err error)
	FinishReport(ctx context.Context, id string, data ReportData, at time.Time) error
	AddReportFile(ctx context.Context, id string, f RenderedFile) error
	FailReport(ctx context.Context, id, reason string, at time.Time) error
	RequeueReports(ctx context.Context) (int, error)
	KeepReport(ctx context.Context, id string, keep bool) error
	DeleteReport(ctx context.Context, id string) error
	DeleteExpiredReports(ctx context.Context, now time.Time) (int, error)
	SaveReportTemplate(ctx context.Context, t ReportTemplate) error
	DeleteReportTemplate(ctx context.Context, id string) error
	SaveBrand(ctx context.Context, b Brand, logo []byte) error
	DeleteBrand(ctx context.Context, id string) error
	SaveReportPlan(ctx context.Context, p ReportPlan) error
	SetReportPlanRun(ctx context.Context, id string, ranAt, next time.Time) error
	DeleteReportPlan(ctx context.Context, id string) error
	AddBasketItems(ctx context.Context, userID string, kind BasketKind, refs []string, at time.Time) (int, error)
	DeleteBasketItems(ctx context.Context, userID string, kind BasketKind, refs []string) (int, error)
	InsertReportLogo(ctx context.Context, l ReportLogo, data []byte) error
	PurgeReportExtras(ctx context.Context, baskets, logos time.Time) (int, error)
}
```

`review.go`:

```go
type Reviews interface {
	List(ctx context.Context, p Principal) ([]ReviewItem, error)
	Get(ctx context.Context, p Principal, detectionID string) (ReviewDetail, error)
	Evaluate(ctx context.Context, p Principal, detectionID, machineID string) (*model.Finding, error)
	Decide(ctx context.Context, p Principal, in ReviewInput) (Review, error)
	History(ctx context.Context, p Principal, page Page) (List[Review], error)
}

type ReviewReader interface {
	Reviews(ctx context.Context, detectionID string, page Page) (List[Review], error)
	ApprovedFiles(ctx context.Context) (map[string][]string, error)
}

type ReviewWriter interface {
	InsertReview(ctx context.Context, r Review) error
}
```

`scan.go`:

```go
type Scans interface {
	List(ctx context.Context, p Principal, f ScanFilter, page Page) (List[Scan], error)
	Get(ctx context.Context, p Principal, id string) (Scan, error)
	Targets(ctx context.Context, p Principal, id string, states []TargetState, page Page) (List[ScanTarget], error)
	Progress(ctx context.Context, p Principal, id string) (ScanProgress, error)
	Changes(ctx context.Context, p Principal, id string, kinds []EventKind, page Page) (ScanChanges, error)
	Report(ctx context.Context, p Principal, id string, w io.Writer) error
	Start(ctx context.Context, p Principal, in NewScan) (Scan, error)
	Cancel(ctx context.Context, p Principal, id string) error
}

type ScanReader interface {
	Scan(ctx context.Context, id string) (Scan, error)
	Scans(ctx context.Context, f ScanFilter, page Page) (List[Scan], error)
	ScanTargets(ctx context.Context, scanID string, states []TargetState, page Page) (List[ScanTarget], error)
	CountScanTargets(ctx context.Context, scanID string) (map[TargetState]int, error)
	ScanMarks(ctx context.Context, scanID string) (string, error)
	ScanChanges(ctx context.Context, scanID string, kinds []EventKind, page Page) (ScanChanges, error)
	ScansToClose(ctx context.Context, limit int) ([]Scan, error)
	ScanReport(ctx context.Context, scanID string) ([]byte, error)
	LastGoodScan(ctx context.Context, machineID string) (*GoodScan, error)
	DetectionSet(ctx context.Context, name string) (DetectionSet, error)
}

type ScanWriter interface {
	InsertScan(ctx context.Context, s Scan, targets []ScanTarget) error
	UpdateScan(ctx context.Context, s Scan) error
	ClaimScanTarget(ctx context.Context, at time.Time) (t ScanTarget, ok bool, err error)
	CloseScan(ctx context.Context, scanID string) error
	UpdateScanTarget(ctx context.Context, t ScanTarget) error
	CancelQueuedTargets(ctx context.Context, scanID string, at time.Time) (int, error)
	SkipLateTargets(ctx context.Context, now time.Time) (map[string]int, error)
	SaveDetectionSet(ctx context.Context, set DetectionSet) (string, error)
	InterruptScans(ctx context.Context, at time.Time) (int, error)
	SaveScanReport(ctx context.Context, scanID string, packed []byte) error
	DeleteScanReports(ctx context.Context, before time.Time) (int, error)
}
```

`schedule.go`:

```go
type Schedules interface {
	List(ctx context.Context, p Principal, page Page) (List[Schedule], error)
	Get(ctx context.Context, p Principal, id string) (Schedule, error)
	Create(ctx context.Context, p Principal, in ScheduleInput) (Schedule, error)
	Update(ctx context.Context, p Principal, id string, in ScheduleInput) (Schedule, error)
	Delete(ctx context.Context, p Principal, id string) error
	RunNow(ctx context.Context, p Principal, id string) (Scan, error)
}

type ScheduleReader interface {
	Schedule(ctx context.Context, id string) (Schedule, error)
	Schedules(ctx context.Context, page Page) (List[Schedule], error)
	DueSchedules(ctx context.Context, now time.Time) ([]Schedule, error)
	ScheduleBusy(ctx context.Context, id string) (bool, error)
}

type ScheduleWriter interface {
	InsertSchedule(ctx context.Context, s Schedule) error
	UpdateSchedule(ctx context.Context, s Schedule) error
	SetScheduleRun(ctx context.Context, id string, ranAt, next time.Time, scanID string) error
	SkipScheduleRun(ctx context.Context, id string, at, next time.Time, reason string) error
	DeleteSchedule(ctx context.Context, id string) error
}
```

`settings.go`:

```go
type SettingReader interface {
	Setting(ctx context.Context, key string) (Setting, error)
}

type SettingWriter interface {
	SetSetting(ctx context.Context, s Setting) error
	DeleteSetting(ctx context.Context, key string) error
}
```

`span.go`:

```go
type SpanReader interface {
	SpansOf(ctx context.Context, findingID string) ([]FindingSpan, error)
	Trend(ctx context.Context, f SpanFilter, from, to Day, fresh int) ([]TrendPoint, error)
	Episodes(ctx context.Context, f EpisodeFilter, page Page) (List[Episode], error)
}

type SpanWriter interface {
	RebuildSpans(ctx context.Context) (int, error)
}
```

`store.go`:

```go
type Store interface {
	View(ctx context.Context, f func(Reader) error) error
	Update(ctx context.Context, f func(Tx) error) error
}
```

`svc_findings.go`:

```go
type ActiveContent interface {
	ActiveDetection(id string) *model.Detection
}
```

`svc_machines.go`:

```go
type Addresses interface {
	Addresses(ctx context.Context, host string) ([]netip.Addr, error)
}
```

`table.go`:

```go
type TableWriter interface {
	Row(cells ...any) error
	Close() error
}
```

`target.go`:

```go
type Targets interface {
	Preview(ctx context.Context, p Principal, rules []TargetRule, off bool) (TargetPreview, error)
	Current(ctx context.Context, p Principal) (TargetPolicy, error)
	History(ctx context.Context, p Principal, page Page) (List[TargetPolicy], error)
	Set(ctx context.Context, p Principal, rules []TargetRule, off bool) (TargetPolicy, int, error)
}

type TargetReader interface {
	TargetPolicy(ctx context.Context) (TargetPolicy, error)
	TargetPolicies(ctx context.Context, page Page) (List[TargetPolicy], error)
	PreviewTargetPolicy(ctx context.Context, p TargetPolicy) (TargetPreview, error)
}

type TargetWriter interface {
	InsertTargetPolicy(ctx context.Context, p TargetPolicy) (TargetPolicy, int, error)
}
```

`user.go`:

```go
type Users interface {
	List(ctx context.Context, p Principal, page Page) (List[User], error)
	Get(ctx context.Context, p Principal, id string) (User, error)
	Create(ctx context.Context, p Principal, in NewUser) (User, string, error)
	Update(ctx context.Context, p Principal, id string, in UserChange) (User, error)
	Delete(ctx context.Context, p Principal, id string) error
	ResetPassword(ctx context.Context, p Principal, user string) (string, error)
	ResetTOTP(ctx context.Context, p Principal, user string) error
	Sessions(ctx context.Context, p Principal, id string) ([]SessionInfo, error)
	EndSessions(ctx context.Context, p Principal, id, sessionID string) error
}

type UserReader interface {
	User(ctx context.Context, id string) (User, error)
	UserAuth(ctx context.Context, id string) (UserAuth, error)
	UserAuthByName(ctx context.Context, name string) (UserAuth, error)
	Users(ctx context.Context, page Page) (List[User], error)
	CountUsers(ctx context.Context) (int, error)
	CountEnabledAdmins(ctx context.Context) (int, error)
}

type UserWriter interface {
	InsertUser(ctx context.Context, u UserAuth) error
	UpdateUser(ctx context.Context, u User) error
	SetPassword(ctx context.Context, id, hash string, mustChange bool, at time.Time) error
	UpgradePasswordHash(ctx context.Context, id, hash string) error
	SetTOTP(ctx context.Context, id string, secret Sealed, step int64) error
	AcceptTOTPStep(ctx context.Context, id string, step int64) (bool, error)
	SetRecoveryCodes(ctx context.Context, id string, hashes []string) error
	UseRecoveryCode(ctx context.Context, id, hash string) (bool, error)
	SetLastLogin(ctx context.Context, id string, at time.Time) error
	DeleteUser(ctx context.Context, id string) error
}
```

`vault.go`:

```go
type Vault interface {
	Seal(ctx context.Context, ref SecretRef, plaintext []byte) (Sealed, error)
	Open(ctx context.Context, ref SecretRef, sealed Sealed) ([]byte, error)
	Rotate(ctx context.Context, s Store, newKeyFile string) (int, error)
}

type SecretWriter interface {
	WalkSecrets(ctx context.Context, f func(ref SecretRef, sealed Sealed) (Sealed, error)) (int, error)
}
```

<!-- end of interfaces -->

`Reader` embeds all `...Reader` interfaces, and `Tx` embeds `Reader` and all `...Writer` interfaces. `Services` is a struct with one field per service. `NewUnimplementedServices` fills it.

## 5. Wiring and life of the process

`console.New(ctx, cfg, opts)` does this, in this order:

1. `cfg.CheckEnvironment()`: the master key file, the trust directory, certificates, directories. A problem stops the start.
2. It makes `data_dir` (0700) and takes `console.lock` in it. A second console on the same directory is refused.
3. `store.Open`: brings the schema up to date in one transaction.
4. `wire()` in `internal/console/wire.go`: builds the services and workers. The function has one numbered step per package, with what each step gets.
5. The certificate, then `web.New`, which checks the route table and parses the templates.

`Run(ctx)` listens, prints the notices (address, fingerprint, setup token) to standard error, starts the workers in the order of `parts.workers` and serves. When `ctx` ends:

1. No new connections. Requests in progress get 4 seconds.
2. The workers stop one after the other, the last started first. All together get 5 seconds. Docker kills a container 10 seconds after `docker stop`.
3. `Run` returns, and the caller closes the store.

A worker that returns or panics before the end stops the console with an error. A part that is silently missing is worse than a restart. A worker contains the panics of single jobs itself.

A worker that implements `core.Preparer` is prepared before the web server takes a request and before any worker runs. The engine marks there what was left over by the process before. If it did so later, it would interrupt a scan that somebody has just started.

`HostKeys` needs the engine (`FetchHostKey`), and the engine needs `HostKeys` (`Verify`). Build the core service first and give it the engine with a setter, in `wire.go` and nowhere else.

| Package | Gets from the configuration |
| --- | --- |
| `vault` | `MasterKeyFile` |
| `auth` | `Auth.IdleLimit`, `Auth.AbsoluteLimit`, `Auth.RequireTOTP`, and the host of `Server.PublicURL` as the name in an authenticator app |
| `engine` | `Content`, `Scan`, the paths of `Mounts`, `Retention.ScanReports`, `Retention.Audit` |
| `core` services | `Mounts` (Machines), `ReviewDir` (Reviews) |
| `report` | `Retention.Reports`. Notices carry a path, and `notify` puts `Server.PublicURL` in front |
| `discover` | `Network.Discovery` |
| `notify` | `Server.PublicURL` for links, and whether `Network.Notification` is empty: then every destination says that notifications are off |

## 6. Web

### 6.1 A request

The steps are in the package comment of `internal/console/web`: observe, security headers, peer address, Host header, cross-site check, router, `admit` (setup, session or token, role, proof), body limit, handler. No handler can skip one.

### 6.2 Adding a page

The routes and their handlers exist. Section 12 says how to build the pages from them. For a new page:

1. Write the type of its data and its handler in `pages_<area>.go`: `func (s *Server) machines(w http.ResponseWriter, r *Request) error`. A form is a struct with `form:"name"` tags, read with `readForm`.
2. Add the page to `pageTypes` in `pages.go`. `Render` refuses data of another type.
3. Add the line of the table in `routes_<area>.go`, with `Handler`, `Page` and `Form`.
4. Write `templates/pages/<name>.html`. It defines `{{define "content"}}`. The frame is `templates/base.html`, shared pieces go to `templates/partials/`.
5. End with `s.Render(w, r, http.StatusOK, "<name>", "Title", data)`, or after a change with `done(w, r, "/machines/"+m.ID, "machine_saved", 1)`, which goes to the next page and says there once what happened.
6. Call the route in `TestEveryRoute` in `internal/console`. It fails for a route that no test calls. Then write the examples and the reference again (section 12.1).

A form that has a problem renders its own page again with `s.again`: everything that was typed, every problem, and status 400, 409, 429, 501 or 503. Other errors are returned: `not_found`, `forbidden` and the rest become an error page. When a service names a field otherwise than the form does, the tag `also:"address"` of the form field says so.

API handlers live in `api.go`. They return what they send, and `s.answer` writes it. The line of the table has a `Doc` with a summary, the parameters and the Go types of body and answer: `docs/openapi.yaml` is made from it with `go test ./internal/console/web -run TestOpenAPI -update`. `Request` has `Principal`, `Client`, `Now`, `ID`, `Page()`, `PathID()`, `PathFix()` for `{key}` and `PathFormat()` for `{format}`.

**Filters.** The query of a list is `core.ParseFindingFilter(q, core.PageParameters()...)` or `core.ParseMachineFilter`, and a link to a list is made with the matching `Encode` function. Saved filters, reports, the API and "select all that match" use the same text. An unknown name or value is an error of code `invalid`: a mistyped filter must not show everything.

**Verdicts.** Show `Finding.Shown()`, not `Finding.Verdict`. An exposed finding from version data is "Exposed by version" (decision U1): `core.ExposedByVersion` is a value of filters, numbers, groups and trends next to the verdicts of the engine, and "exposed" leaves these findings out everywhere. `core.ShownVerdicts()` lists them for a filter.

**Bulk actions.** A form sends either `ids` (at most `core.MaxSelection`) or the query of the list. Both become a `core.FindingSelection` or `core.MachineSelection`. `POST /findings/selection` and `POST /machines/selection` render the page that names number and effect (`Findings.Preview`) and change nothing. An exception for a selection is offered only when `SelectionPreview.Detections` is 1 (decision U2).

**A page never hides its filter.** `/findings` without a state shows open findings, and the data of the page then says `state=open`, so every link, export and "select all that match" of the page means the same rows. A saved filter of that page gets the state too. The API has no such rule: a list without a state has every state.

A new or changed route also changes `testdata/routes.txt`: `go test ./internal/console/web -run TestRouteTable -update`. That file is the place to review who may do what. `TestAuthorizationMatrix` then checks the behaviour of every line with every role, without a session, with an expired one and with tokens. `TestRolesOfSection5` holds the table against the sentences of the contract, so a new area needs a line there too. A route that needs no session must also be added to `openRoutes`.

`NotBuilt()` lists routes without a handler and pages without a template.

### 6.3 Rules for templates, scripts and styles

`TestSourcesKeepTheRules` checks the ones marked with *.

- No inline script, inline style, `style=` or `on...=` attribute.* The Content Security Policy blocks them.
- No address of another host in `src`, `<link>`, `url()`, `@import` or `fetch()`.*
- No `template.HTML` or a relative of it in this package, no `innerHTML`, `insertAdjacentHTML`, `document.write` or `eval` in scripts.* Use `textContent`.
- Text from a machine or from content goes through `visible`: `{{visible .Finding.Title 200}}`. A URL from content becomes a link only through `link`.
- Names of verdicts, states and causes come from `verdict`, `status`, `resolution`, `cause`, `work`, `fixkind`, `exception`, `endreason`, `access` and `errorkind`. Reports and mails use the same functions in `core/labels.go`.
- Static files are addressed with `{{asset "app.css"}}`. Allowed types: css, js, svg, png, ico, woff2, txt.

Template functions: `asset`, `visible`, `link`, `datetime`, `machinetime` and the names above. The data of a template is a `View`: `.Data` is what the handler passed, `.Principal`, `.Can "admin"`, `.Path`, `.Title`, `.Now`, `.RequestID`, `.Product`, `.Version`.

### 6.4 Errors

| Code | HTTP | On a page |
| --- | --- | --- |
| `invalid` | 400 | error page (a form shows it itself) |
| `not_found` | 404 | error page |
| `method_not_allowed` | 405 | error page, with an `Allow` header |
| `conflict` | 409 | error page |
| `unauthenticated` | 401 | redirect to `/login?next=...` |
| `code_required` | 401 | redirect to `/login/code` |
| `account_incomplete` | 403 | redirect to `/account` |
| `forbidden` | 403 | error page, and an entry in the audit log |
| `proof_required` | 403 | redirect to `/reauth?next=...` |
| `too_large` | 413 | error page |
| `too_many_requests` | 429 | error page, with `Retry-After` |
| `internal` | 500 | error page with the number of the request |
| `not_implemented` | 501 | error page |
| `unavailable`, `setup_required` | 503 | error page, or redirect to `/setup` |

The API answers `{"error": {"code": "...", "message": "...", "field": "...", "fields": [{"field": "...", "message": "..."}]}}`. `field` is always there and empty when the problem is not about one field. `fields` has every problem of an input, the first one included, and is an empty list for other errors. A wrong Host header is status 421 with code `invalid`.

`next` is only followed through `SafeNext`, which accepts paths of this console.

## 7. Store

```go
s, err := store.Open(ctx, cfg.DatabaseFile(), store.Options{Now: now, Compare: vercmp.Compare})
err = s.View(ctx, func(r core.Reader) error { ... })   // one snapshot, cannot write
err = s.Update(ctx, func(tx core.Tx) error { ... })    // commits when it returns nil
err = store.Backup(ctx, path, dest)                    // while the console runs
```

- WAL mode, foreign keys, busy timeout 10 s, `synchronous=FULL`, STRICT tables. One connection writes and eight read.
- Every list takes a `core.Page` and returns a `core.List` with an opaque cursor. The cursor holds the sort key of the last row, so deep pages cost the same as the first one. A cursor fits one list and one sort order. Another use is an error with field `cursor`.
- Times are stored in milliseconds. `0` means never.
- A migration is a file `NNNN_name.sql` in `internal/console/store/migrations`, numbered without a gap. All missing ones run in one transaction, so a failed upgrade leaves the old database. Each is stored with its SHA-256. **Until the first release** a change of `0001_initial.sql` is fine, and it makes development databases of older builds unusable: the message says so. After the first release a migration is never edited.
- A column that ends in `_sealed` holds a secret. It must be in `sealedColumns`, which a test compares with the schema, or a rotation of the master key would lose it.
- The audit log and the reviews cannot be changed or deleted, except audit entries whose retention time is over (`PurgeAudit`), and the history of a finding and the versions of the target policy cannot be changed. Triggers in the database refuse it.
- **The findings of version data are thousands per machine and nearly alike.** Three things keep them small and quick (section 7.2):
  - The scanner result of a version finding is stored in two parts (`core/result.go`). The shape is what all flaws of one package on one machine share, a row of `finding_shapes`. The text is what the feed says about the flaw, a column of `detections`. `FindingResult` puts them together, to the last field. A result that cannot be taken apart without a loss, and every result of a detection, is kept whole. `SweepResults` deletes shapes that nothing uses.
  - The snapshots in the history are rows of `snapshots`, stored once each.
  - `last_seen_at` 0 with `last_scan` empty means: the last good scan of the machine saw it. A scan that says the same as before then writes the machine and no finding. `ApplyScan` sets `FindingChange.Seen`, and `MarkScanned` with the same time has to follow in the same transaction.
- Partial unique indexes refuse a second running scan of one machine, a second exception for the same thing, a second span of one finding that lasts, and a second machine with one address.
- **`SaveFindings` writes the row, the history, the spans, the scanner result and the exceptions of a finding together.** There is no way to write an event without its spans. `RebuildSpans` computes all spans again from the events; a test does that after every history it plays.
- **Deleted machines** (`removed_at`) are in no list and no count, and nothing can change them. `Machine(id)` still returns one, with `RemovedAt` set: a service that gets such a machine answers "not found". Their findings have the stored state `removed`.
- `findings.seq`, `machines.seq` and `scans.seq` are small numbers for joins and indexes. They never leave the store except inside a cursor. Detections, packages and fixes have tables of their own, and a finding holds their numbers. A text is looked for in these small tables and not in the findings.
- **Findings are read in two steps.** The indexes `findings_open` and `findings_closed` hold every column that a filter looks at. The query names the index (`INDEXED BY`), takes the numbers of the page from it, and only then reads the rows. A new filter field on findings needs its column in these indexes, or the list becomes slow when the filter matches little.
- **Shown verdict, priority, known exploited, reviewed and the kind of exception are also one number**, `facet` (`store/facets.go`). The tables check it against the columns. The order of the verdicts is part of it, and the order of `core.Causes()` is part of `finding_spans.begins`: a new cause goes to the end, a new verdict needs a migration.
- Groups and counts of open findings use smaller indexes in the order of the group. A look at `EXPLAIN QUERY PLAN` shows `COVERING INDEX` and no `TEMP B-TREE` for the inner query when that works.
- **No page may read all open findings.** Seven tables have the numbers of the open ones: `open_by_machine`, `open_by_fix`, `open_by_detection`, `open_by_machine_fix`, `open_fix_versions`, `open_fix_detections` and `open_by_package`. `openNumbers` in `store/numbers.go` finds the smallest that can answer a filter and corrects it for the two things that are in none of them: exceptions that ran out a moment ago, and findings with an owner of their own. The list of updates, the groups, the counts and the total come from there. A list by urgency or priority asks them first which keys there are, and then reads the first rows of each from the index (`quickList`).
- **A write of many findings goes past the triggers.** `writeFindings` sets the row `findings_bulk`, writes with one JSON argument per statement, and adds up the numbers itself. The triggers do nothing meanwhile. The tests compare all tables of numbers with a count after every test.
- **Four more hold numbers of closed findings and spans**: `closed_in_all`, `closed_by_machine`, `closed_by_detection` and `span_days`. Triggers on `findings` and `finding_spans` keep them, in the same transaction, and nothing else writes them. They can be computed again from the rows at any time. `newStore` in the tests compares them with a count at the end of every test. A trend of some machines and a filter for anything but state, verdict, priority, flags and machines do not use them.
- **The driver parses a statement every time**, also a prepared one, and its cost per value grows with their number. Write many rows with `rows` in `query.go`, or with one JSON argument and `json_each`.

To add a query: add the method to the `Reader` or `Writer` of its area file, implement it on `*tx`, add a test in `store/areas_test.go` or `store/history_test.go`, and when it is a list also to `webPages` in `store/size_test.go`.

### 7.1 Times with 500 machines, 50,000 open and 500,000 closed findings

```
PROVASET_TIMING=1 go test ./internal/console/store -run TestPageTimes -v -timeout 60m
PROVASET_TIMING=/path/to/keep.db go test ...   # fills the file once and uses it again
```

The first command fills a database of 1.4 GB in about 7 minutes. Then the test measures 49 pages, each with all the queries that it needs: alone, and with ten people while a scan writes one machine after the other. The ten people open pages in random order, forty times each, once without any pause and once with a second to look at each page. A page that takes 300 ms or more at the 95th percentile fails the test. The test says how many cores other programs used, and that number decides what the result is worth.

Results of 25 December 2026 in milliseconds, on the build machine with 4 cores. Other programs used 0.0 cores while ten readers worked without a pause, and 2.4 cores while ten people worked with one. The database had been filled by an earlier build of the same day and brought to this schema by a script.

| Page | Alone, 50% | Alone, 95% | Ten readers without a pause, 50% | 95% | Ten people with a pause, 50% | 95% |
| --- | --- | --- | --- | --- | --- | --- |
| dashboard | 29 | 33 | 94 | 122 | 68 | 103 |
| trend of 90 days | 18 | 28 | 86 | 114 | 52 | 78 |
| trend of 90 days, every verdict | 22 | 30 | 95 | 132 | 59 | 100 |
| trend of 90 days, one tag | 18 | 30 | 56 | 99 | 46 | 76 |
| fixes | 24 | 28 | 74 | 108 | 56 | 96 |
| fixes, one tag | 11 | 13 | 65 | 88 | 22 | 60 |
| fix, its findings and machines | 18 | 26 | 65 | 97 | 44 | 73 |
| findings, with the numbers of the filter bar | 8 | 10 | 33 | 67 | 22 | 40 |
| findings open, by priority | 12 | 17 | 49 | 71 | 31 | 67 |
| findings open, by target date | 14 | 15 | 50 | 72 | 33 | 55 |
| findings open, by first seen | 12 | 13 | 44 | 74 | 26 | 45 |
| findings open, by last seen | 12 | 20 | 44 | 74 | 25 | 56 |
| findings open, by detection | 2 | 3 | 21 | 37 | 6 | 18 |
| findings open, by machine | 2 | 3 | 16 | 35 | 6 | 12 |
| findings accepted | 5 | 5 | 34 | 52 | 14 | 33 |
| findings overdue | 8 | 11 | 40 | 65 | 20 | 36 |
| findings open, one owner, in progress | 11 | 13 | 51 | 73 | 28 | 52 |
| findings open, exposed, critical, KEV | 14 | 22 | 52 | 74 | 36 | 66 |
| findings open, one tag | 3 | 4 | 22 | 38 | 7 | 24 |
| findings open, text | 19 | 21 | 63 | 86 | 49 | 75 |
| findings every state, text that hits nothing | 13 | 15 | 36 | 59 | 29 | 50 |
| findings every state, by urgency | 2 | 3 | 18 | 29 | 5 | 13 |
| findings every state, by machine | 3 | 4 | 21 | 39 | 8 | 15 |
| findings resolved, last first | 2 | 3 | 18 | 28 | 5 | 21 |
| findings resolved in 90 days, by priority | 3 | 4 | 22 | 41 | 7 | 21 |
| findings resolved, by priority | 2 | 2 | 16 | 39 | 4 | 14 |
| findings resolved, one tag, KEV, critical | 24 | 25 | 94 | 124 | 60 | 80 |
| findings resolved, text | 51 | 74 | 167 | 193 | 130 | 178 |
| findings every state, one machine | 4 | 5 | 38 | 60 | 10 | 32 |
| findings every state, one detection | 3 | 3 | 22 | 58 | 8 | 17 |
| findings grouped by detection | 21 | 23 | 90 | 116 | 44 | 63 |
| findings grouped by machine | 12 | 12 | 57 | 84 | 26 | 39 |
| resolved findings grouped by detection | 20 | 21 | 81 | 108 | 44 | 72 |
| resolved findings of one tag grouped by detection | 25 | 30 | 107 | 137 | 60 | 95 |
| findings of every state grouped by machine | 24 | 28 | 103 | 131 | 54 | 80 |
| numbers of every state | 6 | 8 | 21 | 35 | 16 | 33 |
| numbers of every state, one tag | 9 | 12 | 52 | 77 | 21 | 33 |
| changes of 30 days | 3 | 3 | 20 | 34 | 8 | 16 |
| closed episodes of 30 days | 1 | 2 | 15 | 42 | 3 | 18 |
| exceptions | 2 | 3 | 26 | 42 | 7 | 15 |
| machines | 2 | 2 | 18 | 37 | 4 | 12 |
| machines, tag and text | 2 | 2 | 20 | 38 | 6 | 17 |
| access | 1 | 1 | 10 | 33 | 1 | 5 |
| scans | 1 | 2 | 12 | 25 | 2 | 16 |
| scans of one machine | 2 | 3 | 18 | 29 | 5 | 17 |
| search box, a CVE | 7 | 11 | 25 | 50 | 17 | 33 |
| search box, a package | 11 | 12 | 30 | 55 | 25 | 45 |
| owners, for the filter | 6 | 7 | 44 | 72 | 18 | 35 |
| audit log | 22 | 24 | 48 | 65 | 44 | 63 |

What to know about these numbers:

- **CONSOLE.md section 14 holds**: every page is under 300 ms at the 95th percentile, the slowest at 193 ms ("findings resolved, text"). That was with all four cores free. In runs of the same day with nearly the same code, in which other programs used 0.8 to 1.7 cores, one to four pages took between 300 and 370 ms. With 3 cores in use by others, nearly every page was slower than the limit. Ten readers without a pause use every core there is.
- With a second between two pages there was no such problem in any run in which other programs left more than one core.
- A page costs 12 ms of processor time on average. The first version of these queries cost several times as much.
- The scan writes the result of one machine in 50 to 130 ms of processor time. It holds up no reader, and it gets slower itself when all cores are busy.
- The driver takes a lock for every row that SQLite sorts, and readers wait for each other there. A query that sorts tens of thousands of rows is quick alone and slow in company. Let an index give the order, or count in Go (`eachNumber` in `store/spans.go`).

Other work, in processor time, measured before the last changes to the indexes: a new target policy for 50,000 open findings 0.9 s, a new owner for 5,000 findings 1.4 s and for 45,000 findings 13 s, deleting a machine 0.2 s, computing all spans again 45 s. With the race detector the driver, which is C translated to Go, is about 30 times slower.

### 7.2 Times with version data: 500 machines, 2.7 million open findings

```
PROVASET_FEED_TIMING=/path/to/keep.db go test ./internal/console/store -run TestFeedTimes -v -timeout 120m
PROVASET_FEED_MACHINES=20 ...   # fewer machines
PROVASET_FEED_ALONE=1 ...       # without the ten people
```

The test invents 500 machines on 6 releases with 2,510 to 15,910 findings each, 2,756,080 in all, and writes them the way the engine does. The database has 2.2 GB, 830 bytes for a finding with its history and its result. Results of 25 December 2026 in milliseconds on 4 cores. **Other programs used 3 of the 4 cores** during the part with ten people, so these numbers are worse than what a machine of its own would show.

| Page | Alone, 50% | Alone, 95% | Ten people while a scan writes, 50% | 95% |
| --- | --- | --- | --- | --- |
| overview | 28 | 42 | 59 | 123 |
| trend of 90 days | 2 | 6 | 11 | 24 |
| fixes | 37 | 44 | 107 | 206 |
| fixes, one tag | 150 | 197 | 342 | 605 |
| fixes, one owner | 154 | 203 | 378 | 827 |
| the kernel update, its machines | 8 | 16 | 17 | 36 |
| a small update, its machines | 4 | 19 | 13 | 70 |
| findings, grouped by detection | 46 | 58 | 100 | 269 |
| findings, grouped by machine | 15 | 30 | 22 | 53 |
| findings, one tag, grouped by detection | 151 | 167 | 320 | 588 |
| findings by urgency | 6 | 10 | 15 | 28 |
| findings by priority | 7 | 14 | 20 | 62 |
| findings by target date | 4 | 8 | 11 | 27 |
| findings by first seen | 3 | 7 | 11 | 41 |
| findings by detection | 5 | 7 | 13 | 32 |
| findings by machine | 10 | 15 | 25 | 46 |
| findings critical, KEV | 4 | 13 | 13 | 30 |
| findings low | 7 | 10 | 9 | 47 |
| findings of one tag | 7 | 11 | 25 | 44 |
| findings of one owner | 5 | 11 | 14 | 33 |
| findings overdue | 1 | 1 | 2 | 16 |
| findings with a package name | 100 | 126 | 252 | 559 |
| findings with a CVE | 39 | 44 | 67 | 161 |
| findings of one CVE | 4 | 5 | 7 | 80 |
| one machine | 20 | 29 | 35 | 72 |
| the largest machine, 15,900 findings | 27 | 36 | 70 | 209 |
| detections with their findings | 38 | 72 | 85 | 158 |
| search box, a CVE | 16 | 24 | 45 | 132 |
| search box, a package | 18 | 39 | 54 | 120 |
| owners, for the filter | 1 | 7 | 2 | 14 |

- **What holds the limit of 300 ms** even then: the overview, the updates, one update with its machines, all lists, one machine (also the largest), the search box.
- **What does not hold it in company, and does alone:** the updates of one tag or owner, the detections of one tag, and a text in the name of a package. The first three count the different flaws of some machines, and no table has that number: they read the findings of these machines from an index. For a tag with a third of all machines the list of updates takes 0.35 s alone.
- **One scan write**, on the clock: a repeated scan 0.3 s for 3,900 findings and 1.1 s for 15,900, an update of every package 0.7 s for 2,500 findings. The first scan of a machine writes 0.2 to 0.3 ms per finding: 1.5 s for a machine of the middle, 6.7 s at most. Readers do not wait for it, other writes do.
- Reports with all 2.7 million findings: executive 51 s, remediation 18 s, technical 20 s, coverage 48 s, with at most 700 MB of memory (section 10.3 says how).
- Some filters that no table and no index fits still read every open finding: by last seen, and combinations such as work state with text. They take seconds at this size and end with the time limit of a list.

### 7.3 Whole pages

The table above has the queries. `TestTimesOfThePages` measures the handlers of the pages with everything in front of them, on the same database:

```
PROVASET_PAGE_TIMING=/path/to/keep.db go test ./internal/console -run TestTimesOfThePages -v -timeout 30m
```

Its limit of 300 ms is on processor time, which other programs change less than the time on the clock. Results of 25 December 2026, one user, while other programs kept a load of about 18 on the 4 cores, in milliseconds:

| Page | Processor | 50% | 95% |
| --- | --- | --- | --- |
| overview | 120 | 160 | 300 |
| findings, grouped by detection with their rows | 105 | 98 | 251 |
| search for "CVE-2024" | 86 | 100 | 152 |
| machines, 200 on a page | 74 | 75 | 127 |
| one fix with its machines | 62 | 65 | 102 |
| findings, grouped by machine | 53 | 54 | 83 |
| fixes | 30 | 40 | 56 |
| one finding, opened from a list | 17 | 16 | 57 |

The other pages need less. Ten users at once were not measured for whole pages, only for the queries (section 7.1). A template adds its own time.

**A page never asks the store once for each of its rows.** The first version of the overview needed 413 ms, the one of a fix 259 ms, because they did. `Findings.First` returns the first findings of many groups with one query, and `Machines.Strip` the marks of all machines.

## 8. The rules that need nothing but data

They are pure functions in `core`, so a test can go through every case, and the store and the reports use the same ones.

| Function | Rule |
| --- | --- |
| `ApplyScan` | CONSOLE.md section 8, every row. Findings of one machine and the result of one scan in, changes out |
| `NextSpan`, `RebuildSpans` | What an event does to the spans of a finding |
| `NextAccess`, `ReadOf` | How well a machine was read, compared with the last good scan |
| `Exception.Covers`, `CoverFinding`, `LeaveException` | Which findings an exception covers, and what the start and the end of it change |
| `TargetPolicy.SetDue` | The target date of a finding |
| `FixOf`, `Highest` | Which update ends a finding, and the version that ends all of a group |
| `WorkChange.Apply` | What people can change on a finding |

The engine does nothing but call them and store the result, in one `Update` per machine:

```go
m, err := tx.Machine(ctx, target.Machine.ID)             // RemovedAt set: drop the result
current, err := tx.FindingsOfMachine(ctx, m.ID)
before, err := tx.LastGoodScan(ctx, m.ID)                // nil before the first good one
policy, err := tx.TargetPolicy(ctx)                      // not found: no targets
changes := core.ApplyScan(m, current, result, core.ScanStamp{
	ScanID: scan.ID, At: now, ReadAt: target.StartedAt, ContentVersion: set.Index.ContentVersion, Strict: report.Strict,
	Content: entry, Compare: vercmp.Compare, Previous: before, Policy: &policy,
}, core.NewID)
err = tx.SaveFindings(ctx, changes, core.System("engine").Actor())

read := core.ReadOf(targetReport, errorKind)
access, difference := core.NextAccess(m.Access, read, now)
target.EvaluatedSet, err = tx.SaveDetectionSet(ctx, result.Evaluated(entry))
target.Access, target.Facts, target.Unknown, target.Lost = access.Level, read.Facts, read.Unknown, difference.Lost
err = tx.UpdateScanTarget(ctx, target)
err = tx.SaveInventory(ctx, m.ID, result.Inventory)
err = tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now, ScanID: scan.ID, Error: result.Error, OS: os, Access: access, Versions: core.VersionCheckOf(targetReport, bundles)})
```

`TestLifeCycleThroughTheStore` and its helper `engine` in `store/history_test.go` run this loop.

- `entry` returns `core.ContentEntry{SHA256, Setting}` from the content index. Its second result must be true for detections that were loaded **and** for those in `Set.Skipped`. A skipped detection is in the content and was not evaluated. Taking it for removed would retire its findings. `Setting` is true when the detection has a mitigation.
- `ApplyScan` returns nothing for a machine that failed, was cancelled or was skipped. `MarkScanned` records the error, and `NextAccess` still runs, with the kind of the error.
- `At` is the time when the results are stored. It must not be before the time of the last events of the machine. `NextSpan` corrects a clock that jumps back, and the history then looks odd and stays consistent.
- Version data: the engine passes `EarlierFindings` of the machine to the scanner, which answers for each of them that its rows no longer hit (section 9.1). `Result.Files` are the bundles that were used, `Result.Inventory` the installed packages. With the inventory of the last good scan, `ApplyScan` tells a flaw that is new because of another package (`machine`) from one that is new in the feed (`content`). `SaveInventory` stores it, and the installed binary packages of each update with it.
- `VersionCheckOf` makes the version state of a machine from the scan report: `full`, `partial`, `none`, or empty for a web address and before the first scan with bundles. `ScanMark.Versions` stores it. `Open()` is true when an empty list of findings would say too much, and then the machine is never shown as clean.
- `EndExpiredExceptions` runs in the sweep worker. `ApplyScan` also notes an exception that ran out before the scan, at the moment it ran out, so the order of the two does not matter.
- New exposed and new known exploited findings for notices are the changes with event `opened`, `reopened` or `changed` whose `After` is exposed (or KEV) and whose `Before` was not. Leave out those that are under an exception, and those of origin `feed` unless they are known exploited (decision U1). `difference.Lost` and `difference.LoginLost` are the notices "access reduced" and "login failed".
- An access check for many machines is a scan with `Kind: core.KindAccess`. The engine runs `scan.Facts` for each target, stores `SetAccessResult` and `SetAccess`, and touches no finding. Such a scan never counts as a good scan.

## 9. What the console needs from outside

### 9.1 The scanner

`docs/API.md` sections 7, 9 and 11 describe the additions that the console uses. Zero values keep what the command line does.

| Addition | For |
| --- | --- |
| `scan.Options.OnResult` | The verdict of every loaded detection of every target that could be scanned, or the reason why there is none. `scan.Result` has the three fields of `core.DetectionResult` |
| `scan.Options.HTTPClient` | Probes of web addresses go through `Dialer`. Give it a transport with `DialContext: dialer.DialContext`, `Proxy: nil` and `DisableKeepAlives: true`. Without `DialContext` the network rules do not hold for web addresses |
| `collect.OpenOptions.SSHSigner` | The key from `Credentials.Use`, parsed with `ssh.ParseRawPrivateKey` to a `crypto.Signer` |
| `collect.OpenOptions.SSHHostKey`, `SSHHostKeyTypes` | `HostKeys.Verify` with the machine id in a closure, and the types from `HostKeysOf`. The error of `scan.Run` is text in the report, so keep the one of `Verify` in the closure to tell `core.ErrorHostKey` from other causes |
| `collect.OpenOptions.Dial` | `Dialer.DialContext` |
| `scan.Options.OnStep` | The step of a machine on the page of a running scan |
| `scan.Options.Earlier`, `scan.Result.Gone` | The findings of version data that the console has of a machine. For each that the rows no longer hit, `OnResult` gets the reason: fixed, not looked at this time, or no longer in the feed |
| `scan.Options.OnFacts` | The facts of a machine before they are matched, for its installed packages |
| `scan.Unread` | Which of the facts that an access check could not read a scan would ask for too, and which detections have no full answer because of one. An access check asks for every fact that the content knows, a scan only for those that matter on the machine. Without the difference, the first check after a scan would report facts as lost that nobody ever read |

On a web address, a detection whose probe read a version outside the affected range comes back as a `Finding` with verdict `not_affected` and basis `remote_banner`. It resolves the finding with the reason "banner changed". A server that shows no version comes back without a `Finding`: the finding is then marked "not checked in the last scan" and stays open.

The engine calls `scan.Run` **once per machine** with one target. Every machine has its own key, host key and time of start, and `Options.Open` is one value per call. `OnResult` can have been called before `Run` returns an error or the target ends with one after a panic: use the results only when `Run` returned no error and the `TargetReport` has no `Error`. The engine then joins the `TargetReport`s in scan order into one `model.Report`, calls `Normalize` and `Tally`, and stores that with `SaveScanReport`. The content set is the same for all machines of a scan. An access check uses `scan.Facts` with the same `Open` options.

`FetchHostKey` needs no hook: it makes a handshake with `golang.org/x/crypto/ssh` over `Dialer.DialContext`, and its host key callback keeps the key and returns an error, so that the connection ends before authentication.

**Row bundles** (`docs/COVERAGE.md` section 1): a machine is compared with tens of thousands of CVEs, and `OnResult` is not called for each. It gets a result for

1. every CVE that a row hits, with the finding, its package and the row, and `Finding.Origin` with the approval of the batch and a digest of what the row says. The digest is that of the statement and not that of the file: a new bundle of the next day changes nothing on findings whose rows are the same.
2. every CVE that `Earlier` names and that no row hits now. `rows.Data.Answer` says why: a version is installed that has the fix or lies below the flaw (`resolved`), the package could not be compared or there is no data this time ("not checked", the finding stays open), or the feed has taken the statement back (`Gone`, `retired`).

A CVE without a finding and without a hit gets nothing, and the entry of the bundle in the `DetectionSet` stands for all of them. When a CVE gets a detection of its own, the detection speaks for it from then on, and the finding stays the same one (decision 12). It moves back when the detection leaves the content.

A feed file that is complete and has no row for a CVE is an answer. One that is not complete (`Incomplete`), or missing, is none.

### 9.2 Formats that two packages share

- **Master key file.** The standard base64 of 32 random bytes with an optional line break at the end. `provaset console init` writes it, `openssl rand -base64 32` makes the same. `console.CheckMasterKeyFile` checks place and mode, the vault checks the contents.
- **Sealed secret.** One byte version, 8 bytes id of the master key, 12 bytes nonce and 48 bytes of the wrapped data key, 12 bytes nonce, then the secret with its tag. The package comment of `internal/console/vault` has the details. The id of a key is a hash of it and may be shown.
- **Stored private key.** The text as OpenSSH writes it, with the passphrase in a secret of its own. `ssh.ParseRawPrivateKey` reads it, or `ssh.ParseRawPrivateKeyWithPassphrase` when `Use` hands out a passphrase.
- **Session.** 43 characters of base64 without padding in the cookie, SHA-256 of that text in the store. **API token:** `provaset_` and 52 letters and digits, SHA-256 of the whole text in the store.
- **Additional data of a sealed secret.** `SecretRef{Table, Row, Field}`. Use the constructors in `core/vault.go`: `CredentialKeyRef(id)` and so on. The vault keeps a sealed known value in the setting `vault.check` and recognises a wrong master key at start with it. The setting `auth.name_key` holds the key for the hash of names in failed logins.
- **Rotation.** `Vault.Rotate` runs `tx.WalkSecrets` in one `Update`. The command takes the lock of the data directory, so it is refused while the console runs.
- **Cookie.** `web.SetSession` and `web.ClearSession` write it, `Auth.Session` gets its value.

### 9.3 Rule for addresses

`core.NetworkPolicy.Check` implements CONSOLE.md section 5, "Where the console may connect". `core.NewDialer` makes the `Dialer` that uses it:

1. Unmap an IPv4-mapped address and drop the zone. An address in `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `::ffff:0:0:0/96` or `::/96` carries an IPv4 address: check that one as well.
2. An entry of `denied_networks` that contains the address refuses it.
3. Special ranges: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`, and the metadata services of clouds outside of the link-local range: `fd00:ec2::254`, `fd20:ce::254`, `100.100.100.200`, `168.63.129.16`. The first two lie inside `fc00::/7`, which `init` writes into the configuration. An address in one of them is allowed only by an entry of `allowed_networks` that contains the address and lies itself inside that range. `0.0.0.0/0` does not open `127.0.0.1`.
4. Any other address needs an entry of `allowed_networks` that contains it.

For mail servers and webhooks the same rules hold with `notification_networks` in the place of `allowed_networks`. Neither list opens anything for the other use.

The checked address is the one that is dialled, and the socket is checked once more right before it connects. When a name has several addresses, the refused ones are skipped, and the error names the rule when none is left.

## 10. Decisions where the contract is silent

Life cycle:

1. **"Accepted" is not a stored state.** A finding is accepted while `accepted_until` is in the future. It is back in the open list at the right second, also when the console was down. `Exceptions.Sweep` only writes the end into the history, dated to the moment it ran out. `Finding.Status` (JSON field `state`) is what users see, `Finding.State` is what is stored.
2. **An exception for one finding ends when the finding is closed**, with the reason `closed`, and not when it comes back. The risk was accepted for a problem that is gone. The list of exceptions then shows no risk that nobody carries.
3. **"Worse" compares with the scan before**, word for word as the contract defines it. A move from exposed to potential therefore counts as worse too. It cannot happen in practice, because one machine is reached either by SSH or by web. For findings that come under a wide exception later, "worse" compares with the worst that the person saw.
4. **A resolved finding stays resolved** when its detection leaves the content, and keeps the first reason and time when later scans agree. Such a scan writes nothing. `LastScanID` of a closed finding is the scan that closed it. Only open and accepted findings are retired.
5. **The mark "not checked in the last scan"** is set on a finding in any state. A second scan with the same reason changes nothing.
6. **A resolved finding keeps the verdict and the versions of the time it was open.** The event in the history has the version that resolved it.
7. **A change of the KEV flag or of the fixed version** is an event in the history like a change of verdict, installed version or priority. A span ends only when verdict, priority, KEV flag or acceptance change.
8. **How the cause of a change is found** (`scanned.cause`), in this order: another installed version is `machine`; another digest of the detection is `content`; one of the two answers missed a fact that could not be read and the other did not is `access`; only the priority differs and only one scan was strict is `mode`; anything else is `machine`. For a new finding it is `content` when the last good scan did not evaluate the detection or evaluated another version of it. When version and detection change together, the history says `machine`.
9. **The first good scan of a machine** opens its findings with cause `machine` and reason `first_scan`. A report can tell a new machine from a new flaw by it.
10. **"Lost" is judged by the group of a fact.** The scan report has the names of the facts that could not be read and only the groups of those that could. A fact that a new detection asks for the first time can therefore be called lost when other facts of its group were read before. A real loss is not missed, unless more than 200 facts are unreadable at once: more names are not kept.
11. **Two scans of one machine in the same millisecond**, or an exception that runs out in the moment of a fix, make no span without length. The span before gets the reason.
12. **The origin of a finding is no part of "worse".** When somebody writes a detection for a flaw that was exposed by version alone, and it says exposed too, the verdict is the same and an accepted risk goes on. The history has the change with cause `content`, and the finding moves to the other number.
13. **A target for `exposed` holds for findings by version too.** A target for `exposed_by_version` holds for these alone. Otherwise a policy that was made for "exposed" would silently leave out most findings.
14. **"Risk accepted" and "False alarm" are two states** (`accepted`, `false_alarm`), each counted on its own. Both come from the exception in force and are not stored. Trends have both numbers.

Data:

15. **Machines are unique by address, not by name.** The web and the SSH machine of one host naturally have one name. The address cannot be edited: another address is another machine with another host key. The address of a deleted machine is free.
16. **Deleting a machine** ends its findings with `machine_removed`, takes it out of its schedules, cancels what waits for it, and forgets its host keys and which key it used. There is no way back except to add it again. `retention.scan_report_days` later it is purged with its findings and their history. Scans, reports and the audit log keep its name.
17. **Records name people by a copy** (`core.Actor`) with login name and display name, so they stay readable when a user is deleted. Reports use `Actor.Public()`, which never returns a login name. A display name must differ from the login name for the same reason. Deleting a user ends their sessions and deletes their tokens and their own filters. Filters that they shared stay.
18. **A plan runs at a time, after a schedule, or by hand.** Not two of them (`core.ReportPlan`). It holds a definition or names a template, whose definition is then taken at each run.
19. **The checked machines of a trend** had a good scan in the last `core.FreshDays` (8) days before the end of the day, so a weekly schedule with one day of delay is inside. A machine leaves the denominator from the day it is switched off or deleted. A machine that was off for a time and is on again counts as if it had been on, because only the last change is stored.
20. **User names are ASCII** letters, digits and `. _ - @`, compared without case. Two names that look the same are then the same.
21. **Order of urgency** (`core.Urgency`): known exploited findings that are not ruled out, then by shown verdict in the order of `core.ShownVerdicts` (exposed, exposed by version, potential and so on), then by priority. Fixes are ordered by three things: something in the group is known exploited, the number of exposed findings, the number of all findings.
22. **The groups of fixes** follow the version row: kind, ecosystem, distribution, release, package. The kinds are update, setting, subscription, release, none and unknown. "Change a setting" is for findings without a fixed version whose detection names a mitigation. "Subscription" is for a fixed version that a paid service publishes, "release" for a system past the end of its support. `unknown` holds findings without a row: banners and platforms without data. They are shown as a group of their own and not left out. A flaw in several packages stands under one of them: the one without a fix before one with a subscription before one with an update, because the flaw is there until the last one is done. When two packages both need an ordinary update, it stands under the first by name until that one is installed.
23. **When the versions of a group cannot be compared**, the group lists all of them and names no highest one.
24. **A target policy is a list of rules** with a number of days each, and the shortest one that fits a finding counts. That covers priority, known exploited, importance and reach without a table of all combinations. Days are 24 hours. `core.SuggestedTargets` fills the form and is not stored until an admin saves it.
25. **A policy changes no history.** Dates that follow from it are written without an event. A date of a person is an event.
26. **Work on closed findings** is not possible. A bulk change leaves them out, and the preview says how many are open.
27. **One finding, one exception.** Making one for a finding that is covered is a conflict. A wide one leaves out findings that have their own and takes them over when that ends.
28. **A check that a person asks for goes before the machines of a schedule** in the queue. Otherwise "check again" could wait for hours behind a nightly scan.
29. **`latest_start` of a schedule** is a time of day in the zone of its cadence. The scheduler turns it into `Scan.StartBefore` with `TimeOfDay.NextAfter`. The engine calls `SkipLateTargets`, which marks the rest as skipped and says how many there were, for the notice "schedule ended before all machines were done". A machine that is being scanned then is finished.
30. **`every_hours` counts from midnight** in the zone, so "every 6 hours" is 0, 6, 12 and 18 o'clock plus the minute. `hourly` is gone: it is every 1 hour.

Access:

31. **Schedules, discovery, the key list, report templates, brands and plans need operator** also for reading. The role table gives viewers dashboard, findings, machines, scans, detections and content status. Finished reports are open to viewers, because section 13 says so. The target policy can be read through the API by viewers, because its rules stand next to each date, and its page is for admins.
32. **Approving a first host key and approving a changed one are two routes** and two service methods, because they need different roles. The second one also asks whether the history goes on.
33. **Revoking a token needs no fresh proof.** Taking a right away must be quick.
34. **API tokens work under `/api/` only**, and can never do what asks for a fresh proof. A page request with an `Authorization` header is treated as not signed in, whatever cookie it has.
35. **Denied requests in the audit log** are those of a known user or token without the role. Requests without a valid session are in the log of the process only, because anybody can make them without limit. Failed logins are recorded by `auth`.
36. **`/healthz` accepts any Host header**, and behind a proxy any peer, because a health check asks for `localhost`. It says one word.
37. **`/setup` answers "not found"** once a user exists.
38. **Routes beyond the page lists of CONSOLE.md section 9 and CONSOLE_UI.md:** `/host-keys/compare`, `/findings/selection` and `/machines/selection` (the page between a selection and its effect), `/filters`, pages for one user, schedule, discovery, destination, template and plan, and those for a new one of each (`/scans/new`, `/exceptions/new`, `/credentials/new` and so on). `/machines/{id}/setup` has the steps of "Add a machine" after the first one, `/machines/{id}/access`, `/scans` and `/edit` are the other views of a machine, and `/host-keys/{id}` compares a changed key with the approved one. Forms use POST only, for example `POST /machines/{id}/delete`, because pages work without JavaScript.
39. **A viewer can save filters.** It is the one change that needs no other role. Sharing one needs operator, which the service checks and not the router.

Configuration and operation:

40. **`network.allowed_networks` is required.** An empty list that means "everywhere" is a trap, and one that means "nowhere" makes a console that cannot work. `init` writes the private ranges. `network.notification_networks` and `network.discovery_networks` are optional, and without them the function is off. `denied_networks` wins over all three.
41. **Plain HTTP follows from `public_url`**, not from a switch of its own: `http://localhost` with a listener on a loopback address, or `behind_proxy` without a certificate. Behind a proxy, `public_url` must be https, and only `trusted_proxies` may connect.
42. **Keys that the contract did not name:** `server.listen`, `server.aliases`, `server.tls.*`, `scan.machines_at_once`, `scan.machine_timeout`, `mounts`, `retention.report_days` and `retention.audit_days` (default 400). The keys under `content` are those of `provaset run`.
43. **The self-signed certificate** is made again when it has less than 30 days left or does not cover a configured name. The fingerprint is printed at every start.
44. **`console health` compares the certificate byte by byte** with the file and trusts no name and no authority. When a renewed certificate waits for a restart it says so and reports the console as unhealthy. Exit code 1, because Docker reserves 2.
45. **A backup changes no data**, not even the schema, so it can be made with the new program before an upgrade. It therefore leaves no entry in the audit log.
46. **The master key file must lie outside `data_dir` after links are followed**, and so must the trust directory by its path: the console can write into its data directory and must not be able to add a key that it trusts.

### 10.1 Identity, keys and machines

- **A password hash costs 46 MiB and 2 passes**, more than the minimum of the contract. An unknown name costs the same as a known one, asks the same questions of the store, and gets the same answer. `TestLoginTiming` measures it.
- **What makes a password too common:** a word of `auth/common.txt` with at most eight signs around it, the name of the user or the product in the same way, fewer than five different characters, a short piece repeated, a row of keys. The list was written for this product. There are no rules about digits and signs.
- **A one-time password** (decision U14) works for 48 hours and opens nothing but the page for a new password. It ends when the new password is set and not at the first login: a browser that was closed too early would otherwise cost another reset. `ChangePassword` takes an empty current password in the ten minutes after such a login.
- **The delays of failed logins:** account and address together 1, 2, 4 seconds and so on up to a minute; one address on any account 2, 4, 8 seconds and so on after 20 failures; one account from any address the same after 10. An hour without a failure is forgotten. The last one does not hold for an address from which the user has signed in during the last three months, which the audit log knows. One-time codes slow down to one try in five minutes. An attempt counts from the moment it begins, so attempts at the same time do not get around it. An IPv6 address counts as its /64. The counters are in memory and start again after a restart.
- **The page for the one-time code** waits 10 minutes. Then the password is asked for again.
- **The name of a failed login** is stored as HMAC with a key that the vault keeps, and not as a plain hash: a password that somebody typed into the wrong field could be found from a plain hash by trying. A login that fails for a user who exists names the user as the object.
- **Activity of a session is written at most once a minute.** A session can end up to a minute early and never late.
- **Requests with a token that expired or was revoked** are in the audit log once an hour for each token.
- **The secret of one-time codes** belongs to the session that asked for it until it is confirmed. Another session of the same user does not see it.
- **The last admin:** disabling, demoting and deleting are refused by a count in the same transaction.
- **Approving first host keys** takes a list and approves all or none. For each key there is a stored comparison that matches, or the person says that they compared it, or gives a reason. A comparison that says "another key" stops the approval until somebody compares again. The other keys that wait for the machine are refused.
- **Comparing a pasted list:** a line counts for the machine that it names, by name, address, `[address]:port` or the hashed form of known_hosts. A name without a dot also finds the machine whose name begins with it, when only one does. A line that names another machine never makes a match, because that machine could be the one that answers here. A line that names nobody we know counts when only one machine shows its key: images often carry the name of the system they were made on.
- **A host key that was refused by mistake** can be approved by an admin with a reason, with the method for changed keys.
- **At most 10 host keys of one machine wait.** Further ones are refused and not stored.
- **Two accounts on one address are one machine.** The second one is refused, and the message names the first.
- **An address is stored in one form:** lower case, no dot at the end, IPv4 never as IPv6. Short forms of numbers such as `127.1` are refused, and so are zones and names with letters outside of ASCII. A name that does not resolve yet is accepted, because every connection is checked again.
- **Account names** have letters, digits and `. _ -` and at most 32 characters. They stand in commands that a person runs as root.
- **The commands for a machine differ from the ones in `design/`.** There the account owns `authorized_keys`, and root writes and `chown`s that file again when the commands are repeated. Somebody who has the stored key could put a link in its place, break the login, and get any file of the machine when the administrator repeats the commands. Now the home directory belongs to root from the start, and the commands stop when it belongs to somebody else. `useradd` gets `PASS_MAX_DAYS=-1`, because an account whose password runs out cannot log in with a key either. `TestSetupCommands` runs them on Debian 12, Rocky 9 and Alpine.
- **Deleting takes a selection and a reason**, one transaction for each machine. A bulk change writes 100 machines in one transaction. After an error the number says how many are done.
- **Changing a key in bulk** leaves out machines that are not reached over SSH.

### 10.2 Scans, content, schedules and the data of the pages

How a scan runs:

- **The store decides, not the memory.** A machine is taken from the queue in one transaction, and its result is stored in one transaction. That second one reads the scan and the machine again: when somebody has cancelled the scan or deleted the machine meanwhile, the result is dropped. `CancelScan` only makes it quick.
- **The end of a scan is work of its own** (`closeScans`): state, report and notices, all in one transaction. The last machine can end in many ways, and each of them leads there: `ScansToClose` finds every scan that has no waiting or running machine and is not closed. A crash in between loses nothing.
- **A scan with a machine that failed or was left over by a window is never `completed`**, but `completed_with_errors`. When no machine was checked it is `failed`. When all of its machines were deleted meanwhile it is `cancelled`, with a text that says so.
- **A scan that cannot start** (no content, or content older than `content.max_content_age`) is `failed` with the reason. Its machines are `cancelled` and nothing about them changes, because none was contacted. An access check runs without content and then reads only the system and its packages.
- **A result that cannot be stored** is tried again with growing pauses, eight times. After that only the failure is stored, so that one broken result does not keep the machine out of every later scan.
- **A machine that does not come back** within `scan.machine_timeout` and 15 seconds is left behind and has failed. After a cancel the engine waits two seconds. The place is then free again, so a scanner that hangs can for a short time run next to the allowed number.
- **The cause of a failure** (`ErrorKind`) comes from what the hooks saw: whether a connection was made, what the host key check said, whether the login went through. Only "this system cannot be read" and "logged in and learned nothing" are told apart by the text of the scanner.
- **The private key is opened for one signature.** The scanner gets a `crypto.Signer` that calls `Credentials.Use` when the server asks for the signature, which is after the host key was approved. A machine that shows a wrong host key never causes a key to be decrypted.
- **Host key types:** those of the approved keys are asked for first and the others after them. When only the approved type was asked for, a server that no longer has it would end the connection without showing a key, and nobody would see that it has changed.
- **When the console itself ended a connection,** the text on the machine is its own sentence, for example the rule that refused an address. The report of the scan keeps the text of the scanner.
- **Targets are checked once more** right before they are opened: `ssh://`, `http(s)://`, and `rootfs:` for a path that the configuration has now. A row that reached the database in another way opens nothing.
- **One notice for each kind of event and scan,** never one for each machine. The numbers wait in `ScanTarget.New` and `ScanTarget.Alert`. A machine that stays unreachable is told of once. A finding that an exception covers is not told of.
- **The report** is kept packed for each machine until the end and written as a stream. It is stored in the same two parts as the results (`core/result.go`), because the one of 500 machines with version data would have 3 GB: the reports of four systems of the lab with 750 findings by version have 971 KB and are stored in 46 KB. `Scans.Report` puts it together again, to the byte. It holds the machines that were checked or failed, also after a cancel. An interrupted scan has none, because its parts were in memory. `Scans.Report` writes to an `io.Writer`.
- **A list stops after 10 seconds** (decision U14, `query` in `svc_query.go`).

Measured on 25 December 2026 on the build machine, with other programs using all of its cores: 500 machines with 100 findings each, eight at a time and a scanner that takes no time. The first scan took 43 and 67 seconds in two runs, a later one that finds the same 23 and 17. The heap stayed below 30 MB while the first scan ran. `PROVASET_TIMING=1 go test ./internal/console/engine -run TestManyMachines -v` repeats it.

`TestLab` runs the engine with the real scanner against two containers over SSH and follows one of them as it is repaired, brought back, stopped and replaced by a machine with another host key. It needs the images of `lab/fixtures` and is off without them:

```
PROVASET_CONSOLE_LAB=provaset-lab/ssh-vuln:lab,provaset-lab/ssh-fixed:lab go test ./internal/console/engine -run TestLab -v
```

Schedules:

- **`Cadence.Next` and `Cadence.Latest`** are in `core`, because reports need them too. When the clocks go forward over a run, it starts at the moment of the change. When its time comes twice, it starts at the first one. "Every hour" follows the hours that pass.
- **A run that was missed starts once, unless its window is over.** The hours that somebody set count more than the run. It is then left out, the schedule says why (`SkippedAt`, `SkipReason`), and the notice "schedule ended before all machines were done" is sent.
- **A run by hand** ignores the window, does not move the next run, and is refused while a scan of the schedule is still going.
- **A schedule and a scan can mean all machines** (`All`), as the design shows it. That includes machines that are added later.
- **`NewScan.NotCheckedBy`** scans the machines that another scan left without an answer ("Scan the other 29").
- **Quarterly is for reports only.**

Content:

- **The list of detections** (`engine/detections.go`) has the entries of the index, those of the catalogue and every CVE of the bundles, about 75,000 with the feeds of December 2026. It is built once per content version, in memory and by the console itself. The product group, product, type and tags come from the catalogue. For a CVE that only a feed knows, the product comes from the words of the catalogue for the package, and there is no type. A page of the list with its numbers takes 72 ms at most (95th percentile), the list itself 1.2 s once and 150 MB with everything else of the content. `PROVASET_RELEASE=<directory> go test ./internal/console/engine -run TestSearchTimes -v` measures it. Without a catalogue, or with one that belongs to another index, the filters have nothing to choose from and the rest works.
- **The first pull starts with the console.** Until the stored content was looked at, no scan starts and `ContentStatus.Loading` is true.
- **`ContentVersions`** has every version that was in use, what it added, changed and took away, and how many findings only it opened or retired. It explains a jump in the trend.
- **Detections are listed** with the most open findings here first and the newest id after that.
- **An automatic pull** makes an entry in the audit log when it brings a new version. One by a person always does.

Findings and work:

- **A bulk change is done in parts** of 1,000 findings, so that others can write in between. The ids are read first: the change can take a finding out of the filter that chose it. There is one entry in the audit log, written with the first part. When a later part fails, the error says how many are done.
- **One exception for each finding** of a selection, at most 1,000. For more, an exception for a tag or for all machines says what is meant.
- **People are told of the end of an exception once,** seven days before, and again when the end was moved. One that was made for less than seven days is not told of.
- **An export** reads one snapshot, so the number of rows is known before the first byte. `ExportOptions.Begin` gives it to the handler: a CSV file has no place that could state it, and the file name has. The JSON export has it in `about`, the workbook on its first sheet. Two exports run at the same time, a third one gets `too_many_requests`.
- **`TableWriter`, `NewCSV` and `NewWorkbook`** write CSV and Excel files with the standard library. Text cells of a workbook have the type text and cannot be formulas. A table that is longer than a sheet goes on in the next one.
- **The green state** (`Overview.Clean`) needs more than "nothing is open": every enabled machine has a good last scan that is at most 8 days old, no fact was lost, no host key waits, and the content is complete and not stale.
- **`Targets.Preview`** computes what a new policy would change and stores nothing.

Review workspace:

- **The name goes in as one change of bytes.** `writeReviewer` replaces the value of `provenance.reviewed_by` and leaves every other byte alone, so that git shows one line. It then compares both documents and refuses when anything else is different. The name is the display name.
- **"Changed after review"** (decision U10): a review keeps the digest of the file with the name in it (`Written`). A file with a name counts as reviewed while its digest is that of any approval, or while the console knows of no approval: a name that came with git counts.
- **The record and the file belong together.** The file is replaced inside the transaction that stores the record, as the last step. When the commit fails after that, the old bytes are put back.
- **Only plain names of the listing** are opened, through `os.Root`. A link is followed inside the directory, and the file behind it is replaced, not the link. Links that lead out are not listed.
- **A token cannot decide.** A review is made by a person who is signed in.
- **An approval needs a yes to all thirteen questions.** They are the lines of `docs/AUTHORING.md` section 8 without the last one. A test compares them.

### 10.3 Reports, messages and discovery

Reports:

- **One read, one document.** `collect` reads everything in one `View` of the store and makes a `frozen.Document`. Every format is made from its JSON, also one that is asked for months later. The document holds no error text of a machine and no account of a login, because both could name one.
- **A machine is "checked"** when its last scan worked and is at most 8 days old. "Selected" is the sum of checked, failed, late, never checked and switched off. "N of M machines were not checked" leaves out those that are switched off.
- **Flow and trend come from the event history**, replayed backwards from the state now. The start, the steps and the end always add up, also for one owner. A test compares the trend with `SpanReader.Trend`.
- **"Fixed" means that a scan read a fixed version** (`fixed_version` and `below_introduced`). Every other end is "closed for another reason" and never counts as progress.
- **Time to fix** is a Kaplan-Meier estimate with delayed entry: a finding that was open before the period counts from the day on which the period sees it. No number under 20 cases, and none where fewer than 5 findings are still under observation.
- **Limits:** 200,000 findings in one report. When there are more, those that are exposed by version alone, not known exploited and under no exception are counted per machine and update and not read one by one (`VersionSums`). Every number about the present has them, and the lists of updates and machines too. The lists of findings and everything about the past do not, and the report says so with their number. Only when the others alone are more than the limit is a report refused. The evidence pack writes its rows as it reads them and has no limit. PDF and HTML list at most 5,000 rows and say so. One PDF is made at a time, in at most 3 minutes. A fault in the PDF library makes a failed report and does not end the console. With 50,000 open findings the whole process stays under 700 MiB (`TestFiftyThousandFindings`).
- **PDF/A-2b, not tagged.** The files of all types were checked with veraPDF on 2026-12-25. folio leaves out a flag on links that the standard asks for, and `pdfout` adds it. The accessible form of a report is the HTML file.
- **Letters that no font has** are printed as their code, `[U+0E40]`. Thai and the scripts of India are such a case in PDF.
- **"Since the last run"** begins at the end of the last report of the plan that was made. The days of one that failed are in the next one.
- **A machine that the version data does not cover** (`frozen.Machine.VersionGap`) counts as checked, and every answer of a report says that flaws can be missing there. The coverage report lists the systems and the reasons.
- **A plan after a schedule** runs when the last scan of the schedule has ended after the plan ran last. A failed scan counts too: the report says which machines were not checked.
- **`NoticeReportFailed`** is new: a monthly report that is missing must not go unnoticed. `Notice.Destinations` names the destinations of a plan. They get the message whatever they subscribed to, and only they get files.
- **A brand and a template that are in use cannot be deleted.**
- **Word, PowerPoint and Markdown** are made from the same blocks as HTML and PDF. `TestOfficeFormatsShowTheSame` compares their words with the page. The files were checked with the schemas of ECMA-376, with python-docx, python-pptx and LibreOffice 24.2 on 2026-12-25. **No file was opened in Microsoft Office**: nobody here has it.
- **What Word gets:** SVG and PNG of a chart, both with letters as shapes, so a picture does not depend on a font. Instrument Sans and Spline Sans Mono are in the file, the semibold face marked as the bold one (`fonts.Office`). The signs before a verdict are characters of Segoe UI Symbol, which other systems replace. A bar in a table is a picture, at most 400 of them.
- **Slides** use Arial, because PowerPoint takes embedded fonts only in a form of its own. The closing slide names the sections without a slide.
- **Markdown** escapes every sign with a meaning. A text with an address, `@somebody` or `#12` becomes code, because a ticket system would make a link, a message to a person or a note in another ticket of it.
- **A field code** in a Word document is one of three: the page, the number of pages, and the table of contents. No text from outside can become one. The table of contents has no page numbers, because only Word knows them.
- **The parts of a custom report** are in `core.CustomParts`. A part without a choice looks as it does in its type. With one it is made from the rows of the CSV file (`lists.Of`), so a page and a file cannot differ. `evidence.files` and `evidence.sums` are not offered: they describe the files of a pack.
- **Order of a row limit and a group:** the rows are sorted first, then cut, then put into groups. The heading of a group has the numbers of all its rows and says how many are shown.
- **Full detail** shows at most 500 rows of a list, and the chain of checks for the 500 most urgent findings. A finding that comes from version data has no chain, and the report says why.
- **Picks:** the numbers of a report with picks add up: in the report, left out by a filter and not picked are together the open findings of the scope. A finding that was picked and is closed by now is counted under "closed by now".
- **The basket belongs to a user** and is refused to a token, which names the picks in its definition. An entry that nobody used for 90 days goes, a logo that no template, plan or waiting report names goes after 7 days.
- **The preview** reads the data as the report does, lays out up to 1,500 rows and works out the pages of the rest. It took 0.1 to 0.8 s for 500 machines with 2,300 open findings and 1.6 to 4.5 s for 50,000 on the build machine. One preview runs at a time.
- **`Reports.PreviewSize`** says how large a report will be. The address of the API is `/api/v1/reports/preview`.
- **`ReportTypes` has the nine types**, `AllReportTypes` also `custom`. `ReportFormatsOf` takes the definition, because the formats of a custom report follow from its parts.
- **`ReportDefinition.Check`, `Brand.Check` and the catalogue** (`ReportSections`, `ReportColumns`) are in `core`, so that a page can use them.

Messages:

- **A row for each destination in the transaction of the change.** Without `network.notification_networks` nothing is written, and `Save`, `Test` and `Resend` answer `not_implemented` and name the setting.
- **Tries:** after 30 seconds, 1, 2, 5, 15 and 30 minutes, 1, 2, 4 and 6 hours, and a last time after 24 hours: 12 in all. When the server cannot be reached at all, one message is tried and the others wait with it. `Resend` tries once more. A test that arrives sends what waits.
- **At least once.** When the process ends between the answer of a server and the note about it, the message is sent again, with the same id.
- **More than 10 events at once** for one destination come in one message, with at most 200 of them listed.
- **Mail:** STARTTLS or TLS from the start, never without. PLAIN or LOGIN. One mail for all recipients of a destination. An address that the server refuses does not keep it from the others, and the delivery says which one it was. An answer "not now" for some addresses is waited out for an hour.
- **A stored password belongs to its server and user.** Who changes one of them types the password again. Otherwise an admin could read it with a server of their own.
- **Certificates** are those of the system. In a container, `SSL_CERT_FILE` names a file with a private authority.
- **Webhooks** follow no redirect and use no proxy. The address stands in no log and no error, because many services put a secret into it.
- **`Delivery` and `Resend`** are new in the interfaces. `DueDeliveries` has its limit for each destination.

A webhook is a POST with a JSON body. `events` is a list also for one event:

```json
{"console": "https://scanner.example.com/", "sent_at": "2026-12-25T07:00:00Z", "summary": false, "more": 0,
 "events": [{"id": "...", "kind": "scan.failed", "name": "Scan failed", "at": "2026-12-25T06:59:58Z",
             "subject": "The scan Nightly failed on 3 machines", "lines": ["web-01: no connection"],
             "url": "https://scanner.example.com/scans/..."}]}
```

`Provaset-Timestamp` is the time in seconds since 1970. `Provaset-Signature` is `sha256=` and the HMAC-SHA256 in hex of the timestamp, a dot and the body, with the shared secret as the key. A receiver computes it, compares both in constant time, refuses a timestamp that is more than 5 minutes old, and answers with a status from 200 to 299.

Discovery:

- **`core.DiscoveryRate`** is 20 tries in a second, and `core.DiscoveryTime` computes the duration for the page. `core.DiscoveryPorts` has the ports that the page offers. Without a choice they are 22 and 2222. At most 10 ports.
- **Addresses that `denied_networks` excludes** are left out and not counted. A network of which nothing is left is refused.
- **"Found" is an address that accepted a connection.** One that only refuses is not listed.
- **A machine is known** by the address in its target, by the address that its name has now, or by the name that the address has.
- **A run that the end of the process cuts off** is marked as interrupted and does not go on by itself.

## 11. Open points

- Reports are in English only, in every format, and so are the messages.
- The files for Word and PowerPoint were not opened in Microsoft Office, Google Docs or Keynote (section 10.3).
- A custom report has one period and one set of filters for all its parts. "The findings of the web team beside those of the database team" needs two reports, or a list in groups by owner.
- Host keys cannot be approved or compared through the API: "nothing is trusted on first use without a person" (CONSOLE.md section 5). A machine that a program adds waits for somebody in the console. The API has no users, tokens, destinations and audit log either.
- `restorecon` in the commands for Red Hat systems was run in a container without SELinux. On a system with SELinux it was not tried.
- A reverse proxy that is not named in `trusted_proxies`, or an office behind one address, gives many people one address. They then share the delay of an address after 20 failed logins.
- `examples/console/docker-compose.yml` and `docs/CONSOLE_GUIDE.md` do not exist yet. The compose file needs `healthcheck: test: ["CMD", "/usr/local/bin/provaset", "console", "health", "--config", "/config/console.yaml"]`: the check in the image looks at the content state of `provaset run`.
- The session cookie has the prefix `__Host-` and is `Secure`. Whether every browser accepts it over `http://localhost` was not tested. HTTPS is the default.
- A certificate from files is read once, at start. A renewed one needs a restart.
- A version finding that two packages cause, each with an ordinary update, is listed under one update at a time (decision 22).
- On Red Hat systems a package can have a row for the minor release and one for the major release. The updates are then two groups.
- When a bundle changes, the page of the content says how many files changed, and not how many CVEs. When a feed first named a flaw and when it last changed it is not known.
- A false alarm for a CVE of version data covers the machines on which the row says the same. Another distribution has another row and needs its own.
- The first scan of a machine with more than 15,000 version findings holds up other writes for some seconds (section 7.2).
- The scanner result of a closed finding of a detection is kept in full, about 1 KB each.
- A bulk change of all 45,000 open findings of a large installation takes about 13 s of processor time. It is done in parts, and the person waits for all of them.
- Of `docs/CONSOLE_UI.md` these decisions are in the data model, the interfaces or the routes: U1 to U8, U10, U12, U13, U15, U11 for reports, U14, and U18: `Fixes.Get` and `Findings.Get` have the installed binary packages, at most 60. The command itself is text of the page. U16 and U17 need the detection format.
- Selections of reports can be kept, released and deleted. One ZIP of several reports, as the design shows it, is not made.
- The design has things that no data stands behind yet: the export of the list of detections, the page "by platform" with the source and time of the vendor data, when and by whom a schedule was switched off, and the version of a package at the time a finding was closed (only the history has it).
- A scan of machines behind one address, or of many machines at once, does not limit how many logins one network sees. `scan.machines_at_once` is the only limit.
- The CISA dates of a known exploited flaw (added, due) are in the scanner result of a version finding and in the list of detections. No policy for due dates uses them.

## 12. For the pages

Everything behind the pages is there: the handlers, the data, the forms and the rules. What is missing are the templates, `app.css` and `app.js`, after the approved look in `design/`. This section says what a template gets. Sections 6.3 and 6.4 have the rules for templates and the error codes.

### 12.1 How to work

1. Look at the page in `design/` and at its entry in section 12.4: the type of the data, the forms, and the examples in `internal/console/web/testdata/pages/`. The examples are real answers of the handlers and not made up. `machine-new.json` is the page as it opens, `machine-new.error.json` the same page after a refused form.
2. Write `templates/pages/<page>.html`. Until it exists, the page answers `not_implemented`.
3. `go test ./internal/console/web -run TestPageExamples` shows every example of a page that has a template. An error in the template names the example.
4. See it in the real console: `go run ./cmd/provaset console init --dir <dir>`, then `console --config <dir>/console.yaml`.

**The data of a page in a running console.** Send `Accept: application/vnd.provaset.page+json` with the session cookie, and the answer is the data as JSON instead of the page: `{"page": "machines", "title": "Machines", "notice": "...", "data": {...}}`. It passes the same checks and shows what the page shows to the same user. Problems of a form come the same way, and other errors as in the API, without a redirect. This is for tests and for you. It is no API and can change with every version.

After a change of a type or a handler:

```
PROVASET_PAGES=write go test ./internal/console -run TestEveryRoute       # the examples again
go test ./internal/console/web -run 'TestPageReference|TestRouteTable|TestOpenAPI' -update
```

The examples have JSON names, a template uses the names of the Go fields: `{{range .Data.Machines}}{{.Name}}{{end}}`. Types of `core` and `model` are not repeated here: `go doc ./internal/console/core Finding` prints them with their comments.

### 12.2 What every template gets

| Field | What it is |
| --- | --- |
| `.Data` | The type of section 12.4 |
| `.Title`, `.Page`, `.Path` | The heading of the window, the name of the page, the path for the navigation |
| `.Notice` | What the form before this page did, "" when there is nothing to say. It comes once, with the next page only. Show it as a message with `role="status"` |
| `.Content` | `*core.ContentStatus`, nil when nobody is signed in. `.Content.Info.Stale`, `.Content.Active` and `.Content.Refused` belong on every page with findings (CONSOLE.md section 7) |
| `.Review`, `.Discovery` | False when the configuration switches the part off. The navigation leaves it out |
| `.Principal`, `.Can "operator"` | Who is signed in, and whether they have a role. Hide what somebody may not do. The checks that count are in the router and in the services |
| `.RequestID`, `.Now`, `.Product`, `.Version` | For the foot of the page and for ages |

- **Lists** have `.Data.Next`: the address of the following page, "" on the last one. There is no way back by a cursor, the browser has one.
- **A filter** is a `Query`: `{{.Data.Filter.Get "q"}}`, `{{if .Data.Filter.Has "verdict" "exposed"}}checked{{end}}`, and `{{.Data.Filter.With "sort" "due"}}` for the link of a column. `.Data.Filter.Encode` is the text for `filter` in a selection and for `/findings/save-filter?page=findings&query=...`.
- **Text from machines and content** goes through `visible`: names, versions, error texts, titles, quotes, values. A link from content goes through `link`.
- **Dates in forms** are days in UTC, `2026-12-25`, and mean the end of that day.
- **A mark** is one letter of `core.Mark`: `x` exposed, `v` exposed by version, `u` other findings, `k` nothing found, `n` not checked, `r` running, `w` waiting. `n` counts before everything else: a machine without a current answer is never shown as clean.
- **The chain of checks** (`core.Chain`) has three links: `version`, `condition`, `mitigation`. `outcome` is `holds` (a step towards exposure), `stops` (it prevents exposure), `open` (a mitigation that is not in place), `none` (there is no such condition) or `unknown`. `reads` has the values from the machine, `missing` what could not be read, `quotes` the sentences of the vendor. `worded_by_author` is true when the condition is not a quote.
- **Live progress:** `GET /api/v1/scans/{id}/progress`, `/api/v1/reports/{id}` and `/api/v1/discoveries/{id}` do not count as activity of the user. Without the script the page works too, with a link to load it again.

### 12.3 Forms

- Send forms with POST as `application/x-www-form-urlencoded`, or as `multipart/form-data` when there is a file. The names of the inputs are the `form` tags of the struct. A field that the struct does not have is an error, so a mistyped name shows at once.
- A box sends `1`. When it is not ticked, the browser sends nothing, and that means no.
- **A refused form shows its own page again** with `.Data.Form` as it was typed and `.Data.Problems`: `.Message` for the top of the page, `{{.Data.Problems.Field "address"}}` for the place next to the input of that name, and `.RetryAfter` in seconds after too many wrong passwords. On `/account` the problems are in `.Data.Password`. Set `aria-invalid` and `aria-describedby`.

| Code | Status | When |
| --- | --- | --- |
| `invalid` | 400 | The input is wrong, `Problems.Fields` says where |
| `conflict` | 409 | The state does not allow it: a name is taken, a key is in use, the last admin |
| `too_many_requests` | 429 | Wrong passwords or codes, see `RetryAfter` |
| `not_implemented` | 501 | The configuration switches the part off. The message names the setting |
| `unavailable` | 503 | A machine or the content source does not answer |

- Every other error is an error page or a redirect: section 6.4. A route with "fresh proof" sends the person to `/reauth?next=...` first. The forms for a new key and a new user ask for the proof before they open, so nobody types them twice. For other forms `app.js` keeps the text (decision U9).
- A field of the type `Secret` is always empty when the page comes back. Mark it with `autocomplete` and never with `data-keep`.
- **`next`** is the page to come back to, for example the list with its filter. Addresses that are not of this console are ignored.
- **A selection** sends `ids` for single rows, or `all=1` with `filter` for everything that matches. "Select all N that match" is a choice of its own. The list posts to `/findings/selection` or `/machines/selection` with `do`. That page shows number and effect, asks for the value, and posts the same fields to `/findings/change`, `/findings/check`, `/machines/change` or `/exceptions`. Nothing is changed before that.
- **An exception** is for one detection. `/findings/selection` with `do=exception` answers with the page `exception-new`. When `Preview.Detections` is not 1, the page asks to filter first and has no form (decision U2).
- **Import** (`/machines/import`): the first form sends `file` or `csv` and `do=preview`. The page with the preview sends `csv` again in a hidden field, `do=import`, `expect` with `Preview.Good`, and `skip_bad=1` when lines are left out. Nothing is stored in between. Both forms have to be `multipart/form-data`: the other encoding makes a long list larger than the limit of 5 MiB.
- **Host keys:** a value of `keys` is the id, a space and the fingerprint that the page shows. Without a comparison the answer is the page `host-keys-confirm` with status 400, which asks for `by_hand` or a `reason`.
- Pages that show a secret once (`settings-token`, `settings-password`, `account-recovery`) are the answer to a POST. They have one way on and must not be loaded again.

### 12.4 The pages

<!-- pages: written by go test ./internal/console/web -run TestPageReference -update -->
#### `setup`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /setup` | setup only | `setupPage` |  |
| `POST /setup` | setup only | `setup` | `SetupForm` |

Examples: `setup.error.json`, `setup.json`

```go
// SetupPage is the page of the first start.
type SetupPage struct {
	Form     SetupForm `json:"form"`
	Problems Problems  `json:"problems"`
}

// SetupForm makes the first admin.
type SetupForm struct {
	Token       Secret `form:"token" json:"-"`
	Name        string `form:"name" json:"name"`
	DisplayName string `form:"display_name" json:"display_name"`
	Password    Secret `form:"password" json:"-"`
	Repeat      Secret `form:"repeat" json:"-"`
}
```

#### `login`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /login` | public | `loginPage` |  |
| `POST /login` | public | `login` | `LoginForm` |

Examples: `login.error.json`, `login.json`

```go
// LoginPage is the page to sign in.
type LoginPage struct {
	Form     LoginForm `json:"form"`
	Problems Problems  `json:"problems"`
}

// LoginForm is name and password.
type LoginForm struct {
	Name     string `form:"name" json:"name"`
	Password Secret `form:"password" json:"-"`
	Next     string `form:"next" json:"next"`
}
```

#### `login-code`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /login/code` | code pending | `loginCodePage` |  |
| `POST /login/code` | code pending | `loginCode` | `LoginCodeForm` |

Examples: `login-code.error.json`, `login-code.json`

```go
// LoginCodePage asks for the one-time code after the password.
type LoginCodePage struct {
	Form     LoginCodeForm `json:"form"`
	Problems Problems      `json:"problems"`
}

// LoginCodeForm is a one-time code or a recovery code: the service tells them
// apart.
type LoginCodeForm struct {
	Code Secret `form:"code" json:"-"`
	Next string `form:"next" json:"next"`
}
```

#### `reauth`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reauth` | signed in | `reauthPage` |  |
| `POST /reauth` | signed in | `reauth` | `ReauthForm` |

Examples: `reauth.error.json`, `reauth.json`

```go
// ReauthPage asks for the password again.
type ReauthPage struct {
	Form     ReauthForm `json:"form"`
	Problems Problems   `json:"problems"`
}

// ReauthForm proves who somebody is, before an action that asks for it.
type ReauthForm struct {
	Password Secret `form:"password" json:"-"`
	Next     string `form:"next" json:"next"`
}
```

#### `account`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /account` | signed in | `accountPage` |  |
| `POST /account/password` | signed in | `changePassword` | `PasswordForm` |

Examples: `account.error.json`, `account.json`, `account.password.json`

```go
// AccountPage is the own account. Pending is set when the person has to do
// something before the console opens: "password" or "totp".
type AccountPage struct {
	Account  core.Account       `json:"account"`
	Pending  core.Pending       `json:"pending,omitempty"`
	Sessions []core.SessionInfo `json:"sessions"`
	// Password has the problems of the form for a new password.
	Password Problems `json:"password"`
}

// PasswordForm changes the own password. Current may stay empty right after a
// login with a one-time password.
type PasswordForm struct {
	Current Secret `form:"current" json:"-"`
	New     Secret `form:"new" json:"-"`
	Repeat  Secret `form:"repeat" json:"-"`
}
```

#### `account-code`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /account/totp` | signed in | `beginCodes` | no field |
| `POST /account/totp/confirm` | signed in | `confirmCodes` | `CodeForm` |

Examples: `account-code.error.json`, `account-code.json`

```go
// AccountCodePage sets one-time codes up. Secret and Picture are shown until
// a code confirms them, and only to the session that asked for them.
type AccountCodePage struct {
	Secret string `json:"secret"`
	URL    string `json:"url"`
	// Picture is a PNG file. A page shows it with the function "picture".
	Picture  []byte   `json:"picture"`
	Problems Problems `json:"problems"`
}

// CodeForm confirms that the app makes the right codes.
type CodeForm struct {
	Code Secret `form:"code" json:"-"`
}
```

#### `account-recovery`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /account/totp/confirm` | signed in | `confirmCodes` | `CodeForm` |
| `POST /account/totp/recovery-codes` | signed in, fresh proof | `newRecoveryCodes` | no field |

Examples: `account-recovery.json`

```go
// RecoveryCodesPage shows the ten recovery codes, once.
type RecoveryCodesPage struct {
	Codes []string `json:"codes"`
	// Replaced is true when they took the place of older ones.
	Replaced bool `json:"replaced"`
}
```

#### `overview`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /{$}` | viewer | `overview` |  |

Examples: `overview.empty.json`, `overview.json`

```go
// OverviewPage answers what is exposed, which machines were not checked, and
// how old the content is. Overview.Clean is the only value that may turn the
// page green.
type OverviewPage struct {
	core.Overview
	// Exposed and ByVersion are open findings with these verdicts, KEV those
	// that are known to be exploited, Other the rest of the open ones.
	Exposed   int `json:"exposed"`
	ByVersion int `json:"by_version"`
	Other     int `json:"other"`
	KEV       int `json:"kev"`
	// Accepted and FalseAlarms are covered by an exception. They are not open
	// and not closed.
	Accepted    int               `json:"accepted"`
	FalseAlarms int               `json:"false_alarms"`
	Trend       []core.TrendPoint `json:"trend"`
	// Strip has one letter for each machine that is switched on, by name.
	Strip core.MachineStrip `json:"strip"`
}
```

#### `search`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /search` | viewer | `search` |  |

Examples: `search.json`

```go
// SearchPage is the result of the search box: machines, detections, packages
// and the updates and findings that belong to the text.
type SearchPage struct {
	Text     string            `json:"text"`
	Result   core.SearchResult `json:"result"`
	Fixes    []core.FixGroup   `json:"fixes"`
	Findings []core.Finding    `json:"findings"`
}
```

#### `fixes`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /fixes` | viewer | `fixes` |  |

Examples: `fixes.json`

```go
// FixesPage lists the updates that end open findings, the most urgent first.
type FixesPage struct {
	Filter  Query           `json:"filter"`
	Fixes   []core.FixGroup `json:"fixes"`
	Next    string          `json:"next,omitempty"`
	Choices FilterChoices   `json:"choices"`
}

// FilterChoices is what the filter bar of findings, fixes and closed findings
// offers besides fixed values.
type FilterChoices struct {
	Owners []string           `json:"owners"`
	Tags   []core.TagCount    `json:"tags"`
	Saved  []core.SavedFilter `json:"saved"`
}
```

#### `fix`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /fixes/{key}` | viewer | `fix` |  |

Examples: `fix.json`

```go
// FixPage is one update: what it closes and on which machines. Command is
// empty, because the installed packages of a machine are needed for it
// (decision U18), and nothing delivers them yet.
type FixPage struct {
	Fix        core.FixGroup         `json:"fix"`
	Detections []core.DetectionGroup `json:"detections"`
	Machines   []FixMachine          `json:"machines"`
	// Next is the following page of the machines.
	Next string `json:"next,omitempty"`
	// Selection is the filter of all findings of this fix, for "all of them".
	Selection string `json:"selection"`
}

// FixMachine is a machine that waits for an update, with its most urgent
// finding that the update ends.
type FixMachine struct {
	core.MachineGroup
	Worst core.Finding `json:"worst"`
}
```

#### `findings`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /findings` | viewer | `findings` |  |

Examples: `findings.json`, `findings.machine.json`

```go
// FindingsPage is the list of findings. Without a state in the address it
// shows open ones, and Filter then says so. Group is "detection" (the usual
// one), "machine" or "none". Groups is set for the first two, Findings for the
// last. Sort and Desc are for the group "none": in a group the most urgent
// finding is the first one.
type FindingsPage struct {
	Filter   Query               `json:"filter"`
	Group    string              `json:"group"`
	Sort     core.FindingSort    `json:"sort"`
	Desc     bool                `json:"desc"`
	Groups   []FindingGroup      `json:"groups,omitempty"`
	Findings []core.Finding      `json:"findings,omitempty"`
	Next     string              `json:"next,omitempty"`
	Counts   []core.FindingCount `json:"counts"`
	Total    int                 `json:"total"`
	Columns  []string            `json:"columns"`
	Choices  FilterChoices       `json:"choices"`
}

// FindingGroup is one detection or one machine with its first findings. More
// is how many are not listed here.
type FindingGroup struct {
	Detection *core.DetectionGroup `json:"detection,omitempty"`
	Machine   *core.MachineGroup   `json:"machine,omitempty"`
	Findings  []core.Finding       `json:"findings"`
	More      int                  `json:"more"`
	// Filter is the query that lists all findings of the group.
	Filter string `json:"filter"`
}
```

#### `closed`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /findings/closed` | viewer | `closed` |  |

Examples: `closed.json`

```go
// ClosedPage lists findings that a scan closed, the last one first. Not
// resolved are those that ended without a fix: Retired is the number of
// findings whose detection left the content.
type ClosedPage struct {
	Filter   Query          `json:"filter"`
	Findings []core.Finding `json:"findings"`
	Next     string         `json:"next,omitempty"`
	Resolved int            `json:"resolved"`
	Retired  int            `json:"retired"`
	Choices  FilterChoices  `json:"choices"`
}
```

#### `filter-save`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /findings/save-filter` | viewer | `filterPage` |  |
| `POST /filters` | viewer | `saveFilter` | `FilterSaveForm` |

Examples: `filter-save.json`

```go
// FilterSavePage gives a filter a name. Total is how many rows it finds now.
type FilterSavePage struct {
	Form     FilterSaveForm    `json:"form"`
	Filter   Query             `json:"filter"`
	Total    core.FindingTotal `json:"total"`
	Problems Problems          `json:"problems"`
}

// FilterSaveForm saves the filter of a list. ID is empty for a new one.
type FilterSaveForm struct {
	ID        string `form:"id" json:"id,omitempty"`
	Name      string `form:"name" json:"name"`
	Page      string `form:"page" json:"page"`
	Query     string `form:"query" json:"query"`
	Shared    bool   `form:"shared" json:"shared"`
	Dashboard bool   `form:"dashboard" json:"dashboard"`
}
```

#### `findings-confirm`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /findings/selection` | operator | `selectFindings` | `FindingsForm` |
| `POST /findings/change` | operator | `changeFindings` | `FindingsForm` |

Examples: `findings-confirm.error.json`, `findings-confirm.json`

```go
// FindingsConfirmPage stands between a selection and its effect (CONSOLE.md
// section 9): it names the number, and nothing has changed yet.
type FindingsConfirmPage struct {
	Form    FindingsForm          `json:"form"`
	Preview core.SelectionPreview `json:"preview"`
	// Examples are the first findings of the selection.
	Examples []core.Finding `json:"examples"`
	Owners   []string       `json:"owners"`
	Problems Problems       `json:"problems"`
}

// FindingsForm is a bulk action on findings. The list sends the selection with
// Do to /findings/selection. That page shows number and effect, asks for the
// value, and sends all of it to /findings/change or /findings/check.
type FindingsForm struct {
	Selection
	// Do is owner, due, note, ticket, work, check or exception.
	Do string `form:"do" json:"do"`
	WorkForm
}

// WorkForm is what people add to one finding. A field that is not in the
// form stays as it is, an empty one is cleared.
type WorkForm struct {
	Work   *string `form:"work" json:"work"`
	Owner  *string `form:"owner" json:"owner"`
	Due    *Date   `form:"due" json:"due"`
	Note   *string `form:"note" json:"note"`
	Ticket *string `form:"ticket_url" json:"ticket_url"`
}
```

#### `exception-new`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /findings/selection` | operator | `selectFindings` | `FindingsForm` |
| `POST /exceptions` | operator | `createException` | `ExceptionForm` |
| `GET /exceptions/new` | operator | `exceptionNew` |  |

Examples: `exception-new.error.json`, `exception-new.json`

```go
// ExceptionNewPage asks for kind, scope, reason and end. An exception is for
// one detection: with a mixed selection Preview.Detections is not 1, and the
// page asks to filter first (decision U2).
type ExceptionNewPage struct {
	Form     ExceptionForm         `json:"form"`
	Preview  core.SelectionPreview `json:"preview"`
	Examples []core.Finding        `json:"examples"`
	Title    string                `json:"detection_title"`
	Tags     []core.TagCount       `json:"tags"`
	// OnTag and OnAll are the open findings of the detection that the wider
	// scopes would cover now. OnTag has a number for each tag.
	OnTag    map[string]int `json:"on_tag"`
	OnAll    int            `json:"on_all"`
	LastDay  Date           `json:"last_day"`
	Problems Problems       `json:"problems"`
}

// ExceptionForm makes an exception: for the selected findings (scope
// "finding"), or for one detection on a tag ("tag") or on all machines ("all").
type ExceptionForm struct {
	Selection
	Kind      string `form:"kind" json:"kind"`
	Scope     string `form:"scope" json:"scope"`
	Detection string `form:"detection_id" json:"detection_id"`
	Tag       string `form:"tag" json:"tag"`
	Reason    string `form:"reason" json:"reason"`
	Expires   Date   `form:"expires_at" json:"expires_at"`
}
```

#### `finding`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /findings/{id}` | viewer | `finding` |  |
| `POST /findings/{id}` | operator | `changeFinding` | `WorkForm` |

Examples: `finding.error.json`, `finding.json`, `finding.resolved.json`, `finding.unknown.json`

```go
// FindingPage is one finding: verdict, chain of checks, fix, work, history.
// Text from the machine and from content is in many of its fields. Show it with
// "visible".
type FindingPage struct {
	core.FindingDetail
	// Detection is the active version, nil when it has left the content.
	Detection *model.Detection `json:"detection"`
	Machine   core.Machine     `json:"machine"`
	// Similar is the number of other machines with an open finding of the
	// same detection.
	Similar int                 `json:"similar"`
	History []core.FindingEvent `json:"history"`
	// HistoryNext is the following page of the history.
	HistoryNext string `json:"history_next,omitempty"`
	// Readable has commands for the machine that make unreadable settings
	// readable. It is empty when nothing is missing, or nothing is known that
	// helps.
	Readable []core.Command `json:"readable,omitempty"`
	// List is the query of the list that the page was opened from. Previous
	// and following finding belong to it.
	List       string          `json:"list,omitempty"`
	Neighbours core.Neighbours `json:"neighbours"`
	// Checking is a scan of the machine that waits or runs, "" without one.
	Checking string   `json:"checking,omitempty"`
	Owners   []string `json:"owners"`
	Form     WorkForm `json:"form"`
	Problems Problems `json:"problems"`
}
```

#### `exceptions`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /exceptions` | viewer | `exceptions` |  |

Examples: `exceptions.json`

```go
// ExceptionsPage lists exceptions. The parameter state is "active" (the usual
// one) or "ended", kind and detection narrow it down.
type ExceptionsPage struct {
	Filter     Query            `json:"filter"`
	State      string           `json:"state"`
	Exceptions []core.Exception `json:"exceptions"`
	Next       string           `json:"next,omitempty"`
	// Accepted and FalseAlarms are the findings that exceptions cover now.
	Accepted    int `json:"accepted"`
	FalseAlarms int `json:"false_alarms"`
}
```

#### `exception`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /exceptions/extend` | operator | `extendExceptions` | `ExtendForm` |
| `GET /exceptions/{id}` | viewer | `exception` |  |

Examples: `exception.error.json`, `exception.json`

```go
// ExceptionPage is one exception with the findings it covers and covered.
type ExceptionPage struct {
	Exception core.Exception        `json:"exception"`
	InForce   bool                  `json:"in_force"`
	Covered   []core.CoveredFinding `json:"covered"`
	Next      string                `json:"next,omitempty"`
	// Detection is nil when it has left the content.
	Detection *core.DetectionRow `json:"detection"`
	// LastDay is the latest day that the form may name.
	LastDay  Date       `json:"last_day"`
	Form     ExtendForm `json:"form"`
	Problems Problems   `json:"problems"`
}

// ExtendForm moves the end of exceptions, with a new reason.
type ExtendForm struct {
	IDs     []string `form:"ids" json:"ids"`
	Reason  string   `form:"reason" json:"reason"`
	Expires Date     `form:"expires_at" json:"expires_at"`
	Next    string   `form:"next" json:"next,omitempty"`
}
```

#### `machines`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /machines` | viewer | `machines` |  |

Examples: `machines.json`

```go
// MachinesPage is the inventory.
type MachinesPage struct {
	Filter   Query              `json:"filter"`
	Sort     core.MachineSort   `json:"sort"`
	Desc     bool               `json:"desc"`
	Machines []MachineRow       `json:"machines"`
	Next     string             `json:"next,omitempty"`
	Health   core.MachineHealth `json:"health"`
	// Matches is the number of machines that the filter selects.
	Matches int                `json:"matches"`
	Tags    []core.TagCount    `json:"tags"`
	Owners  []string           `json:"owners"`
	Saved   []core.SavedFilter `json:"saved"`
	// Credentials is empty for people who may not see them.
	Credentials []core.Credential `json:"credentials,omitempty"`
}

// MachineRow is a machine with its open findings. Mark is one of the letters
// of core.Mark: a machine without a current answer is "n", whatever was found
// before.
type MachineRow struct {
	core.Machine
	Open     int                   `json:"open"`
	KEV      int                   `json:"kev"`
	Verdicts map[model.Verdict]int `json:"verdicts"`
	Priority model.Level           `json:"priority,omitempty"`
	Mark     core.Mark             `json:"mark"`
}
```

#### `machine-new`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /machines/new` | operator | `machineNew` |  |
| `POST /machines` | operator | `createMachine` | `MachineForm` |

Examples: `machine-new.error.json`, `machine-new.json`

```go
// MachineNewPage is step 1 of "Add a machine".
type MachineNewPage struct {
	Form MachineForm `json:"form"`
	// Mounts are the names of the offline mounts of the configuration.
	Mounts      []string          `json:"mounts"`
	Credentials []core.Credential `json:"credentials"`
	Tags        []core.TagCount   `json:"tags"`
	Owners      []string          `json:"owners"`
	Problems    Problems          `json:"problems"`
}

// MachineForm is a new machine, or a change of one. The address of a machine
// cannot be changed: another address is another machine. Tags are separated by
// commas.
type MachineForm struct {
	Name         string `form:"name" json:"name"`
	Kind         string `form:"kind" json:"kind"`
	Address      string `form:"address" json:"address"`
	Port         int    `form:"port" json:"port"`
	User         string `form:"user" json:"user"`
	URL          string `form:"url" json:"url"`
	Mount        string `form:"mount" json:"mount"`
	CredentialID string `form:"credential_id" json:"credential_id"`
	Tags         string `form:"tags" json:"tags"`
	Owner        string `form:"owner" json:"owner"`
	Importance   string `form:"importance" json:"importance"`
	Internet     string `form:"internet" json:"internet"`
	Notes        string `form:"notes" json:"notes"`
}
```

#### `machines-import`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /machines/import` | operator | `importPage` |  |
| `POST /machines/import` | operator | `importMachines` | `ImportForm` |

Examples: `machines-import.json`, `machines-import.preview.json`

```go
// ImportPage takes a list and shows what an import would do. Preview is nil
// before a list was sent.
type ImportPage struct {
	Form        ImportForm          `json:"form"`
	Columns     []string            `json:"columns"`
	Preview     *core.ImportPreview `json:"preview"`
	Credentials []core.Credential   `json:"credentials"`
	Problems    Problems            `json:"problems"`
}

// ImportForm is a list of machines, as a file (File) or as text (CSV). The
// page with the preview sends the text again: nothing is stored in between. Do
// is "preview" or "import". Expect is the number of good lines that the person
// saw.
type ImportForm struct {
	File         *Upload `form:"file" json:"file,omitempty"`
	CSV          string  `form:"csv" json:"csv"`
	CredentialID string  `form:"credential_id" json:"credential_id"`
	Tag          string  `form:"tag" json:"tag"`
	Do           string  `form:"do" json:"do"`
	SkipBad      bool    `form:"skip_bad" json:"skip_bad"`
	Expect       int     `form:"expect" json:"expect"`
}
```

#### `machines-confirm`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /machines/selection` | operator | `selectMachines` | `MachinesForm` |
| `POST /machines/change` | operator | `changeMachines` | `MachinesForm` |
| `GET /machines/{id}/delete` | operator | `machineRemove` |  |
| `POST /machines/{id}/delete` | operator | `deleteMachine` | `RemoveForm` |

Examples: `machines-confirm.json`

```go
// MachinesConfirmPage stands between a selection of machines and its effect.
type MachinesConfirmPage struct {
	Form        MachinesForm        `json:"form"`
	Preview     core.MachinePreview `json:"preview"`
	Credentials []core.Credential   `json:"credentials"`
	Tags        []core.TagCount     `json:"tags"`
	Owners      []string            `json:"owners"`
	Problems    Problems            `json:"problems"`
}

// MachinesForm is a bulk action on machines, with the same steps as for
// findings: /machines/selection shows number and effect, /machines/change does
// it. Do is owner, tag, key, importance, internet, enable, disable, delete,
// access or check.
type MachinesForm struct {
	Selection
	Do           string `form:"do" json:"do"`
	Owner        string `form:"owner" json:"owner"`
	AddTags      string `form:"add_tags" json:"add_tags"`
	RemoveTags   string `form:"remove_tags" json:"remove_tags"`
	CredentialID string `form:"credential_id" json:"credential_id"`
	Importance   string `form:"importance" json:"importance"`
	Internet     string `form:"internet" json:"internet"`
	Reason       string `form:"reason" json:"reason"`
}

// RemoveForm deletes one machine.
type RemoveForm struct {
	Reason string `form:"reason" json:"reason"`
}
```

#### `machine`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /machines/{id}` | viewer | `machine` |  |

Examples: `machine.json`

```go
// MachinePage is one machine: its findings, how it is reached and its last
// scans.
type MachinePage struct {
	Machine MachineRow `json:"machine"`
	// Next is the step of "Add a machine" that is still open, "done" when
	// there is none.
	Step  core.SetupStep  `json:"step"`
	Fixes []core.FixGroup `json:"fixes"`
	// Findings are the open ones, the most urgent first.
	Findings []core.Finding `json:"findings"`
	Next     string         `json:"next,omitempty"`
	// Covered are findings under an exception, Closed those that ended.
	Covered int `json:"covered"`
	Closed  int `json:"closed"`
	// LastScans are the last ten, Checking one that waits or runs.
	LastScans []core.Scan    `json:"last_scans"`
	Checking  string         `json:"checking,omitempty"`
	HostKeys  []core.HostKey `json:"host_keys"`
}
```

#### `machine-access`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /machines/{id}/access` | viewer | `machineAccess` |  |

Examples: `machine-access.json`

```go
// MachineAccessPage says what can be read on a machine and what not. Result is
// nil when nobody has checked the access yet.
type MachineAccessPage struct {
	Machine  core.Machine       `json:"machine"`
	Result   *core.AccessResult `json:"result"`
	HostKeys []core.HostKey     `json:"host_keys"`
	Checking string             `json:"checking,omitempty"`
	Readable []core.Command     `json:"readable,omitempty"`
}
```

#### `machine-scans`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /machines/{id}/scans` | viewer | `machineScans` |  |

Examples: `machine-scans.json`

```go
// MachineScansPage is the scan history of one machine.
type MachineScansPage struct {
	Machine core.Machine `json:"machine"`
	Scans   []core.Scan  `json:"scans"`
	Next    string       `json:"next,omitempty"`
}
```

#### `machine-setup`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /machines/{id}/setup` | operator | `machineSetup` |  |
| `POST /machines/{id}/key` | operator | `chooseKey` | `ChooseKeyForm` |
| `POST /machines/{id}/host-key/fetch` | operator | `fetchHostKey` | `NextForm` |

Examples: `machine-setup.json`, `machine-setup.key.json`

```go
// MachineSetupPage leads through "Add a machine" after step 1, and can be left
// and opened again. Step says what is next: choose a key, compare the host key,
// check the access, scan, done.
type MachineSetupPage struct {
	MachineAccessPage
	Step        core.SetupStep    `json:"step"`
	Credentials []core.Credential `json:"credentials"`
	// Setup has the commands for the machine. It is nil until a key is
	// chosen, and for machines that are not reached over SSH.
	Setup *core.AccountSetup `json:"setup"`
	// Waiting are the host keys that need a comparison.
	Waiting []core.HostKey `json:"waiting"`
	// Findings are the open findings after the first scan.
	Findings []core.Finding `json:"findings"`
	Problems Problems       `json:"problems"`
}

// ChooseKeyForm is step 2 of "Add a machine".
type ChooseKeyForm struct {
	CredentialID string `form:"credential_id" json:"credential_id"`
}

// NextForm is a form with one button, and the page to go to afterwards.
type NextForm struct {
	Next string `form:"next" json:"next,omitempty"`
}
```

#### `machine-settings`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /machines/{id}/edit` | operator | `machineSettings` |  |
| `POST /machines/{id}` | operator | `changeMachine` | `MachineSettingsForm` |

Examples: `machine-settings.error.json`, `machine-settings.json`

```go
// MachineSettingsPage changes what a person says about a machine.
type MachineSettingsPage struct {
	Machine     core.Machine        `json:"machine"`
	Form        MachineSettingsForm `json:"form"`
	Credentials []core.Credential   `json:"credentials"`
	Tags        []core.TagCount     `json:"tags"`
	Owners      []string            `json:"owners"`
	Problems    Problems            `json:"problems"`
}

// MachineSettingsForm changes a machine. Enabled is a box: without it the
// machine is switched off.
type MachineSettingsForm struct {
	Name         string  `form:"name" json:"name"`
	CredentialID *string `form:"credential_id" json:"credential_id"`
	Tags         string  `form:"tags" json:"tags"`
	Owner        string  `form:"owner" json:"owner"`
	Importance   string  `form:"importance" json:"importance"`
	Internet     string  `form:"internet" json:"internet"`
	Notes        string  `form:"notes" json:"notes"`
	Enabled      bool    `form:"enabled" json:"enabled"`
}
```

#### `access`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /access` | viewer | `access` |  |

Examples: `access.json`

```go
// AccessPage lists the machines that cannot be read, or are read less well
// than before, by cause, with the first machines of each. The whole list of a
// cause is /machines with Filter as the query.
type AccessPage struct {
	Overview core.AccessOverview `json:"overview"`
	Groups   []AccessCause       `json:"groups"`
	Health   core.MachineHealth  `json:"health"`
}

// AccessCause is one group of /access.
type AccessCause struct {
	core.AccessGroup
	Filter string         `json:"filter"`
	First  []core.Machine `json:"first"`
}
```

#### `host-key`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /host-keys/{id}` | viewer | `hostKey` |  |
| `POST /host-keys/{id}/compare` | operator | `compareHostKey` | `CompareForm` |
| `POST /host-keys/{id}/approve-changed` | admin, fresh proof | `approveChangedKey` | `ChangedKeyForm` |

Examples: `host-key.error.json`, `host-key.json`

```go
// HostKeyPage is one key that waits, next to the approved ones of its
// machine. Changed is true when there is an approved one: then only an admin
// decides, with a fresh proof of identity.
type HostKeyPage struct {
	Key      core.HostKey   `json:"key"`
	Machine  core.Machine   `json:"machine"`
	Trusted  []core.HostKey `json:"trusted"`
	Changed  bool           `json:"changed"`
	Compare  CompareForm    `json:"compare"`
	Form     ChangedKeyForm `json:"form"`
	Problems Problems       `json:"problems"`
}

// CompareForm is what somebody pasted from the machine: a fingerprint, or
// lines of ssh-keygen, ssh-keyscan or .pub files.
type CompareForm struct {
	Text string `form:"text" json:"text"`
	Next string `form:"next" json:"next,omitempty"`
}

// ChangedKeyForm approves a changed host key. History is "keep" (the same
// machine, its findings go on) or "new" (it was rebuilt, a new machine starts).
type ChangedKeyForm struct {
	Fingerprint string `form:"fingerprint" json:"fingerprint"`
	History     string `form:"history" json:"history"`
	Reason      string `form:"reason" json:"reason"`
}
```

#### `host-keys`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /host-keys` | viewer | `hostKeys` |  |
| `POST /host-keys/compare` | operator | `compareHostKeys` | `CompareForm` |

Examples: `host-keys.json`

```go
// HostKeysPage lists the keys that wait for a decision: first keys, which an
// operator approves after a comparison, and changed ones, which an admin
// decides one by one.
type HostKeysPage struct {
	New     []core.HostKey `json:"new"`
	Changed []core.HostKey `json:"changed"`
	Next    string         `json:"next,omitempty"`
	Form    CompareForm    `json:"form"`
	// Compared has the ids of the keys that the pasted text spoke about.
	Compared []string `json:"compared,omitempty"`
	Problems Problems `json:"problems"`
}
```

#### `host-keys-confirm`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /host-keys/approve` | operator | `approveHostKeys` | `ApproveForm` |
| `POST /host-keys/{id}/approve` | operator | `approveHostKey` | `ApproveOneForm` |

Examples: `host-keys-confirm.json`

```go
// HostKeysConfirmPage asks what the comparison was, when nobody has made one.
type HostKeysConfirmPage struct {
	Form     ApproveForm    `json:"form"`
	Keys     []core.HostKey `json:"keys"`
	Problems Problems       `json:"problems"`
}

// ApproveForm approves first host keys. Each value of Keys is the id of a key,
// a space and the fingerprint that the page showed. Without a stored
// comparison somebody has to say that they compared by hand, or why that is
// not needed.
type ApproveForm struct {
	Keys   []string `form:"keys" json:"keys"`
	ByHand bool     `form:"by_hand" json:"by_hand"`
	Reason string   `form:"reason" json:"reason"`
	Next   string   `form:"next" json:"next,omitempty"`
}

// ApproveOneForm approves the first host key of one machine.
type ApproveOneForm struct {
	Fingerprint string `form:"fingerprint" json:"fingerprint"`
	ByHand      bool   `form:"by_hand" json:"by_hand"`
	Reason      string `form:"reason" json:"reason"`
	Next        string `form:"next" json:"next,omitempty"`
}
```

#### `credentials`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /credentials` | operator | `credentials` |  |

Examples: `credentials.json`

```go
// CredentialsPage lists the SSH keys, the public halves.
type CredentialsPage struct {
	Credentials []core.Credential `json:"credentials"`
	Next        string            `json:"next,omitempty"`
}
```

#### `credential-new`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /credentials/new` | admin, fresh proof | `credentialNew` |  |
| `POST /credentials/generate` | admin, fresh proof | `generateCredential` | `CredentialForm` |
| `POST /credentials/import` | admin, fresh proof | `importCredential` | `CredentialForm` |

Examples: `credential-new.error.json`, `credential-new.json`

```go
// CredentialNewPage makes or imports a key. Import says which form had a
// problem.
type CredentialNewPage struct {
	Form     CredentialForm `json:"form"`
	Import   bool           `json:"import"`
	Problems Problems       `json:"problems"`
}

// CredentialForm makes a key pair, or takes a private key from somewhere
// else. The private key and its passphrase are never sent back.
type CredentialForm struct {
	Name       string `form:"name" json:"name"`
	PrivateKey Secret `form:"private_key" json:"-"`
	Passphrase Secret `form:"passphrase" json:"-"`
	Next       string `form:"next" json:"next,omitempty"`
}
```

#### `credential`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /credentials/{id}` | operator | `credential` |  |
| `POST /credentials/{id}/delete` | admin, fresh proof | `deleteCredential` | no field |

Examples: `credential.error.json`, `credential.json`

```go
// CredentialPage is one key with the machines that use it.
type CredentialPage struct {
	Credential core.Credential `json:"credential"`
	Machines   []core.Machine  `json:"machines"`
	Next       string          `json:"next,omitempty"`
	// Setup has the commands that install the key for the default account.
	Setup    core.AccountSetup `json:"setup"`
	Problems Problems          `json:"problems"`
}
```

#### `scans`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /scans` | viewer | `scans` |  |

Examples: `scans.json`

```go
// ScansPage lists scans, the last one first. The filter has kind, state,
// trigger, machine and schedule.
type ScansPage struct {
	Filter Query       `json:"filter"`
	Scans  []core.Scan `json:"scans"`
	Next   string      `json:"next,omitempty"`
}
```

#### `scan-new`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /scans` | operator | `startScan` | `ScanForm` |
| `GET /scans/new` | operator | `scanNew` |  |

Examples: `scan-new.error.json`, `scan-new.json`

```go
// ScanNewPage starts a scan.
type ScanNewPage struct {
	Form     ScanForm           `json:"form"`
	Tags     []core.TagCount    `json:"tags"`
	Machines []core.Machine     `json:"machines"`
	Health   core.MachineHealth `json:"health"`
	Content  core.ContentStatus `json:"content"`
	Problems Problems           `json:"problems"`
}

// ScanForm starts a scan. What is "all", "tags", "machines" or "rest": the
// machines that another scan left without an answer (Scan is its id).
type ScanForm struct {
	What     string   `form:"what" json:"what"`
	Tags     []string `form:"tags" json:"tags"`
	Machines []string `form:"machine_ids" json:"machine_ids"`
	Scan     string   `form:"not_checked_by" json:"not_checked_by,omitempty"`
	Strict   bool     `form:"strict" json:"strict"`
	Kind     string   `form:"kind" json:"kind"`
}
```

#### `scan`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /scans/{id}` | viewer | `scan` |  |

Examples: `scan.json`

```go
// ScanPage is one scan. While it runs, Progress has the state and the script
// asks /api/v1/scans/{id}/progress for the next one.
type ScanPage struct {
	Scan     core.Scan          `json:"scan"`
	Progress *core.ScanProgress `json:"progress,omitempty"`
	Schedule *core.Schedule     `json:"schedule,omitempty"`
	// NotChecked are the machines without an answer, Checked the others. The
	// parameter states picks what Checked lists.
	NotChecked []core.ScanTarget `json:"not_checked"`
	Checked    []core.ScanTarget `json:"checked"`
	Next       string            `json:"next,omitempty"`
	// Changes is what the scan did to findings. It is nil for an access check
	// and while the scan runs.
	Changes *core.ScanChanges `json:"changes,omitempty"`
}
```

#### `schedules`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /schedules` | operator | `schedules` |  |

Examples: `schedules.json`

```go
// SchedulesPage lists the scan schedules, each with its next runs.
type SchedulesPage struct {
	Schedules []ScheduleRow `json:"schedules"`
	Next      string        `json:"next,omitempty"`
}

// ScheduleRow is a schedule with its next runs.
type ScheduleRow struct {
	core.Schedule
	Runs []time.Time `json:"runs"`
}
```

#### `schedule`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /schedules/new` | operator | `scheduleNew` |  |
| `POST /schedules` | operator | `saveSchedule` | `ScheduleForm` |
| `GET /schedules/{id}` | operator | `schedule` |  |
| `POST /schedules/{id}` | operator | `saveSchedule` | `ScheduleForm` |

Examples: `schedule.error.json`, `schedule.json`, `schedule.new.json`

```go
// SchedulePage makes or changes one schedule. Schedule is nil for a new one.
type SchedulePage struct {
	Schedule *core.Schedule `json:"schedule"`
	Form     ScheduleForm   `json:"form"`
	// Runs are the next runs of what the form says.
	Runs     []time.Time     `json:"runs"`
	Last     []core.Scan     `json:"last"`
	Tags     []core.TagCount `json:"tags"`
	Machines []core.Machine  `json:"machines"`
	Problems Problems        `json:"problems"`
}

// ScheduleForm makes or changes a schedule. What is "all", "tags" or
// "machines". Do is "preview" to see the next runs, anything else saves.
type ScheduleForm struct {
	Name     string   `form:"name" json:"name"`
	What     string   `form:"what" json:"what"`
	Tags     []string `form:"tags" json:"tags"`
	Machines []string `form:"machine_ids" json:"machine_ids"`
	CadenceForm
	LatestStart string `form:"latest_start" json:"latest_start"`
	Strict      bool   `form:"strict" json:"strict"`
	Enabled     bool   `form:"enabled" json:"enabled"`
	Do          string `form:"do" json:"do,omitempty"`
}

// CadenceForm says when something runs. Kind is a core.CadenceKind. Time and
// LatestStart are "05:00" in Zone. Day is 1 to 28, or -1 for the last day.
type CadenceForm struct {
	Kind     string `form:"cadence" json:"cadence"`
	Hours    int    `form:"hours" json:"hours"`
	Weekdays []int  `form:"weekdays" json:"weekdays"`
	Week     int    `form:"week" json:"week"`
	Day      int    `form:"day" json:"day"`
	Time     string `form:"time" json:"time"`
	Zone     string `form:"zone" json:"zone"`
}
```

#### `discovery`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /discovery` | operator | `discovery` |  |
| `POST /discovery` | operator | `startDiscovery` | `DiscoveryForm` |

Examples: `discovery.error.json`, `discovery.json`

```go
// DiscoveryPage starts a search and lists the earlier ones. Networks is empty
// when the configuration names none: the function is off then.
type DiscoveryPage struct {
	Networks []string             `json:"networks"`
	Ports    []core.DiscoveryPort `json:"ports"`
	// Rate is the number of tries in a second, for the text about the time
	// that a search takes.
	Rate     int              `json:"rate"`
	Earlier  []core.Discovery `json:"earlier"`
	Next     string           `json:"next,omitempty"`
	Form     DiscoveryForm    `json:"form"`
	Problems Problems         `json:"problems"`
}

// DiscoveryForm searches a network. Network is one of the page or a part of
// one, in CIDR form. Other holds more ports, separated by commas.
type DiscoveryForm struct {
	Network string `form:"network" json:"network"`
	Ports   []int  `form:"ports" json:"ports"`
	Other   string `form:"other" json:"other"`
}
```

#### `discovery-run`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /discovery/{id}` | operator | `discoveryRun` |  |
| `POST /discovery/{id}/add` | operator | `addFound` | `AddFoundForm` |

Examples: `discovery-run.error.json`, `discovery-run.json`

```go
// DiscoveryRunPage is one search. New are the addresses that belong to no
// known machine, Known the others.
type DiscoveryRunPage struct {
	Discovery   core.Discovery        `json:"discovery"`
	New         []core.DiscoveredHost `json:"new"`
	Known       []core.DiscoveredHost `json:"known"`
	Next        string                `json:"next,omitempty"`
	Credentials []core.Credential     `json:"credentials"`
	Form        AddFoundForm          `json:"form"`
	Problems    Problems              `json:"problems"`
}

// AddFoundForm adds machines that a search has found. Hosts are addresses,
// Names has one name for each address, in the same order. An empty name means
// the one that the search found, or the address. The other fields are for all of
// them.
type AddFoundForm struct {
	Hosts        []string `form:"hosts" json:"hosts"`
	Names        []string `form:"names" json:"names"`
	User         string   `form:"user" json:"user"`
	CredentialID string   `form:"credential_id" json:"credential_id"`
	Tags         string   `form:"tags" json:"tags"`
	Owner        string   `form:"owner" json:"owner"`
}
```

#### `reports`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reports` | viewer | `reports` |  |

Examples: `reports.json`

```go
// ReportsPage lists reports, the last one first.
type ReportsPage struct {
	Reports []core.Report `json:"reports"`
	Next    string        `json:"next,omitempty"`
}
```

#### `report-new`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reports/new` | operator | `reportNew` |  |
| `POST /reports` | operator | `createReport` | `ReportDefinitionForm` |

Examples: `report-new.error.json`, `report-new.json`

```go
// ReportNewPage asks for a report. ?type= picks a type and ?template= a
// template to start from. ?machine= makes the report of one machine.
type ReportNewPage struct {
	Form     ReportDefinitionForm `json:"form"`
	Choices  ReportChoices        `json:"choices"`
	Problems Problems             `json:"problems"`
}

// ReportDefinitionForm is what a report shall have in it, for a new report, a
// template and a plan. Covers is "all", "machines", "tags" or "owners", and
// Values names them. Period is a core.PeriodKind or "" for the state now.
type ReportDefinitionForm struct {
	Type       string   `form:"type" json:"type"`
	Title      string   `form:"title" json:"title"`
	Intro      string   `form:"intro" json:"intro"`
	Handling   string   `form:"handling" json:"handling"`
	Covers     string   `form:"covers" also:"scope" json:"covers"`
	Machines   []string `form:"machine_ids" json:"machine_ids"`
	Tags       []string `form:"tags" json:"tags"`
	Owners     []string `form:"owners" json:"owners"`
	PerOwner   bool     `form:"per_owner" json:"per_owner"`
	Verdicts   []string `form:"verdicts" json:"verdicts"`
	Priorities []string `form:"priorities" json:"priorities"`
	KEVOnly    bool     `form:"kev_only" json:"kev_only"`
	Period     string   `form:"period" json:"period"`
	Days       int      `form:"days" json:"days"`
	From       Date     `form:"from" json:"from"`
	To         Date     `form:"to" json:"to"`
	FromScan   string   `form:"from_scan" json:"from_scan"`
	ToScan     string   `form:"to_scan" json:"to_scan"`
	Sections   []string `form:"sections" json:"sections"`
	Columns    []string `form:"columns" json:"columns"`
	Formats    []string `form:"formats" json:"formats"`
	Zone       string   `form:"report_zone" also:"zone" json:"report_zone"`
	PageSize   string   `form:"page_size" json:"page_size"`
	BrandID    string   `form:"brand_id" json:"brand_id"`
	TemplateID string   `form:"template_id" json:"template_id"`
}

// ReportChoices is what the forms for reports, templates and plans offer.
type ReportChoices struct {
	Types     []ReportTypeChoice    `json:"types"`
	Templates []core.ReportTemplate `json:"templates"`
	Brands    []core.Brand          `json:"brands"`
	Tags      []core.TagCount       `json:"tags"`
	Owners    []string              `json:"owners"`
	Machines  []core.Machine        `json:"machines"`
}

// ReportTypeChoice is one of the nine types with its parts.
type ReportTypeChoice struct {
	Type     core.ReportType      `json:"type"`
	Label    string               `json:"label"`
	Sections []core.ReportSection `json:"sections"`
	Columns  []string             `json:"columns"`
	Formats  []core.ReportFormat  `json:"formats"`
	Period   core.ReportPeriod    `json:"period"`
}
```

#### `report`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reports/{id}` | viewer | `report` |  |

Examples: `report.json`

```go
// ReportPage is one report with its files. Formats are those that it can have:
// one that is missing in Report.Files is made when somebody asks for it.
type ReportPage struct {
	Report   core.Report          `json:"report"`
	Formats  []core.ReportFormat  `json:"formats"`
	Sections []core.ReportSection `json:"sections"`
	Plan     *core.ReportPlan     `json:"plan,omitempty"`
}
```

#### `report-templates`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reports/templates` | operator | `reportTemplates` |  |

Examples: `report-templates.json`

```go
// ReportTemplatesPage lists templates and brands next to the built-in types.
type ReportTemplatesPage struct {
	Templates []core.ReportTemplate `json:"templates"`
	Next      string                `json:"next,omitempty"`
	Brands    []core.Brand          `json:"brands"`
	Types     []ReportTypeChoice    `json:"types"`
}
```

#### `report-template`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /reports/templates` | operator | `saveTemplate` | `TemplateForm` |
| `GET /reports/templates/new` | operator | `reportTemplateNew` |  |
| `GET /reports/templates/{id}` | operator | `reportTemplate` |  |
| `POST /reports/templates/{id}` | operator | `saveTemplate` | `TemplateForm` |

Examples: `report-template.error.json`, `report-template.json`

```go
// ReportTemplatePage makes or changes a template. Template is nil for a new
// one: POST /reports/templates makes it.
type ReportTemplatePage struct {
	Template *core.ReportTemplate `json:"template"`
	Form     TemplateForm         `json:"form"`
	Choices  ReportChoices        `json:"choices"`
	Problems Problems             `json:"problems"`
}

// TemplateForm is a name and a definition.
type TemplateForm struct {
	Name string `form:"name" json:"name"`
	ReportDefinitionForm
}
```

#### `report-brands`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reports/brands` | operator | `brands` |  |

Examples: `report-brands.json`

```go
// BrandsPage lists the senders of reports.
type BrandsPage struct {
	Brands []core.Brand `json:"brands"`
	Next   string       `json:"next,omitempty"`
}
```

#### `report-brand`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /reports/brands` | operator | `saveBrand` | `BrandForm` |
| `GET /reports/brands/new` | operator | `brandNew` |  |
| `GET /reports/brands/{id}` | operator | `brand` |  |
| `POST /reports/brands/{id}` | operator | `saveBrand` | `BrandForm` |

Examples: `report-brand.error.json`, `report-brand.json`

```go
// BrandPage makes or changes a brand. Brand is nil for a new one. The logo of
// a stored one is at /reports/brands/logo/{id}.
type BrandPage struct {
	Brand    *core.Brand     `json:"brand"`
	Form     BrandForm       `json:"form"`
	Tags     []core.TagCount `json:"tags"`
	Problems Problems        `json:"problems"`
}

// BrandForm is a sender. Logo is a PNG or JPEG file, NoLogo takes the stored
// one away.
type BrandForm struct {
	Name        string  `form:"name" json:"name"`
	PreparedFor string  `form:"prepared_for" json:"prepared_for"`
	PreparedBy  string  `form:"prepared_by" json:"prepared_by"`
	Contact     string  `form:"contact" json:"contact"`
	Footer      string  `form:"footer" json:"footer"`
	Accent      string  `form:"accent" json:"accent"`
	Tag         string  `form:"tag" json:"tag"`
	HideProduct bool    `form:"hide_product" json:"hide_product"`
	Logo        *Upload `form:"logo" json:"logo,omitempty"`
	NoLogo      bool    `form:"no_logo" json:"no_logo"`
}
```

#### `report-plans`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reports/plans` | operator | `reportPlans` |  |

Examples: `report-plans.json`

```go
// ReportPlansPage lists the planned reports.
type ReportPlansPage struct {
	Plans        []core.ReportPlan     `json:"plans"`
	Next         string                `json:"next,omitempty"`
	Destinations []core.DestinationRef `json:"destinations"`
}
```

#### `report-plan`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /reports/plans` | operator | `savePlan` | `PlanForm` |
| `GET /reports/plans/new` | operator | `planNew` |  |
| `GET /reports/plans/{id}` | operator | `plan` |  |
| `POST /reports/plans/{id}` | operator | `savePlan` | `PlanForm` |

Examples: `report-plan.error.json`, `report-plan.json`

```go
// ReportPlanPage makes or changes a plan. Plan is nil for a new one, which
// ?template= begins with a saved definition.
type ReportPlanPage struct {
	Plan         *core.ReportPlan      `json:"plan"`
	Form         PlanForm              `json:"form"`
	Runs         []time.Time           `json:"runs"`
	Choices      ReportChoices         `json:"choices"`
	Schedules    []core.Schedule       `json:"schedules"`
	Destinations []core.DestinationRef `json:"destinations"`
	Problems     Problems              `json:"problems"`
}

// PlanForm plans a report. When is "cadence", "schedule" (after a scan
// schedule, AfterScheduleID) or "hand". With a template (UseTemplate) the
// definition is that of the template at each run.
type PlanForm struct {
	Name            string `form:"name" json:"name"`
	When            string `form:"when" json:"when"`
	AfterScheduleID string `form:"after_schedule_id" json:"after_schedule_id"`
	CadenceForm
	UseTemplate  bool     `form:"use_template" json:"use_template"`
	Destinations []string `form:"destinations" json:"destinations"`
	Attach       bool     `form:"attach" json:"attach"`
	OnlyChanges  bool     `form:"only_changes" json:"only_changes"`
	Enabled      bool     `form:"enabled" json:"enabled"`
	ReportDefinitionForm
}
```

#### `detections`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /detections` | viewer | `detections` |  |

Examples: `detections.feed.json`, `detections.json`

```go
// DetectionsPage lists what the active content can check. The filter has q,
// severity, tier, kev, reviewed, probe, conditions, platform, found, origin,
// group, product, type and tag. Words has what the last four can be.
type DetectionsPage struct {
	Filter     Query                `json:"filter"`
	Content    core.ContentStatus   `json:"content"`
	Counts     core.DetectionCounts `json:"counts"`
	Words      core.DetectionWords  `json:"words"`
	Detections []core.DetectionRow  `json:"detections"`
	Next       string               `json:"next,omitempty"`
}
```

#### `detection`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /detections/{id}` | viewer | `detection` |  |

Examples: `detection.feed.json`, `detection.json`

```go
// DetectionPage is one detection: how it decides, on what it rests, who
// reviewed it and which machines it hits.
type DetectionPage struct {
	core.DetectionDetail
	Findings []core.Finding      `json:"findings"`
	Next     string              `json:"next,omitempty"`
	Counts   []core.FindingCount `json:"counts"`
}
```

#### `review`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /review` | reviewer | `review` |  |

Examples: `review.json`

```go
// ReviewPage lists the detection files that wait for a person, and the
// decisions of the past.
type ReviewPage struct {
	Items   []core.ReviewItem `json:"items"`
	Decided []core.Review     `json:"decided"`
	Next    string            `json:"next,omitempty"`
}
```

#### `review-item`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /review/{id}` | reviewer | `reviewItem` |  |
| `POST /review/{id}/evaluate` | reviewer | `tryDetection` | `TryForm` |
| `POST /review/{id}` | reviewer | `decideReview` | `ReviewForm` |

Examples: `review-item.error.json`, `review-item.json`, `review-item.tried.json`

```go
// ReviewItemPage is one detection file with everything that a reviewer needs.
type ReviewItemPage struct {
	core.ReviewDetail
	Machines []core.Machine `json:"machines"`
	Try      TryForm        `json:"try"`
	// Result is what the detection says about the machine of Try. Tried is
	// true when it ran: no result then means that the detection does not
	// apply to the machine.
	Tried    bool           `json:"tried"`
	Result   *model.Finding `json:"result"`
	Chain    *core.Chain    `json:"chain,omitempty"`
	Form     ReviewForm     `json:"form"`
	Problems Problems       `json:"problems"`
}

// TryForm runs a detection against the facts of one machine, read now.
type TryForm struct {
	MachineID string `form:"machine_id" json:"machine_id"`
}

// ReviewForm is a decision about the bytes with the digest SHA256. Answers has
// the numbers, from 0, of the questions of the checklist that are answered with
// yes. Notes has one line for each question, in their order, or nothing.
// Decision is "approved" or "rejected".
type ReviewForm struct {
	SHA256   string   `form:"sha256" json:"sha256"`
	Answers  []int    `form:"yes" also:"answers" json:"yes"`
	Notes    []string `form:"notes" json:"notes"`
	Decision string   `form:"decision" json:"decision"`
	Comment  string   `form:"comment" json:"comment"`
}
```

#### `settings-users`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /settings/users` | admin | `users` |  |

Examples: `settings-users.json`

```go
// UsersPage lists the accounts.
type UsersPage struct {
	Users []core.User `json:"users"`
	Next  string      `json:"next,omitempty"`
}
```

#### `settings-user-new`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /settings/users` | admin, fresh proof | `createUser` | `UserNewForm` |
| `GET /settings/users/new` | admin, fresh proof | `userNew` |  |

Examples: `settings-user-new.error.json`, `settings-user-new.json`

```go
// UserNewPage asks for a new account.
type UserNewPage struct {
	Form     UserNewForm `json:"form"`
	Roles    []core.Role `json:"roles"`
	Problems Problems    `json:"problems"`
}

// UserNewForm makes an account. The console makes its one-time password.
type UserNewForm struct {
	Name        string   `form:"name" json:"name"`
	DisplayName string   `form:"display_name" json:"display_name"`
	Roles       []string `form:"roles" json:"roles"`
}
```

#### `settings-password`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /settings/users` | admin, fresh proof | `createUser` | `UserNewForm` |
| `POST /settings/users/{id}/reset-password` | admin, fresh proof | `resetPassword` | no field |

Examples: `settings-password.json`

```go
// OneTimePasswordPage shows a one-time password, once. It works for 48 hours
// and only for choosing a new password.
type OneTimePasswordPage struct {
	User     core.User `json:"user"`
	Password string    `json:"password"`
	Hours    int       `json:"hours"`
	// New is true for an account that was just made.
	New bool `json:"new"`
}
```

#### `settings-user`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /settings/users/{id}` | admin | `user` |  |
| `POST /settings/users/{id}` | admin, fresh proof | `changeUser` | `UserForm` |

Examples: `settings-user.error.json`, `settings-user.json`

```go
// UserPage is one account, with its sessions and what it did lately.
type UserPage struct {
	User     core.User          `json:"user"`
	Self     bool               `json:"self"`
	Sessions []core.SessionInfo `json:"sessions"`
	Lately   []core.AuditEntry  `json:"lately"`
	Roles    []core.Role        `json:"roles"`
	Form     UserForm           `json:"form"`
	Problems Problems           `json:"problems"`
}

// UserForm changes an account. Enabled is a box.
type UserForm struct {
	DisplayName string   `form:"display_name" json:"display_name"`
	Roles       []string `form:"roles" json:"roles"`
	Enabled     bool     `form:"enabled" json:"enabled"`
}
```

#### `settings-tokens`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /settings/tokens` | admin | `tokens` |  |
| `POST /settings/tokens` | admin, fresh proof | `createToken` | `TokenForm` |

Examples: `settings-tokens.error.json`, `settings-tokens.json`

```go
// TokensPage lists the API tokens and has the form for a new one.
type TokensPage struct {
	Tokens []core.APIToken `json:"tokens"`
	Next   string          `json:"next,omitempty"`
	// Roles are those that a token of this person can have.
	Roles    []core.Role `json:"roles"`
	LastDay  Date        `json:"last_day"`
	Form     TokenForm   `json:"form"`
	Problems Problems    `json:"problems"`
}

// TokenForm makes an API token. Roles are at most those of the person who
// makes it.
type TokenForm struct {
	Name    string   `form:"name" json:"name"`
	Roles   []string `form:"roles" json:"roles"`
	Expires Date     `form:"expires_at" json:"expires_at"`
}
```

#### `settings-token`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /settings/tokens` | admin, fresh proof | `createToken` | `TokenForm` |

Examples: `settings-token.json`

```go
// TokenMadePage shows the text of a token, once.
type TokenMadePage struct {
	Token core.APIToken `json:"token"`
	Text  string        `json:"text"`
}
```

#### `settings-content`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /settings/content` | viewer | `content` |  |
| `POST /settings/content/pull` | operator | `pullContent` | no field |

Examples: `settings-content.json`

```go
// ContentPage is the state of the detection content and what earlier versions
// changed.
type ContentPage struct {
	Status core.ContentStatus `json:"status"`
	// PullEvery and MaxAge are durations such as "1h0m0s".
	PullEvery string                `json:"pull_every"`
	MaxAge    string                `json:"max_age"`
	Versions  []core.ContentVersion `json:"versions"`
	Next      string                `json:"next,omitempty"`
	Counts    core.DetectionCounts  `json:"counts"`
	Problems  Problems              `json:"problems"`
}
```

#### `settings-due-dates`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /settings/due-dates` | admin | `dueDates` |  |
| `POST /settings/due-dates` | admin | `setDueDates` | `DueDatesForm` |

Examples: `settings-due-dates.first.json`, `settings-due-dates.json`, `settings-due-dates.preview.json`

```go
// DueDatesPage sets the target dates. Current is the policy in force, nil
// before the first one: the form then has suggestions that nobody has saved.
type DueDatesPage struct {
	Current *core.TargetPolicy `json:"current"`
	// Custom is true when the policy has rules that the table cannot show.
	// Saving the table would drop them, and the page says so.
	Custom   bool                `json:"custom"`
	Form     DueDatesForm        `json:"form"`
	Preview  *core.TargetPreview `json:"preview,omitempty"`
	Versions []core.TargetPolicy `json:"versions"`
	Next     string              `json:"next,omitempty"`
	Problems Problems            `json:"problems"`
}

// DueDatesForm is a table of days. A row is a priority or "known exploited",
// a column is every machine, important ones, or those reachable from the
// internet. An empty cell is no rule, and the shortest one that fits counts.
// Do is "preview", "save" or "off".
type DueDatesForm struct {
	KevAll           string `form:"kev_all" json:"kev_all"`
	KevHigh          string `form:"kev_important" json:"kev_important"`
	KevInternet      string `form:"kev_internet" json:"kev_internet"`
	CriticalAll      string `form:"critical_all" json:"critical_all"`
	CriticalHigh     string `form:"critical_important" json:"critical_important"`
	CriticalInternet string `form:"critical_internet" json:"critical_internet"`
	HighAll          string `form:"high_all" json:"high_all"`
	HighHigh         string `form:"high_important" json:"high_important"`
	HighInternet     string `form:"high_internet" json:"high_internet"`
	MediumAll        string `form:"medium_all" json:"medium_all"`
	MediumHigh       string `form:"medium_important" json:"medium_important"`
	MediumInternet   string `form:"medium_internet" json:"medium_internet"`
	LowAll           string `form:"low_all" json:"low_all"`
	LowHigh          string `form:"low_important" json:"low_important"`
	LowInternet      string `form:"low_internet" json:"low_internet"`
	Do               string `form:"do" json:"do,omitempty"`
}
```

#### `settings-reports`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /settings/reports` | admin | `reportSettings` |  |
| `POST /settings/reports` | admin | `saveReportSettings` | `ReportSettingsForm` |

Examples: `settings-reports.error.json`, `settings-reports.json`

```go
// ReportSettingsPage says to which mail domains a report may go as a file.
type ReportSettingsPage struct {
	Form     ReportSettingsForm `json:"form"`
	MaxMB    int                `json:"max_mb"`
	Problems Problems           `json:"problems"`
}

// ReportSettingsForm has one mail domain in each line.
type ReportSettingsForm struct {
	Domains string `form:"attachment_domains" json:"attachment_domains"`
}
```

#### `settings-notifications`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /settings/notifications` | admin | `notifications` |  |

Examples: `settings-notifications.json`

```go
// NotificationsPage lists the destinations with their last message. On is
// false when the configuration names no network for messages.
type NotificationsPage struct {
	On           bool             `json:"on"`
	Destinations []DestinationRow `json:"destinations"`
	Next         string           `json:"next,omitempty"`
	Events       []NoticeChoice   `json:"events"`
}

// DestinationRow is a destination with its last message, nil without one.
type DestinationRow struct {
	core.Destination
	Last *core.Delivery `json:"last"`
}

// NoticeChoice is one event that a destination can get.
type NoticeChoice struct {
	Kind  core.NoticeKind `json:"kind"`
	Label string          `json:"label"`
}
```

#### `settings-destination`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `POST /settings/notifications` | admin | `saveDestination` | `DestinationForm` |
| `GET /settings/notifications/new` | admin | `destinationNew` |  |
| `GET /settings/notifications/{id}` | admin | `destination` |  |
| `POST /settings/notifications/{id}` | admin | `saveDestination` | `DestinationForm` |
| `POST /settings/notifications/{id}/test` | admin | `testDestination` | no field |

Examples: `settings-destination.error.json`, `settings-destination.json`

```go
// DestinationPage makes or changes a destination. Destination is nil for a
// new one.
type DestinationPage struct {
	On          bool              `json:"on"`
	Destination *core.Destination `json:"destination"`
	Form        DestinationForm   `json:"form"`
	Events      []NoticeChoice    `json:"events"`
	Deliveries  []core.Delivery   `json:"deliveries"`
	Next        string            `json:"next,omitempty"`
	Problems    Problems          `json:"problems"`
}

// DestinationForm is a mail server or a webhook. URL is for a webhook, Host,
// Port and the fields after it for mail. TLS is "starttls" or "tls". Secret is
// the mail password or the shared key of the webhook: empty keeps the stored
// one. Events are sent at once, Daily once a day.
type DestinationForm struct {
	Kind       string   `form:"kind" json:"kind"`
	Name       string   `form:"name" json:"name"`
	URL        string   `form:"url" also:"address" json:"url"`
	Host       string   `form:"host" also:"address" json:"host"`
	Port       int      `form:"port" json:"port"`
	TLS        string   `form:"tls" json:"tls"`
	From       string   `form:"from" json:"from"`
	Recipients string   `form:"recipients" json:"recipients"`
	Username   string   `form:"username" json:"username"`
	Secret     Secret   `form:"secret" json:"-"`
	Events     []string `form:"events" json:"events"`
	Daily      []string `form:"daily" json:"daily"`
	DailyAt    string   `form:"daily_at" json:"daily_at"`
	Zone       string   `form:"zone" json:"zone"`
	Enabled    bool     `form:"enabled" json:"enabled"`
}
```

#### `settings-audit`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /settings/audit` | admin | `audit` |  |

Examples: `settings-audit.empty.json`, `settings-audit.json`

```go
// AuditPage is the audit log, the last entry first. The filter has q, area,
// actor (an id), address, outcome, from and to (days, both included).
type AuditPage struct {
	Filter  Query             `json:"filter"`
	Entries []AuditRow        `json:"entries"`
	Next    string            `json:"next,omitempty"`
	Total   int               `json:"total"`
	Areas   []AuditAreaChoice `json:"areas"`
}

// AuditRow is an entry with the name of its action for people.
type AuditRow struct {
	core.AuditEntry
	What string `json:"what"`
}

// AuditAreaChoice is an area of the filter.
type AuditAreaChoice struct {
	Area  core.AuditArea `json:"area"`
	Label string         `json:"label"`
}
```

#### `report-builder`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reports/builder` | operator | `reportBuilder` |  |
| `POST /reports/builder` | operator | `buildReport` | `ReportBuilderForm` |

Examples: `report-builder.error.json`, `report-builder.json`, `report-builder.preview.json`

```go
// ReportBuilderPage puts a custom report together. ?starter= begins with one of
// the starting points, ?template= changes a saved one, ?report= goes on from a
// report that was made, also from one of the nine types, and ?basket=1 takes
// what is in the basket.
type ReportBuilderPage struct {
	Form  ReportBuilderForm `json:"form"`
	Parts []ReportPartView  `json:"parts"`
	// Catalogue are the sections that can be added.
	Catalogue []core.CustomPart    `json:"catalogue"`
	Starters  []core.ReportStarter `json:"starters"`
	Choices   ReportChoices        `json:"choices"`
	// Formats are those that the report can have with its present parts.
	Formats []core.ReportFormat `json:"formats"`
	Basket  core.ReportBasket   `json:"basket"`
	// Picked names what Form picks, as the basket does.
	Picked int `json:"picked"`
	// Template is the one that "save" changes, nil without one.
	Template *core.ReportTemplate `json:"template"`
	// Preview is there after the button "preview".
	Preview  *core.ReportSize `json:"preview"`
	Problems Problems         `json:"problems"`
}

// ReportBuilderForm is a custom report. Everything but its parts is in
// ReportDefinitionForm, whose Type is always "custom". The type, sections and
// columns there are not used.
//
// The lists that begin with "part" have one entry for each part, in the same
// order: the page sends every field of every part, empty or not. PartSort is a
// column, with "-" in front for the highest first. PartRows is a number or
// nothing. PartCharts is "on" or "off". PartColumns are the ticked columns of
// all parts: the place of the part, counted from 0, a space and the name of the
// column, "2 due_at".
//
// Do says what the button does. "preview" shows the page with the size of the
// report, "create" makes it, "save" stores it in the template TemplateID and
// "save_new" in a new one with the name Name. "add" puts the section Add at the
// end, "up 2", "down 2" and "remove 2" move a part or take it away, and "update"
// shows the page again with what belongs to the parts as they are now. Every
// page works without a script because of these.
type ReportBuilderForm struct {
	Name string `form:"name" json:"name"`
	Do   string `form:"do" json:"do"`
	Add  string `form:"add" json:"add"`
	ReportDefinitionForm
	CoverNote string `form:"cover_note" json:"cover_note"`
	// LogoID is a stored picture, Logo a new one, NoLogo takes it away.
	LogoID string  `form:"logo_id" json:"logo_id"`
	Logo   *Upload `form:"logo" json:"logo,omitempty"`
	NoLogo bool    `form:"no_logo" json:"no_logo"`

	Parts       []string `form:"part" also:"items" json:"part"`
	PartHeading []string `form:"part_heading" json:"part_heading"`
	PartText    []string `form:"part_text" json:"part_text"`
	PartColumns []string `form:"part_columns" json:"part_columns"`
	PartSort    []string `form:"part_sort" json:"part_sort"`
	PartGroup   []string `form:"part_group" json:"part_group"`
	PartRows    []string `form:"part_rows" json:"part_rows"`
	PartDetail  []string `form:"part_detail" json:"part_detail"`
	PartCharts  []string `form:"part_charts" json:"part_charts"`

	// What was picked one by one. FromBasket takes the basket in its place.
	PickFindings   []string `form:"pick_findings" also:"picks.findings" json:"pick_findings"`
	PickMachines   []string `form:"pick_machines" also:"picks.machines" json:"pick_machines"`
	PickDetections []string `form:"pick_detections" also:"picks.detections" json:"pick_detections"`
	PickUpdates    []string `form:"pick_updates" also:"picks.updates" json:"pick_updates"`
	FromBasket     bool     `form:"from_basket" also:"picks" json:"from_basket"`
}

// ReportPartView is one part of the form as the page draws it.
type ReportPartView struct {
	// Index is the place of the part, which the buttons "up 2" and the columns
	// "2 due_at" name. First and Last have no button for one of the two ways.
	Index int  `json:"index"`
	First bool `json:"first"`
	Last  bool `json:"last"`
	// Text is true for an own text. Part then has nothing but its key.
	Text bool            `json:"text"`
	Part core.CustomPart `json:"part"`
	Item core.ReportItem `json:"item"`
	// Columns are those that can be chosen, with their labels and whether they
	// are.
	Columns []ColumnChoice `json:"columns"`
	// Problems are those of this part, by the short names heading, text,
	// columns, sort, group, rows, detail and section.
	Problems map[string]string `json:"problems"`
}

// ColumnChoice is a column that a part can show.
type ColumnChoice struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	On    bool   `json:"on"`
}
```

#### `report-basket`

| Route | Who | Handler | Form |
| --- | --- | --- | --- |
| `GET /reports/basket` | operator | `reportBasket` |  |

Examples: `report-basket.json`

```go
// ReportBasketPage is what the user has collected for a report.
type ReportBasketPage struct {
	Basket core.ReportBasket `json:"basket"`
}
```

#### Forms and downloads without a page of their own

The answer to a form is a redirect, to `next` when the form names a page. A problem is an error page.

| Route | Who | Handler | Fields |
| --- | --- | --- | --- |
| `POST /logout` | any session | `logout` | none |
| `POST /account/sessions/end` | signed in | `endOwnSession` | `id` |
| `POST /account/totp/disable` | signed in, fresh proof | `disableCodes` | none |
| `GET /findings/export` | viewer | `exportFindings` | a file |
| `POST /findings/check` | operator | `checkFindings` | `ids`, `all`, `filter`, `next`, `do`, `work`, `owner`, `due`, `note`, `ticket_url` |
| `POST /findings/{id}/check` | operator | `checkFinding` | none |
| `POST /exceptions/revoke` | operator | `endExceptions` | `ids`, `next` |
| `POST /filters/{id}/delete` | viewer | `deleteFilter` | `next` |
| `GET /machines/import/template` | operator | `importTemplate` | a file |
| `POST /machines/{id}/check` | operator | `checkMachine` | `do`, `next` |
| `POST /access/check` | operator | `checkAccess` | `ids`, `all`, `filter`, `next` |
| `POST /access/acknowledge` | operator | `acknowledgeAccess` | `ids`, `all`, `filter`, `next` |
| `POST /host-keys/{id}/reject` | operator | `rejectHostKey` | `next` |
| `GET /scans/{id}/report` | viewer | `scanReport` | a file |
| `POST /scans/{id}/cancel` | operator | `cancelScan` | none |
| `POST /schedules/{id}/run` | operator | `runSchedule` | none |
| `POST /schedules/{id}/delete` | operator | `deleteSchedule` | none |
| `POST /discovery/{id}/cancel` | operator | `cancelDiscovery` | none |
| `POST /reports/change` | operator | `changeReports` | `ids`, `do`, `next` |
| `GET /reports/{id}/files/{format}` | viewer | `reportFile` | a file |
| `POST /reports/{id}` | operator | `changeReport` | `do` |
| `POST /reports/templates/{id}/delete` | operator | `deleteOne` | none |
| `GET /reports/brands/logo/{id}` | operator | `brandLogo` | a file |
| `POST /reports/brands/{id}/delete` | operator | `deleteOne` | none |
| `POST /reports/plans/{id}/run` | operator | `runPlan` | none |
| `POST /reports/plans/{id}/delete` | operator | `deleteOne` | none |
| `POST /settings/users/{id}/sessions/end` | admin | `endUserSessions` | `id` |
| `POST /settings/users/{id}/reset-totp` | admin, fresh proof | `resetCodes` | none |
| `POST /settings/users/{id}/delete` | admin, fresh proof | `deleteOne` | none |
| `POST /settings/tokens/{id}/revoke` | admin | `deleteOne` | none |
| `POST /settings/notifications/deliveries/{id}/resend` | admin | `resendDelivery` | none |
| `POST /settings/notifications/{id}/delete` | admin | `deleteOne` | none |
| `GET /settings/audit/export` | admin | `exportAudit` | a file |
| `POST /reports/basket` | operator | `changeBasket` | `ids`, `all`, `filter`, `next`, `do` |
| `GET /reports/logos/{id}` | operator | `reportLogo` | a file |
| `POST /reports/templates/{id}/copy` | operator | `copyTemplate` | `name` |

<!-- end of pages -->

### 12.5 The report builder and the basket

Two pages have no template yet: `report-builder` (`/reports/builder`) and `report-basket` (`/reports/basket`). Section 12.4 has their types. Examples with real answers: `report-builder.json`, `report-builder.error.json`, `report-builder.preview.json`, `report-basket.json`. There is no drawing of them in `design/`.

**Ways into the builder**

| Address | Begins with |
| --- | --- |
| `/reports/builder` | The starting point for management |
| `?starter=executive`, `engineer`, `it_team` | One of the three starting points. `.Data.Starters` has their labels and for whom they are |
| `?template=<id>` | A saved definition. A custom one can then be saved again. One of the nine types becomes a custom report with the same sections, and saving it makes a new template |
| `?report=<id>` | The definition of a report that was made, also of one of the nine types: "make one like this and change it" |
| `&basket=1` | Together with each of them: the picks are those of the basket |

`/reports/new?template=` and `/reports/templates/{id}` send the browser here when the definition is a custom one. `/reports/plans/new?template=<id>` opens a plan for a saved definition: that is the way to plan a custom report.

**What the page draws**

- `.Data.Parts` are the parts in their order. `.Text` is true for an own text. Otherwise `.Part` says what can be chosen: no field for columns, order, rows without `.Part.Columns`, for groups `.Part.Groups`, for the level of detail `.Part.Details`, and a switch for charts only with `.Part.Charts`. With the detail `summary` a list has the numbers of its groups and a chart of them.
- `.Data.Catalogue` are the sections that can be added, with `.Title` and `.About`. Group them by `.Type`.
- `.Data.Form` has everything as it was typed. `.Data.Formats` are the formats that the present parts allow: a page that offers others sends people into an error.
- `.Data.Picked` is the number of picks in the form, `.Data.Basket.Items` what the basket has now, with a label for each entry. `Gone` marks one that does not exist any more.
- `.Data.Template` is the template that `save` changes. Without it the page has only `save_new`.
- `.Data.Preview` is there after the button `preview`.

**The form** goes to `POST /reports/builder` as `multipart/form-data` (it can have a logo). Send every field of every part, empty or not: the lists `part`, `part_heading`, `part_text`, `part_sort`, `part_group`, `part_rows`, `part_detail` and `part_charts` have one entry for each part, in the same order.

| Field | Value |
| --- | --- |
| `part` | The key of a section, `technical.findings`, or `text` |
| `part_heading` | Own heading, at most 120 characters. Empty: the one of the section |
| `part_text` | For a text: at most 4,000 characters. A line break makes a paragraph. Empty for the others |
| `part_columns` | One box for each column: the place of the part from 0, a space, the name: `2 due_at`. No box at all means the usual columns |
| `part_sort` | A column, with `-` in front for the highest or latest first. Empty: the most urgent first |
| `part_group` | `machine`, `owner`, `product`, `exploitation`, `scan`, or empty |
| `part_rows` | 1 to 5,000, or empty for as many as a report can show |
| `part_detail` | `summary`, `full`, or empty for a table |
| `part_charts` | `on` or `off`. A list, not a box: a box that is not ticked sends nothing, and then the entries do not belong to their parts any more |
| `cover_note` | The text below the title, at most 1,000 characters |
| `logo`, `logo_id`, `no_logo` | A new picture, the stored one in a hidden field, and a box that takes it away. `GET /reports/logos/{id}` shows the stored one |
| `pick_findings`, `pick_machines`, `pick_detections`, `pick_updates` | Hidden fields with the picks, one for each |
| `from_basket` | A box: takes the basket in place of the picks |
| `name`, `template_id` | For saving |
| `title`, `intro`, `handling`, `covers`, `machine_ids`, `tags`, `owners`, `per_owner`, `verdicts`, `priorities`, `kev_only`, `period`, `days`, `from`, `to`, `formats`, `report_zone`, `page_size`, `brand_id` | As on `/reports/new`. `type`, `sections` and `columns` are not used here |

| Button `do` | What happens |
| --- | --- |
| `update` | The page again. After another section was chosen, or without a script to show the fields of a new choice |
| `add`, with the select `add` | One more part at the end |
| `up 2`, `down 2`, `remove 2` | Moves the third part, or takes it away |
| `preview` | The page again, with `.Data.Preview` |
| `create` | Makes the report and goes to it |
| `save`, `save_new` | Stores the template and goes to the templates |

The names of the fields for parts and picks, and what the buttons do to them, are in `core/report_form.go` and not in the handler: `ReportItemsOf` and `ReportItemValues` turn `url.Values` into parts and back, `MoveReportItems` does `add`, `up`, `down`, `remove` and `update`, `ReportPicksOf` reads the picks. A handler that reads its forms in another way uses the same four functions.

A script can move parts by itself: it changes the order of the fields and the places in `part_columns`. The server needs nothing else.

**States of the page**

| State | How to tell |
| --- | --- |
| Opened | `.Data.Preview` is nil and `.Data.Problems.Any` is false |
| No part | `.Data.Parts` is empty. Offer the starting points |
| Refused | `.Data.Problems.Message` for the top. A problem of a part is in `.Problems` of that part under `section`, `heading`, `text`, `columns`, `sort`, `group`, `rows` or `detail`, every other one in `.Data.Problems.Field` under the name of its input. All of them come at once |
| Preview, exact | `.Preview.Exact`. "About 14 pages, 312 rows", then `.Preview.Sections` with the rows of each part. `Rows` below `Total` means that rows are left out |
| Preview, counted | `.Preview.Exact` is false and `.Pages` is 0. A section with `.Known` false has no number: say "not known before it is made", never 0 |
| Left out | `.Preview.LeftOut` by the filters, `.Preview.NotPicked` because of the picks. Show them where they are not 0: nobody should think that the report is about everything |
| Several reports | `.Preview.Reports` is more than 1 with "one for each owner" |
| Nothing in the scope | `.Preview.Machines` is 0 |

`.Preview.Remarks` are sentences to show as they are. A preview takes up to about six seconds. Say that something happens, and do not start one with every change.

**Errors**

| Code | When |
| --- | --- |
| `invalid` | One or many fields are wrong, see above. Problems that a part cannot have because the page is right: "The form does not have every field for each part" and "A column belongs to no part" mean that the page sends the lists wrongly |
| `conflict` | The name of the template is taken, or a basket would have more than 1,000 entries of one kind |
| `not_found` | The template or the report of the address is gone |
| `forbidden` | A viewer. Hide the builder and the basket from people without the role `operator` |

**The basket in the lists.** Findings, machines, updates and CVEs get a button "Add to report basket". It belongs to the form of the selection that the list has already:

```html
<button formaction="/reports/basket" name="do" value="add finding">Add to report basket</button>
```

The fields are those of a selection (`ids`, or `all=1` with `filter`, and `next` to come back). `ids` are ids of findings or machines, for `add detection` CVEs, for `add update` the keys of `/fixes`. `all` works for findings and machines, up to 1,000 of them: with more, the message says to use the filter for the scope of the report. The next page has the notice "12 entries are new in the report basket". `remove finding` with `ids` takes entries out, `clear` all of them. From a page of one finding or one machine the same form with one hidden `ids` does it.

On the basket page the button "Make a report" is a link to `/reports/builder?basket=1`. A report takes a copy: emptying the basket changes nothing that was made or saved.

**The same through the API:** `GET /api/v1/report-catalogue` has the sections, columns with labels, starting points and limits. `POST /api/v1/reports/preview` and `POST /api/v1/reports` take a definition:

```json
{"type": "custom", "title": "Exposed, by owner", "formats": ["docx", "xlsx"], "cover_note": "For the meeting on Monday.",
 "scope": {"tags": ["prod"]}, "verdicts": ["exposed"], "period": {"kind": "last_days", "days": 30},
 "items": [{"section": "executive.answer"}, {"section": "text", "heading": "What we ask for", "text": "A window in January."},
           {"section": "technical.findings", "group": "owner", "sort": "due_at", "columns": ["machine", "title", "detection_id", "due_at"], "rows": 200}],
 "picks": {"detections": ["CVE-2024-6387"]}}
```

`/api/v1/report-templates` and `/api/v1/report-plans` make, change, copy and delete saved and planned reports. `/api/v1/report-basket` works with a session only.
