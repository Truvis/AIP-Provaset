# Console internals (v0.1)

How the packages of the web console fit together: the Go interfaces between them, who implements what, how the parts are wired, and the decisions that were made where `docs/CONSOLE.md` is silent. `CONSOLE.md` stays the contract for behaviour. This file is the contract between packages.

The code comments of `internal/console/core` have the rules of every method. `go doc ./internal/console/core Machines` prints them.

## 1. State of the build

Built and tested: `internal/brand`, `internal/console` (configuration, start, run, orderly end, certificate, `init`, `check-config`, `backup`), `internal/console/store` (all tables and queries), `internal/console/core` (types, interfaces, finding life cycle, roles, errors) and `internal/console/web` (route table, checks, rendering, static files).

Not built: every service. The console starts, answers `/healthz` and static files, and answers every other request with error `not_implemented`. The log line "this build is not complete" names what is missing.

## 2. Packages

```
internal/tools/consolestubs   writes core/unimplemented.go and section 4 of this file
internal/brand                name and versions. Imports internal/model
internal/console/core         types, interfaces, rules. Imports internal/model and the standard library only
internal/console/store        implements core.Store. Imports core
internal/console/vault        implements core.Vault. Imports core
internal/console/auth         implements Setup, Auth, Users, Tokens. Imports core
internal/console/engine       Engine, Dialer, Content, Schedules. Imports core, internal/scan, collect, content, probe
internal/console/report       Reports. Imports core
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
| `Vault` | `vault` | Master key file format: section 9.2 |
| `Setup`, `Auth`, `Users`, `Tokens` | `auth` | |
| `Credentials`, `HostKeys`, `Audit` | `core` | `Credentials.Use` and `HostKeys.Verify` are for the engine |
| `Machines`, `Scans`, `Findings`, `Exceptions`, `Reviews`, `Dashboard` | `core` | They write the queue into the store and call `Engine.Wake` |
| `Dialer`, `Engine`, `Content`, `Schedules` | `engine` | Next to it the workers: queue, scheduler, content pull, retention, `Exceptions.Sweep` |
| `Reports` | `report` | Worker: makes queued and planned reports |
| `Discoveries` | `discover` | Worker: runs queued discoveries |
| `Notifier`, `Destinations` | `notify` | Worker: sends deliveries |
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
5. An error for a user is a `*core.Error`. Every other error becomes "Something went wrong inside the console", with the cause in the log only.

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
	Export(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error
	Record(ctx context.Context, e AuditEntry) error
}

type AuditReader interface {
	AuditEntries(ctx context.Context, f AuditFilter, page Page) (List[AuditEntry], error)
}

type AuditWriter interface {
	AddAudit(ctx context.Context, e AuditEntry) error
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
	TouchAPIToken(ctx context.Context, id string, at time.Time) error
	RevokeAPIToken(ctx context.Context, id string, at time.Time) error
}
```

`content.go`:

```go
type Content interface {
	Status(ctx context.Context, p Principal) (ContentStatus, error)
	Pull(ctx context.Context, p Principal) (ContentStatus, error)
	Detections(ctx context.Context, p Principal, f DetectionFilter, page Page) (List[DetectionRow], error)
	Detection(ctx context.Context, p Principal, id string) (DetectionDetail, error)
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
	CountFindings(ctx context.Context, f FindingFilter) ([]FindingCount, error)
	TotalFindings(ctx context.Context, f FindingFilter, limit int) (FindingTotal, error)
	FindingNeighbours(ctx context.Context, id string, f FindingFilter, sort FindingSort, order Order) (Neighbours, error)
	SelectionMachines(ctx context.Context, sel FindingSelection) ([]MachineRef, error)
	PreviewSelection(ctx context.Context, sel FindingSelection) (SelectionPreview, error)
	Owners(ctx context.Context) ([]string, error)
	FindingsOfMachine(ctx context.Context, machineID string) (map[string]Finding, error)
	FindingEvents(ctx context.Context, findingID string, page Page) (List[FindingEvent], error)
	FindingChanges(ctx context.Context, from, to time.Time, kinds []EventKind, page Page) (List[FindingChangeRow], error)
}

type FindingWriter interface {
	SaveFindings(ctx context.Context, changes []FindingChange, by Actor) error
	ChangeWork(ctx context.Context, sel FindingSelection, change WorkChange, by Actor, at time.Time) (int, error)
}
```

`hostkey.go`:

```go
type HostKeys interface {
	List(ctx context.Context, p Principal, machineID string) ([]HostKey, error)
	Waiting(ctx context.Context, p Principal, page Page) (List[HostKey], error)
	Fetch(ctx context.Context, p Principal, machineID string) (HostKey, error)
	ApproveFirst(ctx context.Context, p Principal, keyID, fingerprint string) error
	ApproveChanged(ctx context.Context, p Principal, keyID, fingerprint string, history HistoryChoice) (machineID string, err error)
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
	DecideHostKey(ctx context.Context, id string, state HostKeyState, by Actor, at time.Time) error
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
	Delete(ctx context.Context, p Principal, id string) error
	ChangeMany(ctx context.Context, p Principal, sel MachineSelection, change MachineBulkChange) (int, error)
	PreviewImport(ctx context.Context, p Principal, csv io.Reader) (ImportPreview, error)
	Import(ctx context.Context, p Principal, csv io.Reader) (int, error)
	CheckAccess(ctx context.Context, p Principal, id string) (AccessResult, error)
	AccessResult(ctx context.Context, p Principal, id string) (AccessResult, error)
	Access(ctx context.Context, p Principal) (AccessOverview, error)
	CheckAccessMany(ctx context.Context, p Principal, sel MachineSelection) (Scan, error)
	AcknowledgeAccess(ctx context.Context, p Principal, sel MachineSelection) (int, error)
}

type MachineReader interface {
	Machine(ctx context.Context, id string) (Machine, error)
	MachineByTarget(ctx context.Context, target string) (Machine, error)
	Machines(ctx context.Context, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error)
	SelectMachines(ctx context.Context, ids, tags []string) ([]Machine, error)
	SelectedMachines(ctx context.Context, sel MachineSelection) ([]Machine, error)
	MachineTags(ctx context.Context) ([]TagCount, error)
	MachineHealth(ctx context.Context) (MachineHealth, error)
	AccessResult(ctx context.Context, machineID string) (AccessResult, error)
}

type MachineWriter interface {
	InsertMachine(ctx context.Context, m Machine) error
	UpdateMachine(ctx context.Context, m Machine, by Actor, at time.Time) error
	RemoveMachine(ctx context.Context, id string, by Actor, at time.Time) error
	ReplaceMachine(ctx context.Context, oldID string, m Machine, by Actor, at time.Time) error
	PurgeMachines(ctx context.Context, before time.Time) (int, error)
	SetAccessResult(ctx context.Context, machineID string, r AccessResult) error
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
	Report(ctx context.Context, p Principal, id string) ([]byte, error)
	Start(ctx context.Context, p Principal, in NewScan) (Scan, error)
	Cancel(ctx context.Context, p Principal, id string) error
}

type ScanReader interface {
	Scan(ctx context.Context, id string) (Scan, error)
	Scans(ctx context.Context, f ScanFilter, page Page) (List[Scan], error)
	ScanTargets(ctx context.Context, scanID string, states []TargetState, page Page) (List[ScanTarget], error)
	CountScanTargets(ctx context.Context, scanID string) (map[TargetState]int, error)
	ScanReport(ctx context.Context, scanID string) ([]byte, error)
	LastGoodScan(ctx context.Context, machineID string) (*GoodScan, error)
	DetectionSet(ctx context.Context, name string) (DetectionSet, error)
}

type ScanWriter interface {
	InsertScan(ctx context.Context, s Scan, targets []ScanTarget) error
	UpdateScan(ctx context.Context, s Scan) error
	ClaimScanTarget(ctx context.Context, at time.Time) (t ScanTarget, ok bool, err error)
	UpdateScanTarget(ctx context.Context, t ScanTarget) error
	CancelQueuedTargets(ctx context.Context, scanID string, at time.Time) (int, error)
	SkipLateTargets(ctx context.Context, now time.Time) (map[string]int, error)
	SaveDetectionSet(ctx context.Context, set DetectionSet) (string, error)
	InterruptScans(ctx context.Context, at time.Time) (int, error)
	SaveScanReport(ctx context.Context, scanID string, report []byte) error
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

`target.go`:

```go
type Targets interface {
	Current(ctx context.Context, p Principal) (TargetPolicy, error)
	History(ctx context.Context, p Principal, page Page) (List[TargetPolicy], error)
	Set(ctx context.Context, p Principal, rules []TargetRule, off bool) (TargetPolicy, int, error)
}

type TargetReader interface {
	TargetPolicy(ctx context.Context) (TargetPolicy, error)
	TargetPolicies(ctx context.Context, page Page) (List[TargetPolicy], error)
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
	ResetTOTP(ctx context.Context, p Principal, id string) error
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

`HostKeys` needs the engine (`FetchHostKey`), and the engine needs `HostKeys` (`Verify`). Build the core service first and give it the engine with a setter, in `wire.go` and nowhere else.

| Package | Gets from the configuration |
| --- | --- |
| `vault` | `MasterKeyFile` |
| `auth` | `Auth.IdleLimit`, `Auth.AbsoluteLimit`, `Auth.RequireTOTP` |
| `engine` | `Content`, `Scan`, `Network.Allowed`, `Network.Denied`, `Retention.ScanReports` |
| `core` services | `Mounts` (Machines), `ReviewDir` (Reviews) |
| `report` | `Retention.Reports`, `Server.PublicURL` for links |
| `discover` | `Network.Discovery` |
| `notify` | `Server.PublicURL` for links |

## 6. Web

### 6.1 A request

The steps are in the package comment of `internal/console/web`: observe, security headers, peer address, Host header, cross-site check, router, `admit` (setup, session or token, role, proof), body limit, handler. No handler can skip one.

### 6.2 Adding a page

The routes exist. Each area has a file `routes_<area>.go` with its lines of the table and no handler yet. To build a page:

1. Write the handler in `pages_<area>.go`: `func (s *Server) machineList(w http.ResponseWriter, r *Request) error`.
2. Set `Handler: s.machineList` in the line of the table.
3. Write `templates/pages/<name>.html`. It defines `{{define "content"}}`. The frame is `templates/base.html`, shared pieces go to `templates/partials/`.
4. End with `s.Render(w, r, http.StatusOK, "<name>", "Title", data)`, or after a change with `SeeOther(w, r, "/machines/"+m.ID)`.

A form that has a problem renders its own page again with the message of `core.AsError(err)` and status 400. Other errors are returned: `not_found`, `forbidden` and the rest become an error page. The login page must handle `unauthenticated` from `Auth.Login` itself, because the general handling of that code is a redirect to `/login`.

API handlers live in `api_<area>.go` and use `ReadJSON` and `WriteJSON`. `Request` has `Principal`, `Client`, `Now`, `ID`, `Page()` and `PathID()`.

A new or changed route also changes `testdata/routes.txt`: `go test ./internal/console/web -run TestRouteTable -update`. That file is the place to review who may do what. `TestAuthorizationMatrix` then checks the behaviour of every line with every role, without a session, with an expired one and with tokens. A route that needs no session must also be added to `openRoutes`.

`NotBuilt()` lists the routes that still have no handler.

### 6.3 Rules for templates, scripts and styles

`TestSourcesKeepTheRules` checks the ones marked with *.

- No inline script, inline style, `style=` or `on...=` attribute.* The Content Security Policy blocks them.
- No address of another host in `src`, `<link>`, `url()`, `@import` or `fetch()`.*
- No `template.HTML` or a relative of it in this package, no `innerHTML`, `insertAdjacentHTML`, `document.write` or `eval` in scripts.* Use `textContent`.
- Text from a machine or from content goes through `visible`: `{{visible .Finding.Title 200}}`. A URL from content becomes a link only through `link`.
- Names of verdicts and states come from `verdict`, `status` and `resolution`. Reports and mails use the same functions in `core/labels.go`.
- Static files are addressed with `{{asset "app.css"}}`. Allowed types: css, js, svg, png, ico, woff2, txt.

Template functions: `asset`, `visible`, `link`, `datetime`, `machinetime`, `verdict`, `status`, `resolution`. The data of a template is a `View`: `.Data` is what the handler passed, `.Principal`, `.Can "admin"`, `.Path`, `.Title`, `.Now`, `.RequestID`, `.Product`, `.Version`.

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

The API answers `{"error": {"code": "...", "message": "...", "field": "..."}}`. `field` is always there and empty when the problem is not about one field. A wrong Host header is status 421 with code `invalid`.

`next` is only followed through `SafeNext`, which accepts paths of this console.

## 7. Store

```go
s, err := store.Open(ctx, cfg.DatabaseFile(), store.Options{Now: now})
err = s.View(ctx, func(r core.Reader) error { ... })   // one snapshot, cannot write
err = s.Update(ctx, func(tx core.Tx) error { ... })    // commits when it returns nil
err = store.Backup(ctx, path, dest)                    // while the console runs
```

- WAL mode, foreign keys, busy timeout 10 s, `synchronous=FULL`, STRICT tables. One connection writes and four read.
- Every list takes a `core.Page` and returns a `core.List` with an opaque cursor. The cursor holds the sort key of the last row, so deep pages cost the same as the first one. A cursor fits one list and one sort order. Another use is an error with field `cursor`.
- Times are stored in milliseconds. `0` means never.
- A migration is a file `NNNN_name.sql` in `internal/console/store/migrations`, numbered without a gap. All missing ones run in one transaction, so a failed upgrade leaves the old database. Each is stored with its SHA-256. **Until the first release** a change of `0001_initial.sql` is fine, and it makes development databases of older builds unusable: the message says so. After the first release a migration is never edited.
- A column that ends in `_sealed` holds a secret. It must be in `sealedColumns`, which a test compares with the schema, or a rotation of the master key would lose it.
- The audit log and the reviews cannot be changed or deleted, and the history of a finding cannot be changed. Triggers in the database refuse it.
- A partial unique index refuses a second running scan of one machine, another one a second accepted risk of one finding.

To add a query: add the method to the `Reader` or `Writer` of its area file, implement it on `*tx`, add a test in `store/areas_test.go`, and when it is a list also to `listQueries` in `store/size_test.go`.

### 7.1 Times with 500 machines and 50,000 findings

`PROVASET_TIMING=1 go test ./internal/console/store -run TestListTimes -v` fills a database (72 MB, about 18 s) and fails when a list takes more than 300 ms. Median of 9 runs on 25 December 2026, on the build machine (4 cores, other agents at work), in milliseconds:

| Query | First page of 50 | First page of 200 | Third page of 200 |
| --- | --- | --- | --- |
| findings default: open, most urgent first | 0.6 | 2.0 | 2.6 |
| findings open, by priority | 0.6 | 2.1 | 2.4 |
| findings open, by last seen | 0.7 | 2.3 | 2.3 |
| findings open, by first seen | 0.6 | 2.0 | 2.5 |
| findings open, by detection | 0.6 | 2.0 | 2.2 |
| findings open, by machine | 55.1 | 61.9 | 62.3 |
| findings every state, by urgency | 28.9 | 33.5 | 35.0 |
| findings every state, by machine | 35.6 | 40.1 | 2.4 |
| findings accepted | 1.0 | 3.3 | 3.5 |
| findings resolved and retired | 73.0 | 79.6 | 83.2 |
| findings open, exposed, critical, KEV | 30.6 | 30.0 | - |
| findings open, by tag | 1.5 | 4.9 | 5.2 |
| findings open, one machine | 23.4 | 31.9 | - |
| findings open, one detection | 21.3 | 32.7 | - |
| findings text that hits | 4.9 | 20.1 | 19.2 |
| findings text that hits nothing | 26.5 | 26.4 | - |
| findings grouped by detection | 53.8 | 54.1 | - |
| findings grouped by machine | 75.3 | 80.0 | 73.9 |
| finding counts, every state | 63.2 | 62.0 | - |
| finding counts, by tag | 40.5 | 39.8 | - |
| changes of 30 days | 1.0 | 3.7 | 3.8 |
| findings of one machine, for the life cycle | 1.2 | 0.7 | - |
| machines by name | 0.6 | 1.8 | 0.9 |
| machines with tag and text | 1.4 | 2.2 | - |
| machine health | 0.2 | 0.2 | - |
| scans | 0.6 | 1.7 | - |
| audit log | 0.2 | 0.7 | 0.7 |
| audit log, one area | 21.7 | 39.2 | 37.3 |

A dash means that there is no third page, or that the query is not paged.

The queries of one page together have to stay under 300 ms. The findings page needs a list and the counts, which is about 70 ms with the default filter. `BenchmarkLists` measures the same queries without a limit. With the race detector the driver, which is C translated to Go, is about 30 times slower.

## 8. Finding life cycle

`core.ApplyScan` has all rules of CONSOLE.md section 8. It takes the findings of one machine and the result of one scan and returns what changes. The engine does nothing but store it, in one `Update` per machine:

```go
current, err := tx.FindingsOfMachine(ctx, m.ID)
changes := core.ApplyScan(m.Ref(), current, result, core.ScanStamp{
	ScanID: scan.ID, At: now, Compare: vercmp.Compare, InContent: inContent,
}, core.NewID)
for _, c := range changes {
	if c.EndException != "" {
		x, err := tx.ActiveException(ctx, c.Finding.ID)
		...
		err = tx.EndException(ctx, x.ID, c.EndException, core.System("engine").Actor(), now)
	}
}
err = tx.SaveFindings(ctx, changes)
err = tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now, Error: result.Error, OS: os})
```

- `InContent` must be true for detections that were loaded **and** for those in `Set.Skipped`. A skipped detection is in the content and was not evaluated. Taking it for removed would retire its findings.
- `ApplyScan` returns nothing for a machine that failed or was cancelled. `MarkScanned` records the error.
- New exposed and new known exploited findings for notices are the changes with event `opened`, `reopened` or `changed` whose `After` is exposed (or KEV) and whose `Before` was not.

After the last machine of a scan the engine calls `RecordDailyStats` for the day.

`TestLifeCycleThroughTheStore` in `store/areas_test.go` runs this loop.

## 9. What the console needs from outside

### 9.1 Hooks in the scanner

These files are being changed on another branch, so the hooks are described here and not added. All of them are additions. Zero values keep today's behaviour, and the report format does not change.

**Hook 1, `internal/scan.Options`: the verdict of every evaluated detection.** Today only listed verdicts reach the report, and the rest is a count. The life cycle must know which detection was evaluated and with what result.

```go
// Result is what a scan says about one detection on one target.
type Result struct {
	DetectionID string
	// Finding has the verdict, also not_affected and not_applicable. Nil means
	// that the detection was not evaluated here.
	Finding *model.Finding
	// Reason says why Finding is nil.
	Reason string
}

// OnResult, when set, is called for every loaded detection of every target
// that could be scanned, from the goroutine of the target and before Run
// returns. It is not called for a target that ends with an error.
OnResult func(target string, r Result)
```

In `host.go` the call belongs into the loop over the detections, next to `tr.Counts.Add`, and once with the error text where `DetectionsFailed` is filled. In `web.go`: for a detection without a probe (`Reason: "no probe for a web address"`), for one that failed, and for one whose probe ran. Results have to be held back until the target is known to be good, because `web` and `blind` can set `tr.Error` at the end. `core.DetectionResult` has the same three fields.

**Hook 2, `internal/collect.OpenOptions`: a key in memory, a host key check, a dial function.** Signatures use standard library types, as API.md section 1 asks.

```go
// SSHSigner authenticates. SSHKeyFile and the agent are then not looked at.
SSHSigner crypto.Signer
// SSHHostKey decides about the host key instead of the known_hosts file. It
// runs before authentication, and an error ends the connection. key is in
// SSH wire format, keyType is for example "ssh-ed25519".
SSHHostKey func(ctx context.Context, hostPort, keyType string, key []byte) error
// SSHHostKeyTypes narrows what the server is asked for to the types on
// record, so that a server with several keys presents the approved one.
SSHHostKeyTypes []string
// Dial opens the TCP connection instead of net.DialTimeout.
Dial func(ctx context.Context, network, address string) (net.Conn, error)
```

`SSHInsecureHostKey` together with `SSHHostKey` must be an error. `hostKeyPolicy`, `sshAuth` and `openSSH` in `ssh.go` are the places. The engine fills them from `Credentials.Use` (parsed to a `crypto.Signer` with `ssh.ParseRawPrivateKey`), `HostKeys.Verify` with the machine id in a closure, `HostKeysOf` and `Dialer.DialContext`. The text of a refused host key must keep `errors.Is` for the error that `SSHHostKey` returned.

**Hook 3, `internal/scan.Options`: the client for probes.** `probe.Options` takes an `HTTPClient`, but `web.go` never sets it, so an https target would bypass the network rules. Add `HTTPClient *http.Client` to `scan.Options` and pass it on. The engine gives it a transport with `Dialer.DialContext` and without a proxy. Redirects then pass the same check, because each one dials.

**Hook 4, `internal/probe`: did the probe read a version?** `probe.Run` returns no finding in three cases: the header is missing, it does not match, or it shows a version outside the affected range. Only the third says that the finding no longer applies. A server that hides its banner must not look fixed. `Run` (or a second function) has to tell the cases apart, and hook 1 then reports:

| Probe | `Result` |
| --- | --- |
| version read, outside the range | `Finding` with verdict `not_affected`, basis `remote_banner`, the version read |
| header missing or no match | `Finding` nil, `Reason` "the server shows no version" |

`core.ApplyScan` handles both: the first resolves the finding with the reason "banner changed", the second marks it "not checked in the last scan".

The engine calls `scan.Run` **once per machine** with one target. Every machine has its own key, host key and time of start, and `Options.Open` is one value per call. It then joins the `TargetReport`s in scan order into one `model.Report`, calls `Normalize` and `Tally`, and stores that with `SaveScanReport`. The content set is the same for all machines of a scan. An access check uses `scan.Facts` with the same `Open` options.

`FetchHostKey` needs no hook: it makes a handshake with `golang.org/x/crypto/ssh` over `Dialer.DialContext`, and its host key callback keeps the key and returns an error, so that the connection ends before authentication.

### 9.2 Formats that two packages share

- **Master key file.** The standard base64 of 32 random bytes with an optional line break at the end. `provaset console init` writes it, `openssl rand -base64 32` makes the same. `console.CheckMasterKeyFile` checks place and mode, the vault checks the contents.
- **Additional data of a sealed secret.** `SecretRef{Table, Row, Field}`. Use the constructors in `core/vault.go`: `CredentialKeyRef(id)` and so on. The vault may keep a sealed known value in the setting `vault.check` to recognise a wrong master key at start.
- **Rotation.** `Vault.Rotate` runs `tx.WalkSecrets` in one `Update`. The command takes the lock of the data directory, so it is refused while the console runs.
- **Cookie.** `web.SetSession` and `web.ClearSession` write it, `Auth.Session` gets its value.

### 9.3 Rule for addresses

`Dialer.Allowed` implements CONSOLE.md section 5, "Where the console may connect":

1. Unmap an IPv4-mapped address and drop the zone. An address in `64:ff9b::/96` or `2002::/16` carries an IPv4 address: check that one as well.
2. An entry of `denied_networks` that contains the address refuses it.
3. Special ranges: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`. An address in one of them is allowed only by an entry of `allowed_networks` that contains the address and lies itself inside that range. `0.0.0.0/0` does not open `127.0.0.1`.
4. Any other address needs an entry of `allowed_networks` that contains it.

The checked address is the one that is dialled. When a name has several addresses, the refused ones are skipped, and the error names the rule when none is left.

## 10. Decisions where the contract is silent

Life cycle:

1. **"Accepted" is not a stored state.** A finding is accepted while `accepted_until` is in the future. It is back in the open list at the right second, also when the console was down. `Exceptions.Sweep` only writes the end into the history. `Finding.Status` (JSON field `state`) is what users see, `Finding.State` is what is stored.
2. **A reopened finding ends its accepted risk.** The table says "open again". The risk was accepted for a problem that had gone away since.
3. **"Worse" compares with the scan before**, word for word as the contract defines it. A move from exposed to potential therefore counts as worse too. It cannot happen in practice, because one machine is reached either by SSH or by web.
4. **A resolved finding stays resolved** when its detection leaves the content, and keeps the first reason and time when later scans agree. Only open and accepted findings are retired.
5. **The mark "not checked in the last scan"** is set on a finding in any state. A second scan with the same reason changes nothing.
6. **A resolved finding keeps the verdict and the versions of the time it was open.** The event in the history has the version that resolved it.
7. **A change of the KEV flag or of the fixed version** is an event in the history like a change of verdict, installed version or priority.

Data:

8. **Machines are unique by address, not by name.** The web and the SSH machine of one host naturally have one name. The address cannot be edited: another address is another machine with another host key.
9. **Deleting a machine deletes its findings and their history.** Scans, reports and the audit log keep its name.
10. **Records name people by a copy** (`core.Actor`), so they stay readable when a user is deleted. Deleting a user ends their sessions and deletes their tokens.
11. **`report_schedules` holds saved definitions.** One without a cadence only runs by hand (`core.ReportPlan`).
12. **`daily_stats` is replaced** at each scan of a day, so it holds the state after the last scan of that day.
13. **User names are ASCII** letters, digits and `. _ - @`, compared without case. Two names that look the same are then the same.
14. **Order of urgency** (`core.Urgency`): known exploited findings that are not ruled out, then by verdict in the order of `model.Verdicts`, then by priority.

Access:

15. **Schedules, discovery and the key list need operator** also for reading. The role table gives viewers dashboard, findings, machines, scans, detections and content status. Finished reports are open to viewers, because section 13 says so.
16. **Approving a first host key and approving a changed one are two routes** and two service methods, because they need different roles.
17. **Revoking a token needs no fresh proof.** Taking a right away must be quick.
18. **API tokens work under `/api/` only**, and can never do what asks for a fresh proof. A page request with an `Authorization` header is treated as not signed in, whatever cookie it has.
19. **Denied requests in the audit log** are those of a known user or token without the role. Requests without a valid session are in the log of the process only, because anybody can make them without limit. Failed logins are recorded by `auth`.
20. **`/healthz` accepts any Host header**, and behind a proxy any peer, because a health check asks for `localhost`. It says one word.
21. **`/setup` answers "not found"** once a user exists.
22. **Routes beyond the page list of section 9:** `/login/code`, `/reauth`, `/host-keys` (waiting keys, approval in bulk), `/exceptions/{id}/revoke`, `/report-plans/...` (saved reports), and pages for one user, one schedule, one discovery and one destination. Forms use POST only, for example `POST /machines/{id}/delete`, because pages work without JavaScript.

Configuration and operation:

23. **`network.allowed_networks` is required.** An empty list that means "everywhere" is a trap, and one that means "nowhere" makes a console that cannot work. `init` writes the private ranges.
24. **Plain HTTP follows from `public_url`**, not from a switch of its own: `http://localhost` with a listener on a loopback address, or `behind_proxy` without a certificate. Behind a proxy, `public_url` must be https, and only `trusted_proxies` may connect.
25. **Keys that the contract did not name:** `server.listen`, `server.aliases`, `server.tls.*`, `scan.machines_at_once`, `scan.machine_timeout`, `mounts`, `retention.report_days` (default 90). The keys under `content` are those of `provaset run`.
26. **The self-signed certificate** is made again when it has less than 30 days left or does not cover a configured name. The fingerprint is printed at every start.
27. **A backup changes no data**, not even the schema, so it can be made with the new program before an upgrade. It therefore leaves no entry in the audit log.
28. **The master key file must lie outside `data_dir` after links are followed**, and so must the trust directory by its path: the console can write into its data directory and must not be able to add a key that it trusts.

## 11. Open points

- The image has no program that can ask `/healthz`, and its health check looks at the content state of `provaset run`. A compose file for the console needs a small subcommand for that, which CONSOLE.md section 11 does not list.
- `examples/console/docker-compose.yml`, `docs/openapi.yaml` and `docs/CONSOLE_GUIDE.md` do not exist yet.
- The session cookie has the prefix `__Host-` and is `Secure`. Whether every browser accepts it over `http://localhost` was not tested. HTTPS is the default.
- A certificate from files is read once, at start. A renewed one needs a restart.
- A webhook or mail server on the public internet needs an entry in `allowed_networks`, which also opens that address for scans. The contract has one rule for both.
- A form error carries one field. A page that wants to show all problems at once needs an addition to `core.Error`.
