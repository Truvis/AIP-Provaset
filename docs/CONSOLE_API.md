# Console internals (v0.1)

How the packages of the web console fit together: the Go interfaces between them, who implements what, how the parts are wired, and the decisions that were made where `docs/CONSOLE.md` is silent. `CONSOLE.md` stays the contract for behaviour. This file is the contract between packages.

The code comments of `internal/console/core` have the rules of every method. `go doc ./internal/console/core Machines` prints them.

## 1. State of the build

Built and tested: `internal/brand`, `internal/console` (configuration, start, run, orderly end, certificate, `init`, `check-config`, `backup`, `health`), `internal/console/store` (all tables and queries), `internal/console/core` (types, interfaces, roles, errors, and the rules that need nothing but data: finding life cycle, spans, access, exceptions, target dates, fixes, filters) and `internal/console/web` (route table, checks, rendering, static files). The scanner has the hooks of section 9.1.

Also built and tested: `internal/console/vault`, `internal/console/auth`, and in `core` the dialer and the services for SSH keys, host keys, machines and the audit log, with the subcommands `reset-password` and `rotate-master-key`.

Also built and tested: `internal/console/engine` (queue, runner, content, schedules, retention) and in `core` the services for scans, findings and fixes, exceptions, due dates, saved filters, the overview with trend and search, and the review workspace. Section 10.2 has what they decide.

Also built and tested: `internal/console/report`, `internal/console/notify` and `internal/console/discover`. Section 10.3 has what they decide.

Also built and tested: every page of `web` with its templates, styles, script and forms, and the JSON API with `docs/openapi.yaml`. The tests of the pages run with sample data (section 6.6). `TestEveryRoute` in `internal/console` calls every route with real services, and `lab/console_e2e` does the same with the real binary and machines in containers.

**Every method of version 1 is there.** Section 3.2 says what each one does for the pages. The configuration can switch three parts off, which then answer `not_implemented`: discovery, notifications and the review workspace.

Also built and tested on the branch `console-next`: teams, tasks, comments, questions, "For me", activity, groups in two levels, the board, the five start pages, appearance, wall screens and links to own reports, the logs, "why not", what is known about attacks and one CVE, as services, tables, JSON API, stand-ins and pages. Section 12 describes them, and `design/PAGES.md` has the drawing of each page. `TestNoMethodIsLeftUnimplemented` in `internal/console` holds the list of methods that a service still answers with "not implemented": it fails when a method is missing that is not on it, and when one on it is there.

`TestWalk` in `internal/console` opens every page that a link leads to, with the real services and the real scanner, on an estate of 0 and of 3 machines. It fails for an error, an empty field, a sentence with a hole and a word that nobody has turned into one. `PROVASET_WALK=500` adds an estate of 500 machines, and `PROVASET_WALK_DIR` keeps the pages.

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
internal/console/demo         sample data behind every interface, for pages and tests. Not in the product
internal/tools/consoledemo    starts the console with the sample data on 127.0.0.1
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
| `Appearances`, `Teams`, `Tasks`, `Comments`, `Inbox`, `Requests`, `Groups`, `Activity`, `Start`, `Walls`, `OwnReports` | `core` | Built. Section 12. `NewKeeper` runs `Tasks.Sweep` every 10 minutes, and the engine calls `AfterMachine` and `AfterScan` in the transactions of a scan |
| `Engine`, `Content`, `Schedules` | `engine` | Built: `New`, `NewContent`, `NewSchedules`. All three are workers too, and `NewKeeper` makes the one for retention and `Exceptions.Sweep` |
| `ActiveContent` | `engine` | `Content` implements it: the active version of a detection without running its tests |
| `Reports` | `report` | Built: `report.New`. Worker: makes queued and planned reports, deletes old ones |
| `Discoveries` | `discover` | Built: `discover.New`. Worker: runs queued discoveries, one at a time |
| `Notifier`, `Destinations` | `notify` | Built: `notify.New` makes both. Worker: sends deliveries |
| `Worker` | every package with a loop | Added to `parts.workers` in `wire.go` |
| `InUse` | `core` | Built: `NewInUseService`. The engine writes with `SaveUse` and `SaveContents` after each good scan |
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

### 3.2 Added for the pages

The design needs facts that the first interfaces did not have. They are in `core` with their comments. The store fills what it reads. What a service does itself:

| Method or field | Service | What the page does with it |
| --- | --- | --- |
| `Dashboard.State` | `core` | The header of every page: machines, not checked, last scan, age of the content, waiting reviews. It is asked for on every page, so it must cost a few milliseconds. `First` is true while only one scan has ended |
| `Dashboard.Estate` | `core` | One `MachineMark` per machine with the packages that have open findings and the number of findings by version. Drawn as columns up to 60 machines, as ticks above |
| `Dashboard.Movement` | `core` | Why the number of exposed findings moved between two days. The lines have to add up to the difference |
| `Overview.ExposedMachines`, `Updates`, `UpdatesByVersion`, `IssueGroups`, `ReadLess` | `core` | `IssueGroups` comes from `core.GroupIssues`. `Issues` is filled only up to `core.MaxIssues` (8) machines |
| `MachineIssue`: `Trouble`, `Port`, `Step`, `Since`, `Owner`, `OS` | `core` | `Machine.Issue(waiting)` makes one. The error text of the machine is never in the sentence of the overview |
| `FindingDetail.Installed` | `core` | The installed packages that come from the source package of the finding. They make the update command. Empty means that no command is shown |
| `FindingDetail.Running` | `core`, `engine` | The check that runs on this machine now, with its step from 1 to 4 (`core.ScanSteps`) |
| `Findings.Selected` | `core` | The findings of a selection in pages, for the list below a question |
| `SavedFilters.Counts` | `core` | The saved and the standard filters (`core.StandardFilters`) with their numbers |
| `Findings.Change` with `WorkChange.AddNote` | `core` | Adds a line to the note of each finding and keeps what is there |
| `Exceptions.Create` with `Fault`, `TicketURL` | `core` | What was wrong with a false alarm, and a link. Stored in the first migration |
| `ScanProgress.Marks`, `Counts`, `ScanTarget.Phase` | `engine` | One letter per machine in the order of the scan, numbers by result (`core.Mark`, `core.NewProgress`) |
| `Machines.Count` | `core` | The machines of a filter in groups by owner, tag, system or cause, each with how many are exposed and not checked. One query, no list. `core.GroupTrouble` has the key `core.TroubleOf` |
| `Machines.Neighbours`, `Scans.Neighbours` | `core` | The place in the list with the same filter and order, for the arrows of a page |
| `Machines.Export`, `Scans.Export` | `core` | The list as CSV, JSON or XLSX, row by row and without a limit. They record it in the audit log |
| `Machines.NextScans` | `core` | The schedules that take a machine and why: all machines, or which tag. A viewer may know it, although the list of schedules needs operator |
| `Machines.Limits` | `core` | From the configuration: the networks that the console may reach, the addresses it connects from, and how many machines it scans at the same time |
| `Machines.Mounts`, `CreateMany`, `Delete` with a reason, `PreviewImport`, `Import` with options | `core` | As on the branch of the services |
| `MachineFilter`: `Trouble`, `Checked`, `NoOwner`, `NoTag`, `NoOS`, `OS`, `AddedWithin`, `Findings`; `SortMachineFindings`, `SortMachineAccess` | store | Filled. `Query` also looks into the note |
| `AccessResult.Sources` | `core`, `engine` | One line for each source that the collectors ask: read or not, the result in a few words, and which detections need it. A scan that has read a machine stores an access result too, so that the page of a machine is never behind its last scan |
| `Machine.OldPrograms`, `ScanMark.OldPrograms`, `MachineFilter.WaitsForRestart`, `MachineHealth.WaitForRestart` | `engine`, store | Programs and kernels that run since before their update (`oldPrograms` in `engine`, from `facts.instances` and `facts.kernel`). `core.OldProgramsText` makes the sentence |
| `Machine.Containers`, `ScanTarget.Containers`, `ScanMark.Containers`, `MachineFilter.Containers`, `MachineHealth.WithContainers`, `ContainersNotKnown` | `engine`, store | Containers that the last good scan noticed and did not look into, or that nobody knows whether any run (`core.ContainersOf`, from `containers` of the report). Nil when nobody looked, and a count of 0 without a reason when the scan looked and found none. A machine with containers is never marked as one where nothing is open, and no verdict and no finding depends on it. `containers=running` and `containers=unknown` select the machines |
| `Fix.Kind` `other_build`, `newer_version`, `live_patch`, `restart`, `disputed`, `WhyUnfixed` | `core` | Why no update ends a finding: no vendor data, another build than the data is for, an old program that still runs, two sources that disagree, a live patch that may not be loaded, a version that is newer than the data, not decided yet, no fixes for the release any more, no fix, a setting, a subscription. The kinds follow from the words of the scanner. `TestWhyNoUpdateEndsIt` in `engine` holds them against it |
| `AccessGroup.Detections`, `Systems` | `core` | What it costs that a source cannot be read, and on which systems |
| `HostKey.Address`, `Changed` | store | Filled. `HostKeys.Waiting` lists changed keys first |
| `HostKeys.ApproveFirst`, `ApproveChanged`, `Compare`, `Get` | `core` | As on the branch of the services. A key that a comparison has found to be another one must never be approved as a first key |
| `Scan.Scope`, `Opened`, `Closed`, `EndedBy`, `ByVersion`; `ScanTarget.OS`, `Opened`, `Closed`, `Before` | `engine` | `Scope` is what somebody asked for (`core.ScopeOf`) and gives a scan its name. `Before` is `Machine.Before()` when a check of the access of many machines is asked for. |
| `Scans.Stopped`, `StopAll`, `GoOn` | `core` | The bar on every page (`Frame.Stop`) and `/stop`. `Stopped` asks no database |
| `Scans.Count`, `OfMachine`, `Changes`, `ScanFilter.States`, `Since`, `Query` | `core` | `OfMachine` has the first `core.MaxMachineChanges` changes of each scan |
| `Scans.Report` | `core` | Writes into an `io.Writer`, because the report of a large scan has more than 100 MB. The page of a scan of one machine reads it too, for the versions before and now |
| `NewScan.All`, `NotCheckedBy` | `engine` | "Scan the 6 again": the machines that a scan left without an answer |
| `Discovery.New` | `discover` | How many of the addresses were not in the inventory on that day. |
| `Schedule.ChangedBy`, `ChangedAt` | `core` | The last change by a person. The store keeps them |
| `ContentStatus.Reviewed`, `Rows` | `engine` | How many detections a person has reviewed. Version data with the person who approved the batch, nil without version data |
| `TrendPoint.ContentVersion` | store | The content whose new detections opened findings on that day, for the line "Content 41: a new detection found 2". Not set when two versions did it on one day |
| `Findings.WithoutUpdate` | `core` | What no update ends, for the page of fixes: groups with the reason (`core.WhyUnfixedOf`, from `Reader.FindingsWithoutUpdate`) and the settings that end an exposure until the update is there. Setting, file and side effect of a mitigation are the short texts of the detection (decision U16). Without them `Setting` is empty and the page shows `Description` |
| `FixGroup.Installed` | `core` | Only from `Findings.Fix`: the names of the installed packages that the update command needs. `FixGroup.Names` and `Worst` are filled by the store |
| `Findings.Gone` | `core` | Findings that left without a fix: the machine was deleted, or the package is gone. It reads spans, because these findings are in no list |
| `Finding.ClosedVersion` | store | The version that the closing scan read. Filled in lists of closed findings |
| `Exceptions.Total` | `core` | `Reader.CountExceptions` after the check of the role |
| `Exception.Title`, `KEV`, `Returned` | store | `Returned` is how many findings came back when it ended |
| `DetectionRow.AnsweredBy` | `engine` | The detection that has the CVE among its aliases. A CVE has one answer: the machines are among the findings of that detection, and `Found` counts them. A search for the CVE finds these findings (`detections.also` in the store). `Content.Detection` of a CVE that only an alias names returns the detection |
| `Content.Counts`, `Content.Coverage` | `engine` | The numbers above the detections, and by platform and product what the content covers. `Coverage.Without` are the systems of machines without version data. Only `Coverage` with 60,000 rows is work: keep it with the loaded content |
| `DetectionRow.Origin`, `ReviewedBy`, `ApprovedBy`, `Mitigations`, `DetectionDetail.Severity`, `Summary`, `References`, `SHA256`, `Platforms`, `First`, `Changed` | `engine` | A detection with a file of its own and a flaw that only version data has are one list. `First` and `Changed` come from the content versions that were in use here (`Reader.DetectionVersions`). They are nil for a flaw of the version data |
| `Reviews.Directory`, `ReviewItem.Last`, `Conditions`, `Ready`, `ReviewDetail.Checklist` | `core` | The page asks exactly the lines of `Checklist`, and sends them back word for word as `ChecklistAnswer.Question`. A line that it has no words for is shown as it is. `Ready` is false while lint has an error or a test fails |
| Audit actions `finding.export_updates`, `exception.export`, `content.export` | web | The exports of these lists are written by the page itself with `core.NewCSV` and `core.NewWorkbook`, page by page, and recorded with `Services.Audit.Record` |
| `Auth.Account` | `auth` | The account of the person itself, for `/account`. It works before the first password is changed |
| `Auth.Sessions`, `EndSession`, `Users.Sessions`, `EndSessions` | `auth` | Where somebody is signed in, with browser, address and times. `SessionInfo.ID` is not the value of the cookie |
| `Users.Admins` | `auth` | The names in reports of the admins who can sign in, for everybody with a role. The error page tells whom to ask. It asks for them only after a refusal |
| `Audit.Count`, `ExportJSON`, `AuditFilter.Who`, `Area`, `Query`, `Address` | `core` | `Who` tells apart entries by a token, by the console itself and by nobody who was signed in. The store has the queries. The words for each action are in `core/audit_labels.go` |
| `Content.Versions`, `ContentStatus.Loading`, `Source`, `PullInterval`, `MaxAge`, `Keys` | `engine` | The versions that were in use with what they added, changed and took out. `Keys` are the trusted keys from the configuration |
| `ContentStatus.Helper` | `engine` | What the containers beside a console from `compose.yaml` say about the version data: being fetched, when it was done, held back, or why not. Nil for every other console |
| `Targets.Preview` | `core` | What other rules would change, without saving them: how many findings get an earlier or later date, how many are late today, and at most `core.MaxPreviewRows` examples |
| `Destinations.Resend`, `Notice.Destinations`, `Delivery.Answer` | `notify` | Sends a message again that was given up. `Answer` is what the other server said, cut to one line |
| `Reports.Find`, `Count` with `ReportFilter` | `report` | The list with its filters. `OnePerRun` shows a run with one report for each owner as one line, `Run` lists the reports of a run. `Reader.FindReports` and `CountReports` do it |
| `Reports.Preview` | `report` | A `ReportOutline` of a definition without making the report: the sentence of the answer, the sections with what they hold, pages, machines, machines that were not checked, and one part for each owner. The form asks for it after every change, so it has to be quick |
| `Reports.Draft` | `report` | The HTML of a definition as it would look now. Nothing is stored |
| `Reports.Sent` with `SentFilter` | `report` | What was sent to whom, by report or plan, at most `core.MaxSent`. `Reader.ReportDeliveries` does it. The answer of the other server is for operators: `ReportDelivery.For` |
| `Reports.AllData` | `report` | The report "All data" about the whole console with everything that it can have, as Excel or CSV, for everybody who may read. Nothing of it is stored. One is written at a time |
| `Reports.Destinations` | `report` | The names of the destinations that a plan can send to, for operators. They may choose one and may not read its address |
| `Report.Step`, `Outline`, `ReportData.Outline` | `report` | The step of a report in the making, from 1 to 4 (`core.ReportSteps`). The outline is stored with the report when it is finished (column `outline_json`) |
| `ReportDefinition.WithAccepted`, `UpdateOrder`, `Brand.Default` | `report` | Findings with an accepted risk in the lists, the order of the updates, and the brand that is taken when nothing else is chosen. Only one brand is the default |

| `InUse.ToFix`, `CountToFix`, `FixGroup.InUse` | `core` | The things to fix, for one machine or for all, in the order of SPEC 5.5. `core.UseOfFindings` and `core.SortToDo` are the rules, and the store counts the same in SQL. `Programs`, `Reach` and `Restart` are there for one machine only. The filter is that of the findings |
| `InUse.Contents`, `ExportContents` | `core` | What ran and what was installed at the last good scan (`model.Inventory` of the report). `Measured` is false before the first scan with this version and for a web address: show nothing then |
| `InUse.Changes` | `core` | What a scan saw otherwise than the one before (`core.CompareContents`), the last `core.MaxContentsScans` scans with a change. What one of the two could not see is no change |
| `Finding.InUse`, `FindingFilter.Use` | store | The answer of the last scan that looked. Nil before it. It is kept beside the result and is no event in the history: a part that was loaded makes no other finding |

`Finding.InstalledVersion` of a finding that closes keeps the version that was exposed. The version that the closing scan read is in `After.InstalledVersion` of its last event, and the page shows both.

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

`activity.go`:

```go
type Activity interface {
	List(ctx context.Context, p Principal, f ActivityFilter, page Page) (ActivityPage, error)
	Groups(ctx context.Context, p Principal, f ActivityFilter, by ActivityGrouping, page Page) (ActivityGroups, error)
	Export(ctx context.Context, p Principal, f ActivityFilter, opts ExportOptions, w io.Writer) (int, error)
}

type ActivityReader interface {
	ActivityRows(ctx context.Context, q ActivityQuery) (ActivityRows, error)
}
```

`appearance.go`:

```go
type Appearances interface {
	State(ctx context.Context, p Principal) (AppearanceState, error)
	Choose(ctx context.Context, p Principal, in AppearanceChange) (AppearanceState, error)
	Organisation(ctx context.Context, p Principal) (OrganisationAppearance, error)
	SetOrganisation(ctx context.Context, p Principal, in OrganisationAppearance) (OrganisationAppearance, error)
	CheckColour(ctx context.Context, p Principal, colour string) (ColourCheck, error)
	Stylesheet(ctx context.Context, file string) (string, error)
}

type PersonReader interface {
	Appearance(ctx context.Context, userID string) (Appearance, error)
	LastVisit(ctx context.Context, userID string) (time.Time, error)
}

type PersonWriter interface {
	SaveAppearance(ctx context.Context, userID string, a Appearance) error
	TouchVisit(ctx context.Context, userID string, now time.Time) error
}
```

`attack.go`:

```go
type Attacks interface {
	Record(ctx context.Context, p Principal, cve string) (AttackRecord, error)
	CVE(ctx context.Context, p Principal, cve string) (CVEPage, error)
	Machines(ctx context.Context, p Principal, cve string, f CVEMachineFilter, page Page) (List[CVEMachine], error)
	Overview(ctx context.Context, p Principal) (AttackOverview, error)
	Changes(ctx context.Context, p Principal, cve string, page Page) (List[AttackChange], error)
	Settings(ctx context.Context, p Principal) (AttackSettings, error)
	SaveSettings(ctx context.Context, p Principal, in AttackSettings) (AttackSettings, error)
}

type AttackContent interface {
	AttackRecord(cve string) *model.AttackRecord
	AttackSources() (sources []model.AttackSource, missing string)
	Flaw(cve string) (f Flaw, ok bool)
	SettingsChanged(ctx context.Context) error
}

type AttackExplainer interface {
	Explained(ctx context.Context, r Reader, cve string, machineIDs []string) (map[string]model.Explanation, error)
}

type AttackReader interface {
	AttackStates(ctx context.Context) ([]AttackKnown, error)
	AttackNumbers(ctx context.Context) ([]AttackCounts, error)
	AttackChanges(ctx context.Context, detectionID string, page Page) (List[AttackChange], error)
	OpenOfDetections(ctx context.Context, detectionIDs []string) ([]Finding, error)
	CVEMachines(ctx context.Context, detectionIDs, sources []string) ([]CVEMachineRow, error)
	ReportsNaming(ctx context.Context, flaws []string, most int) ([]Report, int, error)
}

type AttackWriter interface {
	SaveAttackStates(ctx context.Context, states map[string]AttackState) error
	AddAttackStates(ctx context.Context, states map[string]AttackState) error
	AddAttackChanges(ctx context.Context, changes []AttackChange) error
}
```

`audit.go`:

```go
type Audit interface {
	List(ctx context.Context, p Principal, f AuditFilter, page Page) (List[AuditEntry], error)
	Count(ctx context.Context, p Principal, f AuditFilter) (int, error)
	Export(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error
	ExportJSON(ctx context.Context, p Principal, f AuditFilter, w io.Writer) error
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

`comment.go`:

```go
type Comments interface {
	List(ctx context.Context, p Principal, on On, page Page) (List[Comment], error)
	Add(ctx context.Context, p Principal, on On, text string) (CommentResult, error)
	Edit(ctx context.Context, p Principal, id, text string) (CommentResult, error)
	Remove(ctx context.Context, p Principal, id string) error
}

type CommentReader interface {
	Comment(ctx context.Context, id string) (Comment, error)
	Comments(ctx context.Context, on On, page Page) (List[Comment], error)
	NameOf(ctx context.Context, on On) (string, error)
}

type CommentWriter interface {
	InsertComment(ctx context.Context, c Comment) error
	UpdateComment(ctx context.Context, c Comment) error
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
	DetectionVersions(ctx context.Context, detectionID string) (first, changed *ContentMark, err error)
	Systems(ctx context.Context) ([]SystemMachines, error)
	OpenDetections(ctx context.Context) (map[string]int, error)
	MachinesWith(ctx context.Context, f func(detectionID string) bool) (int, error)
	MachinesWithEach(ctx context.Context, of map[string][]int, n int) ([]int, error)
	OpenBySystem(ctx context.Context, detectionID string) (map[string]int, error)
}

type ContentWriter interface {
	AddContentVersion(ctx context.Context, v ContentVersion) error
	MarkDetections(ctx context.Context, version int64, all, changed []string) error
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
	State(ctx context.Context, p Principal) (DataState, error)
	Estate(ctx context.Context, p Principal) ([]MachineMark, error)
	Movement(ctx context.Context, p Principal, from, to Day) (Movement, error)
	Trend(ctx context.Context, p Principal, f SpanFilter, from, to Day) ([]TrendPoint, error)
	Search(ctx context.Context, p Principal, text string) (SearchResult, error)
	About(ctx context.Context, p Principal) (ConsoleAbout, error)
}

type SearchReader interface {
	Search(ctx context.Context, text string) (SearchResult, error)
}
```

`discovery.go`:

```go
type Discoveries interface {
	Networks(ctx context.Context, p Principal) ([]string, error)
	NamedNetworks(ctx context.Context, p Principal) ([]SearchNetwork, error)
	List(ctx context.Context, p Principal, page Page) (List[Discovery], error)
	Get(ctx context.Context, p Principal, id string) (Discovery, error)
	Hosts(ctx context.Context, p Principal, id string, page Page) (List[DiscoveredHost], error)
	Start(ctx context.Context, p Principal, in NewDiscovery) (Discovery, error)
	Cancel(ctx context.Context, p Principal, id string) error
	LeaveOut(ctx context.Context, p Principal, id string, addresses []string) (int, error)
	TakeBack(ctx context.Context, p Principal, address string) error
	LeftOut(ctx context.Context, p Principal) ([]LeftOutAddress, error)
	Record(ctx context.Context, p Principal, id string, w io.Writer) error
}

type DiscoveryReader interface {
	Discovery(ctx context.Context, id string) (Discovery, error)
	Discoveries(ctx context.Context, page Page) (List[Discovery], error)
	DiscoveredHosts(ctx context.Context, discoveryID string, page Page) (List[DiscoveredHost], error)
	LeftOutAddresses(ctx context.Context) ([]LeftOutAddress, error)
	DiscoveryRecord(ctx context.Context, discoveryID string, part int) (DiscoveryRecord, error)
}

type DiscoveryWriter interface {
	InsertDiscovery(ctx context.Context, d Discovery) error
	LeaveOutAddresses(ctx context.Context, list []LeftOutAddress) (int, error)
	TakeBackAddress(ctx context.Context, address string) error
	UpdateDiscovery(ctx context.Context, d Discovery) error
	AddDiscoveredHosts(ctx context.Context, hosts []DiscoveredHost) error
	InterruptDiscoveries(ctx context.Context, at time.Time) (int, error)
	AddDiscoveryRecord(ctx context.Context, r DiscoveryRecord) error
	DeleteDiscoveryRecords(ctx context.Context, before time.Time) (int, error)
}
```

`engine.go`:

```go
type Engine interface {
	Wake()
	CancelScan(scanID string)
	CancelTarget(scanID string, position int, why string)
	Phases(ctx context.Context, scanID string) (map[int]ScanPhase, error)
	Log(ctx context.Context, scanID string, position, after int) (*LiveLog, error)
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
	Total(ctx context.Context, p Principal, f ExceptionFilter) (int, error)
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
	CountExceptions(ctx context.Context, f ExceptionFilter) (int, error)
	CoveredFindings(ctx context.Context, exceptionID string, page Page) (List[CoveredFinding], error)
}

type ExceptionWriter interface {
	InsertException(ctx context.Context, x Exception) (int, error)
	ExtendException(ctx context.Context, id string, e ExceptionExtension) error
	EndException(ctx context.Context, id string, reason EndReason, by Actor, at time.Time) error
	InsertExceptions(ctx context.Context, xs []Exception) (int, error)
	ExtendExceptions(ctx context.Context, ids []string, e ExceptionExtension) error
	EndExceptions(ctx context.Context, ids []string, reason EndReason, by Actor, at time.Time) error
	EndExpiredExceptions(ctx context.Context, now time.Time, by Actor) (int, error)
}
```

`filter.go`:

```go
type SavedFilters interface {
	List(ctx context.Context, p Principal, page FilterPage) ([]SavedFilter, error)
	Counts(ctx context.Context, p Principal, page FilterPage) ([]FilterCount, error)
	Save(ctx context.Context, p Principal, in SavedFilter) (SavedFilter, error)
	Delete(ctx context.Context, p Principal, id string) error
	Pins(ctx context.Context, p Principal) ([]PinnedView, error)
	SetPins(ctx context.Context, p Principal, pins []PinRef) ([]PinnedView, error)
}

type SavedFilterReader interface {
	SavedFilter(ctx context.Context, id string) (SavedFilter, error)
	SavedFilters(ctx context.Context, userID string, page FilterPage) ([]SavedFilter, error)
	PinsOf(ctx context.Context, userID string) ([]PinRef, error)
}

type SavedFilterWriter interface {
	SaveFilter(ctx context.Context, f SavedFilter) error
	DeleteFilter(ctx context.Context, id string) error
	SetPinsOf(ctx context.Context, userID string, pins []PinRef) error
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
	WithoutUpdate(ctx context.Context, p Principal, f FindingFilter) (WithoutUpdate, error)
	Gone(ctx context.Context, p Principal, since time.Time) (Gone, error)
	Count(ctx context.Context, p Principal, f FindingFilter) ([]FindingCount, error)
	Total(ctx context.Context, p Principal, f FindingFilter) (FindingTotal, error)
	Get(ctx context.Context, p Principal, id string) (FindingDetail, error)
	Neighbours(ctx context.Context, p Principal, id string, f FindingFilter, sort FindingSort, order Order) (Neighbours, error)
	History(ctx context.Context, p Principal, id string, page Page) (List[FindingEvent], error)
	Owners(ctx context.Context, p Principal) ([]string, error)
	UpdateSystems(ctx context.Context, p Principal) ([]Fix, error)
	Preview(ctx context.Context, p Principal, sel FindingSelection) (SelectionPreview, error)
	Selected(ctx context.Context, p Principal, sel FindingSelection, page Page) (List[Finding], error)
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
	CountFixes(ctx context.Context, f FindingFilter) (FixCounts, error)
	FindingsWithoutUpdate(ctx context.Context, f FindingFilter, limit int) ([]UnfixedPart, int, error)
	FirstFindings(ctx context.Context, f FindingFilter, by FindingGroup, ids []string, each int) (map[string][]Finding, error)
	CountFindings(ctx context.Context, f FindingFilter) ([]FindingCount, error)
	TotalFindings(ctx context.Context, f FindingFilter, limit int) (FindingTotal, error)
	FindingNeighbours(ctx context.Context, id string, f FindingFilter, sort FindingSort, order Order) (Neighbours, error)
	SelectionMachines(ctx context.Context, sel FindingSelection) ([]MachineRef, error)
	PreviewSelection(ctx context.Context, sel FindingSelection) (SelectionPreview, error)
	FindingsOfSelection(ctx context.Context, sel FindingSelection, page Page) (List[Finding], error)
	SelectedFindings(ctx context.Context, sel FindingSelection) ([]string, error)
	OpenByDetection(ctx context.Context, detectionIDs []string) (map[string]int, error)
	Owners(ctx context.Context) ([]string, error)
	UpdateSystems(ctx context.Context) ([]Fix, error)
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

`grouping.go`:

```go
type Groups interface {
	Findings(ctx context.Context, p Principal, q GroupQuery, page Page) (GroupedFindings, error)
	Board(ctx context.Context, p Principal, q BoardQuery) (Board, error)
}

type GroupReader interface {
	GroupCells(ctx context.Context, f FindingFilter, by, then GroupBy) ([]GroupCell, error)
	GroupNumbers(ctx context.Context, f FindingFilter, by GroupBy) ([]GroupCell, error)
	GroupSizes(ctx context.Context, f FindingFilter, by, then GroupBy) ([]GroupSize, error)
	FirstOf(ctx context.Context, filters []FindingFilter, each int) ([][]Finding, error)
	BoardMachines(ctx context.Context, tag, owner string, paused bool) ([]BoardMachine, error)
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
	ApprovedBefore(ctx context.Context, address string) (HostKey, error)
}

type HostKeyWriter interface {
	SeeHostKey(ctx context.Context, k HostKey) (HostKey, bool, error)
	DecideHostKey(ctx context.Context, id string, state HostKeyState, reason string, by Actor, at time.Time) error
	CompareHostKey(ctx context.Context, id string, c KeyComparison) error
}
```

`inbox.go`:

```go
type Inbox interface {
	ForMe(ctx context.Context, p Principal, page Page) (ForMe, error)
	Count(ctx context.Context, p Principal) (ForMeCount, error)
	Read(ctx context.Context, p Principal, ids []string) (int, error)
	Watches(ctx context.Context, p Principal) ([]Watch, error)
	Watch(ctx context.Context, p Principal, on On, yes bool) error
	Watching(ctx context.Context, p Principal, on On) (bool, error)
	WatchedBy(ctx context.Context, p Principal, on On) ([]PersonRef, error)
}

type InboxReader interface {
	InboxItems(ctx context.Context, userID string, page Page) (List[InboxItem], error)
	CountUnread(ctx context.Context, userID string) (int, error)
	CountTasksOf(ctx context.Context, userID string) (int, error)
	WatchesOf(ctx context.Context, userID string) ([]Watch, error)
	Watching(ctx context.Context, userID string, on On) (bool, error)
	Watchers(ctx context.Context, on On) ([]string, error)
	WatchedFlaws(ctx context.Context, ids []string) ([]string, error)
	WatchedFindings(ctx context.Context, ids []string) ([]string, error)
	WatchedViews(ctx context.Context) ([]WatchedView, error)
}

type InboxWriter interface {
	AddInbox(ctx context.Context, items []InboxItem) error
	ReadInbox(ctx context.Context, userID string, ids []string, at time.Time) (int, error)
	PurgeInbox(ctx context.Context, before time.Time) (int, error)
	SaveWatch(ctx context.Context, userID string, w Watch) error
	DeleteWatch(ctx context.Context, userID string, on On) error
	SetWatchedView(ctx context.Context, userID, filterID string, n int) error
}

type Requests interface {
	Ask(ctx context.Context, p Principal, in NewRequest) (Request, error)
	List(ctx context.Context, p Principal, answered bool) ([]Request, error)
	Answer(ctx context.Context, p Principal, id string, in RequestAnswer) (Request, error)
	NameOwner(ctx context.Context, p Principal, sel MachineSelection, owner string) (OwnerNamed, error)
	AskAboutAccess(ctx context.Context, p Principal) (AccessAsked, error)
}

type RequestReader interface {
	Request(ctx context.Context, id string) (Request, error)
	Requests(ctx context.Context, answeredSince time.Time) ([]Request, error)
}

type RequestWriter interface {
	InsertRequest(ctx context.Context, r Request) error
	UpdateRequest(ctx context.Context, r Request) error
}
```

`inuse.go`:

```go
type InUse interface {
	ToFix(ctx context.Context, p Principal, f FindingFilter, page Page) (List[FixGroup], error)
	CountToFix(ctx context.Context, p Principal, f FindingFilter) (ToFixCounts, error)
	Contents(ctx context.Context, p Principal, machineID string) (MachineContents, error)
	Changes(ctx context.Context, p Principal, machineID string, page Page) (List[ContentsChanges], error)
	ExportContents(ctx context.Context, p Principal, machineID string, list ContentsKind, w io.Writer) (int, error)
}

type InUseReader interface {
	FixesToDo(ctx context.Context, f FindingFilter, page Page) (List[FixGroup], error)
	CountToDo(ctx context.Context, f FindingFilter) (ToFixCounts, error)
	ContentsOfMachine(ctx context.Context, machineID string) (*MachineContents, error)
	GroundsOfMachine(ctx context.Context, machineID string) (Grounds, error)
	ContentsChanges(ctx context.Context, machineID string, page Page) (List[ContentsChanges], error)
}

type InUseWriter interface {
	SaveUse(ctx context.Context, machineID string, uses map[string]SeenUse) error
	SaveContents(ctx context.Context, machineID string, c *MachineContents) error
}
```

`log.go`:

```go
type Logs interface {
	List(ctx context.Context, p Principal, f LogFilter, page Page) (LogPage, error)
	Runs(ctx context.Context, p Principal, f LogFilter, page Page) (List[RunLog], error)
	Groups(ctx context.Context, p Principal, f LogFilter, by LogGroupBy) (LogGroups, error)
	Of(ctx context.Context, p Principal, scanID string, position int, q LogQuery) (MachineLog, error)
	Get(ctx context.Context, p Principal, id string, q LogQuery) (MachineLog, error)
	Elsewhere(ctx context.Context, p Principal, scanID string, position, n int) (LogElsewhere, error)
	Compare(ctx context.Context, p Principal, scanID string, position int) (LogComparison, error)
	Download(ctx context.Context, p Principal, scanID string, position int, w io.Writer) error
	Facts(ctx context.Context, p Principal, scanID string, position int, group string, page Page) (RunFacts, error)
	DownloadFacts(ctx context.Context, p Principal, scanID string, position int, w io.Writer) error
	Bundle(ctx context.Context, p Principal, scanID string, position int, q BundleQuery) (SupportBundle, error)
	WriteBundle(ctx context.Context, p Principal, scanID string, position int, q BundleQuery, w io.Writer) error
	Why(ctx context.Context, p Principal, machineID, id string) (MachineWhy, error)
	WhyAll(ctx context.Context, p Principal, id string, f WhyFilter, page Page) (WhyOverview, error)
	Settings(ctx context.Context, p Principal) (LogSettings, error)
	SetLevel(ctx context.Context, p Principal, level LogLevel) (LogSettings, error)
	Everything(ctx context.Context, p Principal, machineID string, hours int) (LogWatch, error)
	Console(ctx context.Context, p Principal, after int) (ConsoleLog, error)
}

type LogReader interface {
	RunLogs(ctx context.Context, f LogFilter, page Page) (List[RunLog], error)
	RunLogsWith(ctx context.Context, f LogFilter, page Page, most int) (List[RunLog], int, error)
	RunLog(ctx context.Context, id string) (RunLog, error)
	RunLogOf(ctx context.Context, scanID string, position int) (RunLog, error)
	RunLogLines(ctx context.Context, id string, level LogLevel) ([]model.TraceEvent, error)
	LogNumbers(ctx context.Context, f LogFilter, by string, most int) ([]LogNumber, error)
	LogScans(ctx context.Context, f LogFilter) ([]LogScans, error)
	LogFacets(ctx context.Context, f LogFilter) ([]LogFacet, error)
	GoodRunBefore(ctx context.Context, machineID string, kind LogKind, before time.Time) (r RunLog, ok bool, err error)
	FactsOf(ctx context.Context, machineIDs []string) (map[string]MachineFacts, error)
	FactsDocument(ctx context.Context, sha256 string) ([]byte, error)
	FactsOfRun(ctx context.Context, runID string) (sha256 string, err error)
	ContentOfFacts(ctx context.Context) ([]int64, error)
	LogWatches(ctx context.Context, at time.Time) ([]LogWatch, error)
}

type LogWriter interface {
	SaveRunLog(ctx context.Context, r RunLogRecord) error
	SetLogWatch(ctx context.Context, w LogWatch) error
	PurgeLogs(ctx context.Context, k LogKeep) (int, error)
}
```

`machine.go`:

```go
type SupportContent interface {
	SupportEnds(platform string) string
}

type Machines interface {
	List(ctx context.Context, p Principal, f MachineFilter, sort MachineSort, order Order, page Page) (List[Machine], error)
	Get(ctx context.Context, p Principal, id string) (Machine, error)
	Count(ctx context.Context, p Principal, f MachineFilter, by MachineGrouping) ([]MachineCount, error)
	Neighbours(ctx context.Context, p Principal, id string, f MachineFilter, sort MachineSort, order Order) (Neighbours, error)
	Export(ctx context.Context, p Principal, f MachineFilter, opts ExportOptions, w io.Writer) (int, error)
	NextScans(ctx context.Context, p Principal, id string) ([]PlannedScan, error)
	Limits(ctx context.Context, p Principal) (MachineLimits, error)
	Tags(ctx context.Context, p Principal) ([]TagCount, error)
	Create(ctx context.Context, p Principal, in NewMachine) (Machine, error)
	Update(ctx context.Context, p Principal, id string, in MachineChange) (Machine, error)
	Mounts(ctx context.Context, p Principal) ([]string, error)
	Health(ctx context.Context, p Principal) (MachineHealth, error)
	Preview(ctx context.Context, p Principal, sel MachineSelection) (MachinePreview, error)
	Delete(ctx context.Context, p Principal, sel MachineSelection, reason string) (int, error)
	ChangeMany(ctx context.Context, p Principal, sel MachineSelection, change MachineBulkChange) (int, error)
	PreviewImport(ctx context.Context, p Principal, csv io.Reader, opts ImportOptions) (ImportPreview, error)
	Import(ctx context.Context, p Principal, csv io.Reader, opts ImportOptions) (int, error)
	CreateMany(ctx context.Context, p Principal, in []NewMachine) (int, error)
	CheckAccess(ctx context.Context, p Principal, id string) (AccessResult, error)
	AccessResult(ctx context.Context, p Principal, id string) (AccessResult, error)
	Services(ctx context.Context, p Principal, id string) (MachineServices, error)
	WithoutData(ctx context.Context, p Principal) (PackageGaps, error)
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
	CountMachines(ctx context.Context, f MachineFilter, by MachineGrouping) ([]MachineCount, error)
	MachineNeighbours(ctx context.Context, id string, f MachineFilter, sort MachineSort, order Order) (Neighbours, error)
	SelectMachines(ctx context.Context, ids, tags []string) ([]Machine, error)
	SelectedMachines(ctx context.Context, sel MachineSelection) ([]Machine, error)
	MachineTags(ctx context.Context) ([]TagCount, error)
	MachineHealth(ctx context.Context) (MachineHealth, error)
	MachineMarks(ctx context.Context) ([]MachineMark, error)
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

`measured.go`:

```go
type MeasuredReader interface {
	TargetsOf(ctx context.Context, scanID string, f TargetFilter, page Page) (List[ScanTarget], error)
	CountTargets(ctx context.Context, scanID string, f TargetFilter) (int, error)
	ExposedOn(ctx context.Context, machineID string) (all, used ExposedCounts, err error)
	RunsOf(ctx context.Context, detectionID string) (DetectionRuns, error)
	FailedDetections(ctx context.Context) (map[string]int, error)
	PackagesWithoutData(ctx context.Context) (PackageGaps, error)
	DataBytes(ctx context.Context) (map[DataKind]int64, error)
}

type MeasuredWriter interface {
	SaveDetectionTimes(ctx context.Context, machineID, scanID string, took map[string]time.Duration) error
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
	Health(ctx context.Context, p Principal, id string) (DestinationHealth, error)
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
	DestinationHealth(ctx context.Context, id string) (DestinationHealth, error)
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

`ownreport.go`:

```go
type OwnReports interface {
	List(ctx context.Context, p Principal, f OwnReportFilter, page Page) (List[OwnReport], error)
	Get(ctx context.Context, p Principal, id string) (OwnReport, error)
	For(ctx context.Context, p Principal, to LinkedTo) (LinkedReports, error)
	Save(ctx context.Context, p Principal, in []OwnReportInput) ([]OwnReport, error)
	Delete(ctx context.Context, p Principal, ids []string) (int, error)
	PreviewImport(ctx context.Context, p Principal, csv io.Reader) (OwnReportImport, error)
	Import(ctx context.Context, p Principal, csv io.Reader, goodOnly bool) (int, error)
	Settings(ctx context.Context, p Principal) (OwnReportSettings, error)
	SaveSettings(ctx context.Context, p Principal, in OwnReportSettings) (OwnReportSettings, error)
}

type OwnReportReader interface {
	OwnReport(ctx context.Context, id string) (OwnReport, error)
	OwnReports(ctx context.Context, f OwnReportFilter, page Page) (List[OwnReport], error)
	CountOwnReports(ctx context.Context) (int, error)
	OwnReportsFor(ctx context.Context, to LinkedTo) ([]OwnReport, error)
	OwnReportByExternalID(ctx context.Context, externalID string, kind LinkTarget, target string) (OwnReport, error)
}

type OwnReportWriter interface {
	SaveOwnReport(ctx context.Context, r OwnReport) error
	DeleteOwnReports(ctx context.Context, ids []string) (int, error)
}
```

`report.go`:

```go
type Reports interface {
	List(ctx context.Context, p Principal, page Page) (List[Report], error)
	Find(ctx context.Context, p Principal, f ReportFilter, page Page) (List[Report], error)
	Count(ctx context.Context, p Principal, f ReportFilter) (int, error)
	Get(ctx context.Context, p Principal, id string) (Report, error)
	Create(ctx context.Context, p Principal, def ReportDefinition) ([]Report, error)
	Preview(ctx context.Context, p Principal, def ReportDefinition) (ReportOutline, error)
	Draft(ctx context.Context, p Principal, def ReportDefinition, w io.Writer) error
	Show(ctx context.Context, p Principal, def ReportDefinition, format ReportFormat) (ReportPreview, error)
	ShowMade(ctx context.Context, p Principal, id string) (ReportPreview, error)
	Sent(ctx context.Context, p Principal, f SentFilter) ([]ReportDelivery, error)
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
	AllData(ctx context.Context, p Principal, format ReportFormat, w io.Writer) (ReportFile, error)
	ShowBrand(ctx context.Context, p Principal, in BrandInput) (ReportPreview, error)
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
	FindReports(ctx context.Context, f ReportFilter, page Page) (List[Report], error)
	CountReports(ctx context.Context, f ReportFilter) (int, error)
	ReportDeliveries(ctx context.Context, f SentFilter) ([]ReportDelivery, error)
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
	SetReportStep(ctx context.Context, id string, step int) error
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
	Directory(ctx context.Context, p Principal) (string, error)
	Get(ctx context.Context, p Principal, detectionID string) (ReviewDetail, error)
	Evaluate(ctx context.Context, p Principal, detectionID, machineID string) (*model.Finding, error)
	Decide(ctx context.Context, p Principal, in ReviewInput) (Review, error)
	History(ctx context.Context, p Principal, page Page) (List[Review], error)
}

type ReviewReader interface {
	Reviews(ctx context.Context, detectionID string, page Page) (List[Review], error)
	ApprovedFiles(ctx context.Context) (map[string][]string, error)
	LatestReviews(ctx context.Context) (map[string]Review, error)
}

type ReviewWriter interface {
	InsertReview(ctx context.Context, r Review) error
}
```

`running.go`:

```go
type RunningReader interface {
	ServicesOf(ctx context.Context, machineID string) (MachineServices, error)
	ProgramsOf(ctx context.Context, fixKeys, machineIDs []string) (map[string][]RestartProgram, error)
}
```

`scan.go`:

```go
type Scans interface {
	List(ctx context.Context, p Principal, f ScanFilter, page Page) (List[Scan], error)
	Get(ctx context.Context, p Principal, id string) (Scan, error)
	Count(ctx context.Context, p Principal, f ScanFilter) (int, error)
	Neighbours(ctx context.Context, p Principal, id string, f ScanFilter) (Neighbours, error)
	OfMachine(ctx context.Context, p Principal, machineID string, page Page) (List[MachineScan], error)
	Export(ctx context.Context, p Principal, f ScanFilter, opts ExportOptions, w io.Writer) (int, error)
	Targets(ctx context.Context, p Principal, id string, states []TargetState, page Page) (List[ScanTarget], error)
	Machines(ctx context.Context, p Principal, id string, f TargetFilter, page Page) (List[ScanTarget], error)
	CountMachines(ctx context.Context, p Principal, id string, f TargetFilter) (int, error)
	OfDetection(ctx context.Context, p Principal, detectionID string) (DetectionRuns, error)
	FailedDetections(ctx context.Context, p Principal) (map[string]int, error)
	Progress(ctx context.Context, p Principal, id string) (ScanProgress, error)
	Times(ctx context.Context, p Principal, id string) (ScanTimes, error)
	Changes(ctx context.Context, p Principal, id string, kinds []EventKind, page Page) (ScanChanges, error)
	Report(ctx context.Context, p Principal, id string, w io.Writer) error
	Start(ctx context.Context, p Principal, in NewScan) (Scan, error)
	Cancel(ctx context.Context, p Principal, id string) error
	CancelMachine(ctx context.Context, p Principal, id string, position int) error
	Left(ctx context.Context, p Principal, id string) (int, error)
	Stopped(ctx context.Context, p Principal) (*Stop, error)
	StopAll(ctx context.Context, p Principal, reason string) (Stop, error)
	GoOn(ctx context.Context, p Principal) (Stop, error)
	TestRules(ctx context.Context, p Principal) (TestRules, error)
	SetTestRules(ctx context.Context, p Principal, rules []policy.Rule) (TestRules, error)
}

type ScanReader interface {
	Scan(ctx context.Context, id string) (Scan, error)
	ScanOrigin(ctx context.Context, id string) (ScanOrigin, error)
	Scans(ctx context.Context, f ScanFilter, page Page) (List[Scan], error)
	CountScans(ctx context.Context, f ScanFilter) (int, error)
	ScanNeighbours(ctx context.Context, id string, f ScanFilter) (Neighbours, error)
	TargetsOfMachine(ctx context.Context, machineID string, scanIDs []string) ([]ScanTarget, error)
	ChangesOfMachine(ctx context.Context, machineID string, scanIDs []string) ([]FindingChangeRow, error)
	ScanTargets(ctx context.Context, scanID string, states []TargetState, page Page) (List[ScanTarget], error)
	ScanTimes(ctx context.Context, scanID string) (ScanTimes, error)
	CountScanTargets(ctx context.Context, scanID string) (map[TargetState]int, error)
	ScanMarks(ctx context.Context, scanID string) (string, error)
	ScanChanges(ctx context.Context, scanID string, kinds []EventKind, page Page) (ScanChanges, error)
	ScansToClose(ctx context.Context, limit int) ([]Scan, error)
	CutOff(ctx context.Context) (map[string]time.Time, error)
	ScanReport(ctx context.Context, scanID string) ([]byte, error)
	LastGoodScan(ctx context.Context, machineID string) (*GoodScan, error)
	DetectionSet(ctx context.Context, name string) (DetectionSet, error)
	ScanThings(ctx context.Context, scanID string) ([]ScanThingGroup, error)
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
	SaveScanThings(ctx context.Context, scanID, machineID string, list []ScanThing) error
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
	ExposedMoves(ctx context.Context, after, until time.Time) ([]ExposedMove, error)
	GoneFindings(ctx context.Context, since time.Time, limit int) ([]GoneFinding, error)
	Episodes(ctx context.Context, f EpisodeFilter, page Page) (List[Episode], error)
}

type SpanWriter interface {
	RebuildSpans(ctx context.Context) (int, error)
}
```

`start.go`:

```go
type Start interface {
	Page(ctx context.Context, p Principal, q StartQuery) (StartPage, error)
}

type StartWriter interface {
	MeasureLate(ctx context.Context) error
}

type StartReader interface {
	TaskPlaces(ctx context.Context, taskIDs []string) ([]TaskPlace, error)
	FirstDue(ctx context.Context, f FindingFilter, detectionIDs []string) (map[string]time.Time, error)
	OnTime(ctx context.Context, f FindingFilter, closedSince, closedBefore time.Time) (all, exposed []OnTimeCell, err error)
	UsedAtEnd(ctx context.Context, scope Scope, day Day) (int, error)
	LateSince(ctx context.Context, scope Scope, from Day) (day Day, n int, ok bool, err error)
	FailedIn(ctx context.Context, scanID string) (machines, detections int, err error)
	Population(ctx context.Context, from, to time.Time) (Population, error)
	ScanMonths(ctx context.Context, from time.Time) ([]CoverageMonth, error)
}
```

`store.go`:

```go
type Store interface {
	View(ctx context.Context, f func(Reader) error) error
	Update(ctx context.Context, f func(Tx) error) error
}
```

`svc_dashboard.go`:

```go
type WaitingReviews interface {
	Waiting(ctx context.Context, p Principal) (on bool, n int, err error)
}
```

`svc_findings.go`:

```go
type ActiveContent interface {
	ActiveDetection(id string) *model.Detection
	Automatic(id string) bool
	Asking(fact string) []string
}

type FlawReader interface {
	Needs(distro, release, source, id string) string
}
```

`svc_machines.go`:

```go
type Addresses interface {
	Addresses(ctx context.Context, host string) ([]netip.Addr, error)
}
```

`svc_pins.go`:

```go
type writeCounter interface {
	Writes() uint64
}
```

`svc_vulnerabilities.go`:

```go
type VulnContent interface {
	ActiveDetection(id string) *model.Detection
	Automatic(id string) bool
	AttackSources() ([]model.AttackSource, string)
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

`task.go`:

```go
type Tasks interface {
	List(ctx context.Context, p Principal, f TaskFilter, sort TaskSort, page Page) (List[Task], error)
	Board(ctx context.Context, p Principal, f TaskFilter) (TaskBoard, error)
	Get(ctx context.Context, p Principal, id string) (TaskDetail, error)
	History(ctx context.Context, p Principal, id string, page Page) (List[TaskEvent], error)
	OfFindings(ctx context.Context, p Principal, findingIDs []string) (map[string]TaskRef, error)
	Plan(ctx context.Context, p Principal, in NewTasks) (TaskPlan, error)
	Create(ctx context.Context, p Principal, in NewTasks) ([]Task, error)
	Change(ctx context.Context, p Principal, id string, in TaskChange) (TaskDetail, error)
	AddMachines(ctx context.Context, p Principal, id string, machineIDs []string) (TaskDetail, error)
	CheckAgain(ctx context.Context, p Principal, id string) (Scan, error)
	Calendar(ctx context.Context, p Principal, q CalendarQuery, w io.Writer) error
	Sweep(ctx context.Context, p Principal) (int, error)
}

type TaskReader interface {
	Task(ctx context.Context, id string) (Task, error)
	OpenTasks(ctx context.Context, machineID string) ([]Task, error)
	TasksOfFixes(ctx context.Context, keys []string) ([]Task, error)
	EndedTasks(ctx context.Context, since time.Time, limit int) ([]Task, error)
	TaskMachines(ctx context.Context, id string) ([]TaskMachine, error)
	TaskEvents(ctx context.Context, id string, page Page) (List[TaskEvent], error)
	TaskPairs(ctx context.Context, sel FindingSelection, setting bool) (pairs []TaskPair, closed int, err error)
	TasksOfFindings(ctx context.Context, findingIDs []string) (map[string]TaskRef, error)
	ClosedOn(ctx context.Context, t Task, machineID string, since time.Time) (proven, retired int, err error)
}

type TaskWriter interface {
	InsertTask(ctx context.Context, t Task, machineIDs []string) error
	UpdateTask(ctx context.Context, t Task) error
	AddTaskMachines(ctx context.Context, id string, machineIDs []string) error
	MarkTaskMachine(ctx context.Context, id, machineID, scanID string, at time.Time) error
	AddTaskEvents(ctx context.Context, events []TaskEvent) error
}
```

`team.go`:

```go
type Teams interface {
	List(ctx context.Context, p Principal) ([]Team, error)
	Get(ctx context.Context, p Principal, id string) (Team, error)
	Mine(ctx context.Context, p Principal) ([]Team, error)
	Assignable(ctx context.Context, p Principal) (Assignable, error)
	Create(ctx context.Context, p Principal, in TeamInput) (Team, error)
	Update(ctx context.Context, p Principal, id string, in TeamInput) (Team, error)
	Delete(ctx context.Context, p Principal, id string) error
}

type TeamReader interface {
	Team(ctx context.Context, id string) (Team, error)
	Teams(ctx context.Context) ([]Team, error)
	TeamsOf(ctx context.Context, userID string) ([]string, error)
	OwnsMachines(ctx context.Context, userID string) (bool, error)
	TeamsOfMachines(ctx context.Context, machineIDs []string) (map[string]TeamRef, error)
	MachinesOfTeam(ctx context.Context, teamID string) ([]string, error)
}

type TeamWriter interface {
	SaveTeam(ctx context.Context, t Team, members []string) error
	DeleteTeam(ctx context.Context, id string) error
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
	Admins(ctx context.Context, p Principal) ([]string, error)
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

`vulnerability.go`:

```go
type Vulnerabilities interface {
	List(ctx context.Context, p Principal, f VulnFilter, page int) (VulnList, error)
	Get(ctx context.Context, p Principal, key string, flaws FlawFilter, scanID string) (VulnDetail, error)
	OnMachines(ctx context.Context, p Principal, ids []string) (map[string]MachineVulns, error)
	Machines(ctx context.Context, p Principal, q MachineQuery, page int) (MachinePage, error)
	OnMachine(ctx context.Context, p Principal, machineID string) (MachineThings, error)
	HistoryOf(ctx context.Context, p Principal, machineID string) ([]ThingChange, error)
	Home(ctx context.Context, p Principal) (Home, error)
	OfScan(ctx context.Context, p Principal, scanID string) (ScanNews, error)
	Save(ctx context.Context, p Principal, key string, in VulnChange) error
	CheckAgain(ctx context.Context, p Principal, key string) (Scan, error)
	Comment(ctx context.Context, p Principal, key, text string) (CommentResult, error)
	RemoveComment(ctx context.Context, p Principal, key, id string) error
	AskToAccept(ctx context.Context, p Principal, key, reason string, until time.Time) (Request, error)
	AnswerAsked(ctx context.Context, p Principal, key, requestID string, yes bool, text string) error
	OfFinding(ctx context.Context, p Principal, id string) (string, error)
	OfTask(ctx context.Context, p Principal, id string) (string, error)
	OfException(ctx context.Context, p Principal, id string) (string, error)
}

type VulnerabilityReader interface {
	VulnCells(ctx context.Context, f FindingFilter) ([]VulnCell, error)
	VulnUnread(ctx context.Context, f FindingFilter) ([]VulnUnread, error)
	VulnLater(ctx context.Context, f FindingFilter, thing Fix, versions []string) ([]VulnFlaw, error)
	VulnYesUnread(ctx context.Context, f FindingFilter, things []Fix) ([]map[string]int, error)
	VulnExceptions(ctx context.Context, thing Fix) ([]string, error)
	VulnTexts(ctx context.Context, text string) ([]Fix, error)
	VulnDates(ctx context.Context, f FindingFilter) ([]VulnPlace, error)
	VulnPlaces(ctx context.Context, f FindingFilter, things []Fix) ([]VulnPlace, error)
	VulnOnMachines(ctx context.Context, f FindingFilter) ([]VulnOnMachine, error)
	MachineStates(ctx context.Context) ([]MachineState, error)
	MachineLines(ctx context.Context, f MachineFilter) ([]MachineLine, error)
	MachineEvents(ctx context.Context, machineID string) ([]MachineEventRow, error)
	VulnFlawCounts(ctx context.Context, f FindingFilter, things []Fix) ([]VulnFlawCount, error)
	VulnFlaws(ctx context.Context, f FindingFilter, thing Fix) ([]VulnFlaw, error)
	VulnHosts(ctx context.Context, f FindingFilter, thing Fix, limit, from int) ([]VulnMachine, error)
	CameBack(ctx context.Context, from, to time.Time) ([]CameBack, error)
	ClosedDates(ctx context.Context, f FindingFilter, since, before time.Time) ([]ClosedDates, error)
	VulnClosedOn(ctx context.Context, thing Fix, since time.Time) ([]VulnClosed, error)
	VulnClosedAll(ctx context.Context, f FindingFilter, since time.Time) ([]VulnClosed, error)
	VulnComments(ctx context.Context, thing Fix, limit int) ([]Comment, error)
	VulnDecisions(ctx context.Context, thing Fix, limit int) ([]VulnEvent, error)
	VulnHistory(ctx context.Context, days []Day) ([]SeverityCounts, error)
	FirstScanDay(ctx context.Context) (Day, error)
	FirstScanAt(ctx context.Context) (time.Time, error)
	RequestsOfFix(ctx context.Context, key string) ([]Request, error)
}
```

`wall.go`:

```go
type Walls interface {
	List(ctx context.Context, p Principal) ([]Wall, error)
	Create(ctx context.Context, p Principal, in WallInput) (Wall, string, error)
	Revoke(ctx context.Context, p Principal, id string) error
	Screen(ctx context.Context, key string, c Client) (WallScreen, error)
}

type WallReader interface {
	Walls(ctx context.Context) ([]Wall, error)
	WallByHash(ctx context.Context, hash [32]byte) (Wall, error)
}

type WallWriter interface {
	InsertWall(ctx context.Context, w Wall, hash [32]byte) error
	RevokeWall(ctx context.Context, id string, at time.Time) error
	TouchWall(ctx context.Context, id, address string, at time.Time) error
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

The pages move to design A, area by area. Built are the frame, the dashboard, Vulnerabilities, the page of a CVE, Machines, Settings, the account, the sign-in, the search and the error pages. The others show their old content inside of the new frame: their templates stand in `templates/pages/` and get `static/old` and `static/old-script`. New ones stand in `templates/areas/` and get `static/console` and `static/script`. No name of one set means anything in the other.

For a page of the new design:

1. Write the handler in `<area>_<page>.go`: `func (s *Server) machineList(w http.ResponseWriter, r *Request) error`. It reads the services, and turns what they say into a type of its own whose fields are words, numbers and addresses. No template formats a date or chooses a word.
2. Write `templates/areas/<area>/<name>.html`. A name is there once in all areas. The template defines `{{define "content"}}`, begins with the head and uses the parts (section 6.5).
3. Set `Handler: s.machineList` in the line of `routes_<area>.go`, and take the old template, its handler and what only they used away.
4. End with `s.Render(w, r, http.StatusOK, "<name>", "Title", data)`, or after a change with `s.Done(w, r, "/machines/"+m.ID, Flash{Lead: "Saved"})`.
5. Write a test in `<area>_<page>_test.go` with `visit` (section 6.6), and add the address to `lab/console_ui/pages/<area>.js` and what it does to `lab/console_ui/behave/<area>.js`.
6. Call the route in a step of `TestEveryRoute` in `internal/console/routes_<area>_test.go`. The test fails for a route that no step calls.

`vulns_list.go` is the pattern for a list, `vulns_page.go` for one thing with a form beside it, `vulns_save.go` for its forms, `home.go` for a page of blocks.

An address that somebody can have in a mail, a bookmark or a script stays: put it into `<area>Moved()` in `routes_<area>.go`, with `To` or `Find`. It answers with a 301 to the new place. `TestNoAddressIsLost` has every address that a console ever had.

**Whether a vulnerability applies.** `core/applies.go` is the one place that makes an answer out of facts. `ConditionsOf` turns a finding into conditions, `Judge` decides, and `AnswerOf` is the same rule for the numbers of the store, which has only what stands in a row. Whoever can read more fills in an `AppliesCondition` and changes neither. What nobody has looked at is `not_checked`, and an answer never lowers a severity.

The login page must handle `unauthenticated` from `Auth.Login` itself, because the general handling of that code is a redirect to `/login`.

**Forms** (decision U5). `FormOf(r)` reads a form, `NewForm(values)` makes one with values of its own. The form stands in the data of the page and fills every field, so nothing that was typed is lost:

```go
form, err := FormOf(r)
if err != nil {
	return err
}
made, err := s.opts.Services.Exceptions.Create(ctx, r.Principal, input(form))
form.Lead = "The exception was not made."
if form.Refuse(err) { // true only for an input that was refused
	return s.exceptionForm(w, r, http.StatusBadRequest, form)
}
if err != nil {
	return err // becomes an error page
}
```

The function that renders the page says what its fields are called with `form.Name("why", "reason", "the reason")`: the id on the page, the name in the error of the service, the words for the summary. `{{template "refused" .Form}}` writes the summary with a link to each field, and `form.Field(Field{ID: "why", Label: "Reason", Type: "area"})` gives the field its value and its message. A problem that belongs to no field of the page is written into the summary, never dropped. A title begins with "Error: " when the form was refused. Forms have `novalidate`, because a browser shows one problem at a time. The summary says that everything typed is still there. A secret is not: `form.Forget("token")` takes one out before the form is shown again, and the summary then says that passwords, codes and keys have to be typed again. Fields of the type password do that by themselves.

**Two people on one page.** A form that changes something carries a digest of each value that it showed: `form.Stored(values, shared)` when the page is made and `{{template "seen" .Form}}` in the form, and `form.Rebase(values, shared)` with the values of now before anything is stored. What its reader left alone takes the value of now, and what both have changed is a question with the status 409. `Shared.Words` is the field in a sentence, `Shared.Now` its value in words when the stored one is an id or a key, `Shared.Only` asks as a whole. Use `wholeOf` and `wholeShared` for something that has no fields of its own, such as the parts of a report. A button that brings the page back without saving, such as a preview, keeps the digests by itself. A button on a card or in a list sends them too: "Take it" is a change. A wall screen, a comment, a pinned view, the basket and the own look belong to one person or can only be added, and carry none. `TestTwoPeopleOnTheNewPages` has each form.

**Half-written forms** (decision U9) stay in the tab of the browser and not on the server. Give the form `data-keep="name"`, with the id of the thing in the name when it is about one. Passwords, codes, tokens and keys are never held: `app.js` leaves out fields with such a type or name and every field with `data-secret`.

**Messages.** `s.Done` puts a `Flash` into a cookie that lives for 60 seconds and is shown once. `Stop: true` is for "nothing was changed". `Href` and `Link` offer the next step. `Begun: true` is for a message that says no more than that work has begun: a page that shows the work itself leaves it out (`beside`).

**A page of the navigation.** `areas` and `settings` in `frame.go` have the entries. There are five areas and no sixth. An entry is there when the role may open its page. The entry of a page follows from its address, the longest one wins. Data with a method `Place() string` names another one. `parts` of an entry are the old pages that belong to it, until one page has all of them.

API handlers live in `api.go`. They return what they send, and `s.answer` writes it. The line of the table has a `Doc` with a summary, the parameters and the Go types of body and answer: `docs/openapi.yaml` is made from it with `go test ./internal/console/web -run TestOpenAPI -update`. `Request` has `Principal`, `Client`, `Now`, `ID`, `Page()`, `PathID()`, `PathFix()` for `{key}` and `PathFormat()` for `{format}`.

**Filters.** The query of a list is `core.ParseFindingFilter(q, core.PageParameters()...)` or `core.ParseMachineFilter`, and a link to a list is made with the matching `Encode` function. Saved filters, reports, the API and "select all that match" use the same text. An unknown name or value is an error of code `invalid`: a mistyped filter must not show everything.

The form of a filter is `FilterForm` with the partial `filters`. It is sent with GET and a hidden `filter=form`. `clean(r, shortForms)` then redirects to an address that has only what was set, and turns the choices that have no name in the filter ("is.owner", "is.due") into those that have. A list without `state` shows what is open and what is open with an accepted risk. Every link to an export, to "save this filter" or to "select all" carries these states, because no other place knows this default.

**Paging.** `newPager(r, len(items), list.Next, "51 findings")`. Lists are read with a cursor, so there is a next page and a way back to the first one, and no page numbers. More than 200 findings are shown in closed groups: 25 groups on a page, one of them open, with 12 rows and a link to the rest.

**Previous and next.** The address of a finding carries the whole query of its list. `Findings.Neighbours` then gives the place in the list. In a list with groups the neighbours are those of the same group.

**Verdicts.** Show `Finding.Shown()`, not `Finding.Verdict`. An exposed finding from version data is "Exposed by version" (decision U1): `core.ExposedByVersion` is a value of filters, numbers, groups and trends next to the verdicts of the engine, and "exposed" leaves these findings out everywhere. `core.ShownVerdicts()` lists them for a filter.

**Bulk actions.** The form around a list has `data-select` and posts to `/findings/selection`: `finding` with the ids that were ticked, `group` with the keys of closed groups (`detection:ID`, `machine:ID`, `fix:KEY`), `list` with the query of the list and `do` with the action. `chosenFindings` makes a selection of it. The API takes `ids` or `filter`. All of it becomes a `core.FindingSelection` (at most `core.MaxSelection` ids) or `core.MachineSelection`. "Select all that match" is a link to `GET /findings/selection?<query>`. `POST /findings/selection` and `POST /machines/selection` render the page that names number and effect (`Findings.Preview`) and change nothing. An exception for a selection is offered only when `SelectionPreview.Detections` is 1 (decision U2).

**A page never hides its filter.** `/findings` without a state shows open findings, and the data of the page then says `state=open`, so every link, export and "select all that match" of the page means the same rows. A saved filter of that page gets the state too. The API has no such rule: a list without a state has every state.

A new or changed route also changes the file of its area in `testdata/routes`: `go test ./internal/console/web -run TestRouteTable -update`. These files are the place to review who may do what. `TestAuthorizationMatrix` then checks the behaviour of every line with every role, without a session, with an expired one and with tokens. `TestRolesOfSection5` holds the table against the sentences of the contract, so a new area needs a line there too. A route that needs no session must also be added to `openRoutes`.

`NotBuilt()` lists routes without a handler and pages without a template.

### 6.3 Rules for templates, scripts and styles

`TestSourcesKeepTheRules` checks the ones marked with *.

- No inline script, inline style, `style=` or `on...=` attribute.* The Content Security Policy blocks them.
- No address of another host in `src`, `<link>`, `url()`, `@import` or `fetch()`.*
- No `template.HTML` or a relative of it in this package, no `innerHTML`, `insertAdjacentHTML`, `document.write` or `eval` in scripts.* Use `textContent`.
- Text from a machine or from content goes through `visible`: `{{visible .Finding.Title 200}}`. A URL from content becomes a link only through `link`.
- Names of verdicts, states and causes come from `verdict`, `status`, `resolution`, `cause`, `work`, `fixkind`, `exception`, `endreason`, `access` and `errorkind`. Reports and mails use the same functions in `core/labels.go`.
- Static files are addressed with `{{asset "app.css"}}`. Allowed types: css, js, svg, png, ico, woff2, txt.

- `static/console/` has the style sheets of the design, joined to `console.css` in the order of their names. `00` to `20` belong to everybody, an area has its own, and `90_small.css` comes last. Colours are tokens of `00_base.css`. The script has its parts in `static/script/`, joined to `app.js`.
- A template uses no class that no style sheet has.* No icon that `icons/all.svg` does not have.

The data of a template is a `View`: `.Data` is what the handler passed, `.Principal`, `.Can "admin"`, `.Opens "/tasks"` (the page is built and the role may open it), `.Role`, `.Flash`, `.Frame` (nil before the sign-in), `.Look`, `.Path`, `.Here` (path and query, for a form that comes back), `.Title`, `.Now`, `.RequestID`, `.Product`, `.Version`.

Template functions, all in `view.go`:

| For | Functions |
| --- | --- |
| Text from outside | `visible text max`, `title text max` (a title without its last full stop), `link url`, `hostof url` |
| Numbers | `num`, `count n "finding" "findings"`, `add` |
| Dates, all in UTC | `day $.Now t` (8 Nov), `longday t`, `clock t`, `moment $.Now t` (today, 05:12), `ago $.Now t`, `age $.Now t`, `isodate t`, `datetime t`, `machinetime t` for `<time datetime>` |
| Names from `core/labels.go` | the ones above, and `system`, `fault`, `trouble`, `nextstep`, `scanstate` |
| What the partials take | `shown finding`, `host name href`, `due $.Now finding`, `versions a b`, `version v`, `mark text icon kind`, `person name`, `team name`, `fingerprint`, `command`, `points icon text...`, `list ...` |

### 6.4 Errors

| Code | HTTP | On a page |
| --- | --- | --- |
| `invalid` | 400 | error page (a form shows it itself) |
| `not_found` | 404 | error page |
| `method_not_allowed` | 405 | error page, with an `Allow` header |
| `conflict` | 409 | error page |
| `unauthenticated` | 401 | redirect to `/login?next=...`, with `ended=1` when the browser had a session |
| `code_required` | 401 | redirect to `/login/code` |
| `account_incomplete` | 403 | redirect to `/account` |
| `forbidden` | 403 | error page that names the page, the role and the admins, and an entry in the audit log |
| `proof_required` | 403 | the page that asks for the password. A form waits there and is sent when the password is right. One with a secret or a file does not wait: redirect to `/reauth?next=...` |
| `too_large` | 413 | error page |
| `too_many_requests` | 429 | error page, with `Retry-After` |
| `internal` | 500 | error page with the number of the request |
| `not_implemented` | 501 | error page |
| `unavailable`, `setup_required` | 503 | error page, or redirect to `/setup` |

The API answers `{"error": {"code": "...", "message": "...", "field": "...", "fields": [{"field": "...", "message": "..."}]}}`. `field` is always there and empty when the problem is not about one field. `fields` has every problem of an input, the first one included, and is an empty list for other errors. A wrong Host header is status 421 with code `invalid`.

`next` is only followed through `SafeNext`, which accepts paths of this console.

The services of a page have `Options.PageLimit` (10 seconds) to answer. Then the context ends, and the page says "This list takes too long." with status 503. Files (`/export`, `/files/`, the draft of a report) and the API have no such limit. A service must give up when its context ends.

### 6.5 Components

`templates/parts/parts.html` has the parts of the design, each with the Go type that it takes in the comment above it. The types and the functions that make their values are in `parts_design.go` and `forms.go`: severity, answer, state, person, scale, list with filters and pages, facts, command, form, conditions, steps, what folds, an empty place, an error, the chart. `TestPartsPage` renders every part in every state and holds it to the rules of a page:

```
PROVASET_PARTS=/tmp/parts go test ./internal/console/web -run TestPartsPage
python3 -m http.server -d /tmp/parts 8098        and then http://localhost:8098/
```

`templates/frame/` has what stands around a page: `side`, `topbar`, `band`, `settings`, `done`. `icon` draws a name in a value, `i-<name>` is made at start for each symbol of `icons/all.svg`.

`templates/partials/` has the parts of the pages with old content. Nobody adds to them.

### 6.6 Sample data and tests

`internal/console/demo` has a stand-in behind every interface with the world of the design: 0, 3, 41 or 500 machines, the people of the design, and a state that changes in memory. `internal/tools/consoledemo` runs the console with it:

```
go run ./internal/tools/consoledemo            then open http://localhost:8041/demo
/demo/open?size=41&as=j.hale&next=/findings    a new estate, signed in, and a page of it
           size  setup, none, 3, 41, 500, 1 (one server with 1,178 CVEs in its kernel), 1w (the same after the update: nothing can be fixed)
           as    m.okafor, t.brandt (admin), j.hale, s.iyer (operator), r.lindqvist, a.moreau (reviewer), l.costa (viewer), t.nakamura (contributor, team Payments), audit-2026 (auditor), d.park (has to change the password)
           stopped=1 (somebody has stopped everything), stale=1, allread=1, hostile=1, pace=200ms (how long the check of one machine takes), broken=slow or fail (the list of findings gives an error page),
           gaps=1 (what keeps a console from saying that all is well: containers, a release without support, a program with the old code, files of the content with a problem, and a clock that ran ahead),
           many=1 (with size=500: about 50,000 findings, for the speed of the pages)
/demo/as?user=l.costa&next=/                   another person, the same estate
/demo/edit-file?id=CVE-2024-6387&next=/review  somebody saves another version of a file in the review workspace
/demo/end?next=/, /demo/old-proof?next=/       ends the sessions, makes the proof of identity old
```

Every browser gets an estate of its own. The command listens on 127.0.0.1 and has no option for another address. Every page carries a band that says that its data is invented (`Options.Sample`). `cmd/provaset` does not link the package, and `TestNotInTheProduct` holds that, so no configuration can switch it on. The password is in `demo.Password`, the code in `demo.Code`. A stand-in does what the comment of the interface says, but it is no reference: where it and the real service differ, the real one counts. It writes no PDF. For teams, tasks, comments, questions, activity, groups, start pages, appearance, wall screens and own reports there is no stand-in: the services of `core` run on a store in memory (`demo/desk.go`, `desk_read.go`), and `desk_sample.go` makes their sample with the same services. With 500 machines the content has 62,484 flaws of version data. Most of them are entries without a meaning, so that the list has the length of a real one.

Go tests use the same world without a browser. `visit(t, demo.Options{Size: demo.Large}, "j.hale")` in `visitor_test.go` gives a visitor with `get`, `post` (follows the redirect) and `json`. `answer.has(t, 200, "text")` reads the page as a person does. `checkPage` finds inline code, addresses without a route, links and forms that the role of the person may not use, characters that nobody can see (outside of fields), ids that stand twice, and is run on the list of pages of each area in seven estates, two of them with hostile text in every name and value.

`walk` in `visitor_test.go` goes from some pages along every link of their area, in seven estates, two of them with hostile text in every name.

`lab/console_ui` has the tests in the browser. Its README has the options.

```
node lab/console_ui/check.js    every page at seven widths, light and dark: what sticks out or is cut, the Content Security Policy, icons, ids, axe-core
node lab/console_ui/behave.js   what a person does, with a script, without one, with the keyboard and on a phone
```

`PROVASET_TIMING_DIR=/some/dir go test ./internal/console -run TestPagesOfManyMachines -v -timeout 1h` times the pages of the real program with 500 machines and 700,000 open findings.

### 6.7 What app.js reads

The new pages need few attributes: `data-copy`, `data-auto` (a form that is sent when a field changes), `data-follow` (a part that is asked for again while a scan runs), `data-live-scans`, `data-theme-switch`. The comments of `static/script/00_console.js` say what each does. The table is about the pages with old content (`static/old-script`):

| Attribute | On | Meaning |
| --- | --- | --- |
| `data-user` | `<body>` | The id of the person, only for `data-keep`. Not there before the sign-in |
| `data-look`, `data-set` | The menu for the look, its fields | A choice shows at once and goes to `/account/appearance`, or into the cookie before the sign-in |
| `data-keep="name"` | A form | What is typed survives the end of a session, for the same person, for an hour |
| `data-secret` | A field | Never held |
| `data-forget` | The button that signs out | Takes held text out of the tab |
| `data-focus` | The summary of a refused form | Gets the focus |
| `data-beside` | The box "Open beside the list" | Kept by the browser. Without it a link opens its page |
| `data-open`, `data-full` | A link in a list | `data-full` is the page whose parts `[data-part]` go into the drawer |
| `data-up`, `data-down`, `data-pos`, `data-close` | The head of the drawer | The neighbours in the list, the place in it, the end |
| `data-select`, `data-item`, `data-all`, `data-count`, `data-noun` | A list with a selection | The form, the box of a row, the box of a table, the sentence, the word for one and for many |
| `data-preview` | The form of a report | After a change the form is sent with `do=preview`. The parts with `data-preview-part` and an id are taken from the answer. A part with the focus stays |
| `data-label-plan`, `data-label-now` | The last button of that form | Its text for the two choices of the field `when` |
| `data-poll` | A part with an id | The page is asked again and the part replaced until it comes without the attribute |
| `data-refresh`, `data-while` | Parts of the page of a scan that runs | The first, with an id, are taken from the page itself, at most every 6 seconds and never while the focus is in them. The second are there only while it runs |
| `data-progress`, `data-machines`, `data-num`, `data-rows`, `data-row`, `data-f`, `data-say` | A scan that runs | The address with its numbers, and where each goes |
| `data-tip` | A mark of a picture | "name\|what it says". The same stands in the table beside the picture |
| `data-answers`, `data-next` | The bar of a review | How many questions are answered, and the way to the next open one |

Requests that a page makes on its own (`data-poll`, `data-progress`, `data-refresh`) have the header `Provaset-Live: 1`. They do not extend the session and take no message out of its cookie. A page that polls should end with a sentence in the same `role="status"` element that says what came out of it, see `Working` in `pages_finding.go`.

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
- A migration is a file `NNNN_name.sql` in `internal/console/store/migrations`, numbered from 1. A number is missing only when `migrate.go` has it on the list of those that were given out for work that is not here yet: 0002 to 0005 for logs, reports and attacks, 0006 for the services, 0007 to 0009 are free. All missing ones run in one transaction, in the order of their numbers, so a failed upgrade leaves the old database. Each is stored with its SHA-256. **Until the first release** a change of `0001_initial.sql` is fine, and it makes development databases of older builds unusable: the message says so. After the first release a migration is never edited.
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
- **Three more are about use**: `open_use` (machine, update, state), `open_use_by_fix` and `open_use_flaws` (how many different flaws). `findings.use` is the place of the state in `model.UseStates`, so the smallest number of a flaw on several machines is its most urgent one. `SaveUse` writes only what is different.
- `machine_contents` has what the last good scan saw of a machine, packed. A scan that sees the same writes only its time. `machine_contents_changes` has the differences.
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

`PROVASET_PAGE_ONLY="/ /fixes"` measures only these pages. The limit of 300 ms is on processor time, which other programs change less than the time on the clock. They do change it: with a load of 24 to 30 on the 4 cores, a page needs about twice the processor time that it needs alone. Results of 25 December 2026 under that load, one user, in milliseconds:

| Page | Processor | 50% | 95% |
| --- | --- | --- | --- |
| overview, load 14 | 387 | 454 | 876 |
| machine | 232 | 421 | 609 |
| fixes, load 14 | 207 | 246 | 341 |
| search for "CVE-2024", load 14 | 202 | 304 | 509 |
| one fix with its machines | 135 | 339 | 578 |
| findings, grouped by detection with their rows | 109 | 279 | 541 |
| machines, 200 on a page | 106 | 208 | 513 |
| findings, grouped by machine | 70 | 180 | 290 |
| closed findings | 58 | 99 | 262 |
| exceptions | 27 | 40 | 168 |

The other pages need less. **On a quiet machine the pages were not measured after they were finished.** So the limit is shown for the processor time of the lists and not for the overview. In this database every machine has 90 open findings of detections, which is many times more than the content of today can make. Ten users at once were not measured for whole pages, only for the queries (section 7.1).

The form of a new report counts what the report would hold, and that is as much work as the report. With half a million findings it takes seconds, so the form waits two seconds at most and then shows the sections without numbers.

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
- `VersionCheckOf` makes the version state of a machine from the scan report: `full`, `partial`, `none`, `unread` when the packages or the release could not be read, or empty before the first scan with bundles. A web address has `undecided` when no detection got a version from its server, `partial` when some did, and nothing when all of them did. `ScanMark.Versions` stores it. `Open()` is true when an empty list of findings would say too much, and then the machine is never shown as clean.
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
| `scan.Options.OnFacts` | The facts of a machine after they were matched, for its installed packages. The report has what runs and the things to fix |
| `scan.Unread` | Which of the facts that an access check could not read a scan would ask for too, and which detections have no full answer because of one. An access check asks for every fact that the content knows, a scan only for those that matter on the machine. Without the difference, the first check after a scan would report facts as lost that nobody ever read |

On a web address, a detection whose probe read a version outside the affected range comes back as a `Finding` with verdict `not_affected` and basis `remote_banner`. It resolves the finding with the reason "banner changed". A server that shows no version comes back without a `Finding`: the finding is then marked "not checked in the last scan" and stays open.

The engine calls `scan.Run` **once per machine** with one target. Every machine has its own key, host key and time of start, and `Options.Open` is one value per call. `OnResult` can have been called before `Run` returns an error or the target ends with one after a panic: use the results only when `Run` returned no error and the `TargetReport` has no `Error`. The engine then joins the `TargetReport`s in scan order into one `model.Report`, calls `Normalize` and `Tally`, and stores that with `SaveScanReport`. The content set is the same for all machines of a scan. An access check uses `scan.Facts` with the same `Open` options.

`FetchHostKey` needs no hook: it makes a handshake with `golang.org/x/crypto/ssh` over `Dialer.DialContext`, and its host key callback keeps the key and returns an error, so that the connection ends before authentication.

**Row bundles** (`docs/COVERAGE.md` section 1): a machine is compared with tens of thousands of CVEs, and `OnResult` is not called for each. It gets a result for

1. every CVE that a row hits, with the finding, its package and the row, and `Finding.Origin` with the approval of the batch and a digest of what the row says. The digest is that of the statement and not that of the file: a new bundle of the next day changes nothing on findings whose rows are the same.
2. every CVE that `Earlier` names and that no row hits now. `rows.Data.Answer` says why. A finding of version data (`Earlier.Feed`) closes only when its package was compared with a row of the release that it is from and has the fix or lies below the flaw, or when it is gone (`resolved`). When the content takes the CVE or the row back by name, or no feed names the CVE any more, it is `Gone` (`retired`). Everything else is a `Reason`, and the finding stays open as "not checked": a package that could not be compared, a file that is missing or damaged, a feed that lost a row while other data still has the CVE.
3. A CVE that a detection answers for under an alias gets no result of its own unless a row names another package. An earlier finding of it is `Gone`, and the reason names the detection.

A CVE without a finding and without a hit gets nothing, and the entry of the bundle in the `DetectionSet` stands for all of them. When a CVE gets a detection of its own, the detection speaks for it from then on, and the finding stays the same one (decision 12). It moves back when the detection leaves the content.

For a finding of a detection that has left the content, a feed file that is complete and has no row for the CVE is an answer: the finding is retired. One that is not complete (`Incomplete`), or missing, is none.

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

15. **Machines are unique by address, not by name.** The web and the SSH machine of one host naturally have one name. The address can be edited, and the history stays: the host key that was confirmed says that it is the same machine. A key that only waits was shown at the address before, and goes. The address of a deleted machine is free.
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
38. **Routes beyond the page lists of CONSOLE.md section 9 and CONSOLE_UI.md:** `/host-keys/compare`, `/findings/selection` and `/machines/selection` (the page between a selection and its effect), `/filters`, `/exceptions/new`, `/scans/new`, the parts of a machine (`/machines/{id}/access`, `/scans`, `/host-key`, with the settings under `/edit`), and pages for one user, schedule, discovery, destination, template and plan. Forms use POST only, for example `POST /machines/{id}/delete`, because pages work without JavaScript.
39. **A viewer can save filters.** It is the one change that needs no other role. Sharing one needs operator, which the service checks and not the router. A saved filter belongs to findings (closed ones too, by its state) or to fixes.

Configuration and operation:

40. **`network.allowed_networks` is required.** An empty list that means "everywhere" is a trap, and one that means "nowhere" makes a console that cannot work. `init` writes the private ranges. `network.notification_networks` and `network.discovery_networks` are optional, and without them the function is off. `denied_networks` wins over all three.
41. **Plain HTTP follows from `public_url`**, not from a switch of its own: `http://localhost` with a listener on a loopback address, or `behind_proxy` without a certificate. Behind a proxy, `public_url` must be https, and only `trusted_proxies` may connect.
42. **Keys that the contract did not name:** `server.listen`, `server.aliases`, `server.tls.*`, `scan.machines_at_once`, `scan.machine_timeout`, `mounts`, `retention.report_days` and `retention.audit_days` (default 400). The keys under `content` are those of `provaset run`.
43. **The self-signed certificate** is made again when it has less than 30 days left or does not cover a configured name. The fingerprint is printed at every start.
44. **`console health` compares the certificate byte by byte** with the file and trusts no name and no authority. When a renewed certificate waits for a restart it says so and reports the console as unhealthy. Exit code 1, because Docker reserves 2.
45. **A backup changes no data**, not even the schema, so it can be made with the new program before an upgrade. It therefore leaves no entry in the audit log. The copy itself has one setting more, `console.backup_made`. The first start with it writes `console.restore` into the audit log, with the time of the backup, and takes the setting away.
46. **The master key file must lie outside `data_dir` after links are followed**, and so must the trust directory by its path: the console can write into its data directory and must not be able to add a key that it trusts.

### 10.1 Identity, keys and machines

- **A password hash costs 46 MiB and 2 passes**, more than the minimum of the contract. An unknown name costs the same as a known one, asks the same questions of the store, and gets the same answer. `TestLoginTiming` measures it.
- **What makes a password too common:** a word of `auth/common.txt` with at most eight signs around it, the name of the user or the product in the same way, fewer than five different characters, a short piece repeated, a row of keys. The list was written for this product. There are no rules about digits and signs.
- **A one-time password** (decision U14) works for 48 hours and opens nothing but the page for a new password. It ends when the new password is set and not at the first login: a browser that was closed too early would otherwise cost another reset. `ChangePassword` takes an empty current password in the ten minutes after such a login.
- **The delays of failed logins:** account and address together 1, 2, 4 seconds and so on up to a minute; one address on any account 2, 4, 8 seconds and so on after 20 failures; one account from any address the same after 10. An hour without a failure is forgotten. The last two do not hold for an address from which the user has signed in during the last three months, which the audit log knows. One-time codes slow down to one try in five minutes. An attempt counts from the moment it begins, so attempts at the same time do not get around it. An IPv6 address counts as its /64. The counters are in memory and start again after a restart. A login with the mark of a browser (`auth/browser.go`, `SignIn.Browser`, cookie `__Host-browser`) and a proof of identity in a session have one counter of their own with the first of these delays.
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
- **The queue inside of a scan** follows `ScanTarget.Turn`, which `QueueScan` gives (`setTurns`): the day of `Machine.LastScanAt` in UTC, or of a later try that was cut off (`Reader.CutOff`), never tried first, then SHA-256 of the ids of scan and machine. `Position` is the place on the page and in the report. The last try counts and not the last good scan, or machines that never answer would come first for ever.
- **`core.Gate`** is part of `CheckedDialer` and the one place that a stop closes. Work that contacts machines runs inside of `Gate.Hold`: its context ends with the stop, stays ended when the stop is lifted, and `core.StoppedBy` has the error of the stop. Whoever stores a result asks that first. So a machine never looks as if it did not answer because somebody pressed Stop. A nil `Gate` is never closed, for tests. The dialer for notices has a gate of its own that nobody closes.
- **`Scans.StopAll`** closes the gate, stores the setting `scan.stop` with every scan cancelled and the entry in the audit log in one transaction, tells the engine, ends the searches (`StopOptions.EndSearch`) and closes what is still open. It goes on when the person closes the page. When the transaction fails, the gate stays closed and `Stop.Unstored` is set. A second `StopAll` then tries to store the same stop again.
- **`QueueScan` reads the stop in its own transaction,** so nothing gets into the queue, whoever asks. For a plan that is the reason why its run was left out. `wire()` reads it before any worker runs.
- **`Scans.GoOn`** starts nothing. What waits in the queue all the same, because the stop could not be stored, is cancelled with it.
- **A scan that cannot start** (no content, or content older than `content.max_content_age`) is `failed` with the reason. Its machines are `cancelled` and nothing about them changes, because none was contacted. An access check runs without content and then reads only the system and its packages.
- **A result that cannot be stored** is tried again with growing pauses, eight times. After that only the failure is stored, so that one broken result does not keep the machine out of every later scan.
- **A machine that does not come back** within `scan.machine_timeout` and 15 seconds is left behind and has failed. After a cancel the engine waits two seconds. The place is then free again, so a scanner that hangs can for a short time run next to the allowed number.
- **The cause of a failure** (`ErrorKind`) comes from what the hooks saw: whether a connection was made, what the host key check said, whether the login went through. Only "this system cannot be read" and "logged in and learned nothing" are told apart by the text of the scanner.
- **The private key is opened for one signature.** The scanner gets a `crypto.Signer` that calls `Credentials.Use` when the server asks for the signature, which is after the host key was approved. A machine that shows a wrong host key never causes a key to be decrypted.
- **Host key types:** those of the approved keys are asked for first and the others after them. When only the approved type was asked for, a server that no longer has it would end the connection without showing a key, and nobody would see that it has changed.
- **When the console itself ended a connection,** the text on the machine is its own sentence, for example the rule that refused an address. The report of the scan keeps the text of the scanner.
- **Targets are checked once more** right before they are opened: `ssh://`, `ssh+windows://`, `http(s)://`, and `rootfs:` for a path that the configuration has now. A row that reached the database in another way opens nothing.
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
- **People are told of the end of an exception once,** 14 days before (`core.EndsSoonDays`), and again when the end was moved. One that was made for less than that is not told of.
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
- **An approval needs a yes to all fourteen questions.** They are the lines of `docs/AUTHORING.md` section 8 without the last one. A test compares them.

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
- **The first page** is put together in one place, `page.Page.Front`, and HTML, PDF, Word and slides draw it: the head in the colour of the brand with the answer as its title, four facts about the data, and one paragraph with the rest of "About this report". A report of own parts keeps its title there. When attackers use one of the open flaws, the management report begins with that (`FindingNumbers.UsedFlaws`, `UsedOn`, `UsedProven`, `UsedMaybe`), otherwise with the number of exposed findings.
- **"What we ask you to decide"** (`Document.Asks`) follows from three rules: exposed machines without an owner; the owner with the most machines that are exposed through a flaw attackers use, then with the most late findings; the owner with the most machines that were not checked. A rule without a case asks for nothing. In a report of own parts a person can write another text for it, and the report says so.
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

### 10.4 Discovery: what the pages get

Built: `internal/console/discover` (service, queue, store), `internal/outside/sweep` (what is sent), `internal/outside/greet` (the questions), `internal/outside/recognise` (the rules). The pages of today still work and show ports and names only. This section is for whoever draws the new ones. The sample data has a search called "Office floor" with one device of every case below.

**Networks.** `Discoveries.NamedNetworks`, `GET /api/v1/discovery-networks`.

| Field | For the page |
| --- | --- |
| `name`, `network` | The name goes first. A network without a name has its address as name |
| `profile` | `lists-only`: "Nothing is ever sent there", and no button. `careful`: "One contact at a time for each device, a second apart". `normal`: "Servers get a longer look" |
| `open`, `hours`, `opens_at` | Not open: the search can be started and waits until `opens_at`. Say so on the button |
| `too_large`, `addresses` | Ask for a part, at most a /20 |
| `own_segment` | "The console stands in this network": it sees network cards, and silent devices too. In a Docker bridge network this is false for every real network |
| `seconds` | About how long it takes, for all of it or a /20 |

`Discoveries.Networks` still gives the addresses of those that may be searched, for the page of today.

**Start.** `NewDiscovery{Network, Name, Ports}`. A name alone means all of that network. **No ports is the better choice and should be the usual one**: the profile then looks for the kind of a device first. With chosen ports (at most 10) a search tries these on every address, asks at most one question per device, and tells less. `core.DiscoveryPorts` has the ports to offer. 2222 is one of them, called "EtherNet/IP or SSH" and not ticked.

**A run**, `core.Discovery` with `core.DiscoveryDetails`:

| Field | Meaning |
| --- | --- |
| `state` | As before. `failed` with `stop` = `devices_silent`, `hours` or `fault` has a sentence for people in `error`. The first of them deserves an alarm colour: a device may have failed because of us |
| `stop` | `person`, `devices_silent`, `hours`, `fault`, `console`. Empty when the run got to its end |
| `starts_at` | Set while the run waits for the hours of its network |
| `step` | `finding` (who is there), then `looking` (what it is). `done` grows mostly at the end of the first step, so show the step beside the bar |
| `total`, `left_out` | `left_out` addresses were not tried, because the configuration forbids them or gives them to another network, or because they are the first and the last one of a part that is smaller than a /24. Say it when it is not 0 |
| `found`, `new`, `recognised` | "10 devices, 5 of them recognised, 3 new" |
| `contacts` | Lines of the record. Link: `/api/v1/discoveries/{id}/record` |
| `silent`, `untried` | Not 0: name them. Nothing is known about an untried address |
| `ping` | False: "This machine may not send pings. Devices that are silent on the usual ports can be missing" |
| `rules` | 0: "The content has no rules for recognising devices" |

**A device**, `core.DiscoveredHost` with `core.DeviceDetails`:

| Field | Meaning |
| --- | --- |
| `known` | False: the words are **"found, not known"**, and `answers` is shown, so that a person can decide |
| `kind`, `maker`, `product`, `version` | Each is `{text, grade, source, rule}`. An empty `text` is "not known" and never "none". `grade` is `said`, `derived` or `port`. Show `source` as the proof: "Debian 12, from the SSH greeting on port 22" |
| `kind.text` | One of `server`, `computer`, `virtualisation`, `management`, `printer`, `camera`, `phone`, `network`, `firewall`, `storage`, `power`, `industrial`. With grade `port` it is a rule about usual ports: write "probably" |
| `disagree` | Two answers speak of different systems. Show the sentence |
| `programs` | What answers on which port. A version here is what the program says. **It is no finding**, and no colour may say "fine" or "affected" |
| `answers` | Hostile text in named fields, cleaned to one line. Templates escape it like everything else |
| `signs` | `ping`, `port`, `refused`, `neighbour`. When `refused` is the only one: "Something refuses connections there. It can be a firewall and not a device" |
| `card`, `card_note` | The card address. `random`: made up, as phones and virtual machines do. `shared`: belongs to a pair of routers |
| `ending` | `industrial`: "A port of a controller is open, so the contact ended there". `errors`: three in a row. `silent`: "answered before and does not any more", with an alarm colour. `stopped`: the run was, so little is known |
| `machine` | As before |

**The record** has one line of JSON per contact: `{"n": 7, "at": "...", "to": "10.0.0.5", "port": 22, "what": "connect", "bytes": 0, "result": "open"}`. `what` is `ping`, `connect`, or a question on the connection before it: `web`, `web-tls`, `tls`, `printer`. `bytes` is what was sent inside. `result` is `answer`, `open`, `refused`, `no answer`, `broken off` or `not sent`. Lines are nearly in order, `n` says the exact one. The kernel can repeat a packet that got no answer, which the record does not count, and the question for the name of an address goes to the name server and not to the device. A record is deleted after `retention.audit_days`.

What else holds:

- **`core.DiscoveryRate`** is 20 contacts in a second, the limit of `careful`. `core.DiscoveryTime` is a rough estimate for the page of today, and `seconds` of a network or a run knows its profile.
- **"Found" is an address at which something answered**: a ping, a connection, a refusal or a network card. Until now it was one that accepted a connection.
- **A machine is known** by the address in its target, by the address that its name has now, or by the name that the address has.
- **A run that the end of the process cuts off** is marked as interrupted and does not go on by itself. The same holds for one that waits for its hours.
- **The rules** come with the content as `fingerprints.json` and its signature, bound to the index like the catalogue. `engine.Content.DeviceRules` has those in use.
- **The migration is `0010_devices.sql`.** It was `0002` before version 1 came in. The numbers from 0010 on belong to the work on devices and platforms.

## 11. Open points

- Reports are in English only, in every format, and so are the messages.
- The files for Word and PowerPoint were not opened in Microsoft Office, Google Docs or Keynote (section 10.3).
- A custom report has one period and one set of filters for all its parts. "The findings of the web team beside those of the database team" needs two reports, or a list in groups by owner.
- Host keys cannot be approved or compared through the API: "nothing is trusted on first use without a person" (CONSOLE.md section 5). A machine that a program adds waits for somebody in the console. The API has no users, tokens, destinations and audit log either.
- `restorecon` in the commands for Red Hat systems was run in a container without SELinux. On a system with SELinux it was not tried.
- A reverse proxy that is not named in `trusted_proxies`, or an office behind one address, gives many people one address. They then share the delay of an address after 20 failed logins. It holds up nobody who has signed in there before.
- The session cookie has the prefix `__Host-` and is `Secure`. Chromium accepts it over `http://localhost`, and the browser tests rest on that. Firefox and Safari were not tested. HTTPS is the default.
- `core.FixOf` groups by the release that a row names. When one row says RHEL "9" and another one "9.4", the same update stands in the list twice.
- A closed finding keeps the versions and the verdict and not the facts that the last scan read. The comparison "before and after" therefore has no line for a setting or a service, which the design shows.
- A detection without the short texts of decision U16 has the first sentence of its description in the chain ("Condition", "Mitigation") and in the list of settings.
- A report carries its styles in the page, and the Content Security Policy allows none. The console therefore gives the HTML of a report as a file and does not open it in the browser.
- Files of a planned report go to the addresses of a destination. The design also sends them to the owner of the machines and to free addresses, and an owner has no address in the data.
- Of the design these facts are not kept, so no page shows them: since when one-time codes are on, when a recovery code was used last, since when a key for content is trusted, since when a plan is off, how often fetching the content failed, and how long each step of a report took.
- When the reports of an earlier run are deleted, the line of that run on the page of the plan goes with them.
- An action has no undo. The design offers one in its messages "where that is possible". The message links to what was changed instead.
- A certificate from files is read once, at start. A renewed one needs a restart.
- A version finding that two packages cause, each with an ordinary update, is listed under one update at a time (decision 22).
- On Red Hat systems a package can have a row for the minor release and one for the major release. The updates are then two groups.
- When a bundle changes, the page of the content says how many files changed, and not how many CVEs. When a feed first named a flaw and when it last changed it is not known.
- A false alarm for a CVE of version data covers the machines on which the row says the same. Another distribution has another row and needs its own.
- The first scan of a machine with more than 15,000 version findings holds up other writes for some seconds (section 7.2).
- The scanner result of a closed finding of a detection is kept in full, about 1 KB each.
- The design names the networks of a discovery ("Web", "Build") and explains more than one way out below a line of an import that has a problem. The configuration has no names for networks, and the page shows the words of the service.
- The page of a scan that was cancelled or interrupted says that a later scan looked at all machines. It does not say which of them that scan could not read, as the design does.
- A scan of one machine shows the versions before and now from its stored report. After `scan_report_days` the table has only what changed.
- "Every few hours" counts from midnight in the time zone (`core.Cadence`). The design lets the first run of a day begin at the time that was typed, so the hint says what is done.
- A report is about what is open now. The design offers "Make a report from this scan", the page says "Make a report".
- No service says on which machines a package is installed. The search answers with the machines that have open findings of it.
- "Look at the findings" of a group without version data leads to all findings of the package without an update, because a finding without a row cannot be filtered by its system.
- An export of all 62,000 detections reads `Content.Detections` in pages of 200. A service that filters and sorts everything for each page needs minutes for it. Keep the last list, as the stand-in does.
- When only the port of a new machine is wrong, the service is not asked, so a wrong name or tag is said on the next try.
- A bulk change of all 45,000 open findings of a large installation takes about 13 s of processor time. It is done in parts, and the person waits for all of them.
- Of `docs/CONSOLE_UI.md` these decisions are in the data model, the interfaces or the routes: U1 to U8, U10, U12, U13, U15, U11 for reports, U14, and U18: `Fixes.Get` and `Findings.Get` have the installed binary packages, at most 60. The command itself is text of the page. U16 is in the detection format (`docs/AUTHORING.md` sections 2.4 and 2.5), and U17 follows from `binaries` of a row.
- Selections of reports can be kept, released and deleted. One ZIP of several reports, as the design shows it, is not made.
- The design has things that no data stands behind yet: the export of the list of detections, the page "by platform" with the source and time of the vendor data, when and by whom a schedule was switched off, and the version of a package at the time a finding was closed (only the history has it).
- A scan of machines behind one address, or of many machines at once, does not limit how many logins one network sees. `scan.machines_at_once` is the only limit.
- The CISA dates of a known exploited flaw (added, due) are in the scanner result of a version finding and in the list of detections. No policy for due dates uses them.

## 12. Work, activity, groups, start pages and appearance

For the ones who build the pages of `docs/CONSOLE_NEXT.md`. The comments in `internal/console/core` have every rule, `docs/openapi.yaml` every answer. Everything here runs on the sample estates (`/demo/open?size=41&as=j.hale`), with tasks in every column, comments, questions, links and the colour of an organisation.

### 12.1 Building one of these pages

The JSON API is done: `workRoutes` in `web/routes_work.go`. The pages and forms stand in the files of their areas (`routes_tasks.go`, `routes_activity.go`, `routes_settings.go`, `routes_look.go`, `routes_wall.go`, `routes_own_reports.go`, `routes_reports.go`, `routes_findings.go`), each with its role.

Write the handler in the place of `Coming`. `TestEveryRouteIsBuilt` fails for a line with both and for one with neither. `TestEveryRoute` in `internal/console` then asks for a call of the route with real services. A path that the design needs and the table lacks is a new line with its role. The file of the area in `testdata/routes` shows the change to the reviewer.

A form of a page and the body of the API are read by different code and end in the same method of a service. Field names of errors are those of the API, also in forms: `assignee`, `due_at`, `state`, `reason`, `members`, `owners`.

### 12.2 Roles

`contributor` and `auditor` are new (`core.RoleContributor`, `core.RoleAuditor`). An operator includes contributor. `Principal.Require` and `Roles.Has` know it, so a page asks for a role as before.

| Who | May |
| --- | --- |
| Viewer | Read all of this. Pins, own appearance, watching, "For me". Ask a team for a date and the operators for an owner |
| Contributor | In tasks of the own teams: take, give away inside of the team, move, date (not later than the date of the policy), ticket, "check again" for the machines of the own teams. Comments on everything. Answers for the own team |
| Operator | All tasks, making them, adding machines, naming an owner, links to own reports |
| Auditor | Reads everything and the audit log, with the sign-ins in the time line. Changes nothing but the own look, pins and watches |
| Admin | Teams, the appearance of the organisation, wall screens, removing a comment, the settings of links |

The route table can only say `contributor`. The service looks at the teams, and answers `forbidden` with a sentence that names the reason. `TaskDetail.MayChange`, `Comment.MayEdit` and `Comment.MayRemove` say it before: hide the buttons with them.

### 12.3 Tasks

A task is one update (or one setting for one flaw) on chosen machines. `Task` has its numbers computed: `Machines` = `Left` + `Proven` + `Accepted` + `Gone`.

- **Nobody can set Done.** `TaskChange.State` takes `todo`, `in_progress`, `waiting` and `cancelled` (with a reason). A task is done when a scan has read a fixed version on every machine that is left. The table has a CHECK: "done" needs the id of the scan. `EndScanID` is that scan, for "scan of 24 December, 05:12".
- **"Waiting for a scan"** sets the findings to "reported as fixed". When the next scan still finds the flaw, the task goes back to "To do" with `NotFixedAt`, and the assignee hears of it. Its findings go back to no state of work, and their history says "not fixed".
- **Accepted and gone** are computed. A task of which every open machine is under an exception shows `accepted`. When the exception ends, it is open again.
- **A machine whose last scan failed counts as left**, and in `Unreached`. A failed scan never moves a task.
- **Machines do not join by themselves.** `TaskDetail.More` lists those that need the same update and are in no open task, for "Add 3 machines".
- `Tasks.Board` has the four columns (`core.TaskColumns`) with their first 50 tasks and `Total`. `TaskBoard.Counts` are the numbers above it: open, late, mine, of my team, of nobody. They ignore the filter.
- `Tasks.Plan` is the sentence before the button: how many tasks, which are left out, and why. `Split: "owner"` makes one for each owner.
- `Tasks.OfFindings` gives the task of each finding of a list, with one query.
- `Tasks.Calendar` writes an iCalendar file: a day for each date, or one window with a start and minutes for "the maintenance of Sunday".
- Work of a task on its findings has the reason `task` in their history. The time line has the task and leaves these out.

### 12.4 Comments, watching, questions, "For me"

- `Comments` are plain text with line breaks. Write `@handle` for a team and `@name` for a person. `CommentResult.Told` says who was told, `Unknown` which names nobody has: show both after sending. Mark mentions in the text by looking for these names, and never build HTML from the text.
- The note of a finding stands before its comments (`Comment.Note`, on the first page). It has no id: who changes it does so at the finding.
- An author can correct a comment for 10 minutes. An admin can remove one: the text is gone for good, the row stays with who removed it.
- `Inbox.Count` is the number in the header (`/api/v1/for-me/count`, live, so it does not keep a session alive). `Inbox.ForMe` has the tasks, the questions to answer and the news. It is one page for all, without a filter.
- Watchable are a finding, a task, a machine, a CVE and a saved view. An assignee and the writer of a comment watch by themselves. `Inbox.Watching` says how the button stands.
- `Requests.Ask` changes no finding. The same question about the same thing can be asked again after 24 hours or after its answer. Who is asked: the team, or the operators when the owner is no team.
- Messages go out through the destination of a team (`Team.Destination`) with the kinds `task.assigned`, `task.not_fixed`, `task.done`, `comment.mention` and `request.asked`. "For me" gets them in any case.

### 12.5 Groups of findings

`Groups.Findings` answers one level or two. `web.GroupQueryOf` reads the address for the page and for the API: `group`, `then`, `open` (once for each open group, `open=-` for the one without a key, `open=` for none) and `first`.

- **All groups have the same numbers** (`GroupNumbers`): findings, exposed, by version, used by attackers, late, machines, not checked, and every shown verdict for a bar. `All` is the sum of the whole filter. With `group=tag` and `group=unit` a finding can be in two groups, so the rows do not add up to `All`. Say it on the page.
- **A group whose machines were not checked is there although it is empty.** For owner, unit, tag, machine and system the machines come from the inventory and not from the findings.
- `Group.Query` is the filter of the page with this group, ready for a link and for a selection: "Make a task" on a group sends it as `filter`.
- The order is urgency: used by attackers and exposed, exposed, by version, then the number.
- `Open` nil opens all groups when there are at most 10. About 60 groups of the second level come on one page: 25 in a group that is open alone, 6 in each of ten. `MoreSubs` says how many are missing, and "Show all" is the address with that one group in `open`.

`Groups.Board` has the worst state of each enabled machine: `core.BoardStates` in the order of their weight. A machine that was not checked is `not_checked`, whatever was found on it before: that is no answer for today. `not_exposed` means that a setting keeps a flaw off. `Uncovered` marks a machine whose version data has gaps. Above 1,500 machines `Machines` is empty and the page draws bars from the numbers.
- "Attacks" has the four answers of section 12.13. It never says "no attacks".

### 12.6 Start pages

`Start.Page` returns the blocks of a view in their order. `core.StartBlocks(view)` has the list, `core.Catalogue()` all 20 blocks. Each block has its own type and one field of `Block` that is set. `Block.More` is the link "See all".

- **The same block has the same numbers in every view.** What several blocks need is computed once for a page.
- `AnswerBlock.Case` chooses the first sentence. Only `clean` may be green, and it needs a good scan of every machine in the last days, version data for all of them and content that is not old. `gaps` is "nothing open where we looked".
- `AnswerBlock` counts what leaves a machine checked in part: `uncovered` (version data that does not cover it, a release without support, containers that nobody looked into), `old_code` (a program runs since before its update), `read_less` and `content_files` (files of the content that are not in use as they were signed). Say each that is not 0. None of them is "clean".
- `StartPage.State.Clock` is `core.ClockDoubt`: the clock of the server does not fit what is stored. The template `clock-doubt` says it above every page, the wall screen in its head and a report on its first page. A stored time that is still to come proves nothing: ask `core.InFuture` before a page says how old something is.
- `core.Word(view, term)` has the words of a view: "Reported as used in attacks" for managers, "Known exploited" for engineers.
- `Figure.Known` is false when there is nothing to compare with. Leave the comparison out then, and do not write "no change".
- `FiguresBlock.UsedThen` and `LateThen` compare machines with a flaw that attackers use, and exposed findings that are late. The first one comes from the history. The second one cannot: a date can move, and nobody can find out later what it was. `core.StartWriter.MeasureLate` writes the number down every hour, the last one of a day counts, and `BeforeDay` is the first measured day of the last 30. It is unknown before that.
- `StartQuery.Period` is a quarter such as `2026-Q3` for the view `audit`. Then the coverage, the dates that were kept, the closed findings and the changes are those of the quarter. `CoverageMonth.Exposed` is nil for a month before the first scan. `Since` in it says that the first scan was in this month, and `Start` is then the number of that evening.
- `TasksBlock.NoTask` and `TeamTasks.NoTask` count exposed findings in no open task, a team as its own page counts. `NoTaskNoTeam` belong to no team.
- `TrendBlock.Apart` is true with a filter by owner: the trend counts by the owner of the machine, the numbers beside it by the owner of the finding. Say it below the chart.
- Filters: a tag, an owner or a team, one of them, for the whole page. `StartPage.Teams` are the own teams, for the choice above "My work".
- The block `ask` has no data: it is the box of "Are we affected by ...?", which another team builds.
- `StartPage.State` is the header of every page, so no second call is needed.

### 12.6a What scans measured beside their findings

`core/measured.go` and `core/running.go`, migration `0006_measured.sql`. **Nothing of it is a guess, and an old row says "not measured".** `0006_measured.sql` changed on its branch after its first commit: a database that the branch has made in between has to be made again.

| What | From | What to know |
| --- | --- | --- |
| `Machines.Services` | The listening ports and the programs that the detections asked for, at the last good scan | `MachineServices.Measured` is false for a scan of an older version. `PortsState` says whether the ports were read. A program has the package that brought it, or `Why` with one of `core.ProgramWhys`. The findings beside it are those of the package now |
| `FixGroup.Restart`, `TaskDetail.Restart` | `core.RestartOf` | `machine` for a kernel, `service` with the programs that were seen, `not_known` for everything else. Never "nothing" |
| `FixGroup.Attacks`, `Task.Attacks` | The most urgent of the four answers of what is open | `Attack.Weight` orders them |
| `Scans.Machines`, `CountMachines` | `core.TargetFilter` with `ParseTargetFilter` and `EncodeTargetFilter` | `ScanTarget.Used` and `Was` are nil when nobody measured them. Owner and tag are those of today |
| `Scans.OfDetection` | The last good scan of each machine beside the one before | `Took` is in microseconds. A machine that was not checked is not in it |
| `Scans.FailedDetections`, `Machines.WithoutData` | The numbers of the page about quality | `PackageGaps.NotAsked` are machines that the list is not about |
| `ConsoleAbout.Data` | `core.MeasureData`, every six hours by the keeper | It reads the whole database, so no page does |

The scanner gives the times and the extra facts through `scan.Options.OnTimes` and `Options.Also`. Both are empty for `provaset scan`, and no report has them.

`GET /findings/{id}/evidence` and the same in the API write one text (`web/finding_evidence.go`). It asks the services as the page does, so it cannot hold more than the role may read, and its last part names what was left out.

### 12.7 Activity

`Activity.List` tells what happened as sentences with a link: a scan that opens 1,200 findings is one entry, and the first 5 flaws that attackers use are one each. 14 days without a filter, 92 at most.

- `Title` and `Detail` are plain text with names of machines and people in them. Escape them like everything else.
- `Problem` marks what somebody should look at. "Mine" is what the person did, what is about something watched, or on a machine of the own teams.
- `ActivityPage.Later` counts what has a time that is still to come, from a clock that ran ahead. It is in no period that ends now, so the page has to say it.
- Sign-ins are for admins and auditors, searches for machines for operators. `ActivityPage.Kinds` has the number of each kind for the buttons above the list, so a kind that the person may not see is not in it.
- The kind of a scan (`ssh`, `web`, `offline`, `access`) is that of its first machine.
- `NewsBlock.Since` is the end of the last visit: a visit ends after 30 minutes without a page. Live requests do not count.

### 12.8 Appearance

`Appearances.State` never refuses, so the page for signing in can call it with an empty principal. `Server.look` makes the `Look` of a page from it, and `base.html` writes `data-palette`, `data-theme` and `data-density` into `<html>`, so nothing flashes. `data-theme` is not there for the mode `system`.

- Before the sign-in the cookie `__Host-look` has the choice of this browser (`palette.mode.density`). The script writes it, the server reads it, and a value that is none of the known ones counts as no choice.
- The style sheet of an organisation is linked on every page when there is one: the menu for the look shows its colour as one of the choices.
- The stylesheet has 18 custom properties for `[data-palette="org"]`, each as `light-dark(...)`. They are solved in Go (`color.go`) from the one colour: every pair of text and ground reaches 4.5, borders of fields 3. The test compares 9 colours with the values of the design.
- The name of the file holds a hash of its text. It is cached for a year, needs no session, and an address that is not the present one is a 404. The Content Security Policy stays as it is: the file comes from the console itself.
- **A colour near to that of "Exposed" or "By version"** gives links and buttons the accent of Harbour, and marks on the board a grey. `ColourCheck.Near` says which, `Darkened` that the frame is darker than the colour that was given.
- An organisation can fix the palette. High contrast can always be chosen (`AppearanceState.Palettes`).
- A form in a page without JavaScript is a POST to `/account/appearance` with `palette`, `mode`, `density` and `start`. "" goes back to what the organisation has. It is built, and the menu in the head of each page sends it. The page with that address is to come.

### 12.9 Wall screens and own reports

- `Walls.Create` needs an admin with a fresh proof and returns the key once. The screen opens `/wall/open?key=...`, gets the cookie `__Host-wall` and goes to `/wall`. The page `/wall` calls `Server.WallScreenOf(r)`, and its script asks for the same page again each minute. It answers 401 when the key is over. No other address gives out what the screen shows. The key opens nothing else and is no role. It is in no log and in the database only as a hash.
- Without `Settings.Names` a screen has groups and numbers, and no name of a machine, a person or a package. Anybody can walk past it.
- `OwnReports.For` gives the links of a flaw, its products and the tags of a machine. `Open` are for the flaw or the product and stand on the page. `Folded` are for a tag: put them behind "More" with their number. `Linked.Why` is the reason, and `Old` says that the day for a review has passed.
- `Handling` is the label of the Traffic Light Protocol. TLP:RED is refused, because a scanner cannot keep a text to named readers. A report asks `LinkedReports.UpTo(highest)` and prints how many it has left out, never their names.
- Put `rel="noreferrer"` on a link. The console never opens an address itself.
- What is known about attacks is section 12.13.

### 12.10 Decisions where the contract is silent

- **"Ask for a date" needs the role viewer**: managers have it, and the button is made for them. Asking is limited, recorded, and changes no finding.
- **A contributor can start one kind of scan**: "check again" in a task of the own team, for the machines of the own teams. `audiences.md` 4.4 wants it, N9 says that the role starts no scan. The check writes `task.check` into the audit log.
- **A contributor cannot set a date later than that of the policy.** An operator can.
- **An owner of machines means a team by its text.** The name of the team counts, and more texts can be added (`Team.Owners`). Tags are the second way. An owner counts before a tag, so a machine has one team.
- **An exception that ran out** counts in the numbers of a task after the console has recorded its end, at most 10 minutes later. Groups, board and start pages count it at once.
- **A person who is deleted** leaves tasks and comments with the name. A team that is deleted leaves its tasks to nobody.
- **Limits**: 2,000 open tasks, 50 new ones at once, 8 pins, 1,000 links in one call, 200 members of a team in the form.
- **Migration 2** (`0002_work.sql`) has the tables of all of this, and makes `saved_filters` again with the new pages. `0001_initial.sql` is that of version 1, byte for byte, because a database of version 1 has to open here (`TestUpgradeFromVersionOne`). `docs/CONSOLE_NEXT.md`, "Where branches met", has the numbers that are taken.

### 12.11 Times with 500 machines and 50,000 open findings

```
PROVASET_FILL=/path/to/pages.db go test ./internal/console/store -run TestFillForPages -timeout 30m
PROVASET_PAGE_TIMING_ONLY=work PROVASET_PAGE_TIMING=/path/to/pages.db go test ./internal/console -run TestTimesOfThePages -v -timeout 30m
```

The first command makes a file of 210 MB with 50,000 open and 30,000 closed findings, 120 scans and 20,000 entries in the audit log. The second one adds 7 teams, 168 tasks and 200 comments and measures the answers of the API, 20 times each. Results of 26 December 2026, one user, **with a load of about 35 from other programs on the 4 cores**, so the time on the clock says little: it was one and a half to two and a half times as long. Processor time in milliseconds, before and after the work of that day. "Before" was measured with a load of 8, so "after" is rather too high:

| Answer | Before | After | Answer | Before | After |
| --- | --- | --- | --- | --- | --- |
| Start: audit | **325** | 163 | Groups by scan | **345** | 198 |
| Start: management | 274 | 255 | Groups by scan, then machine | 294 | 200 |
| Start: programme | 269 | 261 | Groups by owner, then fix | 296 | 249 |
| Start: security | 239 | 230 | Groups by attacks, then detection | 287 | 297 |
| Start: my work | 220 | 164 | Groups by detection | 238 | 189 |
| Start: security, one tag | 262 | 255 | Groups by due date, then owner | 218 | 234 |
| Activity of 14 days | 83 | 36 | Groups by owner, unit, tag | 127, 116, 169 | 92, 104, 140 |
| Activity of 92 days with a tag | 252 | 68 | Groups by product, system, machine | 104, 72, 61 | 83, 57, 46 |
| "For me", board of tasks | 34, 25 | 32, 25 | Findings of a task | 71 | 71 |

**The limit of 300 ms (N16) holds for all of them, in processor time.** The page of one CVE takes 16, the page about attack data 16. Groups by attacks, then detection, have no room left: they have four answers now and look up more than before, when there were two. On the clock, with that load, five of them took longer than 450. Run the test on a machine that does nothing else before the release.

What was done for it, and has to stay:

- The numbers come from the tables `open_by_...` when these can answer. `TestGroupsAnswerTheSame` compares them with a look at every finding for every pair of levels.
- SQLite groups by numbers and looks up the names once for each group (`level.shown`).
- The machines and names of groups are asked only for those on the page, the second level only for the groups that are open.
- `run` in `svc_start.go` asks once for what several blocks need. A new block uses `totals`, `trend` and `boardMachines`.
- `+f.fix IN (...)` in `fixConds`: without the plus, a list of updates for a tag took five times as long. The page of the updates profits too.
- The list of exceptions looked at every finding for each of its lines (1.5 seconds). It takes two looks into an index now.
- The time line names the kinds of events that it needs (`e.kind IN (...)`), although the condition behind it says the same: the index has the kind, and without this a finding was looked up for each of 80,000 events that nobody sees.
- `ActivityQuery.Kinds` leaves out what a block of a start page does not show.
- With less than 100,000 open findings one look over all of them makes the groups of owners and finds what is late. The tables of numbers and the index of the dates are for more.
- Thousands of groups are put in order by their places (`groupsOf`): to move them took 40 ms.
- The answer about attacks is looked up once for each flaw (`levels` in `store/groups.go`), and `finding_spans_scan` has the scan that opened a finding.
- **Groups are made by one number** (`store/groups_packed.go`): it holds both levels and what the groups need of a facet, and the texts are read afterwards, once each. To sort 50,000 findings by the text of an owner took twice as long.
- **The filters beside a list ask for numbers alone** (`GroupQuery.Numbers`): no machines, no names, nothing about what is late.
- **An answer about groups is kept until something is written**, half a minute at most (`store/groups_kept.go`, 25 MB in all). A filter that differs in anything has an answer of its own, and a transaction that writes always asks.

**The pages themselves**, with every query and the HTML (`PROVASET_PAGE_TIMING_ONLY=pages`), the same file, measured twice with a load of 14 to 24 and of 6 to 20 from other programs. "Before" is the state when the last pages were built. "First" is the page right after something was written, "again" every other time. Processor time in milliseconds:

| Page | Before | First | Again | Page | Before | First | Again |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Findings by owner (the usual one) | **608** | **412 to 502** | 214 to 225 | Start: management | 291 | **307 to 361** | 171 to 200 |
| Findings by attacks | **687** | **391 to 410** | 184 to 196 | Start: programme | 288 | **326 to 353** | 183 to 237 |
| Findings by due date | **602** | **364 to 396** | 189 to 208 | Start: security | 220 | 273 to **302** | 189 to 192 |
| Findings by scan | **755** | **460 to 512** | 128 to 172 | Start: my work, audit | 179, 175 | 255, 261 | 144, 159 |
| Findings by product | **468** | 216 | 59 | Fixes | 195 | 271 to **308** | 191 to 209 |
| Quality of the detections | **503** | 121 | 29 | One update, one CVE | 144 | 180, 173 | 142, 99 |

"First" has about 40 ms for things that every page counts anew after a write, such as the numbers in the navigation, and "before" was measured without a write in between. All other pages of the console are under 280 ms, most of them under 60. **So N16 holds for each page that is opened again, and not for the first look after a write at the findings in groups, at three of the start pages and, just, at the updates.** While a scan writes, every look is a first one. Measure on a machine that does nothing else before the release.

### 12.12 The report builder and the basket

`/reports/builder` (`pages_report_builder.go`) and `/reports/basket` are the two pages. `design/PAGES.md` names their drawings.

**Ways into the builder**

| Address | Begins with |
| --- | --- |
| `/reports/builder` | The starting point for management |
| `?starter=executive`, `engineer`, `it_team` | One of the three starting points, `core.ReportStarters` |
| `?template=<id>` | A saved definition. A custom one can then be saved again. One of the nine types becomes a custom report with the same sections (`ReportDefinition.AsCustom`), and saving it makes a new template |
| `?report=<id>` | The definition of a report that was made, also of one of the nine types: "make one like this and change it" |
| `?plan=<id>` | A planned report of its own parts. Saving changes the plan |
| `&basket=1` | Together with each of them: the picks are those of the basket |

The pages for the nine types do not know the parts of a custom report and would drop them. So `/reports/new?template=`, `?report=` and `?plan=`, `/reports/templates/{id}` and the forms behind them send the browser here when the definition is a custom one (`builderPath`).

**The form** goes to `POST /reports/builder` as `multipart/form-data`, because it can have a logo. Send every field of every part, empty or not: the lists `part`, `part_heading`, `part_text`, `part_sort`, `part_group`, `part_rows`, `part_detail` and `part_charts` have one entry for each part, in the same order.

| Field | Value |
| --- | --- |
| `part` | The key of a section, `technical.findings`, or `text` |
| `part_heading` | Own heading, at most 120 characters. Empty: the one of the section |
| `part_text` | For a text: at most 4,000 characters. A line break makes a paragraph. For a part with `CustomPart.Text` ("What we ask you to decide") it stands in place of what the rules say, one request in a line, and the report says that a person wrote it. Empty for the others |
| `part_columns` | One box for each column: the place of the part from 0, a space, the name: `2 due_at`. No box at all means the usual columns |
| `part_sort` | A column, with `-` in front for the highest or latest first. Empty: the most urgent first |
| `part_group` | One of `CustomPart.Groups`: `machine`, `owner`, `product`, `attacks`, `scan`, or empty. The words are those of the groups of findings (12.5). `scan` is the scan that saw the finding last |
| `part_rows` | 1 to 5,000, or empty for as many as a report can show |
| `detail-0` | `summary`, `full`, or empty for a table. The number is the place of the part, because radio buttons with one name would answer for all parts. The API of a form has the list `part_detail`, and `partLists` makes it from these. With `summary` a list has the numbers of its groups and a chart of them |
| `charts-0` | `on` or `off`, for `part_charts` in the same way. Not a box: a box that is not ticked sends nothing |
| `cover_note` | The text below the title, at most 1,000 characters |
| `logo`, `logo_id`, `no_logo` | A new picture, the stored one in a hidden field, and a box that takes it away. `GET /reports/logos/{id}` shows the stored one |
| `pick_findings`, `pick_machines`, `pick_detections`, `pick_updates` | Hidden fields with the picks, one for each |
| `from_basket` | A box: takes the basket in place of the picks |

| Button `do` | What happens |
| --- | --- |
| `update` | The page again. After another section was chosen, or without a script to show the fields of a new choice |
| `add`, with the select `add` | One more part at the end |
| `up 2`, `down 2`, `remove 2` | Moves the third part, or takes it away |
| `preview` | The page again, with the size of the report (`Reports.PreviewSize`) |
| `create` | Makes the report and goes to it |
| `save`, `save_new` | Stores the template and goes to it |

The names of the fields for parts and picks, and what the buttons do to them, are in `core/report_form.go`: `ReportItemsOf` and `ReportItemValues` turn `url.Values` into parts and back, `MoveReportItems` does `add`, `up`, `down`, `remove` and `update`, `ReportPicksOf` reads the picks. `Form.Values` is such a `url.Values`. A problem of a part has the field `items.2.sort`.

`CustomPart` says what can be chosen for a part: no field for columns, order and rows without `Columns`, for groups `Groups`, for the level of detail `Details`, a switch for charts only with `Charts`. `core.CustomParts` are the sections that can be added, with `Title` and `About`. Offer only the formats of `core.ReportFormatsOf`: they follow from the parts.

**What the preview says.** With `Exact` "about 14 pages, 312 rows", then `Sections` with the rows of each part. `Rows` below `Total` means that rows are left out. Without `Exact` there is no number of pages. A section with `Known` false has no number: say "not known before it is made", never 0. `LeftOut` by the filters and `NotPicked` because of the picks stand on the page where they are not 0: nobody should think that the report is about everything. `Remarks` are sentences to show as they are. A preview takes up to about six seconds. `Reports.Preview` of the form for the nine types is another one: it has the sentence and the numbers that the report opens with, and no size.

**The basket in the lists.** Findings, machines, updates and CVEs get a button "Add to report basket". It belongs to the form of the selection that the list has already:

```html
<button formaction="/reports/basket" name="do" value="add finding">Add to report basket</button>
```

`POST /reports/basket` reads the selection of the lists as `/findings/change` and `/machines/change` do: `finding`, `machine`, `group` with `list`, or `query` for everything that matches, up to 1,000. For `add detection` the CVEs are in `detection`, for `add update` the keys of the updates in `fix`. `next` is the page to come back to, which then says "12 entries are new in the report basket". `remove finding` takes entries out, `clear` all of them. From the page of one finding or machine the same form with one hidden field does it. Hide all of it from people without the role `operator`.

On the basket page the button "Make a report" is a link to `/reports/builder?basket=1`. A report takes a copy: emptying the basket changes nothing that was made or saved. `BasketItem.Gone` marks an entry that does not exist any more.

**The same through the API:** `GET /api/v1/report-catalogue` has the sections, columns with labels, starting points and limits. `POST /api/v1/reports/preview` and `POST /api/v1/reports` take a definition:

```json
{"type": "custom", "title": "Exposed, by owner", "formats": ["docx", "xlsx"], "cover_note": "For the meeting on Monday.",
 "scope": {"tags": ["prod"]}, "verdicts": ["exposed"], "period": {"kind": "last_days", "days": 30},
 "items": [{"section": "executive.answer"}, {"section": "text", "heading": "What we ask for", "text": "A window in January."},
           {"section": "technical.findings", "group": "owner", "sort": "due_at", "columns": ["machine", "title", "detection_id", "due_at"], "rows": 200}],
 "picks": {"detections": ["CVE-2024-6387"]}}
```

`/api/v1/report-templates` and `/api/v1/report-plans` make, change, copy and delete saved and planned reports. `/api/v1/report-basket` works with a session only.

### 12.13 Attacks, one CVE and the threat brief

`docs/research/intel.md` 2 to 4 and `docs/SPEC.md` 7.4 have the rules. The routes stand in `web/routes_attacks.go`: the API and the pages (`pages_attacks.go`, `pages_cve.go`, `flaw_parts.go`).

| Address | What it answers |
| --- | --- |
| `GET /api/v1/cves/{id}` | `core.CVEPage`: how many machines have it, for how many nobody knows, how many do not have it, each part with its first machines, the fixed version for each system, the whole record about attacks, links, reports of this console, and what changed |
| `GET /api/v1/cves/{id}/machines`, `.../export` | Every enabled machine with its answer and the reason. `mark`, `answer`, `state`, `read`, `owner`, `q` |
| `GET /api/v1/cves/{id}/attacks` | `core.AttackRecord` alone, for the page of a finding |
| `GET /api/v1/attacks` | The lists with their age, the open findings by answer, the last changes, the lists that are not used and why. For "Settings, attack data" |
| `GET /api/v1/attacks/changes`, `GET` and `POST /api/v1/attacks/settings` | The history, and the switch for links to threat reports (admin) |
| `POST /cve/{id}/brief` | The button "Make a threat brief" (operator). Fields: `handling`, `tag`, `owner`, `brand`, all optional. It goes to the report |
| `GET /cve/{id}/export` | The file of the list, for a page |

**The words.** Take them from `core/attack_words.go` and write none of your own: `AttackLabel`, `AttackMeaning`, `AttackRecord.Sentence`, `Need`, `AttackDayWords` for the time line, `AttackHandWords`, `AttackReviewWords`, `AttackRoleWords`, `DayInWords`. `TestAttackWordsAreHonest` refuses "not exploited", "safe" and "no threat" in all of them. The sentence of the start page is `AttacksBlock.Sentence`.

**The four answers** are `exploited`, `exploit_public`, `none_stated` and `not_looked` (`core.Attack`). In lists they are `Finding.Attacks.Answer`, in filters `attacks=`, once for each. `ransomware=true` and `own_report=true` are two more filters. `GET /api/v1/detections` has `attacks` for each flaw of the catalogue and the same filter. "No report found" is never green, and "not known" stands beside the reason: `AttackRecord.Missing` is `no_data` (no lists), `old`, `not_named`, `not_read` (a line that could be about this flaw was damaged) or `too_new` (the flaw became public after the lists were read).

**`AttackRecord`.** `Statements` are who says that it is used, the first hand first. `Repeated` say the same as another one and are not counted: name them in one line. `Looked` saw nothing. `Code` names a site and is no link. `Techniques` and `Hints` can be proposals: show `AttackReviewWords`. `Named` are attackers, and only ones whose source a person has read. `ObservedSince`, `ReportedSince` and `ListedSince` are three different days and never stand for each other. `Read` are all lists that were asked, with `Names` true for those that know the flaw.

**One machine and one flaw** (`CVEMachine`). `Answer` is one of the ten of the page "why not" (`model.WhyAnswer`), `Mark` one of `has`, `has_not`, `not_known`. `State` divides "has it". `/cve/{id}` answers from the store: the finding, the last scan, the installed packages and the version data of today. It has no steps. Link the answer to the page "why not" of the machine for these. A machine is never clear when no scan has compared it, and the list of its packages is not enough for that: it does not say whose build a package is, of which stream it is, and which kernel runs. So where the last scan had older data, or where a package comes in several streams, the page asks the facts of the machine (`core.AttackExplainer`), with the code of a scan and the data of today. When there are none, or when they say that it has the flaw and no scan has said so yet, the answer is `not_run`, "Check again". Without a list of its packages it is `not_read`. The first look at a CVE after new content costs as much as the first `WhyAll` (12.14), and the answers are kept.

**When an answer changes.** New content comes into use, the console compares, and in one step it writes an `AttackChange`, marks the open findings (an event with the reason `attacks`, a new due date), tells the destinations (`finding.new_known_exploited`, `finding.ransomware`) and who watches the CVE, and puts it into the time line as `attackers`. A second look finds nothing new. Lists that get too old change the answers to "not known" within the hour, and that is no news. A scan that began before new content came takes no mark away.

**The threat brief** is the report type `brief` with the field `cve`. It is in `core.AllReportTypes` and not in `core.ReportTypes`, because the form for the nine types has no place for a CVE. It takes a scope, an owner, a brand and a handling label. Links of the organisation go in up to the label of the report. A report without a label of the protocol takes them up to TLP:GREEN, and says how many are left out. `Report.Outline.Answer` is its first sentence.

**Reports that name a CVE** (`CVEPage.Made`). A finished report notes the CVEs in its lists. Not counted are reports that were made before migration 0005, and evidence packs, whose lists are files.

**Small things for other pages** (`design/PAGES.md` section 10): `GET /api/v1/scans/{id}/times` has the slowest five machines and the median. `Machine.SupportEnds` is the last day with fixes for the release, over or to come. `POST /api/v1/requests/access` sends each owner the list of the machines that cannot be read. `GET /api/v1/about` has version, disk and last backup. A saved view that somebody watches (`Inbox.Watch` on a view) already tells them after a scan that its number is another one.

### 12.14 Logs and "why not"

`docs/research/audiences.md` section 3 has the rules. The API is in `web/routes_logs.go` with the downloads, the pages are in `routes_log_pages.go`: `/logs`, `/logs/{id}`, `/scans/{id}/machines/{n}/log`, `.../facts`, `.../bundle`, `/machines/{id}/why` and the form `POST /machines/{id}/log-level`. `/detections/{id}/runs` and `/settings/log` stand with the detections and the settings. Everything runs on the sample estates, also a log that grows: start a scan with `/demo/open?size=41&as=j.hale&pace=20s`.

**One package, `internal/console/logs`, answers for the page and for the API.** It cuts a line down to what the role may see before it makes a sentence of it. So a page can show everything that it gets, and never asks for a role itself.

| Page | Service | What to know |
| --- | --- | --- |
| `/logs?group=` | `Logs.List`, `Logs.Groups` | `LogPage` has the numbers for the filters at the side, each one counted without the filter of its own field. `Searched` is how many logs were opened for a text. When there is a `Next`, say that the search goes on. `LogFilter` and its address are `ParseLogFilter` and `EncodeLogFilter`. `LogsByScan` has one group for each scan with its name (`core.NameOfScan`), and `LogGroup.Scans` names the scans of a group by kind. `Logs.Runs` is the list for a file |
| `/scans/{id}/machines/{n}/log` | `Logs.Of` with `web.LogQueryOf` | `MachineLog.Answer` is the first line. `Lines` are the steps and what went wrong. `?lines=all` is every line |
| `/logs/{id}` | `Logs.Get` | A search or an update of the content. They have no machine, no facts and no bundle |
| `.../facts` | `Logs.Facts` | One group at a time |
| `.../bundle` | `Logs.Bundle`, then the form to `.../bundle/file` | `Files` has the whole text for the look before the download, `Names` the table that never leaves, `Never` the sentence below. Fields of the form: `cve` (several in one field are fine), `facts`, `real_names` |
| `/machines/{id}/why?cve=` | `Logs.Why` | `Mark` gives the tone, `Title` the answer, `Sentence` the reason, `Steps` the lines below |
| `/detections/{id}/runs` | `Logs.WhyAll` | Groups in the order of the page, then one list. `web` reads the filter with `core.ParseWhyFilter` |
| `/settings/log` | `Logs.Settings`, `SetLevel`, `Everything`, `Console` | The last 2,000 messages of the console itself since its start, without the requests that went well |

**A line** (`core.LogLine`) has `Text`, the sentence with no value and no path, and `Code`, what stands below it in the narrow face. `Under` is the number of the line that a command or a condition belongs to: put it into the `details` of that line. `Problem` asks for a look. `Cure` says who suffers and what to do, with commands to copy where one is known. The short names in the JSON (`ev`, `res`, `det`) are those of the stored file.

**The live view.** Ask `GET /api/v1/scans/{id}/targets/{n}/log?after=<last>` every two seconds. `running` false ends it, and the same address then has the stored log with the same numbers. Asking does not keep a session alive.

`Explanation.Subscription` is the name of the subscription when only its customers get the fix. The sentence says it, and the page must not name the version as an ordinary update.

**The ten answers** are `model.WhyAnswers`, the four marks `model.WhyMarks`. Never write "nothing found". `Fault` is true when the list of findings and the computation disagree with the same content and the same facts: that is a mistake of Provaset, the list counts, and the page should ask for a support bundle. `ContentVersion` is the content that the answer was computed with. When it is not `ScanContent`, say both.

`provaset why --facts facts.json --state <dir> CVE-2024-3094` gives the same answer on the command line, for example for `facts.json` of a support bundle. A bundle has no values of settings (`model.Facts.LeaveOutValues`), so the program warns there that an answer about a setting can be another one than on the machine.

`/cve/{id}` has a quick answer of its own from what is stored (12.13). `TestQuickAnswersKnowNoMore` and `TestEveryRoute` hold the two against each other: the quick one may know less, and never more.

**Decisions where the contract is silent**

- **What a program writes to standard error is stored at no level**, only a word of the closed list and the number of bytes. `audiences.md` 3.7 would allow one line of it. A line of a configuration can be in it, and no pattern finds every secret.
- **"Not installed" needs somebody who speaks for this release.** When only other releases name a package, the answer is "no statement", and that is "not known". The page of a CVE follows the same rule.
- **An answer from an older scan is not one for today.** When the last scan failed, when a later look did not get in, or when the machine is switched off, "does not have it" becomes "not known", with the old answer and its date in the sentence. A finding stays a finding.
- **A reason without a place.** Who may not see commands reads "a file: permission denied". The place of a file is in no field of an answer for a viewer, and no filter of a log says whether it is there.
- **"The same line elsewhere"** goes by the place of a line in an address (`same=<id of the log>.<number>`) and not by a digest of what it is about: whoever has a digest can try which path it is.
- **A machine cannot make a log cost what it wants.** A line has 8 kB at most, a full log takes no time any more, the steps lose their names after 256 kB, facts over 8 MB are not kept (the log says so, and "why not" is then "not known"), and the lines and facts of one machine take 64 MB of the store.
- **A web address never gets "does not have it".** A header proves no fix.
- **Content that a stored facts document was made with stays on the disk** (`content.PullOptions.Keep`), at most 30 versions or 500 MB, listed in `older.json` beside `state.json`. A program that does not know the list deletes them with its next pull, and nothing else changes. When a version is gone, the answers come from the content of today.
- **Logs of searches** are for operator and admin only: they have addresses of machines that nobody has added. They and the logs of content go after 30 days.
- **A search for a text** looks into the lines for operator and admin only. For everybody else it looks at names: a hit without a line would tell which path is there.
- **The facts document has no name, no address and no time.** Two machines that are alike share one, and a file that somebody passes on does not say whose it is.
- **Names in a bundle** are replaced where the console knows them (machines, their hosts and accounts, the name of the stored key, the vendor of packages that somebody builds for himself), where the form shows them (addresses, hardware addresses, machine ids, mail addresses, home directories with the folder below, hosts under a usual ending), for the key of the host, because lists of these keys lead to an address, and in the settings that hold a name (`AllowUsers`, `server_name` and others: `nameSettings`). A name in the middle of any other value is not found. The page shows the whole text before the download for that reason.
- **The level "everything" cannot be the usual one**, for nobody. One scan (`log_level` of `POST /api/v1/scans`) or one machine for 24 hours.
- **Migration 0004** has the tables. `0004_logs.sql` changed once on this branch after its first commit: a database that a branch of version 2 has made before has to be made again.

**Times with 500 machines and 30 nights**, 15,000 logs, every machine with 400 packages and facts of its own, and in each log nine things that could not be read. That is worse than a real estate:

```
PROVASET_LOG_TIMES=/path/to/logs.db go test ./internal/console/logs -run TestTimes -v -timeout 30m
```

26 December 2026, with a load of about 40 from other programs on the 4 cores, so the time on the clock was two to three times as long. Processor time in milliseconds:

| Answer | Processor | Answer | Processor |
| --- | --- | --- | --- |
| List with its numbers | 76 | One log, all of its lines | 1 |
| List of the last problems | 50 | Compared with the last good one | 2 |
| List of one detection, which every log has | 126 | Why, one machine | 3 |
| A text that no line has (800 logs opened) | 214 | Why, all machines, the first time | 425 to 800 |
| Groups by kind, machine, cause | 27, 142, 156 | Why, all machines, again | 82 to 135 |
| Groups by detection, 30 nights | 345 | Support bundle with the facts | 25 |

**The limit of 300 ms (N16) does not hold there for the first question about all machines, and for the groups by detection of the whole month.** The usual page has one day. `PROVASET_LOG_TIMES=/path/to/logs.db go test ./internal/console -run TestTimesOfTheLogs -v` opens the pages themselves with all 30 nights: 114 to 254 ms, and 325 for a text that no line has (with 1,000 logs opened, it is 800 now). The first question computes 500 answers and keeps them until the facts or the content change. Measure again without the load.

The same page of a CVE asks for the answers of the machines that it is not sure about, so its first look after new content has the time of "why, all machines, the first time". The bound for each machine (`LogKeep.MachineBytes`) takes 86 ms every six hours.

What the tracer costs a scan: with names that a machine has chosen to cost as much as possible, a line took up to 200 ms and takes 2 at most now, and only until the log is full. An ordinary line takes about 2 microseconds and 2 allocations. A mounted Debian took 1.23 ms without a log, 1.51 with the steps, 1.72 at "normal" and 2.49 at "everything", without the time of the decisions. Without a tracer nothing is allocated.
