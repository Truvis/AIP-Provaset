# provaset internal API (v0.1)

This file lists the exported Go API each package provides, the shared types, and the decisions the foundation made where `docs/SPEC.md` left a gap. `SPEC.md` stays the contract for formats and behaviour. This file is the contract between packages.

`internal/apicheck` pins every signature below at compile time. If you change one, change this file, `internal/apicheck/apicheck_test.go` and every caller in the same commit.

## 1. Rules

- Go module path `provaset`, Go 1.27. All third-party modules are already in `go.mod` (see `docs/THIRD_PARTY.md`). You should not need `go get`.
- Exported signatures use only `model` types and standard library types.
- Packages do not import each other. The exceptions: everything may import `internal/model` and `schema`, `internal/eval` imports `internal/vercmp`, and `internal/scan` imports everything. Tests may import anything.
- Run `go build ./... && go vet ./... && go test ./...` before you hand over.

## 2. Packages

Every package below is written and tested on its own. Status of the whole, on 25 December 2026: `make e2e` passes on 14 fixtures in all four modes, and `make demo` passes. `docs/LIMITS.md` section 7 lists what is known not to work.

| Package | What it does |
| --- | --- |
| `schema` | Four schemas, `Validate`, fixtures, Go and Python checks |
| `internal/model` | Types, enums, catalogue rules, helpers |
| `internal/vercmp` | Version comparison |
| `internal/eval` | CEL, three-valued evaluation, verdicts, lint, embedded tests, request planning |
| `internal/collect` | Transports and fact collectors. All four transports are run by the lab, `local:` by its unit tests and by hand only |
| `internal/content` | Content sources, verification, state |
| `internal/probe` | HTTP fingerprints and their safe-check |
| `internal/report` | JSON and table output, exit code of a report |
| `internal/scan` | Orchestration of a scan (section 11) |
| `cmd/provaset` | Command line, the `run` loop and its configuration |
| `internal/spectest` | Test helper: SPEC examples and shared fixtures |
| `internal/apicheck` | Compile-time checks of this file |
| `internal/deps` | Pins modules and smoke-tests them |
| `internal/tools/devkeys` | `make dev-keys` |

## 3. `schema`

```go
const BaseURL = "https://provaset.example/schema/"
const DetectionID, IndexID, FactsID, ReportID                  // schema $ids
const SignatureRef, PublicKeyRef, PrivateKeyRef                // IndexID + "#/$defs/..."
const FactRequestRef, ProbeRef, FindingRef

var Detection, Index, Facts, Report []byte                      // embedded schema files
func All() map[string][]byte                                    // by $id

func Validate(ref string, doc []byte) error                     // nil, *schema.Error, or a parse/compile error
func Compiled(ref string) (*jsonschema.Schema, error)           // cached, never loads from disk or network
type Error struct { SchemaRef string; Violations []Violation }  // sorted by Path
type Violation struct { Path, Message string }                  // Path is a JSON Pointer
```

The schemas refer to each other by relative `$ref`, so all four must be registered before any is compiled. `Validate` does that. In Python:

```python
import json, pathlib
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

BASE = "https://provaset.example/schema/"
schemas = [json.loads(p.read_text()) for p in pathlib.Path("schema").glob("*.schema.json")]
registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
validator = Draft202012Validator({"$ref": BASE + "detection.schema.json"}, registry=registry)
errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
```

`python3 schema/check.py` (or `make schema-check`) runs the metaschema check, the SPEC examples and every fixture. The Go test in `schema/` runs the same fixtures, so both validators are known to agree on them. Patterns are written in the RE2 subset so they mean the same in Go and Python.

What the schemas enforce beyond field types:

- The closed fact catalogue, including the parameter regex, the path allowlist and the deny list (`facts.schema.json#/$defs/fact_request`).
- Row consistency: `deb`, `rpm` and `apk` rows need `distro`, `release` and `package_kind`. `product` rows must leave them null and name a known product. Status `fixed` needs a `fixed` version. Status `unfixed` must not have one.
- `may_lower` only with tier `T1` and a non-empty `approved_by`. `T1` needs a non-empty `fixtures`. `T2` has no `exposure` and no `mitigations`.
- Every condition has at least one evidence quote with a URL.
- Probe safe-check limits (method, no body, path and query length, no `..`, no encoded dots or slashes, at most 3 probes).
- An index entry is never tier `draft`, its path is `detections/<id>.json`, its size is at most 256 KB.

What they leave to the lint (`eval.Lint`): CEL type-check and cost, variables without a matching `requires`, mandatory test coverage, the embedded tests, unique row and mitigation ids. The lint still reports `may_lower` and missing evidence under their own codes even though the schema rejects them first.

Fixtures for your own tests: `schema/testdata/valid/*.json`, `schema/testdata/invalid/*.json` and `schema/testdata/cases.json`. The detections in them are synthetic (`PROVASET-TEST-*`, example.com) and describe no real vulnerability.

## 4. `internal/model`

### 4.1 JSON conventions

- A nullable string in the SPEC (`"fixed": null`) is a plain Go `string`. Null and absent both decode to `""`, and `""` is left out when encoding.
- Optional slices and maps use `omitzero`: nil is left out, empty non-nil is written as `[]` or `{}`. In `Facts` this carries meaning: nil is "not collected", empty is "collected, nothing there".
- Required slices have no omit tag. Call `Normalize()` on a `Report`, `Finding`, `Facts` or `Index` before encoding so nil slices become `[]` and not `null`.
- Timestamps are `time.Time` (RFC 3339). Optional ones use `omitzero`.
- `model.DecodeStrict(data, &v)` rejects unknown fields and trailing data. `model.ParseDetection(data)` is the strict decode of a detection.

### 4.2 Constants and enums

```go
const SchemaVersion = "1.0"
const EngineVersion = "0.1.0"
const MaxIndexBytes, MaxSignatureBytes, MaxDetectionBytes      // 5 MB, 16 KB, 256 KB
const ExitOK, ExitFindings, ExitError, ExitContent = 0, 1, 2, 3
var   ErrNotImplemented

type Verdict string        // VerdictExposed, VerdictPotential, VerdictAffectedExposureUnknown,
                           // VerdictAffectedNotExposed, VerdictVersionUnknown, VerdictNotAffected, VerdictNotApplicable
func Verdicts() []Verdict  // most urgent first
func (Verdict) Valid() bool
func (Verdict) Affected() bool    // exposed, affected_not_exposed, affected_exposure_unknown
func (Verdict) Listed() bool      // false for not_affected and not_applicable
func (Verdict) Actionable() bool  // exposed or potential: exit code 1

type Applicability string  // ApplicabilityAffected, ApplicabilityNotAffected, ApplicabilityVersionUnknown, ApplicabilityNotApplicable
type Basis string          // BasisVersion, BasisNoRow, BasisUnconditional, BasisConditionMet, BasisPreconditionFalse,
                           // BasisMitigationApplied, BasisExposureUnknown, BasisNotInstalled, BasisRemoteBanner
type Confidence string     // ConfidenceLocal, ConfidenceRemoteBanner
type Tier string           // TierT1, TierT2, TierT3, TierDraft; Valid(), Released()
type Ecosystem string      // EcosystemDeb, EcosystemRPM, EcosystemAPK, EcosystemProduct; Valid(), Scheme(), Manager()
const SchemeDeb, SchemeRPM, SchemeAPK, SchemeGeneric
const ManagerDpkg, ManagerRPM, ManagerAPK
type PackageKind string    // PackageBinary, PackageSource
type RowStatus string      // StatusFixed, StatusUnfixed, StatusNotAffected
type Origin string         // OriginQuoted, OriginModel
type Level string          // LevelCritical, LevelHigh, LevelMedium, LevelLow, LevelInfo, LevelUnknown
func Levels() []Level
func (Level) Valid() bool
func (Level) Rank() int    // critical 5 ... info 1, unknown 0, invalid -1
func (Level) Lower() Level // one step down; info and unknown stay
const TransportLocal, TransportRootfs, TransportSSH, TransportDocker, TransportHTTP
const AlgorithmEd25519 = "ed25519"

type CompareFunc func(scheme, a, b string) (int, error)   // vercmp.Compare has this type
```

Verdict table basis codes, one per row of SPEC section 5:

| Applicability | Exposure | Mitigation true | Verdict | Basis |
| --- | --- | --- | --- | --- |
| not_applicable | any | any | `not_applicable` | `not_installed` |
| not_affected | any | any | `not_affected` | `version` |
| version_unknown | any | any | `version_unknown` | `no_row_for_platform` |
| affected | none defined | no | `exposed` | `unconditional` |
| affected | true | no (false or unknown) | `exposed` | `condition_met` |
| affected | false | any | `affected_not_exposed` | `precondition_false` |
| affected | true, unknown or none | yes | `affected_not_exposed` | `mitigation_applied` |
| affected | unknown | no (false or unknown) | `affected_exposure_unknown` | `exposure_unknown` |

Probe findings use verdict `potential`, basis `remote_banner`, confidence `remote_banner`.

### 4.3 Facts and the catalogue

```go
type Facts struct {
    Target *TargetInfo; OS *OSFact
    Pkg map[string]PkgFact; Unit map[string]UnitFact; Listeners []Listener
    SSHD map[string]string; Nginx *NginxFact
    KV map[string]map[string][]string; File map[string]FileFact
    Sysctl map[string]string; Proc map[string]ProcFact; Product map[string]ProductFact
    Unknown []UnknownFact
}
type TargetInfo  struct { ID, Transport string; CollectedAt time.Time }
type OSFact      struct { ID, VersionID, Family, PrettyName string }
type PkgFact     struct { Version, Source, SourceVersion, Manager, Arch string }
type UnitFact    struct { Enabled, Active *bool }           // nil field = unknown, listed in Unknown
type Listener    struct { Proto, Address string; Port int; Process string }
type NginxFact   struct { Version string; Modules []string; Directives []NginxDirective }
type NginxDirective struct { Name string; Args []string; Context string }   // Context "http/server", "main" at top level
const KVAmbiguous                                                          // the token of a kv key that several sections set
type FileFact    struct { Exists bool; Mode string; Size int64 }           // Mode "0644"
type ProcFact    struct { Running bool }
type ProductFact struct { Version string }
type UnknownFact struct { Path, Reason string }

func (*Facts) AddUnknown(path, reason string)   // first reason wins
func (*Facts) IsUnknown(path string) bool       // exact path
func (*Facts) UnknownPaths() []string           // sorted, unique
func (*Facts) Groups() []string                 // fact groups that are non-nil
func (*Facts) Normalize()                       // nil kv token lists and directive args become []
func UnknownCovers(listed, want string) bool    // "nginx" covers "nginx.version" and "nginx.modules"
func (PkgFact) EffectiveSource(binaryName string) string
func (PkgFact) EffectiveSourceVersion() string
func Bool(b bool) *bool
func ReleaseMatches(rowRelease, versionID string) bool   // "9" matches "9.4", "3.19" matches "3.19.1", "1" does not match "12"

// canonical unknown paths
const UnknownOS, UnknownPkg, UnknownListeners, UnknownSSHD, UnknownNginx, UnknownNginxVersion, UnknownNginxModules
func UnknownUnitEnabled(name), UnknownUnitActive(name), UnknownKV(path), UnknownFile(path),
     UnknownSysctl(key), UnknownProc(name), UnknownProduct(name) string
func ValidUnknownPath(p string) bool
func ParseUnknownPath(p string) (UnknownRef, bool)       // UnknownRef{Fact, Param, Field}

// the closed catalogue
const FactOS, FactPkg, FactUnit, FactListeners, FactSSHD, FactNginx, FactKV, FactFile, FactSysctl, FactProc, FactProduct
func FactNames() []string            // all groups
func RequestableFacts() []string     // everything except os and pkg
const KVSpace, KVEquals
const ProductNginx, ProductOpenSSH, ProductHTTPD     // "nginx", "openssh", "httpd"
func KnownProducts() []string
func IsKnownProduct(name string) bool
func AllowedPathPrefixes() []string

type FactRequest struct { Fact, Name, Path, Format, Key string }
func (FactRequest) Validate() error          // the single implementation of the catalogue and allowlist
func (FactRequest) Param() string            // name, path or key
func (FactRequest) ID() string               // "listeners", "unit:cups-browsed.service", "kv:/etc/x.conf"
func (FactRequest) UnknownPaths() []string   // every canonical path the request can leave unknown
func ValidParam(s string) bool
func ValidateName(s string) error
func ValidateSysctlKey(s string) error
func ValidatePath(p string) error
func DeniedPath(p string) bool               // deny list only; re-check on the path a symlink resolves to
func SecretKey(key string) bool              // a lower-cased kv key whose value collectors replace
func PlainSetting(value string) bool         // a value that is kept although its key names a secret ("off", "ldap")
```

`FactRequest.Validate` and the facts schema encode the same rules. `TestCatalogueAgreesWithSchema` runs both over the shared cases, so change them together.

### 4.4 Detection

```go
type Detection struct {
    SchemaVersion, ID string; Aliases []string; Title, Summary string
    Severity Severity; KEV bool; References []Reference
    Applicability ApplicabilityRows      // .Rows []Row
    Requires []FactRequest
    Exposure *Condition                  // nil = no exposure condition
    Mitigations []Mitigation; Probes []Probe
    Validation Validation; Provenance Provenance; Tests []Test
}
type Severity  struct { Label Level; CVSSv3 *float64; Vector string }
type Reference struct { URL, Kind string }       // RefAdvisory, RefCVE, RefTracker, RefVendor, RefPatch, RefArticle, RefOther
type Row struct {
    ID string; Ecosystem Ecosystem; Distro, Release, Package string; PackageKind PackageKind
    Binaries []string                    // source rows only; nil = every binary of the source
    Introduced, Fixed string; Status RowStatus; Source RowSource
}
type RowSource  struct { Name, URL, Licence string }
type Quote      struct { Quote, URL string }
type Condition  struct { Expr, Description string; Origin Origin; Evidence []Quote }
type Mitigation struct { ID string; Condition }  // Condition is embedded, JSON is flat
type Probe struct {
    ID, Protocol string; Request ProbeRequest; Match ProbeMatch
    Affected *ProbeAffected; Result Verdict
}
type ProbeRequest  struct { Method, Path string }
type ProbeMatch    struct { Header, Regex string; VersionGroup int }   // 0 = no version capture
type ProbeAffected struct { Scheme, Introduced, Fixed string }
type Validation struct { Tier Tier; MayLower bool; Fixtures, ApprovedBy []string }
type Provenance struct { AuthoredBy, PipelineVersion, Model string; ReviewedBy []string; Sources []SourceRef }
const AuthorHuman, AuthorPipeline, AuthorAIAssisted                      // "human", "pipeline", "ai-assisted"
func (Provenance) Reviewed() bool                                        // ReviewedBy names at least one person
type SourceRef  struct { URL, SHA256 string; FetchedAt time.Time }
type Test        struct { Name string; Facts Facts; Unknown []string; Expect Expectation }
type Expectation struct { Verdict Verdict; Basis Basis; Priority Level; MissingFacts []string }

func (*Detection) HasExposureLogic() bool
func (*Detection) FileName() string
func ParseDetection(data []byte) (*Detection, error)
func DecodeStrict(data []byte, v any) error
```

### 4.5 Index and keys

```go
type Index struct {
    SchemaVersion string; ContentVersion int64; GeneratedAt, ExpiresAt time.Time
    MinEngine string; Entries []IndexEntry; Revoked []string
}
type IndexEntry struct { ID, Path, SHA256 string; Size int64; Tier Tier }
type Signature  struct { KeyID, Algorithm, Signature string }    // index.json.sig
type PublicKey  struct { KeyID, Algorithm, PublicKey string }    // base64 of the 32 raw bytes
type PrivateKey struct { KeyID, Algorithm, PrivateKey string }   // base64 of the 32 byte seed

func (*Index) Normalize()
func EntryPath(id string) string                                 // "detections/<id>.json"
func (Signature) Bytes() ([]byte, error)                         // checks algorithm and length
func (PublicKey) Key() (ed25519.PublicKey, error)
func (PrivateKey) Key() (ed25519.PrivateKey, error)
func NewKeyFiles(keyID string, priv ed25519.PrivateKey) (PublicKey, PrivateKey)
func NewSignature(keyID string, sig []byte) Signature
func CompareEngineVersions(a, b string) (int, error)             // for min_engine
```

All base64 is standard encoding with padding. A signature is over the exact bytes of `index.json`.

### 4.6 Findings and reports

```go
type Finding struct {
    ID, Title string; Verdict Verdict; Basis Basis; Confidence Confidence
    Severity Severity; Priority Level; Lowering string; Tier Tier; KEV, Reviewed bool
    MatchedRow *Row; Package, InstalledVersion, FixedVersion string
    Evidence []FactValue; MissingFacts []string
    MitigationsApplied, Notes []string; References []Reference
}
type FactValue struct { Path string; Value any }
type Counts struct { Exposed, Potential, AffectedExposureUnknown, AffectedNotExposed, VersionUnknown, NotAffected, NotApplicable int }
type SkippedDetection struct { ID, Path, Reason string }
type ContentInfo struct {
    ContentVersion int64; GeneratedAt, ExpiresAt time.Time; AgeSeconds *int64
    Verified, Stale bool; Source, KeyID string
    DetectionsLoaded int; DetectionsSkipped []SkippedDetection
}
type FactsSummary struct { OS *OSFact; Packages int; Facts []string; Unknown int; CollectedAt time.Time }
type TargetReport struct {
    Target, ID, Transport, Error string; FactsSummary *FactsSummary
    Unknown []UnknownFact; Findings []Finding; Counts Counts
    DetectionsEvaluated int; DetectionsFailed []SkippedDetection
    DetectionsWithoutProbe int       // http targets only. The three add up to the detections loaded
}
type Summary struct { Targets, TargetsFailed int; Counts Counts }
type Report struct {
    SchemaVersion, ScannerVersion string; GeneratedAt time.Time; Strict bool
    Content ContentInfo; Targets []TargetReport; Summary Summary
}

func (*Finding) Normalize()
func (*Report) Normalize()        // sets schema_version, fills nil slices down to each finding
func (*Report) Tally()            // recomputes Summary from the targets
func Summarize(f *Facts) *FactsSummary
func (*Counts) Add(v Verdict)
func (Counts) Get(v Verdict) int
func (*Counts) Merge(o Counts)
func (Counts) Total() int
```

A report carries a facts summary and the unknown facts. It never carries the facts document.

### 4.7 Lint types

```go
type IssueSeverity string   // SeverityError, SeverityWarning
type Issue struct { Severity IssueSeverity; Code, Path, Message string }   // Path is a JSON Pointer
func HasErrors(issues []Issue) bool
type TestResult struct { Name string; Passed bool; Want Expectation; Got *Finding; Message string }
func AllPassed(results []TestResult) bool    // false for an empty list
```

Issue codes: `IssueParse`, `IssueSchema`, `IssueCELCompile`, `IssueCELCost`, `IssueRequiresCatalogue`, `IssueRequiresMissing`, `IssueTestsMissing`, `IssueTestFailed`, `IssueMayLower`, `IssueEvidenceMissing`, `IssueDuplicateID`, `IssueProbeUnsafe`, `IssueRowBounds`, `IssueRowRelease` (all errors), `IssueRowUnreachable`, `IssueRedactedValue` and `IssueRuntimeOnly` (warnings).

## 5. `internal/vercmp`

```go
func Compare(scheme, a, b string) (int, error)   // -1, 0, 1. Schemes: deb, rpm, apk, generic
func Schemes() []string
var ErrUnknownScheme, ErrInvalidVersion          // returned wrapped
```

An unparseable version is an error, never a comparison result. Callers treat the error as "cannot decide".

## 6. `internal/eval`

```go
type Options struct {
    Strict         bool                // --strict, or forced by stale content
    ContentExpired bool                // content older than its expiry
    Compare        model.CompareFunc   // nil means vercmp.Compare
}
type Issue = model.Issue
type TestResult = model.TestResult

func Evaluate(det *model.Detection, facts *model.Facts, opts Options) (*model.Finding, error)
func EvaluateContext(ctx context.Context, det *model.Detection, facts *model.Facts, opts Options) (*model.Finding, error)
func Lint(raw []byte) (*model.Detection, []Issue)
func RunTests(det *model.Detection) []TestResult
func Need(det *model.Detection, facts *model.Facts, opts Options) []model.FactRequest
```

- `Need` returns the entries of `det.Requires` that can still change the result, given the facts so far: the products that the rows cannot be decided without, or, when the rows say "affected", the whole list, or nothing. A scan uses it to leave alone what no verdict depends on.
- `EvaluateContext` stops when the context ends or after `MaxEvalTime` (10 s), with an error.
- `Finding.MissingFacts` is never empty for `affected_exposure_unknown`. After a run-time error it names the fact that the failing part of the expression read, and `Notes` has the error.
- `Evaluate` always returns a finding on success, including `not_affected` and `not_applicable`. The caller lists only `Verdict.Listed()` verdicts and counts the rest.
- An error from `Evaluate` means the detection could not be evaluated on this target. The caller records it in `TargetReport.DetectionsFailed`. It is never treated as "not affected".
- `Lint` returns a nil detection when the bytes cannot be parsed. A detection is usable only when `model.HasErrors(issues)` is false. `Lint` runs the embedded tests (rule "a failing embedded test").
- `RunTests` uses `Options{}`. A test's unknown set is `test.unknown` plus `test.facts.unknown[].path`.
- `Lint` does not run the probe safe-check. See section 11 for the composed validator.

## 7. `internal/collect`

```go
type Transport interface {
    Kind() string                // model.TransportLocal, TransportRootfs, TransportSSH, TransportDocker
    ID() string                  // host, container name or rootfs path
    Live() bool                  // false for rootfs
    Run(ctx context.Context, argv []string, timeout time.Duration) (*CommandResult, error)
    ReadFile(ctx context.Context, path string, maxBytes int64) ([]byte, error)
    Stat(ctx context.Context, path string) (FileInfo, error)         // follows symlinks
    ReadDir(ctx context.Context, path string) ([]DirEntry, error)    // sorted by name
    ReadLink(ctx context.Context, path string) (string, error)
    Close() error
}
type CommandResult struct { Stdout, Stderr []byte; ExitCode int }
type FileInfo struct { Size int64; Mode fs.FileMode; IsDir bool }
type DirEntry struct { Name string; IsDir, IsSymlink bool }
type OpenOptions struct {
    SSHKeyFile, SSHKnownHostsFile string; SSHInsecureHostKey bool
    SSHSigner crypto.Signer             // a key the caller holds. Key file and agent are then not looked at
    SSHHostKey func(ctx context.Context, hostPort, keyType string, key []byte) error   // decides instead of known_hosts
    SSHHostKeyTypes []string            // key types to ask the server for, with SSHHostKey only
    Dial func(ctx context.Context, network, address string) (net.Conn, error)          // nil: a plain connection
    ConnectTimeout time.Duration; DockerPath string; Warn io.Writer
}

func Open(target string, opts OpenOptions) (Transport, error)   // local:, rootfs:/path, ssh://user@host[:port], docker:<container>
func CheckTarget(target string) error                           // form only, touches nothing
func Understands(target string) bool                            // the target starts like one of TargetForms
func RedactTarget(target string) string                         // without the user-info part, for messages
const TargetForms                                               // the accepted forms, for messages
func Collect(ctx context.Context, t Transport, reqs []model.FactRequest) (*model.Facts, error)
func Extend(ctx context.Context, t Transport, facts *model.Facts, reqs []model.FactRequest) error
func ValidateRequest(r model.FactRequest) error                 // implemented: wraps r.Validate()

var ErrOffline, ErrTooLarge, ErrCommandNotFound, ErrUnsupportedTarget
const DefaultCommandTimeout, DefaultMaxFileBytes, DefaultMaxOutputBytes   // 15 s, 1 MB, 8 MB
```

- `Run` takes an argv and never a shell string. A non-zero exit is a result, not an error.
- `ReadFile` over the cap fails with `ErrTooLarge` and returns no partial data.
- Missing files are reported with `fs.ErrNotExist`, missing permission with `fs.ErrPermission`.
- `Collect` validates every request before touching the target and fails on the first invalid one. It always collects `os` and `pkg`. Anything it cannot collect goes into `Facts.Unknown` and collection goes on.
- A binary rpm database is read by a second process of the same binary (`argv[0]` is `provaset-rpmdb-reader`, handled in an `init` function), one at a time, with a memory limit of 1 GB and 60 seconds. A crash there makes `pkg` unknown for one target.
- `Extend` adds facts to a document that `Collect` made from the same target. All `kv` requests belong in one call, because two formats for one path are only seen as a conflict inside a call.
- Offline, a product is absent when no known binary of it exists and unknown when one does (SPEC section 4).
- `SSHHostKey` runs before authentication. An error ends the connection before the server learns the user name or a key, and the error of `Open` wraps it. With it no host certificate is asked for, so the key is always a plain one. Together with `SSHInsecureHostKey` it is an error.
- `OpenOptions` can hold a private key through `SSHSigner`. Never print it.
- `http://` and `https://` targets are probe-only. `Open` rejects them with `ErrUnsupportedTarget`. The scan layer routes them to `probe.Run`.

## 8. `internal/content`

```go
type Validator  func(raw []byte) (*model.Detection, []model.Issue)    // eval.Lint fits
type SelfTester func(det *model.Detection) []model.TestResult         // eval.RunTests fits

type PullOptions struct {
    Source, TrustDir, StateDir string
    EngineVersion string             // "" means model.EngineVersion
    Validate      Validator          // required
    SelfTest      SelfTester         // nil means Validate already ran the tests
    MaxContentAge time.Duration      // 0 means stale content is used and flagged
    Now           func() time.Time   // nil means time.Now
    HTTPClient    *http.Client
}
type Set struct {
    Index *model.Index; Detections []*model.Detection; Raw map[string][]byte
    Skipped []model.SkippedDetection; Source, KeyID string
    Verified, Stale, LastKnownGood bool
}
func (*Set) Info(now time.Time) model.ContentInfo    // implemented: the report's content block
func (*Set) Revalidate(v Validator) error            // lint a set loaded without a validator
func (*Set) CheckAge(now time.Time, maxAge time.Duration) error   // MaxContentAge for a loaded set

type State struct { Active, LastKnownGood *SetStatus; LastAcceptedVersion int64 }
type SetStatus struct {
    ContentVersion int64; GeneratedAt, ExpiresAt, ActivatedAt time.Time
    Source, KeyID string; Detections int; Skipped []model.SkippedDetection; Stale bool
}

func Pull(ctx context.Context, opts PullOptions) (*Set, error)
func LoadActive(stateDir string) (*Set, error)
func LoadDir(dir string, allowUnsigned bool) (*Set, error)      // keys from <dir>/keys
func LoadDirTrusted(dir, trustDir string) (*Set, error)         // keys from the scanner's own directory
func CheckSource(source string) error                           // form only, fetches nothing
func Status(stateDir string) (*State, error)
func LoadTrust(dir string) ([]model.PublicKey, error)
func SignIndex(indexBytes []byte, key model.PrivateKey) (model.Signature, error)
func VerifyIndex(indexBytes, sigBytes []byte, trusted []model.PublicKey) (keyID string, err error)

const TokenEnv = "PROVASET_CONTENT_TOKEN"
const IndexFile, SignatureFile = "index.json", "index.json.sig"
var ErrVerification                    // matches every error below with errors.Is
var ErrMissingSignature, ErrUnknownKey, ErrBadSignature, ErrInvalidIndex, ErrRollback,
    ErrEngineTooOld, ErrExpired, ErrTooLarge, ErrNoTrustedKeys
var ErrNoContent                       // nothing pulled yet; not a verification failure
var ErrActivation                      // the set verified and could not be stored. Pull then also returns the set that stays active
```

- `VerifyIndex` parses only the signature file. It runs before anything parses the index.
- A failing detection is skipped and listed in `Set.Skipped`. It never aborts a pull.
- `errors.Is(err, content.ErrVerification)` maps to exit code `model.ExitContent`.
- `LoadActive` and `LoadDir` take no validator, as specified. They check hashes and decode strictly. Call `set.Revalidate(validator)` to lint what they loaded.
- `state.json` holds the last accepted version and the digest of its index (`last_accepted_index`). A state directory from before that field takes the digest from its active set.
- The token from `PROVASET_CONTENT_TOKEN` is sent only to the source host and is never written to state, reports or logs.

## 9. `internal/probe`

```go
type Options struct {
    Compare    model.CompareFunc   // pass vercmp.Compare
    HTTPClient *http.Client
    Timeout    time.Duration       // 0 means 10 s
    UserAgent  string              // "" means "provaset/<engine version>"
    InsecureTLS bool               // lab option, noted on every finding it produced
    Warn        io.Writer          // one line per Run while InsecureTLS is in effect. scan warns once itself
}
type Issue = model.Issue

func Run(ctx context.Context, baseURL string, det *model.Detection, opts Options) ([]model.Finding, error)
func Ask(ctx context.Context, baseURL string, det *model.Detection, opts Options) (Answer, error)
type Answer struct {
    Findings []model.Finding   // the result of Run
    Outside  *Reading          // every probe read a version and all are outside the affected range
}
type Reading struct { Version string; Evidence []model.FactValue }
func Lint(det *model.Detection) []Issue
func CheckTarget(baseURL string) error              // form only, sends nothing
var ErrUnsafe, ErrTarget, ErrOptions, ErrUnreachable, ErrInconclusive
const MaxProbesPerDetection, MaxPathLen, MaxQueryLen = 3, 200, 100
```

- A match yields a finding with verdict `potential`, basis and confidence `remote_banner`.
- A version outside the affected range yields no finding. A probe never yields `not_affected`.
- `Ask` says why there is no finding. `Outside` is nil when a header is missing, does not match or cannot be compared, so a server that hides its banner is not taken for a fixed one.
- `Run` refuses a detection whose probes fail `Lint`, before sending anything.

## 10. `internal/report`

```go
func WriteJSON(w io.Writer, r *model.Report) error    // calls r.Normalize(); output validates against report.schema.json
func WriteTable(w io.Writer, r *model.Report) error
func EncodeJSON(w io.Writer, v any) error             // indented JSON for any value, control and format characters escaped
func ExitCode(r *model.Report) int                    // ExitFindings, else ExitError for a failed target, else ExitOK
```

- The table names every failed target twice: in its own block and in a `not scanned:` line at the end. It marks findings of unreviewed detections with `NO` in the REVIEWED column.
- The golden files under `testdata` are the reviewed look of the table. `go test ./internal/report -run TestWriteTableGolden -update` rewrites them.

## 11. `internal/scan` and `cmd/provaset`

```go
type Options struct {
    Strict           bool
    Concurrency      int                  // 0 means 4
    TargetTimeout    time.Duration        // 0 means 15 minutes
    Open             collect.OpenOptions  // Open.Warn is ignored, Warn is used
    ProbeInsecureTLS bool
    HTTPClient       *http.Client         // sends the probes. nil: the client of package probe
    OnResult         func(target string, r Result)   // every loaded detection of every target that could be scanned
    OnStep           func(target string, s Step)     // StepRead, StepCheck: for somebody who watches
    Warn             io.Writer            // one line per warning, safe for concurrent targets
    Now              func() time.Time
}
type Result struct {
    DetectionID string
    Finding     *model.Finding            // with any verdict, not_affected and not_applicable too. nil: not evaluated here
    Reason      string                    // why Finding is nil
}

func Run(ctx context.Context, set *content.Set, targets []string, opts Options) (*model.Report, error)
func Facts(ctx context.Context, target string, dets []*model.Detection, opts Options) (*model.Facts, error)
func Unread(ctx context.Context, dets []*model.Detection, facts *model.Facts, strict bool) (needed, affected []string)
                                                                 // what the unknown facts of Facts mean for a scan of the same target
func Validate(raw []byte) (*model.Detection, []model.Issue)      // eval.Lint plus probe.Lint, a content.Validator
func CheckTarget(target string) error                            // every target form, wraps ErrTarget
func Version() string
var ErrTarget
```

How the parts are wired:

```go
set, err := content.Pull(ctx, content.PullOptions{Source: src, TrustDir: trust, StateDir: state,
    Validate: scan.Validate, SelfTest: eval.RunTests})          // provaset content pull, provaset run
set, err := content.LoadActive(state)                           // provaset scan --state
err = set.Revalidate(scan.Validate)                             // loading does not lint
rep, err := scan.Run(ctx, set, targets, scan.Options{Strict: flagStrict, Warn: os.Stderr})
report.WriteJSON(w, rep)
os.Exit(report.ExitCode(rep))
```

Inside `Run`, for each target that is not http or https:

1. `collect.Open`, then `collect.Collect` with no requests: `os` and `pkg`.
2. `collect.Extend` with the product requests that `eval.Need` returns.
3. `collect.Extend` with what `eval.Need` returns now: the requests of the detections that are affected by version.
4. `eval.Evaluate` for every detection, with `Strict` and `ContentExpired` set when the content is stale at that moment.

For an http or https target it calls `probe.Run` for every detection that has probes. It stops after the first detection when the target never answered, and after two in a row that got no answer later on.

- `Run` returns an error only when there is nothing to report: no set, no target, a target of an unknown form, a cancelled context. A target that fails is a `TargetReport` with `Error` set. A panic in a transport, a detection or a probe is contained in the same way.
- `cmd/provaset` holds one file per group of commands. `app` carries the output streams and the clock, so tests run command lines in the test process. `service` is the `run` loop with its clock, wait, jitter, pull and scan as fields, so tests drive it without waiting.

## 12. Decisions made where the SPEC was silent

Each of these is also listed in the foundation's hand-over as a spec issue. They are the smallest choices that made the formats concrete. Change them through `SPEC.md`.

1. **`not_applicable` is a verdict value.** `Evaluate` returns a finding with verdict `not_applicable` and basis `not_installed` instead of nil, so the summary can count it. It is never listed.
2. **Basis is an enum** (section 4.2), one code per row of the verdict table.
3. **Severity labels and priorities share one scale:** `critical`, `high`, `medium`, `low`, `info`, `unknown`. Lowering goes one step down and stops at `info`. `unknown` is not lowered.
4. **`PkgFact.source_version`** was added. Distribution trackers give fixed versions for source packages. A row with `package_kind: source` compares `source_version` when it is set, otherwise `version`.
5. **Row release matching** is `model.ReleaseMatches`: equal, or the target's `VERSION_ID` continues the row release after a dot.
6. **More canonical unknown paths:** `os`, `nginx.version` and `nginx.modules`, next to the SPEC list. The nginx parts are needed because an offline rootfs knows the directives and not the version.
7. **A fact group that is absent and not listed as unknown is unknown** when an expression reads it. So is an expression that fails at run time (for example a missing key): its missing fact is the one the failing part read. Neither is ever false.
8. **Names are stricter than the base parameter regex.** Unit, process and product names and sysctl keys contain no `/` and no `..`, and start with a letter, digit or underscore, so they cannot be read as a command option or leave `/proc/sys`.
9. **Paths must be clean** (no `//`, no `/./`, no trailing slash) and `..` is rejected anywhere in the string. The deny list also covers `/etc/shadow-` and `/etc/gshadow-`.
10. **Product names are a closed list:** `nginx`, `openssh`, `httpd`. A product row must name one, and needs a matching `{"fact":"product","name":...}` in `requires` because only `os` and `pkg` are collected without a request.
11. **`sshd` values are strings.** A keyword that appears more than once keeps all its values joined by one space.
12. **`pkg` has one entry per binary name.** When several instances are installed the collector keeps the lowest version.
13. **`kv` sections.** In format `equals` a key in a section is also recorded as `section.key`. A plain key set in more than one section holds the token `KVAmbiguous`, which `eval` turns into a run-time error when it is read.
14. **Two `kv` requests for one path with different formats** make `kv.<path>` unknown, because facts are keyed by path alone.
15. **A missing `kv` file is a known empty map.** A file that exists and cannot be read is unknown.
16. **Test expectations may also assert** `basis`, `priority` and `missing_facts`. Only `verdict` is mandatory. `potential` cannot be expected by an embedded test.
17. **`exposure` may be absent or null.** `requires` is required and may be empty.
18. **Private key file format:** `{"key_id", "algorithm": "ed25519", "private_key": "<base64 of the 32 byte seed>"}`. `PROVAFORGE_SIGNING_KEY` holds that same JSON. `make dev-keys` writes one under `.dev-keys/`.
19. **Probe `match.version_group` is optional** and `affected` requires it. Without `affected`, any match is a finding.
20. **`provenance.authored_by`** is `human`, `pipeline` or `ai-assisted`. Reference kinds are `advisory`, `cve`, `tracker`, `vendor`, `patch`, `article`, `other`.
21. **Exit code 1 means exposed or potential findings exist**, also when a target failed. Without such a finding a failed target gives 2. `affected_exposure_unknown` and `version_unknown` alone exit 0. They are always listed in the report.
22. **Schema `$id`s use `https://provaset.example/schema/`.** The host is reserved and is never fetched.
23. **The SPEC examples contain two placeholders that cannot match a pattern:** `<hex>` for a digest and `"url": "..."` in the mitigation evidence. The tests replace them and nothing else.
24. **A target about which nothing could be learned is a failed target.** No distribution, no package list and no product means an empty mount point or a broken connection, and exit code 0 would call that clean. The same goes for an http target when the content has no probe.
25. **Facts are collected in stages** (section 11). A detection that is not affected by version causes no reads beyond `os`, `pkg` and the products its rows need. A test compares the findings with those of a full collection.
26. **`provaset scan --allow-unsigned`** makes `LoadDir(dir, true)` reachable for development. `provaset run` has no such setting.
27. **`provaset lint` and `provaset test` exit 1** for a detection that fails and 2 for a file that cannot be read. A file whose name is not `<id>.json` gets a lint warning.
28. **The time between two pulls or rounds counts from the end of the first.** A round that takes longer than its interval therefore never leads to rounds without a pause.

## 13. Test helpers

`internal/spectest` (import in tests only):

```go
func RepoRoot(t testing.TB) string
func Examples(t testing.TB) map[string][]byte      // spectest.Detection, Facts, Probe, Index: the json blocks of SPEC.md
func Example(t testing.TB, kind string) []byte
func Cases(t testing.TB) []Case                    // schema/testdata/cases.json
func CasesFor(t testing.TB, suffix string) []Case  // for example "#/$defs/fact_request"
func Fixtures(t testing.TB) []Fixture              // schema/testdata/valid and invalid
func ValidFixtures(t testing.TB, kind string) []Fixture
func JSONEqual(a, b []byte) (equal bool, diff string)
func StripNulls(data []byte) ([]byte, error)
```

Useful starting points: `schema/testdata/valid/detection.full.json` (rows for deb, rpm, apk and product, exposure, a mitigation, a probe, four tests), `facts.full.json`, `facts.offline.json` (a rootfs with partial unknowns) and `report.example.json`.

## 14. Make targets

`make help` lists them. The ones for Go work: `build`, `test`, `vet` (with a gofmt check), `schema-check`, `lint-content`, `lint-examples`, `dev-keys`. `content-release-index` builds the next index without signing it, `lock` renews the pinned Python packages of the workflows. `content-release-dev` signs a copy of the detections in `dist/content`. `e2e` does that too and then runs the lab over all fixtures. `demo` runs the signed content loop and the pipeline loop (`docs/DEMO.md`). Only `clean` deletes anything: the built binary and `dist/`.
