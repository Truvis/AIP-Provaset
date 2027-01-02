# provaset internal API (v0.1)

This file lists the exported Go API each package provides, the shared types, and the decisions the foundation made where `docs/SPEC.md` left a gap. `SPEC.md` stays the contract for formats and behaviour. This file is the contract between packages.

`internal/apicheck` pins every signature below at compile time. If you change one, change this file, `internal/apicheck/apicheck_test.go` and every caller in the same commit.

## 1. Rules

- Go module path `provaset`, Go 1.27. All third-party modules are already in `go.mod` (see `docs/THIRD_PARTY.md`). You should not need `go get`.
- Exported signatures use only `model` types and standard library types.
- Packages do not import each other. The exceptions: everything may import `internal/model` and `schema`, `internal/eval` imports `internal/vercmp` and `internal/kernels`, `internal/rows` imports the same two, `internal/kernels` imports `internal/vercmp`, `internal/collect` imports `internal/kernels`, `internal/content` imports `internal/rows`, `internal/report` imports `internal/vercmp`, and `internal/scan` imports everything. Tests may import anything.
- Run `go build ./... && go vet ./... && go test ./...` before you hand over.

## 2. Packages

Every package below is written and tested on its own. Status of the whole, on 25 December 2026: `make e2e` passes on 14 fixtures in all four modes and on 11 with version rows and settings, and `make demo` passes. `docs/LIMITS.md` section 7 lists what is known not to work.

| Package | What it does |
| --- | --- |
| `schema` | Six schemas, `Validate`, fixtures, Go and Python checks |
| `internal/model` | Types, enums, catalogue rules, helpers |
| `internal/vercmp` | Version comparison |
| `internal/eval` | CEL, three-valued evaluation, verdicts, lint, embedded tests, request planning |
| `internal/collect` | Transports and fact collectors. All four transports are run by the lab, `local:` by its unit tests and by hand only |
| `internal/content` | Content sources, verification, state |
| `internal/rows` | Bundles of feed data: reading, lookup, decision for one host (section 8.1) |
| `internal/makers` | Rows about systems, programs and libraries: reading and the decision for one version (section 8.2) |
| `internal/scheme` | Comparison of their versions (section 8.2) |
| `internal/windows`, `internal/document` | Windows: rows, the rule for a build, and the file that a machine records about itself |
| `internal/device` | The ways of asking a device for its version. A table without an entry yet (section 8.2) |
| `internal/kernels` | Which packages hold a kernel, under which name the feeds know it, which one runs (section 8.1) |
| `internal/kernelparts` | In which part of the kernel each flaw is: reading the file of the content, and the answer for one machine (section 8.3) |
| `internal/inuse` | What a machine does with the thing that a flaw is in, and the list of what it runs and has (section 8.3) |
| `internal/probe` | HTTP fingerprints and their safe-check |
| `internal/realtest`, `internal/realtest/ask` | Real tests: form, lint and rule, and the steps that are sent (docs/REAL_TESTS.md) |
| `internal/policy` | The rules for which function is on for which machine |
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
const DetectionID, IndexID, FactsID, ReportID, BundleID, CatalogueID, IntelID   // schema $ids
const SignatureRef, PublicKeyRef, PrivateKeyRef                // IndexID + "#/$defs/..."
const FactRequestRef, ProbeRef, FindingRef
const RowsHeaderRef, RowsLineRef, MetaHeaderRef, MetaLineRef, SignalsRef   // BundleID + "#/$defs/..."

var Detection, Index, Facts, Report, Bundle, Catalogue, Intel []byte   // embedded schema files
func All() map[string][]byte                                    // by $id

func Validate(ref string, doc []byte) error                     // nil, *schema.Error, or a parse/compile error
func Compiled(ref string) (*jsonschema.Schema, error)           // cached, never loads from disk or network
type Error struct { SchemaRef string; Violations []Violation }  // sorted by Path
type Violation struct { Path, Message string }                  // Path is a JSON Pointer
```

The schemas refer to each other by relative `$ref`, so all of them must be registered before any is compiled. `Validate` does that. In Python:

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

`bundle.schema.json` describes the lines inside bundle files. The engine reads them with its own strict parser, because a schema check per line would take longer than the rest of the load. Tests hold the two together.

What they leave to the lint (`eval.Lint`): CEL type-check and cost, variables without a matching `requires`, mandatory test coverage, the embedded tests, unique row and mitigation ids. The lint still reports `may_lower` and missing evidence under their own codes even though the schema rejects them first.

Fixtures for your own tests: `schema/testdata/valid/*.json`, `schema/testdata/invalid/*.json` and `schema/testdata/cases.json`. The detections in them are synthetic (`PROVASET-TEST-*`, example.com) and describe no real vulnerability.

## 4. `internal/model`

### 4.1 JSON conventions

- A nullable string in the SPEC (`"fixed": null`) is a plain Go `string`. Null and absent both decode to `""`, and `""` is left out when encoding.
- Optional slices and maps use `omitzero`: nil is left out, empty non-nil is written as `[]` or `{}`. In `Facts` this carries meaning: nil is "not collected", empty is "collected, nothing there".
- Required slices have no omit tag. Call `Normalize()` on a `Report`, `Finding`, `Facts` or `Index` before encoding so nil slices become `[]` and not `null`.
- Timestamps are `time.Time` (RFC 3339). Optional ones use `omitzero`.
- `model.DecodeStrict(data, &v)` rejects unknown fields, a name that stands twice in one object, and trailing data. `model.ParseDetection(data)` is the strict decode of a detection.

### 4.2 Constants and enums

```go
const SchemaVersion = "1.0"              // of detections
const IndexSchema10, IndexSchema11, IndexSchema12, IndexSchema13, IndexSchema14 = "1.0", "1.1", "1.2", "1.3", "1.4"
const IndexSchema15, IndexSchema16 = "1.5", "1.6"   // the parts of the kernel, and what flaws take
const ReportSchemaVersion = "1.7"
const EngineVersion = "0.7.0"
const IndexMinEngine11 = "0.2.0"         // lowest min_engine of an index of version 1.1
const IndexMinEngine12 = "0.3.0"         // and of version 1.2
const IndexMinEngine13, IndexMinEngine14 = "0.5.0", "0.5.0"
const MaxIndexBytes, MaxSignatureBytes, MaxDetectionBytes      // 5 MB, 16 KB, 256 KB
const MaxBundleBytes, MaxBundleRawBytes, MaxBundlesRawBytes    // 32 MB packed, 64 MB unpacked, 512 MB all together
const MaxIntelBytes                                            // 4 MB, links to threat reports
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
                           // BasisMitigationApplied, BasisExposureUnknown, BasisNotInstalled, BasisRemoteBanner, BasisPlatformEOL,
                           // BasisUndetermined, BasisRetired, BasisTriedOpen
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

Probe findings use verdict `potential`, basis `remote_banner`, confidence `remote_banner`. The finding for a release without support has verdict `exposed`, basis `platform_eol`. A CVE about which a feed names an installed package and gives no answer has verdict `version_unknown`, basis `undetermined`.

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
type PkgFact     struct { Version, Source, SourceVersion, Manager, Arch, Module, Vendor string }
const NoVendor                                                             // "(none)": the package names nobody, although packages of the distribution do
type UnitFact    struct { Enabled, Active *bool }           // nil field = unknown, listed in Unknown
type Listener    struct { Proto, Address string; Port int; Process string }
type NginxFact   struct { Version string; Modules []string; Directives []NginxDirective }
type NginxDirective struct { Name string; Args []string; Context string; Block int; Blocks []int }   // Context "http/server", "main" at top level
const KVAmbiguous                                                          // the token of a kv key that several sections set
type FileFact    struct { Exists bool; Mode string; Size int64 }           // Mode "0644"
type ProcFact    struct { Running bool }
type ProductFact struct { Version string }
type KernelFact  struct { Release, Package, PackageVersion string; NewerInstalled *bool; Installed []KernelImage; LivePatches []string; Args map[string][]string }
type KernelImage struct { Package, Version, Vendor string }                // every kernel of an rpm system, which keeps several under one name
type KmodFact    struct { Loaded, Builtin, Available, Blocked, Blacklisted *bool }   // Field(name) *bool; KmodFields() []string
type Setting     struct { Value string; Args []string; Context string; Block int; Blocks []int; Redacted bool }
type Settings    map[string][]Setting                                      // by asked key; empty list = not set, no entry = not asked for
type HTTPDFact   struct { Config, Version string; Modules []string; Directives Settings }   // Config: the main file that was read, not for expressions
type PHPFact     struct { SAPIs []PHPSAPI }
type PHPSAPI     struct { Name, Pool, Version, Config string; Settings Settings }
// Facts.Ini, Directives, XMLConf, JSONConf and YAMLConf are map[string]Settings by path.
func (*Facts) ConfByFact(fact string) map[string]Settings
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
func ParseUnknownPath(p string) (UnknownRef, bool)       // UnknownRef{Fact, Param, Field, Key}
const UnknownKernel, UnknownKernelRelease, UnknownKernelPackage, UnknownKernelVersion, UnknownKernelNewer, UnknownKernelArgs
const UnknownHTTPD, UnknownHTTPDVersion, UnknownHTTPDModules, UnknownPHP
func UnknownKmod(name, field), UnknownConf(fact, path), UnknownConfKey(fact, path, key), UnknownHTTPDDirective(name) string

// the closed catalogue
const FactOS, FactPkg, FactUnit, FactListeners, FactSSHD, FactNginx, FactKV, FactFile, FactSysctl, FactProc, FactProduct,
      FactKernel, FactKmod, FactIni, FactDirectives, FactHTTPD, FactXMLConf, FactPHP, FactJSONConf, FactYAMLConf
func FactNames() []string            // all groups
func RequestableFacts() []string     // everything except os and pkg
const KVSpace, KVEquals
const ProductNginx, ProductOpenSSH, ProductHTTPD, ProductTomcat     // "nginx", "openssh", "httpd", "tomcat"
func FormatsOf(fact string) []string                 // the closed format list of a fact
func UsesKeys(fact string) bool                      // whether a request must name settings
func XMLKeys(format string) (keys []string, paramPrefix string)
func KernelArgs() []string; func IsKernelArg(name string) bool
func SecretSetting(key string) bool                  // a setting whose value is never collected
func KnownProducts() []string
func IsKnownProduct(name string) bool
func AllowedPathPrefixes() []string

type FactRequest struct { Fact, Name, Path, Format, Key string; Keys KeyList }   // comparable
type KeyList string                          // a JSON list of strings; Keys(...), List(), Has(key), Merge(other)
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
    Module string                        // rpm rows only: the module stream, "name:stream"
    Introduced, Fixed string; Status RowStatus; Source RowSource
}
type RowSource  struct { Name, URL, Licence string }
type Quote      struct { Quote, URL string }
type Condition  struct { Expr, Description, Met, NotMet string; Origin Origin; Evidence []Quote }
type Mitigation struct { ID string; Condition; Setting, File, SideEffect string }  // Condition is embedded, JSON is flat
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
func (*Detection) CVEs() []string                                        // the CVEs it answers for: its id and its aliases, as far as they are CVE ids
func (*Detection) OtherCVEs() []string                                   // the same without its id
func ParseDetection(data []byte) (*Detection, error)
func DecodeStrict(data []byte, v any) error
```

### 4.5 Index and keys

```go
type Index struct {
    SchemaVersion string; ContentVersion int64; GeneratedAt, ExpiresAt time.Time
    MinEngine string; Entries []IndexEntry; Revoked []string
    Bundles []Bundle; RevokedRows []RevokedRow; Platforms []PlatformSupport   // schema version 1.1
    Withdrawn []Withdrawn                                                     // schema version 1.2
}
type Withdrawn struct { ID, Reason string }                      // nothing is reported under the id. Revoked takes back our own detection only
type BundleKind string                                           // BundleRows, BundleMeta, BundleSignals, BundleIntel (schema version 1.3)
type Bundle struct {
    Path string; Kind BundleKind; SHA256 string; Size, RawSize int64; Records int
    Distro, Release string; Complete *bool; Year string
    Feed string; FeedTime time.Time; URL, Licence string; Batch *BatchApproval
}
type BatchApproval   struct { ApprovedBy, ReportSHA256 string }
type RevokedRow      struct { ID, Distro, Release, Package, Module string }
type PlatformSupport struct { Distro, Release, EndOfSupport, URL string }   // EndOfSupport is YYYY-MM-DD
func BundlePath(b Bundle) string                                 // the only path the index may list for it
func BundleURL(url, id string) string                            // puts the CVE id into "{id}"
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
    ID string; Kind FindingKind; Aliases []string   // the other CVEs that a detection answers for
    Title string; Verdict Verdict; Basis Basis; Confidence Confidence
    Severity Severity; Priority Level; Lowering string; Tier Tier; KEV, Reviewed bool
    Review string                    // feed data: who approved the batch, or that nobody did
    Exploited *Exploited             // the entry in the CISA catalogue
    ThreatReports []ThreatReport     // published reports that prove the exploitation. They do not set KEV
    MatchedRow *Row; Package, InstalledVersion, FixedVersion string
    Affected []AffectedPackage       // every affected package, to group findings by update
    NoStatement bool                 // not in the JSON: version_unknown only because no row is for the release
    Undecided []string               // not in the JSON: the source packages that kept the answer at version_unknown
    Evidence []FactValue; MissingFacts []string
    MitigationsApplied, Notes []string; References []Reference
    InUse *Use                       // SPEC 5.4. Nil: the finding is about nothing installed, or nobody looked
    Applies *Applies                 // SPEC 5.6: Answer, Why, Takes. Nil: no scan has asked. AnswerOf() is "not checked" then
    Tried []TriedDoor                // real tests that answer for it (SPEC 7.8). The details stand in TargetReport.Tried
    Automatic *Automatic             // what a detection says that no person has read (SPEC 7.7). It can only add
}
// The one place that makes the answer to "Does it apply here?". Whoever knows a condition fills in a Taken.
func Decide(takes []Taken) (a Answer, by int)
type Taken struct { State ConditionState; Proven bool; Word Answer; Answered Trial }
type FindingKind string              // FindingDetection, FindingRows, FindingPlatform
const PlatformEOLID = "PLATFORM-EOL"
type AffectedPackage struct { Source string; Ecosystem Ecosystem; Module, Package, InstalledVersion, FixedVersion, Subscription string; InstalledIsHigher bool }
type Exploited struct { Added, Due string; Ransomware bool }
type ThreatReport struct {
    Publisher, Report, Title, URL string
    Activity string                  // ActivityExploited or ActivityObserved
    LastReported, AsOf string        // LastReported is a day, a month or ""
    Proofs []string
    LinkedBy string                  // LinkedByRule or LinkedByPerson
    ConfirmedBy, ConfirmedOn string; ReadAt time.Time
}
func (ThreatReport) Statement() string   // "Exploited in the wild, latest activity in the report 2 November 2026, as of 24 December 2026. TRUV.IS TT-20261021-129"
func (*Finding) KnownExploited() bool    // anybody says so. For the order of work
type FactValue struct { Path string; Value any }
type Counts struct { Exposed, Potential, AffectedExposureUnknown, AffectedNotExposed, VersionUnknown, NotAffected, NotApplicable int }
type SkippedDetection struct { ID, Path, Reason string }
type ContentInfo struct {
    ContentVersion int64; GeneratedAt, ExpiresAt time.Time; AgeSeconds *int64
    Verified, Stale bool; Source, KeyID string
    DetectionsLoaded int; DetectionsSkipped []SkippedDetection
    Bundles []BundleInfo
}
type BundleStatus string             // BundleCurrent, BundleLastGood, BundleMissing
type BundleInfo struct {
    Path string; Kind BundleKind; Status BundleStatus; Reason string
    Distro, Release string; Complete *bool; Year string
    Feed string; FeedTime time.Time; URL, Licence, ApprovedBy string
    Records, Rows int; Skipped []SkippedLine
}
type SkippedLine struct { Line int; Name, Reason string }
type NotChecked  struct { Package, Reason string }
type RowData struct {
    Files []string; Packages, CVEsAffected, CVEsUndetermined, CVEsNotAffected, CVEsWithoutRow int; NotChecked []NotChecked
}
type FactsSummary struct { OS *OSFact; Packages int; Facts []string; Unknown int; CollectedAt time.Time }
type TargetReport struct {
    Target, ID, Transport, Error string; FactsSummary *FactsSummary
    Unknown []UnknownFact; Findings []Finding; Counts Counts
    DetectionsEvaluated int; DetectionsFailed []SkippedDetection
    DetectionsWithoutProbe int       // http targets only. The three add up to the detections loaded
    RowData *RowData                 // what version rows said. Nil for http targets
    Containers *Containers           // containers that were noticed and not looked into. Nil for rootfs: and http targets
    Incomplete []string              // why the version checks do not cover everything, in sentences
    ToFix []ToFix                    // what somebody does about the findings, in this order (SPEC 5.5)
    Conditions []ConditionRead       // what the flaws take and what this machine says about it (SPEC 5.6)
    Inventory *Inventory             // what runs, what listens, the kernel and every package. Nil when nothing was read
}
type Use struct { State UseState; How UseHow; Part string }     // StateOf works on nil: UseNotKnown
type UseState string                 // UseNow, UseNotKnown, UseOnDisk, UseBlocked, UseNotInstalled, UseNotBuilt: UseStates()
type UseCounts struct { InUse, NotKnown, OnDisk, Blocked, NotInstalled, NotBuilt int }   // Add, Get, Set, Merge, Total, Counting
type Applies struct { Answer Answer; Why string; Takes [][]string; Needs string }   // Finding.Applies. AnswerOf works on nil: AnswerNotChecked
type Answer string                   // AnswerYes, AnswerNotChecked, AnswerOnlyIf, AnswerProtected, AnswerNotInUse: Answers(). Counts, Rank, Word, Or
type AnswerCounts struct { Yes, NotChecked, OnlyIf, Protected, NotInUse int }   // Add, Get, Set, Merge, Total, Counting
type ConditionRead struct { ID, Shape, Asks, Read string; State ConditionState; Means string; Proven bool; ShutBy, Keep string; Flaws int }   // Setting
type ConditionState string           // ConditionThere, ConditionNotThere, ConditionNotRead, ConditionPerson. Mark
type Reading struct { Values []string; Unread, Shown string }   // Facts.Readings, by applies.Ask.Reading
type ShutBy struct { Do, Condition string; Flaws int }          // a step that shuts flaws out
type ToFix struct {
    Kind ToFixKind; Possible bool; Package, Module, Installed, Place string; Kernel bool; Version, FixedVersion string; FixedVersions []string
    Subscription string; InstalledIsHigher bool; Title string
    Severity, Highest Level; Counts bool; Answer Answer; Why string; Flaws int; Applies AnswerCounts; Use UseCounts
    Attacked int; AttackedApplies AnswerCounts; AttackedUse UseCounts; AttackedIDs, First []string; ShutBy []ShutBy
    Programs []string; Reach Reach; Restart ToFixStart
}
type Inventory struct { Complete bool; Programs []RunningProgram; Ports []OpenPort; Kernel *KernelPartsFact; Packages []InventoryPackage; NotKnown []string }
type Containers struct { Count int; Engines []ContainerEngine; Unknown string }   // Open, Short, Gap, Reason, Text. All work on nil
type ContainerEngine struct { Name string; Count int }                            // EngineDocker, ... EngineNotKnown: ContainerEngines()
const RunningContainers              // the entry of RowData.NotChecked that stands for them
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

### 5.1 `internal/origin`

Can an installed build come from the release that a row is about? `eval` asks it for the rows of single detections and `rows` for those of the feeds. SPEC section 5.2 has the rules.

```go
type Package struct { Ecosystem model.Ecosystem; Name, Source, Version, Compared, Vendor string }
func Of(eco model.Ecosystem, name string, fact model.PkgFact) Package
type Release struct { Name string; Versions []string; All bool }           // what one release has published of the package
type World struct { Distro string; Releases []Release }
func (World) Origin(p Package, release string, r Release) Origin
type Origin struct { Kind Kind; Home, Why string; Vendor bool }            // Kind: Open, Own, Elsewhere, Foreign
type Claim struct { Release Release; State State; Bound string; Before bool; Row *model.Row }
func (World) Holds(p Package, c Claim, o Origin) bool                      // "not affected" is shown
func (World) Judge(p Package, release string, here Claim, others []Claim) Answer
type Answer struct { State State; By int; Why string; Vendor bool }        // State: Undetermined, Clean, Affected
func Upstream(fact model.PkgFact) string                                   // 1.28.0 for 1.28.0-1~bookworm
func WithoutBackport(version string) string                                // 3.7-3 for 3.7-3~bpo12+1
func Backport(version string) bool                                         // from the backports archive
func Later(a, b string) bool                                               // of two releases
func Developing(name string) bool                                          // sid, edge
func Title(distro, release string) string                                  // for people
```

- Without `Versions` in any release, only the version itself is evidence: its marks, its epoch and its distance from the bound.
- `Judge` never turns "nobody can tell" into `Clean`. `Why` is a sentence for the report, without a full stop.
- `Before` marks a claim that rests on the first affected version: the build is older than the flaw.

## 6. `internal/eval`

```go
type Options struct {
    Strict         bool                // --strict, or forced by stale content
    ContentExpired bool                // content older than its expiry
    Compare        model.CompareFunc   // nil means vercmp.Compare
    Feeds          Feeds               // the version rows of the content, nil without any. *rows.Data fits
    Trace          *model.Tracer       // the log: rows, conditions and the verdict. The finding is the same without it
}
type Feeds interface {
    Known(distro, source string) []origin.Release                                       // versions that the releases have published
    Claims(id, distro string, p origin.Package, module string) []origin.Claim           // what their rows say about one build
}
type Issue = model.Issue
type TestResult = model.TestResult

func Evaluate(det *model.Detection, facts *model.Facts, opts Options) (*model.Finding, error)
func EvaluateContext(ctx context.Context, det *model.Detection, facts *model.Facts, opts Options) (*model.Finding, error)
func Lint(raw []byte) (*model.Detection, []Issue)
func RunTests(det *model.Detection) []TestResult
func Need(det *model.Detection, facts *model.Facts, opts Options) []model.FactRequest
func Decides(det *model.Detection, facts *model.Facts, opts Options) map[string]bool   // installed source packages it decides about
type Orphan struct { Program, Name string; Removed bool }
func Orphans(det *model.Detection, facts *model.Facts, opts Options) []Orphan          // programs that still run after their package was removed
```

- `Need` returns the entries of `det.Requires` that can still change the result, given the facts so far: the products that the rows cannot be decided without, or, when the rows say "affected", the whole list, or nothing. A scan uses it to leave alone what no verdict depends on.
- `EvaluateContext` stops when the context ends or after `MaxEvalTime` (10 s), with an error.
- `Finding.MissingFacts` is never empty for `affected_exposure_unknown`. After a run-time error it names the fact that the failing part of the expression read, and `Notes` has the error.
- `Evaluate` always returns a finding on success, including `not_affected` and `not_applicable`. The caller lists only `Verdict.Listed()` verdicts and counts the rest.
- An error from `Evaluate` means the detection could not be evaluated on this target. The caller records it in `TargetReport.DetectionsFailed`. It is never treated as "not affected".
- `Lint` returns a nil detection when the bytes cannot be parsed. A detection is usable only when `model.HasErrors(issues)` is false. `Lint` runs the embedded tests (rule "a failing embedded test").
- `RunTests` uses `Options{}`, so also without `Feeds`: a test of a detection must not depend on the content around it. A test's unknown set is `test.unknown` plus `test.facts.unknown[].path`.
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
    Trace *model.Tracer; SSHKeyName string   // the log: connection, commands, files, facts. The name of the key for it
}

func Open(target string, opts OpenOptions) (Transport, error)   // local:, rootfs:/path, ssh://user@host[:port], docker:<container>
func CheckTarget(target string) error                           // form only, touches nothing
func Understands(target string) bool                            // the target starts like one of TargetForms
func RedactTarget(target string) string                         // without the user-info part, for messages
const TargetForms                                               // the accepted forms, for messages
func Collect(ctx context.Context, t Transport, reqs []model.FactRequest) (*model.Facts, error)
func Extend(ctx context.Context, t Transport, facts *model.Facts, reqs []model.FactRequest) error
func Last(ctx context.Context, t Transport, facts *model.Facts, reqs []model.FactRequest) (*model.Containers, error)   // Extend for the last questions, and which containers run
func ValidateRequest(r model.FactRequest) error                 // implemented: wraps r.Validate()
func Running(ctx context.Context, t Transport, facts *model.Facts, wanted []string) *model.RunningFact       // what runs, and what is known about the packages in wanted. Nil offline. Never an error: see NotKnown
func KernelParts(ctx context.Context, t Transport, facts *model.Facts, missing func(*kernelparts.Machine) bool) (*kernelparts.Machine, *model.KernelPartsFact)
func KernelOf(ctx context.Context, t Transport, facts *model.Facts) *model.KernelPartsFact  // one command, for a kernel without flaws and for a container
func Lost(t Transport) error                                    // ErrConnectionLost when the connection has ended by itself

var ErrOffline, ErrTooLarge, ErrCommandNotFound, ErrUnsupportedTarget
const DefaultCommandTimeout, DefaultMaxFileBytes, DefaultMaxOutputBytes   // 15 s, 1 MB, 8 MB
```

- `Run` takes an argv and never a shell string. A non-zero exit is a result, not an error.
- `Last` ends a scan. It reads the group of each process, for the report alone (SPEC 5.1.1). What it cannot read, or not within a minute, is `Containers.Unknown` and no error. A connection that ends is an error, as at any other command.
- `ReadFile` over the cap fails with `ErrTooLarge` and returns no partial data.
- Missing files are reported with `fs.ErrNotExist`, missing permission with `fs.ErrPermission`.
- `Collect` validates every request before touching the target and fails on the first invalid one. It always collects `os` and `pkg`. Anything it cannot collect goes into `Facts.Unknown` and collection goes on.
- A binary rpm database is read by a second process of the same binary (`argv[0]` is `provaset-rpmdb-reader`, handled in an `init` function), one at a time, with a memory limit of 1 GB and 60 seconds. A crash there makes `pkg` unknown for one target.
- `Extend` adds facts to a document that `Collect` made from the same target. All `kv` requests belong in one call, because two formats for one path are only seen as a conflict inside a call.
- Offline, a product is absent when no known binary of it exists and unknown when one does (SPEC section 4).
- `SSHHostKey` runs before authentication. An error ends the connection before the server learns the user name or a key, and the error of `Open` wraps it. With it no host certificate is asked for, so the key is always a plain one. Together with `SSHInsecureHostKey` it is an error.
- `OpenOptions` can hold a private key through `SSHSigner`. Never print it.
- `Product[name].Others` holds the versions of further programs of a product in the known places. `product.<name>.others` is listed as unknown when there is one whose version cannot be read.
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
    Checks        string             // names what Validate and SelfTest do and the program that does it. "" remembers nothing
    MaxContentAge time.Duration      // 0 means stale content is used and flagged
    Now           func() time.Time   // nil means time.Now
    Keep          func(version int64) bool   // which older versions stay for LoadVersion. nil: none
    HTTPClient    *http.Client
}
type Set struct {
    Index *model.Index; Detections []*model.Detection; Raw map[string][]byte
    Skipped []model.SkippedDetection; Source, KeyID string
    IndexSHA256 string               // of the bytes of the index. "" when unsigned
    Rows *rows.Data                  // the bundles. The methods of a nil Data work and say that there is no data
    Verified, Stale, LastKnownGood bool
}
func (*Set) Empty() bool                             // neither a detection nor version rows
func (*Set) Info(now time.Time) model.ContentInfo    // implemented: the report's content block
func (*Set) Revalidate(v Validator) error            // lint a set loaded without a validator
func (*Set) CheckAge(now time.Time, maxAge time.Duration) error   // MaxContentAge for a loaded set

type State struct { Active, LastKnownGood *SetStatus; LastAcceptedVersion int64 }
type SetStatus struct {
    ContentVersion int64; GeneratedAt, ExpiresAt, ActivatedAt time.Time
    Source, KeyID string; Detections int; Skipped []model.SkippedDetection
    Bundles []model.BundleInfo; Stale bool
}

func Pull(ctx context.Context, opts PullOptions) (*Set, error)
func LoadActive(stateDir string) (*Set, error)
func LoadActiveChecked(stateDir string, v Validator, name string) (*Set, error)   // LoadActive and Revalidate, without the files that passed before
func LoadVersion(stateDir string, version int64, v Validator, name string) (*Set, error)   // one that Keep has kept, checked in the same way
func LoadDir(dir string, allowUnsigned bool) (*Set, error)      // keys from <dir>/keys
func LoadDirTrusted(dir, trustDir string) (*Set, error)         // keys from the scanner's own directory
func CheckSource(source string) error                           // form only, fetches nothing
func Status(stateDir string) (*State, error)
func LoadTrust(dir string) ([]model.PublicKey, error)
func SignIndex(indexBytes []byte, key model.PrivateKey) (model.Signature, error)
func VerifyIndex(indexBytes, sigBytes []byte, trusted []model.PublicKey) (keyID string, err error)


type Catalogue struct { ContentVersion int64; IndexSHA256 string; Words Words; Entries []CatalogueEntry; TakenBack []TakenBack }
func PullCatalogue(ctx context.Context, opts PullOptions, set *Set) (*Catalogue, error)   // catalogue.json of the release of the set
func LoadCatalogue(stateDir, trustDir string, set *Set) (*Catalogue, error)               // the one that was fetched
func (*Words) ProductOf(packageName string) string
var ErrNoCatalogue                     // the source has none, or only that of another release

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
- `checks.json` in the state directory holds the sha256 of every detection that passed all checks, under the name that `Checks` gives. `Pull` and `LoadActiveChecked` skip schema, lint and tests for those, after the digest of the file was compared with the signed index. Another name, a damaged file or a digest that is not in it means that the file is checked. A set from a directory without state is always checked in full.
- `state.json` holds the last accepted version and the digest of its index (`last_accepted_index`). A state directory from before that field takes the digest from its active set.
- A bundle that cannot be used never aborts a pull either. The last good copy of its path stays in use, `Set.Rows` and `state.json` say so, and `Pull` keeps the copy in the new set directory. The copy comes from the active set and from the same feed, and not when its `feed_time` is later than `generated_at` of the new index. A path the index no longer lists is gone with the next set, also when the last known good set still has it.
- `state.json` has format 2 since bundles exist. Format 1 is still read. An engine from before that refuses format 2.
- The catalogue (docs/CONTENT_LAYOUT.md section 6) is for the console. `Pull` does not fetch it, and no scan needs it. Its signature is checked like that of the index and before anything looks inside, and it counts only for the index whose digest it names.
- The token from `PROVASET_CONTENT_TOKEN` is sent only to the source host and is never written to state, reports or logs.

### 8.1 `internal/rows` and `internal/kernels`

```go
// rows: reading
func Unpack(packed []byte, rawSize int64) ([]byte, error)        // never more than rawSize bytes
func Parse(entry model.Bundle, raw []byte) (*File, error)        // error = bad file; bad lines are in File.Skipped
type File struct { Entry model.Bundle; Skipped []SkippedLine; Rows int }   // and unexported content
type SkippedLine struct { Line int; Name, Reason string }
const MaxBadLines = 100

// rows: one content set
type Loaded struct { Entry model.Bundle; File *File; Status model.BundleStatus; Reason string }
func New(loaded []Loaded, idx *model.Index) *Data                // applies withdrawn and revoked_rows
func (*Data) Bundles() []model.BundleInfo
func (*Data) HasRows() bool
func (*Data) Covers(os *model.OSFact) bool                       // there are rows for the release
func (*Data) ForSubscribers(os *model.OSFact) bool               // they go on after its end with what subscribers get: Ubuntu Pro
func (*Data) Complete(os *model.OSFact) bool                     // and its feed was read in full
func (*Data) KEV(id string) (KEV, bool)
func (*Data) ThreatReports(id string) []model.ThreatReport
func (*Data) WithoutThreatReports() *Data                        // the same data, for who does not want them
func (*Data) Mark(f *model.Finding, id string)                   // writes the KEV entry and the threat reports of a CVE into a finding
func (*Data) Known(distro, source string) []origin.Release       // for eval.Options.Feeds
func (*Data) Claims(id, distro string, p origin.Package, module string) []origin.Claim
func (*Data) Support(os *model.OSFact) (model.PlatformSupport, bool)
func Ended(p model.PlatformSupport, now time.Time) bool
func (*Data) PlatformFinding(facts *model.Facts, now time.Time) *model.Finding   // nil while supported

// rows: one host
func (*Data) Host(facts *model.Facts) *HostResult
type HostResult struct { Files []string; NotChecked []model.NotChecked; Incomplete []string; Packages int }
func (*HostResult) IDs() []string                                // affected and undetermined CVEs, sorted
func (*HostResult) Clean() []string                              // decided and not affected
func (*HostResult) State(id string, except map[string]bool) State   // NoRow, NotAffected, Undetermined, Affected
func (*HostResult) Answers(id, source string) bool               // a row about the CVE was compared with the package
func (*HostResult) WithoutRow(id string) bool
func (*HostResult) Counts() (affected, undetermined, notAffected, withoutRow int)
func (*Data) Finding(r *HostResult, id string, except map[string]bool) *model.Finding
func (*HostResult) Settled(id string) *model.Finding             // the row that shows that the host does not have the CVE
func (*Data) Answer(r *HostResult, q Question) Answer            // what became of an earlier finding: Open, Settled, NotLooked, Withdrawn
type Question struct { ID string; Packages []string; Distro, Release string; Feed bool; Except map[string]bool }
type Answer struct { Outcome Outcome; Finding *model.Finding; Reason string }

// rows: for people who search, without a host
func (*Data) Listing() *Listing                                  // every CVE that can become a finding, about a second
func (*Data) Statements(id string) []Statement                   // what each release says about one CVE
func (*Data) Meta(id string) (Meta, bool)
func (*Data) Digests() map[string]string                         // of the files in use, by path
type ID uint64                                                   // a CVE id in eight bytes
func ParseCVE(s string) (ID, bool)

// kernels
func Alias(source, version string) (string, string)              // linux-signed-amd64 6.1.195+1 -> linux 6.1.195-1
func IsSource(eco model.Ecosystem, source string) bool
func IsImage(eco model.Ecosystem, name string) bool
func Installed(pkgs map[string]model.PkgFact) bool
func IsModules(eco model.Ecosystem, name string) bool
// Whether a package of a kernel source brings a program of its own: perf, bpftool (SPEC section 5.4).
func IsTool(eco model.Ecosystem, name string) bool
type State int                                                   // NotKnown, Known, KnownPackage, Foreign
type Current struct { State State; Release, Package, Version, Why string }
func Which(facts *model.Facts) Current                           // the kernel that runs
func Caveat(facts *model.Facts) string                           // for Incomplete: nobody knows which kernel runs
func ForeignNote(c Current) string                               // why nothing installed speaks for the running kernel
func BuildNote(c Current) string                                 // why a fix on disk may not be in use
func Note(facts *model.Facts, name string, images int) string    // what a reader has to know about the kernel of a finding
const FixedAndWaits = "a kernel with the fix is installed and waits for a restart"
func Waiting(version string) string                              // that sentence with the version
func Running(facts *model.Facts) (Build, bool)                   // version, source and vendor of the build that runs, which can differ from the package on disk
func Next(facts *model.Facts) *model.KernelImage                 // what starts next, nil when it is the same
func AfterRestart(facts *model.Facts) (*model.Facts, *model.KernelImage)   // the facts as they are then, with this kernel alone
func Rebuilt(source, version string) (string, bool)              // linux-6.12 6.12.122-1~deb12u1 -> 6.12.122-1 of linux
func ToUpgrade(source string, packages map[string]string) []string    // Debian and Ubuntu: what brings a new kernel, or the kernels themselves
func Brings(name string) bool                                    // linux-image-amd64, linux-virtual
func Named(name string) bool                                     // linux-image-6.8.0-31-generic, which has no newer version
func Missing(distro, release, source, image string, installed []string) string   // the package to install, "" when its name is not known
```

- `Finding` gives verdict `exposed` when an installed package is affected, and `version_unknown` with basis `undetermined` when a feed names one and has no answer. The second kind has no `affected` packages and no matched row, and the notes name the packages.
- `Answer` never says that a flaw is gone unless a row was compared or the package is not installed any more. A package that could not be compared leaves every CVE open that it can have, whatever other packages say. With `Feed`, for a finding that rests on version data, nothing else closes it. The content takes a statement back (`Withdrawn`) when the index names the CVE or the row, or when every file was read in full and none names the CVE. A row that is gone while other data still has the CVE, and data that is gone as a whole, leave it open. `TestVersionDataClosesOnlyWhatWasCompared` has the cases. Without `Feed` the finding came from a detection that has left the content, and silence of the rows ends it.
- `Answer` and `Settled` follow the origin rule of `internal/origin`: a build is judged by the rows of the release that it is from, and the row in the answer is the one that decided. `TestBuildsFromElsewhere` compares both with `Host` for every CVE of its data.
- A finding with basis `undetermined` can also say that the installed build is not from the release of the row. A kernel of which nobody can say that is in `NotChecked` instead: it has thousands of rows.
- `except` holds the source packages that single detections decide about (`eval.Decides`). Rows for those are left out.
- `Host` looks up what is installed. Its cost does not depend on the number of CVEs that are loaded. `Data` is read-only once it is built, so all targets of a scan share it.
- `go test ./internal/rows -run xxx -bench .` measures loading and one host on invented data of the size of the real feeds. `PROVASET_BENCH_BUNDLES` and `PROVASET_BENCH_FACTS` name a content directory and a facts document to use instead.

### 8.2 Rows about something else than packages

```go
// scheme: one way of writing versions for each maker
func Get(name string) (*Scheme, bool)
func Names() []string
func (*Scheme) Parse(version string) (Key, bool)                 // false: no version of this scheme
func Compare(a, b Key) (order int, ok bool)                      // ok is false for versions that are not comparable
func (*Scheme) Branch(k Key) []Part
func CompareBranches(a, b []Part) int

// makers: a file about a system, a program or libraries
func Parse(raw []byte) (*File, error)
func (*File) Judge(name string, q Question) (said []Said, known bool, err error)
type Question struct { Version string; Patches []string; System, Branch string; KBs []string }   // nil Patches: nobody looked
type Said struct { ID cve.ID; Answer Answer; Fixed, Later string; Unless []model.Unless; Why string }
const Affected, Unknown, Good

// rows: what the scanner asks for
func (*Data) Windows(os *model.OSFact) (*windows.File, *Loaded)
func (*Data) System(id string) *Maker                            // "fortios"
func (*Data) About(kind model.PartKind, name string) []*Maker    // every file that speaks about a program or a library
func (*Data) HasParts(kind model.PartKind) bool
func (*Data) Retired(kind model.RetiredKind, value string, now time.Time) (model.Retired, bool)

// device and collect: the tables of the ways in
type Way struct { Prefix, Transport string; Check func(string) error; Read func(context.Context, string, Options) (*model.Facts, error) }
type PartReader struct { Kind model.PartKind; Read func(ctx context.Context, t Transport, facts *model.Facts, want func(string) bool) ([]model.Part, []model.UnknownFact, error) }
```

`internal/scan/judged.go` joins them into the findings of a target. `docs/PLATFORMS.md` section 5.5 says how to add a way in.

### 8.3 What is in use: `internal/kernelparts` and `internal/inuse`

```go
// kernelparts: the file kernel.jsonl.gz (SPEC 7.5)
func Parse(entry model.Bundle, raw []byte) (*Map, error)
func (*Map) TreeFor(distro, source, version string) (Place, bool)      // the build rules for a kernel that runs. ok is false without any
func (*Map) Judge(id string, at Place, m *Machine) model.Use           // what the machine does with the part that a flaw is in
func (*Map) Missing(id string, at Place, m *Machine) bool              // a part is looked for that was built and is not on the disk
type Place struct { Index int; Tree Tree; Proven, NotCompared, Older bool }   // Older: the tree of another minor release of Red Hat
func (Place) Compared(shown bool) Place                                // whether somebody has held its rules against those of the build that runs
type Machine struct {                                                  // what the machine told. Nil maps are "not read"
    Loaded, BuiltIn, OnDisk, Built map[string]bool; Settings map[string]byte   // 'y', 'm', or 'n' for one that the configuration names as off
    Blocked func(name string) bool; LoadingOff, SameBuild bool; Asks *Asks
}
type Asks struct {                                                     // what an ordinary account can have loaded. Nil: not read
    Names []Ask; Needs map[string][]string; Ignored func(part string) bool; Nodes map[string]bool; Disciplines, Namespaces bool
}
type Ask struct{ Name, Part string }                                   // "net-pf-38", "af_alg"
func (*rows.Data) KernelParts() *kernelparts.Map                       // nil without the file

// inuse: one Judge for one machine
func New(facts *model.Facts, live bool, parts *kernelparts.Map, kernel *kernelparts.Machine, rules Rules) *Judge
type Rules func(source, version, tree string) (shown, asked bool)      // applies.File.Rules. Nil: every build of a series has the rules of its tree
func (*Judge) Mark(findings []model.Finding)                           // writes InUse into each
func (*Judge) Of(f *model.Finding) *model.Use
func (*Judge) Users(source, binary string) (programs []string, reach model.Reach, old bool)   // for report.ToFix
func MarkSystems(findings []model.Finding)                             // a target that is one system
func Inventory(facts *model.Facts) *model.Inventory
// The Judge reads facts.Running with its fields that stay in the scan (Looks, Named, NamedPackages, Started, JobsHidden,
// Web, OthersRun) and facts.Depends. collect.Running fills them for the packages that it is given.

func (*model.Use) Words() string                                       // "Cron or a timer starts it: curl"

// report
type Users func(source, binary string) (programs []string, reach model.Reach, old bool)
func ToFix(findings []model.Finding, setting func(id string) bool, users Users) []model.ToFix
func SortToFix(list []model.ToFix)
```

### 8.4 Does it apply here: `internal/applies`

```go
func Parse(entry model.Bundle, raw []byte) (*File, error)              // applies/<distro>-<release>.jsonl (SPEC 7.6). One bad line: the whole file
func (*File) Of(pkg, id, version string) (l *Flaws, ok bool)           // the line that has the version, and else the newest one
func (*File) Rules(pkg, version, tree string) (shown, asked bool)      // whether a build of a kernel has the build rules of a tree
func (*rows.Data) Applies(os *model.OSFact) *File                      // nil without a file for this release
func (*rows.Data) Needs(distro, release, source, id string) string     // one sentence about the flaw, for a page that has no scan
type Ask struct { Fact, Key, Name string; Names, Files []string }      // one question of the closed list. Check, Reading, OfKernel, OfPrograms
type Parts func(id string) (names []string, ok bool)                   // the parts of the kernel that a flaw is in: inuse.Judge.Parts
func Wants(file *File, findings []model.Finding, parts Parts) []Ask    // what the machine has to be asked for these findings, each once
func New(file *File, facts *model.Facts, parts Parts) *Judge
func (*Judge) Open(condition, seen string)                             // a real test went through this door. Before Mark
func (*Judge) Mark(findings []model.Finding) []model.ConditionRead     // writes Applies into each
func (*Judge) Of(f *model.Finding) *model.Applies
func ShutBy(findings []*model.Finding, conditions []model.ConditionRead) []model.ShutBy

// collect
func SettingsDigest(text string) string                                // one number for the settings in /boot/config, as in the content
func Readings(ctx context.Context, t Transport, facts *model.Facts, running *model.RunningFact, kernel *kernelparts.Machine, asks []applies.Ask) map[string]model.Reading
```

`Mark` of `inuse` comes first: a flaw that nobody has read gets its answer from there. A real test that gets in calls `Open` with the name of the condition. Nothing calls anything when it does not get in.

`scan` looks after every verdict stands (`scan/inuse.go`). Conditions are asked before the programs that run, because that look is the long one. A look that fails or takes too long leaves the findings "not known" and the scan good. A connection that is lost during the look fails the target, as at every other moment.

## 9. `internal/probe`

```go
type Options struct {
    Compare    model.CompareFunc   // pass vercmp.Compare
    HTTPClient *http.Client
    Timeout    time.Duration       // 0 means 10 s
    UserAgent  string              // "" means "provaset/<engine version>"
    InsecureTLS bool               // lab option, noted on every finding it produced
    Warn        io.Writer          // one line per Run while InsecureTLS is in effect. scan warns once itself
    Trace       *model.Tracer      // the log: requests with the names of headers, and what each probe has matched
}
type Issue = model.Issue

func Run(ctx context.Context, baseURL string, det *model.Detection, opts Options) ([]model.Finding, error)
func Ask(ctx context.Context, baseURL string, det *model.Detection, opts Options) (Answer, error)
type Answer struct {
    Findings []model.Finding   // the result of Run
    Outside  *Reading          // every probe read a version and all are outside the affected range
}
type Reading struct { Version string; Evidence []model.FactValue }
func (a Answer) Decided() bool                      // a finding, or a version outside: anything else is no answer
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
type TableOptions struct { All bool }                 // list every finding from version rows
func WriteTableWith(w io.Writer, r *model.Report, opts TableOptions) error
type FixClass string                                  // FixUpdate, FixSubscription, FixNone
type Update struct {
    Class FixClass; Source, Module, Package, InstalledVersion string
    FixedVersion, Subscription string                 // FixedVersion ends every finding of the group
    Priority model.Level; Exploited, KEV int; Findings []*model.Finding   // Exploited: whoever says so
}
func (*Update) Fixed(f *model.Finding) string         // the version that fixes one of them
func Updates(findings []model.Finding) []*Update      // findings of one target, grouped by what ends them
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
    Started          func(target string)  // called when the work on a target begins, from several goroutines
    Open             collect.OpenOptions  // Open.Warn is ignored, Warn is used
    ProbeInsecureTLS bool
    HTTPClient       *http.Client         // sends the probes. nil: the client of package probe
    OnResult         func(target string, r Result)   // every loaded detection of every target that could be scanned, then every
                                                     // finding of the version rows and the platform table, then the rest of Earlier
    Earlier          func(target string) []Earlier   // the findings that the caller has of a target from earlier scans
    OnFacts          func(target string, f *model.Facts)   // the facts of a target that could be read, with what runs, after the verdicts and before OnResult. Read only
    OnStep           func(target string, s Step)     // StepRead, StepCheck: for somebody who watches
    NoThreatReports  bool                 // leave the links to threat reports out
    Trace            func(target string) *model.Tracer   // the log of a target. nil, or a nil tracer: none
    Warn             io.Writer            // one line per warning, safe for concurrent targets
    Now              func() time.Time
}
type Result struct {
    DetectionID string
    Finding     *model.Finding            // with any verdict, not_affected and not_applicable too. nil: not evaluated here
    Reason      string                    // why Finding is nil
    Gone        bool                      // Finding is nil because the content makes no statement about it here any more
}
type Earlier struct { ID, Distro, Release string; Packages []string; Feed bool }   // of the version row that the finding rested on

func Run(ctx context.Context, set *content.Set, targets []string, opts Options) (*model.Report, error)
func Facts(ctx context.Context, target string, dets []*model.Detection, opts Options) (*model.Facts, error)
func Unread(ctx context.Context, dets []*model.Detection, facts *model.Facts, strict bool) (needed, affected []string)
                                                                 // what the unknown facts of Facts mean for a scan of the same target
func Explain(ctx context.Context, set *content.Set, facts *model.Facts, id string, strict bool) (model.Explanation, error)
                                                                 // one of ten answers why a machine has a CVE or not, with its steps
func NewExplainer(set *content.Set, strict bool) *Explainer      // the same for many machines: Explain(ctx, facts, id), ParseID(text)
var ErrNoSuchID                                                  // the text is no CVE and no detection
func Validate(raw []byte) (*model.Detection, []model.Issue)      // eval.Lint plus probe.Lint, a content.Validator
func CheckTarget(target string) error                            // every target form, wraps ErrTarget
func Version() string
func Checks() string                                             // engine version and sha256 of the running program, a content.PullOptions.Checks
var ErrTarget
```

How the parts are wired:

```go
set, err := content.Pull(ctx, content.PullOptions{Source: src, TrustDir: trust, StateDir: state,
    Validate: scan.Validate, SelfTest: eval.RunTests, Checks: scan.Checks()})      // provaset content pull, provaset run
set, err := content.LoadActiveChecked(state, scan.Validate, scan.Checks())         // provaset scan --state
rep, err := scan.Run(ctx, set, targets, scan.Options{Strict: flagStrict, Warn: os.Stderr})
report.WriteJSON(w, rep)
os.Exit(report.ExitCode(rep))
```

Inside `Run`, for each target that is not http or https:

1. `collect.Open`, then `collect.Collect` with no requests: `os` and `pkg`.
2. `collect.Extend` with the `kernel` fact, when a kernel is installed and rows or a detection name one.
3. `collect.Extend` with the product requests that `eval.Need` returns.
4. `collect.Extend` with what `eval.Need` returns now: the requests of the detections that are affected by version.
5. `rows.Data.Host` for the installed packages, and `eval.Evaluate` for every detection, with `Strict` and `ContentExpired` set when the content is stale at that moment, and with the rows as `Feeds`. A detection answers for its id and for the CVEs in its aliases, and only about the packages that `eval.Decides` names. The two answers about one CVE become one (`rows.go`).
6. The CVEs that only rows know, and the finding for a release without support.

For an http or https target it calls `probe.Run` for every detection that has probes. It stops after the first detection when the target never answered, and after two in a row that got no answer later on.

- **A caller that follows findings from scan to scan** passes them in `Earlier`. Version rows are about tens of thousands of CVEs, so a report says nothing about those that a target does not have. For each earlier one `OnResult` gets one of four answers: the finding, a finding with verdict `not_affected` or `not_applicable` and the row that shows it, a `Reason` (nobody could tell this time), or `Gone` (the row or the detection was taken out, and nothing shows that the flaw is gone). `rows.Data.Answer` decides that. `Earlier.Feed` marks a finding that rests on version data: it closes only when the package was compared and has the fix, or is gone. `Finding.Kind` says whether a detection or a row gave the answer, and `Finding.Origin` who approved the batch and a digest of the rows behind it.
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
10. **Product names are a closed list:** `nginx`, `openssh`, `httpd`, `tomcat`. A product row must name one, and needs a matching `{"fact":"product","name":...}` in `requires` because only `os` and `pkg` are collected without a request.
11. **`sshd` values are strings.** A keyword that appears more than once keeps all its values joined by one space.
12. **`pkg` has one entry per binary name.** When several instances are installed the collector keeps the lowest version.
13. **`kv` sections.** In format `equals` a key in a section is also recorded as `section.key`. A plain key set in more than one section holds the token `KVAmbiguous`, which `eval` turns into a run-time error when it is read.
14. **Two requests for one path with different formats** make that path unknown, because facts are keyed by path alone. Requests for one path with different `keys` are joined, and `FactRequest.ID` leaves the keys out.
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
