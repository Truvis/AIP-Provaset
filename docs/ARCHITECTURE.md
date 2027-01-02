# Architecture

`docs/SPEC.md` is the contract for formats and behaviour. `docs/API.md` is the contract between Go packages. This file explains how the parts fit and why.

## 1. The parts

| Part | Language | Where it runs | What it does |
| --- | --- | --- | --- |
| `provaset` | Go | At the site being scanned, as a container or a plain binary | Pulls signed content, collects facts from targets, evaluates detections, writes reports |
| `provaforge` | Python | Centrally, on a workstation or in CI | Finds CVEs, gathers evidence, builds version rows from feeds, drafts conditions with a model, validates, proposes pull requests. A separate step builds and signs the index |
| `content/` | JSON | In a git repository, read by scanners over HTTPS or from a directory | One file per detection, a signed index, public keys |
| `lab/` | Docker | On a developer machine or in CI | Targets in vulnerable, fixed, backported and feature-off states, and an end-to-end harness |

Design rules that shape everything else:

- **No model, agent or research runs in the scanner.** It executes signed, declarative content and nothing else.
- **Content cannot introduce a command.** A detection asks for facts from a closed catalogue. The engine decides how each fact is collected.
- **A model is never the source of truth for a version range.** Version rows come from structured feeds.
- **Every version-applicable finding is reported at vendor severity by default.** Exposure logic adds evidence. It lowers a priority only for lab-validated content.
- **Unknown is never reported as fixed or as not exposed.**
- **Everything fetched from the internet is hostile input to the pipeline.**
- **Collection is read-only.** No exploit code, no destructive or evasive probes.

## 2. Data flow

```
                    CENTRAL                                   SITE
 +---------------------------------------+      +--------------------------------+
 | provaforge                                |      | provaset                          |
 |                                       |      |                                |
 |  discover   CVE List delta, KEV, ids  |      |  content   fetch, verify,      |
 |     |                                 |      |     |      lint, self-test,    |
 |  research   evidence bundle per CVE   |      |     |      activate            |
 |     |                                 |      |     v                          |
 |  rows       version rows from feeds   |      |  scan      plan fact requests  |
 |     |       (no model)                |      |     |                          |
 |  extract    conditions drafted by a   |      |  collect   read-only facts     |
 |     |       model, twice, tool-less   |      |     |      from each target    |
 |  assemble   detection JSON, lint,     |      |     v                          |
 |     |       embedded tests            |      |  eval      rows + CEL, three-  |
 |  publish    branch + pull request     |      |     |      valued, one verdict |
 +-----|---------------------------------+      |     v                          |
       v                                        |  probe     HTTP fingerprints   |
   human review, merge to default branch        |     |      (http targets only) |
       |                                        |     v                          |
   release     index.json + index.json.sig      |  report    JSON or table,      |
       |       (signing key, CI)                |            exit code           |
       v                                        +---------------^----------------+
   content repository  ---- HTTPS raw URL or a local directory --+
```

Content moves one way: from the pipeline, through review, to the scanner. Nothing about a target moves back. The scanner sends no telemetry.

### 2.1 From CVE to pull request (provaforge)

Each stage is a subcommand and a pure function over files in a work directory, so a stage can be re-run and tested alone.

1. `discover` lists candidates from the CVE List delta log, the CISA KEV feed or explicit ids, and filters them by a scope file: the products and packages the scanner can collect facts for.
2. `research` builds an evidence bundle per CVE: the CVE record, distribution tracker entries, vendor data and the text of referenced advisories from an allowlist of hosts. Each item is stored with its URL, fetch time and sha256. Text is data. It is never executed and links in it are never followed.
3. `rows` turns structured feeds into applicability rows: Debian security tracker, Red Hat VEX documents and Security Data API, Alpine secdb, and OSV for Ubuntu. Each row carries its source and a licence note. No model is involved.
4. `extract` asks Claude to draft `exposure`, `mitigations`, `requires` and test scenarios as structured output limited to the fact catalogue. The call has no tools. It runs twice, and disagreement between the runs is recorded and blocks automatic assembly. Every evidence quote must appear verbatim in the evidence bundle.
5. `assemble` writes the detection with tier `T3`, or `T2` when there is no exposure logic, fills `provenance`, then runs schema validation, `provaset lint` and `provaset test`.
6. `publish` writes `content/detections/<id>.json` on a new branch, commits, pushes and opens a pull request. It never writes to the default branch and never signs.
7. `release` rebuilds `index.json`, increments `content_version`, sets the expiry, refuses `draft` items and detections that no person has reviewed, and signs with an Ed25519 key. In CI it runs on the default branch, after a person has reviewed and merged, and the signature is made in a job of its own that holds the key and little else.

CVEs for which only the version counts take another way. `bundle` reads the bulk files of all feeds at once and writes the rows of every supported release, titles and the KEV data, without a model and without a file per CVE. It compares the result with the release in use and writes a change report. One person approves the batch on the summary of that report with `approve`, and the answer is a file in `content/approvals/` that is merged. `release` checks that the files are the ones of the report, the step that signs compares each of them with the approval once more, and the index names the person and the digest. A development key also signs a batch that nobody has approved, and the index then names nobody.

The files of a batch are too big for the history of the repository. `offer` puts them on the branch `version-data/next` and the report into a pull request, `collect` gets an approved batch for the release, and `deliver` puts a merged release on the branch `content-live`. The two data branches have one commit and no history. The workflows `version-data`, `content-release` and `content-deliver` run these steps, and a person merges in between.

Links from CVEs to published threat reports are a third kind of content. `intel` reads the heads of the reports of TRUV.IS, and a rule in code decides whether a report proves the exploitation of a CVE or a person has to look (`docs/INTEL.md`). The small file it writes is reviewed in a pull request and signed with the rest.

Model calls go through one interface with three backends: `anthropic` (the official SDK), `replay` (recorded responses, used by the tests) and `record`. The test suite needs no API key and no network.

### 2.2 From repository to scanner (content)

A content base holds:

```
index.json            signed list of entries: id, path, sha256, size, tier
index.json.sig        detached Ed25519 signature over the exact bytes of index.json
detections/<id>.json  one detection per file
rows/<distro>-<release>.jsonl.gz, meta/<year>.jsonl.gz, signals.json.gz
                      bundles of feed data, listed in the index like the detections
intel/tti.json        links to threat reports, listed in the index as well
keys/                 public keys (for the repository's own checks, not for trust)
```

In the repository of the content the base is the folder `content` of the branch `content-live`. The scanner reads a base from an `https://` URL, a `file://` URL or a directory. It applies six rules in a fixed order: signature before parsing, schema and rollback and engine version, expiry, hash before parsing each detection, self-test and atomic activation, and recording what was loaded. `docs/SECURITY.md` section 3 has the full table.

The state directory holds the active set, the previous set (last known good) and the last accepted `content_version`. A failed pull changes nothing in it. A single bundle that cannot be used does not fail a pull: the last good copy of that file moves on into the new set, and reports say so.

Trust comes from the trust directory on the scanner, which the operator fills once with the release public key. `keys/` inside a content base lets `provaset scan --content <dir>` check that a directory is consistent. It is not a trust decision, because those keys arrive with the content they would vouch for.

### 2.3 From target to finding (provaset)

1. **Plan.** `os` and `pkg` are always collected, and they come first. Then the scanner asks for the products that version rows still need, and last for the `requires` of the detections whose rows say "affected". Facts that no verdict depends on are not read.
2. **Collect.** One transport per target kind (`local:`, `rootfs:`, `ssh://`, `docker:`). Collectors run fixed commands as an argv, or read files, and produce one typed facts document. A fact that could not be collected goes into `unknown` with a reason. A truncated or partly readable source is unknown, never empty.
3. **Evaluate.** For each detection: find the rows that match the target's distribution, release and installed packages, and compare each package with its row by the comparator of that ecosystem. One affected package is enough, and a package without a row keeps the answer open. A product row decides only when no distribution package does. Then evaluate `exposure` and `mitigations`, which are CEL expressions over the facts, in three-valued logic. The verdict table in section 3 turns the three inputs into one verdict.
4. **Compare versions.** The bundles of the content hold what the distributions publish: which versions of which packages have which CVE. The scanner looks up the packages of the host and nothing else, so the time does not depend on how many CVEs are loaded. A detection decides about the packages it has rows for, the bundles about all others, and one CVE gives one finding. What could not be compared, and a release without data, is said on that target.
5. **Probe.** For `http://` and `https://` targets only: send the declared request, match one response header, compare the captured version. A match adds a `potential` finding.
6. **Report.** Findings, counts by verdict, unknown facts, content version and age, the strict flag and what was loaded, evaluated and skipped. JSON output validates against `schema/report.schema.json`. The report holds a summary of the facts, not the facts document.

## 3. Verdicts

Applicability is `affected`, `not_affected`, `version_unknown` (package installed, no row for this platform) or `not_applicable` (package not installed).

| Applicability | Exposure | Any mitigation true | Verdict | Basis |
| --- | --- | --- | --- | --- |
| not_applicable | any | any | `not_applicable` | `not_installed` |
| not_affected | any | any | `not_affected` | `version` |
| version_unknown | any | any | `version_unknown` | `no_row_for_platform` |
| affected | none defined | no | `exposed` | `unconditional` |
| affected | true | no (false or unknown) | `exposed` | `condition_met` |
| affected | false | any | `affected_not_exposed` | `precondition_false` |
| affected | true, unknown or none | yes | `affected_not_exposed` | `mitigation_applied` |
| affected | unknown | no (false or unknown) | `affected_exposure_unknown` | `exposure_unknown` |

Logic over unknown facts is Kleene three-valued: `true || unknown` is true, `false && unknown` is false, anything else that touches an unknown is unknown. The evaluator returns the unknown paths the result depended on, and the report lists them as missing facts.

Priority equals severity for every affected verdict. The one exception: `affected_not_exposed` is lowered one level when the detection is tier `T1` with `may_lower`, the scan is not strict and the content is not stale. Otherwise the report says why lowering was not applied. `not_affected` and `not_applicable` are counted and not listed.

A probe finding is `potential` with confidence `remote_banner`. It can add a finding or raise one. It can never clear or lower one.

Exit codes: 0 no `exposed` or `potential` finding, 1 at least one, also when another target failed, 2 a usage or runtime error or a target that could not be scanned, 3 content verification failure. `docs/SPEC.md` section 8.1 has the full table.

## 4. Go packages

| Package | Responsibility | May import |
| --- | --- | --- |
| `cmd/provaset` | Command line | `internal/scan` and what it needs |
| `internal/model` | Shared types, enums, the fact catalogue rules | Standard library |
| `schema` | The four JSON Schemas, embedded, and `Validate` | `jsonschema` |
| `internal/vercmp` | Version comparison: `deb`, `rpm`, `apk`, `generic` | `model` |
| `internal/eval` | CEL environment, three-valued evaluation, the verdict function, lint rules, embedded test runner | `model`, `schema`, `vercmp` |
| `internal/collect` | Transports and fact collectors | `model`, `schema` |
| `internal/content` | Sources, signature and hash checks, rollback, freshness, state | `model`, `schema` |
| `internal/rows` | The files of the content: reading, lookup, the decision for the packages of one host | `model`, `vercmp`, `origin`, `kernels`, `makers`, `windows`, `blocks`, `cve` |
| `internal/makers`, `internal/scheme` | Rows about systems, programs and libraries, and the comparison of their versions | `model`, `blocks`, `cve` |
| `internal/windows`, `internal/document` | The rule for a build of Windows and for three settings, and the file that a machine records about itself, with its programs | `model`, `cve` |
| `internal/onelogin` | A login with one key and one signature per connection, for SSH targets and devices | none |
| `internal/device`, `internal/snmp` | Ways of asking a device for its version: vSphere, SNMPv3, two APIs, ten command lines, UPnP. Which identities a person has approved | `model` |
| `internal/blocks`, `internal/cve` | Lines kept packed in memory, and CVE numbers as small values | Standard library |
| `internal/probe` | HTTP fingerprint probes and their safe-check lint | `model`, `schema` |
| `internal/realtest` | The form of a real test, its class, its lint and the rule for its result | `model`, `schema` |
| `internal/realtest/ask` | The closed list of steps: what is sent, the limits, the readers of the answers | `model`, `realtest` |
| `internal/policy` | Which function is on for which machine (docs/SCAN_CONTROL.md section 4). Two functions so far | `yaml` |
| `internal/report` | JSON and table output, exit code | `model`, `schema` |
| `internal/scan` | Orchestration: wires the packages above | Everything |

Packages other than `scan` do not import each other. Where one needs another's behaviour it takes a function: `content` gets a validator and a self-tester, `eval` and `probe` get a version comparator. `origin`, which only compares versions, is shared by `eval` and `rows`. That keeps each package testable without the rest, and keeps the trust-critical package (`content`) free of evaluation code.

## 5. Trust boundaries

`docs/SECURITY.md` has the threat table. In short:

| Boundary | What crosses it | Main control |
| --- | --- | --- |
| Internet to pipeline | CVE records, tracker data, advisory text | Host allowlist, size caps, text stored as data, sha256 per source |
| Pipeline to model provider | Advisory text out, a draft back | Tool-less calls, structured output, verbatim quote check, two runs |
| Pipeline to repository | A branch and a pull request | Never the default branch. A person reviews and merges |
| Repository to signed release | Merged detections, and approvals of version data | `release` refuses drafts and detections that name no reviewer. The step that signs reads the approvals itself, from the reviewed checkout. The key is not in the repository and not available to the pipeline's propose step |
| Release to scanner | Index, signature, detections | Signature before parsing, hash before parsing, rollback floor, expiry, lint and self-test on the scanner |
| Scanner to target | Read-only commands, file reads, HTTP fingerprints | Closed catalogue, path allowlist and deny list, fixed argv, host key check, no payloads |
| Target to scanner | Command output, file content, banners | Size caps, unknown instead of empty, remote evidence can only raise |

## 6. What the container holds

The image is built from an empty base. It contains the static `provaset` binary, a CA bundle, `/etc/passwd` and `/etc/group` with one unprivileged account (uid 65532), and empty directories.

| Path | Purpose | Mount |
| --- | --- | --- |
| `/config/provaset.yaml` | Configuration for `provaset run` | Read-only |
| `/trust` | Trusted public keys | Read-only |
| `/data/state` | Content state | Volume |
| `/data/reports` | Reports | Volume |
| `/host` | A filesystem to scan with `rootfs:/host` | Read-only, optional |
| `/secrets/ssh` | SSH key and `known_hosts` | Read-only, optional |

There is no shell, no package manager, no content and no key in the image. The `docker:` target needs the docker CLI, so it works with the plain binary only.
