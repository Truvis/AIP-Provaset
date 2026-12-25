# provaset build contract (v0.1)

This file is the contract every component is built against. If code and this file disagree, fix the code or change this file in the same commit and say why. Provaset is the product name. `provaset` is the scanner binary and the Go module, `provaforge` is the content pipeline.

## 1. What is being built

1. **provaset**: a scanner written in Go that runs as a Docker container (and as a plain binary). It pulls signed detection content, collects typed facts from targets with read-only collectors, evaluates detections locally and writes a report.
2. **provaforge**: a content pipeline written in Python. It finds CVEs, gathers evidence, generates version rows from structured feeds, uses Claude to draft configuration preconditions, validates the result and proposes it to a git repository as a pull request. A separate release step builds and signs the content index.
3. **content/**: the detection content (JSON) with a signed index. For now it lives in this repository; the scanner reads it from a base URL (GitHub raw) or a local path.
4. **lab/**: Docker targets in vulnerable, fixed, backported and feature-off states, and an end-to-end harness.

Design rules that are not negotiable (they come from the feasibility study):

- No model, agent or research runs in the scanner. The scanner executes only signed, declarative content.
- Content cannot introduce a command. Detections request facts from a closed catalogue (section 4); parameters are validated and never interpolated into a shell unquoted.
- A model is never the source of truth for a version range. Version rows come from structured feeds.
- Every version-applicable finding is reported at vendor severity by default. An exposure verdict adds evidence and may lower priority only for lab-validated content (tier T1 with `may_lower`).
- Unknown is never reported as fixed or as not exposed.
- All text fetched from the internet is hostile input to the pipeline: tool-less model calls, schema-constrained output, verbatim-quote checks, deterministic validation.
- Clean room: no Tenable, Qualys, Rapid7 or Greenbone content, output or site text anywhere in code, prompts, fixtures or tests.
- Collection is read-only. No exploit execution, no destructive or evasive probes.

## 2. Repository layout

```
cmd/provaset/                 CLI entry point, the "run" loop and its configuration
internal/model/            shared types: Facts, Detection, Index, Verdict, Report (no logic)
internal/vercmp/           version comparators: deb, rpm, apk, semver-like "generic"
internal/eval/             CEL environment, three-valued evaluation, verdict function, lint rules
internal/collect/          transports (local, rootfs, ssh, docker) and fact collectors
internal/content/          content source, signature and hash verification, rollback and freshness, state
internal/probe/            declarative HTTP fingerprint probes and their safe-check lint
internal/report/           report model renderers (json, table)
internal/scan/             orchestration: plan facts, collect, evaluate, report
schema/                    JSON Schemas: detection, index, facts, report (draft 2020-12)
content/detections/        one JSON file per detection, named <ID>.json
content/index.json         signed index; content/index.json.sig detached signature
content/keys/              public keys only
pipeline/                  Python package provaforge, pyproject.toml, tests
lab/                       Docker fixtures and the end-to-end harness
docs/                      this file, architecture, authoring guide, security notes, runbook
Dockerfile, docker-compose.yml, Makefile, .github/workflows/
```

Go module path: `provaset`. Go 1.27. Python 3.11 or later.

## 3. Detection document

One JSON object per file, validated by `schema/detection.schema.json`.

```json
{
  "schema_version": "1.0",
  "id": "CVE-2024-47176",
  "aliases": [],
  "title": "cups-browsed binds UDP 631 and trusts packets from any source",
  "summary": "One or two plain sentences.",
  "severity": {"label": "high", "cvss_v3": 8.3, "vector": "CVSS:3.1/..."},
  "kev": false,
  "references": [{"url": "https://...", "kind": "advisory"}],
  "applicability": {
    "rows": [
      {"id": "debian-12", "ecosystem": "deb", "distro": "debian", "release": "12",
       "package": "cups-filters", "package_kind": "source",
       "introduced": null, "fixed": "1.28.17-3+deb12u1", "status": "fixed",
       "source": {"name": "debian-security-tracker", "url": "https://...", "licence": "unstated"}}
    ]
  },
  "requires": [
    {"fact": "unit", "name": "cups-browsed.service"},
    {"fact": "kv", "path": "/etc/cups/cups-browsed.conf", "format": "space"},
    {"fact": "listeners"}
  ],
  "exposure": {
    "expr": "(unit[\"cups-browsed.service\"].enabled || unit[\"cups-browsed.service\"].active || listening(\"udp\", 631)) && kv[\"/etc/cups/cups-browsed.conf\"][\"browseremoteprotocols\"].exists(t, t.matches(\"(?i)^cups$\"))",
    "description": "cups-browsed is enabled or active, or something listens on UDP 631, and BrowseRemoteProtocols includes cups",
    "origin": "quoted",
    "evidence": [{"quote": "verbatim text from the source", "url": "https://..."}]
  },
  "mitigations": [
    {"id": "m1", "expr": "...", "description": "...", "origin": "quoted", "evidence": [{"quote": "...", "url": "..."}]}
  ],
  "probes": [],
  "validation": {"tier": "T3", "may_lower": false, "fixtures": [], "approved_by": []},
  "provenance": {"authored_by": "human", "pipeline_version": null, "model": null,
                 "reviewed_by": [], "sources": [{"url": "https://...", "sha256": null, "fetched_at": null}]},
  "tests": [
    {"name": "vulnerable default", "facts": {}, "unknown": [], "expect": {"verdict": "exposed"}}
  ]
}
```

The expression in this example follows what the `kv` parser returns (section 4). Keys are lower-cased and values are not, so `CUPS` in the file is the token `CUPS` and the comparison has to ignore case. A file without a `BrowseRemoteProtocols` line has no such key: reading it fails, which gives `affected_exposure_unknown` and not "not exposed", because the daemon then uses a built-in default. The shipped detection, `content/detections/CVE-2024-47176.json`, also covers `BrowseProtocols`.

Field rules:

- `id`: `CVE-YYYY-NNNN+` or another stable identifier. File name is `<id>.json`.
- `applicability.rows[].ecosystem`: `deb`, `rpm`, `apk` or `product`.
  - `deb`, `rpm`, `apk`: `distro` (os-release `ID`), `release` (major version, or exact `VERSION_ID` for Ubuntu and Alpine such as `22.04`, `3.19`), `package`, `package_kind` (`binary` or `source`), `fixed` (first fixed version in the native format, or null), `introduced` (first affected version or null), `status` (`fixed`, `unfixed`, `not_affected`). A `source` row may list `binaries`, the binary packages that carry the flaw. Null or absent means all of them.
  - `product`: `package` is a product name from the `product` fact (for example `nginx`), versions compared with the `generic` comparator; `distro` and `release` are null.
- `requires`: fact requests from the closed catalogue in section 4. `os` and `pkg` are always collected and are not listed.
- `exposure` and `mitigations[]`: CEL expressions over the variables in section 4. `origin` is `quoted` (the observable is stated by the vendor) or `model` (the observable was supplied by the author or model). Every item needs at least one evidence quote with its URL.
- `validation.tier`: `T1` lab-validated on fixtures listed in `fixtures`; `T2` authoritative structured data only (no exposure logic); `T3` advisory-derived and reviewed; `draft` never released. `may_lower` may be true only for `T1` with a non-empty `approved_by`.
- `provenance.authored_by`: `human` (a person wrote it), `pipeline` (provaforge assembled it from its own recorded stages) or `ai-assisted` (a model drafted it outside the pipeline). `provenance.reviewed_by` names the people who reviewed the detection. A detection counts as reviewed when it names at least one. Unreviewed detections are not released (section 9), and a report says for every finding whether its detection was reviewed.
- `tests`: mandatory. At least one test expecting `exposed` and one expecting `not_affected`. If `exposure` or `mitigations` exist: at least one test for each of `affected_not_exposed` and `affected_exposure_unknown`. Test `facts` use the facts shape in section 4; `unknown` lists unknown paths.

## 4. Facts

A facts document (validated by `schema/facts.schema.json`) is what collectors produce and what tests supply.

```json
{
  "target": {"id": "host1", "transport": "ssh", "collected_at": "2026-12-24T00:00:00Z"},
  "os": {"id": "debian", "version_id": "12", "family": "debian", "pretty_name": "Debian GNU/Linux 12"},
  "pkg": {"cups-browsed": {"version": "1.28.17-3", "source": "cups-filters", "manager": "dpkg", "arch": "amd64"}},
  "unit": {"cups-browsed.service": {"enabled": true, "active": true}},
  "listeners": [{"proto": "udp", "address": "0.0.0.0", "port": 631, "process": "cups-browsed"}],
  "sshd": {"logingracetime": "120"},
  "nginx": {"version": "1.20.0", "modules": [], "directives": [{"name": "resolver", "args": ["127.0.0.11"], "context": "http/server"}]},
  "kv": {"/etc/cups/cups-browsed.conf": {"browseremoteprotocols": ["dnssd", "cups"]}},
  "file": {"/etc/ssh/sshd_config": {"exists": true, "mode": "0644", "size": 3200}},
  "sysctl": {"kernel.unprivileged_userns_clone": "1"},
  "proc": {"cups-browsed": {"running": true}},
  "product": {"nginx": {"version": "1.20.0"}},
  "kernel": {"release": "6.1.0-21-amd64", "package": "linux-image-6.1.0-21-amd64", "package_version": "6.1.90-1", "newer_installed": true,
             "args": {"initcall_blacklist": ["algif_aead_init"]}},
  "kmod": {"nf_tables": {"loaded": false, "builtin": false, "available": true, "blocked": true, "blacklisted": false}},
  "ini": {"/etc/samba/smb.conf": {"*/vfs objects": [{"value": "fruit streams_xattr", "context": "public", "block": 2, "blocks": [2]}], "global/server role": []}},
  "directives": {"/etc/redis/redis.conf": {"rename-command": [{"value": "EVAL", "args": ["EVAL", ""]}], "requirepass": [{"value": "", "redacted": true}]}},
  "httpd": {"version": "2.4.62", "modules": ["rewrite_module"],
            "directives": {"rewriterule": [{"value": "^/old/(.*) /new/$1", "args": ["^/old/(.*)", "/new/$1"], "context": "virtualhost", "block": 3, "blocks": [3]}]}},
  "xmlconf": {"/etc/tomcat10/server.xml": {"Connector@protocol": [{"value": "AJP/1.3", "context": "Server/Service/Connector", "block": 5, "blocks": [1, 2, 5]}]}},
  "php": {"sapis": [{"name": "fpm-fcgi", "pool": "www", "version": "8.2", "settings": {"memory_limit": [{"value": "128M"}]}}]},
  "jsonconf": {"/etc/docker/daemon.json": {"authorization-plugins": [{"value": "opa", "args": ["opa"]}]}},
  "yamlconf": {"/etc/mongod.conf": {"net.compression.compressors": []}},
  "unknown": [{"path": "listeners", "reason": "offline rootfs: no runtime state"}]
}
```

Catalogue of fact requests (the only things content can ask for):

| Request | CEL variable | Live source (read-only) | Offline rootfs |
| --- | --- | --- | --- |
| always | `os` | `/etc/os-release` | same |
| always | `pkg` | dpkg status, rpm database, apk database | same |
| `{"fact":"unit","name":N}` | `unit[N].enabled`, `unit[N].active` | `systemctl is-enabled`, `systemctl is-active`; falls back to unit-file symlinks for `enabled` | `enabled` from symlinks; `active` unknown |
| `{"fact":"listeners"}` | `listeners`, helper `listening(proto, port)` | `ss -H -lntu` | unknown |
| `{"fact":"sshd"}` | `sshd[k]` (lower-case keys) | `sshd -T`; falls back to parsing `sshd_config` with Include, `Match all` and built-in defaults | file parse |
| `{"fact":"nginx"}` | `nginx.version`, `nginx.modules`, `nginx.directives`, `nginx.named[name]`, helper `nginx_has(name)`. Each directive has the number of its block | `nginx -V`, parsed configuration with includes; the main file is the one a running nginx was started with (`-c`, `-p`), else the default one | file parse of the default file; version unknown unless a package supplies it |
| `{"fact":"kv","path":P,"format":"space" or "equals"}` | `kv[P][key]` list of tokens, keys lower-cased, last assignment wins | file read | same |
| `{"fact":"file","path":P}` | `file[P].exists`, `.mode`, `.size` | stat | same |
| `{"fact":"sysctl","key":K}` | `sysctl[K]` | `/proc/sys` | unknown |
| `{"fact":"proc","name":N}` | `proc[N].running` | process list | unknown |
| `{"fact":"product","name":N}` | `product[N].version` | known product version commands (`nginx -v`, `sshd -V`, `httpd -v`); `tomcat` from `lib/catalina.jar` | absent when none of the product's known binaries exists, else unknown; `tomcat` same as live |
| `{"fact":"kernel"}` | `kernel.release`, `.package`, `.package_version`, `.newer_installed`, `.args[name]` | `/proc`, `rpm -qa` | unknown |
| `{"fact":"kmod","name":N}` | `kmod[N].loaded`, `.builtin`, `.available`, `.blocked`, `.blacklisted`, helper `kmod_usable(name)` | `/proc/modules`, `/lib/modules`, `modprobe.d` | `loaded` unknown |
| `{"fact":"ini","path":P,"format":F,"keys":[K]}` | `ini[P][K]`, a list of settings | file read, start options | same, without processes |
| `{"fact":"directives","path":P,"format":F,"keys":[K]}` | `directives[P][K]` | same | same |
| `{"fact":"httpd","keys":[K]}` | `httpd.version`, `httpd.modules`, `httpd.directives[K]` | configuration files, `httpd -v`, `httpd -l` | file parse |
| `{"fact":"xmlconf","path":P,"format":F,"keys":[K]}` | `xmlconf[P][K]` | file read | same |
| `{"fact":"php","keys":[K]}` | `php.sapis[].settings[K]` | file read | same |
| `{"fact":"jsonconf"` or `"yamlconf","path":P,"format":F,"keys":[K]}` | `jsonconf[P][K]`, `yamlconf[P][K]` | file read, start options | same, without processes |

Rules:

- Parameters must match `^[A-Za-z0-9_.@:+/-]{1,200}$`. Paths must be absolute, contain no `..`, and pass the engine allowlist: `/etc/`, `/usr/lib/systemd/`, `/lib/systemd/`, `/usr/local/etc/`, `/opt/`, `/proc/sys/`. Denied regardless: `/etc/shadow`, `/etc/gshadow`, anything under `/etc/ssh/` matching `ssh_host_*_key`, and files ending `.key` or `.pem`. `kv` stores parsed keys and tokens only; `file` stores metadata only. No collector returns raw file content into the report.
- `kv` values are split into tokens on white space and commas, and quote characters around a token are dropped. Keys are lower-cased. Values keep their case. The value of a key that names a secret (`db_pass`, `api_key`) is replaced by `<redacted>` unless it is a plain setting such as `off`.
- In a file with `[section]` lines (format `equals`) every key is recorded twice: as `key` and as `section.key`, both in lower case. A plain key that more than one section sets has no single value. Its only token is `<set in more than one section>`, `"key" in kv[P]` is true, and an expression that reads it is unknown. The lines before the first section count as one section.
- **Facts with `keys`** return the settings that a request names and nothing else of the file. `format` is the program that reads the file, from a closed list per fact: `samba`, `grafana`, `airflow` for `ini`; `redis`, `postfix`, `squid` for `directives`; `tomcat-server`, `tomcat-web`, `imagemagick`, `activemq` for `xmlconf`; `docker` for `jsonconf`; `mongod` for `yamlconf`. The meaning is that of this program and is checked against its own output (`internal/collect/testdata/oracle`).
- A key maps to the list of places that set it: `value`, `args`, `context`, `block`, `blocks`. An asked key that is not set has an empty list. A key that was not asked for is unknown when it is read or tested. Requests of several detections for one file are joined.
- A setting that names a secret has `redacted: true` and no value. An expression that reads the value is unknown. User information in URLs is removed.
- An option, an environment variable or a second file that can replace a setting is followed, or the setting is unknown with the reason. A conditional section that cannot be decided makes the asked settings inside it unknown. A main file that does not exist makes the fact unknown, except `daemon.json`.
- `keys` of `xmlconf` are a closed list per format, without any attribute that holds a password. The boot arguments of `kernel` are a closed list too. XML entities are never followed.
- `kv` is refused by the lint for files that are known to have sections, blocks or repeated keys.
- A package database that lists no package makes `pkg` unknown: every system has its base packages. So does an `rpm -qa` that reports an error on standard error, although it exits with 0.
- A product is looked for in fixed places: its command names in the system command directories (`/usr/sbin/nginx`, `/usr/sbin/sshd`, `/usr/sbin/httpd`, `/usr/sbin/apache2` and the same names in `/usr/local/sbin`, `/usr/local/bin`, `/usr/bin`, `/sbin` and `/bin`) and the default prefixes of source builds (`/usr/local/nginx/sbin/nginx`, `/usr/local/apache2/bin/httpd`). A live target runs the version command. On a rootfs target nothing can run, so the engine looks whether the binary is there: none present means the product is absent, one present means its version is unknown, with the path in the reason. A build installed anywhere else is not seen, live or offline.
- Every fact that could not be collected is listed in `unknown` with a canonical path (`listeners`, `sshd`, `nginx`, `unit.<name>.active`, `unit.<name>.enabled`, `kv.<path>`, `file.<path>`, `sysctl.<key>`, `proc.<name>`, `product.<name>`, `pkg`, `kernel.<field>`, `kmod.<name>.<field>`, `ini.<path>` and the same for the other facts with a path, `ini.<path>#<key>` for one setting, `httpd.<part>`, `httpd.directives.<name>`, `php`) and a reason. A truncated or partly readable source makes the fact unknown, never empty. A path counts as absent only when the target says so. A path in a directory the account cannot enter is unknown.
- Boolean logic over unknowns is three-valued (Kleene): `true || unknown` is true, `false && unknown` is false, anything else that touches an unknown is unknown. The evaluator returns the list of unknown paths an unknown result depended on.
- An expression that fails at run time (a key the file does not set, text that is not a number) is unknown too, and never false. The path returned for it is the canonical path of the fact that the failing part of the expression read, although that fact was collected.
- Expressions are type-checked against this catalogue at lint time. The CEL environment has no I/O and an enforced cost limit, and the conditions of one detection get at most 10 seconds on one target. Extra helpers: `listening(proto, port)`, `nginx_has(name)`, `kmod_usable(name)`, `setting(list, default)`, `setting_on(list, default)`, `vercmp(scheme, a, b)` returning -1, 0 or 1.

## 5. Verdicts

Applicability for one detection on one target. A row matches when its `ecosystem`, `distro` and `release` match the target and its package is installed. A matching row says `affected` when `status` is `unfixed`, or the installed version is below `fixed` (and at or above `introduced` when set). It says `not_affected` when the version is at or above `fixed` or below `introduced`, or `status` is `not_affected`.

- **Every package is decided, and the worst answer counts:** `affected`, then `version_unknown`, then `not_affected`. One flaw can sit in several packages, and a fixed one says nothing about the next. A finding names the first affected package in row order and lists the others in a note.
- **Among rows for the same package** (same `ecosystem`, `package_kind` and `package`) the first matching row decides. A row for release `9.2` goes before the row for `9`.
- **A source row** compares every installed binary package built from that source, or only those in `binaries`, and the lowest version decides. When other packages of the source have the fix, a note names the one that does not, because an old release may have left it behind.
- **`version_unknown`** is the answer when no package is affected and an installed package that a row names has no matching row for the target's distribution and release, a fact a row needs is unknown (listed in `missing_facts`), the package is an rpm module build (its release contains `.module`; rows do not model module streams), or the version of an rpm's source package is known without its epoch and the bound has one.
- **A product row** is read after the package rows, wherever it stands. When a package row covers the build that ships the product, the product row is not used: a distribution fixes flaws without changing the version the program prints. For the same reason it may say `affected` only about a build that is not the distribution's: no installed package ships the product, or a row for this platform names a distribution package of the product that is not installed (a package from nginx.org looks like that). Otherwise the answer is `version_unknown`. "Not affected" from a product row always holds, also for a package of the product that no row covers. Several rows for one product are several version ranges.
- Nothing that a row names is installed: `not_applicable`, no finding.

| Applicability | Exposure | Any mitigation true | Verdict | Basis |
| --- | --- | --- | --- | --- |
| not_affected | any | any | `not_affected` | version |
| version_unknown | any | any | `version_unknown` | no row for this platform |
| affected | none defined | no | `exposed` | unconditional |
| affected | true | no (false or unknown) | `exposed` | condition met; note unknown mitigations |
| affected | false | any | `affected_not_exposed` | precondition false |
| affected | true, unknown or none | yes | `affected_not_exposed` | mitigation applied |
| affected | unknown | no (false or unknown) | `affected_exposure_unknown` | lists missing facts |

`missing_facts` of an `affected_exposure_unknown` finding is never empty: it names the unknown facts the condition depended on or, when the condition failed at run time, the fact the failing part read, with the error in `notes`. A condition that fails without reading any fact is an evaluation error, reported under `detections_failed`.

This table is total and must be covered by a truth-table test. Priority: equals severity for every affected verdict, except that `affected_not_exposed` is lowered one level only when the detection is `T1` with `may_lower`, the scan is not in `--strict` mode and the content is not older than its expiry. Otherwise the report says why lowering was not applied. `not_affected` and `not_applicable` are omitted from the default report and counted in the summary.

Lint rules (errors): schema violation; CEL that fails type-check or exceeds the cost limit; a `requires` entry outside the catalogue or allowlist; a variable used in an expression with no matching `requires`; missing mandatory tests; a failing embedded test; `may_lower` without `T1` and approver; evidence missing; a version bound that does not parse under the row's comparator, or an `introduced` that is not below `fixed`; an Ubuntu or Alpine row whose release is not the two-part `VERSION_ID`; a `matches()` pattern that is not a literal or compiles to more than 1000 instructions. Lint warnings: an exposure expression that references only runtime facts (`unit[].active`, `listeners`, `proc`) and no persisted fact; a row that an earlier row for the same package makes unreachable, or whose fixed version is a module build.

## 6. Probes (remote, unauthenticated)

Optional `probes` array. Version 0.1 supports HTTP fingerprints only, and a match looks at one response header. The body is never matched:

```json
{"id": "p1", "protocol": "http", "request": {"method": "GET", "path": "/"},
 "match": {"header": "Server", "regex": "^nginx/([0-9.]+)", "version_group": 1},
 "affected": {"scheme": "generic", "introduced": "0.6.18", "fixed": "1.20.1"},
 "result": "potential"}
```

Safe-check lint: method GET, HEAD or OPTIONS only; no request body; path at most 200 characters with no `..`, no percent-encoded dots or slashes, no query longer than 100 characters; at most 3 requests per detection; redirects not followed across hosts. A probe match yields a finding with verdict `potential` (confidence `remote_banner`). A probe can add a finding or raise one; it can never clear or lower one.

TLS certificates are verified. `provaset scan --probe-insecure-tls` switches that off for labs, prints a warning and is noted on every finding it produced. `provaset run` has no such setting.

## 7. Content index, signing and the scanner's trust rules

`content/index.json` (validated by `schema/index.schema.json`):

```json
{"schema_version": "1.0", "content_version": 42, "generated_at": "2026-12-24T00:00:00Z",
 "expires_at": "2027-01-07T00:00:00Z", "min_engine": "0.1.0",
 "entries": [{"id": "CVE-2024-47176", "path": "detections/CVE-2024-47176.json", "sha256": "<hex>", "size": 1234, "tier": "T3"}],
 "revoked": ["CVE-2020-0000"]}
```

`content/index.json.sig` is JSON: `{"key_id": "<id>", "algorithm": "ed25519", "signature": "<base64 over the exact bytes of index.json>"}`. Public keys are JSON files: `{"key_id": "...", "algorithm": "ed25519", "public_key": "<base64 of the 32 raw bytes>"}`.

Scanner rules, in this order, each with a negative test:

1. Fetch `index.json` and `index.json.sig`. Verify the signature against a trusted key **before parsing** the index. Unknown key or bad signature: reject.
2. Parse and schema-validate the index. Reject if `content_version` is lower than the last accepted version in the state directory, or equal to it with another index than the accepted one (rollback: two indexes with one version have no order), or if `min_engine` is newer than the engine.
3. If `expires_at` is in the past: keep using last known good, mark the content stale in every report, and force strict mode. `--max-content-age` can make staleness fatal.
4. For each entry fetch the file, check size and sha256 before parsing, then schema-validate and lint it. A failing detection is skipped and reported; it never aborts the pull.
5. Run every detection's embedded tests in the new set (self-test). Activate the new set atomically only if the index verified; keep the previous set as last known good and fall back to it only when activation of the new set fails.
6. Record content version and content age in every report, plus detections loaded, evaluated and skipped (result completeness).

Sources: `file://` or a plain directory path, and `https://` base URLs (for example a GitHub raw URL ending in `/content`). An optional bearer token is read from the `PROVASET_CONTENT_TOKEN` environment variable. Size caps: index 5 MB, detection 256 KB.

`provaset scan --content <dir>` reads a signed directory without a state directory. The signature is then checked against the keys in `<dir>/keys`, which shows that the directory is intact and not who made it, or against `--trust <dir>`. A directory without a signed index is refused. `--allow-unsigned` accepts one for development only: it prints a warning, the report says `"verified": false` with content version 0, and there is no such setting for `provaset run`. A signature that does not verify is always an error, with or without that flag.

This is a single-key scheme for the prototype. `docs/SECURITY.md` must state what a production scheme adds (TUF roles and thresholds, offline root, key rotation, transparency log).

## 8. Scanner CLI

```
provaset version
provaset content pull   --source <url-or-path> --trust <dir> --state <dir> [--max-content-age <duration>]
provaset content status --state <dir>
provaset lint  <detection.json>...                 # schema, CEL type-check, lint rules, probe safe-check, embedded tests
provaset test  <detection.json>...                 # run embedded tests only
provaset eval  --detection <file> --facts <file>   # one detection against one facts file, prints the finding as JSON
provaset facts --target <target> [--for <detection.json>...] [ssh options]   # dump collected facts as JSON
provaset scan  --target <target>... (--content <dir> [--trust <dir> | --allow-unsigned] | --state <dir>)
            [--strict] [--max-content-age <duration>] [--format json|table] [--output <file>]
            [ssh options] [--probe-insecure-tls]
provaset run   --config <file>                     # loop: pull on an interval with jitter, scan targets on a schedule, write reports

ssh options: --ssh-key <file> --known-hosts <file> --ssh-insecure-host-key
```

Targets: `local:` (the machine or container the scanner runs in), `rootfs:/path` (a mounted filesystem, offline facts only), `ssh://user@host[:port]` (key from `--ssh-key` or agent; host key checked against `--known-hosts`; `--ssh-insecure-host-key` exists for labs and prints a warning), `docker:<container>` (lab use, needs the docker CLI), `http://host[:port]` or `https://` (probes only). `--target` and `--for` may be repeated or take several values. Secrets are never accepted as command-line values; they come from files or environment variables.

Several targets are scanned at the same time, at most 4. The report lists them in the order given. A target or a detection that fails never stops the others.

From one target the scanner reads `os` and `pkg` first, then the products that applicability rows still need, then the facts required by detections whose rows say "affected". No verdict depends on the others, so they are not read. `provaset facts` collects everything the named detections require.

### 8.1 Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No exposed or potential finding, or nothing wrong |
| 1 | `scan`, `eval`: at least one exposed or potential finding, also when another target could not be scanned. `lint`, `test`: at least one file with an error or a failed test |
| 2 | Usage or runtime error. `scan`: no exposed or potential finding, and at least one target could not be scanned. `content status`: no active set |
| 3 | Content verification failure |

`provaset content status` prints the active set and the last known good set as JSON and exits 0 when a set is active. `provaset run` exits 0 when it is stopped by SIGINT or SIGTERM and 2 when it cannot start.

A target could not be scanned when it cannot be reached or opened, when it is not finished within 15 minutes, when neither its distribution, nor its package list, nor any product can be identified (an empty mount point looks like that), or when it is an http target and no loaded detection has a probe. Such a target is never reported as clean: it has an `error`, no findings and no counts. The JSON report, the table and standard error all name it. A scan whose content has no usable detection writes its report and exits 2.

`provaset scan --output` checks before the scan that the file can be written. All JSON output escapes control and format characters that came from a target.

### 8.2 Report

Validated by `schema/report.schema.json`: scanner version, content version and age, whether the content was verified and whether it is stale, detections loaded and skipped with the reason, strict flag, per target: facts summary, unknown facts, findings (`id`, `title`, `verdict`, `basis`, `severity`, `priority`, `lowering` note, `tier`, `reviewed`, matched row, installed and fixed versions, evidence list of fact paths and values, missing facts, references), counts by verdict, and the detections evaluated, failed with the reason, and, for http targets, not run because they carry no probe. Those three numbers add up to the detections loaded. Findings are in detection id order.

`reviewed` is true when the detection's `provenance.reviewed_by` names somebody. The table marks every other finding with `NO` in its REVIEWED column and says at the top how many there are.

### 8.3 `provaset run`

The configuration is one YAML file. `examples/provaset.yaml` is the reference and `examples/README.md` lists the keys. Unknown keys, repeated keys and a second YAML document are errors. `version` (always 1), `content.source`, `content.trust_dir`, `content.state_dir`, `content.pull_interval`, `scan.interval`, `report.dir` and `targets` are required. `ssh.known_hosts_file` is required when there is an `ssh://` target. Defaults: `content.pull_jitter` 0, `content.max_content_age` 0 (never refuse), `scan.jitter` 0, `scan.on_start` true, `scan.strict` false, `report.format` json. Durations use Go syntax and need a unit. No key holds a secret, and none switches a host key, certificate or signature check off.

- The first pull happens at the start. Every later pull starts `pull_interval` plus a random 0 to `pull_jitter` after the end of the one before. Scan rounds follow the same rule with `scan.interval` and `scan.jitter`. When both are due, the pull goes first.
- `provaset run` exits with code 2 at the start when the configuration is wrong, when `report.dir` cannot be written, or when `content.trust_dir` is missing or holds no usable public key.
- With `on_start` one round runs right after the first pull that succeeds.
- A failed pull keeps the set that is in use, also one that an earlier process pulled. The failure is logged with the time of the next pull, which is one interval later. A round is skipped, and the log says so, while there is no content or while `max_content_age` refuses it.
- Each round writes one file to `report.dir`, `report-<UTC start time>.json` or `.txt` for a table, in one step. An existing file is never replaced and nothing is ever deleted.
- SIGINT and SIGTERM stop the pull or the round in progress. An interrupted round leaves no report. A second signal ends the process at once.

## 9. Pipeline (provaforge)

Python package in `pipeline/`. Stages, each a subcommand and a pure function over files in a work directory, so every stage can be re-run and tested alone:

1. `discover`: candidates from the CVE List delta log, the CISA KEV feed, or explicit IDs, filtered by a scope file (products and packages the scanner can collect for).
2. `research`: evidence bundle per CVE: CVE record, distribution tracker entries, vendor data, and the text of referenced advisories from an allowlist of hosts and paths, with URL (the one that answered, after redirects), fetch time and sha256. Size caps. Of a page that is too long the passages around the CVE id are kept and the gap is marked. Text is stored as data and never executed or followed.
3. `rows`: deterministic applicability rows from structured feeds (Debian security tracker, Red Hat Security Data API, Alpine secdb, OSV for Ubuntu), each row carrying its source and licence note. Product rows come from exact product names in the CVE record. When the CVE affects a package in scope, the rows of other packages are left out. Whatever a feed said that has no row (module streams, open ranges, packages out of scope, Ubuntu releases it does not mention) is listed with the reason. No model involved.
4. `extract`: Claude drafts `exposure`, `mitigations`, `requires` and test scenarios as structured output, constrained to the fact catalogue. Tool-less call. Two independent runs; disagreement is recorded and blocks auto-assembly. Every evidence quote must appear verbatim in a document that was sent to the model. An expression cannot read a version of anything, and no request may name a file that states the release. Output `origin` separates vendor-quoted observables from model-supplied ones.
5. `assemble`: detection JSON with tier `T3` (or `T2` when there is no exposure logic), provenance filled, then schema validation and `provaset lint` and `provaset test`. The draft is checked again and has to belong to the evidence in the work directory. A structured feed that could not be read stops the CVE unless `--allow-missing-feeds` is given.
6. `publish`: writes `content/detections/<id>.json` on a new branch in a git working copy, commits, pushes and opens a pull request when a GitHub remote and `gh` are available. It never writes to the default branch and never signs. It publishes only the bytes that `assemble` checked, refuses a detection that no scanner has linted unless `--allow-unlinted` is given, and lists every gap in the pull request.
7. `release`: rebuilds `index.json` (increments `content_version`, sets expiry), signs with an Ed25519 key from a file or the `PROVAFORGE_SIGNING_KEY` environment variable. Intended to run in CI on the default branch after human review. Review gate: it refuses the whole release when any detection has tier `draft` or an empty `provenance.reviewed_by`. `--allow-unreviewed` is for development only. It lifts the second rule and not the first, prints a loud warning and is refused for a key whose `key_id` does not start with `dev-`. `--revoke ID` adds an id to the revoked list and `--unrevoke ID` takes one off it. The list and the version carry over from the previous index, whose signature has to verify against a key in `content/keys` (`--accept-unverified-previous` after its key was removed). `--pending DIR` names an index that is signed and not merged yet: the new version is above it and its revocations are kept. A key whose id does not start with `dev-` needs the scanner binary. In CI, `--index-out` writes the finished index without a key, and `python -m provaforge.signing` signs it in a job of its own after comparing it with the reviewed files.

Model calls go through one interface with three backends: `anthropic` (the official Python SDK), `replay` (recorded responses, used by tests) and `record`. No API key is needed to run the test suite.

## 10. Quality bar

- `go build ./...`, `go vet ./...` and `go test ./...` pass. `pytest` passes in `pipeline/` without network access or an API key.
- Version comparators are tested with published edge cases (epochs, tildes, carets, letters versus digits, missing revision).
- The verdict table has a complete truth-table test. Content verification has negative tests for: tampered index, tampered detection, wrong key, missing signature, rollback, expired content, oversized file.
- Collectors are tested against fixture directory trees and recorded command output, with no network.
- The lab harness proves each sample detection end to end on vulnerable, fixed and feature-off targets, in live mode and in offline rootfs mode.
- No secrets, private keys or tokens in the repository. `.dev-keys/` is git-ignored.
