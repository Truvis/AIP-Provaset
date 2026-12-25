# Authoring detections

A detection is one JSON file that says which package versions are affected by a vulnerability and, optionally, which configuration makes the flaw reachable. The scanner evaluates it against facts collected from a target. `docs/SPEC.md` sections 3 to 6 are the contract. `schema/detection.schema.json` is the machine-readable form. This guide shows how to write one that passes lint and review.

Three rules to keep in mind while writing:

- A detection is data. It cannot run a command. It can only ask for facts from the closed catalogue in section 3.
- Version rows come from structured feeds (distribution trackers, vendor data). Do not type a fixed version from memory or from a model's answer.
- Unknown is never "not exposed". If a fact cannot be read, the finding stays at vendor severity and names the missing fact.

## 1. Workflow

```sh
make build                                              # bin/provaset
bin/provaset lint content/detections/CVE-2026-12345.json   # schema, CEL type-check, lint rules, embedded tests
bin/provaset test content/detections/CVE-2026-12345.json   # embedded tests only
bin/provaset eval --detection content/detections/CVE-2026-12345.json --facts facts.json
bin/provaset facts --target docker:lab-debian12 --for content/detections/CVE-2026-12345.json > facts.json
```

1. Create `content/detections/<ID>.json`. The file name is the `id` plus `.json`.
2. Fill the applicability rows from the feeds, then `requires`, `exposure`, `mitigations` and the tests.
3. Run `provaset lint` until it reports no error. Read every warning.
4. Open a pull request. A person other than the author reviews it against the checklist in section 8.
5. After the merge, the release step rebuilds and signs the index. A detection that is not in the signed index is never loaded by a scanner.

`provaset facts` shows what the collectors really return on a target. Use it to check key names and token lists before writing an expression against them.

## 2. A worked example

The full file is `examples/detections/PROVASET-EXAMPLE-0001.json`. It is synthetic: the product `exampled` and its advisory do not exist. It is linted in CI, so it stays valid as the format changes. The fragments below are parts of that file.

### 2.1 Identity, severity and references

```json
{
  "schema_version": "1.0",
  "id": "PROVASET-EXAMPLE-0001",
  "aliases": [],
  "title": "Synthetic example: exampled remote administration accepts unauthenticated requests",
  "summary": "A worked example for docs/AUTHORING.md. It does not describe a real vulnerability. The flaw is reachable only when the service is enabled and remote_admin is on.",
  "severity": {
    "label": "high",
    "cvss_v3": 8.1,
    "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
  },
  "kev": false,
  "taxonomy": {
    "type": "configuration",
    "products": ["exampled"]
  },
  "references": [
    {"url": "https://example.com/advisories/exampled-2026-001", "kind": "advisory"},
    {"url": "https://example.com/tracker/PROVASET-EXAMPLE-0001", "kind": "tracker"}
  ]
}
```

- `id` is `CVE-YYYY-NNNN` for a CVE. A check without a CVE, and a second detection for a CVE that needs one, gets `CHK-YYYY-NNNN` (`docs/CONTENT_LAYOUT.md` section 4).
- `severity.label` is the vendor severity: `critical`, `high`, `medium`, `low`, `info` or `unknown`. Take it from the source. Do not adjust it for how likely you think exposure is: that is what `exposure` is for.
- `kev` is true when the CVE is in the CISA Known Exploited Vulnerabilities catalogue.
- `taxonomy` puts the detection into lists and filters. `type` is `version` when the installed version alone decides and `configuration` when there is an `exposure` or a mitigation. `products` names what has the flaw, `subsystems` the part of it as `product/part`, `tags` what an attack gives, as the sources say it. Use words from `content/taxonomy.yaml` only. A new product goes into that file first. `provaforge catalogue --check` finds unknown words and contradictions with the rows and conditions. Platforms, severity and "known exploited" do not belong here (`docs/CONTENT_LAYOUT.md`).
- Reference kinds: `advisory`, `cve`, `tracker`, `vendor`, `patch`, `article`, `other`. At least one reference is required.

### 2.2 Applicability rows

```json
{
  "applicability": {
    "rows": [
      {
        "id": "debian-12",
        "ecosystem": "deb",
        "distro": "debian",
        "release": "12",
        "package": "exampled",
        "package_kind": "source",
        "introduced": null,
        "fixed": "2.4.1-1+deb12u2",
        "status": "fixed",
        "source": {"name": "example-tracker", "url": "https://example.com/tracker/PROVASET-EXAMPLE-0001", "licence": "unstated"}
      },
      {
        "id": "rhel-9",
        "ecosystem": "rpm",
        "distro": "rhel",
        "release": "9",
        "package": "exampled",
        "package_kind": "binary",
        "introduced": null,
        "fixed": "2.4.1-3.el9_4",
        "status": "fixed",
        "source": {"name": "example-tracker", "url": "https://example.com/tracker/PROVASET-EXAMPLE-0001", "licence": "unstated"}
      },
      {
        "id": "alpine-3.19",
        "ecosystem": "apk",
        "distro": "alpine",
        "release": "3.19",
        "package": "exampled",
        "package_kind": "binary",
        "introduced": null,
        "fixed": null,
        "status": "unfixed",
        "source": {"name": "example-tracker", "url": "https://example.com/tracker/PROVASET-EXAMPLE-0001", "licence": "unstated"}
      }
    ]
  }
}
```

How rows are read: a row matches when its `ecosystem`, `distro` and `release` match the target and its package is installed. Among rows for the same package the first match decides, so order them from the most specific release to the least. Rows for different packages are all decided, and the worst answer counts: `affected`, then `version_unknown`, then `not_affected`. A flaw that sits in several packages needs a row for each of them on each release.

| Field | Meaning |
| --- | --- |
| `ecosystem` | `deb`, `rpm`, `apk` or `product`. It selects the version comparator |
| `distro` | The `ID` from `/etc/os-release`: `debian`, `ubuntu`, `rhel`, `alpine` and so on |
| `release` | The major version, or the exact `VERSION_ID` for Ubuntu and Alpine such as `22.04` or `3.19`. `9` matches `9.4`. `3.19` matches `3.19.1`. `1` does not match `12` |
| `package`, `package_kind` | A binary package name, or a source package name with `"package_kind": "source"`. Distribution trackers usually publish source package names. A source row matches every installed binary built from that source and compares the source version |
| `binaries` | Optional, only for source rows: the binary packages that carry the flaw, for example `["libc6"]` for a flaw in the loader of glibc. Without it one old binary of the source makes the host affected, also an empty one that an earlier release left behind. List every package that ships the code, or leave the field out |
| `fixed` | The first fixed version in the native format, epoch included. Required when `status` is `fixed` |
| `introduced` | The first affected version, or null when every earlier version is affected |
| `status` | `fixed`: affected below `fixed`. `unfixed`: affected at any version, `fixed` must be null. `not_affected`: this release is not affected |
| `source` | The feed the row came from, its URL and a licence note. See `docs/LIMITS.md` section 3 for why the licence note matters |

A `product` row has `distro`, `release` and `package_kind` set to null. Its `package` is one of the known products (`nginx`, `openssh`, `httpd`), versions are compared with the `generic` comparator, and `requires` must hold the matching `{"fact": "product", "name": ...}` request. Use a product row for software installed outside the package manager. It is read last. The scanner does not let it say "affected" about a distribution's own build, because distributions backport fixes without changing the upstream version. It tells such a build from a third-party one by the package rows, so name the distribution's package in them. Write one product row per version range when the fix exists on several upstream branches.

Results that do not need exposure logic:

- Package not installed for any row: `not_applicable`. Nothing is listed.
- Package installed, no row for this distribution and release: `version_unknown`. It is listed, because the scanner cannot say the host is safe.
- An rpm module build (`.module` in its release): `version_unknown`. Module streams have their own fixed versions and rows cannot name a stream.
- Installed version at or above `fixed`, below `introduced`, or status `not_affected`: `not_affected`.

### 2.3 Fact requests

```json
{
  "requires": [
    {"fact": "unit", "name": "exampled.service"},
    {"fact": "kv", "path": "/etc/exampled/exampled.conf", "format": "equals"}
  ]
}
```

`requires` lists every fact the expressions read, apart from `os` and `pkg`, which are always collected. The lint rejects an expression that uses a variable with no matching request, and a request outside the catalogue or the path allowlist.

### 2.4 Exposure

```json
{
  "exposure": {
    "expr": "unit[\"exampled.service\"].enabled && \"remote_admin\" in kv[\"/etc/exampled/exampled.conf\"] && \"on\" in kv[\"/etc/exampled/exampled.conf\"][\"remote_admin\"]",
    "description": "exampled is enabled and remote_admin is on",
    "origin": "quoted",
    "evidence": [
      {"quote": "Only installations with remote_admin = on are affected.", "url": "https://example.com/advisories/exampled-2026-001"}
    ]
  }
}
```

`exposure` answers one question: on a host with an affected version, is the vulnerable code reachable? It is a CEL expression that returns a boolean.

- `origin` is `quoted` when the vendor states the observable itself (the setting, the directive, the service). It is `model` when the author or a model had to work out what to look at. Reviewers look hardest at `model`.
- `evidence` holds at least one verbatim quote and the URL it was read at. Quote the sentence that states the condition. Do not paraphrase inside `quote`.
- Leave `exposure` out, or set it to null, when the advisory states no condition. An affected host is then `exposed` without conditions.

### 2.5 Mitigations

```json
{
  "mitigations": [
    {
      "id": "m1",
      "expr": "\"admin_bind\" in kv[\"/etc/exampled/exampled.conf\"] && kv[\"/etc/exampled/exampled.conf\"][\"admin_bind\"] == [\"127.0.0.1\"]",
      "description": "The administration interface is bound to loopback only",
      "origin": "model",
      "evidence": [
        {"quote": "As a workaround, restrict the administration interface to the loopback address.", "url": "https://example.com/advisories/exampled-2026-001"}
      ]
    }
  ]
}
```

A mitigation is a condition that, when true, makes an affected host `affected_not_exposed` even though the exposure condition holds. Each one has an `id` that is unique in the detection, and the same `origin` and `evidence` fields as `exposure`. A mitigation that is unknown does not help: the finding stays `exposed` and the report notes the unknown mitigation.

### 2.6 Validation and provenance

```json
{
  "validation": {"tier": "T3", "may_lower": false, "fixtures": [], "approved_by": []},
  "provenance": {
    "authored_by": "human",
    "pipeline_version": null,
    "model": null,
    "reviewed_by": ["reviewer-a"],
    "sources": [
      {"url": "https://example.com/advisories/exampled-2026-001", "sha256": null, "fetched_at": null},
      {"url": "https://example.com/tracker/PROVASET-EXAMPLE-0001", "sha256": null, "fetched_at": null}
    ]
  }
}
```

| Tier | Meaning | May lower a priority |
| --- | --- | --- |
| `T1` | Validated in the lab on the fixtures listed in `fixtures` | Only with `may_lower: true` and a named `approved_by` |
| `T2` | Authoritative structured data only. No `exposure`, no `mitigations` | No |
| `T3` | Derived from an advisory and reviewed by a person | No |
| `draft` | Work in progress. Never released | No |

`authored_by` is `human`, `pipeline` (assembled by provaforge) or `ai-assisted` (drafted by a model outside the pipeline). The pipeline fills `pipeline_version`, `model`, and the sha256 and fetch time of each source. A reviewer adds their name to `reviewed_by` before the merge. The release step refuses a detection without one, and the scanner marks its findings as unreviewed.

### 2.7 Tests

Every detection carries its own tests. Each test is a facts document, an optional list of unknown paths and the expected result. The first test of the example:

```json
{
  "name": "vulnerable package, remote_admin on",
  "facts": {
    "os": {"id": "debian", "version_id": "12", "family": "debian"},
    "pkg": {"exampled": {"version": "2.4.1-1", "source": "exampled", "manager": "dpkg", "arch": "amd64"}},
    "unit": {"exampled.service": {"enabled": true}},
    "kv": {"/etc/exampled/exampled.conf": {"remote_admin": ["on"]}}
  },
  "unknown": [],
  "expect": {"verdict": "exposed", "basis": "condition_met", "priority": "high"}
}
```

The example has seven tests. Together they walk the verdict table:

| Test | Facts that differ | Expected verdict | Basis |
| --- | --- | --- | --- |
| vulnerable package, remote_admin on | | `exposed` | `condition_met` |
| fixed package | version `2.4.1-1+deb12u2` | `not_affected` | `version` |
| vulnerable package, remote_admin not set | the key is absent from the file | `affected_not_exposed` | `precondition_false` |
| vulnerable package, remote_admin on, bound to loopback | `admin_bind` is `127.0.0.1` | `affected_not_exposed` | `mitigation_applied` |
| vulnerable package, unit state could not be read | `unit` absent and listed in `unknown` | `affected_exposure_unknown` | `exposure_unknown` |
| package not installed | `pkg` is empty | `not_applicable` | |
| installed on a release with no row | Debian 11 | `version_unknown` | `no_row_for_platform` |

The two `affected_not_exposed` tests expect priority `high`. The detection is `T3`, so nothing is lowered.

## 3. The fact catalogue

These are the only things a detection can ask for. `os` and `pkg` are always collected and are not listed in `requires`.

| Request | CEL variable | Value | Live source (read-only) | Offline `rootfs:` |
| --- | --- | --- | --- | --- |
| always | `os` | `os.id`, `os.version_id`, `os.family`, `os.pretty_name` | `/etc/os-release` | same |
| always | `pkg` | `pkg[name].version`, `.source`, `.source_version`, `.manager`, `.arch` | dpkg status, rpm database, apk database | same |
| `{"fact":"unit","name":N}` | `unit` | `unit[N].enabled`, `unit[N].active`, both booleans | `systemctl is-enabled`, `systemctl is-active`. Falls back to unit-file symlinks for `enabled` | `enabled` from symlinks, `active` unknown |
| `{"fact":"listeners"}` | `listeners` | list of `proto`, `address`, `port`, `process`. Helper `listening(proto, port)` | `ss -H -lntu` | unknown |
| `{"fact":"sshd"}` | `sshd` | `sshd[keyword]`, a string. Keywords are lower-case. A repeated keyword keeps all values joined by one space | `sshd -T`. Falls back to parsing `sshd_config` with `Include`, `Match all` and built-in defaults | file parse |
| `{"fact":"nginx"}` | `nginx` | `nginx.version`, `nginx.modules`, `nginx.directives` (each with `name`, `args`, `context`). Helper `nginx_has(name)` | `nginx -V` and the parsed configuration with includes, starting from the file a running nginx uses | file parse of the default file. Version unknown unless a package supplies it |
| `{"fact":"kv","path":P,"format":F}` | `kv` | `kv[P][key]`, a list of tokens. Keys are lower-case. The last assignment wins | file read | same |
| `{"fact":"file","path":P}` | `file` | `file[P].exists`, `.mode` (for example `"0644"`), `.size` | stat | same |
| `{"fact":"sysctl","key":K}` | `sysctl` | `sysctl[K]`, a string | `/proc/sys` | unknown |
| `{"fact":"proc","name":N}` | `proc` | `proc[N].running` | process list | unknown |
| `{"fact":"product","name":N}` | `product` | `product[N].version` | fixed version commands: `nginx -v`, `sshd -V`, `httpd -v` | absent when none of the product's known binaries exists, else unknown |

`format` for `kv` is `space` (`Key value value`) or `equals` (`key = value`).

Files with sections (`[auth.anonymous]`) need the full key. With format `equals` every key is there as `key` and as `section.key`, in lower case: `kv[P]["auth.anonymous.enabled"]`. When two sections set the same key, the plain `kv[P]["enabled"]` is unknown, because it has no single value. In a test, write such a key as `"enabled": ["<set in more than one section>"]`. Use the full key whenever the file has sections, also when only one of them sets the key today.

Helpers available in every expression:

| Helper | Returns |
| --- | --- |
| `listening(proto, port)` | true when something listens on that protocol (`"tcp"` or `"udp"`) and port |
| `nginx_has(name)` | true when the parsed nginx configuration contains the directive |
| `vercmp(scheme, a, b)` | -1, 0 or 1. Schemes: `deb`, `rpm`, `apk`, `generic` |

Parameter rules, checked by the schema, the lint and again by the scanner:

- A parameter matches `^[A-Za-z0-9_.@:+/-]{1,200}$`.
- Unit, process and product names and sysctl keys contain no `/` and no `..`, and start with a letter, a digit or an underscore.
- A path is absolute and clean (no `..`, no `//`, no `/./`, no trailing slash) and starts with one of `/etc/`, `/usr/lib/systemd/`, `/lib/systemd/`, `/usr/local/etc/`, `/opt/`, `/proc/sys/`.
- Always denied: `/etc/shadow`, `/etc/gshadow` and their backup copies, SSH host private keys under `/etc/ssh/`, and any file ending `.key` or `.pem`.
- Product names are a closed list: `nginx`, `openssh`, `httpd`.

What a collector returns is limited on purpose. `kv` returns parsed keys and tokens, never the file. `file` returns metadata, never content. Do not request a `kv` file that stores passwords or tokens as values: the tokens can end up as evidence in a report. The collector replaces the value of a key that names a secret by `<redacted>`, and keeps switches such as `off`. A comparison with a redacted value is false whatever the file says, so test only whether the key is set (`"requirepass" in kv[P]`) or how many tokens it has. The lint warns about it. The names are a list in `internal/model/catalog.go`, and a list misses things.

If the fact you need is not in this table, the detection cannot be written yet. A new fact type is an engine change, with its own collector, tests and release. Do not approximate it with a fact that is nearly right.

## 4. Writing expressions

Expressions are CEL. They are type-checked against the catalogue at lint time, they have no I/O, and they run under a cost limit.

### 4.1 Unknown facts

A fact that could not be collected is listed in the facts document under `unknown` with a canonical path:

| Path | Fact |
| --- | --- |
| `os`, `pkg`, `listeners`, `sshd`, `nginx` | the whole group |
| `nginx.version`, `nginx.modules` | one part of the nginx fact |
| `unit.<name>.enabled`, `unit.<name>.active` | one field of one unit |
| `kv.<path>`, `file.<path>` | one file |
| `sysctl.<key>`, `proc.<name>`, `product.<name>` | one key, process or product |

Logic over unknowns is three-valued:

| Expression | Result |
| --- | --- |
| `true \|\| unknown` | true |
| `false && unknown` | false |
| anything else that touches an unknown | unknown |

An unknown exposure with no true mitigation gives `affected_exposure_unknown`, and the finding lists the paths the result depended on.

Two more things evaluate to unknown, never to false:

- Reading a fact group that was not collected and is not listed as unknown.
- An expression that fails at run time, for example a lookup of a key that is not in a map. The finding's `missing_facts` names the fact that the failing part read (for a missing key, `kv.<path>`), although that fact was collected, and `notes` has the error.

### 4.2 Guard optional keys

A configuration key that is not set is not in the map. `kv[P]["remote_admin"]` on a file without that key fails, so the whole expression is unknown. When "not set" has a known meaning, test for the key first:

```
"remote_admin" in kv["/etc/exampled/exampled.conf"] && "on" in kv["/etc/exampled/exampled.conf"]["remote_admin"]
```

If the key is absent, the left side is false and the result is false. Write it this way only when the vendor's default is the safe value. If the default is the vulnerable value, invert the test so that an absent key counts as exposed:

```
!("remote_admin" in kv["/etc/exampled/exampled.conf"]) || "on" in kv["/etc/exampled/exampled.conf"]["remote_admin"]
```

A `kv` file that does not exist is a known empty map. A file that exists and cannot be read is unknown.

### 4.3 Persisted state beats runtime state

A stopped service is not "not exposed": it may start at the next boot. Base an exposure condition on what is persisted (`unit[N].enabled`, `kv`, `sshd`, `nginx.directives`, `file`) and add runtime facts (`unit[N].active`, `listeners`, `proc`) only as extra evidence. The lint warns about an exposure expression that reads runtime facts alone. Runtime facts are also unknown on every offline scan.

### 4.4 Patterns

| Intent | Expression |
| --- | --- |
| A service is enabled | `unit["cups-browsed.service"].enabled` |
| A space-separated option includes a token | `"cups" in kv["/etc/cups/cups-browsed.conf"]["browseremoteprotocols"]` |
| An sshd option has a value | `sshd["logingracetime"] != "0"` |
| An nginx directive is present | `nginx_has("resolver")` |
| A port is open | `listening("udp", 631)` |
| A file exists | `file["/etc/exampled/feature.flag"].exists` |
| A kernel setting | `sysctl["kernel.unprivileged_userns_clone"] == "1"` |
| A version test inside a condition | `vercmp("generic", product["nginx"].version, "1.20.1") < 0` |

Keys in `kv` and `sshd` are lower-case whatever the file says. Values are strings or lists of strings. Compare numbers as strings, or the type-check fails.

## 5. Tests

Tests are mandatory, and a failing test is a lint error. The scanner also runs them when it loads content, and skips a detection whose tests fail.

Required coverage:

- At least one test that expects `exposed` and one that expects `not_affected`.
- When the detection has `exposure` or `mitigations`: at least one test for `affected_not_exposed` and one for `affected_exposure_unknown`.

Good practice beyond the minimum: one test per mitigation, one per applicability row family (deb, rpm, apk), one for a release with no row, and one for each way an optional key can be absent.

A test supplies:

- `facts`: a facts document in the shape of `schema/facts.schema.json`. Supply only what the detection reads. A fact group you leave out is "not collected".
- `unknown`: canonical unknown paths, in addition to any listed inside `facts.unknown`.
- `expect.verdict`: mandatory. One of `exposed`, `affected_exposure_unknown`, `affected_not_exposed`, `version_unknown`, `not_affected`, `not_applicable`.
- `expect.basis`, `expect.priority`, `expect.missing_facts`: optional. When present they must match exactly.

`potential` cannot be expected by an embedded test, because probes do not run there.

Embedded tests prove that the expression does what the author intended on the facts the author imagined. They do not prove that a real host produces those facts. That is what a lab fixture proves, and it is the difference between `T3` and `T1`.

## 6. Probes

A probe is an optional remote check for `http://` and `https://` targets. Version 0.1 supports one kind: match one response header and, optionally, compare a captured version.

```json
{"id": "p1", "protocol": "http", "request": {"method": "GET", "path": "/"},
 "match": {"header": "Server", "regex": "^nginx/([0-9.]+)", "version_group": 1},
 "affected": {"scheme": "generic", "introduced": "0.6.18", "fixed": "1.20.1"},
 "result": "potential"}
```

Safe-check rules, enforced by the schema and the probe lint: method `GET`, `HEAD` or `OPTIONS`. No body. Path at most 200 characters, with no `..` and no percent-encoded dots or slashes. Query at most 100 characters. At most three probes per detection. Redirects are not followed to another host.

A match gives a `potential` finding with confidence `remote_banner`. A version outside the range gives nothing. A probe never clears or lowers a finding. Do not write a probe that sends anything a server could treat as an attack, and do not put exploit strings in a path.

## 7. Lint

`provaset lint` reports errors and warnings. A detection with an error is not loaded.

| Code | Severity | Meaning |
| --- | --- | --- |
| `parse` | error | The file is not valid JSON, or has an unknown field |
| `schema` | error | The document violates `schema/detection.schema.json` |
| `cel_compile` | error | An expression does not parse or type-check against the catalogue, or gives `matches()` a pattern that is not a literal |
| `cel_cost` | error | An expression exceeds the cost limit, or a `matches()` pattern compiles to more than 1000 instructions. Nested repeat counts such as `((a{0,10}){0,10}){0,10}` do that |
| `requires_catalogue` | error | A `requires` entry is outside the catalogue or the path allowlist |
| `requires_missing` | error | An expression uses a variable with no matching `requires` entry |
| `tests_missing` | error | Mandatory test coverage is missing |
| `test_failed` | error | An embedded test does not produce the expected result |
| `may_lower` | error | `may_lower` without tier `T1` and an approver |
| `evidence_missing` | error | A condition has no evidence quote |
| `duplicate_id` | error | Two rows, two mitigations or two probes share an id |
| `probe_unsafe` | error | A probe breaks a safe-check rule |
| `row_bounds` | error | `introduced` or `fixed` does not parse as a version of the row's ecosystem, or `introduced` is not below `fixed` |
| `row_release` | error | An Ubuntu or Alpine row without the exact release (`24.04`, `3.19`) |
| `row_unreachable` | warning | An earlier row for the same package covers this row's release, or `fixed` is a module build |
| `redacted_value` | warning | An expression reads the value of a `kv` key that names a secret |
| `runtime_only` | warning | The exposure expression reads only runtime facts |

The code strings are defined in `internal/model`. If this table and the code disagree, the code is right.

## 8. Review checklist

For the reviewer of a detection pull request. Tick every line or reject.

- [ ] Each applicability row matches its feed today: package name, release, fixed version, status. The row's `source.url` opens the entry it was taken from.
- [ ] No fixed version was typed from memory or taken from a model.
- [ ] Every `quote` appears word for word at its `url`.
- [ ] The exposure expression tests the setting the quote names, in the file and under the key where the product really keeps it. This is the most common error in drafted conditions.
- [ ] The default is handled the right way round: an absent key counts as exposed when the vulnerable value is the default.
- [ ] `origin` is `model` wherever the vendor did not name the observable.
- [ ] No `kv` request targets a file that stores secrets as values.
- [ ] The exposure condition does not rest on runtime state alone.
- [ ] The tests cover every mitigation and every way a key can be absent, and each expected verdict is the one you would defend to a customer.
- [ ] Tier is `T3` or `T2` unless lab fixtures exist and are listed. `may_lower` is false unless a named approver has signed off on a `T1` validation.
- [ ] A change that removes a finding (a deleted row, a status changed to `not_affected`, a new mitigation) has the same evidence as a new condition would need.
- [ ] `provaset lint` passes with no error, and you have read the warnings.
- [ ] Your name is in `provenance.reviewed_by`.
