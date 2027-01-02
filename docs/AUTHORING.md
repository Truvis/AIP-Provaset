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
bin/provaset why --content content --allow-unsigned --facts facts.json CVE-2026-12345   # in one sentence, with the version data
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

How rows are read: a row matches when its `ecosystem`, `distro` and `release` match the target and its package is installed. Among rows for the same package the first match decides, so order them from the most specific release to the least. A row for RHEL 9.4 is not used for a package that was built for 9.5 (`el9_5` in its release): add a row for `9` as well.

**Several ranges for one package.** When a vendor fixes several branches at once, write one row per branch, all with the same `release`: `introduced` `8.0.0` and `fixed` `8.0.17`, then `8.2.0` and `8.2.3`. The package is affected when it is in any of them. The ranges must not overlap. A row that overlaps with an earlier one is not used, and lint names it. For packages that the vendor builds itself, write the bounds without the revision of a package (`6:7.2.11`, `0:8.0.17`): such a bound holds for every builder.

**A row says "not affected" only about builds of its release.** A package of a newer release, another stream or another vendor sorts above your fixed version whether it has the fix or not. The scanner sees from the version and the vendor where a build comes from (`docs/SPEC.md` section 5.2) and asks the rows of that release, yours first and then those of the feeds. When nobody can say, the answer is `version_unknown` with the reason. For you that means:

- Write a row for every release the feed has, also for the newer ones. They decide about their packages on older hosts. Rows with ranges that you add for such packages by hand (`debian-12-other-origin`) are not needed and make a detection hard to read.
- A package from backports (`~bpo12+1`) is judged by the row of the release that it was made from. Write a row with a `~bpo` bound only when the backport got its fix in another version.
- `not_affected` for a release means "the package of this release never had the flaw". It is not believed for a build that is known to be from elsewhere.
- In the embedded tests there are no feeds. A test sees the marks in the version and the `vendor` of the package, and nothing about what a release has published. Give `vendor` in a test of a package from elsewhere when the package manager records it: `"vendor": "CentOS Hyperscale SIG"`.
- Test one build from elsewhere for each row that ends with "fixed": the package of the next release without the fix (expect the affected verdict), and one of a vendor (expect `version_unknown`, or what a product row says).
 Rows for different packages are all decided, and the worst answer counts: `affected`, then `version_unknown`, then `not_affected`. A flaw that sits in several packages needs a row for each of them on each release.

A package with the fix does not end the matter for a server. When your detection asks for `instances`, `product`, `sshd`, `nginx` or `httpd`, the scanner also looks whether the program that runs is from before the update or another build, and answers `version_unknown` then. When a feed later raises the fixed version of a release above that of your row, the answer for the versions between is `version_unknown` too, and the next release of the content is refused until the row is corrected.

| Field | Meaning |
| --- | --- |
| `ecosystem` | `deb`, `rpm`, `apk` or `product`. It selects the version comparator |
| `distro` | The `ID` from `/etc/os-release`: `debian`, `ubuntu`, `rhel`, `alpine` and so on |
| `release` | The major version, or the exact `VERSION_ID` for Ubuntu and Alpine such as `22.04` or `3.19`. `9` matches `9.4`. `3.19` matches `3.19.1`. `1` does not match `12` |
| `package`, `package_kind` | A binary package name, or a source package name with `"package_kind": "source"`. Distribution trackers usually publish source package names. A source row matches every installed binary built from that source and compares the source version |
| `binaries` | Optional, only for source rows: the binary packages that carry the flaw, for example `["libc6"]` for a flaw in the loader of glibc. Without it one old binary of the source makes the host affected, also an empty one that an earlier release left behind. List every package that ships the code, or leave the field out |
| `module` | Optional, only for `rpm` rows: the module stream the row holds for, as `name:stream`, for example `nodejs:18`. Such a row is compared only with packages of that stream. A row without it is never compared with a module build |
| `fixed` | The first fixed version in the native format, epoch included. Required when `status` is `fixed` |
| `introduced` | The first affected version, or null when every earlier version is affected |
| `status` | `fixed`: affected below `fixed`. `unfixed`: affected at any version, `fixed` must be null. `not_affected`: this release is not affected |
| `source` | The feed the row came from, its URL and a licence note. See `docs/LIMITS.md` section 3 for why the licence note matters |

A `product` row has `distro`, `release` and `package_kind` set to null. Its `package` is one of the known products (`nginx`, `openssh`, `httpd`, `tomcat`), versions are compared with the `generic` comparator, and `requires` must hold the matching `{"fact": "product", "name": ...}` request. Use a product row for software installed outside the package manager. It is read last. The scanner does not let it say "affected" about a distribution's own build, because distributions backport fixes without changing the upstream version. It tells such a build from a third-party one by the package rows, so name the distribution's package in them. Write one product row per version range when the fix exists on several upstream branches.

Versions without a condition do not need a detection. The feeds of the distributions come as bundles of rows (`docs/SPEC.md` section 7.1). A detection decides about the packages and releases it has rows for, and the bundles about all others. It does so for its id and for every CVE id in `aliases`: list a CVE there only when the condition and the rows hold for it too, because the rows of the feeds for that CVE are then not shown for these packages. So write the rows for every release you checked the condition on, and none for a release you did not look at: there the bundle reports the CVE without a condition.

For a kernel name the source package of the feed (`linux`, `linux-aws`, `kernel`). The scanner matches the signed images to it and compares the kernel that runs. When that one is not an installed package, the answer is `version_unknown`.

Results that do not need exposure logic:

- Package not installed for any row: `not_applicable`. Nothing is listed.
- Package installed, no row for this distribution and release: `version_unknown`. It is listed, because the scanner cannot say the host is safe. When the content has a complete feed for the release, that feed decides, and a CVE it has no row for is counted and not listed.
- An rpm module build without a row for its stream: `version_unknown`. Module streams have their own fixed versions. `module` names the stream.
- A build that is not from the release, and no row or feed that knows it: `version_unknown`, with a note that names the package and says why.
- Installed version at or above `fixed` and from the release, below `introduced`, or status `not_affected`: `not_affected`.

### 2.2.1 Rows that the feeds do not give

Three kinds of rows are missing in every feed, and a check without them is silent or wrong. The detection engine makes them for its own checks. Whoever writes one by hand has to ask for them.

| Kind | Why | How |
| --- | --- | --- |
| Builds between two minor releases of Red Hat | Red Hat repairs 9.1 while 9.2 is being built. `2.4.53-11.el9` of 9.2 sorts above the fix `2.4.53-7.el9_1.5` and has the flaw | `python -m provaforge.forge widen content/detections/<ID>.json --lists DIR` says which builds the check calls clean, and `--write` adds a row and a test. It reads the change log of CentOS Stream. When that does not name the flaw it says so, and you have to look |
| Packages of the maker | `docker-ce`, `mongodb-org-server`: the feeds of the distributions do not know them, so the check says nothing | A `binary` row for each release with the versions of the project as bounds, without a revision (`"introduced": "7.0", "fixed": "7.0.28"`), and one row for each branch. An epoch belongs in front (`5:27.1.1` for the deb of Docker, `3:27.1.1` for the rpm) |
| Fixes that somebody has to switch on | An update can bring a setting and leave it off (Postfix and `smtpd_forbid_bare_newline`). The feed calls the updated build fixed, and it is open | The row ends where the project made the safe value the default (`3.9`), not at the version of the feed. When no version does that, the status is `unfixed`. The condition then tells the machines apart |

Whoever reviews a check asks three questions about this, which the checklist of section 8 does not have yet. Does the update alone end the flaw? Does `widen` find nothing, and are the packages of the maker named? Does the program know the setting, or does it stand on a single page and not in the manual? The first blind trial had one invented setting, and both readers took it over.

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
- `met` and `not_met` are optional: what it means that the expression is true, and that it is false, in one sentence of at most 120 characters each. The console and the reports show them beside the values that were read, for example "The administration interface is switched on." Write a sentence that is true for every way in which the expression can get that value: for `a || b`, "a or b", never "a and b". Without them people see the description. No verdict depends on them. An index with a detection that has them needs `min_engine` 0.3.0, and `provaforge release` sets it.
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

Besides `met` and `not_met` it can have three more texts for people, for the list of settings that end an exposure until the update is there: `setting` is what a person writes (`"admin_bind 127.0.0.1"`), `file` is the absolute path of the file it belongs in, and `side_effect` is what it costs (`"The interface can then be reached from this machine only."`). Take the setting from the vendor.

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
| a build that Debian never made | version `2.5.0-1.examplevendor12+1` | `version_unknown` | `no_row_for_platform` |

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
| `{"fact":"nginx"}` | `nginx` | `nginx.version`, `nginx.modules`, `nginx.directives` (each with `name`, `args`, `context`, `block`, `blocks`), `nginx.named[name]`, the same directives by name. Helper `nginx_has(name)` | `nginx -V` and the parsed configuration with includes, starting from the file a running nginx uses | file parse of the default file. Version unknown unless a package supplies it |
| `{"fact":"kv","path":P,"format":F}` | `kv` | `kv[P][key]`, a list of tokens. Keys are lower-case. The last assignment wins | file read | same |
| `{"fact":"file","path":P}` | `file` | `file[P].exists`, `.mode` (for example `"0644"`), `.size` | stat | same |
| `{"fact":"sysctl","key":K}` | `sysctl` | `sysctl[K]`, a string | `/proc/sys` | unknown |
| `{"fact":"proc","name":N}` | `proc` | `proc[N].running`: a process has this name, or runs the program file of this name under another one | process list | unknown |
| `{"fact":"product","name":N}` | `product` | `product[N].version` | fixed version commands: `nginx -v`, `sshd -V`, `httpd -v`. For `tomcat` the file `lib/catalina.jar` | absent when none of the product's known binaries exists, else unknown. `tomcat`: same as live |
| `{"fact":"kernel"}` | `kernel` | `kernel.release`, `.package`, `.package_version`, `.newer_installed`, `.args[name]` | `/proc`, `rpm -qa` on rpm systems | unknown |
| `{"fact":"kmod","name":N}` | `kmod` | `kmod[N].loaded`, `.builtin`, `.available`, `.blocked`, `.blacklisted`, all booleans. Helper `kmod_usable(name)` | `/proc/modules`, `/lib/modules`, `modprobe.d` | `loaded` unknown |
| `{"fact":"ini","path":P,"format":F,"keys":[...]}` | `ini` | `ini[P]["section/key"]`, a list of settings | file read, and how the program is started | same, without processes |
| `{"fact":"directives","path":P,"format":F,"keys":[...]}` | `directives` | `directives[P][name]`, a list of settings | same | same |
| `{"fact":"httpd","keys":[...]}` | `httpd` | `httpd.version`, `httpd.modules`, `httpd.directives[name]`, a list of settings | configuration files with includes, `httpd -v`, `httpd -l` | file parse |
| `{"fact":"xmlconf","path":P,"format":F,"keys":[...]}` | `xmlconf` | `xmlconf[P]["Element@attribute"]`, a list of settings | file read | same |
| `{"fact":"php","keys":[...]}` | `php` | `php.sapis`, each with `name`, `pool`, `version`, `settings[key]` | file read | same |
| `{"fact":"jsonconf","path":P,"format":"docker","keys":[...]}` | `jsonconf` | `jsonconf[P]["a.b"]`, a list of settings | file read, and the options of the service | same, without processes |
| `{"fact":"yamlconf","path":P,"format":"mongod","keys":[...]}` | `yamlconf` | `yamlconf[P]["a.b.c"]`, a list of settings | same | same |
| `{"fact":"instances","name":N,"keys":[...]}` | none, only the helpers `every_instance`, `any_instance` and `no_instance` | for each place that runs or can start the program: `.start`, `.name`, `.enabled`, `.running`, `.exe`, `.replaced`, `.args`, `.config`, `.listen`, `.settings[key]` | processes, units, init scripts, inetd, cron | the same without processes, never complete |

The facts from `kernel` on are described in section 3.1, each with an example.

**A fact with one configuration file or one version speaks for one server.** `sshd`, `nginx`, `httpd`, `ini`, `directives`, `yamlconf` and `product` say what the usual server of the host has. When a process shows that this is not the whole truth, because another server runs with another file, another build runs, or this account cannot tell, they are unknown. A second service that is only set up to start does not make them unknown. "Not exposed" from a configuration, and "not exposed" because a server is stopped, need the fact `instances`.

`format` for `kv` is `space` (`Key value value`) or `equals` (`key = value`).

Files with sections (`[auth.anonymous]`) need the full key. With format `equals` every key is there as `key` and as `section.key`, in lower case: `kv[P]["auth.anonymous.enabled"]`. When two sections set the same key, the plain `kv[P]["enabled"]` is unknown, because it has no single value. In a test, write such a key as `"enabled": ["<set in more than one section>"]`. Use the full key whenever the file has sections, also when only one of them sets the key today.

`kv` is for simple files: one line per key, each key once. It keeps one value per key, so it loses the first of two `LoadModule` lines and every value on a continuation line, and a condition built on it can say "not exposed" for a host that is. The lint therefore refuses `kv` for files that are known to have sections, blocks or repeated keys (`kv_unfit`) and names the fact to use. For some of them, such as `haproxy.cfg`, `named.conf`, `my.cnf` and `sudoers`, no fact exists yet, and the detection has to wait. The list is in `internal/eval/lint.go`. A file that is not on it can still have repeated keys: look before you use `kv`.

Helpers available in every expression:

| Helper | Returns |
| --- | --- |
| `listening(proto, port)` | true when something listens on that protocol (`"tcp"` or `"udp"`) and port |
| `nginx_has(name)` | true when the parsed nginx configuration contains the directive |
| `vercmp(scheme, a, b)` | -1, 0 or 1. Schemes: `deb`, `rpm`, `apk`, `generic` |
| `setting(list, "default")` | the value of a setting, or the default you name when it is not set. Unknown when several places set different values |
| `setting_on(list, true)` | the setting read as a switch, or the default you name. Unknown when the value is neither on nor off |
| `kmod_usable(name)` | true when the module is loaded, built in, or there and not blocked |
| `any_instance("sshd", i, <condition>)` | true when a place that runs or starts the program has the condition |
| `every_instance("sshd", i, <condition>)` | true when each of them has it, and none can have been missed |
| `no_instance("sshd")` | true when nothing runs the program and nothing starts it on its own |

Parameter rules, checked by the schema, the lint and again by the scanner:

- A parameter matches `^[A-Za-z0-9_.@:+/-]{1,200}$`.
- Unit, process and product names and sysctl keys contain no `/` and no `..`, and start with a letter, a digit or an underscore.
- A path is absolute and clean (no `..`, no `//`, no `/./`, no trailing slash) and starts with one of `/etc/`, `/usr/lib/systemd/`, `/lib/systemd/`, `/usr/local/etc/`, `/opt/`, `/proc/sys/`.
- Always denied: `/etc/shadow`, `/etc/gshadow` and their backup copies, SSH host private keys under `/etc/ssh/`, and any file ending `.key` or `.pem`.
- Product names are a closed list: `nginx`, `openssh`, `httpd`, `tomcat`.
- The names of `instances` are a closed list too, see section 3.1.
- A module name is written with `_`, never with `-`: the kernel treats them as the same.
- `keys` names 1 to 32 settings of at most 100 characters. Only their values are returned.

What a collector returns is limited on purpose. `kv` returns parsed keys and tokens, never the file. `file` returns metadata, never content. Do not request a `kv` file that stores passwords or tokens as values: the tokens can end up as evidence in a report. The collector replaces the value of a key that names a secret by `<redacted>`, and keeps switches such as `off`. A comparison with a redacted value is false whatever the file says, so test only whether the key is set (`"requirepass" in kv[P]`) or how many tokens it has. The lint warns about it. The names are a list in `internal/model/catalog.go`, and a list misses things: a secret with an ordinary name (`token2`, a header called `X-Vault`, the path of a webhook) stays and can be read in the report when a condition compares it. Before you give facts to others, collect them with `--without-values`.

If the fact you need is not in this table, the detection cannot be written yet. A new fact type is an engine change, with its own collector, tests and release. Do not approximate it with a fact that is nearly right.

### 3.1 Facts that return named settings

`ini`, `directives`, `httpd`, `xmlconf`, `php`, `jsonconf` and `yamlconf` return the settings that a request names in `keys`, and nothing else of the file. `format` names the program that reads the file, because the programs differ in which of two lines wins, what a comment is and what else counts. There is no general format.

Every key gives a **list of places that set it**. An empty list means "not set". Each place has:

| Field | Meaning |
| --- | --- |
| `value` | the whole value as one string |
| `args` | its parts: the arguments of a directive, the items of a list. Without parts of its own, the words between white space and commas |
| `context` | where it stands: the section, or the blocks or elements around it joined by `/`. Empty at the top level |
| `block`, `blocks` | the number of the block it stands in, and the numbers of all blocks around it, the outermost first. For an entry that opens a block, `block` is the number of that block. Two entries with the same `block` stand in the same block |

How to read a setting safely:

```
"requirepass" in directives[P]                               is it set?
setting(directives[P]["port"], "6379") == "0"                the value, with the default of the program
setting_on(ini[P]["auth.anonymous/enabled"], false)          a switch, with its default
ini[P]["*/vfs objects"].exists(s, "fruit" in s.args)         any place
```

Both helpers force you to write the default down. Take it from the documentation of the packaged version, not from memory: Debian builds, vendor builds and container images differ. The official Redis image, for example, is built with `protected-mode` off.

Rules that protect against a wrong "not exposed":

- A key that is read and not listed in `keys` is a lint error. At run time it is unknown, never "not set".
- A setting that names a secret (`requirepass`, `password`, `Connector@secret`) tells whether it is set. Its value is never collected, and an expression that reads it is unknown. A secret inside another value (`addr=db,password=x`, `login=user:x`, `static:user:x`, the user information of a URL) is replaced by `<redacted>`, and the rest of the value can be read. Do not compare such a value as a whole. In the command line of a program (`add user script`, `sendmail_path`, `url_rewrite_program`) the argument of an option with one letter is removed too, because nobody can tell a port from a password. A variable whose name says that it holds a secret is not filled in.
- When an option on the command line, a variable or another file can replace a setting, the engine works it out or reports the setting as unknown with the reason. It looks at the systemd unit with its drop-ins and environment files, at init scripts, and on a live target at the running processes.
- One fact describes one server. Two starts with different configuration files, or a second instance with a file of its own, make it unknown.
- Every account can start a process with the name of a server and a file of its own. Such a process can make a fact unknown and cannot put its file in the place of the one the service reads. A process counts in full when it runs as the account of process 1: root on a machine, the account of the image in a container. The evidence of a finding from `httpd` or `php` names the file that was read.
- A file that is small and stands for a lot (variables that hold others, a file that is included many times) makes the fact unknown: at most 16 MB of text are parsed and 4 MB of values put together for one request.
- When the main file does not exist, the fact is unknown, because the program is not set up or reads another file. `daemon.json` of Docker is the exception: most hosts have none.
- `has(...)` cannot be used on settings. Use `in`.

What a program can change while it runs, for example with `CONFIG SET` in Redis, is not seen.

#### instances

Every place that runs a program or can start it. The packaged service of a program can be safe or stopped while the same program runs elsewhere: from a second unit, for a socket, through a link with another name, with options from a drop-in. A condition that ends in "not exposed" has to look at all of them.

```json
{"requires": [{"fact": "instances", "name": "sshd", "keys": ["passwordauthentication"]}],
 "expr": "every_instance(\"sshd\", i, setting(i.settings[\"passwordauthentication\"], \"yes\") == \"no\")"}
```

Three helpers read the fact, and nothing else does. The first argument is the program as a literal string, the second the name of a variable for one instance.

| Helper | True | Unknown |
| --- | --- | --- |
| `any_instance(P, i, x)` | an instance in use has `x` | none is known to have it, and one is not understood or the list may miss one |
| `every_instance(P, i, x)` | every instance in use has `x` | none is known to fail, and one is not understood or the list may miss one |
| `no_instance(P)` | no instance is in use | the same |

**In use** means that it runs, or starts on its own: at boot, for a connection, at a time. A unit that an administrator has to start by hand does not count. `every_instance` is true when there is no instance at all, so for "exposed" write `any_instance`. **Not understood** means that the arguments, the environment, the program file or the configuration file of an instance are not known in full: such an instance never counts as safe, and never proves "exposed" either.

| Program | Is | Keys as in |
| --- | --- | --- |
| `sshd` | the OpenSSH server | the keywords of `sshd` |
| `nginx` | nginx | the names of its directives |
| `httpd` | Apache, also as `apache2` | `httpd` |
| `smbd`, `nmbd`, `winbindd`, `samba` | the servers of Samba, also those that `samba` starts | `ini`, format `samba` |
| `squid`, `redis-server`, `postfix` | Squid, Redis and Valkey, the master daemon of Postfix | `directives` |
| `miniserv` | `miniserv.pl` of Webmin and Usermin | `directives`, format `miniserv` |
| `mongod` | MongoDB | `yamlconf` |
| `php-fpm`, `named`, `tomcat`, `telnetd` | PHP, BIND, Tomcat, telnetd of GNU inetutils | no keys |

| Field | Meaning |
| --- | --- |
| `i.start` | `process` (a running one that nothing accounts for), `systemd`, `socket`, `openrc`, `sysv`, `upstart`, `inetd`, `xinetd`, `cron`, `script` |
| `i.name` | the unit, job or file |
| `i.enabled`, `i.running` | booleans. `running` is also true while something listens for it |
| `i.exe` | the program file, links followed |
| `i.replaced` | true when the program was updated or removed after it had started, so the old code still runs |
| `i.args` | the arguments. One that is not known to be harmless is `<redacted>`, so test for options that the engine shows, and never for the absence of one |
| `i.config` | the main configuration files, by the rules of the program |
| `i.listen` | the sockets of a running instance: `proto`, `address`, `port` |
| `i.settings[key]` | the settings that the request names, from the file of this instance, with its options and variables. The helpers `setting` and `setting_on` read them |

Patterns:

```
every_instance("nginx", i, !("rewrite" in i.settings))                    no running or enabled nginx has the directive
any_instance("sshd", i, i.running && i.replaced)                          an old daemon runs after the update
no_instance("telnetd")                                                    nothing answers with telnetd
any_instance("miniserv", i, setting(i.settings["passwd_mode"], "0") == "2")
```

- `sshd`: as root the settings are what `sshd -T` prints for the file and the options of this instance. Without root they come from the files. A keyword that is not set and whose default depends on the release (`ciphers`) is unknown then, and so is a list that begins with `+`, `-` or `^`. A value from a `Match` block is one more place with the context `match`, because it counts for some connections: `setting()` is unknown when it differs, so ask with `exists` and `all` where a block matters.
- A configuration file or a unit that was changed after a process started, without a reload that the engine can see, makes the settings of this instance unknown: the process works with what was there before. It sees a reload that systemd did, and no other one.
- Looked at are: the processes; the units of systemd in every directory of its search path with all drop-ins, the environment of the manager, environment files, templates, aliases, socket units, timers and paths; the services of OpenRC with `conf.d` and `rc.conf`; `/etc/init.d` with its run levels; Upstart with overrides; inetd and xinetd; `@reboot` and timed lines of cron, with the directories that `run-parts` goes through; jobs of `at`; `rc.local` and `inittab`; scripts for network interfaces; services that the D-Bus or a rule for devices in `/etc` starts. Scripts are followed as far as a shell script can be read without running it. Where a script depends on something that is not known, or is written in another language and names the program, the instance is there and not understood. So are the files of a supervisor and the units of an account with linger.
- **Offline the list is never complete**, because nobody knows what runs. `any_instance` can be true, `every_instance` and `no_instance` cannot.
- The first program costs about 190 to 250 commands on a remote Debian, each further one about 15. The result is used for every detection of the scan.
- Without root: the command line of a process can be read, its program file and environment cannot. The file is worked out from the command line and the directories of commands. When that fails for one process, the list is not complete, and "not exposed" becomes unknown.
- Limits: a program that was built from other sources and has another name, and writes no title, is recognised by its content for `nginx`, `sshd` and Apache only. A program whose name a script gets from something that nobody can read is found only while it runs. `Condition...=` lines of a unit are not evaluated: the unit counts as one that starts. Processes in a container on the target belong to the container and are left out.

In a test, the facts of an instance are written as in `docs/SPEC.md` section 4, and a list that may miss one as the unknown path `instances.<program>.complete`.

#### kernel

The running kernel. `package` is the installed package it came from and `package_version` the version of the build that runs. `newer_installed` is true when a newer kernel of the same kind is installed and waits for a restart: a fixed kernel on disk does not make a running old kernel fixed.

```json
{"requires": [{"fact": "kernel"}],
 "expr": "!(\"algif_aead_init\" in kernel.args[\"initcall_blacklist\"])"}
```

`kernel.args[name]` is the list of values of a boot argument, split at commas, with `_` for `-` in the name. `"nosmt" in kernel.args` tells whether it is given at all. Only the names in `KernelArgs` of `internal/model/settings.go` can be read, because a boot line can hold passwords.

- Limits: Debian, Ubuntu, Red Hat and its rebuilds, and Alpine. On other systems and for a kernel that no package owns, only `release` and `args` are known. In a container the kernel is that of the host, so `package` is unknown. Live patches are not seen. The whole fact is unknown offline, and the lint says so (`runtime_only`).
- Without root: everything.

#### kmod

One kernel module.

```json
{"requires": [{"fact": "kmod", "name": "nf_tables"}, {"fact": "sysctl", "key": "user.max_user_namespaces"}],
 "expr": "kmod_usable(\"nf_tables\") && sysctl[\"user.max_user_namespaces\"] != \"0\""}
```

`blocked` is true when modprobe is told to run `/bin/true` or `/bin/false` in place of the module (an `install` line, the first match counts), or when the boot argument `module_blacklist` names it, as the kernel reads it: only the last such argument counts, and the name must be written with `_`. `blacklisted` is a `blacklist` line. That line only stops loading by an alias, such as a device or protocol number. Whoever makes the kernel ask for the module by name still gets it, so never treat `blacklisted` as a mitigation on its own.

- modprobe reads `/usr/local/lib/modprobe.d` since kmod 29. On a system with an older one (Red Hat Enterprise Linux 9, Debian 11) a file there does nothing and is not counted. When the version is not known and only such a file blocks the module, `blocked` is unknown.
- Limits: a module that is blocked because one of its dependencies is, `alias x off` and `kernel.modules_disabled` are not seen: `blocked` is then false. Offline `loaded` is unknown, a boot argument is not seen, and `builtin` and `available` are known only when all installed kernels agree. In a container `/lib/modules` is usually missing, and `builtin` and `available` are unknown.
- Without root: everything.

#### ini

Formats: `samba` (`smb.conf`), `grafana` (`grafana.ini`), `airflow` (`airflow.cfg`). A key is `section/key`. `*/key` gives every section that sets it.

```json
{"requires": [{"fact": "ini", "path": "/etc/samba/smb.conf", "format": "samba",
               "keys": ["*/vfs objects", "*/fruit:metadata", "global/nt pipe support"]}],
 "expr": "ini[\"/etc/samba/smb.conf\"][\"*/vfs objects\"].exists(s, \"fruit\" in s.args && !ini[\"/etc/samba/smb.conf\"][\"*/fruit:metadata\"].exists(m, m.block == s.block && m.value == \"stream\"))"}
```

- `samba`: names ignore case and white space, and other names of a parameter count (`public` is `guest ok`, `writeable = yes` is `read only = no`). A share has the value it sets, else the one `[global]` set before the share begins. Ask for `*/key` to see shares and `[global]` together. A domain controller has other defaults: `vfs objects` is then `dfs_samba4 acl_xattr`. Unknown: registry configuration, `include` with a `%` variable, `copy`, another file in `SMB_CONF_PATH`. Samba has no comments behind a value and no quotes around one: a switch or a choice with something else behind it (`server schannel = yes # why`) is not a value that it takes, and the file is unknown. Only the white space of ASCII counts: `[global]` with a no-break space in it is the name of a share, and a parameter with one in front of it is none. A choice is returned as `testparm` prints it, in lower case: `server role = dc` is `active directory domain controller`. The evidence does not show the names of shares. When accounts have made shares with `net usershare`, or the directory of these shares cannot be listed, every key for all sections (`*/key`) is unknown.
- `grafana`: the variable `GF_SECTION_KEY` goes before the file, and `cfg:section.key=value` on the command line before both. An empty value counts as not set. A value with `${...}` or `$__file{...}` is unknown.
- `airflow`: the variable `AIRFLOW__SECTION__KEY` goes before the file. When `AIRFLOW_CONFIG` or `AIRFLOW_HOME` names another file, the fact is unknown. A key that is taken from a command or a secrets backend is unknown.
- Without root: `smb.conf` can be read. `grafana.ini` is 0640 and unknown. The environment of a process belongs to its owner, so Grafana and Airflow are unknown when no unit tells how they start, as in a container.

#### directives

Formats: `redis` (also for Valkey), `postfix` (`main.cf`), `squid`, `miniserv` (`miniserv.conf` of Webmin and Usermin). A key is the name of a directive.

```json
{"requires": [{"fact": "directives", "path": "/etc/postfix/main.cf", "format": "postfix",
               "keys": ["smtpd_forbid_bare_newline", "smtpd_data_restrictions"]}],
 "expr": "setting(directives[\"/etc/postfix/main.cf\"][\"smtpd_forbid_bare_newline\"], \"no\") == \"no\""}
```

- `redis`: the last line counts, except for `user`, `rename-command`, `save`, `loadmodule` and `client-output-buffer-limit`, which add up. Older names (`slave-read-only`) and newer ones are the same key. Passwords and hashes in `user` lines the new name in `rename-command`, the password of a `sentinel` line and the arguments of a module are replaced by `<redacted>`; an empty new name stays, because it switches the command off. With `aclfile`, the key `user` comes from that file. Without a line for `default`, the user `default` may do everything without a password. Redis writes over its command line, so it is unknown when no systemd unit started it, as in the official container image. In a test container, set `set-proc-title no` or run systemd. It is also unknown when more servers run than units start, and when a unit made from `redis-server@.service` is there.
- `postfix`: the last line counts, `$name` is filled in when `main.cf` sets that name, else the setting is unknown. A service in `master.cf` can replace a parameter with `-o`: such a place has the service as its context, for example `submission/inet`, and `setting()` is unknown when it differs from `main.cf`.
- `squid`: other names of a directive count (`udp_port` is `icp_port`, `redirect_program` is `url_rewrite_program`). For a directive that takes `on` or `off` the last line counts. Every other directive is returned with all its lines, in order. Anything inside `if ... endif` or with a macro is unknown.
- `miniserv`: names keep their case, as they do for the program: `Passwd_Mode` is another key than `passwd_mode`. The last line counts. The fact says what the file has, whichever server reads it. For what the running servers have, ask `instances`.
- Without root: `main.cf` can be read. `redis.conf` is 0640 on Debian and on the Red Hat family, `squid.conf` on the Red Hat family. They are unknown.

#### httpd

The Apache HTTP Server. A key is a directive or a section in lower case. The settings come from all files, includes followed in the order of the server.

```json
{"requires": [{"fact": "httpd", "keys": ["proxypass", "proxypassmatch", "rewriterule"]}],
 "expr": "\"proxy_module\" in httpd.modules && (\"proxypass\" in httpd.directives || \"proxypassmatch\" in httpd.directives || httpd.directives[\"rewriterule\"].exists(r, size(r.args) > 2 && r.args[2].matches(\"(^\\\\[|,)(P|proxy)(,|\\\\])\")))"}
```

A section is an entry of its own, so `Require all denied` for the root directory is `httpd.directives["directory"].exists(d, d.args == ["/"] && httpd.directives["require"].exists(r, r.block == d.block && r.args == ["all", "denied"]))`.

- `IfModule`, `IfDefine`, `IfVersion` and `IfFile` are decided the way the server does while it reads its files. When one cannot be decided, every asked directive inside it is unknown. The same holds inside a `<Macro>`. A file with a `<Perl>` section makes the fact unknown.
- Every place is returned, also when another section replaces it for some requests. The fact does not merge sections and does not know which one serves a request. `<If>` depends on the request and is a block like any other.
- Limits: `.htaccess` files are not read. A directive that may stand there can be set for a part of a site whenever `AllowOverride` allows it: ask for `allowoverride` too and count anything but `None` as "may be set". Modules that a build has compiled in are known for live targets and for the packages of Debian and the Red Hat family. The configuration is looked for in `/etc/apache2`, `/etc/httpd` and `/usr/local/apache2`, or where the start options say. In a container that runs Apache, a unit that came with the package does not count.
- Without root: everything on a default installation.

#### xmlconf

Formats: `tomcat-server` (`server.xml`, `context.xml`), `tomcat-web` (`web.xml`), `imagemagick` (`policy.xml`), `activemq` (`activemq.xml`, `jetty.xml`). The keys of each format are a closed list, `xmlKeys` in `internal/model/settings.go`, which holds no attribute with a password in it. Forms:

| Key | Gives | `block` |
| --- | --- | --- |
| `Connector@protocol` | the attribute of every element that has it | the element |
| `servlet-class` | the text of the element | the element around it |
| `init-param:readonly` | the value of that parameter (`tomcat-web`) | the servlet or filter |
| `property:contextPath` | the value of that property (`activemq`) | the bean |

```json
{"requires": [{"fact": "xmlconf", "path": "/etc/tomcat10/server.xml", "format": "tomcat-server",
               "keys": ["Connector@protocol", "Connector@secret"]}],
 "expr": "xmlconf[\"/etc/tomcat10/server.xml\"][\"Connector@protocol\"].exists(c, (c.value.startsWith(\"AJP\") || c.value.contains(\".ajp.\")) && !xmlconf[\"/etc/tomcat10/server.xml\"][\"Connector@secret\"].exists(s, s.block == c.block))"}
```

- An attribute that an element does not have gives no place. To find connectors without a protocol, compare with `Connector@port`, which each of them has.
- A value with `${...}` is filled in at the start and is unknown. So is a Tomcat switch written as `yes`, `on` or `1`: Tomcat reads only `true` as on. When a second Tomcat runs from another directory, the files of the first one are unknown, except those of an application. External entities and entities that the file defines are never followed: the fact is unknown.
- Limits: a web application can replace what `web.xml` and `context.xml` say with files of its own. The value of the policy `shared-secret` is only reported as set. ImageMagick reads policies from several directories, and the order of the lines matters to it. Paths must be under `/etc/`, `/usr/local/etc/` or `/opt/`, which leaves out `/usr/local/tomcat` of the official image.
- Without root: `policy.xml` and the files of Tomcat on the Red Hat family can be read. On Debian the files of Tomcat are 0640 and unknown.

The product `tomcat` is found in `/usr/share/tomcat*`, `/usr/local/tomcat*`, `/opt/tomcat*`, `/opt/apache-tomcat*`, `/srv/tomcat*` and by the command line of a running Tomcat. Two different versions on one host make it unknown.

#### php

The settings PHP starts with, for every interface that is installed: `apache2handler` (the module of Apache), `fpm-fcgi` with one entry for each pool, `cgi-fcgi` and `cli`.

```json
{"requires": [{"fact": "php", "keys": ["session.upload_progress.enabled"]}],
 "expr": "php.sapis.exists(s, s.name != \"cli\" && setting_on(s.settings[\"session.upload_progress.enabled\"], true))"}
```

- `php.ini`, then the files of the scan directory in the order of their names, then the values of the pool. In a pool `php_admin_value` and `php_admin_flag` go before `php_value` and `php_flag`, and among lines of one kind **the first one counts**, the opposite of `php.ini`. Extensions of a pool are added to the others. `on`, `yes` and `true` become `1`; `off`, `no`, `false` and `none` become `0`. Other words such as `enabled` or `y` are off for PHP and make the fact unknown. A value that is a constant or an expression (`E_ALL & ~E_NOTICE`) makes the fact unknown when it is asked for.
- The fact is unknown when the configuration of Apache sets one of the asked settings, when `PHPRC` or `PHP_INI_SCAN_DIR` is set for FPM or for Apache (in the unit, in `envvars` or in the running process), and when a file has a line that PHP cannot read, because PHP drops the rest of that file.
- Limits: found are the packages of Debian, Ubuntu, the Red Hat family and Alpine, the official images, and a build from source below `/usr/local` that reads `/usr/local/lib/php.ini`. When both that file and `/usr/local/etc/php` are there, or neither, the fact is unknown. `.user.ini`, `.htaccess` and `ini_set()` are not seen. The command line interface has some defaults of its own, such as no time limit.
- Without root: everything on a default installation.

#### jsonconf and yamlconf

`jsonconf` reads `daemon.json` of Docker, `yamlconf` reads `mongod.conf`. A key is the path of names, joined by dots.

```json
{"requires": [{"fact": "jsonconf", "path": "/etc/docker/daemon.json", "format": "docker", "keys": ["authorization-plugins"]}],
 "expr": "\"authorization-plugins\" in jsonconf[\"/etc/docker/daemon.json\"]"}
```

```json
{"requires": [{"fact": "yamlconf", "path": "/etc/mongod.conf", "format": "mongod", "keys": ["net.compression.compressors"]}],
 "expr": "setting(yamlconf[\"/etc/mongod.conf\"][\"net.compression.compressors\"], \"snappy,zstd,zlib\").contains(\"zlib\")"}
```

- `docker`: an option of `dockerd` counts too and has the context `command line`. Use the name of the key in `daemon.json`, also for an option that has the singular as its name. Rootless Docker keeps its file in a home directory, which is not read.
- `mongod`: a setting on the command line is unknown, and an option the engine does not know makes the whole fact unknown. Ask for `net.tls.*`: the older names below `net.ssl` are translated. So does the older format of the file, `port = 27017`.
- A key that names a group of settings is unknown: ask for its parts.
- Without root: `mongod.conf` can be read (0644 in the official image). The packages of Docker ship no `daemon.json`, so its mode is that of the administrator.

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
| `kernel`, `kernel.<field>`, `kmod.<name>.<field>` | the kernel fact, or one field |
| `ini.<path>`, and the same for `directives`, `xmlconf`, `jsonconf`, `yamlconf` | one file |
| `ini.<path>#<key>` | one setting of that file |
| `httpd`, `httpd.version`, `httpd.modules`, `httpd.directives.<name>` | the httpd fact, or one part |
| `php` | the php fact |
| `product.<name>.others` | the version of a second program of a product, for example a hand-built nginx next to the package |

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

A stopped service is not "not exposed": it may start at the next boot. Base an exposure condition on what is persisted (`unit[N].enabled`, `kv`, `sshd`, `nginx.directives`, `file`) and add runtime facts (`unit[N].active`, `listeners`, `proc`, `kmod[N].loaded`) only as extra evidence. The lint warns about an exposure expression that reads runtime facts alone. Runtime facts are also unknown on every offline scan.

### 4.4 Patterns

| Intent | Expression |
| --- | --- |
| A service is enabled | `unit["cups-browsed.service"].enabled` |
| A space-separated option includes a token | `"cups" in kv["/etc/cups/cups-browsed.conf"]["browseremoteprotocols"]` |
| An sshd option has a value | `sshd["logingracetime"] != "0"` |
| An nginx directive is present | `nginx_has("resolver")` |
| Two nginx directives in one block | `nginx.named["dav_methods"].exists(d, nginx.named["alias"].exists(a, a.block == d.block))` |
| A port is open | `listening("udp", 631)` |
| A file exists | `file["/etc/exampled/feature.flag"].exists` |
| A kernel setting | `sysctl["kernel.unprivileged_userns_clone"] == "1"` |
| A version test inside a condition | `vercmp("generic", product["nginx"].version, "1.20.1") < 0` |

`nginx.directives` holds every directive, and a condition that goes over it twice exceeds the cost limit. `nginx.named[name]` holds those with one name, so two of them can be compared. A block number says nothing about inheritance: nginx hands many directives down from an outer block, so also look for `a.block in d.blocks` when the directive can stand further out. Block numbers mean nothing outside one facts document.

Keys in `kv` and `sshd` are lower-case whatever the file says. Values are strings or lists of strings. Compare numbers as strings, or the type-check fails.

## 5. Tests

Tests are mandatory, and a failing test is a lint error. The scanner also runs them when it loads content, and skips a detection whose tests fail.

Required coverage:

- At least one test that expects `exposed` and one that expects `not_affected`.
- When the detection has `exposure` or `mitigations`: at least one test for `affected_not_exposed` and one for `affected_exposure_unknown`. A condition that is written `{true: true}[...]` cannot say `affected_not_exposed`, because false becomes unknown in it. It needs no test for that verdict, unless there are mitigations.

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
| `requires_catalogue` | error | A `requires` entry is outside the catalogue or the path allowlist, or two entries give one path two formats |
| `requires_missing` | error | An expression uses a variable with no matching `requires` entry, or a setting that the entry does not list in `keys` |
| `kv_unfit` | error | A `kv` request for a file that has sections or repeated keys, or is not made of lines with keys |
| `tests_missing` | error | Mandatory test coverage is missing |
| `test_failed` | error | An embedded test does not produce the expected result |
| `may_lower` | error | `may_lower` without tier `T1` and an approver |
| `evidence_missing` | error | A condition has no evidence quote |
| `duplicate_id` | error | Two rows, two mitigations or two probes share an id |
| `probe_unsafe` | error | A probe breaks a safe-check rule |
| `row_bounds` | error | `introduced` or `fixed` does not parse as a version of the row's ecosystem, or `introduced` is not below `fixed` |
| `row_release` | error | An Ubuntu or Alpine row without the exact release (`24.04`, `3.19`) |
| `row_unreachable` | warning | An earlier row for the same package covers this row's release, or its range overlaps with that of a row for the same release, or `fixed` is a module build |
| `redacted_value` | warning | An expression reads the value of a setting that names a secret |
| `short_text` | error, warning | `met`, `not_met`, `setting`, `file` or `side_effect` is longer than 120 characters, is not one plain line, is not a sentence with a full stop (not for `setting` and `file`), or there is a `file` or a `side_effect` without a `setting`. A warning when only one of `met` and `not_met` is there |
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
- [ ] Each short text (`met`, `not_met`, `setting`, `file`, `side_effect`) is true in every case in which its expression has that value, and a setting is the one that the vendor names.
- [ ] No `kv` request targets a file that stores secrets as values, or one with sections or repeated keys.
- [ ] Every default given to `setting` and `setting_on` is the default of the packaged version, with its source.
- [ ] The exposure condition does not rest on runtime state alone.
- [ ] The tests cover every mitigation and every way a key can be absent, and each expected verdict is the one you would defend to a customer.
- [ ] Tier is `T3` or `T2` unless lab fixtures exist and are listed. `may_lower` is false unless a named approver has signed off on a `T1` validation.
- [ ] A change that removes a finding (a deleted row, a status changed to `not_affected`, a new mitigation) has the same evidence as a new condition would need.
- [ ] `provaset lint` passes with no error, and you have read the warnings.
- [ ] Your name is in `provenance.reviewed_by`.

## 9. Conditions: what a flaw takes

`pipeline/provaforge/data/applies/<distro>-<release>.jsonl` says for each flaw of a release what it takes, so that a scan can answer "Does it apply here?" (SPEC sections 5.6 and 7.6). A wrong "Protected" is the worst mistake in this whole product: somebody leaves a door open and believes that it is shut. So every rule here works against it.

**Read the flaw in the source, not in its description.**

1. Find the change that repairs it, in the tree of exactly this version. Look for every way into the code that it touches, not for the one in the text. BPF is a good example: a repair in the code that frees a program is reached by the filters of every socket, which need no right at all, although the text speaks of BPF.
2. Ask who can take each way: somebody from outside, every account, an account with a right, only root, or a person who does something.
3. Write down one condition for each thing that **has** to be there. Two ways are a list inside of the list: `["bpf-for-accounts", "bpf-right-given"]` means one of them is enough. A way that you are not sure about belongs in, because it can only make the answer more careful.
4. Nobody knows? Then the flaw takes a `not-read-yet` and is "Not checked". That is a good answer.

**Write the condition.**

- Take one that is there already. The same thing has one name, and the name is that of the door of a real test.
- `asks` is the condition as a statement that is true when the door is open: "Accounts may load BPF programs".
- `open` and `shut` are all values that the setting can have. A value that stands in neither is "Not checked", which is what you want for one that you did not think of.
- `loose` is for a value that shuts the door, but that somebody other than an administrator can change: a server that does not run now and that every account can start, a driver or a device that comes with a plug (`waits for a plug`), a line that an account can write into its own file.
- Root does things too. A flaw in code that runs for everybody as soon as root has switched it on, such as a program of BPF on each socket, takes a condition for that as well.
- A setting below `net` belongs to one network, and whoever can make a network of its own goes around it.
- The setting of a kernel in `names` must be one that exists. A name with a mistake in it reads as `not named`, and so does one that this processor cannot have. Put `not named` into `shut` only when you have found the setting in the `Kconfig` file of exactly this version, and name that file in `sources`. What looks like a setting can be a word of a header: `HAVE_PCI_LEGACY` is one.
- Ask for what runs, never for what a file says will run.

**Prove it.** Until somebody has, the best answer is "Only if".

- On the real package, in a machine that you started yourself: the harmless action that the flaw would need (open the socket, load an empty program, mount an empty disk), never an attack.
- Once with the door open, when it has to work. Once with it shut, when it has to be refused. And a control that shows that the action works at all: a test that always says "refused" proves nothing.
- Try to get around it: in a container, in a space of users of one's own, with a file in another directory, with an option on the command line.
- Or show it by code: the setting of exactly this build, the list of files of a package.
- For the kernel of Debian the lab is there: `lab/conditions/` has every door of the kernel as a harmless question, and the workflow `lab-conditions` asks all of them on a virtual machine with the build that you name (push a branch `lab-conditions/<build>`, about five minutes). A new condition gets a state in `guest/t-*.sh`, open and shut.
- Write it into `proven`: `how` (`lab` or `code`), `where`, `on`, and the `states` with what came back. A proof that fails stays out.
- `approved_by` is for a person. No program fills it in.

```bash
cd pipeline
python -m provaforge.applies check provaforge/data/applies/debian-13.jsonl
python -m provaforge.applies places provaforge/data/applies/debian-13.jsonl --read 6.12.124-1      # after reading flaws of the kernel
python -m provaforge.applies write --out DIR provaforge/data/applies/debian-13.jsonl
```

**When you have read a flaw of the kernel, write down where it is.** `places` asks the kernel developers for the repair of each flaw, takes the names of the functions from its diff, and looks them up in the source of the build that you have read. The result is `data/applies/linux/places.jsonl`. With it code can follow the flaw into the next build. Where the file has another name in an older kernel, `places` finds it when all the functions are in one file, with at least half of the lines that the repair shows. It writes both names into `"instead"`. The names of the functions alone are no proof: `fs/ntfs3` has a function `ntfs_put_super` like `fs/ntfs`, and another driver behind it. Where nothing is found (`"missing"`), write the file and the functions in by hand, and the file of the repair into `"instead"`. When a file in `"missing"` or `"instead"` comes with a later build, every flaw behind it waits for a reader. `null` in place of the names means that nobody knows where in the file the flaw is. The names that a repair touches can be those of a newer kernel. Put the ones of this source in their place when two readers name the same function: 34 of 103 flaws needed that in January 2027, and without it a flaw waits for a reader again with every build.

**A flaw that is not in the source needs the files that bring it in.** The function of a repair can be there for years and be no flaw, until the kernel takes over a change of another file. `places` takes the commits that brought the flaw in from the records of the kernel developers, and writes the files that they change into `"came_with"`. For two of 23 flaws the records name none: then read the text of the flaw and write the files in by hand. Without `"came_with"` such an answer is never carried.

**A new condition of the kernel needs its gate.** `data/applies/linux/gates.json` says for each condition which pieces of the kernel ask for it: for `kernel.unprivileged_bpf_disabled` the system call `bpf` and the functions behind it. When nothing asks, because a device is there or it is not, the list is empty and `asks` says so. A condition without an entry is never carried. `"gives"` names the functions behind the question that hand out what the condition is about, such as `create_user_ns`. Whoever calls one of them in a later build may have gone around the question. Leave out a name that half of the kernel calls, such as `capable`.

### 9.1 The next build of the kernel

Debian brings a new kernel every one or two weeks, and what was read holds for the build that was read. Most of it can be carried by code, without a reader: 231 of 338 answers from 6.12.122-1 to 6.12.124-1, where 671 files of the kernel had changed. The others were read again: 103 by two people in one day, and four more when the tool became stricter. That happens in every run that makes version data (`provaforge bundle --with-applies`), on GitHub and on the machine of an owner.

**What is carried.** `provaforge/applies/same.py` shows for each flaw that every condition of it still holds, or says what is in the way:

| The condition | What has to be the same |
| --- | --- |
| The part of the kernel that the flaw is in (`kernel_part`), or a service that is one part | The build rules beside the file and above it, and every rule elsewhere that names the file, its part or its directory. The functions of the repair are still in this file and came to no other one, and no other file takes it in. The ways in which the kernel asks for its parts. The code of the flaw may be another one: what is not loaded does not run |
| A setting of the build (`kernel_config`) | The same for the file. Then the build rule asks for the setting, or the pieces that the repair touches are the same and no changed piece of the whole source names the setting |
| The code is not in this source (`build`) | The file or the function is still missing, and none of the files that bring the flaw in changed. Where the function is there and is no flaw: everything of the next line too |
| Everything else: a setting, a right, a mounted disk, a device, a person | 1. The flaw, every piece of its file that leads to it, and what these use. 2. No changed piece of any other file names one of them, and nothing that they call elsewhere changed. 3. The gate, and nobody new calls what it hands out. 4. The settings of the build that stand in this code |
| Every one of them | No file of the repair that was missing is there now, under its name or under the same name in another directory |

It was tried on the real source: 243 random changes of one line, each on the way to a flaw that had been carried or in the gate of its condition, and none was missed. Then somebody tried to get around it on purpose, with eleven edits of the real source of 6.12.124-1: a file of the repair that comes, a new system call that makes a user namespace without asking, code that moves from a part into the kernel itself. Every one of them let something through then, and every one stops it now. And on a real machine with 6.12.124-1 all 274 flaws that were carried first had the same answer as with the lines of the build that was read.

**What was carried is believed only as long as it would be carried in the same way today.** `"carried"` in a line names the versions that no reader has looked at. In the first line of the file, `builds` has for each build of the kernel the digest of its source and of its settings, and in `shown` one digest for each build from which answers were carried to it. That one covers both sources, both lists of settings, `same.py`, `ccode.py`, `debian.py`, `gates.json`, and what the flaws take, where they are and which build rules they have. When one of these is another one today, the next run compares again, and what it cannot show is gone. So a repair of the tool, of a gate or of a place reaches every answer of before. You need to do nothing for that.

**To take an answer back**, write the first build in which it is wrong into `"not"` of the line, in the file of the repository:

```json
{"package":"linux","versions":["6.12.124-1"],"not":["6.12.125-1"],"ids":["2099-0001"],"all":["bpf-for-accounts"],"read_by":["reader"],"checked_by":["checker"]}
```

Nothing is carried to that build or to a later one from the builds before it, and what an earlier run has carried there is gone with the next batch. To delete the version from `"versions"` is not enough: the next run would show it again. When somebody has read the flaw for a later build, that version goes into `"versions"`, and from there it goes on.

**An answer holds for one list of settings.** Debian builds three kernels from one source under one version: the usual one, one for clouds and one for real time. Only the usual one was read. `settings` in `builds` has the digest of its settings, and the scanner makes the same one from `/boot/config`. On the two others, and on a kernel that somebody built, every read flaw is "Not checked".

A build that Debian's archive no longer has comes from snapshot.debian.org, and only with the digest that Debian's list said for it. `--packages DIR` takes packages from a directory under the same rule. A build that cannot be had holds up no other one.

What code cannot show is not carried. The flaw is "Not checked" for the new build then, and its reason names the build that was read and the answer there.

**What is left** is one job for a build:

```bash
python -m provaforge.applies job provaforge/data/applies/debian-13.jsonl                            # is there one?
python -m provaforge.applies follow provaforge/data/applies/debian-13.jsonl --left work/left.jsonl  # carry, and write the job
```

`work/left.jsonl` has one line for each flaw: its text, its repair, the old condition with its reasons, what is in the way, its code in the new build with everything in the file that leads to it, and the difference between the two builds in the files that matter. Two people read each of them, one after the other, and the second one does not see what the first one wrote:

1. Is the old condition still right? Look at the difference first. Most of them touch something else in the same function.
2. Then compare the two readings by code. What both say goes into the file, with `checked_by`. Where they differ, look at the source yourself, and take the one that lets more in: a way that one of them sees belongs in, and a condition that one of them does not need goes out. So the line says nothing that one of the two would call too calm. Otherwise the flaw stays unread.
3. Is the old condition still right? Then write the new build into `versions` of its line, and not into `carried`. Is it wrong, and was it wrong in the older build too? Then change the line, for all its versions. Look it up in the older source first. Is another one right **since** this build, such as for a repair that Debian took over without saying so? Then the flaw gets a second line behind the first, with its own versions. No version stands in two lines of a flaw, and the line with the newest version stands last.
4. A flaw that nobody can place stays as it is. "Not checked" is a good answer.
5. "the gate of ... changed": every flaw behind this condition waits for one thing. Read the gate, prove it again in a machine with the new build, and write the build into `read_again` of the gate. The next run carries them all. A run without a person does it with a command, below.
6. The lab again, when a condition rests on it: `lab/conditions/compare.py` names every answer that is another one than in the build before. Write into `proven` what was tried.
7. `places` again for what was read, then `follow` once more: the places are among the things on which every carried answer rests, and its digests have to be those of today. Then `check`, and a pull request. The file of the next batch has it.

**The daily run does a part of this by itself** (`python -m provaforge.daily readings`, step 8a of `docs/RUN-PROMPTS.md`), at most twelve flaws a day, those first that can be "Protected". Two fresh readers get the text of the flaw, what was read, its code in the new build with what leads to it in its file, and the differences. Neither of them knows of the other one. Code compares the two:

| The readers | What happens |
| --- | --- |
| Both say that the answer still holds, each with a line of these files that shows it | The new build goes into `versions` of the line. `checked_by` stays as it is, so a flaw that one person alone has read is still never "Protected" |
| Anything else | Nothing is written. The flaw stays "Not checked", and no run asks about it again for this build |

Both answers stand in `data/applies/linux/readings.jsonl` and in the pull request. A run never gives a flaw another condition.

**The file with the answers is made, and not written.** It is the one of `main`, with what code carries and what two readers have confirmed. `readings` makes it at each step, and `readings --publish` makes it once more and compares. A version, a condition, a name of a checker or a place that came in another way stops both, and they name the flaw and the command that puts the file back. A "yes" that is missing in the file stops the second one, and the first one writes it again. So what the pull request says about an answer is what stands in the file.

**A gate the run looks at itself**, after point 5. It reads what changed there, has every door tried with the new build, and writes down both:

```bash
gh workflow run lab-conditions -f build=6.12.125-1
gh run download RUN --dir ../work/lab       # RUN is the number that gh run list --workflow lab-conditions shows
python -m provaforge.daily readings --gate bpf-for-accounts --lab ../work/lab --why "What changed there, and why it still asks for the same."
```

The command takes a gate only when a flaw waits because it changed, and only with a whole answer of the lab for this build. It compares them with those of the build before in `lab/conditions/results`, and writes `read_again` and `tried` into `gates.json`: what changed, the sentence of the run, and every answer of the lab that is another one. All of that stands first in the pull request, with the flaws that count because of it. A gate that is not where it was, and the file with the places, are for a person. So is one whose answers cannot be fetched: they come from the storage of GitHub, and `python -m provaforge.daily hosts` does not name its hosts.

**No reader of a run gets** a flaw whose answer somebody has taken back (`not`), one whose code nobody can find or that is too long to show, and one behind a gate that nobody has read. The first line about the build in `readings.jsonl` names them with the reason, and so does the pull request. As long as nothing changes that decides about them, the list of the day says "nothing for a run", and no source is fetched. So a gate that the first run leaves is for a person. An answer of two readers counts for the condition that they were asked about: when you write another one into `main`, the flaw is asked again.

**No run merges this.** The branch is `readings/BUILD`, and the check "A run without a person only adds" is red for it, also when the run works with the account of the owner. That is right: an answer "Protected" puts a flaw behind the others. When you own the repository, look at each reason, then:

- The run has an account of its own: approve the pull request on its page, and start the check again.
- It works with yours, and GitHub lets nobody approve their own: bring the same commits in with a pull request of your own, from a branch with another name.

```bash
git fetch origin && git push origin origin/readings/6.12.125-1:refs/heads/kernel-6.12.125-1
```

These readers see less than somebody with the whole source. They can say that nothing has changed for an answer, and hardly that it was wrong from the beginning. What a run says about its own readers is believed: no program can see whether somebody has read.

**For another package** nobody has written down where its flaws are and who asks for their conditions. When both sources are the same but for the change log, `carry` adds the new version to every flaw. Otherwise you name the files: `FILES.json` has for each flaw those that its repair changes, `GATES.json` for each condition those that ask for it, and an empty list when none does. A flaw whose files are all the same gets a line of its own for the new version, without `checked_by`, so it is never "Protected" or "Not in use" there. `carry` lists every file that changed and that you did not name. Look whether one of them opens a way, then write `checked_by` into the new line.

```bash
python -m provaforge.applies carry --package openssh --from VERSION --to VERSION --old DIR --new DIR --names FILES.json --gates GATES.json provaforge/data/applies/debian-13.jsonl
```

`DIR` is a source that `dpkg-source -x` has unpacked. One whose patches are not applied is refused: the repair of a flaw is often nothing but a patch.

### 9.2 Questions to rsyslog, dnsmasq, avahi-daemon and MariaDB

A condition with the shape `server-setting` can ask the settings of sshd by their own names, and four more servers from a closed list: `{"fact": "instances", "name": "rsyslogd", "key": "module.imtcp"}`. The list stands in `internal/applies/servers.go`, and `applies/rules.py` has the same one. A file with such a question has the form 1.1 and asks for engine 0.7.0.

| Server (`name`) | Question (`key`) | There when |
| --- | --- | --- |
| `rsyslogd` | `module.` and `imuxsock`, `imklog`, `imjournal`, `imfile`, `imtcp`, `imptcp`, `imudp`, `imrelp`, `imgssapi`, `imdtls`, `imhttp`, `mmanon`, `omdtls`, `omhttp`, `omelasticsearch`, `omclickhouse`, `ommongodb`, `omamqp1` | The module is loaded |
| | `listens`, `listens.tcp` (imtcp or imptcp), `listens.imptcp`, `listens.imdtls` | Where it takes messages from a network |
| | `log-socket`, `log-socket.pid`, `log-socket.annotate` | It reads the log socket of this machine, or another one. It writes the number of the process in place of the one in the message. It adds what the kernel knows of the sender |
| | `tls.gtls`, `tls.name-check`, `tls.expired-certificates` | The driver for GnuTLS is named. The name in a certificate decides who may come. Certificates that have expired are taken |
| | `file-names-from-messages`, `messages-to-users`, `template-escapes`, `weekday-names`, `function.replace` (also `wrap`), `call`, `repeated-messages` | Its rules use that |
| `dnsmasq` | `dns` | Where it answers questions for names |
| | `dnssec`, `log-queries`, `dhcp4`, `dhcp6`, `dhcp-relay6`, `leasequery`, `tftp`, `split-dns` (names of some domains go to a server of their own) | That is switched on |
| `avahi-daemon` | `answers` | Where it answers |
| | `ipv6`, `wide-area`, `dbus`, `user-services` (accounts can add services over the bus) | That is switched on |
| `mariadbd` | `listens` | Where it listens. MySQL counts here too |
| | `plugin.` and `connect`, `spider`, `query-cache-info`, `mysql-json`, `server-audit`, `caching-sha2` | The library of the plugin is loaded |
| | `galera`, `performance-schema` | That is switched on |

- **The values** are `used` and `not used`. For a question with "where" they are `network`, `this machine` and `nowhere`, and for `dns` also `network, dropped`: the socket is open to the network, and dnsmasq drops what does not come from this machine, for TCP when the connection stands already. Think about which of the two a flaw needs. `no server` is the value when none runs and none starts on its own. A value that is not in this list makes the file a bad one.
- **Several servers have several values**, and one that lets the flaw in is enough. `another server` stands beside them when one more is there that nobody could read. No condition may list it, so it never shuts anything.
- **"Not used" needs the files and the process.** The files count when the running program has read them as they are now. What its sockets and its loaded libraries show can only add to them. The plugins of MariaDB stand in a table of its data too, so without a look at the running program, which takes root, they are not read.
- **An account that can log in to the server can do more.** These are the settings of an administrator of the machine. Somebody who may use `INSTALL PLUGIN` or `SET GLOBAL` in MariaDB changes some of them without a file. Write that down as a condition of its own when the flaw is about such an account.
- **Prove it with the program**, as for every condition. `lab/servers/` has the machines and more than 80 ways to write these settings, and holds every answer against what the program says about itself. The workflow `lab-servers` does it for five systems side by side: push a branch `lab-servers/<anything>`.

## 10. Rules that say what a device is

A search of a network reads the greeting of each device. What a greeting means stands in `content/fingerprints/<product>.json`, one file per product. A rule names nothing that is sent: the questions are a closed table in `internal/outside/greet`.

```json
{
  "id": "openssh-debian-deb",
  "service": "ssh",
  "match": {"line": "^SSH-2\\.0-OpenSSH_(?P<version>[0-9]+\\.[0-9]+p[0-9]+) Debian-(?P<revision>[0-9][0-9A-Za-z.~]*\\+deb(?P<release>[0-9]{1,2})u[0-9]+)$"},
  "program": {"version": "${version}", "package": "openssh", "package_version": "${version}-${revision}"},
  "device": {"kind": "server", "maker": "Debian", "product": "Debian", "version": "${release}", "grade": "derived"},
  "recordings": ["openssh-debian-12"]
}
```

- `service` and the fields of `match` are those of `greet.Fields`. A pattern is RE2, begins with `^`, and every pattern of the rule has to fit. The first rule of a file that fits an answer counts, so the exact ones stand first.
- `program` is what answers on the port, `device` what the whole thing is. Leave out what the greeting does not say. **No rule is better than a guess.** `grade` is `said` for a word of the device and `derived` for a conclusion.
- **No rule without a recording.** `make outside-record` starts the real programs of a release in containers and keeps what they say. The truth comes from the package manager there, never from the greeting. `recordings` names those that the rule was written from.
- `make lint-fingerprints` tries every rule on every recording, also on those of all other products and releases. **One wrong name rejects a rule.** A missing name does not. Three examples of why, all from the first recordings:
  - ProFTPD on Ubuntu greets with "(Debian)", so its greeting proves no system.
  - The package `openssh 10.0p1` greets with `10.0p2`. Taken as it is, it looks newer than it is.
  - MariaDB on Debian 13 leaves `+ds` out of its version, so the greeting does not name the package exactly there, and on Debian 12 it does.
- Write such a reason into the `note` of the rule.
- A person reads the rules before a release and sets `"review": {"state": "approved", "by": "Name"}`. `fingerprints pack` refuses a file without that, except for development.
- Never take a pattern, a list or a hash from another scanner or fingerprint collection, whatever its licence says (`docs/research/platforms/outside.md` section 5).
