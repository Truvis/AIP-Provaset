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
internal/rows/             bundles: reading, lookup by release and package, decision for one host
internal/makers/           rows about systems, programs and libraries: reading and the decision for one version
internal/scheme/           comparison of their versions, one for each maker's way of writing them
internal/device/           ways of asking network systems, hypervisors and appliances for their version (section 8.5)
internal/snmp/             SNMPv3 with a checksum and with encryption, reading only
internal/origin/           whether an installed build can come from the release a row is about
internal/kernels/          how distributions package the kernel: signed images, which one runs
internal/content/          content source, signature and hash verification, rollback and freshness, state
internal/probe/            declarative HTTP fingerprint probes and their safe-check lint
internal/report/           report model renderers (json, table)
internal/scan/             orchestration: plan facts, collect, evaluate, report
schema/                    JSON Schemas: detection, index, bundle, intel, attacks, facts, report (draft 2020-12), and sources and list for the pipeline
sources/register.yaml      every list, feed and page: address, publisher, licence, state
content/detections/        one JSON file per detection, named <ID>.json
content/rows/, meta/, signals.json.gz   bundles of feed data (section 7.1)
content/intel/tti.json     links to threat reports that prove an exploitation (section 7.3)
content/intel/provaset.json, content/claims/   our own claims about attacks and their sources (section 7.4)
content/intel/tti-review.yaml   what people decided about such links
content/index.json         signed index; content/index.json.sig detached signature
content/keys/              public keys only
content/taxonomy.yaml      closed lists of types, products, product groups, platforms and tags
content/withdrawn.yaml     what was taken back, and why
content/platforms.json, retired.json   until when releases, models and programs get security fixes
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
  "taxonomy": {"type": "configuration", "products": ["cups"], "subsystems": ["cups/browsed"], "tags": ["code-execution"]},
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
- `taxonomy`: where the detection stands in lists and filters. `type` says what the check rests on (`version`, `configuration`, `web`, `end-of-life`, `policy`), `products` what has the flaw, `subsystems` which part of it (`product/part`), `tags` what an attack gives. No verdict depends on it. The words come from closed lists in `content/taxonomy.yaml`. The scanner checks their form only, and `provaforge catalogue --check` checks that they are on the lists and fit the rows and conditions, so a new word never makes an installed scanner refuse a detection. The field is optional in the schema. Platforms are not written down: they follow from the rows. `docs/CONTENT_LAYOUT.md` is the contract for this part.
- `applicability.rows[].ecosystem`: `deb`, `rpm`, `apk` or `product`.
  - `deb`, `rpm`, `apk`: `distro` (os-release `ID`), `release` (major version, exact `VERSION_ID` for Ubuntu, Alpine and SUSE such as `22.04`, `3.19`, `15.7`, or `all` for a distribution without releases, openSUSE Tumbleweed), `package`, `package_kind` (`binary` or `source`), `fixed` (first fixed version in the native format, or null), `introduced` (first affected version or null), `status` (`fixed`, `unfixed`, `not_affected`). A `source` row may list `binaries`, the binary packages that carry the flaw. Null or absent means all of them. An `rpm` row may name a Red Hat module stream in `module`, as `name:stream` (`nodejs:18`).
  - `product`: `package` is a product name from the `product` fact (for example `nginx`), versions compared with the `generic` comparator; `distro` and `release` are null.
- `requires`: fact requests from the closed catalogue in section 4. `os` and `pkg` are always collected and are not listed.
- `exposure` and `mitigations[]`: CEL expressions over the variables in section 4. `origin` is `quoted` (the observable is stated by the vendor) or `model` (the observable was supplied by the author or model). Every item needs at least one evidence quote with its URL. Optional texts for people, of at most 120 characters: `met` and `not_met` say in a sentence what it means that the expression is true and that it is false, and a mitigation can name the `setting` that a person writes, the `file` it belongs in and its `side_effect`. Reports and the console show them. No verdict depends on them.
- `validation.tier`: `T1` lab-validated on fixtures listed in `fixtures`; `T2` authoritative structured data only (no exposure logic); `T3` advisory-derived and reviewed; `draft` never released. `may_lower` may be true only for `T1` with a non-empty `approved_by`.
- `provenance.authored_by`: `human` (a person wrote it), `pipeline` (provaforge assembled it from its own recorded stages) or `ai-assisted` (a model drafted it outside the pipeline). `provenance.model` is "AI agent" when a model wrote a part, and never the name of one. `provenance.reviewed_by` names the people who reviewed the detection. A detection counts as reviewed when it names at least one. Unreviewed detections are not released (section 9), and a report says for every finding whether its detection was reviewed.
- `tests`: mandatory. At least one test expecting `exposed` and one expecting `not_affected`. If `exposure` or `mitigations` exist: at least one test for each of `affected_not_exposed` and `affected_exposure_unknown`. A condition of the form `{true: true}[...]` can only be true or unknown. Without mitigations it needs no test for `affected_not_exposed`. Test `facts` use the facts shape in section 4; `unknown` lists unknown paths.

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
  "advisories": {"repos": [{"id": "ol9_baseos_latest", "time": "2026-12-24T00:00:00Z"}],
                 "packages": [{"name": "openssl-libs", "fixed": {"1:3.5.5-4.0.1.el9_9": ["CVE-2026-31790"]}}]},
  "instances": {"sshd": [
    {"start": "systemd", "name": "ssh.service", "enabled": true, "running": true, "exe": "/usr/sbin/sshd", "replaced": false,
     "args": ["-D"], "config": ["/etc/ssh/sshd_config"], "listen": [{"proto": "tcp", "address": "0.0.0.0", "port": 22}],
     "settings": {"ciphers": [{"value": "aes256-gcm@openssh.com"}]}},
    {"start": "cron", "name": "/etc/cron.d/admin", "enabled": true, "running": false, "exe": "/usr/sbin/sshd",
     "unknown": [{"path": "args", "reason": "the command is a shell script"}, {"path": "config", "reason": "the command is a shell script"},
                 {"path": "settings", "reason": "the command is a shell script"}]}
  ]},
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
| `{"fact":"kernel"}` | `kernel.release`, `.package`, `.package_version`, `.newer_installed`, `.args[name]` | `/proc`, `/sys/kernel/livepatch`, `rpm -qa` | unknown |
| `{"fact":"kmod","name":N}` | `kmod[N].loaded`, `.builtin`, `.available`, `.blocked`, `.blacklisted`, helper `kmod_usable(name)` | `/proc/modules`, `/lib/modules`, `modprobe.d` | `loaded` unknown |
| `{"fact":"ini","path":P,"format":F,"keys":[K]}` | `ini[P][K]`, a list of settings | file read, start options | same, without processes |
| `{"fact":"directives","path":P,"format":F,"keys":[K]}` | `directives[P][K]` | same | same |
| `{"fact":"httpd","keys":[K]}` | `httpd.version`, `httpd.modules`, `httpd.directives[K]` | configuration files, `httpd -v`, `httpd -l` | file parse |
| `{"fact":"xmlconf","path":P,"format":F,"keys":[K]}` | `xmlconf[P][K]` | file read | same |
| `{"fact":"php","keys":[K]}` | `php.sapis[].settings[K]` | file read | same |
| `{"fact":"jsonconf"` or `"yamlconf","path":P,"format":F,"keys":[K]}` | `jsonconf[P][K]`, `yamlconf[P][K]` | file read, start options | same, without processes |
| `{"fact":"instances","name":N,"keys":[K]}` | helpers `any_instance(N, i, x)`, `every_instance(N, i, x)`, `no_instance(N)` | processes, systemd with sockets and timers, OpenRC, `/etc/init.d`, Upstart, inetd, xinetd, cron, boot scripts, and the configuration file of each instance | same without processes, never complete |

Rules:

- Parameters must match `^[A-Za-z0-9_.@:+/-]{1,200}$`. Paths must be absolute, contain no `..`, and pass the engine allowlist: `/etc/`, `/usr/lib/systemd/`, `/lib/systemd/`, `/usr/local/etc/`, `/opt/`, `/proc/sys/`. Denied regardless: `/etc/shadow`, `/etc/gshadow`, anything under `/etc/ssh/` matching `ssh_host_*_key`, and files ending `.key` or `.pem`. `kv` stores parsed keys and tokens only; `file` stores metadata only. No collector returns raw file content into the report.
- `kv` values are split into tokens on white space and commas, and quote characters around a token are dropped. Keys are lower-cased. Values keep their case. The value of a key that names a secret (`db_pass`, `api_key`) is replaced by `<redacted>` unless it is a plain setting such as `off`.
- In a file with `[section]` lines (format `equals`) every key is recorded twice: as `key` and as `section.key`, both in lower case. A plain key that more than one section sets has no single value. Its only token is `<set in more than one section>`, `"key" in kv[P]` is true, and an expression that reads it is unknown. The lines before the first section count as one section.
- **Facts with `keys`** return the settings that a request names and nothing else of the file. `format` is the program that reads the file, from a closed list per fact: `samba`, `grafana`, `airflow` for `ini`; `redis`, `postfix`, `squid`, `miniserv` for `directives`; `tomcat-server`, `tomcat-web`, `imagemagick`, `activemq` for `xmlconf`; `docker` for `jsonconf`; `mongod` for `yamlconf`. The meaning is that of this program and is checked against its own output (`internal/collect/testdata/oracle`).
- A key maps to the list of places that set it: `value`, `args`, `context`, `block`, `blocks`. An asked key that is not set has an empty list. A key that was not asked for is unknown when it is read or tested. Requests of several detections for one file are joined.
- A setting that names a secret has `redacted: true` and no value. An expression that reads the value is unknown. A secret inside another value is replaced by `<redacted>` and the rest of the value stays: user information in URLs is removed, and so are `password=` in a connection string, `--password` on a command line, `login=user:password` of a Squid `cache_peer`, `-w` of its helper programs, members of JSON with the name of a secret, what follows `Basic` or `Bearer`, the argument of an option with one letter in the command line of a program, `inline:` tables of Postfix and `static:` ones in a setting for passwords. A variable or parameter whose name says that it holds a secret is not filled in.
- **`instances` lists every place that runs a program or can start it.** The names are a closed list (`sshd`, `nginx`, `httpd`, `smbd`, `nmbd`, `winbindd`, `samba`, `php-fpm`, `squid`, `redis-server`, `postfix`, `named`, `mongod`, `tomcat`, `telnetd`, `miniserv`), and the keys of a request are those of the fact that reads the configuration of the program. An instance has `start`, `name`, `enabled`, `running`, `exe`, `replaced`, `args`, `config`, `listen` and `settings`. What is not known about it stands in its own `unknown` list by the name of the field, `environment` for the variables that the program reads, and `settings#<key>` for one setting. Values of variables are never returned. An argument that the engine does not know to be harmless is `<redacted>`.
- `instances.<program>` in the unknown list of the target means that nothing is known, and `instances.<program>.complete` that the listed ones are there and one may be missing. Expressions reach the list through the three helpers only. An instance is in use when it runs or starts on its own. `any_instance` is true when one in use has the condition, and false only when the list is complete and every instance in use is understood (arguments, environment, program file and configuration file are known) and does not have it. `every_instance(p, i, x)` is `!any_instance(p, i, !x)`, and `no_instance(p)` is `!any_instance(p, i, true)`. Offline the list is never complete.
- The settings of an instance are those that the running process has: a file that was changed after the start without a reload, or that the process sees in another file system, makes them unknown. The time of the last change that the kernel keeps counts as well as that of the content, because `cp -p`, `mv` and `tar` keep an old one. Only a reload that systemd did is known. A new worker of nginx or Apache is no sign of one.
- A script that starts programs is followed. When its text cannot be followed and names the program, the place is there and not understood. The same holds for a script in another language, for the files of a supervisor with everything they include, and for units of accounts with linger. Its file name says nothing: `/opt/app/start` is read like every other script.
- A program file is recognised by its name, by being the same file or a copy of one, and for `sshd`, `nginx` and `httpd` by a text that every build has in it. For that the engine reads files up to 16 MB that something starts or that run, outside of the directories of the system or with the name of the program in their own, at most 24 on one target.
- On a live target the facts `sshd`, `nginx`, `httpd`, `ini`, `directives`, `yamlconf` and `product` are compared with the processes. A running server with another configuration file or of another build, and one that cannot be told, makes them unknown. `proc.<name>` is true when the program file of that name runs under any name.
- One fact describes one server. A second instance with a configuration of its own, or two starts with different files, make the fact unknown. A process that does not run as the account of process 1 can make a fact unknown and never decides on its own which file counts. `httpd.config` and `php.sapis[].config` name the file that was read. They are in the evidence and cannot be used in an expression.
- One request parses at most 16 MB of text, where a file counts each time it is included, and puts at most 4 MB of values together from variables. Past that the fact is unknown.
- An option, an environment variable or a second file that can replace a setting is followed, or the setting is unknown with the reason. A conditional section that cannot be decided makes the asked settings inside it unknown. A main file that does not exist makes the fact unknown, except `daemon.json`.
- `keys` of `xmlconf` are a closed list per format, without any attribute that holds a password. The boot arguments of `kernel` are a closed list too. XML entities are never followed.
- `kv` is refused by the lint for files that are known to have sections, blocks or repeated keys.
- `pkg[].vendor` says who built a package, where the package manager tells: the `VENDOR` of an rpm, the `Origin` of a deb, and `(none)` for an apk that names no commit of the package tree, as every package from Alpine's builders does. A mail address in it is cut off. It is absent when nothing is known. Section 5.2 uses it.
- A package database that lists no package makes `pkg` unknown: every system has its base packages. So does an `rpm -qa` that reports an error on standard error, although it exits with 0.
- A product is looked for in fixed places: its command names in the system command directories (`/usr/sbin/nginx`, `/usr/sbin/sshd`, `/usr/sbin/httpd`, `/usr/sbin/apache2` and the same names in `/usr/local/sbin`, `/usr/local/bin`, `/usr/bin`, `/sbin` and `/bin`) and the default prefixes of source builds (`/usr/local/nginx/sbin/nginx`, `/usr/local/apache2/bin/httpd`). A live target runs the version command. On a rootfs target nothing can run, so the engine looks whether the binary is there: none present means the product is absent, one present means its version is unknown, with the path in the reason. A build installed anywhere else is not seen, live or offline. When several programs of a product are in these places, `product[N].version` is that of the first one a command would find, and `others` holds the versions of the further ones that differ. Two names for one file count once. A further program whose version cannot be read, as offline, is listed as unknown under `product.<name>.others`, and live the product is unknown as well.
- Every fact that could not be collected is listed in `unknown` with a canonical path (`listeners`, `sshd`, `nginx`, `unit.<name>.active`, `unit.<name>.enabled`, `kv.<path>`, `file.<path>`, `sysctl.<key>`, `proc.<name>`, `product.<name>`, `product.<name>.others`, `pkg`, `kernel.<field>`, `kmod.<name>.<field>`, `ini.<path>` and the same for the other facts with a path, `ini.<path>#<key>` for one setting, `httpd.<part>`, `httpd.directives.<name>`, `php`, `instances.<program>`, `instances.<program>.complete`) and a reason. A truncated or partly readable source makes the fact unknown, never empty. A path counts as absent only when the target says so. A path in a directory the account cannot enter is unknown.
- Boolean logic over unknowns is three-valued (Kleene): `true || unknown` is true, `false && unknown` is false, anything else that touches an unknown is unknown. The evaluator returns the list of unknown paths an unknown result depended on.
- An expression that fails at run time (a key the file does not set, text that is not a number) is unknown too, and never false. The path returned for it is the canonical path of the fact that the failing part of the expression read, although that fact was collected.
- `not_applicable` lists the groups that this kind of target cannot have, as a Windows machine has no `pkg`. Only the engine puts a name there. Such a group is neither unknown nor empty.
- **`advisories` is the machine's own list of fixed flaws** (Amazon Linux 2, Oracle Linux and Fedora, `internal/advice`), of which the content has no rows. The engine reads the copy that `dnf` or `yum` keeps on the machine below `/var/cache` and holds what is about installed packages. The program is not run: for an account without rights `dnf` makes a directory below `/var/tmp`, also with `--cacheonly`. The rows made of it live for one scan (section 5.1), name their source as `advisories of the machine`, and never count as a feed that was read in full. No detection can ask for the fact. Without a copy it is `unknown`, and the report says that nothing was compared.
- **Windows** (docs/PLATFORMS.md 2.3) has more fields in `os` (`build`, `installation`, `edition`, `arch`) and five groups of its own: `winupdate` (`kb`, `restart_due`, `last_boot`, and the builds `started_build`, `kernel_file`, `lcu_version` and `newest_rollup`, which can carry the build line of an older release), `winreg`, `winsvc`, `winrole` and `secureboot`. The names in `winreg`, `winsvc` and `winrole` are closed lists in `internal/model/windows.go`, never a path. They come from a recorded document. No detection can ask for them yet: they are not in the catalogue above and have no CEL variable.
- **`device`** is what a firewall, a hypervisor or another appliance says about itself: `kind`, `vendor`, `system`, `version`, `build`, `model`, `hotfixes`, `read` (`snmp`, `api`, `ssh`, `announce`, `document`) and `approved`. `system` is the `distro` of its rows file, and `os` says the same with `family` `device`, `id` the system and `version_id` the version in the form that the scheme of the file reads. `hotfixes` is left out when nobody looked, and empty when somebody did and there is none. `approved` says that a person approved the identity of the device: its certificate, its SSH host key, its SNMP engine. A serial number stands nowhere. The ways in are the table of package `internal/device`.
- **`parts`** lists programs and libraries that no package manager installed. Each has a `kind` (`program`, `windows-program`, `maven`, `pypi`, `npm`, `composer`), the `name` that rows use, a `version` or in `why` the reason that there is none, the `place`, how it was `found`, and where it is known `instance` (the branch or the installation, as the rows name it), `open` (a running process has the file open), `package` (the package that the file belongs to: then the rows of the distribution decide, and the part is not looked at) and `patches`. A kind that nobody looked for is not named in the list, and what could not be looked at is `parts.<kind>` or `parts.<kind>.<name>` in `unknown`. The readers are the table in `internal/collect/parts.go`. They are asked only about kinds and names that the loaded rows speak about. On Linux `internal/collect/programs.go` reads the programs of the closed table in `programtable.go`, and `libraries.go` the libraries. Both follow processes, units, usual directories and the web server, and search nothing else. A name of a jar without its group gets it from a closed list (`mavenGroups`). They run `ps`, `stat`, `find`, `head`, `tail`, `readlink`, `dpkg-query -S`, `rpm -qf` and `apk info -W`, and no program that they find. Each command of a live target runs behind `timeout` where the target has that, so that it ends there too when the scanner stops waiting.
- **`running`** is what runs on a live target when the scan looks: `programs` with `name`, `with` (the interpreter), `package`, `version`, `place` (the file of a program that no package brought), `account`, `processes`, `since`, `unit`, `starts` (it does not run and starts on its own: `starts`, `on_demand` or `scheduled`), `ports`, `old` (it runs from before an update), `old_file` (its own file is the old one, so `version` is what is installed and not what runs), `gone` (its file was deleted and nothing took its place), `no_package` (the package manager was asked and no package brought it), `ports_hidden` (the account may not see its ports) and `by_name` (the account may not see its file, and `package` is the one that has a program of this name), then `packages` with how each installed package is used, `ports` of which nobody knows the program, `interpreters`, `complete` and `not_known`. It is read after every verdict stands, in one look of at most 150 seconds and a third of the time that is left: some forty commands, whatever the number of processes. No command line, no argument and no variable of a process is read into it. The directory of a person is written as `~` with the name of the file alone, and the instance of a service (`name@instance.service`) is left out. What the scan reads to prove that something does not run (jobs, files of packages, times of access, section 5.4) is used for `in_use` and not kept.
- **`kernel_parts`** is what a target says about the parts of the kernel that runs: `release`, `of_host` (in a container it is the kernel of the machine around it), `loaded`, the numbers `built_in`, `on_disk` and `blocked`, `loading_off`, `tree`, `tree_version`, `proven` and `not_compared` (section 7.5), `settings` (one digest over all settings of this build, section 7.6), `not_known`. The sources are `/proc/modules`, `/proc/sys/kernel/modules_disabled`, `modules.builtin` and the first column of `modules.dep` below `/lib/modules`, `/boot/config-<release>` and `modprobe.d`. They are read only when the kernel has open flaws.
- **`readings`** are the answers to what the conditions of flaws ask (section 5.6), by the name of the question: `sysctl:kernel.unprivileged_bpf_disabled`, `devices:wifi`, `instances:sshd#permittunnel`. Each has `values`, or `unread` with the reason in words, and `shown` where a person needs more than the value. A question is one of a closed list and can never name a command or a file. What can hold a password or a name stays on the machine: the lines of `/etc/passwd`, `/etc/fstab`, PAM and GRUB are read by a small awk program there, which gives back numbers, types of file systems, names of options, and words from its own list.
- No detection can ask for `running`, `kernel_parts` or `readings`, no verdict rests on them, and what is missing in them is no entry in `unknown`.
- Expressions are type-checked against this catalogue at lint time. The CEL environment has no I/O and an enforced cost limit, and the conditions of one detection get at most 10 seconds on one target. Extra helpers: `listening(proto, port)`, `nginx_has(name)`, `kmod_usable(name)`, `setting(list, default)`, `setting_on(list, default)`, `vercmp(scheme, a, b)` returning -1, 0 or 1, and the three helpers of `instances`.

## 5. Verdicts

Applicability for one detection on one target. A row matches when its `ecosystem`, `distro` and `release` match the target and its package is installed. A matching row says `affected` when `status` is `unfixed`, or the installed version is below `fixed` (and at or above `introduced` when set). It says `not_affected` when the version is at or above `fixed` or below `introduced`, or `status` is `not_affected`.

- **Every package is decided, and the worst answer counts:** `affected`, then `version_unknown`, then `not_affected`. One flaw can sit in several packages, and a fixed one says nothing about the next. A finding names the first affected package in row order and lists the others in a note.
- **Several ranges.** Rows for the same package and the same `release` whose ranges (`introduced` to `fixed`) do not overlap are one statement with several ranges. The package is affected when it is in any of them. When it is in none, the row with the highest `fixed` that is not above the installed version is the one that the answer rests on. Lint warns about a row that overlaps with an earlier one, and that row is not used.
- **Among rows for the same package** (same `ecosystem`, `package_kind`, `package` and `module`) and different releases the first matching row decides. A row for release `9.2` goes before the row for `9`. The row for a minor release is not used for an rpm that was built for a later one, which its release tells (`el9_5` on a host that calls itself 9.4): the fixed build of 9.4 sorts below every build of 9.5, also below those without the fix. The row for the major release decides then, and without one section 5.2 does.
- **A kernel that waits.** The finding of a kernel stays open until the new one runs. Its note says `a kernel with the fix is installed and waits for a restart` when the same scan after that restart would call the CVE not affected, and `a newer kernel is installed and waits for a restart` in every other case, also when nobody can say. What starts next is the highest installed kernel of any source on Debian and Ubuntu, because GRUB starts that one, and the newest of the kind that runs elsewhere. Debug symbols (`-dbg`, `-dbgsym`) are no kernel. After an upgrade of the machine the two kernels are from two releases, and each is judged by the rows of its own.
- **Live patches.** A `kpatch-patch-<kernel>` of Red Hat is not compared as a package. When it is for the kernel that runs and has the fix, the answer is `version_unknown`: nobody knows whether it is loaded. One for another kernel says nothing. A patch that is loaded (`/sys/kernel/livepatch`) is named in `incomplete`, because what it fixes is not known.
- **"Not affected" by a fixed version holds for what runs.** For a detection that asks for `instances`, `product`, `sshd`, `nginx` or `httpd`, the engine looks at the instances of that program when a package has the fix. A running process whose program file was replaced since it started, or another build in use outside of the directories of the system, gives `version_unknown`. A row that says "never affected", and a build from before the flaw, need no such look.
- **A package that is gone says nothing about its server.** When nothing that the rows name is installed on a live target, the engine asks whether a program that the detection is about runs. One that runs from a file that was removed, or of which the account is not told the file, gives `version_unknown`: it has the old code until it is stopped. A program file that stands in its place is the build of somebody else, and the detection stays `not_applicable`. Whether such a program runs is asked in passing, and that nobody can say is no unknown fact.
- **"Not affected" by a fixed version holds for builds of the row's release.** Section 5.2 says what that means and what decides about every other build. A row that says the package never had the flaw is held to the same rule.
- **A source row** compares every installed binary package built from that source, or only those in `binaries`, and the lowest version decides. When other packages of the source have the fix, a note names the one that does not, because an old release may have left it behind.
- **`version_unknown`** is the answer when no package is affected and an installed package that a row names has no matching row for the target's distribution and release, a fact a row needs is unknown (listed in `missing_facts`), the package is an rpm module build and no row is for its stream, nobody can say whether a build that is not from the release has the fix (section 5.2), or the version of an rpm's source package is known without its epoch and the bound has one.
- **A product row** is read after the package rows, wherever it stands. When a package row covers the build that ships the product, the product row says nothing about that build: a distribution fixes flaws without changing the version the program prints. It still decides every other build of the product on the target (`others`, or `version` when it is not that of the package). Such a build can make the target affected, and one whose version is unknown gives `version_unknown`. That it is fine says nothing about the package. For the same reason it may say `affected` only about a build that is not the distribution's: no installed package ships the product, or a row for this platform names a distribution package of the product that is not installed (a package from nginx.org looks like that). An rpm module build is always the distribution's. Otherwise the answer is `version_unknown`. "Not affected" from a product row holds for the program that printed the version. For a package it holds only when the package has that version too: a newer program in `/usr/local` says nothing about it. A package that a package row names and that another vendor built is compared with the product rows by its own version, `1.28.3` for `1.28.3-1~bookworm`, also when no program could be asked. Several rows for one product are several version ranges.
- **A module stream** has fixed versions of its own. A row with a `module` is compared only with packages of that stream (the `module` of the package fact, from the `MODULARITYLABEL` of the rpm), and a row without one never with a module build, which is a package whose stream is known or whose release contains `.module`.
- **A kernel** is compared by its image packages. Headers, tools and libraries from the same source do not run and never match, so a container without a kernel has no kernel findings. Signed images come from a source package of their own: `linux-signed-<arch>` of Debian counts as `linux`, with `6.1.195+1` read as `6.1.195-1`, and `linux-signed` and `linux-signed-<flavour>` of Ubuntu as `linux` and `linux-<flavour>`. The unified kernel image of Red Hat (`kernel-uki-virt`) is an image like `kernel-core`. What the `kernel` fact says decides which one is compared:
  - It names the running build: only that one, with its own version, source and vendor. A fixed kernel on disk does not make an old running one fixed, and an old one on disk does no harm. The package list has one kernel of an rpm system, the lowest, so `kernel.installed` has all of them with their vendors. An upgrade of Ubuntu puts a package of the same name in the place of the kernel that runs: `6.8.0-163.163~22.04.1` is from `linux-hwe-6.8` of 22.04, also when `linux-image-6.8.0-163-generic` on disk is from `linux` of 24.04.
  - It names the package and not the build: the one on disk. It can show that the host is affected, because a running build is never newer. That it has the fix proves nothing, and the answer is `version_unknown`.
  - It has a release that no installed package accounts for (the package was removed before the restart, the kernel was built by hand, a container runs on the kernel of its host): none, and the answer is `version_unknown`.
  - It is unknown, as offline: the oldest installed image, with a note that it is not known which one runs.

  The kernels of SUSE are named after their flavour (`kernel-default`, `kernel-azure`, `kernel-default-base` for virtual machines), and the release that runs leaves out the last number of the package: `6.4.0-150700.53.3-default` is `6.4.0-150700.53.3.1`. A machine without any kernel package that has the modules of the running release runs a kernel of its own. It is listed as not checked. Without the modules it is a container.

  A release keeps the upstream series of its kernel (6.1 on Debian 12, 5.15 on Ubuntu 22.04, 5.14 on RHEL 9; table in `internal/kernels`). A kernel of another series is not from the release. On Debian and Ubuntu the rows of the release that keeps this series decide, a newer or an older one, and those rows alone: a machine that was upgraded runs the old kernel until it is started again. A flaw that only the rows of the host name is one of its own kernel. It counts in `cves_without_row`. When there are no rows for that release (Ubuntu 25.10, or Debian 11 in content without Extended LTS), the kernel is in `not_checked` and has no finding, because the numbers of two series do not compare. What Debian develops on has every later series, so `sid` answers for a backport or a kernel of unstable. On Enterprise Linux the tag of the build says which release it is from, a minor one too: after an update from 9.7 to 9.8 the kernel of 9.7 that still runs is judged by the rows for 9.7. A kernel of another series is from nobody. The plain kernels that Ubuntu builds for tests (`6.8.0-060800.202403131158`) and those of other vendors (Raspberry Pi OS, Proxmox, groups of CentOS) are `version_unknown`, whatever a row says, "no fix" included. `linux-signed-6.12-amd64` of Debian 12 counts as `linux-6.12`. That one is a new build of the kernel of Debian 13, and the tracker names it only for the CVEs of advisories. So the rows of `linux` of Debian 13 answer for every CVE that its own line does not name, with `6.12.122-1~deb12u1` read as `6.12.122-1`.

  Alpine names nine flaws of its kernel, the newest from 2023, and follows no others. Its kernel is always in `not_checked`, and no row says "not affected" about it.

  The scanner reads the `kernel` fact on its own when rows name a kernel and one is installed.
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

`missing_facts` of an `affected_exposure_unknown` finding is never empty, but for one of a detection that no person has read whose condition was read to the end and looks shut (section 7.7). Otherwise it names the unknown facts the condition depended on or, when the condition failed at run time, the fact the failing part read, with the error in `notes`. A condition that fails without reading any fact is an evaluation error, reported under `detections_failed`.

Every affected package is listed in `affected` of the finding with its source package, package manager, installed and fixed version, so that findings can be grouped by the update that ends them.

This table is total and must be covered by a truth-table test. Priority: equals severity for every affected verdict, except that `affected_not_exposed` is lowered one level only when the detection is `T1` with `may_lower`, the scan is not in `--strict` mode and the content is not older than its expiry. Otherwise the report says why lowering was not applied. `not_affected` and `not_applicable` are omitted from the default report and counted in the summary.

Lint rules (errors): schema violation; CEL that fails type-check or exceeds the cost limit; a `requires` entry outside the catalogue or allowlist; a variable used in an expression with no matching `requires`; missing mandatory tests; a failing embedded test; `may_lower` without `T1` and approver; evidence missing; a version bound that does not parse under the row's comparator, or an `introduced` that is not below `fixed`; an Ubuntu or Alpine row whose release is not the two-part `VERSION_ID`; a `matches()` pattern that is not a literal or compiles to more than 1000 instructions; a short text that is too long, not one plain line or not a sentence. Lint warnings: an exposure expression that references only runtime facts (`unit[].active`, `listeners`, `proc`) and no persisted fact; a row that an earlier row for the same package makes unreachable, or whose fixed version is a module build.

### 5.1 Rows from bundles

The rows of the bundles (section 7.1) are decided for the packages a host has, and for nothing else. The rules are those above, with these additions:

- **Which files.** All files of the host's distribution whose `release` matches the host's `VERSION_ID`. The rows of a minor release go before those of the major one, per CVE and package.
- **One finding per CVE and host**, only when a package is affected: verdict `exposed`, basis `unconditional`, tier `T2`, `kind` `rows`, title and severity from the `meta` files. All affected packages are in `affected`. When the fix is published for subscribers only, `affected[].subscription` names the service.
- **Review.** Nobody reads single rows. `reviewed` is false and `review` says "feed data, batch review by <name>", or "feed data, no one approved the batch".
- **A single detection wins** for the packages it has rows for on that release, for its own id and for every CVE id among its `aliases`. The finding lists those in `aliases`, and each CVE counts once. When several detections answer for one CVE, each decides about its own packages. A CVE that is affected in another package too gives one finding, the more urgent of the two answers, with all packages. On a release for which the detection has no row, the rows of the bundles decide.
- **A line about a binary package and one about its source.** Both are asked, and the worse answer counts. In the feeds of SUSE (`suse-oval`, `suse-oval-updates`, `suse-osv`) the line about the binary package goes first, and the one about the source answers for the packages without a line about the CVE. SUSE names the fixed versions by binary package. In its OVAL files a source is affected as long as one of its packages has no update, and its records for OSV have a line about a source only where they forgot the packages.
- **The two sources of SUSE.** `suse-osv` alone and `suse-oval-updates` (Tumbleweed) know a flaw from the day on that its update is out. Such a feed is never complete, and `incomplete` says on every host that flaws without an update are not listed. Two rules hold for `suse-oval` too, because both sources are silent now and then about something that SUSE knows (`internal/rows/fixesonly.go`). A CVE that one installed program has repaired does not count as not affected while another one is there that rows of any release name for it and those of the host do not: it is in `cves_without_row`. And a package that names an older service pack, or none, is looked up in the rows of the older ones too, after those of the host, because what a service pack had repaired before it came out can be in no row of it. For a package that names none these rows can say "affected", because it is older than a fix, and never "not affected": the builds of SLES 16.1 before it came out are above the fixes of 16.0 in number and do not have them.
- **The machine answers itself** on Amazon Linux, Oracle Linux and Fedora, when no bundle is about the release. For Amazon Linux 2023 there is one (`amazon-alas`, section 7.1), so its rows answer. The fact `advisories` (section 4) becomes a rows file for this one scan, goes through the same checks, and has the feed `advisories-of-the-machine`. It is never complete, `review` says whose answer it is, and `incomplete` names the repositories, their age when it is above 30 days, the release that they are held at, and those that are switched on and have no copy. Without the fact nothing is compared.
- **Undetermined.** A feed can name a package for a CVE and give no answer: it has not decided yet, or its fixed version is no version. Such a CVE is listed with verdict `version_unknown`, basis `undetermined`, and counted in `row_data.cves_undetermined`. An affected package for the same CVE makes it `exposed`, and a note names the undecided one. A build about which section 5.2 has no answer is listed in the same way, with the reason in `notes`. A single detection that covers the package decides as in the next points.
- **No row in a complete feed is no statement.** A CVE that a row of another release names for an installed package, and that has no row here, is counted in `row_data.cves_without_row` and not listed. That holds for single detections too: "no row for this release" is `version_unknown` only while there is no complete feed for the release. Any other reason for `version_unknown` is listed as before.
- **Who decides about a package.** A single detection decides about the packages it can compare. A row that is set aside, for example the one of a minor release for a package of a later one, takes no answer away from the feed. When the detection leaves a package open and the feed has a row for it, the feed decides.
- **A row that the feed contradicts.** When a detection says "not affected" because the version is at or above `fixed`, and the feed has a row for the same package and release that calls this version affected, one of the two is outdated. The answer is `version_unknown` with both versions in the note. `provaforge release` refuses an index with such a pair, unless the row of the feed is taken back.
- **What could not be compared** is in `row_data.not_checked`, per package: a kernel that runs and is none of the installed ones (`running kernel`), one whose running build is not known, one whose source the feed does not know (`linux-fips` for Ubuntu Pro, kernels of other vendors), modules of a kernel without a known image, a line that was skipped, a version that does not parse, a module build whose stream is not known, a kernel that is not from the release and about which nobody can say anything (one entry instead of thousands of CVEs), every kernel of Alpine, a program that an older release left on the machine and about which there is no data (below), a package of Ubuntu that only brings a snap, an rpm whose source version is known only without its epoch and does not sort below the fixed version. The entry `running containers` stands for the software in containers (section 5.1.1).
- **What an older release left behind.** A package that no file names for the release of the host would look like a program without a known flaw. It is in `not_checked` when its version names a release without version data (`+deb11u1`, `el7` of Red Hat), when `internal/rows/gone.txt` says that the release of the host does not have the program and an older one had it (`python2.7`, `php7.4`), or when Debian's tracker names it for another release only. The list has the programs with a known flaw that a release with version data does not have, also when a later one has them again (`zabbix` is in Ubuntu 22.04 and 26.04 and not in 24.04), made by `lab/tools/gone_packages.py`. Ubuntu names a program for a release only when it has a flaw there. For those that it does not name, the list has the version that the release came out with, and a build from before it is in `not_checked` too: `cgal 5.0.2-3` of 20.04 on 22.04. The versions of Ubuntu say nothing here: 22.04 has `gitlab-shell 13.19.1-2ubuntu0.20.04.3`.
- **Incomplete.** `incomplete` of the target says in sentences what the version checks do not cover: no version data for the release, an older copy of it, a feed that was not read in full, lines or packages that were not used, a kernel that was not checked or of which nobody knows whether it runs, a release without support, containers that nobody looked into, programs that are installed as snaps, a live patch. A host without row data therefore never looks like a clean one.
- **A release without support** gives the finding `PLATFORM-EOL`, `kind` `platform`, basis `platform_eol`, verdict `exposed`, severity `high`, from the table of section 7.2. It says that the public support has ended. On Ubuntu it adds that subscribers of Ubuntu Pro still get fixes, and when builds with the mark of Ubuntu Pro are installed, it names them and asks whether the machine is still attached. The day in the table still counts as supported, in UTC.
- **A source that names only repaired flaws.** The feeds `almalinux-errata`, `rocky-updateinfo`, `alpine-secdb`, `amazon-alas`, `suse-osv` and `suse-oval-updates` know a flaw from the day of its update on. `incomplete` says on every host of such a release that it can have flaws without an update and that the report does not list them. The silence of such a feed is never an answer, whatever `complete` says. For Windows, and for a system or a program whose file has no range without an end, the sentence is that the data does not say which flaws have no repair yet.
- **Known exploited.** The `signals` file marks findings of both kinds: `kev`, and `exploited` with the day it was added, the due day and the ransomware flag.
- **Threat reports.** The links of section 7.3 stand beside that, in `threat_reports` of a finding. Neither is turned into the other: a CVE that only a threat report calls exploited keeps `kev` false. Either of them raises the finding in the order of work. No verdict, priority or count depends on it. A CVE without a finding on the target is not mentioned.

#### 5.1.1 Containers on the target

The software in a container is not that of the host, and a scan of the host does not read it. The report says so, because such a host would otherwise look as if everything on it was checked. It is a remark: no verdict, no count and no exit code depends on it.

- **How they are found.** By the control group in `/proc/<pid>/cgroup` of each running process, version 1 and 2. Every account may read it. No engine is asked: access to the socket of Docker, or to the group `docker`, is the same as root. The commands are those that the collectors run anyway (`ps`, `head`, `stat`, `find`), one for 50 processes, 6,000 processes at most, one minute at most.
- **Without a name in the group.** Podman of an ordinary account without a session of systemd (a system unit with `User=`, `sudo -iu`), `--cgroups=disabled`, `ctr` and `systemd-nspawn --keep-unit` leave a container in a group that names no engine. So the status of each such process is read as well. One that has the number 1 in a space of its own, and that is watched by `conmon`, `containerd-shim`, `systemd-nspawn`, `runc` or `crun`, is a container. A part of the program that started it (a browser, also with the helper `chrome-sandbox`), the network program of a container without root (`pasta`, `passt`, `slirp4netns`) and a service of systemd (`PrivatePIDs=yes`) are none. Any other is a reason in `unknown`.
- **Several groups.** Where both versions of control groups are in use, the line that names the most containers decides: Docker inside of a container makes groups of version 1 only.
- **What counts.** A number of 64 digits in the name of the group (Docker, Podman, containerd, CRI-O, with Kubernetes around them or not), `lxc.payload.<name>` and `lxc/<name>` (LXC, Proxmox), `systemd-nspawn@<name>.service`, `machine-<name>.scope`. A virtual machine of libvirt or systemd has a scope like the last one, so the process has to have numbers of its own (`NSpid`) as well. A group with the name of an engine and no number, such as a step of a build, counts when its first process has the number 1 inside. `internal/collect/testdata/containers` has the names of each engine with their sources.
- **The target itself** never counts, nor a container that it is inside of. Others beside it or below it do.
- **In the report**: `containers` of the target with `count`, `engines` and, when something could not be read, `unknown` with the reason. A count of 0 without `unknown` means that the scan has looked and found none. With a count, or with `unknown`, there is one entry `running containers` in `row_data.not_checked` and one sentence in `incomplete`. The words say what this scan did, "did not look into them", because a container can be a target of its own in the same report. An `http` target has no `containers`. Nothing runs in a `rootfs:` target, so it has none either, unless an engine has containers stored there: the disk of a machine then has `unknown` with the place.

### 5.2 Where a build comes from

A row of one release says "fixed from version X". A build of a newer release, of another stream or of another vendor mostly sorts above X too, whether it has the fix or not. So "not affected" needs evidence, and "affected" needs less: a wrong one is seen and checked, a wrong "not affected" is not. Package `origin` holds the rule. Rows of detections and rows of bundles go through it alike.

**What a build is**, seen from the release of a row:

| Kind | Evidence |
| --- | --- |
| of the release | the version is in the `published` list of the release (section 7.1), carries its mark (`+deb12u3`, `ubuntu0.22.04.1`) in a form that the distribution uses for this package, is an update of the last version the release has (same stem, same kernel series), or is not above that version. For Red Hat: the vendor is `Red Hat, Inc.` and the tag is `el9` or a minor release that is not later than the host's, or it names a product (`el9fdp`) and the rows of the release for this package are all about builds with this tag. For the other rpm families the vendor is one of theirs, and the version names no other major release: `el9` for AlmaLinux (also built by `CloudLinux`), Rocky Linux and Oracle Linux, `amzn2023`, `fc45`, `azl3`. For SUSE it names no later service pack (`150700`, `lp156`, `160000`). Table in `internal/origin/rpmfamilies.go`. A package of Microsoft without the mark of Azure Linux is foreign: Microsoft builds more than its Linux |
| elsewhere | it carries the mark of another release, another one has had this very version and the release has not (the lists say so, for Debian also by an update that carries on from it: `6.8.2-1+deb12u1` shows `6.8.2-1`), it is newer than everything the release has published, or the list is complete and the version is missing in it. Backports (`~bpo`) are always elsewhere |
| foreign | the vendor field names somebody else (then the version does not matter), the version has a word in its revision that no version of the distribution has (`bookworm`, `pgdg`, `ssl`), it names a release of Ubuntu in a form that no version Ubuntu published has (`2.14.2-1+ubuntu22.04`), it belongs to a FIPS stream, its release has the mark of another product of Red Hat (`ep6`, `ep7`, `jbcs`), something follows the mark that Debian ends its versions with, or its epoch is one that nobody has seen |
| open | nothing speaks for the release and nothing against it. Without bundles that is the usual case for a version without a mark |

**When "not affected" holds:**

1. The build is older than the first affected version.
2. The row says "never affected", and the build is of the release or open. For a build that an older release has published or whose tag names an older minor release (`el9_6` on 9.8), the row of that release is asked first: "never affected" often means that the first build of the newer release had the fix.
3. The build is of the release and is an update of the fixed version, or it is open and has the same stem: `8.9p1-3ubuntu0.13` for the bound `8.9p1-3ubuntu0.10`. An rpm for a product (`el9fdp`) is one when the bound is for the same product. The version that a release of Debian came out with is no update of a fix that names the release (`+deb12u1`), also when it sorts above it. The tracker then has the fix under a wrong number: `9.0.0-3+deb12u1` for vitrage 9.0.0-3.1.
4. The fix was made on the line that the distribution develops on (unstable, edge, the next Ubuntu). It is then in every later build of the distribution. The bound shows it: `3.7-3.1` against `3.6-4+deb12u2`. A higher version is not always a later one: upstream keeps several series, and HAProxy 3.3.2 has nothing of what `3.2.11-2` fixed. So the versions that the feeds name have to show that the build came after the fix: it is one of them, it is of the same upstream series as the fix, the distribution had a version of its series between the two or a whole series between theirs, the fix came with the first version of a series, or it has the number that Debian gives to an upload by somebody else than the maintainer (`5.4.1-0.2`) and the line had that version of the software after it (`5.4.1-1`). Software whose versions have two numbers counts as having one series.
5. The bound is an upstream version without the revision of a package (`1.30.1`). It then holds for every builder.
6. A stable update brought the fix as a new upstream version (`17.12-0+deb13u1`, `252.38-1~deb12u1`, `10.11.13-0ubuntu0.24.04.1`). A later version of the same upstream series has it, whoever built it. This does not hold when another row for the CVE names a later version of the series or a later revision of the same one, when a release has this version and no fix, or when the release has patched this version of the software before.

**For every other build** the rows of the release that it is from decide, when that is known. Otherwise the first newer release that can have it decides, and after all releases the line that the distribution develops on (`sid`, `edge`). Rows of the detection go before those of the bundles. The answer is "affected" or "not affected", with a note that names the package, the reason and the row that decided. When nothing has an answer, it is `version_unknown` with a note that says why, for example `nginx 1.28.0-1~bookworm has "bookworm" in its version, as no version of Debian does`.

**Fixes for subscribers.** Ubuntu keeps two archives with lines of their own. `redis 5:6.0.16-1ubuntu1.2`, which everybody gets, came out after `5:6.0.16-1ubuntu1+esm2` for subscribers of Ubuntu Pro. It sorts above it and has nothing of it, and the feed compares numbers only. So a fixed version with `esm` and a number in it holds for builds with such a mark alone. A build of Ubuntu without it is affected when it is of the same version of the software, whatever its number, and `version_unknown` when it is of a later one. `affected[].installed_is_higher` is true for such a finding, because a reader who compares the two versions would take it for a mistake. A build that is foreign (FIPS, a PPA, a rebuild) is judged as any other foreign build. Where everybody got the fix later than subscribers, the row has both versions (`subscribers`, section 7.1), and a build with the mark has the fix from the second one on.

**An older minor release of Red Hat.** The numbers of Red Hat do not go up from one minor release to the next: libxslt was fixed in `1.1.32-8.el8_8.1` for 8.8 and in `1.1.32-6.4.el8_10` for 8.10. A machine that was updated keeps `1.1.32-8.el8_8` without the fix, because its number is higher. So for a build whose tag names an older minor release than the host has, the row of that minor release decides. It is asked as well about the flaws that no row of the host names: skopeo of 9.6 on 9.8 lacks a fix that Red Hat published for 9.6 alone. When there is none and the fixed version was built for a later one, with other numbers, the answer is `version_unknown`. The same holds for a host that stays on the older minor release, when the fixed version is another build of the same software: gdk-pixbuf2 `2.36.12-7.el8_4` has another fix than `2.36.12-6.el8_10`.

**Alpine.** "Never affected" means that the first version of the release had the fix. The feed names the newest version only, so `internal/rows/gone.txt` has the first one of each program that the feed names. A build from before it was kept from an older release, whose rows decide. Alpine names a flaw for a release only when an update fixes it there. So when the older release says nothing, a fixed version of any other release above the build makes it affected, and without one it is `version_unknown`. Without the first version, the upstream series tells whether a build was kept. A package that the file of the host does not name is judged by the last release that has it, when the build is not above the version there.

"Affected" stands as before, with one exception: a build that is known to be from a later release is judged by the rows of that release, because a fix can have a lower number there. When those have no answer, a deb or apk stays affected, and an rpm is `version_unknown`: the numbers of Red Hat do not go up from one minor release to the next. "No fix" is weaker than a bound: when the line that the distribution develops on has the fix in an older version than the build, the answer is `version_unknown`, for a build of another vendor and for one of a newer series alike. Any other "affected" about the build of another vendor stands, with a note that the row is about the packages of the distribution.

A machine can be upgraded half-way. When an older release has published a deb and the release of the host has not, "not affected" in the rows of the older release goes before "affected" in those of the host: the flaw came later, or the older release has fixed this very build. A flaw that both know has the fixed version of the host. So `coreutils 9.1-1` of Debian 12 on a Debian 13 has no flaw that came with 9.2.

A package that the file of the release does not name at all is judged by another release that has had this very version, and on Debian by the first newer release that can have it.

A single detection decides only about packages that it could place. The rows of the bundles answer for the others.

### 5.3 Systems, programs and libraries

A rows file of version 1.3 (section 7.1) is about Windows, a system, programs or libraries. Package `windows` decides about the first one (section 8.4), package `makers` about all others, with the comparison of the scheme that the file names (package `scheme`). `docs/PLATFORMS.md` section 2.4 has the statements and their order. Affected comes first, then what the maker calls repaired, then what nobody knows, and silence about an old branch is no answer.

- The findings are of `kind` `rows`. Several places with one flaw are one finding, and `affected` names each `place`. When the package of a distribution and a program beside it have the same flaw, the finding names both, and the more urgent verdict counts.
- **What a person has not approved clears nothing.** An answer of a device without an approved identity gives `potential` with confidence `remote_build`. What its version would clear is counted in `incomplete` and not called "not affected". An approved one gives `vendor_api` when an interface answered, and `local` for SSH and a recorded file.
- **A library that no running process is known to use** gives `potential` with confidence `library_on_disk`.
- **`unless`** in a finding names repairs that leave the version as it was: `patch`, and in `where` how to look for it. The verdict stays, and a note says "affected, unless". When `hotfixes` of the device or `patches` of the part are known, they decide: with the patch the flaw is gone, and without it the word `unless` is.
- **What was not looked at clears nothing.** When a limit of the search was reached, a directory was closed, or the files of a program are newer than its process, the repairs that a version shows are counted in a note and not called "not affected". An unknown about a kind (`parts.program`) holds back every program, one about a name (`parts.program.tomcat`) this one.
- **Limits of the result.** 100 versions of one program and 100 places of one finding on a target, 50,000 places over all. A note says how many are left out.
- A program whose version is not known, or that belongs to no branch in the file, stands in `row_data.not_checked`, and so does a kind that could not be looked at.
- **Without support.** A release whose last day is over gives `PLATFORM-EOL`. A model gives `MODEL-EOL` and a program `PROGRAM-EOL-<id>`, both with basis `retired`, from the table `retired` (section 7.2). These findings name no flaw. When the entry has attacked flaws, a note says how many times CISA's list names the thing and that nobody checked which of them are open here.

### 5.4 What is in use

Each finding about something installed has `in_use`: what the machine does with the thing that the flaw is in, at the moment of the scan. It has `state`, `how` somebody knows, and `part`: the part of the kernel, or the program.

| State | Meaning | Answer, when nobody has read the flaw (section 5.6) |
| --- | --- | --- |
| `in_use` | A part of the kernel is loaded or built in. A program or library of the package runs, or the machine starts it without a person: a service, a job of cron or of a timer, a connection that systemd or inetd waits for, a login | Not checked |
| `not_known` | What remains when nothing is proven | Not checked |
| `can_start` | Nothing uses it now, and every ordinary account can start it with the rights of another one (setuid, setgid, capabilities, D-Bus), or have the kernel load it | Not checked, as soon as somebody here is not root |
| `on_disk` | It did not run and was not loaded when the scan looked, and that is proven | Only if |
| `blocked` | It is on the disk, and `modprobe` is told not to load it, or the kernel loads nothing more until its next start | Protected, where the build rules are proven |
| `not_installed` | This kernel was built with the part, and the package that brings it is not installed | Not in use |
| `not_built` | This build of the kernel does not have the part or the file. Where the files are in no kernel at all (`no_kernel_file`), no program from the source of the kernel is installed either | Not in use |

- **None of these says "not affected".** The verdict, the priority, the counts and the number of what an update has to end are the same with and without this section. It changes the order and the words.
- **The state that makes a flaw less urgent needs a proof. "Not known" is what remains.** One doubt is enough, and it counts for everything that it could concern.
- **`can_start` is a state of its own**, because "in use" has to stay true word for word: it runs, it is loaded, or the machine starts it itself. The words say who: "Every account can have it loaded: sctp". What it means for a flaw says section 5.6.
- In several packages or parts the most urgent answer counts, in the order of the table.
- In a container the kernel is that of the machine around it. The scan says so and lists no flaw of it. A flaw of a device or of Windows itself is in something that runs. Of the programs of such a system nobody knows.

**A package is `on_disk` only when all of this is so:**

1. **Every process was seen.** Process 1 is in the list, every process in it told its state or is gone at a second look, `/proc` is not mounted with `hidepid` for this account, and the program and the mapped files of each could be read.
2. **Nothing starts it.** The scan reads the services, sockets, timers and paths of systemd with all their commands and the templates behind `Accept=yes`, the jobs of cron, anacron and at, inetd and xinetd, the services of D-Bus, the shells of the accounts, the program for a crash (`kernel.core_pattern`) and `modprobe`. When one of these lists could not be read, every program is `not_known`.
3. **Nothing that starts on its own names a program of it.** All of `/etc` (without secrets), the rules of udev, the actions of polkit and the units for a login are searched for the names of the programs of the machine. So are the scripts that start on their own, then those that they name, and so on. A name in a file is no proof of a use. It is a doubt: `named`.
4. **No account can start it with more rights**, and that could be read.
5. **The list of its files could be read**, so that it is known what a use looks like.
6. **Nobody has used its files for 30 days**, where the machine keeps the time of the last access. This holds for programs, libraries, modules and for code of a script language (also the compiled files of Python), which no process shows. The times are believed on ext4, XFS and Btrfs without `noatime`, and only when the time of a program that the scan runs at this moment has moved too. `relatime` is enough: the kernel then writes the time of the first access after each change, and one in each day. A program in a script language that has run for longer makes the 30 days longer.
7. **Where the times tell nothing**, such as in a container: it has no code of a script language, no module that is loaded by its name and not data alone (`read`), nothing in use needs it by the dependencies of its package (`needed`), and no program runs of which nobody knows what it starts (`others_run`): one that no package brought, or a script whose package is not known.

What a program needs that waits for connections is `needed` also when its times are old: the first login can be the first use. Pages of a web server are `read` while one runs and its configuration leads to them, and always when the times tell nothing. What a program needs that every account can start is `can_start`.

**A part of the kernel:**

- It is looked up by the source files that the record of the CVE names. A header belongs to the parts whose sources take it in, and one that more than 60 parts take in belongs to nobody: `not_known`.
- **`not_built` needs proof for exactly this build**: its own settings (`/boot/config-<release>` of the installed package of the same version), a tree that is `proven` for the distribution and its release (section 7.5), a rule whose conditions could all be read in this tree, and, where the content knows the builds of this kernel one by one, somebody who has compared the build rules of this one (`builds` in section 7.6). Otherwise it is `not_known`, `new_build`. For a part that is a file of its own, no list of the machine may have it either. A rule from another tree proves nothing. Neither does a setting that the configuration does not name at all when the tree is that of another minor release of Red Hat.
- **A name is not enough.** When all settings of the rule are on in the kernel itself, the file is built in, also when a part on the disk has the same name.
- **A flaw whose files are in no kernel** can be one of `perf`, `bpftool` or another program from the same source. When such a program is installed, the state is that of its package.
- `on_disk` needs the lists of this build. When the next build of the same name lies on the disk already, what is not loaded is `not_known` until the restart.
- **`can_start`, `loadable`**: the kernel loads a part when somebody asks for a socket of its family or protocol, for an algorithm of AF_ALG, for a line discipline, for a form of a program, or opens the file of a device that everybody may open. `modules.alias` says which part that is, and `modules.dep` which ones come with it. Where accounts may make user namespaces, file systems, netfilter, kinds of links, rules of traffic and IPsec are open too. Lines of `modprobe.d` (`install`, `blacklist`, `alias ... off`) are kept.

### 5.5 Things to fix

`to_fix` of a target is what somebody does about its findings, one entry for each update, setting or restart, and one for each package without a repair. `kind` is `update`, `restart` (the repaired kernel is installed and waits), `setting` (a detection names a setting that ends the flaw), `subscription`, `newer_branch`, `release`, `other`, or `none`: no update yet from the maker. A finding that nobody can decide (`version_unknown`) is in no entry, because there is nothing to do for it, and one that needs the updates of two packages is in both.

- `flaws` is the number of flaws that the entry ends. `applies` says how many of them have which answer of section 5.6, `answer` is the most urgent one, and `why` the reason of an entry with one flaw. `use` says how many are in which state of section 5.4. `attacked`, `attacked_applies` and `attacked_use` are the same for the flaws used in attacks, and `attacked_ids` names at most 20 of them. `first` are the five to look at first.
- **A flaw counts** when its answer is `yes`, `not_checked` or `only_if`. `counts` says whether one of the entry does.
- **`severity` is the highest one among the flaws that count**, and among all when none does, without a deduction. `highest` is the highest one of all. A flaw that is attacked and that nobody has rated is `critical`.
- **The order**: what is only possible stands last. Then entries with a flaw that counts, before all others. Among them those with an attacked flaw that counts, then by `severity`, then by `answer`, then what can be done before what waits for the maker, then by the number that counts, then by the number of flaws.
- `shut_by` names steps that shut flaws out before an update is there: `do` ("kernel.unprivileged_userns_clone=0"), the `condition` behind it, and how many flaws with the answer `yes` would be `protected` or `not_in_use` afterwards. So a step counts nothing when it leaves another way open, when nobody has proven it, and for a flaw with one reader alone. At most ten.
- `how` and `part` are those of the most urgent flaw of the entry. `places` are the directories of something that no package brought, and each of them has to be updated.
- `programs` use the package now, and `reach` is from where the widest of them can be reached: `all_addresses`, `some_addresses`, `this_machine`, `no_port` or `not_known`. No firewall is looked at. `restart` says what has to start again after the update: the `machine` or the `programs`.

### 5.6 Does it apply here?

The version of a package says that a flaw is there. Whether somebody can get at it is decided by more: how the program was built, a setting, a device, an account, a person who opens something strange. Each of these is a **condition**. The content says which conditions a flaw takes (section 7.6), the machine is asked for them (section 4, `readings`), and for some flaws a harmless test tries the door itself (section 7.8). All of it together gives one of five answers in `applies` of a finding. One function makes it (`model.Decide`), for the scanner and for the console, and a test goes through every combination. The first line that fits counts:

| | Answer |
| --- | --- |
| The flaw has answered to a harmless test that a person has read | `yes`, whatever a setting says |
| It has answered to a test that nobody has read | `yes`, and `not_checked` when something is not there: one of the two is wrong, and nobody knows which |
| A condition is not there, and that is proven | `protected` (a setting stands in the way), or `not_in_use` (nothing uses it) |
| A condition is not there, and nobody has proven that it protects | `only_if` |
| A condition could not be read, or nobody has read the flaw | `not_checked` |
| Somebody has to do something that no machine can show | `only_if` |
| Every condition is there | `yes` |

`why` is one short reason, and the report, the API and the pages of the console say the same one. Behind `only_if` it is what would have to be so, and never what is so: "somebody opens a strange archive", "LoginGraceTime is not 0 for every ssh server (read: LoginGraceTime 0)". What was read stands in brackets behind it, because "only if LoginGraceTime 0" would send somebody to change the setting that protects. Of a detection it names the setting that decided, for nginx with its file and line, and never the system or a version. `takes` lists the conditions by their ids in `conditions` of the target. All of them have to be there, and in an entry with several ids one is enough. `needs` is one sentence of the reader about the flaw.

- **No answer closes a flaw, hides it, lowers its rating or changes its verdict. Only the repaired version ends it.** The answer changes the order and the words, and which flaws make the severity of an entry (section 5.5).
- **`protected` and `not_in_use` need three things**: the value was read on this machine in this scan, the condition is `proven`, and the flaw was read by one and checked by another. One is missing, and the answer is `only_if` or `not_checked`.
- **What shuts a flaw out must be something that only an administrator or another device inside of the machine can undo.** A value that somebody else can change stands in the list `loose` of its condition. The condition is not there then, and never proven: the web server of busybox does not run now, and every account can start it. A driver for USB is not loaded, and who passes by can plug something in.
- **One rule for accounts.** Who attacks does himself whatever an ordinary account can do: start a program with more rights, have the kernel load a part, make a network of its own. That is no open question, and nobody else has to act. So "somebody here is not root" is a condition that the machine shows, and it is there when there is an account with a shell, a container, or a program without root. `only_if` stands for what somebody else has to do. The rule is the same for a condition and for the state `can_start` of section 5.4.
- **A flaw holds for the versions, the processors and the settings that were read.** Of a kernel the scanner compares the settings too, because one version can be several kernels: "Read for another kind of the kernel 6.12.124-1 (there: Protected)". When the machine does not say which build runs, or the settings cannot be read, no line about a kernel counts. In another build of the package the answer is the one of a flaw that nobody has read, until somebody has read it again or code has shown that it still holds (docs/AUTHORING.md section 9.1). The reason then says which version was read and what everything that was read on this machine would give there: "Read for 6.12.124-1 (there: Protected), not for 6.12.125-1". The answer is `not_checked` all the same, and it counts.
- **Everything that has the flaw has an answer of its own, and the most urgent one counts.** A finding can name several packages, and a program that no package brought. A line is about one package. What it says is no answer for `gcc-13` when it was read for `gcc-14`, and none for a copy in `/opt`.
- **A flaw that nobody has read** gets its answer from section 5.4 alone. What is proven for exactly this build of the kernel counts for read flaws too: a part that is not built, not installed or blocked.
- **Inside of a container "nobody has the right" and "nothing is mounted" are true for the container alone.** So they count as not read, unless the scan has the first space of processes and of users.
- **A value that is in no list counts as not read.** So does a list that was cut off, and a file that this account may not open. An ordinary account gets `not_checked` more often than root: it does not see what containers have mounted or how another sshd was started.
- **A flaw has answered** when a test got through a door that is all that it takes besides its version (`alone`), and nobody doubts who answered. For a flaw that takes more, the door is one condition: it has the name of the condition, or stands in the `doors` of it (`applies.Judge.Open`). It is there then, also against a setting that says otherwise. When no person has read the test and the setting says no, the condition counts as not read.
- **A test that found a door shut, was not sure, or did not run says nothing.** There is no way from a test to `protected` or `not_in_use`.

`conditions` of a target has each of them once: `asks` is the condition as a statement, `state` is `there`, `not_there`, `not_read` or `person`, `read` what was read, `means` what follows, `proven`, `shut_by` how to shut it, `keep` what has to stay as it is, `tried` that a real test went through it (`reviewed`, or `automatic` when nobody has read the test), and `flaws` how many findings take it.

**What the engine asks.** The list of facts is closed (`internal/applies/facts.go`).

| Fact | What it reads | What it does not let pass |
| --- | --- | --- |
| `sysctl` | The value in `/proc/sys`, which is the one that runs | A file in `/etc/sysctl.d` is never read: it says nothing about now. A value below `net` is that of one network. As soon as a container or a service has a network of its own, or nobody could look, it shuts nothing. Of `net.ipv6.conf.all` the value of every card is read too |
| `kernel_config` | The settings of the build that runs: `y`, `m`, `not set`, and `not named` for a name that the list does not have | The file of another build of the same name, and one whose head names another kernel, such as a link. A name with a mistake in it is `not named`, and a condition that takes this for shut has to name the `Kconfig` file where the setting stands |
| `kernel_part` | The part of the kernel that the flaw is in, for each of its files | Rules of another kernel, names that an account can ask for, devices of a group with members, a plug on the outside |
| `kmod` | The same for one part by its name | `blacklist` takes names away and stops nothing else. `install ... /bin/false` stops the part and every part that cannot do without it |
| `kernel_service` | Whether the part of ksmbd, nfsd, the iSCSI or the NVMe server is loaded | |
| `devices` | The classes below `/sys`, `/dev`, `/proc/asound`, `/proc/mdstat` | A radio that a container got is gone from the list. Its driver is still loaded, and then nobody knows. Wi-Fi, Bluetooth, sound, small radios and GPIO lines come as a stick too: where the machine has USB or a slot, "none" is `waits for a plug` |
| `mounts`, `disk_options` | What is mounted for any process, `/etc/fstab`, and the superblock of each ext4 disk | A disk that only a container sees, a line with `user`, an automount, udisks2, an option that the superblock sets and the list of mounts leaves out |
| `accounts`, `rights` | Accounts with a shell, containers, and who has a capability on the machine | Capabilities in a file, and a file system of BPF that hands its right on. In a space of users of its own only the rights on a network count, because the network was made there |
| `bpf_programs` | The programs of BPF that the kernel lists in `/proc/kallsyms` | Root can load them whatever the setting says, and what accounts do goes through them. Those of systemd are known by their names, any other one makes the answer "not read" |
| `instances` | A setting of every sshd, with its Match blocks and the options of its start | A file that was changed after the start |
| `file_mode`, `lsm`, `virt`, `boot`, `net_setup`, `settings`, `applets`, `pkg_any`, `build`, `library_users` | One thing each, see the comments in `facts.go` | |

**Proven** is a condition when somebody has tried it on the real thing: the harmless action that the flaw would need, once with the door open and once with it shut, and a control that shows that the action works at all. Or when code shows it, such as the settings of the build or the list of files of a package. `proven` says how, where, when, and which states were tried. Nobody but a person fills in `approved_by`.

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
{"schema_version": "1.2", "content_version": 42, "generated_at": "2026-12-24T00:00:00Z",
 "expires_at": "2027-01-07T00:00:00Z", "min_engine": "0.3.0",
 "entries": [{"id": "CVE-2024-47176", "path": "detections/CVE-2024-47176.json", "sha256": "<hex>", "size": 1234, "tier": "T3"}],
 "bundles": [
   {"path": "rows/debian-12.jsonl.gz", "kind": "rows", "sha256": "<hex>", "size": 284550, "raw_size": 1210795, "records": 3152,
    "distro": "debian", "release": "12", "complete": true,
    "feed": "debian-security-tracker", "feed_time": "2026-12-23T18:00:00Z",
    "url": "https://security-tracker.debian.org/tracker/{id}", "licence": "unstated",
    "batch": {"approved_by": "Jane Example", "report_sha256": "<hex>"}},
   {"path": "meta/2024.jsonl.gz", "kind": "meta", "sha256": "<hex>", "size": 410233, "raw_size": 1902211, "records": 6120,
    "year": "2024", "feed": "cve-list", "feed_time": "2026-12-23T18:00:00Z",
    "url": "https://www.cve.org/CVERecord?id={id}", "licence": "CVE Terms of Use"},
   {"path": "signals.json.gz", "kind": "signals", "sha256": "<hex>", "size": 21000, "raw_size": 190000, "records": 1867,
    "feed": "cisa-kev", "feed_time": "2026-12-23T18:00:00Z",
    "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "licence": "see the catalogue page"}
 ],
 "revoked": ["CVE-2020-0000", "CVE-2020-0002"],
 "withdrawn": [{"id": "CVE-2020-0002", "reason": "rejected"}],
 "revoked_rows": [{"id": "CVE-2020-0001", "distro": "debian", "release": "12", "package": "openssl"}],
 "platforms": [{"distro": "debian", "release": "11", "end_of_support": "2026-08-31", "url": "https://www.debian.org/releases/"}]}
```

`bundles`, `revoked_rows` and `platforms` belong to schema version 1.1. Each may be left out there and then counts as empty. An index of version 1.0 has none of them and stays valid. An index of version 1.1 needs `min_engine` 0.2.0 or later.

| Version | Adds | Least engine |
| --- | --- | --- |
| 1.1 | `bundles`, `revoked_rows`, `platforms` | 0.2.0 |
| 1.2 | `withdrawn` | 0.3.0 |
| 1.3 | bundles of kind `intel` and `attacks`, for the console | 0.5.0 |
| 1.4 | rows files of version 1.3, the table `retired`, and `attacked` in `platforms` | 0.5.0 |
| 1.5 | a bundle of kind `kernel` | 0.5.0 |
| 1.6 | bundles of kind `applies`, what the flaws of a release take | 0.6.0 |
| 1.6, with a file `applies` of version 1.1 | which builds of a kernel were read, and what was carried to a later version or taken back (section 7.6) | 0.7.0 |

Every older index still loads. This engine passes over the kinds of version 1.3: the report names such a file as one that this engine does not read, and everything beside it counts.

**Taking something back** has three forms, and each does one thing:

| In the index | Effect |
| --- | --- |
| `revoked` | our own detection with this id is not used. The rows of the bundles speak again, for the id and for the CVEs that the detection answered for |
| `withdrawn`, with a reason of one or two words | nothing is reported under this id: no detection, no row and no alias. It belongs to schema version 1.2, needs `min_engine` 0.3.0, and may be empty or missing |
| `revoked_rows` | the row of one CVE for one package of one release is not used |

`content/withdrawn.yaml` is the reviewed list behind them. An id stands in `withdrawn` only when an entry there has `takes_back: id`, and the step that signs reads that file itself (section 9). Until engine 0.2.0 `revoked` also silenced the rows.

`min_engine` is at least 0.3.0 for an index with a detection that uses a field, a fact or a format that 0.2.0 does not know, and for one with rows files of version 1.1. It is at least 0.4.0 for one with rows files of version 1.2, and at least 0.5.0 for one with rows files of version 1.3. Schema version 1.3 adds bundles of the kinds `intel` and `attacks` and needs `min_engine` 0.5.0, and so do version 1.4, which adds rows about systems and programs that are no packages, and version 1.5 with the kind `kernel`. Version 1.6 with the kind `applies` needs 0.6.0: two states of the main branch called themselves 0.5.0, and the older one cannot read it. An index that the newer one has made, with 0.5.0 in it, is still taken. Where one of these files has the version 1.1 of section 7.6, the index needs 0.7.0, and where none has it stays at 0.6.0. The program that signs looks into the files itself and refuses a lower number. An engine looks at `min_engine` before anything else, so an older one keeps its content and says that it is too old. Section 7.1 describes the bundle files, section 7.2 the tables, section 7.3 the links to threat reports, section 7.4 the data about attacks, section 7.5 the parts of the kernel, section 7.6 what flaws take.

`content/index.json.sig` is JSON: `{"key_id": "<id>", "algorithm": "ed25519", "signature": "<base64 over the exact bytes of index.json>"}`. Public keys are JSON files: `{"key_id": "...", "algorithm": "ed25519", "public_key": "<base64 of the 32 raw bytes>"}`.

Scanner rules, in this order, each with a negative test:

1. Fetch `index.json` and `index.json.sig`. Verify the signature against a trusted key **before parsing** the index. Unknown key or bad signature: reject.
2. Parse and schema-validate the index. Reject if `content_version` is lower than the last accepted version in the state directory, or equal to it with another index than the accepted one (rollback: two indexes with one version have no order), or if `min_engine` is newer than the engine.
3. If `expires_at` is in the past: keep using last known good, mark the content stale in every report, and force strict mode. `--max-content-age` can make staleness fatal.
4. For each entry fetch the file, check size and sha256 before parsing, then schema-validate and lint it. A failing detection is skipped and reported; it never aborts the pull.
5. Run every detection's embedded tests in the new set (self-test). A file whose sha256 passed schema, lint and tests before, with the same scanner program, is not checked again: the state directory remembers the digests in `checks.json`, under the engine version and the sha256 of the program file. That file spares work and gives no trust: a digest in it counts only for a file that the signed index lists with this digest, a missing, damaged or foreign one means that everything is checked, and a file that failed is never in it. Activate the new set atomically only if the index verified; keep the previous set as last known good and fall back to it only when activation of the new set fails.
6. Record content version and content age in every report, plus detections loaded, evaluated and skipped (result completeness).

Rules for the bundles of an index follow in section 7.1. The rules above are the same with and without bundles.

Sources: `file://` or a plain directory path, and `https://` base URLs (for example the GitHub raw URL of the folder `content` on the branch `content-live`). An optional bearer token is read from the `PROVASET_CONTENT_TOKEN` environment variable. Size caps: index 5 MB, detection 256 KB, bundle 32 MB compressed and 64 MB unpacked, all bundles of one index together 512 MB unpacked.

`provaset scan --content <dir>` reads a signed directory without a state directory. The signature is then checked against the keys in `<dir>/keys`, which shows that the directory is intact and not who made it, or against `--trust <dir>`. A directory without a signed index is refused. `--allow-unsigned` accepts one for development only: it prints a warning, the report says `"verified": false` with content version 0, and there is no such setting for `provaset run`. A signature that does not verify is always an error, with or without that flag.

This is a single-key scheme for the prototype. `docs/SECURITY.md` must state what a production scheme adds (TUF roles and thresholds, offline root, key rotation, transparency log).

### 7.1 Bundles

A bundle is a file of facts from one public feed, made by code and without a model. It holds many rows, titles or signals. A detection with a condition, a probe or a text of its own is never in a bundle: it stays a single file. `schema/testdata/bundles/` holds a complete small example with invented CVE ids, and `make.py` there builds the compressed files and the index from the readable ones.

| Kind | Path | Holds |
| --- | --- | --- |
| `rows` | `rows/<distro>-<release>.jsonl.gz` | which versions of which packages of one release have which CVE. One file per release, from one feed |
| `meta` | `meta/<year>.jsonl.gz` | title, severity and references per CVE of one CVE year |
| `signals` | `signals.json.gz` | the CISA KEV catalogue: date added, due date, ransomware flag |
| `intel` | `intel/<feed>.json` | links to threat reports, and our own claims about attacks, not packed. Sections 7.3 and 7.4 |
| `attacks` | `attacks/<feed>.jsonl.gz` | what one public list says about attacks. Section 7.4 |
| `kernel` | `kernel.jsonl.gz` | in which part of the kernel each flaw is (section 7.5) |
| `applies` | `applies/<distro>-<release>.jsonl.gz` | what the flaws of a release take (section 7.6) |

**Index entry** (`$defs/bundle` in `schema/index.schema.json`):

| Field | Meaning |
| --- | --- |
| `path`, `kind` | As in the table above. The path follows from the other fields and is listed once |
| `sha256`, `size` | Of the compressed file |
| `raw_size` | Exact number of bytes after unpacking, at most 64 MB |
| `records` | `rows` and `meta`: number of lines after the header line. `signals`: number of `kev` entries |
| `distro`, `release` | `rows` and `applies` only. The os-release `ID`, and a release as in section 3: `12`, `22.04`, `3.22`, `9`, for rows of one minor release `9.4`, `all` for every release (openSUSE Tumbleweed), or `sid` and `edge` for the line that Debian and Alpine develop on |
| `complete` | `rows` only. `true` means that the feed was read in full for this release: a CVE without a row is one the feed makes no statement about. Always `false` for a feed that names only updates (`suse-osv` alone, `suse-oval-updates`, `amazon-alas`, `almalinux-errata`, `rocky-updateinfo`, `alpine-secdb`) and for a file of version 1.2 |
| `year` | `meta` only |
| `feed`, `feed_time`, `url`, `licence` | Where the data comes from, how old it is, where it can be checked and under which terms. In `url` the text `{id}` stands for the CVE id |
| `batch` | Who approved the batch, on the change report with this sha256. Absent when nobody did, which only a development key signs. The approval itself is a file in the repository (section 9.1) |

**File format.** One gzip member with nothing after it. Inside: UTF-8, one JSON object per line, every line ends with a line feed, no empty line. Unknown keys and repeated keys are errors. CVE ids are written without `CVE-`: `2023-5363`. All lists of ids and all lines are in ascending byte order, so that the same data gives the same file (`provaforge` writes compact JSON with the keys in the order shown here and a gzip header without a time or a name). A line has at most 4 MB.

`rows/debian-12.jsonl.gz`, header and two packages:

```jsonl
{"kind":"rows","schema_version":"1.1","distro":"debian","release":"12","ecosystem":"deb","package_kind":"source","feed":"debian-security-tracker","feed_time":"2026-12-23T18:00:00Z","url":"https://security-tracker.debian.org/tracker/{id}","licence":"unstated","published":"latest"}
{"package":"brotli","published":["1.0.9-2"],"unfixed":["2099-0003"]}
{"package":"openssl","published":["3.0.17-1~deb12u2"],"fixed":{"3.0.11-1~deb12u2":["2099-0001"],"3.0.13-1~deb12u1":["2099-0002","2099-0004"]},"unfixed":["2099-0005"],"not_affected":["2099-0006"]}
```

- Header: `kind`, `distro`, `release`, `feed`, `feed_time`, `url` and `licence` equal the index entry. `ecosystem` is `deb`, `rpm` or `apk` and selects the version comparison. `package_kind` is `source` or `binary` and holds for every line that does not say otherwise. `subscription` names the paid service that `fixed_subscription` refers to, for example `Ubuntu Pro`.
- Package line: `package`, and at least one of
  - `fixed`: fixed version to ids. Installed versions below it are affected.
  - `fixed_subscription`: the same shape, for fixes that only subscribers get.
  - `subscribers`, in files of version 1.2 and next to `fixed`: the version from which on builds for subscribers have the fix, for ids that `fixed` names with the version for everybody.
  - `unfixed`: affected, and no fixed version exists.
  - `not_affected`: the feed says that this package never had the flaw. For Debian, `unimportant` entries belong here or are left out.
  - `undetermined`: the feed names the package and gives no answer that can be compared. Debian writes `undetermined`, Red Hat `under_investigation`, and a few fixed versions in every feed are no versions.
  - `ranges`: `[{"introduced": "1.2-1", "fixed": "1.4-3", "ids": ["2099-0007"]}]` for rows with a first affected version. Without `fixed` the range is open.
- An id stands once in a line, and `subscribers` repeats ids of `fixed`. Only `ranges` may name one several times, for several ranges. The package is then affected when it is in any of them.
- `module` names a Red Hat module stream as `name:stream`, for example `nodejs:18`. The line then holds only for packages of that stream, and a line without `module` never holds for a module build. Lines are sorted by package and then by module, the line without a module first.
- `"package_kind": "binary"` in a line of a file about source packages: the line is about the binary package with this name, because the feed does not say what it was built from. Red Hat writes `python3-ldap` for a flaw nobody has fixed yet, and never publishes the sources of `java-1.8.0-ibm`. No other value is allowed, and the key is an error where the header says `binary` already. The line stands behind the one of a source package with the same name and module. The finding names the source package that the installed one was built from, once, however many of its binary packages have such a line. For a kernel only the packages with an image count, as in the rows of its source.
- `published`, in files of version 1.1 and later, says which source versions the release has published, in ascending byte order like all lists. In the header, `all` means that the lists of the lines are complete from their first to their last version (Ubuntu), and `latest` that they name what the archives hold now (Debian, Alpine), for Debian with the version that the release came out with where the newest one does not show it: `5.4.1-0.2` next to `5.4.1-1+deb12u2`, and nothing next to `1:9.2p1-2+deb12u7`, which carries on from `1:9.2p1-2`. A line without the key makes no statement about versions. It is evidence for section 5.2 and never a statement about a CVE. A file of version 1.0 has neither key and stays valid. No feed names these first versions, nor the updates of Ubuntu that no security record is about. `provaforge bundle` adds both from `pipeline/provaforge/data/published_versions.json`, a table that `lab/tools/release_versions.py` makes from the archives, Debian's package tracker and Launchpad.
- Two kinds of rows of Ubuntu say more than its records. Where everybody got a newer version of the software after a fix for subscribers, `provaforge bundle` asks Ubuntu's VEX document of the CVE, and the lowest version for everybody that it calls fixed or not affected becomes the fixed one. And `pipeline/provaforge/data/ubuntu_corrections.json` has the few builds for everybody that only Ubuntu's own tracker calls not affected, looked up by hand.
- `rows/debian-sid.jsonl.gz` and `rows/alpine-edge.jsonl.gz` hold the line that the distribution develops on. No host has this release, and `row_data` does not count it. Its rows answer for builds that no release knows (section 5.2).
- SUSE: `sles` 12.5, 15.5 to 16.1, `sles_sap`, `sled`, `sl-micro`, `sle-micro`, `opensuse-leap` and `opensuse-tumbleweed`, from two sources. **First the OVAL files of SUSE** (`suse-oval`), one per product and day. They say "fixed in" about binary packages, and "affected, no update yet" and "not affected" mostly about sources, which gives a line for the source and one for the binary package of that name. **Then the records of its updates at OSV** (`suse-osv`), which fill what the files lack: a CVE without a statement about a package, an update where the file knows none or says "not affected", and the higher one of two fixed versions. SLES 16, SLES for SAP 16 and SL Micro 6.2 get the same builds as Leap 16, so what only the records of Leap 16 name comes last, for packages that SUSE builds itself and only where SUSE says nothing about the release. The header names `suse-oval`, and its `licence` both sources. The file of a release without a single open flaw is called `suse-oval-updates` and is not complete: SUSE's file about Tumbleweed only says "fixed in". When the OVAL files cannot be had and there are no older rows, the records stand alone: `feed` is `suse-osv`, `complete` is `false`, there are no open flaws, and section 5.1 says what follows. The modules of a service pack count as the server that they belong to. Package Hub, Real Time, the extensions and the development kit count when these say nothing about a package. An update that only a variant with a contract gets is `fixed_subscription`. `govulncheck-vulndb` is left out of the records: it is a list of flaws in programs of others. The kernels of SUSE and the order of its statements are described in `pipeline/provaforge/bundles/suse.py`, the records in `suse_osv.py`.
- Amazon Linux: `amzn` 2023, from the list of advisories of its repository (`amazon-alas`). Every line is about a binary package, because the advisories name no source. A flaw stands there from the day of its update on, so the file is never complete, and `incomplete` says on every host that flaws without an update are not listed. The kernels are packages of their own (`kernel`, `kernel6.12`, `kernel6.18`), tools built from the source of a kernel have no line for its flaws, and live patches have none at all.
- Debian 9, 10 and 11: the tracker of Extended LTS (`debian-elts`, Freexian), because Debian's own has dropped them. A flaw of a package that nobody supports any more is written as undetermined and never as open: nobody has looked. `incomplete` says on every such host that repairs from after Debian's support are in the repository of Freexian.
- Kernels are written under the name of the feed (`linux`). The engine maps the packages that hold a signed kernel to it (section 5.1).

**Files of version 1.3** are about something else than packages of a distribution. `schema/testdata/makers/` holds one file of each form with invented CVE ids, and `schema/bundle.schema.json` describes every key. `ecosystem` says which form it is, `package_kind` is always `binary`, and a file is read and kept packed until a machine of its kind is scanned.

| `ecosystem` | `distro`, `release` | Lines |
| --- | --- | --- |
| `windows` | `windows-server` or `windows-client`, and the release (`2025`, `11-24h2`) | One for each kind of installation and architecture. Members in section 8.4 |
| `device` | the system (`fortios`, `esxi`, `macos`), `all` | One, with the name of the system |
| `program`, with `name` in the header | one program with branches that do not speak for each other (`exchange-15.2`, `mssql-2022`), `all` | One for each branch: `line` or `from` say which versions belong to it, with the scheme `kb` the numbers in `updates` |
| `program`, without `name` | the list that names many programs (`maker-tomcat`), `all` | One for each program, in ascending order |
| `lib` | the kind of the parts (`maven`, `npm`, `pypi`, `composer`), `all` | One for each library |

- **Two names of files bind the system.** The lines of `programs` hold on Linux only and those of `windows-programs` on Windows only, because each leaves out the flaws that a program has on the other system. Every other file about programs holds on both. A program can stand in several files, and the worse answer counts.
- `rows/programs-all.jsonl.gz` and the four files of `lib` come from `python -m provaforge.programs rows` (pipeline/README.md). `more` in their headers names the NVD and the advisories of GitHub where a typed line used them.
- Header: `scheme` names the comparison, one of the table in `internal/scheme`. A file with another one is a bad file. `completed_from` and `more` name every further source of the file.
- Line about a system, a program or a library: `ranges`, `listed` (single affected versions), `repaired`, `unknown`, `else_unknown`, `undetermined` and `unless`. A program can have a `scheme` of its own.
- Line about a branch: `fixed`, `since` (repaired from this version on, and unknown below it), `unfixed` (the branch gets no updates any more), `undetermined`, `step` (the update alone does not end the flaw), `only` (operating systems to flaws) and `unless`.
- `unless`: `[{"patch": "RPM 2026-01", "where": "in the list of packages", "from": "12.5.0.0", "below": "12.5.0.5", "ids": ["2099-0202"]}]`, a repair that leaves the version as it was. `from` and `below` may be absent.
- The rules for bad lines hold for files about many programs or libraries. In a file about Windows, one system or one program every bad line makes the file a bad one: without it a machine would look better than it is.
- `revoked_rows` names in `package` the installation (`windows-x64`), the system, the program or the library. For a program with branches it is the `distro` of the file.

`meta/2099.jsonl.gz`:

```jsonl
{"kind":"meta","schema_version":"1.0","year":"2099","feed":"cve-list","feed_time":"2026-12-23T18:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use"}
{"id":"2099-0001","title":"Example of a flaw in openssl","severity":"high","cvss_v3":7.5,"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H","references":[{"url":"https://example.org/advisory/1","kind":"advisory"}]}
```

`title` is one line of at most 200 characters without control or format characters. `severity` (a label of section 3), `cvss_v3`, `vector` and `references` (at most 8) may be absent. A CVE that has rows and no meta line is reported with its id as the title and severity `unknown`.

`signals.json.gz` is one JSON object and not JSON lines:

```jsonl
{"kind":"signals","schema_version":"1.0","feed":"cisa-kev","feed_time":"2026-12-23T18:00:00Z","url":"https://www.cisa.gov/known-exploited-vulnerabilities-catalog","licence":"see the catalogue page","kev":[{"id":"2099-0001","added":"2099-01-02","due":"2099-01-23","ransomware":true}]}
```

`due` may be absent. The signals hold for single detections too: a finding is marked as known exploited when its detection or the signals say so.

**Loader rules**, each with a negative test:

1. Size and sha256 are checked on the compressed bytes before anything is unpacked. Unpacking stops one byte after `raw_size`, and another length is an error.
2. A file is a **bad file** when it cannot be fetched, when a check of rule 1 fails, when it is no single gzip member, when its header does not equal the index entry, when `records` is not the number of lines, when its lines are not in ascending order or a package is repeated, when no line is usable, when more than 100 lines are bad, or when its `feed_time` is later than `generated_at` of the index.
3. A **bad line** is one that is not valid JSON of the described form, that is too long, that repeats an id, or that has a version which does not pass rule 5. It is skipped, named with its line number, package and reason, and the rest of the file is used. A host that has a skipped package installed says so in its report.
4. A bad file never replaces a good one. The last good copy of that path stays in use when it comes from the same feed. It is taken from the active set of the state directory and never from the last known good one, because a path that the active set lacks was taken out by an index. Then every report on a host of that platform says from when the data is and why the newer file was refused. Without a last good copy the platform has no row data, and the report says that. The rest of the set is activated. A path that the index no longer lists is dropped, also from the state directory: that is how a feed is taken out.
5. For every distinct fixed and introduced version the engine makes the two boundary tests a hand-written detection would have: the version equals itself, and a version just below it sorts below it. They run when a set is loaded.
6. `feed_time` of a path must not be earlier than that of the copy in the active set, when both come from the same feed. A file that goes back is a bad file. A copy whose time is later than `generated_at` of the new index does not count: its time was wrong, and it would keep every correct file away until that day.
7. `withdrawn` holds for ids in bundles, in last good copies too. `revoked` does not: it takes back a detection and lets the rows speak. `revoked_rows` takes back the row of one CVE for one package of one release: the scanner then acts as if the feed made no statement there. It names the package of the line, whether that is a source or a binary one.
8. `provaset scan --content <dir>` has no state directory and so no last good copy. Everything else is the same.

### 7.2 Tables in the index

`retired` holds what has no release in a rows file and gets no security fixes any more, from `content/retired.json`:

```jsonl
{"id": "example-router-1", "kind": "model", "name": "Example Router 1", "matches": ["ER-1", "ER-1 rev B"], "end_of_support": "2020-12-31", "url": "https://example.org/end", "attacked": ["2099-0701"]}
```

`kind` is `model` or `program`. `matches` are the names exactly as the machine gives them, without regard to capital letters: a hardware revision is another device. `end_of_support` is left out when the maker names no day. `attacked`, here and in `platforms`, lists the flaws on CISA's list that name the thing. The report gives their number and never the flaws.

`platforms` says when a release stops getting fixes: `distro` and `release` as in a rows bundle, `end_of_support` as the last day on which the distribution publishes security fixes for everybody without a contract, and the `url` that says so. Releases that are still supported are listed with their future date. After that day a host of the release gets the finding `PLATFORM-EOL` (section 5.1).

### 7.3 Links to threat reports

`content/intel/tti.json` says which published report proves that a CVE is exploited. `docs/INTEL.md` is the contract for when a report is linked. `provaforge intel` writes the file, a person reads its change in a pull request, and the index lists it as a bundle of kind `intel`:

```jsonl
{"path": "intel/tti.json", "kind": "intel", "sha256": "<hex>", "size": 9120, "raw_size": 9120, "records": 12, "feed": "tti", "feed_time": "2026-12-25T00:00:00Z", "url": "https://tti.truv.is/", "licence": "..."}
```

The path follows from `feed`. The file is **not packed**, so that the bytes a person read are the bytes that are signed: `raw_size` equals `size`, at most 4 MB. `records` is the number of links. There is no `batch`. `schema/intel.schema.json` describes the file:

```jsonl
{"kind": "intel", "schema_version": "1.0", "feed": "tti", "feed_time": "2026-12-25T00:00:00Z", "url": "https://tti.truv.is/", "licence": "...", "publisher": "TRUV.IS", "reports": 351, "links": [
  {"id": "CVE-2099-0001", "report": "TT-20990101-1", "title": "Example", "url": "https://tti.truv.is/reports/TT-20990101-1-example.html", "activity": "exploited in the wild", "last_reported": "2099-01-02", "as_of": "2099-01-03", "proofs": ["https://example.org/proof"], "made_by": "rule", "read_at": "2099-01-04T10:00:00Z"}]}
```

- `feed_time` is when the publisher built the site. `reports` is the number of reports its index listed.
- `last_reported` is the latest activity that the report knows, a day or a month, and is absent when the report calls it undated. `last_reported` and `proofs` belong to the report: when it names several CVEs, they are the same for all of them. `as_of` is the day the report speaks of. `read_at` is when this state of the report was read.
- `made_by` is `rule` or `person`. A person is named in `confirmed_by` and `confirmed_on`. Only a person can make a link with the words "observed in the wild".
- There is no text of the report but its title.

**Loader rules.** Those of section 7.1 hold, with these differences and additions:

1. Nothing is unpacked. `size`, `raw_size` and the digest are checked on the file as it is.
2. One bad link makes the file a bad file. The last good copy stays in use, and the report says so in `content.bundles`.
3. The address of a report has to begin with `url` of the entry, which is https and a host name alone. Its path has letters, digits, `/`, `.`, `_` and `-` only, and no `..`.
4. A proof is an http or https address without a user name. It can be on any site: the report decides what it cites. Nothing in Provaset opens a proof or a report by itself.
5. The links are in ascending order of id and report, and none stands twice.
6. An id in `withdrawn` has no link either. `revoked` takes back our own check alone, and the link stays, as the rows of the feeds do.

### 7.4 What is known about attacks

One file for each list, so that one list can be taken out without the others. `docs/research/intel.md` sections 2 to 4 decide what may be said. The answer about a CVE is not in a file: the engine makes it from all of them (`rows.Data.Attack`), because it depends on how old they are.

| File | From | A line |
| --- | --- | --- |
| `attacks/cisa-kev.jsonl.gz` | The catalogue of CISA | `{"id":"2023-4911","name":"...","added":"2023-11-21","due":"2023-12-12","ransomware":false,"triage":false,"about":"...","asked":"..."}` |
| `attacks/cisa-ssvc.jsonl.gz` | The assessment of CISA (Vulnrichment) | `{"id":"2024-6387","exploitation":"poc","automatable":false,"impact":"total","on":"2024-07-02"}` |
| `attacks/cve-records.jsonl.gz` | The CVE records in Vulnrichment | `{"id":"2025-26465","published":"2025-02-18","exploit":[{"at":"seclists.org","by":"cisa"}]}` |
| `attacks/mitre-attack.jsonl.gz` | ATT&CK for enterprises | `{"id":"T1068","name":"...","platforms":["Linux"],"logs":[...]}` |
| `attacks/ctid-kev.jsonl.gz` | The mapping of the Center for Threat-Informed Defense | `{"id":"2023-46604","techniques":[{"id":"T1190","role":"way_in"}]}` |
| `intel/provaset.json` | `content/claims/`, our own claims | statements, who looked and saw nothing, techniques, hints for logs and names, each with address, day, exact words and who has read it |

The first line of a packed file is its header: `kind`, `schema_version` 1.0, `feed`, `feed_time`, `url`, `licence`, `read_on`, and where the licence asks for it `notice`, with `version` for data that has one. `read_on` is the day on which somebody asked the source, also when the source had nothing new. `schema/attacks.schema.json` and `schema/intel.schema.json` describe both. Ids are in ascending order, and none stands twice.

**The four answers.** `exploited`: at least one statement says that the flaw is used. `exploit_public`: no such statement, and CISA says that a proof of concept is public or the CVE record has a reference with the tag `exploit`. `none_stated`: both lists of CISA are there, were read in the last 14 days, and say neither. `not_looked`: one of the two is missing or older, or nothing in the content names the flaw, so no list was asked for it. There is no fifth: nothing says "not exploited". A statement stays true when it gets old. Silence does not.

**Rules.**

1. The two CISA files say the same as `signals.json.gz` about what is listed. `kev` of a finding stays the entry of CISA alone (section 5.1).
2. Exploit code is never linked. The name of the site and who says so is all that is shipped.
3. A list never brings the name of an attacker. `provaforge` leaves out a text of CISA or ATT&CK that holds a name which ATT&CK gives to a group or a campaign, and the comments of the mapping. A name comes from a claim whose source a person has read.
4. In `provaset.json` a statement about attacks and a name need `reviewed_by`. A technique and a hint do not: they are shipped as a proposal, and every place that shows them says that no person has read them.
5. An id in `withdrawn` takes along everything that is said about it here.
6. A packed file that is damaged is left out with a reason. The last good one stays in use, as with the other bundles.

An index with such a file has schema version 1.3 and needs engine 0.5.0, as with section 7.3.

### 7.5 The parts of the kernel

`kernel.jsonl.gz` says in which part of the kernel each flaw is. There is one for all distributions, 0.3 MB packed, and `python -m provaforge.kernelparts` makes it. It obeys the rules of section 7.1 for size, digest, time and the last good copy. A line that is not valid makes the whole file a bad one, because its lines point at each other. Without the file every flaw of a kernel is `not_known`.

```jsonl
{"kind": "kernel", "schema_version": "1.0", "feed": "kernel-cna", "feed_time": "2026-12-24T14:49:13Z", "url": "https://www.cve.org/CVERecord?id={id}", "licence": "CVE Terms of Use", "trees": [{"name": "6.12", "version": "6.12.123", "checked": [{"distro": "debian", "release": "13", "build": "6.12.117-1", "parts": 4230, "named": 4226, "denied": 0}]}, {"name": "6.18", "version": "6.18.14", "checked": []}], "rules": 2}
{"needs": ["NET", "NETFILTER", "NF_TABLES"], "part": "nf_tables"}
{"needs": ["DRM_AMD"], "part": "amdgpu", "piece": ["DEBUG_FS"], "unsure": true}
{"ids": ["2099-0001", "2099-0002"], "rules": [0]}
{"ids": ["2099-0003"], "rules": [1], "else": [{"rules": [0], "trees": [1]}]}
```

- A **tree** is a series of the sources: one of kernel.org, or `el8`, `el9`, `el10` for Red Hat and those who build from it. The scanner takes the tree of the series of the kernel that runs, else the nearest one, which is then not `proven`.
- A **rule** is one way in which a source file gets into a kernel. `part` is the module, left out when the file is in the kernel itself. `needs` are the settings (without `CONFIG_`) without which the part does not exist, `piece` those without which the part does not have the file. `unsure` marks a condition of the build rules that nobody could read. Such a rule never says that something is not there.
- A **place** lists flaws and the numbers of their rules, `else` other numbers for some trees. No rule at all means that the files never become a part of a kernel. A flaw without a line is one of which nobody knows the place.
- `checked` are real builds that a tree was held against: how many parts the build has, how many of them the rules `named`, and how many they `denied`, which are parts that are there although the rules and the settings of the build say no. Only a check that passed stands here: at least 200 parts, 97 of 100 named, and at most 5 of 1,000 denied. A tree is `proven` for the distributions and releases in this list. For a kernel whose builds the content knows one by one (section 7.6) that is not enough: somebody has to have held the build rules of this build against those of the tree (`applies.File.Rules`). In a build where that is not so, a part still counts as missing or blocked for a flaw that code has carried there from a build with the rules of the tree: it carries such a flaw only when the rules of its own files are the same.

### 7.6 What flaws take

`applies/<distro>-<release>.jsonl.gz` says for the flaws of one release what each of them takes (section 5.6). `pipeline/provaforge/data/applies/` has the same files in their readable form, and docs/AUTHORING.md says how to write them. It obeys the rules of section 7.1 for size, digest, time and the last good copy. One bad line makes the whole file a bad one: a condition that is gone would change the answer of many flaws. Without the file every flaw gets its answer from section 5.4.

```jsonl
{"kind":"applies","schema_version":"1.0","distro":"debian","release":"13","architectures":["amd64"],"feed":"provaset-readers","feed_time":"2027-01-01T20:00:00Z","url":"https://security-tracker.debian.org/tracker/","licence":"LicenseRef-Provaset","conditions":2}
{"condition":"bpf-for-accounts","shape":"kernel-setting","fact":{"fact":"sysctl","key":"kernel.unprivileged_bpf_disabled"},"open":["0"],"shut":["1","2"],"asks":"Accounts may load BPF programs","shown":"`kernel.unprivileged_bpf_disabled {value}`","true":"Every account can load BPF programs.","false":"Only root can load BPF programs.","unread":"`kernel.unprivileged_bpf_disabled` could not be read.","word":"protected","keep":"Keep `kernel.unprivileged_bpf_disabled {value}`.","sources":[{"url":"https://example.com/","says":"...","seen":"2026-12-26"}],"read_by":["reader"],"checked_by":["checker"],"proven":null,"approved_by":null}
{"condition":"strange-archive","shape":"person","asks":"Somebody unpacks a strange archive","true":"...","false":"...","unread":"The machine cannot show it.","word":"only_if","sources":[{"url":"https://example.com/","says":"..."}],"read_by":["reader"],"checked_by":[],"proven":null,"approved_by":null}
{"package":"linux","versions":["6.12.122-1"],"ids":["2099-0001","2099-0002"],"all":["bpf-for-accounts"],"read_by":["reader"],"checked_by":["checker"]}
{"package":"tar","versions":["1.35+dfsg-3.1"],"ids":["2099-0003"],"all":["strange-archive"],"needs":"Somebody has to unpack an archive of the attacker.","read_by":["reader"],"checked_by":["checker"]}
```

- The **header** names the processors whose builds were read. On a machine with another one every flaw counts as not read, because a part can be built there that is not built here. It says how many conditions follow. They stand in the order of their ids, and behind them the flaws. Every condition is taken by at least one flaw.
- **`builds`** in the header says for each build of a kernel which one was read. `settings` has the digest of its settings for each kind that was read, by the end of the name of its package (`amd64` for Debian, and neither `cloud-amd64` nor `rt-amd64`; `generic` for Ubuntu): SHA-256 over the lines about settings of `/boot/config`, sorted by their bytes, each with a line feed. A kernel with another digest counts as not read, and so does a version without an entry. `source` is the digest of the package with the source, and for Ubuntu that of the `.dsc`, which names the digests of its parts. `rules_of` names an earlier build with the same build rules. A build has the rules of a tree when its upstream version is that of the tree, or when a chain of `rules_of` leads to one that has. A build of Ubuntu has another number than its tree (6.8.0-163.163 is made from 6.8.12), so the chain can end at the version of a tree: its rules passed the check against a build of this chain (section 7.5). A build that names itself has rules of its own. `shown` is for the pipeline alone.
- A **condition** has a `shape` that decides which facts it can ask (`SHAPES` in `provaforge/applies/rules.py`). `open` are the values that let a flaw in, `shut` those that shut it out, `loose` those that shut it out for the moment alone. `>3` and `<3` stand for numbers. No value stands in two lists. `word` is what the answer is called when it is proven and not there. The shapes `person` and `not-read-yet` have no fact and no proof.
- The name of a condition is the name of the door of a real test, so it stays as it is. Tests and conditions are written by different people, so a condition can also name doors with another name in `doors`: whoever got through one of them has shown that the condition is there. A test of the project holds the tests in `content/tests` against the conditions of the flaws that they are for.
- A **line of flaws** names the source package, the `versions` that were read or that code has carried it to, the `ids`, and in `all` every condition that has to be there. A list inside of `all` means "one of these". `carried` are those of the versions that no reader has looked at, and never all of them. They can be later than the version that was read, or earlier: a machine that is behind has an older build, and a flaw that is repaired today is open only there. `not` are versions for which somebody has taken the line back: nothing is carried there, and none of them stands in `versions`.
- **A flaw can have several lines for one package**, when a later version takes something else, such as one that has the repair. Each names its own versions, and none stands in two of them. The newest line stands last: in a version that nobody has read, the reason names that one.
- **Every version stands there by its name, and there is no range.** What holds for 47 builds was shown for each of them: its source was compared, and its settings have a digest. A build between two others that nobody has compared, or that somebody has built, would be in a range and has no answer. 47 names are 2 KB in the readable file and 0.2 KB when it is packed.
- **`schema_version`** is 1.1 for a file that has `builds`, `carried`, `not` or a flaw with several lines, and 1.0 for one that has none of them. Engine 0.6.0 reads 1.0 alone. `provaforge.applies check`, the pipeline and the scanner refuse a file that calls itself 1.0 and says more. In a file of the version 1.0 nobody wrote down which kind of a kernel was read, so this engine calls every read flaw of a kernel "Not checked" there, until version data of the newer form is in.
- `read_by` and `checked_by` say what somebody is, "reader" or "checker", and never a name. `["code"]` in `read_by` is a program that has looked at the source and at the debug symbols of the build.
- **Answers that were read in packets** (`docs/READINGS.md`) stand in `data/applies/packets/`, one file for each, with what every reader said. The file of a release has them after it is packed. Their `checked_by` is worked out from `data/applies/lots.jsonl`: it is there when 300 of these answers for this release were read again by somebody fresh and none was wrong, and gone when the packet changes, when the answer was found to be wrong, or when two were. Without it a flaw is at most `only_if`.

### 7.7 The part that may only add

A program writes checks every day, and GitHub publishes them without a person. What it signs can say more and never less. **The scanner learns what a key may do from its own trust directory, and never from the content.**

| Where | What |
| --- | --- |
| `<trust>/<key>.json` | A key that may do everything |
| `<trust>/only-add/<key>.json` | A key that may only add. The same form of file. Its `key_id` begins with `add-` |
| `<source>/added/` | The content base that such a key signs, in the form of the first one: `index.json`, `index.json.sig`, `detections/` |
| `<state>/added/` | Its copy on the scanner, with a floor of its own against going back, and `last-pull.json` |

**Keys.** The trust directory is refused when a key whose id begins with `add-` lies outside of `only-add/`, or when one key lies in both places, whatever its name. A key in `only-add/` without `add-` in its id switches the added part off. A file in `added/` is checked against the keys of `only-add/` alone, and the first part never against those.

**Off and on.** Without a key in `only-add/` nothing is asked for, and a copy from before does not count any more. A copy whose key was taken out does not count either, from the next start of the program on, or from the next pull, also one that fails: nobody waits for a source that does not answer. The part can come from another place than the first one: `content.added_source` in the configuration, `--added-source` on the command line. So a scanner whose version data is made on its own machine can take the checks from GitHub. `provaset content pull --only-added` takes this part alone, where nobody has released the first one. It lands in `<state>/added/` like every other copy of it and has the same rules. What a key that may only add has signed is refused in the place of the first part.

**The index** has empty `revoked`, `withdrawn`, `revoked_rows`, `bundles`, `platforms` and `retired`, at most 2,000 entries, and is valid for at most 31 days. Its `content_version` is the minute in which it was made (seconds since 1970, divided by 60), and it cannot be from the future by more than a day. So nobody who has the key for a while can take a version that no later index reaches. An index past its date is refused, so that nobody brings back an old copy with every false check that was taken out since. An index that breaks a rule is refused as a whole, and the last good copy stays in use, also past its own date: it is never dropped because nothing newer came, and the report, the table and the console say that it is out of date.

**How much.** More new entries than 24, and 12 for each day since the copy in use, are refused like a broken rule. The first copy has no such limit, and a person lets a jump in by taking the key out, pulling, and putting it back. Of files with more than 64 MB together the newest flaws are loaded and the others are left out, each with its reason. The checks of one file may take 5 seconds, those of all files 2 minutes in one pull. What has passed is remembered, so the next pull goes on there. A whole pull of the part may take 10 minutes. **The first part does not wait for any of this:** the console uses it as soon as it is there, with the added part that was in use before.

**A detection** in it is not loaded when its id is no CVE, when `reviewed_by` or `approved_by` names anybody, when `authored_by` is `human`, with `may_lower`, with tier `T1`, with `probes`, or with a reference that is not `https`. It is not loaded either when the first part has an entry for the id, answers for it under an alias, or has taken it back. So a person settles a flaw by putting the detection into the first part, and stops an automatic one by revoking its id there.

**What it may say about a machine.** It is judged after everything else, with facts of its own, so nothing that it asks for changes what another detection sees.

| The detection says | The finding |
| --- | --- |
| `not_affected`, `not_applicable` | Nothing. Everything stays as if the detection was not there |
| `affected_not_exposed` | `affected_exposure_unknown`, and `automatic.held_back` has the word. Nothing is missing then. `applies` is `only_if`, with the condition and what was read, when nobody else has found the flaw |
| `exposed`, `affected_exposure_unknown` | A finding. One that is there already keeps its package, versions, title and severity, and gets the more urgent of the two verdicts. When nobody has rated it and the detection says high or critical, it gets that rating, and `automatic.rates` says whose it is |
| `version_unknown` | A finding only when nothing else in the content has an answer for the flaw on this machine |

**Where somebody else has found the flaw too, the more urgent of the two answers counts** in `applies`: the one without the detection, or the one with it. So "not checked" stays "not checked" when the detection read a setting that looks shut. A setting that could stand in the way and that could not be read keeps the answer at "not checked", whoever has found the flaw.

**An open finding of somebody else that could only not be looked at today stays as it is**, with its rating, version and date: the version data lost its line, or a file could not be used. The detection puts itself in the place of a finding only when that one has left the content, or is not open.

It answers for the CVE of its id and for no alias, it decides about no package, and it ends a finding only when nothing else has ever made that finding. One that a detection of the first part has made, and that this one has taken over, has `automatic.took_over` and ends as gone, never as repaired. Findings that only such a detection makes have `reviewed: false` and `review: "made automatically, not reviewed"`. `automatic` of a finding has what the detection says, and `content.added` of a report says which copy was used.

**What of it is shown, and where.**

- **Its title says it itself.** The scanner puts "Not reviewed: " before the title of every finding that only such a detection makes. So each list, page, notice, report, file and answer of the API that has the title has the mark. A title with an address, a command, a sign that hides or turns letters, or the claim that somebody has reviewed it stands on the page of the check alone, and everywhere else the number of the CVE stands in its place (`model.TitleOfUnread`). A title of the version data or of the first part always wins.
- Its words, links, settings and commands stand on its own page (Settings, Detection content), below "Made automatically, not reviewed", and links there are text. Every other page says that such a check exists and leads to it. **The one sentence of its condition** goes further: "Only if at least one sshd has gssapikeyexchange on (read: gssapikeyexchange no). Not reviewed" stands wherever the answer to "Does it apply here?" stands. A sentence with a command, an address, a sign that hides or turns letters, or the claim that somebody has reviewed it does not (`internal/model/plainwords.go`). The technical report and the evidence for a finding have its words below the same mark and by the same rule, never a command or a link. They say that the check names the fixed version, whatever source it gives for that. In the result of a scan all of it stands in `automatic`, and never among the `references` of a finding.
- **The version that it names as repaired counts while nobody else names one** for the same package, and the entry of that update says "Not reviewed". Beside an update of a maker it is an entry of its own in `to_fix` (`unread`) and in a plan of repairs. The page of the vulnerability, the list and the page of a scan keep the version of the maker, and do not count such a flaw among those that the update closes (`beyond`, and `left_counts`).
- **"Used in attacks" comes from lists and reports about attacks.** What only the detection says sets `automatic.says_exploited`, changes no order and no colour, and stands on its page alone.
- **Where its word is the worst one of a line, the line says so.** An entry whose severity or whose answer comes from such detections alone has "Not reviewed" beside its title, in lists, in the news of a scan, in reports and as `unread_rating` in the API. `applies.unread` of a finding says that its answer rests on one.
- **Where the maker calls the installed version repaired, its word stands beside that of the detection**, in the reason of the answer and as `automatic.denied`.
- On the page of a CVE it calls no machine free of the flaw. `provaset why` has its answer only where nobody else has one, and says whose it is.
- **What only such detections have found stands behind the others of its severity**, in `to_fix`, in the lists, on the dashboard and in reports, also when a list says that the flaw is attacked and when its date has passed. So nobody can push what persons and makers say off a page with false alarms.
- **A false alarm that goes is no repair.** When the detection changes its mind, the finding ends as `ruled_out`, and when it is taken out, as retired. Neither counts as fixed, and the history of the machine says which of the two it was.
- **A risk that somebody accepted while only such a detection had found the flaw** ends with the reason `confirmed` as soon as somebody else finds it too, and covers nothing that somebody else finds later.

**Secrets.** No detection, of either part, can request a file that is there to hold a secret: keys, `*.secrets`, `*-secrets`, files with "secret", "credential" or "passwd" in the name other than `passwd` itself, and the folders of WireGuard, IPsec, TLS keys and NetworkManager. Of what an added detection has read from a file, from sshd, from `sysctl` or from the settings of a running program, a report shows switches, numbers, addresses, paths, and words that stand in its own condition. For all else it says "(set, not shown)". The condition itself is judged with the real value.

**What it may have read.** The engine refuses a detection of this part that asks for anything else (`internal/model/addedreads.go`):

| Fact | What is allowed |
| --- | --- |
| `kv`, the keys and values of a file | A closed list of files that hold no secret by the manual of their program, such as `/etc/ssh/ssh_config` and `/etc/sysctl.d/*.conf`, and `/proc/sys/` |
| `ini`, `directives`, `xmlconf`, `jsonconf`, `yamlconf` | A file with the name that the program of this format has (`smb.conf`, `redis.conf`). The engine returns the named settings alone and hides the secrets among them |
| The others | As for every detection. `file` has the owner, the mode and the size of a file and nothing of what it holds |

A condition can take a value apart letter by letter, so hiding values on a page would not do. A detection that needs another file waits for a person who reads it, or for a new engine.

**What it may cost a machine.** One detection asks for at most 16 things. All of them together may send 400 commands to one machine, and begin none after 3 minutes or a third of the time that is left. What the scan has asked before them costs nothing, the running programs and their settings are read once for all of them, and files that they name are looked at together. The 19 detections of January 2027 took 105 commands on a machine with one ssh server and 202 on one with nine servers. What the ration was not enough for is not judged and named in `incomplete`. The connection stays open.

**Trouble with the added part costs the added part and nothing else.** A scanner that does not know it never asks for it, and nothing in the first index changes. The look at what runs and at what the conditions ask (sections 5.4 and 5.6) and the real tests of the first part (section 7.8) come before it reads anything. A flaw that only such a detection finds has the answers of that look, and "not known" for what nobody asked.

**What this does not hold off.** Whoever has the key can write false alarms and false texts, each marked as not reviewed, can take back what only the key itself has said, and decides which of the files above are read on a machine.

### 7.8 Real tests

A real test asks a machine whether the door is open that a flaw needs, for example whether an account gets a network of its own. [REAL_TESTS.md](REAL_TESTS.md) is the contract: the closed list of steps, the limits, the classes `asks` and `touches`, what a result may say, the file and its proof. `schema/realtest.schema.json` is the form.

Tests stand in `real-tests.json` beside `index.json`, with a signature of their own, and name the digest of the index they belong to. Nothing in the index names them, so a scanner that does not know them never asks for the file. What is wrong with it costs the tests and nothing else. The same file exists in `added/`, and what comes from there counts as read by nobody.

A test runs only for a finding that the scan has made already. What it finds can make the finding more urgent and never less, and "not checked" is never "shut".

## 8. Scanner CLI

```
provaset version
provaset content pull   --source <url-or-path> --trust <dir> --state <dir> [--max-content-age <duration>] [--added-source <url-or-path>]
provaset content pull   --only-added --source <url-or-path> --trust <dir> --state <dir>   # section 7.7
provaset content status --state <dir>
provaset lint  <detection.json>...                 # schema, CEL type-check, lint rules, probe safe-check, embedded tests
provaset test  <detection.json>...                 # run embedded tests only
provaset lint-test <realtest.json>...              # schema, lint and examples of real tests (section 7.8)
provaset try   --test <realtest.json> --target <target> [--touch] [--times <n>] [ssh options]   # run one real test, prints result, what was sent and its cost as JSON
provaset eval  --detection <file> --facts <file>   # one detection against one facts file, prints the finding as JSON
provaset facts --target <target> [--for <detection.json>...] [--facts-dir <dir>] [--devices <file>] [--without-values] [ssh options]   # dump collected facts as JSON
provaset scan  --target <target>... (--content <dir> [--trust <dir> | --allow-unsigned] | --state <dir>)
             [--strict] [--no-threat-reports] [--max-content-age <duration>] [--format json|table] [--all] [--output <file>]
             [--facts-dir <dir>] [--facts-max-age <duration>] [--devices <file>] [ssh options] [--probe-insecure-tls]
            [--no-tests] [--rules <file>]          # real tests: none at all, or by the rules in examples/rules.yaml
provaset run   --config <file>                     # loop: pull on an interval with jitter, scan targets on a schedule, write reports
provaset logins --config <file> [--forget <target> | --forget-all]   # devices that refused the scanner's login, and which of them to try again

ssh options: --ssh-key <file> --known-hosts <file> --ssh-insecure-host-key
```

Targets: `local:` (the machine or container the scanner runs in), `rootfs:/path` (a mounted filesystem, offline facts only), `ssh://user@host[:port]` (key from `--ssh-key` or agent; host key checked against `--known-hosts`; `--ssh-insecure-host-key` exists for labs and prints a warning), `ssh+windows://user@host[:port]` (a Windows machine, the same flags, see 8.4), `docker:<container>` (lab use, needs the docker CLI), `facts:<name>` (the file `<name>.json` in `--facts-dir`, see 8.4), `http://host[:port]` or `https://` (probes only), and the forms for devices of section 8.5. `--target` and `--for` may be repeated or take several values. Secrets are never accepted as command-line values; they come from files or environment variables.

Several targets are scanned at the same time, at most 4. The report lists them in the order given. A target or a detection that fails never stops the others.

From one target the scanner reads `os` and `pkg` first, then the products that applicability rows still need, also when the package of the product is fixed, then the facts required by detections whose rows say "affected". No verdict depends on the others, so they are not read. `provaset facts` collects everything the named detections require.

### 8.1 Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No exposed or potential finding, or nothing wrong |
| 1 | `scan`, `eval`: at least one exposed or potential finding, also when another target could not be scanned. `lint`, `test`: at least one file with an error or a failed test |
| 2 | Usage or runtime error. `scan`: no exposed or potential finding, and at least one target could not be scanned. `content status`: no active set |
| 3 | Content verification failure |

`--format table` begins each target with the things to fix (section 5.5), not with the numbers of CVEs: one line for each with what to install, the severity, the answer whether it applies here ("Yes, 106 of 778"), whether attackers use a flaw of it, and what uses it. Below an entry stand the steps that shut flaws out before the update is there. With `--all` it lists the conditions too, with what was read. For a report of before version 1.4 it shows findings from version rows grouped by the update that ends them, one line per source package with the one version that ends them all (both versions when they cannot be compared). Where the installed branch gets no repairs any more, the line names the newer branch. Groups with an attacked flaw stand first, then those without a severity, and what is only possible has a group of its own. There are separate groups for fixes that need a subscription and for packages without a fix. CVEs that nobody can decide stand below them by package, with the reason. `--all` lists every CVE under its update. The JSON report always has every finding. The table puts findings with a higher priority first, then those with a more urgent verdict, then those that anybody says are exploited. Updates are in the order of their highest priority, then of the number of their findings that are known to be exploited. The column KEV is the CISA catalogue. Below the updates the table lists each finding with a threat report: what the report says, who says it and the address. `--no-threat-reports` leaves the links out, and what they say about the order.

`provaset content status` prints the active set and the last known good set as JSON and exits 0 when a set is active. `provaset run` exits 0 when it is stopped by SIGINT or SIGTERM and 2 when it cannot start.

A target could not be scanned when it cannot be reached or opened, when its list of packages is not read or the scan is not finished within 15 minutes, when neither its distribution, nor its package list, nor any product can be identified (an empty mount point looks like that), or when it is an http target and no loaded detection has a probe. Such a target is never reported as clean: it has an `error`, no findings and no counts. The JSON report, the table and standard error all name it. A scan whose content has no usable detection and no version rows writes its report and exits 2.

Nothing new is read from a target in the last fifth of its time, at most two minutes. Its packages count then with everything that the versions say, what was not read is unknown, and `incomplete` says so.

A web server that does not say which version it runs has answered, and nothing is known about it. A detection whose probe read no version there, or one that cannot be compared, stands in `detections_failed` with the reason and is not counted as evaluated, and the target has a sentence in `incomplete`. A target with an entry in `incomplete` is never a clean one.

`provaset scan --output` checks before the scan that the file can be written. All JSON output escapes control and format characters that came from a target.

### 8.2 Report

Validated by `schema/report.schema.json`: scanner version, content version and age, whether the content was verified and whether it is stale, detections loaded and skipped with the reason, strict flag, per target: facts summary, unknown facts, findings (`id`, `title`, `verdict`, `basis`, `severity`, `priority`, `lowering` note, `tier`, `reviewed`, matched row, installed and fixed versions, evidence list of fact paths and values, missing facts, references), counts by verdict, and the detections evaluated, failed or without an answer with the reason, and, for http targets, not run because they carry no probe. Those three numbers add up to the detections loaded. Findings are in detection id order.

`reviewed` is true when the detection's `provenance.reviewed_by` names somebody. The table marks every other finding with `NO` in its REVIEWED column and says at the top how many there are. Findings from version rows are counted apart, with who approved the batch.

Schema version 1.1 of the report added: `kind`, `review`, `exploited` and `affected` (each with the `ecosystem` that says how its versions compare) to findings, `content.bundles` (every bundle with feed, age, licence, status and skipped lines), and `row_data`, `containers` and `incomplete` to targets. `counts` covers the detections, the CVEs that version rows decided and the finding about the release, and one CVE counts once. Reports of version 1.0 stay valid and readable. `not_compared` of a target (version 1.3) lists the kinds of version data that say something about such a machine and that the content does not have at all: `linux`, `programs`, `windows` or `network`. A Linux machine needs the first two, a Windows machine `windows` and `programs`, a device `network`. `incomplete` says it in a sentence, so such a target is never a clean one. Version 1.4 added `in_use` to findings (section 5.4), and `to_fix` (section 5.5) and `inventory` to targets. `inventory` is the list for the page of a machine: `programs`, `ports`, `kernel`, and every installed package with version, architecture, source, maker (as the package says it, so not for Debian, Ubuntu and Alpine) and how it is used. `aliases` of a finding lists the other CVEs that its detection answers for. Version 1.5 added `applies` to findings and `conditions` to targets (section 5.6), and the severity and the order of `to_fix` follow the answers. Schema version 1.2 added `threat_reports` (publisher, report, title, address, activity, `last_reported`, `as_of`, proofs, `linked_by`, `read_at`) to findings. Version 1.3 added `unless` to findings, `place` and `newer_branch` to affected packages, `not_compared` to targets, and `device` and `parts` to the summary of the facts.

Version 1.6 added `tried` to findings and targets and `content.tests`, for the real tests of section 7.8, and `automatic` and `content.added` for section 7.7. `tried` of a target has each test with its result, what was sent, what came back, as which account, from where, and a line that a person can type to see the same. `doubt` says why another program may have answered. `tried` of a finding has the door and the result in short. The basis `tried_open` says that an open door has decided the verdict. `kept` of a test says why it could not be asked again: its result and its time are then those of an earlier scan. `value` of a condition that a test went through is what was read about the setting itself.

### 8.3 `provaset run`

The configuration is one YAML file. `examples/provaset.yaml` is the reference and `examples/README.md` lists the keys. Unknown keys, repeated keys and a second YAML document are errors. `version` (always 1), `content.source`, `content.trust_dir`, `content.state_dir`, `content.pull_interval`, `scan.interval`, `report.dir` and `targets` are required. `ssh.known_hosts_file` is required when there is an `ssh://` target. Defaults: `content.added_source` is `added/` in the source, `rules_file` none, `content.pull_jitter` 0, `content.max_content_age` 0 (never refuse), `scan.jitter` 0, `scan.on_start` true, `scan.strict` false, `scan.threat_reports` true, `report.format` json. Durations use Go syntax and need a unit. No key holds a secret, and none switches a host key, certificate or signature check off.

- The first pull happens at the start. Every later pull starts `pull_interval` plus a random 0 to `pull_jitter` after the end of the one before. Scan rounds follow the same rule with `scan.interval` and `scan.jitter`. When both are due, the pull goes first.
- `provaset run` exits with code 2 at the start when the configuration is wrong, when `report.dir` cannot be written, or when `content.trust_dir` is missing or holds no usable public key.
- With `on_start` one round runs right after the first pull that succeeds.
- A failed pull keeps the set that is in use, also one that an earlier process pulled. The failure is logged with the time of the next pull, which is one interval later. A round is skipped, and the log says so, while there is no content or while `max_content_age` refuses it.
- Each round writes one file to `report.dir`, `report-<UTC start time>.json` or `.txt` for a table, in one step. An existing file is never replaced and nothing is ever deleted.
- SIGINT and SIGTERM stop the pull or the round in progress. An interrupted round leaves no report. A second signal ends the process at once.

### 8.4 Recorded documents and Windows

`facts:<name>` reads one file that a script on the machine wrote (`internal/document`, `scripts/windows`). Nothing contacts the machine.

- The file is one JSON object of at most 16 MB: `kind` `provaset-facts`, `schema_version` `1.0`, `family` `windows`, `recorder`, `collected_at`, `account` (`administrator`, `standard`, `system`), `through` (`console`, `ssh`), and `answers`: name of a question to `{"state": ..., "value": ...}`. A question that is not in the table of `internal/document/table.go`, a value of another form, an unknown or repeated member: the whole file is refused.
- States: `ok`; `missing`, which is a fact; `refused` and `failed`, which are unknown. `why` is the type of an error, its kind and its number, and never its text.
- Two signs in the registry or a yes of the Windows Update Agent make a restart due. The recorder also writes down what test W5 needs: the build that was started last (event 12 of the System log), the monthly updates in the servicing store, `LCUVer`, the version of the kernel file, and two more keys. The first four of these can leave a flaw open or show that a restart is missing, and none of them makes one `not_affected` (docs/PLATFORMS.md 2.5). `run.*` holds the version of PowerShell, the language, and the kind of login.
- A file older than 7 days (`--facts-max-age`), or more than 26 hours in the future, is "not checked": the target has failed, and its findings are neither confirmed nor resolved.
- `provaset run` refuses these targets.

`ssh+windows://user@host[:port]` gets the same document from the machine itself (`internal/collect/windows.go`, `internal/document/machine.go`, `docs/research/platforms/windows-ssh.md`). `scripts/windows/Prepare-ProvasetTarget.ps1` sets the machine up.

- One connection, one login with a key, one session, one word: `facts-` and 32 hexadecimal digits that are new for each question. Nothing is sent to a server whose greeting is not that of OpenSSH for Windows, or whose host key is not the approved one.
- The answer is `-----BEGIN PROVASET FACTS 2 <digits> <clock of the machine> <word>-----`, the document, and `-----END PROVASET FACTS <digits>-----`, with exit status 0. Blank lines around it are allowed, and nothing else. At most 16 MB, two minutes without a byte, five minutes in all.
- The document has one member more, `host_keys`: the public host keys of the machine, type and key. The host key of the session has to be one of them. `account` must not be `standard`.
- The word is `ok`, or the kind of the error when the task could not read the machine the last time (a capital letter, then at most 59 letters and digits). Then the document is an older one, and `incomplete` says so.
- It is "not checked" when it is older than nine hours on a server and 26 hours on a client, by the clock of the machine (`--facts-max-age` sets one limit for both). On a client from nine hours on, `incomplete` says that more than one reading is missing.
- It is "not checked" when one of the four answers `guard.*` says that somebody who is no administrator may change a part of the set-up. Each of them stands for a folder and the files in it. The program on the machine also looks at the open file and sends `-----PROVASET FAILED Writable-----` in the place of the document.
- The transport is `ssh`. Everything after that is the path of a recorded file: no rule about "not affected" differs.

`internal/windows` decides the flaws of Windows itself, by docs/PLATFORMS.md 2.5. The release follows from the build line, the kind of installation and the display version together, because Windows 11 24H2 and Server 2025 have one build line. A bound below a monthly update that is missing as a whole: `exposed`. A build between two monthly updates on a release with hotpatch: `version_unknown` for everything behind the last full update that the started kernel proves, or behind the last quarter update when nothing proves a later one. **No CVE of Windows is `not_affected` today**: test W5 of `docs/WINDOWS_TESTING.md` has to show first when Windows changes its number, for each release on its own (`Proven` lists releases). The report says in `incomplete` and in `row_data.not_checked` how many CVEs that concerns and why. Three flaws need a setting beside the update, and `internal/windows/settings.go` looks at it: `EnableCertPaddingCheck` for CVE-2013-3900, which no update repairs, `LdapEnforceChannelBinding` at a domain controller for CVE-2017-8563, and the revoked certificate of Secure Boot for CVE-2023-24932. A setting that is missing is `exposed`, with the basis `condition_met` and the value as evidence. One that nobody could read, or that is made in part, is `version_unknown`.

**Programs** are the answers `programs.*`. The recorder has a closed table of names and passes over every other entry of the list of installed programs, without counting it. `internal/document/programs.go` makes `parts` of the kind `windows-program` from them: the name of the rows, the version in the form of their scheme, or a reason why there is none. A list that the account may not read is `parts.windows-program` in `unknown`, and a program that a person can install alone is unknown as long as somebody on the machine is not signed in. **No CVE of such a program is `not_affected`** until test W6 has shown on a real machine that its version stands where the recorder reads it (`Proven.Programs`). What `unknown` says about one program holds its "not affected" back too, for example a SharePoint whose configuration wizard did not run. `docs/research/platforms/windows-programs.md` has the place and the source of each version.

**Releases that ended.** `internal/windows/release.go` knows Windows 7, 8 and 8.1, the older versions of Windows 10, and Server 2008 R2, 2012 and 2012 R2, by their build line. There are no rows about them, only the finding `PLATFORM-EOL`. For a client `content/platforms.json` has up to three lines for each version: `10-22h2` for Home and Pro, `10-22h2-enterprise` for companies and schools, `10-21h2-ltsc` for long-term servicing. An edition that is not known counts as one for companies.

Rows about Windows have the form of section 7.1 with `schema_version` `1.3`, `ecosystem` `windows`, and in the header `line` (the first three numbers of the builds) and `months` (monthly build to month). A line is one kind of installation on one architecture: `windows-x64`, `windows-core-x64`, `windows-arm64`, `windows-x86`. `python -m provaforge.cvelist` writes them, and `python -m provaforge.microsoft` with more members: `completed_from`, `updates` and `hotpatches` in the header, `hotpatch`, `hotpatch_kb`, `package_kb` and `step` in a line (`docs/research/platforms/microsoft.md` section 4). `internal/windows` reads both forms. An index of version 1.4 lists them. A flaw for which only the CVE List names a release, and Microsoft's own list a repair for other releases, has the key `day`: a machine whose last cumulative update came out before that day has the flaw, and any other one is `version_unknown` (`internal/windows/day.go`).

### 8.5 Devices

A target about a device asks one firewall, gateway, switch, storage system or hypervisor for its version, and nothing else. `docs/DEVICES.md` has the questions for each system and says what was tried.

| Target | Way |
| --- | --- |
| `api+vsphere://host[:port]` | The one read of vCenter Server and ESXi that needs no login |
| `snmp://user@host[:port]` | SNMPv3 with a checksum and with encryption. One closed table of objects |
| `api+epmm://user@host[:port]`, `api+fmc://user@host[:port]` | A password, for Ivanti EPMM and Cisco Firewall Management Center |
| `ssh+<kind>://user@host[:port]` | The command line, with a key: `fortinet`, `panos`, `junos`, `cisco`, `ise`, `sdwan-manager`, `sdwan-controller`, `gaia`, `netscaler`, `vyos` |
| `upnp://host[:port]`, `upnp://host:port/<page>` | The model that a device announces to everybody |

- **The list of the devices** (`--devices`, and `devices_file` for `provaset run`) is one YAML file with `version: 1` and `devices`. An entry has the `target`, the approved identity (`certificate`, `certificate_authority`, `engine_id` or `host_key`) and the names of files with secrets (`auth_secret_file`, `privacy_secret_file`, `password_file`, `key_file`), and for SNMP `auth` and `privacy`. `examples/devices.yaml` explains each line. An unknown key, something that the way does not need, a target that is there twice and one password for two devices are errors.
- **Without an approved identity** no secret is sent. The target fails, and the message has the identity that the device showed. vSphere alone is read, with `approved` false. An identity that differs from the approved one fails every way.
- **A refused login** is not tried again in the scan. `provaset run` leaves the device alone, over a restart too: `refused-logins.json` in `content.state_dir` holds the target, the time and a fingerprint of the file with the secret, never the secret. It tries again when that file changes or after `provaset logins --config FILE --forget TARGET` (`--forget-all` for all of them). `provaset logins --config FILE` lists what waits.
- What a device says is data. A version that does not have the form of its scheme is `unknown` under `device.version`, with the words of the device. An answer in another form than the documentation says, one that is too long or too slow, and another prompt than the first one fail the target.
- A device whose release or model gets no repairs any more has `PLATFORM-EOL` or `MODEL-EOL`. The release is the part of the version before the first `-`, letter, bracket or blank behind two numbers: `13.0` for `13.0-92.21`, `21.4` for `21.4R3-S5`. For the FIPS builds of NetScaler nothing is said. An answer without an approved identity ends no earlier finding.

## 9. Pipeline (provaforge)

Python package in `pipeline/`. Stages, each a subcommand and a pure function over files in a work directory, so every stage can be re-run and tested alone:

1. `discover`: candidates from the CVE List delta log, the CISA KEV feed, or explicit IDs, filtered by a scope file (products and packages the scanner can collect for).
2. `research`: evidence bundle per CVE: CVE record, distribution tracker entries, vendor data (from Red Hat the Security Data API and the VEX document), and the text of referenced advisories from an allowlist of hosts and paths, with URL (the one that answered, after redirects), fetch time and sha256. Size caps. Of a page that is too long the passages around the CVE id are kept and the gap is marked. Text is stored as data and never executed or followed.
3. `rows`: deterministic applicability rows from structured feeds (Debian security tracker, Red Hat VEX documents, the Red Hat Security Data API for older majors, Alpine secdb, OSV for Ubuntu), each row carrying its source and licence note. Product rows come from exact product names in the CVE record. When the CVE affects a package in scope, the rows of other packages are left out. Whatever a feed said that has no row (open ranges, packages out of scope, Ubuntu releases it does not mention) is listed with the reason. Debian entries marked `unimportant` become `not_affected` rows. A package that Debian or Red Hat has not decided about gets no row here, so the scanner answers `version_unknown`. Rows of Red Hat module streams carry `module`, and a sibling package that an advisory lists only because the module ships as a whole gets none. No model involved.
4. `extract`: Claude drafts `exposure`, `mitigations`, `requires` and test scenarios as structured output, constrained to the fact catalogue. Tool-less call. Two independent runs; disagreement is recorded and blocks auto-assembly. Every evidence quote must appear verbatim in a document that was sent to the model. An expression cannot read a version of anything, and no request may name a file that states the release. Output `origin` separates vendor-quoted observables from model-supplied ones.
5. `assemble`: detection JSON with tier `T3` (or `T2` when there is no exposure logic), provenance filled, then schema validation and `provaset lint` and `provaset test`. The draft is checked again and has to belong to the evidence in the work directory. A structured feed that could not be read stops the CVE unless `--allow-missing-feeds` is given.
6. `publish`: writes `content/detections/<id>.json` on a new branch in a git working copy, commits, pushes and opens a pull request when a GitHub remote and `gh` are available. It never writes to the default branch and never signs. It publishes only the bytes that `assemble` checked, refuses a detection that no scanner has linted unless `--allow-unlinted` is given, and lists every gap in the pull request.
7. `release`: rebuilds `index.json` (increments `content_version`, sets expiry), signs with an Ed25519 key from a file or the `PROVAFORGE_SIGNING_KEY` environment variable. Intended to run in CI on the default branch after human review. Review gate: it refuses the whole release when any detection has tier `draft` or an empty `provenance.reviewed_by`. `--allow-unreviewed` is for development only. It lifts the second rule and not the first, prints a loud warning and is refused for a key whose `key_id` does not start with `dev-`. `--revoke ID` adds an id to the revoked list and `--unrevoke ID` takes one off it. `content/withdrawn.yaml` is read too: every entry there is revoked without being named again, `takes_back: id` also puts the id into `withdrawn` with its reason, and `takes_back: row` into `revoked_rows`. An option cannot bring back what the file still takes back, and an id that was withdrawn and is no longer in the file needs `--unrevoke`. `min_engine` is raised to what the content needs. The list and the version carry over from the previous index, whose signature has to verify against a key in `content/keys` (`--accept-unverified-previous` after its key was removed). `--pending DIR` names an index that is signed and not merged yet: the new version is above it and its revocations are kept. A key whose id does not start with `dev-` needs the scanner binary. The previous index has to have the form of an index in any case, and every path in it the one that follows from its entry, because the release deletes the bundles that the new index no longer lists. In CI, `--index-out` writes the finished index without a key, and `python -m provaforge.signing` signs it in a job of its own after comparing it with the reviewed files. That step refuses an index that does not fit `schema/index.schema.json`, one with a name that stands twice in one object, one that newly revokes an id or a row which `--revoke` or `--revoke-row` does not name (what a pending index revokes needs no name, when its signature is good and its version is above the one in use), one made in the future or before the index in use, one that has expired and one that is valid for longer than `--valid-days` (14 by default, 90 at most). `content_version` has to be the next number after the index in use and the pending one, and `min_engine` one of the versions that the program knows and not lower than the parts of the index need, because scanners never go back and take nothing from an index that asks for a later engine. `--bundles DIR` puts the output of stage 8 into the index, and with `--index-out` the files that the index names are copied beside it.
8. `bundle`: makes the files of section 7.1 for all supported releases from the bulk feeds (Debian security tracker, Canonical's OSV archive, Red Hat's archive of VEX documents, Alpine secdb and the package indexes of Alpine, the errata of AlmaLinux and Rocky Linux, the OVAL files of SUSE and its records at OSV, those of Azure Linux, CISA KEV). Not part of `run`, and no model is involved. Downloads are conditional, can be resumed and have size caps, wait a second between two requests to one site, and ask for the files of SUSE once a day at most, and archives are read as a stream. The same feeds and the same release in use give the same bytes. It writes `manifest.json` with the index entries and `report.md`, the change report. Its first part is enough to decide: how many flaws and packages came, went and changed, what is unusual and why, what could hide a flaw with the number that is usual, whether a list could not be read or was not taken, how old each list is on that day, and at most ten rows to open, one of each kind of change among them. In a first batch it has the size of each list beside the one that is expected (`pipeline/provaforge/data/list_sizes.json`). Behind it stand all details: rows added, removed and changed per release, every removed or lowered row, every flaw that was undetermined and is not affected now, every fix in a version that the package already had, every CVE that got less severe, every entry that left the KEV data, every package that lost its list of published versions, every version that a release is newly said to have published although it lies below the newest one known, 50 rows drawn by lot with the address of their source page, and what the feeds said that has no row. The last block is for programs: what the report compares with, what is over a limit, and the digest of each file. A feed that cannot be read, has another structure, is older than the data in use, says that it is from the future or has shrunk by more than 10% keeps its bundles in use, and the others go on. `--prepared DIR` takes the files of version 1.3 that `python -m provaforge.cvelist rows`, `python -m provaforge.microsoft rows` and `provaforge lists rows` wrote into a directory for work. Each one is checked like the scanner does it, a file that goes back in time or shrinks by more than 10% does not replace the one in use, and the change report names every version that had a finding by the old file and has none by the new one.
   `--gathered DIR` takes the files about something else than packages that `gather` has made. The report names each maker that did not answer. A file does not take the place of one in use that is newer, that has the words of a maker who could not be read this time, or that has more than a tenth more rows. New files of these kinds close no gate, and one new flaw in a file of twenty does not either: from 200 rows on, or when a tenth of a file could take findings away, it does. With `--hold-back` a group over a limit keeps its files in use and the others go on, for a run that nobody watches.
   `gather`: asks the CVE List, Microsoft, the makers of network systems and those of programs for what is new, keeps their documents in a work directory, and writes the rows files of format 1.3. A source that does not answer, breaks off or has another form keeps what it gave before. `gathered.json` says what became of each. No model, no content is changed.
9. `lists`: 30 files of public facts, one line per fact (`schema/list.schema.json`): end of support, attacked flaws, signs that exploit code is public, CISA's decisions, what makers say about their own versions and patches, keys that everybody has, the updates of Windows and what Microsoft says about its flaws, flaws of industrial and medical devices, flaws of server programs and libraries, packages that are malware, names of ports, makers and algorithms, prepared settings. Not part of `run`, no model, not in the index, and no scanner reads them yet.
10. `sources`: `check` asks politely whether the sources in use still answer with the same terms and form, `doc` writes `docs/SOURCES.md`.

`sources/register.yaml` says where each source is, who publishes it and under which licence. That is information, and `release` prints it for every source whose data it passes on. Two states stop a fetch and a release: `not public` and `written by another scanner maker`. A feed that no entry names is refused too, because no file could say where its data is from.

`intel` stands beside these stages. It reads the reports of TRUV.IS Threat Tracking Intel and writes `content/intel/tti.json` (section 7.3) and a change report. It asks for `robots.txt` first, sends one request at a time with a pause of a second, asks again only for reports whose day in the site map is new, with the validators of the last answer, follows no redirect and stops when the site answers 429 or 503 or fails five times in a row. The cache holds the head lines of a report and the CVE ids below them, and no report. Nothing is written when the index, the feed or the site map cannot be read, when the site was built earlier than the data in use, or when more than a tenth of the reports left the index (`--accept-missing`). A report that cannot be read keeps its links. A report that is gone loses them. Exit status 1 means that the file is written and the change report has something to look at first. `--check` checks the files of the content directory only. `release` makes the same checks again, wants every link of a person to stand in `content/intel/tti-review.yaml` with the same name and day, and puts the file into the index with any key. `python -m provaforge.signing` compares the entry with the committed file and misses one that was left out.

Gate for bundles, enforced by `release` and once more by `python -m provaforge.signing`, which trusts nothing but the reviewed checkout. The latter also reads `content/withdrawn.yaml` itself, with a reader of its own that accepts the plain form of the file only: `withdrawn` of the index has to be the entries with `takes_back: id` and their reasons, everything the file names has to be taken back, and a new revocation has to be named there or by `--revoke`.

- Every bundle needs the approval of one named person (section 9.1). It is recorded in `batch` of every entry whose file changed, and a file that did not change keeps the approval it has. In a lab, with `--allow-unreviewed` and a development key, the approval can be missing: the entries then have no `batch`, and reports say that no one approved it. The gate counts all the same.
- The report is made again from the files and has to be the same to the byte. It has to compare with the bundles that are being replaced.
- The data in use has to be approved as well. A report shows what changed, so an approval on top of data that nobody approved would hide what was wrong before. The report says so on its first page, and only a development key with `--allow-unreviewed` goes on.
- An approval holds for the release that follows the one in use when it was given. `approval.json` names that content version, and a batch is taken only while it is in use. The data that a release took out can so not come back with the approval that it once had.
- Nothing in `manifest.json` gets into the report as it is. Every field has a form (a number, a digest, a day, a name from a fixed list), and what it says about a list has to be what the files say. The release in use is read from its index. The report has one first page, with its headings in order, and the line that ends it once. The words of the job that read the lists stand in two places only, on one line and in quotation marks: why a list was not taken, and what a list said that has no row.
- Every new file has to be the bytes that this program writes for its content, head included. A line in which a name stands twice would otherwise be a row for the report and nothing for the scanner, and another address in the head would lead the person who checks a row to another page.
- New files are taken as one whole batch: the bundles of the index are exactly the files of one approved report. A path in use that is missing in the new index has to be missing in that report, or `--drop-bundle` names it, for the signing step too.
- The signing step takes the bundle files from `--bundles DIR` and believes only their digests. It compares header, size and number of records with the index, and refuses data that is older than the one in use.
- A release, with its minor releases, closes the gate when more than 10% of its rows came, went or changed in any way. A new fix counts like a removed row, because it ends findings in the same way. The titles and the KEV data are groups of their own with the same limit.
- Each kind of change after which a finding can end or get weaker has a limit of its own for a release, mostly 20 rows: rows that are gone, that have a lower fixed version, that went from affected or "undetermined" to "not affected", that got a fix in a version which the package already had, that are the first fix of a package of which no version was known, that became undetermined, or that became a range. Three habits of publishers have a higher one: 100 rows of Debian that now say "not affected", 500 rows of Ubuntu that are gone, because Ubuntu has no such words and takes the row away, and 200 fixes in a known version in Debian sid. For packages of the kernel of Ubuntu, Red Hat and Alpine it is 1% of the release for each kind, and never less than 20. The numbers come from four weeks of real lists: `docs/research/version_data_changes.md`.
- "A version which the package already had" is one that is not above the highest one that fixed something in it before, or that the release had published before the last batch. In the development lines (sid, edge) the second part does not count. When a program got fixes above all earlier ones in a build that was already published, all of them count as one, because Debian names the flaws of a browser, and Ubuntu those of its kernels, days after the build.
- Red Hat's rows for a minor release go before those of the major one in the scanner. So the report compares what a machine of the minor release was told with what it is told now. One row that takes back what the major release says closes the gate. No list of Red Hat had such a row.
- **A file about Windows, a system, programs or libraries** (format 1.3) is compared by what a machine is told and not by its rows (`provaforge/bundles/told.py`). Both files are asked about the same versions with the judge of the scanner: each version that either of them names, the ones beside it and the newest known one of each branch. For Windows itself each part of a statement is looked at, because its rule has no second form in Python. What a version is told less counts as: weaker (it was affected, and there was a repair already), called repaired in a version that was known before, unknown now, or not affected now while nobody knew before. A repair in a version that is newer than all that the old file names for its branch is the ordinary news. More than 10 flaws of one kind in one file close the gate, and so does one change in the tables by which versions are placed: months, updates, days and hotpatches of Windows below the newest known one, the order of updates, and the scheme. A new update adds to these tables and closes nothing.
- A list whose files say in another form which versions a release has published closes the gate, and so do 20 packages that lost their list.
- A CVE with a lower severity or score, and an entry that left the KEV data or lost its ransomware mark, close the gate at 1% of their list, but not for 20 or fewer.
- A list with nothing to compare it with, in a first batch or because the system is new, closes the gate when it is more than 10% smaller than expected, and a file about something else than packages when it is more than a quarter smaller. A first batch names the files that it lacks.
- `provaforge bundle --accept-move GROUP` opens the gate for one group, and the report says so. The person who approves has to accept the same group by its name, whether or not the option was given.
- A release without `--bundles` keeps the bundles in use. `--drop-bundle PATH` takes one out, `--revoke-row CVE/distro/release/package[/module:stream]` takes one row back and `--unrevoke-row` restores it.

`content/platforms.json` holds the table of section 7.2. A person maintains it from the pages of the distributions, and `release` copies it into the index with any key.

Model calls go through one interface with three backends: `anthropic` (the official Python SDK), `replay` (recorded responses, used by tests) and `record`. No API key is needed to run the test suite.

### 9.1 The approval of version data

One person's look at the summary is enough for a release (`docs/COVERAGE.md` section 1). `provaforge approve` makes the report again from the files, shows its first part, says in one sentence what the person vouches for, asks for each group over a limit, for the name and for the word `approve`, and writes a folder that a person commits:

```
content/approvals/<first 16 characters of the sha256 of the report>/
    report.md        the change report, to the byte
    approval.json
```

```text
{"format": "provaset-approval/2", "approved_by": "Jane Example", "approved_on": "2026-12-26", "content_version": 7,
 "vouches_for": "I have read the summary of this change report, ...",
 "report_sha256": "<hex>", "accepted": ["rows/debian-12.jsonl.gz"],
 "files": [{"path": "rows/debian-12.jsonl.gz", "sha256": "<hex>"}]}
```

`content_version` is the release that was in use on the default branch, 0 when there was none. `vouches_for` is the sentence of the command, word for word. `accepted` names every group that the report calls over a limit, and nothing else. `files` are the files of the report, all of them. The day is not before the one on which the report was made. A name has at least two letters that can be seen, and is not "nobody" and the like. Unknown and repeated keys are errors. Without a terminal the command refuses, `--show` only shows the summary, and no option gives a name or a yes. A batch is approved within 14 days. When there is an approval already that is not merged, the command says who committed it and asks whether it is the person's own. One reader (`read_approval` in `signing.py`) serves the command, the release, the catalogue and the signing step.

### 9.2 Offer, collect, deliver

The files of a batch have about 10 MB and never enter the default branch. Three commands move them through git, and each takes a file only when it has the sha256 that a signed index or an approval names:

| Command | What it does |
| --- | --- |
| `offer` | Makes the report again and pushes, both or none, `version-data/next` with the files of the batch and `version-data/offer` with the report on top of the default branch. Opens a pull request with the summary as its text, or renews it, and never touches one from a fork. Offers nothing while an approval waits to be merged or released, or a release to be delivered, nothing when the default branch moved since the run began, and nothing older than 2 days. An approval whose files are gone, or that another release has passed, waits for nothing |
| `collect` | Puts the bundles in use into `content/`, where git ignores them, and an approved batch that no release has taken into a directory. An approved batch whose files are gone is an error |
| `deliver` | Puts the signed index with all its files on `content-live`, after the scanner has pulled them from a directory and used every line of them. Refuses an index without a good signature, an expired one, an older one than the one there, another one with the same version, and one with a file missing |

`version-data/next` and `content-live` have one commit without a parent, and each push replaces it. A push goes through only when the branch is where it was when the run looked.

### 9.3 The catalogue

`catalogue` stands beside these stages. It checks ids, places and labels of all detections against `content/taxonomy.yaml` and `content/withdrawn.yaml` (`--check`), and builds `catalogue.json` with a detached signature like that of the index, and a readable `coverage.md`. The same content gives the same bytes. With `--index` the catalogue holds exactly the detections of one signed index and names its sha256. `threat_reports` lists the CVEs that a threat report proves to be exploited, with the checks that answer for them, and whether the feeds know them. With `--bundles` it also counts the version data of that index, and a release key signs these numbers when every file has the approval of section 9.1. `schema/catalogue.schema.json` and `docs/CONTENT_LAYOUT.md` section 6 are the contract. No scanner reads it.

The lists of section 7.4 are made by `bundle` with the feeds `kev`, `vulnrichment`, `attack` and `ctid`. The archive of Vulnrichment has 445 MB: it is read as a stream, only the CVEs that version data or a detection names are kept, and the archive is deleted. `report.md` has a section "Lists about attacks" with every entry that says less than before, and its first part has their number. `provaforge attacks prove` opens the pages that `content/claims/` names and compares the exact words, `notes` writes `content/intel/provaset.json`, and `check` compares the two without a network. `docs/INTEL.md` section 6 has the way of a claim.

## 10. Quality bar

- `go build ./...`, `go vet ./...` and `go test ./...` pass. `pytest` passes in `pipeline/` without network access or an API key.
- Loading the rows of all feeds (2 million rows, 12 releases) takes under 2 s and deciding one host under 50 ms on the build machine: `go test ./internal/rows -run xxx -bench .`
- Row files are read and checked in full when content is loaded, and then kept packed in blocks of 64 KB, sorted by package (`internal/rows/need.go`). A block is opened when a machine has a package in it. The lines that a machine asked for stay until its scan is over. No reader can take a packed file for an empty one: a block that cannot be opened ends the scan of the target with an error. The tests of `internal/rows` run twice, with the lines in memory and with the blocks, and the answers have to be the same.
- Version comparators are tested with published edge cases (epochs, tildes, carets, letters versus digits, missing revision).
- The verdict table has a complete truth-table test. Content verification has negative tests for: tampered index, tampered detection, wrong key, missing signature, rollback, expired content, oversized file. So have the bundles for every loader rule of section 7.1.
- Collectors are tested against fixture directory trees and recorded command output, with no network.
- The lab harness proves each sample detection end to end on vulnerable, fixed and feature-off targets, in live mode and in offline rootfs mode.
- No secrets, private keys or tokens in the repository. `.dev-keys/` is git-ignored.
