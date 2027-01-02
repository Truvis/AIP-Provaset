# provaforge: the content pipeline

`provaforge` turns a CVE id into a detection file for the `provaset` scanner and proposes it for review. It collects evidence, builds version rows from structured feeds, asks Claude to draft the configuration conditions, checks the draft with code, and opens a pull request. A separate step, run after a person has reviewed and merged the proposal, signs the content index.

The formats are defined in `docs/SPEC.md`. How to write or review a detection is in `docs/AUTHORING.md`. Keys, CI and incidents are in `docs/RUNBOOK.md`.

All commands below run from the repository root.

## Install

Python 3.11 or later.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e "./pipeline[dev]"
provaforge --version
make build                    # bin/provaset, used to lint and test every detection
```

`[dev]` adds pytest. The package reads the JSON Schemas from `schema/` in this checkout and keeps no copy, so use an editable install. If you must install it elsewhere, set `PROVAFORGE_SCHEMA_DIR`.

Without a scanner binary the pipeline still builds detections, prints a warning in a box and records the check as `skipped`. Such a detection is not published (`--allow-unlinted` lifts that) and no release key signs it. A `--provaset-bin` or `PROVASET_BIN` that names a missing file is an error. Use `--require-provaset` wherever the result matters.

## The stages

Each stage is a subcommand. It reads the files of the stage before it and writes its own, so you can stop, look and run one again.

| Stage | What it does | Writes, below the work directory | Network | Model |
| --- | --- | --- | --- | --- |
| `discover` | Lists candidate CVE ids: given ids, the CISA KEV feed, or the CVE List delta log | `candidates.json` | KEV and delta only | no |
| `research` | Collects the CVE record, Debian, Red Hat, Alpine and Ubuntu data, and advisory pages from allowlisted hosts, each with URL, fetch time and sha256 | `<id>/evidence/` | yes | no |
| `rows` | Builds the version rows from the structured feeds | `<id>/rows.json` | no | no |
| `extract` | Asks the model twice for the exposure condition, the mitigations and the test scenarios, checks both drafts and compares them | `<id>/extract/` | API only | yes |
| `assemble` | Writes the detection, validates it against the schema and runs `provaset lint` and `provaset test` on it | `<id>/detection/` | no | no |
| `publish` | Commits the detection on a new branch, pushes it and opens a pull request | `<id>/publish.json` | git remote | no |
| `release` | Rebuilds and signs `content/index.json`. Not part of `run` | files in `content/` | no | no |

Seven more commands stand on their own. Five are about version data ("Row bundles" below): `bundle` makes version rows for every supported release and every CVE at once, `approve` is the step of the person, and `offer`, `collect` and `deliver` move the files through git without filling its history. `intel` links CVEs to the threat reports that prove their exploitation ("Links to threat reports" below). `devices` packs and signs the rules that say what a device is, for the search of a network.

`provaforge run` does everything from `discover` to `publish` for a batch and writes `run.json`. With `--dry-run` it stops after `assemble`. `provaforge keygen` makes a development key pair. `provaforge <stage> --help` lists the options.

A CVE in a batch ends as one of these:

- `assembled` or `published`: done.
- `blocked`: a draft failed a check, the model declined, or the two drafts disagree. Nothing is assembled. The reasons are in `<id>/extract/status.json`.
- `no_rows`: no feed says anything about a version that could become a row. The pipeline does not invent one.
- `failed`: a stage could not do its work. `stage` and `detail` say where and why. A structured feed that could not be read is such a failure, and the model is not asked. A feed that was not read is not the same as a feed without an entry: the detection would miss rows and nobody would notice. `--allow-missing-feeds` goes on without it and names the gap in the report and in the pull request.
- `not_attempted`: an earlier CVE hit a failure that every further model call would repeat, for example a missing credential.

Exit status: 0 when every CVE is done, 1 when at least one is not, 2 for a usage error or a failure that stopped the batch.

When two drafts disagree, read `run-a.json`, `run-b.json` and `agreement.json`. Then accept one of them, or go without conditions:

```sh
provaforge extract --id CVE-2024-6387 --accept a --reviewer "Your Name"
provaforge assemble --id CVE-2024-6387 --provaset-bin bin/provaset --require-provaset
provaforge assemble --id CVE-2024-6387 --rows-only      # instead: version rows alone, tier T2, no model involved
```

Every draft belongs to the evidence it was written from. `assemble` and `--accept` check it again, and stop when `research` has run since or when a file was edited by hand.

Accepting a draft is not the review that the release step asks for. See "The review gate".

## The scope file

The scope says which software the pipeline looks for. Without `--scope` the built-in default is used (`provaforge/data/default_scope.yaml`). To change it, copy `pipeline/scope.example.yaml`, edit it and pass it with `--scope`.

```yaml
packages:
  - name: openssh                  # source package name in the distribution feeds
    match: [openssh]               # whole words a CVE record or KEV entry may use
    binaries: [openssh-server]     # binary package used in the generated tests
products:
  - name: nginx                    # a product the scanner has a version command for
    match: [nginx, nginx open source]   # exact product names in a CVE record
alpine_releases: ["3.22", "3.23", "3.24", "3.25"]
ubuntu_releases: ["22.04", "24.04", "26.04"]   # releases that should have a row
advisory_hosts: []                 # more hosts that advisory pages may be fetched from
extra_advisories:                  # vendor bulletins that no structured record links to
  CVE-2024-47176:
    - https://access.redhat.com/security/vulnerabilities/RHSB-2024-002
```

`discover` filters the KEV feed and the delta log by the scope. Ids given with `--id` are not filtered.

`rows` keeps the rows of packages in scope when the CVE affects at least one of them. One CVE can name dozens of packages, and a condition about nginx says nothing about the others. For an id given by hand that affects nothing in scope, every row stays.

Read the `skipped` list before you review. It is in `rows.json` and in the pull request, and it names what the feeds said that has no row: packages out of scope, version ranges without an exclusive end, product names that look like one in scope, siblings of a flawed package in a module, and Ubuntu releases that the feed does not mention. The scanner answers `version_unknown` for an installed package without a row, never `not_affected`.
The scope cannot widen what the scanner collects, and it cannot allow a host that the clean-room rule excludes (`DENIED_HOST_SUFFIXES` in `provaforge/config.py`).

## Dry run with replay

This needs no network, no credential and no money. It runs the whole pipeline for three CVEs on evidence captured on 2026-12-25 and on stored model outputs.

```sh
python pipeline/tests/fixtures/tools/seed_cache.py work/demo
provaforge run --work work/demo --offline --dry-run \
  --scope pipeline/tests/fixtures/scope.yaml \
  --backend replay --replay-dir pipeline/tests/fixtures/replay \
  --source ids --id CVE-2024-6387 --id CVE-2024-47176 --id CVE-2021-23017 \
  --provaset-bin bin/provaset
ls work/demo/*/detection/
```

The first command fills the HTTP cache of the work directory. `--offline` makes `provaforge` read that cache only, whatever its age, and open no connection.

The stored outputs in `tests/fixtures/replay` were written by a build agent that followed the production prompt. They were not recorded from the API, so they show that the pipeline works and say nothing about how good the model's drafts are.

A stored output is found by a hash of the whole request: model, effort, prompt, output schema and evidence. Change one of them and replay stops with "no recorded response". After a change to the prompt or the catalogue, `python pipeline/tests/fixtures/tools/make_replay.py` rebuilds the files from `tests/fixtures/authored/` and stops if one of those no longer passes the checks.

To record your own responses, run once with `--backend record --replay-dir <directory>`. That makes real, billed calls.

## Live run

Sign in once:

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

Then draft one CVE and look at it before doing more:

```sh
provaforge run --source ids --id CVE-2024-6387 --dry-run --provaset-bin bin/provaset --require-provaset
cat work/run.json
```

The first `research` downloads the Debian tracker, about 105 MB. Fetched files are cached in the work directory for six hours. `--refresh` ignores the cache.

To let a feed choose the candidates:

```sh
provaforge discover --source kev --limit 5
provaforge run --source delta --limit 3 --dry-run --provaset-bin bin/provaset --require-provaset
```

Claude Opus 5.6 requires 30-day data retention on the account. Without it the API answers every request with status 400. Another model can be chosen with `PROVAFORGE_MODEL`.

| Variable | Option | Default | Meaning |
| --- | --- | --- | --- |
| `PROVAFORGE_MODEL` | `--model` | `claude-opus-5-6` | Model id |
| `PROVAFORGE_EFFORT` | `--effort` | `medium` | Thinking effort: `low`, `medium`, `high`, `xhigh` or `max` |
| `PROVAFORGE_MAX_TOKENS` | | `16000` | Output limit of one request, thinking included. At most 21000 |
| `PROVAFORGE_REFUSAL_FALLBACK` | `--no-refusal-fallback` | on | When the model declines a request, the API runs it again on the fallback model that Anthropic recommends. Set to `0` to turn it off |
| `PROVAFORGE_BACKEND` | `--backend` | `anthropic` | `anthropic`, `replay` or `record` |
| `PROVAFORGE_REPLAY_DIR` | `--replay-dir` | | Directory of stored responses |
| `PROVASET_BIN` | `--provaset-bin` | | Scanner binary for lint and tests |
| `PROVAFORGE_SIGNING_KEY` | `--key-file` | | Signing key JSON. Read by `release` only |
| `PROVAFORGE_SCHEMA_DIR` | | `schema/` of the checkout | Directory of the JSON Schemas |

### What the model can and cannot do

The model gets no tools. It answers in a fixed JSON shape, and code decides whether the answer is used:

- Version ranges never come from the model. A drafted expression cannot read a version either: not of a package, of a product or of the operating system, and not by way of a file such as `/etc/os-release`.
- Every fact request must be in the scanner's closed catalogue and path allowlist.
- Every expression may use catalogue variables and helpers only.
- Every quote must appear, character for character, in the document it names, and that document must have been sent to the model. A quote cannot run across a gap in an excerpt.
- Two independent runs must agree on the conditions, their origin and the requested facts.

Fetched pages are untrusted. They reach the model between delimiter lines, as data, and a page that tries to give instructions cannot add a command, because no field of the answer can carry one. The quote check proves that a passage exists. It does not prove that the passage is true or relevant. That is what the review is for.

## Publishing to GitHub

`publish` needs a clone of the content repository with push access. For the pull request it also needs the GitHub CLI, signed in with `gh auth login`.

```sh
git fetch origin
provaforge publish --id CVE-2024-6387 --repo .
```

- The branch is `proposals/<id>-<UTC time>`, made from the remote's default branch or from `--base <branch>`.
- The commit is made in a temporary worktree. Your checkout, your branch and your uncommitted changes are not touched.
- The commit holds one file, `content/detections/<id>.json`, with the exact bytes that `assemble` checked. After an edit by hand, `publish` stops.
- The pull request lists what the pipeline could not read, what the model saw only in part, and what the feeds said that has no row. Text from outside, such as the title of the CVE record, is in code blocks, so it cannot notify anybody or load a picture.
- `publish` never commits to or pushes the default branch, never writes the index or its signature, and never reads the signing key.
- `--no-push` keeps the branch local. `--no-pr` pushes without a pull request. When the remote is not on github.com or `gh` is missing, the branch is pushed and the report says why there is no pull request.

`provaforge run` without `--dry-run` publishes everything it assembled and needs `--repo`:

```sh
provaforge run --source kev --limit 3 --repo . --provaset-bin bin/provaset --require-provaset
```

## Row bundles

`provaforge bundle` reads the bulk files of the feeds and writes the files of `docs/SPEC.md` section 7.1: version rows for every package of every supported release, titles and severities, and the KEV data. No model is involved.

```sh
provaforge bundle --out dist/bundles --content dist/content --downloads work/feeds --jobs 2
```

| Feed | File | Read as |
| --- | --- | --- |
| Debian security tracker | `tracker/data/json`, 105 MB | JSON, whole |
| Extended LTS of Debian 9, 10 and 11 | `extended-lts/tracker/data/json`, 162 MB, once a day at most | stream, one package at a time |
| Ubuntu | `osv/osv-all.tar.xz`, 76 MB, 16 GB unpacked | stream, one record at a time |
| Red Hat | `csaf_vex_<day>.tar.zst`, 493 MB, 28 GB unpacked, named by `archive_latest.txt` and checked against its `.sha256` | stream, one document at a time |
| Alpine secdb | `main.json` and `community.json` per release | JSON, whole |
| AlmaLinux | `errata.full.json` per release, 24 to 50 MB | JSON, whole |
| Rocky Linux | `updateinfo.xml.gz` of 8 to 12 repositories per release, named by `repomd.xml` and checked against its sha256 | stream |
| Azure Linux | `Azure Linux/all.zip` of OSV, 22 MB | one record at a time |
| SUSE and openSUSE | nine OVAL files, `<product>-affected.xml.bz2`, 6 to 30 MB, up to 1.2 GB unpacked. Then `SUSE/all.zip` and `openSUSE/all.zip` of OSV, 54 and 25 MB. Each once a day at most | stream, then one record at a time |
| Amazon Linux 2023 | `updateinfo.xml.gz` of its repository, 2.7 MB, in the directory that `mirror.list` names, checked against its sha256 | stream |
| CISA KEV | `known_exploited_vulnerabilities.json` | JSON, whole |
| `--prepared DIRECTORY` | The files about Windows, systems, programs and libraries that the commands of the next sections wrote | see "Rows about something else than packages" |

Sizes are of December 2026. What the readers decide, and where that needed care:

- **Debian.** `unimportant` is written as not affected, per release. `end-of-life` is written as unfixed. `undetermined` stays that, and a host with the package gets `version_unknown`.
- **Ubuntu.** The standard archive decides. A fix that only Ubuntu Pro has is `fixed_subscription`. FIPS, Realtime and other special streams are not read.
- **Red Hat.** The major release has the highest fixed build of the main line. A minor release gets a file of its own with the rows that differ. Module streams have their own lines. An advisory for a module lists all its packages, and those that were built long before the fix and that the title does not name are left out. A package that is called fixed and affected at once stays affected in the major release. `under_investigation` is written as undetermined unless the package is called affected or fixed as well.
- **Alpine.** A CVE under two versions takes the higher one. A CVE under a version that is none, such as `1.2.31-0`, is written as undetermined.

- **AlmaLinux and Rocky Linux.** Every package of an advisory gets every CVE of it, and the highest version stands, as in `dnf`. The epoch of a source is that of its packages when they agree. `mod_ssl` and `httpd` do not, and then the rows are about the packages. A module build whose stream nobody names is left out and counted.
- **Azure Linux.** A flaw is open when its last affected version is the newest one that any record names for the package. Otherwise it is undetermined.
- **SUSE.** The OVAL files are the first source: they name open flaws too, except the one of Tumbleweed, whose file is therefore not complete (`suse-oval-updates`). The records of updates at OSV fill what the files lack, and `report.md` counts what they added. When both name a fixed version, the higher one stands. SLES 16 and SL Micro 6.2 also get what only the records of Leap 16 name. When one of the two sources cannot be read, the old rows stay. Without old rows the other one stands alone: the file is then not complete, and from the records alone it has the feed name `suse-osv` and no open flaws. Products, modules, updates for subscribers, kernels and packages: see the texts at the top of `suse.py` and `suse_osv.py` in `provaforge/bundles`.

- **Debian after its end.** What the tracker of Extended LTS calls open and end-of-life is undetermined: nobody has looked at it. In December 2026 that were 85,980 entries of three releases.
- **Amazon Linux.** Every line is about a binary package. The file is never complete, because the list names a flaw only when its update is out. Amazon Linux 2 is left out: `amazon.py` in `provaforge/bundles` says why.

So is an entry of any other feed that cannot be read: a host must not look clean because a publisher mistyped a version. Everything of this kind, and all that was left out, is counted in `report.md`, with examples.

The output is made in a temporary directory and replaces `--out` as a whole. `--content` is the release in use: the report compares with it, and a feed that fails keeps its bundles from there. Exit status 1 means that the output is complete and that a feed failed or the gate is closed. `docs/RUNBOOK.md` section 3.4 says how to read the report and what each failure means.

**One person's look at the summary is enough to release a batch**, and that look cannot be left out (`docs/COVERAGE.md` section 1). The first part of `report.md` is written for it. This command shows it, asks on a terminal, and writes `approvals/<id>/approval.json` into the content directory:

```sh
provaforge approve --bundles dist/bundles --content dist/content
provaforge release --content dist/content --key-file .dev-keys/dev-lab.private.json --bundles dist/bundles
```

There is no option for the name and none for a yes. Without a terminal nothing is approved, and `--show` only shows the summary. `release` takes the files when their approval is there, and the step that signs a release reads the approval itself (`provaforge/signing.py`). With `--allow-unreviewed` and a key whose id starts with `dev-` a batch that nobody has approved goes through as well. The index then names nobody.

In the repository the workflows do the rest, and `docs/RUNBOOK.md` sections 3.6 to 3.8 have the steps for people:

```sh
provaforge offer --bundles dist/bundles     # version-data/next gets the files, version-data/offer the report, and a pull request the summary
provaforge approve                          # a person, on the branch of the pull request
provaforge collect --out work/batch         # the bundles in use, and the approved batch, for the next release
provaforge deliver --provaset-bin bin/provaset   # the merged release, complete, on the branch content-live
```

## Links to threat reports

`provaforge intel` reads the reports of https://tti.truv.is and writes `content/intel/tti.json`: which report proves that a CVE is exploited. `docs/INTEL.md` has the rule and its reasons, `docs/SPEC.md` section 7.3 the file.

```sh
make content-intel                          # read the site, write the links and work/intel/report.md
make content-intel INTEL_ARGS=--offline     # from the cache, for example after a decision
make lint-intel                             # check what is committed, no network
```

- `intel/rule.py` reads three lines of the head of a report and answers proven, waits or never. In doubt it waits. No model is involved.
- `intel/words.py` holds the words that may stand beside a CVE that is proven. Any other word makes the link wait. Before you add one, ask whether it can stand in a sentence that takes the use back.
- `content/intel/tti-review.yaml` holds what people confirmed or refused. The change report has the entry to copy.
- The reader asks for `robots.txt`, sends one request a second, asks again only for what changed, and keeps head lines and no reports in `work/intel/cache.json`.
- The same state of the site gives the same bytes. A link that did not change keeps its `read_at`.
- Exit status 0: written. 1: written, and the change report has something to look at first. 2: nothing was written.

`release` takes the file into the index with any key, after it has checked it again. A release without the file has no links.

## The register of sources

`sources/register.yaml` in the root of the repository names every list, feed and page that Provaset uses, could use or must not use: publisher, address, licence with the deciding sentence, what the licence asks for, and state. `docs/SOURCES.md` is the readable version.

That is information. Questions of permission belong to the owner of the product and stop nothing. What does:

- An entry with the state `not public` or `written by another scanner maker`. Its site is not asked, not as a feed and not as a page for evidence, and `release` refuses its data. The entry says why in one sentence.
- A feed from an address that no entry has under `fetch.from`, and a bundle whose feed name no entry has: nobody could say where the data is from. The first ends with `not_registered`.

`release` ends with one list: every source whose data is in it, its address, its licence, and what the licence asks for.

```sh
provaforge sources check                 # the sources in use: do they answer, with the same terms and form?
provaforge sources check --every-open    # those that are not connected too, about ten minutes
provaforge sources doc                   # writes docs/SOURCES.md; --check only compares
```

`check` makes at most three requests per source, waits two seconds between two requests to one site, or as long as its robots.txt asks for, and never tries twice. It changes nothing. To add a source, read its terms at the source and write the entry with the deciding sentence letter by letter. The tests check that every feed of the code has an entry and that every licence brings its duties.

## Lists

`provaforge lists build` (or `make content-lists`) makes 30 files from 41 sources. `schema/list.schema.json` describes every line.

| List | Lines in December 2026 | From | Good for |
| --- | --- | --- | --- |
| `end-of-support` | 490 products | endoflife.date | "no more fixes since", newest version |
| `attacked` | 1,867 | CISA KEV | maker, product, what to do: the fields that the signals bundle leaves out |
| `decisions` | 245,452 | CISA Vulnrichment | is it used or shown in public, can an attack run by itself, a score where the maker gave none |
| `attacked-eu` | 182 | EU KEV, EUVD, CIRCL | flaws that authorities in Europe call attacked. 40 of them are not on CISA's list |
| `exploit-db`, `exploit-repositories` | 28,160 and 13,207 | Exploit-DB, PoC-in-GitHub | since when something about a flaw is public, and how much. Never a link, a title or an author |
| `exploit-forecast` | 434,330 | EPSS | a forecast, never "not attacked" |
| `maker-*`, nine files | 811 programs | Atlassian, Tomcat, httpd, PostgreSQL, curl, Mozilla, Zimbra, Jenkins, Apple | flawed and repaired versions, according to the maker. What it does not name is unknown |
| `oracle-patches` | 14,578 flaws | Oracle | the patch update that repairs a flaw. Oracle keeps the version when it repairs, so no list of versions can say it. All 29 attacked flaws of Oracle since 2016 are in it |
| `known-keys` | 28,473 keys | badkeys, House of Keys | SSH host keys and certificates that are the same in every copy of a device, an image or a program, so that everybody has the private half. No line says where that is |
| `card-makers` | 54,253 | IEEE | the maker behind a MAC address |
| `windows-updates` | 970 | Microsoft: release health, hotpatch notes, monthly documents | kind, day, build, baseline, restart and predecessor of every update of Windows 10, 11 and Server 2016 to 2025 |
| `microsoft-flaws` | 21,991 | Microsoft's monthly documents | attacked or not, what is needed beside the update, mitigations and workarounds in Microsoft's words |
| `server-software` | 247 programs | Bitnami | flawed versions of programs that no distribution packages |
| `libraries` | 13,842 packages | GitHub Advisory Database | flawed versions of npm, PyPI, Maven, NuGet, Packagist, Go, RubyGems, crates.io |
| `malicious-packages` | 243,591 packages | OpenSSF | packages that are malware themselves |
| `industrial` | 15,880 products, 14,620 flaws | CISA, Siemens, Schneider, ABB, SICK, 31 makers at CERT@VDE | flaws of controllers, building and medical devices by product and version. Nothing is asked of the device |
| `ports`, `enterprise-numbers`, `algorithms` | 12,125, 68,013, 577 | IANA | names of ports, makers behind SNMP numbers, what the IETF says about TLS and SSH methods |
| `settings-windows`, `settings-linux` | 1,318 and 1,121 | OSConfig, PowerSTIG, ComplianceAsCode | prepared policy checks with STIG numbers |

Rules that hold for all of them:

- The licence, its address, the words to show and what the licence asks for stand in the first line of each file, and `notices/` holds the licence text of every source that asks to keep it. When the page with the terms has changed, `report.md` says so.
- When a source cannot be fetched, has another structure, is older than before or has shrunk by more than a tenth (`--accept-move LIST` accepts that), the list from the last run stays. The other lists go on, and `report.md` says what changed.
- Names and addresses of people, and everything about the CIS Benchmarks, are left out. Tests look for both.
- What is not understood is counted in the report and never guessed. A build is given to a KB number only when the sources agree.

**No scanner reads these files yet, and they are not in the signed index.** Today they serve the work before a detection:

```sh
provaforge lists about CVE-2021-44228           # what the lists say, each part with source and licence
provaforge lists key host.pub cert.pem          # is the private half of this key published?
provaforge lists attacks --bundles dist/bundles # the lists about attacks in the form that the console reads (docs/ATTACK_LISTS.md)
provaforge lists next --bundles dist/bundles    # attacked flaws that nothing covers yet, the most urgent first (--ids for the ids)
provaforge lists platforms                      # where content/platforms.json and end-of-support do not agree
provaforge lists device "6ES7515-2AM02-0AB0" "V2.9.4"      # flaws of a controller in the version that its operator names
provaforge research --id CVE-2024-6387 --lists dist/lists   # puts the same facts beside the evidence, for the reviewer and not for the model
```

The first run fetches about 1 GB, most of it for `decisions` (445 MB), the zip of npm (226 MB) and `known-keys` (110 MB, asked for once a month), and Microsoft's 132 monthly documents, 1.5 GB on the wire of which 2.5 MB stay. A run over files that are there takes about two minutes. `industrial` keeps every notice on disk (about 35 MB): the first run asks for 1,900 documents one after the other, a second each, and later runs only for what is new.

## The review gate

Nothing a model wrote reaches a scanner without a person's name on it.

1. The reviewer works through the checklist in the pull request and in `docs/AUTHORING.md`.
2. The reviewer adds their name to `provenance.reviewed_by` in the detection file, on the proposal branch, and merges.
3. `provaforge release` rebuilds and signs the index.

`release` refuses to write anything when one file in `content/detections/` names no reviewer, has tier `draft`, fails the schema, or fails `provaset lint` or `provaset test`. This covers files whose id is revoked as well.

With any key whose id does not start with `dev-`, `release` needs the scanner binary.

`provenance.authored_by` says who wrote a detection. The gate is the same for every value:

| Value | Written by |
| --- | --- |
| `pipeline` | This package |
| `ai-assisted` | A model outside the pipeline, as the seven sample detections were |
| `human` | A person |

```sh
provaforge release --key-file /secure/release-2027-01.private.json --provaset-bin bin/provaset --require-provaset
```

Without `--key-file` the key is read from `PROVAFORGE_SIGNING_KEY`. Each release raises `content_version` by one and sets the expiry (`--expires-days`, default 14). Scanners treat an expired index as stale, so release at least that often.

`--revoke ID` puts an id on the revoked list and takes it out of the index. The list carries over from release to release. `--unrevoke ID` takes the id off the list again, and the detection is listed again if its file is still there and passes the gate. Both can be repeated.

The version and the revoked list come from the index that is being replaced, so `release` checks its signature against `content/keys` first. An edited `content/index.json` stops the release. After you removed the key that signed it, look at the file and add `--accept-unverified-previous` once.

### Building and signing apart

The process that signs should run little foreign code. The release workflow therefore builds the index in one job and signs it in another:

```sh
provaforge release --index-out new-index.json --provaset-bin bin/provaset --require-provaset
python -m provaforge.signing --index new-index.json --content content     # needs PROVAFORGE_SIGNING_KEY
```

The first command runs every check and changes nothing in `content/`. The second needs the `cryptography` package and nothing else, and refuses a key that is not committed in `content/keys`. `--pending DIR` names a directory with an index that was signed earlier and is not merged yet. The new version is then above that one too, and its revocations are kept. An index whose version is not above the one in use counts for nothing. The signing step also refuses an index that does not fit its schema, a version that is not the next one, more than 14 days until it expires (`--valid-days`), and one without a batch that a person has approved for this release (`--skip-version-data`). Two different indexes with one version are an error for every scanner that has seen the first.

### Development content

To try unreviewed detections in your own lab, sign a copy. `make content-release-dev` does this:

```sh
mkdir -p dist/content && cp -R content/detections dist/content/
provaforge keygen --out .dev-keys --key-id dev-lab
provaforge release --content dist/content --key-file .dev-keys/dev-lab.private.json --allow-unreviewed --provaset-bin bin/provaset
```

`dist/` is ignored by git, so an index signed with a throwaway key cannot be committed by accident.

`--allow-unreviewed` prints a warning in a box that names every unreviewed detection. It works only with a key whose id starts with `dev-`, and it does not let a `draft` through. The scanner marks the findings of such detections as unreviewed. Never add a `dev-` key to the trust directory of a scanner outside your lab.

`keygen` and `make dev-keys` write the same files. `.dev-keys/` is ignored by git. How to make a release key is in `docs/RUNBOOK.md` section 2.

### The catalogue and the coverage list

`catalogue` is the stage behind every list of what Provaset can check. It reads `content/taxonomy.yaml`, `content/withdrawn.yaml` and all detections and builds the searchable `catalogue.json`, its signature and a readable `coverage.md`. `docs/CONTENT_LAYOUT.md` says why it is built that way.

```sh
make lint-taxonomy                                  # only check words, ids and places
make catalogue                                      # work in progress, signed with the development key
make catalogue CATALOGUE_ARGS="--index dist/content"      # the catalogue of a signed release
make catalogue CATALOGUE_ARGS="--bundles dist/bundles"    # and count what the feeds cover
```

- Nothing is written while one detection contradicts the lists or itself.
- With `--index` the catalogue holds exactly the detections of that signed index and names its digest. A console uses a catalogue only together with the index it belongs to.
- A key whose id does not start with `dev-` signs only the catalogue of an index that it has signed itself.
- The same content gives the same bytes, so anybody can build the catalogue again and compare.

## The detection engine

`python -m provaforge.forge` is the newer way from a flaw to a check. A model does not write the condition there. Two readers write down what the pages say, each statement with its quote, code compares them and fills in a form, and code writes the check and its tests from the form. The contract is `docs/DETECTION_ENGINE.md`. The commands above stay as they are.

It starts from what `research` and `rows` wrote:

```sh
provaforge research --id CVE-2024-6387
provaforge rows --id CVE-2024-6387
python -m provaforge.forge read --id CVE-2024-6387          # makes two folders and stops with exit status 3
# somebody answers in work/CVE-2024-6387/forge/packets/reading-a and reading-b, as the README.md there says
python -m provaforge.forge read --id CVE-2024-6387 --other-builds --manuals --provaset-bin bin/provaset      # or --check-names in place of --manuals
python -m provaforge.forge build --id CVE-2024-6387 --provaset-bin bin/provaset
cat work/CVE-2024-6387/forge/review.md                      # the page for the person who reviews
python -m provaforge.forge queue                            # every flaw with its state and a reason
```

| `--way` | Who reads | Needs |
| --- | --- | --- |
| `handoff` (default) | Somebody in a session. Each question is a folder with rules, text, task and form, and `answer.json` is checked against the form. With `--dir DIR --apart` each reader has a directory of its own (`a`, `b`, `third`), so that none finds the answer of another | nothing |
| `api` | The provider, one streamed request after the other | a credential, as for `extract`. Billed |
| `batch` | The provider, all questions of a run as one batch at half the price. The first run sends it, a later one fetches it | the same |
| `replay` | Nobody. Stored answers, found by a hash of the question. `--record DIR` stores them | `--dir` |

| Option of `read` | Does |
| --- | --- |
| `--other-builds` | Adds rows for builds of other releases: from the versions that Debian and Ubuntu published (snapshot.debian.org, api.launchpad.net), and from the change logs of CentOS Stream (gitlab.com) for builds between two minor releases of Red Hat |
| `--check-names` | Looks up in the manual whether the program knows the settings that the pages name. One that it does not know may be invented. No reader is asked again |
| `--manuals` | The same, and fetches the manual as one more page when no page says what holds without a setting or names a directive. Both readings are then made again with it |
| `--older-rules` | Takes answers that were given to the same pages under older rules. For measuring the engine with readings that exist, never for a check that is released |
| `--offline` | Uses the cache of the work directory only |

Packages that the maker of a program builds himself (`docker-ce`, `mongodb-org-server`) get rows from the CVE record without an option. `front/vendors.yaml` lists them.

Two readers have worked this way once, by hand-off. `docs/research/engine-trial-1.md` has the first score and `docs/research/engine-trial-2.md` the one after the repairs, with the same readings. How an agent in a session runs all of it, and what is missing to run it alone every day, is in `docs/RUNBOOK.md` sections 7.1 and 7.2. The tests use readings that were written by hand.

### Proof, attack and score

The second half needs no model. It builds the states of a check on machines in containers, attacks it with every kind of mistake that is known, and computes a tier.

```sh
make build                                                        # the scanner
python3 lab/tools/published_versions.py --cache work/lists        # once: every version that Debian and Ubuntu published (about 8 MB)
cd pipeline
python -m provaforge.forge dates ../content/detections/*.json --lists ../work/lists      # days of fixes in Debian, change logs of CentOS Stream
python -m provaforge.forge widen ../content/detections/*.json --lists ../work/lists
python -m provaforge.forge back CVE-2024-6387 --work ../work --lists ../work/lists --lab
python -m provaforge.forge attack --lists ../work/lists --lab --out ../work/attacked.json
python -m provaforge.forge bench run --lists ../work/lists --lab --keep ../work/bench --out ../work/new.json --earlier ../work/old.json
```

| Command | Answers | Exit status 1 |
| --- | --- | --- |
| `back` | Does this new check hold? States, proof, attacks and score stand in `work/<CVE>/forge/`, and `review.md` is the page for the person | never, the score says it |
| `attack` | Do the released checks still hold? | a wrong "not exposed" or "not affected" |
| `widen` | Do the released checks call a build between two minor releases of Red Hat clean? `--write` adds the rows | some are missing |
| `bench run` | Is this version of rules, shapes, library and scanner as good as the one before? | a wrong safe answer, or anything worse than in `--earlier` |

**What the lab needs.** Docker, and 8 GB of free disk. `back --lab` makes the images that a flaw needs, with the last build before the fix and the first one with it, and takes them away at the end. Below 2.5 GB free it makes nothing. `clean` takes away what a run left that was cut off, `clean --look` only shows it. `images --build` makes the images of every recipe, about 5 GB. A kernel runs in an emulator. The containers have no network and are removed at once. The lab waits while the load of the machine is above 12, for an hour at most, and then goes on with one container at a time. An interrupted `bench run --keep` or `attack` goes on where it stopped.

**Without `--lab`** only versions and facts are tried. A condition then never passes the gate, and the check falls back to its version rows. That is on purpose: what was not run did not pass.

**The held-back part.** `bench hold-back --out FILE` draws flaws by chance into a file outside of the repository. `bench run --held-back FILE` runs them, and shows their number and sums and no name. Whoever works on readers, rules or shapes does not open that file.

### Every day, without a person

`python -m provaforge.daily` has the steps that are code:

| Steps | What they do |
| --- | --- |
| `preflight`, `hosts` | Can this session work, and which hosts does it need? |
| `worklist`, `sift` | What to do today, with the reason, and what to put off before anybody reads it |
| `machines` | The plain machines of the lab, for one more reader |
| `ask`, `attacked` | For the agent that attacks a check: asks a machine and writes it down, and says whether it is enough |
| `place`, `place-test` | The last gate: a check, or a real test without one, goes into the content |
| `refresh`, `changed`, `issues` | What changed behind older checks, and what users reported as wrong |
| `save`, `publish`, `digest` | Pushes the branch, brings it into main when every check is green, and says what was done |
| `rule` | For the owner: holds main |

`python -m provaforge.ledger` reads and extends `content/ledger.jsonl`, `python -m provaforge.onlyadds` says whether a run kept to what it may write, and `python -m provaforge.added` makes and signs the part that may only add. The procedure is `docs/RUN-PROMPTS.md`.

## Costs and limits

Each CVE costs two model requests, one per draft. `provaforge` sends a request a second time only when the API reports that the output never matched the schema, so four is the most. Rate limits and server errors are retried by the Anthropic SDK (two retries by default), and `provaforge` adds nothing on top.

Prices of Claude Opus 5.6 in December 2026, per million tokens: input $4, output $20, cache write $5, cache read $0.20. Thinking is billed as output. The task prompt and the fact catalogue are the same for every CVE and are cached. The evidence comes after them and is cached for the second request, so the input of both together costs about 1.3 times the input of one.

| | Input per request | Output per request | Per CVE |
| --- | --- | --- | --- |
| The three fixture CVEs | about 18,000 to 30,000 characters and the output schema, 6,000 to 11,000 tokens | an assumed 3,000 to 6,000 tokens | about $0.15 to $0.30 |
| Largest request allowed | 150,000 characters of evidence, about 55,000 tokens with the prompt | 16,000 tokens | about $0.95, or twice that if both requests are sent again |

These are estimates from sizes and list prices. No live call was made while this was built. The real token counts of a run are in `run-a.json` and `run-b.json` under `result.usage`. Start with `--limit` and check them before a large batch. A request that a fallback model answers is billed at that model's prices.

Limits:

- One evidence document is cut to about 30,000 characters. The passages around each mention of the CVE id are kept, or the start of the page when it never names the CVE. Documents beyond 150,000 characters in total are left out of the prompt. The model is told about both, and so is the reviewer.
- At most 10 advisory pages per CVE and 4 per host, from allowlisted hosts only. Links inside a page are not followed. Other limits are in `provaforge/config.py`.
- The first `delta` run looks at the newest 300 changed records (`--max-records`) and skips older ones. Later runs continue from there, oldest first.
- A changed record that cannot be fetched is listed under `errors` in `candidates.json` and is not tried again by the next `delta` run. Candidates over `--limit` are named under `notes` and do not come back either. Run both with `--source ids`.
- `publish` works from the remote branch as last fetched. Run `git fetch` first.
- The replay fixtures cover three CVEs. They do not measure drafting quality.

The workflows install the versions in `requirements.lock` and `requirements-signing.lock`, each file pinned by its hash. After a change to the dependencies in `pyproject.toml`, run `make lock`. `make check-packaging` fails while the two do not match.

## How many attacked flaws do we find?

```sh
cd pipeline
python -m provaforge.attacked --content DIR                          # asks CISA for its list
python -m provaforge.attacked --content DIR --prove ../bin/provaset  # and lets the scanner judge a machine with each flaw
python -m provaforge.attacked --content DIR --format json > last.json
python -m provaforge.attacked --content DIR --before last.json       # the next week: names what was lost, exit status 1
```

DIR is a content directory with a signed index, a development key is enough for `--prove`. Every flaw gets one state, and the number goes nowhere by hand: `--fill FILE` writes it between the marks of a document, and `provaforge release --kev FILE` puts it into the result of a release. What the states mean, and how a pair of names is settled in `content/attacked.yaml`: `docs/ATTACKED_FIRST.md` section 6.

`--prove` builds one directory per machine in a temporary place, some 110 for 308 flaws, and takes about a minute and a half with every row that we have. It can fail where the count does not: the scanner refuses a file whose lines are not in order, and the count only reads it.

## Tests

```sh
make pytest
```

The suite opens no connection and needs no credential: a test that tries to connect fails. A few tests run the scanner's own lint, embedded tests and content pull. They use the binary named by `PROVAFORGE_TEST_PROVASET_BIN` or `PROVASET_BIN`. Without one they build `tests/testdata/enginecheck`, a small program around the same engine packages. The test of `--prove` always builds the scanner of the checkout. They are skipped only when there is neither a binary nor Go with the modules downloaded.

The lists are tested in the same way on `tests/fixtures/lists`, cut by `tests/fixtures/tools/cut_lists.py` and served by `tests/listsite.py`.

The tests of the detection engine lie next to its code, in `provaforge/forge/*/tests`. Those that ask the scanner need `PROVASET_BIN` and are skipped without it.

The bulk feeds are tested on excerpts of the real files in `tests/fixtures/feeds`, which `tests/fixtures/tools/cut_feeds.py` cuts from downloaded files. `tests/feedsite.py` serves them like a web site. `tests/test_versions.py` holds the version order of the pipeline against the scanner's, on the scanner's own table and on thousands of made-up pairs.

`tests/test_vectors.py` checks the signature code against the vectors of the Go scanner in both directions.

## Rows about something else than packages

One command makes all of them:

```sh
provaforge gather --work work/gather                       # --only programs, windows or network for one kind
provaforge bundle --out dist/bundles --content dist/content --downloads work/feeds --gathered work/gather
```

The first run takes one to two hours and can be stopped at any time. What it asks, and what each message means, stands in `docs/RUNBOOK.md` section 3.4a. The code is `provaforge/gather`: `cvelist.py` keeps the CVE List, `steps.py` has one function for each source or group of files, and `run.py` starts them as processes. A new source is one more step there. A reader that takes other records of the CVE List than before has to say so in its `wants()`, or they are not on the disk.

The commands behind it, for work on one of them. They write rows files of version 1.3 into a directory, and `provaforge bundle --prepared` takes them from there:

```sh
python -m provaforge.cvelist rows cvelist.tar.gz /tmp/work/cve --feed-time 2026-12-25T00:00:00Z --shelf work/notices
python -m provaforge.microsoft rows cvelist.tar.gz /tmp/work/ms --downloads work/feeds
python -m provaforge.cvelist programs cvelist.tar.gz /tmp/work/windows-programs --feed-time 2026-12-25T00:00:00Z      # programs on Windows
provaforge lists rows --lists dist/lists --out /tmp/work/makers --records cvelist.tar.gz   # with what Apache and Atlassian say in their records about old versions
python -m provaforge.programs rows cvelist.tar.gz /tmp/work/programs --feed-time 2026-12-25T00:00:00Z      # programs and libraries on Linux
python -m provaforge.cvelist texts cvelist.tar.gz /tmp/work/cve /tmp/work/ms /tmp/work/makers /tmp/work/windows-programs /tmp/work/programs      # titles and severities
provaforge bundle --out dist/bundles --content dist/content --downloads work/feeds \
    --prepared /tmp/work/cve --prepared /tmp/work/ms --prepared /tmp/work/makers \
    --prepared /tmp/work/windows-programs --prepared /tmp/work/programs --accept-move new
```

- Each file is checked like the scanner does it: its form, the order of its lines, and every version by the scheme that the file names. One bad line ends the run, because these programs wrote the file themselves.
- Two directories can have a file about one release of Windows. The one with Microsoft's own list is taken. Two files about anything else are an error.
- A file that is older than the one in use, or that lost more than a tenth of its rows, does not replace it. A path that no directory has stays. Without `--prepared` all of them stay as they are.
- The change report names every version that had a finding by the old file and has none by the new one, found with the rule of the scanner. The release step reads the files again.
- `--accept-move new` takes files that the release in use does not have. `--only prepared` asks no feed.
- An index with such a file has version 1.4 and needs engine 0.5.0.

`content/retired.json`, when it is there, names models and programs that get no security fixes any more. It goes into the index like `platforms.json` (`docs/SPEC.md` section 7.2).

## Parts of the kernel

`python -m provaforge.kernelparts DIRECTORY --work WORK` writes `kernel.jsonl.gz`: in which part of the kernel each flaw is (`docs/SPEC.md` section 7.5). `provaforge bundle --prepared DIRECTORY` takes it into the content. It says nothing about which machine has a flaw. It puts the flaws of a kernel in an order.

| Source | What is read | Kept |
| --- | --- | --- |
| Records of the kernel's own CVE team, `git.kernel.org/pub/scm/linux/security/vulns.git` | the archive of one commit, only when there is a new one | the names of the files in each record, 1 MB |
| Sources of 19 series of the kernel, `cdn.kernel.org` | the newest archive of each, 90 to 160 MB, as a stream | the build rules and which file takes in which, 2 to 3 MB each |
| `kernel-devel` of Rocky Linux 8, 9 and 10 | the package, 20 to 25 MB | the build rules of Red Hat |
| Kernel packages of Debian 11 to 13, Ubuntu 22.04 to 26.04 and Rocky Linux 8 to 10 | settings and names of the parts | the result of the check |

- The build rules are read as text and never run. What a reader cannot decide, such as a condition that a program computes, is marked `unsure`, and the scanner never says "not in this build" because of it.
- Each tree is held against real builds: with the settings of the build the rules have to name at least 97 of 100 of its parts, and to deny at most 5 of 1,000 that are there. A build that does not pass is named in the log and left out. Then nothing is called "not in this build" for that distribution.
- The first run reads some 2.5 GB from kernel.org, one file after the other with a pause, and takes about half an hour. A later one takes one minute when only the records are new. `--offline` reads what is there, `--only TREE` one tree.
- A new series of the kernel needs a line in `TREES` in `provaforge/kernelparts/builds.py`. Until then its kernels use the nearest tree without proof.

`provaforge/data/kernel/kernel.jsonl.gz` is the last file that was made. `provaforge bundle --with-kernel-parts` takes it when no directory has a newer one, so a machine that makes its version data itself does not read the sources. Make it again for each release, and copy it there. An index with the file has version 1.5 and needs engine 0.5.0.

## Rows about programs and libraries that no distribution packages

`python -m provaforge.programs rows ARCHIVE DIRECTORY --feed-time TIME` writes one file about 68 programs and one each for libraries of Maven, npm, PyPI and Composer. Two tables in `provaforge/programs` say what goes in:

- `records` in `table.yaml` names a maker and a product: every flaw in his records of the CVE List is taken.
- `flaws` holds lines that an agent typed, each with its source beside it: the sentence of the record, the page of the maker, the NVD, an advisory of GitHub. They go before the records. **No person has looked at them yet.**
- `left_out` and `systems` leave out flaws of other operating systems.

**These rows hold on Linux only, and those of `cvelist programs` on Windows only.** Each leaves out the flaws that a program has on the other system, and the scanner keeps the two files apart by their names. A flaw of a program that stands in both, as Chrome and Plex, goes into both tables.

`programs.json` in the directory names what could not be read. A version that nobody speaks about is unknown and never good. Where a typed line has `good`, every version that it does not name is unknown.

A new program needs three entries: here, in the scanner (`internal/collect/programtable.go`) and in `machine.py`, which writes the files for `provaforge.attacked --prove`. `tests/test_programs.py` fails while one is missing.

## Rows from the CVE List

`python -m provaforge.cvelist rows ARCHIVE DIRECTORY --feed-time TIME` reads one archive of the whole CVE List and writes rows files for 16 releases of Windows and 40 network, storage and virtualisation systems, with a summary that names everything it could not read. `python -m provaforge.cvelist gate OLD NEW` says why new files must not replace older ones without a person.

With `--shelf work/notices` it also puts in what the makers say themselves:

```sh
cd pipeline
python -m provaforge.advisories fetch ../work/notices cisco sonicwall virten f5
python -m provaforge.advisories fetch ../work/notices panw --first panw.txt        # one CVE per line: flaws of PAN-OS whose notice has a number of its own (PAN-SA-...)
python -m provaforge.advisories fetch ../work/notices fortinet --first fg-ir.txt --pages attacked-fg-ir.txt   # one number of a notice per line, from the references of the CVE records. The pages for people of the second list are read too
python -m provaforge.advisories fetch ../work/notices nvd --first cves.txt         # attacked flaws that no other source gives a version, 6.5 s each
python -m provaforge.advisories silent ../work/notices kev.json /tmp/work/new/rows # attacked flaws that a notice names and no row about a system of that maker
```

- One connection per site, a second between two requests. A site that refuses or has become slow ends the run, and the next run goes on there. `--limit 200` makes a small part, `--first FILE` names the documents that come first.
- The documents stay on disk, so a better reader needs no new request.
- `summary.json` counts per maker how often its notice and the CVE List disagree, with examples, and every repair that was not believed.
- Which statement wins, and what was found out about each maker, stands in `docs/PLATFORMS.md` 2.4 and 4.1a.
- One damaged document ends its own reading and nothing else: it is named in the summary, and the others go on. Tested with 29,000 documents that a program had damaged at random.

The files get into the content through `provaforge bundle --prepared` alone. The command refuses a content directory and every directory with an index. The rules are those of `docs/PLATFORMS.md` 4.2.

`python -m provaforge.cvelist programs` makes one file about the programs on Windows that the scanner reads: 7-Zip, WinRAR, Veeam, Chrome, Acrobat and others, 50 today. `provaforge/data/windows_programs.yaml` names them. A record with a version that can be read becomes a statement by the rules in the head of `cvelist/programs.py`. A record that says nothing or the wrong thing is replaced by a statement typed by hand, with the address that says so. A mistake in the table stops the command. A new program needs a line in that table, one in `$PvsPrograms` of the reader in `scripts/windows`, and one in `internal/document/programs.go`. Tests hold the three together.

`python -m provaforge.microsoft ended KEV ARCHIVE` prints which attacked flaws name a release of Windows or a program without repairs, for `attacked` in `content/platforms.json` and `content/retired.json`.

## Rows from Microsoft's own data

```sh
python -m provaforge.microsoft rows cvelist.tar.gz /tmp/work/rows --downloads /tmp/work/feeds
python -m provaforge.microsoft attacked /tmp/work/rows --downloads /tmp/work/feeds
```

`rows` asks Microsoft for what changed, reads the CVE List as the second source, and writes 16 files about Windows and 30 about Exchange, SQL Server, SharePoint, Office, .NET, Defender and Visual Studio. `summary.json` counts how each statement came about and names every contradiction. `attacked` counts what the files say about CISA's list. The first run reads all 132 monthly documents one after the other, some 15 minutes and 1.5 GB on the wire. It keeps 2.5 MB of them. Later runs read only what Microsoft changed and take a minute. `--offline` opens no connection.

How the sources were tested against each other, what was wrong in them, and how a machine between two monthly builds is placed: `docs/research/platforms/microsoft.md`.
