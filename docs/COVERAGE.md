# Coverage build contract (v0.1)

How Provaset gets from a handful of sample detections to broad coverage. This file extends `docs/SPEC.md`. When a part of it is built, the matching section of the SPEC is updated in the same commit. Measurements and reasons: `docs/research/coverage.md`. The section numbers A5, A6, B, C, D3, D4 and D5 below refer to it.

Two layers:

- **Breadth.** Version checks for tens of thousands of CVEs, made by code from the structured feeds of the distributions. No model, no hand-written file. Tier T2.
- **Depth.** Detections for CVEs where a setting decides whether a machine is exposed. Agents research, write and test them, another agent tries to break them, a person approves them. Tier T3, and T1 after the lab gate.

## 1. Row bundles

As proposed in A5: `content/rows/<distro>-<release>.jsonl.gz`, one file per feed and release, listed under `bundles` in the signed index, plus `content/meta/<year>.jsonl.gz` with title, CVSS and references per CVE and `content/signals.json.gz` with the CISA KEV data (date added, due date, ransomware flag). Binding points:

1. Index schema 1.1. An index without `bundles` stays valid. An engine that is too old refuses the new index through `min_engine`.
2. Hash and size are checked on the compressed bytes before anything is unpacked. Unpacking stops at `raw_size`, which is at most 64 MB.
3. A bad line skips one package and names it. A bad file keeps the last good copy of that file and marks the platform. A platform without version data is said in every report and never looks like a clean host.
4. `feed_time` of a bundle must not go backwards. The rollback rule of the index is unchanged.
5. The engine derives the two boundary tests from each distinct version and runs them when it activates a set.
6. `revoked` takes back our own detection, and the rows with the same id count again. `withdrawn` (index 1.2) covers ids in bundles too and needs a reason in `content/withdrawn.yaml`. `revoked_rows` takes back one row.
7. A single detection wins over bundle rows for its id and for the CVE ids among its aliases, on the platforms and for the packages it has rows for and can place.
8. `complete: true` means that no row is no statement by this feed. Such CVEs are counted for the platform and not listed as `version_unknown`.
9. Rows are looked up by distribution, release and package. A finding is created only for a hit. Loading all bundles takes under 2 s and evaluating a usual host under 100 ms on the build machine. (Measured on 2026-12-25 on a busy machine: 1.2 s, and 2 to 65 ms for hosts with 88 to 543 packages. A server with 25,000 findings takes 0.4 to 0.5 s, because each installed build is judged by the release that it comes from: `docs/research/control/scale.md` 1.2.)
10. A row says "not affected" only about a build that can come from its release (`docs/SPEC.md` section 5.2). The files say which versions each release has published, and there is one more file for the development lines of Debian and Alpine. Two gaps of the feeds are filled from a table in the pipeline: the versions that a release of Debian came out with, and updates of Ubuntu that no security record names.
11. Licence, feed and URL are stated per file, so that one feed can be removed by removing one entry.

The scanner side is built: `docs/SPEC.md` sections 5.1, 7.1 and 7.2 hold the exact format and rules. Three points differ from the proposal in A5. The KEV data is a bundle of kind `signals` in `bundles` and has no list of its own. The approval of a batch stands in the index entry of each file, because the change report is made after the file and an older copy keeps its own approval. A feed that was not read in full does not list its missing CVEs either: the host is marked as incomplete. A fourth point was added when the rows were compared with their publishers (research, part E): a CVE about which a feed names a package and gives no answer is a statement, `undetermined`, and becomes `version_unknown`.

**Release gate for bundles.** Nobody can read 60,000 rows. `provaforge bundle` writes a change report: rows added, removed and changed per release, every removed or lowered row, 50 random rows with the address of their source page. Its first part is a summary on which a person can decide. A move of more than 10%, and each kind of change that could hide a flaw above a small number, stops the release until that person accepts it by name.

**One person's look at the summary of changes is enough to release new version data. The product owner decided that on 26 December 2026.** It holds for every key and is built so that nobody can skip the look and no program can take it:

- `provaforge approve` shows the summary, asks on a terminal and writes `content/approvals/<id>/approval.json`: name, day, the content version in use, sha256 of the report, what was accepted beyond a limit, and path and sha256 of each file. The report lies beside it. A person commits and merges both. No option names a person or says yes.
- The step that signs reads that file itself from the reviewed checkout and compares every bundle of the index with it. A bundle that stays from an earlier release keeps its earlier approval, which has to be there too. New files are taken as one whole batch, and only when its report compares with what is in use and was approved while this release was in use.
- A development key also signs a batch that nobody has approved. The index then names nobody, and reports say "no one approved the batch". `scripts/get-version-data.sh` works that way on the machine of a tester.
- Reports and pages say "feed data, batch review by <name>" and never "reviewed". A single detection still needs the person who read it (section 4).

The files of a batch never enter the history of the default branch. They wait on the branch `version-data/next`, and scanners pull each release from `content-live`. Both are branches without a history (`docs/RUNBOOK.md` sections 3.6 to 3.8).

The producing side is built too: `provaforge bundle` and the options of `provaforge release` are in `docs/SPEC.md` section 9, and `docs/RUNBOOK.md` section 3.4 says how to read the report. Section 3.6 there has the steps of the person who approves. The gate looks at a release together with its minor releases, because a small file would otherwise pass 10% with a handful of rows. It also closes when more than 10% of the rows were removed or changed in place, a new fix included. Each kind of change after which a finding can end has a limit of its own, mostly 20 rows for a release: rows that are gone, lower fixed versions, fixes in a version that the package already had, and more (`docs/SPEC.md` section 9). The limits were set after four weeks of real lists were compared (`docs/research/version_data_changes.md`). The first page names each kind beside the number that is usual.

**Group by update.** Findings from rows carry source package, installed version and fixed version, so that the table output, the reports and the console can group them. `provaset scan --format table` shows one line per update by default and all CVEs with `--all`.

Beside the rows, `provaforge bundle` makes the lists about attacks (`docs/SPEC.md` 7.4) from four more feeds. On 26 December 2026: 1,867 entries of CISA, 41,162 assessments and 3,595 references with the tag `exploit` for the 79,464 flaws that the version data names, 545 techniques of ATT&CK 20.2 and the mapping for 419 flaws. Packed they have about 600 KB.

## 2. Defects of section A6

Fix what is still open after the review fixes, each with a test that uses the real case named there: signed Debian kernels are matched to `linux`; Debian `unimportant` and `not-affected` entries never become findings; all affected packages of a CVE are decided; missing rows of a complete feed are not listed; Red Hat module streams get a `module` in the row and are compared only with packages of that stream; minor release rows; the lowered version of the boundary test really sorts below; the licence note for Alpine.

An end-of-life finding, `platform_eol`, from a small table in signed content: distribution, release, end of support, source. It says that no fixes are published any more, and the CVE results of such a host are marked as incomplete.

## 3. New facts

Order: `kernel`, `kmod`, `ini`, `directives`, `httpd`, `xmlconf` with the `tomcat` product, `php`, block numbers for `nginx`, `jsonconf` and `yamlconf`, `jar`. What each returns and what it may reveal: section C. Rules for all of them:

- They follow SPEC section 4: closed catalogue, validated parameters, path allowlist, read-only, live and offline, unknown when anything could not be read in full. The meaning is that of the program that reads the file, checked against that program in a container.
- No raw content in reports. Values are returned only for the keys a detection asks for. Names that hold secrets (`password`, `secret`, `token`, `key`, `requirepass`, `masterauth`, URL user information and the like) return whether they are set and never the value. Every fixture plants a marker string in such fields, and the harness searches the report for it. The same holds for a secret inside another value, such as a connection string.
- XML is parsed without external entities and with limits. Archives are read without unpacking to disk, with limits on size, depth, number and time.
- `kernel` tells the running release, the package it belongs to and whether a newer one is installed and waits for a restart. A fixed kernel on disk does not make a running old kernel fixed.
- `kv` is refused by lint for files that have sections or repeatable keys, once `ini` and `directives` exist.

**State.** Built: `kernel`, `kmod`, `ini` (Samba, Grafana, Airflow), `directives` (Redis, Postfix, Squid), `httpd`, `xmlconf` (Tomcat, ActiveMQ, ImageMagick) with the product `tomcat`, `php`, block numbers for `nginx`, `jsonconf` (Docker), `yamlconf` (MongoDB), and `instances`, every place that runs or can start one of 16 servers. Not built: `jar`, and the formats for MariaDB, ProFTPD, HAProxy and dnsmasq. `docs/SPEC.md` section 4 and `docs/AUTHORING.md` section 3.1 describe what exists. The lab proves each of them live and offline (`lab/coverage.yaml`), except `kernel`, whose live answer is that of the host of the lab, and `instances`, whose answers were compared by hand with systemd, OpenRC and Upstart in containers and recorded for the tests (`internal/collect/testdata/oracle/README.md`).

## 4. How a detection is made

The steps of section D3 and the gate of section D4 are binding. No agent passes its own work. The author never sees the fixtures before the expression is written, the fixture builder never sees the expression, and the breaker sees neither the reasoning of the author nor its tests before it has written its own attacks (section D5). A "not exposed" that rests on the state or the configuration of a server uses the fact `instances`: attacks on the first detections showed that the packaged service can be safe or stopped while the same program runs elsewhere. One wrong "not exposed" or "not affected" rejects a detection. Counterexamples become permanent fixtures. `reviewed_by` stays empty: only a person fills it.

Each detection has a dossier in `content/dossiers/<ID>/`: `research.md` (the condition in one sentence, quote, address, default per packaged version, places where the setting can be made), `states.yaml` (configuration and expected verdict, written before the expression) and `break.md` (every attempt with its result). Dossiers are for reviewers. They are not signed and not pulled by scanners.

Batches: section D2. Fixtures hold no exploit code and have no route to a network. The state is proven by the software's own tool.
