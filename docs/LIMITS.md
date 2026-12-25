# Limits

What this prototype does not do, and what must be true before anyone relies on it. The facts about data sources and about AI-authored content come from the feasibility study that preceded this build. That study is research, not legal advice.

## 1. This is not parity with Nessus or any commercial scanner

- No scanner covers every CVE, and the commercial products do not claim to. The feasibility study puts parity on a declared, published scope at an estimated 30 to 40 R&D staff and 12M to 16M USD over 24 months. This repository is a working skeleton of the engine, the content format and the content pipeline. It is not that programme.
- The content set is 19 detections: seven samples and the twelve of the first batch (`docs/research/batch-1.md`). Coverage is whatever is in `content/detections/`, and nothing else is detected. No person has reviewed any of them.
- No accuracy figure exists. Nothing here has been measured on a real estate. The lab proves three of the seven sample detections on vulnerable, fixed and feature-off containers (tier `T1`: CVE-2024-6387, CVE-2024-47176, CVE-2021-23017). The other four are checked on fewer states (section 7.3). The twelve of the first batch are `T2` or `T3`, each with its own fixtures.
- No time-to-coverage figure exists. The pipeline has not been run against the live CVE stream, and no live model call was made while it was built.
- The functions a first enterprise sale needs are absent: persistent asset identity, a console, distributed engines, an agent, vault integration, role-based access, single sign-on, ticketing, an API and report export beyond JSON and a text table.

## 2. Linux only

| Area | Supported | Not supported |
| --- | --- | --- |
| Operating systems | Linux distributions that use dpkg, rpm or apk | Windows, macOS, BSD, network devices, hypervisors, mobile |
| Version data | Distribution package rows (`deb`, `rpm`, `apk`) with native version comparison, and `product` rows for three products: `nginx`, `openssh`, `httpd` | Language ecosystems, container image layers as such, firmware, end-of-life detection |
| Local facts | The closed catalogue in `docs/AUTHORING.md`: units, listeners, sshd, nginx, key-value files, file metadata, sysctl, processes, product versions | Anything else. A missing fact type needs an engine release, not a content release |
| Remote checks | One kind: an HTTP response header matched by a regular expression | Other protocols, authenticated web checks, crawling, anything that sends a payload |
| Transports | `local:`, `rootfs:`, `ssh://`, `docker:` (lab), `http(s)://` (probes only) | WinRM, SMB, SNMP, vendor CLIs, cloud APIs |

Limits inside that scope:

- **Offline scans see less.** A `rootfs:` target has no runtime state. Listeners, running processes, active units and sysctl values are unknown, so detections that need them return `affected_exposure_unknown`.
- **Unprivileged accounts see less.** A file that only root can read is reported as unknown. On the RHEL family that includes `/etc/ssh/sshd_config`.
- **A remote banner proves little.** Distributions backport fixes without changing the upstream version in a banner, so a probe match is `potential` and never more.
- **Some conditions cannot be observed.** In the feasibility pilot, 7.9% of stated preconditions could not be observed at all and 13.9% needed a view from outside the host. The scanner reports "exposure unknown" for those. It never guesses.
- **Exit code 1 means `exposed` or `potential` findings exist**, also when another target could not be scanned. Exit code 2 without a finding can mean that a target failed. A scan whose only findings are `affected_exposure_unknown` or `version_unknown` exits 0. Those findings are always in the report. Automation that gates on the exit code alone will miss them, so gate on the report counts.
- **Unknown is never clean, and that costs noise.** When a fact is missing the finding stays at vendor severity.

## 3. Data sources with unresolved licence terms

Version rows are generated from structured feeds. The licence terms of some of those feeds are not settled for a commercial product that redistributes derived data. Every row carries its feed and a licence note in `source`, so content from one feed can be found and removed.

| Source | Used for | Licence status | What that means here |
| --- | --- | --- | --- |
| Debian security tracker | Debian rows | No licence is stated | Unresolved. Rows carry `"licence": "unstated"`. Get a written position before shipping them commercially |
| Ubuntu data (read through OSV) | Ubuntu rows | CC BY-SA 4.0 | Share-alike. The study's recommendation is to ship share-alike data as separate open files with attribution, apart from proprietary content |
| Alpine secdb | Alpine rows | CC BY-SA 4.0 | Same as Ubuntu |
| OSV as an aggregate | Transport for Ubuntu data | Each record keeps the licence of its source | Check the licence per source, not for the aggregate |
| Microsoft security data | Not used yet | Reuse terms unresolved | No Windows content exists. Do not add any until the terms are settled |
| Red Hat Security Data | RHEL family rows | Listed as clear to use with attribution in the study | Attribution is carried per row |
| CVE List, CISA KEV | Discovery and the `kev` flag | Listed as clear to use in the study | |
| Vendor advisory text | Evidence quotes | Mostly all rights reserved | Detections store short verbatim quotes and a link. Keep a quote to the sentence that states the condition. Get counsel's view on quoting before commercial release |

Also excluded on purpose: no content, output or site text from Tenable, Qualys, Rapid7 or Greenbone is used anywhere, and no code is copied from Nmap, OpenVAS, Wazuh or Nuclei. Third-party code licences are listed in `docs/THIRD_PARTY.md`.

Before a commercial release: written positions from counsel, and from the data owner where needed, for every row marked unresolved or share-alike above.

## 4. AI-authored content must be reviewed by a person before release

The pipeline uses a model to draft exposure conditions, mitigations and test scenarios. It never uses a model for a version range. What the feasibility pilot measured about such drafts:

- Precision was 94.8% after hand review, on 100 advisories from six vendors.
- The most common error was an expression that reads the wrong setting or command output: 16% to 17% of drafts.
- The model had to supply its own command, not one stated by the vendor, for 49% of the drafts from one vendor's advisories and 82% across six vendors. Conditions of that kind are marked `"origin": "model"` here and deserve the closest look.
- No draft was run on a real device. The labels and the graders were themselves models. Treat every number above as an estimate.

Rules that follow, and where they are enforced:

| Rule | Enforced by |
| --- | --- |
| The pipeline never writes to the default branch and never signs | `provaforge publish` and `provaforge release` are separate steps. The propose workflow has no signing key |
| A person reviews every pipeline pull request before merge | Branch protection on the content repository. This is a setting, not code: see `docs/RUNBOOK.md` |
| The reviewer is recorded, and nothing is released without one | `provenance.reviewed_by` in the detection. `provaforge release` refuses a detection that names nobody. It checks that a name is there, not who wrote it |
| Unreviewed detections are visible | The development override needs a `dev-` key. Every finding says whether its detection was reviewed |
| Pipeline output is tier `T3` at most, or `T2` when there is no exposure logic | `provaforge assemble` |
| `draft` content is never released | `provaforge release` refuses it, and the index schema has no `draft` tier |
| Every condition carries a verbatim quote and its URL | Schema, lint, and the pipeline's quote check against the evidence bundle |

What review cannot be replaced by: the quote check shows that the sentence exists in the source. It does not show that the expression tests the right thing. Only a reviewer who reads the expression against the advisory, or a lab run, can show that.

## 5. No finding is lowered without lab validation and a named approver

Every version-applicable finding is reported at vendor severity by default. An exposure verdict adds evidence. It lowers the priority of an `affected_not_exposed` finding by one level only when all of these hold:

1. The detection is tier `T1`: validated in the lab on the fixtures listed in `validation.fixtures`, covering vulnerable, fixed and feature-off states.
2. `validation.may_lower` is true and `validation.approved_by` names at least one person. The schema rejects `may_lower` on any other tier or without an approver.
3. The scan is not in `--strict` mode.
4. The content is not past its expiry. Stale content forces strict mode.

When any of these fails, the finding keeps its vendor severity and the report says why lowering was not applied.

Further rules for whoever approves `may_lower`:

- The fixtures should be written by someone other than the author of the condition.
- A stopped service is not "not exposed". A lowering verdict needs persisted configuration evidence as well as runtime state. The lint warns about an exposure expression that reads only runtime facts.
- The same care applies to every other change that removes a finding: deleting a row, changing a status to `not_affected`, revoking a detection. The prototype has no separate gate for those, so reviewers must treat them as lowering changes.
- Sites that cannot pull fresh content should run with `strict: true`.

## 6. Security limits

`docs/SECURITY.md` section 4 lists what the single-key content signing lacks: roles and thresholds in the style of The Update Framework, an offline root, key rotation through the update channel, a transparency log and two-person approval. The binary and the image are unsigned. Until those exist, treat the content channel as a prototype.

## 7. Known gaps of this version

Found while the parts were put together. Each one can lead to a wrong or missing answer, or to work somebody has to do by hand.

### 7.1 Same-named packages from another source

A version row names a package, and the package database does not say which repository a package came from. nginx.org publishes a package called `nginx` for Debian and Ubuntu, and Debian's source package has the same name. The nginx.org build `1.20.0-1~bookworm` sorts above Debian's backported fix `1.18.0-6.1`, although upstream 1.20.0 is affected by CVE-2021-23017.

- The two nginx samples avoid this: their Debian and Ubuntu rows name `nginx-common`, which only the distribution builds, and CVE-2021-23017 also has a product row.
- **A detection drafted by the pipeline does not avoid it.** Its rows use the source package name of the feed. The drafted CVE-2021-23017 answers `not_affected` for the nginx.org build above on Debian 12, which is wrong. `make demo` shows it. A reviewer has to look for a popular third-party repository before merging rows (`content/README.md` has the checklist entry).
- The same can happen with any other software that has its own repository, for example the packages of the sudo project.

### 7.2 What the pipeline's rows miss

- `product` rows only where the CVE record names the product exactly and gives a range with an exclusive end. Many older records use free text (CVE-2021-23017 says "nginx web server, nginx plus"), and then software that was not installed from a distribution package is `version_unknown`. A product name that looks like one in scope is listed for the reviewer.
- Red Hat module streams have no row. They are listed for the reviewer and `version_unknown` on a host (section 7.4).
- Ubuntu releases that OSV leaves out. OSV lists what is affected or fixed and says nothing about a release that is not affected, so such a release has no row and the answer there is `version_unknown`. The releases in `ubuntu_releases` of the scope that are missing are listed for the reviewer, who can add a `not_affected` row after reading Ubuntu's own page.
- Packages out of scope. A CVE in a shared library or protocol affects many packages. The rows of those outside the scope file are left out and named, because the drafted condition is about the software in scope.
- Only releases the feeds list on the day of the run. The Debian tracker drops a release at its end of life, so a detection drafted today has no row for Debian 11, and the scanner answers `version_unknown` there. Alpine releases come from the scope file.
- No model draft was made by a live call. The recorded drafts were written by a build agent that followed the production prompt. Nothing here shows how good real drafts are.
- Passing every check is not the same as being right. The recorded drafts for CVE-2024-47176 and CVE-2024-6387 pass lint, their embedded tests and all lab fixtures, and still answer `affected_not_exposed` for four configurations that are exposed. `docs/DEMO.md` section 7 lists them.
- `discover --source delta` does not come back to a changed record it could not fetch, or to candidates over `--limit`. It names them in `candidates.json`. Run those with `--source ids`.
- The pull request step was tested with a stand-in for `gh`, and publishing with a local bare repository. The three workflows in `.github/workflows` have never run on GitHub. The shell steps of `content-release` were run in order in local clones, with a stand-in for `gh`.

### 7.3 What the sample detections were not tested on

- CVE-2021-3156 (sudo): no fixture has sudo. It is only checked for not being reported.
- CVE-2022-41741 (nginx mp4): no fixture where it is exposed.
- CVE-2023-4911 (glibc): version only, vulnerable on one Debian 11 fixture and fixed on the Debian 12 ones.
- CVE-2025-26465 (OpenSSH client): no fixture where it is exposed and none with the fixed package. The condition is a per-user setting, so the usual answer is `affected_exposure_unknown`.
- Red Hat Enterprise Linux and Ubuntu rows: tested with embedded tests only. The one rpm fixture is Rocky Linux, which has no rows and gives `version_unknown`.
- All fixtures are amd64 containers with few packages. Nothing was tested on a real host, on another architecture, or over SSH against anything but Debian 12.

### 7.4 What the scanner's answers leave out

- **A row for a source package matches any binary built from it.** A host with only the OpenSSH client is version-affected by the sshd flaw CVE-2024-6387. The condition then says `affected_not_exposed` on a live scan and may say `affected_exposure_unknown` offline. The report names one matching binary, the one with the lowest version and among equals the first by name. For OpenSSH that is `openssh-client`, also when the server is installed. A row can narrow the match with `binaries`.
- **A package left over from an older release makes a patched host affected** when the row has no `binaries`. The scanner cannot tell a leftover from an upgrade that stopped half-way, so it reports the host and names the old package as the cause in a note. Of the seven samples only CVE-2023-4911 lists its binaries. In the first batch the rows that name a source package do, except those of needrestart, which builds one package, and the one for `squid34` on RHEL 6.
- **RHEL module builds are not judged.** An rpm whose release contains `.module` gets `version_unknown`, because each stream has its own fixed version and a row cannot name a stream. Only a product row that shows an unaffected upstream version settles it.
- **A fixed package next to one without a row is `version_unknown`.** Rows of another distribution name packages too. A Debian host that has such a package, and no Debian row for it, stays open although every Debian row says fixed.
- **Offline, a program that no package row covers has no version.** The file of an nginx.org or hand-built nginx is seen, its version command cannot run, and the answer is `version_unknown`. A program outside the places in `docs/SPEC.md` section 4 is not seen at all, live or offline. Where a second program lies in one of those places next to a package, it is judged on its own: live by its version, offline as `version_unknown`.
- **A daemon started with another configuration file.** For nginx the scanner looks at the running process and follows `-c` and `-p`, as far as the process list shows them. Section 7.5 lists where it shows something else than the truth. It cannot follow them when the account does not see the process (a `/proc` mounted with `hidepid`), when nginx is stopped, or offline: it then reads the default file. For sshd it never does: `sshd -T` and the parser read `/etc/ssh/sshd_config`, also when sshd runs with `-f`.
- **Unset options are unknown.** A detection that looks up a key the configuration file does not set answers `affected_exposure_unknown` unless its author wrote down the default.
- **An http target is checked by few detections.** Only detections with a probe say anything about it, which is one of the 19 (CVE-2021-23017). The report gives the number of the others and not their names.
- **A banner cannot show a backport.** A Debian 11 host with the fixed nginx answers `nginx/1.18.0` and is reported as `potential`.
- **A damaged detection is skipped, and the pull succeeds with exit code 0.** Whoever controls the content server can so withhold a detection from a scanner that does not hold it yet. The pull, the log and every report name the skipped detection. Watch `content.detections_skipped`.
- **A stopped scan returns at once, a connection attempt may linger.** The connection step of an SSH or docker target ends by its own limit of 15 seconds.
- **`docker:` targets are slow.** Every file and command is one `docker exec`, about 0.1 s each, so one fixture takes 1 to 9 seconds. The same scan takes about 1 second over SSH.

### 7.5 What the attack on the first batch showed

Twelve detections were attacked by somebody who had not written them. `docs/research/batch-1.md` has the result for each. What follows holds beyond the single CVE.

**"Not exposed" cannot be proven for nginx, sshd and Samba with the present facts.** A fact names a file, a unit or a process. It cannot show that there is no other. The attacks found, each on a real machine state:

| Fact | What it does not show |
| --- | --- |
| nginx | An empty `-g`, a blank or a letter outside ASCII in the path of `-c`, a file that is gone or was changed after the start, a title that was cut, a chroot or a private mount of the unit, a copy under another name, `/proc` with `hidepid` |
| sshd, unit, process | An sshd under another name, a unit or a socket with another name, a super-server, options from `system.conf`, a unit file in `/usr/local/lib` or `/run` |
| `kv` for `smb.conf` | A no-break space in front of a name, a section name in quotes, a comment behind a value, a file on another file system |

So the detections of the batch say "exposed" or "exposure unknown" for these programs, and "not exposed" only where the program is not installed. **The price is noise**: an affected nginx with a clean configuration and a plain file server with an affected Samba are reported as "exposure unknown" at the severity of the vendor. For OpenSSH and Webmin the condition was dropped, and every affected build is reported as exposed.

**Older samples still say "not exposed" on the same facts, and two wrong answers were measured.** They are not repaired, because that would take away the feature-off state on which their tier `T1` rests. It is a decision for the owner. None of them may lower a priority (`may_lower` is false).

- CVE-2024-6387: sshd runs under the name `sshd-mgmt` and listens on a port. Answer: `affected_not_exposed`.
- CVE-2021-23017: nginx runs with `-g "" -c /srv/other.conf`, and that file has a `resolver`. Answer: `affected_not_exposed`.
- CVE-2022-41741 reads the same nginx fact. Not measured.

**An old daemon that still runs after the update is not seen.** The scanner compares packages and files. After an update without a restart the old code still serves, and the answer is `not_affected`. The vendor of CVE-2026-123158 names the case. No fact shows the age of a process. This holds for every detection of a daemon.

**A build that was made for another release.** It sorts above the fix of the release it is installed on, with or without the fix. The rows of the batch and of four samples have a second row for it (`lab/tools/other_builds.py`), and `lab/tools/published_versions.py` compares the rows with every version that Debian and Ubuntu published. What is left:

- A build that its own release did fix, installed on another release, is reported as affected. The FIPS builds of OpenSSH for Ubuntu are an example.
- CVE-2021-3156, CVE-2023-4911 and CVE-2024-47176 have no second rows, and neither has a detection that the pipeline drafts. There such a build can get a wrong `not_affected`.
- For RHEL and Alpine the lower end of the second row follows a rule (the next release number, the next upstream release) and is printed on no page.
- A package that somebody built again with a higher epoch gets `version_unknown`.

**Smaller ones.**

- An Ubuntu desktop with an old `samba-libs` and no server is listed as affected by CVE-2020-1472 and not exposed.
- The empty package `squid3` that an upgrade leaves behind gives `version_unknown` for CVE-2025-62168.
- Webmin, Squid, PHP and telnetd outside the package manager give no finding at all.
- A tier `T3` detection has to have a test that expects "not exposed". A condition that can only say "exposed" or "unknown" is refused by the lint, which is why three detections of the batch have no condition.
