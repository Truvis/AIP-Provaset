# Detection content

This directory is what the scanner pulls: one JSON file per detection in `detections/`, the signed index (`index.json` and `index.json.sig`, written by the release step) and the public keys in `keys/`. A release also holds the version data: `rows/`, `meta/` and `signals.json.gz`, the lists about attacks in `attacks/`, the parts of the kernel in `kernel.jsonl.gz` and what flaws take in `applies/`. git ignores those here, so scanners pull from the branch `content-live`, which has everything (`docs/RUNBOOK.md` section 3.11). `approvals/` says who approved which version data. `platforms.json` says when each release of a distribution stops getting security fixes, and the release step copies it into the index.

The format is defined in `docs/SPEC.md` sections 3 to 6 and validated by `schema/detection.schema.json`. `docs/AUTHORING.md` explains every field with a worked example. This file says how the detections in this directory are written and reviewed, and what a reviewer must check before a change is merged. `dossiers/<ID>/` holds the evidence for the detections of a batch: `research.md`, the state table `states.yaml`, the report of the attack `break.md` and what became of it, `gate.md`.

## Status

19 detections: seven samples and the twelve of the first batch. **No person has reviewed any of them.**

### The sample set

The seven sample detections were written from primary sources on 2026-12-24 and 2026-12-25. A model did the writing, outside the pipeline, so `provenance.authored_by` is `ai-assisted`. **No person has reviewed them yet**: `provenance.reviewed_by` and `validation.approved_by` are empty in every file, and none of them may lower a priority. Until a reviewer has gone through the checklist below and added their name, treat every file as a draft. `provaforge release` refuses to sign them for that reason. `make content-release-dev` signs a copy for the lab with a development key, and every finding from it is marked as unreviewed.

Three files are tier `T1`. That says one thing: the scanner gave the right verdict on the lab fixtures listed in `validation.fixtures`, which cover the vulnerable, the fixed and the feature-off state. It does not say that a person agreed, and it changes no priority while `may_lower` is false.

| File | Tier | What it shows |
| --- | --- | --- |
| `CVE-2024-6387.json` | T1 | OpenSSH sshd race. Exposure: an sshd server is enabled or running, under whatever name and from whatever unit, socket, cron line or script. Mitigation: `LoginGraceTime 0` for every server in use, quoted from Ubuntu and Red Hat. Rows for a minor release stand before the row of the major release. |
| `CVE-2024-47176.json` | T1 | cups-browsed. Exposure: something listens on UDP 631, or the service is enabled or active and the browse protocols include `cups`. Shows a value match that follows how the daemon reads its file (case, commas, a second directive). |
| `CVE-2021-23017.json` | T1 | nginx resolver. Distribution rows first, then a product row on the version nginx reports. Exposure: a `resolver` directive in the default file or in that of any nginx that runs or starts on its own. One HTTP banner probe. |
| `CVE-2022-41741.json` | T3 | nginx mp4 module (also CVE-2022-41742). Exposure: an `mp4` directive, looked for in the same places. No product row: the fix exists on two release branches, which needs two rows, and nobody has written them yet. |
| `CVE-2021-3156.json` | T2 | sudo. Version only. In the CISA KEV catalogue. |
| `CVE-2023-4911.json` | T2 | glibc. Version only. In the CISA KEV catalogue. |
| `CVE-2025-26465.json` | T3 | OpenSSH client option `VerifyHostKeyDNS`. The precondition is a per-user client setting that the fact catalogue cannot observe, so the usual verdict is `affected_exposure_unknown`. |

Four of the samples (CVE-2024-6387, CVE-2025-26465, CVE-2021-23017, CVE-2022-41741) got second rows for builds of another release in the gate step of the first batch. Their conditions are unchanged, and **they still say "not exposed" on facts that cannot prove it**: a wrong answer was measured for CVE-2024-6387 and for CVE-2021-23017 (`docs/LIMITS.md` 7.5). By the rule of the gate, one wrong "not exposed" rejects a detection. Nobody has decided yet what becomes of them.

### The first batch

Written on 2026-12-25 by the steps of `docs/research/coverage.md` D3, attacked by somebody else, and repaired. The gate table is `docs/research/batch-1.md`. `reviewed_by` and `approved_by` are empty, and `may_lower` is false.

| File | Tier | What it says |
| --- | --- | --- |
| `CVE-2026-123158.json` | T2 | OpenSSH on Alpine, the builds for musl. Version only. Every affected `openssh-server` counts as exposed, also one that refuses passwords. In the CISA KEV catalogue |
| `CVE-2023-48795.json` | T2 | OpenSSH, prefix truncation (Terrapin). Version only. Server and client packages. Other SSH software is not covered |
| `CVE-2026-24061.json` | T2 | telnetd of GNU inetutils. Version only. In the CISA KEV catalogue |
| `CVE-2019-15107.json` | T2 | Webmin 1.882 to 1.921 from the project's packages. Version only. In the CISA KEV catalogue |
| `CVE-2026-42945.json` | T3 | nginx `rewrite` with a question mark in the replacement. Exposed when the rules are in the configuration that was read, else unknown |
| `CVE-2026-9256.json` | T3 | nginx `rewrite` with overlapping captures. The same |
| `CVE-2019-11043.json` | T2 | PHP-FPM. Version only, because the condition is in a web server that can be on another machine. In the CISA KEV catalogue |
| `CVE-2025-62168.json` | T2 | Squid, credentials in error pages. Version only |
| `CVE-2020-1472.json` | T3 | Samba as a domain controller (Zerologon). Exposed when the file shows the role and an insecure `server schannel`, else unknown. In the CISA KEV catalogue |
| `CVE-2025-10230.json` | T3 | Samba, `wins hook` on a domain controller. Exposed when the file shows all three parts, else unknown |
| `CVE-2024-48990.json` | T2 | needrestart. Version only |
| `CVE-2025-4598.json` | T2 | systemd-coredump. Version only, in the package that holds the helper |

A condition of the batch says "not exposed" only where the program is not on the machine: `nginx-common` without nginx, `samba-libs` without `samba`, a standalone server on Debian 13 without `samba-ad-dc`.

## How a detection is written

1. **Collect primary sources.** The upstream or vendor advisory, the CVE record, and the distribution trackers. Record each one in `provenance.sources` with its URL, SHA-256 and fetch time. No scanner vendor's content, output or site text is used, for anything (clean room, `docs/SPEC.md` section 1).
2. **Write the rows from structured feeds.** One row per distribution release, taken from the Debian security tracker, the Red Hat Security Data API, the Ubuntu OSV records or the Alpine secdb. Check each value against the feed on the day you write it. A version range is never typed from memory and never taken from a model.
3. **Decide whether there is a precondition.** If the vendor says the flaw needs a setting, a module or a running service, write it as `exposure`. If the vendor documents a setting that neutralises the flaw, write it as a mitigation. If there is neither, leave both out and use tier T2.
4. **Quote the evidence.** Every `exposure` and every mitigation carries at least one quote and the URL it was read at.
5. **Write the tests.** Use facts that a real target would produce. Where a lab fixture exists (`lab/observations/`), use its values.
6. **Check the file** (see "Checking a file" below), then open a pull request. The release step signs the index only after a person has reviewed the change.

## Rules for rows

- A row holds what the feed says: package name, first fixed version in the package manager's own format, status. Keep the epoch when it is not zero (`1:9.2p1-2+deb12u3`). Red Hat's API writes `openssh-0:8.7p1-38.el9_4.1`; the row holds `8.7p1-38.el9_4.1`.
- `source.url` points at the document the value was read from, and `source.licence` says what that source states about reuse: `CC-BY-4.0` for Red Hat security data, `CC-BY-SA-4.0` for the Ubuntu security notices repository and for Alpine secdb, `unstated` for the Debian tracker.
- Use `package_kind: source` when the feed is keyed on source packages. The evaluator then compares every installed binary package built from that source.
- **Among rows for one package the first match decides, so order matters.** A row for one minor release (`release: "9.2"`) goes before the row for the major release (`release: "9"`). Red Hat publishes separate fixes for its extended update streams, and a host on such a stream is fixed at a lower version than the main stream. Rows for different packages do not hide each other: every one is decided and the worst answer counts.
- **Give a source row its `binaries` when you know which packages carry the flaw.** `CVE-2023-4911.json` does: the flaw is in the dynamic loader, which Debian and Ubuntu ship in `libc6`. Without the list an empty transitional package from an older release, such as `multiarch-support`, keeps a patched host exposed. A missing name hides a finding, so leave the field out when in doubt.
- **A package name can belong to someone else.** nginx.org publishes packages called `nginx` for Debian and Ubuntu. They sort above the distribution's backported fix while still being affected upstream. The scanner recognises such builds by their version or vendor and does not call them fixed (`docs/SPEC.md` section 5.2), but it cannot say more than `version_unknown` about them without a product row. The nginx detections key their Debian and Ubuntu rows on the binary package `nginx-common`, which only the distribution builds, and leave everything else to the product row. Check for this before you add a row for any software that has a popular third-party repository.
- **A build that was made for another release can need a second row.** `apt` and `dnf` install a package of a newer release on an older one, and it sorts above the older fix without having it. The scanner mostly knows such a build and asks the rows of the other release (`docs/SPEC.md` section 5.2). A row that says "never affected" is the exception: a package without a mark of its release passes for one of its own there. Write a second row for such a release, and wherever `lab/tools/published_versions.py` finds a version that is wrongly clean. The first row names the source package and the fix of the release. The second names the binary package, begins at the lowest version of another release (`introduced`) and ends at the version from which every later build has the fix (`fixed`). The two are decided apart, and the worst answer counts. `lab/tools/other_builds.py` makes these rows from the published versions, and `lab/tools/published_versions.py` checks the result against all of them. What it costs belongs in the summary: a build that its own release did fix is called affected on another release.
- A release that the feed marks as never affected gets a row with status `not_affected`. A release the feed does not mention gets no row. The scanner then reports `version_unknown` there, which is true. Do not invent a row to make that verdict go away.
- A product row (`ecosystem: product`) has one range. When a fix exists on two release branches, write one row per branch. The product is affected when it is in any of the ranges.
- When a vendor states a limit in prose that the feed does not carry (for example "8.4 and older are not affected"), do not turn the prose into a version bound. Say in the summary what the row gets wrong.

## Rules for conditions

- An expression is true, false or unknown. **Unknown is never written as false.** A fact that was not collected, a key that is not in a file and an expression that fails at run time are all unknown.
- **A stopped service is not proof of not exposed.** It may start at the next boot, or it may be started by something other than the service manager, as in most containers. Base `exposure` on what is persisted (`unit[..].enabled`, configuration files) and add runtime facts (`unit[..].active`, `listeners`, `proc`) as further ways to be true. A condition that reads runtime facts alone is false on every stopped host and unknown on every offline scan.
- Match a configuration value the way the software reads it. cups-browsed compares protocol names without regard to case and accepts commas, so the detection matches with a case-insensitive pattern and not with `"cups" in ...`. Read the parser, or test it, before you trust a plain comparison.
- Leave a missing key unknown unless the built-in default is established for every version the rows cover. Guard a key with `"key" in kv[path] && ...` only when absent has a known meaning.
- **When an observable can prove the precondition and can never disprove it, the expression must be true or unknown, never false.** A system-wide client setting is the usual case: a user's own file or a command line option overrides it. `CVE-2025-26465.json` does this with a lookup in a map that holds only the proving values: `{"yes": true, "ask": true}[kv[path]["verifyhostkeydns"][0]]`. Any other value, and a missing key, fail the lookup, and a failed lookup is unknown. Say in the description what cannot be observed.
- **Ask what shows that there is no other.** "Not exposed" from a file or a process name is right only if no second instance, no other unit, no option and no other file system can hold the setting. For nginx, sshd and Samba the present facts cannot show that (`docs/LIMITS.md` 7.5). Write the condition so that it is false only where the program is not installed: `("nginx" in pkg || ...) && {true: true}[<the condition>]`. The lookup turns false into unknown.
- `origin` is `quoted` only when the vendor or the upstream project names the observable: the directive, the option, the service. When the vendor names only the component and the author chose what to look at, `origin` is `model`.
- A mitigation may repeat part of the exposure condition only if it can never be true while the exposure is true. `CVE-2024-47176.json` records the vendors' mitigation this way so that a report can name it.

## Evidence rule

Every `exposure` and every mitigation has at least one evidence item: a short quote and the URL of the document it was read in.

- The quote is verbatim. The only change allowed is that each run of white space becomes one space, so a quote may run across a line break in the source.
- The URL is one that was fetched, and it is also listed in `provenance.sources` with the SHA-256 of what was fetched.
- A quote supports the condition it is attached to. A quote that says a service is "disabled by default" supports a condition on the service state, not one on a configuration key.
- Sources are primary: the upstream project, the vendor, the distribution, the CVE record. Blog posts and news are not evidence.
- A summary or a description is written in the author's own words and says nothing the sources do not say.

## Tier rules

| Tier | Meaning | Requirements |
| --- | --- | --- |
| `T1` | Validated in the lab | Proven on fixtures in vulnerable, fixed and feature-off states, and the fixtures are listed in `validation.fixtures`. |
| `T2` | Structured data only | Rows from feeds. No `exposure`, no mitigations. |
| `T3` | Advisory-derived and reviewed | Rows from feeds, conditions with evidence, and a person named in `provenance.reviewed_by` before the file is released. |
| `draft` | Not released | Never enters the index. |

- `may_lower` is false unless the tier is `T1` and a named approver is in `validation.approved_by`. Without it an `affected_not_exposed` finding keeps the vendor severity as its priority.
- A detection with a condition is never `T2`, and a detection without one is never `T3`.
- `T1` follows from a lab run in which every listed fixture passed. `lab/test_e2e.py` checks that the listed fixtures cover the three states. Setting `may_lower` and `approved_by` is a person's decision and never follows from a lab run.

## Row bundles

A CVE for which only the version counts needs no file here. `provaforge bundle` makes the rows for all supported releases from the feeds of the distributions, and nobody writes or changes them by hand. The bundles are generated into `dist/`, which git ignores. They are not committed.

What a person does is approve a batch: one person's look at the summary of the changes is enough (`docs/COVERAGE.md` section 1). `docs/RUNBOOK.md` section 3.9 has the steps, and `docs/SPEC.md` section 9 the gate. Each approval is a folder in `approvals/` with the change report and `approval.json`. `make approve-version-data` writes it, and nobody writes or changes it by hand. Keep a folder as long as the index names its report. Reports say "feed data, batch review by <name>" about such a finding, never "reviewed".

| Bundles | Feed | Terms |
| --- | --- | --- |
| `rows/debian-*` | Debian security tracker | None stated |
| `rows/ubuntu-*` | Canonical's OSV archive | CC BY-SA 4.0, share-alike |
| `rows/rhel-*` | Red Hat CSAF VEX | CC BY 4.0, attribution to Red Hat, Inc. and a link |
| `rows/alpine-*` | Alpine secdb | CC BY-SA 4.0, share-alike ([license.txt](https://secdb.alpinelinux.org/license.txt)) |
| `meta/*` | Red Hat VEX, then CVE descriptions from Debian's tracker | CC BY 4.0, CVE Terms of Use |
| `signals.json.gz` | CISA KEV | CC0 1.0 ([license.txt](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)) |

The `published` lists of Debian and Ubuntu hold a few hundred version numbers that no feed names (`docs/SPEC.md` section 7.1). They were read from Debian's archive and package tracker, the archive of Ubuntu and Launchpad. These state no terms for the names and version numbers of their packages.

Each file holds one feed and names its terms, so a feed is taken out by taking its files out of the index (`provaforge release --drop-bundle`). The titles are the exception: they draw on two feeds. `provaforge bundle --meta-from redhat` makes them without Debian.

## Links to threat reports

`claims/` has our own claims about attacks, one file for each CVE, and `claims/publishers.yaml` the sites that may be read for them. `provaforge attacks` proves the words and compiles them into `intel/provaset.json`, which nobody edits. A statement about an attack and the name of an attacker go out only with the name of the person who has read the source. `docs/INTEL.md` section 6 has the steps.

`intel/tti.json` links CVEs to the reports of TRUV.IS Threat Tracking Intel that prove their exploitation. `provaforge intel` writes it, and nobody edits it. `intel/tti-review.yaml` is the file for people: confirm or refuse a link there, with your name. `docs/RUNBOOK.md` section 3.7 has the steps and `docs/INTEL.md` the rule. The terms of the site ask to cite and link and not to reproduce, so nothing of a report is stored but its title, the words about its activity, dates and addresses.

## The platform table

`platforms.json` has one line per release: `distro` and `release` as in `/etc/os-release`, `end_of_support` and the page of the publisher that says so. Every date about a distribution was read on that page on 2026-12-25. Releases that ended long ago are listed as well, as far back as a release has an `/etc/os-release`: a host that still runs one hears that its support has ended, and not only that there are no rows for it.

The lines about Windows come from the table of endoflife.date (MIT) of 2026-12-26. 57 of their 64 days were found on Microsoft's own page of the product on the same day. For seven versions of Windows Server that lived shorter, Microsoft's page names no day any more: they point to endoflife.date. A client has a line for Home and Pro (`11-23h2`), one for companies and schools (`11-23h2-enterprise`), and one for long-term servicing where there is such an edition (`10-21h2-ltsc`). `attacked` stands only at releases without rows, because rows judge each flaw and a number beside them would say it twice.

`retired.json` has 55 models of devices and 26 programs on Windows without support: old Office, Acrobat, Flash, Silverlight, Exchange, SharePoint, SQL Server. `matches` are the names that `internal/document/programs.go` gives them. `python -m provaforge.microsoft ended` prints the flaws for `attacked`.

- The date is the last day on which everybody gets security fixes without a contract. For Debian that is the end of LTS and not the end of the work of the security team. For Red Hat, which needs a subscription in any case, it is the end of the Maintenance Support phase.
- Ubuntu names a month. The table has its last day, so that no host is called unsupported too early.
- Alpine supports the `main` repository until the date. `community` ends with the next release, half a year later.
- CentOS Linux 8 and CentOS Stream 8 both call themselves `centos` 8. The table has the later of the two dates.
- The page of Red Hat fills its table with a script. The dates were read from the data behind it (`access.redhat.com/product-life-cycles/api/v1/products`). The date of RHEL 7 is the one its page names as the start of the extended support.
- The dates of Ubuntu releases that have ended come from the list of releases in Ubuntu's own documentation, which gives the day for most of them. It names a month for 25.10.
- RHEL 6 has no `/etc/os-release` of its own. Its line holds for hosts where one was added. Without the file the scanner does not know the distribution, and its report says that.

- **Devices** (ESXi, vCenter, FortiOS, PAN-OS, BIG-IP, NetScaler, IOS XE, Gaia, SMA 100) came on 2026-12-26. `url` is the page where the date was read. Where that is endoflife.date, nobody has compared it with the maker. `docs/DEVICES.md` section 5 says which ones those are.

An entry can have `attacked`: the flaws on CISA's list that name the release, without `CVE-`. The report of a machine with it gives their number and says that nobody has checked them. `retired.json` is the same for what has no release: models of devices and programs that nobody repairs any more (`docs/SPEC.md` section 7.2). `url` is the notice of the maker. Where that is CISA's catalogue, CISA itself says "end-of-life" about this model. An agent typed them on 2026-12-26, and no person has compared them. A model comes in only when the notice names every hardware revision, or none.

When a new release appears, add its line here and its name to `BUNDLE_RELEASES` in `pipeline/provaforge/config.py`. `provaforge bundle` warns when the two do not fit together or when a release with rows has ended.

## Tests

Every detection carries its own tests and the scanner runs them before it activates a content set.

- Always: one test that expects `exposed` and one that expects `not_affected`.
- With a condition: also `affected_not_exposed` and `affected_exposure_unknown`.
- One test with the unknowns of an offline scan (`listeners`, `unit.<name>.active`, `proc.<name>`).
- One test per row feature the detection relies on: a minor-release row that must win over the major-release row, a `not_affected` row, a platform with no row.
- Package versions in test facts are versions that existed. Take them from a feed, an archive listing or a lab observation.
- `expect.missing_facts` is asserted only where one unknown path decides the result.

## Checking a file

```
make lint-content                               # builds bin/provaset, then lints every file here
bin/provaset lint content/detections/CVE-2024-6387.json
bin/provaset test content/detections/CVE-2024-6387.json
```

`provaset lint` checks the schema, type-checks the expressions, checks that every fact an expression reads is requested, checks the mandatory tests and runs the embedded tests. A file that fails is skipped by the scanner and reported; it does not stop a pull.

The schema alone can be checked without the scanner, with the snippet in `docs/API.md` section 3.

## Checklist for reviewers

Reject the change unless every line holds.

Rows

- [ ] I opened each `source.url` and the package, release, fixed version and status in the row are what the feed says today.
- [ ] No version came from memory, a blog or a model.
- [ ] Rows for a minor release stand before the row for its major release.
- [ ] I checked whether a third-party repository ships a package of the same name, and a test shows what the detection answers for it.
- [ ] Each row has a licence note that matches what the source states.
- [ ] A `not_affected` row is backed by the feed, not by the absence of an entry. Debian's word `unimportant` counts as such a statement.
- [ ] A row for a RHEL module stream has `module`, and names the package with the flaw and not a sibling that the advisory lists because the module ships as a whole.

Conditions

- [ ] Each quote is word for word at its URL, and the URL is in `provenance.sources`.
- [ ] The expression tests the setting the quote names, in the file and under the key where the software keeps it.
- [ ] `origin` is `quoted` only where the vendor names the observable.
- [ ] A stopped service is not proof of not exposed: the condition does not become false on runtime facts alone.
- [ ] Unknown is never turned into false. A missing key is false only where the default is known for every version the rows cover.
- [ ] Where a setting can be overridden somewhere the scanner cannot see, the expression cannot be false on that setting.
- [ ] The value match follows the software's own parsing (case, separators, repeated or alternative directives).
- [ ] A mitigation is the vendor's, and it cannot be true while the exposure condition is true unless it really neutralises the flaw.
- [ ] No `kv` request targets a file whose values are secrets.

Tests and metadata

- [ ] The mandatory tests are present, and one test has offline unknowns.
- [ ] Each expected verdict is the one I would defend to the owner of that host.
- [ ] Severity and vector are the CVE record's (the CNA's score, otherwise the CISA ADP's, otherwise NVD's), and `kev` matches the CISA catalogue today.
- [ ] Tier is `T2` without conditions, and with them `T3`, or `T1` when `make e2e` passes on the listed fixtures. `may_lower` is false. `approved_by` is empty unless this is a `T1` approval.
- [ ] `provaset lint` reports no error and I have read its warnings.
- [ ] A change that removes or weakens a finding (a deleted row, a new `not_affected`, a new mitigation) has the same evidence a new detection would need.
- [ ] My name is in `provenance.reviewed_by`.

## Known limits of the sample set

The limits of the first batch are in the summary of each detection, in its `gate.md` and in `docs/LIMITS.md` 7.5.

- **Rebuild distributions have no rows.** Rocky Linux, AlmaLinux and Oracle Linux publish their own errata and are not covered by Red Hat's data. A Rocky host reports `version_unknown`.
- **Releases newer than a fix have no rows when the feed does not list them.** `CVE-2021-3156.json` reports `version_unknown` on Ubuntu 22.04 and later, because Ubuntu's data for that CVE lists only releases up to 20.10.
- **The samples have no rows for RHEL module streams.** nginx on RHEL 8 comes as module streams. A row can name a stream since `module` exists, and `provaforge` writes such rows from Red Hat's VEX documents. The samples were written before. For them the scanner answers `version_unknown` on a module build, unless a product row shows that its upstream version is not affected or a bundle has a row for the stream. `CVE-2022-41741.json` has no RHEL rows.
- **A lower bound stated only in prose is missing.** `CVE-2023-4911.json` also flags glibc builds of RHEL 8.4 and older, which Red Hat says are not affected.
- **Same-named third-party packages** have a product row for nginx only. The sudo project offers prebuilt packages of its own. A host that runs one gets `version_unknown` when the version or the vendor shows it, and is compared against the distribution's fixed version when neither does.
- **The cups-browsed source package builds more than the daemon.** A host that has only its filter libraries is version-affected. Live, the condition is false there. Offline it is unknown.
- **`CVE-2024-47176.json` reads one configuration file.** That the daemon can run with another one (`-c`) or with an older state of it shows only in the open UDP port 631, so "not exposed" needs a live scan. A daemon with a file of its own that is set up to start and does not run is not seen. Where both `BrowseProtocols` and `BrowseRemoteProtocols` are set the detection reports exposed if either includes `cups`, whichever comes last in the file.
- **`CVE-2024-6387.json` says "not exposed" only on a live scan.** Offline nobody knows which servers run. A server that is off is then `affected_exposure_unknown`, and one with `LoginGraceTime 0` in its file is `exposed`, with a note that the mitigation could not be checked. Without root the list of servers can be incomplete, with the same result.
- **`CVE-2021-23017.json` and `CVE-2022-41741.json` say "not exposed" only on a live scan.** Offline a file without the directive gives `affected_exposure_unknown`, because a second nginx with another file may run. A live nginx whose file was changed without a reload that the scanner can see is unknown too.
- **The nginx banner probe cannot see a backport.** A Debian 11 host with the fixed package answers `nginx/1.18.0` and the probe reports `potential`. That is by design: a probe may add a finding and never clears one.
