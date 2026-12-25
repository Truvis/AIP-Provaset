# Limits

What this prototype does not do, and what must be true before anyone relies on it. The facts about data sources and about AI-authored content come from the feasibility study that preceded this build. That study is research, not legal advice.

## 1. This is not parity with Nessus or any commercial scanner

- No scanner covers every CVE, and the commercial products do not claim to. The feasibility study puts parity on a declared, published scope at an estimated 30 to 40 R&D staff and 12M to 16M USD over 24 months. This repository is a working skeleton of the engine, the content format and the content pipeline. It is not that programme.
- The content set is a handful of sample detections. Coverage is whatever is in `content/detections/`, and nothing else is detected.
- No accuracy figure exists. Nothing here has been measured on a real estate. The lab proves each sample detection on a vulnerable, a fixed and a feature-off container, and that is all it proves.
- No time-to-coverage figure exists. The pipeline has not been run against the live CVE stream.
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
- **Exit code 1 means `exposed` or `potential` findings exist.** A scan whose only findings are `affected_exposure_unknown` or `version_unknown` exits 0. Those findings are always in the report. Automation that gates on the exit code alone will miss them, so gate on the report counts.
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
| The pipeline never writes to the default branch and never signs | `vforge publish` and `vforge release` are separate steps. The propose workflow has no signing key |
| A person reviews every pipeline pull request before merge | Branch protection on the content repository. This is a setting, not code: see `docs/RUNBOOK.md` |
| The reviewer is recorded | `provenance.reviewed_by` in the detection |
| Pipeline output is tier `T3` at most, or `T2` when there is no exposure logic | `vforge assemble` |
| `draft` content is never released | `vforge release` refuses it, and the index schema has no `draft` tier |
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
