# 16. Scanner engine architecture options and detection check languages

Research date: 2026-12-24 (UTC). Everything tagged VERIFIED was fetched in this session.

Verification status: an adversarial re-check ran the same day in a separate session. It re-fetched 30 claim groups from primary sources, confirmed most of them, and corrected five: the scope of "OVAL is drying up", the completeness of the Nuclei CVE record and its signing rules, the strength of the CEL "linear time" guarantee, the "no test convention for OVAL" statement, and the "every Tsunami test is positive and negative" statement. Corrections are marked "verification pass" inline and listed in the Verification log at the end.

## Scope

What each assessment mode can actually observe, how the engine pipeline of a Nessus-class scanner is put together, a side by side comparison of eleven detection content languages using real snippets, the "fact collectors plus declarative rules" design versus "one imperative script per check", sandboxing options for machine-authored content, how incumbents model confidence, scale limits, and a shortlist of architectures for the product with reusable open-source parts and their licences.

Method notes that matter for trust:

- github.com HTML and api.github.com are blocked here. Repository files were read from shallow git clones taken today. A citation of the form `https://github.com/<owner>/<repo>/blob/<branch>/<path>` means "this file, read from the clone at the commit listed in the Source catalog", not the rendered web page.
- Counts of files (templates, scripts, schemas) are `git ls-tree` counts at those commits.
- Tenable material that note 08 already established is referenced as "note 08". Those items were verified in that note's session, not in this one, so here they carry an INFERENCE tag that names the note. Tenable pages cited with VERIFIED were re-fetched today.
- Rapid7 check XML was read from the public docs only. The XSD files ship inside the product and were not read.
- No scanner, template or probe was executed. Third-party code was read, never run.

## Key findings

### 1. Assessment modes and what each can observe

| Mode | Version facts | Configuration facts | Runtime state | Target classes it reaches | Basis |
|---|---|---|---|---|---|
| Unauthenticated network | Banners and protocol fingerprints (often no patch level) | Only what is externally observable as behaviour: negotiated algorithms, enabled endpoints, default credentials, response differences | Listening services only | Everything with an IP: servers, appliances, printers, OT (with crash risk) | Samples 2 and 4 below |
| Credentialed network scan (SSH, SMB plus remote registry or WMI, WinRM, SNMP, vendor API) | Full package, patch and file version inventory | Files, registry, and device running config (`show running-config`) | Processes, listeners, loaded modules if the check asks | Servers, workstations when reachable, network appliances | Sample 3 below, note 08 |
| Installed agent | Same as credentialed | Same as credentialed, continuously | Yes, and event driven | Servers and workstations only. Not appliances, OT or SaaS | Qualys and Tenable docs |
| Agentless snapshot (cloud disk copy) | Package databases, binaries on disk | Config files and registry hives at rest | None: no processes, sockets, effective runtime flags | Cloud VMs and container images only | Microsoft and AWS docs |
| API and cloud connectors | Usually none (SaaS is evergreen), or one version string for an appliance | Control plane settings as the API exposes them | Resource state | SaaS, cloud accounts, appliances with a management API | ScubaGear |
| SBOM and image scanning | Package names and versions, sometimes symbols | Only static files inside the artifact | None | Images, repositories, firmware | Grype and Trivy schemas |

Evidence for the table:

- Qualys Cloud Agent: the baseline snapshot "contains comprehensive metadata about the target host, things like network posture, OS, open ports, installed software, registry info, what patches are installed, environment variables, and metadata associated with files. After that only deltas (a few kilobytes each) are uploaded." The first assessment "typically takes 30 minutes to 2 hours", then "scans run instantly on the delta uploads". Assessment happens on the platform, not on the host. [VERIFIED: https://docs.qualys.com/en/ca/latest/agents/agents.htm and https://docs.qualys.com/en/ca/getting-started-guide/continuous_scanning/continuous_scanning.htm]
- Tenable agents run plugins locally and cannot run remote checks, and Tenable also has an inventory-only mode evaluated in the cloud. [INFERENCE: taken from note 08, which verified it against https://www.tenable.com/products/nessus/nessus-faq. Not re-fetched here]
- Microsoft agentless scanning: "takes snapshots of VM disks (root + data disk) and performs an out-of-band, deep analysis of the operating system configuration and file system stored in the snapshot", then deletes the copy and "sends the metadata to relevant Microsoft engines". [VERIFIED: https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-agentless-data-collection]
- Amazon Inspector: "Agent-based scanning collects software inventory from your instances using the Amazon EC2 Systems Manager (SSM) agent, and agentless scanning collects software inventory using Amazon EBS snapshots." Network reachability scans run "once every 12 hours". [VERIFIED: https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html] Both cloud designs therefore reduce to inventory collection plus central matching.
- A snapshot cannot see what is running, which module is loaded, or which listener is bound. Any vulnerability whose precondition is "service X is running with option Y" can be answered from a snapshot only if the option is persisted in a file. [INFERENCE: from the disk-only data source described in the two vendor pages]
- SaaS posture: CISA ScubaGear works in two steps, "PowerShell code queries M365 APIs for various configuration settings", then "calls Open Policy Agent (OPA) to compare these settings against Rego security policies". [VERIFIED: https://github.com/cisagov/ScubaGear/blob/main/README.md] This is the collector plus declarative rule split applied to SaaS.
- Fleet (osquery based) states the limit of inventory-only matching outright: "Vulnerabilities that only impact specific software configurations are still reported. For example, Fleet will mark the curl Homebrew package with CVE-2023-28320 even if curl is not forced to use synchronous resolvers." Also: "Fleet does not take the hosts' operating system into account; CPEs are matched in isolation". [VERIFIED: https://github.com/fleetdm/fleet/blob/main/articles/vulnerability-processing.md]
- OT: Nessus by default identifies OT devices "based on listening ports or services and stops scanning them after discovery". The opt-in full scan carries the caution "This setting can cause device interruptions." Printers and Novell NetWare hosts are also skipped by default under "Fragile Devices". [VERIFIED: https://docs.tenable.com/nessus/Content/DiscoverySettings.htm] For OT the realistic modes are passive observation, vendor API, or offline config and firmware analysis. [INFERENCE]

Which modes can read configuration state: credentialed scan and agent (all local config), snapshot (persisted config only), API connector (control plane config only), unauthenticated scan (only config that changes network-visible behaviour), SBOM (none beyond files baked into the artifact).

### 2. Engine pipeline as built by the incumbents

- Phases in Nessus policy terms: host discovery, port scanning (local enumerators first, network scanners as fallback), service discovery, then assessment plugins scheduled over a knowledge base. [INFERENCE: taken from note 08, not re-fetched here] Defaults re-fetched today: "Enable Safe Checks" enabled ("disables all plugins that may have an adverse effect on the remote host"), "Max simultaneous checks per host" 5, "Max simultaneous hosts per scan" 30, "Network timeout (in seconds)" 5, and the SYN scanner rate is "10 times the number of TCP sessions". [VERIFIED: https://docs.tenable.com/nessus/Content/AdvancedSettings.htm]
- OpenVAS orders scripts by category: ACT_INIT, ACT_SCANNER, ACT_SETTINGS, ACT_GATHER_INFO, ACT_ATTACK, ACT_MIXED_ATTACK, ACT_DESTRUCTIVE_ATTACK, ACT_DENIAL, ACT_KILL_HOST, ACT_FLOOD, ACT_END. [VERIFIED: https://github.com/greenbone/openvas-scanner/blob/main/doc/manual/nasl/built-in-functions/description-functions/script_category.md] "In safe checks mode plugins from the most dangerous categories (ACT_DESTRUCTIVE_ATTACK, ACK_DENIAL and ACT_KILL_HOST) are not launched", and other scripts are "expected to change their behavior", usually falling back to a banner version comparison. [VERIFIED: .../glue-functions/safe_checks.md in the same repo] This closes the ASSUMPTION left in note 08 about the category list.
- Port scanning and service detection are themselves built-in plugins (`plugin_run_synscan`, `plugin_run_openvas_tcp_scanner`, `plugin_run_find_service`). [VERIFIED: directory doc/manual/nasl/built-in-functions/built-in-plugins]
- Scheduler inputs are declared per script: `script_dependencies`, `script_require_keys`, `script_mandatory_keys`, `script_exclude_keys`, `script_require_ports`, `script_require_udp_ports`, `script_timeout`. [VERIFIED: same script_category.md, SEE ALSO list] Scanner preferences that shape execution: `optimize_test` ("VTs will only be started if specific prerequisites are met"), `non_simult_ports`, `max_sysload`, `min_free_mem`, `plugins_timeout`, `time_between_request`, `safe_checks`. [VERIFIED: https://docs.greenbone.net/GSM-Manual/gos-25.0/en/scanning.html]
- The knowledge base has a sharp edge: reading a multi-valued key forks the interpreter. "Since the key "foo" has more than a single entry in the knowledge base, the call to get_kb_item will implicitly perform forking", and none of the fork ordering "should be relied upon". [VERIFIED: https://github.com/greenbone/openvas-scanner/blob/main/rust/doc/forking.md] This is a 25 year old implicit control-flow rule that every check author, human or model, has to know.
- Credential handling: Nessus integrates with external vaults at scan time. The host credential page documents CyberArk, HashiCorp Vault, Delinea Secret Server, Thycotic, Lieberman, Centrify, Arcon, WALLIX Bastion, Senhasegura and QiAnXin. [VERIFIED: https://docs.tenable.com/nessus/Content/Host.htm] A competitor needs the same "fetch secret just in time, never store" path. [INFERENCE]
- Service identification data: nmap-service-probes holds 188 `Probe` lines and 12,172 `match` or `softmatch` lines. [VERIFIED: count at nmap commit 690fc63] It cannot be reused in a closed product without a commercial licence (finding 9).
- Result models seen in the wild: Nuclei `ResultEvent` carries `template-id`, `matcher-name`, `extracted-results`, `request`, `response`, `curl-command`, `matched-at`, `matcher-status`. [VERIFIED: https://github.com/projectdiscovery/nuclei/blob/dev/pkg/output/output.go] Rapid7 findings carry a `proof` string and a `status` enum. [VERIFIED: https://www.elastic.co/docs/reference/integrations/rapid7_insightvm] Notus returns `oid` plus `message` per hit. [VERIFIED: rust/examples/notus.nasl] NSE returns a `vulns` table with a `state`. [VERIFIED: nselib/vulns.lua]

### 3. Detection content languages compared

Legend: V+C means "can one check combine a version fact with a configuration fact".

| Language | Paradigm, where it runs | V+C | Execution safety | Machine authoring and validation | Tests | Licence (engine, content) |
|---|---|---|---|---|---|---|
| NASL, Tenable | Imperative script on the scanner or agent, KB driven | Yes, anything | Trusted code, signed or compiled `.nbin` | No public grammar or toolchain | Internal only | Proprietary (note 08) |
| NASL, Greenbone | Same language family, C interpreter plus a Rust rewrite | Yes | Has `pread` ("runs a command on the host system"), `file_write`, `unlink`, raw packet forgery | Grammar and built-in docs are public, `openvas-nasl-lint`, `scannerctl` | No per-VT fixture convention seen | Engine GPL-2.0 overall, Rust crate GPL-2.0-or-later. Feed licence is per file (Notus test files say GPL-2.0-only, real VT files not checked here) |
| Nuclei YAML | Declarative request and matcher templates, plus `javascript:` and `code:` escape hatches | Remote-observable config only, or local via `code:` on the scanner host itself | Declarative part is data, although target responses could inject DSL expressions (two 2026 CVEs, environment variable exposure only with the non-default `-env-vars`). JS and code parts have a longer CVE history (below) | JSON schema in repo, `-validate` flag, ECDSA signing (mandatory for `code:`, and for `javascript:` since v3.11.0) | No fixtures shipped with templates | MIT, MIT |
| OVAL | Declarative XML: definition, criteria, test, object, state, variable | Yes, first class (sample 3) | Data only. Cost depends on probes | XSD plus Schematron. Verbose, ID cross references | None in the language or in CIS OVALRepo. ComplianceAsCode does have one: `tests/*.pass.sh` and `*.fail.sh` scenarios per rule, run on VMs or containers | US Government permissive notice licence. Interpreter OpenSCAP is LGPL-2.1 |
| Nmap NSE | Lua 5.4 scripts with port or host rules | Yes, by hand (sample 4) | "Scripts are not run in a sandbox" | Plain Lua, no schema | None | NPSL 0.95, copyleft with a broad derivative-work clause |
| Rapid7 check XML | Declarative `.vck` tests bound to a `.xml` descriptor | Yes within its test vocabulary, with `<and>` and `<or>` | Data only | XSD shipped in product | Not documented | Proprietary |
| osquery SQL | SQL over virtual tables on the endpoint | Yes: JOIN package tables with config tables, `version_compare()` | Read oriented, watchdog capped | SQL is easy to generate and to parse. Table schemas are machine readable | Run against fixture hosts | Apache-2.0 OR GPL-2.0-only |
| Wazuh SCA YAML | Declarative rules with a one-line micro syntax (`f:`, `c:`, `r:`, `p:`, `d:`) | Weak: config yes, version compare is not a feature | `c:` rules execute commands on the endpoint | YAML plus regex strings, hard to lint semantically | None | GPL-2.0 for policies and agent. Wazuh 5 engine is AGPL-3.0-or-later |
| InSpec | Ruby DSL over a resource library, local or over SSH and WinRM | Yes | Full Ruby, arbitrary code | `inspec check`, but Ruby is open ended | Possible, not conventional | Source Apache-2.0. Packaged builds under the Progress Chef EULA |
| Rego | Datalog-inspired rules over a JSON document | Yes if facts are in the input | No I/O unless host built-ins allow it | Strong: parser, type checker, `opa test`, Regal linter | Yes, first class | Apache-2.0 (OPA). trivy-checks MIT |
| CEL | Single expressions over typed inputs | Yes if facts and a version function are supplied | Strongest of the set: mutation free and not Turing-complete. "Linear time" holds only without nested or chained macros, so a cost limit is still required (see below) | Strong: type check at compile time, static cost estimate | Table tests by the host | Apache-2.0 |
| Notus JSON | Pure advisory data: package, fixed version or range | No | Data only | Trivial, JSON schema | Golden files | GPL-2.0-only per the file header in the test feed. Notus scanner AGPL-3.0, Rust port GPL-2.0-or-later |
| Trivy and Grype DB rows | Pure advisory data in bbolt or SQLite | Limited qualifiers only | Data only | Trivial | Golden files | Apache-2.0 |

Per-language evidence:

- Greenbone NASL: the repo states the Rust project aims "to replace the current scanner stack (openvas-scanner, ospd-openvas, notus-scanner)" but "The current openvasd implementation does not use and internal rust scanner yet, but still uses the c implementation". [VERIFIED: https://github.com/greenbone/openvas-scanner/blob/main/rust/README.md at commit 5970c5a, project version 23.54.2 in CMakeLists.txt] Licences: "The effective license of the modules as a whole is the GNU General Public License Version 2", `license = "GPL-2.0-or-later"` in rust/Cargo.toml, and example scripts carry `GPL-2.0-or-later WITH x11vnc-openssl-exception`. [VERIFIED: license-details.md, rust/Cargo.toml, rust/examples/*.nasl] Unsafe built-ins exist as a documented family: `pread`, `fread`, `fwrite`, `file_open`, `file_write`, `unlink`, `find_in_path`, `get_tmp_dir`. [VERIFIED: doc/manual/nasl/built-in-functions/unsafe/]
- Nuclei: 14,924 `.yaml` files in nuclei-templates today (plus 44 `.yml` files, mostly CI and profiles). Files per top-level directory: http 12,471 (all file types; 12,465 of them `.yaml`), cloud 671, file 448, network 333, code 306, dast 252, workflows 207, javascript 143. 4,937 files sit under http/cves, 853 of them for 2026. 717 templates carry the `intrusive` tag. [VERIFIED: ls-tree and TEMPLATES-STATS.md at commit 0ccb2e1, recounted by the verification pass] The signing documentation says "Template signing is optional for all protocols except code. Unsigned code templates are disabled". [VERIFIED: https://docs.projectdiscovery.io/templates/reference/template-signing] That page is behind the engine. Since v3.11.0 Nuclei also requires signatures for JavaScript templates: the advisory for CVE-2026-76819 says "Nuclei v3.11.0 adds a separate signing requirement for JavaScript templates as additional defense in depth", and the loader at commit 464f8b0 skips them with the message "javascript templates expose Go-backed modules, so only signed ones are loaded". The latest tag is v3.11.1. [VERIFIED by the verification pass: https://api.osv.dev/v1/vulns/GHSA-vxg7-f2jj-jmqm, pkg/catalog/loader/loader.go, git ls-remote tags] The code protocol "enables the execution of external code on the host operating system" where Nuclei runs, with engines such as sh, bash, python3, pwsh. [VERIFIED: https://docs.projectdiscovery.io/templates/protocols/code]
- Nuclei's escape hatches are a live attack surface on the scanner. CVE-2024-27920 (unsigned code templates executed through workflows, fixed 3.2.0), CVE-2024-43405 (signature verification bypass, fixed 3.3.2), and CVE-2026-76819: "A vulnerability in the Goja JavaScript engine used by Nuclei's javascript: protocol allows arbitrary native code execution on the scanner host when running untrusted JavaScript templates ... unsigned JavaScript templates run by default", affected 3.0.0 up to the fix in 3.10.0, published 2026-09-22. [VERIFIED: https://api.osv.dev/v1/vulns/GHSA-w5wx-6g2r-r78q, /GHSA-7h5p-mmpp-hgmm, /GHSA-vxg7-f2jj-jmqm] The three CVEs above are not the whole record. OSV lists ten distinct GHSA advisories for the Go package `github.com/projectdiscovery/nuclei/v3`. The other seven: CVE-2024-40641 (a second way to run an unsigned code template through `-w`, without `-code`, fixed 3.3.0), CVE-2026-41646 (local file read through the JS `require()` loader, fixed 3.8.0), CVE-2026-41645 (a malicious target server can inject DSL expressions through response data reused by multi-step templates, which exposes scanner environment variables when the non-default `-env-vars` option is on, fixed 3.8.0), and four more published 2026-09-22 and fixed in 3.10.0: CVE-2026-76802 (unsigned `code:` templates execute through the `-dast` loader branch, which skipped the signature check), CVE-2026-76803 (local file read through the JS MySQL client), CVE-2026-76804 (local file read through a workflow file-protocol gate bypass) and CVE-2026-76805 (incomplete fix of CVE-2026-41645). So the signature or unsigned-code gate was bypassed four times (CVE-2024-27920, CVE-2024-40641, CVE-2024-43405, CVE-2026-76802), and twice the attacker was a malicious scan target, not a malicious template (CVE-2026-41645 and CVE-2026-76805, both limited to scans run with `-env-vars`). [VERIFIED by the verification pass: POST https://api.osv.dev/v1/query with package `github.com/projectdiscovery/nuclei/v3`, ecosystem Go] The repository's own generated security summary lists further 2026 fixes in the JS libraries (sandbox escapes, local file read, SSRF). [VERIFIED as repository content: https://github.com/projectdiscovery/nuclei/blob/dev/SECURITY_CONTEXT.md]
- OVAL: current release is 5.12.3 dated 06/05/2026, aligned to SCAP 1.4. "OVAL 6.0.x development is now on hold, pending future discussions with NIST on SCAP 3.0." [VERIFIED: https://github.com/OVAL-Community/OVAL/blob/master/README.md] The language is maintained by Naval Information Warfare Center Atlantic under a US Government licence that grants a "non-exclusive, royalty-free, worldwide license to use, modify, and/or reproduce the software for any lawful purpose" with a notice requirement. [VERIFIED: terms-of-use.rst in the same repo] Test types per platform schema, which is effectively OVAL's fact catalogue: windows 50, macos 27, unix 18, independent 17, ios 17, linux 16, iosxe 14, asa 11, aws 5, junos 4, panos 2. [VERIFIED: grep of `*_test` elements in oval-schemas/*-definitions-schema.xsd]
- OVAL content supply is drying up for cross-platform and configuration-aware content, though not for Linux distribution package feeds (see the scope correction at the end of this item). CIS OVALRepo holds 20,270 vulnerability, 12,022 patch, 4,402 inventory and 70 compliance definitions, and its last commit is 2023-04-21. [VERIFIED: clone of https://github.com/CISecurity/OVALRepo at 5546ec1] Red Hat moved OVAL v2 "into maintenance mode", will not publish it "for future RHEL releases, 10 and onward", and tells "customers and scanning vendors" to use CSAF and VEX. [VERIFIED: https://access.redhat.com/security/oval-v2-deprecation-announcement] Scope of "drying up", corrected by the verification pass: what has stopped is the cross-platform, configuration-aware vulnerability content (CIS OVALRepo) and Red Hat's commitment beyond RHEL 9. Package-level Linux distribution OVAL is still published. Files fetched today carry these Last-Modified dates: Ubuntu `com.ubuntu.noble.cve.oval.xml.bz2` 2026-12-23, SUSE `suse.linux.enterprise.server.15-patch.xml.bz2` 2026-12-24, Debian `oval-definitions-bookworm.xml.bz2` 2026-12-24, and Red Hat's own `RHEL9/rhel-9.oval.xml.bz2` 2026-12-24, while the Red Hat index lists only `RHEL5/` to `RHEL9/` and has no RHEL 10 directory. [VERIFIED by the verification pass: directory listing of https://security.access.redhat.com/data/oval/v2/ and HEAD requests to security-metadata.canonical.com/oval/, ftp.suse.com/pub/projects/security/oval/, www.debian.org/security/oval/ and security.access.redhat.com/data/oval/v2/. Note 05 covers these feeds in detail] Those distribution feeds are package tests with only coarse extra conditions (note 05 found module stream enabled, running kernel and kpatch criteria in the RHEL 9 stream and no directive-level conditions), so they do not supply service configuration preconditions. [INFERENCE: taken from note 05, not re-derived here] OVAL remains a good design reference, a usable version-data input for several Linux distributions, and a poor source of configuration-aware vulnerability content. [INFERENCE]
- NSE: 619 scripts and 133 libraries. 50 scripts have "vuln" in the name and none is named for a CVE newer than 2017. [VERIFIED: ls-tree at nmap commit 690fc63] "Scripts are not run in a sandbox". [VERIFIED: https://nmap.org/book/nse-usage.html]
- Rapid7: a check is "a file ending in the .vck extension containing multiple tests, which are compiled at runtime", bound by id to a descriptor `.xml`. `scope` is `endpoint` for a port or service and `node` for the whole system. Documented test elements include `NetworkService` with `Product` and `version` ranges (the `<high>` bound is exclusive), `HTTPCheck`, `FTPCheck`, `TCPStatusCheck`, `WindowsRegistry`, `WindowsFileVersion`, `WindowsFileExists`, `InstalledSoftware`, `ActiveXControlInstalled`, combined with `<and>` and `<or>`. Custom checks "do not travel upstream to the Command Platform". [VERIFIED: https://docs.rapid7.com/insightvm/writing-vulnerability-checks/ and https://docs.rapid7.com/insightvm/common-vulnerability-check-examples/] Rapid7 is the clearest commercial example of declarative checks over fingerprint facts. [INFERENCE] That the product ships `vulnerability-check.xsd` and `vulnerability-descriptor.xsd` for validation comes from a search-result summary of a Rapid7 blog post and was not fetched. [INFERENCE]
- osquery: 307 table specs. Config-bearing tables include `sshd_config` (keyword, argument, match, path), `augeas` (node, value, label, path), `registry` (key, path, name, type, data, mtime). [VERIFIED: specs/ at commit f7ff4d1] `version_compare(LEFT_VERSION, RIGHT_VERSION, COMPARE_FLAVOR)` supports `ARCH`, `DPKG`, `RHEL` and semantic versioning. [VERIFIED: docs/wiki/introduction/sql.md] The worker watchdog defaults are 200 MB memory and 10 percent CPU utilisation (100 MB and 5 percent in restrictive mode). [VERIFIED: osquery/core/watcher.cpp, `kWatchdogLimits`]
- Wazuh: SCA policy headers state GPL version 2. The repository LICENSE now says the engine under src/engine is "licensed under the GNU Affero General Public License, version 3 or (at your option) any later version". [VERIFIED: ruleset/sca/applications/cis_apache_24.yml and LICENSE at commit 80fe1c3, VERSION.json 5.1.0 alpha0] The same LICENSE file names a third tier: the shared libraries the engine links with the manager and agent (`src/shared_modules/utils/`, `content_manager/`, `indexer_client/` and others) are dual-licensed "GPL-2.0-only OR AGPL-3.0-or-later", and "Everything else is licensed under the GNU General Public License (version 2)". [VERIFIED by the verification pass: raw LICENSE on main] Vulnerability detection is separate from SCA: "The Wazuh agent uses the Syscollector module to collect endpoint inventory", matched centrally against Wazuh CTI. [VERIFIED: https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html]
- InSpec: "All currently supported versions of Chef InSpec (5.0 and later) require accepting the EULA to use", while "Source code obtained from the Chef GitHub repository is made available under Apache-2.0". 143 files in lib/inspec/resources. [VERIFIED: https://github.com/inspec/inspec/blob/main/README.md at c581095]
- Rego: "Rego was inspired by Datalog" and "is declarative so policy authors can focus on what queries should return". [VERIFIED: https://www.openpolicyagent.org/docs/latest/policy-language/] trivy-checks ships 1,103 `.rego` files under `checks/`, of which 540 are `_test.rego` and 563 are not, so roughly one test file per check (repository-wide the counts are 1,152 and 558, the rest being `lib/`, `examples/` and `.regal/`). [VERIFIED: ls-tree of https://github.com/aquasecurity/trivy-checks at ca456ba, recounted by the verification pass]
- CEL: "CEL evaluates in linear time, is mutation free, and not Turing-complete." [VERIFIED: https://github.com/google/cel-spec/blob/master/README.md] "CEL was designed specifically to be safe for executing user code." [VERIFIED: https://cel.dev/overview/cel-overview] Kubernetes adds a deterministic cost model: "Cost units are independent of system load and hardware. Cost units are also deterministic". [VERIFIED: https://kubernetes.io/docs/reference/using-api/cel/] Caveat added by the verification pass: the "linear time" line is a statement of design philosophy in the README, not a bound that holds for every expression. The CEL language definition says "Macros can take considerably more time and space than other constructs, and can lead to exponential behavior when nested or chained", gives nested `all()` and chained `map()` examples that are exponential in time (and space for `map`), and concludes "The macros other than `has()` are the only avenue for exponential behavior. This can be curtailed by the implementation allowing applications to set limits on the recursion or chaining of macros, or disable them entirely." [VERIFIED: https://github.com/google/cel-spec/blob/master/doc/langdef.md, section "Macro Performance" and "Performance Limits"] So the language rules out unbounded loops but not expensive expressions: the content pipeline has to enforce a static cost budget and a comprehension nesting limit, which is what the Kubernetes cost model is for. [INFERENCE from the two quoted passages]
- Notus: "A comparison of installed software on a host against a list of known vulnerable software is done instead of running a VT script for each LSC." [VERIFIED: https://greenbone.github.io/docs/latest/background.html] Greenbone moved package checks from per-check scripts to data for performance. Notus has no field for a configuration condition (sample 7).
- Trivy DB: schema version 2, bbolt, "built every 6 hours", shipped as an OCI artifact `ghcr.io/aquasecurity/trivy-db:2`. [VERIFIED: https://github.com/aquasecurity/trivy-db/blob/main/README.md and pkg/db/db.go at 1d10bfc] Grype DB: SQLite `vulnerability.db`, schema v6.1.11, latest build 2026-12-24T06:22:58Z. [VERIFIED: https://grype.anchore.io/databases/v6/latest.json and grype/db/v6/db.go] Grype rows have a small "qualifier" mechanism: `rpm_modularity`, `platform_cpes`, `architecture`, and `go_imports`, where "packages carrying binary symbol evidence only match if at least one of the listed symbols is present in the binary". [VERIFIED: https://github.com/anchore/grype/blob/main/grype/db/v6/blobs.go] That is the nearest thing to a condition in the SBOM world, and it is about reachability, not configuration.
- Tsunami (Google) deserves a place on the list although the task did not name it: 131 "templated" detectors written as protobuf text, each with a sibling `_test.textproto` that mocks the HTTP server and callback server and asserts `expect_vulnerability: true` or `false`. [VERIFIED: https://github.com/google/tsunami-security-scanner-plugins at 1f8f968, Apache-2.0] It is the only open content set found where every declarative check ships with a hermetic test file. Recount by the verification pass: 262 `.textproto` files under `templated/templateddetector/plugins`, 131 detectors and 131 `_test` siblings with no detector missing one and no orphan test (90 cve, 39 exposedui, 1 credentials, 1 example). All 131 test files declare a `mock_http_server`. 129 assert both `expect_vulnerability: true` and `false`. The two exceptions are `cve/2023/Adobe_ColdFusion_CVE_2023_26360_test.textproto` (positive cases only) and the example plugin (negative only), so "positive and negative" is the convention, not something the repository enforces. [VERIFIED: sparse checkout at 1f8f968]
- Absence of per-check tests elsewhere, checked by the verification pass against file trees: nuclei-templates at 0ccb2e1 has no path matching `_test.`, `/test/`, `/tests/`, `fixture` or `testdata`. Nmap at 690fc63 has only `scripts/unittest.nse` and `nselib/unittest.lua`, which run library unit tests, not per-script tests. CIS OVALRepo has definitions, tests (OVAL test elements), objects, states and variables but no test scenarios. Wazuh at 80fe1c3 has C++ unit tests for the SCA rule evaluators (`src/wazuh_modules/sca/sca_impl/tests/`) and CI integration workflows, but nothing per policy file among the 72 YAML files under `ruleset/sca/`. [VERIFIED: git ls-tree of each repository]
- Counter-example the first pass missed: ComplianceAsCode/content, which this note lists as reusable, does have a per-rule test convention for OVAL-backed rules. At commit d03edcc (2026-12-18) there are 2,613 rule directories (`rule.yml`), and 760 of them hold `tests/*.pass.sh` or `*.fail.sh` scenarios (1,653 pass and 2,131 fail scripts). A further 44 shared check templates under `shared/templates/` carry scenarios too, which rules built from a template inherit, for repository totals of 1,784 pass and 2,332 fail scripts. Its test guide says "Use Automatus to define various scenarios that can test your scanning and remediation code. Ensure that OVAL evaluates as expected under those scenarios" and that "Automatus provisions systems according to test scenarios using VMs or containers". [VERIFIED: git ls-tree of https://github.com/ComplianceAsCode/content and tests/README.md] These are system-level fixtures (a script puts a VM or container into a compliant or non-compliant state). That is the pattern to copy for local and configuration checks, where Tsunami's HTTP mocks do not apply. [INFERENCE] Direct coverage is partial: 760 of 2,613 rule directories, about 29 percent, before counting template inheritance, which was not measured.
- Table cells not covered by a citation above are recalled, not fetched: the `inspec check` and `opa test` commands, and osquery tables being read oriented. [ASSUMPTION]

### 4. Facts plus declarative rules versus imperative scripts

- The direction of travel across vendors is from scripts to data for anything version based: Greenbone Notus, Tenable's Inventory feed (note 08), Qualys agent snapshots, Microsoft and AWS agentless, Fleet, Wazuh, Trivy and Grype all collect inventory once and match centrally or from one table. [INFERENCE: synthesis of the per-product facts cited in findings 1 and 3. The Tenable Inventory feed item comes from note 08]
- What all of those give up is the configuration condition. Fleet says so explicitly (finding 1). Notus and the SBOM databases have no place to put one. [INFERENCE: from the Fleet statement and the Notus, Trivy and Grype schemas shown in samples 10 and 11]
- OVAL and Rapid7 show that configuration conditions can be data too, provided the engine has a collector for the fact. The OVAL sample below expresses "web UI enabled AND version affected" on IOS XE with no code. Tenable does the same thing inside NASL with a shared library of named workaround predicates (note 08, finding 5a). [INFERENCE: the OVAL and Rapid7 parts rest on samples 3 and 5, the Tenable part is taken from note 08]
- The real cost of the split design is the fact schema. OVAL needed 50 Windows test types and 14 for IOS XE alone. A check that needs a fact no collector produces cannot be written until the engine ships a new collector, which is a binary release, not a content release. [INFERENCE from the schema counts]
- Imperative scripts avoid that wait but make every check a program that can hang, crash a target, or attack the scanner. Nuclei's JS history and NASL's `pread` are the concrete evidence. [INFERENCE: from the OSV advisories and the `pread` documentation cited in finding 3]
- For an AI-authored pipeline the difference is decisive: a declarative rule can be type checked against the fact schema, cost bounded, diffed, replayed against stored fact snapshots from real fleets, and proven unable to perform I/O. A script can only be reviewed and sandboxed. [INFERENCE]
- A split design also answers the call-home question in both directions: signed content flows down to offline scanners that evaluate locally, or facts flow up and are re-evaluated centrally whenever content changes, with no rescan (the Qualys pattern). [INFERENCE from the Qualys delta model]

### 5. Sandboxing options for the part that cannot be declarative

| Option | Guarantee | Gap |
|---|---|---|
| CEL | Not Turing-complete, no mutation, static cost estimate [VERIFIED above] | Expressions only. No loops over protocol exchanges, so no probes. Nested or chained macros can be exponential per the language definition, so the host must set a cost limit and cap comprehension nesting [VERIFIED above] |
| Rego | Declarative, no side effects in the language | Host must restrict I/O built-ins such as `http.send`. [ASSUMPTION: capability restriction recalled, only the existence of `http.send` was seen in OPA's security doc] |
| Starlark | "Deterministic evaluation", "Hermetic execution. Execution cannot access the file system, network", and "Execution is finite. The language does not allow recursion or unbounded loops." [VERIFIED: https://github.com/bazelbuild/starlark/blob/master/README.md and spec.md] | Host functions are the whole attack surface. Step limits still needed for large loops |
| WebAssembly (Wasmtime) | "All interaction with the outside world is done through imports and exports. There is no raw access to system calls", memory isolation, guard regions [VERIFIED: https://github.com/bytecodealliance/wasmtime/blob/main/docs/security.md] | Heavier toolchain. Fuel or epoch limits must be configured by the host [ASSUMPTION] |
| Embedded Lua or JavaScript | None by default. NSE is unsandboxed and Nuclei's Goja has had a native code execution CVE [VERIFIED above] | Sandbox quality depends on the interpreter's memory safety |

Licences: cel-go Apache-2.0, OPA Apache-2.0, starlark-go BSD-3-Clause style, starlark-rust Apache-2.0, Wasmtime Apache-2.0 with LLVM exception, gopher-lua MIT, mlua MIT, Extism BSD style. [VERIFIED: LICENSE files fetched from raw.githubusercontent.com]

### 6. Confidence modelling

- Greenbone Quality of Detection is a per-check static label mapped to a percentage: exploit 100, remote_vul 99, remote_app 98, package 97, registry 97, remote_active 95, remote_banner 80, executable_version 80, default for legacy results 75, remote_analysis 70, remote_probe 50, remote_banner_unreliable 30, executable_version_unreliable 30, package_unreliable 30, general_note 1. "The lowest QoD that could apply is always used", and "By default, only results that were detected by VTs with a QoD of 70 % or higher are displayed." [VERIFIED: https://docs.greenbone.net/GSM-Manual/gos-25.0/en/reports.html]
- Qualys: "Potential Vulnerabilities include vulnerabilities that cannot be fully verified. In these cases, at least one necessary condition for the vulnerability is detected." Authenticated and agent results can still be potential: "These often include vulnerabilities where we don't have any mechanism to detect if the patch/workaround is applied or not." Half red, half yellow QIDs are confirmed or potential depending on what the scan could see. [VERIFIED: https://docs.qualys.com/en/vm/latest/knowledgebase/severity_levels.htm] So in Qualys the same check yields a different confidence depending on evidence available at run time.
- Tenable: three report accuracy levels ("Avoid potential false alarms", default, "Show potential false alarms"). [VERIFIED: https://docs.tenable.com/nessus/Content/AssessmentSettings.htm] 4,492 Nessus plugins carry `potential_vulnerability:true` today. [VERIFIED: https://www.tenable.com/plugins/api/v1/search?q=sensor:nessus%20AND%20potential_vulnerability:true] Note 08 shows these are hidden unless the user opts in. The internal NASL variable name is not public. [ASSUMPTION: `report_paranoia`, recalled]
- Rapid7 encodes the method in the finding status: `VULNERABLE_EXPL`, `VULNERABLE_VERS`, `VULNERABLE_POTENTIAL`, plus `SKIPPED_DOS`, `SKIPPED_VERS`, `NOT_VULNERABLE`, `UNKNOWN`. [VERIFIED as enum values: https://www.elastic.co/docs/reference/integrations/rapid7_insightvm. Rapid7's own definitions were not found]
- NSE: `LIKELY_VULN`, `NOT_VULN`, `VULN`, `DoS`, `EXPLOIT`, `UNKNOWN` ("unable to test"). [VERIFIED: nselib/vulns.lua]
- Nuclei has no confidence field, only `metadata.verified: true` on the template. [VERIFIED: sample templates]
- Design consequence: confidence should be computed per finding from which facts were actually observed (version from package database versus banner, each precondition evaluated true, false or unknown), not stamped per check. Unknown preconditions should downgrade to "potential" with the missing fact named. [INFERENCE: combines the Qualys run-time model with QoD's method ladder]

### 7. Scale and performance

- Network side: per-host and per-scan concurrency caps are the main controls (Nessus 5 checks per host and 30 hosts, the Greenbone "maxchecks" and "maxhosts" values, plus `max_sysload` and `min_free_mem` back-pressure). [VERIFIED above] Stateless SYN scanners set the upper bound for discovery: masscan claims the whole Internet "in under 5 minutes, transmitting 10 million packets per second", ZMap "under 45 minutes" on gigabit. [VERIFIED as project claims: README files of robertdavidgraham/masscan and zmap/zmap] Enterprise scanning is limited by target fragility and firewalls, not by packet rate. [INFERENCE]
- A check that needs one fact should never trigger its own collection. KB style caching (collect once, many checks read) is why about 93.1 percent of Nessus plugins can be local checks. [CORRECTED in reconciliation pass: this said 94.6 percent. Note 08 revised its own figure: 353,444 of 379,495 Nessus-sensor plugins carry `plugin_type: local`, which is 93.1 percent. The 94.6 percent came from subtracting the remote, combined, settings and summary counts from the total, which silently added 5,695 legacy plugins that have no `plugin_type` at all. 94.6 percent is at most an upper bound if every untyped plugin is assumed to be local.] [INFERENCE: the causal reading. The share is from note 08 and from the count files its verification pass saved; tenable.com was not queried again in the reconciliation pass because its site terms bar automated data gathering]
- Agent side: osquery's watchdog (200 MB, 10 percent CPU) is the reference for "do no harm" budgets. [VERIFIED above] Qualys keeps uploads to "a few kilobytes" per delta. [VERIFIED above] Fleet's published AWS sizing reaches 25 Fargate tasks plus a 3 node Aurora cluster (db.r6g.2xlarge) for "Up to 100000 hosts", with further tiers for 150,000 (40 tasks, db.r6g.4xlarge) and 300,000 hosts (70 tasks, db.r6g.8xlarge), and recommends running vulnerability processing as a separate job because it "requires considerably more resources than just running the Fleet server alone". [VERIFIED: docs/Deploy/Reference-Architectures.md and articles/vulnerability-processing.md in fleetdm/fleet]
- Central evaluation scales with (hosts times changed content) and edge evaluation scales with (content size shipped to each sensor). Nessus ships roughly 380,000 plugins to every scanner (count from note 08). Data-only advisories compress far better than scripts. [INFERENCE]

### 8. Shortlist of viable architectures

Architecture A, recommended core: typed fact graph plus declarative rules.
- Collectors (agent, SSH and WinRM and SNMP credentialed, cloud snapshot, API connectors) emit one normalised fact model: packages, binaries with versions, services and listeners, parsed config key and value trees, registry values, device running-config lines, cloud resource settings.
- Content is signed data in three layers: advisory rows for version matching (Notus or Grype shaped), CEL preconditions over facts for "is the vulnerable feature enabled", and metadata.
- Evaluation is the same library on the scanner (offline) and in the cloud (replay on stored facts).
- Why: every incumbent already moved version logic to data, OVAL and Rapid7 prove config conditions fit the same mould, and it is the only shape where AI-authored content can be mechanically validated. Risk: breadth of collectors and config parsers is the long pole. [INFERENCE]

Architecture B, pragmatic companion for remote checks: declarative probe templates.
- A Nuclei or Tsunami shaped request and matcher DSL for unauthenticated checks, with mandatory paired mock tests (Tsunami pattern) and with no general-purpose script or host command execution.
- The Nuclei engine and its 14.9k templates are MIT and could bootstrap coverage, but the `javascript:` and `code:` protocols should be disabled or replaced by a sandboxed runtime given the CVE record (ten advisories, four of them bypasses of the signing or unsigned-code gate). Pin to v3.11.0 or later, where unsigned JavaScript templates are no longer loaded, and treat the `-env-vars`, `-dast`, `-file` and workflow paths as attack surface as well, since the 2026 advisories were in those paths. [INFERENCE: recommendation. The licence and CVE facts are cited in findings 3 and 9]

Architecture C, escape hatch only: sandboxed imperative plugins with a KB.
- A small number of checks need binary protocol state machines (SMB, RDP, proprietary management protocols). Run those as WebAssembly or Starlark modules with a narrow, capability-scoped host API (connect to the target under test only, read facts, emit facts), fuel limits, and a declared safety category modelled on NASL's `ACT_*` ladder.
- Building the whole product this way (the Nessus and OpenVAS model) maximises expressiveness but makes AI validation weakest and scanner-side risk highest. Reusing openvas-scanner for it would bind the product to GPL-2.0. [INFERENCE]

Recommended combination: A for all local and inventory-based detection, B for remote detection, C capped to a reviewed minority. Confidence is computed from evidence as in finding 6.

### 9. Reusable open-source components and licences

All licences below were read from the LICENSE or COPYING file today unless noted.

| Component | Use | Licence | Commercial reuse note |
|---|---|---|---|
| Nmap (engine, NSE, nmap-service-probes, nmap-os-db) | Discovery, service ID | NPSL 0.95 | Section 3 treats as derivative any software that "Reads or includes Covered Software data files, such as nmap-os-db or nmap-service-probes" or "Is designed specifically to execute Covered Software and parse the results". The licence points companies to "Nmap OEM". Not usable in a closed product without that. [VERIFIED: nmap LICENSE] |
| masscan | Fast SYN scan | AGPL-3.0 | Avoid embedding |
| ZMap, ZGrab2 | Fast scan, banner grab | Apache-2.0 (ZGrab2 with some forked Go files under their own terms) | Usable |
| naabu, httpx, nuclei, nuclei-templates | Port scan, HTTP probe, template engine, content | MIT | Usable, see JS and code caveat |
| fingerprintx | Service fingerprinting | Apache-2.0 | Usable |
| Recog | Fingerprint regex database | BSD-2-Clause | Usable |
| Tsunami and plugins | Templated detector model with tests | Apache-2.0 | Usable |
| osquery | Endpoint fact collector | Apache-2.0 OR GPL-2.0-only | Usable under Apache |
| Fleet | osquery fleet server, vuln matching | MIT outside `ee/` | Core usable, `ee/` is not |
| OSV-SCALIBR | Filesystem and image inventory extraction | Apache-2.0 | Usable |
| Syft, Grype, vunnel | SBOM, matcher, feed ingestion | Apache-2.0 | Usable |
| Trivy, trivy-db, trivy-checks | Image scan, DB, Rego checks | Apache-2.0, Apache-2.0, MIT | Usable |
| OPA, cel-go | Rule evaluation | Apache-2.0 | Usable |
| Wasmtime, starlark-go | Sandboxes | Apache-2.0 with LLVM exception, BSD-3-Clause style | Usable |
| OpenSCAP | OVAL and XCCDF interpreter | LGPL-2.1 | Dynamic linking or separate process |
| ComplianceAsCode content | Config rules and OVAL | BSD-3-Clause | Usable |
| CISA ScubaGear | M365 Rego baselines | CC0 1.0 | Usable |
| Prowler, OWASP Nettacker | Cloud posture, scanner | Apache-2.0 | Usable |
| openvas-scanner, gvmd, notus-scanner | Reference only | GPL-2.0, AGPL-3.0, AGPL-3.0 | Do not embed |
| Wazuh | Reference only | GPL-2.0 and AGPL-3.0-or-later engine | Do not embed |
| Vuls | Reference only | GPL-3.0 | Do not embed |
| Steampipe | Reference only | AGPL-3.0 | Do not embed |
| cnspec, cnquery (Mondoo) | Reference only | BUSL 1.1, change licence MPL 2.0 after four years | Additional Use Grant excludes "an offering that is competitive with any of Mondoo's products" |
| InSpec | Reference only | Apache-2.0 source, EULA on packages | Avoid official builds |

## Source catalog

| Name | URL | Format | Access | Licence | Cadence seen | Covers | Gaps and gotchas |
|---|---|---|---|---|---|---|---|
| openvas-scanner | https://github.com/greenbone/openvas-scanner | C, Rust, Markdown | git clone, commit 5970c5a (2026-12-23) | GPL-2.0 | Daily commits | NASL grammar and built-ins, Notus formats, openvasd | Real feed VTs are not in this repo |
| nuclei | https://github.com/projectdiscovery/nuclei | Go | git clone, commit 464f8b0 (2026-12-24) | MIT | Daily | Engine, JSON schema, output model | JS and code protocols |
| nuclei-templates | https://github.com/projectdiscovery/nuclei-templates | YAML | git clone, commit 0ccb2e1 (2026-12-24) | MIT | Daily | 14,924 YAML files | No test fixtures |
| nmap | https://github.com/nmap/nmap | C, Lua | git clone, commit 690fc63 (2026-12-21) | NPSL 0.95 | Weekly | NSE, probes | Licence blocks closed reuse |
| OVAL language | https://github.com/OVAL-Community/OVAL | XSD, RST | git clone, commit 2f140ee (2026-06-06) | US Government notice licence | Two releases a year | Schemas 5.12.3 | 6.0 on hold |
| CIS OVALRepo | https://github.com/CISecurity/OVALRepo | XML | git clone, commit 5546ec1 (2023-04-21) | BSD-3-Clause style terms | Stale since 2023 | 36,772 definitions | Not maintained |
| Rapid7 check docs | https://docs.rapid7.com/insightvm/common-vulnerability-check-examples/ | HTML | Public | Proprietary | n/a | `.vck` vocabulary | XSD not public |
| osquery | https://github.com/osquery/osquery | C++, table specs | git clone, commit f7ff4d1 (2026-12-22) | Apache-2.0 OR GPL-2.0-only | Daily | 307 tables | No network device or SaaS tables |
| Fleet | https://github.com/fleetdm/fleet | Go, Markdown, YAML | git clone, commit 76e2c1d (2026-12-24) | MIT plus `ee/` | Daily | Server-side matching, CIS policies | Config-blind matching |
| Wazuh | https://github.com/wazuh/wazuh | C, C++, YAML | git clone, commit 80fe1c3 (2026-12-23) | GPL-2.0 and AGPL-3.0-or-later | Daily | SCA policies | Copyleft |
| trivy-checks | https://github.com/aquasecurity/trivy-checks | Rego | git clone, commit ca456ba (2026-12-24) | MIT | Daily | 1,103 Rego files under `checks/`, 540 of them tests | IaC and cloud only |
| ComplianceAsCode content | https://github.com/ComplianceAsCode/content | YAML, OVAL, Bash, Ansible | git clone (tree only), commit d03edcc (2026-12-18) | BSD-3-Clause | Not measured (last commit 2026-12-18) | 2,613 rules, 760 with pass or fail test scenarios | Compliance rules, not CVE checks. Tests need VMs or containers |
| trivy-db | https://github.com/aquasecurity/trivy-db | Go, bbolt | git clone, commit 1d10bfc (2026-12-21) | Apache-2.0 | DB every 6 hours | Advisory schema | Version only |
| Grype DB | https://grype.anchore.io/databases/v6/latest.json | JSON listing, SQLite | curl, no auth | Apache-2.0 code | Daily build | v6.1.11 | Version only |
| Tsunami plugins | https://github.com/google/tsunami-security-scanner-plugins | textproto, Java, Python | git clone, commit 1f8f968 (2026-12-24) | Apache-2.0 | Daily | 131 templated detectors with tests | Small catalogue, remote only |
| Greenbone manual | https://docs.greenbone.net/GSM-Manual/gos-25.0/en/reports.html | HTML | Public | n/a | Per GOS release | QoD table, scanner preferences | |
| Qualys docs | https://docs.qualys.com/en/vm/latest/knowledgebase/severity_levels.htm | HTML | Public | n/a | Updated December 2026 | Confirmed and potential | |
| OSV API | https://api.osv.dev/v1/vulns/{id} | JSON | curl, no auth | Per source database | Live | Nuclei advisories | |

## Real samples

Sample 1. Greenbone NASL description block (test feed script, GPL-2.0-or-later WITH x11vnc-openssl-exception), rust/examples/feed/nasl/2.nasl, with five metadata lines omitted:

```
if (description)
{
  script_oid("0.0.0.0.0.0.0.0.0.2");
  script_version("2023-02-23T13:33:44+0000");
  script_name("Application Server Detection (HTTP)");
  script_category(ACT_GATHER_INFO);
  script_tag(name:"qod_type", value:"remote_banner");
  script_family("Product detection");
  script_dependencies("1.nasl");
  exit(0);
}
```

Sample 2. Nuclei JavaScript template, configuration-aware and remote: javascript/cves/2023/CVE-2023-48795.yaml (MIT). The verdict is computed from negotiated algorithms, not from the version banner:

```
javascript:
  - pre-condition: |
      isPortOpen(Host,Port);
    code: |
      const m = require("nuclei/ssh");
      const c = m.SSHClient();
      const response = c.ConnectSSHInfoMode(Host, Port);
      ...
      const vuln = ((SupportsChaCha20() || SupportsCbcEtm()) && ! SupportsStrictKex())
```

A version-only Nuclei matcher for contrast, http/cves/2025/CVE-2025-0282.yaml: `dsl: - "compare_versions(vulnerable_version, '< 22.7R2.5')"` combined with a body word matcher under `matchers-condition: and`.

A `code:` template that runs a shell script on the scanner host itself, code/cves/2024/CVE-2024-3094.yaml: `self-contained: true`, `engine: [sh, bash]`, then `ldd $(which sshd) | grep liblzma` and a byte signature `grep`. Every official template ends with a signature line `# digest: 490a0046...:922c6459...`.

Sample 3. OVAL definition combining configuration and version, oval:org.cisecurity:def:6307 (CVE-2019-1742, Cisco IOS XE), from CIS OVALRepo:

```
<criteria operator="AND">
  <criteria operator="OR">
    <criterion comment="HTTP or secure server is configured" test_ref="oval:org.cisecurity:tst:10754" />
    <criterion comment="HTTP or secure server is enabled" test_ref="oval:org.cisecurity:tst:10766" />
  </criteria>
  <criterion comment="IOSXE version is affected" test_ref="oval:org.cisecurity:tst:10695" />
</criteria>
```

with the fact collector and the predicate held separately:

```
<line_object ... id="oval:org.cisecurity:obj:991"><show_subcommand>show running-config</show_subcommand></line_object>
<line_state ... id="oval:org.cisecurity:ste:8487"><config_line operation="pattern match">\n\s*ip\s+http\s+(secure-)?server</config_line></line_state>
<line_state ... id="oval:org.cisecurity:ste:8478"><config_line operation="pattern match">(^|\n)\s*HTTP\s+(secure\s+)?server\s+status:\s+Enabled</config_line></line_state>
```

Detail added by the verification pass after re-reading the six referenced files: the two configuration tests use two different collectors. Test 10754 ("configured") pairs object 991 (`show running-config`) with state 8487. Test 10766 ("enabled") pairs state 8478 with a second object, `oval:org.cisecurity:obj:1570`, whose `show_subcommand` is `show ip http server status`. The version criterion is an `iosxe` `version_test` (test 10695, object 1062, state 8549). So one definition needs three fact collectors on the device: persisted config, runtime status and version. The definition is version 7, status ACCEPTED, submitted 2019-10-10 by a JovalCM contributor. [VERIFIED: raw files under repository/definitions, tests, objects and states in CISecurity/OVALRepo]

Sample 4. NSE doing the same job by hand, scripts/smb-vuln-cve-2017-7494.nse (NPSL). Its own description: "The script does not scan the version numbers by default as the patches released for the mainstream Linux distributions do not change the version numbers", then it checks for writable shares and whether "nt pipe support = no" is applied. `categories = {"vuln","intrusive"}`. States used: `vulns.STATE.LIKELY_VULN`, `VULN`, `NOT_VULN`.

Sample 5. Rapid7 `.vck` (from the public docs, whitespace normalised):

```
<VulnerabilityCheck id="http-apache-excessive-newline-dos" scope="endpoint">
  <NetworkService type="HTTP|HTTPS">
    <Product name="Apache">
      <version><range><low>2.0.0</low><high>2.0.45</high></range></version>
    </Product>
  </NetworkService>
</VulnerabilityCheck>
```

and a registry test: `<WindowsRegistry><registryKey name="HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run" mustNotBePresent="1"><registryValue name="Windows Taskbar Manager"><regex cflags="REG_ICASE">.*</regex></registryValue></registryKey></WindowsRegistry>`.

Sample 6. osquery and Fleet. Table spec: `table_name("sshd_config")` with columns `keyword`, `argument`, `match`, `path`. A Fleet CIS policy (passes when a row is returned): `SELECT 1 FROM security_profile_info WHERE password_history_size >= 24;`. Version function: `version_compare('4:1.1.0', '4:1.1.0-3', 'ARCH')`.

Sample 7. Wazuh SCA rule (cis_apache_24.yml): `condition: none` with `rules: - 'c:$enabled-modules -> r:dav_.+module'`, where `$enabled-modules: httpd -M`. Another: `"f:$main-conf -> !r:^# && r:allowoverride|AllowOverride && r:none|None"`.

Sample 8. InSpec (README): `describe package('telnetd') do it { should_not be_installed } end` and `describe inetd_conf do its("telnet") { should eq nil } end`.

Sample 9. Rego with a two-condition rule (trivy-checks, checks/cloud/aws/ec2/as_enforce_http_token_imds.rego):

```
deny contains res if {
	some config in input.aws.ec2.launchconfigurations
	tokens_is_not_required(config)
	endpoint_is_not_disabled(config)
	res := result.new("Launch configuration does not require IMDS access to require a token", ...)
}
```

Its test: `test.assert_empty(check.deny) with input as inp`. CEL for comparison (Kubernetes docs): `object.spec.replicas <= params.maxReplicas`.

Sample 10. Notus product file and advisory file (rust/data/notus/debian_10.notus, rust/examples/feed/notus/advisories/test.notus), trimmed to one advisory and two fixed_packages entries:

```
{"version": "1.3", "package_type": "deb", "advisories": [{"oid": "1.3.6.1.4.1.25623.1.1.7.2.2023.0988598199100",
  "fixed_packages": [{"name": "grafana", "full_version": "8.5.24", "specifier": ">="},
                     {"name": "grafana", "range": {"start": "9.0.0", "end": "9.2.17"}}]}]}
```

Advisory keys: `oid`, `title`, `creation_date`, `last_modification`, `advisory_id`, `advisory_xref`, `cves`, `summary`, `affected`, `xrefs`, `qod_type` ("package"), `severity` {`origin`, `date`, `cvss_v2`}. A Windows product file uses `"package_type": "msp"` with the build as `name` ("11.0.22631") and the revision as `full_version` ("3447").

Sample 11. Trivy `Advisory` fields: `VulnerabilityID`, `VendorIDs`, `OSes`, `Arches`, `Status`, `Severity`, `FixedVersion`, `AffectedVersion`, `VulnerableVersions`, `PatchedVersions`, `UnaffectedVersions`, `DataSource`, `Custom`. Grype v6 model types include `VulnerabilityHandle`, `AffectedPackageHandle`, `UnaffectedPackageHandle`, `AffectedCPEHandle`, `Package`, `OperatingSystem`, `Blob`, with `PackageBlob` = {`cves`, `qualifiers`, `ranges`}.

Sample 12. Tsunami templated detector and its test (ApacheOfbiz_CVE_2024_32113): `actions: { name: "fingerprint_ofbiz" http_request: { method: GET uri: "/webtools/control/main" response: { expect_all: { conditions: [ { body: {} contains: "OFBiz" } ] } } } }`, and in the test file `tests: { name: "whenOobVulnerable_returnsVuln" expect_vulnerability: true mock_callback_server: { enabled: true has_interaction: true } mock_http_server: { mock_responses: [...] } }`.

## Implications for building the product

Version detection
- Treat it as data, not code: advisory rows keyed by ecosystem, package and distro release, with per-ecosystem version comparators (dpkg, rpm, semver, vendor schemes). Notus, Grype and osquery's `version_compare` flavours show the minimum set.
- Keep the provenance of the version fact (package database, file version, banner) on the fact itself. It drives confidence later.

Configuration-condition detection
- Model each precondition as a boolean expression over typed facts, attached to the advisory row. The OVAL criteria tree is the right shape. CEL is the right carrier: it can be compiled, type checked against the fact schema and cost bounded before shipping. The cost bound is not automatic. Reject expressions over a static cost budget and cap macro nesting in the authoring gate, because the CEL language definition itself documents exponential cases.
- Evaluate with three-valued logic (true, false, unknown). Unknown must name the missing fact and degrade the finding to "potential" instead of dropping or asserting it. This is what Qualys and Tenable do coarsely today.
- Budget for collectors and parsers early: sshd, httpd and nginx, systemd unit state, Windows registry and features, and per-vendor running-config for Cisco, Juniper, Palo Alto and Fortinet. OVAL's per-platform test counts are a realistic first inventory of what is needed.
- Unauthenticated scans can only test configuration that changes wire behaviour. For those, write behaviour probes (Terrapin style) and accept that most feature flags stay unknown without credentials.

Content update pipeline
- Because content is data plus bounded expressions plus declarative probes, it can be signed, diffed, rolled out in stages and rolled back like a database, and it can be evaluated either at the edge or centrally against stored facts. Deployed scanners should never author content and should refuse unsigned content. Nuclei's record shows how hard that is to get right after the fact: four CVEs bypassed its signing or unsigned-code gate between 2024 and 2026, and unsigned JavaScript templates were only blocked in v3.11.0. Signature checks have to sit at one choke point that every loader path goes through (workflows and the DAST loader were the paths that skipped it).
- New fact types require an engine release. Track "checks blocked on a missing collector" as a first-class backlog metric.

AI authoring
- Constrain model output to: advisory rows, CEL preconditions over a published fact schema, and probe templates with mandatory paired positive and negative mock tests (Tsunami pattern). Reject anything that fails schema, type check, cost limit or tests before a human sees it. Enforce the pairing in the gate: even Tsunami has one detector with positive cases only.
- For local and configuration checks the equivalent fixture is a host state, not a mocked server. ComplianceAsCode's `*.pass.sh` and `*.fail.sh` scenarios (a script that puts a container or VM into the vulnerable or the safe state) are the open pattern to copy. In a fact-graph design the cheaper form is a pair of recorded fact snapshots per rule, one that must match and one that must not. [INFERENCE]
- Do not let models emit general scripts for scanner or target execution. Where a binary protocol needs code, route it to the reviewed WebAssembly or Starlark lane with a safety category and a fragile-device exclusion by default.
- Stored fact snapshots from consenting fleets make a regression corpus: every new rule can be replayed to measure how many hosts flip, before release.

## Open questions

1. What fraction of CVEs with a stated configuration precondition can be expressed over a finite fact schema? Needs a measured sample (for example 300 advisories from Cisco, Fortinet, Microsoft and Apache projects) mapped to required facts.
2. Remote Windows collection without an agent: which WMI, WinRM and remote registry client stacks are available under permissive licences and robust enough for production?
3. Network device config parsing: build per-vendor parsers or adopt an existing model (for example Batfish, whose LICENSE file is Apache-2.0 as fetched by the verification pass from raw.githubusercontent.com/batfish/batfish/master/LICENSE; its parser coverage and fitness for this use were not assessed)?
4. How should the declarative probe DSL express multi-step binary protocols without becoming a programming language, and where is the cut-over to the sandboxed plugin lane?
5. Rapid7's definitions of `VULNERABLE_VERS` versus `VULNERABLE_POTENTIAL`, and whether QoD has types below 30 percent, were not found in primary sources.

## References

- https://github.com/greenbone/openvas-scanner (README.md, rust/README.md, rust/doc/forking.md, doc/manual/nasl/, rust/examples/, rust/data/notus/, license-details.md)
- https://greenbone.github.io/docs/latest/background.html
- https://docs.greenbone.net/GSM-Manual/gos-25.0/en/reports.html and https://docs.greenbone.net/GSM-Manual/gos-25.0/en/scanning.html
- https://github.com/projectdiscovery/nuclei (SECURITY_CONTEXT.md, pkg/output/output.go, README.md) and https://github.com/projectdiscovery/nuclei-templates
- https://docs.projectdiscovery.io/templates/reference/template-signing and https://docs.projectdiscovery.io/templates/protocols/code
- https://api.osv.dev/v1/vulns/GHSA-vxg7-f2jj-jmqm, https://api.osv.dev/v1/vulns/GHSA-7h5p-mmpp-hgmm, https://api.osv.dev/v1/vulns/GHSA-w5wx-6g2r-r78q
- https://github.com/nmap/nmap (LICENSE, scripts/, nselib/vulns.lua, nmap-service-probes) and https://nmap.org/book/nse-usage.html
- https://github.com/OVAL-Community/OVAL and https://github.com/CISecurity/OVALRepo
- https://access.redhat.com/security/oval-v2-deprecation-announcement
- https://docs.rapid7.com/insightvm/writing-vulnerability-checks/ and https://docs.rapid7.com/insightvm/common-vulnerability-check-examples/
- https://www.elastic.co/docs/reference/integrations/rapid7_insightvm
- https://github.com/osquery/osquery (specs/, docs/wiki/introduction/sql.md, osquery/core/watcher.cpp)
- https://github.com/fleetdm/fleet (articles/vulnerability-processing.md, docs/Contributing/vulnerability-management/vulnerability-processing.md, docs/Deploy/Reference-Architectures.md, docs/solutions/cis/)
- https://github.com/wazuh/wazuh (LICENSE, ruleset/sca/) and https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html
- https://github.com/inspec/inspec/blob/main/README.md
- https://github.com/aquasecurity/trivy-checks, https://github.com/aquasecurity/trivy-db, https://github.com/anchore/grype (grype/db/v6/), https://grype.anchore.io/databases/v6/latest.json
- https://github.com/google/tsunami-security-scanner-plugins and https://github.com/google/tsunami-security-scanner
- https://github.com/cisagov/ScubaGear/blob/main/README.md
- https://cel.dev/overview/cel-overview, https://github.com/google/cel-spec/blob/master/README.md, https://kubernetes.io/docs/reference/using-api/cel/
- https://www.openpolicyagent.org/docs/latest/policy-language/
- https://github.com/bazelbuild/starlark (README.md, spec.md) and https://github.com/bytecodealliance/wasmtime/blob/main/docs/security.md
- https://docs.qualys.com/en/vm/latest/knowledgebase/severity_levels.htm, https://docs.qualys.com/en/ca/latest/agents/agents.htm, https://docs.qualys.com/en/ca/getting-started-guide/continuous_scanning/continuous_scanning.htm
- https://docs.tenable.com/nessus/Content/AdvancedSettings.htm, https://docs.tenable.com/nessus/Content/AssessmentSettings.htm, https://docs.tenable.com/nessus/Content/DiscoverySettings.htm, https://docs.tenable.com/nessus/Content/Host.htm
- https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-agentless-data-collection
- https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html
- Licence files fetched from raw.githubusercontent.com for: masscan, zmap, zgrab2, naabu, httpx, fingerprintx, recog, osv-scalibr, cnspec, cnquery, vuls, opa, cel-go, starlark-go, starlark-rust, wasmtime, gopher-lua, mlua, extism, openscap, ComplianceAsCode/content, trivy, syft, vunnel, gvmd, notus-scanner, steampipe, prowler, Nettacker, ScubaGear
- Cross reference: notes/08-nessus-deep-dive.md
- Added by the verification pass: https://github.com/google/cel-spec/blob/master/doc/langdef.md (macro performance), https://api.osv.dev/v1/query (all advisories for the Nuclei Go package), https://github.com/ComplianceAsCode/content (tests/README.md and file tree), https://github.com/batfish/batfish (LICENSE), and the distribution OVAL files named in finding 3

## Verification log

Adversarial re-check done on 2026-12-24 (UTC) in a separate session. Every item below was fetched again from a primary source. Repositories were re-cloned (blobless, depth 1) and resolved to the same commits the first pass recorded: openvas-scanner 5970c5a, nuclei 464f8b0, nuclei-templates 0ccb2e1, nmap 690fc63, OVAL 2f140ee, OVALRepo 5546ec1, osquery f7ff4d1, trivy-checks ca456ba, tsunami-security-scanner-plugins 1f8f968, wazuh 80fe1c3, inspec c581095. Counts are `git ls-tree -r --name-only HEAD` filtered with grep. No scanner, template or probe was run.

| # | Claim checked | Verdict | Evidence |
|---|---|---|---|
| 1 | Fleet reports configuration-specific CVEs regardless of configuration (curl, CVE-2023-28320) and matches CPEs without regard to host OS | Confirmed, both sentences verbatim (lines 71 and 73 of the file) | https://raw.githubusercontent.com/fleetdm/fleet/main/articles/vulnerability-processing.md |
| 2 | OVAL definition oval:org.cisecurity:def:6307 is AND(OR(configured, enabled), version affected) with `show running-config` and separate regex states | Confirmed. Added: the "enabled" test reads a second object, `show ip http server status` (obj 1570), so three collectors are involved | https://raw.githubusercontent.com/CISecurity/OVALRepo/master/repository/definitions/vulnerability/oval_org.cisecurity_def_6307.xml |
| 3 | OVAL language at 5.12.3 dated 06/05/2026, 6.0 on hold | Confirmed verbatim | https://raw.githubusercontent.com/OVAL-Community/OVAL/master/README.md |
| 4 | CIS OVALRepo: 20,270 vulnerability, 12,022 patch, 4,402 inventory, 70 compliance definitions, last commit 2023-04-21 | Confirmed. There are also 8 "miscellaneous" definitions, which is how the total reaches 36,772 | git clone of https://github.com/CISecurity/OVALRepo at 5546ec1 |
| 5 | Red Hat OVAL v2 in maintenance mode, nothing for RHEL 10 onward | Confirmed verbatim. The feed index lists `RHEL5/` to `RHEL9/` only | https://access.redhat.com/security/oval-v2-deprecation-announcement and https://security.access.redhat.com/data/oval/v2/ |
| 6 | "OVAL content supply is drying up", OVAL is "a dying content source" | Corrected. True for CIS OVALRepo and for Red Hat beyond RHEL 9. Not true for distribution feeds: Ubuntu, SUSE, Debian and Red Hat RHEL 9 OVAL files were all modified on 2026-12-23 or 2026-12-24 | HEAD requests listed in finding 3, and note 05 |
| 7 | Nuclei CVE-2024-27920 (fixed 3.2.0), CVE-2024-43405 (fixed 3.3.2), CVE-2026-76819 (Goja native code execution, unsigned JS ran by default, 3.0.0 to 3.10.0, published 2026-09-22) | Confirmed for all three, wording and ranges match OSV | https://api.osv.dev/v1/vulns/GHSA-vxg7-f2jj-jmqm and the two other GHSA records |
| 8 | Those three CVEs describe Nuclei's scanner-side record, and signing is "optional for all protocols except code" | Corrected. OSV lists ten advisories, four of them bypasses of the signing or unsigned-code gate. The docs sentence is quoted correctly but outdated: v3.11.0 requires signatures for JavaScript templates | POST https://api.osv.dev/v1/query, pkg/catalog/loader/loader.go at 464f8b0 |
| 9 | Greenbone NASL has `pread` ("runs a command on the host system"), `file_write`, `unlink`. Multi-valued KB reads fork implicitly. openvasd still uses the C scanner at 5970c5a, version 23.54.2 | Confirmed. The quoted sentence is at line 85 of rust/README.md. 13 files sit in the `unsafe` built-in directory | git clone of https://github.com/greenbone/openvas-scanner at 5970c5a (rust/README.md, rust/doc/forking.md, doc/manual/nasl/built-in-functions/unsafe/, CMakeLists.txt) |
| 10 | Notus replaces per-LSC scripts with one list comparison, for performance. Product keys `name`, `full_version`, `specifier` or `range`. Advisory keys include `oid`, `cves`, `qod_type`, `severity`. No configuration field | Confirmed. Key sets were extracted from all six example product files and the advisory test file | https://greenbone.github.io/docs/latest/background.html and rust/data/notus/, rust/examples/feed/notus/ |
| 11 | Qualys Cloud Agent uploads a baseline snapshot of "a few megabytes" then deltas of "a few kilobytes", first scan 30 minutes to 2 hours | Confirmed verbatim | https://docs.qualys.com/en/ca/latest/agents/agents.htm and the continuous_scanning page |
| 12 | Greenbone QoD values (exploit 100 down to general_note 1, legacy default 75) and the 70 percent default display threshold | Confirmed, all fifteen rows match the table | https://docs.greenbone.net/GSM-Manual/gos-25.0/en/reports.html |
| 13 | Qualys potential versus confirmed wording, including agents and half red, half yellow QIDs | Confirmed verbatim | https://docs.qualys.com/en/vm/latest/knowledgebase/severity_levels.htm |
| 14 | 4,492 Nessus plugins match `potential_vulnerability:true` | Confirmed, `"total":4492` in the API response today | https://www.tenable.com/plugins/api/v1/search?q=sensor:nessus%20AND%20potential_vulnerability:true |
| 15 | CEL "evaluates in linear time, is mutation free, and not Turing-complete" | Confirmed as a quote, corrected as a guarantee. The language definition documents exponential time and space for nested or chained macros | https://raw.githubusercontent.com/google/cel-spec/master/README.md and doc/langdef.md |
| 16 | Starlark hermetic and finite, Wasmtime import and export only I/O, NSE "not run in a sandbox", Kubernetes deterministic cost units | Confirmed verbatim for all four | bazelbuild/starlark README.md and spec.md, bytecodealliance/wasmtime docs/security.md, https://nmap.org/book/nse-usage.html, https://kubernetes.io/docs/reference/using-api/cel/ |
| 17 | Tsunami: 131 templated detectors, each with a sibling test that mocks HTTP and asserts `expect_vulnerability` | Confirmed for the count and the pairing. Corrected on "positive and negative": 129 of 131 test files assert both, one has positive cases only, the example has negative only | sparse checkout of https://github.com/google/tsunami-security-scanner-plugins at 1f8f968 |
| 18 | trivy-checks: 1,103 Rego files, 540 tests | Confirmed for `checks/`. Repository-wide the figures are 1,152 and 558 | git ls-tree at ca456ba |
| 19 | Nuclei, NSE, OVAL and Wazuh SCA content ship no per-check tests | Confirmed for nuclei-templates, Nmap scripts, CIS OVALRepo and Wazuh SCA policies. Corrected for OVAL as a class: ComplianceAsCode has pass and fail scenarios for 760 of 2,613 rules | file trees of each repository, ComplianceAsCode tests/README.md |
| 20 | nuclei-templates: 14,924 YAML files, http 12,471, 4,937 under http/cves, 853 for 2026, 717 `intrusive` | Confirmed, with one precision: 12,471 counts every file in `http/`, 12,465 of them are `.yaml` | git ls-tree and TEMPLATES-STATS.md at 0ccb2e1 |
| 21 | nmap-service-probes: 188 Probe lines, 12,172 match or softmatch lines. 619 NSE scripts, 133 libraries, 50 with "vuln" in the name, none named for a CVE after 2017 | Confirmed (11,969 match plus 203 softmatch) | nmap at 690fc63 |
| 22 | Nmap NPSL 0.95 section 3 derivative-work bullets and the Nmap OEM pointer | Confirmed verbatim | https://raw.githubusercontent.com/nmap/nmap/master/LICENSE |
| 23 | masscan, gvmd, notus-scanner, Steampipe AGPL-3.0. openvas-scanner GPL-2.0. Vuls GPL-3.0. cnspec BUSL 1.1 with the competing-offering clause and MPL 2.0 change licence. InSpec EULA for packages, Apache-2.0 for source. Wazuh GPL-2.0 with AGPL-3.0-or-later engine | Confirmed from each LICENSE or COPYING file (gvmd uses COPYING, there is no LICENSE file). Wazuh also has a dual-licensed shared-library tier | raw.githubusercontent.com LICENSE or COPYING for each repository, inspec README.md |
| 24 | Permissive components: naabu, httpx, nuclei, nuclei-templates, trivy-checks MIT. ZMap, fingerprintx, osv-scalibr, Trivy, trivy-db, Syft, Grype, OPA, cel-go, Prowler, Nettacker Apache-2.0. Recog BSD-2-Clause. ComplianceAsCode BSD-3-Clause. ScubaGear CC0. OpenSCAP LGPL-2.1. osquery Apache-2.0 OR GPL-2.0-only. Fleet MIT outside `ee/` | Confirmed from each licence file | raw.githubusercontent.com |
| 25 | OVAL test types per platform schema (windows 50, macos 27, unix 18, independent 17, ios 17, linux 16, iosxe 14, asa 11, aws 5, junos 4, panos 2) | Confirmed by counting `<xsd:element name="..._test"` in each schema | OVAL-Community/OVAL at 2f140ee |
| 26 | osquery: 307 table specs, watchdog 200 MB and 10 percent (100 MB and 5 percent restrictive), `version_compare` flavours | Confirmed | osquery at f7ff4d1, osquery/core/watcher.cpp, docs/wiki/introduction/sql.md |
| 27 | Nessus defaults: safe checks on, 5 checks per host, 30 hosts per scan, 5 second network timeout, SYN rate 10 times TCP sessions. OT and fragile device wording | Confirmed verbatim | https://docs.tenable.com/nessus/Content/AdvancedSettings.htm and DiscoverySettings.htm |
| 28 | Grype DB schema v6.1.11, built 2026-12-24T06:22:58Z | Confirmed | https://grype.anchore.io/databases/v6/latest.json |
| 29 | Fleet sizing: 25 tasks and a 3 node Aurora cluster for 100,000 hosts, further tier for 150,000 | Confirmed, and extended: the page also has a 300,000 host tier (70 tasks) | https://raw.githubusercontent.com/fleetdm/fleet/main/docs/Deploy/Reference-Architectures.md |
| 30 | Microsoft agentless snapshot wording, Amazon Inspector SSM and EBS wording, ScubaGear two steps, Wazuh Syscollector, Rapid7 `.vck` wording, Rego and Datalog, masscan and ZMap speed claims | Confirmed verbatim for each | the URLs cited in findings 1, 3 and 7 |

Not re-checked in this pass, so their tags rest on the first pass only: the Greenbone scanner preference list (scanning.html), Nuclei `ResultEvent` field names, NSE `vulns.lua` states, the Rapid7 status enum from the Elastic page, the Trivy and Grype schema field names in sample 11, the Tenable vault list, the Tenable assessment accuracy levels, and the starlark-rust, gopher-lua, mlua and Extism licences.

Findings that changed a conclusion:

1. Nuclei is a weaker base than the first pass implied, and a moving one. Ten scanner-side advisories, four gate bypasses, and a behaviour change in v3.11.0 (unsigned JavaScript templates are no longer loaded). Any plan to embed it needs a version floor and a decision on the DAST, workflow, file and `-env-vars` paths.
2. "CEL is linear time" cannot be used as the cost guarantee for machine-authored preconditions. The authoring gate needs an explicit cost budget and a macro nesting cap.
3. OVAL is not uniformly dying. Configuration-aware community content is dead and Red Hat is leaving, but Canonical, SUSE and Debian still publish daily, so OVAL stays a required input format for some distributions.
4. There is a second open testing pattern, ComplianceAsCode host-state scenarios, and it fits local and configuration checks better than Tsunami's HTTP mocks.
5. Tsunami's positive and negative pairing is a convention with two exceptions, so our gate has to enforce it.

### Reconciliation pass (2026-12-24 UTC)

A cross-note fact-check resolved contradictions that a completeness critic found between notes. Each row below was settled from a primary source fetched again in that pass, unless the row itself says otherwise; nothing was settled from memory. Changes are marked in the text above with "reconciliation pass". Working files: `/tmp/claude-0/s/972188543131/scratchpad/reconcile/` (scratch area, not durable).

| Item | Contradiction | Resolution | Evidence |
|---|---|---|---|
| h | Local share of Nessus plugins: 94.6% here, 93.1% in note 08 after its correction | 93.1% is the figure to use: 353,444 of 379,495 Nessus-sensor plugins are typed `local`. 94.6% was computed by subtraction and included 5,695 plugins with no `plugin_type`. Finding 7 corrected. Partly verified only: the counts come from note 08 and from the count file its verification pass saved (`verify-08-nessus-deep-dive/pslice2_out.jsonl`); the arithmetic reproduces both percentages, but tenable.com was not queried again because its site terms bar automated data gathering. | notes/08-nessus-deep-dive.md (finding 1 and log row 13) ; https://www.tenable.com/plugins (not re-queried) |
| a | OVAL repository licences: this note and note 11 cite terms files, note 14 said none exist | This note is right; no change here. Both files fetched again with HTTP 200. Note 14 was corrected. | https://raw.githubusercontent.com/CISecurity/OVALRepo/master/TERMS_OF_USE.md ; https://raw.githubusercontent.com/OVAL-Community/OVAL/master/terms-of-use.rst |
| e | Nuclei signing: this note says JavaScript templates need signatures since v3.11.0, notes 10 and 12 said optional except for code | Note 16 is right. The docs sentence "optional for all protocols except code" is still on the signing page but is behind the engine: since v3.11.0 unsigned `javascript:` templates are rejected at load (branch present in loader.go at v3.11.0, v3.11.1 and main, absent at v3.10.0; the CVE-2026-76819 advisory says so in words). OSV lists ten GHSA advisories for the engine, four of them bypasses of the signing or unsigned-code gate (CVE-2024-27920, CVE-2024-40641, CVE-2024-43405, CVE-2026-76802). This note is right; no change here. One precision: the rejection branch is in the release tags v3.11.0 and v3.11.1 and on `main`, not only at the `dev` commit 464f8b0 this note cites. | https://api.osv.dev/v1/vulns/GHSA-vxg7-f2jj-jmqm ; https://raw.githubusercontent.com/projectdiscovery/nuclei/v3.11.0/pkg/catalog/loader/loader.go ; https://raw.githubusercontent.com/projectdiscovery/nuclei/v3.10.0/pkg/catalog/loader/loader.go ; https://docs.projectdiscovery.io/templates/reference/template-signing.md ; POST https://api.osv.dev/v1/query |
