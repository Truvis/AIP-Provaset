# Security architecture review (STRIDE threat model) of proposals A, B and C

Reviewer lens: red-team security architect. Date: 2026-12-24 UTC. Default stance: sceptical.

**Citation key.** [n01] to [n17] are `/home/user/cve-scanner-research/notes/01-*.md` to `17-*.md`; [g01] to [g06] are `notes/gap-01-18-*.md` to `notes/gap-06-23-*.md`. Verification-log corrections are applied. URLs are those recorded in the cited note. Anything not in the notes is tagged [INFERENCE: basis], [ASSUMPTION: basis] or [SPECULATION].

**Framework caveat.** The notes contain TUF and SLSA facts [n12] but no text from NIST CSF 2.0, NIST SP 800-207 or CIS Controls v8. Every identifier from those three frameworks in this review is [ASSUMPTION: recalled from the published framework text, not in the notes; check against the source before external use].

**Memory use.** One stored project note was read (`project_vuln_scanner_goal.md`): the product is a commercial, general infrastructure scanner, licensing is a first-class constraint, and scope should not be narrowed to one target class without the sponsor saying so. It contains no instruction aimed at agents. It bears on one judgement only: proposal B's narrow v1 (section 5.2). Nothing new needs saving.

## 1. Verdict

| Proposal | Score (1 to 10) | One line |
|---|---|---|
| A, parity first | 5 | Right backbone, thinnest controls. Security is one paragraph and one risk-table row. |
| B, differentiation first | 4 | Best fail-safe verdict semantics, but the largest attack surface and the weakest gates on the paths that remove findings. |
| C, trust first | 7 | The only proposal that designs the supply chain first. Two internal contradictions and several missing controls keep it from a higher score. |

No proposal is safe to build as written. Section 7 lists what must be fixed first.

## 2. Trust boundaries

| ID | Boundary | What crosses it |
|---|---|---|
| TB1 | Internet sources to central research pipeline | Advisories, CVE records, PoC repositories, vendor portals (hostile text and script) |
| TB2 | Research pipeline to model providers | Prompts and completions over provider APIs |
| TB3 | Model output to content build, lab, review and signing | Untrusted drafts becoming signed content |
| TB4 | Signing to distribution origins | Signed packs and metadata on object stores and CDNs |
| TB5 | Origins (or offline media) to customer console | Outbound pull, or a bundle carried across an air gap |
| TB6 | Customer console to scanner and agent | Mirrored content, policy (ring, pin, pause), results coming back |
| TB7 | Scanner and agent to targets | Probes and privileged credentials out, hostile data back |
| TB8 | Scanner and console to credential vault and built-in store | Secrets for every in-scope asset |
| TB9 | Customer to vendor return paths | Telemetry, "request a check", false-positive evidence, donated snapshots, hosted console |

## 3. STRIDE by boundary

S = spoofing, T = tampering, R = repudiation, I = information disclosure, D = denial of service, E = elevation of privilege.

| Boundary | Dominant threats | Evidence in the notes | A | B | C |
|---|---|---|---|---|---|
| TB1 | T: injected text shapes predicates and aliases. S: fake or AI-written advisories. E: injection reaching an agent with tools | A security agent was hijacked through crafted server responses; 899 of 47,285 PoC repositories (1.9%) showed malicious indicators [n13, https://arxiv.org/abs/2508.21669, https://arxiv.org/abs/2210.08374]; ungrounded ChatGPT produced plausible advisories for 97% of fake CVE IDs [n11] | Tool-less reader, no-egress sandbox, human approval on lanes R, A, P | Same reader controls, but an unreviewed auto-release lane and an unreviewed alias cache | Quarantined reader, deterministic fetchers, no AI auto-release for 12 months |
| TB2 | D: provider gating. I: anything sent is retained. R: which model wrote a check | Anthropic's programme is internal-use by default, needs approval per customer-facing product, and data retention is mandatory [n13, https://support.claude.com/en/articles/14604842-cyber-verification-program] | Two providers, self-hosted fallback | Two providers, approval flagged as unconfirmed | Two providers, self-hosted fallback, no customer data in prompts |
| TB3 | T: the pipeline itself builds attacker content. E: CI or an agent reaches a signing key. R: who approved | Trivy, March 2026: the project's own release automation published the malicious build [n12, https://api.osv.dev/v1/vulns/GHSA-69fq-xp46-6x23] | One sentence: approval key CI cannot reach | Second human-held key, logic channel only | Two-person approval, HSM key outside CI, SLSA provenance |
| TB4 | S, T: an origin or registry credential publishes content. D: rate limits | Trivy v0.69.5 and v0.69.6 needed only a Docker Hub credential; Trivy hit registry rate limits in 2024 [n12] | Origins named, no fallback rule | At least two origins | Two independent origins |
| TB5 | T: rollback, freeze, mix-and-match. S: forged offline bundle | TUF 1.0.37 defends against rollback, indefinite freeze, mix-and-match and fast-forward [n12, https://theupdateframework.github.io/specification/latest/] | TUF-style metadata | TUF-style metadata, verifier negative vectors | TUF-style metadata, negative vectors, fail closed, revert as a new higher version |
| TB6 | T, D: a compromised console pins or starves agents. I: evidence flows upward | Security Center pushes plugin sets inside the customer boundary [n08] | Agents verify signatures | Same | Scanners and agents verify vendor signatures end to end |
| TB7 | S: rogue host harvests credentials. T: target lies about its state. E: parser or engine bug gives code execution on the scanner | Scanner passwords harvested with a modified SSH daemon; relay risk [g06, https://www.praetorian.com/blog/your-vulnerability-scanner-might-be-your-weakest-link/]. Two 2026 Nuclei advisories let a malicious target attack the scanner [n16] | Embedded Nuclei in a side process; Kerberos-first | Embedded Nuclei with an incomplete disable list; Kerberos-first; widest collection | Own closed probe format; host key pinning; collectors isolated from evaluation |
| TB8 | I: credential theft. E: the scan account is administrator on every asset | Incumbents require an administrator account on Windows; ASA full config needs level 15; FortiOS global backup needs super_admin [g06]. Only 6.0% of organisations fetch scan credentials from a privileged access tool [g03, SANS Vulnerability Management Survey 2020] | "Credential vaults" in a console that may be hosted | "Vault brokers" in a console that may be a SaaS tenant | Just-in-time vault fetch by collectors; hosted console opt-in |
| TB9 | I: asset data and secrets leave. T: customer-supplied text becomes pipeline input | Uploading inventory makes the vendor a processor of the customer's vulnerability state [n12]; Tenable lists customer scan metadata as an input to its research AI [n13] | Opt-in: hosted console, request a check, false-positive evidence | Opt-in: SaaS console, donated snapshots, request a check | Opt-in: hosted console, request a check. Nothing when air-gapped |

## 4. The eight attacks

### 4.1 Prompt injection into the authoring pipeline

All three proposals quarantine the reader (no tools, schema-constrained output, verbatim span checks, no-egress sandboxes, keys out of reach), as [n13] recommends. That blocks injection that seeks tool use. It does not block injection that seeks a wrong check, because the payload is the predicate itself.

- [g01] shows text controls cannot close this. 16 to 17% of extracted predicates named a wrong observable, 21.0% of matched Cisco patterns were narrower than the human check, polarity errors ran up to 5%, and the model had to write its own command for 49% of Cisco predicates and 82% of six-vendor predicates. The note's own conclusion: text-grounding checks pass predicates that fail on real output formats.
- An attacker therefore needs no exploit. Biasing an advisory, a CVE description or a PoC readme toward a narrow or inverted pattern is enough [INFERENCE: g01 error taxonomy; n01 records that 446 CNAs published in 2026 with free-text product fields].
- The real control is the gate on anything that can remove a finding. A: human approval on all predicates. C: human approval plus T1 evidence, and no AI auto-release for 12 months. B: auto-release of "additive" predicates from day one, suppression at T2 by customer opt-in, and unreviewed T3 output shipped as detail.

Gaps shared by all three:

1. **Suppression paths that are not predicates.** A negative alias removes every future finding for a product, with nothing left to revoke. B caches LLM adjudication decisions as aliases and negative aliases with no human step. C reviews accepted links but not rejections. Only A calls the queue human-approved. The adjudicator works exactly where errors are common: normalised matching was 40% wrong and fuzzy matching 89% wrong on a small model-labelled sample [g05].
2. **Return paths are input channels.** "Request a check" (A, B, C), evidence attached to false-positive reports (A) and donated fact snapshots (B) carry text written by whoever holds a licence. None of the three treats it as hostile [INFERENCE: design reading].
3. **The rendering fetcher.** 44% of sampled CVEs had no vendor text over plain HTTP [g01], and F5, Ivanti, Juniper and Check Point portals return only a JavaScript shell [n04]. The pipeline must run a browser that executes hostile script inside the research network. No proposal isolates it [INFERENCE: control absent from all three texts].
4. **Judges.** A production judge elsewhere reached AUROC 0.75 [n13]. C makes the judge advisory. A and B list it as a stage gate.

### 4.2 Poisoned or malicious content packs

Evidence: a crafted Nessus audit file "executes commands with administrator privileges" (CVE-2022-32973) and another reads scanner files (CVE-2022-32974) [n12, https://cveawg.mitre.org/api/cve/CVE-2022-32973]. Nessus 10.12.5 (2026-10-01) fixed plugin archives installed without signature verification, plus memory-safety bugs in the plugin loader and execution engine [n08, https://docs.tenable.com/release-notes/Content/nessus/2026.htm]. Nuclei has ten scanner-side advisories, four of them bypasses of its signing or unsigned-code gate [n16, https://api.osv.dev/v1/query]. [n12] adds (as its own inference) that declarative checks still drive privileged reads, so a malicious definition can exfiltrate through results.

All three choose data rows plus CEL with no scripts. That is correct. A well-formed malicious pack can still do four things [INFERENCE: from the three content models as written]:

- Blind the fleet: rows marked not affected, negative aliases, a mitigation that is always true.
- Flood the fleet with false positives.
- Act on targets through the two active content classes: collection recipes (commands sent with privileged credentials) and remote probes.
- Move secrets into evidence, which stays on site unless a hosted console is in use.

Capability must therefore be bound to content class and to signer. C does the first half (classes A to E, recipes human-approved, "checks cannot introduce a command"). B has the recipe rule. A places "collector recipes" in the staged logic channel with no approval rule, although [g06] says allowlisted commands and API paths stay human-approved content. No proposal binds each class to a distinct signing role that the engine enforces (section 4.3).

### 4.3 Signing key or CI identity compromise

Evidence from the Trivy incident [n12, https://api.osv.dev/v1/vulns/GHSA-69fq-xp46-6x23]: the legitimate pipeline built and published attacker code; the root cause was that "credential rotation was performed but was not atomic"; two further images were pushed with a separately stolen Docker Hub credential; the advisory's verification recipe relies on transparency-log time, not on the signature alone; stolen CI secrets then produced malicious LiteLLM releases (https://api.osv.dev/v1/vulns/GHSA-5mg7-485q-xm76). TUF provides four roles with threshold signatures and delegation [n12]. Two cosign verification bypasses were published in 2026 [n12, https://cveawg.mitre.org/api/cve/CVE-2026-39395].

Findings:

1. **A and C contradict themselves.** Both promise an approval key CI cannot reach. Both auto-release data rows without a human (A hourly, C every few hours). An unattended release must be signed by a key automation can use. Either the fastest channel is signed by CI identity, or the cadence fails. B is candid (a second human key for logic only) but then puts aliases and revocations on the CI-signed channel, so CI compromise controls every version-level verdict and identity link in the fleet.
2. **No delegation design.** None states which TUF role signs which content class, with what threshold, and what the engine refuses from each role.
3. **No compromise recovery.** None has a rotation or revocation runbook, although non-atomic rotation was the Trivy root cause. C schedules a root ceremony at month 3; A and B schedule nothing.
4. **No release transparency log**, although signing time was what separated good from bad Trivy releases.
5. **Engine and agent binaries.** A gives the engine "its own slower channel", C "a separate channel", B nothing. In agent mode that binary runs on every server. [n12] says a compromised scanner release is a compromise of every customer pipeline that ran it. Fleet already ships agents through TUF with offline root keys [n12, https://fleetdm.com/guides/fleetd-updates].
6. A omits SLSA provenance and verifier negative vectors. B omits SLSA provenance.

### 4.4 Rollback and freeze attacks

All three adopt TUF-style metadata with short-lived timestamps and monotonic versions. Remaining gaps:

- **Air gap.** Freeze protection rests on timestamp expiry. Every proposal replaces it with a customer-set staleness policy, and [n12] lists the acceptable expiry as an open question. Only C stamps reports with content version and age.
- **Crash-loop reversion is a downgrade an attacker might trigger.** All three keep last known good and revert on crash loops (the pattern comes from [n12]). A target that crashes the scanner during a scan could force older content that lacks the newest check [INFERENCE: design reading; untested in the notes]. Reversion should follow only a pack self-test failure in the side process. C words its rollback paragraph that way but still lists crash-loop reversion in engine self-defence.
- **Retained packs.** Only C limits re-activation to versions still valid in current metadata.
- **Console as mirror.** A compromised console can pin or starve agents. No proposal gives the agent its own staleness limit [INFERENCE].
- **Safety class.** A (Trust) and C (class D) cannot be paused. C allows a delay of up to 72 hours, while [n11] says suppressing predicates must be revocable within hours. B says revocations cannot be paused but ships them in the data channel, which customers may pin and pause.
- **Pause controls can break scanning.** Qualys documents that blocking manifest updates stops VM scans on the Linux agent [n09, https://docs.qualys.com/en/ca/latest/mvc/mvc.htm].

### 4.5 Scanner-held credentials

Evidence: Praetorian (2025-09-22) describes harvesting scanner passwords with a modified SSH daemon, NTLMv1 enabled for legacy scanning, and relay risk when a vendor's own SMB or NTLM implementation lacks Microsoft's protections. The note's rule: keys for SSH, Kerberos only, signing and sealing, host key pinning, vault fetch just in time [g06]. Kerberos does not work against IP addresses, so such requests fall back to NTLM [g06]. Secret redaction for read-only principals on PAN-OS, FortiOS, NetScaler, F5 and NX-OS was not verified [g06, open question 2].

Findings:

1. **"Kerberos-first" is not "Kerberos only".** All three write Kerberos-first. First implies fallback, and NTLM toward an address the attacker controls is the harvest and relay path [INFERENCE: g06 facts combined].
2. **Only C has the rest of the note's rule**: host key pinning, just-in-time fetch, one attempt per credential per host, a fleet circuit breaker, and credential-holding collectors in a separate process from content evaluation. A has none of these. B has none, and collects the most.
3. **B's management-plane import.** B reads device configurations from Catalyst Center through the endpoint that returns unmasked configurations [g06, https://developer.cisco.com/docs/dna-center/download-unmasked-raw-device-configuration-as-zip]. One API token yields every device's secrets. B then asserts "secrets are redacted in the collector", which the notes cannot support for three of its seven launch lines (PAN-OS, FortiOS, NetScaler).
4. **Built-in credential store.** None designs it, yet it is what most buyers will use [INFERENCE: complement of the SANS 6.0% figure in g03].
5. **Hosted console.** A and B list vault functions in a console that may be hosted. Credentials must never cross to the vendor [INFERENCE].
6. **Scope.** No proposal binds a credential to verified targets (pinned host key, Kerberos mutual authentication) inside a declared scope [INFERENCE].

### 4.6 Malicious targets attacking the scanner

Evidence: two 2026 Nuclei advisories let a malicious scan target, not a template, attack the scanner when `-env-vars` is on, and CVE-2026-41645 let a target server inject DSL expressions [n16, n13, https://cveawg.mitre.org/api/cve/CVE-2026-41645]. [n16] says an embedded Nuclei needs a v3.11.0 floor and a decision on the DAST, workflow, file and `-env-vars` paths. go-msrpc has one maintainer, go-smb2 Kerberos exists only on untagged master, and masterzen/winrm has no release tags [g06]. CrowdStrike treats scanners that exercise the NemesIIS code path as exploitation [n09].

Findings:

1. C does not embed Nuclei and builds a closed probe format with paired tests. A embeds it with a disable list that omits the file path. B embeds it with a list that omits DAST and `-env-vars`, the documented target-to-scanner path.
2. The CrowdStrike lesson in [n12] is that a validator cannot be the only gate. A and B enforce the CEL cost budget at authoring only. C enforces it in the engine as well. Run-time cost depends on the size of target-supplied data [INFERENCE].
3. No proposal plans fuzzing of collectors, parsers and the Windows protocol clients, despite Tenable's 2026 memory-safety fixes [n08] and the single-maintainer dependencies [g06] [INFERENCE: control absent].
4. Facts are self-reported by the target. A compromised device can present a configuration that evaluates to Not exposed. B's `remote_positive` field, which can only raise a verdict, is the right counter and should be standard [INFERENCE].
5. Evidence strings come from targets and are rendered in the console. No proposal mentions output encoding [INFERENCE].

### 4.7 Customer data leaving the network

- C is cleanest: never assets, findings or configurations; nothing at all when air-gapped; no customer data in prompts. Its thesis line "sends nothing home" overstates: section 7 of the same proposal keeps health telemetry on by default with opt-out.
- A adds evidence attached to false-positive reports. B adds donated "scrubbed" fact snapshots and treats a SaaS tenant console as an equal default. Raw configurations and registry dumps contain secrets [n11]; no note tests any scrubbing method.
- No proposal gives the hosted console its own threat model. It would hold every tenant's exploitable-asset map and evidence.
- Inventory-scoped content delivery, which [g03] recommends from the DISA requirement text, would reveal inventory through what is requested [INFERENCE]. No proposal addresses the trade.

### 4.8 Blast radius of a bad content push

Evidence: Channel File 291 went to all sensors at once; the validator assumed 21 fields and the interpreter had no bounds check [n12, https://crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf]. A Tenable plugin update took agents offline on 2024-12-31; in February 2025 agents returned partial results and all plugin feed updates were disabled for all sites for about a day [n12, https://status.tenable.com/incidents/kxnjm0vs8qcc]. CISA, FBI and ASD recommend canary deployment and an automatic breaker [n12, https://www.ic3.gov/CSA/2024/241024.pdf].

- C: four rings, automatic halt, feed gate keyed by engine version, result completeness, per-class policy. A: five rings, engine-version gate, completeness, no automatic halt. B: three rings, no halt, no pack-load completeness signal.
- **Semantic blast radius is unhandled by all three.** Engine self-defence stops content that crashes. It does not stop content that loads cleanly and is wrong: a suppressing predicate or a status regression that clears findings fleet-wide. Re-evaluation of stored facts (all three) spreads that at pull speed with no rescan [INFERENCE]. Needed: verdict-delta replay on reference fact stores before general availability, and a console-side change budget that holds any pack which would clear more than a set share of open findings [INFERENCE].
- **Ring signal.** Telemetry is opt-out and air-gapped sites send nothing. Whether vendor-run lab canaries are enough is an open question in [n12]. C's automatic halt may have little to act on, because its target buyers share least [INFERENCE].
- A's unattended hourly data channel reaches the whole online fleet within one poll interval of 1 to 2 hours if the customer delay is zero [INFERENCE: n12 poll interval].

## 5. Per-proposal assessment

### 5.1 Proposal A, parity first: 5 of 10

**Strongest elements**

- Correct backbone: central research, outbound pull, no model on the scanner, signed packs, identical offline bundle, a Trust channel that cannot be paused [n12].
- Lane separation: version ranges never come from a model; lanes R, A and P need human approval; deletions and status regressions stop for review; only exact-match aliases link automatically.
- The only proposal whose identity adjudication queue is stated as human-approved.
- Predicates deferred until a legal T1a lab exists, so year one carries the least suppression risk; T3 may not suppress.
- Engine self-defence includes a feed gate keyed by engine version and checks loaded against checks expected, the two lessons of the Tenable incidents [n12].
- Read-only RPC and WMI with no remote command execution; no model call in the scan path [g06].

**Fatal or serious flaws**

- The signer of the hourly unattended data channel is undefined, which contradicts "release approval needs a key CI cannot reach".
- No two-person rule, no SLSA provenance, no verifier negative vectors, no key ceremony or rotation plan, no multi-origin fallback rule, no automatic halt.
- Embeds the Nuclei engine (ten scanner-side advisories [n16]) in "an unprivileged side process", which is not a sandbox specification; the disable list omits the file path.
- Thinnest credential design: Kerberos-first, no host key pinning, no SSH key rule, no isolation of credential-holding collectors, vault functions in a console that may be hosted.
- Collector recipes, the one content class that issues commands with privileged credentials, have no approval rule.
- CEL cost budget enforced only at the authoring gate.
- False-positive evidence and "request a check" are unmodelled as data egress and as injection channels.
- Security has no owner, staffing line or milestone in the roadmap. SOC 2 Type 2 appears at month 18 with no engineering behind it.

**Claims the notes do not support**

- That the embedded Nuclei engine can run with javascript, code, workflow, DAST and env-vars paths disabled: [n16] says only that embedding "needs a decision" on those paths and also names the file path.
- That a backport-twin fixture gate can sit on every hourly data release: [g02] built 10 fixtures in one hands-on test; gating at feed scale (Tenable measured at about 750 new plugins per day [n08]) is unmeasured.
- "The feed layer is cheap" for Windows: the 4 to 8 engineer-year estimate rests on vunnel and trivy-db, neither of which has an MSRC source [g04 verification]. A concedes this in its weakest points yet still uses it as evidence.
- "100% of each listed vendor's advisories covered inside the target time": no note shows any vendor measuring this; Tenable publishes targets, not a service level [n08, https://docs.tenable.com/pdfs/tenable-vulnerability-coverage-timelines.pdf], and vendor feeds conflict and move [n05].
- KEV median under 24 hours with a human approving every authored check: review time is an assumption and KEV additions ranged from 3 to 37 per week [g04].
- Precision of at least 98% on an eight-state estate: a target from [n15]; no predicate was tested on a real device [g01].

### 5.2 Proposal B, differentiation first: 4 of 10

**Strongest elements**

- Fail-safe verdict semantics: Unknown names the missing fact; a finding is never cleared because data is missing (the Qualys failure mode [n09]); Not exposed is always displayed; strict version-only mode stays.
- `remote_positive` evidence that can only raise a verdict.
- Collector rules: human-approved, signed, read-only allowlist per platform; least-privilege recipes; a completeness flag that turns truncated configurations to Unknown [g06].
- Says plainly that CI identity alone is insufficient, adds a human-held key for logic, pins the verifier and tests negative vectors, uses two origins.
- Month 0 to 3 kill gates: human-labelled extraction audit, replay on real device configurations, design-partner credential test, with a stated fallback to a KEV-first plan.
- Unknown rate by cause as a published metric; advisory revision downgrades a verdict to Unknown.

**Fatal or serious flaws**

- The selling point is suppression (Not exposed), and suppression is where the evidence is weakest: no predicate was run on a device and 16 to 17% carried a wrong observable [g01]. B then opens three weakly gated paths: T1b replay, T2 by customer opt-in with no fixture, and unreviewed T3 shipped as detail.
- Day-one auto-release of "additive" predicates. B's own verdict rule (`not_exposed: version && (!exposure || m1)`) makes an exposure predicate suppressing whenever it evaluates false, so additivity is not a property of the predicate.
- The CI-signed data channel carries aliases, negative aliases and revocations. LLM adjudication decisions are cached with no human step.
- Widest privileged collection: full running configurations, a management-plane token that returns unmasked configurations, customer-supplied configuration files parsed by the product, and secret redaction asserted without evidence.
- Donated customer snapshots feed the replay corpus that licenses suppression: customer data at the vendor and a poisoning route into the validation oracle [INFERENCE: design reading].
- Console "self-hosted or SaaS tenant" as equals, with vault brokers and the evidence store inside it.
- Embedded Nuclei with `-env-vars` and DAST left out of the disable list.
- Three rings, no automatic halt, no pack-load completeness signal; revocations ride a channel customers can pause.
- About 30% of KEV at month 12 narrows the product below the sponsor's confirmed general scope (memory note; B flags this itself).

**Claims the notes do not support**

- Tier table row "T3: advisory-derived, unreviewed ... may only add detail [G2]". In the notes the never-suppress tier is human reviewed, and unreviewed drafts are T4, "never shipped by default" [n13, g02]. The citation does not support shipping unreviewed model output.
- "Secrets are redacted in the collector": redaction behaviour on PAN-OS, FortiOS, NetScaler, F5 and NX-OS was not verified [g06].
- The sketch takes a "first-fixed table from the advisory" from a `vendor_csaf` source: [g05] found that neither Cisco's CVE record nor its CSAF carries a first-fixed release.
- That auto-released additive predicates are safe: the only precedent is Tenable's allowlist lane, for which no field accuracy is published [n13, open question 5].
- Remote-positive evidence as an answer to the credential gap: the 13.9% figure in [g01] is the share of preconditions that need a vantage-point observation, not a measured share of findings resolvable without credentials, and the fingerprint corpus is thin (Recog has 994 distinct service products against 7,752 in Nmap data [g06]).
- "No asset data, ever" sits beside opt-in snapshot donation and a SaaS console.

### 5.3 Proposal C, trust first: 7 of 10

**Strongest elements**

- Starts from the right premise with evidence: content is code beside privileged credentials [n12, n16, n08].
- Content classes with separate policy (data, predicates and probes, collection recipes, trust and safety, share-alike data); two-person approval; HSM targets key outside CI; SLSA provenance per pack; pinned verifier with negative vectors; fail closed.
- Rollback done properly: monotonic metadata, vendor revert as a new higher version, last known good only if still valid in current metadata.
- Engine self-defence is complete: result completeness on every scan, a closed collection vocabulary (checks cannot introduce a command), cost budget enforced in the engine as well as at authoring.
- Credentials: just-in-time vault fetch, host key pinning, one attempt per credential per host, circuit breaker, credential-holding collectors isolated from content evaluation.
- No embedded Nuclei; own probe format with paired positive and negative tests; expressions never built from target strings; no scripts in v1.
- No AI-authored predicate auto-released for 12 months; judge advisory only; suppression limited to T1a or T1b and scoped per namespace.
- Data boundary: no asset data leaves; nothing when air-gapped; no customer data in prompts.
- Security (2) and lab (3) staffed from month 0; trust metrics published (revocation latency, content incidents, reviewer minutes).

**Fatal or serious flaws**

- A targets key that needs two human approvers cannot sign data rows that auto-release every few hours. The proposal never reconciles the two.
- No compromise recovery: no rotation runbook, no release transparency log, nothing on origin write credentials; the engine and agent binary channel gets one sentence.
- Class D (revocations) may be delayed up to 72 hours, against "revocable within hours" in [n11].
- Automatic halt depends on telemetry that C's privacy stance and buyer base minimise [INFERENCE].
- Crash-loop reversion is still listed in engine self-defence.
- Still Kerberos-first; no built-in credential store design; rejections in the identity queue become negative aliases without review.
- Thesis line "sends nothing home" contradicts its own default-on telemetry.
- Appliance predicates stay at T3 where the base rate is highest (29.1% [g01]). An annotation such as "web UI enabled: false" will still steer triage even though it cannot suppress [INFERENCE].
- A closed language means a missing fact type needs an engine release [n16], which puts the least specified channel (engine binaries) on the critical path.
- No SOC 2 Type 2 in the roadmap, although [g03] puts it first among market gates for regulated buyers; no independent security assessment is scheduled.

**Claims the notes do not support**

- "The application ... sends nothing home": its own section 7 lists IP address, licence ID, engine and content version, plus opt-out health telemetry.
- That the scoping margin "pays for the extra gates": the notes give no cost for ceremonies, two-person review or rings (C says so in its own weakest points), and the arithmetic mixes two rule-based KEV classifiers [g03, g04].
- Month 12 "Cisco IOS XE and ASA predicates at T1a or T1b": CML-Free's free ISO covers ASAv (plus IOL images) but not Catalyst 8000V, CML ships whatever versions are in its reference ISO and not a chosen vulnerable build, and the images are licensed only inside CML [g02 and its verification log]. C's own example keeps IOS XE at T3 "until a legally runnable IOS XE fixture exists".
- "CRA Annex I duties met" at month 12: the notes list the duties and leave the product class open [n12, n14]; no effort estimate exists.
- "Automatic halt on health signals": [n12] leaves open whether rings work for a scanner without customer telemetry.
- "Reviewed conversion" of MIT Nuclei templates: [g04] counted a saving of about one person-year for review without rewriting; conversion to a new format is a rewrite and the lost saving is unquantified.
- Secret-redacted facts at the collector (tagged as inference by C) depend on redaction behaviour that [g06] did not verify.

## 6. Best-of-breed synthesis

Back C's trust chain as the skeleton, A's sequencing as the plan and B's verdict semantics as the output model.

**From C:** content classes with separate policy; two-person approval and an HSM key outside CI; SLSA provenance; a pinned verifier with negative vectors; engine self-defence with result completeness; a closed collection vocabulary; credential-holding collectors isolated from evaluation; an own probe format in place of an embedded Nuclei engine; no AI-authored predicate auto-released for 12 months; no asset data leaving the site; security and lab staff from month 0.

**From A:** data plane first (deterministic lane D, cross-feed differential, backport-twin gate, deletions and status regressions held for review); a human-approved identity queue; enterprise applications in v1; KEV metrics measured weekly; predicate waves ordered by lab legality.

**From B:** three verdicts with a stated basis; Not exposed always shown; Unknown naming the missing fact; never cleared on missing data; remote-positive evidence that can only raise; least-privilege recipes with a completeness flag; revocation that downgrades to Unknown; the month 0 to 3 kill gates; unknown rate by cause.

**What none got right:**

1. Signer design. Unattended data releases and an offline approval key need TUF delegation per content class [n12]. A and C contradict themselves; B leaves aliases and revocations on a CI-only key.
2. Suppression is wider than predicates: negative aliases, row deletions and revocations need the same gate.
3. Compromise recovery and a release transparency log, the two lessons of the Trivy incident [n12].
4. The engine and agent binary channel, the highest-privilege update path.
5. Credentials: Kerberos only, binding to verified hosts, and a built-in store, since only 6.0% of organisations use a privileged access tool for scan credentials [g03].
6. Semantic blast radius: content that loads cleanly and is wrong, amplified by re-evaluation of stored facts.
7. Return paths (request a check, evidence, snapshots) as injection and poisoning channels.
8. Ring signal when telemetry is opt-out and air-gapped sites send nothing.

**Plan.** Months 0 to 3 are gates only: signing design and compromise drill, reviewer-minute pilot, human-labelled extraction audit, device replay, counsel, provider approval. Month 6: design-partner release of version data. Month 12: general availability on declared scope, with suppressing predicates only where T1 evidence exists.

## 7. Must fix before any build starts

Framework identifiers for NIST CSF 2.0, SP 800-207 and CIS Controls v8 carry the assumption tag stated at the top. TUF and SLSA references are from [n12].

| # | Must fix | Control | Framework reference |
|---|---|---|---|
| 1 | Signer design per content class; resolve the auto-release contradiction in A and C | Offline threshold root. Top-level targets offline with two approvers. Delegated roles: data rows (online HSM key, path-restricted; the engine caps deletions and status regressions per release unless the two-person role co-signs), predicates and probes (two-person), collection recipes (offline threshold), trust and revocation (may only downgrade toward Unknown or version-only), engine and agent binaries. Short-lived online snapshot and timestamp | TUF roles, thresholds and delegation; SLSA v1.2 Build L3 for the build platform; NIST CSF 2.0 PR.AA-05; CIS v8 6.8, 16.1 |
| 2 | Key compromise recovery rehearsed before the first customer release | Atomic rotation runbook; root rotation test; origin and registry write credentials held to signing-key standard; append-only public release log with signing time; one full drill | TUF key compromise and root rotation; NIST CSF 2.0 RS.MA-01, RC.RP-01; CIS v8 17.4, 17.7 |
| 3 | Engine and agent binary supply chain | Same TUF chain and thresholds as content; SLSA provenance verified by the updater; immutable digest-addressed releases; per-component channels | SLSA v1.2 Build L3; TUF; NIST CSF 2.0 ID.RA-09, PR.PS-02; CIS v8 16.1, 16.4, 16.5 |
| 4 | One rule for every suppression path | Enumerate what can remove or downgrade a finding: exposure and mitigation predicates, negative aliases, row deletions and status regressions, VEX suppressions, revocations of version rows. Each needs T1a or T1b evidence from first-party snapshots, a named approver and the two-person role. The engine enforces a suppress capability by signer. Drop B's T2 opt-in, unreviewed T3 and day-one auto-release | NIST CSF 2.0 PR.PS-06, PR.AA-05 (separation of duties); CIS v8 16.10, 16.14; SLSA provenance per pack |
| 5 | Measure before any Not exposed verdict ships | 100-item human-labelled extraction audit; replay on real device configurations; reviewer-minute pilot on 50 KEV entries [g01, g04]; release gate tied to the measured result | NIST CSF 2.0 ID.IM-02; CIS v8 16.1 |
| 6 | Prompt injection containment as architecture | Taint rule: all external text and all customer-returned text is hostile. Tool-less reader; sandboxed rendering fetcher with an egress allowlist; no agent with tools reads raw external text; schema-only hand-off; no customer-origin data to providers; an injection test corpus as a CI gate; provider approval in writing and a second provider | NIST CSF 2.0 PR.IR-01, PR.AA-05, GV.SC-07; SP 800-207 tenets 3 and 6 and section 5.7 (non-person entities); CIS v8 16.14, 12.2, 15.4 |
| 7 | Credential handling | Kerberos only by default, NTLM off, scoped exception only. SSH public keys with pinned host keys. No secret offered to an unverified host. Credential bound to a declared scope. Just-in-time vault fetch on the scanner. A designed built-in store with hardware-bound keys. Credential-holding collectors in a separate process. No credentials in a hosted console. Management-plane tokens as the highest tier. Verify secret redaction on PAN-OS, FortiOS, NetScaler, F5 and NX-OS before those collectors ship [g06] | SP 800-207 tenets 2, 3 and 6 and section 5.3 (stolen credentials); NIST CSF 2.0 PR.AA-01, PR.AA-03, PR.AA-05, PR.DS-01; CIS v8 5.4, 6.8, 3.11 |
| 8 | Collection recipes and probes as privileged content | Recipes are the only content that issues commands: human-approved, offline-signed, with an engine-enforced read-only grammar per platform, a tested least-privilege recipe and a completeness signal. Probes pass a safe-check lint (non-evasive, non-extractive, payload-free [n14]) | CIS v8 2.7; NIST CSF 2.0 PR.PS-05 |
| 9 | Target-hostile engine | Do not embed Nuclei; if embedded, floor v3.11.0 with code, JavaScript, workflow, file, DAST and env-vars removed [n16]. Engine-side cost, size and time limits on CEL and facts. Fuzz collectors, parsers and protocol clients in CI. Owned forks of go-msrpc, go-smb2 and winrm [g06]. Encode evidence in the console. Scanner unprivileged and segmented. Remote-positive evidence can only raise | NIST CSF 2.0 PR.PS-06, PR.IR-01, DE.CM-09; SP 800-207 tenet 5; CIS v8 16.12, 16.4, 16.5 |
| 10 | Rollback and freeze semantics, specified and tested | Scanner and agent enforce their own maximum staleness. Air-gap expiry policy with report stamping. Last known good only on pack self-test failure and only if valid in current metadata. Revocation class cannot be paused and its delay is bounded in hours. Negative vectors in engine CI: tampered pack, wrong key, stale metadata, truncated file, duplicate signature blocks [n12] | TUF rollback, indefinite freeze, mix-and-match and fast-forward defences; NIST CSF 2.0 PR.IR-03, PR.PS-02; CIS v8 16.12 |
| 11 | Blast-radius controls, including semantic ones | Rings with automatic halt, feed gate by engine version, result completeness. Add verdict-delta replay on reference fact stores and a console-side change budget. Decide where ring signal comes from (vendor canary fleet plus contracted early-access customers) | CISA, FBI and ASD Safe Software Deployment [n12]; NIST CSF 2.0 PR.IR-03, RS.MI-01; CIS v8 16.8 |
| 12 | Data boundary contract | No asset data by default. A frozen, documented telemetry field list. Return paths opt-in, scrubbed at the customer, quarantined at the vendor, never the sole suppression oracle, never sent to a model provider without consent. Hosted console only after its own threat model: tenant isolation, regional tenancy, vault references only | NIST CSF 2.0 PR.DS-01, PR.DS-02, PR.DS-10, GV.OC-03; SP 800-207 section 5.5 (storage of system and network information); CIS v8 3.3, 3.10, 3.11, 3.12, 15.4 |
| 13 | Audit and non-repudiation | Per-check provenance (input hashes, model, prompt, runs, reviewer, approvers); signed release log; scanner audit log of every command sent and every credential use; console role-based access | NIST CSF 2.0 PR.PS-04, DE.CM-09; SP 800-207 tenet 7; CIS v8 8.2, 8.5, 6.8; SLSA provenance |
| 14 | Own vulnerability handling and legal gates with security effect | Product security response and CRA Article 14 reporting (in force since 2026-09-11), SBOM and secure update duties by 2027-12-11 [n14]. Counsel on appliance EULAs before any lab validation [g02]. An independent security assessment before general availability | NIST CSF 2.0 GV.OC-03, GV.SC-05, ID.IM-02; CIS v8 16.2, 15.2, 18.1 |

## 8. Direct answers to the sponsor

### 8.1 Does the application need to call home?

Yes, in one direction only. Research, AI authoring, lab validation and signing must run centrally. The inputs are hostile text (1.9% of PoC repositories showed malicious indicators and a security agent was hijacked through server responses [n13]). The lab needs images and licences that cannot sit at customers [g02]. Every surveyed incumbent works this way, and Tenable states its models are not in the feed [n12, n08]. The application pulls signed content outbound over HTTPS, or takes the identical signed bundle offline. It runs no model and sends no asset data. An AI at the customer would be a prompt-injectable agent beside privileged credentials (an inference in [n12]). The call home is also the largest attack surface: in the Trivy compromise the vendor's own pipeline published the malicious build [n12]. It needs threshold signatures outside CI, TUF rollback and freeze protection, staged rings and a rehearsed key-compromise plan.

### 8.2 Can it be 100 percent like other products?

No, and no incumbent is. Tenable's plugins reference 41.6% of all CVE IDs and about 44% of 2026 CVEs on the Nessus sensor. It covered 135 of 150 sampled KEV entries. Its Master Agreement says results are not guaranteed error-free. The Qualys six sigma figure is a support-ticket rate [n15, n08, n09]. The only controlled study found 34 to 55% authenticated detection per tool [n15]. Matching incumbents is achievable on declared scope: advisory streams for a published product list and at least 95% of applicable KEV, at an estimated 30 to 40 people over 24 months (a judgement in [g04]). The configuration-aware part is unproven: no extracted predicate was tested on a real device and 16 to 17% named a wrong observable [g01]. What can be 100%: signed content, evidence and a validation tier on every finding, and a published status for every CVE.
