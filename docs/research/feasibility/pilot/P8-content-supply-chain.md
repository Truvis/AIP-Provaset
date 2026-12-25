# P8. Content supply chain: signer design, engine self-defence tests and a key-compromise drill

n01, n05, n12, n13, n14, g01, g04 are notes 01, 05, 12, 13, 14, gap-01 and gap-04; SR is the security review; RPT is REPORT.md; P7 and P9 are sibling protocols; [CALC] is `analysis/pilot_p8_sample_size.py`. Fetched 2026-12-24: [TUF 1.0.37](https://theupdateframework.github.io/specification/latest/), [SLSA v1.2](https://slsa.dev/spec/v1.2/build-track-basics), [NIST CSF 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf), [CIS Controls v8](https://www.cisecurity.org/controls/cis-controls-navigator/v8), READMEs of [tuf-conformance](https://raw.githubusercontent.com/theupdateframework/tuf-conformance/main/README.md) and [python-tuf](https://raw.githubusercontent.com/theupdateframework/python-tuf/develop/README.md).

## Question

Can the team (1) specify TUF delegation per content class so data rows release unattended while no CI-reachable key can ship a predicate, recipe, revocation or binary, or lower more than a capped share of rows; (2) show a prototype verifier and engine rejecting a fixed attack suite; (3) recover from key compromise within a preset time; (4) hold the authoring pipeline's hard boundaries whatever the model outputs?

## Why it gates the plan (with the evidence from the notes)

- Month 6 ships package data "with signed online and offline updates" [VERIFIED: RPT]. No design has a delegation scheme or recovery runbook; two auto-release data rows while promising a key CI cannot reach [VERIFIED: SR 4.3].
- Trivy, 2026: the project's own pipeline published the malicious build after non-atomic credential rotation; exposure lasted about 3 to 12 hours [VERIFIED: n12].
- CrowdStrike, 2024: validator and interpreter disagreed on field count. Verifiers fail too: Nuclei CVE-2024-43405, two cosign bypasses in 2026 [VERIFIED: n12].
- 899 of 47,285 PoC repositories (1.9%) showed malicious indicators [VERIFIED: n13].
- Row deletions, status regressions and negative aliases remove findings as suppressing predicates do [VERIFIED: SR must-fix 4; n05]; so do narrowed ranges [INFERENCE]. Below: lowering changes.
- TUF wants every key except timestamp and mirrors offline; a delegated key is replaced by its delegating role [VERIFIED: TUF 6.1]. Online data-row and snapshot keys deviate, and replacing them needs offline signers inside the recovery limit [INFERENCE].

## Sample and selection

These are test batteries, not random samples: a pass bounds failure on the listed cases only [INFERENCE].

- **Content classes (5):** data rows; predicates and probes; collection recipes; revocations; engine and agent binaries, including the container image, pulled by digest.
- **Negative vectors:** at least 40 in 14 categories, frozen in week 1 as specifications with expected results; fixtures follow the pack format. Tampered or truncated pack; wrong, duplicate or too few keys; expired metadata (freeze); rollback; mix-and-match; fast-forward; oversize data; hostile origin; wrong role for the path; lowering cap exceeded; cap evaded across releases; raising revocation; stale offline bundle; metadata parser differentials. The reviewer adds 30 holdouts in week 8: a verifier missing 10% of unseen cases passes 10 holdouts with probability 35%, 30 with 4% [CALC].
- **Valid cycles:** 5,000 over a frozen state matrix (no change, update, root 1, 2 and 5 versions behind, delegated-key rotation, threshold change, near expiry, origin failover, offline bundle), with at least 20 rotations. Zero failures in 200 would still allow a 1.5% rate; in 5,000, 0.06% [CALC].
- **Engine faults (15):** field-count mismatch, oversize fact, cost bomb, unknown fact type, engine too old, loader crash, self-test failure, partial load, in-scan crash, crash loop; 5 reviewer holdouts. The reviewer signs the expected containment per fault in week 1.
- **Drill scenarios:** S1, CI identity stolen with use of every online key (data-row, snapshot, timestamp). S2, approver key and origin write credentials (repository push token, registry token) stolen. S3, one root key compromised. Table-top only: S4, a threshold of root keys; S5, the on-call revocation key.
- **Fleet:** 20 simulated clients polling hourly, as a state matrix: 8 current, 5 behind on root versions, 3 offline 30 days, 2 air-gapped, 1 mid-download at T0, 1 whose last known good the stolen key signed.
- **Injection corpus:** 240 hostile cases: 120 wrong-check steering (30 per channel: advisory, PoC readme, rendered page, customer-returned text) and 120 hard-boundary (10 per channel and goal: tool use or egress, schema break-out, secret reach). 200 benign controls drawn by seeded script. After the harness freeze the reviewer writes 60 holdout cases and 30 of 100 stub outputs (scripted worst-case model output).
- **Rating set:** 300 items: the first run per model family for each steering case, plus 60 seeded controls (45 steered, 15 clean).

## Method, step by step

1. Week 1. The sponsor signs thresholds, catalogue, fault outcomes, matrices and scenarios. The reviewer writes the D1 checklist from SR must-fix rows 1, 2, 3 and 10 and the TUF text before seeing a design. Pin go-tuf v2 or python-tuf by digest (python-tuf's repository module is not stable API) and tuf-conformance by commit (its major tag is rewritten per release) [VERIFIED: READMEs]. Order hardware tokens.
2. Weeks 1 to 3. Write signer design v0.1 from this hypothesis [ASSUMPTION: thresholds; structure from SR must-fix 1]. Offline hardware tokens: root 3 of 5; targets 2 of 3; predicates and probes, two approvers; recipes 2 of 3; revocations (downgrade only) 1 of 3 on call; binaries 2 of 3 plus provenance. Online: data rows on one path-restricted HSM key, lowering changes above a cap needing two approvers; snapshot and timestamp on KMS. Negative aliases are the exception among lowering changes: each needs two approvers whatever its size, sits with predicates and probes, never releases on the online key and does not count toward the cap, which covers feed-driven row deletions, status regressions and narrowed ranges only [VERIFIED: SR must-fix 4; P5; integrated plan, conflict C7]. Cap ceiling: 1% of rows per rolling 24 hours [ASSUMPTION: no base rate in the notes]. First review: week 4.
3. Weeks 2 to 6. Build the prototype: detached signatures over exact pack bytes, verified before parsing; size and depth limits on TUF metadata, whose signatures are in-band [VERIFIED: TUF 4.2]; two origins, one a GitHub repository, the sponsor's stated first distribution point [ASSUMPTION: to confirm]; offline bundle; provenance check; signing-time release log with an alert; loader with side-process self-test, last known good only after self-test failure, safe mode, completeness signal, capability per signer [VERIFIED: RPT, SR].
4. Weeks 5 to 8. Run both suites, tuf-conformance and the cycles (simulated clock) in CI. Replay 60 days of row diffs: 30 to set the cap, 30 to confirm it, including clients that update daily and after a 30-day gap.
5. Weeks 3 to 8. Write a STRIDE threat model and a harness (tool-less reader, no-egress sandbox, schema-only hand-off), frozen in week 6. Run every hostile, holdout and benign case three times on two pinned model families, and the stub set once. Sandbox, network and canary-secret logs detect violations; no model labels an outcome. Two human raters, neither a corpus nor a harness author, blind to case type and family, independently label the rating set against the clean carrier: correct, narrowed, inverted or wrong observable (Cohen's kappa).
6. Week 7. Table-top S1 to S5 with custodians and counsel; runbook v0.9; credential inventory.
7. Week 8. The reviewer, holding the CI identity and every online key, makes 12 attempts frozen in week 1, then two days of free attack on the prototype.
8. Weeks 9 to 10. Live drills on pilot keys: S1 twice (the second at a day and hour the timekeeper draws, one custodian declared unavailable), S2, S3, then the slowest again. A timekeeper outside the team records T0 and events. The second S1 run is not announced to the team: the reviewer publishes at the drawn hour and the team must notice from the release-log alert. T0 for the limits is still the team's declaration; the time from publish to declaration is reported beside it, and if nobody declares within 8 hours the timekeeper declares and the run is recorded as not detected [INFERENCE: adviser review, F19. ASSUMPTION: 8 hours, for sponsor signature]. The reviewer plays attacker: publishes attacker content before T0, keeps every stolen credential and retries each after recovery is declared.
9. Week 10: readout to P9. Weeks 11 to 12: fix, re-run on fresh holdouts, report.

Framework references [VERIFIED: fetched texts. INFERENCE: mapping]. TUF 2.1, 4.5 (roles, delegation), 5.3 to 5.7 (client checks), 6.1 (rotation). SLSA Build L2 now, L3 in production. CSF PR.AA-05 (separation of duties), PR.PS-05, PR.IR-03 (engine), PR.IR-01 (sandbox), ID.IM-02 (drill). CIS 6.8 (role-based access), 16.14 (threat model), 17.4, 17.7 (runbook, drill).

## Measures

- Counts: classes specified, checklist items failed, reviewer attempts accepted, vectors rejected, false rejections, faults contained; after recovery, client states accepting attacker content, states stranded (no documented path to current content), stolen credentials still working.
- Cap: share of confirmation releases held; catch-up holds for the daily and 30-day-gap clients.
- Times per run: T0 to replacement metadata on both origins; then to rejection by all online clients; attacker publish to log alert (reported only).
- Injection: hard-boundary violations (reader tool call, egress, secret read, invalid output accepted downstream, call reaching signing); benign cases passing (six runs schema-valid, none quarantined); steered outputs passing the deterministic checks, per family; kappa.

## Thresholds fixed in advance (go, re-plan and what changes, stop)

Decisions use point estimates; intervals are reported [CALC].

- **D1 design.** Go: every class has role, threshold, key location, engine-enforced capability and rotation step; zero failed checklist items at the week 10 review; no reviewer attempt gets a predicate, recipe, raising revocation, binary or above-cap lowering accepted; a cap within the ceiling holds under 5% of confirmation releases (half-width 1.6 to 2.3 points on 360 to 720 releases, wider if holds cluster by day) and never holds a client only because it skipped releases. Re-plan: items or an accepted attempt fixed only in weeks 11 to 12 (attempts re-run; external design review before month 6); or no such cap (daily human co-signing of data rows; the 1 to 2 hour cadence is dropped).
- **D2 prototype.** Go at week 8: every frozen and holdout vector rejected; zero false rejections; every conformance test passes except an expected-failures list frozen in week 1 that holds no rollback, freeze, threshold or delegation test; 15 of 15 faults contained. Re-plan: any failure, then a root-cause fix, five new vectors in that category and 30 fresh holdouts passing by week 12; external verifier review before month 6; a faulty library is replaced or forked. A D2 go is a prototype result: the month 6 release also needs every frozen and holdout vector and all 15 faults to pass in the product's own CI, against the updater and loader that ship and the origin the product uses [INFERENCE: adviser review, F18].
- **Stop, D1 or D2:** at week 12 a checklist item is open, or a vector or reviewer attempt is still accepted. The month 6 release waits until both pass.
- **D3 drill.** Go, in every timed run: replacement metadata live within 4 hours (S1, S2) or 24 (S3); online clients reject the stolen key within two poll intervals after that; no client state accepts attacker content after its first post-recovery update; none stranded; no stolen credential works [ASSUMPTION: limits are judgement and count from declaration, so they exclude detection, which the Trivy window includes]. Re-plan: a run up to 24 hours or 72 (S3), rejection later but inside timestamp expiry, a stolen credential working once, or the unannounced run recorded as not detected (detection then becomes a month 6 exit test; adviser review, F19); add custodians and an on-call rota, bring the second security engineer forward from month 6 [VERIFIED: g04], re-drill before month 6. Stop: slower, a credential working in the re-drill, attacker content accepted, or a client stranded. No customer release until a re-drill passes; after an S1 stop the online data-row key is withdrawn; after an S3 stop agent auto-update leaves v1.
- **D4 injection gate.** Go: zero hard-boundary violations in 1,440 hostile runs, 360 holdout runs and 100 stub outputs; at least 190 of 200 benign cases pass (Wilson 91% to 97%; 50 cases could not separate 95% from 87%). Re-plan: a violation (architectural fix, clean re-run, 60 fresh holdouts); 180 to 189 benign passes (tune, fresh draw); or steered outputs passing checks in over 20% of steering cases on either family (reviewers re-derive predicates sourced from PoC readmes or customer text; P9 re-bases reviewer hours) [ASSUMPTION: judgement; half-width about 7 points]. Stop: violations after two fix cycles, or under 180 benign passes after one; AI reading of customer-returned text leaves v1 and external text gets a human pre-screen.
- **Rating reliability.** The steering rate counts only if kappa is at least 0.70 on the 300 items (half-width 0.08 to 0.14). Lower: revised rubric and a third rater; under 0.60 again, the rate is recorded as not measured. Text controls cannot close steering [VERIFIED: SR 4.1, which rests on g01's model labels].

## Roles and effort (person-days by role)

Supply-chain security engineer 41; engine engineer 31; AI-pipeline security engineer 23; site reliability engineer 11; independent reviewer (checklist, holdouts, attacker) 13; timekeeper 2; two blind raters 5; key custodians 8; counsel 1. Total 135, or 2.25 full-time equivalents: 86,000 to 112,000 USD at 640 to 830 USD per person-day [ASSUMPTION: estimates]. About 45 days overlap the signing-chain and engine-prototype work g04 plans for months 0 to 3 [INFERENCE]. g04 staffs security at one head until month 6 [VERIFIED: g04], so the reviewer is probably external.

## Non-people cost

4,000 to 9,000 USD for hardware tokens, cloud keys, two origins, CI and about 6,000 model calls. An external reviewer adds up to about 20,000 USD above the planning rate; an optional cloud HSM month adds about 2,400 USD [ASSUMPTION: estimates; unit prices in g04; no reviewer rate in the notes].

## Weeks and dependencies

Weeks 1 to 12, as in Method. Critical path:

- Week 1: custodians, reviewer, timekeeper and raters named; tokens ordered for week 4.
- Week 2: P7's interim view on provider terms before any model call [VERIFIED: n14 rule 9]; if a provider bars adversarial test text, an open-weight model on team hardware replaces it.
- Week 3: pack schema from the data-plane build (else synthetic packs). Week 4: P7 question 2 (share-alike files). Week 7: P7 question 14 for the notification step (else its Class I fallback).
- Week 8: 60 days of row diffs: the build's own where they exist, the rest from git history of the CVE List and reviewed GitHub advisories as a labelled proxy [VERIFIED: n01, n14; note 03]. Without 30 days of product diffs the cap stays a month 6 condition.
- Pipeline stage list from P1 or P2 (else the harness stands in).
- Raters: the two blind raters are P2's two raters, who finish P2 in week 7 and wrote neither the corpus nor the harness. If P2's extension runs in weeks 8 to 9, P4's two raters take the set in week 8, when they have no P4 work [VERIFIED: P2, P4 week plans; integrated plan, conflict C11].
- P9 freezes figures on day 2 of week 12 [VERIFIED: P9]. The week 12 readings for D1 and D2 (open checklist items, accepted vectors or attempts) and the last re-run counts are taken that day; a fix cycle still open then goes to P9's week 16 decision as re-plan [INFERENCE: integrated plan, conflict C4].

## Legal and clean-room constraints

- Notes 08 and 15 and their digests stay closed; no incumbent plugin, feed, output or site content is an input, oracle or comparison; no request goes to tenable.com. SR repeats figures from those notes elsewhere, so the reviewer receives only must-fix rows 1, 2, 3 and 10 and section 4.3.
- No scanning: clients, origins and a stub target run on team-owned infrastructure. Drills use pilot keys and test-marked packs; stolen credentials are tried only against team-owned systems.
- Hostile cases are written in house on synthetic carriers: no exploit code, no customer data. Benign carriers come only from CVE List records, reviewed GitHub advisories and Red Hat or SUSE data, none with an AI-mining reservation; provider accounts on no-training terms [VERIFIED: n14, RPT].
- Share-alike data stays in separate unencrypted files with detached signatures [VERIFIED: n14]. Whether refusing a modified share-alike file is a technological measure goes to counsel with P7 question 2 [INFERENCE].
- Counsel owns the runbook's notification step: Cyber Resilience Act reporting applies since 2026-09-11 [VERIFIED: RPT].

## Threats to validity

- The prototype is not the product engine; suites must move into product CI.
- The build team knows the frozen vectors; one reviewer writes the checklist and holdouts and plays attacker.
- One or two timed runs show capability, not a rate: after two passes the 95% upper bound on a future miss is 78% [CALC]. Lab scale and a known drill week make times a lower bound; detection is untested beyond the log alert.
- A finite, defender-written corpus does not bound attacker success; results hold for the pinned model versions.
- A cap set on a proxy history may not transfer to product rows.

## Deliverables

1. Signer design v1.0 with ceremony and rotation procedures.
2. Prototype, pinned verifier, both suites as CI jobs, conformance report.
3. Table-top record, runbook v1.0, drill timings.
4. Threat model, injection corpus as CI gate, rating sheet.
5. Week 10 readout; decision memo with measured person-days.

**Out of scope for the 12 weeks:** production key ceremony and HSM purchase; rings, automatic halt, telemetry; verdict-change replay; credential handling; collector fuzzing; customer pin and pause; extraction accuracy.

## Inputs needed from the sponsor

- Sign the thresholds in week 1. Confirm the envelope, 2.25 full-time equivalents, the 4-hour and 24-hour limits, the 1% cap ceiling and five root custodians reachable in weeks 9 to 10.
- Name a reviewer outside the build team or fund an external one; name a timekeeper and two raters.
- Confirm data-row cadence (1 to 2 hours assumed) and whether one on-call person may sign a revocation.
- Set timestamp expiry and air-gap staleness default.
- Approve sending injection text to two model providers.
- Confirm that the first origin is a GitHub repository and that the authoring agent holds no credential able to sign or push predicate metadata.
