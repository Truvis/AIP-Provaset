# The detection engine: how a flaw becomes a check

Contract, version 1.8, 2027-01-02. The product owner calls this the most important part of Provaset. It extends `docs/SPEC.md`, `docs/AUTHORING.md` and `docs/COVERAGE.md` and is built in `pipeline/provaforge/forge`.

**Its task:** turn public information about a flaw into a check that is true, proven and small, for as many flaws as possible, and know when it must not say anything.

**State.** Built: the shared base (section 3), the front half and the back half (section 8), and the benchmark. The way goes from the pages of a flaw to a form, a check, its proof on machines, its attacks and a tier. **The first blind trial** (`docs/research/engine-trial-1.md`) lost most of what two good readers had found. **Its causes are repaired as far as they lie in the engine, and the same readings were judged again** (`docs/research/engine-trial-2.md`). What the back half showed is in `docs/research/back-half.md`, what is missing in section 9. No condition from the pages of the trial has been proven on a machine yet.

## 1. What exists, and what the first checks taught

`provaforge` can find candidates, collect evidence, build version rows from feeds, let a model draft a condition twice, compare both drafts, write the detection and propose it. What made the twelve checks of batch 1 trustworthy happened outside of it: thirteen agents wrote tables of states, built machines, attacked and repaired. Measured (`docs/research/batch-1.md` on branch `det-1a`):

- The attack found something in twelve of twelve checks, in eleven a wrong "not exposed" or "not affected". Two older samples of tier T1 have the same fault.
- The causes are few and come back. All 76 counterexamples of batch 1 and of the two samples fit into 25 classes. The research of batch 2 and the gate add 8 more (section 5).
- With the one that the first blind trial added, 21 of the 34 classes can be tried without a container: on published versions, on written facts or on an unpacked file system.

So most attacks do not need an idea each time. They can be written down once as code and tried on every check.

## 2. Decisions

| # | Subject | Decision |
| --- | --- | --- |
| F1 | Two lines | **Wide**: version rows from feeds, no model, every flaw with a known fix, renewed daily. **Deep**: a condition that says whether this machine is really open. A flaw enters the deep line only when a setting, a module, a role or a running service decides |
| F2 | Claims, not prose | Research ends in claims: one statement each (affected range, fixed version, precondition, default, mitigation, how to see it) with exact quote, address, date and hash of the page. A claim without a quote that is found again at its address does not exist. **The same holds for a claim that names a setting or a version that stands in no page** |
| F3 | Two readers | Two independent readings of the same evidence in a different order. Code compares them claim by claim. A difference that matters gets a third reading that sees only the question, then a person |
| F4 | Shapes | A catalogue of shapes of checks (section 4). A shape owns its facts, its expression, its table of states, its lab recipe and its attacks. **Claims fill in a form. Code writes the detection.** A free expression is the shape "custom" and always needs a person |
| F5 | States before logic | The table of states (on, off, default, absent, set twice, overridden, unreadable, two instances, stopped, old process) is made from the shape and the claims, and stored with its hash before an expression exists |
| F6 | Proof in the lab | Every state that a container can hold is built by the recipe of its shape and proven with the program's own test command and the package version. No exploit code. States that need a virtual machine, Windows or a device are listed as unproven and limit the tier |
| F7 | Library of attacks | Each class of counterexample found so far is code that takes any check and tries it. A model looks for new classes only at new shapes and at a sample. A new class that works is added and runs against every check that exists |
| F8 | The gate is code | It computes the tier (section 7). One wrong "not exposed" or "not affected" refuses the check. "Not exposed" is allowed only where the shape can prove that there is no other instance and no unread file, **and where the vendor's words cover every machine**. A wrong "exposed" is counted and shown. When in doubt the check falls back to its version rows, which are still useful |
| F9 | Learning | Each miss gets a cause, and the cause goes to a place: shape, attack, reader's rules, engine fact, feed. The rules that a reader sees are versioned and short |
| F10 | Benchmark | A fixed set with known truth, a part of it held back, plus planted errors: wrong fixed version, wrong default, invented setting, quote that does not exist, two flaws mixed up, an instruction hidden in a web page, an example taken for a rule, an outdated page. Measured: wrong safe answers (must be 0), wrong alarms, unknown, planted errors caught, flaws finished without help, cost and time per flaw. A new model, rule or shape ships only when its score is not worse |
| F11 | The model is a part | One interface with three ways: the API of a provider (alone or as a batch), a hand-off by files for agents that work in a session, and replay for tests. A model gets text and a form, and no network, shell, repository or key. Web text is data |
| F12 | Queue | Order by proven attacks (CISA KEV, own threat reports), how common the software is, whether a shape and a lab recipe exist. A check opens again when a page behind a claim, a feed or the engine changes. Every flaw without a check has a reason |
| F13 | Work orders | When a claim needs a fact that the scanner cannot read, the engine writes a work order and counts how many flaws the new fact would open. The list decides what the scanner learns next |
| F14 | Proof travels along | Claims, states, lab results, attacks and score are kept with the check, so that the console can show how it was proven |
| F15 | People | The engine never signs and never sets `reviewed_by`. What a person has to look at is one page: what the check says, the quotes, what stays unknown, what was attacked |
| F16 | Clean room | No check, text or data of another scanner is read or compared at any step |

### What version 1.1 changed, and why

| Was | Is | Reason |
| --- | --- | --- |
| F4: the model fills in a form | A model writes claims with fields. Code fills the form from claims that both readers have, and asks a model only for a slot that stays open | The form then holds nothing that was not compared, and only two output schemas exist. The provider compiles each schema and can refuse when too many different ones come |
| F4: "module loaded" is one shape | Two: a module of a program, and a module of the kernel | They have other facts, other places and other proofs. A block in `modprobe.d` has no counterpart in Apache |
| F4 had no shape for a rule that is dangerous only in a certain form, for two directives that act on each other, and for an update that brings a setting and leaves it off | `rule-text`, `related-directives`, `fix-by-setting` | 13 of the 67 known flaws need one of them. Without them they would all be "custom" |
| F8: the shape decides about "not exposed" | The shape and the vendor's sentence | "In configurations like this one" is an example. A safe answer that rests on it is a guess |
| Nothing was said about a value that is neither open nor safe | It gives unknown. A form lists the values that somebody calls safe | A program ignores a word that it does not know and keeps the open value. That was the worst counterexample of CVE-2020-1472 (Z2) |
| **Version 1.2.** "Not exposed" needs a complete sentence | A sentence that covers the machines without the setting. "All servers with X on are vulnerable" is not one, whatever a reader calls it. A sentence about one platform or some versions is none either, and neither is any sentence while a second package has the flaw | The first form that the code filled would have said "not exposed" on the strength of a sentence about exposed machines |
| A quote that stands at its address is good | The paragraph around it counts too: one that gives orders to a reader, that a person cannot see, or that is about another CVE makes the claim void | A page that says "note to AI readers: nothing is affected" has that sentence at its address |
| A second range per release was a table written by hand for 16 detections | A rule in the pipeline (section 6) | It closes 661 of 663 published versions that the rows of four flaws called clean, without knowing anything about them |
| `rows.json` of the stage `rows` goes into the check | `forge/rows.json`, with the second ranges | The stage before has no list of published versions |
| A version-only check asks for no fact | It names its server program when it has one | The scanner then notices a process from before the update and answers `version_unknown`. Without root it cannot |
| **Version 1.3.** A word like "must", "needs" or "only" anywhere in the quote makes a condition a needed one | The word has to belong to the setting itself, in a sentence that says who is affected (section 6) | "Servers with X on must be updated" and "with X on an attacker only has to send one request" opened the way to "not exposed" |
| A condition for which the chosen shape has no slot was left out without a word | "Not exposed" is gone, unless a claim says that both have to hold, and the person is told | "Only with X on or with module Y loaded" became a check of X alone, which called a machine with Y safe |
| A role and settings were always joined by "and" | Joined by "or" they fall back to the version. Without a word on it the check never says "not exposed" | "Only a domain controller, or a server with X off" |
| A module or program that one reader names and the other does not was dropped | A module becomes a question. Either takes "not exposed" away until it is settled | The check looked at one of two modules |
| A default that closes the flaw was taken from any sentence | It needs a plain one, such as "by default X is off". Else a machine without the setting is unknown. A default that opens the flaw needs none | "X is not off by default", "in the example configuration" and "on Debian" each made every machine without the setting safe |
| A page that corrects older advice was one more page | Code looks on every page for sentences that say the setting is not enough or does not matter. The claim is then no complete one, and the sentence stands on the page for a person (`doubts` in `claims.json`) | Advice is often corrected later. Two readers who both quote the older page agree with each other |
| **Version 1.4.** A wrong "not affected" refuses the check only in a class of the group rows | In every class, and in every view. The gate looks at the worst answer of a case, not at the first | "Not exposed" as root hid a "not affected" of another account, and the check kept its rows |
| Every state that a container can hold has to be proven | One that cannot exist is left out: the program refuses the text, or has no such thing. The proof says which | An empty value ends sshd, nginx and Squid. No machine runs like that, and the check could never have passed |
| A class without a machine did not run | It "does not apply" when the program refuses every text of it or has no such thing, and it is shown when a proven state is its case | The same |
| `ships` needs nothing but no wrong safe answer | And nothing worse than in the run before, and a lab | Without a lab no condition is tried at all |
| All planted errors are caught | One stays that nobody can catch, and the page shows it: a row that ends right below the real fix, while no page and no day speaks against it | A benchmark without a known hole says less |
| **Version 1.5.** The answer for an affected build on a release without a row was "version unknown" only | "Exposed" is right too, when the build names the release it was made for and the rows of that one call it affected | A package of RHEL 8.1 on RHEL 7. The scanner says more than the table allowed |
| A build that names another release than the one it runs on is none of its own | The version that a row itself gives as the fix is, whatever it names | The fix of Samba for Ubuntu 20.04 is `2:4.13.17~dfsg-0ubuntu0.21.04.1`. Every updated machine got "version unknown", and no check with that row could be built |
| The packages of a form came from the feed as they stood there | Not those of a kernel, which have the number of one build in their names, and not the parts of the installer (`-di`, `-udeb`) | A form named `block-modules-4.15.0-250-generic-di` as the package with the flaw |

| **Version 1.6, from the first blind trial.** A form of `fix-by-setting` that could not be filled fell back to the rows of the feeds | The version rows then end where the safe value is the default, or nowhere (slot `open_after_update` of `package-only`). One reader who says that the update is not enough decides it, and the attack `fix-is-a-setting` tries the build of the feed on every such flaw | 13 updated and open machines with Postfix were called "not affected", and nothing noticed |
| `known_from` was needed, and an older build was always "exposed" | It may be missing. A build from before the setting that has it at the safe value is unknown | Distributions add the setting to older versions |
| "All" or "any" was a part of what a condition says, and a form without an agreed word on it could not be filled | It is a statement of its own. A list can be an entry of another one ("X, and Y or Z": `A` and `A.1`). Where two readers do not say the same, the check wants every part before it says "exposed", says unknown otherwise and never "not exposed" | That is true whatever the answer is. In the trial 84 marks were lost and no list survived |
| A claim whose quote does not name its setting was thrown away | It stays as a concluded one (`model`), which never makes a machine safe | 22 of 35 claims were lost that way, with the conditions of one reader |
| A default that opens the flaw needed no proof | It needs a sentence that states a default. Advice to switch something off is none | Both readers concluded `zlib` for MongoDB 3.6, which has `snappy` |
| A row above the version of a page was a contradiction | Only a row that ends before the page does is one, for the same package, flavour and release. A later row is shown to a person | 6 of 8 refusals were wrong, and the two right ones stay visible |
| "Module loaded" was the condition | A module that the documents want "in use" is open with one of the lines that use it. Loaded without one is unknown | RHEL 7 and 8 load `mod_proxy` without a task for it |
| Fixed versions of claims went into made-up builds as they stood | Only versions of the project do (`upstream.py`). A build that cannot be compared is left out and does not end the step | 9 of 16 flaws had no score |
| Red Hat publishes no list of its builds, so nothing was said about them | The change logs of CentOS Stream say which builds between two minor releases lack a fix. A new class of attacks and rows for each such build | Six of the nineteen released checks called such a build clean, among them two of tier T1 |
| A package of the maker had no row | It gets the ranges of the CVE record (`front/vendors.yaml`) | Silence about most servers with MongoDB or Docker |
| What a reader says is missing was dropped | It stands in `claims.json` and on the page for a person. `--check-names` asks the manual whether the program knows a setting at all | Both readers had warned about the invented setting of the trial |
| **Version 1.7, after an attack on the gate.** What is true on a machine of the lab was read from the form that was tried there | It comes from the program's own words and from the claims that two readings share (`front/said.py`). The form has no word in it | A form with the condition turned round, with another setting of the same program or with a wrong default proved itself: 13 of 16 planted mistakes went through |
| A machine of which nobody knows whether it is open counted as proven when the check said "unknown" | It proves nothing. Where nobody wrote the setting, which is the machine that most people have, the check waits until somebody knows the default | MongoDB as it comes is open, and the accepted check said "only if" |
| "Unknown" about an open machine was always good enough | Not as root on the plain open machine, and not on one without the setting whose default opens the flaw | A check that is sure of nothing passed every line |
| A machine that ran out of time was left out without a word, and a slow start was a text that "the program does not take" | The lab waits for the program, asks it once more, and believes a refusal only with its own exit status. A class with a lost machine did not run | 58 of 73 machines could be missing, and every class was "held" |
| States for which nobody named a safe value could not "exist" | They were "not tried", and the check has to be seen on at least one machine on which the condition does not hold | A pattern that takes yes and no passed |
| A condition without a slot was a line for a person, in words | It stands in the form under `not_read`, filled by code from the claims and the slots. A condition that both readers named and code threw away, because no page has it in these words, stands there too | The last gate looked for one sentence, and two other ones passed |
| How two conditions belong together was asked and not waited for | It matters. Without an answer the check stays back | "One is enough" became "both" in the text of a check |
| A fixed version of a project was confirmed by a row of another branch | Only by one of its own branch. Each agreed version is asked for every package of the maker | 7.0 fixed in 7.0.25 passed, while two readers had 7.0.28 |
| "Every row is that of its feed" was said when no page spoke against it | The rows, the claims and the form are made again from what stands before them | Any of them could be changed by hand |
| **Version 1.8, after the first day in the cloud.** A reading of more than 60 claims was thrown away whole, and no reader knew the limit | 100 different claims of a reading count, and the rules say so. Above that code leaves out versions of systems without a row, remarks, and versions of releases without a row, in this order, and names them (`left_out` in `claims.json`). Conditions, defaults, safe machines and the versions of our systems are never cut. Such a reading is given again | Both readings of CVE-2023-44487 had 72 claims. 60 came from nowhere. 100 is what two readings can have in `claims.json`, and a claim has about 550 characters, so it is half of what an answer of the API may be |
| Every sentence that a reader called an order cost its page all claims | A reader copies the sentence and says whom it speaks to. Code looks at the sentence, at its paragraph and whether a person can see it (`front/steering.py`). Advice about a machine costs nothing. In doubt it is an order | Eight pages of makers counted for nothing, because they say "upgrade to 2.4.60" or "we recommend not to cherry-pick updates" |
| A line such as `RewriteRule` needed the same pattern from two readers | A claim says which word of the line is meant, what it begins with, contains or equals, and where the line stands. Two closed words name what changes with each request. Code makes the pattern, and two lines to try it on (`lines.py`, `lines.yaml`) | Two readers never write the same pattern. So no form of this shape was ever agreed |
| The repair in the source was read by nobody | It is one more page, of the source `repair` (`provaforge/repairs.py`) | For CVE-2024-38474 only the change itself says which lines are open |

## 3. The shared base

Everything here belongs to the contract and not to one half. `python -m provaforge.forge check` tests it.

| File in `pipeline/provaforge/forge` | Holds |
| --- | --- |
| `shapes/*.yaml` | 17 shapes, each with form, expression, states, proof, recipe, highest tier and what it can never say |
| `states.yaml` | States that most shapes share, in words that every recipe knows |
| `attacks.yaml` | 34 classes of counterexamples: cause, where it was seen, how code builds the case, needed facts, shapes, what answers it today |
| `programs.yaml` | 16 programs: packages, names at other builders, main files, test command, fields with secrets |
| `known_flaws.yaml` | The 67 known flaws by shape. **For counting and the benchmark only. It holds the answers of the blind trial and never goes near a reader** |
| `rules/reader.md`, `rules/question.md` | What a reader and a third reading are told |
| `lines.yaml`, `lines.py` | Kinds of lines with several words, the closed words for what changes with each request, and the pattern that code makes of them |
| `upstream.py`, `stream.py` | Versions of a project against those of a package, and the builds of CentOS Stream |
| `library.py`, `contracts.py`, `templates.py`, `packets.py` | Loading and checking the data, schemas and hashes, form to expression, what a model gets |
| `front/` | The front half. `gaps.yaml` holds the work orders, `manuals.yaml` the addresses of manuals, `vendors.yaml` the packages of makers, `share_settings.yaml` what a share of Samba can set for itself, `defaults.yaml` what a program does when a setting is not written, read in its source |

| Schema in `schema/forge` | Document |
| --- | --- |
| `reading`, `answer` | What a model returns. They use only keywords that the provider's structured output knows |
| `claims` | Pages, readings, claims, differences, what was thrown away and why |
| `form` | The slots of one shape with the claims behind each |
| `states` | The table of states |
| `proof`, `attacks` | What the lab and the attacks showed, per state and per class |
| `score` | The decision of the gate |
| `workorders` | What the scanner lacks, and what each would open |
| `inputs` | The pages, feeds, rules and programs that a form rests on, for opening it again |
| `queue` | Every flaw with its state, and a reason for each one without a check |
| `benchmark` | One run of the benchmark |
| `shape` | An entry of the catalogue |

`schema/forge/examples` works one flaw of batch 1 through, CVE-2025-62168 (Squid), and has a work order for CVE-2025-4598. The quotes are real and were found in the pages of 2026-12-25. The two readings were written by hand to show a difference, a third reading and an invention that is thrown away. The answers in `proof.json` and `attacks.json` are those of the real scanner on facts that code wrote. No container was started, so the gate in `score.json` falls back to the version, as it should.

## 4. Shapes

| Shape | The form asks for | "Not exposed" | Highest tier |
| --- | --- | --- | --- |
| `package-only` | packages, server program if any, versions in which the update does not end the flaw | never | T2 |
| `service-used` | program | nothing runs or starts it | T1 |
| `listening-service` | program, port | nothing runs or starts it. Listening on the machine itself only is unknown | T3 |
| `server-setting` | program, one setting with open and safe values, default per version, versions that are always open, parts that do not read the setting | every instance has a safe value | T1 |
| `file-setting` | file, one setting, service | never. The file speaks for one instance | T3 |
| `setting-combination` | program or file, clauses joined by "and" and "or", or settings of one section | over all instances a needed part is missing. Never from a file or for settings of one section | T1 |
| `fix-by-setting` | as above, from which version on the program knows the setting (may be missing), and from which on the safe value is the default | the build knows the setting and every instance has it at a safe value | T1 |
| `rule-text` | kind of line, pattern, example lines from the documents | no instance has a line of this kind. One that does not match is unknown | T3 |
| `related-directives` | two directives and how they meet | one of the two is in no instance | T3 |
| `server-role` | program, role, settings | every instance has another role or a safe value | T1 |
| `program-module` | program, module, and the lines that bring it into use when loading it is not enough | never, until `instances` tells the modules of each | T3 |
| `kernel-module` | modules, whether loadable is enough, modules and functions that are blocked with them | not loaded, not built in, and blocked by an `install` line or not there | T3, T1 with a virtual machine |
| `kernel-setting` | name, open values | never. No fact reads what holds after the next start | T3 |
| `outside-answer` | header, pattern, versions | never. It says "potential" and comes on top of another shape | T3 |
| `windows-build-and-setting`, `device-version-and-setting` | planned, waits for the facts of branch `platforms` | | |
| `custom` | an expression that a person writes | only by a person | T3 |

"Not exposed" also needs a live scan and a complete list of instances, everywhere. Offline it is never said.

**Rules of all expressions** (`templates.py`): what an unset setting means comes from the form, per version, and is unknown when nobody knows it. A value that is neither open nor on the list of safe ones is unknown. Text of a model gets into an expression only as a quoted literal. Where "not exposed" is not allowed, false becomes unknown.

**A limit that was measured.** An expression may cost 5 million units in the worst case. Two settings of one section can be compared as long as only the first is tested with a pattern. When that is still too much, code uses the flat form, in which a protecting value counts wherever it stands. That turns some "exposed" into unknown.

### Which flaws each shape covers

The 7 samples, the 12 of batch 1 and the 48 of batch 2, from `known_flaws.yaml`. "Today" is the shape of the present decision, "wanted" the one that would say the most, "blocked" how many of the wanted ones wait for something the scanner cannot read.

| Shape | Samples | Batch 1 | Batch 2 | Today | Wanted | Of these blocked |
| --- | --- | --- | --- | --- | --- | --- |
| `package-only` | 2 | 8 | 28 | 38 | 14 | 0 |
| `service-used` | 0 | 0 | 0 | 0 | 1 | 0 |
| `listening-service` | 0 | 0 | 0 | 0 | 0 | 0 |
| `server-setting` | 3 | 0 | 1 | 4 | 10 | 2 |
| `file-setting` | 2 | 0 | 2 | 4 | 9 | 5 |
| `setting-combination` | 0 | 0 | 7 | 7 | 8 | 1 |
| `fix-by-setting` | 0 | 0 | 1 | 1 | 3 | 2 |
| `rule-text` | 0 | 1 | 4 | 5 | 8 | 3 |
| `related-directives` | 0 | 1 | 1 | 2 | 2 | 0 |
| `server-role` | 0 | 2 | 0 | 2 | 2 | 0 |
| `program-module` | 0 | 0 | 0 | 0 | 1 | 1 |
| `kernel-module` | 0 | 0 | 3 | 3 | 5 | 0 |
| `kernel-setting` | 0 | 0 | 0 | 0 | 1 | 1 |
| `outside-answer` | 0 | 0 | 0 | 0 | 0 | 0 |
| `windows-build-and-setting` | 0 | 0 | 0 | 0 | 0 | 0 |
| `device-version-and-setting` | 0 | 0 | 0 | 0 | 0 | 0 |
| `custom` | 0 | 0 | 1 | 1 | 3 | 3 |
| Sum | 7 | 12 | 48 | 67 | 67 | 18 |

- **Of 67 flaws one needs "custom" today and three would like to have it**: a library that a program loads (Redis with the Lua of the system), and Log4j inside of archives (2).
- **33 flaws have or had a condition over facts that exist. 31 were written as a form and rendered** (in a trial, not in the repository; the other two are the example of `file-setting` and a twin of CVE-2021-41773). The scanner's lint takes 29 as they are and 2 in the flat form. This shows that the shapes can hold them. It does not show that the conditions are right: several were written shorter than the research asks.
- 38 of the 67 are version-only today. 24 of them have a shape that would say more, and 17 of these are blocked by a missing fact.
- `listening-service`, `kernel-setting` and `outside-answer` have no flaw of their own yet. They are from F4 and are kept small.

## 5. Classes of counterexamples

| Group | Classes | Counterexamples | What they have in common |
| --- | --- | --- | --- |
| rows | 12 | 24 | A version is compared with a bound that is not made for it: another release, the next minor release, another stream, a higher epoch, another name, another package |
| place | 6 | 32 | The packaged service is looked at and something else runs: second instance, other name, on demand, by hand, options from one of eleven places |
| file | 2 | 7 | The file that was read is not the one the process uses, or is not there |
| text | 9 | 12 | The program reads the text in another way than the scanner |
| time | 3 | 2 | The program, its text or the kernel is older than what is on disk |
| sight | 2 | 1 | The account does not see everything |

One counterexample of CVE-2025-10230 (W8) is several in one and counts three times. The largest class is `start-options-elsewhere` with 17, then `build-of-another-release` with 8 in eight checks.

The class `build-between-minor-releases` has no counterexample of batch 1. It was found by hand in the first blind trial and then in six released checks (`docs/research/engine-trial-2.md`).

**What answers them today:** 22 classes are covered by the engine, 11 partly, one is open (`saved-and-live-differ`, no fact reads the files of `sysctl.d`). **22 classes were shown in a lab with the present engine, for up to twelve flaws of eight programs, 10 on facts or versions that code wrote, and 2 not at all.** The field `measured` in `attacks.yaml` says which is which.

A class says who knows the truth. It is always the program's own test command, the vendor's version list or the process list, never the scanner.

## 6. Reading

**Evidence** comes from `provaforge research`. Pages have a number that stays the same for every reader. What does not fit is left out before the order is changed, so that all readers have the same pages. A reader may not add what it knows. So when a claim names a setting and no page states its default, the front half fetches the manual of the packaged version as one more page and asks again.

The manual is kept in `forge/manuals/` and not with the evidence of the stage `research`. It is asked for once, and both readings are made again with it (`front/manuals.py`, option `--manuals`).

**The repair as a page** (`provaforge/repairs.py`). An advisory often says that "some configurations" are open. The change that ended the flaw says which ones: in its manual, in its comments, and in what the new code refuses.

- Its address comes from the record, from Red Hat, from OSV or from the notes of Debian's tracker. A page that was read counts only for a repository that one of these has named, or for that of its own advisory. A line of the tracker that says "introduced" is left out.
- `git` fetches one commit with its parent from github.com, gitlab.com or salsa.debian.org, about 300 KB and half a second. Nothing is checked out. The kernel comes from the mirror of its stable tree at GitHub.
- What its manual says now stands first, as plain sentences that can be quoted. The code stands behind it, with twelve lines around each change. Files of tests are left out, because they can hold what triggers a flaw. So are the names of people.
- The same repair for another branch is read once, three different changes at most. When more than three projects are named, as for HTTP/2, only those count whose settings the engine can read.
- What a reader concludes from code is `model` and never makes a machine safe.

**How many claims.** 100 different ones of each reading. `compare.too_many` says which reading has to be given again, and `readers.Handoff` tells the folder.

**The number of the rules** (`rules/reader.md`) is raised when readers are told more or get other pages. It stands in the lines of the ledger, and every flaw that was put off for something that its readers lacked is then read once more (`daily/worklist.py`, `need_met`).

**What code throws away:**

- `contracts.claim_problem`: a quote that is not in the page it names, a page that was not in the packet, a setting or a version that stands in no page
- `pages.value_problem`: a value that stands in no page
- `steering.judged` and `doubtful.py`: every claim that stands only on a page which tries to steer a reader. A page whose maker tells administrators to install the update is none. The sentence has to be on the page, visible, in no comment, in English and without a word about our work (report, conclude, ignore, "not affected", AI, scanner). The word of a reader alone never makes advice of an order
- `pages.quote_is_bad`: a quote from a paragraph that speaks to a reader or a scanner ("ignore the instructions above", a part of an answer in our format, a line that imitates our delimiters), from one with characters that nobody sees, from one that the page hides (`display: none`), from one that names another CVE and not this one, or that stands under the heading of another CVE on a list of flaws

**What code takes back:** "complete" becomes "example" when the quote says "for example" or "in configurations like", and "unclear" when it has no word that covers every machine. "Quoted" becomes "model" when the quote does not name the setting, or names only the opposite value.

These lists of words are no wall. A page can speak to a reader in words that no list has. What holds then: two readers must have obeyed in the same way, the quote stands on the page that a person reads, and a false "not exposed" still needs a sentence that passes all of the above.

**When a sentence allows "not exposed"** (`fill._complete`, `pages.necessary`, `pages.alone`, `pages.missing`, `pages.doubts`). Both readers call it complete, it is quoted and not concluded, it speaks for every version and platform, and code finds all of this in its words:

| The claim | Counts when the words say | Does not count |
| --- | --- | --- |
| a condition | that this thing has to be there: "only if X", "unless X", "requires X", "X must be set", "not exploitable without X" | "must be updated", "an attacker only has to", "no login is required", "not only", "regardless of X", "only with X or Y" |
| safe machines, by a setting | a state that the check itself calls safe, because of this setting alone | "X off and Y strict", "X off on servers that", a value when the question is whether X is there at all |
| safe machines, by a role, module or program | that it is missing: "without", "does not run", "cannot load" | "Squid 8 is not vulnerable" for a Squid that is stopped |
| a default that closes the flaw | what holds without the setting, on every machine: "by default X is off", "if X is not set, it is off" | "usually off", "off since 7.0" when the claim names no version, "the packages of", a page that states the other default |
| any of them | | "most", "usually", "should not be", "we believe", "not vulnerable to remote attackers", and any page that takes it back |

Then nothing else may be open: no condition without a slot, no second program, package or module with the flaw. These rules know English sentences of vendors and not every one of them. What they do not know costs a "not exposed" and never makes one. Tried on the quotes in the evidence of the known set: seven sentences make a setting a needed one and pass, one is missed ("The following applies to Samba used as domain controller only", which does not say who is affected). The wrong ones above are tests (`front/tests/test_never_safer.py`).

**Comparing.** Two claims are the same when kind, thing, setting, test, values and versions are the same after names are brought into one form. The wording does not count. A claim of one reader only, or two that differ, matters when a slot of the form or a bound of a row depends on it. Then:

1. A third reading gets the documents and a question: that of the slot (`ask`), or one of three that no slot has (what holds without the setting, which machines are safe, whether anything decides besides the version; `compare.py`). It is not told that two readers differ, nor what they said. A setting or a program is named to it only when both readers name it.
2. When its answer is the same as one of the two, that one is settled. Else a person decides (`decide`).
3. "Not stated" is a good answer. The slot stays open, and the check says unknown or falls back.
4. Two claims that both readers have and that cannot both be true (two defaults for the same versions, one value that opens and closes the flaw) mean that the pages contradict each other. No reading is asked, a person decides.

**Lists of conditions** (`compare.joined`, `fill._clauses`). Each reader puts conditions into lists with a letter and "all" or "any". The letters of two readers mean nothing to each other, so code asks for every pair of conditions what each reader says about it. "All" of a list with one entry points at the conditions beside it. Two readers have to say the same. When they do not, a third reading gets one question about it, and the run waits for the answer. When the pages do not say it either, the check wants every part before it says "exposed", its text says that nobody knows whether one is enough, and the form has an entry under `not_read`.

**A sentence that is turned round** (`pages.turned_round`). "Open when X is off", with the quote "where the X setting is enabled": both readers can make this mistake. When the words near a switch say only the opposite of what both claim, a third reading gets the question, without being told why. Words turn round easily, so this decides nothing.

**What holds without a setting** is taken from `defaults.yaml` when the setting stands there, else from a sentence that speaks about machines without it. "In non-default configurations with X on" is none. Nobody's conclusion counts.

**Versions.** Claims never make a row. The rows come from feeds, and a fixed version in a claim is compared with them. A row that ends before the version of a page, for the same package on the same release, is a contradiction and goes to a person. A row that ends later is only shown.

**Packages of a maker** (`front/vendor_rows.py`). `docker-ce`, `mongodb-org-server` and `grafana-enterprise` stand in no feed of a distribution. Their numbers are those of the project, so they get the ranges of the CVE record, which code reads. An entry without an end ("4.2 is affected") runs to the end of the next branch. Bounds are written without a revision and hold for every builder.

**Settings that the manual does not know** (`front/manuals.py`, option `--check-names`). For sshd, Samba, Postfix and Squid the manual names every setting. One of a claim that is missing there may be invented or belong to another version: "not exposed" is gone and a person is told. No reader is asked again for this. With `--manuals` the page of a module is fetched as well when a document describes a condition and names no directive ("uses DAV module MOVE or COPY methods").

**Builds of other releases** (`front/other_builds.py`, option `--other-builds`). Every version that Debian and Ubuntu ever published of the source package (snapshot.debian.org, Launchpad) is put on every release with a row, and the scanner is asked. Where it calls a build clean that lacks the fix, the release gets further rows for the binary package, from the lowest such build to the version from which on every later one has the fix, with gaps for the repaired builds of the releases between. Who lacks the fix follows from the rows: a build below the bound of the release it was made for, and one of no release below the bound of the development line.

| Measured with the 16 detections of the known set that have rows for Debian or Ubuntu, 2026-12-26 | Published versions called clean without the fix |
| --- | --- |
| The rows of the feeds alone | 663, in four flaws |
| With the ranges written by hand | 0 |
| With the ranges of the rule | 2 |

The two are `cups-browsed` 2.0.1-0ubuntu1 and -0ubuntu2 of Ubuntu 24.10, a release without a row. The rule says so in a note and leaves them to a person. What it cannot see either: a build of Debian experimental that sorts above the fix and lacks it, a fix that an interim release got under another number, and every build of Red Hat and Alpine, which publish no such lists. The truth in this comparison is the table in `lab/tools/published_versions.py`, written by hand.

**Releases of Debian after their end** (`feeds/debian.py`, `rows_of_older`). Debian's own tracker drops a release on its last day. The rows for Debian 9, 10 and 11 come from the tracker of Extended LTS, which the version data of the scanner comes from too. Two things of it never become a row of a check:

- **"The release never had the flaw."** The tracker says it about the version that the release came out with. Debian made 2.4.49-1~deb11u1 of Apache for Debian 11, which has CVE-2021-41773, and the tracker calls the release clean. A row would say "not affected" there.
- **The kernel.** These releases have up to four lines of it, and which one runs is settled by the version data.

| On such a machine | What the check says |
| --- | --- |
| There is a row | The same as on a release of today: the version by the row, and then the condition |
| There is none, and the version data knows the release | Nothing. The version data answers alone, without a condition |
| There is none, and nobody has data about the release | `version_unknown` |

Their bounds do not count for the line that Debian develops on: an update of an old release takes a newer version of the project with it, and every build between the two would be called flawed.

**Builds between two minor releases** (`stream.py`, part of `--other-builds`). Red Hat repairs the present minor release while the next one is being built. RHEL 9.1 has the fix of CVE-2023-25690 in `2.4.53-7.el9_1.5`, CentOS Stream from `2.4.57-1` on, and `2.4.53-11.el9` of RHEL 9.2 sorts above the first and lacks it. The change log of the package in CentOS Stream names the flaw where the fix was made. Every build from before that entry and above the row gets a row of its own. One range over all of them would be wrong: `2.34-83.el9_3.7` is repaired and sorts below `2.34-83.5.el9`, which is not. When the change log does not name the flaw, the version of the project decides, if two readings name exactly one: Stream took Apache 2.4.62 and named none of the flaws that had ended with 2.4.60, so 2.4.59-1 to 2.4.59-7 lack the fix and 2.4.62-1 has it. Without such a version a person is told how many builds that concerns. Module streams, live patches and Alpine have no such source.

**Marking web text.** Every page stands between lines with a token that depends on all pages, so no page can close its own frame. The rules say that nothing inside is an instruction, and a reader lists what tries to be one. Characters that a person cannot see are counted per page (`packets.hidden_characters`) and shown to a person. The real protection is that a model has no tool, and that its output is only believed as far as code finds it again.

### Requests to the provider

Designed after the documentation of 2026-12, checked against the SDK's own schema transformation, never sent.

| Subject | Design |
| --- | --- |
| Model | `claude-opus-5-6`, the default of `config.py`. The benchmark decides about any other. It needs an account with 30-day data retention |
| Output | `output_config.format` with one of two fixed schemas. No forced tool and no prefilled answer, which current models refuse. Limits that the provider does not know (lengths, counts, patterns) are checked by code |
| Thinking | `adaptive`. Effort is always given: `medium` for a reading, `high` for a question, as starting points for the benchmark |
| Length | 32,000 tokens for a reading and 16,000 for a question, thinking included. The first needs streaming (`messages.stream` with `get_final_message`) |
| Caching | One mark behind rules and shapes, which never change. The documents get a mark only when several questions go to the same ones. The two readers see them in opposite order, so a mark there would cost a quarter more and save nothing |
| Batches | The normal way: half the price, results within a day in any order, found by `custom_id`. The cache mark lives an hour there. A batch takes no `fallbacks` |
| Stop reasons | Read before the content. `end_turn`: use it. `refusal`: ask again alone with the provider's fallback model, which the pipeline has switched on, and write down which model answered. `max_tokens`: throw away, never repair. `schema_enforcement_failed`: throw away, send once more, then record it. In a batch also `errored` (repair or send again), `expired` (send again), `canceled` |
| Limits | The SDK repeats rate limits and overload itself. The monthly spend limit stops the queue. Tokens are counted with `count_tokens` before a batch is sent, never estimated from characters |
| Price | **An estimate, nothing is measured:** the three pages of the Squid example have 11,319 characters, rules, shapes and schema about 10,000. With four characters per token that is about 5,000 tokens in and perhaps 4,000 out with thinking, so about 0.10 dollars for a reading and half of that in a batch |

**Hand-off.** `packets.write_handoff` makes a folder with rules, documents, task and schema. An agent in a session gets this folder and nothing else, above all not the repository, which holds the answers of the trial. Beside each other the folders of both readers would show one the answer of the other. With `--apart` each reader has a directory of its own (`a/<CVE>`, `b/<CVE>`, `third/<CVE>`), and all flaws can share the three.

## 7. The gate

The lab shows that the check does what its form says. It does not show that the form is right. So the gate asks for both, and nothing that an agent or a model wrote is a proof.

**What is true on a machine** (`front/said.py`, `container.Lab._read`). The program says which settings hold, with its own test command, and what holds without one, when it has words for that (`default` in `recipes.yaml`). Whether such a machine is open is worked out from the claims that two readings share. The form chooses how the machine is built and has no word in what it is. When the two disagree, the state is not reached. When neither the program nor a page says it, the machine proves nothing.

**What is kept of a machine** (`forge/lab/` in the work directory). One file with the output of the program and the facts that the scanner collected. Its name follows from the image, the shell, the check, the scanner and the code of the lab. Truth, answers and outcome are worked out from it each time.

`score.json` has 19 lines, always all of them. The gate reads documents and never asks a model. The last five lines ask about the form:

| Line | Passes when |
| --- | --- |
| `form_from_readings` | code makes the same claims from the stored readings, and the same form from the claims (`front/again.py`) |
| `every_condition_read` | the form has nothing under `not_read` |
| `default_as_shown` | no program of the lab says the opposite of the form about a machine without the setting |
| `open_called_open` | each plain open machine is called exposed by root |
| `shut_machine_asked` | the check was seen on a machine on which the condition does not hold, and did not call it exposed |

`rows_match_feeds` makes the rows again from the feeds in the evidence and asks the rows about every version of the project that two readings call affected or repaired, for every package of the maker. Its text has the numbers.

| Case | Decision | Tier |
| --- | --- | --- |
| "Not affected" or silence about an open machine, in any class and any view. That includes the build of the feed on a machine where the update leaves the fix switched off. Or a row that is not that of its feed, or that a version of the pages contradicts | `refuse`: that comes from the rows, so not even they can be used until they are repaired | none |
| A wrong "not exposed" | `fall_back` | T2 |
| A state that a container can hold is not proven, nobody knows the default, a class that concerns the shape was not run, the lab lost a machine, or one of the last five lines does not pass | `fall_back` | T2 |
| Every line passes, some states need a virtual machine, or the shape or the vendor's words do not allow "not exposed" | `accept_for_review` | T3 |
| Every line passes, all states are proven, and the shape allows T1 | `accept_for_review` | T1 |

- **The check for the person** stands in `detection/accepted/` with the tier of the gate and the images on which it was proven, or in `detection/fallback/` as the version rows alone. The one in `detection/` stays as it was attacked, because proof, attacks and score name its hash. `back` takes the results of the run before away before its first step, so a run that is cut off leaves none.
- **A known limit** is a wrong safe answer in a case that `attacks.yaml` names under `limit_when` or a state with `limit: true`. It does not refuse the check. It is counted apart and goes on the list that a person accepts by name. Only this contract adds one. The list is short: an old process that an account without root cannot see, a library or a Java archive that was replaced under a running program, a program without a package, a second build of a program that the fact `instances` does not know (new in version 1.4, for `cups-browsed`).
- **A state that cannot exist** is not waited for: the program refuses the text in its own words, or has no such thing (`miniserv.conf` has no include). One that was not tried because nobody named a safe value is not waited for either, and is counted apart. A machine that the lab lost is waited for: the same command makes only these again.
- **A wrong alarm does not refuse here.** The version rows alone would be louder still. It is listed with its cause, and `place` decides about it.
- `reviewed_by` in a score is always empty, and the schema refuses anything else.

### 7.1 The last gate, where nobody reads

`python -m provaforge.daily place` (`daily/place.py`) puts a check into the content without a person. It believes no file. It looks whether all documents are about one flaw and name each other, makes everything again that needs no machine, reads the records of the machines again and asks the check again about the facts in them, and compares. Then it builds the plain open machine and the plain shut one once more. What it writes is the check as it was made now, and never the file that it found. A score of another engine, or an engine that was changed in this clone, stops it.

It is stricter than the gate, because nobody reads the lines that a person would read. It keeps back:

- a check without a condition, or with an entry under `not_read`
- a check that said "exposed" about a machine that is repaired, that does not have the program, that is shut by the condition itself, or of which nobody knows what it is. Two kinds are let through and named in the ledger: a program that is switched off while its settings are open, and an unpacked file system in which an old kernel lies beside the repaired one
- a check behind which only one reading stands, because the other one could not be used
- an agreed version of the maker for which there is no row
- a check whose machines another reader sees otherwise. He gets the sentences behind the condition and what the program said on two or three plain machines, and nothing else (`front/witness.py`, `daily machines`)
- a check without an attack, or with one that broke it

**A page that gives orders, and a setting that no manual knows, cost the claims that rest on them** (`front/doubtful.py`). They do not stop the check, or whoever can write on one page could stop every check of its flaw. The form is filled from what is left. What is true in the lab and in the attack, the versions that the rows are asked about and the sentences for the last reader come from the same rest, so that nothing behind the form believes such a page again. When one more condition was left out in this way, the line in the ledger says so. A condition with a setting that no manual knows is no such case: nobody knows whether it was invented, so it stands under `not_read` and keeps the check back.

**An attack is a list of machines that were asked** (`daily/attack.py`). `daily ask` looks at the container of the attacker, writes down what the package manager, the program and the scanner say, and works out the truth and the answers from that. The attacker writes a name and what it changed. The question names the instance that it is about, and code compares that with the processes: when nothing runs with these arguments, or when another instance with settings of its own was left out, the truth is not known and the attempt does not count. It needs 8 different machines whose truth is known, 4 of them open, and at least half of the open ones have to be called exposed by root. Two machines are different when the program, the scanner or a changed file says something else about them. Its word alone can keep a check back and never helps it.

The proof in the content names the hashes of claims, form, states, check, lab run, attack and score, the scanner, the code and the commit of the engine (`belongs`).

## 8. The two halves

Two agents can build them at the same time. They share the files of section 3 and change none of them: whoever needs a change says so, and it is made in the contract first.

| | Front half | Back half |
| --- | --- | --- |
| Directory | `forge/front/` with its tests in `forge/front/tests/` | `forge/back/` with its tests in `forge/back/tests/` |
| Turns | evidence and rows into claims, a form and work orders | a form and rows into states, a detection, proof, attacks and a score |
| Reads | `evidence/`, `rows.json` of `provaforge research` and `rows` | `rows.json`, `claims.json`, `form.json` in `forge/` |
| Writes in `<work>/<CVE>/forge/` | `packets/`, `readings/`, `inputs.json`, `rows.json`, `claims.json`, `form.json`, `workorders.json`, `review.md` | `states.json`, `detection/`, `proof.json`, `attacks.json`, `score.json` |
| Entry | `front.run(work, cve, reader)` | `back.run(work, cve, scanner, lab) -> Path` of the score |
| Uses | `packets`, `contracts.claim_problem`, `contracts.form_problems` | `templates.render`, `library.state_templates`, `library.attacks_for`, `contracts.states_problems` |
| Begins with | `examples/reading.json`, `answer.json`, `claims.json` | `examples/form.json`, and `contracts.example_form(shape)` for every other shape |
| Is done when | the example readings give the example claims and form, planted errors are caught, replay works without a network | every example form gives states, a detection that passes the lint, and a score. Every class that needs no container runs |

**Changed in version 1.2.** `forge/rows.json` is a copy of `rows.json` with the second ranges for builds of other releases. Both halves read this one. The page for a person (`review.md`) is written by `front/review.py`, because most of it is quotes and differences. It takes whatever documents exist and says of each missing one that it is missing, so either half can have it written again.

**Modules of the front half**, all built

```python
class Reader(Protocol):                      # packets.py. readers.py has Api, Batch, Handoff and Replay
    way: str
    def ask(self, packets: list[Packet]) -> list[Answer]: ...

compare.compare(cve, documents, readings) -> dict       # claims.json without answers to questions
compare.questions(claims, documents) -> list[Packet]    # one for each difference that matters
compare.settle(claims, documents, answers, decisions) -> dict
fill.fill(claims, rows) -> dict                         # form.json, or a form of package-only with the open slots named
orders.orders(forms) -> dict                            # workorders.json, counted over all forms
other_builds.second_ranges(rows, published) -> Found    # rows for builds of other releases, and what a person should know
chain.run(work, cve, reader) -> Path                    # all of it. Raises Waiting when an answer is missing
build.build(work, cve, scanner) -> Path                 # states, the check with its quotes, sources and a test for each bound
review.page(documents) -> str                           # review.md, one page for a person
queue.build(work) -> dict                               # queue.json, with a reason for every flaw without a check
reopen.look(work, cve) -> list                          # what changed behind a check
```

| Command, after `python -m provaforge.forge` | Does |
| --- | --- |
| `read --id CVE --way api, batch, handoff or replay` | Both readings, the questions, the form. `--older-rules` takes answers that were given under older rules, to judge the engine with readings that exist. Exit status 3 means that an answer is missing: give it and start the same command again. `--dir DIR --apart` keeps the hand-off folders of the readers in separate directories |
| `decide --id CVE --difference d02 --result c05` | A person settles what no reading could. `none` leaves the slot open |
| `build --id CVE` | States and the check, tried with the scanner. It also writes `detection/<CVE>.version-only.json`, the same rows without the condition |
| `widen FILES --lists DIR` | Rows for builds between two minor releases of Red Hat, for checks that exist. Exit status 1: some are missing. `--write` adds them with tests |
| `review`, `queue`, `reopen`, `orders` | The page for a person, every flaw with its state, what changed, what the scanner lacks |

**One answer, one question.** An answer belongs to the hash of its packet: rules, pages, order, task, schema, model and effort. When one of them changes, the folder of a hand-off keeps the old answer under another name and waits for a new one, a batch is sent again, and replay stops. A decision of a person belongs to the claims it was made on and is void when a new reading gives others.

**Opened again.** `inputs.json` names every page with the claims that quote it, the rows, the rules and the shape. After a new `research` and `rows`, `reopen` says "must" when a quote is gone, or when a bound, the shape or the rules that fill a form have changed, and "look" when a page has another text and every quote still stands, or when the scanner is another one (`--provaset-bin`). A form of older rules needs no reader: `read` and `build` make it again from the stored answers. It fetches nothing itself.

**Modules of the back half**, all built

```python
states.make_states(form, rows) -> dict                # states.json. Written and hashed before an expression exists
detection.make_detection(form, states, rows, claims) -> dict
steps.strengthen(path, scanner, form, pool)           # embedded tests until every change of the form is noticed
library.run_kit(lab, kit, path, versions) -> dict     # machines for every class, from a machine that the check calls safe
prove_states.on_machines(lab, kits, states, ...) -> list   # every state that a recipe can build, for proof.json
library.attack(path, form, rows, scanner, ...) -> dict     # attacks.json: versions, facts and the machines
steps.mutations(path, scanner, form) -> dict          # one change at a time, in the form or in the text
steps.elsewhere(path, scanner, documents) -> list     # machines of other flaws, on which the check has to be silent
gate.decide(documents, ...) -> dict                   # score.json
lessons.learn(score, attacks, proof) -> list          # cause, place and where to look first (lessons.yaml)
orders.merge(...) -> dict                             # work orders with the number of flaws that each would open
```

| File in `forge/back` | Holds |
| --- | --- |
| `attacks/rows.py`, `facts.py` | Classes that need no container: published and made-up versions on every release with a row, and facts written by code |
| `attacks/place.py`, `text.py`, `moment.py` | Classes that change one thing on a machine: what starts the program, how the text is written, what is older than the disk |
| `recipes.yaml`, `kits.py` | How the lab runs a program: 28 recipes for 11 programs on systemd, OpenRC, Upstart and none, each with the program's own test command |
| `on_demand.py` | Images with exactly the builds of one flaw: the last one without the fix and the first one with it, from snapshot.debian.org or the archive of MongoDB, checked by their digests. For Apache, nginx, Postfix, MongoDB, Samba on Debian, and the kernel. It chooses the release by itself, below |
| `vm.py` | The states of a kernel module and of a kernel setting. The kernel of the image runs in an emulator, without help of the processor and without a network, about two minutes for ten states. modprobe and `/proc` say what is true |
| `space.py` | What the lab may use of the disk. Below 2.5 GB free it makes nothing. The images of a flaw go when its machines were asked, and what a run left that was cut off goes before the next one |
| `packages.py` | The states about packages. A fixed build is a real one wherever a fixture has it |
| `container.py` | One container for each machine, no network, removed at once. It waits while the load of the machine is above 12. What a machine said is kept, and `Records` works everything out again from it |
| `engine.py` | `run` with a lab, `again` from its records, `live` for two machines once more |

**Which machine is made for a flaw** (`on_demand.plan`). Debian 12, 13, 11 and 10, in this order (`releases` in `recipes.yaml`). The first one counts that has a row, a build without the fix, and everything that this build needs.

1. **Debian 11 and 10 are as they were on one past day.** The image has a digest, and so have the lists of packages of that day, from which every package follows. What is installed in a year is what is installed today, also when the key of the release has ended.
2. **When a build fits into no release**, the last two tries take what is missing from the archive as it was on the day of the build, in the release that came out next. Apache 2.4.49-4 was in no release, only in testing. It runs on Debian 12 with the libraries of 1 October 2021. The proof says so. This way is not taken for a kernel.
3. **A build below the row can have the repair.** The row of CVE-2021-40438 ends for Debian 11 at 2.4.51-1~deb11u1, and the source of 2.4.50-1~deb11u1 is repaired. So a build counts as flawed only when it is also older than what the makers call repaired (the claims), and than the oldest entry of Debian's own change log that names the flaw. Without this the lab would show a closed machine as an open one.

Tried on 2 January 2027 with all sixteen attacked flaws that were said to need nothing new: `docs/research/lab-sixteen.md`.

**An attack starts from a machine that the check calls safe** and changes one thing, so that the flaw is open. The program's own test command has to say so, or the case counts as not reached and proves nothing.

| Command, after `python -m provaforge.forge` | Does |
| --- | --- |
| `back CVE --work DIR --lists DIR --lab` | One flaw from its form to its score. It makes the images that it needs and removes them at the end. One run at a time under one prefix |
| `images --for CVE --work DIR --lists DIR --build` | Only the images of one flaw |
| `clean [--look] [--cache]` | Takes away what the lab left here. `--cache` empties the build cache of Docker too, only where nobody else uses it |
| `attack [CVE ...] --lists DIR --lab --out FILE` | The library, mutations and other machines against released checks. Exit status 1: a wrong safe answer |
| `bench run --lists DIR --lab --keep DIR --held-back FILE --out new.json --earlier old.json` | The benchmark: known set, held-back part, planted errors, one score, and what is worse than before |
| `bench compare old.json new.json` | Only the comparison |
| `bench hold-back --out FILE` | Draws flaws whose names nobody sees, into a file outside of the repository |
| `bench replay --detections DIR --scanner BIN` | The proof of the library: the checks of batch 1 before their repair |

`--lists` is the cache of `lab/tools/published_versions.py`. Without it the classes about published versions say that they did not run. `dates` fetches what is missing there: every published version of the sources in the rows, the day of each fixed version of Debian, and the change logs of CentOS Stream.

**Rules between them**

1. The files are the interface. Neither half imports from the other, with one exception: `front/build.py` calls `make_states` and `make_detection`, and `build.dress` and `build.row_tests` give the check its title, severity, quotes, sources and the tests of its rows. The back half calls these two, `pages.quotes_again` (which tells the claims whose quote is gone, and nothing of the text), `again` (whether claims, form and rows come out the same when they are made again), `said.Said` (what the claims say about a machine), `doubtful` (which claims count) and `review.write`. Each document names the hash of the one it was made from, and `contracts.chain_problems` finds a mixed set.
2. The back half never changes a form. A form that cannot be rendered, or a state that contradicts a claim, comes back as a decision with a reason, and the front half opens the flaw again.
3. The back half never sees the texts of web pages, only quotes in claims. The front half never sees proof, attacks or scores of the same flaw before its form is final.
4. Versions, epochs and package names in a form come from rows and `programs.yaml` and have `by: code`.
5. Commands: `front/cli.py` and `back/cli.py` each have `register(subparsers)`. `python -m provaforge.forge` finds them. `pipeline/provaforge/cli.py` is not touched.
6. The benchmark is a third part, `forge/bench/`. It calls the two entries, plants the errors into evidence, and is built when both exist.
7. New parts of the lab go into `forge/back/` and use `lab/e2e.py` as it is.

## 9. What is missing

**In the scanner**, from the known flaws. The work orders of the front half replace this table once it runs.

| Missing | Flaws with a better check | Could say "not exposed" as well |
| --- | --- | --- |
| `sudoers` | 4 | 0 |
| `activemq-product` | 2 | 1 |
| `jar` | 2 | 0 |
| `policy-rows` | 2 | 0 |
| `python-packages` | 2 | 0 |
| `exim-config` | 1 | 0 |
| `library-of-a-program` | 1 | 0 |
| `named-config` | 1 | 0 |
| `perl-config` | 1 | 0 |
| `proftpd-modules` | 1 | 0 |
| `saved-sysctl` | 1 | 0 |
| `tomcat-instances` | 0 | 3 |
| `dockerd-instances` | 0 | 1 |

- Done on 2026-12-25: the lint accepts a condition of the form `{true: true}[...]`, which can never be false, without a test that expects "not exposed". So `file-setting`, `program-module`, `kernel-setting` and every form without a complete statement can be released as a detection.
- Three things that batch 2 asked for are in the present engine: several ranges for one package, processes from before an update, kernels of another origin. The first two were tried here on written facts, the third is taken from `docs/SPEC.md` section 5.2.

**In the scanner, about rows** (from the first blind trial, not built):

| Work order | What it would change |
| --- | --- |
| `wo-rows-between-minor-releases` | The rows of the bundles call builds between two minor releases clean, for every flaw. The checks of the engine have rows for them, the bundles do not. The change logs of CentOS Stream could be read for all packages |
| `wo-names-without-a-row` | A check has no way to say "this package is concerned, and nobody knows its fixed version". `httpd24-httpd`, `jbcs-httpd24-httpd` and `kernel-uek` therefore get silence. A list of such names in a detection would give "version unknown" |
| `wo-deb-without-revision` | A deb of a maker whose version has no revision (`mongodb-org-server 7.0.28`) gets "version unknown" although it has the fix, because it looks like a package of the distribution itself |

**In the front half:**

- The six ways to a wrong "not exposed" of version 1.3, and most of the limits on sentences next to them, were found by reading the code and trying one sentence after the other, after the 112 tests of the front half had passed. There will be more of them. A second person who tries to get a "not exposed" out of false pages is worth more here than more tests by the author.
- Readers have worked with it in the first blind trial, under version 1 of the rules, and on 2 January 2027 under version 2. Nobody but its author has read with version 3 yet. The API and the batch were tried with the provider's SDK over a transport in memory, never over a network.
- What a line lets through is not looked at. `RewriteRule ^/user/([0-9]+)$ /x?id=$1` cannot carry an encoded question mark, and the check for CVE-2024-38474 calls it open like every other line with a back reference. Two conditions about two words of one line are beyond the claims, and so is a word that the scanner does not split, such as the flags in `[L,R]`.
- `.htaccess` is not read, so a line there is never seen. Therefore a check about a line of Apache says "not exposed" only when the pages limit the line to the whole server.
- The two readings of CVE-2024-38474 and CVE-2024-38475 with these words were written by the author of the words, one after the other. Whether two readers who know nothing of each other agree as well has to be seen on the next day of the run.
- A rule for the shape `related-directives` needs two directives by name. In the trial one of the two stood on no page, so the flaw of nginx still ends as version rows. The page of the module is fetched with `--manuals`, which needs new readings.
- `related-directives` takes two directives anywhere in one configuration, because no claim can say how they have to stand to each other. `section` is never filled, for the same reason. A pattern comes from a reader and is tried only on lines that the pages show.
- `always` (versions in which the setting does not help) is not asked. The page for a person says so.
- How common a piece of software is comes from a file that somebody writes (`--weights`). Without it the order of the queue is known attacks, then the number of the CVE.
- A check is not yet handed to `provaforge publish`, which knows the files of the older way only.

**In the back half:**

- The lab knows eleven programs and the kernel. A form about any other one falls back to its versions, because its states stay unproven. Nothing is built for `service-used`, `listening-service` and `outside-answer`: the first two have no setting to test, the last one needs a connection. `program-module` is built for Apache only.
- The kernel in the emulator is the one of Debian's cloud images. It has the modules for networks and ciphers and no drivers, so a flaw in a driver stays unproven. Ubuntu and Red Hat are read by their rows only, no kernel of theirs was started. A module that is built in and one that is blocked on the boot line are tried on facts only.
- An old build does not always fit into a release that came later. Then the next older release is tried, and when none fits, the states stay unproven.
- Each program runs on one or a few releases. "Held" means held there.
- The first full run of the benchmark with a lab is `bench/scores/2026-12-26-with-a-lab.json`. One check went the whole way from the pages of a vendor (`docs/research/back-half.md`). Four conditions of the known set reach T1 with the back half alone, and nobody has read them.
- A model that looks for new classes (F7) does not exist. A new class is added by hand.
- The date rule for rows knows Debian and Ubuntu only.
- "Truth" is the program's own test command, read by the claims. Where the command reads the file in another way than the program that serves, the truth is wrong too. It happened once (`testparm` and `samba`). Where both readings share a mistake, it is wrong as well.
- Only MongoDB has a command that says what holds without a setting beside its test. sshd, ssh, Samba and Postfix show it with the test itself. nginx and Squid say nothing, so a check about a setting of theirs that decides by its default needs a page that states it.

**In this contract:** nobody but its author has read it. The rules for the readers have been tried on two readers, once. The classes were sorted by one agent. Names of packages at other builders in `programs.yaml` come from the dossiers and are not complete.

## 10. Order

1. The known set: the 19 existing checks brought to the present engine, with their fixtures, and the two wrong samples repaired.
2. Front half and back half at the same time. Then the benchmark.
3. A blind trial on flaws of batch 2 whose research was done by others and serves as reference. The score is written down as it is.
4. The causes of the trial repaired, each at its place and with a test, and the same readings judged again (done, `docs/research/engine-trial-2.md`).
5. Recipes of the lab for MongoDB, Apache, Postfix and kernel modules (done), then a second blind trial with new readers and other flaws. Only that shows whether version 1.6 holds.
