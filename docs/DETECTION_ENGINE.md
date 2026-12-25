# The detection engine: how a flaw becomes a check

Contract, version 1.2, 2026-12-25. The product owner calls this the most important part of Provaset. It extends `docs/SPEC.md`, `docs/AUTHORING.md` and `docs/COVERAGE.md` and is built in `pipeline/provaforge/forge`.

**Its task:** turn public information about a flaw into a check that is true, proven and small, for as many flaws as possible, and know when it must not say anything.

**State.** Built: the shared base (section 3). It holds the shapes, the states, the attack classes, the schemas, the rules for the readers, the templates and the packets. Not built: the front half, the back half, the benchmark (section 9). No model was called and no lab was run for any of it.

## 1. What exists, and what the first checks taught

`provaforge` can find candidates, collect evidence, build version rows from feeds, let a model draft a condition twice, compare both drafts, write the detection and propose it. What made the twelve checks of batch 1 trustworthy happened outside of it: thirteen agents wrote tables of states, built machines, attacked and repaired. Measured (`docs/research/batch-1.md` on branch `det-1a`):

- The attack found something in twelve of twelve checks, in eleven a wrong "not exposed" or "not affected". Two older samples of tier T1 have the same fault.
- The causes are few and come back. All 76 counterexamples of batch 1 and of the two samples fit into 25 classes. The research of batch 2 and the gate add 8 more (section 5).
- 20 of the 33 classes can be tried without a container: on published versions, on written facts or on an unpacked file system.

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
| A version-only check asks for no fact | It names its server program when it has one | The scanner then notices a process from before the update and answers `version_unknown`. Without root it cannot |

## 3. The shared base

Everything here belongs to the contract and not to one half. `python -m provaforge.forge check` tests it.

| File in `pipeline/provaforge/forge` | Holds |
| --- | --- |
| `shapes/*.yaml` | 17 shapes, each with form, expression, states, proof, recipe, highest tier and what it can never say |
| `states.yaml` | States that most shapes share, in words that every recipe knows |
| `attacks.yaml` | 33 classes of counterexamples: cause, where it was seen, how code builds the case, needed facts, shapes, what answers it today |
| `programs.yaml` | 16 programs: packages, names at other builders, main files, test command, fields with secrets |
| `known_flaws.yaml` | The 67 known flaws by shape. **For counting and the benchmark only. It holds the answers of the blind trial and never goes near a reader** |
| `rules/reader.md`, `rules/question.md` | What a reader and a third reading are told |
| `library.py`, `contracts.py`, `templates.py`, `packets.py` | Loading and checking the data, schemas and hashes, form to expression, what a model gets |

| Schema in `schema/forge` | Document |
| --- | --- |
| `reading`, `answer` | What a model returns. They use only keywords that the provider's structured output knows |
| `claims` | Pages, readings, claims, differences, what was thrown away and why |
| `form` | The slots of one shape with the claims behind each |
| `states` | The table of states |
| `proof`, `attacks` | What the lab and the attacks showed, per state and per class |
| `score` | The decision of the gate |
| `workorders` | What the scanner lacks, and what each would open |
| `benchmark` | One run of the benchmark |
| `shape` | An entry of the catalogue |

`schema/forge/examples` works one flaw of batch 1 through, CVE-2025-62168 (Squid), and has a work order for CVE-2025-4598. The quotes are real and were found in the pages of 2026-12-25. The two readings were written by hand to show a difference, a third reading and an invention that is thrown away. The answers in `proof.json` and `attacks.json` are those of the real scanner on facts that code wrote. No container was started, so the gate in `score.json` falls back to the version, as it should.

## 4. Shapes

| Shape | The form asks for | "Not exposed" | Highest tier |
| --- | --- | --- | --- |
| `package-only` | packages, server program if any | never | T2 |
| `service-used` | program | nothing runs or starts it | T1 |
| `listening-service` | program, port | nothing runs or starts it. Listening on the machine itself only is unknown | T3 |
| `server-setting` | program, one setting with open and safe values, default per version, versions that are always open, parts that do not read the setting | every instance has a safe value | T1 |
| `file-setting` | file, one setting, service | never. The file speaks for one instance | T3 |
| `setting-combination` | program or file, clauses joined by "and" and "or", or settings of one section | over all instances a needed part is missing. Never from a file or for settings of one section | T1 |
| `fix-by-setting` | as above, and from which version on the program knows the setting | the build knows the setting and every instance has it at a safe value | T1 |
| `rule-text` | kind of line, pattern, example lines from the documents | no instance has a line of this kind. One that does not match is unknown | T3 |
| `related-directives` | two directives and how they meet | one of the two is in no instance | T3 |
| `server-role` | program, role, settings | every instance has another role or a safe value | T1 |
| `program-module` | program, module | never, until `instances` tells the modules of each | T3 |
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
| rows | 11 | 24 | A version is compared with a bound that is not made for it: another release, another stream, a higher epoch, another name, another package |
| place | 6 | 32 | The packaged service is looked at and something else runs: second instance, other name, on demand, by hand, options from one of eleven places |
| file | 2 | 7 | The file that was read is not the one the process uses, or is not there |
| text | 9 | 12 | The program reads the text in another way than the scanner |
| time | 3 | 2 | The program, its text or the kernel is older than what is on disk |
| sight | 2 | 1 | The account does not see everything |

One counterexample of CVE-2025-10230 (W8) is several in one and counts three times. The largest class is `start-options-elsewhere` with 17, then `build-of-another-release` with 8 in eight checks.

**What answers them today:** 21 classes are covered by the engine, 11 partly, one is open (`saved-and-live-differ`, no fact reads the files of `sysctl.d`). For 17 classes the scanner gave the wanted answer on written facts. **None has been shown in a lab with the present engine.** The field `measured` in `attacks.yaml` says which is which. The back half has to raise it, class by class.

A class says who knows the truth. It is always the program's own test command, the vendor's version list or the process list, never the scanner.

## 6. Reading

**Evidence** comes from `provaforge research`. Pages have a number that stays the same for every reader. What does not fit is left out before the order is changed, so that all readers have the same pages. A reader may not add what it knows. So when a claim names a setting and no page states its default, the front half fetches the manual of the packaged version as one more page and asks again.

**What code throws away** (`contracts.claim_problem`): a quote that is not in the page it names, a page that was not in the packet, a setting or a version that stands in no page, a claim that calls itself quoted and whose quote does not name the setting.

**Comparing.** Two claims are the same when kind, thing, setting, test, values and versions are the same after names are brought into one form. The wording does not count. A claim of one reader only, or two that differ, matters when a slot of the form or a bound of a row depends on it. Then:

1. A third reading gets the documents and the question that stands in the slot (`ask`). It is not told that two readers differ, nor what they said. A setting or a program is named to it only when both readers agree on it.
2. When its answer is the same as one of the two, that one is settled. Else a person decides.
3. "Not stated" is a good answer. The slot stays open, and the check says unknown or falls back.

**Versions.** Claims never make a row. The rows come from feeds, and a fixed version in a claim is compared with them. A contradiction goes to a person.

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

**Hand-off.** `packets.write_handoff` makes a folder with rules, documents, task and schema. An agent in a session gets this folder and nothing else, above all not the repository, which holds the answers of the trial.

## 7. The gate

`score.json` has 14 lines, always all of them. The gate reads files and never asks a model.

| Case | Decision | Tier |
| --- | --- | --- |
| A wrong safe answer in a class of the group rows | `refuse`: not even the rows can be used until they are repaired | none |
| Any other wrong safe answer | `fall_back` | T2 |
| A state that a container can hold is not proven, or a class that concerns the shape was not run | `fall_back` | T2 |
| Every line passes, some states need a virtual machine, or the shape or the vendor's words do not allow "not exposed" | `accept_for_review` | T3 |
| Every line passes, all states are proven, and the shape allows T1 | `accept_for_review` | T1 |

- **A known limit** is a wrong safe answer in a case that `attacks.yaml` names under `limit_when` or a state with `limit: true`. It does not refuse the check. It is counted apart and goes on the list that a person accepts by name. Only this contract adds one. The list is short: an old process that an account without root cannot see, a library or a Java archive that was replaced under a running program, a program without a package.
- Wrong alarms never refuse. They are listed with their cause and stand in the summary of the check.
- `reviewed_by` in a score is always empty, and the schema refuses anything else.

## 8. The two halves

Two agents can build them at the same time. They share the files of section 3 and change none of them: whoever needs a change says so, and it is made in the contract first.

**Changed in version 1.2:** the front half goes up to the detection with its embedded tests, and it writes the page for a person. All of that is computed from the form without a machine. The back half begins where a machine or an attack is needed. Before, the table of states and the detection were in the back half, so nothing of the front half could be tried with the scanner.

| | Front half | Back half |
| --- | --- | --- |
| Directory | `forge/front/` with its tests in `forge/front/tests/` | `forge/back/` with its tests in `forge/back/tests/` |
| Turns | evidence and rows into claims, a form, states, a detection with tests, and work orders | a form, states and a detection into proof, attacks and a score |
| Reads | `evidence/`, `rows.json` of `provaforge research` and `rows` | `form.json`, `states.json`, `detection/`, `rows.json`, `claims.json` in `forge/` |
| Writes in `<work>/<CVE>/forge/` | `packets/`, `readings/`, `inputs.json`, `rows.json`, `claims.json`, `form.json`, `workorders.json`, `states.json`, `detection/`, `review.md` | `proof.json`, `attacks.json`, `score.json`, and `review.md` again through `front.review.write` |
| Entry | `front.run(work, cve, reader)` | `back.run(work, cve, scanner, lab) -> Path` of the score |
| Uses | `packets`, `templates.render`, `library.state_templates`, the checks in `contracts` | `library.attacks_for`, `contracts.states_problems` |
| Begins with | `examples/reading.json`, `answer.json`, `claims.json` | `examples/`, and `contracts.example_form(shape)` with `front.states.make` and `front.detection.make` for every other shape |
| Is done when | the example readings give the example claims and form, every example form gives states and a detection that passes the lint, planted errors are caught, replay works without a network | every example form gives a score. Every class that needs no container runs |

`detection/` holds two files. `<CVE>.json` is the check from the form. `<CVE>.version-only.json` has the same rows without a condition: it is what the gate falls back to, and what a form with an open slot gives from the start.

**Modules of the front half**

```python
class Reader(Protocol):                      # packets.py. api, batch, handoff and replay implement it
    way: str
    def ask(self, packets: list[Packet]) -> list[Answer]: ...

compare.compare(cve, documents, readings) -> dict       # claims.json without answers to questions
compare.questions(claims, documents) -> list[Packet]    # one for each difference that matters
compare.settle(claims, answers) -> dict                 # claims.json
fill.fill(claims, rows) -> dict                         # form.json, or a form of package-only with the open slots named
orders.orders(forms) -> dict                            # workorders.json, counted over all forms
other_builds.second_ranges(rows, published) -> list     # rows for builds of other releases
states.make(form, rows, claims) -> dict                 # states.json. Written and hashed before the next line runs
detection.make(form, states, claims, rows) -> dict
review.page(documents) -> str                           # review.md, one page for a person
queue.build(works) -> dict                              # queue.json, with a reason for every flaw without a check
reopen.look(work, cve) -> list                          # what changed behind a check
```

**Modules of the back half**

```python
prove(detection, states, lab) -> dict        # proof.json
attack(detection, form, states, lab) -> dict # attacks.json, one module for each group of classes
decide(documents) -> dict                    # score.json
```

**Rules between them**

1. The files are the interface. The back half imports from the front half only what makes states, detections and the page. The front half imports nothing from the back half. Each document names the hash of the one it was made from, and `contracts.chain_problems` finds a mixed set.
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

- **The lint refuses a condition that can never be false.** It wants a test that expects "not exposed" from every condition. So `file-setting`, `program-module`, `kernel-setting`, settings of one section and every form without a complete statement cannot be released as a detection, although they compile. Seen on 2026-12-25 with the lint of this tree. The rule has to accept a condition of the form `{true: true}[...]`. Until then such a check falls back to the version. This is the first thing the engine team should change, because at least 8 of the 29 flaws with a condition today have such a form.
- Three things that batch 2 asked for are in the present engine: several ranges for one package, processes from before an update, kernels of another origin. The first two were tried here on written facts, the third is taken from `docs/SPEC.md` section 5.2.

**In this contract:** nobody but its author has read it. The rules for the readers have been tried on nobody. The classes were sorted by one agent. Names of packages at other builders in `programs.yaml` come from the dossiers and are not complete.

## 10. Order

1. The known set: the 19 existing checks brought to the present engine, with their fixtures, and the two wrong samples repaired.
2. Front half and back half at the same time. Then the benchmark.
3. A blind trial on flaws of batch 2 whose research was done by others and serves as reference. The score is written down as it is.
