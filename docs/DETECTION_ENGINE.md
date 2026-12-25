# The detection engine: how a flaw becomes a check

Contract, version 1, 2026-12-25. The product owner calls this the most important part of Provaset. It extends `docs/SPEC.md`, `docs/AUTHORING.md` and `docs/COVERAGE.md` and is built in `pipeline/provaforge`.

**Its task:** turn public information about a flaw into a check that is true, proven and small, for as many flaws as possible, and know when it must not say anything.

## What exists, and what the first checks taught

`provaforge` can find candidates, collect evidence, build version rows from feeds, let a model draft a condition twice, compare both drafts, write the detection and propose it. What made the twelve checks of batch 1 trustworthy happened outside of it: thirteen agents wrote tables of states, built machines, attacked and repaired. Measured (`docs/research/batch-1.md` on branch `det-1a`):

- The attack found something in twelve of twelve checks, in eleven a wrong "not exposed" or "not affected". Two older samples of tier T1 have the same fault.
- The causes are few and come back: a build of another release sorts above the fix, a second program or instance, the file that was read is not the file of the running process, a higher epoch, a renamed program, an old process after an update, a parser that reads other text than the program does.

So most attacks do not need an idea each time. They can be written down once as code and tried on every check.

## Decisions

| # | Subject | Decision |
| --- | --- | --- |
| F1 | Two lines | **Wide**: version rows from feeds, no model, every flaw with a known fix, renewed daily. **Deep**: a condition that says whether this machine is really open. A flaw enters the deep line only when a setting, a module, a role or a running service decides |
| F2 | Claims, not prose | Research ends in claims: one statement each (affected range, fixed version, precondition, default, mitigation, how to see it) with exact quote, address, date and hash of the page. A claim without a quote that is found again at its address does not exist |
| F3 | Two readers | Two independent readings of the same evidence in a different order. Code compares them claim by claim. A difference that matters gets a third reading that sees only the question, then a person |
| F4 | Shapes | A catalogue of shapes of checks (package only, package and running program, one directive in a file, one of several directives, module loaded, kernel setting, role of a server, listening service, several instances, answer from outside, later Windows build and setting, device version and setting). A shape owns its facts, its expression, its table of states, its lab recipe and its attacks. **The model fills in a form. Code writes the detection.** A free expression is the shape "custom" and always needs a person |
| F5 | States before logic | The table of states (on, off, default, absent, set twice, overridden, unreadable, two instances, stopped, old process) is made from the shape and the claims, and stored with its hash before an expression exists |
| F6 | Proof in the lab | Every state that a container can hold is built by the recipe of its shape and proven with the program's own test command and the package version. No exploit code. States that need a virtual machine, Windows or a device are listed as unproven and limit the tier |
| F7 | Library of attacks | Each class of counterexample found so far is code that takes any check and tries it. A model looks for new classes only at new shapes and at a sample. A new class that works is added and runs against every check that exists |
| F8 | The gate is code | It computes the tier. One wrong "not exposed" or "not affected" refuses the check. "Not exposed" is allowed only where the shape can prove that there is no other instance and no unread file. A wrong "exposed" is counted and shown. When in doubt the check falls back to its version rows, which are still useful |
| F9 | Learning | Each miss gets a cause, and the cause goes to a place: shape, attack, reader's rules, engine fact, feed. The rules that a reader sees are versioned and short |
| F10 | Benchmark | A fixed set with known truth, a part of it held back, plus planted errors: wrong fixed version, wrong default, invented setting, quote that does not exist, two flaws mixed up, an instruction hidden in a web page. Measured: wrong safe answers (must be 0), wrong alarms, unknown, planted errors caught, flaws finished without help, cost and time per flaw. A new model, rule or shape ships only when its score is not worse |
| F11 | The model is a part | One interface with three ways: the API of a provider, a hand-off by files for agents that work in a session, and replay for tests. A model gets text and a form, and no network, shell, repository or key. Web text is data |
| F12 | Queue | Order by proven attacks (CISA KEV, own threat reports), how common the software is, whether a shape and a lab recipe exist. A check opens again when a page behind a claim, a feed or the engine changes. Every flaw without a check has a reason |
| F13 | Work orders | When a claim needs a fact that the scanner cannot read, the engine writes a work order and counts how many flaws the new fact would open. The list decides what the scanner learns next |
| F14 | Proof travels along | Claims, states, lab results, attacks and score are kept with the check, so that the console can show how it was proven |
| F15 | People | The engine never signs and never sets `reviewed_by`. What a person has to look at is one page: what the check says, the quotes, what stays unknown, what was attacked |
| F16 | Clean room | No check, text or data of another scanner is read or compared at any step |

## Order

1. The known set: the 19 existing checks brought to the present engine, with their fixtures, and the two wrong samples repaired.
2. Shapes, claims, states, forms and the hand-off. Library of attacks, lab recipes, gate, benchmark.
3. A blind trial on flaws of batch 2 whose research was done by others and serves as reference. The score is written down as it is.
