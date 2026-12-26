# provaforge: the content pipeline

`provaforge` turns a CVE id into a detection file for the `provaset` scanner and proposes it for review. It collects evidence, builds version rows from structured feeds, asks Claude to draft the configuration conditions, checks the draft with code, and opens a pull request. A separate step, run after a person has reviewed and merged the proposal, signs the content index.

The formats are defined in `docs/SPEC.md`. How to write or review a detection is in `docs/AUTHORING.md`. Keys, CI and incidents are in `docs/RUNBOOK.md`.

All commands below run from the repository root.

## Install

Python 3.11 or later.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e "./pipeline[dev]"
provaforge --version
make build                    # bin/provaset, used to lint and test every detection
```

`[dev]` adds pytest. The package reads the JSON Schemas from `schema/` in this checkout and keeps no copy, so use an editable install. If you must install it elsewhere, set `PROVAFORGE_SCHEMA_DIR`.

Without a scanner binary the pipeline still builds detections, prints a warning in a box and records the check as `skipped`. Such a detection is not published (`--allow-unlinted` lifts that) and no release key signs it. A `--provaset-bin` or `PROVASET_BIN` that names a missing file is an error. Use `--require-provaset` wherever the result matters.

## The stages

Each stage is a subcommand. It reads the files of the stage before it and writes its own, so you can stop, look and run one again.

| Stage | What it does | Writes, below the work directory | Network | Model |
| --- | --- | --- | --- | --- |
| `discover` | Lists candidate CVE ids: given ids, the CISA KEV feed, or the CVE List delta log | `candidates.json` | KEV and delta only | no |
| `research` | Collects the CVE record, Debian, Red Hat, Alpine and Ubuntu data, and advisory pages from allowlisted hosts, each with URL, fetch time and sha256 | `<id>/evidence/` | yes | no |
| `rows` | Builds the version rows from the structured feeds | `<id>/rows.json` | no | no |
| `extract` | Asks the model twice for the exposure condition, the mitigations and the test scenarios, checks both drafts and compares them | `<id>/extract/` | API only | yes |
| `assemble` | Writes the detection, validates it against the schema and runs `provaset lint` and `provaset test` on it | `<id>/detection/` | no | no |
| `publish` | Commits the detection on a new branch, pushes it and opens a pull request | `<id>/publish.json` | git remote | no |
| `release` | Rebuilds and signs `content/index.json`. Not part of `run` | files in `content/` | no | no |

One more command stands on its own: `bundle` makes version rows for every supported release and every CVE at once ("Row bundles" below).

`provaforge run` does everything from `discover` to `publish` for a batch and writes `run.json`. With `--dry-run` it stops after `assemble`. `provaforge keygen` makes a development key pair. `provaforge <stage> --help` lists the options.

A CVE in a batch ends as one of these:

- `assembled` or `published`: done.
- `blocked`: a draft failed a check, the model declined, or the two drafts disagree. Nothing is assembled. The reasons are in `<id>/extract/status.json`.
- `no_rows`: no feed says anything about a version that could become a row. The pipeline does not invent one.
- `failed`: a stage could not do its work. `stage` and `detail` say where and why. A structured feed that could not be read is such a failure, and the model is not asked. A feed that was not read is not the same as a feed without an entry: the detection would miss rows and nobody would notice. `--allow-missing-feeds` goes on without it and names the gap in the report and in the pull request.
- `not_attempted`: an earlier CVE hit a failure that every further model call would repeat, for example a missing credential.

Exit status: 0 when every CVE is done, 1 when at least one is not, 2 for a usage error or a failure that stopped the batch.

When two drafts disagree, read `run-a.json`, `run-b.json` and `agreement.json`. Then accept one of them, or go without conditions:

```sh
provaforge extract --id CVE-2024-6387 --accept a --reviewer "Your Name"
provaforge assemble --id CVE-2024-6387 --provaset-bin bin/provaset --require-provaset
provaforge assemble --id CVE-2024-6387 --rows-only      # instead: version rows alone, tier T2, no model involved
```

Every draft belongs to the evidence it was written from. `assemble` and `--accept` check it again, and stop when `research` has run since or when a file was edited by hand.

Accepting a draft is not the review that the release step asks for. See "The review gate".

## The scope file

The scope says which software the pipeline looks for. Without `--scope` the built-in default is used (`provaforge/data/default_scope.yaml`). To change it, copy `pipeline/scope.example.yaml`, edit it and pass it with `--scope`.

```yaml
packages:
  - name: openssh                  # source package name in the distribution feeds
    match: [openssh]               # whole words a CVE record or KEV entry may use
    binaries: [openssh-server]     # binary package used in the generated tests
products:
  - name: nginx                    # a product the scanner has a version command for
    match: [nginx, nginx open source]   # exact product names in a CVE record
alpine_releases: ["3.22", "3.23", "3.24", "3.25"]
ubuntu_releases: ["22.04", "24.04", "26.04"]   # releases that should have a row
advisory_hosts: []                 # more hosts that advisory pages may be fetched from
extra_advisories:                  # vendor bulletins that no structured record links to
  CVE-2024-47176:
    - https://access.redhat.com/security/vulnerabilities/RHSB-2024-002
```

`discover` filters the KEV feed and the delta log by the scope. Ids given with `--id` are not filtered.

`rows` keeps the rows of packages in scope when the CVE affects at least one of them. One CVE can name dozens of packages, and a condition about nginx says nothing about the others. For an id given by hand that affects nothing in scope, every row stays.

Read the `skipped` list before you review. It is in `rows.json` and in the pull request, and it names what the feeds said that has no row: packages out of scope, version ranges without an exclusive end, product names that look like one in scope, siblings of a flawed package in a module, and Ubuntu releases that the feed does not mention. The scanner answers `version_unknown` for an installed package without a row, never `not_affected`.
The scope cannot widen what the scanner collects, and it cannot allow a host that the clean-room rule excludes (`DENIED_HOST_SUFFIXES` in `provaforge/config.py`).

## Dry run with replay

This needs no network, no credential and no money. It runs the whole pipeline for three CVEs on evidence captured on 2026-12-25 and on stored model outputs.

```sh
python pipeline/tests/fixtures/tools/seed_cache.py work/demo
provaforge run --work work/demo --offline --dry-run \
  --scope pipeline/tests/fixtures/scope.yaml \
  --backend replay --replay-dir pipeline/tests/fixtures/replay \
  --source ids --id CVE-2024-6387 --id CVE-2024-47176 --id CVE-2021-23017 \
  --provaset-bin bin/provaset
ls work/demo/*/detection/
```

The first command fills the HTTP cache of the work directory. `--offline` makes `provaforge` read that cache only, whatever its age, and open no connection.

The stored outputs in `tests/fixtures/replay` were written by a build agent that followed the production prompt. They were not recorded from the API, so they show that the pipeline works and say nothing about how good the model's drafts are.

A stored output is found by a hash of the whole request: model, effort, prompt, output schema and evidence. Change one of them and replay stops with "no recorded response". After a change to the prompt or the catalogue, `python pipeline/tests/fixtures/tools/make_replay.py` rebuilds the files from `tests/fixtures/authored/` and stops if one of those no longer passes the checks.

To record your own responses, run once with `--backend record --replay-dir <directory>`. That makes real, billed calls.

## Live run

Sign in once:

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

Then draft one CVE and look at it before doing more:

```sh
provaforge run --source ids --id CVE-2024-6387 --dry-run --provaset-bin bin/provaset --require-provaset
cat work/run.json
```

The first `research` downloads the Debian tracker, about 105 MB. Fetched files are cached in the work directory for six hours. `--refresh` ignores the cache.

To let a feed choose the candidates:

```sh
provaforge discover --source kev --limit 5
provaforge run --source delta --limit 3 --dry-run --provaset-bin bin/provaset --require-provaset
```

Claude Opus 5.6 requires 30-day data retention on the account. Without it the API answers every request with status 400. Another model can be chosen with `PROVAFORGE_MODEL`.

| Variable | Option | Default | Meaning |
| --- | --- | --- | --- |
| `PROVAFORGE_MODEL` | `--model` | `claude-opus-5-6` | Model id |
| `PROVAFORGE_EFFORT` | `--effort` | `medium` | Thinking effort: `low`, `medium`, `high`, `xhigh` or `max` |
| `PROVAFORGE_MAX_TOKENS` | | `16000` | Output limit of one request, thinking included. At most 21000 |
| `PROVAFORGE_REFUSAL_FALLBACK` | `--no-refusal-fallback` | on | When the model declines a request, the API runs it again on the fallback model that Anthropic recommends. Set to `0` to turn it off |
| `PROVAFORGE_BACKEND` | `--backend` | `anthropic` | `anthropic`, `replay` or `record` |
| `PROVAFORGE_REPLAY_DIR` | `--replay-dir` | | Directory of stored responses |
| `PROVASET_BIN` | `--provaset-bin` | | Scanner binary for lint and tests |
| `PROVAFORGE_SIGNING_KEY` | `--key-file` | | Signing key JSON. Read by `release` only |
| `PROVAFORGE_SCHEMA_DIR` | | `schema/` of the checkout | Directory of the JSON Schemas |

### What the model can and cannot do

The model gets no tools. It answers in a fixed JSON shape, and code decides whether the answer is used:

- Version ranges never come from the model. A drafted expression cannot read a version either: not of a package, of a product or of the operating system, and not by way of a file such as `/etc/os-release`.
- Every fact request must be in the scanner's closed catalogue and path allowlist.
- Every expression may use catalogue variables and helpers only.
- Every quote must appear, character for character, in the document it names, and that document must have been sent to the model. A quote cannot run across a gap in an excerpt.
- Two independent runs must agree on the conditions, their origin and the requested facts.

Fetched pages are untrusted. They reach the model between delimiter lines, as data, and a page that tries to give instructions cannot add a command, because no field of the answer can carry one. The quote check proves that a passage exists. It does not prove that the passage is true or relevant. That is what the review is for.

## Publishing to GitHub

`publish` needs a clone of the content repository with push access. For the pull request it also needs the GitHub CLI, signed in with `gh auth login`.

```sh
git fetch origin
provaforge publish --id CVE-2024-6387 --repo .
```

- The branch is `proposals/<id>-<UTC time>`, made from the remote's default branch or from `--base <branch>`.
- The commit is made in a temporary worktree. Your checkout, your branch and your uncommitted changes are not touched.
- The commit holds one file, `content/detections/<id>.json`, with the exact bytes that `assemble` checked. After an edit by hand, `publish` stops.
- The pull request lists what the pipeline could not read, what the model saw only in part, and what the feeds said that has no row. Text from outside, such as the title of the CVE record, is in code blocks, so it cannot notify anybody or load a picture.
- `publish` never commits to or pushes the default branch, never writes the index or its signature, and never reads the signing key.
- `--no-push` keeps the branch local. `--no-pr` pushes without a pull request. When the remote is not on github.com or `gh` is missing, the branch is pushed and the report says why there is no pull request.

`provaforge run` without `--dry-run` publishes everything it assembled and needs `--repo`:

```sh
provaforge run --source kev --limit 3 --repo . --provaset-bin bin/provaset --require-provaset
```

## Row bundles

`provaforge bundle` reads the bulk files of the feeds and writes the files of `docs/SPEC.md` section 7.1: version rows for every package of every supported release, titles and severities, and the KEV data. No model is involved.

```sh
provaforge bundle --out dist/bundles --content dist/content --downloads work/feeds --jobs 2
```

| Feed | File | Read as |
| --- | --- | --- |
| Debian security tracker | `tracker/data/json`, 105 MB | JSON, whole |
| Ubuntu | `osv/osv-all.tar.xz`, 76 MB, 16 GB unpacked | stream, one record at a time |
| Red Hat | `csaf_vex_<day>.tar.zst`, 493 MB, 28 GB unpacked, named by `archive_latest.txt` and checked against its `.sha256` | stream, one document at a time |
| Alpine secdb | `main.json` and `community.json` per release | JSON, whole |
| CISA KEV | `known_exploited_vulnerabilities.json` | JSON, whole |

Sizes are of December 2026. What the readers decide, and where that needed care:

- **Debian.** `unimportant` is written as not affected, per release. `end-of-life` is written as unfixed. `undetermined` stays that, and a host with the package gets `version_unknown`.
- **Ubuntu.** The standard archive decides. A fix that only Ubuntu Pro has is `fixed_subscription`. FIPS, Realtime and other special streams are not read.
- **Red Hat.** The major release has the highest fixed build of the main line. A minor release gets a file of its own with the rows that differ. Module streams have their own lines. An advisory for a module lists all its packages, and those that were built long before the fix and that the title does not name are left out. A package that is called fixed and affected at once stays affected in the major release. `under_investigation` is written as undetermined unless the package is called affected or fixed as well.
- **Alpine.** A CVE under two versions takes the higher one. A CVE under a version that is none, such as `1.2.31-0`, is written as undetermined.

So is an entry of any other feed that cannot be read: a host must not look clean because a publisher mistyped a version. Everything of this kind, and all that was left out, is counted in `report.md`, with examples.

The output is made in a temporary directory and replaces `--out` as a whole. `--content` is the release in use: the report compares with it, and a feed that fails keeps its bundles from there. Exit status 1 means that the output is complete and that a feed failed or the gate is closed. `docs/RUNBOOK.md` section 3.4 says how to read the report and what each failure means.

Signing takes the name of the person who read the report and its sha256:

```sh
provaforge release --content dist/content --key-file .dev-keys/dev-lab.private.json \
  --bundles dist/bundles --batch-approved-by "Your Name" --batch-report "$(sha256sum dist/bundles/report.md | cut -d' ' -f1)"
```

Only a key whose id starts with `dev-` signs an index with bundles. That is a rule in the code until the product owner has decided about the batch review.

## The review gate

Nothing a model wrote reaches a scanner without a person's name on it.

1. The reviewer works through the checklist in the pull request and in `docs/AUTHORING.md`.
2. The reviewer adds their name to `provenance.reviewed_by` in the detection file, on the proposal branch, and merges.
3. `provaforge release` rebuilds and signs the index.

`release` refuses to write anything when one file in `content/detections/` names no reviewer, has tier `draft`, fails the schema, or fails `provaset lint` or `provaset test`. This covers files whose id is revoked as well.

With any key whose id does not start with `dev-`, `release` needs the scanner binary.

`provenance.authored_by` says who wrote a detection. The gate is the same for every value:

| Value | Written by |
| --- | --- |
| `pipeline` | This package |
| `ai-assisted` | A model outside the pipeline, as the seven sample detections were |
| `human` | A person |

```sh
provaforge release --key-file /secure/release-2027-01.private.json --provaset-bin bin/provaset --require-provaset
```

Without `--key-file` the key is read from `PROVAFORGE_SIGNING_KEY`. Each release raises `content_version` by one and sets the expiry (`--expires-days`, default 14). Scanners treat an expired index as stale, so release at least that often.

`--revoke ID` puts an id on the revoked list and takes it out of the index. The list carries over from release to release. `--unrevoke ID` takes the id off the list again, and the detection is listed again if its file is still there and passes the gate. Both can be repeated.

The version and the revoked list come from the index that is being replaced, so `release` checks its signature against `content/keys` first. An edited `content/index.json` stops the release. After you removed the key that signed it, look at the file and add `--accept-unverified-previous` once.

### Building and signing apart

The process that signs should run little foreign code. The release workflow therefore builds the index in one job and signs it in another:

```sh
provaforge release --index-out new-index.json --provaset-bin bin/provaset --require-provaset
python -m provaforge.signing --index new-index.json --content content     # needs PROVAFORGE_SIGNING_KEY
```

The first command runs every check and changes nothing in `content/`. The second needs the `cryptography` package and nothing else, and refuses a key that is not committed in `content/keys`. `--pending DIR` names a directory with an index that was signed earlier and is not merged yet. The new version is then above that one too, and its revocations are kept. Two different indexes with one version are an error for every scanner that has seen the first.

### Development content

To try unreviewed detections in your own lab, sign a copy. `make content-release-dev` does this:

```sh
mkdir -p dist/content && cp -R content/detections dist/content/
provaforge keygen --out .dev-keys --key-id dev-lab
provaforge release --content dist/content --key-file .dev-keys/dev-lab.private.json --allow-unreviewed --provaset-bin bin/provaset
```

`dist/` is ignored by git, so an index signed with a throwaway key cannot be committed by accident.

`--allow-unreviewed` prints a warning in a box that names every unreviewed detection. It works only with a key whose id starts with `dev-`, and it does not let a `draft` through. The scanner marks the findings of such detections as unreviewed. Never add a `dev-` key to the trust directory of a scanner outside your lab.

`keygen` and `make dev-keys` write the same files. `.dev-keys/` is ignored by git. How to make a release key is in `docs/RUNBOOK.md` section 2.

### The catalogue and the coverage list

`catalogue` is the stage behind every list of what Provaset can check. It reads `content/taxonomy.yaml`, `content/withdrawn.yaml` and all detections and builds the searchable `catalogue.json`, its signature and a readable `coverage.md`. `docs/CONTENT_LAYOUT.md` says why it is built that way.

```sh
make lint-taxonomy                                  # only check words, ids and places
make catalogue                                      # work in progress, signed with the development key
make catalogue CATALOGUE_ARGS="--index dist/content"      # the catalogue of a signed release
make catalogue CATALOGUE_ARGS="--bundles dist/bundles"    # and count what the feeds cover
```

- Nothing is written while one detection contradicts the lists or itself.
- With `--index` the catalogue holds exactly the detections of that signed index and names its digest. A console uses a catalogue only together with the index it belongs to.
- A key whose id does not start with `dev-` signs only the catalogue of an index that it has signed itself.
- The same content gives the same bytes, so anybody can build the catalogue again and compare.

## The detection engine

`python -m provaforge.forge` is the newer way from a flaw to a check. A model does not write the condition there. Two readers write down what the pages say, each statement with its quote, code compares them and fills in a form, and code writes the check and its tests from the form. The contract is `docs/DETECTION_ENGINE.md`. The commands above stay as they are.

It starts from what `research` and `rows` wrote:

```sh
provaforge research --id CVE-2024-6387
provaforge rows --id CVE-2024-6387
python -m provaforge.forge read --id CVE-2024-6387          # makes two folders and stops with exit status 3
# somebody answers in work/CVE-2024-6387/forge/packets/reading-a and reading-b, as the README.md there says
python -m provaforge.forge read --id CVE-2024-6387 --other-builds --manuals --provaset-bin bin/provaset      # or --check-names in place of --manuals
python -m provaforge.forge build --id CVE-2024-6387 --provaset-bin bin/provaset
cat work/CVE-2024-6387/forge/review.md                      # the page for the person who reviews
python -m provaforge.forge queue                            # every flaw with its state and a reason
```

| `--way` | Who reads | Needs |
| --- | --- | --- |
| `handoff` (default) | Somebody in a session. Each question is a folder with rules, text, task and form, and `answer.json` is checked against the form. With `--dir DIR --apart` each reader has a directory of its own (`a`, `b`, `third`), so that none finds the answer of another | nothing |
| `api` | The provider, one streamed request after the other | a credential, as for `extract`. Billed |
| `batch` | The provider, all questions of a run as one batch at half the price. The first run sends it, a later one fetches it | the same |
| `replay` | Nobody. Stored answers, found by a hash of the question. `--record DIR` stores them | `--dir` |

| Option of `read` | Does |
| --- | --- |
| `--other-builds` | Adds rows for builds of other releases: from the versions that Debian and Ubuntu published (snapshot.debian.org, api.launchpad.net), and from the change logs of CentOS Stream (gitlab.com) for builds between two minor releases of Red Hat |
| `--check-names` | Looks up in the manual whether the program knows the settings that the pages name. One that it does not know may be invented. No reader is asked again |
| `--manuals` | The same, and fetches the manual as one more page when no page says what holds without a setting or names a directive. Both readings are then made again with it |
| `--older-rules` | Takes answers that were given to the same pages under older rules. For measuring the engine with readings that exist, never for a check that is released |
| `--offline` | Uses the cache of the work directory only |

Packages that the maker of a program builds himself (`docker-ce`, `mongodb-org-server`) get rows from the CVE record without an option. `front/vendors.yaml` lists them.

Two readers have worked this way once, by hand-off. `docs/research/engine-trial-1.md` has the first score and `docs/research/engine-trial-2.md` the one after the repairs, with the same readings. How an agent in a session runs all of it, and what is missing to run it alone every day, is in `docs/RUNBOOK.md` sections 7.1 and 7.2. The tests use readings that were written by hand.

### Proof, attack and score

The second half needs no model. It builds the states of a check on machines in containers, attacks it with every kind of mistake that is known, and computes a tier.

```sh
make build                                                        # the scanner
python3 lab/tools/published_versions.py --cache work/lists        # once: every version that Debian and Ubuntu published (about 8 MB)
cd pipeline
python -m provaforge.forge dates ../content/detections/*.json --lists ../work/lists      # days of fixes in Debian, change logs of CentOS Stream
python -m provaforge.forge widen ../content/detections/*.json --lists ../work/lists
python -m provaforge.forge back CVE-2024-6387 --work ../work --lists ../work/lists --lab
python -m provaforge.forge attack --lists ../work/lists --lab --out ../work/attacked.json
python -m provaforge.forge bench run --lists ../work/lists --lab --keep ../work/bench --out ../work/new.json --earlier ../work/old.json
```

| Command | Answers | Exit status 1 |
| --- | --- | --- |
| `back` | Does this new check hold? States, proof, attacks and score stand in `work/<CVE>/forge/`, and `review.md` is the page for the person | never, the score says it |
| `attack` | Do the released checks still hold? | a wrong "not exposed" or "not affected" |
| `widen` | Do the released checks call a build between two minor releases of Red Hat clean? `--write` adds the rows | some are missing |
| `bench run` | Is this version of rules, shapes, library and scanner as good as the one before? | a wrong safe answer, or anything worse than in `--earlier` |

**What the lab needs.** Docker, and about 5 GB for the images: `python -m provaforge.forge images --build` makes those that are missing, or only the ones of a recipe that you name. The containers have no network and are removed at once. The lab waits while the load of the machine is above 12, for an hour at most, and then goes on with one container at a time. An interrupted `bench run --keep` or `attack` goes on where it stopped.

**Without `--lab`** only versions and facts are tried. A condition then never passes the gate, and the check falls back to its version rows. That is on purpose: what was not run did not pass.

**The held-back part.** `bench hold-back --out FILE` draws flaws by chance into a file outside of the repository. `bench run --held-back FILE` runs them, and shows their number and sums and no name. Whoever works on readers, rules or shapes does not open that file.

## Costs and limits

Each CVE costs two model requests, one per draft. `provaforge` sends a request a second time only when the API reports that the output never matched the schema, so four is the most. Rate limits and server errors are retried by the Anthropic SDK (two retries by default), and `provaforge` adds nothing on top.

Prices of Claude Opus 5.6 in December 2026, per million tokens: input $4, output $20, cache write $5, cache read $0.20. Thinking is billed as output. The task prompt and the fact catalogue are the same for every CVE and are cached. The evidence comes after them and is cached for the second request, so the input of both together costs about 1.3 times the input of one.

| | Input per request | Output per request | Per CVE |
| --- | --- | --- | --- |
| The three fixture CVEs | about 18,000 to 30,000 characters and the output schema, 6,000 to 11,000 tokens | an assumed 3,000 to 6,000 tokens | about $0.15 to $0.30 |
| Largest request allowed | 150,000 characters of evidence, about 55,000 tokens with the prompt | 16,000 tokens | about $0.95, or twice that if both requests are sent again |

These are estimates from sizes and list prices. No live call was made while this was built. The real token counts of a run are in `run-a.json` and `run-b.json` under `result.usage`. Start with `--limit` and check them before a large batch. A request that a fallback model answers is billed at that model's prices.

Limits:

- One evidence document is cut to about 30,000 characters. The passages around each mention of the CVE id are kept, or the start of the page when it never names the CVE. Documents beyond 150,000 characters in total are left out of the prompt. The model is told about both, and so is the reviewer.
- At most 10 advisory pages per CVE and 4 per host, from allowlisted hosts only. Links inside a page are not followed. Other limits are in `provaforge/config.py`.
- The first `delta` run looks at the newest 300 changed records (`--max-records`) and skips older ones. Later runs continue from there, oldest first.
- A changed record that cannot be fetched is listed under `errors` in `candidates.json` and is not tried again by the next `delta` run. Candidates over `--limit` are named under `notes` and do not come back either. Run both with `--source ids`.
- `publish` works from the remote branch as last fetched. Run `git fetch` first.
- The replay fixtures cover three CVEs. They do not measure drafting quality.

The workflows install the versions in `requirements.lock` and `requirements-signing.lock`, each file pinned by its hash. After a change to the dependencies in `pyproject.toml`, run `make lock`. `make check-packaging` fails while the two do not match.

## Tests

```sh
make pytest
```

The suite opens no connection and needs no credential: a test that tries to connect fails. A few tests run the scanner's own lint, embedded tests and content pull. They use the binary named by `PROVAFORGE_TEST_PROVASET_BIN` or `PROVASET_BIN`. Without one they build `tests/testdata/enginecheck`, a small program around the same engine packages. They are skipped only when there is neither a binary nor Go with the modules downloaded.

The tests of the detection engine lie next to its code, in `provaforge/forge/*/tests`. Those that ask the scanner need `PROVASET_BIN` and are skipped without it.

The bulk feeds are tested on excerpts of the real files in `tests/fixtures/feeds`, which `tests/fixtures/tools/cut_feeds.py` cuts from downloaded files. `tests/feedsite.py` serves them like a web site. `tests/test_versions.py` holds the version order of the pipeline against the scanner's, on the scanner's own table and on thousands of made-up pairs.

`tests/test_vectors.py` checks the signature code against the vectors of the Go scanner in both directions.
