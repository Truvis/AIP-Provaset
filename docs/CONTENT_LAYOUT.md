# How the detection content is organised

**Groups and types, or one big growing database? Both, each for its own job.** Every check that we write is one small file, stored under its own number and sorted by labels such as product and type, so a check can change its group without being moved. From these files and the daily data of the Linux distributions a program builds one big searchable list, and that list is what the console and customers see, while nobody ever edits it by hand.

The rest of this file is for the people and agents who build the content. It is the contract for places, names and labels. `docs/SPEC.md` stays the contract for the format of a detection. A "check" in this file is what the code calls a detection.

Marks: **[R1]** (`docs/research/content-layout-others.md`) and **[R2]** (`docs/research/content-layout-own.md`) are the two research reports of 2026-12-25. R1 looked at how large open collections do it, R2 measured our own content. **[M]** was measured for this document on the branch `content-layout`. **[D]** is a decision or a judgement, not a measurement.

## 1. What is the truth, and what is built from it

| Content | Source of truth | Built from it | In git? |
| --- | --- | --- | --- |
| Own checks | one JSON file per check in `content/detections/` | entry in the signed index, entry in the catalogue | source yes, built files no |
| Labels | `content/taxonomy.yaml`, and the `taxonomy` field of each check | product groups in lists and pages | yes |
| Checks that no person has read | one JSON file per check in `content/added/detections/`, its proof beside it, and a line in `content/ledger.jsonl` | the signed part `added/` that may only add | source yes, built files no |
| What was taken back | `content/withdrawn.yaml` | `revoked` in the index, a note in the catalogue | yes |
| Version rows, titles, "known exploited" | the public feeds | packed files per feed and release (`docs/COVERAGE.md` section 1) | **never in the history.** They pass through two branches with one commit each (section 6) |
| Links to threat reports | the reports of the publisher, and `content/intel/tti-review.yaml` for what a person decided | `content/intel/tti.json`, by `provaforge intel` | both yes: the file is small, and a person reviews its change (`docs/INTEL.md`) |
| Rules that say what a device is | one JSON file per product in `content/fingerprints/`, proven by `lab/recordings/` | `fingerprints.json` with its signature, by `provaforge devices`, or `internal/tools/fingerprints pack` where Go is | source yes, built files no |
| Who approved version data | `content/approvals/<id>/`: the change report and one person's approval | the name in the index and in the reports | yes |
| End of support of each release | `content/platforms.json` (branch `coverage`) | copied into the index | yes |
| The big searchable list | none, it is an output | built by the console on the customer's machine | never |
| The list of our checks for customers | none, it is an output | `catalogue.json` and `coverage.md`, by `provaforge catalogue` | never |

Three rules follow:

1. **People edit small files. Programs build big ones.** A file that a program can make is not committed. `.gitignore` now refuses the names of feed bundles and of the catalogue below `content/`.
2. **What can be derived is not written down.** The platforms of a check follow from its version rows, so no field repeats them. A copy would be wrong one day.
3. **What changes by itself does not stand in a check.** "Known exploited", exploit forecasts and similar signals come from their own file. One large public collection keeps such a score in each entry: 181 commits in six months changed files 566,592 times, and every changed file had to be signed again [R1]. Our `kev` field is the same mistake on a small scale and goes away in step 6 of section 10.

## 2. Directories

```
content/
  taxonomy.yaml                         the closed lists
  withdrawn.yaml                        what was taken back, and why
  platforms.json                        end of support per release
  intel/                                links to threat reports, and decisions about them
  retired.json                          models and programs without support, 55 and 26 since 2026-12-26
  fingerprints/<product>.json           rules that say what a device is
  detections/<year>/<ID>/
      <ID>.json                         the check. Only this file is shipped
      research.md  states.yaml  break.md    its dossier
      expected.yaml                     its expected results in the lab
  tests/<name>.json                     a real test (docs/REAL_TESTS.md), for one door and many flaws
  tests/<name>.proof.json               on which machines it was proven
  added/detections/<ID>.json            a check that the daily run made and that no person has read (docs/SPEC.md section 7.7)
  added/proofs/<ID>.json                what was tried to prove it, and what it rests on
  ledger.jsonl                          every decision of these runs, with its reason. It only grows
  keys/                                 public keys
  keys/only-add/                        public keys that may only add
lab/
  realtests/                            the machines for these proofs, and prove.py which makes them
  fixtures/<name>/                      one directory per fixture, with its own fixture.yaml
  observations/<name>/                  what the scanner saw there
  recordings/<name>.json                what real servers and devices say, byte by byte. Never shipped
dist/                                   everything that is built, ignored by git
```

This is the target. **Today the checks still lie flat in `content/detections/`**, and nothing has to move now: the new tools read both forms and give the same result to the byte [M].

- **`<year>` is the year inside the id.** `CVE-2024-6387` lies in `2024/CVE-2024-6387/`. The place follows from the id alone. Nobody has to search, and no program needs a table.
- **Nothing that can change or that is an opinion is ever a directory**: no severity, no "known exploited", no review state, no tier, no "deprecated", no attack tactic, no product.
  - Other collections did this and paid with mass moves: about 5,700 files in one commit when a protocol folder came in, 184 advisories moved in two weeks because the review state is a folder, 1,366 files because the folder order decided the order of work. Year folders taken from the id lasted [R1].
  - A move breaks links, open branches and exclusion lists that name a path. A changed label breaks nothing.
- **Why not by product**, as R2 proposed? One CVE can sit in several products, a folder can hold only one answer, and products are renamed and merged. What R2 wanted from it, seeing everything about one product at once, is what the coverage list by product group gives. [D]
- **Size:** GitHub recommends at most 3,000 entries per directory. The fullest CVE year of a comparable collection has 853 [R1].

## 3. The taxonomy

Labels stand in the `taxonomy` field of a check. No verdict depends on them.

```json
"taxonomy": {
  "type": "configuration",
  "products": ["nginx"],
  "subsystems": ["nginx/resolver"],
  "tags": ["code-execution", "denial-of-service"]
}
```

| Label | Question it answers | Values | Who may add a value |
| --- | --- | --- | --- |
| `type`, exactly one | What does the check rest on? | `version`, `configuration`, `web`, `end-of-life`, `policy` | only together with a change of `docs/SPEC.md`, decided by the product owner |
| `products`, at least one | What has the flaw and gets the update? | 45 so far | the author, in a commit of its own before the check. The reviewer of the check confirms it |
| product group | On which shelf does the product stand? | 15 so far. **It stands only in the list, not in the check** | the product owner |
| `subsystems` | Which part of the product? | per product | the author, like a product |
| `tags` | What does an attack give? | 6 so far | a reviewer, when a second check needs the word |
| platform | Where does the check have an answer? | **derived from the rows**, never written | whoever adds the feed of the platform |

Rules, all checked by `provaforge catalogue --check` (`make lint-taxonomy`):

- A check uses only words that are on the list. A word is never renamed and never used again for something else. What people read is the label beside it, and that may change.
- The labels must fit the check. Type `version` with a condition is an error, and so is `configuration` without one, `web` without a probe, or `policy` with a CVE. Every package in the rows must belong to one of the named products, and every named product must have a row.
- Each list is in alphabetical order, and a name that stands twice is an error. Otherwise YAML would silently keep only the last one after two branches added the same product.
- **The scanner checks the form of the field and does not know the lists.** If it knew them, every new product would make installed scanners refuse the check until they are updated.
- Labels of others, such as weakness or tactic numbers, are not in the lists. If a customer needs them, they come as a translation table with a version number, applied when the catalogue is built. When one publisher split a tactic in 2026, a collection that keeps it in every rule had to edit 1,612 files [R1].

Moving a product to another group changes one line in `taxonomy.yaml` and no check. There is a test for that.

## 4. Identity

| Case | Id | Rule |
| --- | --- | --- |
| One flaw with a CVE | `CVE-2024-6387` | the normal case |
| One check for several CVEs that are fixed together and depend on the same setting | the lowest CVE number | the others stand in `aliases`. A search finds all of them |
| Several checks for one CVE, because different products need different conditions | the main product has the CVE as id, each other one gets `CHK-YYYY-NNNN` | each names the CVE in `aliases`. Allowed only when they name different products: **one CVE has one answer per product** |
| No CVE: policy, end of life, weak setting | `CHK-YYYY-NNNN` | next free number of the year in which the id is given |

- The file is named after the id, and the id never changes and is never used again, also not after a withdrawal.
- `CHK` ids say nothing about type or product, because both can turn out wrong. They do not hold the name of our product either, because a name can change.
- Two branches that take the same `CHK` number get a merge conflict on the file name, so the clash cannot pass unseen [M].
- `PLATFORM-EOL` and `PROVASET-EXAMPLE-...` are no content. The first is made by the scanner itself, the second is the example of the authoring guide.

**Two gaps in the engine, found here [M].** The first is closed since engine 0.3.0:

1. *Several CVEs, one check.* `CVE-2022-41741` answers for `CVE-2022-41742` too. On an Ubuntu 22.04 with an old nginx and the module switched off, engine 0.2.0 of the branch `coverage` reports the first as "not exposed" and the second as "exposed", because only the id of a check outranks the rows of a feed and not its aliases. *Done:* the CVE ids among the aliases outrank them too, for the packages that the check decides about. Rule 7 in `docs/COVERAGE.md` section 1 says so.
2. *Policy checks.* A trial policy check (`PermitRootLogin yes`, no CVE) passes the lint, so the format can carry it. But it needs one row per release that claims every version is "affected", and a good setting is reported as "affected, not exposed". Policy checks need their own words for a verdict before the first one is released.

## 5. Dossiers, fixtures and observations

The rule: **what is written, reviewed and withdrawn together lies together. What several checks share lies apart.** [D]

- **Dossier and expected results: beside the check.** A reviewer needs all of it at once and today has to open four places [R2]. A collection of configuration rules kept text, checks and fixes in separate trees and joined them later with 1,629 moves [R1]. The dossier is never shipped: the release takes `<ID>.json` and nothing else.
- **Fixtures: apart, in `lab/fixtures/<name>/`**, named after what they are (`nginx-src-deb12`) and not after a CVE, because one fixture serves several checks.
- **Observations: with their fixture.** They are 94 of the 112 files that one new check brings [R2].
- **No shared list that everybody edits.** Merging the three batches gave conflicts in 5 shared files and none in any file that belongs to one item. 25 of 34 places were in `lab/expected.yaml`, `lab/fixtures/fixtures.yaml` and the list in `lab/README.md` [R2]. The first two are split into one file per check or fixture, the third is generated.

A breaker must not see the research before writing its own attacks (`docs/COVERAGE.md` section 4). That already needs care today, since `break.md` and `research.md` share a directory. The coordinator hands out paths and not directories.

## 6. Bundles, releases and the catalogue

**Bundles are release files, not git files.** Thirty days of packed bundles let a repository grow from 5.0 to 133.4 MB, and as text a single day is a comparison of up to 48.6 MB that nobody can read [R2]. This decision has to stand before the first daily run, because history cannot be removed later without rewriting it.

**One release is one directory** with the index, its signature, the checks and the bundles. Since 26 December 2026 it lies on the branch `content-live`, which has one commit and no history: each release replaces it, so nothing grows. The scanner needs no change, since it already reads any https address or a directory. `docs/RUNBOOK.md` section 3.11 has the reasons and what remains. The files of a GitHub release were looked at too: GitHub changes names with a slash, such as `rows/debian-12.jsonl.gz`, and their address leads to another host, which the scanner refuses [R1, R2].

**Which host customers pull from, is open** (section 12). A private GitHub repository cannot serve customers without a key to our sources, and raw downloads from GitHub are limited without a published number [R1]. Any web server that shows the folder `content` of the branch will do. One archive per release, kept where nobody can change it, would be a record of what was released. It does not exist yet, and neither does the catalogue on `content-live`.

**An own content repository: not now.** Format, engine, lab and content still change together, and in one repository that is one commit with one test run. It becomes right when people write content who must not see the code, or when customers get to read the sources. The layout above can be moved out as it is. [D]

**From about 500 own checks on, checks are shipped in bundles too**, one per year of the id. Today every check is one request. [D]

### The catalogue

`provaforge catalogue` builds three files in `dist/catalogue/`:

| File | For whom | Content |
| --- | --- | --- |
| `catalogue.json` | console, customers | every own check with id, all CVEs, title, summary, labels, platforms, severity, "tested in a lab", "reviewed by a person". The closed lists. What was taken back and why. The number of CVEs per feed, platform and product. The CVEs that a threat report proves to be exploited, with the checks that answer for them |
| `catalogue.json.sig` | console, customers | signature over the exact bytes, in the form of `index.json.sig`, with the same key |
| `coverage.md` | people | the same by product group, made from `catalogue.json` alone |

- **The same content gives the same bytes.** There is no clock in it. Python 3.11, 3.12 and 3.13 gave identical files [M]. Anybody can build it again and compare.
- **It belongs to one index.** With `--index` it holds exactly the checks of that signed index and names its sha256. A console uses it only with that index. That also rules out an old catalogue.
- Without `--index` it is a list of work in progress, says so on top, and only a `dev-` key signs it.
- `scripts/update-content.sh` makes it for the content of an installed console, right after the list is signed and without the numbers of the feeds, which the console does not read. When it cannot be made, the content is used without it: no verdict depends on it.
- An index is never accepted as a catalogue and the other way round, although one key signs both. There is a test for that.
- Nothing is written while one check contradicts the lists.
- With the real bundles it counts 74,342 CVEs in the 38 files of the platforms in 1.7 to 1.9 s, four runs [M]. R2 found the same number with a program of its own.

**The CVEs of the feeds are counted in it and not listed.** The big list for search is joined by the console on the customer's machine, from the catalogue and the signed bundles. Reasons:

- *Licence.* Each feed has its own terms, some of them share-alike, and each bundle file can be removed by itself. One merged file that we ship would mix them. This is a precaution and no legal advice.
- *Size.* The merged list is 78 MB. Building it takes 19 to 28 s, and filters then answer in 0.1 to 72 ms [R2].

## 7. Taking something back

`content/withdrawn.yaml` is the reviewed list. Each entry has an id, a date, a reason from a closed list, one sentence for the customer and, if there is one, the successor. Git records who did it, so no name stands in the file. Three cases:

| `takes_back` | Meaning | Example |
| --- | --- | --- |
| `detection` | our own check is wrong, the data of the distributions still counts | a condition called an exposed machine safe |
| `id` | nothing may be reported under this id, whether from a check, a row or an alias | the CVE was rejected |
| `row` | one row of a feed is wrong | one package on one release |

In the index the three are `revoked`, `revoked` and `withdrawn` with the reason, and `revoked_rows`.

The difference between the first two matters [M]: on a machine with an affected nginx, revoking `CVE-2022-41741` in the index made the CVE **disappear from the report**, although the machine is affected. Taking only the check away brought the row of the feed back as "exposed". Engine 0.3.0 does the second for everything that is revoked, and the first only for an id in `withdrawn`.

- The file of a withdrawn check stays where it is. It is marked by the list and not moved.
- The catalogue carries the reason, so the console can answer "where did my finding go?".
- A catalogue is refused when the index revokes an id and the list gives no reason.
- **Speed:** signing and pulling takes 5 to 8 s. The real wait is until a scanner asks, up to 70 minutes with the example configuration [R2].

The release step reads the list and revokes what it names. The step that signs reads it again with a reader of its own, which knows only the plain form shown at the head of the file and refuses everything else. So `takes_back: id` cannot come from an option, from the code that built the index, or from a line that two readers understand differently. An entry that disappears from the list is an error until somebody names the id with `--unrevoke`.

## 8. Growth

| Limit | Where it lies | What happens then |
| --- | --- | --- |
| **100,000 searchable entries** | almost there: 74,342 CVEs from feeds today | no problem. They are rows in 67 packed files of 9.1 MB together and one local list, never files in git [R2] |
| Checks per scan start | 300 took 14 s, 1,000 took 45 s [R2]. 1,000 now take 1.1 to 1.2 s at a load of 23, and 12 s once after each update of the scanner [M] | the scanner remembers which files passed, by digest and by scanner program |
| Files in git | 300 checks: about 34,000 files, 28 MB packed [R2] | fine |
| Signed index, cap 5 MB | about 26,000 [R2] to 28,000 [R1] own checks | far away. Then one index per year |
| Catalogue, cap 64 MB | about 38,000 own checks: 1.65 KB per entry over the 19 checks we have [M] | split by year |
| Time to build the catalogue | 1,000 entries 0.8 to 0.9 s, 10,000 entries 8.4 to 9.3 s, three runs each at load 25 [M] | fine |
| Checks in one directory | 3,000 per year | the most in a comparable collection is 853 [R1] |

One file per CVE is wrong for the feeds in any directory tree: 60,000 small files take 240 MB for 14 MB of content [R2].

**Windows and network devices [D, nothing measured, no data exists yet].** Both are new platforms and not new branches of the tree:

- A platform is a name in the list (`families` already has `windows` and `network`) and one more file of rows per release, such as `rows/windows-server-2022.jsonl.gz`.
- Windows needs a new way to compare, because a fix there is a build number or an update and not a package version. Network devices need ranges of versions, which the bundle format already has.
- Own checks for them lie in the same year directories. A check for a product on Linux and Windows is one file with rows for both.
- The engine work (collecting facts, comparing versions) is large. The layout adds nothing to it.

## 9. The options compared

**Where the checks live**

| | One big file or database that people edit | Flat directory (today) | Directories by product or type | **Directories by year, labels as data** | Own content repository |
| --- | --- | --- | --- | --- | --- |
| Parallel work | bad: all 34 conflict places were in shared files, none in single files [R2] | good | good | **good** | good |
| Review | bad: lines of up to 325,000 characters, comparisons of up to 48.6 MB [R2] | good | good | **good** | a change of format needs two reviews |
| One check, several products or types | possible | possible | **not possible**, or copies | possible | depends on its layout |
| Later mass moves | none | one, when it gets full | 5,700, 1,366 and 184 files in the cases of R1 | **none caused by the year** in the cases of R1 | one, out of this repository |
| Finding by CVE number | search | at once | search | **at once, the place follows from the id** | the same |
| Finding by product | search | search | at once, for one product | coverage list, catalogue | the same |
| At 5,000 checks | one large file | `git status` 0.06 s, 129 KB per commit before repacking [R2] | 0.04 s, 38 KB | **0.03 s, 20 KB** | the same |
| Checks without a CVE | possible | possible | possible | **possible, they have a year too** | possible |

**Where the feed data lives**, 30 days with one update a day [R2]

| | Packed files in git | Text in git, one line per package | Text in git, one line per row | **Release files** | SQLite as the shipped file |
| --- | --- | --- | --- | --- | --- |
| Repository after 30 days | 133.4 MB | 10.9 MB | 19.7 MB | **0** | not measured |
| Added per year, extrapolated | 1.6 GB | 70 MB | 130 MB | **0** | not measured |
| Can a person review it? | no | no | no | **no: the change report of 26 KB is reviewed instead** | no |
| Size of one full set | 9.1 MB | about 49 MB of text | not recorded | **9.1 MB** | 19.5 to 26.6 MB packed |
| Same bytes when built twice | yes, with the same zlib | yes | yes | **yes, with the same zlib** | only with the same SQLite version |

R1 and R2 agree on everything but one point: R1 wants year directories, R2 product directories. Section 2 says why year won. They also agree with what most of the large collections do: small files as the source, one built artefact for the clients.

## 10. Migration

Each step can be merged by itself, and no team has to stop.

| Step | What | When | Who is touched | How to see that it worked |
| --- | --- | --- | --- | --- |
| 0, done on this branch | field `taxonomy` in the schema and the engine, `taxonomy.yaml`, `withdrawn.yaml`, `provaforge catalogue`, the 7 checks labelled. Nothing moved | now | nobody | `make schema-check lint-content lint-taxonomy catalogue` |
| 1 | merge this branch to `main`, and `main` into `coverage`, `console` and `vm-kit`. **Then raise the engine version and `min_engine`**, see below | done, engine 0.3.0 | all, without conflicts in the text | the lint of each branch passes on the 7 checks |
| 2 | merge `det-1a`, `det-1b`, `det-1c`. Add the labels of the table below. Fix the three checks that the lint of `coverage` refuses (`kv_unfit`, found by R2) | after 1 | detection teams, `lab/` | `make lint-taxonomy` without a warning |
| 3 | releases are built in `dist/` and published as release files. The workflow `content-release` no longer commits the index to `main` and reads the previous one from the last release | **before the first daily feed run** | `coverage`, release workflow, `docs/RUNBOOK.md` | `git status` is clean after a release |
| 4 | the release step reads `withdrawn.yaml`, the signing step checks it, and the engine lets the aliases of a check outrank the rows of a feed: **done**. The release step builds the catalogue, and the signing job signs it: open | after 3 | `coverage` | the two cases of sections 4 and 7 as tests |
| 5 | the move to `<year>/<ID>/`, dossiers included, and one file per check and fixture in the lab | on one day, after 2 | lab, pipeline, tests, see below | the catalogue has the same sha256 before and after |
| 6 | `kev` leaves the checks, once the signals file is used everywhere. A missing `taxonomy` becomes an error | after 4 and 5 | authors, `assemble` | lint |
| 7, done on the branch `console` | the console builds its search list from the catalogue and the bundles and gets filters for type, product group, product, platform and tag | after 4 | `console` | the queries of R2 stay under 300 ms: with 74,394 entries of real feeds the slowest takes 72 ms at the 95th percentile (`TestSearchTimes` in `internal/console/engine`) |
| 8 | the scanner remembers self-tests by digest: **done**. Checks are shipped in bundles: open | before 500 checks | `coverage` | scan start under 2 s |

**Step 1, the trap.** The engine refuses fields it does not know. The scanner that the branch `coverage` built today, version 0.2.0, refuses all 7 labelled checks [M]. A scanner skips such checks and says so in the report, it does not fail. No engine was given to a customer yet, so this costs nothing now. The engine is 0.3.0 now, and `provaforge release` raises `min_engine` to it when the content needs it.

**Step 2, proposed labels.** They pass the check on a copy of all 19 detections [M]. The authors decide.

| Check | `type` | `products` | `subsystems` | `tags` |
| --- | --- | --- | --- | --- |
| CVE-2019-11043 | version | php | php/fpm | code-execution |
| CVE-2019-15107 | configuration | webmin | | code-execution |
| CVE-2020-1472 | configuration | samba | samba/domain-controller | authentication-bypass |
| CVE-2023-48795 | configuration | openssh | openssh/client, openssh/server | impersonation |
| CVE-2024-48990 | version | needrestart | | privilege-escalation |
| CVE-2025-10230 | configuration | samba | samba/domain-controller, samba/wins | code-execution |
| CVE-2025-4598 | version | systemd | systemd/coredump | information-disclosure |
| CVE-2025-62168 | version | squid | | information-disclosure |
| CVE-2026-123158 | configuration | openssh | openssh/server | authentication-bypass |
| CVE-2026-24061 | version | inetutils | inetutils/telnetd | authentication-bypass |
| CVE-2026-42945 | configuration | nginx | nginx/rewrite-module | code-execution, denial-of-service |
| CVE-2026-9256 | configuration | nginx | nginx/rewrite-module | code-execution, denial-of-service |

**Step 5, what the move touches.** It was tried on a copy [M]:

- The catalogue was the same to the byte. The pipeline tests passed, apart from one that fails without the move as well.
- 17 Go tests (14 in `cmd/provaset`, 3 in `internal/scan`) and 3 of `lab/test_e2e.py` failed, because they name `content/detections/<ID>.json`.
- **`make lint-content` said "no detections yet" and succeeded.** A move would have switched the lint off without anybody noticing. The Makefile on this branch finds both forms.
- Places that build the flat path themselves: `release.py`, `signing.py` (two places), `publish.py`, `content-release-dev` in the Makefile, `lab/e2e.py`, `lab/demo.sh`, `lab/demo_tools.py`, and `review.dir` of the console. The path inside the index, `detections/<ID>.json`, does not change, so installed scanners notice nothing.
- A branch that is merged after the move brings its files to the old place, without a conflict. The check then names each one and says where it belongs.

**To be merged by hand or adapted later**

| What | Why |
| --- | --- |
| text conflicts: none | tried against the committed state of `coverage`, `console`, `det-1a`, `det-1b`, `det-1c` and `vm-kit` on 2026-12-25 (`coverage` at ba81d08, `console` at fa67b8f), and against the open files of `coverage`. The result with `coverage` passes schema check, lint and the affected tests [M] |
| `pipeline/provaforge/contentlist.py`, reader of bundles | a small copy, because `bundles/files.py` existed on `coverage` only. With an index it takes the bundles from there, since 26 December 2026 |
| `pipeline/provaforge/assemble.py` | should propose labels for new checks. `taxonomy.suggest` does that already for the warning |
| `content/README.md` | its table of the seven checks is replaced by the coverage list |
| `docs/COVERAGE.md` sections 1 and 4 | `content/rows/` is a path inside a release and not in git. Dossiers move with step 5 |

## 11. Deliberately not done

- **No SQLite and no server database as the source.** Nobody can review or merge it line by line.
- **No directories for severity, product, review state, tier or tactic**, and no copies or links of one check in several places.
- **No free labels.** Two spellings of one word are worse than a missing word.
- **No labels per CVE for the feeds.** 74,342 CVEs are sorted by package name only. 33,357 of them are in packages without a product yet and appear by package name [M].
- **No merged list of all CVEs as a file that we ship** (section 6).
- **No difference updates.** Pulling only the platforms in use, and only files that changed, already brings a Debian site from 256 to 36 MB a month [R2].
- **No history of labels.** Git has it.
- **No change to the verdict, the priority or the choice of checks by labels.** They only sort and filter.

## 12. Open decisions for the product owner

1. **Where do scanners pull from?** A web host with directories is needed before the first customer. It costs money and carries a name.
2. **May a public coverage list show checks that no person has reviewed?** The list says "reviewed: no". Today that is all of them.
3. **The terms of the feeds.** Some are share-alike, and one states no licence. A lawyer should look at it before the first sale.

## 13. Not verified

- Nothing was published to GitHub, and no release was made of an archive. The limits come from its documentation. The way over `content-live` was tried against a plain git repository and a web server on one machine.
- The times are from a machine with a load of 20 to 30. Compare them with each other only.
- The catalogue was measured up to 10,000 entries, made from copies of the seven checks. The cap at 38,000 is calculated.
- Nothing exists yet for Windows, network devices and web checks. One policy check was tried with the lint only.
- The 45 products and their groups are a first proposal. The package names come from the feeds and the rows of our checks. The assignment is a judgement.
- R1 found few reasons for the moves of others in writing, and a missing report of trouble is no proof that there was none.
- The numbers marked R1 and R2 were taken from the reports and not measured again, except the 74,342 CVEs.
