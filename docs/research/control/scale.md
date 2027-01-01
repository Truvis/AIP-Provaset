# Scale: 100,000 checks and more, 10 million rows, 5,000 devices

Research for `docs/SCAN_CONTROL.md` (S1 to S3), task "scale", 2026-12-25, branch `scan-control`. It changes no code. Load on a device is in `care.md`, switches and tags in `control.md`.

Marks: **[M]** measured for this file, **[R]** read in the code of this branch, **[C]** cited with an address, **[E]** measured earlier by another team and written down in this repository, **[X]** calculated from the numbers beside it, **[A]** assumed, **[D]** decision. Times are processor time of one core, on a build machine with 4 cores and a load of 25 to 56. They compare things with each other. They promise nothing for another machine.

## 0. The answer

1. **We have 100,000s in sight already, as version checks.** 74,342 flaws are checked today by comparing versions, with 2.6 million rows, and one device costs 2 to 540 ms [M, E]. Four times as many rows would need 4.6 s and 460 MB at each start [X], and can be split in the same way as the checks.
2. **What does not scale is the other kind, a check with a condition**, because each is a file of its own that is loaded, kept, compiled and asked for every device. At 100,000 it would need 9 to 15 GB of memory and 53 s of processor time **for each device**, nearly all of it to find out that the software is not there [M, X].
3. **The remedy is known and was tried.** A check becomes a row with parameters, and an index by software name decides first. In a sketch 500,000 such rows take 20 MB on disk, open in 0.3 ms, and a server with 512 packages needs 0.2 s and 56 MB of memory [M].
4. **The database of the console is the second wall**, and it stands closer: about 23 GB for 5,000 devices [X]. The reason is that every flaw is stored for every device. 25,060 flaws of one server come from only 118 installed builds [M]. Stored by build, the same 27.4 million findings took 47 MB in a sketch [M]. SQLite is then enough for 5,000 devices.
5. **A new flaw needs no new scan.** What was read from a device is kept (6 to 12 KB packed). When only our data changed, the console computes again. 5,000 devices take seconds to minutes, and none of them is touched.
6. **Making the checks is the real limit.** 12 checks took 13 agents about 7 hours [E]. All flaws that exist (434,025 [E]) hold perhaps 90,000 with a condition [X]. So 100,000 checks with a condition is about everything there is, and 500,000 is a size to test the engine with, not a goal.

## 1. Measured

Sample unless another one is named: `CVE-2024-6387`, 37 KB, 15 rows, 14 tests, one expression, copied with a new id **and an expression of its own**. The first measurement in SCAN_CONTROL used copies with one shared expression, so it holds no cost of compiling.

### 1.1 One check with a condition, today

| Step | Cost | Remark |
| --- | --- | --- |
| Digest, schema, decoding | 0.03, 4.0, 0.9 ms | mean of 14 real checks of 50 KB [M] |
| All checks of the loader (`eval.Lint`), tests included | 9.1 ms, of that 3.3 ms for the tests | the same 14, 7 to 64 tests each [M] |
| Compile its expressions | up to 0.8 ms. The sample with its program 0.24 ms | 5 of the 14 have one [M] |
| First pull | 16 to 17 ms | the console runs the tests **twice**: `Validate` has them, and `SelfTest` is set as well [R `engine/content.go`, `cmd/provaset/content.go`] |
| Start with `--content` | 10.5 ms, 0.31 MB at the peak | [M], fits SCAN_CONTROL |
| **Start with `--state`** | **0.6 ms**, 0.13 MB at the peak | the open question of SCAN_CONTROL: 17 times faster [M] |
| Memory while it is loaded | 80 KB, plus 10 KB for the compiled expression | the 14 real ones: 98 KB decoded and 50 KB raw. **Without tests and origin 13 KB** [M] |
| Each device, software **not** there, 512 packages | 0.37 ms, in the console 0.53 ms | the question "does it apply" is asked four times in a scan and two to five times more in the console, and each time every row walks through all packages [R `installedFor`, `eval.Need`, `Decides`, `scan.Unread`, `scan.AskedOf`] |
| The same, 88 packages | 0.09 and 0.12 ms | [M] |
| Each device, software there and fixed | 1.1 ms | [M] |

**What a check consists of** (26 files, compact JSON) [M]: tests 61%, version rows 25%, origin and quotes 7%, texts 4%, **condition, mitigations and requests together 2.4%**. The logic alone packs to 275 bytes, the tests and quotes to 3.2 KB, title, summary, links and rows to 1.9 KB.

### 1.2 Version rows

2,592,655 rows, 69 files, 9.9 MB packed, 52 MB unpacked [M].

| What | Result |
| --- | --- |
| Unpack, read, index | 0.25, 0.80, 0.14 s |
| Memory while loaded | 118 MB. Ubuntu has 2.0 of the 2.6 million rows and 26 MB of it |
| One device | 88 packages 2 ms, 289 packages 10 ms, 543 packages (Ubuntu 22.04, never updated) 65 ms, 512 packages (old Debian 12) **380 and 540 ms** in two runs |

The last number is new. `docs/LIMITS.md` 7.5 says 60 ms at most. 59% of it goes into the question which release a build comes from, asked again for each flaw, with regular expressions [M, profile: `origin.World.Judge` below `rows.host.decidePart`]. The answer is the same for every device with that build.

| Device | Findings by version | Installed builds behind them | Report | Stored report |
| --- | --- | --- | --- | --- |
| Debian 12, 512 packages | 25,060 | **118** | 35 MB | 100 KB |
| Ubuntu 22.04, 543 packages | 15,768 | **166** | 22 MB | 103 KB |
| RHEL 8, 289 packages | 872 | **80** | | |
| Debian 12, 117 packages | 286 | **32** | 0.4 MB | 13 KB |

### 1.3 What the console adds

| What | Result |
| --- | --- |
| List of evaluated checks, written for every device: sort and digest | 0.7 to 1.1 ms for 1,000 checks, 72 to 106 ms for 100,000 [M `SaveDetectionSet`] |
| Same list, once for each different set | 8.7 MB for 100,000 [M] |
| Life cycle, one check that does not apply | 0.4 µs, 98 bytes. No problem [M `ApplyScan`] |
| Index with 30,000 entries: 4.95 MB | 0.39 s, 95 MB at the peak. 165 bytes for each entry [M] |
| Pull when **one** of 1,000 checks changed | 5.0 s, 1,007 forced writes to the disk [M]: every file of the set is written, synced and read again [R `activate`] |
| A finding with its history | 830 bytes, 0.2 to 0.3 ms at the first scan, 0.3 to 1.1 s for a device at each later scan [E `CONSOLE_API.md` 7.2] |

### 1.4 Sketches of the new way

Programs in the scratch directory, not in the repository.

| Sketch | 10,000 | 100,000 | 500,000 |
| --- | --- | --- | --- |
| Checks as rows, sorted by software name, blocks of 64 KB, each with its digest. Half of them about 6,543 real package names in the shares of the feeds, half about 30,000 other products | 0.5 MB | 4.3 MB | **20.2 MB** |
| Index of the blocks, all that is in memory | 3 KB | 28 KB | 139 KB |
| Open | under 0.1 ms | 0.1 ms | 0.3 ms |
| Device with 512 packages: checks that can apply | 304 | 3,073 | 15,353 |
| read them (with digest) | 8 ms | 47 ms | **149 ms** |
| evaluate all with **one** compiled expression | 1 ms | 12 ms | **52 ms** |
| Memory of the process | 23 MB | 44 MB | **56 MB** |
| Today, the same device, console | 5 s | 53 s [X] | 264 s [X] |

| Sketch | Result |
| --- | --- |
| Expression with parameters and unknown facts (three values) | 5.5 µs. **A trap:** when the engine hands over every unknown fact, an unknown `ini[file]["m"]` makes the question about `ini[file]["k"]` unknown too. The unknown facts must be chosen for each row after its parameters are filled in |
| **Findings by build**, estate of `feedsize_test.go`, driver of the console | 500 devices, 2.76 million findings: 27 MB. **5,000 devices, 27.4 million: 47 MB** (1,003,033 pairs of device and build, 785,124 pairs of build and flaw) |
| its questions at 5,000 devices | Devices with one CVE 4 ms. One device 5 ms. By urgency 121 ms. Updates 133 ms, for a third of the devices 216 ms. Flaws on most devices 270 ms |
| its writes | Device without a change 0.2 ms, with 20 new builds 0.6 ms, 6,000 new pairs of build and flaw 40 ms |
| Search list with 800,000 entries in SQLite with full text | 305 MB, built in 76 s. Lists and words 0.1 to 2.5 ms, count of everything by platform 290 ms |

Limits of the sketches: the estate has 28,800 different builds, and real ones have more. With ten times as many builds the file is about 300 MB [X]. History, people's work and exceptions are not in it.

## 2. What grows, and with what

Projection of the code of today [X from section 1]. Memory: sample file, and mean of the 14 real ones.

| Checks with a condition | 1,000 | 10,000 | 100,000 | 500,000 |
| --- | --- | --- | --- | --- |
| Signed index | 0.17 MB | 1.7 MB | **refused**: cap 5 MB = 26,000 to 31,700 entries | refused |
| First pull, and again after each update of the program | 17 s | 3 min | 28 min | 2.4 h |
| Requests at the first pull, one for each file | 1,000 | 10,000 | 100,000 | 500,000 |
| Pull with one change | 5 s | 50 s | 8 min, 100,000 forced writes | 42 min |
| Disk, two sets | 0.1 GB | 1 GB | 10 GB | 50 GB |
| Start | 0.6 s | 6 s | 60 s | 5 min |
| Memory | 0.1 to 0.15 GB | 0.9 to 1.5 GB | 9 to 15 GB | 45 to 76 GB |
| One device | 0.5 s | 5.3 s | 53 s | 264 s |
| 5,000 devices a day | 0.7 h | 7 h | 73 h = 3 cores | 366 h = 15 cores |

| Rows | 2.6 million | 10 million |
| --- | --- | --- |
| Load, memory while loaded | 1.2 s, 118 MB | 4.6 s, 460 MB |
| Transfer for a first start | 9.9 MB | 38 MB |

| Console, version findings as today | 500 devices | 5,000 devices |
| --- | --- | --- |
| Findings | 2.76 million [E] | 27.4 million |
| Database | 2.2 GB [E] | **23 GB** |
| Writer, one scan a day | 3 to 9 min | 0.4 to 1.5 h, first scan 2 h |
| Updates of one tag | 0.15 s alone, 0.6 s in company [E] | 1.5 s alone |
| Stored scan reports, 400 days, 4 to 7 bytes for each finding | 5 to 8 GB | **45 to 75 GB**. Each scan is one value of 0.1 to 0.2 GB, and SQLite takes "1 billion" bytes at most [C https://sqlite.org/limits.html] |

**Why, in the code, and what it depends on after the change**

| # | Grows with | Place [R] | Grows with, after section 3 |
| --- | --- | --- | --- |
| 1 | Entries in the signed index | `model.MaxIndexBytes`, `parseIndex` | Number of files, about 1,500 |
| 2 | Files of a set, whatever changed | `stateDir.activate`, `prune` | What changed |
| 3 | All checks in memory, with tests and raw bytes | `content.Set.Detections`, `Raw` | Index of blocks |
| 4 | Checks times devices times packages | `scan.collect`, `host`, `eval.Need` | Checks for software that is there |
| 5 | Every expression ever seen, never let go | `eval.compileCache`, `regexSizes` | Shapes, and it ends with the content set |
| 6 | Two and at a change three sets at once | `Content.use`, `run.content` | Files that are shared |
| 7 | List of evaluated checks for each device | `MachineResult.Evaluated` | Number of the content version |
| 8 | Findings: flaws times devices | table `findings` | Builds times devices, plus flaws times builds |
| 9 | **All closed findings of a device, read at every scan** | `FindingsOfMachine` has no filter by state | Open ones, closed ones on demand |
| 10 | Judging a build again for each device | `rows.host.decidePart`, `origin.World.Judge` | Different builds |
| 11 | Search list, walked from front to end: 74,394 entries 72 ms [E] | `Content.matches` | An index file |
| 12 | Access check asks for every fact of every check | `scan.Facts`, `Content.Asking` (found by `control.md` 0.2 as well) | What this device needs |

**Limits in the code.** The first two are reached in silence:

| Limit | Where | What happens |
| --- | --- | --- |
| 250,400 digests in `checks.json` (16 MB) | `openChecks` against `save` | The file is written larger than it may be read. From then on **every start checks everything again** |
| 65,535 different products, tags or groups | `places[uint16]` in `engine/detections.go` | The number wraps, and an entry shows the label of another one |
| 512 MB unpacked rows | `MaxBundlesRawBytes` | The whole index is refused, at about 25 million rows |
| 64 MB catalogue | `MaxCatalogueBytes` | The catalogue is refused, at about 38,000 checks [E] |

## 3. Decisions

| # | Subject | Decision |
| --- | --- | --- |
| G1 | What we count | The unit is **a flaw answered for a product**. Version rows are checks. A condition makes one better. The console and all papers count flaws, never files |
| G2 | A check is a row | `id`, keys, shape, parameters, tier, lot, digest of its proof. No text, no test, no version that a feed has (3.1) |
| G3 | A shape is code | A few dozen to 200 shapes, each one expression, compiled once. **Parameters are typed values and never a part of an expression** |
| G4 | Four kinds of files | Logic, texts, proof, version rows. A scanner takes logic and rows. The console takes texts too. Proof is fetched for one check when somebody looks at it |
| G5 | Small signed root | The root names about 1,500 files by digest and stays under 1 MB: 1,024 with logic, 256 with texts, the rest rows and titles. A check goes into the file that the hash of its id names, so no product can make one file large. Proof is not in the root: the row of the check has its digest |
| G6 | Changes only | A patch has the name `<digest of the old file>.<digest of the new one>`, so the root needs no list of them. The result must have the digest that the root names. No patch, no old file or another result: the whole file (3.3) |
| G7 | Files under their digest | The state directory keeps each file once, under its SHA-256. A set is a list of names. The last good set costs only what differs, and activation writes only what is new |
| G8 | Blocks on disk, no memory map | The scanner writes a local pack once, sorted by software name, and reads blocks of 64 KB with ordinary reads, each with its digest. **Version rows go the same way** at stage 2. An error in mapped memory is a signal that "results in a program crash" [C https://sqlite.org/mmap.html], and Go's "default response is to crash the program" [C https://pkg.go.dev/runtime/debug#SetPanicOnFault]. Ordinary reads were fast enough (1.4) |
| G9 | Index first | Names on the device, programs found on it, the kernel, **and all earlier findings** choose the candidates. Nothing else is opened (3.2) |
| G10 | Judge a build once | The answer of the rows for a build is kept for the content version and used for every device. The key holds **all** that the comparison reads: release, source package, module, version, vendor, and the binary packages with theirs. A kernel is not shared, because which one runs belongs to the device |
| G11 | Prove where it is made | All tests run at the release, for each program version, and the result is signed. A scanner does not repeat them (3.4) |
| G12 | Compute again | Facts are kept. A new content version is answered from them, without a connection (3.5) |
| G13 | Store changes | Version findings by build with "since" and "until". Rows of their own only for checks with a condition, and for findings that a person has touched (3.6) |
| G14 | SQLite stays | One database file up to 5,000 devices. PostgreSQL when one of the reasons in 3.7 is there, and the number of checks is none of them |
| G15 | Lists for people are built | The console builds its search file from the signed files after activation. It is no source and in no backup |
| G16 | Ceilings | Scanner 512 MB with content and 8 devices at once. Work waits when memory is short. Every cache belongs to a content version and ends with it |

### 3.1 A check as a row

```json
{"id":"CVE-2021-23017","k":["src:deb/nginx","src:rpm/nginx","src:apk/nginx","prog:nginx"],"s":"directive-present@2","p":{"program":"nginx","directive":"resolver"},"v":"feed","t":"T3","lot":"2026-0412","proof":"5f0c..."}
```

| Part | Rule |
| --- | --- |
| `k` | Made by code from the rows and the shape, never typed. A check without a name (a policy for every Linux) goes into the bucket `always`. It may hold 200, and more is an error of the release |
| `s` | Shape with its version. A scanner that does not know it does **not** skip the check in silence: the flaw falls back to its version rows, and the page says "2 checks need a newer scanner" |
| `p` | Closed form of the shape: words, numbers, lists, paths of the allowed kind. The loader checks it with code. No text of a parameter ever reaches the compiler |
| `v` | `feed`: the rows decide. Own ranges only where no feed has the product. That drops 25% of the bytes and the second truth |
| Free expression | Shape `custom`, as F4 says. Its text is shared when two checks have the same one. The release warns above 5% of all checks |

Work in the engine: facts are found today by literal names in an expression (`analyse`, `requires_missing`). A shape has holes there. The holes are filled for each row, and the same functions then run on the filled list. This is the largest single step of this plan.

### 3.2 Looking up

```
names on the device  = source and binary packages + programs found + kernel + "always"
candidates           = blocks of these names  +  ids of earlier findings
for each candidate   : version (build cache) -> not affected: done
                                             -> affected: ask for facts, once for each fact
                       condition
```

| Danger | Rule | Guard |
| --- | --- | --- |
| A wrong key hides a check, and nobody sees it | Keys are derived. 50 checks that were **not** chosen are evaluated in full at each scan, taken at random. One that applies is a fault of the product and is shown as such. With 100,000 checks and 5,000 scans a day each check is drawn 2.5 times a day | L1, L2 |
| The package was removed, so its old finding is not asked | Earlier findings are candidates | L3 |
| The package list could not be read | No candidates is never "nothing found". The device is "not checked" | L4 |
| A program that no package manager knows | The scanner looks for **all** programs of its closed list, whether a check asks or not. The number of commands follows the list and not the checks | L5 |
| A name with very many checks (`chromium` has 6,307 flaws) | Version first, condition only when affected | T4 |

### 3.3 Updates

| Way | Size | Source |
| --- | --- | --- |
| Whole files, as today | 8.8 MB a day | [E `content-layout-own.md` 4.5] |
| Feed time in the root and not in the file, so that equal data is an equal file | 7.1 MB, Debian alone 1.2 MB | [E] |
| A binary patch for each file | **54 KB, largest day 437 KB** | [E] |
| 1,000 changed checks as changed rows | about 0.1 MB | [X] |
| First start at 100,000 checks and 10 million rows, without texts | about 42 MB | [X] |

- A check row changes as a whole line: "delete id, insert line". Feed rows have lines up to 325,000 characters [E], so they need a binary patch. Zstandard with the old file as dictionary does this, and the Go library has it (`WithDecoderDictRaw`) [C https://pkg.go.dev/github.com/klauspost/compress/zstd]. Not tried here.
- A signed list that names files by digest, and files stored under their digest, is also the way of The Update Framework (`HASH.FILENAME.EXT`, bins by hash prefix) [C https://theupdateframework.github.io/specification/latest/]. The later step to its roles then changes no file.
- **Not one release, one platform:** the engine judges a build with the rows of **all** releases of a distribution, and `known` counts flaws across distributions [R `rows.Data.byDistro`, `index`]. So a site takes whole distributions, and the count list becomes a small file of its own.
- Order of activation: fetch, digest, decode what is new, build changed blocks, run shape tests, switch the list with one rename. A stop at any point leaves the old set.

### 3.4 Proof without running it everywhere

The embedded tests depend on two things: the bytes of the check and the program [R `internal/content/checks.go`]. So 1,000 customers get the same answer 1,000 times. SPEC section 7 rule 5 asks for the run on each scanner. New rule [D]:

| Where | What runs | Cost at 100,000 |
| --- | --- | --- |
| Release | Everything: form, all tests, attacks, recorded devices, for amd64 and arm64 | 2 h on one core (section 6) |
| Signed root | Digest of the result list for each program version that passed | some hundred bytes |
| Scanner, activation | Signature, digests, form of new rows, tests of the **shapes** | under 10 s |
| Scanner, program version that the root does not name | All shape tests, and 1,000 checks at random with their proof. The page says "not yet proven with this version" | under 30 s |
| Console, on request | "Prove this check again here": fetches its proof, runs it, shows each state | 5 ms |

This gives up one thing: a scanner no longer notices by itself that a signed check fails its own test. The release must therefore be the place that cannot be passed by (F8). **It changes a trust rule, so `docs/SECURITY.md` and the owner have to agree.**

### 3.5 Compute again, without the device

`CONSOLE_NEXT.md` N8 stores the facts of each scan under their digest. That document is enough to answer for new content: 39 KB for 512 packages, 5.9 KB packed [M], 11.7 KB for 840 packages with settings [E].

| Case | What happens |
| --- | --- |
| New content | Names of the changed lines, then devices that have them, then only these checks on these devices. Low priority, after the running scans |
| 5,000 devices, 1,000 changed lines | About 10 s: 1.2 ms to unpack and evaluate one [E], times 5,000, plus the comparison [X] |
| New program version of the scanner | All of it once: 5 min for 5,000 servers of the middle, 45 min when every one is as bad as the worst [X]. With G10 a fraction |
| A check asks for a setting that was never read | "Not known, will be read at the next scan". For a known exploited flaw the console offers one small question to these devices, inside their windows and limits |
| How old may facts be? | Packages and settings 7 days, what runs and listens 24 hours [A]. Older: not known. The page always says "computed on 3 January from what was read on 2 January at 03:10" |
| What it may do | Open findings with the cause "content". Close one only when the content changed its statement. **Never "fixed": nobody looked** |
| Facts format of an older engine | Not used. The next scan reads again |

### 3.6 Findings by build

| Table | Content | Rows at 5,000 devices |
| --- | --- | --- |
| `builds` | the key of G10 | 30,000 to 300,000 |
| `machine_builds` | device, build, since scan, until scan | 1 million, plus a line for each update |
| `build_flaws` | build, flaw, fixed version, since content, until content | 0.8 to 8 million |
| `findings` as today | Checks with a condition, probes, policies. And each version finding with an owner, note, date, exception or work state of its own | some 100,000 |

- When it opened and closed follows from the two spans: the later start, the earlier end. The cause is "machine" or "content", by the span that moved. That is the same rule as today, computed and not written.
- An exception or a target date for a whole tag needs no rows. A person's work on one finding makes its row at that moment.
- **Reports of daily scans become recipes:** digest of the facts, content version, program version, failures. The exact report is computed when somebody asks. Reports that people make stay frozen documents. Content versions that a scan names are kept as patches: 60 KB to 1.5 MB a day [E].
- The trend of C8 needs sums for each day. They come from the same spans and are written by the scan that moves them.

### 3.7 When is another database needed?

| Reason | SQLite | Then |
| --- | --- | --- |
| Number of checks, rows, flaws | No reason | |
| 5,000 devices, one scan a day, **as stored today** | 23 GB, writer busy up to 1.5 h a day. It runs, but backup, disk and some pages suffer | Do 3.6 first |
| The same with 3.6 | Under 1 GB, writer busy under 5 minutes [X] | nothing |
| Two consoles must write, or one must take over when the other fails | Not possible: "there can only be one writer at a time", and "WAL does not work over a network filesystem" [C https://sqlite.org/wal.html] | PostgreSQL |
| Data towards a terabyte | "good to consider a centralized client/server database" [C https://sqlite.org/whentouse.html] | PostgreSQL |
| More than about 20,000 devices, or a scan each hour | Not measured | Measure first |
| Several scan engines | They send results to the console, which stays the only writer | nothing |

Now: SQL stays in `internal/console/store`, and the tests of `core.Store` are written so that a second store can run them. The step costs more later for each statement that only SQLite knows (`json_each`, triggers).

## 4. Stages, targets, guards

Only stage 0 exists. The work for a stage starts when the one before is half full.

| | **0: now** | **1** | **2** | **3** |
| --- | --- | --- | --- | --- |
| Checks with a condition | 1,000 | 10,000 | 100,000 | 500,000 |
| Rows | 2.6 million | 5 million | 10 million | 10 million |
| Devices, one scan a day | 500 | 1,000 | 5,000 | 5,000 |
| Needs | nothing new | G7, G9, G10, G12 (steps 1 to 5 of section 8) | G2 to G6, G8, G11, G13, G15 | the same |
| Signed root | 0.2 MB | 2 MB, as today | 1 MB | 1 MB |
| First pull | 30 s | 3 min | 2 min | 5 min |
| Daily pull, 1,000 changed checks | 10 s | 10 s | 10 s | 20 s |
| Daily transfer | 10 MB | 8 MB | 1 MB | 1 MB |
| Until the first device is asked | 3 s | 2 s | 1 s | 1 s |
| Memory of the scanner, one device at a time | 400 MB | 400 MB | 300 MB | 400 MB |
| Device, none of the software there | 0.5 s | 50 ms | 50 ms | 50 ms |
| Server with 512 packages, checks | 0.6 s | 0.1 s | 0.3 s | 0.8 s |
| the same, version rows: builds seen before / new | 0.55 s / 0.55 s | 0.1 s / 0.4 s | 20 ms / 0.4 s | 20 ms / 0.4 s |
| New content answered for all devices | next scan | 5 min | 10 min | 10 min |
| Write of a device without a change | 0.3 s | 0.3 s | 20 ms | 20 ms |
| Database, without history | 2.5 GB | 5 GB | 1 GB | 1 GB |
| Pages, 95th percentile | 300 ms, but for those that `CONSOLE_API.md` 7.2 names | the same | 300 ms | 300 ms |

**Guards.** Time differs from machine to machine, so most tests count work: blocks opened, rows decoded, statements, files written, commands. Counting gives the same number on a busy machine.

| # | Test | Red when |
| --- | --- | --- |
| T1 | A device is scanned with 1,000 and with 100,000 invented checks that do not fit | More blocks or evaluations with more checks, or 5% more memory allocated |
| T2 | The same with checks that do fit | Decoded rows are not the number of fitting names |
| T3 | 500,000 checks in a container with 512 MB (stage 3, at each release) | The process ends, or needs half as much again as the table allows |
| T4 | One name with 50,000 checks, version fixed | A condition is evaluated |
| T5 | Commands on a recorded device with 100 and with 100,000 checks for the same programs | The number differs |
| T6 | Pull where one check changed | More than 3 content files written, or a file fetched that did not change |
| T7 | Patch chain over 14 versions against whole files, a damaged patch, a missing old file | Bytes differ, or the pull fails where the whole file was there |
| T8 | Pull ended at each step | Another set than the old or the new one is active |
| T9 | Memory after 50 content versions in one process | More than after 3 |
| T10 | Two devices with the same builds, and pairs that differ in one part of the key only | The rows judge a build twice, or the answer of one device is given to the other |
| T11 | Life cycle of CONSOLE.md 8, every line, on both ways to store, compared | One answer differs. This runs for as long as both exist |
| T12 | 5,000 invented devices, 27 million findings: pages and size | Over 300 ms processor time, or over the size of the table |
| T13 | A scan of a device with 100,000 closed findings | It reads them |
| T14 | Each cap of section 2 at one more than allowed | No error, or no text for a person |
| L1 | Every check on its own states and a sample of recorded devices: chosen by the index, and evaluated without it | One answer differs |
| L2 | A check with a key taken out, among 1,000 | The random draw of 3.2 stays silent in 200 scans |
| L3, L4, L5 | Package removed. List unreadable. Program without a package | Finding stays open without a reason. "Clean". Program not found |
| L6 | New content computed from stored facts, and a real scan right after | The answers differ, or one says "fixed" without a look |

## 5. Situations

| # | Situation | Noticed by | What happens | What people read |
| --- | --- | --- | --- | --- |
| Z1 | Disk is full during activation | Write error | Old set stays, new files are removed | "New content could not be stored: 0.4 GB are missing" |
| Z2 | A block is damaged on disk | Its digest | Products in it are "not checked", the file is fetched again, the devices are computed again | "Part of the content was damaged and has been replaced" |
| Z3 | A patch does not lead to the named digest | Digest | Whole file | nothing, only in the log |
| Z4 | A site was off for three months | No patch for its version | Whole files | nothing |
| Z5 | Shape or format is newer than the scanner | Version of the shape | Flaw falls back to its version rows, counted | "14 checks need scanner 0.9" |
| Z6 | One shape turns out wrong, and 8,000 checks use it | Fault report, L1 | The root withdraws **a shape** with one line. All its flaws fall back to version rows | "8,000 checks are held back since 3 January, 09:10" |
| Z7 | One lot turns out wrong | Sample, fault report | The same with the lot | the same |
| Z8 | A correction touches every device, such as a wrong OpenSSL range | Number of affected devices before the switch | Computed in the background. One notice, not 5,000 | "Content 412 changes 5,000 devices" |
| Z9 | Content changes while a scan runs | Set of the scan | The scan ends with its set, then the difference is computed | nothing |
| Z10 | Facts were read by an older scanner | Format number | Not computed | "Will be answered at the next scan" |
| Z11 | A device has 20,000 packages, or a name with a million characters | Limits of the reader | As today: cut and said | "The list is not complete" |
| Z12 | A program is on no list of ours | Program found, no key | "Seen and not covered", counted | "3 programs on this device are in no check" |
| Z13 | Memory is short | Ceiling of G16 | Fewer devices at once | "Slower: memory is short" |
| Z14 | Somebody wants the exact report of a scan 300 days ago | Recipe | Computed. If the program version is gone: said, as N8 does | "Computed with scanner 0.9. The scan used 0.7" |

## 6. Making the checks

### 6.1 How many are there to make?

| Number | Value | Mark |
| --- | --- | --- |
| Flaws with a CVE number | 434,025 | [E `appendix-A` of the feasibility study] |
| New in 2026, and each day now | 125,300, about 760 | [E] |
| Share with a condition on the device | 20.2% of 400 exploited ones, labels made by models | [E] |
| So with a condition | about 88,000 in all, 25,000 a year, 150 a day | [X] |
| Of these readable with facts that serve many products | 41.6%, so 36,000. The others need a reader for one product (34.2%), a view from outside (13.9%), or cannot be seen (7.9%) | [E, X] |
| Largest counter of another vendor | 597,175 checks for 180,678 flaws | [E `appendix-B`] |

Such counters can not be compared: we have 2.6 million statements (flaw, package, release) about 74,342 flaws. **The number to show is that of the flaws**, with the number of conditions beside it.

### 6.2 What it costs today and later

| Step | Today | With shapes (F4) | Mark |
| --- | --- | --- | --- |
| Batch 1 | 12 checks, 13 agents, 03:49 to 10:45. About 32 lab machines for each check, attack successful in 12 of 12 | | [E `batch-1.md`, git] |
| Version rows | 4 to 9 minutes for all flaws, each day, without a model | the same | [E `RUNBOOK.md`] |
| Model | 0.15 to 0.35 USD for a draft, never measured live. Two readers and a third for differences: 0.5 to 1 USD | the same for each check | [E, A] |
| Lab | 404 machines in 87 min, 13 s each, three at a time. At 32 for each check: 100,000 checks = 1.3 years of this computer | A state belongs to **program, build and setting**, not to a flaw. 300 programs x 40 states x 4 builds = 48,000 machines = 7 days, once | [E, X, A for 300, 40 and 4] |
| After the lab | | What the scanner read there is kept (6 KB each). A new check runs against all recordings without a container | [M, D] |
| Gate for one check | 9 ms form and own tests | plus 404 recordings and 120 attacks by code, 0.12 ms each: about 0.07 s | [M, X] |
| Gate for all, after each change of the engine | | 100,000: 2 h on one core. 500,000: 10 h, or 40 min on 16 cores | [X] |

So the machine part is no limit. **People are.**

### 6.3 Reading by people

Assumed: 3 minutes for the one page of F15. **Nobody has measured it, and the plan P1 for that exists.** The first design assumed 1 to 3 hours for each check [E].

| Way | 100,000 checks | 500,000 checks |
| --- | --- | --- |
| Every check | 5,000 h = 3.1 person years | 25,000 h = 16 |
| By lots | about 1,000 h = 0.6 | about 4,200 h = 2.6 |

A lot: checks of one shape, one program family and one version of the rules, at most 5,000. In the second line: a tenth is read one by one, 40 shapes take 2 h each, 300 and 600 programs half an hour each [A]. A person year has 1,600 h, as in P1.

| Rule | Reason |
| --- | --- |
| Read one by one: known exploited, critical, everything with `may_lower`, every check whose condition can answer "not exposed", every shape `custom` | A wrong "safe" is the worst fault. At a tenth of all checks: 10,000 x 3 min |
| A shape is read once as a whole, by two people, with its attacks | One fault there is in thousands of checks |
| The page of a program (settings, defaults, sources) is read once for each program | The same |
| The rest: 299 at random from each lot. One wrong check returns the lot | No fault among 299 means, with 95% certainty, that fewer than 1% are wrong (0.99^299 = 0.05). **In 5,000 that can still be 50.** So these checks may only say "exposed" or "not known" |
| The console says which: "read by a person", "one of a lot of which 299 of 4,812 were read", "nobody has read it" | A lot is no reading |

**So shapes that can only say "exposed" or "not known" are the ones that scale.** Batch 1 ended at the same place by hand: 8 of 12 lost their condition or never had one, the other 4 say "not known" in the place of "not exposed" [E].

### 6.4 Targets for the engine that makes checks

| | Stage 0 | Stage 1 | Stage 2 | Stage 3 |
| --- | --- | --- | --- | --- |
| Finished and proven a day | 12 | 50 | 150, as many as appear | 500, the past as well |
| Without a person until the page is ready | none | half | 90% | 95% |
| Lab machines for a new check of a known shape and program | 32 | 5 | **0** | 0 |
| Wrong "not exposed" or "not affected" in the held back set | 0 | 0 | 0 | 0 |
| Pages that people read a day | 12 | 25 | 40 | 100 |
| Gate for all checks after a change of the engine | minutes | 15 min | 1 h on 4 cores | 1 h on 16 cores |

Guards: the benchmark of F10 with the time and the lab machines of each check in its result. A release is refused when a check of a known shape started a container, when a lot has no sample, or when a check outside the list of 6.3 can say "not exposed" without the name of a reader.

## 7. Corrections to SCAN_CONTROL.md

| Place | Correction |
| --- | --- |
| Measured, "500 and 4,000 detections" | All copies had one expression, so compiling was not in it: plus 0.24 ms and 10 KB each at the first device. The cost **for each device** was not in it either: 0.37 to 0.53 ms for each check that does not fit. At 5,000 devices that is the larger part |
| Measured, "how much `--state` saves" | 0.6 ms and 0.13 MB in the place of 10 ms and 0.31 MB. Not enough: memory and the cost for each device stay |
| S1 | "By platform, package and product" misses two groups: earlier findings, and checks without a name (3.2). The release is no part of the index: a build can come from another one |
| S2 | "Run when a set is activated, once" is still 28 minutes at 100,000, on every scanner, after every update of the program. Run them at the release (3.4) |
| S3 | True for a scan of today, wrong for the access check (`control.md` 0.2), and "whatever the number of checks" holds only when the list of programs and settings is closed. A new check may ask for a new setting |

## 8. Order of work

Small, middle and large compare the steps with each other.

| # | Step | Size | Gives | Needs |
| --- | --- | --- | --- | --- |
| 1 | Index by name in memory, in front of `Need`, `Evaluate`, `Decides`, `Unread` and `AskedOf`, with L1 to L4 and T1 | S | The cost of a device no longer follows the number of checks. No change of any format | nothing |
| 2 | Judge a build once (G10, T10), caches with an owner (T9) | S | Three quarters of the 0.4 to 0.5 s fall away for the next device with these builds | nothing |
| 3 | Keep the index of step 1 on disk. Read a check when it is chosen, with its digest, and keep it without tests, quotes and raw bytes | M | Start and memory follow what is needed: 13 KB in the place of 153 KB, and only for chosen checks | 1 |
| 4 | Files under their digest, activation of the difference (G7, T6, T8) | M | Pull follows the change | nothing |
| 5 | Facts under their digest (N8), then G12 with L6 | M | New flaws answered without a scan | `console-next` |
| 6 | Shapes with parameters, check rows, blocks (G2, G3, G5, G8, T2 to T5) | L | 100,000 and more | forge F4, **before** forge writes many checks |
| 7 | Proof at the release (G11) | M | No tests on scanners | 6, decision of the owner |
| 8 | Findings by build (G13, T11 to T13) | L | 5,000 devices on SQLite | 5 |
| 9 | Patches (G6, T7) | M | Transfer | 4 |
| 10 | Search file (G15) | M | Pages above 200,000 entries | nothing |

Steps 1 to 5 carry stage 1 without a new content format.

## 9. For version 1

| # | What | Why now |
| --- | --- | --- |
| V1 | Take `SelfTest` out of the two callers of `content.Pull`, or do not run it when `Validate` did | The tests run twice at each first pull. One line each |
| V2 | `docs/LIMITS.md` 7.5 and `docs/COVERAGE.md` 1, point 9: one device can take 0.4 to 0.5 s with version rows, not 60 ms (1.2) | The numbers are wrong since builds are judged by their release |
| V3 | `docs/CONSOLE_GUIDE.md` asks for 25 GB of disk and names no number of devices. 500 devices with one scan a day come to 7 to 10 GB after 400 days (2.2 GB findings, 5 to 8 GB scan reports), and every backup on the same disk is as large. Say it, or keep scan reports for 90 days | When the disk is full, nothing new is stored |
| V4 | Forge writes `s` and `p` (F4) from its first check on, also while the scanner still gets the present file | 1,000 checks without parameters would have to be made again |
| V5 | Count flaws and not files wherever the console names the size of the content | The owner sees 74,342 and not 19 |

Everything else can wait: with up to 1,000 checks and 500 devices the present code holds the targets of stage 0 [X].

## 10. Open

| # | Question | Who |
| --- | --- | --- |
| 1 | May scanners trust the tests of the release (3.4)? It changes SPEC 7 rule 5 | Owner, security |
| 2 | Is reading by lots enough for checks that can only say "exposed" or "not known" (6.3)? Batch review of feed rows is decided since 26 December 2026: one person is enough (`COVERAGE.md` 1) | Owner |
| 3 | How long does a person need for one page? 3 minutes is a guess, and everything in 6.3 hangs on it | First 50 checks of forge |
| 4 | How many different builds does a real estate have? The size of 3.6 hangs on it | First pilot customer |
| 5 | How long may facts be used, 24 hours and 7 days? | Owner, `care.md` |
| 6 | Web probes: one request for each check (`care.md` 1.3). They need an index too, by address and header | probe |
| 7 | Windows, network devices, libraries: a server can have 10,000 libraries, so the number of names grows. Not measured | platforms |

**Not verified.** Nothing ran on a real estate, on arm64, or with a slow disk. 10 million rows were calculated from 2.6 million. Patches for check rows, Zstandard in Go and PostgreSQL were not tried. The sketches have no error handling, and their numbers are the best case of the idea. The shares of checks for each package follow the feeds, and checks with a condition may be spread in another way.

**To repeat.** A program that imports `internal/content`, `eval`, `rows`, `scan` and `console/store` was built with `go build -overlay`, so no file was added to the repository. Contents: copies of the sample with own ids and expressions, signed with a key made on the spot, state directory in memory, `GOMAXPROCS=2`, `nice -n 10`, `getrusage` for processor time, live heap after two collections. Devices: `rootfs:` directories with an `os-release` and a dpkg status file, made from a Debian 12 image and from recorded facts. Rows: the release of 2026-12-25, 15:03.
