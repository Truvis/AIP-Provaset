# Groups and types, or one big database? What our own data needs

Measured on 2026-12-25 (UTC) for the owner's question. The companion file `others.md`, by another researcher, looks at how other collections do it.

Marks: **measured** = computed here. **Read** = seen in the named file or page. **Own conclusion** = my judgement.
Machine: 4 cores, load average 25 to 42 the whole time because of other teams. Times are therefore too high and are given with their spread. Compare them with each other and do not take them as absolute.

## 1. Answer

**Both, for different jobs. Organise the source in groups, build the list from it, and never keep feed data in git.** (own conclusion from the numbers below)

| Content | Place people edit | What is shipped | Why |
| --- | --- | --- | --- |
| Hand-made detections, dossiers, expected results | git, one folder per detection, grouped by product | one signed file per detection, as now | three parallel batches collided only in files that everybody shares |
| Version rows, titles, KEV | nowhere, made by code from feeds | packed files per feed and release, as **release files** | in git they would cost 4.3 MB a day packed |
| Type, product, platform, severity, KEV, state | fields inside the detection, never folder names | fields in the index | one CVE can belong to several products. A folder can hold only one answer |
| The one big searchable list | nobody edits it | not shipped: the console builds it from the signed files | 78 MB, answers a filter in 0.1 to 72 ms |

So the "one big growing database" is right as an **output** and wrong as the place where work is done.

## 2. What there is

| Kind | Now | Growth | Who writes it |
| --- | --- | --- | --- |
| Hand-made detections | 7 on `main`, 12 more on three branches, 1.17 MB together. New ones 81 KB on average, largest 129 KB (cap 256 KB) | hundreds | agents, then a person |
| Files that come with one new detection | **about 112**: 94 raw observations, 12 fixture files, 3 to 4 dossier files, 1 detection. 0.28 to 0.52 MB, 94 KB packed in git | 300 detections: about 34,000 files, 28 MB packed. 1,000: 112,000 files | lab harness, agents |
| Version rows | 2,504,301 rows, 79,444 CVEs, 38 files, 35.5 MB of text | daily | code |
| Titles and severity | 28 files, 13.3 MB of text | daily | code |
| KEV | 1 file, 13 KB packed | entries on 16 of the last 30 days | code |
| End of life table | 35 releases, 4.5 KB | twice a year | a person |
| Policy checks, web probes, Windows, network devices | none | later | not known |

All feed files together: 9.1 MB packed, 67 files. (measured, `/home/user/provaset-coverage/dist/bundles`, a real run)

Three facts that decide a lot:

1. **The file problem is the lab and not the detections.** 84% of the new files are observations.
2. **84% of all rows belong to 118 kernel source packages of 6,403.** Packed, kernel rows are 5.2 MB and everything else is 1.6 MB. For Ubuntu 22.04 it is 2.63 MB against 0.13 MB.
3. **69% of the bytes of a detection are its embedded tests.** 18% are version rows, 3% are the conditions.

## 3. Who asks what

| Who | Question | Grouping needed | Time that is good enough | Measured |
| --- | --- | --- | --- | --- |
| Scanner, one host | what applies to these 330 source packages on Debian 12? | release, then package | under 50 ms per host, under 2 s to load (COVERAGE.md rule 9) | medians 12 to 39 ms per host, 1.2 to 1.9 s to load everything, 0.5 to 0.9 s for one release |
| Scanner, start | is every detection sound? | product, to skip what is not installed | a few seconds | **300 detections: 14 s, 1,000: 45 s**, on every scan start |
| Console, list | filter by product, platform, type, severity, KEV, state, text | fields, any combination | 300 ms (CONSOLE.md section 14) | 0.1 to 72 ms, one summary up to 412 ms |
| Console, one CVE | where does it apply, who has it? | CVE | 50 ms | under 1 ms with an index, 10 to 15 ms (medians) without |
| Reviewer of a detection | the condition, its sources, the states, the attempts to break it | everything of one detection in one place | opens at once | today spread over 4 places |
| Reviewer of feed data | what changed, what was lowered or removed? | release, kind of change | minutes | a raw diff in git has lines of 325,000 characters and up to 49 MB: nobody can read it. The change report is 26 KB |
| Author | what exists for this product, which fixtures can I use again? | product | seconds, plain `ls` | fixtures already carry product names (`nginx-*`, `squid-*`, `samba-*`) |
| Release job | what changed, is it sound, sign it | flat list with digests | minutes | 2.9 to 4.7 s for 7 detections and 67 files. Lint adds about 41 ms per detection |
| Customer | what is covered? | product, platform, type | a page or a file | the list of 74,342 CVEs is built in 19 to 28 s |
| Somebody who takes back one wrong entry | stop this id or this one row now | id, or id + release + package | minutes | **5 to 8 s to sign and pull. The wait is the pull interval: up to 70 minutes** |

No single folder tree answers more than two of these. Fields and a built list answer all of them.

## 4. Measurements

### 4.1 Parallel work: where branches collide

Own clone, `main` + `det-1a` + `det-1b` + `det-1c`, merged one after the other. Four detections per branch.

| | det-1a | det-1b | det-1c |
| --- | --- | --- | --- |
| Files changed | 360 | 607 | 383 |
| Files in conflict | 0 | 5 | 5 |
| Conflict places | 0 | 34 | 34 |

- Conflicts per merge: `lab/expected.yaml` 17 and 18, `lab/README.md` 6 and 5, `lab/fixtures/fixtures.yaml` 2 and 2, `lab/test_e2e.py` 7 and 7, `lab/selftest.py` 2 and 2.
- One file per item (detections, dossiers, observations, fixture folders): **no conflict at all**.
- This is the clearest evidence against one big file that people edit. Splitting `expected.yaml`, `fixtures.yaml` and the list in the README per detection would remove 25 of the 34 places. The other 9 are test code.

### 4.2 Feed data in git for 30 days, against release files

31 daily states, 2026-11-24 to 2026-12-24, one commit per day.

- **Debian: real history.** The public tracker repository, one version per day (picked from 3,230 commits). Read with a simplified parser of my own.
- **Ubuntu and Red Hat: walked back from the real end state** with the real dates in the feeds. "high": every CVE changed after a day had no fix on that day. "low": only newly published CVEs are missing. The truth lies between.
- Median day: 3,900 (low) to 6,100 (high) rows added. Largest day: 283,000 (high).

| Form in git | Start | After 30 days, `git gc` | Per day | Full clone | Largest file |
| --- | --- | --- | --- | --- | --- |
| A. packed files (`.jsonl.gz`) | 5.0 MB | **133.4 MB** | 4.3 MB | 5.4 to 7.0 s | 2.8 MB |
| B. text, sorted, one line per package | 5.1 MB | **10.9 MB** | 0.19 MB | 8.7 to 10.6 s | 14.8 MB |
| C. text, sorted, one line per row | 8.9 MB | **19.7 MB** | 0.36 MB | 15.2 to 17.5 s | not recorded |
| Release files, outside git | 0 | 0 | 0 | 0 | about 8.8 MB a day stored elsewhere, old ones can be deleted |

Extrapolated in a straight line, A adds 1.6 GB a year, B 70 MB, C 130 MB. "high" scenario; MB = 1,000 KB as `du` gives them.
In the "low" scenario only B was run: 11.9 MB after `git gc`, clone 7.5 to 8.7 s. So the result does not hang on the model.

- **Packed files in git are the worst choice.** Today no bundle is in git: they lie in `dist/`, which git ignores. But SPEC section 7 and the examples let the scanner read `content/` from the raw GitHub address, and with real releases that would lead straight to form A.
- Sorted text is cheap in git, yet useless for review: the diff of the last day, a day with many changes, is 48.6 MB in form B with lines of up to 325,000 characters, and 29.7 MB in form C. In the "low" scenario the same day gives 3.5 MB in form B.
- `git gc` matters: before it, B stood at 87 MB and C at 107 MB.
- GitHub recommends at most 1 MB per file and blocks above 100 MB, 3,000 entries per directory, 10 GB on disk. For release files it sets no limit on total size or bandwidth. (read, [repository limits](https://docs.github.com/en/repositories/creating-and-managing-repositories/repository-limits), [large files](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github))
- **Obstacle:** the index uses paths such as `rows/debian-12.jsonl.gz`. GitHub renames release files with special characters in their name ([read](https://docs.github.com/en/rest/releases/assets)), so a slash will not survive (own conclusion, not tried). Release files need flat names or another host.

### 4.3 One directory or a tree

One small JSON file per CVE from the real rows. Median, with minimum and maximum in brackets.

| | flat | by year | by product |
| --- | --- | --- | --- |
| **5,000 files**, largest directory | 5,000 | 1,834 | 1,534 |
| `git status`, clean | 0.056 s (0.036 to 0.084) | 0.032 (0.022 to 0.044) | 0.038 (0.025 to 0.098) |
| clone | 3.4 s (0.8 to 3.6) | 0.8 (0.6 to 0.9) | 0.8 (0.7 to 1.2) |
| growth per one-file commit, loose / packed | 129 KB / 4.8 KB | 20 KB / 0.6 KB | 38 KB / 0.6 KB |
| **60,000 files**, largest directory | 60,000 | 22,013 | 18,245 |
| `git status`, clean | 0.40 s (0.31 to 0.47) | 0.24 (0.15 to 0.28) | 0.32 (0.22 to 0.76) |
| checkout of everything | 51 s (45 to 62) | 41 (31 to 46) | 36 (31 to 54) |
| clone | 6 s (6 to 46) | 44 (5 to 46) | 31 (4 to 34) |
| growth per one-file commit, loose / packed | **1,482 KB / 52 KB** | 243 KB / 0.6 KB | 241 KB / 3.6 KB |
| log of one file | 0.30 s (0.29 to 0.33) | 0.003 | 0.04 (0.04 to 0.07) |

- **For hundreds of detections speed decides nothing.** At 5,000 every layout is fast. People decide: finding, reviewing, not colliding.
- At 60,000 every layout is bad on disk: 240 MB for 14 MB of content. One file per CVE is wrong for feed data in any tree.
- Clone and checkout times spread by a factor of up to 10. They show noise and no ranking.
- A tree by product is lopsided for feed data, because the kernel takes 30%. For the 60 hand-made candidates it is even: 9 kernel items are the largest group.
- By year fails for everything without a CVE number: policy checks, probes, device settings.

### 4.4 SQLite against packed lines

Same content: all rows, titles, KEV. The engine's own Go packages and its own SQLite driver. Two real inventories (Debian 12 with 330 source packages, Ubuntu 22.04 with 339), two full rounds.

| | Packed lines (now) | SQLite, one record per row | SQLite, one record per package line |
| --- | --- | --- | --- |
| File | **9.1 MB** | 122 MB, 26.6 MB packed | 88 MB, 19.5 MB packed |
| Ready to use | 1.0 to 2.6 s all, 0.4 to 1.0 s one release | open 0.4 to 6 ms, plus 0.2 s for the digest and 1.0 s to unpack | the same kind of cost |
| Memory | 108 MB, plus 111 MB for an index by CVE | small, not measured | small, not measured |
| One host | 8 to 126 ms **with** the decision, medians 12 to 39 | 29 to 226 ms, reading only | 0.9 to 6 ms, reading only |
| One CVE | 7 to 33 ms without index, under 0.01 ms with one | 0.04 to 6 ms | 0.03 to 0.7 ms |
| Words in titles | 6 to 41 ms for one or two words | 0.8 to 59 ms | 0.8 to 50 ms |
| One letter (`a`) | 15 to 96 ms | 94 to 273 ms | 101 to 348 ms |
| Same bytes when built twice | yes | yes, with the same SQLite version only | not tested |

- **Signing.** Two builds with SQLite 3.55.0 were identical. SQLite 3.45.1 gave another file from the same data: 40,396 bytes differ in 18.6 MB. The file also stores the version of the library that wrote it ([read](https://sqlite.org/fileformat2.html)). A second person could check a build only with the same version. Three Python builds with zlib 1.3 packed the lines identically.
- **Lines win for shipping** (a third of the packed size, checkable, small updates). **SQLite wins for looking things up**, so it belongs in the console, built there.

**The list for people**, built from the signed files: 74,342 CVEs, 6,130 products, platforms, severity, KEV, full text, no version rows. 78 MB, built in 19 to 28 s in Python.

| Query (15 runs each) | min / median / max |
| --- | --- |
| newest 50 | 0.0 / 0.0 / 0.7 ms |
| critical and KEV | 1.3 / 2.2 / 20 ms |
| product openssl and high | 0.4 / 0.5 / 0.8 ms |
| product linux, first page | 37 / 41 / 72 ms |
| words in the title and platform | 5 / 6 / 8 ms |
| count per severity on one platform | 48 / 54 / 138 ms |
| count per product, top 50 | 222 / 317 / **412 ms** |

Only the last one misses 300 ms. It should be counted once when content is activated.

### 4.5 Updates: whole files or differences

Per day over the same 30 days, packed, "high" scenario ("low" in brackets where it differs). Every client also takes titles and KEV.

| What is sent | All platforms, median / largest day | All, 30 days | Only Debian 12, median / largest | Debian 12, 30 days |
| --- | --- | --- | --- | --- |
| Whole files, feed time inside each (now) | 8.8 / 9.4 MB | 256 MB (258) | 2.6 / 2.8 MB | 77 MB |
| Whole files, only if the content changed | 7.1 / 7.8 MB | 198 MB (193) | 1.2 / 1.6 MB | **36 MB** |
| Changed package lines | 1.5 / 5.4 MB (0.5) | 68 MB (48) | 92 / 258 KB | 2.5 MB |
| Changed rows | 56 KB / 1.6 MB (41 KB / 0.8 MB) | 5.8 MB (2.7) | 16 / 193 KB | 0.8 MB |
| Binary patch per file | 54 / 437 KB (36 / 329) | 2.4 MB (1.6) | 14 / 167 KB | 0.8 MB |

- **Two free savings come before any difference format:** pull only the releases that are scanned, and keep the feed time out of the file. Together 256 MB become 36 MB a month for a Debian site. Today the engine loads every file the index lists (`internal/content/bundles.go`).
- After 30 days offline, changed rows cost 2.4 to 5.5 MB against 8.5 MB for whole files. Whole files must stay as the fallback.
- One real update step (content version 2 to 3, 1,041 rows added): 3.2 MB as whole files, **12 KB as patches**. As a SQLite file the patch was 5.4 MB, and 98% of its pages differed.
- Differences can wait. At one release a day, 7 MB per scanner is no problem yet. (own conclusion)

### 4.6 Loading hand-made detections: the limit that comes first

The 19 real detections, copied under other ids. `provaset scan` against one Debian 12 file system, three runs.

| Detections | Wall clock | CPU |
| --- | --- | --- |
| 19 | 1.5 to 1.7 s | 0.5 to 0.7 s |
| 300 | **13.6 to 15.0 s** | 6.6 to 7.2 s |
| 1,000 | **44.0 to 47.0 s** | 21.4 to 21.8 s |
| 7, plus all 2.5 million rows | 4.7 and 6.2 s | 2.1 s |

- **Three of the 12 new detections do not pass the lint of the coverage branch**, with the error `kv_unfit`: CVE-2020-1472 and CVE-2025-10230 read `smb.conf`, CVE-2026-123158 reads `sshd_config`, all with the `kv` fact. The new rule wants `ini` and `sshd`. They will be refused when the branches meet. In my runs they were checked and skipped (253 of 300 loaded).
- `cmd/provaset/scan.go` line 256 checks every detection again at each start, embedded tests included. In a separate run the tests alone took about 15 ms per detection, of 41 to 51 ms for the whole check.
- **The remedy is not a layout.** Remember "this digest passed with this engine version" at the pull. The digest is still checked at every start.
- The index is no limit: 201 bytes per detection, so the 5 MB cap is reached at about 26,000.

### 4.7 Taking back one entry

Own copy of the real content, own development key.

| Step | Time |
| --- | --- |
| Take back one CVE, sign | 4.7 s |
| Take back one row (`CVE-2024-6387/debian/12/openssh`), sign, three runs | 2.9, 3.9, 4.4 s |
| Scanner pulls it, four runs | 2.2 to 2.9 s |
| Data for the scanner | index, 53 KB (6 KB packed). No bundle changes |
| Wait until a scanner asks | 0 to 70 minutes (`pull_interval: 1h`, `pull_jitter: 10m` in `examples/provaset.yaml`) |

- The layout already does this well: one id or one row, without touching a bundle.
- **Gap:** the list is a bare list of ids that each release copies from the previous index. No reason, no name, no date, and no file in git that a person can review. A lost index loses the list.

## 5. Proposed layout

```
content/
  detections/<product>/<ID>/      one folder per detection
      detection.json              signed and shipped as detections/<ID>.json, as today
      research.md  states.yaml  break.md
      expected.yaml               only the results of this detection
  platforms.json                  end of life table
  withdrawn.yaml                  id or row, reason, who, when. The release reads it
  products.yaml                   allowed product names, and which packages belong to one
lab/
  fixtures/<product>/<name>/      fixture.yaml inside, no shared list
  observations/<product>/<name>/
release files, never in git:
  index.json, index.json.sig
  rows/<distro>-<release>.jsonl.gz, a kernel file of its own per release
  meta/<year>.jsonl.gz, signals.json.gz, the change report
built by the console, never shipped: its search list
```

- **New fields** in the detection and the index: `type` (`condition`, `policy`, `probe`, later others) and `products` (a list). Neither exists in the schema today.
- **The folder is a convenience and the field is the truth.** Lint checks that the folder is one of `products`. The id stays unique across all folders.
- The engine insists on `detections/<ID>.json` in the index (`internal/content/verify.go` line 285). The release step can write the flat name, so the engine does not change.
- **Policy checks** get an id of their own kind and the same folder form. **Windows and network devices** become more files under `rows/`. Both are own conclusions without data.

Order of work:

1. Decide that feed data leaves git, before the first daily run. It cannot be taken out of the history later without rewriting it.
2. Merge the three detection branches, then move to folders once. With 19 detections few open branches are hit, with 300 all of them.
3. Split `lab/expected.yaml` and `lab/fixtures/fixtures.yaml`.
4. Remember the self-test result at the pull.
5. `products` and `type` fields, `withdrawn.yaml`.
6. Feed time only in the index, pull only needed releases, kernel rows in files of their own.
7. The search list in the console.
8. Differences only when bandwidth is a real complaint.

## 6. Not verified, and errors on the way

- **Ubuntu and Red Hat history is modelled**, see 4.2. The feeds give only the last change per CVE, so repeated changes are missing. The Red Hat data ends on 2026-12-20 and was moved by four days. Alpine was held still.
- My Debian parser gives 111,000 rows for Debian 12 where the pipeline gives 81,000. It is good for the amount of change and not for verdicts.
- **Four first results were wrong and were replaced.** (1) SQLite read one host in 8 to 11 s: my query made it walk the whole table. (2) Binary patches of the text files were too high (median 286 KB a day): a control, files against themselves, cost 359 KB, so the settings were bad. (3) The same fault gave 15 and 17 MB for the SQLite patch and 0.28 MB for the real update step. (4) The first growth run stopped on a wrong path. The tables hold only the repeated runs.
- The SQLite patch of 5.4 MB may not be the smallest possible.
- SQLite was read with a warm file cache. Its memory use was not measured. The engine still has to parse and decide what "reading only" returns.
- The effect of kernel files of their own was not run. Only the sizes were measured.
- Nothing was published to GitHub. Names of release files, speed of its servers and the 3,000 entry advice were read and not tried.
- 300 and 1,000 detections are copies of 19. Real ones may be larger or smaller.
- No data exists for Windows, network devices, policy checks and web probes, so nothing here is measured for them.
- The files per detection come from three batches of four. Later batches share more fixtures, so 34,000 files for 300 is more likely too high.
- **Disk:** it fell from 7.6 GB to 1.2 GB free during this work, mostly through others. I used about 1 GB at the peak and removed my databases and repositories. Somebody should look at this before the next large job.
- I first worked in `content-layout/work`, which the author of `others.md` also used. Some of my text files vanished there, probably in their clean-up (I did not see it happen). The directory timings were recovered in full, and the SQLite comparison was run again. The ranges in 4.4 cover the runs before and after. Of the earlier ones only the terminal output was left, so `results/` holds just the last round. The timings of 4.6 and the first catalogue builds were read from the terminal too.

## 7. Repeat it

`O=(scratch directory of that session)`. `V` is a Python with `zstandard`, for example `cov-pipeline/venv3.13/bin/python`. Results are in `$O/results`. The histories, databases and repositories were deleted to free the disk, the commands make them again.

```
cd $O; mkdir -p gosrc                              # copy internal/, schema/, go.mod, go.sum of provaset-coverage into gosrc,
                                                   # scripts/go/layout_test.go to internal/rows, the other two to internal/zz
# 4.1: in an own clone, for each branch
git fetch /home/user/vscan main:main det-1a:det-1a det-1b:det-1b det-1c:det-1c; git merge det-1a; git merge det-1b
git diff --name-only --diff-filter=U | while read f; do echo "$f $(grep -c '^<<<<<<<' $f)"; done
# 4.2: history, then growth
git clone --bare --shallow-since=2026-11-24 --single-branch --filter=blob:none https://salsa.debian.org/security-tracker-team/security-tracker.git debtr.git
python3 -I scripts/deb_hist.py                       # one tracker version per day to deb/<day>.<release>.jsonl
python3 -I scripts/osv_dates.py <osv-all.tar.xz> osv_dates.jsonl
bash scripts/gitgrow.sh A high                       # also B high, C high, B low
# 4.3
bash scripts/dirs.sh 5000 flat                       # also year, product, and 60000
# 4.4
mkdir -p db; python3 -I scripts/mkdb.py db/all.db; python3 -I scripts/mkdb2.py db/lines.db; python3 -I scripts/catalog.py
bash scripts/run_layout.sh                                   # needs: cd gosrc && go test -c -o ../rows.test ./internal/rows
(cd gosrc && DBS=$O/db go test -count=1 -run TestCatalog -v ./internal/zz)
# 4.5
$V -B scripts/delta.py high; python3 -I scripts/delta_sum.py results/delta_high.jsonl     # ignore its patch column
$V -B scripts/patches.py high                        # the right patch sizes
# 4.6
python3 -I scripts/many.py 300 many/300; provaset scan --target rootfs:$O/many/root --content many/300 --allow-unsigned --output many/r.json
# 4.7
provaforge release --content rel --key-file relkeys/dev-layout.private.json --allow-unreviewed --revoke-row CVE-2024-6387/debian/12/openssh
provaset content pull --source rel --trust trust --state st
```
