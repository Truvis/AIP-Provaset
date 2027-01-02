# Runbook

Procedures for the people who hold the signing key, release content and run scanners. The prototype has one signing key and one content origin. `docs/SECURITY.md` section 4 lists what a production design adds. Several steps below exist only because of that.

Conventions: commands run from the repository root. `OWNER/REPO` is the content repository. A key id is the `key_id` field of a key file, for example `release-2027-01`.

## 1. Repository settings this design relies on

The review gate is made of repository settings, not code. Apply them before the first release.

| Setting | Where | Why |
| --- | --- | --- |
| **A policy for Actions**, `only-adds.yml may start for a pull request`: the event `pull_request_target` for the one workflow `.github/workflows/only-adds.yml` | The same command as in the next line makes it first. By hand: Settings, Actions, Policies (section 7.3). A private repository needs none | GitHub blocks this event in public repositories since 2 December 2026. Without the policy the check "A run without a person only adds" never comes, and a rule that demands it shuts `main` for everybody |
| **One rule for the default branch**: a pull request, the green checks of `ci` and "A run without a person only adds", a branch that is up to date with main, no force push, no deletion, no needed approval, and no bypass for anybody | `python -m provaforge.daily rule --make` in `pipeline/`, twice, in a terminal, with your own `gh` and a pull request opened again between the two (section 7.3). Without `--make` it says what is missing. By hand: Settings, Rules, Rulesets | Without it, anything that can push can change content that will be signed, and a red pull request can be merged. The daily run merges nothing until it is there |
| Allow GitHub Actions to create pull requests | Settings, Actions, General, Workflow permissions | `content-release`, `content-propose` and `content-intel` open pull requests with the workflow token |
| Keep the default workflow token read-only | Same page | Each workflow asks for the write scopes it needs and no more |
| Create the environment `content-release`. Under "Deployment branches and tags" allow the default branch only. Add persons as required reviewers, and none whose account a program works with. Store `PROVAFORGE_SIGNING_KEY` in it, **never as a secret of the repository**. `scripts/make-signing-keys.sh --send release` does all of it, asks GitHub afterwards, and sends nothing when one of it is missing | Settings, Environments | A workflow file on any branch can name a repository secret, whatever the conditions in `content-release.yml` say. The environment gives the key to jobs on the default branch only, and after a person approved the run. A key that was there before the reviewer counts as known to others |
| Set the variable `PROVAFORGE_RELEASE_ENABLED` to `true` after every setting above is in place, and not before | Settings, Variables | `content-release` and `content-deliver` do nothing without it. A new repository has no protected branch, no reviewed detection and no key, so a release could only fail |
| Set the variable `PROVAFORGE_INTEL_ENABLED` to `true` when you want the links to threat reports refreshed every day | Settings, Variables | `content-intel` does nothing without it. It needs no secret and calls no model |
| Set the variable `PROVAFORGE_VERSION_DATA_ENABLED` to `true` when you want new version data offered each day | Settings, Variables | `version-data` does nothing without it. It reads about 700 MB from the publishers in each run, and it approves nothing (section 3.9) |
| Leave the branches `content-live`, `version-data/next`, `version-data/offer` and `content-release/next` without protection against force pushes. Let only the workflows and the people who release push to them | Branch rules | The workflows replace them. Nothing on them is believed without a signature or an approval, but whoever changes `content-live` can keep updates away |
| Leave the variable `PROVAFORGE_PROPOSE_ENABLED` unset until you want model drafting | Settings, Variables | `content-propose` does nothing without it |

**When one person does everything.** The pull requests of releases and of version data are opened by the Actions bot, so the one person is not their author and can review them. Two settings stop this person, so leave them off: "Require approval of the most recent reviewable push" in the rule of the branch, because the approval of version data is a push by the same person, and "Prevent self-review" in the environment `content-release`, because the person whose merge started the run also lets it through. The rule for the default branch asks for no approval, and that is on purpose: GitHub lets nobody approve a pull request of his own. So with one account for the owner and the daily run a needed approval would stop both, and an exception for the owner would be one for the run. What a person has to let through is held elsewhere: `only-adds` is red for everything but checks of a run as long as the owner does not stand behind it, and the environment of the key for releases asks a reviewer. You still read the pull requests of releases and of version data before you merge them (section 3.9, step 7). Once a second person or an account of its own for the run is there, ask for one approval outside of `content/added/`, `content/tests/` and `content/ledger.jsonl`. Who approved version data stands in the file, and who committed and merged it stands in the history. Nothing compares the two.

None of this was tried on GitHub yet, because Actions could not run when it was written. The words of the settings are those of GitHub's documentation.

The check "A run without a person only adds" is red for a pull request of the Actions bot, because no person stands behind it. Approve it, and then start the check again on its page: it looks for the approval of what stands there now, by an account that owns the repository.

Pull requests opened by a workflow with the workflow token do not start other workflows. To get `ci` results on a release or proposal pull request, start `ci` by hand on its branch (Actions, ci, Run workflow, choose the branch), or close and reopen the pull request.

## 2. Key generation

Two kinds of key exist. Do not mix them.

| | Development key | Release key |
| --- | --- | --- |
| Made by | `make dev-keys` | The same tool, on a trusted machine, written outside any checkout |
| Lives in | `.dev-keys/` (git-ignored) | The `PROVAFORGE_SIGNING_KEY` secret, and one offline backup |
| Signs | Local content for the lab and for tests | Content that scanners at other sites pull |
| Trusted by | Scanners you run yourself | Every scanner that holds its public key |

Key files are JSON. The private file is `{"key_id", "algorithm": "ed25519", "private_key": "<base64 of the 32 byte seed>"}`. The public file has `public_key` in place of `private_key`. `PROVAFORGE_SIGNING_KEY` holds the whole private JSON document.

In a content base the public key of key id `K` is the file `keys/K.json`. The release step expects exactly that name: it compares the file with the key it is signing with and refuses to sign when they differ.

### 2.1 Development key

```sh
make dev-keys            # writes .dev-keys/dev-1.private.json (mode 0600) and .dev-keys/dev-1.public.json
```

The target does nothing when the key already exists. Another id: `make dev-keys KEY_ID=dev-2`.

### 2.2 Release key

On a trusted machine, not in CI and not in a shared directory:

```sh
umask 077
mkdir -p "$HOME/provaset-release-keys"
go run ./internal/tools/devkeys -out "$HOME/provaset-release-keys" -key-id release-2027-01
```

Then:

1. Print the fingerprint of the public key. Keep it somewhere people can compare it later, for example in the release notes.

   ```sh
   python3 -c 'import base64, hashlib, json, sys; k = json.load(open(sys.argv[1])); print(k["key_id"], hashlib.sha256(base64.b64decode(k["public_key"])).hexdigest())' \
     "$HOME/provaset-release-keys/release-2027-01.public.json"
   ```

2. Add the public key to the repository through a pull request, under the name the release step expects: copy `release-2027-01.public.json` to `content/keys/release-2027-01.json`. Only public keys belong in `content/keys/`. The signing run fails until this file is merged, so a key that nobody reviewed cannot sign a release.
3. Store the private key as the secret, on the environment, and not before a person stands in front of it (section 1) and the daily run has an account of its own (section 7.3). `scripts/make-signing-keys.sh --send release --run-as ACCOUNT OWNER/REPO` asks GitHub about both and sends the key of `~/provaset-keys`. By hand:

   ```sh
   gh secret set PROVAFORGE_SIGNING_KEY --env content-release --repo OWNER/REPO < "$HOME/provaset-release-keys/release-2027-01.private.json"
   ```

4. Move the private file to offline storage (an encrypted removable disk in a safe is enough for a prototype) and remove it from the machine. Whoever holds this file can sign content that every scanner accepts.
5. Give the public key file to every scanner operator through a channel other than the content URL, with the fingerprint.

Rules: a key id is never reused. A private key never enters a repository, an image, a chat or a ticket. Never paste it into a command line: read it from a file or from standard input.

### 2.3 Trust directory on a scanner

The trust directory holds public key files and nothing else. Every `*.json` file in it must be a valid public key, or the scanner refuses to pull. Sub-directories and files whose name starts with a dot are ignored.

```sh
install -d -m 0755 /etc/provaset/trust
install -m 0644 release-2027-01.public.json /etc/provaset/trust/
```

Compare the fingerprint with the published one before you install the file. Do not fill the trust directory from the content URL: a key that arrives with the content it vouches for proves nothing. The `keys/` directory inside a content base exists for the repository's own consistency checks.

Install release keys only. A development key such as `dev-1.json`, which `make content-release-dev` writes to `dist/content/keys/`, must never reach the trust directory of a scanner that pulls content you did not sign yourself.

## 3. First release

### 3.1 Local, with a development key

```sh
make build
make dev-keys
make lint-content
make content-release-dev

state="$(mktemp -d)"
bin/provaset content pull --source dist/content --trust dist/content/keys --state "$state"
bin/provaset content status --state "$state"
make docker
make e2e
```

`content-release-dev` copies the detections and the links to threat reports to `dist/content` (git-ignored) and runs the pipeline's release stage on the copy with the development key. `content/` is not touched, so an index signed with a throwaway key cannot be committed by accident. The stage lints every detection with `bin/provaset`, refuses drafts, writes `index.json` with the next `content_version` and a 14 day expiry, its signature, and the public key under `keys/`. When any detection fails a check it writes nothing.

The target passes `--allow-unreviewed`, which switches the review gate off for a key whose id starts with `dev-` and prints a warning that names every detection no person has reviewed. Reports mark their findings. Content signed this way is for your own lab only.

`make clean` removes `dist/`, and the next release starts at version 1 again. A state directory that has seen a higher version refuses it as a rollback, which is correct. Use a new state directory.

Options: `make content-release-dev RELEASE_ARGS="--expires-days 30"` changes the expiry, and `REVOKE="<ID> <ID>"` revokes ids (section 5).

### 3.2 In the repository, with the release key

1. Finish section 1, with the variable `PROVAFORGE_RELEASE_ENABLED` as its last step, and section 2.2. The public key must be merged as `content/keys/<key id>.json` before the first signing run. The run stops when the key in the secret has no reviewed public key in the repository.
2. Every detection in `content/detections/` must name its reviewer in `provenance.reviewed_by`. The release stage refuses the whole release when one does not. The 19 detections name nobody today, so the first real release needs their review first.
3. Start the release: merge a change under `content/detections/`, of `content/intel/tti.json` or of `content/intel/provaset.json`, or start `content-release` by hand (Actions, content-release, Run workflow, on the default branch).
4. If the environment has required reviewers, approve the run.
5. The run has three jobs. `index` lints every detection and builds the index, without any secret. `sign` compares it with the reviewed files and signs it, and is the job that waits for the approval. `publish` checks that nothing but the index and its signature changed, verifies the result with the scanner against the committed keys, and opens a pull request from `content-release/next` that changes `content/index.json` and `content/index.json.sig` only.
6. Review that pull request: its branch is `content-release/next` of this repository and not of a fork, the entries are the detections you expect, nothing disappeared, nothing is revoked by accident, `content_version` went up. Run `ci` on the branch (section 1).
7. Merge. Do not edit either file by hand and do not let a merge tool rewrite them: the signature covers the exact bytes of `index.json`.
8. The merge starts `content-deliver`. It puts the release with all its files on the branch `content-live`, from which scanners pull (section 3.11). Wait until it is done.
9. On one scanner, pull and check:

   ```sh
   bin/provaset content pull --source https://raw.githubusercontent.com/OWNER/REPO/content-live/content \
     --trust /etc/provaset/trust --state /var/lib/provaset/state
   bin/provaset content status --state /var/lib/provaset/state
   ```

   The status must show the new `content_version` and the release key id.

If two detection changes merge close together, the second run replaces the content of the open release pull request. There is one rolling release branch, so there is never more than one release to merge.

Every signed index has its own `content_version`. The run reads the index on `content-release/next` as well, goes one above the higher of the two versions and keeps what the pending release revokes. The job that signs reads that branch itself and signs no other number: scanners never take a lower one again, so one jump would end all updates. So do not delete that branch while its pull request is open. If you close a release without merging it because a revocation in it was a mistake, delete the branch, or name the id in the `unrevoke` input of the next run.

The run stops when the signature of the index on the default branch, or of the pending one, does not verify against `content/keys`. Somebody edited a file, or a key was removed. Compare the file with the last release in the history and restore it. Only section 4.2 has a reason to go on.

The packages that the workflows install are pinned in `pipeline/requirements.lock` and, for the signing job, in `pipeline/requirements-signing.lock`. `make lock` renews both (it needs `uv`). Review the change like code: it runs next to the key.

On a trusted machine without GitHub Actions, `make content-release` does all of it in one step, with the key in `PROVAFORGE_SIGNING_KEY`.

### 3.3 Routine releases and expiry

Every index has an `expires_at`, 14 days after it was built unless the release was given another value. When it passes and no newer index was published, scanners keep working, mark the content stale in every report and switch to strict mode. Release again before the expiry even when no detection changed: start `content-release` by hand. A calendar reminder a few days before `expires_at` is enough for a prototype.

Version data ages with the content. A release at least every 14 days with data of the same day keeps both fresh (section 3.9).

### 3.4 Row bundles, for your own lab

There are four kinds of version data. `make content-gather` asks the makers of programs, Microsoft and the makers of network devices (section 3.4a), and `make content-bundle` takes what it has made and adds the packages of Linux distributions. A lab that needs Linux alone leaves the first command out: its content then says about the other three kinds that it has nothing.

`make content-bundle` makes version rows for all supported releases from the feeds of the distributions (`docs/SPEC.md` section 7.1). It needs the network: about 700 MB at the first run, kept in `work/feeds`, and afterwards only what changed. Red Hat's archive has its day in the name, and the older one is deleted when a newer one is complete. A run takes four to nine minutes with two jobs, depending on what else the machine does, 1.2 GB of memory and about 0.5 GB more for each job. It signs nothing.

```sh
make content-gather                          # writes work/gather, one to two hours the first time
make content-bundle                          # writes dist/bundles
make approve-batch                           # shows the summary and asks for your name. For a lab you can leave this out
make content-release-dev BATCH=dist/bundles  # signs with the development key
```

Without the second step nobody has approved the batch, the index names nobody, and reports say "no one approved the batch". Only a development key signs that.

**The first part of the report is enough to decide.** `make approve-batch` shows it, `make content-bundle` writes it at the top of `dist/bundles/report.md`, and an offered batch has it as the text of its pull request:

1. *In one look.* How many things are over a limit, whether every list was read, and how many changes could hide a flaw. When Debian has a new build of the kernel, one line says what became of the answers to "Does it apply here?": "6.12.125-1: 261 of 337 answers hold (261 carried by code), 76 wait for a reader" (section 3.4b).
2. *What came, went and changed.* In flaws, in packages and in rows. A row is what one list says about one flaw in one package of one release.
3. *What is unusual, and why.* What is over a limit, a list that could not be read or was not taken, one that is older than it usually is, and every kind of change that happened more often than it usually does. Find out why. A real reason is, for example, a mass update of kernel CVEs. Whoever approves has to accept by its name what is over a limit. The rest is for you to judge.
4. *What could hide a flaw.* Each kind of change after which a finding can end, how often it happened, and **how often it happens in a usual day or week**. Below it stand the systems and packages. Many rows of the same kernel flaws in thirty kernel packages are one event and not thirty, so kernels have lines of their own.
5. *How old each list is.*
6. *Open these rows.* One row of each kind of change, then the worst ones, and some by lot, ten in all. Open each page and compare. One that is wrong means that the reader of that list is wrong: stop, and do not approve.

**A first batch has nothing to compare with.** This is so for the very first one and for the first one after all version data was taken out. Its page shows the size of each list beside the size that is expected, and more than 10% below that is over the limit. Programs, Windows and network devices have one line for each kind, and a file of theirs that is a quarter below is over the limit. A file that is not there at all is named under "What is unusual". Files about programs, Windows and devices that are new in a later batch have the same table under "What came, went and changed". Compare the numbers yourself: half a list is visible nowhere else.

**The limits**, for one release with its minor releases:

| What | Limit |
| --- | --- |
| Rows that came, went or changed in any way. Of the titles not those that gained a severity or a link where none was | 10% |
| Rows that are gone, that say "not affected" and did not before, a lower fixed version, a new fix in a version that the package already had, a first fix with nothing to compare, and the like | 20 rows of each kind |
| Debian: rows that said "affected" and now say "not affected" | 100 rows |
| Ubuntu: rows that are gone. Ubuntu has no words for "not affected" and takes the row away | 500 rows |
| Debian sid: fixes in a version that the package already had | 200 rows |
| Packages of the kernel, for Ubuntu, Red Hat and Alpine | 1% of the rows of the release, for each kind |
| One file about Windows, a device, programs or libraries: flaws of which some version is told less than before | 10 flaws of each kind, and a tenth of the file |
| The tables in such a file by which versions are placed: the months, days and hotpatches of Windows, the order of updates, the way in which versions are compared | none, but for an update that came out since |
| A row of a minor release of Red Hat that takes back what the row of the major release says | none |
| Lower severities, and entries that left the list of exploited flaws | 1% of the list, and more than 20 |

They come from four weeks of real lists of Debian and Ubuntu, and for everything that is no package from five weeks of the CVE List and one week of all makers (`docs/research/version_data_changes.md`). For Red Hat and Alpine nobody has counted. **Approve often.** After a day almost nothing is over a limit. After a week the newest Ubuntu usually is, because more than 10% of its list is new.

**All details** stand behind it, for the case that something looks odd:

1. *Gate.* "STOPPED" stands there when something is over a limit.
2. *Feeds.* "old bundles kept" means that a feed was not read. The reason stands next to it. The batch can be released, and hosts of that platform get older data.
3. *Every removed row* and *Every lowered row.* Each one can take a finding away or make it weaker: a package that was affected and is undetermined now counts as lowered. A row of a minor release of Red Hat stands here when it says less than the row of the major release, because the scanner asks the minor release first. *Undetermined before, not affected now* is the same for a flaw about which nobody knew. Open the source page of some of them, and of every one that concerns software you know to be exposed.
   **Windows, devices, programs and libraries.** One flaw has statements there about many versions, and nobody sees from two lines whether one was taken away. So the old and the new file are asked about the same versions, with the rule of the scanner, and what a version is told less stands here with that version as an example. "Called repaired in a version that was known before, and the list named no repair until now" is the one to look at first: a repair in an old version hides a flaw on every machine and looks like good news.
4. *Got a fix*, *Fixes in a version that the package already had* and *Packages with their first fix.* A fixed version that is too low ends the finding on every host, as if the row were gone, and so does the version that is in the archive today when it is not the fix. Open the source page of every fix in a version that the package already had, and of some of the first fixes. A version that looks like nothing the package ever had is a reason to stop.
5. *Packages that lost their list of published versions* and *Older versions that a release is now said to have published.* The scanner believes "not affected" only about a build that can come from the release. On an ordinary day both lists are empty.
6. *Titles and severities* and *Known exploited CVEs.* Red Hat lowers a severity now and then, and an entry hardly ever leaves the KEV data. Look up every one that left it.
7. *Rows drawn by lot.* Fifty of them, and one from each file about something else than packages, in case you want more than the three on the first page.
8. *What the feeds said that has no row.* The reasons are the known ones, and no number jumped. "Written as undetermined" and "under investigation" are normal, a few hundred per feed.

**The parts of the kernel.** `make content-bundle` also takes the file that says in which part of the kernel each flaw is, from `pipeline/provaforge/data/kernel`. It brings no finding and ends none. To renew it before a release: `python -m provaforge.kernelparts DIRECTORY --work WORK` in `pipeline`, then copy `kernel.jsonl.gz` there. It takes about 15 minutes and brings the flaws that became known since: in the first week 308 of 22,208, and a flaw that is not in it is "Not checked" on every machine. Where the kernel developers give their archive to nobody from your network, the program takes their records with git. The section "Parts of the kernel" of the report shows the builds that the rules were held against. A line with "nothing" there means that no machine with this kernel is told "not in this build".

**Fixes that only subscribers of Ubuntu Pro get.** When everybody got a newer version of the software after such a fix, Ubuntu's records do not say whether that version has it. The run then asks for Ubuntu's VEX document of the CVE, one small file each, and takes its answer about the version of today. The report names every document under the feed. A few builds for everybody are not affected and only Ubuntu's own tracker says so. They stand in `pipeline/provaforge/data/ubuntu_corrections.json` with the reason and the day on which a person looked. Nobody looks for new ones by itself: when somebody reports a finding with "The fix is only in Ubuntu Pro" that is wrong, read the changelog and the source of the build, add an entry with your reason, and make the bundles again. An entry that the records have overtaken is named in the report and can go.

**A check that is not our own.** `debsecan --suite bookworm --status <copy of /var/lib/dpkg/status>` lists the CVEs of a Debian host from Debian's data, and the OVAL files at `security-metadata.canonical.com/oval/` hold Canonical's answers for Ubuntu. Compare one host now and then, above all after a reader changed. `docs/research/coverage.md` part E has the known differences and their reasons.

The name goes into the index and into the reports of every scanner. The approval holds for exactly the files you read about. After any change to them the release stage refuses, and the report has to be made and read again. A report compares with the version data in use: after other version data was released in between, make a new one. A release of detections in between does not matter.

On a test machine without a developer, `scripts/get-version-data.sh` does all of this with the helper image and the development key of that machine. It shows the numbers of the report in plain words and signs without the name of an approver. A list over a limit of the gate keeps its files in use until a person has looked (`provaforge bundle --hold-back`), and the others go on, so that reports say "no one approved the batch".

| Situation | What happens | What to do |
| --- | --- | --- |
| A feed answers with an error, is cut off or has another structure | Its bundles in use stay, a warning in a box names the reason, exit status 1 | Run again later. When the structure changed, the reader in `pipeline/provaforge/bundles/readers.py` or in `provaforge/feeds` has to follow |
| A feed says that it is from the future | The same. The download is thrown away, so the next run reads it again | Look at the clock of this machine, then run again later |
| A batch with a wrong `feed_time` was released | Scanners refuse a bundle whose time is later than its index. One that is only too late by hours or days goes in, and the correct file after it counts as older and is refused | Release once more after that time has passed, or take the bundle out with `--drop-bundle`, release, and put it back with the next batch. A scanner that pulled the index without the path takes the next file whatever its time is |
| A feed shrank by more than 10% | The same | Look at the page of the feed. When it is right: `make content-bundle BUNDLE_ARGS="--accept-move rows/debian-12"`, or the input `accept_move` of the workflow. The new data then goes into the batch, the report says so, and whoever approves has to accept it by name as well |
| A download breaks off | It is resumed at the byte where it stopped, also by the next run | Nothing |
| Red Hat's archive has another sha256 than its publisher states | The file is thrown away and RHEL keeps its old bundles | Run again. When it happens twice, the publisher is replacing the file or somebody is in between |
| RHEL lacks a fix of the last days | Red Hat makes its archive about once a week, and rows are as old as `feed_time` of the file | Wait for the next archive. `https://security.access.redhat.com/data/csaf/v2/vex/changes.csv` shows when a document changed |
| The rows of SUSE grow to more than three times their number and stop the gate | The first run after 2026-12-26: open flaws are in them again | Look at the numbers and take them with `--accept-move`, once |
| "These rows of SUSE come from the records of its updates alone" | The OVAL files on ftp.suse.com could not be read, and there were no older rows | The reports say that flaws without an update are not listed. Run again. The next good run puts the whole rows in place |
| "a version about which nobody knew is not affected now" for many flaws of one file, right after an update of this program | A new rule or a new line in a table of this program decides what was open before | Read in the changelog what changed, look at some of the flaws, and accept it once |
| One row is wrong | | `RELEASE_ARGS="--revoke-row CVE-2024-6387/debian/12/openssh"`, for a module stream with `/php:7.2` at the end. `--unrevoke-row` takes it back |
| One CVE is wrong everywhere | | An entry with `takes_back: id` in `content/withdrawn.yaml` (section 5). `REVOKE` does not do it: that takes back our own detection only |
| "105 files about something else than packages are new" stands under *Gate*, and nothing stops | The first run after `make content-gather` | Look at some of the rows drawn by lot. A new file about a program, Windows or a device takes no finding away: a version is affected when one file says so |
| "the new file lacks what Cisco says" | The notices of Cisco are not on the disk and Cisco does not answer | The file in use stays. Run `make content-gather` again later |
| "rows/debian-sid" or "rows/alpine-edge" is new and stops the gate | The first run with these files. They hold the development lines and are used to judge packages from newer releases | `--accept-move rows/debian-sid --accept-move rows/alpine-edge`, once, or accept both by name when you approve |
| 33 files of AlmaLinux, Rocky Linux, Azure Linux, SUSE, Amazon Linux and Debian 9 to 11 are new and stop the gate | The first run with these systems | Look at the numbers and take them with `--accept`. A release that you do not have costs some time at every start: leave it out in `BUNDLE_RELEASES` (`provaforge/config.py`) |
| One feed has to go, for example for its licence | | `RELEASE_ARGS="--drop-bundle rows/debian-12.jsonl.gz --drop-bundle rows/debian-13.jsonl.gz"`. For good, take the releases out of `BUNDLE_RELEASES`. The titles need `--meta-from redhat` |
| Only the KEV data should be new | | `make content-bundle BUNDLE_ARGS="--only kev"` |
| A release is added to `BUNDLE_RELEASES` | A test of the pipeline fails and the report names the release: the versions it came out with are not known, so machines without updates would get `version_unknown` | For Debian write the name and the day of the release into `lab/tools/release_versions.py`, for Ubuntu the name. Make bundles, run `lab/tools/release_versions.py --bundles dist/bundles --cache work/releases --release debian-14`, commit the table and make the bundles again |
| A package of Ubuntu's own is `version_unknown`, because it "is newer than" or "names Ubuntu 24.04 as" no known version does | An update for another reason than security, which no record of Ubuntu names. Three to five packages of a release have had one that the scanner could not place by itself | The same tool with `--release ubuntu-24.04` and an empty `--cache`. It takes some minutes. A line "not taken" names a version whose changelog does not show a security fix that came before it. Compare its source with the patch of the fix. When the fix is in it, write what shows it into `CARRIES` in the tool and run it again. When it is not, leave it: the version stays `version_unknown` |

### 3.4a What the makers say: programs, Windows, network devices

`provaforge gather` asks for everything that no list of a distribution has, and makes the rows files from what lies on the disk. It signs nothing and changes no content.

| Source | How it is asked | First run | Later |
| --- | --- | --- | --- |
| CVE List | One archive, read while it arrives. 42 MB stay: the records that a reader can use, and a title of every other flaw. After that the log of changes and every record that it names | 600 MB on the wire, 3 to 6 minutes | Some hundred to some thousand records, 1 to 10 minutes. The whole list again once a month |
| Cisco | `changes.csv` and one document for each notice, a second between two | 2,970 documents, an hour | What is new |
| Fortinet | The notices that the CVE List points to. No list of them exists | 1,660 documents, 35 minutes | What is new |
| Palo Alto Networks | `changes.csv` and one record for each notice | 485 documents, 10 minutes | What is new |
| SonicWall, F5, releases of VMware | Eleven files | A minute | Once a day |
| NVD | The attacked flaws of five makers whose notices no program can read (Citrix, Ivanti, Pulse Secure, MobileIron, F5), 6.5 seconds each. Only what no other source says is taken | 6 minutes | Once a month |
| Microsoft | 132 monthly documents, the pages of builds | 1.5 GB on the wire, 10 to 15 minutes | What Microsoft changed |
| Atlassian, Apache, PostgreSQL, curl, Mozilla, Zimbra, Apple | One page or file each | A minute | The same |

The sources are asked at the same time, each one politely. Every step is a process of its own.

**What happens when something fails**

| It says | What it means | What to do |
| --- | --- | --- |
| "the site refuses with HTTP 403" | The maker does not want to be asked now. Nobody tries it in another way | Nothing for some days. When it stays: section 3.6 |
| "1200 notices are still to come, and the next run goes on there" | The site was slow or broke off | Run it again |
| "came in a form that is not known ... The copies from before are used" | The maker changed his page. The rows stay as they were | The reader has to follow: `provaforge/advisories`, `provaforge/microsoft`, `provaforge/lists/makers.py` |
| "The page has another structure" about SharePoint, Exchange, Office | The same, for the files about this product alone | The same |
| "the disk is full", "the memory was full" | The step ended, and its rows are those of the last run | Make room and run it again |
| "another run works in ..." | Two runs at once | Wait |

`work/gather/gathered.json` has the state of every source. `provaforge bundle --gathered work/gather` reads it, and the change report names each maker that did not answer. In a hurry: `GATHER_ARGS="--only windows"` asks for one kind, and `--offline` makes the rows again from what is on the disk, for example after a change of a table.

**In the repository** the workflow `version-data` does this each day, before it makes the batch (section 3.9). So a batch that is offered there has the same four kinds as the one that `scripts/get-version-data.sh` makes, by the same two programs. It holds a token that can only read while it does that. What the makers said stays in the cache of the default branch, and the next run goes on there. After 160 minutes the run makes the batch with what it has, and the change report names every maker that it did not get to. GitHub deletes a cache that nobody used for seven days. Then the next run asks for everything again.

### 3.4b A new build of the kernel of Debian

What a flaw takes was read for one build of the kernel (`docs/AUTHORING.md` section 9). `provaforge bundle --with-applies` looks at each run whether Debian has a newer one, compares the two sources, and carries every answer that code can show. Nobody starts it. `make content-bundle`, the workflow `version-data` and `scripts/get-version-data.sh` all do it.

| | A day without a new build | A day with one |
| --- | --- | --- |
| On the wire | 0.5 MB, two lists of packages | 310 MB, the sources of both builds |
| Time | some seconds | 1.5 to 2 minutes |
| Disk, while it works | nothing | 310 MB. Afterwards nothing stays |
| Memory | nothing | 250 MB on top of the run |

Until a batch is released, the workflow does this again every day, because it compares with what is in use. On the machine of an owner it happens once for each build.

| On the page | What it means | What to do |
| --- | --- | --- |
| "6.12.125-1: 261 of 337 answers hold (261 carried by code), 76 wait for a reader" | The 76 are "Not checked" on machines with this build. Their numbers stand under "Builds of the kernel" | Nothing for the release. Somebody reads them (`docs/AUTHORING.md` section 9.1). It is one job: `python -m provaforge.applies job FILE`. The daily run does a part of it and offers that as a pull request |
| "6.12.125-1 is out, and no answer was carried to it yet" | The source could not be had, or it has another form | Look at the messages of the run. The next run tries again. When it stays: `python -m provaforge.applies follow FILE --dry-run` says why |
| A build of which everything was carried has fewer answers in the next batch | Somebody has repaired the tool, a gate or a place, or taken an answer back. Everything was compared again, and some of it does not hold | Nothing. Those that are gone wait for a reader |
| Very few were carried | A gate changed, and everything behind it waits for one look | `follow FILE --left left.jsonl` names it: "the gate of own-networks-for-accounts changed". Section 9.1 of AUTHORING says what to do |

### 3.5 End of support of a release

When a release leaves the version data, or a new one comes, make the list of programs again that a later release does not have. With it the scanner says that nobody knows the flaws of a program that an upgrade left behind, such as `php7.4` of Ubuntu 20.04 on 22.04. The releases that their distribution has given up stand in the tool, also those that the content has rows about (Extended LTS):

```sh
lab/tools/gone_packages.py --bundles dist/bundles --ubuntu work/feeds/<the file osv-all.tar.xz> --cache work/gone
```

It writes `internal/rows/gone.txt`, which is a part of the program. Without a new list nothing is wrong, and nothing is said about the programs that went since.

`content/platforms.json` is maintained by hand from the pages of the distributions (`content/README.md`). Look at those pages twice a year, after the Alpine and Ubuntu releases in spring and autumn, and when `provaforge bundle` warns about the table. Change it by pull request and give the address of the page. The next release takes it over, with any key. The same holds for `content/retired.json`, the table of models and programs without support.

### 3.6 Sources and lists

Once a month, and before a release for customers:

```sh
make sources-check                     # needs the network, about three minutes
```

It ends with status 1 when a source has to be looked at. The report names each one under `to_look_at`:

| It says | What to do |
| --- | --- |
| `terms changed` | Open the page and correct `licence` in `sources/register.yaml`. Tell the owner of the product when the meaning changed. Nothing stops |
| `list changed` | The file has another form. The reader needs work, and the old bundle or list stays until then |
| `gone` | The address answers 404. Look for the new one on the page of the publisher |
| `shut` | The site refuses programs or asks for a login. Do not look for a way around it. When it stays so, set the state to `not public` with a `reason` |
| `failed` | No answer today. Run it again tomorrow |

Every week, and after every release: how many of the flaws that CISA calls attacked do we find?

```sh
cd pipeline && python -m provaforge.attacked --content DIR --before last.json --prove ../bin/provaset
```

| It says | What to do |
| --- | --- |
| `lost since the last run` | A flaw that was found is not any more. Look at the file that had it before anything is released |
| `without a line in the plan` | CISA added it. Give it a step in one of the files in `docs/research/attacked` |
| `look at this pair` | Is the package the program that CISA means? Write the answer into `content/attacked.yaml`, with the reason |
| `not reported` | The files name the flaw and the scanner does not. Its report about such a machine says why, for example that it refused a file |

After a change of the register run `make sources-doc`. `make content-lists` makes the lists in `dist/lists`, and `report.md` there says what is new (`pipeline/README.md`, section "Lists").

### 3.7 Links to threat reports

`content/intel/tti.json` links CVEs to the reports of TRUV.IS that prove their exploitation (`docs/INTEL.md`). It is made by a program and reviewed by a person. Never edit it: the release refuses a file that `provaforge intel` did not write.

```sh
make content-intel                     # reads the site, writes the file and work/intel/report.md
less work/intel/report.md
make lint-intel                        # checks the file and the decisions, no network
```

The first run asks for every report, one a second, about six minutes for 351 of them. Later runs ask for what changed. With the variable of section 1, the workflow `content-intel` does the same once a day and opens a pull request when a link came, went or changed, and at least once a week. The change report is an artifact of its run.

**What to look at**, before you merge a change of `tti.json`:

1. *Look at this first.* Reports that could not be read, decisions without effect, a run that stopped early.
2. *Taken out.* The reason stands beside each. A report that was corrected is a good reason. Many at once are not: look at the site.
3. *New links.* Open the page of each and compare the words about the activity. Look longer at a report that names several CVEs, because its `Activity` line speaks for all of them, and at a CVE that is not on CISA's list. The rule reads the head of the report only.
4. *Waits for a person.* See below. Nothing here is urgent: a CVE that waits is found and shown like any other, without the link.

**Deciding about what waits.** The report quotes the line, and what the report says behind the dates of its `Activity` line. Then open the page and read its summary, the source conflicts and the `Confidence` line: the line can say "used" where the text says "attempted". `docs/INTEL.md` section 3 has what a second reader found on 2026-12-25. When the CVE was used in a real attack, copy the entry below it into `confirmed` in `content/intel/tti-review.yaml` and add your name and the day. When it does not, for example because an attempt failed, or because a tool only carries the exploit, add it to `refused` with a reason, so that nobody has to read it again. Then run `make content-intel` once more: it writes the links. Your name is shipped with a link you confirm. When the report says something else later, the link goes out and waits for you again.

**Taking a link out at once.** Add it to `refused`, run `make content-intel INTEL_ARGS=--offline`, merge both files and release. A link that the rule made is refused in the same way.

**Going without them.** Remove `content/intel/tti.json` and release: scanners drop the links at their next pull. On one scanner, `scan.threat_reports: false` or `--no-threat-reports` leaves them out.

An index with links has schema version 1.3 and asks for engine 0.5.0, which is version 2. A scanner that is older, also 0.4.0 of version 1, keeps its last content and says that it is too old. So update the scanners first. The same holds for an index with version data: with the parts of the kernel it has the version 1.5, and with what flaws take (`provaforge bundle --with-applies`) the version 1.6, which asks for engine 0.6.0, and for 0.7.0 when its file about a kernel says which builds were read. The one that comes with the pipeline does. An engine 0.6.0 says "the index needs engine 0.7.0, this is 0.6.0" and keeps what it has. Consoles that were installed from `main` before 2 January 2027 call themselves 0.5.0. They keep their last content and say the same with their own number, until `scripts/update-console.sh` has run there.

**Switching the links off in a console** is a setting of an admin and needs no release.

When a run says that the site was built earlier than the links in use, or that many reports are missing, the site was being rebuilt or restored. Run it again later. `--accept-missing` is for the day on which reports were really taken down.

### 3.8 Lists about attacks

`make content-bundle` brings them along: the catalogue of CISA, its assessments (Vulnrichment), ATT&CK and the mapping of techniques. The two lists of CISA change every day and count for 14 days. When they are older, every console says "not known" for flaws that are not on the list, and says why. So they need a release at least every week, better every day:

```sh
make content-bundle BUNDLE_ARGS="--only kev --only vulnrichment"   # about a minute, 445 MB to download, nothing of it stays
less dist/bundles/report.md
make content-release-dev APPROVED_BY="Your Name" BATCH_REPORT=<the sha256>
```

**With a release key none of this goes out yet** (section 3.4), and a person approves each batch. A list that is only good for 14 days needs a decision of the owner: a second key that may sign the lists about attacks and nothing else, or a person every day. Until then a customer sees "not known" for most flaws, which is the truth.

Read "Lists about attacks" in `report.md` before you approve. It names every flaw that left a list and every value that went down. CISA takes entries out a few times a year. Many at once mean that a source is broken.

ATT&CK comes out twice a year. The mapping has a new address with each version: `KEV_MAPPING_URL` in `pipeline/provaforge/config.py`.

**A claim of our own** (`docs/INTEL.md` section 6):

```sh
$EDITOR content/claims/2024/CVE-2024-6387.yaml                    # read the source, then add reviewed_by and reviewed_on
PYTHONPATH=pipeline python3 -m provaforge.cli attacks prove --content content   # opens the pages of new claims and compares the words, --again for all
PYTHONPATH=pipeline python3 -m provaforge.cli attacks notes --content content   # writes content/intel/provaset.json
make lint-intel
```

### 3.9 Version data in a release: one person, at every batch

One person's look at the summary of the changes is enough to release new version data. That is the decision of the product owner of 26 December 2026 (`docs/COVERAGE.md` section 1). The look itself cannot be left out, and no program can do it.

Once: finish sections 1, 2.2 and 3.2, then set `PROVAFORGE_VERSION_DATA_ENABLED` to `true`. Your machine needs git, Python 3.11 or later and this checkout with the pipeline: `pip install -e ./pipeline`. `make` is not needed. git on Windows is often set up to change line ends (`core.autocrlf`). The command works all the same: that was tried with this setting, but not on a Windows machine.

At every batch:

1. **Open the pull request** "Version data of <day>: approve or refuse". The workflow `version-data` makes it each day and renews it until somebody approves. The first run takes one to two hours, because it asks the makers of programs, Windows and network devices for some 5,000 documents, and later ones about half an hour. Its text is the summary (section 3.4 says what each part means). Open the rows that it names.
2. **Get its branch.** The second line also replaces an older offer that you had here:

   ```sh
   git fetch origin
   git switch -C version-data/offer origin/version-data/offer
   ```

3. **Approve in a terminal**, with one of these two lines. They do the same:

   ```sh
   make approve-version-data
   provaforge approve --content content
   ```

   It gets the files of the batch and the data in use, makes the report again from them, and stops when the pull request says something else. Then it shows the summary, asks you to accept each thing that is over a limit by its name, asks for your name and for the word `approve`. You say with it, in one sentence: *I have read the summary of this change report, its changes are plausible to me, I have opened the rows that it names and compared them with their source pages, and I know of no row in this data that hides a flaw by mistake.*

   When it says SOMEBODY HAS APPROVED THIS REPORT ALREADY and that was not you, do not merge. A program can write such a file and push it, and the merge is the only thing that stands against it. Close the pull request, delete its branch, and find out who made the commit that the command names.
4. **Commit and push** the file that it wrote, `content/approvals/<id>/approval.json`. The command shows the lines.
5. **Go back** to the default branch: `git switch main`.
6. **Look at the pull request once more**, under "Files changed". There are two files, both under `content/approvals/`, and `approval.json` has your name. The branch is `version-data/offer` of this repository. A pull request from a fork can have the same title and the same branch name, so look for the name of the owner in front of the branch. Anything else in it: do not merge.
7. **Approve it on GitHub**: "Review changes", "Approve", "Submit review". Section 1 demands this review, and it has to come after your push of step 4.
8. **Merge the pull request.** That starts `content-release`. Approve the run of the environment when GitHub asks. The job with the key compares every file of version data with the approval in the reviewed checkout before it signs.
9. **Merge the pull request of the release** (section 3.2, steps 6 and 7), with a review like in step 7. `content-deliver` puts it on `content-live`, and scanners take it at their next pull.

To refuse, close the pull request. The data in use stays, and the next run offers newer data. To stop the offers, set the variable to anything else.

**To take an approval back** after the merge and before the release: delete its folder `content/approvals/<id>` by pull request, and close the pull request of the release if there is one, with its branch `content-release/next`. The next run of `version-data` then offers a new batch. After the release it is too late for that. Section 3.7 says what to do then.

**An approval holds for the next release only.** The file says which content version was in use, and only the release that follows takes the batch. Another release that goes out first, with `skip_version_data` or `drop_bundles`, uses the approval up, and the batch needs a new one. So the approval of a batch that was taken out because it was wrong never becomes good again.

An approval is a folder `content/approvals/<id>/` with two files: `report.md`, and `approval.json` with the name, the day, the content version in use, the sha256 of the report, what was accepted beyond a limit, and the path and sha256 of each file. **Keep the folders.** A file that did not change keeps the approval of the batch it came with, and a release needs that one too. A folder can go when no file in `content/index.json` names its report any more.

| What it says | Why | What to do |
| --- | --- | --- |
| "nobody has approved" | The pull request was merged without `approval.json`, or the index has a file that no approval covers | Get the branch again and approve, or start `version-data` for a new offer |
| "is not the report that ... approved" | The report beside the approval was changed | Restore the folder from the history |
| "is not the file that ... approved" | A file was changed after the approval | Start `version-data` again and approve the new batch. Find out who changed it |
| "approved this batch on ... while content version ... was in use" | Another release went out in between. An approval holds for the next release only | Start `version-data` again and approve the new batch |
| "it was made on ..., more than 14 days ago" | The batch is too old to approve. An offer may be 2 days old | Start `version-data` again |
| "is not what provaforge bundle writes", "is not written the way that this program writes it" | The job that read the lists made something that this program does not make | Do not approve. Look at the run of `version-data`: which packages and actions ran in the job `read` |
| "is not in this index. It belongs in the next release" | The signing job saw an approved batch that the job before it left out | Start `content-release` again. When it happens twice, look at the job `index` |
| "more changed than usual in ..., and ... has not accepted that by name" | A limit was exceeded, and the approval does not name it | Find out why, then approve again |
| "compares with other version data than the one in use" | Other version data was released since the batch was made | Start `version-data` again |
| git says "rejected" when you push the approval | A newer offer has replaced the one that you approved | Get the branch again (step 2) and approve the new one |
| "this checkout does not hold the report of the offered batch" | You are on another branch, or on an older offer | Step 2 |
| "its files are not on the branch version-data/next any more" | Somebody deleted or replaced the branch after the approval | Start `version-data`. It offers a new batch, because there is nothing left to wait for. Approve that one. A release without it: start `content-release` by hand with `skip_version_data` |
| "an approval was merged since this run began", "another release was merged since this run began" | A run of `version-data` worked for some minutes while you merged. It offers nothing then | Nothing. The next run offers what fits |
| "is merged and not on content-live yet" | `content-deliver` has not run or has failed | Start it by hand |

### 3.10 When released version data is wrong

Scanners never go back to an older release, and a file of version data never to an older day. So every correction is a new release:

- **One row is wrong:** an entry with `takes_back: row` in `content/withdrawn.yaml` (section 5), merged, then `content-release` by hand. It needs no new batch. **One CVE is wrong everywhere:** `takes_back: id`.
- **The data of one system is wrong:** start `content-release` by hand with the file in `drop_bundles`, for example `rows/debian-12.jsonl.gz`. A batch that is approved and waits stays out of this release and needs a new approval. Until a later batch brings it back, every report on such a machine says that there is no version data for its release, and its findings from version data are closed as "check gone". They are not called repaired.
- **A condition is wrong, and machines are called "Protected" or "Not in use" that are not:** take the file out today, `applies/<system>-<release>.jsonl.gz` in `drop_bundles`, for example `applies/debian-13.jsonl.gz`. From the next scan on no flaw of that release is called "Protected" or "Not in use" because of it: they are "Not checked", or what the scan sees in use. A detection and the build rules of the kernel keep their own answers. Then correct the condition (`pipeline/README.md`), make a batch, approve and release it. Nothing was closed by the wrong answer, so nothing has to be opened again.
- **The list is right again:** start `version-data`, approve, release. When everything was taken out, this is a first batch again: its page has no comparison, so look at the size of each list (section 3.4).
- **The end date has passed:** scanners go on, mark every report as stale and are strict. `content-deliver` refuses an expired release. Start `content-release`, merge, and it delivers the new one.

### 3.11 Where scanners pull from

`https://raw.githubusercontent.com/OWNER/REPO/content-live/content`, or any folder or https address with the same files. For a private repository the scanner needs a token that can read it, in `PROVASET_CONTENT_TOKEN`. That token can read the whole repository, the source code too. So customers need another place: a repository or a web server of its own that shows the folder `content` of the branch (`git clone --depth 1 --branch content-live`).

`content-live` is a branch **without a history**: one commit that holds the whole release, about 10 MB. Each release replaces it. Reasons for this way:

- The scanner reads it as it always read a folder over https. Nothing had to change there.
- The default branch never gets the files. In its history they would stay for ever, about 130 MB for thirty daily batches.
- git moves the name of a branch only after every file has arrived. An interrupted upload changes nothing, and in git there is no moment with a new index and old files.
- The files of a GitHub release would need changes in the scanner: their names cannot hold the slash of `rows/debian-12.jsonl.gz`, and their address answers with a redirect to another host, which the scanner refuses, so that a token never goes there.

What remains: raw addresses are cached for some minutes, file by file. A scanner that pulls in this moment can get the new index with an old file. It notices that by the digest, keeps its last good copy of that file, says so in its reports, and repairs it at the next pull. A scanner that never pulled before has no copy yet and says that there is no data for that system.

GitHub deletes the commits that no branch names any more by itself, at a time of its choice. The change report of each approved batch stays in the history of the default branch on purpose: 35 to 220 KB, packed about 10 to 20 KB in two real batches.

## 4. Rotating a key

### 4.1 Planned rotation

The order matters. A scanner that does not yet hold the new public key rejects everything signed with the new key.

1. Generate the new key with a new key id and merge its public key as `content/keys/<new key id>.json` (section 2.2, steps 1 and 2). `scripts/make-signing-keys.sh --rotate release OWNER/REPO` makes it beside the old one and sends nothing. Without `--rotate` the script never makes a second key.
2. Install the new public key in the trust directory of every scanner, next to the old one. A scanner accepts an index signed by any key it trusts.
3. Confirm that every scanner has it. The prototype has no way to check this remotely. Use your own inventory.
4. Replace the secret with the new private key: `scripts/make-signing-keys.sh --send release --run-as ACCOUNT OWNER/REPO`, or section 2.2, step 3. Start `content-release` by hand.
5. In the release pull request, check that `content/index.json.sig` names the new key id. Merge.
6. On scanners, `provaset content status` must show the new key id after the next pull.
7. When every scanner has accepted a release signed with the new key, remove the old public key from every trust directory and from `content/keys/`, and destroy the old private key and its backup.

A scanner that was missed in step 2 fails every pull with "signed with a key that is not trusted" (exit code 3), keeps its last content, and goes stale and strict when that content expires. Its reports show both. Install the new public key to fix it.

### 4.2 Emergency rotation, when the key may be compromised

1. **Stop signing.** Disable the `content-release` workflow and delete the `PROVAFORGE_SIGNING_KEY` secret.
2. **Stop trusting.** Remove the old public key from the trust directory of every scanner. From then on no scanner accepts anything new signed with it. This is manual and per scanner: the prototype cannot revoke a key remotely.
3. **Decide whether bad content was accepted.** A scanner keeps using the set it already activated, because that set was verified when it was pulled. Run `provaset content status` and compare `content_version`, `generated_at` and the detection count with what you released. If anything is unexplained: stop the scanner, move its state directory aside as evidence (do not delete it), and continue with an empty state directory after step 5. An empty state directory has no rollback floor. That is acceptable here only because the old key is no longer trusted.
4. **Audit the repository.** Read the history of `content/` and `.github/` since the last release you are sure of. Check every `content-release` run in the Actions history against a merge you know about. Look for changes that remove findings: deleted rows, statuses changed to `not_affected`, new mitigations, revoked ids.
5. **Start again with a new key.** Section 2.2, then section 3.2. The new release needs a `content_version` higher than any version a scanner may have seen. Remove the old public key from `content/keys/`, delete the branch `content-release/next`, and check the version and the revoked list in `content/index.json` by hand against the last release you trust. Then start `content-release` with `accept_unverified_previous` ticked: the old index no longer verifies, because its key is gone, and the run continues from its version and its revoked list.
6. **Tell the people who rely on the reports.** Reports produced between the suspected compromise and step 2 may be wrong, in either direction.

## 5. Revoking a detection

Revoke when a released detection is wrong in a way that hides risk or cannot be fixed quickly: it reports `not_affected` or `affected_not_exposed` on hosts that are exposed, it lowers a priority it should not, or its source withdrew the advisory. If it is only noisy or incomplete, fix it and release as usual.

There are three things to take back, and `content/withdrawn.yaml` is where they are written down with a reason:

| `takes_back` | What stops | What goes on |
| --- | --- | --- |
| `detection` | our own detection | the rows of the feeds report the CVE again, without its condition |
| `id` | everything under this id: detection, rows, aliases of other detections | nothing. Only for a CVE that was rejected or an id that means nothing |
| `row` | one row of a feed | everything else |

The normal way is a pull request that adds the entry. The next release does the rest, and the job that signs reads the file itself. When it cannot wait for a review, use the input:

1. Start `content-release` by hand on the default branch and put the id in the `revoke` input (several ids are separated by spaces). Locally the same is `make content-release-dev REVOKE="<ID>"`. This works like `takes_back: detection` and never takes back an id. Add the entry to `content/withdrawn.yaml` afterwards: the catalogue is refused without a reason.
2. The release stage adds the id to `revoked` in the index and leaves its entry out of `entries`, whether or not the file is still in `content/detections/`.
   The job that signs gets the names from the same input. It refuses an index that revokes anything else than these and what `content/withdrawn.yaml` names, so code that runs in the job before it cannot switch a detection off.
3. In the release pull request, check that the id is in `revoked` and no longer in `entries`. State the reason in the pull request. Merge.
4. Scanners drop the detection at their next pull: at most one pull interval plus jitter later. To force it on one scanner, run `provaset content pull` there.

What revocation does on a scanner: the detection is not loaded. When the content has rows for the CVE, hosts with an affected package are reported by those, as `exposed` and without the condition. Without rows, and after `takes_back: id`, hosts that were reported drop out of the next report. Say so to the people who read the reports, and say what replaces it. The file of the detection stays where it is. Scanners before 0.3.0 also silence the rows of a revoked id.

Revocation is itself a change that removes findings. It needs the same review as any other.

**Bringing an id back.** The revoked list carries over from each index to the next. Merge the corrected detection, then start `content-release` by hand with the id in the `unrevoke` input. Locally the same is `make content-release-dev UNREVOKE="<ID>"`. The release stage takes the id off the list, and the detection is in the index again when its file is there and passes the gate. An id that is not on the list, that is given to both inputs, or that `content/withdrawn.yaml` still takes back, is an error. After an entry with `takes_back: id` was removed from the file, the release stops until the id is named here too. Never edit `index.json` by hand.

## 6. When content verification fails

`provaset content pull` exits with code 3 and names the reason. `provaset run` logs it, keeps the content it has and tries again at the next interval. In every case below the state directory is unchanged and the previously active set stays in use.

Do not work around a verification failure. Do not delete the state directory to get past a rollback error, do not add a key to the trust directory because an error names it, and do not switch a scanner to unsigned content.

| Message says | Likely cause | What to check | What to do |
| --- | --- | --- | --- |
| index signature is missing | `index.json.sig` is absent at the source, or the source URL is wrong | Open `<source>/index.json.sig` yourself. Check that `content.source` ends at the directory that holds `index.json` | Fix the URL. If the file is really absent, the release was not merged completely: redo section 3.2 |
| signed with a key that is not trusted | The scanner lacks the public key of the key that signed. Usually a rotation that missed this scanner | The key id in the message, against the files in the trust directory and the fingerprint you were given | Install the right public key (section 2.3). If nobody announced a new key, treat it as an incident and go to section 4.2 |
| index signature does not verify | The index and the signature do not belong together | Fetch both files and compare with the repository at the same commit | See the note on caches below. If it persists, someone or something changed a file after signing: do not use the content, find out what changed |
| index is not valid | The index is not valid JSON or violates its schema | `python3 schema/check.py` in the content repository | A release tool bug. Fix it and release again |
| content version is lower than the last accepted version | An older index is being served: a stale cache, a reverted commit, a wrong branch in the URL, or a replay | `content_version` at the source against `provaset content status` | Serve the newer index again, or release a new one with a higher version. Never lower the floor by hand |
| content needs a newer engine | `min_engine` in the index is newer than this scanner | `provaset version` | Upgrade the scanner |
| content is expired | The content is stale and older than `max_content_age` | `expires_at` and `generated_at` in `provaset content status` | Release fresh content (section 3.3). Do not raise `max_content_age` to make the message go away |
| content file exceeds its size cap | The index is over 5 MB or the signature over 16 KB | The size of the files at the source | Almost always a wrong URL that returns an HTML page. Fix the URL |
| no trusted keys | The trust directory is empty or missing | `ls -l` on the trust directory, as the user the scanner runs as (uid 65532 in the container) | Install the public key (section 2.3) |
| trust directory is not usable | A file in the trust directory is not a valid public key: a private key file, a damaged file, an unreadable file | Each `*.json` file in the directory | Remove whatever is not a public key. A private key must never be on a scanner host |
| stored content does not match its record | A file in the state directory was changed or damaged after it was verified | Who and what can write to the state directory | Stop the scanner. Move the state directory aside as evidence and restore it from a backup. Start from an empty one only after you have checked the `content_version` the source serves, because an empty state directory has no rollback floor |

**Caches.** A raw URL on a hosting service is served through a cache. Right after a release is merged, a scanner can receive the new `index.json` and the old `index.json.sig`, or the other way round, and the signature check fails. This clears by itself within minutes. A failure that survives two pull intervals is not a cache.

**One detection fails, the rest load.** A detection whose size, hash, schema, lint or embedded tests fail is skipped. The pull succeeds, and the report lists the skipped id and the reason under `content.detections_skipped`. A skipped detection finds nothing, so treat an unexpected skip as a release defect: fix the detection or the scanner version, and release again.

## 7. Proposing detections with the pipeline

On a workstation, without spending anything, using recorded model responses:

```sh
pip install -e "./pipeline[dev]"
make pytest
```

To draft for real you need an Anthropic API key in the `ANTHROPIC_API_KEY` environment variable:

```sh
make content-draft IDS="CVE-2024-6387" WORK=work     # research, rows, extract, assemble. Nothing is published
cat work/run.json                                    # one result per CVE: assembled, blocked, no_rows or failed
bin/provaset lint work/CVE-2024-6387/detection/CVE-2024-6387.json
make content-publish IDS="CVE-2024-6387" WORK=work   # branch proposals/<id>-<time>, push, pull request
```

`SOURCE=kev` or `SOURCE=delta` with `LIMIT=<n>` takes candidates from the CISA KEV feed or the CVE delta log. Every stage reads and writes files in the work directory, so each can be run and inspected alone. See `pipeline/README.md` for the stages and their options.

In the repository:

1. Set the repository variable `PROVAFORGE_PROPOSE_ENABLED` to `true` and add the `ANTHROPIC_API_KEY` secret.
2. Start `content-propose` by hand on the default branch. Give CVE ids, or choose the KEV feed or the CVE delta log as the source. Set the limit. Tick the spend confirmation.
3. The `draft` job researches and drafts. The `publish` job lints each draft again and opens one pull request per detection, from a branch named `proposals/<id>-<time>`. Neither job can sign, and neither can write to the default branch. The run's summary lists the result per CVE, and its artifact holds the work directory.
4. Run `ci` on each proposal branch (section 1). Review each pull request with the checklist in `docs/AUTHORING.md` section 8. Add your name to `provenance.reviewed_by`. Merge or close.
5. Merging starts `content-release` (section 3.2).

A candidate is `blocked` when the two drafting runs disagree. The pipeline records both runs and does not assemble a detection. That is the intended result: a person decides. Read the two runs in the work directory, then either accept one by name (`provaforge extract --accept a --reviewer <your name>`, then `assemble`), or build a version-only `T2` detection with `assemble --rows-only`.

A candidate is `no_rows` when the structured feeds give no version row for a package in scope. The pipeline never invents one.

Set `PROVAFORGE_PROPOSE_ENABLED` back to anything else when you are done, so the workflow cannot be started by mistake.

### 7.1 The detection engine, by hand-off

This is how the engine is run today. An agent in a session, or a person, answers the questions. No key and no money is needed. `docs/DETECTION_ENGINE.md` is the contract, `pipeline/README.md` has every option.

```sh
make build && export PROVASET_BIN=$PWD/bin/provaset
provaforge research --id CVE-2023-51764 --work work --scope my-scope.yaml     # pages and feeds
provaforge rows --id CVE-2023-51764 --work work --scope my-scope.yaml
cd pipeline
python -m provaforge.forge read --work ../work --id CVE-2023-51764 --way handoff --dir ../../readers --apart --other-builds --check-names
```

1. The last command makes two folders and stops with exit status 3: `readers/a/<CVE>/reading-a` and `readers/b/<CVE>/reading-b`.
2. **Start one fresh agent for each folder, with this order and no more:** "In the folder below there is one task. The README.md in it says how." Give it the folder and nothing else. It must not see the repository, the other folder, or an earlier discussion of the flaw. Two agents that know what the other wrote are one reader. Do not tell them what you expect.
3. Run the same command again. It checks the answers and compares them. When it stops with exit status 3 again, a question for a third reading stands in `readers/third/<CVE>/question-qNN`. A third fresh agent answers it. Repeat until the exit status is 0.
4. Build, attack and prove:

```sh
python -m provaforge.forge build --work ../work --id CVE-2023-51764
python -m provaforge.forge dates ../work/CVE-2023-51764/forge/rows.json --lists ../work/lists      # days of fixes, change logs of CentOS Stream
python -m provaforge.forge back CVE-2023-51764 --work ../work --lists ../work/lists --lab
```

5. Read `work/<CVE>/forge/review.md`. Its list for a person comes first: open differences (`decide` settles one), what the readers say is missing, settings that the manual does not know. The decision is in `score.json`.

| Decision | What to do |
| --- | --- |
| `accept_for_review` | The check stands in `detection/accepted/`. Review it with `docs/AUTHORING.md` section 8, then put it into `content/detections` on a branch. A person fills `reviewed_by` |
| `fall_back` | The version rows stand in `detection/fallback/` and can be used. The reason says what kept the condition back. Mostly it is a program that the lab has no recipe for (`docs/DETECTION_ENGINE.md` section 5) |
| `refuse` | Not even the rows can be used. The reason names the build or the row. Repair the feed or ask a person |

**The lists have to be complete before `back` runs.** `--other-builds` reads snapshot.debian.org, api.launchpad.net and gitlab.com. `back --lists` reads files. `dates` fetches them for the rows of one flaw, as above.

**After a change of the rules for readers** old answers are void, and `read` asks again. `--older-rules` takes them all the same, to measure the engine. A check for a release needs answers to the rules of today, and the page says so.

**After a new class of attacks** run it against the checks that exist: `python -m provaforge.forge attack --lists ../work/lists --lab --out ../work/attacked.json`. Exit status 1 means that a released check calls an open machine safe. For builds between two minor releases of Red Hat, `widen` adds the missing rows.

### 7.2 The detection engine alone, every day

An AI agent in the cloud does it, started by a scheduled task, with the account of the owner and without a key of a provider. `docs/RUN-PROMPTS.md` is the whole procedure, for the daily run that builds and the weekly one that looks again. Section 4 there has the text of both tasks.

| What works | How |
| --- | --- |
| Choosing the work | `python -m provaforge.daily worklist`: new attacked flaws first. What is done or put off stands in `content/ledger.jsonl` with the reason |
| Two readings that do not know of each other | Two agents with a brief of their own (`.claude/agents/reader.md`), each with one folder. One more, at the end, looks at what the program said on the machines of the lab |
| The lab | Docker in the session, started by `python -m provaforge.daily preflight --start`. The builds before and after a fix come from the archives of the distributions, the kernel runs in an emulator. A cloud session has 30 GB of disk and 16 GB of memory, and that is enough |
| The attack | An agent that did not build the check. Code writes down what it tried, and `place` takes no check without that |
| Publishing | `python -m provaforge.daily publish`: a pull request that the run merges itself when every check is green, and the key of section 7.3 |
| Noticing that nothing comes any more | `.github/workflows/run-alive.yml` fails, and GitHub sends its mail, when no run has written for three days |

Over the interface of a provider (`--way api`, `--way batch`) the same readings are possible. Nobody has done it live: it needs a key, and a limit on money in the console of the provider.

**A pull request from a branch `readings/...` is for you.** When Debian has a new kernel, the run asks two readers about the flaws that code could not carry (step 8a). Their answers can be "Protected", so nothing merges them by itself, and the check "A run without a person only adds" is red until you stand behind it. `docs/AUTHORING.md` section 9.1 says how.

**A pull request from a fork is of a stranger**, also when its branch is called `daily/...`. The run never fetches it, runs nothing of it and does not merge it.

**What must stay as it is:** a reader gets text and a form, and no shell and no network. The run cannot sign. What it makes may add and never take away, and the scanner sees to that, not the run.

### 7.3 The key that may only add

**What it is for.** The run of section 7.2 publishes checks that no person has read. They are signed with a key of their own. A scanner from version 0.6.0 on keeps it apart (`docs/SPEC.md` section 7.7): it takes what adds a finding, turns "not exposed" into "only if" where nobody else knows the flaw, does nothing at "not affected", and refuses everything that takes something back. Whoever steals this key, or talks the run into something, can make false alarms and cannot hide a flaw. Words, links and settings of such a check stand below the words "Made automatically, not reviewed". No page tells anybody to change a setting because of it. Where only such a check names a repaired version, the page shows that update, with "Not reviewed" before it.

**Once, by the owner**

1. On your own computer, in a checkout: `scripts/make-signing-keys.sh OWNER/REPO`. It makes the key for releases (section 2.2) and the one that may only add, gives GitHub the private half of **the second one only**, and writes the public halves to `content/keys/` and `content/keys/only-add/`. Without the program `gh` it says what to paste where. Started again, also in another month, it keeps the keys that are there.
2. Put the two public halves into the repository with a pull request, and move `~/provaset-keys` to a disk that you keep offline. **Then hold `main`:** `python -m provaforge.daily rule --make` in `pipeline/`, in the two calls of point 2 below. It also makes the label `wrong-check` for what users report.
3. Switch it on: `gh variable set PROVAFORGE_ADDED_ENABLED --body true`. From then on `.github/workflows/content-added.yml` signs after each merge that touches the content, and once a day so that the date does not run out. The switch itself starts nothing, so start it once: `gh workflow run content-added`. Go on when it is green (`gh run list --workflow content-added`).
4. On the computer with the console, after `scripts/update-console.sh`: `scripts/take-daily-checks.sh`. It waits until the console has asked for the checks and says how many are in use, or why none came. Where `scripts/update-content.sh` signs content on the same machine, the 19 checks of `content/detections` are in that content already. Then the page says "None" and "19 more are in the content already", and the daily checks come with the first one that is new or was made again. A scanner without a console gets the public half in `only-add/` inside its trust directory and pulls as before, because the part lies beside the release. Where nobody has released the other part yet, `provaset content pull --only-added --source ADDRESS/content/added` takes this one alone. Content that was made on the machine itself (`scripts/get-version-data.sh`) has no such part beside it: let `content.added_source` name the content on GitHub, as the script does for a console.

| | Key for releases | Key that may only add |
| --- | --- | --- |
| Name of the key | anything but `add-` at the beginning | begins with `add-` |
| Secret, environment | `PROVAFORGE_SIGNING_KEY`, `content-release` | `PROVAFORGE_ADDING_KEY`, `content-added` |
| Public half in the repository | `content/keys/` | `content/keys/only-add/` |
| On a scanner | the trust directory | `only-add/` in the trust directory |
| Who lets a use through | a person, each time | nobody |

**Never copy a key `add-...` into the trust directory itself.** Version 0.6.0 refuses the whole directory then. Version 0.4.0 does not know the difference and would give the key every right.

**Stopping it.**

| What | How |
| --- | --- |
| One wrong check | Remove its file in `content/added/detections/` and let the workflow run, or name it in `content/withdrawn.yaml`, which also keeps the run from bringing it back. Scanners drop it at their next pull. The first 19 checks lie in `content/detections/`, and nobody has read them either. No run may touch them: remove the file there, or name it in `content/withdrawn.yaml` |
| One wrong test | Remove its file in `content/tests/`. It ends with the first pull after the next signing |
| On one scanner | `scripts/take-daily-checks.sh --off`. The checks are gone when the console has started again. Without a console: take the files out of `only-add/` and pull |
| The signing | `gh variable set PROVAFORGE_ADDED_ENABLED --body false`. **This ends nothing on a scanner.** The last part stays in use, also after its 14 days. The report and the console say then that it is out of date, and a new scanner does not take it any more |
| A stolen key | 1. On every scanner at once: `scripts/take-daily-checks.sh --off`. Without a console: remove the file from `only-add/` and pull. 2. Take its public half out of `content/keys/only-add/`. 3. `scripts/make-signing-keys.sh --rotate add OWNER/REPO`, put the new public half into the repository, and `--send add`. 4. On every scanner: `git pull`, then `scripts/take-daily-checks.sh`. It also takes off each key that is not in the repository any more |

**When a scanner says that the part has too many new checks.** More than 24, and 12 more for each day since the last copy, are no work of the run. The scanner keeps the last copy and says so. Look at the folder `content/added/` on GitHub. If all is right, `scripts/take-daily-checks.sh --off` and, two minutes later, the same without `--off` lets them in. If not, it is a stolen key.

**What stands against a run that was talked into something**

- **The pull request.** `.github/workflows/only-adds.yml` takes its rules from the default branch. What no owner of the repository stands behind may hold checks, proofs, tests that only ask, and new lines of the ledger, whatever its branch is called. It is red for everything else, and for every pull request from a fork.
- **It adds, and hardly takes away.** The same rule lets runs take out two checks in two weeks, make twelve again, and take out no real test. Each check comes with the proof of its own bytes, in which every line of the gate has passed. The rows of one that is made again may end no earlier than before. More is yours: a pull request of your own, from a branch whose name does not begin with `daily/`, `weekly/` or `readings/`.
- **The key for releases** is not at GitHub before a person stands in front of it. A run that merged a workflow of its own would find the adding key at most.
- **The scanner** has the last word about what the adding key signs, and about nothing else. Whoever can merge into `main` can also change the engine, and `image.yml` publishes an image from `main`. So the three points above have to hold, and three settings belong to them:

**1. Give the run an account of its own**, before the first release that persons have read. As long as it works with yours, GitHub cannot tell the two apart: it could open a pull request under another name, approve one of the Actions bot, and let a release through. Only the name of its branch or its title gives it away then (`daily/`, `weekly/`, `readings/`, "Checks of").

- Make a second account, or a GitHub App, with the right to write contents and pull requests. No administration, and **not the right to change workflows**: GitHub then refuses a push that touches `.github/workflows/`.
- Put it into the cloud environment of the scheduled task in the place of yours.
- It may not be a reviewer of the environment `content-release`. `scripts/make-signing-keys.sh --send release --run-as ACCOUNT` looks at both and refuses an account that may change settings.

**2. Shut the direct way to `main`.** `python -m provaforge.daily rule --make` in `pipeline/` does it with your own `gh`, in two calls, so that `main` never waits for a check that cannot come. Each asks for a yes on a terminal before it changes something, and on the branch of a run it refuses:

1. The first call makes the policy `only-adds.yml may start for a pull request` and reads it again from GitHub. It ends with exit status 3.
2. Close a pull request that you have opened and pushed yourself, and open it again. Take none to which somebody else has pushed: when you open it again, that counts as your push, and "A run without a person only adds" lets it through. After some minutes its list of checks has this check, green or red, and those of `ci`.
3. Start the workflow `image` by hand once (Actions, `image`, Run workflow) and see that it begins. The pull request shows nothing of the workflows that start by a push, by the clock or by hand.
4. The second call looks whether every check came to that pull request after the newest change of a policy, and only then makes the rule for `main`. A check from before, or one of `ci` that was started by hand, does not count.

What the policy allows: GitHub blocks the event `pull_request_target` in public repositories, because many workflows start the code of a stranger with it. Ours takes its program from `main`, starts nothing of the pull request, has no secret, and its token can only read. The policy is for this one file. The command changes and deletes no other policy. It names one that stops `only-adds` or `ci`, and one that lets only some accounts start them: your own pull request would not show that, and the rule would shut `main` for everybody else.

Settings, Actions, Policy insights lists what was stopped. To take the policy back: Settings, Actions, Policies, this policy, Disabled. When the rule for `main` is there, put that one to Disabled first.

By hand, when GitHub refuses the command: Settings, Actions, Policies. When one with this name is there and is not active, set it to Active and make no second one. Else a new policy. Enforcement status Active, target the one workflow `.github/workflows/only-adds.yml`, Restrict events with `pull_request_target` alone. **Never leave the target at all workflows:** every other workflow would stop. Then open a pull request again and see the check, and only then make the rule.

**When `main` is shut** because the rule is there and a check does not come: Settings, Rules, Rulesets, put the rule to Disabled. Then make the policy, or put right what the command names, open a pull request again and see the checks. Last, put the rule back to Active by hand. The command makes no second one beside it. Settings, Actions, Policy insights says why GitHub did not start a run.

The run looks whether the rule is there. Without it the run builds, pushes and opens its pull request as always, and leaves the merge to you. When a check does not come to its pull request, it merges nothing either, and its digest begins with that. When the policy was made after its pull request, nothing starts the check there again: the run closes that request and opens it again. The rule by hand: Settings, Rules, Rulesets: a rule for the default branch that wants a pull request, the green checks "A run without a person only adds" and those of `ci`, and **"Require branches to be up to date before merging"**. No bypass for anybody, and no force push. No approval is asked for, because nobody is awake. Without "up to date" a person can write their name into a test on `main` while the run changes the same test, and Git merges the two.

**3. Look at the list of merged pull requests once a week.** One that you do not remember is a question.

What this does not shut: when the run may write to branches, it can push to a branch of yours that has an open pull request. The check is red then. It is green again when you change the pull request yourself, so look at the commits before you do. And GitHub knows a check by its name, so a pull request that may hold a workflow could bring one with the same name. That is why the account of the run must not be able to change workflows.

None of this was tried on GitHub yet. The answers of GitHub were played by a stand-in. One thing GitHub has shown itself: at the first pull request with this workflow, on 2 January 2027, it ended the run before it began. The page about policies (<https://docs.github.com/en/rest/actions/policies>) does not say how the path of a workflow has to look. If ours is not the right form, the check does not come, and the second call makes no rule. Nobody has tried either whether a policy for one workflow leaves the others alone. GitHub writes "Use workflow file targeting to allow specific workflows" (<https://blog.github.com/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/>), so it should.

## 8. Operating a scanner

| Task | How |
| --- | --- |
| See what content is active | `provaset content status --state <dir>`. In the container: `docker compose exec scanner /usr/local/bin/provaset content status --state /data/state` |
| Pull now | `provaset content pull --source <url> --trust <dir> --state <dir>` |
| Read reports | `docker compose cp scanner:/data/reports ./reports`. One file per scan round |
| Container health | `docker inspect --format '{{.State.Health.Status}}' <container>`. Healthy means the state directory holds an active, verified content set. It does not prove that scans are running: read the log and the newest report for that |
| Keep reports from growing without bound | The scanner never deletes a report. Rotate or archive `/data/reports` yourself |
| Back up | The state directory (`state.json` and `sets/`). Losing it loses the rollback floor, and the scanner starts from zero at the next pull. Never edit files in it |
| Upgrade the scanner | Build or pull the new image and restart with the same volumes. Content that needs a newer engine is refused until then, with a clear message |
| Upgrade the web console | `scripts/update-console.sh`. It makes a backup, keeps a copy of the data, starts the new version and goes back by itself when that does not start. By hand: `provaset console backup`, which also works with the new program before it has changed anything, then the new image with the same directories. The new version brings the database to its schema at the first start and writes that into its log. From then on the old version refuses the database: section 8.1 is the way back. Machines, findings, exceptions, reports, plans, users, keys and sessions stay as they are, and so do the addresses of pages. Scans of before have no log, and "why not" has its answers after the next scan |
| Offline site | Copy a released content directory (`index.json`, `index.json.sig`, `detections/`, `intel/`, and with bundles `rows/`, `meta/` and `signals.json.gz`) to the site and use its path as `content.source`. Set `scan.strict: true` |

What to look at in every report before trusting it:

- `content.verified` is true and `content.stale` is false. Stale content means strict mode was forced.
- `content.detections_skipped` is empty, or every entry is one you know about.
- `targets[].error` is empty for every target. A target that could not be reached has no findings, and that is not the same as clean.
- `targets[].unknown` and each finding's `missing_facts`. An unknown fact is why a finding says `affected_exposure_unknown`. Fix the cause (credentials, permissions, an offline scan) to get a firm verdict.

### 8.1 Back to the version of before

An update that does not start goes back by itself. This is for one that runs, and that you do not want. The backup alone is not enough: the old program reads neither the new database nor the new detection content, so it gets a data directory of its own. Everything that happened since the update stays in the new one.

1. Find the backup from before the update, `scripts/restore-console.sh --list`, and the commit of the version that made it:

   ```sh
   tar -xzOf ~/provaset-data/backups/FILE provaset-console/about.txt
   ```

2. Type these lines in the project directory, with the two names:

   ```sh
   scripts/stop-console.sh
   mv ~/provaset-data ~/provaset-data-new
   git checkout COMMIT
   scripts/install.sh --yes --no-start
   scripts/restore-console.sh --master-key ~/provaset-data-new/console/master.key ~/provaset-data-new/backups/FILE
   ```

   `install.sh` builds the old program, which takes 3 to 15 minutes. Without git, go into the old project directory in the place of `git checkout`. When you have replaced the master key since the update, name the old one.

Users, machines, keys, findings and version data are then those of the backup. Scan again. Nights that `cron` runs go on with the old scripts.

To the new version again: `scripts/stop-console.sh`, move the directories back, `git switch main`, and `scripts/install.sh`. What happened in the old version stays behind then.

Tried on 2 January 2027 from engine 0.7.0 back to 0.4.0, on a Debian 13, without the scanner in the background. The last paragraph was not tried.
