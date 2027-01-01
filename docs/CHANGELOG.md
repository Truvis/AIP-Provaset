# What changes from version to version

## Engine 0.5.0, not released yet

- **Update the scanner before the content.** The content names bundles for the console and has version rows about devices, Windows, programs and libraries. Engine 0.4.0 does not read such an index. It says so and keeps the content that it has.
- **`scripts/get-version-data.sh` gets every kind of version data**: programs and libraries, Windows and the products of Microsoft, network devices and virtualisation, beside the packages of Linux distributions. The first run takes one to two hours, so start it in the evening. `--for "linux"` gets what it got before. Machines will show findings about programs that no distribution has packaged, such as Tomcat or Jenkins from an archive.
- **What is missing says so.** When the content has no data of a kind, the report and the page of each machine that needs it say so, and the machine does not count as fully checked. After the update, and before the next run of the script, that is every Linux machine: nobody has looked for programs outside of packages there.
- **A list that changed too much is held back alone.** Before, the whole run was.
- **`scripts/scan-recorded.sh`** judges a Windows machine from a recorded file (`docs/WINDOWS_TESTING.md` section 0).
- **Everything of 0.4.0 is in it**, with the same words. A machine that was upgraded from Debian 9, 10 or 11 gets answers about the packages and the kernel that it kept, from the data of Extended LTS. Version 0.4.0 called them "not checked".
- **openSUSE Leap and SLES after an upgrade:** the kernel that still runs is judged by the data of its own release. The number of findings can fall by thousands until the restart.
- **RHEL on an older minor release:** a few more flaws are "version unknown", where Red Hat says "never affected" for the whole release and has a repair for a later minor one.
- **The title of a finding about a device without support** is the same for every model, "This device gets no security fixes any more". The model stands in the finding.
- **A scan sends more short commands** to a machine: 79 in place of 63 to a small one.
- **Real tests.** For some flaws the scanner can now try whether the door is open that an attacker needs: whether an account gets a network of its own, whether a Redis answers without a password, whether a web server offers HTTP/2. It asks as any ordinary program does, and attacks nothing. An open door can make "only if" a "yes". A shut one is shown with the finding and changes nothing else. `docs/REAL_TESTS.md` says what is asked and how to switch it off, for all or for one machine. Questions with unusual input are off until you switch them on. Scans send a few more connections and commands: at most 5 and 30 for a machine.
- **Checks that are built every day.** A run without a person can build checks for flaws that are attacked, prove them in a lab and publish them. They can bring a finding, and they can never say "not affected", "Protected" or "Not in use", nor change what another check says. Each of them is marked "Made automatically, not reviewed", its links are only text, and no page offers a setting that it names. **It is off until you switch it on:** `docs/RUNBOOK.md` section 7.3 has the four steps, and `scripts/take-daily-checks.sh` lets a console take them. A scanner of version 0.4.0 does not see them.
- **Ubuntu 16.04 and older with a newer kernel** (`linux-hwe`, `linux-aws-hwe`, `linux-gcp`, `linux-azure`, `linux-oracle`) get answers about that kernel. Until now they were called a kernel of another release.
- **For programs that read the reports:** version 1.6 has `tried` in findings and targets, `content.tests`, and the basis `tried_open`.
- **No check can ask for a file that is there to hold secrets**, such as `/etc/ipsec.secrets`, `/etc/ppp/chap-secrets`, or the folder of WireGuard. A check of your own that does is not loaded any more.
- **The database** gets the migration 10. The numbers 2 to 9 are kept for work that is not in this version yet, and are taken when they come.

## Scripts, 1 January 2027

- **Nobody has to build Provaset any more.** GitHub builds both images from the branch `main` and publishes them as `ghcr.io/truvis/provaset`. `scripts/install.sh` and `scripts/update-console.sh` fetch them when they come from exactly the source code of your checkout. When there are none, when GitHub does not answer, or with `--build`, they are built on your machine as before.
- **An open console comes back after a restart of the machine.** Before, a console that was opened with `--open` often stayed off: Docker opened the port before the network had given the machine its address, and did not try again. `start-console.sh` now writes `/etc/sysctl.d/60-provaset-console.conf` (`net.ipv4.ip_nonlocal_bind = 1`), and `--close` takes the file away. Was your console opened before this? Run `scripts/start-console.sh` once.
- **Debian 13** is a tested system for the machine that Provaset runs on.

## Content and pipeline, 26 December 2026

**New version data can be released.** One person's look at the summary of its changes is enough. Until now only a development key signed version data. `docs/RUNBOOK.md` section 3.6 has the steps.

- **For scanners that pull from GitHub:** the address ends in `/content-live/content` and no longer in `/main/content`. The default branch does not hold the files of version data. A scanner with the old address still gets the detections, and says for every system that there is no version data.
- **What stops a batch:** each kind of change that could hide a flaw has a limit of its own, mostly 20 rows for a system, and the page shows what is usual beside each number. A new fix in a version that the package already had counts as such a change. A first batch shows the size of each list beside the expected one. `docs/RUNBOOK.md` section 3.4 has the limits.
- **An approval holds for the next release only.** A release that leaves the approved batch out (`skip_version_data`, `drop_bundles`) uses the approval up.
- **The signing step takes less on trust:** the next version number and no other, a known engine version, 14 days at most (`--valid-days`), an index that fits its schema, and no index without the batch that a person has approved for it (`--skip-version-data`). Who signs by hand with other values has to name them.
- **`provaset content status` names the lines of a file that the scanner cannot use.** `deliver` and the release refuse such a file.
- **Line ends:** `.gitattributes` keeps git from changing files below `content/`. A checkout on Windows from before that keeps its changed files until they are checked out again. `provaforge approve` works there all the same.
- **For people who release:** `provaforge release` has no `--batch-approved-by` and no `--batch-report` any more, and `make content-release-dev` no `APPROVED_BY` and no `BATCH_REPORT`. A person approves with `make approve-batch` in a lab and with `make approve-version-data` for a release. `make content-release-dev BATCH=dist/bundles` takes a batch.
- **For a lab with version data that was signed with a name before:** the approval file is missing there, so the next release is refused. Run `make clean` and start again, or make the bundles again and approve them.
- **Nothing changes for `scripts/get-version-data.sh`.** Its data is still for tests, and reports still say "no one approved the batch".
- **A batch holds every kind of version data:** the rows about Windows, devices, programs and libraries and the lists about attacks stand in the same report, under the same approval. What could hide a flaw there is a row that holds for fewer versions, and a line about attacks that says less. The links to threat reports are no part of a batch: a person reviews them like a detection.

## Engine 0.4.0, 26 December 2026

### What changes for you after this update

**Ubuntu machines without a subscription show more findings. These are not new flaws.** Ubuntu gives some fixes to subscribers of Ubuntu Pro and not to everybody. Later, everybody can get another update of the same program, for another flaw. That update has a higher number and does not contain the earlier fix. Provaset compared the numbers and said "not affected". Now it says what is true: the fix is only in Ubuntu Pro. On an Ubuntu 22.04 with every update installed that is up to 129 flaws in 20 packages, and 0 when none of these packages is there. The flaws were on the machine before. Nothing was attacked, and no update went wrong.

You can attach the machine to Ubuntu Pro and update it, move to a newer release, remove the program, or accept the risk with a reason and an end date.

**Other things that look different:**

- **An old kernel after an upgrade,** also from one minor release of Red Hat to the next. Until the machine is started again, the kernel of the older release runs, and it is judged by the data of that release. The number of findings of such a machine can go up or down. The sentence "a kernel with the fix is installed and waits for a restart" stands only where a restart ends the finding.
- **Debian 12 with the kernel 6.12.** Its open flaws are listed now. They were only counted before.
- **More is called "not checked", with the reason:** programs that the new release does not have, such as `php7.4` on Debian 12, programs that are installed as snaps, and the kernel of Alpine.
- **Containers** that were not seen before are counted. A machine with containers never gets the mark of one where nothing is open.
- **"No security fixes for everybody"** stands where "no security fixes" stood. Several distributions go on with fixes for customers.
- **Some findings close** without an update, because better data shows that the installed version has the fix: `tomcat9` and `valkey` on Ubuntu 24.04, `containerd` and `pip` on 22.04.
- **RHEL 9 with the realtime kernel** can show up to 1,700 more open flaws of the kernel. They were there before and were called "not affected".
- **More packages that an upgrade left behind** are named: on Ubuntu, on Alpine and after an update of RHEL to the next minor release. Some have findings now, others are "version unknown" with the reason. On a RHEL host that stays on an older minor release a few answers change from "not affected" to "version unknown".
- **Podman without root:** every container is counted once and not twice. A browser is no longer taken for a sign that containers can run.
- **On machines with OpenSSH 9.8 or later** the settings of nginx, Apache and Tomcat are read, which were "unknown" before because of the login of the scan itself.
- **A kernel from Debian's backports that waits for a restart:** the finding says that the restart ends it.

**The console:**

- **A page that somebody else has changed meanwhile.** You keep what you changed, and what others changed stays. When both changed the same field, nothing is saved and the page asks.
- **A wrong clock of the server** is said on every page. Schedules are planned again when it is right, and nothing is deleted for its age before the clock has run evenly for three days. That is so after every update of the console too, so old reports go a few days later than before.
- **Settings, Detection content** names the files that could not be used, and why. A file that failed once is taken when it comes.
- **A full disk:** who is signed in and programs with a token can go on reading. `/healthz` answers 503 then, which it did not before. A monitor that asks for it raises the alarm.
- **Open findings are counted without those under an exception** in the list of detections, as everywhere else.
- **The finding about a release without support** has the same title for every system, "This release gets no security fixes for everybody any more". The day is in the finding.

**The file for support** (`scripts/collect-results.sh`) has no values of settings any more. A file that you made with an earlier version can hold passwords from the settings of nginx or sshd. Delete it where you do not need it.

**`prepare-target.sh --user NAME`** names the account in the line that takes everything back. Before, the name was missing. When you used that line, look whether the account is still on the machine: `sudo sh prepare-target.sh --undo --user NAME` removes it.

### Before you update

- **Update the scanner before the content.** Version rows of Ubuntu have the format 1.2, and an engine before 0.4.0 refuses such content. It says so and keeps the content that it has.
- **A console from a development build** of before this version has another database. The program refuses it and says so. Start with a new one.

### For programs that read the reports and the API

- `affected[].installed_is_higher` in the report of a scan: the installed version is above the first one with the fix, and does not have it.
- `kernel.installed`, `kernel.live_patches` and `snaps` in the facts.
- `kernel.installed[].source` in the facts: the source package of each installed kernel.
- `provaset facts --without-values` leaves the values of settings out. The scripts for support use it.
- The sentences in `incomplete` say "version data" where they said "row data".
- A wrong kind of a false alarm in the API is refused with the list of the kinds that there are.
- `containers` of a machine is `{"count": 0, "engines": []}` when a scan has looked and found none, and `null` when nobody looked.
- The kinds `newer_version` and `live_patch` of a fix in the API, and five more columns in the table of the coverage report and two in the export of the machines.
