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
- **A report begins with the things to fix**, not with the numbers of CVEs. One line is one update, one setting, or one package without an update yet. What is in something that is in use stands first. On a Debian 13 with 8,146 open flaws these are 23 lines. Something that lies in two directories is one line that names both.
- **"In use" says what a machine does with the thing that a flaw is in:** whether the part of the kernel is loaded or built in, whether a program of the package runs, on which port it listens, whether a job, a connection or a login starts it. What every account of the machine can start with more rights, or have the kernel load, has a state of its own and counts the same. "Not running when we looked" is said only with a proof, and it is never "not affected". No finding closes because of it, and every number stays as it was. What is not proven is "not known" and counts like something in use. An account that may not look into the processes of others gets that answer for most packages.
- **Each flaw on each machine has an answer to "Does it apply here?"**: Yes, Not checked, Only if, Protected, Not in use. Many flaws need a setting, a device or a program that a machine does not have, and the scan now reads it and says so with the value that it read: "Protected, `kernel.unprivileged_bpf_disabled 2`". Protected and Not in use are said only when the value was read in this scan, and somebody has tried on a real machine that it shuts the door. Every other doubt is Not checked or Only if. No answer closes a flaw or lowers its rating. It decides what stands first, and how severe an entry to fix is.
- **Steps that help before an update is there** stand below an entry: "kernel.unprivileged_userns_clone=0 shuts out 50".
- **The history of a machine says when a setting changed** that flaws take, from what to what.
- **The console keeps what runs on a machine and what is installed there**, with versions, and what changed since the scan before. Pages and the API can show it (`/api/v1/to-fix`, `/api/v1/machines/{id}/contents`). Before the first scan with this version everything is "not known".
- **A report has the version 1.5**, and the content has two new kinds of files: one about the parts of the kernel, 0.3 MB, and one for each release about what its flaws take, 0.1 MB (index version 1.6). Content without them works: the flaws are then "Not checked" or "Only if". Debian 13 is the first release that has the second one.
- **A scan sends more short commands** to a machine: 79 in place of 63 to a small one, and about 50 more for what runs, for what starts programs and for the parts of the kernel. On a Debian 13 with 364 packages and a kernel with open flaws that was 323 commands and 3.9 MB for the whole scan.
- **The database** gets the migrations 10 to 12. The numbers 2 to 9 are kept for work that is not in this version yet, and are taken when they come. It grows by about 8 in 100.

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
