# What changes from version to version

## After the first day of the daily run in the cloud, 2 January 2027

The run worked on six flaws and built nothing. Nothing of this changes what a check has to prove. For those who run it:

- **A reading with many claims is not thrown away any more.** 100 different ones count, readers know the number, and above it only versions of systems without version data and remarks are left out, each with its name. A condition is never cut.
- **"Install the update" costs a page of a maker nothing.** Before, a reader took it for an order to himself, and eight pages counted for nothing. A page that tells its reader what to write is still no source.
- **The change in the source that ended a flaw is a page now.** For CVE-2024-38474 and CVE-2024-38475 it says which lines `RewriteRule` are open. `provaforge research` fetches it with git. `--no-repairs` leaves it out.
- **A check can look at one word of a line**, and at the place where the line stands: the second word of `RewriteRule` begins with a variable, in a line that counts for the whole server.
- **A day begins with what can be built:** the lab can start the program, and the record of the flaw speaks of something besides the version. Devices take no place. A test is offered only when the scanner finds its flaw.
- **What was put off comes back when what it needed is there**, also for a product of the scanner, a release of the lab and for what the readers lacked. Lines of the ledger have a new field `rules` for that.
- **Answers of readers from before are too old.** Their form has changed. `--older-rules` still takes them for judging the engine.

## The lab takes older machines, and a test can say less, 2 January 2027

What the first daily run in the cloud was stopped by:

- **The lab starts Debian 11 and 10**, as they were on one past day, with digests. Apache 2.4.48-3.1+deb11u1 for CVE-2021-40438 installs there, and 11 of 17 states are proven where none was. A build that was in no release gets the libraries of its own day: 2.4.49-4 for CVE-2021-41773 runs on Debian 12.
- **A build that has the repair is not taken for a flawed one.** The row of a distribution can end later than the repair. The lab asks the makers' versions and the change log of Debian too.
- **Checks have rows for Debian 9, 10 and 11 again**, from Extended LTS, where the version data comes from as well. "This release never had the flaw" gives no row.
- **nginx of Debian is made for each flaw** like Apache, with the last build before the repair and the first one with it.
- **A kernel is taken only when it was signed.** 6.1.8-1+sh4 was made for another processor, and stopped CVE-2023-0386.
- **A real test can be made that says only "open" or "not checked"** (`shut_when` left out). For doors that have more addresses than somebody can try, a 404 says nothing.
- **"Shut" is not said while another port was not asked.** On a machine with two servers of one kind, such as a Redis with a login and one without, a real test asked the first and called the door shut. Now it says "not checked" and names the other port.
- **The test for JSON:API of Drupal** (CVE-2026-154269) is there again in this form, proven on eleven machines. It asks at three addresses, one of them by its head alone, and is never wrong about the open machines that it does not see.
- **A test for a program without a package can be proven.** `python -m provaforge.programs flaws` makes the version data for its flaws by the code of a release, and `prove.py --rows` gives it to the scanner. When the scanner knows no such program, the first command says so before anybody builds a machine.

A scanner from before this leaves a test without `shut_when` out and names it. It uses all others.

## After a second look at the daily checks, 2 January 2027

What a check that no person has read may do, and what the console counts because of it:

- **It takes no finding over that could only not be looked at.** When a line of the version data got lost, such a check could put its own rating, version and date in the place of those of the maker, and the flaw was closed when the check went.
- **It makes no answer less urgent.** "Not checked" stays when it read a setting that looks shut. "Only if" from such a check is for flaws that nobody else has found.
- **It rates what nobody has rated**, when it says high or critical, and the line says "Not reviewed".
- **False alarms stand behind the others of their severity**, on the dashboard, in the lists, in reports and in `to_fix`.
- **What was not repaired is not "fixed".** A finding that ends because the content says something else now is "Ruled out" (`ruled_out` in the API), for version data too. It is in no proof of fixes, in no list of fixed things and in no number of them, it keeps no due date, it finishes no task, and nothing of it is "open again" later. Numbers of days before this update stay as they were. The history of a machine says "Not looked for any more" when a check was taken back, without a tick and without a link to a page that is gone.
- **A risk that was accepted for such an alarm** ends when somebody else finds the flaw too (`confirmed`).
- **Numbers say how many of them nobody has reviewed:** "Five steps close 2 CVEs that apply here, 2 of them not reviewed".
- **The evidence for a finding** says who rates it and who names the version. It put the words of a check into the mouth of the vendor.
- **A real test that no person has read** has no sentence of its own any more when the door was shut. The engine says what was asked and what came back.
- **A key that was taken out counts for nothing** from the next start on. Before, the checks stayed until the first source had answered.

And beside that:

- **"None is critical" is said only when everything is rated.** Else the report says how many are not.
- **"Used in attacks" with one of CISA's two lists** has the number that is known, and "or more". Before it said "not known" above lines with the mark.
- **"Update now" says what it did to the daily checks**, and `scripts/take-daily-checks.sh` waits for them and says how many are in use, or why none came.
- **The pages about the checks are quick again** with many findings: they read the open findings once, and not once for each product.
- **The database gets migration 0015.** It marks findings of such checks that a console of before had without a mark.

## After the first try of the README, 2 January 2027

- **`scripts/start-console.sh --open` finds the address itself:** the one that you have typed for SSH, or the only one. At the screen of a machine with several addresses it asks. `--open ADDRESS` works as before.
- **Severities after a run for one distribution.** `scripts/get-version-data.sh --for debian` and then the run for everything left each flaw "Not rated", for up to a week. The other way round, a run for Debian alone took the severities of Red Hat away. Now the list with the severities wins, and the other one adds the titles that are missing. Was this your order? Run `scripts/get-version-data.sh` once.
- **A machine without a name** is called by its whole address. Before, pages said "Run this on 10".

## Scripts, 1 January 2027

- **Nobody has to build Provaset any more.** GitHub builds both images from the branch `main` and publishes them as `ghcr.io/truvis/provaset`. `scripts/install.sh` and `scripts/update-console.sh` fetch them when they come from exactly the source code of your checkout. When there are none, when GitHub does not answer, or with `--build`, they are built on your machine as before.
- **An open console comes back after a restart of the machine.** Before, a console that was opened with `--open` often stayed off: Docker opened the port before the network had given the machine its address, and did not try again. `start-console.sh` now writes `/etc/sysctl.d/60-provaset-console.conf` (`net.ipv4.ip_nonlocal_bind = 1`), and `--close` takes the file away. Was your console opened before this? Run `scripts/start-console.sh` once.
- **Debian 13** is a tested system for the machine that Provaset runs on.

## Engine 0.7.0, not released yet

Everything that stands under 0.6.0 below holds here too.

### What is new

- **A new kernel of Debian 13 does not lose the answers any more.** Every run of `scripts/get-version-data.sh`, and the daily run on GitHub, carries what was read about the last kernel to the new one, where the code around the flaw and the place that asks for its condition are the same. 6.12.123-1 and 6.12.124-1 are in. Code carried 231 of 338 answers to 6.12.124-1, and the others were read again. A small server with 6.12.124-1 and 1,023 findings has 32 Yes, 221 Not checked, 334 Only if, 39 Protected and 397 Not in use now. Without any of this, a machine with that kernel had 602 of 748 "Not checked". What nobody has read for a later kernel says "Read for 6.12.124-1 (there: Protected), not for 6.12.125-1" under "Not checked".
- **An answer about the kernel holds for the kernel that was read, and not for its version alone.** The cloud kernel and the real-time kernel of Debian have the same version as the usual one and other settings. So has a kernel that somebody built. Their read flaws are "Not checked" now, with the reason "Read for another kind of the kernel 6.12.124-1 (there: Protected)". Before, they got the answers of the usual kernel. A kernel that does not say which build it is gets none.
- **A new kernel of Debian 13 is called "Not built into this kernel" only after its build rules were compared.** Until the next run of the version data such a part is "Not checked".
- **27 flaws of the kernel have more ways in than was written down before**, for 6.12.122-1 too. Two readers found ways that were left out: TLS of the kernel that a bond has loaded already, FUSE through `fusermount3` when user namespaces are off, packets of a virtual machine, folders of the host (virtiofs), a VRF, the load balancer of the kernel, a strange disk with options of its own. Each way was tried in the lab. A flaw can go from "Protected" to "Yes" because of it. Nine others are less urgent: for seven the code is not in this kernel, never runs, or is repaired already.
- **A flaw of `perf` or `bpftool` is not "Not built into this kernel" any more** on a machine where the program is installed.
- **Every door of the kernel can be tried again on a new build** with `lab/conditions/`, on a virtual machine and in five minutes on GitHub. 6.12.122-1 and 6.12.124-1 gave the same answer to each of 568 questions in 142 states.
- **The daily run can read the flaws that a new kernel leaves open**, twelve a day, with two readers for each. What both confirm goes into a pull request that no program merges: the owner of the repository looks at it. Its text comes from the file and not from what the run remembers, and a gate of the kernel that the run has read stands first. `docs/AUTHORING.md` section 9.1 has the rules, and nothing of it is switched on by this update.

### Before you update

- **Update the scanner before the content.** New version data for Debian 13 says which builds of the kernel were read, and asks for engine 0.7.0. An older scanner says "the index needs engine 0.7.0, this is 0.6.0", or its own number, and keeps the content that it has, which gets old. In the console it stands under Settings, Detection content: "The newest content needs a newer version of Provaset". Version data without that file goes on coming to engine 0.6.0.
- **Then take new version data once:** `scripts/get-version-data.sh`, or with `--for debian` in some minutes. The version data of before does not say which kind of the kernel was read, so until then every flaw of the kernel that was read is "Not checked". `scripts/update-console.sh` and `scripts/update-content.sh` say so at their end as long as it is missing.

### For programs that read the reports and the API

- **Reports have the version 1.7.** The kernel of an inventory has `tree_version`, `not_compared` and `settings`, `how` of a use can be `new_build`, and `automatic` of a finding can have `rates`.

## Engine 0.6.0, not released yet

This is version 2 of the console. Everything that stands under 0.4.0 below holds here too.

### What is new

- **Five areas** in the place of many pages: Dashboard, Machines, Vulnerabilities, Scans and Reports, with everything else under Settings. The addresses of before lead to the new pages.
- **Vulnerabilities is a list of things to fix.** One line is one update, one setting or one package without an update, with the machines that have it and the answer whether it applies there. Its page has the steps in their order, with what has to restart, and then every CVE behind it.
- **Work on the page of the thing itself:** who takes care of it, until when, and comments with mentions. Only a scan calls it fixed. Two new roles: contributors work on what their teams have, auditors read everything and the audit log.
- **Logs:** what each scan did on each machine, and the page "Why does this machine not have it" with ten fixed answers. Five of them say that nobody knows.
- **Attacks:** what public sources say about each flaw. Links to threat reports stand only where a report proves an attack through exactly this flaw. No page says "not exploited".
- **Reports** that you put together yourself, as Word, slides and Markdown too, with a basket, and a short report about one flaw.
- **One report for each owner** makes one more about the machines without an owner. Before, these were in no report. An admin chooses the paper of all reports, A4 or Letter, and a program that names a paper itself still gets it.
- **The list of machines as a file** has the account of the login for operators and admins alone. Viewers get the address without it.
- **Which service has to restart** after an update, when a scan saw it run, and what listens and runs on a machine with the findings of its packages.
- **What a scan changed:** the machines that could not be read and had something exposed before, filters and an export of the machines of a scan, and for each detection the machines with another answer and how long it took.
- **Scans on one page:** what runs on top, then plans and what is done. One form scans now, once at a later time, or again and again. It starts with the gentle speed, which rests longer after each command over SSH. One machine can be taken out of a scan that runs. Times are those of the browser, on every page that shows a scan.
- **Fixed is what somebody has repaired.** When only the content says that a machine does not have a flaw any more, the scan calls it "Ruled out". An update that is installed counts as fixed although another flaw of the same program still waits for its maker.
- **For scripts that use the API:** a scan and a schedule have `care`, a schedule can have the cadence `once`, a scan has `things` with what is new and fixed, `GET /scans/{id}/news` lists them, and `POST /scans/{id}/targets/{n}/cancel` takes one machine out. `machines_compared` of a scan says on how many machines somebody has looked: without one, the zeros in `things` mean nothing. `ruled_out` stands beside `new` and `fixed`. `GET /scans?not_all=true` lists the scans that did not read every machine.
- **Evidence as a file** for a finding: what was read, the rule, the sources with their digests, the day and the content.
- **For the audit** a choice of the quarter, with machines and findings month by month. All four figures of the management say what they were 30 days ago. The one about late findings begins with the first day after this update.
- **A search of a network names what it finds** also on a machine that was set up with `scripts/install.sh`. The rules for that were missing there. Run `scripts/update-content.sh` once.
- **Discovery** leaves addresses out from now on. **An import** reads the importance and the internet. **The account and the port** of a machine can be changed.
- **Colours,** light and dark, for each person and for the organisation, and a screen for the wall.

### Windows, devices and programs

- **`scripts/get-version-data.sh` gets every kind of version data**: programs and libraries, Windows and the products of Microsoft, network devices and virtualisation, beside the packages of Linux distributions. The first run has two parts: the Linux machines can be scanned after 5 to 30 minutes, and the rest takes one to two hours. It says each minute which maker is asked and how many notices are left. `--for "linux"` gets what it got before. Machines will show findings about programs that no distribution has packaged, such as Tomcat or Jenkins from an archive.
- **What is missing says so.** When the content has no data of a kind, the report and the page of each machine that needs it say so, and the machine does not count as fully checked. After the update, and before the next run of the script, that is every Linux machine: nobody has looked for programs outside of packages there.
- **A list that changed too much is held back alone.** Before, the whole run was.
- **`scripts/scan-recorded.sh`** judges a Windows machine from a recorded file (`docs/WINDOWS_TESTING.md` section 0).
- **A Windows machine over the network, for the first time.** A scanner on Linux reads it over SSH. One script prepares the machine, checks it and takes everything back ([WINDOWS_SSH.md](WINDOWS_SSH.md)). On the command line: `ssh+windows://provaset@ADDRESS`, or `scripts/scan-ssh.sh --windows ADDRESS`. In the console: "Windows, over SSH" in the first step of "Add a machine". It has run on throwaway machines with Windows Server 2022, Windows Server 2025 and Windows 11, and on none that people use. When you tried the script of an earlier build: take that set-up back with its own `-Undo`, and set the machine up again with the new one. The scanner does not take the answers of the old one.
- **Old flaws of programs that are up to date are decided where somebody has named the repair:** of Edge, WinRAR, Notepad++, Serv-U, Chrome and .NET nearly all. Where nobody has, they stay "version unknown", also when the newest version is far above the last affected one. 7-Zip 26.07 still does what CVE-2018-10172 says about 18.01 (`docs/REVIEW.md`).
- **The batch on GitHub has the same four kinds of version data** as the one that the script makes. The approval compares files about Windows, devices and programs by what a machine is told, and stops at ten flaws of one file.
- **Everything of 0.4.0 is in it**, with the same words. A machine that was upgraded from Debian 9, 10 or 11 gets answers about the packages and the kernel that it kept, from the data of Extended LTS. Version 0.4.0 called them "not checked".
- **openSUSE Leap and SLES after an upgrade:** the kernel that still runs is judged by the data of its own release. The number of findings can fall by thousands until the restart.
- **RHEL on an older minor release:** a few more flaws are "version unknown", where Red Hat says "never affected" for the whole release and has a repair for a later minor one.
- **Ubuntu 16.04 and older with a newer kernel** (`linux-hwe`, `linux-aws-hwe`, `linux-gcp`, `linux-azure`, `linux-oracle`) get answers about that kernel. Until now they were called a kernel of another release.
- **The title of a finding about a device without support** is the same for every model, "This device gets no security fixes any more". The model stands in the finding.
- **A report begins with the things to fix**, not with the numbers of CVEs. One line is one update, one setting, or one package without an update yet. What is in something that is in use stands first. On a Debian 13 with 8,146 open flaws these are 23 lines. Something that lies in two directories is one line that names both.
- **"In use" says what a machine does with the thing that a flaw is in:** whether the part of the kernel is loaded or built in, whether a program of the package runs, on which port it listens, whether a job, a connection or a login starts it. What every account of the machine can start with more rights, or have the kernel load, has a state of its own and counts the same. "Not running when we looked" is said only with a proof, and it is never "not affected". No finding closes because of it, and every number stays as it was. What is not proven is "not known" and counts like something in use. An account that may not look into the processes of others gets that answer for most packages.
- **Each flaw on each machine has an answer to "Does it apply here?"**: Yes, Not checked, Only if, Protected, Not in use. Many flaws need a setting, a device or a program that a machine does not have, and the scan now reads it and says so with the value that it read: "Protected, `kernel.unprivileged_bpf_disabled 2`". Protected and Not in use are said only when the value was read in this scan, and somebody has tried on a real machine that it shuts the door. Every other doubt is Not checked or Only if. No answer closes a flaw or lowers its rating. It decides what stands first, and how severe an entry to fix is.
- **Real tests.** For some flaws the scanner can now try whether the door is open that an attacker needs: whether an account gets a network of its own, whether a Redis answers without a password, whether a web server offers HTTP/2. It asks as any ordinary program does, and attacks nothing. An open door can make "only if" a "yes". A shut one is shown with the finding and changes nothing else. `docs/REAL_TESTS.md` says what is asked and how to switch it off, for all or for one machine. Questions with unusual input are off until you switch them on. Scans send a few more connections and commands: at most 5 and 30 for a machine. **Until somebody switches the part on that may only add, there is no test:** no person has read one yet, and tests without a reader come in that part alone. It is off, and `docs/RUNBOOK.md` section 7.3 switches it on. Settings, Detection content says how many there are: "On, 12 tests", or "None in this content yet".
- **A door that was open stays open until a scan has asked again.** When a limit, the time or the network keeps the answer of a real test away, the last one counts, with its time. Before, a second "Scan now" soon after the first made "Not checked" out of a proven "Yes". One port of an address gets at most 5 questions without a login in ten minutes, and the whole address 10.
- **Every affected package of a flaw has an answer of its own**, and the most urgent one counts. Behind "Only if" stands what would have to be so, and what was read: "LoginGraceTime is not 0 for every ssh server (read: LoginGraceTime 0)".
- **A machine whose time ends keeps its list of packages.** Everything that the versions say counts, and what was not read is "not known". Before, a slow machine failed as a whole.
- **Checks that are built every day.** A run without a person can build checks for flaws that are attacked, prove them in a lab and publish them. They can bring a finding, and they can never say "not affected", "Protected" or "Not in use", nor change what another check says. Each title begins with "Not reviewed", its links and commands stand on its own page alone, and its claim that a flaw is used in attacks does not count. A line of a list whose severity or answer comes from such checks alone says "Not reviewed" too. Where one has read a setting that looks shut, and nobody else has found the flaw, the answer is "Only if", with what would have to be so and what was read. **It is off until you switch it on:** `docs/RUNBOOK.md` section 7.3 has the four steps, and `scripts/take-daily-checks.sh` lets a console take them. A scanner of version 0.4.0 does not see them.
- **Checks that no person has read** get at most 400 commands and three minutes of a machine, and may ask for a closed list of files only. Trouble with them costs them and nothing else.
- **Steps that help before an update is there** stand below an entry: "kernel.unprivileged_userns_clone=0 shuts out 8".
- **The page of a scan names the version that ends all flaws of an entry**, the same one as the list. Before, it named the one that ends the worst flaw.
- **The history of a machine says when a setting changed** that flaws take, from what to what.
- **The pages show it.** The page of a vulnerability has every condition with what was read, the setting that has to stay until the update is in, and the steps that help until then. The page of a machine lists what is open there, with the number of flaws that need it. A scan of before this version has not asked, so most flaws are "Not checked" until the next one.
- **The first page of an approval** names how many flaws a batch can call "Protected" or "Not in use" that it could not before, with the conditions behind them.
- **The console keeps what runs on a machine and what is installed there**, with versions, and what changed since the scan before. Pages and the API can show it (`/api/v1/to-fix`, `/api/v1/machines/{id}/contents`). Before the first scan with this version everything is "not known".
- **A report has the version 1.6**, and the content has two new kinds of files: one about the parts of the kernel, 0.3 MB, and one for each release about what its flaws take, 0.1 MB (index version 1.6). Content without them works: the flaws are then "Not checked" or "Only if". Debian 13 is the first release that has the second one.
- **A scan sends more short commands** to a machine, for what runs, for what starts programs, for the parts of the kernel and for the conditions of flaws. A small Debian 12 with six servers gets 156 in the place of 90, which take 1.0 second of its processor in the place of 0.5, and a scan takes 4 to 5 seconds in the place of 2. `docs/LIMITS.md` section 7.4d has more numbers.
- **The database** gets the migrations 8 and 11 to 14. It grows by about 8 in 100.

### What changes for you after this update

- **Nothing starts by itself before the detection content is there.** After an update, or on a console that has lost its content, an overdue schedule started in the seconds before the content was loaded, its scan failed, and a message went out. Version 0.4.0 has this fault too. The run waits now. When the content cannot be got, one message says that it waits and why.
- **Two people on one page.** This holds for tasks, teams, messages, own reports, the look, brands, templates and planned reports too. You keep what you changed, and what others changed stays. When both changed the same, nothing is saved and the page asks. A template, a planned report and the end of an exception are asked about as a whole.
- **A wrong clock of the server** is said on the first page of every report and on the screen for the wall too. The activity says how many events have a time that is still to come. A message, a log that writes everything down, and a visit do not wait for a day that a wrong clock has chosen.
- **A support bundle** from the page of a log has no values of settings, only which settings there are. Words such as on and off stay.
- **An export of the audit log** without an end has the entries of a clock that ran ahead too.
- **No check can ask for a file that is there to hold secrets**, such as `/etc/ipsec.secrets`, `/etc/ppp/chap-secrets`, or the folder of WireGuard. A check of your own that does is not loaded any more.

### Before you update

- **Update the scanner before the content.** An index with links to threat reports or with lists about attacks has the format 1.3, one with version rows about devices, Windows, programs and libraries the format 1.4, one with the parts of the kernel the format 1.5, and one with what flaws take the format 1.6. The last one needs engine 0.6.0, and the others 0.5.0. An engine 0.4.0 says "the index needs engine 0.6.0, this is 0.4.0" and keeps the content that it has, which gets old. **A console that was installed from the branch `main` before this version calls itself 0.5.0** and says the same: update it with `scripts/update-console.sh` first. The ones of before 2 January 2027 would take such an index for a broken one. Content for 0.4.0 goes on working here.
- **The database of version 1** is brought to the new version at the first start (migrations 2 to 8 and 10 to 14, 9 is free). Machines, findings, exceptions, reports, plans, users and keys stay. From then on version 1 refuses it, so the way back is the backup that `scripts/update-console.sh` makes.
- **A database from a development build** is refused when it is from before version 1, as by 0.4.0. One of a build of 0.5.0 from before this release can be refused too, because its migrations got other numbers since. Then start with a new one, or with the backup of version 1.

### For programs that read the reports and the API

- `threat_reports` and `attacks` of a finding, and bundles of the kinds `intel` and `attacks` in a report of the version 1.2. `unless`, `not_compared`, `device` and `parts` came with 1.3. Version 1.4 has `to_fix`, `in_use` and `inventory`. Version 1.5 has `applies` of a finding, `conditions` of a target, and `shut_by` of a thing to fix. Version 1.6 has `tried` of a finding and of a target, `content.tests`, `automatic` and `content.added`, the basis `tried_open`, `kept` of a test whose last answer still counts, and `value` of a condition that a test went through. Reports of every version before stay valid.
- `unread_rating` of a thing to fix, of a line of `/api/v1/scans/{id}/news` and of a package of a machine says that its severity or its answer comes from checks alone that no person has read, and `unread` of such a line that only those name its version. `applies.unread` and `automatic.denied` of a finding are new, and so is `unread` of an answer of `provaset why`.
- `left_counts` of a thing to fix has the answers of the flaws that its update does not end, and `first_left` and `first_not_checked` of `/api/v1/home` the same for the first line of the page. `users` of a thing to fix has `kind`.
- `uncovered`, `old_code`, `read_less` and `content_files` of the answer on a start page say what was checked in part. 0 everywhere is what "clean" needs.
- `clock` of the state and of a report says that the clock of the server does not fit what is stored. `later` of the activity counts the events that are still to come.
- `subscription` in the answer of "why": only the customers of that subscription get the fix.
- `attacks` and `restart` of an update, `attacks` of a task. `GET /api/v1/machines/{id}/services`, `/api/v1/detections/{id}/last-scan` and `/api/v1/findings/{id}/evidence` are new. The machines of a scan have filters, and `used_in_attacks` and `exposed_before` are missing where nobody has measured them.
- `closed_before` ends a period of closed findings, `in_task` asks for findings in an open task, `scan` for the logs of one scan.
- A change through the API carries no digests, so the last one wins there.
- `GET /api/v1/scans/{id}/report` needs the role `operator`. Before, every role got it, with the names of files and settings that the log of the same scan keeps from a viewer. Give a token that fetches it this role.
- The `id` of a machine in the targets of a scan is missing when the machine was deleted. Its name stays.
- `skip_reason` of a schedule says what was: "All scans were stopped." and no longer the whole sentence of a stop that can be over.
- `care` of an update says on how many of the machines of the list an open task takes care of it. `paused` of the state counts the machines that nobody scans: they are not in `machines` and not in `not_checked`. `proven` of a version of the content counts findings that were known before and that it has proven.
- `attacks_missing` stands beside every number about attacks, in reports too. When it is set, a zero means "not known".
- The days that are left and the days that a date is over are days of the calendar in the lists of reports, as on the pages. A number can be one higher than before.

## Content and pipeline, 26 December 2026

**New version data can be released.** One person's look at the summary of its changes is enough. Until now only a development key signed version data. `docs/RUNBOOK.md` section 3.9 has the steps.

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
- The kinds `newer_version` and `live_patch` of a fix in the API, five more columns in the table of the coverage report and two in the export of the machines, and a last column `reviewed` in the lists of updates: `false` means that only a check names the version which nobody has read.
- `unread` of a finding, of a vulnerability and of an update in the API, and of an entry of `to_fix` in the report of a scan: only such a check says it. `beyond` beside it in the API is how many flaws such a check calls repaired in a later version only.
