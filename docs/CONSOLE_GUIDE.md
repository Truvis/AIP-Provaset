# The web console: a guide

The console shows in the browser which of your Linux machines have known flaws, which of them matter first, and what ends them. It logs in to the machines over SSH with a key, reads packages and settings, and changes nothing.

This guide is for the person who installs and uses it. You copy commands into a terminal. You do not need to be a developer. The commands start in the project directory. Every script explains itself with `--help`.

**Did you deploy `compose.yaml`,** with Docker Compose, Dockhand or Portainer? Then no script runs on your machine. Sections 2 to 8 hold for you as they are. For everything else, such as updates, backups, the master key and a proxy, read [Provaset from compose.yaml](COMPOSE.md).

- [1. Install](#1-install)
- [2. The first sign-in](#2-the-first-sign-in)
- [3. One-time codes](#3-one-time-codes)
- [4. The first machine](#4-the-first-machine)
- [4a. The first days](#4a-the-first-days)
- [5. What a finding means](#5-what-a-finding-means)
- [6. Many machines at once](#6-many-machines-at-once)
- [7. Plans, reports, mail](#7-plans-reports-mail)
- [8. Users and roles](#8-users-and-roles)
- [9. Every day, every month](#9-every-day-every-month)
- [10. Backup and restore](#10-backup-and-restore)
- [11. Update](#11-update)
- [12. When you are locked out](#12-when-you-are-locked-out)
- [13. A new master key](#13-a-new-master-key)
- [14. Other computers, your own certificate, a proxy](#14-other-computers-your-own-certificate-a-proxy)
- [15. The configuration file](#15-the-configuration-file)
- [16. When something goes wrong](#16-when-something-goes-wrong)
- [17. What is not there yet](#17-what-is-not-there-yet)

## 1. Install

You need a machine with Ubuntu 24.04, Debian 12 or Debian 13, 2 processors, 4 GB of memory and enough disk:

| Machines, with one scan a day | Disk |
| --- | --- |
| About 100 | 25 GB |
| 500 | 60 GB |

The data of 500 machines grows to 7 to 10 GB in 400 days, which is how long the console keeps the reports of its scans. Every backup on the same disk needs as much again. These numbers are calculated and not measured. `docs/VM_TESTING.md` sections 1 and 2 go from an empty virtual machine to this point:

```sh
scripts/install.sh
```

Then start the console:

```sh
scripts/start-console.sh
```

The script asks **which networks the console may scan** and suggests those that the machine is in. The console never connects to an address outside of them. Name only networks that are yours: when a suggested one is not, type the others and leave it out. You can change the list later: `scripts/start-console.sh --networks "192.168.1.0/24 10.0.0.5"`. Name all of them each time, because the new list takes the place of the old one.

It then shows four things. Leave them on the screen.

1. **Where the master key is.** Copy that file to a safe place, for example into your password manager: `cat ~/provaset-data/console/master.key`. It opens the SSH keys that the console stores. No backup contains it, and nobody can make it again.
2. **How to open the console.** Only the machine itself reaches it. From your own computer you go through SSH. Type the printed line on your computer and leave the window open:

   ```sh
   ssh -L 8443:127.0.0.1:8443 YOUR-NAME@ADDRESS
   ```

   It asks for the password of your account on the machine. The address is the one that you used for SSH before. Then open <https://localhost:8443> in the browser of your own computer. The `s` in `https` is needed.
3. **The fingerprint of the certificate.** The browser warns, because the console made its certificate itself. Open the certificate and compare its SHA-256 fingerprint with the one on the screen. Capital letters and colons make no difference.
   - Chrome and Edge: click **Not secure** beside the address, then the line about the certificate. The fingerprint is at the bottom, in the line **Certificate** and not **Public key**.
   - Firefox: **Advanced**, then **View Certificate**.

   Only when both are the same, go on: **Advanced**, then **Proceed to localhost** (Chrome, Edge) or **Accept the Risk and Continue** (Firefox).
4. **The setup token** for the first sign-in.

After a restart of the machine the console starts by itself. A console that was opened to the network (section 14) needs one setting of the machine for that, and `--open` writes it: `/etc/sysctl.d/60-provaset-console.conf`. Was yours opened before 1 January 2027? Then run `scripts/start-console.sh` once. `scripts/stop-console.sh` stops it, `scripts/start-console.sh` starts it again and shows how to open it.

## 2. The first sign-in

The first page asks for the setup token. Type it, write your name, and choose a name for the login and a password of at least 12 characters. A sentence is easy to remember. Your name, the word Provaset and common passwords are refused. Reports and every page show your name, and the name for the login stands beside it in the audit log. You are now the first administrator. The token has no use any more.

When you closed the terminal too early, `scripts/start-console.sh` shows the token again, as long as there is no user.

## 3. One-time codes

The first sign-in offers them at once, and they can wait: later click your name, then **One-time code**. Switch them on before you store the first SSH key. Scan the picture with an app on your phone that makes codes of six digits. Write down the ten recovery codes and keep them away from the phone.

To require codes from everybody who may change something, set `require_totp: true` in the configuration file (section 15).

## 4. The first machine

One SSH key for all machines is enough to begin with. The console makes it with the first machine, keeps the private half encrypted and never shows it. Later ones are made under **Settings, Logins and keys**.

**Machines, Add a machine.** Four steps, and you can stop after each one. The machine waits in the list with the words "Not scanned", and its page leads back to the step that is next.

1. **The machine.** Its address and a name. An address outside of the networks of section 1 is refused.
2. **Let Provaset in.** One command to copy. Run it on the machine that is to be scanned, as a user who may use `sudo`. It makes the user `provaset`, which has no password and may not use sudo, and lets the key in. Red Hat, Rocky and Alma need one line more, and Alpine has commands of its own. Both stand below it.
3. **Compare the key.** The console shows the host key that the machine answered with. Print it on the machine itself with the command that stands there, and paste the line. This makes sure that nobody stands in between. The console does not log in before both are the same.
4. **Check and scan.** The console logs in once and says what it can read and what it cannot. When something goes wrong, the page names it and shows what repairs it. Then start the first scan.

**A Windows machine** is added in the same four steps, with **Windows** in the first one. In the place of the command of step 2 there is one script to download. [WINDOWS_SSH.md](WINDOWS_SSH.md) shows it step by step. It was tried on throwaway machines with Windows Server 2022, 2025 and Windows 11 for ARM, and with this console on none.

**Many machines at once:** **Add from a list** takes a file or lines that you paste, such as `web-01,10.20.1.11,Web,shop`. It shows every line first, with the reason for each one that is left out.

**Nothing to try it on?** `scripts/start-test-targets.sh ssh-vuln` starts a small machine with an old SSH server, which only this machine reaches. Allow its network with `scripts/start-console.sh --networks "YOUR-NETWORK 172.30.77.0/24"`. Add a machine with the address `172.30.77.11`. In the place of step 2 open **Settings, Logins and keys** in a second tab, click your key and copy the line of its public half. Then type on the machine with the console `scripts/start-test-targets.sh --console-key "restrict ssh-ed25519 AAAA..."`, with your line between the quotes. The script prints the fingerprints for step 3.

## 4a. The first days

A scan is small: one login, some fifty short questions, and a rest after each of them. Still, every estate has a machine that nobody remembers. Begin like this.

1. **Five machines.** Choose some that you can restart yourself. No firewall, no domain controller, no storage, and nothing in a factory or a hospital.
2. **Look at them during the first scan,** and ask who works with them whether they noticed anything. The page of the scan says how long each one took and what could not be read.
3. **Then one plan at night** for up to 50 machines, with a last start (section 7). When the time is too short, the next night begins with the machines that were left over.
4. **Then the others,** network by network. Tell the people who look after a network before you search it.

**When something looks wrong, press Stop.** While a scan runs, the button stands beside **Scans** on every page for operators and admins. At other times type `stop` into the search. Give a reason, one word is enough, and press **Stop all scans**.

- Within a second no connection to a machine is open, and nothing makes a new one: no scan, no plan, no access check, no search.
- Everybody who opens the console sees who stopped it, when and why.
- The stop holds until a person lifts it, also when the console or its machine starts again.
- Findings stay as they are. What was not read closes nothing.
- It is a stop of this console. A scan with `scripts/scan-ssh.sh`, or of a second Provaset, knows nothing of it: end that one where it was started.
- **Go on** lifts it. Nothing starts at that moment. The page of the scan that was cut off has a button that scans the others, and plans run at their next time.

**When the browser does not open,** end the console itself on its machine:

```sh
sudo docker stop provaset-console
```

It takes up to 10 seconds. The console then stays off, also after a restart of the machine. This is no stop that the console remembers: after `scripts/start-console.sh` a plan that was due in the meantime runs at once, when its window is still open. Press **Stop** first when you do not want that.

## 5. What a finding means

| Word | Meaning | What to do |
| --- | --- | --- |
| **Exposed** | The version has the flaw, and nothing on the machine stands in the way | Update, the first ones first |
| **Exposed by version** | The version is on a public list of versions with this flaw. Nobody looked at settings | Update with the next round |
| **Affected, exposure unknown** | Something that decides it could not be read | Treat it as exposed. The page says what was missing |
| **Affected, not exposed** | The version has the flaw, and a setting keeps it out of reach | Update when you can |
| **Version unknown** | Nobody knows whether this version has the flaw. The page says why: no data for the system, a package that somebody else built or that is from another release, two sources that disagree, or an update that is installed while the old program still runs | Treat it as open. For an old program: restart it |
| **Potential** | A web server says that it has an old version, or a library lies on the disk and nobody knows whether a program uses it. That may be wrong | Look at the machine |

**"Does it apply here?"** Most flaws need more than the version: a setting, a program that runs, a device, an account. The scan reads these things, and each flaw on each machine gets one of five answers. **Yes**: everything that it needs is there. **Not checked**: something could not be read, or nobody has looked at this flaw yet. After an update of the kernel the reason can be "Read for 6.12.124-1 (there: Protected), not for 6.12.125-1". Somebody has looked at it for the kernel before, and not for this one, so the flaw counts. **Only if**: somebody has to do something first, and the page says what. **Protected**: a setting stands in the way, and the page says which one has to stay. **Not in use**: this kernel or this machine does not have the part with the flaw. No answer closes a flaw. Only the update does.

**"Tried here."** For some flaws the scan asks the machine itself, with an ordinary and harmless request: does the web server offer HTTP/2, does Redis answer without a password. The page says what was asked, what came back, when, and whether a person has read the test. When the flaw itself has answered, that counts more than a setting that says no. "Shut for us" holds for the account and the place of the scan alone, and changes no answer. Which tests there are comes with the content: **Settings, Detection content** says "On, 12 tests", or "None in this content yet". Tests that no person has read come in the part that may only add, and that part is off until its key is in place (`docs/RUNBOOK.md` section 7.3). When a test cannot be asked again, because of a limit, the time or the network, the page keeps an open door with the time of the last answer and says why. Tests with unusual input are off. An admin switches them on for a tag or a network on **Settings, Detection content, Real tests** (`docs/REAL_TESTS.md`).

Begin on the page **Vulnerabilities**: each line is one thing to fix, and one update often ends many findings. What is used in attacks and applies here comes first. After you have updated a machine, press **Scan again to check** on the page of the update. This installs nothing, it looks. The scan takes some seconds. When a page still shows the state of before, load it again.

A finding is closed only when a scan has seen that the flaw is gone. A machine that is off or refuses the login keeps its findings, and the page **Settings, Logins and keys** names it with the next step. When you live with a risk, set the **Status** on the page of the vulnerability to **Accept the risk** and write down why. It comes back by itself when the time is over.

**Programs that nobody packaged.** With version data about programs (see "Version data" below) a scan of a Linux machine also looks for 66 programs that people install by hand, among them Confluence, Jenkins, TeamCity, Tomcat, WordPress, Drupal and GitLab, and for 63 libraries inside of applications, among them Log4j, Struts, Spring and Next.js. It looks where programs run, in the usual directories and below the web server, and not on the whole disk. Such a finding names the directory. The console has no command for the update: use the way of the maker. For many of them only the flaws are known that somebody attacks. The page of the machine then says that the version data covers it only in part. A directory that the account may not enter counts there as well: `scripts/scan-ssh.sh` on the same machine names each one.

**"Unless this patch is in place."** Some makers repair a flaw without a new version number. Then the page names the patch and the place where you see it. When it is there, set the **Status** to **False alarm** and write that down.

**"Gets no security fixes any more."** The release or the program has reached its end. The line names no flaw. New flaws stay open for good, so plan the replacement.

**An update that waits for a restart.** The package has the fix as soon as it is installed. The program has it when it was started again. Where Provaset sees that something runs since before its update, the dashboard, the list of machines (`Update: Waits for a restart`), the machine and the reports say so. It looks at the programs that a detection is about and at the kernel, and not at every program.

**Which service has to restart?** The steps on the page of a vulnerability say it. "Restart sshd" stands there only when the last scan saw this program of the package run. For a kernel it is the machine. "Restart what still uses the old version" means that no scan has seen a program, and that others can use the package too.

**What listens and what runs.** **Services** on the page of a machine lists it, with what is open there and how many flaws need it. A scan looks at the ports and at the programs that a detection asks for, not at every service. When nobody can say which package brought a program, the table says why.

**A program without its package.** A package can be removed while its server goes on, for example in a container. The finding then stays open and says "Stop it". Look with `ps` whether the program still runs, stop it, and check again.

**A web server that shows no version.** Many servers say "nginx" and no number. The machine then has the state **Not decided**: nothing is known, and it never counts as clean. Add the machine with SSH access to get an answer.

**What is installed could not be read.** The page of the machine says so, and new findings can appear for programs that are perhaps not there. Repair the access first. Install nothing because of them.

**The last scan is old.** After 8 days without a good scan a machine counts as not checked, on every page and in every report. A plan keeps that from happening.

**Containers.** Provaset checks the machine and not what is inside of its containers. A container has software of its own, so its flaws are in no list here. Where containers run, the page of the machine and the page of the scan say how many, for example "12 containers run here (Docker). This scan did not look into them". **Machines** lists them with the filter "With containers". Such a machine never gets the mark of one where nothing is open.

- **A container that is stopped cannot be seen.** Provaset sees what runs at the moment of the scan. No word about containers on the page of a machine that was checked means that none ran then, and not that the machine has none.
- When you add a container to the console as a machine of its own, it is checked there. The page of the machine that it runs on does not know that.
- "It is not known whether containers run" means that the account may not see the processes of others. Look at the machine.
- In Kubernetes the number is higher than you expect, because every pod has a small container for its network.
- **Do not add the account to the group `docker`.** That is the same as giving it root, and Provaset does not use it.

**"The fix is only in Ubuntu Pro."** Ubuntu gives some fixes to subscribers of Ubuntu Pro and not to everybody. For personal use on a few machines Ubuntu Pro costs nothing, and Ubuntu says how many on its own page. The installed version can have a higher number than the one with the fix and still not have it, because each of the two archives counts for itself. You can attach the machine to Ubuntu Pro and update it, move to a newer release, remove the program, or accept the risk.

**What an upgrade left behind.** After an upgrade to a newer release the old kernel runs until the machine is started again, and programs that the new release does not have stay installed. The page of the machine names them under "could not be compared". Remove what you do not use. On Debian and Ubuntu `apt autoremove` does most of it.

**Snaps.** Firefox and Chromium come to Ubuntu as snaps. Provaset says that they are there and does not read their version. They update themselves.

**Version data.** Without it the console knows only the few flaws that were studied one by one. This command gets public lists with tens of thousands of flaws, and the version that repairs each one:

```sh
scripts/get-version-data.sh
```

There are four kinds, and it gets all of them. With `--for "linux windows"` it gets only what you name, and the rest stays as it is. The name of one distribution works too: `--for debian` takes one or two minutes. Most severities come from the list of Red Hat, so without it most flaws are "Not rated" until the first run that has it.

| Kind | For | First run | Later |
| --- | --- | --- | --- |
| `linux` | Packages of Debian, Ubuntu, Red Hat Enterprise Linux, Alpine, AlmaLinux, Rocky Linux, SUSE, openSUSE, Amazon Linux 2023 and Azure Linux | 5 to 30 minutes | the same |
| `programs` | Programs and libraries that no distribution packages, on Linux and on Windows | about 10 minutes | some minutes |
| `windows` | Windows, Exchange, SQL Server, SharePoint, Office, .NET and others | about 20 minutes | some minutes |
| `network` | Firewalls, switches and other devices of 45 systems, VMware vCenter and ESXi | an hour | some minutes |

**Start the first run in the evening.** It asks single makers for thousands of documents, one after the other and with a pause. It has two parts: the Linux machines can be scanned after the first one, and the makers are asked in the second. Each minute it says which list it reads or how many notices of a maker are left. You can stop it with Ctrl-C: the next run goes on there. It needs 3 GB of memory and 3 GB of free disk, and keeps about 2 GB.

**What is missing says so.** At its end the script lists what is in the data now. **Settings, Detection content** has a line for each kind, with its age and how many of the attacked flaws on the list of CISA it names. When a kind is missing, the page of every machine that would need it says that the content has no version data about it, and the machine does not count as fully checked.

**When a maker does not answer,** changes his page or breaks off, his old data stays in use, and the script names him with the reason. No finding goes away because of it. When a list changes much more than usual, the script holds that one list back and takes the others. Look at the reason and type `scripts/get-version-data.sh --accept`.

**This data is for tests.** A program made it on your machine and no person has approved it. Every report says so, and **Settings, Detection content**. Version data for real use comes with a signed release: there one person has looked at the summary of its changes, and both name that person.

## 5a. What a scan did, and why a machine does not have a flaw

**The log.** Each scan writes down what it did on each machine, line by line. Open a scan and then a machine in it, or **Settings, Logs** for all of them. A line has names, sizes and results, never a password, a key or what stands in a file. What could not be read stands open, with the detection that suffers and mostly the one command that repairs it. **Save for support** makes a file for somebody who helps you. The page shows what is in it and names what is not. A log keeps its details for 30 days and its steps as long as the results of the scan.

**Settings, Logs** has every run, with filters, and leaves the console as CSV or JSON.

**What a scan changed.** The page of a scan says first which machines it could not read, why, and where that is repaired. Then it lists what is new and what is fixed, in the same things to fix as the page **Vulnerabilities**. **Ruled out** is what nobody has repaired and what is gone all the same: the content says now that the machine does not have it, or it could be read for the first time. A scan that failed closes nothing. For one check, the API says on which machines the last scan had another answer than the one before, and how long it took: `/api/v1/detections/ID/last-scan`.

**Evidence as a file.** The page of a finding has a text file with everything behind the answer: what was read, the rule, its sources with their digests, the day, and the version of the content. At its end it names what is not in it, for example what your account may not read.

**"Why was this CVE not reported here?"** Type the number into the search, and its page has the answer for each machine. There are ten. Three say that the machine does not have the flaw, each with its proof. Five say **not known**, for example because the machine was not read or because Provaset has no data about the flaw. Not known never counts as good.

**When you need help with a machine**, an operator makes a **support bundle** on the page of the log. It holds the log and the answers, with the names and addresses replaced, and no values of settings. The page shows all of the text first. You send it yourself, the console sends nothing.

**Do attackers use it?** A flaw has one of four answers: used in attacks, exploit code public, no report found, not known. "No report found" says that the lists that were read have none, not that nobody uses the flaw. None of them says that you were attacked. **Settings, Detection content** names the lists with their age. An admin can switch off the links to the threat reports of TRUV.IS there.

## 6. Many machines at once

**Machines, Add a machine, Add from a list** takes a CSV file, or lines that you paste, with the columns `name,address,port,user,credential,tags,owner,importance,internet,system`. Only the address is needed: a list of addresses without anything else works too. Without a first line with names the order is name, address, owner, tags. `importance` is high, normal or low, `internet` is yes, no or unknown, and `system` is linux or windows, where empty means linux. You see every line and its problems before anything is stored. Every machine needs the account and the key, too: the page after the import has one file, `provaset-login.sh`, that you copy to each Linux machine and run there as root. It can run again and changes nothing that belongs to somebody else. The host keys then wait under **Settings, Logins and keys**. Paste what your machines print, and the console finds the pairs.

**Discovery** searches a network for machines. It is off until you name the networks: `scripts/start-console.sh --find-in "192.168.1.0/24"`. A search tries port 22 and the ports that you choose. Port 2222 belongs to many SSH servers and to machine controls as well: choose it only for networks without them. An address that does not belong into the list, such as a printer, can be **left out from now on**: no later search connects to it. The page lists these addresses, and one press takes an address back. Only what answers on SSH is added there. For a printer or a web server the button leads to **Add a machine** with the address filled in, and the control of a machine has no button.

The address, the account and the port of a machine are fields behind its pencil. A machine that moves to another address keeps its history: its host key says that it is the same one. When another server answers there, its host key is another one too, and nothing is sent before you have compared it. The approved host key of an address stays known, also when its machine was deleted or has moved away: when another one answers there, an admin decides.

- It pings each address, looks at a few ports of the devices that answer, one after the other with a second between, and reads what they say to everybody. It logs in nowhere and tries no password.
- **Is there a factory, a building control or a medical device on a network?** Then write that network into the configuration with the profile `lists-only`. Nothing of the console sends a packet there any more, also when somebody adds a machine in it. Some of these devices fail when somebody only knocks.
- Networks can have names and hours in which they may be searched. The comments in `console.yaml` show how.
- The console has to stand in the network to see all of it. In Docker it usually stands behind the network of Docker and misses devices that answer neither a ping nor a connection.

Give machines **tags**, for example `web` or `berlin`. Plans and reports use them.

## 7. Plans, reports, mail

**Scans, New scan.** One form scans now, once at a later time, or again and again. Choose the machines: all, some by name, or those with a tag. **How gentle** begins with **Gentle**, which rests the longest after each command on a machine with SSH. Under **More** stand **No start after**, the latest time at which one more machine begins, and the time zone. The machine whose last try is longest ago comes first, so a window that is too short leaves out others each time. A plan stands on top of the list. Open it to change it, to pause it or to delete it.

**Times** are those of your browser. Where the console does not know its zone, for example without JavaScript, they say `UTC`.

**A plan waits for the detection content.** After a start or an update the console loads it first, which takes up to some minutes with all version data. A run that is due starts then. When no content can be got, one message says `the scan waits for detection content` with the reason, and no scan runs and fails in the meantime. When its latest start time is over by then, it is left out, and its plan says so.

**Reports.** Five types: **Management summary**, **Work list**, **One machine**, **Proof of fixes** and **All data**. Choose the contents on the left, and the preview beside it changes. It comes as PDF, Word, Excel, CSV or text, whatever fits its type. A report keeps the numbers of the moment it was made. **Send it regularly** makes it again by plan.

**Mail and webhooks.** The console sends nothing until you name the network of your mail server:

```sh
scripts/start-console.sh --mail-networks "192.168.1.25"
```

Then **Settings, Notifications, Add mail** (or a web address), choose what it gets, and press **Send a test**. The certificate of the server has to come from a public authority. One of your own company is refused, and there is no setting for it yet.

## 8. Users and roles

**Settings, Users and teams, Add a person.** The console shows a one-time password that you hand over. It works for 48 hours.

| Role | May |
| --- | --- |
| Viewer | Read everything except the settings, and export |
| Operator | Also: add machines, scan, stop everything and go on, work on findings, accept risks, make reports |
| Reviewer | Also: judge detections. Only for people who write them |
| Admin | All that an operator may, and: users, SSH keys, tokens, changed host keys, the audit log |

Give everybody an account of their own. The audit log names who did what.

**Settings, API and screens** makes tokens for programs. `docs/openapi.yaml` describes the API.

## 9. Every day, every month

| When | What |
| --- | --- |
| Every day | Look at the dashboard: what to fix first, what is new, which machines could not be scanned |
| For an audit | **Reports, Proof of fixes**. **Settings, Audit log** has who did what |
| Now and then | **Settings, Detection content**: which checks could not be read on a machine, and which installed packages have no data. A flaw in one of these packages is not found |
| Every night | `scripts/get-version-data.sh` and `scripts/backup-console.sh --keep 14`, see below |
| Every 14 days at the latest | `scripts/update-content.sh`. Signed content has an end date, and after it every page warns. `get-version-data.sh` does this as well |
| Every month | Update the machine itself and Provaset (section 11). Copy a backup to another computer. Try a restore now and then |

**Daily checks** are built every day, and no person has read them. They come only when you want them: `scripts/take-daily-checks.sh`, once. The console then looks for new ones by itself. They can find more and hide nothing. In every list their titles begin with "Not reviewed", a line that is rated so only because of them says it too, and what they say stands on their own page under Settings, Detection content. The same page leads to the form for a check that is wrong. `--off` ends it: the checks are gone when the console has started again. Run the same script again after `git pull` when a key was replaced.

For the nights type `crontab -e` and add these two lines:

```
10 3 * * * $HOME/provaset/scripts/get-version-data.sh >/dev/null
20 2 * * * $HOME/provaset/scripts/backup-console.sh --keep 14 >/dev/null
```

When a part of the data could not be read, the first line prints one sentence. cron sends it by mail when the machine can send mail, and `~/provaset-data/logs/history.log` has a line for each night in any case.

They need an account that may use Docker without typing a password, and on a fresh Ubuntu or Debian yours may not: `scripts/start-console.sh` then says `Docker needs administrator rights here`. You have two choices:

- Start the two scripts by hand, the first one every 14 days at the latest: the signed content ends then, and every page warns.
- Type `sudo usermod -aG docker $USER`, log out, and log in again. From then on whoever gets into your account is an administrator of this machine without a password. On a machine that only runs Provaset many people accept that.

Look the next morning whether it worked: **Settings, Detection content** says when the content was made, and `ls -l ~/provaset-data/backups` shows the backup.

## 10. Backup and restore

```sh
scripts/backup-console.sh
```

The file is in `~/provaset-data/backups`. It has the machines, findings, users, reports, the encrypted SSH keys and the configuration. **The master key is not in it.** You need both for a restore, so keep both, and not in the same place. Treat the file like a password: it names your machines and their flaws. Copy it to another computer:

```sh
scp YOUR-NAME@ADDRESS:provaset-data/backups/FILE .
```

Bring it back:

```sh
scripts/restore-console.sh --list
scripts/restore-console.sh FILE
```

On a **new machine** run `scripts/install.sh` first, copy the backup and your copy of the master key to it, and name both: `scripts/restore-console.sh --master-key KEY-FILE FILE`.

What is there before the restore is moved to `~/provaset-data/before-restore-...` and not deleted. When the console from the backup does not start, the script puts everything back. After a restore start a scan: the console does not know what happened since the backup. That holds for a stop as well: look whether everything is stopped, or not, as it was when the backup was made.

**A restore brings back access that was taken away.** Users, passwords, roles and API tokens are those of the day of the backup. Somebody who was deleted since can sign in again, and a revoked token works again. After every restore look at **Settings, Users and teams** and **Settings, API and screens** and take away again what was taken away since. The audit log of the backup ends with the backup too: the console writes "Started with a restored backup" and the time of the backup into it, and what happened in between is only in the log of the console before, in `~/provaset-data/before-restore-...`.

## 11. Update

When you use git:

```sh
git pull
scripts/update-console.sh
```

Without git, copy the new file to the machine as you did the first time, for example with `scp`. Put it in the place of the old project directory and not over it, because files that the new version does not have any more would stay:

```sh
cd ~ && rm -rf provaset-old && mv provaset provaset-old
unzip -q FILE.zip && mv REPO-main provaset && cd provaset
scripts/update-console.sh
```

Nothing of yours is in the project directory. Your data is in `~/provaset-data`. When the new version works, delete `provaset-old`.

The script fetches the new program, or builds it when GitHub has none for this version, makes a backup, starts it and waits until it works. When it does not, the old program comes back with the data of before, and the script says why. The console is away for less than a minute.

When its last words are `ONE MORE STEP`, the new version needs version data that the old one did not. Run the command that stands there, `scripts/get-version-data.sh --for debian`. It takes some minutes. Then press **Update now** under **Settings, Detection content**, and scan. Until then the flaws of the Linux kernel are "Not checked".

## 12. When you are locked out

**Password forgotten.** Another admin can make a new one under Settings, Users and teams. When you are the only admin, type this on the machine with the console:

```sh
scripts/reset-admin.sh NAME
```

It prints a one-time password for 48 hours. When the phone is lost as well, add `--phone`. When you do not remember the name, type any: the script names the admins.

**The master key is lost.** Then nobody can open the stored SSH keys, and the console does not start. Look for your copy. Without one, move `~/provaset-data/console` away, start a new console and add the machines again.

## 13. A new master key

When somebody may have seen it, or somebody leaves who had a copy:

```sh
scripts/change-master-key.sh
```

Keep a copy of the new key. Older backups still need the old one, and the script says where it is.

## 14. Other computers, your own certificate, a proxy

**Other computers.** The way through SSH is the safest, because nobody else sees the console. To open the port for others on your network:

```sh
scripts/start-console.sh --open
```

The script takes the address of this machine that you have typed for SSH, or its only one. At the screen of a machine with several addresses it asks. `--open 192.168.1.20` names one. Read the warning: the console holds the keys to your machines, and **a firewall such as ufw does not block a port that Docker opens**. Never open it to the internet. Switch one-time codes on for everybody first. The certificate changes, so compare the fingerprint again. `--close` takes it back.

**Your own certificate.** Copy the certificate with its chain and its key to the machine:

```sh
cp console.crt console.key ~/provaset-data/console/tls/
chmod 600 ~/provaset-data/console/tls/console.key
```

Open the port as above. Then change these lines in the configuration file (section 15) and start the console again. `public_url` is exactly what people type into the browser.

```yaml
  public_url: https://console.example.com:8443
  aliases:
    - "localhost:8443"
  tls:
    cert_file: "/console/tls/console.crt"
    key_file: "/console/tls/console.key"
```

After you have renewed the certificate, start the console again: `scripts/stop-console.sh && scripts/start-console.sh`.

**Behind a reverse proxy on the same machine**, for example nginx, which then has the certificate. Do not use `--open`. This command prints the address from which the proxy reaches the console:

```sh
sudo docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' provaset-console_default
```

Put it into the configuration file:

```yaml
  public_url: https://console.example.com
  behind_proxy: true
  trusted_proxies:
    - "172.18.0.1"
```

And in nginx:

```
location / {
    proxy_pass http://127.0.0.1:8443;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    client_max_body_size 6m;
}
```

The address can change when Docker makes the network again. The console then refuses the proxy, and you print it once more.

**A proxy on the way to the internet.** Set `HTTPS_PROXY` before you start `install.sh`, `update-console.sh` or `get-version-data.sh`. When it inspects the traffic, name a file with its certificates in `PROVASET_BUILD_CA`. The console itself does not need the internet.

Docker needs to know that certificate too, or it cannot load its base images and says `x509: certificate signed by unknown authority`. On Debian and Ubuntu, with the name of your file in the place of `company.crt`:

```sh
sudo cp company.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
sudo systemctl restart docker
```

## 15. The configuration file

`~/provaset-data/console/console.yaml`. The networks, the port and the address have options of `scripts/start-console.sh`. For the rest change the file with an editor, for example `nano ~/provaset-data/console/console.yaml`. Every setting has an explanation there. Then:

```sh
scripts/stop-console.sh && scripts/start-console.sh
```

The script checks the file first. When something is wrong it names the line, and nothing is lost. Do not change the paths and `listen: 0.0.0.0:8443`: they are the ones inside of the container. Who reaches the port is decided outside, with `--open`.

## 16. When something goes wrong

| What you see | What to do |
| --- | --- |
| `Port 8443 is in use on this machine` | Another program has it. `scripts/start-console.sh --port 9443`, and use the new number in the SSH line and in the browser |
| `is not the master key of this database` | The file `master.key` is not the one the data was encrypted with. Put your copy back. Do not make a new one |
| `can be read or changed by others` | `chmod 600 ~/provaset-data/console/master.key` |
| `The disk of the console is full` | Who is signed in goes on reading, and so do programs with a token. Nobody can sign in, nothing new is stored, no finding is lost, and `/healthz` answers 503. Delete old backups and reports, or `sudo docker builder prune`. The console goes on by itself |
| The browser cannot open the page | Is the window with the `ssh -L` line still open? Does `scripts/start-console.sh` say that the console runs? |
| The browser shows another fingerprint | Stop. After `--open`, `--close` or a year the console has a new certificate: compare with the one that `scripts/start-console.sh` shows |
| `Login failed` at a machine | The page of the machine says what to look at. Mostly the two commands of step 3 were not typed there, or the SSH server limits who may log in |
| The host key of a machine changed | When you installed the machine again, an admin approves the new key. When nobody did, find out who answers there |
| No finding at all | Look at the machine: was it scanned, and does the console have data for its system? Without version data it knows a few flaws only |
| One CVE is missing at a machine | Type its number into the search (section 5a). Its page has the answer for this machine, with the reason |
| Something fails and no page says why | An admin finds the last 2,000 lines of the console itself in **Settings, Logs, The console** |
| `Everything is stopped since ...` at the top of every page | A person has stopped everything (section 4a), and nothing is scanned. Ask who it was. An operator presses **Go on** there |
| `It could not be stored: a restart would lift it` | The stop holds, but the database could not be written. Look at the disk, then press **Try again to store it** on the page **Stop**. Do not restart the console before |
| `The clock of this server is wrong, or it was` | Set the clock of the server (`timedatectl`). Schedules are planned again by themselves. Scan again: a scan with a time that is still to come does not count. Nothing is deleted for its age before the clock has run evenly for three days |
| `Somebody else has changed ... since this page was opened` | Two people had the same page open. Nothing was saved. The page shows what is stored now: look at it and save again when you still mean it |
| **Nothing** in a line under **Settings, Detection content, What is in it** | The content has no data of this kind. `scripts/get-version-data.sh` gets it, and names the reason when it cannot |
| `Files with a problem` under **Settings, Detection content** | The console could not use a file, or uses an older copy. It fetches the file again every hour. When it stays there, run `scripts/update-content.sh` |
| Content is old | `scripts/update-content.sh`, then **Settings, Detection content, Update now** |

More: `sudo docker logs --tail 50 provaset-console`. For the developers, `scripts/collect-results.sh --note "what happened"` packs reports and messages into one file, without keys and without the values of settings.

## 17. What is not there yet

- VMware and network devices. The version data for them is there. The scanner can read them from the command line (`docs/DEVICES.md`), and the console has no page for them yet. The same holds for recorded files of Windows machines (`docs/WINDOWS_TESTING.md` section 0). macOS is not read at all.
- What is inside of containers. Their number is there, see section 5.
- An agent, SSH passwords and sudo on the machines. What the account may not read is reported as unknown.
- Sign-in with a company account (single sign-on), and connections to ticket systems. A link field, webhooks and the API are there.
- A second console that takes over when the first one fails, and scanners in other networks.
- Data of our own for Amazon Linux 2, Oracle Linux and Fedora. A scan reads what their own package manager knows about missing updates and says so. Flaws without an update are not in it. Other distributions, such as Photon or Arch, are read, and the scan says that it knows nothing about their versions.
- Version data that a person has approved, and detections that a person has reviewed. The reports and **Settings, Detection content** say so.
- Machines that are reached over IPv6 only, and names that stand only in `/etc/hosts` of the machine with the console. Use the address.
- A look whether a machine is busy. The scanner rests after each command, and it does not wait for a better moment.
- A second try by itself. A machine that did not answer is tried again at the next plan, or when you press **Scan now**.
- Care for machines that share something. Two machines on one host, or both halves of a pair, can be read at the same time. Put them into plans of their own when that matters.
- A stop for one network or one tag. **Stop all scans** is for everything, and the page of a scan that runs has a **Stop** for each machine. To leave one out for good, pause it on its page.
- Anything that repairs a machine. Provaset only reads.
