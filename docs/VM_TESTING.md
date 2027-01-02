# Trying Provaset on a virtual machine

This guide goes from an empty virtual machine to the first scan, and then through a test plan. It is written for a person who can copy a command into a terminal and is not a developer. Every command is one line. Lines that start with `$` in the output of a script are commands that the script runs for you.

Read `docs/LIMITS.md` as well. Provaset is a prototype: it knows few flaws, and no person has reviewed its detections yet. A machine without a finding is not proven safe.

**Before you start, three rules.**

1. **Scan only machines that you own or are allowed to scan.** A scan logs in or sends requests, and the other side sees it.
2. **Keep the test network away from the internet and from your office or home network.** Section 1.3 says how.
3. **The old programs in the test targets are really vulnerable.** They are not imitations. Do not open their ports to others, do not store anything real on them, and delete them afterwards.

## 1. Which machine to create

You have a Proxmox VE server? `docs/PROXMOX_LAB.md` builds the three machines of this section with one block of text. Then go on with step 2.2.

### 1.1 How many

One machine is enough to begin: the scanner runs on it, and its test targets are containers on the same machine. That covers sections 2 to 4.

Two small target machines are better, because a container is not a whole machine. It shares the kernel of its host, mostly has no systemd, no sudo and no SELinux, and its SSH server is started by hand. Real machines behave differently in exactly those places, and nobody has tested Provaset there yet. That is what section 5 is for.

### 1.2 What to choose

| | Scanner | Target A (old Debian) | Target B (SELinux) |
| --- | --- | --- | --- |
| System | Ubuntu Server 24.04 LTS | Debian 12.5 from the archive, installed without a network | Rocky Linux 9, minimal installation |
| Processors | 2, better 4 | 1 | 1 |
| Memory | 4 GB | 1 GB | 2 GB |
| Disk | 40 GB | 10 GB | 15 GB |
| Network | NAT and host-only | host-only, NAT for the update later | NAT and host-only |

Why:

- **Ubuntu Server 24.04 LTS for the scanner.** It gets updates until 2029, its installer sets up an account that may use sudo, and it has AppArmor switched on, which containers could not show. The scripts were tested on Ubuntu 24.04 and on Debian 12. Debian 12 works as well. When you give root a password in the Debian installer, sudo is missing afterwards, and `scripts/check-machine.sh` says what to do.
- **Processor type.** Choose x86-64 (also called amd64). On a Mac with an Apple processor a virtual machine is ARM. The scanner should work there, but nobody has tried it, and the test targets were made for x86-64.
- **2 to 4 processors and 4 GB memory.** A scan needs little. Building the program needs more: with one processor it takes very long.
- **40 GB disk.** The system takes about 8 GB, Docker with the images about 1 GB, building them 2 GB for a while, all test targets about 1 GB. An image that you scan is unpacked, so it needs its own size once more. 25 GB are the least.
- **Target A is old on purpose.** The Debian 12.5 installer contains OpenSSH `1:9.2p1-2+deb12u2`, which has the flaw CVE-2024-6387. Installed without a network it stays that way, so the finding is real, and so is the repair.
- **Target B has SELinux** and an SSH configuration that only root can read. Both are usual in companies.

Where to get them: Ubuntu from <https://ubuntu.com/download/server>, Rocky Linux from <https://rockylinux.org/download>, Debian 12.5 from <https://cdimage.debian.org/cdimage/archive/12.5.0/amd64/iso-cd/> (the file `debian-12.5.0-amd64-netinst.iso`). Compare the checksum with the file `SHA256SUMS` on the same page.

### 1.3 Network

Use two network adapters, whatever your program calls them:

| Adapter | Kind | What for |
| --- | --- | --- |
| 1 | NAT | The machine reaches the internet, and nothing from outside reaches the machine. Needed for the installation |
| 2 | Host-only (also "private" or "internal") | Your computer and the virtual machines reach each other, and nobody else does |

**Do not use "bridged".** It puts the machines into your home or office network, where everybody can reach the vulnerable ones. Set up no port forwarding from your router.

### 1.4 Snapshots

Make a snapshot of each machine twice: when the system is fresh, and when it is prepared. Then a failed step costs a minute. After you go back to a snapshot the clock is often wrong for a while, and a wrong clock makes good certificates and content look bad. `scripts/check-machine.sh` shows the time.

## 2. From the empty machine to the first scan

Log in to the scanner machine, best from your own computer with `ssh YOUR-NAME@ADDRESS`. Tick "Install OpenSSH server" in the Ubuntu installer for that. `ssh` and `scp` are part of macOS, Linux and Windows 10 and 11. On Windows open the program "PowerShell" or "Terminal" for them.

`ADDRESS` is that of the host-only adapter. Type `ip -brief address` in the window of the virtual machine: it shows two addresses beside `127.0.0.1`. With VirtualBox the right one mostly begins with `192.168.56.`, and `10.0.2.15` is the NAT adapter, which your computer does not reach. When the second adapter has no address, it was not set up during the installation: log in at the window, or install the machine again with both adapters.

A script that asks shows `[y/N]`. Type `y` and press Enter for yes. Enter alone means no. When `sudo` asks for a password, it is the one of your account on this machine, and nothing is shown while you type it.

**Step 2.1. Update the system and restart it.**

```sh
sudo apt update && sudo apt upgrade -y && sudo reboot
```

Then make the first snapshot.

**Step 2.2. Get the project onto the machine.** Two ways:

- *As a file.* Open the repository in your browser, choose "Code" and "Download ZIP". On your own computer go to the directory with the file and type `scp FILE.zip YOUR-NAME@ADDRESS:` with the colon at the end. `FILE` is mostly the name of the repository with `-main`. On the machine:

  ```sh
  sudo apt install -y unzip && unzip FILE.zip && mv REPO-main provaset && cd provaset
  ```

- *With git*, which makes later updates easier:

  ```sh
  sudo apt install -y git && git clone https://github.com/Truvis/AIP-Provaset.git provaset && cd provaset
  ```

All commands from here on are typed in the directory `provaset`.

**Step 2.3. Look at what is missing.** This changes nothing.

```sh
scripts/check-machine.sh
```

**Step 2.4. Install.** First look at what would happen, then do it. The script asks before each change. Start it without `sudo`.

```sh
scripts/install.sh --dry-run
scripts/install.sh
```

It asks four questions: small programs, Docker, the images, and the scanner in the background. It downloads 300 to 400 MB. In the tests it took 4 to 11 minutes on a busy machine with 4 processors. When it is interrupted, start it again: what is done stays done.

**Step 2.5. The first scan**, of the machine itself:

```sh
scripts/scan-this-machine.sh
```

Expected: `Result for local:` with the name of your system, and at least the line `Detections checked`. On an updated Ubuntu 24.04 the tests gave one entry under "not decided": CVE-2021-3156 in sudo, `Version unknown`, because this build has no entry for sudo on Ubuntu 24.04. That is a gap of the content and not a flaw of your machine.

Make the second snapshot now.

## 3. The scripts

Every script explains itself with `--help`. None needs to be started with `sudo`, except `prepare-target.sh` on a target. Everything they store is in one directory, `~/provaset-data`, which only you can read. `PROVASET_DATA` names another one.

| Script | What it does |
| --- | --- |
| `scripts/check-machine.sh` | Says what is missing. Changes nothing |
| `scripts/install.sh` | Installs Docker, fetches the images that GitHub has built or builds them with `--build`, makes the keys, signs the content, starts the scanner in the background. `--dry-run` only shows it |
| `scripts/update-content.sh` | Signs the detections of the project again and loads them. `--check` only checks them |
| `scripts/scan-this-machine.sh` | Scans this machine while it runs. `--offline` looks at its files only |
| `scripts/scan-ssh.sh` | Scans another Linux machine over SSH |
| `scripts/scan-web.sh` | Looks at a web server from outside |
| `scripts/scan-image.sh` | Scans a container image, or a mounted disk with `--directory` |
| `scripts/scan-recorded.sh` | Judges a Windows machine from a file that was recorded on it (`docs/WINDOWS_TESTING.md` section 0) |
| `scripts/prepare-target.sh` | Runs on the machine to be scanned: makes the account for the scan. `--undo` removes it |
| `scripts/start-test-targets.sh` | Starts small vulnerable machines to try the scanner on, reachable from this machine only |
| `scripts/stop-test-targets.sh` | Removes them again |
| `scripts/collect-results.sh` | Packs reports and messages into one file to send back, without keys |
| `scripts/get-version-data.sh` | Makes version data from public lists on this machine, for tests only: packages of Linux distributions, programs and libraries, Windows and Microsoft, network devices and virtualisation. The first run takes one to two hours. Once a day is right |
| `scripts/take-daily-checks.sh` | Lets the web console take the checks that are built every day and that no person has read. `--off` ends it |
| `scripts/make-signing-keys.sh` | For the owner of a repository, once: makes the two keys with which content is signed, and gives GitHub the one that may only add. `--send release` gives it the other one, when a person stands in front of it |
| `scripts/start-console.sh` | Starts the web console, makes it the first time, and shows how to open it. `--dry-run` only shows it |
| `scripts/stop-console.sh` | Stops the web console |
| `scripts/backup-console.sh` | Makes a backup of the console while it runs |
| `scripts/restore-console.sh` | Brings the console back from a backup, also on a new machine |
| `scripts/update-console.sh` | Brings the console to the version of this directory, with a backup first and a way back |
| `scripts/reset-admin.sh` | Lets somebody into the console who has lost the password |
| `scripts/change-master-key.sh` | Gives the console a new master key |

`docs/CONSOLE_GUIDE.md` explains the console.

Good to know:

- **Exit codes.** `echo $?` right after a scan shows a number: 0 nothing exposed was found, 1 something needs work, 2 the scan failed, 3 the detection content failed its check. A "not decided" entry alone gives 0, so read the report and not only the number.
- **Content ends after 14 days.** After that every report warns. `scripts/update-content.sh` renews it. Run it as well after you got a newer version of the project, together with `scripts/install.sh`. When you use the web console, `scripts/update-console.sh` does both.
- **The scanner in the background** reads the files of this machine once a day. Stop it with `sudo docker compose -p provaset-host stop`, start it with `scripts/install.sh`.
- **No script switches a check off.** An unknown host key, a wrong signature or a bad certificate stops the scan, and there is no option against it.

### What the containers may do

The scanner runs in a container without rights, with a read-only file system and a memory limit, and never as root. For a scan of files it has no network. For a scan over SSH or of a web server it shares the network of the machine, so that it reaches the same addresses. `scan-this-machine.sh` without `--offline` is the exception: it starts the program directly under your account, because a container cannot see what runs outside of it.

## 4. Test plan, part one: one machine

Tick each line when the result is the expected one. When it is not, go to section 6. Write down the number of the line.

Start the test targets. The first time takes some minutes, because their images are built from old packages:

```sh
scripts/start-test-targets.sh
```

Do part one before `scripts/get-version-data.sh`. With version data every scan over SSH also lists some 280 flaws of these old machines by their version, and the exit code is then 1 in 4.4 and 4.10 as well.

**Access methods**

- [ ] **4.1 This machine, running.** `scripts/scan-this-machine.sh` gives a result with the right system name.
- [ ] **4.2 This machine, files only.** `scripts/scan-this-machine.sh --offline` names the same system and the same number of packages, and says that running programs were not looked at.
- [ ] **4.3 SSH, vulnerable.** `scripts/scan-ssh.sh 172.30.77.11` says `CVE-2024-6387  Exposed` under "needs work". Below that, CVE-2025-26465 is "not decided". Exit code 1.
- [ ] **4.4 SSH, repaired.** `scripts/scan-ssh.sh 172.30.77.12` does not name CVE-2024-6387, although the SSH server calls itself 9.2 as well. CVE-2025-26465 is still "not decided". Exit code 0.
- [ ] **4.5 SSH, protected by a setting.** `scripts/scan-ssh.sh 172.30.77.13` says `CVE-2024-6387  Affected, not exposed`.
- [ ] **4.6 Web, old.** `scripts/scan-web.sh http://172.30.77.21` says `CVE-2021-23017  Potential`.
- [ ] **4.7 Web, repaired.** `scripts/scan-web.sh http://172.30.77.22` says `No finding`.
- [ ] **4.8 Web, a false alarm that we know.** `scripts/scan-web.sh http://172.30.77.23:8080` says `CVE-2021-23017  Potential`, although this server is repaired. A web server shows only a number, and the distribution did not change it.
- [ ] **4.9 Container image.** `scripts/scan-image.sh debian:12` asks before the download and then gives a result for Debian 12.

**What happens to a machine over time**

- [ ] **4.10 The owner updates.** `scripts/start-test-targets.sh --updated`, then scan `172.30.77.11` again. CVE-2024-6387 is gone.
- [ ] **4.11 The host key changes.** `scripts/start-test-targets.sh --new-host-key`, then scan `172.30.77.11` again. The scan stops with `THE HOST KEY CHANGED`, nobody logs in, exit code 2. This must never show a finding or "No finding".
- [ ] **4.12 The machine is off.** `scripts/stop-test-targets.sh ssh-vuln`, then scan `172.30.77.11` again. It says `NOT SCANNED` and that the machine could not be reached. Exit code 2.
- [ ] **4.13 The login is refused.** `scripts/scan-ssh.sh --user somebody 172.30.77.12` says `NOT SCANNED` and that the machine refused the login. Exit code 2.

**Content that somebody changed**

- [ ] **4.14 Changed list.** `sed -i 's/T3/T1/' ~/provaset-data/content/index.json`, then `scripts/update-content.sh --check`. It says `REFUSED`, exit code 3.
- [ ] **4.15 The scanner goes on with the good content.** `scripts/scan-ssh.sh 172.30.77.12` works as in 4.4.
- [ ] **4.16 Repair.** `scripts/update-content.sh` signs again, and `scripts/update-content.sh --check` says that the signature is good.
- [ ] **4.17 One changed detection.** `sed -i 's/2024/2025/' ~/provaset-data/content/detections/CVE-2024-6387.json`, then `scripts/update-content.sh --check`. It says `DAMAGED` and names the detection, exit code 3. Repair it as in 4.16.

**Restart**

- [ ] **4.18** `sudo reboot`, log in again, `cd provaset`, wait a minute, `scripts/check-machine.sh`. It says `the scanner runs in the background`, and nothing is missing.
- [ ] **4.19** The test targets are off after the restart. That is meant: vulnerable machines should not start by themselves. `scripts/start-test-targets.sh` brings them back with the same host keys, and 4.3 works without a question.
- [ ] **4.20** `scripts/install.sh` a second time ends without an error, makes no new keys and changes nothing that worked.

## 4a. Test plan for the web console

Do this with `docs/CONSOLE_GUIDE.md` next to you. The words in **bold** are buttons and pages. The test target `ssh-vuln` from part one runs: `scripts/start-test-targets.sh ssh-vuln`.

**Start**

- [ ] **4.21 Look first.** `scripts/start-console.sh --dry-run` names your network and makes nothing: `ls ~/provaset-data/console` finds no such directory.
- [ ] **4.22 The first start.** `scripts/start-console.sh` asks for the networks and suggests those that the machine is in, the one of the host-only adapter first, and `172.30.77.0/24`. Press Enter, or type the list without the NAT network. After some seconds it shows the place of the master key, a line with `ssh -L`, a fingerprint and a setup token.
- [ ] **4.23 Only this machine reaches it.** `ss -ltn | grep 8443` shows `127.0.0.1:8443` and no other address. From your own computer `https://ADDRESS:8443` does not open.
- [ ] **4.24 The way through SSH.** With the `ssh -L` line on your own computer, `https://localhost:8443` opens. The browser warns. The fingerprint in the details of the certificate is the printed one.
- [ ] **4.25 The first sign-in.** A wrong token is refused. The right one makes your account. Afterwards `scripts/start-console.sh` says `The console runs already` and shows no token any more.

**Work**

- [ ] **4.26 The first machine.** **Machines, Add a machine** with the address `172.30.77.11`. The page shows commands for the machine. The key in them is the line that begins with `restrict ssh-ed25519`: let it in with `scripts/start-test-targets.sh --console-key "restrict ssh-ed25519 ..."`, and press **I did it, go on**. The page then shows a fingerprint. Paste the line of the same kind that the script has printed and press **Compare**. The login is checked at once, and **Start the first scan** appears.
- [ ] **4.27 An address that is not yours.** Adding a machine with the address `198.51.100.7` is refused, with the reason.
- [ ] **4.28 The first scan.** **OpenSSH is out of date** stands on the dashboard. Its page has the installed version, the version that has the fix, a command to copy, and under **Does it apply here?** the answer **Yes** for CVE-2024-6387 with the setting that was read.
- [ ] **4.29 The machine is off.** `scripts/stop-test-targets.sh ssh-vuln`, then **Scan now** on the page of the machine. It says **It did not answer**, the dashboard says **Not scanned**, **Settings, Logins and keys** names the machine, and OpenSSH is still open.
- [ ] **4.30 The machine is repaired.** `scripts/start-test-targets.sh ssh-vuln`, then `scripts/start-test-targets.sh --updated`. On the page of OpenSSH press **Scan again to check**. It says that the machine is fixed, and the **History** of the machine names the packages that were updated.
- [ ] **4.31 Another host key.** `scripts/start-test-targets.sh --new-host-key`, then **Scan now**. Nobody logs in, and **Settings, Logins and keys** shows the old and the new fingerprint. An admin has to decide.

**Version data**

- [ ] **4.32** `scripts/get-version-data.sh --for debian` ends after a minute or two, says `this data is for tests`, and names Debian 12 and 13. **Update now** under **Settings, Detection content**, then **Scan now**: some 20 more things to fix on the old target and about 10 that wait for the maker, with some 350 CVEs, most of them **Not checked** and **Not rated**.
- [ ] **4.33 Without the internet.** Disconnect the adapter with the way to the internet and start the script again. It says `the older data stays in use`, exit code 1, and the findings stay.
- [ ] **4.33a A kind that is missing.** After 4.32 alone the page **Settings, Detection content** has four lines under **What is in it**: three of them say **Nothing**. The page of the old target says that the content has no version data about programs and libraries that no distribution packages.
- [ ] **4.33b Everything.** `scripts/get-version-data.sh` in the evening: the first run takes one to two hours. At its end `WHAT IS IN THE DATA NOW` has files for all four kinds. **Update now**, and the four lines of the page have numbers. After the first part it says `PART ONE IS DONE`, and a Linux machine can be scanned. Its flaws have a severity now. Stop the script once after that with Ctrl-C and start it again: it says that the packages of Linux distributions are done, and goes on with the makers.
- [ ] **4.33c A recorded Windows.** `docs/WINDOWS_TESTING.md` section 0.

**When something goes wrong**

- [ ] **4.34 Backup, loss, restore.** `cp ~/provaset-data/console/master.key ~/copy-of-the-key`, `scripts/backup-console.sh`, `scripts/stop-console.sh`, `mv ~/provaset-data/console ~/lost`. Now `scripts/restore-console.sh FILE` says that it needs the master key. `scripts/restore-console.sh --master-key ~/copy-of-the-key FILE` brings everything back: sign in with your password, the machines are there, and a scan works.
- [ ] **4.35 The wrong key.** `head -c 32 /dev/urandom | base64 > ~/other-key`, then `scripts/restore-console.sh --master-key ~/other-key FILE`. It says that this is not the key of the backup, and changes nothing.
- [ ] **4.36 The port is taken.** `scripts/stop-console.sh`, then `python3 -m http.server --bind 127.0.0.1 8443 &`. `scripts/start-console.sh` says that port 8443 is in use. `scripts/start-console.sh --port 9443` works, with the new number in the SSH line. End the other program with `kill %1`, and go back with `--port 8443`.
- [ ] **4.37 A lost password.** `scripts/reset-admin.sh somebody` names the admins. `scripts/reset-admin.sh NAME` prints a password. The old one is refused, and the new one leads to a page that asks for another.
- [ ] **4.38 An update.** `scripts/update-console.sh` builds, makes a backup and ends with `Done`. Users, machines and findings are as before.
- [ ] **4.39 A new master key.** `scripts/change-master-key.sh`, then a scan. It works without any change on the machines.
- [ ] **4.40 Restart.** `sudo reboot`. After a minute the console answers again without a command from you.
- [ ] **4.41 Stopped stays stopped.** `scripts/stop-console.sh`, `sudo reboot`. The console does not run. `scripts/start-console.sh` starts it with everything in it.

## 4b. Test plan for the search for devices

The page is **Settings, Discovery**. Here the answers are read through the API, with a token of an operator (**Settings**, **API and screens**): `curl -sk -H "Authorization: Bearer TOKEN" https://localhost:8443/api/v1/...`.

- [ ] **4b.1 The network.** In the configuration write the network of your test machines with a name: `discovery_networks: [{name: Lab, network: 192.168.56.0/24}]`, and start the console again. `/api/v1/discovery-networks` shows it with the profile `careful`.
- [ ] **4b.2 The search.** Before it: write down which machines are on, and one address that nobody has. Start with `-X POST -H "Content-Type: application/json" -d '{"name": "Lab"}' .../api/v1/discoveries`. After at most two minutes `.../discoveries/ID` says `completed`.
- [ ] **4b.3 What it found.** `.../discoveries/ID/hosts` has every machine that is on and not the free address. A Debian or Ubuntu machine has `product` and `version` with the SSH greeting as `source`. Whatever has `"known": false` shows in `answers` what it said.
- [ ] **4b.4 What it sent.** `.../discoveries/ID/record` has one line for each contact.
- [ ] **4b.5 The stop.** Start again and post to `.../discoveries/ID/cancel` after ten seconds. The state is `cancelled` within five seconds.
- [ ] **4b.6 Lists only.** Set `profile: lists-only` and start the console again. A search answers with an error that says that nothing is ever sent there, and a scan of a machine in it fails with the same words.

## 5. Test plan, part two: real machines

No line in this section has been tried on a virtual machine or on hardware. Lines 5.1.1 to 5.1.8 and 5.4.1 were played through with a container that has systemd, sudo and the old SSH package, and gave the expected results. All other results are expected from the way the scanner is built. Differences are the reason for the test, so please report all of them, also small ones.

### 5.1 Target A: old Debian

1. Create the machine with the host-only adapter only. Install from the Debian 12.5 file. Let the installer go on without a network, choose no network mirror, and select "SSH server" and "standard system utilities".
2. Copy the preparation script to it, from the scanner machine: `scp scripts/prepare-target.sh YOUR-NAME@ADDRESS-OF-A:`
3. On the scanner machine, `scripts/scan-ssh.sh --show-key` prints one line. Type that line on target A. Add `--from ADDRESS-OF-THE-SCANNER` to it. When A has no sudo, become root with `su -` and leave the word `sudo` out.
4. The script prints the fingerprints of A. Leave them on the screen.

- [ ] **5.1.1 First contact.** `scripts/scan-ssh.sh ADDRESS-OF-A` shows a fingerprint and asks. It is one of those on the screen of A. Answer `y`.
- [ ] **5.1.2 A real finding.** CVE-2024-6387 is `Exposed`, installed `1:9.2p1-2+deb12u2`.
- [ ] **5.1.3 A real setting.** On A: `echo 'LoginGraceTime 0' | sudo tee /etc/ssh/sshd_config.d/test.conf && sudo systemctl reload ssh`. The next scan says `Affected, not exposed`. Then remove the file: `sudo rm /etc/ssh/sshd_config.d/test.conf && sudo systemctl reload ssh`.
- [ ] **5.1.4 A setting that the account may not read.** On A: `sudo chmod 600 /etc/ssh/sshd_config`. The next scan still says `Exposed`, with a note that something could not be evaluated. It must not become better because less could be read. Take it back: `sudo chmod 644 /etc/ssh/sshd_config`.
- [ ] **5.1.5 A service that is off.** On A, in its own window and not over SSH: `sudo systemctl disable --now ssh`. The scan says that the machine could not be reached. Switch it on again: `sudo systemctl enable --now ssh`.
- [ ] **5.1.6 The update.** Give A the NAT adapter as well, and type these two lines on A. The next scan names neither CVE-2024-6387 nor CVE-2025-26465. Do this scan before A restarts.

  ```sh
  printf 'deb http://deb.debian.org/debian bookworm main\ndeb http://security.debian.org/debian-security bookworm-security main\n' | sudo tee /etc/apt/sources.list
  sudo apt update && sudo apt upgrade -y
  ```

- [ ] **5.1.7 Installed again.** On A: `sudo rm /etc/ssh/ssh_host_*_key* && sudo ssh-keygen -A && sudo systemctl restart ssh`. The scan stops with `THE HOST KEY CHANGED`. `scripts/scan-ssh.sh --forget ADDRESS-OF-A` and a comparison of the new fingerprint make it work again.
- [ ] **5.1.8 Switched off.** Turn A off. The scan says `NOT SCANNED` after about 15 seconds at the latest.
- [ ] **5.1.9 The disk of A.** While A is off, mount its disk read-only on the scanner machine and use `scripts/scan-image.sh --directory /mnt/disk`. The system and the number of packages are those of the scan over SSH. More entries are "not decided".

### 5.2 Target B: SELinux

- [ ] **5.2.1** `getenforce` on B says `Enforcing`. `prepare-target.sh` ends with `Done`, and the login of the scan works. When it is refused, that is the most likely fault in this list: send the output of `sudo ausearch -m avc -ts recent`.
- [ ] **5.2.2** The scan names Rocky Linux and a plausible number of packages. `rpm -qa | wc -l` on B shows the real one.
- [ ] **5.2.3** With content that has the version data of Rocky Linux: run `sudo dnf updateinfo list --security --with-cve | grep -o "CVE-[0-9-]*" | sort -u | wc -l` on B. The scan shows as many flaws with an update, or a few more. It must never show fewer. After `sudo dnf -y update` and a restart both show none. Without that data the flaws of OpenSSH are `Version unknown`.

### 5.3 What containers could never show

For these the containers could not even give a hint. The first three cannot give a finding with this build, because no detection asks for them yet. Please collect the values anyway: they are what the next detections are checked against.

- [ ] **5.3.1 The kernel that runs and the one that is installed.** After an update both differ until the restart. On A, before and after the restart: `uname -r; ls /boot/vmlinuz-*`. On B: `uname -r; rpm -q kernel`.
- [ ] **5.3.2 A restart that is pending.** On the scanner machine after an update of the system: `cat /run/reboot-required`. For the scanner machine `scripts/collect-results.sh` stores this and the kernels.
- [ ] **5.3.3 Programs that still use an old library.** On A directly after 5.1.6 and before the restart: `sudo lsof -n 2>/dev/null | grep -E 'DEL.*\.so' | awk '{print $1}' | sort -u`.
- [ ] **5.3.4 Services of a real systemd.** `scripts/scan-ssh.sh --facts ADDRESS-OF-A` stores what the scanner read. Compare the part `unit` with `systemctl is-enabled ssh` and `systemctl is-active ssh` on A.
- [ ] **5.3.5 Real open ports.** In the same file, compare `listeners` with `ss -lntu` on A. On Ubuntu 24.04 systemd holds port 22 for the SSH server: run `scripts/prepare-target.sh` on the scanner machine too, scan its own address, and look whether port 22 is there.
- [ ] **5.3.6 AppArmor.** `sudo aa-status` on the scanner machine lists the profile `docker-default`, and 4.1 to 4.9 work with it. `sudo journalctl -k | grep -i denied` shows nothing about Provaset.
- [ ] **5.3.7 sudo.** `sudo -l -U provaset` on A says that the account may not use sudo.

### 5.4 The end

Do part 5.5 before this one: it needs both targets.

- [ ] **5.4.1** `sudo sh prepare-target.sh --undo` on A and B removes the account. The next scan is refused.
- [ ] **5.4.2** `scripts/stop-test-targets.sh --images` removes the vulnerable containers and their images.

### 5.5 Care and control

Scan both targets with the web console for these lines, not with `scan-ssh.sh`: `docs/CONSOLE_GUIDE.md` section 4 adds them. In each line, `DEVICE` is the network adapter that the scan comes through. `ip -brief address` names it. Type the commands in the window of the virtual machine itself and not over SSH.

A usual scan takes a few seconds, which is short for 5.5.2 to 5.5.4. Do line 5.5.6 first and leave its slow line on for these: then a scan takes longer.

- [ ] **5.5.1 What a scan costs.** On A, before and after a scan: `sudo cat /sys/fs/cgroup/system.slice/ssh.service/cpu.stat /sys/fs/cgroup/user.slice/cpu.stat`. Both numbers `usage_usec` together grow by well under 1,000,000, which is one second. Write them down.
- [ ] **5.5.2 The connection breaks.** While the page of the scan says `Reading packages and settings`, on A: `sudo ip link set DEVICE down`. The scan ends after about half a minute with `The connection was lost while the machine was being read`. A counts as not checked, and all of its findings are still open. Take it back: `sudo ip link set DEVICE up`.
- [ ] **5.5.3 The machine falls silent.** Scan A and B. Meanwhile let your program for virtual machines pause A for two minutes. The same as in 5.5.2, and the scan of B is not held up.
- [ ] **5.5.4 Stop.** Scan A and B, press **Stop**, type a reason, press **Stop everything**. Right after it, on the scanner machine: `sudo nsenter --net --target "$(sudo docker inspect -f '{{.State.Pid}}' provaset-console)" ss -tn`. No line has port 22. A plain `ss -tn` does not help, because the console has a network of its own. Then `sudo reboot`. The console still says that everything is stopped, by whom and why. Press **Go on**: nothing starts, and the page of the scan offers to scan the rest.
- [ ] **5.5.5 A window that is too short.** Write `machines_at_once: 1` into the configuration (`docs/CONSOLE_GUIDE.md` section 15), and leave the slow line of 5.5.6 on, on A and on B, with `100kbit` in the place of `1mbit`. Add three of the test targets of part one. Make a plan for all five that may start machines for one minute only. After the first evening the page of the scan names those that were not started in time, and a message, when a mail server is set up, says `The next run begins with them.` After the second evening each of the five was tried. Both evenings have to be different days in UTC, because the queue counts days. Write `4` again afterwards.
- [ ] **5.5.6 A slow line.** On A: `sudo tc qdisc add dev DEVICE root tbf rate 1mbit burst 32kbit latency 400ms`. A scan takes longer and has the same findings as before. Take it back: `sudo tc qdisc del dev DEVICE root`.

## 6. When something is wrong

Go on with the next line when you can. Then, on the scanner machine:

```sh
scripts/collect-results.sh --note "4.10: still Exposed after the update"
```

The script shows what goes into the file and asks. It prints the command that copies the file to your own computer. Send back:

1. the file `provaset-results-....tar.gz`,
2. the number of the line in this plan, what you expected and what you saw, in your own words,
3. for a wrong result on a target: scan it once more with `scripts/scan-ssh.sh --facts ADDRESS` before you make the file. Then the file holds what the scanner read, and the mistake can be repeated without your machine,
4. from the target the output of `cat /etc/os-release; uname -r; systemctl --failed`.

There are no private keys, tokens or passwords in the file. **There are names, addresses, installed programs, open ports and flaws of your machines in it.** Do not put it into a public place. Look into it first with `tar -tzf FILE` when you are in doubt.

| What you see | What to do |
| --- | --- |
| `Docker does not answer` | `sudo systemctl start docker`, then `sudo systemctl status docker` |
| `This is not the expected key` or `is not the expected one` during the installation | Stop. Something between you and `download.docker.com` changes the traffic, or Docker changed its key. Do not go around it, report it |
| `certificate` errors during the installation | Check the clock with `date`. In a company network a proxy may inspect the traffic: see the end of `scripts/install.sh --help` |
| `The network 172.30.77.0/24 could not be made` | It is in use. Take another one: `PROVASET_TARGETS_NET=10.99.77 scripts/start-test-targets.sh`, and put the same words in front of the other commands for test targets |
| Building stops with `no space left on device` | `sudo docker builder prune` frees what building left behind. A larger disk is better |
| `Another machine answers` or `THE HOST KEY CHANGED` and you do not know why | Do not go on. Two machines may have the same address, for example after copying a virtual machine |

## 7. Taking everything away

The simplest way is to delete the virtual machines. To keep the scanner machine and remove Provaset:

```sh
scripts/stop-test-targets.sh --images
scripts/start-console.sh --close
scripts/stop-console.sh
sudo docker compose -p provaset-host down --volumes
sudo docker network rm provaset-console_default
sudo docker image rm provaset:dev provaset-tools:dev provaset:last-console provaset-tools:last-console
```

`--close` comes before the stop, because it also takes back the setting that `--open` has written into `/etc/sysctl.d`. The first line, and the one with `provaset-host`, have nothing to do when you started neither.

Then delete the directories `provaset` and `provaset-data` in your home directory. The second one holds your reports, the console with its backups, and the keys. Docker stays installed. `sudo apt remove docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin` removes it.

## 8. What was tested before you, and what was not

The scripts were run on 25 December 2026 in fresh Debian 12 and Ubuntu 24.04 containers with systemd, sudo, a real SSH server and Docker Engine 29.10.2 inside, on x86-64. A container is close to a machine and is none: see section 5.3.

On 26 December 2026 the program of version 0.4.0 was tried again. Three containers were made from the files of the cloud images of Ubuntu 24.04, of Debian 12.5 from February 2024 and of Rocky Linux 9.9. Provaset ran on the first one. The other two were in a network of their own without a way out.

| Tested there | Not tested |
| --- | --- |
| The installation with a second run, `--dry-run`, and refusals | A real virtual machine, hardware, or an ARM processor |
| Lines 4.1 to 4.20 as they stand here, on both systems. Line 4.20 with a new build on Ubuntu only | A restart of a whole machine. The container was restarted, not a kernel |
| `prepare-target.sh` with login, scan and `--undo` on Debian 12, Ubuntu 24.04, Alpine 3.22 and a RHEL 9.3 system | The same with SELinux switched on, and with an SSH server that limits who may log in |
| Another machine on the network cannot reach the test targets | A desktop system, other versions of Debian and Ubuntu, Docker without root |
| An account with sudo with and without a password, an account in the group `docker`, and root | `--directory` with the disk of a virtual machine. Only plain directories were tried |
| An installation through a proxy that inspects TLS | The direct way to the internet, without a proxy |
| Lines 4.1 to 4.20 again on 26 December 2026, on Ubuntu 24.04 | The same on Debian 12 with this version |
| Three machines together, on 26 December 2026: installation, all version data, and the console over the line with `ssh -L` in a real browser on another computer. Both targets added as the pages say, scanned, CVE-2024-6387 repaired and closed. The whole Debian updated and started again. Three reports, a backup, loss and restore, `update-console.sh` with the same version. The same way to the first report a second time without a browser and without a terminal | The three as virtual machines. The containers ran on the kernel of their host, and the two targets were made to name the kernel of their own system. A person at the browser: a program pressed the buttons. An update from an older version |
| The installation with 3 GB of memory and no swap space. The programs that build took 1.4 GB, and 1.9 GB while the console ran. `get-version-data.sh` took 1.5 GB. With 1.7 GB, no swap space and the console running, building did not end within 7 minutes | Swap space. The machine had none |
| An empty Debian 13 on 1 January 2027, a container with systemd, Docker of its own, 3 GB of memory and 2 processors, behind a proxy that inspects TLS: installation as the guide says (4 minutes), the console, all version data with one command, stopped with Ctrl-C in the second part and started again, an update in between. `docs/REVIEW.md` has the numbers | A virtual machine, and a first run on it that asks the makers for every notice. The 5,000 notices were put there from an earlier run, to ask nobody twice |
| The steps of `README.md` on 2 January 2027, with the images from GitHub, on an empty Debian 13: a container with systemd, 2 processors and 4 GB of memory, behind a proxy that inspects TLS. Getting it took 17 seconds, the installation 71, the start of the console 13, and the version data for Linux 16 minutes. A Debian 12 was added with the block of commands that the page shows, and scanned. The key was tied to one address, and the access was taken away again. Then the page said "The login was refused", and every finding stayed | A virtual machine. A person at the browser: a program pressed the buttons. The version data of the makers, which takes one to two hours more |
| The steps of `README.md` a second and a third time on 2 January 2027, after somebody had followed them and found 23 things. The third time the branch itself, with the images built there: installation 159 seconds, `--open` with one and with two addresses, a machine without a name, version data for Debian alone 50 seconds, a scan with 20 packages "Not rated", version data for Debian and Red Hat in 234 seconds, a scan that rated all of them, a report as PDF, and everything taken away as section 7 says, with no container, volume or image left | The same as in the line before. With the images from GitHub this state was not tried: they are made when it is on `main` |
| The console with its scripts, as `lab/console_kit` plays it: installation, first sign-in, a machine with a finding, version data for Debian, backup, loss and restore, an update that works and one that does not, another master key, the port opened and closed, a wrong key, a port in use, a full disk, a lost password, a restart. With `curl` in the place of a browser. On 26 December 2026 again with this version, on both systems, each in one go and with version data. On 2 January 2027 with the pages of design A, on both systems on the computers of GitHub (the job "Console kit" of `ci`, started by hand), on Debian with version data | Lines 4.21 to 4.41 by a person with a browser. The way through SSH from another computer. More than one machine at a time in the kit |

`make console-kit` plays the scripts of the console on both systems. `make check-scripts` repeats a part of this without Docker, and `make check-packaging` reads the scripts for things that they must never do.
