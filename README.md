# Provaset

A vulnerability scanner for your own machines, in one container with a web console. It reads versions **and** settings, says what to fix first, and whether a flaw applies on that machine.

<a href="docs/images/dashboard-light.webp">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.webp">
  <img src="docs/images/dashboard-light.webp" width="776" alt="The dashboard: 16 things to fix, 11 of them high and 5 medium, 3 used in attacks. Below it the six to fix first, each with the version to update to, the machines, how late it is and who does it.">
</picture>
</a>

Sample machines, as in all pictures. Click one to see it large. This is a prototype: read [what is not ready](#what-is-not-ready) before you rely on a result.

## Deploy it

**You need one machine,** virtual or not: Debian 12, Debian 13 or Ubuntu 24.04, x86-64, 2 processors, 4 GB of memory, 25 GB of free disk. That is enough to scan about 100 machines (calculated). Log in as a normal user who may use `sudo`.

**1. Get Provaset.** Less than a minute.

```sh
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Truvis/AIP-Provaset.git provaset
cd provaset
```

**2. Install it.** One to three minutes. It installs Docker when that is missing, and fetches the images that GitHub built from this source code, about 100 MB.

```sh
scripts/install.sh --yes --no-start
```

**3. Start the console.** Less than a minute. Press Enter for the networks that it may scan, or type others. Read the warning and answer `y`.

```sh
scripts/start-console.sh --open
```

With several addresses the script may ask which one your own computer reaches. Leave its last lines on the screen: the address, the fingerprint of the certificate and the **setup token**. Put a copy of the master key that it names into your password manager.

**4. Open the address in your browser,** for example `https://192.0.2.10:8443`. The browser warns, because the console made its certificate itself. Compare the fingerprint, then go on. Type the token, and choose a name and a password. Then set up the one-time code, or press **Later**.

**5. Get the version data.** It says which version of each package has the fix. The first run loads about 4 GB. Linux comes first, in 15 to 30 minutes. Programs, Windows and network devices follow, in one to two hours.

```sh
scripts/get-version-data.sh
```

Leave it running and go on in the browser. Only to try it, add `--for debian`: one or two minutes, and most flaws are "Not rated".

**6. Add the first machine:** Machines, Add a machine. Type its address. The first time press **Make a login**, which makes the SSH key. Then run the block of commands that the page shows on that machine.

<a href="docs/images/let-it-in-light.webp">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/let-it-in-dark.webp">
  <img src="docs/images/let-it-in-light.webp" width="700" alt="Step 2 of adding a machine, Let Provaset in: a block of commands that makes the user provaset without a password and lets one key in. Below it the lines for Red Hat, Rocky or Alma, for Alpine, and for a user that is there already.">
</picture>
</a>

Compare its host key: run the next line there too, and paste the answer. Provaset logs in only when both are the same.

<a href="docs/images/compare-the-key-light.webp">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/compare-the-key-dark.webp">
  <img src="docs/images/compare-the-key-light.webp" width="700" alt="Step 3 of adding a machine, Compare the key: the fingerprint that the machine answered with, the command ssh-keygen that shows it on the machine itself, and a field for the answer.">
</picture>
</a>

**7. Scan it.** Wait until the terminal says `PART ONE IS DONE`, or until the run for Debian alone has ended. Press **Update now** under Settings, Detection content. Then open the machine under Machines and press **Scan now**. It takes some seconds.

<a href="docs/images/first-result-light.webp">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/first-result-dark.webp">
  <img src="docs/images/first-result-light.webp" width="932" alt="The page of a machine after its scan: one thing to fix, the Linux kernel is out of date, severity high, update to 6.12.124-1. 105 of its 976 CVEs apply here. 51 packages wait for an update from Debian.">
</picture>
</a>

The numbers come from a scan of a real Debian 13 with the kernel 6.12.122-1. Its flaws were read, and so were those of 6.12.124-1. With most other kernels they are "Not checked" ([why](#what-is-not-ready)).

**8. Make a report:** Reports, **Make PDF**, then the button with PDF at the top right. There are five kinds, once or regularly, also as Word, Excel, CSV or text.

<a href="docs/images/report-light.webp">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.webp">
  <img src="docs/images/report-light.webp" width="1032" alt="A management summary as PDF: 16 vulnerabilities to fix, none is critical, with the numbers by severity, a chart of 12 weeks, and what needs a decision.">
</picture>
</a>

| Afterwards | Do this |
| --- | --- |
| New version data | `scripts/get-version-data.sh`, every night, at the latest every 14 days ([how](docs/CONSOLE_GUIDE.md#9-every-day-every-month)) |
| Update Provaset | `git pull`, then `scripts/update-console.sh`. It makes a backup first, and goes back when the new version does not start ([back later](docs/RUNBOOK.md#81-back-to-the-version-of-before)). When it ends with `ONE MORE STEP`, run that command too |
| Backup | `scripts/backup-console.sh` |
| Checks for attacked flaws, built every day and read by nobody | `scripts/take-daily-checks.sh`, when the repository has them ([how](docs/RUNBOOK.md#73-the-key-that-may-only-add)). They can find more and hide nothing |
| Stop and start | `scripts/stop-console.sh`, `scripts/start-console.sh` |
| Close the port | `scripts/start-console.sh --close`. It shows the way through SSH |
| It does not work | `scripts/check-machine.sh`, and [what to do](docs/CONSOLE_GUIDE.md#16-when-something-goes-wrong) |
| Remove Provaset | [The commands](docs/VM_TESTING.md#7-taking-everything-away) |

Never open the console to the internet: it holds the keys to your machines. Everything after this is in the [guide](docs/CONSOLE_GUIDE.md).

## What you need

The machine for Provaset, and some to scan:

- **One Debian 13.** It has the most answers to "Does it apply here?": 49 packages were read, in the versions of December 2026, and the kernels 6.12.122-1 and 6.12.124-1. Everything else is mostly "Not checked".
- **One or two with Ubuntu, Debian 12, Red Hat, Rocky or Alma** that lack some updates. Update them, and see that the flaws close.
- **A server whose programs you know,** to compare what runs there with what Provaset says.
- **A virtual machine with Windows 11, Server 2022 or Server 2025,** with a snapshot.

Begin with machines that you can restart yourself: no firewall, no domain controller, no storage, nothing in a factory or a hospital. **Only scan machines that you own or may scan.**

**No machine at hand?** `scripts/start-test-targets.sh ssh-vuln` starts an old one in a container ([how](docs/CONSOLE_GUIDE.md#4-the-first-machine)). A script builds three on a Proxmox server ([how](docs/PROXMOX_LAB.md)). Nobody has tried it on a real one. **To test everything,** go through the [test plan](docs/VM_TESTING.md#4-test-plan-part-one-one-machine).

### Give Provaset access

- **Linux:** the block of commands from step 6. It makes the account `provaset`: an ordinary user with one key, without a password and without `sudo`. It cannot forward connections or change its key. What only root can read is "Not checked". To tie the key to the address of Provaset, put `from="192.0.2.10",` in front of `restrict`.
- **Windows:** choose Windows in step 6. The page gives you one script ([step by step](docs/WINDOWS_SSH.md)). Provaset then gets one document with facts about the machine, and nothing else, from its own address only.
- **Firewalls, switches, storage:** an SNMPv3 user that may only read, or a key. Provaset asks for the version, on the command line: the console has no page for devices yet ([steps](docs/DEVICES.md#0-ask-one-device)).
- **VMware vCenter, ESXi:** nothing to set up, every visitor gets the version. On the command line too.

### Take the access away

| On | Do this |
| --- | --- |
| **Linux** | `sudo userdel provaset && sudo rm -r /home/provaset` |
| **Windows** | The same script with `-Undo` ([how](docs/WINDOWS_SSH.md#take-it-back)). It removes the account, the key, the task, the rule of the firewall, and the SSH server when the script has installed it |
| **Devices** | Delete the user on the device |

Then remove the machine in the console: its page, the pencil, **Remove it**. Without that it stays in the list as "Not scanned", and its findings stay open.

## What it does

**It says whether a flaw applies:** what the flaw takes, and what was read on the machine. One entry is one thing to fix.

<a href="docs/images/vulnerability-light.webp">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/vulnerability-dark.webp">
  <img src="docs/images/vulnerability-light.webp" width="884" alt="One vulnerability, Linux kernel is out of date, from 6.12.122-1 to 6.12.124-1: the commands, and the answer to Does it apply here. Yes for 105 of 976 CVEs, not checked 335, only if 51, protected 28, not in use 457. For one of them it lists what it takes and what was read, such as kernel.unprivileged_userns_clone 1, and the setting that shuts it out until the update is in.">
</picture>
</a>

**It shows what runs on a machine,** with the version, the package, the account and who can reach it.

<a href="docs/images/machine-light.webp">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/machine-dark.webp">
  <img src="docs/images/machine-light.webp" width="932" alt="Services and ports of one machine: sshd on 22, nginx on 443 and rsyslogd on 514 for the whole network, chronyd on 323 for this machine only, and the Linux kernel, cron and dockerd without a port.">
</picture>
</a>

**You see what a scan does.** Each machine has its step, its result and its log, and **Stop** ends it within a second.

<a href="docs/images/scan-light.webp">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/scan-dark.webp">
  <img src="docs/images/scan-light.webp" width="932" alt="A scan of 41 machines at 12 percent: four machines are being read, four are done with their number of things to fix, and each one has a log and a Stop button.">
</picture>
</a>

**It loads only what is signed,** and says how old it is, what is missing and who has approved it: Settings, Detection content.

| It looks for flaws in | That is |
| --- | --- |
| Linux | Packages of Debian, Ubuntu, Red Hat, Alma, Rocky, SUSE, openSUSE, Alpine, Amazon Linux 2023 and Azure Linux |
| Programs without a package | 66 programs such as Jenkins, Confluence and Tomcat, and 63 libraries such as Log4j and Struts. For 42 of the programs and all libraries only the flaws that CISA lists as attacked: four of Jenkins, two of Log4j |
| Windows | Windows, Exchange, SQL Server, SharePoint, Office, .NET, and about 70 programs that are often attacked |
| Devices | The version of 40 systems of firewalls, switches, storage and VMware |

## What it does not do

- It installs no update and changes nothing on a machine.
- It attacks nothing. There is no exploit code in it.
- It does not find every flaw. It knows fewer products than Nessus.
- It does not look into containers. It counts them and says so.
- It does not read macOS.
- It has no agent, no sign-in with a company account, and no second console that takes over.

## What is not ready

- **No person has approved a check or version data.** The 19 checks were written by a model, the version data by a program from public lists. Reports and Settings, Detection content say so.
- **The daily run that builds new checks is not switched on** ([how](docs/RUNBOOK.md#73-the-key-that-may-only-add)).
- **The kernel answers are for the usual kernel of Debian 13,** and two builds of it were read: 6.12.122-1 and 6.12.124-1. The next build takes over by itself what code can show to be the same. The rest is "Not checked" until somebody has read it. So are flaws that became known after the reading, and the cloud kernel and the real-time kernel.
- **The 12 harmless tests are not in a fresh installation.** They need a key of their own and a set-up on GitHub ([how](docs/RUNBOOK.md#73-the-key-that-may-only-add)).
- **Windows** was tried from the command line on fresh machines with Server 2022, Server 2025 and Windows 11 for ARM, and on none that people use. Not tried: the console with a real Windows, Windows 11 on Intel or AMD, Windows 10, Server 2019. Exchange, Office and the other programs: written answers only. Domain controllers are refused.
- **Devices and VMware:** no real appliance was asked. The ways in were tried with simulators, VyOS and written answers.

[The whole list](docs/LIMITS.md), and [what reviews and attacks have found](docs/REVIEW.md).

## For developers

You need Go 1.27, Python 3.11 or later, GNU make and Docker.

```sh
make build test vet                  # the scanner and the console, in Go
python3 -m venv .venv && . .venv/bin/activate
pip install -e "./pipeline[dev]"
make pytest check-packaging          # the pipeline that makes the content, in Python
make console-demo                    # the console with sample data, http://localhost:8041/demo
make e2e                             # old and repaired machines, in containers
make readme-pictures                 # the pictures of this page
```

Then: [developing and every directory](docs/DEVELOPING.md), [the scanner on the command line](docs/COMMAND_LINE.md), [writing a check](docs/AUTHORING.md), [security](docs/SECURITY.md), [sources and licences](docs/SOURCES.md), [changes](docs/CHANGELOG.md).

**Only the image:** `ghcr.io/truvis/provaset:latest`, for x86-64. `gh attestation verify oci://ghcr.io/truvis/provaset:latest --repo Truvis/AIP-Provaset` proves that GitHub built it from `main`. Without the scripts you make the keys and sign the content yourself.
