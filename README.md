# Provaset

A vulnerability scanner for your own machines, in one container with a web console. It reads versions **and** settings, says what to fix first, and whether a flaw applies on that machine.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.webp">
  <img src="docs/images/dashboard-light.webp" width="1280" alt="The dashboard: 16 things to fix, 11 of them high and 5 medium, 3 used in attacks. Below it the six to fix first with the version to update to and how late each one is, the trend of 12 weeks, and the last scan with the machines that could not be read.">
</picture>

All pictures show sample data. This is a prototype: read [what is not ready](#what-is-not-ready) before you rely on a result.

## Deploy it

On a machine with Debian 12, Debian 13 or Ubuntu 24.04, 2 processors, 4 GB of memory and 25 GB of free disk. Log in as a normal user who may use `sudo`.

**1. Get Provaset.** Less than a minute.

```sh
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Truvis/AIP-Provaset.git provaset
cd provaset
```

**2. Install it.** One to three minutes. This installs Docker when it is missing, and fetches the images that GitHub has built from this source code, about 100 MB.

```sh
scripts/install.sh --yes
```

**3. Start the console.** Less than a minute. Press Enter for the networks that it may scan, or type others. Read the warning and answer `y`.

```sh
scripts/start-console.sh --open "$(hostname -I | awk '{print $1}')"
```

Leave its last lines on the screen: the address, the fingerprint of the certificate and the **setup token**. Put a copy of the master key that it names into your password manager.

**4. Open the address in your browser,** for example `https://192.0.2.10:8443`. The browser warns, because the console made its certificate itself. Compare the fingerprint, then go on. Type the token, and choose a name and a password.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/first-start-dark.webp">
  <img src="docs/images/first-start-light.webp" width="360" alt="The first page of the console, Set up Provaset: fields for the token, your name, the name for the login and the password twice.">
</picture>

**5. Get the version data.** It says which version of each package has the fix. Linux comes first, in 15 to 30 minutes. Programs, Windows and network devices follow, in one to two hours. Later runs take 10 to 30 minutes.

```sh
scripts/get-version-data.sh
```

Leave it running and go on in the browser.

**6. Add the first machine:** Machines, Add a machine. Type its address. The first time press **Make a login**, which makes the SSH key. The console then shows one block of commands. Run it on that machine.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/let-it-in-dark.webp">
  <img src="docs/images/let-it-in-light.webp" width="700" alt="Step 2 of adding a machine, Let Provaset in: a block of commands that makes the user provaset without a password and lets one key in. Below it the lines for Red Hat, Rocky or Alma, for Alpine, and for a user that is there already.">
</picture>

Then compare its host key: run the line that the page shows on that machine, and paste the answer. Provaset logs in only when both are the same.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/compare-the-key-dark.webp">
  <img src="docs/images/compare-the-key-light.webp" width="700" alt="Step 3 of adding a machine, Compare the key: the fingerprint that the machine answered with, the command ssh-keygen that shows it on the machine itself, and a field for the answer.">
</picture>

**7. Scan it.** Wait until the terminal says `PART ONE IS DONE`. Then press **Update now** under Settings, Detection content, and in the last step of the machine **Start the first scan**. It takes some seconds.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/first-result-dark.webp">
  <img src="docs/images/first-result-light.webp" width="932" alt="The page of a machine after its scan: one critical thing to fix, the Linux kernel is out of date, with the version to update to. 77 of its 1,178 CVEs apply here. 8 packages wait for an update from Debian.">
</picture>

| Afterwards | Do this |
| --- | --- |
| New version data | `scripts/get-version-data.sh`, best every night ([how](docs/CONSOLE_GUIDE.md#9-every-day-every-month)) |
| Update Provaset | `git pull`, then `scripts/update-console.sh`. It makes a backup first, and goes back when the new version does not start |
| Backup | `scripts/backup-console.sh` |
| Stop and start | `scripts/stop-console.sh`, `scripts/start-console.sh` |
| Open it only for yourself | Leave `--open` away in step 3. The script shows the way through SSH |
| Something does not work | `scripts/check-machine.sh`, and [what to do](docs/CONSOLE_GUIDE.md#16-when-something-goes-wrong) |

Never open the console to the internet: it holds the keys to your machines. Everything after this is in the [guide](docs/CONSOLE_GUIDE.md).

## What you need

| Machine | How many | Why |
| --- | --- | --- |
| **For Provaset:** Debian 12, Debian 13 or Ubuntu 24.04, x86-64, 2 processors, 4 GB, 25 GB of disk. A virtual machine is fine | 1 | Enough for about 100 machines |
| **To scan:** Debian 13 | 1 | The only system whose flaws were read one by one. Elsewhere "Does it apply here?" mostly says "Not checked" |
| Ubuntu, Debian 12, Red Hat, Rocky or Alma that lacks some updates | 1 or 2 | You see what to update, and that it closes after the update |
| A server whose programs you know, such as nginx or Redis | 1 | You can compare what runs there with what Provaset says |
| A virtual machine with Windows 11, Server 2022 or Server 2025, with a snapshot | 1 | Windows was tried on throwaway machines only |

Begin with machines that you can restart yourself: no firewall, no domain controller, no storage, nothing in a factory or a hospital. **No machine at hand?** `scripts/start-test-targets.sh ssh-vuln` starts an old one in a container ([how](docs/CONSOLE_GUIDE.md#4-the-first-machine)). On a Proxmox server one block of text builds three ([how](docs/PROXMOX_LAB.md)). **To test everything,** go through the [test plan](docs/VM_TESTING.md#4-test-plan-part-one-one-machine).

Only scan machines that you own or may scan.

### Give Provaset access

| System | How | What it may do |
| --- | --- | --- |
| **Linux** | The block of commands from step 6. It makes the account `provaset` | Log in with one key and read what every user of the machine can read. No password, no `sudo`, no forwarding of connections, and it cannot change its own key. What only root can read is "Not checked" |
| **Windows** | Choose Windows in step 6. The page gives you one script and the lines for it ([step by step](docs/WINDOWS_SSH.md)) | Get one document with facts about the machine, and nothing else, from the address of Provaset only |
| **Firewalls, switches, storage** | An SNMPv3 user that may only read, or a key. From the command line, the console has no page for them yet ([steps](docs/DEVICES.md#0-ask-one-device)) | Ask for the version |
| **VMware vCenter, ESXi** | Nothing to set up. From the command line too ([steps](docs/DEVICES.md#0-ask-one-device)) | Ask for the version, which every visitor gets |

To tie the Linux key to one address, put `from="192.0.2.10",` in front of `restrict` in the block, with the address of Provaset.

### Take the access away

| On | Do this |
| --- | --- |
| **Linux** | `sudo userdel provaset && sudo rm -r /home/provaset` |
| **Windows** | The same script with `-Undo` ([how](docs/WINDOWS_SSH.md#take-it-back)). It removes the account, the key, the task, the rule of the firewall, and the SSH server when the script has installed it |
| **Devices** | Delete the user on the device |

Then remove the machine in the console. Without that it stays in the list as "Not scanned", and its findings stay open.

## What it does

**It says whether a flaw applies.** One entry is one thing to fix. Below the steps stands what the flaw takes, and what was read on the machine.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/vulnerability-dark.webp">
  <img src="docs/images/vulnerability-light.webp" width="884" alt="One vulnerability, Linux kernel is out of date: the version to update to, the commands, and the answer to Does it apply here. Yes for 77 of 1,178 CVEs, not checked 625, only if 9, protected 59, not in use 408. For one of them it lists what it takes and what was read, such as kernel.unprivileged_userns_clone 1, and the setting that shuts it out until the update is in.">
</picture>

**It shows what runs on a machine,** with the version, the package, the account and who can reach it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/machine-dark.webp">
  <img src="docs/images/machine-light.webp" width="932" alt="Services and ports of one machine: sshd on 22, nginx on 443 and rsyslogd on 514 for the whole network, chronyd on 323 for this machine only, and the Linux kernel, cron and dockerd without a port.">
</picture>

**You see what a scan does.** Each machine has its step, its result and its log, and **Stop** ends it within a second.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/scan-dark.webp">
  <img src="docs/images/scan-light.webp" width="932" alt="A scan of 41 machines at 12 percent: four machines are being read, four are done with their number of things to fix, and each one has a log and a Stop button.">
</picture>

**It makes reports:** a management summary, a work list, one machine, proof of fixes, all data. Once or regularly, as PDF, Word, Excel, CSV or text.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.webp">
  <img src="docs/images/report-light.webp" width="1032" alt="A management summary as PDF: 16 vulnerabilities to fix, none is critical, with the numbers by severity, a chart of 12 weeks, and what needs a decision.">
</picture>

**It says where its knowledge comes from,** how old it is, what is missing, and who has approved it. It loads only what is signed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/content-dark.webp">
  <img src="docs/images/content-light.webp" width="714" alt="The settings of the detection content: version 42, up to date, 7 checks, 62,484 CVEs, approved by nobody yet, read by a person none yet. Below it the data for Linux, programs and Windows with its day, and nothing for network devices, so no flaw of these is found.">
</picture>

| It looks for flaws in | That is |
| --- | --- |
| Linux | Packages of Debian, Ubuntu, Red Hat, Alma, Rocky, SUSE, openSUSE, Alpine, Amazon Linux 2023 and Azure Linux |
| Programs without a package | 66 programs such as Jenkins, Confluence and Tomcat, and 63 libraries such as Log4j and Struts |
| Windows | Windows, Exchange, SQL Server, SharePoint, Office, .NET, and about 70 programs that are often attacked |
| Devices | The version of 40 systems of firewalls, switches, storage and VMware |

## What it does not do

- It installs no update and changes nothing on a machine.
- It attacks nothing. There is no exploit code in it.
- It does not find every flaw. No scanner does, and this one knows fewer products than Nessus.
- It does not look into containers. It counts them and says so.
- It does not read macOS.
- It has no agent, no sign-in with a company account, and no second console that takes over.

## What is not ready

- **No person has approved a check or version data.** The 19 checks were written by a model, the version data by a program from public lists. Every page and report says so.
- **The daily run that builds new checks is not switched on.** It comes in a pull request of its own.
- **"Does it apply here?"** was read for Debian 13, and for its kernel for one build: 6.12.122-1. With another build most flaws of the kernel are "Not checked".
- **The 12 harmless tests are off** until you switch them on ([how](docs/RUNBOOK.md#73-the-part-that-may-only-add)).
- **Windows** over the network was tried on fresh machines with Server 2022, Server 2025 and Windows 11, and on none that people use. Domain controllers are refused.
- **Devices:** no real appliance was asked. The ways in were tried with simulators, VyOS and written answers.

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

| Read | For |
| --- | --- |
| [Developing](docs/DEVELOPING.md) | Build, test, the lab, how a check gets to a scanner, every directory and document |
| [Command line](docs/COMMAND_LINE.md) | The scanner without the console: a mounted disk, SSH, as a service, exit codes |
| [Writing a check](docs/AUTHORING.md) | The format, and what a reviewer looks at |
| [Security](docs/SECURITY.md) | Threats, keys, what is missing |
| [Sources](docs/SOURCES.md) | Every public list, its publisher and its licence |
| [Changes](docs/CHANGELOG.md) | What an update changes for you |

**Only the image:** `ghcr.io/truvis/provaset:latest`, for x86-64, built by GitHub from `main`. `gh attestation verify oci://ghcr.io/truvis/provaset:latest --repo Truvis/AIP-Provaset` proves where it comes from. The scripts are still the way to go: they make the keys and sign the content that it needs. On other processors they build it.
