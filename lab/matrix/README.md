# The matrix lab

Old and new versions of real services run on small Linux systems, the scanner logs in to each of them, and every answer is compared with what is true. What is true is written down before anything starts.

**Is a container enough, or does it have to be a virtual machine?** A container is enough for everything that is not the kernel. The systems here are *system containers* (Incus): each has systemd, an SSH server, an address and an account for the scanner, and looks to the scanner like a server. Dozens fit where two virtual machines would. Another kernel, its modules, SELinux in force, Secure Boot and live patches need machines of their own, see [What a container cannot show](#what-a-container-cannot-show).

| File | What it is |
| --- | --- |
| `table.yaml` | The matrix: 41 rows (service, version, system), 85 machines (row and setting), 29 flaws, and what is true for each |
| `files.lock.yaml` | SHA-256 of every package under test |
| `machines.yaml` | What needs a virtual machine, the flaws, and the four machines |
| `setup-host.sh` | Prepares the lab machine once. `--dry-run` shows it, `--undo` takes it back |
| `__main__.py` and the files next to it | Makes, starts, proves, snapshots, scans, compares and removes |
| `tests/` | Tests with stand-ins for Incus and the scanner. No container, no network, no root |

## Set it up

You need a virtual machine with Ubuntu 24.04, 4 processors, 3 to 4 GB of memory and 40 GB of disk or more. On a Proxmox server `docs/PROXMOX_LAB.md` makes it: the machine `provaset-lab`. Log in to it over SSH. After that nothing needs Proxmox.

In the directory of the project, on that machine:

```sh
sudo bash lab/matrix/setup-host.sh --dry-run
sudo bash lab/matrix/setup-host.sh
```

Log out and in again, so that your account may use Incus. The scanner is one file. When `scripts/install.sh` has built the image, take it from there:

```sh
mkdir -p bin && docker create --name take-scanner provaset:dev && docker cp take-scanner:/usr/local/bin/provaset bin/provaset && docker rm take-scanner
```

## Run it

```sh
python3 lab/matrix check
python3 lab/matrix run --only openssh-d12-old
python3 lab/matrix run
```

The second line tries four machines. The first time it also makes the system Debian 12, which takes some minutes. The third line does everything.

**When it is stopped in the middle** (Ctrl-C, an ordinary `kill`, a closed terminal), it takes its running machines away first. After `kill -9` or a power cut nobody can do that. Then the next `run` does it before anything else: containers that go on running, half a system, and its temporary directories. The same line then goes on where it was. Two labs on one machine do not start, also with two work directories.

| Command | Does |
| --- | --- |
| `plan` | Shows the groups and their memory, and changes nothing |
| `run --only openssh debian-12 '*--broken'` | Only these: a row, a service, a system, or a pattern for machines |
| `run --content DIR` | Another content directory, for example with version rows. Normal is `content/` of this tree |
| `run --keep-wrong` | Keeps a machine, stopped, when an answer hides a flaw. `incus start --project provaset-matrix NAME` brings it back, and the snapshot `proven` is its state before the scan |
| `run --memory 1500 --at-once 6` | Smaller groups |
| `memory` | Measures 10, 20 and 40 machines at rest |
| `remove`, `remove --systems` | Takes all containers away, and with the option the systems too |
| `lock` | Writes the checksums of new rows |

Exit status of `run`: 0 good, 1 an answer hides a flaw, or a machine changed or was lost during a scan, 2 the lab could not work, was stopped or is not sealed, 3 some machines could not be tested.

## Read the result

`lab/.out/matrix/last/page.html` is the page for a person (with `--only` it is `part/page.html`), `results.json` next to it the same as data, with the proof of each state. `expectations.json` holds what is true, written before the first machine started.

To read the page on your own computer, type there: `scp ACCOUNT@ADDRESS:provaset/lab/.out/matrix/last/page.html .` and open the file. It needs nothing else and loads nothing.

| Word | Means |
| --- | --- |
| **WRONG, hides a flaw** | The scanner calls a machine safe that is open, or an affected build "not affected". The worst answer. It stands first |
| wrong, but on the careful side | It reports a flaw that the setting closes or the build does not have. A check that looks only at the version does that on purpose |
| says that it does not know | Honest, and a place to get better |
| no check for this flaw yet | Nothing in the content knows this flaw. Silence proves nothing |
| right | |
| Not tested | The machine did not come into its state, so nothing was judged |
| Reported and not foreseen | A flaw that the table does not name for this machine. Somebody has to look whether it is true |

"True" is one of four words. *Open*: the build has the flaw and nothing closes it. *Closed*: the build has it, and the vendor says that this setting closes it. *Repaired*. *Nobody can say*: the vendor's words do not decide, so only "safe" would be a wrong answer.

## What is in the matrix

| Service | Versions | Settings |
| --- | --- | --- |
| OpenSSH | Debian 12 (old, new), Ubuntu 24.04, Rocky Linux 9.3, AlmaLinux 9.3 | default, on, off, broken |
| nginx | Debian 12 (old, new), Debian 11 | default, on, off, broken |
| Apache httpd | Debian 12 (old, new), Debian 11 as a proxy, Debian 11 with 2.4.49 | default, on, off, broken |
| Samba | Ubuntu 20.04, Debian 12 | default, on, off, broken |
| PHP-FPM | Debian 10 behind nginx, Debian 12 (old, new) | default, on |
| PostgreSQL, MariaDB | Debian 12 (old, new) | default, broken |
| Redis | Debian 12 (old, new) | default, off, broken |
| Tomcat | Debian 12 (old, new), and the archive of the project without a package | default, on, broken |
| BIND | Debian 12 (old, new) | default, off, broken |
| Exim, Postfix, CUPS | Debian 12 (old, new) | default, on or off |
| Squid | Debian 12 | default, off, broken |
| sudo, glibc | Debian 12, Ubuntu 20.04, Ubuntu 22.04 | default, on |
| Docker Engine | Debian 12 | default, on |

*On* opens the flaw, *off* closes it. *Broken* is the state that people forget: somebody writes the safe setting with a mistake in the file, the service refuses the file, and **the old process goes on with the old setting**. The file looks safe and the machine is not.

Alpine is not in here. It has no systemd, and its cases stay in the Docker lab (`lab/README.md`).

## Add a row

1. Write the row into `table.yaml`: the version, a day on which the archive had it, `affected` or `repaired` for each flaw, and the page that says so. For another setting write what it closes and why, in the words of the vendor. When an update brings a repair and leaves it switched off, the build is `affected`, and `repairs` names the setting that completes it (see Postfix). **Never take it from an answer of the scanner.**
2. `python3 lab/matrix lock` asks the archive of that day and writes the checksums. It says so when the archive does not have this version.
3. `python3 lab/matrix check`, then `run --only` the new row.

A setting needs a `proof`: a command of the program itself that shows the state (`sshd -T`, `nginx -T`, `squid -k parse`). For programs that the detection engine knows, `ask` takes the test from `pipeline/provaforge/forge/back/recipes.yaml`. **It never sends a request that triggers a flaw.** Without a proof the table is refused, and when a proof fails, the machine is "not tested".

Where old versions come from: `snapshot.debian.org` and `snapshot.ubuntu.com` (every version since 2005 and since March 2023, by day), the vaults of Rocky Linux and AlmaLinux, `archive.apache.org`. A version of Ubuntu that no pocket had on any day since March 2023 is only at Launchpad, which the lab does not ask yet.

## Why this is safe

- **No way out.** The containers hang on a bridge without a network card (`pvmx0`, 10.77.1.0/24), without NAT, routing, DHCP and names, and have no default route. A firewall table of its own drops everything from there to another network and every connection that a container opens to the lab machine. Containers do not reach each other. It is not the lab network 10.77.0.0/24 of the second network card: nobody but the lab machine has to reach these services, so nobody else can.
- **Tried again in every group.** Before the first scan of a group a container gives itself a route and knocks at the lab machine. The firewall throws that away without a word, so any answer, also a refusal, means that the rules are gone, and the run stops before it scans. That happens: `systemctl restart nftables` on Ubuntu throws away the rules of everybody. `sudo systemctl restart provaset-matrix-firewall.service` brings them back.
- **No scan leaves the lab by mistake.** When the bridge is not there, the addresses 10.77.1.x can lead into the network of the owner. The lab asks its table of routes first, which sends nothing, and stops when the way does not go over its own bridge.
- **Tried from inside, as root,** with a default route added, forwarding and NAT switched on outside: no connection to the lab machine, to its other address, to another container, to the network outside or to the internet.
- **Installing without a network.** While a service is installed, one port inside of the container leads to a small proxy on the lab machine (`archive.py`). It asks only the hosts that `table.yaml` names, over HTTPS, and keeps each file with its SHA-256. The port is gone before a machine is started for a test.
- **Signed and compared.** apt and dnf check the signature of the distribution, and the lab compares the packages under test with `files.lock.yaml`.
- **Nothing else is touched.** Everything lies in the project `provaset-matrix` of Incus, and every command names it.
- **The scan is watched.** After each scan the lab looks whether the service still runs as the same process and whether anything changed in `/etc`, `/usr`, `/opt`, `/home`, `/root`, `/boot`, `/srv` and `/var/www`. If so, the run fails. The login itself leaves traces: lines in `/var/log`, and on Ubuntu one empty file in the home of the administrator.
- The containers are not privileged. Docker Engine in a container needs nesting, and only that row has it.
- No exploit, no test that triggers a flaw, no password. The scanner logs in with a key of the lab that opens nothing else.

When the harmless tests of the detection engine exist, they belong in here: switched on for these machines only, as a third way to ask next to the scan account and the administrator.

## Memory

Measured on 2026-12-26 with Incus 6.0.0 of Ubuntu 24.04: copies of Debian 12 with systemd, journald, logind and an SSH server, at rest. Memory of all programs and of the kernel for them, Incus included, without files in the cache.

| Machines at rest | Memory together |
| --- | --- |
| 0 | 0.2 GB, the daemon of Incus |
| 12 | 0.5 GB |
| 21 | 0.7 GB |
| 40 | 1.2 GB |

- **About 24 MB for each machine.** Half of it is not the machine: Incus runs a supervisor of 13 MB for each container. The system itself holds about 7 MB of its own and shares its libraries with nobody, because each copy has its own files on btrfs. Those pages can be thrown away, so on a full machine it gets slower before it gets short.
- **The service decides.** Its programs together: nginx 28 MB, Samba 46, PostgreSQL 50, MariaDB 122, Docker Engine 148, Tomcat 200. The number `memory` of a service in `table.yaml` is what the lab plans with, plus 20 MB for Incus and the kernel.
- **A scan needs memory too**, on the lab machine: a scan with version rows holds 310 MB (measured), two run at a time, and 900 MB are kept for the lab machine itself.
- So with **3 to 4 GB: ten machines at a time**, which is what the lab does. Forty small ones fit into 4 GB at rest and leave nothing for scans or for Tomcat. More machines at a time make the run hardly faster, because scans and installations wait for the processors.
- Each container has a limit of three times its number, so one that goes wild stops itself and not the lab machine. That needs control groups of version 2, which Ubuntu 24.04 has.
- On disk the eight systems take 1.2 GB together, compressed. Copies cost only what differs. The packages that were fetched stay in `lab/.out/matrix/archive`, about 2 GB for the whole matrix.

`python3 lab/matrix memory` measures it again on your machine.

## What a container cannot show

`machines.yaml` has the details, the kernels and where they come from.

| Subject | Flaws of our set |
| --- | --- |
| Another kernel | CVE-2019-11477, CVE-2021-22555, CVE-2022-0185, CVE-2023-0386, CVE-2024-1086, CVE-2025-39682, CVE-2026-31431, CVE-2026-46300, CVE-2026-53362 |
| Modules of the kernel: loaded, blocked, built in | CVE-2025-39682, CVE-2026-31431, CVE-2026-46300 (and CVE-2024-1086, CVE-2023-0386 in a rare state) |
| Values that the whole machine shares (`kernel.core_pattern`, `fs.suid_dumpable`) | CVE-2025-4598: a container shows the package and the files, not the value in force |
| SELinux in force | CVE-2017-7494 names it as a protection. More important: whether the scan can read everything with it |
| Secure Boot | None today. Some files are closed then, also for root, and have to become "unknown" |
| Live patches | None of its own. The scanner does not see them and calls such a machine affected, which is the careful side |

Four machines are enough, one at a time, with 0.8 to 1.5 GB of memory: Debian 12 with three kernels, Ubuntu 20.04 with two, Rocky Linux 9 with SELinux, Ubuntu 24.04 with Secure Boot. The first and the third are made by `docs/PROXMOX_LAB.md` already. No code builds the other two yet.

## What was tried and what was not

**The first complete run**, on 2026-12-26, with Incus 6.0.0 from the archive of Ubuntu 24.04, the scanner 0.3.0, its 19 checks and version rows from the public lists: all 85 machines came into their state, and each was asked as the scan account and as the administrator. 49 minutes, on a machine that did much else at the same time. The systems were there already. Making one took between 40 seconds and 13 minutes, depending on what else the machine did.

| Answers | 316 |
| --- | --- |
| right | 213 |
| does not know | 67. 24 of them because the content has no rows for Rocky Linux and AlmaLinux |
| wrong, but on the careful side | 18, checks that look at the version only |
| no check yet | 12, Apache on Debian 11 |
| **hides a flaw** | **6, on three machines, with two causes** |

What it found:

1. **Postfix 3.7.10 on Debian 12, CVE-2023-51764.** The update brings the repair switched off. The version rows call the build repaired, so the scanner says nothing about a server that is open. The research of batch 2 knew this case, and no check covers it yet.
2. **Tomcat 10.1.34 from the archive of the project.** No package, so no version row fits, and no check reads the version of such a Tomcat. Nothing is reported, whatever the setting is. `docs/LIMITS.md` names the same for other programs outside of the package manager.
3. A build of the development line on Debian 11 brought glibc 2.32-3 along. The scanner calls it exposed to CVE-2023-4911. The Debian page does not say whether that build has the flaw, so this is still open.
4. A file that changes within two seconds after the start of a service counts as read. That is the known limit S37 in `docs/LIMITS.md`. The first run hit it with OpenSSH, and since then the lab waits six seconds.

And it corrected its own table three times: Samba 4.11 does not start with an unknown value, cups-browsed ends by itself without a protocol, and Docker does not start with a plugin that does not answer.

**A second agent has attacked the lab** on the same day, on a new Incus 6.0.0 with four machines of OpenSSH:

| Tried | What happened first | Now |
| --- | --- | --- |
| `setup-host.sh` on a new Ubuntu 24.04 | It stopped: the bridge needs `dnsmasq-base`, which the package of Incus only recommends | It is installed |
| `kill` and a closed terminal while a system was made | debootstrap was cut off with `/proc` of the lab machine mounted in the half system, and the cleaning up went into it | The mount goes first, and nothing is ever deleted through one |
| `kill -9` while four machines ran | They would go on running with their addresses | The next `run` removes them, then all four answers came as before |
| `nft flush ruleset`, which is what a restart of the firewall of Ubuntu does | Nobody would have noticed | The run stops before the first scan |

**Where it ran.** Not on the Proxmox server. Incus and its containers were real, inside of a Docker container with Ubuntu 24.04 and systemd. That machine has control groups of version 1, no AppArmor and no IPv6, and this stays untried until the real one exists:

- `setup-host.sh` on a whole virtual machine, its firewall unit across a restart, and Docker with its own rules next to Incus
- the memory limit of each container, which needs control groups of version 2
- AppArmor, which Ubuntu puts around each container. It can forbid something that a service does at its start. Docker Engine inside of a container is the first candidate
- the account in the group `incus-admin` and `sudo` for debootstrap. Here everything ran as root
- the time of a run on four processors of its own, and the memory of the whole machine under 4 GB
- a directory `/tmp` that forbids programs and devices (`noexec`, `nodev`), as hardened machines have it: debootstrap refuses it. `TMPDIR=/var/tmp python3 lab/matrix run` helps
- version 8 of the Red Hat family. A first try with Rocky Linux 8.8 did not finish its start here, so it is not in the table
- the four machines of `machines.yaml`: nothing was built or scanned
