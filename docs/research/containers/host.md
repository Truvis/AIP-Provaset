# Containers on a machine

How a scan over SSH sees the containers of a machine, reads them, and whose finding is whose. Research of 2026-12-25 (UTC). No code of the product was changed and no system of anybody was scanned.

**The design that follows from this is `docs/CONTAINERS.md`. Where the two disagree, that file counts, and its section 17 says why.**

Marks: [M] measured on the build machine, [R] read in our code, [V address] stated by the maker there, [A] assumed. CVE records are those that the maker wrote, at `https://cveawg.mitre.org/api/cve/<id>`. "Attacked" means listed in the catalogue of CISA, version 2026.12.23 (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`).

**Only Docker was measured.** Podman, containerd on its own, CRI-O, LXC, Incus, nspawn, Proxmox, WSL and Windows are from documentation, and their group names went through a test of our code. Section 13 lists what is open.

## 1. In short

1. **The account that we have today already sees the containers.** `cgroup`, `status` and `mountinfo` below `/proc/<pid>/` are open to everybody. They give the number of containers, which ones share an image, the user, the rights, a mounted Docker socket and shared namespaces. No socket, no sudo, no command inside a container [M].
2. **It costs almost nothing.** 9 commands, 0.43 MB and 0.05 s for a machine with 51 containers [M].
3. **The files inside need one right:** `CAP_SYS_PTRACE`, held by a small program of our own that is not root. It opened the package lists of the three images we tried. `environ`, `/etc/shadow` and process memory stayed closed [M].
4. **Never the socket and never the group `docker`.** Both are root.
5. **An image is read once per machine and compared once per fleet.** 30 containers of 3 images: 3 reads, 0.05 s [M].
6. **A plain tool must not read through `/proc/<pid>/root`.** An absolute link inside a container led `head` to a file of the host [M]. Our `rootfs:` reader does not have this fault.
7. **Kernel, runtime and daemon belong to the host. Packages, programs and settings belong to the image. How it was started belongs to the container.**
8. **LXC, LXD, Incus, nspawn and Proxmox containers are machines of their own.** Docker, Podman and Kubernetes containers are places where an image runs.
9. **Four faults of today's code came up** (section 11). They put a container's program on the host's account. Mostly that gives a finding too many. One of them can turn "not known" into "not exposed" in a check that takes "it runs" as good news.

## 2. Decisions for the product owner

| # | Question | Recommendation | Why |
| --- | --- | --- | --- |
| 1 | Show containers without any new right? | Yes, for every Linux machine, at once | Everything of section 3 is readable today. The page then says "31 containers from 3 images, 1 with full rights over this machine. Packages inside: not read" |
| 2 | Which right for the files inside? | Our reader as a timer of the system with `CAP_SYS_PTRACE` only, chosen per machine by its owner. No sudo | It is the "reader" half of the agent (PLATFORMS 3.5) and keeps the rule "never sudo" (SCAN_CONTROL 6.3) |
| 3 | LXC and the like: own machine or part of the host? | Own machine, linked to its host | It has its own init, own updates and often its own owner. One rule in section 7 |
| 4 | Read stopped containers? | No. Count them when the reader can | Nothing in them runs. Their image is judged when it is used |

## 3. What the account without rights sees

Kernel 6.18.44, Docker 29.10.2 with the containerd store, cgroup v1, account 65534 with no group [M].

### 3.1 By file

| Read as | `cgroup` `status` `mountinfo` `cmdline` `uid_map` `net/tcp` | `root/` `exe` `ns/*` | Layers below `/var/lib/docker` | `environ` | Host's `/etc/shadow` |
| --- | --- | --- | --- | --- | --- |
| No right | **yes** | no | no | no | no |
| `CAP_SYS_PTRACE` only | yes | **yes**, what everybody may read | no | no | no |
| `CAP_DAC_READ_SEARCH` only | yes | no | **yes** | no | yes [A, "bypass file read permission checks", V https://man7.org/linux/man-pages/man7/capabilities.7.html] |

The socket or the group `docker` opens all of it, **and allows to change all of it**. It is not a way for us.

A machine can hide this: `/proc` mounted with `hidepid=1` or `2` closes the files of other accounts [V https://man7.org/linux/man-pages/man5/proc.5.html]. Process 1 is then not visible, and the answer is "not known", never "no containers".

### 3.2 The first step of every scan

| # | What | Commands |
| --- | --- | --- |
| 1 | `cgroup` of all processes, 50 in one `head` | 1 for 50 processes |
| 2 | One process for each container: `status` and `mountinfo` | 1 for 25 containers |
| 3 | Group by container, then by list of layers | none |

**How to tell a container from the host.** Not by the name of its engine. A process is elsewhere when the mount at its `/` is another one than ours: device and root field of the last line with mount point `/` in `mountinfo`. That found 35 of 35 container processes, and one kernel thread, which we skip anyway [M]. The name of the group only says which engine it is. Services with `RootDirectory=` or `RootImage=` count as elsewhere too, and rightly: the files they see are others [A].

**How to tell that two containers share an image.** `mountinfo` prints `lowerdir=`, the full list of layers. Docker puts one start layer per container in front, which has to be dropped before the comparison: 27 containers looked like 27 images with it, 30 containers like the right 3 without it [M]. Podman, CRI-O and containerd are not known to add such a layer [A, stage 1 tests it].

### 3.3 What is not seen that way

| Not seen | Say |
| --- | --- |
| Stopped containers: no process, no mount [M] | "Stopped containers are not counted" |
| Name of the image and of the container | See 4.4. Until then "an image with 10 containers". With the reader "Debian 12, 88 packages, 10 containers" |
| Containers in a small virtual machine (Kata, Hyper-V isolation) | The host sees one process of the virtual machine [V for Hyper-V, section 9.8; A for Kata] |
| gVisor | Processes show as `runsc` [A] |
| Published ports | Docker's own proxy listens on the host by default [V https://docs.docker.com/reference/cli/dockerd/, `--userland-proxy`]. Where it is switched off, no program does [A]. `net/tcp` of the container shows what listens inside: port 80 of a test nginx was there [M] |

## 4. The files inside

### 4.1 Two ways, one choice

| Way | Works for | Against it |
| --- | --- | --- |
| **`/proc/<pid>/root`** | Every engine and every storage driver, because the kernel shows the view of the process itself, "including namespaces and the set of per-process mounts" [V https://man7.org/linux/man-pages/man5/proc_pid_root.5.html] | Only while it runs. Crosses into mounted volumes. Absolute links lead to the host |
| Layers on the disk | Stopped containers and images | Own code to join layers and deletion marks for each of overlay, btrfs, zfs, vfs. Docker says not to touch these directories by hand [V https://docs.docker.com/engine/storage/drivers/overlayfs-driver/]. Needs `CAP_DAC_READ_SEARCH`, which also reads every key of the host |

**Recommended: the first.** `rootfs:/proc/<pid>/root` works with today's binary and gave release and packages of three images: 15, 88 and 135 packages, 5 to 60 ms each [M].

Never: `docker exec`, `docker cp`, `docker export`, `nsenter`, `ctr`, `pct mount`. They start a program in the container, need root, or change a state. `docker cp` had three flaws in 2026 that let a hostile container reach the host (CVE-2026-41567, CVE-2026-41568, CVE-2026-42306, mended in Docker Engine 29.5.1). `pct mount` "will hold a lock on the container and is meant for emergency maintenance only" [V https://pve.proxmox.com/pve-docs/pct.1.html].

### 4.2 The exact right

`/proc/<pid>/root` is guarded by the check `PTRACE_MODE_READ_FSCREDS` [V, address above]. It lets in the same user or `CAP_SYS_PTRACE` [V https://man7.org/linux/man-pages/man2/ptrace.2.html].

**This capability is strong.** Its holder may also trace every process and write into its memory [V capabilities.7, address above]. On `cat`, on a shell or on a general tool it is root. It is narrow only in a program that cannot be steered:

| Property | Effect |
| --- | --- |
| Runs as an account of its own, not as root | `environ` (0400), `mem` (0600), `/etc/shadow` of host and container are refused, tried [M] |
| Holds nothing but `CAP_SYS_PTRACE` | Layers below `/var/lib/docker` are refused [M] |
| The calls `ptrace`, `process_vm_readv` and `process_vm_writev` are filtered away | **Not enough.** `pidfd_getfd` was missing here and gives an open file of root (`docs/CONTAINERS.md` 4.2, tried) |
| No arguments, no input, no network | The scan account can start it or read its result, and nothing more |
| One JSON document, at most 16 MB, closed catalogue of facts | The same document as that of the agent |

Three ways to give it, best first:

| | A. Timer | B. Capability on the file | C. sudo |
| --- | --- | --- | --- |
| How | A service of systemd writes a file that the group `provaset` may read | `root:provaset`, mode 0750, `setcap cap_sys_ptrace=ep` | One fixed line, below |
| Who starts it | The system | The scan account | The scan account |
| Age of the answer | Up to the pause of the timer | Now | Now |
| Needs | systemd | A file system with capabilities. Works on Alpine [A] | sudo, and a change of the rule "never sudo" |
| Verdict | **Recommended** | For machines without systemd | Not recommended. Only for customers who forbid A and B |

```ini
# A. Draft, not tried as a unit. The right itself was tried [M].
[Service]
Type=oneshot
User=provaset-reader
AmbientCapabilities=CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_SYS_PTRACE
NoNewPrivileges=yes
PrivateNetwork=yes
ProtectSystem=strict
SystemCallFilter=~ptrace process_vm_readv process_vm_writev
RuntimeDirectory=provaset
RuntimeDirectoryPreserve=yes
Nice=19
ExecStart=/usr/libexec/provaset-reader
```

```
# C. The two quotation marks at the end matter: "the command may only be run with no arguments".
provaset ALL=(provaset-reader) NOPASSWD: sha256:<digest of the file> /usr/libexec/provaset-reader ""
```

The form of C was accepted by `visudo -c` [M]. It switches the account only, so the file still needs the capability of B. Without the quotation marks "the user may run the command with any arguments they choose" [V https://man7.org/linux/man-pages/man5/sudoers.5.html]. A line for `cat`, `find`, `docker ps` or `docker inspect` is root in disguise: `docker` with free arguments starts containers, and `inspect` prints environment variables.

**Other user namespaces** (Podman without root, unprivileged LXC): the right of the host opened a process in a user namespace made with `unshare`, which the account without it could not open [M]. An engine that does this was not tried.

**Correction for PLATFORMS 3.5:** the reader there holds only `CAP_DAC_READ_SEARCH`. That does not open `/proc/<pid>/root` [M]. For containers it needs `CAP_SYS_PTRACE` in its place.

**What the narrow right costs us.** Files that only their owner may read stay closed (`redis.conf` with 0640), and so do variables. Many images take their settings from variables. The setting is then "not known", with the reason, and the finding stays "exposure unknown".

### 4.3 Traps, each with its rule

| Trap | Seen | Rule |
| --- | --- | --- |
| **Absolute links lead to the host** | `head /proc/<pid>/root/etc/x`, where the link pointed to a path of the host, printed the host's file. Inside the container the file did not exist [M]. The plain Debian image has 33 absolute links in `/etc` and `/usr/bin` [M] | Only through our own walk (`rootfs:`, `os.Root`) or `openat2` with `RESOLVE_IN_ROOT`, where "absolute symbolic links are interpreted relative to dirfd" [V https://man7.org/linux/man-pages/man2/openat2.2.html]. **Never `head`, `stat -L`, `readlink -f` over SSH on such a path** |
| Volumes and network disks | `mountinfo` names every mount with its type [M]. `os.Root` does not stop at a mount [R, `go doc os.Root`]. A dead NFS server makes a read wait "indefinitely" [V https://man7.org/linux/man-pages/man5/nfs.5.html] | Decide from the text of `mountinfo`, before the first `stat`. Types that may be opened: overlay, fuse-overlayfs, ext4, xfs, btrfs, zfs. Everything else is "not known: on another file system" |
| The container ends while we read | An open handle did not hinder `docker rm -f` (0.55 s with and without). **Afterwards the directory was empty** [M] | No `os-release` and no package list after a good start means "it ended", never "no packages". At the end look at the start time of the process again |
| The container is not its image any more | One line added to the package list: same inode, other size and change time [M] | Compare inode, size and change time of each file with that of the first container of the image. Different: read it there, and say "changed since its start" |
| Process number used again | [A] | Start time of field 22 in `stat`, before and after |
| 2,000 containers, broken database | [A] | 2 s and 64 MB for each image, 200 images, 60 s in all. What is left out is named |

Reading leaves no trace in the writable layer: 3 entries before and after 200 files [M].

### 4.4 Name and digest of the image

| Engine | Where | Right | Danger |
| --- | --- | --- | --- |
| Docker | `/var/lib/docker/containers/<id>/config.v2.json`, keys `Name`, `Image`, `ImageManifest.digest`, `Config.Image` [M] | root or `CAP_DAC_READ_SEARCH` | **The same file holds `Env` and `Args`** [M] |
| Podman, CRI-O | `/var/lib/containers/storage` [V https://raw.githubusercontent.com/containers/storage/main/docs/containers-storage.conf.5.md], lists as JSON [A]. Without root `$HOME/.local/share/containers/storage` [V https://docs.podman.io/en/latest/markdown/podman.1.html] | the same | [A] |
| containerd, Kubernetes | `config.json` in the state directory, below `/run/containerd` [V for the directory https://raw.githubusercontent.com/containerd/containerd/main/docs/ops.md, A for the file] | the same | Holds the variables too |
| Kubernetes | Better from the interface of the cluster: image with digest for each pod | reading role | see the research on clusters |

**With the narrow right the name of an image stays unknown.** Recommendation: live without it at first. The console groups by package list (section 5) and takes names from the registry, from Kubernetes, or from a label a person writes. A second program with more rights, only for names, is not worth it.

## 5. Read once

| Level | Key | What it saves |
| --- | --- | --- |
| Same machine | List of layers without the start layer, and the comparison of 4.3 | 30 containers: 3 reads for 30 [M] |
| All machines | **Build**: digest of system, release, architecture and package list. It is the table `builds` that SCAN_CONTROL 11 plans | Versions are compared once for each build, not for each container |
| Registry and cluster | Digest of the image. "All images are stored and accessed by the cryptographic checksums of their contents" [V https://docs.docker.com/engine/security/] | A name, and the link to the image that has to be built again |

- **No question goes from the console to the machine** ("do you have image X? then skip it"). It would give the reader an input. It would save 5 to 60 ms for each image [M].
- **Versions belong to the build, conditions to the container.** Two containers of one image can have other arguments, mounts and variables. "Not exposed" is said for each container and never for the image.
- One finding, many places: "CVE-2025-1234 in image `shop/web`, 40 places on 12 machines". One line on the page, one ticket, one repair: a new image.
- A place that was not seen in this scan is "not checked", not "fixed". It is gone when the machine was read well and has no such container any more.

## 6. Cost

Small containers of `alpine:3.21`, `debian:12` and `nginx:1.20.0`, one third each, 64 MB limit. Containers of others ran all the time, so each row names all that were there. Median of 3, `nice -n 15`, load 14 to 16 on 4 cores. Commands were started on the machine itself: over SSH add one round trip for each command. No part of this read from a cold disk.

| Own containers (all) | Processes | | Commands | Bytes | Time | Processor |
| --- | --- | --- | --- | --- | --- | --- |
| **1** (17) | 153 | First step, no right | **5** | 151 KB | 0.01 s | 0.01 s |
| | | Files, once per image (1) | 0 | 0.83 MB read | 0.04 s | 0.01 s |
| | | Scan of today, 2 programs | 460 | 2.5 MB | 0.98 s | 0.66 s |
| **10** (31) | 219 | First step, no right | **7** | 264 KB | 0.03 s | 0.02 s |
| | | Files, once per image (3) | 0 | 1.0 MB read | 0.07 s | 0.03 s |
| | | Files, each container | 0 | 3.9 MB read | 0.14 s | 0.08 s |
| | | Scan of today, 2 programs | 538 | 4.0 MB | 1.5 s | 0.75 s |
| **30** (51) | 286 | First step, no right | **9** | 425 KB | 0.05 s | 0.02 s |
| | | Files, once per image (3) | 0 | 1.0 MB read | 0.05 s | 0.03 s |
| | | Files, each container | 0 | 10.2 MB read | 0.33 s | 0.22 s |
| | | Scan of today, 2 programs | 611 | 6.3 MB | 1.6 s | 0.84 s |

- "First step" comes after the list of processes, which every scan reads anyway. "Files" is one start of the reader and one document. "Scan of today" is the fact `instances` for sshd and nginx with ports, packages and system.
- For each further container of this mixture: first step 8 KB, scan of today 4.4 commands, 112 KB and 5 ms of processor. **By calculation today's scan reaches the 1,000 commands of level `normal` at about 140 containers.** The first step, put in front, takes that growth away, because processes of containers are then dropped before anything else is read of them.
- With cgroup v2 `cgroup` has one line in the place of 13, so fewer bytes [A].
- The reader needed at most 32 MB of memory [M].
- `docker:` of the lab costs 0.1 s for each command (LIMITS). It stays a tool of the lab.

**Care.** A container host counts as one device. Its containers are never separate jobs of the queue, or 200 of them would fall on one machine. Machines of section 7 share the load group `host:` (SCAN_CONTROL 5.5). Load and pressure seen inside a container are those of the host.

## 7. Whose finding

| Found | Belongs to | Repair |
| --- | --- | --- |
| Kernel, its modules, `sysctl` of the whole machine | **Host**, always. Containers "use the kernel of the host system that they run on" [V pct.1, 4.1] | Update and restart of the host |
| runc, crun, containerd, CRI-O, `dockerd`, Podman, LXC, LXD, Incus, BuildKit | **Host** | Package of the host. Containers that run keep the old helper process until they start again [A] |
| `daemon.json`, open Docker port, who is in the group `docker` | **Host** | Setting of the host |
| Full rights, host namespaces, mounted socket, extra capabilities, root user | **Container** (its start). Shown at the host as well, because the host is what is in danger | Compose file, unit or manifest |
| Packages, libraries, programs in the image | **Image** (build), with its places | New image, then start again |
| Settings in the image, arguments, variables | **Container** | As they were set |
| Package added by hand in a running container | **Container**, with the note "changed since its start" | New image |
| A flaw of the kernel or runtime that is open only through a container | **Host**, with the container as its reason | Both ways are shown |

**A container never has a kernel finding, and "no kernel package" there is not a gap.** The code does so for a container as target already [R `noKernelPackage`].

### 7.1 Own machine or place

| | Machine of its own | Place of an image |
| --- | --- | --- |
| Which | LXC, LXD, Incus system containers, Proxmox, systemd-nspawn, a WSL distribution | Docker, Podman, containerd, CRI-O, Kubernetes, application containers of Incus and Proxmox |
| Why | "Full Linux distributions using a shared kernel" [V https://linuxcontainers.org/incus/docs/main/explanation/instances/]. Updated from inside, lives for years | "A single application through a pre-built image" [V same]. Replaced, not updated |
| In the console | Own page, owner, tags, importance, findings that are tracked. A line "runs on pve-3, kernel from there" | No page of its own in the list of machines. Tab "Containers" of the host, and the page of the image |
| Counts as a device | Yes | No |

**Rule in code:** the engine decides. LXC family and nspawn are guests, all others are places. A Docker container with systemd inside stays a place. Where the engine is not known, it is a place, and a person can say "this is a machine".

**Not twice.** A guest that is also reached with its own login is one machine with two ways in. Joined by the keyed hash of `/etc/machine-id` (PLATFORMS 2.1). A cloned container has the id of its template, so a hash seen in two guests at once joins nothing. The login of its own says more and wins, and the host adds the kernel and the start settings.

**Moved guests.** A Proxmox guest changes its node. Its identity is cluster and number, not host and number [A].

## 8. Settings that decide about an escape

**Every one was readable without any right** [M], unless marked. That is a class of checks that no package list gives, and it needs no lab secret. They are findings of the type `configuration` without a CVE.

| # | Setting | How it is seen | What the maker says |
| --- | --- | --- | --- |
| E1 | **Full rights** (`--privileged`) | `CapEff` equal to `CapBnd` of the host's process 1, `Seccomp: 0`, `/sys` writable. Compare with the host and not with a constant: here bit 24 was missing on the host, and so in the container too [M] | "Gives all capabilities to the container", "access to all devices", "nearly all the same access to the host as processes running outside" [V https://docs.docker.com/engine/containers/run/] |
| E2 | **Docker socket mounted** | `mountinfo`: a mount whose source ends in `docker.sock`, `podman.sock`, `containerd.sock`, `crio.sock`. Also when a whole `/run` or `/` is mounted. **`ro` does not help**: it shows as `ro` and connections still work [A] | "Only trusted users should be allowed to control your Docker daemon" [V https://docs.docker.com/engine/security/] |
| E3 | **Directory of the host mounted and writable** (`/`, `/etc`, `/root`, `/var/lib/docker`, `/var/run`) | `mountinfo`: device of the host's disk, source path, `rw` | "The container can alter your host filesystem without any restriction" [V same]. Proxmox: never `/`, `/var` or `/etc`, "a great security risk" [V pct.1] |
| E4 | Host network | Device number of `/sys` is that of the host | Host namespaces "must be disallowed" [V https://kubernetes.io/docs/concepts/security/pod-security-standards/]. Decides about CVE-2020-15257 |
| E5 | Host processes | `NSpid` has one number in the place of two | same |
| E6 | Host IPC | Device number of `/dev/shm` is that of the host. `/dev/mqueue` shows it too where the host has it mounted | same |
| E7 | Strong capabilities (`SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_READ_SEARCH`, `SYS_RAWIO`, `NET_ADMIN`, `BPF`) | Bits of `CapEff`. Docker's own set is `a80425fb` [M] | List with what each allows [V https://man7.org/linux/man-pages/man7/capabilities.7.html] |
| E8 | No filter of system calls | `Seccomp: 0` in the place of `2` | [V https://docs.docker.com/engine/security/seccomp/] |
| E9 | Root inside is root outside | `Uid` 0 **and** `uid_map` `0 0 4294967295` | Can be mapped "to a less-privileged user on the Docker host" [V https://docs.docker.com/engine/security/userns-remap/]. LXC: such containers "aren't and cannot be root-safe" [V https://linuxcontainers.org/lxc/security/] |
| E10 | AppArmor or SELinux off for it | `/proc/<pid>/attr/current` [A, this machine has neither] | as E1 |
| E11 | **Docker port without TLS** | `ss`, command line of `dockerd` (open to everybody), `hosts` and `tlsverify` in `daemon.json`, the unit | "Un-encrypted and un-authenticated direct access", "anyone with access to that port has full Docker access" [V https://docs.docker.com/reference/cli/dockerd/] |
| E12 | Accounts in the group `docker`, `lxd`, `incus-admin` | `getent group` | "Root-level privileges" [V https://docs.docker.com/engine/install/linux-postinstall/]. "Always grants full access" [V https://documentation.ubuntu.com/lxd/latest/explanation/security/, https://linuxcontainers.org/incus/docs/main/explanation/security/] |

**Weight.** E1, E2, E3 on `/` or `/etc`, and E11 beyond the own machine: high, one is enough. E4 to E8: medium, and raised when E9 holds too. E9 alone is the normal state of Docker: low, one line for the host, not one for each container. A monitoring or backup container needs some of them on purpose: exception with reason and end.

**"Not set" is only said when it was read.** `CapEff` and `mountinfo` speak for the process that we read. Another process in the same container can have more, after `docker exec --privileged` for example. So the highest rights of all its processes count.

**E11 from outside:** one connection to 2375 and 2376 and a TLS greeting. No request to the interface, not even `/version`: the port is root, and we do not use root that somebody forgot. Docker's own pages disagree on whether an engine of today still starts without TLS: one says it is "not permitted" and the daemon fails [V engine/security], one says "will require explicit opt-in in a future release" [V https://docs.docker.com/engine/daemon/remote-access/]. **So the setting is judged and never the version.**

## 9. The engines

`<64>` stands for 64 hexadecimal digits.

| Engine | Group of its processes | Files | Particular |
| --- | --- | --- | --- |
| **Docker** | `/docker/<64>` or `docker-<64>.scope` | `/var/lib/docker`, 0710 [M]. New installations since 29.0 use containerd's store, updated ones stay with `overlay2` [V https://docs.docker.com/engine/storage/containerd/] | Both stores looked the same from `/proc` by design. Only the new one was measured |
| **Podman, root** | `libpod-<64>.scope` below `machine.slice` | `/var/lib/containers/storage` | No daemon |
| **Podman, own user** | The same below `user@<uid>.service` | `$HOME/.local/share/containers/storage` | 9.2 |
| **containerd** | `/<namespace>/<name>`, by nerdctl `nerdctl-<64>.scope` | `/var/lib/containerd`, `/run/containerd` | Not told apart today (section 11) |
| **Kubernetes** with containerd or CRI-O | `kubepods...`, `cri-containerd-<64>.scope`, `crio-<64>.scope` | as containerd, CRI-O in `/var/lib/containers/storage` [V https://raw.githubusercontent.com/cri-o/cri-o/main/docs/crio.conf.5.md] | Every pod has a `pause` container more. Do not count it |
| **LXC** | `lxc.payload.<name>` [V https://raw.githubusercontent.com/lxc/lxc/main/src/lxc/cgroups/cgroup.h] | `/var/lib/lxc/<name>/rootfs` [A] | The name is in the group: no right needed |
| **LXD, Incus** | same | `/var/lib/lxd`, `/var/snap/lxd`, `/var/lib/incus` [A] | Name and all running containers visible, says the maker too [V incus security, "Container name leakage"] |
| **Proxmox** | `/lxc/<number>` and `ns` below it | `/etc/pve/lxc/<number>.conf` [V pct.1] | 9.5 |
| **systemd-nspawn** | `machine-<name>.scope` or `systemd-nspawn@<name>.service` [A] | `/var/lib/machines` [V https://www.freedesktop.org/software/systemd/man/latest/systemd-nspawn.html] | `machinectl list` shows the running ones [V https://www.freedesktop.org/software/systemd/man/latest/machinectl.html] |

### 9.1 Docker

Versions come without a right: `dockerd --version`, `containerd --version`, `runc --version` answered [M]. **The package does not tell the version of runc.** Docker's `containerd.io` 2.4.3 brings runc 1.5.3 [M]. So: packages of the distribution by its rows, those of Docker as `product` by the answer of the program. A Debian `runc` with a mended old version must not be judged by its number.

### 9.2 Podman without root

Each user has their own store, images and containers. No daemon, no common list. The first step sees them all, because it asks the kernel and not Podman. An escape ends as that user and not as root, so E9 is not reported and E1 weighs less. The interface of Podman "allows arbitrary code execution as the user running the API" [V https://docs.podman.io/en/latest/markdown/podman-system-service.1.html]: not used.

### 9.3 containerd and CRI-O

No access for others by default. `ctr` and `crictl` need the socket, which is root. On a node of a cluster the interface of the cluster is the better source for names, teams and stopped pods.

### 9.4 LXC, LXD, Incus

Containers are unprivileged by default in LXD and Incus. Privileged ones "aren't root safe" [V incus security]. The LXC project does not treat escapes from privileged ones as flaws worth a CVE [V lxc security]. So E9 is **the** finding here: `uid_map` starting at host user 0 is medium by itself.

### 9.5 Proxmox

- A Proxmox host is a Debian with packages of its own. Its guests are LXC containers and virtual machines.
- With SSH and no right: numbers of the running containers, their release only with the reader. `/etc/pve` is not open to others [A].
- **Better: a token with the role `PVEAuditor`**, "has read only access" [V https://pve.proxmox.com/pve-docs/pveum.1.html], limited to `/vms`. It lists containers and virtual machines, also the stopped ones. Stage 11 of PLATFORMS.
- `unprivileged` is 1 for containers made today and "the default is the value from the backup" for restored ones [V pct.1]. Old ones stay privileged for years.
- `nesting` "will expose procfs and sysfs contents of the host to the guest" [V pct.1]. A note, not a finding.

### 9.6 Docker inside of a container

- Docker in Docker "is required" to have `--privileged`, which "provides full access to the host environment" [V https://raw.githubusercontent.com/docker-library/docs/master/docker/content.md]. E1 reports it. In an LXC container on Proxmox it is common [A].
- The host sees the inner containers too. `NSpid` has three numbers, the group has two engines [A]. They are shown below the outer one.
- Our code knows a container in a container as a target [R `TestProcessesInsideOfATarget`].

### 9.7 WSL

- WSL 2 is a Linux kernel in a virtual machine [V https://learn.microsoft.com/en-us/windows/wsl/compare-versions]. All distributions share it [V https://docs.docker.com/desktop/features/wsl/].
- **Kernel findings go to the Windows machine**, because its updates bring the kernel [V compare-versions]. No package in the distribution has it.
- From Windows: `wsl --list --verbose` [V https://learn.microsoft.com/en-us/windows/wsl/basic-commands] shows the distributions of the user who asks [A]. The disk of each is one file, `ext4.vhdx` [V https://learn.microsoft.com/en-us/windows/wsl/disk-space]. A scan by another account sees nothing: "WSL is installed. What is in it was not looked at".
- **Never start a distribution to look into it.** That boots a system.

### 9.8 Windows containers

- **Process isolation:** the processes show in the list of the host. **Hyper-V isolation:** only one `vmwp` process shows [V https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container]. Servers default to the first, Windows 10 to the second.
- Layers lie in `C:\ProgramData\docker` [V https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-storage]. The pipe of the engine is open to administrators only by default [V https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-docker/configure-docker-daemon]. It is as strong as the socket.
- **A container does not get the updates of its host.** Its files have the build of the base image, the kernel is that of the host. So two builds, and two findings with two owners [A for the files].
- Microsoft: process isolation is not "a robust security boundary", Hyper-V isolation is [V https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-security]. One line on the host, not a finding for each container.
- Work after the Windows reader exists. Until then: "Containers are switched on here. Not checked".

## 10. Flaws of the runtimes

None of runc, containerd, Docker Engine, CRI-O or Podman is on the list of attacked flaws. What is attacked from containers is the **kernel** [list of CISA].

| CVE | In | Affected | Seen on the machine | Attacked |
| --- | --- | --- | --- | --- |
| CVE-2022-0492 | Linux, cgroup v1 `release_agent` | Kernel rows of the distribution | cgroup v1 in use [V the record]. E7 or E8 make it easier [A] | **yes, since 2026-06-02** |
| CVE-2022-0847 | Linux, pipes | Kernel rows | always | **yes** |
| CVE-2023-0386 | Linux, overlay | Kernel rows | user namespaces allowed [A] | **yes** |
| CVE-2021-3493 | Ubuntu's overlay | Kernel rows | user namespaces allowed [V the record] | **yes** |
| CVE-2019-5736 | runc | up to 1.0-rc6, Docker before 18.09.2 | root in the container (E9) | no |
| CVE-2024-21626 | runc | 1.0.0-rc93 to before 1.1.12 | version | no |
| CVE-2025-31133, CVE-2025-52565, CVE-2025-52881 | runc | before 1.2.8, 1.3.3, 1.4.0-rc.3 | version | no |
| CVE-2026-41579 | runc | before 1.3.6, 1.4.3, 1.5.0-rc.3 | "Not exploitable under Docker", says the record: **a condition** | no |
| CVE-2020-15257 | containerd | before 1.3.9, 1.4.3 | **only containers with host network (E4) and user 0** | no |
| CVE-2022-23648 | containerd, for Kubernetes | before 1.4.13, 1.5.10, 1.6.1 | the CRI part is used | no |
| CVE-2024-25621 | containerd | before 1.7.29, 2.0.7, 2.1.5 | **mode of `/var/lib/containerd` and two more directories.** The record names closing them as a way around | no |
| CVE-2026-53488 | containerd, for Kubernetes | before 1.7.33, 2.0.10, 2.1.9, 2.2.5, 2.3.2 | command on the host from a label of an image | no |
| CVE-2026-95837 | containerd, for Kubernetes | 2.1.0 to before 2.2.7, 2.3.4 | only with restored checkpoints | no |
| CVE-2024-41110, CVE-2026-34040 | Docker Engine | before 23.0.15, 25.0.6, 26.1.5, 27.1.1; before 29.3.1 | **only with `authorization-plugins`**: the fact exists already [R] | no |
| CVE-2026-41567, CVE-2026-41568, CVE-2026-42306 | Docker Engine | before 29.5.1 | use of `docker cp` cannot be seen | no |
| CVE-2025-9074 | Docker Desktop | 4.25 to before 4.44.3 | version, on laptops | no |
| CVE-2022-0811 | CRI-O | before 1.19.6 to 1.23.2 by line | version | no |
| CVE-2026-94603 | Podman | 4.4.0 to before 5.8.8, 6.0.0 to before 6.1.3 | **not without root**, says the record | no |

- **Five of them have a condition that the first step reads** (CVE-2022-0492, CVE-2020-15257, CVE-2024-25621, CVE-2024-41110 with CVE-2026-34040, CVE-2026-94603). They are the best samples for the detection engine: version **and** state. Each still needs its own dossier and the lab gate. This table is no detection.
- Versions in the table are those of the projects. Distributions mend older ones, so their rows decide.
- A daemon that was not restarted after its update is still the old one. Without a right `exe` is closed. The start time of the process, older than the change time of its file, is the sign [A]. `instances` does the same for servers [R `replaced`].

## 11. Faults in today's code

Found with tests that were compiled beside the code. The tree was not changed. F1, F2 and F4 add findings to the host that are not its own, or make an answer "not known".

**F3 can hide a flaw.** A check may say "nginx runs, so its file is known, so not exposed". A container that runs nginx makes the first part true on a host whose own nginx is stopped and has a file that nobody looked at. The checks on `main`, `det-1a`, `det-2` and `forge` were searched: none is fooled that way today [R]. The author of CVE-2026-42945 met the trap and wrote a guard against it into that check (its `detection.md` on `det-1a`). The guard belongs into the engine, not into every check.

| # | Fault | Proof | Repair |
| --- | --- | --- | --- |
| F1 | Processes of containers by **nerdctl** and by containerd directly count as the host's | [M] `nerdctl-<64>.scope` and `/default/web1` went through as host processes | Rule of the other `/` (3.2) in the place of names |
| F2 | The older way (`inOtherContainer`) does not know **LXC, Proxmox and nspawn**, because their groups have no hexadecimal id. It serves `dockerd`, Grafana, Airflow and PHP-FPM | [M] for the function, [R] for the list. Docker in an LXC guest can so change what is said about the host's `daemon.json` | One function for both ways |
| F3 | **`proc[name].running` counts programs in containers** | [M] true for nginx on a host without nginx, one container ran it | Same function, **first of the four**. Until then: no check may use `proc` for "not exposed" |
| F4 | **A process that ends while it is looked at** counts as the host's: when `cgroup` cannot be read, the answer is "not in a container" | [M] in a test with the file missing. Seen once in 4 live runs as an nginx "instance" of the host, cause there [A] | No group and no mounts: the process is gone, leave it out |

F1 to F4 have one repair: a function `whereIs(process)` with the answers "here", "in container X" and "not known". It fits into stage 2 of SCAN_CONTROL (guest-04) and needs no new right.

## 12. What must not be touched

| Never | Why | How it is kept |
| --- | --- | --- |
| `/proc/<pid>/environ`, `Env` in `config.v2.json`, `config.json` | Passwords and keys. "Environment variables are often available to all processes" [V https://docs.docker.com/compose/how-tos/use-secrets/] | The reader has no right to them (4.2). No code path that opens them |
| `/run/secrets`, `/var/run/secrets`, `/etc/shadow`, `*.key`, `*.pem` | Keys, service accounts | Deny list as for the host, applied to the path after links |
| Command lines and mount sources in reports | Can hold passwords and names of customers | The redaction of `instances`. A mount is stored as class (`docker socket`, `/etc of the host`, `volume`), the path is shown only for the host's system directories |
| Volumes | Data of the customer, network disks that hang | Type and mount point from `mountinfo` only. One exception: a single file that a fact asks for by name (`nginx.conf` is often mounted), on a local disk |
| Network file systems, FUSE but `fuse-overlayfs` | A `stat` can hang for ever | Decided before the first access |
| Sockets of engines | Root | No code for them outside of `docker:` in the lab |
| Starting, stopping, `exec`, `cp`, `export`, `mount`, a pull | A change, or a program run in someone's container | Not in the list of commands |

## 13. Next steps, open, and how to repeat

### 13.1 Order

| Stage | What | Right | Done when |
| --- | --- | --- | --- |
| 1 | `whereIs`, first step, F1 to F4, number of containers and images on the page | none | The table of section 6 repeated: 9 commands or fewer for 51 containers. A container of each engine of 9 is told apart, Podman and LXC as real ones on a virtual machine |
| 2 | Settings E1 to E9, E11, E12 as `configuration` findings | none | A weak and a good container for each, 12 pairs. The good one never reports |
| 3 | Reader with the timer, facts per build, comparison of 4.3 | `CAP_SYS_PTRACE` | Attacks: absolute link, volume on a dead NFS, container that ends, changed package list, 500 containers, link to `/proc/1/root`. No byte of `environ` in the document |
| 4 | Guests as machines of their own, link to the host | as 3 | A guest with its own login and seen from its host is one machine |
| 5 | Runtime flaws with a condition (section 10) | none | The gate of the detection engine |

Stages 1 and 2 are worth building even if nobody ever installs the reader.

### 13.2 Situations to add to `docs/situations.yaml`

`guest-01` to `guest-12` are taken. The numbers below are a proposal: the research on images and clusters may want some too. `guest-02` changes to "31 containers from 3 images run here. What is inside was not read".

| Id | When | Does | Says |
| --- | --- | --- | --- |
| guest-13 | Container ends while it is read | Leaves it out | nothing |
| guest-14 | Container differs from its image | Reads it on its own | "Changed since its start. A new start loses this" |
| guest-15 | A file lies on a volume or network disk | Does not open it | "On another disk. Not read" |
| guest-16 | Reader is there, its answer is too old | Goes on without it | "What is inside is from 3 January" |
| guest-17 | Reader is not there | Goes on | "Packages inside are not read. Two ways to allow it" |
| guest-18 | `/proc` hides processes of others | Goes on | "We cannot see whether containers run here" |
| guest-19 | Guest seen from its host and by its own login | Joins them | "Runs on pve-3" |
| guest-20 | Guest moved to another host | Keeps the machine | "Moved from pve-3 to pve-1" |
| guest-21 | WSL or Windows containers | Goes on | "Containers are switched on here. Not checked" |
| guest-22 | More images than the limit | Reads the first 200 | "200 of 340 images were read" |

### 13.3 Not verified

- Every engine but Docker, as real containers. cgroup v2, `overlay2` of older Docker, userns-remap, Podman without root, AppArmor and SELinux.
- Whether `CAP_SYS_PTRACE` opens the containers of Podman without root and of unprivileged LXC. A process in a namespace made with `unshare` opened [M], so it should [A]. First test of stage 3.
- That a socket mounted with `ro` still takes connections (E2).
- The unit of 4.2 under systemd, `setcap` on the file, the filter of the three calls.
- A machine with cold disk, 500 containers, a dead NFS server. No SSH connection was used: times are those on the machine.
- The build machine is special in one point: even root was refused at `/proc/1/root`. Nothing is concluded from process 1.
- GitHub's pages of advisories could not be opened from here. The records of the CVE programme and the list of OSV were read in their place.

### 13.4 To repeat

- Containers `provaset-cont-*`, label `provaset-cont=1`, 64 MB limit, images that were there already, no pull, no second daemon. All removed.
- Rights: `setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=+sys_ptrace --ambient-caps=+sys_ptrace --bounding-set=-all,+sys_ptrace <command>`.
- Cost: a program compiled with `go build -overlay`, with a `remoteFS` that counts commands and bytes, then `Collect` for `instances` (sshd, nginx) and `listeners`, and `Open("rootfs:/proc/<pid>/root")` for the files. `GOMAXPROCS=2`, `nice -n 15`. Bytes read from `rchar` in `/proc/self/io`.
- Settings: one container each with `--privileged`, `--network host`, `--pid host`, `--ipc host`, the socket mounted, `--user 1000 --cap-drop ALL`, `--cap-add SYS_ADMIN --security-opt seccomp=unconfined`, `--read-only`. All of them only slept.
