# Containers: Docker, Podman, LXC, Kubernetes and the rest

The binding design for everything that runs in a container: who sees it, who reads it, whose finding it is, what it may cost and in which order it is built. Written on 2026-12-26 (UTC).

Section 0 is for the owner and needs no technical knowledge. Everything after it is for the people and agents who build. The reasons, measurements and quotations stand in `docs/research/containers/host.md`, `images.md` and `all-ways.md`, cited as **CH**, **CI** and **CW** with their section. **Where this file and one of those three disagree, this file counts.** Section 17 says why.

## 0. For the owner

A container is a closed box with software of its own. When somebody updates the machine, the software in the box stays old. When somebody repairs the box from the inside, the repair is gone as soon as the box is made again. So containers need a scan of their own, and other advice: not "install this update", but "build the box again, on this newer base".

**Version 1** of Provaset checks the machine and counts the boxes on it. The page says "12 containers run here (Docker), and their software was not checked". Nothing in them is judged.

### 0.1 What we do with each kind

| Kind | What it is | What you see first, without allowing anything new | What you see later | What you allow for that |
| --- | --- | --- | --- | --- |
| **Docker, Podman** | One program in a box, made from an image (a packed copy that can be started many times) | How many run, how many of them are the same, and **which ones can take over the machine** | What is old inside, and how to repair it | One small program of ours on the machine, or reading access to the store where your images lie |
| **Kubernetes** | Many machines that share out such boxes among themselves | Each machine as today, with the number of its boxes | All boxes of the whole cluster, what is old in them, and whether a repair has really arrived everywhere | One small reading role in the cluster |
| **LXC, Incus, Proxmox** | A complete small system in a box. Somebody updates it like a machine | Its name and its host. With a login of its own it is checked fully, today already | Release and packages also without a login of its own | The same small program on the host, or a reading account at Proxmox |
| **The images themselves**, before anybody starts them | A file in a store (registry) | An image that you unpack or save as a file | Every image that runs with you, straight from the store. **Your servers are not touched at all** | The address of the store and a key that can only read |
| **Everything else**: snaps, WSL, containers in NAS boxes, services of Amazon, Google and Microsoft. 135 ways are listed | Different things | "It is here. It was not checked" | One after the other, section 15 | See there |

### 0.2 What you get, in this order

| After | You get | Days |
| --- | --- | --- |
| **First block** (stages 35 to 37) | Every Linux machine with containers says how many run, from how many images, and warns when one of them has full rights over the machine. No container is taken for a program of the machine any more. No report calls an image clean when its main program was never looked at. **You allow nothing** | 4.5 |
| **Second block** (stages 26, 38 to 40) | Images from your registries are read. The page says what to do in one sentence: "Build again on the base of 18 December. Ends 23 of 41". One line for one image, also when it runs 200 times | 9.5 |
| **Third block** (stages 41 to 44, and 28) | What runs on a single Docker or Podman machine is read inside. Kubernetes as a whole, with the proof that a repair has arrived everywhere. LXC and Proxmox | 11 |
| **Fourth block** (stages 45, 46) | Snaps and systems that are one image. Signatures | 3.5 |

"Days" compare stages with each other: one agent for 8 hours, with tests and a second agent that tries to break it. They are estimates and no dates.

### 0.3 What you must allow

| For | You do | What it can do in the worst case | Needed from |
| --- | --- | --- | --- |
| First block | Nothing | | |
| Images | Enter the address of your registry and a key that can only read | Whoever steals the key can download your images | Stage 26 |
| Inside of containers on one machine | Install one small program, machine by machine. It runs once an hour, takes no orders, has no network and writes one file | It has a strong right, which we close on two sides (section 4.2). If somebody finds a hole in both, that machine is his | Stage 41 |
| Kubernetes | Let your cluster admin create one role from a short file that we show | Whoever steals it can read the description of everything that runs. The password store of the cluster stays closed. **Passwords that somebody wrote straight into such a description are visible to him,** and Kubernetes has no smaller right that hides them | Stage 28 |

**For building and testing** we also ask you for: Podman and LXC on the two test machines that you know from the guide (VM 1), a registry with one private image, a test machine with k3s (a small Kubernetes), and a Proxmox. The first block needs only VM 1. Section 15.2 says what for.

**What you should never allow, to us or anybody:** the group `docker`, the socket of Docker, or "a container with full rights on each machine". Many guides ask for it. It is the same as handing over the administrator password. Provaset does not use it even when it is offered, and warns when it finds its own account in that group.

### 0.4 What only you can decide

| # | Question | Our advice | Until you answer |
| --- | --- | --- | --- |
| 1 | May the console ask registries? `docs/CONSOLE.md` says today that it talks to the content source, to machines and to mail only | Yes, only those that an admin enters | Only images that you hand over as a file |
| 2 | May the small program for the inside of containers be offered, off by default and chosen for each machine? | Yes | Stage 41 is not built |
| 3 | 305 of 386 flaws in five usual images have no repair anywhere. Does a due date run for them? | No. They are counted apart and always visible. Exception: flaws that attackers use always have a date, because switching off is always possible | Shown without a date, and the page says so |
| 4 | Count an LXC or Proxmox container as a machine of its own? | Yes. It has its own updates and often its own owner | Only when it was added with a login |
| 5 | The letter to Debian (`docs/PLATFORMS.md` 4.3, A7) | Send it first. `nginx`, `node` and many other images stand on Debian, and we may not sell with its list before Debian has answered | Those images work for tests only |
| 6 | Images of Wolfi and Chainguard: their list may not be used in a product for sale without a contract | Ask for the price | "We have no data for this image" |
| 7 | Some publishers attach a list of contents that another scanner maker's program wrote. May we show it? | Only that it exists and who made it. Never use it for tests | Not shown |
| 8 | Shall the first block come right after version 1? | Yes. It needs nothing from you, and it repairs four faults of today | The order of `docs/PLATFORMS.md` holds |

**Decided by the product owner on 2026-12-26 (UTC): our advice counts for 1, 2, 3, 4, 7 and 8.** With the limits that the advice names: (1) only registries that an admin enters; (2) off by default, chosen for each machine; (3) no due date for what nobody can repair, always visible, and always a date when attackers use it; (4) an LXC or Proxmox container is a machine of its own; (7) only that such a list exists and who made it, never for tests; (8) stages 35 to 37 come right after version 1. For 5 and 6 the owner knows what is open: the letter to Debian has not been sent and no price has been asked. **Until Debian has answered, nothing that rests on its list is sold.** `docs/CONSOLE.md` gets the sentence about registries in the commit of stage 26.

### 0.5 What we will not promise

That we see a container that is switched off. That a container which lived for one minute between two scans was noticed. That an image without a finding is safe. That we know the name of the image on a plain Docker machine: without a right that opens every key of the machine, nobody tells it to us. Section 16 has the whole list.

## 1. Marks, words, decisions

### 1.1 Marks

**[M]** measured, in CH, CI or CW, and **[M here]** for this file. **[R]** read in our code. **[V address]** the maker's page was opened, or it stands with its address in the file that is cited. **[X]** calculated. **[D]** decided here. **[A]** assumed: a test named here has to prove it before code relies on it. Docker is the only engine that was measured. Podman, containerd alone, CRI-O, LXC, Incus, Proxmox and every cluster come from documentation.

### 1.2 Words

| Word | Meaning | Never means |
| --- | --- | --- |
| **Machine** | An asset with a system of its own (PLATFORMS 2.1) | A container of Docker, Podman or Kubernetes |
| **Engine** | The program that starts containers: `dockerd`, containerd with runc, Podman with crun, CRI-O, LXC, Incus. A part of its machine | |
| **Container** | One running box. It has a number (64 digits) that changes each time it is made again. Nothing of ours hangs on that number alone | A thing with a page of its own |
| **Place** | What stays when containers come and go: "the service `web` of account 1001 on `nas-1`", "`shop/api` in cluster `prod-eu`, container `app`". 200 copies are one place | A machine |
| **Image** | Contents that never change, known by a digest | A tag |
| **Line** | What a team calls "our image": `registry.example/payments/api`. Tomorrow's build belongs to the same line | |
| **Layer** | A part of an image. The lowest ones are the base | |
| **Base** | The image on which another one was built | |
| **Guest** | A whole system in a container, updated from inside: LXC, Incus, Proxmox, nspawn, WSL | A place |

The seven kinds of CW 2.1 (place, guest, small machine, service, bundle, own root, store) are binding. They decide which sentence about the repair a page may print.

### 1.3 Decisions

| # | Subject | Decision |
| --- | --- | --- |
| K1 | Count first | How many run, how many were read, how many not: this stands before any finding of a container, on every page and in every report. "None" is only said when the whole list of processes was seen |
| K2 | Two questions, two signs | *Whose files does this process see?* The mount at its `/` decides. *Is it a container?* The engine in its group decides, or a `/` made of layers. One function answers both, `whereIs`, and nothing else in the code asks (5.2) |
| K3 | A third answer | `whereIs` answers "here", "in container X" or "not known". "Not known" never becomes "here", and a check that would say "not exposed" stops at it |
| K4 | Whose finding | Kernel, engine and its settings: the machine. Packages and programs: the line of the image. How it was started: the place. Section 3 |
| K5 | Lines are assets | A line, a guest and a cluster are assets of an own class. So findings, dates, comments, exceptions, tasks and owners need no second life cycle. No page and no report adds classes together (9.1) |
| K6 | A finding can name a part | Key: asset, check, part. The part is the place for a setting ("container `backup` has full rights") and empty for everything that exists today. Else one exception for the backup container would hide the next one |
| K7 | Contents once | An image is read once for each digest, and judged once for each content version. Without a digest the package list is the key (2.3) |
| K8 | Three rights, never joined | Files of containers (`CAP_SYS_PTRACE`), files of the machine (`CAP_DAC_READ_SEARCH`), and the login over SSH are three programs with three accounts. No program of ours ever has two of these rights |
| K9 | The reader fences itself in | It sets its own filter of system calls before it reads the first foreign byte. The unit of systemd is the second fence and not the only one (4.2). Reason: the draft in CH 4.2 left a hole that was tried here [M here] |
| K10 | No socket | No code path outside of the lab knows the socket of an engine, `exec`, `cp`, `nsenter`, `kubectl exec`, or how to start something. Also not when a customer offers it |
| K11 | A tag is a "perhaps" | Only a digest, or files that were read, can say "affected" or "not affected". A tag alone gives `potential` |
| K12 | "Repaired" needs two proofs | The new contents were read and are good, **and** each place was seen with them. Where stopped containers cannot be seen, the page says "repaired where it runs" |
| K13 | Good settings never lower a finding | No maker says that a container without rights makes a flaw harmless. A flaw used in attacks **and** a place with wide rights go up together |
| K14 | A mount hides the image | What lies below a mount over the program counts neither as a flaw nor as repaired. The program is "not read" |
| K15 | Two clocks | "Somebody can repair it" has a date from the day on which a repair exists. "Nobody can" has none and is counted apart. Used in attacks: always a date. After question 3 |
| K16 | One device for the load | A host with 200 containers is one device in the queue. Its guests share the group `host:` |
| K17 | What another scanner wrote | Is no test data, no yardstick and no source. The reader looks at who made a list before it reads the list |

## 2. Model

### 2.1 How the parts hang together

```
machine nas-1  (asset, class device)
  engine Docker 29.10.2, containerd, runc          findings of the machine
  place web   (account 0, Docker)                  settings of the start: findings of the machine, part "web"
     container 3f2c9a1b77de                        only a number, changes with each new start
       image sha256:9b1c...  or package list 5f0c...
          layers 1 to 5: base debian:trixie-slim    who repairs: publisher of the base, then the owner of the line
          layers 6 to 7: own                        who repairs: owner of the line
  guest db1   (asset, class guest, "runs on nas-1")  findings of its own, no kernel

line registry.example/shop/web  (asset, class image)  findings of packages and programs
  image of 19 December  ->  places: nas-1 web, cluster prod-eu shop/web
  image of 2 December   ->  places: nas-2 web, OLD

cluster prod-eu  (asset, class cluster)             version of the cluster, wide roles, settings of pods (part "shop/web/app")
  node  = a machine, joined by number, address and name
```

### 2.2 The key of a place

A place has to survive that its container is made again. The best key that is known counts, and the page shows how it is known.

| # | Key | Known from | Strong |
| --- | --- | --- | --- |
| 1 | cluster, namespace, workload, container name | Reading role | yes |
| 2 | machine, account, name of the unit (Quadlet, a unit that starts Podman) | Group of the process, files below `/etc/containers/systemd` | yes |
| 3 | machine, account, engine, name of the container | Podman: command line of `conmon` (CW 3.2). LXC: name in the group. Docker: only with the right "disk", which we do not ask for | yes |
| 4 | the name that a person gave it on the page | A person | yes |
| 5 | machine, account, engine, program, package list | Reader | only when nothing else on the machine has the same |
| 6 | machine, account, engine, program | First step, without a right | only when nothing else on the machine has the same |

**From one scan to the next** [D]: (1) a container with the same number and start time as last time is the same place, whatever the key says. So a place keeps its history when a better key becomes known, for example on the day on which the reader is installed. (2) Same strong key: same place. (3) Same weak key and only one on each side, first no. 5, then no. 6: same place, marked "probably". (4) Else it is a new place, and the old one is "not here any more". That is never "repaired".

Several containers with the same key, the same image **and** the same start settings are copies, and the number of copies is a number at the place. Five Java programs from five images share a weak key and are five places. The number of a container is never a key by itself: a container that starts again all night would be a new place each time.

### 2.3 The key of an image

| Way | Key | Joined with the others by |
| --- | --- | --- |
| Registry, saved file, cluster, cloud | Digest of the manifest for one processor | List of the unpacked layers (`diff_ids`). The digest of the list for all processors is another number for the same thing, and a copy that was packed again has a third |
| Reader on a machine | Digest of system, release, architecture and package list: the table `builds` of SCAN_CONTROL 11 | **Not** joined by itself. Two images with the same packages can hold different programs of the customer. The page offers "perhaps `shop/web`, same 151 packages", and a person says yes |
| First step without a right | List of layers in `mountinfo`, together with engine and account | Only for counting on this machine: "31 containers from 3 images" |

When a node of a cluster is also read over SSH, both views meet in the number of the container: the cluster names it for each container as `<type>://<container_id>` [V https://raw.githubusercontent.com/kubernetes/api/master/core/v1/types.go, `ContainerID`], and the group of the process has the same number [A, first test on k3s]. That join is exact, needs no name, and needs no right on the node.

### 2.4 The key of a line

| # | Rule |
| --- | --- |
| 1 | Registry and repository, without the tag. When several tags of one repository run for a long time side by side (`traefik:v3.6` and `v3.7`), each is a line. The console proposes that split, a person confirms it |
| 2 | An image without a name gets one of ours, "Debian 12 with nginx, 151 packages", and a number |
| 3 | **An image without a name stays in its line when its place stays.** The place `web` ran package list A and now runs B: B is the next build of the same line. The state of a finding always comes from the builds that run, so a wrong join can not hide a flaw by itself. **What it could hide it with is an exception.** So over a "probably" of 2.2 the history, the dates and the comments go on, and exceptions, owner and publisher's word wait until a person says "yes, the same" |
| 4 | When a name becomes known, the line without a name goes into the one with it, with its history and its dates. It can be undone, as each join (PLATFORMS 2.1) |
| 5 | **A copy in a second registry is the same image and a second address of the line**, not a second line |

Proof for 2.2 to 2.4: 10,000 invented histories with known truth (nightly builds, renamed services, two engines, the reader installed in the middle, two containers that swap their names). No wrong join over a strong key, no exception that reaches another image, and no finding that opens or closes by a build alone (stage 40).

### 2.5 Own machine or place

| | Guest: asset of its own | Place |
| --- | --- | --- |
| Which | LXC, LXD, Incus, Proxmox, nspawn, libvirt's LXC, WSL, Toolbx, Distrobox | Docker, Podman, containerd, CRI-O, Kubernetes, application containers of Incus and Proxmox |
| Decided by, in this order | A person. Then: Toolbx and Distrobox by their mounts (`/run/host`) [A]. Then the engine. Then, for the LXC family: process 1 inside is an init (`systemd`, `init`, `openrc-init`, `runit`, `s6-svscan`): guest, else place [A] | A Docker container with systemd inside stays a place. An engine that nobody knows: place |
| Joined with its own login | By the keyed hash of `/etc/machine-id`. **Not** when two guests have the same one, and not when it is that of the host around it (CW E137): then a person is asked | Never by that number. Containers of one image can share it [M] |
| Moves to another host | Same guest, line "moved from pve-3 to pve-1" | A new place |

## 3. Whose finding

### 3.1 The table

| Found | Asset | Part | The page says who repairs |
| --- | --- | --- | --- |
| Kernel, its modules, `sysctl` of the machine | Machine | | Update and restart of the machine. **A container never has a kernel finding** [R `noKernelPackage`] |
| runc, crun, containerd, CRI-O, Docker Engine, Podman, LXC, Incus, BuildKit, NVIDIA toolkit | Machine | | Update of the machine. Containers that were started before keep the old helper until they start again [A]: "9 containers still use the old one" |
| `daemon.json`, open engine port, accounts in the group `docker` | Machine | | Setting of the machine |
| Full rights, mounted socket, directory of the host, host namespaces, extra rights | Machine, or the cluster | Place | Line in the compose file, unit or manifest of this place. The machine shows it first, because the machine is what is in danger |
| Package or program in a layer of the base | Line | | Publisher of the base first, then "build again" for the owner of the line |
| Package or program in an own layer | Line | | Owner of the line |
| The same in an image without a registry (read by the reader) | Line without a name | | Whoever the machine belongs to, until a name is known |
| A program on a volume (WordPress) | Machine or cluster, when it was read | Place | Who runs it. The image is not blamed and not praised |
| Changed by hand in a running container | Machine or cluster | Place | "Changed since its start. A new start loses this" |
| Package in a guest | Guest | | Install the update in the guest |
| Flaw of the kernel or engine that is open only through a container | Machine | | Both ways are shown: the update, and the container that opens it, by name |
| Version of the cluster, wide roles | Cluster | | Its admin, or the provider |
| A second kernel (Kata, Hyper-V isolation, Docker Desktop) | Machine that delivers it | | Update of that tool |
| Containers that a product of a maker brings | Line, grouped below the product | | "Only a new version of the product renews them" |

### 3.2 What each way may claim

New values of `confidence` for PLATFORMS 2.7. The highest way that worked decides, the others add names.

| What was read | `confidence` | "Affected" | "Not affected" | "Not exposed" |
| --- | --- | --- | --- | --- |
| Files of the running container, by the reader or a login inside | `local` | yes | yes, not for a program on a volume | yes, for this place only |
| Contents by digest, and the place names this digest | `image` | yes, unless a mount hides the program | yes, for the packages that were read. Not below a mount, not for a container that loads software at its start | **never.** Arguments, variables and mounted files are not known |
| List of contents that the publisher attached | `publisher_list` | `potential` | **never** | never |
| A tag | `image_tag` | `potential` | **never** | never |
| A name or a number | none | nothing, a line "not checked" | **never** | never |

- **Go modules, npm and Python in an image** [D, settles PLATFORMS 2.7 and CI 5]. Modules of the program that the image starts are judged like a package: "by version, nobody looked whether it can be reached". Everything else in the image is `library_on_disk` and `potential`. Tools of the base (`npm` in `node`) stand apart from the customer's own program.
- **From outside and from inside.** PLATFORMS 2.7 lets the login replace what a banner said. That holds only for a port that a program of the machine holds. A port that belongs to a container, or to nobody, keeps its outside finding. Else a repaired nginx of the machine would clear the old one in a container on port 8080.
- **"Attacked" does not travel by number alone.** One number can name two programs: CVE-2026-111497 is Google's Brotli in CISA's list and another library in Go's data (CI 5). `rows.Data.Mark` takes the ecosystem as well, and a library gets the red mark only when a person has confirmed the pair.

### 3.3 Who can repair

The seven sentences of CI 4.2 (R1 to R7) are binding, each with a number that was counted by reading the candidate. CW found cases that none of them fits, so there are seven more. A page never prints one that does not belong to the kind.

| # | Case | Sentence | For the kind |
| --- | --- | --- | --- |
| R8 | Image made without a build file (buildpacks) | "The base can be exchanged below the program, without building it again" | place |
| R9 | Setting of the start | "Take `privileged: true` out of the service `backup`. What it may need in its place: ..." | place |
| R10 | Guest | "Install in the container db1: ..." with the command for its system | guest |
| R11 | Program or snap that a publisher packs | "Wait for the next release of its publisher". Held back by somebody: "It is held. Let it renew itself" | bundle |
| R12 | System that is one image | "Start with release 4459.2.3" or "Repair it in the pipeline, not on this machine" | bundle, and machines made from images |
| R13 | A product or a provider brings it | "Only a new version of X renews it" | any |
| R14 | Copied files (chroot) | "Copy again after the update of the machine" | own root |

**Never, for a place:** `apt upgrade`, `docker exec`, "install the update". **A state between open and done** [D]: *repaired, waits for a start*. It exists for programs today (sys-10) and holds for new images that no place runs yet, for engines, for CoreOS and for bootc. It is open, with that word.

## 4. Access: the narrowest right for each way

### 4.1 At a glance

| Way | Right | Opens | Stays closed | Default |
| --- | --- | --- | --- | --- |
| **W0** SSH account of today | none | Number, engine, user, start settings, shared images, ports inside [M] | Files, names of images, stopped containers | on |
| **W1** Registry | Pull, for named repositories. Nothing for public images | Contents of every image with a digest or a tag | What was changed after the start, settings, volumes | off until an admin enters one |
| **W2** A person hands over a file or a mounted directory | none | `docker save`, OCI layout, `rootfs:` | What runs | on |
| **W3** Reader on the machine | `CAP_SYS_PTRACE` alone, own account, no network, no input | Files in running containers that everybody may read | Variables, `/etc/shadow`, memory, `redis.conf` with mode 0640, names of images, stopped containers | off |
| **W4** Cluster | Own role: `get` and `list` on nine kinds of objects | Images with digest of all pods, start settings, what will start | Secrets, ConfigMaps, logs, files | off |
| **W5** Login inside of a guest | as for any machine | The guest, completely | The host | as for machines |
| **W6** Interface of a host for guests | Proxmox: token with the role `PVEAuditor` on `/vms`. LXD, Incus: a certificate that may only view (CW 3.6) | Names, system, also the switched-off ones | Files | off |
| **W7** Interface of a cloud | `List` and `Describe` of the services in use, and pull | Digest of what runs. Azure names only the tag (CW E57, E58) | Files | off, stage 29 |
| never | Socket or group of an engine, `exec`, `cp`, `export`, `nsenter`, `kubectl debug`, `nodes/proxy`, a pod with full rights on each node, starting something to look into it | | | cannot be switched on |

"The docker group grants root-level privileges to the user" [V https://docs.docker.com/engine/install/linux-postinstall/]. The groups `lxd` and `incus-admin` are the same (CH E12). A socket that is mounted read-only, or behind a filter that lets only `GET` through, is no way either: the answers hold variables with passwords, and the filter is one more program with full rights.

**We check ourselves.** Each scan reads the line `Groups:` of its own `/proc/self/status` and compares it with the numbers of `docker`, `lxd` and `incus-admin`, and of `libvirt` and `podman` [A for these two]. A hit is a finding of the machine, `ENGINE-GROUP`, with the sentence "Our own account is in the group docker. That is too much. Please remove it" (cont-86).

### 4.2 The reader (W3)

A Go program of its own, `provaset-reader`, with the collectors of `internal/collect` for files and nothing else. It joins the two halves of the agent (PLATFORMS 3.5) as a third part and is useful without them: the SSH scan reads its file as a `Document` (PLATFORMS 2.2).

**The right is dangerous, and the draft of CH 4.2 had a hole.** `CAP_SYS_PTRACE` alone, as account 65534, was refused at `environ`, `mem` and `fd` of a process of root. **But the call `pidfd_getfd` gave it an open file of that process, with mode 0600, and it read the contents** [M here]. The manual says so: the call is governed by "a ptrace access mode PTRACE_MODE_ATTACH_REALCREDS check" [V https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html]. The way leads on to every open socket of every program, that of the Docker engine among them. The draft filtered `ptrace`, `process_vm_readv` and `process_vm_writev` and forgot this one. With a filter of the four calls that the program set itself, `pidfd_getfd` and `ptrace` were refused, and `/proc/<pid>/root` could still be read [M here].

So the fence is not a list of forbidden calls. **It is a list of allowed ones** [D]:

| Fence | What |
| --- | --- |
| 1. In the program, before the first foreign byte | `PR_SET_NO_NEW_PRIVS`, then a seccomp filter for all its threads that allows only what reading needs. `openat` only with the flags for reading (the filter sees them as a number). `write` for the one result file that is open already, and for standard error. **Refused, among all others:** `ptrace`, `pidfd_getfd`, `process_vm_*`, `process_madvise`, `kcmp`, `openat2` (its flags stand behind a pointer, a filter cannot see them), `socket`, `connect`, `execve`, `unlink*`, `rename*`, `chmod*`, `mount`, `setns`. These answer "not permitted". Any other call that is not on the list ends the program. **It proves its own fence at each start:** it makes the refused calls with arguments that can do nothing (process 0, file -1) and stops at any answer but "not permitted". The result stands in its document |
| 2. The unit of systemd | Below. It holds before the program does anything |
| 3. No input | No argument, no standard input, no configuration file, no name from outside. The environment is emptied. Starting it twice does nothing |
| 4. Own account | `provaset-reader`, no shell, not root, no group but `provaset`. So `environ` (0400), `mem` (0600) and `/etc/shadow` stay closed even when fence 1 fails [M]. **Alone it is not enough:** with the right and without the filter an attacker takes open files of root, or a whole process |
| 5. Hostile files | Every byte comes from somebody who may own the container. Limits of section 6, parsers that are fuzzed as today, and links only through our own walk (`os.Root` opens part by part with `openat`, so it works without `openat2`) |

Why writing has to be closed as well: `/proc/<pid>/root` shows the file system of the container with its own mount options. `ProtectSystem=strict` holds for the mounts of our unit and not for those [A]. A directory that everybody may write to would be open.

```ini
# /etc/systemd/system/provaset-reader.service        draft, first test of stage 41
[Service]
Type=oneshot
User=provaset-reader
Group=provaset                      # may read the result. The SSH account is in it
AmbientCapabilities=CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_SYS_PTRACE
NoNewPrivileges=yes
PrivateNetwork=yes
RestrictAddressFamilies=none
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@debug @ipc @network-io @setuid @chown @keyring @memlock kcmp openat2
SystemCallErrorNumber=EPERM
RuntimeDirectory=provaset
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
UMask=0027
Nice=19
CPUWeight=idle
IOSchedulingClass=idle
MemoryMax=256M
TimeoutStartSec=300
ExecStart=/usr/libexec/provaset-reader

# /etc/systemd/system/provaset-reader.timer
[Timer]
OnBootSec=10min
OnUnitActiveSec=1h
RandomizedDelaySec=10min
```

`pidfd_getfd` and `ptrace` stand in the group `@debug` of systemd, `process_vm_readv` in `@ipc` [V https://raw.githubusercontent.com/systemd/systemd/main/src/shared/seccomp-util.c]. Older versions of systemd may lack a group or a call [A], another reason why fence 1 has to stand alone. Go's runtime itself needs some calls that the groups take away (`pipe2` for example stands in `@ipc`): the exact list comes from a trace of the finished program, and a test fails when a new version of Go wants one more.

| Way to give the right | For | Note |
| --- | --- | --- |
| **A. Unit and timer** | Machines with systemd | Recommended. Nobody starts it but the system |
| **B. A line in root's cron**, below | Alpine and others without systemd | Fence 2 is missing, the others hold. New against CH 4.2: the program keeps an account of its own and nobody but the system starts it |
| **C. Capability on the file**, `root:provaset` 0750, `cap_sys_ptrace=ep` | Where A and B are not possible | **The SSH account starts it, so it runs as this account** and with an environment and limits that somebody else chose. Fences 2 and 4 are missing, and K8 holds only in part. Offered with that sentence |
| **D. sudo** | | **Not offered** [D, stricter than CH 4.2]. It breaks the rule "never sudo" of SCAN_CONTROL 6.3, and B and C do the same without it |
| **On Kubernetes nodes** | | Not offered. A DaemonSet with this right would be our program with a strong right on every node, brought by a registry. W4 and W1 see the same from outside |

```
# B. /etc/cron.d/provaset-reader. setpriv is a part of util-linux. The line was tried with another program in the place of ours [M here]
17 * * * *  root  setpriv --reuid=provaset-reader --regid=provaset --clear-groups --inh-caps=+sys_ptrace --ambient-caps=+sys_ptrace --bounding-set=-all,+sys_ptrace --no-new-privs /usr/libexec/provaset-reader
```

**Install, check, remove.** One script that a person can read, `scripts/linux/provaset-reader.sh install|check|remove`, without a download: the program lies beside it, and the script prints its sha256 and compares it with the one that the console shows. `check` shows owner, mode and sum of the files, the state of the timer, and what the program itself has proven at its last start. The console never installs anything.

**The file.** `/run/provaset/containers.json`, at most 16 MB, strict schema, with a rising number, the time, the start of the machine, the version of the reader and its limits that were reached. The scan reads it with the commands it has. Older than `time.max_age` or written before the last start of the machine: "not checked", with its age.

| Threat | Answer |
| --- | --- |
| A container holds files that attack our parsers | Fence 1: an attacker inside of the reader can read files that everybody may read in containers, and write nonsense into our result. That is the whole gain [A, attack of stage 41] |
| Somebody replaces the program | It belongs to root. The scan compares its sha256, which the document names, **and says so as what it is: a word of the machine**, no proof |
| Somebody else on the machine reads the result | Mode 0640, group `provaset`. It holds names of packages and settings, no values |
| A lying container | Whoever owns a container can write any package list. It is his word, as with any machine (SPEC 5). Programs without a package are named |
| The reader becomes a habit and asks for more | One right, forever. Something that needs a second one is another program with another account (K8) |

### 4.3 Registries (W1)

Rules: CI 3.1 and 3.2, binding. The dangers and what holds them:

| Threat | Answer |
| --- | --- |
| **The registry says where the password goes** (`realm` in its answer) | The place has to be on the list of this registry, in code for the known ones or entered by an admin. Else nothing is sent (cont-88) |
| A redirect or an address in the manifest leads into the customer's network, or to 169.254.169.254 | `urls` are never followed. Redirects only to `https`, three at most, without the token, and through the dialer with `denied_networks` (cont-89) |
| Another image than asked | Every byte is compared with the digest before it is parsed (cont-69) |
| Bombs, sparse files, millions of names | Limits of section 6. Sparse entries are not read: 285 bytes made the test reader write 315 million [M] |
| A parser falls over | Reading and parsing run in a process of their own, without the key store and without a network: it gets a stream. When it dies, one image is "not read" (cont-90) |
| The console tells the world what the customer runs | Only registries that were entered. A name without a registry is asked nowhere (cont-40). Usual bases come with our signed content |
| Stolen key | Encrypted in the vault as the others, bound to one host name, `pull` only. **An account that can also push is refused,** where the registry tells it: "This key can change images" [A for each registry] |
| Build steps hold passwords | Kind of the step only, never its text. Variables: names only |

### 4.4 Clusters (W4)

The role is CI 9.1, word for word: `get` and `list` on nodes, namespaces, pods, deployments, statefulsets, daemonsets, replicasets, jobs, cronjobs, and `/version`. A switch adds the optional ones one by one (section 8).

**What this role really opens.** Pod descriptions hold the values of variables that somebody wrote into them. RBAC gives or refuses an object as a whole [A], so the token can read them, although Provaset does not keep them. The page for the owner says it (0.3), and so does the page on which the key is entered.

| Threat | Answer |
| --- | --- |
| Values of variables pass through us | A decoder that knows only the fields of CI 9.2 drops the rest while it reads. A marker in `env`, `args` and an annotation must never come out: not in the store, a log, a report or a crash |
| Stolen token | Short life (`TokenRequest`), bound to our service account. For a cluster outside of the console's network: the address of the console can be the only one allowed |
| A token with more rights | Asked with `SelfSubjectRulesReview` before the first use [A]. Secrets, `nodes/proxy`, `pods/exec` or a writing verb in it: **refused**, with the small role ready to copy (cont-77) |
| Wrong cluster | Certificate of its authority, entered by an admin. Never "skip the check" |
| We load the interface | One list an hour, 500 at a time, one connection, 429 obeyed (guest-07) |

**Later, on request** [D]: a small pod inside of the cluster that holds the token, drops the values there and sends the rest out. The token then never leaves the cluster. It is the sender of PLATFORMS stage 17 with another reader, and no change of this design.

### 4.5 What a person needs to see before he agrees

Every page that asks for a right has the same four lines: what it opens, what stays closed, what a thief could do with it, and how to take it back. A test compares the lines with this section.

## 5. Commands and facts: closed lists

### 5.1 Commands over SSH (W0)

Nothing else is added to the table in `internal/collect`. `ps` and `head` are what a scan uses today. New are the programs of no. 6, `getent`, and the files `uid_map`, `net/tcp` and `attr/current` of other processes. "Each" is one representative process of a container, the one that has number 1 inside, else the oldest.

| # | Command | For | How many in one |
| --- | --- | --- | --- |
| 1 | `ps -e -o pid=,ppid=` | All processes, threads of the kernel left out | all |
| 2 | `head -v -c 4096 -- /proc/<pid>/cgroup ...` | All processes | 50 |
| 3 | `head -v -c 65536 -- /proc/<pid>/status /proc/<pid>/mountinfo /proc/<pid>/uid_map ...` | Each, and our own | 25 containers |
| 4 | `head -v -c 4096 -- /proc/<pid>/stat /proc/<pid>/cmdline ...` | Each: start time and program. `conmon` and helper processes: name, namespace | 25 |
| 5 | `head -v -c 65536 -- /proc/<pid>/net/tcp /proc/<pid>/net/tcp6 ...` | Each number space of the network once: ports inside | 25 |
| 6 | `dockerd --version`, `containerd --version`, `runc --version`, `crun --version`, `podman --version`, `crio --version`, `nvidia-ctk --version` | Only when the engine is there. As `product`, fixed places, under `fact.versions` | 1 |
| 7 | `getent group docker lxd incus incus-admin podman libvirt` | Who is root without the name. Groups can come from a directory, so `/etc/group` alone is not enough | all |
| 8 | `head -v -c 4096 -- /proc/<pid>/attr/current ...` | Each: AppArmor or SELinux [A] | 50 |
| 9 | Files that exist as facts: `/etc/docker/daemon.json` (`jsonconf`), `/etc/containers/systemd/**` (Quadlet, new form of `ini`), unit of the engine, mode of `/var/lib/containerd` | | |

**Not in the list, and why:** `docker ps`, `docker info`, `podman ps`, `crictl`, `ctr`, `lxc-ls`, `machinectl` (need the socket, or show only the own containers and look like an answer), `find` for compose files (a walk over the disk), and **every command with a path below `/proc/<pid>/root`**: an absolute link in a container led `head` to a file of the host [M].

Order in the scan: after system, packages and kernel, **before** `instances`. Processes of containers are then left out before anything more is asked about them. That takes the growth of today away, which reaches 1,000 commands at about 140 containers [X, CH 6].

### 5.2 `whereIs`

```go
// whereIs says whose files a process sees and whether it is in a container.
// It is the only place in the code that decides this.
type Where struct {
    Files     Files    // FilesHere, FilesOther, FilesUnknown
    Container string   // key inside of this scan, "" for none
    Outer     string   // the container around it, "" for none
    Helper    bool     // pause, conmon, a shim: no software of the customer
    Why       string   // for unknown
}
```

The table of CW 2.7 is its specification, with two additions: an empty `mountinfo` means a directory of its own (`chroot`) and not "ended" [M], and no group **and** no mounts means that the process is gone and is left out (fault F4). It replaces `inOtherContainer`, the filter in `instances` and the count of `v1-containers`, and `proc[name].running` asks it too. That repairs F1 to F4 of CH 11.

`pause` and `conmon` are helpers and do not count, on the node and in the cluster alike. So the number falls by one for each pod compared with version 1. The page of the scan says it once: "Helper containers of Kubernetes are not counted any more".

### 5.3 New facts

| Fact | Asked | CEL | Live | `rootfs:` and `image:` |
| --- | --- | --- | --- | --- |
| `containers` | always | `containers.complete`, `.counted`, and the helpers `any_container(c, x)`, `every_container(c, x)`, `no_container()` with the rules of the three for `instances` | Commands 1 to 5, 8 | unknown |
| `engine` | `{"fact":"engine","name":N}` | `engine[N].version`, `.by` (`package`, `program`), `.maker`, `.running`, `.replaced`, `.uses` (`cri`, `checkpoints`) | 6, packages, unit | version from packages |
| `accounts_like_root` | always | `accounts_like_root[group]`, numbers and not names in reports | 7 | `/etc/group`, marked "without a directory" |
| `image` | always, for an image | `image.user`, `.start`, `.ports`, `.variables` (names), `.base`, `.layers` | from the reader's document: only what files show | from the configuration of the image |
| `parts` | always, for an image | list of PLATFORMS 2.3, new kinds `go`, later `npm`, `maven`, `pypi` | reader, later | yes |
| `unowned` | always, for an image and `rootfs:` | not in CEL. Programs that no package owns: path, size, what was recognised | - | yes |
| `cluster` | cluster only | `cluster.version`, `cluster.places[]` with the fields of `containers.list[].start` | - | - |

One container in the document. Names of settings are the same for a machine and for a cluster, so that a check exists once:

```json
{"id": "3f2c9a1b77de", "kind": "place", "engine": "docker", "account": 0, "outer": "", "started": "2026-12-19T08:11:02Z",
 "program": "nginx", "same_image": 1, "files": "other", "ports": [{"proto": "tcp", "port": 80}],
 "start": {"privileged": false, "engine_socket": false, "host_paths": [], "host_network": false, "host_pids": false, "host_ipc": false,
           "capabilities_added": [], "system_calls": "filtered", "root_is_root": true, "may_gain_rights": true, "read_only": false, "protection": "unknown"},
 "program_on_mount": "", "unknown": [{"path": "start.protection", "reason": "this kernel has neither AppArmor nor SELinux"}]}
```

**Rules**

- `program` is what process 1 calls itself. A container can choose it. It is shown as said, cleaned and shortened, and decides nothing but the weak key
- `host_paths` holds classes (`/`, `/etc`, `/root`, `/var/run`, `/var/lib/docker`, `/home`, `other`) and the word `writable`. The full path stands only at `fact.values`
- The strongest rights of **all** processes of a container count, because `docker exec --privileged` adds some (CH 8)
- Command lines go through the redaction of `instances` and are kept only for `conmon`, helper processes and process 1
- `containers.complete` is false with `hidepid`, above 6,000 processes, after a time limit, or when one group could not be read. "Not exposed" then falls back to unknown

### 5.4 Requests to a registry and to a cluster

| Registry | Cluster |
| --- | --- |
| `HEAD /v2/<name>/manifests/<tag>` | `GET /version` |
| `GET /v2/<name>/manifests/<digest>` | `GET /api/v1/nodes`, `namespaces`, `pods` |
| `GET /v2/<name>/blobs/<digest>`, with `Range` after a break | `GET /apis/apps/v1/deployments`, `statefulsets`, `daemonsets`, `replicasets` |
| `GET /v2/<name>/referrers/<digest>`, tag `sha256-<digest>.sig` (stage 46) | `GET /apis/batch/v1/jobs`, `cronjobs` |
| `GET` for a token at the `realm` that is on the list | `POST .../selfsubjectrulesreviews`: a question that the maker defines as a read |
| Never `tags/list` or `_catalog` by itself. Only when a person asks for a list | `limit=500`, `continue`. `watch` only when it is switched on |

## 6. Care

This block is the source, as 5.1 of SCAN_CONTROL is for a scan. A test compares it with the constants in the code. All numbers but those marked are first values [D].

```yaml
container_limits:
  first_step:                      # W0, part of every scan. Counts into the budget of its level
    processes: 6000
    in_one_command: {cgroup: 50, status_and_mounts: 25}
    bytes_of_one_file: 65536
    commands: 200                  # 6,000 processes and 500 containers [X]. Measured: 9 for 51 containers [M]
    seconds: 60
    containers_listed: 500         # more are only counted
  reader:                          # W3
    every_minutes: 60              # spread over 10 minutes
    images: 200
    one_image: {seconds: 2, read_mb: 64, files: 1000000}
    one_run: {seconds: 60, memory_mb: 256, result_mb: 16}
    file_systems: [overlay, fuse-overlayfs, ext4, xfs, btrfs, zfs]     # everything else is not opened
  image_reader:                    # in the console or its engine
    at_once: 1
    memory_mb: 512
    one_layer_unpacked_gb: 4
    one_image_unpacked_gb: 10
    names: 1000000
    archive_in_archive: {depth: 2, mb: 64, names: 100000}
    manifest_mb: 4
    one_image_minutes: 10
  registry:
    connections: 2                 # 1 until a person says "this one is ours"
    of_its_limit_percent: 50       # the other half stays for the customer
    look_at_a_tag_hours: 24
    second_tries_minutes: [1, 5, 30]        # or what Retry-After says
    redirects: 3
  cluster:
    connections: 1
    list_every_minutes: 60
    items_in_one_page: 500
    restarts_of_a_list: 1
```

**Rules**

- A container host is one device: one login, one place in the queue, whatever runs on it (K16)
- Container hosts and nodes: level `normal`, one node of a cluster at a time (SCAN_CONTROL 5.2)
- Load and memory pressure that are seen inside of a container are those of its host
- The reader is not part of the scan. It has its own ceiling, set by the unit, and the page shows what it cost: "0.05 s, once an hour" ([M] for 30 containers of 3 images)
- A run that finds nothing new costs only the first step: package lists with the same inode, size and time of change are taken from its last result
- **Order in a registry:** what runs, then what attackers use, then what is stored. Newest first
- **Said before a plan is saved:** "412 images, 38 GB, about 2 hours"
- Without an account Docker Hub allows 100 pulls in 6 hours (CI C2). With half of it the first reading of 400 public images takes about two days [X]. The page says so and offers: a free account (one day), a mirror of the customer, or only what runs
- The first reading takes 3.4 s for an image on a fast line, 1.6 s of it processor [M, mean of five], so 23 minutes for 400, one after the other [X]

## 7. Ladders and situations

### 7.1 Ladders

For SCAN_CONTROL 6.3. The highest step that works is used, tried again at each plan, and named on the page with what it loses. A step that needs a right is offered and never tried.

| Kind | 1 | 2 | 3 | 4 | Last |
| --- | --- | --- | --- | --- | --- |
| **Place on a machine** | W3, files as they are now | W1, when a name with a digest is known | W1 by a tag that a unit file names: `potential` | W0: settings and number | "12 containers from 4 images run here. What is inside was not read" |
| **Place in a cluster** | W4 with W1 by digest | Publisher's list for this digest | W4 alone: name, tag, settings | | Number from the node |
| **Guest** | W5 | W3 on the host | Mounted disk as `rootfs:` | W6: name and system | Name from the group of its processes |
| **Image** | W1 | W2 | Publisher's list | Tag | "In no registry that we may ask" |
| **Service of a cloud** | W7 with W1 by digest | Publisher's list | Tag | | "Belongs to the provider. Not checked" |
| **Bundle** (snap, one image as system) | List in the bundle | Its files | Notices of the publisher for this version | | Name and version |

**When two steps know the same place:** what runs wins over what the registry has. The registry adds the name, the digest and the publisher.

**Inside of a step**

| Fact | Ways, in this order | Lost with the last one |
| --- | --- | --- |
| Container or not | `mountinfo` with `cgroup`, `cgroup` alone (kernel hides mounts), nothing | Which files it sees: "not known" |
| Same image | List of layers, package list (reader), nothing | "31 containers. From how many images is not known" (btrfs, zfs, vfs) |
| Version of an engine | Package of the distribution, program, nothing | "not known". Never the number of the package of another program: Docker's `containerd.io` 2.4.3 brings runc 1.5.3 [M] |
| Package list in an image | Package manager, `status.d`, `manifest.wall`, nothing | "Debian 12 without a package list" |
| Base of an image | Annotation confirmed by layers, provenance confirmed by layers, our list of bases, nothing | "Base not known", so no sentence R1 or R2 |
| Processor | The entry that runs, processor of the node, `linux/amd64` | Said on the page |
| Signature | `referrers`, tag `sha256-....sig` | "None found". Never "not signed" |

### 7.2 Situations

The rows stand ready in **`docs/research/containers/situations.yaml`**, in the form of `docs/situations.yaml` and checked with the rules of its test. They hold the 56 of CW 8 with their stages corrected, and the ones of CH 13.2, CI 10.6 and CW 4.1 with numbers of their own and without doubles, and new ones for the reader and the registry. **Stage 35 moves them into `docs/situations.yaml`** and changes the line with the count in SCAN_CONTROL 6.1 in the same commit. An id is never used again.

| Area | Rows | The most dangerous one, and what it would claim |
| --- | --- | --- |
| Checked in part (cont-01 to 07) | 7 | A program on a volume: "WordPress is up to date", read from the image (cont-03) |
| One flaw a thousand times (08 to 13) | 6 | The new image is in the registry, the old one runs: "repaired" (cont-12) |
| Comes, goes, comes back (14 to 20) | 7 | A container that was not there at the time of the scan: "fixed" (cont-19) |
| Engines, stores, groups (21 to 24) | 4 | An engine of another maker with the same kind of number (cont-24) |
| Is it a container, is it a machine (25 to 39) | 15 | A container with an address of its own becomes a machine and a day later a missing one (cont-25) |
| Names, digests, processors (40 to 45) | 6 | A name without a registry is asked at Docker Hub and tells outsiders what runs here (cont-40) |
| Clock, disks, registries that answer oddly (46 to 50) | 5 | One closed name stops the key for all the others (cont-49) |
| Who may repair (51 to 56) | 6 | "Replace the image" for a device that only its maker may change (cont-53) |
| The reader (57 to 65) | 9 | A container that ended while it was read: "no packages" (cont-57) |
| Registries (66 to 76, 88 to 90) | 14 | A program without a package: "findings: none" (cont-74) |
| Clusters (77 to 79) | 3 | We see a part of the namespaces: "repaired everywhere" (cont-78) |
| Publishers and systems that are one image (80 to 85) | 6 | An extension lies over the system, and the list of packages looks whole (cont-83) |
| Machines (86, 87, 91 to 95) | 7 | Our own account is root through a group and nobody notices (cont-86) |

95 rows: 7 work in part today, 30 are not built, 57 belong to parts that do not exist yet, 1 can be noticed by nobody. Joined with the 266 rows of this tree they pass the test of `docs/situations.yaml` [M here].

**Rules for all of them.** Nothing that was not read closes a finding. An incomplete list of a cluster, a registry that does not answer and a reader that is too old change nothing but the date. "Not here any more" is never "repaired".

## 8. Control

### 8.1 The same five places for images and clusters

SCAN_CONTROL 4 knows organisation, network, kind, tag, device. A line and a cluster are no devices, and a second set of rules would be one too many. So the resolver stays as it is, and two words get a wider meaning [D]:

| Place | For a machine or guest | For a line | For a cluster |
| --- | --- | --- | --- |
| Organisation | everything | everything | everything |
| **Network** becomes **Where from** | network | registry | the cluster itself |
| Kind | `server`, `guest`, ... | `image` | `cluster` |
| Tag | tag | tag | tag |
| **Device** becomes **This one** | device | line | namespace |

| Word of the source (4.3 there) | From containers |
| --- | --- |
| Trusted | A person, a registry or cluster that an admin entered |
| Read inside | Labels of a workload, for keys that an admin allowed (`team`). They can bring a tag, never a right or an exception |
| **Said from outside** | **Labels of an image, its name, the name of its program, everything that a container writes.** `tomcat` calls itself "ubuntu 26.04" [M]. More care, never less, and never an owner |

### 8.2 Functions to add to CO 1.3

Read as there: values from the safe side, default **bold**. "Where" uses O, N (where from), K, T, D (this one). "Today" is the branch `v1-containers`.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| **A. Ways in** | | | | | |
| `way.reader` | Use the document of the reader (4.2) | **off**, on | ONKTD | A2 | no. Stage 41 |
| `way.registry` | Read images from this registry | **off**, on | ON | A2 | no. Stage 26 |
| `way.cluster` | Read the lists of this cluster | **off**, on | ON | A2 | no. Stage 28 |
| `way.guest_host` | Ask the interface of Proxmox, LXD or Incus for its guests | **off**, on | D | A2 | no. Stage 43 |
| **B. Facts** | | | | | |
| `fact.containers` | Count containers and name their engines. Off: "not known", and the gap is named | off, **on** | ONKTD | P1 | fixed |
| `fact.container_starts` | How they were started | off, **on** | ONKTD | P1 | no. Stage 37 |
| `fact.container_accounts` | Containers of ordinary accounts, private persons, customers of a web host | none, **number for each account**, like the others | ONKTD | P2 | no |
| `fact.container_files` | What is used of the document of the reader | packages, **packages and programs**, also settings | ONKTD | P2 | no. Stage 41 |
| `fact.engine_accounts` | Who may use an engine | off, **numbers**, names | ONKTD | P2 | no. Stage 37 |
| **D. Finding devices** | | | | | |
| `find.guest` | A guest is seen from its host | ignore, **to decide**, rule adds it | ONTD | A2 | no. Stage 43 |
| `find.node` | A node is named by a cluster | ignore, **to decide**, rule adds it | ONT | A2 | no. Stage 28 |
| `find.pod_ranges` | Do not search in ranges that a cluster uses for pods | **on**, off | ON | D2 | no. Stage 28 |
| **E. Checks** | | | | | |
| `check.container_starts` | Settings of the start (13.1) | **on**, off | ONKTD | S3 | no. Stage 37 |
| `check.engine` | Flaws and settings of engines | **on**, off | ONKTD | S3 | no. Stages 37, 44 |
| `check.image` | Flaws in images | **on**, off | ONTD | S3 | no. Stage 26 |
| `check.libraries` | Go modules, later npm and others | **main program sure, the rest perhaps**, main program only, off | ONTD | S2 | no. Stage 38 |
| **O. Images and clusters** (new area) | | | | | |
| `image.which` | Which images are read | what runs, **what runs or would start**, all of a repository | ONT | D1 | no |
| `image.every` | How often a tag is looked at | 7 days, **1 day**, 1 hour | ONT | D1 | no |
| `image.limit_share` | Share of the pulls that we may use | 25, **50**, 75 percent | ON | D2 | no |
| `image.size` | Largest image, unpacked | 2, **10**, 50 GB | ONT | D2 | no |
| `image.join` | Same packages, no name: is it the same image? | never, **only suggest** | O | S2 | no |
| `image.signer` | Whose signature is expected | **none**, name | NTD | S1 | no. Stage 46 |
| `image.publisher_list` | List of contents of the publisher | **only that it exists**, adds parts as "perhaps" | ONT | S2 | no. Stage 46, question 7 |
| `image.publisher_word` | "Not affected", says the publisher | **shown beside the finding**, exception with an end for this publisher | ONT | S3 | no. Stage 46 |
| `cluster.every` | How often the lists are read | 1 day, **1 hour**, 15 minutes | N | D1 | no |
| `cluster.watch` | See pods that live for a minute | **off**, on | N | D1 | no. Stage 42 |
| `cluster.more` | More kinds of objects: network rules, service accounts, roles | **none**, each by its name | N | A2 | no. Stage 42 |
| `cluster.namespaces` | Which are read. One that is left out is "not checked" | **all**, list | N | S2 | no |
| `cluster.labels` | Labels that are kept | **none**, names of labels | N | P2 | no |
| **H. When something happens** | | | | | |
| `after.new_build` | A line has a new build | **read it**, wait for the plan | ONT | D1 | no |
| `after.new_base` | A base has moved | **count the sentences again**, nothing | ONT | S1 | no. Stage 39 |
| **J, K. Keeping, reports** | | | | | |
| `keep.images` | An image that runs nowhere any more | 30, **90**, 400 days | O | S1 | no |
| `report.images` | Images in reports | **part of its own**, number only | OT | S2 | no. Stage 40 |
| **M, N. Work** | | | | | |
| `work.no_fix_due` | Date for a flaw that nobody can repair | **only when attacked**, always, never | OT | S2 | no. Question 3 |
| `work.line_owner` | Where the owner of a line comes from, first answer counts | **person, label, namespace, repository**, person only | ON | S1 | no |

35 functions. With them the catalogue has 162. Beside them the family `alert.event.<event>` gets seven events: a container with full rights, an exposed image in use, an image that nobody builds any more, a registry that refuses, a cluster list that stays incomplete, a reader that is too old, our account in the group of an engine. As for each function there: one without an effect fails a test, on and off have to differ in what is sent or stored.

**Built in, no rule changes it.** The ways in the row "never" of 4.1. No verdict from a tag. Programs that belong to no package are named. `denied_networks` for redirects. A registry or a cluster that nobody entered is not asked. Unknown is not good.

**Not offered:** "ignore this base", "ignore everything below CVSS 7 in images". That is an exception with a reason and an end, and it can hang on a line, a base, a namespace or a tag. The form says how many images it covers.

### 8.3 Ready-made rules

| Name | For | Holds |
| --- | --- | --- |
| Container host | Tag, proposed when an engine is found | Level normal, daily, `way.reader` proposed, one of a cluster at a time |
| Cluster | Kind | Every hour, nothing optional, nodes to decide |
| Build machine | Tag, proposed by cont-87 | Containers counted with the time, no places, `fact.container_files` off, "privileged" stays a finding |
| Registry of somebody else | Where from | 1 connection, 25 percent, only what runs |
| Containers of customers | Tag | `fact.container_accounts` numbers only, no names in reports |

### 8.4 What is written down

The log of a scan has a stage "Containers" with one line for each step: what was asked, how many containers, how many images, which could not be told and why. New words for the closed list of reasons (CO 6.2): `container_not_read`, `on_a_volume`, `no_package_owns_it`, `only_a_tag`, `registry_not_entered`, `registry_limit`, `cluster_incomplete`, `reader_old`, `ended_while_read`. "Why does this image not have CVE X" has the ten answers of `audiences.md` 3.6, and one more: "the program that could have it was not read".

## 9. Storage

### 9.1 Tables

Additions to SCAN_CONTROL 11, after assets exist (PLATFORMS stage 4). `facts` are the documents under their digest of CONSOLE_NEXT N8.

```sql
-- 37: a finding can belong to a part of its asset. '' for everything that exists today
ALTER TABLE findings ADD part TEXT NOT NULL DEFAULT '';                 -- unique (asset, detection, part) in the place of (asset, detection)

-- 40: assets.class IN ('device','guest','image','cluster'), DEFAULT 'device'
CREATE TABLE image_lines ( asset INTEGER PRIMARY KEY REFERENCES assets(seq) ON DELETE CASCADE,
    registry TEXT NOT NULL, repository TEXT NOT NULL, tag TEXT NOT NULL,             -- '' three times: no name is known
    known_by TEXT NOT NULL CHECK (known_by IN ('registry','cluster','cloud','unit','person','none')),
    base TEXT NOT NULL DEFAULT '', base_proof TEXT NOT NULL DEFAULT '', made_by TEXT NOT NULL DEFAULT '' ) STRICT;
CREATE TABLE images ( seq INTEGER PRIMARY KEY, line INTEGER NOT NULL REFERENCES image_lines(asset) ON DELETE CASCADE,
    build INTEGER REFERENCES builds(seq),                                            -- judged once: table of SCAN_CONTROL 11
    arch TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('read','part','not_read')), sit TEXT NOT NULL DEFAULT '',
    facts TEXT NOT NULL DEFAULT '', gaps_json TEXT NOT NULL DEFAULT '', built_at INTEGER NOT NULL DEFAULT 0,       -- word of the builder
    first_seen INTEGER NOT NULL, read_at INTEGER NOT NULL DEFAULT 0 ) STRICT;
CREATE TABLE image_ids ( id TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('list','manifest','config','layers')), image INTEGER NOT NULL REFERENCES images(seq) ON DELETE CASCADE,
    PRIMARY KEY (kind, id, image) ) STRICT, WITHOUT ROWID;                           -- all numbers of one thing. 'layers' joins
CREATE TABLE layers ( digest TEXT PRIMARY KEY, diff_id TEXT NOT NULL, bytes INTEGER NOT NULL, facts BLOB NOT NULL, names BLOB ) STRICT;   -- what a layer adds and removes
CREATE TABLE image_layers ( image INTEGER NOT NULL REFERENCES images(seq) ON DELETE CASCADE, position INTEGER NOT NULL, digest TEXT NOT NULL, owner TEXT NOT NULL,
    PRIMARY KEY (image, position) ) STRICT, WITHOUT ROWID;                           -- owner: name of a base, 'own', 'not known'
CREATE TABLE tag_moves ( line INTEGER NOT NULL, tag TEXT NOT NULL, at INTEGER NOT NULL, digest TEXT NOT NULL, PRIMARY KEY (line, tag, at) ) STRICT, WITHOUT ROWID;

CREATE TABLE places ( seq INTEGER PRIMARY KEY, asset INTEGER NOT NULL REFERENCES assets(seq) ON DELETE CASCADE,          -- the machine or the cluster
    key TEXT NOT NULL, key_rank INTEGER NOT NULL, name TEXT NOT NULL, engine TEXT NOT NULL, account TEXT NOT NULL,
    line INTEGER REFERENCES image_lines(asset), starts TEXT NOT NULL CHECK (starts IN ('runs','would_start','not_here')), starts_when TEXT NOT NULL DEFAULT '',
    copies INTEGER NOT NULL, numbers_json TEXT NOT NULL, start_json TEXT NOT NULL,
    since INTEGER NOT NULL, last_seen INTEGER NOT NULL, UNIQUE (asset, key) ) STRICT;
CREATE TABLE place_images ( place INTEGER NOT NULL REFERENCES places(seq) ON DELETE CASCADE, image INTEGER NOT NULL REFERENCES images(seq), since_scan TEXT NOT NULL, until_scan TEXT,
    PRIMARY KEY (place, image, since_scan) ) STRICT, WITHOUT ROWID;

-- 39: what ends a flaw, counted by reading the candidate
CREATE TABLE remedies ( line INTEGER NOT NULL, sentence TEXT NOT NULL, candidate INTEGER NOT NULL, ends INTEGER NOT NULL, of INTEGER NOT NULL, content INTEGER NOT NULL, at INTEGER NOT NULL,
    PRIMARY KEY (line, sentence, candidate) ) STRICT, WITHOUT ROWID;

-- 26 and 28
CREATE TABLE registries ( id TEXT PRIMARY KEY, host TEXT NOT NULL UNIQUE, credential TEXT, password_hosts_json TEXT NOT NULL, own INTEGER NOT NULL DEFAULT 0, limit_json TEXT NOT NULL DEFAULT '', rests_until INTEGER NOT NULL DEFAULT 0 ) STRICT;
CREATE TABLE clusters ( asset INTEGER PRIMARY KEY REFERENCES assets(seq) ON DELETE CASCADE, address TEXT NOT NULL, authority_sha256 TEXT NOT NULL, credential TEXT NOT NULL, rights_json TEXT NOT NULL, last_whole INTEGER NOT NULL DEFAULT 0 ) STRICT;
```

**The danger of K5** is a query that forgets the class and counts an image as a machine. So: `core` offers no list of assets without a class, and a test puts 1,000 lines and two clusters into an estate and compares **every number on every page and in every report** that speaks of machines. None may change.

### 9.2 Rules

| Subject | Rule |
| --- | --- |
| A finding of a line | State from the newest build **that runs**. A build that runs nowhere opens nothing and closes nothing. When two builds run, the finding is open while one of them has the flaw, and says "1 of 2 builds" |
| Closed | K12: the build of each place was read and has no flaw by a row or a version, and no place is unknown. A place that is "not here any more" does not hold it open and is counted apart |
| Reopened | An old build runs again anywhere |
| A line that runs nowhere | Its findings are `retired`, reason "runs nowhere", after a whole list. Never "resolved" |
| New content | Judged again from `builds`, without asking a registry or a machine |
| Contents of a layer | Facts once for each layer, joined for each image. The layer itself is never stored |
| Exceptions | Also for a line, a base, a part. A setting that a backup container needs is an exception for the part, with its end |
| Names and numbers of containers | The last 20 numbers of a place, for the join of 2.2. They go with the place |

### 9.3 Size

| What | Size | |
| --- | --- | --- |
| Facts of one image, packed | 0.5 to 2.7 KB | five official images [M here] |
| Names of all files of one image, packed | 13 to 75 KB, mean 44 KB | same. Needed for "no package owns it". Kept for what runs, dropped with the image |
| 1,000 builds that run or ran in the last 90 days | 2 MB of facts, 44 MB of names | [X] |
| Findings, when each container were a machine: 10,000 containers with 100 flaws each | 1,000,000 rows, and that many new ones after each nightly build | [X] |
| The same as lines: 400 lines | 40,000 rows, and none by a nightly build alone. 2,500 places | [X] |

## 10. Console

The approved design (`design/` on `console-next`, direction B with the finding page of A) stays. No new colour, no new sign for a verdict, no new entry in the navigation. What follows is an addition to `design/PAGES.md`, and **the pages have to be drawn there before a template is written** (part of stage 40).

### 10.1 Words on the pages

| In the code | A person reads |
| --- | --- |
| place | "Runs in", "used by" |
| line | "Image" |
| image, digest | "Build of 19 December", with the first 12 characters of the digest when it matters |
| base | "Stands on" |
| guest | "Container on pve-3" beside the name of the machine |
| reader | "Look inside of containers" |
| unowned program | "Program without a package" |
| no fix anywhere | "Nobody can repair it today" |

### 10.2 Rules

1. **Never one sum.** "On machines 41, in images 12". A figure without its split fails the test of 9.1.
2. One mark on the board is one machine or one guest. Images have a board of their own, one mark for each image, all of one size: size means nothing in the form language of the design. The number of places stands at the mark and orders them [D, differs from CI 10.5].
3. A machine on which containers run has a small sign for a box at its mark, amber while they were not read. It never has the mark "Nothing open" then [R, built on `v1-containers`].
4. "Not checked" in the header counts machines, images and clusters, each with its word.
5. The page of a flaw in an image shows lines for a build file or a manifest, with a digest. **It never shows a command for a running container.**
6. What nobody can repair stands in one closed group with its number, below what somebody can.
7. No list shows copies. It shows places with a number of copies.

### 10.3 New pages

| Address | What it answers | Holds | Stage |
| --- | --- | --- | --- |
| `/images` | Which of our images are bad, and what do we do? | Board and list. Groups: what to do, base, registry, team, attacks, "nobody builds it any more". Tabs: In use, Would start, Stored, Not read | 40 |
| `/images/{id}` | What do I do with this one? | CI 10.2: sentences first, then what it stands on, places, settings, builds by day, signature. Tabs: To do, Flaws, Runs in, Builds, What is inside | 40 |
| `/images/{id}/compare?a=&b=` | What did this build repair, and what did it bring? | Two builds: gone, new, still there, packages that changed | 40 |
| `/machines/{id}/containers` | What runs on this machine? | Table below | 37, grows in 40 and 41 |
| `/machines/{id}/reader` | How do I allow a look inside? | The four lines of 4.5, the script, its sum, "check now" | 41 |
| `/registries`, `/registries/new`, `/registries/{id}` | Who may we ask, and does it work? | Host, key, where the password may go, limit used, last error. Entering it is four steps: address, key, test with one image, how much is read and how long it takes | 26, page in 40 |
| `/clusters`, `/clusters/new`, `/clusters/{id}` | Is this cluster fine, and did we see all of it? | Version and its end, nodes, namespaces, wide roles, age of the last whole list. New: role to copy, address, certificate, key, answer to "what may this key do" | 28 |

```
nas-1  >  Containers                                   Docker 29.10.2, containerd 2.4.3, runc 1.5.3
31 containers from 4 images. 21 read today at 14:00, 10 not read.          Stopped ones cannot be seen.

  Full rights over this machine                                                             1
    backup          privileged, the disk of the machine mounted      debian 12      since 3 March     [ What to do ]

  Runs in      Image                          Ports      Flaws          Start                   Read
  web   x10    shop/web, 19 December          8080       4, 2 to do     as usual                inside
  cache x10    Debian 12 with redis           -          6, 0 to do     as usual                inside
  jobs  x10    not known                      -          not known      network of the machine  not read: on a volume
```

### 10.4 Pages that change

| Page | Change | Stage |
| --- | --- | --- |
| Start, all five views | Figures split. "Not checked" names images and clusters. Block "Install first" becomes "Do first" and mixes updates and "build again", each with its number of machines or places | 40 |
| `/findings` | Column "Machine or image". Facet "On": machines, images, clusters. Groups: image, base, cluster, namespace | 40 |
| `/findings/{id}` | Chain with a first link "Layer 3 of 7, from `debian:trixie-slim`" or "Start setting of `backup`". Verdict line for K13. List of places in the place of the machine. Side panel: who repairs it, as in 3.3 | 40 |
| `/fixes`, `/fixes/{key}` | Tab "Images": key is image, sentence, candidate. "By base" is the strongest group: one new base ends flaws in thirty images | 40 |
| `/cve/{id}` | Part "Images" with the same ten answers and the eleventh of 8.4 | 40 |
| `/machines` | Filter `containers=` exists. New: `rights=wide`, `reader=yes, old, no`, column "Runs on" for guests, group "by host" | 37, 43 |
| `/machines/{id}` | Layer "Containers" in the picture from outside to inside, with the three numbers of K1. A node names its cluster. A guest names its host and says that the kernel comes from there | 37, 43 |
| `/access` | Causes: reader missing, old, fenced. Registry refuses. Cluster list incomplete. Our account in the group `docker` | 37, 26, 28 |
| `/scans`, `/scans/new`, log | Kinds "images" and "cluster". Scope: a registry, a line, a cluster. The page before the start says number, bytes, time and pulls | 40 |
| `/schedules` | Scope "images that run", "cluster" | 40 |
| Work: tasks, "For me" | Task "Build `payments/api` again on `debian:trixie-slim` of 18 December". Progress is "4 of 6 places proven". Done is set by a scan: whole list and new build read | 40, 28 |
| `/exceptions/new` | Scope: this place, this image, this base, this namespace, publisher's word. Number of images on the form | 40 |
| `/settings/due-dates` | Two clocks (K15) | 40 |
| `/activity` | Events: new build, tag moved, base moved, place came, place went, registry refused, cluster list incomplete, reader installed or gone | 40 |
| `/detections` | "Looks at: machines, images, clusters". Type `policy` gets its first large group | 37 |
| Rules | "Where from" and "This one" in the place of network and device, when an image is open | 40 |
| Search | Images, places, digests from 8 characters on. A place opens its machine or cluster | 40 |
| Discovery | Ranges of pods are drawn hatched with "belongs to cluster prod-eu" | 28 |
| Wall screen | The same split | 40 |
| Roles | No new one. Registries and clusters are entered by `admin`, as keys are. `contributor` sees the images of the own team | 26 |

Limits of CONSOLE 14 hold: `/images` with 5,000 lines and 25,000 places under 300 ms.

## 11. Reports and command line

### 11.1 Reports

| What | Change |
| --- | --- |
| `about` (fixed) | "Machines: 500 selected, 488 checked. Containers on them: 2,310 counted, 1,900 read. Images: 412 in use, 395 read, 9 in part, 8 not read. Clusters: 2, both seen whole" |
| New sections for the catalogue | `images` (each line: to do, nobody can, not known, places), `image_remedies` (by sentence, by base), `image_places`, `unfixable` (one table for all), `container_starts` (who can take over a machine), `clusters`, `coverage_images` (registries that are missing, programs without a package, by name) |
| Executive summary | One sentence and at most five lines. The first figure is "containers with full rights over their machine", because it needs no flaw |
| Remediation plan | One file for each team. Images and machines apart, because other people do the work |
| Closed findings, evidence | Proof of an image: old build, new build with digest, each place with the time when it was seen |
| Changes | "New because of a new build" is a cause of its own, beside machine, content, access and person |
| Lists as CSV and XLSX | Columns `class`, `place`, `copies`, `base`, `build`, `who_repairs`. One line for each finding, so an image that runs 200 times is one line |
| `limits` (fixed) | "A container that was stopped, or lived between two looks, is not in here. A program without a package was named and not checked. An image without a finding is not a safe image" |
| Threat brief | "In 3 images, 9 places, 1 image that could not be read" |
| Mail, webhooks | One message for an image and a flaw, with the number of places. A new build with old flaws sends nothing |
| Words | The test that bans "compliant", "passed" and the like also bans "clean image" and "secure image" |

### 11.2 Command line

| Target | Reads | Stage |
| --- | --- | --- |
| `image:registry.example/shop/web@sha256:...` or `:tag` | A tag is turned into a digest first, and the report names both | 26 |
| `image-file:/path/web.tar` | `docker save`, OCI layout. `#name` when several are inside | 26 |
| `rootfs:/path` | As today, and now names programs without a package | 36 |
| `api+kubernetes://host` | Form of PLATFORMS 2.2. In a file for `provaset run`, never with the token on the line | 28 |

**Exit code for a pipeline** [D]: an image whose own program could not be judged ends with **2** when nothing was found, never with 0. The report says why. Today it is 0 (CI 5). For machines nothing changes. `provaset scan --target image:` in the build of a customer is the cheapest way to stop a bad image, so its answer has to be honest.

Report of the scanner, next free version after 1.2: per target `image` (names, digest, base, layers), `containers` with the list of 5.3, `unowned`, and `part` of a finding. It adds and renames nothing.

## 12. Shapes of detections

For DETECTION_ENGINE 4. A flaw in a package of an image needs **no new shape**: the version rows and every check that reads a package work as they do on `rootfs:`. What reads a setting cannot say "not exposed" for an image (3.2).

| Shape | The form asks for | "Not exposed" | Highest tier | States that a container can hold |
| --- | --- | --- | --- | --- |
| `container-start` | One or more fields of `start` (5.3) with open and safe values, joined by "and", "or" | Every container has a safe value and the list is complete. For a check without a CVE that means "no finding" | T1 | One weak and one good container for each value, one with a second process that has more rights, one in a container |
| `engine-version-and-state` | Engine, ranges for each line of versions, a condition over `engine`, `containers`, `jsonconf` or `file` | As its condition allows. A version of a line that no range names is unknown (cont-24) | T1 for conditions over `containers`, else T3 | Good, open, updated and not restarted, engine of another maker |
| `container-opens-machine` | A flaw of the kernel or an engine, and which containers open it | Never, unless the maker says that it is reachable only from a container | T2, T1 with a virtual machine | cgroup v1 and v2 need two machines |
| `image-program` | Kind `go` (later `npm`, ...), module, ranges, symbols if the source names them | Never. "The function is not in the program" is evidence for a person and no answer | T2 | Three programs, old and new, `(devel)` |
| `product-file` | Path, form, ranges: the step `files` of ATTACKED_FIRST, now also for `image:` | As there | as there | The images of the maker, old and new, by digest: the cheapest laboratory (CI 11) |
| `cluster-object` | Fields of an object of the cluster | The list was whole | T3, T1 with a cluster | Recorded lists, then k3s |

**Rules for the engine that makes checks**

- A new class of counterexamples, `not-this-process`: the program that was read is not the one that runs, because it is in a container, below a mount, or in another build of the same line. Every check with a condition is tried against it (it is how CVE-2026-42945 was nearly wrong, CH 11)
- **`proc` may not be used for "not exposed"** until stage 35 is merged. The lint refuses it
- States for `container-start` are built with the prefix and limits of the lab, `--privileged` only on the machine of the lab and never on a shared one
- A dossier for a check of the group `policy` quotes the maker's sentence and says for whom the setting is needed on purpose (backup, monitoring, network)

## 13. Settings that are checked

Type `policy` of the taxonomy ("a setting differs from what a rule asks for. No CVE is involved"), and `end-of-life`. Written by us from the documents of the makers, never from the list of another scanner or of the CIS (SOURCES: red). **One id for one setting, wherever it is seen:** on the machine from the running process, in the cluster from the pod.

### 13.1 How a container was started

| Id | Open when | Level | Seen with W0 | Seen with W4 | Source |
| --- | --- | --- | --- | --- | --- |
| `CONT-PRIVILEGED` | All rights of the host's process 1, no filter of calls, `/sys` writable | high | E1 [M] | `privileged` | CH 8, CI C28 |
| `CONT-ENGINE-SOCKET` | Socket of an engine, or a directory above it, is mounted. Also read-only | high | E2 [M], that read-only does not help [A] | `hostPath` | CH 8, CI C21 |
| `CONT-HOST-PATH` | `/`, `/etc`, `/root`, `/var/lib/docker`, `/var/run`, `/proc`, `/boot` of the host, writable. Read-only: medium | high | E3 [M] | `hostPath` | CH 8 |
| `CONT-CAPABILITIES` | `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE` with the processes of the host, `SYS_RAWIO`, `DAC_READ_SEARCH`, `BPF`: high. `NET_ADMIN` and others beyond the set of the engine: medium | high, medium | E7 [M] | `capabilities.add` | CH 8 |
| `CONT-HOST-PIDS` | Sees the processes of the host | medium | E5 [M] | `hostPID` | CH 8, CI C28 |
| `CONT-HOST-NETWORK` | Uses the network of the host | medium | E4 [M] | `hostNetwork` | CH 8, CI C28 |
| `CONT-HOST-IPC` | Shares memory with the host | medium | E6 [M] | `hostIPC` | CH 8, CI C28 |
| `CONT-NO-CALL-FILTER` | No filter of system calls | medium | E8 [M] | `seccomp: Unconfined`. "Not set" is unknown, because the node decides | CH 8 |
| `CONT-NO-PROTECTION` | AppArmor or SELinux is on for the host and off for this container | medium | E10 [A] | `appArmorProfile`, `seLinuxOptions` | CH 8 |
| `CONT-ROOT-IS-ROOT` | Root inside is root outside | low, one line for a host. **Medium for LXC, LXD, Incus**, where it is not the normal state | E9 [M] | `runAsNonRoot` is not set and the image names no user | CH 8, 9.4 |
| `CONT-MAY-GAIN-RIGHTS` | `NoNewPrivs` is 0 | low, one line for a host | `status` holds "Value of the no_new_privs bit (since Linux 4.10)" [V https://man7.org/linux/man-pages/man5/proc_pid_status.5.html]. Not measured in a container | `allowPrivilegeEscalation` is not `false` | CI C28 |

- **`CONT-ROOT-IS-ROOT` and `CONT-MAY-GAIN-RIGHTS` alone are the normal state of Docker.** One line for a host or a namespace, folded away, never one for each container. They raise others: with `CONT-HOST-PATH`, `CONT-HOST-NETWORK` or `CONT-HOST-PIDS` the level goes up by one.
- **K13:** an attacked flaw in a container with a high line above goes to the top of every list, with the sentence "Whoever gets in here has the whole machine".
- **Some need it on purpose.** The page names the usual reasons (backup, monitoring, network of a cluster) and offers an exception for this place with an end. Containers in `kube-system` and those of a provider are grouped apart as "brought by your provider", and never hidden.

### 13.2 Engine, cluster, end of support

| Id | Open when | Level | From |
| --- | --- | --- | --- |
| `ENGINE-OPEN-PORT` | Port of the engine beyond the own machine without a proof of the client. Seen inside (`ss`, `daemon.json`, unit) or outside (one connection, one TLS greeting). **The setting decides and never the version,** because Docker's own pages disagree (CH 8) | critical | W0, ring 3 as `weakness` |
| `ENGINE-GROUP` | Our own account is in it: high. Others: their number as information, low | high, low | W0 |
| `ENGINE-ENDED` | The line of versions gets no repairs any more, or the program has no maintainer (rkt, Kaniko, Watchtower: CW 4) | as `platform_eol` | Table `platforms` |
| `K8S-ENDED` | Version outside of "the most recent three minor releases" [CI C25] | as `platform_eol` | W4 |
| `K8S-WIDE-ROLE` | `*`, `nodes/proxy`, `escalate`, `bind`, `impersonate`, reading all secrets, for an account of a pod | high | W4 with `roles` switched on |
| `K8S-TOKEN-MOUNTED` | Key of the cluster lies in the pod although nobody asked for it | low, a hint | W4 |
| `K8S-IMAGE-BY-TAG` | No digest in the template | low | W4 |
| `K8S-NAMESPACE-NO-LEVEL` | No label `pod-security.kubernetes.io/enforce` | low | W4 |
| `K8S-NO-NETWORK-RULE` | No rule names the pod | low | W4 with `networkpolicies` switched on |

**Said as not visible:** settings of the kubelet and whether secrets are encrypted at rest. With a login on the node the first can be read, and "not set" is unknown until we know which of its two defaults applies (CI 9.6).

20 ids. The first seven of 13.1 and the first two of 13.2 come in stage 37, the rest of 13.1 with them where the fact is there. Each has one weak and one good example, and the good one never reports.

## 14. Data and feeds

Colours of `docs/SOURCES.md`. CI 7 has more lines and the reasons.

| For | Source | Colour | State | Stage |
| --- | --- | --- | --- | --- |
| Packages in images on Debian, Ubuntu, Alpine, Red Hat | The rows of today | Debian: ask first, **letter A7**. Others green | Work [M] | 26 |
| Statements of Red Hat about its images as such | CSAF, VEX | green, CC BY 4.0 | Left out and counted today [R] | 46 |
| Go programs | Go vulnerability database, https://vuln.go.dev/ | green, CC BY 4.0 | New list `lib-go`, ranges, functions. **Not** the public question interface: only bundles that we sign | 38 |
| Engines: runc, containerd, Docker, CRI-O, Podman, NVIDIA toolkit | Rows of the distributions for their packages. CVE List for packages of the makers and for programs | green | 20 records read by hand (CH 10, CW E148). **The records name lines of versions, and a line that is not named is unknown** (cont-24) | 44 |
| Server programs in images | Bitnami's list, rows of ATTACKED_FIRST | green | On `sources` and `platforms` | 26 with `files` |
| End of support of engines, systems and Kubernetes | endoflife.date (MIT), `schedule.yaml` of Kubernetes (CC BY 4.0) | green | First one connected, second a candidate | 37, 28 |
| Flaws of Kubernetes | CVE List of the maker, its own feed for the text (CC BY 4.0) | green | Candidate | 28 |
| **Usual bases** | **Made by us:** 40 names, asked once a day with `HEAD`, a new digest is read once. Name, tag, processor, digest, list of layers, day | our own | New bundle of the kind `bases`, `min_engine` goes up | 39 |
| Snaps | Ubuntu's rows and its index from program package to source package | green, index to be looked at [A] | The table is missing | 45 |
| Docker Hardened Images, Bitnami, BellSoft | OSV | green | One reader | after 46, on request |
| Wolfi, Chainguard | their advisories | **no** without a contract | "No data", said by name | question 6 |
| Lists of contents and statements that a publisher attaches | From the registry of the customer, for his eyes only | his | Shown, never shipped | 46 |

- **Repo-info of Docker's official images** (SOURCES, "known answers") may be used as a test: its lists come from the package managers inside of the image and not from a scanner [V https://raw.githubusercontent.com/docker-library/repo-info/HEAD/scan-local.sh]. The SBOM that lies beside the same images may not (CI 6.3).
- Fetched by our pipeline and shipped as signed content. A scanner or console asks nobody but the registries and clusters that were entered.

## 15. Order of work

Numbers go on from `docs/PLATFORMS.md` 5, so that `situations.yaml` and its test know them as P35 and so on. **Two old numbers keep their place and change their size:** 26 (images and registries) was one day and is three, because one day holds the reading and not the hostile cases. 28 was "Kubernetes and AWS" in two days, and is Kubernetes alone in three. AWS joins the other clouds in 29. A stage is one to three agent days, with its tests and a second agent that tries to break it, plus or minus half.

### 15.1 The stages

| Order | No. | Stage | Days | What is built | Useful alone, because | Needs before it |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | **35** | **Whose process is it** | 1.5 | `whereIs` for all three places that ask today, the first step in front of `instances`, faults F1 to F4, fact `containers` with number, images, ports and helpers, situations moved into the table | A machine is no longer blamed for a program in a container, and a check can no longer say "not exposed" because a container runs the program. A host with 200 containers stays inside of its budget | Version 1 with `v1-containers` |
| 2 | **36** | **Say what no package owns** | 1 | Comparison of files and packages, `unowned`, `incomplete`, exit code 2, for `rootfs:` | Whoever reads an unpacked image today gets an honest answer | |
| 3 | **37** | **Who can take over the machine** | 2 | Settings of 13.1, `ENGINE-OPEN-PORT`, `ENGINE-GROUP`, `ENGINE-ENDED`, shape `container-start`, `part` of a finding, tab "Containers" | Warnings that need no version data, no right and no licence | 35 |
| 4 | **26** | **Images from a registry or a file** | 3 | Targets `image:` and `image-file:`, tree in memory, limits of 6, process of its own, registries with key and the rules of 4.3 | On the command line and in a customer's pipeline at once, before a page exists | 36 |
| 5 | **38** | **Go programs** | 1.5 | `parts` of kind `go`, list `lib-go`, rule for "attacked" (3.2) | Also for machines: Docker, Traefik, CoreDNS and others are Go programs outside of packages | 36 |
| 6 | **39** | **Who repairs it** | 2 | Bases: annotation, layers, own signed list. Candidates read and compared, sentences R1 to R8 with counted numbers | The report of stage 26 says what to do | 26 |
| 7 | **40** | **Images in the console** | 3 | Lines, places, images, tables of 9, two clocks, design and pages of 10, part "Images" in reports, functions of 8 | From here on it is a daily tool | 26, 39, PLATFORMS 4 (assets), pages of `console-next` |
| 8 | **41** | **A look inside** | 2.5 | `provaset-reader` with its five fences, script, `Document` source, comparison "changed since its start", page | Every single Docker or Podman machine is read, also images that are in no registry | 35, 40 for the pages |
| 9 | **28** | **Kubernetes: what runs, and has it arrived** | 3 | Role, client, decoder, whole lists, places of workloads, nodes, pod ranges, proof of K12 | One key, and the whole cluster is seen | 26, 40 |
| 10 | **42** | **Kubernetes: settings and short-lived things** | 2 | Settings of 13 from the cluster, jobs and templates, `watch`, optional rights, version and its end | Warnings without version data, for the cluster | 28, 37 |
| 11 | **43** | **Guests** | 2 | Guests as assets, "runs on", joining, Proxmox and LXD or Incus with a reading account, group `host:` | An LXC or Proxmox house is seen whole, also switched-off guests | 35, PLATFORMS 4 and 11 |
| 12 | **44** | **Flaws of engines** | 1.5 | Fact `engine`, shape `engine-version-and-state`, the five flaws with a condition of CH 10, engine updated and containers not | The best samples for the detection engine: version **and** state, read without a right | 35, 37 |
| 13 | **45** | **Systems and programs that are one image** | 2 | Snaps, Flatcar, CoreOS, bootc, extensions, "repaired, waits for a start" | Snaps come with every Ubuntu and need no right | |
| 14 | **46** | **What publishers say** | 1.5 | Signature, list of contents, statements: shown. Red Hat's words about its images | An unsigned image in a repository that should be signed is a finding without any flaw | 26, 40, question 7 |
| later | **47** | Windows containers and WSL | 2 | Named first, then read | | PLATFORMS 9, tests W1 to W4 |
| later | 27, 29, 31 | npm, Python, Java. Clouds. NAS | | As planned there, now with places and lines | | |
| | | **Sum of the 14** | **28.5** | | | |

### 15.2 Proof, and what is needed from the owner

| No. | Proven by | From the owner |
| --- | --- | --- |
| 35 | Table of CH 6 again: 9 commands or fewer for 51 containers. Every line of CW 2.7 as a test, `bwrap`, `unshare` and a `chroot` give 0 containers. nginx only in a container: `proc[nginx].running` is false. `pause` counts nowhere. **Podman with and without root, and LXC, as real ones** | VM 1 of PLATFORMS 5.3 (Debian 12 and Rocky 9 have these packages). Until then recorded lines, and the page says "tried with Docker only" |
| 36 | CoreDNS, `kube-proxy`, `node`, `busybox`: none ends with code 0 and an empty list. No wrong name on the eleven images of CI 5 | |
| 37 | A weak and a good container for each of nine settings. The good one never reports. A second process with more rights in a good container reports. Our account in the group `docker`: said, and not used | A quiet hour on VM 1 for the containers with full rights: they do not belong on the shared build machine |
| 26 | The images of CI 1 and CI 5: same facts as unpacked. Each hostile archive of CI 3.4 meets its limit. **A registry of our own that lies:** wrong digest, `realm` elsewhere, redirect to 169.254.169.254, answer without an end, 401 for one name and for all. The process that reads is ended in the middle: one image lost, nothing else | A registry with one private image and a key that can only read. Question 1 |
| 38 | Three programs, old and new. `(devel)` is unknown. The Brotli case has no red mark | |
| 39 | `traefik:v3.6`: "12 of 31" and "81 of 85". A flattened image: "base not known". No sentence without a number | |
| 40 | 10,000 histories of 2.4. A simulated month of nightly builds: no finding opens or closes by the build alone, no date moves. The test of 9.1. Pages in a real browser, wide and phone | Look at the drawn pages before they are built. Question 3 |
| 41 | **Attacks from inside of a container:** absolute link, link to `/proc/1/root`, volume on a dead NFS server, container that ends, changed list, 500 containers, package list of 16 MB. **Attacks on the fences:** a build of the reader with a hole on purpose may not reach `environ`, a file with mode 0600, an open file of root (`pidfd_getfd`), a socket, or write anywhere. Rootless Podman and unprivileged LXC open. No byte of a marker in the document | Question 2. VM 1. One hour of a second pair of eyes for 4.2 |
| 28 | A simulated interface first: 410, 429, a page that ends early, 403 for a namespace, two builds under one tag. Then k3s: what `imageID` holds, whether the number joins node and cluster, whether the role is enough. A password in `env`, `args` and an annotation never comes out | VM 12 with k3s. For a real cluster its admin |
| 42 | A pod that lives for one minute, with and without `watch`. A weak and a good pod for each setting, on k3s | The same |
| 43 | A guest with its own login and seen from its host is one asset. Two clones with one number: a question. A guest that moves keeps its history | VM 5 (Proxmox) |
| 44 | Each flaw through the gate of the detection engine. Docker updated and not restarted. `runc` of Debian with a repaired old number is not reported. 25.0.21 of Mirantis: unknown | VM 1, once with cgroup v1 and once with v2 |
| 45 | Files of the 26 snaps of CW, then an Ubuntu with snaps. Flatcar and bootc in a virtual machine | One Ubuntu machine. A letter to Flatcar (SOURCES: ask first) |
| 46 | One signature that is right, one wrong, one missing, one of another name | Question 7 |

**How it is tested in general.** U first: recorded files and invented answers, in the simulated fleet of SCAN_CONTROL 8.2, which gets the fault names of the rows. C: containers with the prefix `provaset-cont-`, 64 MB, removed at once, no second engine, nothing with full rights beside the containers of others. V: everything that needs another engine, cgroup v2, systemd or a cluster. The load ledger (SCAN_CONTROL 8.4) gets three devices: 30 containers, 500 containers, node of a cluster.

### 15.3 Side by side, and where it fits

| Line | Stages | With |
| --- | --- | --- |
| Machine | 35, 37, 44, 41, 43 | The Linux line of PLATFORMS |
| Image | 36, 26, 38, 39, 46 | The steps `files` and `pkg` of ATTACKED_FIRST: the same readers of version files |
| Console and cluster | 40, 28, 42 | After `console-next` and PLATFORMS 4 |

- 35, 36, 37, 26, 38, 41 and 28 change `schema/` or `internal/model`: never two of them at once, and never beside a step of ATTACKED_FIRST that does the same.
- **Where in the whole plan.** 35, 36 and 37 come right after version 1: they repair faults of today and need nothing. Then ATTACKED_FIRST goes on with its steps 0 to 7, because they open 346 attacked flaws in 6 days, and containers open almost none by themselves: 2 of 1,867 are flaws of the container world (CI 11). 26, 38 and 39 follow or run beside them. **What containers add is not more flaws but the places where today nobody looks:** 113 of the 467 attacked server flaws that we cannot see belong to programs that have an image.
- PLATFORMS 5.2 grows from 49 to about 75 days. Its "Docker hosts through the agent (0.6)" is gone, 41 does it. Stage 17 becomes smaller, because the first Linux reader exists.
- **What the owner can use after each block:** 0.2.

## 16. What stays impossible, or would be untrue

| Do not say | Because |
| --- | --- |
| "Nothing else is on this machine" | A stopped container and an image that nobody started have no process. Only a right that opens every key of the machine shows them |
| "This machine runs `shop/web:1.4`", on a plain Docker machine | Name and digest lie in a file that also holds the passwords of the container. We do not take the right to open it |
| "Repaired", when only the registry was looked at | The old build runs until somebody starts the new one |
| "Not affected", from a tag, a label, a list of contents or a statement of the publisher | Tags move, labels are inherited, lists can be older than the image, statements are opinions |
| "Not exposed", for an image that nobody runs | Arguments, variables and mounts decide |
| "This image is safe" | We name what we read. Programs in C, C++ and Rust without a package say nothing about themselves |
| "This flaw can be reached", for a library | A version is no proof that the function is used |
| "We saw every container" | One that lives between two looks leaves nothing on a plain machine |
| "The container is separated, so it is less urgent" | No maker says so, and flaws of the kernel make it untrue |
| "We can read a container without any right" | Its files are closed to other accounts, and that is good |
| "The reader cannot be misused" | Its right is strong. We fence it in twice and show that the fences hold. That is all |
| "Read-only access to the Docker socket" | It does not exist |
| "Our key for the cluster sees no passwords" | It can read what people wrote into the description of a pod |
| The contents of virtual machines around containers (Kata, Hyper-V isolation, Docker Desktop), of Fargate without a digest, of Azure Container Apps by digest | Nobody tells it from outside |
| When a tag was pushed, or how old an image really is | Registries do not say, and builders write 1970 |
| "The same as product X" | Nobody has compared them, and we do not |

## 17. Contradictions, settled

CW 0 found 18 between the files. The numbers 1 to 18 are its lines, the rest came up while this file was written.

| # | Subject | Who says what | Counts | Reason |
| --- | --- | --- | --- | --- |
| 1 | A login clears what the outside saw | PLATFORMS 2.7: for the product. CH 7: packages in a container are not those of the machine | Only for ports that a program of the machine holds (3.2) | A repaired nginx would hide an old one behind port 8080 |
| 2 | Programs on a volume | CW 2.4: contents by digest clear a finding. CI 11: plugins lie on a volume | A mount over the program: "not read" (K14) | Wrong in both directions, and the wrong "repaired" is the worse one |
| 3 | What is a place on a plain machine? | CI 10.1: machine and name of the container. CH 4.4: the name is not known | Ladder of six keys, and the number of the container as a bridge between two scans (2.2) | Works from the first day and gets better with each right, without losing the history |
| 4 | "Everywhere" with stopped containers | CI 10.4: a complete list. CH 2: stopped ones are not read | "Repaired where it runs" on machines, "repaired everywhere" only in a cluster with a whole list (K12) | |
| 5 | Which processor | CI 8: that of the node. CW E145: emulation | The entry that runs, when it is known. Else that of the node, and said | |
| 6 | 401, 403, 404 of a registry | CI 10.6: key bad, or image gone. CW measured six registries that answer otherwise | One name refused: gone or closed to us. All refused: the key (cont-49, cont-67) | One deleted image would stop the key for all |
| 7 | Range of versions of Docker Engine | CH 10: open "before 29.3.1". CW: 25.0.21 is newer than that and in no record | A line that no range names: unknown | |
| 8 | How a container is recognised | CH 3.2: another `/`. `v1-containers`: the group. CW: each is wrong in some rows | Both, for two different questions (K2, table CW 2.7) | |
| 9 | Joining by `/etc/machine-id` | CH 7.1: joins guests. CW: two containers had the same, Toolbx has that of its host | Guests only, never when seen twice or when it is the host's | |
| 10 | `pause` | CH 9: not counted. CI 9.2 and version 1: counted | Never counted, on both sides | Else node and cluster always differ, and cont-79 would cry every day |
| 11 | "Nobody builds it any more" after 90 days | CI 10.3, from the day of the build. CW E143: that field is often 1970 | From the day on which we saw the digest first, or our list of bases | |
| 12 | Same list of layers, same image | CH 3.2 for every engine. CW: only overlay prints one | Key with engine and account. Others: "from how many images is not known" | |
| 13 | overlay may be opened | CH 4.3. CW E139: files can come from the network while they are read | The store below is looked at first (cont-48) | |
| 14 | Which right the reader has | PLATFORMS 3.5: `CAP_DAC_READ_SEARCH`. CH 4.2: `CAP_SYS_PTRACE` "in its place" | Two programs with one right each (K8) | One with both would open the variables of every process |
| 15 | Templates say what will run | CI 9.4. CW E164: Argo, Tekton and others keep plans in kinds of their own | The kinds that we do not read are named (cont-51) | |
| 16 | Containers of Incus and Proxmox | CH 7.1 has two answers | The table, not its rule: 2.5 | |
| 17 | Numbers of situations and stages | CH, CI and CW each had their own | One file, 95 rows, stages P26, P28 and P35 to P47 | |
| 18 | `v1-containers` points to `containers-v1.md` | That file is in no branch | The present state of that branch has no such line any more [R] | |
| 19 | **To whom does a finding of an image belong?** | CH 5 and 7: to the build (package list). CI 0: to the line | **To the line.** The build is where it is judged once | With the build as key each nightly build closes and opens everything. With the line alone each image would be judged again |
| 20 | Type of a finding about a setting | CH 8: `configuration`. CI 9.6: `policy` | `policy` | `content/taxonomy.yaml` says of `configuration`: "The installed version is affected, and a setting ... decides". Here no version is involved |
| 21 | Weight of the engine's socket and port | CH 8: high. CI 9.6: critical | Socket in a container: high. Port open to the network: critical | The first needs somebody inside of the container, the second needs nobody |
| 22 | Which calls the reader may not make | CH 4.2: three are filtered | A list of allowed calls, set by the program itself (4.2) | `pidfd_getfd` was missing and gave a file of root [M here] |
| 23 | Ways to give the right | CH 4.2: timer, capability on the file, sudo | Timer, line in root's cron, capability on the file. No sudo | With the cron line the program keeps its own account also without systemd. "Never sudo" is a promise on the page |
| 24 | Libraries: flaw or perhaps? | PLATFORMS 2.7: `potential`. CI 1 counts them as flaws | Main program of the image: as a package. The rest: `potential` | What the image starts does run. For the rest nobody knows |
| 25 | How many kinds does the role read? | CI 0 says seven. Its list has nine | Nine | Counted |
| 26 | What a stolen key of a cluster shows | CI 9.1: "no secrets" | True for the object Secret. Variables written into a pod are readable, and the owner is told so | Kept from the store is not the same as closed to the key |
| 27 | "Not exposed", the reader, and images | CI I12: never from an image. CH 5: for each container | Both: never from the image, yes from a running container that was read (3.2) | |
| 28 | Size of the marks for images | CI 10.5: by places | One size, sorted by places | Size has no meaning in the form language of the design |
| 29 | How large is this work? | PLATFORMS: 1 day for images, 1 of 2 for Kubernetes, 0.6 for Docker hosts | 28.5 | It counted the reading. Hostile images, who repairs it, places, pages, proof and engines were in no stage |
| 30 | Requests to registries | CONSOLE.md 5: none. CI I3: to those entered | As CI, after question 1. A line of its own in the configuration, beside `allowed_networks` | |
| 31 | Test data from Docker's official images | SOURCES: "known answers". CI 6.3: written by another scanner | Repo-info yes, SBOM no (14) | Two different lists beside the same images |

## 18. What has to change elsewhere

The one who builds the stage changes the file in the same commit.

| File | Change | Stage |
| --- | --- | --- |
| `docs/SPEC.md` 4, 5.1.1 | Commands and facts of 5, `whereIs` in the place of the group alone, the rule for `proc` | 35, 37 |
| `docs/SPEC.md` 5, 8 | Values of `confidence`, `part`, targets `image:` and `image-file:`, exit code 2 | 26, 36, 37 |
| `docs/SPEC.md` 7.1 | Bundles `lib-go` and `bases` | 38, 39 |
| `docs/PLATFORMS.md` 1.2, 2.1, 2.7 | Lines for containers in the table of the owner. Classes `guest`, `image`, `cluster`. Rows of 3.2, rule for ports | 40, 26 |
| `docs/PLATFORMS.md` 3.5 | Reader for containers beside the reader for settings, with the fences of 4.2 **for both** | 41 |
| `docs/PLATFORMS.md` 5.2 | Stages 26 to 29 and 35 to 47 | with this file |
| `docs/SCAN_CONTROL.md` 4.1, 4.8 | "Where from", "This one", 35 functions, area O | 40 |
| `docs/SCAN_CONTROL.md` 5, 6 | Block of section 6, ladders of 7.1, count of the situations | 35 |
| `docs/situations.yaml` | 95 rows. `guest-04` gets stage P35 | 35 |
| `docs/DETECTION_ENGINE.md` 4, 5, 9 | Shapes of 12, class `not-this-process`, `proc` in the lint | 35, 37, 44 |
| `docs/COVERAGE.md` 1 | An image without a judged program is incomplete. Colour letter A7 before any image is sold | 36 |
| `docs/CONSOLE.md` 4, 5, 8, 13 | Tables, requests to registries and clusters, life cycle of a line, events | 40, 28 |
| `docs/CONSOLE_NEXT.md`, `design/PAGES.md` | Section 10. Migration with the next free number, nothing in 0001 (M1) | 40 |
| `docs/SECURITY.md` 2 | Threats of 4.2 to 4.4, the process that reads images | 26, 28, 41 |
| `docs/LIMITS.md` 7.4 | "Only counted" ends step by step | 37, 26, 41 |
| `docs/CONSOLE_GUIDE.md` | How to allow each way, and how to take it back. The number of containers falls with stage 35, and why | 35, 26, 41, 28 |
| `docs/VM_TESTING.md` | VM 1 with Podman and LXC, VM 12 with k3s | 35, 28 |
| `docs/SOURCES.md` | Repo-info: which lists may be used. Table for snaps | 36, 45 |

## 19. Not verified, and how to repeat

**Not verified**

- Everything about Podman, containerd alone, CRI-O, LXC, Incus, Proxmox, Kubernetes, AppArmor, SELinux and cgroup v2 is from documentation. Stages 35, 28 and 43 try it first.
- The unit of 4.2 did not run under systemd. The exact list of calls that a Go program needs is not known. The filter was tried with four forbidden calls in a small Python program, not with a list of allowed ones.
- That a container's writable directory can be written through `/proc/<pid>/root` from a unit with `ProtectSystem=strict`. It follows from the manuals and was not tried.
- That the number of a container in the cluster and in the group of its process are the same.
- The rules for keys of places and lines (2.2, 2.4) are thought through and not simulated.
- Which registries tell whether a key may also push.
- That `SelfSubjectRulesReview` names everything a key can do. The right to ask it comes with `system:basic-user`, "read-only access to basic information about themselves" [V https://kubernetes.io/docs/reference/access-authn-authz/rbac/], that this call is part of it is assumed.
- All sizes in days, all limits without a mark, and how long people need to read the pages.

**Measured for this file**, kernel 6.18.44, load about 20 on 4 cores:

| What | How |
| --- | --- |
| Hole in the draft of the reader | A process of root, started for this test, with one open file of mode 0600. As account 65534 with nothing but `CAP_SYS_PTRACE` (`setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=+sys_ptrace --ambient-caps=+sys_ptrace --bounding-set=-all,+sys_ptrace`): `environ`, `mem`, `fd` refused, `pidfd_open` and `pidfd_getfd` gave the file, its contents were read. Without the right: refused |
| Way B | The same `setpriv` line with `--no-new-privs`: one right, no group, `/proc/<pid>/root` of a process of root listed, `/etc/shadow` refused |
| The fence | The same with a seccomp filter that the program set itself (`ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd` answer "not permitted"): `pidfd_getfd` and `ptrace` refused, 160 names in `/proc/<pid>/root/etc` listed |
| Size of facts and names | `provaset facts --target rootfs:` on the five images of CI 1, `gzip -9`: 708, 2,651, 513, 1,616 and 2,378 bytes. List of all names: 30, 42, 14, 59 and 75 KB |
| Situations | The 95 rows behind the 266 of this tree, the count changed to "361 situations: 86 built, 62 in part, 136 open, 75 for platforms that are not built, 2 that nobody can notice", run with the unchanged test of `docs` |

No container was started, no image was pulled, no cluster and no registry was asked for this file.
