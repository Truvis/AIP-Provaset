# Containers: Docker, Podman, LXC, Kubernetes and the rest

The binding design for everything that runs in a container: who sees it, who reads it, whose finding it is, what it may cost and in which order it is built. Written on 2026-12-26 (UTC).

Section 0 is for the owner and needs no technical knowledge. Everything after it is for the people and agents who build. The reasons, measurements and quotations stand in `docs/research/containers/host.md`, `images.md` and `all-ways.md`, cited as **CH**, **CI** and **CW** with their section. **Where this file and one of those three disagree, this file counts.** Section 17 says why.

## 0. For the owner

A container is a closed box with software of its own. When somebody updates the machine, the software in the box stays old. When somebody repairs the box from the inside, the repair is gone as soon as the box is made again. So containers need a scan of their own, and other advice: not "install this update", but "build the box again, on this newer base".

**Today** Provaset checks the machine and counts the boxes on it. The page says "12 containers run here (Docker), and their software was not checked". Nothing in them is judged.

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
| Kubernetes | Let your cluster admin create one role from a file of 20 lines | Whoever steals it can read the description of everything that runs. The password store of the cluster stays closed. **Passwords that somebody wrote straight into such a description are visible to him,** and Kubernetes has no smaller right that hides them | Stage 28 |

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

### 0.5 What we will not promise

That we see a container that is switched off. That a container which lived for one minute between two scans was noticed. That an image without a finding is safe. That we know the name of the image on a plain Docker machine: without a right that is as strong as the administrator, nobody tells it to us. Section 16 has the whole list.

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
| K8 | Three rights, never joined | Files of containers (`CAP_SYS_PTRACE`), files of the machine (`CAP_DAC_READ_SEARCH`), and the login over SSH are three accounts. No program of ours ever has two of them |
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

**From one scan to the next** [D]: (1) a container with the same number and start time as last time is the same place, whatever the key says. So a place keeps its history when a better key becomes known, for example on the day on which the reader is installed. (2) Same strong key: same place. (3) Same weak key, one on each side: same place. (4) Else it is a new place, and the old one is "not here any more". That is never "repaired".

Several containers with the same key are copies, and the number of copies is a number at the place. The number of a container is never a key by itself: a container that starts again all night would be a new place each time.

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
| 3 | **An image without a name stays in its line when its place stays.** The place `web` ran package list A and now runs B: B is the next build of the same line. Only for places with a strong key. With a weak key a new line begins, because a wrong join would hide a flaw and a wrong split only costs a line |
| 4 | When a name becomes known, the line without a name goes into the one with it, with its history and its dates. It can be undone, as each join (PLATFORMS 2.1) |
| 5 | **A copy in a second registry is the same image and a second address of the line**, not a second line |

Proof for 2.2 to 2.4: 10,000 invented histories with known truth (nightly builds, renamed services, two engines, the reader installed in the middle, two containers that swap their names). No wrong join, and no finding that opens or closes by a build alone (stage 40).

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
