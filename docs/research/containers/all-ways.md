# All the ways software runs in a container

Research of 2026-12-25 (UTC) for the sentence "we need to consider all the ways". One table with every way we could find, from Docker to a chroot, and for each: how a scan finds it, reads it, and what the page says when it cannot. No code of the product was changed, no container was started, no system of anybody was scanned.

**The design that follows from this is `docs/CONTAINERS.md`. Where the two disagree, that file counts, and its section 17 says why.**

Marks: **E12** cited, the quotation and its address stand in section 5, each was compared by a program with the page it names. **[M]** measured here. **[H]** measured or shown in `host.md` beside this file. **[R]** read in our code. **[P]** decided in `docs/PLATFORMS.md`. **A cell without a mark is assumed or proposed, and nothing may be built on it before the test in its row.** That holds for nearly every statement about how common something is.

## 0. For the architect: where the files contradict each other

Second look of 2026-12-26 (UTC), only for what is missing or wrong. Compared: this file, `host.md`, `images.md`, `docs/PLATFORMS.md` (branch `attacked-first`), `docs/situations.yaml` and the code of branch `v1-containers` (8c24625). Rows 1, 2, 4 and 5 can make the page say "clean" or "repaired" where that is false. Rows 3 and 8 decide the data model. Section 8 has 56 situations, most of them for these rows.

| # | Who says what | Why it matters | Proposal |
| --- | --- | --- | --- |
| 1 | PLATFORMS 2.7: "For one product the answer of ring 4 replaces that of ring 3". `host.md` 7: packages in a container belong to its image | nginx of the machine is repaired, an old nginx in a container answers on port 8080. The login would clear what the outside saw | Replace only for ports that a program of the machine holds. A port of a container stays open (cont-02) |
| 2 | This file, 2.4: contents by digest may say "not affected". `host.md` 12: volumes are never opened. `images.md` 11: plugins lie in a volume | A mount hides the files of the image (E141). WordPress runs from the volume, Jenkins keeps old plugins there after a new image. **The version in the image is then not the one that runs, in both directions** | A mount over the place of a program: "not read". Corrected in 2.4 (cont-03, cont-04) |
| 3 | This file: 63 of 115 ways had the registry as their third step. `images.md` 10.1: a place is "machine and name of the container". `host.md` 4.4: with the narrow right the name of the image stays unknown | **On a plain machine nothing tells us what to ask the registry for.** Docker, rootless Docker, containerd and nerdctl give neither name nor digest without the right "disk", Podman gives only the name of the container. Step 3 works for clusters, for services of a cloud, for files that name an image, and for nobody else | Decide the key of a place on a machine: machine, engine, account and package list ("build", `host.md` 5). Names come from Compose and Quadlet files (a tag, so "perhaps"), from a person, or from an image of the registry with the same package list |
| 4 | `images.md` 10.4: proof needs "a complete list". `host.md` 2: stopped containers are not read | On a machine without the right "disk" the list is never complete. A stopped container brings the old image back | Say "repaired where it runs" and never "repaired" there (cont-14) |
| 5 | `images.md` 8: judge the processor "of the nodes that run it" | With emulation a node runs the image of another processor (E145) | The program file that runs decides (cont-43) |
| 6 | `images.md` 10.6: 401 and 403 mean a bad key, 404 means gone | Asked for a name that does not exist, Docker Hub, Quay and gcr.io answered 401, ghcr.io 403, mcr.microsoft.com and registry.k8s.io 404 [M]. The specification wants 404 (E168). **A deleted image would stop the key for all others** | One name refused: "gone or closed to us", the key goes on. All names refused: the key (cont-49) |
| 7 | `host.md` 10: Docker Engine open "before 29.3.1" | The record knows one line only. Mirantis gave out 25.0.21, built from Moby 25.0.21, on 16 December 2026 (E149). By number alone it looks open for ever, whatever was mended in it. Makers also have numbers of their own: containerd `1.7.35m3` (E149) | A line of versions that the record does not name: "not known" (cont-24) |
| 8 | `host.md` 3.2 and 11: "a process is elsewhere when the mount at its `/` is another one", "in the place of names". This file, row `sandbox`: count stays 0. `v1-containers`: counts by the names of groups | A process with an empty new root and `/usr` of the machine has another mount at `/` (type tmpfs) and no engine in its group [M]. Bubblewrap, snaps (E135), Flatpak and web hosts (E161) do that, the last two by their description. By the rule of `host.md` they become containers, by groups alone `--cgroups=disabled` is missed | Two questions, two signs. **Whose files:** the mount. **Is it a container:** engine in the group, or a `/` made of layers of a store. Table 2.7 |
| 9 | `host.md` 7.1 and rule 5 of this file: guests are joined by the hash of `/etc/machine-id` | Two containers of one image that ran here had the same number [M]. Toolbx and Distrobox mount the number **of their host** (E137), and this file calls them guests: joined by it, guest and host become one machine | Never for places. For a guest seen inside of a host with that host's number: guest (cont-36, cont-37) |
| 10 | `host.md` 9: the `pause` of a pod is not counted. `images.md` 9.2 compares "the cluster knows 31 containers here, the machine has 32". `v1-containers` counts them (`kubernetes-containerd-v2.txt`: 5, of these 2 `pause`) | The comparison is wrong by one for each pod, on every node | One rule for all three, not counted (cont-34) |
| 11 | `images.md` 10.3: "forgotten" when not built for 90 days. 10.2 and 4.2 print a day of the last push | Jib writes 1970, buildpacks 1980, and the field may be missing (E143). A registry does not tell a day of a push (`images.md` 7.1 says so itself): that came from Docker Hub's own pages | Day on which we saw the digest first, or our list of bases (cont-45) |
| 12 | `host.md` 3.2: same list of layers, same image. This file: "number, shared images" for each engine | Only overlay prints a list. btrfs, zfs, vfs and device mapper do not [A]. containerd shortens long lists to numbers (E138), so two stores can print the same one | Key with engine and account, "images not known" for the others (cont-22, cont-23) |
| 13 | `host.md` 4.3 allows to open overlay | Layers can be fetched when they are read (E139). Then a read loads from the network and can hang | Look at the store below the overlay first (cont-48) |
| 14 | PLATFORMS 3.5: reader is root with `CAP_DAC_READ_SEARCH`. `host.md` 4.2: account of its own with `CAP_SYS_PTRACE` "in its place" | The agent needs the first for settings of the machine, containers need the second. Both in one program would open variables of every process [A] | Two units with one right each, never one with both |
| 15 | `images.md` 9.4: templates name what will run. The role of 9.1 lists six kinds that start pods | Argo, Tekton, notebooks and operators keep their plans in kinds of their own (E164) | Name the kinds of owners that we do not read (cont-51) |
| 16 | `host.md` 7.1: the table calls application containers of Incus and Proxmox places, the rule below it calls the whole LXC family guests | Same file, two answers | The table is right. Section 4, line 2 |
| 17 | `host.md` 13.2 takes guest-13 to 22. `images.md` 10.6 has 14 situations without numbers, 4.1 here has nine, section 8 has 56 under `cont-`. Three texts exist for guest-02 | A row needs one number, one text and a stage that the test knows (`1` to `19`, `V1`, `P` with a number). "Stage 1 to 5" of `host.md` and "step 1 to 8" of `images.md` are none | Map: `host.md` 1 and 2 to stage 2, 3 and 4 to P17, `images.md` to P26 to P28. Change the line with the count in SCAN_CONTROL 6.1 in the same commit, the test compares it |
| 18 | The code on `v1-containers` points to `docs/research/containers-v1.md` | That file is in no branch | Write it, or point to `host.md` |

**Changed in this file:** rule 5, new rules 9 to 11, tables 2.3 and 2.4, new table 2.7, the rows `docker`, `podman`, `podman-quadlet`, `toolbox`, `chroot`, `sandbox`, `snap`, `vendor-app` and `reg-cache`, 20 new ways (list in 4.2), section 4, evidence E134 to E172, section 8.

## 1. In short

1. **135 ways, seven kinds, and 4 ways that we refuse.** The kind decides who repairs it, and so what the page must say. A Docker container gets a new image. An LXC container is updated like a machine. A snap waits for its publisher. Section 2.1.
2. **Three sources cover the common ones:** the process list of a Linux machine (no new right), registries (public ones need no right either), and one reading role in Kubernetes. Everything else is a new place to find names. The reading stays the same.
3. **Snaps need no new right.** 19 of 26 small snaps carry a list of the Ubuntu packages that they bring, with versions, in a file inside of the snap. 8 of these lists name at least one, 11 are empty. The file mode opens it to every account [M]. The versions have the form of our Ubuntu rows, and one table is missing: from the binary package to its source. This is the cheapest new step in this file.
4. **"Find the machines first" fails in clouds.** Nodes of EKS Auto Mode are hidden from the list of machines since 22 April 2026 (E42), and Fargate, Cloud Run and functions have none. There the cluster or the service has to be asked, not the network.
5. **Azure names only the tag.** AWS and Google say which build runs, by digest (E50, E54, E55). The answers of Azure Container Apps and Container Instances have no digest (E57, E58). There we can say "perhaps" and never "clean".
6. **Four answers would look clean and be wrong:** a program that lies on a volume and is judged by its image, such as WordPress (E141), an image on Cloud Run whose base Google exchanges (E56), a package list of Flatcar or SONiC that does not hold the important programs, and the list of images of a Kubernetes node, which ends at 50 (E29).
7. **On servers five ways bring a kernel of their own:** Kata, Hyper-V isolation, Firecracker, confidential containers and Solaris kernel zones. In gVisor and in Linux zones on illumos there is no Linux kernel at all, so kernel findings are wrong there.
8. **17 ways come first, 32 next, 58 later, 28 are only named, 4 never.** Only named means: we say that they exist, and how many. Sockets, `exec` and starting something to look into it are never used, also when a customer offers them.

## 2. Words of the table

### 2.1 Seven kinds

| Kind | What it is | Kernel | Who repairs, and how | In the console |
| --- | --- | --- | --- | --- |
| **Place** | A container that runs an image. Docker, Podman, Kubernetes | Host | Who builds the image, or its publisher: a new image, then the container is replaced. Never an update inside | Finding of the image, by its line and not by its digest (`images.md` 10.1), with all its places. No row in the list of machines |
| **Guest** | A whole system in a container. LXC, jail, WSL | Host | Its own admin, with its package manager, like a machine | A machine of its own with "runs on ..." [H] |
| **Small machine** | An image in a virtual machine of its own | **Its own.** It comes with the tool on the host | Image as a place. Kernel: who updates the tool | As a place, and the second kernel is a part of the host |
| **Service** | An image that a provider runs | Provider | Image: the customer. All else: the provider (E51) | Place without a host. "Belongs to the provider", never "clean" |
| **Bundle** | A program that brings its libraries. snap, Flatpak, a system that is one image | Host, or in the image | The publisher alone: its next release | Finding of the bundle and its version. The text says "wait for", not "install" |
| **Own root** | Copied files in a directory. chroot | Host | Nobody by itself. Who copied has to copy again | Finding of the machine, with the path |
| **Store** | An image that lies somewhere and does not run. Registry, file, build cache | none | Who builds it, or nobody: delete it | Never "exposed". Judged when it is used, or when a person asks |

### 2.2 Rights, smallest first

| Word | What it is | What stays closed |
| --- | --- | --- |
| **none** | The SSH account of today. Process list, groups, mounts, command lines, open files [H] | Files of other containers, stopped containers, names of images |
| **pull** | Registry: nothing for public images, else a token that can only pull | What was changed after the start |
| **file** | A person hands over an archive or a mounted disk | What runs |
| **cluster** | An own role in Kubernetes, written out in `images.md` 9.1: `get` and `list` on nodes, namespaces, pods, and the kinds that start pods. No secrets, no `exec`, no `nodes/proxy`, which "is not a read-only permission" (E30). Pods carry variables: only their names are kept | Files |
| **cloud** | An own role at the provider with `List` and `Describe` of the services in use, and pull on its registry | Files of what runs |
| **inside** | A login of its own in the guest | The host |
| **reader** | Our small program with only `CAP_SYS_PTRACE`, run by a timer (`host.md` 4.2). The kernel asks for this right at `/proc/<pid>/root` (E7) | Stopped containers, names of images, files that only their owner may read [H] |
| **disk** | `CAP_DAC_READ_SEARCH`, for stores and stopped containers. It opens every key of the machine too [H]. Only where "reader" sees nothing, and only when a person chooses it | |

### 2.3 Ladders

The five steps that were asked for, by kind. The highest one that works is used, the page names the step and what it loses (SCAN_CONTROL 6.3).

| Ladder | 1 Host | 2 Store of the host | 3 Registry | 4 Publisher's list | 5 Only named |
| --- | --- | --- | --- | --- | --- |
| **L-image** (place) | reader: the files as they are now | disk: image by its digest | pull by digest. **Who names it:** a cluster, a cloud, an engine of its own with the right disk. A machine alone does not (section 0, line 3) | List of contents for that digest | Name and tag, or only a number |
| **L-guest** | inside. Else reader | Mounted disk or backup as `rootfs:` | - | Release of its system | Name and system, from the host or its interface. Ports from outside |
| **L-small** (small machine) | Login inside, if there is one | disk: the image lies on the host in most cases | pull by digest | as L-image | Number of machines and name of the image |
| **L-service** | - | - | pull by the digest that the provider names | as L-image | Tag: "perhaps". Name alone: nothing |
| **L-bundle** | List in the bundle | Its files: package list, build notes of Go | Shop of the publisher | Notices of the publisher for this version | Name and version |
| **L-root** | Start file, then reader | - | - | - | Path |

### 2.4 What each step may claim

Proposal. PLATFORMS 2.7 needs three new words for `confidence`. `images.md` has the same rules (I4, I12, 6.2) and no words for them.

| Step | Word | "Affected" | "Not affected" | "Not exposed" |
| --- | --- | --- | --- | --- |
| 1 Running, reader or inside | `local` | yes | yes, but not for a program on a volume, because the reader does not open volumes | yes, for this container only |
| 2, 3 Contents by digest, and the place names the same digest | `image` | yes, unless a mount hides the program | yes, for the packages that were read, "as it was started". **Not for a program below a mount (E141), and not for a container that loads software at its start (E142)**. A program without a package stays "not checked" (`images.md` I4) | no: arguments, variables and files mounted into it are not known |
| 4 Publisher's list | `publisher_list` | `potential` | **no** | no |
| 5 Tag | `image_tag` | `potential`: the tag can have moved since the start | **no** | no |
| 5 Name or number | none | no finding, a line "not checked" | **no** | no |

### 2.5 Rules that hold for every row

| # | Rule |
| --- | --- |
| 1 | **Count first.** "12 run here, 9 read, 3 not" stands on the page before any finding. "None found" is only said when the process list was whole. With `hidepid` it is "cannot be seen" [H] |
| 2 | Containers that do not run are invisible without the right "disk". The page says "stopped ones are not counted" |
| 3 | A tag is not a version. Only a digest is |
| 4 | Finding a name never makes us contact it. A context, a mirror or a registry in a file is a line on the page, and a person adds it |
| 5 | The same thing seen on two ways is one. **Images:** by the list of the unpacked layers, because one image has two digests (list for all processors, entry for one) and gets a third when it is packed again. **Guests:** by the hash of `/etc/machine-id` [H], but not when two have it, and not when it is that of the host around it (E137). **Places:** never by that number, containers of one image can share it [M] |
| 6 | Variables, labels and arguments can hold passwords: names yes, values no |
| 7 | The host is judged by itself and always: kernel, engine, runtime, their settings |
| 8 | A second kernel is judged as a part of the host that delivers it |
| 9 | **What is mounted over a program hides it** (E141). The image says nothing about that program then, neither "affected" nor "repaired" |
| 10 | A name without a registry is looked up nowhere (E144). It can belong to somebody else there |
| 11 | "Repaired" is said for what runs. Where stopped containers can not be seen, the page says that too |

### 2.6 Tests and times

| Letter | Where it is tested |
| --- | --- |
| **U** | In our process, from recorded files and answers, or invented ones |
| **C** | Containers on the build machine |
| **V** | Virtual machine of the owner (PLATFORMS 5.3, "VM 5" is its number there) |
| **D** | Real device or computer |
| **A** | Test account at a provider |

| When | Meaning | Stages |
| --- | --- | --- |
| **first** | No new right, no account of the owner, or files that a person hands over | `host.md` stages 1 and 2, PLATFORMS 26 |
| **next** | The reader, the reading role in a cluster, guests seen from their host, systems that are one image | `host.md` 3 and 4, PLATFORMS 28 without AWS |
| **later** | Needs an account at a provider, a device, another operating system or a new reader | PLATFORMS 27 to 34 |
| **only named** | We say that it is there, how many, and what a person can do. No plan to read it | |
| **never** | A way that we refuse, with the reason | |

### 2.7 Is it a container, and whose files does it see

For `whereIs` in `host.md` 11. Two signs, each alone is wrong in some rows. The row with tmpfs was measured with `unshare`, a new tmpfs as `/` and `/usr` of the machine: other mount, no engine in the group [M].

| Engine in the group | Mount at `/` | What it is | Counted | Files of |
| --- | --- | --- | --- | --- |
| yes | other than ours | Container or guest | yes | the container |
| yes | ours, and the numbers of the machine | Helper of the engine, such as `conmon` | no | the machine |
| yes | ours, and numbers of its own | Container that works on the files of the machine (`chroot /host`, E147) | yes | the machine, not its image |
| no | tmpfs, or the disk of a snap | Sandbox, Flatpak, snap (E135) | no | the machine, or the bundle |
| no | layers of a store (`lowerdir`), numbers of its own | Container without a group (`--cgroups=disabled`) | yes, "engine not known" | the container |
| no | another directory of a disk | `RootDirectory=`, account at a web host (E161), jail of an own tool | no | that directory |
| no | nothing (`mountinfo` is empty) | chroot. Often an empty directory as protection (E136): then there is nothing in it to judge | no | that directory, when the start file names programs in it |
| not readable | not readable | It ended, or `/proc` is closed | "can not be seen" | nobody's |

## 3. The table

One table, cut into groups. "Found": **H** on the host, **N** from the network, **I** through an interface, **F** in a file of a repository. What is not listed gives nothing. Numbers and names in the texts of the page are invented. "Host" in the seventh column names what is **not** a finding of the container.

### 3.1 Docker

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Docker Engine** `docker` | Very often: 71.1% of developers use Docker (E1) | H: other `/` in `mountinfo` [H], group `docker-<id>`, helper process with `-namespace moby` (E16). N: only the ports that containers publish, never which one. **With macvlan or ipvlan a container has an address of its own and looks like a machine (E140).** F: `Dockerfile` | none: number, shared images, start settings [H]. reader: files. Name of the image: disk, `config.v2.json` (E17). **Without it nobody tells us the digest, so step 3 is closed.** A compose file gives a tag | L-image. Two stores: `/var/lib/docker`, and `/var/lib/containerd` for new installations since version 29 (E6) | New image, then replace the container | Kernel, `dockerd`, containerd, runc, `daemon.json` | "12 containers from 4 images run here. What is inside was not read. Stopped ones are not counted" | C: both stores, running, stopped, changed after the start | first. Files: next |
| **Compose** `docker-compose` | Very often | H: label `com.docker.compose.project` (E13), right "disk". `compose.yaml` where everybody may read it. F: `compose.yaml`, `docker-compose.yml` | file: service, image, tag, ports. Not the digest | L-image. From the file alone step 5 | New tag in the file. The page names project and service, because that is the line to change | as Docker | "`compose.yaml` names nginx:1.27. We have not seen it running" | U: variables, `build:` without an image, profiles, several files | first |
| **Swarm** `docker-swarm` | Rare, falling | H: as Docker. N: 2377, 7946, 4789 (E12). I: only through a socket, so not used | As Docker, on each node | L-image | New image in the service, on a manager, not on the node | as Docker | "This machine belongs to a swarm. The other nodes are not known to us" | C: one node | next |
| **Rootless Docker** `docker-rootless` | Sometimes | H: the same signs below `user@<uid>.service` [H]. Store in `~/.local/share/docker` (E8) | none: number. reader: files | L-image. The home can lie on a network disk that refuses even root | New image, by the person whose account it is. The page names the account number | Kernel. The engine can be a private copy in a home that no update of the machine reaches | "3 containers of account 1001. Its home is closed to us" | C: two accounts | first. Files: next |
| **Separate user numbers** `docker-userns` | Rare | H: `uid_map` differs [H]. Store in a subdirectory of `/var/lib/docker` (E9) | as Docker | L-image | as Docker | as Docker. The setting itself is a plus for the host | as Docker | C | first |
| **Docker plugins** `docker-plugin` | Rare | H: an image that runs as a part of the engine (E15). Its process has another `/` | none: number. reader: files | L-image | `docker plugin upgrade`, by the admin of the host. No compose file names it | as Docker | "1 plugin of Docker runs here. It is no container of your list" | C | later |
| **Docker's engine from another maker** `docker-other`: Mirantis Container Runtime, packages of distributions | Sometimes: banks, Windows servers | H: as Docker, groups and stores are the same. Vendor of the package | as Docker | L-image | as Docker | **Lines of versions of their own.** 25.0.21 is of 16 December 2026, the record of CVE-2026-34040 knows "< 29.3.1" and nothing else (E149). No row for the line: "not known". Packages of a distribution: its rows | "Docker engine 25.0.21 of Mirantis. The list of flaws does not speak about this line" | U: texts of versions | first. Judged: next |
| **Containers with graphics processors** `gpu`: NVIDIA Container Toolkit, GPU Operator | Often where models are computed: universities, software companies | H: package `nvidia-container-toolkit`, a wrapper around runc (E148). I: operator in the cluster | none: list of packages | L-image for the container | Toolkit: package of the machine. **The driver can come from a container (E148):** new version of the operator | **The toolkit changes each container at its start and has flaws of its own that lead to the machine** (E148, CVE-2024-0132). No table of engines names it yet. Driver files inside of a container are those of the machine | "The graphics driver was put here by a container. Renew it there" | U: versions. D: a machine with such a card | next |
| **Docker Desktop** `docker-desktop` | Often on computers of developers | H: installed program. Windows: distribution `docker-desktop` (E14). Mac: file `Docker.raw` (E14) | No small right: the images lie on the disk of a virtual machine | L-small, step 5 | Docker Desktop: owner of the computer. Images: as Docker | Docker Desktop is a program of that computer and is judged by its version | "Docker Desktop 4.41 is installed. The containers in its virtual machine were not read" | D: a Windows PC, a Mac | only named |
| **Other desktops** `desktop-vm`: Podman machine, Rancher Desktop, Colima, Lima, OrbStack, Finch, Apple `container` | Sometimes | H: installed program, folders such as `~/.colima` (E22, E93) | No small right | L-small, step 5. Apple starts one machine for each container (E93) | as Docker Desktop | The tool, by its version | "Colima runs a virtual machine with containers. Not read" | D | only named |
| **Remote context** `docker-context` | Sometimes, on developer and build machines | H: `~/.docker/contexts/*/meta.json` (E10), `DOCKER_HOST` in a unit. F: pipelines | none, where the home is open. We read the address and never follow it | Step 5 | Nothing runs here. The other machine is its own case | The key that lies here opens the other machine: that is worth a line | "This computer controls Docker on another machine, which is not in your list" | U | only named |
| **Open engine port** `docker-port` | Rare, and grave | N: 2375 open, 2376 with a certificate (E11). H: `ss`, `daemon.json` [H] | One connection and a TLS greeting. No request to it, not even for the version [H] | none: this is a finding, not a way in | Close it, or certificates on both sides | All: "remote non-root users to gain root access on the host" (E11) | "Anybody who reaches this port controls this machine" | C: open, with TLS, closed | next |

### 3.2 Podman, Buildah, containerd, CRI-O

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Podman, root, with pods** `podman` | Often on Red Hat systems. 11.1% of developers (E1) | H: `libpod-<id>.scope` [H]. Its keeper `conmon` has the **name** in its command line (E23). In each container lies `/run/.containerenv`, with full rights it also names the image (E171): reader. F: `Containerfile` | none: number and names. reader: files. disk: `/var/lib/containers/storage` (E18) | L-image | New image. A pod has one image for each container, and a `pause` that comes with Podman | Kernel, Podman, crun or runc, conmon | "web and db run here. Which images is not known to this account" | C on the build machine if Podman may be installed there, else V | first. Files: next |
| **Podman, own account** `podman-rootless` | Often: the normal case on desktops | H: the same below `user@<uid>.service`. Store in the home (E18) | none: number and names. reader: files | L-image | The person whose account it is | Kernel, Podman | "4 containers of account 1000. Its home is closed to us" | V | first. Files: next |
| **Quadlet** `podman-quadlet` | Growing | H and F: `*.container`, `*.pod`, `*.kube` in `/etc/containers/systemd`, below `users/<uid>`, or in the home (E19). **Its processes are in the group of the unit: `web.service/libpod-payload-<id>` (E134), not in `libpod-<id>.scope`** | none, where the files are open: image, tag, `AutoUpdate`. Also what is **not** running | L-image. File alone: step 5 | `AutoUpdate=registry`: Podman asks the registry itself and restarts the unit (E20). Else a line in the file | as Podman | "The unit web names nginx:1.27. Which build of it runs is not known" | U: 10 files. V | first |
| **Buildah** `buildah` | Sometimes, on build machines | H: "working containers" (E24) in the store of Podman. Mostly nothing runs | disk | Step 5 | Nobody repairs them. Clear away | as Podman | "Half-built images can lie here. Not counted" | V | only named |
| **containerd alone** `containerd` | Sometimes by itself, very often below others: 53% of container organisations in 2023 (E4) | H: helper process with `-namespace`: `moby` is Docker, `k8s.io` Kubernetes, all else is somebody's own (E16) | none: number and namespace. reader: files | L-image. Store `/var/lib/containerd` (E25), names in a database file that needs a reader of its own | New image | Kernel, containerd, runc | "2 containers in the space `default`. Neither Docker nor Kubernetes started them" | C: `ctr` is on the build machine | first. Files: next |
| **nerdctl** `nerdctl` | Sometimes | H: `nerdctl-<id>.scope` [H], `/var/lib/nerdctl` or in the home (E26). F: compose files | as containerd | L-image | as Compose | as containerd | as containerd | C | first. Files: next |
| **CRI-O** `crio` | With OpenShift always (E36), else rare | H: `crio-<id>.scope` [H], socket of CRI-O (E27) | cluster is better. none: number | L-image. Store as Podman | New image in the cluster | Kernel, CRI-O | "18 pods run here. Give us the cluster to know which" | V | next |
| **Container without an image** `no-image`: `podman run --rootfs`, `runc` alone, an image made with `docker commit` | Rare | H: `/` without layers of a store (E167). `commit`: nothing shows it | reader | Step 1 only, there is no registry to ask | Who made the directory. **No build file exists, so "build again" is wrong** | as Podman | "1 container has no image. It runs from a directory on this machine" | V: `--rootfs` | next |
| **rkt** `rkt` | Very rare, old CoreOS. "All development/maintenance activities have halted" (E159) | H: process `rkt` | none: number | Step 5 | Nobody repairs rkt. Replace it | A finding of its own, as Mesos | "rkt has no maintainer" | U | only named |

### 3.3 Kubernetes

What holds for all of them: the image that runs is `imageID` of the pod (E28), not the name in the manifest. Repair is a new image in the Deployment, never in the pod. The kernel of a node is a finding of the node.

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Plain cluster** `k8s` (kubeadm) | Very often: 82% of container users run Kubernetes in production (E2) | H: `kubelet`, groups `kubepods` [H]. N: 6443, 10250, 2379 (E47). F: manifests | cluster: every pod with its digest. **Not** the image list of a node, it ends at 50 (E29) | L-image, step 3 first: one registry in the place of 200 nodes. Step 1 for images that no registry has | Team of the namespace | Node: kernel, kubelet, containerd. Control plane: next row | "41 pods run on this node. Without access to the cluster we know only their number" | U: recorded answers. V: k3s on VM 12. A cluster does not fit on the build machine (`images.md` 9.1) | next |
| **Static pods** `k8s-static` | In every cluster made with kubeadm: its control plane | H: `/etc/kubernetes/manifests` (E33), closed to us. I: a copy of each in the list of pods | cluster | L-image | Admin of the cluster: a new release of Kubernetes, not a new image | Counts as part of the node | "The control plane runs on this node. Not read" | U. V: VM 12 | next |
| **Jobs and cron jobs** `k8s-job` | Often | I: `jobs`, `cronjobs`. H: only in the minutes in which they run | cluster. The template has a tag. The digest is only in the last pod, and that is deleted after a time (E31) | L-image, often step 5 | Template of the cron job | as above | "Runs at 03:00 for two minutes. Which build it uses is known since its last run on 24 December" | U. V: VM 12, a job with an end time | next |
| **Init, sidecar and debug containers** `k8s-side` | Often: proxies, log readers | I: three lists of their own in a pod. A sidecar is an init container that stays (E32). What a controller puts in is in the pod and **not** in the manifest. Debug containers (E32) | cluster | L-image | Sidecar: who runs the mesh or the logging, not the team of the app. The page has to say so | as above | "Two more containers in this pod were put in by the cluster" | U. V: VM 12 | next |
| **Helm, operators, GitOps** `k8s-helm` | Often | I: labels of the chart. **Not** the release data: they are Secrets (E34). F: `Chart.yaml`, `values.yaml` | file: names in `values.yaml`. Rendering works without a cluster (E35), but runs a foreign template: own process, no network | Step 5 without a cluster | New chart, or another value. "Comes from chart X 4.1" on the page | - | "This chart computes the names of its images. Not known without a cluster" | U: 10 public charts | later |
| **Images as data, disks and Wasm** `k8s-volume` | Rare | I: `volumes[].image` has a digest too (E48). Disks of virtual machines in images (E48). Runtime class | cluster, pull | L-image. A disk is a machine: `rootfs:` | as above. A virtual machine is updated inside | as above | "An image is mounted as data. The cluster started no program of it" | U, C | later |
| **OpenShift, OKD** `openshift` | Often in large companies | H: CRI-O on a system that is one image (E36). I: own kinds of objects | cluster with our own role. The built-in `cluster-reader` (E36) shows more than we need | L-image | Images of the platform: the admin updates OpenShift. Own images: the team | Node: never alone, only through OpenShift | "OpenShift 4.20. Its own images are judged by its release" | V with much memory, or U | next |
| **k3s** `k3s` | Often in small places and at the edge | H: process `k3s`, `/var/lib/rancher/k3s` (E37). N: 6443 | cluster. reader | L-image. Images as files in `agent/images` (E124) | Traefik and three more parts come with k3s (E37): update k3s | k3s brings kubelet, containerd and runc itself. **No package names them:** build notes of Go | "Traefik came with k3s 1.33 and is updated with it" | V: VM 12 | next |
| **RKE2** `rke2` | Sometimes | H: `/var/lib/rancher/rke2`, socket in the folder of k3s (E38) | cluster. reader | L-image | as k3s | as k3s | as k3s | V | next |
| **MicroK8s** `microk8s` | Sometimes, on Ubuntu | H: snap `microk8s`. N: 16443 | cluster | L-image | The snap renews itself (E104), if nobody holds it | The snap | "MicroK8s is a snap, revision 8400" | V | next |
| **k0s** `k0s` | Rare | H: `/var/lib/k0s` (E39) | cluster. reader | L-image | as k3s | as k3s | as k3s | V | next |
| **Test clusters** `k8s-dev`: kind, k3d, minikube | Often on computers of developers | H: a container that is a node (E40), with more containers in it | cluster. reader | L-image, two levels | Delete the cluster and make it again | Engine outside, node image inside | "A test cluster with 23 containers runs in a container" | U. V: VM 12 | next |
| **MicroShift** `microshift` | Rare: factories, shops, vehicles | H: one service of systemd that holds a whole control plane (E153). N: 6443 | cluster. reader | L-image | Update of the machine, which is often a system that is one image | The package `microshift`. What is built into it has no package | as k3s | V | later |
| **Images in objects of their own kind** `k8s-own-kind`: Argo Workflows, Tekton, operators for databases, runners | Often in software companies | I: kinds that somebody added to the cluster (E164). **Our small role does not list them** | cluster: only pods that were seen. One more kind when a person allows it | L-image, often step 5 | Line in the workflow, or a new version of the operator | as above | "Workflows start pods here. We know the images of those that ran while we looked" | U. V: VM 12 | later |
| **Talos** `talos` | Growing | N: 50000 and 6443, never 22 (E41) | cluster for the pods. For the system: its role `os:reader`, which "does not include the ability to read files content" (E41) | Pods L-image. System L-bundle | New release of Talos, by the admin | The whole system is one image | "Talos 1.12. It has no login, and needs none. Judged by its release" | V | later |
| **EKS, own nodes** `eks` | Very often at AWS | I: list of clusters. H: Amazon Linux or Bottlerocket | cluster, bound to a cloud role | L-image with ECR | Node: a new node image, by the customer | Control plane: AWS | "Cluster shop at AWS: found, no access given" | A | later |
| **EKS without own nodes** `eks-auto`: Auto Mode, Fargate | Growing | I: the cluster only. The machines are **hidden** from the list of EC2 since 22 April 2026 (E42) | cluster. No login, and no reader: Fargate allows no daemon on each node (E43) | L-service | Image: the team. Node: AWS (E42) | Provider | "This node belongs to AWS. Not judged by us" | A | later |
| **AKS** `aks` | Often at Azure | I: list of clusters. Virtual nodes are Container Instances (E44) | cluster. `Azure Kubernetes Service RBAC Reader` (E44) and our own role for the nodes | L-image | Node: new node image | Control plane: Azure | "Cluster found, no access given" | A | later |
| **GKE** `gke`: Standard, Autopilot | Often at Google | I: list of clusters. Nodes are Container-Optimized OS (E45) | cluster. Autopilot "blocks SSH access to nodes" and mounts only logs of the host (E45) | L-image. Autopilot: L-service | as EKS | Autopilot: Google. Standard: the customer keeps the nodes on automatic updates | as EKS | A | later |
| **OpenShift run by a provider** `openshift-managed`: ROSA, Azure Red Hat OpenShift | Sometimes, in large companies | I: list at the cloud | cluster with our own role | L-image | Images: the team | **Red Hat keeps the platform and the systems (E154).** A finding of a node is no task of the customer | "This node is kept by Red Hat. Not judged by us" | A, U | later |
| **Cluster of a cloud in the own house** `cloud-at-home`: EKS Hybrid Nodes, EKS Anywhere, AKS on Windows Server | Sometimes: factories, hospitals, banks | I: list at the cloud. H: kubelet on an own machine | cluster. Node: login as on any Linux | L-image | as EKS | **Turned round: "you manage the hybrid nodes" (E154).** The node is the customer's, the control plane belongs to AWS, with EKS Anywhere to the customer as well [A] | "This machine is a node of a cluster at AWS. Add both" | A, U | later |
| **Pods on VMware** `vsphere-pod`: Supervisor of vSphere | Sometimes: banks, hospitals | I: vCenter, then the Supervisor as a cluster (E155) | cluster, if it lets us | L-small for pods on ESXi, L-image for clusters in machines | The team | ESXi is the node. No reader there | "This ESXi runs pods itself. Not read" | U | only named |
| **Clusters of other providers** `k8s-other`: Oracle, DigitalOcean, IBM, OVH, Alibaba | Sometimes | I: the cluster itself. No list of each provider planned | cluster: the same role works everywhere. Oracle has nodes without a machine too (E49) | L-image or L-service | as EKS | as EKS | "Node without a login: belongs to the provider?" A person decides once for each cluster | A, U | later |
| **Virtual cluster** `vcluster` | Rare, growing | I: its control plane is a pod of the outer cluster (E46). Pods on shared nodes show there under changed names | cluster of the outer one sees all pods on shared nodes. With private nodes it is a cluster of its own | L-image | The tenant, not the admin of the outer cluster | as above | "14 pods belong to the virtual cluster team-a" or "Its nodes are not ours to see" | V: in a cluster on VM 12 | later |

### 3.4 Services without a host

What holds for all of them: no host, no login, no network scan. A scan of the image is all there is, and the provider owns the rest (E51).

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **ECS on own machines** `ecs-host`: EC2, Anywhere | Often at AWS | H: the ECS agent as a container, then as Docker. I: `DescribeTasks`. Anywhere: machines in the customer's own house (E52) | cloud: name, tag and digest (E50) | L-image | New task definition | Customer: the whole machine | "Machine of an ECS cluster. Tasks not read" | A, U | later |
| **ECS without a machine** `ecs-fargate`: Fargate, Managed Instances, Express Mode | Often: 46% of container organisations ran containers without a host in 2023 (E4) | I: tasks with digest. Ended ones for one hour (E50) | cloud, pull on ECR | L-service | New task definition | AWS "will provision and patch" (E51). Managed Instances: no login (E52) | "Host belongs to AWS. We judge your image" | A, U | later |
| **Older and simple AWS services** `aws-simple`: App Runner, Lightsail, Beanstalk, Batch | Falling: App Runner takes no new customers (E53) | I: a list for each service, with name and tag | cloud, pull | L-service, mostly step 5 | As the service wants it. For App Runner the page may say that AWS itself points to ECS (E53) | AWS | "App Runner runs shop:latest. Which build is not known" | A, U | later |
| **Functions made of images** `lambda-image` | Functions: 65% of AWS customers (E3). Made of an image: fewer | I: type "image", and the resolved address of it (E54) | cloud. The answer holds variables too: dropped before anything is stored | L-service | "You must rebuild your container image and update the function code" (E54) | AWS | "The function still runs the build of 3 March. A new image alone changes nothing" | A, U | later |
| **Functions without an image** `lambda-zip`: archive and layers | Most functions: 65% of AWS customers use them (E3) | I: list of functions with the name of the runtime | cloud. Variables dropped | L-service, step 5: runtime by name. Libraries in the archive are not read | Team: its libraries, and the change to a newer runtime | AWS keeps the runtime, until it ends. **Functions on an ended one go on and can still be changed for a time (E158): a finding without a CVE** | "12 functions use a runtime without repairs. Their libraries were not read" | A, U | later |
| **Cloud Run** `cloud-run`: services, jobs, functions | 70% of Google Cloud customers (E3) | I: revision with the resolved digest (E55) | cloud: `run.viewer`, reader of the registry | L-service. **Trap:** with automatic base updates the image has no system files, Google puts them below it and "no new revision is created" (E56). Then: "base not known" | New revision. Base: Google, where that is switched on | Google | "Google renews the base of this service. We see your part only" | A, U | later |
| **One container on a machine of its own** `vm-container`: Compute Engine, App Engine flexible | Falling. Google's helper for it "is deprecated" (E157) | I: description of the machine. H: Container-Optimized OS with Docker | cloud: name and tag. none: number | L-image, mostly step 5 | Line in the description, then a new machine | Machine: as Container-Optimized OS | "This machine starts one container: shop:v2. Which build is not known" | A | later |
| **Azure Container Apps and jobs** `azure-apps` | Often at Azure | I: revision with name and tag. **No digest** in the answer (E57) | cloud: Reader, and reader of the registry | L-service, step 5 | New revision | Azure | "Runs shop:v2. Which build of v2 is not known" | A, U | later |
| **Azure Container Instances** `azure-aci` | Sometimes. Also the virtual nodes of AKS (E44) | I: group with its images, no digest (E58) | cloud: Reader | L-service, step 5 | Start again with a new image | Azure | as above | A, U | later |
| **App Service and Functions with own image** `azure-web` | App Service: 56% of Azure customers (E3). With an own image: fewer | I: setting of the app | cloud: Reader | L-service, step 5 | "You're required to keep the base image of your container updated" (E59) | Azure | as above | A, U | later |
| **Other platforms** `paas`: Heroku, Fly.io, Render, Railway, DigitalOcean, Cloudflare, Oracle, Code Engine | Sometimes | F: `fly.toml`, `render.yaml`, settings of Wrangler. I: each its own token (E60) | file. pull, when the image lies in a registry that we may read | L-service, step 5 | The team | Provider | "The repository says that this runs at Fly.io. We have no access there" | U | only named |
| **Services that take an own image** `ml-image`: SageMaker, Vertex AI, Azure ML, Databricks, CodeBuild | Sometimes | I: hidden in the settings of jobs | cloud, one more right for each | L-service | The team | Provider | "Not looked at: 6 kinds of services that can run images" | A | only named |
| **Knative** `knative` | Rare | I: revision with digest (E61). It exists while no pod runs | cluster and one more kind to list | L-image | New revision | Node | "Sleeps. Image known from its revision" | V: VM 12 | later |

### 3.5 Other schedulers

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Nomad** `nomad` | Sometimes | H: process `nomad`. N: 4646. I: jobs. F: `*.nomad.hcl` | Token with `read-job` (E62): image and tag. none on the node: as Docker or Podman | L-image. Driver `exec` (E62) has no image: L-root | New version of the job | Node. With `exec` the program is a download that no package knows | "Nomad runs 9 jobs here. 2 of them have no image" | V | later |
| **Mesos, Marathon, DC/OS** `mesos` | Very rare. "This project has retired" (E63) | H: `mesos-agent`. N: 5050 | none: as Docker | Step 5 | Nobody repairs Mesos. Replace it | Mesos has no support any more: a finding of its own | "Mesos has no maintainer. What it runs was counted, not read" | U | only named |
| **Cloud Foundry, Tanzu Platform** `cloud-foundry` | Sometimes: banks, insurers | I: its interface: apps, each with a stack and a buildpack | A role that only reads [A] | L-service, step 5: names of stack and buildpack. No image and no digest | **Three owners.** System files: the operator, "through new releases of Cloud Foundry" (E151). Programs linked with parts of them: the team has to restage (E151). Libraries: the team | Machines below it belong to the platform | "40 apps stand on the stack cflinuxfs4. What they bring themselves was not read" | U: recorded answers | only named |
| **Service Fabric** `service-fabric` | Rare: houses with much Windows | H: its service. I: its interface (E156) | none: as Windows containers or Docker | as those | New image in the application | Node: the customer | "Service Fabric runs here. Its containers were counted, not read" | U | only named |

### 3.6 Whole systems in a container

What holds for all of them: they are guests. With a login of their own they work **today**, as any Linux machine, and the kernel is left to the host (`guest-01`).

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **LXC** `lxc` | Sometimes | H: `lxc.payload.<name>`: the name needs no right [H]. The place can be moved (E64) | inside. reader | L-guest | Its admin, inside | Kernel, LXC | "The container db1 runs here. Add it as a machine to check it" | V, U: recorded groups | first |
| **LXD** `lxd` | Often on Ubuntu servers | H: as LXC, snap `lxd`, `/var/snap/lxd/common/lxd` (E65). N: 8443 | inside. I: a certificate that may only view (E65): names, system, also stopped ones. Never the group `lxd`: root (E65) | L-guest | as LXC | Kernel, the snap `lxd` | as LXC, and "2 more are switched off" | V | next |
| **Incus** `incus` | Sometimes, growing | as LXD. Group `incus-admin` is root (E66) | as LXD | L-guest. **It also runs images from registries (E66): those are places** | as LXC, or a new image | Kernel, Incus | as LXD | V | next |
| **Proxmox containers** `proxmox-ct` | Often in small companies and at home | H: group `/lxc/<number>` [H]. I: 8006, containers and machines, also stopped ones | inside. I: role `PVEAuditor`, "read only access" (E67): names and system, no files | L-guest. **Newer versions also make them from images (E67, "technology preview"): looks like LXC, but nobody updates it inside** | Its admin, inside. Made from an image: make it again | Kernel of Proxmox, which is not Debian's [P] | "Container 104 (mail) runs on pve-1. Not checked: it has no login for us" | V: VM 5 | next |
| **systemd-nspawn** `nspawn` | Rare | H: `machine.slice` [H], `/var/lib/machines` (E68) | inside. reader | L-guest. Images as one file: closed | Its admin | Kernel, systemd | "A system in a container (build1) runs here. Not read" | V | next |
| **LXC of libvirt** `libvirt-lxc` | Rare | H: group `machine-lxc\x2d<name>` ([R] on `v1-containers`). No part of LXC itself is needed (E160), so no package `lxc` | inside. reader | L-guest. A place when it runs one program | Its admin | Kernel, libvirt | "1 container of libvirt runs here. Not read" | U: recorded groups. V | next |
| **OpenVZ, Virtuozzo** `openvz` | Rare, falling. Cheap rented servers | From inside: a kernel that no package explains, `/proc/vz`. H: only at hosters (E70) | inside | L-guest | Inside: the customer | **Kernel: only the hoster can renew it.** The customer needs that sentence | "This machine is a container of your hoster. Its kernel is theirs, and it is from 2018" | U: recorded | only named |
| **Linux on ChromeOS, Android on Linux** `odd-guest`: Crostini, Waydroid | Rare | H: group `lxc...` (E71) | none: number | Step 5 | Owner of the computer | Kernel | "An Android system runs in a container here. Not read" | D | only named |

### 3.7 Other Unix systems

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **FreeBSD jails** `jail` | Often on FreeBSD | H: `jls`, `/etc/jail.conf` (E72) | inside. From the host: `freebsd-version -j` and `pkg -j` name the version and packages of a jail (E73), probably root only | L-guest | Three cases (E72): own copy or clone of a disk: each jail alone. Shared read-only base: once, for all | Kernel. The jail can be older than it | "5 jails. 3 share one base: one repair for all three" | V: VM 12 | later |
| **Images on FreeBSD** `freebsd-oci` | Rare, new since 14.3 (E74) | H: Podman, and a jail for each container | reader does not exist there. pull | L-image | New image | Kernel | "Podman runs here. Not read" | V: VM 12 | later |
| **Solaris zones** `solaris-zone` | Rare, in old and large houses | H: `zoneadm list` | inside. From the host: packages below the path of the zone | L-guest | Normal zone: "must always be in sync with the global zone" (E75), so update the host. Kernel zone: like a machine of its own, its processes are not visible outside (E76) | Kernel, not for kernel zones | "3 zones. One has its own kernel and must be added by itself" | D | only named |
| **Linux on illumos** `lx-zone`: SmartOS, OmniOS | Rare | From inside: Linux that runs on "the illumos kernel, not the Linux kernel" (E77) | inside | L-guest | Inside | **No Linux kernel: kernel findings would all be wrong** | "Its kernel is not Linux. Kernel flaws were left out" | V | only named |
| **AIX partitions, HP-UX containers** `old-unix` | Rare. IBM's page refused us | H: own commands | inside, when AIX is read at all | L-guest | Its admin | Kernel | "AIX is not read yet" | D | only named |

### 3.8 Research and computing centres

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Apptainer, Singularity** `apptainer` | Often in research | H: package `apptainer`, jobs that run minutes to days, cache in `~/.apptainer` (E78). Images are files `*.sif` on shared disks | file: one image that a person names. **No search of shared disks**: millions of files, load for all | L-image from the file | The researcher. Often on purpose never: results must be repeatable. So an exception with an end is the normal case | Kernel, Apptainer, its part with root rights | "Apptainer is installed. We do not search the shared disk for images" | U: one file | later |
| **A container for each person** `per-person`: JupyterHub, courses, Slurm with OCI images | Often at universities | I: pods that a program made for one person (E163). H: as Docker | cluster. none | L-image. **What a person installs lies in the home, on a volume: not in the image** | Image: who runs the hub. The rest: the person | Node | "35 notebooks from 1 image. What people added was not read". No names of persons | U. V: VM 12 | later |
| **Others there** `hpc-other`: Charliecloud, Enroot, Shifter, Sarus, Podman-HPC | Rare | H: program (E79) | as above | Step 5 | as above | as above | "Enroot is installed. Images not read" | U | only named |

### 3.9 Small virtual machines

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Kata** `kata` | Sometimes. AKS offers it as "pod sandboxing" (E84) | H: a hypervisor for each pod, no processes of the container. I: runtime class | cluster and pull. disk: the image lies on the host and is shared into the machine (E80), but not when a block device is used | L-small | New image. Guest kernel: update of Kata | **The guest kernel is delivered with Kata (E80): a second kernel on this host** | "3 pods run in small machines. We know their images, not what happens in them" | V in V | later |
| **Confidential containers** `coco` | Rare | I: annotations of the pod. H: nothing: "images are pulled and unpacked inside of the guest" (E81) | cluster, pull. An encrypted image: nothing | L-small, step 3 at best | New image | as Kata | "This image is kept secret from its host, and so from us" | U | only named |
| **Containers on a mainframe** `zcx`: z/OS Container Extensions | Rare: banks, insurers | A person says so. No reader for z/OS is planned | none | L-small. Images from the registry, entry for `s390x` | Image: as Docker | The Linux and the Docker inside come with z/OS (E152): IBM | "Docker runs inside of z/OS here. Not read" | U: an image for `s390x` | only named |
| **Firecracker by itself** `firecracker` | Sometimes. Below Lambda and Fly.io (E60) | H: process `firecracker` | none: number | Step 5. With containerd (E82) as Kata | Who made the disk of the machine | Kernel and disk are files that somebody chose. No package names them | "8 small machines run here. Not read" | V in V | only named |
| **gVisor** `gvisor` | Sometimes. Older kind of Cloud Run, sandbox of GKE | H: `runsc` | reader sees `runsc` and not the container [H]. disk: normal store. pull | L-small, step 3 | New image | `runsc` is "a distinct, per-sandbox application kernel" (E83): **its version counts, Linux kernel flaws do not** | "Runs in gVisor. Read from the registry, not from the machine" | C: needs a new runtime on the build machine, else V | later |

### 3.10 Windows

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Windows containers, process isolation** `win-process` | Sometimes. Servers, Windows nodes of clusters | H: service of the engine, processes in the list of the host. I: pods for Windows | **pull: the list of the image names the exact build of Windows** (`os.version`, E133), without reading a layer. Else the task as SYSTEM: `C:\ProgramData\docker` (E87) | L-image | **Never inside:** "don't have a servicing stack" (E86). Microsoft renews the base each month, then build again | Kernel, of the host's build | "Image of Windows Server 2022, build 20348.2322. Nine updates are missing" or "Containers are switched on here. Not checked" | U: 3 image lists. V: VM 4 | later |
| **Windows containers, Hyper-V isolation** `win-hyperv` | Sometimes. The usual kind on Windows 10 and 11 [H] | H: one process of a virtual machine | as above | L-small | as above | **"Effectively gets its own kernel" (E85): kernel flaws belong to the image** | as above | V in V | later |
| **HostProcess pods** `win-hostprocess` | Rare: network parts of clusters | I: setting in the pod (E88) | cluster | L-image | New image | It runs as a program of the host: its flaws endanger the node | as Kubernetes | U | later |
| **WSL distributions** `wsl` | Often on computers of developers | H: list in the registry of **each user**, disk `ext4.vhdx` (E89) | inside, only while it runs. **Starting one to look into it is a change** [H] | L-guest | The user. Microsoft lists updates of the distribution by Windows Update as "currently unsupported" (E90) | Kernel: comes with WSL, finding of the Windows machine [H] | "Ubuntu 22.04 in WSL, of one user. Not read. Windows updates do not reach it" | V: VM 4 with Windows 11 | later |
| **WSL container** `wslc` | New in 2026, comes with WSL 2.9.3 (E91) | H: version of WSL, `wslc\sessions\<session>\storage.vhdx` (E91). **Programs can bring containers without the user knowing** (E91) | none that is small | Step 5 | Who made the program | as WSL | "WSL here can run containers. Not looked at" | V: Windows 11 | only named |
| **Sandbox, MSIX, App-V** `win-sandbox` | Sometimes | H: feature, list of packages | Sandbox: own kernel, files of the host, empty at each start (E92): nothing to read. MSIX: list of packages | MSIX: L-bundle | Publisher | Windows | "Sandbox is switched on. Nothing stays in it" | V | only named |

### 3.11 Devices and appliances

What holds for all of them: the maker's version is read as PLATFORMS stages 31 to 33 plan it. Containers on them are a second question to the same device, and never a reason to switch on a login there.

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Synology** `nas-synology` | Often in small offices | I: package Container Manager (E94). N: pages of DSM | No small right known: the pages want an admin. file: list of images that a person exports. Then pull | L-image, step 5 | Owner, in Container Manager | DSM and the package: the maker | "Container Manager is installed. Its containers were not read" | D | later |
| **QNAP** `nas-qnap` | Often in small offices | I: Container Station: Docker, LXD and Kata in one program (E95) | as Synology | L-image, L-guest, L-small | as Synology | QTS and the package | as Synology | D | later |
| **TrueNAS** `nas-truenas` | Sometimes | I: apps made of images, and LXC (E96) | I: key with a reading role | L-image, L-guest | App: a button in the shop of TrueNAS | TrueNAS | "6 apps and 1 LXC container. Contents not read" | V: VM 12 | later |
| **Other home servers** `nas-other`: Unraid, OpenMediaVault, CasaOS, Umbrel | Often at home, sometimes in small companies | H: plain Docker below their pages (E97) | as Docker, where a login without root exists. Unraid: only root | L-image | Owner, in the pages of the product. **Not by hand: the product would undo it** | The product | as Docker | V | later |
| **Cisco** `cisco-apps`: IOx, guest shell, NX-OS, IOS XR | Sometimes, on Catalyst 9000 and industrial routers (E98) | I: one more fixed question in the list of the device | Name, version, state | Step 5, then pull if the image is public | Admin of the network, with a new package | IOS XE and IOx: Cisco | "The switch runs an app `probe` 1.2. Contents not readable" | D | later |
| **MikroTik** `mikrotik` | Rare: a person has to stand at the device to allow it (E99) | I: one more fixed question | Name, tag | L-image, step 5 | Admin: remove and add again | RouterOS | "Containers are allowed on this router" is a line by itself: E99 warns of them | V: free image of RouterOS | later |
| **Network systems made of containers** `nos`: SONiC, VyOS, Arista EOS, Junos Evolved, OpenWrt | Rare to sometimes | H: SONiC is a Debian where "each network function runs in its own Docker container" (E101). VyOS: `show container` (E100) | SONiC: reader. VyOS: fixed question | SONiC: L-bundle, the release | SONiC, Junos: the maker. VyOS, OpenWrt: the admin | **The package list of SONiC looks clean and does not hold the routing programs** | "SONiC: judged by its release, not by its packages" | V | later |
| **balena** `balena` | Rare, in fleets of devices | I: supervisor on the device, list of images (E102), needs its key | No small right | Step 5 | Team of the fleet, for all devices at once | balenaOS | "A device of a balena fleet. Ask the fleet, not the device" | D | only named |
| **Edge platforms** `edge`: Azure IoT Edge, Greengrass, Siemens Industrial Edge, Home Assistant | Sometimes. Factories, buildings | H: containers of a platform (E103) | none: number. In factories nothing is asked [P] | Step 5 | The platform | IoT Edge 1.5: "support ends on November 10, 2026" (E103). That is over, 1.6 is supported: a finding | "4 modules of Azure IoT Edge run here. The platform renews them" | U | only named |
| **Controllers with containers** `plc`: WAGO, ctrlX, CODESYS | Rare, growing. Factories, buildings | **Not asked** [P]. From a list that a person gives | none | Step 5 | The maker, and who runs the plant | The engine itself is a copy without a package manager: WAGO gives out "static linked binaries of docker ce" (E165) | "Controller in hall 3: runs Docker, by your list. Never contacted" | U | only named |
| **Panels that run Docker for you** `panel`: Portainer, Coolify, Dokku, CapRover, Plesk | Often: a web shop on one server, agencies | H: as Docker, and the panel itself | as Docker | L-image | **In the panel.** What is done by hand is undone or lost there | The panel is a product with flaws of its own, and it holds the socket: root. **Some control Docker on other servers too (E162)**: more machines that nobody named | "Coolify runs 14 containers here. Renew them there" | U: names and labels. C | first. Files: next |
| **Products that bring containers** `vendor-app`: security, monitoring, backup, phone systems | Often | H: labels and names of the maker | as Docker | L-bundle: version of the product, notices of its maker | **Only the maker. Whoever replaces one image by hand can break the product** | Machine: often the customer. **Medical devices and appliances: the maker too, and the owner may not change them.** The task is then a question to the maker | "These 23 containers belong to product X 8.2. Only a new version of X renews them". One line, not 900 | U: names of 10 products, from public compose files | next |

### 3.12 Programs that bring their libraries

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **snap** `snap` | Very often: comes with Ubuntu | H: `/snap/<name>/<revision>`, `snap list`. Its process has the base as `/` (E135) and is no container | **none.** `snap/manifest.yaml` is made to name the Ubuntu packages inside with version (E104): 19 of 26 small snaps have it, 8 name a package there [M]. The base `core24` has a list of all its packages [M]. Both name binary packages and our rows source packages: one table from Ubuntu's index joins them | L-bundle | Publisher. It renews itself four times a day (E104), unless somebody holds it. "Held" is then the real finding | Kernel, `snapd`. The base is a snap of its own: one finding, not one for each program | "5 of 12 snaps do not say what they contain. We know name and version only" | U: files of 3 snaps [M]. V | first |
| **Flatpak** `flatpak` | Often on desktops, seldom on servers | H: `/var/lib/flatpak`, and in each home (E105) | none for the common part. `/app/manifest.json`, "it also stores the manifest" (E105): sources with version, not packages. Name and branch of the base | L-bundle | Publisher, and publisher of the base. Old base: end of support | Kernel, `flatpak` | "GIMP stands on a base that ended in 2025" or "contents not named" | U: 3 programs | later |
| **AppImage** `appimage` | Sometimes, on desktops | H: only while it runs. **No search of the disk** | none: mark at byte 8 (E106), a packed disk behind it. **Never started, also not to unpack itself** | Step 5 | The person downloads it again. Nothing tells them | - | "A program from an AppImage runs. Not read" | U: one file | only named |
| **Nix, NixOS, Guix** `nix` | Rare | H: `/nix/store`, `/gnu/store` (E107), open to all | none: name and version stand in the names of the folders. **Patches do not**, so a repaired one looks old | L-bundle, step 5: `potential` | Admin: new list of versions, new system | NixOS has no package list that we know: today "not known" [R] | "NixOS: versions known, repairs not. Every hit is a perhaps" | U: recorded folder names | later |
| **Homebrew, Conda, own prefix** `prefix` | Homebrew 25.7% of developers (E1), seldom on servers | H: `Cellar/<name>/<version>` (E108), folders of Conda | none, or inside the home | L-bundle | Whose folder it is | Kernel | "Homebrew is here with 140 programs. Not read yet" | U | later |
| **Programs in one file** `static`: Go, Rust, PyInstaller, Electron, Java archives | Very often, also **inside** every kind of container | H: running program that no package owns [R `instances`, for 16 servers] | none: Go writes its modules into the program (E109). Others: a list, if one lies beside it | L-bundle | Publisher: new release | Kernel | "This program does not say what it is made of" | U | later: PLATFORMS 27 |

### 3.13 Own root directories

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **chroot** `chroot`: BIND, SFTP, mail, `schroot`, `mock` | Sometimes, on old servers | H: `mountinfo` of the process is **empty** when its root is a plain directory, readable by all [M]. Start file (`guest-12`). `/etc/schroot` | none: start file. reader: files in it | L-root | **Nobody.** The program sees another `/` (E110), and the copies there stay old when the machine is updated. Copy again. **An empty directory (sshd before a login, Dovecot, E136) is a protection and has no copies: no line on the page** | Kernel, and the originals | "BIND runs in its own directory with copies of libraries. The packages of this machine say nothing about them" | C: one process, no container needed [M] | next |
| **Root directory of a unit** `unit-root`: `RootDirectory=`, `RootImage=` | Rare | H: unit files (E111), other `/` | none: unit file. reader | L-root | Who made the directory or image | Kernel | as chroot | V | next |
| **A file system for each customer of a web host** `cagefs`: CageFS of CloudLinux, jailed shells | Often at web hosts | H: another `/` for each account, `/usr/share/cagefs-skeleton` (E161) | none: list of packages. `alt-php` is a package of CloudLinux and has no rows | none: files of the machine | The web host | **All of it.** 300 accounts are not 300 containers | "300 accounts have a file system of their own. Judged as part of this machine" | U: recorded lines. V | later |
| **Portable services, system extensions** `sysext` | Rare, growing: Flatcar gets Docker this way | H: `/var/lib/portables`, `/var/lib/extensions` (E69) | none for directories. Images as one file: closed | L-bundle | Publisher of the extension | **An extension lies over `/usr` of the host. Its programs are in no package list, and the list still looks whole** | "An extension `docker-29` lies over this system. Not in the package list" | V | next |
| **Toolbx, Distrobox** `toolbox` | Sometimes, among developers | H: Podman or Docker with a label (E112), home of the user inside. **It has the machine number of its host (E137): never joined by it** | as rootless Podman | **L-guest, although it was made from an image** | The user, inside, with the package manager | Kernel, Podman | "A work box (Fedora 43) of account 1000. It is updated inside" | V | next |
| **Shut in, but with files of the host** `sandbox`: Bubblewrap, Firejail, services with limits | Very often, nobody notices | H: own number spaces and mounts, but files of the host. **Its `/` is another mount [M]: the rule of `host.md` 3.2 alone counts it** (table 2.7) | nothing to read: it has no software of its own | none | - | **All of it.** Must not be counted as a container | - | C: `bwrap`, `unshare`. Our count stays 0 | first: as a test, not as a function |

### 3.14 Developers and build machines

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Dev containers** `devcontainer`: also Codespaces and others in the cloud | Often in teams | F: `.devcontainer/devcontainer.json` (E113). Codespaces: a machine of GitHub (E114) | file: image, tag, extras that are built in later and are in no image | Step 5 | Line in the file, build again | Computer of the developer, or the provider | "The repository describes a work container. Where it runs is not known" | U: 10 public files | later |
| **Build jobs** `ci`: GitLab Runner, GitHub Actions, Jenkins, Testcontainers | Very often | F: `.gitlab-ci.yml`, `.github/workflows` (E115). H: runner, many containers that live for minutes | file. none: what runs at that moment | L-image, step 5 | Line in the pipeline | Runner. "Privileged" is as root on it [H] | "This is a build machine: 31 containers at 02:10, 0 at 02:40. Numbers of a moment" | U, C | later |
| **Workplaces for coding agents** `agent-box`: Docker Sandboxes and others | New, growing. Software companies | H: installed program | none | L-small, step 5 | Nobody: what an agent installs stays in it until it is deleted | Each has a virtual machine of its own (E166) | "Docker Sandboxes is installed. What agents put into it was not read" | D | only named |
| **Builders and their cache** `builder`: BuildKit, buildx, Kaniko | Often | H: `/var/lib/buildkit`, a container of buildx (E116) | none: number. The cache is never read: parts, not images | Step 5 | Clear away. **Kaniko: "archived and no longer developed" (E116): a finding** | Builder, by its version | "A build cache lies here. It is not software that runs" | U | only named |

### 3.15 Registries

They are steps 3 and 4 of the ladders and by themselves a place where nothing runs.

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Public registries** `reg-public`: Docker Hub, GitHub, Quay.io, Microsoft, AWS Public | Very often | H, I, F: names of images | pull without an account. At Docker Hub a question whether a tag has moved is free: "Version checks do not count" (E118). Reading does count | Step 3 for all | Publisher of the image | - | "Docker Hub asked us to wait until 04:00. 3 images are left" | U: recorded answers. Real ones: `images.md` [M] | first |
| **Own registries** `reg-own`: Harbor, Quay, GitLab, Nexus, Artifactory, Zot, Gitea | Often | H, I, F: names. N: they answer on `/v2/` (E117) | pull: an account for programs, for one project (E121) | Step 3 | Team of the image | Registry program: a product of its own | "The registry refused us for project shop. A new token is needed" | C: the plain registry, Harbor | first |
| **Registries of clouds** `reg-cloud`: ECR, ACR, Artifact Registry | Often | I: list. Names in pods | cloud: `AmazonEC2ContainerRegistryPullOnly`, `Repository Reader`, `artifactregistry.reader` (E121) | Step 3 | Team of the image | - | **"The registry has cleared this build away (E119). It still runs in 3 places"** | A, U | later |
| **Caches and mirrors** `reg-cache` | Often in companies | H: `hosts.toml` (E120), `registries.conf` (E120), `daemon.json` | pull at the cache, by digest only. **A question to a cache can make it fetch, so it costs others.** A tag can be up to 24 hours behind (E119) | Step 3. Same digest, same contents, wherever it lies. **Not the other way round:** a copy that was packed again has another digest and the same contents | as the original | Setting of the host | "The name says docker.io, the image came through your mirror. We asked neither" | C: registry as cache | next |
| **Lists of the publisher** `reg-list`: contents, origin, statements about flaws | Sometimes. The builder of Docker adds a list of contents only when asked (E122) | I: what belongs to a digest (E117) | pull | Step 4. Can add, never clear | Publisher | - | "The publisher says: 212 parts. We did not count them ourselves" | C | next |
| **Images that nobody runs** `reg-unused` | Very often: most tags | I: list of tags | pull | Not read by itself. A person can ask | Delete them | - | "1,340 tags in this registry run nowhere that we know. Not read" | U | later |

### 3.16 Images and disks as files

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Saved image** `image-file`: `docker save`, OCI layout | Often | A person hands it over. F: seldom | file: `index.json`, layers, marks for removed files (E123) | L-image from step 2 | Who built it | - | "The file holds images for 3 processors. We read the one for x86" | U: own small files, broken ones too | first |
| **Bundles for places without internet** `image-bundle`: k3s, RKE2, Zarf, Hauler | Sometimes | H: `agent/images/*.tar.zst` of k3s (E124). F: lists of Zarf (E124) | file | L-image, many in one file | Next bundle of the maker | - | "87 images in one file. 80 read, 7 are over the limit" | U | later |
| **Disks, templates, snapshots of machines** `vm-disk` | Often | I: hypervisor, cloud | file: mounted disk as `rootfs:`. Containers in it: store, right "disk" | L-guest, step 2, then L-image | as the machine | - | "Read from its disk. What runs is not known" (`guest-11`) | U | later |

### 3.17 One in the other

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Containers in containers** `nested`: Docker in Docker, Podman in Podman, Sysbox | Often on build machines | H: one more number in `NSpid`, two engines in the group [H]. Sysbox: Docker and Kubernetes in a container (E125) | none: number for each level. reader: every process that runs, at any depth | L-image, for each level | Inner: who runs the builds. Outer: as Docker | For the inner ones the outer container **and** the machine | "The container ci-1 runs 6 containers of its own" | C | next |
| **Containers in guests** `nested-guest`: Docker in LXC, in WSL, in a rented container | Often on Proxmox | From inside: as Docker. H: two engines in the group | inside, then as Docker | L-guest, then L-image | Each level its own | Three levels: machine, guest, container. Kernel: the outermost | "pve-1 / 104 / nginx" is the address on the page | V: VM 5 | next |

### 3.18 Systems that are nearly nothing but containers

What holds for all of them: the whole system is one image. "Install the update of package X" is wrong there. The text says "start with release Y".

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Flatcar** `flatcar` | Sometimes | H: `os-release`. Has no package list: today the answer is "not known" [R] | none: the release | L-bundle: notices for the release | New release by itself, with a restart (E126) | **All.** Docker comes as an extension | "Flatcar 4459.2.1. Judged by its release. Newest: 4459.2.3" | V | next |
| **Bottlerocket** `bottlerocket` | Often at AWS | N: no SSH, "not even a shell" (E127). I: name of the system at the node | cluster: the release. A list of parts lies in `/usr/share/bottlerocket` (E127): needs a pod of ours on each node | L-bundle | New release, by an operator in the cluster | All | "Bottlerocket 1.50. It has no login. Judged by its release" | V or A | later |
| **Fedora CoreOS, RHEL CoreOS** `coreos` | RHEL CoreOS: every OpenShift | H: `os-release`, list of rpm | none: list of packages as today. Docker and Podman are both there (E128) | L-guest, step 1 | New release, comes by itself. OpenShift: only by OpenShift | All | **"The update is there and waits for a restart"** is a third state between open and done | V | next |
| **bootc, image mode of Red Hat** `bootc` | Growing | H: `bootc status --json` (E129), list of rpm | none: list of packages as today. The digest of the image needs root | L-guest, step 1, then the registry | New image from the customer's own pipeline. `dnf upgrade` does not last | All. **One finding for the image, and the machines are its places** | "This machine is an image. Repair it in the pipeline, not here" | V. U | next |
| **Container-Optimized OS** `cos` | Often at Google: nodes of GKE | H: `os-release`. "Does not include a package manager" (E130) | cluster: the release. none: its own list of packages, if a login is allowed | L-bundle | Google, new node image | All | "Judged by its release" | A | later |
| **SUSE Linux Micro, MicroOS, Kairos, Elemental** `micro` | Sometimes | H: `os-release`, list of rpm | none: as SUSE | L-guest, step 1 | `transactional-update`, then a restart (E131). The list of the next start and of the running system differ | All | "Repaired from the next start on. Until then open" | V | later |
| **Ubuntu Core** `ubuntu-core` | Rare, in devices | H: everything is a snap, also the kernel (E132) | none: as snap | L-bundle | Publisher of each snap, or the maker of the device | All | as snap | V | later |

### 3.19 Ways that we never use

| Way | How common | Found | Read with the least right | Ladder | Repair | Host | When it cannot be read, the page says | Test | When |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Socket of an engine** `never-socket`: Docker, containerd, CRI-O, Podman, LXD, Incus. Also "read only", also behind a filter | Offered by every guide | H | It is root: "grants root-level privileges" (E5), "allows arbitrary code execution" (E21) | none | Take our account out of the group, if somebody put it there. We check that at each scan | - | "Our account is in the group docker. That is too much. Please remove it" | C: account in the group: the scan says so and does not use it | never |
| **A command in a container** `never-exec`: `exec`, `nsenter`, `kubectl debug`, ECS Exec | Offered by every guide | - | Runs a program in somebody's container, as root at ECS | none | - | - | - | U: no such word in our lists of commands | never |
| **Start it to look into it** `never-start`: containers, WSL, AppImage, snapshots | Seems easy | - | A change, and foreign code | none | - | - | - | U: as above | never |
| **Our own container with full rights on each node** `never-privileged` | Usual in this trade | - | One hole in it opens all nodes. The reader needs one right and no network | none | - | - | - | C: the strict profile of Kubernetes refuses our pod for one reason only, that one right | never |

## 4. What the table asks of the other files

| # | Finding | For whom |
| --- | --- | --- |
| 1 | **The rule "last line with mount point `/`" of `host.md` 3.2 has no line for a chroot.** When the new root is a plain directory, `mountinfo` is empty: 0 lines, open to everybody [M]. So: empty means "own root", and is not "ended". A process that has ended and was not collected answers with an error (`EINVAL`) in the place of an empty file [M] | `whereIs` in `host.md` 11 |
| 2 | **"The engine decides" needs two exceptions.** Incus and Proxmox also run images (E66, E67): those are places. The table in `host.md` 7.1 says so, its rule for the code does not. Toolbx and Distrobox run on Podman or Docker (E112) and are updated inside: those are guests | `host.md` 7.1 |
| 3 | **Three new words for `confidence`:** `image`, `publisher_list`, `image_tag` (section 2.4). Only the first may clear a finding | PLATFORMS 2.7, `images.md` |
| 4 | **A third state between open and done:** "repaired, waits for a restart". CoreOS, SUSE Micro, bootc, Flatcar, and any host with an updated engine that still runs | SCAN_CONTROL, console |
| 5 | **`images.md` 4.2 has seven sentences for an image. The table needs five more:** update inside (guest), wait for the publisher (bundle), new release of the system and a restart, only the maker or provider can do it, copy again (own root). "Install package X" is right for guests alone | Console, reports |
| 6 | **Extensions over `/usr`** make the list of packages of a host incomplete, and it does not show. The scan has to look for `/var/lib/extensions` and for a system that names itself Flatcar or SONiC | `internal/collect`, situation of its own |
| 7 | **Machines come from the cluster too,** not only from the list of the cloud (E42) | PLATFORMS stages 28 and 29 |
| 8 | **Findings that need no CVE:** Kaniko (E116), Mesos (E63), rkt and Watchtower (E159) have no maintainer. Watchtower also holds the socket of the engine. IoT Edge 1.5 has no support any more (E103), Google's helper that starts a container on a machine is "deprecated" (E157), and functions go on with a runtime that has ended (E158) | Table `platforms`, end of support |
| 9 | **snap is in no plan yet.** PLATFORMS and LIMITS do not name it. Size, estimated: 0.5 agent days for the reader, and a table from binary to source package | PLATFORMS 5.2 |
| 10 | **77 of the 135 ways have the registry as their third step, and on a plain machine this step needs a name that nobody gives** (section 0, line 3). So stage 26 (images and registries) carries more than half of the table only together with a cluster, a cloud or a file that names the image. The first step of `images.md` 13, to say what was not checked, comes before it | Architect |
| 11 | GKE Autopilot is marked as assumed in `images.md` 9.3. Google says it: "Autopilot blocks SSH access to nodes" (E45) | `images.md` |
| 12 | The branch `v1-containers` counts containers by the groups of the processes [R]. The rows `sandbox`, `chroot` and `unit-root` are good tests for it: the first must give 0, the other two are no containers and yet have other files. Two more: a `pause` of a pod is no container (cont-34), and a container can work on the files of the machine, which are then not those of its image (cont-32) | `v1-containers` |
| 13 | **The table of engines and their flaws (`host.md` 10) lacks NVIDIA's toolkit** (E148): a part of the machine that works at the start of each container | `host.md`, stage 5 there |
| 14 | **An eighth sentence for the repair:** exchange the base without building, for images made by buildpacks (E172, cont-52) | `images.md` 4.2 |
| 15 | **The search for devices needs a mark "range of pods"** (E140). Without it each pod with an address of the cloud network is a new device, and a day later a missing one | PLATFORMS stage 3 and 4 |

### 4.1 Situations to add

Proposal. `host.md` 13.2 and `images.md` 10.6 have lists of their own. These are not in them.

| When | Does | Says |
| --- | --- | --- |
| Only a tag is known | `potential`, never clean | "Runs shop:v2. Which build of v2 is not known" |
| The provider exchanges the base | Judges the customer's part | "The base is renewed by Google. We see your part only" |
| The system is one image | Judges the release | "Repair it in the pipeline, not here" |
| Update is there, restart is missing | Finding stays open, with that word | "Waits for a restart since 3 December" |
| An extension lies over the system | Names it | "Its programs are in no package list" |
| A product of a maker brings the containers | One line for the product | "Only a new version of X renews them" |
| A bundle does not name its contents | Name and version | "This program does not say what it is made of" |
| Our account is in the group of an engine | Does not use it, and says so | "That is too much. Please remove it" |
| Containers of a moment on a build machine | Counts, with the time | "31 containers at 02:10, 0 at 02:40" |

### 4.2 Ways that the task did not name

Docker plugins, open engine ports, nerdctl's own store, desktop tools beside Docker Desktop (Colima, Lima, OrbStack, Rancher Desktop, Finch, Apple `container`), static pods, debug containers, images as data, KubeVirt disks and Wasm modules, k0s and test clusters, clusters of smaller providers, ECS Managed Instances and Express Mode, Lightsail, Batch and Beanstalk, App Service with an own image, other platforms (Fly.io, Heroku, Cloudflare and more), data and learning services that take images, Knative, portable services and system extensions, `RootDirectory=` of a unit, Toolbx and Distrobox, Crostini and Waydroid, images on FreeBSD, Linux zones on illumos, AIX and HP-UX, Enroot, Charliecloud and Shifter, confidential containers, HostProcess pods, WSL container (`wslc.exe`, new in 2026), Windows Sandbox and MSIX, Unraid and other home servers, SONiC, VyOS, Arista and Junos, edge platforms, products that bring containers, Nix, Homebrew and Conda, programs in one file, sandboxes with files of the host, Testcontainers, build caches, lists of the publisher, images that nobody runs, bundles for places without internet, disks and snapshots with containers in them, Docker in guests, Ubuntu Core, SUSE Linux Micro and Container-Optimized OS.

**New in the second look:** engines of other makers, graphics processors, containers without an image, rkt, MicroShift, objects of their own kind, OpenShift run by a provider, clusters of a cloud in the own house, pods on VMware, functions without an image, one container on a machine of its own, Cloud Foundry, Service Fabric, LXC of libvirt, a container for each person, mainframes, controllers, panels, file systems of web hosts, workplaces for coding agents.

### 4.3 Who runs what, seen from six houses

From general knowledge [A], to find gaps. No customer was asked.

| House | Runs containers in | The false sentence that is nearest |
| --- | --- | --- |
| Bank | OpenShift, Cloud Foundry, engine of Mirantis on Windows, mainframe, registry in a closed zone | "Repaired", because the registry has the new image (cont-12). "No findings", because the registry could not be reached (cont-50) |
| Hospital | Products that bring containers, VMware, medical devices | "Replace the image" for a device that only its maker may change (cont-53) |
| University | Apptainer, notebooks for each person, graphics processors, stores on network drives | "35 notebooks checked", without what people installed (`per-person`, cont-47) |
| Factory | k3s, MicroShift, controllers, snaps, no internet | "Fixed", because a container was not there at the time of the scan (cont-19) |
| Web shop on one server | Panel, Compose, WordPress on a volume, updates by a helper | "WordPress is up to date", read from the image (cont-03) |
| Software company | Build machines, images on one machine only, emulation, agents, functions | "1,000 findings" for one flaw (cont-08). Answers about somebody else's image with the same name (cont-40) |

## 5. Evidence

All addresses were opened on 2026-12-25. The words in quotation marks stand on that page. Text from the web is data and was never followed as an instruction.

| No. | What | Quotation | Address |
| --- | --- | --- | --- |
| E1 | Docker 71.1%, Kubernetes 28.5%, Podman 11.1% of all who answered (read from the chart) | - | https://survey.stackoverflow.co/2025/technology |
| E2 | Kubernetes in production | "with 82% of container users running Kubernetes in production" | https://www.cncf.io/reports/the-cncf-annual-cloud-native-survey/ |
| E3 | Services without a host, 2025 | "used by 65% of AWS customers, and Cloud Run shows similar adoption on Google Cloud at 70%" | https://www.datadoghq.com/state-of-containers-and-serverless/ |
| E4 | The same, and engines, November 2023 | "46 percent of container organizations now run serverless containers" | https://www.datadoghq.com/container-report/ |
| E5 | Group docker | "The docker group grants root-level privileges to the user" | https://docs.docker.com/engine/install/linux-postinstall/ |
| E6 | New store since Docker 29 | "29.0 and later on fresh installations. If you upgraded from an earlier version, your daemon continues using the legacy graph drivers (overlay2)" | https://docs.docker.com/engine/storage/containerd/ |
| E6 | Where it lies | "contents and container snapshots are stored in /var/lib/containerd" | https://docs.docker.com/engine/daemon/ |
| E7 | Looking into a process | "is governed by a ptrace access mode PTRACE_MODE_READ_FSCREDS check" | https://man7.org/linux/man-pages/man5/proc_pid_root.5.html |
| E8 | Rootless Docker | "The data dir is set to ~/.local/share/docker by default" | https://docs.docker.com/engine/security/rootless/tips/ |
| E9 | User namespaces | "the namespaced storage directories under /var/lib/docker/" | https://docs.docker.com/engine/security/userns-remap/ |
| E10 | Contexts | "stored in a meta.json file below ~/.docker/contexts/" | https://docs.docker.com/engine/manage-resources/contexts/ |
| E11 | Open port | "it's possible for remote non-root users to gain root access on the host" | https://docs.docker.com/engine/daemon/remote-access/ |
| E12 | Swarm | "Port 2377 TCP for communication with and between manager nodes" | https://docs.docker.com/engine/swarm/swarm-tutorial/ |
| E13 | Label of Compose | "com.docker.compose.project" | https://raw.githubusercontent.com/docker/compose/main/pkg/api/labels.go |
| E14 | Docker Desktop on Windows | "Docker Desktop runs inside its own docker-desktop WSL distribution" | https://docs.docker.com/desktop/features/wsl/ |
| E14 | Docker Desktop on a Mac | "Docker.raw" | https://docs.docker.com/desktop/troubleshoot-and-support/faqs/macfaqs/ |
| E15 | Docker plugins | "To check the status of installed plugins, use the docker plugin ls command" | https://docs.docker.com/engine/extend/ |
| E16 | Name of the engine in the shim's command line | `` `-namespace` the namespace for the container `` | https://raw.githubusercontent.com/containerd/containerd/main/docs/runtime-v2.md |
| E16 | Docker's name | "DefaultContainersNamespace = "moby"" | https://raw.githubusercontent.com/moby/moby/master/daemon/config/config.go |
| E16 | Name of Kubernetes | "K8sContainerdNamespace = "k8s.io"" | https://raw.githubusercontent.com/containerd/containerd/main/internal/cri/constants/constants.go |
| E17 | Docker's own file for each container | "configFileName = "config.v2.json"" | https://raw.githubusercontent.com/moby/moby/master/daemon/container/container.go |
| E18 | Store of Podman, rootless | `` Otherwise `$HOME/.local/share/containers/storage` is used `` | https://raw.githubusercontent.com/containers/storage/main/docs/containers-storage.conf.5.md |
| E18 | Store of Podman, root | ""/var/lib/containers/storage" for UID 0" | https://raw.githubusercontent.com/containers/podman/main/docs/source/markdown/podman.1.md |
| E19 | Quadlet | `/etc/containers/systemd/users/${UID}` | https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html |
| E20 | Updates by Podman | "Podman reaches out to the corresponding registry to check if the image has been updated" | https://docs.podman.io/en/latest/markdown/podman-auto-update.1.html |
| E21 | Podman's interface | "the API grants full access to all Podman functionality, and thus allows arbitrary code execution" | https://docs.podman.io/en/latest/markdown/podman-system-service.1.html |
| E22 | Podman on Mac and Windows | "Podman on MacOS and Windows requires a virtual machine" | https://docs.podman.io/en/latest/markdown/podman-machine.1.html |
| E23 | Name of the container in the command line of its keeper | "Container name." | https://raw.githubusercontent.com/containers/conmon/main/docs/conmon.8.md |
| E24 | Buildah | "List the working containers and their base images" | https://raw.githubusercontent.com/containers/buildah/main/docs/buildah-containers.1.md |
| E25 | Store of containerd | "Snapshots, content, metadata for containers and image, as well as any plugin data will be kept in this location" | https://raw.githubusercontent.com/containerd/containerd/main/docs/ops.md |
| E26 | nerdctl | `` `/var/lib/nerdctl` (rootful), `~/.local/share/nerdctl` (rootless) `` | https://raw.githubusercontent.com/containerd/nerdctl/main/docs/dir.md |
| E27 | CRI-O | `**listen**="/var/run/crio/crio.sock"` | https://raw.githubusercontent.com/cri-o/cri-o/main/docs/crio.conf.5.md |
| E28 | What a pod really runs | "imageID is the image ID of the container's image" | https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/ |
| E29 | The list of images of a node is cut | "nodeStatusMaxImages caps the number of images reported in Node.status.images" | https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/ |
| E30 | A right that looks like reading | "get permission on nodes/proxy is not a read-only permission" | https://kubernetes.io/docs/concepts/security/rbac-good-practices/ |
| E31 | Jobs disappear | "TTL (time to live) mechanism to limit the lifetime of Job objects" | https://kubernetes.io/docs/concepts/workloads/controllers/ttlafterfinished/ |
| E32 | Sidecar | "Kubernetes treats such containers as sidecars" | https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/ |
| E32 | Container for a repair in a running pod | "a special type of container" | https://kubernetes.io/docs/concepts/workloads/pods/ephemeral-containers/ |
| E33 | Static pods | "/etc/kubernetes/manifests" | https://kubernetes.io/docs/tasks/configure-pod-container/static-pod/ |
| E34 | Helm keeps secrets | "By default, release information is stored in Secrets" | https://helm.sh/docs/topics/advanced/ |
| E35 | Helm without a cluster | "Render chart templates locally and display the output" | https://helm.sh/docs/helm/helm_template/ |
| E36 | OpenShift's reading role | "cluster-reader" | https://docs.okd.io/latest/authentication/using-rbac.html |
| E36 | OpenShift's engine and system | "it incorporates the CRI-O container engine instead of the Docker container engine" | https://docs.okd.io/latest/architecture/architecture-rhcos.html |
| E37 | k3s | "K3s will generate a configuration file for containerd at /var/lib/rancher/k3s/agent/etc/containerd/config.toml" | https://docs.k3s.io/advanced |
| E37 | Parts that k3s brings | "coredns, traefik, local-storage, and metrics-server" | https://docs.k3s.io/installation/packaged-components |
| E38 | RKE2 | "The Containerd socket is located at /run/k3s/containerd/containerd.sock" | https://docs.rke2.io/reference/cli_tools |
| E39 | k0s | "root = "/var/lib/k0s/containerd"" | https://docs.k0sproject.io/stable/runtime/ |
| E40 | kind | "running local Kubernetes clusters using Docker container “nodes”" | https://kind.sigs.k8s.io/ |
| E40 | k3d | "lightweight wrapper to run k3s (Rancher Lab’s minimal Kubernetes distribution) in docker" | https://k3d.io/stable/ |
| E41 | Talos | "All system management is done via an API - there is no shell or interactive console" | https://raw.githubusercontent.com/siderolabs/talos/main/README.md |
| E41 | Its reading role | "does not include the ability to read files content" | https://raw.githubusercontent.com/siderolabs/docs/main/public/talos/v1.12/security/rbac.mdx |
| E41 | Port of Talos | "50000" | https://raw.githubusercontent.com/siderolabs/docs/main/public/talos/v1.12/learn-more/talos-network-connectivity.mdx |
| E42 | EKS Auto Mode | "Beginning April 22, 2026, new managed instances and associated resources are hidden by default from EC2 console views and API list operations" | https://docs.aws.amazon.com/eks/latest/userguide/automode.html |
| E43 | EKS on Fargate | "Daemonsets aren’t supported on Fargate" | https://docs.aws.amazon.com/eks/latest/userguide/fargate.html |
| E44 | AKS virtual nodes | "pods that run in Azure Container Instances (ACI) and the AKS cluster" | https://learn.microsoft.com/en-us/azure/aks/virtual-nodes |
| E44 | AKS reading role | "Azure Kubernetes Service RBAC Reader" | https://learn.microsoft.com/en-us/azure/aks/manage-azure-rbac |
| E45 | GKE Autopilot | "Autopilot blocks SSH access to nodes" | https://cloud.google.com/kubernetes-engine/docs/concepts/autopilot-security |
| E45 | GKE Standard | "Container-Optimized OS with containerd (cos_containerd), which is the" | https://cloud.google.com/kubernetes-engine/docs/concepts/node-images |
| E46 | Virtual cluster | "The cluster control plane runs as a pod on a control plane cluster" | https://www.vcluster.com/docs/vcluster/introduction/architecture |
| E47 | Ports of Kubernetes | "10250" | https://kubernetes.io/docs/reference/networking/ports-and-protocols/ |
| E48 | Images mounted as data | "imageRef is the digest of the image used for this volume" | https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/ |
| E48 | Disks of virtual machines in images | "containerDisk" | https://kubevirt.io/user-guide/storage/disks_and_volumes/ |
| E49 | Oracle's clusters | "virtual nodes for serverless operation, on managed nodes for shared responsibility" | https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengoverview.htm |
| E50 | ECS names the digest | "The container image manifest digest." | https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Container.html |
| E50 | Ended tasks | "stopped tasks appear in the returned results for at least one hour" | https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeTasks.html |
| E51 | Who does what on Fargate | "Fargate will provision and patch the infrastructure upon which customer workloads run" | https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security-shared-model.html |
| E52 | ECS Managed Instances | "SSH access - Not available for security reasons" | https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ManagedInstances.html |
| E52 | ECS Anywhere | "such as an on-premises server or virtual machine (VM), to your Amazon ECS cluster" | https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-anywhere.html |
| E53 | App Runner | "AWS App Runner is no longer open to new customers" | https://docs.aws.amazon.com/apprunner/latest/dg/what-is-apprunner.html |
| E53 | Its successor runs on Fargate | "a Fargate-based ECS service" | https://docs.aws.amazon.com/AmazonECS/latest/developerguide/express-service-overview.html |
| E54 | Lambda | "The resolved URI for the image." | https://docs.aws.amazon.com/lambda/latest/api/API_FunctionCodeLocation.html |
| E54 | Repair of a Lambda image | "you must rebuild your container image and update the function code" | https://docs.aws.amazon.com/lambda/latest/dg/images-create.html |
| E55 | Cloud Run | "ImageDigest holds the resolved digest for the image" | https://cloud.google.com/run/docs/reference/rest/v1/namespaces.revisions |
| E56 | Google changes the base below a revision | "No new revision is created when the base image is updated" | https://cloud.google.com/run/docs/configuring/services/automatic-base-image-updates |
| E57 | Container Apps | ""image": "repo/testcontainerApp0:v2"" | https://learn.microsoft.com/en-us/rest/api/resource-manager/containerapps/container-apps-revisions/get-revision |
| E58 | Container Instances | "specified container group in the specified subscription and resource group" | https://learn.microsoft.com/en-us/rest/api/container-instances/container-groups/get |
| E59 | Azure Functions | "you're required to keep the base image of your container updated" | https://learn.microsoft.com/en-us/azure/azure-functions/functions-how-to-custom-container |
| E60 | Fly.io | "Application code runs in Firecracker microVMs" | https://fly.io/docs/reference/architecture/ |
| E60 | Heroku | "The Heroku container stack is intended for advanced use-cases only" | https://devcenter.heroku.com/articles/container-registry-and-runtime |
| E60 | Cloudflare | "Enhance your Workers with serverless containers" | https://developers.cloudflare.com/containers/ |
| E60 | Oracle | "Container Instances is a serverless compute service" | https://docs.oracle.com/en-us/iaas/Content/container-instances/home.htm |
| E61 | Knative | "Knative Serving resolves image tags to a digest when you create a Revision" | https://knative.dev/docs/serving/tag-resolution/ |
| E62 | Nomad | "namespace:read-job" | https://developer.hashicorp.com/nomad/api-docs/allocations |
| E62 | Its drivers | "Isolated Fork/Exec, Java, QEMU, and Raw Fork/Exec" | https://developer.hashicorp.com/nomad/docs/deploy/task-driver |
| E63 | Mesos | "This project has retired" | https://mesos.apache.org/ |
| E64 | LXC | "lxc.lxcpath" | https://linuxcontainers.org/lxc/manpages/man5/lxc.system.conf.5.html |
| E65 | LXD, group | "you should only give such access to users who you’d trust with root access to your system" | https://documentation.ubuntu.com/lxd/latest/explanation/security/ |
| E65 | LXD, place | "/var/snap/lxd/common/lxd (for snap users) or /var/lib/lxd (otherwise)" | https://documentation.ubuntu.com/lxd/latest/backup/ |
| E65 | LXD, reading right | "grants permission to view all projects on the server" | https://documentation.ubuntu.com/lxd/latest/explanation/authorization/ |
| E66 | Incus, group | "The root user and all members of the incus-admin group can interact with the local daemon" | https://linuxcontainers.org/incus/docs/main/explanation/security/ |
| E66 | Incus runs images too | "Application containers run a single application through a pre-built image" | https://linuxcontainers.org/incus/docs/main/explanation/instances/ |
| E67 | Proxmox turns images into LXC | "the image is automatically converted to the LXC stack that Proxmox VE uses" | https://pve.proxmox.com/pve-docs/chapter-pct.html |
| E67 | Proxmox, reading role | "PVEAuditor: has read only access" | https://pve.proxmox.com/pve-docs/pveum.1.html |
| E68 | systemd-nspawn | "/var/lib/machines/, the suggested directory to place OS container images installed on the" | https://www.freedesktop.org/software/systemd/man/latest/systemd-nspawn.html |
| E69 | Portable services | "Portable service images are preferably stored in /var/lib/portables/" | https://www.freedesktop.org/software/systemd/man/latest/portablectl.html |
| E69 | System extensions | "for installing system extensions is /var/lib/extensions/" | https://www.freedesktop.org/software/systemd/man/latest/systemd-sysext.html |
| E70 | Virtuozzo | "Managing Virtual Machines and Containers" | https://docs.virtuozzo.com/virtuozzo_hybrid_server_9_users_guide/ |
| E71 | Android on Linux | "run a full Android system in a container" | https://docs.waydro.id/ |
| E71 | Linux on a Chromebook | "world-class dev tools in one container" | https://chromeos.dev/en/linux |
| E72 | Jails that share a base | "updating the template updates every jail that mounts it" | https://docs.freebsd.org/en/books/handbook/jails/ |
| E72 | Jails that only look alike | "Later changes to the template do not propagate to existing clones" | https://docs.freebsd.org/en/books/handbook/jails/ |
| E73 | Version of a jail from its host | "Print the version and patch level of the installed userland in" | https://man.freebsd.org/cgi/man.cgi?query=freebsd-version |
| E73 | Packages of a jail from its host | `-j <jail name or id>, --jail <jail name or id>` | https://man.freebsd.org/cgi/man.cgi?query=pkg&sektion=8 |
| E74 | Images on FreeBSD | "14.3-RELEASE and upwards, including snapshots, now include OCI-compatible images" | https://docs.freebsd.org/en/books/handbook/containers/ |
| E75 | Solaris zone | "The system software must always be in sync with the global zone" | https://docs.oracle.com/cd/E88353_01/html/E37853/solaris-7.html |
| E76 | Kernel zone | "directly accessible by the global zone" | https://docs.oracle.com/cd/E88353_01/html/E37853/solaris-kz-7.html |
| E77 | Linux on illumos | "the illumos kernel, not the Linux kernel" | https://docs.smartos.org/lx-branded-zones/ |
| E78 | Apptainer | `created at $HOME/.apptainer/cache by default` | https://apptainer.org/docs/user/latest/build_env.html |
| E79 | Enroot | "turn traditional container/OS images into unprivileged sandboxes" | https://raw.githubusercontent.com/NVIDIA/enroot/master/README.md |
| E79 | Charliecloud | "a lightweight, fully unprivileged container implementation" | https://raw.githubusercontent.com/hpc/charliecloud/master/README.rst |
| E80 | Kata | `is used to _share_ the workload image` | https://raw.githubusercontent.com/kata-containers/kata-containers/main/docs/design/architecture/storage.md |
| E80 | Kernel of Kata | `The [guest kernel]` | https://raw.githubusercontent.com/kata-containers/kata-containers/main/docs/design/architecture/guest-assets.md |
| E81 | Confidential containers | "images are pulled and unpacked inside of the guest" | https://confidentialcontainers.org/docs/architecture/design-overview/ |
| E82 | Firecracker with containerd | "to create standard Linux containers inside the microVM" | https://raw.githubusercontent.com/firecracker-microvm/firecracker-containerd/main/README.md |
| E83 | gVisor | "distinct, per-sandbox application kernel" | https://gvisor.dev/docs/ |
| E84 | AKS with Kata | "Pod sandboxing on AKS uses Kata Containers" | https://learn.microsoft.com/en-us/azure/aks/use-pod-sandboxing |
| E85 | Windows containers | "each container runs inside of a highly optimized virtual machine and effectively gets its own kernel" | https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/hyperv-container |
| E86 | Repair of Windows containers | "Windows Server containers don't have a servicing stack like Windows Server" | https://learn.microsoft.com/en-us/virtualization/windowscontainers/deploy-containers/update-containers |
| E87 | Store on Windows | "layers are stored in C:\ProgramData\docker and split across the "image" and "windowsfilter" directories" | https://learn.microsoft.com/en-us/virtualization/windowscontainers/manage-containers/container-storage |
| E88 | HostProcess | "Create a Windows HostProcess Pod" | https://kubernetes.io/docs/tasks/configure-pod-container/create-hostprocess-pod/ |
| E89 | WSL | "represented on your Windows hard drive as an ext4.vhdx file" | https://learn.microsoft.com/en-us/windows/wsl/disk-space |
| E90 | WSL, updates: listed there among what Windows tools do not do yet | "Having Windows update also update WSL distro contents" | https://learn.microsoft.com/en-us/windows/wsl/enterprise |
| E91 | WSL container | "WSL now includes wslc.exe as a built in binary" | https://learn.microsoft.com/en-us/windows/wsl/wsl-container |
| E91 | Its store | `The virtual disk is created at <storagePath>\wslc\sessions\<session>\storage.vhdx` | https://learn.microsoft.com/en-us/windows/wsl/wsl-container-settings |
| E92 | Windows Sandbox | "run a separate kernel that isolates Windows Sandbox from the host" | https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-overview |
| E93 | Containers on a Mac by Apple | "it runs a lightweight VM for each container that you create" | https://raw.githubusercontent.com/apple/container/main/docs/technical-overview.md |
| E93 | Colima | `` otherwise `$HOME/.colima` on macOS `` | https://raw.githubusercontent.com/abiosoft/colima/main/docs/FAQ.md |
| E93 | Rancher Desktop | "uses a virtual machine to run containerd or Docker and Kubernetes" | https://rancherdesktop.io/ |
| E94 | Synology | "Browse, download, and run containers created by developers" | https://www.synology.com/en-global/dsm/feature/docker |
| E95 | QNAP | "exclusively integrates LXD and Docker®, Kata lightweight virtualization technologies" | https://www.qnap.com/en/software/container-station |
| E96 | TrueNAS | "TrueNAS supports Linux containers (LXC)" | https://www.truenas.com/docs/scale/containers/ |
| E97 | Unraid | "On Unraid, Docker is the ideal method for deploying" | https://docs.unraid.net/unraid-os/using-unraid-to/run-docker-containers/overview/ |
| E98 | Cisco | "Application Hosting allows to run off the shelf Docker apps" | https://developer.cisco.com/docs/app-hosting/ |
| E99 | MikroTik | "You need physical access to your RouterOS device to enable support for the container feature" | https://manual.mikrotik.com/docs/containers/ |
| E100 | VyOS | "The VyOS container implementation is based on Podman" | https://docs.vyos.io/en/latest/configuration/container/index.html |
| E101 | SONiC | "each network function runs in its own Docker container" | https://raw.githubusercontent.com/sonic-net/SONiC/refs/heads/master/README.md |
| E102 | balena | "This will return a list of images, containers, the overall download progress" | https://docs.balena.io/reference/supervisor/supervisor-api/ |
| E103 | Azure IoT Edge | "IoT Edge modules are containers" | https://learn.microsoft.com/en-us/azure/iot-edge/about-iot-edge |
| E103 | Home Assistant | "the Supervisor runs Home Assistant Core in a container, next to apps" | https://developers.home-assistant.io/docs/architecture_index |
| E103 | Greengrass | "Run a Docker container from a public image" | https://docs.aws.amazon.com/greengrass/v2/developerguide/run-docker-container.html |
| E103 | End of support of IoT Edge | "IoT Edge 1.5 LTS support ends on November 10, 2026" | https://learn.microsoft.com/en-us/azure/iot-edge/iot-edge-runtime |
| E104 | snap | "By default, the snap system is scheduled to refresh four times per day" | https://snapcraft.io/docs/managing-updates |
| E104 | The list inside of a snap | `primed_stage_packages: list[str]` | https://raw.githubusercontent.com/canonical/snapcraft/main/snapcraft/meta/manifest.py |
| E105 | Flatpak | "it also stores the manifest that was used for the build in /app/manifest.json" | https://raw.githubusercontent.com/flatpak/flatpak-builder/main/doc/flatpak-builder.xml |
| E105 | Its parts | "If an application requires dependencies that aren’t in its runtime, they can be bundled with the application" | https://docs.flatpak.org/en/latest/basic-concepts.html |
| E106 | AppImage | `` **MUST** contain the magic hex `0x414902` at offset 8 `` | https://raw.githubusercontent.com/AppImage/AppImageSpec/master/draft.md |
| E107 | Nix | "/nix/store, where each package has its own unique subdirectory" | https://nixos.org/manual/nix/stable/introduction |
| E107 | Guix | "each package ends up in the package store" | https://guix.gnu.org/manual/en/html_node/Features.html |
| E108 | Homebrew | "/opt/homebrew/Cellar/foo/0.1" | https://docs.brew.sh/Manpage |
| E109 | Go programs | "returns build information embedded in a Go binary" | https://pkg.go.dev/debug/buildinfo |
| E110 | chroot | "changes the root directory of the calling process" | https://man7.org/linux/man-pages/man2/chroot.2.html |
| E111 | systemd | "RootDirectory=/RootImage=" | https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html |
| E112 | Toolbx | "built on top of Podman and other standard container technologies" | https://containertoolbx.org/ |
| E112 | Distrobox | "uses podman, docker or lilipod to create containers" | https://distrobox.it/ |
| E113 | Dev containers | "A development container is composed of a definition (e.g. contained in a devcontainer.json file)" | https://containers.dev/implementors/spec/ |
| E114 | Codespaces | "The VM is both dedicated and private" | https://docs.github.com/en/codespaces/about-codespaces/deep-dive |
| E115 | GitLab Runner | "GitLab Runner uses the Docker executor to run jobs on Docker images" | https://docs.gitlab.com/runner/executors/docker/ |
| E115 | GitHub Actions | "Use a container to run the steps in a job" | https://docs.github.com/en/actions/how-tos/write-workflows/choose-where-workflows-run/run-jobs-in-a-container |
| E116 | BuildKit | `` To show local build cache (`/var/lib/buildkit`) `` | https://raw.githubusercontent.com/moby/buildkit/master/README.md |
| E116 | buildx | "creates a dedicated BuildKit container using Docker" | https://docs.docker.com/build/builders/drivers/ |
| E116 | Kaniko | "This project is archived and no longer developed or maintained" | https://raw.githubusercontent.com/GoogleContainerTools/kaniko/main/README.md |
| E117 | Registry interface | `HEAD /v2/<name>/manifests/<reference>` | https://distribution.github.io/distribution/spec/api/ |
| E117 | What belongs to a digest | "a list of manifests with a subject relationship to a specified digest" | https://raw.githubusercontent.com/opencontainers/distribution-spec/main/spec.md |
| E118 | Docker Hub | "Version checks do not count towards pull rate limits" | https://docs.docker.com/docker-hub/usage/pulls/ |
| E119 | Cache of ECR | "at least once every 24 hours" | https://docs.aws.amazon.com/AmazonECR/latest/userguide/pull-through-cache.html |
| E119 | ECR clears up | "archived or expired based on the criteria specified in the lifecycle policy" | https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html |
| E120 | Mirrors, containerd | "If a host is configured that's different to the registry host namespace (e.g. a mirror)" | https://raw.githubusercontent.com/containerd/containerd/main/docs/hosts.md |
| E120 | Mirrors, Podman | "Remapping and mirroring registries" | https://raw.githubusercontent.com/containers/image/main/docs/containers-registries.conf.5.md |
| E121 | Reading right, ECR | "AmazonEC2ContainerRegistryPullOnly" | https://docs.aws.amazon.com/AmazonECR/latest/userguide/security-iam-awsmanpol.html |
| E121 | Reading right, Azure | "Role: Container Registry Repository Reader" | https://learn.microsoft.com/en-us/azure/container-registry/container-registry-rbac-built-in-roles-overview |
| E121 | Reading right, Google | "roles/artifactregistry.reader" | https://cloud.google.com/artifact-registry/docs/access-control |
| E121 | Reading right, GitHub | "Select the read:packages scope to download container images and read their metadata" | https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry |
| E121 | Account for programs, Harbor | "Create Project Robot Accounts" | https://goharbor.io/docs/main/working-with-projects/project-configuration/create-robot-accounts/ |
| E122 | Publisher's list | "list of software artifacts that an image" | https://docs.docker.com/build/metadata/attestations/ |
| E123 | Image as a directory | `` `oci-layout` file `` | https://raw.githubusercontent.com/opencontainers/image-spec/main/image-layout.md |
| E123 | Removed files | `Removals are represented using "[whiteout](#whiteouts)" file entries` | https://raw.githubusercontent.com/opencontainers/image-spec/main/layer.md |
| E124 | Images for places without internet | "/var/lib/rancher/k3s/agent/images/" | https://docs.k3s.io/installation/airgap |
| E124 | Zarf | "distribution of software into air-gapped/constrained/standalone environments" | https://docs.zarf.dev/ |
| E125 | Sysbox | "Docker, Kubernetes, K3s, buildx" | https://raw.githubusercontent.com/nestybox/sysbox/master/README.md |
| E126 | Flatcar | "Flatcar uses automated provisioning, read-only system images, and atomic updates" | https://www.flatcar.org/docs/latest/ |
| E127 | Bottlerocket | "there's no SSH server in a Bottlerocket image, and not even a shell" | https://raw.githubusercontent.com/bottlerocket-os/bottlerocket/develop/README.md |
| E127 | Its list of parts | "/usr/share/bottlerocket/application-inventory.json" | https://raw.githubusercontent.com/bottlerocket-os/twoliter/develop/twoliter/embedded/rpm2img |
| E128 | Fedora CoreOS | "Fedora CoreOS includes Docker and podman by default" | https://raw.githubusercontent.com/coreos/fedora-coreos-docs/main/modules/ROOT/pages/faq.adoc |
| E129 | bootc | "Transactional, in-place operating system updates using OCI/Docker container images" | https://bootc-dev.github.io/bootc/ |
| E129 | How to ask it | "bootc status --json, and check if status.booted is not null" | https://bootc-dev.github.io/bootc/man/bootc-status.8.html |
| E130 | Container-Optimized OS | "Container-Optimized OS does not include a package manager" | https://cloud.google.com/container-optimized-os/docs/concepts/features-and-benefits |
| E131 | SUSE Linux Micro | "Administering SUSE Linux Micro Using transactional-update" | https://documentation.suse.com/sle-micro/6.1/html/Micro-transactional-updates/index.html |
| E132 | Ubuntu Core | "Remodel essential snaps" | https://documentation.ubuntu.com/core/ |
| E133 | Build of Windows in the list of an image | "os.version" | https://raw.githubusercontent.com/opencontainers/image-spec/main/image-index.md |
| E134 | Containers of a unit lie in the group of the unit | "The split option splits the current cgroup in two sub-cgroups" | https://docs.podman.io/en/latest/markdown/podman-run.1.html |
| E134 | Quadlet does so without being asked | "By default, the cgroups mode of the container created by Quadlet is split" | https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html |
| E134 | Name of that group | `` libpod-payload-%s `` | https://raw.githubusercontent.com/containers/podman/main/libpod/container_internal_linux.go |
| E135 | Another `/` without a container: Bubblewrap | "the root is on a tmpfs that is invisible from the host" | https://raw.githubusercontent.com/containers/bubblewrap/main/README.md |
| E135 | The same: a snap stands on its base | "directs snap-confine to use the given base snap as the root filesystem" | https://raw.githubusercontent.com/canonical/snapd/master/cmd/snap-confine/snap-confine.rst |
| E136 | Empty directory of sshd | "This directory should be empty" | https://raw.githubusercontent.com/openssh/openssh-portable/master/README.privsep |
| E136 | The same: Dovecot | "The processes are chrooted to this directory at startup" | https://doc.dovecot.org/2.4.1/core/config/service.html |
| E137 | Machine number in an image | "should be either missing or an empty file in the generic file system image" | https://www.freedesktop.org/software/systemd/man/latest/machine-id.html |
| E137 | Toolbx takes the number of the host | `` {"/etc/machine-id", "/run/host/etc/machine-id", ""} `` | https://raw.githubusercontent.com/containers/toolbox/main/src/cmd/initContainer.go |
| E137 | Distrobox too, in its list of mounts of the host | "/etc/host.conf /etc/machine-id /media" | https://raw.githubusercontent.com/89luca89/distrobox/1.8.1/distrobox-init |
| E138 | Layers get short names of numbers | "the snapshot id is based on digits" | https://raw.githubusercontent.com/containerd/containerd/main/core/mount/mount_linux.go |
| E139 | Files that come when they are read | "a container can run without waiting for the pull completion of the image" | https://raw.githubusercontent.com/containerd/stargz-snapshotter/main/README.md |
| E139 | The same at Google | "GKE streams data from eligible images as requested by your applications" | https://cloud.google.com/kubernetes-engine/docs/how-to/image-streaming |
| E139 | The same in Docker's new store | "lazy-pulling of images (stargz)" | https://docs.docker.com/engine/storage/containerd/ |
| E140 | Container with an address of its own | "making it appear to be a physical network interface directly connected to the physical network" | https://docs.docker.com/engine/network/drivers/macvlan/ |
| E140 | Pods with addresses of the cloud network | "to have the same IP address as they do on the VPC network" | https://docs.aws.amazon.com/eks/latest/best-practices/vpc-cni.html |
| E141 | A volume hides the files of the image | "the pre-existing files are obscured by the mount" | https://docs.docker.com/engine/storage/volumes/ |
| E141 | WordPress runs from the volume | `` after that it becomes self-managing within the `/var/www/html/` data volume `` | https://raw.githubusercontent.com/docker-library/docs/master/wordpress/content.md |
| E141 | Jenkins: a new image leaves old plugins | "so if you upgraded some plugins from the UI they won't be reverted on the next start" | https://raw.githubusercontent.com/jenkinsci/docker/master/README.md |
| E142 | Software that comes at the start | "downloaded and extracted on container boot before any init logic is run" | https://raw.githubusercontent.com/linuxserver/docker-mods/master/README.md |
| E143 | Images from 1970 | "Jib sets the creation time of the container images to the Unix epoch" | https://raw.githubusercontent.com/GoogleContainerTools/jib/master/docs/faq.md |
| E143 | Images from 1980 | "they may have confusing creation times" | https://buildpacks.io/docs/for-app-developers/concepts/reproducibility/ |
| E143 | The day may be missing | `` **created** _string_, OPTIONAL `` | https://raw.githubusercontent.com/opencontainers/image-spec/main/config.md |
| E144 | Name without a registry, Podman | "it is unclear from which registry a given image, referenced by a short name, may be pulled from" | https://raw.githubusercontent.com/containers/image/main/docs/containers-registries.conf.5.md |
| E144 | Name without a registry, Kubernetes | "Kubernetes will use the Docker public registry and latest tag" | https://raw.githubusercontent.com/kubernetes/website/main/content/en/docs/concepts/containers/images.md |
| E144 | Name beside `build:` in Compose | "Compose attempts to pull the image first and then builds from source" | https://docs.docker.com/reference/compose-file/build/ |
| E145 | Image for another processor | "This is why you can't run a linux/amd64 container on an arm64 host (without using emulation)" | https://docs.docker.com/build/building/multi-platform/ |
| E146 | What tells two clusters apart | "A pseudo-ID for the cluster, set to the UID of the kube-system namespace" | https://opentelemetry.io/docs/specs/semconv/resource/k8s/ |
| E147 | Pod on the files of its node | "can access the root filesystem of the Node, mounted at /host in the Pod" | https://kubernetes.io/docs/tasks/debug/debug-cluster/kubectl-node-debug/ |
| E148 | NVIDIA's part of the host changes each container | "injects the NVIDIA Container Runtime Hook as a prestart hook into it" | https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/arch-overview.html |
| E148 | Its flaw CVE-2024-0132 | "a specifically crafted container image may gain access to the host file system" | https://cveawg.mitre.org/api/cve/CVE-2024-0132 |
| E148 | Driver from a container | "By default, the Operator deploys NVIDIA drivers as a container on the system" | https://docs.nvidia.com/datacenter/cloud-native/gpu-operator/latest/getting-started.html |
| E149 | Engine of Mirantis, release of 16 December 2026 | "MCR 25.0.21 comprises the Moby 25.0.21 and Docker CLI 25.0.7 upstream releases" | https://docs.mirantis.com/mcr/25.0/release-notes/25-0-21.html |
| E149 | Numbers that only the maker has | "containerd moves to 1.7.35m3" | https://docs.mirantis.com/mcr/25.0/release-notes/25-0-20.html |
| E149 | The record knows one line only | ""version":"< 29.3.1","status":"affected"" | https://cveawg.mitre.org/api/cve/CVE-2026-34040 |
| E150 | Engine updated, containers go on | "Live restore allows you to keep containers running across Docker daemon updates" | https://docs.docker.com/engine/daemon/live-restore/ |
| E151 | Cloud Foundry, who renews the system files | "Apps pick up on these stack changes through new releases of Cloud Foundry" | https://docs.cloudfoundry.org/devguide/deploy-apps/stacks.html |
| E151 | The exception | "you might have to manually restage it to pick up the changes" | https://docs.cloudfoundry.org/devguide/deploy-apps/stacks.html |
| E152 | Containers on a mainframe | "that are packaged as Docker container images on z/OS" | https://www.redbooks.ibm.com/abstracts/sg248457.html |
| E153 | MicroShift | "MicroShift runs as a single systemd service" | https://raw.githubusercontent.com/openshift/microshift/main/README.md |
| E154 | OpenShift at AWS | "Red Hat is responsible for the ongoing management and security of the ROSA cluster infrastructure" | https://docs.aws.amazon.com/rosa/latest/userguide/rosa-responsibilities.html |
| E154 | EKS with machines in the own house | "you manage the hybrid nodes that run in your on-premises or edge environments" | https://docs.aws.amazon.com/eks/latest/userguide/hybrid-nodes-overview.html |
| E154 | AKS in the own house | "an on-premises Kubernetes implementation of AKS" | https://learn.microsoft.com/en-us/azure/aks/aksarc/overview |
| E155 | Pods on VMware | "run workloads in TKG clusters, vSphere Pods" | https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere-supervisor/8-0/vsphere-supervisor-concepts-and-planning.html |
| E156 | Service Fabric | "Service Fabric is Microsoft's container orchestrator" | https://learn.microsoft.com/en-us/azure/service-fabric/service-fabric-containers-overview |
| E157 | Container on a machine of Google | "The container startup agent (konlet) in Compute Engine is deprecated" | https://cloud.google.com/compute/docs/containers/migrate-containers |
| E157 | App Engine flexible | "deploy your own Docker containers" | https://cloud.google.com/appengine/docs/flexible |
| E158 | Functions go on without support | "After a runtime is deprecated, you're still able to create and update functions for a limited period" | https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html |
| E159 | rkt | "all development/maintenance activities have halted" | https://raw.githubusercontent.com/rkt/rkt/master/README.md |
| E159 | Watchtower | "This project is no longer maintained" | https://raw.githubusercontent.com/containrrr/watchtower/main/README.md |
| E160 | LXC of libvirt | "has no dependency on the LXC userspace tools" | https://libvirt.org/drvlxc.html |
| E161 | A file system for each customer of a web host | "a set of tools designed to isolate each user in their own 'cage.'" | https://docs.cloudlinux.com/cloudlinuxos/cloudlinux_os_components/ |
| E162 | Panel of a web server | "to use Docker both on the local host and on remote servers" | https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/using-docker.75823/ |
| E162 | Own platform on own servers | "self-hostable platform for deploying and managing applications, databases, and services on servers you control" | https://coolify.io/docs/get-started/introduction |
| E163 | A container for each person | "enables JupyterHub to spawn single-user notebook servers" | https://raw.githubusercontent.com/jupyterhub/kubespawner/main/README.md |
| E163 | Slurm | "Slurm natively supports the requesting of unprivileged OCI Containers for jobs and steps" | https://slurm.schedmd.com/containers.html |
| E164 | Plans of their own kind | `` `CronWorkflows` are workflows that run on a schedule `` | https://raw.githubusercontent.com/argoproj/argo-workflows/main/docs/cron-workflows.md |
| E165 | Docker on a controller | "This repo contains static linked binaries of docker ce" | https://raw.githubusercontent.com/WAGO/docker-ipk/master/README.md |
| E166 | Machines for coding agents | "Each sandbox runs in a lightweight virtual machine (microVM) with its own filesystem" | https://docs.docker.com/ai/sandboxes/ |
| E167 | Container without an image | "refers to an exploded container on the file system" | https://docs.podman.io/en/latest/markdown/podman-run.1.html |
| E167 | Image made by hand | "commit a container's file changes or settings into a new image" | https://docs.docker.com/reference/cli/docker/container/commit/ |
| E168 | What a registry should answer for a name that is not there | `` An attempt to pull a nonexistent repository MUST return response code `404 Not Found` `` | https://raw.githubusercontent.com/opencontainers/distribution-spec/main/spec.md |
| E169 | Stores on a network drive | "Usually these are read/only and stored on remote network shares" | https://raw.githubusercontent.com/containers/storage/main/docs/containers-storage.conf.5.md |
| E170 | Paused containers | "this uses the freezer cgroup" | https://docs.docker.com/reference/cli/docker/container/pause/ |
| E171 | A sign in each container of Podman | "This file is located at /run/.containerenv" | https://docs.podman.io/en/latest/markdown/podman-run.1.html |
| E171 | With full rights it names the image | "the container name and ID, as well as the image name and ID that the container is based on" | https://docs.podman.io/en/latest/markdown/podman-run.1.html |
| E172 | Another base without building | "this command avoids the need to fully rebuild the app" | https://buildpacks.io/docs/for-app-developers/concepts/rebase/ |

## 6. Not verified

- **How common a way is** has a number only where E1 to E4 stand. All other words ("often", "rare") are our guess. E1 asks developers and E3 customers of one maker: neither is a picture of the customers of Provaset.
- **Nothing in sections 3.2 to 3.18 was run,** except the snaps, the chroot, and Docker in `host.md`. Paths are from the makers. Which of them an account without rights may open is known for Docker only.
- **The snap sample was picked by hand,** not at random: 26 snaps below 30 MB of the stable channel, processor `amd64`. Large desktop programs are not in it. In the snap of curl all 129 files are open to every account by their mode. No Ubuntu machine with snaps was looked at.
- **Azure without a digest** was read from the pages of the interface, not from an answer of Azure. Another call could name it.
- **Pages that refused us, and were not reached another way:** OpenVZ (certificate has run out, connection reset), IBM on AIX, Cisco on IOS XR and NX-OS, Red Hat on OpenShift (OKD's pages were read in its place), Juniper, QNAP's and Synology's manuals (only their product pages), the package list of Container-Optimized OS. MikroTik's old address leads to its new manual, which was read.
- **No page was opened for:** Swarm's future, Lima, OrbStack, Finch, Railway, Code Engine, MicroK8s, Shifter, Sarus, Singularity CE, CasaOS, Umbrel, OpenMediaVault, Arista, Junos Evolved, OpenWrt, Siemens, Quay, Nexus, Zot, Gitea, Hauler, Kairos, Elemental, `schroot`, Firejail, Conda, App-V, HP-UX, Batch and Beanstalk. What the table says about them is assumed. Some of their pages were opened and gave no sentence that the table needs.
- Which rights Synology, QNAP, balena and TrueNAS can give for reading only. "No small right known" is not "there is none".
- Whether the sentence "a question to a cache can make it fetch" holds when only a digest is asked for.
- Whether `freebsd-version -j` and `pkg -j` need root.
- The size in section 4, line 9, is an estimate.
- **Second look:** none of the 20 new ways was run. How common they are, and section 4.3, is general knowledge. Pages that refused us: IBM's manual of z/OS (a book of IBM was read in its place), CODESYS, Phoenix Contact, Red Hat on Ansible. What the table says about Portainer, Dokku, CapRover, Tekton, jailed shells, CODESYS, and containers on ctrlX is assumed: their pages gave no sentence that it needs, or were not opened. vSphere Pods are named on the page that was read and not described there.
- How a scan tells that a port leads into a container (cont-02) was not tried. With Docker's default its own proxy holds the port. Where the proxy is switched off no program holds it (`host.md` 3.3). Podman and Kubernetes were not looked at.
- That btrfs, zfs, vfs and device mapper print no layers, that `commit` leaves no sign, and that a paused container can be read as any other.
- Whether the flaw CVE-2026-34040 is mended in Moby 25.0.21. The point of section 0, line 7, is only that the record does not say.

## 7. To repeat

- **Quotations:** each page was loaded once on 2026-12-25 without an account, turned into text, and each quotation searched in it, with spaces made equal. 188 of 188 were found. Survey numbers of E1 were read from the drawing in the page.
- **Snaps:** `https://api.snapcraft.io/v2/snaps/info/<name>?fields=revision,version,download,base&architecture=amd64` with the header `Snap-Device-Series: 16`, then the file itself, read with a library for SquashFS. Nothing was started or installed. With a list (`/snap/manifest.yaml`, key `primed-stage-packages`): curl, jq, yq, htop, btop, tree, jump, kubectl, helm, mosquitto, nmap, tcpdump, canonical-livepatch, shellcheck, shfmt, httpie, rclone, snap-store, wormhole. Without: hello-world, ripgrep, glow, amazon-ssm-agent, restic, adguard-home, go-example-webserver. `core24` revision 2322: `/usr/share/snappy/dpkg.list`.
- **Of the 19 lists, 8 name a package.** The other 11 are empty: the program is one file or was built from its own sources. An empty list is "names no package", not "has no flaws".
- **Second look, 2026-12-26 (UTC):** 67 more quotations from 63 pages, compared by a program, all found. **Sandbox:** `unshare -m`, a new tmpfs, `/usr` of the machine in it, `pivot_root`, `sleep`, read as account 65534: last line with mount point `/` was `0:215 / / ... tmpfs`, the group was `/`. **Machine number:** hash of `/etc/machine-id` of the containers that others ran on the build machine, only compared, not kept: two containers of one image had the same one. **Registries:** `GET /v2/<name that does not exist>/manifests/latest`, one question to each of six. Docker Hub was asked with its public token, and ghcr.io refused the question for a token already.
- **chroot:** `sleep` with its three libraries in a directory, started with `chroot`, read as account 65534 without groups and rights: `mountinfo` 0 lines, `cmdline` and `status` open, `root` closed. No container was started.

## 8. More situations

In the form of `docs/situations.yaml` and checked with the rules of `docs/situations_test.go`, rebuilt as a small program because nothing was built here. Names begin with `cont-`, so that they do not meet the numbers that `host.md` proposes. **The rows that count now stand in `situations.yaml` beside this file**, with other stages for many of them. These here stay as they were found, and 4.1 as well.

"today" is the state of this branch. Where `v1-containers` does more, `note` says so. **Where the rows come from:** a volume over the program E141, software at the start E142, another maker's engine E149, engine updated and containers not E150, address of its own E140, other `/` E135 and E136, node with the files of the machine E147, driver E148, machine number E137, name of a cluster E146, name of an image E144, two digests and a digest of a copy (`images.md` 1 and 8), processor E145, day of an image E143, store on a network drive E169, files on demand E139, answers of registries E168 and [M], plans of their own kind E164, buildpacks E172, paused E170, directory in the place of an image E167. The others follow from the files named in section 0.

guest-01 (kernel of a container), guest-05 (one image on 200 nodes), same-02 (machine number twice) and sys-12 (clock) are there already, and the rows below only add what they leave out.

```yaml
situations:
  # A machine that counts as checked although most of its software was not read
  - id: cont-01
    name: "Most of the software of a machine is in containers"
    seen_by: "Number of containers, and ports that no program of the machine holds"
    does: less
    how: "The machine counts as checked in part until each container was read. The number stands beside the date of its last check, on the board and in the report"
    says: "The system was checked. 12 containers on it were not"
    you_can: "Allow the reader, or add the registry"
    today: "no"
    note: "branch v1-containers counts them and names them as a gap of the report. Mark on the board: not looked at"
    stage: "18"
    fault: has-containers
    test: {at: U, open: "18"}
    from: "containers/all-ways 8"
  - id: cont-02
    name: "A port of the machine leads to a program in a container"
    seen_by: "Docker's proxy or no program of the machine holds the port that answered"
    does: less
    how: "The login speaks for programs of the machine only. What was seen from outside on this port stays open, also when the machine has the same product in a repaired version"
    says: "Port 8080 leads to a container. The check of the machine says nothing about it"
    you_can: "Allow the reader, or add the registry"
    today: "no"
    note: "PLATFORMS 2.7: the answer of the login replaces the one from outside, for each product"
    stage: "P6"
    fault: port-of-a-container
    test: {at: C, open: "P6"}
    from: "containers/all-ways 8"
  - id: cont-03
    name: "The program lies on a volume and not in the image"
    seen_by: "A mount over the place of the program: `mountinfo`, or the volumes of the pod"
    does: less
    how: "What the image has at this place does not count, neither as a flaw nor as repaired. The program is not read"
    says: "WordPress runs from a volume here. The version in the image is not the one that runs"
    you_can: "Look at the version in the program itself"
    today: "no"
    stage: "P26"
    fault: program-on-a-volume
    test: {at: C, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-04
    name: "The container loads software when it starts"
    seen_by: "Package list differs from the one of the image, or a name of a variable that is known for it (`DOCKER_MODS`)"
    does: less
    how: "Only the reader sees it. An image from the registry never clears a finding of such a container"
    says: "This container loads more software at its start. That part is in no image"
    today: "no"
    stage: "P17"
    fault: loads-at-start
    test: {at: C, open: "P17"}
    from: "containers/all-ways 8"
  - id: cont-05
    name: "The program that runs was put in by another container"
    seen_by: "The program lies on another mount than `/`: a shared directory that an init container filled"
    does: less
    how: "Its image is that of the other container. Read there when the cluster names it, else not known"
    says: "The program that runs here comes from the container agent-init"
    today: "planned"
    stage: "P28"
    fault: program-from-init
    test: {at: U, open: "P28"}
    from: "containers/all-ways 8"
  - id: cont-06
    name: "An image names its system and has no package list"
    seen_by: "`os-release` is there, the list of dpkg, rpm or apk is not"
    does: less
    how: "Not known, never without findings. Programs in it are named as in the row for programs without a package"
    says: "Debian 12 without a package list. What it contains is not known"
    you_can: "Ask who builds the image for its list"
    today: "part"
    note: "the list is then unknown, with its reason (internal/collect/pkg.go). Not tried for an image"
    stage: "P26"
    fault: no-package-list
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-07
    name: "The system in an image has no support any more"
    seen_by: "Release in the table of ends of support, or no rows for it"
    does: less
    how: "A finding by itself. The feeds have dropped the release, so few flaws are not a good sign"
    says: "Debian 10 in this image gets no repairs any more. New flaws are not listed for it"
    you_can: "Newer base"
    today: "part"
    note: "works for a machine and an unpacked image. Not tried for images"
    stage: "P26"
    fault: old-release
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  # One flaw counted a thousand times
  - id: cont-08
    name: "One flaw in one image with 1,000 copies"
    seen_by: "Digest, or list of layers on one machine"
    does: goes_on
    how: "One finding for the line of the image. Places are a number under it, copies a number under a place. One message"
    says: "1 flaw in 1 image, in 3 places with 1,000 copies"
    you_can: "New image once"
    today: "planned"
    note: "guest-05 says it for 200 nodes, this row for copies in one place"
    stage: "P26"
    fault: many-copies
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-09
    name: "The same image is seen on the machine, in the cluster and in the registry"
    seen_by: "List of the unpacked layers (`diff_ids`), else a digest of the same kind"
    does: goes_on
    how: "One image with three ways to see it. The way that saw what runs decides, the others add names"
    silent: "the page of the image names the ways"
    today: "planned"
    stage: "P28"
    fault: seen-three-times
    test: {at: U, open: "P28"}
    from: "containers/all-ways 8"
  - id: cont-10
    name: "One flaw of a base in 40 images"
    seen_by: "Same first layers"
    does: goes_on
    how: "40 findings stay, because each image has to be built. One line and one message for the base"
    says: "1 base, 40 images: build them again on the base of 18 December"
    you_can: "Base first, then the images"
    today: "planned"
    stage: "P26"
    fault: shared-base
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-11
    name: "Copies come and go with the load"
    seen_by: "Same image and same place, another number"
    does: goes_on
    how: "A new copy of a known image opens nothing and sends nothing. A copy less closes nothing"
    silent: "only the number changes"
    today: "planned"
    stage: "P28"
    fault: copies-change
    test: {at: U, open: "P28"}
    from: "containers/all-ways 8"
  # A repaired image and an old container
  - id: cont-12
    name: "The image is repaired, the container still runs the old one"
    seen_by: "Contents or digest of the place against the newest build of its line"
    does: goes_on
    how: "The finding stays open until the place runs the new build. A good image in the registry closes nothing"
    says: "The new image is there since 18 December. This container still runs the old one"
    you_can: "Replace the container"
    today: "planned"
    stage: "P26"
    fault: old-container
    test: {at: C, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-13
    name: "The container was started again and not replaced"
    seen_by: "New start time, same contents"
    does: goes_on
    how: "A start time is never a proof of a repair. Only the contents are"
    says: "Started again today, still from the old image"
    you_can: "Replace it, a new start is not enough"
    today: "no"
    stage: "P17"
    fault: only-restarted
    test: {at: C, open: "P17"}
    from: "containers/all-ways 8"
  - id: cont-14
    name: "The old image can come back"
    seen_by: "Stopped container, workload with zero copies, older revision, old image under the same tag on a node"
    does: less
    how: "Repaired is said for what runs. What can start again is named, and where it can not be seen that is said too"
    says: "Repaired where it runs. Stopped containers can not be seen here"
    today: "planned"
    note: "images.md 10.4 asks for it in a cluster. On a machine nobody can answer without the right disk"
    stage: "P28"
    fault: stopped-container
    test: {at: C, open: "P28"}
    from: "containers/all-ways 8"
  - id: cont-15
    name: "The engine was updated, its containers run on"
    seen_by: "Helper process of a container is older than the program file of the engine"
    does: goes_on
    how: "Flaws of the engine and of its helper stay open for these containers, as with any program that waits for a restart"
    says: "Docker is updated. 9 containers were started before and still use the old helper"
    you_can: "Start them again"
    today: "no"
    note: "`instances` does this for 16 servers (replaced), not for engines"
    stage: "2"
    fault: live-restore
    test: {at: V, open: "2"}
    from: "containers/all-ways 8"
  - id: cont-16
    name: "Something renews the containers by itself"
    seen_by: "Other contents under the same name, and a helper such as Watchtower, `AutoUpdate=` or a panel"
    does: goes_on
    how: "Findings close by the new contents, never by the helper being there. The history has the day"
    says: "Renewed by itself on 20 December. 12 findings are gone, 2 are new"
    today: "no"
    stage: "P26"
    fault: renews-itself
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  # A container that was gone before the scan
  - id: cont-17
    name: "It ran and was gone before the scan, and left a trace"
    seen_by: "Ended pod or task, template of a cron job, Quadlet or compose file"
    does: less
    how: "Judged from the trace, with the day. A name without a digest is a perhaps"
    says: "Not running now. Last seen on 24 December, image known from that run"
    today: "planned"
    stage: "P28"
    fault: gone-with-trace
    test: {at: U, open: "P28"}
    from: "containers/all-ways 8"
  - id: cont-18
    name: "It ran between two scans and left nothing"
    seen_by: "Nothing"
    does: cannot
    how: "No way without a right that we refuse. `watch` in a cluster sees it, when a person switches it on"
    silent: "each page says that the numbers are those of one moment, with the hour"
    today: never
    test: {at: U}
    from: "containers/all-ways 8"
  - id: cont-19
    name: "A container of the last scan is not there now"
    seen_by: "The process list was whole and the machine was read well"
    does: goes_on
    how: "Its findings are gone, not repaired. When it comes back they have their first day again"
    says: "Not here any more since 20 December. That is no repair"
    today: "no"
    stage: "18"
    fault: container-gone
    test: {at: U, open: "18"}
    from: "containers/all-ways 8"
  - id: cont-20
    name: "A container ends and starts again all the time"
    seen_by: "`restartCount` in a cluster. On a machine a young process 1 at each scan"
    does: goes_on
    how: "One place, not one for each start. Key is place and image, never the number of the container"
    says: "web starts again and again. It is counted once"
    you_can: "Look at its log"
    today: "planned"
    stage: "P28"
    fault: restart-loop
    test: {at: U, open: "P28"}
    from: "containers/all-ways 8"
  # Two engines, and stores that look alike
  - id: cont-21
    name: "Two engines on one machine"
    seen_by: "Groups of two engines"
    does: goes_on
    how: "Counted and named apart. Both engines are judged"
    says: "7 with Docker, 4 with Podman. Both have to be kept up to date"
    today: "no"
    note: "branch v1-containers counts by engine and does not judge the second one"
    stage: "2"
    fault: two-engines
    test: {at: U, open: "2"}
    from: "containers/all-ways 8"
  - id: cont-22
    name: "Two stores have lists of layers that look the same"
    seen_by: "Short paths such as `lowerdir=12/fs:11/fs`"
    does: goes_on
    how: "The key of an image on a machine is engine, account and list, never the list alone"
    silent: "two images stay two"
    today: "no"
    stage: "2"
    fault: same-layer-numbers
    test: {at: U, open: "2"}
    from: "containers/all-ways 8"
  - id: cont-23
    name: "The store does not show its layers (btrfs, zfs, vfs, device mapper)"
    seen_by: "Type of the mount at `/`"
    does: less
    how: "Containers are counted, images are not. With the reader they are grouped by package list"
    says: "31 containers. From how many images is not known"
    today: "no"
    stage: "2"
    fault: no-layers
    test: {at: V, open: "2"}
    from: "containers/all-ways 8"
  - id: cont-24
    name: "The engine is a build of another maker with the same kind of number"
    seen_by: "Vendor of the package, title of the version command"
    does: less
    how: "Ranges of Docker do not speak about it. Not known until a row names this line of versions"
    says: "Docker engine 25.0.21 of Mirantis. The list of flaws does not speak about this line"
    you_can: "Look at the notes of the maker"
    today: "no"
    stage: "P2"
    fault: other-maker
    test: {at: U, open: "P2"}
    from: "containers/all-ways 8"
  # A container that looks like a machine, and a machine that is one
  - id: cont-25
    name: "A container has an address of its own in the network"
    seen_by: "Hardware address made by software, or an address that the page of a container host names"
    does: goes_on
    how: "Stays a sighting of its machine and never becomes a device by itself. What answers there belongs to the container"
    says: "This address is a container on nas-1, not a machine"
    you_can: "Say which machine it runs on"
    today: "no"
    stage: "P4"
    fault: own-address
    test: {at: C, open: "P4"}
    from: "containers/all-ways 8"
  - id: cont-26
    name: "A range of the network holds pods and not machines"
    seen_by: "Range named by the cloud or the cluster, or thousands of addresses that live for hours"
    does: refuses
    how: "Not searched. The cluster is asked instead. Addresses from there are never counted as devices or as missing"
    says: "10.20.0.0/16 belongs to pods. We ask the cluster and do not search there"
    you_can: "Add the cluster"
    today: "no"
    stage: "P3"
    fault: range-of-pods
    test: {at: U, open: "P3"}
    from: "containers/all-ways 8"
  - id: cont-27
    name: "A machine of the list is a container made from an image"
    seen_by: "From inside: `/` made of layers, `/.dockerenv` or `/run/.containerenv`. Not for LXC and its family"
    does: goes_on
    how: "Read as today. The findings go to the image, and the text says new image in the place of an update"
    says: "This is a container. An update inside is lost when it is replaced"
    you_can: "Add its machine and its image"
    today: "part"
    note: "guest-01 says it for the kernel only"
    stage: "P26"
    fault: is-container
    test: {at: C, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-28
    name: "This machine is a node of a cluster that is not in the list"
    seen_by: "A kubelet runs"
    does: goes_on
    how: "The node is judged. Its pods are counted and not read"
    says: "This machine belongs to a cluster that we do not know. 41 pods were not read"
    you_can: "Add the cluster"
    today: "planned"
    stage: "P28"
    fault: unknown-cluster
    test: {at: U, open: "P28"}
    from: "containers/all-ways 8"
  # Is it a container at all
  - id: cont-29
    name: "A program has another `/` and is no container (sandbox, snap, Flatpak)"
    seen_by: "No engine in its group, and `/` is not made of layers of a store"
    does: goes_on
    how: "Not counted. A snap is a bundle, a sandbox with files of the machine belongs to the machine"
    silent: "nothing is lost"
    today: "no"
    note: "branch v1-containers looks at groups only and does not count them"
    stage: "2"
    fault: other-root
    test: {at: C, how: "`unshare` with an empty root and `/usr` of the machine", open: "2"}
    from: "containers/all-ways 8"
  - id: cont-30
    name: "A service process sits in an empty directory (sshd before a login, Dovecot)"
    seen_by: "Empty `mountinfo`, and the start file names an empty directory"
    does: goes_on
    how: "That is a protection. It holds no copies of libraries, so nothing is said about old ones"
    silent: "nothing is lost"
    today: "no"
    stage: "7"
    fault: empty-root
    test: {at: C, open: "7"}
    from: "containers/all-ways 8"
  - id: cont-31
    name: "A container has no group of its own"
    seen_by: "`/` made of layers and numbers of its own, but no engine in the group (`--cgroups=disabled`)"
    does: goes_on
    how: "Counted, with the sentence that its engine is not known"
    says: "2 containers run here that do not say which engine started them"
    today: "no"
    note: "groups alone miss it"
    stage: "2"
    fault: no-group
    test: {at: V, open: "2"}
    from: "containers/all-ways 8"
  - id: cont-32
    name: "A program of a container works on the files of the machine"
    seen_by: "Group of a container, but `/` of the machine (`kubectl debug node`, `chroot /host`)"
    does: goes_on
    how: "Its files are those of the machine and are judged there. It is no program of the image"
    says: "The container node-debugger works here with the files of the machine"
    you_can: "End it when the work is done"
    today: "no"
    stage: "2"
    fault: container-on-host-files
    test: {at: U, open: "2"}
    from: "containers/all-ways 8"
  - id: cont-33
    name: "A container brings programs or drivers to the machine"
    seen_by: "Program or kernel module that no package owns, on a machine with an operator for it"
    does: goes_on
    how: "Finding of the machine. The repair is a new version of the container that brings it"
    says: "The graphics driver was put here by a container. Renew it there, not on the machine"
    today: "planned"
    stage: "P28"
    fault: driver-from-container
    test: {at: D, open: "P28"}
    from: "containers/all-ways 8"
  - id: cont-34
    name: "The helper of a pod (`pause`) looks like a container"
    seen_by: "Name of the program, one for each pod"
    does: goes_on
    how: "Not counted, and by the same rule in the cluster and on the node. Else the node always has more containers than the cluster knows"
    silent: "it holds no software of the customer"
    today: "no"
    note: "branch v1-containers counts them, host.md says not to"
    stage: "2"
    fault: pod-helper
    test: {at: U, open: "2"}
    from: "containers/all-ways 8"
  - id: cont-35
    name: "A container is paused"
    seen_by: "State of its group (freezer)"
    does: goes_on
    how: "Counts as running: it goes on with one command. Its files are read as those of the others"
    says: "1 of 12 containers is paused"
    today: "no"
    stage: "2"
    fault: paused
    test: {at: C, open: "2"}
    from: "containers/all-ways 8"
  # A name or a number that is used twice
  - id: cont-36
    name: "Containers of one image have the same machine number"
    seen_by: "Keyed hash of `/etc/machine-id`, in a place"
    does: goes_on
    how: "Never used for places. For guests a number that is there twice joins nothing (same-02)"
    silent: "each place stays what it is"
    today: "planned"
    stage: "P4"
    fault: same-machine-id
    test: {at: C, open: "P4"}
    from: "containers/all-ways 8"
  - id: cont-37
    name: "A work box has the machine number of its host (Toolbx, Distrobox)"
    seen_by: "Same number, and seen inside of that host"
    does: goes_on
    how: "A guest of this host, never the same machine. Else its findings and those of the host would overwrite each other"
    says: "Work box fedora-43 on laptop-7"
    today: "planned"
    stage: "P4"
    fault: number-of-the-host
    test: {at: V, open: "P4"}
    from: "containers/all-ways 8"
  - id: cont-38
    name: "Two containers have one name"
    seen_by: "Same name on two machines, or with two accounts or engines on one"
    does: goes_on
    how: "A name counts only together with machine, engine and account"
    silent: "the page always names all four"
    today: "no"
    stage: "18"
    fault: same-name
    test: {at: U, open: "18"}
    from: "containers/all-ways 8"
  - id: cont-39
    name: "Two clusters have one name, or a cluster was built again"
    seen_by: "Other number (UID) of the namespace `kube-system`"
    does: person
    how: "Two clusters until a person says that one follows the other. The findings of the old one stay"
    says: "This is not the cluster prod that we know. Was it built again?"
    you_can: "Yes, or give it another name"
    today: "planned"
    stage: "P28"
    fault: other-cluster
    test: {at: U, open: "P28"}
    from: "containers/all-ways 8"
  - id: cont-40
    name: "An image name does not say its registry"
    seen_by: "No host in front of the name, and no digest from the engine"
    does: refuses
    how: "Not looked up anywhere. At Docker Hub the name can belong to somebody else, and the question would tell outsiders a name of the customer"
    says: "shop:latest does not say where it comes from. We did not look it up"
    you_can: "Name the registry"
    today: "planned"
    stage: "P26"
    fault: short-name
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-41
    name: "The image exists on this machine only"
    seen_by: "Compose file with `build`, engine without a digest of a registry, `docker commit`"
    does: less
    how: "Read from the running container, with the reader. Without it not known"
    says: "Built on this machine and in no registry. It was not read"
    you_can: "Allow the reader"
    today: "planned"
    stage: "P17"
    fault: local-image
    test: {at: C, open: "P17"}
    from: "containers/all-ways 8"
  - id: cont-42
    name: "One image has two digests"
    seen_by: "List for all processors against the entry for one, or packed again on its way to another registry"
    does: goes_on
    how: "Compared by the list of the unpacked layers. A different digest alone never says other contents, or a new version"
    silent: "one image stays one"
    today: "planned"
    stage: "P26"
    fault: two-digests
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  # Processor and clock
  - id: cont-43
    name: "The container runs for another processor than its machine"
    seen_by: "Head of the program file against the processor of the machine"
    does: goes_on
    how: "Judges the entry that runs, not the one that fits the node"
    says: "An image for amd64 runs on this arm64 machine"
    today: "planned"
    note: "images.md 8 takes the processor of the node"
    stage: "P26"
    fault: other-processor
    test: {at: V, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-44
    name: "One tag, two processors, two states"
    seen_by: "Package lists of the entries differ"
    does: goes_on
    how: "Read for each processor that runs. One finding with the processor beside it. Repaired only when both are"
    says: "Repaired for amd64. The entry for arm64 is one build older"
    today: "planned"
    stage: "P26"
    fault: processors-differ
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-45
    name: "The image says that it was built in 1970 or 1980, or nothing"
    seen_by: "Field `created`"
    does: other_way
    how: "The day is that on which we saw this digest first. An image is never called forgotten because of this field"
    says: "This image does not say when it was built. We know it since 3 March"
    today: "planned"
    stage: "P26"
    fault: no-build-day
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-46
    name: "The clock of the machine is wrong, and the reader wrote a time"
    seen_by: "Time in the document against ours, and a number that rises with each document"
    does: less
    how: "Age is counted from the last document that was new for us. The time in it alone never makes facts fresh"
    says: "Its clock is 3 h ahead. The age of what is inside its containers is not certain"
    you_can: "Time server"
    today: "planned"
    note: "sys-12 for the machine itself"
    stage: "P17"
    fault: clock-wrong
    test: {at: U, open: "P17"}
    from: "containers/all-ways 8"
  # Stores and registries
  - id: cont-47
    name: "The store of the engine lies on a network drive"
    seen_by: "Type of the mount below the store or below `/` of the container"
    does: less
    how: "Not opened, a dead server would hold the reader. The registry is asked when a digest is known"
    says: "Its images lie on a network drive. Not read"
    today: "planned"
    stage: "P17"
    fault: store-on-network
    test: {at: V, how: "NFS stopped", open: "P17"}
    from: "containers/all-ways 8"
  - id: cont-48
    name: "The files of a container come only when they are read"
    seen_by: "Name of the store in `lowerdir`, or a FUSE file system below the layers"
    does: other_way
    how: "Read from the registry by digest. A look into the container would load from the network, and can hang"
    says: "Its files are fetched piece by piece. We read the image in the registry"
    today: "planned"
    stage: "P26"
    fault: lazy-layers
    test: {at: V, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-49
    name: "A registry refuses one name and not the key"
    seen_by: "401 or 403 for one image, while others work with the same key"
    does: less
    how: "Many registries answer so for an image that they do not have. The key is not stopped, the last reading stays"
    says: "The registry does not say whether shop/api is gone or closed to us"
    you_can: "Look whether it is still there"
    today: "planned"
    note: "images.md 10.6 takes 401 for a bad key and 404 for gone"
    stage: "P26"
    fault: one-name-refused
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-50
    name: "The registry can be reached from the machines and not from the console"
    seen_by: "No answer here, and its images run there"
    does: less
    how: "Images are named and counted as not checked. Nothing goes through a machine of the customer"
    says: "registry.example can not be reached from here. 120 images were not read"
    you_can: "Scan engine in that network, or a saved image"
    today: "planned"
    stage: "P26"
    fault: registry-elsewhere
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  # Who may change it, and what we may show
  - id: cont-51
    name: "Pods come from objects of their own kind (Argo, Tekton, notebooks)"
    seen_by: "Owner of a pod is of a kind that our role does not list"
    does: less
    how: "Images are known only from pods that we saw. The kind is named, and that its plans were not read"
    says: "Workflows start pods here. We know the images of those that ran while we looked"
    you_can: "Allow one more kind"
    today: "planned"
    stage: "P28"
    fault: own-kind
    test: {at: U, open: "P28"}
    from: "containers/all-ways 8"
  - id: cont-52
    name: "An image was built without a build file (buildpacks)"
    seen_by: "Labels `io.buildpacks.*`, confirmed by its layers"
    does: goes_on
    how: "The base can be exchanged below the program. The page names that way and not a line FROM"
    says: "The base of this image can be exchanged without building the program again"
    you_can: "`pack rebase`"
    today: "planned"
    stage: "P26"
    fault: buildpack-image
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
  - id: cont-53
    name: "Only the maker may change the device or the product"
    seen_by: "Tag or label of the maker: medical device, controller, appliance"
    does: goes_on
    how: "No sentence that asks the owner to change an image. The task is a question to the maker, the protection is the network"
    says: "Only the maker may renew these 23 containers. The task is a question to the maker"
    today: "no"
    stage: "18"
    fault: maker-only
    test: {at: U, open: "18"}
    from: "containers/all-ways 8"
  - id: cont-54
    name: "Containers of private persons or of other customers"
    seen_by: "Account of the container, rule for this machine"
    does: refuses
    how: "Counted by account, no names and no contents, unless a rule allows it"
    says: "14 containers of 9 accounts. Only counted, by a rule of this machine"
    you_can: "Change the rule"
    today: "no"
    stage: "6"
    fault: private-containers
    test: {at: U, open: "6"}
    from: "containers/all-ways 8"
  - id: cont-55
    name: "A container runs from a directory and has no image"
    seen_by: "`/` is a plain directory or an overlay of one, no layers of a store (`podman run --rootfs`)"
    does: less
    how: "There is nothing to build again and no registry to ask. Read with the reader, as a place of its own"
    says: "1 container has no image. It runs from a directory on this machine"
    today: "planned"
    stage: "P17"
    fault: no-image
    test: {at: V, open: "P17"}
    from: "containers/all-ways 8"
  - id: cont-56
    name: "Provaset itself is one of the containers"
    seen_by: "Label of our image"
    does: goes_on
    how: "Counted and judged like the others. Never left out in silence"
    says: "Provaset runs here too. 2 findings are ours: take version 1.4"
    you_can: "Update Provaset"
    today: "planned"
    stage: "P26"
    fault: own-container
    test: {at: U, open: "P26"}
    from: "containers/all-ways 8"
```
