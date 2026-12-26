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
| Kubernetes | Let your cluster admin create one role from a file of 20 lines | Whoever steals it sees the names of what runs, no password and no content | Stage 28 |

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
