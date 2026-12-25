# Images, registries, Kubernetes, and what a person does with them

Date: 2026-12-25 (UTC). Research and proposal. No code of the product was changed, no system of anybody was scanned. Neighbour file: `host.md` (containers on a machine that is read over SSH).

Marks: **[M]** measured here today, **[R]** read in our code or contracts, **[C]** cited from the maker, number in section 14, **[D]** a proposal, **[A]** assumed, to be checked.

## 0. For the owner

1. **An image can be read without running it and without touching the machine it runs on.** Five public official images, 365 MB to download, were read in 17 seconds with one processor and at most 33 MB of memory. Of 1,048 MB of content about 7 MB have to be kept [M]. The load falls on the registry and on our engine, never on production.
2. **The package list is only half of an image.** In four of five images the program for which the image exists (Node.js, Tomcat, Python, Traefik) belongs to no package [M]. Today we say nothing about it. The worst case: the image of CoreDNS 1.12.1 gives "findings: none", exit code 0 and no warning, while public Go data name 124 flaws in what it is built from [M]. **That is an answer that looks safe and is not. It has to be repaired before anybody scans images with Provaset** (section 5).
3. **"What do I do now" is the product, not the list.** 386 flaws of system packages in five images, 305 of them have no fix anywhere [M]. The 85 flaws of `traefik:v3.6` become 4 with the maker's current line, `v3.7`. Building again on the newest base would end 12 [M]. Provaset can work this out, because it can read the candidate too.
4. **One finding for each image and flaw, with its places.** Never `apt upgrade` in a container. The remedy is one of seven sentences (section 4).
5. **A finding belongs to the line of an image and not to its digest.** Each build has a new digest. If the digest were the key, every nightly build would close and open everything, and no due date would ever be reached.
6. **Kubernetes needs one small role: `get` and `list` on seven kinds of objects.** No secrets, no ConfigMaps, and never `nodes/proxy`, which looks like reading and allows running commands [C1].
7. **An image never becomes fixed.** It goes out of use. Proof means: every place that ran the old digest is seen with a new one, and the new one was read.

**What you have to decide** is in section 12.

## 1. Measured on five public official images [M]

`linux/amd64`, Docker Hub, by digest. 716 lines of own Go code with nothing but the standard library, one processor, `nice -n 15`, on a busy machine. Every manifest, configuration and layer was checked against its digest. Version rows: the signed test set of 2026-12-25. Our reader ran unchanged as `rootfs:`.

| Image | Base, by its own statement | Layers | Packed / unpacked MB | Kept MB | Seconds | CPU s | Memory MB | Requests |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `python:3.13-alpine` | `alpine:3.25` | 4 | 17 / 48 | 0.7 | 1.7 | 0.4 | 22 | 10 |
| `nginx:stable` | `debian:trixie-slim` | 7 | 64 / 167 | 1.0 | 3.2 | 1.4 | 25 | 13 |
| `traefik:v3.6` | `alpine:3.24` | 4 | 55 / 194 | 0.5 | 2.9 | 1.3 | 21 | 10 |
| `node:22-bookworm-slim` | `debian:bookworm-slim` | 5 | 80 / 232 | 0.7 | 3.4 | 1.8 | 25 | 11 |
| `tomcat:10.1-jre21` | `eclipse-temurin:21-jre-resolute`, which stands on `ubuntu:26.04` | 11 | 149 / 407 | 4.2 | 6.1 | 2.9 | 33 | 17 |

| Image | Packages, of these from the base | Flaws "exposed" by version | Fix exists, in the base | Fix exists, in own layers | No fix anywhere | "Cannot be told" | Flaws in libraries |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `python` | 29, 16 | 5 | 4 | 1 | 0 | 2 | 0 (`pip`) |
| `nginx` | 151, 78 | 180 | 0 | 0 | 180 | 111 | not looked at |
| `traefik` | 18, 16 | 31 | 31 | 0 | 0 | 2 | 54 in one Go program with 349 modules, 28 of them in Go's own library |
| `node` | 88, 88 | 72 | 0 | 0 | 72 | 10 | 53, all inside of `npm` and `corepack`, none in a program of a customer |
| `tomcat` | 141, 124 unchanged | 98 | 42 | 3 | 53 | 5 | 7 in `pebble`, a Go program that Canonical puts into `ubuntu:26.04` outside of any package |
| Sum | | **386** | 77 | 4 | **305** | 130 | 114 |

"Exposed" is what the rows say about versions. Nothing was run, so nobody can say from this whether a flaw is reachable. Flaws in libraries come from the public OSV interface, asked with names and versions of these public images only.

**What we learned, beyond the numbers**

| Observation [M] | Meaning |
| --- | --- |
| All five name their base with digest. The layers of that base are the first layers of the image in five of five | The base can be proven and does not have to be guessed |
| The digest named there is that of the image for one processor. The digest behind the tag is that of the list for all processors | Comparing the two directly says "base has changed" for every image. Always compare the same kind |
| Four of five stand on the newest build of their base. `traefik:v3.6` stands on the `alpine:3.24` of 16 June, the tag is from 5 November | Two different sentences: "wait" and "build again" |
| `traefik:v3.6` was last pushed on 2 August, `v3.7` on 20 December. System flaws 31 against 4, library flaws 54 against 0 | A tag can be left behind by its maker without a word. The day of the last push belongs on the page |
| `tomcat` carries the labels `title=ubuntu`, `version=26.04` | Labels are inherited from the base. A label never names a product or a version |
| `amd64` and `arm64` of `nginx:stable` and `python:3.13-alpine`: the same flaws, two build numbers differ. `riscv64` was built two days later | One processor speaks for the others almost always, and not always. We read what runs |
| `nginx`, `postgres:17` and `redis:8` share one layer of 30 MB | A layer is read once. Over eight images that saves 10% of the download |
| `public.ecr.aws` answered 429 to our fourth request without a login | Slowing down is the normal case, not the exception |

## 2. Decisions [D]

| # | Subject | Decision |
| --- | --- | --- |
| I1 | Way in | A new transport `image`. It reads from a registry by digest and holds the file tree in memory: names, kinds, modes and sizes of all files, contents of a few. **Nothing is unpacked to a disk**, so most hostile archives have nothing to attack |
| I2 | What is asked | A tag is asked with `HEAD` and turned into a digest. From then on only the digest counts, and each byte is checked against it |
| I3 | Which registries | Only those an admin has entered by name, like `allowed_networks`. An image from another one is listed as "registry not set up" |
| I4 | What was not read | Is unknown and named, per layer and per file. A program that belongs to no package and that we could not judge is named on the page and in the report, and the image is then never "without findings" |
| I5 | What we keep | The facts of each layer under its digest, the index of files, the judged package list. Not the layers. New version data are answered from the facts without asking the registry again (stage 7 of SCAN_CONTROL) |
| I6 | Who can repair | Each flaw has a place (base, own layer, program of a publisher, own library) and the engine reads the candidate image before it promises anything |
| I7 | Bases | We read the usual public bases ourselves and ship the result as signed content: list of layers, tag, day, digest. A customer then sees "your base has moved" without his console telling Docker Hub what he uses |
| I8 | Statements of publishers | SBOM: adds what we cannot see, never takes away. VEX: shown beside the finding, never a "not affected" of ours. Section 6 |
| I9 | Kubernetes | A client with a fixed list of `GET` paths and a decoder that knows only the fields of section 9.2. Everything else in an answer is dropped while it is read |
| I10 | Identity | Line, digest, place (section 10.1). Findings, dates, comments and exceptions hang on the line |
| I11 | Kernel | Never a finding of an image. It belongs to the node [R, SPEC 5] |
| I12 | "Not exposed" | Never said from an image alone: the start command, mounted files and variables of the place can change every setting. Offline it is not allowed today either [R] |

## 3. Reading an image from a registry

### 3.1 The way

| Step | Request | Rule |
| --- | --- | --- |
| 1 | `HEAD /v2/<name>/manifests/<tag>` | Gives the digest. On Docker Hub such a "version check" does not count as a pull [C2]. Once a day for each tag in use |
| 2 | On 401: token | Scope `repository:<name>:pull` and nothing more. **The registry names the address where the password goes (`realm`).** It must be on the list of that registry in our code or configuration, or nothing is sent |
| 3 | `GET /v2/<name>/manifests/<digest>` | List for several processors, or one image. At most 4 MB, the size that the specification expects [C3]. Digest checked over the bytes as they came, before they are parsed |
| 4 | Choose the processor | The one that runs (section 8) |
| 5 | `GET /v2/<name>/blobs/<digest of the configuration>` | `diff_ids`, start command, user, ports. Names of variables only. The list of build steps (`history`) can hold passwords: we keep the kind of the step and never its text |
| 6 | `GET /v2/<name>/blobs/<digest of a layer>` | As a stream: digest over the packed bytes, unpack, digest over the unpacked ones (`diff_id`), read the archive. A digest that differs: the layer counts as not read |
| 7 | Put the layers together | From the lowest up, with the deletion marks of the specification. "Whiteout files MUST only apply to resources in lower/parent layers" [C4] |

- **Redirects.** Layers usually come from another host. Followed only to `https`, at most three times, without our token, and never into addresses that `denied_networks` holds, among them the metadata services of clouds.
- **Addresses in the manifest.** A descriptor can carry `urls`. They are never followed: whoever writes an image could otherwise make our server call an address inside of the network.
- **Other ways.** A registry that cannot be reached: a file from `docker save` or an OCI directory, by the same reader. No socket of Docker anywhere: "The docker group grants root-level privileges to the user" [C5].

### 3.2 Access that can only read

| Registry | Right | Good to know |
| --- | --- | --- |
| Docker Hub, public | none | 100 pulls in 6 hours for each IPv4 address or IPv6 /64, 200 with a free account, no limit with a paid one [C2]. One image for one processor is one pull |
| Amazon ECR | `AmazonEC2ContainerRegistryPullOnly` [C6] | Token of 12 hours. No stored password when our engine runs with a role |
| Google Artifact Registry | `roles/artifactregistry.reader` [C7] | |
| Azure Container Registry | `Container Registry Repository Reader`: "pull images and artifacts, view tags, repositories, Open Container Initiative (OCI) referrers". Listing all repositories is another role, `Container Registry Repository Catalog Lister` [C8] | Without the second role we need the names from the cluster or from a person |
| GitHub, GitLab, Quay, Harbor, Artifactory, Nexus | a token or robot account that can only read packages | [A], each to be tried |

A password for a registry is a stored key like others (stage of the credential store): encrypted, never shown again, bound to one registry name.

### 3.3 Care for the registry

| What | Value [D] |
| --- | --- |
| At the same time | 2 connections to one registry, 1 while a person has not confirmed that it is his own |
| Order | What runs first, attacked flaws first, then stored images, newest first |
| 429 or 503 | Wait as `Retry-After` says, else 1, 5, 30 minutes. Then "the registry asked us to slow down", as in situation guest-07 |
| A layer that broke off | Goes on with a range request when the registry offers it. The digest is still checked over the whole |
| Budget | A reserve of the pulls stays for the customer: when the answer names a limit, we stop at half of it |
| Bytes | Shown before a plan is saved: "412 images, 38 GB, about 2 hours" |

### 3.4 Hostile archives

The reader takes bytes that anybody can have written. Tried with archives of our own [M]:

| Attack | Tried | What held, what did not | Limit [D] |
| --- | --- | --- | --- |
| Bomb | 1.04 MB packed, 1 GB unpacked | Stopped at the limit of 200 MB after 0.14 s with 8 MB of memory. Without a limit 0.5 s, harmless as long as nothing is stored | 4 GB for a layer, 10 GB for an image |
| **Sparse file** | **285 bytes packed.** The archive says "this file has 300 MB" and sends 512 bytes | **Went through the limit on the stream: 300 MB were written to the temporary file while the counter said 6 KB** | Count what comes out of the archive reader too. Sparse entries are not read: "not read" |
| Millions of entries | 300,000 empty files, 3 MB packed | 83 MB of memory, 1.9 s | 1,000,000 for an image, 500 MB of memory for the reader, then "partly read" |
| Names with `..`, absolute names, a link `lib` to `/tmp` and then `lib/x` | yes | Nothing left the tree. Names with `..` are refused and counted. With the tree in memory a link is only a word | |
| Hard link of `os-release` to `/etc/passwd`, device files, pipes | yes | Kept as entries, never opened. **Devices are normal**: the image `chainguard/python` has five | Not an alarm |
| Header that never ends | 6 MB of name | Refused by the archive reader at 1 MB | |
| The same name twice in one layer | no | The specification forbids it [C4]. Two readers could then see two different package lists | The later one counts, and the image gets the note "built in a strange way" |
| Jar in a jar in a jar | no | | 2 levels, 64 MB each, 100,000 entries |
| `os-release` or package list that lies | no | Whoever builds the image can write anything. Package data are the word of the builder | Programs that no package owns are named, section 5 |

**Contract for the code:** the reader runs without network rights of its own, the parser is fuzzed like `internal/collect` today, and the temporary file for programs and jars lies in a directory of its own with a limit for all files together.

## 4. Who can repair which flaw

### 4.1 Finding the base

| Step | Way | Worth |
| --- | --- | --- |
| 1 | Annotations `org.opencontainers.image.base.name` and `.base.digest` [C9], confirmed by comparing the first layers (`diff_ids`) | Proven. 5 of 5 [M] |
| 2 | Build statement (provenance) of the publisher, confirmed in the same way | Proven. The digest was the same in 5 of 5 [M]. The name in it was that of an internal repository, so the name comes from step 1 |
| 3 | The first layers equal those of a base in our own list (I7), or of an image in the customer's registry | Proven, also without any statement of the publisher |
| 4 | Release and package list look like a base | "Probably". Never decides who has to act |
| no | Labels, name of the image, `FROM` in a text | Labels are inherited [M] |

A base can stand on a base: `tomcat` on `eclipse-temurin` on `ubuntu`. Of its 45 flaws with a fix 21 come from Ubuntu's part, 21 from what Temurin added, 3 from Tomcat's own step [M]. Each part has another person who can repair it, so the page shows the chain.

An image that was flattened into one layer has no base that can be proven. A program that was copied from another stage of the build (`COPY --from`) leaves no trace of where it came from. The page then says "base not known".

### 4.2 The seven sentences

The engine reads the candidate (newest base, newest image of the same tag, next line of the publisher) and compares flaw by flaw. **It writes a sentence only with a number that it has counted.**

| # | Case | The page says | Who |
| --- | --- | --- | --- |
| R1 | The newest base has the fix | "Build again on `alpine:3.24` of 5 November. Ends 12 of 31. Pull the base again (`--pull`), or the build takes the old one" | Owner of the image |
| R2 | The distribution has the fix, the newest base does not yet | "Wait for the publisher of the base. Or upgrade this package in your build file" | Publisher of the base. The owner, when the flaw is attacked |
| R3 | Nobody has a fix | "Nothing can be installed today. We watch it" | Nobody. One line for all of them |
| R4 | The package came with an own step | "Build step 3 again without the cache. A cached step keeps the old package" | Owner of the image |
| R5 | The program is from a publisher, and a newer image has the fix | "Take `traefik:v3.7`. Ends 81 of 85. `v3.6` was last built on 2 August" | Whoever starts it |
| R6 | An own library | "Raise `tar` from 7.5.22 in the lock file, then build" | Developers |
| R7 | No newer image has it | "Wait for the publisher: Traefik" | Publisher |

**Never:** "run `apt upgrade` in the container". The change is gone with the next start, and the running container no longer matches its digest. When a flaw is attacked and nobody has a fix, the page offers what does help: switch the function off, close the way to it, stop it.

## 5. Images without a package manager

| Kind | Known by | How we read it | Today |
| --- | --- | --- | --- |
| Distroless (Google) | One file for each package below `/var/lib/dpkg/status.d/`, and no `/var/lib/dpkg/status` [C10] | As Debian | **Works** [M]: `base-debian12` 7 packages, 47 flaws. The page calls it "Distroless (debian 12)" |
| Chiselled Ubuntu | A list `manifest.wall`, packed with zstd. It "may be generated anywhere" in the image, the publisher chooses the place [C11] | New reader. Partial packages: a flaw counts only when a file of the affected part is there, else unknown | Nothing [A] |
| Static Go program | Build information in the program: "the Go toolchain version, and the set of modules used" [C12] | `parts` with the kind `go`: Go's library and each module. Read from the file, never started | **Nothing, and nothing is said** |
| Only a program (`scratch`, `busybox`) | No `os-release`, no package list | Go, Rust and jars as above. Else "not known" | "Not scanned", exit code 2 [M]. Right |
| Java | Jars, jars in jars: `pom.properties`, else the manifest file | `parts` with `maven`. 38 of 41 jars of `tomcat` had a name [M]. A shaded jar can hide others: "at least these" | Tomcat's own version only |
| npm | `package.json` below `node_modules` | 194 packages in `node`, 53 flaws, all in the tools `npm` and `corepack` [M]. **Tools of the base are shown apart from the own program** | Nothing |
| Python | `*.dist-info/METADATA` | Yes. Libraries that a package carries inside of itself stay unseen | Nothing |
| Node.js, Python, OpenJDK outside of packages | Program and version file in fixed places (`include/node/node_version.h`, `release` of a JDK) | Closed table, as `product` is today. 125 MB of `node` belong to no package [M] | Nothing |
| Other languages (Rust, C, C++) | mostly nothing | "1 program that we cannot judge" | Nothing |

**The hole that has to be closed first** [M]. Reader of today, test data of today:

| Image | Answer of Provaset | What is inside |
| --- | --- | --- |
| `registry.k8s.io/coredns/coredns:v1.12.1` | `findings: none listed`, exit code **0**, no line "INCOMPLETE" | `coredns`, built with Go 1.24.1 and 159 modules in March 2025: 124 flaws by Go's own data |
| `registry.k8s.io/kube-proxy:v1.34.0` | 89 flaws of Debian packages | `kube-proxy`, Go 1.24.6, 117 modules: not a word about it |
| `node:22-bookworm-slim` | 72 flaws of Debian packages | Node.js itself: not a word about it |

Repair, before any reader for libraries exists: count the programs that no package owns, name the largest, set `incomplete` with the sentence "The program `/coredns` (73 MB) belongs to no package. It was not checked". That is one comparison of two lists: the files that packages name against the files that are there. It worked on 11 images of four kinds here, once `/bin` and `/usr/bin` count as one [M]. The same is true for `rootfs:` and, with more care, for a machine.

**Traps with Go** [M]

- `(devel)` is no version. The public interface answered six flaws for `k8s.io/apimachinery (devel)` and its sister. For us that is unknown.
- **A number can belong to another program.** CVE-2026-111497 is in CISA's list of attacked flaws as a memory error in Google's Brotli. Go's data give the same number to `github.com/andybalholm/brotli` in `traefik:v3.6`, with the effect "excessive memory allocation". The red mark "attacked" must not travel by number alone. It is the seventh trap of `ATTACKED_FIRST.md`, in a new place.
- Go's data name the affected functions. Whether the program contains them can sometimes be read. That is evidence for "really open", and its absence is no proof of the opposite.
