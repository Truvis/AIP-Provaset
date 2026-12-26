# Images, registries, Kubernetes, and what a person does with them

Date: 2026-12-25 (UTC). Research and proposal. No code of the product was changed, no system of anybody was scanned. Neighbour file: `host.md` (containers on a machine that is read over SSH).

**The design that follows from this is `docs/CONTAINERS.md`. Where the two disagree, that file counts, and its section 17 says why.**

Marks: **[M]** measured here today, **[R]** read in our code or contracts, **[C]** cited from the maker, number in section 14, **[D]** a proposal, **[A]** assumed, to be checked.

## 0. For the owner

1. **An image can be read without running it and without touching the machine it runs on.** Five public official images, 365 MB to download, were read in 17 seconds with one processor and at most 33 MB of memory. Of 1,048 MB of content about 7 MB have to be kept [M]. The load falls on the registry and on our engine, never on production.
2. **The package list is only half of an image.** In four of five images the program for which the image exists (Node.js, Tomcat, Python, Traefik) belongs to no package [M]. Our reports of today do not mention it. The worst case: the image of CoreDNS 1.12.1 gives "findings: none", exit code 0 and no warning, while public Go data name 124 flaws in what it is built from [M]. **That is an answer that looks safe and is not. It has to be repaired before anybody scans images with Provaset** (section 5).
3. **"What do I do now" is the product, not the list.** 386 flaws of system packages in five images, 305 of them have no fix anywhere [M]. The 85 flaws of `traefik:v3.6` become 4 with the maker's current line, `v3.7`. Building again on the newest base would end 12 [M]. Provaset can work this out, because it can read the candidate too.
4. **One finding for each image and flaw, with its places.** Never `apt upgrade` in a container. The remedy is one of seven sentences (section 4).
5. **A finding belongs to the line of an image and not to its digest.** Each build has a new digest. If the digest were the key, every nightly build would close and open everything, and no due date would ever be reached.
6. **Kubernetes needs one small role: `get` and `list` on seven kinds of objects.** No secrets, no ConfigMaps, and never `nodes/proxy`: the right to `get` it looks like reading and allows running commands [C1].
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
| 3 | `GET /v2/<name>/manifests/<digest>` | List for several processors, or one image. At most 4 MB: that is what the specification asks registries to support at least [C3]. Digest checked over the bytes as they came, before they are parsed |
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
| **Sparse file** | **285 bytes packed.** The archive says "this file has 300 MB" and sends 512 bytes | **Went through the limit on the stream: 315 million bytes were written to the temporary file while the counter said 6,144** | Count what comes out of the archive reader too. Sparse entries are not read: "not read" |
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

What the table says about the build cache is [A], from general knowledge of the build tool, and has to be tried in step 4 of section 13.

**Never:** "run `apt upgrade` in the container". The change is gone as soon as the container is made anew, which Kubernetes does at every restart [A], and until then the running container no longer matches its digest. When a flaw is attacked and nobody has a fix, the page offers what does help: switch the function off, close the way to it, stop it.

## 5. Images without a package manager

| Kind | Known by | How we read it | Today |
| --- | --- | --- | --- |
| Distroless (Google) | One file for each package below `/var/lib/dpkg/status.d/`, and no `/var/lib/dpkg/status` [C10] | As Debian | **Works** [M]: `base-debian12` 7 packages, 47 flaws. The page calls it "Distroless (debian 12)" |
| Chiselled Ubuntu | A list `manifest.wall`, packed with zstd. It "may be generated anywhere" in the image, the publisher chooses the place [C11] | New reader. Partial packages: a flaw counts only when a file of the affected part is there, else unknown | Nothing [A] |
| Static Go program | Build information in the program: "the Go toolchain version, and the set of modules used" [C12] | `parts` with the kind `go`: Go's library and each module. Read from the file, never started | **Nothing, and nothing is said** |
| Only a program (`scratch`, `busybox`) | No `os-release`, no package list | Go, Rust and jars as above. Else "not known" | "Not scanned", exit code 2 [M]. Right |
| Java | Jars, jars in jars: `pom.properties`, else the manifest file | `parts` with `maven`. 38 of 41 jars of `tomcat` had a name [M]. A shaded jar can hide others: "at least these" | Tomcat's own version, and only when a check asks for it [R] |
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

Repair, before any reader for libraries exists: count the programs that no package owns, name the largest, set `incomplete` with the sentence "The program `/coredns` (73 MB) belongs to no package. It was not checked". That is one comparison of two lists: the files that packages name against the files that are there. Tried on 11 images [M]. It gave the right programs on ten, once `/bin` and `/usr/bin` count as one. On `kube-proxy` it named 12, and only two of them (`kube-proxy`, `go-runner`) are the publisher's own: this image names packages such as `kmod` and `nftables` without their files, and it holds `/bin/grep` with no package `grep` in the list at all. So a package without a list of files is said as such, and a package list can be incomplete too. The same comparison is useful for `rootfs:` and, with more care, for a machine.

**Traps with Go** [M]

- `(devel)` is no version. The public interface answered six flaws for `k8s.io/apimachinery (devel)` and its sister. For us that is unknown.
- **A number can belong to another program.** CVE-2026-111497 is in CISA's list of attacked flaws as a memory error in Google's Brotli. Go's data give the same number to `github.com/andybalholm/brotli` in `traefik:v3.6`, with the effect "excessive memory allocation". The red mark "attacked" must not travel by number alone. It is the seventh trap of `ATTACKED_FIRST.md`, in a new place.
- Go's data name the affected functions. Whether the program contains them can sometimes be read. That is evidence for "really open", and its absence is no proof of the opposite.

## 6. SBOM, signatures and VEX: what publishers attach, and how far it can be believed

### 6.1 What is there, looked up today [M]

| Image | Signature | Statements beside it |
| --- | --- | --- |
| Docker Official Images (5 of 5) | none found: the list `referrers` is empty for all five, the tag was tried for `nginx` | SBOM (SPDX, 0.6 to 5.2 MB) and build statement, inside of the list for all processors, **unsigned** |
| `cgr.dev/chainguard/python` | cosign, and four bundles through `referrers` | build statement (SLSA v1), SBOM, build configuration |
| `gcr.io/distroless/static-debian12` | cosign | SBOM |
| `registry.k8s.io`: `coredns` v1.12.1, `kube-proxy` v1.34.0 | cosign, none found at the list's digest | none |
| `registry.access.redhat.com/ubi9/ubi-minimal` | cosign, and a bundle | SBOM, and a statement whose kind we did not look at |
| `mcr.microsoft.com/dotnet/runtime` | Notary | none seen |
| `ghcr.io/fluxcd/source-controller` | cosign | build statement (SLSA v0.2) |
| `bitnami/nginx`, `bitnamilegacy/nginx` | cosign and Notary. The legacy one: an attachment without a named kind | build statement. The legacy one: none |
| `quay.io/prometheus/prometheus` | none found | none |

Two ways to find them, and both are needed: the list `referrers`, and tags of the form `sha256-<digest>.sig`. Of eleven images one registry answered 404, and for two the list was empty although a signature lay under the tag. The specification asks clients to fall back to a tag when `referrers` answers 404 [C3]. **"None found" never means "not signed".**

### 6.2 How far to believe

| Statement | What it proves | What we do with it |
| --- | --- | --- |
| Digest | These bytes, nothing else | The base of everything |
| Signature | Who signed, when the identity is one that we expected. Not that the image is good | Shown: "signed by X". An admin writes which identity he expects for which repository. A missing or other signature there is a finding of the kind `policy` |
| Build statement, unsigned | A hint. The makers of the format say of this level: "Can be used to prevent mistakes but is trivial to bypass or forge" [C13] | Used for the base after the layers confirmed it |
| SBOM | What the publisher's tool found or was told. It can miss what our reader misses, and it can be older than the image | **Adds** parts we cannot see (a library inside of a C program), marked "says the publisher", at most `potential`. **Never takes a finding away.** A difference between it and our reading is shown to a person |
| VEX "affected" | The publisher admits it | Counts at once |
| VEX "fixed" | The publisher repaired it in this version | Counts when digest or version is exactly ours and the signature is right |
| VEX "under investigation" | | "The publisher is looking at it" beside the finding |
| **VEX "not affected"** | An opinion with a reason. The format demands a reason or a text for it [C14] | Shown beside the finding with the reason, and grouped apart. The verdict stays. A person, or a rule of an admin for this publisher ("believe Red Hat about Red Hat's images"), can turn it into an exception that ends when the statement changes |

Reasons are not equal. "Component not present" and "vulnerable code not present" can be checked against our own reading. "Cannot be controlled by an attacker" can only be believed. This follows the rule of SPEC 5.2: "affected" needs less, "not affected" needs evidence.

### 6.3 Clean room: a trap that we stepped into

The SBOM beside Docker's official images names its maker inside: the indexer of another scanner. I had compared our package lists with five of them before I saw that field. The rule forbids such a comparison (F16 of `DETECTION_ENGINE.md`), so the five files are deleted, the result is not given here, and nothing was changed because of it. **For the product:** the reader looks at the field "created by" first. An SBOM made by another scanner is never test data and never a yardstick for us. Whether it may be shown to a customer as a statement of the publisher is question 2 in section 12.

## 7. Data for images

Colours from `SOURCES.md` (branch `sources`), read again where a mark stands.

| Images | Data | Colour | Today | To do |
| --- | --- | --- | --- | --- |
| Debian and what stands on it, distroless | Security tracker | **ask first**, letter A7. No licence found | Works, for tests | `nginx`, `node` and all distroless images wait for this letter. OSV lists "Debian Security Advisories (CC-BY 4.0)" [C15]: that is OSV's word about the advisories, not Debian's about the tracker |
| Alpine | secdb | green, CC BY-SA 4.0 | Works | Rows as files of their own under the same licence |
| Ubuntu, chiselled images | Ubuntu's OSV data | green, CC BY-SA 4.0 | Works. Chiselled: no reader | Section 5 |
| Red Hat images (UBI) | CSAF and VEX of Red Hat | green, CC BY 4.0 | The rows for RHEL work for packages in the image [A]. **Statements that Red Hat makes about its images as such are left out and counted** [R, LIMITS] | Read them: they say which build of an image has the fix |
| **Wolfi, Chainguard** | their advisories | **red.** "CC-BY-NC-ND 4.0 / Chainguard License for Commercial Scanners" [C15] | Recognised. "INCOMPLETE: there is no row data for wolfi" [M] | A contract, or stay honest: packages "no data", Go programs and libraries judged by section 5 |
| Docker Hardened Images | Docker's advisories | green, Apache 2.0 | Nothing | One reader (OSV form) |
| Bitnami | Bitnami's database | green, Apache 2.0 | The list "server-software" is connected | The images stand on Photon Linux now, and the old ones on Debian lie in `bitnamilegacy` [C16]. Photon has no rows yet. For an image from `bitnamilegacy` the page says "the publisher calls this its previous generation" |
| Go programs | Go's own database | green, CC BY 4.0 [C12] | Nothing | First of the library readers: the most to gain (section 11) |
| npm, PyPI, Maven | GitHub's advisories | green, CC BY 4.0 | List "libraries" | After Go |
| BellSoft, MinimOS, Echo, Root | their lists | green, ask, ask, ask | Nothing | On request |

### 7.1 The list of bases, made by us (I7)

A small job reads the tags of about 40 usual bases once a day with `HEAD`, reads a new digest once, and writes one line: name, tag, processor, digest, list of layers, day. No text or data of others is in it, so no licence stands in the way. Signed and shipped like any other content. It answers "which base is this" without an annotation, "has it moved", and "since when", and it keeps the history that a registry does not give: a registry tells only where a tag points now.

## 8. Several processors, and tags that move

| Subject | Rule | Why |
| --- | --- | --- |
| Which processor | The one of the nodes that run it. Two processors in one cluster: two readings, one finding with "amd64 and arm64" | The five images exist for 4 to 8 processors each. Small differences are real [M] |
| Nothing runs it | `linux/amd64`, and the page says so | |
| Windows images | "Not read". Never "no findings" | `caddy:2` has two Windows entries in its list [M] |
| Attachments in the list | Entries with the processor `unknown/unknown` are statements and no images | 5 of 5 [M] |
| A tag | Is a name for a moment: "Tags can be moved to point to different images, but digests are fixed" [C17] | The page shows both: `nginx:stable`, digest, and "the tag points somewhere else since 19 December" |
| Same tag, different digest on two nodes | Two places with two digests. The page names both | Kubernetes itself warns that "you might end up with a mix of Pods running the old and new code" [C17]. The default `IfNotPresent` skips the pull when an image with that name is there |
| Same digest in two registries | One image, two addresses. One finding | `nginx:stable` has the same digest on Docker Hub and at Amazon [M] |

## 9. Kubernetes

### 9.1 The role, with exact rights

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: provaset-read}
rules:
  - apiGroups: [""]
    resources: [nodes, namespaces, pods]
    verbs: [get, list]
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets, replicasets]
    verbs: [get, list]
  - apiGroups: [batch]
    resources: [jobs, cronjobs]
    verbs: [get, list]
# Only when a person switches it on:
#   verb watch on pods and jobs         see jobs that live for a minute (9.4)
#   networkpolicies, serviceaccounts    two more settings (9.6)
#   roles, rolebindings, clusterroles, clusterrolebindings   who may do what (9.6)
```

`/version` is open to every signed-in user through the role `system:public-info-viewer` ("read-only access to non-sensitive information about the cluster" [C1], that `/version` is part of it is [A]). The access is a service account of its own with a token that ends by itself, or the identity of a cloud (9.3). Not tried on a cluster: this machine has no room for one.

| Never asked for | Why |
| --- | --- |
| `secrets` | "`list` and `watch` access also effectively allow for users to reveal the Secret contents" [C1] |
| **`nodes/proxy`** | "**get** permission on `nodes/proxy` is not a read-only permission": it leads to commands in every pod of the node, past the log [C1]. Many guides ask for it in order to read settings of the kubelet. We do without them |
| `pods/exec`, `pods/attach`, `pods/portforward`, `pods/ephemeralcontainers` | They run or open something |
| `pods/log`, `configmaps` | Contents of the customer. A setting that stands in a ConfigMap is unknown |
| The built-in role `view` | "Read-only access to see most objects in a namespace" [C1], ConfigMaps among them [A], and no nodes [A]: too much and too little |

Before the first plan the console checks its own rights and **refuses the access when it is too wide**: "This key can read secrets. We do not want that. Here is the small role".

### 9.2 What is read, and what is dropped

| Object | Kept | Dropped while reading |
| --- | --- | --- |
| Node | name, kubelet, kernel, system, container engine, processor, labels of zone and pool, addresses | the list of images on the node: it holds at most 50 by default [C18], so it proves nothing about the rest |
| Pod | namespace, name, owner, node, phase, times. For each container, also init and debug containers: name, image, `imageID`, security settings, ports, the kinds of the volumes, the path of a `hostPath`. Images that are mounted as a volume | **values of `env`**, `args` that look like a secret, annotations |
| Workloads | name, replicas, image names in the template, labels from a list chosen by the customer (`team`, `app.kubernetes.io/part-of`) | everything else. `last-applied-configuration` holds the whole file again, with all values, so annotations are never kept |

- **From the pod to the workload:** `ownerReferences`, pod to ReplicaSet to Deployment, pod to Job to CronJob.
- **By digest.** `imageID` in the status says what runs. The name in the specification says only what was wanted: the ID "may not match the image ID of the image used in the PodSpec" [C19]. On most clusters it is the digest of the list for all processors, and the node then tells which entry counts [A]. An ID without a registry (an image that was built on the node) cannot be looked up: "image not in any registry. Not checked".
- **Paging.** 500 at a time. The documentation reckons 2 KB for a pod and 10 to 20 MB for tens of thousands. A page mark ends after 5 minutes by default with 410 [C20]: start again once, then "list incomplete" (situation guest-08). **From an incomplete list nothing is ever "gone".**
- **Pace.** One list an hour, one connection to a cluster. 429: wait as told, then half the rate.
- **What the list cannot show.** Containers that somebody started on a node past Kubernetes, and static pods with a wrong namespace, which "can only be discovered by tooling that has access to the affected host(s)" [C21]. When a node is also read over SSH, the console compares both numbers: "the cluster knows 31 containers here, the machine has 32".

### 9.3 Clusters of the clouds

| | Small right | Not this one | What we cannot see |
| --- | --- | --- | --- |
| Amazon EKS | An access entry for a role of ours, put into a group that is bound to the role of 9.1 | `AmazonEKSAdminViewPolicy`: "Note this includes Kubernetes Secrets" [C22] | Control plane: Amazon repairs it. Fargate has no DaemonSets and no privileged containers [C22], and no node to log in to |
| Google GKE | `roles/container.clusterViewer` ("get and list GKE clusters") and the role of 9.1 [C23] | `roles/container.viewer`: far more than needed | Autopilot: no way in to the node [A] |
| Azure AKS | Sign-in through Entra ID and the role of 9.1. Second choice: `Azure Kubernetes Service RBAC Reader`, no secrets, one namespace possible [C24] | the admin key of the cluster | Control plane |

The version of the cluster is one finding of the cluster, with the maker of the service as the one who repairs. Kubernetes keeps "release branches for the most recent three minor releases" [C25]. Clouds have dates of their own, which the list "end-of-support" can hold.

### 9.4 Things that live for a minute

| Way | Sees | Cost |
| --- | --- | --- |
| **The template** (default) | Every CronJob and Job names its image, also at an hour when nothing runs. No lucky moment is needed | none |
| Finished ones | A CronJob keeps the last three good and the last failed job by default [C26], with the status and digest of their pods. Jobs with `ttlSecondsAfterFinished` vanish with everything below them [C26] | none |
| `watch` (choice) | Every start, also of pods without a template: build runners, `kubectl run` | one open connection for each cluster |
| Chance | A list once an hour sees a container of one minute in 1 of 60 cases | |

Events are no way: they are kept for one hour by default [C27]. The page says how it knows: "Runs every night at 03:00 for about a minute. Image from the last run, by digest" or "Image by name only. We have never seen it run, so we do not know the digest". A tag without a seen digest is looked up in the registry and marked "what would start today".

### 9.5 Node against pod

| | Node | Pod |
| --- | --- | --- |
| What it is for us | A machine, mark on the board | A place of an image. No mark, no line in the list of machines |
| Its flaws | Kernel, container engine, kubelet, packages of the system | Those of its image, and its settings |
| How read | SSH or agent as today. Without it only four versions from the list. **A version of the kernel without the package cannot be judged:** `version_unknown` | Registry |
| Repaired by | New node image, then exchange of the nodes one by one | New image |
| Joined with a machine | Machine number, address and name together, as in PLATFORMS 2.1. Never by the name alone | |

A flaw of the kernel or of the container engine that lets somebody out of a container is worse on a node than on a server: all pods of the node are behind it. The page of such a finding names the places on this node, those with wide rights first.

### 9.6 Settings that matter

Kind `policy`. Each with the value as it was read. A flaw that somebody uses in attacks and a place with wide rights together move a finding up. **A good setting never moves a finding down:** no text of a maker says that it does.

| Setting | Open when | Source |
| --- | --- | --- |
| Privileged container | `privileged: true` | [C28] level Baseline |
| Namespaces of the host | `hostNetwork`, `hostPID` or `hostIPC` is true | [C28] Baseline |
| Path of the host | any `hostPath`. **Socket of the container engine or a folder above it: critical, it is the same as root on the node** | [C28] Baseline, [C21] |
| Extra capabilities | more than the list of Baseline | [C28] |
| `seccomp` | `Unconfined`. Not set counts only at the level Restricted | [C28] |
| May gain rights | `allowPrivilegeEscalation` is not `false` | [C28] Restricted |
| Runs as root | `runAsNonRoot` is not set, and the image names no other user. The image tells the second half: all five here name none [M] | [C28] Restricted |
| Key of the cluster in the pod | Token is mounted although nobody turned it off with `automountServiceAccountToken: false`. Whether the program needs it is not known: a hint | [C1] |
| Image by tag | No digest in the template | [C17]: the checklist asks for digests or a check of the signature |
| Namespace without a level | No label `pod-security.kubernetes.io/enforce` | [C28] |
| No network rule | No NetworkPolicy names the pod. "By default, a pod is non-isolated for ingress; all inbound connections are allowed" | [C29], needs the optional right |
| Who may do too much | `*`, `nodes/proxy`, `escalate`, `bind`, `impersonate`, reading all secrets | [C1], needs the optional right |

**Not visible with this role, and said so:** settings of the kubelet, whether secrets are encrypted at rest (by default "no at-rest encryption" [C30]), what an admission rule would refuse. On nodes that we read over SSH, start options and file of the kubelet answer the first. **A trap there:** the default depends on how it is started. The page about its options says that unknown callers count as anonymous and the default is `AlwaysAllow` [C30]. The page about its configuration file gives the opposite defaults, `anonymous: enabled: false` and `Webhook` [C18]. So "not set" is unknown until we know which of the two applies.

System pods (`kube-system` and the names a provider gives) need wide rights to work. They are grouped apart with "brought by your provider", and never hidden.

## 10. What a person does with it

### 10.1 Line, digest, place

| Word | What | Key |
| --- | --- | --- |
| **Line** | What a team calls "our image": `registry.example/payments/api`, and the tag or the workload when several lines share a repository | A finding is one flaw in one line. Dates, comments, exceptions and tasks hang here |
| **Digest** | One build of it, for one processor. Never changes | What was read, and the proof |
| **Place** | Where it runs: cluster, namespace, workload and container. Or machine and name of the container | Counted, never listed as machines. Two hundred copies of a pod are one place with "200 copies on 14 nodes" |

Why the line: a nightly build gives 30 digests in a month with the same flaws. With the digest as the key, each morning everything would be "fixed" and "new", and no due date would ever come. With the line the flaw is open since the first build that had it.

In numbers: the five images here in 40 places each would be 15,440 rows the way machines are shown today. As findings it is 386. Grouped by the update that ends them it is 74 packages, and by what somebody can do about them nine sentences [M, the nine counted by hand].

### 10.2 The page of an image

```
payments/api                                             team Payments
Runs in 6 places (2 clusters), 41 copies.   Read today 04:12, linux/amd64

  Build again on debian:trixie-slim of 18 December            ends 23 of 41
  Take tar 7.5.24 in package-lock.json                        ends  6 of 41
  Nothing can be done today                                        12
  Program /app/worker belongs to no package. Not checked            1

Stands on   debian:trixie-slim (4 June)  >  company/node-base (9 June)  >  payments/api (19 December)
Places      shop/api  prod-eu  new image      shop/worker  prod-eu  OLD image, last start 2 March
Settings    shop/worker runs privileged
Signed      by build@example, as expected
```

The console never prints a command for a running container. It prints lines for the build file and for the file of the workload (`image: name@sha256:...`), and says that this has to go through the customer's own way of delivering software.

### 10.3 Running, stored, forgotten

| State | When | Treated |
| --- | --- | --- |
| Runs | Seen in a place in the last complete list | Counts on the start page and has dates |
| Would start | A template names it, nothing runs now (CronJob, zero copies, stopped container) | Counts. Marked "starts at 03:00" |
| Stored | In a registry that is ours, nobody runs it | Own list. No due date, no alarm. One exception: a flaw used in attacks |
| Forgotten | Runs, and its line was not built for 90 days or its publisher has gone on. `traefik:v3.6` would be one | Sorted to the top of "what to renew" |
| Nobody's | No owner found | Group "No owner", never left out |
| Not known where from | Runs, and the registry is not set up, or the image is in none | "Not checked", counted beside "machines not checked" |

**Owner.** First answer counts: a person said so, a label of the workload that the customer chose, a rule by namespace or repository, the owner of the base for flaws of the base. The team of the image and the team that runs it can be different, and the task then goes to the one from 4.2.

### 10.4 Proof that a fix has arrived everywhere

| Question | Answer needs |
| --- | --- |
| Is the new image good? | Its digest was read and the flaw is judged "not affected" by a row or a version, not by missing data |
| Does it run everywhere? | A complete list of each cluster, begun after the change, in which every place that had the old digest now has a digest that was read as good |
| Can the old one come back? | Templates of CronJobs and Jobs, workloads with zero copies, stopped containers, and names with a tag on nodes that still hold the old image |

The page counts: "4 of 6 places proven. 1 still old: `shop/worker`. 1 not seen since 20 December". A place that was deleted counts as "gone" and not as "fixed". An incomplete list changes nothing. **Only a scan sets Done** (N9): here "scan" means list of the cluster and reading of the image together.

### 10.5 The parts of the console

| Part | Today | With containers |
| --- | --- | --- |
| Start page | Exposed, not checked, attacked | The same numbers, each with "on machines 41, in images 12". Never one sum without the split |
| Board of machines | One mark is one machine | Stays. A node has a small mark when containers run on it. Images get a board of their own: one mark is one line, size by places, "nothing can be done" quieter |
| Groups | Owner, unit, machine, product, attacks, due, scan | Plus image, base, cluster, namespace. "By base" is the strongest: one new base ends flaws in thirty images |
| Tags | `key:value` on devices | Also on lines and places. Labels of a cluster are "read inside" and can bring a tag from the list that an admin allowed, never a right or an exception (SCAN_CONTROL 4.3) |
| Fixes | By update of a package | A fix is one of the seven sentences. Key: line, sentence, candidate |
| Tasks | One update for a set of machines | "Build `payments/api` again on `debian:trixie-slim` of 18 December", with its places. The wanted digest goes up when a newer base comes, with a line in the history |
| Due dates | From the day a finding opens | **Two clocks** [D]: "somebody can repair it" runs as today and begins on the day the sentence becomes possible. "Nobody can" has no date and is counted apart, on every page and in every report. Flaws used in attacks always have a date, because switching off is always possible |
| Exceptions | Finding, tag, all | Also line, base, and publisher's statement (6.2). An exception for the base holds for all images on it, and that number stands on the form |
| Reports | Machines and findings | A part "Images": lines, places, what the owner, the publisher and nobody can do. "Not checked" with registries that are missing |
| Alerts | New exposed finding | One message for a line and a flaw, with the number of places. A new build with old flaws sends nothing |
| Search, page of a CVE | Machines with answer and reason | Plus images: "in 3 lines, 9 places, 1 image that could not be read" |
| Rules | 127 functions | New: which registries, how many pulls, what is read of stored images, whether statements of a publisher count, who may see a cluster |

### 10.6 New situations for the table

`guest-02`, `guest-05`, `guest-07`, `guest-08` stay. To add [D]:

| Name | Seen by | Does | Says |
| --- | --- | --- | --- |
| Registry is not set up | name of the image | goes on | "12 images come from registry.example. We have no access to it" |
| Registry refuses the key | 401, 403 | waits, person | "The registry does not accept the key. 40 images were not read. The last answers stay" |
| Pulls used up | 429 | waits | "Docker Hub allows no more until 14:20" |
| Digest does not match | own sum | person | "The registry sent something else than the name says. Nothing of it was used" |
| Image is gone from the registry, and runs | 404 | goes on | "It runs in 3 places and cannot be read any more. The last reading is from 2 May" |
| Not for this processor | list | goes on | "No image for linux/arm64 in the list" |
| Layer in a form that we do not know | media type | less | "Layer 4 of 7 was not read. What it holds is not known" |
| Too large | limit | less | "Read 8 of 14 GB. Packages are known, programs in layer 9 are not" |
| Program without a package | 5 | less | "The program /coredns belongs to no package. It was not checked" |
| System without data | `os-release` | less | "We have no data for Wolfi. 35 packages were not checked" |
| Same tag, two digests | list of the cluster | goes on | "Two different images run under the name api:1.4" |
| Key of the cluster is too wide | check of own rights | person | "This key can read secrets. Please use the small role" |
| Only a part of the namespaces | 403 | less | "We see 4 of an unknown number of namespaces" |
| Container on a node that the cluster does not know | two numbers | person | "The machine has one container more than Kubernetes knows" |

## 11. What it opens, in numbers

**Flaws that are used in attacks** (`attacked-first:docs/research/attacked/`). The part "server" holds 467 of the 1,585 attacked flaws that Provaset cannot see today.

| | Number | Mark |
| --- | --- | --- |
| Belong to a program with an official image or one of its maker that can be found today: 54 images, looked up one by one | **113 of 467**, of these 5 count only on Windows | [M], the pairing of program and image by hand |
| of these known in ransomware | 26 of 107 | [M] |
| of these added to the list in 2026 | 48 of 138 | [M] |
| Way to read the version: library, file, package of the maker | 43, 39, 24 | [M], ways from `server.json` |
| Possible with facts that exist today | 25, first of all GitLab, Jenkins, Elasticsearch, MongoDB, Plex | [M] |
| Struts and Spring, libraries that lie inside of images of customers | 13 more | [M] |
| Flaws of the container world itself in CISA's list | 2 of 1,867: Docker Desktop on Windows (CVE-2019-15752) and Argo CD (CVE-2024-37152). None of runc, containerd, Docker Engine or Kubernetes | [M], by words |

An image is also the cheapest laboratory for these 113: the maker ships old and new versions with exact numbers. The reader of images therefore helps `ATTACKED_FIRST` directly: a version file is read from the maker's layers, without starting anything.

**Typical images.** With the system packages alone 386 flaws in five images, 81 with a fix. With libraries of Go and npm 114 more, all of them in programs that nobody would have named today. In the two images from Kubernetes the Go part is larger than everything else.

**What does not open:** WordPress plugins (they lie in a volume and not in the image), programs in C and C++ without a package, settings that come from a ConfigMap or a variable.

## 12. Questions for the owner

| # | Question | Recommended |
| --- | --- | --- |
| 1 | A flaw for which nobody has a fix: does its due date run? | No, counted apart and always visible. Yes when it is used in attacks |
| 2 | May an SBOM that another maker's scanner wrote be shown as "says the publisher"? | Only that it exists and who made it, until a letter to that maker is answered. Never as test data |
| 3 | `CONSOLE.md` says that no request leaves the console but to the content source, to machines and to mail. Registries are new | Yes, for registries that an admin entered. Public bases come with the signed content |
| 4 | Wolfi and Chainguard forbid commercial use without a contract | Ask for the price. Until then "no data" |
| 5 | Letter A7 to Debian | Send it first: images make it the most important of all letters |
| 6 | Is `watch` on by default? | No. The templates answer most of it |

## 13. Order of work

Sizes stand in `PLATFORMS.md`: stage 26 (images and registries) 1, stage 27 (libraries) 3, stage 28 (Kubernetes and AWS) 2 agent days. The part of the console (10) is in none of the three and has to be added there.

| # | Step | Proven by |
| --- | --- | --- |
| 1 | **Say what was not checked**: programs without a package, `incomplete` for them, also in `rootfs:`. Belongs before any release that mentions images | CoreDNS, `kube-proxy`, `node`, `busybox`: none of them may end with exit code 0 and an empty list |
| 2 | Transport `image`: registry, digests, tree in memory, limits | The 11 images of this file against the same images unpacked: equal facts. The archives of 3.4, each with its limit. A registry of our own that lies: wrong digest, `realm` elsewhere, redirect to 169.254.169.254, endless answer |
| 3 | Go programs: `parts` with kind `go`, Go's data | Three programs, old and new. `(devel)` unknown. The Brotli case does not get the mark "attacked" |
| 4 | Bases: list as content, chain, the seven sentences with counted numbers | `traefik:v3.6`: "ends 12 of 31" and "81 of 85". An image that was flattened: "base not known" |
| 5 | Lines, places, page of an image, two clocks | A simulated month of nightly builds: no finding opens or closes by the build alone. No due date moves |
| 6 | Kubernetes: role, client, list, proof of 10.4 | A simulated interface first (410, 429, page that ends early, 403 for a namespace). Then k3s on a virtual machine of the owner. A secret planted in `env`, in `args` and in an annotation never comes out |
| 7 | Red Hat's statements about images, Docker Hardened Images, chiselled Ubuntu, npm, Python, Java | Official image of each kind |
| 8 | Signatures and VEX, shown | One right, one wrong, one missing, one with another identity |

Steps 1, 3 and 4 also serve machines without any container.

## 14. Sources, what is not verified, how to repeat

All opened on 2026-12-25. Quotes are from these pages.

| # | Address |
| --- | --- |
| C1 | https://kubernetes.io/docs/concepts/security/rbac-good-practices/ and https://kubernetes.io/docs/reference/access-authn-authz/rbac/ |
| C2 | https://docs.docker.com/docker-hub/usage/pulls/ |
| C3 | https://raw.githubusercontent.com/opencontainers/distribution-spec/main/spec.md |
| C4 | https://raw.githubusercontent.com/opencontainers/image-spec/main/layer.md |
| C5 | https://docs.docker.com/engine/install/linux-postinstall/ |
| C6 | https://docs.aws.amazon.com/AmazonECR/latest/userguide/security-iam-awsmanpol.html and https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html |
| C7 | https://cloud.google.com/artifact-registry/docs/access-control |
| C8 | https://learn.microsoft.com/en-us/azure/container-registry/container-registry-rbac-built-in-roles-overview |
| C9 | https://raw.githubusercontent.com/opencontainers/image-spec/main/annotations.md |
| C10 | https://raw.githubusercontent.com/GoogleContainerTools/distroless/main/PACKAGE_METADATA.md |
| C11 | https://documentation.ubuntu.com/chisel/en/latest/reference/manifest/ |
| C12 | https://pkg.go.dev/debug/buildinfo and https://raw.githubusercontent.com/golang/vulndb/master/README.md |
| C13 | https://slsa.dev/spec/v1.0/levels |
| C14 | https://raw.githubusercontent.com/openvex/spec/main/OPENVEX-SPEC.md |
| C15 | https://google.github.io/osv.dev/data/ |
| C16 | https://raw.githubusercontent.com/bitnami/containers/main/README.md |
| C17 | https://kubernetes.io/docs/concepts/containers/images/ and https://kubernetes.io/docs/concepts/security/security-checklist/ |
| C18 | https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/ (`nodeStatusMaxImages`) |
| C19 | https://raw.githubusercontent.com/kubernetes/api/master/core/v1/types.go (`ContainerStatus.ImageID`) |
| C20 | https://kubernetes.io/docs/reference/using-api/api-concepts/ |
| C21 | https://kubernetes.io/docs/concepts/security/api-server-bypass-risks/ |
| C22 | https://docs.aws.amazon.com/eks/latest/userguide/access-policy-permissions.html and https://docs.aws.amazon.com/eks/latest/userguide/fargate.html |
| C23 | https://cloud.google.com/kubernetes-engine/docs/how-to/iam |
| C24 | https://learn.microsoft.com/en-us/azure/aks/manage-azure-rbac |
| C25 | https://kubernetes.io/releases/version-skew-policy/ |
| C26 | https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/ and https://kubernetes.io/docs/concepts/workloads/controllers/ttlafterfinished/ |
| C27 | https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/ (`--event-ttl`) |
| C28 | https://kubernetes.io/docs/concepts/security/pod-security-standards/ and https://kubernetes.io/docs/concepts/security/pod-security-admission/ |
| C29 | https://kubernetes.io/docs/concepts/services-networking/network-policies/ |
| C30 | https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/ and https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/ |

**Not verified**

- No cluster was asked. Role, fields and digests in 9 come from documentation. First thing to check on k3s: what `imageID` holds for an image with several processors, and that the role is enough.
- No private registry, no cloud and no key was used. The roles in 3.2 and 9.3 are not tried, and those marked [A] are not even read about.
- No signature was checked with a key. "cosign" and "Notary" mean that something of that kind lies there.
- Flaws in libraries are numbers by version from public data. Nobody looked whether the function is used.
- Layers packed with zstd were not met and not read. No image with rpm was read to the end, so Red Hat's images are [A] here. The hostile cases marked "no" in 3.4 were not tried.
- How often a tag moves was not counted: a registry does not tell it, and the repository with the history was not open to this session.
- Which layers are "kept" and how much memory a very large image needs (10 GB and more) was not tried.
- The 113 of section 11 say that an image exists. How many customers use it is not known.

**To repeat:** ask a tag with `HEAD`, take each document and layer by digest, check the sums, read each archive as a stream, keep `os-release`, the package lists with their lists of files and `etc`, write them into a directory and run `provaset scan --target rootfs:<directory>` with the signed test set. Base: read the digest in the annotation `base.digest` and compare `diff_ids`. Libraries: build information of Go, `package.json`, `METADATA`, `pom.properties`, then https://api.osv.dev/v1/querybatch with names and versions. The tool for this was written for the measurement and is not part of the product.
