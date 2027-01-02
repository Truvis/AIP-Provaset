# Security notes

This file describes the trust boundaries of the prototype, the threats at each one, what the design in `docs/SPEC.md` does about them and what it does not do. It is a design document. The negative tests in `internal/content` are the proof for the verification rules, so read their results before relying on a claim made here.

Status: prototype. One signing key for releases and one that may only add, one content origin, one reviewer. Section 4 lists what a production design adds. Do not point production scanners at content signed with a development key.

## 1. Trust boundaries

```
 internet text            model provider
 (CVE records, trackers,  (Claude API)
  vendor advisories)            ^
        |                       | tool-less calls, schema-constrained output
        v                       v
 +-------------------------------------+        +------------------+
 | provaforge pipeline (central, CI)       |  PR    | content repo     |
 | discover research rows extract      +------->| review, merge    |
 | assemble publish                    |        | to default branch|
 +-------------------------------------+        +--------+---------+
                                                         |
                              signing key (CI secret)    v
                              used in a job of its own -> release step: index.json
                                                  and index.json.sig, by PR
                                                         |
                                 distribution (HTTPS raw URL or local path)
                                                         |
                                                         v
 credentials (ssh key,     +-------------------------------------------+
 known_hosts, token) ----->| provaset scanner (customer site)             |
                           | verify, lint, self-test, collect, evaluate|
                           +----------------------+--------------------+
                                                  | read-only collection,
                                                  | non-destructive probes
                                                  v
                                               targets
```

The eight boundaries, in the order content and data cross them:

1. **Pipeline inputs.** Everything the pipeline fetches from the internet. All of it is hostile input.
2. **Model provider.** The API that drafts exposure conditions. Its output is untrusted data.
3. **Signing key.** The Ed25519 private key that signs the index. Whoever holds it decides what every scanner believes.
4. **Content repository.** The git repository where detections are reviewed and merged.
5. **Distribution.** The path from the repository to a scanner: an HTTPS base URL or a local directory.
6. **Scanner.** The binary or container at the customer site, and its state directory.
7. **Credentials.** SSH keys, `known_hosts`, the optional content token, and for devices the secrets of SNMPv3 users and a few passwords.
8. **Targets.** The hosts, devices and endpoints being scanned, and files that a Windows machine recorded about itself. A target may be compromised and may lie.

Two rules keep the boundaries apart. No model, agent or research runs in the scanner: it executes only signed, declarative content. And the pipeline never signs and never writes to the default branch: a human merges, and a separate release step signs.

## 2. STRIDE by boundary

S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege. "Control" is what the build contract requires. "Gap" is what the prototype leaves open.

### 2.1 Pipeline inputs

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | A page poses as a vendor advisory or a tracker entry | `research` fetches referenced advisories only from an allowlist of hosts and stores each source with the URL that answered, fetch time and sha256. The rule for a shared host names a path. It is applied to the path that is sent and to every redirect, and a path with dot segments is refused | A compromised vendor site is trusted |
| T | A bulk feed is changed or replaced, and 2 million rows with it | TLS, and for Red Hat the sha256 the publisher states. A feed that shrank, went back in time, claims to be from the future or has another form is not used. The change report lists every row that was removed or lowered, every fix in a version that the package already had, every severity that went down and every entry that left the KEV data. A group of which more than 10% changed closes the gate, new fixes included, and so does each kind of change that hides findings at a small number of rows of one release, mostly 20, and at 10 flaws of a file about Windows, a device or programs, where both files are asked about the same versions (`docs/SPEC.md` section 9). What a minor release of Red Hat takes back from its major release counts like a lowered row and has the limit 0. One person looks at a summary of all this, with the number that is usual beside each one, and approves it, and has to accept each thing over a limit by its name. The approval holds for exactly the files of the report. A release key signs nothing without it | The other feeds publish no digest and no signature that is checked. **What stays below a limit is only named on the page:** mostly 20 rows of one kind in each system, 100 that now say "not affected" in Debian, 500 that are gone in Ubuntu, 10 flaws in each of some 105 files about Windows, devices and programs, and for the kernels of Ubuntu and Red Hat 1% of the rows. A false fix in the kernel that Ubuntu has published last looks like its ordinary work. A false fix in a version that nobody has published yet looks like an ordinary one: only its number, and the rows drawn by lot, can show it. The same holds for a new flaw that comes with a wrong row from the start |
| T | Text written to steer the model, or to plant a wrong version | Version rows come only from structured feeds, never from a model. Model calls have no tools. Output is constrained to the fact catalogue. A drafted expression cannot read a version, also not as text. Every evidence quote must appear verbatim in a document the model was given. The accepted draft is checked again when the detection is built. Two independent runs must agree. Lint and embedded tests are deterministic. A human reviews before merge | A quote check proves the sentence exists, not that the expression reads the right setting. In the feasibility pilot the most common error was a test that reads the wrong setting or command output (16% to 17%). Review is the only control for that |
| T | A threat report is written or changed so that a CVE counts as exploited, or no longer does | Only one host over https, no redirect. The rule links only what it understands completely, and every word of doubt makes a link wait for a person. A change of the links is a pull request with the reason for each link that went. Links change the order of findings and no verdict | Whoever controls the site can write a head that the rule believes. The review is the control |
| R | Nobody can say where a row or a condition came from | `provenance.sources` (URL, sha256, fetch time), `row.source`, `origin` (`quoted` or `model`), the model and pipeline version | Evidence bundles are not kept in tamper-evident storage |
| I | None of note: inputs are public | | |
| D | Oversized or endless responses stall a run | Size caps in `research`, applied while a compressed body is unpacked. Malformed URLs, JSON and charsets are recorded as the failure of one document. A failed run delays new content and nothing else. A feed that could not be read stops the CVE, so a gap is not taken for "no entry". The bulk archives of `provaforge bundle` are read as a stream with limits on size, members, the headers in front of a member, memory and unpacked bytes, sparse files are refused, and nothing in them is unpacked to disk | No per-source request budget |
| E | Fetched text is executed or followed | Text is stored as data and never executed or followed. In a pull request it is in code blocks, so it cannot notify people, close issues or load a picture. Schema-constrained output. Content cannot name a command | Parsers are not fuzzed. Readers do not run in a sandbox without egress, which the feasibility study recommends |

**What one person's look at the summary can find, and what it cannot.** The decision that one person is enough rests on the summary being true and on the person looking. It is true because the program of the person makes the report again from the files, and the release does so once more: a job that was taken over while it read a list cannot write a calm report about other files. Nor can it bring words of its own into the page. Every field of its manifest has a form in which nothing can be told, or is compared with the files, the index in use and the calendar, and the address behind each row is the one of this program. Its words stand in two places only, on one line and in quotation marks: why a list was not taken, and on the second part what a list said that has no row. The page names every kind of change after which a finding can end, shows one row of each and then the worst. It cannot show a flaw that a publisher never listed, one that a job which was taken over left out of the new ones, an old list that it called new under a new time, a fix that is wrong in a version that looks new, or a reader of ours that is wrong about a whole kind of entry in the same way as before. For the last one there are the rows drawn by lot.

### 2.2 Model provider

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | A response comes from the wrong service or model | Official SDK over TLS. The model name is recorded in `provenance.model` | None beyond TLS |
| T | The model returns a wrong or manipulated condition | Same controls as 2.1 T. Pipeline output is tier `T3` at most (`T2` without exposure logic), and `T3` can never lower a priority | Two runs of one model family are not independent |
| R | A draft cannot be reproduced | The `record` backend stores responses and `replay` reads them back | Recording is optional |
| I | Prompts carry data that should not leave | Prompts hold public advisory text and the fact catalogue. No scan result, credential or customer data exists in the pipeline, because the scanner never calls a model | The API key is a CI secret. Whether a central authoring service for a commercial product is permitted use must be confirmed in writing with the provider |
| D | Provider outage or runaway spend | The scanner does not depend on the provider. The propose workflow is manual, off by default and capped | No spend alarm |
| E | Model output triggers an action | Tool-less calls. Output is JSON that is validated before use. In the propose workflow the job that calls the model has a read-only repository token and no signing key | |

### 2.3 Signing key

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | Someone with the key signs content that every scanner accepts | The key never enters the repository. Scanners pin public keys in a local trust directory | One online key held as a CI secret. No threshold, no offline root, no hardware protection |
| T | The job that builds the index is taken over and names a person who approved nothing, takes old data that was approved once, leaves a file or a whole approved batch out, or changes one | The job with the key reads `content/approvals/` itself from the reviewed checkout. Each file of version data must have the digest that one person approved, on a report that compares with the version data in use, and the files are taken as a whole batch. An approval names the release that was in use and holds for the next one only, so an old batch does not come back, also not after all version data was taken out. A batch that waits may be left out only when the person who started the run said so. Files of the other job stay outside the checkout. `make check-packaging` fails when the workflow does it another way | Whoever can merge a file into `content/approvals/` can approve in the name of somebody else. The history shows who merged it. Nothing compares the two names |
| T | The same job writes an index that ends all updates: a version far ahead, an engine that nobody has, a form that no scanner reads, an end date far away, or a time before the index in use. Or it hands over an older signed index as the one that waits, to bring back revocations that were taken back | The job with the key checks the index against its schema, takes the next version number and no other, known engine versions only, 14 days at most, and no time before the index in use. It reads the pending release itself from its branch, and counts it only when its version is above the one in use | Before 26 December 2026 it did none of this, and only a person who looked at the number in the pull request stood in the way |
| T | The key file or secret is replaced | A signature from an unknown key is rejected. The release workflow stops when the key in the secret has no reviewed public key in `content/keys`, and verifies the new index with the scanner against the committed keys before it opens a pull request. The previous index is believed only when its signature verifies, so an edit cannot drop a revocation or push the version up | A person with write access to both the secret and `content/keys` can still replace the pair |
| R | No record of what was signed | Index and signature are committed through a pull request | No transparency log |
| I | The key leaks from a log, a fork, an image or a package that runs next to it | The secret reaches one job that runs a checkout, Python and the `cryptography` package, all pinned by commit or hash. The index is built in another job without secrets, and the signer compares it with the reviewed files, signs no revocation that the person who started the run did not name, and no index that is valid for more than 14 days, or 90 with an option. The key leaves the environment when it is read, no child process gets it, and it is never echoed. The release workflow does not run on pull requests. `.dev-keys/` is git-ignored and outside the Docker build context | **Any workflow file on any branch can name a secret of the repository.** What keeps the key from a changed workflow is the environment: it has to hold the secret, allow the default branch only and require a reviewer (`docs/RUNBOOK.md` section 1). Without those settings, everybody who can push a branch can read the key. `scripts/make-signing-keys.sh` gives GitHub this key only when GitHub says that a person stands in front of it, and that the account of the daily run is neither that person nor an administrator. The runner image, Python and the pinned actions are trusted |
| E | The key that may only add is stolen, or the run that uses it is talked into something | The scanner decides by the place of the public half what a key may do, and never by the content (`docs/SPEC.md` section 7.7). What this key signs cannot end, lower or reword a finding of anybody else, cannot keep a test or a release of a person from being used, and has its own share of time, size and number. Its links, words and settings stand below "Made automatically, not reviewed" and are offered to nobody. Files that hold secrets cannot be requested, and a value that could be one is not shown. A jump in number and a copy past its date are refused. `scripts/take-daily-checks.sh` takes a key off the console that is no longer in the repository | False alarms, up to the limits. The first copy has no limit by days. A wrong text can still be read by a person who passes over the mark |
| D | The key is lost and no release can be made | Content past `expires_at` is still used, flagged stale and evaluated in strict mode. `docs/RUNBOOK.md` has the rotation steps | Rotation means touching the trust directory of every scanner |
| E | Key compromise becomes code execution on scanners | Content is declarative. It cannot introduce a command, and every request is checked against the closed catalogue and the path allowlist on the scanner | A key holder can still hide or invent findings |

### 2.4 Content repository

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | A change appears to come from a reviewer who did not make it | Pull request review and branch protection | These are repository settings, not code. They must be switched on (see `docs/RUNBOOK.md`). Signed commits are not required |
| S | A program or an agent approves version data | `provaforge approve` asks on a terminal, has no option for a name or a yes, and no workflow, script or make target may call it: `make check-packaging` looks for the word in any form, and allows it on listed lines only. When an approval is there that is not merged, the command says who committed it and asks the person whether it is theirs, and advises no merge when it is not | A program can pretend to be a terminal, can write the file by itself, and can hide the word from the check, for example in two halves. A person can type without having read. What stands against all that is the merge by a person who looks at who approved |
| S | A stranger opens a pull request from a fork whose branch is called `version-data/offer` or `content-release/next` | The workflows ask for pull requests of this repository only, so ours keeps its title and its text, and is opened in any case. The runbook says to look at the owner of the branch and at the list of files before each merge | GitHub shows both pull requests with whatever title the stranger chose. Tried with a stand-in for `gh`, not on GitHub |
| E | The event `pull_request_target`, which GitHub blocks in public repositories, is allowed again and starts the code of a stranger | The policy that the command makes is for `.github/workflows/only-adds.yml` alone. It names one of somebody that allows the event for other workflows too. This workflow takes its program from the default branch, starts nothing of the pull request, has no secret, and its token can only read. `make check-packaging` refuses this event in every other workflow, and every other step in this one. The policy sleeps until GitHub has shown that it kept the one file | GitHub's pages say that it blocks the event "unless an applicable Actions event policy" allows it, so its block should still hold for the other workflows. Nobody has tried it, and nobody has made the policy on GitHub yet. The command asks a person on a terminal. A program can pretend to be one, and who holds the account of the owner can ask GitHub without it |
| S | A stranger opens a pull request from a fork that looks like one of the daily run, which would finish it with the access of the owner | `preflight` names it as one of a stranger and asks GitHub where it comes from. The procedure goes on only from a branch of this repository, and says never to fetch, run or merge one from a fork. The check "A run without a person only adds" is red for it | An agent follows a text here. Without `gh` the text is all there is |
| E | The run, or who holds its account, merges something else than checks | `only-adds.yml` comes from the default branch. It lets through what the owner has opened and pushed last, or has approved as it is now, and from everybody else only checks, proofs, tests that ask, and new lines of the ledger. An answer of GitHub that is none makes it red | As long as the run works with the account of the owner, only the name of its branch tells the two apart (`docs/RUNBOOK.md` section 7.3). Tried with a stand-in for `gh`, not on GitHub |
| T | A detection is weakened so that findings disappear, or changed after review | The pipeline never writes to the default branch. Lint and embedded tests run in CI. `may_lower` is rejected by the schema unless the tier is `T1` with a named approver. Advisory-derived content only adds evidence | A reviewer can approve a wrong condition. Row deletions and status changes to `not_affected` also remove findings and have no extra gate here |
| R | Who approved what | Git history and pull request records | No append-only release log outside the host |
| I | Content is read by others | Content holds no secret. A private repository needs the content token | |
| D | The repository is unreachable | Scanners keep the last accepted content | One origin |
| E | A workflow change steals a secret or pushes content | Each workflow declares least-privilege permissions. All of them pin their actions by commit. Those that hold a secret or can write install Python packages by hash and use no build cache. Release and propose do not run on pull requests. `make check-packaging` checks all of this | The Python tests of `ci` install their packages without digests. That job has no secret and a read-only token. No `CODEOWNERS` rule protects `.github/` yet |

### 2.5 Distribution

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | A scanner is pointed at a false origin, or TLS is intercepted | TLS is not the trust anchor. The index signature is checked against local public keys before the index is parsed | |
| T | An index says one thing to a person and another to the scanner | A name that stands twice in one object makes the index unusable, for the signing step and for the scanner | |
| T | The index or a detection is changed in transit | Signature over the exact index bytes. Size and sha256 of every detection and of every bundle are checked before parsing, and those of a bundle before it is unpacked | |
| T | A file has a line that the report reads and the scanner does not: a name that stands twice, for example. Its rows would be gone in silence | Every new file has to be byte by byte what this program writes. `content status` names each line that the scanner cannot use, and `deliver` and the release stop at the first one | |
| T | A scanner sees a half new state: a new index and an old file, because raw addresses are cached file by file | Each release is one commit on `content-live`, pushed as a whole or not at all, after a scanner has taken all of it. What a cache mixes is noticed by the digest. A detection that does not fit is skipped and named. A bundle that does not fit is not used, its last good copy stays, reports say so, and the next pull repairs it | A scanner without an older copy has no version data for that system until the next pull, and says so |
| T | Somebody changes `content-live` or `version-data/next` | Both hold nothing that is believed without a signature or an approval. A changed file is refused by its digest, an older state by its version | Whoever can push there can keep updates away. Reports get stale and say so |
| T | An old, validly signed index is replayed (rollback) | A `content_version` lower than the last accepted version is rejected, and so is another index with the same version. A bundle whose `feed_time` goes back is refused, and the newer copy stays. A `feed_time` after the index was made is refused, so a wrong one cannot keep correct data away | A new state directory has no floor. Serving the same old index for ever (freeze) is bounded only by `expires_at` |
| R | None of note | | |
| I | The content token leaks | Read from `PROVASET_CONTENT_TOKEN` only, sent only to the source host, never written to state, a report or a log. Redirects to another host are not followed | |
| D | The origin is down, slow or serves huge files | Size caps (index 5 MB, signature 16 KB, detection 256 KB, bundle 32 MB) and timeouts. Unpacking a bundle stops at the size in the signed index, at most 64 MB, and all bundles of an index together may not say more than 512 MB. Whoever controls the origin can withhold a bundle: the last good copy stays, and every report on such a host says how old it is and why. A failed pull changes nothing in the state directory | One origin. No offline bundle format |
| E | Malformed content attacks the parser or the evaluator | Verify before parse. Schema validation and strict decoding. CEL has no I/O and an enforced cost limit. Every new set runs its embedded tests before activation. A failing detection is skipped and reported. Lines of bundles are read by a strict parser of their own that accepts package names, versions, CVE ids, dates, titles without control characters and web addresses, and nothing else. A bundle can name no command, path or request | |

### 2.6 Scanner

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | A modified binary or image is run | The images are built by GitHub from the branch `main` only, in a job that no pull request can start, with a signed proof of where they come from. The scripts take an image only when it names the checksum of the source code of the checkout, and build it themselves otherwise (`--build` always does) | The scripts trust GitHub and its registry as they do for `git clone`, and do not check the signed proof. Whoever can write to `main` or to the package can publish an image. A binary that is built by hand is not signed |
| T | The state directory is edited to swap content or reset the rollback floor | Files of the active set are checked against the stored index hashes when they are loaded | The state directory is trusted storage. Protect it with file permissions. The image keeps it in a volume owned by uid 65532 |
| R | A report cannot be tied to the content that produced it | Every report records scanner version, content version and age, verified and stale flags, the strict flag, and detections loaded, evaluated and skipped | Reports are not signed |
| I | A report or a facts dump exposes host secrets | No collector returns raw file content. `kv` holds parsed keys and tokens, `file` holds metadata. The facts with `keys` return only the settings a detection names, a secret one only as set or not set, and remove the credentials that programs accept inside other values: in URLs, connection strings, JSON, authentication headers, command lines, `cache_peer` lines and Postfix tables. A variable whose name says that it holds a secret is not filled in. Two lab fixtures have a marker in such fields, and the harness searches every output for it. Paths are limited to an allowlist. `/etc/shadow`, `/etc/gshadow`, SSH host private keys and files ending `.key` or `.pem` are always denied, and the deny list is checked again on the path a symlink resolves to | A configuration file under an allowed path can hold a password as an ordinary value. Values whose key names a secret are replaced, by a list of names and forms that is not complete. If content requests such a file, other tokens can appear as evidence. Reviewers must reject `kv` requests for files that hold secrets. `provaset facts` prints nginx directives with their arguments, a report never does. For facts that others will read, `--without-values` leaves out the values of all settings, and the file that `scripts/collect-results.sh` packs is made with it |
| D | Hostile content or a hostile target hangs a scan, or uses up the memory of the scanner | CEL cost limit, a limit on the size of patterns and 10 seconds per detection. Command timeout, file size cap and output cap in the collectors. A command that takes too long is ended on the target itself with `timeout`, and after three of them nothing more is asked. Places, versions and findings of one target have limits, and at most 100,000 packages and 16 MB of nginx configuration per target. An SSH server that stops answering loses its connection, and no transport call outlives the time of its target. An rpm database is read in a separate process with memory, CPU and time limits. For the facts with `keys`, 16 MB of text are parsed and 4 MB of values put together per request at most, a file counts each time it is included, and the readers stop with the time of their target. `provaset run` logs each target before it is read. An evaluation error is recorded per detection and never treated as "not affected" | Up to four targets are scanned at once in one process. The limits bound each of them, not the sum. Set a memory limit for the container, as the compose files do. Except for rpm databases the parsers run in the process of the scanner: a mistake in one of the limits would still cost the results of all targets, and only a process per target would contain it. If the service dies during a round, its log names the targets it was reading |
| E | The scanner holds more privilege than it needs | The image runs as uid 65532 with no shell. The compose files drop all capabilities and mount the root filesystem read-only. Collectors run a fixed argv and never a shell string. Parameters are validated and never interpolated | The `docker:` target needs the Docker socket, which is root on that machine. Lab use only |

**What a scan reads about what runs** (SPEC sections 4 and 5.4). The scan looks at every process, and the report and the page of a machine then show it to everybody who may see the machine. So these stay out:

- **Command lines, arguments and variables of processes.** They hold passwords and names. The scanner never reads `/proc/<n>/cmdline` for this list, only the name of the program, its account, its start and its group of the service manager. One exception: of a process with the name `busybox` the first 64 bytes are read, to learn which of its programs it is (`busybox httpd`), and the word behind `busybox` is all that is kept.
- **Jobs and scripts.** To know what starts on its own, the scan looks into the crontabs, the files of inetd and D-Bus, nearly all of `/etc` and the scripts that start on their own. They can hold passwords and names. The target takes them apart itself with `awk`, and three things are sent to the scanner: the first word of a command, paths of files that stand in them, and names out of the list of installed programs that the scanner has sent. No line is sent. `shadow`, `gshadow`, `*.key`, `*.pem`, host keys, `/etc/ssl` and `/etc/pki` are not opened. The names and paths stay in the scanner. What a finding can show is the name of the file without its directory: "backup.sh names it".
- **Paths of people.** From the lists of mapped files only files of the system are printed, on the target itself, so a name below `/home`, `/tmp` or `/root` never leaves it. The place of a program that no package brought is shown. In the directory of a person it is `~/` and the name of the file alone, wherever `/etc/passwd` or a name such as `homes` says that these directories are.
- **The instance of a service** is left out (`mailsync@.service`): it can be the address of a person. A name that a process gives itself is shown.
- **Names of accounts are in**, because "as root" matters. An account can be named like a person.
- **What the conditions of flaws ask** (SPEC section 5.6). The content names a question out of a closed list with a name that is checked, such as the key of a setting. It can never name a command, a path or a pattern, so a bad file of the content can ask nothing else. The lines of `/etc/passwd`, `/etc/fstab`, PAM, GRUB and the crontabs are read on the target by `awk`, and what comes back are numbers ("3 accounts"), types of file systems, names of options and whether a line is there. An option of a mount with a value, such as `password=`, is cut off at the `=` there. Of IPsec only the number of connections is read, never a key. Two other places read `/etc/passwd` itself, which every account of the machine can read and which holds no password: to find the home of an account that has services of its own (`/var/lib/systemd/linger`), and to name the account behind a port that a real test asks. The scanner takes that one line out of it, and the file is in no report, no database and no support bundle. The report shows settings of the machine to everybody who may see it, and these tell an attacker where it is open.
- **What it costs the target**: some forty commands for the programs and ten for the kernel. On a Debian 13 with 364 packages they sent 1.2 and 0.7 MB, on an Ubuntu 24.04 with 558 packages 0.9 and 0.9 MB: the lists of the files of packages with open flaws, the times of files that were read lately, and the settings and lists of the kernel. On a machine that is a day old it was 2.1 MB for the programs. The kernel is asked only when it has open flaws. Each only reads, runs as the scan account below the usual time limit, and the whole look ends after 150 seconds or a third of the time that is left. The connection is not kept longer for a list that could not be read: it is "not known".
- **What an ordinary account on the target can do**: start a program with any name, or load a part that every account may cause to load. It can so make something look used that is not. It cannot make something look unused that another account uses, and nothing here closes a finding.

### 2.7 Credentials

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | The scanner authenticates to an impostor host | The SSH host key is checked against `known_hosts`. Public key authentication discloses no reusable secret. `--ssh-insecure-host-key` exists for labs and prints a warning | |
| T | None of note | | |
| R | Scanner logins cannot be told apart from an operator's | Use a dedicated scan account, so the target's own logs show it | |
| I | A key or token leaks through a command line, a log, a report or an image layer | Secrets are never accepted as command-line values. They come from files or environment variables: the key from a file or an SSH agent, its passphrase from `PROVASET_SSH_KEY_PASSPHRASE`, the content token from `PROVASET_CONTENT_TOKEN`. The Docker build context is an allowlist | The key file must be readable by uid 65532, and a passphrase in the environment is visible to anyone who can inspect the container. No vault integration and no credential store. Collectors that hold credentials do not run in a separate process |
| D | None of note | | |
| E | The scan account can do more than read | Collection is read-only by design. Use an unprivileged account | No tested least-privilege recipe per platform. Facts that need root are reported as unknown |

### 2.8 Targets

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | A target lies about what it runs | A remote banner yields `potential` at most. A probe can add or raise a finding and can never clear or lower one | Local facts from a compromised host can be false. Only `T1` content may lower a priority on them |
| T | File content or command output is crafted to break a parser | Size caps. A truncated or partly readable source makes the fact unknown, never empty. Target data is never placed in a command. The third-party reader of rpm databases runs in a process of its own, so a crash costs one target its package list | Parsers are not fuzzed yet |
| R | None of note | | |
| I | Content is used to read secrets from a target | Closed fact catalogue, path allowlist and deny list, enforced on the scanner and not only at lint time | See 2.6 I |
| I | The key that may only add is stolen, or its program is talked into something, and a detection reads passwords from every machine | The engine gives a detection of this part a closed list of files that hold no secret, and refuses every other one when the content is loaded (`docs/SPEC.md` section 7.7). | Which settings of those files are read is still decided by the key |
| D | The scanner harms a target | Collection is read-only. No exploit code. Probes are GET, HEAD or OPTIONS without a body, at most three requests per detection | No global request rate limit per target |
| E | A hostile target forces the scanner back to old content | Last known good is used only when activation of a new set fails. A failure during a scan never triggers it | |

### 2.9 Devices, recorded files and what applications bring along

New since 2026-12-26. `docs/PLATFORMS.md` section 3 has the reasoning, `docs/DEVICES.md` the ways. Proven with hostile fakes in the tests, and with no real appliance.

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | Somebody answers in the place of a device and gets its secret | No approval, no secret: the certificate, the SNMP engine or the host key has to be the one that a person approved, before anything is sent that needs a login. A changed identity stops every way. An answer that needs no login and has no approval is `potential` and clears nothing | A person can approve the wrong identity. The line about a retired model over UPnP can never be approved, so it is always `potential` |
| D | A user of a Windows machine writes a name into his own list of programs that keeps the reader busy for ever | Each pattern has one second for one name, and an entry that takes longer counts as unread. At most 1 MB of a text file is read, 8 MB of the settings of the web server. The reader runs below the normal priority and begins nothing new after 15 minutes | One question that hangs inside of Windows is not ended by the script. Give the scheduled task a limit of its own. Proven with PowerShell 7 on Linux only |
| S | A recorded file is made up, old, or from another machine | Closed schema, at most 16 MB. The report says when it was recorded, and a file older than seven days is not checked | The file is not signed. Whoever can write into the directory decides what the report says |
| T | A device or a file sends text that is meant for the parser, the page or the terminal | Closed forms for every answer. A version that does not fit is unknown. Size, time and number of pages are limited. Control characters are escaped. SNMP answers and archives have fuzz tests | |
| T | An archive or a directory of an application is built to exhaust the scanner | Of a jar or a war only the list of names at its end is read, at most 1 MB, and of a few named programs one manifest. At most 200 places of one program and 1,500 over all, eight directories deep. Places of packages and of the system come first. A finding names at most 100 places. No link is followed out of a library | A machine with more has the rest named as not looked at, and nothing about it is called "not affected". An ordinary account can cause that |
| I | A secret of a device ends in a report, a log or an error text | Each secret is a file of its own that only the scanner may read. The texts of a device pass through closed forms, and a secret that the device says back is hidden in every one of them, also in part and in other encodings. A password that somebody typed where the name of a file belongs is not printed. Tests plant marked secrets in every field and look for them in every output. Serial numbers are not kept | A stored password of a gateway can do whatever its account can do. Two kinds of device need one: Ivanti EPMM and Cisco Firewall Management Center |
| I | The file of a Windows machine names people and other programs | The recorder has a closed table of names and values. Every other entry of the list of programs is passed over and not counted | The directory of a program can hold the name of a person. Home directories are cut to `~` |
| D | A device suffers from the scan, or locks the account | One connection, one login attempt per scan, constant questions, no code for SET of SNMP. A server that answers "half done" gets no second try either. After a refusal `provaset run` leaves the device alone, also after a restart: the file `refused-logins.json` in the state directory remembers it until the secret changes or a person runs `provaset logins --forget` | Whoever can write into the state directory can take a refusal back |
| E | The account on a device can change something | The questions only read, whatever the account may do | The recipes for accounts that cannot do more are not built (step `ssh-2`). Use the read-only role of the maker |

### 2.10 Windows over SSH

New since 2026-12-26. `docs/research/platforms/windows-ssh.md` has the reasons and the sources, `docs/WINDOWS_SSH.md` the steps. Tried on 2027-01-01 with the SSH servers of Windows Server 2022, Windows Server 2025 and Windows 11, on throwaway machines, and in the tests behind OpenSSH on Linux (`scripts/windows/tests/test_target.py`). What was tried where stands in `docs/REVIEW.md`.

**The promise.** Whoever steals the key of the scanner gets one document with facts about the machine, and nothing else, and only from the address of the scanner. Whoever has the scan account cannot become administrator or SYSTEM.

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| S | Another machine answers | The host key is the one that a person approved, before a name or a key is sent. The greeting has to be that of the SSH server of Windows | |
| S | A document is stored and sent again, or comes from another machine | The answer repeats 128 random bits of the question. The document names the host keys of the machine that wrote it, and the key of this session has to be one of them. Its age is counted with the clock that wrote it: at most nine hours for a server and 26 for a computer that may sleep. When the last reading failed, the machine says so beside the document, and the report repeats it | A machine that somebody has taken over writes what he likes. Two machines with the same host keys, after a disk was copied, are one for this check. A machine that was set back to a snapshot shows the facts of that time until its task has run |
| T | An ordinary user of the machine changes the facts, or the program that SYSTEM runs | Both folders are made with rights for administrators and SYSTEM alone, before Windows fetches anything, and looked at again before each use. One that somebody else could have touched is made new, and a link is refused. The reader asks for the rights of each folder and each file every time, and the program that sends looks at the open file itself. With one wrong answer the scanner takes nothing from this machine | Who already is administrator can say what he likes |
| T | An ordinary user puts his own settings for the SSH server in place while Windows fetches it | The folder of the server is made first, with the rights that the server gives it itself, and everything in it is looked at right before the first start | An ordinary user who was there before the set-up is seen and stops it |
| T | A full disk or a power failure destroys the settings of an SSH server that others use | A new file is written whole beside the old one and then swapped in one step. The old one stays until the server runs with the new one. `-Undo` never deletes the copy from before while the settings are damaged or nobody knows what became of them. In a test the power failed at each moment of the set-up and of `-Undo`, and the disk was full from each moment on | Tried with a played machine and with a real full disk on Linux |
| E | Somebody without rights changes the set-up script, and an administrator starts it again for `-Check` or `-Undo` | The script lies in `C:\Program Files\ProvasetSetup`. It refuses to run from a place where others can change it or take away a folder above it, and the lines for later compare its hash first. In a folder below `C:\` every account of a Windows 11 can change a file | A script that was changed already does not refuse. So the first look at the hash counts |
| E | A folder for modules that others can change gives them the rights of SYSTEM | Every script takes its commands from the folder of Windows alone (`PSModulePath` in its first line) | |
| I | A thief of the key wants more than the document | `ForceCommand` starts one program whatever is asked, `PermitTTY no`, `DisableForwarding yes`, `AuthenticationMethods publickey`, `restrict` and `from=` at the key. The program compares one word with one form and does nothing else with it. A list of variables of its own (`AcceptEnv`), no authority for keys, no program that gives keys, one session for each login. The server is asked what counts for a login from each address of the scanner to each address and port of the machine, in the set-up and in `-Check`. A task asks for a moment as SYSTEM, because the server tells nobody else what counts for another account. Tried: another command, a terminal, sftp, scp, forwarding in both directions, variables, a password, another key, a key with the signature of an authority that the machine trusts, another address | The document tells which updates are missing. That is worth something to an attacker. A `Match` block that somebody adds later can add variables again: `-Check` sees it, and nobody runs `-Check` by himself |
| I | The password of the account | 68 random signs that exist in memory for a moment. They are not shown and not kept. No password is ever sent | |
| D | The set-up locks somebody out | An SSH server that is in use keeps its settings. The new block counts for one account, the server itself says before and after what counts for others, and the old settings come back when it does not start. Each change of the set-up failed once in a test, and `-Undo` made the machine from before. A server that is switched off and has settings or keys of its own is refused. When somebody has opened the server since the set-up, a second run changes nothing for him, and `-Undo` leaves it running | The SSH server restarts once. Open sessions can end, so the script does not run in a window over SSH |
| D | The machine sends 200 MB, or nothing | At most 16 MB, two minutes without a byte, five minutes in all, one session, one login | |
| D | A thief of the key fills the memory of the machine | One session for each login, and the file is closed before the answer is written | He can log in many times at once, and each login starts one PowerShell. Nothing limits that |
| E | The scan account becomes more | It is in no group but the one of the SSH server, where Windows has it. It may not sign in at the screen or over remote desktop, and cannot start the task. The task takes no input, opens no connection and ends after 20 minutes | A flaw in Windows, in its SSH server or in PowerShell |
| E | The SSH server is a new door | When the script installs the server, it closes port 22 for everybody but the scanner and lets only the scan account log in. The list and `-Check` say when the firewall is off, name other rules that open the port, and say when somebody has opened the server since the set-up | On a machine where SSH was in use, its old rules stay. A rule that opens every port to the program of the SSH server is not found |

`AcceptEnv`, a jail (`ChrootDirectory`), `DenyUsers`, `DenyGroups` or `AllowGroups` without us, when they count for a login of the scan account from the address of the scanner, host keys in another place, and a shell that is not one of Windows are refused by the set-up, because the promise could not be kept with them.

An attacker looked at this way on 26 December 2026. What he found and what became of it stands in `docs/REVIEW.md`, "Windows over SSH".

### 2.11 Real tests

The scanner sends questions that come from signed content ([REAL_TESTS.md](REAL_TESTS.md), section 1 has the threats T1 to T10 with their controls and tests). In short:

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| E | Whoever has a signing key lets the scanner run what they like on every machine | A test holds no command, no address, no header and no bytes. It picks from a closed list of steps, and the engine builds what is sent. Its path for a web server may hold no action word, no query and no way up, and for a test that no person has read it is one of a closed list. The same question is put once for a machine | The worst that is left: many harmless questions, inside of the limits. For a test that a person has read, a GET for a page that does something although it should not |
| E | The key of the daily run sends unusual input to every machine | The engine refuses the class `touches` from content that no person has read, and computes the class itself. A tag that switches `touches` on needs the same right as the rule | |
| D | The key of the daily run pushes the tests of persons out | Its tests go last, and a test that was taken back stays so when the file that says it is missing | |
| T | A test hides a flaw | No result closes a finding or lowers it. "Shut" stands beside it | A person can read "shut" as "safe". The text says for whom and from where, and the engine refuses sentences with words of calm |
| T | A machine answers in a way that breaks the reader | Each answer has a limit in bytes and time and one form that it has to have. Anything else is "not checked". The readers have fuzz tests | |
| S | A test for one machine reaches another one through a shared address or a jump host | The address that the machine itself saw in the login has to be the one that was dialled, and the machine has to say that a server listens there | A proxy that passes one port on to another machine is not recognised. When the machine does not name the program on the port, the result says so and changes no answer |
| D | The questions stop a server that is easily disturbed | One connection for a step, five in ten minutes, a rest between them, ports of machine controls and printers never, each test tried 200 times in a row before it is released | Tried on Debian with ten programs and four kernels, and on no appliance |
| R | An administrator sees strange requests and nobody can say what they were | Each result has the time, what was sent and what came back, and the log of the scan has a line for it | |

**The proof of a test is a file beside it, and whoever writes the test writes the file.** GitHub checks that it fits to the test and is complete, and does not repeat it. `lab/realtests/prove.py` makes it again in some minutes.

### 2.12 A console from compose.yaml

`docs/COMPOSE.md` has the containers and volumes. The same parts are on one machine that the scripts start one by one, and here they run side by side all the time:

| | Threat | Control | Gap |
| --- | --- | --- | --- |
| T | A list of a maker that somebody has changed takes over the program that reads it | The container `fetch` has the way to the internet and nothing else: no key, no database, and it can only read the signed content. `sign` has the key and no network. It copies what `fetch` has made, refuses everything in it that is no plain file, and every line goes through the checks of a release. A list that changed much more than usual waits for a person | Whoever controls `fetch` chooses what is offered for the signature. Nobody approves version data on this way, as with the scripts, and every report says so |
| E | The console is taken over and signs content that hides flaws | It sees public keys and signed content, and can write to neither | |
| E | Somebody opens a terminal as root, as Dockhand and Portainer do | Root has no rights in these containers and reads none of the volumes with keys. A command of root leaves its words in `/tmp`, and the container does one of six things that it knows: backup, look, restore, reset a password, fetch, accept | Whoever may open a terminal can do these six, and whoever may use Docker can do everything |
| I | The backup is stolen | It has no master key, so no stored login opens. The container that makes it never sees the key, only its digest | It has the names and findings of all machines, the hashes of the passwords, and the key that signs for this one machine |
| I | The master key is read from a variable | It is for programs that cannot give a file. The console copies it to its volume at the first start and the line can go. The program that reads package databases starts without it. A file or a secret of Docker is never copied | While the variable is set, everybody who may use Docker reads it with `docker inspect`, and the program that deploys keeps it |
| S | Somebody else uses the setup token | It stands in the log, as before, and works once. Without it nobody can claim the console | The port is open for the network from the start, and everybody who reads the log of the container is first |
| S | Somebody who is no proxy says that he is one | With `PROVASET_REVERSE_PROXY=docker` only addresses in the networks of this container count, and those are read at the start | Every container in such a network can name any address as the one of the client. The address is for the log and for the limit of wrong passwords |
| D | A new version damages the database | `backup` makes a copy before the new console starts, and without one the old console goes on | A program that updates single containers can go past this order |
| E | A container gets more than it needs | User 65532, no rights, no new ones, a read-only file system, limits for memory and processes, no folder of the machine, no socket of Docker. `check_packaging.py` holds each container to its list of volumes | |

## 3. The scanner's verification order

The order is part of the contract (`docs/SPEC.md` section 7). Each step has a negative test. A failure in steps 1 or 2 rejects the whole pull and changes nothing in the state directory. `provaset content pull` then exits with code 3, and `provaset run` keeps the set it already has and tries again at the next interval.

| Step | Check | On failure |
| --- | --- | --- |
| 1 | Fetch `index.json` and `index.json.sig`, each under its size cap. Verify the Ed25519 signature over the exact bytes of `index.json` against the keys in the trust directory. This happens before anything parses the index | Missing signature, unknown key, bad signature, oversized file or an empty trust directory: reject |
| 2 | Parse the index and validate it against `schema/index.schema.json`. Compare `content_version`, and at an equal version the digest of the index, with the last accepted one. Compare `min_engine` with the engine version | Invalid index, rollback or engine too old: reject |
| 3 | Compare `expires_at` with the clock | Expired content is not rejected. It is used, marked stale in every report, and strict mode is forced. With `--max-content-age` set, stale content generated longer ago than that is refused |
| 4 | For each entry: fetch the file, check size and sha256 before parsing, then validate against the schema and lint it | That detection is skipped and listed in the report. The pull continues |
| 5 | Run the embedded tests of every detection in the new set. Activate the set atomically and keep the previous one as last known good | A detection whose tests fail is skipped. If activation fails, the previous set stays active |
| 5a | Fetch `real-tests.json` and its signature. Verify, then compare the digest of the index that it names, then lint every test and run its examples | The tests are not used, and the report says why. Detections and rows are not touched |
| 6 | Record content version, content age and the detections loaded, evaluated and skipped in every report | |

Why this order:

- **Signature before parsing.** The index parser never sees bytes that a key holder did not sign. A signature carried inside the signed file has been bypassed in practice in another scanner (CVE-2024-43405), which is why the signature here is detached and covers exact bytes.
- **Hash before parsing.** A detection parser never sees bytes the index does not name.
- **Lint on the scanner, not only in CI.** The engine defends itself against content. A detection that asks for a fact outside the catalogue is rejected by the scanner even when it is validly signed.
- **Self-test before activation.** A set that verifies but does not behave as its own tests say is not used.
- **A check is spared, a digest never.** The state directory remembers which files passed schema, lint and tests with the scanner program that runs now, so that a start with 1,000 detections does not repeat them. That memory is not signed and gives nothing: the signature of the index and the digest of every file are checked each time, and a remembered digest counts only for a file that the signed index lists with it. Whoever can write to the state directory could at most let a signed detection run whose tests fail on this scanner.
- **Taking back is a reviewed act.** An index can silence a CVE as a whole only through `withdrawn`, and the step that signs compares that list with `content/withdrawn.yaml`, entry by entry and with the reason. Code that builds the index cannot add one.
- **Stale is not clean.** Old content keeps working, but nothing is lowered on its word.

Verification failures map to exit code 3 so that automation can tell "content could not be trusted" from "the scan found something" (1) and from a usage or runtime error (2).

## 4. What this single-key prototype lacks

The prototype proves the mechanics: detached signature, verify before parse, rollback floor, expiry, self-test. It is not a production update system. The production design follows The Update Framework (TUF).

| Property | Prototype | Production design |
| --- | --- | --- |
| Roles | One Ed25519 key signs the index | TUF roles (root, targets, snapshot, timestamp) with a delegation per content class: version rows, and logic content such as conditions and probes |
| Thresholds | One signature | A threshold of root keys. Logic content needs two-person approval |
| Root of trust | The online signing key is the root | An offline threshold root that signs only the role keys |
| Where keys live | A CI secret | Keys for logic content outside CI. Version rows signed by a path-restricted online key, with engine-enforced caps on deletions |
| Rotation | Manual: install the new public key on every scanner, then switch (see `docs/RUNBOOK.md`) | Rotation is signed by the root and delivered through the update channel |
| Key revocation | Remove the public key file from every trust directory | The root metadata revokes a role key for every client at once |
| Rollback | `content_version` floor and the digest of the accepted index in the state directory | Snapshot and timestamp metadata with consistent snapshots |
| Freeze and withholding | Bounded only by `expires_at` | A short-lived timestamp role exposes an origin that stops serving new content |
| Transparency | Git history on one host | A public append-only release log |
| Approval | One reviewer, if branch protection is configured. One person for version data, by decision of the product owner | Two-person approval, and fixtures written by someone other than the author for anything that can lower a finding |
| Build provenance | The images on `ghcr.io/truvis/provaset` have a signed proof (`gh attestation verify`), which no script checks. The binary alone has none | Signed build provenance for engine and content through the same chain, because a new fact type needs an engine release |
| Origins | One | At least two independent origins |
| Staging | Every scanner takes new content at its next pull | Rings, delay, pin and pause per channel. Revocations cannot be delayed or paused |
| Content that loads but is wrong | Embedded tests and the self-test | Replay of verdict changes on reference fact stores before release, and a change budget that holds a release clearing more than a set share of open findings |
| Compromise recovery | Runbook steps, never rehearsed | A rehearsed key-compromise drill before the first customer release |
| Offline sites | A local directory works as a source | A signed offline bundle with a customer-set staleness policy |

Two public incidents, both taken from the feasibility study, show why these rows matter. On 2024-07-19 a CrowdStrike content update took hosts down because the validator and the interpreter disagreed about the content, and nothing was staged. In March 2026 stolen release credentials were used to publish malicious builds of the Trivy scanner. The first is the reason the engine checks content itself and self-tests before activation. The second is the reason a signing identity held only in CI is not enough.

## 5. Rules for people

- No AI-authored condition is released without human review.
- No program and no agent approves version data, and none fills in the name of a person. One person looks at the summary and gives their own name.
- Nothing lowers a finding without lab validation (`T1`), listed fixtures and a named approver. See `docs/LIMITS.md`.
- Never commit a private key, a token or a `known_hosts` file that names internal hosts. `.dev-keys/` is for development keys only.
- Never sign released content with a development key.
- Scan only hosts you are authorised to scan. The scanner has no way to check that for you.

## 6. The scan engine of the console

`provaset console` runs the scanner in the same process as the web server and the store of SSH keys (decision C4 in `docs/CONSOLE.md`). It is the simplest thing that works, and it has a cost that an operator should know.

**What it means.** A scanned machine sends text that the scanner parses: package lists, configuration files, command output, HTTP headers. A flaw in one of these parsers would be used inside the process that can open every stored key. In `provaset scan` the same flaw reaches one key.

**What limits it.**

| Threat | Mitigation |
| --- | --- |
| A machine makes a parser panic | The panic is a failure of that machine. The scan, the other machines and the web server go on (`TestPanicAndHang`) |
| A machine never ends its answers | Size caps for files and output, a time limit for each command, `scan.machine_timeout` for the machine, and a second limit in the engine for a scan that ignores the first one |
| Somebody answers in the place of a machine | The host key is checked before the login. A key that nobody approved ends the connection: the other side sees no account name and no public key |
| A private key stays in memory during a scan | The key is decrypted for the moment of one signature and wiped after it. For RSA and ECDSA keys the memory is given back and not wiped, because the Go library offers no way to do it |
| A target leads to the console itself or to a cloud metadata service | Every connection goes through one dialer that checks the address it dials. Web addresses and redirects too |
| A row in the database names another kind of target | The kinds `local:` and `docker:` are refused once more right before a target is opened, and `rootfs:` is limited to the paths of the configuration |
| Text from a machine reaches a page, a message or a spreadsheet | It is stored as it came, cut to a length, and made harmless where it is shown. Messages have names and numbers and no values. Cells that a spreadsheet would run get an apostrophe |
| A result comes in after somebody cancelled the scan or deleted the machine | The transaction that stores a result reads the state again and drops it |
| A log or a support bundle tells a secret of a machine | A line has names, sizes and results. There is no field for the output of a command, a value or the content of a file, and what a program writes to standard error becomes one word of a closed list. The facts in a bundle name the settings of a machine and leave out their values. Tests plant secrets in every place that a machine controls, at the highest level. A name can still say something: see `docs/LIMITS.md` 7.8 |
| A log tells an attacker what a machine has | Commands and paths are for operator and admin, and so is a search for them. The place of a program that no package brought, on the page of a machine, is for them too. Every download is in the audit log, with the SHA-256 of a bundle |
| A machine fills the disk with its log, or slows a scan down with names that are slow to look through | 8 kB for a line, 5,000 lines or 2 MB for one run, 2,000 steps with a place of their own that lose their names after 256 kB, 8 MB for the facts, 64 MB for all lines and facts of one machine, and a time after which each level goes. A line that no longer fits is counted and not looked at |

**What is left.** Go is memory-safe, so a parser flaw is most likely a wrong value, a panic or much memory, and not code of the attacker. A machine can still make the console use memory and processor time within its limits. Whoever scans machines that may be hostile and keeps keys for others in the same console should run two consoles. Scan engines in processes of their own are not part of this version.
