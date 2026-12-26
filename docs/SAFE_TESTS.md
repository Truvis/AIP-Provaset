# Harmless tests: public research, one question, no effect

Contract, version 1.0, 2026-12-26. It extends `docs/DETECTION_ENGINE.md` (sections 4 to 9), `docs/AUTHORING.md` (6) and `docs/SCAN_CONTROL.md` (4, 5). The study behind it is `docs/research/safe-tests.md`. **Nobody but its author has read it.**

## 1. For the owner

| Question | Answer |
| --- | --- |
| Containers or virtual machines? | Containers for everything that is a program: web, mail, database, SSH, message broker. A container uses the kernel of its host, so a flaw of the kernel, of the start of a machine or of its kernel settings needs a virtual machine, and so do Windows and devices |
| Do we install programs in several versions and run against them? | Yes. `safe-test prove` starts the flawed version, the repaired one with the same setting, the flawed one with the setting off and a program that looks alike, asks each, and compares each machine with itself afterwards |
| Does the engine look for research and for test scripts of others? | Yes, as text. It learns which answer differs and writes the question itself. No script of others is run, stored or passed on, because such repositories can be a trap. For one mail flaw two of the first eight that were opened load a script and run it |
| Can it tell from outside whether a machine is open? | For few flaws. Of the 40 in the study six had a candidate, and four of these do not keep our own rules (section 7). For most flaws the version and the settings from inside are the answer |
| What does it mean when a test sees nothing? | **Nothing.** No finding closes and none gets smaller |

**Works today:** five flaws, each shown on real programs (section 6). Off until an admin switches it on.

## 2. Public research

`python -m provaforge.forge public` (`pipeline/provaforge/forge/public`). It stands beside the readings of the maker's pages and never in their place.

| Step | Rule |
| --- | --- |
| Find | The commit of the repair with its tests, then the maker, then write-ups, then public checkers. Addresses come from the CVE record, a public list of repositories, a search by the CVE id, and whoever runs it (`--url`, `#find=WORD` reads a long file around a word). At most 14 texts |
| Rank | Who wrote a page follows from its address (`sources.yaml`): `repair`, `vendor`, `research`, `unknown`. What a page says of itself counts for nothing |
| Refuse before anybody reads | Archives, programs, documents and binary bodies, whatever their type says. Files with names of archives and programs. Too large. A host inside of a network. Everything that Tenable, Qualys, Rapid7 (Metasploit) or Greenbone wrote, by host, by owner and by its first lines |
| Signs of a trap | Runs what it hides, loads and runs, an archive with a password, a hidden address or a shop, a block that nobody can read, words that speak to a model. One of them, and a text of rank `unknown` is shown to no reader. The person sees the address and the reason |
| Read | Two readers with the same texts in another order (`rules/public.md`). A third one when they see other signs. A quote that is not found again, stands in a passage that speaks to a reader, or is hidden, makes the claim void, with the code of the first readings |
| Keep | Claims and signs with exact quote (at most 600 characters), address, day, hash and rank, in `public.json`. **Never the page and never code.** The texts lie in a temporary folder and are deleted when the file is written. Nothing goes into a cache |

**What a claim from here can do.** There is no way in the code from it to a safe answer: `claims.effect` can take "not exposed" away and add lines for a person, and a test plays 1,000 documents by chance against that.

| Claim | Effect |
| --- | --- |
| A condition that the maker does not name, advice that is not enough, more that is affected | "Not exposed" is gone until a person has looked (`--void pNN`) |
| Something is safe | A question to a person. Never an answer, whoever says it |
| A trap for a test | Stands in the test under "cannot tell", when two readers have it and its source is known |
| Only an unknown source says it | A question, never more |

**From signs to a test.** Signs that have to be seen together make a way. A test may use a way when two readers have it, nothing in it crosses the line, a question of the list shows it, and not all of it is there on a repaired service too. "Repaired" needs the maker or the change itself. A way is worth its weakest part.

## 3. The test

Shape `safe-test`, in addition to another shape. In the detection it is `safe_test` (`schema/detection.schema.json`).

```json
{"service": "ssh",
 "questions": [{"id": "q1", "kind": "ssh-offer"}],
 "flawed": {"any": [{"decides": "vendor", "all": [
     {"question": "q1", "field": "kex", "op": "has_not", "values": ["kex-strict-s-v00@openssh.com"]},
     {"question": "q1", "field": "ciphers", "op": "has", "values": ["chacha20-poly1305@openssh.com"]}]}],
   "evidence": [{"quote": "...", "url": "https://..."}]},
 "cannot_tell": ["What other programs of the same package on the device do, such as the client."]}
```

**The closed list** is Go code (`internal/safetest/catalogue.go`). The pipeline reads `questions.json`, which a test writes from it. Content names a question and never holds bytes. The only text of content that is sent is the path of a page.

| Question | Sent | Fields: what it does / what it says of itself |
| --- | --- | --- |
| `ssh-offer` | Our identification line, then goodbye. No lists of ours, so no key exchange begins | `kex`, `host_keys`, `ciphers`, `macs` / `software` |
| `tls-offer` | The first message of a client with one version and one group of ciphers by name, then goodbye | `accepted`, `version`, `cipher` |
| `http-request` | One GET, HEAD or OPTIONS. Path of letters, digits, dots, dashes and slashes, no query, no words such as `reboot`, `logout`, `passwd`. No redirect is followed | `status`, `allow` / `version`, from the page or one of five headers |
| `greeting` `smtp` | `QUIT` after the greeting | / `software`, `version` |
| `greeting` `openwire` | Nothing | / `software`, `version` |
| `database-question` `mongodb-hello`, `mongodb-version` | The first two commands of every driver and shell, before a login | `compression` / `version` |

A new question is a change of the scanner, with a sentence that says why it cannot do harm, a test that holds its bytes, and hostile servers against it.

**Limits, held by the connection and not by an author:** 1,536 bytes out, 64 KB in, 10 seconds, 4 seconds for a service that has to speak first. For one device: one connection at a time, 10 seconds between two, five in ten minutes, no second try, nothing more after silence. Ports of controllers, 515 and 9100 are never touched. An answer serves all tests of a scan.

**What an answer means**

| Outcome | When | Effect |
| --- | --- | --- |
| `seen` | All clauses of one way are true | A finding, basis and confidence `harmless_test`, in words "seen by a harmless test", beside "by version" and "by setting" |
| `not_seen` | They are not | None. The report says that it proves nothing |
| `service_repaired` | A way of `repaired` is true | None on any finding. It is about this service on this port |
| `no_answer` | A field is missing, the service is silent or talks nonsense | The target is not a clean one |
| `not_asked` | A rule, the budget | The reason names it |

`exposed` needs two things: every clause is about what the service **does**, and the maker or the change says that this is the flaw. Everything else is `potential`. When both sides hold, the test contradicts itself and the flaw counts.

## 4. Lab and gate

`python -m provaforge.forge safe-test make`, then `prove`. `safetest.json` holds the test and its states before a machine exists. `safeproof.json` holds what was seen.

- Machines stand in `safe/recipes.yaml`: programs from their projects with a hash, on a network without a route. The program's own command says what is true first. When it says something else, the machine proves nothing.
- States: flawed, repaired and else the same, flawed build switched off, another program, tells less, repaired without a new version. One that nobody can build has a reason.
- Afterwards the processes, the files and the open connections have to be what they were. Lines in the log of the service are allowed, as every client leaves them.

**Refused, and nothing outweighs it:** a flawed service that is called repaired, a repaired one or another program on which the flaw is seen, a flawed one that is missed, a trace, a state without a machine and without a reason, a word of the lint. The gate takes a test for review only, and `reviewed_by` stays empty. `build` puts a test into the detection only after that.

Classes of counterexamples (`attacks.yaml`, group `outside`): repair without a new version, feature taken for the flaw, another program answers alike, silence taken for safety, a test leaves a trace.

## 5. Switching it on

Function `ask.safe_tests` for the catalogue of `docs/SCAN_CONTROL.md` 4.8, area C:

| What it does | Values | Where | Risk |
| --- | --- | --- | --- |
| Ask a service the harmless questions of a detection | **off**, on | off everywhere, **on only for a network or a tag** | D2: `admin`, with a reason |

Never, whatever a rule says: level of care below `normal` (built in is `careful`, so a policy has to raise it), the kinds `controller` and `medical`, a device with the tag `careful`, `industrial` or `medical`. The narrower place counts, of two answers at one place the safer one. A name with several addresses needs a yes for each. Without a rule not one packet leaves, not even to the name server.

Until `internal/policy` exists, the part that this function needs is in `internal/safetest/rules.go` and reads the file `provaset-control/1` (`examples/safe-tests/rules.yaml`):

```
provaset scan --content examples/safe-tests --allow-unsigned --rules examples/safe-tests/rules.yaml --target outside:10.2.0.7:22/ssh --format table
```

A target names host, port and service, because a question for one service is not harmless on another. Nothing looks for ports.

## 6. Shown on real programs, 2026-12-26

| Flaw | Asks | Flawed, seen | Repaired | Switched off, or alike | Wrong alarm that stays |
| --- | --- | --- | --- | --- | --- |
| CVE-2023-48795 Terrapin | SSH offer | Debian 12 `deb12u1`: exposed. With CBC and EtM: potential | OpenSSH 10.2, Debian `deb12u3`: this service is repaired | Ciphers off: nothing. Dropbear with the repair: repaired | none |
| CVE-2025-14847 MongoDB | Version, ways to compress | 8.0.16, also with a login | 8.0.17: nothing | zlib off, FerretDB: nothing | none known |
| CVE-2025-24813 Tomcat | Version on the page for a missing page, methods it allows | 9.0.98 with writes | 9.0.99 with writes: nothing | 9.0.98 as shipped: nothing. Apache with WebDAV: no answer | Debian's 10.1.34 with the repair |
| CVE-2023-46604 ActiveMQ | Greeting | 5.18.2 | 5.18.3: nothing | Artemis: no answer | Debian's 5.17.2 with the repair |
| CVE-2019-10149 Exim | Greeting | 4.89 of Debian 9 | 4.96: nothing | Postfix: no answer | Debian's 4.89 with the repair |

The lab has changed the tests: Artemis writes an error when a client is silent for ten seconds, so a question that only listens ends after four. The gate refused the test for Exim three times, because processes of Postfix came and went on the machine that looks alike. Postfix replaces its own workers about every 100 seconds, also when nobody asks. The lab now watches such a machine first (`idle_s`) and lets only those workers move that moved without a question.

## 7. Candidates that are no test

| Flaw | What is published | Why not |
| --- | --- | --- |
| CVE-2024-21762 FortiOS | A request with a false length. A flawed device waits until its time limit | It holds a process, and no client sends it |
| CVE-2025-32433 Erlang SSH | A channel is opened before the login | That is the flaw itself. A flawed server begins to obey |
| CVE-2022-22965 Spring | A parameter that reaches into the class loader | The same: it uses the binding that is the flaw, and what it sets depends on the application |
| CVE-2017-0144 MS17-010 | A transaction with false sizes | It goes through the flawed code, and no client sends it |
| CVE-2020-0796, CVE-2014-0160 | Is compression, is the heartbeat offered | A repaired system offers it as well |

## 8. What is missing

- **Both readings of the five flaws were made by one agent**, one after the other. They follow the rules and are not independent. No model has read public research through the API.
- `tls-offer` was tried against the TLS of Go and played servers, and no flaw uses it yet. Offers that differ by direction are put together in `ssh-offer`.
- `provaset run`, the console and `internal/policy` do not know the function. Only `provaset scan --rules` does.
- Released detections have no `safe_test` yet. An engine without this part refuses a detection that has one, so the index has to ask for the next engine version first. Five complete ones are in `examples/safe-tests` for trying.
- **What the trial of the skill showed** (CVE-2019-10149, start to end): it works, with the work of a person at two places, the answers of the readers and the machines of the lab. `build` refused CVE-2023-46604 for a row of Ubuntu 18.04 that the scanner takes for a foreign build, so its example is a plain carrier made by the lab. That is a matter of the rows and not of the test.
- The count of connections to a device lives in one process. Somebody who starts the command line again and again passes it.
- Signs of a trap are lists of words. A text without any of them can still lie. What holds then: two readers, a rank by address, a lab, and no way to a safe answer.
- A test that comes through a load balancer or a proxy is answered by whatever stands there.
- Pages of github.com, such as the text of a commit, did not answer from the machine this was built on. Files under raw.githubusercontent.com did.
