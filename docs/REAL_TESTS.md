# Real tests

A scan reads versions and settings. A real test goes one step further: it asks the machine whether a door is open. Does the kernel let this ordinary account make a network of its own? Does this server take commands before a login? Does sshd still offer the two ciphers without the repair?

This file is the contract. The engine, the schema (`schema/realtest.schema.json`), the lint and everybody who writes a test hold on to it. It builds on `docs/SPEC.md` (content and trust), `docs/SCAN_CONTROL.md` (who decides, limits, stop) and `docs/SECURITY.md`.

| Word | Meaning here |
| --- | --- |
| Flaw | A CVE |
| Door | One thing that an attacker needs for a flaw and that can be open or shut: a setting, an offer of a server, a right of an account |
| Test | One file of signed data that says how one door is tried |
| Step | One question from the closed list in section 3. The program knows it, the file only chooses |

## 1. Threat model of the function itself

A function that sends something to machines because a file says so is itself a target. Everything below follows from this table.

| # | What goes wrong | What it could do | What holds it |
| --- | --- | --- | --- |
| T1 | **A signing key is stolen.** Somebody signs tests of their own | Turn every scanner into a weapon against the machines it may log in to | A test holds no bytes, no command, no script, no address and no port number outside of a list. It picks steps, and for each value of a step a word from a closed list of the engine. The only free value is the path of a web request, in a narrow form, and only for a test that a person has read: the others choose from a list (3.4). So the worst that a thief gets is an unfitting question from our own list, asked at a machine that is scanned anyway, within the limits of section 5. The thief can still write a wrong `open_when`: that gives false results, as a wrong detection does today. The key of the program that writes tests every day can do even less (section 9) |
| T2 | **The machine that answers is hostile.** | Crash the scanner, fill its memory, hold it, plant text in a report | Each answer has a limit in bytes and time, and is cut into named fields by our own readers, which are fuzzed. Only fields leave the step, never the answer itself. Text is one line of visible characters with at most 200 of them. A hostile machine can lie about its door. "Shut" therefore never closes, hides or lowers anything |
| T3 | **The test is wrong.** It says "shut" and the door is open | A person trusts it | "Shut" changes nothing but its own line. It names the door, the account, the place and the time. `open_when` and `shut_when` are two rules, and what fits neither or both is "not checked". A release needs a proof from real machines in four states (section 8) |
| T4 | **The test reaches the wrong machine.** Behind one address stand several machines, or a port belongs to another program | We ask somebody who never agreed, and write the answer on the wrong page | The address is never in the file. A test about a service runs only where the scan has just logged in, on the address of that login, and only when the machine itself names the same address and port for the login as we do (`SSH_CONNECTION`). Behind an address translation nothing is tried. The port has to be one on which the machine says that it listens. When the machine tells the name of the program there, it has to be the right one. When it does not, the account that owns the port has to be the one of the program, or the result carries a doubt and changes no finding (section 6). The name of a web address is looked up once, and all questions go to the address that came |
| T5 | **The machine breaks.** Some devices fall over from one unusual packet | An outage | No test for devices (`snmp://`, `api+...`, `ssh+<kind>://`, `upnp://`), none on ports of controllers and printers. One connection at a time, a rest in between, five without a login to one port and ten to one address in ten minutes. What is unusual has its own class and is off |
| T6 | **The question leaves a mark.** | An administrator or a program that watches the machine takes the scan for an attack, or a program locks us out | 200 runs in a row in the lab, with the logs of the target read before and after. A question that leaves a line with "denied" or "error" somewhere has a guard that asks first whether it would (3.6) |
| T7 | **The question changes something** | A module stays loaded, a setting is different | Nothing is written, no setting is touched. A question that would make the kernel load a part is not asked (3.6). Everything that is made (a namespace, a file number) ends with the process that made it |
| T8 | **The result tells too much** | A secret in a report | Fields have closed forms. No page, no content of a store, no name of a user is kept. What was sent is a constant without an account or a password in it |
| T9 | **An old test comes back** | A test that was taken back runs again | The file is bound to one signed index by its digest. With a new index the old file no longer counts. Past the expiry of that index no test runs at all |
| T10 | **The program that writes tests is talked into something**, for example by a prepared web page | It publishes a bad test by itself, and nobody looks | What no person has read may only ask (class `asks`), may only add, and never takes an answer away. The scanner holds it to that by the key, and not by what the file says (section 9) |

What this does not hold off: a thief with the signing key can make every scanner say "open" or "shut" as they like. "Shut" hides nothing, and "open" costs work. That is less than the same key can do with detections (`docs/SECURITY.md` 2.3).

## 2. What is never done

1. Nothing is exploited. A test asks whether the door is open. It never triggers the fault itself.
2. No file is written outside of an own, empty, temporary directory. The steps of this version need none and write none.
3. No setting is changed, no module is loaded for good, no service is stopped or started.
4. No password is tried, also not an empty or a well-known one. No user name is sent.
5. No content of users is read: no page, no row, no key, no mail.
6. Where the door can only be tried by triggering the fault, there is no test. The ledger (`content/ledger.jsonl`) says so for the flaw, with the reason, so that nobody starts again.

## 3. The steps

The list is closed. It stands in `internal/realtest/steps.go`, and the schema has the same words. A step that the engine does not know makes the whole test unusable on that engine ("needs a newer engine"), never a part of it.

| Step | Asked from | Values | Fields of the answer |
| --- | --- | --- | --- |
| `ssh-hello` | the network | none | `software`, `kex`, `host_keys`, `ciphers`, `macs`, `compression` |
| `tls-hello` | the network | `versions` (`1.0` to `1.3`), `alpn` (`h2`, `http/1.1`) | `version`, `cipher`, `alpn`, `alert` |
| `http` | the network | `method`, `path` | `status`, `allow`, `allow_first`, `dav`, `auth`, `type` |
| `tcp-ask` | the network | `phrase`: `redis-ping`, `mongodb-hello`, `mongodb-hello-zlib`, `smtp-ehlo` | by phrase, below |
| `udp-ask` | the network | `question`: `dns-recursion` | by question, below |
| `kernel-ask` | the machine | `question`: `user-namespace`, `user-network`, `bpf-program`, `perf-own-process`, `perf-with-kernel`, `io-uring`, `socket` with a `family` | `answer` (`taken`, `refused`), `errno` |

Every answer has an `outcome`:

| Outcome | Meaning | Can it decide? |
| --- | --- | --- |
| `answered` | The program on the other side understood the question and said something that fits | yes |
| `refused` | No connection, a closed door before the question | no |
| `silent` | Nothing came within the time | no |
| `unclear` | Something came, and it is no answer to this question | no |
| `not-asked` | A guard, a limit or a switch held the question back | no |

**A refused connection is not "shut".** It says that this way from this place was closed at that moment.

### 3.1 `ssh-hello`

Reads the list of methods that an SSH server offers in its first packet (RFC 4253, 7.1). For a target `ssh://` the list is the one from the login of the scan itself. So it costs no connection and leaves no line in the log of sshd. `compression` has the words of the server: `zlib@openssh.com` begins after the login, `zlib` before it.

### 3.2 `tls-hello`

Opens TLS and closes it again. Nothing is sent through it. A server that ends it with a word of the protocol ("protocol version") has answered: the word is in `alert`, and the other fields are missing. The certificate is not checked, because nothing is trusted to the other side.

### 3.3 `tcp-ask` and `udp-ask`

| Word | What goes out | Fields | Class |
| --- | --- | --- | --- |
| `redis-ping` | `PING` and a line end | `reply`: `pong`, `login-needed`, `protected-mode` | asks |
| `mongodb-hello` | The first message of every driver (`hello`), with the methods of compression that a driver can offer: zlib, snappy, zstd | `compressors`, `wire_version` | asks |
| `mongodb-hello-zlib` | The same message, packed with zlib, with the right length in it | `compressors`, `wire_version`, `packed` (`zlib`, `none`) | touches |
| `smtp-ehlo` | `EHLO provaset.invalid`, then `QUIT` | `extensions`, `auth` | asks |
| `dns-recursion` | One question for the zone `127.in-addr.arpa.`, recursion not wished | `recursion` (`yes`, `no`), `code` | asks |

Every answer of a name server says whether it would ask others on behalf of the one who asks, also an answer to a question that does not want it. So the question goes nowhere else. The zone is one that BIND and Unbound answer for on their own. For another name, `localhost` among them, a BIND that looks names up for its own networks only writes `query (cache) ... denied`, and fail2ban has a rule for that line. `recursion` is missing when the server answers with an error that says nothing about it.

### 3.4 `http`

One request without a body, over HTTP/1.1. No redirect is followed.

- Methods: `GET`, `HEAD`, `OPTIONS` (class asks), `TRACE`, `PROPFIND` with `Depth: 0` (class touches). No other.
- **A test that no person has read** asks, with every method, only for the pages of a list in the engine (`pages` in `internal/realtest/lint.go`): the first page, and pages of some programs that show something without a login. Any other path needs a person who has read the test, because no list of bad words holds off every path that does something. That holds for `OPTIONS` too. An application that does not look at the method runs all the same: one in the lab started its backup for `OPTIONS /runbackup`. `OPTIONS *` is about the server and is free.
- **A page of the list that holds something of users is asked with `HEAD` alone**, whoever has read the test (`headOnly`). So none of it comes. One is there: `/jsonapi/user/user` of Drupal.
- Path: `*` for `OPTIONS`, or at most 100 characters of `A-Z a-z 0-9 / . _ -`, beginning with `/`, no `//`, no `.` or `..` as a part, no query, no `%`, no `;`.
- A path is refused when one of its words is an action or a door to programs: `reboot`, `restart`, `shutdown`, `reset`, `delete`, `stop`, `cgi-bin`, `goform`, `exec` and the others in `internal/realtest/lint.go`, or when it ends like a program (`.cgi`, `.sh`, `.pl`, `.exe`). The strong ones are found inside of a longer word too: `/rebootSystem`, `/deleteAll`, `/log-out`.
- Only the named fields are kept. The page is thrown away unread, and `auth` has the names of the methods without the realm. `allow_first` is the first word of `Allow`: Tomcat up to 8.5.30 and 9.0.2 says `PUT` whatever its setting is, and is known by the order.

### 3.5 `kernel-ask`

Runs on the machine through the login of the scan, as its ordinary account. The command is a constant of the engine and uses what is there: `unshare` of util-linux or BusyBox for namespaces, and for the other questions `perl` (a part of every Debian and Ubuntu) or `python3` (on every Red Hat system) with a short program of ours, which makes one system call, closes what it got and says `taken` or the name of the error. Nothing is copied to the machine.

| Question | The call | The same call in daily use |
| --- | --- | --- |
| `user-namespace` | `unshare(CLONE_NEWUSER)` with the own number mapped to root | every browser, rootless containers |
| `user-network` | the same with `CLONE_NEWNET` | rootless containers |
| `bpf-program` | `bpf(BPF_PROG_LOAD)`, a socket filter of two instructions: return 0 | systemd, as root |
| `perf-own-process` | `perf_event_open`, a clock of the own process, switched off | `perf stat` |
| `perf-with-kernel` | the same, with the time that the process spends in the kernel | `perf stat`, where the setting allows it |
| `io-uring` | `io_uring_setup` with one place | databases, QEMU |
| `socket` | `socket()` of one family of a closed list: `sctp`, `tipc`, `alg`, `mptcp` | programs for these networks |

- **A program of 32 bits on a processor of 64** has other numbers for the same calls. Then nothing is called.
- **Where the audit trail of the kernel is on**, as on every Red Hat system, `bpf-program` leaves `BPF prog-id=... op=LOAD` with the call and the command line, and `op=UNLOAD`, like every start of a service by systemd.
- **Root is no ordinary account.** A login as root, or one that has any capability, gives `not-asked`. What root may do says nothing about others.
- A container that may not do it says so for this container, and the result names it as "from inside a container".

### 3.6 Guards

A guard is a part of the step and not of the file. It looks before the question is asked.

| Question | Guard | Why |
| --- | --- | --- |
| `user-namespace`, `user-network` | `kernel.apparmor_restrict_unprivileged_userns` is not 1 | Ubuntu from 23.10 on writes `apparmor="DENIED"` into the kernel log for each try |
| `socket` | The part is built in or loaded already, or `modprobe -n -v` says that it is blocked or missing, for every name under which the kernel asks for it (`net-pf-2-proto-132-type-1` and `net-pf-2-proto-132` for SCTP) | The kernel would load the part, and it would stay. An account without rights cannot take that back |
| all of `kernel-ask` | None of the directories of known endpoint protections is there (`guards` in `internal/realtest/ask/kernel.go`) | For them an account that starts `unshare`, or that loads a BPF program from a line of Perl, looks like the first step of an attack |
| all of `kernel-ask` | The account has no rights of root, the processor is one whose numbers of calls we know (x86-64, ARM 64), and perl or python has 64 bits | |
| all steps over the network | T4 and T5 | |

When a guard holds a question back, the result says it in words, for example "not checked: the kernel would load the part sctp for it and keep it".

## 4. Classes, and who may switch them

| Class | Function in the catalogue | Meaning | Default |
| --- | --- | --- | --- |
| `asks` | `tests.ask` (risk 1) | An ordinary request or system call, as any normal program makes it | on |
| `touches` | `tests.touch` (risk 3) | Unusual and harmless input to the very program with the flaw | off, until a person switches it on for a network, a tag or a device |

- **The engine computes the class** from the steps and their values. A file that says another one is refused. So nobody can sign a `touches` as `asks`.
- Both are functions in the sense of `docs/SCAN_CONTROL.md` section 4, resolved by its order: built-in default, organisation, network, kind, tag, device, the narrower place counts, and the safer answer among several at one place. `internal/policy` holds the two and the resolver.
- `tests.touch: on` for the whole organisation is refused. It needs a network, a tag or a device.
- A tag on which `tests.touch` hangs is set and taken away like the rule itself: by an admin who has just given the password again. Else whoever may write a tag could switch it on without knowing.
- A rule finds its machine however the name was written (`ssh://scan@host` and `ssh://scan@HOST:22`), and one that switches something off holds for every account there. A rule with an end replaces the others for the same tag, network or device, and for no other one.
- **A test that no person has read is never of the class `touches`.** The engine refuses it, whatever the file says and whatever is switched on. "Read" means: signed with a key that may do everything, and a name in `reviewed_by`. What came with a key that may only add counts as unread, also with a name in it.
- Around it stand the rings that no rule can widen: no test for devices, for recorded files and mounted disks, and none on the ports of controllers and printers.
- **What is switched off is "not checked, switched off"** in the result, never silence (S16).
- **In the console** the list of rules stands on **Settings, Detection content, Real tests**. An admin switches `touches` on there for a tag or a network, with the password. Switching it off needs no password. Everything else goes through `/api/v1/test-rules`.
- **Stop** ends a test like everything else: each connection goes through the dialer of the console, each command over the session of the scan.

## 5. Limits

| What | Limit |
| --- | --- |
| One step | 1 connection, 10 s, at most 1 KB sent, 64 KB read. UDP: two packets sent, one answer read |
| One test | 4 steps, 20 s. A file may ask for less time, never for more |
| One machine in one scan | 24 tests, 60 s, 5 connections without a login, 30 commands, and a few more to see who has a port |
| One address, whoever asks and by whatever name | 5 connections without a login to one port and 10 to all of them in 10 minutes (`every_level` in SCAN_CONTROL 5.1). One scan makes at most 5, so a second one after a repair can ask the same again |
| The same question | Once for a machine in one scan, however many tests have it |
| Rest | 2 s between two connections. Between two commands the rest of the scan (SCAN_CONTROL 5.3) |
| One test file | 64 KB, 200 flaws |
| All tests of a release | 4 MB, 2,000 tests |

When a limit is reached, or the connection or the time ends, the tests that are left are "not checked" with that reason. The tests of the first part go first, so that a key that may only add cannot use the limits up. Among them, and then among the others, those that found their door open last time go first, then those for flaws that are used in attacks, then those that answer for the most findings.

**What was open stays open until a scan asks again.** "Scan again" is what people press after a repair. When a limit, the time or the network keeps an answer away then, the last `open` of the same test stays, with its time, and `kept` says why it could not be asked again. It counts only for a flaw whose installed version is the one of then, and for the same version of the test. A test that a person switched off, a server that does not listen any more and a door that is shut now end it. The console keeps the last answers. A scan of the command line has none of before.

**When a test runs at all:** only when the scan has an open finding for one of its flaws on this machine. A machine without the flaw gets no question.

## 6. What a result says

| Result | Said when | What it changes |
| --- | --- | --- |
| `open` | `open_when` is true and `shut_when` is not | The answer gets stronger, see below |
| `shut` | `shut_when` is true and `open_when` is false, and the machine has no second server of this kind on another port. Not known is not false | Nothing but its own line |
| `not_checked` | Everything else: switched off, held back, refused, silent, unclear, both rules true, or neither | Nothing |

**Shut is narrow.** It holds for the door that was tried, as the account that tried it, from the place where it was tried, at that moment. The sentence of the result says all four. **For a test that no person has read the engine writes that sentence and the question itself:** what was asked, what the answer was, and that it closes nothing. The words of such a test could say "an attacker cannot get in" on the page of a flaw that is open. It never closes a finding, never lowers a severity and never counts as "Protected". A server that is shut for our account over the network can be open for others.

**One port is asked.** When the machine says that it has such a server on a second port too (the usual ones of the test, and for a program of one language every port that it has), a shut door on the first is `not_checked`, and the reason names the port where nobody has asked. A second Redis without a login stood behind "shut" before.

**Some doors can never be called shut.** They have more addresses than four questions can try: a program in a directory, under another name, on another port, behind a proxy that hides one page and not the one below it. A 404 says nothing then. Such a test has no `shut_when` and says only `open` or `not_checked`. When the door was open in the last scan and does not answer now, the result is `not_checked` and not the `open` of before: a scan has asked.

**Open is strong.**

- The finding carries it in `tried`, and the report puts it first.
- When the test says for a flaw that this door is all that an attacker needs besides the version (`alone: true`), a finding with the verdict `affected_exposure_unknown` or `affected_not_exposed` becomes `exposed` with the basis `tried_open`, at the severity of the vendor. A setting that was read and an answer that was tried contradict each other then, and the one that was tried counts. The note has the verdict from before.
- Without `alone` the verdict stays, and the line says what was found.
- **A test that no person has read** makes `affected_exposure_unknown` `exposed` in the same way. Against an `affected_not_exposed` of another check it does not win: two statements stand against each other, so the finding becomes `affected_exposure_unknown`, at the severity of the vendor, and the note has both. Two such tests are no more than one. It can bring an answer to Yes, Only if or Not checked, and never to Protected, Not in use or not affected. No test can: there is no way from a result to one of these three.
- A `potential` and a `version_unknown` stay what they are: a door says nothing about a version.
- **With a doubt nothing changes.** An ordinary account does not see which program has a port. When the port belongs to the account of the program (`redis`, `mongodb`, `tomcat`), that is enough. When it belongs to root or somebody else, a container with the same port can have answered. The result then has `doubt`, "The machine does not say which program has port 6379.", and no verdict changes.
- For the five answers of "Does it apply here?" a door belongs to the condition with its name, and to each one that names it in `doors` (`docs/SPEC.md` section 7.6). Open makes the condition "there", also against a setting that says otherwise. When no person has read the test and the setting says no, the condition is "could not be read", and the answer "Not checked". A flaw with `alone` has answered itself, and that is "Yes" in the same way. Shut leaves the reading as it was. `docs/SPEC.md` section 5.6 has the whole order.

Each result has, once for the machine in `tried` of the report:

| Field | Example |
| --- | --- |
| `test`, `version`, `door`, `class` | `ssh-terrapin`, 1, `ssh-without-strict-kex`, `asks` |
| `result`, `text` | `open`, "sshd offers ChaCha20 and not the repair (strict key exchange)" |
| `doubt` | Why another program than the one with the flaw may have answered. Mostly absent |
| `reason` | For `not_checked`: why, in words |
| `as` | "nobody (without a login)", or "the account of the scan (no rights of root)" |
| `from`, `to` | "the scanner", "port 22" or "the kernel of this machine" |
| `at`, `took_ms` | |
| `exchange` | For each step: what was sent, its outcome and the fields that came back, in short |
| `repeat` | One line that a person can type to see the same, where there is one. Not for a question that was held back |
| `flaws` | The findings of this machine that it answers for |
| `reviewed` | Whether a person has read the test |

The console shows it on the page of a vulnerability, of a CVE and of a machine (Services, "Tried here"): what was asked, the answer, when, and who has read the test. It keeps the tests of the last good scan of each machine, and their time is the one of that scan.

A finding has `tried` with `test`, `door`, `result` and `text` only, without a time, so that two scans with the same answer are equal. What was sent and what came back holds no secret, because no step sends one and no field can carry one.

## 7. The file of a test

`content/tests/<id>.json`, validated by `schema/realtest.schema.json`.

```jsonl
{
  "schema_version": "1.0",
  "id": "ssh-terrapin",
  "version": 1,
  "title": "Does sshd offer the ciphers of Terrapin without the repair?",
  "door": "ssh-without-strict-kex",
  "class": "asks",
  "at": {"place": "service", "programs": ["sshd"], "ports": [22]},
  "flaws": [
    {"id": "CVE-2023-48795", "alone": false,
     "needs": "ChaCha20-Poly1305, or a CBC cipher with an encrypt-then-MAC, no strict key exchange, and a place between client and server",
     "source": {"url": "https://www.openssh.com/txt/release-9.6", "quote": "..."}}
  ],
  "steps": [{"id": "hello", "step": "ssh-hello"}],
  "open_when": {"all": [
    {"field": "hello.ciphers", "has": ["chacha20-poly1305@openssh.com"]},
    {"field": "hello.kex", "has_none": ["kex-strict-s-v00@openssh.com"]}]},
  "shut_when": {"any": [
    {"field": "hello.kex", "has": ["kex-strict-s-v00@openssh.com"]}]},
  "says": {"open": "...", "shut": "...", "shut_by": "..."},
  "examples": [
    {"name": "Debian 12 as it came out", "answers": {"hello": {"outcome": "answered", "fields": {"ciphers": ["..."], "kex": ["..."]}}}, "expect": "open"}
  ],
  "provenance": {"authored_by": "ai-assisted", "reviewed_by": [], "sources": [{"url": "https://..."}]}
}
```

| Member | Rule |
| --- | --- |
| `id` | Small letters, digits and `-`, 3 to 60 characters. The name of the file |
| `version` | Goes up by one with every change of what is asked or how it is judged. The proof is for one version |
| `door` | The name of the door. Where `applies/*.jsonl` has a condition for the same thing, the same name |
| `at` | `{"place": "machine"}` for `kernel-ask`, `{"place": "web"}` for `http` and `tls-hello` at a web address and at web servers, `{"place": "service", "programs": [...], "ports": [...]}` for the others. `programs` are names of a closed list, `ports` at most 4 from the list of usual ones that the engine has for each program. The engine decides where that is (T4). A server that speaks one language only (Redis, MongoDB, BIND) is also asked on another port when the machine names the program there. A web server, a proxy or Java is not |
| `flaws` | May grow. A test without a person's name gains flaws in later runs, with a new `version` and a new proof. What it asks, how it judges and every flaw that is there stay as they are: only a person changes or removes them (`pipeline/provaforge/onlyadds.py`). Each with what the attacker needs and a quote with its address. `alone` only when the quote says that nothing else is needed. "By default" is a second condition. A flaw that an account behind this door cannot reach at all does not belong here: some flaws of BPF need a right of root on top |
| `shut_when` may be missing | Then the test can only say `open` or `not_checked`, and has no `says.shut` and no example for `shut`. Leave it out whenever somebody can think of a machine whose door is open and that answers like a shut one |
| `open_when`, `shut_when` | Trees of `all` and `any`, at most 3 deep, with leaves `{"field": "<step>.<field>", "has": [...]}` (one of these words is there) or `has_none` (none of them is there). A leaf over an answer that did not come is unknown, and unknown goes through the tree as in SPEC 4 |
| `says` | Sentences for people: `open`, `shut`, and in `shut_by` the setting that shuts the door, when there is one. At most 200 characters of ASCII, one line. They tell what the door did, to whom and from where. Words such as "safe", "protected", "not affected", "false positive" or "reviewed", and addresses, are refused |
| `time_s` | Optional, less than 20 |
| `examples` | Recorded answers with the result that has to follow. At least one for `open`, one for `shut` when the test can say it, one for `not_checked`. They run when the test is loaded, without any machine |
| `provenance` | As in a detection. Nobody but a person writes into `reviewed_by` |

### Lint

`provaset lint-test <file>` and the loader use the same rules. A test with one error is not loaded. Errors: everything that the schema refuses, a class that is not the computed one, a field that the step does not have, a step that no rule looks at, a word that the field can never have where the list of words is closed, a path that 3.4 refuses, a step that does not fit to `at`, a program that does not speak the phrase, a port that this program does not usually have, `open_when` or `shut_when` without any word that has to be **there** (absence alone is no proof of anything), a failing example, a missing one, no source, a sentence that promises what no test can know.

A path outside of the list of 3.4 is no error of the lint. The scanner leaves such a test out as long as no person has read it, and says so.

## 8. The proof

`content/tests/<id>.proof.json`, in the same schema file under `$defs/proof`. **Without a proof for exactly these bytes of the test nothing is packed into a release.** It is written by `lab/realtests/prove.py` from real machines that we started ourselves, never by hand. Which machines there are stands in `lab/realtests/states/<id>.yaml`. A run without a person may not write there, so for its tests the same description is a part of the proof (`machines`).

| Part | Rule |
| --- | --- |
| `test_sha256` | Digest of the test file |
| `states` | At least four, each with the version of the software, the commands that made it, the answers and the result: `open`; `repaired` (the software with the repair); `shut` (the same flawed software, shut by a setting); `other` (the negative control: the door is open for another reason, for example another program with the same offer) |
| A test without `shut_when` | Has the same four machines. The one of the kind `shut` gives `not_checked`, and so does one of the 200 runs in a row. Machines whose door is open and that the test does not see belong into the proof too, as `open` with `not_checked` |
| `expected` and `got` | Have to be equal in every state. `finding` says whether the scanner lists the flaw there. In `repaired` and `other` it must not |
| `flaws_found` | The flaws of the test that the scanner found on one of the machines. Each one has to be there: what no machine has was not tried. Proofs of before 2 January 2027 do not have it, and a flaw that is added to such a test needs a new proof |
| `row` | 200 runs in a row against `open` and against `shut`: how many gave the same result (all of them), and which lines the logs of the target got meanwhile, with a count. A line that an administrator would take for an attack or a fault ends the proof. Lines of the login itself count as those of the scan. The audit trail of the kernel is on in the virtual machines |
| `cost` | Bytes sent and received, connections, commands, processor time on the target, median time |
| `not_proven` | In sentences: systems, versions and places that nobody tried |
| `machines.rows` | For a program that is in no package: what the version data of a release says about the flaws of this test. The scanner finds the program by it, in a release that `prove.py` signs for its own run |
| `machines` | Only for a test without a file of states: how each machine is made, in the form of `lab/realtests/README.md`. An image stands in `made_with` of its state with its digest, because a tag can be moved |

"Repaired" can have the door open and no finding (the kernel with the patch still lets accounts make namespaces). Then the proof shows that no question is asked there, because no finding is open.

**No agent writes `reviewed_by`.** A test without a name there goes into the part that is only added (section 9), when its class is `asks`. One of the class `touches` waits for a person. The proof is the same for both.

What the proof cannot show: that it was made honestly. Whoever writes the test writes the proof beside it, and GitHub checks the form and the numbers, and does not repeat it. Anybody can: `lab/realtests/prove.py <id>` makes it again in a few minutes, from the file of states or from `machines`. The commands out of a proof run inside of the containers. Words for `docker run` that reach the computer itself are refused there.

**A test without a check.** Most attacked programs are in no distribution, and the lab of the checks cannot build them. A test needs less: the image or a release of the maker. Which attacked flaws have a door that can be tried stands in `pipeline/provaforge/daily/doors.yaml`, from `docs/research/real-tests.md`. Such a test passes the same gate as a check: this proof, an attack by an agent that did not write it (at least six attempts, and three open doors that were called open), and a line `tested` in the ledger with its digest. It runs on a machine only when the scanner finds the flaw there, by a check or by version data. For a program that neither of them knows it lies still.

## 9. The way into a scanner

Older scanners refuse an index with a member that they do not know, as a whole. So the tests stand beside the index, as the rules for recognising devices do:

- `real-tests.json` and `real-tests.json.sig` lie next to `index.json`. The signature is made and checked like that of the index (SPEC 7), before anything looks inside.
- The file names the digest of the index it belongs to (`index_sha256`). Another index: the tests do not count. That gives them the rollback rule, the expiry and the revocation of the index without rules of their own. A test is taken back by a release without it.
- `min_engine` in the file, and the version of its schema. A scanner that is too old for the file uses none of it and says so.
- **A scanner that does not know the file never asks for it.** Version 1 (engine 0.4.0) loads the same release as before. Nothing in the index changes.
- A missing, damaged or wrongly signed file costs the tests and nothing else: detections and rows work as without it, and each report says in `content.tests` what became of the file.
- **Past the expiry of the index no test runs.** Old detections go on, because they only read. A question to a machine needs content that is known to be still wanted.
- `provaset scan --content <dir>` reads the file from there, by the same rules. With `--allow-unsigned`, for development, it reads the files `tests/*.json`, and all of them count as unread.

**Who makes the two files.** `pipeline/provaforge/realtests.py` packs them from `content/tests/` when GitHub signs the part that may only add (section 9.1), after it has looked at each proof again. `make lint-tests` runs the lint of the scanner and the check of the proofs, and the workflows ask for it. The release for which persons stand does not carry tests yet. Until it does, those that a person has read travel in the added part too, count there as read by nobody, and none is released that no scanner would run from there: none of the class `touches`, and none with a path outside of the list of 3.4. `python -m provaforge.realtests check` names them.

### 9.1 Keys that may only add

A program writes checks and tests every day and publishes them without a person. What it signs must be able to say more and never less. **The scanner learns what a key may do from its own trust directory, and never from the content.**

| Where | What | Why there |
| --- | --- | --- |
| `<trust>/<key>.json` | A key that may do everything, as today | |
| `<trust>/only-add/<key>.json` | A key that may only add. The same form of file. Its `key_id` begins with `add-` | Version 1 passes over directories in its trust directory, so the same directory serves both. A new member in the file of a key would make version 1 refuse all keys |
| | A key whose id begins with `add-` outside of `only-add/`, one inside whose id does not, and one that stands in both places: the trust directory is refused | One wrong copy of a file would give the key of a program all rights |

| In the content | Signed with | Holds |
| --- | --- | --- |
| `index.json`, `real-tests.json` and the rest | a key that may do everything | What persons have read |
| `added/index.json`, `added/real-tests.json` with their signatures, `added/detections/` | a key that may only add | What the program has made. A content base of its own, in the form of the first one |

A file in `added/` is checked against the keys of `only-add/` and no others, and one outside of it never against those. So neither part can stand in the place of the other. An engine that does not know `added/` never asks for it. What the index and the detections of this part may say stands in [SPEC.md](SPEC.md) section 7.7. For its tests:

| Subject | Rule |
| --- | --- |
| Class | `asks` only. Each one that is `touches` is refused and named |
| Who has read it | Nobody, whatever `reviewed_by` says. The result has `reviewed: false`, and pages say "Made automatically, not reviewed" |
| A name that the first part has as well | The first part counts, also when this engine cannot use its test |
| `taken_back` in the first part | Names of tests that the added part must not bring. The scanner keeps them: when the file is missing later, they still count, and while it is there and cannot be used, no test of the added part runs. So the owner of the first key can end a bad test at once, also when the program makes it again each day. No tool writes the list yet ([LIMITS.md](LIMITS.md) 7.4g). The same member in the added part is refused, with the whole file |
| Expiry | Past the expiry of the added index none of its tests runs |
| Order | The tests of the first part go first, before the added detections read anything from the machine. Those of this part get the places, the seconds and the connection that are left |
| What its results do | Section 6. An open door can make "only if" and "not checked" a yes, and "not exposed" a "nobody knows". Nothing else |

When a person has read a test of the program, that person puts the name into `reviewed_by` in `content/tests/<id>.json`. It goes into the first part as soon as that one carries tests.

## 10. What can be tried where, honestly

**On the machine, with a login over SSH, nothing installed**

| Can be tried | With | Not there |
| --- | --- | --- |
| Namespaces of an ordinary account | `unshare` | nearly never: util-linux and BusyBox have it |
| One system call with values (bpf, perf, io_uring, sockets) | `perl` or `python3` | Alpine and small images have neither: "not checked" |
| Whether a kernel part would load | `modprobe -n -v` | containers |

| Cannot be tried this way | Why |
| --- | --- |
| What another account may do | We have one login. `sudo` and `su` are never used |
| What a program does with a file (a viewer, an unpacker, a library) | That is the fault itself, or needs a file |
| A server that listens on `127.0.0.1` only | The scanner cannot reach it. An SSH tunnel could, and is not built: it would open a way that some administrators forbid |
| Races, memory layout, timing | They are the fault |
| Setuid programs | Starting one with odd input is the fault, and leaves marks in the log of `sudo` |

**With a small program of ours on the machine** (an agent, or `provaset` started there as `local:`) the same questions need neither perl nor python, the calls work on every processor, one process asks all of them with one start, and it can drop its rights and ask as an account without any. That is not built. `local:` uses the same commands as SSH.

**Over the network** a question is as good as the place where the scanner stands. A firewall between the two shuts doors that are open for the neighbours of the server. That is why "shut" from there says "from the scanner".

**Three things that are weaker than they look:**

1. The engine has a closed list. A door that needs a new phrase needs a new engine, and the writer of tests can only ask for it.
2. An ordinary account of a scan is often in more groups than others. "Taken" can come from a right that only this account has. The proof has that case as its negative control, and the result names the account as what it is.
3. The key that may do everything signs detections, rows and tests. TUF roles would part them (`docs/SECURITY.md` section 4).
