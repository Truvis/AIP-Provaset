# Console build contract (v0.1)

The web console of Provaset. This file is the contract every console component is built against, next to `docs/SPEC.md` (the scanner) and `docs/API.md` (the Go packages). If code and this file disagree, fix the code, or change this file in the same commit and say why.

Research behind it: `docs/research/users.md` (what users of scanners value) and `docs/research/reporting.md`. Where this file names a section of the reporting research as binding, that section is part of the contract.

**Read `docs/CONSOLE_UI.md` as well.** It holds the approved look (`design/`) and later decisions, and it wins where the two disagree.

Names: the product is **Provaset**, the binary, the Go module and the image are `provaset`. Text that a user reads takes the product name from `internal/brand`.

## 1. What it is

A console that runs from the same binary and the same container image as the scanner: `provaset console --config <file>`. It adds what the command line lacks: a machine inventory, stored SSH access, schedules, findings that are tracked over time, a detection browser, a review workspace, users with roles, reports, discovery of machines, notifications, an audit log and an HTTP API.

The product goal behind it: the working functions of an established commercial vulnerability scanner, built independently. Functions are matched, never code, content, text, names or screen designs of another product. The clean-room rule of SPEC section 1 covers the console too.

It does not add a second scan engine. Every scan goes through `internal/scan`, every content pull through `internal/content`. The console never decides a verdict.

Out of scope for v0.1, and named as such in the UI where a user would look for it: Windows and macOS targets, an installable agent, single sign-on, ticket system connectors (a link field, signed webhooks and the API exist), several scan engines, high availability, SSH passwords, sudo.

Rules that are not negotiable:

- No model, agent or research runs in the console. It uses only signed content, like the scanner.
- Collection stays read-only. The console offers no remote command, no shell and no file view.
- Unknown is never shown as clean. A failed scan never closes a finding.
- A stored private key never leaves the server: no page, API answer, export, log line or error contains it.
- No request leaves the console except to the content source, to the machines and networks a user configured, and to the mail server and webhook addresses an admin configured. No telemetry, no external font, script, image or update check.

## 2. Decisions

| # | Decision | Reason |
| --- | --- | --- |
| C1 | Server-rendered pages (`html/template`) with a small amount of hand-written JavaScript, embedded in the binary. No npm dependency, no build step, no framework | The console holds SSH keys. A small supply chain and a strict Content Security Policy are worth more than a rich client. Every page works without JavaScript except live progress and copy buttons |
| C2 | SQLite through the driver already in `go.mod`, one file, WAL mode | One container, no second service. The store sits behind an interface, so another database can follow |
| C3 | Pages and the JSON API call the same service layer. Authorization is checked there and in the router | One place to get right, two places that must agree |
| C4 | The scan engine runs inside the console process | Simplest thing that works. The job queue is the seam where remote engines attach later. The cost: a flaw in a parser runs next to the key store. `docs/SECURITY.md` says so |
| C5 | SSH keys only. Passwords for SSH are not supported | With public key authentication a hostile machine learns nothing it can reuse. A password would be handed to it |
| C6 | Roles are a set per user, and `admin` does not include `reviewer` | The person who runs the system is not automatically the person who vouches for a detection |
| C7 | No single risk score, no widget builder, no command palette, no query language, no assistant | The research found little need or poor value now. The order of work explains itself: known exploited, exposed, number of machines |
| C8 | Trends come from `finding_spans`, never from daily counters. The store may keep sums of the spans per day, written by triggers in the same transaction and checked against the spans by tests | One source for one question. A line of findings is always drawn with the number of machines checked, so a lost login cannot look like progress |
| C9 | A deleted machine is hidden and purged later, a rebuilt one can start a new history | Deleting must not rewrite the numbers of a past month |

## 3. Packages

```
internal/brand/              product name and version strings
internal/console/            Config, New, Run: wiring and life cycle only
internal/console/store/      SQLite, migrations, typed queries. No other package writes SQL
internal/console/vault/      master key, envelope encryption, rotation
internal/console/auth/       password hashing, sessions, one-time codes, API tokens, roles, throttling
internal/console/core/       the service layer: machines, credentials, host keys, scans, schedules, findings,
                             exceptions, content, review, users, audit. Every method takes the acting principal
internal/console/engine/     job queue, scheduler, runner, finding life cycle
internal/console/report/      report definitions, data selection, renderers (HTML, PDF, Word, PowerPoint, CSV, XLSX, Markdown, JSON), custom
                             reports, basket, preview, report schedules
internal/console/discover/    discovery of machines on allowed networks
internal/console/notify/      mail and webhook delivery
internal/console/web/        router, pages, JSON API, templates/, static/
cmd/provaset/console.go         the subcommands of section 11
lab/console_e2e/             the real binary against lab containers, over HTTPS, without a browser
lab/console_browser/         the real image and real machines in Chromium, as a person works with them
lab/console_kit/             the scripts for the console on a fresh Ubuntu and a fresh Debian system
examples/console/            the container of the console. scripts/start-console.sh makes what it needs
```

## 4. Data

Times are UTC. Ids are random (128 bits, URL-safe), never sequential. Tables, with the fields that matter:

- `users`: name (unique, case-folded), display name (the only name that reports show), password hash, roles, disabled, one-time code secret (encrypted by the vault), recovery code hashes, last used one-time code step, created, last login.
- `sessions`: hash of the session id, user, created, last seen, expires, user agent, address. `api_tokens`: name, hash, prefix for display, roles, created by, expires, last used, revoked.
- `credentials`: name, kind `ssh_key`, public key, fingerprint, encrypted private key, encrypted passphrase or none, created by, last used. Deleting is refused while a machine uses it, and the message names the machines.
- `machines`: display name, importance (`low`, `normal`, `high`), owner (free text, a team or a person), reachable from the internet (`yes`, `no`, `unknown`), `removed_at` (deleting hides a machine, ends its spans with the reason `machine_removed`, frees its address and purges after the retention time), access (level, error kind, facts read, facts not read, facts lost and since when), disabled since, target string (the forms of SPEC section 8 that section 6 allows), credential, tags, enabled, notes, last scan, last successful scan, last error, and how far it could be compared (`full`, `partial`, `none`, `unread`, and `undecided` for a web server without a version, with the reasons), the end of support of its release, the programs that ran since before their update at the last good scan, and the containers that it noticed and did not look into.
- `host_keys`: machine, key type, key bytes, SHA256 fingerprint, state `pending`, `trusted` or `rejected`, first seen, approved by, approved at, reason, and the comparison that an operator stored (match or no match, who, when). The approved key of a deleted machine stays as long as its row, and `left_addresses` keeps the one of an address that a machine has left: a machine that comes to such an address without a key of its own is compared with it.
- `scans`: kind (`scan`, or `access` for a repeated access check, which makes no finding), trigger (`manual`, `schedule`, `api`), requested by, latest time to start another machine, who cancelled it, state, content version and key id, strict, counts, timestamps, report JSON (what makes the exact report of `internal/scan`, compressed). `scan_targets`: scan, machine, state, error, error kind (`unreachable`, `host_key`, `login`, `timeout`, `platform`, `no_facts`, `other`), access level (`full`, `reduced`, `none`), names of the facts that could not be read and of those lost since the last good scan, ids and digests of the evaluated detections (`detection_sets`, stored once per set, because machines with the same platform and content have the same one), numbers of failed detections and of detections without a probe, counts, how many of the exposed ones are exposed by version, and what the scan found that was not there before (for the notice at the end of the scan).
- `content_versions`: every version of the content that was in use, with what it added, changed and took away, and how many findings only it opened or retired. `detection_versions`: with which version a detection came into use here, and which one changed it last.
- `findings`: one row per machine and detection id, unique. Current verdict, basis, severity, priority, tier, reviewed flag, KEV flag, origin (`detection`, or `feed` for a row of version data, with who approved the batch), state, first seen, last seen, last scan, closed at, times reopened, digest of the detection. Also what ends it (update, setting, subscription, no fix, not known) with ecosystem, distribution, release and package of the matched row, start of the current episode, owner (inherited from the machine unless set), due date with the rule that set it, note, ticket link (https only) and work state (`none`, `in_progress`, `reported_fixed`). A work state never closes a finding, only a scan does. `finding_events`: append-only history of every change with the scan, the content version and the cause (`machine`, `content`, `access`, `person`, and `mode` when only one of two scans was strict, because that alone changes priorities). `finding_spans`: a period in which the finding was open and nothing about it changed: finding, episode with its start and cause, start, end, verdict, origin, priority, known exploited, kind of exception (none, accepted risk, false alarm), start scan, end scan, end reason. There is no state in it, because a closed finding has no span. Written in the same transaction as the event and rebuildable from the events.
- `exceptions`: kind (`accepted_risk`, `false_alarm`), scope (one finding, one detection on a tag, one detection on all machines), reason (required), expiry (required, at most 365 days), created by, extended by with a new reason, revoked by, sha256 of the detection at the time, the worst verdict and priority that the person saw. `exception_findings`: which findings it covers and covered, since when, until when and why no longer.
- `saved_filters`: name, owner or shared, page, query string, shown on the dashboard. `target_policies`: versioned rules for due dates (days per priority, known exploited, importance, reachable from the internet). Off until an admin sets one.
- `schedules`: name, all machines, or machines by id or by tag, cadence (every N hours, daily, several weekdays, monthly by day or by weekday, for reports also quarterly, with time of day and IANA time zone), latest time to start another machine, enabled, next run, last run, and why the last run that was due did not start.
- `reviews`: detection id, sha256 of the reviewed bytes, sha256 of the file with the name of the reviewer in it, decision, reviewer, checklist answers, comment, time.
- `reports`: the frozen data of a report as one compressed JSON document with its sha256, definition, period, requested by, state, content version, created, expires, keep. `report_files`: one rendered file per format with size, rows and sha256. `report_templates` and `brands`. `report_plans`: template or definition, formats, period, cadence or "after schedule X", recipients. `report_basket`: what a user has picked in the lists for a report: user, kind (`finding`, `machine`, `detection`, `update`), its id or key, when. `report_logos`: a re-encoded picture for one report, apart from those of the brands.
- `discoveries` and `discovered_hosts`: network with its name and profile, ports, state, why it stopped, address, name, open ports, card address, kind, maker, product, version, what each port said, already known machine. `discovery_records`: everything that a run has sent, packed.
- `destinations`: kind `smtp` or `webhook`, address, events, secret encrypted by the vault. `deliveries`: destination, event, state, attempts, last error.
- `audit`: time, principal, address, action, object, outcome, details without secrets. Rows are never updated. They are deleted only when their retention time (default 400 days) is over, and never before the clock of the server has run evenly for three days.
- `settings`, `schema_migrations`.

Migrations are numbered, run in a transaction at start and are never edited after release. A database from a newer version is refused with a clear message.

## 5. Security requirements

Each has a test that fails when the control is removed.

**First start.** With no user in the database the console serves only `/setup`. It asks for a one-time setup token that is written to standard error at start and is valid until the first admin exists or the process ends. Without the token nobody can claim a fresh console. A wrong token makes the next wrong one from that address wait. The right one waits for nobody, because 130 random bits are not guessed and an address can be a proxy.

**Passwords.** Argon2id with at least 19 MiB, 2 passes and 1 lane, the minimum of the OWASP Password Storage Cheat Sheet. Parameters are stored with the hash and a login upgrades an old hash. At least 12 characters, no composition rules, refused when equal to the user or product name or on a small embedded list of common passwords. Verification runs also for an unknown user, so timing does not reveal names. At most two hash computations at a time, so logins cannot exhaust memory.

**One-time codes.** TOTP (RFC 6238, SHA-1, 6 digits, 30 seconds, one step of drift). A code is accepted once: the last used step is stored, as section 5.2 of the RFC requires. Ten recovery codes, hashed, single use. Optional per user. `require_totp: true` forces it for `admin` and `operator`.

**Throttling.** Failed logins and failed codes slow down per account and per address with growing delays. No permanent lockout, so an attacker cannot lock an admin out. The delays of the account and of the address do not hold for an address from which the user has signed in before. A wrong password for such a name is told to wait like every other one at that address, so the answer does not say that the name exists. A browser in which he has signed in keeps a mark for 180 days (cookie `__Host-browser`: a random number, a time and a keyed hash with the user) and waits for its own failures alone, also when the attacker has the same address, as behind an SSH tunnel. The mark opens nothing: a login with it takes the password and counts with the same delays. The same holds for a new proof of identity in a session. Who types the right password of an account that is disabled, or a one-time password that is too old, reads that. Nobody else does. What is left: while somebody fails on an account at one address, the first login of its user in a new browser at that very address waits like the attacker.

**Sessions.** 256 random bits, only the hash is stored. Cookie `__Host-session`: Secure, HttpOnly, SameSite=Strict, Path=/. Idle limit 30 minutes, absolute limit 8 hours, both configurable and both enforced on the server. A new id after login and after a role or password change. A password change, a disabled user and "sign out everywhere" end every session at once. Live progress requests do not extend the idle time, and neither does the page of the stop: noting it would wait for the database.

**Fresh proof of identity.** Adding or deleting a credential, approving a changed host key, managing users, creating an API token and switching one-time codes off ask for the password again when the last proof is older than 10 minutes.

**Cross-site requests.** `net/http.CrossOriginProtection` around every state-changing route, plus the SameSite cookie. No state change on GET. API tokens travel only in the `Authorization` header, and a request with a token ignores cookies.

**Browser.** `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`. No inline script or style. `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` on everything but static files, HSTS when served over TLS with a configured certificate. Never `template.HTML` or its relatives with data. Text from a target (banners, configuration values, package names, error text) and from content (titles, quotes, URLs) is hostile: escaped, length-limited, control and bidirectional characters made visible. A link from content is a link only when its scheme is https.

**Transport.** HTTPS by default: a certificate from files, or a self-signed one made at first start whose fingerprint is printed. Plain HTTP only on a loopback address, or with `behind_proxy: true` and a list of trusted proxy networks. Forwarded headers are read only from those. The Host header must match `public_url` or a configured alias. The compose file publishes the port on 127.0.0.1 only. A second file adds an address that an operator names, and `scripts/start-console.sh --open` warns before it uses it: Docker opens a port past a firewall such as ufw. `compose.yaml` publishes the port for the network, because whoever deploys it in a browser has no other way in, and `PROVASET_LISTEN` closes it.

**Stored keys.** A 256-bit master key is read from a file outside the data directory. The console refuses to start when the file is missing, is inside the data directory, or can be read by group or others. Each secret has its own random data key. Data keys are wrapped by the master key, both with AES-256-GCM and with the table, row and field as additional data, so that a ciphertext cannot be moved to another row. `console rotate-master-key` wraps the data keys again. The private key is decrypted for the time of a connection. The preferred way is **Generate**: the console makes an Ed25519 key pair and shows only the public half. Importing a key is possible, and the text field is never filled again.

**Host keys.** Nothing is trusted on first use without a person. Adding an SSH machine fetches the host key without logging in, shows the SHA256 fingerprint and the command that prints it on the machine itself, and waits for approval. A scan against an unapproved or changed key fails before authentication. A changed key raises a visible alert with the old and the new fingerprint, and needs approval with fresh proof of identity. The approved key belongs to the address and the port: a machine that is deleted and added again keeps it, and another key there is a changed one. It is kept as long as the results of the deleted machine, 400 days by default. An admin can also approve a key that somebody has refused.

**Where the console may connect.** `ssh://`, `ssh+windows://`, `http://` and `https://` targets are allowed. `rootfs:` only for paths listed in the configuration, chosen by name. `local:` and `docker:` are refused. Names are resolved by the console, and the address is checked at connection time against `allowed_networks` and `denied_networks`; the checked address is the one that is dialled. Loopback, link-local (cloud metadata services live there), multicast and unspecified addresses, and the metadata services of clouds that lie in private or shared address space, are refused unless the configuration lists them. IPv4-mapped IPv6 forms are normalised first. HTTP redirects are checked the same way.

**Authorization.** Every route declares the role it needs in one table. A route without a declaration does not start. A test walks the whole table with every role, with no session, with an expired session and with a token.

| Role | May |
| --- | --- |
| `viewer` | Read dashboard, findings, machines, scans, detections, content status. Export findings |
| `operator` | Viewer, plus: discover machines, create and schedule reports with their templates and brands, collect a report basket of their own, add, change and delete machines, repeat access checks, approve a first host key, start and cancel scans, take the full result of a scan as a file, stop everything and lift that, check again, manage schedules, pull content, work on findings (owner, date, note, ticket link, work state), make, extend and end exceptions, share a filter |
| `reviewer` | Viewer, plus: record a review and approve or reject a detection |
| `admin` | Operator, plus: credentials, users, tokens, changed host keys, mail and webhook destinations, target policy, mail domains for attached reports, audit log, settings. Not `reviewer` |

The last enabled admin cannot be disabled, deleted or lose the role.

The full result of a scan (`/scans/{id}/report`, in the API too) names files, directories and settings of the machines. The log of a scan keeps those from everybody but `operator` and `admin`, so the file needs `operator` as well. What a viewer, a reviewer and an auditor need of a scan stands on its page and in the reports.

**Limits.** Request bodies 1 MiB (CSV import 5 MiB), header and read timeouts, page sizes at most 200, at most 10,000 machines per import.

**Audit.** Every login, failed login, change, approval, export, scan start and denied request, and the first start with a restored backup, which brings back users and tokens that were taken away after it. Never a secret, and the value a user typed for a failed user name is not stored, only its hash.

## 6. Access to machines

"Add a machine" is the centre of the product. It leads through these steps and can be left and resumed at each one:

1. **The machine.** Its kind, address, port, account name (default `provaset`), display name, owner, tags. Only the kinds that this console can scan stand there.
2. **Let Provaset in.** Pick a stored key or generate one. The page shows the exact commands to run on the machine, ready to copy: create the account without a password, install the public key with the `restrict` option of `authorized_keys`, which switches off forwarding and terminals, and set the file modes. The home directory and the key file belong to root, so that the account cannot take `restrict` away. An account that exists already is not changed. The step counts as done when a login has worked once. Before that the page comes back to it, and a refusal shows all of its commands.
3. **Compare the key.** The console fetches the host key and shows its fingerprint next to the command that prints it on the machine. The user pastes what that prints, also all keys of the machine at once, or says that they compared it. A key that differs is never approved here.
4. **Check and scan.** One connection that runs the normal read-only collectors and lists in plain words what could be read and what could not, and for how many open ports this account is not told the program. It creates no finding. Each failure has one sentence, and the command that repairs it. Then the first scan.

A web address and a mounted disk have no login and no key, and need the first and the last step alone.

Other ways in: a list, as a file or pasted (`name,address,port,user,credential,tags,owner,importance,internet,system`; several tags are separated by a semicolon, or by a comma inside of quotation marks. Without a first line that names the columns the order is name, address, owner, tags, and the address alone is enough. Tabs and semicolons separate columns too; a preview shows every line with its problem before anything is stored, and lines with a problem can be left out; the host keys of imported machines are fetched in the background and wait for approval, which can be done in bulk with every fingerprint visible. Before that the console gives one file that makes the account on every machine), a web address (`https://...`, header check only), and a named offline mount (`rootfs:`). Each machine page says how it is reached and what that method cannot see.

## 7. Scans

- States: `queued`, `running`, `completed`, `completed_with_errors`, `failed`, `cancelled`, `interrupted` (the process ended during the scan; set at the next start, never resumed silently). A machine that the window of a schedule left over is `skipped`, and the scan says how many there were.
- A machine is in at most one running scan. A second request for it waits. A bounded number of machines runs at the same time.
- Progress per machine is visible while a scan runs, by polling a small JSON endpoint.
- A scan in which a machine failed or was left over never has the state `completed`. A scan whose content is missing or too old is `failed`, contacts no machine and changes nothing.
- **Check again** is offered on a finding, a machine and a selection. It queues a normal scan of those machines with the full content, is never held back by the window of a schedule and goes before the waiting machines of one, and the finding page shows before and after.
- After every scan the access of a machine is compared with its last good scan. Losing facts is shown and can notify, also when the scan "worked". A fact stays "lost" until it is read again or somebody says that it is meant to be unreadable.
- The queue takes a scan of a person before one of a schedule, then the older scan. Inside of a scan the machine comes first whose last try is longest ago, by day, never tried first of all. Machines of one day come by chance, drawn from the ids of scan and machine. The page and the report keep the order of the names.
- **Stop** ends every contact with machines, whatever started it: scans, access checks, host keys, searches. The Dialer for machines is the gate. It closes first, then the stop is stored, the queue is emptied, and what is still connected after 0.7 seconds is closed. It holds until an operator lifts it, also over a restart, and stands on every page. Nothing starts when it is lifted. What a stop cuts off is never recorded as a fault of a machine. Mail, webhooks, reports and content go on (`docs/SCAN_CONTROL.md` 5.6 and 10.4).
- Cancel works at once and leaves findings untouched. A panic or a hang on one machine never affects another or the web server.
- A schedule that was missed while the console was down runs once after start, not once per missed time. When its window is over by then, it does not run: the hours that somebody set count more, and the schedule says why it left the run out. Two runs of one schedule never overlap. Daylight saving changes neither skip nor double a daily run.
- The content set is read once per scan, and its version is recorded. Stale content is shown on every page that shows findings.
- The same request that is refused to the same person again and again is one entry in the audit log, and one more with the number of the others after five minutes.
- Scan reports, finished reports that nobody marked to be kept, and the audit log are kept for a configurable number of days (default 400 for each, so that a yearly audit finds its start). Findings and their history stay.

## 8. Finding life cycle

The unit is one machine and one detection id. Version-only findings from row bundles (SPEC section 7) can be thousands per machine: they are stored and listed per CVE like all others, and every page and report groups them by the update that ends them, so that a person sees tens of updates and not thousands of rows. After each scan, for each machine in it:

| What the scan says | Effect |
| --- | --- |
| Machine failed or was cancelled | Nothing changes. The machine shows the error and the age of its last good scan |
| Listed verdict, no finding yet | New finding, `open`, first seen now |
| Listed verdict, finding is open | Update. A changed verdict, version or priority is an event in the history |
| Listed verdict, finding was `resolved` or `retired` | `open` again, counted as reopened, first seen stays |
| Evaluated, result `not_affected` or `not_applicable` | `resolved`, with the reason (fixed version installed, package gone, below the introduced version). `ruled_out` when the machine is as it was: another content says so, or the version could be read for the first time. That is no repair, and no proof and no number of fixed things has it |
| Detection was in the content but not evaluated here (failed, skipped, or no probe for a web target) | Nothing changes. The finding is marked "not checked in the last scan" |
| Detection is no longer in the content (removed or revoked) | `retired`, not resolved, and shown as such |
| Version data: the package was compared with a row of the release that it is from and has the fix, or it is gone | `resolved`, with the reason |
| Version data: the package could not be compared, the data for the release is missing or damaged, or the feed stopped mentioning the CVE for the package while other version data still has it | Nothing changes. The finding is marked "not checked in the last scan", with the reason |
| Version data: the content takes the CVE or the row back by name, or no feed names the CVE any more | `retired` |
| Another detection answers for the CVE under an alias, in the package of the finding | `retired`. The CVE leads to the finding of that detection |
| A flaw of the version data gets a detection of its own | The same finding goes on and counts by what the detection says. It moves back when the detection leaves the content |

When a finding is resolved or retired, the work state goes back to `none`. A finding that was reported as fixed and is found again by a scan that began later goes back to `in_progress`, with an entry in the history.

The list of evaluated detections must come from the engine and not be guessed from counts. `internal/scan` therefore reports every evaluated detection id with its verdict to its caller through an option. The report format does not change.

**A machine without version data is never clean.** For a system that the content has no rows for, only single detections are checked. The same goes for packages that could not be compared, and for a release that gets no security fixes for everybody any more. Such a machine counts as checked, and the dashboard, the list of machines, its page and every report say what is missing.

**A machine counts as checked for 8 days.** The last scan of it has to be good and at most 8 days old (`core.FreshDays`). This one rule holds for the overview, the lists, the access page, the filters, the chart and every report. An older answer is shown with its day and as "Not checked since", and the next step is a scan. Whoever scans less often than once a week sees this between two scans, and that is meant so.

**A web server that hides its version is never clean.** Nothing was decided about it. Its state is "Not decided" on the overview, in the list of machines, on its page and on the page of the scan, and the reports count it apart. The same holds for a machine whose list of packages or release could not be read: the pages say so and do not blame the content.

**An update that waits for a restart is not the end.** The package on the disk has the fix, and the program that runs does not. A finding is resolved by the package. Where the scanner sees a program or a kernel that runs since before its update, the overview, the list of machines, the machine and the closed findings on it say so, and the overview is not green. The scanner looks only at programs that a detection asks for, so the page of a closed finding always says what a restart is for. The same holds for a package that was removed while its server goes on: a finding of a detection stays open with "Stop it", and the closed ones of the version data on that machine name the program.

An exception hides nothing: the finding keeps its verdict, is counted under "risk accepted" or under "false alarm", each on its own and never as closed, and returns to the open list when the exception ends or when the verdict gets worse. "Worse" means a move to `exposed` or to `potential` from any other verdict, or a higher priority. This holds for a false alarm too. Further rules:

- An exception for one finding ends when the finding is closed. If the problem comes back, somebody decides again.
- One for a tag or for all machines goes on, also for findings that open later, but it never covers a finding that is worse than those the person saw when it was made. A finding that got worse stays out of it.
- A false alarm ends for every machine when the detection changes.
- One finding is under one exception at a time. When it ends, another one that fits takes over.

Target dates come from the policy in force and belong to an episode. The clock starts when the finding opens, but never before the first policy was set, so nobody is overdue on the day the targets are switched on. When a finding or the policy changes, a shorter target starts at that moment and a longer one moves the date by the difference. The clock stands still while an exception covers the finding. A date that a person set is never moved.

When a host key changed because a machine was rebuilt, the person who approves the new key chooses: keep the history, or start a new machine and retire the old one.

Web and SSH access to the same host are two machines. The console says so and does not merge them.

## 9. Pages

`/setup`, `/login`, `/` (dashboard), `/search`, `/fixes`, `/fixes/{key}`, `/findings`, `/findings/closed`, `/findings/save-filter`, `/findings/{id}`, `/exceptions`, `/exceptions/{id}`, `/machines`, `/access`, `/machines/new`, `/machines/import`, `/machines/{id}`, `/scans`, `/scans/{id}`, `/schedules`, `/discovery`, `/reports`, `/reports/{id}`, `/reports/templates/{id}`, `/reports/plans/{id}`, `/settings/reports/brands`, `/credentials`, `/credentials/{id}`, `/host-keys`, `/detections`, `/detections/{id}`, `/review`, `/review/{id}`, `/settings/users`, `/settings/tokens`, `/settings/content`, `/settings/due-dates`, `/settings/notifications`, `/settings/audit`, `/account`.

Version 2 adds pages (`docs/CONSOLE_NEXT.md`). All of them stand in the route tables (`web/routes_<area>.go`), and `design/PAGES.md` has the drawing of each one.

**Settings** has twelve entries: `/settings/discovery`, `/settings/logins`, `/settings/users`, `/settings/content`, `/settings/due-dates`, `/settings/notifications`, `/settings/reports`, `/settings/api`, `/settings/appearance`, `/settings/logs`, `/settings/audit`, `/settings/about`. Under `/settings/logins` stand the machines whose login is refused (`/refused`) and the host keys (`/host-keys`), under `/settings/content` the checks (`/checks`), their review (`/review/{id}`), the own links (`/links`) and what the content has no data for (`/gaps`). The addresses of version 1 for these pages (`/access`, `/host-keys`, `/credentials`, `/discovery`, `/detections`, `/review`, `/settings/tokens` and others) lead there.

- **Dashboard** answers, in this order: what is exposed and needs work, which machines were not checked and why, how old the detection content is. Known exploited findings come first. Zero findings on machines that were never scanned successfully is not a green state, and neither is one with a machine that the version data does not cover. The numbers include the findings of paused machines, so the headline counts these machines too and says how many are paused.
- Navigation has at most eight entries: Overview, Fixes, Findings, Machines, Scans, Reports, Detections, Settings. Exceptions belong to Findings, Access and Discovery to Machines, Schedules to Scans. Review appears only when section 10 is switched on. A search box in the header finds a machine, a CVE or a package.
- **Fixes**: open findings grouped by the update that ends them: source package and the lowest version that fixes all of them on that distribution release, with the machines, the number of findings it closes, known exploited yes or no. Separate groups for "no fix available", "fix needs a subscription", "change a setting" and "this release gets no fixes any more". This is where the daily work starts.
- **Access**: machines whose login failed or that are read less well than before, grouped by cause, with what is lost and how to repair it, and a repeat for many at once.
- **Lists** have selection with bulk actions (owner, due date, note, exception, check again, tag). "Select all N that match the filter" is a separate, explicit choice, followed by a page that states number and effect. Works without JavaScript. A detail page opened from a filtered list has previous and next.
- After signing in again the user returns to the same page with the same filter, and the text of a half-written form is not lost.
- **Findings**: filter by verdict, priority, state, KEV, machine, tag, owner, due, work state, reviewed; all filters live in the URL and can be saved; sort; choose columns; group by detection or machine; export what is filtered as CSV, XLSX or JSON. An export is streamed, has no silent limit, states its number of rows and puts each finding on one line. CSV cells that start with `=`, `+`, `-`, `@`, tab or carriage return are neutralised.
- **Finding detail** is the signature page. Verdict and fix come first, with "check again", owner, due date, note and ticket link. Then it shows how the verdict was reached as a chain of checks with the values read from this machine: the installed version against the fixed one, then the configuration condition, then mitigations, then the verdict. Each link of the chain says what was read, where from, and the vendor sentence it rests on with its source. Unknown links say what was missing and how to make it readable. Below: what to do (the fixed version and the vendor link), history, exception.
- **Detections**: what the active content can check, with a search over the entries of the index and every CVE of the version data, and filters for product group, product, platform, type and tag. Per detection its platforms, conditions, evidence quotes, "tested in a lab" yes or no, who reviewed it, and which machines it hits. Tier codes and raw test results are for the review workspace.
- **Review**: section 10.
- Verdicts have fixed names in the UI: Exposed; Affected, exposure unknown; Affected, not exposed; Version unknown; Potential (banner only). Colour is never the only sign.

Design: an instrument, not a marketing page. Dense tables, calm neutral surfaces, one accent colour, severity and verdict told apart by form as well as colour, monospace for evidence. Light and dark by system setting with a manual switch. Fonts: see `docs/CONSOLE_UI.md`. Usable from 360 px width and by keyboard alone. WCAG 2.2 AA contrast, visible focus, labelled controls, correct table headers, live regions for progress. Every list has a useful empty state that names the next step. Every error says what happened and what to do.

## 10. Review workspace

Detections must be read by a person before release (SPEC section 9). The workspace makes that possible in the browser. It is for the side that authors content and is off unless `review.dir` names a directory of detection files, for example a git working copy.

- `/settings/content/checks?st=wait` lists the files whose `provenance.reviewed_by` is empty, with lint and embedded test results.
- `/settings/content/review/{id}` puts each condition next to the quote and source it rests on, marks conditions of `"origin": "model"`, shows version rows with their feeds, runs the embedded tests, and lets the reviewer evaluate the detection against a facts document of a chosen machine.
- A checklist from `docs/AUTHORING.md` section 8 must be answered. Approve writes the reviewer's name into `provenance.reviewed_by` of that file, and only if the bytes are still the ones shown (sha256), and lint and all embedded tests pass. Reject needs a comment.
- It never signs, never commits, never pushes and never changes the active content. The page says that merge and release follow in git. The person who approves is the signed-in user; no other name can be entered.
- File names come from the directory listing only. No path from a request is ever opened. Symbolic links that leave the directory are ignored.

## 11. Command line

```
provaset console --config <file>                   # the server
provaset console check-config --config <file>      # validates and exits
provaset console init --dir <dir>                  # writes a master key (0600), a commented configuration and the trust directory
provaset console reset-password --config <file> --user <name>   # prints a one-time password, valid for 48 hours; ends all sessions of the user
                                [--reset-one-time-codes]        # and switches their one-time codes off, for a lost phone
provaset console rotate-master-key --config <file> --new-key-file <file>
provaset console backup --config <file> --output <file>         # consistent copy of the database; it does not contain the master key
provaset console health --config <file>            # asks the running console for /healthz: exit code 0 or 1, for the health check of a container
```

`--from-env` takes the place of `--config <file>` in each of them, for a console that `compose.yaml` has started: the configuration comes from the variables in `.env.example`, and everything without a variable has the value of `examples/console.yaml`. It is made at every start and written nowhere. Such a console makes its own master key when it has none and there is no database yet. It takes one from `PROVASET_MASTER_KEY` when that opens the database, and reads a mounted one from `PROVASET_MASTER_KEY_FILE`. `--data-dir <dir>` does for `backup` and `reset-password`: both need the data alone, so the container that makes the backups never sees the master key.

The configuration file is YAML with the rules of `provaset run`: unknown keys are errors, no key holds a secret, no key switches a signature or host key check off. `examples/console.yaml` is the reference, `examples/console/docker-compose.yml` starts it, and `compose.yaml` one without a file (`docs/COMPOSE.md`).

`GET /healthz` answers without a session and says only `ok` or `unavailable`. `console health` connects to the configured `server.listen` address on this machine and accepts only the certificate that the console has.

## 12. JSON API

`/api/v1/...` with bearer tokens or a session: machines, scans (start, status, report), findings (list, detail, history, owner, note, due date), fixes, exceptions, check again, reports, schedules, detections, content status. Changes to many items take up to 1,000 ids in one call. Lists are paged with an opaque cursor. Errors are `{"error": {"code", "message", "field"}}`. `docs/openapi.yaml` describes it. It is made from the route table and the Go types, and a test compares them. Credentials can be listed (name, fingerprint) and not read. A host key is approved by a person in the console and never through the API, and users, tokens, destinations and the audit log are not part of it.

## 13. Reports, discovery and notifications

**Reports.** A report is a frozen answer. Its data is collected once, stored as one document with its SHA-256, and every format is made from that document. It states scope, filters, period, time, content version and age, the machines selected, checked and not checked with the reason, the findings shown and left out, and how many findings come from detections no person reviewed. It never claims compliance with a standard or complete coverage. A test bans words such as PCI, compliant, certified and passed from every template.

- The page Reports has five kinds: *Management summary* (how it stands, whether it gets better, what needs a decision, on the first page), *Work list* (tasks by person, with steps and commands), *One machine*, *Proof of fixes* (each with the version that a scan read), *All data* (the lists). Two more begin on another page: *One vulnerability* and *One CVE*. They count things to fix, with the numbers of the pages: one row is one thing that one piece of work ends. Each row has its answer to "Does it apply here?" with the reason, and the severity as it was rated. Machines that no scan has read, and paused ones, are named. What waits for its maker is open too: the head of each report has its number, with the critical ones, and "none is critical" counts both. A proof counts what is fixed everywhere apart from what is fixed on a part of its machines, and the first number is that of the status "Fixed". "Due dates kept" counts each vulnerability once in a quarter, so "still open" adds up to the number of late ones. Code: `core/report_kinds.go`, `report/collect_work.go`, `report/page/work*.go`.
- What somebody chooses stands in the address of `/reports`, and beside it stand the pages as they come out: `pdfout.Sheets` reads the drawing of the PDF itself, so a preview has no other page than the file. Files: PDF, Word, Excel, CSV and text, and on the page of a finished report also slides, HTML, Markdown and JSON. Several lists with commas are a ZIP. A choice can be kept as a template and sent regularly. The filter of the list of vulnerabilities comes along, and where a report cannot have it, the list offers none. A machine that the page chose itself, for a report about one, goes again with the next kind (`from` in the address).
- `/reports/data/all` gives everybody who may not make a report the lists of "All data" in one file, in the same words. The other addresses below `/reports/data/` are for programs and keep their columns. The list of machines there has the account of a login for operators alone.
- The nine types of version 1 are for the API, for reports that were made with them, and for templates and plans that ask for their JSON. `ReportDefinition.Modern` turns a template or a plan of version 1 into the kind that came after it. *Changes*, *Targets*, *Accepted risks*, *Coverage*, the *Evidence pack* and custom reports have no successor and stay as they are.
- An admin decides for all reports in Settings, Report brands: the mark at the foot of each page, the paper (A4 or Letter), how long reports stay, and to which mail domains a file may go.
- The types of version 1: *Executive summary* (at most two pages for 500 machines), *Technical detail* (with one machine as scope it is the machine report), *Remediation plan* (by update), *Changes* (between two dates, two scans, or since the last run), *Closed findings* (dated proof, days open, median and 90th percentile), *Targets*, *Accepted risks*, *Coverage*, *Evidence pack* (ZIP with all lists of a period). Sections and their order: `docs/research/reporting.md` section 4, binding.
- A type is a list of sections. A template chooses sections, order, columns, filters, formats and a brand. The first section (about this report) and the last (what this report cannot tell) are always there.
- A *custom report* stands beside the nine types. A person picks sections of every type in any order, and for each list the columns, the order, the groups (machine, owner, product, exploitation, scan), the number of rows and the level of detail: the numbers of each group, a table, or everything with the chain of checks and its evidence. Drawings can be switched off, and own texts with a heading stand between sections. It has a note below the title and a logo of its own. Three starting points are for management, security engineers and IT teams.
- Its content is chosen by scope and filter, and also one by one: findings, machines, CVEs and updates, collected in a basket while somebody works in the lists. A CVE and an update are looked for on every machine of the scope, so machines that were not checked stay in the report.
- Rules that keep it honest: a section says how many rows it leaves out by the number that was chosen, and how many open findings and exposed ones the filters and the picks leave out. An own text, the introduction and the note below the title are marked as words that no scan says. The first and the last section stay. What was picked and is closed or gone by now is counted.
- Whatever columns somebody chooses, a row says that its finding is under an exception and that its machine was not checked. A finding under an exception is in no number of exposed ones, also not in those of a group. A drawing names what it counts. The answer names the exploited flaws that are not known to be exposed. "None" says behind it how many machines were not checked, and for machines that no scan reached there is no 0, no sum and no line: the number is "Unknown".
- A remark about the rest of a list names a file that has it. The workbook of a custom report has its lists and nothing else, so other parts name the JSON file.
- A preview says how many pages and rows a report will have, without storing anything. With more than 50,000 findings, or after six seconds, it counts what the store can count and says what is not known.
- Measures and their pitfalls: `docs/research/reporting.md` section 5, binding. Times to fix count open findings in. A mean is never shown alone. Under 20 cases no estimate is shown.
- *Changes* separates a flaw that is new on the machine from one that a new detection found, and "resolved" from "not checked", "detection retired" and "machine removed".
- Formats: HTML (one self-contained file, no script, no request, prints well, the accessible form), PDF (PDF/A-2b, made in the process with `github.com/carlos7ags/folio` behind an interface, untagged until that library tags every page), CSV and XLSX for lists, JSON (the frozen document). Word (.docx) for every type, with real headings, a table of contents, tables whose head repeats, styles for every look, page numbers, the fonts of the report inside, and charts as SVG with a PNG for older programs. Nothing in it is locked, a text box or a macro. PowerPoint (.pptx) for *Executive summary*, *Changes*, *Targets* and custom reports, with charts that can be changed. Markdown for a mail or a ticket. PDF, HTML, Word and Markdown show at most 5,000 table rows and say how many there are and in which file, slides at most ten for each list. On slides a long text goes on on the next one, full detail is a table of its first rows, and the last slide names every section that has no slide or did not have room. A custom report has XLSX with one sheet for each list, and CSV only when it has one list. In Word the *Executive summary* takes up to three pages, because the names of the sections stand above them.
- One report per owner in one run is possible. One more is about the machines that nobody owns, so every machine is in exactly one, and the preview shows the first of them. A template can be copied. A definition can be saved as a template, run again and planned from daily to quarterly, or after a scan schedule. Mail carries a link. Why a message did not arrive is for operators: the answer of a mail server names addresses. An attachment has to be allowed by an admin for listed domains, at most 10 MiB.
- Untrusted text is escaped for the format it goes into. A report contains no credentials, no SSH account names, no login names of the console and no raw configuration files. *Accepted risks* and the *Evidence pack* name people by display name.
- A brand has lines of text, a re-encoded PNG or JPEG logo and one accent colour that is checked for contrast.
- Not made: SARIF, CSAF, OpenVEX or OSCAL files, a compliance report, an own risk score, HTML templates written by users. EPSS and SSVC values are left out until their licence for a commercial product is settled in writing.

**Discovery.** Finds devices on networks that the configuration lists in `discovery_networks`, and says what they are as far as they tell it. Without that list the function is off. The rules are those of `docs/PLATFORMS.md` section 3.7, and `docs/CONSOLE_API.md` section 10.4 describes the data.

- A network has a name, a profile of care (`lists-only`, `careful`, `normal`) and, if wanted, hours in which it may be searched. An address belongs to the smallest network that holds it. At most a /20 per run, one run at a time, cancellable: every connection ends within 5 seconds. No network of IPv6 is searched, whatever its size, only single addresses.
- **`lists-only` is a wall for the whole console.** No search, no scan, no host key fetch and no message connects there.
- Four things are sent and nothing else: a ping of 8 bytes, a TCP connection that is closed again, and on some of them one question of a closed table (read the greeting, `GET /`, a TLS hello, `Get-Printer-Attributes`). No raw packets, no evasion, no login, no names or passwords, no second try. A port of a controller that is open ends the contact at once. Ports 9100 and 515 never get a byte.
- No guess from packet details. What a device is follows from what it says, by signed rules of our own (`content/fingerprints`), and each value names its source. A device that no rule knows is "found, not known", with what it said. A version from outside is never a proof that a flaw is there or not.
- A run stops by itself when more than a tenth of the devices that answered before are silent.
- Port 2222 is tried only when a person names it: machine controls speak EtherNet/IP there.
- Everything that is sent stands in the record of the run, one line for each contact. The audit log has network, profile, start, end and the number of contacts.

**Notifications.** Events: new exposed finding, new known exploited finding, scan failed, machine not reachable, login failed, access reduced, host key changed, exception ends soon, schedule ended before all machines were done, content stale, report ready, report could not be made. Each can be sent at once or in one daily summary. Mail over TLS and webhooks over HTTPS, signed with HMAC-SHA256 and a timestamp. Destination addresses have their own list, `network.notification_networks`, checked like `allowed_networks`, so that a webhook on the internet does not open that address for scans. Without it notifications are off. A failed delivery is retried with growing delays for 24 hours, is visible, and never blocks a scan. Many events at once come in one message. Messages carry names, counts and links, and no evidence values.

## 14. Quality bar

- `go vet`, `go test -race` for the console packages, the existing suites unchanged and passing.
- Table tests for the life cycle (section 8, every row), the authorization matrix, address checks, the vault (wrong key, moved ciphertext, truncated data), schedules across a daylight saving change.
- Browser tests with the real binary and real lab containers: first start, add a machine with a generated key, approve its host key, access check, scan, the exposed finding with its chain, then the same machine repaired (finding resolved), stopped (finding stays open, machine shows the error) and replaced by one with another host key (scan refused, alert). Each role sees and can do what section 5 says.
- 500 machines, 50,000 open and 500,000 closed findings, 10 parallel users while a scan writes: every list page answers in under 300 ms at the 95th percentile on the build machine. With version data there are 2.5 million open findings on 500 machines: `docs/CONSOLE_API.md` section 7.2 has the times and what does not hold the limit then.
- `docs/CONSOLE_GUIDE.md` tells an operator how to install, add machines, back up, restore, rotate the master key and recover a lost admin.
