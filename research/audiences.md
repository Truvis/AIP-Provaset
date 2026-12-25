# Who uses the console, how results are found, the log of a scan, and work inside of the product

Date: 25 December 2026. Read: `docs/CONSOLE.md`, `docs/CONSOLE_UI.md`, `docs/research/users.md`, `docs/research/reporting.md`, the pictures of the console, and the code on the branch `console-final` at commit `0a49ca9` (it has the newest `internal/scan`, `collect`, `eval` and `rows`, which `console-ui` does not have yet).

Marks: **[read]** I opened the source and read the passage. **[tool]** a tool summarised the page for me, so a quote may differ in a letter. **[measured]** I ran it here. **[code]** I read it in our code. **[proposal]** my judgement. Numbers in square brackets point to the source list at the end.

## 0. Result in short

1. **One overview for everybody is why the page looks like "a lot of details".** It holds six blocks for four kinds of readers. Build **five start pages from one catalogue of 18 blocks**: Management, Programme, Security, My work, Audit. The user picks one, the role gives the first guess. Nine of the blocks exist today, seven have their data but not the block or only a part of it, and two are new.
2. **Every number must lead to its reason in two clicks**: number, then the list with that filter, then the page with the proof. Section 2.4 lists 13 such paths: four work today, seven work in part, two do not exist.
3. **Add one page `/activity`.** Scans, findings, changes by people, access, reports and content updates in one stream, grouped by event and not by row. All of it is stored already. No new table is needed.
4. **The log of a scan: record what was read, compute again what was decided.** One line for each CVE and machine would be 4.0 MB for each scan [measured, 74,342 CVEs]. The commands and the facts together take about 17 KB compressed, and the answer to "why does this machine not have CVE X?" is computed from them in under 10 ms [measured].
5. **"Why not?" is the strongest new function.** People ask this question in the forum of another scanner and are sent through a list of possible causes [11]. Provaset can give one of ten exact answers, and one of them is "Provaset has no data about this CVE". It never says "clean" there.
6. **The panel on the right is our own and is not connected to any ticket system.** It has state, owner, date, note, ticket link, history and exceptions. Worth building inside the product: **tasks** (one update for one team), comments, a person as assignee, a simple board, and a role for people who fix but do not run scans. Not worth building: sprints, own fields, own workflows, attachments.
7. **A ticket that is closed must never close a finding.** Only a scan does. This is where our link has to differ from products that copy the state from the ticket [13].

"TTI items" in the feedback is read here as threat intelligence items: reports that a flaw is used by attackers. Another part of the team works on that data. This file says only where each reader should see it.

---

## 1. Who opens the console, and what each one needs

### 1.1 What published guidance says

| Finding | Source | What follows for us |
| --- | --- | --- |
| "each of these audiences needs a somewhat different set of metrics that corresponds to their role and responsibilities." A Linux administrator needs numbers about Linux machines, a business unit wants to compare itself with others | NIST SP 800-40r4, 3.6 [1, read] | Several start pages, one set of data |
| Counting flaws and the share that was patched is "not actionable". The example table has importance of the machine against importance of the flaw, with the share fixed by the deadline, the mean and the median time | [1, read] | Block 10 below. The field `importance` exists |
| Monthly scans or scans without a login "generally underreport vulnerabilities and thus skew the higher-level metrics" | [1, read] | Coverage stands next to every number, for managers too |
| The higher the reader, the less information: executive level "strategic objectives", operational level "analysis and trends", technical level "data" | SANS key metrics [2, read] | Management page: one screen, no table of findings |
| "trend reports will not be as meaningful until coverage is stable" | [2, read] | The trend always has the line of checked machines (decision C8 stays) |
| Boards want "honest, matter-of-fact assessments", "natural language that's free from jargon and acronyms", "Brevity is good" | NCSC, talking to boards [3, tool] | Section 1.9: words. No CVE number on the first screen of the Management page |
| The decision not to update "is a senior-level risk decision", and the organisation owns the risk | NCSC vulnerability management [4, tool] | Accepted risks are on the Management page, with name, reason and end |
| With closed tools the analyst "does not know the reason for the detection", and trust in the alarms is lost. Five properties make an alarm usable: reliable, explainable, analytical, contextual, transferable. 21 interviews in seven security centres | Alahmadi and others 2022 [5, read] | The chain of checks, the log and "why not" are the core of the Security page, not decoration |
| Administrators work in five steps: learn, decide, prepare, deploy, remedy. 15 of 17 see security updates as vital, 9 of 17 decide by severity, 5 of 17 drown in information that does not concern their machines, 3 of 17 want to know how reliable an update is | Li and others 2019 [6, read] | "My work" shows only machines of the reader's team, by update, with a restart hint |
| Coordination between teams is the most frequent cause of delay. Unclear responsibility turns into "blame management" | `users.md` [7][12] there | Section 4: tasks and teams |
| Auditors want proof that scans ran, why this order, records of the repair and a later scan as proof | Consultant text [7, tool], agrees with `reporting.md` [3][4][13] there | The Audit page shows the population and what was not covered |
| Detection engineers need the feedback of analysts as a loop, and should first filter known harmless cases before they make a rule narrower | CERT, SEI [8, tool] | False alarms by detection are a list that somebody owns |
| Customers of a service provider should see the provider's activity in their network, and data of customers must be kept apart | CISA and others AA22-131A [9, tool] | One customer never sees that another exists |

I found no study that tests start pages for vulnerability tools with these groups. The order of blocks below is derived from the tasks above and from the order of daily tasks in `users.md` section 3. It has to be shown to real users.

### 1.2 How it is built [proposal]

- A **block** is a function from the data to one panel with a heading that is an answer, a body, and one link "See all". A **start page** is an ordered list of blocks, the same idea as sections in reports (`reporting.md` 4.1). So the number on the Management page is the number on the Security page. No second calculation.
- `GET /` shows the start page of the user. `/?view=security` opens another. Tabs above the heading: **Management, Programme, Security, My work, Audit**. Plain links, no JavaScript needed.
- The first guess: `viewer` gets Management, `operator` and `reviewer` get Security, `admin` gets Programme. A user whose team owns machines gets My work. The account page has "Start with".
- **A view is not a permission.** Everybody who can sign in can open every view, only the blocks with admin data (sign-ins) are left out. Limits by team are a later step (`users.md` item 23).
- One filter for the whole page: tag or owner. It stays when the tab changes, and is in the address.
- No builder with free placement. Later a user may hide a block and move it up or down. That is a list of checkboxes, and it covers most of the wish for own dashboards.

**The catalogue of blocks**

| # | Block | Data (tables of CONSOLE.md section 4) | Exists |
| --- | --- | --- | --- |
| 1 | **Answer**: one sentence, and how much was not checked | `findings`, `machines`, `scan_targets`, `content_versions` | Yes, `Overview` |
| 2 | **Four figures** with the change since 30 days: exposed, used by attackers, past due, not checked | `findings`, `finding_spans`, `machines` | Yes, `Overview` and `Trend` |
| 3 | **Used by attackers**: each flaw once, machines, since when, ransomware yes or no, link to our report | `findings.kev`, `model.Exploited` (added, due, ransomware) | Data yes, block no. The reports are new content |
| 4 | **Install first**: updates by urgency | `findings` grouped by update, `fixes` | Yes |
| 5 | **Not checked**: machine, cause, last good scan, next step | `machines` (access, last scan), `host_keys` | Yes |
| 6 | **Read less well than before** | `machines.lost`, `scan_targets.lost` | Yes |
| 7 | **Trend** of exposed findings, with machines checked | `finding_spans`, `scan_targets` | Yes, `Trend` |
| 8 | **Why the number moved**: new, found by a new detection, came back, closed, accepted | `finding_events.cause`, `finding_spans` | Yes, `Movement` |
| 9 | **By group** (tag, owner, unit): machines, exposed, used by attackers, past due, not checked | `machine_tags`, `machines.owner`, `findings` | By tag and owner in part |
| 10 | **On time**: share closed before the date, past due now, by priority and importance of the machine | `target_policies`, `findings.due_at`, `machines.importance`, `finding_spans` | In the report *Targets* only |
| 11 | **Decisions that wait**: exceptions that end in 30 days, new exceptions, host keys, machines not set up | `exceptions`, `host_keys`, `machines` | In parts, on three pages |
| 12 | **Tasks**: mine, my team's, waiting for a check | new, section 4 | No |
| 13 | **Activity** of the last 24 hours, by event | `scans`, `finding_events`, `content_versions`, `reports`, `audit` | Data yes, block no |
| 14 | **New since your last visit** | `finding_events`, and a new field `users.seen_at` | No |
| 15 | **Quality of the content**: age, skipped, failed on machines, not reviewed, false alarms by detection | `content_versions`, `reviews`, `exceptions`, `scan_targets.failed` | In parts |
| 16 | **Proof of coverage**: planned against done, by month, with every gap | `schedules`, `scans`, `scan_targets`, `machines` (added, removed) | In the report *Coverage* only |
| 17 | **All machines** as a picture | `machines`, `findings` | Yes, `Estate` |
| 18 | **Reports** that are ready, and the next planned one | `reports`, `report_plans` | Yes, as a list |

There today: 1, 2, 4, 5, 6, 7, 8, 17, 18. The data is there, the block is not or only in part: 3, 9, 10, 11, 13, 15, 16. New: 12, 14.

### 1.3 Management: CISO, executive, owner of a small company

- **First ten seconds:** Are we in danger, is it better than last month, do you need something from me?
- **A week:** One mail with a link, or nothing. This reader does not open the console every day. Users of another product say that leadership will not log in (`users.md` 5.1).
- **A quarter:** Trend, targets kept or missed, risks that somebody accepted, which part of the company is behind, and what it needs (time, people, an end of life system to replace).

| Order | Block | Question it answers | Data | Action that follows |
| --- | --- | --- | --- | --- |
| 1 | Answer (1) | Are we in danger today? | `findings`, `machines` | None, or ask the named team |
| 2 | Four figures (2) | Is it better than 30 days ago? | `finding_spans` | Open the figure, see it by group |
| 3 | Used by attackers (3), at most five rows, in words | Which of our open flaws do attackers use now? | `findings.kev`, `Exploited`, threat reports | Read our one-page report, ask for a date |
| 4 | By group (9) | Which part of the company needs help? | `machine_tags`, `machines.owner`, `findings` | Talk to the owner of the group |
| 5 | On time (10), one line and one bar for each priority | Do we keep our own promises? | `target_policies`, `findings.due_at` | Give time or people, or change the target |
| 6 | Trend (7) for 90 days with machines checked | Where are we going? | `finding_spans`, `scan_targets` | Put it into the board paper |
| 7 | Decisions that wait (11), only accepted risks: who, why, until when | Which risks do we carry on purpose? | `exceptions` | Confirm, or have it ended |
| 8 | Reports (18) | What can I hand on? | `reports`, `report_plans` | Open the PDF, or plan it monthly |

- **Must not be there:** CVE numbers in the first screen, CVSS, package versions, commands, raw totals of medium and low findings, a list of machines without a login that is longer than a number with a link, a score that nobody can recompute, a green tile while a machine was not checked.
- **Report:** *Executive summary*, for the quarter with *Targets* and *Accepted risks*.
- **About one number for everything.** Managers ask for it. The honest candidate is "share of findings that were closed before their date", with the number of machines not checked beside it. It can be recomputed by an auditor. An own risk score cannot (`reporting.md` section 5). [proposal]

### 1.4 Programme: vulnerability manager, head of security

- **First ten seconds:** What is late, and who has it? Is something blocked by missing access?
- **A week:** Hand work to teams, chase what is late, decide exceptions, explain why the number moved.
- **A quarter:** Targets and their results, groups that fall behind, coverage, the case for more people.

| Order | Block | Question | Data | Action |
| --- | --- | --- | --- | --- |
| 1 | Four figures (2), with "past due" first | What is late? | `findings.due_at`, `finding_spans` | Open the late ones by owner |
| 2 | Tasks (12) by team: to do, in progress, waiting for a check, late | Where is the work stuck? | tasks, section 4 | Assign, remind, split |
| 3 | Used by attackers (3) that have no owner or no task | What did nobody pick up? | `findings.kev`, owner | Make a task |
| 4 | Why the number moved (8), 7 days | How do I explain the change? | `finding_events.cause` | Copy the sentence into the weekly mail |
| 5 | By group (9), sorted by late work and not by raw count | Who needs help? | `machine_tags`, `findings` | Open the group |
| 6 | On time (10), the matrix of priority and importance | Where do we miss the target? | `target_policies`, `importance` | Change the target or the staff |
| 7 | Decisions that wait (11) | What waits for me? | `exceptions`, `host_keys` | Extend with a new reason, or end |
| 8 | Not checked (5) and read less well (6), grouped by cause | Can I trust the numbers? | `machines`, `scan_targets` | Send the cause to the owner |

- **Must not be there:** ranking of teams by the number of findings (a team with more machines always loses), a mean time to fix on its own, the evidence of single findings.
- **Report:** *Targets* monthly, *Remediation plan* for each owner weekly, *Changes* since the last run.

### 1.5 Security: engineer, analyst

- **First ten seconds:** What is new since yesterday, and is it real?
- **A week:** Check new exposed findings, tell false alarms from real ones, answer "are we affected by the flaw in the news?", repair access.
- **A quarter:** Fewer false alarms, more machines with full access, more settings read.

| Order | Block | Question | Data | Action |
| --- | --- | --- | --- | --- |
| 1 | New since your last visit (14): opened, came back, got worse, now known to be used by attackers | What changed while I was away? | `finding_events`, `users.seen_at` | Open the finding, assign or answer |
| 2 | Used by attackers (3), each with the way it is attacked and the detection or log hints of our report | Which one first, and is it happening here? | `findings.kev`, threat reports | Read the report, look into the own logs, check again |
| 3 | A box **"Are we affected by ...?"** for one CVE | The question of the day | "Why not" of section 3.6, over all machines | Send the answer, with the list of machines |
| 4 | Install first (4) | What closes most of it? | `findings`, `fixes` | Make a task |
| 5 | Not checked (5), read less well (6) | Where are we blind? | `machines`, `scan_targets` | Repair access, open the log |
| 6 | Activity (13), 24 hours | What did the scans and the others do? | merge of section 2.5 | Open the scan or its log |
| 7 | Quality of the content (15), one line | Is the data fresh, did a detection fail? | `content_versions`, `scan_targets.failed` | Pull content, open the log by detection |

- **Must not be there:** percentages against a target, pictures without a list behind them, text for managers. No figure without a link.
- **Report:** *Technical detail* for a machine or a tag. The evidence of one finding as a file for the vendor or for a ticket.

### 1.6 My work: system owner, IT operations

- **First ten seconds:** What do I have to install, where, and does it need a restart?
- **A week:** Plan a maintenance window, install, press "check again", see that it is gone.
- **A quarter:** Systems without support, machines that always come back with old packages (an old image).

| Order | Block | Question | Data | Action |
| --- | --- | --- | --- | --- |
| 1 | Tasks (12) of me and my team, late ones first | What do you want from me, until when? | tasks | Open it, take it, set "in progress" |
| 2 | Install first (4), only machines of my team, with the command, the machines and a restart hint | What do I type? | `fixes`, `fix_installed`, `machines.owner` | Copy the command, or export the list |
| 3 | Waiting for a check (12): installed, not yet proven | Did it work? | `findings.work_state`, `scan_targets` | Check again |
| 4 | Not checked (5), only mine, with the repair | Why does the scanner not get in? | `machines`, `host_keys` | Install the key, compare the host key |
| 5 | Closed in the last 14 days | What did I achieve? | `finding_events` | None. It is a reason to come back |

- **Must not be there:** machines of others, one row for each CVE, findings without a fix in the same list (they are a second tab "Nothing to install yet"), severity names without the word what to do.
- **Report:** *Remediation plan* with one file for each owner. *Closed findings* for the team.
- **A gap in the roles.** `viewer` can change nothing. `operator` can start scans, approve host keys and change machines. The person who repairs a server needs neither. See section 4.4.

### 1.7 Detection engineer (the side that writes content)

Start page: `/detections` with a tab **Quality**, no view of its own on `/`.

- **First ten seconds:** Did something break with the last content version?
- **A week:** False alarms, detections that fail or end in "unknown", drafts that wait for a review.
- **A quarter:** Which products our customers have and we do not cover, how many rest on the version alone.

| Order | Block | Question | Data | Action |
| --- | --- | --- | --- | --- |
| 1 | Quality of the content (15) by detection: failed on N machines, unknown on N, false alarm on N | What is broken or noisy? | `scan_targets`, `findings.missing`, `exceptions` | Open the runs of this detection, then its log |
| 2 | Changes of the last content versions: added, changed, removed, findings opened and retired by each | What did my release do? | `content_versions`, `finding_events.cause = content` | Open the detection |
| 3 | Review (section 10), when it is on | What waits for me? | `reviews`, files | Review |
| 4 | Packages that are installed here and for which nothing can be compared | What do we not see? | `machine_inventory`, version coverage | Add to the backlog |

- **Must not be there:** due dates, owners, trends of findings.
- **Report:** none of the nine. An export (CSV) of block 1, and the support bundle of section 3.10.

### 1.8 Audit, and the service provider

**Auditor.** Comes twice a year, reads only, trusts nothing that cannot be counted again. First ten seconds: which period, which population, since when is there data? The week before the audit: the evidence pack. A quarter: a sample of findings, each from opened to closed.

| Order | Block | Question | Data | Action |
| --- | --- | --- | --- | --- |
| 1 | Period and population: machines at the start, added, removed, at the end, with the sum shown | Is this everything? | `machines` (added, removed), `scan_targets` | Compare with the own inventory |
| 2 | Proof of coverage (16): planned and done by month, gaps with cause | Did the control run all the time? | `schedules`, `scans` | Open a gap |
| 3 | On time (10) for the period | Was the own policy kept? | `target_policies` with its versions, `finding_spans` | Take a sample |
| 4 | Accepted risks (11): who, reason, start, end, extended | Who carries the risk? | `exceptions`, `exception_extensions` | Ask for the reason |
| 5 | Closed findings, each with the scan that proves it | Is "fixed" proven? | `finding_events`, `scans` | Open three of them |
| 6 | Changes by people, for a user with the right | Who did what? | `audit` (admin only) | Export |

- **Must not be there:** colours as judgement, words such as compliant or passed (contract section 13), charts without the table.
- **Report:** *Evidence pack*, *Coverage*, *Closed findings*, *Accepted risks*.
- The audit log needs `admin`. An auditor should not be admin. A role `auditor` (viewer plus reading the audit log) is one line in the role table. [proposal]

**Service provider with several customers.** First ten seconds: at which customer does something burn, and where did scans fail this night? A week: one queue over all customers. A quarter: a report for each customer with the customer's brand.

- **Today the product has one estate.** Tags can separate customers in filters, plans and brands, and one report for each owner exists. They do not separate **rights**: everybody who can sign in sees every machine. The honest advice for now is one console for each customer.
- Later: `customers` as a level above machines with rights for each user, and a start page **Customers**: one row for each customer with exposed, used by attackers, late, not checked, last report sent. Then the Management page of the chosen customer.
- **Must not be there:** the name of another customer anywhere, also not in counts, error texts, logs, support bundles or in the list of saved views.
- **Report:** *Executive summary* and *Closed findings* monthly with the brand of the provider.

### 1.9 Words that fit

One product, but the first screen of each page speaks the language of its reader. Exact terms stay on detail pages.

| Thing | Management | Security, detection engineer | My work | Audit |
| --- | --- | --- | --- | --- |
| Known exploited | "Attackers use this flaw" | "Known exploited, on the CISA list since" and the date | "Attackers use this flaw. Install first" | "On the CISA list since" |
| Exposed | "Open to attack" once, then "exposed" | "Exposed" | "Has to be repaired" | "Exposed, by the rule on page N" |
| Exposed by version | "Old version, not proven open to attack" | "Exposed by version" | "Old version" | "Judged by version alone" |
| Exposure unknown | "Not known. Counts as open" | "Affected, exposure unknown: `sshd` could not be read" | "We could not look. Help us with this command" | "Not determined, with the reason" |
| Not checked | "6 machines were not checked, so the number may be higher" | "Login failed, key refused" | "The scanner does not get in" | "In the population, not tested" |
| Past due | "Later than we promised" | "47 days past due" | "Was due on 8 November" | "Outside of the target of 14 days" |
| Risk accepted | "We carry this risk until 31 January" | "Exception, accepted risk" | "Decided: leave it until 31 January" | "Accepted by, on, reason, end" |
| Closed | "Repaired and checked" | "Resolved: fixed version read" | "Gone, proven today at 05:12" | "Closed by scan N on" |

Rules for the Management page: no abbreviation without its meaning, numbers with their denominator ("14 of 41"), one statement for each sentence, no adjectives such as "critical" without the reason.

---

## 2. Grouping and finding results and activity

### 2.1 What is there [code]

- `/findings` groups by detection, machine, update or nothing. It filters by text, verdict, priority, known exploited, owner, tag, due date, work state, platform, reachable from the internet, reviewed, not checked, opened or closed within N days, exception, and more. All of it is in the address and can be saved (`core.FindingFilter`, `saved_filters`).
- `/fixes` groups by update. `/machines` filters by access, cause, owner, tag, system, importance.
- **Not there:** group by owner, tag, package across systems, exploitation or due date. Filter by importance of the machine, by package on its own, by the scan that opened or closed the finding, by assignee. No page shows activity over time. Saved filters exist for findings, fixes and machines only.

### 2.2 The dimensions

| Dimension | Question | Where it is kept | Today | Do |
| --- | --- | --- | --- | --- |
| Machine | What is wrong on this one? | `machines` | Yes | Keep |
| Owner, team | What does this team have? | `machines.owner`, `findings.owner` | Filter | Add as a group on findings, fixes, machines, activity |
| Tag, business unit | How does this unit stand? | `machine_tags` | Filter | **A tag can have a name in front: `unit:payments`, `env:prod`.** That text is allowed already. The console offers "Group by unit" as soon as tags with that name exist. No new table. A machine that has no such tag is in the group "No unit", never left out |
| Product | What about OpenSSH everywhere? | `packages`, `taxonomy.yaml` (product groups) | Text search | Group by source package over all systems. Second level: the system |
| CVE | Are we affected by it, everywhere? | `findings`, "why not" | Search | One page for a CVE: machines that have it, machines that do not **with the reason**, machines nobody can tell about. It is also the page for a flaw that is in the news |
| Exploitation | What do attackers use? | `findings.kev`, `exploited`, threat reports | Filter yes or no | Three steps: known in ransomware, known exploited, no known use. "No known use" is a statement about the sources, and the page says so |
| Scan | What did this scan change? | `finding_events.scan` | On the scan page | Filter `opened_in=` and `closed_in=` on findings |
| Kind of scan | What comes from web checks, what from SSH? | `machines.kind`, `scans.kind`, `scans.trigger` | No | Filter on scans, activity and logs: SSH, web, offline, access check, discovery |
| Kind of detection | What rests on a setting, what on the version alone? | `findings.origin`, `taxonomy` type | In part | Filter by the types of `content/taxonomy.yaml` |
| Time | What happened yesterday? | `finding_events_at`, `scans_created`, `audit_at` are indexes | No | `/activity` |
| Priority, importance, due date | What first? | `findings`, `machines` | Filter | Group by due: late, this week, this month, later, no date |

### 2.3 How grouping works

- One control: **Group by** [owner] **then by** [update]. Two levels at most. Both are in the address: `group=owner&then=fix`. Two is enough for "team, then what to install" and "update, then machine". Three levels hide rows from people with little space.
- A group header has the same four numbers everywhere, in the same order: exposed, used by attackers, late, not checked. Then a bar that shows the share of each verdict, with form and text and not with colour alone.
- Groups are closed when there are more than ten, and open when there are fewer. The state of a group is in the address (`open=payments`), so that it works without JavaScript and a link shows what the sender saw.
- The order of groups is urgency, not size.
- A group that is empty because its machines were not checked says so. It never disappears.

### 2.4 From a number to its reason in two clicks

| Number | Click 1 | Click 2: the reason | Works today |
| --- | --- | --- | --- |
| 16 exposed | `/findings?verdict=exposed` | Finding with its chain | Yes |
| 4 used by attackers | The same with `kev=true` | Finding, then our threat report beside the chain | List yes, report no |
| 7 past due | `/findings?overdue=true&group=owner` | Finding: which rule set the date, when it moved | Rule is stored, group no |
| 6 machines not checked | `/access` by cause | The **log** of the failed login | Page yes, log no |
| 2 read less well | `/access` | Which command failed and since when | Fact yes, command no |
| +3 since last week | "Why the number moved" | The three findings with their cause | Yes |
| 12 machines with nothing open | `/machines?findings=none` | Machine: what was compared, how much could not be | In part: `cves_without_row` and `not_checked` are in the report |
| Does web-01 have CVE X? | The box on the start page | **"Why not"** with one of ten answers | No |
| 3 detections failed on a machine | `/scans/{id}` | Log, filtered by that detection | Number yes, names only in the stored report |
| Trend falls on 12 December | The day in `/activity` | The scan and the machines it lost | No |
| 82 percent on time | List of the 18 percent | Finding history | Report only |
| 31 risks accepted | `/exceptions` | Reason, person, end | Yes |
| Content 42 | `/settings/content` | Which findings version 42 opened and why | Yes |

### 2.5 One timeline: `/activity`

**An entry is an event a person would tell somebody, not a row in a table.** A scan that opens 1,200 findings is one entry with numbers and a link. Without that rule the page is a wall of text after the first content update.

| Kind | Entry | Source | Who sees it |
| --- | --- | --- | --- |
| Scan | "All machines: 39 checked, 2 not. 3 findings opened, 5 closed, 1 came back" | `scans`, `scan_targets` | viewer |
| Access | "print-gw-01 is read less well: settings of cups-browsed" | `scan_targets.alert`, `lost` | viewer |
| Finding, by a person | "Accepted until 31 January by J. Hale", "assigned", "reported as fixed", comment | `finding_events` with `cause = person` | viewer |
| Content | "Version 42: 2 detections new, 14 findings opened by it" | `content_versions`, `finding_events.cause = content` | viewer |
| Attackers | "CVE-2024-... is now on the list of used flaws. 3 machines have it" | change of `kev` in `finding_events` | viewer |
| Machine | Added, removed, host key approved or changed, owner or tag changed | `machines`, `host_keys`, `audit` | viewer, without the address of the person |
| Report | Ready, sent, failed | `reports`, `deliveries` | viewer |
| Discovery | "12 hosts found, 3 of them new" | `discoveries` | operator, as today |
| Sign-ins, users, tokens, keys, denied requests | "Failed sign-in from 10.0.4.7" | `audit` | admin only |

- **Reading:** ask each source for its newest N entries before the cursor and merge them by time. The indexes exist: `finding_events_at`, `finding_events_scan`, `scans_created`, `reports_created`, `discoveries_created`, `audit_at`. No new table that could disagree with the others.
- **Finding events without a scan** are grouped by person, action and minute: "J. Hale set the owner of 40 findings to Payments" is one entry with 40 behind it.
- **Filters:** kind (checkboxes), machine, owner, tag, person, "only problems", day. Headings for days with the date in UTC.
- **The same list in small** is on the machine page (tab "Activity"), on a finding (its history), on a task, and as block 13 on the start pages. One template.
- **Export** as CSV for the audit, with the rules of section 9 of the contract.
- The audit log stays a page of its own. The timeline is for people who work, the audit log is evidence. The timeline does not say that it is complete, the audit log does.

### 2.6 Saved views

What to change on `saved_filters`:

1. `page` also `activity`, `scans`, `logs`, `tasks`.
2. The saved text keeps group, sort and columns too. That is the query string already, so only the check of allowed names grows.
3. A view gets a **pin**: up to eight pins stand in the left navigation under the entry they belong to, with their number. That is the quickest way to "easy to find" and needs no new page.
4. Views that everybody gets at the start, next to the four of today: "New since yesterday", "Used by attackers, no owner", "On the internet and exposed", "Reported fixed, still there", "Late by owner", "Nothing to install yet", "Machines with end of support".
5. A view can feed a daily mail (destination and view). Later.

### 2.7 Search

The box in the header finds machines, detections and packages today. Add owners, tags, ticket numbers (the last part of the link), tasks and pages of the settings. A CVE that has **no** finding must not end in "nothing found". It leads to the CVE page with "Not on any checked machine. Here is why" (section 3.6).

---

## 3. The log of a scan, and "why not?"

### 3.1 What the engine tells today [code]

| Place | What it tells | What is lost |
| --- | --- | --- |
| `scan.Options`: `OnStep`, `OnFacts`, `OnResult`, `Earlier`, `Started`, `Warn` | Three steps, the facts, one result for each detection | No command, no time, no reason for "not affected" of version data |
| `engine.connection` | Whether the dial worked, the host key fits, the key could sign, the login worked | Used to choose the cause, then thrown away |
| `Transport` (`Run`, `ReadFile`, `Stat`, `ReadDir`, `ReadLink`) | Everything that is read goes through it | Nothing is recorded. `collector.trace` notes paths, only for nginx and for running programs |
| `eval.EvaluateContext` | A finding with values, missing facts, notes | The result of each single condition. `core.ChainOf` therefore **guesses** from the last word of a path which value belongs to the condition and which to the mitigation, and shows one mitigation only |
| `rows.HostResult` | `State`, `Settled`, `WithoutRow`, `Answers`, `NotChecked`, and `Data.Answer` | The answer to "why not" is computed already, and it is asked for earlier findings only |
| `scan_reports` | The report, with `detections_failed` and the reason, for 400 days | The console shows the number, not the names |
| `logWriter` | Warnings of the scanner go to the standard error of the process | An operator in the browser never sees them |

So the information exists. It has to be carried out, and `ChainOf` gets better by the same change.

### 3.2 Measured size and time

One Ubuntu 24.04 machine with 840 packages, read by the same commands that the SSH transport sends, version data of 38 releases (74,342 CVEs), 17 single detections. One run, on a machine with four processors that others used too, so times are rough and sizes are good. [measured]

| What | Lines | Raw | Compressed | Time |
| --- | --- | --- | --- | --- |
| **One line for each CVE and machine** | 74,342 | 4.03 MB | **268 KB** | 0.36 s to write |
| One line for each installed source package with its comparisons | 489 (624 comparisons, 2,574 statements) | 55 KB | 9.6 KB | 7.5 ms for all |
| All commands of an ordinary scan here (no detection was affected, so only system and packages were read) | 10 | 1.8 KB | 0.4 KB | |
| All commands when every fact of all 17 detections is read (access check) | 101, of which 46 found nothing, nearly always because the file or program is not there | 33 KB | **5.1 KB** | |
| The facts themselves, as JSON | 1 | 84 KB | **11.7 KB** | |
| Unpack the facts and evaluate one detection | | | | 1.2 ms |
| Compare all packages again and answer for one CVE | | | | under 10 ms |

Of the 74,342 CVEs, 66,283 are about software that is not installed, 5,497 have no statement for this release, 1,330 were compared and are fixed, 1,193 affect the machine and 39 are undecided at the vendor.

**500 machines, one scan each day, 30 days:** one line for each CVE makes about 4.0 GB. The proposal makes about 15,000 logs of 3 to 8 KB, some 90 MB, and the facts, stored once for each different content, some 30 MB when a machine changes once a week. That is 30 times less, with more information.

### 3.3 The decision

> **Store what was read. Compute what was decided.**

1. **Events** are written as lines: connection, login, commands, facts, decisions about detections whose software is installed, problems.
2. **The facts document** of the scan is kept, compressed, under its SHA-256, without the time in it. A machine that did not change costs nothing the second time. `machine_inventory` works the same way today, but it has only names and versions: vendor, module and source version are missing, and the comparison needs them.
3. **A decision about any CVE** is computed on request from the facts, the content version and the engine. The same code decides, so the explanation cannot differ from the scan by accident.
4. When the content version of that scan is still stored, the answer is exact. The console keeps the active set and the last good one today. Keep all sets that a stored facts document names, at most 30 or 500 MB (one set with 38 releases has 6.7 MB of version data). When it is gone, the page says: "Computed with content 45. The scan used 42."
5. A computed verdict that differs from the stored one is shown as a **fault of the product**, with the support bundle beside it. It never changes a finding.

### 3.4 The record

One JSON object for each line (JSONL), compressed as one block for each machine and scan. The first line is the header. Times are milliseconds since the start, so lines stay short and sort by themselves.

```json
{"v":1,"scan":"q3nV8yT1","pos":4,"machine":"m7Kd","kind":"ssh","level":"normal","engine":"0.3.0","content":42,"start":"2026-12-25T05:12:03.120Z"}
{"n":1,"t":4,"st":"connect","ev":"dial","res":"ok","ms":21,"addr":"10.40.12.183:22"}
{"n":2,"t":38,"st":"connect","ev":"host_key","res":"ok","ms":13,"type":"ssh-ed25519","fp":"SHA256:9hx1Yk","state":"trusted"}
{"n":3,"t":71,"st":"login","ev":"login","res":"ok","ms":33,"key":"provaset-prod","server":"SSH-2.0-OpenSSH_9.2p1"}
{"n":7,"t":110,"st":"read","ev":"command","fact":"pkg","argv":["head","-c","67108865","--","/var/lib/dpkg/status"],"exit":0,"out":864053,"ms":48,"res":"ok"}
{"n":8,"t":171,"st":"read","ev":"fact","fact":"pkg","res":"read","count":418,"ms":96,"cmds":4}
{"n":21,"t":402,"st":"read","ev":"command","fact":"sshd","argv":["sshd","-T"],"exit":1,"out":0,"err":41,"ms":38,"res":"failed","why":"permission"}
{"n":24,"t":520,"st":"read","ev":"fact","fact":"kv./etc/cups/cups-browsed.conf","res":"unknown","why":"permission denied","ms":35,"cmds":2,"asked":["CVE-2024-47176"],"was":"read","since":"2026-12-24"}
{"n":31,"t":561,"st":"decide","ev":"row","det":"CVE-2024-6387","row":"debian-12-openssh","pkg":"openssh-server","have":"1:9.2p1-2+deb12u2","op":"<","fixed":"1:9.2p1-2+deb12u3","res":"affected"}
{"n":32,"t":561,"st":"decide","ev":"condition","det":"CVE-2024-6387","id":"exposure","res":"true","reads":["unit.ssh.service.enabled","proc.sshd.running"],"us":310}
{"n":33,"t":562,"st":"decide","ev":"condition","det":"CVE-2024-6387","id":"mitigation:logingracetime-0","res":"false","reads":["sshd.logingracetime"],"us":95}
{"n":34,"t":562,"st":"decide","ev":"verdict","det":"CVE-2024-6387","res":"exposed","basis":"condition_met","was":"exposed"}
{"n":52,"t":580,"st":"decide","ev":"rows","pkgs":401,"compared":1212,"affected":38,"undetermined":2,"not_affected":903,"no_row":5011,"not_compared":["linux-image-custom"],"ms":7,"res":"ok"}
{"n":60,"t":610,"st":"store","ev":"store","res":"ok","ms":22,"opened":0,"closed":1,"changed":0}
```

| Field | Meaning |
| --- | --- |
| `n` | Number of the line. The live view asks for lines after a number. A gap means that lines were left out |
| `t`, `ms`, `us` | Start in ms after the header, duration |
| `st` | Stage: `connect`, `login`, `read`, `decide`, `store`. For web `ask` in the place of `read` |
| `ev` | `dial`, `host_key`, `login`, `command`, `file`, `dir`, `request`, `fact`, `row`, `condition`, `verdict`, `rows`, `probe`, `warn`, `dropped`, `store` |
| `res` | `ok`, `read`, `absent`, `unknown`, `failed`, `refused`, `timeout`, and for decisions the outcome |
| `why` | A word from a **closed list** (`permission`, `not_installed`, `too_large`, `denied_by_rule`, `timeout`, `link_leaves`, `not_running`, `syntax`). The list is that of `collect.cause`. Free text goes into `msg`, one line, cut, control characters made visible |
| `asked` | Detections that asked for the fact, at most five, and `asked_n` when there are more |
| `was`, `since` | What the last good scan had, for a fact or a verdict |

**Absent is not a problem.** 46 of 101 commands in the measurement found nothing, because a scanner has to look in many places. `absent` is grey text at "All lines" and never counts as a problem. Else every log looks broken, and nobody sees the one line that matters.

Rules: unknown fields are allowed for readers, a field never changes its meaning, `v` goes up when one does. `count` is a number of settings, services or packages, never a value.

**Kinds of a run and what is special**

| Kind | Stages | Special lines |
| --- | --- | --- |
| SSH | connect, login, read, decide, store | Name resolved and address allowed by the rules, host key state, which stored key by name, second way when a command failed (`sshd -T`, then the file) |
| Web | connect, ask, decide, store | Request line, redirect, TLS version and why a certificate was refused, status, **names** of the headers, the matched part of one header (at most 200 characters, the limit of `probe`), "no version shown" |
| Offline (`rootfs`) | read, decide, store | Files read, and one line "no running system: services, ports and processes are unknown" |
| Access check | connect, login, read | Every fact that any detection can ask for, "needed here" yes or no. No findings |
| Discovery | connect | One line for each address with the ports that answered. Single attempts only at the level "everything" |
| Content update | read, store | Files loaded, refused and why, detections skipped and why |
| Console | | The console's own problems: queue, database busy, mail that could not be sent. A ring of the last 2,000 lines, under Settings, for admins |

### 3.5 Levels, retention, limits

| Level | Who sets it | What it adds | Kept |
| --- | --- | --- | --- |
| **Steps** | Always on. It cannot be switched off | Stages with time, facts read or not and why, failed detections, the verdicts that changed | As long as the scan report, 400 days, some 1 KB for each machine and scan [estimate] |
| **Normal** | Default. An admin can lower it to Steps | Every command and file, the rows and conditions of each detection whose software is installed | 30 days |
| **Everything** | An operator, for one scan, or for one machine for at most 24 hours. The audit log has a line | The full list of paths in a batch, repeated reads from memory, every comparison of a package, time and cost of each expression, details of the SSH handshake | 7 days |

- The last log, the last good one and the last failed one of each machine stay, whatever their age.
- Facts documents: 90 days, and always the one of the last good scan.
- At most 5,000 lines or 2 MB before compression for one machine and scan. A machine decides how many files its configuration includes, so it could fill the disk otherwise. Then one line `dropped` with the number. Lines of the level Steps have a place of their own and are never dropped.
- The higher level shows more steps. **It never shows more secrets.** That must be written next to the switch, because people expect the opposite.

### 3.6 "Why does this machine not have CVE X?"

`/machines/{id}/why?cve=CVE-2024-3094`, reached from the search box, the CVE page, the machine page and the log. For all machines at once: `/cve/{id}`, with the machines grouped by answer.

| # | Answer | Is it good news? | Where it comes from |
| --- | --- | --- | --- |
| 1 | **Not installed.** "It is about the package xz-utils. That package is not on this machine" | Yes | `State` = no row, names from the listing of the version data |
| 2 | **Repaired.** "Installed 5.6.1+really5.4.5-1, fixed in 5.6.1+really5.4.5-1. Read today at 05:12 from the dpkg status file." With the date when an earlier finding was closed | Yes | `Settled`, `Evaluate` |
| 3 | **The vendor says it is not affected**, or the installed version is older than the flaw | Yes | `Settled` with status not affected |
| 4 | **No statement for this release.** "Debian says nothing about this CVE for Debian 12. Other releases have it" | **Not known** | `WithoutRow` |
| 5 | **Provaset has no data about this CVE** in content 42. With what the content covers and when it is renewed | **Not known** | Neither listing nor detection |
| 6 | **Could not be compared.** "The kernel on this machine is not from Debian" | **Not known** | `NotChecked`, `stillOpen` |
| 7 | **The detection did not run here.** Failed, skipped, or no check for a web address, with the reason | **Not known** | `detections_failed`, `Set.Skipped`, `reasonNoProbe` |
| 8 | **The machine or this part of it was not read.** "The last login failed on 20 December" | **Not known** | `scan_targets`, `facts.Unknown` |
| 9 | **It is there, and your list does not show it.** Risk accepted, false alarm, or affected and not exposed | It has it | `findings`, `exceptions` |
| 10 | **Another entry answers for it.** "CVE-2024-6387 stands for it here" | See there | `results.through` |

- The page has three marks, each with form and word: "Has it", "Does not have it", "Not known". Answers 4 to 8 never get the mark of 1 to 3. That is the rule "unknown is never shown as clean" for the most dangerous question of all.
- Below the answer: the steps as in a finding (package, installed version, sign, fixed version, source with link), the scan and the content version, and a button "Check again".
- `/cve/{id}` answers for 500 machines. Reading 500 facts documents takes about 0.6 s for a single detection (1.2 ms each) and up to 5 s for version data (10 ms each) [computed from the measurement]. So: findings first, at once. The rest by page of 50, or counted in the background and kept until the next scan.
- The same function gives **"by detection"**: `/detections/{id}` gets a tab "Runs" with each machine, its answer, the facts it could not read and the time.

### 3.7 What must never be in a log, facts document or bundle

| Never | Why it could happen | Rule |
| --- | --- | --- |
| Private keys, passphrases, tokens, cookies, session ids | Errors of libraries, headers | The key only by its name. Header names, never the values of `Set-Cookie`, `Cookie`, `Authorization` |
| The output of a command, the content of a file | A line "output: ..." is written quickly by somebody who debugs | The record type has **no field for it**. Only sizes. The contract says "no file view", and this keeps it |
| Values of the environment | `/proc/<pid>/environ` is read for programs whose settings depend on it [code: `launch.go`, `instances.go`] | Path and size only. No values and no names of variables |
| Arguments of processes | `/proc/<pid>/cmdline` can hold a password | Only arguments that the engine knows to be harmless, as `Instance.Args` does |
| Error output of a program | `nginx: unknown directive "..."` can quote a line of a file | Known causes become a word of the closed list. The rest only at "Everything", one line, cut at 160 characters, after the same redaction as facts |
| Values of facts | | The log has names and numbers. Values stand in the chain of a finding, redacted, as today |
| The account name | Reports leave it out too | "the scan account" |
| Text of people: notes, comments, reasons | Joined logs | Not part of a log |

A test puts marked secrets into every place that a fixture machine has (configuration, environment, arguments, error output, headers), runs a scan at the level "Everything" and searches log, facts and bundle for them. Names and paths come from the machine, so they are hostile text: escaped, cut, and without control characters.

### 3.8 Who may see it

| Part | viewer | operator | reviewer | admin |
| --- | --- | --- | --- | --- |
| Steps, "why" and "why not" of a machine | Yes | Yes | Yes | Yes |
| Commands, paths, rows, conditions | No | Yes | Only of detections, without paths of other facts | Yes |
| Facts document (packages, open ports, settings) | No | View by group, no download | No | Yes |
| Set "Everything" | No | One scan, or one machine for 24 hours | No | Also the default |
| Support bundle | No | Make and download | No | Also with real names |
| Log of the console | No | No | No | Yes |

Every download and every change of a level is a line in the audit log. Reason for the limit: the log of a machine tells an attacker what is installed, what listens and which files the account can read. The viewer has the values of the findings already and gets no more than that.

### 3.9 The page

`/scans/{id}/machines/{n}/log`, linked from the machine (tab "Log"), the scan, the access page and each finding ("How was this read?").

```
print-gw-01, scan of 25 December, 05:12 UTC            [Everything next time]  [Download]  [Support bundle]
Checked in 0.6 s. 1 thing could not be read.

Connect 0.03 s  ok   |  Log in 0.03 s  ok   |  Read 0.45 s  1 problem   |  Decide 0.02 s  ok   |  Store 0.02 s  ok

Show  (o) Problems and steps   ( ) All lines        Detection [any      v]   Fact [any     v]   Find [            ]

Read
  0.110  ok       System and release                 Debian 12                        2 commands
  0.171  ok       Installed packages                 418 packages                     4 commands   > show them
  0.471  ok       Settings of the ssh server         4 settings                       3 commands   > show them
                    0.402  failed   sshd -T                        permission denied
                    0.440  ok       /etc/ssh/sshd_config           3,254 bytes read
  0.520  not read Settings of cups-browsed           permission denied. Could be read until 24 December
                    Asked for by CVE-2024-47176. Its answer is "exposure unknown" because of this.   > repair it
Decide
  0.561  exposed  CVE-2024-6387                      as before                                      > steps
  0.580  ok       Version data                       401 packages, 1,212 comparisons, 38 affected, 5,011 without a statement
```

- **Problems first.** The page opens with the steps and everything that went wrong. "All lines" is one click away and is kept in the address.
- **In words, with the command beside it.** "Settings of the ssh server" is the name that the access page uses already. The command stands in mono below it.
- Each problem has the detections that suffer from it and the way to repair it. That text exists on the access page.
- `details` elements fold the commands of a fact. They work without JavaScript.
- `/logs` lists runs: kind, machine, result, cause, duration, number of problems. Filters: kind of scan, cause, machine, owner, tag, detection that failed, slower than N seconds, day. It is the answer to "debug logs as well per machine and maybe by scan type or detection".

**Live view while a scan runs**

- The engine keeps the lines of a running machine in memory. `GET /api/v1/scans/{id}/targets/{n}/log?after=57` returns the lines after number 57, at most 200, and whether it goes on. The page asks every two seconds, like the progress of today (decision U6), and asking does not keep a session alive.
- Without JavaScript the page has a link "Show newer lines". No automatic reload.
- **Follow** and **Stop following** are one button (WCAG 2.2.2 asks for a way to pause moving content). The list has `role="log"` with a name, and `aria-live="off"`: a screen reader that reads 100 lines a second is useless. A separate short line tells the stage and the number of problems politely [10, read by tool].
- The lines are stored together with the result, in the same transaction. A scan that was cancelled or ran into its time limit stores what it has. When the process ends, the lines in memory are lost, and the page says so. `Started` already names the machine in the console's log.

### 3.10 Support bundle

A ZIP that an operator makes, looks at, downloads and sends by himself. Nothing is sent by the console.

`manifest.json` (versions of console, engine, content and schema, level, what was left out, SHA-256 of each file), `log.jsonl`, `why.json` for chosen CVEs, and, only when ticked, `facts.json`.

- Names are replaced by default: machines `m-01`, addresses from the documentation range `192.0.2.0/24`, host names and home directories. The table of the names stays in the console, so support can say "m-01" and the customer finds it. An admin can switch that off.
- The page shows the size, the list of files and the full text before the download, and says in one sentence what it does not contain.
- For a detection engineer the same file is a test case: facts and expected answer. That is the shortest way from a false alarm at a customer to a fixture. The customer decides.

### 3.11 Hooks in the code

One type in `internal/model`, because `collect` imports nothing else from Provaset: `type TraceEvent struct` with the fields of 3.4 and `type Tracer func(TraceEvent)`. Nil means off.

| Package | Hook | Note |
| --- | --- | --- |
| `collect` | `OpenOptions.Trace`. Called in `openSSH` (dial, host key, login), `sshTransport.run`, `runLocal`, the docker `run`, and the five file methods of the rootfs transport | **Not** a wrapper around `Transport`. `prefetch` and `runBig` ask with a type assertion for `bulkReader` and `cappedRunner`. A wrapper hides both, and a scan would then read each file with its own commands |
| `collect` | In `serve`, before and after `collectOne`, and around `collectOS` and `collectPkg`: name of the fact, result, new entries in `facts.Unknown`, time, number of commands | The current fact is set there, so each command knows for which fact it runs |
| `scan` | `Options.OnTrace func(target string, e model.TraceEvent)`. It adds the stage and, in `collect`, which detections asked (the loop over `eval.Need` knows them) | Next to `OnStep`. `Warn` lines of the target become events too |
| `eval` | `Options.Trace`. Called in `decideRow` and `decideBuilds` (row, package, versions, sign, result), after each `s.eval` (id, true, false or unknown, paths, missing, reason, time) and at the verdict | `Evaluate` with and without a tracer must give the same finding: a test over all fixtures |
| `eval` | The outcome of each condition also in `model.Finding` as a field that is not in the report (like `Undecided`) | Then `ChainOf` no longer guesses and can show all mitigations |
| `rows` | `func (d *Data) Explain(r *HostResult, id string, except map[string]bool) Explanation` | Built from `State`, `Settled`, `WithoutRow`, `NotChecked`, `stillOpen`. No change to `Host` |
| `probe` | `Options.Trace` for matches. Requests are seen by a `RoundTripper` in the client that the console passes already | |
| `scan` | `func Explain(ctx, set, facts, id, strict) (Answer, error)` with the ten answers | One place for console, command line (`provaset why --facts f.json CVE-...`) and tests |
| `console/engine` | A recorder for each job next to `j.phase`: ring in memory, limits, compression in `store`. `connect.go` reports into it | |
| `console/discover` | The same recorder | |
| `console/store` | Tables below, purge with the other retention times | |

```sql
CREATE TABLE facts_documents (        -- by content, so that an unchanged machine costs nothing
    sha256 TEXT PRIMARY KEY, bytes INTEGER NOT NULL, contents BLOB NOT NULL ) STRICT;
CREATE TABLE run_logs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('ssh','web','rootfs','access','discovery','content')),
    scan_id TEXT, position INTEGER,   -- NULL for discovery and content
    object_id TEXT NOT NULL,          -- machine, discovery or content version
    level TEXT NOT NULL, result TEXT NOT NULL, cause TEXT NOT NULL DEFAULT '',
    problems INTEGER NOT NULL, lines INTEGER NOT NULL, dropped INTEGER NOT NULL,
    engine TEXT NOT NULL, content_version INTEGER NOT NULL, facts TEXT REFERENCES facts_documents(sha256),
    started_at INTEGER NOT NULL, took_ms INTEGER NOT NULL,
    steps BLOB NOT NULL,              -- the level Steps, kept long
    detail BLOB,                      -- the rest, NULL after its time
    UNIQUE (scan_id, position) ) STRICT;
CREATE INDEX run_logs_object ON run_logs(object_id, started_at);
CREATE INDEX run_logs_kind ON run_logs(kind, result, started_at);
```

Order of work: (1) `scan.Explain` and the page "why not", it needs the facts documents and no tracer, (2) `Tracer` in `collect` and `scan` with the log page, (3) `eval` trace and a better chain, (4) live view, (5) `/logs`, `/cve/{id}`, runs of a detection, (6) bundle.

---

## 4. Work inside of the product

### 4.1 Answer to the question about the panel on the right

**The panel is built into Provaset and has nothing to do with Jira or another ticket system.** It looks like the side of a ticket because it holds the same kind of facts. The only connection today is a field for an https link, plus signed webhooks and the API. No ticket is made, and nothing comes back.

| There today [code] | Where |
| --- | --- |
| Work state: none, in progress, reported fixed. A later scan that still finds it puts it back to "in progress", with an entry | `core.WorkState`, `EventNotFixed` |
| Owner: free text, a team or a person, inherited from the machine | `findings.owner`, `machines.owner` |
| Due date by rule or by hand, with the rule named | `target_policies`, `due_rule` |
| One note, at most 4,000 characters | `findings.note` |
| Link to a ticket | `findings.ticket_url` |
| History with cause and person | `finding_events` |
| Exceptions with reason, end, extension | `exceptions` |
| Bulk change of up to 1,000 ids or of everything that matches, with a preview | `WorkChange`, `SelectionPreview` |

### 4.2 What is missing for the daily work of a team

| Missing | What happens without it |
| --- | --- |
| **One piece of work for one update** | "Install openssh on 6 machines" is 9 findings with 9 states and 9 notes. Teams work by update (`users.md`, section 1). This is the largest gap |
| **A person as assignee** | The owner is free text. "Payments", "Payment team" and the name of somebody who left are three owners, and "assigned to me" cannot exist |
| **Comments** | The note is one text that everybody overwrites. `AddNote` puts the new line first and cuts the end at 4,000 characters, so the oldest line falls out of the note without a word to the writer (the history of the finding keeps the text) |
| **"For me"** | Nobody learns that something was assigned to him, or that a scan rejected his repair. Users have no mail address in the product |
| **A role for the people who repair** | `viewer` can change nothing. `operator` can also scan, change machines and approve host keys |
| **A board** | No picture of what is where. Weak evidence: people ask for tasks with owner and date, nobody I read asks for a board as such. It is cheap when tasks exist |

### 4.3 Tasks [proposal]

**A task is one update, or one change of a setting, for a chosen set of machines, with one assignee and one date.**

- **Made** from `/fixes/{key}` ("Make a task"), from a selection of findings that one update ends, or for each owner in one step ("6 machines, 3 owners: 3 tasks"). The title is written by the console: "Install openssh 1:9.2p1-2+deb12u5 on 6 machines".
- **Scope:** the key of the update and the list of machines, fixed when the task is made. Findings follow from it: a new flaw of the same package on the same machines joins the task, and the wanted version goes up, with a line in the history. A further machine that needs the update is offered ("2 more machines need this") and does not join on its own, so nobody finds that his task grew over night.
- **State**, computed from its findings as far as possible:

| Column | Meaning | Who moves it there |
| --- | --- | --- |
| **To do** | Nobody works on it | A person, or the scan when a repair did not work |
| **In progress** | | A person |
| **Waiting for a check** | Reported as done, on some or all machines. Shows "4 of 6 proven" | A person. The button is "Check again" |
| **Done** | A scan that began later has proven it on every machine | **Only the scan.** There is no button. A person can end a task without it ("Cancelled", with a reason), and that is not Done |

- **On the finding page** the panel names the task and shows its state. State, date and assignee are then changed at the task and not in two places. A finding without a task keeps its own fields as today.
- An exception for a finding takes it out of the count of the task. If nothing is left, the task ends as "Accepted until", not as Done.
- Machine removed, detection retired: the task says so. It is not proof.
- Tables: `tasks` (id, update key, title, state, assignee user or team, due date with rule, created by, closed by scan), `task_machines`, `task_events` (append-only, like `finding_events`). The work state of the findings is written by the task in the same transaction, so all filters and reports of today go on working.

**Board:** `/tasks?as=board`, four columns, only tasks and never findings (there can be thousands). A card shows the update, the machines, used by attackers, late, the assignee, "4 of 6 proven". Each card has a menu "Move to". Dragging may come on top. WCAG 2.2, 2.5.7 asks for a way without dragging, and the menu works without JavaScript too. The list `/tasks` is the main form, the board is a second look at the same query.

### 4.4 People

- **Teams**: name, members, one destination (mail or webhook), and the owner texts that mean this team. The owner field offers teams and still takes free text. A team can own machines by tag.
- **Assignee**: a user or a team. "Take it" is one button for a member.
- **New role `contributor`**: viewer, plus assignee, state, comment, date within the policy, "check again" for machines of the own team. No scans of other machines, no exceptions, no host keys, no export of everything. This makes "My work" possible for administrators without handing them the scanner. It is one row in the role table and one check on the team.
- **Comments**: on findings, tasks, exceptions and machines. Append-only, plain text, author and time, a link when it begins with https. The author can correct for ten minutes. An admin can remove the text (a password was pasted), and a mark stays. The note becomes the first comment. Comments go into no report and no support bundle.
- **Mentions and watching**: `@name` of a user or team in a comment. A page **For me** and a number in the header: assigned to me, mentioned, what I watch (a finding, a task, a machine, a CVE, a saved view). Who has made or changed something watches it. This needs no mail address. Mail goes through the destination of the team, later through an address of the user that he confirms himself.
- Every change is a line in the history, and a change in bulk is one entry in the timeline.

### 4.5 A ticket system: what goes where

| Worth building here | A ticket system does it better. Do not build |
| --- | --- |
| Tasks from updates, because only we know which findings one update ends | Own workflows, own fields, own states |
| "Waiting for a check" and proof by scan, because only we can check | Sprints, estimates, time records, capacity |
| Due dates from exploitation, priority, importance | Approval of a change, maintenance calendars, release plans |
| Exceptions with an end that come back on their own | Work that has nothing to do with a flaw |
| Short comments next to the evidence | Long discussions with files. Attachments are a risk in a console that holds SSH keys |
| Assignee, late, For me | On-call rotas, escalation chains, chat |

A small company without a ticket system can work with the left column alone. A larger one uses it for ten minutes and then wants the link.

### 4.6 The later two-way link

Lessons from others first:

- InsightVM with two ticket systems: duplicates, tickets that do not change when a machine is fixed, machines as a text with commas in one field. One team gave up (`users.md` 5.8).
- DefectDojo: when an issue is closed in Jira, the finding "will also Close", and a closing without a resolution counts as mitigated [13, tool]. So a click in another system makes a flaw disappear. **We must not copy this.**
- GitLab: flaws are resolved on their own, the linked issues are not, and "a large number of vulnerability issues that remain open" is left [14, tool]. So the way back into the ticket matters as much.
- A practitioner's six rules: few false alarms, "aggregate as much as possible", do not open a second ticket for the same thing, plan for exceptions, a limit that stops a mistake from flooding a team, measure your own side too [12, tool].

**Design [proposal]**

1. **One ticket for one task.** Never one for a finding. An admin chooses whether tickets are made by hand (default) or by a rule ("used by attackers and exposed, for each team").
2. **Each fact has one owner.** Nothing is edited on both sides.

| Fact | Owner | Direction |
| --- | --- | --- |
| Which findings and machines, wanted version, proven or not | Provaset | To the ticket, as a table in the text and a CSV attached, replaced when it changes |
| Due date | Provaset | To the ticket |
| Assignee, workflow, sprint, priority in the team | Ticket | Back, shown, not editable here |
| State | Mapped by the three categories "to do, in progress, done" and not by names of states, because each team has its own names | Back |
| Comments | Stay where they are written. A count and a link here. Copying both ways is a later option | |

3. **Ticket done does not mean done.** It sets the task to "Waiting for a check" and queues "Check again". When the scan proves it, the ticket gets one comment with date and versions, and is closed if a transition is configured. When the scan still finds it, the ticket gets a comment with the machines that are left, and is opened again. After two rounds a person is told and no third ping-pong follows.
4. **No duplicates.** The ticket carries a stable mark (`provaset-task-<id>`, as a label or a property). Before making one, the connector looks for the mark, also after a lost answer.
5. **Pull instead of push.** The console asks every five minutes for tickets with its mark that changed since the last time. A console behind a firewall then needs no open door, and a lost webhook does no harm. An incoming webhook with a signature can shorten the wait later.
6. **Big red button:** at most 50 new tickets in a day until an admin raises it, one switch that stops everything, and a dry run that shows what would be made.
7. **Its own changes are ignored** when they come back, by the account that wrote them.
8. **Trouble is visible** at the task ("not in step since 08:10: the project does not allow this state") and as a notice.
9. **Security:** the token lies in the vault, the address has its own list like `notification_networks`, a ticket holds names, versions and links, and no evidence values, account names or notes unless an admin allows it. Text from the ticket system is hostile text.
10. A first version for one system with four fields that work is worth more than two systems with twenty that do not. Size: large (`users.md` item 21).

---

## 5. What to build, in this order

| # | What | Why | Size |
| --- | --- | --- | --- |
| 1 | Start pages from one catalogue of blocks, tabs, filter for the whole page, words of 1.9 | Direct answer to "too many details" and "executive side and engineer" | Medium |
| 2 | `/activity` with grouped entries, and the same list on machines | "easy to find and group activity" | Medium |
| 3 | Facts documents stored, `scan.Explain`, "Why not", `/cve/{id}` | The strongest function, and it needs no tracer | Medium |
| 4 | Tracer in `collect`, `scan`, `eval`, log page for each machine and scan, three levels | "Debug logs per machine" | Large |
| 5 | Group by owner, tag with a name in front, product, due date, two levels, pinned views | "easy to find and group results" | Small to medium |
| 6 | Tasks, comments, assignee, teams, role `contributor`, For me | Daily work, and the base for a ticket link | Large |
| 7 | `/logs` by kind of scan and by detection, live view, log of the console | "maybe by scan type or detection" | Medium |
| 8 | Board, role `auditor`, support bundle | Cheap after 4 and 6 | Small each |
| 9 | Ticket link for one system | Demand is strong, half a connector makes people angry | Large |
| 10 | Several customers with separated rights | Only for service providers | Large |

**Changes to the contract that follow:** section 4 (`facts_documents`, `run_logs`, `tasks`, `comments`, `teams`, `users.seen_at` and start page, tags with a name in front), section 5 (roles `contributor` and `auditor`, table 3.8), section 7 (levels and retention of logs, content sets that are kept), section 9 (`/activity`, `/logs`, `/cve/{id}`, `/tasks`, start pages, and still eight entries in the navigation: Activity and For me belong to Overview, Logs to Scans, Tasks to Fixes), section 12 (API for the log, "why not", tasks, comments), C7 ("no widget builder" stays, "five start pages" is new).

## 6. Not verified, and limits

- **No user of Provaset was asked.** The order of blocks is derived from guidance and from studies of neighbouring tools. Show the five pages to one person of each group before the look is final.
- I found no study that compares start pages for these groups, and no first-hand voice that asks for a board.
- The sizes come from **one** machine with Ubuntu 24.04 and 17 detections, without systemd. A machine with many web server modules or PHP versions reads more files. The limit of 5,000 lines is a guess to be checked in the lab. The size of the decision lines at the level Normal and the 1 KB for Steps are estimates.
- Commands were run on the machine itself in the form that the SSH transport sends. Real SSH adds the time of the network to each of them.
- Whether the facts document of every collector is free of secrets was not tested here. The code redacts by names of keys and directives [code], and a secret under an unusual name gets through. That is why the facts document has the narrowest access and is not in the bundle by default.
- Pages marked [tool] were read through a program that summarises. NCSC, CISA, DefectDojo, GitLab, the ticket rules, the SEI post and MDN are such. [7] is text of a vendor. WCAG 2.5.7 and 2.2.2 are cited from knowledge and a search result, not read again.
- "TTI" is my reading of the feedback. If it means something else, only the rows "used by attackers" change.
- Work of other branches after commit `0a49ca9` was not read.

## 7. Sources

1. NIST SP 800-40r4, April 2022, section 3.6 and table 1: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-40r4.pdf [read]
2. SANS, Key Metrics: Cloud and Enterprise, and Vulnerability Management Maturity Model, version 1.3, January 2023: https://assets.contentstack.io/v3/assets/blt36c2e63521272fdc/bltc14362eca2d94439/647751c620efdea942a54736/SANS_MGTPS_METRICS_v1.3_01-23.pdf [read]
3. NCSC (United Kingdom), Board-level cyber discussions: communicating clearly: https://www.ncsc.gov.uk/guidance/board-level-cyber-discussions-communicating-clearly [tool]
4. NCSC (United Kingdom), Vulnerability management guidance: https://www.ncsc.gov.uk/collection/vulnerability-management/guidance [tool]
5. Alahmadi, Axon, Martinovic: 99% False Positives. A Qualitative Study of SOC Analysts' Perspectives on Security Alarms, USENIX Security 2022: https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi [read, sections 5 to 8 in part]
6. Li, Rogers, Mathur, Malkin, Chetty: Keepers of the Machines, SOUPS 2019: https://www.usenix.org/conference/soups2019/presentation/li [read, sections 5, 6 and 11]
7. What auditors ask for in vulnerability management, text of a vendor, 2026: https://dev.to/patchvex/soc-2-cc71-what-auditors-actually-ask-for-in-vulnerability-management-15lg [tool]
8. Software Engineering Institute, Dealing with Noisy Behavioral Analytics in Detection Engineering: https://sei.cmu.edu/blog/dealing-with-noisy-behavioral-analytics-in-detection-engineering/ [tool]
9. CISA and partners, AA22-131A, Protecting Against Cyber Threats to Managed Service Providers and their Customers, May 2022: https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-131a [tool]
10. MDN, ARIA log role: https://developer.mozilla.org/en-US/docs/Web/Accessibility/ARIA/Reference/Roles/log_role [tool]
11. Greenbone community forum, "Known CVE not detected", July 2023: https://forum.greenbone.net/t/known-cve-not-detected-by-gvm-why/15242 and "CVE scanner not showing any CVEs", August 2024: https://forum.greenbone.net/t/cve-scanner-not-showing-any-cves-for-any-host/18888 [tool]
12. Six rules for automated ticketing of findings, a practitioner's blog, April 2021: https://hashtagcyber.github.io/security/posts/2021-04-13-Rules-For-Automated-Finding-Ticketing [tool]
13. DefectDojo, guide to its Jira connection: https://docs.defectdojo.com/connectors/os_jira/os__jira_guide/ [tool]
14. GitLab issue 545048, linked issues of resolved vulnerabilities stay open, 2025: https://gitlab.com/gitlab-org/gitlab/-/issues/545048 [tool]
15. OWASP Logging Cheat Sheet, used for section 3.7 (what to leave out, structured format, cleaning of input, limited access): https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html [tool]
16. Own research of the project: `docs/research/users.md`, `docs/research/reporting.md`.

No page of tenable.com was opened. Search results showed some of its titles and text, and nothing of it was used.

**The measurement** is in `/tmp/claude-0/s/972188543131/scratchpad/console-design-2/audiences-work/`: `src/internal/scan/exp_test.go`, `exp2_test.go`, `exp3_test.go` (a copy of the module, the repository was not touched), results in `out/`, the sample log in `sample-log.jsonl`. Content: `scratchpad/cov-pipeline/dist/content`, detections of the branch `det-1a`.
