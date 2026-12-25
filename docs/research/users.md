# What users of vulnerability scanners like, dislike and miss, and what it means for the Provaset console

Date of research: 25 December 2026. Compared with `docs/CONSOLE.md` (v0.1). Numbers in square brackets point to the source list at the end.

## 1. Result in short

1. **The base of the contract is right.** The parts users of other products are angriest about (a failed login that looks like progress, a failed scan that empties a machine, findings nobody can explain) are already ruled out by sections 6, 8 and 9 of the contract. Keep them.
2. **The contract stops where the daily work starts.** It has a good scanner view and almost no work view: no owner, no due date, no note, no "check again" button, no bulk action, no way to extend an exception, no list of exceptions, no list of closed findings with proof. These are the most often named gaps in other products.
3. **Findings must be grouped by the update that fixes them, on the working page and not only in a report.** Teams work by package and machine group, not by CVE.
4. **Access to machines needs its own page, its own history and its own alert.** A machine that is reached but read less well than last time is the dangerous case, and the contract does not name it.
5. **Reporting is the most frequent complaint in public reviews of every scanner looked at.** People ask for choice of sections and columns, a real spreadsheet, dated proof of what was closed, and no row limit.
6. **Of the fashionable interface patterns, few carry weight here.** Bulk actions, filters in the URL, a search box, and "next finding" carry weight. A command palette, a widget builder, a graph view and dark by default do not, at this stage.

## 2. Method and limits

I read public pages one by one. Three kinds of voice are kept apart:

- **F, first hand:** forum threads and issue trackers where people describe their own work, blog posts by teams that run a programme, two academic interview or field studies.
- **R, review sites:** short comments on PeerSpot and AWS Marketplace. Often years old, some by resellers, some collected with an incentive. Good for "how many people say it", poor for detail.
- **V, vendor or consultant text.** Used only where marked, and never as the only support for a recommendation.

Strength labels: **strong** means several independent people across at least two products, or a study plus such voices. **Moderate** means several people on one product, or two products with one voice each. **Weak** means a single opinion.

Limits a reader must know:

- Reddit, G2, Capterra, Software Advice and Server Fault refuse automated access. I did not work around that. G2 and Capterra appear only where a search result showed a snippet, and I mark that.
- The Rapid7 community forum is public and open, so InsightVM is over-represented among the first-hand voices. That does not show that InsightVM is worse than the others.
- No page of tenable.com was requested, so Tenable's own community is missing. Tenable is covered through review sites only. The two files excluded by the clean-room rule were not opened.
- Coverage is thin for Intruder, runZero, Nucleus, Faraday and Vulcan Cyber. Vulcan was bought by Tenable (closed 7 February 2025 [39]) and has no separate voice any more. For Faraday I found one short review.
- Pages were read through a tool that summarises them. Quotes come from its output. I did not compare them letter by letter with the pages. The counts per theme in section 5.1 were also made by that tool. Treat them as sizes, not as statistics.
- Conference talks: only abstracts were reachable, no transcript. I use none as evidence. The SANS survey file that was reachable is a sponsor sheet without results, so no SANS number is used.

## 3. Which daily tasks matter most

Order by how much independent evidence there is and how much pain people describe.

| # | Task | What people try to do | Evidence |
| --- | --- | --- | --- |
| 1 | **Prove that a fix worked** | Fix, press one button, see that the finding is gone, show the date to an auditor | Strong, F. Greenbone 2018: the answer needs a new scan configuration, a new target and a new task; the user answers "Seriously?" [1]. InsightVM 2021, 2023, 2025 and 2026: wait up to 6 hours for the agent, or delete the asset and lose its history [2][3][4]. Defender 2025 and 2026: fixed software still flagged after days or weeks, no way to trigger a new check [5][6]. Interview study: some fixers do not know how to test whether the patch solved the problem [7] |
| 2 | **Know that the scan really looked inside the machine** | See which machines the scanner could not log in to, and which got worse | Strong, F. InsightVM 2021: counts and risk score fell for weeks, the cause was a deleted group policy that had given the scan account its rights [8]. People build their own query for machines without a working login [9]. Greenbone: a user has to find out that he can filter by the id of the "login failed" test [10], and hosts with no mark at all in the login column stay unexplained [11] |
| 3 | **Give work to the right team and follow it** | Owner, date, note, ticket | Strong. Interview study with 53 practitioners: unclear responsibility turns the work into "blame management" [7]. Field study of 132 delayed patch tasks: coordination is the most prominent cause of delay [12]. InsightVM ideas 2025: owner and notes per solution [13]. Tenable 2023: tickets go to a person, not to the team that does the work [14]. GitHub's own team 2023: clear ownership is a requirement [15] |
| 4 | **Handle exceptions** | Accept a risk, mark a false alarm, for many machines at once, extend it, be reminded | Strong, F. Wazuh issue from November 2024, 17 comments: "Dashboard is unusable without filtering the unwanted entries" [16]. InsightVM: 800 exceptions one at a time by script [17], no way to change the end date in the console [18], no bulk action for one port [19]. Greenbone 2023: an override has no effect until each filter is changed too [20] |
| 5 | **Decide what comes first** | A short list instead of thousands of rows | Strong. Canva 2024: one record per CVE per application per device is unusable, they reduced it to "which application, where" [21]. Wiz 2025: endless scrolling because one flaw repeats [22]. Research by Cyentia: organisations close roughly 10 to 15 percent of open findings a month [23], so the order decides |
| 6 | **Report upward and to auditors** | Trend, closed per month, time to fix, few pages | Strong, R and F. See 5.1. InsightVM 2023 to 2025: no easy report of closed findings, needed for audits and for time to fix [24]. 2026: a user asks for one monthly number that adds up [25] |
| 7 | **Explain why numbers changed** | Tell a new flaw from a new check from a lost login | Strong, F. A user finds that new CVEs appear on machines that were not scanned since, and calls the numbers inflated [26]. A fixed item stays on top of the remediation report [27]. Machines drop to zero after a discovery run [28] |
| 8 | **Keep scans inside allowed hours** | Several weekdays, a stop time | Moderate, F, one product. Five copies of a weekly schedule to cover weekdays; "adding MTWTF checkboxes" is the wish [29]. Start at 18:00, stop before 07:00 [30]. A block-out window also blocks scans started by hand [29] |

Starting scans and reading CVE text are not on this list. People hardly mention them. They are solved everywhere.

## 4. What users praise, and why

| Praise | Why they say it helps | Evidence |
| --- | --- | --- |
| **Findings become a small number of tasks with an owner and a date** | A plan that can be followed | Moderate, R. InsightVM remediation projects (2024, 2026) [31][32], Nucleus rules and workflow (2026) [33] |
| **Clear order with a visible reason** | A small team knows where to start | Moderate, R. InsightVM risk score (2025) [31], Wiz correlation: "critical issues are identified in 30 minutes" (2026) [34] |
| **First result within minutes** | No course needed | Moderate, R, partly from search snippets. runZero and Intruder [35][36] |
| **Fast search and fast pages** | Users notice it and name it | Weak to moderate, R, snippets. runZero [35] |
| **Clear steps for the fix** | The person who fixes is not a security specialist | Moderate, R. Wiz 2026 [34], Intruder [36]. The opposite is criticised: outdated patches offered as a fix (Nessus 2020) [37], fixes not specific enough (InsightVM 2026, Defender 2024) [32][38] |
| **Work that runs by itself** | "fifteen to twenty hours a week just manually aggregating spreadsheets" before | Moderate, R. Nucleus 2026 [33] |
| **Calm, organised pages** | Less to learn | Moderate, R. InsightVM 2024 [31], Wiz 2026 [34]. Same product, other voice: "Old user interface" (InsightVM, December 2026) [32] |

Reviewers do praise "clean" or "organised" pages. When they say why, it is fewer things to look at, a reason for the order, and speed. I found no praise for a particular visual style.

## 5. What makes them angry

### 5.1 Reports and exports (strong, all products)

Reviewers who name a theme under "what needs improvement" on PeerSpot, approximate:

| Product page | Reports | Interface | Dashboards | Price or licence |
| --- | --- | --- | --- | --- |
| Nessus [37] | about 18 | about 9 | about 6 | about 10 |
| Tenable Security Center [40] | about 14 | about 6 | about 5 | about 6 |
| Tenable Vulnerability Management [14] | about 9 | about 4 | about 4 | about 11 |
| Qualys VMDR [41], InsightVM [42] | the largest functional group on both pages, not counted | large | medium | medium |

What exactly they want:

- Choose the content and layout, own templates (Nessus 2024, InsightVM 2020, Qualys 2021, Wiz 2025 and 2026).
- A spreadsheet that works. Nessus 2018 and 2019, Tenable 2024. Wazuh 2025: line breaks in descriptions split rows in Excel [43].
- No row limit. Wazuh caps an export at 10,000 rows, a user needs more than 150,000 [43][44].
- A summary for managers that a manager reads. Wiz 2023 and 2026 [22], Nucleus users say leadership will not log in (search snippet of a review site).
- Last month next to this month (Tenable 2020 [14], InsightVM 2025 [24]).
- Counts that agree between dashboard, list and report (InsightVM 2026 [25][27]).

### 5.2 Findings that will not go away, or come and go (strong)

- "Ghost" findings after a fix. A thread from October 2025 was still active in March 2026: about ten people report the problem and at least four write that they have to delete the asset [4]. Wazuh 2023: a finding "NEVER clears from the dashboard" [45]. Defender [5][6].
- Closed is derived from "was in scan A, is not in scan B" [24]. Then one missed login looks like a fix.
- The product does not say which file or package it saw. Defender 2025: an analyst without access to the machine asks how to see the path and version behind the finding [5].

### 5.3 Login failures that nobody notices (strong)

InsightVM and Greenbone users ask how to find these machines [8] to [11]. Others ask for a message. Qualys 2024: "enhancing the alerts for agent communication failures would be beneficial" [41]. Wiz 2023: no mail about the state of a connector [22]. Four separate products, the same wish: tell me when you can no longer see.

### 5.4 Noise (strong)

- False alarms from fixes that a distribution carried back into an old version. Nessus 2024 [37], Greenbone 2025 [46], Wazuh 2026 [16].
- One line per CVE where one update fixes forty [21][22].
- Interview research on code scanners adds a caution: practitioners tolerate false alarms better than missed flaws (search summary of a 2024 study, not read in full). So hide nothing silently. Group it.

### 5.5 Slow pages (strong)

- DefectDojo 2025, 63,000 open and 800,000 total findings: one finding takes about 8 seconds, with five users 30 to 60 seconds. A maintainer states that the open version is meant for up to 100,000 findings [47]. 2024: the edit page takes 50 seconds at 100,000 findings [48].
- Qualys 2021, 2023, 2026: click and wait, blank screen after a timeout [41].

### 5.6 Change and complexity (moderate)

- "they can move buttons around without sending an update" (Qualys 2022) [41]; "the old UI was more user-friendly" (Qualys 2025) [41]; two interfaces side by side (Tenable 2019) [14]; constant changes of the console (Defender 2024) [38].
- Own query language as the only way to an answer: a wrong query gives a wrong count (Qualys 2024), different syntax in different parts (Qualys 2023) [41]. On the other side one Nucleus user praises a query language [33].

### 5.7 Licence counting (moderate)

- Deleted machines come back and push the count over the limit; reinstalled virtual desktops count again (InsightVM 2024) [49]. Users ask for control over how machines are matched (InsightVM 2026) [50].
- General price complaints are common on every review page. They say little about a console.

### 5.8 Ticket integrations that exist and disappoint (strong on one product)

InsightVM with ServiceNow or Jira, 2024 and 2025: duplicate tickets, tickets not updated when machines are fixed, the machine list as comma-separated text in one field, one team gives up [51][52]. The lesson: a poor connector is worse than a good export and a link.

## 6. Features named as missing

| Missing feature | Where | Strength |
| --- | --- | --- |
| Check one finding on one machine again, now | Greenbone 2018 [1], InsightVM 2021 to 2026 [2][3], Defender [6] | Strong |
| Mark as false alarm or accepted, with note, scope, history, undo | Wazuh 2024 to 2026 [16]; Wazuh plans a field for it since July 2026 [53] | Strong |
| Bulk exceptions, longer end date, list of expired ones, reminder | InsightVM 2020 to 2025 [13][17][18][19] | Strong for the product, moderate overall |
| Owner per task, notes, team instead of person | InsightVM 2025 [13], Tenable 2023 [14], Qualys 2024 [41] | Strong |
| Report of closed findings with dates, time to fix | InsightVM 2023 to 2026 [24][25] | Strong |
| Overview of failed logins, alert when it changes | [8][9][10][22][41] | Strong |
| Days of the week in one schedule | InsightVM 2020 to 2022 [29] | Moderate |
| Reports with own sections and layout | All review pages | Strong |
| One filter for the whole dashboard | Tenable Security Center 2020 [40] | Weak |
| Who did what in the console | InsightVM 2020 [42] | Weak |
| Mobile app | InsightVM 2021 [42] | Weak |
| Artificial intelligence in reports or remediation | Tenable, Defender, Qualys, single voices | Weak |

## 7. Comparison with docs/CONSOLE.md, section by section

### Section 1, what it is
- **Right:** read-only, unknown is never clean, no telemetry, a failed scan never closes a finding. This answers 5.2 and 5.3 directly and is worth saying in the product.
- **Missing:** ticket systems are neither planned nor listed as out of scope. Users will look for them. Name it.

### Section 2, decisions
- **Right:** server-rendered pages. The complaint in the field is slowness, not a lack of effects.
- **Consequence:** bulk actions, filters and search must work as plain forms. They can.

### Section 3, packages
- No user evidence for or against.

### Section 4, data
- **Right:** append-only history, exception with reason and end, trends that are written and not recomputed.
- **Missing:** owner, due date, work state and notes on findings; owner, environment and "reachable from the internet" on machines; what the scan could read, per machine and scan; scope and kind of an exception; saved filters. `daily_stats` holds only the stock (verdict and priority). It needs the flow: opened, closed, reopened, and how many machines were checked successfully that day. Without the last one a lost login draws a falling line, exactly as in [8].

### Section 5, security
- **Right:** roles, audit log. Role limits are a complaint about Nessus (2019, 2021, 2022) [37].
- **Missing, later:** a viewer who sees only the machines of his team. GitHub's team limits access by service owner [15].
- **Watch:** an idle limit of 30 minutes is sound. After signing in again the user must land on the same page with the same filter, and a half-written form must not be lost. Timeouts with a blank screen are a named annoyance (Qualys 2023) [41].

### Section 6, access to machines
- **Right, and better than what people describe elsewhere:** the guided path, exact commands to copy, and the access check that says in plain words what could not be read.
- **Missing:** the same answer after every scan and not only on day one; a comparison with the last good scan ("could read the sshd configuration on 3 December, cannot today"); one page with all machines whose access is broken or reduced, grouped by cause; a repeat of the access check for many machines.
- **Missing:** a path for a rebuilt machine. A changed host key today means "refused, alert". The user needs a second choice after approval: keep the history, or start new.

### Section 7, scans
- **Right:** partial success as its own state, a missed schedule runs once, cancel leaves findings alone, no overlap.
- **Missing:** several weekdays, monthly, a latest time to start another machine. A scan started by hand must never be blocked by the window of a schedule [29].
- **Little demand:** hourly schedules. Nobody asked for them. The wishes found are "every 8 hours" and "every three days" (runZero, search snippet). Every N hours covers both, so the separate `hourly` cadence can go.

### Section 8, finding life cycle
- **Right, the strongest part of the contract:** closed only by evaluation, never by absence. "Not checked in the last scan" and "retired" are separate. This is the direct answer to [4], [24] and [28].
- **Missing:** the cause of each change. The history names the scan. It should also say whether the machine changed (version or setting), the detection content changed, or the access changed. That is the question in [26].
- **Missing:** the false alarm as its own kind next to accepted risk. Users treat them differently: one is a decision about risk, the other a fault of the product.
- **Missing:** a scope wider than one finding. "This detection on all machines with tag X" is the normal case [16][17][19].
- **Missing:** extending an exception without deleting it [18].

### Section 9, pages
- **Right:** the order of the dashboard, no green state for unscanned machines, filters in the URL, the chain of evidence on the finding page. The chain answers "which file did you see" [5]. I found no praise for such a chain in any other product, so it may set Provaset apart, but I also have no user voice that shows people will read it. Put the verdict and the fix above it.
- **Missing pages:** fixes (findings grouped by the update that resolves them), access, exceptions.
- **Missing on lists:** selection with bulk action, choice of columns, search across machines and CVE ids, "previous" and "next" inside the filtered list.
- **Missing on the finding page:** check again, owner, due date, note, ticket link.
- **Planned and of no use to a customer:** embedded test results and the codes T1, T2 and T3 on the detection page. I found nobody who asks for either. Two voices ask how a check works or where its logic is (Nessus 2020, Wiz 2025) [37][22], and conditions, quotes and "tested in a lab: yes or no" answer that. Keep the raw test results for reviewers.

### Section 10, review workspace
- No user of a scanner needs it. The owner does, for his own content. The contract already has it off by default. Also hide it from the navigation then, and give it no more design effort than the rest.

### Section 11, command line
- No user evidence. Backup and lost admin are plain operations.

### Section 12, API
- **Right:** an API from the start. Closing or limiting the API is a complaint about Nessus Professional (2025) [37], Wiz (2024) [22] and Qualys (2018) [41].
- **Missing in the list:** exceptions, reports, owner and note, check again, and one call for many items. The InsightVM thread shows users writing loops for 800 single calls [17].

### Section 13, reports, discovery, notifications
- **Right:** the frozen report that states scope, content age and unchecked machines; remediation plan by update; changes between two dates; schedule and mail; no claim of compliance.
- **Missing:** sections on and off, columns; closed findings with date, evidence and days open, with median and 90th percentile (Canva uses percentiles because an average hides old items [21]); one report per owner in one run; XLSX; the promise that an export has no silent limit and states its row count.
- **More than needed:** *Machine report* is *Technical detail* for one machine. Build one type with a scope, offered from the machine page. JSON as a report format has no voice behind it, but it costs almost nothing once the API exists.
- **Discovery, right:** compare with known machines. One voice asks for an automatic first scan of new machines (Nessus 2019) [37]. Because of host key approval that must end at "waiting for approval" here.
- **Notifications missing:** login failed or access reduced (separate from "not reachable"), exception about to end, scan window ended before all machines were done, and a daily summary instead of single messages.

### Section 14, quality bar
- **Right:** a speed limit with 50,000 findings.
- **Too gentle:** DefectDojo became slow with several users at once and with many closed findings [47]. Test with 10 users in parallel, 50,000 open and 500,000 closed findings, while a scan writes. SQLite has one writer, so this is a real question and not a formality.

## 8. Interface patterns: what helps here and what is fashion

| Pattern | Evidence | For Provaset |
| --- | --- | --- |
| **Stable left navigation, few entries** | Many modules with different rules are a Qualys complaint [41] | **Helps.** At most eight entries: Overview, Fixes, Findings, Machines, Scans, Reports, Detections, Settings. Access and Exceptions as tabs of Machines and Findings |
| **Filters as form fields, kept in the URL** | NN/g: filters must be easy to find, quick and powerful, active ones visible [54]. Query language as the only way is a complaint | **Helps.** No own query language |
| **Saved filters** | A Greenbone user had to repeat his filter for each report [20]. No other request found | **Helps, cheap,** because a filter is already a URL. Moderate evidence |
| **Bulk actions** | NN/g names acting on records as one of four table tasks [54]. Exceptions threads [17][19] | **Helps, needed.** "Select all 412 that match the filter" must be a separate, explicit choice, followed by a page that shows the count and the effect |
| **Side panel for details** | NN/g supports a panel that leaves the table visible [54]. GitLab shipped one as the default; some users kept preferring the full page and got a switch [55] | **Later or never.** The evidence chain needs width. A full page with "previous" and "next" gives the same flow and works without JavaScript |
| **Command palette** | GitHub planned to remove its palette for low use in July 2025, then paused after protest: a small, loyal group [56]. I found no study of its benefit | **Mostly fashion here.** A plain search box that jumps to a CVE or a machine does the main job. Revisit when there are daily users |
| **Density** | Wiz users complain about scrolling through repeats [22] | **Helps, but grouping helps more** than smaller rows. One good density. No switch |
| **Dark mode** | NN/g review of studies: light works better for most people, most clearly with small type; do not make dark the default, let people switch [57]. Requests exist for other network tools (search result only) | **Right as planned:** system setting plus switch. Dark as the default look of a "security tool" is fashion |
| **Keyboard use** | Accessibility duty. Single-letter shortcuts must be possible to switch off (WCAG 2.2, 2.1.4, level A) [58] | **Full keyboard access: needed. Letter shortcuts:** only "/" for search and next/previous at first, with a switch in the account page |
| **Widget dashboards** | Many reviewers ask for adjustable dashboards (InsightVM 2025, Tenable 2023, Wiz 2025) | **Need is real, the builder is not the answer yet.** One filter for the whole dashboard and saved filters shown as counters cover most of it at a fraction of the size |
| **Graph view** | Praised at Wiz for cloud relations [34], also reported as slow | **Fashion here.** The scanner has no relations between machines to draw |
| **One risk number** | Praised by several InsightVM users [31], called inconsistent by one [32] | **Not now.** A fixed order that explains itself ("known exploited, exposed, 14 machines") is easier to defend. This goes against part of the evidence, so ask test customers |
| **Assistant chat** | Single wishes | **No.** Section 1 excludes models from the console, and the wishes are few |

## 9. Recommendations

Sizes: **small** is one or two packages, at most a new column, one page touched. **Medium** is new tables, service methods, a page or two, and their tests. **Large** is several packages or a foreign system to talk to.

### Now, before the data model is fixed

| # | What | Reason | Size |
| --- | --- | --- | --- |
| 1 | **Check again** on a finding, a machine and a selection. It queues a normal scan of that machine with the full content, never limited by a schedule window, and shows before and after on the finding page. Do not check only one detection: section 8 would then mark all others as "not checked" | Task 1. The scan of one machine over SSH took about a second in the lab with seven detections (LIMITS 7.4), so nothing smaller is needed yet | Small |
| 2 | **Access as a state with history.** Per machine and scan: full, reduced, failed, with the cause and the facts lost since the last good scan. An Access page grouped by cause, two events, repeat for many | Task 2. Users of four products ask for the overview or the message | Medium |
| 3 | **Fixes page.** Group open findings by package and first version that fixes all of them on that distribution, with machines, number of findings closed, known exploited yes or no. Take it from the matched row | Tasks 3 and 5. The logic is needed for the remediation report anyway | Medium |
| 4 | **Work fields.** Owner as a team or person, inherited from the machine or its tag; due date; note; ticket link; state "reported fixed, waiting for a check". That state never closes a finding, only a scan does | Task 3 | Medium |
| 5 | **Exceptions, complete.** Kinds "accepted risk" and "false alarm"; scope one finding, or one detection on a tag, or on all machines; extend with a new reason; list with "ends soon" and "ended"; count shown everywhere. A false alarm is opened again when the detection changes. Offer a file with the evidence the user can inspect and send himself, no automatic sending | Task 4 | Medium |
| 6 | **Bulk selection** as one shared component for findings, machines, exceptions | Without it 4 and 5 are unusable beyond 50 machines | Medium |
| 7 | **Cause of change and flow numbers.** Each history event names machine, content, access or person as cause. `daily_stats` gets opened, closed, reopened, machines checked. Trend charts always show the checked machines next to the findings | Tasks 6 and 7. Data that is not recorded from the first day is hard to rebuild | Small |
| 8 | **Export rules.** No silent limit, streamed, row count stated, one line per row with line breaks replaced, choice of columns | [43][44] | Small |
| 9 | **Harder speed test** as in section 14 above | [47] | Small |

### Next

| # | What | Reason | Size |
| --- | --- | --- | --- |
| 10 | Report options: sections, columns, one file per owner, and a logo (the logo is my addition, no voice asked for it); merge Machine report into Technical detail | 5.1 | Medium |
| 11 | Closed findings report with date, old and new value, days open, median and 90th percentile | Task 6 | Small, after 7 |
| 12 | XLSX, written with the Go standard library | Named directly in reviews of Nessus and Tenable. CSV covers part of it | Small |
| 13 | Schedules: several weekdays, monthly, latest start time, message when machines were left over; drop `hourly` | Task 8 | Small |
| 14 | Saved filters, shown as counters on the dashboard, and one filter for the whole dashboard | Section 8 | Small |
| 15 | Search box for machine and CVE, previous and next in a filtered list | Section 8 | Small |
| 16 | Due date rules: defaults an admin can edit, by known exploited, priority and "reachable from the internet". Do not build in the old two-week rule: CISA revoked BOD 22-01 on 10 June 2026 and now uses exposure, known exploitation, automation and impact [59] | Task 3. The day values of the new table I saw only in a secondary source [60] | Small for the rule, medium with new content data |
| 17 | API for exceptions, notes, owner, check again, with many items per call | [17] | Small |
| 18 | Daily summary message, and the events "exception ends soon" and "window ended early" | 5.3 | Small |
| 19 | Return to the same page after signing in, form content kept | [41], single voice | Small |
| 20 | Rebuilt machine: keep the history or start new | [49][50] | Small |

### Later

| # | What | Reason | Size |
| --- | --- | --- | --- |
| 21 | Jira and ServiceNow. One ticket per fix and owner, machines attached as a file, closed by a scan, no duplicates. Until then ticket link, signed webhook and API | Demand is strong, half-built connectors anger people [51][52] | Large |
| 22 | EPSS as an extra column and sort key, never as the verdict | Common in open tools, no first-hand request found. FIRST asks for attribution and names no licence [61], so clear it with counsel | Medium |
| 23 | Viewers limited to a tag | [15], weak evidence so far | Medium |
| 24 | Side panel, command palette | Section 8 | Medium |
| 25 | Discovery on a schedule with "new machine" event | Single voice | Small |

### Not

Own query language, widget builder, graph view, dark by default, density switch, assistant chat, native mobile app, own risk score. Reasons in section 8. The widget builder and the risk score have real demand behind them, so they are decisions about cost and not facts about need.

## 10. Where this touches the types that are being written

While I wrote this, another agent began `internal/console/core`. I read it as it stood (not committed, may change). It follows the contract, so it has the same gaps:

| File | As it stands | Needed for |
| --- | --- | --- |
| `finding.go`, `Finding` | Has `Package` and `FixedVersion`, so grouping by fix is possible. No owner, due date, note, ticket link or work state | 3, 4 |
| `finding.go`, groups | `ByDetection` and `ByMachine` only | 3: add a group by package and fixed version |
| `finding.go`, `FindingEvent` | Keeps the state before and after, which is the proof of a fix. No cause and no content version in the event | 7, 11 |
| `exception.go` | One finding per exception, no change of the end date, no kind. `List` exists as a service, but the contract has no page for it | 5 |
| `machine.go`, `Machine` | `LastError` for a failed scan. Nothing for "logged in, but reads less than before". No owner, environment or exposure | 2, 4, 16 |
| `scan.go`, `ScanTarget` | Only a number of unknown facts. The names of the lost facts are in the stored report, which is deleted after the retention time | 2 |
| `schedule.go`, `Cadence` | One weekday, no month, no latest start time | 13 |
| `dashboard.go`, `DailyStat` | Stock per verdict and priority. No opened, closed, reopened and no number of checked machines | 7 |

Starting a scan already takes a list of machines and tags, so "check again" (1) needs little more than a button and the view of before and after. I found no method that changes several findings, machines or exceptions in one call (6).

## 11. What I could not verify

- Whether Provaset users will read the chain of evidence. I found no review of another product that speaks about something similar.
- What Tenable, Reddit and G2 users write in their own places. See section 2.
- What users like about Defender's interface. I found complaints only.
- That the current versions of the named products still have the gaps. Several threads are years old. The dates are given. Do not use any of this in marketing without a new check.
- The day values of the CISA table. The official page shows them as a picture.
- How well "group by update" works for one distribution package with several fixed versions. That needs a try with real data.

## 12. Sources

F first hand, R review site, V vendor or consultant, S study, O official.

1. F, 2018: https://forum.greenbone.net/t/how-to-re-scan-for-a-single-vulnerability-on-a-single-server-after-fixing-the-vulnerabillity/433
2. F, 2021 to 2023: https://discuss.rapid7.com/t/how-to-initiate-a-force-manual-scan-of-a-single-asset-from-asset-after-fixing-the-vulnerabilities-on-the-asset/4000
3. F, 2023: https://discuss.rapid7.com/t/can-i-force-rescan-an-endpoint-after-vuln-removal/24466
4. F, October 2025 to March 2026: https://discuss.rapid7.com/t/rescan-and-investigate-not-returning-accurate-status/55234
5. F, June and July 2025: https://techcommunity.microsoft.com/discussions/microsoftthreatprotection/tvm-still-showing-outdated-vulnerabilities-despite-applications-being-up-to-date/4427813
6. F, February 2026: https://learn.microsoft.com/en-us/answers/questions/5763634/defender-vulnerability-management-still-shows-open
7. S, 2020, 53 interviews, Alomar and others, SOUPS: https://blues.cs.berkeley.edu/wp-content/uploads/2020/08/soups2020-final158.pdf (relevant passages read in the original. It covers penetration tests and bug bounties more than scanners)
8. F, 2021 and 2022: https://discuss.rapid7.com/t/insightvm-suddenly-more-authentication-failures-resulting-in-losing-sight-on-quite-a-number-of-vulnerabilities/4333
9. F, 2023: https://discuss.rapid7.com/t/insightvm-assets-missing-authentication-report/28372
10. F, 2022: https://forum.greenbone.net/t/filter-scan-results-by-failed-authenticated-scans/12002
11. F, 2024: https://forum.greenbone.net/t/auth-column-in-the-reports-hosts-table/16867
12. S, 2022, healthcare, abstract only: https://arxiv.org/abs/2202.09016
13. F, September 2025: https://discuss.rapid7.com/t/feature-request-idea-remediation-projects/54936
14. R, 2019 to 2026: https://www.peerspot.com/questions/what-needs-improvement-with-tenable-io-vulnerability-management
15. F, December 2023, GitHub's security team: https://blog.github.com/security/application-security/scaling-vulnerability-management-across-thousands-of-services-and-more-than-150-million-findings/
16. F, November 2024 to August 2026: https://github.com/wazuh/wazuh/issues/26819
17. F, 2020 to 2022: https://discuss.rapid7.com/t/is-there-a-way-to-bulk-exclude-multiple-vulnerabilities-using-the-api/1629
18. F, 2024 and 2025: https://discuss.rapid7.com/t/extend-expires-on-date-on-a-vulnerability-exception/31502
19. F, 2024: https://discuss.rapid7.com/t/shortcoming-inability-to-bulk-exclude-accept-risk-for-vuln-on-defined-port/35138
20. F, 2023 and 2024: https://forum.greenbone.net/t/whitelisting-issue-s/15759
21. F, May 2024, Canva: https://www.canva.dev/blog/engineering/endpoint-vulnerability-management-at-scale/
22. R, 2022 to 2026: https://www.peerspot.com/questions/what-needs-improvement-with-wiz
23. S, search summaries of publications, not read in full: https://www.cyentia.com/publication/prioritization-to-prediction-vol-8/ and https://www.cyentia.com/publication/the-fast-and-the-frivolous/
24. F, 2023 to December 2025: https://discuss.rapid7.com/t/closed-vulnerabilities-report/20449
25. F, August 2026: https://discuss.rapid7.com/t/monthly-vulnerability-count/57392
26. F, 2022: https://discuss.rapid7.com/t/is-insightvm-automatically-applying-new-vulnerabilities-in-feed-to-previously-scanned-assets-even-when-not-recently-scanned/10814
27. F, January 2026: https://discuss.rapid7.com/t/top-25-remediations-report/57042
28. F, 2023: https://discuss.rapid7.com/t/no-vulnerabilties-after-scan-completed/24638
29. F, 2020 to 2022: https://discuss.rapid7.com/t/scanning-on-two-specific-days-in-a-week/2678
30. F, 2022: https://discuss.rapid7.com/t/run-network-discovery-scan-from-6pm-to-7am-daily/10647
31. R, 2024 and 2025: https://www.peerspot.com/products/rapid7-insightvm-pros-and-cons
32. R, 2025 and 2026: https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-iytoknlkgcesm
33. R, June and July 2026: https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-qloepwmq4lybe
34. R, 2026: https://www.peerspot.com/products/wiz-pros-and-cons
35. R, search snippet only, page refused: https://www.capterra.com/p/201787/runZero/reviews
36. R, search snippet only, page refused: https://www.g2.com/products/intruder/reviews
37. R, 2018 to 2025: https://www.peerspot.com/questions/what-needs-improvement-with-tenable-nessus
38. R, 2023 to 2026: https://www.peerspot.com/questions/what-needs-improvement-with-microsoft-defender-vulnerability-management
39. O, search snippet: https://www.sec.gov/Archives/edgar/data/1660280/000166028025000013/a2072025ex991.htm
40. R, 2018 to 2024: https://www.peerspot.com/questions/what-needs-improvement-with-tenable-sc
41. R, 2018 to January 2026: https://www.peerspot.com/questions/what-needs-improvement-with-qualys-vmdr
42. R, 2018 to February 2026: https://www.peerspot.com/questions/what-needs-improvement-with-rapid7-insightvm
43. F, May 2025: https://groups.google.com/g/wazuh/c/V0BixVtYhIY
44. F, 2023: https://github.com/wazuh/wazuh/discussions/17288
45. F, 2023: https://groups.google.com/g/wazuh/c/-pnUHR0yo48
46. F, September 2025: https://forum.greenbone.net/t/how-to-mark-vulnerability-as-false-positive/21797
47. F, July to September 2025: https://github.com/DefectDojo/django-DefectDojo/issues/12872
48. F, 2024 and 2025: https://github.com/DefectDojo/django-DefectDojo/issues/10313
49. F, 2024: https://discuss.rapid7.com/t/insightagents-assets-repopulating-exceeding-license-coverage/40103
50. F, January 2026: https://discuss.rapid7.com/t/community-wishes-and-hopes/33900/8
51. F, 2024 and 2025: https://discuss.rapid7.com/t/poll-insightvm-remediation-project-servicenow-ticketing-integration/42820
52. F, 2024: https://discuss.rapid7.com/t/insightvm-servicenow-ticketing-integration-vulnerable-assets-attachment/43598
53. F, July 2026: https://github.com/wazuh/wazuh/issues/37485
54. S, April 2022, Nielsen Norman Group: https://www.nngroup.com/articles/data-tables/
55. F, 2025: https://gitlab.com/gitlab-org/gitlab/-/issues/536620
56. O, July 2025: https://blog.github.com/changelog/2025-07-15-upcoming-deprecation-of-github-command-palette-feature-preview/ (the "low use" reason comes from a search summary of the first version)
57. S, February 2020, Nielsen Norman Group: https://www.nngroup.com/articles/dark-mode/
58. O: https://www.w3.org/WAI/WCAG22/Understanding/character-key-shortcuts.html
59. O, June 2026: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk
60. V, 2026: https://truvocyber.com/blog/cisa-bod-26-04-remediation-timelines
61. O: https://www.first.org/epss/faq
