# Console: pages, look and the decisions behind them

Part of the console contract, next to `docs/CONSOLE.md`. Where the two disagree, this file wins, because it was written after the pages were drawn.

- `design/` holds the approved look: static pages for every page and state, `themes.css`, `app.css`, `app.js`, fonts, icons, `README.md` with tokens, components, markup and words, `PAGES.md` with the drawing of each address, and `BUILDING.md` with the way from a drawing to a page. Binding for the pages and, with `500/paper-*.html`, for the reports. The names, machines and people in it are invented. It is the second design. The first one, which version 1 was built from, stands in the history of git (`design/first`, until December 2026).
- Fonts: Instrument Sans and Spline Sans Mono, both SIL Open Font License 1.1, embedded with their licences and listed in `docs/THIRD_PARTY.md`. This replaces "System fonts" in CONSOLE.md section 9. Text in other scripts falls back to system fonts in the browser and to embedded Noto fonts in the PDF.

## Decisions

| # | Question | Decision |
| --- | --- | --- |
| U1 | Findings from feed data | The verdict stays what the engine says. A finding made from bundle rows is shown as **Exposed by version**, with its own mark, counted apart from **Exposed** everywhere: overview, lists, reports, notifications. The store keeps the origin of a finding (`detection` or `feed`) and who approved the batch. A single detection without a condition is plain "Exposed", because its author found that no setting matters. Notification "new exposed finding" covers `detection` findings, and `feed` findings only when they are known exploited |
| U2 | Accept risk or false alarm for a mixed selection | Not offered. An exception covers one finding, or one detection on a tag or on all machines. The page asks to filter to one detection first |
| U3 | Counting false alarms | Off the open list and counted on their own, apart from accepted risks. Never part of "closed" |
| U4 | Cadence | Every N hours, daily, several weekdays, monthly by day (1 to 28 or last) or by weekday ("first Sunday"), with time of day, IANA time zone and latest time to start another machine |
| U5 | Forms with several errors | `core.Error` carries a list of field errors. A form shows all of them at once |
| U6 | Progress of a scan | Per machine one state letter in scan order, the current step as a number and a word, seconds, and counts by result. The fields are those of `core.ScanProgress`. Asking for it does not count as activity of the session |
| U7 | CSV import | Columns `name,address,port,user,credential,tags,owner,importance,internet,system`. The preview shows every line. "Add 10 machines and leave 5 lines out" is an explicit choice and stores the good lines in one transaction |
| U8 | Changed host key | The approval takes the choice "keep the history" or "start a new machine", and a reason when nobody compared the fingerprint. An operator can store a comparison (match or no match) that the admin sees. A pasted fingerprint or a pasted list is compared by the server |
| U9 | Text of a half-written form after the session ended | Kept in the browser by `app.js` (`sessionStorage`, attribute `data-keep`), never a password, code, token or private key, and removed after the form was sent. The page promises it only when the script runs |
| U10 | A name in `provenance.reviewed_by` when the file changes later | A review counts for one sha256. A file that changed after its review is listed as "changed after review", and approving it again replaces the name. `provaforge release` refuses such a file when a review record says otherwise |
| U11 | Brand colour in reports | Section names and one line. Never bars, lines or marks of a chart, so that red always means exposed |
| U12 | Who sees the list of SSH keys | Operators read it (name, fingerprint, machines). Only admins change it. It stands under Settings |
| U13 | Due dates | `/settings/due-dates`, admin. Off until set, prefilled as in `docs/research/reporting.md` section 10.1 |
| U14 | Values | One-time password 48 hours. A message is given up after 24 hours. Audit log and scan reports 400 days, finished reports 400 days unless kept. Webhook headers `Provaset-Timestamp` and `Provaset-Signature`. A list query stops after 10 seconds with a message. Discovery makes 20 connection attempts per second by default, and texts about its duration are computed from the real rate |
| U15 | More addresses | Since design A those of settings stand in `docs/CONSOLE.md` section 9, and the old ones lead there. Version 1: `/findings/closed`, `/findings/save-filter`, `/host-keys`, `/credentials/{id}`, `/reports/plans`, `/reports/templates`, `/reports/brands/{id}`, `/settings/due-dates`, `/search`, `/reauth`, `/login/code` |
| U16 | Sentences in the chain of checks | "The ssh server is running and is set to start" is written for one detection in the samples. The detection format gets optional short texts per condition and mitigation (`met`, `not_met`), at most 120 characters, checked by lint. Without them the page shows the description and the values |
| U17 | Which package a finding names | When a row matches several installed packages, the page names the one that carries the flaw when the row lists `binaries`, else the source package. "openssh-client" for a flaw of the server confuses |
| U18 | Commands shown for the fix | Built from the package manager, the source package and the installed binary packages of that machine, quoted, never from content or free text. For a kernel of Debian and Ubuntu they name the installed package that brings new kernels (`linux-image-amd64`, `linux-image-generic`), because the next kernel has another package name, and without one the package to install. Provaset never runs them, and the page says so |

| U19 | Stop | A button "Stop" in the head of every page for operators, at every width, and none for others. `/stop` begins with the field for the reason, which has the focus: one word and Enter are enough. While everything is stopped a bar in the colour of what is not checked stands above every page, with who, when and why, and for operators the way to go on. All of it are links and forms. After the end the page of the scan that was cut off opens, with its button for the rest |

## Navigation

Overview. Fixes. Findings (All findings, Exceptions, Closed). Machines (All machines, Access, Discovery). Scans (All scans, Schedules). Reports (All reports, Planned, Templates). Detections (All detections, and Review when section 10 is switched on). Settings (Users, API tokens, SSH keys, Content, Notifications, Due dates, Audit log).
