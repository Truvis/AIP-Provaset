"""Pages that are drawn in a later step. A link to one of them must not lead
nowhere, so each says what will stand there and where the first version of it is."""
from parts import *
AREAS = {  # file: nav, title, what it answers, address in the console, contract, page of the first version, parts with an id
 "fixes.html": ("fixes", "Fixes", "Every update with the machines that need it, what it closes, and one task for each team.", "/fixes", "audiences.md 2.2 and 4.3", "fixes{}.html", []),
 "machines.html": ("machines", "Machines", "The list, the page of one machine with its findings, access, log and history, and the way to add machines.", "/machines", "audiences.md 2.2 and 3.8", "machines{}.html", []),
 "scans.html": ("scans", "Scans", "All scans, the schedule, and a scan while it runs.", "/scans", "audiences.md 3.8 and 3.9", "scans.html", [("log", "The log of a machine", "Steps, problems first, and all lines on request. The question \u201cwhy does this machine not have this CVE\u201d is answered on it.")]),
 "activity.html": ("activity", "Activity", "One time line of scans, access, findings, content, reports and people, in groups by day.", "/activity", "audiences.md 2.5", "settings-audit.html", [("for-me", "For me", "What was assigned to you, where somebody wrote your name, and what you watch.")]),
 "reports.html": ("reports", "Reports", "Ready reports, the basket, the builder with free choice of parts, and PDF, Word, PowerPoint, CSV and Markdown.", "/reports", "CONSOLE_NEXT.md N14", "reports.html", []),
 "detections.html": ("detections", "Detections", "What the content covers, the page of each CVE, quality, and the review.", "/detections, /cve/{id}", "audiences.md 1.7", "detections.html", []),
 "settings.html": ("settings", "Settings", "Account, look, people, teams, keys, content, due dates, notifications and the audit log.", "/settings", "CONSOLE_NEXT.md N2 and N9", "settings-users.html", []),
 "search.html": ("", "Search", "Machines, CVEs, packages, owners, tags, tickets, tasks and pages of the settings. A CVE without a finding leads to its page with the answer for each machine.", "/search?q=", "audiences.md 2.7", "search.html", []),
 "later-exceptions.html": ("findings", "Exceptions", "Accepted risks and false alarms, each with its reason, its person and its end.", "/exceptions", "CONSOLE.md", "exceptions.html", []),
 "later-closed.html": ("findings", "Closed findings", "What a scan has closed, with the version that was read.", "/findings/closed", "CONSOLE.md", "closed.html", []),
}
ACTIONS = [  # id, button, what the console does, who may, message afterwards
 ("installed", "I installed it", "The task goes to \u201cWaiting for a check\u201d. The next scan proves it, or the button Check again does.", "Contributor for the own team, operator, admin", "Reported as installed. The scan of tonight, 05:00 UTC, will prove it."),
 ("check-again", "Check again", "Starts a scan of these machines. Until it ends, the page says that it runs.", "Contributor for the own team, operator, admin", "1 machine is being checked. This takes less than a minute."),
 ("take", "Take it", "You work on it, and it goes to \u201cIn progress\u201d.", "Members of the team", "It is yours. In progress since now."),
 ("assign", "Assign", "Offers people and teams. The person finds it under For me.", "Contributor for the own team, operator, admin", "T. Nakamura works on it."),
 ("move", "Move to", "Offers To do, In progress and Waiting for a check. Done is not offered, because only a scan sets it.", "Contributor for the own team, operator, admin", "Moved to In progress."),
 ("make-task", "Make a task", "One update for the chosen machines. With several teams one task for each. A page first shows what will be made.", "Operator, admin", "3 tasks were made for 3 teams."),
 ("cancel-task", "Cancel, with a reason", "Ends a task without a proof. It is shown as cancelled and never as done.", "Operator, admin", "Cancelled. The findings stay open."),
 ("accept", "Accept the risk, false alarm", "A page asks for the reason and the end. The finding opens again when the end has come.", "Operator, admin", "Accepted until 31 January 2027. It no longer counts as open."),
 ("comment", "Comment", "Added to the discussion. It can only be added, and corrected for ten minutes.", "Everybody but the viewer", "Your comment is there. S. Brandt was told."),
 ("add-link", "Add a link", "Title, address with https, date, owner and handling label for a CVE, a product or a tag. The console never opens the address.", "Operator, admin", "The report is linked for this CVE."),
 ("brief", "Make a threat brief", "One or two pages about one CVE with your machines, frozen on the day.", "Operator, admin", "The brief is being made. It will stand under Reports."),
 ("ask", "Ask for a date, not this week", "Writes a comment that calls the team or the person who planned it.", "Everybody but the viewer", "Payments was asked for a date."),
 ("owners", "Name an owner", "Opens the machines without an owner, chosen and ready for a team.", "Operator, admin", "18 machines belong to Platform now."),
 ("access", "Repair the access", "Opens the access page at this cause, with the command for the machine.", "Operator, admin", ""),
 ("compare-key", "Compare the two keys", "Shows both fingerprints. Nothing is approved by one click.", "Operator compares, admin decides", ""), ("approve-key", "Approve", "Asks for the fingerprint first, or for the reason why nobody compared it.", "Operator, admin", ""),
 ("watch", "Watch", "You are told when something changes for this CVE.", "Everybody", "You watch CVE-2023-4911."), ("save-view", "Save this view", "Keeps group, filter, sort and columns under a name. Up to eight can be pinned.", "Everybody", "Saved and pinned."),
 ("export", "Export", "What the filter shows, as CSV.", "Everybody, a contributor for the own team", ""), ("calendar", "Calendar file", "A file with the time that you choose and the machines in its text.", "Everybody", ""), ("evidence", "Evidence as a file", "Facts, rule and verdict of this finding as JSON, for a ticket or a vendor.", "Everybody", ""), ("data", "Show as data", "The same as JSON in the page.", "Everybody", ""),
 ("sample", "Draw another sample", "Three closed findings by chance, with the number that chose them, so that the choice can be repeated.", "Auditor, admin", ""), ("scan", "Scan all machines", "A page names the number of machines and how long the last scan took.", "Operator, admin", "The scan of 500 machines has started."),
 ("look", "Save the look", "Theme, light or dark, and density are kept with the account, and the server writes them into the page.", "Everybody", "Saved."),
]
def build(w):
    for f, (nav, t, s, adr, con, old, parts_) in AREAS.items():
        o = old.format("-500" if w.key == "500" else ""); extra = "".join(panel(a, "log" if i == "log" else "inbox", f"<p>{b}</p>", "gap3", id=i) for i, a, b in parts_)
        page(w, f, t, head(t, s) + panel("Drawn in the next step", "wait", kv([("Address", f"<code>{adr}</code>"), ("Contract", f"<code>{con}</code>"), ("First version", f'<a href="../first/{o}">Open that page</a>')])) + extra, nav, dict((("later-exceptions.html", "Exceptions"), ("later-closed.html", "Closed"))).get(f, ""))
    li = "".join(f'<section class="p gap3" id="{i}"><header class="p-h"><h2>{e(b)}</h2></header><p>{d}</p>{kv([("Who may", who), ("Message", f"<q>{m}</q>" if m else "")])}</section>' for i, b, d, who, m in ACTIONS)
    page(w, "actions.html", "What the buttons do", head("What the buttons do", "In the console a button that changes something sends a form and comes back with a message. Here it leads to its description.") + flash("Example of a message: reported as installed. The scan of tonight, 05:00 UTC, will prove it.") + li, "")
