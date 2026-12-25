"""The timeline: one entry for each event a person would tell somebody, in groups by day, with lanes for the last 7 days."""
from ui import *
LANES = [("Scans", "scans", "k1", "k1", [(0, 7.3, 2), (0, 5.2, 7), (1, 2, 7), (2, 2, 7), (2, 14.1, 2), (3, 2, 7), (4, 2, 7), (5, 2, 7), (6, 2, 7)]), ("Findings", "v-exposed", "x", "x", [(0, 5.2, 5), (1, 16.3, 3), (2, 2, 6), (3, 2, 4), (6, 2, 7)]), ("Attackers", "flag-on", "xs", "x", [(4, 9, 5)]), ("People", "user", "k2", "k2", [(1, 15, 3), (1, 16.5, 3), (2, 10.3, 5), (3, 11, 4), (4, 9.7, 4), (5, 14, 3), (6, 13, 3)]),
         ("Access", "no-read", "u", "u", [(0, 5.2, 3), (1, 2, 4), (2, 2, 3), (3, 16, 3), (5, 2, 3)]), ("Content", "detections", "k3", "k3", [(1, 13.5, 5), (4, 13.5, 4)]), ("Reports", "reports", "", "a", [(0, 6, 4), (4, 11, 4)])]
CNT = {"Scans": 9, "Findings": 14, "Attackers": 1, "People": 21, "Access": 8, "Content": 2, "Reports": 2}
def lanes():
    o = ""
    for n, ic, tn, c, pts in LANES:
        dots = "".join(f'<circle class="l-{c}" cx="{100*((6-dd)*24+h)/(7*24):.2f}%" cy="17" r="{r+1.5}"/>' for dd, h, r in pts)
        grid = "".join(f'<line class="gl" x1="{100*i/7:.2f}%" x2="{100*i/7:.2f}%" y1="0" y2="34"/>' for i in range(1, 7))
        o += f'<li><span class="nm">{tile(ic, tn)}<span>{n}</span></span><svg class="lanes" height="34" width="100%" role="img" aria-label="{n}: {CNT[n]} events in 7 days"><rect class="today" x="{600/7:.2f}%" width="{100/7:.2f}%" height="34"/>{grid}{dots}</svg><b>{CNT[n]}</b></li>'
    ax = "".join(f'<span>{"today" if k == 0 else (TODAY - dt.timedelta(days=k)).strftime("%a ") + str((TODAY - dt.timedelta(days=k)).day)}</span>' for k in range(6, -1, -1))
    return f'<ul class="laner">{o}<li class="ax" aria-hidden="true"><span></span><span>{ax}</span><span></span></li></ul>'
def ev(t, ic, tn, title, text, chips="", end=""): return f'<li><time>{t}</time>{tile(ic, tn)}<div class="ev-c"><p class="ev-t">{title}</p>{f"<p class={chr(34)}ev-p{chr(34)}>{text}</p>" if text else ""}{f"<div class={chr(34)}ev-m{chr(34)}>{chips}</div>" if chips else ""}</div></li>'
def page(w=W41, **kw):
    f = lambda t, rows: f'<section><h3>{t}</h3>' + "".join(f'<label class="check"><input type="checkbox" name="k"{" checked" if c else ""}>{icon(i) if i else ""}<span>{n}</span><span class="n">{k}</span></label>' for i, n, k, c in rows) + "</section>"
    facet = f'''<details class="filterbox" open><summary>{icon("filter")}Filters{icon("chevron")}</summary><form class="facet pane"><div class="pane-b sp">{f("What", [(ic, n, CNT[n], True) for n, ic, _, _, _ in LANES])}{f("Kind of scan", [("terminal", "SSH", 7, True), ("globe", "Web", 1, True), ("key", "Access check", 1, True), ("aim", "Discovery", 0, True)])}{f("Team", [("", "Platform", 19, True), ("", "Web", 11, True), ("", "Data", 9, True), ("", "Payments", 8, True), ("", "Workplace", 6, True), ("", "No owner", 4, True)])}<section><div class="f"><label for="am">Machine or person</label><input id="am" name="q" type="search" placeholder="web-01, k.brandt"></div></section></div></form></details>'''
    B = lambda p, l: f'<span class="ev-bar">{bar(p, cls="fat", h=10, label=l)}</span>'
    d0 = "".join([ev("06:00", "reports", "", 'Executive report of December is <a href="report-executive.html">ready</a>', "2 pages, sent to 3 people by mail"),
        ev("05:12", "scans", "k1", 'All machines: <a href="logs.html">35 checked, 6 not</a>', "1 finding came back, 1 closed, 0 new. 9 minutes", B([("g", 35, "checked"), ("u", 6, "not checked")], "") + chip("10 logs with a problem", "log", "u", "logs.html")),
        ev("05:12", "again", "x", '<a href="finding-openssh.html">web-01 is exposed again</a>', "openssh went back from 0.10 to 0.7. An old image was started", exploit("code") + chip("t.reyes", "user")),
        ev("05:12", "v-resolved", "g", "web-03 is proven repaired", "The scan has read openssh 1:8.9p1-3ubuntu0.13. t.reyes reported it on 22 December"),
        ev("02:04", "no-read", "u", "build-runner-07 does not answer any more", "Connection refused on port 22. Its findings stay open", chip("Open the log", "log", "", "log.html"))])
    d1 = "".join([ev("16:31", "comment", "k2", 'j.hale wrote on <a href="finding.html">glibc on payments-ledger-reconciliation-worker-03</a>', "\u201cGood. Please look at the sshd finding on it at the same time, it is due one day earlier.\u201d"),
        ev("15:20", "team", "k2", "m.okafor gave 8 findings an owner", "All on machines with the tag office, now Workplace", chip("Show the 8", "findings", "", "findings-owner.html")),
        ev("13:30", "detections", "k3", "Content 42 is active", "2 detections changed, 0 findings opened by it, threat data of the day"),
        ev("02:00", "no-read", "u", 'print-gw-01 is read <a href="log.html">less well than before</a>', "The settings of cups-browsed are closed to the account since tonight")])
    d3 = "".join([ev("09:00", "flag-on", "xs", 'Attackers use a flaw that is open here: <a href="cve.html">CVE-2021-3156</a>', "Our report names it since today. 2 machines are exposed, nobody works on them", exploit("used") + chip("legacy-billing-01", "machine") + chip("legacy-billing-02", "machine"))])
    body = f'''<div class="head"><div><h1>Activity</h1><p class="lede">57 events in 7 days. An event is what you would tell a colleague: one scan is one line, with its numbers.</p></div><div class="actions">{btn("Export", "download")}{btn("Save as a view", "pin")}</div></div>
{pane("The last 7 days", lanes(), "activity", "", "A dot is an event, a large dot touches many machines", '<nav class="segs" aria-label="Period"><a href="#">Today</a><a href="#" aria-current="true">7 days</a><a href="#">30 days</a></nav>')}
<div class="groupbar"><div><span class="lbl">Group by</span><nav class="segs" aria-label="Group by"><a href="#" aria-current="true">{icon("calendar")}Day</a><a href="#">{icon("scans")}Scan</a><a href="#">{icon("machine")}Machine</a><a href="#">{icon("user")}Person</a><a href="#">{icon("team")}Team</a></nav></div><div class="chips">{chip("Only problems <b>11</b>", "alert", "u", "#")}{chip("Only what concerns me <b>3</b>", "bell", "", "#")}</div></div>
<div class="actl">{facet}<div><div class="day-h"><h2>Today</h2><span>Friday, 25 December. 1 came back, 1 repaired, 1 machine lost</span></div><ol class="feed">{d0}</ol><div class="day-h"><h2>Yesterday</h2><span>Thursday, 24 December. 12 events, the 4 that matter most</span></div><ol class="feed">{d1}</ol><div class="day-h"><h2>Monday</h2><span>21 December</span></div><ol class="feed">{d3}</ol></div></div>'''
    return shell("Activity", "Activity", body, w=w, **kw)
def build(): write("activity.html", page())
if __name__ == "__main__": build()
