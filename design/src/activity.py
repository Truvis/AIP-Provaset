"""One time line of what happened: scans, access, findings, content, attackers,
reports, people, discovery. A scan that opens 1,200 findings is one entry.
audiences.md, section 2.5."""
from kit import *
from findings import fhref, chref
from machines import FULL, first, mhref, events, own
from fixes import taskhref
KIND = [("scans", "Scans"), ("findings", "Findings"), ("access", "Access and host keys"), ("people", "People"), ("attackers", "Attackers"), ("content", "Content"), ("reports", "Reports"), ("discovery", "Discovery")]
ICON = {"scans": "scans", "findings": "v-exposed", "access": "key", "people": "user", "attackers": "flag", "content": "detections", "reports": "reports", "discovery": "search"}
def told(w):
    """The events of three days: day, time, kind, icon, tone, title, line below, what is at the end."""
    big = w.n > 100; l = w.finding("CVE-2023-4911", "payments-ledger"); a = w.accepted[0]; back = next((h[1] for i, c, t, s, x, h in w.news if "came back" in t), None); no, was = len(w.no), w.days["unchecked"][-2]; m1 = next(m for m in w.ms if first(m) == "print-gw-01"); hk = [m for m in w.ms if m["fail"] and m["fail"]["cause"] == "hostkey"]; ch = lambda t, i="", c="": chip(t, i, c)
    t9 = next((t for t in w.tasks if t["state"] == "wait"), None); cl = 3 if big else 1; o1 = lambda n: once(w, n)
    return [("Today", "Friday, 25 December", [
      ("07:36", "scans", "scans", "a", 'J. Hale started <a href="scan-running.html">a scan of all machines</a>', "It runs now", ch("Running", "wait")),
      ("07:25", "discovery", "search", "", f'J. Hale searched <a href="{o1("discovery-result.html")}">10.20.1.0/24</a> for machines', "12 addresses answered", ch("3 new to the list")),
      ("07:12", "people", "comment", "a", f'S. Brandt wrote about <a href="{fhref(w, l)}">glibc on {short(l["m"])}</a>', "db-replica-01 has it too and is late. I take it into the window on Sunday", ""),
      ("06:50", "people", "check", "", f'J. Hale reported <a href="{taskhref(w, t9)}">{t9["pkg"]} on {pl(t9["n"], "machine")}</a> as installed', "A scan has to prove it", ch(f'{t9["proven"]} of {t9["n"]} proven')),
      ("06:00", "reports", "reports", "", f'<a href="{o1("report.html")}">Management report, December</a> is ready', "Made by the monthly plan. A link went to three people", '<span class="filet">PDF</span>'),
      ("05:12", "scans", "scans", "", f'Nightly scan: {w.read} checked, {no} not. <a href="scan-done.html">Open the scan</a>', "12 minutes, content 42", (ch("1 came back", "v-exposed", "used") if big else "") + ch(f"{cl} closed", "check", "done") + ch(f"{no - was} more not checked", "no-read", "late")),
      ("05:12", "findings", "v-exposed", "x", f'openssh came back on <a href="{fhref(w, back)}">{back["m"]["name"]}</a>', "An older package was installed again. CVE-2024-6387", ch("1 exposed", "v-exposed", "used")) if back else None]),
     ("Yesterday", "Thursday, 24 December", [
      ("18:20", "people", "comment", "a", f'T. Nakamura wrote about <a href="{fhref(w, l)}">glibc on {short(l["m"])}</a>', "The image build is fixed. I replace the worker on Monday at 20:00", ""),
      ("15:02", "people", "work", "", "T. Nakamura set the task for glibc to In progress", "", ""),
      ("14:05", "content", "detections", "", 'Content 42 is in use. <a href="content.html">What changed</a>', "Signed at 13:30 UTC, valid until 7 January. It opened nothing here", ch("2 detections new")),
      ("09:40", "people", "user", "", f'J. Hale set the owner of {40 if big else 4} findings to Payments', "One change by hand", ""),
      ("05:12", "access", "no-read", "u", f'<a href="{mhref(w, m1, "log")}">print-gw-01</a> is read less well: settings of cups-browsed', "Permission denied since this night", btn("Repair", mhref(w, m1, "access"), "s")),
      ("05:12", "access", "no-read", "u", f'build-runner-07 {"and 10 more do" if big else "does"} not answer', "Nothing answers on port 22", btn("Look", "access.html", "s"))]),
     ("Wednesday", "23 December", [
      ("17:48", "attackers", "flag", "", "The CISA list was renewed", "Two new entries. Content 42 has both, and neither is open here", ch("No match", "check")),
      ("05:12", "scans", "scans", "", f'Nightly scan: {w.days["machines"][-3] - w.days["unchecked"][-3]} checked, {w.days["unchecked"][-3]} not', "Content 41", ch("2 closed", "check", "done"))]),
     ("Tuesday", "22 December", [
      ("14:20", "access", "key", "", f'{pl(6 if big else 1, "new machine shows its", "new machines show their")} host key', "A person has to compare it", btn("Host keys", "host-keys.html", "s")),
      ("09:31", "people", "lock", "", "M. Okafor compared and approved the host key of monitor-01", "", "")]),
     (f"{w.closed[0]['end']:%A}" if w.closed[0]["end"] != TODAY else "Monday", "21 December", [
      ("05:12", "findings", "v-resolved", "d", f'<a href="{fhref(w, w.closed[0])}">openssh on {short(w.closed[0]["m"])}</a> is repaired', "Fixed version read by the nightly scan", ch("1 closed", "check", "done"))])]
def counts(w): return {"scans": 31, "findings": 61, "access": 24, "people": 43, "attackers": 2, "content": 4, "reports": 5, "discovery": 2} if w.n > 100 else {"scans": 26, "findings": 14, "access": 9, "people": 21, "attackers": 2, "content": 4, "reports": 5, "discovery": 2}
def side(w, on=""):
    c = counts(w); big = w.n > 100; F = lambda t, items: f'<section><h2>{t}</h2><ul>' + "".join(f'<li><a href="{h}" class="{cl}"{" aria-current=" + Q + "true" + Q if on == x else ""}>{ic(i)}<span>{x}</span><span class="num">{n}</span></a></li>' for i, x, n, h, cl in items) + "</ul></section>"
    return f'<details class="filterbox"><summary>{ic("filter")}Filters</summary><div class="facets">{F("Kind", [(ICON[k] if k != "findings" else "findings", t, c[k], "activity.html", "") for k, t in KIND])}{F("Kind of scan", [("terminal", "SSH", c["scans"] - 9, "activity.html", ""), ("globe", "Web", 1, "activity.html", ""), ("key", "Access check", 6, "activity.html", ""), ("box", "Offline", 2, "activity.html", "")])}{F("Only", [("alert", "Problems", 19 if big else 9, once(w, "activity-problems.html"), "u"), ("inbox", "What concerns me", 6, "for-me.html", "")])}{F("Who", [("user", "T. Nakamura", 14, "activity.html", ""), ("user", "J. Hale", 11, "activity.html", ""), ("user", "M. Okafor", 6, "activity.html", ""), ("user", "S. Brandt", 5, "activity.html", "")])}</div></details>'
def heat(w):
    """14 days, one row for each kind. A deeper colour means more events, an amber line that somebody should look."""
    c = counts(w); days = [TODAY - dt.timedelta(days=13 - i) for i in range(14)]; W = {"scans": [2, 3, 3, 3, 1, 1, 3, 3, 1, 1, 3, 3, 3, 2], "findings": [3, 5, 2, 2, 4, 9, 3, 2, 2, 8, 3, 2, 7, 9], "access": [0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 4, 7, 9], "people": [3, 5, 6, 2, 0, 0, 3, 4, 3, 1, 0, 3, 7, 6], "attackers": [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0], "content": [1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0], "reports": [0, 1, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1], "discovery": [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]}
    o = '<div class="hr hh"><span></span>' + "".join(f"<span>{d.day}</span>" for d in days) + "</div>"; tab = []
    for k, t in KIND:
        s = sum(W[k]) or 1; v = [round(x * c[k] / s) if c[k] > 6 else x for x in W[k]]; v[-1] += c[k] - sum(v) if v[-1] + c[k] - sum(v) >= 0 else 0; tp = max(v)
        o += f'<div class="hr"><span>{t.partition(" and")[0]}</span>' + "".join(f'<i class="{f"h{min(4, 1 + 3 * x // max(tp, 4))}" if x else ""}{" bad" if k == "access" and x > 2 else ""}" data-tip="{t}, {date(d)}|{pl(x, "event")}"></i>' for x, d in zip(v, days)) + "</div>"; tab.append((t, *[str(x) if x else '<span class="zero">0</span>' for x in v]))
    return f'<div class="heat" role="img" aria-label="Events of the last 14 days by kind. Access has the most on the last three days">{o}</div>' + as_table([("Kind", "")] + [(str(d.day), "r") for d in days], tab)
GB = [("Day", "activity.html", "calendar"), ("Machine", "activity-machine.html", "machines"), ("Scan", "activity.html", "scans"), ("Person", "activity-person.html", "user"), ("Kind", "activity.html", "list")]
def frame2(w, name, title, cur, lines, h1="Activity", sub="", toks="", on=""):
    n = sum(counts(w).values()); gb = '<div class="gbar"><span class="lab">Group by</span>' + seg([(t, h if t != "Person" else once(w, h), i, t == cur) for t, h, i in GB], "Group by", True) + f'<details class="menu"><summary class="btn s">{ic("download")}Export</summary><div class="pop"><p>{n} events, as filtered.</p>{"".join(f"<a href={Q}actions.html#export{Q}>{ic("file")}{k}</a>" for k in ("CSV", "XLSX", "JSON"))}</div></details>' + "</div>"
    top = panel("Problems with access grew in the last three days", "activity", heat(w), end='<span class="q sm">12 to 25 December, one square is one day</span>') if not toks and cur != "Machine" else ""
    f = fbar(name, "Machine, person, text", [("days", "Period", ["Last 14 days", "Last 24 hours", "Last 7 days", "Last 30 days", "Last 92 days"], ""), ("owner", "Owner", ["Anyone"] + [own(k) for k in w.owners], ""), ("tag", "Tag", ["Any"] + sorted({m["tag"] for m in w.ms}), "")])
    page(w, name, title, head(h1, sub or f"{n} events in 14 days. A scan that changes a hundred findings is one of them.", act("Save this view", "save-view", "", "pin")) + f'<div class="with-side">{side(w, on)}<div>{f}{toks}{top}{"<div class=gap2></div>".replace("gap2", Q + "gap2" + Q) if top else ""}{gb}<section class="p">{lines}<div class="pager"><span class="q">The time line is for the people who work here. It does not say that it is complete: the audit log does.</span><a class="btn s" href="activity.html" rel="next">Earlier events</a></div></section></div></div>', "activity")
def day_list(ds): return "".join(f'<h2 class="day-h">{a}<span>{b}</span></h2>{when_list([(t, i, c, h, s, x) for t, k, i, c, h, s, x in filter(None, es)])}' for a, b, es in ds)
def build(w):
    ds = told(w); frame2(w, "activity.html", "Activity", "Day", day_list(ds))
    names_ = [n for n in FULL if any(first(m) == n for m in w.ms)]; o = ""
    for i, n in enumerate(names_):
        m = next(x for x in w.ms if first(x) == n); ev = events(w, m); o += f'<details class="grp lg"{" open" if i < 3 else ""}><summary>{ic("next")}<span class="gn">{short(m)}<small>{m["os"]}, {own(m["owner"])}</small></span><span class="gcs"><span class="gc">{len(ev)}<small>events</small></span><span class="gc{"" if any(x[2] == "u" for x in ev) else " z"}">{sum(x[2] == "u" for x in ev)}<small>problems</small></span></span></summary><div class="inn">{when_list([(a, i_, c, t, s, x) for a, i_, c, t, s, x in ev[:5]], "wide")}<div class="in-f"><a href="{mhref(w, m, "activity")}">All of this machine</a></div></div></details>'
    frame2(w, "activity-machine.html", "Activity by machine", "Machine", o + f'<p class="rest"><a href="activity-machine.html">{62 if w.n > 100 else 11} more machines</a> <span class="q">with an event in 14 days</span></p>')
    if w.key != "500": return
    P = [("T. Nakamura", "Contributor, Payments"), ("J. Hale", "Operator, Security"), ("M. Okafor", "Admin"), ("S. Brandt", "Operator, Data")]; o = ""
    for i, (p, r) in enumerate(P):
        ev = [(f"{a.replace('Yesterday', '24 Dec').replace('Wednesday', '23 Dec').replace('Tuesday', '22 Dec')}, {t}", ic_, c, h.replace(p + " ", "").capitalize() if not h.startswith("<") else h, s, x) for a, b, es in ds for t, k, ic_, c, h, s, x in filter(None, es) if h.startswith(p)]
        ev = [(a, b, c, t[0].upper() + t[1:], s, x) for a, b, c, t, s, x in [(a, b, c, h_.replace(p + " ", "", 1), s, x) for (a, b, c, _, s, x), h_ in zip(ev, [h for _, _, es in ds for _, _, _, _, h, _, _ in filter(None, es) if h.startswith(p)])]]
        o += f'<details class="grp lg" open><summary>{ic("next")}<span class="gn">{p}<small>{r}</small></span><span class="gcs"><span class="gc">{(14, 11, 6, 5)[i]}<small>events</small></span><span class="gc z">0<small>refused</small></span></span></summary><div class="inn">{when_list(ev, "wide")}</div></details>'
    frame2(w, "activity-person.html", "Activity by person", "Person", o)
    pr = [(a, b, [x for x in filter(None, es) if x[3] in ("u", "x") or x[1] == "scans" and "not" in x[4]]) for a, b, es in ds]
    frame2(w, "activity-problems.html", "Activity, problems", "Day", day_list([d for d in pr if d[2]]), sub="Nineteen events that somebody should look at.", toks=tokens(["Only problems"], "activity.html"), on="Problems")
    page(w, "activity-none.html", "Activity", head("Activity") + f'<div class="with-side">{side(w)}<div>{tokens(["Kind: Discovery", "Person: L. Costa"], "activity.html")}{empty("No event matches these filters", "L. Costa has searched no network in the last 14 days. An older search may be there: the time line goes back 92 days.", btn("Clear the filters", "activity.html", "main"), icon="activity")}</div></div>', "activity")
