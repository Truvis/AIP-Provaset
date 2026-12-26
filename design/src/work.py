"""Work: the board and the list. Both show the same tasks."""
from parts import *
COLS = [("todo", "", "To do", "Nobody works on it.", "list"), ("doing", "busy", "In progress", "Somebody has taken it.", "again"), ("wait", "wait", "Waiting for a check", "Reported as installed. A scan has to prove it.", "wait"), ("done", "ok", "Done in 14 days", "Set only by a scan that proved it on every machine.", "v-resolved")]
th = lambda t: f'task-{t["id"][2:]}.html'   # the page of a task
def title(t): return t.get("title") or f'Install {t["pkg"]} on {pl(t["n"], "machine")}'
def facts(t):
    c = chip("Used in attacks", "flag-on", "used") if t["used"] else chip("Exploit code public", "code") if t["code"] else ""
    return c + (chip(f'{pl((TODAY - t["due"]).days, "day")} late', "clock", "late") if t["late"] else chip(date(t["due"]), "calendar") if t["due"] else "")
def about(t):
    who = ", ".join(own(k) for k in list(t["teams"])[:2]) + (f' and {len(t["teams"]) - 2} more teams' if len(t["teams"]) > 2 else ""); return f'{t["os"]}, {who}. Closes {pl(len(t["fs"]), "finding")}{f", {t["exposed"]} exposed" if t["exposed"] else ", all by version" if all(f["v"] == "byver" for f in t["fs"]) else ""}'
def proven(t): return f'<div class="prov">{bar([("d", t["proven"], "Proven by a scan"), ("t", t["n"] - t["proven"], "Not proven yet")], "xs", "Machines") if t["proven"] else bar([])}<span>{t["proven"]} of {t["n"]} proven</span></div>'
def move(t):
    o = [x for x in COLS[:3] if x[0] != t["state"]]; return f'<details class="menu"><summary class="btn text s">Move to{ic("chevron")}</summary><div class="pop">{"".join(act(x[2], "move", "item").replace("btn item", "item") for x in o)}{act("Assign to somebody", "assign", "item").replace("btn item", "item")}{act("Cancel, with a reason", "cancel-task", "item").replace("btn item", "item")}<p>Done is set by a scan, never by hand.</p></div></details>'
def card(t):
    if t["state"] == "done": return f'<li class="card" id="{t["id"]}"><h3><a href="{th(t)}">{title(t)}</a></h3><p class="q">Proven on {longdate(t["day"])}, 05:12 UTC</p>{proven(t)}<div class="foot">{person(t["who"])}</div></li>'
    who = person(t["who"]) if t["who"] else f'<span class="who">{avatar(None)}{"No owner" if t["team"] == "" else "Nobody, " + t["team"] if t["team"] else "Nobody yet"}</span>'
    return f'<li class="card" id="{t["id"]}"><h3><a href="{th(t)}">{title(t)}</a></h3><p class="q">{about(t)}</p><div class="names">{facts(t)}</div>{proven(t) if t["state"] == "wait" else ""}<div class="foot">{who}{move(t)}</div></li>'
def order(ts): return sorted(ts, key=lambda t: (not t["used"], not t["late"], t["due"] or FAR))
def top(w, cur):
    op = [t for t in w.tasks if t["state"] != "done"]; mine = sum(t["who"] == "J. Hale" for t in op); nobody = sum(not t["who"] for t in op)
    pick = "".join(f'<label><input type="radio" name="whose" value="{v}"{" checked" if not i else ""}>{t}{f" {n}" if n is not None else ""}</label>' for i, (v, t, n) in enumerate((("all", "Everyone", None), ("me", "Mine", mine), ("none", "Nobody\u2019s", nobody))))
    sel = lambda n, l, os_: f'<label>{l}<select class="auto" name="{n}">{"".join(f"<option>{o}</option>" for o in os_)}</select></label>'
    return head("Work", f'One task is one update for a chosen set of machines. {len(op)} are open, {sum(t["late"] for t in op)} are late.', seg([("Board", "board.html", "work", cur == "Board"), ("List", "tasks.html", "list", cur == "List")], "Show as") + btn("Make tasks from updates", "task-new.html", "main", "plus")) + f'<form class="fbar" action="{"board" if cur == "Board" else "tasks"}.html"><fieldset class="seg s"><legend class="sr">Whose tasks</legend>{pick}</fieldset>{sel("team", "Team", ["Any team"] + [own(k) for k in w.owners])}{sel("attacks", "Attacks", ["Any", "Used in attacks", "Exploit code public"])}{sel("due", "Due", ["Any time", "Late", "In 7 days"])}<button class="btn s" type="submit">Apply</button></form>'
def board(w):
    o = ""
    for k, c, t, s, i in COLS:
        ts = [x for x in w.tasks if x["state"] == k]; ts = order(ts) if k != "done" else ts; show = ts[:3] if k == "done" else ts
        o += f'<section class="lane {c}" aria-labelledby="c-{k}"><header><h2 id="c-{k}">{ic(i)}{t} <span>{len(ts)}</span></h2><p>{s}</p></header><ul>{"".join(map(card, show))}</ul>{f"<p class={Q}rest{Q}><a href={Q}tasks.html#done{Q}>{len(ts) - 3} more</a></p>" if len(ts) > len(show) else ""}</section>'
    page(w, "board.html", "Work, board", top(w, "Board") + f'<div class="kan">{o}</div>', "work", "Tasks")
def tasks(w):
    ts = order([t for t in w.tasks if t["state"] != "done"]); dn = [t for t in w.tasks if t["state"] == "done"]
    st = lambda t: {"todo": "To do", "doing": "In progress", "wait": f'Waiting for a check<small>{t["proven"]} of {t["n"]} proven</small>'}[t["state"]]
    a = panel("Open", "work", table([("Task", ""), ("Attacks", ""), ("State", ""), ("Works on it", ""), ("Due", "nw")], [(f'<a class="host" href="{th(t)}">{title(t)}</a><small>{about(t)}</small>', attacks("used" if t["used"] else "code") if t["used"] or t["code"] else '<span class="q">No report found</span>', st(t), person(t["who"]) if t["who"] else f'<span class="who">{avatar(None)}Nobody yet</span>', due(t["due"])) for t in ts]), count=pl(len(ts), "task"))
    b = panel("Done in 14 days", "v-resolved", table([("Task", ""), ("Proven by the scan of", ""), ("Machines", "r"), ("Works on it", "")], [(f'<a class="host" href="{th(t)}">{title(t)}</a>', f'{longdate(t["day"])}, 05:12 UTC', f'{t["n"]}', person(t["who"])) for t in dn]), count=pl(len(dn), "task"), id="done")
    page(w, "tasks.html", "Work, list", top(w, "List") + f'<div class="fmain">{a}{b}</div>', "work", "Tasks")
def build(w):
    from fixes import taskhref
    board(w); tasks(w); [taskhref(w, t) for t in w.tasks]
