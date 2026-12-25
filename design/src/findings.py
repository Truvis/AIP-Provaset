"""Findings: two levels of groups, filters, the drawer, a filtered list, nothing found."""
from parts import *
slug = lambda s: re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
WANT = {}   # what other pages point to and build.py still has to write
def fhref(w, f):
    n = f'finding-{f["id"].lower()}-{slug(f["m"]["name"].partition(".")[0])}.html'; WANT.setdefault((w.key, "finding", n), f); return n
def chref(w, cve): n = f"{cve.lower()}.html"; WANT.setdefault((w.key, "cve", n), cve); return n
def within(f, a, b): return bool(f["due"]) and f["v"] != "stopped" and a <= (f["due"] - TODAY).days <= b
FILTERS = {  # key: (words, test). The key is the end of the address of the sample, the note the query in the console.
 "exposed": ("Verdict: Exposed", lambda f: f["v"] == "exposed", "verdict=exposed"), "byver": ("Verdict: Exposed by version", lambda f: f["v"] == "byver", "verdict=by_version"), "unknown": ("Verdict: Exposure unknown", lambda f: f["v"] == "unknown", "verdict=unknown"), "noversion": ("Verdict: Version unknown", lambda f: f["v"] in ("noversion", "banner"), "verdict=version_unknown"), "stopped": ("Verdict: Not exposed", lambda f: f["v"] == "stopped", "verdict=not_exposed"),
 "used": ("Attacks: Used in attacks", lambda f: f["att"] == "used", "attacks=exploited"), "code": ("Attacks: Exploit code public", lambda f: f["att"] == "code", "attacks=code_public"), "no-report": ("Attacks: No report found", lambda f: f["att"] == "none", "attacks=none_stated"), "not-known": ("Attacks: Not known", lambda f: f["att"] == "unknown", "attacks=not_looked"),
 "late": ("Due: Late", lambda f: f["late"], "overdue=true"), "week": ("Due: In 7 days", lambda f: within(f, 0, 7), "due_within=7"), "month": ("Due: In 8 to 30 days", lambda f: within(f, 8, 30), "due_within=30"), "later": ("Due: Later or no date", lambda f: not f["late"] and not within(f, 0, 30), "due=later"),
 "settings": ("Found by: Own detection", lambda f: f["own"], "origin=detection"), "version": ("Found by: Version data alone", lambda f: not f["own"], "origin=feed"),
 "nobody": ("Attacks: Used in attacks, Owner: None", lambda f: f["used"] and not f["owner"], "attacks=exploited&owner=none"), "internet": ("Reachable from the internet, Verdict: Exposed", lambda f: f["m"]["net"] and f["v"] == "exposed", "internet=true&verdict=exposed"), "new": ("First seen in 7 days, Verdict: Exposed", lambda f: f["v"] == "exposed" and f["first"] > dt.date(2026, 12, 18), "opened_within=7&verdict=exposed"),
}
def lhref(w, k): WANT.setdefault((w.key, "list", f"findings-{k}.html"), k); return f"findings-{k}.html"
def pins(w):
    n = lambda k: sum(map(FILTERS[k][1], w.f)); w.pins = [("New in 7 days", lhref(w, "new"), "bolt", n("new")), ("Used, no owner", lhref(w, "nobody"), "flag", n("nobody")), ("On the internet", lhref(w, "internet"), "globe", n("internet")), ("Late", lhref(w, "late"), "clock", n("late"))]
def facets(w, on=""):
    n = lambda k: sum(map(FILTERS[k][1], w.f)); systems = Counter(f["os"] for f in w.f).most_common(4)
    def part(t, items, cls=""): return f'<section{cls}><h2>{t}</h2><ul>' + "".join(f'<li><a href="{h}" class="{c}"{" aria-current=" + Q + "true" + Q if on and h == f"findings-{on}.html" else ""}>{ic(i)}<span>{x}</span><span class="num">{num(k)}</span></a></li>' for i, c, x, k, h in items if k) + "</ul></section>"
    L = lambda k: lhref(w, k)
    return f'''<details class="filterbox"><summary>{ic("filter")}Filters</summary><div class="facets">{part("Pinned views", [("pin", "", t, k, h) for t, h, _, k in w.pins], ' class="off-wide"')}
{part("Verdict", [("v-exposed", "x", "Exposed", n("exposed"), L("exposed")), ("v-byver", "v1", "Exposed by version", n("byver"), L("byver")), ("v-unknown", "u", "Exposure unknown", n("unknown"), L("unknown")), ("v-noversion", "u", "Version unknown", n("noversion"), L("noversion")), ("v-stopped", "s1", "Not exposed", n("stopped"), L("stopped"))])}
{part("Attacks", [("flag-on", "x", "Used in attacks", n("used"), L("used")), ("code", "", "Exploit code public", n("code"), L("code")), ("eye", "", "No report found", n("no-report"), L("no-report")), ("question", "u", "Not known", n("not-known"), L("not-known"))])}
{part("Due", [("clock", "u", "Late", n("late"), L("late")), ("calendar", "", "In 7 days", n("week"), L("week")), ("calendar", "", "In 8 to 30 days", n("month"), L("month")), ("calendar", "", "Later or no date", n("later"), L("later"))])}
{part("Found by", [("detections", "", "Own detection", n("settings"), L("settings")), ("layers", "", "Version data alone", n("version"), L("version"))])}</div></details>'''

HEAD = '<colgroup><col class="w-p"><col>{}<col class="w-v"><col class="w-a"><col class="w-l"><col class="lo w-h"><col class="w-d"><col class="w-w"></colgroup><thead><tr><th class="pk"><span class="sr">Select</span></th><th scope="col">{}</th><th scope="col">Verdict</th><th scope="col">Attacks</th><th scope="col">Priority</th><th scope="col" class="lo">Installed</th><th scope="col">Due</th><th scope="col"><span class="sr">Works on it</span></th></tr></thead>'
def row(w, f, by=""):
    """One finding. The link opens it, beside the list when that is switched on."""
    m, h, who = f["m"], fhref(w, f), (f["task"] or {}).get("who")
    a = f'<a class="cve" href="{h}" data-open>{f["id"]}</a><span class="t2" title="{e(f["title"])}">{e(f["title"])}</span>' if by == "machine" else f'<a class="host" href="{h}" data-open>{short(m)}</a> <span class="cve q">{f["id"]}</span>{f"<span class='t2' title='{e(f['title'])}'>{e(f['title'])}</span>".replace("'", Q) if by == "flat" else ""}'
    d = '<span class="q">Update still needed</span>' if f["v"] == "stopped" else due(f["due"])
    return f'<tr><td class="pk"><label class="pick"><input class="box" type="checkbox" name="finding" value="{f["id"]}" data-item="{short(m)}" aria-label="Select {f["id"]} on {short(m)}"></label></td><th scope="row" class="n">{a}</th><td data-l="Verdict">{verdict(f["v"])}</td><td data-l="Attacks">{attacks(f["att"], True)}</td><td data-l="Priority">{level(f["prio"])}</td><td class="lo" data-l="Installed">{ver(f["have"], f["fix"])}</td><td data-l="Due">{d}</td><td class="w-w" data-l="Works on it">{f"<span title={Q}{who}{Q}>{avatar(who)}<span class={Q}sr{Q}>{who}</span></span>" if who else avatar(None) + f"<span class={Q}sr{Q}>Nobody yet</span>"}</td></tr>'
def rows_(w, fs, by="", head=True): return f'<table class="stack ft">{HEAD.format("", "Flaw" if by == "machine" else "Machine and flaw")}<tbody>{"".join(row(w, f, by) for f in fs)}</tbody></table>'
def four(g, no):
    """The four numbers of every group, always in this order."""
    c = lambda n, t, i="": f'<span class="gc{"" if n else " z"}">{num(n)}<small>{ic(i) if i and n else ""}{t}</small></span>'
    return c(g["exposed"], "exposed") + c(g["used"], "used") + c(g["late"], "late") + c(no, "not checked")
def gone(w, fs): return sum(bool(w.m[n]["fail"]) for n in {f["m"]["name"] for f in fs})
def updates(w, fs):
    d = defaultdict(list)
    for f in fs: d[f["os"], f["pkg"]].append(f)
    return sorted(((k, w.count(v)) for k, v in d.items()), key=lambda kv: w.pressure(kv[1]))
def second(w, fs, by, show, opened):
    """The second level: the updates of a group, or the systems of a product. A line is closed until somebody opens it."""
    ups = updates(w, fs); o = ""
    for i, ((os, pkg), c) in enumerate(ups[:show]):
        u = w.updates_.get((os, pkg)); t = f'<b>{pkg}</b> <span class="q">to</span> {ver(u["ver"])}' if u else f'<b>{pkg}</b> <span class="q">has no update for this system</span>'
        if by == "product": t = f'<b>{os}</b> <span class="q">needs</span> {ver(u["ver"])}' if u else f'<b>{os}</b> <span class="q">has no update</span>'
        n = 3 if by != "product" else 2; task_ = c["fs"][0]["task"]
        end = f'<a href="board.html#{task_["id"]}">Task: {dict(todo="to do", doing="in progress", wait="waiting for a check")[task_["state"]]}{", " + task_["who"] if task_["who"] else ""}</a>' if task_ else btn("Make a task", "task-new.html", "s", "plus") if u else ""
        more = f'<a href="findings-product.html#p-{slug(pkg)}">{num(c["all"] - n)} more of this update</a>' if c["all"] > n and by != "product" else f'<span class="q">{n} of {num(c["all"])} shown</span>' if c["all"] > n else ""
        body = rows_(w, c["fs"][:n], "machine" if by == "machine" else "") + f'<div class="in-f">{more}{end}</div>' if i < opened else f'<div class="in-f"><a href="findings-product.html#p-{slug(pkg)}">Show the {pl(c["all"], "finding")}</a>{end}</div>'
        o += f'<details class="upd"{" open" if i < opened else ""}><summary>{ic("next")}<span class="un">{t}<small>{os + ", " if by != "product" else ""}{pl(len(c["on"]), "machine")}, {"closes " if u else ""}{pl(c["all"], "finding")}</small></span>{four(c, gone(w, c["fs"]))}</summary><div class="in">{body}</div></details>'
    if len(ups) > show: o += f'<p class="rest"><a href="fixes.html">{pl(len(ups) - show, "more update")}</a> <span class="q">with {pl(sum(c["all"] for _, c in ups[show:]), "finding")}</span></p>'
    return o
def group(w, by, k, title, sub, fs, no, opened, inner):
    return f'<details class="grp" id="{k}"{" open" if opened else ""}><summary>{ic("next")}<span class="gn">{title}<small>{sub}</small></span>{verdict_bar(w.count(fs))}<span class="gcs">{four(w.count(fs), no)}</span></summary><div class="inn">{inner}</div></details>'
GROUPS = [("owner", "Owner", "team"), ("unit", "Unit", "unit"), ("machine", "Machine", "machines"), ("product", "Product", "box"), ("attacks", "Attacks", "flag"), ("due", "Due", "calendar"), ("scan", "Scan", "scans")]
gfile = lambda k: "findings.html" if k == "owner" else f"findings-{k}.html"
def drawer_frame():
    b = lambda a, i, l: f'<button class="round d" type="button" {a} aria-label="{l}">{ic(i)}</button>'
    return f'<template id="drawer-frame"><aside class="drawer" role="dialog" aria-label="Finding, beside the list"><div class="dh"><span class="q sm" data-pos></span>{b("data-up", "prev", "Previous finding")}{b("data-down", "next", "Next finding")}<div class="end"><a class="btn s" data-full href="findings.html">{ic("panel")}Full page</a>{b("data-close", "close", "Close, Escape")}</div></div><div class="db" tabindex="0"></div></aside></template>'
def bulk(): return f'<div class="bulk" role="region" aria-label="Actions for the selection"><span data-count aria-live="polite">With the selected findings</span><div class="acts">{btn("Make a task", "task-new.html", "s main", "plus")}{btn("Change", "change.html", "s", "user")}{act("Check again", "check-again", "s", "again")}{btn("Accept the risk", "../500/exception-new.html", "s", "v-accepted")}{act("Add to the report basket", "basket", "s", "reports")}</div></div>'
def shell(w, name, by, body, tokens="", count="", on="", then=""):
    tabs = seg([(t, gfile(k), i, k == by) for k, t, i in GROUPS], "Group by", True)
    bar_ = f'<div class="gbar"><p class="cnt">{count or f"{num(len(w.f))} <span>open findings on {num(len(w.on))} machines</span>"}</p><label class="lab js-only only-desk"><input class="box" type="checkbox" data-beside> Open beside the list</label></div><div class="gbar"><span class="lab" id="gb">Group by</span>{tabs}{then}</div>'
    page(w, name, "Findings", head("Findings", acts=btn("Save this view", "../500/view-save.html", "", "pin") + act("Export", "export", "", "download")) + f'<div class="with-side">{facets(w, on)}<div data-select>{tokens}{bar_}{body}{bulk()}</div></div>', "findings", "All findings", drawer=drawer_frame())
def then(items, cur): return f'<span class="lab nw"><label for="then">then by</label><select class="auto" id="then" name="then">{"".join(f"<option{' selected' if i == cur else ''}>{i}</option>" for i in items)}</select></span>'
def by_owner(w):
    many = len(w.owners) > 10; o = ""
    for i, (k, g) in enumerate(w.owners.items()):
        if not g["n"]: continue
        inner = second(w, g["fs"], "owner", 4 if w.n > 100 else 3, 1 if i < 2 else 0) or '<p class="rest q">Nothing open on the machines that were checked.</p>'
        o += group(w, "owner", f"g-{slug(own(k))}", own(k), f'{pl(g["n"], "machine")}, {pl(g["all"], "finding")}', g["fs"], g["unchecked"], not many, inner)
    shell(w, gfile("owner"), "owner", o, then=then(["Update", "Machine", "Flaw", "Nothing"], "Update"))
def by_unit(w):
    o = "".join(group(w, "unit", f"g-{slug(k or 'no unit')}", k or "No unit", f'{pl(g["n"], "machine")}, {pl(g["all"], "finding")}', g["fs"], g["unchecked"], True, second(w, g["fs"], "unit", 4, 1 if i == 0 else 0)) for i, (k, g) in enumerate(w.units.items()))
    shell(w, gfile("unit"), "unit", o, then=then(["Update", "Owner", "Machine", "Nothing"], "Update"))
def by_machine(w):
    from finding import machine
    ms = sorted((m for m in w.ms if m["fs"]), key=lambda m: (w.pressure(w.count(m["fs"])), m["name"])); o = ""
    for i, m in enumerate(ms[:10]):
        fs = m["fs"]; more = f'<div class="in-f"><span class="q">{4} of {len(fs)} shown</span><a href="{machine(w, m)}">The page of this machine</a></div>' if len(fs) > 4 else f'<div class="in-f"><a href="{machine(w, m)}">The page of this machine</a></div>'
        o += group(w, "machine", f"m-{slug(m['name'].partition('.')[0])}", short(m), f'{m["os"]}, {own(m["owner"])}' + (f'. <span class="late">Not checked since {date(m["last"].date())}</span>' if m["fail"] else ""), fs, int(bool(m["fail"])), i < 3, rows_(w, fs[:4], "machine") + more)
    o += f'<p class="rest"><a href="machines.html">{pl(len(ms) - 10, "more machine")}</a> <span class="q">with open findings</span></p>' if len(ms) > 10 else ""
    shell(w, gfile("machine"), "machine", o, then=then(["Nothing", "Update"], "Nothing"))
def by_product(w):
    d = defaultdict(list); [d[f["pkg"]].append(f) for f in w.f]; items = sorted(d.items(), key=lambda kv: w.pressure(w.count(kv[1]))); many = len(items) > 10; o = ""
    for i, (p, fs) in enumerate(items): o += group(w, "product", f"p-{slug(p)}", p, f'{pl(len(fs), "finding")} on {pl(len({f["m"]["name"] for f in fs}), "machine")}', fs, gone(w, fs), not many or i == 0, second(w, fs, "product", 3, 1))
    shell(w, gfile("product"), "product", o, then=then(["System", "Owner", "Nothing"], "System"))
def by_attacks(w):
    o = ""; S = {"used": "A source says that attackers use the flaw", "code": "Code to exploit it is public. No report of attacks", "none": "Sources were read, and none reports attacks", "unknown": "Nobody has assessed these flaws"}
    for i, a in enumerate(ATTACKS):
        fs = [f for f in w.f if f["att"] == a]
        if fs: o += group(w, "attacks", f"a-{a}", ATT[a][1], f'{S[a]}. {pl(len(fs), "finding")}', fs, gone(w, fs), True, second(w, fs, "attacks", 4, 1 if i < 2 else 0))
    shell(w, gfile("attacks"), "attacks", o + note("This says what is known about the flaw, not about your machines. It does not say that you were attacked.", "flag", "fact"), then=then(["Update", "Owner", "Nothing"], "Update"))
def by_due(w):
    o = ""
    for i, (k, t, s) in enumerate((("late", "Late", "The date has passed"), ("week", "In 7 days", "Until 1 January"), ("month", "In 8 to 30 days", "Until 24 January"), ("later", "Later or no date", "Not decided and not exposed findings have no date"))):
        fs = [f for f in w.f if FILTERS[k][1](f)]
        if fs: o += group(w, "due", f"d-{k}", t, f'{s}. {pl(len(fs), "finding")}', fs, gone(w, fs), True, second(w, fs, "due", 4, 1 if i < 2 else 0))
    shell(w, gfile("due"), "due", o, then=then(["Update", "Owner", "Nothing"], "Update"))
def by_scan(w):
    d = defaultdict(list); [d[f["first"]].append(f) for f in w.f]; days = sorted(d, reverse=True); o = ""
    for i, k in enumerate(days[:10]): o += group(w, "scan", f"s-{k.isoformat()}", f"Scan of {date(k)}", f'{pl(len(d[k]), "finding")} on {pl(len({f["m"]["name"] for f in d[k]}), "machine")} opened by it, still open', d[k], gone(w, d[k]), len(days) <= 10 or i < 2, second(w, d[k], "scan", 3, 1 if i == 0 else 0))
    if len(days) > 10: o += f'<p class="rest"><a href="scans.html">{pl(len(days) - 10, "earlier scan")}</a></p>'
    shell(w, gfile("scan"), "scan", o, then=then(["Update", "Owner", "Nothing"], "Update"))
def filtered(w, name, k):
    t, test, _ = FILTERS[k]; fs = [f for f in w.f if test(f)]; toks = '<div class="toks">' + "".join(f'<a class="tok" href="findings.html">{x}{ic("close", label="Remove")}</a>' for x in t.split(", ")) + '<a class="sm" href="findings.html">Clear all</a></div>'; n = min(8, len(fs))
    body = f'<section class="p">{rows_(w, fs[:n], "flat")}<div class="in-f"><span class="q">{n} of {num(len(fs))} shown{"" if n < len(fs) else ". End of the list"}</span></div></section>' if fs else f'<section class="p"><div class="empty"><h2>No open finding matches these filters</h2><p class="q">{len(w.no)} machines were not checked in the last scan. A finding on them may be missing here.</p><p><a href="findings.html">Clear the filters</a></p></div></section>'
    shell(w, name, "", body, toks, f'{num(len(fs))} <span>of {num(len(w.f))} open findings</span>', k)
def nothing(w):
    toks = f'<div class="toks"><a class="tok" href="findings.html">Text: log4j{ic("close", label="Remove")}</a><a class="sm" href="findings.html">Clear all</a></div>'
    body = f'<section class="p"><div class="empty">{ic("search")}<h2>No open finding matches “log4j”</h2><p>That says nothing yet about your machines. {len(w.no)} of {w.n} were not checked, and Provaset compares only what it can read.</p><div class="acts">{btn("Ask for one CVE", "start-security.html#ask", "main", "question")}{btn("Clear the filter", "findings.html")}</div></div></section>'
    shell(w, "findings-none.html", "", body, toks, '0 <span>findings</span>')
def build(w): by_owner(w); by_unit(w); by_machine(w); by_product(w); by_attacks(w); by_due(w); by_scan(w); nothing(w)
