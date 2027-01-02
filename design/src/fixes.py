"""Fixes: all updates, one update, and the page that asks before many findings change."""
from kit import *
from findings import fhref, chref, lhref, WANT, FILTERS
from finding import RESTART, command, BINARY, tlp
from intel import INTEL
ukey = lambda u: f'fix-{slug(u["os"])}-{slug(u["pkg"])}.html'
def uhref(w, u):
    """The page of an update. The samples write it for the most urgent ones, the others lead to the group of the product."""
    n = ukey(u)
    if any(x is u for x in w.fixes[:12]): WANT.setdefault((w.key, "fix", n), u); return n
    return f"findings-product.html#p-{slug(u['pkg'])}"
def seen(w, f):
    """A verdict that leads to its finding, when the samples have the page of it."""
    n = f'finding-{f["id"].lower()}-{slug(short(f["m"]))}.html'; return f'<a href="{n}">{verdict(f["v"])}</a>' if (w.key, "finding", n) in WANT else verdict(f["v"])
taskof = lambda u: next((f["task"] for f in u["fs"] if f["task"]), None)
STATEW = {"todo": "To do", "doing": "In progress", "wait": "Waiting for a check"}
def ask_filters(w, action): return fbar(action, "Package, version, CVE", [("owner", "Owner", ["Anyone"] + [own(k) for k in w.owners], ""), ("attacks", "Attacks", ["Any", "Used in attacks", "Exploit code public"], ""), ("due", "Due", ["Any time", "Late", "In 7 days", "In 30 days"], "")], [("os", "System", ["Any"] + sorted({u["os"] for u in w.fixes}), ""), ("tag", "Tag", ["Any"] + sorted({m["tag"] for m in w.ms}), ""), ("task", "Task", ["Any", "Has one", "Has none"], ""), ("restart", "Restart", ["Any", "Needed", "Not needed"], "")])
def update_rows(w, us, owner=False):
    out = []
    for u in us:
        t = taskof(u); r = RESTART.get(u["pkg"], ("again", ""))[0]; who = (t or {}).get("who"); on = f'on {names((short(m) for m in sorted(u["on"])), 3)}' if owner else f'{u["os"]}, {names(own(k) for k in u["owners"])}'
        out.append((pick("fix", f'{u["os"]} {u["pkg"]}', f'{u["pkg"]} on {u["os"]}'), f'<a class="host" href="{uhref(w, u)}">{u["pkg"]}</a> <span class="q">to</span> {ver(u["ver"])}<small>{on}</small>', attacks(min((f["att"] for f in u["fs"]), key=ATTACKS.index), True), zero(u["exposed"]), num(u["all"]), num(len(u["on"])), {"restart": "Machine", "again": "Service", "check": '<span class="q">None</span>'}[r], due(u["due"], True) if u["due"] else '<span class="q">No date</span>', (f'<a href="{taskhref(w, t)}">{STATEW.get(t["state"], "Done")}</a>' + (f"<small>{who}</small>" if who else "<small>Nobody yet</small>") if t else '<span class="q">None</span>')))
    return pick_table([("Install this update", ""), ("Attacks", ""), ("Exposed", "r"), ("Closes", "r"), ("Machines", "r"), ("Restart", "lo"), ("Earliest date", "nw"), ("Task", "")], out, "fx")
def taskhref(w, t): WANT.setdefault((w.key, "task", f'task-{t["id"][2:]}.html'), t); return f'task-{t["id"][2:]}.html'
BULK = lambda: bulk("update|updates", go("Make tasks", "task-new.html", "s main", "plus"), go("Report as installed", "actions.html#installed", "s", "check"), go("Check these machines again", "actions.html#check-again", "s", "again"), f'<details class="menu up2"><summary class="btn s">{ic("more")}More</summary><div class="pop">{go("Set owner", "change.html", "item").replace("btn item", "item")}{go("Set due date", "change.html", "item").replace("btn item", "item")}{go("Add to the report basket", "actions.html#basket", "item").replace("btn item", "item")}</div></details>')
def nofix(w):
    """What no update closes, by package and system, with the reason and the next step."""
    why = {"noversion": ("No vendor data for this release", "Ask the vendor, or plan a newer release"), "banner": ("Only the banner was read", "Add the machine with SSH")}
    g = Counter((f["pkg"], f["os"], f["v"] if f["v"] in why else "none") for f in w.nofix); on = defaultdict(set)
    for f in w.nofix: on[f["pkg"], f["os"], f["v"] if f["v"] in why else "none"].add(f["m"]["name"])
    o = [(f'<b>{p}</b><small>{o_ or "Web address"}</small>', why.get(k, ("The vendor has no fixed version yet", "Look again when the content is new"))[0], f'<span class="q">{why.get(k, ("", "Look again when the content is new"))[1]}</span>', str(len(on[p, o_, k])), str(n)) for (p, o_, k), n in g.most_common(6)]
    return panel(f"{num(len(w.nofix))} findings that no update closes today", "no-read", table([("Package", ""), ("Why", ""), ("Next step", ""), ("Machines", "r"), ("Findings", "r")], o), "c7 w-c12", f'<a href="{lhref(w, "noversion")}">Show them</a>', id="nofix", foot=f"{len(g) - 6} more kinds" if len(g) > 6 else "")
def settings_(w):
    ids = Counter(f["id"] for f in w.exposed); S = [("LoginGraceTime 0", "/etc/ssh/sshd_config", "CVE-2024-6387", "sshd can run out of free connections. That is an outage and not a break-in"), ("BrowseRemoteProtocols none", "/etc/cups/cups-browsed.conf", "CVE-2024-47176", "Printers in the network are no longer found by themselves"), ("VerifyHostKeyDNS no", "/etc/ssh/ssh_config", "CVE-2025-26465", "New host keys are then confirmed by hand")]
    return panel("Three settings end an exposure until the update is there", "settings", table([("Set this", ""), ("Against", ""), ("Side effect", ""), ("Exposed", "r")], [(f"<code>{a}</code><small>{b}</small>", f'<a class="cve" href="{chref(w, c)}">{c}</a>', f'<span class="q">{s}</span>', zero(ids[c])) for a, b, c, s in S]), "c5 w-c12", why="The finding stays open and becomes: not exposed. The update is still needed.", id="settings")
def fixes(w):
    us = w.fixes; closes = sum(u["all"] for u in us); used = [u for u in us if u["used"]]; shown = us[:20]
    h = head("Fixes", f"{num(len(us))} updates close {num(closes)} of {num(len(w.f))} open findings. {word(len(used))} of them close what attackers use.", btn("Make a remediation plan", once(w, "report-new.html"), "", "reports") + btn("Make tasks", "task-new.html", "main", "plus"))
    o = f'<div data-select>{listbar(f"{num(len(us))} updates", "used in attacks first, then exposed", export_menu(len(us), "update"))}<form class="p" action="task-new.html">{update_rows(w, shown)}{pager(1, len(shown), len(us), "fixes.html", "updates")}{BULK()}</form></div><div class="gap2"></div><div class="grid">{nofix(w)}{settings_(w)}</div>'
    page(w, "fixes.html", "Fixes", h + ask_filters(w, "fixes.html") + o, "fixes")
    k = "Platform"; us = [dict(u, **w.count(fs)) for u in w.fixes for fs in [[f for f in u["fs"] if f["owner"] == k]] if fs]
    for u in us: act_ = [f["due"] for f in u["fs"] if f["due"] and f["v"] in ("exposed", "byver")]; u["due"] = min(act_, default=None); u["owners"] = Counter({k: len(u["on"])})
    us.sort(key=lambda u: (w.pressure(u)[:2], u["due"] or FAR)); orig = {(u["os"], u["pkg"]): u for u in w.fixes}; late = sum(bool(u["due"] and u["due"] < TODAY) for u in us)
    t = update_rows(w, us[:20], True)
    for u in us[:20]: t = t.replace(ukey(u), uhref(w, orig[u["os"], u["pkg"]]))
    h = head(f"Fixes for {k}", f'{word(len(us))} updates close {num(sum(u["all"] for u in us))} findings on {pl(len(set().union(*(u["on"] for u in us))), "machine")}. {word(late)} are late.', btn("Make a remediation plan", once(w, "report-new.html"), "", "reports") + btn("Make tasks", "task-new.html", "main", "plus"))
    page(w, "fixes-platform.html", f"Fixes for {k}", h + ask_filters(w, "fixes.html").replace(f"<option>{k}", f"<option selected>{k}") + f'<div data-select>{tokens([f"Owner: {k}"], "fixes.html")}{listbar(f"{len(us)} updates", "used in attacks first, then exposed", btn("Save this view", once(w, "view-save.html"), "s", "pin"), export_menu(len(us), "update"))}<form class="p" action="task-new.html">{t}{pager(1, min(20, len(us)), len(us), "fixes-platform.html", "updates")}{BULK()}</form></div>', "fixes")
def fix(w, name, u):
    i = next(k for k, x in enumerate(w.fixes) if x is u); f0 = u["fs"][0]; t = taskof(u); ids = []; [ids.append(f["id"]) for f in u["fs"] if f["id"] not in ids]; ms = sorted(u["on"], key=lambda n: (STATES.index(w.m[n]["state"]), n)); rs = RESTART.get(u["pkg"], ("again", "Restart the programs that use it"))
    nb = lambda k: uhref(w, w.fixes[k]) if 0 <= k < min(12, len(w.fixes)) else ""
    h = crumbs(("Fixes", "fixes.html"), (u["os"], ""), pos=f"{i + 1} of {len(w.fixes)}", prev=nb(i - 1), next_=nb(i + 1))
    flag = chip("Used in attacks", "flag-on", "used") if u["used"] else ""
    top = head(f'Install {u["pkg"]} {ver(u["ver"])} on {u["os"]}', f'Closes {pl(u["all"], "finding")} on {pl(len(ms), "machine")}. ' + (f'{pl(u["exposed"], "is", "are").replace("1 is", "One is")} exposed.' if u["exposed"] else "All by version, nothing is proven."), act("Report as installed", "installed", "", "check") + act(f"Check {'the machine' if len(ms) == 1 else f'all {len(ms)}'} again", "check-again", "", "again"), h)
    do = f'<section class="p do"><h2>One command on each machine</h2>{cmd(command(f0))}<p class="facts"><span>{ic(rs[0])}{rs[1]}</span><span>{ic("lock")}Provaset changes nothing on a machine</span></p></section>'
    def line(c):
        fs = [f for f in u["fs"] if f["id"] == c]; ex = sum(f["v"] == "exposed" for f in fs); return (f'<a class="cve" href="{chref(w, c)}">{c}</a><small>{e(fs[0]["title"])}</small>', attacks(fs[0]["att"], True), level(fs[0]["prio"]), ver(fs[0]["fix"]), f"<b>{ex}</b> of {len(fs)}" if ex else f'<span class="zero">0</span> of {len(fs)}')
    closes = panel(f'It closes {pl(len(ids), "flaw")}', "findings", table([("Flaw", ""), ("Attacks", ""), ("Priority", ""), ("Fixed in", ""), ("Exposed", "r nw")], [line(c) for c in ids[:6]]), foot=f'The version above has the fix for all of them.' + (f' <a href="findings-product.html#p-{slug(u["pkg"])}">{len(ids) - 6} more flaws</a>' if len(ids) > 6 else ""))
    rows10 = []
    for n in ms[:12]:
        fs = [f for f in u["fs"] if f["m"]["name"] == n]; m = w.m[n]; g = min(fs, key=w.urgent); d = min((f["due"] for f in fs if f["due"] and f["v"] in ("exposed", "byver")), default=None)
        rows10.append((pick("machine", n, n.partition(".")[0]), host(m, mhref(w, m)) + f'<small>{own(m["owner"])}</small>', seen(w, g), ver(g["have"], u["ver"]), str(len(fs)), due(d) if d else '<span class="q">No date</span>', f'<span class="late">Not checked since {date(m["last"].date())}</span>' if m["fail"] else "Today"))
    mach = f'<form class="p" action="change.html" data-select id="machines"><header class="p-h">{ic("machines")}<h2>{pl(len(ms), "machine needs", "machines need")} it</h2><div class="end"><a href="actions.html#export">Machine list as CSV</a></div></header>{pick_table([("Machine", ""), ("Worst finding", ""), ("Installed", ""), ("Closes", "r"), ("Due", "nw"), ("Checked", "nw")], rows10)}{pager(1, len(rows10), len(ms), "findings-product.html#p-" + slug(u["pkg"]), "machines")}{bulk("machine|machines", go("Make a task", "task-new.html", "s main", "plus"), go("Report as installed", "actions.html#installed", "s", "check"), go("Check again", "actions.html#check-again", "s", "again"), go("Change", "change.html", "s"), go("Accept the risk", once(w, "exception-new.html"), "s", "v-accepted"))}</form>'
    if t:
        who = person(t["who"]) if t["who"] else f'<span class="who">{avatar(None)}Nobody yet</span>'
        side = panel("Task", "work", f'<p class="t"><a class="host" href="{taskhref(w, t)}">{t["title"] if t.get("title") else f"Install {t['pkg']} on {pl(t['n'], 'machine')}"}</a></p>' + kv([("State", STATEW[t["state"]]), ("Works on it", who), ("Due", due(t["due"])), ("Proven", f'{t["proven"]} of {t["n"]}')]), foot=f'{len(set(u["on"]) - set(t["on"]))} more machines need it and are in no task. ' + act("Add them", "grow", "text s") if len(set(u["on"]) - set(t["on"])) else "")
    else: side = panel("Nobody has this update yet", "work", f'<p class="q sm">{pl(len(u["owners"]), "team needs", "teams need")} it. One task is made for each.</p>', foot=btn(f'Make {pl(len(u["owners"]), "task")}', "task-new.html", "main s", "plus"))
    teams = panel("Who needs it", "team", table([("Team", ""), ("Machines", "r")], [(f'<a href="findings.html#g-{slug(own(k))}">{own(k)}</a>', str(n)) for k, n in u["owners"].most_common()], "keep")) if len(u["owners"]) > 1 else ""
    rep = [r for c in ids for r in INTEL.get(c, {}).get("reports", []) if r[3].startswith("http")][:2]
    reps = panel("Why it is urgent", "flag", f'<p>{INTEL[next(c for c in ids if c in INTEL)]["plain"]}.</p>' + (f'<ul class="reps gap3">{"".join(f"<li><span class={Q}ic {c}{Q}>{ic(k)}</span><div><span class={Q}t{Q}>{ext(a, b)}</span><small>{s}</small></div><span class={Q}e{Q}>{tlp(l)}</span></li>" for k, c, a, b, s, l in rep)}</ul>' if rep else "")) if any(c in INTEL for c in ids) and u["used"] else ""
    plan = panel("Take it with you", "calendar", f'<div class="acts">{act("Calendar file", "calendar", "s", "calendar")}{act("Add to the report basket", "basket", "s", "reports")}</div>')
    page(w, name, f'{u["pkg"]} on {u["os"]}', f'{top}<div class="with-side right"><div class="fmain">{do}{closes}{mach}</div><aside class="aside" aria-label="Work">{side}{teams}{reps}{plan}</aside></div>'.replace('class="names">' + flag, 'class="names">'), "fixes")
from machines import mhref   # at the end, because the pages of a machine link back to this one

# ---------- before many findings change ----------
def change(w):
    """One page for owner, date, note, report and check of many findings. It names the number and what follows."""
    fs = w.owners["Data"]["fs"]; ms = {f["m"]["name"] for f in fs}; c = Counter(f["v"] for f in fs); d = min(f["due"] for f in fs if f["due"])
    kind = lambda err="": opts("One action at a time",
        choice("do", "owner", "Set the owner", "A team or a person. New findings of these machines keep the owner of the machine", True, inner=select("newowner", "Owner", [own(k) for k in w.owners], "Data")),
        choice("do", "due", "Set the due date", "One date for all of them. It replaces the dates that the rule has set", bool(err), inner=field("newdue", "Due date", "2027-01-31" if not err else "2026-12-01", "", err, "date", "mid2")),
        choice("do", "note", "Write a comment", "The same comment on each of them. It can only be added", inner=area("newnote", "Comment", rows_=2)),
        choice("do", "installed", "Report as installed", "They wait for a check and stay open until a scan has read the fixed version"),
        choice("do", "again", f"Check the {len(ms)} machines again", "A scan of these machines starts now, also outside the hours of a schedule"))
    info = panel("What is in it", "findings", kv([(VERD[v], num(n)) for v, n in sorted(c.items(), key=lambda x: VERDICTS.index(x[0]))] + [("Used in attacks", num(sum(f["used"] for f in fs))), ("Earliest date", due(d))]), foot="Findings that a scan adds later are not changed.") + undo("What happens", "Every change stands in the history of the finding with your name.", "In the time line it is one entry.", "Nothing here closes a finding. Only a scan does.") + panel("Not offered here", "v-accepted", f'<p>To accept a risk needs one reason that fits every finding. <a href="{once(w, "exception-new.html")}">Do it for one flaw</a></p>')
    h = lambda t: head(t, f'They are on {pl(len(ms), "machine")} of the team Data. The list was read today at 07:40 UTC.', crumb=crumbs(("Findings", "findings.html"), ("Selection", "")))
    page(w, "change.html", "Change findings", h(f"Change {num(len(fs))} findings") + page_form(f'<section class="p">{form("findings.html", kind(), send(f"Change {num(len(fs))} findings") + btn("Cancel", "findings.html"), note_="Every change is written to the audit log.")}</section>', info), "findings", "All findings")
    if w.key == "500":
        x = kind("The date has passed already. Take today or a later day.").replace('value="owner" checked', 'value="owner"')
        page(w, "change-error.html", "Change findings", flash("Nothing was changed. One field needs a look: the due date.", True) + h(f"Change {num(len(fs))} findings") + page_form(f'<section class="p">{form("findings.html", x, send(f"Change {num(len(fs))} findings") + btn("Cancel", "findings.html"))}</section>', info), "findings", "All findings")
        toks = kv([("List", "Findings"), ("Attacks", "Used in attacks"), ("Owner", NONE), ("Group", "Owner, then update"), ("Matches now", f'{pl(sum(map(FILTERS["nobody"][1], w.f)), "finding")}')])
        body = part("What it finds", "The filter is kept, not the list. The number changes with every scan.", toks) + part("Name and place", "", field("vname", "Name", "Used in attacks, no owner", "Short, because it stands in a row with others.", cls="mid2") + opts("Who sees it", choice("who", "me", "Only you", on=True), choice("who", "all", "Everybody", "An operator can change or delete it")) + tick("pin", "Pin it", "Pinned views stand in the navigation with their number, at most eight. You have four", True) + tick("mail", "Tell me when it grows", "Under For me, once a day at most"))
        page(w, "view-save.html", "Save this view", head("Save this view", crumb=crumbs(("Findings", lhref(w, "nobody")), ("Save", ""))) + page_form(f'<section class="p">{form("actions.html#save-view", body, send("Save the view") + btn("Cancel", lhref(w, "nobody")))}</section>', panel("Your pinned views", "pin", '<ul class="l">' + "".join(f'<li><div><span class="t"><a href="{h_}">{t}</a></span></div><span class="e">{act("Take away", "unpin", "text s")}</span></li>' for t, h_, _, _ in w.pins) + "</ul>")), "findings", "All findings")
def build(w): fixes(w); change(w)
