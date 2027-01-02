"""The five start views. Each is a list of blocks in the order of
docs/research/audiences.md 1.3 to 1.8, and a block is one function here, so a
number is the same in every view."""
from parts import *
from findings import fhref, chref, lhref, slug, updates
from finding import RESTART, command, BINARY, SETFACL
from intel import INTEL
Dd = [TODAY - dt.timedelta(days=29 - i) for i in range(30)]; Wd = [TODAY - dt.timedelta(days=7 * (12 - i)) for i in range(13)]
CAUSE = {"login": ("The key is not accepted", "Install the key again"), "unreachable": ("No answer on port 22", "Check the network path"), "approval": ("Host key not approved", "Approve the host keys"), "hostkey": ("Host key changed", "Compare the two keys")}
flaws = lambda w: sorted({f["id"] for f in w.used}, key=lambda c: (-sum(f["id"] == c and f["v"] == "exposed" for f in w.used), c))
is_are = lambda n: "is" if n == 1 else "are"

def uhref(w, u):
    from fixes import uhref as page_of
    return page_of(w, u)
# ---------- blocks ----------
def figures(w, first="exposed", boxed=False, plain=False):
    """Block 2. Four figures, each with the change since 30 days, each a link to its list."""
    b = w.before; more = lambda n, k, less_is_good=True: f'{n - b[k]:+,} since 26 November'.replace("-", "\u2212") if n != b[k] else "as on 26 November"
    F = {"exposed": ("v-exposed", "Open to attack, proven" if plain else "Exposed, proven", len(w.exposed), f"findings on {len(w.exposed_on)} machines", more(len(w.exposed), "exposed"), lhref(w, "exposed")),
         "used": ("flag", "Attackers use the flaw", len(w.used_on), "machines", f"{len(w.used_proven)} proven, {len(w.used_on) - len(w.used_proven)} by version. " + more(len(w.used_on), "used") if len(w.used_on) > len(w.used_proven) else "All proven. " + more(len(w.used_on), "used"), lhref(w, "used")),
         "late": ("clock", "Later than we promised" if plain else "Exposed and late", len(w.late_exposed), f"of {len(w.exposed)} exposed", more(len(w.late_exposed), "late"), lhref(w, "late")),
         "no": ("no-read", "Not checked", len(w.no), f"of {w.n} machines", more(len(w.no), "unchecked"), "start-security.html#unchecked")}
    ks = [first] + [k for k in ("exposed", "used", "late", "no") if k != first]
    return f'<div class="stats{" boxed" if boxed else ""}">' + "".join(f'<a class="stat" href="{h}"><span class="lab">{ic(i)}{t}</span><span class="mid">{num(n)} <small>{u}</small></span><span class="q">{s}</span></a>' for i, t, n, u, s, h in (F[k] for k in ks)) + "</div>"
def waiting(w, big=False):
    """Block 11. Decisions that wait for a person."""
    a = w.accepted[0]; x = a["exception"]; no = w.owners.get("", dict(n=0, all=0)); ap = [m for m in w.no if m["fail"]["cause"] == "approval"]; hk = [m for m in w.no if m["fail"]["cause"] == "hostkey"]
    risk = ("v-accepted", "", f'<a href="{fhref(w, a)}">The risk of {a["pkg"]} on {short(a["m"])} ends on {longdate(x["until"])}</a>', f'{x["who"]} accepted it on {longdate(x["since"])}. {x["why"]}', btn("Extend or end", "exception.html", "s"))
    if big: return rows([risk])
    return rows([risk] + ([("key", "u", f"{pl(len(hk), 'machine')} came back with another host key", f"{names(short(m) for m in hk)}. Nobody has compared the keys", btn("Compare", "../500/host-key-changed.html", "s"))] if hk else []) + ([("key", "", f"{pl(len(ap), 'host key waits', 'host keys wait')} for approval", names((short(m) for m in ap), 3), btn("Approve", "host-keys.html", "s"))] if ap else []) + ([("user", "", f'<a href="findings.html#g-no-owner">{pl(no["n"], "machine")} without an owner</a>', f'{pl(no["all"], "finding")} wait for somebody', btn("Name owners", "change-machines.html", "s"))] if no["n"] else []))
def bridge_week(w, cls="h-m", open_=False):
    """Block 8. Why the number moved, with its table."""
    r = w.moved; T = {"New on a machine": "New", "Came back": "Came back", "Closed, fixed version read": "Repaired", "Risk accepted": "Accepted", "Found by a new detection": "Detection"}; top = 80 if w.n > 100 else 24
    steps_ = [("18 Dec", r[0][2], True)] + [(T[a], n, False) for a, _, n in r[1:-1]] + [("Today", r[-1][2], True)]
    say_ = f'On 18 December {r[0][2]} findings were exposed, today {r[-1][2]}. ' + " ".join(f'{abs(n)} {dict(New="new on machines", Repaired="repaired and checked", Accepted="accepted as a risk").get(T[a], T[a].lower())} ({b}).' for a, b, n in r[1:-1])
    return bridge(steps_, top, cls, f"Exposed findings from {r[0][2]} to {r[-1][2]}") + '<div class="gap2"></div>' + f'<p class="say">{e(say_)}</p>' + (lambda *x: table(*x, "keep tight gap3") if open_ else as_table(*x))([("Step", ""), ("What", ""), ("Findings", "r")], [(a, e(b), f"{n:+d}".replace("-", "\u2212") if 0 < i < len(r) - 1 else str(n)) for i, (a, b, n) in enumerate(r)])
def causes(w):
    """Blocks 5 and 6. Not checked, by cause and with the next step, and what is read less well."""
    c = Counter(m["fail"]["cause"] for m in w.no); top = max(c.values(), default=1); o = ""
    for k, n in c.most_common():
        ms = [short(m) for m in w.no if m["fail"]["cause"] == k]; since = min((m["last"] for m in w.no if m["fail"]["cause"] == k and m["last"]), default=None)
        o += f'<li><div class="t"><span>{CAUSE[k][0]}</span><b>{n}</b></div>{bar([("u", n, CAUSE[k][0])], "xs", of=top)}<small class="q">{names(ms)}{f". Read last on {date(since.date())}" if since else ". Never read"}. <br><a href="access.html#{k}">{CAUSE[k][1]}</a></small></li>'
    less = f'<p class="q sm">{pl(len(w.less), "machine")} {is_are(len(w.less))} read less well than before: {names((short(m) for m in w.less), 3)}. <a href="access.html#less">What could not be read</a></p>' if w.less else ""
    return f'<ul class="hb">{o}</ul>{less}'
def used_table(w, plain=False, sec=False):
    """Block 3. Each flaw that attackers use, once."""
    o = []
    for c in flaws(w)[:5]:
        x = INTEL[c]; fs = [f for f in w.used if f["id"] == c]; ms = {f["m"]["name"] for f in fs}; ts = {t["id"]: t for t in (f["task"] for f in fs) if t}; who = sorted({t["who"] for t in ts.values() if t["who"]}); alone = len({f["m"]["name"] for f in fs if not (f["task"] or {}).get("who")}); d = min(f["due"] for f in fs); rep = next((r for r in x["reports"] if r[3].startswith("http")), None)
        report = ext(rep[2], rep[3]) if rep else '<a href="../500/own-report-new.html">Add a report</a>'; pr = sum(f["v"] == "exposed" for f in fs); proof = "all proven" if pr == len(fs) else f"{pr} proven" if pr else "by version"
        if plain: o.append((f'<b>{x["plain"]}</b><small>{x["short"]}</small>', f'<b>{len(ms)}</b><small>{proof.replace("by version", "old version")}</small>', x["since"], (f"{names(who)}{f'<small class=late1>Nobody for {alone} of them</small>'.replace('late1', Q + 'late' + Q) if alone else ''}" if who else '<span class="late">Nobody yet</span>'), due(d), report))
        else: o.append((f'<a class="cve" href="{chref(w, c)}">{c}</a><small>{e(fs[0]["title"])}</small>', f'<b>{len(ms)}</b><small>{proof}</small>', f'{chip(x["how"][0], "", "id") if x["how"] else ""}<small>{x["how"][1] if x["how"] else "No technique reviewed yet"}</small>', x["look"][-1].partition(". {")[0] if x["look"] else "", report))
    if plain: return table([("What an attacker can do", ""), ("Machines", "r"), ("Attackers use it since", ""), ("Works on it", ""), ("Date", "nw"), ("Our report", "")], o)
    return table([("Flaw", ""), ("Machines", "r"), ("What it gives", ""), ("Where to look for traces", ""), ("Our report", "")], o)
def group_bar(g): return state_bar(g)
def estate(w, by="owner"):
    """Block 17. One mark is one machine. Above 1,500 machines each group becomes a bar."""
    gs = {"owner": w.owners, "unit": w.units, "system": w.group(lambda m: m["os"] or "Web address"), "tag": w.group(lambda m: m["tag"])}[by]; blank = {"owner": "No owner", "unit": "No unit"}.get(by, "No tag"); o = ""
    for k, g in sorted(gs.items(), key=lambda kv: (-kv[1]["n"], kv[0])):
        bits = [f'<b>{num(n)}</b> {t}' for n, t in ((len(g["exposed_on"]), "exposed"), (len(g["used_on"]), "used in attacks"), (g["unchecked"], "not checked")) if n]
        o += f'<div><h3><a href="findings{"-unit" if by == "unit" else ""}.html{f"#g-{slug(k or blank)}" if by in ("owner", "unit") else ""}">{e(k or blank)}</a><span>{pl(g["n"], "machine")}</span></h3>{cells(g["ms"])}<p class="why">{", ".join(bits) or "Nothing proven, all checked"}</p></div>'
    return f'<div class="estate{" few" if w.n < 100 else ""}">{o}</div>'
def legend(w):
    s = w.states; it = [("xa", "Exposed, used in attacks", s["xa"], lhref(w, "used")), ("x", "Exposed", s["x"], lhref(w, "exposed")), ("va", "Old version, attackers use the flaw", s["va"], lhref(w, "used")), ("v", "By version", s["v"], lhref(w, "byver")), ("u", "Not decided", s["u"], lhref(w, "unknown")), ("s", "Not exposed", s["s"], lhref(w, "stopped")), ("o", "Nothing open", s["o"], ""), ("n", f'Not checked{f", {s["nx"]} exposed before" if s["nx"] else ""}', s["n"] + s["nx"], "#unchecked")]
    return key([x for x in it if x[2]])

# ---------- management ----------
def management(w):
    n, k, pr = len(flaws(w)), len(w.used_on), len(w.used_proven); old = k - pr; may = len(w.used_maybe)
    say_ = f'{word(pr)} of these machines {is_are(pr)} proven open to attack' + (f", {word(old, False)} run an old version" if old else "") + "." + (f" On {may} more nobody can tell yet." if may else "") + f' {word(len(w.no))} of {w.n} machines were not checked, so the numbers may be higher. This says what attackers use elsewhere. It does not say that you were attacked.'
    mark = lambda m: "xa" if m["name"] in w.used_proven else "va" if m["name"] in w.used_on else "n" if m["fail"] else "t"; ms = sorted(w.ms, key=lambda m: (["xa", "va", "t", "n"].index(mark(m)), m["name"])); nn = Counter(map(mark, w.ms))
    pic = f'<figure><div class="cells" aria-hidden="true">{"".join(f"<i class={Q}k-{mark(m)}{Q}></i>" for m in ms)}</div><figcaption>{key([("xa", "Open to attack", nn["xa"], ""), ("va", "Old version", nn["va"], ""), ("t", "Others", nn["t"], ""), ("n", "Not checked" if not w.used_on & {m["name"] for m in w.no} else "Others not checked", nn["n"], "")] if old else [("xa", "Open to attack", nn["xa"], ""), ("t", "Others", nn["t"], ""), ("n", "Others not checked", nn["n"], "")])}</figcaption></figure>'
    lead = f'<section class="lead{" few" if w.n < 100 else ""}"><div><p class="ask">Friday, 25 December 2026</p><h1>Attackers use <em>{word(n, False)} of our open flaws.</em> We have them on {k} of {w.n} machines.</h1><p>{say_}</p></div>{pic}</section>'
    help_ = ""
    for o, g in list(w.owners.items())[:4]:
        late_ = min((f["due"] for f in g["fs"] if f["late"] and f["v"] == "exposed"), default=None); u, up, x = len(g["used_on"]), g["used_proven"], len(g["exposed_on"]); s = []
        if up: s.append(f'{pl(up, "machine")} {is_are(up)} open to attack through a flaw that attackers use.')
        elif x: s.append(f'{pl(x, "machine")} {is_are(x)} open to attack.')
        if u > up: s.append(f'{u - up} run an old {names(sorted({f["pkg"] for f in g["fs"] if f["used"] and f["v"] == "byver"}))} that attackers use.')
        if late_: s.append(f'{pl(g["late_exposed"], "flaw is", "flaws are")} later than we promised, the oldest since {late_.day} {late_:%B}.')
        if g["unchecked"] and len(s) < 3: s.append(f'{pl(g["unchecked"], "machine was", "machines were")} not checked.')
        if not o: s.append("Nobody is responsible for them.")
        help_ += f'<li><div class="nm"><a class="host" href="findings.html#g-{slug(own(o))}">{own(o)}</a><small>{pl(g["n"], "machine")}</small></div><p>{" ".join(s)}</p>{state_bar(g)}{act("Name an owner" if not o else "Ask for a date", "owners" if not o else "ask", "")}</li>'
    rest = len(w.owners) - 4; hk = key([("x", "Open to attack", None, ""), ("v", "Old version, not proven", None, ""), ("u", "Not decided", None, ""), ("o", "Nothing open", None, ""), ("n", "Not checked", None, "")])
    good, bad = (sum(v[i] for v in w.kept.values()) for i in (0, 1)); L = {"used": f"Used in attacks|{USED_DAYS} days", "high": "High|30 days", "medium": "Medium|90 days", "low": "Low|180 days"}
    prom = "".join(f'<li><span><b>{L[p].split("|")[0]}</b><br><span class="q">{L[p].split("|")[1]}</span></span>{bar([("d", a, "In time"), ("u", b, "Too late")], what=L[p].split("|")[0])}<span class="r"><b>{a} of {a + b}</b> in time</span></li>' for p, (a, b) in w.kept.items())
    wk = w.weeks; x, no = wk["exposed"], wk["unchecked"]; top = 80 if w.n > 100 else 20; ntop = 40 if w.n > 100 else 10; lab = ["2 October", "13 November", "today"]
    trend = f'{line(x, top, lab, lambda i: f"{date(Wd[i])}|{x[i]} open to attack", "h-m", name=f"Flaws open to attack, from {x[0]} to {x[-1]} in 12 weeks")}<p class="q sm gap3">Machines not checked that day</p>{columns(no, ntop, lab, lambda i: f"{date(Wd[i])}|{no[i]} of {wk["machines"][i]} not checked", last=str(no[-1]), name="Machines not checked")}' + as_table([("Day", ""), ("Open to attack", "r"), ("Not checked", "r"), ("Machines", "r")], [(date(Wd[i]), str(x[i]), str(no[i]), str(wk["machines"][i])) for i in range(12, -1, -1)])
    reports_ = rows([("file", "a", '<a href="../500/report.html">Management report, December</a>', "Two pages, made today at 06:00 UTC", "PDF"), ("file", "a", '<a href="../500/paper-brief.html">Glibc loader, threat brief</a>', "One page, frozen on 20 December", "PDF"), ("calendar", "", "The next one comes on 1 January", "Every month, to three people", '<a href="plans.html">Plan</a>')])
    body = f'''{views("Management", btn("Open the report", "../500/paper-executive.html", "", "reports"))}<div class="calm">{lead}{figures(w, plain=True)}
<section><h2>What attackers use, and we still have open</h2><p class="q">Five rows at most. The words say what an attacker can do.</p>{used_table(w, plain=True)}</section>
<section><h2>Who needs help first</h2><p class="q">Ordered by what is proven and used in attacks, not by size.</p><ul class="help">{help_}</ul>{hk}{f'<p class="q sm gap3"><a href="findings.html">The other {word(rest, False)} teams</a> have nothing proven that attackers use.</p>' if rest > 0 else ""}</section>
<div class="duo gap4"><section><h2>We kept {good} of {good + bad} promises in 90 days</h2><p class="q">Flaws that were repaired before their date. {len(w.late_exposed)} of the {len(w.exposed)} open ones are late now.</p><ul class="promise">{prom}</ul></section>
<section><h2>{"More" if x[-1] > x[0] else "Less"} open than in October: {x[0]} then, {x[-1]} now</h2><p class="q">Flaws that are proven open to attack, week by week.</p>{trend}</section></div>
<div class="duo gap4"><section><h2>One risk is carried on purpose</h2>{waiting(w, True)}</section><section><h2>To hand on</h2>{reports_}</section></div></div>'''
    page(w, "start-management.html", "Start, management", body, "start", start="start-management.html", me=("M. Okafor", "Admin"))

# ---------- programme ----------
def programme(w):
    op = [t for t in w.tasks if t["state"] != "done"]; rows_, un = [], [f for f in w.exposed if not f["task"]]
    for o, g in w.owners.items():
        ts = [t for t in op if (t["team"] == o or t["team"] is None and o in t["teams"])]; k = lambda s: sum(t["state"] == s for t in ts); lone = sum(f["owner"] == o for f in un)
        if ts or lone: rows_.append((f'<a class="host" href="findings.html#g-{slug(own(o))}">{own(o)}</a>', zero(k("todo")), zero(k("doing")), zero(k("wait")), f'<b class="late">{sum(t["late"] for t in ts)}</b>' if sum(t["late"] for t in ts) else zero(0), zero(lone)))
    shared = [t for t in op if t["team"] is None]; late = sum(t["late"] for t in op)
    tasks_ = panel(f"{len(op)} tasks are open, {late} are late", "work", table([("Team", ""), ("To do", "r"), ("In progress", "r"), ("Waiting for a check", "r"), ("Late", "r"), ("Exposed, no task", "r")], rows_, "keep"), "c7 w-c12", '<a href="board.html">The board</a>', foot=(f"{word(len(shared))} task is shared by {len(shared[0]['teams'])} teams and stands in each of their rows. " if shared else "") + (f"{len(un)} exposed findings have no task yet. " + '<a href="task-new.html">Make tasks for them</a>' if un else "Every exposed finding has a task."))
    us = [u for u in w.fixes if u["used"]]; nob = [u for u in us if not (u["fs"][0]["task"] or {}).get("who")]
    alone = panel(f"{word(len(nob))} of {len(us)} urgent updates {'has' if len(nob) == 1 else 'have'} nobody", "flag", rows([("flag", "x" if u in nob else "", f'<a href="{uhref(w, u)}">{u["pkg"]} on {pl(len(u["on"]), "machine")}</a>', f'{u["os"]}, {names(own(k) for k in u["owners"])}. {f"{u["exposed"]} exposed" if u["exposed"] else "By version"}.<br>{due(u["due"])}', act("Assign", "assign", "s", "user") if u in nob else person(u["fs"][0]["task"]["who"])) for u in sorted(us, key=lambda u: u not in nob)]), "c5 w-c12", f'<a href="{lhref(w, "used")}">All of them</a>', why="Updates that close a flaw that attackers use, with nobody who works on it. Each of them needs a name before anything else on this page.")
    moved = panel(f"In 7 days {w.moved[0][2]} became {w.moved[-1][2]}", "route", bridge_week(w, "h-l", True), "c6 w-c12", why="Exposed findings a week ago and today, and every reason between them. The lines add up. The text below can be copied into a mail.")
    gs = sorted(w.owners.items(), key=lambda kv: (-kv[1]["late"], -kv[1]["exposed"])); tm = lambda g: [zero(g["late"]), zero(g["exposed"]), zero(g["used"]), zero(g["unchecked"])]
    groups = panel("Where late work collects", "team", table([("Team", ""), ("Machines", "m hide-s"), ("Late", "r"), ("Exposed", "r"), ("Used", "r"), ("Not checked", "r")], [(f'<a class="host" href="findings.html#g-{slug(own(k))}">{own(k)}</a><small>{pl(g["n"], "machine")}</small>', (state_bar(g), "m hide-s"), *tm(g)) for k, g in gs], "keep") + key([("x", "Exposed", None, ""), ("v", "By version", None, ""), ("u", "Not decided", None, ""), ("o", "Nothing open", None, ""), ("n", "Not checked", None, "")], "hide-s"), "c6 w-c12", why="Ordered by findings that are past their date. The number of findings alone says little: a team with more machines always has more.")
    L = [("used", "Used in attacks", USED_DAYS), ("high", "High", 30), ("medium", "Medium", 90), ("low", "Low", 180)]
    cell = lambda a, b: f'<b>{a}</b> of {a + b}{bar([("d", a, "In time"), ("u", b, "Too late")], "xs")}' if a + b else '<span class="q">None closed</span>'
    good, bad = (sum(v[i] for v in w.kept.values()) for i in (0, 1))
    mx = panel(f"{good} of {good + bad} were closed in time", "calendar", table([("Rule", ""), ("Important machines", ""), ("Normal", ""), ("Less important", ""), ("All", "")], [(f"<b>{t}</b><small>within {d} days</small>", *(cell(*x) for x in w.matrix[k]), cell(*w.kept[k])) for k, t, d in L], "matrix") + key([("d", "Closed in time", None, ""), ("w", "Closed too late", None, "")]), "c7 w-c12", '<a href="due-dates.html">Change the rules</a>', foot=f"Exposed findings that a scan closed in the last 90 days. {len(w.late_exposed)} open ones are late now and not in this table.")
    wait = panel("Waits for a decision", "wait", waiting(w), "c5 w-c12")
    blind = panel(f"{len(w.no)} of {w.n} machines were not checked", "no-read", causes(w), "c12 cols", '<a href="access.html">Access</a>', id="unchecked")
    ts, alone_ = {f["owner"] for f in w.late_exposed} - {""}, sum(not f["owner"] for f in w.late_exposed); who = f"{word(len(ts))} teams have them" + (f", {alone_} {is_are(alone_)} without an owner." if alone_ else ".")
    body = f'''{views("Programme", btn("Plan a report", "../500/report-new.html", "", "reports") + btn("Make tasks from updates", "task-new.html", "main", "plus"))}{head(f"{len(w.late_exposed)} exposed findings are late. {who}", f"The oldest was due on {longdate(min(f['due'] for f in w.late_exposed))}. {len(w.late) - len(w.late_exposed)} more are late by version alone." if len(w.late) > len(w.late_exposed) else f"The oldest was due on {longdate(min(f['due'] for f in w.late_exposed))}.")}
{figures(w, "late", True)}<div class="grid">{tasks_}{alone}{moved}{groups}{mx}{wait}{blind}</div>'''
    page(w, "start-programme.html", "Start, programme", body, "start", start="start-programme.html", me=("M. Okafor", "Admin"))

# ---------- security ----------
def security(w, by="owner"):
    up = len(w.exposed) - w.days["exposed"][0]; tabs = [("Owner", "owner", ""), ("Unit", "unit", "-unit"), ("System", "system", "-system"), ("Tag", "tag", "-tag")]
    board_ = f'''<section class="field situation" aria-labelledby="sit"><div class="situ"><div class="situ-n"><p class="ask" id="sit">Exposed now, proven</p><p class="big">{len(w.exposed)}</p><p class="q">findings on {len(w.exposed_on)} of {w.n} machines, {abs(up)} {"more" if up > 0 else "fewer"} than on 26 November</p>
<ul class="figs"><li><a href="{lhref(w, "used")}">{ic("flag")}<b>{len(w.used_on)}</b><span>machines with a flaw that attackers use, {"all" if w.used_on == w.used_proven else len(w.used_proven)} proven</span></a></li><li><a href="{lhref(w, "late")}">{ic("clock")}<b>{len(w.late)}</b><span>findings past their date, {"all" if len(w.late) == len(w.late_exposed) else f"{len(w.late_exposed)} of them"} exposed</span></a></li><li><a href="#unchecked">{ic("no-read")}<b>{len(w.no)}</b><span>machines not checked, {w.days["unchecked"][-2]} yesterday</span></a></li></ul></div>
<div><div class="situ-h"><h2>One mark is one machine</h2>{seg([(t, f"start-security{s}.html", "", k == by) for t, k, s in tabs], "Group the machines by", True)}</div>{estate(w, by)}</div></div>{legend(w)}</section>'''
    to = lambda h: fhref(w, h[1]) if isinstance(h, tuple) else {"unchecked": "#unchecked", "activity": "activity.html"}[h]
    new = panel("New since your last visit", "bolt", rows([(i, c, f'<a href="{to(h)}">{t}</a>', s, x) for i, c, t, s, x, h in w.news]), "c5 w-c12", '<a href="activity.html">Everything</a>', foot="Since yesterday, 17:40 UTC")
    used = panel(f"{word(len(flaws(w)))} flaws that attackers use are open here", "flag", used_table(w), "c7 w-c12", f'<a href="{lhref(w, "used")}">All {sum(f["att"] == "used" for f in w.f)} findings</a>', foot=f"This says what attackers use elsewhere. It does not say that you were attacked." + (f" On {len(w.used_maybe)} more machines nobody can say whether they have one of them." if w.used_maybe else ""))
    a = w.answers(w.asked); have = sum(len(a[k]) for k in ("exposed", "byver", "undecided", "stopped")); nk = sum(len(a[k]) for k in ("old", "never", "nostatement", "web")); no = w.n - have - nk; other = "CVE-2024-6387"; b = w.answers(other)
    ask = panel("Are we affected by it?", "question", f'''<form action="{chref(w, w.asked)}"><label class="sr" for="aff">CVE</label><div class="askb"><input class="in mono" id="aff" name="cve" value="{w.asked}" spellcheck="false"><button class="btn main" type="submit">Ask</button></div></form><p class="answer"><span class="mid">{have}</span> {"machine has it" if have == 1 else "machines have it"}</p>{bar([("x", have, "Have it"), ("n", nk, "Not known"), ("o", no, "Do not have it")], what="Machines")}
{key([("x", f"{have} have it, all exposed", None, ""), ("n", f"{nk} not known", None, ""), ("o", f"{no} do not have it, each with its reason", None, "")], "col")}<p class="gap3"><a href="{chref(w, w.asked)}">Open the answer for each machine</a></p>''', "c4", foot=f'Asked before: <a class="cve" href="{chref(w, other)}">{other}</a>, <a class="cve" href="{chref(w, "CVE-2026-109618")}">CVE-2026-109618</a>', id="ask")
    fx = [u for u in w.fixes if u["used"] or u["exposed"]][:5]
    first = panel(f"{word(sum(bool(u['used']) for u in w.fixes))} updates close what attackers use", "fixes", table([("Install", ""), ("Exposed", "r"), ("Machines", "r"), ("Earliest date", "nw")], [(f'<a class="host" href="{uhref(w, u)}">{u["pkg"]}</a> <span class="q">to</span> {ver(u["ver"])}<small>{u["os"]}, {names(own(k) for k in u["owners"])}</small>', zero(u["exposed"]), str(len(u["on"])), (f'{ic("flag-on", "red")} ' if u["used"] else "") + due(u["due"], True)) for u in fx]), "c8", f'<a href="fixes.html">All {len(w.fixes)} updates</a>', foot=btn("Make tasks", "task-new.html", "s", "plus") + ' <span class="q">One for each update and team</span>')
    blind = panel(f"{len(w.no)} machines were not checked", "no-read", causes(w), "c4 t-c6", '<a href="logs.html">Logs</a>', id="unchecked")
    today = panel("The last 24 hours", "activity", rows(w.day), "c4 t-c6", '<a href="activity.html">Activity</a>')
    q = w.quality; qual = panel("Detection content 42", "detections", kv([("Signed", "24 December, 13:30 UTC"), ("Valid until", "7 January 2027"), ("Failed on", f'<a href="quality.html">{pl(q["failed_on"], "machine")}, 1 detection</a>'), ("Reviewed", f'{q["reviewed"]} of {q["of"]} detections by a person'), ("False alarms", f'{q["alarms"]} in 30 days, both for cups-browsed'), ("Version data", "12 systems, 74,342 CVEs")]), "c4", '<a href="detections.html">What it covers</a>', id="content")
    body = f'{views("Security", btn("New report", "../500/report-new.html", "", "reports") + btn("Scan all machines", "scan-new.html", "main", "scans"))}<h1 class="sr">Security, start page</h1>{board_}<div class="grid">{new}{used}{ask}{first}{blind}{today}{qual}</div>'
    page(w, f"start-security{dict((k, s) for _, k, s in tabs)[by]}.html", "Start, security", body, "start")

# ---------- my work ----------
PLAIN = {"glibc": "With any account on the machine an attacker becomes its administrator.", "git": "Cloning a prepared repository runs the code of an attacker.", "openssh": "The ssh server can be attacked over the network, and exploit code is public.", "expat": "An old version of the XML reader.", "systemd": "An old version. The flaws need an account on the machine.", "gnutls28": "An old version of a TLS library."}
def my_work(w, team="Payments", me="T. Nakamura"):
    g = w.owners[team]; ups = []
    for (os, pkg), c in updates(w, g["fs"]):
        ds = [f["due"] for f in c["fs"] if f["due"] and f["v"] in ("exposed", "byver")]
        if ds and (os, pkg) in w.updates_: ups.append(dict(c, os=os, pkg=pkg, ver=w.updates_[os, pkg]["ver"], due=min(ds), task=c["fs"][0]["task"]))
    wait = [u for u in ups if u["task"] and u["task"]["state"] == "wait"]; ups = sorted((u for u in ups if u not in wait), key=lambda u: (u["due"]))
    now, later = [u for u in ups if u["used"] or (u["due"] - TODAY).days <= 8], [u for u in ups if not u["used"] and (u["due"] - TODAY).days > 8]; late = [u for u in now if u["due"] < TODAY]
    def job(u, small=False):
        k = (u["due"] - TODAY).days; t = u["task"]; ms = sorted(u["on"]); r = RESTART.get(u["pkg"], ("again", "Restart what uses it")); who = t["who"] if t else ""
        dayb = f'<div class="day"><b>{u["due"].day}</b>{u["due"]:%B}<br>{pl(-k, "day") + " late" if k < 0 else "in " + pl(k, "day")}</div>'; mark = chip("Used in attacks", "flag-on", "used") if u["used"] else attacks("code") if any(f["att"] == "code" and f["v"] == "exposed" for f in u["fs"]) else ""
        proof = f'{pl(u["exposed"], "finding")} exposed.' if u["exposed"] else "By version, nothing is proven."; what_ = f'{PLAIN.get(u["pkg"], "An old version.")} {pl(len(ms), "machine")}, {pl(u["all"], "finding")}. {proof}'
        mine = f'<span class="who">{avatar(who)}{"Yours" if who == me else who}, {dict(todo="to do", doing="in progress")[t["state"]]}</span>' if who else ""; f0 = u["fs"][0]
        if small: return f'<article class="job small{" over" if k < 0 else ""}">{dayb}<div class="b"><div><h3>{u["pkg"]} <span class="q">to</span> {ver(u["ver"])} {mark}</h3><p class="q">{what_}</p></div><div class="acts">{act("Take it", "take", "s", "user")}{act("Installed", "installed", "s", "check")}</div></div></article>'
        return f'<article class="job{" over" if k < 0 else ""}">{dayb}<div class="b"><h3>{u["pkg"]} <span class="q">to</span> {ver(u["ver"])} {mark}</h3><p class="q">{what_} <a href="{fhref(w, f0)}">How we know</a></p>{cmd(command(f0))}<div class="names">{"".join(f"<span class={Q}tag{Q}>{short(m)}</span>" for m in ms[:6])}{f"<a class={Q}sm{Q} href={Q}findings.html#g-{slug(team)}{Q}>and {len(ms) - 6} more</a>" if len(ms) > 6 else ""}</div><div class="foot">{act("I installed it", "installed", "main s", "check")}{"" if who else act("Take it", "take", "s", "user")}{act("Not this week", "ask", "text s")}{mine}<span class="rs">{ic(r[0])}{r[1]}</span></div></div></article>'
    first = [u for u in now if u["used"]]; lt = [u for u in now if not u["used"] and u["due"] < TODAY]; wk = [u for u in now if not u["used"] and u["due"] >= TODAY]
    jobs = (f'<h2 class="when">First, attackers use these</h2>{"".join(map(job, sorted(first, key=lambda u: u["due"])))}' if first else "") + (f'<h2 class="when">Late</h2>{"".join(job(u, i > 0) for i, u in enumerate(lt))}' if lt else "") + (f'<h2 class="when">This week</h2>{"".join(job(u, bool(lt)) for u in wk)}' if wk else "")
    if later: jobs += f'<p class="q sm">After that: {names((u["pkg"] for u in later), 5)}. <a href="findings.html#g-{slug(team)}">Show them</a></p>'
    on = set().union(*(u["on"] for u in now)); need = sum(RESTART.get(u["pkg"], ("",))[0] == "restart" for u in now)
    window = panel("One window for all of it", "calendar", f'<p>{word(len(now))} updates for {names(sorted({u["os"] for u in now}))}. Installed together they need <b>{"one restart" if need else "no restart"}</b>.</p>' + rows([("machines", "", f"{len(on)} of your {g['n']} machines", "The others have nothing due this week", "")]), foot=f'<div class="acts">{act("Machines as a list", "export", "s", "download")}{act("Calendar file", "calendar", "s", "calendar")}</div>') if len(now) > 1 else ""
    waits = "".join(f'<p class="answer"><span class="mid">{u["task"]["proven"]} of {u["task"]["n"]}</span> proven</p>{bar([("d", u["task"]["proven"], "Proven by a scan"), ("t", u["task"]["n"] - u["task"]["proven"], "Not proven yet")], what="Machines")}<p class="q sm gap3">{u["pkg"]}, {pl(len(u["on"]), "machine")} left. {u["task"]["who"]} reported it {u["task"]["reported"]} UTC. The next scan is tonight at 05:00 UTC.</p>' for u in wait) or '<p class="q">Nothing. What you report as installed waits here until a scan has proven it.</p>'
    waitp = panel("Installed, waiting for a check", "wait", waits, foot=act("Check now", "check-again", "s", "again") if wait else "")
    mine_no = [m for m in w.no if m["owner"] == team]; undecided = [f for f in g["fs"] if f["v"] == "unknown"]
    look = panel("Help us to look", "no-read", (f'<p>{pl(len(undecided), "finding is", "findings are")} not decided, because one setting could not be read.</p><p class="sm q">{short(undecided[0]["m"])}: <code>/etc/ssh/ssh_config</code> does not say whether host keys are asked from DNS.</p><p class="sm"><a href="{fhref(w, undecided[0])}">What is missing</a></p>' if undecided else "") + ("<p>All your machines were checked today.</p>" if not mine_no else f'<p>{pl(len(mine_no), "machine was", "machines were")} not checked.</p>'))
    gone_ = panel("Gone in the last 14 days", "v-resolved", f'<p class="answer"><span class="mid">{w.team_closed}</span> findings, each proven by a scan</p><p class="q sm">{pl(g["all"], "finding is", "findings are")} still open on your machines, {g["verdicts"]["byver"]} of them by version alone.</p>' if g["verdicts"]["byver"] else f'<p class="answer"><span class="mid">{w.team_closed}</span> findings, each proven by a scan</p><p class="q sm">{pl(g["all"], "finding is", "findings are")} still open on your machines.</p>')
    until = max(u["due"] for u in now); h = head(f'{team}: {word(len(now), False)} updates until {until.day} {until:%B}, {word(len(late), False) if late else "none"} {is_are(max(len(late), 1)) if late else "is"} late', "Start at the top. Each update is one command.")
    sel = f'<label class="sm q" for="team">Team</label><select class="auto" id="team" name="team">{"".join(f"<option{" selected" if k == team else ""}>{own(k)}</option>" for k in w.owners)}</select>'
    page(w, "start-my-work.html", "Start, my work", f'{views("My work", sel + btn("Report for my team", "../500/report-new.html", "", "reports"))}{h}<div class="with-side right"><div class="jobs">{jobs}</div><aside class="aside" aria-label="Your machines">{window}{waitp}{look}{gone_}</aside></div>', "start", start="start-my-work.html", me=(me, "Contributor, team Payments"))

# ---------- audit ----------
def audit(w):
    p = w.population; add, rem = sum(r[2] for r in p), sum(r[3] for r in p); plan, ran = sum(n[1] for n in w.nights), sum(n[2] for n in w.nights)
    pop = panel("Is this everything?", "machines", table([("Month", ""), ("At the start", "r"), ("Added", "r"), ("Removed", "r"), ("At the end", "r")], [(a, num(s), f"+{x}", f"\u2212{y}" if y else "0", f"<b>{num(s + x - y)}</b>") for a, s, x, y in p], "keep", foot=f'<tfoot><tr><th scope="row" class="n">Quarter</th><td class="r" data-l="At the start">{num(p[0][1])}</td><td class="r" data-l="Added">+{add}</td><td class="r" data-l="Removed">{f"\u2212{rem}" if rem else 0}</td><td class="r" data-l="At the end">{num(w.n)}</td></tr></tfoot>'), "c6 w-c12", foot=f"{num(p[0][1])} + {add} \u2212 {rem} = {num(w.n)}. Compare it with your own inventory. " + '<a href="machines.html">The list of machines</a>')
    cov = panel("Did the control run all the time?", "scans", table([("Month", ""), ("Scans planned", "r"), ("Done", "r"), ("Machines", "r"), ("Not read at the end", "r"), ("Gaps", "")], [(a, str(x), str(y), num(m), zero(z, False), c or '<span class="q">None</span>') for (a, x, y, c), (_, m, z) in zip(w.nights, w.months)], foot=f'<tfoot><tr><th scope="row" class="n">Quarter</th><td class="r" data-l="Scans planned">{plan}</td><td class="r" data-l="Done">{ran}</td><td class="r" data-l="Machines">{num(w.n)}</td><td class="r" data-l="Not read at the end">{len(w.no)}</td><td data-l="Gaps">{pl(plan - ran, "gap")}</td></tr></tfoot>'), "c6 w-c12", foot=f'{word(len(w.no))} machines are in the population and were not read by the last scan. <a href="start-security.html#unchecked">Each with its cause</a>')
    L = [("used", "Used in attacks", USED_DAYS), ("high", "High", 30), ("medium", "Medium", 90), ("low", "Low", 180)]; lt = lambda k: sum(1 for f in w.late_exposed if (f["kev"] if k == "used" else not f["kev"] and f["prio"] == k)); tot = [sum(v[i] for v in w.kept.values()) for i in (0, 1)]
    ont = panel("Was the own policy kept?", "calendar", table([("Rule", ""), ("Days", "r"), ("Closed in time", "r"), ("Closed late", "r"), ("Open and late", "r")], [(t, str(d), str(w.kept[k][0]), zero(w.kept[k][1], False), zero(lt(k), False)) for k, t, d in L], "keep", foot=f'<tfoot><tr><th scope="row" class="n">All</th><td></td><td class="r" data-l="Closed in time">{tot[0]}</td><td class="r" data-l="Closed late">{tot[1]}</td><td class="r" data-l="Open and late">{len(w.late_exposed)}</td></tr></tfoot>'), "c6 w-c12", foot="Exposed findings, last 90 days. The policy is of 3 August 2026, version 2, and did not change in the quarter. " + '<a href="due-dates.html">Its text</a>')
    a = w.accepted[0]; x = a["exception"]
    acc = panel("Who carries which risk?", "v-accepted", table([("Finding", ""), ("Accepted by", ""), ("From", "nw"), ("Until", "nw"), ("Extended", "")], [(f'<a href="{fhref(w, a)}">{a["pkg"]} on {short(a["m"])}</a><small>{a["id"]}</small>', x["who"], date(x["since"]), date(x["until"], True), "No")]) + f'<p class="say">{x["why"]}</p>', "c6 w-c12", '<a href="exceptions.html">All exceptions</a>', foot="An exception that ends opens its finding again.")
    c = w.closed_all; cl = panel(f'{num(c["total"])} findings were closed, each by a scan', "v-resolved", table([("Finding", ""), ("First seen", "nw"), ("Closed by the scan of", "nw"), ("Days", "r"), ("Version that was read", "")], [(f'<a class="host" href="{fhref(w, f)}">{short(f["m"])}</a> <span class="cve q">{f["id"]}</span>', date(f["first"]), f'{date(f["end"])}, 05:12 UTC', str((f["end"] - f["first"]).days), ver(f["fix"])) for f in w.closed]), "c7 w-c12", '<a href="closed.html">All of them</a>', foot=f'{num(c["version"])} by a fixed version, {c["setting"]} by a changed setting, {c["removed"]} by a removed package. The ones above are a sample. ' + act("Draw another sample", "sample", "text s"))
    ch = panel("Who did what?", "user", table([("When (UTC)", "nw"), ("Who", "nw"), ("What", "")], [(t, a_, e(b)) for t, a_, b in w.audit]), "c5 w-c12", '<a href="audit.html">Audit log</a>', foot="Only auditors and admins see this part. " + act("Export", "export", "s", "download"))
    sel = '<label class="sm q" for="period">Period</label><select class="auto" id="period" name="period"><option>1 October to 25 December 2026</option><option>1 July to 30 September 2026</option></select>'
    body = f'{views("Audit", sel + btn("Evidence pack", "../500/report-evidence.html", "main", "download"))}{head(f"1 October to 25 December 2026: {ran} of {plan} planned scans ran on {num(w.n)} machines", "The data begins on 1 August 2026. Every number here can be counted again from the lists behind it.")}<div class="grid audit">{pop}{cov}{ont}{acc}{cl}{ch}</div>'
    page(w, "start-audit.html", "Start, audit", body, "start", start="start-audit.html", me=("C. Ferrer", "Auditor"))
def build(w):
    management(w); programme(w); my_work(w); audit(w)
    for by in ("owner", "unit", "system", "tag"): security(w, by)
