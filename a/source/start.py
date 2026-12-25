"""Three start pages from one catalogue of blocks: management, security, my work."""
from ui import *
from answers import answers, three
PLAIN = {"CVE-2021-3156": ("A normal user can become administrator", "sudo, the program that hands out administrator rights", "April 2022"),
         "CVE-2023-4911": ("A normal user can become administrator", "glibc, a library that every program on Linux uses", "November 2023"),
         "CVE-2025-48384": ("A copied code project can run its own commands", "git, by version alone", "August 2025")}
def counts(ms):
    c = Counter(mstate(m, m["fx"])[0] for m in ms); return c
def mbar(ms, **k):
    c = counts(ms); return bar([("x", c["xf"] + c["x"], "Exposed"), ("xl", c["v"], "Old version, not proven open to attack"), ("u", c["n"] + c["u"], "Not checked or not known"), ("s", c["s"], "Held back"), ("g", c["g"], "Checked, nothing open")], **k)
def trend(w, title="Exposed findings, open at the end of the day"):
    v, no, tot = w.hist["expo"], w.hist["no"], w.hist["tot"]; top, n = w.hist["ymax"], len(v); nmax = w.hist["nmax"]; day = lambda i: TODAY - dt.timedelta(days=n-1-i)
    X = lambda i: 100*i/(n-1); pts = " ".join(f"{X(i):.2f},{100-100*q/top:.2f}" for i, q in enumerate(v)); mid = top // 2; ev = 20
    grid = "".join(f'<line class="g{"0" if y == 100 else ""}" x1="0" x2="100%" y1="{y}%" y2="{y}%"/>' for y in (0, 50, 100))
    cols = "".join(f'<rect class="colm" x="{max(0, X(i)-1.1):.2f}%" width="2%" y="{100-100*q/nmax:.1f}%" height="{100*q/nmax:.1f}%"/>' for i, q in enumerate(no) if q)
    rows = "".join(f'<tr><td>{d(day(i))}</td><td class="r">{v[i]}</td><td class="r">{tot[i]-no[i]}</td><td class="r">{tot[i]}</td></tr>' for i in range(n))
    return f'''<div class="trend"><p class="ttl">{title}</p>
<div class="y" aria-hidden="true"><span>{top}</span><span>{mid}</span><span>0</span></div><div class="plot"><svg role="img" aria-label="From {v[0]} on {d(day(0))} to {v[-1]} on {d(day(n-1))}">{grid}<line class="evt" x1="{X(ev):.1f}%" x2="{X(ev):.1f}%" y1="8%" y2="100%"/><svg viewBox="0 0 100 100" preserveAspectRatio="none" width="100%" height="100%" overflow="visible"><path class="ar-x" d="M0 100 L{pts.replace(" ", " L")} L100 100Z"/><polyline class="ln-x" points="{pts}"/></svg><circle class="dot-x" cx="100%" cy="{100-100*v[-1]/top:.1f}%" r="5"/><text class="svgt" x="{X(ev)-1:.1f}%" y="14%" text-anchor="end">{w.hist["note"]}</text><text class="svgt strong" x="100%" dy="-11" y="{100-100*v[-1]/top:.1f}%" text-anchor="end">{v[-1]}</text></svg></div>
<div class="gap"></div><p class="ttl">Machines not checked that day</p>
<div class="y" aria-hidden="true"><span>{nmax}</span><span>0</span></div><div class="plot low"><svg role="img" aria-label="{no[-1]} of {tot[-1]} on the last day"><line class="g" x1="0" x2="100%" y1="0" y2="0"/>{cols}<line class="g0" x1="0" x2="100%" y1="100%" y2="100%"/></svg></div>
<div class="x" aria-hidden="true"><span>{d(day(0))}</span><span>{d(day(n//2))}</span><span>today</span></div></div>
<details class="asdata"><summary>Show the numbers</summary><div class="scroll-y" tabindex="0" role="region" aria-label="The numbers behind the chart"><table class="tbl"><thead><tr><th>Day</th><th class="r">Exposed</th><th class="r">Checked</th><th class="r">Machines</th></tr></thead><tbody>{rows}</tbody></table></div></details>'''
def fall(w):
    """Why the number moved: each cause is a step from the first day to the last."""
    L = w.hist["ledger"]; at = 0; vals = []
    for t, s, n in L:
        if isinstance(n, int): vals.append((t, s, 0, n, "sum", num(n))); at = n
        else:
            k = int(n.replace("\u2212", "-")); lo = min(at, at + k); vals.append((t, s, lo, abs(k), "up" if k > 0 else "hold" if "accepted" in t else "dn", n)); at += k
    top = max(a + b for _, _, a, b, _, _ in vals) or 1; base = max(0, min(a + (b if c == "sum" else 0) for _, _, a, b, c, _ in vals) - top * .45)
    P = lambda q: 100 * max(0, q - base) / (top - base); o = ""
    for t, s, a, b, c, n in vals:
        x = P(a) if c != "sum" else 0; q = P(a + b) - x
        o += f'<li class="{c}"><span>{t}{f"<small>{s}</small>" if s else ""}</span><svg height="16" width="100%" aria-hidden="true"><line class="cn" x1="0" x2="0" y1="0" y2="16"/><rect x="{x:.1f}%" width="{max(q, .6):.1f}%" y="2" height="12" rx="2"/></svg><b>{n}</b></li>'
    return f'<ol class="fallr">{o}</ol>'
def flawrows(w, n=5):
    by = defaultdict(list); [by[x["id"]].append(x) for x in w.kev]
    fd = [(c, g) for g in w.feed for c in g["cves"] if c["kev"]]
    out = ""
    for id, xs in sorted(by.items(), key=lambda t: -len(t[1])):
        t, s, since = PLAIN[id]; ow = Counter(x["owner"] for x in xs); late = [x for x in xs if x["due"] and x["due"] < TODAY]
        who = ", ".join(o or "nobody" for o in ow); m = ", ".join(e(short(x["machine"]["name"])) for x in xs[:3]) + (f" and {len(xs)-3} more" if len(xs) > 3 else "")
        out += f'''<li class="flaw">{tile("flag-on", "xs")}<div><h3>{t}</h3><p>In {s}</p></div>
<div class="r-side"><b>{pl(len(xs), "machine")}</b><br>{f'<span class="late">{icon("clock")}<span>{len(late)} later than promised</span></span>' if late else f'<span class="quiet">due {d(min(x["due"] for x in xs))}</span>'}</div>
<div class="meta"><span class="m-i">{icon("machine")}{m}</span><span class="m-i">{icon("calendar")}attackers use it since {since}</span><span class="m-i{" is-u-t" if "" in ow else ""}">{icon("user")}{"works on it: " if ow.get("") != len(xs) else ""}{who if ow.get("") != len(xs) else "nobody works on it"}</span><a class="more" href="finding.html#reports">{icon("book")}Our report</a></div></li>'''
    for c, g in fd[:2]:
        t, s, since = PLAIN.get(c["id"], ("A flaw in " + g["pkg"], g["pkg"], "2025")); ms = g["machines"]
        out += f'''<li class="flaw">{tile("flag-on", "xs")}<div><h3>{t}</h3><p>In {s}</p></div><div class="r-side"><b>{pl(len(ms), "machine")}</b><br><span class="late">{icon("clock")}<span>later than promised</span></span></div><div class="meta"><span class="m-i">{icon("machine")}{e(ms[0]["name"])} and {len(ms)-1} more</span><span class="m-i">{icon("calendar")}attackers use it since {since}</span><span class="m-i">{icon("user")}works on it: 4 teams</span></div></li>'''
    return f'<ul class="flaws">{out}</ul>'
def byteam(w):
    by = defaultdict(list); [by[m["owner"]].append(m) for m in w.ms]; r = ""
    def f(o, ms):
        ex = [x for x in w.exp if x["owner"] == o]; return len(ex), sum(1 for x in ex if x["kev"]) + sum(sum(c["kev"] for c in g["cves"]) * sum(m["owner"] == o for m in g["machines"]) for g in w.feed), sum(1 for x in ex if x["due"] < TODAY), sum(1 for m in ms if m["fail"])
    z = lambda n, c="nx": f'<span class="{c}">{n}</span>' if n else '<span class="n0">0</span>'
    for o, ms in sorted(by.items(), key=lambda t: (-f(*t)[2] / len(t[1]), -f(*t)[0])):
        a, k, l, n = f(o, ms)
        r += f'<tr><th scope="row" class="name"><span class="td-a">{ava(o, True)}<span class="ava-n"><a class="main" href="findings-owner.html">{own(o)}</a></span></span></th><td class="r" data-l="Machines">{len(ms)}</td><td class="barcell" data-l="How they stand">{mbar(ms, cls="fat", h=16)}</td><td class="r" data-l="Exposed">{z(a, "")if a else z(0)}</td><td class="r" data-l="Attackers use">{z(k)}</td><td class="r" data-l="Late">{z(l)}</td><td class="r" data-l="Not checked">{z(n, "nu")}</td></tr>'
    return f'<table class="tbl air pad stack"><thead><tr><th>Team</th><th class="r">Machines</th><th>How they stand</th><th class="r">Exposed</th><th class="r">Attackers use</th><th class="r">Late</th><th class="r">Not checked</th></tr></thead><tbody>{r}</tbody></table>'
KEYL = [('<span class="sw sw-x"></span>', "Exposed"), ('<span class="sw sw-u"></span>', "Not checked or not known"), ('<span class="sw sw-s"></span>', "Has the flaw, something holds it back"), ('<span class="sw sw-g"></span>', "Checked, nothing open")]
KEYB = legend(KEYL); KEY500 = legend(KEYL[:1] + [('<span class="sw sw-xl"></span>', "Old version, not proven open to attack")] + KEYL[1:])

def management(w, **kw):
    kevm = len({x["machine"]["name"] for x in w.kev}) + (14 if w is W500 else 0); tot = len(w.ms); nf = len({x["id"] for x in w.kev}) + (1 if w is W500 else 0); c = counts(w.ms); chk = tot - len(w.no)
    big = tot > 100; expo = w.hist["expo"]; prom = [("Used in attacks", "14 days", 2, 4), ("High", "30 days", 12, 15), ("Medium", "90 days", 9, 9)] if not big else [("Used in attacks", "14 days", 9, 21), ("High", "30 days", 61, 83), ("Medium", "90 days", 190, 204)]
    good, alln = sum(p[2] for p in prom), sum(p[3] for p in prom)
    hero = f'''<section class="hero"><div class="hero-in"><div><p class="day">Friday, 25 December 2026</p>
<h1>Attackers use {nf} flaws that are open on <em>{kevm} of our {tot} machines.</em></h1>
<p class="say"><b>{len(w.late)} repairs</b> are later than we promised. <b>{len(w.no)} machines</b> were not checked, so the real number may be higher.</p>
<div class="actions">{btn("Read the executive report", "reports", "btn-main", "report-executive.html")}{btn("See who works on it", "team", "", "board.html")}</div></div>
<div class="hero-side"><h2>Every machine, by the team that owns it</h2>{wall(w, cls="small" if big else "") if not big else wall500(w)}{wallkey([k for k in ("xf", "x", "n", "u", "s", "g") if c[k]]) if not big else KEY500}</div></div></section>'''
    acc = w.accepted[0]
    figs = f'''<dl class="figs">
<div class="fig"><dt><span class="is-x">{icon("v-exposed")}</span>Open to attack</dt><dd class="big">{len(w.exp)} <small>findings</small></dd><dd class="pic">{spark(expo, 200, 38, "x", f"30 days, from {expo[0]} to {expo[-1]}", base=min(expo)*.6)}</dd><dd class="foot">{expo[0]} a month ago, {expo[-1]-expo[0]:+d}</dd></div>
<div class="fig"><dt>{icon("clock")}Repaired on time</dt><dd class="big">{good} <small>of {alln} in 90 days</small></dd><dd class="pic">{bar([("g", good, "on time"), ("x", alln-good, "late")], cls="fat", h=14)}</dd><dd class="foot">{len(w.late)} open now and late</dd></div>
<div class="fig"><dt>{icon("eye")}Looked at last night</dt><dd class="big">{chk} <small>of {tot} machines</small></dd><dd class="pic">{f'<span class="pips" role="img" aria-label="{chk} checked, {len(w.no)} not">{"<i></i>" * chk}{"<i class=u></i>".replace("class=u", "class=" + chr(34) + "u" + chr(34)) * len(w.no)}</span>' if not big else bar([("g", chk, "checked"), ("u", len(w.no), "not checked")], cls="fat", h=14)}</dd><dd class="foot"><a href="#not-checked">Why {len(w.no)} were not</a></dd></div>
<div class="fig"><dt>{icon("v-accepted")}Risks we carry</dt><dd class="big">{len(w.accepted)} <small>accepted on purpose</small></dd><dd class="pic"><span class="quiet small">{e(acc["machine"]["name"])}, no update is installed</span></dd><dd class="foot">ends on 31 January</dd></div></dl>'''
    promise = "".join(f'<div class="promise"><span><b>{t}</b><br><span class="quiet small">{s}</span></span>{bar([("g", a, "on time"), ("x", b-a, "late")], cls="fat", h=16)}<span class="r"><b>{a}</b> of {b}</span></div>' for t, s, a, b in prom)
    risk = f'<div class="risk">{ava("m.okafor")}<div><h3>Old sudo on {e(acc["machine"]["name"])}</h3><p>The system will be switched off on 31 January. Nobody outside of the data centre reaches it. <b>Accepted by M. Okafor</b> on 21 December, until 31 January. Then the finding comes back.</p></div></div>'
    docs = f'''<ul class="docs"><li>{tile("reports")}<div><b>Executive report, December</b><span class="sub">2 pages, made today at 06:00 UTC</span></div><a class="more" href="report-executive.html">Open{icon("next")}</a></li>
<li>{tile("book", "x")}<div><b>Threat brief: attackers that become root</b><span class="sub">Security team, 3 December</span></div>{tlp("AMBER")}</li>
<li>{tile("calendar", "k3")}<div><b>Next: quarterly report with targets</b><span class="sub">1 January, to 3 people</span></div></li></ul>'''
    body = f'''{views("Management")}{hero}{figs}
<div class="cols c-21"><div>{pane("Flaws that attackers use, open here", flawrows(w), "flag-on", "x", "This says what attackers use elsewhere. It does not say that we were attacked.", more("All findings", "findings.html"))}
{pane("Which team needs help?", byteam(w), "team", "", "Sorted by the share of late repairs, not by size", cls="flush", foot=KEY500 if big else KEYB)}
{pane("Where are we going?", trend(w), "trend", "", "Read the line together with the columns: a day with fewer machines checked finds less")}</div>
<div>{pane("Do we keep our promises?", promise, "clock", "", "Repairs of the last 90 days that were proven before their date", more("Targets", "#"))}
{pane("Why the number moved", fall(w), "activity", "", "From 18 December to today")}
{pane("Risks we carry on purpose", risk, "v-accepted", "s")}
{pane("To hand on", docs, "reports")}</div></div>'''
    return shell("Management", "Overview", body, who=("l.costa", "Management"), w=w, **kw)
def wall500(w):
    by = defaultdict(list); [by[m["owner"]].append(m) for m in w.ms]; r = ""
    for o, ms in sorted(by.items(), key=lambda t: -len(t[1])): r += f'<li><span>{e(o) or "No owner"}</span>{mbar(ms, cls="fat", h=18)}<b>{len(ms)}</b></li>'
    return f'<ul class="hbars">{r}</ul>'

def matrix(w):
    R = [("used", "Used in attacks"), ("code", "Exploit code is public"), ("none", "No report found"), ("unknown", "Not known")]; o = ""
    C = {("used", 1): "h1c", ("used", 0): "h1c", ("code", 1): "h2c", ("code", 0): "h3c", ("none", 1): "h3c"}
    for k, t in R:
        c = ""
        for net in (1, 0):
            xs = sorted([x for x in w.open if exof(x) == k and x["machine"]["net"] == net], key=lambda x: list(VL).index(x["verdict"]))
            ex = [x for x in xs if x["verdict"] == "exposed"]
            dots = "".join(f'<span class="is-{TONE[x["verdict"]]}">{icon(VL[x["verdict"]][1])}</span>' for x in xs[:22])
            c += f'<td class="{C.get((k, net), "")}">' + (f'<a href="findings.html"><b>{len(ex)}</b><span class="dots" aria-hidden="true">{dots}</span><span class="vh">exposed of {len(xs)}</span></a>' if xs else '<span class="quiet small">No finding</span>') + "</td>"
        o += f'<tr><th scope="row">{exploit(k)}</th>{c}</tr>'
    return f'<table class="grid-m"><thead><tr><th><span class="vh">Exploitation</span></th><th scope="col">{icon("globe")} Reachable from the internet</th><th scope="col">{icon("lock")} Inside only</th></tr></thead><tbody>{o}</tbody></table>'
CAUSE = {"legacy-billing-02": ("The host key changed. Somebody has to compare it", "Compare the keys"), "print-gw-02": ("It does not accept the key any more", "Install the key"), "edge-lb-03": ("No answer on port 22 since 23 December", "Check the path"), "build-runner-07": ("Connection refused since 24 December", "Check sshd"), "dr-standby-01": ("Never scanned. Its host key waits for approval", "Approve the key"), "kiosk-lobby-01": ("Never scanned. The key is not installed yet", "Finish adding it")}
def blind(w, names=None):
    o = ""
    for m in w.no:
        if names and m["name"] not in names: continue
        t, a = CAUSE[m["name"]]; o += f'<li>{icon("no-read")}<b>{e(m["name"])}</b><p>{t}</p>{more(a, "log.html")}</li>'
    return f'<ul class="blind">{o}</ul>'
FEED = [("05:12", "scans", "k1", "All machines: 35 checked, 6 not", "1 finding closed, 1 came back, 0 new"), ("05:12", "again", "x", "web-01 is exposed again", "openssh: an older package was installed"), ("05:12", "v-resolved", "g", "web-03 is proven repaired", "openssh, the fixed version was read"),
        ("02:04", "no-read", "u", "build-runner-07 does not answer", "Connection refused on port 22"), ("24 Dec", "detections", "k3", "Content 42 is active", "2 detections changed, 0 findings opened"), ("24 Dec", "user", "k2", "m.okafor took over 2 findings", "nginx on edge-lb-01 and edge-lb-02")]
def tightfeed(rows): return '<ol class="feed tight">' + "".join(f'<li><time>{t}</time>{tile(i, c)}<div class="ev-c"><p class="ev-t">{a}</p><p class="ev-p">{b}</p></div></li>' for t, i, c, a, b in rows) + "</ol>"
def mcell(x, nm, wide):
    m = x["machine"]; t = f'<span class="clip" title="{e(x["title"])}">{e(x["title"])}</span>' if wide else ""
    net = f'<span class="net">{icon("globe")}internet</span>' if m["net"] else ""; old = f'<span class="is-u-t">last read {d(m["last"])}</span>' if m["fail"] else ""
    return f'<div class="f-cell"><div class="t1"><a href="{"finding.html" if x["id"] == "CVE-2023-4911" else "finding-openssh.html"}">{hn(short(m["name"]))}</a>{t}</div><span class="sub"><code>{x["id"]}</code> {nm}{net}{old}</span></div>'
def ftable(xs, cols, wide=False):
    """The rows of findings: one table for the start page, the groups and the machine."""
    H = {"m": ("Finding", "", ""), "c": ("Flaw", "", ""), "h": ("Machine", "", ""), "v": ("Verdict", "w-v", "Verdict"), "x": ("Attacks", "w-x", "Attacks"), "p": ("Severity", "w-p", "Severity"), "ver": ("Fixed in", "w-ver", "Fixed in"), "o": ("Owner", "w-o", "Owner"), "a": ("Works on it", "w-a", "Works on it"), "d": ("Due", "w-d", "Due")}
    r = ""
    for x in xs:
        nm = {"CVE-2021-3156": "sudo", "CVE-2023-4911": "glibc", "CVE-2024-6387": "openssh", "CVE-2025-26465": "openssh", "CVE-2021-23017": "nginx", "CVE-2022-41741": "nginx", "CVE-2024-47176": "cups-browsed"}.get(x["id"], x["pkgsrc"])
        tds = ""
        for c in cols:
            v = {"m": lambda: mcell(x, nm, wide), "h": lambda: f'<div class="f-cell"><a href="{"finding.html" if x["id"] == "CVE-2023-4911" else "finding-openssh.html"}">{hn(short(x["machine"]["name"]))}</a><span class="sub">{x["machine"]["os"]}{f"<span class={chr(34)}net{chr(34)}>{icon(chr(103) + "lobe")}internet</span>" if x["machine"]["net"] else ""}</span></div>', "c": lambda: f'<div class="f-cell"><a href="{"finding.html" if x["id"] == "CVE-2023-4911" else "finding-openssh.html"}">{e(x["title"])}</a><span class="sub"><code>{x["id"]}</code> {nm}</span></div>',
                 "v": lambda: verdict(vof(x)), "x": lambda: exploit(exof(x), True), "p": lambda: prio(x["priority"]), "ver": lambda: ver(diff(x.get("installed_version"), x.get("fixed_version"))[1]) if x.get("fixed_version") else '<span class="is-u-t">no vendor data</span>', "o": lambda: own(x["owner"]),
                 "a": lambda: '<span class="none"></span>' if vof(x) in ("accepted", "affected_not_exposed") else f'<span class="td-a">{ava(WHO.get((x["id"], x["machine"]["name"]), ""), label=True)}</span>', "d": lambda: due(x) if x.get("work") is None else f'<span class="is-s-t">{e(x["work"])}</span>'}[c]()
            tds += f'<td class="{"name" if c in "mch" else ""}"{f" data-l={chr(34)}{H[c][2]}{chr(34)}" if H[c][2] else ""}>{v}</td>'
        r += f"<tr>{tds}</tr>"
    return f'<table class="tbl list stack"><colgroup>{"".join(f"<col{f" class={chr(34)}{H[c][1]}{chr(34)}" if H[c][1] else ""}>" for c in cols)}</colgroup><thead><tr>{"".join(f"<th scope={chr(34)}col{chr(34)}>{H[c][0]}</th>" for c in cols)}</tr></thead><tbody>{r}</tbody></table>'
WHO = {("CVE-2023-4911", LONG): "p.novak", ("CVE-2023-4911", "db-replica-01"): "s.lind", ("CVE-2024-6387", "db-replica-01"): "s.lind", ("CVE-2021-23017", "edge-lb-01"): "m.okafor", ("CVE-2021-23017", "edge-lb-02"): "m.okafor", ("CVE-2024-6387", "bastion-01"): "k.brandt", ("CVE-2024-6387", "web-02"): "t.reyes", ("CVE-2024-6387", "web-01"): "t.reyes", ("CVE-2022-41741", "media-01"): "t.reyes", ("CVE-2024-6387", LONG): "p.novak"}
def security(w=W41, **kw):
    h, n, u = three(answers(w, "CVE-2024-6387"))
    hero = f'''<section class="hero"><div class="hero-in"><div><p class="day">Friday, 25 December 2026, 07:40 UTC. You were here yesterday at 16:40</p>
<h1>1 finding came back since yesterday. <em>{len(w.exp)} are exposed.</em></h1>
<p class="say">4 of them are used in attacks, and <b>2 of those have no owner.</b> Start there.</p>
<div class="newrow"><a href="activity.html"><span class="is-x">{icon("again")}</span><b>1</b> came back</a><a href="activity.html"><span class="is-x">{icon("plus")}</span><b>0</b> new</a><a href="activity.html"><span class="is-g">{icon("v-resolved")}</span><b>1</b> proven repaired</a><a href="activity.html"><span class="is-u">{icon("no-read")}</span><b>1</b> machine lost</a></div></div>
<div class="askbox"><h2>Are we affected by a flaw?</h2><form action="cve.html"><label for="askcve">Any CVE, also one that is in the news today</label><div class="askrow"><input id="askcve" name="cve" type="search" placeholder="CVE-2024-3094" autocomplete="off"><button class="btn btn-main" type="submit">{icon("search")}<span>Look</span></button></div></form>
<ul class="asked"><li><a href="cve.html"><code>CVE-2024-6387</code></a><span class="a3"><span class="st2 is-x">{icon("v-exposed")}<span><b>{h}</b> have it</span></span><span class="st2 is-g">{icon("v-resolved")}<span><b>{n}</b> do not</span></span><span class="st2 is-u">{icon("ask")}<span><b>{u}</b> not known</span></span></span></li>
<li><a href="cve.html"><code>CVE-2024-3094</code></a><span class="a3"><span class="st2 is-g">{icon("v-resolved")}<span><b>34</b> do not</span></span><span class="st2 is-u">{icon("ask")}<span><b>7</b> not known</span></span></span></li></ul></div></div></section>'''
    top = sorted(w.exp, key=lambda x: (exof(x) != "used", -x["machine"]["net"] if exof(x) != "used" else 0, x["due"]))[:8]
    q = f'<div class="facts-r"><span>{icon("detections")}<b>42</b> signed yesterday 13:30</span><span class="is-u-t">{icon("alert")}1 detection failed on 2 machines</span></div>'
    body = f'''{views("Security")}{hero}
<div class="cols c-21"><div>{pane("What first?", matrix(w), "aim", "x", "Open findings by what attackers do and who can reach the machine. The number counts the exposed ones", cls="", foot=legend([(f'<span class="is-x">{icon("v-exposed")}</span>', "Exposed"), (f'<span class="is-u">{icon("v-unknown")}</span>', "Exposure unknown"), (f'<span class="is-u">{icon("v-noversion")}</span>', "Version unknown"), (f'<span class="is-s">{icon("v-stopped")}</span>', "Not exposed")]))}
{pane("Look at these first", ftable(top, ["m", "x", "p", "a", "d"]), "findings", "x", f"8 of {len(w.exp)} exposed findings", more("All findings", "findings.html"), cls="flush grpbox")}</div>
<div>{pane("Where we are blind", blind(w), "no-read", "u", f"{len(w.no)} machines were not checked. Their findings stay open", more("Logs", "logs.html"), id="not-checked")}
{pane("Last 24 hours", tightfeed(FEED[:5]), "activity", "", "", more("Activity", "activity.html"))}
{pane("Is the data fresh?", q, "detections", "", "", more("Content", "#"), id="content")}</div></div>'''
    return shell("Security", "Overview", body, w=w, **kw)

def mywork(w=W41, **kw):
    J = [("hot", "nginx", "1.18.0-6.1+deb11u3", "Debian 11", "Attackers can crash or take over the web server with a forged DNS answer. Exploit code is public.", '<span class="late">' + icon("clock") + "<span>31 days late</span></span>", [("edge-lb-02", "exposed", "To do", "31 days late"), ("edge-lb-01", "exposed", "To do", "due 21 Jan")],
          "sudo apt-get update && sudo apt-get install --only-upgrade nginx-common nginx-core", "Restarts nginx. Connections drop for a moment", "Take the line with <code>resolver</code> out of the nginx settings, if nothing needs it. The next scan sees it.", "code", 1, "m.okafor"),
         ("late-j", "openssh", "9.6_p1-r1", "Alpine 3.19", "Somebody on the network may take over the machine through the ssh server. Exploit code is public.", '<span class="late">' + icon("clock") + "<span>8 days late</span></span>", [("registry-01", "exposed", "To do", "8 days late")], "doas apk update && doas apk upgrade openssh && doas rc-service sshd restart", "Restarts the ssh server. Open sessions stay open", "", "code", 0, ""),
         ("", "openssh", "1:9.2p1-2+deb12u5", "Debian 12", "The same flaw. bastion-01 is reachable from the internet, so it comes before git-01.", "<b>8 January</b><br><span class=\"quiet\">in 14 days</span>", [("bastion-01", "exposed", "In progress", "due 8 Jan"), ("bastion-02", "affected_not_exposed", "In progress", "no date"), ("git-01", "affected_exposure_unknown", "To do", "no date")], "sudo apt-get update && sudo apt-get install --only-upgrade openssh-client openssh-server openssh-sftp-server", "Restarts the ssh server. Open sessions stay open", "", "code", 1, "k.brandt"),
         ("", "openssh", "1:9.6p1-3ubuntu13.8", "Ubuntu 24.04", "The same flaw on a machine that only the inside can reach.", "<b>15 January</b><br><span class=\"quiet\">in 21 days</span>", [("build-runner-01", "exposed", "To do", "due 15 Jan")], "sudo apt-get update && sudo apt-get install --only-upgrade openssh-client openssh-server openssh-sftp-server", "Restarts the ssh server. Open sessions stay open", "", "code", 0, "")]
    jobs = ""
    for i, (c, p, v, o, why, r, ms, cm, rs, alt, ex, net, wh) in enumerate(J):
        mm = "".join(f'<li><label class="check"><input type="checkbox" name="m" value="{n}"{" checked" if i == 0 else ""}><b>{n}</b></label>{verdict(k)}<span class="end quiet">{du}</span><span class="tag">{s}</span></li>' for n, k, s, du in ms)
        jobs += f'''<details class="job{" " + c if c else ""}"{" open" if i == 0 else ""}><summary><span class="no-n">{i+1}</span><div><h3>Install {p} {ver(v)}</h3><p class="why">on {pl(len(ms), "machine")} with {o}: {", ".join(m[0] for m in ms)}</p></div><div class="r-side">{r}</div>{icon("chevron")}</summary>
<div class="job-b"><p>{why}</p><p class="facts-r"><span>{exploit(ex)}</span>{f"<span>{icon(chr(103)+'lobe')}Reachable from the internet</span>" if net else f"<span>{icon('lock')}Inside only</span>"}<span>{icon("restart")}{rs}</span><span>{icon("user")}{f"{wh} works on it" if wh else "Nobody works on it yet"}</span></p>
<ol class="steps-n"><li><div><b>Run this on each machine</b>{cmd(cm)}</div></li><li><div><b>Say where it is done</b><ul class="todo-m">{mm}</ul><div class="actions gap-top">{btn(f"Installed on {pl(len(ms), chr(109) + chr(97) + chr(99) + chr(104) + chr(105) + chr(110) + chr(101))}", "check", "btn-main")}{btn("Take it", "user") if not wh else btn("Give it to somebody", "user")}{btn("Ask or comment", "comment", "btn-text")}</div></div></li>
<li><div><b>Provaset proves it</b><p class="quiet">A scan reads the version again tonight at 02:00 UTC, or now with <a href="#">Check again</a>. Until then it says "Waiting for a check".</p></div></li></ol>
{f'<p class="note fact">{icon("ask")}<span><b>You cannot install it this week?</b> {alt}</span></p>' if alt else ""}</div></details>'''
    when = [("x", "Late", "2", "nginx on edge-lb-02, openssh on registry-01"), ("q", "This week", "0", "Nothing is due before 8 January"), ("a", "By 8 January", "1", "openssh on bastion-01"), ("q", "Later", "2", "openssh on build-runner-01, nginx on edge-lb-01")]
    wb = "".join(f'<li class="wh-{t}"><h2>{a}</h2><b>{n}</b><p>{s}</p></li>' for t, a, n, s in when)
    hero = f'''<section class="hero"><div class="hero-in one"><div><p class="day">Team Platform, 18 machines. Friday, 25 December 2026</p><h1><em>2 updates are late.</em> 4 close everything that can be closed today.</h1></div><ol class="whenbar">{wb}</ol></div></section>'''
    wait = f'''<ul class="rows2"><li><div><b>openssh on edge-lb-03</b><span class="sub">k.brandt reported it done on 23 December. Nobody can prove it: the machine does not answer.</span></div>{st("wait", "Waiting", "u")}</li></ul>'''
    gone = "".join(f'<li>{icon("v-resolved")}<span>{t}</span><time>{x}</time></li>' for t, x in (("openssh on mail-relay-01", "18 Dec"), ("glibc on monitor-01", "16 Dec"), ("nginx on registry-01", "14 Dec"), ("sudo on git-01", "12 Dec")))
    no = f'<ul class="rows2"><li><div><b>build-runner-01, sudo</b><span class="sub">No vendor data for Ubuntu 24.04 in this detection</span></div>{verdict("version_unknown")}</li><li><div><b>backup-01, glibc and openssh</b><span class="sub">No vendor data for Rocky Linux 9.4</span></div>{verdict("version_unknown")}</li></ul>'
    body = f'''{views("My work", "Owner: Platform")}{hero}
<div class="cols c-21"><div><section aria-labelledby="todo"><div class="groupbar flat"><h2 id="todo">Install, in this order</h2><div>{btn("As a list", "download", "btn-s")}{btn("My remediation plan", "reports", "btn-s")}</div></div><div class="jobs">{jobs}</div></section></div>
<div>{pane("The scanner does not get in", blind(w, ("edge-lb-03", "build-runner-07", "dr-standby-01")), "no-read", "u", "3 of your machines. What is wrong on them is not known")}
{pane("Waiting for a check", wait, "wait", "k2", "Only a scan can set it to done")}
{pane("Gone, and proven", f"<ul class={chr(34)}gone{chr(34)}>{gone}</ul>", "v-resolved", "g", "Your last 14 days")}
{pane("Nothing to install yet", no, "ask", "u", "Listed, so that nobody takes them for good")}</div></div>'''
    return shell("My work", "Overview", body, who=("k.brandt", "Platform"), w=w, notes=2, **kw)
def build(kw={}):
    write("start-management.html", management(W41)); write("start-management-500.html", management(W500, palette="harbour")); write("start-security.html", security()); write("start-my-work.html", mywork())
if __name__ == "__main__": build()
