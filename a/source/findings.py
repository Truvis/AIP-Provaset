"""The list of findings: summary on top, quick filters, one choice of group, four numbers in each head."""
from ui import *
import start
VCOUNT = [("exposed", "x"), ("affected_exposure_unknown", "u"), ("version_unknown", "u"), ("potential", "u"), ("affected_not_exposed", "s"), ("accepted", "s")]
GROUPS = [("Attacks", "flag", "findings.html"), ("Machine", "machine", "findings-machine.html"), ("Owner", "team", "findings-owner.html"), ("Product", "box", "findings-product.html"), ("Scan", "scans", "findings-scan.html"), ("Detection", "detections", "#"), ("Update", "fixes", "#"), ("Due", "calendar", "#")]
PN = {"openssh": "OpenSSH", "nginx": "nginx", "glibc": "glibc", "sudo": "sudo", "cups-filters": "cups-browsed"}
def vbar(xs, nv=0, **k):
    c = Counter(vof(x) for x in xs); return bar([("x", c["exposed"], "Exposed"), ("xl", nv, "Exposed by version"), ("u", c["affected_exposure_unknown"] + c["version_unknown"] + c["potential"], "Not known"), ("s", c["affected_not_exposed"] + c["accepted"], "Held back")], **k)
def four(ex, kev, late, no):
    z = lambda i, n, t, w: f'<span class="{("is-" + t) if n else "z"}" title="{w}">{icon(i)}<b>{num(n)}</b><span class="vh">{w}</span></span>'
    return f'<div class="four">{z("v-exposed", ex, "x", "exposed")}{z("flag-on", kev, "x", "used in attacks")}{z("clock", late, "x", "late")}{z("no-read", no, "u", "machines not checked")}</div>'
def grp(title, sub, ic, tone, xs, open_, cols, hot=False, nv=0, body=None, nkev=0, nlate=0, no=None):
    ex = [x for x in xs if vof(x) == "exposed"]; kv = sum(1 for x in ex if exof(x) == "used") + nkev; lt = sum(1 for x in ex if x["due"] < TODAY) + nlate
    nn = len({x["machine"]["name"] for x in xs if x["machine"]["fail"]}) if no is None else no
    return f'<details class="grpbox{" g-hot" if hot else ""}"{" open" if open_ else ""}><summary>{tile(ic, tone)}<div><h2>{title}</h2><p>{sub}</p></div>{vbar(xs, nv, cls="fat", h=12)}{four(len(ex), kv, lt, nn)}{icon("chevron")}</summary>{body if body is not None else start.ftable(xs, cols, wide=True)}</details>'
def key(x): return (list(VL).index(vof(x)), x["due"] or dt.date(2099, 1, 1), x["machine"]["name"])
def bygroup(w, by):
    fs = sorted([x for x in w.fs], key=key); o = []
    if by == "Attacks":
        S = {"used": "Lists of CISA and the EU name these flaws, or somebody saw the attacks", "code": "Anybody can load the code. Nobody reports attacks", "none": "Sources were read today, none of them names it"}
        for k, ic, tone in (("used", "flag-on", "xs"), ("code", "code", "x"), ("none", "eye", "k3")):
            xs = [x for x in fs if exof(x) == k]; n = len({x["machine"]["name"] for x in xs}); o.append(grp(EX[k][0], f'{pl(len(xs), "finding")} on {pl(n, "machine")}. {S[k]}', ic, tone, xs, k != "none", ["m", "v", "p", "o", "a", "d"], hot=k == "used"))
    elif by == "Machine":
        g = defaultdict(list); [g[x["machine"]["name"]].append(x) for x in fs]
        for i, (m, xs) in enumerate(sorted(g.items(), key=lambda t: (-sum(exof(x) == "used" and vof(x) == "exposed" for x in t[1]), -sum(vof(x) == "exposed" for x in t[1]), t[0]))):
            q = xs[0]["machine"]; o.append(grp(hn(short(m)), f'{q["os"]}, {own(q["owner"])}{", reachable from the internet" if q["net"] else ""}{", <b>last read " + d(q["last"]) + "</b>" if q["fail"] else ""}', "machine", "x" if any(vof(x) == "exposed" for x in xs) else "u", xs, i < 2, ["m", "v", "x", "p", "a", "d"]))
    elif by == "Owner":
        g = defaultdict(list); [g[x["owner"]].append(x) for x in fs]; nm = Counter(m["owner"] for m in w.ms); nf = Counter(m["owner"] for m in w.no)
        for i, (ow, xs) in enumerate(sorted(g.items(), key=lambda t: (t[0] != "", -sum(x["due"] < TODAY for x in t[1] if vof(x) == "exposed"), t[0]))):
            o.append(grp(own(ow), f'{pl(len(xs), "finding")}, {pl(nm[ow], "machine")}' + ("" if ow else ". Nobody gets a message about them"), "team" if ow else "user", "" if ow else "u", xs, i < 2, ["m", "v", "x", "p", "a", "d"], no=nf[ow]))
    elif by == "Product":
        g = defaultdict(list); [g[x["fam"]].append(x) for x in fs]
        for i, (p, xs) in enumerate(sorted(g.items(), key=lambda t: (-sum(exof(x) == "used" and vof(x) == "exposed" for x in t[1]), -len(t[1])))):
            os_ = Counter(x["machine"]["os"] for x in xs if x["machine"]["osk"]); o.append(grp(PN.get(p, p), f'{pl(len(xs), "finding")}, {pl(len({x["id"] for x in xs}), "CVE")}, on {", ".join(list(os_)[:3])}{f" and {len(os_)-3} more systems" if len(os_) > 3 else ""}', "box", "", xs, i < 2, ["m", "v", "x", "p", "ver", "d"]))
    elif by == "Scan":
        g = defaultdict(list); [g[x["first"]].append(x) for x in fs]
        for i, (q, xs) in enumerate(sorted(g.items(), reverse=True)):
            web = [x for x in xs if x["machine"]["how"] == "HTTPS"]; o.append(grp(f"Scan of {q.day} {q:%B}, 02:00 UTC", f'Opened {pl(len(xs), "finding")} that {"is" if len(xs) == 1 else "are"} still there. {"SSH and web" if web else "SSH"}, by schedule', "scans", "k1", xs, i < 2, ["m", "v", "x", "p", "o", "d"]))
    return "".join(o)
def updates500(w, ow):
    """Second level: what to install, inside of one owner."""
    r = ""
    fx = [(f, [x for x in f["xs"] if x["owner"] == ow], [g for g in f["feed"] if any(m["owner"] == ow for m in g["machines"])]) for f in w.fix]; rows = []
    for f, xs, fd in fx:
        ms = {x["machine"]["name"] for x in xs} | {m["name"] for g in fd for m in g["machines"] if m["owner"] == ow}
        if not ms: continue
        nv = sum(len(g["cves"]) * sum(m["owner"] == ow for m in g["machines"]) for g in fd); ex = [x for x in xs if x["verdict"] == "exposed"]; k = sum(1 for x in ex if x["kev"]) + sum(sum(c["kev"] for c in g["cves"]) * sum(m["owner"] == ow for m in g["machines"]) for g in fd)
        due_ = min([x["due"] for x in ex] + [g["due"] for g in fd], default=None); rows.append((not k, -len(ex), due_ or dt.date(2099, 1, 1), f, len(ms), len(ex), nv, k, due_, len(xs) + nv, xs))
    rows.sort(key=lambda t: t[:3])
    for _, _, _, f, nm, ex, nv, k, du, n, xs in rows[:7]:
        late = f'<span class="late">{icon("clock")}<span>{(TODAY-du).days} days late</span></span>' if du and du < TODAY else f"{d(du)}" if du else ""
        r += f'<tr><td class="name"><div class="f-cell"><a href="#">Install {e(f["pkg"])}</a><span class="sub">{ver(e(f["ver"]))} {f["os"]}</span></div></td><td class="r" data-l="Machines">{nm}</td><td class="r" data-l="Exposed">{f"<b class=nx>{ex}</b>".replace("class=nx", "class=" + chr(34) + "nx" + chr(34)) if ex else 0}</td><td class="r" data-l="By version">{nv or 0}</td><td data-l="Attacks">{exploit("used", True) if k else ""}</td><td class="r" data-l="Closes">{n}</td><td data-l="Due">{late}</td></tr>'
    m_ = len(rows) - 7
    return f'<table class="tbl list stack"><colgroup><col><col class="w-88"><col class="w-88"><col class="w-88"><col class="w-128"><col class="w-88"><col class="w-128"></colgroup><thead><tr><th>Update</th><th class="r">Machines</th><th class="r">Exposed</th><th class="r">By version</th><th>Attacks</th><th class="r">Closes</th><th>Due</th></tr></thead><tbody>{r}</tbody></table>' + (f'<p class="pane-f">{more(f"{m_} more updates of this team", "#")}</p>' if m_ > 0 else "")
def owner500(w):
    o = ""; nm = Counter(m["owner"] for m in w.ms); nf = Counter(m["owner"] for m in w.no); rows = []
    for ow in nm:
        xs = [x for x in w.fs if x["owner"] == ow]; nv = sum(len(g["cves"]) * sum(m["owner"] == ow for m in g["machines"]) for g in w.feed); nk = sum(sum(c["kev"] for c in g["cves"]) * sum(m["owner"] == ow for m in g["machines"]) for g in w.feed)
        lt = sum(1 for x in xs if vof(x) == "exposed" and x["due"] < TODAY); rows.append((ow, xs, nv, nk, lt))
    rows.sort(key=lambda t: (-t[3] - sum(x["kev"] and vof(x) == "exposed" for x in t[1]), -t[4]))
    for i, (ow, xs, nv, nk, lt) in enumerate(rows): o += grp(own(ow), f'{num(len(xs)+nv)} findings on {nm[ow]} machines, {num(nv)} of them by version alone', "team" if ow else "user", "" if ow else "u", xs, i == 0, [], nv=nv, nkev=nk, body=updates500(w, ow) if i == 0 else "", no=nf[ow])
    return o
def page(w, by, big=False, **kw):
    c = Counter(vof(x) for x in w.fs); tot = len(w.fs) + w.nfeed; kev = len(w.kev) + w.kevfeed
    parts = [("x", c["exposed"], "Exposed")] + ([("xl", w.nfeed, "Exposed by version")] if big else []) + [("u", c["affected_exposure_unknown"], "Exposure unknown"), ("u", c["version_unknown"] + c["potential"], "Version unknown"), ("s", c["affected_not_exposed"], "Not exposed"), ("s", c["accepted"], "Risk accepted")]
    K = [("v-exposed", "x", c["exposed"], "Exposed")] + ([("v-byversion", "x", w.nfeed, "Exposed by version")] if big else []) + [("v-unknown", "u", c["affected_exposure_unknown"], "Exposure unknown"), ("v-noversion", "u", c["version_unknown"] + c["potential"], "Version unknown"), ("v-stopped", "s", c["affected_not_exposed"], "Not exposed"), ("v-accepted", "s", c["accepted"], "Risk accepted")]
    keys = "".join(f'<li><a href="#"><span class="st2 is-{t}">{icon(i)}</span><b>{num(n)}</b> {x}</a></li>' for i, t, n, x in K)
    noown = sum(1 for x in w.exp if not x["owner"]); net = sum(1 for x in w.exp if x["machine"]["net"]); new = sum(1 for x in w.open if x["days"] <= 7)
    Q = [("Used in attacks", kev, "flag-on", "x"), ("Late", len(w.late), "clock", "x"), ("On the internet", net, "globe", "x"), ("No owner", noown, "user", "u"), ("New this week", new, "plus", ""), ("Reported fixed", 1, "wait", "s"), ("Not checked", len(w.no), "no-read", "u")]
    quick = "".join(chip(f"{t} <b>{n}</b>", i, tn, "#") for t, n, i, tn in Q)
    segs = "".join(f'<a href="{h}"{" aria-current=" + chr(34) + "true" + chr(34) if t == by else ""}>{icon(i)}{t}</a>' for t, i, h in GROUPS)
    then = {"Owner": "Update" if big else "Severity", "Attacks": "Verdict", "Machine": "Verdict", "Product": "Verdict", "Scan": "Verdict"}[by]
    body = f'''<div class="head"><div><h1>Findings</h1><p class="lede">{num(tot)} findings on {len({x["machine"]["name"] for x in w.fs} | {m["name"] for g in w.feed for m in g["machines"]})} of {len(w.ms)} machines. {len(w.no)} were not checked last night and keep theirs.</p></div><div class="actions">{btn("Export", "download")}{btn("Save as a view", "pin")}{btn("Check again", "again", "btn-main")}</div></div>
<section class="sumbar" aria-label="All findings by verdict">{bar(parts, cls="fat", h=22)}<ul class="sumkeys">{keys}</ul></section>
<div class="quick" role="group" aria-label="Quick filters"><span class="lbl">Show only</span>{quick}{btn("All filters", "filter", "btn-s btn-text")}</div>
<div class="groupbar"><div><span class="lbl">Group by</span><nav class="segs" aria-label="Group by">{segs}</nav></div><div><label class="lbl" for="then">then by</label><select id="then" name="then" class="sel-s"><option>{then}</option><option>Machine</option><option>Nothing</option></select>{btn("Columns", "columns", "btn-s")}</div></div>
<div class="grp-h" aria-hidden="true"><span>Share of each verdict</span><span class="four"><span>Exposed</span><span>Attacks</span><span>Late</span><span>Not read</span></span></div>
<div class="groups">{owner500(w) if big else bygroup(w, by)}</div>'''
    return shell("Findings", "Findings", body, "All findings", w=w, **kw)
def none(w=W41, **kw):
    segs = "".join(f'<a href="{h}"{" aria-current=" + chr(34) + "true" + chr(34) if t == "Attacks" else ""}>{icon(i)}{t}</a>' for t, i, h in GROUPS)
    body = f'''<div class="head"><div><h1>Findings</h1><p class="lede">0 of 51 match 2 filters.</p></div><div class="actions">{btn("Save as a view", "pin")}</div></div>
<div class="quick" role="group" aria-label="Filters that are set"><span class="lbl">Show only</span>{chip("Used in attacks", "close", "", "findings.html").replace("<a class", "<a aria-current=" + chr(34) + "true" + chr(34) + " class", 1)}{chip("Owner: Workplace", "close", "", "findings.html").replace("<a class", "<a aria-current=" + chr(34) + "true" + chr(34) + " class", 1)}{btn("Clear all", "", "btn-s btn-text", "findings.html")}</div>
<div class="groupbar"><div><span class="lbl">Group by</span><nav class="segs" aria-label="Group by">{segs}</nav></div></div>
<section class="nil">{tile("findings", "k3")}<div><h2>No finding matches both filters</h2><p>None of the 5 findings of Workplace is about a flaw that is used in attacks. 2 of the 5 machines of Workplace were not checked last night, so this says nothing about them.</p><div class="actions">{btn("All findings of Workplace", "team", "", "findings-owner.html")}{btn("The 2 that were not checked", "no-read", "", "logs.html")}</div></div></section>'''
    return shell("Findings", "Findings", body, "All findings", w=w, **kw)
def build():
    write("findings-none.html", none())
    for by, n in (("Attacks", "findings"), ("Machine", "findings-machine"), ("Owner", "findings-owner"), ("Product", "findings-product"), ("Scan", "findings-scan")): write(n + ".html", page(W41, by))
    write("findings-owner-500.html", page(W500, "Owner", True))
if __name__ == "__main__": build()
