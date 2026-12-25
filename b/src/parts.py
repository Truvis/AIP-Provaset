"""Parts of a page. One function is one partial of html/template."""
import html, os, re, datetime as dt
from data import *
from ui import ICONS as OLD
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site")
e = lambda s: html.escape(str(s), quote=True)
num = lambda n: f"{n:,}"
IC = dict(OLD)
IC.update({
 "start": '<path d="M2.2 11.6a5.8 5.8 0 1 1 11.6 0M8 11.2l2.8-4M4.6 13.6h6.8"/>', "findings": '<circle cx="8" cy="8" r="5.8"/><circle class="f" cx="8" cy="8" r="2.5"/>',
 "fixes": '<path d="M13.4 5.2l-2.2 2.2-2.6-2.6 2.2-2.2a3.6 3.6 0 0 0-4.7 4.6L2.6 10.700a1.900 1.900 0 0 0 2.700 2.700l3.500-3.500a3.600 3.600 0 0 0 4.600-4.700z"/>',
 "machines": '<path d="M2.500 2.800h11v4.300h-11zM2.500 8.900h11v4.300h-11zM5 5h.2M5 11h.2M8 5h3M8 11h3"/>', "scans": '<path d="M8 8l4.100-4.100M13.800 8A5.800 5.800 0 1 1 8 2.200M10.800 8A2.800 2.800 0 1 1 8 5.200"/>',
 "work": '<path d="M2.300 2.800h3.200v10.400H2.300zM6.900 2.800h3.200v6H6.900zM11.500 2.800h2.200v8.200h-2.200z"/>', "activity": '<path d="M1.500 8.600h2.700l2-5.300 3 9.400 1.900-4.100h3.400"/>',
 "reports": '<path d="M3.700 2h5.800l2.800 2.800V14H3.700zM6 7.300h4M6 10.200h4"/>', "detections": '<circle cx="7" cy="7" r="4.700"/><path d="M10.500 10.500l3.400 3.400M4.900 7l1.500 1.500L9.200 5.700"/>',
 "settings": '<path d="M2 5h6.500M12 5h2M2 11h2M7.500 11H14"/><circle cx="10.200" cy="5" r="1.700"/><circle cx="5.700" cy="11" r="1.700"/>', "inbox": '<path d="M2.500 9.500l1.700-6.200h7.600l1.700 6.200v3.700h-11zM2.500 9.500h3.200l.9 1.700h2.800l.9-1.700h3.200"/>',
 "user": '<circle cx="8" cy="5.300" r="2.800"/><path d="M2.700 13.600c.5-3 2.500-4.300 5.300-4.300s4.800 1.300 5.300 4.300"/>', "comment": '<path d="M2.300 3h11.400v7.800H7.600L4.700 13.300v-2.500H2.300z"/>', "calendar": '<path d="M2.500 3.700h11v9.800h-11zM2.500 6.800h11M5.300 2v2.400M10.700 2v2.400"/>',
 "link": '<path d="M6.700 9.300l2.600-2.600M7 4.700l1.500-1.500a2.900 2.900 0 0 1 4.200 4.200L11.200 9M9 11.300l-1.500 1.500a2.900 2.900 0 0 1-4.200-4.200L4.800 7"/>', "ticket": '<path d="M2 4.300h12v2.300a1.500 1.500 0 0 0 0 2.900v2.200H2V9.500a1.500 1.500 0 0 0 0-2.900zM9.500 4.300v7.400"/>',
 "eye": '<path d="M1.500 8S4 3.700 8 3.700 14.500 8 14.500 8 12 12.300 8 12.300 1.500 8 1.500 8z"/><circle cx="8" cy="8" r="1.900"/>', "code": '<path d="M5.300 4.700L2 8l3.300 3.300M10.700 4.700L14 8l-3.300 3.300M9 3.300L7 12.700"/>', "terminal": '<path d="M2 3h12v10H2zM4.700 6l2 2-2 2M8.300 10h3"/>', "log": '<path d="M2.500 3.500h1M6 3.500h7.500M2.500 6.500h1M6 6.500h5M2.500 9.500h1M6 9.500h7.500M2.500 12.500h1M6 12.500h3.500"/>',
 "pin": '<path d="M5.500 2.500h5l-.8 4 2 2.300H4.300l2-2.300zM8 8.800v4.900"/>', "filter": '<path d="M2 3.500h12L9.500 8.700v4.500l-3-1.500v-3z"/>', "restart": '<path d="M8 1.900v4.600M4.700 3.600a5.400 5.400 0 1 0 6.600 0"/>', "wait": '<path d="M4 2.300h8M4 13.700h8M4.800 2.300c0 3 6.400 4.300 6.400 8v3.400M11.200 2.300c0 3-6.400 4.300-6.400 8v3.400"/>',
 "bright": '<circle cx="8" cy="8" r="5.800"/><path class="f" d="M8 2.200a5.800 5.800 0 0 1 0 11.600z"/>', "palette": '<path d="M8 2.200a5.800 5.800 0 1 0 0 11.600c1.200 0 1.500-.9 1.100-1.800-.5-1.100.2-2 1.400-2h1.700c1 0 1.600-.7 1.600-1.800C13.800 4.800 11.200 2.200 8 2.200z"/><path d="M5 7.200h.1M7 4.900h.1M10 5.300h.1"/>', "box": '<path d="M2.500 5L8 2.200 13.500 5v6L8 13.800 2.500 11zM2.500 5L8 7.800 13.500 5M8 7.800v6"/>',
 "globe": '<circle cx="8" cy="8" r="5.800"/><path d="M2.200 8h11.600M8 2.200c3.400 3.600 3.400 8 0 11.600M8 2.200c-3.400 3.600-3.400 8 0 11.600"/>', "question": '<circle cx="8" cy="8" r="5.900"/><path d="M6.200 6.300c.1-1.200 1-1.800 1.900-1.800s1.800.6 1.800 1.600c0 1.500-1.900 1.500-1.900 2.900M8 11.200v.2"/>', "up2": '<path d="M8 13V3.500M4.200 7.300L8 3.500l3.800 3.800"/>', "bolt": '<path d="M9.300 1.800L3.700 9h4l-1 5.200L12.300 7h-4z"/>',
 "layers": '<path d="M8 2.300l6 3-6 3-6-3zM2 8l6 3 6-3M2 10.800l6 3 6-3"/>', "discovery": '<circle cx="7" cy="7" r="4.700"/><path d="M10.500 10.500l3.400 3.400M7 5v4M5 7h4"/>', "more": '<path d="M3.500 8h.2M7.900 8h.2M12.300 8h.2" stroke-width="2.2"/>', "group": '<path d="M2.300 3h5v4.300h-5zM2.300 9.300h11.400M2.300 12.500h11.400M9.500 3.700h4.200M9.500 6.500h4.200"/>', "wall": '<path d="M1.800 3h12.400v8H1.800zM5.500 13.500h5"/>',
 "tick": '<path d="M3 8.500l3.300 3.300L13 4.700"/>', "route": '<circle cx="3.700" cy="12" r="1.700"/><circle cx="12.300" cy="4" r="1.700"/><path d="M5.400 12h4.300a2 2 0 0 0 0-4H6.300a2 2 0 0 1 0-4h4.300"/>'})
def ic(n, cls=""): return f'<svg class="i{" " + cls if cls else ""}" viewBox="0 0 16 16" aria-hidden="true">{IC[n]}</svg>'
VERD = {"exposed": ("v-exposed", "Exposed"), "byver": ("v-byversion", "Exposed by version"), "unknown": ("v-unknown", "Exposure unknown"), "noversion": ("v-noversion", "Version unknown"), "banner": ("v-banner", "Potential"), "stopped": ("v-stopped", "Not exposed"), "resolved": ("v-resolved", "Resolved")}
def verdict(v): i, t = VERD[v]; return f'<span class="v v-{v}">{ic(i)}{t}</span>'
ATT = {"used": ("flag", "Used in attacks"), "code": ("code", "Exploit code public"), "none": ("eye", "No report found"), "unknown": ("question", "Not known")}
def attack_(a, short=False):
    i, t = ATT[a]
    if a in ("none", "unknown"): return f'<span class="{"qq" if a == "none" else "late"}">{t}</span>'
    return f'<span class="chip {a}">{ic(i)}{("Used" if a == "used" else "Code public") if short else t}</span>'
def level(p):
    n = 4 - PO.index(p); b = "".join(f'<rect class="{"on" if i < n else "off"}" x="{i * 3.7:.1f}" y="{8 - i * 2.4:.1f}" width="2.6" height="{4 + i * 2.4:.1f}" rx=".8"/>' for i in range(4))
    return f'<span class="lv {p}"><svg viewBox="0 0 14 12" aria-hidden="true">{b}</svg>{p.capitalize()}</span>'
def host(n, href="machine.html"):
    a, dot, b = n.partition(".")
    return f'<a class="host" href="{href}">{"<wbr>".join(re.sub(r"([-.])", r"\1|", e(a)).split("|"))}' + (f'<span>.<wbr>{"<wbr>".join(re.sub(r"([-.])", r"\1|", e(b)).split("|"))}</span>' if b else "") + '</a>'
def short(n): return e(n.partition(".")[0])
def day(d, y=False): return f"{d.day} {d:%b}" + (f" {d.year}" if d.year != TODAY.year or y else "")
def due(d):
    if not d: return ""
    k = (d - TODAY).days
    return f'<span class="late">{day(d)}, {-k} day{"s" if k != -1 else ""} late</span>' if k < 0 else f'{day(d)} <span class="q">in {k} day{"s" if k != 1 else ""}</span>'
def ver(a, b=None):
    """The part that differs from the other version is strong. A number is never split."""
    if not a: return '<span class="q">No vendor data</span>'
    if not b or a == b: return f'<span class="ver">{e(a)}</span>'
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]: i += 1
    if i == len(a): return f'<span class="ver">{e(a)}</span>'
    while i and a[i - 1].isdigit() and a[i].isdigit(): i -= 1
    return f'<span class="ver">{e(a[:i])}<b>{e(a[i:])}</b></span>'
AVC = {"Platform": 1, "Containers": 2, "Stores": 3, "Web": 4, "Data": 5, "Payments": 6, "Workplace": 5}
PEOPLE = {"M. Okafor": ("MO", 1), "J. Hale": ("JH", 4), "S. Brandt": ("SB", 2), "T. Nakamura": ("TN", 3), "L. Costa": ("LC", 6), "A. Moreau": ("AM", 5), "R. Lindqvist": ("RL", 3), "P. Ahmadi": ("PA", 1)}
def av(p, s=False, team=False):
    if not p: return f'<span class="av none{" s" if s else ""}" aria-hidden="true">?</span>'
    i, c = PEOPLE.get(p, (p[:2].upper(), AVC.get(p, 5)))
    return f'<span class="av a{c}{" s" if s else ""}{" team" if team else ""}" aria-hidden="true">{i}</span>'
def btn(t, cls="", icon=None, href="#", tag="a"): 
    c = f'class="btn{" " + cls if cls else ""}"'
    return f'<a {c} href="{href}">{ic(icon) if icon else ""}{t}</a>' if tag == "a" else f'<button {c} type="button">{ic(icon) if icon else ""}{t}</button>'
def cmd(c): return f'<div class="cmdline"><code>{e(c)}</code><button class="btn s" type="button" data-copy>{ic("copy")}<span>Copy</span></button></div>'
def panel(title, icon, body, cls="", end="", cnt="", foot="", id=""):
    return f'<section class="p {cls}"{f" id={chr(34)}{id}{chr(34)}" if id else ""}><div class="p-h">{ic(icon)}<h2>{title}</h2>{f"<span class=cnt>{cnt}</span>".replace("class=cnt", chr(99) + "lass=" + chr(34) + "cnt" + chr(34)) if cnt else ""}{f"<div class={chr(34)}end{chr(34)}>{end}</div>" if end else ""}</div>{body}{f"<p class={chr(34)}foot{chr(34)}>{foot}</p>" if foot else ""}</section>'
def bar(parts, cls="", label="", total=None):
    """One whole, split. parts: (class, amount, name). Gap of 2 px in the colour of the surface."""
    tot = total or sum(p[1] for p in parts) or 1; W_ = 1000; x = 0; o = []
    vis = [p for p in parts if p[1]]; gap = 4
    for c, n, t in vis:
        w = max(n / tot * (W_ - gap * (len(vis) - 1)), 5); o.append(f'<rect class="{c}" x="{x:.1f}" y="0" width="{w:.1f}" height="10" data-tip="{e(t)}|{num(n)}"/>'); x += w + gap
    if total: o.insert(0, f'<rect class="g-track" width="1000" height="10"/>')
    return f'<div class="bar {cls}"><svg viewBox="0 0 {max(x - gap, 1000):.0f} 10" preserveAspectRatio="none" role="img" aria-label="{e(label or ", ".join(f"{t} {n}" for _, n, t in vis))}">{"".join(o)}</svg></div>'
STN = {"xa": "Exposed, used in attacks", "x": "Exposed", "va": "Old version of something attackers use", "v": "Exposed by version", "u": "Not decided", "s": "Affected, not exposed", "o": "Nothing open", "n": "Not checked", "nx": "Not checked, exposed before"}
def sq(c, t, b=False): return f'<span><svg class="sq{" b" if b else ""}" viewBox="0 0 10 10" aria-hidden="true"><rect class="{c}" width="10" height="10" rx="1.5"/></svg>{t}</span>'
def cells(ms, cls="cells"): return f'<div class="{cls}" aria-hidden="true">' + "".join(f'<i class="k-{m["st"]}" data-m="{short(m["name"])}"></i>' for m in ms) + '</div>'
def k(c, t, n=None, href=None): b = f'<i class="k-{c}" aria-hidden="true"></i><span>{t}{f" <b>{num(n)}</b>" if n is not None else ""}</span>'; return f'<a href="{href}">{b}</a>' if href else f'<span>{b}</span>'
def line(vals, W=560, H=150, ymax=None, ticks=(0, 40, 80), labels=("26 Nov", "10 Dec", "25 Dec"), note=None, id="", wash=True, tip=None, pad=30):
    n = len(vals); ymax = ymax or max(vals); X = lambda i: pad + i * (W - pad - 14) / (n - 1); Y = lambda v: 10 + (H - 34) * (1 - v / ymax)
    o = "".join(f'<path class="{"base" if t == 0 else "ax"}" d="M{pad} {Y(t):.1f}H{W}"/><text x="{pad - 7}" y="{Y(t) + 4:.1f}" text-anchor="end">{t}</text>' for t in ticks)
    p = " ".join(f"{X(i):.1f} {Y(v):.1f}" for i, v in enumerate(vals))
    if wash: o += f'<path class="wash" d="M{X(0):.1f} {Y(0):.1f} L{p} L{X(n - 1):.1f} {Y(0):.1f}Z"/>'
    if note: i, t = note; o += f'<path class="mk" d="M{X(i):.1f} 8V{Y(0):.1f}"/><text x="{X(i) - 6:.1f}" y="16" text-anchor="end">{t}</text>'
    o += f'<path class="ln" d="M{p}"/><circle class="dot" cx="{X(n - 1):.1f}" cy="{Y(vals[-1]):.1f}" r="5"/><text class="v" x="{X(n - 1) + 4:.1f}" y="{Y(vals[-1]) - 11:.1f}" text-anchor="end">{vals[-1]}</text>'
    for i, a in ((0, "start"), (n // 2, "middle"), (n - 1, "end")): o += f'<text x="{X(i) + (6 if i == n - 1 else 0):.1f}" y="{H - 5}" text-anchor="{a}">{labels[[0, n // 2, n - 1].index(i)]}</text>'
    if tip: o += "".join(f'<rect class="hit" x="{X(i) - 9:.1f}" y="0" width="18" height="{H - 22}" data-tip="{e(tip(i))}"/>' for i in range(n))
    return f'<svg class="plot" viewBox="0 0 {W} {H}" role="img" aria-label="Line from {vals[0]} to {vals[-1]}">{o}</svg>'
def cols(vals, W=560, H=90, ymax=None, ticks=(0, 40), cls="g-u", last="", pad=30, tip=None):
    n = len(vals); ymax = ymax or max(vals); s = (W - pad - 4) / n; Y = lambda v: 8 + (H - 12) * (1 - v / ymax)
    o = "".join(f'<path class="{"base" if t == 0 else "ax"}" d="M{pad} {Y(t):.1f}H{W}"/><text x="{pad - 7}" y="{Y(t) + 4:.1f}" text-anchor="end">{t}</text>' for t in ticks)
    for i, v in enumerate(vals):
        w = min(s - 3, 18); x = pad + 2 + i * s; h = Y(0) - Y(v); r = min(3, h / 2)
        o += f'<path class="{cls}" d="M{x:.1f} {Y(0):.1f}v{-(h - r):.1f}q0 {-r} {r} {-r}h{w - 2 * r:.1f}q{r} 0 {r} {r}v{h - r:.1f}z"{f" data-tip={chr(34)}{e(tip(i))}{chr(34)}" if tip else ""}/>'
    if last: o += f'<text class="v" x="{W}" y="{Y(vals[-1]) - 6:.1f}" text-anchor="end">{last}</text>'
    return f'<svg class="plot" viewBox="0 0 {W} {H}" role="img" aria-label="Columns, last value {vals[-1]}">{o}</svg>'
def waterfall(rows, W=470, H=190, lo=30, hi=66):
    n = len(rows); s = W / n; Y = lambda v: 14 + (H - 62) * (1 - (v - lo) / (hi - lo)); cur = 0; o = f'<path class="base" d="M0 {Y(lo):.1f}H{W}"/>'
    for i, (t, v, kind) in enumerate(rows):
        x = i * s + s * .2; w = s * .6
        if kind == "tot": y1, y2 = Y(v), Y(lo); cur = v; lab = str(v); c = "tot"
        else: y1, y2 = Y(max(cur, cur + v)), Y(min(cur, cur + v)); lab = f"+{v}" if v > 0 else f"\u2212{-v}"; c = "up" if v > 0 else "down"; nxt = cur + v
        o += f'<rect class="{c}" x="{x:.1f}" y="{y1:.1f}" width="{w:.1f}" height="{max(2, y2 - y1):.1f}" rx="2" data-tip="{e(t.replace("|", " "))}|{lab}"/><text class="v" x="{x + w / 2:.1f}" y="{y1 - 5:.1f}" text-anchor="middle">{lab}</text>'
        if kind != "tot": cur = nxt
        if i < n - 1: o += f'<path class="ax" d="M{x + w:.1f} {Y(cur):.1f}H{x + s:.1f}"/>'
        for j, l in enumerate(t.split("|")): o += f'<text x="{x + w / 2:.1f}" y="{H - 30 + j * 14}" text-anchor="middle">{e(l)}</text>'
    return f'<svg class="plot" viewBox="0 0 {W} {H}" role="img" aria-label="From {rows[0][1]} to {rows[-1][1]}: {e(", ".join(t.replace("|", " ") + " " + str(v) for t, v, _ in rows[1:-1]))}">{o}</svg>'

NAV = [("start", "Start", "security.html"), ("findings", "Findings", "findings.html"), ("fixes", "Fixes", "work.html"), ("machines", "Machines", "machine.html"), ("scans", "Scans", "log.html"), ("work", "Work", "board.html"), ("activity", "Activity", "activity.html"), ("reports", "Reports", "report.html"), ("detections", "Detections", "cve.html")]
LOGO = '<svg viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="3.2" aria-hidden="true"><path d="M7 27V5h10a7 7 0 0 1 0 14H12"/><circle cx="24.5" cy="25" r="2.6" fill="currentColor" stroke="none"/></svg>'
HATCH = '<svg width="0" height="0" class="sr" aria-hidden="true"><defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><path d="M1.500 0V6"/></pattern><pattern id="hatchd" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><path d="M1.500 0V6"/></pattern></defs></svg>'
def page(name, title, body, nav, palette="harbour", theme="light", wall=False, extra="", blind="<b>38 of 500</b> not checked", last="Scan today, <b>05:12 UTC</b>"):
    rail = lambda i, t, h, n="": f'<li><a href="{h}"{" aria-current=" + chr(34) + "page" + chr(34) if i == nav else ""}>{ic(i)}{t}{n}</a></li>'
    head = f'''<!DOCTYPE html>
<html lang="en" data-palette="{palette}" data-theme="{theme}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{e(title)} | Provaset</title>
<link rel="stylesheet" href="css/themes.css"><link rel="stylesheet" href="css/app.css"><script src="js/app.js"></script></head>'''
    if wall: t = f'{head}<body class="wallb">{HATCH}{body}</body></html>'
    else:
        t = f'''{head}<body>{HATCH}<a class="skip" href="#main">Skip to the content</a><div class="frame">
<nav class="rail" aria-label="Main"><a class="logo" href="security.html" aria-label="Provaset, start page">{LOGO}</a><ul>{"".join(rail(i, t_, h, '<span class="n"><span class="sr">, for you: </span>2</span>' if i == "work" else "") for i, t_, h in NAV)}</ul><ul class="low">{rail("settings", "Settings", "appearance.html")}</ul></nav>
<div class="desk"><header class="cmd"><a class="phone-top logo-p" href="security.html">{LOGO}Provaset</a>
<form class="find" role="search">{ic("search")}<label class="sr" for="q">Find a machine, a CVE, a package or a person</label><input id="q" type="search" name="q" placeholder="Machine, CVE, package, person" data-find><kbd aria-hidden="true">/</kbd></form>
<div class="data"><span class="opt">{ic("clock")}<span>{last}</span></span><a class="warn" href="security.html#blind">{ic("no-read")}<span>{blind}</span></a><a class="opt" href="security.html#content">{ic("detections")}<span>Content <b>42</b>, 18 hours old</span></a></div>
<a class="round phone-only" href="findings.html" aria-label="Search">{ic("search")}</a>
<button class="round t" type="button" data-theme-next aria-label="Switch light and dark">{ic("bright")}</button><a class="round" href="activity.html" aria-label="For me, 3 new">{ic("inbox")}</a>
<details class="me"><summary>{av("J. Hale")}<span class="sr">J. Hale, your account</span></summary><div class="pop"><p>J. Hale, operator<br>Sample data, nothing here is scanned</p><a href="appearance.html">{ic("palette")}Appearance</a><a href="security.html">{ic("start")}Start page: Security</a><a href="wall.html">{ic("wall")}Wall screen</a><a href="#">{ic("lock")}Sign out</a></div></details></header>
<main class="sheet" id="main">{body}</main></div></div>
<nav class="tabbar" aria-label="Main, short">{"".join(f'<a href="{h}"{" aria-current=" + chr(34) + "page" + chr(34) if i == nav else ""}>{ic(i)}{t_}</a>' for i, t_, h in (NAV[0], NAV[1], NAV[5], NAV[3], ("more", "More", "appearance.html")))}</nav>{extra}</body></html>'''
    t = re.sub(r"(\d)\.(\d)00(?=\D)", r"\1.\2", t) if False else t
    for b in ("\u2014", " style=", "<script>", "onclick", ">None<", "compliant", "finding(s)", "not exploited"): assert b not in t.lower() or b == ">None<" and b not in t, (name, b, t[max(0, t.lower().find(b) - 100):t.lower().find(b) + 60])
    ids = re.findall(r'\sid="([^"]+)"', t); d = {i for i in ids if ids.count(i) > 1}; assert not d, (name, d)
    open(f"{OUT}/{name}.html", "w").write(t)
def views(cur, end=""):
    V = [("Management", "management.html", "reports"), ("Programme", "#", "route"), ("Security", "security.html", "findings"), ("My work", "work.html", "fixes"), ("Audit", "#", "tick")]
    return f'<div class="views"><nav class="seg" aria-label="Start page for">{"".join(f"<a href={chr(34)}{h}{chr(34)}" + (" aria-current=" + chr(34) + "page" + chr(34) if t == cur else "") + f">{ic(i)}{t}</a>" for t, h, i in V)}</nav><div class="end">{end}</div></div>'
