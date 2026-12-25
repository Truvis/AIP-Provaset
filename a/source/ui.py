"""Icons, marks, charts and the frame. Each function is one partial of html/template.
Icons, verdict marks and the chain come from the present console (design/README.md)."""
import html, os, re, sys, datetime as dt
from collections import Counter, defaultdict
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE + "/work")
from data import W41, W500
from sample41 import TODAY, NOW, LONG, DET, REVIEWED
e = lambda s: html.escape(str(s), quote=True)
f_ = 'class="f" '
ICONS = {
 "v-exposed": f'<circle {f_}cx="8" cy="8" r="6.75"/>', "v-byversion": '<circle cx="8" cy="8" r="5.5" stroke-width="2.5"/>',
 "v-unknown": f'<circle cx="8" cy="8" r="6"/><path {f_}d="M8 2a6 6 0 0 1 0 12z"/>', "v-stopped": '<circle cx="8" cy="8" r="6"/><path d="M4.5 8h7"/>',
 "v-noversion": '<circle cx="8" cy="8" r="6" stroke-dasharray="2.1 2.6" stroke-linecap="butt"/>', "v-banner": f'<circle cx="8" cy="8" r="6"/><circle {f_}cx="8" cy="8" r="2.25"/>',
 "v-resolved": '<circle cx="8" cy="8" r="6"/><path d="M5.4 8.2l1.8 1.8 3.4-3.8"/>', "v-accepted": '<circle cx="8" cy="8" r="6"/><path d="M6.4 5.8v4.4M9.6 5.8v4.4"/>', "v-alarm": '<circle cx="8" cy="8" r="6"/><path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4"/>',
 "flag": '<path d="M3.5 14V2.5h8.5l-2 3 2 3H3.5"/>', "flag-on": f'<path d="M3.5 14V2.5"/><path {f_}d="M3 2h10l-2.200 3.500L13 9H3z"/>',
 "search": '<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/>', "chevron": '<path d="M4 6l4 4 4-4"/>', "next": '<path d="M6 4l4 4-4 4"/>', "prev": '<path d="M10 4L6 8l4 4"/>',
 "down": '<path d="M8 3v10M4.5 9.5L8 13l3.5-3.5"/>', "up": '<path d="M8 13V3M4.5 6.5L8 3l3.5 3.5"/>', "copy": '<path d="M5.5 5.5h8v8h-8zM10.5 5.5v-3h-8v8h3"/>',
 "check": '<path d="M3 8.5l3.2 3.2L13 4.8"/>', "close": '<path d="M4 4l8 8M12 4l-8 8"/>', "plus": '<path d="M8 3v10M3 8h10"/>', "again": '<path d="M13 8a5 5 0 1 1-1.6-3.7M13 2.5v3h-3"/>',
 "key": '<circle cx="5" cy="11" r="2.75"/><path d="M7 9l6-6M10.5 5.5l2 2"/>', "lock": '<path d="M3.5 7.5h9v6h-9zM5.5 7V5a2.5 2.5 0 0 1 5 0v2"/>', "clock": '<circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.5 1.5"/>',
 "team": '<circle cx="6" cy="5.5" r="2.5"/><path d="M1.75 13.5c0-2.6 1.9-4 4.25-4s4.25 1.4 4.25 4M10.5 3.2a2.5 2.5 0 0 1 0 4.6M12 10c1.4.5 2.25 1.7 2.25 3.5"/>',
 "no-read": '<path d="M2.5 8h3M10.5 8h3M7 4.5L9 11.5"/>', "alert": f'<path d="M8 2.5l6 11H2zM8 6.5v3.2"/><circle {f_}cx="8" cy="11.6" r=".9"/>',
 "machine": '<path d="M2.5 3.5h11v4h-11zM2.5 8.5h11v4h-11z"/><path d="M5 5.5h.01M5 10.5h.01"/>', "file": '<path d="M3.5 2h6l3 3v9h-9zM9.5 2v3h3"/>',
 "download": '<path d="M8 2.5v8M4.5 7.5L8 11l3.5-3.5M3 13.5h10"/>', "external": '<path d="M9.5 2.5h4v4M13.5 2.5L7.5 8.5M11.5 9v4.5h-9v-9H7"/>', "columns": '<path d="M2.5 3h11v10h-11zM6.2 3v10M9.8 3v10"/>',
 "menu": '<path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11"/>', "light": '<circle cx="8" cy="8" r="2.75"/><path d="M8 1.75v1M8 13.25v1M1.75 8h1M13.25 8h1M3.6 3.6l.7.7M11.7 11.7l.7.7M3.6 12.4l.7-.7M11.7 4.3l.7-.7"/>', "dark": '<path d="M13.2 9.8A5.75 5.75 0 0 1 6.2 2.8a5.75 5.75 0 1 0 7 7z"/>',
 # new in this direction, drawn on the same grid
 "overview": '<path d="M2.5 2.5h5v6h-5zM2.5 11h5v2.5h-5zM10 2.5h3.5V6H10zM10 8.5h3.5v5H10z"/>', "activity": '<path d="M1.75 8.5h2.7L6.500 3.500l3 9.500 2-4.500h2.750"/>',
 "work": '<path d="M2.500 3h3v9.500h-3zM6.500 3h3v5.500h-3zM10.500 3h3v7.500h-3z"/>', "fixes": '<path d="M13.6 4.900a3.300 3.300 0 0 1-4.500 3.800l-4.500 4.500a1.300 1.300 0 0 1-1.900-1.900l4.500-4.500a3.300 3.300 0 0 1 3.900-4.400L9.300 4.300l.4 1.900 1.900.400z"/>',
 "findings": f'<circle {f_}cx="3.500" cy="4" r="1.700"/><circle cx="3.500" cy="12" r="1.200"/><path d="M7.500 4H14M7.500 8H14M7.500 12H14"/><circle cx="3.500" cy="8" r="1.200"/>',
 "scans": '<path d="M2.500 5.500v-3h3M10.500 2.500h3v3M13.500 10.500v3h-3M5.500 13.500h-3v-3M2.500 8h11"/>', "reports": '<path d="M3 2h7l3 3v9H3zM5.500 11.500V9M8 11.500V6.500M10.500 11.500V8"/>',
 "detections": f'<circle cx="4.500" cy="8" r="2.500"/><path d="M7 8h2.500"/><circle {f_}cx="12" cy="8" r="2.500"/>', "settings": '<path d="M2.500 4.500h5.500M12 4.500h1.500M2.500 11.500H4M8 11.500h5.500"/><circle cx="10" cy="4.500" r="1.700"/><circle cx="6" cy="11.500" r="1.700"/>',
 "bell": '<path d="M3.500 11.500h9c-1-1-1.300-2-1.300-4.300a3.200 3.200 0 0 0-6.400 0c0 2.300-.3 3.300-1.300 4.300zM6.800 13.800h2.400"/>', "user": '<circle cx="8" cy="5.500" r="2.750"/><path d="M2.750 14c.3-3 2.300-4.500 5.250-4.500s4.950 1.500 5.250 4.500"/>',
 "globe": '<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2.500 2.200 2.500 9.800 0 12M8 2c-2.500 2.200-2.500 9.800 0 12"/>', "box": '<path d="M2.500 5L8 2l5.500 3v6L8 14l-5.500-3zM2.500 5L8 8l5.500-3M8 8v6"/>',
 "tag": f'<path d="M2.500 2.500h5.200l6 6-5.200 5.200-6-6z"/><circle {f_}cx="5.400" cy="5.400" r="1"/>', "calendar": '<path d="M2.500 3.500h11v10h-11zM2.500 6.700h11M5.500 2v2.500M10.500 2v2.500"/>',
 "comment": '<path d="M2.500 3h11v8H8l-3 2.700V11H2.500z"/>', "link": '<path d="M6.500 9.500l3-3M7.300 4.900l1.400-1.400a2.700 2.700 0 0 1 3.800 3.800l-1.400 1.400M8.700 11.100l-1.400 1.400a2.700 2.700 0 0 1-3.800-3.800l1.400-1.400"/>',
 "eye": '<path d="M1.500 8C3 5.200 5.300 3.800 8 3.800S13 5.200 14.500 8C13 10.800 10.700 12.200 8 12.200S3 10.800 1.500 8z"/><circle cx="8" cy="8" r="2"/>', "terminal": '<path d="M2 3h12v10H2zM4.500 6l2 2-2 2M8.500 10.300h3"/>',
 "filter": '<path d="M2 3.500h12L9.500 8.700v4.300l-3-1.500V8.700z"/>', "layers": '<path d="M8 2.200l6 3.100-6 3.100-6-3.100zM2.500 8.300L8 11.200l5.500-2.900M2.500 11.200L8 14l5.500-2.800"/>',
 "pin": '<path d="M6 2h4l-.6 4.200 2.400 2.300v1H4.200v-1l2.400-2.300zM8 9.500V14"/>', "case": '<path d="M2 5h12v8.500H2zM5.500 5V2.800h5V5M2 8.800h12"/>', "aim": '<circle cx="8" cy="8" r="4.500"/><path d="M8 1.500v3M8 11.500v3M1.500 8h3M11.500 8h3"/>',
 "clip": '<path d="M3.500 3.500h9v10.500h-9zM6 2h4v2.800H6zM6 8h4M6 10.800h4"/>', "trend": '<path d="M2 2.500v11h12M4.500 10l3-3.500 2.200 2L13.500 4"/>',
 "palette": f'<path d="M8 2a6 6 0 1 0 0 12c1.200 0 1.600-.8 1.300-1.600-.4-1 .1-1.900 1.200-1.900H12a2 2 0 0 0 2-2C14 4.600 11.300 2 8 2z"/><circle {f_}cx="5.200" cy="6.700" r="1"/><circle {f_}cx="8" cy="4.900" r="1"/><circle {f_}cx="10.800" cy="6.500" r="1"/>',
 "code": '<path d="M5.500 4.500L2 8l3.500 3.500M10.500 4.500L14 8l-3.500 3.500"/>', "ticket": '<path d="M2 4.500h12V7a1.200 1.200 0 0 0 0 2.300v2.200H2V9.300A1.200 1.200 0 0 0 2 7zM9.500 5.500v5"/>',
 "ask": f'<circle cx="8" cy="8" r="6"/><path d="M6.200 6.500a1.900 1.900 0 1 1 2.600 1.800c-.6.200-.8.500-.8 1"/><circle {f_}cx="8" cy="11.300" r=".9"/>', "log": '<path d="M2.500 3.500h4M2.500 6.500h8M2.500 9.500h6M2.500 12.500h10"/>',
 "book": '<path d="M3 12V3.500A1 1 0 0 1 4 2.500h9v11H4.500A1.500 1.500 0 0 1 3 12a1.500 1.500 0 0 1 1.500-1.500H13M6 5.500h4"/>', "route": '<circle cx="3.500" cy="12" r="1.700"/><circle cx="12.500" cy="4" r="1.700"/><path d="M5.200 12H9a2 2 0 0 0 0-4H7a2 2 0 0 1 0-4h3.800"/>',
 "more": f'<circle {f_}cx="3.500" cy="8" r="1.300"/><circle {f_}cx="8" cy="8" r="1.300"/><circle {f_}cx="12.500" cy="8" r="1.300"/>', "restart": '<path d="M5 3.900a5.400 5.400 0 1 0 6 0M8 1.800v6"/>',
 "size": '<path d="M1.500 12.500L5 3.500l3.500 9M2.700 9.500h4.600M9.500 12.500L12 6.500l2.500 6M10.300 10.600h3.400"/>', "contrast": f'<path d="M2.500 2.500h11v11h-11z"/><path {f_}d="M2.500 13.500L13.500 2.500v11z"/>', "rows": '<path d="M2.500 3h11M2.500 6.300h11M2.500 9.700h11M2.500 13h11"/>',
 "move": '<path d="M2 8h8.500M7.500 4.500L11 8l-3.500 3.500M14 3v10"/>', "wait": '<path d="M4 2h8M4 14h8M5 2c0 3.500 6 4.500 6 12M11 2c0 3.500-6 4.500-6 12"/>', "mail": '<path d="M2 3.500h12v9H2zM2 4l6 5 6-5"/>', "pause": '<path d="M5.500 4v8M10.500 4v8"/>',
}
def icon(n, cls="", label=None):
    a = f'role="img" aria-label="{e(label)}"' if label else 'aria-hidden="true"'
    return f'<svg class="i{" " + cls if cls else ""}" viewBox="0 0 16 16" {a}>{ICONS[n]}</svg>'
def tile(n, tone=""): return f'<span class="tile{" t-" + tone if tone else ""}">{icon(n)}</span>'
MARK = '<svg class="glyph" viewBox="0 0 28 28" aria-hidden="true"><rect class="g-bg" width="28" height="28" rx="7"/><circle class="g-l" cx="9" cy="14" r="4"/><path class="g-l" d="M13 14h3"/><circle class="g-f" cx="19.500" cy="14" r="4.500"/></svg>'

# ---------- words, numbers, dates ----------
def num(n): return f"{n:,}"
def pl(n, s, p=None): return f"{num(n)} {s if n == 1 else (p or s + 's')}"
def d(x, y=False): return f"{x.day} {x:%b}" + (f" {x.year}" if y or x.year != 2026 else "")
def slug(s): return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60]
def hn(s, big=False):
    a, _, b = s.partition("."); wb = lambda t: e(t).replace(".", ".<wbr>").replace("-", "-<wbr>") if len(s) > 40 else e(t)
    return f"<b>{wb(a)}</b>" + (f'<wbr><span class="dom">.{wb(b)}</span>' if b else "")
def host(n, href="machine.html"): return f'<a class="main host" href="{href}">{hn(n)}</a>'
def short(n): return n.split(".")[0]
def diff(a, b):
    if not a or not b: return e(a or ""), e(b or "")
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]: i += 1
    while i > 0 and a[i-1].isdigit() and ((i < len(a) and a[i].isdigit()) or (i < len(b) and b[i].isdigit())): i -= 1
    f = lambda s: e(s[:i]) + (f"<b>{e(s[i:])}</b>" if s[i:] else "")
    return f(a), f(b)
def ver(s): return f'<span class="ver">{s}</span>'

# ---------- marks ----------
VL = {"exposed": ("Exposed", "v-exposed"), "affected_exposure_unknown": ("Exposure unknown", "v-unknown"), "affected_not_exposed": ("Not exposed", "v-stopped"),
      "version_unknown": ("Version unknown", "v-noversion"), "potential": ("Potential, banner only", "v-banner"), "resolved": ("Resolved", "v-resolved"), "accepted": ("Risk accepted", "v-accepted"), "byversion": ("Exposed by version", "v-byversion")}
TONE = {"exposed": "x", "byversion": "x", "affected_exposure_unknown": "u", "version_unknown": "u", "potential": "u", "affected_not_exposed": "s", "accepted": "s", "resolved": "g"}
def vof(x): return "accepted" if x["state"] == "accepted" else x["verdict"]
def verdict(v): t, i = VL[v]; return f'<span class="v v-{v} is-{TONE[v]}">{icon(i)}<span>{t}</span></span>'
PR = {"critical": 4, "high": 3, "medium": 2, "low": 1}
def prio(p, word=True):
    n = PR[p]; ls = "".join(f'<rect class="{"on" if i < n else "off"}" x="{i*5}" y="{9-3*i}" width="3.500" height="{3+3*i}" rx="1"/>' for i in range(4))
    return f'<span class="pr sev{n}"><svg viewBox="0 0 19 12" {"aria-hidden=" + chr(34) + "true" + chr(34) if word else "role=" + chr(34) + "img" + chr(34) + " aria-label=" + chr(34) + p.capitalize() + chr(34)}>{ls}</svg>{p.capitalize() if word else ""}</span>'
# exploitation: four answers, and no fifth
EX = {"used": ("Used in attacks", "flag-on"), "code": ("Exploit code public", "code"), "none": ("No report found", "eye"), "unknown": ("Not known", "ask")}
EXOF = {"CVE-2021-3156": "used", "CVE-2023-4911": "used", "CVE-2024-6387": "code", "CVE-2024-47176": "code", "CVE-2021-23017": "code", "CVE-2022-41741": "none", "CVE-2025-26465": "none"}
def exof(x): return EXOF.get(x["id"], "used" if x.get("kev") else "unknown")
def exploit(k, short_=False): t, i = EX[k]; return f'<span class="ex ex-{k}">{icon(i)}<span>{({"used": "In attacks", "code": "Code public", "none": "None found", "unknown": "Not known"}[k]) if short_ else t}</span></span>'
def due(x, word=True):
    if x.get("state") == "accepted": return '<span class="quiet">until 31 Jan</span>'
    if not x["due"]: return '<span class="none"></span>'
    n = (x["due"] - TODAY).days
    if n < 0: return f'<span class="late">{icon("clock")}<span>{pl(-n, "day")} late</span></span>'
    return f'<span class="soon{" near" if n <= 7 else ""}">{x["due"].day} {x["due"]:%b}{"" if n < 90 else f" {x['due'].year}"}<span class="quiet"> in {n} d</span></span>'
def own(o): return e(o) if o else '<span class="is-u-t">No owner</span>'
def ini(n): p = re.split(r"[.\s]+", n); return (p[0][0] + (p[1][0] if len(p) > 1 else p[0][1])).upper()
def ava(n, team=False, label=False):
    if not n: return f'<span class="ava none-a">{icon("user")}</span>' + ('<span class="ava-n is-u-t">Nobody</span>' if label else "")
    return f'<span class="ava{" team" if team else ""}" aria-hidden="true">{ini(n)}</span>' + (f'<span class="ava-n">{e(n)}</span>' if label else "")
def st(ic, t, tone=""): return f'<span class="st2{" is-" + tone + "-t" if tone else ""}">{icon(ic)}<span>{t}</span></span>'
def tlp(l): return f'<span class="tlp tlp-{l.lower().replace("+", "-")}">TLP:{l}</span>'
def chip(t, ic="", tone="", href=""):
    b = f'{icon(ic) if ic else ""}<span>{t}</span>'; c = f'chip{" c-" + tone if tone else ""}'
    return f'<a class="{c}" href="{href}">{b}</a>' if href else f'<span class="{c}">{b}</span>'
def btn(t, ic="", cls="", href=None, attrs=""):
    c = f'btn{" " + cls if cls else ""}'; b = (icon(ic) if ic else "") + (f"<span>{t}</span>" if t else "")
    return f'<a class="{c}" href="{href}"{attrs}>{b}</a>' if href else f'<button class="{c}" type="button"{attrs}>{b}</button>'
def cmd(t): return f'<div class="cmd"><pre tabindex="0"><code>{e(t)}</code></pre><button class="btn btn-s js-only" type="button" data-copy>{icon("copy")}<span>Copy</span></button></div>'
def legend(rows): return '<ul class="legend">' + "".join(f"<li>{m}{t}</li>" for m, t in rows) + "</ul>"

# ---------- charts: plain svg, widths as attributes, no style attribute ----------
_n = [0]
def uid(p="h"): _n[0] += 1; return f"{p}{_n[0]}"
def bar(parts, cls="", label="", h=10, total=None):
    """Parts of a whole. parts: (tone, number, word). Not known is hatched, so it is seen without colour."""
    total = total or sum(n for _, n, _ in parts) or 1; x = 0; o = ""; i = uid("p")
    for t, n, w in parts:
        if not n: continue
        p = 100 * n / total; fill = f' fill="url(#{i})"' if t == "u" else ""
        o += f'<rect class="b-{t}"{fill} x="{x:.2f}%" width="{p:.2f}%" height="{h}"><title>{e(w)}: {num(n)}</title></rect>'
        if x: o += f'<line class="b-gap" x1="{x:.2f}%" x2="{x:.2f}%" y1="0" y2="{h}"/>'
        x += p
    defs = f'<defs><pattern id="{i}" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect class="hx-b" width="6" height="6"/><rect class="hx-l" width="3" height="6"/></pattern></defs>' if any(t == "u" and n for t, n, _ in parts) else ""
    lab = label or ", ".join(f"{num(n)} {w.lower()}" for _, n, w in parts if n)
    return f'<svg class="bar{" " + cls if cls else ""}" width="100%" height="{h}" role="img" aria-label="{e(lab)}">{defs}{o}</svg>'
def spark(v, w=120, h=34, tone="x", label="", base=0):
    top = max(v) or 1; X = lambda i: 3 + i * (w - 9) / (len(v) - 1); Y = lambda n: h - 4 - (n - base) * (h - 9) / ((top - base) or 1)
    pts = " ".join(f"{X(i):.1f},{Y(n):.1f}" for i, n in enumerate(v))
    return f'<svg class="spark k-{tone}" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="{e(label)}"><path class="ar" d="M{X(0):.1f} {h-4} L{pts.replace(" ", " L")} L{X(len(v)-1):.1f} {h-4}Z"/><polyline points="{pts}"/><circle cx="{X(len(v)-1):.1f}" cy="{Y(v[-1]):.1f}" r="4"/></svg>'

# the wall of machines: one tile for each machine, the worst thing decides its mark
def mstate(m, fx):
    """x flagged, x exposed, u unknown, s held, g nothing open, n not checked"""
    fx = [x for x in fx if x["state"] == "open"]
    ex = [x for x in fx if x["verdict"] == "exposed"]
    if ex: return ("xf", "exposed, used in attacks") if any(exof(x) == "used" for x in ex) else ("x", pl(len(ex), "exposed finding"))
    if m["fail"]: return ("n", "not checked")
    if any(x["verdict"] in ("affected_exposure_unknown", "version_unknown", "potential") for x in fx): return ("u", "open, not known whether exposed")
    if m.get("feedn"): return ("v", "old version, not proven open to attack")
    if fx or m["fx"]: return ("s", "has the flaw, not exposed")
    return ("g", "checked, nothing open")
WM = {"xf": f'<path class="w" d="M6.500 18V5.500"/><path class="wf" d="M6 5h11l-2.500 3.600 2.500 3.600H6z"/>', "x": '<circle class="wf" cx="11" cy="11" r="4"/>', "u": '<circle class="w" cx="11" cy="11" r="4.500"/><path class="wf" d="M11 6.500a4.500 4.500 0 0 1 0 9z"/>',
      "s": '<circle class="w" cx="11" cy="11" r="4.500"/><path class="w" d="M8.500 11h5"/>', "g": '<path class="w" d="M7 11.500l2.700 2.700 5.300-6"/>', "n": '<path class="w" d="M5 11h3M14 11h3M10 7l2 8"/>'}
def mtile(m, s, w, href="machine.html"):
    old = m["fail"] and s in ("x", "xf"); w += ", not checked since " + d(m["last"]) if old else ""
    return f'<li><a class="m m-{s}{" old" if old else ""}" href="{href}" title="{e(short(m["name"]))}: {w}"><svg viewBox="0 0 22 22" aria-hidden="true">{WM[s]}</svg><span class="vh">{e(short(m["name"]))}: {w}</span></a></li>'
ORDER = {"xf": 0, "x": 1, "n": 2, "u": 3, "s": 4, "g": 5, "v": 3}
def wall(w, groups=None, cls=""):
    """groups: list of (name, machines). Without links in the large estate, the table beside it has them."""
    by = defaultdict(list)
    for m in w.ms: by[m["owner"]].append(m)
    groups = groups or sorted(by.items(), key=lambda g: (g[0] == "", -len(g[1])))
    out = ""
    for g, ms in groups:
        ss = sorted(((mstate(m, m["fx"]), m) for m in ms), key=lambda t: (ORDER[t[0][0]], t[1]["name"]))
        out += f'<li class="wg"><h3>{e(g) or "No owner"} <span>{len(ms)}</span></h3><ul class="mt">{"".join(mtile(m, s, t) for (s, t), m in ss)}</ul></li>'
    return f'<ul class="wall{" " + cls if cls else ""}">{out}</ul>'
def wallkey(on=("xf", "x", "n", "u", "s", "g"), counts=None):
    W = {"xf": "Used in attacks", "x": "Exposed", "n": "Not checked", "u": "Not known", "s": "Held back", "g": "Nothing open"}
    return '<ul class="legend wkey">' + "".join(f'<li><span class="m m-{k}"><svg viewBox="0 0 22 22" aria-hidden="true">{WM[k]}</svg></span>{W[k]}{f" <b>{counts[k]}</b>" if counts else ""}</li>' for k in on if not counts or counts[k]) + "</ul>"

# ---------- panels ----------
def pane(title, body, ic="", tone="", note="", more="", cls="", foot="", h="h2", id=""):
    i = id or slug(re.sub("<[^>]+>", "", title)); n = f'<p>{note}</p>' if note else ""; m = f'<div class="pane-m">{more}</div>' if more else ""
    return f'<section class="pane{" " + cls if cls else ""}" aria-labelledby="{i}"><header class="pane-h">{tile(ic, tone) if ic else ""}<div><{h} id="{i}">{title}</{h}>{n}</div>{m}</header><div class="pane-b">{body}</div>{f"<footer class={chr(34)}pane-f{chr(34)}>{foot}</footer>" if foot else ""}</section>'
def more(t, href="#"): return f'<a class="more" href="{href}">{t}{icon("next")}</a>'

# ---------- frame ----------
NAV = [("Overview", "overview", "start-security.html", []), ("Activity", "activity", "activity.html", []), ("Work", "work", "board.html", [("Board", "board.html"), ("For me", "start-my-work.html"), ("Exceptions", "#")]),
       ("Fixes", "fixes", "#fixes", []), ("Findings", "findings", "findings.html", [("All findings", "findings.html"), ("By CVE", "cve.html"), ("Closed", "#")]),
       ("Machines", "machine", "machine.html", [("All machines", "machine.html"), ("Access", "#"), ("Discovery", "#")]), ("Scans", "scans", "logs.html", [("All scans", "#"), ("Schedules", "#"), ("Logs", "logs.html")]),
       ("Reports", "reports", "report-executive.html", []), ("Detections", "detections", "#detections", []), ("Settings", "settings", "appearance.html", [("Appearance", "appearance.html"), ("Teams and users", "#"), ("Threat data", "#"), ("Notifications", "#"), ("Audit log", "#")])]
def nav(cur, sub, w):
    o = ""
    for t, ic, h, subs in NAV:
        here = t == cur; a = ' aria-current="page"' if here and not subs else ""
        s = ""
        if here and subs: s = "<ul>" + "".join(f'<li><a href="{g}"{" aria-current=" + chr(34) + "page" + chr(34) if u == sub else ""}>{u}{f"<span class={chr(34)}n n-u{chr(34)}>{len(w.no) + len(w.reduced)}</span>" if u == "Access" else ""}</a></li>' for u, g in subs) + "</ul>"
        o += f'<li{" class=" + chr(34) + "open" + chr(34) if here and subs else ""}><a href="{h}"{a}>{icon(ic)}<span>{t}</span></a>{s}</li>'
    return f"<ul>{o}</ul>"
def pins(w):
    noown = len([x for x in w.kev if not x["owner"]])
    P = [("x", noown, "Attacks, no owner"), ("x", len(w.late), "Past the due date"), ("u", len(w.no), "Not checked"), ("s", 1, "Reported fixed")]
    return f'<div class="pins"><h2>Pinned views</h2><ul>' + "".join(f'<li><a href="findings.html"><span class="pd is-{t}">{icon({"x": "v-exposed", "u": "no-read", "s": "v-stopped"}[t])}</span><span>{s}</span><span class="n">{n}</span></a></li>' for t, n, s in P) + "</ul></div>"
def shell(title, cur, body, sub="", who=("j.hale", "Security"), w=W41, palette="harbour", theme="", cls="", notes=3):
    tot = len(w.ms); chk = tot - len(w.no); t_ = f' data-theme="{theme}"' if theme else ""
    find = lambda i: f'<label class="vh" for="find{i}">Find a machine, a CVE, a package or an owner</label>{icon("search")}<input id="find{i}" name="q" type="search" placeholder="Machine, CVE, package" autocomplete="off">'
    return f'''<!doctype html>
<html lang="en" data-palette="{palette}"{t_}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{e(title)} | Provaset</title>
<link rel="icon" href="icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="css/themes.css">
<link rel="stylesheet" href="css/base.css">
<link rel="stylesheet" href="css/look.css">
<link rel="stylesheet" href="css/brand.css">
<script src="js/app.js"></script>
</head>
<body{f' class="{cls}"' if cls else ""}>
<a class="skip" href="#main">Skip to the content</a>
<aside class="sample">Sample data. These machines, people and findings are invented, and nothing here is scanned.</aside>
<div class="app">
<header class="side"><div class="side-in">
<a class="brand" href="start-security.html">{MARK}<span>Provaset</span></a>
<nav class="nav" aria-label="Main">{nav(cur, sub, w)}{pins(w)}</nav>
</div></header>
<div class="top" role="region" aria-label="State, search and account">
<ul class="reading" aria-label="State of the data">
<li class="cov"><a href="#not-checked">{icon("no-read")}<span><b>{chk}</b> of {tot} machines checked</span></a><svg width="64" height="6" role="img" aria-label="{chk} of {tot}"><rect class="cv-n" width="64" height="6"/><rect class="cv-y" width="{64*chk/tot:.1f}" height="6"/></svg></li>
<li>{icon("clock")}<span>Last scan 05:12 UTC</span></li>
<li class="wide">{icon("detections")}<a href="#content">Content 42, 18 h old</a></li>
<li class="wide">{icon("flag")}<a href="#threat">Threat data of today</a></li>
</ul>
<form class="find" role="search" action="cve.html">{find("")}<kbd aria-hidden="true">/</kbd></form>
<div class="bar-end">
<a class="btn btn-icon note-b" href="activity.html" aria-label="For me: {notes} new">{icon("bell")}<span class="dot-n" aria-hidden="true">{notes}</span></a>
<a class="btn btn-icon wide" href="appearance.html" aria-label="Appearance">{icon("palette")}</a>
<button class="btn btn-icon js-only" type="button" data-theme-next aria-label="Switch between light and dark">{icon("dark", "t-l")}{icon("light", "t-d")}</button>
<a class="who" href="appearance.html">{ava(who[0])}<span class="who-n"><b>{who[0]}</b><span>{who[1]}</span></span></a>
<details class="menu only-small"><summary class="btn btn-icon" aria-label="Menu">{icon("menu")}</summary><div class="pop"><form role="search" action="cve.html" class="find">{find(2)}</form><nav class="nav" aria-label="Main, small window">{nav(cur, sub, w)}</nav></div></details>
</div></div>
<main id="main" class="page">
{body}
</main>
</div>
</body>
</html>
'''
VIEWS = [("Management", "case", "start-management.html"), ("Programme", "trend", "#programme"), ("Security", "aim", "start-security.html"), ("My work", "fixes", "start-my-work.html"), ("Audit", "clip", "#audit")]
def views(cur, scope="All machines"):
    return f'<div class="viewbar"><nav class="views" aria-label="View of the start page">' + "".join(f'<a href="{h}"{" aria-current=" + chr(34) + "page" + chr(34) if t == cur else ""}>{icon(i)}<span>{t}</span></a>' for t, i, h in VIEWS) + f'</nav><details class="menu"><summary class="btn">{icon("filter")}<span>{scope}</span>{icon("chevron", "chev")}</summary><div class="pop"><p class="quiet">One filter for every number of this page. It stays when you change the view.</p><p><a href="#">Owner: Payments</a></p><p><a href="#">Tag: web</a></p><p><a href="#">Reachable from the internet</a></p></div></details></div>'
BAN = ("\u2014", " style=", "<script>", "onclick", "None<", "PCI", "compliant", "certified")
def write(name, t):
    for b in BAN: assert b not in t, (name, b, t[max(0, t.find(b)-120):t.find(b)+60])
    ids = re.findall(r'\sid="([^"]+)"', t); dup = {i for i in ids if ids.count(i) > 1}; assert not dup, (name, dup)
    open(f"{HERE}/{name}", "w").write(t)
