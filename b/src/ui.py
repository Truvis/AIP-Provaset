"""Icons, small parts and the page shell. Each function here is one partial of
html/template: the name of the function is the name of the partial."""
import html, os, re, datetime as dt
from sample41 import TODAY, NOW, LONG, OSN, DET, REVIEWED
OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
e = lambda s: html.escape(str(s), quote=True)
Q = chr(34)

# 16 by 16 grid, 1.5 stroke, square ends. Class f means filled.
ICONS = {
 "v-alarm": '<circle cx="8" cy="8" r="6"/><path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4"/>',
 "flag-model": '<path d="M8 2v3M8 11v3M2 8h3M11 8h3M3.8 3.8l2 2M10.2 10.2l2 2M12.2 3.8l-2 2M5.8 10.2l-2 2"/>', "quote": '<path d="M3 4.5h10M3 8h6M3 11.5h8"/>',
 "pause": '<path d="M5.5 4v8M10.5 4v8"/>',
 # verdict marks: one round dial, told apart by what is inside it
 "v-exposed": '<circle class="f" cx="8" cy="8" r="6.75"/>',
 "v-byversion": '<circle cx="8" cy="8" r="5.5" stroke-width="2.5"/>',
 "v-unknown": '<circle cx="8" cy="8" r="6"/><path class="f" d="M8 2a6 6 0 0 1 0 12z"/>',
 "v-stopped": '<circle cx="8" cy="8" r="6"/><path d="M4.5 8h7"/>',
 "v-noversion": '<circle cx="8" cy="8" r="6" stroke-dasharray="2.1 2.6" stroke-linecap="butt"/>',
 "v-banner": '<circle cx="8" cy="8" r="6"/><circle class="f" cx="8" cy="8" r="2.25"/>',
 "v-resolved": '<circle cx="8" cy="8" r="6"/><path d="M5.4 8.2l1.8 1.8 3.4-3.8"/>',
 "v-accepted": '<circle cx="8" cy="8" r="6"/><path d="M6.4 5.8v4.4M9.6 5.8v4.4"/>',
 "flag": '<path d="M3.5 14V2.5h8.5l-2 3 2 3H3.5"/>',
 "search": '<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/>',
 "chevron": '<path d="M4 6l4 4 4-4"/>', "next": '<path d="M6 4l4 4-4 4"/>', "prev": '<path d="M10 4L6 8l4 4"/>',
 "down": '<path d="M8 3v10M4.5 9.5L8 13l3.5-3.5"/>', "up": '<path d="M8 13V3M4.5 6.5L8 3l3.5 3.5"/>',
 "copy": '<path d="M5.5 5.5h8v8h-8zM10.5 5.5v-3h-8v8h3"/>',
 "check": '<path d="M3 8.5l3.2 3.2L13 4.8"/>', "close": '<path d="M4 4l8 8M12 4l-8 8"/>', "plus": '<path d="M8 3v10M3 8h10"/>',
 "again": '<path d="M13 8a5 5 0 1 1-1.6-3.7M13 2.5v3h-3"/>',
 "key": '<circle cx="5" cy="11" r="2.75"/><path d="M7 9l6-6M10.5 5.5l2 2"/>',
 "lock": '<path d="M3.5 7.5h9v6h-9zM5.5 7V5a2.5 2.5 0 0 1 5 0v2"/>',
 "clock": '<circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.5 1.5"/>',
 "team": '<circle cx="6" cy="5.5" r="2.5"/><path d="M1.75 13.5c0-2.6 1.9-4 4.25-4s4.25 1.4 4.25 4M10.5 3.2a2.5 2.5 0 0 1 0 4.6M12 10c1.4.5 2.25 1.7 2.25 3.5"/>',
 "no-read": '<path d="M2.5 8h3M10.5 8h3M7 4.5L9 11.5"/>',
 "alert": '<path d="M8 2.5l6 11H2zM8 6.5v3.2"/><circle class="f" cx="8" cy="11.6" r=".9"/>',
 "machine": '<path d="M2.5 3.5h11v4h-11zM2.5 8.5h11v4h-11z"/><path d="M5 5.5h.01M5 10.5h.01"/>',
 "file": '<path d="M3.5 2h6l3 3v9h-9zM9.5 2v3h3"/>',
 "download": '<path d="M8 2.5v8M4.5 7.5L8 11l3.5-3.5M3 13.5h10"/>',
 "external": '<path d="M9.5 2.5h4v4M13.5 2.5L7.5 8.5M11.5 9v4.5h-9v-9H7"/>',
 "columns": '<path d="M2.5 3h11v10h-11zM6.2 3v10M9.8 3v10"/>', "panel": '<path d="M2.5 3h11v10h-11zM9 3v10"/>',
 "menu": '<path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11"/>',
 "light": '<circle cx="8" cy="8" r="2.75"/><path d="M8 1.75v1M8 13.25v1M1.75 8h1M13.25 8h1M3.6 3.6l.7.7M11.7 11.7l.7.7M3.6 12.4l.7-.7M11.7 4.3l.7-.7"/>',
 "dark": '<path d="M13.2 9.8A5.75 5.75 0 0 1 6.2 2.8a5.75 5.75 0 1 0 7 7z"/>',
}
def icon(n, cls="", label=None):
    a = f'role="img" aria-label="{e(label)}"' if label else 'aria-hidden="true"'
    return f'<svg class="i{" " + cls if cls else ""}" viewBox="0 0 16 16" {a}>{ICONS[n]}</svg>'
def write_icons():
    for n, b in ICONS.items():
        open(f"{OUT}/icons/{n}.svg", "w").write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square">{b.replace("class=" + chr(34) + "f" + chr(34), "fill=" + chr(34) + "currentColor" + chr(34) + " stroke=" + chr(34) + "none" + chr(34))}</svg>\n')

# ---------- marks ----------
VL = {"exposed": ("Exposed", "v-exposed"), "affected_exposure_unknown": ("Affected, exposure unknown", "v-unknown"), "affected_not_exposed": ("Affected, not exposed", "v-stopped"),
      "version_unknown": ("Version unknown", "v-noversion"), "potential": ("Potential (banner only)", "v-banner"), "resolved": ("Resolved", "v-resolved"), "accepted": ("Risk accepted", "v-accepted")}
def verdict(v):
    if v == "byversion": return f'<span class="v v-byversion">{icon("v-byversion")}<span>Exposed <span class="by">by version</span></span></span>'
    t, i = VL[v]; return f'<span class="v v-{v}">{icon(i)}<span>{t}</span></span>'
PR = {"critical": 4, "high": 3, "medium": 2, "low": 1}
def prio(p):
    ls = "".join(f'<line{" class=on" if i < PR[p] else ""} x1="{1.5 + 4 * i}" y1="0" x2="{1.5 + 4 * i}" y2="10"/>' for i in range(4)).replace("class=on", 'class="on"')
    return f'<span class="pr"><svg viewBox="0 0 14 10" aria-hidden="true">{ls}</svg>{p.capitalize()}</span>'
def kev(t="Known exploited"): return f'<span class="kev">{icon("flag")}{t}</span>'
def diff(a, b):
    """Two versions, split where they start to differ, never inside a number."""
    if not a or not b: return (e(a or ""), e(b or ""))
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]: i += 1
    while i > 0 and a[i - 1].isdigit() and ((i < len(a) and a[i].isdigit()) or (i < len(b) and b[i].isdigit())): i -= 1
    f = lambda s: e(s[:i]) + (f"<b>{e(s[i:])}</b>" if s[i:] else "")
    return f(a), f(b)
def ver(s): return f'<span class="ver">{s}</span>'
def d(x, y=False): return f"{x.day} {x:%b}" + (f" {x.year}" if y or x.year != 2026 else "")
def dl(x): return f"{x.day} {x:%B} {x.year}"
def due(x, bare=False, empty=""):
    if x.get("state") == "accepted": return '<span class="quiet">Until 31 Jan 2027</span>'
    if x.get("work"): return f'<span class="quiet">{e(x["work"])}</span>'
    if not x["due"]: return f'<span class="none">{empty}</span>'
    n = (x["due"] - TODAY).days
    if n < 0: return f'<span class="late">{d(x["due"])}, {pl(-n, "day")} late</span>'
    return f'{d(x["due"])}' + ("" if bare else f' <span class="quiet">in {pl(n, "day")}</span>')
def own(o): return e(o) if o else '<span class="quiet">No owner</span>'
def num(n): return f"{n:,}"
def pl(n, s, p=None): return f"{num(n)} {s if n == 1 else (p or s + 's')}"
def slug(s): return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:70]
def hn(s):
    """A machine name: the part before the first dot is what people look for."""
    a, _, b = s.partition("."); wb = lambda t: e(t).replace(".", ".<wbr>").replace("-", "-<wbr>") if len(s) > 40 else e(t)
    return f"<b>{wb(a)}</b>" + (f"<wbr>.{wb(b)}" if b else "")
def host(n, href, extra=""): return f'<a class="main host" href="{href}"{extra}>{hn(n)}</a>'
def words(n): return {1: "One", 2: "Two", 3: "Three", 4: "Four", 5: "Five", 6: "Six", 7: "Seven", 8: "Eight"}.get(n, num(n))

# ---------- frame ----------
NAV = [("Overview", "overview.html", []), ("Fixes", "fixes.html", []),
       ("Findings", "findings.html", [("All findings", "findings.html"), ("Exceptions", "exceptions.html"), ("Closed", "closed.html")]),
       ("Machines", "machines.html", [("All machines", "machines.html"), ("Access", "access.html"), ("Discovery", "discovery.html")]),
       ("Scans", "scans.html", [("All scans", "scans.html"), ("Schedules", "schedules.html")]),
       ("Reports", "reports.html", [("All reports", "reports.html"), ("Planned", "report-plans.html"), ("Templates", "report-templates.html")]),
       ("Detections", "detections.html", []),
       ("Settings", "settings-users.html", [("Users", "settings-users.html"), ("API tokens", "settings-tokens.html"), ("SSH keys", "credentials.html"), ("Detection content", "settings-content.html"), ("Due dates", "settings-due-dates.html"), ("Notifications", "settings-notifications.html"), ("Audit log", "settings-audit.html")])]
REVIEW = [("All detections", "detections.html"), ("Review", "review.html")]
SIZED = {"-500": ("overview", "fixes", "findings", "machines", "access"), "-3": ("overview", "fixes", "findings", "machines")}
def addr_(h, w): return h[:-5] + w.suf + ".html" if h[:-5] in SIZED.get(w.suf, ()) else h
def nav(w, cur, sub, root, wait):
    """Eight entries. Sub entries only for the open area. wait: what stands behind an entry that waits for a person."""
    h_ = lambda h: root + addr_(h, w); here = ' aria-current="page"'; out = ""
    for t, h, subs in NAV:
        if t == "Detections" and "Review" in wait: subs = REVIEW
        if t != cur: out += f'<li><a href="{h_(h)}">{t}</a></li>'; continue
        if not subs: out += f'<li><a href="{h_(h)}"{here}>{t}</a></li>'; continue
        ul_ = "".join(f'<li><a href="{h_(g)}"{here if s == sub else ""}>{s}{wait.get(s, "")}</a></li>' for s, g in subs)
        out += f'<li class="open"><a href="{h_(h)}">{t}</a><ul>{ul_}</ul></li>'
    return f"<ul>{out}</ul>"
CONTENT = '<li class="opt-out">' + icon("file") + '<a href="{}settings-content.html">Detection content 42, 18 hours old</a></li>'
STALE = '<li class="attend">' + icon("file") + '<a href="{}settings-content-stale.html">Detection content 42 is 9 days old</a></li>'
def state(w, root="", all_read=False, stale=False):
    """The state of the data, on every page: last scan, machines not checked, age of the content."""
    n = len(w.no); c = (STALE if stale else CONTENT).format(root)
    if not w.ms: return f'<li>{icon("clock")}No scan yet</li>{c}'
    a = f'<li>{icon("check")}All {len(w.ms)} machines checked</li>' if all_read else f'<li class="attend">{icon("no-read")}<a href="{root}{addr_("overview.html", w)}#not-checked">{n} of {len(w.ms)} machines not checked</a></li>'
    return f'<li>{icon("clock")}{w.scan}</li>{a}{c}'
OPERATOR, ADMIN, REVIEWER, VIEWER = ("j.hale", "operator"), ("m.okafor", "admin"), ("r.lindqvist", "reviewer"), ("l.costa", "viewer")
def docstart(title, root=""):
    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{e(title)} | Provaset</title>
<link rel="icon" href="{root}icons/v-exposed.svg" type="image/svg+xml">
<link rel="stylesheet" href="{root}app.css">
<script src="{root}app.js"></script>
</head>
<body>
<a class="skip" href="#main">Skip to the content</a>'''
THEME = f'<button class="btn btn-icon js-only" type="button" data-theme-next aria-label="Switch between light and dark">{icon("dark", "t-l")}{icon("light", "t-d")}</button>'
def shell(w, title, cur, body, sub="", root="", who=OPERATOR, access=None, all_read=False, stale=False, q="", review=0, above=""):
    """The frame of every page behind the sign-in. above: a note across the page, before its head."""
    n = 0 if all_read else len(w.no) + len(w.reduced) if access is None else access
    wait = {"Access": f'<span class="n attend">{n}</span>' if n else ""}
    if who[1] == "reviewer": wait["Review"] = f'<span class="n">{review}</span>' if review else ""
    themes = "".join(f'<label class="check"><input type="radio" name="theme" value="{v}" data-theme-pick> {t}</label>' for v, t in (("system", "As the system"), ("light", "Light"), ("dark", "Dark")))
    find = lambda i, k="": f'<label class="vh" for="find{i}">Find a machine, a CVE or a package</label>{k and icon("search")}<input id="find{i}" name="q" type="search"{f" value={chr(34)}{e(q)}{chr(34)}" if q else ""} placeholder="Machine, CVE, package" autocomplete="off">{k}'
    links = f'<p class="links"><a href="{root}account.html">Account</a><a href="{root}login-signed-out.html">Sign out</a></p>'
    return f'''{docstart(title, root)}
<div class="app">
<header class="side"><div class="side-in">
<a class="wordmark" href="{root}{addr_("overview.html", w)}">Provaset</a>
<nav class="nav" aria-label="Main">{nav(w, cur, sub, root, wait)}</nav>
</div></header>
<div class="top" role="region" aria-label="State, search and account">
<ul class="reading" aria-label="State of the data">{state(w, root, all_read, stale)}</ul>
<form class="find" role="search" action="{root}search.html">{find("", '<kbd aria-hidden="true">/</kbd>')}</form>
<div class="bar-end actions">
{THEME}
<details class="menu acct"><summary class="tool">{who[0]}{icon("chevron")}</summary><div class="pop"><p class="quiet">Signed in as {who[0]}, {who[1]}</p><fieldset class="choice js-only"><legend>Appearance</legend>{themes}</fieldset><label class="check js-only"><input type="checkbox" data-keys> Single keys: / [ ]</label>{links}</div></details>
<details class="menu only-small"><summary class="tool">{icon("menu")}Menu</summary><div class="pop"><form role="search" action="{root}search.html">{find(2)}</form><nav class="nav" aria-label="Main, small window">{nav(w, cur, sub, root, wait)}</nav>{links}</div></details>
</div></div>
<main id="main" class="page">
{above}{body}
</main>
</div>
</body>
</html>
'''
def gate(title, body):
    """The frame before the sign-in: no navigation, no state of the data, no version."""
    return f'''{docstart(title)}
<div class="gate">
<header><span class="wordmark">Provaset</span>{THEME}</header>
<main id="main">
{body}
</main>
</div>
</body>
</html>
'''
def head(h1, lede="", actions="", crumb="", extra="", big=False):
    a = f'<div class="actions">{actions}</div>' if actions else ""
    return f'<div class="head{"" if big else " tight"}"><div>{crumb}<h1{" class=" + chr(34) + "opening" + chr(34) if big else ""}>{h1}</h1>{f"<p class={chr(34)}lede{chr(34)}>{lede}</p>" if lede else ""}{extra}</div>{a}</div>'
def sec(title, body, note="", more="", id=""):
    return f'<section class="sec"{f" id={chr(34)}{id}{chr(34)}" if id else ""}><header><h2>{title}</h2>{f"<p>{note}</p>" if note else ""}{more}</header><div class="sec-body">{body}</div></section>'
def cmd(text, label="Copy"):
    """A short word with a hyphen, such as --only-upgrade, stays on one line."""
    t = re.sub(r"(?<![^\s])[^\s]*-[^\s]*", lambda m: f'<span class="nowrap">{m[0]}</span>' if len(m[0]) < 32 else m[0], e(text))
    return f'<div class="cmd"><pre tabindex="0"><code>{t}</code></pre><button class="btn btn-s js-only" type="button" data-copy>{icon("copy")}<span>{label}</span></button></div>'
def sel(id, l, opts, cur=0):
    return f'<div class="f"><label for="{id}">{l}</label><select id="{id}" name="{id}">' + "".join(f'<option{" selected" if (i == cur or o == cur) else ""}>{o}</option>' for i, o in enumerate(opts)) + "</select></div>"
def pager(a, b, n, what, last=True, page=1):
    nv = "" if last else f'<nav aria-label="Pages"><span aria-current="page">1</span><a href="?page=2">2</a><a href="?page=3">3</a><a href="?page=2" rel="next">Next</a></nav>'
    return f'<div class="pager"><span>{num(a)} to {num(b)} of {pl(n, what)}{". End of the list." if last else "."}</span>{nv}</div>'

# ---------- small parts that every page set uses ----------
def filtersum(tok=""):
    """The head of the filters in a narrow window. They start closed there, so it says how many are set."""
    n = tok.count('class="tok"')
    return f'<summary>Filters{f" <span class={Q}quiet{Q}>{n} set</span>" if n else ""}{icon("chevron")}</summary>'
def btn(href, t, cls="", ic="", more=""): return f'<a class="btn{" " + cls if cls else ""}" href="{href}"{" " + more if more else ""}>{icon(ic) if ic else ""}{t}</a>'
def message(html_, stop=False, acts="", ic="", live=True, more=""):
    """What an action did. stop: nothing was changed."""
    r = (f' role="{"alert" if stop else "status"}"' if live else "") + more
    return f'<div class="flash{" stop" if stop else ""}"{r}>{icon(ic or ("alert" if stop else "check"))}<p>{html_}</p>{f"<div class={Q}actions{Q}>{acts}</div>" if acts else ""}</div>'
def noted(b, t="", ic="no-read"):
    """A fact beside the content. Ochre for not read, not checked and late, ink for all else."""
    return f'<p class="note{"" if ic in ("no-read", "alert") else " fact"}">{icon(ic)}<span>{f"<b>{b}</b> " if b else ""}{t}</span></p>'
def mark(t, ic="check", cls=""):
    """A state: mark and word. attend, off and strong are the variants."""
    return f'<span class="st{" st-" + cls if cls else ""}">{icon(ic)}<span>{t}</span></span>'
def pairs(rows, cls="kv"): return f'<dl class="{cls}">' + "".join(f"<div><dt>{a}</dt><dd>{b}</dd></div>" for a, b in rows if b not in ("", None)) + "</dl>"
def zero(n, b=False): return (f"<b>{num(n)}</b>" if b else num(n)) if n else '<span class="none">0</span>'
NONE = '<span class="none"></span>'

def live(html_, id):
    """A part that the page asks for again while work goes on. The server leaves data-poll out at the end."""
    return re.sub(r"^<(\w+)", rf'<\1 id="{id}" data-poll', html_, count=1)

# ---------- write ----------
def nested(t):
    """The same page one directory further down: its addresses go one step up."""
    return re.sub(r'((?:href|src|action|data-progress)=")(?![a-z]+:|[#?/"]|\.\./)', r"\1../", t)
BAN = ("\u2014", " style=", "<script>", "onclick", "None<", "{icon", "finding(s)", "PCI", "compliant", "certified")
def write(P, sub=""):
    """Every page goes through here: no em dash, no inline style or script, no id twice."""
    for n, t in P.items():
        c = re.sub(r'class="(none|quiet)">None<', "", t)
        for b in BAN: assert b not in c, (n, b, c[max(0, c.find(b) - 120):c.find(b) + 60])
        ids = re.findall(r'\sid="([^"]+)"', t); dup = {i for i in ids if ids.count(i) > 1}; assert not dup, (n, dup)
        open(f"{OUT}/{n}.new", "w").write(t); os.replace(f"{OUT}/{n}.new", f"{OUT}/{n}")
