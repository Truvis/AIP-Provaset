"""Parts of a page. One function is one partial of html/template, and its
docstring says when it is used. README.md section 4 shows their markup."""
import datetime as dt, html, os, re
from icons import ICONS, symbol
from model import *
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
e = lambda s: html.escape(str(s), quote=True)
Q = '"'

# ---------- words and numbers ----------
num = lambda n: f"{n:,}"
def pl(n, one, many=None): return f"{num(n)} {one if n == 1 else many or one + 's'}"
def date(d, year=False): return f"{d.day} {d:%b}" + (f" {d.year}" if year or d.year != TODAY.year else "")
def longdate(d): return f"{d.day} {d:%B} {d.year}"
def zero(n, strong=True): return (f"<b>{num(n)}</b>" if strong else num(n)) if n else '<span class="zero">0</span>'
def due(d, plain=False):
    """A date and its distance. Late is amber and says how late."""
    if not d: return '<span class="q">No date</span>'
    k = (d - TODAY).days
    if k < 0: return f'<span class="late">{date(d)}, {pl(-k, "day")} late</span>'
    return date(d) if plain else f'{date(d)} <span class="q">{"today" if not k else "in " + pl(k, "day")}</span>'
def split(a, b):
    """Two versions, split where they begin to differ, never inside a number."""
    if not a or not b or a == b: return a or "", ""
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]: i += 1
    while i and a[i - 1].isdigit() and ((i < len(a) and a[i].isdigit()) or (i < len(b) and b[i].isdigit())): i -= 1
    return a[:i], a[i:]
def ver(a, b=None):
    if not a: return '<span class="q">None</span>'
    x, y = split(a, b) if b else (a, ""); return f'<span class="ver">{e(x)}{f"<b>{e(y)}</b>" if y else ""}</span>'
NUMBERS = "No One Two Three Four Five Six Seven Eight Nine Ten Eleven Twelve".split()
def word(n, cap=True): w = NUMBERS[n] if n < 13 else num(n); return w if cap or n > 12 else w.lower()
def names(xs, n=2):
    xs = list(xs); r = xs[:n]; rest = len(xs) - len(r)
    return ", ".join(r) + f" and {rest} more" if rest else " and ".join([", ".join(r[:-1]), r[-1]]) if len(r) > 1 else "".join(r)
own = lambda o: o or "No owner"

# ---------- small parts ----------
def ic(n, cls="", label=""):
    """An icon. It stands beside a word. Only when it is alone it carries a label."""
    assert n in ICONS, n
    return f'<svg class="i{" " + cls if cls else ""}" {f"role={Q}img{Q} aria-label={Q}{e(label)}{Q}" if label else "aria-hidden=" + Q + "true" + Q}><use href="#i-{n}"/></svg>'
VERD = {"exposed": "Exposed", "byver": "Exposed by version", "unknown": "Exposure unknown", "noversion": "Version unknown", "banner": "Potential, banner only", "stopped": "Not exposed", "resolved": "Resolved", "accepted": "Risk accepted"}
def verdict(v): return f'<span class="v v-{v}">{ic("v-" + v)}{VERD[v]}</span>'
ATT = {"used": ("flag-on", "Used in attacks", "Used"), "code": ("code", "Exploit code public", "Code public"), "none": ("eye", "No report found", "No report"), "unknown": ("question", "Not known", "Not known")}
def attacks(a, short=False):
    """What is known about attacks: flag, code, or words alone. Never "not exploited"."""
    i, t, s = ATT[a]; t = s if short else t
    return f'<span class="att att-{a}">{ic(i) if a in ("used", "code") else ""}{t}</span>'
def chip(t, icon="", cls="", href=""):
    b = (ic(icon) if icon else "") + t; c = f'class="chip{" " + cls if cls else ""}"'
    return f'<a {c} href="{href}">{b}</a>' if href else f'<span {c}>{b}</span>'
def level(p):
    n = 4 - LEVELS.index(p); return f'<span class="lv"><svg viewBox="0 0 15 11" aria-hidden="true">{"".join(f"<rect{Q} class={Q}".replace(Q, "", 1) + ("on" if i < n else "off") + f"{Q} x={Q}{i * 4}{Q} y={Q}{8 - i * 2.5:g}{Q} width={Q}2.6{Q} height={Q}{3 + i * 2.5:g}{Q} rx={Q}.6{Q}/>" for i in range(4))}</svg>{p.capitalize()}</span>'
def host(m, href=None, full=False):
    """A machine: the part before the first dot is strong. A name wraps and is never cut."""
    n = m["name"] if isinstance(m, dict) else m; a, _, b = n.partition("."); br = lambda s: re.sub(r"([-.])", r"\1<wbr>", e(s)) if len(n) > 24 else e(s)
    t = br(a) + (f'<span>.<wbr>{br(b)}</span>' if b and full else ""); return f'<a class="host" href="{href}">{t}</a>' if href else f'<span class="host">{t}</span>'
short = lambda m: e((m["name"] if isinstance(m, dict) else m).partition(".")[0])
PEOPLE = {"J. Hale": "JH", "M. Okafor": "MO", "S. Brandt": "SB", "T. Nakamura": "TN", "L. Costa": "LC", "A. Moreau": "AM", "R. Lindqvist": "RL", "P. Ahmadi": "PA", "C. Ferrer": "CF", "T. Brandt": "TB", "D. Park": "DP"}
def avatar(who, small=True):
    """Round is a person, square is a team, dashed is nobody. The name stands beside it."""
    s = " s" if small else ""
    if not who: return f'<span class="av nobody{s}" aria-hidden="true">?</span>'
    return f'<span class="av{s}{"" if who in PEOPLE else " team"}" aria-hidden="true">{PEOPLE.get(who) or e(who[:2].upper())}</span>'
def person(who): return f'<span class="who">{avatar(who)}{e(who) if who else "Nobody yet"}</span>'
def btn(t, href, cls="", icon="", more=""): return f'<a class="btn{" " + cls if cls else ""}" href="{href}"{" " + more if more else ""}>{ic(icon) if icon else ""}{t}</a>'
def act(t, does, cls="", icon="", more=""):
    """A change. In the console a form with method="post"; here it leads to the note on what happens."""
    return f'<form class="act" action="actions.html#{does}"><button class="btn{" " + cls if cls else ""}" type="submit"{" " + more if more else ""}>{ic(icon) if icon else ""}{t}</button></form>'
def ext(t, href, cls=""): return f'<a{f" class={Q}{cls}{Q}" if cls else ""} href="{e(href)}" rel="noreferrer">{t}</a>'
def cmd(c): return f'<div class="cmd"><code tabindex="0">{e(c)}</code><button class="btn s js-only" type="button" data-copy>{ic("copy")}<span>Copy</span></button></div>'
def what(title, text):
    """The small "what is this" of a panel. Nothing that changes a decision may stand only here."""
    return f'<details class="menu what"><summary aria-label="What is this: {e(title)}">{ic("question")}</summary><div class="pop"><p>{text}</p></div></details>'
def panel(title, icon, body, cls="", end="", count="", foot="", id="", why="", h="h2"):
    """A panel: an answer as its heading, a body, one link to all of it."""
    return (f'<section class="p{" " + cls if cls else ""}"{f" id={Q}{id}{Q}" if id else ""}><header class="p-h">{ic(icon) if icon else ""}<{h}>{title}</{h}>{f"<span class={Q}cnt{Q}>{count}</span>" if count else ""}'
            f'{what(re.sub("<[^>]+>", "", title), why) if why else ""}{f"<div class={Q}end{Q}>{end}</div>" if end else ""}</header>{body}{f"<div class={Q}p-f{Q}>{foot}</div>" if foot else ""}</section>')
def rows(items, cls=""):
    """A list: a tile with an icon, a title with one line below it, and something at the end."""
    return f'<ul class="l{" " + cls if cls else ""}">' + "".join(f'<li>{f"<span class={Q}ic {tone}{Q}>{ic(icon)}</span>" if icon else ""}<div><span class="t">{t}</span>{f"<small>{s}</small>" if s else ""}</div>{f"<span class={Q}e{Q}>{x}</span>" if x else ""}</li>' for icon, tone, t, s, x in items) + "</ul>"
def kv(items, cls=""): return f'<dl class="kv{" " + cls if cls else ""}">' + "".join(f"<div><dt>{a}</dt><dd>{b}</dd></div>" for a, b in items if b) + "</dl>"
def table(head, body, cls="", caption="", foot=""):
    """head: (name, class). A cell is text or (text, class). In a narrow window each row becomes an entry with its labels, but for a table of small numbers ("keep")."""
    th = "".join(f'<th scope="col"{f" class={Q}{c}{Q}" if c else ""}>{n or "<span class=" + Q + "sr" + Q + ">Action</span>"}</th>' for n, c in head)
    def cell(x, i):
        t, c = x if isinstance(x, tuple) else (x, head[i][1]); lab = re.sub("<[^>]+>", "", head[i][0])
        return (f'<th scope="row" class="n{" " + c if c else ""}">{t}</th>' if i == 0 else f'<td{f" class={Q}{c}{Q}" if c else ""} data-l="{e(lab)}">{t}</td>')
    tr = "".join(f'<tr>{"".join(cell(x, i) for i, x in enumerate(r))}</tr>' for r in body)
    return f'<table class="{cls if "keep" in cls else ("stack " + cls).strip()}">{f"<caption class={Q}sr{Q}>{caption}</caption>" if caption else ""}<thead><tr>{th}</tr></thead><tbody>{tr}</tbody>{foot}</table>'
def flash(t, stop=False, end=""): return f'<div class="flash{" stop" if stop else ""}" role="{"alert" if stop else "status"}">{ic("alert" if stop else "check")}<p>{t}</p>{end}</div>'
def note(t, icon="no-read", cls=""): return f'<p class="note{" " + cls if cls else ""}">{ic(icon)}<span>{t}</span></p>'
def seg(items, label, small=False):
    """A choice between views. Links, so that each has an address."""
    return f'<nav class="seg{" s" if small else ""}" aria-label="{label}">' + "".join(f'<a href="{h}"{" aria-current=" + Q + "page" + Q if on else ""}>{ic(i) if i else ""}{t}</a>' for t, h, i, on in items) + "</nav>"

# ---------- marks of machines and bars ----------
STATE = {"xa": "Exposed, used in attacks", "x": "Exposed", "va": "Old version, attackers use the flaw", "v": "Exposed by version", "u": "Not decided", "s": "Not exposed", "o": "Nothing open", "nx": "Not checked, exposed before", "n": "Not checked"}
def cells(ms): return '<div class="cells" aria-hidden="true">' + "".join(f'<i class="k-{m["state"]}" data-m="{short(m)}"></i>' for m in ms) + "</div>"
def key(items, cls=""):
    """The key below a picture: the same marks, a word, and the count."""
    o = "".join((f'<a href="{h}">' if h else "<span>") + f'<i class="k-{c}" aria-hidden="true"></i>{t}{f" <b>{num(n)}</b>" if n is not None else ""}' + ("</a>" if h else "</span>") for c, t, n, h in items); return f'<div class="key{" " + cls if cls else ""}">{o}</div>'
BAR = {"x": "Exposed", "v": "By version", "u": "Not decided", "s": "Not exposed", "o": "Nothing open", "n": "Not checked", "d": "Done", "r": "Repaired", "t": "Not yet"}
def bar(parts, cls="", what="", of=0):
    """One whole and its parts. The fill says how sure we are: solid is proven, half is by version, hatched is not checked, a thin line is nothing open."""
    parts = [(p + (BAR[p[0]],))[:3] for p in parts if p[1]]; total = max(of, sum(n for _, n, _ in parts)) or 1
    if not parts: return f'<div class="bar {cls}" role="img" aria-label="Nothing"><svg aria-hidden="true"><rect class="g-t" width="100%" height="100%"/></svg></div>'
    w = [max(100 * n / total, 1.2) for _, n, _ in parts]; k = 100 * sum(n for _, n, _ in parts) / total / sum(w); x = 0; o = '<rect class="g-t" width="100%" height="100%"/>' if of else ""
    for i, ((c, n, t), wi) in enumerate(zip(parts, w)):
        wi *= k; tip = f'data-tip="{e(t)}|{num(n)}"'; a = f'x="{x:.2f}%" width="{wi:.2f}%"'
        o += f'<rect class="g-{c}" {a} height="100%" {tip}/>' if c not in "vo" else f'<rect class="g-{c}1" {a} height="100%" {tip}/><rect class="g-{c}2" {a} {"y=" + Q + "50%" + Q + " height=" + Q + "50%" + Q if c == "v" else "y=" + Q + "38%" + Q + " height=" + Q + "24%" + Q}/>'
        x += wi
        if i < len(parts) - 1 or of and x < 99.5: o += f'<rect class="gap" x="{x:.2f}%" width="2" height="100%" transform="translate(-1 0)"/>'
    return f'<div class="bar{" " + cls if cls else ""}" role="img" aria-label="{e(what + ": " if what else "")}{e(", ".join(f"{t} {num(n)}" for _, n, t in parts))}"><svg aria-hidden="true">{o}</svg></div>'
def verdict_bar(g, cls=""):
    v = g["verdicts"]; return bar([("x", v["exposed"]), ("v", v["byver"]), ("u", v["unknown"] + v["noversion"] + v["banner"]), ("s", v["stopped"])], cls, "Findings")
def state_bar(g, cls=""):
    s = g["states"]; return bar([("x", s["xa"] + s["x"]), ("v", s["va"] + s["v"]), ("u", s["u"]), ("s", s["s"]), ("o", s["o"]), ("n", s["n"] + s["nx"])], cls, "Machines")

# ---------- charts: text is HTML or stands at a fixed size, only the plot is stretched ----------
def frame_(plot, top, labels, cls="h-m", steps=2, cols=False, name=""):
    y = "".join(f"<span>{num(round(top * (1 - i / steps)))}</span>" for i in range(steps + 1)); grid = "".join(f'<path class="{"base" if i == steps else "ax"}" d="M0 {100 * i / steps:g}H100"/>' for i in range(steps + 1))
    return f'<div class="chart {cls}" role="img" aria-label="{e(name)}"><div class="yt" aria-hidden="true">{y}</div><svg class="plot" aria-hidden="true"><svg viewBox="0 0 100 100" preserveAspectRatio="none" width="100%" height="100%" class="in">{grid}</svg>{plot}</svg><div class="xt{" cols" + str(len(labels)) if cols else ""}" aria-hidden="true">{"".join(f"<span>{l}</span>" for l in labels)}</div></div>'
def line(vals, top, labels, tips, cls="h-m", steps=2, name="", mark=None):
    n = len(vals); X = lambda i: 100 * i / (n - 1); Y = lambda v: 100 * (1 - v / top); p = "L".join(f"{X(i):.2f} {Y(v):.2f}" for i, v in enumerate(vals))
    o = f'<svg viewBox="0 0 100 100" preserveAspectRatio="none" width="100%" height="100%" class="in"><path class="wash" d="M0 100L{p}L100 100Z"/><path class="ln" d="M{p}"/></svg>'
    if mark: i, t = mark; o += f'<rect class="mk" x="{X(i):.2f}%" width="1" height="100%"/><text x="{X(i):.2f}%" dx="-6" y="11" text-anchor="end">{e(t)}</text>'
    o += f'<circle class="dot" cx="100%" cy="{Y(vals[-1]):.2f}%" r="4.5"/><text class="val" x="100%" y="{Y(vals[-1]):.2f}%" dy="-11" text-anchor="end">{num(vals[-1])}</text>'
    o += "".join(f'<rect class="hit" x="{X(i) - 50 / (n - 1):.2f}%" width="{100 / (n - 1):.2f}%" height="100%" data-tip="{e(tips(i))}"/>' for i in range(n))
    return frame_(o, top, labels, cls, steps, name=name)
def columns(vals, top, labels, tips, cls="h-s", tone="u", steps=1, name="", last=None):
    n = len(vals); s = 100 / n; o = ""
    for i, v in enumerate(vals):
        h = 100 * v / top
        if v: o += f'<rect class="g-{tone}" x="{i * s + s * .16:.2f}%" y="{100 - h:.2f}%" width="{s * .68:.2f}%" height="{h:.2f}%" rx="2"/>'
        o += f'<rect class="hit" x="{i * s:.2f}%" width="{s:.2f}%" height="100%" data-tip="{e(tips(i))}"/>'
    if last: o += f'<text class="val" x="100%" y="{100 - 100 * vals[-1] / top:.2f}%" dy="-6" text-anchor="end">{last}</text>'
    return frame_(o, top, labels, cls, steps, name=name)
def bridge(steps, top, cls="h-m", name=""):
    """From one number to another, each step with its cause."""
    n = len(steps); s = 100 / n; cur = 0; o = ""; Y = lambda v: 100 * (1 - v / top)
    for i, (t, v, total) in enumerate(steps):
        a, b = (v, 0) if total else (max(cur, cur + v), min(cur, cur + v)); cur = v if total else cur + v; lab = num(v) if total else f"+{v}" if v > 0 else f"\u2212{-v}" if v else "0"
        o += f'<rect class="{"tot" if total else "up" if v > 0 else "down"}" x="{i * s + s * .2:.2f}%" y="{Y(a):.2f}%" width="{s * .6:.2f}%" height="{max(Y(b) - Y(a), 1):.2f}%" rx="2" data-tip="{e(t)}|{lab}"/><text class="val" x="{i * s + s / 2:.2f}%" y="{Y(a):.2f}%" dy="-6" text-anchor="middle">{lab}</text>'
        if i < n - 1: o += f'<rect class="join" x="{i * s + s * .8:.2f}%" y="{Y(cur):.2f}%" width="{s * .4:.2f}%" height="1"/>'
    return frame_(o, top, [e(t) for t, _, _ in steps], cls, 2, True, name)
def as_table(head, body, text="The numbers"): return f'<details class="more"><summary>{text}</summary><div class="scroll" tabindex="0" role="region" aria-label="{e(text)}">{table(head, body, "keep tight")}</div></details>'

# ---------- frame ----------
NAV = [("start", "Start", ""), ("findings", "Findings", "findings.html"), ("fixes", "Fixes", "fixes.html"), ("machines", "Machines", "machines.html"), ("scans", "Scans", "scans.html"), ("work", "Work", "board.html"), ("activity", "Activity", "activity.html"), ("reports", "Reports", "reports.html"), ("detections", "Detections", "detections.html")]
SUB = {"findings": [("All findings", "findings.html"), ("Exceptions", "exceptions.html"), ("Closed", "closed.html")], "machines": [("All machines", "machines.html"), ("Access", "access.html"), ("Host keys", "host-keys.html"), ("SSH keys", "keys.html"), ("Discovery", "discovery.html")], "scans": [("All scans", "scans.html"), ("Schedules", "schedules.html"), ("Logs", "logs.html")],
       "work": [("Tasks", "board.html"), ("For me", "for-me.html")], "reports": [("All reports", "reports.html"), ("Basket", "basket.html"), ("Planned", "plans.html"), ("Templates and brands", "templates.html")], "detections": [("Coverage", "detections.html"), ("All flaws", "detections-list.html"), ("Quality", "quality.html"), ("Content", "content.html"), ("Review", "review.html")]}
VIEWS = [("Management", "start-management.html", "manage"), ("Programme", "start-programme.html", "route"), ("Security", "start-security.html", "findings"), ("My work", "start-my-work.html", "fixes"), ("Audit", "start-audit.html", "audit")]
PALETTES = ["harbour", "cobalt", "spruce", "mulberry", "kiln", "graphite", "contrast"]
LOGO = '<svg class="mark" viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="3.2" aria-hidden="true"><path d="M7 27V5h10a7 7 0 0 1 0 14H12"/><circle cx="24.5" cy="25" r="2.6" fill="currentColor" stroke="none"/></svg>'
HATCH = '<svg class="defs" width="0" height="0" aria-hidden="true"><defs><pattern id="hatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><path d="M1.2 0V5"/></pattern><pattern id="hatch-b" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><path d="M1.2 0V5"/></pattern></defs></svg>'
def looks(inside=True):
    """The menu for the look. In the console a form that the server keeps with the account."""
    sw = "".join(f'<label class="swatch"><input type="radio" name="palette" value="{p}" data-set="palette"{" checked" if p == "harbour" else ""}><span class="sw" data-palette="{p}" aria-hidden="true"></span>{"High contrast" if p == "contrast" else p.capitalize()}</label>' for p in PALETTES)
    pick = lambda n, items: '<div class="seg s">' + "".join(f'<label><input type="radio" name="{n}" value="{v}" data-set="{n}"{" checked" if i == 0 else ""}>{t}</label>' for i, (v, t) in enumerate(items)) + "</div>"
    
    end = '<button class="btn main s no-script" type="submit">Save</button>' if inside else ""   # before the sign-in only this browser keeps it
    return f'<details class="menu look{"" if inside else " js-only"}"><summary class="round" aria-label="Colours and density">{ic("bright")}</summary><form class="pop wide"{" action=" + Q + "actions.html#look" + Q if inside else ""}><fieldset><legend>Colours</legend><div class="swatches">{sw}</div></fieldset><fieldset><legend>Light or dark</legend>{pick("theme", [("system", "As the system"), ("light", "Light"), ("dark", "Dark")])}</fieldset><fieldset><legend>Rows</legend>{pick("density", [("roomy", "Roomy"), ("compact", "Compact")])}</fieldset>{end}</form></details>'
BANNED = ("\u2014", " style=", "<script>", "onclick", "finding(s)", "compliant", "not exploited", "certified", "lorem")
PAGES = {}
def doc(title, body, root="", cls="", palette="harbour", theme=""):
    used = sorted(set(re.findall(r'href="#i-([\w-]+)"', body))); sprite = HATCH.replace("</defs>", "</defs>" + "".join(symbol(n) for n in used))
    return f'''<!DOCTYPE html>
<html lang="en" data-palette="{palette}"{f' data-theme="{theme}"' if theme else ""}>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark"><title>{e(title)} | Provaset</title>
<link rel="icon" href="{root}icons/logo.svg" type="image/svg+xml"><link rel="stylesheet" href="{root}themes.css"><link rel="stylesheet" href="{root}app.css"><script src="{root}app.js"></script></head>
<body{f' class="{cls}"' if cls else ""}>{sprite}
{body}
</body></html>
'''
def keep(path, t):
    """Every page goes through here: no em dash, no inline style or script, no id twice, no banned word."""
    low = t.lower(); assert ">None<" not in t.replace('class="q">None<', ""), (path, "a value is missing")
    for b in BANNED: assert b.lower() not in low, (path, b, low[max(0, low.find(b.lower()) - 100):low.find(b.lower()) + 60])
    ids = re.findall(r'\sid="([^"]+)"', t); twice = {i for i in ids if ids.count(i) > 1}; assert not twice, (path, twice)
    assert path not in PAGES, path; PAGES[path] = t
def stop_bar(stopped, lift=True):
    """The bar above every page while everything is stopped: since when, by whom, why. Operators get the way to go on."""
    t, who, why = stopped; return f'<aside class="band-top stopped" aria-label="Everything is stopped">{ic("stop")}<p><b>Everything is stopped since {t} by {who}: {why}.</b> No machine is contacted.</p>{btn("Go on", "stop-on.html", "s") if lift else ""}</aside>'
def page(w, name, title, body, nav, sub="", palette="harbour", theme="", drawer="", start="start-security.html", me=("J. Hale", "Operator, team Security"), stopped=None, lift=True):
    """The frame of every page behind the sign-in. stopped: (since, who, why) while everything is stopped."""
    can = me[1].startswith(("Operator", "Admin")); stop = f'<a class="to-stop" href="../500/stop.html" aria-label="Stop everything">{ic("stop")}<span>Stop</span></a>' if can and not stopped else ""; bar_ = stop_bar(stopped, can and lift) if stopped else ""
    cur = ' aria-current="page"'; mine = sum(t["who"] == me[0] for t in w.tasks if t["state"] != "done"); badge = f'<span class="n"><span class="sr">, for you: </span>{mine}</span>' if mine else ""
    def entry(i, t, h, wide=True):
        h = h or start; subs = f'<ul class="subs">{"".join(f"<li><a href={Q}{a}{Q}{cur if s == sub else str()}>{s}</a></li>" for s, a in SUB[i])}</ul>' if i in SUB and i == nav and wide else ""
        return f'<li><a href="{h}"{cur if i == nav else ""}>{ic(i)}<span>{t}</span>{badge if i == "work" else ""}</a>{subs}</li>'
    pins = "".join(f'<li><a href="{h}">{ic(i)}<span>{t}</span><b>{num(n)}</b></a></li>' for t, h, i, n in w.pins)
    rail = f'<nav class="rail" aria-label="Main"><a class="logo" href="{start}" aria-label="Provaset, start page">{LOGO}<span>Provaset</span></a><ul>{"".join(entry(*x) for x in NAV)}</ul><div class="pins"><h2>Pinned views</h2><ul>{pins}</ul></div><ul class="low">{entry("settings", "Settings", "settings.html")}</ul></nav>'
    find = lambda k: f'<form class="find" role="search" action="search.html">{ic("search")}<label class="sr" for="find{k}">Find a machine, a CVE, a package or a person</label><input id="find{k}" type="search" name="q" placeholder="Machine, CVE, package, person" autocomplete="off"{" data-find" if not k else ""}><kbd class="js-only" aria-hidden="true">/</kbd></form>'
    no = f'<a class="warn" href="{start if "programme" in start else "start-security.html"}#unchecked">{ic("no-read")}<span><b>{len(w.no)}<span class="of"> of {w.n}</span></b> not checked</span></a>' if w.no else f'<span>{ic("check")}<span>All {w.n} machines checked</span></span>'
    first = next((t for t, h, _ in VIEWS if h == start), "Security")
    me_ = f'<details class="menu me"><summary class="round">{avatar(me[0], False)}<span class="sr">{me[0]}, your account</span></summary><div class="pop"><p><b>{me[0]}</b><br>{me[1]}</p><a href="account.html">{ic("user")}Account</a><a href="appearance.html">{ic("bright")}Appearance</a><a href="{start}">{ic("start")}Start page: {first}</a><a href="../login-out.html">{ic("lock")}Sign out</a></div></details>'
    tabs = [NAV[0], NAV[1], NAV[5], NAV[3]]; rest = [x for x in NAV if x not in tabs] + [("settings", "Settings", "settings.html")]
    bottom = f'<nav class="tabbar" aria-label="Main, small window">{"".join(f"<a href={Q}{h or start}{Q}{cur if i == nav else str()}>{ic(i)}<span>{t}</span></a>" for i, t, h in tabs)}<details class="menu up"><summary{" class=" + Q + "on" + Q if nav in [r[0] for r in rest] else ""}>{ic("more")}<span>More</span></summary><div class="pop">{"".join(f"<a href={Q}{h}{Q}{cur if i == nav else str()}>{ic(i)}{t}</a>" for i, t, h in rest)}</div></details></nav>'
    subnav = f'<div class="subn">{seg([(s, a, "", s == sub) for s, a in SUB[nav]], "Pages of " + dict((x[0], x[1]) for x in NAV)[nav])}</div>' if nav in SUB else ""   # from 1600 px on the navigation has them
    t = f'''<a class="skip" href="#main">Skip to the content</a>
<div class="frame">{rail}
<div class="desk"><header class="top"><a class="logo only-phone" href="{start}" aria-label="Provaset, start page">{LOGO}</a>{find("")}
<div class="data"><span class="opt">{ic("clock")}<span>Scan today, <b>05:12 UTC</b></span></span>{no}<a class="opt" href="start-security.html#content">{ic("detections")}<span>Content <b>42</b>, 18 hours old</span></a></div>
<details class="menu only-phone"><summary class="round" aria-label="Search">{ic("search")}</summary><div class="pop wide">{find(2)}</div></details>{stop}{looks()}<a class="round" href="for-me.html" aria-label="For me, 3 new">{ic("inbox")}<span class="dotn" aria-hidden="true"></span></a>{me_}</header>
<main class="sheet" id="main" tabindex="-1">{bar_}{subnav}{body}</main></div></div>
{bottom}{drawer}'''
    keep(f"{w.key}/{name}", doc(title, t.replace('"../500/', '"') if w.key == "500" else t, "../", "", palette, theme))
def views(cur, end=""): return f'<div class="views">{seg([(t, h, i, t == cur) for t, h, i in VIEWS], "Start page for")}<div class="acts">{end}</div></div>'
def head(h1, sub="", acts="", crumb=""): return f'<header class="ph"><div>{crumb}<h1>{h1}</h1>{f"<p class={Q}sub{Q}>{sub}</p>" if sub else ""}</div>{f"<div class={Q}acts{Q}>{acts}</div>" if acts else ""}</header>'
def gate(name, title, body): keep(name, doc(title, f'<div class="gate"><header>{LOGO}<b>Provaset</b>{looks(False)}</header><main id="main">{body}</main></div>', "", "gateb"))
