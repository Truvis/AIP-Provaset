"""Appearance settings, the sheet with all themes, the first page of the executive report."""
from ui import *
import start, themes as TH
from themes import T, SIGNS, HC_SIGNS, ok, con, dist
def mock(n, t, a=""):
    h = '<i class="mk-x"></i>' * 2 + '<i class="mk-u"></i><i class="mk-s"></i><i class="mk-g"></i>'
    return f'<span class="mock" data-palette="{n}" data-theme="{t}"{a}><span class="mk-n"><i></i><i class="on"></i><i></i><i></i><i></i></span><span class="mk-p"><span class="mk-h">{h}</span><span class="mk-c"><i class="a"></i><i></i><span class="mk-r"><i class="mk-x"></i><i class="mk-u"></i><i class="mk-s"></i><i class="mk-g"></i><i class="bt"></i></span></span></span></span>'
P_ = [[.152286,1.052583,-.204868],[.114503,.786281,.099216],[-.003882,-.048116,1.051998]]; D_ = [[.367322,.860646,-.227968],[.280085,.672501,.047413],[-.01182,.04294,.968881]]; T_ = [[1.255528,-.076749,-.178779],[-.078411,.930809,.147602],[.004733,.691367,.3039]]
def sim(x, M):
    if M is None: return x
    c = [int(x[i:i+2], 16)/255 for i in (1, 3, 5)]; c = [v/12.92 if v <= .04045 else ((v+.055)/1.055)**2.4 for v in c]; q = [min(1, max(0, sum(a*b for a, b in zip(r, c)))) for r in M]
    return "#" + "".join(f"{round(255*(12.92*v if v <= .0031308 else 1.055*v**(1/2.4)-.055)):02x}" for v in q)
def swatch(c, lab): return f'<svg role="img" aria-label="{lab}"><rect width="100%" height="100%" fill="{c}"/></svg>'
ORG = ' data-accent="org"'
def appearance(**kw):
    tiles = "".join(f'<label class="pal"><input type="radio" name="palette" value="{n}" data-palette-pick{" checked" if n == "harbour" else ""}><span class="pv">{mock(n, "light")}{mock(n, "dark")}</span><span class="nm"><b>{t["title"]}</b><span>{t["say"] if n != "contrast" else "Strong edges, text at 7:1"}</span></span></label>' for n, t in T.items())
    own_ = f'<label class="pal"><input type="radio" name="palette" value="org"><span class="pv">{mock("slate", "light", ORG)}{mock("slate", "dark", ORG)}</span><span class="nm"><b>Example Corp</b><span>Slate with your own accent</span></span></label>'
    opt = lambda name, rows, attr, on: '<div class="opt3">' + "".join(f'<label><input type="radio" name="{name}" value="{v}" {attr}{" checked" if v == on else ""}>{icon(i)}{t}</label>' for v, i, t in rows) + "</div>"
    look = f'''<div class="pals">{tiles}{own_}</div>
<div class="gap-top"><div class="setrow"><div>Light or dark</div><div>{opt("theme", [("system", "machine", "As my computer"), ("light", "light", "Light"), ("dark", "dark", "Dark")], "data-theme-pick", "system")}</div></div>
<div class="setrow"><div>Space<span>Rows on one screen</span></div><div>{opt("density", [("normal", "rows", "Normal"), ("compact", "log", "Compact, one line for each finding")], "data-density-pick", "normal")}</div></div>
<div class="setrow"><div>Text</div><div>{opt("text", [("normal", "size", "Normal"), ("large", "size", "Large")], "data-text-pick", "normal")}</div></div>
<div class="setrow"><div>Start with<span>The page after the sign-in</span></div><div>{opt("start", [("m", "case", "Management"), ("p", "trend", "Programme"), ("s", "aim", "Security"), ("w", "fixes", "My work"), ("a", "clip", "Audit")], "", "s")}</div></div></div>'''
    S = [("x", "v-exposed", "Act now", "Exposed, used in attacks, late"), ("u", "ask", "Not known", "Not read, not checked, no data"), ("s", "v-stopped", "Held back", "Something stops it, or a person decided"), ("g", "v-resolved", "Proven", "A scan has read the fixed version")]
    sg = "".join(f'<div class="sign tint-{t}"><h3 class="is-{t}-t">{icon(i)}{a}</h3><p>{b}</p>{bar([(t, 1, a)], cls="fat", h=12)}</div>' for t, i, a, b in S)
    sev = "".join(f"<span>{prio(p)}</span>" for p in ("critical", "high", "medium", "low"))
    rows = "".join(f'<span class="hd">{n}</span>' + "".join(swatch(sim(SIGNS[k][0], M), f"{t} as seen with {n}") for k, t in (("x", "act now"), ("u", "not known"), ("s", "held back"), ("g", "proven"))) for n, M in (("All colours", None), ("Weak red (protan)", P_), ("Weak green (deutan)", D_), ("Weak blue (tritan)", T_)))
    signs = f'<div class="signs">{sg}</div><p class="facts-r gap-s"><b>Severity</b>{sev}<span>One hue, more is worse</span></p><details class="more-text" open><summary>How the colours look with a colour vision deficiency</summary><div class="cvd gap-top">{rows}</div><p>Each sign also has its own form and its word. Not known is always hatched or broken.</p></details>'
    # accent of the organisation: typed colour, what the console makes of it, and the checks
    typed = "#00718f"; li, da = ok(.47, .095, 222), ok(.80, .095, 215); sl = T["slate"]
    chk = [("White text on it", con("#ffffff", li), 4.5), ("As a link on the ground", con(li, sl["paper"][0]), 4.5), ("In the dark, on the ground", con(da, sl["paper"][1]), 4.5)]
    open(f"{HERE}/css/brand.css", "w").write(f'/* The console writes this file from the checked accent of the organisation and serves it from its own address. */\n[data-accent="org"] {{\n  --accent: light-dark({li}, {da}); --accent-hover: light-dark({ok(.40, .09, 222)}, {ok(.86, .075, 215)}); --accent-ink: light-dark(#ffffff, {ok(.17, .03, 215)});\n  --accent-wash: light-dark({ok(.945, .028, 222)}, {ok(.30, .05, 215)}); --accent-line: light-dark({ok(.80, .07, 222)}, {ok(.47, .08, 215)});\n}}\n')
    ck = "".join(f'<li><span>{st("check", a, "g")}</span><span class="quiet">{v:.1f} to 1, needs {n}</span></li>' for a, v, n in chk) + f'<li><span>{st("check", "Not close to one of the four signs", "g")}</span><span class="quiet">nearest: held back</span></li>'
    org = f'''<div class="setrow three-c"><div><h3>Accent colour</h3><p>Buttons, links, selection</p><div class="hexf"><svg aria-hidden="true"><rect width="34" height="34" fill="{typed}"/></svg><label class="vh" for="acc">Accent colour</label><input id="acc" name="accent" type="text" value="{typed.upper()}" autocomplete="off">{btn("Check", "eye")}</div><p class="hint">Made darker to <code>{li.upper()}</code> in the light and lighter to <code>{da.upper()}</code> in the dark, so that text on it can be read.</p></div>
<div><h3>Checked when it is saved</h3><p>A colour that fails is not taken</p><ul class="rows2">{ck}</ul></div>
<div><h3>Theme at the start</h3><p>For people who chose none</p><label class="check"><input type="radio" name="d" checked> Harbour</label><label class="check"><input type="radio" name="d"> Example Corp</label><label class="check"><input type="checkbox" checked> People may choose their own theme</label><p class="hint">High contrast can always be chosen, also when this is off.</p><div class="gap-top">{btn("Choose a logo", "file", "btn-s")}</div></div></div>'''
    body = f'''<div class="head"><div><h1>Appearance</h1><p class="lede">For you, on every computer where you sign in. The four signs keep their colour in every theme.</p></div><div class="actions">{btn("Save", "check", "btn-main")}</div></div>
<div class="cols c-21"><div>{pane("Your colours", look, "palette", "", "7 themes, each in light and dark. All text has at least 4.5 to 1")}{pane("For the whole organisation", org, "team", "k2", "Only admins see this")}</div>
<div>{pane("Signs that never change", signs, "v-exposed", "x", "The same in every theme, in charts and in reports", cls="narrow")}</div></div>'''
    return shell("Appearance", "Settings", body, "Appearance", **kw)

def themes_sheet():
    cells = "".join(f'<figure><figcaption><b>{t["title"]}</b> {t["say"]}</figcaption><div><img src="work/themes/{n}-light.png" alt="{t["title"]}, light"><img src="work/themes/{n}-dark.png" alt="{t["title"]}, dark"></div></figure>' for n, t in T.items())
    s = lambda ic, tn, a, b: f'<li class="is-{tn}-t"><span class="is-{tn}">{icon(ic)}</span><b>{a}</b><span class="quiet">{b}</span></li>'
    note = f'<figure class="say"><figcaption><b>The same in all of them</b></figcaption><ul class="sheet-s">{s("v-exposed", "x", "Act now", "exposed, used in attacks, late")}{s("ask", "u", "Not known", "not read, not checked, no data")}{s("v-stopped", "s", "Held back", "something stops it, or a person decided")}{s("v-resolved", "g", "Proven", "a scan has read the fixed version")}</ul><p>{" ".join(prio(p) for p in ("critical", "high", "medium", "low"))}</p><p class="quiet">A theme changes the navigation, the ground, the lines and the accent. An organisation can set its own accent. Every pair of text and ground is computed: at least 4.5 to 1, in high contrast 7 to 1.</p></figure>'
    t = f'<!doctype html><html lang="en" data-palette="harbour" data-theme="light"><head><meta charset="utf-8"><title>All themes | Provaset</title><link rel="stylesheet" href="css/themes.css"><link rel="stylesheet" href="css/base.css"><link rel="stylesheet" href="css/look.css"></head><body class="sheet"><main><h1>Seven themes, each light and dark</h1><div class="sheet-g">{cells}{note}</div></main></body></html>'
    write("themes.html", t)

def flat(h):
    """In a file the machines are a picture and no links, and the names of the teams are no headings."""
    h = re.sub(r'<a class="(m [^"]+)" href="[^"]*"', r'<span class="\1"', h).replace("</span></a></li>", "</span></span></li>")
    return h.replace("<h3>", '<p class="wg-h">').replace("</h3>", "</p>")
def report(w=W41):
    c = start.counts(w.ms); by = defaultdict(list); [by[m["owner"]].append(m) for m in w.ms]
    fl = "".join(f'<tr><td class="name"><b>{a}</b><span class="sub">{b}</span></td><td>{m}</td><td>{s}</td><td>{o}</td></tr>' for a, b, m, s, o in (("A normal user can become administrator", "In sudo, on servers of the old billing system", "2, both late", "April 2022", '<span class="is-u-t"><b>Nobody</b></span>'), ("A normal user can become administrator", "In glibc, a library that every program uses", "2, one late", "November 2023", "Data, Payments")))
    tm = "".join(f'<li><span>{e(o) or "No owner"}</span>{start.mbar(ms, cls="fat", h=15)}<b>{len(ms)}</b></li>' for o, ms in sorted(by.items(), key=lambda t: (t[0] == "", -len(t[1]))))
    ask = [("Name an owner for the 2 old billing servers", "Both have a flaw that attackers use, 47 days late, and nobody works on them."), ("Give Data one maintenance window before 3 January", "The database copy db-replica-01 needs a restart to close a flaw that attackers use."), ("Decide what happens with legacy-erp-01 after 31 January", "The accepted risk ends on that day.")]
    asks = "".join(f'<li><b>{a}</b><span>{b}</span></li>' for a, b in ask)
    expo = w.hist["expo"]
    t = f'''<!doctype html><html lang="en" data-palette="harbour" data-theme="light"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Executive report, December 2026 | Provaset</title><link rel="stylesheet" href="css/themes.css"><link rel="stylesheet" href="css/base.css"><link rel="stylesheet" href="css/look.css"></head>
<body class="paper"><main class="sheet-a4"><header class="rh">{ava("Example Corp", True)}<span class="on-b">Example Corp</span><p><b>Executive report</b><br>December 2026, all 41 machines</p>{tlp("GREEN")}</header>
<section class="hero"><div class="hero-in"><div><h1>Attackers use 2 flaws that are open on <em>4 of our 41 machines.</em></h1><p class="say"><b>7 repairs</b> are later than we promised. <b>6 machines</b> were not checked, so the real number may be higher.</p></div><div class="hero-side">{flat(wall(w))}{wallkey([k for k in ("xf", "x", "n", "u", "s", "g") if c[k]])}</div></div></section>
<dl class="figs"><div class="fig"><dt>Open to attack</dt><dd class="big">16 <small>findings</small></dd><dd class="pic">{spark(expo, 130, 34, "x", "30 days", base=7)}</dd><dd class="foot">13 a month ago</dd></div><div class="fig"><dt>Repaired on time</dt><dd class="big">23 <small>of 28</small></dd><dd class="pic">{bar([("g", 23, "on time"), ("x", 5, "late")], cls="fat", h=13)}</dd><dd class="foot">in the last 90 days</dd></div><div class="fig"><dt>Machines checked</dt><dd class="big">35 <small>of 41</small></dd><dd class="pic">{bar([("g", 35, "checked"), ("u", 6, "not checked")], cls="fat", h=13)}</dd><dd class="foot">last night, 05:12 UTC</dd></div><div class="fig"><dt>Risks we carry</dt><dd class="big">1</dd><dd class="pic small quiet">legacy-erp-01</dd><dd class="foot">until 31 January 2027</dd></div></dl>
<section class="ask-r"><h2>What we ask you to decide</h2><ol>{asks}</ol></section>
<div class="rcols"><section><h2>Flaws that attackers use, open here</h2><table class="tbl"><thead><tr><th>What can happen</th><th>Machines</th><th>In use since</th><th>Works on it</th></tr></thead><tbody>{fl}</tbody></table><p class="small quiet">This says what attackers use elsewhere. It does not say that we were attacked. Sources: CISA list of 23 December, EU list of 25 December.</p></section>
<section><h2>How the teams stand</h2><ul class="hbars">{tm}</ul>{legend([('<span class="sw sw-x"></span>', "Exposed"), ('<span class="sw sw-u"></span>', "Not known"), ('<span class="sw sw-g"></span>', "Nothing open")])}</section></div>
<footer class="rf"><span>Made by Provaset, 25 December 2026, 06:00 UTC</span><span>1 linked report left out, its label is AMBER</span><span>Page 1 of 2</span>{tlp("GREEN")}</footer></main></body></html>'''
    write("report-executive.html", t)
def phones():
    P = [("start-management", "Management", "Harbour, light"), ("start-my-work", "My work", "Moss, dark"), ("finding", "One finding", "Harbour, light"), ("cve", "One CVE", "Plum, dark")]
    c = "".join(f'<figure><figcaption><b>{a}</b>, {b}</figcaption><img src="work/phones/{n}.png" alt="{a}, {b}"></figure>' for n, a, b in P)
    write("phones.html", f'<!doctype html><html lang="en" data-palette="harbour" data-theme="light"><head><meta charset="utf-8"><title>On a phone | Provaset</title><link rel="stylesheet" href="css/themes.css"><link rel="stylesheet" href="css/base.css"><link rel="stylesheet" href="css/look.css"></head><body class="phones"><main>{c}</main></body></html>')
def build(): write("appearance.html", appearance()); themes_sheet(); report(); phones()
if __name__ == "__main__": build()
