"""The colour themes. Colours are chosen in OKLCH, written as hex, and checked here:
every pair of text and ground that the look uses, in every theme, light and dark.
Severity, verdict and state have one set for all themes: a theme can change the
navigation, the ground, the lines and the accent, and nothing else.
Writes ../css/themes.css and ../data/themes.json. Stops when a pair fails."""
import math, json, os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def _lin(L, C, h):
    a, b = C * math.cos(math.radians(h)), C * math.sin(math.radians(h))
    l, m, s = L + .3963377774*a + .2158037573*b, L - .1055613458*a - .0638541728*b, L - .0894841775*a - 1.2914855480*b
    l, m, s = l**3, m**3, s**3
    return (4.0767416621*l - 3.3077115913*m + .2309699292*s, -1.2684380046*l + 2.6097574011*m - .3413193965*s, -.0041960863*l - .7034186147*m + 1.7076147010*s)
def ok(L, C, h):
    """OKLCH to hex. Chroma gives way when the colour is outside of sRGB."""
    while C > 0 and not all(-1e-4 <= v <= 1 + 1e-4 for v in _lin(L, C, h)): C -= .002
    g = lambda v: 12.92*v if v <= .0031308 else 1.055*v**(1/2.4) - .055
    return "#" + "".join(f"{round(255*min(1, max(0, g(max(0, v))))):02x}" for v in _lin(L, max(C, 0), h))
def lum(x):
    c = [int(x[i:i+2], 16)/255 for i in (1, 3, 5)]; c = [v/12.92 if v <= .04045 else ((v+.055)/1.055)**2.4 for v in c]
    return .2126*c[0] + .7152*c[1] + .0722*c[2]
def con(a, b): a, b = lum(a), lum(b); return (max(a, b)+.05)/(min(a, b)+.05)
def lab(x):
    c = [int(x[i:i+2], 16)/255 for i in (1, 3, 5)]; r, g, b = [v/12.92 if v <= .04045 else ((v+.055)/1.055)**2.4 for v in c]
    l, m, s = [v**(1/3) for v in (.4122214708*r+.5363325363*g+.0514459929*b, .2119034982*r+.6806995451*g+.1073969566*b, .0883024619*r+.2817188376*g+.6299787005*b)]
    return (.2104542553*l+.7936177850*m-.0040720468*s, 1.9779984951*l-2.4285922050*m+.4505937099*s, .0259040371*l+.7827717662*m-.8086757660*s)
def dist(a, b): return 100*math.dist(lab(a), lab(b))

# ---------- the signs: the same in every theme ----------
SIGNS = {  # name: (light, dark)
 "x":      (ok(.52,.2,30),    ok(.67,.195,26)),     # act now: exposed, used in attacks
 "x-ink":  (ok(.455,.17,29),  ok(.80,.115,29)),
 "x-wash": (ok(.955,.022,29), ok(.305,.065,29)),
 "x-line": (ok(.83,.085,29),  ok(.47,.11,29)),
 "x-solid":(ok(.52,.195,29),  ok(.72,.165,29)),
 "x-on":   ("#ffffff", ok(.18,.04,29)),
 "u":      (ok(.61,.14,78),   ok(.80,.14,74)),     # not known: not read, not checked, no data
 "u-ink":  (ok(.46,.095,75),  ok(.86,.105,84)),
 "u-wash": (ok(.963,.034,86), ok(.315,.05,80)),
 "u-line": (ok(.83,.105,82),  ok(.50,.085,80)),
 "u-solid":(ok(.83,.155,82),  ok(.80,.135,80)),
 "u-on":   (ok(.24,.045,70),  ok(.2,.04,70)),
 "s":      (ok(.54,.115,246), ok(.715,.11,246)),    # held: something stops it, or a person decided
 "s-ink":  (ok(.43,.078,245), ok(.83,.065,240)),
 "s-wash": (ok(.95,.018,240), ok(.31,.042,245)),
 "s-line": (ok(.81,.045,240), ok(.47,.065,245)),
 "g":      (ok(.505,.12,163), ok(.80,.125,164)),    # proven: a scan has read the fixed version
 "g-ink":  (ok(.43,.09,158),  ok(.84,.095,160)),
 "g-wash": (ok(.955,.03,160), ok(.30,.045,162)),
 "g-line": (ok(.80,.075,160), ok(.46,.075,162)),
 # severity: one hue, darker is worse in the light, brighter is worse in the dark
 "sev-1":  (ok(.735,.075,29), ok(.50,.055,29)),
 "sev-2":  (ok(.65,.14,29),   ok(.595,.105,29)),
 "sev-3":  (ok(.525,.185,29), ok(.70,.155,29)),
 "sev-4":  (ok(.37,.135,29),  ok(.83,.105,29)),
 # kinds of event: scan, person, content. The other kinds use the signs
 "k1":     (ok(.52,.09,200),  ok(.74,.095,200)),
 "k2":     (ok(.55,.18,305),  ok(.70,.15,305)),
 "k3":     (ok(.50,.02,250),  ok(.72,.02,250)),
}
# ---------- the themes ----------
def theme(title, say, nh, nc, ph, pc, ac, mark, nl=.30, dl=.235, light_nav=False):
    """nh, nc: hue and chroma of the navigation. ph, pc: of the ground. ac: accent (L, C, h) light and dark. mark: the light tone on the navigation."""
    t = {"title": title, "say": say}
    t["paper"]   = (ok(.968, pc, ph),       ok(.178, pc*1.3, ph))
    t["surface"] = (ok(.996, pc*.18, ph),   ok(.222, pc*1.5, ph))
    t["band"]    = (ok(.945, pc*1.5, ph),   ok(.264, pc*1.9, ph))
    t["band-2"]  = (ok(.905, pc*2.3, ph),   ok(.32, pc*2.4, ph))
    t["field"]   = ("#ffffff",              ok(.16, pc*1.1, ph))
    t["rule"]    = (ok(.895, pc*1.5, ph),   ok(.33, pc*1.9, ph))
    t["rule-strong"] = (ok(.74, pc*2, ph),  ok(.47, pc*2, ph))
    t["control"] = (ok(.60, pc*1.8, ph),    ok(.60, pc*1.8, ph))
    t["ink"]     = (ok(.21, pc*1.8, ph),    ok(.945, pc*.6, ph))
    t["ink-2"]   = (ok(.40, pc*2, ph),      ok(.80, pc*1.2, ph))
    t["ink-3"]   = (ok(.485, pc*2, ph),     ok(.70, pc*1.4, ph))
    t["mark-quiet"] = (ok(.60, pc*1.8, ph), ok(.60, pc*1.8, ph))
    (al, acr, ah), (dl_, dc, dh) = ac
    t["accent"]  = (ok(al, acr, ah),        ok(dl_, dc, dh))
    t["accent-hover"] = (ok(al-.07, acr, ah), ok(dl_+.06, dc*.8, dh))
    t["accent-ink"] = ("#ffffff",           ok(.17, .03, dh))
    t["accent-wash"] = (ok(.945, .028, ah), ok(.30, .055, dh))
    t["accent-line"] = (ok(.80, .075, ah),  ok(.47, .085, dh))
    if light_nav:
        t["nav"] = (ok(.94, .016, nh), ok(.205, .012, nh)); t["nav-2"] = (ok(.885, .032, nh), ok(.30, .03, nh))
        t["nav-ink"] = (ok(.21, .02, nh), ok(.95, .006, nh)); t["nav-ink-2"] = (ok(.38, .025, nh), ok(.80, .012, nh))
        t["nav-line"] = (ok(.84, .03, nh), ok(.36, .025, nh)); t["nav-mark"] = (ok(*mark[0]), ok(*mark[1]))
        t["hero"] = (ok(.94, .024, nh), ok(.255, .025, nh)); t["hero-2"] = (ok(.955, .018, nh), ok(.315, .032, nh)); t["hero-line"] = (ok(.80, .04, nh), ok(.42, .04, nh))
    else:
        t["nav"] = (ok(nl, nc, nh), ok(dl, nc*.72, nh)); t["nav-2"] = (ok(nl+.105, nc*1.25, nh), ok(dl+.10, nc*.95, nh))
        t["nav-ink"] = (ok(.975, .008, nh), ok(.96, .008, nh)); t["nav-ink-2"] = (ok(.86, nc*.55, nh), ok(.82, nc*.4, nh))
        t["nav-line"] = (ok(nl+.15, nc*1.1, nh), ok(dl+.13, nc*.8, nh)); t["nav-mark"] = (ok(*mark), ok(*mark))
        t["hero"] = (ok(nl+.03, nc*1.12, nh), ok(dl+.045, nc*.9, nh)); t["hero-2"] = (ok(nl+.068, nc*1.2, nh), ok(dl+.10, nc*1.0, nh)); t["hero-line"] = (ok(nl+.19, nc*1.1, nh), ok(dl+.19, nc*.9, nh))
    return t
T = {
 "harbour": theme("Harbour", "Petrol and cobalt", 222, .056, 210, .0055, ((.45,.185,262),(.80,.095,262)), (.84,.10,195)),
 "moss":    theme("Moss", "Forest green and teal", 160, .046, 150, .0085, ((.445,.08,205),(.81,.085,200)), (.87,.13,128)),
 "plum":    theme("Plum", "Aubergine and orchid", 332, .062, 330, .0075, ((.45,.165,328),(.81,.11,328)), (.84,.10,350)),
 "clay":    theme("Clay", "Fired earth and ink blue", 42, .052, 70, .0115, ((.42,.12,268),(.81,.085,266)), (.86,.105,70)),
 "slate":   theme("Slate", "Graphite and indigo", 270, .016, 265, .0035, ((.46,.19,281),(.80,.10,284)), (.84,.075,284), nl=.285),
 "linen":   theme("Linen", "Light navigation, cobalt", 85, .02, 90, .0075, ((.45,.185,262),(.80,.095,262)), ((.45,.185,262),(.80,.095,262)), light_nav=True),
}
# high contrast: black, white, and signs at 7:1. No tint carries meaning, every edge is drawn
hc = {k: v for k, v in T["slate"].items()}
hc.update({"title":"High contrast","say":"Black, white, strong edges, text at 7:1 or more",
 "paper":("#ffffff","#000000"),"surface":("#ffffff","#000000"),"band":("#f0f0f0","#1c1c1c"),"band-2":("#dcdcdc","#333333"),"field":("#ffffff","#000000"),
 "rule":("#6b6b6b","#8c8c8c"),"rule-strong":("#000000","#ffffff"),"control":("#000000","#ffffff"),"ink":("#000000","#ffffff"),"ink-2":("#1f1f1f","#ededed"),"ink-3":("#363636","#d6d6d6"),"mark-quiet":("#4a4a4a","#b4b4b4"),
 "accent":("#0033a0","#9ecbff"),"accent-hover":("#001f66","#d2e6ff"),"accent-ink":("#ffffff","#000000"),"accent-wash":("#e3ebff","#12294d"),"accent-line":("#0033a0","#9ecbff"),
 "nav":("#000000","#000000"),"nav-2":("#ffffff","#ffffff"),"nav-ink":("#ffffff","#ffffff"),"nav-ink-2":("#ffffff","#ffffff"),"nav-line":("#ffffff","#ffffff"),"nav-mark":("#ffe066","#ffe066"),
 "hero":("#000000","#000000"),"hero-2":("#1c1c1c","#1c1c1c"),"hero-line":("#ffffff","#ffffff")})
HC_SIGNS = {"x":("#960000","#ff6b5e"),"x-ink":("#8f0000","#ffb3a7"),"x-wash":("#ffffff","#000000"),"x-line":("#a80000","#ff8f80"),"x-solid":("#a80000","#ff8f80"),"x-on":("#ffffff","#000000"),
 "u":("#8f6900","#ffd257"),"u-ink":("#583a00","#ffd879"),"u-wash":("#ffffff","#000000"),"u-line":("#6b4700","#ffc94d"),"u-solid":("#ffd24d","#ffc94d"),"u-on":("#000000","#000000"),
 "s":("#0a4f9e","#7ab8ff"),"s-ink":("#0b3e6b","#b5dafa"),"s-wash":("#ffffff","#000000"),"s-line":("#0f4c81","#8cc4f5"),
 "g":("#006b50","#7df0c4"),"g-ink":("#004d2f","#9aebc3"),"g-wash":("#ffffff","#000000"),"g-line":("#005c38","#6fe0a8"),
 "sev-1":("#8a5a52","#8a625b"),"sev-2":("#a03a2a","#c4705f"),"sev-3":("#8f0000","#ff8f80"),"sev-4":("#520000","#ffd0c8"),
 "k1":("#00565c","#7fd8df"),"k2":("#6a1f86","#e0a8f5"),"k3":("#333333","#cccccc")}
T["contrast"] = hc

def main():
    bad, low, rows = [], {}, []
    for n, t in T.items():
        S = dict(SIGNS, **(HC_SIGNS if n == "contrast" else {})); need = 7 if n == "contrast" else 4.5
        for m in (0, 1):
            c = {k: v[m] for k, v in list(t.items()) + list(S.items()) if isinstance(v, tuple)}
            # inside of the coloured panel and the navigation the dark signs are used, except with the light navigation
            d = {k: v[1 if n != "linen" else m] for k, v in S.items()}
            P = []
            for g in ("paper", "surface", "band", "band-2", "field"):
                for f in ("ink", "ink-2") + (("ink-3",) if g not in ("band-2",) else ()): P.append((f, c[f], g, c[g], need))
                if g != "band-2": P.append(("accent", c["accent"], g, c[g], need))
            for g in ("paper", "surface", "band"):
                for s in "xusg": P.append((s+"-ink", c[s+"-ink"], g, c[g], need)); P.append((s, c[s], g, c[g], 3))
                P.append(("control", c["control"], g, c[g], 3)); P.append(("mark-quiet", c["mark-quiet"], g, c[g], 3))
                for k in ("k1", "k2", "k3"): P.append((k, c[k], g, c[g], 3))
                P.append(("sev-1", c["sev-1"], g, c[g], 1.9))
            for s in "xusg": P += [(s+"-ink", c[s+"-ink"], s+"-wash", c[s+"-wash"], need), (s, c[s], s+"-wash", c[s+"-wash"], 3), ("ink", c["ink"], s+"-wash", c[s+"-wash"], need), ("ink-2", c["ink-2"], s+"-wash", c[s+"-wash"], need)]
            P += [("x-on", c["x-on"], "x-solid", c["x-solid"], need), ("u-on", c["u-on"], "u-solid", c["u-solid"], need), ("accent-ink", c["accent-ink"], "accent", c["accent"], need), ("accent-ink", c["accent-ink"], "accent-hover", c["accent-hover"], need),
                  ("ink", c["ink"], "accent-wash", c["accent-wash"], need), ("ink-2", c["ink-2"], "accent-wash", c["accent-wash"], need), ("accent", c["accent"], "accent-wash", c["accent-wash"], need),
                  ("nav-ink", c["nav-ink"], "nav", c["nav"], need), ("nav-ink-2", c["nav-ink-2"], "nav", c["nav"], need), ("nav-mark", c["nav-mark"], "nav", c["nav"], 3)]
            if n != "contrast": P += [("nav-ink", c["nav-ink"], "nav-2", c["nav-2"], need), ("nav-ink-2", c["nav-ink-2"], "nav-2", c["nav-2"], need)]
            for g in ("hero", "hero-2", "nav"):
                P += [("nav-ink", c["nav-ink"], g, c[g], need), ("nav-ink-2", c["nav-ink-2"], g, c[g], need)]
                for s in "xusg": P += [("dark "+s+"-ink", d[s+"-ink"], g, c[g], need), ("dark "+s, d[s], g, c[g], 3)]
            for f, a, g, b, w in P:
                r = con(a, b); k = (n, "light dark".split()[m]); 
                if w >= 4.5 and r < low.get(k, (99,))[0]: low[k] = (round(r, 2), f, g)
                if r < w: bad.append(f"{n} {'light dark'.split()[m]}: {f} {a} on {g} {b} = {r:.2f}, needs {w}")
            if n != "contrast":
                near = {s: round(dist(c["accent"], c[s]), 1) for s in "xusg"}; q = min(near, key=near.get)
                rows.append((n, m, c["accent"], q, near[q]))
    for r in rows: print("accent against the signs:", *r)
    for k, v in low.items(): print("lowest text contrast", *k, *v)
    if bad: print("\n".join(bad)); sys.exit(1)
    order = [k for k in T["harbour"] if k not in ("title", "say")]
    pair = lambda v: v[0] if v[0] == v[1] else f"light-dark({v[0]}, {v[1]})"
    out = ["/* Written by source/themes.py. Do not edit by hand: the script checks the contrast of every pair.\n   A theme sets the navigation, the ground, the lines and the accent. The signs come first and are the same in every theme. */"]
    out.append(":root, [data-palette] {\n" + "\n".join(f"  --{k}: {pair(v)};" for k, v in SIGNS.items()) + "\n}")
    for n, t in T.items():
        sel = ':root, [data-palette="harbour"]' if n == "harbour" else f'[data-palette="{n}"]'
        body = [f"  --{k}: {pair(t[k])};" for k in order]
        if n == "contrast": body += [f"  --{k}: {pair(v)};" for k, v in HC_SIGNS.items()]
        out.append(f"/* {t['title']}: {t['say']} */\n{sel} {{\n" + "\n".join(body) + "\n}")
    os.makedirs(HERE + "/css", exist_ok=True); os.makedirs(HERE + "/data", exist_ok=True)
    open(HERE + "/css/themes.css", "w").write("\n\n".join(out) + "\n")
    json.dump({"signs": SIGNS, "themes": T, "contrast_signs": HC_SIGNS, "lowest": {" ".join(k): v for k, v in low.items()}}, open(HERE + "/data/themes.json", "w"), indent=1)
    print("all pairs hold")
if __name__ == "__main__": main()
