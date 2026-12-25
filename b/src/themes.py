"""Colour. Every value of the console is made here from a few numbers in OKLCH,
solved against its background for contrast and written as light-dark(light, dark).
Run it: it writes css/themes.css and prints what was measured."""
import math, json, os
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site", "css")

def _lin(c): return c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4
def _gam(c): return 12.92 * c if c <= .0031308 else 1.055 * c ** (1 / 2.4) - .055
def rgb(h): h = h.lstrip("#"); return [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
def tolab(r):
    r, g, b = (_lin(c) for c in r)
    l = (.4122214708 * r + .5363325363 * g + .0514459929 * b) ** (1 / 3)
    m = (.2119034982 * r + .6806995451 * g + .1073969566 * b) ** (1 / 3)
    s = (.0883024619 * r + .2817188376 * g + .6299787005 * b) ** (1 / 3)
    return .2104542553 * l + .793617785 * m - .0040720468 * s, 1.9779984951 * l - 2.428592205 * m + .4505937099 * s, .0259040371 * l + .7827717662 * m - .808675766 * s
def oklch(L, C, H):
    """hex of the colour. Chroma is taken back until it is in sRGB."""
    while True:
        a, b = C * math.cos(math.radians(H)), C * math.sin(math.radians(H))
        l, m, s = (L + .3963377774 * a + .2158037573 * b) ** 3, (L - .1055613458 * a - .0638541728 * b) ** 3, (L - .0894841775 * a - 1.291485548 * b) ** 3
        c = (4.0767416621 * l - 3.3077115913 * m + .2309699292 * s, -1.2684380046 * l + 2.6097574011 * m - .3413193965 * s, -.0041960863 * l - .7034186147 * m + 1.707614701 * s)
        if all(-1e-4 <= x <= 1.0001 for x in c) or C <= 0: return "#" + "".join(f"{round(max(0, min(1, _gam(max(0, x)))) * 255):02x}" for x in c)
        C -= .002
def lum(h): r, g, b = (_lin(c) for c in rgb(h)); return .2126 * r + .7152 * g + .0722 * b
def cr(a, b): a, b = sorted((lum(a), lum(b)), reverse=True); return (a + .05) / (b + .05)
def solve(want, bg, C, H, dark):
    """The colour of this hue nearest to the background that still has the contrast on every one of the backgrounds."""
    bg = [bg] if isinstance(bg, str) else bg
    rng = [i / 200 for i in range(0, 201)]
    for L in (rng if dark else rng[::-1]):
        h = oklch(L, C, H)
        if (lum(h) > lum(bg[0])) == dark and min(cr(h, b) for b in bg) >= want: return h
    return "#ffffff" if dark else "#000000"

# ---- meaning. The same in every theme.
# exposed: open to attack, proven. byver: old version, settings not looked at. dim: not known.
MEAN = {  # name: (light, dark)
 "exposed": ("#b30f08", "#ff6a5a"),
 "byver":   ("#e46a6e", "#a05850"),
 "unk":     ("#a07000", "#ecc42c"),
 "stop":    ("#3060b5", "#3f97e0"),
 "done":    ("#005c4b", "#45cfb0"),
 "none":    ("#7b9890", "#5c7a72"),
}
SEV = {"critical": ("#6b0628", "#e8286f"), "high": ("#c63d22", "#ec8a48"), "medium": ("#ac8a12", "#fcd151"), "low": ("#536472", "#7f9cb1")}

# ---- themes: what may change. hue and chroma of paper, rail, accent
THEMES = [
 # key, name, one line, paper(H, C), rail(L, C, H), rail dark(L, C, H), accent(C, H), mode
 ("harbour",  "Harbour",  "Deep sea blue. The one that comes with Provaset.", (232, .008), (.335, .068, 236), (.262, .052, 236), (.135, 246)),
 ("cobalt",   "Cobalt",   "Bright and direct.",                               (262, .007), (.425, .205, 263), (.330, .160, 264), (.200, 262)),
 ("spruce",   "Spruce",   "Dark green, calm eyes.",                           (160, .009), (.340, .066, 163), (.262, .050, 163), (.110, 164)),
 ("mulberry", "Mulberry", "Berry red, far from the red of a finding.",        (345, .007), (.345, .115, 352), (.272, .088, 352), (.165, 350)),
 ("kiln",     "Kiln",     "Fired clay on sand, with a sea green for what can be pressed.", (75, .018), (.375, .062, 48), (.275, .040, 48), (.085, 200)),
 ("graphite", "Graphite", "No colour but the one that means something.",       (250, .002), (.255, .006, 250), (.225, .005, 250), (.020, 250)),
]
def theme(t):
    k, name, line, (ph, pc), rl, rd, (ac, ah) = t
    v = {}
    # light
    paper = oklch(.962, pc, ph); panel = oklch(.993, pc * .25, ph); band = oklch(.935, pc * 1.25, ph)
    bg = [paper, panel, band]
    L = dict(paper=paper, panel=panel, band=band, rule=oklch(.875, pc * 1.3, ph), rule2=oklch(.79, pc * 1.7, ph), control=solve(3.2, bg, pc * 2.2, ph, False),
             ink=oklch(.215, min(.03, pc * 2.4), ph), ink2=solve(7.4, bg, pc * 2.4, ph, False), ink3=solve(4.9, bg, pc * 2.4, ph, False),
             accent=solve(5.2, bg, ac, ah, False), wash=oklch(.925, min(.045, ac * .32), ah), rail=oklch(*rl), rail2=oklch(rl[0] + .085, rl[1] * .95, rl[2]))
    # dark
    full = pc; pc = min(pc, .0075); ph = 50 if k == 'kiln' else ph   # sand turns to olive in the dark, so the dark form takes less of it
    paper = oklch(.188, pc * 1.7 + .004, ph); panel = oklch(.232, pc * 1.9 + .004, ph); band = oklch(.278, pc * 2 + .004, ph)
    bg = [paper, panel, band]
    D = dict(paper=paper, panel=panel, band=band, rule=oklch(.335, pc * 1.9 + .003, ph), rule2=oklch(.44, pc * 1.9 + .003, ph), control=solve(3.2, bg, pc * 2, ph, True),
             ink=oklch(.945, pc * .8, ph), ink2=solve(7.6, bg, pc * 1.6, ph, True), ink3=solve(4.9, bg, pc * 1.8, ph, True),
             accent=solve(6.4, bg, ac * .72, ah, True), wash=oklch(.32, min(.06, ac * .4), ah), rail=oklch(*rd), rail2=oklch(rd[0] + .08, rd[1] * .95, rd[2]))
    for s, dark in ((L, False), (D, True)):
        s["railink"] = "#ffffff"; s["railink2"] = solve(5.6, [s["rail"], s["rail2"]], .02, rl[2], True)
        s["accink"] = "#ffffff" if cr("#ffffff", s["accent"]) >= 4.5 else oklch(.17, .02, ah)
        s["field"] = s["rail"]; s["field2"] = oklch((rd if dark else rl)[0] + .06, (rd if dark else rl)[1] * .95, rl[2])
    if k == "graphite": L["accent"], D["accent"] = "#2a4a63", "#b9d2e6"; L["accink"] = "#ffffff"; D["accink"] = "#10181e"
    return L, D
HC = (dict(paper="#ffffff", panel="#ffffff", band="#ffffff", rule="#000000", rule2="#000000", control="#000000", ink="#000000", ink2="#000000", ink3="#2b2b2b", accent="#00309c", wash="#fff3a8", rail="#000000", rail2="#3a3a3a", railink="#ffffff", railink2="#ffffff", accink="#ffffff", field="#ffffff", field2="#ffffff"),
      dict(paper="#000000", panel="#000000", band="#000000", rule="#ffffff", rule2="#ffffff", control="#ffffff", ink="#ffffff", ink2="#ffffff", ink3="#dedede", accent="#8fd0ff", wash="#1d3a00", rail="#000000", rail2="#3a3a3a", railink="#ffffff", railink2="#ffffff", accink="#000000", field="#000000", field2="#000000"))
HCM = {"exposed": ("#a30000", "#ff7a6a"), "byver": ("#dc5257", "#b8615c"), "unk": ("#8f6500", "#ffd84a"), "stop": ("#1f4fa8", "#6cb8ff"), "done": ("#00513a", "#7af0cf"), "none": ("#4f6f66", "#9fbdb4"),
       "critical": ("#5a0020", "#ff5a94"), "high": ("#b03010", "#ff9a5a"), "medium": ("#8f6500", "#ffe27a"), "low": ("#3a4a58", "#a9c0d2")}

HCT = {"exposed": ("#a30000", "#ff9a8c"), "byver": ("#8a2a00", "#ffb09a"), "unk": ("#5e4300", "#ffd84a"), "stop": ("#1a4690", "#9fd0ff"), "done": ("#00513a", "#7af0cf")}

def org(hexv):
    """A theme from one colour of an organisation. The frame takes it as it is, darker when white text would not be readable.
    When it is near the red of a finding or the amber of the unknown, links and buttons keep the accent of Harbour."""
    a = tolab(rgb(hexv)); C = math.hypot(a[1], a[2]); H = math.degrees(math.atan2(a[2], a[1])) % 360; Lr = a[0]
    while cr("#ffffff", oklch(Lr, C, H)) < 7: Lr -= .01
    near = (H < 60 or H > 350 or 60 <= H < 110) and C > .06
    L, D = theme(("org", "", "", (H, .004), (Lr, C, H), (max(.26, Lr - .1), C * .8, H), (.135, 246) if near else (min(C, .18), H)))
    if near:
        for s in (L, D): s['field'], s['field2'] = oklch(.245, .008, H), oklch(.325, .008, H)
    return L, D, near
def text_on(h, C, H, bgs, dark, want=5.2): return solve(want, bgs, C, H, dark)
def css():
    o = ["/* Written by themes.py. One block for each theme: the colours that may change.",
         "   The colours with a meaning stand in the first block and no theme touches them. */"]
    ld = lambda a, b: f"light-dark({a}, {b})"
    allL = [theme(t)[0] for t in THEMES]; allD = [theme(t)[1] for t in THEMES]
    bl = [x[k] for x in allL for k in ("paper", "panel", "band", "wash")]; bd = [x[k] for x in allD for k in ("paper", "panel", "band", "wash")]
    T = {}   # words in the colour of a meaning: readable on every surface of every theme
    for n, C, H in (("exposed", .19, 28), ("byver", .11, 18), ("unk", .11, 82), ("stop", .12, 250), ("done", .11, 162)):
        T[n] = (text_on(n, C, H, bl, False, 4.9), text_on(n, C * .85, H, bd, True, 5.2))
    W = {}   # quiet surfaces in the colour of a meaning
    for n, H, C in (("exposed", 28, .035), ("unk", 85, .045), ("stop", 250, .025), ("done", 162, .03)):
        W[n] = (oklch(.948, C, H), oklch(.285, C * (1.25 if n != "unk" else .85), H))
    r = [":root {"]
    for n, (a, b) in MEAN.items(): r.append(f"  --{n}: {ld(a, b)};")
    for n, (a, b) in T.items(): r.append(f"  --{n}-t: {ld(a, b)};")
    for n, (a, b) in W.items(): r.append(f"  --{n}-w: {ld(a, b)};")
    for n, (a, b) in SEV.items(): r.append(f"  --s-{n}: {ld(a, b)};")
    r.append("}"); o += r
    for t in THEMES:
        L, D = theme(t); sel = f'[data-palette="{t[0]}"]'
        if t[0] == "harbour": sel = ":root, " + sel
        o.append(f"{sel} {{ " + " ".join(f"--{k}: {ld(L[k], D[k])};" for k in L) + " }")
    L, D, _ = org("#a3161c")
    o.append('[data-palette="org"] { ' + " ".join(f"--{k}: {ld(L[k], D[k])};" for k in L) + " }   /* the server writes this block into a file of its own */")
    L, D = HC
    o.append('[data-palette="contrast"] { ' + " ".join(f"--{k}: {ld(L[k], D[k])};" for k in L) + " " +
             " ".join(f"--{'s-' if n in SEV else ''}{n}: {ld(a, b)};" for n, (a, b) in HCM.items()) + " " +
             " ".join(f"--{n}-t: {ld(HCT[n][0], HCT[n][1])};" for n in ("exposed", "byver", "unk", "stop", "done")) + " " +
             " ".join(f"--{n}-w: {ld('#ffffff', '#000000')};" for n in ("exposed", "unk", "stop", "done")) + " }")
    return "\n".join(o) + "\n", T, W
def measure():
    _, T, W = css(); bad = []; low = 99
    for t in THEMES + [("contrast",)]:
        for mode, s in zip(("light", "dark"), theme(t) if len(t) > 1 else HC):
            i = 0 if mode == "light" else 1; hc = len(t) == 1
            bgs = [s[k] for k in ("paper", "panel", "band", "wash")]
            for k, w in (("ink", 7), ("ink2", 7), ("ink3", 4.5), ("accent", 4.5), ("control", 3)):
                for b in bgs[:3]:
                    c = cr(s[k], b); low = min(low, c) if w == 4.5 else low
                    if c < w: bad.append((t[0], mode, k, b, round(c, 2)))
            for n in T:
                c0 = HCT[n][i] if hc else T[n][i]
                for b in bgs + ([W[n][i]] if n in W and not hc else []):
                    c = cr(c0, b); low = min(low, c)
                    if c < 4.5: bad.append((t[0], mode, n + "-t", b, round(c, 2)))
            for n in ("exposed", "unk", "stop", "done"):
                for b in bgs[:3]:
                    c = cr((HCM if hc else MEAN)[n][i], b)
                    if c < 3: bad.append((t[0], mode, n + " mark", b, round(c, 2)))
            for a, b in (("railink", "rail"), ("railink", "rail2"), ("railink2", "rail"), ("accink", "accent")):
                c = cr(s[a], s[b]); low = min(low, c)
                if c < 4.5: bad.append((t[0], mode, a, b, round(c, 2)))
    marks = {"exposed": "#ff7466", "byver": "#b46562", "unk": MEAN["unk"][1], "none": "#86aca0"}
    for t in [theme(t)[1] for t in THEMES] + [org("#a3161c")[1]]:   # the board is drawn in the dark form of the theme
        for n, h in marks.items():
            c = cr(h, t["field"])
            if c < 3: bad.append(("board", t["field"], n, round(c, 2)))
    return low, bad
if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True); t, T, W = css(); open(OUT + "/themes.css", "w").write(t)
    low, bad = measure(); print("lowest text contrast", round(low, 2)); print(len(bad), "below the limit"); [print("  ", b) for b in bad[:40]]
    for th in THEMES:
        L, D = theme(th); print(th[0], {k: L[k] for k in ("paper", "rail", "accent", "accink")}, {k: D[k] for k in ("paper", "rail", "accent", "accink")})
    print("TEXT", T); print("WASH", W)
