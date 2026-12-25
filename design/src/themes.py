"""Colour. Every colour of the console is made here from a few numbers in OKLCH,
solved for contrast against the surfaces it stands on, and written to
../themes.css as light-dark(light, dark). Nothing else holds a colour.

  python3 themes.py          writes themes.css and prints what was measured
  python3 themes.py --org '#A3161C'   prints the block for a colour of an organisation

The build stops when a value misses its limit. The limits stand in check()."""
import itertools, math, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))

# ---------- colour arithmetic ----------
def lin(c): return c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4
def gam(c): return 12.92 * c if c <= .0031308 else 1.055 * c ** (1 / 2.4) - .055
def rgb(h): h = h.lstrip("#"); return [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
def hexof(c): return "#" + "".join(f"{round(max(0, min(1, x)) * 255):02x}" for x in c)
def lab(c):
    r, g, b = (lin(x) for x in c)
    l, m, s = ((a * r + d * g + f * b) ** (1 / 3) for a, d, f in ((.4122214708, .5363325363, .0514459929), (.2119034982, .6806995451, .1073969566), (.0883024619, .2817188376, .6299787005)))
    return .2104542553 * l + .793617785 * m - .0040720468 * s, 1.9779984951 * l - 2.428592205 * m + .4505937099 * s, .0259040371 * l + .7827717662 * m - .808675766 * s
def oklch(L, C, H):
    """Hex of the colour. Chroma is taken back until it is in sRGB."""
    while True:
        a, b = C * math.cos(math.radians(H)), C * math.sin(math.radians(H))
        l, m, s = (L + .3963377774 * a + .2158037573 * b) ** 3, (L - .1055613458 * a - .0638541728 * b) ** 3, (L - .0894841775 * a - 1.291485548 * b) ** 3
        c = 4.0767416621 * l - 3.3077115913 * m + .2309699292 * s, -1.2684380046 * l + 2.6097574011 * m - .3413193965 * s, -.0041960863 * l - .7034186147 * m + 1.707614701 * s
        if all(-1e-4 <= x <= 1.0001 for x in c) or C <= 0: return hexof(gam(max(0, x)) for x in c)
        C -= .002
def lum(h): r, g, b = (lin(c) for c in rgb(h)); return .2126 * r + .7152 * g + .0722 * b
def ratio(a, b): a, b = sorted((lum(a), lum(b)), reverse=True); return (a + .05) / (b + .05)
def solve(want, on, C, H, dark):
    """The colour of this hue nearest to its background that keeps the contrast on every surface given."""
    for i in range(201):
        h = oklch(i / 200 if dark else 1 - i / 200, C, H)
        if (lum(h) > lum(on[0])) == dark and min(ratio(h, b) for b in on) >= want: return h
    return "#ffffff" if dark else "#000000"
# What a person sees who lacks one kind of cone (Machado, Oliveira and Fernandes 2009, full strength).
SIGHT = {"all": None,
 "protan": ((.152286, 1.052583, -.204868), (.114503, .786281, .099216), (-.003882, -.048116, 1.051998)),
 "deutan": ((.367322, .860646, -.227968), (.280085, .672501, .047413), (-.011820, .042940, .968881)),
 "tritan": ((1.255528, -.076749, -.178779), (-.078411, .930809, .147602), (.004733, .691367, .303900))}
def seen(h, m):
    if not m: return rgb(h)
    v = [lin(c) for c in rgb(h)]; return [gam(max(0, min(1, sum(a * b for a, b in zip(r, v))))) for r in m]
def apart(a, b):
    """The smallest distance of two colours over all kinds of sight, in OKLab times 100, and where."""
    return min((100 * math.dist(lab(seen(a, m)), lab(seen(b, m))), k) for k, m in SIGHT.items())

# ---------- meaning: the same in every theme ----------
# Red is for what is proven open to attack and for flaws that attackers use, and for nothing else.
# "By version" has no red. It is a grey with a little violet, because nobody has looked whether the flaw can be reached.
MEAN = {  # name: (light, dark, on the board)
 "exposed": (oklch(.504, .195, 28), oklch(.715, .175, 27), oklch(.715, .175, 27)),
 "byver":   (oklch(.54, .042, 315), oklch(.60, .042, 315), oklch(.63, .042, 315)),
 "unk":     (oklch(.615, .13, 80), oklch(.85, .155, 90), oklch(.85, .155, 90)),
 "stop":    (oklch(.595, .155, 250), oklch(.70, .13, 245), oklch(.735, .125, 243)),
 "done":    (oklch(.465, .10, 162), oklch(.80, .12, 172), oklch(.85, .11, 172)),
 "none":    (oklch(.58, .012, 230), oklch(.60, .012, 230), oklch(.68, .012, 230)),
}
STRONG = {  # high contrast
 "exposed": ("#a30000", "#ff7a6a"), "byver": (oklch(.50, .06, 315), oklch(.64, .05, 315)), "unk": ("#8f6500", "#ffd84a"),
 "stop": ("#2a7ad6", "#74bdff"), "done": ("#006043", "#7af0cf"), "none": ("#4c5356", "#a9b0b3"),
}
TONE = {"exposed": (.19, 28), "byver": (.04, 315), "unk": (.11, 82), "stop": (.12, 250), "done": (.10, 165)}   # words in the colour of a meaning
QUIET = {"exposed": (28, .028), "byver": (315, .012), "unk": (85, .045), "stop": (250, .025), "done": (165, .03)}  # surfaces in the colour of a meaning

# ---------- themes: what may change ----------
THEMES = [  # key, name, one line, paper (hue, chroma), rail light, rail dark (l, c, h), accent (chroma, hue)
 ("harbour",  "Harbour",  "Deep sea blue. The one that comes with Provaset", (232, .008), (.335, .068, 236), (.262, .052, 236), (.135, 246)),
 ("cobalt",   "Cobalt",   "Bright and direct",                               (262, .007), (.425, .205, 263), (.330, .160, 264), (.200, 262)),
 ("spruce",   "Spruce",   "Dark green, calm for the eyes",                   (160, .009), (.340, .066, 163), (.262, .050, 163), (.110, 164)),
 ("mulberry", "Mulberry", "Berry, far from the red of a finding",            (345, .007), (.345, .115, 352), (.272, .088, 352), (.190, 335)),
 ("kiln",     "Kiln",     "Fired clay on sand, sea green for what can be pressed", (75, .018), (.375, .062, 48), (.275, .040, 48), (.085, 200)),
 ("graphite", "Graphite", "No colour but the ones that mean something",      (250, .002), (.255, .006, 250), (.225, .005, 250), (.045, 245)),
]
HC = (dict(paper="#ffffff", panel="#ffffff", band="#f1f1f1", rule="#5c5c5c", rule2="#000000", control="#000000", ink="#000000", ink2="#1c1c1c", ink3="#383838", accent="#00309c", accink="#ffffff", wash="#fff3a8", rail="#000000", rail2="#3a3a3a", railink="#ffffff", railink2="#ffffff", field="#000000", field2="#2b2b2b"),
      dict(paper="#000000", panel="#000000", band="#1c1c1c", rule="#a6a6a6", rule2="#ffffff", control="#ffffff", ink="#ffffff", ink2="#f0f0f0", ink3="#dcdcdc", accent="#8fd0ff", accink="#000000", wash="#22305c", rail="#000000", rail2="#3a3a3a", railink="#ffffff", railink2="#ffffff", field="#000000", field2="#2b2b2b"))
def theme(paper_, rail, raild, accent_):
    (ph, pc), (ac, ah), out = paper_, accent_, []
    for dark in (False, True):
        rl = raild if dark else rail
        if dark:   # sand turns to olive in the dark, so the dark form takes less of it
            c, h = min(pc, .0075), 50 if ph == 75 else ph
            paper, panel, band = (oklch(l, c * k + .004, h) for l, k in ((.188, 1.7), (.232, 1.9), (.278, 2)))
            rule, rule2 = oklch(.335, c * 1.9 + .003, h), oklch(.44, c * 1.9 + .003, h)
        else:
            c, h = pc, ph
            paper, panel, band = oklch(.962, c, h), oklch(.993, c * .25, h), oklch(.932, c * 1.25, h)
            rule, rule2 = oklch(.875, c * 1.3, h), oklch(.79, c * 1.7, h)
        on = [paper, panel, band]
        s = dict(paper=paper, panel=panel, band=band, rule=rule, rule2=rule2, control=solve(3.2, on, c * 2.1, h, dark),
                 ink=oklch(.945, c * .8, h) if dark else oklch(.215, min(.03, c * 2.4), h), ink2=solve(7.5, on, c * 2, h, dark), ink3=solve(4.9, on, c * 2, h, dark),
                 accent=solve(7 if dark else 5.2, on, ac * (.72 if dark else 1), ah, dark), wash=oklch(.32, min(.06, ac * .4), ah) if dark else oklch(.925, min(.045, ac * .32), ah),
                 rail=oklch(*rl), rail2=oklch(rl[0] + .083, rl[1] * .95, rl[2]), railink="#ffffff")
        s["accink"] = "#ffffff" if ratio("#ffffff", s["accent"]) >= 4.5 else oklch(.17, .02, ah)
        s["railink2"] = solve(5.6, [s["rail"], s["rail2"]], .02, rl[2], True)
        s["field"] = oklch(.235 if dark else .275, min(rl[1], .045 if dark else .07), rl[2]); s["field2"] = oklch(.31 if dark else .35, min(rl[1], .045 if dark else .07), rl[2])
        out.append(s)
    return out
def organisation(hexv):
    """A theme from one colour. The frame takes it as it is, darker when white text would not be readable on it.
    Near the red of a finding or the amber of the unknown, links and buttons keep the accent of Harbour."""
    L, a, b = lab(rgb(hexv)); C, H = math.hypot(a, b), math.degrees(math.atan2(b, a)) % 360
    while ratio("#ffffff", oklch(L, C, H)) < 7: L -= .01
    near = C > .06 and (H < 110 or H > 350)
    return theme((H, .004), (L, C, H), (max(.26, L - .1), C * .8, H), (.135, 246) if near else (max(.02, min(C, .18)), H))

ALL = {t[0]: theme(*t[3:]) for t in THEMES}
def words():
    """Words in the colour of a meaning: one value that is readable on every surface of every theme."""
    on = [[s[i][k] for s in ALL.values() for k in ("paper", "panel", "band", "wash")] for i in (0, 1)]
    wash = {n: (oklch(.95, c, h), oklch(.285, c * (.85 if n == "unk" else 1.25), h)) for n, (h, c) in QUIET.items()}
    return {n: (solve(4.9, on[0] + [wash[n][0]], c, h, False), solve(5.2, on[1] + [wash[n][1]], c * .85, h, True)) for n, (c, h) in TONE.items()}, wash
STRONGT = {"exposed": ("#a30000", "#ff9a8c"), "byver": ("#2b2030", "#ebe1f0"), "unk": ("#5e4300", "#ffd84a"), "stop": ("#1a4690", "#9fd0ff"), "done": ("#00513a", "#7af0cf")}

def css():
    ld = lambda a, b: a if a == b else f"light-dark({a}, {b})"
    T, W = words()
    block = lambda s: " ".join(f"--{k}: {ld(s[0][k], s[1][k])};" for k in HC[0])
    o = ["/* Written by src/themes.py, never by hand. The first block holds the colours that mean",
         "   something, the same in every theme. Then one block for each theme. */", ":root {"]
    o += [f"  --{n}: {ld(m[0], m[1])}; --{n}-b: {m[2]};" for n, m in MEAN.items()]
    o += [f"  --{n}-t: {ld(*T[n])}; --{n}-w: {ld(*W[n])};" for n in T] + ["}"]
    for k, s in ALL.items(): o.append((":root, " if k == "harbour" else "") + f'[data-palette="{k}"] {{ {block(s)} }}')
    o.append("/* An example for the colour of an organisation. The console writes this block into a file of its own. */")
    o.append(f'[data-palette="org"] {{ {block(organisation("#a3161c"))} }}')
    o.append(f'[data-palette="contrast"] {{ {block(HC)} ' + " ".join(f"--{n}: {ld(*v)}; --{n}-b: {v[1]};" for n, v in STRONG.items()) + " " + " ".join(f"--{n}-t: {ld(*v)}; --{n}-w: {ld('#ffffff', '#000000')};" for n, v in STRONGT.items()) + " }")
    return "\n".join(o) + "\n"

def check(verbose=True):
    """The limits. Text 4.5, the first two inks 7, marks and edges of controls 3, any two marks 8 apart for every kind of sight and 15 for full sight."""
    T, W = words(); bad, low = [], {}
    def need(where, what, a, b, want, group):
        c = ratio(a, b); low[group] = min(low.get(group, (99, "")), (round(c, 2), f"{where} {what}"))
        if c < want: bad.append(f"{where}: {what} {a} on {b} is {c:.2f}, needs {want}")
    sets = dict(ALL, org=organisation("#a3161c"), contrast=HC)
    for k, pair in sets.items():
        hc = k == "contrast"
        for i, s in enumerate(pair):
            w = f"{k} {('light', 'dark')[i]}"; on = [s["paper"], s["panel"], s["band"]]
            for b in on + [s["wash"]]:
                need(w, "ink", s["ink"], b, 7, "ink"); need(w, "ink2", s["ink2"], b, 6 if b == s["wash"] else 7, "ink2")
                need(w, "ink3", s["ink3"], b, 4.5 if b != s["wash"] else 4, "ink3"); need(w, "accent", s["accent"], b, 4.5, "accent")
                if b != s["wash"]: need(w, "control", s["control"], b, 3, "control")
            need(w, "accink", s["accink"], s["accent"], 4.5, "button"); need(w, "railink", s["railink"], s["rail"], 7, "rail"); need(w, "railink2", s["railink2"], s["rail"], 4.5, "rail"); need(w, "railink2 hover", s["railink2"], s["rail2"], 4.5, "rail")
            need(w, "board", "#ffffff", s["field"], 7, "board"); need(w, "board2", s["railink2"], s["field"], 4.5, "board"); need(w, "board3", s["railink2"], s["field2"], 4.5, "board")
            for n in T:
                t = (STRONGT if hc else T)[n][i]
                for b in on + [s["wash"], ("#ffffff", "#000000")[i] if hc else W[n][i]]: need(w, n + " word", t, b, 4.5, "words")
            for n in MEAN:
                m = (STRONG if hc else MEAN)[n]
                for b in on: need(w, n + " mark", m[i], b, 3, "marks")
                need(w, n + " mark on the board", m[1] if hc else m[2], s["field"], 3, "marks on the board")
    near, plain = {}, {}
    for title, src, i in (("light", MEAN, 0), ("dark", MEAN, 1), ("board", MEAN, 2), ("contrast light", STRONG, 0), ("contrast dark", STRONG, 1)):
        for a, b in itertools.combinations(list(MEAN)[:5], 2):   # "nothing open" is told apart by its form, a small dot
            d, sight = apart(src[a][i], src[b][i]); near[title] = min(near.get(title, (99,)), (round(d, 1), a, b, sight))
            if d < 8: bad.append(f"{title}: {a} and {b} are {d:.1f} apart ({sight}), need 8")
            full = 100 * math.dist(lab(rgb(src[a][i])), lab(rgb(src[b][i]))); plain[title] = min(plain.get(title, (99,)), (round(full, 1), a, b))
            if full < 15: bad.append(f"{title}: {a} and {b} are {full:.1f} apart in full sight, need 15")
    for k, pair in sets.items():   # what can be pressed must not look like a finding
        for i, s in enumerate(pair):
            d, sight = apart(s["accent"], MEAN["exposed"][i])
            if d < 8: bad.append(f"{k} {('light', 'dark')[i]}: accent and exposed are {d:.1f} apart ({sight}), need 8")
    if verbose:
        for g, v in low.items(): print(f"  {g:20} lowest {v[0]:5}  {v[1]}")
        for g, v in near.items(): print(f"  marks, {g:14} nearest pair {v[0]} apart: {v[1]} and {v[2]} ({v[3]}), in full sight {plain[g][0]}: {plain[g][1]} and {plain[g][2]}")
    return bad
if __name__ == "__main__":
    if "--org" in sys.argv:
        s = organisation(sys.argv[sys.argv.index("--org") + 1]); print(s); sys.exit()
    bad = check(); print("\n".join(bad) or "every limit is kept")
    if bad: sys.exit(1)
    open(os.path.join(HERE, "..", "themes.css"), "w").write(css())
