"""Every link and every form of design/ leads to a page that exists, and to a part of it that exists. python3 links.py"""
import os, re, sys, glob
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")); os.chdir(ROOT)
pages = [p for p in glob.glob("*.html") + glob.glob("41/*.html") + glob.glob("500/*.html")]; text = {p: open(p, encoding="utf-8").read() for p in pages}; ids = {p: set(re.findall(r'\sid="([^"]+)"', t)) for p, t in text.items()}; bad, n, ext = set(), 0, set()
for p, t in text.items():
    for kind, h in re.findall(r'<(?:a|form|link|script|use)\b[^>]*?\s(href|action|src)="([^"]*)"', t):
        n += 1
        if h.startswith(("http://", "https://")): ext.add(h.split("/")[2]); continue
        a, _, frag = h.partition("#"); q = os.path.normpath(os.path.join(os.path.dirname(p), a.partition("?")[0])) if a else p
        if not h or h == "#": bad.add(f"{p}: empty link")
        elif not os.path.exists(q): bad.add(f"{p}: {h}")
        elif frag and q in ids and frag not in ids[q]: bad.add(f"{p}: {h} has no such part")
print(n, "links in", len(pages), "pages. Other sites:", ", ".join(sorted(ext))); print(len(bad), "lead nowhere"); print("\n".join(sorted(bad)[:40])); sys.exit(bool(bad))
