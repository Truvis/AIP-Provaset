import sys, re, html
for p in sys.argv[1:]:
    t = open(p, encoding="utf-8", errors="replace").read()
    m = re.search(r"<entry>(.*?)</entry>", t, re.S)
    if not m:
        print(p, "NO ENTRY"); continue
    e = m.group(1)
    def g(tag):
        mm = re.search(r"<%s[^>]*>(.*?)</%s>" % (tag, tag), e, re.S)
        return html.unescape(re.sub(r"\s+", " ", mm.group(1)).strip()) if mm else None
    print("==", p.split("arxiv_")[-1], "|", g("published"), "|", g("title"))
    print(g("summary"))
    print()
