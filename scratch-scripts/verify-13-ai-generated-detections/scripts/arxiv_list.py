import sys, re, html
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
tot = re.search(r"<opensearch:totalResults[^>]*>(\d+)<", t)
print("total:", tot.group(1) if tot else "?")
for e in re.findall(r"<entry>(.*?)</entry>", t, re.S):
    def g(tag):
        mm = re.search(r"<%s[^>]*>(.*?)</%s>" % (tag, tag), e, re.S)
        return html.unescape(re.sub(r"\s+", " ", mm.group(1)).strip()) if mm else ""
    print("-", g("id").split("/abs/")[-1], g("published")[:10], "|", g("title")[:160])
