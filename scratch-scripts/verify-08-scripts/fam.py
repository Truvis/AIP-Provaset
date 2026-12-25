import sys, re, json
for path in sys.argv[1:]:
    html = open(path, encoding="utf-8", errors="replace").read()
    m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', html, re.S)
    if not m:
        print(path, "no next data", len(html)); continue
    pp = json.loads(m.group(1))["props"]["pageProps"]
    name = path.split("/")[-1]
    print("=" * 10, name, "pageProps keys", list(pp.keys()))
    fams = None
    for k, v in pp.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            fams = v; print("   list key", k, "len", len(v), "sample", json.dumps(v[0])[:200]); break
    if fams is None: continue
    def cnt(f):
        for k in ("doc_count", "count", "total"):
            if k in f: return int(f[k])
        return 0
    def nm(f):
        for k in ("key", "name", "family", "family_name"):
            if k in f: return f[k]
        return "?"
    tot = sum(cnt(f) for f in fams)
    lsc = [f for f in fams if "Local Security Checks" in str(nm(f))]
    print("   families", len(fams), "sum", tot, "| LSC families", len(lsc), "LSC sum", sum(cnt(f) for f in lsc))
    if "--top" in sys.argv or True:
        for f in sorted(fams, key=cnt, reverse=True)[:14]:
            print("     ", cnt(f), nm(f))
        for f in fams:
            if str(nm(f)) in ("Policy Compliance", "CISCO", "Windows : Microsoft Bulletins", "Misc.", "Windows", "CGI abuses", "Web Servers", "Databases", "Palo Alto Local Security Checks", "Junos Local Security Checks"):
                print("   *", cnt(f), nm(f))
