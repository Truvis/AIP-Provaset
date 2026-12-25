import sys, re, json
fields = ["script_name","filename","script_version","plugin_type","script_family","plugin_publication_date","plugin_modification_date","agent","required_keys","excluded_keys","dependencies","configurationMessages","cves","sensor","supported_sensors","tvdb_export_source","script_copyright","description","solution"]
for path in sys.argv[1:]:
    html = open(path, encoding="utf-8", errors="replace").read()
    m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', html, re.S)
    if not m:
        print(path, "NO NEXT DATA", len(html)); continue
    pp = json.loads(m.group(1))["props"]["pageProps"]
    pl = pp.get("plugin") or {}
    print("=" * 30, path.split("/")[-1], "keys:", len(pl))
    for f in fields:
        v = pl.get(f)
        s = v if isinstance(v, str) else json.dumps(v)
        print(f"{f}: {s[:1500]}")
    attrs = {a.get("attribute_name"): a.get("attribute_value") for a in (pl.get("attributes") or [])}
    print("attributes:", json.dumps(attrs)[:900])
