import json, sys
d = json.load(open(sys.argv[1]))
m = d.get("cveMetadata", {})
print({k: m.get(k) for k in ("cveId", "state", "assignerShortName", "datePublished", "dateUpdated")})
cna = d.get("containers", {}).get("cna", {})
print("title:", cna.get("title"))
for x in cna.get("descriptions", []):
    print("desc:", x.get("value"))
for a in cna.get("affected", []):
    print("affected:", a.get("vendor"), a.get("product"), a.get("versions"))
for mt in cna.get("metrics", []):
    for k, v in mt.items():
        if isinstance(v, dict): print("metric:", k, v.get("baseScore"), v.get("vectorString"))
for r in cna.get("references", [])[:6]:
    print("ref:", r.get("url"))
