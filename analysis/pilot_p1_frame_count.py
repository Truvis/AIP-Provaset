"""Frame sizing for pilot P1. Reads the KEV feed and the nuclei-templates CVE index
(both downloaded as data) and prints counts. No network access here."""
import json
import sys
import collections
import datetime

kev_path, nuc_path = sys.argv[1], sys.argv[2]
kev = json.load(open(kev_path, encoding="utf-8"))
vulns = kev["vulnerabilities"]
print("catalogVersion", kev.get("catalogVersion"), "dateReleased", kev.get("dateReleased"), "count", kev.get("count"), len(vulns))
print("fields", sorted(vulns[0].keys()))

# nuclei index is JSON lines
nuc = {}
with open(nuc_path, encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        nuc.setdefault(rec.get("ID", "").upper(), []).append(rec.get("file_path", ""))
print("nuclei index CVE ids", len(nuc))

kev_ids = {v["cveID"].upper() for v in vulns}
with_tpl = {c for c in kev_ids if c in nuc}
print("KEV entries with a nuclei template", len(with_tpl), "of", len(kev_ids))
http_tpl = {c for c in with_tpl if any(p.startswith("http/") for p in nuc[c])}
print("  of which under http/", len(http_tpl))


def tier0(v):
    """Deterministic pre-filter modelled on the economics note's Tier 0 list (keyword rule, approximate)."""
    ven = v["vendorProject"].lower()
    prod = v["product"].lower()
    if ven == "microsoft" and not any(k in prod for k in ("exchange", "sharepoint")):
        return "microsoft-nonexch"
    if ven == "apple":
        return "apple"
    if ven == "google" and any(k in prod for k in ("chromium", "chrome")):
        return "chromium"
    if ven == "adobe" and any(k in prod for k in ("reader", "acrobat", "flash")):
        return "adobe-client"
    if ven == "linux" and "kernel" in prod:
        return "linux-kernel"
    if ven == "mozilla":
        return "mozilla"
    return None


def mobile(v):
    ven = v["vendorProject"].lower()
    prod = v["product"].lower()
    keys = ("android", "qualcomm", "samsung", "mediatek", "pixel")
    if any(k in ven for k in keys) or any(k in prod for k in ("android", "chipset", "mobile devices", "pixel")):
        return True
    if ven == "arm" and "mali" in prod:
        return True
    return False


c = collections.Counter()
rest = []
for v in vulns:
    t = tier0(v)
    if t:
        c["tier0"] += 1
        c["tier0:" + t] += 1
    elif mobile(v):
        c["mobile"] += 1
    else:
        c["rest"] += 1
        rest.append(v)
for k, n in sorted(c.items()):
    print(k, n)

rest_tpl = [v for v in rest if v["cveID"].upper() in nuc]
print("rest with template", len(rest_tpl), "rest without", len(rest) - len(rest_tpl))

ven = collections.Counter(v["vendorProject"] for v in rest)
print("distinct vendors in rest", len(ven))
top10 = ven.most_common(10)
print("top10 vendors in rest", top10, "share", round(sum(n for _, n in top10) / len(rest), 3))
ven_tpl = collections.Counter(v["vendorProject"] for v in rest_tpl)
print("distinct vendors in rest with template", len(ven_tpl), ven_tpl.most_common(8))

# recency
rel = kev.get("dateReleased", "")[:10]
ref = datetime.date.fromisoformat(rel) if rel else datetime.date.today()
cut = ref - datetime.timedelta(days=365)
recent = [v for v in rest if datetime.date.fromisoformat(v["dateAdded"]) > cut]
print("reference date", ref, "rest entries added in previous 365 days", len(recent), "with template", sum(1 for v in recent if v["cveID"].upper() in nuc))
allrecent = [v for v in vulns if datetime.date.fromisoformat(v["dateAdded"]) > cut]
print("all KEV entries added in previous 365 days", len(allrecent))
y2026 = [v for v in vulns if v["dateAdded"].startswith("2026")]
print("added in 2026", len(y2026))
