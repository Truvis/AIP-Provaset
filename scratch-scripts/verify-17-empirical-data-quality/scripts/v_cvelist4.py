import collections, json, sys, tarfile
src = sys.argv[1]
andc = collections.Counter(); andcna = collections.Counter(); adp = collections.Counter(); wk = collections.Counter()
plat = collections.Counter(); ex = []
def part(c):
    f = str(c).split(":"); return f[2] if len(f) > 2 else "?"
def vp(c):
    f = str(c).split(":"); return ":".join(f[3:5]) if len(f) > 5 else "?"
with open(src, "rb") as fh:
    tf = tarfile.open(fileobj=fh, mode="r|gz")
    for m in tf:
        base = m.name.rsplit("/", 1)[-1]
        if not (m.isfile() and base.startswith("CVE-") and base.endswith(".json")):
            continue
        rec = json.load(tf.extractfile(m))
        meta = rec.get("cveMetadata") or {}
        y = str(meta.get("datePublished") or "")[:4]
        if meta.get("state") != "PUBLISHED" or y not in ("2024", "2025", "2026"):
            continue
        cont = rec.get("containers") or {}
        cna = cont.get("cna") or {}
        who = meta.get("assignerShortName")
        if y in ("2025", "2026") and any(isinstance(x, dict) and str(x.get("value", "")).strip() for x in cna.get("workarounds") or []):
            wk[who] += 1
        if y == "2026" and any(isinstance(a, dict) and a.get("platforms") for a in cna.get("affected") or []):
            plat["records_with_platforms"] += 1
        for blk in cna.get("cpeApplicability") or []:
            if not isinstance(blk, dict) or str(blk.get("operator", "")).upper() != "AND":
                continue
            nodes = [n for n in blk.get("nodes") or [] if isinstance(n, dict)]
            prods = set(); parts = set(); nonv = False
            for n in nodes:
                for cm in n.get("cpeMatch") or []:
                    prods.add(vp(cm.get("criteria"))); parts.add(part(cm.get("criteria")))
                    if cm.get("vulnerable") is False: nonv = True
            andc[(y, "nodes=%d" % min(len(nodes), 3), "products=%d" % min(len(prods), 3), "parts=" + "".join(sorted(parts)), "nonv=%s" % nonv)] += 1
            andcna[(y, who)] += 1
            if len(prods) > 1 and len(ex) < 5:
                ex.append((meta.get("cveId"), who, json.dumps(blk)[:900]))
        for a in cont.get("adp") or []:
            if not isinstance(a, dict): continue
            sn = (a.get("providerMetadata") or {}).get("shortName")
            ca = a.get("cpeApplicability") or []
            if ca:
                adp[(y, sn, "cpeApplicability")] += 1
                for blk in ca:
                    if isinstance(blk, dict) and str(blk.get("operator", "")).upper() == "AND":
                        adp[(y, sn, "AND block")] += 1
                        if any(cm.get("vulnerable") is False for n in blk.get("nodes") or [] for cm in (n.get("cpeMatch") or [])):
                            adp[(y, sn, "AND+nonvuln")] += 1
print("AND blocks (CNA):"); [print(" ", k, v) for k, v in sorted(andc.items())]
print("AND by CNA:", sorted(andcna.items(), key=lambda kv: -kv[1])[:12])
print("multi-product AND examples:", ex)
print("ADP cpeApplicability:", dict(adp))
print("workarounds top CNAs 2025+2026:", wk.most_common(6), sum(wk.values()))
print(dict(plat))
