import collections, json, random, sys, tarfile
src, outp = sys.argv[1:3]
rng = random.Random(20261224)
dv = collections.Counter(); sample = []; seen = 0; multi = collections.Counter()
with open(src, "rb") as fh:
    tf = tarfile.open(fileobj=fh, mode="r|gz")
    for m in tf:
        base = m.name.rsplit("/", 1)[-1]
        if not (m.isfile() and base.startswith("CVE-") and base.endswith(".json")):
            continue
        rec = json.load(tf.extractfile(m))
        meta = rec.get("cveMetadata") or {}
        if meta.get("state") != "PUBLISHED" or str(meta.get("datePublished") or "")[:4] != "2026":
            continue
        dv[str(rec.get("dataVersion"))] += 1
        cna = (rec.get("containers") or {}).get("cna") or {}
        na = len(cna.get("affected") or [])
        multi["gt1"] += na > 1; multi["gt10"] += na > 10; multi["n"] += 1
        seen += 1
        d = " ".join(x.get("value", "") for x in cna.get("descriptions") or []
                     if isinstance(x, dict) and str(x.get("lang", "")).lower().startswith("en"))
        item = {"cve": meta.get("cveId"), "cna": meta.get("assignerShortName"), "d": d,
                "conf": bool(cna.get("configurations"))}
        if len(sample) < 80:
            sample.append(item)
        else:
            j = rng.randrange(seen)
            if j < 80:
                sample[j] = item
sample.sort(key=lambda s: s["cve"])
json.dump({"dataVersion": dict(dv), "multi": dict(multi), "sample": sample}, open(outp, "w"), indent=1)
print(dict(dv), dict(multi))
