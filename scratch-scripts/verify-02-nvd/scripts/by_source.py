import gzip, json, sys, collections
with gzip.open(sys.argv[1], "rt", encoding="utf-8") as f:
    d = json.load(f)
tot = collections.Counter(); conf = collections.Counter(); deferred = collections.Counter()
tot2 = collections.Counter(); conf2 = collections.Counter(); def2 = collections.Counter()
day = collections.defaultdict(collections.Counter)
for v in d["vulnerabilities"]:
    c = v["cve"]
    if c["vulnStatus"] == "Rejected":
        if "2026-12-14" <= c["published"][:10] <= "2026-12-16": day[c["published"][:10]]["Rejected"] += 1
        continue
    s = c.get("sourceIdentifier"); h = bool(c.get("configurations"))
    tot[s] += 1; conf[s] += h; deferred[s] += c["vulnStatus"] == "Deferred"
    if c["published"] >= "2026-04-15":
        tot2[s] += 1; conf2[s] += h; def2[s] += c["vulnStatus"] == "Deferred"
    if "2026-12-14" <= c["published"][:10] <= "2026-12-16":
        day[c["published"][:10]][c["vulnStatus"]] += 1
print("source, nonrej total, with conf, % conf, deferred | since 2026-04-15: total, % conf, % deferred")
for s, n in tot.most_common(25):
    print("%-45s %6d %6d %5.1f%% %6d | %6d %5.1f%% %5.1f%%" % (s, n, conf[s], 100*conf[s]/n, deferred[s], tot2[s], 100*conf2[s]/max(1,tot2[s]), 100*def2[s]/max(1,tot2[s])))
T = sum(tot2.values()); print("since 2026-04-15 all:", T, "conf", sum(conf2.values()), round(100*sum(conf2.values())/T,1), "deferred", sum(def2.values()), round(100*sum(def2.values())/T,1))
top7 = ["secure@microsoft.com","security-advisories@github.com","chrome-cve-admin@google.com","secalert_us@oracle.com","psirt@us.ibm.com","psirt@adobe.com","product-security@apple.com"]
A = sum(1 for v in d["vulnerabilities"] if v["cve"]["vulnStatus"]=="Analyzed")
a7 = sum(1 for v in d["vulnerabilities"] if v["cve"]["vulnStatus"]=="Analyzed" and v["cve"].get("sourceIdentifier") in top7)
print("Analyzed total", A, "from the seven named sources", a7, round(100*a7/A,1))
for k in sorted(day): print(k, dict(day[k]))
