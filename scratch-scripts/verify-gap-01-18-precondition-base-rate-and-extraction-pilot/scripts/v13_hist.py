import json,sys,subprocess,collections,os
G=sys.argv[1]; D=sys.argv[2]
h=json.load(open(G+"/data/git_hist.json"))
print("cves with history",len(h),"total revisions",sum(len(v) for v in h.values()),"median",sorted(len(v) for v in h.values())[len(h)//2])
def path(c):
    y,n=c.split("-")[1],c.split("-")[2]
    return "cves/%s/%sxxx/%s.json"%(y,n[:-3],c)
for c in ("CVE-2025-5777","CVE-2024-3400","CVE-2021-32030"):
    revs=sorted(h[c],key=lambda r:r["date"])
    print("==",c,len(revs),"revisions")
    prev=None
    for r in revs:
        out=D+"/hist/%s_%s.json"%(c,r["commit"][:10])
        if not os.path.exists(out) or os.path.getsize(out)<200:
            subprocess.run(["curl","-sSL","-m","60","--retry","2","-A","Mozilla/5.0 research-fetch/1.0","-o",out,"https://raw.githubusercontent.com/CVEProject/cvelistV5/%s/%s"%(r["commit"],path(c))],capture_output=True)
        try: j=json.load(open(out))
        except Exception as e: print("   ",r["date"][:19],r["commit"][:10],"ERR",open(out).read()[:80]); continue
        cna=j["containers"]["cna"]
        d=" ".join(x.get("value","") for x in cna.get("descriptions",[]) if str(x.get("lang","en")).startswith("en"))
        cfg=" ".join(x.get("value","") for x in cna.get("configurations",[])); wa=" ".join(x.get("value","") for x in cna.get("workarounds",[]))
        key=(d,cfg,wa)
        if key!=prev:
            print("   ",r["date"][:19],r["commit"][:10],"pub",j["cveMetadata"].get("datePublished","")[:19],"| DESC:",d[:260].replace("\n"," "),"| CFG:",cfg[:200].replace("\n"," "),"| WA:",wa[:160].replace("\n"," "))
        prev=key
