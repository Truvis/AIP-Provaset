import json,sys,collections,re
from urllib.parse import urlparse
S=sys.argv[1]
sample=json.load(open(S+"/work/sample.json"))
dom=collections.Counter(); st=collections.Counter(); cnas=collections.Counter()
out=[]
for s in sample:
    r=json.load(open(S+"/work/cve/"+s["cve"]+".json"))
    cna=r["containers"]["cna"]; adp=r["containers"].get("adp",[])
    d={"cve":s["cve"],"stratum":s["stratum"],"state":r["cveMetadata"]["state"],"cna":r["cveMetadata"].get("assignerShortName"),
       "datePublished":r["cveMetadata"].get("datePublished"),"dateUpdated":r["cveMetadata"].get("dateUpdated")}
    d["desc"]=" ".join(x["value"] for x in cna.get("descriptions",[]) if x.get("lang","en").startswith("en"))
    for f in ("configurations","workarounds","solutions"):
        d[f]=[x.get("value","") for x in cna.get(f,[])]
    d["affected"]=[{"vendor":a.get("vendor"),"product":a.get("product"),"modules":a.get("modules"),"platforms":a.get("platforms")} for a in cna.get("affected",[])][:6]
    refs=[]
    for x in cna.get("references",[]):
        refs.append({"url":x["url"],"tags":x.get("tags",[]),"src":"cna"})
    for a in adp:
        for x in a.get("references",[]):
            refs.append({"url":x["url"],"tags":x.get("tags",[]),"src":"adp:"+a.get("providerMetadata",{}).get("shortName","")})
    d["refs"]=refs
    for x in refs:
        if x["src"]=="cna": dom[urlparse(x["url"]).netloc.lower()]+=1
    st[d["state"]]+=1; cnas[d["cna"]]+=1
    for f in ("configurations","workarounds","solutions"):
        if d[f]: st[f]+=1
    out.append(d)
json.dump(out,open(S+"/work/digest.json","w"))
print(st); print(cnas.most_common(40)); print(dom.most_common(70))
