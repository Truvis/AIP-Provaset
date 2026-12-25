import json,sys,collections,os
G=sys.argv[1]; D=sys.argv[2]
s=json.load(open(G+"/data/sample.json"))
st=collections.Counter(); adpst=collections.Counter(); cnas=collections.Counter()
cfg=[]
for x in s:
    r=json.load(open(D+"/cve/"+x["cve"]+".json"))
    st[r["cveMetadata"]["state"]]+=1
    cna=r["containers"]["cna"]
    cnas[r["cveMetadata"].get("assignerShortName")]+=1
    for f in ("configurations","workarounds","solutions","cpeApplicability","timeline","exploits"):
        if cna.get(f): st[f]+=1
        if any(a.get(f) for a in r["containers"].get("adp",[])): adpst["adp_"+f]+=1
    if cna.get("configurations"): cfg.append((x["cve"],r["cveMetadata"].get("assignerShortName"),cna["configurations"][0].get("value","")[:120].replace("\n"," ")))
print(st,adpst)
for c in cfg: print(c)
print(cnas.most_common(15))
print("microsoft",cnas.get("microsoft"))
