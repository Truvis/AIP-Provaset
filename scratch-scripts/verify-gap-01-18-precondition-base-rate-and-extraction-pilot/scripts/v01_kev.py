import json,gzip,random,sys,collections
D=sys.argv[1]; G=sys.argv[2]
k=json.load(open(D+"/kev/kev.json"))
print("catalogVersion",k.get("catalogVersion"),"dateReleased",k.get("dateReleased"),"count",k.get("count"),len(k["vulnerabilities"]))
print("keys of entry:",sorted(set(kk for x in k["vulnerabilities"] for kk in x)))
kev_all={x["cveID"] for x in k["vulnerabilities"]}
kev=[x for x in k["vulnerabilities"] if "2023-01-01"<=x["dateAdded"]<="2026-12-24"]
print("added 2023+",len(kev), collections.Counter(x["dateAdded"][:4] for x in kev))
print("max dateAdded",max(x["dateAdded"] for x in k["vulnerabilities"]))
kev.sort(key=lambda x:x["cveID"])
rng=random.Random(20261224)
ks=rng.sample(kev,400)
print("sample by year",collections.Counter(x["dateAdded"][:4] for x in ks))
ep=[];n01=0;tot=0
with gzip.open(D+"/epss/epss.csv.gz","rt") as f:
    h1=f.readline();h2=f.readline();print("epss header",h1.strip(),h2.strip())
    for line in f:
        c,e,p=line.strip().split(",");tot+=1
        if float(e)>0.1:
            n01+=1
            if c not in kev_all and c[4:8] in("2023","2024","2025","2026"): ep.append((c,float(e)))
ep.sort()
print("epss total",tot,">0.1",n01,"pool",len(ep))
es=random.Random(20261224).sample(ep,150)
s=json.load(open(G+"/data/sample.json"))
sk=[x["cve"] for x in s if x["stratum"]=="kev"]; se=[x["cve"] for x in s if x["stratum"]=="epss"]
print("stored sample",len(s),len(sk),len(se))
print("kev sample identical:",sk==[x["cveID"] for x in ks],"overlap",len(set(sk)&{x["cveID"] for x in ks}))
print("epss sample identical:",se==[c for c,_ in es],"overlap",len(set(se)&{c for c,_ in es}))
print("stored kev sample year",collections.Counter(x["dateAdded"][:4] for x in s if x["stratum"]=="kev"))
print("stored kev all in kev pool:",all(c in {x["cveID"] for x in kev} for c in sk))
print("stored epss in KEV now:",[c for c in se if c in kev_all])
