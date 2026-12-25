import json,gzip,random,sys,os,subprocess,concurrent.futures as cf
S=sys.argv[1]
k=json.load(open(S+"/kev/kev.json"))
kev_all={x["cveID"] for x in k["vulnerabilities"]}
kev=[x for x in k["vulnerabilities"] if "2023-01-01"<=x["dateAdded"]<="2026-12-24"]
kev.sort(key=lambda x:x["cveID"])
rng=random.Random(20261224)
ks=rng.sample(kev,400)
ep=[]
with gzip.open(S+"/epss/epss.csv.gz","rt") as f:
    f.readline();f.readline()
    for line in f:
        c,e,p=line.strip().split(",")
        if float(e)>0.1 and c not in kev_all and c[4:8] in("2023","2024","2025","2026"):
            ep.append((c,float(e)))
ep.sort()
print("kev 2023-2026 pool",len(kev),"epss>0.1 nonKEV CVE-2023..2026 pool",len(ep))
rng2=random.Random(20261224)
es=rng2.sample(ep,150)
sample=[{"cve":x["cveID"],"stratum":"kev","kev_vendor":x["vendorProject"],"kev_product":x["product"],"dateAdded":x["dateAdded"],"kev_notes":x.get("notes","")} for x in ks]
sample+=[{"cve":c,"stratum":"epss","epss":e} for c,e in es]
json.dump(sample,open(S+"/work/sample.json","w"),indent=1)
import collections
print(collections.Counter(x["dateAdded"][:4] for x in ks))
print(collections.Counter(x["vendorProject"] for x in ks).most_common(25))
os.makedirs(S+"/work/cve",exist_ok=True)
def get(c):
    p=S+"/work/cve/"+c+".json"
    if os.path.exists(p) and os.path.getsize(p)>200: return 1
    r=subprocess.run(["curl","-sS","-m","60","--retry","2","-A","Mozilla/5.0 research-fetch/1.0","-o",p,"-w","%{http_code}","https://cveawg.mitre.org/api/cve/"+c],capture_output=True,text=True)
    return r.stdout.strip()
with cf.ThreadPoolExecutor(8) as ex:
    res=list(ex.map(get,[s["cve"] for s in sample]))
print(collections.Counter(res))
