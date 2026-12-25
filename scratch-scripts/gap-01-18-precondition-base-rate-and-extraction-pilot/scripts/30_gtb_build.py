import json,sys,random,re,subprocess,os,collections,glob
from bs4 import BeautifulSoup
import warnings; warnings.filterwarnings("ignore")
S=sys.argv[1]
UA="Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
R=[json.loads(l) for l in open(S+"/work/cna_records.jsonl")]
by=collections.defaultdict(list)
for r in R: by[r["cna"]].append(r)
for k in by: by[k].sort(key=lambda r:r["cve"])
rng=random.Random(20261224)
def curl(url,path):
    r=subprocess.run(["curl","-sSL","--compressed","-m","60","--retry","1","-A",UA,"-o",path,"-w","%{http_code}",url],capture_output=True,text=True)
    return r.stdout.strip()
def html2text(data):
    soup=BeautifulSoup(data,"lxml")
    for t in soup(["script","style","noscript","svg","iframe","nav","footer","header"]): t.decompose()
    out=soup.get_text("\n"); out=re.sub(r"[ \t]+\n","\n",out); out=re.sub(r"\n\s*\n+","\n\n",out)
    return out.strip()
items=[]
def rec_text(r):
    parts=["TITLE: "+(r.get("title") or ""),"## Description\n"+"\n".join(x or "" for x in r["desc"])]
    for f,t in (("configurations","Required configuration for exposure"),("workarounds","Workarounds"),("solutions","Solution")):
        if r.get(f): parts.append("## "+t+"\n"+"\n".join(x or "" for x in r[f]))
    return "\n\n".join(parts)
# Juniper: CVE record text (JSA portal is JS-rendered)
seen=set()
for r in rng.sample(by["juniper"],len(by["juniper"])):
    if len([i for i in items if i["vendor"]=="juniper"])>=20: break
    key=(r.get("title") or r["cve"])
    if key in seen: continue
    seen.add(key)
    items.append({"id":"juniper:"+r["cve"],"vendor":"juniper","cve":r["cve"],"source":"CVE record (CNA juniper): description, configurations, workarounds, solutions","url":"https://cveawg.mitre.org/api/cve/"+r["cve"],"text":rec_text(r)})
# PAN: advisory JSON
n=0
for r in rng.sample(by["palo_alto"],len(by["palo_alto"])):
    if n>=20: break
    p=S+"/gtb/raw/pan_"+r["cve"]+".json"; u="https://security.paloaltonetworks.com/json/"+r["cve"]
    code=curl(u,p)
    try:
        j=json.load(open(p)); c=j["containers"]["cna"]
        parts=["TITLE: "+c.get("title","")]
        for f in ("descriptions","configurations","workarounds","solutions"):
            for x in c.get(f,[]): parts.append("## "+f+"\n"+BeautifulSoup(x.get("value",""),"lxml").get_text("\n"))
        items.append({"id":"pan:"+r["cve"],"vendor":"palo_alto","cve":r["cve"],"source":"Palo Alto Networks advisory JSON","url":u,"text":"\n\n".join(parts)}); n+=1
    except Exception as e: pass
# Arista: HTML advisory
n=0; seen=set()
for r in rng.sample(by.get("Arista",[]),len(by.get("Arista",[]))):
    if n>=15: break
    us=[u for u in r["refs"] if "arista.com" in u and "security-advisor" in u]
    if not us or us[0] in seen: continue
    seen.add(us[0]); p=S+"/gtb/raw/arista_"+r["cve"]+".html"; code=curl(us[0],p)
    try:
        t=html2text(open(p,"rb").read())
        i=t.find("Security Advisory 0"); t=t[i:] if i>=0 else t
        if code=="200" and len(t)>1500:
            items.append({"id":"arista:"+r["cve"],"vendor":"arista","cve":r["cve"],"source":"Arista HTML security advisory","url":us[0],"text":t[:30000]}); n+=1
    except Exception as e: pass
# Fortinet: fortiguard HTML
n=0; seen=set()
for r in rng.sample(by["fortinet"],len(by["fortinet"])):
    if n>=15: break
    us=[u for u in r["refs"] if "/psirt/FG-IR" in u]
    if not us: continue
    fg=re.search(r"FG-IR-\d+-\d+",us[0]).group(0)
    if fg in seen: continue
    seen.add(fg); u="https://fortiguard.fortinet.com/psirt/"+fg; p=S+"/gtb/raw/fortinet_"+fg+".html"; code=curl(u,p)
    try:
        t=html2text(open(p,"rb").read())
        i=t.find("Summary"); t2=t[i:] if i>=0 else t
        if code=="200" and len(t2)>300:
            items.append({"id":"fortinet:"+fg,"vendor":"fortinet","cve":r["cve"],"source":"Fortinet FortiGuard PSIRT HTML advisory","url":u,"text":t2[:30000]}); n+=1
    except Exception as e: pass
# Citrix
n=0; seen=set()
for r in rng.sample(by["Citrix"],len(by["Citrix"])):
    if n>=10: break
    us=[u for u in r["refs"] if "support.citrix.com" in u]
    if not us: continue
    m=re.search(r"CTX\d+",us[0]); 
    if not m or m.group(0) in seen: continue
    seen.add(m.group(0)); u="https://support.citrix.com/external/article/"+m.group(0); p=S+"/gtb/raw/citrix_"+m.group(0)+".html"; code=curl(u,p)
    try:
        t=html2text(open(p,"rb").read())
        if code=="200" and len(t)>800:
            items.append({"id":"citrix:"+m.group(0),"vendor":"citrix","cve":r["cve"],"source":"Citrix security bulletin HTML","url":u,"text":t[:30000]}); n+=1
    except Exception as e: pass
# MSRC from CVRF monthly docs: 10 with Mitigation/Workaround remediation, 10 random Microsoft-issued
def st(s): return BeautifulSoup(s or "","lxml").get_text("\n").strip()
V=[]
for f in sorted(glob.glob(S+"/msrc/cvrf_*.json")):
    j=json.load(open(f)); mon=os.path.basename(f)[5:-5]
    for v in j["Vulnerability"]:
        notes=v.get("Notes",[])
        if not any(n.get("Type")==8 and n.get("Title")=="Microsoft" for n in notes): continue
        V.append((mon,v))
V.sort(key=lambda x:x[1]["CVE"])
def mtext(v):
    parts=["TITLE: "+(v.get("Title") or {}).get("Value","")]
    for n in v.get("Notes",[]):
        if n.get("Type") in (2,4): parts.append("## "+n.get("Title","")+"\n"+st(n.get("Value")))
    for r in v.get("Remediations",[]):
        if r.get("Type") in (0,1): parts.append("## "+("Workaround" if r["Type"]==0 else "Mitigation")+"\n"+st((r.get("Description") or {}).get("Value")))
    return "\n\n".join(parts)
withm=[x for x in V if any(r.get("Type") in (0,1) for r in x[1].get("Remediations",[]))]
without=[x for x in V if x not in withm]
msrc_stats={"microsoft_issued":len(V),"with_mitigation_or_workaround":len(withm),"with_faq":sum(1 for x in V if any(n.get("Type")==4 for n in x[1].get("Notes",[])))}
for lab,pool in (("mit",withm),("rand",without)):
    for mon,v in rng.sample(pool,10):
        items.append({"id":"msrc:"+v["CVE"],"vendor":"msrc","cve":v["CVE"],"source":"MSRC CVRF v3.0 API (%s): description, FAQ, mitigation and workaround notes; stratum %s"%(mon,lab),"url":"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"+mon,"text":mtext(v)})
json.dump(items,open(S+"/gtb/items.json","w"),indent=1)
print(collections.Counter(i["vendor"] for i in items), msrc_stats)
print({k:len(v) for k,v in by.items()})
with open(S+"/llm/tasks/B.jsonl","w") as f:
    for i in items: f.write(json.dumps({"id":i["id"],"user":"<advisory>\n"+i["text"]+"\n</advisory>\n\nReturn the JSON object now."})+"\n")
import statistics
print("chars median",statistics.median(len(i["text"]) for i in items))
