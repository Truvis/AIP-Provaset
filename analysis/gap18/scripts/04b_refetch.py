import json,sys,re,subprocess,os
from bs4 import BeautifulSoup
import warnings; warnings.filterwarnings("ignore")
S=sys.argv[1]; UA="Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
M=json.load(open(S+"/work/adv_meta.json"))
def curl(url,path):
    r=subprocess.run(["curl","-sSL","--compressed","-m","60","--retry","2","-A",UA,"-o",path,"-w","%{http_code}",url],capture_output=True,text=True); return r.stdout.strip()
def html2text(data):
    soup=BeautifulSoup(data,"lxml")
    for t in soup(["script","style","noscript","svg","iframe","nav","footer","header"]): t.decompose()
    out=soup.get_text("\n"); out=re.sub(r"[ \t]+\n","\n",out); out=re.sub(r"\n{3,}","\n\n",out); return out.strip()
changed=[]
for m in M:
    if m["kind"]!="generic": continue
    cve=m["cve"]
    if m["src"]=="page_without_cve_id" and any("security/advisories/GHSA" in t[0] for t in (m.get("tried") or [])[:1]) and m.get("len",0)>=300:
        m["src"]="vendor_or_project_page"; m["note"]="GHSA text via OSV API"; continue
    if m["src"] not in ("aggregator_or_fallback","none","page_without_cve_id"): continue
    tr=m.get("tried") or []
    if not tr: continue
    u=tr[0][0]; new=None; txt=None
    mm=re.search(r"CTX\d+",u)
    if "support.citrix.com" in u and mm: new="https://support.citrix.com/external/article/"+mm.group(0)
    elif "support.broadcom.com" in u: new=u
    elif "psirt.global.sonicwall.com" in u and re.search(r"SNWLID-\d+-\d+",u):
        new="https://psirtapi.global.sonicwall.com/api/v1/vulndetail/?advisory_id="+re.search(r"SNWLID-\d+-\d+",u).group(0)
    if not new: continue
    p=S+"/adv/raw/"+cve+".second"
    code=curl(new,p)
    try:
        data=open(p,"rb").read()
        if "sonicwall" in new:
            j=json.loads(data)
            txt="TITLE: %s\nCVE: %s\n\n## Summary\n%s\n\n## Workaround (available: %s)\n%s\n\n## Detail\n%s"%(j.get("title"),j.get("cve"),html2text(j.get("summary") or ""),j.get("is_workaround_available"),html2text(j.get("workaround") or ""),html2text(j.get("detail") or ""))
            m["revisions"]=[{"desc":html2text(j.get("revision_history") or "")[:1500]}]
        else: txt=html2text(data)
    except Exception as e: txt=None
    if txt and code=="200" and len(txt)>=500 and (cve.lower() in txt.lower()):
        open(S+"/adv/text/"+cve+".txt","w").write(txt)
        m.update({"url":new,"http":code,"len":len(txt),"q":"gen_ok_cve","src":"vendor_or_project_page","note":"second pass"}); changed.append(cve)
json.dump(M,open(S+"/work/adv_meta.json","w"),indent=1)
json.dump(changed,open(S+"/work/refetched.json","w")); print("refetched",len(changed),changed[:30])
import collections; print(collections.Counter(m["src"] for m in M))
