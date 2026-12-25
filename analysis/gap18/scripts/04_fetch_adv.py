import json,sys,os,re,subprocess,hashlib,html,concurrent.futures as cf
from urllib.parse import urlparse
from bs4 import BeautifulSoup
S=sys.argv[1]
UA="Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
res=json.load(open(S+"/work/resolve.json"))
cidx={}
for line in open(S+"/cisco_csaf/index.txt"):
    line=line.strip()
    if line: cidx[line.split("/")[1].replace(".json","").lower()]=line
os.makedirs(S+"/adv/raw",exist_ok=True); os.makedirs(S+"/adv/text",exist_ok=True)
def curl(url,path,accept="text/html,application/json,application/xml;q=0.9,*/*;q=0.8"):
    r=subprocess.run(["curl","-sSL","--compressed","-m","60","--retry","1","-A",UA,"-H","Accept: "+accept,"-o",path,"-w","%{http_code} %{content_type}",url],capture_output=True,text=True)
    p=r.stdout.strip().split(" ",1)
    return (p[0] if p else "000", p[1] if len(p)>1 else "")
def html2text(data):
    soup=BeautifulSoup(data,"lxml")
    for t in soup(["script","style","noscript","svg","iframe","nav","footer","header"]): t.decompose()
    out=soup.get_text("\n")
    out=re.sub(r"[ \t]+\n","\n",out); out=re.sub(r"\n{3,}","\n\n",out)
    return out.strip()
def strip_html(s): return re.sub(r"\n{3,}","\n\n",BeautifulSoup(s or "","lxml").get_text("\n")).strip()
def csaf_text(j):
    d=j["document"]; parts=["TITLE: "+d.get("title","")]
    for n in d.get("notes",[]):
        parts.append("## "+(n.get("title") or n.get("category",""))+"\n"+n.get("text",""))
    for v in j.get("vulnerabilities",[]):
        for n in v.get("notes",[]):
            parts.append("## vuln note "+(n.get("title") or n.get("category",""))+" ("+v.get("cve","")+")\n"+n.get("text",""))
        for r in v.get("remediations",[]):
            if r.get("category") in ("workaround","mitigation","none_available"):
                parts.append("## remediation:"+r["category"]+"\n"+r.get("details",""))
    return "\n\n".join(parts)
def do(cve):
    v=res[cve]; rawp=S+"/adv/raw/"+cve; tp=S+"/adv/text/"+cve+".txt"; meta={"cve":cve,"kind":v["kind"]}
    try:
        if v["kind"]=="msrc":
            code,ct=curl(v["target"],rawp+".json"); meta["url"]=v["target"]; meta["http"]=code
            j=json.load(open(rawp+".json"))
            parts=["TITLE: "+(j.get("cveTitle") or ""),"CVSS: "+str(j.get("vectorString")),"DESCRIPTION: "+strip_html(j.get("description") or j.get("unformattedDescription") or "")]
            for a in j.get("articles",[]):
                parts.append("## "+a.get("articleType","")+"\n"+strip_html(a.get("description","")))
            txt="\n\n".join(parts); meta["revisions"]=[{"v":r.get("version"),"date":r.get("revisionDate"),"desc":r.get("unformattedDescription")} for r in j.get("revisions",[])]
            meta["article_types"]=[a.get("articleType") for a in j.get("articles",[])]
        elif v["kind"]=="cisco":
            a=v["target"]
            url="https://www.cisco.com/.well-known/csaf/"+cidx[a.lower()] if a.lower() in cidx else "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/%s/csaf/%s.json"%(a,a)
            code,ct=curl(url,rawp+".json"); meta["url"]=url; meta["http"]=code
            j=json.load(open(rawp+".json")); txt=csaf_text(j)
            meta["revisions"]=[{"v":r.get("number"),"date":r.get("date"),"desc":r.get("summary")} for r in j["document"]["tracking"].get("revision_history",[])]
        elif v["kind"]=="pan":
            code,ct=curl(v["target"],rawp+".json"); meta["url"]=v["target"]; meta["http"]=code
            j=json.load(open(rawp+".json")); c=j["containers"]["cna"]
            parts=["TITLE: "+c.get("title","")]
            for f in ("descriptions","configurations","workarounds","solutions","exploits"):
                for x in c.get(f,[]): parts.append("## "+f+"\n"+x.get("value",""))
            txt="\n\n".join(parts)
            meta["revisions"]=[{"v":t.get("time"),"date":t.get("time"),"desc":t.get("value")} for t in c.get("timeline",[])]
        else:
            best=None; tried=[]
            for k,u in v["target"][:4]:
                h=urlparse(u).netloc.lower(); fu=u
                m=re.search(r"github\.com/[^/]+/[^/]+/security/advisories/(GHSA-[\w-]+)",u)
                if m: fu="https://api.osv.dev/v1/vulns/"+m.group(1)
                elif h=="github.com": tried.append((u,"skip-github")); continue
                fn=rawp+"."+hashlib.md5(u.encode()).hexdigest()[:8]
                code,ct=curl(fu,fn)
                if not os.path.exists(fn): tried.append((u,code)); continue
                data=open(fn,"rb").read()
                if data[:5]==b"%PDF-":
                    t=subprocess.run(["pdftotext","-layout",fn,"-"],capture_output=True,text=True).stdout
                elif "osv.dev" in fu:
                    try:
                        j=json.loads(data); t="TITLE: "+j.get("summary","")+"\n\n"+j.get("details","")
                    except Exception: t=""
                else:
                    t=html2text(data)
                ok=code=="200" and len(t)>=500
                hascve=cve.lower() in t.lower()
                tried.append((u,code,len(t),hascve))
                score=(ok,hascve,min(len(t),5000))
                if best is None or score>best[0]: best=(score,u,t,k,code)
                if ok and hascve: break
            meta["tried"]=tried
            if best is None: txt=""; meta["url"]=None; meta["http"]="none"
            else:
                txt=best[2]; meta["url"]=best[1]; meta["refkind"]=best[3]; meta["http"]=best[4]; meta["hascve"]=best[0][1]; meta["ok"]=best[0][0]
        meta["len"]=len(txt)
        open(tp,"w").write(txt)
    except Exception as e:
        meta["error"]=repr(e)[:200]; open(tp,"w").write("")
    return meta
todo=list(res.keys())
with cf.ThreadPoolExecutor(10) as ex: metas=list(ex.map(do,todo))
json.dump(metas,open(S+"/work/adv_meta.json","w"),indent=1)
import collections
print(collections.Counter((m["kind"],m.get("http"),bool(m.get("len",0)>=500)) for m in metas).most_common(40))
