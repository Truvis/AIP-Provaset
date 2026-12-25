import json,sys,os,subprocess,collections,concurrent.futures as cf
S=sys.argv[1]
UA="Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
D=json.load(open(S+"/work/oval_joval.json"))
cidx={}
for line in open(S+"/cisco_csaf/index.txt"):
    line=line.strip()
    if line: cidx[line.split("/")[1].replace(".json","").lower()]=line
advs=set()
for d in D:
    if d["family"] in ("ios","iosxe","asa"):
        for r in d["refs"]:
            if r.get("ref_id","").lower().startswith("cisco-sa"): advs.add(r["ref_id"])
os.makedirs(S+"/cisco_csaf/raw",exist_ok=True); os.makedirs(S+"/cisco_csaf/slim",exist_ok=True)
def do(a):
    slim=S+"/cisco_csaf/slim/"+a+".json"
    if os.path.exists(slim): return (a,"cached")
    url="https://www.cisco.com/.well-known/csaf/"+cidx[a.lower()] if a.lower() in cidx else "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/%s/csaf/%s.json"%(a,a)
    raw=S+"/cisco_csaf/raw/"+a+".json"
    r=subprocess.run(["curl","-sSL","--compressed","-m","90","--retry","2","-A",UA,"-o",raw,"-w","%{http_code}",url],capture_output=True,text=True)
    code=r.stdout.strip()
    try:
        j=json.load(open(raw))
        d=j["document"]
        out={"id":a,"url":url,"in_wellknown_index":a.lower() in cidx,"title":d.get("title"),"notes":d.get("notes",[]),"tracking":d.get("tracking",{}),
             "cves":[v.get("cve") for v in j.get("vulnerabilities",[])],
             "vuln_notes":[{"cve":v.get("cve"),"notes":v.get("notes",[]),"remediations":[x for x in v.get("remediations",[]) if x.get("category")!="vendor_fix"]} for v in j.get("vulnerabilities",[])]}
        json.dump(out,open(slim,"w")); os.remove(raw)
        return (a,code)
    except Exception as e:
        return (a,"ERR "+code+" "+repr(e)[:80])
with cf.ThreadPoolExecutor(6) as ex: res=list(ex.map(do,sorted(advs)))
print(len(advs),collections.Counter(r[1][:12] for r in res))
print([r for r in res if r[1].startswith("ERR")][:10])
