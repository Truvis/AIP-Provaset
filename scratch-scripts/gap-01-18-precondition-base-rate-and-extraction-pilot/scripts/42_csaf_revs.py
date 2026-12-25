import json,sys,os,random,subprocess,collections,re,math,glob,concurrent.futures as cf
S=sys.argv[1]; UA="Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
idx=[l.strip() for l in open(S+"/cisco_csaf/index.txt") if l.strip()]
recent=sorted(l for l in idx if l[:4] in("2023","2024","2025","2026"))
rng=random.Random(20261224); samp=rng.sample(recent,150)
os.makedirs(S+"/cisco_csaf/recent",exist_ok=True)
def get(l):
    out=S+"/cisco_csaf/recent/"+l.split("/")[1]
    if os.path.exists(out): return 1
    raw=out+".raw"
    subprocess.run(["curl","-sSL","--compressed","-m","90","--retry","2","-A",UA,"-o",raw,"https://www.cisco.com/.well-known/csaf/"+l],capture_output=True)
    try:
        j=json.load(open(raw)); d=j["document"]
        json.dump({"id":l,"title":d.get("title"),"tracking":d.get("tracking"),"note_titles":[n.get("title") for n in d.get("notes",[])]},open(out,"w")); os.remove(raw); return 1
    except Exception: return 0
with cf.ThreadPoolExecutor(6) as ex: ok=sum(ex.map(get,samp))
print("fetched",ok,"of",len(samp),"recent pool",len(recent))
PRE=re.compile(r"vulnerable product|affected product|not vulnerable|determin|configur|workaround|mitigat|condition|feature|enabled|default",re.I)
FIX=re.compile(r"fixed|first fixed|release|smu|software update|patch|hot ?fix",re.I)
EXP=re.compile(r"exploit|public|proof.of.concept|attempt|in the wild",re.I)
def analyse(name,docs):
    n=len(docs); multi=0; pre=0; fix=0; exp=0; nrev=[]; ex=[]
    for d in docs:
        rh=(d.get("tracking") or {}).get("revision_history") or []
        nrev.append(len(rh))
        later=rh[1:] if len(rh)>1 else []
        if later: multi+=1
        s=" || ".join((r.get("summary") or "") for r in later)
        if PRE.search(s): pre+=1; ex.append((d.get("id"),s[:230]))
        if FIX.search(s): fix+=1
        if EXP.search(s): exp+=1
    nrev.sort()
    print("== %s (n=%d): median revisions %d, max %d"%(name,n,nrev[n//2],nrev[-1]))
    print("   revised at least once after initial release:",wil(multi,n))
    print("   a later revision summary mentions vulnerable or affected products, configuration, determination, workaround or mitigation:",wil(pre,n))
    print("   a later revision summary mentions fixed releases:",wil(fix,n)," | exploitation or public disclosure:",wil(exp,n))
    return ex
rec=[json.load(open(f)) for f in glob.glob(S+"/cisco_csaf/recent/*.json")]
ex=analyse("Cisco CSAF, random 150 of 2023 to 2026",rec)
for e in ex[:14]: print("     ",e[0][-34:],"|",e[1])
old=[json.load(open(f)) for f in glob.glob(S+"/cisco_csaf/slim/*.json")]
analyse("Cisco CSAF, 320 advisories behind the JovalCM OVAL set (2006 to 2020)",old)
# sample CVEs: MSRC and Cisco and PAN revision info from meta
M=json.load(open(S+"/work/adv_meta.json"))
for kind in ("msrc","cisco","pan"):
    docs=[m for m in M if m["kind"]==kind and m.get("revisions")]
    n=len(docs); multi=sum(1 for m in docs if len(m["revisions"])>1)
    pre=0; exs=[]
    for m in docs:
        s=" || ".join(str(r.get("desc") or "") for r in m["revisions"][1:]) if kind!="msrc" else " || ".join(str(r.get("desc") or "") for r in m["revisions"] if "Information published" not in str(r.get("desc")))
        if re.search(r"FAQ|mitigat|workaround|configur|affected|registry|enable|additional|determin",s,re.I): pre+=1; exs.append((m["cve"],s[:200].replace("\n"," ")))
    print("== sample CVEs with %s source (n=%d): more than one revision %s ; a revision text mentions FAQ, mitigation, workaround, configuration or affected products %s"%(kind,n,wil(multi,n),wil(pre,n)))
    for e in exs[:8]: print("     ",e)
