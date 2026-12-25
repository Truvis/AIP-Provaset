import json,sys,os,random,subprocess,collections,re,math,concurrent.futures as cf
D=sys.argv[1]
def wil(k,n,z=1.96):
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
idx=[l.strip() for l in open(D+"/cisco/index.txt") if l.strip()]
recent=sorted(l for l in idx if l[:4] in("2023","2024","2025","2026"))
samp=random.Random(20261224).sample(recent,150)
def get(l):
    out=D+"/cisco/recent/"+l.split("/")[1]
    if os.path.exists(out) and os.path.getsize(out)>500: return 1
    subprocess.run(["curl","-sSL","--compressed","-m","90","--retry","2","-A","Mozilla/5.0 research-fetch/1.0","-o",out,"https://www.cisco.com/.well-known/csaf/"+l],capture_output=True)
    try: json.load(open(out)); return 1
    except Exception: return 0
with cf.ThreadPoolExecutor(6) as ex: ok=sum(ex.map(get,samp))
print("pool",len(recent),"fetched",ok)
PRE=re.compile(r"vulnerable product|affected product|not vulnerable|determin|configur|workaround|mitigat|condition|feature|enabled|default",re.I)
multi=0; pre=0; rows=[]
for l in samp:
    j=json.load(open(D+"/cisco/recent/"+l.split("/")[1]))
    rh=j["document"]["tracking"].get("revision_history") or []
    later=rh[1:]
    if later: multi+=1
    s=" || ".join((r.get("summary") or "") for r in later)
    if PRE.search(s): pre+=1; rows.append((l,s[:260]))
print("revised",wil(multi,150),"precondition-related (cue regex)",wil(pre,150))
for r in rows: print("  ",r[0][-40:],"|",r[1])
