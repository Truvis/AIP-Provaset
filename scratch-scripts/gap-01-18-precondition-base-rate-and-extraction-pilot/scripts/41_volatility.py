import json,sys,subprocess,collections,re,math
S=sys.argv[1]; R=S+"/cvelist/repo"
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
hist=json.load(open(S+"/work/git_hist.json"))
final=json.load(open(S+"/work/labels_final2.json")); sample={s["cve"]:s for s in json.load(open(S+"/work/sample.json"))}
blobs=sorted({r["blob"] for v in hist.values() for r in v if set(r["blob"])!={"0"}})
p=subprocess.run(["git","-C",R,"cat-file","--batch"],input=("\n".join(blobs)+"\n").encode(),capture_output=True)
data=p.stdout; pos=0; content={}
while pos<len(data):
    nl=data.index(b"\n",pos); hdr=data[pos:nl].decode().split(" ")
    if len(hdr)<3: pos=nl+1; continue
    size=int(hdr[2]); content[hdr[0]]=data[nl+1:nl+1+size]; pos=nl+1+size+1
print("blobs read",len(content))
CUE=re.compile(r"only if|only when|\bif\b.{0,60}(enabled|configured|disabled)|enabled|disabled|configur|by default|not affected|not vulnerable|workaround|mitigat|pre-?condition|prerequisite|exposed|must be|is required|are required|does not affect|only affects|affects only",re.I)
def sents(t): return [s.strip() for s in re.split(r"(?<=[.;:!?])\s+|\n+",t or "") if len(s.strip())>8]
def fields(j):
    c=j.get("containers",{}).get("cna",{})
    d=" ".join(x.get("value","") for x in c.get("descriptions",[]) if str(x.get("lang","en")).startswith("en"))
    f={"desc":d}
    for k in ("configurations","workarounds","solutions"): f[k]=" ".join(x.get("value","") for x in c.get(k,[]))
    return f
res={}; cand=[]
for cve,revs in hist.items():
    revs=sorted(revs,key=lambda r:r["date"])
    seq=[]
    for r in revs:
        b=content.get(r["blob"])
        if not b: continue
        try: j=json.loads(b)
        except Exception: continue
        if j.get("cveMetadata",{}).get("state")!="PUBLISHED": continue
        seq.append((r["date"],fields(j),j["cveMetadata"].get("datePublished")))
    if not seq: continue
    pub=seq[0][2] or ""; full=pub>="2022-02-12"
    first=seq[0][1]; n_text=0; n_cue=0; n_cfg=0; first_change=None; details=[]
    prev=first
    for date,f,_ in seq[1:]:
        if f==prev: continue
        ch=[k for k in f if f[k]!=prev[k]]
        if any(k in ch for k in ("desc","configurations","workarounds")):
            n_text+=1
            a=set(sents(" ".join(prev[k] for k in ("desc","configurations","workarounds")))); b=set(sents(" ".join(f[k] for k in ("desc","configurations","workarounds"))))
            added=[s for s in b-a if CUE.search(s)]; removed=[s for s in a-b if CUE.search(s)]
            if added or removed:
                n_cue+=1; details.append((date[:10],ch,added[:3],removed[:3]))
                if first_change is None: first_change=date
            if "configurations" in ch or "workarounds" in ch: n_cfg+=1
        prev=f
    res[cve]={"pub":pub,"full":full,"revisions":len(seq),"cna_text_changes":n_text,"cue_changes":n_cue,"cfg_or_workaround_field_changes":n_cfg,"first_cue_change":first_change,"first_rev":seq[0][0]}
    if n_cue: cand.append((cve,details))
json.dump(res,open(S+"/work/volatility.json","w")); json.dump(cand,open(S+"/work/volatility_cand.json","w"))
def rep(name,ids):
    n=len(ids)
    print("== %s (n=%d): median published revisions %d"%(name,n,sorted(res[c]["revisions"] for c in ids)[n//2] if n else 0))
    print("   CNA description/configurations/workarounds text changed after first publication:",wil(sum(1 for c in ids if res[c]["cna_text_changes"]>0),n))
    print("   change adds or removes a sentence with precondition cue words (candidate, before review):",wil(sum(1 for c in ids if res[c]["cue_changes"]>0),n))
    print("   configurations or workarounds FIELD changed:",wil(sum(1 for c in ids if res[c]["cfg_or_workaround_field_changes"]>0),n))
allc=list(res); full=[c for c in allc if res[c]["full"]]
rep("all sampled CVEs (history visible only from 2022-02-11)",allc)
rep("CVEs published on or after 2022-02-12 (full history)",full)
rep("... of those, labelled explicit or implicit",[c for c in full if final[c]["precondition_class"] in("explicit","implicit")])
rep("... of those, labelled explicit",[c for c in full if final[c]["precondition_class"]=="explicit"])
rep("... of those, KEV",[c for c in full if sample[c]["stratum"]=="kev"])
print("candidates:",len(cand),"in full-history set:",sum(1 for c,_ in cand if res[c]["full"]))
