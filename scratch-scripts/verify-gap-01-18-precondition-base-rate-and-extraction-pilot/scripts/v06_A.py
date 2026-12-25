import json,sys,collections,math
G=sys.argv[1]
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
J={}
for l in open(G+"/llm_out/A_judge1_opus.jsonl"):
    r=json.loads(l); J[r["id"]]=r
print("judge1 rows",len(J),"keys",list(next(iter(J.values())).keys()))
print("judge models",collections.Counter(str(r.get("model")) for r in J.values()))
tests=json.load(open(G+"/data/A_judge1_tests.json")); final=json.load(open(G+"/data/A_final.json")); meta=json.load(open(G+"/data/A_meta.json"))
print("meta labels",collections.Counter(m["label"] for m in meta.values()),"tests advisories",len(tests),"unique tests",sum(len(v) for v in tests.values()))
F=json.load(open(G+"/data/oval_pairs_full.json"))
pos={a for a in meta if meta[a]["label"]=="pos"}
P=[p for p in F["pairs"] if p["adv"] in pos]
print("def-adv pairs in pos sample",len(P),"leaves",sum(len(p["leaves"]) for p in P),"patterned leaves",sum(1 for p in P for l in p["leaves"] if l["pattern"]))
print("pairs total",len(F["pairs"]),"with csaf",sum(p["has_csaf"] for p in F["pairs"]),"adv",len({p["adv"] for p in F["pairs"]}),"adv w csaf",len({p["adv"] for p in F["pairs"] if p["has_csaf"]}))
st=collections.Counter(); hw=collections.Counter(); rows=[]
adv_all=0; npred=0; unm=0; det=0
for a,T in tests.items():
    j=J[a]["json"]; jt={x.get("t"):x for x in j.get("tests",[])}
    allsame=True
    for t in T:
        x=jt.get(t["t"],{}); f=x.get("feature","none")
        st["n"]+=1; st["f_"+str(f)]+=1
        ishw=any(k in (t["command"] or "") for k in("show version","show inventory","show hardware"))
        if ishw: hw["n"]+=1; hw["same"]+= f=="same"
        if f=="same":
            st["cmd_"+str(x.get("command"))]+=1; st["pat_"+str(x.get("pattern"))]+=1; st["pol_"+str(x.get("polarity_ok"))]+=1; st["obs_"+str(x.get("observable"))]+=1
        else: allsame=False
        rows.append((a,t,x))
    adv_all+=allsame
    en=[p for p in (final[a].get("predicates") or []) if p.get("polarity")=="enabling"]
    det+= len(en)>0
    npred+=len(en); ids={p.get("id") for p in en}
    unm+=len([u for u in (j.get("unmatched_enabling_predicates") or []) if u in ids])
n=st["n"]; s=st["f_same"]
print("detect",wil(det,len(tests)))
print("feature same",wil(s,n),"partial",wil(st["f_partial"],n),"none",wil(st["f_none"],n), {k:v for k,v in st.items() if k.startswith("f_")})
print("hw",dict(hw))
for pre in("cmd_","pat_","pol_","obs_"): print(pre,{k[len(pre):]:wil(v,s) for k,v in st.items() if k.startswith(pre)})
e2e=sum(1 for a,t,x in rows if x.get("feature")=="same" and x.get("pattern")=="equivalent" and x.get("polarity_ok") is True)
e2b=sum(1 for a,t,x in rows if x.get("feature")=="same" and x.get("pattern") in("equivalent","broader") and x.get("polarity_ok") is True)
print("e2e",wil(e2e,n),"broader ok",wil(e2b,n))
print("all tests matched",wil(adv_all,len(tests)))
print("enabling preds",npred,"matched",wil(npred-unm,npred))
# total predicates in final across pos (505?)
print("total predicates A_final all",sum(len(final[a].get("predicates") or []) for a in final),"pos",sum(len(final[a].get("predicates") or []) for a in final if meta[a]["label"]=="pos"))
print("polarity counts",collections.Counter(p.get("polarity") for a in final for p in (final[a].get("predicates") or [])))
# version-only neg
neg=[a for a in meta if meta[a]["label"]=="neg"]
nn=[a for a in neg if [p for p in (final[a].get("predicates") or []) if p.get("polarity")=="enabling"]]
print("neg advisories",len(neg),"with enabling",len(nn),"enabling preds",sum(len([p for p in (final[a].get("predicates") or []) if p.get("polarity")=="enabling"]) for a in neg))
J2={}
for l in open(G+"/llm_out/A_judge2_opus.jsonl"):
    r=json.loads(l); J2[r["id"]]=r
print("judge2 A rows",len(J2),"pos",sum(1 for a in J2 if meta[a]["label"]=="pos"),"neg",sum(1 for a in J2 if meta[a]["label"]=="neg"))
for grp in("pos","neg"):
    c=collections.Counter(); err=collections.Counter(); tot=0
    for a,r in J2.items():
        if meta[a]["label"]!=grp: continue
        pol={p.get("id"):p for p in (final[a].get("predicates") or [])}
        for x in r["json"].get("predicates",[]):
            p=pol.get(x.get("id"))
            if not p: continue
            tot+=1
            k="en" if p.get("polarity")=="enabling" else "other"
            c[k+"_"+str(x.get("supported"))]+=1; c[k]+=1
            for e in x.get("errors") or []:
                if e and e!="none": err[e]+=1
    print(grp,dict(c),"tot",tot,{k:(v,round(100*v/tot,1)) for k,v in err.most_common()})
# combined A error rate over all judged predicates
tot=0; err=collections.Counter()
for a,r in J2.items():
    pol={p.get("id"):p for p in (final[a].get("predicates") or [])}
    for x in r["json"].get("predicates",[]):
        if x.get("id") not in pol: continue
        tot+=1
        for e in set(x.get("errors") or []):
            if e and e!="none": err[e]+=1
print("A all judged",tot,{k:(v,round(100*v/tot,1)) for k,v in err.most_common()})
