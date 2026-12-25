import json,sys,collections,statistics
sys.path.insert(0,sys.argv[1]+"/scripts")
from scorelib import *
S=sys.argv[1]
def load(f): return {json.loads(l)["id"]:json.loads(l) for l in open(f)}
tag=sys.argv[2]  # A or B
r1=load(S+"/llm/out/%s_sonnet_r1.jsonl"%tag); r2=load(S+"/llm/out/%s_sonnet_r2.jsonl"%tag); h=load(S+"/llm/out/%s_haiku_r1.jsonl"%tag)
for name,r in (("sonnet r1",r1),("sonnet r2",r2),("haiku r1",h)):
    print(name,"n",len(r),"mean in %.0f out %.0f think %.0f cost $%.4f, median in %.0f out %.0f"%(statistics.mean(x["in"] for x in r.values()),statistics.mean(x["out"] for x in r.values()),statistics.mean(x.get("think",0) for x in r.values()),statistics.mean(x["cost"] for x in r.values()),statistics.median(x["in"] for x in r.values()),statistics.median(x["out"] for x in r.values())))
def en(x): return [p for p in (x["json"].get("predicates") or []) if p.get("polarity")=="enabling"]
def allp(x): return (x["json"].get("predicates") or [])
def agree(a,b,sel):
    A=sel(a); B=sel(b); used=set(); m=0
    for p in A:
        for i,q in enumerate(B):
            if i in used: continue
            if pred_match(p,q): used.add(i); m+=1; break
    return m,len(A),len(B)
for nm,(x,y) in (("sonnet r1 vs r2",(r1,r2)),("sonnet r1 vs haiku",(r1,h))):
    cls=sum(1 for k in x if x[k]["json"].get("precondition_class")==y[k]["json"].get("precondition_class"))
    M=A=B=0; full=0; need=[]
    for k in x:
        m,a,b=agree(x[k],y[k],en); M+=m;A+=a;B+=b
        same=(m==a==b) and x[k]["json"].get("precondition_class")==y[k]["json"].get("precondition_class")
        full+=same
        if not same: need.append(k)
    Ma=Aa=Ba=0
    for k in x:
        m,a,b=agree(x[k],y[k],allp); Ma+=m;Aa+=a;Ba+=b
    print(nm,": class agreement %d/%d=%.3f | enabling predicates matched %d of %d and %d (Jaccard-like %.3f; F1 %.3f) | advisories identical on class+enabling set %d/%d=%.3f | all-polarity predicates matched %d of %d and %d (F1 %.3f)"%(cls,len(x),cls/len(x),M,A,B,M/(A+B-M),2*M/(A+B),full,len(x),full/len(x),Ma,Aa,Ba,2*Ma/(Aa+Ba)))
    if nm.startswith("sonnet r1 vs r2"): json.dump(need,open(S+"/work/%s_need_adj.json"%tag,"w")); print("  need adjudication:",len(need))
print("class dist r1",collections.Counter(v["json"].get("precondition_class") for v in r1.values()))
print("preds per advisory r1: enabling mean %.2f, all mean %.2f"%(statistics.mean(len(en(v)) for v in r1.values()),statistics.mean(len(allp(v)) for v in r1.values())))
