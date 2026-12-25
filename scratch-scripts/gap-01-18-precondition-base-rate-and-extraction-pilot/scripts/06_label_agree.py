import json,sys,collections
S=sys.argv[1]
def load(f): return {json.loads(l)["id"]:json.loads(l) for l in open(f)}
r1=load(S+"/llm/out/label_sonnet_r1.jsonl"); r2=load(S+"/llm/out/label_sonnet_r2.jsonl")
sample={s["cve"]:s for s in json.load(open(S+"/work/sample.json"))}
cm=collections.Counter(); dis=[]
tok=[(r["in"],r["out"],r.get("think",0),r["cost"]) for r in list(r1.values())+list(r2.values())]
print("calls",len(tok),"mean in",sum(t[0] for t in tok)/len(tok),"mean out",sum(t[1] for t in tok)/len(tok),"mean think",sum(t[2] for t in tok)/len(tok),"mean cost",sum(t[3] for t in tok)/len(tok))
def pol(x): return tuple(sorted({p.get("polarity") for p in x.get("preconditions",[])}))
agree=0; agree_bin=0; agree_pol=0
for c in r1:
    a=r1[c]["json"]; b=r2[c]["json"]
    ca,cb=a.get("precondition_class"),b.get("precondition_class")
    cm[(ca,cb)]+=1
    if ca==cb: agree+=1
    else: dis.append(c)
    ba=ca in("explicit","implicit"); bb=cb in("explicit","implicit")
    agree_bin+= ba==bb
    agree_pol+= pol(a)==pol(b)
n=len(r1)
print("class agreement",agree,n,round(agree/n,3),"binary(conditional vs not)",round(agree_bin/n,3),"polarity-set agreement",round(agree_pol/n,3))
cl=["explicit","implicit","explicitly_unconditional","silent"]
print("rows r1, cols r2:",cl)
for x in cl: print(x[:12].ljust(13),[cm[(x,y)] for y in cl])
# Cohen kappa
import math
pa=agree/n; m1=collections.Counter(r1[c]["json"].get("precondition_class") for c in r1); m2=collections.Counter(r2[c]["json"].get("precondition_class") for c in r2)
pe=sum(m1[k]*m2[k] for k in cl)/n/n; print("kappa",round((pa-pe)/(1-pe),3),"marginals",dict(m1),dict(m2))
json.dump(dis,open(S+"/work/label_disagree.json","w")); print("disagreements",len(dis))
