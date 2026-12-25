import json,sys,collections,math,random
S=sys.argv[1]
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
def run(tag,finalf,groups):
    J={json.loads(l)["id"]:json.loads(l)["json"] for l in open(S+"/llm/out/%s_judge2_opus.jsonl"%tag)}
    final=json.load(open(finalf))
    for gname,ids in groups.items():
        st=collections.Counter(); err=collections.Counter(); missed=collections.Counter(); nadv=0; adv_with_missed=0; examples=[]
        for a in ids:
            if a not in J: continue
            nadv+=1
            pol={p.get("id"):p for p in (final[a].get("predicates") or [])}
            for x in J[a].get("predicates",[]):
                p=pol.get(x.get("id"))
                if not p: continue
                k="en" if p.get("polarity")=="enabling" else "other"
                st[k]+=1; st[k+"_"+str(x.get("supported"))]+=1
                for e in x.get("errors") or []:
                    if e and e!="none": err[e]+=1; examples.append((a,p.get("feature"),e,x.get("why")))
                st["all"]+=1; st["anyerr"]+= bool([e for e in (x.get("errors") or []) if e and e!="none"])
            ms=J[a].get("missed") or []
            adv_with_missed+= len(ms)>0
            for m in ms: missed[m.get("polarity")]+=1
        print("== %s / %s: advisories %d, predicates %d"%(tag,gname,nadv,st["all"]))
        print("   enabling: supported yes",wil(st["en_yes"],st["en"]),"| partial",wil(st["en_partial"],st["en"]),"| no",wil(st["en_no"],st["en"]))
        print("   mitigating/post_patch: supported yes",wil(st["other_yes"],st["other"]),"| partial",wil(st["other_partial"],st["other"]),"| no",wil(st["other_no"],st["other"]))
        print("   predicates with >=1 error flag:",wil(st["anyerr"],st["all"]),"| error flags:",{k:wil(v,st["all"]).split(" = ")[1] for k,v in err.most_common()})
        tot_en=st["en"]; me=missed.get("enabling",0)
        print("   missed conditions per judge:",dict(missed),"| advisories with >=1 missed:",wil(adv_with_missed,nadv),"| implied enabling recall >=",wil(tot_en,tot_en+me) if tot_en+me else "n/a")
        rng=random.Random(7); rng.shuffle(examples)
        for e in examples[:7]: print("     e.g.",e[0][-24:],"|",str(e[1])[:45],"|",e[2],"|",e[3])
meta=json.load(open(S+"/work/A_meta.json"))
run("A",S+"/work/A_final.json",{"OVAL-positive sample (50)":[a for a in meta if meta[a]["label"]=="pos"],"OVAL version-only (30)":[a for a in meta if meta[a]["label"]=="neg"]})
items=json.load(open(S+"/gtb/items.json"))
run("B",S+"/work/B_final.json",{"all 100":[i["id"] for i in items]})
