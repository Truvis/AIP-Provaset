import json,sys,collections,math,random
S=sys.argv[1]
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
items=json.load(open(S+"/work/map_items.json")); C={c["id"]:c for c in json.load(open(S+"/work/catalogue.json"))}
m={}
for l in open(S+"/llm/out/map_sonnet.jsonl"):
    j=json.loads(l)["json"]
    for x in j.get("map",[]): m[int(x["i"])]=x
miss=[i for i in range(len(items)) if i not in m]; print("unmapped items:",len(miss))
for i,it in enumerate(items): it["ft"]=(m.get(i) or {}).get("ft","MISSING"); it["new_name"]=(m.get(i) or {}).get("new_name")
json.dump(items,open(S+"/work/map_result.json","w"))
def tier(ft):
    if ft in C: return C[ft]["tier"]
    return ft
def rep(name,sel):
    n=len(sel); t=collections.Counter(tier(i["ft"]) for i in sel)
    print("== %s (n=%d)"%(name,n))
    g=t["generic"]+t["derived"]
    print("   catalogue type, generic collector or derived from one:",wil(g,n))
    print("   catalogue type, per-product collector:",wil(t["per_product"],n))
    print("   catalogue type, remote probe or vantage point:",wil(t["remote_probe"],n))
    print("   expressible in the 48-type catalogue (all of the above):",wil(g+t["per_product"]+t["remote_probe"],n))
    print("   observable but no catalogue type (NEW):",wil(t["NEW"],n)," | NOT_OBSERVABLE:",wil(t["NOT_OBSERVABLE"],n))
    ovl=sum(1 for i in sel if i["ft"] in C and C[i["ft"]]["oval"] and C[i["ft"]]["tier"] in("generic","derived"))
    print("   maps to a type with a live OVAL 5.12.3 test of the same mechanism (generic or derived):",wil(ovl,n))
    return t
S_en=[i for i in items if i["src"]=="sample" and i["polarity"]=="enabling_feature"]
rep("KEV/EPSS sample, enabling preconditions",S_en)
rep("KEV/EPSS sample, enabling preconditions of explicit CVEs",[i for i in S_en if i["cls"]=="explicit"])
rep("KEV/EPSS sample, mitigations and post-patch",[i for i in items if i["src"]=="sample" and i["polarity"]!="enabling_feature"])
rep("Ground truth A (Cisco), all predicates",[i for i in items if i["src"]=="A"])
rep("Ground truth B (6 vendors), all predicates",[i for i in items if i["src"]=="B"])
rep("ALL",items)
print("\nTop fact types (sample enabling | A | B):")
for src,sel in (("sample-enabling",S_en),("A",[i for i in items if i["src"]=="A"]),("B",[i for i in items if i["src"]=="B"])):
    c=collections.Counter(i["ft"] for i in sel); print("  ",src,[(k+(" "+C[k]["name"] if k in C else ""),v) for k,v in c.most_common(14)])
used=collections.Counter(i["ft"] for i in items if i["ft"] in C)
print("catalogue types used at least once:",len(used),"of",len(C),"; unused:",[c for c in C if c not in used])
k=0; cum=0; tot=len([i for i in S_en]); cs=collections.Counter(i["ft"] for i in S_en)
for ft,v in cs.most_common():
    cum+=v; k+=1
    if cum/tot>=0.8: print("sample enabling: %d types cover 80%% (%d/%d)"%(k,cum,tot)); break
print("NEW names:",collections.Counter(i["new_name"] for i in items if i["ft"]=="NEW").most_common(12))
# CVE-level expressibility for sample: all enabling preconditions of the CVE expressible with generic/derived types
by=collections.defaultdict(list)
for i in S_en: by[i["key"].split("|")[1]].append(i)
final=json.load(open(S+"/work/labels_final2.json"))
ex=[c for c in by if final[c]["precondition_class"]=="explicit"]
allg=sum(1 for c in ex if all(tier(i["ft"]) in("generic","derived") for i in by[c]))
allc=sum(1 for c in ex if all(tier(i["ft"]) in("generic","derived","per_product") for i in by[c]))
anyno=sum(1 for c in ex if any(tier(i["ft"])=="NOT_OBSERVABLE" for i in by[c]))
print("explicit CVEs (n=%d): every enabling condition on a generic or derived type:"%len(ex),wil(allg,len(ex)),"| every one on generic, derived or per-product:",wil(allc,len(ex)),"| at least one not observable:",wil(anyno,len(ex)))
rng=random.Random(3); aud=rng.sample(items,30)
for i in aud: print("  AUD %s -> %s | %s"%(i["ft"],C[i["ft"]]["name"] if i["ft"] in C else i.get("new_name"),i["text"][:230]))
