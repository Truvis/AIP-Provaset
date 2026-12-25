import json,sys,collections,math
G=sys.argv[1]
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
items=json.load(open(G+"/data/map_result.json")); C={c["id"]:c for c in json.load(open(G+"/data/catalogue.json"))}
print("items",len(items),collections.Counter(i["src"] for i in items),"keys",list(items[0].keys()))
def tier(ft): return C[ft]["tier"] if ft in C else ft
def rep(name,sel):
    n=len(sel); t=collections.Counter(tier(i["ft"]) for i in sel); g=t["generic"]+t["derived"]
    print("==",name,n,"| generic/derived",wil(g,n),"| per_product",wil(t["per_product"],n),"| remote",wil(t["remote_probe"],n),"| NEW",wil(t["NEW"],n),"| NOT_OBS",wil(t["NOT_OBSERVABLE"],n),"| expressible",wil(g+t["per_product"]+t["remote_probe"],n),"| other",{k:v for k,v in t.items() if k not in("generic","derived","per_product","remote_probe","NEW","NOT_OBSERVABLE")})
S_en=[i for i in items if i["src"]=="sample" and i["polarity"]=="enabling_feature"]
rep("sample enabling",S_en)
rep("sample mit/postpatch",[i for i in items if i["src"]=="sample" and i["polarity"]!="enabling_feature"])
A=[i for i in items if i["src"]=="A"]; B=[i for i in items if i["src"]=="B"]
rep("A",A); rep("B",B)
cs=collections.Counter(i["ft"] for i in S_en); cum=0;k=0
for ft,v in cs.most_common():
    cum+=v;k+=1
    if cum/len(S_en)>=0.8: print("types for 80%%: %d (%d/%d)"%(k,cum,len(S_en))); break
used={i["ft"] for i in items if i["ft"] in C}; print("types used",len(used),"of",len(C))
print("top sample",[(C[k]["name"] if k in C else k,v) for k,v in cs.most_common(8)])
ca=collections.Counter(i["ft"] for i in A); print("top A",[(C[k]["name"] if k in C else k,v,round(100*v/len(A),1)) for k,v in ca.most_common(8)]); print("A top5 share",round(100*sum(v for k,v in ca.most_common(5))/len(A),1))
# B: generic net.* types by vendor (vendors with no OVAL platform schema: arista, fortinet, citrix)
print("B item sample key",B[0].get("key"))
bv=collections.Counter(); 
for i in B:
    v=i["key"].split("|")[1].split(":")[0] if "|" in i["key"] else "?"
    t=tier(i["ft"]); nm=C[i["ft"]]["name"] if i["ft"] in C else i["ft"]
    bv[(v, t in("generic","derived"), nm.split(".")[0])]+=1
for k,v in sorted(bv.items()): print("  ",k,v)
nooval=sum(v for (vend,g,fam),v in bv.items() if g and fam=="net" and vend in("arista","fortinet","citrix"))
gen=sum(v for (vend,g,fam),v in bv.items() if g)
print("B generic/derived",gen,"of which net.* on vendors without an OVAL platform schema (arista, fortinet, citrix):",nooval,"-> remaining",wil(gen-nooval,len(B)))
