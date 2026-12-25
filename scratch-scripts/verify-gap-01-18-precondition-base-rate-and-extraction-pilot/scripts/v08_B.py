import json,sys,re,collections,math,ast
G_=sys.argv[1]
src=open(G_+"/data/gtb_gold.py").read()
# parse gold without executing arbitrary code: restricted eval of the file in a namespace (file is researcher-written, local)
ns={}
exec(compile(src,"gold","exec"),{"__builtins__":{}},ns)
G=ns["G"]
items=json.load(open(G_+"/data/gtb_items_index.json"))
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
print("items",len(items),collections.Counter(i["vendor"] for i in items),"gold",len(G))
print("gold classes",collections.Counter(G[n][0] for n in range(len(items))))
print("gold req",sum(1 for n in G for e in G[n][2] if not e["opt"]),"opt",sum(1 for n in G for e in G[n][2] if e["opt"]),"mit",sum(len(G[n][3]) for n in G))
R=json.load(open(G_+"/data/B_final.json"))
def ptext(p): return " ".join(str(p.get(k) or "") for k in ("feature","evidence","example_line","check_command","suggested_command"))
st=collections.Counter(); fpl=[]
for n,it in enumerate(items):
    cls,alt,en,mit=G[n]; x=R[it["id"]]
    P=x.get("predicates") or []
    pe=[p for p in P if p.get("polarity")=="enabling" and p.get("kind")!="hardware_or_platform_model"]
    pm=[p for p in P if p.get("polarity") in("mitigating","post_patch")]
    st["n"]+=1; xc=x.get("precondition_class")
    st["cls_exact"]+= xc==cls; st["cls_ok"]+= (xc==cls or xc in alt)
    gold_pos=any(not e["opt"] for e in en); ext_pos=len(pe)>0
    st["tp"]+= gold_pos and ext_pos; st["fn"]+= gold_pos and not ext_pos
    opt_only=(not gold_pos) and any(e["opt"] for e in en)
    st["fp"]+= (not gold_pos) and ext_pos and not opt_only; st["tn"]+=(not gold_pos) and not ext_pos
    st["opt_ext"]+= opt_only and ext_pos
    st["fp_strict"]+= (not gold_pos) and ext_pos
    used=set()
    for e in en:
        hit=None
        for i,p in enumerate(pe):
            if i in used: continue
            if re.search(e["rx"],ptext(p),re.I): hit=i; break
        if hit is None:
            for i,p in enumerate(pe):
                if re.search(e["rx"],ptext(p),re.I): hit=i; break
        if hit is not None: used.add(hit)
        if not e["opt"]:
            st["g_req"]+=1; st["g_hit"]+= hit is not None
    st["p_en"]+=len(pe); st["p_tp"]+=len(used)
    for m in mit:
        st["g_mit"]+=1; st["g_mit_hit"]+= any(re.search(m["rx"],ptext(p),re.I) for p in P)
    st["all_en_incl_hw"]+=len([p for p in P if p.get("polarity")=="enabling"])
    st["all_preds"]+=len(P)
    st["cmd_quoted"]+=sum(1 for p in P if p.get("check_command")); st["cmd_sugg_only"]+=sum(1 for p in P if not p.get("check_command") and p.get("suggested_command")); st["cmd_none"]+=sum(1 for p in P if not p.get("check_command") and not p.get("suggested_command"))
print(dict(st))
print("class exact",wil(st["cls_exact"],100),"ok",wil(st["cls_ok"],100))
print("adv precision",wil(st["tp"],st["tp"]+st["fp"]),"recall",wil(st["tp"],st["tp"]+st["fn"]),"| strict precision counting optional-only as FP",wil(st["tp"],st["tp"]+st["fp_strict"]))
print("pred recall",wil(st["g_hit"],st["g_req"]),"raw precision",wil(st["p_tp"],st["p_en"]),"unmatched",st["p_en"]-st["p_tp"])
print("mit recall",wil(st["g_mit_hit"],st["g_mit"]))
J={}
for l in open(G_+"/llm_out/B_judge2_opus.jsonl"):
    r=json.loads(l); J[r["id"]]=r["json"]
c=collections.Counter(); err=collections.Counter(); missed=collections.Counter()
for a,j in J.items():
    pol={p.get("id"):p for p in (R[a].get("predicates") or [])}
    for x in j.get("predicates",[]):
        p=pol.get(x.get("id"))
        if not p: continue
        k="en" if p.get("polarity")=="enabling" else "other"
        c[k]+=1; c[k+"_"+str(x.get("supported"))]+=1; c["all"]+=1
        for e in set(x.get("errors") or []):
            if e and e!="none": err[e]+=1
    for m in j.get("missed") or []: missed[m.get("polarity")]+=1
print("judge2 B",dict(c),{k:(v,round(100*v/c["all"],1)) for k,v in err.most_common()},"missed",dict(missed))
print("implied recall",wil(c["en"],c["en"]+missed.get("enabling",0)))
print("unsupported",wil(c["en_no"],c["en"]))
# A command provenance
A=json.load(open(G_+"/data/A_final.json"))
ca=collections.Counter()
for a,x in A.items():
    for p in x.get("predicates") or []:
        ca["n"]+=1; ca["quoted"]+=bool(p.get("check_command")); ca["sugg_only"]+= (not p.get("check_command")) and bool(p.get("suggested_command")); ca["none"]+= (not p.get("check_command")) and (not p.get("suggested_command"))
print("A cmd provenance",dict(ca),round(100*ca["sugg_only"]/ca["n"],1),round(100*(ca["n"]-ca["quoted"])/ca["n"],1))
print("B cmd provenance quoted",st["cmd_quoted"],"sugg only",st["cmd_sugg_only"],"none",st["cmd_none"],"of",st["all_preds"],round(100*st["cmd_sugg_only"]/st["all_preds"],1),round(100*(st["all_preds"]-st["cmd_quoted"])/st["all_preds"],1))
