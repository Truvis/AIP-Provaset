import json,sys,re,collections,math,importlib.util
S=sys.argv[1]; verbose=len(sys.argv)>2
spec=importlib.util.spec_from_file_location("gold",S+"/gtb/gold.py"); gm=importlib.util.module_from_spec(spec); spec.loader.exec_module(gm); G=gm.G
items=json.load(open(S+"/gtb/items.json"))
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
def load(f): return {json.loads(l)["id"]:json.loads(l)["json"] for l in open(f)}
SY={"sonnet r1":load(S+"/llm/out/B_sonnet_r1.jsonl"),"sonnet r2":load(S+"/llm/out/B_sonnet_r2.jsonl"),"haiku r1":load(S+"/llm/out/B_haiku_r1.jsonl"),"adjudicated":json.load(open(S+"/work/B_final.json"))}
def ptext(p): return " ".join(str(p.get(k) or "") for k in ("feature","evidence","example_line","check_command","suggested_command"))
def score(name,R,verbose=False):
    st=collections.Counter(); fpl=[]; fnl=[]; byv=collections.defaultdict(collections.Counter)
    for n,it in enumerate(items):
        cls,alt,en,mit=G[n]; x=R[it["id"]]; v=it["vendor"]
        P=x.get("predicates") or []
        pe=[p for p in P if p.get("polarity")=="enabling" and p.get("kind")!="hardware_or_platform_model"]
        pm=[p for p in P if p.get("polarity") in("mitigating","post_patch")]
        st["n"]+=1; xc=x.get("precondition_class")
        st["cls_exact"]+= xc==cls; st["cls_ok"]+= (xc==cls or xc in alt)
        gold_pos=any(not e["opt"] for e in en); ext_pos=len(pe)>0
        st["adv_tp"]+= gold_pos and ext_pos; st["adv_fn"]+= gold_pos and not ext_pos
        opt_only=(not gold_pos) and any(e["opt"] for e in en)
        st["adv_fp"]+= (not gold_pos) and ext_pos and not opt_only; st["adv_tn"]+= (not gold_pos) and not ext_pos
        st["adv_optional_extracted"]+= opt_only and ext_pos
        used=set()
        for e in en:
            hit=None
            for i,p in enumerate(pe):
                if i in used: continue
                if re.search(e["rx"],ptext(p),re.I): hit=i; break
            if hit is None:
                # allow reuse (one predicate covering two gold items)
                for i,p in enumerate(pe):
                    if re.search(e["rx"],ptext(p),re.I): hit=i; break
            if hit is not None: used.add(hit)
            if not e["opt"]:
                st["g_req"]+=1; st["g_req_hit"]+= hit is not None; byv[v]["g"]+=1; byv[v]["g_hit"]+= hit is not None
                if hit is None: fnl.append((n,it["id"],e["name"]))
        for i,p in enumerate(pe):
            st["p_en"]+=1; byv[v]["p"]+=1
            if i in used: st["p_tp"]+=1; byv[v]["p_tp"]+=1
            else: fpl.append((n,it["id"],p.get("feature"),p.get("kind"),(p.get("evidence") or "")[:130]))
        for m in mit:
            st["g_mit"]+=1; st["g_mit_hit"]+= any(re.search(m["rx"],ptext(p),re.I) for p in pm) or any(re.search(m["rx"],ptext(p),re.I) for p in P)
        st["p_cmd"]+=sum(1 for p in pe if p.get("check_command"))
    print("=== %s"%name)
    print("  class exact:",wil(st["cls_exact"],st["n"]),"| class exact or accepted alternate:",wil(st["cls_ok"],st["n"]))
    tp,fp,fn,tn=st["adv_tp"],st["adv_fp"],st["adv_fn"],st["adv_tn"]
    print("  advisory-level 'has enabling precondition': TP %d FP %d FN %d TN %d (optional-only advisories with extraction: %d) precision %s recall %s"%(tp,fp,fn,tn,st["adv_optional_extracted"],wil(tp,tp+fp),wil(tp,tp+fn)))
    print("  predicate recall (required gold enabling predicates):",wil(st["g_req_hit"],st["g_req"]))
    print("  predicate precision before review (enabling predicates matching a gold item):",wil(st["p_tp"],st["p_en"]),"; unmatched:",len(fpl))
    print("  mitigation recall:",wil(st["g_mit_hit"],st["g_mit"]))
    print("  by vendor recall/precision(raw):",{v:"%d/%d | %d/%d"%(c["g_hit"],c["g"],c["p_tp"],c["p"]) for v,c in byv.items()})
    if verbose:
        print("  FN candidates:"); [print("    ",x) for x in fnl]
        print("  FP candidates:"); [print("    ",x) for x in fpl]
    return st,fpl,fnl
for k,R in SY.items(): score(k,R,verbose and k=="adjudicated")
