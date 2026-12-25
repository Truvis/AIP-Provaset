import json,sys,collections,re,math
sys.path.insert(0,sys.argv[1]+"/scripts")
from scorelib import *
S=sys.argv[1]
def load(f): return {json.loads(l)["id"]:json.loads(l)["json"] for l in open(f)}
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
r1=load(S+"/llm/out/A_sonnet_r1.jsonl"); r2=load(S+"/llm/out/A_sonnet_r2.jsonl"); hk=load(S+"/llm/out/A_haiku_r1.jsonl"); adj=load(S+"/llm/out/A_adj_opus.jsonl")
final={k:(adj[k] if k in adj else r1[k]) for k in r1}
json.dump(final,open(S+"/work/A_final.json","w"))
meta=json.load(open(S+"/work/A_meta.json"))
F=json.load(open(S+"/work/oval_pairs_full.json"))
T={json.loads(l)["id"]:json.loads(l)["user"] for l in open(S+"/llm/tasks/A.jsonl")}
defs=collections.defaultdict(list)
for p in F["pairs"]:
    if p["adv"] in meta and meta[p["adv"]]["label"]=="pos": defs[p["adv"]].append(p)
def nws(s): return re.sub(r"\s+"," ",(s or "")).strip().lower()
def leaf_vuln_when_present(l): return not (l["negate"] or l.get("check_existence")=="none_exist")
def pred_vuln_when_present(p): return (p.get("polarity")=="enabling")==(p.get("condition_true_when","pattern_present")=="pattern_present")
def score(sysname,R):
    st=collections.Counter(); perdef=[]
    for a,D in defs.items():
        P=R[a].get("predicates") or []
        en=[p for p in P if p.get("polarity")=="enabling"]
        st["adv"]+=1; st["adv_detect"]+= (len(en)>0)
        matched_pred=set()
        for d in D:
            hits=0; n=0
            for l in d["leaves"]:
                if not l["pattern"]: st["leaf_nopattern"]+=1; continue
                n+=1; st["leaf"]+=1
                ex=examples(l["pattern"])
                best=None
                for i,p in enumerate(P):
                    el=p.get("example_line") or ""
                    fwd=bool(el) and (rx_search(l["pattern"],el) or rx_search(l["pattern"],"\n"+el+"\n"))
                    rev=bool(p.get("match_pattern")) and any(rx_search(p["match_pattern"],e) or rx_search(p["match_pattern"],e.strip()) for e in ex)
                    sc=(2 if (fwd and rev) else 1 if (fwd or rev) else 0)
                    if sc and (best is None or sc>best[0]): best=(sc,i,p,fwd,rev)
                if best:
                    sc,i,p,fwd,rev=best; matched_pred.add((a,i)); hits+=1
                    st["leaf_lenient"]+=1; st["leaf_strict"]+= sc==2
                    st["leaf_fwd"]+=fwd; st["leaf_rev"]+=bool(rev)
                    c_oval=norm_cmd(l["command"]); c_q=norm_cmd(p.get("check_command")); c_s=norm_cmd(p.get("suggested_command"))
                    c=c_q or c_s
                    if c==c_oval: st["cmd_exact"]+=1
                    elif base_cmd(c)==base_cmd(c_oval): st["cmd_same_base"]+=1
                    else: st["cmd_diff"]+=1
                    st["cmd_quoted"]+=bool(c_q)
                    st["pol_ok"]+= leaf_vuln_when_present(l)==pred_vuln_when_present(p)
            if n:
                st["def"]+=1; st["def_any"]+= hits>0; st["def_all"]+= hits==n
        st["pred_en"]+=len(en)
        st["pred_en_matched"]+=sum(1 for i,p in enumerate(P) if p.get("polarity")=="enabling" and (a,i) in matched_pred)
    # grounding over all 190 advisories
    for a,x in R.items():
        txt=nws(T[a])
        for p in x.get("predicates") or []:
            st["pred_all"]+=1
            ev=nws(p.get("evidence")).strip('"\'. ')
            evs=[e.strip() for e in re.split(r"\.\.\.|…",ev) if len(e.strip())>12]
            st["evid_grounded"]+= bool(evs) and all(e in txt for e in evs)
            cc=p.get("check_command")
            if cc:
                st["cmd_claimed"]+=1
                c=nws(cc); c2=re.sub(r"^[\w\-\(\)]*[#>]\s*","",c)
                st["cmd_grounded"]+= (c in txt) or (c2 in txt) or all(part.strip() in txt for part in c2.split("\n") if part.strip())
    neg=[a for a in R if meta[a]["label"]=="neg"]
    st["neg"]=len(neg); st["neg_no_enabling"]=sum(1 for a in neg if not [p for p in (R[a].get("predicates") or []) if p.get("polarity")=="enabling"])
    print("=== %s"%sysname)
    print("  advisory-level detection (>=1 enabling predicate) on OVAL-positive advisories:",wil(st["adv_detect"],st["adv"]))
    print("  OVAL version-only advisories with no enabling predicate extracted:",wil(st["neg_no_enabling"],st["neg"]))
    print("  leaves with pattern:",st["leaf"],"(no pattern:",st["leaf_nopattern"],")")
    print("  leaf functional match, lenient (example matches OVAL regex OR extracted regex matches OVAL-derived example):",wil(st["leaf_lenient"],st["leaf"]))
    print("  leaf functional match, strict (both directions):",wil(st["leaf_strict"],st["leaf"]))
    print("  definitions: any leaf matched",wil(st["def_any"],st["def"]),"| all leaves matched",wil(st["def_all"],st["def"]))
    m=st["leaf_lenient"]
    print("  among matched leaves: command exact",wil(st["cmd_exact"],m),"| same base command",wil(st["cmd_same_base"],m),"| different",wil(st["cmd_diff"],m),"| command quoted from advisory",wil(st["cmd_quoted"],m))
    print("  among matched leaves: polarity agrees with OVAL negate flag",wil(st["pol_ok"],m))
    print("  enabling predicates matched to some OVAL leaf (precision vs OVAL, functional):",wil(st["pred_en_matched"],st["pred_en"]))
    print("  grounding: evidence quote verbatim in advisory",wil(st["evid_grounded"],st["pred_all"]),"| claimed-verbatim command found in advisory",wil(st["cmd_grounded"],st["cmd_claimed"]))
    return st
for n,R in (("sonnet r1",r1),("sonnet r2",r2),("haiku r1",hk),("adjudicated (r1 where runs agree, opus otherwise)",final)): score(n,R)
