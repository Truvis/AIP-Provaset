import json,sys,collections,math,random
S=sys.argv[1]
def wil(k,n,z=1.96):
    if n==0: return "n/a"
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
J={json.loads(l)["id"]:json.loads(l)["json"] for l in open(S+"/llm/out/A_judge1_opus.jsonl")}
tests=json.load(open(S+"/work/A_judge1_tests.json")); final=json.load(open(S+"/work/A_final.json"))
st=collections.Counter(); bytype=collections.defaultdict(collections.Counter); rows=[]
adv_all=0; adv_any=0; npred=0; unmatched=0
for a,T in tests.items():
    j=J[a]; jt={x.get("t"):x for x in j.get("tests",[])}
    allsame=True; anysame=False
    for t in T:
        x=jt.get(t["t"],{})
        st["tests"]+=1
        f=x.get("feature","none"); st["feat_"+str(f)]+=1
        hw="show version" in (t["command"] or "") or "show inventory" in (t["command"] or "") or "show hardware" in (t["command"] or "")
        cat="hardware_or_version_output" if hw else ("negated" if t["negated"] else "config_or_show")
        bytype[cat]["n"]+=1; bytype[cat]["same"]+= f=="same"; bytype[cat]["same_or_partial"]+= f in("same","partial")
        if f=="same":
            anysame=True
            st["cmd_"+str(x.get("command"))]+=1; st["pat_"+str(x.get("pattern"))]+=1; st["pol_"+str(x.get("polarity_ok"))]+=1; st["obs_"+str(x.get("observable"))]+=1
        else: allsame=False
        rows.append((a,t,x))
    adv_all+=allsame; adv_any+=anysame
    en=[p for p in (final[a].get("predicates") or []) if p.get("polarity")=="enabling"]
    npred+=len(en); um=[u for u in (j.get("unmatched_enabling_predicates") or []) if u in {p.get("id") for p in en}]; unmatched+=len(um)
n=st["tests"]; s=st["feat_same"]
print("unique OVAL tests:",n)
print("feature same:",wil(s,n)," partial:",wil(st["feat_partial"],n)," none:",wil(st["feat_none"],n))
print("by reference test category:")
for k,v in bytype.items(): print("   ",k,"n=%d"%v["n"],"same",wil(v["same"],v["n"]),"| same or partial",wil(v["same_or_partial"],v["n"]))
print("advisories with all reference tests matched (feature same):",wil(adv_all,len(tests)),"| at least one:",wil(adv_any,len(tests)))
print("among feature-same tests (n=%d):"%s)
for pre in ("cmd_","pat_","pol_","obs_"):
    print("   ",pre,{k[len(pre):]:wil(v,s).split("= ")[1] for k,v in st.items() if k.startswith(pre)})
print("end-to-end test reproduced (feature same AND pattern equivalent AND polarity ok):",wil(sum(1 for a,t,x in rows if x.get("feature")=="same" and x.get("pattern")=="equivalent" and x.get("polarity_ok") is True),n))
print("   ... with pattern equivalent or broader:",wil(sum(1 for a,t,x in rows if x.get("feature")=="same" and x.get("pattern") in("equivalent","broader") and x.get("polarity_ok") is True),n))
print("   ... plus command same or equivalent:",wil(sum(1 for a,t,x in rows if x.get("feature")=="same" and x.get("pattern") in("equivalent","broader") and x.get("polarity_ok") is True and x.get("command") in("same","equivalent")),n))
print("enabling predicates:",npred,"unmatched to any OVAL test per judge:",wil(unmatched,npred),"=> matched (precision vs OVAL):",wil(npred-unmatched,npred))
json.dump([(a,t,x) for a,t,x in rows],open(S+"/work/A_judge1_rows.json","w"))
# audit sample for the analyst
rng=random.Random(20261224); samp=rng.sample(rows,22)
for a,t,x in samp:
    p=next((q for q in (final[a].get("predicates") or []) if q.get("id")==x.get("pred")),None)
    print("\n[%s] OVAL: %s | cmd=%s | re=%s | neg=%s"%(a[-22:],t["comment"],t["command"],(t["regex"] or "")[:70],t["negated"]))
    if p: print("   CAND %s: %s | cmd=%s | re=%s | %s/%s | ex=%s"%(p["id"],p.get("feature","")[:50],(p.get("check_command") or ("~"+str(p.get("suggested_command"))))[:60],(p.get("match_pattern") or "")[:70],p.get("polarity"),p.get("condition_true_when"),(p.get("example_line") or "")[:50].replace("\n","\\n")))
    print("   JUDGE: feature=%s cmd=%s pat=%s pol=%s obs=%s"%(x.get("feature"),x.get("command"),x.get("pattern"),x.get("polarity_ok"),x.get("observable")))
