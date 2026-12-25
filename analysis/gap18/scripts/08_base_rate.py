import json,sys,collections,math
S=sys.argv[1]
def load(f): return {json.loads(l)["id"]:json.loads(l) for l in open(f)}
final=json.load(open(S+"/work/labels_final.json"))
a=load(S+"/llm/out/label2_sonnet_r1.jsonl"); b=load(S+"/llm/out/label2_sonnet_r2.jsonl")
for c in a:
    ca,cb=a[c]["json"]["precondition_class"],b[c]["json"]["precondition_class"]
    old=final[c]["precondition_class"]
    final[c]=dict(a[c]["json"],_src="refetched_agreed" if ca==cb else "refetched_disagree_r1")
    print("relabel",c,old,"->",ca,cb)
json.dump(final,open(S+"/work/labels_final2.json","w"))
sample={s["cve"]:s for s in json.load(open(S+"/work/sample.json"))}
meta={m["cve"]:m for m in json.load(open(S+"/work/adv_meta.json"))}
def wil(k,n,z=1.96):
    if n==0: return (0,0,0)
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return (round(100*p,1),round(100*(c-h),1),round(100*(c+h),1))
def fmt(k,n): 
    p,l,u=wil(k,n); return "%d/%d = %.1f%% [%.1f, %.1f]"%(k,n,p,l,u)
STRICT={"feature_enabled","setting_value","role_or_mode","optional_component_installed"}
def feats(c):
    f=final[c]; cls=f["precondition_class"]; P=f.get("preconditions",[]) or []
    en=[p for p in P if p.get("polarity")=="enabling_feature"]
    en_strict=[p for p in en if p.get("kind") in STRICT]
    d={"cls":cls,"explicit":cls=="explicit","implicit":cls=="implicit","uncond":cls=="explicitly_unconditional","silent":cls=="silent",
       "cond_any":cls in("explicit","implicit"),
       "explicit_strict":cls=="explicit" and len(en_strict)>0,
       "explicit_exposure_or_hw_only":cls=="explicit" and len(en_strict)==0,
       "mitigation":any(p.get("polarity")=="mitigation" for p in P),
       "post_patch":any(p.get("polarity")=="patched_but_still_exposed" for p in P),
       "en":en,"en_strict":en_strict,"P":P,
       "cmd":cls=="explicit" and any(p.get("literal_check_command") for p in en),
       "cmd_any":any(p.get("literal_check_command") for p in P),
       "observable":cls in("explicit","implicit") and any(p.get("observable_type")!="not_observable" for p in en)}
    return d
F={c:feats(c) for c in final}
json.dump({c:{k:v for k,v in f.items() if k not in("en","en_strict","P")} for c,f in F.items()},open(S+"/work/features.json","w"))
def table(name,ids):
    n=len(ids)
    print("== %s (n=%d)"%(name,n))
    for k,lab in (("explicit","explicit"),("explicit_strict","explicit, feature/setting/role/component"),("implicit","implicit"),("cond_any","explicit or implicit"),("uncond","explicitly unconditional"),("silent","silent"),("mitigation","any mitigation listed"),("post_patch","patched but still exposed")):
        print("   %-42s %s"%(lab,fmt(sum(1 for c in ids if F[c][k]),n)))
ids=list(final)
table("ALL",ids)
table("KEV stratum",[c for c in ids if sample[c]["stratum"]=="kev"])
table("EPSS>0.1 non-KEV stratum",[c for c in ids if sample[c]["stratum"]=="epss"])
table("vendor advisory text read",[c for c in ids if meta[c]["src"] in("vendor_structured","vendor_or_project_page")])
table("no vendor advisory text",[c for c in ids if meta[c]["src"] not in("vendor_structured","vendor_or_project_page")])
table("KEV with vendor advisory text",[c for c in ids if sample[c]["stratum"]=="kev" and meta[c]["src"] in("vendor_structured","vendor_or_project_page")])
vc=collections.Counter(final[c].get("vendor_class") for c in ids)
print("\nBY VENDOR CLASS (explicit | explicit strict | explicit or implicit | mitigation)")
for v,n in vc.most_common():
    I=[c for c in ids if final[c].get("vendor_class")==v]
    print("  %-30s n=%3d  %s | %s | %s | %s"%(v,n,fmt(sum(F[c]["explicit"] for c in I),n).split("= ")[1],fmt(sum(F[c]["explicit_strict"] for c in I),n).split("= ")[1],fmt(sum(F[c]["cond_any"] for c in I),n).split("= ")[1],fmt(sum(F[c]["mitigation"] for c in I),n).split("= ")[1]))
EX=[c for c in ids if F[c]["explicit"]]
print("\nWHERE STATED (explicit CVEs, n=%d; multi-valued)"%len(EX))
si=collections.Counter(s for c in EX for s in set(final[c].get("stated_in") or []))
for k,v in si.most_common(): print("  ",k,fmt(v,len(EX)))
only_adv=sum(1 for c in EX if not (set(final[c].get("stated_in") or []) & {"cve_configurations","cve_description","cve_workarounds_or_solutions"}))
print("   stated ONLY outside the CVE record:",fmt(only_adv,len(EX)))
print("   in CVE configurations field:",fmt(sum(1 for c in EX if "cve_configurations" in (final[c].get("stated_in") or [])),len(EX)))
ENP=[p for c in ids if F[c]["cond_any"] for p in F[c]["en"]]
print("\nENABLING PRECONDITIONS (predicate level, n=%d from %d conditional CVEs)"%(len(ENP),sum(F[c]["cond_any"] for c in ids)))
for fld in ("observable_type","kind","default_state","readonly_credential_can_read"):
    cc=collections.Counter(p.get(fld) for p in ENP); print("  ",fld,[(k,fmt(v,len(ENP)).split("= ")[1]) for k,v in cc.most_common()])
print("   literal check command given (predicate level):",fmt(sum(1 for p in ENP if p.get("literal_check_command")),len(ENP)))
print("   CVE level, explicit with >=1 literal check for an enabling condition:",fmt(sum(F[c]["cmd"] for c in EX),len(EX)))
print("   CVE level, explicit with >=1 observable enabling condition:",fmt(sum(F[c]["observable"] for c in EX),len(EX)))
MIT=[p for c in ids for p in F[c]["P"] if p.get("polarity")=="mitigation"]
print("\nMITIGATIONS (n=%d)"%len(MIT),collections.Counter(p.get("observable_type") for p in MIT).most_common(), "with literal:",fmt(sum(1 for p in MIT if p.get("literal_check_command")),len(MIT)))
PP=[(c,p.get("text","")[:120]) for c in ids for p in F[c]["P"] if p.get("polarity")=="patched_but_still_exposed"]
print("\nPATCHED BUT STILL EXPOSED examples:",PP[:6])
