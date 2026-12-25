import json,sys,collections,math
G=sys.argv[1]
final=json.load(open(G+"/data/labels_final2.json"))
sample={s["cve"]:s for s in json.load(open(G+"/data/sample.json"))}
meta={m["cve"]:m for m in json.load(open(G+"/data/adv_meta.json"))}
print("n labels",len(final),"n sample",len(sample),"n meta",len(meta))
print("_src",collections.Counter(v.get("_src") for v in final.values()))
print("classes",collections.Counter(v["precondition_class"] for v in final.values()))
print("meta src",collections.Counter(m["src"] for m in meta.values()))
print("meta keys",list(meta[next(iter(meta))].keys()))
def wil(k,n,z=1.96):
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return "%d/%d=%.1f%% [%.1f, %.1f]"%(k,n,100*p,100*(c-h),100*(c+h))
STRICT={"feature_enabled","setting_value","role_or_mode","optional_component_installed"}
ids=list(final)
def cls(c): return final[c]["precondition_class"]
def en(c): return [p for p in (final[c].get("preconditions") or []) if p.get("polarity")=="enabling_feature"]
def strict(c): return cls(c)=="explicit" and any(p.get("kind") in STRICT for p in en(c))
groups={"ALL":ids,"KEV":[c for c in ids if sample[c]["stratum"]=="kev"],"EPSS":[c for c in ids if sample[c]["stratum"]=="epss"],
 "VTXT":[c for c in ids if meta[c]["src"] in("vendor_structured","vendor_or_project_page")],
 "NOVTXT":[c for c in ids if meta[c]["src"] not in("vendor_structured","vendor_or_project_page")]}
for g,I in groups.items():
    n=len(I); print("==",g,n)
    print("  explicit",wil(sum(cls(c)=="explicit" for c in I),n))
    print("  strict",wil(sum(strict(c) for c in I),n))
    print("  implicit",wil(sum(cls(c)=="implicit" for c in I),n))
    print("  either",wil(sum(cls(c) in("explicit","implicit") for c in I),n))
    print("  uncond",wil(sum(cls(c)=="explicitly_unconditional" for c in I),n))
    print("  silent",wil(sum(cls(c)=="silent" for c in I),n))
    print("  mitig",wil(sum(any(p.get("polarity")=="mitigation" for p in final[c].get("preconditions") or []) for c in I),n))
    print("  postpatch",wil(sum(any(p.get("polarity")=="patched_but_still_exposed" for p in final[c].get("preconditions") or []) for c in I),n))
print("KEV vendor text read",sum(1 for c in groups["KEV"] if c in set(groups["VTXT"])),"EPSS",sum(1 for c in groups["EPSS"] if c in set(groups["VTXT"])))
vc=collections.Counter(final[c].get("vendor_class") for c in ids)
for v,n in vc.most_common():
    I=[c for c in ids if final[c].get("vendor_class")==v]
    print("  %-30s"%v,wil(sum(cls(c)=="explicit" for c in I),n),"|",wil(sum(cls(c) in("explicit","implicit") for c in I),n),"|",wil(sum(any(p.get("polarity")=="mitigation" for p in final[c].get("preconditions") or []) for c in I),n))
EX=[c for c in ids if cls(c)=="explicit"]
si=collections.Counter(s for c in EX for s in set(final[c].get("stated_in") or []))
print("stated_in",[(k,wil(v,len(EX))) for k,v in si.most_common()])
print("only outside",wil(sum(1 for c in EX if not (set(final[c].get("stated_in") or []) & {"cve_configurations","cve_description","cve_workarounds_or_solutions"})),len(EX)))
print("EX with empty stated_in",sum(1 for c in EX if not final[c].get("stated_in")))
ENP=[p for c in ids if cls(c) in("explicit","implicit") for p in en(c)]
print("ENP",len(ENP),"cond CVEs",sum(cls(c) in("explicit","implicit") for c in ids))
for fld in ("observable_type","kind","default_state","readonly_credential_can_read"):
    cc=collections.Counter(p.get(fld) for p in ENP); print("  ",fld,[(k,v,round(100*v/len(ENP),1)) for k,v in cc.most_common()])
print("literal pred",wil(sum(1 for p in ENP if p.get("literal_check_command")),len(ENP)))
print("literal cve",wil(sum(any(p.get("literal_check_command") for p in en(c)) for c in EX),len(EX)))
# enabling predicates on non-conditional CVEs
print("enabling preds on silent/uncond:",sum(len(en(c)) for c in ids if cls(c) not in("explicit","implicit")))
print("explicit with zero enabling preds:",sum(1 for c in EX if not en(c)))
print("total preconditions",sum(len(final[c].get("preconditions") or []) for c in ids), collections.Counter(p.get("polarity") for c in ids for p in (final[c].get("preconditions") or [])))
# audit
aud=json.load(open(G+"/data/audit_ids.json")); print("audit",type(aud), len(aud) if isinstance(aud,list) else aud.keys())
print(collections.Counter(cls(c) for c in (aud if isinstance(aud,list) else [])))
