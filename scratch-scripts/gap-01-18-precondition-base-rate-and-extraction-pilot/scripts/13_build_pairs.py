import json,sys,os,collections,re,random
S=sys.argv[1]
D=json.load(open(S+"/work/oval_joval.json"))
def leaves(n,path_ops=()):
    for it in n["items"]:
        if "items" in it: yield from leaves(it,path_ops+((it["op"],it["negate"]),))
        else: yield it,path_ops
def norm_leaf(l,ops):
    o=l.get("object") or []; s=l.get("states") or []
    cmd=None; pat=None; pop=None
    for c in o:
        if c["tag"]=="show_subcommand": cmd=c["text"]
        if c["tag"]=="global_command": cmd="show running-config"; pat=c["text"]; pop=c.get("operation","equals")
        if c["tag"] in("section_command","acl_name","name"): cmd=(cmd or "")+" "+c["tag"]+"="+c["text"]
    for st in s:
        for c in (st or []):
            if c["tag"] in ("config_line","subcommand","section_config_lines","config_lines"): pat=c["text"]; pop=c.get("operation","equals")
    return {"test":l["test"],"ttype":l["ttype"],"comment":l.get("comment") or l.get("tcomment"),"negate":l.get("negate")=="true","check":l.get("check"),"check_existence":l.get("check_existence"),
            "command":cmd,"pattern":pat,"pattern_op":pop,"n_states":len(s),"path":[o for o in ops]}
cis=[d for d in D if d["family"] in ("ios","iosxe","asa")]
pairs=[]; vonly=[]
for d in cis:
    a=[r["ref_id"] for r in d["refs"] if r.get("ref_id","").lower().startswith("cisco-sa")]
    cves=[r["ref_id"] for r in d["refs"] if r.get("source")=="CVE"]
    if not a: continue
    slim=S+"/cisco_csaf/slim/"+a[0]+".json"
    L=[norm_leaf(l,ops) for l,ops in leaves(d["criteria"]) if l.get("ttype") and "version" not in l["ttype"]]
    rec={"def":d["id"],"family":d["family"],"adv":a[0],"cves":cves,"title":d["title"],"date":d["date"],"top_op":d["criteria"]["op"],"leaves":L,"has_csaf":os.path.exists(slim)}
    (pairs if L else vonly).append(rec)
print("config-aware defs",len(pairs),"with csaf",sum(p["has_csaf"] for p in pairs),"advisories w csaf",len({p["adv"] for p in pairs if p["has_csaf"]}))
print("version-only defs",len(vonly),"with csaf",sum(p["has_csaf"] for p in vonly),"advisories",len({p["adv"] for p in vonly if p["has_csaf"]}))
P=[p for p in pairs if p["has_csaf"]]
print("leaves per def",collections.Counter(len(p["leaves"]) for p in P).most_common(12))
print("cmds",collections.Counter((l["command"] or "")[:40] for p in P for l in p["leaves"]).most_common(25))
print("ttype",collections.Counter(l["ttype"] for p in P for l in p["leaves"]))
print("neg",collections.Counter((l["negate"],l["check_existence"],l["check"]) for p in P for l in p["leaves"]))
print("comments",collections.Counter(l["comment"] for p in P for l in p["leaves"]).most_common(15))
print("by adv year",collections.Counter(re.search(r"cisco-sa-(\d{4})",p["adv"]).group(1) if re.search(r"cisco-sa-(\d{4})",p["adv"]) else "new" for p in P))
json.dump({"pairs":pairs,"version_only":vonly},open(S+"/work/oval_pairs_full.json","w"))
# advisory text sizes
sz=[]
for a in sorted({p["adv"] for p in P}):
    j=json.load(open(S+"/cisco_csaf/slim/"+a+".json"))
    sz.append(sum(len(n.get("text","")) for n in j["notes"]))
sz.sort(); print("adv note chars median",sz[len(sz)//2],"p90",sz[int(len(sz)*.9)],"max",sz[-1])
j=json.load(open(S+"/cisco_csaf/slim/cisco-sa-20190327-nbar.json"))
print([ (n.get("title"),n.get("category"),len(n.get("text",""))) for n in j["notes"]])
print(j["tracking"].get("revision_history"))
