import json,sys,collections,re
S=sys.argv[1]
D=json.load(open(S+"/work/oval_joval.json"))
idx={}
for line in open(S+"/cisco_csaf/index.txt"):
    line=line.strip()
    if line: idx[line.split("/")[1].replace(".json","").lower()]=line
def leaves(n):
    for it in n["items"]:
        if "items" in it: yield from leaves(it)
        else: yield it
cis=[d for d in D if d["family"] in ("ios","iosxe","asa")]
cfg=[]
yr=collections.Counter()
for d in cis:
    L=[l for l in leaves(d["criteria"]) if l.get("ttype") and "version" not in l["ttype"]]
    if L:
        d["cfg_leaves"]=L; cfg.append(d); yr[d["date"][:4]]+=1
print("cisco defs",len(cis),"config-aware",len(cfg),yr)
adv=collections.defaultdict(list)
for d in cfg:
    a=[r["ref_id"] for r in d["refs"] if r.get("ref_id","").lower().startswith("cisco-sa")]
    d["adv"]=a[0] if a else None
    adv[d["adv"]].append(d)
print("unique advisories",len(adv),"none",len(adv.get(None,[])))
hit=[a for a in adv if a and a.lower() in idx]
print("in CSAF index",len(hit))
miss=[a for a in adv if a and a.lower() not in idx]
print("missing e.g.",miss[:8])
# show three samples of cfg leaves compactly
def show(l):
    o=l.get("object") or []; s=l.get("states") or []
    return {"t":l["ttype"],"c":l.get("comment"),"neg":l.get("negate"),"chk":l.get("check"),"ex":l.get("check_existence"),
            "obj":[(c["tag"],c.get("operation",""),c["text"]) for c in o],
            "st":[[(c["tag"],c.get("operation",""),c["text"]) for c in (x or [])] for x in s]}
import random
random.Random(1).shuffle(cfg)
for d in cfg[:6]:
    print(d["id"],d["family"],d["adv"],d["title"][:80])
    def pr(n,ind=1):
        for it in n["items"]:
            if "items" in it:
                print(" "*ind+"["+it["op"]+(" NEG" if it["negate"]=="true" else "")+"] "+it["comment"]); pr(it,ind+2)
            elif it.get("ttype") and "version" not in it["ttype"]:
                print(" "*ind+json.dumps(show(it))[:600])
            else: print(" "*ind+"(version test)")
    print(" TOP op",d["criteria"]["op"]); pr(d["criteria"])
json.dump({"pairs":{a:[d["id"] for d in v] for a,v in adv.items() if a and a.lower() in idx},"csaf":{a:idx[a.lower()] for a in hit}},open(S+"/work/oval_pairs.json","w"))
