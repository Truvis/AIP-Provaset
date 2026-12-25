import json,sys,random,re
S=sys.argv[1]
F=json.load(open(S+"/work/oval_pairs_full.json"))
P=[p for p in F["pairs"] if p["has_csaf"]]
cfg_adv=sorted({p["adv"] for p in P})
all_cfg_adv={p["adv"] for p in F["pairs"]}
neg_adv=sorted({p["adv"] for p in F["version_only"] if p["has_csaf"] and p["adv"] not in all_cfg_adv})
rng=random.Random(20261224)
pos=rng.sample(cfg_adv,160); neg=rng.sample(neg_adv,min(30,len(neg_adv)))
SKIP=("Fixed Software","Vulnerability Policy","Legal Disclaimer","Source","Exploitation and Public Announcements","Cisco Security Vulnerability Policy","Subscribe to Cisco Security Notifications","Action Links for This Advisory","URL","Related to This Advisory","Revision History")
def text(a):
    j=json.load(open(S+"/cisco_csaf/slim/"+a+".json"))
    parts=["TITLE: "+(j.get("title") or "")]
    for n in j["notes"]:
        t=n.get("title") or n.get("category","")
        if t in SKIP or n.get("category")=="legal_disclaimer": continue
        parts.append("## "+t+"\n"+n.get("text",""))
    for v in j.get("vuln_notes",[]):
        for n in v.get("notes",[]):
            if (n.get("title") or "") in ("Summary",) : continue
        for r in v.get("remediations",[]):
            if r.get("category") in ("workaround","mitigation"): parts.append("## remediation "+r["category"]+"\n"+r.get("details",""))
    t="\n\n".join(parts)
    full=len(t)
    if len(t)>36000: t=t[:36000]+"\n[truncated]"
    return t,full
tasks=[]; meta={}
for a,lab in [(x,"pos") for x in pos]+[(x,"neg") for x in neg]:
    t,full=text(a)
    tasks.append({"id":a,"user":"<advisory>\n"+t+"\n</advisory>\n\nReturn the JSON object now."})
    meta[a]={"label":lab,"chars":full,"sent_chars":len(t)}
with open(S+"/llm/tasks/A.jsonl","w") as f:
    for t in tasks: f.write(json.dumps(t)+"\n")
json.dump(meta,open(S+"/work/A_meta.json","w"))
print(len(pos),len(neg),"neg pool",len(neg_adv),"defs covered",sum(1 for p in P if p["adv"] in set(pos)))
import statistics
print("chars median",statistics.median(m["chars"] for m in meta.values()),"truncated",sum(1 for m in meta.values() if m["chars"]>36000))
