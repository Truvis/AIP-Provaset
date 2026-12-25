import json,sys,collections,random,re
S=sys.argv[1]
def load(f): return {json.loads(l)["id"]:json.loads(l) for l in open(f)}
r1=load(S+"/llm/out/label_sonnet_r1.jsonl"); r2=load(S+"/llm/out/label_sonnet_r2.jsonl"); ad=load(S+"/llm/out/label_adj_opus.jsonl")
final={}
for c in r1:
    if c in ad: final[c]=dict(ad[c]["json"],_src="adjudicated")
    else: final[c]=dict(r1[c]["json"],_src="agreed")
json.dump(final,open(S+"/work/labels_final.json","w"))
print(collections.Counter(v["precondition_class"] for v in final.values()))
dig={d["cve"]:d for d in json.load(open(S+"/work/digest.json"))}
meta={m["cve"]:m for m in json.load(open(S+"/work/adv_meta.json"))}
rng=random.Random(20261224)
by=collections.defaultdict(list)
for c in sorted(final): by[final[c]["precondition_class"]].append(c)
aud=rng.sample(by["explicit"],24)+rng.sample(by["implicit"],16)+rng.sample(by["silent"],20)
json.dump(aud,open(S+"/work/audit_ids.json","w"))
CUE=re.compile(r"only if|only when|if .{0,40}(enabled|configured)|must be (enabled|configured)|is enabled|are enabled|configured (to|with|as)|by default|not affected|not vulnerable|workaround|mitigat|pre-?condition|requires? .{0,30}(enabled|configur)",re.I)
a=int(sys.argv[2]); b=int(sys.argv[3])
for n,c in enumerate(aud[a:b],start=a):
    f=final[c]; d=dig[c]
    print("#%d %s [%s] cna=%s adv=%s %s"%(n,c,f["precondition_class"],d["cna"],meta[c].get("q"),f.get("vendor_class")))
    print("  D:",d["desc"][:300].replace("\n"," "))
    if f["precondition_class"]=="silent":
        adv=open(S+"/adv/text/"+c+".txt").read()
        adv=re.sub(r"\s+"," ",adv)
        hits=[]
        for m in CUE.finditer(adv):
            hits.append(adv[max(0,m.start()-110):m.end()+110])
            if len(hits)>=2: break
        for h in hits: print("  ADVCUE:",h)
        for p in f.get("preconditions",[])[:2]: print("  (listed %s) %s"%(p.get("polarity"),p.get("text","")[:110]))
    else:
        for p in f.get("preconditions",[])[:3]:
            print("  P[%s|%s|%s|cmd=%s] %s || EV(%s): %s"%(p.get("polarity"),p.get("observable_type"),p.get("default_state"),str(p.get("literal_check_command"))[:40],p.get("text","")[:110],p.get("evidence_source"),(p.get("evidence") or "")[:150]))
