import json,sys,collections,re
G=sys.argv[1]; S=sys.argv[2]
sys.path.insert(0,G+"/scripts")
from scorelib import examples,rx_search
final=json.load(open(G+"/data/A_final.json")); meta=json.load(open(G+"/data/A_meta.json")); F=json.load(open(G+"/data/oval_pairs_full.json"))
defs=collections.defaultdict(list)
for p in F["pairs"]:
    if p["adv"] in meta and meta[p["adv"]]["label"]=="pos": defs[p["adv"]].append(p)
st=collections.Counter()
for a,D in defs.items():
    P=final[a].get("predicates") or []
    for d in D:
        for l in d["leaves"]:
            if not l["pattern"]: continue
            st["leaf"]+=1; ex=examples(l["pattern"]); best=0
            for p in P:
                el=p.get("example_line") or ""
                fwd=bool(el) and bool(rx_search(l["pattern"],el) or rx_search(l["pattern"],"\n"+el+"\n"))
                rev=bool(p.get("match_pattern")) and any(rx_search(p["match_pattern"],e) or rx_search(p["match_pattern"],e.strip()) for e in ex)
                best=max(best,2 if(fwd and rev) else 1 if(fwd or rev) else 0)
            st["len"]+= best>=1; st["strict"]+= best==2
print(dict(st),round(100*st["len"]/st["leaf"],1),round(100*st["strict"]/st["leaf"],1))
# grounding of quoted commands and evidence, A and B
def nws(s): return re.sub(r"\s+"," ",(s or "")).strip().lower()
for tag,ff in (("A",G+"/data/A_final.json"),("B",G+"/data/B_final.json")):
    R=json.load(open(ff)); T={json.loads(l)["id"]:json.loads(l)["user"] for l in open(S+"/llm/tasks/%s.jsonl"%tag)}
    c=collections.Counter(); bad=[]
    for a,x in R.items():
        txt=nws(T[a])
        for p in x.get("predicates") or []:
            c["pred"]+=1
            ev=nws(p.get("evidence")).strip('"\'. ')
            evs=[e.strip() for e in re.split(r"\.\.\.|…",ev) if len(e.strip())>12]
            g=bool(evs) and all(e in txt for e in evs); c["ev_ok"]+=g
            cc=p.get("check_command")
            if cc:
                c["cmd"]+=1; k=nws(cc); k2=re.sub(r"^[\w\-\(\)]*[#>]\s*","",k)
                ok=(k in txt) or (k2 in txt) or all(part.strip() in txt for part in k2.split("\n") if part.strip())
                c["cmd_ok"]+=ok
                if not ok: bad.append((a,cc))
    print(tag,dict(c),"evidence not verbatim %.1f%%"%(100*(c["pred"]-c["ev_ok"])/c["pred"]),"bad cmds",bad[:5])
# haiku evidence verbatim on A
H={json.loads(l)["id"]:json.loads(l)["json"] for l in open(G+"/llm_out/A_haiku_r1.jsonl")}
T={json.loads(l)["id"]:json.loads(l)["user"] for l in open(S+"/llm/tasks/A.jsonl")}
c=collections.Counter()
for a,x in H.items():
    txt=nws(T[a])
    for p in x.get("predicates") or []:
        c["pred"]+=1; ev=nws(p.get("evidence")).strip('"\'. '); evs=[e.strip() for e in re.split(r"\.\.\.|…",ev) if len(e.strip())>12]
        c["ok"]+= bool(evs) and all(e in txt for e in evs)
print("haiku A",dict(c),"not verbatim %.1f%%"%(100*(c["pred"]-c["ok"])/c["pred"]))
