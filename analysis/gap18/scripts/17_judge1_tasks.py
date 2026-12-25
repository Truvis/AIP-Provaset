import json,sys,collections
S=sys.argv[1]
final=json.load(open(S+"/work/A_final.json")); meta=json.load(open(S+"/work/A_meta.json"))
F=json.load(open(S+"/work/oval_pairs_full.json"))
defs=collections.defaultdict(list)
for p in F["pairs"]:
    if p["adv"] in meta and meta[p["adv"]]["label"]=="pos": defs[p["adv"]].append(p)
out={}
with open(S+"/llm/tasks/A_judge1.jsonl","w") as f:
    for a,D in defs.items():
        seen={}; tests=[]
        for d in D:
            for l in d["leaves"]:
                key=(l["command"],l["pattern"],l["negate"],l.get("check_existence"))
                if key in seen: seen[key]["families"].append(d["family"]); seen[key]["defs"].append(d["def"]); continue
                t={"t":len(tests),"families":[d["family"]],"defs":[d["def"]],"comment":l["comment"],"test_type":l["ttype"],"command":l["command"],"regex":l["pattern"],"negated":bool(l["negate"] or l.get("check_existence")=="none_exist")}
                seen[key]=t; tests.append(t)
        preds=[{k:p.get(k) for k in ("id","feature","kind","polarity","scope","observable_type","check_command","suggested_command","match_pattern","condition_true_when","example_line")} for p in (final[a].get("predicates") or [])]
        out[a]=tests
        ref=[{k:v for k,v in t.items() if k!="defs"} for t in tests]
        f.write(json.dumps({"id":a,"user":"<reference_tests>\n"+json.dumps(ref,indent=0)+"\n</reference_tests>\n<candidate_predicates>\n"+json.dumps(preds,indent=0)+"\n</candidate_predicates>\n\nReturn the JSON object now."})+"\n")
json.dump(out,open(S+"/work/A_judge1_tests.json","w"))
print(len(out),"advisories",sum(len(v) for v in out.values()),"unique tests")
