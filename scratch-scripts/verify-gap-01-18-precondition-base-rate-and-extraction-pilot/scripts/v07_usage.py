import json,sys,os,collections,statistics
G=sys.argv[1]
tot=collections.Counter(); 
for f in sorted(os.listdir(G+"/llm_out")):
    rows=[json.loads(l) for l in open(G+"/llm_out/"+f)]
    n=len(rows); i=sum(r.get("in",0) or 0 for r in rows); o=sum(r.get("out",0) or 0 for r in rows); c=sum(r.get("cost",0) or 0 for r in rows); th=sum(r.get("think",0) or 0 for r in rows)
    att=collections.Counter(r.get("attempt") for r in rows)
    models=collections.Counter(str(r.get("model")) for r in rows)
    ok=sum(1 for r in rows if r.get("ok"))
    print("%-26s n=%4d ok=%4d in=%9d out=%8d think=%7d cost=%8.3f mean_in=%7.0f mean_out=%6.0f mean_cost=%.4f %s att=%s"%(f,n,ok,i,o,th,c,i/n,o/n,c/n,dict(models),dict(att)))
    tot["n"]+=n; tot["in"]+=i; tot["out"]+=o; tot["cost"]+=c
    tot["attempts"]+=sum((r.get("attempt") or 1) for r in rows)
print(dict(tot))
