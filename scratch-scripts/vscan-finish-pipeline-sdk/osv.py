import json,sys,glob
for f in sorted(glob.glob("live/*/evidence/*.json")):
    d=json.load(open(f))
    if not (isinstance(d,dict) and str(d.get("id","")).startswith("UBUNTU-")): continue
    print(f, "withdrawn",d.get("withdrawn"))
    g={}
    for a in d["affected"]:
        e=a["package"]["ecosystem"]; n=a["package"]["name"]
        ev=[r.get("events") for r in a.get("ranges",[])]
        g.setdefault((n),[]).append((e,ev))
    for n in sorted(g):
        for e,ev in g[n]: print("  ",n,e,json.dumps(ev))
