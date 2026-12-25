import json,sys,subprocess,collections,os
S=sys.argv[1]; R=S+"/cvelist/repo"
sample=json.load(open(S+"/work/sample.json"))
def path(c):
    y,n=c.split("-")[1],c.split("-")[2]
    return "cves/%s/%sxxx/%s.json"%(y,n[:-3],c)
paths={path(s["cve"]):s["cve"] for s in sample}
with open(S+"/work/paths.txt","w") as f: f.write("\n".join(paths)+"\n")
p=subprocess.run(["git","-C",R,"log","--format=@%H %cI","--raw","--no-abbrev","--no-renames","--"]+list(paths),capture_output=True,text=True)
hist=collections.defaultdict(list); cur=None
for line in p.stdout.split("\n"):
    if line.startswith("@"): cur=line[1:].split(" ")
    elif line.startswith(":"):
        parts=line.split("\t"); meta=parts[0].split(" ")
        fp=parts[1]
        if fp in paths: hist[paths[fp]].append({"commit":cur[0],"date":cur[1],"blob":meta[3],"status":meta[4]})
json.dump(hist,open(S+"/work/git_hist.json","w"))
n=[len(v) for v in hist.values()]
print("cves with history",len(hist),"total revisions",sum(n),"median",sorted(n)[len(n)//2],"max",max(n))
blobs=sorted({r["blob"] for v in hist.values() for r in v if set(r["blob"])!={"0"}})
open(S+"/work/blobs.txt","w").write("\n".join(blobs)+"\n"); print("unique blobs",len(blobs))
