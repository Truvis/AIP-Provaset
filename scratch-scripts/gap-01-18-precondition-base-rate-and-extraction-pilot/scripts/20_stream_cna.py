import sys,tarfile,json,collections
out=sys.argv[1]
want={"juniper","palo_alto","Arista","arista","fortinet","Citrix","microsoft","cisco","ivanti","f5","sonicwall","vmware","zyxel","hpe","Zyxel","SonicWall"}
n=0;kept=0
cfgc=collections.Counter(); tot=collections.Counter()
with tarfile.open(fileobj=sys.stdin.buffer,mode="r|gz") as tf, open(out,"w") as fo:
    for m in tf:
        if not m.isfile() or "/cves/20" not in m.name or not m.name.endswith(".json"): continue
        yr=m.name.split("/cves/")[1][:4]
        if yr<"2023": continue
        try: r=json.load(tf.extractfile(m))
        except Exception: continue
        n+=1
        if r.get("cveMetadata",{}).get("state")!="PUBLISHED": continue
        cna=r["cveMetadata"].get("assignerShortName")
        c=r["containers"]["cna"]
        tot[cna]+=1
        if c.get("configurations"): cfgc[cna]+=1
        if cna in want:
            kept+=1
            fo.write(json.dumps({"cve":r["cveMetadata"]["cveId"],"cna":cna,"pub":r["cveMetadata"].get("datePublished"),"upd":r["cveMetadata"].get("dateUpdated"),
              "title":c.get("title"),"desc":[x.get("value") for x in c.get("descriptions",[])],"configurations":[x.get("value") for x in c.get("configurations",[])],
              "workarounds":[x.get("value") for x in c.get("workarounds",[])],"solutions":[x.get("value") for x in c.get("solutions",[])],
              "refs":[x.get("url") for x in c.get("references",[])],"affected":[(a.get("vendor"),a.get("product")) for a in c.get("affected",[])][:5]})+"\n")
json.dump({"n":n,"kept":kept,"cfg_by_cna":cfgc.most_common(60),"tot_top":{k:tot[k] for k,_ in cfgc.most_common(60)},"total_pub":sum(tot.values()),"total_cfg":sum(cfgc.values())},open(out+".stats.json","w"))
