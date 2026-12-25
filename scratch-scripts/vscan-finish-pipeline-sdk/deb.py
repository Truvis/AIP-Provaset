import json,glob
for m in glob.glob("live/cache/http/*.meta.json"):
    d=json.load(open(m))
    if "security-tracker" in d["url"]:
        t=json.load(open(m.replace(".meta.json",".body")))
        from collections import Counter
        st=Counter(); urg=Counter(); names=Counter(); ex={}
        for p,e in t.items():
            for c,x in e.items():
                for r,v in x.get("releases",{}).items():
                    names[r]+=1; k=(v.get("status"),v.get("urgency"),"0" if v.get("fixed_version")=="0" else ("set" if v.get("fixed_version") else None)); st[k]+=1; ex.setdefault(k,(p,c,r,v))
        print(names); 
        for k,n in st.most_common(): print(n,k,json.dumps(ex[k])[:260])
        rows=Counter()
        for p,e in t.items():
            for c in e: rows[c]+=1
        print("CVEs with more than one source package:",sum(1 for c in rows if rows[c]>1),"of",len(rows))
        for s in ("nginx","openssh","openssl","glibc","sudo","apache2","cups-filters"):
            print(s, "CVEs", len(t.get(s,{})), "shared with another source package", sum(1 for c in t.get(s,{}) if rows[c]>1))
