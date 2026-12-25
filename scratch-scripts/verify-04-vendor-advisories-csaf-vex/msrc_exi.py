import json,sys,collections,re
d=json.load(open(sys.argv[1])); vs=d['Vulnerability']
allc=collections.Counter(); msc=collections.Counter(); distinct=collections.Counter(); det=[]
for v in vs:
    ms=any(n.get('Type')==8 and n.get('Title')=='Microsoft' for n in v.get('Notes',[]))
    vals=set()
    for t in v.get('Threats',[]):
        if t.get('Type')==1: vals.add(t.get('Description',{}).get('Value'))
    for val in vals:
        m=re.search(r'Latest Software Release:([^;]+)',val or ''); k=m.group(1).strip() if m else 'none'
        allc[k]+=1
        if ms: msc[k]+=1
        if 'Detected' in k or 'Exploited:Yes' in (val or ''): det.append((v['CVE'],ms,val))
    if ms: distinct[len(vals)]+=1
print('all vulns distinct-values',dict(allc)); print('MS only',dict(msc)); print('distinct value-count per MS vuln',dict(distinct)); print(det)
