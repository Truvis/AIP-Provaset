import json,sys,os,re,collections
d=sys.argv[1]
for id in sys.argv[2:]:
    j=json.load(open(os.path.join(d,'csaf_%s.json'%id)))
    doc=j['document']
    print('== CSAF',id,'category',doc.get('category'),'csaf_version',doc.get('csaf_version'),'generator',json.dumps(doc['tracking'].get('generator'))[:160])
    print('   distribution',json.dumps(doc.get('distribution'))[:300]); print('   doc notes',[(n.get('category'),n.get('title'),(n.get('text') or '')[:80]) for n in doc.get('notes',[])])
    names=[]
    def walk(b):
        for x in b:
            if x.get('category')=='product_version_range': names.append(x.get('name'))
            walk(x.get('branches',[]))
    walk(j.get('product_tree',{}).get('branches',[]))
    print('   range names',names[:6])
    for v in j.get('vulnerabilities',[]):
        print('   vuln keys',sorted(v.keys()),'rem',len(v.get('remediations',[])),'flags',v.get('flags'),'status',{k:len(x) for k,x in v.get('product_status',{}).items()})
        print('   notes',[(n.get('category'),n.get('title'),(n.get('text') or '')[:100]) for n in v.get('notes',[])])
    c=json.load(open(os.path.join(d,'json_%s.json'%id)))
    cna=c['containers']['cna']
    print('== JSON',id,'dataVersion',c.get('dataVersion'),'cna keys',sorted(cna.keys()))
    for k in ('configurations','workarounds','solutions','exploits'):
        for x in cna.get(k,[]): print('   ',k,':',re.sub(r'\s+',' ',x.get('value',''))[:330])
