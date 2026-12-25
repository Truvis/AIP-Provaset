# Streams the public CVE List archive from stdin, keeps small facts per CVE. No file is unpacked.
import tarfile,sys,json,re,time
ours=set(json.load(open(sys.argv[1]))['all'])
out=open(sys.argv[2],'w'); n=0; allssvc={'active':0,'poc':0,'none':0}; t=time.time(); exall=0; ssvcall=0
tf=tarfile.open(fileobj=sys.stdin.buffer,mode='r|gz')
for m in tf:
    if not m.isfile() or '/CVE-' not in m.name or not m.name.endswith('.json') or m.size>5_000_000: continue
    raw=tf.extractfile(m).read(); n+=1
    cid=m.name.rsplit('/',1)[1][4:-5]
    mine=cid in ours
    g=re.search(rb'"Exploitation"\s*:\s*"(\w+)"',raw)
    if g:
        k=g.group(1).decode(); allssvc[k]=allssvc.get(k,0)+1
    if b'"exploit"' in raw: exall+=1
    if not mine: continue
    try: d=json.loads(raw)
    except Exception: continue
    c=d.get('containers',{}); r={'id':cid,'pub':d.get('cveMetadata',{}).get('datePublished','')[:10]}
    cna=c.get('cna',{})
    def tags(refs): return [[x.get('url','')[:300],x['tags']] for x in refs if x.get('tags')]
    ex=[x.get('url','')[:300] for x in cna.get('references',[]) if 'exploit' in (x.get('tags') or [])]
    r['cna_exploit_ref']=ex[:8]; r['cna_exploits']=[(x.get('value') or '')[:400] for x in cna.get('exploits',[])][:3]
    r['nref']=len(cna.get('references',[]))
    adp=[]
    for a in c.get('adp',[]):
        name=a.get('providerMetadata',{}).get('shortName')
        exa=[x.get('url','')[:300] for x in a.get('references',[]) if 'exploit' in (x.get('tags') or [])]
        if exa: r.setdefault('adp_exploit_ref',{})[name]=exa[:8]
        for me in a.get('metrics',[]):
            o=me.get('other') or {}
            if o.get('type')=='ssvc':
                q={}
                for z in o['content'].get('options',[]): q.update(z)
                r['ssvc']={**q,'ts':o['content'].get('timestamp','')[:10],'v':o['content'].get('version')}
            if o.get('type')=='kev': r['kev']=o['content']
        if a.get('timeline'): r['adp_tl']=a['timeline'][:3]
        adp.append(name)
    r['adp']=adp
    out.write(json.dumps(r)+'\n')
out.close()
print(n,allssvc,'files with an exploit tag',exall,'s',round(time.time()-t))
