import json,re
def vt(v): return tuple(int(x) for x in re.findall(r'\d+',v)[:4])
R={}
for l in open('sub.jsonl'):
    j=json.loads(l); m=j['cveMetadata']; c=j['containers'].get('cna',{})
    if m.get('state')=='REJECTED': continue
    sc=[];kev=False;refs=[]
    for p in [c]+j['containers'].get('adp',[]):
        for x in p.get('metrics',[]):
            for k,y in x.items():
                if k.startswith('cvssV'): sc.append(y.get('baseScore'))
                if k=='other' and y.get('type')=='kev': kev=y['content'].get('dateAdded')
        refs+=[r.get('url') for r in p.get('references',[])]
    R[m['cveId']]=dict(aff=c.get('affected',[]),s=max(sc) if sc else 0,kev=kev,refs=refs,t=c.get('title') or '',d=next((q['value'] for q in c.get('descriptions',[]) if q.get('lang','').startswith('en')),''),p=m.get('datePublished','')[:10])
def hit(prod,inst,branch=None,extra=lambda a:True):
    out=[]
    for i,r in R.items():
        for a in r['aff']:
            if a.get('product') not in prod or not extra(a): continue
            for v in a.get('versions',[]):
                if v.get('status')!='affected': continue
                lo=vt(v.get('version','') ); hi=v.get('lessThan') or v.get('lessThanOrEqual')
                if not hi:
                    if re.fullmatch(r'[\d.]+',v.get('version','')) and lo==vt(inst): out.append((i,r['s'],r['kev'],'eq',v['version']))
                    continue
                if hi in('*',): continue
                h=vt(hi)
                if branch and (h[:len(branch)]!=branch): continue
                if (not lo or lo<=vt(inst)) and (vt(inst)<h or ('lessThanOrEqual' in v and vt(inst)<=h)): out.append((i,r['s'],r['kev'],'<' if 'lessThan' in v else '<=',hi)); 
    seen={}
    for o in out: seen.setdefault(o[0],o)
    return sorted(seen.values(),key=lambda o:(vt(o[4])),reverse=True)
if __name__=='__main__':
    for n,p,i,b in [('FortiOS',('FortiOS','Fortinet FortiOS'),'7.4.2',(7,4)),('Tomcat',('Apache Tomcat',),'9.0.80',(9,0)),('7zip',('7-Zip',),'23.01',None),('npp',('notepad-plus-plus','Notepad++'),'8.6.4',None),('pg',('PostgreSQL',),'16.6',(16,)),('net',('.NET 8.0','.NET 8.0 runtime','.NET 8.0 installed on Windows'),'8.0.11',(8,0))]:
        h=hit(p,i,b); print('##',n,len(h),'kev',[x[0]+' '+str(x[2])+' '+x[4] for x in h if x[2]]); print([ (x[0],x[1],x[3]+x[4]) for x in h[:8]])
    for i,r in R.items():
        for a in r['aff']:
            if a.get('product') in ('ESXi','VMware ESXi','sudo','Sudo') and any('8.0' in str(v.get('version')) for v in a.get('versions',[]) ) or a.get('product') in('sudo','Sudo','redis') and r['p']>'2025': print(i,r['s'],r['kev'],r['p'],a.get('product'),[(v.get('version'),v.get('lessThan'),v.get('lessThanOrEqual')) for v in a['versions'] if '8.0' in str(v.get('version')) or a['product']!='x'][:4],r['t'][:60])
