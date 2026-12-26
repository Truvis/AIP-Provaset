import json,re,gzip,collections
S='/tmp/claude-0/s/972188543131/scratchpad/'
l=json.load(open(S+'cov-pipeline/feeds/debian-tracker.json'))['linux']
vt=lambda v:[int(x) for x in re.findall(r'\d+',v)][:6]
base=vt('6.12.90-1');want={}
for i,v in l.items():
    r=v['releases'].get('trixie')
    if not r or not i.startswith('CVE'): continue
    fx=r.get('fixed_version')
    if r['status']=='open' or (fx and fx!='0' and vt(fx)>base): want[i]=[fx if r['status']!='open' else '',r.get('urgency'),(v.get('description') or '')[:160]]
out={}
with gzip.open(S+'ways-fix/src/cve-full.jsonl.gz','rt') as f:
    for line in f:
        m=re.search(r'"cveId":"(CVE-[\d-]+)"',line[:600])
        if not m or m[1] not in want: continue
        j=json.loads(line);c=j['containers'];cna=c['cna']
        sc=[]
        kev=False
        for p in [cna]+c.get('adp',[]):
            for x in p.get('metrics',[]):
                for k,y in x.items():
                    if k.startswith('cvssV'): sc.append(y.get('baseScore'))
                    if k=='other' and y.get('type')=='kev': kev=True
        files=[q for a in cna.get('affected',[]) for q in a.get('programFiles',[])][:2]
        out[m[1]]={'t':cna.get('title') or '', 'f':files,'s':sc,'k':kev,'d':j['cveMetadata'].get('datePublished','')[:10],'fx':want[m[1]][0],'u':want[m[1]][1]}
print(len(want),len(out),sum(1 for v in out.values() if v['s']),[ (i,v['t']) for i,v in out.items() if v['k']])
json.dump(out,open(S+'simple/one/src/kernel_raw.json','w'))
