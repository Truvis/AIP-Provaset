import json,gzip,collections,glob
rows={}
for l in gzip.open('v1fix/dist/bundles/rows/debian-13.jsonl.gz','rt'):
    d=json.loads(l)
    if d.get('kind')!='rows': rows[d['package']]=d
un={p:r.get('unfixed',[]) for p,r in rows.items() if r.get('unfixed')}
ud={p:r.get('undetermined',[]) for p,r in rows.items() if r.get('undetermined')}
print('packages with rows',len(rows),'with unfixed',len(un),'unfixed rows',sum(map(len,un.values())),'distinct',len({c for v in un.values() for c in v}),'undetermined',sum(map(len,ud.values())))
top=sorted(un.items(),key=lambda x:-len(x[1]))[:45]
print([(p,len(v)) for p,v in top])
meta={}
for f in glob.glob('v1fix/dist/bundles/meta/*.gz'):
    for l in gzip.open(f,'rt'):
        d=json.loads(l)
        if 'id' in d: meta[d['id']]=d
sig=json.load(gzip.open('v1fix/dist/bundles/signals.json.gz')); kev={k['id'] for k in sig['kev']}
allu={c for v in un.values() for c in v}
print('kev among unfixed debian13',sorted(allu&kev)[:40],len(allu&kev), 'kev total',len(kev))
print('with vector',sum(1 for c in allu if meta.get(c,{}).get('vector')),'no meta',sum(1 for c in allu if c not in meta))
json.dump({'un':un,'ud':ud,'meta':{c:meta.get(c) for c in allu|{x for v in ud.values() for x in v}},'kev':sorted(kev)},open('applies/plan/universe.json','w'))
