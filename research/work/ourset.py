import gzip,json,glob,sys
S='/tmp/claude-0/s/972188543131/scratchpad/cov-pipeline/dist/content'
ids=set(); meta={}
for f in glob.glob(S+'/rows/*.gz'):
    with gzip.open(f,'rt') as h:
        next(h)
        for l in h:
            d=json.loads(l)
            for k in ('fixed','fixed_subscription'):
                for v in d.get(k,{}).values(): ids.update(v)
            for k in ('unfixed',): ids.update(d.get(k,[]))
            for r in d.get('ranges',[]): ids.update(r['ids'])
for f in glob.glob(S+'/meta/*.gz'):
    with gzip.open(f,'rt') as h:
        next(h)
        for l in h:
            d=json.loads(l); meta[d['id']]=1
print(len(ids),len(meta),len(ids&set(meta)))
json.dump(sorted(ids),open(sys.argv[1],'w'))
