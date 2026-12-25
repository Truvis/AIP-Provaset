import json,sys,glob,collections
agg=collections.Counter()
for f in sorted(glob.glob(sys.argv[1]+'/*.json'), key=lambda x:int(x.split('/')[-1].split('.')[0])):
    try: d=json.load(open(f))
    except Exception as e: print(f,'ERR',e); continue
    v=d['vulnerabilities'][0]; ps={k:len(x) for k,x in v.get('product_status',{}).items()}
    kind='+'.join(sorted(ps)) or 'none'
    agg[kind]+=1
    print(v.get('cve'), d['document']['tracking'].get('current_release_date','')[:10], ps)
print(agg)
