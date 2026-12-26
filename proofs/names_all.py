import sys,json,collections,os
H=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,H); import names
A='/tmp/claude-0/s/972188543131/scratchpad/applies/'; G=sys.argv[1]
S=json.load(open(A+'kernel/sorted.json')); P=json.load(open(A+'plan/applies-here.json'))['flaws']
g=collections.defaultdict(lambda:collections.defaultdict(list))
for f in P:
    if f['package']=='linux' and f['answer']=='not here':
        for m in S[f['cve']]['modules']: g[f['door']][m].append(f['cve'])
out={}
for d in g:
    r=names.main(H+'/../work/request_module.txt',H+f'/images/{G}.modules',sorted(g[d])); out[d]={k:sorted({(a,b) for a,b,c in v}) for k,v in r.items()}
json.dump(out,open(H+f'/../work/names-{G}.json','w'),indent=0)
for d,r in out.items():
    print('==',d,len(r),'| without any name:',' '.join(k for k,v in r.items() if not v))
    for k,v in r.items():
        if v: print('    ',k,len(g[d][k]),'flaws:',', '.join(f'{a} by {b}' for a,b in v[:8]))
