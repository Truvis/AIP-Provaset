# what the code that exists already says about the 778, with the settings of the real build and no module loaded
import gzip,json,collections,re,glob
P='/home/user/provaset-in-use/pipeline/provaforge/data/kernel/kernel.jsonl.gz'
R=[];PL={};head=None
for l in gzip.open(P,'rt'):
    d=json.loads(l)
    if 'kind' in d: head=d
    elif 'ids' in d:
        for i in d['ids']: PL[i]=d
    else: R.append(d)
print([ (t['name'],t['version']) for t in head['trees']],len(R),len(PL)); ti=[t['name'] for t in head['trees']].index('6.12')
cfg={}
for l in open(glob.glob('../kernel/img/boot/config-*')[0]):
    m=re.match(r'CONFIG_(\w+)=([ym])',l)
    if m: cfg[m[1]]=m[2]
F=json.load(open('dl/flaws.json')); T=collections.defaultdict(collections.Counter); ex=collections.defaultdict(list)
for r in F:
    if r['package']!='linux': continue
    p=PL.get(r['cve'][4:])
    if not p: s='not known: no place'
    else:
        ru=p.get('rules',[])
        for e in p.get('else',[]):
            if ti in e['trees']: ru=e.get('rules',[])
        if not ru: s='not built'
        else:
            st=[]
            for i in ru:
                q=R[i]; off=[n for n in q.get('needs',[])+q.get('piece',[]) if n not in cfg]
                if off and not q.get('unsure'): st.append('not built')
                elif off: st.append('there, or not sure')
                elif 'part' in q and any(cfg.get(n)=='m' for n in q.get('needs',[])): st.append('a module, on the disk')
                else: st.append('built in or a module')
            s='not built' if all(x=='not built' for x in st) else next((x for x in('built in or a module','there, or not sure','a module, on the disk') if x in st))
    T[s][r['answer']]+=1; ex[(s,r['answer'])].append((r['cve'],r['door']))
for s,c in T.items(): print(sum(c.values()),dict(c),s)
print('not built by code, by door',collections.Counter(d for (s,a),v in ex.items() if s=='not built' for _,d in v))
print('not built by code but open/only if/not known',[x for (s,a),v in ex.items() if s=='not built' and a!='not here' for x in v])
print('reader absent, code not',[ (s,x) for (s,a),v in ex.items() if s!='not built' for x in v if x[1] in('absent','arch')][:30])
print('=====')
S=json.load(open('../kernel/sorted.json'))
for (s,a),v in ex.items():
    if s!='not built':
        for c,d in v:
            if d in('absent','arch'):
                p=PL.get(c[4:]); ru=p.get('rules',[]) if p else []
                if p:
                    for e in p.get('else',[]):
                        if ti in e['trees']: ru=e.get('rules',[])
                print(c,d,'|',s,'|',S[c]['title'][:70],'|',S[c]['read'][:80],'|',S[c]['why'][:70],'|',[f for f in S[c]['files'] if f.endswith(('.c','.S'))][:3],'|',sorted({R[i].get('part','KERNEL') for i in ru})[:4])
