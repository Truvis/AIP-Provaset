import json,sys,collections
rows=json.load(open(sys.argv[1]))
by=collections.defaultdict(list)
for r in rows: by[(r['cna'] or '').lower()].append(r)
print('distinct CNAs',len(by),'rows',len(rows), 'max dp',max(r['dp'] for r in rows))
def rep(name,L,label):
    n=len(L)
    if not n: print('%-22s %-10s n=0'%(name,label)); return
    s=lambda k: sum(r[k] for r in L)
    print('%-22s %-10s n=%5d cfg=%5d (sentinel %4d, real %4d) wk=%5d sol=%5d rng=%5d mods=%5d cpa=%5d'%(name,label,n,s('cfg'),s('cfg_sent'),s('cfg')-s('cfg_sent'),s('wk'),s('sol'),s('rng'),s('mods'),s('cpa')))
want=sys.argv[2:]
for w in want:
    keys=[k for k in by if w in k]
    for k in keys:
        L=sorted(by[k],key=lambda r:r['dp'],reverse=True)
        win=[r for r in L if '2026-08-27'<=r['dp'][:10]<='2026-12-24']
        rep(k,win[:60],'last60win'); rep(k,win[:40],'last40win'); rep(k,win,'window'); rep(k,[r for r in L if r['dp'][:4]=='2026'],'2026')
print('--- top CNAs by configurations usage in 2026')
tot=collections.Counter(); cfg=collections.Counter(); real=collections.Counter()
for r in rows:
    if r['dp'][:4]!='2026': continue
    k=(r['cna'] or '').lower(); tot[k]+=1; cfg[k]+=r['cfg']; real[k]+=r['cfg']-r['cfg_sent']
print('2026 total',sum(tot.values()),'with cfg',sum(cfg.values()),'real',sum(real.values()),'CNAs using cfg',sum(1 for k in cfg if cfg[k]))
for k,v in cfg.most_common(40):
    if v: print('  %-28s cfg=%5d real=%5d of %5d (%.0f%%)'%(k,v,real[k],tot[k],100*v/tot[k]))
